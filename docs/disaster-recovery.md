# Production Disaster Recovery & Operations Runbook

## 1. Recovery Objectives

| Tier / Component | RPO (Max Data Loss) | RTO (Max Downtime) | Primary Mechanism |
|---|---|---|---|
| `chat-node` stateless fleet | `0` (stateless) | `< 60s` | Kubernetes Deployment + HPA + PDB (`minAvailable: 2`) + L4 health probes |
| PostgreSQL (messages, users, RBAC, audit logs) | `<= 5 minutes` | `<= 15 minutes` | Continuous WAL archiving (PITR) + scheduled `pg_dump` backups to encrypted S3 |
| Redis (Pub/Sub, presence, cluster leases) | Ephemeral (`<= 15s` lease TTL) | `<= 2 minutes` | Managed Redis Sentinel / Cluster failover; nodes re-register leases automatically |
| S3 / Object Storage (media attachments) | `0` (cross-AZ / versioned) | `< 5 minutes` | Bucket versioning + cross-region replication |

---

## 2. Pre-Deploy Database Migrations (`sqlx`)

All schema migrations live under `crates/storage/migrations/` (`0001_initial_schema.sql`, `0002_reliability.sql`, `0003_security.sql`) and are embedded at compile time via `sqlx::migrate!`.

1. **Run migrations once before rolling out pods**:
   ```bash
   kubectl delete job chat-node-db-migrate -n chat-system --ignore-not-found
   kubectl apply -f deploy/k8s/migrate-job.yaml
   kubectl wait --for=condition=complete job/chat-node-db-migrate -n chat-system --timeout=300s
   ```
2. **Production pods start with `SKIP_MIGRATIONS=true`** (set in `deploy/k8s/configmap.yaml`) so replicas never contend on migration locks during autoscaling or restarts.
3. **Migration compatibility rule**: Always ship expand-and-contract migrations so the previous `chat-node` image remains compatible during rolling updates and rollbacks.

---

## 3. Secrets Management & Rotation

- Never store production credentials in Git or `ConfigMap`s.
- Provision `chat-node-secrets` via External Secrets Operator (`deploy/k8s/external-secret.yaml`) backed by AWS Secrets Manager, HashiCorp Vault, or GCP Secret Manager.
- **Rotation procedures**:
  - **PostgreSQL / Redis credentials**: Create new role/password in DB -> update secret store -> wait for ExternalSecret sync -> `kubectl rollout restart deployment/chat-node -n chat-system` -> revoke old credential once old pods terminate.
  - **JWT signing secret (`JWT_SECRET`)**: Coordinate with token issuer -> update secret store -> perform rolling restart -> existing sessions stay connected while new handshakes validate against the rotated secret.
  - **TLS certificates (`TLS_CERT_PATH` / `TLS_KEY_PATH`)**: Renew via cert-manager -> trigger rolling restart of `chat-node` pods to reload the `rustls` acceptor.

---

## 4. Backup & Restore Procedures

### Automated / Ad-Hoc PostgreSQL Backup
```bash
DATABASE_URL="postgres://..." BACKUP_S3_URI="s3://prod-chat-backups/pg/" \
  ./scripts/backup_postgres.sh /var/backups/chat-system
```

### PostgreSQL Disaster Restore
1. **Pause traffic / scale down `chat-node`** to prevent split-brain writes:
   ```bash
   kubectl scale deployment/chat-node --replicas=0 -n chat-system
   ```
2. **Restore from verified dump (or cloud PITR snapshot)**:
   ```bash
   DATABASE_URL="postgres://..." CONFIRM_RESTORE=YES \
     ./scripts/restore_postgres.sh /var/backups/chat-system/chat-system-YYYYMMDDTHHMMSSZ.dump
   ```
3. **Verify schema migrations**:
   ```bash
   kubectl apply -f deploy/k8s/migrate-job.yaml
   kubectl wait --for=condition=complete job/chat-node-db-migrate -n chat-system --timeout=300s
   ```
4. **Restore fleet and verify `/readyz` + `/metrics`**:
   ```bash
   kubectl scale deployment/chat-node --replicas=3 -n chat-system
   kubectl rollout status deployment/chat-node -n chat-system
   ```

---

## 5. Redis Failover & Cluster Recovery

- Redis holds **ephemeral** state only (Pub/Sub fan-out, active node leases with `CLUSTER_NODE_TTL_SECS=15`, and online presence indices).
- During a Redis primary failover:
  1. Connected clients remain authenticated on their current `chat-node` TCP sockets.
  2. `chat-node` automatically re-establishes Redis heartbeats and re-converges the `ConsistentHashRing` within `CLUSTER_HEARTBEAT_INTERVAL_SECS` (`5s`).
  3. Any undelivered private messages fall back to PostgreSQL offline queues (`messages.delivered = FALSE`) and flush automatically when recipients reconnect.

---

## 6. Graceful Drain & Emergency Rollback

- **Graceful node drain**: Sending `SIGTERM` causes `chat-node` to flip `/readyz` from `200 OK` to `503 Service Unavailable`, stop accepting new TCP sockets, wait `5s` (`preStop` hook) for LB endpoint removal, drain in-flight connections (within `terminationGracePeriodSeconds: 45`), and deregister its cluster lease.
- **Immediate rollback**:
  ```bash
  kubectl rollout undo deployment/chat-node -n chat-system
  kubectl rollout status deployment/chat-node -n chat-system
  ```
- **Post-incident verification**: Confirm `chat_connections_active`, `chat_errors_total`, `chat_backpressure_dropped_total`, and `chat_connections_rejected_total` on `:9090/metrics` return to baseline and `/alerts` reports no active error-rate spike.

