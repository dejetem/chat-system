# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-09

Initial full-stack release.

### Added
- **Custom Binary Wire Protocol (`crates/protocol`, Wire `Version::V1`)**:
  - 8-byte big-endian frame header (`0xCAFE`, version, message type, payload length) with zero-copy slice decoding and single-pass `Encoder::encode_into` / `Codec::encode_into`.
  - 20 message types: `Ping`/`Pong`, `Auth`/`AuthOk`/`AuthFailed`, `JoinRoom`/`LeaveRoom`, `RoomMessage`, `PrivateMessage`, `Ack`, `Error`, `PresenceUpdate`/`PresenceQuery`/`PresenceSubscribe`, `TypingIndicator`, `AdminAction`, `MediaRequest`/`MediaResponse`, `ReadReceipt`, and `FetchHistory`.
- **Async TCP/TLS Server & Performance (`crates/server`)**:
  - Tokio async TCP listener with zero-copy single-buffer `FrameReader`, reusable-buffer `FrameWriter`, `TCP_NODELAY`, graceful `SIGINT`/`SIGTERM` draining, and `rustls`/`ring` TLS termination.
  - `RoomManager` and `SessionRegistry` with two-phase head-of-line-free backpressure fan-out, configurable `PERF_SLOW_CONSUMER_TIMEOUT_MS`, `PERF_MAX_CONNECTIONS` admission control, and per-connection/per-IP token-bucket rate limiting.
  - At-least-once delivery retries (`DeliveryTracker`), sender idempotency (`IdempotencyStore`), HAProxy PROXY protocol v2 parsing, and runnable `load_bench` + `tcp_load_test` benchmarks.
- **Authentication & RBAC (`crates/auth`)**:
  - `JwtAuthenticator` supporting `HS256` and `RS256`, subject-to-username binding, pre-auth timeout, DB-authoritative `user`/`moderator`/`admin` roles, live local/cross-node kick & ban enforcement, and sanitized persisted `audit_logs`.
- **Persistent Ciphertext Storage & Media (`crates/storage`)**:
  - PostgreSQL (`sqlx`) storage with 4 migrations (`0001_initial_schema.sql` through `0004_compliance_and_receipts.sql`) storing opaque `BYTEA` ciphertext only (no server-side plaintext search), atomic offline DM flush, paginated room history (`fetch_room_history_before`), durable read receipts, GDPR user erasure (`delete_user_data`), and retention purge (`purge_messages_older_than`).
  - S3-compatible `S3MediaStorage` with AWS SigV4 signing and presigned `PUT`/`GET` URL generation wired via `MediaRequest` / `MediaResponse`.
- **Distributed Scaling & Cluster Membership (`crates/pubsub`, `crates/cluster`)**:
  - Redis Pub/Sub cross-node room broadcast, direct message routing, distributed presence, and typing fan-out.
  - Redis TTL node leases, heartbeat monitor, dead-node reaping, deterministic consistent-hash `RoomPartitioner`, and HAProxy/nginx L4 load balancer configs.
- **Observability & Production Deployment (`crates/config`, `apps/chat-node`, `deploy/`, `.github/workflows/`)**:
  - Prometheus `/metrics`, `/healthz`, `/readyz`, `/alerts` HTTP probe server, rolling-window error-rate spike alerting, and W3C Trace Context OTLP/HTTP JSON span export.
  - Explicit tuned Tokio multi-thread runtime, `--migrate-only` / `SKIP_MIGRATIONS` modes, hardened non-root `Dockerfile`, production Kubernetes manifests (`deploy/k8s/`), GitHub Actions CI + multi-arch GHCR Release CD, PostgreSQL backup/restore scripts, and `docs/disaster-recovery.md`.

