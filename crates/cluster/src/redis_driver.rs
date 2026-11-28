use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use config::{ClusterConfig, RedisConfig};
use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Client};
use tokio::sync::broadcast;

use crate::error::ClusterError;
use crate::keys::{ClusterKeySpace, validate_segment};
use crate::membership::{ClusterMembership, validate_timings};
use crate::node::{ClusterEvent, NodeInfo};

/// Redis-backed implementation of [`ClusterMembership`] storing ephemeral [`NodeInfo`] leases
/// under `{prefix}:node:{node_id}` with `PX` TTLs and detecting crashes via `{prefix}:cluster:nodes`.
#[derive(Clone)]
pub struct RedisClusterMembership {
    node: Arc<StdMutex<NodeInfo>>,
    keyspace: ClusterKeySpace,
    heartbeat_interval: Duration,
    node_ttl: Duration,
    conn_manager: ConnectionManager,
    event_tx: broadcast::Sender<ClusterEvent>,
    known_peers: Arc<StdMutex<HashSet<String>>>,
    deregistered: Arc<AtomicBool>,
}

impl std::fmt::Debug for RedisClusterMembership {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let local = self.local_node();
        f.debug_struct("RedisClusterMembership")
            .field("node_id", &local.node_id)
            .field("prefix", &self.keyspace.prefix())
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("node_ttl", &self.node_ttl)
            .field("deregistered", &self.deregistered.load(Ordering::Relaxed))
            .finish()
    }
}

impl RedisClusterMembership {
    /// Connects to Redis using `redis_cfg` and timing settings from `cluster_cfg`.
    pub async fn connect(
        redis_cfg: &RedisConfig,
        cluster_cfg: &ClusterConfig,
        node: NodeInfo,
    ) -> Result<Self, ClusterError> {
        Self::connect_with_durations(
            redis_cfg,
            node,
            Duration::from_secs(cluster_cfg.heartbeat_interval_secs),
            Duration::from_secs(cluster_cfg.node_ttl_secs),
        )
        .await
    }

    /// Connects to Redis with explicit `heartbeat_interval` and `node_ttl` durations.
    pub async fn connect_with_durations(
        redis_cfg: &RedisConfig,
        mut node: NodeInfo,
        heartbeat_interval: Duration,
        node_ttl: Duration,
    ) -> Result<Self, ClusterError> {
        if redis_cfg.channel_capacity == 0 {
            return Err(ClusterError::Validation(
                "redis channel_capacity must be greater than 0".to_string(),
            ));
        }
        validate_timings(heartbeat_interval, node_ttl)?;
        node.node_id = validate_segment(&node.node_id, "node_id")?;
        node.region = validate_segment(&node.region, "region")?;
        let keyspace = ClusterKeySpace::new(&redis_cfg.key_prefix)?;

        let client = Client::open(redis_cfg.url.as_str())?;
        let conn_manager = client.get_connection_manager().await?;
        let (event_tx, _rx) = broadcast::channel(redis_cfg.channel_capacity);

        let mut initial_peers = HashSet::new();
        initial_peers.insert(node.node_id.clone());

        Ok(Self {
            node: Arc::new(StdMutex::new(node)),
            keyspace,
            heartbeat_interval,
            node_ttl,
            conn_manager,
            event_tx,
            known_peers: Arc::new(StdMutex::new(initial_peers)),
            deregistered: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns the [`ClusterKeySpace`] configured for this membership client.
    pub fn keyspace(&self) -> &ClusterKeySpace {
        &self.keyspace
    }

    fn ttl_ms(&self) -> u64 {
        u64::try_from(self.node_ttl.as_millis())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    fn ensure_open(&self) -> Result<(), ClusterError> {
        if self.deregistered.load(Ordering::Acquire) {
            return Err(ClusterError::Closed);
        }
        Ok(())
    }

    async fn write_lease(&self, snapshot: &NodeInfo) -> Result<(), ClusterError> {
        let payload = snapshot.encode_json()?;
        let node_key = self.keyspace.node_key(&snapshot.node_id)?;
        let left_key = self.keyspace.node_left_key(&snapshot.node_id)?;
        let known_nodes_key = self.keyspace.known_nodes_key();
        let ttl_ms = self.ttl_ms();
        let mut mgr = self.conn_manager.clone();

        let _: () = redis::cmd("SET")
            .arg(&node_key)
            .arg(&payload)
            .arg("PX")
            .arg(ttl_ms)
            .query_async(&mut mgr)
            .await?;
        let _: usize = mgr.del(&left_key).await?;
        let _: usize = mgr.sadd(&known_nodes_key, &snapshot.node_id).await?;
        Ok(())
    }

    async fn scan_active_nodes(&self) -> Result<Vec<NodeInfo>, ClusterError> {
        let pattern = self.keyspace.node_scan_pattern();
        let mut mgr = self.conn_manager.clone();
        let mut cursor: u64 = 0;
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut keys: Vec<String> = Vec::new();

        loop {
            let (next_cursor, batch): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(100usize)
                .query_async(&mut mgr)
                .await?;
            for key in batch {
                if self.keyspace.extract_node_id(&key).is_some() && seen_keys.insert(key.clone()) {
                    keys.push(key);
                }
            }
            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }

        if keys.is_empty() {
            return Ok(Vec::new());
        }

        keys.sort_unstable();
        let values: Vec<Option<String>> =
            redis::cmd("MGET").arg(&keys).query_async(&mut mgr).await?;
        let mut nodes = Vec::with_capacity(values.len());
        for (key, maybe_raw) in keys.into_iter().zip(values) {
            if let Some(raw) = maybe_raw {
                match NodeInfo::decode_json(&raw) {
                    Ok(info) => nodes.push(info),
                    Err(err) => {
                        tracing::warn!(%key, error = %err, "ignoring malformed NodeInfo JSON in Redis");
                    }
                }
            }
        }
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        Ok(nodes)
    }
}

#[async_trait]
impl ClusterMembership for RedisClusterMembership {
    fn local_node(&self) -> NodeInfo {
        self.node.lock().expect("node mutex poisoned").clone()
    }

    fn set_port(&self, port: u16) {
        self.node.lock().expect("node mutex poisoned").port = port;
    }

    fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
    }

    fn node_ttl(&self) -> Duration {
        self.node_ttl
    }

    fn subscribe_events(&self) -> broadcast::Receiver<ClusterEvent> {
        self.event_tx.subscribe()
    }

    async fn register_self(&self) -> Result<NodeInfo, ClusterError> {
        self.ensure_open()?;
        let snapshot = {
            let mut guard = self.node.lock().expect("node mutex poisoned");
            guard.touch_heartbeat();
            guard.clone()
        };
        self.write_lease(&snapshot).await?;
        self.known_peers
            .lock()
            .expect("known_peers mutex poisoned")
            .insert(snapshot.node_id.clone());
        Ok(snapshot)
    }

    async fn refresh_heartbeat(&self, active_connections: usize) -> Result<NodeInfo, ClusterError> {
        self.ensure_open()?;
        let snapshot = {
            let mut guard = self.node.lock().expect("node mutex poisoned");
            guard.active_connections = active_connections;
            guard.touch_heartbeat();
            guard.clone()
        };
        self.write_lease(&snapshot).await?;
        Ok(snapshot)
    }

    async fn discover_nodes(&self) -> Result<Vec<NodeInfo>, ClusterError> {
        self.scan_active_nodes().await
    }

    async fn reap_expired_nodes(&self) -> Result<Vec<String>, ClusterError> {
        let active = self.scan_active_nodes().await?;
        let active_ids: HashSet<String> = active.iter().map(|n| n.node_id.clone()).collect();
        let known_nodes_key = self.keyspace.known_nodes_key();
        let mut mgr = self.conn_manager.clone();
        let tracked_ids: Vec<String> = mgr.smembers(&known_nodes_key).await?;
        let local_id = self.local_node().node_id;

        let mut candidates: BTreeSet<String> = BTreeSet::new();
        let mut was_known: HashMap<String, bool> = HashMap::new();
        {
            let mut peers = self.known_peers.lock().expect("known_peers mutex poisoned");
            for info in &active {
                if peers.insert(info.node_id.clone()) && info.node_id != local_id {
                    let _ = self.event_tx.send(ClusterEvent::NodeJoined(info.clone()));
                }
            }
            for peer_id in peers.iter() {
                if peer_id != &local_id && !active_ids.contains(peer_id) {
                    candidates.insert(peer_id.clone());
                }
            }
            for tracked_id in tracked_ids {
                if tracked_id != local_id && !active_ids.contains(&tracked_id) {
                    candidates.insert(tracked_id);
                }
            }
            for cand in &candidates {
                let existed = peers.remove(cand);
                was_known.insert(cand.clone(), existed);
            }
        }

        let mut reaped_expired = Vec::new();
        for cand in candidates {
            let Ok(node_key) = self.keyspace.node_key(&cand) else {
                let _: usize = mgr.srem(&known_nodes_key, &cand).await?;
                continue;
            };
            let exists: bool = mgr.exists(&node_key).await?;
            if exists {
                self.known_peers
                    .lock()
                    .expect("known_peers mutex poisoned")
                    .insert(cand);
                continue;
            }

            let left_gracefully = match self.keyspace.node_left_key(&cand) {
                Ok(left_key) => mgr.exists(&left_key).await?,
                Err(_) => false,
            };
            let claimed: usize = mgr.srem(&known_nodes_key, &cand).await?;
            let observed_before = was_known.get(&cand).copied().unwrap_or(false);

            if left_gracefully {
                if observed_before || claimed > 0 {
                    let _ = self.event_tx.send(ClusterEvent::NodeLeft { node_id: cand });
                }
            } else {
                if observed_before || claimed > 0 {
                    let _ = self.event_tx.send(ClusterEvent::NodeExpired {
                        node_id: cand.clone(),
                    });
                }
                if claimed > 0 {
                    reaped_expired.push(cand);
                }
            }
        }

        reaped_expired.sort_unstable();
        Ok(reaped_expired)
    }

    async fn deregister_self(&self) -> Result<(), ClusterError> {
        if self.deregistered.swap(true, Ordering::AcqRel) {
            return Ok(());
        }

        let local_id = self.local_node().node_id;
        let node_key = self.keyspace.node_key(&local_id)?;
        let left_key = self.keyspace.node_left_key(&local_id)?;
        let known_nodes_key = self.keyspace.known_nodes_key();
        let tombstone_ttl_ms = self.ttl_ms().saturating_mul(2);
        let mut mgr = self.conn_manager.clone();

        redis::pipe()
            .atomic()
            .cmd("SET")
            .arg(&left_key)
            .arg("1")
            .arg("PX")
            .arg(tombstone_ttl_ms)
            .ignore()
            .srem(&known_nodes_key, &local_id)
            .ignore()
            .del(&node_key)
            .ignore()
            .query_async::<()>(&mut mgr)
            .await?;

        Ok(())
    }
}
