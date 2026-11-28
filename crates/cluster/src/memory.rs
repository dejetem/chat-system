use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::error::ClusterError;
use crate::keys::{ClusterKeySpace, validate_segment};
use crate::membership::{ClusterMembership, validate_timings};
use crate::node::{ClusterEvent, NodeInfo};

#[derive(Debug, Clone)]
struct StoredNode {
    info: NodeInfo,
    expires_at: Instant,
}

#[derive(Debug)]
struct HubState {
    channel_capacity: usize,
    nodes: HashMap<String, StoredNode>,
    known_nodes: HashSet<String>,
    left_tombstones: HashMap<String, Instant>,
}

impl HubState {
    fn new(channel_capacity: usize) -> Self {
        Self {
            channel_capacity,
            nodes: HashMap::new(),
            known_nodes: HashSet::new(),
            left_tombstones: HashMap::new(),
        }
    }

    fn purge_expired(&mut self, now: Instant) {
        self.nodes.retain(|_, entry| entry.expires_at > now);
        self.left_tombstones
            .retain(|_, expires_at| *expires_at > now);
    }
}

/// Shared in-memory cluster membership hub matching [`crate::RedisClusterMembership`] semantics
/// for deterministic multi-node tests without a live Redis server.
#[derive(Debug, Clone)]
pub struct InMemoryClusterHub {
    keyspace: ClusterKeySpace,
    inner: Arc<RwLock<HubState>>,
}

impl Default for InMemoryClusterHub {
    fn default() -> Self {
        Self::new("chat", 256).expect("default KeySpace and capacity are valid")
    }
}

impl InMemoryClusterHub {
    /// Creates an in-memory cluster membership hub isolated by `prefix` and `channel_capacity`.
    pub fn new(prefix: impl AsRef<str>, channel_capacity: usize) -> Result<Self, ClusterError> {
        if channel_capacity == 0 {
            return Err(ClusterError::Validation(
                "channel_capacity must be greater than 0".to_string(),
            ));
        }
        Ok(Self {
            keyspace: ClusterKeySpace::new(prefix)?,
            inner: Arc::new(RwLock::new(HubState::new(channel_capacity))),
        })
    }

    /// Returns this hub's configured [`ClusterKeySpace`].
    pub fn keyspace(&self) -> &ClusterKeySpace {
        &self.keyspace
    }

    /// Creates a [`ClusterMembership`] handle for `node` bound to this hub.
    pub fn register_node(
        &self,
        mut node: NodeInfo,
        heartbeat_interval: Duration,
        node_ttl: Duration,
    ) -> Result<InMemoryClusterMembership, ClusterError> {
        validate_timings(heartbeat_interval, node_ttl)?;
        node.node_id = validate_segment(&node.node_id, "node_id")?;
        node.region = validate_segment(&node.region, "region")?;

        let channel_capacity = self
            .inner
            .read()
            .expect("in-memory cluster hub lock poisoned")
            .channel_capacity;
        let (event_tx, _rx) = broadcast::channel(channel_capacity);

        let mut initial_peers = HashSet::new();
        initial_peers.insert(node.node_id.clone());

        Ok(InMemoryClusterMembership {
            node: Arc::new(StdMutex::new(node)),
            hub: self.clone(),
            heartbeat_interval,
            node_ttl,
            event_tx,
            known_peers: Arc::new(StdMutex::new(initial_peers)),
            deregistered: Arc::new(AtomicBool::new(false)),
        })
    }
}

/// Per-node handle into [`InMemoryClusterHub`] implementing [`ClusterMembership`].
#[derive(Debug, Clone)]
pub struct InMemoryClusterMembership {
    node: Arc<StdMutex<NodeInfo>>,
    hub: InMemoryClusterHub,
    heartbeat_interval: Duration,
    node_ttl: Duration,
    event_tx: broadcast::Sender<ClusterEvent>,
    known_peers: Arc<StdMutex<HashSet<String>>>,
    deregistered: Arc<AtomicBool>,
}

impl InMemoryClusterMembership {
    fn ensure_open(&self) -> Result<(), ClusterError> {
        if self.deregistered.load(Ordering::Acquire) {
            return Err(ClusterError::Closed);
        }
        Ok(())
    }

    fn write_lease(&self, snapshot: NodeInfo) {
        let now = Instant::now();
        let mut state = self
            .hub
            .inner
            .write()
            .expect("in-memory cluster hub lock poisoned");
        state.purge_expired(now);
        state.left_tombstones.remove(&snapshot.node_id);
        state.known_nodes.insert(snapshot.node_id.clone());
        state.nodes.insert(
            snapshot.node_id.clone(),
            StoredNode {
                info: snapshot,
                expires_at: now + self.node_ttl,
            },
        );
    }
}

#[async_trait]
impl ClusterMembership for InMemoryClusterMembership {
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
        self.write_lease(snapshot.clone());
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
        self.write_lease(snapshot.clone());
        Ok(snapshot)
    }

    async fn discover_nodes(&self) -> Result<Vec<NodeInfo>, ClusterError> {
        let now = Instant::now();
        let mut state = self
            .hub
            .inner
            .write()
            .expect("in-memory cluster hub lock poisoned");
        state.purge_expired(now);
        let mut nodes: Vec<NodeInfo> = state
            .nodes
            .values()
            .map(|entry| entry.info.clone())
            .collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        Ok(nodes)
    }

    async fn reap_expired_nodes(&self) -> Result<Vec<String>, ClusterError> {
        let now = Instant::now();
        let (active, tracked_ids) = {
            let mut state = self
                .hub
                .inner
                .write()
                .expect("in-memory cluster hub lock poisoned");
            state.purge_expired(now);
            let mut active: Vec<NodeInfo> = state
                .nodes
                .values()
                .map(|entry| entry.info.clone())
                .collect();
            active.sort_by(|a, b| a.node_id.cmp(&b.node_id));
            let tracked_ids: Vec<String> = state.known_nodes.iter().cloned().collect();
            (active, tracked_ids)
        };

        let active_ids: HashSet<String> = active.iter().map(|n| n.node_id.clone()).collect();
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
        if candidates.is_empty() {
            return Ok(reaped_expired);
        }

        {
            let mut state = self
                .hub
                .inner
                .write()
                .expect("in-memory cluster hub lock poisoned");
            state.purge_expired(Instant::now());

            for cand in candidates {
                if state.nodes.contains_key(&cand) {
                    self.known_peers
                        .lock()
                        .expect("known_peers mutex poisoned")
                        .insert(cand);
                    continue;
                }

                let left_gracefully = state.left_tombstones.contains_key(&cand);
                let claimed = state.known_nodes.remove(&cand);
                let observed_before = was_known.get(&cand).copied().unwrap_or(false);

                if left_gracefully {
                    if observed_before || claimed {
                        let _ = self.event_tx.send(ClusterEvent::NodeLeft { node_id: cand });
                    }
                } else {
                    if observed_before || claimed {
                        let _ = self.event_tx.send(ClusterEvent::NodeExpired {
                            node_id: cand.clone(),
                        });
                    }
                    if claimed {
                        reaped_expired.push(cand);
                    }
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
        let now = Instant::now();
        let mut state = self
            .hub
            .inner
            .write()
            .expect("in-memory cluster hub lock poisoned");
        state.purge_expired(now);
        state
            .left_tombstones
            .insert(local_id.clone(), now + self.node_ttl * 2);
        state.known_nodes.remove(&local_id);
        state.nodes.remove(&local_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::InMemoryClusterHub;
    use crate::membership::ClusterMembership;
    use crate::node::{ClusterEvent, NodeInfo};

    #[tokio::test]
    async fn register_discover_heartbeat_and_graceful_deregister() {
        let hub = InMemoryClusterHub::default();
        let m1 = hub
            .register_node(
                NodeInfo::new("node-1".to_string(), "eu-west-1".to_string(), 8081),
                Duration::from_millis(20),
                Duration::from_millis(120),
            )
            .unwrap();
        let m2 = hub
            .register_node(
                NodeInfo::new("node-2".to_string(), "us-east-1".to_string(), 8082),
                Duration::from_millis(20),
                Duration::from_millis(120),
            )
            .unwrap();

        let mut rx1 = m1.subscribe_events();
        m1.register_self().await.unwrap();
        m2.register_self().await.unwrap();

        let nodes = m1.discover_nodes().await.unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].node_id, "node-1");
        assert_eq!(nodes[1].node_id, "node-2");

        // Reaping detects node-2 as newly joined and returns zero expired nodes.
        assert!(m1.reap_expired_nodes().await.unwrap().is_empty());
        assert_eq!(
            rx1.try_recv().unwrap(),
            ClusterEvent::NodeJoined(nodes[1].clone())
        );

        // Heartbeat updates active_connections and keeps lease alive.
        m2.refresh_heartbeat(17).await.unwrap();
        let refreshed = m1.discover_nodes().await.unwrap();
        assert_eq!(refreshed[1].active_connections, 17);

        // Graceful shutdown emits NodeLeft cleanly without reporting an unexpected expiry.
        m2.deregister_self().await.unwrap();
        assert!(m1.reap_expired_nodes().await.unwrap().is_empty());
        assert_eq!(
            rx1.try_recv().unwrap(),
            ClusterEvent::NodeLeft {
                node_id: "node-2".to_string()
            }
        );

        let after_leave = m1.discover_nodes().await.unwrap();
        assert_eq!(after_leave.len(), 1);
        assert_eq!(after_leave[0].node_id, "node-1");
    }

    #[tokio::test]
    async fn ttl_expiry_triggers_single_reap_and_node_expired_event() {
        let hub = InMemoryClusterHub::default();
        let m1 = hub
            .register_node(
                NodeInfo::new("node-1".to_string(), "local".to_string(), 8081),
                Duration::from_millis(20),
                Duration::from_millis(80),
            )
            .unwrap();
        let m2 = hub
            .register_node(
                NodeInfo::new("node-2".to_string(), "local".to_string(), 8082),
                Duration::from_millis(20),
                Duration::from_millis(60),
            )
            .unwrap();

        let mut rx1 = m1.subscribe_events();
        m1.register_self().await.unwrap();
        m2.register_self().await.unwrap();
        assert!(m1.reap_expired_nodes().await.unwrap().is_empty());
        assert!(matches!(rx1.try_recv(), Ok(ClusterEvent::NodeJoined(_))));

        // Let node-2 expire while keeping node-1 alive via heartbeat.
        tokio::time::sleep(Duration::from_millis(35)).await;
        m1.refresh_heartbeat(1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        m1.refresh_heartbeat(1).await.unwrap();

        let expired = m1.reap_expired_nodes().await.unwrap();
        assert_eq!(expired, vec!["node-2".to_string()]);
        assert_eq!(
            rx1.try_recv().unwrap(),
            ClusterEvent::NodeExpired {
                node_id: "node-2".to_string()
            }
        );

        // Second reap pass is idempotent (empty result, no duplicate events).
        assert!(m1.reap_expired_nodes().await.unwrap().is_empty());
        assert!(rx1.try_recv().is_err());
    }

    #[test]
    fn validation_rejects_invalid_ttl_and_heartbeat_durations() {
        assert!(InMemoryClusterHub::new("chat", 0).is_err());
        let hub = InMemoryClusterHub::default();
        let node = NodeInfo::new("node-1".to_string(), "local".to_string(), 8080);

        assert!(
            hub.register_node(node.clone(), Duration::ZERO, Duration::from_secs(5))
                .is_err()
        );
        assert!(
            hub.register_node(node.clone(), Duration::from_secs(5), Duration::from_secs(5))
                .is_err()
        );
        assert!(
            hub.register_node(node, Duration::from_secs(10), Duration::from_secs(5))
                .is_err()
        );
    }
}
