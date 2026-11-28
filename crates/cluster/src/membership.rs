use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::error::ClusterError;
use crate::node::{ClusterEvent, NodeInfo};

/// Cluster node registration, heartbeat, discovery, and expiry reaping contract.
#[async_trait]
pub trait ClusterMembership: Send + Sync {
    /// Returns a snapshot of this local node's metadata.
    fn local_node(&self) -> NodeInfo;

    /// Updates the bound TCP port stored in this local node's metadata before registration.
    fn set_port(&self, port: u16);

    /// Returns how often the node refreshes its Redis lease and runs expiry checks.
    fn heartbeat_interval(&self) -> Duration;

    /// Returns the Redis TTL duration applied to node lease keys.
    fn node_ttl(&self) -> Duration;

    /// Subscribes to cluster membership lifecycle events (`NodeJoined`, `NodeLeft`, `NodeExpired`).
    fn subscribe_events(&self) -> broadcast::Receiver<ClusterEvent>;

    /// Registers this node in cluster storage with its configured TTL.
    async fn register_self(&self) -> Result<NodeInfo, ClusterError>;

    /// Refreshes this node's TTL lease and updates `last_heartbeat` + `active_connections`.
    async fn refresh_heartbeat(&self, active_connections: usize) -> Result<NodeInfo, ClusterError>;

    /// Discovers all currently active cluster nodes, sorted by `node_id`.
    async fn discover_nodes(&self) -> Result<Vec<NodeInfo>, ClusterError>;

    /// Reconciles active node leases against known members, emits membership events, and returns
    /// sorted IDs of nodes that expired without graceful deregistration.
    async fn reap_expired_nodes(&self) -> Result<Vec<String>, ClusterError>;

    /// Gracefully deregisters this node on shutdown, writing a short tombstone for peers.
    async fn deregister_self(&self) -> Result<(), ClusterError>;
}

pub(crate) fn validate_timings(
    heartbeat_interval: Duration,
    node_ttl: Duration,
) -> Result<(), ClusterError> {
    if heartbeat_interval.is_zero() {
        return Err(ClusterError::Validation(
            "heartbeat_interval must be greater than 0".to_string(),
        ));
    }
    if node_ttl <= heartbeat_interval {
        return Err(ClusterError::Validation(
            "node_ttl must be strictly greater than heartbeat_interval".to_string(),
        ));
    }
    Ok(())
}

