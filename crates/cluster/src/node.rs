use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::ClusterError;
use crate::keys::validate_segment;

/// Serializable metadata describing a live chat node in the cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub node_id: String,
    pub region: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_addr: Option<String>,
    pub started_at: u64,
    #[serde(default)]
    pub last_heartbeat: u64,
    #[serde(default)]
    pub active_connections: usize,
}

impl NodeInfo {
    /// Creates a [`NodeInfo`] stamped at the current Unix epoch second with zero connections.
    pub fn new(node_id: String, region: String, port: u16) -> Self {
        let now = current_unix_timestamp();
        Self {
            node_id,
            region,
            port,
            advertise_addr: None,
            started_at: now,
            last_heartbeat: now,
            active_connections: 0,
        }
    }

    /// Sets `advertise_addr` (e.g. `chat-node-1:8080`) for load balancers and peer routing.
    pub fn with_advertise_addr(mut self, advertise_addr: impl Into<String>) -> Self {
        self.advertise_addr = Some(advertise_addr.into());
        self
    }

    /// Sets `active_connections` and returns the updated [`NodeInfo`].
    pub fn with_active_connections(mut self, active_connections: usize) -> Self {
        self.active_connections = active_connections;
        self
    }

    /// Updates `last_heartbeat` to the current Unix timestamp.
    pub fn touch_heartbeat(&mut self) {
        self.last_heartbeat = current_unix_timestamp();
    }

    /// Validates that `node_id`, `region`, and optional `advertise_addr` are valid.
    pub fn validate(&self) -> Result<(), ClusterError> {
        validate_segment(&self.node_id, "node_id")?;
        validate_segment(&self.region, "region")?;
        if let Some(addr) = &self.advertise_addr
            && (addr.trim().is_empty() || addr.chars().any(char::is_control))
        {
            return Err(ClusterError::Validation(
                "advertise_addr must be non-empty and free of control characters".to_string(),
            ));
        }
        Ok(())
    }

    /// Serializes this node descriptor as compact JSON for Redis `SET` values.
    pub fn encode_json(&self) -> Result<String, ClusterError> {
        self.validate()?;
        Ok(serde_json::to_string(self)?)
    }

    /// Deserializes and validates a [`NodeInfo`] payload stored in Redis.
    pub fn decode_json(raw: &str) -> Result<Self, ClusterError> {
        let mut info: Self = serde_json::from_str(raw)?;
        info.validate()?;
        if info.last_heartbeat == 0 {
            info.last_heartbeat = info.started_at;
        }
        Ok(info)
    }
}

/// Membership lifecycle events emitted by a [`crate::ClusterMembership`] monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterEvent {
    /// A new live peer appeared in the cluster.
    NodeJoined(NodeInfo),
    /// A peer gracefully deregistered itself during shutdown.
    NodeLeft { node_id: String },
    /// A peer's lease expired without graceful deregistration.
    NodeExpired { node_id: String },
}

pub(crate) fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::NodeInfo;

    #[test]
    fn node_info_json_round_trip_and_validation() {
        let node = NodeInfo::new("node-1".to_string(), "eu-west-1".to_string(), 8080)
            .with_advertise_addr("chat-node-1:8080")
            .with_active_connections(42);
        assert_eq!(node.last_heartbeat, node.started_at);
        assert_eq!(node.advertise_addr.as_deref(), Some("chat-node-1:8080"));

        let raw = node.encode_json().unwrap();
        let decoded = NodeInfo::decode_json(&raw).unwrap();
        assert_eq!(decoded, node);

        // Older/minimal JSON missing optional heartbeat, advertise_addr, and connection fields still decodes cleanly.
        let legacy_json =
            r#"{"node_id":"node-2","region":"us-east-1","port":9090,"started_at":1700000000}"#;
        let legacy = NodeInfo::decode_json(legacy_json).unwrap();
        assert_eq!(legacy.last_heartbeat, 1_700_000_000);
        assert_eq!(legacy.active_connections, 0);
        assert_eq!(legacy.advertise_addr, None);

        let invalid_empty = NodeInfo::new("   ".to_string(), "local".to_string(), 8080);
        assert!(invalid_empty.validate().is_err());
        assert!(invalid_empty.encode_json().is_err());

        let invalid_region = NodeInfo::new("node-3".to_string(), "local\n".to_string(), 8080);
        assert!(invalid_region.validate().is_err());

        let invalid_addr = NodeInfo::new("node-4".to_string(), "local".to_string(), 8080)
            .with_advertise_addr("bad\naddr");
        assert!(invalid_addr.validate().is_err());
    }
}
