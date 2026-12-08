pub const DEFAULT_VIRTUAL_NODES: usize = 128;

#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub node_id: String,
    pub region: String,
    pub heartbeat_interval_secs: u64,
    pub node_ttl_secs: u64,
    pub advertise_addr: Option<String>,
    pub virtual_nodes: usize,
}

impl ClusterConfig {
    /// Creates a [`ClusterConfig`] with default `5s` heartbeat interval, `15s` node TTL,
    /// and `128` consistent-hash virtual nodes.
    pub fn new(node_id: impl Into<String>, region: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            region: region.into(),
            heartbeat_interval_secs: 5,
            node_ttl_secs: 15,
            advertise_addr: None,
            virtual_nodes: DEFAULT_VIRTUAL_NODES,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.node_id.trim().is_empty() {
            return Err("NODE_ID cannot be blank".to_string());
        }
        if self.region.trim().is_empty() {
            return Err("REGION cannot be blank".to_string());
        }
        if self.heartbeat_interval_secs == 0 {
            return Err("CLUSTER_HEARTBEAT_INTERVAL_SECS must be greater than 0".to_string());
        }
        if self.node_ttl_secs <= self.heartbeat_interval_secs {
            return Err(
                "CLUSTER_NODE_TTL_SECS must be strictly greater than CLUSTER_HEARTBEAT_INTERVAL_SECS"
                    .to_string(),
            );
        }
        if self.virtual_nodes == 0 {
            return Err("CLUSTER_VIRTUAL_NODES must be greater than 0".to_string());
        }
        if let Some(addr) = &self.advertise_addr
            && (addr.trim().is_empty() || addr.chars().any(char::is_control))
        {
            return Err(
                "CLUSTER_ADVERTISE_ADDR must be non-empty and free of control characters"
                    .to_string(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ClusterConfig, DEFAULT_VIRTUAL_NODES};

    #[test]
    fn new_sets_valid_default_heartbeat_and_ttl() {
        let cfg = ClusterConfig::new("node-1", "eu-west-1");
        assert_eq!(cfg.node_id, "node-1");
        assert_eq!(cfg.region, "eu-west-1");
        assert_eq!(cfg.heartbeat_interval_secs, 5);
        assert_eq!(cfg.node_ttl_secs, 15);
        assert_eq!(cfg.advertise_addr, None);
        assert_eq!(cfg.virtual_nodes, DEFAULT_VIRTUAL_NODES);
        assert!(cfg.node_ttl_secs > cfg.heartbeat_interval_secs);
        assert!(cfg.validate().is_ok());

        let zero_vnodes = ClusterConfig {
            virtual_nodes: 0,
            ..ClusterConfig::new("node-1", "eu-west-1")
        };
        assert!(zero_vnodes.validate().is_err());

        let bad_ttl = ClusterConfig {
            heartbeat_interval_secs: 10,
            node_ttl_secs: 10,
            ..ClusterConfig::new("node-1", "eu-west-1")
        };
        assert!(bad_ttl.validate().is_err());

        let blank_addr = ClusterConfig {
            advertise_addr: Some("   ".to_string()),
            ..ClusterConfig::new("node-1", "eu-west-1")
        };
        assert!(blank_addr.validate().is_err());

        let valid_addr = ClusterConfig {
            advertise_addr: Some("chat-node-1:8080".to_string()),
            ..ClusterConfig::new("node-1", "eu-west-1")
        };
        assert!(valid_addr.validate().is_ok());
    }
}
