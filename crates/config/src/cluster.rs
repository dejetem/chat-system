#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub node_id: String,
    pub region: String,
    pub heartbeat_interval_secs: u64,
    pub node_ttl_secs: u64,
}

impl ClusterConfig {
    /// Creates a [`ClusterConfig`] with default `5s` heartbeat interval and `15s` node TTL.
    pub fn new(node_id: impl Into<String>, region: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            region: region.into(),
            heartbeat_interval_secs: 5,
            node_ttl_secs: 15,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ClusterConfig;

    #[test]
    fn new_sets_valid_default_heartbeat_and_ttl() {
        let cfg = ClusterConfig::new("node-1", "eu-west-1");
        assert_eq!(cfg.node_id, "node-1");
        assert_eq!(cfg.region, "eu-west-1");
        assert_eq!(cfg.heartbeat_interval_secs, 5);
        assert_eq!(cfg.node_ttl_secs, 15);
        assert!(cfg.node_ttl_secs > cfg.heartbeat_interval_secs);
    }
}
