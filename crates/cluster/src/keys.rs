use crate::error::ClusterError;

/// Canonical Redis key naming helper for cluster membership, discovery, and graceful-leave tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterKeySpace {
    prefix: String,
}

impl ClusterKeySpace {
    /// Creates a [`ClusterKeySpace`] after validating that `prefix` is non-empty without control chars.
    pub fn new(prefix: impl AsRef<str>) -> Result<Self, ClusterError> {
        let prefix = validate_segment(prefix.as_ref(), "key_prefix")?;
        Ok(Self { prefix })
    }

    /// Returns the configured namespace prefix.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Redis string key storing JSON [`crate::NodeInfo`] with TTL for `node_id`.
    pub fn node_key(&self, node_id: &str) -> Result<String, ClusterError> {
        let clean = validate_segment(node_id, "node_id")?;
        Ok(format!("{}:node:{clean}", self.prefix))
    }

    /// `SCAN MATCH` pattern selecting active node lease keys (`{prefix}:node:*`).
    pub fn node_scan_pattern(&self) -> String {
        format!("{}:node:*", self.prefix)
    }

    /// Redis Set key tracking registered `node_id`s so peers can detect silent TTL expirations.
    pub fn known_nodes_key(&self) -> String {
        format!("{}:cluster:nodes", self.prefix)
    }

    /// Short-lived tombstone key written on graceful shutdown so peers distinguish `NodeLeft` from crashes.
    pub fn node_left_key(&self, node_id: &str) -> Result<String, ClusterError> {
        let clean = validate_segment(node_id, "node_id")?;
        Ok(format!("{}:node_left:{clean}", self.prefix))
    }

    /// Extracts `<node_id>` from a full `{prefix}:node:<node_id>` key.
    pub fn extract_node_id<'a>(&self, full_key: &'a str) -> Option<&'a str> {
        let prefix = format!("{}:node:", self.prefix);
        full_key
            .strip_prefix(&prefix)
            .filter(|suffix| !suffix.is_empty())
    }
}

pub(crate) fn validate_segment(raw: &str, field: &str) -> Result<String, ClusterError> {
    if raw.chars().any(char::is_control) {
        return Err(ClusterError::Validation(format!(
            "{field} cannot contain control characters"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClusterError::Validation(format!("{field} cannot be empty")));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::ClusterKeySpace;

    #[test]
    fn keyspace_formats_keys_extracts_ids_and_rejects_invalid_segments() {
        let ks = ClusterKeySpace::new(" chat ").unwrap();
        assert_eq!(ks.prefix(), "chat");
        assert_eq!(ks.node_key("node-1").unwrap(), "chat:node:node-1");
        assert_eq!(ks.node_scan_pattern(), "chat:node:*");
        assert_eq!(ks.known_nodes_key(), "chat:cluster:nodes");
        assert_eq!(ks.node_left_key("node-1").unwrap(), "chat:node_left:node-1");
        assert_eq!(ks.extract_node_id("chat:node:node-1"), Some("node-1"));
        assert_eq!(ks.extract_node_id("chat:node_left:node-1"), None);
        assert_eq!(ks.extract_node_id("chat:node:"), None);

        assert!(ClusterKeySpace::new("").is_err());
        assert!(ClusterKeySpace::new("chat\n").is_err());
        assert!(ks.node_key("   ").is_err());
        assert!(ks.node_left_key("node\0").is_err());
    }
}
