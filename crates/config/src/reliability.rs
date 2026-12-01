use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReliabilityConfig {
    pub ack_timeout_ms: u64,
    pub max_retries: u32,
    pub max_retry_backoff_ms: u64,
    pub max_pending_per_conn: usize,
    pub dedup_cache_capacity: usize,
}

impl Default for ReliabilityConfig {
    fn default() -> Self {
        Self {
            ack_timeout_ms: 5_000,
            max_retries: 3,
            max_retry_backoff_ms: 30_000,
            max_pending_per_conn: 1024,
            dedup_cache_capacity: 4096,
        }
    }
}

impl ReliabilityConfig {
    /// Returns the base acknowledgement timeout duration.
    pub fn ack_timeout(&self) -> Duration {
        Duration::from_millis(self.ack_timeout_ms)
    }

    /// Returns the capped exponential retry backoff duration.
    pub fn max_retry_backoff(&self) -> Duration {
        Duration::from_millis(self.max_retry_backoff_ms)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::ReliabilityConfig;

    #[test]
    fn default_sets_expected_reliability_bounds() {
        let cfg = ReliabilityConfig::default();
        assert_eq!(cfg.ack_timeout_ms, 5_000);
        assert_eq!(cfg.max_retries, 3);
        assert_eq!(cfg.max_retry_backoff_ms, 30_000);
        assert_eq!(cfg.max_pending_per_conn, 1024);
        assert_eq!(cfg.dedup_cache_capacity, 4096);
        assert_eq!(cfg.ack_timeout(), Duration::from_secs(5));
        assert_eq!(cfg.max_retry_backoff(), Duration::from_secs(30));
    }
}
