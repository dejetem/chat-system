use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerformanceConfig {
    /// Optional explicit Tokio multi-threaded worker count (`None` uses available CPU cores).
    pub worker_threads: Option<usize>,
    /// Maximum number of blocking pool threads in the Tokio runtime.
    pub max_blocking_threads: usize,
    /// Worker thread stack size in KiB.
    pub thread_stack_size_kb: usize,
    /// Tokio scheduler ticks between checking the global task queue.
    pub global_queue_interval: u32,
    /// Tokio scheduler ticks between polling I/O / timer drivers.
    pub event_interval: u32,
    /// Hard cap on simultaneous TCP client connections per node before rejecting new accepts.
    pub max_connections: usize,
    /// Bounded outbound frame queue depth per client connection.
    pub outbound_channel_capacity: usize,
    /// Maximum wait for a slow consumer's outbound queue before dropping a broadcast frame.
    pub slow_consumer_timeout_ms: u64,
    /// Initial per-connection frame read buffer capacity in bytes (grows on demand, shrinks when idle).
    pub socket_read_buf_bytes: usize,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            worker_threads: None,
            max_blocking_threads: 512,
            thread_stack_size_kb: 2048,
            global_queue_interval: 61,
            event_interval: 61,
            max_connections: 100_000,
            outbound_channel_capacity: 256,
            slow_consumer_timeout_ms: 100,
            socket_read_buf_bytes: 4096,
        }
    }
}

impl PerformanceConfig {
    pub fn slow_consumer_timeout(&self) -> Duration {
        Duration::from_millis(self.slow_consumer_timeout_ms.max(1))
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(workers) = self.worker_threads
            && workers == 0
        {
            return Err("TOKIO_WORKER_THREADS must be greater than 0".to_string());
        }
        if self.max_blocking_threads == 0 {
            return Err("TOKIO_MAX_BLOCKING_THREADS must be greater than 0".to_string());
        }
        if self.thread_stack_size_kb < 256 {
            return Err("TOKIO_THREAD_STACK_SIZE_KB must be at least 256".to_string());
        }
        if self.global_queue_interval == 0 {
            return Err("TOKIO_GLOBAL_QUEUE_INTERVAL must be greater than 0".to_string());
        }
        if self.event_interval == 0 {
            return Err("TOKIO_EVENT_INTERVAL must be greater than 0".to_string());
        }
        if self.max_connections == 0 {
            return Err("PERF_MAX_CONNECTIONS must be greater than 0".to_string());
        }
        if self.outbound_channel_capacity == 0 {
            return Err("PERF_OUTBOUND_CHANNEL_CAPACITY must be greater than 0".to_string());
        }
        if self.slow_consumer_timeout_ms == 0 {
            return Err("PERF_SLOW_CONSUMER_TIMEOUT_MS must be greater than 0".to_string());
        }
        if self.socket_read_buf_bytes < 512 {
            return Err("PERF_SOCKET_READ_BUF_BYTES must be at least 512".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::PerformanceConfig;

    #[test]
    fn defaults_and_validation_behave_as_expected() {
        let cfg = PerformanceConfig::default();
        assert_eq!(cfg.worker_threads, None);
        assert_eq!(cfg.max_connections, 100_000);
        assert_eq!(cfg.outbound_channel_capacity, 256);
        assert_eq!(cfg.slow_consumer_timeout(), Duration::from_millis(100));
        assert_eq!(cfg.socket_read_buf_bytes, 4096);
        assert!(cfg.validate().is_ok());

        let zero_workers = PerformanceConfig {
            worker_threads: Some(0),
            ..PerformanceConfig::default()
        };
        assert!(zero_workers.validate().is_err());

        let zero_conns = PerformanceConfig {
            max_connections: 0,
            ..PerformanceConfig::default()
        };
        assert!(zero_conns.validate().is_err());

        let tiny_buf = PerformanceConfig {
            socket_read_buf_bytes: 128,
            ..PerformanceConfig::default()
        };
        assert!(tiny_buf.validate().is_err());
    }
}
