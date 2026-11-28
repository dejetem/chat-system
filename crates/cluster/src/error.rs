use thiserror::Error;

/// Errors returned by cluster membership registration, discovery, and reaping backends.
#[derive(Debug, Error)]
pub enum ClusterError {
    /// Caller supplied an invalid node identifier, region, key prefix, or timing parameter.
    #[error("validation error: {0}")]
    Validation(String),

    /// Underlying Redis client or connection manager failure.
    #[error("redis error: {0}")]
    Redis(#[from] redis::RedisError),

    /// JSON serialization or deserialization failure for `NodeInfo` metadata.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Membership handle has been deregistered or closed and can no longer refresh state.
    #[error("cluster membership handle is closed")]
    Closed,
}

