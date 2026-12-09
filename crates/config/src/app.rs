use crate::{
    auth::AuthConfig, cluster::ClusterConfig, database::DatabaseConfig, media::MediaConfig,
    observability::ObservabilityConfig, performance::PerformanceConfig, redis::RedisConfig,
    reliability::ReliabilityConfig, security::SecurityConfig, server::ServerConfig,
};

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub redis: RedisConfig,
    pub cluster: ClusterConfig,
    pub auth: AuthConfig,
    pub media: MediaConfig,
    pub reliability: ReliabilityConfig,
    pub security: SecurityConfig,
    pub observability: ObservabilityConfig,
    pub performance: PerformanceConfig,
}
