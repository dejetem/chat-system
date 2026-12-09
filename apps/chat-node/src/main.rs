use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use auth::JwtAuthenticator;
use cluster::{ClusterMembership, NodeInfo, RedisClusterMembership};
use config::Config;
use pubsub::RedisPubSub;
use server::{ObservabilityServer, OtlpTracer, Server, ServerMetrics, load_tls_acceptor};
use storage::{PgStorage, S3Config, S3MediaStorage};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StartupOptions {
    migrate_only: bool,
    skip_migrations: bool,
}

impl StartupOptions {
    fn parse<I, S>(args: I, skip_migrations_env: Option<&str>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let migrate_only = args.into_iter().any(|arg| arg.as_ref() == "--migrate-only");
        let skip_migrations = skip_migrations_env
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        Self {
            migrate_only,
            skip_migrations,
        }
    }
}

fn main() -> Result<()> {
    // Initialize structured logging honoring OBSERVABILITY_LOG_FORMAT (compact | pretty | json)
    let log_format = std::env::var("OBSERVABILITY_LOG_FORMAT")
        .unwrap_or_else(|_| "compact".to_string())
        .trim()
        .to_ascii_lowercase();
    match log_format.as_str() {
        "pretty" => {
            tracing_subscriber::fmt().with_target(false).pretty().init();
        }
        _ => {
            tracing_subscriber::fmt()
                .with_target(false)
                .compact()
                .init();
        }
    }

    // Load and validate configuration before building the tuned Tokio runtime
    let config = Config::from_env();
    config
        .performance
        .validate()
        .map_err(|msg| anyhow::anyhow!("invalid performance configuration: {msg}"))?;
    config
        .cluster
        .validate()
        .map_err(|msg| anyhow::anyhow!("invalid cluster configuration: {msg}"))?;
    config
        .observability
        .validate()
        .map_err(|msg| anyhow::anyhow!("invalid observability configuration: {msg}"))?;

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder
        .enable_all()
        .thread_name("chat-worker")
        .max_blocking_threads(config.performance.max_blocking_threads)
        .thread_stack_size(config.performance.thread_stack_size_kb * 1024)
        .global_queue_interval(config.performance.global_queue_interval)
        .event_interval(config.performance.event_interval);
    if let Some(worker_threads) = config.performance.worker_threads {
        rt_builder.worker_threads(worker_threads);
    }
    let runtime = rt_builder
        .build()
        .context("failed to build tuned Tokio runtime")?;

    tracing::info!(
        worker_threads = ?config.performance.worker_threads,
        max_blocking_threads = config.performance.max_blocking_threads,
        global_queue_interval = config.performance.global_queue_interval,
        event_interval = config.performance.event_interval,
        max_connections = config.performance.max_connections,
        outbound_channel_capacity = config.performance.outbound_channel_capacity,
        "initialized tuned Tokio multi-thread runtime"
    );

    let skip_env = std::env::var("SKIP_MIGRATIONS").ok();
    let opts = StartupOptions::parse(std::env::args(), skip_env.as_deref());

    runtime.block_on(async_main(config, opts))
}

async fn async_main(config: Config, opts: StartupOptions) -> Result<()> {
    if opts.migrate_only {
        tracing::info!("running PostgreSQL schema migrations (--migrate-only)");
        let pg_storage = PgStorage::connect_with_config(&config.database)
            .await
            .context("failed to connect PostgreSQL storage for migration")?;
        pg_storage
            .migrate()
            .await
            .context("failed to run PostgreSQL schema migrations")?;
        tracing::info!("PostgreSQL schema migrations completed successfully");
        return Ok(());
    }
    // Create this chat node
    let mut node = NodeInfo::new(
        config.cluster.node_id.clone(),
        config.cluster.region.clone(),
        config.server.port,
    );
    if let Some(advertise_addr) = config.cluster.advertise_addr.clone() {
        node = node.with_advertise_addr(advertise_addr);
    }

    tracing::info!("Node: {:?}", node);

    // Initialize JWT authenticator
    let mut jwt_auth = JwtAuthenticator::from_secret(&config.auth.jwt_secret)?;
    if let Some(issuer) = &config.auth.jwt_issuer {
        jwt_auth = jwt_auth.with_issuer(issuer.clone());
    }
    let authenticator = Arc::new(jwt_auth);

    // Connect PostgreSQL and optionally run schema migrations
    let pg_storage = PgStorage::connect_with_config(&config.database)
        .await
        .context("failed to connect PostgreSQL storage")?;
    if opts.skip_migrations {
        tracing::info!(
            "PostgreSQL storage connected (SKIP_MIGRATIONS=true; assuming migration job ran)"
        );
    } else {
        pg_storage
            .migrate()
            .await
            .context("failed to run PostgreSQL schema migrations")?;
        tracing::info!("PostgreSQL storage connected and migrations verified");
    }

    // Initialize S3-compatible media storage configuration if credentials are provided
    let media_storage: Option<Arc<dyn storage::MediaStorage>> = if let Some(s3_config) =
        S3Config::from_media_config(&config.media)
            .context("failed to validate S3 media storage configuration")?
    {
        let client = S3MediaStorage::new(s3_config.clone())
            .context("failed to initialize S3 media storage client")?;
        tracing::info!(
            bucket = %s3_config.bucket,
            region = %s3_config.region,
            endpoint = ?s3_config.endpoint,
            "S3-compatible media storage initialized"
        );
        Some(Arc::new(client))
    } else {
        tracing::info!("S3 media storage credentials not configured; object client disabled");
        None
    };

    // Connect Redis Pub/Sub broker
    let redis_pubsub = RedisPubSub::connect(&config.redis, &node.node_id)
        .await
        .context("failed to connect Redis Pub/Sub broker")?;
    tracing::info!(
        node_id = %node.node_id,
        key_prefix = %config.redis.key_prefix,
        "Redis Pub/Sub broker connected"
    );

    // Register node in Redis Cluster Membership
    let cluster_membership =
        RedisClusterMembership::connect(&config.redis, &config.cluster, node.clone())
            .await
            .context("failed to connect cluster membership")?;
    cluster_membership
        .register_self()
        .await
        .context("failed to register node in Redis cluster membership")?;
    tracing::info!(
        node_id = %node.node_id,
        heartbeat_interval_secs = config.cluster.heartbeat_interval_secs,
        node_ttl_secs = config.cluster.node_ttl_secs,
        "Cluster membership registered"
    );

    // Validate security configuration bounds and load optional TLS termination credentials
    config
        .security
        .validate()
        .map_err(|msg| anyhow::anyhow!("invalid security configuration: {msg}"))?;
    let tls_acceptor =
        load_tls_acceptor(&config.security.tls).context("failed to initialize TLS acceptor")?;
    if tls_acceptor.is_some() {
        tracing::info!(
            handshake_timeout_secs = config.security.tls.handshake_timeout_secs,
            "TLS termination enabled for client connections"
        );
    } else {
        tracing::info!("TLS_CERT_PATH/TLS_KEY_PATH not configured; listening on plaintext TCP");
    }

    let metrics = ServerMetrics::new(
        node.node_id.clone(),
        node.region.clone(),
        &config.observability,
    );
    let tracer = if let Some(endpoint) = &config.observability.otlp_endpoint {
        tracing::info!(
            endpoint = %endpoint,
            service_name = %config.observability.service_name,
            "OpenTelemetry OTLP/HTTP span exporter enabled"
        );
        OtlpTracer::spawn_http_exporter(
            endpoint.clone(),
            config.observability.service_name.clone(),
            node.node_id.clone(),
        )
        .context("failed to initialize OTLP span exporter")?
    } else {
        OtlpTracer::noop()
    };

    let (obs_shutdown_tx, obs_shutdown_rx) = watch::channel(false);
    let obs_handle = if config.observability.enabled {
        let obs_server = ObservabilityServer::new(
            &config.observability.host,
            config.observability.port,
            metrics.clone(),
        );
        let obs_listener = obs_server
            .bind()
            .await
            .context("failed to bind observability HTTP server")?;
        Some(tokio::spawn(async move {
            if let Err(err) = obs_server
                .run_with_listener(obs_listener, obs_shutdown_rx)
                .await
            {
                tracing::warn!(error = %err, "observability HTTP server exited with error");
            }
        }))
    } else {
        None
    };

    let mut server = Server::new(config.server, node, authenticator)
        .with_storage(Arc::new(pg_storage))
        .with_pubsub(Arc::new(redis_pubsub))
        .with_cluster(Arc::new(cluster_membership))
        .with_virtual_nodes(config.cluster.virtual_nodes)
        .with_reliability_config(config.reliability.clone())
        .with_security_config(config.security.clone())
        .with_performance_config(config.performance.clone())
        .with_metrics(metrics)
        .with_tracer(tracer)
        .with_room_history_limit(config.database.room_history_limit)
        .with_auth_timeout(Duration::from_secs(config.auth.auth_timeout_secs));
    if let Some(media_storage) = media_storage {
        server = server.with_media_storage(media_storage);
    }
    if let Some(tls) = tls_acceptor {
        server = server.with_tls(tls);
    }
    let run_res = server.run().await;
    let _ = obs_shutdown_tx.send(true);
    if let Some(handle) = obs_handle {
        let _ = handle.await;
    }
    run_res?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::StartupOptions;

    #[test]
    fn startup_options_parses_migrate_only_and_skip_migrations() {
        assert_eq!(
            StartupOptions::parse(["chat-node"], None),
            StartupOptions {
                migrate_only: false,
                skip_migrations: false,
            }
        );
        assert_eq!(
            StartupOptions::parse(["chat-node", "--migrate-only"], Some("false")),
            StartupOptions {
                migrate_only: true,
                skip_migrations: false,
            }
        );
        for truthy in ["1", "true", "TRUE", " yes "] {
            assert_eq!(
                StartupOptions::parse(["chat-node"], Some(truthy)),
                StartupOptions {
                    migrate_only: false,
                    skip_migrations: true,
                }
            );
        }
        assert_eq!(
            StartupOptions::parse(["chat-node"], Some("0")),
            StartupOptions {
                migrate_only: false,
                skip_migrations: false,
            }
        );
    }
}
