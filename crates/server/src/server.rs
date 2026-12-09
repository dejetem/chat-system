use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context;
use auth::Authenticator;
use cluster::{ClusterMembership, DEFAULT_VIRTUAL_NODES, NodeInfo, RoomPartitioner};
use config::{
    ObservabilityConfig, PerformanceConfig, ReliabilityConfig, SecurityConfig, ServerConfig,
};
use protocol::{
    ErrorPayload, Frame, Message, PrivateMessagePayload, RoomMessagePayload,
    TypingIndicatorPayload, TypingTarget,
};
use pubsub::{PubSubBackend, PubSubEnvelope};
use storage::{ChatStorage, DEFAULT_HISTORY_LIMIT, MediaStorage};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::audit::{AuditEvent, AuditLogger, AuditOutcome};
use crate::connection::{Connection, ConnectionId, DEFAULT_AUTH_TIMEOUT};
use crate::error::ERR_FORBIDDEN;
use crate::metrics::ServerMetrics;
use crate::presence::PresenceManager;
use crate::proxy_protocol::read_proxy_v2_peer;
use crate::rate_limit::IpRateLimiter;
use crate::reliability::IdempotencyStore;
use crate::room::RoomManager;
use crate::session::{DirectDelivery, SessionRegistry};
use crate::telemetry::OtlpTracer;
use crate::tls::TlsAcceptorConfig;

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

struct ActiveConnectionGuard {
    counter: Arc<AtomicUsize>,
    metrics: ServerMetrics,
}

impl ActiveConnectionGuard {
    fn new(counter: Arc<AtomicUsize>, metrics: ServerMetrics) -> Self {
        let active = counter.fetch_add(1, Ordering::Relaxed) + 1;
        metrics.inc_connections_accepted();
        metrics.set_active_connections(active);
        Self { counter, metrics }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::Relaxed);
        self.metrics.inc_connections_closed();
        self.metrics.set_active_connections(prev.saturating_sub(1));
    }
}

/// Async TCP server accepting binary-protocol client connections for a chat node.
pub struct Server {
    config: ServerConfig,
    node: NodeInfo,
    authenticator: Arc<dyn Authenticator>,
    room_manager: RoomManager,
    session_registry: SessionRegistry,
    presence_manager: PresenceManager,
    room_partitioner: RoomPartitioner,
    reliability_config: ReliabilityConfig,
    security_config: SecurityConfig,
    performance_config: PerformanceConfig,
    ip_rate_limiter: IpRateLimiter,
    metrics: ServerMetrics,
    tracer: OtlpTracer,
    tls: Option<TlsAcceptorConfig>,
    idempotency_store: IdempotencyStore,
    storage: Option<Arc<dyn ChatStorage>>,
    media_storage: Option<Arc<dyn MediaStorage>>,
    pubsub: Option<Arc<dyn PubSubBackend>>,
    cluster: Option<Arc<dyn ClusterMembership>>,
    room_history_limit: usize,
    auth_timeout: Duration,
    active_connections: Arc<AtomicUsize>,
}

impl Server {
    /// Creates a new [`Server`] bound to `config`, identified by `node`, and enforcing `authenticator`.
    pub fn new(
        config: ServerConfig,
        node: NodeInfo,
        authenticator: Arc<dyn Authenticator>,
    ) -> Self {
        let session_registry = SessionRegistry::for_node(node.node_id.clone());
        let room_partitioner = RoomPartitioner::new(node.node_id.clone(), DEFAULT_VIRTUAL_NODES);
        let reliability_config = ReliabilityConfig::default();
        let security_config = SecurityConfig::default();
        let ip_rate_limiter = IpRateLimiter::new(&security_config.rate_limit);
        let metrics = ServerMetrics::new(
            node.node_id.clone(),
            node.region.clone(),
            &ObservabilityConfig::default(),
        );
        let idempotency_store = IdempotencyStore::new(reliability_config.dedup_cache_capacity);
        Self {
            config,
            node,
            authenticator,
            room_manager: RoomManager::new(),
            session_registry,
            presence_manager: PresenceManager::new(),
            room_partitioner,
            reliability_config,
            security_config,
            performance_config: PerformanceConfig::default(),
            ip_rate_limiter,
            metrics,
            tracer: OtlpTracer::noop(),
            tls: None,
            idempotency_store,
            storage: None,
            media_storage: None,
            pubsub: None,
            cluster: None,
            room_history_limit: DEFAULT_HISTORY_LIMIT,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            active_connections: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Replaces the [`RoomManager`] used by connections accepted by this server.
    pub fn with_room_manager(mut self, room_manager: RoomManager) -> Self {
        self.room_manager = room_manager;
        self
    }

    /// Returns a reference to the server's [`RoomManager`].
    pub fn room_manager(&self) -> &RoomManager {
        &self.room_manager
    }

    /// Replaces the [`SessionRegistry`] used by connections accepted by this server.
    pub fn with_session_registry(mut self, session_registry: SessionRegistry) -> Self {
        self.session_registry = session_registry;
        self
    }

    /// Returns a reference to the server's [`SessionRegistry`].
    pub fn session_registry(&self) -> &SessionRegistry {
        &self.session_registry
    }

    /// Replaces the [`PresenceManager`] used by connections accepted by this server.
    pub fn with_presence_manager(mut self, presence_manager: PresenceManager) -> Self {
        self.presence_manager = presence_manager;
        self
    }

    /// Returns a reference to the server's [`PresenceManager`].
    pub fn presence_manager(&self) -> &PresenceManager {
        &self.presence_manager
    }

    /// Attaches a persistent [`ChatStorage`] backend used by accepted connections.
    pub fn with_storage(mut self, storage: Arc<dyn ChatStorage>) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Overrides the maximum number of historical messages replayed when a client joins a room.
    pub fn with_room_history_limit(mut self, room_history_limit: usize) -> Self {
        self.room_history_limit = room_history_limit;
        self
    }

    /// Returns a reference to the attached [`ChatStorage`] backend, if configured.
    pub fn storage(&self) -> Option<&Arc<dyn ChatStorage>> {
        self.storage.as_ref()
    }

    /// Attaches a [`MediaStorage`] backend for generating presigned encrypted media URLs.
    pub fn with_media_storage(mut self, media_storage: Arc<dyn MediaStorage>) -> Self {
        self.media_storage = Some(media_storage);
        self
    }

    /// Returns a reference to the attached [`MediaStorage`] backend, if configured.
    pub fn media_storage(&self) -> Option<&Arc<dyn MediaStorage>> {
        self.media_storage.as_ref()
    }

    /// Attaches a distributed [`PubSubBackend`] used for cross-node room and direct routing.
    pub fn with_pubsub(mut self, pubsub: Arc<dyn PubSubBackend>) -> Self {
        self.pubsub = Some(pubsub);
        self
    }

    /// Returns a reference to the attached [`PubSubBackend`], if configured.
    pub fn pubsub(&self) -> Option<&Arc<dyn PubSubBackend>> {
        self.pubsub.as_ref()
    }

    /// Attaches a [`ClusterMembership`] manager for registration, heartbeats, and dead-node reaping.
    pub fn with_cluster(mut self, cluster: Arc<dyn ClusterMembership>) -> Self {
        self.cluster = Some(cluster);
        self
    }

    /// Returns a reference to the attached [`ClusterMembership`] manager, if configured.
    pub fn cluster(&self) -> Option<&Arc<dyn ClusterMembership>> {
        self.cluster.as_ref()
    }

    /// Overrides the consistent-hash virtual node count used by this server's [`RoomPartitioner`].
    pub fn with_virtual_nodes(mut self, virtual_nodes: usize) -> Self {
        self.room_partitioner = RoomPartitioner::new(self.node.node_id.clone(), virtual_nodes);
        self
    }

    /// Replaces the [`RoomPartitioner`] used for deterministic room ownership and affinity routing.
    pub fn with_room_partitioner(mut self, room_partitioner: RoomPartitioner) -> Self {
        self.room_partitioner = room_partitioner;
        self
    }

    /// Returns a reference to this server's live membership-synced [`RoomPartitioner`].
    pub fn room_partitioner(&self) -> &RoomPartitioner {
        &self.room_partitioner
    }

    /// Overrides the pre-authentication handshake timeout applied to accepted connections.
    pub fn with_auth_timeout(mut self, auth_timeout: Duration) -> Self {
        self.auth_timeout = auth_timeout;
        self
    }

    /// Overrides the delivery reliability configuration applied to accepted connections.
    pub fn with_reliability_config(mut self, config: ReliabilityConfig) -> Self {
        self.idempotency_store = IdempotencyStore::new(config.dedup_cache_capacity);
        self.reliability_config = config;
        self
    }

    /// Returns a reference to the configured [`ReliabilityConfig`].
    pub fn reliability_config(&self) -> &ReliabilityConfig {
        &self.reliability_config
    }

    /// Overrides the security configuration (rate limits, size bounds, TLS settings) for accepted connections.
    pub fn with_security_config(mut self, config: SecurityConfig) -> Self {
        self.ip_rate_limiter = IpRateLimiter::new(&config.rate_limit);
        self.security_config = config;
        self
    }

    /// Returns a reference to the configured [`SecurityConfig`].
    pub fn security_config(&self) -> &SecurityConfig {
        &self.security_config
    }

    /// Overrides the performance & backpressure configuration (connection cap, buffers, slow-consumer timeout).
    pub fn with_performance_config(mut self, config: PerformanceConfig) -> Self {
        let timeout = config.slow_consumer_timeout();
        self.room_manager.set_slow_consumer_timeout(timeout);
        self.session_registry.set_slow_consumer_timeout(timeout);
        self.performance_config = config;
        self
    }

    /// Returns a reference to the configured [`PerformanceConfig`].
    pub fn performance_config(&self) -> &PerformanceConfig {
        &self.performance_config
    }

    /// Attaches a configured TLS acceptor to terminate TLS on every accepted TCP socket.
    pub fn with_tls(mut self, tls: TlsAcceptorConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Returns `true` when TLS termination is configured on this server.
    pub fn is_tls_enabled(&self) -> bool {
        self.tls.is_some()
    }

    /// Replaces the shared [`ServerMetrics`] registry used by this server and its connections.
    pub fn with_metrics(mut self, metrics: ServerMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Returns a reference to this server's [`ServerMetrics`] registry.
    pub fn metrics(&self) -> &ServerMetrics {
        &self.metrics
    }

    /// Attaches an [`OtlpTracer`] for exporting OpenTelemetry spans.
    pub fn with_tracer(mut self, tracer: OtlpTracer) -> Self {
        self.tracer = tracer;
        self
    }

    /// Returns a reference to this server's [`OtlpTracer`].
    pub fn tracer(&self) -> &OtlpTracer {
        &self.tracer
    }

    /// Returns the number of currently active client connections.
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// Returns a shared handle to the active connection counter.
    pub fn active_connections_counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.active_connections)
    }

    /// Binds a [`TcpListener`] to the configured `host:port`.
    pub async fn bind(&self) -> anyhow::Result<TcpListener> {
        let addr = format!("{}:{}", self.config.host, self.config.port);
        TcpListener::bind(&addr)
            .await
            .with_context(|| format!("failed to bind TCP listener on {addr}"))
    }

    /// Binds the TCP listener and runs the accept loop until a shutdown signal is received.
    pub async fn run(self) -> anyhow::Result<()> {
        let listener = self.bind().await?;
        self.run_with_listener(listener, shutdown_signal()).await
    }

    /// Runs the accept loop on a pre-bound `listener` until `shutdown` resolves.
    pub async fn run_with_listener<F>(
        self,
        listener: TcpListener,
        shutdown: F,
    ) -> anyhow::Result<()>
    where
        F: Future<Output = ()>,
    {
        let local_addr = listener
            .local_addr()
            .context("failed to read local listener address")?;

        tracing::info!(
            node_id = %self.node.node_id,
            region = %self.node.region,
            listen_addr = %local_addr,
            "TCP server listening"
        );

        let (shutdown_tx, _) = watch::channel(false);
        let next_conn_id = AtomicU64::new(1);
        let mut tasks = JoinSet::new();

        let cluster_handle: Option<JoinHandle<()>> = if let Some(cluster) = &self.cluster {
            cluster.set_port(local_addr.port());
            cluster
                .register_self()
                .await
                .context("failed to register node in cluster membership")?;
            if let Ok(nodes) = cluster.discover_nodes().await {
                self.room_partitioner.sync_from_nodes(&nodes);
                self.metrics
                    .set_cluster_nodes(self.room_partitioner.active_nodes().len());
            }
            tracing::info!(
                node_id = %self.node.node_id,
                port = local_addr.port(),
                heartbeat_interval_ms = cluster.heartbeat_interval().as_millis(),
                node_ttl_ms = cluster.node_ttl().as_millis(),
                ring_nodes = self.room_partitioner.active_nodes().len(),
                "registered node in cluster membership"
            );
            Some(tokio::spawn(run_cluster_monitor(
                Arc::clone(cluster),
                self.pubsub.clone(),
                self.room_partitioner.clone(),
                self.metrics.clone(),
                Arc::clone(&self.active_connections),
                shutdown_tx.subscribe(),
            )))
        } else {
            None
        };

        let relay_handle: Option<JoinHandle<()>> = self.pubsub.as_ref().map(|pubsub| {
            let events_rx = pubsub.subscribe_events();
            let local_node_id = pubsub.node_id().to_string();
            let pubsub_backend = Arc::clone(pubsub);
            let room_manager = self.room_manager.clone();
            let session_registry = self.session_registry.clone();
            let presence_manager = self.presence_manager.clone();
            let metrics = self.metrics.clone();
            let storage = self.storage.clone();
            let relay_shutdown = shutdown_tx.subscribe();
            tokio::spawn(run_pubsub_relay(
                local_node_id,
                pubsub_backend,
                room_manager,
                session_registry,
                presence_manager,
                metrics,
                storage,
                events_rx,
                relay_shutdown,
            ))
        });

        self.metrics.set_ready(true);
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    self.metrics.set_ready(false);
                    tracing::info!(
                        node_id = %self.node.node_id,
                        active_connections = self.active_connections(),
                        "shutdown signal received; stopping accept loop"
                    );
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((mut stream, peer_addr)) => {
                            if self.active_connections() >= self.performance_config.max_connections {
                                self.metrics.inc_connections_rejected();
                                tracing::warn!(
                                    peer = %peer_addr,
                                    active_connections = self.active_connections(),
                                    max_connections = self.performance_config.max_connections,
                                    "rejecting TCP connection: max_connections reached"
                                );
                                drop(stream);
                                continue;
                            }
                            if let Err(err) = stream.set_nodelay(true) {
                                tracing::debug!(peer = %peer_addr, error = %err, "failed to set TCP_NODELAY");
                            }
                            let conn_id = ConnectionId(next_conn_id.fetch_add(1, Ordering::Relaxed));
                            let mut ctx = ConnectionSpawnContext {
                                conn_id,
                                peer_addr,
                                authenticator: Arc::clone(&self.authenticator),
                                room_manager: self.room_manager.clone(),
                                session_registry: self.session_registry.clone(),
                                presence_manager: self.presence_manager.clone(),
                                room_partitioner: self.room_partitioner.clone(),
                                reliability_config: self.reliability_config.clone(),
                                security_config: self.security_config.clone(),
                                performance_config: self.performance_config.clone(),
                                ip_rate_limiter: self.ip_rate_limiter.clone(),
                                metrics: self.metrics.clone(),
                                tracer: self.tracer.clone(),
                                idempotency_store: self.idempotency_store.clone(),
                                storage: self.storage.clone(),
                                media_storage: self.media_storage.clone(),
                                pubsub: self.pubsub.clone(),
                                room_history_limit: self.room_history_limit,
                                auth_timeout: self.auth_timeout,
                                shutdown_rx: shutdown_tx.subscribe(),
                            };
                            let guard = ActiveConnectionGuard::new(
                                Arc::clone(&self.active_connections),
                                self.metrics.clone(),
                            );
                            let tls = self.tls.clone();

                            tasks.spawn(async move {
                                let _guard = guard;
                                let audit_logger = AuditLogger::new(ctx.storage.clone());
                                if ctx.security_config.trust_proxy_protocol {
                                    match tokio::time::timeout(
                                        PROXY_HEADER_TIMEOUT,
                                        read_proxy_v2_peer(&mut stream, ctx.peer_addr),
                                    )
                                    .await
                                    {
                                        Ok(Ok(real_peer)) => {
                                            ctx.peer_addr = real_peer;
                                        }
                                        Ok(Err(err))
                                            if err.kind() == std::io::ErrorKind::UnexpectedEof =>
                                        {
                                            tracing::debug!(
                                                connection_id = %ctx.conn_id,
                                                peer = %ctx.peer_addr,
                                                "peer closed before PROXY protocol header (health probe)"
                                            );
                                            return;
                                        }
                                        Ok(Err(err)) => {
                                            tracing::warn!(
                                                connection_id = %ctx.conn_id,
                                                peer = %ctx.peer_addr,
                                                error = %err,
                                                "invalid PROXY protocol v2 header"
                                            );
                                            audit_logger
                                                .log(
                                                    AuditEvent::new(
                                                        "proxy_protocol_failed",
                                                        AuditOutcome::Failure,
                                                    )
                                                    .with_peer_addr(ctx.peer_addr.to_string())
                                                    .with_detail(err.to_string()),
                                                )
                                                .await;
                                            return;
                                        }
                                        Err(_) => {
                                            tracing::warn!(
                                                connection_id = %ctx.conn_id,
                                                peer = %ctx.peer_addr,
                                                "PROXY protocol v2 header timed out"
                                            );
                                            audit_logger
                                                .log(
                                                    AuditEvent::new(
                                                        "proxy_protocol_failed",
                                                        AuditOutcome::Failure,
                                                    )
                                                    .with_peer_addr(ctx.peer_addr.to_string())
                                                    .with_detail("proxy_header_timeout"),
                                                )
                                                .await;
                                            return;
                                        }
                                    }
                                }
                                if let Some(tls_acceptor) = tls {
                                    let tls_res = tokio::time::timeout(
                                        tls_acceptor.handshake_timeout(),
                                        tls_acceptor.accept(stream),
                                    )
                                    .await;
                                    let tls_stream = match tls_res {
                                        Ok(Ok(tls_stream)) => tls_stream,
                                        Ok(Err(err))
                                            if err.kind() == std::io::ErrorKind::UnexpectedEof =>
                                        {
                                            tracing::debug!(
                                                connection_id = %ctx.conn_id,
                                                peer = %ctx.peer_addr,
                                                "peer closed before TLS handshake completed (health probe)"
                                            );
                                            return;
                                        }
                                        Ok(Err(err)) => {
                                            ctx.metrics.inc_tls_failure();
                                            tracing::warn!(
                                                connection_id = %ctx.conn_id,
                                                peer = %ctx.peer_addr,
                                                error = %err,
                                                "TLS handshake failed"
                                            );
                                            audit_logger
                                                .log(
                                                    AuditEvent::new(
                                                        "tls_handshake_failed",
                                                        AuditOutcome::Failure,
                                                    )
                                                    .with_peer_addr(ctx.peer_addr.to_string())
                                                    .with_detail(err.to_string()),
                                                )
                                                .await;
                                            return;
                                        }
                                        Err(_) => {
                                            ctx.metrics.inc_tls_failure();
                                            tracing::warn!(
                                                connection_id = %ctx.conn_id,
                                                peer = %ctx.peer_addr,
                                                timeout_ms = tls_acceptor.handshake_timeout().as_millis(),
                                                "TLS handshake timed out"
                                            );
                                            audit_logger
                                                .log(
                                                    AuditEvent::new(
                                                        "tls_handshake_failed",
                                                        AuditOutcome::Failure,
                                                    )
                                                    .with_peer_addr(ctx.peer_addr.to_string())
                                                    .with_detail("tls_handshake_timeout"),
                                                )
                                                .await;
                                            return;
                                        }
                                    };
                                    let (tls_reader, tls_writer) = tokio::io::split(tls_stream);
                                    run_connection_task(ctx, tls_reader, tls_writer).await;
                                } else {
                                    let (reader, writer) = stream.into_split();
                                    run_connection_task(ctx, reader, writer).await;
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to accept TCP connection");
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        }
                    }
                }
                Some(join_res) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(join_err) = join_res
                        && join_err.is_panic()
                    {
                        tracing::error!(error = %join_err, "connection task panicked");
                    }
                }
            }
        }

        drop(listener);
        let _ = shutdown_tx.send(true);

        let drain_result = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
            while let Some(join_res) = tasks.join_next().await {
                if let Err(join_err) = join_res
                    && join_err.is_panic()
                {
                    tracing::error!(error = %join_err, "connection task panicked during shutdown");
                }
            }
        })
        .await;

        if drain_result.is_err() {
            tracing::warn!(
                remaining = tasks.len(),
                "shutdown drain timed out; aborting remaining connections"
            );
            tasks.shutdown().await;
        }

        if let Some(handle) = cluster_handle
            && let Err(err) = handle.await
        {
            tracing::warn!(error = %err, "cluster monitor task ended unexpectedly");
        }
        if let Some(handle) = relay_handle
            && let Err(err) = handle.await
        {
            tracing::warn!(error = %err, "Pub/Sub relay task ended unexpectedly");
        }
        if let Some(cluster) = &self.cluster
            && let Err(err) = cluster.deregister_self().await
        {
            tracing::warn!(node_id = %self.node.node_id, error = %err, "failed to deregister node from cluster cleanly");
        }
        if let Some(pubsub) = &self.pubsub
            && let Err(err) = pubsub.shutdown().await
        {
            tracing::warn!(node_id = %self.node.node_id, error = %err, "failed to shut down Pub/Sub backend cleanly");
        }

        tracing::info!(node_id = %self.node.node_id, "TCP server shut down cleanly");
        Ok(())
    }
}

async fn run_cluster_monitor(
    cluster: Arc<dyn ClusterMembership>,
    pubsub: Option<Arc<dyn PubSubBackend>>,
    room_partitioner: RoomPartitioner,
    metrics: ServerMetrics,
    active_connections: Arc<AtomicUsize>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if *shutdown_rx.borrow() {
        return;
    }

    reap_and_cleanup(&cluster, pubsub.as_ref(), &room_partitioner, &metrics).await;

    let mut interval = tokio::time::interval(cluster.heartbeat_interval());
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;

    loop {
        tokio::select! {
            changed_res = shutdown_rx.changed() => {
                match changed_res {
                    Ok(()) if *shutdown_rx.borrow() => break,
                    Ok(()) => {}
                    Err(_) => break,
                }
            }
            _ = interval.tick() => {
                let count = active_connections.load(Ordering::Relaxed);
                if let Err(err) = cluster.refresh_heartbeat(count).await {
                    tracing::warn!(
                        node_id = %cluster.local_node().node_id,
                        error = %err,
                        "cluster heartbeat refresh failed"
                    );
                }
                reap_and_cleanup(&cluster, pubsub.as_ref(), &room_partitioner, &metrics).await;
            }
        }
    }
}

async fn reap_and_cleanup(
    cluster: &Arc<dyn ClusterMembership>,
    pubsub: Option<&Arc<dyn PubSubBackend>>,
    room_partitioner: &RoomPartitioner,
    metrics: &ServerMetrics,
) {
    match cluster.reap_expired_nodes().await {
        Ok(expired_nodes) => {
            for dead_node_id in expired_nodes {
                tracing::warn!(
                    dead_node_id = %dead_node_id,
                    reaper_node_id = %cluster.local_node().node_id,
                    "detected expired cluster node"
                );
                if let Some(pubsub) = pubsub {
                    match pubsub.cleanup_dead_node(&dead_node_id).await {
                        Ok(cleaned_sessions) => {
                            tracing::info!(
                                dead_node_id = %dead_node_id,
                                cleaned_sessions,
                                "cleaned up session routing state for expired cluster node"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                dead_node_id = %dead_node_id,
                                error = %err,
                                "failed to clean up session routing state for expired cluster node"
                            );
                        }
                    }
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                node_id = %cluster.local_node().node_id,
                error = %err,
                "cluster dead-node reaper check failed"
            );
        }
    }

    match cluster.discover_nodes().await {
        Ok(nodes) => {
            room_partitioner.sync_from_nodes(&nodes);
            metrics.set_cluster_nodes(room_partitioner.active_nodes().len());
        }
        Err(err) => {
            tracing::warn!(
                node_id = %cluster.local_node().node_id,
                error = %err,
                "failed to refresh consistent hash ring from cluster membership"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_pubsub_relay(
    local_node_id: String,
    pubsub: Arc<dyn PubSubBackend>,
    room_manager: RoomManager,
    session_registry: SessionRegistry,
    presence_manager: PresenceManager,
    metrics: ServerMetrics,
    storage: Option<Arc<dyn ChatStorage>>,
    mut events_rx: broadcast::Receiver<PubSubEnvelope>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed_res = shutdown_rx.changed() => {
                match changed_res {
                    Ok(()) if *shutdown_rx.borrow() => break,
                    Ok(()) => {}
                    Err(_) => break,
                }
            }
            recv_res = events_rx.recv() => {
                match recv_res {
                    Ok(PubSubEnvelope::RoomBroadcast {
                        origin_node_id,
                        room_id,
                        message_id,
                        message,
                        ..
                    }) => {
                        if origin_node_id == local_node_id {
                            continue;
                        }
                        let frame = Frame::new(Message::RoomMessage(
                            RoomMessagePayload::new(room_id, message).with_message_id(message_id),
                        ));
                        let outcome = room_manager.broadcast(room_id, frame, None).await;
                        if outcome.dropped_full > 0 {
                            metrics.add_backpressure_dropped(outcome.dropped_full);
                        }
                    }
                    Ok(PubSubEnvelope::DirectMessage {
                        target_node_id,
                        recipient_username,
                        message_id,
                        message,
                        ..
                    }) => {
                        if target_node_id != local_node_id {
                            continue;
                        }
                        let mut payload =
                            PrivateMessagePayload::new(recipient_username.clone(), message);
                        if let Some(id) = message_id {
                            payload = payload.with_message_id(id);
                        }
                        let frame = Frame::new(Message::PrivateMessage(payload));
                        let delivery = session_registry
                            .send_to_user(&recipient_username, frame, None)
                            .await;
                        let delivered = match delivery {
                            DirectDelivery::DeliveredLocal {
                                delivered,
                                dropped_full,
                                ..
                            } => {
                                if dropped_full > 0 {
                                    metrics.add_backpressure_dropped(dropped_full);
                                }
                                delivered
                            }
                            DirectDelivery::RecipientNotLocal => 0,
                        };
                        if delivered == 0
                            && let (Some(storage), Some(msg_id)) = (&storage, message_id)
                            && let Err(err) = storage
                                .enqueue_offline_message(&recipient_username, msg_id)
                                .await
                        {
                            tracing::warn!(
                                node_id = %local_node_id,
                                %recipient_username,
                                message_id = msg_id,
                                error = %err,
                                "failed to enqueue undelivered relayed direct message offline"
                            );
                        }
                    }
                    Ok(PubSubEnvelope::PresenceUpdate {
                        username,
                        online,
                        node_id,
                        ..
                    }) => {
                        presence_manager
                            .broadcast_update(&username, online, node_id.as_deref().unwrap_or(""))
                            .await;
                    }
                    Ok(PubSubEnvelope::TypingIndicator {
                        origin_node_id,
                        username,
                        room_id,
                        recipient_username,
                        target_node_id,
                        is_typing,
                    }) => {
                        if let Some(room_id) = room_id {
                            if origin_node_id == local_node_id {
                                continue;
                            }
                            let frame = Frame::new(Message::TypingIndicator(TypingIndicatorPayload {
                                username,
                                target: TypingTarget::Room(room_id),
                                is_typing,
                            }));
                            let outcome = room_manager.broadcast(room_id, frame, None).await;
                            if outcome.dropped_full > 0 {
                                metrics.add_backpressure_dropped(outcome.dropped_full);
                            }
                        } else if let (Some(recipient), Some(target_node)) =
                            (recipient_username, target_node_id)
                        {
                            if target_node != local_node_id {
                                continue;
                            }
                            let frame = Frame::new(Message::TypingIndicator(TypingIndicatorPayload {
                                username,
                                target: TypingTarget::Direct(recipient.clone()),
                                is_typing,
                            }));
                            if let DirectDelivery::DeliveredLocal { dropped_full, .. } =
                                session_registry
                                    .send_to_user(&recipient, frame, None)
                                    .await
                                && dropped_full > 0
                            {
                                metrics.add_backpressure_dropped(dropped_full);
                            }
                        }
                    }
                    Ok(PubSubEnvelope::AdminControl {
                        target_node_id,
                        actor_username,
                        target_username,
                        kick_room_id,
                        reason,
                        ..
                    }) => {
                        if target_node_id != local_node_id {
                            continue;
                        }
                        if let Some(room_id) = kick_room_id {
                            for handle in session_registry.handles_for_user(&target_username) {
                                if room_manager.leave_room(room_id, handle.id()) {
                                    if let Err(err) = pubsub.unsubscribe_room(room_id).await {
                                        tracing::warn!(
                                            node_id = %local_node_id,
                                            room_id,
                                            error = %err,
                                            "failed to unsubscribe room from Pub/Sub after cross-node kick"
                                        );
                                    }
                                    let _ = handle.try_send(Frame::new(Message::Error(ErrorPayload {
                                        code: ERR_FORBIDDEN,
                                        message: format!(
                                            "kicked from room {room_id} by {actor_username}"
                                        ),
                                    })));
                                }
                            }
                        } else {
                            let disconnect_reason =
                                reason.unwrap_or_else(|| "account banned".to_string());
                            for handle in session_registry.handles_for_user(&target_username) {
                                handle.force_disconnect(disconnect_reason.clone());
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            node_id = %local_node_id,
                            skipped,
                            "inbound Pub/Sub relay lagged and skipped envelopes"
                        );
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

struct ConnectionSpawnContext {
    conn_id: ConnectionId,
    peer_addr: SocketAddr,
    authenticator: Arc<dyn Authenticator>,
    room_manager: RoomManager,
    session_registry: SessionRegistry,
    presence_manager: PresenceManager,
    room_partitioner: RoomPartitioner,
    reliability_config: ReliabilityConfig,
    security_config: SecurityConfig,
    performance_config: PerformanceConfig,
    ip_rate_limiter: IpRateLimiter,
    metrics: ServerMetrics,
    tracer: OtlpTracer,
    idempotency_store: IdempotencyStore,
    storage: Option<Arc<dyn ChatStorage>>,
    media_storage: Option<Arc<dyn MediaStorage>>,
    pubsub: Option<Arc<dyn PubSubBackend>>,
    room_history_limit: usize,
    auth_timeout: Duration,
    shutdown_rx: watch::Receiver<bool>,
}

async fn run_connection_task<R, W>(ctx: ConnectionSpawnContext, reader: R, writer: W)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let conn_id = ctx.conn_id;
    let peer_addr = ctx.peer_addr;
    let mut conn = Connection::with_buffers(
        conn_id,
        peer_addr,
        reader,
        writer,
        ctx.authenticator,
        ctx.room_manager,
        ctx.session_registry,
        ctx.performance_config.outbound_channel_capacity,
        ctx.performance_config.socket_read_buf_bytes,
    )
    .with_presence_manager(ctx.presence_manager)
    .with_room_partitioner(ctx.room_partitioner)
    .with_reliability_config(ctx.reliability_config)
    .with_security_config(ctx.security_config)
    .with_ip_rate_limiter(ctx.ip_rate_limiter)
    .with_metrics(ctx.metrics)
    .with_tracer(ctx.tracer)
    .with_idempotency_store(ctx.idempotency_store)
    .with_auth_timeout(ctx.auth_timeout)
    .with_room_history_limit(ctx.room_history_limit);
    if let Some(storage) = ctx.storage {
        conn = conn.with_storage(storage);
    }
    if let Some(media_storage) = ctx.media_storage {
        conn = conn.with_media_storage(media_storage);
    }
    if let Some(pubsub) = ctx.pubsub {
        conn = conn.with_pubsub(pubsub);
    }
    if let Err(err) = conn.run(ctx.shutdown_rx).await {
        tracing::debug!(
            connection_id = %conn_id,
            peer = %peer_addr,
            error = %err,
            "connection closed with error"
        );
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(err) = res {
                    tracing::warn!(error = %err, "failed to listen for ctrl_c");
                }
            }
            _ = sigterm.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to listen for ctrl_c");
        }
    }
}
