use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context;
use auth::Authenticator;
use cluster::{ClusterMembership, NodeInfo};
use config::{ReliabilityConfig, ServerConfig};
use protocol::{
    Frame, Message, PrivateMessagePayload, RoomMessagePayload, TypingIndicatorPayload, TypingTarget,
};
use pubsub::{PubSubBackend, PubSubEnvelope};
use storage::{ChatStorage, DEFAULT_HISTORY_LIMIT};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::connection::{Connection, ConnectionId, DEFAULT_AUTH_TIMEOUT};
use crate::presence::PresenceManager;
use crate::reliability::IdempotencyStore;
use crate::room::RoomManager;
use crate::session::{DirectDelivery, SessionRegistry};

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

struct ActiveConnectionGuard(Arc<AtomicUsize>);

impl ActiveConnectionGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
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
    reliability_config: ReliabilityConfig,
    idempotency_store: IdempotencyStore,
    storage: Option<Arc<dyn ChatStorage>>,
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
        let reliability_config = ReliabilityConfig::default();
        let idempotency_store = IdempotencyStore::new(reliability_config.dedup_cache_capacity);
        Self {
            config,
            node,
            authenticator,
            room_manager: RoomManager::new(),
            session_registry,
            presence_manager: PresenceManager::new(),
            reliability_config,
            idempotency_store,
            storage: None,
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
            tracing::info!(
                node_id = %self.node.node_id,
                port = local_addr.port(),
                heartbeat_interval_ms = cluster.heartbeat_interval().as_millis(),
                node_ttl_ms = cluster.node_ttl().as_millis(),
                "registered node in cluster membership"
            );
            Some(tokio::spawn(run_cluster_monitor(
                Arc::clone(cluster),
                self.pubsub.clone(),
                Arc::clone(&self.active_connections),
                shutdown_tx.subscribe(),
            )))
        } else {
            None
        };

        let relay_handle: Option<JoinHandle<()>> = self.pubsub.as_ref().map(|pubsub| {
            let events_rx = pubsub.subscribe_events();
            let local_node_id = pubsub.node_id().to_string();
            let room_manager = self.room_manager.clone();
            let session_registry = self.session_registry.clone();
            let presence_manager = self.presence_manager.clone();
            let storage = self.storage.clone();
            let relay_shutdown = shutdown_tx.subscribe();
            tokio::spawn(run_pubsub_relay(
                local_node_id,
                room_manager,
                session_registry,
                presence_manager,
                storage,
                events_rx,
                relay_shutdown,
            ))
        });

        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!(
                        node_id = %self.node.node_id,
                        active_connections = self.active_connections(),
                        "shutdown signal received; stopping accept loop"
                    );
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            if let Err(err) = stream.set_nodelay(true) {
                                tracing::debug!(peer = %peer_addr, error = %err, "failed to set TCP_NODELAY");
                            }
                            let (reader, writer) = stream.into_split();
                            let conn_id = ConnectionId(next_conn_id.fetch_add(1, Ordering::Relaxed));
                            let conn_shutdown = shutdown_tx.subscribe();
                            let guard = ActiveConnectionGuard::new(Arc::clone(&self.active_connections));
                            let authenticator = Arc::clone(&self.authenticator);
                            let room_manager = self.room_manager.clone();
                            let session_registry = self.session_registry.clone();
                            let presence_manager = self.presence_manager.clone();
                            let reliability_config = self.reliability_config.clone();
                            let idempotency_store = self.idempotency_store.clone();
                            let storage = self.storage.clone();
                            let pubsub = self.pubsub.clone();
                            let room_history_limit = self.room_history_limit;
                            let auth_timeout = self.auth_timeout;

                            tasks.spawn(async move {
                                let _guard = guard;
                                let mut conn = Connection::new(
                                    conn_id,
                                    peer_addr,
                                    reader,
                                    writer,
                                    authenticator,
                                    room_manager,
                                    session_registry,
                                )
                                .with_presence_manager(presence_manager)
                                .with_reliability_config(reliability_config)
                                .with_idempotency_store(idempotency_store)
                                .with_auth_timeout(auth_timeout)
                                .with_room_history_limit(room_history_limit);
                                if let Some(storage) = storage {
                                    conn = conn.with_storage(storage);
                                }
                                if let Some(pubsub) = pubsub {
                                    conn = conn.with_pubsub(pubsub);
                                }
                                if let Err(err) = conn.run(conn_shutdown).await {
                                    tracing::debug!(
                                        connection_id = %conn_id,
                                        peer = %peer_addr,
                                        error = %err,
                                        "connection closed with error"
                                    );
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
    active_connections: Arc<AtomicUsize>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if *shutdown_rx.borrow() {
        return;
    }

    reap_and_cleanup(&cluster, pubsub.as_ref()).await;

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
                reap_and_cleanup(&cluster, pubsub.as_ref()).await;
            }
        }
    }
}

async fn reap_and_cleanup(
    cluster: &Arc<dyn ClusterMembership>,
    pubsub: Option<&Arc<dyn PubSubBackend>>,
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
}

async fn run_pubsub_relay(
    local_node_id: String,
    room_manager: RoomManager,
    session_registry: SessionRegistry,
    presence_manager: PresenceManager,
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
                        room_manager.broadcast(room_id, frame, None).await;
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
                            DirectDelivery::DeliveredLocal { delivered, .. } => delivered,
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
                            room_manager.broadcast(room_id, frame, None).await;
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
                            session_registry
                                .send_to_user(&recipient, frame, None)
                                .await;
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
