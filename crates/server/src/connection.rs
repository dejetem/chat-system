use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use auth::{AuthenticatedUser, Authenticator, Role};
use cluster::RoomPartitioner;
use config::{ReliabilityConfig, SecurityConfig};
use protocol::{
    AckPayload, AdminCommand, AuthFailedPayload, AuthOkPayload, ErrorPayload, Frame,
    MediaOperation, MediaResponsePayload, Message, PongPayload, PresenceUpdatePayload,
    PrivateMessagePayload, ProtocolError, ReadReceiptPayload, RoomMessagePayload,
    TypingIndicatorPayload, TypingTarget,
};
use pubsub::{PubSubBackend, PubSubEnvelope, PubSubError};
use storage::{
    ChatStorage, DEFAULT_HISTORY_LIMIT, MAX_IDENTIFIER_LEN, MediaRef, MediaStorage,
    NewPrivateMessage, NewRoomMessage, StorageError,
    validate_optional_client_msg_id as validate_client_msg_id_storage, validate_optional_detail,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::error::{SendError, TrySendError};
use tokio::sync::{mpsc, watch};

use crate::audit::{AuditEvent, AuditLogger, AuditOutcome};
use crate::error::{
    ConnectionError, ERR_BAD_REQUEST, ERR_FORBIDDEN, ERR_INTERNAL_ERROR, ERR_NOT_FOUND,
    ERR_PAYLOAD_TOO_LARGE, ERR_PROTOCOL_ERROR, ERR_TOO_MANY_REQUESTS, ERR_UNAUTHORIZED,
};
use crate::framed::{FrameReader, FrameWriter};
use crate::metrics::ServerMetrics;
use crate::presence::PresenceManager;
use crate::rate_limit::{ConnectionRateLimiter, IpRateLimiter};
use crate::reliability::{DeliveryKind, DeliveryTracker, IdempotencyStore};
use crate::room::RoomManager;
use crate::session::{DirectDelivery, SessionRegistry};
use crate::telemetry::OtlpTracer;

const OUTBOUND_CHANNEL_CAPACITY: usize = 256;
const RATE_LIMIT_AUDIT_COOLDOWN: Duration = Duration::from_secs(5);
const DEFAULT_MEDIA_PRESIGN_TTL_SECS: u64 = 900;

/// Default deadline for a newly accepted connection to complete authentication.
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// Unique per-node identifier assigned to an accepted client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionId(pub u64);

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Lifecycle authentication state of a client connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    /// Connection has not yet completed authentication.
    Unauthenticated,
    /// Connection authenticated as the verified user.
    Authenticated(AuthenticatedUser),
}

impl ConnectionState {
    /// Returns `true` if the connection has completed authentication.
    pub fn is_authenticated(&self) -> bool {
        matches!(self, ConnectionState::Authenticated(_))
    }

    /// Returns the authenticated user identity, if authenticated.
    pub fn user(&self) -> Option<&AuthenticatedUser> {
        match self {
            ConnectionState::Unauthenticated => None,
            ConnectionState::Authenticated(user) => Some(user),
        }
    }

    /// Returns the authenticated username, if authenticated.
    pub fn username(&self) -> Option<&str> {
        self.user().map(|user| user.username.as_str())
    }
}

/// Clonable handle for pushing outbound frames to a running connection task.
#[derive(Debug, Clone)]
pub struct ConnectionHandle {
    id: ConnectionId,
    peer_addr: SocketAddr,
    outbound_tx: mpsc::Sender<Frame>,
    disconnect_tx: watch::Sender<Option<String>>,
}

impl ConnectionHandle {
    #[cfg(test)]
    pub(crate) fn new_for_test(
        id: ConnectionId,
        peer_addr: SocketAddr,
        capacity: usize,
    ) -> (Self, mpsc::Receiver<Frame>) {
        let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
        let (disconnect_tx, _disconnect_rx) = watch::channel(None);
        let handle = Self {
            id,
            peer_addr,
            outbound_tx,
            disconnect_tx,
        };
        (handle, outbound_rx)
    }

    /// Returns the connection identifier.
    pub fn id(&self) -> ConnectionId {
        self.id
    }

    /// Returns the remote socket address of the peer.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Signals the owning connection task to emit an error frame and close immediately.
    pub fn force_disconnect(&self, reason: impl Into<String>) {
        let _ = self.disconnect_tx.send(Some(reason.into()));
    }

    /// Attempts to enqueue `frame` without waiting for queue capacity.
    pub fn try_send(&self, frame: Frame) -> Result<(), TrySendError<Frame>> {
        self.outbound_tx.try_send(frame)
    }

    /// Returns `true` if the owning connection's outbound receiver has been closed.
    pub fn is_closed(&self) -> bool {
        self.outbound_tx.is_closed()
    }

    /// Enqueues an outbound [`Frame`] to be written to the connection stream.
    pub async fn send(&self, frame: Frame) -> Result<(), SendError<Frame>> {
        self.outbound_tx.send(frame).await
    }
}

/// Owns the framed reader, writer, state machine, and outbound queue for a single TCP connection.
pub struct Connection<R, W> {
    id: ConnectionId,
    peer_addr: SocketAddr,
    state: ConnectionState,
    reader: FrameReader<R>,
    writer: FrameWriter<W>,
    outbound_rx: mpsc::Receiver<Frame>,
    disconnect_rx: watch::Receiver<Option<String>>,
    // Retained internally so `outbound_rx.recv()` suspends even before external registries clone a handle.
    handle: ConnectionHandle,
    authenticator: Arc<dyn Authenticator>,
    room_manager: RoomManager,
    session_registry: SessionRegistry,
    presence_manager: PresenceManager,
    room_partitioner: Option<RoomPartitioner>,
    delivery_tracker: DeliveryTracker,
    idempotency_store: IdempotencyStore,
    security_config: SecurityConfig,
    rate_limiter: ConnectionRateLimiter,
    ip_rate_limiter: Option<IpRateLimiter>,
    last_rate_limit_audit: Option<tokio::time::Instant>,
    audit_logger: AuditLogger,
    metrics: ServerMetrics,
    tracer: OtlpTracer,
    frame_had_error: bool,
    storage: Option<Arc<dyn ChatStorage>>,
    media_storage: Option<Arc<dyn MediaStorage>>,
    pubsub: Option<Arc<dyn PubSubBackend>>,
    room_history_limit: usize,
    auth_timeout: Duration,
}

impl<R, W> Drop for Connection<R, W> {
    fn drop(&mut self) {
        self.room_manager.remove_connection(self.id);
        self.presence_manager.remove_connection(self.id);
        self.session_registry.remove_connection(self.id);
    }
}

impl<R, W> Connection<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    /// Creates a new unauthenticated [`Connection`] over split async reader/writer halves.
    pub fn new(
        id: ConnectionId,
        peer_addr: SocketAddr,
        reader: R,
        writer: W,
        authenticator: Arc<dyn Authenticator>,
        room_manager: RoomManager,
        session_registry: SessionRegistry,
    ) -> Self {
        Self::with_buffers(
            id,
            peer_addr,
            reader,
            writer,
            authenticator,
            room_manager,
            session_registry,
            OUTBOUND_CHANNEL_CAPACITY,
            4096,
        )
    }

    /// Creates a new [`Connection`] with explicit outbound backpressure queue depth and read buffer size.
    #[allow(clippy::too_many_arguments)]
    pub fn with_buffers(
        id: ConnectionId,
        peer_addr: SocketAddr,
        reader: R,
        writer: W,
        authenticator: Arc<dyn Authenticator>,
        room_manager: RoomManager,
        session_registry: SessionRegistry,
        outbound_capacity: usize,
        read_buf_capacity: usize,
    ) -> Self {
        let (outbound_tx, outbound_rx) = mpsc::channel(outbound_capacity.max(1));
        let (disconnect_tx, disconnect_rx) = watch::channel(None);
        let handle = ConnectionHandle {
            id,
            peer_addr,
            outbound_tx,
            disconnect_tx,
        };
        let security_config = SecurityConfig::default();
        let rate_limiter =
            ConnectionRateLimiter::new(&security_config.rate_limit, tokio::time::Instant::now());

        Self {
            id,
            peer_addr,
            state: ConnectionState::Unauthenticated,
            reader: FrameReader::with_capacity_and_max_frame_size(
                reader,
                read_buf_capacity,
                security_config.max_frame_bytes,
            ),
            writer: FrameWriter::new(writer),
            outbound_rx,
            disconnect_rx,
            handle,
            authenticator,
            room_manager,
            session_registry,
            presence_manager: PresenceManager::new(),
            room_partitioner: None,
            delivery_tracker: DeliveryTracker::default(),
            idempotency_store: IdempotencyStore::default(),
            security_config,
            rate_limiter,
            ip_rate_limiter: None,
            last_rate_limit_audit: None,
            audit_logger: AuditLogger::new(None),
            metrics: ServerMetrics::default(),
            tracer: OtlpTracer::noop(),
            frame_had_error: false,
            storage: None,
            media_storage: None,
            pubsub: None,
            room_history_limit: DEFAULT_HISTORY_LIMIT,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
        }
    }

    /// Overrides the pre-authentication handshake timeout for this connection.
    pub fn with_auth_timeout(mut self, auth_timeout: Duration) -> Self {
        self.auth_timeout = auth_timeout;
        self
    }

    /// Attaches a shared [`PresenceManager`] for tracking presence subscriptions on this node.
    pub fn with_presence_manager(mut self, presence_manager: PresenceManager) -> Self {
        self.presence_manager = presence_manager;
        self
    }

    /// Attaches a shared membership-synced [`RoomPartitioner`] for room-affinity diagnostics.
    pub fn with_room_partitioner(mut self, room_partitioner: RoomPartitioner) -> Self {
        self.room_partitioner = Some(room_partitioner);
        self
    }

    /// Configures per-connection delivery retry, backoff, and acknowledgement bounds.
    pub fn with_reliability_config(mut self, config: ReliabilityConfig) -> Self {
        self.delivery_tracker = DeliveryTracker::new(&config);
        self
    }

    /// Configures per-connection security bounds and rate limits.
    pub fn with_security_config(mut self, config: SecurityConfig) -> Self {
        self.reader.set_max_frame_size(config.max_frame_bytes);
        self.rate_limiter =
            ConnectionRateLimiter::new(&config.rate_limit, tokio::time::Instant::now());
        self.security_config = config;
        self
    }

    /// Attaches a shared node-level IP rate limiter for cross-connection authentication throttling.
    pub fn with_ip_rate_limiter(mut self, ip_rate_limiter: IpRateLimiter) -> Self {
        self.ip_rate_limiter = Some(ip_rate_limiter);
        self
    }

    /// Attaches shared node-level Prometheus metrics and error-rate alerting.
    pub fn with_metrics(mut self, metrics: ServerMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Attaches an optional OpenTelemetry OTLP tracer for distributed span export.
    pub fn with_tracer(mut self, tracer: OtlpTracer) -> Self {
        self.tracer = tracer;
        self
    }

    /// Attaches a shared [`IdempotencyStore`] used when persistent storage is not configured.
    pub fn with_idempotency_store(mut self, idempotency_store: IdempotencyStore) -> Self {
        self.idempotency_store = idempotency_store;
        self
    }

    /// Attaches a persistent [`ChatStorage`] backend to this connection.
    pub fn with_storage(mut self, storage: Arc<dyn ChatStorage>) -> Self {
        self.audit_logger = AuditLogger::new(Some(Arc::clone(&storage)));
        self.storage = Some(storage);
        self
    }

    /// Attaches a [`MediaStorage`] backend for generating presigned encrypted media upload/download URLs.
    pub fn with_media_storage(mut self, media_storage: Arc<dyn MediaStorage>) -> Self {
        self.media_storage = Some(media_storage);
        self
    }

    /// Attaches a distributed [`PubSubBackend`] to this connection.
    pub fn with_pubsub(mut self, pubsub: Arc<dyn PubSubBackend>) -> Self {
        self.pubsub = Some(pubsub);
        self
    }

    /// Overrides the maximum number of historical messages replayed on `JoinRoom`.
    pub fn with_room_history_limit(mut self, room_history_limit: usize) -> Self {
        self.room_history_limit = room_history_limit;
        self
    }

    /// Returns a clonable [`ConnectionHandle`] for delivering outbound frames.
    pub fn handle(&self) -> ConnectionHandle {
        self.handle.clone()
    }

    /// Returns the current [`ConnectionState`].
    pub fn state(&self) -> &ConnectionState {
        &self.state
    }

    /// Runs the connection event loop until the peer disconnects, errors, or shutdown is signaled.
    pub async fn run(&mut self, shutdown_rx: watch::Receiver<bool>) -> Result<(), ConnectionError> {
        let result = self.run_loop(shutdown_rx).await;
        let left_rooms = self.room_manager.remove_connection_rooms(self.id);
        let watched_users = self.presence_manager.remove_connection_targets(self.id);
        let session_removed = self.session_registry.remove_connection(self.id);

        if let Some(pubsub) = self.pubsub.clone() {
            for room_id in &left_rooms {
                if let Err(err) = pubsub.unsubscribe_room(*room_id).await {
                    tracing::warn!(
                        connection_id = %self.id,
                        room_id,
                        error = %err,
                        "failed to unsubscribe room from Pub/Sub on disconnect"
                    );
                }
            }
            for target in &watched_users {
                if let Err(err) = pubsub.unsubscribe_presence(target).await {
                    tracing::warn!(
                        connection_id = %self.id,
                        %target,
                        error = %err,
                        "failed to unsubscribe presence from Pub/Sub on disconnect"
                    );
                }
            }
            if let Some(unreg) = &session_removed
                && let Err(err) = pubsub.unregister_user_session(&unreg.username).await
            {
                tracing::warn!(
                    connection_id = %self.id,
                    username = %unreg.username,
                    error = %err,
                    "failed to unregister user session from Pub/Sub on disconnect"
                );
            }
        } else if let Some(unreg) = &session_removed
            && unreg.remaining_local_sessions == 0
        {
            self.presence_manager
                .broadcast_update(&unreg.username, false, "")
                .await;
        }

        let unacked_private = self.delivery_tracker.drain_unacked_private();
        if let (Some(storage), Some(username)) = (&self.storage, self.state.username()) {
            for msg_id in unacked_private {
                if let Err(err) = storage.enqueue_offline_message(username, msg_id).await {
                    tracing::warn!(
                        connection_id = %self.id,
                        %username,
                        message_id = msg_id,
                        error = %err,
                        "failed to re-queue unacked private message on disconnect"
                    );
                }
            }
        }

        if !left_rooms.is_empty() {
            tracing::debug!(
                connection_id = %self.id,
                peer = %self.peer_addr,
                rooms_cleaned = left_rooms.len(),
                "cleaned up room subscriptions on disconnect"
            );
        }
        if let Some(unreg) = session_removed {
            tracing::debug!(
                connection_id = %self.id,
                peer = %self.peer_addr,
                username = %unreg.username,
                remaining_sessions = unreg.remaining_local_sessions,
                "unregistered session on disconnect"
            );
        }
        result
    }

    async fn run_loop(
        &mut self,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ConnectionError> {
        if *shutdown_rx.borrow() {
            return Ok(());
        }

        tracing::info!(connection_id = %self.id, peer = %self.peer_addr, "client connected");

        // Compute the handshake deadline once so pre-auth keepalive pings cannot extend it.
        let auth_deadline = tokio::time::Instant::now() + self.auth_timeout;

        loop {
            let next_retry = self.delivery_tracker.next_deadline();
            let retry_sleep = async {
                if let Some(deadline) = next_retry {
                    tokio::time::sleep_until(deadline).await;
                }
            };

            tokio::select! {
                changed_res = shutdown_rx.changed() => {
                    match changed_res {
                        Ok(()) if *shutdown_rx.borrow() => {
                            tracing::debug!(
                                connection_id = %self.id,
                                peer = %self.peer_addr,
                                "connection closing on server shutdown"
                            );
                            break;
                        }
                        Ok(()) => {}
                        Err(_) => break,
                    }
                }
                changed = self.disconnect_rx.changed() => {
                    let reason = if changed.is_ok() {
                        self.disconnect_rx.borrow().clone()
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        tracing::warn!(
                            connection_id = %self.id,
                            peer = %self.peer_addr,
                            username = ?self.state.username(),
                            %reason,
                            "forcing connection disconnect"
                        );
                        let _ = self.send_error(ERR_FORBIDDEN, reason).await;
                        break;
                    }
                }
                _ = tokio::time::sleep_until(auth_deadline), if !self.state.is_authenticated() => {
                    tracing::warn!(
                        connection_id = %self.id,
                        peer = %self.peer_addr,
                        timeout_ms = self.auth_timeout.as_millis(),
                        "closing unauthenticated connection after auth timeout"
                    );
                    self.audit_logger
                        .log(
                            AuditEvent::new("auth_failed", AuditOutcome::Failure)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("auth_timeout"),
                        )
                        .await;
                    let _ = self.send_message(Message::AuthFailed(AuthFailedPayload)).await;
                    break;
                }
                _ = retry_sleep, if next_retry.is_some() => {
                    self.handle_retry_timer().await?;
                }
                Some(frame) = self.outbound_rx.recv() => {
                    self.deliver_outbound_frame(frame).await?;
                }
                read_res = self.reader.read_frame() => {
                    match read_res {
                        Ok(None) => {
                            tracing::info!(
                                connection_id = %self.id,
                                peer = %self.peer_addr,
                                "client disconnected"
                            );
                            break;
                        }
                        Ok(Some(frame)) => {
                            let started = std::time::Instant::now();
                            self.frame_had_error = false;
                            let span = if self.tracer.is_enabled() {
                                Some(
                                    self.tracer
                                        .start_span("chat.handle_frame")
                                        .with_attr("connection.id", self.id.to_string()),
                                )
                            } else {
                                None
                            };
                            let keep_open = self.handle_frame(frame).await?;
                            let had_error = self.frame_had_error;
                            self.metrics.observe_frame(started.elapsed(), had_error);
                            if let Some(span) = span {
                                span.finish(!had_error && keep_open);
                            }
                            if !keep_open {
                                break;
                            }
                        }
                        Err(ConnectionError::Protocol(proto_err)) => {
                            tracing::warn!(
                                connection_id = %self.id,
                                peer = %self.peer_addr,
                                error = %proto_err,
                                "protocol error on connection"
                            );
                            if matches!(proto_err, ProtocolError::FrameTooLarge) {
                                self.metrics.record_protocol_error(ERR_PAYLOAD_TOO_LARGE);
                                let mut event =
                                    AuditEvent::new("frame_too_large", AuditOutcome::Denied)
                                        .with_peer_addr(self.peer_addr.to_string())
                                        .with_detail(format!(
                                            "frame exceeds max_frame_bytes={}",
                                            self.security_config.max_frame_bytes
                                        ));
                                if let Some(user) = self.state.user() {
                                    event =
                                        event.with_actor(&user.username, user.role.to_string());
                                }
                                self.audit_logger.log(event).await;
                                let err_frame = Frame::new(Message::Error(ErrorPayload {
                                    code: ERR_PAYLOAD_TOO_LARGE,
                                    message: proto_err.to_string(),
                                }));
                                let _ = self.writer.write_frame(&err_frame).await;
                            } else if !matches!(proto_err, ProtocolError::UnexpectedEof) {
                                self.metrics.record_protocol_error(ERR_PROTOCOL_ERROR);
                                let err_frame = Frame::new(Message::Error(ErrorPayload {
                                    code: ERR_PROTOCOL_ERROR,
                                    message: proto_err.to_string(),
                                }));
                                let _ = self.writer.write_frame(&err_frame).await;
                            }
                            return Err(ConnectionError::Protocol(proto_err));
                        }
                        Err(ConnectionError::Io(io_err)) => {
                            return Err(ConnectionError::Io(io_err));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn send_message(&mut self, message: Message) -> Result<(), ConnectionError> {
        self.writer.write_frame(&Frame::new(message)).await
    }

    async fn send_error(
        &mut self,
        code: u16,
        message: impl Into<String>,
    ) -> Result<(), ConnectionError> {
        self.frame_had_error = true;
        self.metrics.record_error_code(code);
        self.send_message(Message::Error(ErrorPayload {
            code,
            message: message.into(),
        }))
        .await
    }

    async fn send_storage_error(
        &mut self,
        action: &str,
        err: StorageError,
    ) -> Result<(), ConnectionError> {
        match err {
            StorageError::Validation(msg) => self.send_error(ERR_BAD_REQUEST, msg).await,
            StorageError::NotFound(msg) => self.send_error(ERR_NOT_FOUND, msg).await,
            other => {
                tracing::error!(
                    connection_id = %self.id,
                    peer = %self.peer_addr,
                    action,
                    error = %other,
                    "storage operation failed"
                );
                self.send_error(ERR_INTERNAL_ERROR, "internal storage error")
                    .await
            }
        }
    }

    async fn send_pubsub_error(
        &mut self,
        action: &str,
        err: PubSubError,
    ) -> Result<(), ConnectionError> {
        match err {
            PubSubError::Validation(msg) => self.send_error(ERR_BAD_REQUEST, msg).await,
            other => {
                tracing::error!(
                    connection_id = %self.id,
                    peer = %self.peer_addr,
                    action,
                    error = %other,
                    "pubsub operation failed"
                );
                self.send_error(ERR_INTERNAL_ERROR, "internal pubsub error")
                    .await
            }
        }
    }

    fn decode_utf8_payload(&self, message_id: u64, bytes: Vec<u8>) -> Option<String> {
        match String::from_utf8(bytes) {
            Ok(text) => Some(text),
            Err(err) => {
                tracing::warn!(
                    connection_id = %self.id,
                    message_id,
                    error = %err,
                    "skipping non-UTF-8 stored message payload during TCP replay"
                );
                None
            }
        }
    }

    async fn validate_username_input(
        &mut self,
        raw: &str,
        field: &str,
    ) -> Result<Option<String>, ConnectionError> {
        if raw.chars().any(char::is_control) {
            self.send_error(
                ERR_BAD_REQUEST,
                format!("{field} cannot contain control characters"),
            )
            .await?;
            return Ok(None);
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            self.send_error(ERR_BAD_REQUEST, format!("{field} cannot be empty"))
                .await?;
            return Ok(None);
        }
        if trimmed.chars().count() > MAX_IDENTIFIER_LEN {
            self.send_error(
                ERR_BAD_REQUEST,
                format!("{field} exceeds {MAX_IDENTIFIER_LEN} characters"),
            )
            .await?;
            return Ok(None);
        }
        Ok(Some(trimmed.to_string()))
    }

    fn should_audit_rate_limit(&mut self, now: tokio::time::Instant) -> bool {
        match self.last_rate_limit_audit {
            Some(prev) if now.saturating_duration_since(prev) < RATE_LIMIT_AUDIT_COOLDOWN => false,
            _ => {
                self.last_rate_limit_audit = Some(now);
                true
            }
        }
    }

    async fn enforce_rate_limit(&mut self, msg: &Message) -> Result<bool, ConnectionError> {
        let now = tokio::time::Instant::now();
        match msg {
            Message::Ack(_) | Message::Pong(_) => Ok(true),
            Message::Auth(_) => {
                let allowed = if let Some(ip_limiter) = &self.ip_rate_limiter {
                    ip_limiter.allow_auth(self.peer_addr.ip(), now)
                } else {
                    self.rate_limiter.allow_auth(now)
                };
                if allowed {
                    Ok(true)
                } else {
                    if self.should_audit_rate_limit(now) {
                        self.audit_logger
                            .log(
                                AuditEvent::new("rate_limit_exceeded", AuditOutcome::Denied)
                                    .with_peer_addr(self.peer_addr.to_string())
                                    .with_detail("auth rate limit exceeded"),
                            )
                            .await;
                    }
                    self.send_error(ERR_TOO_MANY_REQUESTS, "too many authentication attempts")
                        .await?;
                    Ok(false)
                }
            }
            Message::TypingIndicator(_) => {
                if self.rate_limiter.allow_typing(now) {
                    Ok(true)
                } else {
                    if self.should_audit_rate_limit(now) {
                        let mut event =
                            AuditEvent::new("rate_limit_exceeded", AuditOutcome::Denied)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("typing rate limit exceeded");
                        if let Some(user) = self.state.user() {
                            event = event.with_actor(&user.username, user.role.to_string());
                        }
                        self.audit_logger.log(event).await;
                    }
                    self.send_error(ERR_TOO_MANY_REQUESTS, "typing rate limit exceeded")
                        .await?;
                    Ok(false)
                }
            }
            _ => {
                if self.rate_limiter.allow_general(now) {
                    Ok(true)
                } else {
                    if self.should_audit_rate_limit(now) {
                        let mut event =
                            AuditEvent::new("rate_limit_exceeded", AuditOutcome::Denied)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("message rate limit exceeded");
                        if let Some(user) = self.state.user() {
                            event = event.with_actor(&user.username, user.role.to_string());
                        }
                        self.audit_logger.log(event).await;
                    }
                    self.send_error(ERR_TOO_MANY_REQUESTS, "rate limit exceeded")
                        .await?;
                    Ok(false)
                }
            }
        }
    }

    async fn resolve_actor_authority(&self) -> Result<Option<(Role, bool)>, StorageError> {
        let Some(session_user) = self.state.user() else {
            return Ok(None);
        };
        if let Some(storage) = &self.storage
            && let Some(stored) = storage.get_user_by_username(&session_user.username).await?
        {
            let role = Role::parse(&stored.role).unwrap_or(session_user.role);
            return Ok(Some((role, stored.banned)));
        }
        Ok(Some((session_user.role, false)))
    }

    async fn resolve_presence_update(
        &self,
        target: &str,
    ) -> Result<PresenceUpdatePayload, PubSubError> {
        if let Some(pubsub) = &self.pubsub {
            let status = pubsub.query_presence(target).await?;
            return Ok(PresenceUpdatePayload {
                username: status.username,
                online: status.online,
                node_id: status.node_id.unwrap_or_default(),
            });
        }
        let online = self.session_registry.is_online(target);
        Ok(PresenceUpdatePayload {
            username: target.to_string(),
            online,
            node_id: if online {
                self.session_registry.node_id().to_string()
            } else {
                String::new()
            },
        })
    }

    async fn validate_optional_client_msg_id(
        &mut self,
        raw: Option<&str>,
    ) -> Result<Option<Option<String>>, ConnectionError> {
        match validate_client_msg_id_storage(raw) {
            Ok(cleaned) => Ok(Some(cleaned)),
            Err(StorageError::Validation(msg)) => {
                self.send_error(ERR_BAD_REQUEST, msg).await?;
                Ok(None)
            }
            Err(other) => {
                self.send_storage_error("validate_client_msg_id", other)
                    .await?;
                Ok(None)
            }
        }
    }

    async fn is_persisted_private_acked(&self, message_id: u64) -> bool {
        let (Some(storage), Some(username)) = (&self.storage, self.state.username()) else {
            return false;
        };
        match storage.is_message_acked(username, message_id).await {
            Ok(acked) => acked,
            Err(err) => {
                tracing::warn!(
                    connection_id = %self.id,
                    %username,
                    message_id,
                    error = %err,
                    "failed to check persisted message ack state"
                );
                false
            }
        }
    }

    async fn requeue_private_if_unacked(&self, message_id: u64) {
        let (Some(storage), Some(username)) = (&self.storage, self.state.username()) else {
            return;
        };
        if let Err(err) = storage.enqueue_offline_message(username, message_id).await {
            tracing::warn!(
                connection_id = %self.id,
                %username,
                message_id,
                error = %err,
                "failed to re-queue unacked private message offline"
            );
        }
    }

    async fn deliver_outbound_frame(&mut self, frame: Frame) -> Result<(), ConnectionError> {
        let tracked_meta = match &frame.message {
            Message::RoomMessage(payload) => payload.message_id.map(|id| (id, DeliveryKind::Room)),
            Message::PrivateMessage(payload) => {
                payload.message_id.map(|id| (id, DeliveryKind::Private))
            }
            _ => None,
        };

        if let Some((msg_id, kind)) = tracked_meta {
            if self.delivery_tracker.is_recently_acked_for(kind, msg_id)
                || self.delivery_tracker.is_pending_for(kind, msg_id)
            {
                return Ok(());
            }
            if kind == DeliveryKind::Private && self.is_persisted_private_acked(msg_id).await {
                self.delivery_tracker.ack(msg_id);
                return Ok(());
            }
        }

        self.writer.write_frame(&frame).await?;

        if let Some((msg_id, kind)) = tracked_meta
            && let Some((evicted_id, evicted_kind)) =
                self.delivery_tracker
                    .track(msg_id, kind, frame, tokio::time::Instant::now())
            && evicted_kind == DeliveryKind::Private
        {
            self.requeue_private_if_unacked(evicted_id).await;
        }
        Ok(())
    }

    async fn handle_retry_timer(&mut self) -> Result<(), ConnectionError> {
        let batch = self.delivery_tracker.poll_due(tokio::time::Instant::now());
        for (msg_id, kind, frame) in batch.to_resend {
            if kind == DeliveryKind::Private && self.is_persisted_private_acked(msg_id).await {
                self.delivery_tracker.ack(msg_id);
                continue;
            }
            self.writer.write_frame(&frame).await?;
        }
        for (msg_id, kind) in batch.exhausted {
            if kind == DeliveryKind::Private {
                self.requeue_private_if_unacked(msg_id).await;
            }
        }
        Ok(())
    }

    async fn handle_frame(&mut self, frame: Frame) -> Result<bool, ConnectionError> {
        if !self.enforce_rate_limit(&frame.message).await? {
            self.metrics.inc_rate_limited();
            return Ok(self.state.is_authenticated() || !matches!(frame.message, Message::Auth(_)));
        }

        match &frame.message {
            Message::RoomMessage(_) => self.metrics.inc_room_message(),
            Message::PrivateMessage(_) => self.metrics.inc_private_message(),
            Message::TypingIndicator(_) => self.metrics.inc_typing(),
            Message::Ack(_) => self.metrics.inc_ack(),
            Message::AdminAction(_) => self.metrics.inc_admin_action(),
            _ => {}
        }

        match frame.message {
            Message::Ping(_) => {
                self.send_message(Message::Pong(PongPayload)).await?;
                Ok(true)
            }
            Message::Pong(_) => {
                tracing::trace!(connection_id = %self.id, peer = %self.peer_addr, "received pong");
                Ok(true)
            }
            Message::Auth(payload) => {
                if self.state.is_authenticated() {
                    self.send_error(ERR_BAD_REQUEST, "already authenticated")
                        .await?;
                    return Ok(true);
                }

                let username_trimmed = payload.username.trim();
                let invalid_username = payload.username.chars().any(char::is_control)
                    || username_trimmed.is_empty()
                    || username_trimmed.chars().count() > MAX_IDENTIFIER_LEN;
                let invalid_token = payload.token.trim().is_empty()
                    || payload.token.len() > 8192
                    || payload.token.contains('\0');
                if invalid_username || invalid_token {
                    self.audit_logger
                        .log(
                            AuditEvent::new("auth_failed", AuditOutcome::Failure)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("invalid_auth_input"),
                        )
                        .await;
                    self.frame_had_error = true;
                    self.metrics.inc_auth_failed();
                    self.send_message(Message::AuthFailed(AuthFailedPayload))
                        .await?;
                    return Ok(false);
                }

                match self
                    .authenticator
                    .authenticate(username_trimmed, &payload.token)
                {
                    Ok(mut user) => {
                        if let Some(storage) = self.storage.clone() {
                            match storage
                                .ensure_user_on_login(&user.username, &user.role.to_string())
                                .await
                            {
                                Ok(stored) => {
                                    if stored.banned {
                                        tracing::warn!(
                                            connection_id = %self.id,
                                            peer = %self.peer_addr,
                                            username = %user.username,
                                            "rejected banned user login attempt"
                                        );
                                        self.audit_logger
                                            .log(
                                                AuditEvent::new(
                                                    "auth_failed",
                                                    AuditOutcome::Denied,
                                                )
                                                .with_actor(&user.username, stored.role.clone())
                                                .with_peer_addr(self.peer_addr.to_string())
                                                .with_detail("user_banned"),
                                            )
                                            .await;
                                        self.frame_had_error = true;
                                        self.metrics.inc_auth_failed();
                                        self.send_message(Message::AuthFailed(AuthFailedPayload))
                                            .await?;
                                        return Ok(false);
                                    }
                                    user.role = Role::parse(&stored.role).unwrap_or(user.role);
                                }
                                Err(err) => {
                                    self.send_storage_error("ensure_user_on_login", err).await?;
                                    return Ok(true);
                                }
                            }
                        }

                        let reg = self
                            .session_registry
                            .register(user.username.clone(), self.handle());
                        let username = user.username.clone();
                        if let Some(pubsub) = self.pubsub.clone()
                            && let Err(err) = pubsub.register_user_session(&username).await
                        {
                            self.session_registry.remove_connection(self.id);
                            self.send_pubsub_error("register_user_session", err).await?;
                            return Ok(true);
                        }
                        tracing::info!(
                            connection_id = %self.id,
                            peer = %self.peer_addr,
                            %username,
                            role = %user.role,
                            node_id = %self.session_registry.node_id(),
                            active_sessions = reg.active_sessions,
                            "client authenticated"
                        );
                        self.audit_logger
                            .log(
                                AuditEvent::new("auth_success", AuditOutcome::Success)
                                    .with_actor(&username, user.role.to_string())
                                    .with_peer_addr(self.peer_addr.to_string()),
                            )
                            .await;
                        self.state = ConnectionState::Authenticated(user);
                        self.metrics.inc_auth_success();
                        self.send_message(Message::AuthOk(AuthOkPayload)).await?;

                        if self.pubsub.is_none() && reg.first_local_session {
                            self.presence_manager
                                .broadcast_update(&username, true, self.session_registry.node_id())
                                .await;
                        }

                        if let Some(storage) = self.storage.clone() {
                            match storage.list_offline_messages(&username).await {
                                Ok(queued) => {
                                    for record in queued {
                                        if let Some(message) = self.decode_utf8_payload(
                                            record.message_id,
                                            record.ciphertext,
                                        ) {
                                            let frame = Frame::new(Message::PrivateMessage(
                                                PrivateMessagePayload::new(
                                                    username.clone(),
                                                    message,
                                                )
                                                .with_message_id(record.message_id),
                                            ));
                                            self.deliver_outbound_frame(frame).await?;
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::error!(
                                        connection_id = %self.id,
                                        %username,
                                        error = %err,
                                        "failed to load offline messages on login"
                                    );
                                }
                            }
                        }

                        Ok(true)
                    }
                    Err(err) => {
                        tracing::warn!(
                            connection_id = %self.id,
                            peer = %self.peer_addr,
                            username = %username_trimmed,
                            error = %err,
                            "authentication failed"
                        );
                        self.audit_logger
                            .log(
                                AuditEvent::new("auth_failed", AuditOutcome::Failure)
                                    .with_actor_username(username_trimmed)
                                    .with_peer_addr(self.peer_addr.to_string())
                                    .with_detail(err.to_string()),
                            )
                            .await;
                        self.frame_had_error = true;
                        self.metrics.inc_auth_failed();
                        self.send_message(Message::AuthFailed(AuthFailedPayload))
                            .await?;
                        Ok(false)
                    }
                }
            }
            Message::JoinRoom(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }

                if !self.room_manager.is_subscribed(payload.room_id, self.id)
                    && self.room_manager.connection_room_count(self.id)
                        >= self.security_config.max_rooms_per_conn
                {
                    self.send_error(ERR_BAD_REQUEST, "maximum room subscriptions reached")
                        .await?;
                    return Ok(true);
                }

                let history = if let Some(storage) = self.storage.clone() {
                    if let Err(err) = storage.ensure_room(payload.room_id, None, None).await {
                        self.send_storage_error("ensure_room", err).await?;
                        return Ok(true);
                    }
                    match storage
                        .fetch_room_history(payload.room_id, self.room_history_limit)
                        .await
                    {
                        Ok(records) => records,
                        Err(err) => {
                            self.send_storage_error("fetch_room_history", err).await?;
                            return Ok(true);
                        }
                    }
                } else {
                    Vec::new()
                };

                let newly_joined = self.room_manager.join_room(payload.room_id, self.handle());
                if newly_joined
                    && let Some(pubsub) = self.pubsub.clone()
                    && let Err(err) = pubsub.subscribe_room(payload.room_id).await
                {
                    self.room_manager.leave_room(payload.room_id, self.id);
                    self.send_pubsub_error("subscribe_room", err).await?;
                    return Ok(true);
                }
                let room_owner = self
                    .room_partitioner
                    .as_ref()
                    .and_then(|p| p.owner_for_room(payload.room_id));
                let is_local_owner = self
                    .room_partitioner
                    .as_ref()
                    .is_some_and(|p| p.is_local_room_owner(payload.room_id));
                tracing::debug!(
                    connection_id = %self.id,
                    room_id = payload.room_id,
                    history_count = history.len(),
                    room_owner = ?room_owner,
                    is_local_owner,
                    "joined room"
                );
                self.send_message(Message::Ack(AckPayload {
                    message_id: payload.room_id,
                }))
                .await?;

                for record in history {
                    if let Some(message) =
                        self.decode_utf8_payload(record.message_id, record.ciphertext)
                    {
                        self.send_message(Message::RoomMessage(
                            RoomMessagePayload::new(payload.room_id, message)
                                .with_message_id(record.message_id),
                        ))
                        .await?;
                    }
                }

                Ok(true)
            }
            Message::LeaveRoom(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }

                if !self.room_manager.leave_room(payload.room_id, self.id) {
                    self.send_error(
                        ERR_BAD_REQUEST,
                        format!("not subscribed to room {}", payload.room_id),
                    )
                    .await?;
                    return Ok(true);
                }

                if let Some(pubsub) = self.pubsub.clone()
                    && let Err(err) = pubsub.unsubscribe_room(payload.room_id).await
                {
                    tracing::warn!(
                        connection_id = %self.id,
                        room_id = payload.room_id,
                        error = %err,
                        "failed to unsubscribe room from Pub/Sub on LeaveRoom"
                    );
                }

                tracing::debug!(
                    connection_id = %self.id,
                    room_id = payload.room_id,
                    "left room"
                );
                self.send_message(Message::Ack(AckPayload {
                    message_id: payload.room_id,
                }))
                .await?;
                Ok(true)
            }
            Message::RoomMessage(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }

                if payload.message.is_empty() {
                    self.send_error(ERR_BAD_REQUEST, "room message cannot be empty")
                        .await?;
                    return Ok(true);
                }

                if payload.message.len() > self.security_config.max_message_bytes {
                    self.send_error(
                        ERR_PAYLOAD_TOO_LARGE,
                        format!(
                            "room message exceeds {} bytes",
                            self.security_config.max_message_bytes
                        ),
                    )
                    .await?;
                    return Ok(true);
                }

                if !self.room_manager.is_subscribed(payload.room_id, self.id) {
                    self.send_error(
                        ERR_FORBIDDEN,
                        format!("not subscribed to room {}", payload.room_id),
                    )
                    .await?;
                    return Ok(true);
                }

                let Some(client_msg_id) = self
                    .validate_optional_client_msg_id(payload.client_msg_id.as_deref())
                    .await?
                else {
                    return Ok(true);
                };

                let room_id = payload.room_id;
                let sender_username = self.state.username().unwrap_or_default().to_string();
                let raw_message = payload.message;
                let (message_id, deduplicated) = if let Some(storage) = self.storage.clone() {
                    let media_key = MediaRef::extract_from_payload(&raw_message);
                    match storage
                        .store_room_message_idempotent(NewRoomMessage {
                            sender_username: sender_username.clone(),
                            room_id,
                            ciphertext: raw_message.as_bytes().to_vec(),
                            media_key,
                            client_msg_id: client_msg_id.clone(),
                        })
                        .await
                    {
                        Ok(outcome) => (outcome.message.message_id, outcome.deduplicated),
                        Err(err) => {
                            self.send_storage_error("store_room_message", err).await?;
                            return Ok(true);
                        }
                    }
                } else if let Some(ref cid) = client_msg_id
                    && let Some(prev_id) = self.idempotency_store.get(&sender_username, cid)
                {
                    (prev_id, true)
                } else {
                    let message_id = self.room_manager.next_message_id();
                    if let Some(cid) = client_msg_id {
                        self.idempotency_store
                            .insert(&sender_username, cid, message_id);
                    }
                    (message_id, false)
                };

                if deduplicated {
                    tracing::debug!(
                        connection_id = %self.id,
                        room_id,
                        message_id,
                        "deduplicated retry for room message"
                    );
                    self.send_message(Message::Ack(AckPayload { message_id }))
                        .await?;
                    return Ok(true);
                }

                let broadcast_frame = Frame::new(Message::RoomMessage(
                    RoomMessagePayload::new(room_id, raw_message.clone())
                        .with_message_id(message_id),
                ));
                let outcome = self
                    .room_manager
                    .broadcast(room_id, broadcast_frame, Some(self.id))
                    .await;
                self.metrics.add_backpressure_dropped(outcome.dropped_full);

                if let Some(pubsub) = self.pubsub.clone() {
                    let envelope = PubSubEnvelope::RoomBroadcast {
                        origin_node_id: pubsub.node_id().to_string(),
                        room_id,
                        sender_username,
                        message_id,
                        message: raw_message,
                    };
                    if let Err(err) = pubsub.publish_room(&envelope).await {
                        self.send_pubsub_error("publish_room", err).await?;
                        return Ok(true);
                    }
                }

                self.send_message(Message::Ack(AckPayload { message_id }))
                    .await?;
                Ok(true)
            }
            Message::PrivateMessage(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }

                let Some(recipient) = self
                    .validate_username_input(&payload.recipient, "recipient username")
                    .await?
                else {
                    return Ok(true);
                };

                if payload.message.is_empty() {
                    self.send_error(ERR_BAD_REQUEST, "private message cannot be empty")
                        .await?;
                    return Ok(true);
                }

                if payload.message.len() > self.security_config.max_message_bytes {
                    self.send_error(
                        ERR_PAYLOAD_TOO_LARGE,
                        format!(
                            "private message exceeds {} bytes",
                            self.security_config.max_message_bytes
                        ),
                    )
                    .await?;
                    return Ok(true);
                }

                let Some(client_msg_id) = self
                    .validate_optional_client_msg_id(payload.client_msg_id.as_deref())
                    .await?
                else {
                    return Ok(true);
                };

                let sender_username = self.state.username().unwrap_or_default().to_string();
                let raw_message = payload.message;
                let raw_ciphertext = raw_message.as_bytes().to_vec();
                let media_key = MediaRef::extract_from_payload(&raw_message);

                let message_id = if let Some(storage) = self.storage.clone() {
                    match storage
                        .store_private_message_idempotent(NewPrivateMessage {
                            sender_username: sender_username.clone(),
                            recipient_username: recipient.clone(),
                            ciphertext: raw_ciphertext,
                            media_key,
                            client_msg_id: client_msg_id.clone(),
                            queue_offline: true,
                        })
                        .await
                    {
                        Ok(outcome) if outcome.deduplicated => {
                            let message_id = outcome.message.message_id;
                            tracing::debug!(
                                connection_id = %self.id,
                                %recipient,
                                message_id,
                                "deduplicated retry for private message"
                            );
                            self.send_message(Message::Ack(AckPayload { message_id }))
                                .await?;
                            return Ok(true);
                        }
                        Ok(outcome) => outcome.message.message_id,
                        Err(err) => {
                            self.send_storage_error("store_private_message", err)
                                .await?;
                            return Ok(true);
                        }
                    }
                } else {
                    if let Some(ref cid) = client_msg_id
                        && let Some(prev_id) = self.idempotency_store.get(&sender_username, cid)
                    {
                        tracing::debug!(
                            connection_id = %self.id,
                            %recipient,
                            message_id = prev_id,
                            "deduplicated retry for private message"
                        );
                        self.send_message(Message::Ack(AckPayload {
                            message_id: prev_id,
                        }))
                        .await?;
                        return Ok(true);
                    }
                    self.session_registry.next_message_id()
                };

                let dm_frame = Frame::new(Message::PrivateMessage(
                    PrivateMessagePayload::new(recipient.clone(), raw_message.clone())
                        .with_message_id(message_id),
                ));

                let delivery = self
                    .session_registry
                    .send_to_user(&recipient, dm_frame.clone(), Some(self.id))
                    .await;
                if let DirectDelivery::DeliveredLocal { dropped_full, .. } = delivery
                    && dropped_full > 0
                {
                    self.metrics.add_backpressure_dropped(dropped_full);
                }
                let delivered_local = if self.storage.is_some() {
                    matches!(
                        delivery,
                        DirectDelivery::DeliveredLocal { delivered, .. } if delivered > 0
                    )
                } else {
                    matches!(delivery, DirectDelivery::DeliveredLocal { .. })
                };

                let mut delivered_remote = 0usize;
                if let Some(pubsub) = self.pubsub.clone() {
                    let nodes = match pubsub.lookup_user_nodes(&recipient).await {
                        Ok(nodes) => nodes,
                        Err(err) => {
                            self.send_pubsub_error("lookup_user_nodes", err).await?;
                            return Ok(true);
                        }
                    };
                    let local_node_id = pubsub.node_id().to_string();
                    for target_node in nodes {
                        if target_node == local_node_id {
                            continue;
                        }
                        let envelope = PubSubEnvelope::DirectMessage {
                            origin_node_id: local_node_id.clone(),
                            target_node_id: target_node.clone(),
                            sender_username: sender_username.clone(),
                            recipient_username: recipient.clone(),
                            message_id: Some(message_id),
                            message: raw_message.clone(),
                        };
                        match pubsub.publish_direct(&target_node, &envelope).await {
                            Ok(receivers) if receivers > 0 => {
                                delivered_remote += 1;
                            }
                            Ok(_) => {
                                tracing::debug!(
                                    connection_id = %self.id,
                                    %recipient,
                                    stale_node = %target_node,
                                    "pruning stale remote node from user session index"
                                );
                                let _ =
                                    pubsub.prune_stale_user_node(&recipient, &target_node).await;
                            }
                            Err(err) => {
                                self.send_pubsub_error("publish_direct", err).await?;
                                return Ok(true);
                            }
                        }
                    }
                }

                let delivered_any = delivered_local || delivered_remote > 0;
                if self.storage.is_some() {
                    if !delivered_any {
                        if self.session_registry.is_online(&recipient)
                            && let DirectDelivery::DeliveredLocal { dropped_full, .. } = self
                                .session_registry
                                .send_to_user(&recipient, dm_frame, None)
                                .await
                            && dropped_full > 0
                        {
                            self.metrics.add_backpressure_dropped(dropped_full);
                        }
                        tracing::debug!(
                            connection_id = %self.id,
                            %recipient,
                            message_id,
                            "buffered offline private message"
                        );
                    } else {
                        tracing::debug!(
                            connection_id = %self.id,
                            %recipient,
                            message_id,
                            delivered_local,
                            delivered_remote,
                            "delivered and persisted private message"
                        );
                    }
                    self.send_message(Message::Ack(AckPayload { message_id }))
                        .await?;
                } else if delivered_any {
                    if let Some(cid) = client_msg_id {
                        self.idempotency_store
                            .insert(&sender_username, cid, message_id);
                    }
                    tracing::debug!(
                        connection_id = %self.id,
                        %recipient,
                        message_id,
                        delivered_local,
                        delivered_remote,
                        "delivered private message"
                    );
                    self.send_message(Message::Ack(AckPayload { message_id }))
                        .await?;
                } else {
                    self.send_error(
                        ERR_NOT_FOUND,
                        format!("recipient '{recipient}' is not online"),
                    )
                    .await?;
                }
                Ok(true)
            }
            Message::PresenceQuery(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }

                let Some(target) = self
                    .validate_username_input(&payload.username, "target username")
                    .await?
                else {
                    return Ok(true);
                };

                match self.resolve_presence_update(&target).await {
                    Ok(update) => {
                        self.send_message(Message::PresenceUpdate(update)).await?;
                    }
                    Err(err) => {
                        self.send_pubsub_error("query_presence", err).await?;
                    }
                }
                Ok(true)
            }
            Message::PresenceSubscribe(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }

                let Some(target) = self
                    .validate_username_input(&payload.username, "target username")
                    .await?
                else {
                    return Ok(true);
                };

                if payload.subscribe {
                    let already_watching = self
                        .presence_manager
                        .connection_targets(self.id)
                        .contains(&target);
                    if !already_watching
                        && self.presence_manager.connection_target_count(self.id)
                            >= self.security_config.max_presence_watches_per_conn
                    {
                        self.send_error(ERR_BAD_REQUEST, "maximum presence subscriptions reached")
                            .await?;
                        return Ok(true);
                    }

                    let newly_watched = self.presence_manager.subscribe(&target, self.handle());
                    if newly_watched
                        && let Some(pubsub) = self.pubsub.clone()
                        && let Err(err) = pubsub.subscribe_presence(&target).await
                    {
                        self.presence_manager.unsubscribe(&target, self.id);
                        self.send_pubsub_error("subscribe_presence", err).await?;
                        return Ok(true);
                    }

                    let snapshot = match self.resolve_presence_update(&target).await {
                        Ok(update) => update,
                        Err(err) => {
                            self.send_pubsub_error("query_presence", err).await?;
                            return Ok(true);
                        }
                    };
                    self.send_message(Message::Ack(AckPayload { message_id: 0 }))
                        .await?;
                    self.send_message(Message::PresenceUpdate(snapshot)).await?;
                } else {
                    if !self.presence_manager.unsubscribe(&target, self.id) {
                        self.send_error(
                            ERR_BAD_REQUEST,
                            format!("not subscribed to presence for '{target}'"),
                        )
                        .await?;
                        return Ok(true);
                    }
                    if let Some(pubsub) = self.pubsub.clone()
                        && let Err(err) = pubsub.unsubscribe_presence(&target).await
                    {
                        tracing::warn!(
                            connection_id = %self.id,
                            %target,
                            error = %err,
                            "failed to unsubscribe presence from Pub/Sub"
                        );
                    }
                    self.send_message(Message::Ack(AckPayload { message_id: 0 }))
                        .await?;
                }
                Ok(true)
            }
            Message::TypingIndicator(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }

                let sender_username = self.state.username().unwrap_or_default().to_string();
                let is_typing = payload.is_typing;

                match payload.target {
                    TypingTarget::Room(room_id) => {
                        if !self.room_manager.is_subscribed(room_id, self.id) {
                            self.send_error(
                                ERR_FORBIDDEN,
                                format!("not subscribed to room {room_id}"),
                            )
                            .await?;
                            return Ok(true);
                        }
                        let outbound = TypingIndicatorPayload {
                            username: sender_username.clone(),
                            target: TypingTarget::Room(room_id),
                            is_typing,
                        };
                        let outcome = self
                            .room_manager
                            .broadcast(
                                room_id,
                                Frame::new(Message::TypingIndicator(outbound)),
                                Some(self.id),
                            )
                            .await;
                        if outcome.dropped_full > 0 {
                            self.metrics.add_backpressure_dropped(outcome.dropped_full);
                        }

                        if let Some(pubsub) = self.pubsub.clone() {
                            let envelope = PubSubEnvelope::TypingIndicator {
                                origin_node_id: pubsub.node_id().to_string(),
                                username: sender_username,
                                room_id: Some(room_id),
                                recipient_username: None,
                                target_node_id: None,
                                is_typing,
                            };
                            if let Err(err) = pubsub.publish_typing(&envelope).await {
                                tracing::warn!(
                                    connection_id = %self.id,
                                    room_id,
                                    error = %err,
                                    "failed to publish ephemeral room typing indicator"
                                );
                            }
                        }
                    }
                    TypingTarget::Direct(raw_recipient) => {
                        let Some(recipient) = self
                            .validate_username_input(&raw_recipient, "recipient username")
                            .await?
                        else {
                            return Ok(true);
                        };
                        let outbound = TypingIndicatorPayload {
                            username: sender_username.clone(),
                            target: TypingTarget::Direct(recipient.clone()),
                            is_typing,
                        };
                        if let DirectDelivery::DeliveredLocal { dropped_full, .. } = self
                            .session_registry
                            .send_to_user(
                                &recipient,
                                Frame::new(Message::TypingIndicator(outbound)),
                                Some(self.id),
                            )
                            .await
                            && dropped_full > 0
                        {
                            self.metrics.add_backpressure_dropped(dropped_full);
                        }

                        if let Some(pubsub) = self.pubsub.clone() {
                            match pubsub.lookup_user_nodes(&recipient).await {
                                Ok(nodes) => {
                                    let local_node_id = pubsub.node_id().to_string();
                                    for target_node in nodes {
                                        if target_node == local_node_id {
                                            continue;
                                        }
                                        let envelope = PubSubEnvelope::TypingIndicator {
                                            origin_node_id: local_node_id.clone(),
                                            username: sender_username.clone(),
                                            room_id: None,
                                            recipient_username: Some(recipient.clone()),
                                            target_node_id: Some(target_node),
                                            is_typing,
                                        };
                                        if let Err(err) = pubsub.publish_typing(&envelope).await {
                                            tracing::warn!(
                                                connection_id = %self.id,
                                                %recipient,
                                                error = %err,
                                                "failed to publish ephemeral direct typing indicator"
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        connection_id = %self.id,
                                        %recipient,
                                        error = %err,
                                        "failed to look up remote nodes for typing indicator"
                                    );
                                }
                            }
                        }
                    }
                }
                Ok(true)
            }
            Message::Ack(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }

                if payload.message_id == 0 {
                    self.send_error(ERR_BAD_REQUEST, "message_id must be greater than 0")
                        .await?;
                    return Ok(true);
                }

                self.delivery_tracker.ack(payload.message_id);
                if let (Some(storage), Some(username)) = (
                    self.storage.clone(),
                    self.state.username().map(str::to_string),
                ) && let Err(err) = storage.ack_message(&username, payload.message_id).await
                {
                    self.send_storage_error("ack_message", err).await?;
                }
                Ok(true)
            }
            Message::AdminAction(payload) => self.handle_admin_action(payload.command).await,
            Message::MediaRequest(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }
                let Some(media_storage) = self.media_storage.clone() else {
                    self.send_error(ERR_INTERNAL_ERROR, "media object storage is not configured")
                        .await?;
                    return Ok(true);
                };
                let url_result =
                    match payload.operation {
                        MediaOperation::Upload => media_storage
                            .presign_put_url(&payload.key, DEFAULT_MEDIA_PRESIGN_TTL_SECS),
                        MediaOperation::Download => media_storage
                            .presign_get_url(&payload.key, DEFAULT_MEDIA_PRESIGN_TTL_SECS),
                    };
                match url_result {
                    Ok(url) => {
                        self.send_message(Message::MediaResponse(MediaResponsePayload {
                            operation: payload.operation,
                            key: payload.key,
                            url,
                            expires_in_secs: DEFAULT_MEDIA_PRESIGN_TTL_SECS,
                        }))
                        .await?;
                    }
                    Err(StorageError::Validation(msg)) => {
                        self.send_error(ERR_BAD_REQUEST, msg).await?;
                    }
                    Err(err) => {
                        self.send_storage_error("media_presign", err).await?;
                    }
                }
                Ok(true)
            }
            Message::ReadReceipt(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }
                if payload.message_id == 0 {
                    self.send_error(ERR_BAD_REQUEST, "message_id must be greater than 0")
                        .await?;
                    return Ok(true);
                }
                let reader = self.state.username().unwrap_or_default().to_string();
                if let Some(room_id) = payload.room_id
                    && !self.room_manager.is_subscribed(room_id, self.id)
                {
                    self.send_error(ERR_FORBIDDEN, format!("not subscribed to room {room_id}"))
                        .await?;
                    return Ok(true);
                }
                if let Some(storage) = self.storage.clone()
                    && let Err(err) = storage
                        .record_read_receipt(&reader, payload.message_id)
                        .await
                {
                    self.send_storage_error("record_read_receipt", err).await?;
                    return Ok(true);
                }
                if let Some(room_id) = payload.room_id {
                    let outbound = Frame::new(Message::ReadReceipt(ReadReceiptPayload {
                        message_id: payload.message_id,
                        room_id: Some(room_id),
                        reader,
                    }));
                    let outcome = self
                        .room_manager
                        .broadcast(room_id, outbound, Some(self.id))
                        .await;
                    if outcome.dropped_full > 0 {
                        self.metrics.add_backpressure_dropped(outcome.dropped_full);
                    }
                }
                self.send_message(Message::Ack(AckPayload {
                    message_id: payload.message_id,
                }))
                .await?;
                Ok(true)
            }
            Message::FetchHistory(payload) => {
                if !self.state.is_authenticated() {
                    self.send_error(ERR_UNAUTHORIZED, "authentication required")
                        .await?;
                    return Ok(true);
                }
                if !self.room_manager.is_subscribed(payload.room_id, self.id) {
                    self.send_error(
                        ERR_FORBIDDEN,
                        format!("not subscribed to room {}", payload.room_id),
                    )
                    .await?;
                    return Ok(true);
                }
                let Some(storage) = self.storage.clone() else {
                    self.send_error(
                        ERR_INTERNAL_ERROR,
                        "history pagination requires persistent storage",
                    )
                    .await?;
                    return Ok(true);
                };
                let requested = if payload.limit == 0 {
                    self.room_history_limit
                } else {
                    (payload.limit as usize).min(self.room_history_limit)
                };
                match storage
                    .fetch_room_history_before(
                        payload.room_id,
                        payload.before_message_id,
                        requested,
                    )
                    .await
                {
                    Ok(history) => {
                        let mut replayed = 0u64;
                        for record in history {
                            if let Some(message) =
                                self.decode_utf8_payload(record.message_id, record.ciphertext)
                            {
                                self.send_message(Message::RoomMessage(
                                    RoomMessagePayload::new(payload.room_id, message)
                                        .with_message_id(record.message_id),
                                ))
                                .await?;
                                replayed += 1;
                            }
                        }
                        self.send_message(Message::Ack(AckPayload {
                            message_id: replayed,
                        }))
                        .await?;
                    }
                    Err(err) => {
                        self.send_storage_error("fetch_room_history_before", err)
                            .await?;
                    }
                }
                Ok(true)
            }
            Message::AuthOk(_)
            | Message::AuthFailed(_)
            | Message::Error(_)
            | Message::PresenceUpdate(_)
            | Message::MediaResponse(_) => {
                self.send_error(ERR_BAD_REQUEST, "unexpected client message type")
                    .await?;
                Ok(true)
            }
        }
    }

    async fn handle_admin_action(
        &mut self,
        command: AdminCommand,
    ) -> Result<bool, ConnectionError> {
        let Some((actor_role, actor_banned)) = (match self.resolve_actor_authority().await {
            Ok(info) => info,
            Err(err) => {
                self.send_storage_error("resolve_actor_authority", err)
                    .await?;
                return Ok(true);
            }
        }) else {
            self.send_error(ERR_UNAUTHORIZED, "authentication required")
                .await?;
            return Ok(true);
        };

        let actor_username = self.state.username().unwrap_or_default().to_string();
        if actor_banned {
            self.audit_logger
                .log(
                    AuditEvent::new("admin_action", AuditOutcome::Denied)
                        .with_actor(&actor_username, actor_role.to_string())
                        .with_peer_addr(self.peer_addr.to_string())
                        .with_detail("actor_banned"),
                )
                .await;
            self.send_error(ERR_FORBIDDEN, "account banned").await?;
            return Ok(false);
        }

        match command {
            AdminCommand::KickFromRoom {
                room_id,
                target_username,
            } => {
                let Some(target) = self
                    .validate_username_input(&target_username, "target username")
                    .await?
                else {
                    return Ok(true);
                };

                if !actor_role.can_moderate() {
                    self.audit_logger
                        .log(
                            AuditEvent::new("admin_kick_from_room", AuditOutcome::Denied)
                                .with_actor(&actor_username, actor_role.to_string())
                                .with_target(&target)
                                .with_room_id(room_id)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("moderator or admin role required"),
                        )
                        .await;
                    self.send_error(ERR_FORBIDDEN, "moderator or admin role required")
                        .await?;
                    return Ok(true);
                }

                if target == actor_username {
                    self.send_error(ERR_BAD_REQUEST, "cannot kick yourself from a room")
                        .await?;
                    return Ok(true);
                }

                if let Some(storage) = &self.storage {
                    match storage.get_user_by_username(&target).await {
                        Ok(Some(stored)) => {
                            let target_role = Role::parse(&stored.role).unwrap_or(Role::User);
                            if !actor_role.outranks(target_role) {
                                self.audit_logger
                                    .log(
                                        AuditEvent::new(
                                            "admin_kick_from_room",
                                            AuditOutcome::Denied,
                                        )
                                        .with_actor(&actor_username, actor_role.to_string())
                                        .with_target(&target)
                                        .with_room_id(room_id)
                                        .with_peer_addr(self.peer_addr.to_string())
                                        .with_detail("insufficient role hierarchy"),
                                    )
                                    .await;
                                self.send_error(
                                    ERR_FORBIDDEN,
                                    "cannot kick user of equal or higher role",
                                )
                                .await?;
                                return Ok(true);
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            self.send_storage_error("get_user_by_username", err).await?;
                            return Ok(true);
                        }
                    }
                }

                let handles = self.session_registry.handles_for_user(&target);
                let mut kicked_count = 0usize;
                for handle in handles {
                    if self.room_manager.leave_room(room_id, handle.id()) {
                        kicked_count += 1;
                        if let Some(pubsub) = &self.pubsub {
                            let _ = pubsub.unsubscribe_room(room_id).await;
                        }
                        let _ = handle.try_send(Frame::new(Message::Error(ErrorPayload {
                            code: ERR_FORBIDDEN,
                            message: format!("kicked from room {room_id} by {actor_username}"),
                        })));
                    }
                }
                self.dispatch_cross_node_admin_control(
                    &actor_username,
                    &target,
                    Some(room_id),
                    None,
                )
                .await;

                self.audit_logger
                    .log(
                        AuditEvent::new("admin_kick_from_room", AuditOutcome::Success)
                            .with_actor(&actor_username, actor_role.to_string())
                            .with_target(&target)
                            .with_room_id(room_id)
                            .with_peer_addr(self.peer_addr.to_string())
                            .with_detail(format!("kicked_sessions={kicked_count}")),
                    )
                    .await;
                self.send_message(Message::Ack(AckPayload {
                    message_id: room_id,
                }))
                .await?;
                Ok(true)
            }
            AdminCommand::SetUserRole {
                target_username,
                role,
            } => {
                let Some(target) = self
                    .validate_username_input(&target_username, "target username")
                    .await?
                else {
                    return Ok(true);
                };

                if !actor_role.is_admin() {
                    self.audit_logger
                        .log(
                            AuditEvent::new("admin_set_user_role", AuditOutcome::Denied)
                                .with_actor(&actor_username, actor_role.to_string())
                                .with_target(&target)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("admin role required"),
                        )
                        .await;
                    self.send_error(ERR_FORBIDDEN, "admin role required")
                        .await?;
                    return Ok(true);
                }

                let Some(parsed_role) = Role::parse(&role) else {
                    self.send_error(ERR_BAD_REQUEST, format!("invalid role '{role}'"))
                        .await?;
                    return Ok(true);
                };

                if target == actor_username && parsed_role != Role::Admin {
                    self.send_error(ERR_BAD_REQUEST, "admin cannot demote self")
                        .await?;
                    return Ok(true);
                }

                let Some(storage) = self.storage.clone() else {
                    self.send_error(
                        ERR_INTERNAL_ERROR,
                        "role management requires persistent storage",
                    )
                    .await?;
                    return Ok(true);
                };

                match storage
                    .update_user_role(&target, &parsed_role.to_string())
                    .await
                {
                    Ok(updated) => {
                        self.audit_logger
                            .log(
                                AuditEvent::new("admin_set_user_role", AuditOutcome::Success)
                                    .with_actor(&actor_username, actor_role.to_string())
                                    .with_target(&target)
                                    .with_peer_addr(self.peer_addr.to_string())
                                    .with_detail(format!("role={}", updated.role)),
                            )
                            .await;
                        self.send_message(Message::Ack(AckPayload { message_id: 0 }))
                            .await?;
                    }
                    Err(err) => {
                        self.send_storage_error("update_user_role", err).await?;
                    }
                }
                Ok(true)
            }
            AdminCommand::BanUser {
                target_username,
                reason,
            } => {
                let Some(target) = self
                    .validate_username_input(&target_username, "target username")
                    .await?
                else {
                    return Ok(true);
                };

                let clean_reason = match validate_optional_detail(Some(&reason), "ban_reason") {
                    Ok(cleaned) => cleaned,
                    Err(err) => {
                        self.send_storage_error("validate_ban_reason", err).await?;
                        return Ok(true);
                    }
                };

                if !actor_role.can_moderate() {
                    self.audit_logger
                        .log(
                            AuditEvent::new("admin_ban_user", AuditOutcome::Denied)
                                .with_actor(&actor_username, actor_role.to_string())
                                .with_target(&target)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("moderator or admin role required"),
                        )
                        .await;
                    self.send_error(ERR_FORBIDDEN, "moderator or admin role required")
                        .await?;
                    return Ok(true);
                }

                if target == actor_username {
                    self.send_error(ERR_BAD_REQUEST, "cannot ban yourself")
                        .await?;
                    return Ok(true);
                }

                let Some(storage) = self.storage.clone() else {
                    self.send_error(ERR_INTERNAL_ERROR, "user bans require persistent storage")
                        .await?;
                    return Ok(true);
                };

                let target_user = match storage.get_user_by_username(&target).await {
                    Ok(Some(user)) => user,
                    Ok(None) => {
                        self.send_error(ERR_NOT_FOUND, format!("user '{target}' not found"))
                            .await?;
                        return Ok(true);
                    }
                    Err(err) => {
                        self.send_storage_error("get_user_by_username", err).await?;
                        return Ok(true);
                    }
                };

                let target_role = Role::parse(&target_user.role).unwrap_or(Role::User);
                if !actor_role.outranks(target_role) {
                    self.audit_logger
                        .log(
                            AuditEvent::new("admin_ban_user", AuditOutcome::Denied)
                                .with_actor(&actor_username, actor_role.to_string())
                                .with_target(&target)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("insufficient role hierarchy"),
                        )
                        .await;
                    self.send_error(ERR_FORBIDDEN, "cannot ban user of equal or higher role")
                        .await?;
                    return Ok(true);
                }

                match storage
                    .set_user_banned(&target, true, clean_reason.as_deref())
                    .await
                {
                    Ok(_) => {
                        let disconnect_reason = clean_reason
                            .as_deref()
                            .map(|r| format!("account banned: {r}"))
                            .unwrap_or_else(|| "account banned".to_string());
                        for handle in self.session_registry.handles_for_user(&target) {
                            handle.force_disconnect(disconnect_reason.clone());
                        }
                        self.dispatch_cross_node_admin_control(
                            &actor_username,
                            &target,
                            None,
                            Some(&disconnect_reason),
                        )
                        .await;
                        self.audit_logger
                            .log(
                                AuditEvent::new("admin_ban_user", AuditOutcome::Success)
                                    .with_actor(&actor_username, actor_role.to_string())
                                    .with_target(&target)
                                    .with_peer_addr(self.peer_addr.to_string())
                                    .with_detail(
                                        clean_reason.unwrap_or_else(|| "banned".to_string()),
                                    ),
                            )
                            .await;
                        self.send_message(Message::Ack(AckPayload { message_id: 0 }))
                            .await?;
                    }
                    Err(err) => {
                        self.send_storage_error("set_user_banned", err).await?;
                    }
                }
                Ok(true)
            }
            AdminCommand::UnbanUser { target_username } => {
                let Some(target) = self
                    .validate_username_input(&target_username, "target username")
                    .await?
                else {
                    return Ok(true);
                };

                if !actor_role.is_admin() {
                    self.audit_logger
                        .log(
                            AuditEvent::new("admin_unban_user", AuditOutcome::Denied)
                                .with_actor(&actor_username, actor_role.to_string())
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_target(&target)
                                .with_detail("admin role required"),
                        )
                        .await;
                    self.send_error(ERR_FORBIDDEN, "admin role required")
                        .await?;
                    return Ok(true);
                }

                let Some(storage) = self.storage.clone() else {
                    self.send_error(ERR_INTERNAL_ERROR, "user unbans require persistent storage")
                        .await?;
                    return Ok(true);
                };

                match storage.set_user_banned(&target, false, None).await {
                    Ok(_) => {
                        self.audit_logger
                            .log(
                                AuditEvent::new("admin_unban_user", AuditOutcome::Success)
                                    .with_actor(&actor_username, actor_role.to_string())
                                    .with_target(&target)
                                    .with_peer_addr(self.peer_addr.to_string()),
                            )
                            .await;
                        self.send_message(Message::Ack(AckPayload { message_id: 0 }))
                            .await?;
                    }
                    Err(err) => {
                        self.send_storage_error("set_user_banned", err).await?;
                    }
                }
                Ok(true)
            }
            AdminCommand::DeleteUserData { target_username } => {
                let Some(target) = self
                    .validate_username_input(&target_username, "target username")
                    .await?
                else {
                    return Ok(true);
                };

                // GDPR erasure: allowed for admins or for a user deleting their own account data.
                if !actor_role.is_admin() && target != actor_username {
                    self.audit_logger
                        .log(
                            AuditEvent::new("gdpr_delete_user_data", AuditOutcome::Denied)
                                .with_actor(&actor_username, actor_role.to_string())
                                .with_target(&target)
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("admin role or self-ownership required"),
                        )
                        .await;
                    self.send_error(ERR_FORBIDDEN, "admin role or self-ownership required")
                        .await?;
                    return Ok(true);
                }

                let Some(storage) = self.storage.clone() else {
                    self.send_error(
                        ERR_INTERNAL_ERROR,
                        "GDPR user deletion requires persistent storage",
                    )
                    .await?;
                    return Ok(true);
                };

                match storage.delete_user_data(&target).await {
                    Ok(deleted_rows) => {
                        for handle in self.session_registry.handles_for_user(&target) {
                            if handle.id() != self.id {
                                handle.force_disconnect("user data deleted (GDPR)".to_string());
                            }
                        }
                        self.dispatch_cross_node_admin_control(
                            &actor_username,
                            &target,
                            None,
                            Some("user data deleted (GDPR)"),
                        )
                        .await;
                        self.audit_logger
                            .log(
                                AuditEvent::new("gdpr_delete_user_data", AuditOutcome::Success)
                                    .with_actor(&actor_username, actor_role.to_string())
                                    .with_target(&target)
                                    .with_peer_addr(self.peer_addr.to_string())
                                    .with_detail(format!("deleted_rows={deleted_rows}")),
                            )
                            .await;
                        self.send_message(Message::Ack(AckPayload {
                            message_id: deleted_rows,
                        }))
                        .await?;
                    }
                    Err(err) => {
                        self.send_storage_error("delete_user_data", err).await?;
                    }
                }
                Ok(true)
            }
            AdminCommand::PurgeExpiredMessages { older_than_secs } => {
                if !actor_role.is_admin() {
                    self.audit_logger
                        .log(
                            AuditEvent::new("retention_purge_messages", AuditOutcome::Denied)
                                .with_actor(&actor_username, actor_role.to_string())
                                .with_peer_addr(self.peer_addr.to_string())
                                .with_detail("admin role required"),
                        )
                        .await;
                    self.send_error(ERR_FORBIDDEN, "admin role required")
                        .await?;
                    return Ok(true);
                }

                let Some(storage) = self.storage.clone() else {
                    self.send_error(
                        ERR_INTERNAL_ERROR,
                        "retention purge requires persistent storage",
                    )
                    .await?;
                    return Ok(true);
                };

                match storage.purge_messages_older_than(older_than_secs).await {
                    Ok(deleted_msgs) => {
                        self.audit_logger
                            .log(
                                AuditEvent::new("retention_purge_messages", AuditOutcome::Success)
                                    .with_actor(&actor_username, actor_role.to_string())
                                    .with_peer_addr(self.peer_addr.to_string())
                                    .with_detail(format!(
                                        "older_than_secs={older_than_secs} deleted={deleted_msgs}"
                                    )),
                            )
                            .await;
                        self.send_message(Message::Ack(AckPayload {
                            message_id: deleted_msgs,
                        }))
                        .await?;
                    }
                    Err(err) => {
                        self.send_storage_error("purge_messages_older_than", err)
                            .await?;
                    }
                }
                Ok(true)
            }
        }
    }

    async fn dispatch_cross_node_admin_control(
        &self,
        actor_username: &str,
        target_username: &str,
        kick_room_id: Option<u64>,
        reason: Option<&str>,
    ) {
        let Some(pubsub) = self.pubsub.clone() else {
            return;
        };
        let nodes = match pubsub.lookup_user_nodes(target_username).await {
            Ok(nodes) => nodes,
            Err(err) => {
                tracing::warn!(
                    connection_id = %self.id,
                    actor = %actor_username,
                    target = %target_username,
                    error = %err,
                    "failed to look up remote nodes for cross-node admin enforcement"
                );
                return;
            }
        };
        let local_node_id = pubsub.node_id().to_string();
        for target_node in nodes {
            if target_node == local_node_id {
                continue;
            }
            let envelope = PubSubEnvelope::AdminControl {
                origin_node_id: local_node_id.clone(),
                target_node_id: target_node.clone(),
                actor_username: actor_username.to_string(),
                target_username: target_username.to_string(),
                kick_room_id,
                reason: reason.map(str::to_string),
            };
            match pubsub.publish_direct(&target_node, &envelope).await {
                Ok(0) => {
                    let _ = pubsub
                        .prune_stale_user_node(target_username, &target_node)
                        .await;
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(
                        connection_id = %self.id,
                        actor = %actor_username,
                        target = %target_username,
                        target_node = %target_node,
                        error = %err,
                        "failed to publish cross-node admin enforcement envelope"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use auth::{Authenticator, Claims, JwtAuthenticator, Role};
    use config::{RateLimitConfig, ReliabilityConfig, SecurityConfig};
    use protocol::{
        AckPayload, AdminActionPayload, AdminCommand, AuthFailedPayload, AuthOkPayload,
        AuthPayload, ErrorPayload, Frame, JoinRoomPayload, LeaveRoomPayload, MAGIC, Message,
        MessageType, PingPayload, PongPayload, PresenceQueryPayload, PresenceSubscribePayload,
        PresenceUpdatePayload, PrivateMessagePayload, ProtocolError, RoomMessagePayload,
        TypingIndicatorPayload, TypingTarget, Version,
    };
    use pubsub::{InMemoryPubSubHub, PubSubBackend, PubSubEnvelope};
    use storage::{ChatStorage, InMemoryStorage};
    use tokio::io::{AsyncWriteExt, duplex};
    use tokio::sync::watch;

    use super::{Connection, ConnectionId, ConnectionState, DEFAULT_AUTH_TIMEOUT};
    use crate::error::{
        ConnectionError, ERR_BAD_REQUEST, ERR_FORBIDDEN, ERR_NOT_FOUND, ERR_PAYLOAD_TOO_LARGE,
        ERR_PROTOCOL_ERROR, ERR_TOO_MANY_REQUESTS, ERR_UNAUTHORIZED,
    };
    use crate::framed::{FrameReader, FrameWriter};
    use crate::presence::PresenceManager;
    use crate::reliability::IdempotencyStore;
    use crate::room::RoomManager;
    use crate::session::SessionRegistry;

    fn test_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000)
    }

    fn test_authenticator() -> Arc<JwtAuthenticator> {
        Arc::new(JwtAuthenticator::from_secret("test-secret").unwrap())
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    struct TestConnection {
        writer: FrameWriter<tokio::io::WriteHalf<tokio::io::DuplexStream>>,
        reader: FrameReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
        handle: super::ConnectionHandle,
        auth: Arc<JwtAuthenticator>,
        shutdown_tx: watch::Sender<bool>,
        join: tokio::task::JoinHandle<Result<ConnectionState, ConnectionError>>,
    }

    fn spawn_connection() -> TestConnection {
        spawn_connection_with(
            ConnectionId(1),
            RoomManager::new(),
            SessionRegistry::new(),
            test_authenticator(),
            DEFAULT_AUTH_TIMEOUT,
        )
    }

    fn spawn_connection_with_timeout(auth_timeout: Duration) -> TestConnection {
        spawn_connection_with(
            ConnectionId(1),
            RoomManager::new(),
            SessionRegistry::new(),
            test_authenticator(),
            auth_timeout,
        )
    }

    fn spawn_connection_with(
        id: ConnectionId,
        room_manager: RoomManager,
        session_registry: SessionRegistry,
        auth: Arc<JwtAuthenticator>,
        auth_timeout: Duration,
    ) -> TestConnection {
        spawn_connection_full(
            id,
            room_manager,
            session_registry,
            auth,
            auth_timeout,
            None,
            None,
            storage::DEFAULT_HISTORY_LIMIT,
        )
    }

    fn spawn_connection_with_storage(
        id: ConnectionId,
        room_manager: RoomManager,
        session_registry: SessionRegistry,
        auth: Arc<JwtAuthenticator>,
        storage: Arc<dyn ChatStorage>,
        room_history_limit: usize,
    ) -> TestConnection {
        spawn_connection_full(
            id,
            room_manager,
            session_registry,
            auth,
            DEFAULT_AUTH_TIMEOUT,
            Some(storage),
            None,
            room_history_limit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_connection_full(
        id: ConnectionId,
        room_manager: RoomManager,
        session_registry: SessionRegistry,
        auth: Arc<JwtAuthenticator>,
        auth_timeout: Duration,
        storage: Option<Arc<dyn ChatStorage>>,
        pubsub: Option<Arc<dyn PubSubBackend>>,
        room_history_limit: usize,
    ) -> TestConnection {
        let (client_stream, server_stream) = duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let mut conn = Connection::new(
            id,
            test_addr(),
            server_read,
            server_write,
            Arc::clone(&auth) as Arc<dyn Authenticator>,
            room_manager,
            session_registry,
        )
        .with_auth_timeout(auth_timeout)
        .with_room_history_limit(room_history_limit);
        if let Some(storage) = storage {
            conn = conn.with_storage(storage);
        }
        if let Some(pubsub) = pubsub {
            conn = conn.with_pubsub(pubsub);
        }
        let handle = conn.handle();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let join = tokio::spawn(async move {
            conn.run(shutdown_rx).await?;
            Ok(conn.state().clone())
        });

        TestConnection {
            writer: FrameWriter::new(client_write),
            reader: FrameReader::new(client_read),
            handle,
            auth,
            shutdown_tx,
            join,
        }
    }

    #[tokio::test]
    async fn ping_pong_before_and_after_auth() {
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );

        let token = auth
            .issue_token("alice", Role::Moderator, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );

        drop(writer);
        drop(reader);
        let final_state = join.await.unwrap().unwrap();
        assert_eq!(final_state.username(), Some("alice"));
        assert_eq!(final_state.user().unwrap().role, Role::Moderator);
    }

    #[tokio::test]
    async fn unauthenticated_restricted_messages_return_401() {
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth: _auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        for msg in [
            Message::JoinRoom(JoinRoomPayload { room_id: 1 }),
            Message::LeaveRoom(LeaveRoomPayload { room_id: 1 }),
            Message::RoomMessage(RoomMessagePayload::new(1, "hi")),
            Message::PrivateMessage(PrivateMessagePayload::new("bob", "secret")),
            Message::Ack(AckPayload { message_id: 1 }),
        ] {
            writer.write_frame(&Frame::new(msg)).await.unwrap();
            let reply = reader.read_frame().await.unwrap().unwrap();
            assert_eq!(
                reply.message,
                Message::Error(ErrorPayload {
                    code: ERR_UNAUTHORIZED,
                    message: "authentication required".to_string(),
                })
            );
        }

        drop(writer);
        drop(reader);
        let final_state = join.await.unwrap().unwrap();
        assert_eq!(final_state, ConnectionState::Unauthenticated);
    }

    #[tokio::test]
    async fn valid_auth_duplicate_auth_and_room_lifecycle() {
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        let token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: token.clone(),
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_BAD_REQUEST,
                message: "already authenticated".to_string(),
            })
        );

        // Sending to a room without joining returns 403 Forbidden.
        writer
            .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                5,
                "ciphertext",
            ))))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_FORBIDDEN,
                message: "not subscribed to room 5".to_string(),
            })
        );

        // Join room 5 -> Ack(5).
        writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 5,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 5 })
        );

        // Subscribed RoomMessage -> Ack(message_id).
        writer
            .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                5,
                "ciphertext",
            ))))
            .await
            .unwrap();
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => assert!(ack.message_id >= 1),
            other => panic!("expected Ack, got {other:?}"),
        }

        // Leave room 5 -> Ack(5).
        writer
            .write_frame(&Frame::new(Message::LeaveRoom(LeaveRoomPayload {
                room_id: 5,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 5 })
        );

        // Duplicate leave returns 400 Bad Request.
        writer
            .write_frame(&Frame::new(Message::LeaveRoom(LeaveRoomPayload {
                room_id: 5,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_BAD_REQUEST,
                message: "not subscribed to room 5".to_string(),
            })
        );

        // Private messages to offline users return 404 Not Found.
        writer
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "ciphertext"),
            )))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_NOT_FOUND,
                message: "recipient 'bob' is not online".to_string(),
            })
        );

        drop(writer);
        drop(reader);
        join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn two_connections_exchange_room_messages_and_cleanup_on_disconnect() {
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let auth = test_authenticator();

        let alice = spawn_connection_with(
            ConnectionId(1),
            room_manager.clone(),
            session_registry.clone(),
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
        );
        let bob = spawn_connection_with(
            ConnectionId(2),
            room_manager.clone(),
            session_registry,
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
        );

        let mut alice_writer = alice.writer;
        let mut alice_reader = alice.reader;
        let mut bob_writer = bob.writer;
        let mut bob_reader = bob.reader;

        let alice_tok = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        let bob_tok = auth
            .issue_token("bob", Role::User, Duration::from_secs(60))
            .unwrap();

        alice_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: alice_tok,
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        bob_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "bob".to_string(),
                token: bob_tok,
            })))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        alice_writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 42,
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 42 })
        );

        bob_writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 42,
            })))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 42 })
        );
        assert_eq!(room_manager.subscriber_count(42), 2);

        let msg = RoomMessagePayload::new(42, "hello bob");
        alice_writer
            .write_frame(&Frame::new(Message::RoomMessage(msg.clone())))
            .await
            .unwrap();

        match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => assert_eq!(ack.message_id, 1),
            other => panic!("expected Ack, got {other:?}"),
        }
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::RoomMessage(msg.with_message_id(1))
        );

        drop(bob_writer);
        drop(bob_reader);
        bob.join.await.unwrap().unwrap();
        assert_eq!(room_manager.subscriber_count(42), 1);

        drop(alice_writer);
        drop(alice_reader);
        alice.join.await.unwrap().unwrap();
        assert_eq!(room_manager.room_count(), 0);
    }

    #[tokio::test]
    async fn empty_room_message_returns_400() {
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        let token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 9,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 9 })
        );

        writer
            .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                9,
                String::new(),
            ))))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_BAD_REQUEST,
                message: "room message cannot be empty".to_string(),
            })
        );

        drop(writer);
        drop(reader);
        join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn two_connections_exchange_private_messages_and_cleanup_on_disconnect() {
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let auth = test_authenticator();

        let alice = spawn_connection_with(
            ConnectionId(1),
            room_manager.clone(),
            session_registry.clone(),
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
        );
        let bob = spawn_connection_with(
            ConnectionId(2),
            room_manager,
            session_registry.clone(),
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
        );

        let mut alice_writer = alice.writer;
        let mut alice_reader = alice.reader;
        let mut bob_writer = bob.writer;
        let mut bob_reader = bob.reader;

        for (username, writer, reader) in [
            ("alice", &mut alice_writer, &mut alice_reader),
            ("bob", &mut bob_writer, &mut bob_reader),
        ] {
            let token = auth
                .issue_token(username, Role::User, Duration::from_secs(60))
                .unwrap();
            writer
                .write_frame(&Frame::new(Message::Auth(AuthPayload {
                    username: username.to_string(),
                    token,
                })))
                .await
                .unwrap();
            assert_eq!(
                reader.read_frame().await.unwrap().unwrap().message,
                Message::AuthOk(AuthOkPayload)
            );
        }

        assert_eq!(session_registry.online_user_count(), 2);

        let dm = PrivateMessagePayload::new("bob", "secret ciphertext");
        alice_writer
            .write_frame(&Frame::new(Message::PrivateMessage(dm.clone())))
            .await
            .unwrap();
        match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => assert_eq!(ack.message_id, 1),
            other => panic!("expected Ack, got {other:?}"),
        }
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::PrivateMessage(dm.with_message_id(1))
        );

        drop(bob_writer);
        drop(bob_reader);
        bob.join.await.unwrap().unwrap();
        assert!(!session_registry.is_online("bob"));
        assert!(session_registry.is_online("alice"));

        alice_writer
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "after disconnect"),
            )))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_NOT_FOUND,
                message: "recipient 'bob' is not online".to_string(),
            })
        );

        drop(alice_writer);
        drop(alice_reader);
        alice.join.await.unwrap().unwrap();
        assert_eq!(session_registry.online_user_count(), 0);
    }

    #[tokio::test]
    async fn multi_device_user_receives_private_message_on_all_active_connections() {
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let auth = test_authenticator();

        let alice_laptop = spawn_connection_with(
            ConnectionId(1),
            room_manager.clone(),
            session_registry.clone(),
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
        );
        let alice_phone = spawn_connection_with(
            ConnectionId(2),
            room_manager.clone(),
            session_registry.clone(),
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
        );
        let bob = spawn_connection_with(
            ConnectionId(3),
            room_manager,
            session_registry.clone(),
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
        );

        let mut laptop_writer = alice_laptop.writer;
        let mut laptop_reader = alice_laptop.reader;
        let mut phone_writer = alice_phone.writer;
        let mut phone_reader = alice_phone.reader;
        let mut bob_writer = bob.writer;
        let mut bob_reader = bob.reader;

        for (username, writer, reader) in [
            ("alice", &mut laptop_writer, &mut laptop_reader),
            ("alice", &mut phone_writer, &mut phone_reader),
            ("bob", &mut bob_writer, &mut bob_reader),
        ] {
            let token = auth
                .issue_token(username, Role::User, Duration::from_secs(60))
                .unwrap();
            writer
                .write_frame(&Frame::new(Message::Auth(AuthPayload {
                    username: username.to_string(),
                    token,
                })))
                .await
                .unwrap();
            assert_eq!(
                reader.read_frame().await.unwrap().unwrap().message,
                Message::AuthOk(AuthOkPayload)
            );
        }

        assert_eq!(session_registry.session_count_for("alice"), 2);

        let dm = PrivateMessagePayload::new("alice", "for both devices");
        bob_writer
            .write_frame(&Frame::new(Message::PrivateMessage(dm.clone())))
            .await
            .unwrap();
        let ack_id = match bob_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => {
                assert!(ack.message_id >= 1);
                ack.message_id
            }
            other => panic!("expected Ack, got {other:?}"),
        };
        assert_eq!(
            laptop_reader.read_frame().await.unwrap().unwrap().message,
            Message::PrivateMessage(dm.clone().with_message_id(ack_id))
        );
        assert_eq!(
            phone_reader.read_frame().await.unwrap().unwrap().message,
            Message::PrivateMessage(dm.with_message_id(ack_id))
        );

        drop((
            laptop_writer,
            laptop_reader,
            phone_writer,
            phone_reader,
            bob_writer,
            bob_reader,
        ));
        alice_laptop.join.await.unwrap().unwrap();
        alice_phone.join.await.unwrap().unwrap();
        bob.join.await.unwrap().unwrap();
        assert_eq!(session_registry.online_user_count(), 0);
    }

    #[tokio::test]
    async fn invalid_private_message_empty_recipient_or_body_returns_400() {
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        let token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        writer
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("   ", "hi"),
            )))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_BAD_REQUEST,
                message: "recipient username cannot be empty".to_string(),
            })
        );

        writer
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", String::new()),
            )))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_BAD_REQUEST,
                message: "private message cannot be empty".to_string(),
            })
        );

        drop(writer);
        drop(reader);
        join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn invalid_signature_jwt_sends_auth_failed_and_closes_connection() {
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth: _auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        let wrong_issuer = JwtAuthenticator::from_secret("wrong-secret").unwrap();
        let bad_token = wrong_issuer
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();

        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: bad_token,
            })))
            .await
            .unwrap();

        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(reader.read_frame().await.unwrap(), None);

        let final_state = join.await.unwrap().unwrap();
        assert_eq!(final_state, ConnectionState::Unauthenticated);
    }

    #[tokio::test]
    async fn expired_jwt_sends_auth_failed_and_closes_connection() {
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        let expired_token = auth
            .encode_claims(&Claims {
                sub: "alice".to_string(),
                exp: now_secs().saturating_sub(1),
                iat: None,
                iss: None,
                role: Role::User,
            })
            .unwrap();

        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: expired_token,
            })))
            .await
            .unwrap();

        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(reader.read_frame().await.unwrap(), None);

        let final_state = join.await.unwrap().unwrap();
        assert_eq!(final_state, ConnectionState::Unauthenticated);
    }

    #[tokio::test]
    async fn subject_mismatch_sends_auth_failed_and_closes_connection() {
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        let alice_token = auth
            .issue_token("alice", Role::Admin, Duration::from_secs(60))
            .unwrap();

        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "bob".to_string(),
                token: alice_token,
            })))
            .await
            .unwrap();

        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(reader.read_frame().await.unwrap(), None);

        let final_state = join.await.unwrap().unwrap();
        assert_eq!(final_state, ConnectionState::Unauthenticated);
    }

    #[tokio::test]
    async fn unauthenticated_timeout_closes_idle_client_but_authenticated_client_stays_open() {
        // 1. Unauthenticated client exceeds timeout and is disconnected.
        let TestConnection {
            writer: _idle_writer,
            reader: mut idle_reader,
            handle: _idle_handle,
            auth: _idle_auth,
            shutdown_tx: _idle_shutdown,
            join: idle_join,
        } = spawn_connection_with_timeout(Duration::from_millis(40));

        assert_eq!(
            idle_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(idle_reader.read_frame().await.unwrap(), None);
        assert_eq!(
            idle_join.await.unwrap().unwrap(),
            ConnectionState::Unauthenticated
        );

        // 2. Authenticated client remains connected past the 40ms auth timeout.
        let TestConnection {
            mut writer,
            mut reader,
            handle: _handle,
            auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection_with_timeout(Duration::from_millis(40));

        let token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        tokio::time::sleep(Duration::from_millis(70)).await;
        writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );

        drop(writer);
        drop(reader);
        assert_eq!(join.await.unwrap().unwrap().username(), Some("alice"));
    }

    #[tokio::test]
    async fn handle_push_delivers_frame_to_client() {
        let TestConnection {
            writer,
            mut reader,
            handle,
            auth: _auth,
            shutdown_tx: _shutdown_tx,
            join,
        } = spawn_connection();

        let pushed = Frame::new(Message::RoomMessage(RoomMessagePayload::new(10, "fanout")));
        handle.send(pushed.clone()).await.unwrap();

        assert_eq!(reader.read_frame().await.unwrap(), Some(pushed));

        drop(writer);
        drop(reader);
        join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn malformed_frame_sends_422_error_and_closes_connection() {
        let (client_stream, server_stream) = duplex(4096);
        let (client_read, mut client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let mut conn = Connection::new(
            ConnectionId(2),
            test_addr(),
            server_read,
            server_write,
            test_authenticator(),
            RoomManager::new(),
            SessionRegistry::new(),
        );
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let join = tokio::spawn(async move { conn.run(shutdown_rx).await });

        let mut bad_header = [0u8; 8];
        bad_header[0..2].copy_from_slice(&(MAGIC ^ 0xFFFF).to_be_bytes());
        bad_header[2] = Version::V1.as_u8();
        bad_header[3] = MessageType::Ping as u8;
        client_write.write_all(&bad_header).await.unwrap();
        client_write.flush().await.unwrap();

        let mut reader = FrameReader::new(client_read);
        let reply = reader.read_frame().await.unwrap().unwrap();
        match reply.message {
            Message::Error(err) => assert_eq!(err.code, ERR_PROTOCOL_ERROR),
            other => panic!("expected Error frame, got {other:?}"),
        }
        assert_eq!(reader.read_frame().await.unwrap(), None);

        let conn_err = join.await.unwrap().unwrap_err();
        assert!(matches!(
            conn_err,
            ConnectionError::Protocol(ProtocolError::InvalidMagic)
        ));
    }

    #[tokio::test]
    async fn shutdown_signal_exits_connection_cleanly() {
        let TestConnection {
            writer: _writer,
            mut reader,
            handle: _handle,
            auth: _auth,
            shutdown_tx,
            join,
        } = spawn_connection();

        shutdown_tx.send(true).unwrap();

        assert_eq!(reader.read_frame().await.unwrap(), None);
        let state = join.await.unwrap().unwrap();
        assert_eq!(state, ConnectionState::Unauthenticated);
    }

    #[tokio::test]
    async fn join_room_replays_persisted_ciphertext_history_in_order() {
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let auth = test_authenticator();
        let storage = Arc::new(InMemoryStorage::new());
        let storage_trait: Arc<dyn ChatStorage> = storage.clone();

        let alice = spawn_connection_with_storage(
            ConnectionId(1),
            room_manager.clone(),
            session_registry.clone(),
            Arc::clone(&auth),
            Arc::clone(&storage_trait),
            50,
        );
        let mut alice_writer = alice.writer;
        let mut alice_reader = alice.reader;

        let alice_token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        alice_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: alice_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        alice_writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 10,
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 10 })
        );

        let ciphertexts = ["cipher-msg-1", "cipher-msg-2", "cipher-msg-3"];
        for (idx, body) in ciphertexts.iter().enumerate() {
            alice_writer
                .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                    10, *body,
                ))))
                .await
                .unwrap();
            match alice_reader.read_frame().await.unwrap().unwrap().message {
                Message::Ack(ack) => assert_eq!(ack.message_id, (idx + 1) as u64),
                other => panic!("expected Ack, got {other:?}"),
            }
        }

        // Verify opaque ciphertext bytes persisted inside storage.
        let persisted = storage.all_messages();
        assert_eq!(persisted.len(), 3);
        assert_eq!(persisted[0].ciphertext, b"cipher-msg-1");
        assert_eq!(persisted[2].ciphertext, b"cipher-msg-3");

        // Bob connects later and joins room 10 -> gets Ack(10) followed by chronological history.
        let bob = spawn_connection_with_storage(
            ConnectionId(2),
            room_manager,
            session_registry,
            Arc::clone(&auth),
            storage_trait,
            50,
        );
        let mut bob_writer = bob.writer;
        let mut bob_reader = bob.reader;

        let bob_token = auth
            .issue_token("bob", Role::User, Duration::from_secs(60))
            .unwrap();
        bob_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "bob".to_string(),
                token: bob_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        bob_writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 10,
            })))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 10 })
        );

        for (idx, expected) in ciphertexts.iter().enumerate() {
            assert_eq!(
                bob_reader.read_frame().await.unwrap().unwrap().message,
                Message::RoomMessage(
                    RoomMessagePayload::new(10, *expected).with_message_id((idx + 1) as u64),
                )
            );
        }

        drop((alice_writer, alice_reader, bob_writer, bob_reader));
        alice.join.await.unwrap().unwrap();
        bob.join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn offline_private_messages_buffered_and_flushed_on_reconnect() {
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let auth = test_authenticator();
        let storage = Arc::new(InMemoryStorage::new());
        let storage_trait: Arc<dyn ChatStorage> = storage.clone();

        let alice = spawn_connection_with_storage(
            ConnectionId(1),
            room_manager.clone(),
            session_registry.clone(),
            Arc::clone(&auth),
            Arc::clone(&storage_trait),
            50,
        );
        let mut alice_writer = alice.writer;
        let mut alice_reader = alice.reader;

        let alice_token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        alice_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: alice_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        // Bob is offline: Alice receives Acks and messages queue in offline_messages.
        for (idx, body) in ["offline-cipher-1", "offline-cipher-2"].iter().enumerate() {
            alice_writer
                .write_frame(&Frame::new(Message::PrivateMessage(
                    PrivateMessagePayload::new("bob", *body),
                )))
                .await
                .unwrap();
            match alice_reader.read_frame().await.unwrap().unwrap().message {
                Message::Ack(ack) => assert_eq!(ack.message_id, (idx + 1) as u64),
                other => panic!("expected Ack, got {other:?}"),
            }
        }
        assert_eq!(storage.offline_message_count("bob").await.unwrap(), 2);

        // Bob connects and authenticates -> receives AuthOk then both buffered DMs with message_id.
        let bob = spawn_connection_with_storage(
            ConnectionId(2),
            room_manager.clone(),
            session_registry.clone(),
            Arc::clone(&auth),
            Arc::clone(&storage_trait),
            50,
        );
        let mut bob_writer = bob.writer;
        let mut bob_reader = bob.reader;

        let bob_token = auth
            .issue_token("bob", Role::User, Duration::from_secs(60))
            .unwrap();
        bob_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "bob".to_string(),
                token: bob_token.clone(),
            })))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        for (idx, expected) in ["offline-cipher-1", "offline-cipher-2"].iter().enumerate() {
            let msg_id = (idx + 1) as u64;
            assert_eq!(
                bob_reader.read_frame().await.unwrap().unwrap().message,
                Message::PrivateMessage(
                    PrivateMessagePayload::new("bob", *expected).with_message_id(msg_id),
                )
            );
            bob_writer
                .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: msg_id })))
                .await
                .unwrap();
        }
        bob_writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );
        assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);

        drop((bob_writer, bob_reader));
        bob.join.await.unwrap().unwrap();

        // Subsequent reconnect gets 0 duplicate replays.
        let bob_reconnect = spawn_connection_with_storage(
            ConnectionId(3),
            room_manager,
            session_registry,
            Arc::clone(&auth),
            storage_trait,
            50,
        );
        let mut bob_r2_writer = bob_reconnect.writer;
        let mut bob_r2_reader = bob_reconnect.reader;

        bob_r2_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "bob".to_string(),
                token: bob_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            bob_r2_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );
        bob_r2_writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            bob_r2_reader.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );

        drop((alice_writer, alice_reader, bob_r2_writer, bob_r2_reader));
        alice.join.await.unwrap().unwrap();
        bob_reconnect.join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn cross_node_room_and_private_messages_route_via_pubsub_hub() {
        let hub = InMemoryPubSubHub::default();
        let pubsub1 = Arc::new(hub.node("node-1"));
        let pubsub2 = Arc::new(hub.node("node-2"));
        let mut rx2 = pubsub2.subscribe_events();

        let auth = test_authenticator();
        let node1_rooms = RoomManager::new();
        let node1_sessions = SessionRegistry::for_node("node-1");
        let node2_rooms = RoomManager::new();
        let node2_sessions = SessionRegistry::for_node("node-2");

        let alice = spawn_connection_full(
            ConnectionId(1),
            node1_rooms,
            node1_sessions,
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
            None,
            Some(pubsub1.clone() as Arc<dyn PubSubBackend>),
            50,
        );
        let bob = spawn_connection_full(
            ConnectionId(2),
            node2_rooms,
            node2_sessions,
            Arc::clone(&auth),
            DEFAULT_AUTH_TIMEOUT,
            None,
            Some(pubsub2.clone() as Arc<dyn PubSubBackend>),
            50,
        );

        let mut alice_writer = alice.writer;
        let mut alice_reader = alice.reader;
        let mut bob_writer = bob.writer;
        let mut bob_reader = bob.reader;

        for (username, writer, reader) in [
            ("alice", &mut alice_writer, &mut alice_reader),
            ("bob", &mut bob_writer, &mut bob_reader),
        ] {
            let token = auth
                .issue_token(username, Role::User, Duration::from_secs(60))
                .unwrap();
            writer
                .write_frame(&Frame::new(Message::Auth(AuthPayload {
                    username: username.to_string(),
                    token,
                })))
                .await
                .unwrap();
            assert_eq!(
                reader.read_frame().await.unwrap().unwrap().message,
                Message::AuthOk(AuthOkPayload)
            );
        }

        // Bob on node-2 joins room 30 -> node-2 subscribes to cluster room 30.
        bob_writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 30,
            })))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 30 })
        );
        assert!(hub.is_node_subscribed_to_room("node-2", 30));

        // Alice on node-1 joins and publishes to room 30 -> pubsub2 receives RoomBroadcast envelope.
        alice_writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 30,
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 30 })
        );
        alice_writer
            .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                30,
                "cipher-cross-node",
            ))))
            .await
            .unwrap();
        match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => assert!(ack.message_id >= 1),
            other => panic!("expected Ack, got {other:?}"),
        }
        assert_eq!(
            rx2.try_recv().unwrap(),
            PubSubEnvelope::RoomBroadcast {
                origin_node_id: "node-1".to_string(),
                room_id: 30,
                sender_username: "alice".to_string(),
                message_id: 1,
                message: "cipher-cross-node".to_string(),
            }
        );

        // Alice DMs Bob -> Ack + DirectMessage envelope published to node-2.
        alice_writer
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "cipher-dm-cross-node"),
            )))
            .await
            .unwrap();
        match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => assert!(ack.message_id >= 1),
            other => panic!("expected Ack, got {other:?}"),
        }
        assert_eq!(
            rx2.try_recv().unwrap(),
            PubSubEnvelope::DirectMessage {
                origin_node_id: "node-1".to_string(),
                target_node_id: "node-2".to_string(),
                sender_username: "alice".to_string(),
                recipient_username: "bob".to_string(),
                message_id: Some(1),
                message: "cipher-dm-cross-node".to_string(),
            }
        );

        // Bob disconnects from node-2 -> room 30 unsubscribes & subsequent DM returns 404.
        drop((bob_writer, bob_reader));
        bob.join.await.unwrap().unwrap();
        assert!(!hub.is_node_subscribed_to_room("node-2", 30));

        alice_writer
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "after disconnect"),
            )))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::Error(ErrorPayload {
                code: ERR_NOT_FOUND,
                message: "recipient 'bob' is not online".to_string(),
            })
        );

        drop((alice_writer, alice_reader));
        alice.join.await.unwrap().unwrap();
        assert!(!hub.is_node_subscribed_to_room("node-1", 30));
    }

    #[tokio::test]
    async fn single_node_presence_query_subscribe_and_typing_indicators() {
        let auth = test_authenticator();
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::for_node("solo-node");
        let presence_manager = PresenceManager::new();

        let (alice_client, alice_server) = duplex(4096);
        let (alice_cr, alice_cw) = tokio::io::split(alice_client);
        let (alice_sr, alice_sw) = tokio::io::split(alice_server);
        let mut alice_conn = Connection::new(
            ConnectionId(1),
            test_addr(),
            alice_sr,
            alice_sw,
            Arc::clone(&auth) as Arc<dyn Authenticator>,
            room_manager.clone(),
            session_registry.clone(),
        )
        .with_presence_manager(presence_manager.clone());
        let (alice_tx, alice_rx) = watch::channel(false);
        let alice_join = tokio::spawn(async move {
            alice_conn.run(alice_rx).await?;
            Ok::<_, ConnectionError>(alice_conn.state().clone())
        });
        let mut alice_writer = FrameWriter::new(alice_cw);
        let mut alice_reader = FrameReader::new(alice_cr);

        let alice_token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        alice_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: alice_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        // Alice watches Bob while offline, receives Ack + offline snapshot.
        alice_writer
            .write_frame(&Frame::new(Message::PresenceSubscribe(
                PresenceSubscribePayload {
                    username: "bob".to_string(),
                    subscribe: true,
                },
            )))
            .await
            .unwrap();
        assert!(matches!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(_)
        ));
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::PresenceUpdate(PresenceUpdatePayload {
                username: "bob".to_string(),
                online: false,
                node_id: String::new(),
            })
        );

        // Bob connects -> Alice gets live online PresenceUpdate.
        let (bob_client, bob_server) = duplex(4096);
        let (bob_cr, bob_cw) = tokio::io::split(bob_client);
        let (bob_sr, bob_sw) = tokio::io::split(bob_server);
        let mut bob_conn = Connection::new(
            ConnectionId(2),
            test_addr(),
            bob_sr,
            bob_sw,
            Arc::clone(&auth) as Arc<dyn Authenticator>,
            room_manager.clone(),
            session_registry.clone(),
        )
        .with_presence_manager(presence_manager.clone());
        let (_bob_tx, bob_rx) = watch::channel(false);
        let bob_join = tokio::spawn(async move {
            bob_conn.run(bob_rx).await?;
            Ok::<_, ConnectionError>(bob_conn.state().clone())
        });
        let mut bob_writer = FrameWriter::new(bob_cw);
        let mut bob_reader = FrameReader::new(bob_cr);

        let bob_token = auth
            .issue_token("bob", Role::User, Duration::from_secs(60))
            .unwrap();
        bob_writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "bob".to_string(),
                token: bob_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::PresenceUpdate(PresenceUpdatePayload {
                username: "bob".to_string(),
                online: true,
                node_id: "solo-node".to_string(),
            })
        );

        // PresenceQuery returns current online state.
        alice_writer
            .write_frame(&Frame::new(Message::PresenceQuery(PresenceQueryPayload {
                username: "bob".to_string(),
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::PresenceUpdate(PresenceUpdatePayload {
                username: "bob".to_string(),
                online: true,
                node_id: "solo-node".to_string(),
            })
        );

        // Typing before joining room fails with 403; after joining delivers stamped username.
        alice_writer
            .write_frame(&Frame::new(Message::TypingIndicator(
                TypingIndicatorPayload {
                    username: "alice".to_string(),
                    target: TypingTarget::Room(5),
                    is_typing: true,
                },
            )))
            .await
            .unwrap();
        match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
            other => panic!("expected 403 Forbidden, got {other:?}"),
        }

        for (w, r) in [
            (&mut alice_writer, &mut alice_reader),
            (&mut bob_writer, &mut bob_reader),
        ] {
            w.write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 5,
            })))
            .await
            .unwrap();
            assert_eq!(
                r.read_frame().await.unwrap().unwrap().message,
                Message::Ack(AckPayload { message_id: 5 })
            );
        }

        alice_writer
            .write_frame(&Frame::new(Message::TypingIndicator(
                TypingIndicatorPayload {
                    username: "spoofed".to_string(),
                    target: TypingTarget::Room(5),
                    is_typing: true,
                },
            )))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::TypingIndicator(TypingIndicatorPayload {
                username: "alice".to_string(),
                target: TypingTarget::Room(5),
                is_typing: true,
            })
        );

        // Direct typing indicator reaches Alice cleanly without ack/storage.
        bob_writer
            .write_frame(&Frame::new(Message::TypingIndicator(
                TypingIndicatorPayload {
                    username: "bob".to_string(),
                    target: TypingTarget::Direct("alice".to_string()),
                    is_typing: false,
                },
            )))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::TypingIndicator(TypingIndicatorPayload {
                username: "bob".to_string(),
                target: TypingTarget::Direct("alice".to_string()),
                is_typing: false,
            })
        );

        // Bob disconnects -> Alice receives live offline PresenceUpdate.
        drop((bob_writer, bob_reader));
        bob_join.await.unwrap().unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::PresenceUpdate(PresenceUpdatePayload {
                username: "bob".to_string(),
                online: false,
                node_id: String::new(),
            })
        );

        let _ = alice_tx.send(true);
        drop((alice_writer, alice_reader));
        alice_join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn idempotent_client_msg_id_deduplicates_room_and_private_retries() {
        let auth = test_authenticator();

        // Part A: With persistent InMemoryStorage.
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let storage = Arc::new(InMemoryStorage::new());
        let storage_trait: Arc<dyn ChatStorage> = storage.clone();

        let alice = spawn_connection_with_storage(
            ConnectionId(1),
            room_manager.clone(),
            session_registry.clone(),
            Arc::clone(&auth),
            Arc::clone(&storage_trait),
            50,
        );
        let bob = spawn_connection_with_storage(
            ConnectionId(2),
            room_manager,
            session_registry,
            Arc::clone(&auth),
            storage_trait,
            50,
        );
        let mut alice_writer = alice.writer;
        let mut alice_reader = alice.reader;
        let mut bob_writer = bob.writer;
        let mut bob_reader = bob.reader;

        for (user, w, r) in [
            ("alice", &mut alice_writer, &mut alice_reader),
            ("bob", &mut bob_writer, &mut bob_reader),
        ] {
            let token = auth
                .issue_token(user, Role::User, Duration::from_secs(60))
                .unwrap();
            w.write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: user.to_string(),
                token,
            })))
            .await
            .unwrap();
            assert_eq!(
                r.read_frame().await.unwrap().unwrap().message,
                Message::AuthOk(AuthOkPayload)
            );
            w.write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 21,
            })))
            .await
            .unwrap();
            assert_eq!(
                r.read_frame().await.unwrap().unwrap().message,
                Message::Ack(AckPayload { message_id: 21 })
            );
        }

        // Empty client_msg_id is rejected with 400 Bad Request.
        alice_writer
            .write_frame(&Frame::new(Message::RoomMessage(
                RoomMessagePayload::new(21, "cipher").with_client_msg_id("   "),
            )))
            .await
            .unwrap();
        match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_BAD_REQUEST),
            other => panic!("expected 400 Bad Request, got {other:?}"),
        }

        // Room retry with same client_msg_id deduplicates DB write & broadcast (outbound strips client_msg_id).
        let room_send =
            RoomMessagePayload::new(21, "cipher-room-once").with_client_msg_id("cli-room-1");
        alice_writer
            .write_frame(&Frame::new(Message::RoomMessage(room_send.clone())))
            .await
            .unwrap();
        let room_id = match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => ack.message_id,
            other => panic!("expected Ack, got {other:?}"),
        };
        alice_writer
            .write_frame(&Frame::new(Message::RoomMessage(room_send)))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload {
                message_id: room_id,
            })
        );
        assert_eq!(storage.all_messages().len(), 1);
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::RoomMessage(
                RoomMessagePayload::new(21, "cipher-room-once").with_message_id(room_id),
            )
        );

        // Private retry with same client_msg_id delivers once and stores once.
        let dm_send =
            PrivateMessagePayload::new("bob", "cipher-dm-once").with_client_msg_id("cli-dm-1");
        alice_writer
            .write_frame(&Frame::new(Message::PrivateMessage(dm_send.clone())))
            .await
            .unwrap();
        let dm_id = match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => ack.message_id,
            other => panic!("expected Ack, got {other:?}"),
        };
        alice_writer
            .write_frame(&Frame::new(Message::PrivateMessage(dm_send)))
            .await
            .unwrap();
        assert_eq!(
            alice_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: dm_id })
        );
        assert_eq!(storage.all_messages().len(), 2);
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "cipher-dm-once").with_message_id(dm_id),
            )
        );

        bob_writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );

        drop((alice_writer, alice_reader, bob_writer, bob_reader));
        alice.join.await.unwrap().unwrap();
        bob.join.await.unwrap().unwrap();

        // Part B: Storage-less mode using IdempotencyStore.
        let room_mgr_2 = RoomManager::new();
        let session_reg_2 = SessionRegistry::new();
        let shared_idem = IdempotencyStore::new(64);
        let spawn_no_storage = |id: ConnectionId| {
            let (client_stream, server_stream) = duplex(4096);
            let (client_read, client_write) = tokio::io::split(client_stream);
            let (server_read, server_write) = tokio::io::split(server_stream);
            let mut conn = Connection::new(
                id,
                test_addr(),
                server_read,
                server_write,
                Arc::clone(&auth) as Arc<dyn Authenticator>,
                room_mgr_2.clone(),
                session_reg_2.clone(),
            )
            .with_idempotency_store(shared_idem.clone());
            let (tx, rx) = watch::channel(false);
            let join = tokio::spawn(async move {
                conn.run(rx).await?;
                Ok::<_, ConnectionError>(conn.state().clone())
            });
            (
                FrameWriter::new(client_write),
                FrameReader::new(client_read),
                tx,
                join,
            )
        };
        let (mut aw, mut ar, _atx, ajoin) = spawn_no_storage(ConnectionId(10));
        let (mut bw, mut br, _btx, bjoin) = spawn_no_storage(ConnectionId(11));
        for (user, w, r) in [("alice", &mut aw, &mut ar), ("bob", &mut bw, &mut br)] {
            let token = auth
                .issue_token(user, Role::User, Duration::from_secs(60))
                .unwrap();
            w.write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: user.to_string(),
                token,
            })))
            .await
            .unwrap();
            assert_eq!(
                r.read_frame().await.unwrap().unwrap().message,
                Message::AuthOk(AuthOkPayload)
            );
        }
        let no_store_dm =
            PrivateMessagePayload::new("bob", "ephemeral-dm").with_client_msg_id("no-store-key");
        aw.write_frame(&Frame::new(Message::PrivateMessage(no_store_dm.clone())))
            .await
            .unwrap();
        let first_id = match ar.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => ack.message_id,
            other => panic!("expected Ack, got {other:?}"),
        };
        aw.write_frame(&Frame::new(Message::PrivateMessage(no_store_dm)))
            .await
            .unwrap();
        assert_eq!(
            ar.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload {
                message_id: first_id,
            })
        );
        assert_eq!(
            br.read_frame().await.unwrap().unwrap().message,
            Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "ephemeral-dm").with_message_id(first_id),
            )
        );
        bw.write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            br.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );
        drop((aw, ar, bw, br));
        ajoin.await.unwrap().unwrap();
        bjoin.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unacked_delivery_retries_until_client_ack_and_requeues_on_disconnect() {
        let auth = test_authenticator();
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let storage = Arc::new(InMemoryStorage::new());
        let storage_trait: Arc<dyn ChatStorage> = storage.clone();
        let reliability = ReliabilityConfig {
            ack_timeout_ms: 40,
            max_retries: 2,
            max_retry_backoff_ms: 80,
            ..ReliabilityConfig::default()
        };

        let spawn_reliable = |id: ConnectionId| {
            let (client_stream, server_stream) = duplex(4096);
            let (client_read, client_write) = tokio::io::split(client_stream);
            let (server_read, server_write) = tokio::io::split(server_stream);
            let mut conn = Connection::new(
                id,
                test_addr(),
                server_read,
                server_write,
                Arc::clone(&auth) as Arc<dyn Authenticator>,
                room_manager.clone(),
                session_registry.clone(),
            )
            .with_storage(Arc::clone(&storage_trait))
            .with_reliability_config(reliability.clone());
            let (tx, rx) = watch::channel(false);
            let join = tokio::spawn(async move {
                conn.run(rx).await?;
                Ok::<_, ConnectionError>(conn.state().clone())
            });
            (
                FrameWriter::new(client_write),
                FrameReader::new(client_read),
                tx,
                join,
            )
        };

        let (mut alice_w, mut alice_r, _atx, alice_j) = spawn_reliable(ConnectionId(1));
        let (mut bob_w, mut bob_r, _btx, bob_j) = spawn_reliable(ConnectionId(2));

        for (user, w, r) in [
            ("alice", &mut alice_w, &mut alice_r),
            ("bob", &mut bob_w, &mut bob_r),
        ] {
            let token = auth
                .issue_token(user, Role::User, Duration::from_secs(60))
                .unwrap();
            w.write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: user.to_string(),
                token,
            })))
            .await
            .unwrap();
            assert_eq!(
                r.read_frame().await.unwrap().unwrap().message,
                Message::AuthOk(AuthOkPayload)
            );
        }

        // DM 1: Bob reads initial + retried frame, then sends Ack(id1).
        alice_w
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "retry-until-acked"),
            )))
            .await
            .unwrap();
        let id1 = match alice_r.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => ack.message_id,
            other => panic!("expected Ack, got {other:?}"),
        };
        let expected1 = Message::PrivateMessage(
            PrivateMessagePayload::new("bob", "retry-until-acked").with_message_id(id1),
        );
        assert_eq!(
            bob_r.read_frame().await.unwrap().unwrap().message,
            expected1
        );
        assert_eq!(storage.offline_message_count("bob").await.unwrap(), 1);

        // Wait for first retry due to missing Ack.
        let retry_frame = tokio::time::timeout(Duration::from_secs(2), bob_r.read_frame())
            .await
            .expect("timed out waiting for DM retry")
            .unwrap()
            .unwrap();
        assert_eq!(retry_frame.message, expected1);

        // Client acks DM 1 and verifies durable ack + offline cleanup + no further retries.
        bob_w
            .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: id1 })))
            .await
            .unwrap();
        bob_w
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            bob_r.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );
        assert!(storage.is_message_acked("bob", id1).await.unwrap());
        assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);
        tokio::time::sleep(Duration::from_millis(70)).await;
        bob_w
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            bob_r.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );

        // DM 2: Bob receives DM 2 but disconnects WITHOUT acking -> re-queued offline automatically.
        alice_w
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "unacked-before-drop"),
            )))
            .await
            .unwrap();
        let id2 = match alice_r.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => ack.message_id,
            other => panic!("expected Ack, got {other:?}"),
        };
        assert_eq!(
            bob_r.read_frame().await.unwrap().unwrap().message,
            Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "unacked-before-drop").with_message_id(id2),
            )
        );
        drop((bob_w, bob_r));
        bob_j.await.unwrap().unwrap();
        assert_eq!(storage.offline_message_count("bob").await.unwrap(), 1);

        // Bob reconnects -> receives DM 2 again, sends Ack(id2) -> offline queue clears.
        let (mut bob2_w, mut bob2_r, _b2tx, bob2_j) = spawn_reliable(ConnectionId(3));
        let bob_token = auth
            .issue_token("bob", Role::User, Duration::from_secs(60))
            .unwrap();
        bob2_w
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "bob".to_string(),
                token: bob_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            bob2_r.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );
        assert_eq!(
            bob2_r.read_frame().await.unwrap().unwrap().message,
            Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "unacked-before-drop").with_message_id(id2),
            )
        );
        bob2_w
            .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: id2 })))
            .await
            .unwrap();
        bob2_w
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            bob2_r.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );
        assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);

        drop((alice_w, alice_r, bob2_w, bob2_r));
        alice_j.await.unwrap().unwrap();
        bob2_j.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rate_limiter_throttles_bursts_while_exempting_acks() {
        let auth = test_authenticator();
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let storage = Arc::new(InMemoryStorage::new());
        let security = SecurityConfig {
            rate_limit: RateLimitConfig {
                messages_per_sec: 1,
                burst_size: 4,
                typing_per_sec: 1,
                typing_burst_size: 1,
                auth_attempts_per_min: 5,
            },
            ..SecurityConfig::default()
        };

        let (client_stream, server_stream) = duplex(8192);
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let mut conn = Connection::new(
            ConnectionId(1),
            test_addr(),
            server_read,
            server_write,
            Arc::clone(&auth) as Arc<dyn Authenticator>,
            room_manager,
            session_registry,
        )
        .with_storage(Arc::clone(&storage) as Arc<dyn ChatStorage>)
        .with_security_config(security);
        let (tx, rx) = watch::channel(false);
        let join = tokio::spawn(async move {
            conn.run(rx).await?;
            Ok::<_, ConnectionError>(conn.state().clone())
        });
        let mut writer = FrameWriter::new(client_write);
        let mut reader = FrameReader::new(client_read);

        let token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        // Exhaust general bucket (burst_size == 4): 4 pings allowed, 5th returns 429.
        for _ in 0..4 {
            writer
                .write_frame(&Frame::new(Message::Ping(PingPayload)))
                .await
                .unwrap();
            assert_eq!(
                reader.read_frame().await.unwrap().unwrap().message,
                Message::Pong(PongPayload)
            );
        }
        writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_TOO_MANY_REQUESTS),
            other => panic!("expected 429 rate limit error, got {other:?}"),
        }

        // Ack frames remain completely exempt even while general & typing buckets are empty.
        writer
            .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: 999 })))
            .await
            .unwrap();

        // Typing bucket is independent: 1 allowed, 2nd returns 429.
        writer
            .write_frame(&Frame::new(Message::TypingIndicator(
                TypingIndicatorPayload {
                    username: "alice".to_string(),
                    target: TypingTarget::Direct("bob".to_string()),
                    is_typing: true,
                },
            )))
            .await
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::TypingIndicator(
                TypingIndicatorPayload {
                    username: "alice".to_string(),
                    target: TypingTarget::Direct("bob".to_string()),
                    is_typing: false,
                },
            )))
            .await
            .unwrap();
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_TOO_MANY_REQUESTS),
            other => panic!("expected 429 typing limit error, got {other:?}"),
        }

        let audits = storage.list_audit_logs(20).await.unwrap();
        assert!(
            audits
                .iter()
                .any(|entry| entry.event_type == "rate_limit_exceeded"
                    && entry.outcome == "denied")
        );

        let _ = tx.send(true);
        join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn input_validation_and_message_size_and_subscription_limits() {
        let auth = test_authenticator();
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let security = SecurityConfig {
            max_message_bytes: 16,
            max_rooms_per_conn: 1,
            max_presence_watches_per_conn: 1,
            ..SecurityConfig::default()
        };

        let (client_stream, server_stream) = duplex(8192);
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let mut conn = Connection::new(
            ConnectionId(1),
            test_addr(),
            server_read,
            server_write,
            Arc::clone(&auth) as Arc<dyn Authenticator>,
            room_manager,
            session_registry,
        )
        .with_security_config(security);
        let (tx, rx) = watch::channel(false);
        let join = tokio::spawn(async move {
            conn.run(rx).await?;
            Ok::<_, ConnectionError>(conn.state().clone())
        });
        let mut writer = FrameWriter::new(client_write);
        let mut reader = FrameReader::new(client_read);

        let token = auth
            .issue_token("alice", Role::User, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        // Max 1 room subscription: room 1 succeeds, room 2 fails with 400.
        writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 1,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 1 })
        );
        writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 2,
            })))
            .await
            .unwrap();
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_BAD_REQUEST),
            other => panic!("expected 400 room cap error, got {other:?}"),
        }

        // Max 1 presence watch: bob succeeds, carol fails with 400.
        writer
            .write_frame(&Frame::new(Message::PresenceSubscribe(
                PresenceSubscribePayload {
                    username: "bob".to_string(),
                    subscribe: true,
                },
            )))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 0 })
        );
        assert!(matches!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::PresenceUpdate(_)
        ));
        writer
            .write_frame(&Frame::new(Message::PresenceSubscribe(
                PresenceSubscribePayload {
                    username: "carol".to_string(),
                    subscribe: true,
                },
            )))
            .await
            .unwrap();
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_BAD_REQUEST),
            other => panic!("expected 400 presence cap error, got {other:?}"),
        }

        // Oversized RoomMessage & PrivateMessage (> 16 bytes) rejected with 413.
        writer
            .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                1,
                "12345678901234567",
            ))))
            .await
            .unwrap();
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_PAYLOAD_TOO_LARGE),
            other => panic!("expected 413 payload too large error, got {other:?}"),
        }
        writer
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", "12345678901234567"),
            )))
            .await
            .unwrap();
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_PAYLOAD_TOO_LARGE),
            other => panic!("expected 413 payload too large error, got {other:?}"),
        }

        let _ = tx.send(true);
        join.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rbac_db_roles_kick_ban_unban_and_audit_logging() {
        let auth = test_authenticator();
        let room_manager = RoomManager::new();
        let session_registry = SessionRegistry::new();
        let storage = Arc::new(InMemoryStorage::new());
        let storage_trait: Arc<dyn ChatStorage> = storage.clone();

        storage.upsert_user("admin", "admin").await.unwrap();
        storage.upsert_user("moduser", "moderator").await.unwrap();
        storage.upsert_user("alice", "user").await.unwrap();

        let spawn_conn = |id: ConnectionId| {
            let (client_stream, server_stream) = duplex(8192);
            let (client_read, client_write) = tokio::io::split(client_stream);
            let (server_read, server_write) = tokio::io::split(server_stream);
            let mut conn = Connection::new(
                id,
                test_addr(),
                server_read,
                server_write,
                Arc::clone(&auth) as Arc<dyn Authenticator>,
                room_manager.clone(),
                session_registry.clone(),
            )
            .with_storage(Arc::clone(&storage_trait));
            let (tx, rx) = watch::channel(false);
            let join = tokio::spawn(async move {
                conn.run(rx).await?;
                Ok::<_, ConnectionError>(conn.state().clone())
            });
            (
                FrameWriter::new(client_write),
                FrameReader::new(client_read),
                tx,
                join,
            )
        };

        let (mut admin_w, mut admin_r, _atx, admin_j) = spawn_conn(ConnectionId(1));
        let (mut mod_w, mut mod_r, _mtx, mod_j) = spawn_conn(ConnectionId(2));
        let (mut alice_w, mut alice_r, _alx, alice_j) = spawn_conn(ConnectionId(3));

        // Intentionally issue Role::User JWT even for admin & moduser -> DB role overrides/governs.
        for (user, w, r) in [
            ("admin", &mut admin_w, &mut admin_r),
            ("moduser", &mut mod_w, &mut mod_r),
            ("alice", &mut alice_w, &mut alice_r),
        ] {
            let token = auth
                .issue_token(user, Role::User, Duration::from_secs(60))
                .unwrap();
            w.write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: user.to_string(),
                token,
            })))
            .await
            .unwrap();
            assert_eq!(
                r.read_frame().await.unwrap().unwrap().message,
                Message::AuthOk(AuthOkPayload)
            );
        }

        // Alice tries to kick moduser -> denied 403.
        alice_w
            .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
                command: AdminCommand::KickFromRoom {
                    room_id: 7,
                    target_username: "moduser".to_string(),
                },
            })))
            .await
            .unwrap();
        match alice_r.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
            other => panic!("expected 403 forbidden, got {other:?}"),
        }

        // Alice joins room 7; moduser kicks alice -> alice receives Error(403) & is removed.
        alice_w
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
                room_id: 7,
            })))
            .await
            .unwrap();
        assert_eq!(
            alice_r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 7 })
        );
        mod_w
            .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
                command: AdminCommand::KickFromRoom {
                    room_id: 7,
                    target_username: "alice".to_string(),
                },
            })))
            .await
            .unwrap();
        assert_eq!(
            mod_r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 7 })
        );
        match alice_r.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
            other => panic!("expected kick error, got {other:?}"),
        }

        // Moderator tries to ban admin -> 403; Admin bans alice -> alice forced disconnect!
        mod_w
            .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
                command: AdminCommand::BanUser {
                    target_username: "admin".to_string(),
                    reason: "nope".to_string(),
                },
            })))
            .await
            .unwrap();
        match mod_r.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
            other => panic!("expected 403 forbidden, got {other:?}"),
        }

        admin_w
            .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
                command: AdminCommand::BanUser {
                    target_username: "alice".to_string(),
                    reason: "policy violation".to_string(),
                },
            })))
            .await
            .unwrap();
        assert_eq!(
            admin_r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 0 })
        );
        match alice_r.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
            other => panic!("expected ban disconnect error, got {other:?}"),
        }
        assert_eq!(alice_r.read_frame().await.unwrap(), None);
        alice_j.await.unwrap().unwrap();

        // Admin unbans alice & promotes alice to moderator; alice can authenticate again.
        admin_w
            .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
                command: AdminCommand::UnbanUser {
                    target_username: "alice".to_string(),
                },
            })))
            .await
            .unwrap();
        assert_eq!(
            admin_r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 0 })
        );
        admin_w
            .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
                command: AdminCommand::SetUserRole {
                    target_username: "alice".to_string(),
                    role: "moderator".to_string(),
                },
            })))
            .await
            .unwrap();
        assert_eq!(
            admin_r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 0 })
        );

        let audits = storage.list_audit_logs(50).await.unwrap();
        assert!(
            audits
                .iter()
                .any(|entry| entry.event_type == "admin_ban_user" && entry.outcome == "success")
        );
        assert!(
            audits
                .iter()
                .any(|entry| entry.event_type == "admin_unban_user" && entry.outcome == "success")
        );

        drop((admin_w, admin_r, mod_w, mod_r));
        admin_j.await.unwrap().unwrap();
        mod_j.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn oversized_frame_returns_413_and_records_audit_log() {
        let auth = test_authenticator();
        let storage = Arc::new(InMemoryStorage::new());
        let storage_trait: Arc<dyn ChatStorage> = storage.clone();

        let (client_stream, server_stream) = duplex(8192);
        let (client_read, mut client_raw_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let (tx, rx) = watch::channel(false);

        let security_cfg = config::SecurityConfig {
            max_frame_bytes: 64,
            max_message_bytes: 32,
            ..config::SecurityConfig::default()
        };
        let mut conn = Connection::new(
            ConnectionId(55),
            test_addr(),
            server_read,
            server_write,
            auth,
            RoomManager::new(),
            SessionRegistry::new(),
        )
        .with_storage(storage_trait)
        .with_security_config(security_cfg);
        let join = tokio::spawn(async move { conn.run(rx).await });

        // Write a valid header whose payload length (128) exceeds max_frame_bytes (64).
        let mut raw_header = [0u8; protocol::HEADER_SIZE];
        raw_header[0..2].copy_from_slice(&MAGIC.to_be_bytes());
        raw_header[2] = Version::V1.as_u8();
        raw_header[3] = MessageType::RoomMessage as u8;
        raw_header[4..8].copy_from_slice(&128u32.to_be_bytes());
        client_raw_write.write_all(&raw_header).await.unwrap();
        client_raw_write.flush().await.unwrap();

        let mut reader = FrameReader::new(client_read);
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_PAYLOAD_TOO_LARGE),
            other => panic!("expected 413 Error frame, got {other:?}"),
        }

        let res = join.await.unwrap();
        assert!(matches!(
            res,
            Err(ConnectionError::Protocol(ProtocolError::FrameTooLarge))
        ));

        let audits = storage.list_audit_logs(10).await.unwrap();
        assert!(
            audits
                .iter()
                .any(|entry| entry.event_type == "frame_too_large" && entry.outcome == "denied")
        );
        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn rate_limit_audit_logging_is_throttled_within_cooldown() {
        let auth = test_authenticator();
        let storage = Arc::new(InMemoryStorage::new());
        let storage_trait: Arc<dyn ChatStorage> = storage.clone();

        let (client_stream, server_stream) = duplex(8192);
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let (tx, rx) = watch::channel(false);

        let security_cfg = config::SecurityConfig {
            rate_limit: config::RateLimitConfig {
                messages_per_sec: 1,
                burst_size: 1,
                typing_per_sec: 1,
                typing_burst_size: 1,
                auth_attempts_per_min: 10,
            },
            ..config::SecurityConfig::default()
        };
        let mut conn = Connection::new(
            ConnectionId(56),
            test_addr(),
            server_read,
            server_write,
            auth.clone(),
            RoomManager::new(),
            SessionRegistry::new(),
        )
        .with_storage(storage_trait)
        .with_security_config(security_cfg);
        let join = tokio::spawn(async move { conn.run(rx).await });

        let mut writer = FrameWriter::new(client_write);
        let mut reader = FrameReader::new(client_read);

        let token = auth
            .issue_token("alice", auth::Role::User, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        // Consume the single general token with Ping -> Pong.
        writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );

        // Trigger 4 rapid rate-limited Pings -> all return 429, but only 1 audit row is persisted.
        for _ in 0..4 {
            writer
                .write_frame(&Frame::new(Message::Ping(PingPayload)))
                .await
                .unwrap();
            match reader.read_frame().await.unwrap().unwrap().message {
                Message::Error(err) => assert_eq!(err.code, ERR_TOO_MANY_REQUESTS),
                other => panic!("expected 429 error, got {other:?}"),
            }
        }

        let audits = storage.list_audit_logs(20).await.unwrap();
        let rate_limit_audits = audits
            .iter()
            .filter(|entry| entry.event_type == "rate_limit_exceeded")
            .count();
        assert_eq!(rate_limit_audits, 1);

        let _ = tx.send(true);
        drop((writer, reader));
        join.await.unwrap().unwrap();
    }
}
