use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use auth::{AuthenticatedUser, Authenticator};
use config::ReliabilityConfig;
use protocol::{
    AckPayload, AuthFailedPayload, AuthOkPayload, ErrorPayload, Frame, Message, PongPayload,
    PresenceUpdatePayload, PrivateMessagePayload, ProtocolError, RoomMessagePayload,
    TypingIndicatorPayload, TypingTarget,
};
use pubsub::{PubSubBackend, PubSubEnvelope, PubSubError};
use storage::{
    ChatStorage, DEFAULT_HISTORY_LIMIT, MediaRef, NewPrivateMessage, NewRoomMessage, StorageError,
    validate_optional_client_msg_id as validate_client_msg_id_storage,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::error::{SendError, TrySendError};
use tokio::sync::{mpsc, watch};

use crate::error::{
    ConnectionError, ERR_BAD_REQUEST, ERR_FORBIDDEN, ERR_INTERNAL_ERROR, ERR_NOT_FOUND,
    ERR_PROTOCOL_ERROR, ERR_UNAUTHORIZED,
};
use crate::framed::{FrameReader, FrameWriter};
use crate::presence::PresenceManager;
use crate::reliability::{DeliveryKind, DeliveryTracker, IdempotencyStore};
use crate::room::RoomManager;
use crate::session::{DirectDelivery, SessionRegistry};

const OUTBOUND_CHANNEL_CAPACITY: usize = 256;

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
}

impl ConnectionHandle {
    #[cfg(test)]
    pub(crate) fn new_for_test(
        id: ConnectionId,
        peer_addr: SocketAddr,
        capacity: usize,
    ) -> (Self, mpsc::Receiver<Frame>) {
        let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
        let handle = Self {
            id,
            peer_addr,
            outbound_tx,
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
    // Retained internally so `outbound_rx.recv()` suspends even before external registries clone a handle.
    handle: ConnectionHandle,
    authenticator: Arc<dyn Authenticator>,
    room_manager: RoomManager,
    session_registry: SessionRegistry,
    presence_manager: PresenceManager,
    delivery_tracker: DeliveryTracker,
    idempotency_store: IdempotencyStore,
    storage: Option<Arc<dyn ChatStorage>>,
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
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let handle = ConnectionHandle {
            id,
            peer_addr,
            outbound_tx,
        };

        Self {
            id,
            peer_addr,
            state: ConnectionState::Unauthenticated,
            reader: FrameReader::new(reader),
            writer: FrameWriter::new(writer),
            outbound_rx,
            handle,
            authenticator,
            room_manager,
            session_registry,
            presence_manager: PresenceManager::new(),
            delivery_tracker: DeliveryTracker::default(),
            idempotency_store: IdempotencyStore::default(),
            storage: None,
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

    /// Configures per-connection delivery retry, backoff, and acknowledgement bounds.
    pub fn with_reliability_config(mut self, config: ReliabilityConfig) -> Self {
        self.delivery_tracker = DeliveryTracker::new(&config);
        self
    }

    /// Attaches a shared [`IdempotencyStore`] used when persistent storage is not configured.
    pub fn with_idempotency_store(mut self, idempotency_store: IdempotencyStore) -> Self {
        self.idempotency_store = idempotency_store;
        self
    }

    /// Attaches a persistent [`ChatStorage`] backend to this connection.
    pub fn with_storage(mut self, storage: Arc<dyn ChatStorage>) -> Self {
        self.storage = Some(storage);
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
                _ = tokio::time::sleep_until(auth_deadline), if !self.state.is_authenticated() => {
                    tracing::warn!(
                        connection_id = %self.id,
                        peer = %self.peer_addr,
                        timeout_ms = self.auth_timeout.as_millis(),
                        "closing unauthenticated connection after auth timeout"
                    );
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
                            if !self.handle_frame(frame).await? {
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
                            if !matches!(proto_err, ProtocolError::UnexpectedEof) {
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
        Ok(Some(trimmed.to_string()))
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

                match self
                    .authenticator
                    .authenticate(&payload.username, &payload.token)
                {
                    Ok(user) => {
                        if let Some(storage) = self.storage.clone()
                            && let Err(err) = storage
                                .upsert_user(&user.username, &user.role.to_string())
                                .await
                        {
                            self.send_storage_error("upsert_user", err).await?;
                            return Ok(true);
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
                        self.state = ConnectionState::Authenticated(user);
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
                            username = %payload.username,
                            error = %err,
                            "authentication failed"
                        );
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
                tracing::debug!(
                    connection_id = %self.id,
                    room_id = payload.room_id,
                    history_count = history.len(),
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
                self.room_manager
                    .broadcast(room_id, broadcast_frame, Some(self.id))
                    .await;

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
                        if self.session_registry.is_online(&recipient) {
                            let _ = self
                                .session_registry
                                .send_to_user(&recipient, dm_frame, None)
                                .await;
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
                        self.room_manager
                            .broadcast(
                                room_id,
                                Frame::new(Message::TypingIndicator(outbound)),
                                Some(self.id),
                            )
                            .await;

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
                        self.session_registry
                            .send_to_user(
                                &recipient,
                                Frame::new(Message::TypingIndicator(outbound)),
                                Some(self.id),
                            )
                            .await;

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
            Message::AuthOk(_)
            | Message::AuthFailed(_)
            | Message::Error(_)
            | Message::PresenceUpdate(_) => {
                self.send_error(ERR_BAD_REQUEST, "unexpected client message type")
                    .await?;
                Ok(true)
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
    use config::ReliabilityConfig;
    use protocol::{
        AckPayload, AuthFailedPayload, AuthOkPayload, AuthPayload, ErrorPayload, Frame,
        JoinRoomPayload, LeaveRoomPayload, MAGIC, Message, MessageType, PingPayload, PongPayload,
        PresenceQueryPayload, PresenceSubscribePayload, PresenceUpdatePayload,
        PrivateMessagePayload, ProtocolError, RoomMessagePayload, TypingIndicatorPayload,
        TypingTarget, Version,
    };
    use pubsub::{InMemoryPubSubHub, PubSubBackend, PubSubEnvelope};
    use storage::{ChatStorage, InMemoryStorage};
    use tokio::io::{AsyncWriteExt, duplex};
    use tokio::sync::watch;

    use super::{Connection, ConnectionId, ConnectionState, DEFAULT_AUTH_TIMEOUT};
    use crate::error::{
        ConnectionError, ERR_BAD_REQUEST, ERR_FORBIDDEN, ERR_NOT_FOUND, ERR_PROTOCOL_ERROR,
        ERR_UNAUTHORIZED,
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
}
