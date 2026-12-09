use async_trait::async_trait;

use crate::error::StorageError;
use crate::models::{
    NewAuditLog, NewPrivateMessage, NewRoomMessage, PersistOutcome, StoredAuditLog, StoredMessage,
    StoredRoom, StoredUser,
};

/// Durable persistence contract for users, rooms, encrypted message history, and offline queues.
///
/// All message persistence methods store and return opaque ciphertext payloads only.
/// Server-side plaintext or body search methods are intentionally excluded.
#[async_trait]
pub trait ChatStorage: Send + Sync {
    /// Creates or updates a user's metadata record (username + role).
    async fn upsert_user(&self, username: &str, role: &str) -> Result<StoredUser, StorageError>;

    /// Ensures a user record exists on login with `default_role` when absent, preserving any
    /// existing authoritative role and ban status already stored in the database.
    async fn ensure_user_on_login(
        &self,
        username: &str,
        default_role: &str,
    ) -> Result<StoredUser, StorageError>;

    /// Updates an existing user's authoritative RBAC role, returning `NotFound` if absent.
    async fn update_user_role(
        &self,
        username: &str,
        role: &str,
    ) -> Result<StoredUser, StorageError>;

    /// Updates an existing user's ban status and optional reason (clears reason when unbanned).
    async fn set_user_banned(
        &self,
        username: &str,
        banned: bool,
        reason: Option<&str>,
    ) -> Result<StoredUser, StorageError>;

    /// Persists a structured security or administration audit log entry.
    async fn record_audit_log(&self, entry: NewAuditLog) -> Result<StoredAuditLog, StorageError>;

    /// Fetches up to `limit` of the most recent audit log entries in ascending order.
    async fn list_audit_logs(&self, limit: usize) -> Result<Vec<StoredAuditLog>, StorageError>;

    /// Updates a user's public E2EE key bundle.
    async fn set_user_public_key(
        &self,
        username: &str,
        public_key: Vec<u8>,
    ) -> Result<StoredUser, StorageError>;

    /// Fetches a user record by username, if present.
    async fn get_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<StoredUser>, StorageError>;

    /// Ensures a room row exists for `room_id`, returning its metadata.
    async fn ensure_room(
        &self,
        room_id: u64,
        name: Option<&str>,
        created_by: Option<i64>,
    ) -> Result<StoredRoom, StorageError>;

    /// Persists an encrypted room message blob and returns the assigned metadata and ID.
    async fn store_room_message(&self, msg: NewRoomMessage) -> Result<StoredMessage, StorageError>;

    /// Persists an encrypted room message idempotently using optional `(sender_username, client_msg_id)`.
    async fn store_room_message_idempotent(
        &self,
        msg: NewRoomMessage,
    ) -> Result<PersistOutcome, StorageError>;

    /// Fetches up to `limit` of the most recent encrypted messages in `room_id` in ascending order.
    async fn fetch_room_history(
        &self,
        room_id: u64,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, StorageError>;

    /// Fetches up to `limit` encrypted messages in `room_id` strictly older than `before_message_id`
    /// (or the most recent `limit` when `before_message_id` is `None`), returned in ascending order.
    async fn fetch_room_history_before(
        &self,
        room_id: u64,
        before_message_id: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, StorageError>;

    /// Persists an encrypted direct message, optionally enqueueing it for offline delivery.
    async fn store_private_message(
        &self,
        msg: NewPrivateMessage,
    ) -> Result<StoredMessage, StorageError>;

    /// Persists an encrypted direct message idempotently using optional `(sender_username, client_msg_id)`.
    async fn store_private_message_idempotent(
        &self,
        msg: NewPrivateMessage,
    ) -> Result<PersistOutcome, StorageError>;

    /// Enqueues an existing persisted `message_id` for `recipient_username` if not yet acknowledged.
    async fn enqueue_offline_message(
        &self,
        recipient_username: &str,
        message_id: u64,
    ) -> Result<bool, StorageError>;

    /// Lists queued offline encrypted messages for `recipient_username` in FIFO order without removing them.
    async fn list_offline_messages(
        &self,
        recipient_username: &str,
    ) -> Result<Vec<StoredMessage>, StorageError>;

    /// Atomically drains and returns all queued offline encrypted messages for `recipient_username` in FIFO order.
    async fn flush_offline_messages(
        &self,
        recipient_username: &str,
    ) -> Result<Vec<StoredMessage>, StorageError>;

    /// Returns the number of queued offline messages currently pending for `recipient_username`.
    async fn offline_message_count(&self, recipient_username: &str) -> Result<usize, StorageError>;

    /// Durably records a recipient's delivery acknowledgement for `message_id` and dequeues any offline copy.
    ///
    /// Returns `true` when this call recorded the acknowledgement for the first time.
    async fn ack_message(
        &self,
        recipient_username: &str,
        message_id: u64,
    ) -> Result<bool, StorageError>;

    /// Returns `true` if `recipient_username` has already acknowledged `message_id`.
    async fn is_message_acked(
        &self,
        recipient_username: &str,
        message_id: u64,
    ) -> Result<bool, StorageError>;

    /// Durably records that `reader_username` has read `message_id`.
    /// Returns `true` if this call recorded the read receipt for the first time.
    async fn record_read_receipt(
        &self,
        reader_username: &str,
        message_id: u64,
    ) -> Result<bool, StorageError>;

    /// Lists usernames that have recorded a read receipt for `message_id`.
    async fn list_read_receipts(&self, message_id: u64) -> Result<Vec<String>, StorageError>;

    /// GDPR erasure: deletes a user's messages, offline queues, acks, read receipts, and user row,
    /// anonymizing references in audit logs. Returns total deleted rows.
    async fn delete_user_data(&self, username: &str) -> Result<u64, StorageError>;

    /// Retention policy: deletes messages older than `older_than_secs` seconds.
    /// Returns the number of deleted messages.
    async fn purge_messages_older_than(&self, older_than_secs: u64) -> Result<u64, StorageError>;
}
