use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use chrono::Utc;

use crate::error::StorageError;
use crate::models::{
    NewAuditLog, NewPrivateMessage, NewRoomMessage, PersistOutcome, StoredAuditLog, StoredMessage,
    StoredRoom, StoredUser, clamp_history_limit, default_room_name, validate_audit_event_type,
    validate_audit_outcome, validate_ciphertext, validate_message_id,
    validate_optional_client_msg_id, validate_optional_detail, validate_optional_media_key,
    validate_optional_peer_addr, validate_role, validate_room_id, validate_room_name,
    validate_username,
};
use crate::repository::ChatStorage;

#[derive(Debug)]
struct MemoryState {
    next_user_id: i64,
    next_message_id: u64,
    next_audit_id: i64,
    users: HashMap<String, StoredUser>,
    rooms: HashMap<u64, StoredRoom>,
    messages: Vec<StoredMessage>,
    message_by_id: HashMap<u64, usize>,
    client_msg_index: HashMap<(String, String), usize>,
    room_message_indices: HashMap<u64, Vec<usize>>,
    offline_queues: HashMap<String, Vec<usize>>,
    acked_messages: HashSet<(String, u64)>,
    read_receipts: HashMap<u64, HashSet<String>>,
    audit_logs: Vec<StoredAuditLog>,
}

impl Default for MemoryState {
    fn default() -> Self {
        Self {
            next_user_id: 1,
            next_message_id: 1,
            next_audit_id: 1,
            users: HashMap::new(),
            rooms: HashMap::new(),
            messages: Vec::new(),
            message_by_id: HashMap::new(),
            client_msg_index: HashMap::new(),
            room_message_indices: HashMap::new(),
            offline_queues: HashMap::new(),
            acked_messages: HashSet::new(),
            read_receipts: HashMap::new(),
            audit_logs: Vec::new(),
        }
    }
}

impl MemoryState {
    fn rebuild_message_indexes(&mut self) {
        self.message_by_id.clear();
        self.client_msg_index.clear();
        self.room_message_indices.clear();
        self.offline_queues.clear();
        for (idx, msg) in self.messages.iter().enumerate() {
            self.message_by_id.insert(msg.message_id, idx);
            if let Some(cid) = &msg.client_msg_id {
                self.client_msg_index
                    .insert((msg.sender_username.clone(), cid.clone()), idx);
            }
            if let Some(room_id) = msg.room_id {
                self.room_message_indices
                    .entry(room_id)
                    .or_default()
                    .push(idx);
            }
        }
    }

    fn ensure_user(&mut self, username: &str, role: &str, overwrite_role: bool) -> StoredUser {
        if let Some(existing) = self.users.get_mut(username) {
            if overwrite_role {
                existing.role = role.to_string();
            }
            return existing.clone();
        }

        let id = self.next_user_id;
        self.next_user_id += 1;
        let user = StoredUser {
            id,
            username: username.to_string(),
            role: role.to_string(),
            public_key: None,
            banned: false,
            ban_reason: None,
            created_at: Utc::now(),
        };
        self.users.insert(username.to_string(), user.clone());
        user
    }

    fn ensure_room(
        &mut self,
        room_id: u64,
        resolved_name: &str,
        explicit_name: bool,
        created_by: Option<i64>,
    ) -> StoredRoom {
        if let Some(existing) = self.rooms.get_mut(&room_id) {
            if explicit_name && existing.name != resolved_name {
                existing.name = resolved_name.to_string();
            }
            return existing.clone();
        }

        let room = StoredRoom {
            id: room_id,
            name: resolved_name.to_string(),
            created_by,
            created_at: Utc::now(),
        };
        self.rooms.insert(room_id, room.clone());
        room
    }
}

/// Thread-safe in-memory [`ChatStorage`] backend for unit and integration tests without PostgreSQL.
#[derive(Debug, Clone, Default)]
pub struct InMemoryStorage {
    inner: Arc<RwLock<MemoryState>>,
}

impl InMemoryStorage {
    /// Creates an empty [`InMemoryStorage`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of all persisted messages in insertion order (test inspection helper).
    pub fn all_messages(&self) -> Vec<StoredMessage> {
        let state = self.inner.read().expect("in-memory storage lock poisoned");
        state.messages.clone()
    }
}

#[async_trait]
impl ChatStorage for InMemoryStorage {
    async fn upsert_user(&self, username: &str, role: &str) -> Result<StoredUser, StorageError> {
        let username = validate_username(username)?;
        let role = validate_role(role)?;
        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        Ok(state.ensure_user(&username, &role, true))
    }

    async fn ensure_user_on_login(
        &self,
        username: &str,
        default_role: &str,
    ) -> Result<StoredUser, StorageError> {
        let username = validate_username(username)?;
        let role = validate_role(default_role)?;
        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        Ok(state.ensure_user(&username, &role, false))
    }

    async fn update_user_role(
        &self,
        username: &str,
        role: &str,
    ) -> Result<StoredUser, StorageError> {
        let username = validate_username(username)?;
        let role = validate_role(role)?;
        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let user = state
            .users
            .get_mut(&username)
            .ok_or_else(|| StorageError::NotFound(format!("user '{username}' not found")))?;
        user.role = role;
        Ok(user.clone())
    }

    async fn set_user_banned(
        &self,
        username: &str,
        banned: bool,
        reason: Option<&str>,
    ) -> Result<StoredUser, StorageError> {
        let username = validate_username(username)?;
        let clean_reason = if banned {
            validate_optional_detail(reason, "ban_reason")?
        } else {
            None
        };
        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let user = state
            .users
            .get_mut(&username)
            .ok_or_else(|| StorageError::NotFound(format!("user '{username}' not found")))?;
        user.banned = banned;
        user.ban_reason = clean_reason;
        Ok(user.clone())
    }

    async fn record_audit_log(&self, entry: NewAuditLog) -> Result<StoredAuditLog, StorageError> {
        let event_type = validate_audit_event_type(&entry.event_type)?;
        let actor_username = entry
            .actor_username
            .as_deref()
            .map(validate_username)
            .transpose()?;
        let actor_role = entry.actor_role.as_deref().map(validate_role).transpose()?;
        let target_username = entry
            .target_username
            .as_deref()
            .map(validate_username)
            .transpose()?;
        if let Some(room_id) = entry.room_id {
            validate_room_id(room_id)?;
        }
        let peer_addr = validate_optional_peer_addr(entry.peer_addr.as_deref())?;
        let outcome = validate_audit_outcome(&entry.outcome)?;
        let detail = validate_optional_detail(entry.detail.as_deref(), "audit detail")?;

        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let id = state.next_audit_id;
        state.next_audit_id += 1;
        let stored = StoredAuditLog {
            id,
            event_type,
            actor_username,
            actor_role,
            target_username,
            room_id: entry.room_id,
            peer_addr,
            outcome,
            detail,
            created_at: Utc::now(),
        };
        state.audit_logs.push(stored.clone());
        Ok(stored)
    }

    async fn list_audit_logs(&self, limit: usize) -> Result<Vec<StoredAuditLog>, StorageError> {
        let capped = clamp_history_limit(limit);
        if capped == 0 {
            return Ok(Vec::new());
        }
        let state = self.inner.read().expect("in-memory storage lock poisoned");
        let start = state.audit_logs.len().saturating_sub(capped);
        Ok(state.audit_logs[start..].to_vec())
    }

    async fn set_user_public_key(
        &self,
        username: &str,
        public_key: Vec<u8>,
    ) -> Result<StoredUser, StorageError> {
        let username = validate_username(username)?;
        if public_key.is_empty() {
            return Err(StorageError::Validation(
                "public_key cannot be empty".to_string(),
            ));
        }

        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let user = state
            .users
            .get_mut(&username)
            .ok_or_else(|| StorageError::NotFound(format!("user '{username}' not found")))?;
        user.public_key = Some(public_key);
        Ok(user.clone())
    }

    async fn get_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<StoredUser>, StorageError> {
        let username = validate_username(username)?;
        let state = self.inner.read().expect("in-memory storage lock poisoned");
        Ok(state.users.get(&username).cloned())
    }

    async fn ensure_room(
        &self,
        room_id: u64,
        name: Option<&str>,
        created_by: Option<i64>,
    ) -> Result<StoredRoom, StorageError> {
        validate_room_id(room_id)?;
        let explicit_name = name.is_some();
        let resolved_name = match name {
            Some(raw) => validate_room_name(raw)?,
            None => default_room_name(room_id),
        };

        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        Ok(state.ensure_room(room_id, &resolved_name, explicit_name, created_by))
    }

    async fn store_room_message(&self, msg: NewRoomMessage) -> Result<StoredMessage, StorageError> {
        Ok(self.store_room_message_idempotent(msg).await?.message)
    }

    async fn store_room_message_idempotent(
        &self,
        msg: NewRoomMessage,
    ) -> Result<PersistOutcome, StorageError> {
        let sender_username = validate_username(&msg.sender_username)?;
        validate_room_id(msg.room_id)?;
        validate_ciphertext(&msg.ciphertext)?;
        let media_key = validate_optional_media_key(msg.media_key.as_deref())?;
        let client_msg_id = validate_optional_client_msg_id(msg.client_msg_id.as_deref())?;
        let fallback_room_name = default_room_name(msg.room_id);

        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        if let Some(ref cid) = client_msg_id
            && let Some(&existing_idx) = state
                .client_msg_index
                .get(&(sender_username.clone(), cid.clone()))
        {
            return Ok(PersistOutcome {
                message: state.messages[existing_idx].clone(),
                deduplicated: true,
            });
        }

        let sender = state.ensure_user(&sender_username, "user", false);
        state.ensure_room(msg.room_id, &fallback_room_name, false, Some(sender.id));

        let message_id = state.next_message_id;
        state.next_message_id += 1;

        let stored = StoredMessage {
            message_id,
            sender_id: sender.id,
            sender_username: sender_username.clone(),
            room_id: Some(msg.room_id),
            recipient_id: None,
            recipient_username: None,
            ciphertext: msg.ciphertext,
            media_key,
            client_msg_id: client_msg_id.clone(),
            created_at: Utc::now(),
        };

        let idx = state.messages.len();
        state.messages.push(stored.clone());
        state.message_by_id.insert(message_id, idx);
        if let Some(cid) = client_msg_id {
            state.client_msg_index.insert((sender_username, cid), idx);
        }
        state
            .room_message_indices
            .entry(msg.room_id)
            .or_default()
            .push(idx);

        Ok(PersistOutcome {
            message: stored,
            deduplicated: false,
        })
    }

    async fn fetch_room_history(
        &self,
        room_id: u64,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, StorageError> {
        validate_room_id(room_id)?;
        let capped = clamp_history_limit(limit);
        if capped == 0 {
            return Ok(Vec::new());
        }

        let state = self.inner.read().expect("in-memory storage lock poisoned");
        let Some(indices) = state.room_message_indices.get(&room_id) else {
            return Ok(Vec::new());
        };

        let start = indices.len().saturating_sub(capped);
        Ok(indices[start..]
            .iter()
            .map(|&idx| state.messages[idx].clone())
            .collect())
    }

    async fn store_private_message(
        &self,
        msg: NewPrivateMessage,
    ) -> Result<StoredMessage, StorageError> {
        Ok(self.store_private_message_idempotent(msg).await?.message)
    }

    async fn store_private_message_idempotent(
        &self,
        msg: NewPrivateMessage,
    ) -> Result<PersistOutcome, StorageError> {
        let sender_username = validate_username(&msg.sender_username)?;
        let recipient_username = validate_username(&msg.recipient_username)?;
        validate_ciphertext(&msg.ciphertext)?;
        let media_key = validate_optional_media_key(msg.media_key.as_deref())?;
        let client_msg_id = validate_optional_client_msg_id(msg.client_msg_id.as_deref())?;

        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        if let Some(ref cid) = client_msg_id
            && let Some(&existing_idx) = state
                .client_msg_index
                .get(&(sender_username.clone(), cid.clone()))
        {
            return Ok(PersistOutcome {
                message: state.messages[existing_idx].clone(),
                deduplicated: true,
            });
        }

        let sender = state.ensure_user(&sender_username, "user", false);
        let recipient = state.ensure_user(&recipient_username, "user", false);

        let message_id = state.next_message_id;
        state.next_message_id += 1;

        let stored = StoredMessage {
            message_id,
            sender_id: sender.id,
            sender_username: sender_username.clone(),
            room_id: None,
            recipient_id: Some(recipient.id),
            recipient_username: Some(recipient_username.clone()),
            ciphertext: msg.ciphertext,
            media_key,
            client_msg_id: client_msg_id.clone(),
            created_at: Utc::now(),
        };

        let idx = state.messages.len();
        state.messages.push(stored.clone());
        state.message_by_id.insert(message_id, idx);
        if let Some(cid) = client_msg_id {
            state.client_msg_index.insert((sender_username, cid), idx);
        }
        if msg.queue_offline {
            state
                .offline_queues
                .entry(recipient_username)
                .or_default()
                .push(idx);
        }

        Ok(PersistOutcome {
            message: stored,
            deduplicated: false,
        })
    }

    async fn enqueue_offline_message(
        &self,
        recipient_username: &str,
        message_id: u64,
    ) -> Result<bool, StorageError> {
        let recipient_username = validate_username(recipient_username)?;
        validate_message_id(message_id)?;

        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let Some(&msg_idx) = state.message_by_id.get(&message_id) else {
            return Ok(false);
        };
        state.ensure_user(&recipient_username, "user", false);
        if state
            .acked_messages
            .contains(&(recipient_username.clone(), message_id))
        {
            return Ok(false);
        }

        let mut queue = state
            .offline_queues
            .remove(&recipient_username)
            .unwrap_or_default();
        let inserted = if !queue.contains(&msg_idx) {
            queue.push(msg_idx);
            queue.sort_by_key(|&idx| state.messages[idx].message_id);
            true
        } else {
            false
        };
        state.offline_queues.insert(recipient_username, queue);
        Ok(inserted)
    }

    async fn list_offline_messages(
        &self,
        recipient_username: &str,
    ) -> Result<Vec<StoredMessage>, StorageError> {
        let recipient_username = validate_username(recipient_username)?;
        let state = self.inner.read().expect("in-memory storage lock poisoned");
        let Some(indices) = state.offline_queues.get(&recipient_username) else {
            return Ok(Vec::new());
        };
        Ok(indices
            .iter()
            .map(|&idx| state.messages[idx].clone())
            .collect())
    }

    async fn flush_offline_messages(
        &self,
        recipient_username: &str,
    ) -> Result<Vec<StoredMessage>, StorageError> {
        let recipient_username = validate_username(recipient_username)?;
        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let Some(indices) = state.offline_queues.remove(&recipient_username) else {
            return Ok(Vec::new());
        };
        Ok(indices
            .into_iter()
            .map(|idx| state.messages[idx].clone())
            .collect())
    }

    async fn offline_message_count(&self, recipient_username: &str) -> Result<usize, StorageError> {
        let recipient_username = validate_username(recipient_username)?;
        let state = self.inner.read().expect("in-memory storage lock poisoned");
        Ok(state
            .offline_queues
            .get(&recipient_username)
            .map_or(0, Vec::len))
    }

    async fn ack_message(
        &self,
        recipient_username: &str,
        message_id: u64,
    ) -> Result<bool, StorageError> {
        let recipient_username = validate_username(recipient_username)?;
        validate_message_id(message_id)?;

        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let Some(&msg_idx) = state.message_by_id.get(&message_id) else {
            return Ok(false);
        };
        state.ensure_user(&recipient_username, "user", false);

        let newly_acked = state
            .acked_messages
            .insert((recipient_username.clone(), message_id));
        if let Some(queue) = state.offline_queues.get_mut(&recipient_username) {
            queue.retain(|&idx| idx != msg_idx);
            if queue.is_empty() {
                state.offline_queues.remove(&recipient_username);
            }
        }
        Ok(newly_acked)
    }

    async fn is_message_acked(
        &self,
        recipient_username: &str,
        message_id: u64,
    ) -> Result<bool, StorageError> {
        let recipient_username = validate_username(recipient_username)?;
        validate_message_id(message_id)?;

        let state = self.inner.read().expect("in-memory storage lock poisoned");
        Ok(state
            .acked_messages
            .contains(&(recipient_username, message_id)))
    }

    async fn fetch_room_history_before(
        &self,
        room_id: u64,
        before_message_id: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, StorageError> {
        validate_room_id(room_id)?;
        let capped = clamp_history_limit(limit);
        if capped == 0 {
            return Ok(Vec::new());
        }
        let state = self.inner.read().expect("in-memory storage lock poisoned");
        let Some(indices) = state.room_message_indices.get(&room_id) else {
            return Ok(Vec::new());
        };
        let mut matched: Vec<StoredMessage> = indices
            .iter()
            .filter_map(|&idx| state.messages.get(idx))
            .filter(|msg| before_message_id.is_none_or(|cursor| msg.message_id < cursor))
            .cloned()
            .collect();
        if matched.len() > capped {
            let start = matched.len() - capped;
            matched.drain(..start);
        }
        Ok(matched)
    }

    async fn record_read_receipt(
        &self,
        reader_username: &str,
        message_id: u64,
    ) -> Result<bool, StorageError> {
        let reader_username = validate_username(reader_username)?;
        validate_message_id(message_id)?;

        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        if !state.message_by_id.contains_key(&message_id) {
            return Ok(false);
        }
        state.ensure_user(&reader_username, "user", false);
        Ok(state
            .read_receipts
            .entry(message_id)
            .or_default()
            .insert(reader_username))
    }

    async fn list_read_receipts(&self, message_id: u64) -> Result<Vec<String>, StorageError> {
        validate_message_id(message_id)?;
        let state = self.inner.read().expect("in-memory storage lock poisoned");
        let mut readers: Vec<String> = state
            .read_receipts
            .get(&message_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        readers.sort();
        Ok(readers)
    }

    async fn delete_user_data(&self, username: &str) -> Result<u64, StorageError> {
        let username = validate_username(username)?;
        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let mut deleted = 0u64;

        if state.users.remove(&username).is_some() {
            deleted += 1;
        }
        if let Some(q) = state.offline_queues.remove(&username) {
            deleted += q.len() as u64;
        }
        let before_acks = state.acked_messages.len();
        state.acked_messages.retain(|(u, _)| u != &username);
        deleted += (before_acks - state.acked_messages.len()) as u64;

        for readers in state.read_receipts.values_mut() {
            if readers.remove(&username) {
                deleted += 1;
            }
        }

        let removed_msg_ids: HashSet<u64> = state
            .messages
            .iter()
            .filter(|m| {
                m.sender_username == username
                    || m.recipient_username.as_deref() == Some(username.as_str())
            })
            .map(|m| m.message_id)
            .collect();
        deleted += removed_msg_ids.len() as u64;

        if !removed_msg_ids.is_empty() {
            state
                .messages
                .retain(|m| !removed_msg_ids.contains(&m.message_id));
            for id in &removed_msg_ids {
                state.read_receipts.remove(id);
            }
            state
                .acked_messages
                .retain(|(_, id)| !removed_msg_ids.contains(id));

            // Rebuild positional indexes cleanly after message removal.
            state.rebuild_message_indexes();
        }

        for log in &mut state.audit_logs {
            if log.actor_username.as_deref() == Some(username.as_str()) {
                log.actor_username = Some("[redacted]".to_string());
            }
            if log.target_username.as_deref() == Some(username.as_str()) {
                log.target_username = Some("[redacted]".to_string());
            }
        }

        Ok(deleted)
    }

    async fn purge_messages_older_than(&self, older_than_secs: u64) -> Result<u64, StorageError> {
        let cutoff = Utc::now() - chrono::Duration::seconds(older_than_secs as i64);
        let mut state = self.inner.write().expect("in-memory storage lock poisoned");
        let expired_ids: HashSet<u64> = state
            .messages
            .iter()
            .filter(|m| m.created_at <= cutoff)
            .map(|m| m.message_id)
            .collect();
        if expired_ids.is_empty() {
            return Ok(0);
        }
        let removed = expired_ids.len() as u64;
        state
            .messages
            .retain(|m| !expired_ids.contains(&m.message_id));
        for id in &expired_ids {
            state.read_receipts.remove(id);
        }
        state
            .acked_messages
            .retain(|(_, id)| !expired_ids.contains(id));

        state.rebuild_message_indexes();
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::InMemoryStorage;
    use crate::models::{MAX_HISTORY_LIMIT, NewAuditLog, NewPrivateMessage, NewRoomMessage};
    use crate::repository::ChatStorage;

    #[tokio::test]
    async fn user_upsert_and_public_key_lifecycle() {
        let store = InMemoryStorage::new();

        let created = store.upsert_user("alice", "user").await.unwrap();
        assert_eq!(created.username, "alice");
        assert_eq!(created.role, "user");
        assert_eq!(created.public_key, None);

        let updated_role = store.upsert_user("alice", "moderator").await.unwrap();
        assert_eq!(updated_role.id, created.id);
        assert_eq!(updated_role.role, "moderator");

        let with_key = store
            .set_user_public_key("alice", vec![1, 2, 3, 4])
            .await
            .unwrap();
        assert_eq!(with_key.public_key.as_deref(), Some(&[1, 2, 3, 4][..]));

        assert!(store.set_user_public_key("missing", vec![9]).await.is_err());
        assert!(
            store
                .set_user_public_key("alice", Vec::new())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn room_history_stores_opaque_ciphertext_and_returns_latest_chronologically() {
        let store = InMemoryStorage::new();

        for i in 1..=5 {
            store
                .store_room_message(NewRoomMessage {
                    sender_username: "alice".to_string(),
                    room_id: 42,
                    ciphertext: format!("cipher-{i}").into_bytes(),
                    media_key: if i == 5 {
                        Some("attachments/photo.bin".to_string())
                    } else {
                        None
                    },
                    client_msg_id: None,
                })
                .await
                .unwrap();
        }

        let latest_two = store.fetch_room_history(42, 2).await.unwrap();
        assert_eq!(latest_two.len(), 2);
        assert_eq!(latest_two[0].ciphertext, b"cipher-4");
        assert_eq!(latest_two[1].ciphertext, b"cipher-5");
        assert_eq!(
            latest_two[1].media_key.as_deref(),
            Some("attachments/photo.bin")
        );

        assert!(store.fetch_room_history(42, 0).await.unwrap().is_empty());
        assert!(store.fetch_room_history(999, 10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn room_history_respects_max_limit() {
        let store = InMemoryStorage::new();
        for i in 0..(MAX_HISTORY_LIMIT + 25) {
            store
                .store_room_message(NewRoomMessage {
                    sender_username: "alice".to_string(),
                    room_id: 7,
                    ciphertext: format!("msg-{i}").into_bytes(),
                    media_key: None,
                    client_msg_id: None,
                })
                .await
                .unwrap();
        }

        let fetched = store.fetch_room_history(7, 10_000).await.unwrap();
        assert_eq!(fetched.len(), MAX_HISTORY_LIMIT);
        assert_eq!(fetched[0].ciphertext, b"msg-25");
        assert_eq!(
            fetched[MAX_HISTORY_LIMIT - 1].ciphertext,
            format!("msg-{}", MAX_HISTORY_LIMIT + 24).as_bytes()
        );
    }

    #[tokio::test]
    async fn private_message_offline_buffer_flushes_atomically_once_in_order() {
        let store = InMemoryStorage::new();

        // Direct online delivery (not queued offline).
        let online_dm = store
            .store_private_message(NewPrivateMessage {
                sender_username: "alice".to_string(),
                recipient_username: "bob".to_string(),
                ciphertext: b"delivered-live".to_vec(),
                media_key: None,
                client_msg_id: None,
                queue_offline: false,
            })
            .await
            .unwrap();
        assert_eq!(online_dm.recipient_username.as_deref(), Some("bob"));
        assert_eq!(store.offline_message_count("bob").await.unwrap(), 0);

        // Two messages queued while bob is offline.
        store
            .store_private_message(NewPrivateMessage {
                sender_username: "alice".to_string(),
                recipient_username: "bob".to_string(),
                ciphertext: b"offline-1".to_vec(),
                media_key: None,
                client_msg_id: None,
                queue_offline: true,
            })
            .await
            .unwrap();
        store
            .store_private_message(NewPrivateMessage {
                sender_username: "carol".to_string(),
                recipient_username: "bob".to_string(),
                ciphertext: b"offline-2".to_vec(),
                media_key: Some("attachments/voice.bin".to_string()),
                client_msg_id: None,
                queue_offline: true,
            })
            .await
            .unwrap();

        assert_eq!(store.offline_message_count("bob").await.unwrap(), 2);

        let flushed = store.flush_offline_messages("bob").await.unwrap();
        assert_eq!(flushed.len(), 2);
        assert_eq!(flushed[0].ciphertext, b"offline-1");
        assert_eq!(flushed[0].sender_username, "alice");
        assert_eq!(flushed[1].ciphertext, b"offline-2");
        assert_eq!(flushed[1].sender_username, "carol");
        assert_eq!(
            flushed[1].media_key.as_deref(),
            Some("attachments/voice.bin")
        );

        assert_eq!(store.offline_message_count("bob").await.unwrap(), 0);
        assert!(
            store
                .flush_offline_messages("bob")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn client_msg_id_deduplicates_per_sender_and_ack_prevents_requeue() {
        let store = InMemoryStorage::new();

        // Same sender + client_msg_id deduplicates room messages.
        let r1 = store
            .store_room_message_idempotent(NewRoomMessage {
                sender_username: "alice".to_string(),
                room_id: 9,
                ciphertext: b"cipher-room-1".to_vec(),
                media_key: None,
                client_msg_id: Some("dup-key-1".to_string()),
            })
            .await
            .unwrap();
        assert!(!r1.deduplicated);

        let r1_dup = store
            .store_room_message_idempotent(NewRoomMessage {
                sender_username: "alice".to_string(),
                room_id: 9,
                ciphertext: b"cipher-room-1".to_vec(),
                media_key: None,
                client_msg_id: Some(" dup-key-1 ".to_string()),
            })
            .await
            .unwrap();
        assert!(r1_dup.deduplicated);
        assert_eq!(r1_dup.message.message_id, r1.message.message_id);
        assert_eq!(store.fetch_room_history(9, 10).await.unwrap().len(), 1);

        // Different sender with the same client_msg_id is independent.
        let r2 = store
            .store_room_message_idempotent(NewRoomMessage {
                sender_username: "bob".to_string(),
                room_id: 9,
                ciphertext: b"bob-msg".to_vec(),
                media_key: None,
                client_msg_id: Some("dup-key-1".to_string()),
            })
            .await
            .unwrap();
        assert!(!r2.deduplicated);
        assert_ne!(r2.message.message_id, r1.message.message_id);

        // Private message idempotency + non-destructive list + ack + enqueue guard.
        let dm = store
            .store_private_message_idempotent(NewPrivateMessage {
                sender_username: "alice".to_string(),
                recipient_username: "bob".to_string(),
                ciphertext: b"cipher-dm-1".to_vec(),
                media_key: None,
                client_msg_id: Some("dm-req-1".to_string()),
                queue_offline: false,
            })
            .await
            .unwrap();
        assert!(!dm.deduplicated);
        let dm_dup = store
            .store_private_message_idempotent(NewPrivateMessage {
                sender_username: "alice".to_string(),
                recipient_username: "bob".to_string(),
                ciphertext: b"cipher-dm-1".to_vec(),
                media_key: None,
                client_msg_id: Some("dm-req-1".to_string()),
                queue_offline: true,
            })
            .await
            .unwrap();
        assert!(dm_dup.deduplicated);
        assert_eq!(dm_dup.message.message_id, dm.message.message_id);
        assert_eq!(store.offline_message_count("bob").await.unwrap(), 0);

        // Enqueue offline, inspect non-destructively, then acknowledge once.
        assert!(
            store
                .enqueue_offline_message("bob", dm.message.message_id)
                .await
                .unwrap()
        );
        assert!(
            !store
                .enqueue_offline_message("bob", dm.message.message_id)
                .await
                .unwrap()
        );
        assert_eq!(store.list_offline_messages("bob").await.unwrap().len(), 1);
        assert_eq!(store.offline_message_count("bob").await.unwrap(), 1);

        assert!(
            !store
                .is_message_acked("bob", dm.message.message_id)
                .await
                .unwrap()
        );
        assert!(
            store
                .ack_message("bob", dm.message.message_id)
                .await
                .unwrap()
        );
        assert!(
            !store
                .ack_message("bob", dm.message.message_id)
                .await
                .unwrap()
        );
        assert!(
            store
                .is_message_acked("bob", dm.message.message_id)
                .await
                .unwrap()
        );
        assert_eq!(store.offline_message_count("bob").await.unwrap(), 0);

        // Enqueueing an already-acked message or unknown ID returns false.
        assert!(
            !store
                .enqueue_offline_message("bob", dm.message.message_id)
                .await
                .unwrap()
        );
        assert!(!store.enqueue_offline_message("bob", 999_999).await.unwrap());
        assert!(!store.ack_message("bob", 999_999).await.unwrap());
    }

    #[tokio::test]
    async fn rbac_role_preservation_ban_lifecycle_and_audit_logs() {
        let store = InMemoryStorage::new();

        // ensure_user_on_login seeds absent users cleanly without clobbering existing DB roles.
        let seeded = store.ensure_user_on_login("alice", "user").await.unwrap();
        assert_eq!(seeded.role, "user");
        assert!(!seeded.banned);

        let updated = store.update_user_role("alice", "moderator").await.unwrap();
        assert_eq!(updated.role, "moderator");
        let relogin = store.ensure_user_on_login("alice", "user").await.unwrap();
        assert_eq!(relogin.role, "moderator");

        // Missing user updates return NotFound.
        assert!(store.update_user_role("ghost", "admin").await.is_err());
        assert!(
            store
                .set_user_banned("ghost", true, Some("spam"))
                .await
                .is_err()
        );

        // Ban and unban lifecycle clears ban_reason cleanly.
        let banned = store
            .set_user_banned("alice", true, Some("  flooding room  "))
            .await
            .unwrap();
        assert!(banned.banned);
        assert_eq!(banned.ban_reason.as_deref(), Some("flooding room"));

        let unbanned = store
            .set_user_banned("alice", false, Some("ignored"))
            .await
            .unwrap();
        assert!(!unbanned.banned);
        assert_eq!(unbanned.ban_reason, None);

        // Audit logs validate fields and return newest N in ascending ID order.
        for i in 1..=3 {
            store
                .record_audit_log(NewAuditLog {
                    event_type: format!("event_{i}"),
                    actor_username: Some("alice".to_string()),
                    actor_role: Some("moderator".to_string()),
                    target_username: Some("bob".to_string()),
                    room_id: Some(i),
                    peer_addr: Some("127.0.0.1:5000".to_string()),
                    outcome: "success".to_string(),
                    detail: Some(format!("step {i}")),
                })
                .await
                .unwrap();
        }
        let latest_two = store.list_audit_logs(2).await.unwrap();
        assert_eq!(latest_two.len(), 2);
        assert_eq!(latest_two[0].event_type, "event_2");
        assert_eq!(latest_two[1].event_type, "event_3");
        assert!(store.list_audit_logs(0).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn read_receipts_paginated_history_gdpr_erasure_and_retention_purge() {
        let store = InMemoryStorage::new();
        store.upsert_user("alice", "user").await.unwrap();
        store.upsert_user("bob", "user").await.unwrap();

        let mut ids = Vec::new();
        for i in 1..=5 {
            let msg = store
                .store_room_message(NewRoomMessage {
                    room_id: 77,
                    sender_username: "alice".to_string(),
                    ciphertext: format!("cipher-{i}").into_bytes(),
                    media_key: None,
                    client_msg_id: None,
                })
                .await
                .unwrap();
            ids.push(msg.message_id);
        }

        // Paginated history before message 4 with limit 2 -> returns messages 2 and 3 in ascending order.
        let page = store
            .fetch_room_history_before(77, Some(ids[3]), 2)
            .await
            .unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].message_id, ids[1]);
        assert_eq!(page[1].message_id, ids[2]);

        // Read receipts are idempotent and listed sorted by username.
        assert!(store.record_read_receipt("bob", ids[0]).await.unwrap());
        assert!(!store.record_read_receipt("bob", ids[0]).await.unwrap());
        assert!(store.record_read_receipt("alice", ids[0]).await.unwrap());
        assert_eq!(
            store.list_read_receipts(ids[0]).await.unwrap(),
            vec!["alice".to_string(), "bob".to_string()]
        );

        // Audit log references to alice are redacted on GDPR delete.
        store
            .record_audit_log(NewAuditLog {
                event_type: "auth_success".to_string(),
                actor_username: Some("alice".to_string()),
                actor_role: Some("user".to_string()),
                target_username: None,
                room_id: None,
                peer_addr: None,
                outcome: "success".to_string(),
                detail: None,
            })
            .await
            .unwrap();

        let deleted_rows = store.delete_user_data("alice").await.unwrap();
        assert!(deleted_rows >= 6); // user + 5 messages + read receipt
        assert!(store.get_user_by_username("alice").await.unwrap().is_none());
        assert!(store.fetch_room_history(77, 10).await.unwrap().is_empty());
        let logs = store.list_audit_logs(10).await.unwrap();
        assert_eq!(logs[0].actor_username.as_deref(), Some("[redacted]"));

        // Retention purge with 0s cutoff deletes all current messages.
        store
            .store_room_message(NewRoomMessage {
                room_id: 77,
                sender_username: "bob".to_string(),
                ciphertext: b"ephemeral".to_vec(),
                media_key: None,
                client_msg_id: None,
            })
            .await
            .unwrap();
        let purged = store.purge_messages_older_than(0).await.unwrap();
        assert_eq!(purged, 1);
        assert!(store.fetch_room_history(77, 10).await.unwrap().is_empty());
    }
}
