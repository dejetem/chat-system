use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::broker::PubSubBackend;
use crate::error::PubSubError;
use crate::keys::{KeySpace, validate_segment};
use crate::message::{PresenceStatus, PubSubEnvelope};

#[derive(Debug)]
struct NodeEntry {
    event_tx: broadcast::Sender<PubSubEnvelope>,
    active_rooms: HashSet<u64>,
    active_presence: HashSet<String>,
}

#[derive(Debug)]
struct HubState {
    channel_capacity: usize,
    nodes: HashMap<String, NodeEntry>,
    user_nodes: HashMap<String, HashSet<String>>,
    presence_nodes: HashMap<String, String>,
}

impl HubState {
    fn new(channel_capacity: usize) -> Self {
        Self {
            channel_capacity,
            nodes: HashMap::new(),
            user_nodes: HashMap::new(),
            presence_nodes: HashMap::new(),
        }
    }

    fn presence_senders(&self, username: &str) -> Vec<broadcast::Sender<PubSubEnvelope>> {
        self.nodes
            .values()
            .filter(|entry| entry.active_presence.contains(username))
            .map(|entry| entry.event_tx.clone())
            .collect()
    }

    fn sync_presence_after_removal(
        &mut self,
        origin_node_id: &str,
        username: &str,
    ) -> Option<(Vec<broadcast::Sender<PubSubEnvelope>>, PubSubEnvelope)> {
        let surviving = self.user_nodes.get(username).and_then(|nodes| {
            let mut sorted: Vec<&String> = nodes.iter().collect();
            sorted.sort_unstable();
            sorted.first().map(|s| (*s).clone())
        });

        if let Some(surviving_node) = surviving {
            self.presence_nodes
                .insert(username.to_string(), surviving_node);
            None
        } else if self.presence_nodes.remove(username).is_some() {
            let senders = self.presence_senders(username);
            let envelope = PubSubEnvelope::PresenceUpdate {
                origin_node_id: origin_node_id.to_string(),
                username: username.to_string(),
                online: false,
                node_id: None,
            };
            Some((senders, envelope))
        } else {
            None
        }
    }
}

fn dispatch_envelopes(batches: Vec<(Vec<broadcast::Sender<PubSubEnvelope>>, PubSubEnvelope)>) {
    for (senders, envelope) in batches {
        for tx in senders {
            let _ = tx.send(envelope.clone());
        }
    }
}

/// Shared in-memory cluster bus for multi-node tests without a live Redis server.
#[derive(Debug, Clone)]
pub struct InMemoryPubSubHub {
    keyspace: KeySpace,
    inner: Arc<RwLock<HubState>>,
}

impl Default for InMemoryPubSubHub {
    fn default() -> Self {
        Self::new("chat", 1024).expect("default KeySpace and capacity are valid")
    }
}

impl InMemoryPubSubHub {
    /// Creates an in-memory cluster hub using `key_prefix` and per-node broadcast buffer capacity.
    pub fn new(prefix: impl AsRef<str>, channel_capacity: usize) -> Result<Self, PubSubError> {
        if channel_capacity == 0 {
            return Err(PubSubError::Validation(
                "channel_capacity must be greater than 0".to_string(),
            ));
        }
        Ok(Self {
            keyspace: KeySpace::new(prefix)?,
            inner: Arc::new(RwLock::new(HubState::new(channel_capacity))),
        })
    }

    /// Returns the hub's [`KeySpace`].
    pub fn keyspace(&self) -> &KeySpace {
        &self.keyspace
    }

    /// Registers and returns a [`PubSubBackend`] handle representing `node_id`.
    pub fn node(&self, node_id: impl Into<String>) -> InMemoryPubSub {
        let node_id_clean =
            validate_segment(&node_id.into(), "node_id").expect("node_id must be valid");
        let event_tx = {
            let mut state = self.inner.write().expect("in-memory hub lock poisoned");
            if let Some(existing) = state.nodes.get(&node_id_clean) {
                existing.event_tx.clone()
            } else {
                let (event_tx, _rx) = broadcast::channel(state.channel_capacity);
                state.nodes.insert(
                    node_id_clean.clone(),
                    NodeEntry {
                        event_tx: event_tx.clone(),
                        active_rooms: HashSet::new(),
                        active_presence: HashSet::new(),
                    },
                );
                event_tx
            }
        };

        InMemoryPubSub {
            node_id: Arc::from(node_id_clean),
            hub: self.clone(),
            event_tx,
            room_counts: Arc::new(Mutex::new(HashMap::new())),
            presence_counts: Arc::new(Mutex::new(HashMap::new())),
            user_counts: Arc::new(Mutex::new(HashMap::new())),
            shutting_down: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns whether `node_id` currently maintains an active cluster subscription for `room_id`.
    pub fn is_node_subscribed_to_room(&self, node_id: &str, room_id: u64) -> bool {
        let state = self.inner.read().expect("in-memory hub lock poisoned");
        state
            .nodes
            .get(node_id)
            .is_some_and(|entry| entry.active_rooms.contains(&room_id))
    }

    /// Returns whether `node_id` currently maintains an active presence subscription for `username`.
    pub fn is_node_subscribed_to_presence(&self, node_id: &str, username: &str) -> bool {
        let state = self.inner.read().expect("in-memory hub lock poisoned");
        state
            .nodes
            .get(node_id)
            .is_some_and(|entry| entry.active_presence.contains(username))
    }

    /// Injects a stale node ID for `username` to test lazy pruning when a node disappears uncleanly.
    pub fn insert_stale_user_node_for_test(&self, username: &str, stale_node_id: &str) {
        let mut state = self.inner.write().expect("in-memory hub lock poisoned");
        state
            .user_nodes
            .entry(username.to_string())
            .or_default()
            .insert(stale_node_id.to_string());
    }

    /// Simulates an unclean node crash by dropping the node's channel listener without cleaning
    /// its `user_nodes` entries (used to test Phase 8 dead-node session cleanup).
    pub fn simulate_node_crash_for_test(&self, crashed_node_id: &str) {
        let mut state = self.inner.write().expect("in-memory hub lock poisoned");
        state.nodes.remove(crashed_node_id);
    }
}

/// Per-node handle into [`InMemoryPubSubHub`] matching [`crate::RedisPubSub`] behavior.
#[derive(Debug, Clone)]
pub struct InMemoryPubSub {
    node_id: Arc<str>,
    hub: InMemoryPubSubHub,
    event_tx: broadcast::Sender<PubSubEnvelope>,
    room_counts: Arc<Mutex<HashMap<u64, usize>>>,
    presence_counts: Arc<Mutex<HashMap<String, usize>>>,
    user_counts: Arc<Mutex<HashMap<String, usize>>>,
    shutting_down: Arc<AtomicBool>,
}

impl InMemoryPubSub {
    fn ensure_open(&self) -> Result<(), PubSubError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(PubSubError::Closed);
        }
        Ok(())
    }
}

#[async_trait]
impl PubSubBackend for InMemoryPubSub {
    fn node_id(&self) -> &str {
        &self.node_id
    }

    fn subscribe_events(&self) -> broadcast::Receiver<PubSubEnvelope> {
        self.event_tx.subscribe()
    }

    async fn register_user_session(&self, username: &str) -> Result<bool, PubSubError> {
        self.ensure_open()?;
        let clean_user = validate_segment(username, "username")?;

        let (newly_registered, pending_event) = {
            let mut users = self.user_counts.lock().expect("user_counts mutex poisoned");
            let count = users.entry(clean_user.clone()).or_insert(0);
            let newly_registered = *count == 0;
            let mut pending_event = None;
            if newly_registered {
                let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
                state
                    .user_nodes
                    .entry(clean_user.clone())
                    .or_default()
                    .insert(self.node_id.to_string());
                if !state.presence_nodes.contains_key(&clean_user) {
                    state
                        .presence_nodes
                        .insert(clean_user.clone(), self.node_id.to_string());
                    let senders = state.presence_senders(&clean_user);
                    let envelope = PubSubEnvelope::PresenceUpdate {
                        origin_node_id: self.node_id.to_string(),
                        username: clean_user,
                        online: true,
                        node_id: Some(self.node_id.to_string()),
                    };
                    pending_event = Some((senders, envelope));
                }
            }
            *count += 1;
            (newly_registered, pending_event)
        };

        if let Some(batch) = pending_event {
            dispatch_envelopes(vec![batch]);
        }
        Ok(newly_registered)
    }

    async fn unregister_user_session(&self, username: &str) -> Result<bool, PubSubError> {
        let clean_user = validate_segment(username, "username")?;

        let (removed_last, pending_event) = {
            let mut users = self.user_counts.lock().expect("user_counts mutex poisoned");
            let current = users.get(&clean_user).copied().unwrap_or(0);
            match current {
                0 => (false, None),
                1 => {
                    users.remove(&clean_user);
                    let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
                    if let Some(nodes) = state.user_nodes.get_mut(&clean_user) {
                        nodes.remove(self.node_id.as_ref());
                        if nodes.is_empty() {
                            state.user_nodes.remove(&clean_user);
                        }
                    }
                    let pending = state.sync_presence_after_removal(&self.node_id, &clean_user);
                    (true, pending)
                }
                n => {
                    users.insert(clean_user, n - 1);
                    (false, None)
                }
            }
        };

        if let Some(batch) = pending_event {
            dispatch_envelopes(vec![batch]);
        }
        Ok(removed_last)
    }

    async fn lookup_user_nodes(&self, username: &str) -> Result<Vec<String>, PubSubError> {
        let clean_user = validate_segment(username, "username")?;
        let state = self.hub.inner.read().expect("in-memory hub lock poisoned");
        let mut nodes: Vec<String> = state
            .user_nodes
            .get(&clean_user)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        nodes.sort_unstable();
        Ok(nodes)
    }

    async fn prune_stale_user_node(
        &self,
        username: &str,
        stale_node_id: &str,
    ) -> Result<(), PubSubError> {
        let clean_user = validate_segment(username, "username")?;
        let clean_node = validate_segment(stale_node_id, "stale_node_id")?;
        let pending_event = {
            let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
            let mut removed = false;
            if let Some(nodes) = state.user_nodes.get_mut(&clean_user) {
                removed = nodes.remove(&clean_node);
                if nodes.is_empty() {
                    state.user_nodes.remove(&clean_user);
                }
            }
            if removed {
                state.sync_presence_after_removal(&self.node_id, &clean_user)
            } else {
                None
            }
        };
        if let Some(batch) = pending_event {
            dispatch_envelopes(vec![batch]);
        }
        Ok(())
    }

    async fn cleanup_dead_node(&self, dead_node_id: &str) -> Result<usize, PubSubError> {
        self.ensure_open()?;
        let clean_dead = validate_segment(dead_node_id, "dead_node_id")?;

        let (removed, pending_events) = {
            let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
            state.nodes.remove(&clean_dead);

            let mut removed = 0usize;
            let mut affected_users = Vec::new();
            state.user_nodes.retain(|username, nodes| {
                if nodes.remove(&clean_dead) {
                    removed += 1;
                    affected_users.push(username.clone());
                }
                !nodes.is_empty()
            });

            let mut pending = Vec::new();
            for username in affected_users {
                if let Some(batch) = state.sync_presence_after_removal(&self.node_id, &username) {
                    pending.push(batch);
                }
            }
            (removed, pending)
        };

        dispatch_envelopes(pending_events);
        Ok(removed)
    }

    async fn subscribe_room(&self, room_id: u64) -> Result<bool, PubSubError> {
        self.ensure_open()?;
        let mut rooms = self.room_counts.lock().expect("room_counts mutex poisoned");
        let count = rooms.entry(room_id).or_insert(0);
        let newly_subscribed = *count == 0;
        if newly_subscribed {
            let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
            if let Some(node_entry) = state.nodes.get_mut(self.node_id.as_ref()) {
                node_entry.active_rooms.insert(room_id);
            }
        }
        *count += 1;
        Ok(newly_subscribed)
    }

    async fn unsubscribe_room(&self, room_id: u64) -> Result<bool, PubSubError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Ok(false);
        }
        let mut rooms = self.room_counts.lock().expect("room_counts mutex poisoned");
        let current = rooms.get(&room_id).copied().unwrap_or(0);
        match current {
            0 => Ok(false),
            1 => {
                rooms.remove(&room_id);
                let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
                if let Some(node_entry) = state.nodes.get_mut(self.node_id.as_ref()) {
                    node_entry.active_rooms.remove(&room_id);
                }
                Ok(true)
            }
            n => {
                rooms.insert(room_id, n - 1);
                Ok(false)
            }
        }
    }

    async fn publish_room(&self, envelope: &PubSubEnvelope) -> Result<usize, PubSubError> {
        self.ensure_open()?;
        let room_id = match envelope {
            PubSubEnvelope::RoomBroadcast { room_id, .. } => *room_id,
            _ => {
                return Err(PubSubError::Validation(
                    "publish_room requires RoomBroadcast envelope".to_string(),
                ));
            }
        };

        let senders: Vec<broadcast::Sender<PubSubEnvelope>> = {
            let state = self.hub.inner.read().expect("in-memory hub lock poisoned");
            state
                .nodes
                .values()
                .filter(|entry| entry.active_rooms.contains(&room_id))
                .map(|entry| entry.event_tx.clone())
                .collect()
        };

        let mut delivered_subscribers = 0usize;
        for tx in senders {
            if let Ok(receivers) = tx.send(envelope.clone()) {
                delivered_subscribers += receivers;
            }
        }
        Ok(delivered_subscribers)
    }

    async fn publish_direct(
        &self,
        target_node_id: &str,
        envelope: &PubSubEnvelope,
    ) -> Result<usize, PubSubError> {
        self.ensure_open()?;
        if !matches!(
            envelope,
            PubSubEnvelope::DirectMessage { .. } | PubSubEnvelope::AdminControl { .. }
        ) {
            return Err(PubSubError::Validation(
                "publish_direct requires DirectMessage or AdminControl envelope".to_string(),
            ));
        }
        let target_clean = validate_segment(target_node_id, "target_node_id")?;

        let tx = {
            let state = self.hub.inner.read().expect("in-memory hub lock poisoned");
            state
                .nodes
                .get(&target_clean)
                .map(|entry| entry.event_tx.clone())
        };

        Ok(match tx {
            Some(tx) => tx.send(envelope.clone()).unwrap_or(0),
            None => 0,
        })
    }

    async fn query_presence(&self, username: &str) -> Result<PresenceStatus, PubSubError> {
        let clean_user = validate_segment(username, "username")?;
        let state = self.hub.inner.read().expect("in-memory hub lock poisoned");
        if let Some(node_id) = state.presence_nodes.get(&clean_user) {
            return Ok(PresenceStatus {
                username: clean_user,
                online: true,
                node_id: Some(node_id.clone()),
            });
        }
        if let Some(first_node) = state.user_nodes.get(&clean_user).and_then(|nodes| {
            let mut sorted: Vec<&String> = nodes.iter().collect();
            sorted.sort_unstable();
            sorted.first().map(|s| (*s).clone())
        }) {
            return Ok(PresenceStatus {
                username: clean_user,
                online: true,
                node_id: Some(first_node),
            });
        }
        Ok(PresenceStatus {
            username: clean_user,
            online: false,
            node_id: None,
        })
    }

    async fn subscribe_presence(&self, username: &str) -> Result<bool, PubSubError> {
        self.ensure_open()?;
        let clean_user = validate_segment(username, "username")?;
        let mut watched = self
            .presence_counts
            .lock()
            .expect("presence_counts mutex poisoned");
        let count = watched.entry(clean_user.clone()).or_insert(0);
        let newly_subscribed = *count == 0;
        if newly_subscribed {
            let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
            if let Some(node_entry) = state.nodes.get_mut(self.node_id.as_ref()) {
                node_entry.active_presence.insert(clean_user);
            }
        }
        *count += 1;
        Ok(newly_subscribed)
    }

    async fn unsubscribe_presence(&self, username: &str) -> Result<bool, PubSubError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Ok(false);
        }
        let clean_user = validate_segment(username, "username")?;
        let mut watched = self
            .presence_counts
            .lock()
            .expect("presence_counts mutex poisoned");
        let current = watched.get(&clean_user).copied().unwrap_or(0);
        match current {
            0 => Ok(false),
            1 => {
                watched.remove(&clean_user);
                let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
                if let Some(node_entry) = state.nodes.get_mut(self.node_id.as_ref()) {
                    node_entry.active_presence.remove(&clean_user);
                }
                Ok(true)
            }
            n => {
                watched.insert(clean_user, n - 1);
                Ok(false)
            }
        }
    }

    async fn publish_presence(&self, envelope: &PubSubEnvelope) -> Result<usize, PubSubError> {
        self.ensure_open()?;
        let username = match envelope {
            PubSubEnvelope::PresenceUpdate { username, .. } => {
                validate_segment(username, "username")?
            }
            _ => {
                return Err(PubSubError::Validation(
                    "publish_presence requires PresenceUpdate envelope".to_string(),
                ));
            }
        };
        let senders = {
            let state = self.hub.inner.read().expect("in-memory hub lock poisoned");
            state.presence_senders(&username)
        };
        let mut delivered = 0usize;
        for tx in senders {
            if let Ok(receivers) = tx.send(envelope.clone()) {
                delivered += receivers;
            }
        }
        Ok(delivered)
    }

    async fn publish_typing(&self, envelope: &PubSubEnvelope) -> Result<usize, PubSubError> {
        self.ensure_open()?;
        match envelope {
            PubSubEnvelope::TypingIndicator {
                room_id: Some(room_id),
                recipient_username: None,
                target_node_id: None,
                ..
            } => {
                let senders: Vec<broadcast::Sender<PubSubEnvelope>> = {
                    let state = self.hub.inner.read().expect("in-memory hub lock poisoned");
                    state
                        .nodes
                        .values()
                        .filter(|entry| entry.active_rooms.contains(room_id))
                        .map(|entry| entry.event_tx.clone())
                        .collect()
                };
                let mut delivered = 0usize;
                for tx in senders {
                    if let Ok(receivers) = tx.send(envelope.clone()) {
                        delivered += receivers;
                    }
                }
                Ok(delivered)
            }
            PubSubEnvelope::TypingIndicator {
                room_id: None,
                recipient_username: Some(_),
                target_node_id: Some(target_node),
                ..
            } => {
                let target_clean = validate_segment(target_node, "target_node_id")?;
                let tx = {
                    let state = self.hub.inner.read().expect("in-memory hub lock poisoned");
                    state
                        .nodes
                        .get(&target_clean)
                        .map(|entry| entry.event_tx.clone())
                };
                Ok(match tx {
                    Some(tx) => tx.send(envelope.clone()).unwrap_or(0),
                    None => 0,
                })
            }
            _ => Err(PubSubError::Validation(
                "publish_typing requires TypingIndicator envelope targeting either room_id or recipient/target_node_id".to_string(),
            )),
        }
    }

    async fn shutdown(&self) -> Result<(), PubSubError> {
        if self.shutting_down.swap(true, Ordering::AcqRel) {
            return Ok(());
        }

        let remaining_users: Vec<String> = {
            let mut users = self.user_counts.lock().expect("user_counts mutex poisoned");
            users.drain().map(|(username, _)| username).collect()
        };
        {
            let mut rooms = self.room_counts.lock().expect("room_counts mutex poisoned");
            rooms.clear();
        }
        {
            let mut watched = self
                .presence_counts
                .lock()
                .expect("presence_counts mutex poisoned");
            watched.clear();
        }

        let pending_events = {
            let mut state = self.hub.inner.write().expect("in-memory hub lock poisoned");
            state.nodes.remove(self.node_id.as_ref());
            let mut pending = Vec::new();
            for username in remaining_users {
                let mut removed_from_user = false;
                if let Some(nodes) = state.user_nodes.get_mut(&username) {
                    removed_from_user = nodes.remove(self.node_id.as_ref());
                    if nodes.is_empty() {
                        state.user_nodes.remove(&username);
                    }
                }
                if removed_from_user
                    && let Some(batch) = state.sync_presence_after_removal(&self.node_id, &username)
                {
                    pending.push(batch);
                }
            }
            pending
        };

        dispatch_envelopes(pending_events);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::InMemoryPubSubHub;
    use crate::broker::PubSubBackend;
    use crate::message::PubSubEnvelope;

    #[tokio::test]
    async fn room_subscription_ref_counting_and_cross_node_delivery() {
        let hub = InMemoryPubSubHub::default();
        let node1 = hub.node("node-1");
        let node2 = hub.node("node-2");
        let node3 = hub.node("node-3");

        let mut rx1 = node1.subscribe_events();
        let mut rx2 = node2.subscribe_events();
        let mut rx3 = node3.subscribe_events();

        // node-1 joins room 10 twice (two local connections).
        assert!(node1.subscribe_room(10).await.unwrap());
        assert!(!node1.subscribe_room(10).await.unwrap());
        // node-2 joins room 10 once; node-3 does not join room 10.
        assert!(node2.subscribe_room(10).await.unwrap());
        assert!(hub.is_node_subscribed_to_room("node-1", 10));
        assert!(hub.is_node_subscribed_to_room("node-2", 10));
        assert!(!hub.is_node_subscribed_to_room("node-3", 10));

        let env = PubSubEnvelope::RoomBroadcast {
            origin_node_id: "node-1".to_string(),
            room_id: 10,
            sender_username: "alice".to_string(),
            message_id: 1,
            message: "cipher-room-10".to_string(),
        };
        let sent = node1.publish_room(&env).await.unwrap();
        assert_eq!(sent, 2);
        assert_eq!(rx1.try_recv().unwrap(), env);
        assert_eq!(rx2.try_recv().unwrap(), env);
        assert!(rx3.try_recv().is_err());

        // First leave on node-1 keeps subscription alive; second leave removes it.
        assert!(!node1.unsubscribe_room(10).await.unwrap());
        assert!(hub.is_node_subscribed_to_room("node-1", 10));
        assert!(node1.unsubscribe_room(10).await.unwrap());
        assert!(!hub.is_node_subscribed_to_room("node-1", 10));
        assert!(!node1.unsubscribe_room(10).await.unwrap());
    }

    #[tokio::test]
    async fn multi_device_user_nodes_direct_routing_stale_pruning_and_shutdown() {
        let hub = InMemoryPubSubHub::default();
        let node1 = hub.node("node-1");
        let node2 = hub.node("node-2");

        let mut rx2 = node2.subscribe_events();

        // Bob connects twice on node-2 and once on node-1.
        assert!(node2.register_user_session("bob").await.unwrap());
        assert!(!node2.register_user_session("bob").await.unwrap());
        assert!(node1.register_user_session("bob").await.unwrap());
        assert_eq!(
            node1.lookup_user_nodes("bob").await.unwrap(),
            vec!["node-1".to_string(), "node-2".to_string()]
        );

        // Inject a stale dead node ID and verify publish_direct returns 0 and prune removes it.
        hub.insert_stale_user_node_for_test("bob", "node-dead");
        let dm = PubSubEnvelope::DirectMessage {
            origin_node_id: "node-1".to_string(),
            target_node_id: "node-dead".to_string(),
            sender_username: "alice".to_string(),
            recipient_username: "bob".to_string(),
            message_id: Some(7),
            message: "hi bob".to_string(),
        };
        assert_eq!(node1.publish_direct("node-dead", &dm).await.unwrap(), 0);
        node1
            .prune_stale_user_node("bob", "node-dead")
            .await
            .unwrap();

        let live_dm = PubSubEnvelope::DirectMessage {
            origin_node_id: "node-1".to_string(),
            target_node_id: "node-2".to_string(),
            sender_username: "alice".to_string(),
            recipient_username: "bob".to_string(),
            message_id: Some(8),
            message: "hi bob live".to_string(),
        };
        assert_eq!(node1.publish_direct("node-2", &live_dm).await.unwrap(), 1);
        assert_eq!(rx2.try_recv().unwrap(), live_dm);

        // Unregister one Bob connection on node-2: still stays registered on node-2.
        assert!(!node2.unregister_user_session("bob").await.unwrap());
        assert_eq!(
            node1.lookup_user_nodes("bob").await.unwrap(),
            vec!["node-1".to_string(), "node-2".to_string()]
        );

        // Shutting down node-2 automatically drains Bob's remaining session on node-2.
        node2.shutdown().await.unwrap();
        assert_eq!(
            node1.lookup_user_nodes("bob").await.unwrap(),
            vec!["node-1".to_string()]
        );
    }

    #[tokio::test]
    async fn cleanup_dead_node_removes_orphaned_user_sessions_without_touching_live_nodes() {
        let hub = InMemoryPubSubHub::default();
        let node1 = hub.node("node-1");
        let node2 = hub.node("node-2");

        node1.register_user_session("bob").await.unwrap();
        node2.register_user_session("bob").await.unwrap();
        node2.register_user_session("alice").await.unwrap();
        node1.register_user_session("carol").await.unwrap();

        hub.simulate_node_crash_for_test("node-2");
        assert_eq!(
            node1.lookup_user_nodes("bob").await.unwrap(),
            vec!["node-1".to_string(), "node-2".to_string()]
        );

        let cleaned = node1.cleanup_dead_node("node-2").await.unwrap();
        assert_eq!(cleaned, 2);
        assert_eq!(
            node1.lookup_user_nodes("bob").await.unwrap(),
            vec!["node-1".to_string()]
        );
        assert!(node1.lookup_user_nodes("alice").await.unwrap().is_empty());
        assert_eq!(
            node1.lookup_user_nodes("carol").await.unwrap(),
            vec!["node-1".to_string()]
        );
    }

    #[tokio::test]
    async fn presence_lifecycle_multi_device_crash_offline_and_typing_events() {
        let hub = InMemoryPubSubHub::default();
        let node1 = hub.node("node-1");
        let node2 = hub.node("node-2");
        let node3 = hub.node("node-3");

        let mut rx1 = node1.subscribe_events();

        // Ref-counted presence watch on node-1 for "bob".
        assert!(node1.subscribe_presence("bob").await.unwrap());
        assert!(!node1.subscribe_presence("bob").await.unwrap());
        assert!(hub.is_node_subscribed_to_presence("node-1", "bob"));

        assert!(!node1.query_presence("bob").await.unwrap().online);

        // Bob connects first on node-2 -> node-1 receives online update.
        assert!(node2.register_user_session("bob").await.unwrap());
        assert_eq!(
            rx1.try_recv().unwrap(),
            PubSubEnvelope::PresenceUpdate {
                origin_node_id: "node-2".to_string(),
                username: "bob".to_string(),
                online: true,
                node_id: Some("node-2".to_string()),
            }
        );
        let status = node1.query_presence("bob").await.unwrap();
        assert!(status.online);
        assert_eq!(status.node_id.as_deref(), Some("node-2"));

        // Second session on node-3 keeps Bob online without duplicate online event; losing node-2 fails over to node-3.
        assert!(node3.register_user_session("bob").await.unwrap());
        assert!(rx1.try_recv().is_err());
        assert!(node2.unregister_user_session("bob").await.unwrap());
        assert!(rx1.try_recv().is_err());
        let failover = node1.query_presence("bob").await.unwrap();
        assert!(failover.online);
        assert_eq!(failover.node_id.as_deref(), Some("node-3"));

        // Simulating node-3 crash + cleanup_dead_node emits offline PresenceUpdate and clears status.
        hub.simulate_node_crash_for_test("node-3");
        assert_eq!(node1.cleanup_dead_node("node-3").await.unwrap(), 1);
        assert_eq!(
            rx1.try_recv().unwrap(),
            PubSubEnvelope::PresenceUpdate {
                origin_node_id: "node-1".to_string(),
                username: "bob".to_string(),
                online: false,
                node_id: None,
            }
        );
        assert!(!node1.query_presence("bob").await.unwrap().online);

        // Room & direct ephemeral typing delivery.
        assert!(node1.subscribe_room(55).await.unwrap());
        let room_typing = PubSubEnvelope::TypingIndicator {
            origin_node_id: "node-2".to_string(),
            username: "bob".to_string(),
            room_id: Some(55),
            recipient_username: None,
            target_node_id: None,
            is_typing: true,
        };
        assert_eq!(node2.publish_typing(&room_typing).await.unwrap(), 1);
        assert_eq!(rx1.try_recv().unwrap(), room_typing);

        let dm_typing = PubSubEnvelope::TypingIndicator {
            origin_node_id: "node-2".to_string(),
            username: "bob".to_string(),
            room_id: None,
            recipient_username: Some("alice".to_string()),
            target_node_id: Some("node-1".to_string()),
            is_typing: false,
        };
        assert_eq!(node2.publish_typing(&dm_typing).await.unwrap(), 1);
        assert_eq!(rx1.try_recv().unwrap(), dm_typing);

        assert!(!node1.unsubscribe_presence("bob").await.unwrap());
        assert!(node1.unsubscribe_presence("bob").await.unwrap());
        assert!(!hub.is_node_subscribed_to_presence("node-1", "bob"));
    }

    #[tokio::test]
    async fn prune_stale_user_node_syncs_presence_failover_and_offline() {
        let hub = InMemoryPubSubHub::default();
        let node1 = hub.node("node-1");
        let node2 = hub.node("node-2");
        let node3 = hub.node("node-3");

        let mut rx1 = node1.subscribe_events();
        assert!(node1.subscribe_presence("bob").await.unwrap());

        // Bob registers primary presence on node-2, then adds a secondary session on node-3.
        assert!(node2.register_user_session("bob").await.unwrap());
        assert_eq!(
            rx1.try_recv().unwrap(),
            PubSubEnvelope::PresenceUpdate {
                origin_node_id: "node-2".to_string(),
                username: "bob".to_string(),
                online: true,
                node_id: Some("node-2".to_string()),
            }
        );
        assert!(node3.register_user_session("bob").await.unwrap());
        assert!(rx1.try_recv().is_err());

        // Lazy pruning of dead node-2 fails presence over to surviving node-3 without offline broadcast.
        hub.simulate_node_crash_for_test("node-2");
        node1.prune_stale_user_node("bob", "node-2").await.unwrap();
        assert!(rx1.try_recv().is_err());
        let failover = node1.query_presence("bob").await.unwrap();
        assert!(failover.online);
        assert_eq!(failover.node_id.as_deref(), Some("node-3"));

        // Lazy pruning of the last remaining node-3 clears presence and broadcasts offline once.
        hub.simulate_node_crash_for_test("node-3");
        node1.prune_stale_user_node("bob", "node-3").await.unwrap();
        assert_eq!(
            rx1.try_recv().unwrap(),
            PubSubEnvelope::PresenceUpdate {
                origin_node_id: "node-1".to_string(),
                username: "bob".to_string(),
                online: false,
                node_id: None,
            }
        );
        let offline = node1.query_presence("bob").await.unwrap();
        assert!(!offline.online);
        assert_eq!(offline.node_id, None);

        // Subsequent dead-node sweep does not emit a duplicate offline event.
        assert_eq!(node1.cleanup_dead_node("node-3").await.unwrap(), 0);
        assert!(rx1.try_recv().is_err());
    }
}
