use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use protocol::{Frame, Message, PresenceUpdatePayload};
use tokio::sync::mpsc::error::TrySendError;

use crate::connection::{ConnectionHandle, ConnectionId};
use crate::room::BroadcastOutcome;

const SLOW_CONSUMER_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug, Default)]
struct PresenceState {
    watchers: HashMap<String, HashMap<ConnectionId, ConnectionHandle>>,
    subscriptions: HashMap<ConnectionId, HashSet<String>>,
}

/// Manages local client subscriptions to target users' online/offline presence updates.
#[derive(Debug, Clone)]
pub struct PresenceManager {
    inner: Arc<RwLock<PresenceState>>,
}

impl Default for PresenceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PresenceManager {
    /// Creates an empty [`PresenceManager`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(PresenceState::default())),
        }
    }

    /// Subscribes `handle` to presence updates for `target_username`, returning `true` when this
    /// connection was newly added as a watcher for `target_username`.
    pub fn subscribe(&self, target_username: &str, handle: ConnectionHandle) -> bool {
        let conn_id = handle.id();
        let mut state = self.inner.write().expect("presence manager lock poisoned");
        let is_new = state
            .watchers
            .entry(target_username.to_string())
            .or_default()
            .insert(conn_id, handle)
            .is_none();
        state
            .subscriptions
            .entry(conn_id)
            .or_default()
            .insert(target_username.to_string());
        is_new
    }

    /// Unsubscribes `conn_id` from `target_username`, pruning empty entries cleanly.
    pub fn unsubscribe(&self, target_username: &str, conn_id: ConnectionId) -> bool {
        let mut state = self.inner.write().expect("presence manager lock poisoned");
        let removed = match state.watchers.get_mut(target_username) {
            Some(subs) => {
                let existed = subs.remove(&conn_id).is_some();
                if subs.is_empty() {
                    state.watchers.remove(target_username);
                }
                existed
            }
            None => false,
        };
        if !removed {
            return false;
        }
        if let Some(conn_targets) = state.subscriptions.get_mut(&conn_id) {
            conn_targets.remove(target_username);
            if conn_targets.is_empty() {
                state.subscriptions.remove(&conn_id);
            }
        }
        true
    }

    /// Removes `conn_id` from all watched usernames, returning the unsubscribed targets sorted.
    pub fn remove_connection_targets(&self, conn_id: ConnectionId) -> Vec<String> {
        let mut state = self.inner.write().expect("presence manager lock poisoned");
        let Some(watched) = state.subscriptions.remove(&conn_id) else {
            return Vec::new();
        };

        let mut removed_targets = Vec::with_capacity(watched.len());
        for target in watched {
            removed_targets.push(target.clone());
            if let Some(subs) = state.watchers.get_mut(&target) {
                subs.remove(&conn_id);
                if subs.is_empty() {
                    state.watchers.remove(&target);
                }
            }
        }
        removed_targets.sort_unstable();
        removed_targets
    }

    /// Removes `conn_id` from all presence watches, returning how many targets were removed.
    pub fn remove_connection(&self, conn_id: ConnectionId) -> usize {
        self.remove_connection_targets(conn_id).len()
    }

    /// Returns the number of local connections watching `target_username`.
    pub fn watcher_count(&self, target_username: &str) -> usize {
        let state = self.inner.read().expect("presence manager lock poisoned");
        state.watchers.get(target_username).map_or(0, HashMap::len)
    }

    /// Returns the number of distinct target usernames currently being watched locally.
    pub fn watched_user_count(&self) -> usize {
        let state = self.inner.read().expect("presence manager lock poisoned");
        state.watchers.len()
    }

    /// Returns the sorted list of target usernames watched by `conn_id`.
    pub fn connection_targets(&self, conn_id: ConnectionId) -> Vec<String> {
        let state = self.inner.read().expect("presence manager lock poisoned");
        let mut targets: Vec<String> = state
            .subscriptions
            .get(&conn_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        targets.sort_unstable();
        targets
    }

    /// Returns the number of target usernames currently watched by `conn_id`.
    pub fn connection_target_count(&self, conn_id: ConnectionId) -> usize {
        let state = self.inner.read().expect("presence manager lock poisoned");
        state.subscriptions.get(&conn_id).map_or(0, HashSet::len)
    }

    /// Pushes a [`Message::PresenceUpdate`] frame to every local watcher of `username`,
    /// without holding locks across `.await`.
    pub async fn broadcast_update(
        &self,
        username: &str,
        online: bool,
        node_id: &str,
    ) -> BroadcastOutcome {
        let targets: Vec<ConnectionHandle> = {
            let state = self.inner.read().expect("presence manager lock poisoned");
            let Some(watchers) = state.watchers.get(username) else {
                return BroadcastOutcome::default();
            };
            watchers.values().cloned().collect()
        };

        let frame = Frame::new(Message::PresenceUpdate(PresenceUpdatePayload {
            username: username.to_string(),
            online,
            node_id: node_id.to_string(),
        }));

        let mut outcome = BroadcastOutcome::default();
        let mut stale_ids = Vec::new();

        for target in targets {
            match target.try_send(frame.clone()) {
                Ok(()) => outcome.delivered += 1,
                Err(TrySendError::Closed(_)) => stale_ids.push(target.id()),
                Err(TrySendError::Full(returned_frame)) => {
                    match tokio::time::timeout(SLOW_CONSUMER_TIMEOUT, target.send(returned_frame))
                        .await
                    {
                        Ok(Ok(())) => outcome.delivered += 1,
                        Ok(Err(_)) => stale_ids.push(target.id()),
                        Err(_) => {
                            outcome.dropped_full += 1;
                            tracing::warn!(
                                %username,
                                connection_id = %target.id(),
                                "dropping presence update for slow consumer"
                            );
                        }
                    }
                }
            }
        }

        for stale_id in stale_ids {
            if self.remove_connection(stale_id) > 0 {
                outcome.removed_closed += 1;
            }
        }

        outcome
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use protocol::{Frame, Message, PresenceUpdatePayload};

    use super::PresenceManager;
    use crate::connection::{ConnectionHandle, ConnectionId};
    use crate::room::BroadcastOutcome;

    fn test_handle(id: u64) -> (ConnectionHandle, tokio::sync::mpsc::Receiver<Frame>) {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000 + id as u16);
        ConnectionHandle::new_for_test(ConnectionId(id), addr, 16)
    }

    #[test]
    fn subscribe_unsubscribe_and_cleanup_prune_empty_watchers() {
        let manager = PresenceManager::new();
        let (h1, _rx1) = test_handle(1);
        let (h2, _rx2) = test_handle(2);

        assert!(manager.subscribe("bob", h1.clone()));
        assert!(!manager.subscribe("bob", h1.clone()));
        assert!(manager.subscribe("carol", h1));
        assert!(manager.subscribe("bob", h2));

        assert_eq!(manager.watched_user_count(), 2);
        assert_eq!(manager.watcher_count("bob"), 2);
        assert_eq!(
            manager.connection_targets(ConnectionId(1)),
            vec!["bob".to_string(), "carol".to_string()]
        );

        assert!(manager.unsubscribe("carol", ConnectionId(1)));
        assert!(!manager.unsubscribe("carol", ConnectionId(1)));
        assert_eq!(manager.watched_user_count(), 1);

        assert_eq!(
            manager.remove_connection_targets(ConnectionId(1)),
            vec!["bob".to_string()]
        );
        assert_eq!(manager.watcher_count("bob"), 1);
        assert_eq!(manager.remove_connection(ConnectionId(2)), 1);
        assert_eq!(manager.watched_user_count(), 0);
    }

    #[tokio::test]
    async fn broadcast_update_delivers_and_prunes_closed_handles() {
        let manager = PresenceManager::new();
        let (h1, mut rx1) = test_handle(1);
        let (h2, rx2) = test_handle(2);

        manager.subscribe("bob", h1);
        manager.subscribe("bob", h2);
        drop(rx2);

        let outcome = manager.broadcast_update("bob", true, "node-2").await;
        assert_eq!(
            outcome,
            BroadcastOutcome {
                delivered: 1,
                dropped_full: 0,
                removed_closed: 1,
            }
        );
        assert_eq!(manager.watcher_count("bob"), 1);
        assert_eq!(
            rx1.try_recv().unwrap(),
            Frame::new(Message::PresenceUpdate(PresenceUpdatePayload {
                username: "bob".to_string(),
                online: true,
                node_id: "node-2".to_string(),
            }))
        );
    }
}
