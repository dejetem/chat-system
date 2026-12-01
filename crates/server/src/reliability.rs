use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use config::ReliabilityConfig;
use protocol::Frame;
use tokio::time::Instant;

/// Category of an in-flight tracked message delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeliveryKind {
    Room,
    Private,
}

/// Due retries and retry-exhausted deliveries produced by [`DeliveryTracker::poll_due`].
#[derive(Debug, Default)]
pub struct RetryBatch {
    pub to_resend: Vec<(u64, DeliveryKind, Frame)>,
    pub exhausted: Vec<(u64, DeliveryKind)>,
}

#[derive(Debug, Clone)]
struct PendingDelivery {
    kind: DeliveryKind,
    frame: Frame,
    retries_sent: u32,
    next_retry_at: Instant,
}

/// Per-connection in-flight acknowledgement tracker and exponential-backoff retry queue.
#[derive(Debug)]
pub struct DeliveryTracker {
    ack_timeout: Duration,
    max_retries: u32,
    max_retry_backoff: Duration,
    max_pending_per_conn: usize,
    pending: HashMap<(DeliveryKind, u64), PendingDelivery>,
    pending_order: VecDeque<(DeliveryKind, u64)>,
    recently_acked: HashSet<(DeliveryKind, u64)>,
    acked_order: VecDeque<(DeliveryKind, u64)>,
    max_acked_cache: usize,
}

impl Default for DeliveryTracker {
    fn default() -> Self {
        Self::new(&ReliabilityConfig::default())
    }
}

impl DeliveryTracker {
    /// Creates a [`DeliveryTracker`] configured from `config`, clamping non-zero safety floors.
    pub fn new(config: &ReliabilityConfig) -> Self {
        let ack_timeout = config.ack_timeout().max(Duration::from_millis(1));
        let max_retry_backoff = config.max_retry_backoff().max(ack_timeout);
        let max_pending_per_conn = config.max_pending_per_conn.max(1);
        let max_acked_cache = max_pending_per_conn.max(256);

        Self {
            ack_timeout,
            max_retries: config.max_retries,
            max_retry_backoff,
            max_pending_per_conn,
            pending: HashMap::new(),
            pending_order: VecDeque::new(),
            recently_acked: HashSet::new(),
            acked_order: VecDeque::new(),
            max_acked_cache,
        }
    }

    fn record_acked(&mut self, key: (DeliveryKind, u64)) {
        if self.recently_acked.insert(key) {
            self.acked_order.push_back(key);
            while self.acked_order.len() > self.max_acked_cache {
                if let Some(old_key) = self.acked_order.pop_front() {
                    self.recently_acked.remove(&old_key);
                }
            }
        }
    }

    fn prune_stale_pending_order(&mut self) {
        while let Some(front) = self.pending_order.front() {
            if !self.pending.contains_key(front) {
                self.pending_order.pop_front();
            } else {
                break;
            }
        }
        let compact_threshold = self.max_pending_per_conn.saturating_mul(2).max(64);
        if self.pending_order.len() > compact_threshold {
            self.pending_order
                .retain(|key| self.pending.contains_key(key));
        }
    }

    /// Registers an outbound delivery for retry tracking if neither already pending nor recently acked.
    ///
    /// If the per-connection pending queue is full, evicts the oldest pending entry and returns it
    /// so the caller can re-queue private messages to durable offline storage.
    pub fn track(
        &mut self,
        message_id: u64,
        kind: DeliveryKind,
        frame: Frame,
        now: Instant,
    ) -> Option<(u64, DeliveryKind)> {
        let key = (kind, message_id);
        if self.pending.contains_key(&key) || self.recently_acked.contains(&key) {
            return None;
        }

        let mut evicted = None;
        if self.pending.len() >= self.max_pending_per_conn {
            while let Some(oldest_key) = self.pending_order.pop_front() {
                if let Some(entry) = self.pending.remove(&oldest_key) {
                    evicted = Some((oldest_key.1, entry.kind));
                    break;
                }
            }
        }

        self.pending.insert(
            key,
            PendingDelivery {
                kind,
                frame,
                retries_sent: 0,
                next_retry_at: now + self.ack_timeout,
            },
        );
        self.pending_order.push_back(key);
        evicted
    }

    /// Marks `message_id` as acknowledged, cancelling pending retries and remembering the ack locally.
    pub fn ack(&mut self, message_id: u64) -> bool {
        let mut was_pending = false;
        for kind in [DeliveryKind::Private, DeliveryKind::Room] {
            let key = (kind, message_id);
            if self.pending.remove(&key).is_some() {
                was_pending = true;
                self.record_acked(key);
            }
        }
        if !was_pending {
            self.record_acked((DeliveryKind::Private, message_id));
            self.record_acked((DeliveryKind::Room, message_id));
        }
        self.prune_stale_pending_order();
        was_pending
    }

    /// Returns `true` if `message_id` is present in the bounded recently-acknowledged cache for either kind.
    pub fn is_recently_acked(&self, message_id: u64) -> bool {
        self.recently_acked
            .contains(&(DeliveryKind::Private, message_id))
            || self
                .recently_acked
                .contains(&(DeliveryKind::Room, message_id))
    }

    /// Returns `true` if `(kind, message_id)` is present in the bounded recently-acknowledged cache.
    pub fn is_recently_acked_for(&self, kind: DeliveryKind, message_id: u64) -> bool {
        self.recently_acked.contains(&(kind, message_id))
    }

    /// Returns `true` if `message_id` is currently awaiting client acknowledgement.
    pub fn is_pending(&self, message_id: u64) -> bool {
        self.pending
            .contains_key(&(DeliveryKind::Private, message_id))
            || self.pending.contains_key(&(DeliveryKind::Room, message_id))
    }

    /// Returns `true` if `(kind, message_id)` is currently awaiting client acknowledgement.
    pub fn is_pending_for(&self, kind: DeliveryKind, message_id: u64) -> bool {
        self.pending.contains_key(&(kind, message_id))
    }

    /// Returns the number of deliveries currently awaiting client acknowledgement.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Returns the earliest retry deadline among pending deliveries, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|entry| entry.next_retry_at).min()
    }

    /// Collects all deliveries whose retry deadline is `<= now`, advancing backoff schedules or
    /// retiring entries that exhausted `max_retries`.
    pub fn poll_due(&mut self, now: Instant) -> RetryBatch {
        let mut due_keys: Vec<(DeliveryKind, u64)> = self
            .pending
            .iter()
            .filter_map(|(&key, entry)| (entry.next_retry_at <= now).then_some(key))
            .collect();
        due_keys.sort_unstable_by_key(|&(kind, id)| (id, kind));

        let mut batch = RetryBatch::default();
        for key in due_keys {
            let can_retry = self
                .pending
                .get(&key)
                .is_some_and(|entry| entry.retries_sent < self.max_retries);
            if can_retry {
                if let Some(entry) = self.pending.get_mut(&key) {
                    entry.retries_sent += 1;
                    let shift = entry.retries_sent.min(31);
                    let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
                    let delay = self
                        .ack_timeout
                        .saturating_mul(factor)
                        .min(self.max_retry_backoff);
                    entry.next_retry_at = now + delay;
                    batch
                        .to_resend
                        .push((key.1, entry.kind, entry.frame.clone()));
                }
            } else if let Some(entry) = self.pending.remove(&key) {
                batch.exhausted.push((key.1, entry.kind));
            }
        }
        if !batch.exhausted.is_empty() {
            self.prune_stale_pending_order();
        }
        batch
    }

    /// Drains all remaining unacknowledged private message IDs in ascending order.
    pub fn drain_unacked_private(&mut self) -> Vec<u64> {
        let mut private_ids: Vec<u64> = self
            .pending
            .iter()
            .filter_map(|(&(kind, id), _)| (kind == DeliveryKind::Private).then_some(id))
            .collect();
        private_ids.sort_unstable();
        for &id in &private_ids {
            self.pending.remove(&(DeliveryKind::Private, id));
        }
        self.prune_stale_pending_order();
        private_ids
    }
}

#[derive(Debug)]
struct IdempotencyInner {
    capacity: usize,
    entries: HashMap<(String, String), u64>,
    order: VecDeque<(String, String)>,
}

/// Bounded in-memory `(sender_username, client_msg_id) -> message_id` cache for storage-less mode.
#[derive(Debug, Clone)]
pub struct IdempotencyStore {
    inner: Arc<RwLock<IdempotencyInner>>,
}

impl Default for IdempotencyStore {
    fn default() -> Self {
        Self::new(ReliabilityConfig::default().dedup_cache_capacity)
    }
}

impl IdempotencyStore {
    /// Creates an [`IdempotencyStore`] retaining up to `capacity` sender idempotency keys.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(IdempotencyInner {
                capacity,
                entries: HashMap::new(),
                order: VecDeque::new(),
            })),
        }
    }

    /// Looks up a previously assigned `message_id` for `(sender, client_msg_id)`.
    pub fn get(&self, sender: &str, client_msg_id: &str) -> Option<u64> {
        let state = self.inner.read().expect("idempotency store lock poisoned");
        state
            .entries
            .get(&(sender.to_string(), client_msg_id.to_string()))
            .copied()
    }

    /// Records `(sender, client_msg_id) -> message_id`, evicting the oldest entry if at capacity.
    pub fn insert(&self, sender: &str, client_msg_id: String, message_id: u64) {
        let mut state = self.inner.write().expect("idempotency store lock poisoned");
        if state.capacity == 0 {
            return;
        }
        let key = (sender.to_string(), client_msg_id);
        if let Some(existing) = state.entries.get_mut(&key) {
            *existing = message_id;
            return;
        }
        while state.entries.len() >= state.capacity {
            if let Some(oldest) = state.order.pop_front() {
                state.entries.remove(&oldest);
            } else {
                break;
            }
        }
        state.entries.insert(key.clone(), message_id);
        state.order.push_back(key);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use config::ReliabilityConfig;
    use protocol::{Frame, Message, PrivateMessagePayload, RoomMessagePayload};
    use tokio::time::Instant;

    use super::{DeliveryKind, DeliveryTracker, IdempotencyStore};

    fn dm_frame(id: u64) -> Frame {
        Frame::new(Message::PrivateMessage(
            PrivateMessagePayload::new("bob", format!("cipher-{id}")).with_message_id(id),
        ))
    }

    fn room_frame(id: u64) -> Frame {
        Frame::new(Message::RoomMessage(
            RoomMessagePayload::new(7, format!("room-cipher-{id}")).with_message_id(id),
        ))
    }

    #[test]
    fn tracker_backoff_progression_exhaustion_and_ack_suppression() {
        let cfg = ReliabilityConfig {
            ack_timeout_ms: 50,
            max_retries: 2,
            max_retry_backoff_ms: 75,
            max_pending_per_conn: 10,
            dedup_cache_capacity: 16,
        };
        let mut tracker = DeliveryTracker::new(&cfg);
        let t0 = Instant::now();

        assert_eq!(
            tracker.track(10, DeliveryKind::Private, dm_frame(10), t0),
            None
        );
        assert_eq!(tracker.pending_count(), 1);
        assert_eq!(
            tracker.next_deadline(),
            Some(t0 + Duration::from_millis(50))
        );

        // Not due yet at t0 + 49ms.
        let early = tracker.poll_due(t0 + Duration::from_millis(49));
        assert!(early.to_resend.is_empty());
        assert!(early.exhausted.is_empty());

        // First retry due at t0 + 50ms -> backoff schedules next retry after 100ms capped to 75ms.
        let t1 = t0 + Duration::from_millis(50);
        let b1 = tracker.poll_due(t1);
        assert_eq!(b1.to_resend.len(), 1);
        assert_eq!(b1.to_resend[0].0, 10);
        assert!(b1.exhausted.is_empty());
        assert_eq!(
            tracker.next_deadline(),
            Some(t1 + Duration::from_millis(75))
        );

        // Second retry due at t1 + 75ms.
        let t2 = t1 + Duration::from_millis(75);
        let b2 = tracker.poll_due(t2);
        assert_eq!(b2.to_resend.len(), 1);
        assert!(b2.exhausted.is_empty());

        // Exhaustion after max_retries == 2.
        let t3 = t2 + Duration::from_millis(75);
        let b3 = tracker.poll_due(t3);
        assert!(b3.to_resend.is_empty());
        assert_eq!(b3.exhausted, vec![(10, DeliveryKind::Private)]);
        assert_eq!(tracker.pending_count(), 0);

        // Ack cancels pending entry and suppresses duplicate re-tracking.
        tracker.track(11, DeliveryKind::Room, room_frame(11), t3);
        assert!(tracker.is_pending(11));
        assert!(tracker.ack(11));
        assert!(!tracker.ack(11));
        assert!(!tracker.is_pending(11));
        assert!(tracker.is_recently_acked(11));
        tracker.track(11, DeliveryKind::Room, room_frame(11), t3);
        assert!(!tracker.is_pending(11));
    }

    #[test]
    fn tracker_evicts_oldest_when_full_and_drains_private_only() {
        let cfg = ReliabilityConfig {
            max_pending_per_conn: 2,
            ..ReliabilityConfig::default()
        };
        let mut tracker = DeliveryTracker::new(&cfg);
        let now = Instant::now();

        assert_eq!(
            tracker.track(1, DeliveryKind::Private, dm_frame(1), now),
            None
        );
        assert_eq!(
            tracker.track(2, DeliveryKind::Room, room_frame(2), now),
            None
        );
        assert_eq!(
            tracker.track(3, DeliveryKind::Private, dm_frame(3), now),
            Some((1, DeliveryKind::Private))
        );
        assert_eq!(tracker.pending_count(), 2);

        // Drain returns only pending Private message IDs (leaves Room entries untouched).
        assert_eq!(tracker.drain_unacked_private(), vec![3]);
        assert!(tracker.is_pending(2));
        assert!(!tracker.is_pending(3));
    }

    #[test]
    fn idempotency_store_evicts_oldest_at_capacity() {
        let store = IdempotencyStore::new(2);
        store.insert("alice", "k1".to_string(), 101);
        store.insert("alice", "k2".to_string(), 102);
        assert_eq!(store.get("alice", "k1"), Some(101));

        store.insert("bob", "k1".to_string(), 201);
        assert_eq!(store.get("alice", "k1"), None);
        assert_eq!(store.get("alice", "k2"), Some(102));
        assert_eq!(store.get("bob", "k1"), Some(201));
    }

    #[test]
    fn tracker_pending_order_stays_bounded_after_repeated_acks() {
        let cfg = ReliabilityConfig {
            max_pending_per_conn: 4,
            ..ReliabilityConfig::default()
        };
        let mut tracker = DeliveryTracker::new(&cfg);
        let now = Instant::now();

        assert_eq!(
            tracker.track(1, DeliveryKind::Private, dm_frame(1), now),
            None
        );
        for id in 2..=500 {
            assert_eq!(
                tracker.track(id, DeliveryKind::Private, dm_frame(id), now),
                None
            );
            assert!(tracker.ack(id));
        }

        assert_eq!(tracker.pending_count(), 1);
        assert!(tracker.pending_order.len() <= 64);

        assert!(tracker.ack(1));
        assert_eq!(tracker.pending_count(), 0);
        assert!(tracker.pending_order.is_empty());
    }
}
