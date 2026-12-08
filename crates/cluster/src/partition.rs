use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use crate::node::NodeInfo;

/// Default number of virtual nodes placed on the consistent hash ring per physical cluster node.
pub const DEFAULT_VIRTUAL_NODES: usize = 128;

/// Deterministic 64-bit FNV-1a hash followed by a SplitMix64 avalanche finalizer.
///
/// Produces identical ring positions across restarts, Rust releases, and architectures
/// without depending on randomized `HashMap` seeds or external hash crates.
fn stable_hash64(key: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    // SplitMix64 avalanche for uniform virtual-node spread on the ring.
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^ (hash >> 31)
}

/// Deterministic virtual-node consistent hash ring mapping arbitrary keys to live cluster nodes.
#[derive(Debug, Clone)]
pub struct ConsistentHashRing {
    virtual_nodes: usize,
    ring: BTreeMap<u64, String>,
    nodes: BTreeSet<String>,
}

impl Default for ConsistentHashRing {
    fn default() -> Self {
        Self::new(DEFAULT_VIRTUAL_NODES)
    }
}

impl ConsistentHashRing {
    /// Creates an empty [`ConsistentHashRing`] placing `virtual_nodes.max(1)` tokens per node.
    pub fn new(virtual_nodes: usize) -> Self {
        Self {
            virtual_nodes: virtual_nodes.max(1),
            ring: BTreeMap::new(),
            nodes: BTreeSet::new(),
        }
    }

    /// Returns the number of virtual-node replicas configured per physical node.
    pub fn virtual_nodes(&self) -> usize {
        self.virtual_nodes
    }

    /// Returns `true` when no physical nodes are registered on the ring.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns the number of distinct physical nodes currently on the ring.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns all physical node IDs currently on the ring in sorted order.
    pub fn nodes(&self) -> Vec<&str> {
        self.nodes.iter().map(String::as_str).collect()
    }

    /// Returns `true` when `node_id` is currently registered on the ring.
    pub fn contains_node(&self, node_id: &str) -> bool {
        self.nodes.contains(node_id)
    }

    /// Adds a physical node and its virtual-node tokens to the ring.
    ///
    /// Returns `false` if `node_id` is blank or already present.
    pub fn add_node(&mut self, node_id: impl Into<String>) -> bool {
        let node_id = node_id.into();
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return false;
        }
        let clean = trimmed.to_string();
        if !self.nodes.insert(clean.clone()) {
            return false;
        }
        for idx in 0..self.virtual_nodes {
            let token = stable_hash64(&format!("{clean}#{idx}"));
            // Break hypothetical hash collisions deterministically by lexicographical node_id.
            match self.ring.get(&token) {
                Some(existing) if existing.as_str() < clean.as_str() => {}
                _ => {
                    self.ring.insert(token, clean.clone());
                }
            }
        }
        true
    }

    /// Removes a physical node and all of its virtual-node tokens from the ring.
    ///
    /// Returns `true` if the node was present.
    pub fn remove_node(&mut self, node_id: &str) -> bool {
        if !self.nodes.remove(node_id) {
            return false;
        }
        self.ring.retain(|_, owner| owner != node_id);
        true
    }

    /// Reconciles the ring to match `live_nodes`, removing departed nodes and adding new ones.
    pub fn sync_nodes<I, S>(&mut self, live_nodes: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let desired: BTreeSet<String> = live_nodes
            .into_iter()
            .map(|id| id.as_ref().trim().to_string())
            .filter(|id| !id.is_empty())
            .collect();

        let to_remove: Vec<String> = self.nodes.difference(&desired).cloned().collect();
        for node_id in to_remove {
            self.remove_node(&node_id);
        }

        let to_add: Vec<String> = desired.difference(&self.nodes).cloned().collect();
        for node_id in to_add {
            self.add_node(node_id);
        }
    }

    /// Returns the primary owner node for `key` via clockwise lookup on the ring.
    pub fn get_node(&self, key: &str) -> Option<&str> {
        if self.ring.is_empty() {
            return None;
        }
        let hash = stable_hash64(key);
        self.ring
            .range(hash..)
            .next()
            .or_else(|| self.ring.iter().next())
            .map(|(_, node_id)| node_id.as_str())
    }

    /// Returns up to `count` distinct physical nodes in clockwise preference order for `key`.
    pub fn get_nodes(&self, key: &str, count: usize) -> Vec<&str> {
        let target = count.min(self.nodes.len());
        if target == 0 || self.ring.is_empty() {
            return Vec::new();
        }
        let hash = stable_hash64(key);
        let mut selected: Vec<&str> = Vec::with_capacity(target);

        for (_, node_id) in self.ring.range(hash..).chain(self.ring.range(..hash)) {
            let candidate = node_id.as_str();
            if !selected.contains(&candidate) {
                selected.push(candidate);
                if selected.len() == target {
                    break;
                }
            }
        }
        selected
    }
}

#[derive(Debug)]
struct PartitionState {
    ring: ConsistentHashRing,
    nodes: BTreeMap<String, NodeInfo>,
}

/// Thread-safe, membership-synchronized consistent-hash partitioner for rooms and sticky users.
#[derive(Debug, Clone)]
pub struct RoomPartitioner {
    local_node_id: String,
    state: Arc<RwLock<PartitionState>>,
}

impl RoomPartitioner {
    /// Creates a [`RoomPartitioner`] seeded with `local_node_id` so single-node mode resolves locally.
    pub fn new(local_node_id: impl Into<String>, virtual_nodes: usize) -> Self {
        let local_node_id = local_node_id.into();
        let mut ring = ConsistentHashRing::new(virtual_nodes);
        ring.add_node(local_node_id.clone());
        Self {
            local_node_id,
            state: Arc::new(RwLock::new(PartitionState {
                ring,
                nodes: BTreeMap::new(),
            })),
        }
    }

    /// Returns the local node ID owning this partitioner instance.
    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    /// Synchronizes the consistent hash ring and [`NodeInfo`] directory from discovered cluster peers.
    ///
    /// If `nodes` is empty (e.g., transient discovery hiccup), keeps `local_node_id` on the ring.
    pub fn sync_from_nodes(&self, nodes: &[NodeInfo]) {
        if nodes.is_empty() {
            self.sync_node_ids([self.local_node_id.as_str()]);
            return;
        }
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .ring
            .sync_nodes(nodes.iter().map(|node| node.node_id.as_str()));
        guard.nodes.clear();
        for node in nodes {
            guard.nodes.insert(node.node_id.clone(), node.clone());
        }
        if guard.ring.is_empty() {
            guard.ring.add_node(self.local_node_id.clone());
        }
    }

    /// Synchronizes the consistent hash ring from raw node identifiers.
    pub fn sync_node_ids<I, S>(&self, node_ids: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.ring.sync_nodes(node_ids);
        let live: BTreeSet<String> = guard.ring.nodes().into_iter().map(str::to_string).collect();
        guard.nodes.retain(|id, _| live.contains(id));
        if guard.ring.is_empty() {
            guard.ring.add_node(self.local_node_id.clone());
        }
    }

    /// Returns all currently active node IDs on the ring in sorted order.
    pub fn active_nodes(&self) -> Vec<String> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.ring.nodes().into_iter().map(str::to_string).collect()
    }

    /// Returns the authoritative primary owner node ID for `room_id`.
    pub fn owner_for_room(&self, room_id: u64) -> Option<String> {
        let key = format!("room:{room_id}");
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.ring.get_node(&key).map(str::to_string)
    }

    /// Returns the full [`NodeInfo`] (including `advertise_addr`, `region`, `port`) for `room_id`'s owner, if known.
    pub fn owner_node_for_room(&self, room_id: u64) -> Option<NodeInfo> {
        let key = format!("room:{room_id}");
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let owner_id = guard.ring.get_node(&key)?;
        guard.nodes.get(owner_id).cloned()
    }

    /// Returns primary + backup owner node IDs for `room_id` in clockwise preference order.
    pub fn owners_for_room(&self, room_id: u64, replicas: usize) -> Vec<String> {
        let key = format!("room:{room_id}");
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .ring
            .get_nodes(&key, replicas)
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    /// Returns the preferred sticky-session node ID for `username`.
    pub fn owner_for_user(&self, username: &str) -> Option<String> {
        let key = format!("user:{username}");
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.ring.get_node(&key).map(str::to_string)
    }

    /// Returns the full [`NodeInfo`] for `username`'s preferred sticky-session owner, if known.
    pub fn owner_node_for_user(&self, username: &str) -> Option<NodeInfo> {
        let key = format!("user:{username}");
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let owner_id = guard.ring.get_node(&key)?;
        guard.nodes.get(owner_id).cloned()
    }

    /// Returns `true` when the local node is the primary partition owner for `room_id`.
    pub fn is_local_room_owner(&self, room_id: u64) -> bool {
        self.owner_for_room(room_id).as_deref() == Some(self.local_node_id.as_str())
    }

    /// Computes a deterministic map of `node_id -> owned room_ids` across `room_ids`.
    pub fn partition_plan(&self, room_ids: &[u64]) -> BTreeMap<String, Vec<u64>> {
        let mut plan: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for &room_id in room_ids {
            let key = format!("room:{room_id}");
            if let Some(owner) = guard.ring.get_node(&key) {
                plan.entry(owner.to_string()).or_default().push(room_id);
            }
        }
        plan
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::node::NodeInfo;

    use super::{ConsistentHashRing, DEFAULT_VIRTUAL_NODES, RoomPartitioner};

    #[test]
    fn ring_is_deterministic_independent_of_insertion_order() {
        let mut ring_a = ConsistentHashRing::new(DEFAULT_VIRTUAL_NODES);
        ring_a.add_node("node-1");
        ring_a.add_node("node-2");
        ring_a.add_node("node-3");

        let mut ring_b = ConsistentHashRing::new(DEFAULT_VIRTUAL_NODES);
        ring_b.add_node("node-3");
        ring_b.add_node("node-1");
        ring_b.add_node("node-2");

        for room_id in 1..=200u64 {
            let key = format!("room:{room_id}");
            assert_eq!(ring_a.get_node(&key), ring_b.get_node(&key));
        }
    }

    #[test]
    fn ring_distributes_rooms_reasonably_across_nodes() {
        let mut ring = ConsistentHashRing::new(DEFAULT_VIRTUAL_NODES);
        for node in ["node-1", "node-2", "node-3"] {
            assert!(ring.add_node(node));
        }
        assert!(!ring.add_node("node-1"));
        assert!(!ring.add_node("   "));

        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for room_id in 1..=1_000u64 {
            let owner = ring.get_node(&format!("room:{room_id}")).unwrap();
            *counts.entry(owner.to_string()).or_insert(0) += 1;
        }

        assert_eq!(counts.len(), 3);
        for (node, count) in counts {
            assert!(
                (200..=470).contains(&count),
                "node {node} received skewed room count {count} out of 1000"
            );
        }
    }

    #[test]
    fn ring_minimizes_remapping_on_scale_up_and_scale_down() {
        let mut ring = ConsistentHashRing::new(DEFAULT_VIRTUAL_NODES);
        ring.sync_nodes(["node-1", "node-2", "node-3"]);

        let before: Vec<String> = (1..=1_000u64)
            .map(|r| ring.get_node(&format!("room:{r}")).unwrap().to_string())
            .collect();

        // Scale up: 3 -> 4 nodes should move roughly ~25% of keys (assert strictly < 40%).
        ring.add_node("node-4");
        let after_scale_up: Vec<String> = (1..=1_000u64)
            .map(|r| ring.get_node(&format!("room:{r}")).unwrap().to_string())
            .collect();
        let moved = before
            .iter()
            .zip(after_scale_up.iter())
            .filter(|(a, b)| a != b)
            .count();
        assert!(
            moved > 100 && moved < 400,
            "expected consistent-hash remapping between 10% and 40%, got {moved}/1000"
        );

        // Scale down: removing node-4 restores the exact original 3-node assignment.
        assert!(ring.remove_node("node-4"));
        let after_scale_down: Vec<String> = (1..=1_000u64)
            .map(|r| ring.get_node(&format!("room:{r}")).unwrap().to_string())
            .collect();
        assert_eq!(before, after_scale_down);
    }

    #[test]
    fn get_nodes_returns_distinct_clockwise_replicas_and_caps_at_cluster_size() {
        let mut ring = ConsistentHashRing::new(64);
        ring.sync_nodes(["node-a", "node-b", "node-c"]);

        let replicas = ring.get_nodes("room:42", 2);
        assert_eq!(replicas.len(), 2);
        assert_ne!(replicas[0], replicas[1]);
        assert_eq!(Some(replicas[0]), ring.get_node("room:42"));

        // Requesting more replicas than physical nodes caps cleanly at node_count().
        let capped = ring.get_nodes("room:42", 10);
        assert_eq!(capped.len(), 3);
    }

    #[test]
    fn room_partitioner_syncs_membership_and_computes_local_ownership() {
        let partitioner = RoomPartitioner::new("node-1", DEFAULT_VIRTUAL_NODES);
        assert_eq!(partitioner.active_nodes(), vec!["node-1"]);
        assert!(partitioner.is_local_room_owner(7));
        assert_eq!(
            partitioner.owner_for_user("alice").as_deref(),
            Some("node-1")
        );

        let nodes = vec![
            NodeInfo::new("node-1".to_string(), "eu-west-1".to_string(), 8080)
                .with_advertise_addr("chat-node-1:8080"),
            NodeInfo::new("node-2".to_string(), "eu-west-1".to_string(), 8081)
                .with_advertise_addr("chat-node-2:8081"),
            NodeInfo::new("node-3".to_string(), "eu-west-1".to_string(), 8082)
                .with_advertise_addr("chat-node-3:8082"),
        ];
        partitioner.sync_from_nodes(&nodes);
        assert_eq!(
            partitioner.active_nodes(),
            vec!["node-1", "node-2", "node-3"]
        );

        let owner_info = partitioner.owner_node_for_room(15).unwrap();
        assert_eq!(
            Some(owner_info.node_id.as_str()),
            partitioner.owner_for_room(15).as_deref()
        );
        assert!(owner_info.advertise_addr.is_some());

        let user_owner_info = partitioner.owner_node_for_user("alice").unwrap();
        assert_eq!(
            Some(user_owner_info.node_id.as_str()),
            partitioner.owner_for_user("alice").as_deref()
        );

        let rooms: Vec<u64> = (1..=30).collect();
        let plan = partitioner.partition_plan(&rooms);
        let total: usize = plan.values().map(Vec::len).sum();
        assert_eq!(total, 30);

        let backup_owners = partitioner.owners_for_room(15, 2);
        assert_eq!(backup_owners.len(), 2);
        assert_eq!(
            partitioner.owner_for_room(15).as_deref(),
            Some(backup_owners[0].as_str())
        );

        // Transient empty node slice preserves local_node_id instead of leaving ring empty.
        partitioner.sync_from_nodes(&[]);
        assert_eq!(partitioner.active_nodes(), vec!["node-1"]);
    }
}
