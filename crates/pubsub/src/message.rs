use serde::{Deserialize, Serialize};

use crate::error::PubSubError;

/// Authoritative cluster online/offline presence snapshot for a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceStatus {
    pub username: String,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

/// Version-flexible JSON envelope exchanged over Redis Pub/Sub channels between chat nodes.
///
/// Under the locked E2EE architecture, `message` carries opaque ciphertext verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PubSubEnvelope {
    /// Cross-node broadcast for a chat room.
    RoomBroadcast {
        origin_node_id: String,
        room_id: u64,
        sender_username: String,
        message_id: u64,
        message: String,
    },
    /// Cross-node direct message routed to all active sessions of `recipient_username` on `target_node_id`.
    DirectMessage {
        origin_node_id: String,
        target_node_id: String,
        sender_username: String,
        recipient_username: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message_id: Option<u64>,
        message: String,
    },
    /// Cluster-wide online/offline transition notification for `username`.
    PresenceUpdate {
        origin_node_id: String,
        username: String,
        online: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_id: Option<String>,
    },
    /// Ephemeral cross-node typing indicator for either a chat room or a direct message recipient.
    TypingIndicator {
        origin_node_id: String,
        username: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room_id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient_username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_node_id: Option<String>,
        is_typing: bool,
    },
    /// Cross-node moderation/security enforcement targeted at active sessions of `target_username` on `target_node_id`.
    AdminControl {
        origin_node_id: String,
        target_node_id: String,
        actor_username: String,
        target_username: String,
        /// `Some(room_id)` kicks `target_username` from that room; `None` force-disconnects all sessions (ban).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kick_room_id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl PubSubEnvelope {
    /// Returns the cluster node ID that originally published this envelope.
    pub fn origin_node_id(&self) -> &str {
        match self {
            PubSubEnvelope::RoomBroadcast { origin_node_id, .. }
            | PubSubEnvelope::DirectMessage { origin_node_id, .. }
            | PubSubEnvelope::PresenceUpdate { origin_node_id, .. }
            | PubSubEnvelope::TypingIndicator { origin_node_id, .. }
            | PubSubEnvelope::AdminControl { origin_node_id, .. } => origin_node_id,
        }
    }

    /// Serializes the envelope into compact JSON for Redis `PUBLISH`.
    pub fn encode_json(&self) -> Result<String, PubSubError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Deserializes a JSON payload received from a Redis Pub/Sub channel.
    pub fn decode_json(raw: &str) -> Result<Self, PubSubError> {
        Ok(serde_json::from_str(raw)?)
    }
}

#[cfg(test)]
mod tests {
    use super::{PresenceStatus, PubSubEnvelope};

    #[test]
    fn envelope_round_trip_preserves_ciphertext_and_metadata() {
        let room_env = PubSubEnvelope::RoomBroadcast {
            origin_node_id: "node-1".to_string(),
            room_id: 77,
            sender_username: "alice".to_string(),
            message_id: 9001,
            message: "AES-GCM:dGVzdC1jaXBoZXJ0ZXh0".to_string(),
        };
        let encoded = room_env.encode_json().unwrap();
        assert_eq!(PubSubEnvelope::decode_json(&encoded).unwrap(), room_env);
        assert_eq!(room_env.origin_node_id(), "node-1");

        let dm_env = PubSubEnvelope::DirectMessage {
            origin_node_id: "node-1".to_string(),
            target_node_id: "node-2".to_string(),
            sender_username: "alice".to_string(),
            recipient_username: "bob".to_string(),
            message_id: Some(42),
            message: "secret-cipher-blob".to_string(),
        };
        let dm_encoded = dm_env.encode_json().unwrap();
        assert_eq!(PubSubEnvelope::decode_json(&dm_encoded).unwrap(), dm_env);
        assert_eq!(dm_env.origin_node_id(), "node-1");

        let presence_env = PubSubEnvelope::PresenceUpdate {
            origin_node_id: "node-2".to_string(),
            username: "bob".to_string(),
            online: true,
            node_id: Some("node-2".to_string()),
        };
        assert_eq!(
            PubSubEnvelope::decode_json(&presence_env.encode_json().unwrap()).unwrap(),
            presence_env
        );
        assert_eq!(presence_env.origin_node_id(), "node-2");

        let room_typing = PubSubEnvelope::TypingIndicator {
            origin_node_id: "node-1".to_string(),
            username: "alice".to_string(),
            room_id: Some(42),
            recipient_username: None,
            target_node_id: None,
            is_typing: true,
        };
        assert_eq!(
            PubSubEnvelope::decode_json(&room_typing.encode_json().unwrap()).unwrap(),
            room_typing
        );

        let dm_typing = PubSubEnvelope::TypingIndicator {
            origin_node_id: "node-1".to_string(),
            username: "alice".to_string(),
            room_id: None,
            recipient_username: Some("bob".to_string()),
            target_node_id: Some("node-2".to_string()),
            is_typing: false,
        };
        assert_eq!(
            PubSubEnvelope::decode_json(&dm_typing.encode_json().unwrap()).unwrap(),
            dm_typing
        );

        let admin_kick = PubSubEnvelope::AdminControl {
            origin_node_id: "node-1".to_string(),
            target_node_id: "node-2".to_string(),
            actor_username: "mod_alice".to_string(),
            target_username: "bob".to_string(),
            kick_room_id: Some(42),
            reason: None,
        };
        assert_eq!(
            PubSubEnvelope::decode_json(&admin_kick.encode_json().unwrap()).unwrap(),
            admin_kick
        );
        assert_eq!(admin_kick.origin_node_id(), "node-1");

        let admin_ban = PubSubEnvelope::AdminControl {
            origin_node_id: "node-1".to_string(),
            target_node_id: "node-2".to_string(),
            actor_username: "admin".to_string(),
            target_username: "bob".to_string(),
            kick_room_id: None,
            reason: Some("account banned: spam".to_string()),
        };
        assert_eq!(
            PubSubEnvelope::decode_json(&admin_ban.encode_json().unwrap()).unwrap(),
            admin_ban
        );

        let status = PresenceStatus {
            username: "bob".to_string(),
            online: true,
            node_id: Some("node-2".to_string()),
        };
        assert!(status.online);

        assert!(PubSubEnvelope::decode_json("{not valid json").is_err());
    }
}
