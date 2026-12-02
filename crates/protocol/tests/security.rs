mod common;

use common::assert_round_trip;
use protocol::{
    Codec, Frame, MAGIC, MAX_STRING_LEN, Message, MessageType, ProtocolError, Version,
    payloads::{AdminActionPayload, AdminCommand, PrivateMessagePayload, RoomMessagePayload},
};

#[test]
fn admin_action_commands_round_trip() {
    assert_round_trip(Frame::new(Message::AdminAction(AdminActionPayload {
        command: AdminCommand::KickFromRoom {
            room_id: 42,
            target_username: "mallory".to_string(),
        },
    })));
    assert_round_trip(Frame::new(Message::AdminAction(AdminActionPayload {
        command: AdminCommand::SetUserRole {
            target_username: "bob".to_string(),
            role: "moderator".to_string(),
        },
    })));
    assert_round_trip(Frame::new(Message::AdminAction(AdminActionPayload {
        command: AdminCommand::BanUser {
            target_username: "mallory".to_string(),
            reason: "spamming cipher frames".to_string(),
        },
    })));
    assert_round_trip(Frame::new(Message::AdminAction(AdminActionPayload {
        command: AdminCommand::UnbanUser {
            target_username: "mallory".to_string(),
        },
    })));
}

#[test]
fn unknown_admin_command_tag_is_rejected() {
    let payload = [99u8, 0, 1, b'a'];
    let mut bytes = Vec::with_capacity(8 + payload.len());
    bytes.extend_from_slice(&MAGIC.to_be_bytes());
    bytes.push(Version::V1.as_u8());
    bytes.push(MessageType::AdminAction as u8);
    bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&payload);

    assert!(matches!(
        Codec::decode(&bytes),
        Err(ProtocolError::InvalidPayload)
    ));
}

#[test]
fn oversized_string_field_is_rejected_without_u16_truncation() {
    let oversized = "x".repeat(MAX_STRING_LEN + 1);
    let room_frame = Frame::new(Message::RoomMessage(RoomMessagePayload::new(
        1,
        oversized.clone(),
    )));
    assert!(matches!(
        Codec::encode(&room_frame),
        Err(ProtocolError::FrameTooLarge)
    ));

    let dm_frame = Frame::new(Message::PrivateMessage(PrivateMessagePayload::new(
        "bob", oversized,
    )));
    assert!(matches!(
        Codec::encode(&dm_frame),
        Err(ProtocolError::FrameTooLarge)
    ));
}
