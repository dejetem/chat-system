mod common;

use common::assert_round_trip;
use protocol::{
    Codec, Frame, MAGIC, Message, MessageType, ProtocolError, Version,
    payloads::{PrivateMessagePayload, RoomMessagePayload},
};

fn raw_frame(msg_type: MessageType, payload: Vec<u8>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8 + payload.len());
    bytes.extend_from_slice(&MAGIC.to_be_bytes());
    bytes.push(Version::V1.as_u8());
    bytes.push(msg_type as u8);
    bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&payload);
    bytes
}

#[test]
fn legacy_v1_room_and_private_wire_payloads_decode_without_optional_fields() {
    // Legacy RoomMessage wire bytes: [u64 room_id=7][u16 len=5]["hello"]
    let mut room_payload = Vec::new();
    room_payload.extend_from_slice(&7u64.to_be_bytes());
    room_payload.extend_from_slice(&5u16.to_be_bytes());
    room_payload.extend_from_slice(b"hello");
    let room_wire = raw_frame(MessageType::RoomMessage, room_payload);

    let default_room = Frame::new(Message::RoomMessage(RoomMessagePayload::new(7, "hello")));
    assert_eq!(Codec::encode(&default_room).unwrap(), room_wire);
    assert_eq!(Codec::decode(&room_wire).unwrap(), default_room);

    // Legacy PrivateMessage wire bytes: [u16 len=3]["bob"][u16 len=2]["hi"]
    let mut dm_payload = Vec::new();
    dm_payload.extend_from_slice(&3u16.to_be_bytes());
    dm_payload.extend_from_slice(b"bob");
    dm_payload.extend_from_slice(&2u16.to_be_bytes());
    dm_payload.extend_from_slice(b"hi");
    let dm_wire = raw_frame(MessageType::PrivateMessage, dm_payload);

    let default_dm = Frame::new(Message::PrivateMessage(PrivateMessagePayload::new(
        "bob", "hi",
    )));
    assert_eq!(Codec::encode(&default_dm).unwrap(), dm_wire);
    assert_eq!(Codec::decode(&dm_wire).unwrap(), default_dm);
}

#[test]
fn optional_message_id_and_client_msg_id_round_trip() {
    assert_round_trip(Frame::new(Message::RoomMessage(
        RoomMessagePayload::new(42, "cipher-room").with_message_id(99),
    )));
    assert_round_trip(Frame::new(Message::RoomMessage(
        RoomMessagePayload::new(42, "cipher-room").with_client_msg_id("cli-room-1"),
    )));
    assert_round_trip(Frame::new(Message::RoomMessage(
        RoomMessagePayload::new(42, "cipher-room")
            .with_message_id(100)
            .with_client_msg_id("cli-room-2"),
    )));

    assert_round_trip(Frame::new(Message::PrivateMessage(
        PrivateMessagePayload::new("alice", "cipher-dm").with_message_id(77),
    )));
    assert_round_trip(Frame::new(Message::PrivateMessage(
        PrivateMessagePayload::new("alice", "cipher-dm").with_client_msg_id("cli-dm-1"),
    )));
    assert_round_trip(Frame::new(Message::PrivateMessage(
        PrivateMessagePayload::new("alice", "cipher-dm")
            .with_message_id(78)
            .with_client_msg_id("cli-dm-2"),
    )));
}

#[test]
fn invalid_optional_flags_truncation_and_trailing_bytes_are_rejected() {
    let room = Frame::new(Message::RoomMessage(
        RoomMessagePayload::new(5, "cipher").with_message_id(11),
    ));
    let valid_bytes = Codec::encode(&room).unwrap();
    // Base payload = 8 (room_id) + 2 + 6 ("cipher") = 16; flags byte sits at frame offset 8 + 16 = 24.
    for bad_flag in [0x00u8, 0x04u8, 0xFFu8] {
        let mut bad = valid_bytes.clone();
        bad[24] = bad_flag;
        assert!(matches!(
            Codec::decode(&bad),
            Err(ProtocolError::InvalidPayload)
        ));
    }

    // Truncate the u64 message_id while updating header payload length.
    let mut short_payload = valid_bytes[8..].to_vec();
    short_payload.truncate(17 + 4);
    let truncated = raw_frame(MessageType::RoomMessage, short_payload);
    assert!(matches!(
        Codec::decode(&truncated),
        Err(ProtocolError::UnexpectedEof)
    ));

    // Append unexpected trailing byte after valid optional delivery metadata.
    let mut trailing_payload = valid_bytes[8..].to_vec();
    trailing_payload.push(0xAA);
    let trailing = raw_frame(MessageType::RoomMessage, trailing_payload);
    assert!(matches!(
        Codec::decode(&trailing),
        Err(ProtocolError::TrailingBytes)
    ));

    // Same validation on PrivateMessage.
    let dm = Frame::new(Message::PrivateMessage(
        PrivateMessagePayload::new("bob", "hey").with_client_msg_id("abc"),
    ));
    let mut dm_trailing = Codec::encode(&dm).unwrap()[8..].to_vec();
    dm_trailing.push(0x01);
    let dm_bad = raw_frame(MessageType::PrivateMessage, dm_trailing);
    assert!(matches!(
        Codec::decode(&dm_bad),
        Err(ProtocolError::TrailingBytes)
    ));
}
