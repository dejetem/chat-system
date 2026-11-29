mod common;

use common::assert_round_trip;
use protocol::{
    Codec, Frame, Message, ProtocolError,
    payloads::{PresenceQueryPayload, PresenceSubscribePayload, PresenceUpdatePayload},
};

#[test]
fn presence_messages_round_trip() {
    assert_round_trip(Frame::new(Message::PresenceUpdate(PresenceUpdatePayload {
        username: "alice".to_string(),
        online: true,
        node_id: "node-1".to_string(),
    })));
    assert_round_trip(Frame::new(Message::PresenceUpdate(PresenceUpdatePayload {
        username: "alice".to_string(),
        online: false,
        node_id: String::new(),
    })));
    assert_round_trip(Frame::new(Message::PresenceQuery(PresenceQueryPayload {
        username: "bob".to_string(),
    })));
    assert_round_trip(Frame::new(Message::PresenceSubscribe(
        PresenceSubscribePayload {
            username: "carol".to_string(),
            subscribe: true,
        },
    )));
    assert_round_trip(Frame::new(Message::PresenceSubscribe(
        PresenceSubscribePayload {
            username: "carol".to_string(),
            subscribe: false,
        },
    )));
}

#[test]
fn invalid_bool_byte_in_presence_is_rejected() {
    let frame = Frame::new(Message::PresenceSubscribe(PresenceSubscribePayload {
        username: "alice".to_string(),
        subscribe: true,
    }));
    let mut bytes = Codec::encode(&frame).unwrap();
    let last = bytes.len() - 1;
    bytes[last] = 2;

    assert!(matches!(
        Codec::decode(&bytes),
        Err(ProtocolError::InvalidPayload)
    ));
}
