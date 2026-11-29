mod common;

use common::assert_round_trip;
use protocol::{
    Codec, Frame, Message, ProtocolError,
    payloads::{TypingIndicatorPayload, TypingTarget},
};

#[test]
fn typing_indicator_room_and_direct_round_trip() {
    assert_round_trip(Frame::new(Message::TypingIndicator(
        TypingIndicatorPayload {
            username: "alice".to_string(),
            target: TypingTarget::Room(42),
            is_typing: true,
        },
    )));
    assert_round_trip(Frame::new(Message::TypingIndicator(
        TypingIndicatorPayload {
            username: "bob".to_string(),
            target: TypingTarget::Direct("alice".to_string()),
            is_typing: false,
        },
    )));
}

#[test]
fn invalid_typing_target_tag_is_rejected() {
    let frame = Frame::new(Message::TypingIndicator(TypingIndicatorPayload {
        username: "alice".to_string(),
        target: TypingTarget::Room(7),
        is_typing: true,
    }));
    let mut bytes = Codec::encode(&frame).unwrap();
    // Payload starts at offset 8: [u16 len=5][5 bytes "alice"][1 byte tag] -> offset 15.
    bytes[15] = 9;

    assert!(matches!(
        Codec::decode(&bytes),
        Err(ProtocolError::InvalidPayload)
    ));
}
