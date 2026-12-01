mod common;

use common::assert_round_trip;

use protocol::{Frame, Message, payloads::RoomMessagePayload};

#[test]
fn room_message_round_trip() {
    let frame = Frame::new(Message::RoomMessage(RoomMessagePayload::new(
        10,
        "Hello Rust!",
    )));

    assert_round_trip(frame);
}
