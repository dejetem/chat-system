use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomMessagePayload {
    pub room_id: u64,
    pub message: String,
    pub message_id: Option<u64>,
    pub client_msg_id: Option<String>,
}

impl RoomMessagePayload {
    pub fn new(room_id: u64, message: impl Into<String>) -> Self {
        Self {
            room_id,
            message: message.into(),
            message_id: None,
            client_msg_id: None,
        }
    }

    pub fn with_message_id(mut self, message_id: u64) -> Self {
        self.message_id = Some(message_id);
        self
    }

    pub fn with_client_msg_id(mut self, client_msg_id: impl Into<String>) -> Self {
        self.client_msg_id = Some(client_msg_id.into());
        self
    }
}

impl BinarySerializable for RoomMessagePayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_u64(buffer, self.room_id);
        crate::io::write_string(buffer, &self.message);
        crate::io::write_optional_delivery_meta(
            buffer,
            self.message_id,
            self.client_msg_id.as_deref(),
        );
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let room_id = crate::io::read_u64(cursor)?;
        let message = crate::io::read_string(cursor)?;
        let (message_id, client_msg_id) = crate::io::read_optional_delivery_meta(cursor)?;
        Ok(Self {
            room_id,
            message,
            message_id,
            client_msg_id,
        })
    }
}

impl ProtocolMessage for RoomMessagePayload {
    const TYPE: MessageType = MessageType::RoomMessage;
}
