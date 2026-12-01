use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateMessagePayload {
    pub recipient: String,
    pub message: String,
    pub message_id: Option<u64>,
    pub client_msg_id: Option<String>,
}

impl PrivateMessagePayload {
    pub fn new(recipient: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            recipient: recipient.into(),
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

impl BinarySerializable for PrivateMessagePayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_string(buffer, &self.recipient);
        crate::io::write_string(buffer, &self.message);
        crate::io::write_optional_delivery_meta(
            buffer,
            self.message_id,
            self.client_msg_id.as_deref(),
        );
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let recipient = crate::io::read_string(cursor)?;
        let message = crate::io::read_string(cursor)?;
        let (message_id, client_msg_id) = crate::io::read_optional_delivery_meta(cursor)?;
        Ok(Self {
            recipient,
            message,
            message_id,
            client_msg_id,
        })
    }
}

impl ProtocolMessage for PrivateMessagePayload {
    const TYPE: MessageType = MessageType::PrivateMessage;
}
