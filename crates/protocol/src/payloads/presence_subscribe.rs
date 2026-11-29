use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceSubscribePayload {
    pub username: String,
    pub subscribe: bool,
}

impl BinarySerializable for PresenceSubscribePayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_string(buffer, &self.username);
        crate::io::write_bool(buffer, self.subscribe);
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let username = crate::io::read_string(cursor)?;
        let subscribe = crate::io::read_bool(cursor)?;
        Ok(Self {
            username,
            subscribe,
        })
    }
}

impl ProtocolMessage for PresenceSubscribePayload {
    const TYPE: MessageType = MessageType::PresenceSubscribe;
}
