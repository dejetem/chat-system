use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceQueryPayload {
    pub username: String,
}

impl BinarySerializable for PresenceQueryPayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_string(buffer, &self.username);
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let username = crate::io::read_string(cursor)?;
        Ok(Self { username })
    }
}

impl ProtocolMessage for PresenceQueryPayload {
    const TYPE: MessageType = MessageType::PresenceQuery;
}
