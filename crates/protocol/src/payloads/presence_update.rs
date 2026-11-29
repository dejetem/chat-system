use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceUpdatePayload {
    pub username: String,
    pub online: bool,
    pub node_id: String,
}

impl BinarySerializable for PresenceUpdatePayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_string(buffer, &self.username);
        crate::io::write_bool(buffer, self.online);
        crate::io::write_string(buffer, &self.node_id);
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let username = crate::io::read_string(cursor)?;
        let online = crate::io::read_bool(cursor)?;
        let node_id = crate::io::read_string(cursor)?;
        Ok(Self {
            username,
            online,
            node_id,
        })
    }
}

impl ProtocolMessage for PresenceUpdatePayload {
    const TYPE: MessageType = MessageType::PresenceUpdate;
}
