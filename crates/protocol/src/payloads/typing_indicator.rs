use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypingTarget {
    Room(u64),
    Direct(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypingIndicatorPayload {
    pub username: String,
    pub target: TypingTarget,
    pub is_typing: bool,
}

impl BinarySerializable for TypingIndicatorPayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_string(buffer, &self.username);
        match &self.target {
            TypingTarget::Room(room_id) => {
                crate::io::write_u8(buffer, 0);
                crate::io::write_u64(buffer, *room_id);
            }
            TypingTarget::Direct(recipient) => {
                crate::io::write_u8(buffer, 1);
                crate::io::write_string(buffer, recipient);
            }
        }
        crate::io::write_bool(buffer, self.is_typing);
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let username = crate::io::read_string(cursor)?;
        let target = match crate::io::read_u8(cursor)? {
            0 => TypingTarget::Room(crate::io::read_u64(cursor)?),
            1 => TypingTarget::Direct(crate::io::read_string(cursor)?),
            _ => return Err(ProtocolError::InvalidPayload),
        };
        let is_typing = crate::io::read_bool(cursor)?;
        Ok(Self {
            username,
            target,
            is_typing,
        })
    }
}

impl ProtocolMessage for TypingIndicatorPayload {
    const TYPE: MessageType = MessageType::TypingIndicator;
}
