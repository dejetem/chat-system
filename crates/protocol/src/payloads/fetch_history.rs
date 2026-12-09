use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchHistoryPayload {
    pub room_id: u64,
    pub before_message_id: Option<u64>,
    pub limit: u16,
}

impl BinarySerializable for FetchHistoryPayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_u64(buffer, self.room_id);
        match self.before_message_id {
            Some(id) => {
                crate::io::write_bool(buffer, true);
                crate::io::write_u64(buffer, id);
            }
            None => crate::io::write_bool(buffer, false),
        }
        crate::io::write_u16(buffer, self.limit);
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let room_id = crate::io::read_u64(cursor)?;
        let has_before = crate::io::read_bool(cursor)?;
        let before_message_id = if has_before {
            Some(crate::io::read_u64(cursor)?)
        } else {
            None
        };
        let limit = crate::io::read_u16(cursor)?;
        Ok(Self {
            room_id,
            before_message_id,
            limit,
        })
    }
}

impl ProtocolMessage for FetchHistoryPayload {
    const TYPE: MessageType = MessageType::FetchHistory;
}
