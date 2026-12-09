use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadReceiptPayload {
    pub message_id: u64,
    pub room_id: Option<u64>,
    pub reader: String,
}

impl BinarySerializable for ReadReceiptPayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_u64(buffer, self.message_id);
        match self.room_id {
            Some(room_id) => {
                crate::io::write_bool(buffer, true);
                crate::io::write_u64(buffer, room_id);
            }
            None => crate::io::write_bool(buffer, false),
        }
        crate::io::write_string(buffer, &self.reader);
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let message_id = crate::io::read_u64(cursor)?;
        let has_room = crate::io::read_bool(cursor)?;
        let room_id = if has_room {
            Some(crate::io::read_u64(cursor)?)
        } else {
            None
        };
        let reader = crate::io::read_string(cursor)?;
        Ok(Self {
            message_id,
            room_id,
            reader,
        })
    }
}

impl ProtocolMessage for ReadReceiptPayload {
    const TYPE: MessageType = MessageType::ReadReceipt;
}
