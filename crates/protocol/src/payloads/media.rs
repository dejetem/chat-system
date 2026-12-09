use crate::binary::{BinarySerializable, ProtocolMessage};
use crate::error::ProtocolError;
use crate::message_type::MessageType;

const OP_UPLOAD: u8 = 0;
const OP_DOWNLOAD: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaOperation {
    Upload,
    Download,
}

impl MediaOperation {
    fn as_u8(self) -> u8 {
        match self {
            MediaOperation::Upload => OP_UPLOAD,
            MediaOperation::Download => OP_DOWNLOAD,
        }
    }

    fn try_from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            OP_UPLOAD => Ok(MediaOperation::Upload),
            OP_DOWNLOAD => Ok(MediaOperation::Download),
            _ => Err(ProtocolError::InvalidPayload),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRequestPayload {
    pub operation: MediaOperation,
    pub key: String,
}

impl BinarySerializable for MediaRequestPayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_u8(buffer, self.operation.as_u8());
        crate::io::write_string(buffer, &self.key);
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let operation = MediaOperation::try_from_u8(crate::io::read_u8(cursor)?)?;
        let key = crate::io::read_string(cursor)?;
        Ok(Self { operation, key })
    }
}

impl ProtocolMessage for MediaRequestPayload {
    const TYPE: MessageType = MessageType::MediaRequest;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaResponsePayload {
    pub operation: MediaOperation,
    pub key: String,
    pub url: String,
    pub expires_in_secs: u64,
}

impl BinarySerializable for MediaResponsePayload {
    fn encode(&self, buffer: &mut Vec<u8>) {
        crate::io::write_u8(buffer, self.operation.as_u8());
        crate::io::write_string(buffer, &self.key);
        crate::io::write_string(buffer, &self.url);
        crate::io::write_u64(buffer, self.expires_in_secs);
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self, ProtocolError> {
        let operation = MediaOperation::try_from_u8(crate::io::read_u8(cursor)?)?;
        let key = crate::io::read_string(cursor)?;
        let url = crate::io::read_string(cursor)?;
        let expires_in_secs = crate::io::read_u64(cursor)?;
        Ok(Self {
            operation,
            key,
            url,
            expires_in_secs,
        })
    }
}

impl ProtocolMessage for MediaResponsePayload {
    const TYPE: MessageType = MessageType::MediaResponse;
}
