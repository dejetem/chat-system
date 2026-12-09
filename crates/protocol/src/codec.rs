// Encodes a frame into bytes.
// Decodes bytes into a frame.
// The server never manually parses bytes.

use crate::{decoder::Decoder, encoder::Encoder, error::ProtocolError, frame::Frame};
pub struct Codec;
impl Codec {
    pub fn encode(frame: &Frame) -> Result<Vec<u8>, ProtocolError> {
        Encoder::encode(frame)
    }

    /// Encodes `frame` into a caller-owned reusable buffer without intermediate allocations.
    pub fn encode_into(frame: &Frame, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        Encoder::encode_into(frame, out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Frame, ProtocolError> {
        Decoder::decode(bytes)
    }
}
