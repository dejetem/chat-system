use crate::{
    constants::{HEADER_SIZE, MAGIC, MAX_FRAME_SIZE},
    error::ProtocolError,
    frame::Frame,
};

pub struct Encoder;

impl Encoder {
    /// Encodes `frame` directly into `out` in a single pass with zero intermediate payload allocation.
    ///
    /// On error, `out` is truncated back to its original length before this call.
    pub fn encode_into(frame: &Frame, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        // 1. Verify individual field lengths fit inside u16 string prefixes before encoding.
        frame.message.validate_bounds()?;

        let start_len = out.len();
        // Reserve 8-byte header placeholder and encode payload directly after it.
        out.resize(start_len + HEADER_SIZE, 0);
        frame.message.encode(out);

        let payload_len = out.len() - (start_len + HEADER_SIZE);
        if payload_len > MAX_FRAME_SIZE {
            out.truncate(start_len);
            return Err(ProtocolError::FrameTooLarge);
        }

        // Back-patch the 8-byte frame header in place.
        let hdr = &mut out[start_len..start_len + HEADER_SIZE];
        hdr[0..2].copy_from_slice(&MAGIC.to_be_bytes());
        hdr[2] = frame.header.version.as_u8();
        hdr[3] = frame.header.message_type as u8;
        hdr[4..8].copy_from_slice(&(payload_len as u32).to_be_bytes());

        Ok(())
    }

    pub fn encode(frame: &Frame) -> Result<Vec<u8>, ProtocolError> {
        let mut buffer = Vec::with_capacity(64);
        Self::encode_into(frame, &mut buffer)?;
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::Encoder;
    use crate::{Codec, Frame, Message, PingPayload, ProtocolError, RoomMessagePayload};

    #[test]
    fn encode_into_reuses_buffer_and_rolls_back_on_error() {
        let mut buf = Vec::with_capacity(128);
        let f1 = Frame::new(Message::Ping(PingPayload));
        let f2 = Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            7,
            "reusable buffer payload",
        )));

        Encoder::encode_into(&f1, &mut buf).unwrap();
        let len_after_f1 = buf.len();
        assert_eq!(Codec::decode(&buf[..len_after_f1]).unwrap(), f1);

        Encoder::encode_into(&f2, &mut buf).unwrap();
        assert_eq!(Codec::decode(&buf[len_after_f1..]).unwrap(), f2);
        let len_after_f2 = buf.len();

        // Bounds validation error (string > u16::MAX) must leave existing buffer bytes intact.
        let oversized = Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            7,
            "x".repeat((u16::MAX as usize) + 1),
        )));
        assert!(matches!(
            Encoder::encode_into(&oversized, &mut buf),
            Err(ProtocolError::FrameTooLarge)
        ));
        assert_eq!(buf.len(), len_after_f2);
        assert_eq!(Codec::decode(&buf[len_after_f1..]).unwrap(), f2);
    }
}
