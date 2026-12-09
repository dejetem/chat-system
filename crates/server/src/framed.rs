use protocol::{
    Codec, Frame, HEADER_SIZE, MAGIC, MAX_FRAME_SIZE, MessageType, ProtocolError, Version,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ConnectionError;

const DEFAULT_READ_BUF_CAPACITY: usize = 4 * 1024;
const DEFAULT_WRITE_BUF_CAPACITY: usize = 512;
const SHRINK_THRESHOLD_CAPACITY: usize = 64 * 1024;

/// Zero-copy buffered reader decoding length-prefixed binary protocol [`Frame`] values
/// directly from a single contiguous read buffer without intermediate header/payload copies.
pub struct FrameReader<R> {
    reader: R,
    buf: Vec<u8>,
    read_pos: usize,
    max_frame_size: usize,
    base_capacity: usize,
}

impl<R> FrameReader<R>
where
    R: AsyncRead + Unpin,
{
    /// Creates a new [`FrameReader`] over `reader` with default [`MAX_FRAME_SIZE`].
    pub fn new(reader: R) -> Self {
        Self::with_capacity_and_max_frame_size(reader, DEFAULT_READ_BUF_CAPACITY, MAX_FRAME_SIZE)
    }

    /// Creates a new [`FrameReader`] enforcing `max_frame_size` (clamped to `1..=MAX_FRAME_SIZE`).
    pub fn with_max_frame_size(reader: R, max_frame_size: usize) -> Self {
        Self::with_capacity_and_max_frame_size(reader, DEFAULT_READ_BUF_CAPACITY, max_frame_size)
    }

    /// Creates a new [`FrameReader`] with explicit initial buffer capacity and max frame size.
    pub fn with_capacity_and_max_frame_size(
        reader: R,
        initial_capacity: usize,
        max_frame_size: usize,
    ) -> Self {
        let base_capacity = initial_capacity.max(512);
        Self {
            reader,
            buf: Vec::with_capacity(base_capacity),
            read_pos: 0,
            max_frame_size: max_frame_size.clamp(1, MAX_FRAME_SIZE),
            base_capacity,
        }
    }

    /// Updates the maximum permitted payload length for subsequent frames.
    pub fn set_max_frame_size(&mut self, max_frame_size: usize) {
        self.max_frame_size = max_frame_size.clamp(1, MAX_FRAME_SIZE);
    }

    fn compact_if_needed(&mut self) {
        if self.read_pos == 0 {
            return;
        }
        if self.read_pos >= self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= self.buf.capacity() / 2 {
            self.buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    /// Reads and decodes the next [`Frame`], returning `Ok(None)` on a clean EOF at a frame boundary.
    pub async fn read_frame(&mut self) -> Result<Option<Frame>, ConnectionError> {
        self.compact_if_needed();

        while self.buf.len() - self.read_pos < HEADER_SIZE {
            if self.buf.capacity() - self.buf.len() < 512 {
                self.buf.reserve(self.base_capacity);
            }
            let n = self.reader.read_buf(&mut self.buf).await?;
            if n == 0 {
                return if self.buf.len() == self.read_pos {
                    Ok(None)
                } else {
                    Err(ConnectionError::Protocol(ProtocolError::UnexpectedEof))
                };
            }
        }

        // Validate all header fields in-place before allocating or waiting on payload bytes.
        let hdr = &self.buf[self.read_pos..self.read_pos + HEADER_SIZE];
        let magic = u16::from_be_bytes([hdr[0], hdr[1]]);
        if magic != MAGIC {
            return Err(ConnectionError::Protocol(ProtocolError::InvalidMagic));
        }

        Version::try_from(hdr[2])?;
        MessageType::try_from(hdr[3])?;

        let payload_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if payload_len > self.max_frame_size {
            return Err(ConnectionError::Protocol(ProtocolError::FrameTooLarge));
        }

        let total_len = HEADER_SIZE + payload_len;
        if self.buf.len() - self.read_pos < total_len {
            if self.read_pos > 0 {
                self.buf.drain(..self.read_pos);
                self.read_pos = 0;
            }
            let needed = total_len.saturating_sub(self.buf.len());
            if self.buf.capacity() - self.buf.len() < needed {
                self.buf.reserve(needed);
            }
            while self.buf.len() < total_len {
                let n = self.reader.read_buf(&mut self.buf).await?;
                if n == 0 {
                    return Err(ConnectionError::Protocol(ProtocolError::UnexpectedEof));
                }
            }
        }

        let frame_end = self.read_pos + total_len;
        let frame = Codec::decode(&self.buf[self.read_pos..frame_end])?;
        self.read_pos = frame_end;

        if self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
            // Reclaim buffer memory after an unusually large frame once drained.
            if self.buf.capacity() > SHRINK_THRESHOLD_CAPACITY {
                self.buf.shrink_to(self.base_capacity);
            }
        }

        Ok(Some(frame))
    }
}

/// Encodes and writes binary protocol [`Frame`] values using a reusable internal byte buffer.
pub struct FrameWriter<W> {
    writer: W,
    write_buf: Vec<u8>,
}

impl<W> FrameWriter<W>
where
    W: AsyncWrite + Unpin,
{
    /// Creates a new [`FrameWriter`] over `writer`.
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            write_buf: Vec::with_capacity(DEFAULT_WRITE_BUF_CAPACITY),
        }
    }

    /// Encodes `frame` directly into the reusable buffer via [`Codec::encode_into`], writes all bytes, and flushes.
    pub async fn write_frame(&mut self, frame: &Frame) -> Result<(), ConnectionError> {
        self.write_buf.clear();
        Codec::encode_into(frame, &mut self.write_buf)?;
        self.writer.write_all(&self.write_buf).await?;
        self.writer.flush().await?;
        if self.write_buf.capacity() > SHRINK_THRESHOLD_CAPACITY
            && self.write_buf.len() < DEFAULT_READ_BUF_CAPACITY
        {
            self.write_buf.shrink_to(DEFAULT_WRITE_BUF_CAPACITY);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use protocol::{
        Codec, Frame, HEADER_SIZE, MAGIC, MAX_FRAME_SIZE, Message, MessageType, PingPayload,
        ProtocolError, RoomMessagePayload, Version,
    };
    use tokio::io::{AsyncWriteExt, duplex};

    use super::{FrameReader, FrameWriter};
    use crate::error::ConnectionError;

    #[tokio::test]
    async fn single_frame_round_trip() {
        let (client, server) = duplex(1024);
        let mut writer = FrameWriter::new(client);
        let mut reader = FrameReader::new(server);

        let ping = Frame::new(Message::Ping(PingPayload));
        writer.write_frame(&ping).await.unwrap();
        assert_eq!(reader.read_frame().await.unwrap(), Some(ping));

        let room_msg = Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            42,
            "hello binary stream",
        )));
        writer.write_frame(&room_msg).await.unwrap();
        assert_eq!(reader.read_frame().await.unwrap(), Some(room_msg));
    }

    #[tokio::test]
    async fn pipelined_frames_decode_in_order() {
        let (mut client, server) = duplex(4096);
        let mut reader = FrameReader::new(server);

        let f1 = Frame::new(Message::Ping(PingPayload));
        let f2 = Frame::new(Message::RoomMessage(RoomMessagePayload::new(7, "first")));
        let f3 = Frame::new(Message::RoomMessage(RoomMessagePayload::new(9, "second")));

        let mut combined = Codec::encode(&f1).unwrap();
        combined.extend_from_slice(&Codec::encode(&f2).unwrap());
        combined.extend_from_slice(&Codec::encode(&f3).unwrap());
        client.write_all(&combined).await.unwrap();
        client.flush().await.unwrap();

        assert_eq!(reader.read_frame().await.unwrap(), Some(f1));
        assert_eq!(reader.read_frame().await.unwrap(), Some(f2));
        assert_eq!(reader.read_frame().await.unwrap(), Some(f3));
    }

    #[tokio::test]
    async fn fragmented_byte_by_byte_stream() {
        let (mut client, server) = duplex(1024);
        let mut reader = FrameReader::new(server);

        let frame = Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            99,
            "fragmented frame payload",
        )));
        let bytes = Codec::encode(&frame).unwrap();

        let writer_task = tokio::spawn(async move {
            for chunk in bytes.chunks(1) {
                client.write_all(chunk).await.unwrap();
                client.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
        });

        let decoded = reader.read_frame().await.unwrap();
        assert_eq!(decoded, Some(frame));
        writer_task.await.unwrap();
    }

    #[tokio::test]
    async fn clean_eof_returns_none() {
        let (client, server) = duplex(128);
        drop(client);
        let mut reader = FrameReader::new(server);

        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    #[tokio::test]
    async fn mid_header_eof_returns_unexpected_eof() {
        let (mut client, server) = duplex(128);
        let mut reader = FrameReader::new(server);

        client.write_all(&MAGIC.to_be_bytes()).await.unwrap();
        client.shutdown().await.unwrap();

        assert!(matches!(
            reader.read_frame().await,
            Err(ConnectionError::Protocol(ProtocolError::UnexpectedEof))
        ));
    }

    #[tokio::test]
    async fn mid_payload_eof_returns_unexpected_eof() {
        let (mut client, server) = duplex(128);
        let mut reader = FrameReader::new(server);

        let frame = Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            1,
            "truncated",
        )));
        let bytes = Codec::encode(&frame).unwrap();
        client.write_all(&bytes[..HEADER_SIZE + 2]).await.unwrap();
        client.shutdown().await.unwrap();

        assert!(matches!(
            reader.read_frame().await,
            Err(ConnectionError::Protocol(ProtocolError::UnexpectedEof))
        ));
    }

    #[tokio::test]
    async fn invalid_magic_rejected_immediately_even_with_open_writer() {
        let (mut client, server) = duplex(128);
        let mut reader = FrameReader::new(server);

        // Bad magic + nonzero payload length while writer stays open and sends no payload.
        let mut bad_header = [0u8; HEADER_SIZE];
        bad_header[0] = 0xDE;
        bad_header[1] = 0xAD;
        bad_header[2] = Version::V1.as_u8();
        bad_header[3] = MessageType::RoomMessage as u8;
        bad_header[4..8].copy_from_slice(&500u32.to_be_bytes());

        client.write_all(&bad_header).await.unwrap();
        client.flush().await.unwrap();

        let err = reader.read_frame().await.unwrap_err();
        assert!(matches!(
            err,
            ConnectionError::Protocol(ProtocolError::InvalidMagic)
        ));
    }

    #[tokio::test]
    async fn oversized_payload_length_rejected_without_hanging() {
        let (mut client, server) = duplex(128);
        let mut reader = FrameReader::new(server);

        let mut header = [0u8; HEADER_SIZE];
        header[0..2].copy_from_slice(&MAGIC.to_be_bytes());
        header[2] = Version::V1.as_u8();
        header[3] = MessageType::RoomMessage as u8;
        let too_large = (MAX_FRAME_SIZE as u32) + 1;
        header[4..8].copy_from_slice(&too_large.to_be_bytes());

        client.write_all(&header).await.unwrap();
        client.flush().await.unwrap();

        let err = reader.read_frame().await.unwrap_err();
        assert!(matches!(
            err,
            ConnectionError::Protocol(ProtocolError::FrameTooLarge)
        ));
    }

    #[tokio::test]
    async fn custom_max_frame_size_rejects_oversized_payload_immediately() {
        let (mut client, server) = duplex(128);
        let mut reader = FrameReader::with_max_frame_size(server, 64);

        let mut header = [0u8; HEADER_SIZE];
        header[0..2].copy_from_slice(&MAGIC.to_be_bytes());
        header[2] = Version::V1.as_u8();
        header[3] = MessageType::RoomMessage as u8;
        header[4..8].copy_from_slice(&65u32.to_be_bytes());

        client.write_all(&header).await.unwrap();
        client.flush().await.unwrap();

        let err = reader.read_frame().await.unwrap_err();
        assert!(matches!(
            err,
            ConnectionError::Protocol(ProtocolError::FrameTooLarge)
        ));
    }
}
