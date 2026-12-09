use std::time::Instant;

use protocol::{Codec, Frame, Message, RoomMessagePayload};
use server::{FrameReader, FrameWriter};
use tokio::io::duplex;

#[tokio::main]
async fn main() {
    let iterations: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000);

    // 1. Single-buffer zero-intermediate-allocation Codec::encode_into + Codec::decode benchmark.
    let sample = Frame::new(Message::RoomMessage(
        RoomMessagePayload::new(
            42,
            "AES-GCM:dGVzdC1jaXBoZXJ0ZXh0LXBheWxvYWQtZm9yLWJlbmNobWFyaw==",
        )
        .with_message_id(12345),
    ));
    let mut reusable_buf = Vec::with_capacity(256);
    let t0 = Instant::now();
    for _ in 0..iterations {
        reusable_buf.clear();
        Codec::encode_into(&sample, &mut reusable_buf).unwrap();
        let decoded = Codec::decode(&reusable_buf).unwrap();
        std::hint::black_box(decoded);
    }
    let codec_elapsed = t0.elapsed();
    let codec_fps = (iterations as f64) / codec_elapsed.as_secs_f64();
    let codec_ns = (codec_elapsed.as_nanos() as f64) / (iterations as f64);
    println!(
        "[codec]    {iterations} encode_into+decode frames in {:.3}s -> {:.0} frames/sec ({:.1} ns/frame)",
        codec_elapsed.as_secs_f64(),
        codec_fps,
        codec_ns
    );

    // 2. Zero-copy FrameReader + reusable-buffer FrameWriter pipelined stream benchmark.
    let stream_frames = (iterations / 5).max(1_000);
    let (client_io, server_io) = duplex(64 * 1024);
    let mut writer = FrameWriter::new(client_io);
    let mut reader = FrameReader::new(server_io);

    let t1 = Instant::now();
    let sample_clone = sample.clone();
    let writer_task = tokio::spawn(async move {
        for _ in 0..stream_frames {
            writer.write_frame(&sample_clone).await.unwrap();
        }
    });
    for _ in 0..stream_frames {
        let frame = reader.read_frame().await.unwrap().unwrap();
        std::hint::black_box(frame);
    }
    writer_task.await.unwrap();
    let stream_elapsed = t1.elapsed();
    let stream_fps = (stream_frames as f64) / stream_elapsed.as_secs_f64();
    println!(
        "[framing]  {stream_frames} FrameWriter->FrameReader frames in {:.3}s -> {:.0} frames/sec",
        stream_elapsed.as_secs_f64(),
        stream_fps
    );
}
