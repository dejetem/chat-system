use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

/// 12-byte HAProxy PROXY protocol v2 binary signature (`\r\n\r\n\0\r\nQUIT\n`).
const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const PROXY_V2_HEADER_LEN: usize = 16;
const MAX_PROXY_V2_PAYLOAD_LEN: usize = 1024;

const VERSION_2: u8 = 0x20;
const CMD_LOCAL: u8 = 0x00;
const CMD_PROXY: u8 = 0x01;
const FAM_UNSPEC: u8 = 0x00;
const FAM_TCP4: u8 = 0x11;
const FAM_TCP6: u8 = 0x21;

/// Reads a HAProxy PROXY protocol v2 header from `stream` and extracts the original client [`SocketAddr`].
///
/// For `LOCAL` commands (used by load-balancer health probes) or `UNSPEC` address families,
/// returns `fallback_peer`. Rejects malformed signatures, unknown versions, or oversized payloads.
pub async fn read_proxy_v2_peer<S>(
    stream: &mut S,
    fallback_peer: SocketAddr,
) -> io::Result<SocketAddr>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; PROXY_V2_HEADER_LEN];
    stream.read_exact(&mut header).await?;

    if header[..12] != PROXY_V2_SIGNATURE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PROXY protocol v2 signature",
        ));
    }

    let ver_cmd = header[12];
    if (ver_cmd & 0xF0) != VERSION_2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported PROXY protocol version",
        ));
    }

    let cmd = ver_cmd & 0x0F;
    let fam_proto = header[13];
    let payload_len = u16::from_be_bytes([header[14], header[15]]) as usize;
    if payload_len > MAX_PROXY_V2_PAYLOAD_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PROXY protocol v2 payload exceeds maximum allowed size",
        ));
    }

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload).await?;
    }

    match cmd {
        CMD_LOCAL => Ok(fallback_peer),
        CMD_PROXY => match fam_proto {
            FAM_UNSPEC => Ok(fallback_peer),
            FAM_TCP4 => {
                if payload.len() < 12 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated PROXY v2 IPv4 address block",
                    ));
                }
                let src_ip = IpAddr::V4(Ipv4Addr::new(
                    payload[0], payload[1], payload[2], payload[3],
                ));
                let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                Ok(SocketAddr::new(src_ip, src_port))
            }
            FAM_TCP6 => {
                if payload.len() < 36 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated PROXY v2 IPv6 address block",
                    ));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&payload[..16]);
                let src_ip = IpAddr::V6(Ipv6Addr::from(octets));
                let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                Ok(SocketAddr::new(src_ip, src_port))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported PROXY v2 address family/protocol",
            )),
        },
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported PROXY v2 command",
        )),
    }
}

/// Encodes a HAProxy PROXY protocol v2 `PROXY` header for IPv4 or IPv6 TCP streams.
pub fn encode_proxy_v2_header(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(PROXY_V2_HEADER_LEN + 36);
    buf.extend_from_slice(&PROXY_V2_SIGNATURE);
    buf.push(VERSION_2 | CMD_PROXY);

    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            buf.push(FAM_TCP4);
            buf.extend_from_slice(&12u16.to_be_bytes());
            buf.extend_from_slice(&s.ip().octets());
            buf.extend_from_slice(&d.ip().octets());
            buf.extend_from_slice(&s.port().to_be_bytes());
            buf.extend_from_slice(&d.port().to_be_bytes());
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            buf.push(FAM_TCP6);
            buf.extend_from_slice(&36u16.to_be_bytes());
            buf.extend_from_slice(&s.ip().octets());
            buf.extend_from_slice(&d.ip().octets());
            buf.extend_from_slice(&s.port().to_be_bytes());
            buf.extend_from_slice(&d.port().to_be_bytes());
        }
        _ => {
            buf.push(FAM_UNSPEC);
            buf.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::{PROXY_V2_SIGNATURE, encode_proxy_v2_header, read_proxy_v2_peer};

    #[tokio::test]
    async fn proxy_v2_parses_ipv4_ipv6_and_preserves_trailing_stream_bytes() {
        let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 2)), 40000);

        // IPv4 round-trip + trailing application bytes intact.
        let src_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 51234);
        let dst_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 8080);
        let (mut client, mut server) = duplex(1024);
        let mut payload = encode_proxy_v2_header(src_v4, dst_v4);
        payload.extend_from_slice(b"HELLO");
        client.write_all(&payload).await.unwrap();
        let parsed = read_proxy_v2_peer(&mut server, fallback).await.unwrap();
        assert_eq!(parsed, src_v4);
        let mut tail = [0u8; 5];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"HELLO");

        // IPv6 round-trip.
        let src_v6 = SocketAddr::new(
            IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap()),
            60000,
        );
        let dst_v6 = SocketAddr::new(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()), 8080);
        let (mut client6, mut server6) = duplex(1024);
        client6
            .write_all(&encode_proxy_v2_header(src_v6, dst_v6))
            .await
            .unwrap();
        assert_eq!(
            read_proxy_v2_peer(&mut server6, fallback).await.unwrap(),
            src_v6
        );
    }

    #[tokio::test]
    async fn proxy_v2_handles_local_command_and_rejects_invalid_headers() {
        let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 2)), 40000);

        // LOCAL command returns fallback peer cleanly.
        let (mut client, mut server) = duplex(1024);
        let mut local_hdr = Vec::new();
        local_hdr.extend_from_slice(&PROXY_V2_SIGNATURE);
        local_hdr.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        client.write_all(&local_hdr).await.unwrap();
        assert_eq!(
            read_proxy_v2_peer(&mut server, fallback).await.unwrap(),
            fallback
        );

        // Bad signature returns InvalidData.
        let (mut bad_client, mut bad_server) = duplex(1024);
        bad_client.write_all(&[0u8; 16]).await.unwrap();
        let err = read_proxy_v2_peer(&mut bad_server, fallback)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Immediate EOF returns UnexpectedEof.
        let (eof_client, mut eof_server) = duplex(1024);
        drop(eof_client);
        let eof_err = read_proxy_v2_peer(&mut eof_server, fallback)
            .await
            .unwrap_err();
        assert_eq!(eof_err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
