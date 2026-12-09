use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use auth::{JwtAuthenticator, Role};
use cluster::NodeInfo;
use config::{PerformanceConfig, RateLimitConfig, SecurityConfig, ServerConfig};
use protocol::{AuthPayload, Frame, JoinRoomPayload, Message, RoomMessagePayload};
use server::{FrameReader, FrameWriter, Server};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

struct Args {
    addr: Option<SocketAddr>,
    jwt_secret: String,
    clients: usize,
    messages_per_client: usize,
    rooms: u64,
}

fn parse_args() -> Args {
    let mut addr = None;
    let mut jwt_secret =
        std::env::var("JWT_SECRET").unwrap_or_else(|_| "load-test-secret-key-32-bytes-ok".into());
    let mut clients = 64usize;
    let mut messages_per_client = 25usize;
    let mut rooms = 8u64;

    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "--addr" if i + 1 < raw.len() => {
                addr = Some(raw[i + 1].parse().expect("invalid --addr socket address"));
                i += 2;
            }
            "--secret" if i + 1 < raw.len() => {
                jwt_secret = raw[i + 1].clone();
                i += 2;
            }
            "--clients" if i + 1 < raw.len() => {
                clients = raw[i + 1].parse().expect("invalid --clients");
                i += 2;
            }
            "--messages" if i + 1 < raw.len() => {
                messages_per_client = raw[i + 1].parse().expect("invalid --messages");
                i += 2;
            }
            "--rooms" if i + 1 < raw.len() => {
                rooms = raw[i + 1].parse::<u64>().expect("invalid --rooms").max(1);
                i += 2;
            }
            other => {
                eprintln!(
                    "Usage: tcp_load_test [--addr host:port] [--secret KEY] [--clients N] [--messages M] [--rooms R]\nUnknown arg: {other}"
                );
                std::process::exit(2);
            }
        }
    }

    Args {
        addr,
        jwt_secret,
        clients,
        messages_per_client,
        rooms,
    }
}

fn percentile_us(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = parse_args();
    let auth = Arc::new(JwtAuthenticator::from_secret(&args.jwt_secret)?);

    let (target_addr, shutdown_tx, server_handle) = if let Some(addr) = args.addr {
        (addr, None, None)
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = oneshot::channel::<()>();

        let security = SecurityConfig {
            rate_limit: RateLimitConfig {
                messages_per_sec: 100_000,
                burst_size: 100_000,
                typing_per_sec: 100_000,
                typing_burst_size: 100_000,
                auth_attempts_per_min: 100_000,
            },
            ..SecurityConfig::default()
        };
        let perf = PerformanceConfig {
            max_connections: args.clients.saturating_add(1024),
            ..PerformanceConfig::default()
        };

        let server = Server::new(
            ServerConfig {
                host: "127.0.0.1".to_string(),
                port: addr.port(),
            },
            NodeInfo::new(
                "load-bench-node".to_string(),
                "local".to_string(),
                addr.port(),
            ),
            auth.clone(),
        )
        .with_security_config(security)
        .with_performance_config(perf);

        let handle = tokio::spawn(async move {
            let _ = server
                .run_with_listener(listener, async move {
                    let _ = rx.await;
                })
                .await;
        });

        (addr, Some(tx), Some(handle))
    };

    let started = Instant::now();
    let mut tasks = JoinSet::new();

    for client_idx in 0..args.clients {
        let username = format!("loaduser-{client_idx}");
        let token = auth.issue_token(&username, Role::User, Duration::from_secs(3600))?;
        let room_id = (client_idx as u64 % args.rooms) + 1;
        let messages_per_client = args.messages_per_client;

        tasks.spawn(async move {
            let stream = TcpStream::connect(target_addr).await?;
            stream.set_nodelay(true)?;
            let (read_half, write_half) = stream.into_split();
            let mut reader = FrameReader::new(read_half);
            let mut writer = FrameWriter::new(write_half);

            writer
                .write_frame(&Frame::new(Message::Auth(AuthPayload { username, token })))
                .await?;
            match reader.read_frame().await? {
                Some(Frame {
                    message: Message::AuthOk(_),
                    ..
                }) => {}
                other => anyhow::bail!("expected AuthOk, got {other:?}"),
            }

            writer
                .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload { room_id })))
                .await?;
            match reader.read_frame().await? {
                Some(Frame {
                    message: Message::Ack(_),
                    ..
                }) => {}
                other => anyhow::bail!("expected JoinRoom Ack, got {other:?}"),
            }

            let mut latencies_us = Vec::with_capacity(messages_per_client);
            for msg_idx in 0..messages_per_client {
                let sent_at = Instant::now();
                writer
                    .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                        room_id,
                        format!("load-msg-{client_idx}-{msg_idx}"),
                    ))))
                    .await?;

                // Drain any concurrent broadcasts from room peers until our own Ack arrives.
                loop {
                    match reader.read_frame().await? {
                        Some(Frame {
                            message: Message::Ack(_),
                            ..
                        }) => {
                            latencies_us.push(sent_at.elapsed().as_micros() as u64);
                            break;
                        }
                        Some(Frame {
                            message: Message::RoomMessage(_),
                            ..
                        }) => continue,
                        other => anyhow::bail!("unexpected frame while awaiting Ack: {other:?}"),
                    }
                }
            }

            Ok::<Vec<u64>, anyhow::Error>(latencies_us)
        });
    }

    let mut all_latencies_us = Vec::with_capacity(args.clients * args.messages_per_client);
    let mut errors = 0usize;
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(Ok(mut client_latencies)) => all_latencies_us.append(&mut client_latencies),
            Ok(Err(err)) => {
                errors += 1;
                eprintln!("[load_test] client error: {err:#}");
            }
            Err(join_err) => {
                errors += 1;
                eprintln!("[load_test] task join error: {join_err}");
            }
        }
    }

    let elapsed = started.elapsed();

    if let Some(tx) = shutdown_tx {
        let _ = tx.send(());
    }
    if let Some(handle) = server_handle {
        let _ = handle.await;
    }

    all_latencies_us.sort_unstable();
    let total_msgs = all_latencies_us.len();
    let throughput = (total_msgs as f64) / elapsed.as_secs_f64();
    let p50_ms = percentile_us(&all_latencies_us, 0.50) / 1000.0;
    let p95_ms = percentile_us(&all_latencies_us, 0.95) / 1000.0;
    let p99_ms = percentile_us(&all_latencies_us, 0.99) / 1000.0;
    let max_ms = (*all_latencies_us.last().unwrap_or(&0) as f64) / 1000.0;

    println!(
        "[tcp_load_test] addr={target_addr} clients={} rooms={} acked_msgs={total_msgs} errors={errors} elapsed={:.3}s throughput={:.0} msgs/sec latency_ms(p50={p50_ms:.2}, p95={p95_ms:.2}, p99={p99_ms:.2}, max={max_ms:.2})",
        args.clients,
        args.rooms,
        elapsed.as_secs_f64(),
        throughput
    );

    if errors > 0 {
        anyhow::bail!("load test finished with {errors} client error(s)");
    }
    Ok(())
}
