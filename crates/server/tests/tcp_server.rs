use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use auth::{Claims, JwtAuthenticator, Role};
use cluster::{ClusterEvent, ClusterMembership, InMemoryClusterHub, NodeInfo, RoomPartitioner};
use config::{
    ObservabilityConfig, PerformanceConfig, RateLimitConfig, ReliabilityConfig, SecurityConfig,
    ServerConfig,
};
use protocol::{
    AckPayload, AdminActionPayload, AdminCommand, AuthFailedPayload, AuthOkPayload, AuthPayload,
    FetchHistoryPayload, Frame, HEADER_SIZE, JoinRoomPayload, LeaveRoomPayload, MAGIC,
    MediaOperation, MediaRequestPayload, Message, MessageType, PingPayload, PongPayload,
    PresenceQueryPayload, PresenceSubscribePayload, PresenceUpdatePayload, PrivateMessagePayload,
    ReadReceiptPayload, RoomMessagePayload, TypingIndicatorPayload, TypingTarget, Version,
};
use pubsub::{InMemoryPubSubHub, PubSubBackend};
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use rustls_pki_types::pem::PemObject;
use server::{
    ERR_FORBIDDEN, ERR_NOT_FOUND, ERR_PAYLOAD_TOO_LARGE, ERR_PROTOCOL_ERROR, ERR_TOO_MANY_REQUESTS,
    ERR_UNAUTHORIZED, FrameReader, FrameWriter, ObservabilityServer, OtlpTracer, RoomManager,
    Server, ServerMetrics, SessionRegistry, TlsAcceptorConfig, encode_proxy_v2_header,
};
use storage::{ChatStorage, InMemoryMediaStorage, InMemoryStorage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_rustls::TlsConnector;

struct TestServer {
    addr: SocketAddr,
    auth: Arc<JwtAuthenticator>,
    room_manager: RoomManager,
    session_registry: SessionRegistry,
    room_partitioner: RoomPartitioner,
    active_connections: Arc<AtomicUsize>,
    shutdown_tx: oneshot::Sender<()>,
    server_handle: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn spawn_test_server() -> TestServer {
    spawn_test_server_internal(
        "test-node",
        None,
        storage::DEFAULT_HISTORY_LIMIT,
        None,
        None,
        None,
    )
    .await
}

async fn spawn_test_server_with_storage(
    storage: Arc<dyn ChatStorage>,
    room_history_limit: usize,
) -> TestServer {
    spawn_test_server_internal(
        "test-node",
        Some(storage),
        room_history_limit,
        None,
        None,
        None,
    )
    .await
}

async fn spawn_test_server_with_reliability(
    storage: Arc<dyn ChatStorage>,
    reliability: ReliabilityConfig,
) -> TestServer {
    spawn_test_server_internal(
        "test-node",
        Some(storage),
        storage::DEFAULT_HISTORY_LIMIT,
        None,
        None,
        Some(reliability),
    )
    .await
}

async fn spawn_cluster_node(
    node_id: &str,
    storage: Arc<dyn ChatStorage>,
    pubsub: Arc<dyn PubSubBackend>,
) -> TestServer {
    spawn_test_server_internal(
        node_id,
        Some(storage),
        storage::DEFAULT_HISTORY_LIMIT,
        Some(pubsub),
        None,
        None,
    )
    .await
}

async fn spawn_cluster_node_with_membership(
    node_id: &str,
    storage: Arc<dyn ChatStorage>,
    pubsub: Arc<dyn PubSubBackend>,
    cluster: Arc<dyn ClusterMembership>,
) -> TestServer {
    spawn_test_server_internal(
        node_id,
        Some(storage),
        storage::DEFAULT_HISTORY_LIMIT,
        Some(pubsub),
        Some(cluster),
        None,
    )
    .await
}

async fn spawn_test_server_internal(
    node_id: &str,
    storage: Option<Arc<dyn ChatStorage>>,
    room_history_limit: usize,
    pubsub: Option<Arc<dyn PubSubBackend>>,
    cluster: Option<Arc<dyn ClusterMembership>>,
    reliability: Option<ReliabilityConfig>,
) -> TestServer {
    spawn_test_server_full(
        node_id,
        storage,
        room_history_limit,
        pubsub,
        cluster,
        reliability,
        None,
        None,
    )
    .await
}

async fn spawn_test_server_with_security(
    storage: Arc<dyn ChatStorage>,
    security: SecurityConfig,
) -> TestServer {
    spawn_test_server_full(
        "test-node",
        Some(storage),
        storage::DEFAULT_HISTORY_LIMIT,
        None,
        None,
        None,
        Some(security),
        None,
    )
    .await
}

async fn spawn_tls_test_server(
    storage: Arc<dyn ChatStorage>,
    tls: TlsAcceptorConfig,
) -> TestServer {
    spawn_test_server_full(
        "tls-node",
        Some(storage),
        storage::DEFAULT_HISTORY_LIMIT,
        None,
        None,
        None,
        None,
        Some(tls),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_test_server_full(
    node_id: &str,
    storage: Option<Arc<dyn ChatStorage>>,
    room_history_limit: usize,
    pubsub: Option<Arc<dyn PubSubBackend>>,
    cluster: Option<Arc<dyn ClusterMembership>>,
    reliability: Option<ReliabilityConfig>,
    security: Option<SecurityConfig>,
    tls: Option<TlsAcceptorConfig>,
) -> TestServer {
    let config = ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
    };
    let node = NodeInfo::new(node_id.to_string(), "local".to_string(), 0);
    let auth = Arc::new(JwtAuthenticator::from_secret("integration-test-secret").unwrap());
    let mut server = Server::new(
        config,
        node,
        Arc::clone(&auth) as Arc<dyn auth::Authenticator>,
    )
    .with_room_history_limit(room_history_limit);
    if let Some(storage) = storage {
        server = server.with_storage(storage);
    }
    if let Some(pubsub) = pubsub {
        server = server.with_pubsub(pubsub);
    }
    if let Some(cluster) = cluster {
        server = server.with_cluster(cluster);
    }
    if let Some(reliability) = reliability {
        server = server.with_reliability_config(reliability);
    }
    if let Some(security) = security {
        server = server.with_security_config(security);
    }
    if let Some(tls) = tls {
        server = server.with_tls(tls);
    }
    let listener = server.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let room_manager = server.room_manager().clone();
    let session_registry = server.session_registry().clone();
    let room_partitioner = server.room_partitioner().clone();
    let active_connections = server.active_connections_counter();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_handle = tokio::spawn(async move {
        server
            .run_with_listener(listener, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    TestServer {
        addr,
        auth,
        room_manager,
        session_registry,
        room_partitioner,
        active_connections,
        shutdown_tx,
        server_handle,
    }
}

async fn wait_for_zero_connections(counter: &AtomicUsize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while counter.load(Ordering::Relaxed) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for active_connections to return to 0");
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn connect_authenticated_client(
    addr: SocketAddr,
    auth: &JwtAuthenticator,
    username: &str,
) -> (
    FrameReader<tokio::net::tcp::OwnedReadHalf>,
    FrameWriter<tokio::net::tcp::OwnedWriteHalf>,
) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, write_half) = stream.into_split();
    let mut reader = FrameReader::new(read_half);
    let mut writer = FrameWriter::new(write_half);

    let token = auth
        .issue_token(username, Role::User, Duration::from_secs(60))
        .unwrap();
    writer
        .write_frame(&Frame::new(Message::Auth(AuthPayload {
            username: username.to_string(),
            token,
        })))
        .await
        .unwrap();
    assert_eq!(
        reader.read_frame().await.unwrap().unwrap().message,
        Message::AuthOk(AuthOkPayload)
    );

    (reader, writer)
}

#[tokio::test]
async fn tcp_ping_pong_and_auth_lifecycle() {
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server().await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, write_half) = stream.into_split();
    let mut reader = FrameReader::new(read_half);
    let mut writer = FrameWriter::new(write_half);

    writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert_eq!(active_connections.load(Ordering::Relaxed), 1);

    writer
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 42,
        })))
        .await
        .unwrap();
    match reader.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_UNAUTHORIZED),
        other => panic!("expected Error(401), got {other:?}"),
    }

    let token = auth
        .issue_token("alice", Role::User, Duration::from_secs(60))
        .unwrap();
    writer
        .write_frame(&Frame::new(Message::Auth(AuthPayload {
            username: "alice".to_string(),
            token,
        })))
        .await
        .unwrap();
    assert_eq!(
        reader.read_frame().await.unwrap().unwrap().message,
        Message::AuthOk(AuthOkPayload)
    );

    writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    drop(writer);
    drop(reader);
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_multiple_concurrent_clients() {
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server().await;

    let mut clients = Vec::with_capacity(10);
    for idx in 0..10usize {
        let auth = Arc::clone(&auth);
        clients.push(tokio::spawn(async move {
            let username = format!("user-{idx}");
            let (mut reader, mut writer) =
                connect_authenticated_client(addr, &auth, &username).await;

            for _ in 0..3 {
                writer
                    .write_frame(&Frame::new(Message::Ping(PingPayload)))
                    .await
                    .unwrap();
                assert_eq!(
                    reader.read_frame().await.unwrap().unwrap().message,
                    Message::Pong(PongPayload)
                );
            }
        }));
    }

    for client in clients {
        client.await.unwrap();
    }

    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_malformed_client_isolated_from_healthy_clients() {
    let TestServer {
        addr,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server().await;

    let bad_stream = TcpStream::connect(addr).await.unwrap();
    let (bad_read, mut bad_write) = bad_stream.into_split();
    let mut bad_reader = FrameReader::new(bad_read);

    let mut bad_header = [0u8; HEADER_SIZE];
    bad_header[0..2].copy_from_slice(&(MAGIC ^ 0xFFFF).to_be_bytes());
    bad_header[2] = Version::V1.as_u8();
    bad_header[3] = MessageType::Ping as u8;
    bad_write.write_all(&bad_header).await.unwrap();
    bad_write.flush().await.unwrap();

    match bad_reader.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_PROTOCOL_ERROR),
        other => panic!("expected Error(422), got {other:?}"),
    }
    assert_eq!(bad_reader.read_frame().await.unwrap(), None);
    drop(bad_write);
    drop(bad_reader);

    let healthy_stream = TcpStream::connect(addr).await.unwrap();
    let (healthy_read, healthy_write) = healthy_stream.into_split();
    let mut healthy_reader = FrameReader::new(healthy_read);
    let mut healthy_writer = FrameWriter::new(healthy_write);

    healthy_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        healthy_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    drop(healthy_writer);
    drop(healthy_reader);
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_invalid_and_expired_jwt_rejected_and_dropped() {
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server().await;

    // 1. Forged / garbage token -> AuthFailed + EOF.
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, write_half) = stream.into_split();
        let mut reader = FrameReader::new(read_half);
        let mut writer = FrameWriter::new(write_half);

        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: "not.a.valid.jwt".to_string(),
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    // 2. Expired JWT -> AuthFailed + EOF.
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, write_half) = stream.into_split();
        let mut reader = FrameReader::new(read_half);
        let mut writer = FrameWriter::new(write_half);

        let expired_token = auth
            .encode_claims(&Claims {
                sub: "alice".to_string(),
                exp: now_secs().saturating_sub(1),
                iat: None,
                iss: None,
                role: Role::User,
            })
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: expired_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    // 3. Username mismatch ("mallory" using "alice"'s token) -> AuthFailed + EOF.
    let valid_alice_token = auth
        .issue_token("alice", Role::Admin, Duration::from_secs(60))
        .unwrap();
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, write_half) = stream.into_split();
        let mut reader = FrameReader::new(read_half);
        let mut writer = FrameWriter::new(write_half);

        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "mallory".to_string(),
                token: valid_alice_token.clone(),
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    // 4. Valid signed JWT for "alice" -> AuthOk and stays connected.
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, write_half) = stream.into_split();
        let mut reader = FrameReader::new(read_half);
        let mut writer = FrameWriter::new(write_half);

        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "alice".to_string(),
                token: valid_alice_token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );

        writer
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );
    }

    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_room_broadcast_multi_room_isolation_and_leave() {
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server().await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(addr, &auth, "alice").await;
    let (mut bob_reader, mut bob_writer) = connect_authenticated_client(addr, &auth, "bob").await;
    let (mut carol_reader, mut carol_writer) =
        connect_authenticated_client(addr, &auth, "carol").await;

    // Alice joins room 1; Bob joins rooms 1 and 2; Carol joins room 2.
    alice_writer
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 1,
        })))
        .await
        .unwrap();
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 1 })
    );

    for room_id in [1u64, 2u64] {
        bob_writer
            .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload { room_id })))
            .await
            .unwrap();
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload {
                message_id: room_id
            })
        );
    }

    carol_writer
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 2,
        })))
        .await
        .unwrap();
    assert_eq!(
        carol_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 2 })
    );

    // Alice broadcasts to room 1 -> Bob receives it; Carol does not.
    let room1_msg = RoomMessagePayload::new(1, "room 1 hello");
    alice_writer
        .write_frame(&Frame::new(Message::RoomMessage(room1_msg.clone())))
        .await
        .unwrap();
    let msg1_id = match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => {
            assert!(ack.message_id >= 1);
            ack.message_id
        }
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::RoomMessage(room1_msg.with_message_id(msg1_id))
    );

    // Carol broadcasts to room 2 -> Bob receives it; verify Carol received no room 1 leak first.
    let room2_msg = RoomMessagePayload::new(2, "room 2 hello");
    carol_writer
        .write_frame(&Frame::new(Message::RoomMessage(room2_msg.clone())))
        .await
        .unwrap();
    let msg2_id = match carol_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => {
            assert!(ack.message_id >= 1);
            ack.message_id
        }
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::RoomMessage(room2_msg.with_message_id(msg2_id))
    );

    // Bob leaves room 1.
    bob_writer
        .write_frame(&Frame::new(Message::LeaveRoom(LeaveRoomPayload {
            room_id: 1,
        })))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 1 })
    );

    // Alice sends another message to room 1 -> Bob should not receive it.
    alice_writer
        .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            1,
            "after bob left",
        ))))
        .await
        .unwrap();
    match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => assert!(ack.message_id >= 1),
        other => panic!("expected Ack, got {other:?}"),
    }

    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    drop((
        alice_writer,
        alice_reader,
        bob_writer,
        bob_reader,
        carol_writer,
        carol_reader,
    ));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_disconnect_cleans_up_room_subscriptions() {
    let TestServer {
        addr,
        auth,
        room_manager,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server().await;

    let (mut r1, mut w1) = connect_authenticated_client(addr, &auth, "alice").await;
    let (mut r2, mut w2) = connect_authenticated_client(addr, &auth, "bob").await;

    for (r, w) in [(&mut r1, &mut w1), (&mut r2, &mut w2)] {
        w.write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 77,
        })))
        .await
        .unwrap();
        assert_eq!(
            r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 77 })
        );
    }
    assert_eq!(room_manager.subscriber_count(77), 2);
    assert_eq!(room_manager.room_count(), 1);

    drop((w1, r1));
    tokio::time::timeout(Duration::from_secs(2), async {
        while room_manager.subscriber_count(77) != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for first client's room cleanup");

    drop((w2, r2));
    tokio::time::timeout(Duration::from_secs(2), async {
        while room_manager.room_count() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for second client's room cleanup");

    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_private_message_routing_multi_device_and_offline_404() {
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server().await;

    let (mut alice_laptop_reader, mut alice_laptop_writer) =
        connect_authenticated_client(addr, &auth, "alice").await;
    let (mut alice_phone_reader, alice_phone_writer) =
        connect_authenticated_client(addr, &auth, "alice").await;
    let (mut bob_reader, mut bob_writer) = connect_authenticated_client(addr, &auth, "bob").await;
    let (mut carol_reader, mut carol_writer) =
        connect_authenticated_client(addr, &auth, "carol").await;

    // 1. Bob sends a DM to Alice -> Bob gets Ack, both Alice devices receive DM, Carol receives nothing.
    let bob_to_alice = PrivateMessagePayload::new("alice", "hi alice on both devices");
    bob_writer
        .write_frame(&Frame::new(Message::PrivateMessage(bob_to_alice.clone())))
        .await
        .unwrap();
    let msg1_id = match bob_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => {
            assert!(ack.message_id >= 1);
            ack.message_id
        }
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(
        alice_laptop_reader
            .read_frame()
            .await
            .unwrap()
            .unwrap()
            .message,
        Message::PrivateMessage(bob_to_alice.clone().with_message_id(msg1_id))
    );
    assert_eq!(
        alice_phone_reader
            .read_frame()
            .await
            .unwrap()
            .unwrap()
            .message,
        Message::PrivateMessage(bob_to_alice.with_message_id(msg1_id))
    );

    carol_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        carol_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    // 2. Alice laptop sends a DM to Alice -> laptop gets Ack (no self-echo), phone receives DM.
    let laptop_to_phone = PrivateMessagePayload::new("alice", "sync note");
    alice_laptop_writer
        .write_frame(&Frame::new(Message::PrivateMessage(
            laptop_to_phone.clone(),
        )))
        .await
        .unwrap();
    let msg2_id = match alice_laptop_reader
        .read_frame()
        .await
        .unwrap()
        .unwrap()
        .message
    {
        Message::Ack(ack) => {
            assert!(ack.message_id >= 1);
            ack.message_id
        }
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(
        alice_phone_reader
            .read_frame()
            .await
            .unwrap()
            .unwrap()
            .message,
        Message::PrivateMessage(laptop_to_phone.with_message_id(msg2_id))
    );

    alice_laptop_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        alice_laptop_reader
            .read_frame()
            .await
            .unwrap()
            .unwrap()
            .message,
        Message::Pong(PongPayload)
    );

    // 3. Bob sends a DM to offline user -> Error(404).
    bob_writer
        .write_frame(&Frame::new(Message::PrivateMessage(
            PrivateMessagePayload::new("offline-user", "hello?"),
        )))
        .await
        .unwrap();
    match bob_reader.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_NOT_FOUND),
        other => panic!("expected Error(404), got {other:?}"),
    }

    drop((
        alice_laptop_writer,
        alice_laptop_reader,
        alice_phone_writer,
        alice_phone_reader,
        bob_writer,
        bob_reader,
        carol_writer,
        carol_reader,
    ));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_disconnect_cleans_up_session_registry_preserving_other_devices() {
    let TestServer {
        addr,
        auth,
        session_registry,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server().await;

    let (r1, w1) = connect_authenticated_client(addr, &auth, "alice").await;
    let (r2, w2) = connect_authenticated_client(addr, &auth, "alice").await;

    assert_eq!(session_registry.session_count_for("alice"), 2);
    assert_eq!(session_registry.online_user_count(), 1);

    drop((w1, r1));
    tokio::time::timeout(Duration::from_secs(2), async {
        while session_registry.session_count_for("alice") != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for first device cleanup");
    assert!(session_registry.is_online("alice"));

    drop((w2, r2));
    tokio::time::timeout(Duration::from_secs(2), async {
        while session_registry.is_online("alice") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for second device cleanup");
    assert_eq!(session_registry.online_user_count(), 0);

    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_room_join_replays_persisted_ciphertext_history() {
    let storage = Arc::new(InMemoryStorage::new());
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server_with_storage(storage.clone() as Arc<dyn ChatStorage>, 2).await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(addr, &auth, "alice").await;

    alice_writer
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 55,
        })))
        .await
        .unwrap();
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 55 })
    );

    // Send 3 ciphertexts while room_history_limit is 2.
    let mut sent_ids = Vec::new();
    for body in ["cipher-old", "cipher-mid", "cipher-new"] {
        alice_writer
            .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                55, body,
            ))))
            .await
            .unwrap();
        match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => {
                assert!(ack.message_id >= 1);
                sent_ids.push(ack.message_id);
            }
            other => panic!("expected Ack, got {other:?}"),
        }
    }

    assert_eq!(storage.all_messages().len(), 3);

    // Bob joins late -> receives Ack(55) followed by latest 2 messages in chronological order.
    let (mut bob_reader, mut bob_writer) = connect_authenticated_client(addr, &auth, "bob").await;
    bob_writer
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 55,
        })))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 55 })
    );

    for (idx, expected) in ["cipher-mid", "cipher-new"].iter().enumerate() {
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::RoomMessage(
                RoomMessagePayload::new(55, *expected).with_message_id(sent_ids[idx + 1]),
            )
        );
    }

    drop((alice_writer, alice_reader, bob_writer, bob_reader));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_offline_private_messages_flushed_on_reconnect() {
    let storage = Arc::new(InMemoryStorage::new());
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server_with_storage(storage.clone() as Arc<dyn ChatStorage>, 50).await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(addr, &auth, "alice").await;

    let mut queued_ids = Vec::new();
    for body in ["queued-cipher-1", "queued-cipher-2"] {
        alice_writer
            .write_frame(&Frame::new(Message::PrivateMessage(
                PrivateMessagePayload::new("bob", body),
            )))
            .await
            .unwrap();
        match alice_reader.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => {
                assert!(ack.message_id >= 1);
                queued_ids.push(ack.message_id);
            }
            other => panic!("expected Ack, got {other:?}"),
        }
    }
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 2);

    // Bob connects and authenticates -> immediately receives queued DMs after AuthOk, and acks them.
    let (mut bob_reader, mut bob_writer) = connect_authenticated_client(addr, &auth, "bob").await;
    for (idx, expected) in ["queued-cipher-1", "queued-cipher-2"].iter().enumerate() {
        let msg_id = queued_ids[idx];
        assert_eq!(
            bob_reader.read_frame().await.unwrap().unwrap().message,
            Message::PrivateMessage(
                PrivateMessagePayload::new("bob", *expected).with_message_id(msg_id),
            )
        );
        bob_writer
            .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: msg_id })))
            .await
            .unwrap();
    }
    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);

    // Reconnecting again yields no duplicate replays.
    drop((bob_writer, bob_reader));
    let (mut bob2_reader, mut bob2_writer) = connect_authenticated_client(addr, &auth, "bob").await;
    bob2_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob2_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    drop((alice_writer, alice_reader, bob2_writer, bob2_reader));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_cross_node_room_broadcast_and_dynamic_unsubscribe() {
    let storage = Arc::new(InMemoryStorage::new());
    let hub = InMemoryPubSubHub::default();
    let pubsub1 = Arc::new(hub.node("node-1"));
    let pubsub2 = Arc::new(hub.node("node-2"));

    let node1 = spawn_cluster_node(
        "node-1",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub1.clone() as Arc<dyn PubSubBackend>,
    )
    .await;
    let node2 = spawn_cluster_node(
        "node-2",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub2.clone() as Arc<dyn PubSubBackend>,
    )
    .await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "alice").await;
    let (mut bob_reader, mut bob_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "bob").await;
    let (mut carol_reader, mut carol_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "carol").await;

    // Alice (node-1) and Bob (node-2) join room 77; Carol (node-2) joins room 88.
    for (r, w, room_id) in [
        (&mut alice_reader, &mut alice_writer, 77u64),
        (&mut bob_reader, &mut bob_writer, 77u64),
        (&mut carol_reader, &mut carol_writer, 88u64),
    ] {
        w.write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload { room_id })))
            .await
            .unwrap();
        assert_eq!(
            r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload {
                message_id: room_id
            })
        );
    }

    assert!(hub.is_node_subscribed_to_room("node-1", 77));
    assert!(hub.is_node_subscribed_to_room("node-2", 77));
    assert!(hub.is_node_subscribed_to_room("node-2", 88));

    // Alice sends a RoomMessage on node-1 -> Bob on node-2 receives it, DB stores 1 copy, Alice gets Ack with no echo.
    let msg1 = RoomMessagePayload::new(77, "cipher-cross-node-1");
    alice_writer
        .write_frame(&Frame::new(Message::RoomMessage(msg1.clone())))
        .await
        .unwrap();
    match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => assert_eq!(ack.message_id, 1),
        other => panic!("expected Ack, got {other:?}"),
    }
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::RoomMessage(msg1.with_message_id(1))
    );
    assert_eq!(storage.all_messages().len(), 1);

    // Ensure Alice received no self-echo (Ping -> immediate Pong) and Carol (room 88) stayed isolated.
    alice_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    carol_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        carol_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    // Bob leaves room 77 -> node-2 dynamically unsubscribes from Redis room 77.
    bob_writer
        .write_frame(&Frame::new(Message::LeaveRoom(LeaveRoomPayload {
            room_id: 77,
        })))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 77 })
    );
    assert!(!hub.is_node_subscribed_to_room("node-2", 77));

    drop((
        alice_writer,
        alice_reader,
        bob_writer,
        bob_reader,
        carol_writer,
        carol_reader,
    ));
    wait_for_zero_connections(&node1.active_connections).await;
    wait_for_zero_connections(&node2.active_connections).await;

    node1.shutdown_tx.send(()).unwrap();
    node2.shutdown_tx.send(()).unwrap();
    node1.server_handle.await.unwrap().unwrap();
    node2.server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_cross_node_private_message_and_cluster_offline_fallback() {
    let storage = Arc::new(InMemoryStorage::new());
    let hub = InMemoryPubSubHub::default();
    let pubsub1 = Arc::new(hub.node("node-1"));
    let pubsub2 = Arc::new(hub.node("node-2"));

    let node1 = spawn_cluster_node(
        "node-1",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub1.clone() as Arc<dyn PubSubBackend>,
    )
    .await;
    let node2 = spawn_cluster_node(
        "node-2",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub2.clone() as Arc<dyn PubSubBackend>,
    )
    .await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "alice").await;
    let (mut bob_reader, mut bob_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "bob").await;

    // 1. Live cross-node DM: Alice (node-1) -> Bob (node-2) + Ack(1). Not buffered offline.
    let live_dm = PrivateMessagePayload::new("bob", "cipher-cross-node-live-dm");
    alice_writer
        .write_frame(&Frame::new(Message::PrivateMessage(live_dm.clone())))
        .await
        .unwrap();
    match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => assert_eq!(ack.message_id, 1),
        other => panic!("expected Ack, got {other:?}"),
    }
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::PrivateMessage(live_dm.with_message_id(1))
    );
    bob_writer
        .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: 1 })))
        .await
        .unwrap();
    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);

    // 2. Bob disconnects from node-2 -> Alice sends another DM -> queued offline.
    drop((bob_writer, bob_reader));
    wait_for_zero_connections(&node2.active_connections).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !pubsub1.lookup_user_nodes("bob").await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for Bob's node-2 session unregister");

    let offline_dm = PrivateMessagePayload::new("bob", "cipher-while-bob-offline");
    alice_writer
        .write_frame(&Frame::new(Message::PrivateMessage(offline_dm.clone())))
        .await
        .unwrap();
    match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => assert_eq!(ack.message_id, 2),
        other => panic!("expected Ack, got {other:?}"),
    }
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 1);

    // 3. Bob reconnects on node-1 -> immediately receives buffered DM right after AuthOk and acks it.
    let (mut bob_n1_reader, mut bob_n1_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "bob").await;
    assert_eq!(
        bob_n1_reader.read_frame().await.unwrap().unwrap().message,
        Message::PrivateMessage(offline_dm.with_message_id(2))
    );
    bob_n1_writer
        .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: 2 })))
        .await
        .unwrap();
    bob_n1_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_n1_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);

    drop((alice_writer, alice_reader, bob_n1_writer, bob_n1_reader));
    wait_for_zero_connections(&node1.active_connections).await;

    node1.shutdown_tx.send(()).unwrap();
    node2.shutdown_tx.send(()).unwrap();
    node1.server_handle.await.unwrap().unwrap();
    node2.server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_cluster_node_discovery_heartbeat_and_dead_node_cleanup() {
    let storage = Arc::new(InMemoryStorage::new());
    let pubsub_hub = InMemoryPubSubHub::default();
    let pubsub1 = Arc::new(pubsub_hub.node("node-1"));
    let pubsub2 = Arc::new(pubsub_hub.node("node-2"));

    let cluster_hub = InMemoryClusterHub::default();
    let cluster1 = Arc::new(
        cluster_hub
            .register_node(
                NodeInfo::new("node-1".to_string(), "eu-west-1".to_string(), 0),
                Duration::from_millis(30),
                Duration::from_millis(120),
            )
            .unwrap(),
    );
    let cluster2 = Arc::new(
        cluster_hub
            .register_node(
                NodeInfo::new("node-2".to_string(), "us-east-1".to_string(), 0),
                Duration::from_millis(30),
                Duration::from_millis(120),
            )
            .unwrap(),
    );

    let mut events1 = cluster1.subscribe_events();

    let node1 = spawn_cluster_node_with_membership(
        "node-1",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub1.clone() as Arc<dyn PubSubBackend>,
        cluster1.clone() as Arc<dyn ClusterMembership>,
    )
    .await;
    let node2 = spawn_cluster_node_with_membership(
        "node-2",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub2.clone() as Arc<dyn PubSubBackend>,
        cluster2.clone() as Arc<dyn ClusterMembership>,
    )
    .await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "alice").await;
    let (bob_reader, bob_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "bob").await;

    // Wait for heartbeats on both nodes to record real listener ports and active_connections == 1.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let discovered = cluster1.discover_nodes().await.unwrap();
            if discovered.len() == 2
                && discovered[0].port == node1.addr.port()
                && discovered[1].port == node2.addr.port()
                && discovered[0].active_connections == 1
                && discovered[1].active_connections == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for cluster discovery and heartbeat active_connections update");

    assert_eq!(
        pubsub1.lookup_user_nodes("bob").await.unwrap(),
        vec!["node-2".to_string()]
    );

    // Crash node-2 abruptly without deregistering or unregistering Bob's session.
    node2.server_handle.abort();
    pubsub_hub.simulate_node_crash_for_test("node-2");
    drop((bob_writer, bob_reader));

    // Wait for node-1's monitor to emit NodeExpired and proactively purge Bob's orphaned route.
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut saw_expired = false;
        loop {
            while let Ok(ev) = events1.try_recv() {
                if ev
                    == (ClusterEvent::NodeExpired {
                        node_id: "node-2".to_string(),
                    })
                {
                    saw_expired = true;
                }
            }
            let discovered = cluster1.discover_nodes().await.unwrap();
            let bob_nodes = pubsub1.lookup_user_nodes("bob").await.unwrap();
            if saw_expired
                && discovered.len() == 1
                && discovered[0].node_id == "node-1"
                && bob_nodes.is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("timed out waiting for dead-node expiry event and session cleanup");

    // Subsequent DM to Bob queues cleanly offline and delivers when Bob reconnects to node-1.
    let dm = PrivateMessagePayload::new("bob", "cipher-after-node2-crash");
    alice_writer
        .write_frame(&Frame::new(Message::PrivateMessage(dm.clone())))
        .await
        .unwrap();
    let dm_id = match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => {
            assert!(ack.message_id >= 1);
            ack.message_id
        }
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 1);

    let (mut bob_n1_reader, mut bob_n1_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "bob").await;
    assert_eq!(
        bob_n1_reader.read_frame().await.unwrap().unwrap().message,
        Message::PrivateMessage(dm.with_message_id(dm_id))
    );
    bob_n1_writer
        .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: dm_id })))
        .await
        .unwrap();
    bob_n1_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_n1_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);

    drop((alice_writer, alice_reader, bob_n1_writer, bob_n1_reader));
    wait_for_zero_connections(&node1.active_connections).await;

    node1.shutdown_tx.send(()).unwrap();
    node1.server_handle.await.unwrap().unwrap();
    assert!(cluster1.discover_nodes().await.unwrap().is_empty());
}

#[tokio::test]
async fn tcp_cross_node_presence_query_subscribe_multi_device_and_crash_offline() {
    let storage = Arc::new(InMemoryStorage::new());
    let pubsub_hub = InMemoryPubSubHub::default();
    let pubsub1 = Arc::new(pubsub_hub.node("node-1"));
    let pubsub2 = Arc::new(pubsub_hub.node("node-2"));
    let pubsub3 = Arc::new(pubsub_hub.node("node-3"));

    let cluster_hub = InMemoryClusterHub::default();
    let cluster1 = Arc::new(
        cluster_hub
            .register_node(
                NodeInfo::new("node-1".to_string(), "eu-west-1".to_string(), 0),
                Duration::from_millis(30),
                Duration::from_millis(120),
            )
            .unwrap(),
    );
    let cluster2 = Arc::new(
        cluster_hub
            .register_node(
                NodeInfo::new("node-2".to_string(), "us-east-1".to_string(), 0),
                Duration::from_millis(30),
                Duration::from_millis(120),
            )
            .unwrap(),
    );
    let cluster3 = Arc::new(
        cluster_hub
            .register_node(
                NodeInfo::new("node-3".to_string(), "ap-south-1".to_string(), 0),
                Duration::from_millis(30),
                Duration::from_millis(120),
            )
            .unwrap(),
    );

    let node1 = spawn_cluster_node_with_membership(
        "node-1",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub1.clone() as Arc<dyn PubSubBackend>,
        cluster1.clone() as Arc<dyn ClusterMembership>,
    )
    .await;
    let node2 = spawn_cluster_node_with_membership(
        "node-2",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub2.clone() as Arc<dyn PubSubBackend>,
        cluster2.clone() as Arc<dyn ClusterMembership>,
    )
    .await;
    let node3 = spawn_cluster_node_with_membership(
        "node-3",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub3.clone() as Arc<dyn PubSubBackend>,
        cluster3.clone() as Arc<dyn ClusterMembership>,
    )
    .await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "alice").await;

    // 1. Alice on node-1 subscribes to Bob's presence -> gets Ack + initial offline snapshot.
    alice_writer
        .write_frame(&Frame::new(Message::PresenceSubscribe(
            PresenceSubscribePayload {
                username: "bob".to_string(),
                subscribe: true,
            },
        )))
        .await
        .unwrap();
    assert!(matches!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(_)
    ));
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::PresenceUpdate(PresenceUpdatePayload {
            username: "bob".to_string(),
            online: false,
            node_id: String::new(),
        })
    );
    assert!(pubsub_hub.is_node_subscribed_to_presence("node-1", "bob"));

    // 2. Bob connects Device 1 on node-2 -> Alice receives pushed online PresenceUpdate.
    let (bob1_reader, bob1_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "bob").await;
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::PresenceUpdate(PresenceUpdatePayload {
            username: "bob".to_string(),
            online: true,
            node_id: "node-2".to_string(),
        })
    );

    // 3. Alice queries Bob -> confirms online on node-2.
    alice_writer
        .write_frame(&Frame::new(Message::PresenceQuery(PresenceQueryPayload {
            username: "bob".to_string(),
        })))
        .await
        .unwrap();
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::PresenceUpdate(PresenceUpdatePayload {
            username: "bob".to_string(),
            online: true,
            node_id: "node-2".to_string(),
        })
    );

    // 4. Bob connects Device 2 on node-3 -> no duplicate online push; disconnecting Device 1 fails over cleanly.
    let (bob2_reader, bob2_writer) =
        connect_authenticated_client(node3.addr, &node3.auth, "bob").await;
    drop((bob1_writer, bob1_reader));
    wait_for_zero_connections(&node2.active_connections).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while pubsub1.lookup_user_nodes("bob").await.unwrap() != vec!["node-3".to_string()] {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for bob failover to node-3");

    alice_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    alice_writer
        .write_frame(&Frame::new(Message::PresenceQuery(PresenceQueryPayload {
            username: "bob".to_string(),
        })))
        .await
        .unwrap();
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::PresenceUpdate(PresenceUpdatePayload {
            username: "bob".to_string(),
            online: true,
            node_id: "node-3".to_string(),
        })
    );

    // 5. Crash node-3 abruptly -> node-1 reaper purges node-3 and pushes offline PresenceUpdate to Alice!
    node3.server_handle.abort();
    pubsub_hub.simulate_node_crash_for_test("node-3");
    drop((bob2_writer, bob2_reader));

    let offline_frame = tokio::time::timeout(Duration::from_secs(3), alice_reader.read_frame())
        .await
        .expect("timed out waiting for crash-induced offline PresenceUpdate")
        .unwrap()
        .unwrap();
    assert_eq!(
        offline_frame.message,
        Message::PresenceUpdate(PresenceUpdatePayload {
            username: "bob".to_string(),
            online: false,
            node_id: String::new(),
        })
    );

    // 6. Unsubscribe presence removes Redis watch on node-1.
    alice_writer
        .write_frame(&Frame::new(Message::PresenceSubscribe(
            PresenceSubscribePayload {
                username: "bob".to_string(),
                subscribe: false,
            },
        )))
        .await
        .unwrap();
    assert!(matches!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(_)
    ));
    assert!(!pubsub_hub.is_node_subscribed_to_presence("node-1", "bob"));

    drop((alice_writer, alice_reader));
    wait_for_zero_connections(&node1.active_connections).await;

    node1.shutdown_tx.send(()).unwrap();
    node2.shutdown_tx.send(()).unwrap();
    node1.server_handle.await.unwrap().unwrap();
    node2.server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_cross_node_ephemeral_room_and_direct_typing_indicators() {
    let storage = Arc::new(InMemoryStorage::new());
    let hub = InMemoryPubSubHub::default();
    let pubsub1 = Arc::new(hub.node("node-1"));
    let pubsub2 = Arc::new(hub.node("node-2"));

    let node1 = spawn_cluster_node(
        "node-1",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub1.clone() as Arc<dyn PubSubBackend>,
    )
    .await;
    let node2 = spawn_cluster_node(
        "node-2",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub2.clone() as Arc<dyn PubSubBackend>,
    )
    .await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "alice").await;
    let (mut bob_reader, mut bob_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "bob").await;
    let (mut carol_reader, mut carol_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "carol").await;

    // Alice & Bob join room 77; Carol joins room 88.
    for (r, w, room_id) in [
        (&mut alice_reader, &mut alice_writer, 77u64),
        (&mut bob_reader, &mut bob_writer, 77u64),
        (&mut carol_reader, &mut carol_writer, 88u64),
    ] {
        w.write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload { room_id })))
            .await
            .unwrap();
        assert_eq!(
            r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload {
                message_id: room_id
            })
        );
    }

    // Alice sends a room typing indicator with a spoofed username -> server stamps verified "alice".
    alice_writer
        .write_frame(&Frame::new(Message::TypingIndicator(
            TypingIndicatorPayload {
                username: "mallory".to_string(),
                target: TypingTarget::Room(77),
                is_typing: true,
            },
        )))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::TypingIndicator(TypingIndicatorPayload {
            username: "alice".to_string(),
            target: TypingTarget::Room(77),
            is_typing: true,
        })
    );

    // Ensure Alice receives no self-echo and Carol (room 88) stays isolated.
    alice_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    carol_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        carol_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    // Bob sends a cross-node direct typing indicator -> reaches Alice on node-1.
    bob_writer
        .write_frame(&Frame::new(Message::TypingIndicator(
            TypingIndicatorPayload {
                username: "bob".to_string(),
                target: TypingTarget::Direct("alice".to_string()),
                is_typing: false,
            },
        )))
        .await
        .unwrap();
    assert_eq!(
        alice_reader.read_frame().await.unwrap().unwrap().message,
        Message::TypingIndicator(TypingIndicatorPayload {
            username: "bob".to_string(),
            target: TypingTarget::Direct("alice".to_string()),
            is_typing: false,
        })
    );

    // Confirm typing events never touched PostgreSQL / InMemoryStorage.
    assert!(storage.all_messages().is_empty());
    assert_eq!(storage.offline_message_count("alice").await.unwrap(), 0);

    drop((
        alice_writer,
        alice_reader,
        bob_writer,
        bob_reader,
        carol_writer,
        carol_reader,
    ));
    wait_for_zero_connections(&node1.active_connections).await;
    wait_for_zero_connections(&node2.active_connections).await;

    node1.shutdown_tx.send(()).unwrap();
    node2.shutdown_tx.send(()).unwrap();
    node1.server_handle.await.unwrap().unwrap();
    node2.server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_at_least_once_retry_client_ack_and_unacked_disconnect_requeue() {
    let storage = Arc::new(InMemoryStorage::new());
    let reliability = ReliabilityConfig {
        ack_timeout_ms: 40,
        max_retries: 2,
        max_retry_backoff_ms: 80,
        ..ReliabilityConfig::default()
    };
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server_with_reliability(storage.clone() as Arc<dyn ChatStorage>, reliability)
        .await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(addr, &auth, "alice").await;
    let (mut bob_reader, mut bob_writer) = connect_authenticated_client(addr, &auth, "bob").await;

    // 1. Alice sends DM 1; Bob ignores first delivery -> receives retry carrying same message_id.
    let dm1 = PrivateMessagePayload::new("bob", "cipher-retry-dm-1");
    alice_writer
        .write_frame(&Frame::new(Message::PrivateMessage(dm1.clone())))
        .await
        .unwrap();
    let id1 = match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    let expected1 = Message::PrivateMessage(dm1.with_message_id(id1));
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        expected1
    );
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 1);

    let retry = tokio::time::timeout(Duration::from_secs(2), bob_reader.read_frame())
        .await
        .expect("timed out waiting for live TCP DM retry")
        .unwrap()
        .unwrap();
    assert_eq!(retry.message, expected1);

    // 2. Bob sends Message::Ack(id1) twice (idempotent) -> durable ack recorded & retries stop.
    for _ in 0..2 {
        bob_writer
            .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: id1 })))
            .await
            .unwrap();
    }
    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert!(storage.is_message_acked("bob", id1).await.unwrap());
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);
    tokio::time::sleep(Duration::from_millis(80)).await;
    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    // 3. Alice sends DM 2; Bob receives it and disconnects WITHOUT acking -> re-queued offline.
    let dm2 = PrivateMessagePayload::new("bob", "cipher-unacked-disconnect");
    alice_writer
        .write_frame(&Frame::new(Message::PrivateMessage(dm2.clone())))
        .await
        .unwrap();
    let id2 = match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    let expected2 = Message::PrivateMessage(dm2.with_message_id(id2));
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        expected2
    );

    drop((bob_writer, bob_reader));
    tokio::time::timeout(Duration::from_secs(2), async {
        while storage.offline_message_count("bob").await.unwrap() != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for unacked DM re-queue on disconnect");

    // 4. Bob reconnects -> receives DM 2 again, sends Ack(id2) -> offline queue empties cleanly.
    let (mut bob2_reader, mut bob2_writer) = connect_authenticated_client(addr, &auth, "bob").await;
    assert_eq!(
        bob2_reader.read_frame().await.unwrap().unwrap().message,
        expected2
    );
    bob2_writer
        .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: id2 })))
        .await
        .unwrap();
    bob2_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob2_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);
    assert!(storage.is_message_acked("bob", id2).await.unwrap());

    drop((alice_writer, alice_reader, bob2_writer, bob2_reader));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_cross_node_sender_idempotency_and_multi_device_ack_suppression() {
    let storage = Arc::new(InMemoryStorage::new());
    let hub = InMemoryPubSubHub::default();
    let pubsub1 = Arc::new(hub.node("node-1"));
    let pubsub2 = Arc::new(hub.node("node-2"));

    let node1 = spawn_cluster_node(
        "node-1",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub1.clone() as Arc<dyn PubSubBackend>,
    )
    .await;
    let node2 = spawn_cluster_node(
        "node-2",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub2.clone() as Arc<dyn PubSubBackend>,
    )
    .await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "alice").await;
    let (mut bob_reader, mut bob_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "bob").await;

    for (r, w) in [
        (&mut alice_reader, &mut alice_writer),
        (&mut bob_reader, &mut bob_writer),
    ] {
        w.write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 77,
        })))
        .await
        .unwrap();
        assert_eq!(
            r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 77 })
        );
    }

    // 1. Alice sends RoomMessage + PrivateMessage with client_msg_id on node-1.
    let room_send =
        RoomMessagePayload::new(77, "room-idempotent").with_client_msg_id("cross-room-1");
    alice_writer
        .write_frame(&Frame::new(Message::RoomMessage(room_send.clone())))
        .await
        .unwrap();
    let r_id = match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::RoomMessage(RoomMessagePayload::new(77, "room-idempotent").with_message_id(r_id))
    );

    let dm_send =
        PrivateMessagePayload::new("bob", "dm-idempotent").with_client_msg_id("cross-dm-1");
    alice_writer
        .write_frame(&Frame::new(Message::PrivateMessage(dm_send.clone())))
        .await
        .unwrap();
    let dm_id = match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::PrivateMessage(
            PrivateMessagePayload::new("bob", "dm-idempotent").with_message_id(dm_id),
        )
    );
    bob_writer
        .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: dm_id })))
        .await
        .unwrap();
    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    // 2. Alice disconnects from node-1, reconnects to node-2, and retries BOTH client_msg_ids.
    drop((alice_writer, alice_reader));
    wait_for_zero_connections(&node1.active_connections).await;

    let (mut alice2_reader, mut alice2_writer) =
        connect_authenticated_client(node2.addr, &node2.auth, "alice").await;
    alice2_writer
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 77,
        })))
        .await
        .unwrap();
    assert_eq!(
        alice2_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 77 })
    );
    // Replay latest room history includes message r_id cleanly before retrying.
    assert_eq!(
        alice2_reader.read_frame().await.unwrap().unwrap().message,
        Message::RoomMessage(RoomMessagePayload::new(77, "room-idempotent").with_message_id(r_id))
    );

    alice2_writer
        .write_frame(&Frame::new(Message::RoomMessage(room_send)))
        .await
        .unwrap();
    assert_eq!(
        alice2_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: r_id })
    );

    alice2_writer
        .write_frame(&Frame::new(Message::PrivateMessage(dm_send)))
        .await
        .unwrap();
    assert_eq!(
        alice2_reader.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: dm_id })
    );

    assert_eq!(storage.all_messages().len(), 2);
    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    // 3. Multi-device Bob (Device 1 on node-2, Device 2 on node-1): Device 1 acks -> Device 2
    //    disconnecting without acking must NOT re-queue already-acked DM.
    let (mut bob2_reader, bob2_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "bob").await;

    alice2_writer
        .write_frame(&Frame::new(Message::PrivateMessage(
            PrivateMessagePayload::new("bob", "multi-device-ack-test"),
        )))
        .await
        .unwrap();
    let id3 = match alice2_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    let expected3 = Message::PrivateMessage(
        PrivateMessagePayload::new("bob", "multi-device-ack-test").with_message_id(id3),
    );
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        expected3
    );
    assert_eq!(
        bob2_reader.read_frame().await.unwrap().unwrap().message,
        expected3
    );

    bob_writer
        .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: id3 })))
        .await
        .unwrap();
    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert!(storage.is_message_acked("bob", id3).await.unwrap());

    drop((bob2_writer, bob2_reader));
    wait_for_zero_connections(&node1.active_connections).await;
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);

    // Connecting a fresh Bob device receives no duplicate replay of id3.
    let (mut bob3_reader, mut bob3_writer) =
        connect_authenticated_client(node1.addr, &node1.auth, "bob").await;
    bob3_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob3_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    drop((
        alice2_writer,
        alice2_reader,
        bob_writer,
        bob_reader,
        bob3_writer,
        bob3_reader,
    ));
    wait_for_zero_connections(&node1.active_connections).await;
    wait_for_zero_connections(&node2.active_connections).await;

    node1.shutdown_tx.send(()).unwrap();
    node2.shutdown_tx.send(()).unwrap();
    node1.server_handle.await.unwrap().unwrap();
    node2.server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_retry_exhaustion_requeues_private_message_offline() {
    let storage = Arc::new(InMemoryStorage::new());
    let reliability = ReliabilityConfig {
        ack_timeout_ms: 30,
        max_retries: 1,
        max_retry_backoff_ms: 60,
        ..ReliabilityConfig::default()
    };
    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server_with_reliability(storage.clone() as Arc<dyn ChatStorage>, reliability)
        .await;

    let (mut alice_reader, mut alice_writer) =
        connect_authenticated_client(addr, &auth, "alice").await;
    let (mut bob_reader, mut bob_writer) = connect_authenticated_client(addr, &auth, "bob").await;

    let dm = PrivateMessagePayload::new("bob", "exhaust-me");
    alice_writer
        .write_frame(&Frame::new(Message::PrivateMessage(dm.clone())))
        .await
        .unwrap();
    let msg_id = match alice_reader.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    let expected = Message::PrivateMessage(dm.with_message_id(msg_id));
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 1);

    // Initial delivery + 1 retry while connected and ignoring acks.
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        expected
    );
    let retry = tokio::time::timeout(Duration::from_secs(2), bob_reader.read_frame())
        .await
        .expect("timed out waiting for single retry")
        .unwrap()
        .unwrap();
    assert_eq!(retry.message, expected);

    // After max_retries == 1 expires, further retries stop and the DM remains durably queued offline.
    tokio::time::sleep(Duration::from_millis(120)).await;
    bob_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 1);

    drop((bob_writer, bob_reader));

    // Reconnecting delivers the re-queued DM until Bob acks it.
    let (mut bob2_reader, mut bob2_writer) = connect_authenticated_client(addr, &auth, "bob").await;
    assert_eq!(
        bob2_reader.read_frame().await.unwrap().unwrap().message,
        expected
    );
    bob2_writer
        .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: msg_id })))
        .await
        .unwrap();
    bob2_writer
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob2_reader.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );
    assert_eq!(storage.offline_message_count("bob").await.unwrap(), 0);
    assert!(storage.is_message_acked("bob", msg_id).await.unwrap());

    drop((alice_writer, alice_reader, bob2_writer, bob2_reader));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

const TEST_TLS_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBvTCCAWOgAwIBAgIUO4n2SGvoPQEX+U63CEdKvTof6xIwCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwMjIyNDMyM1oXDTM2MTEyOTIy\n\
NDMyM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n\
AQcDQgAEuH7UZTHf5hAcf09NDwvUFxQQ6sQ+e/7n9/4CLZlBXud9k0GqOJtI1lpV\n\
5EwGVBPbl/nUacaMyMY3Bgb/qBlff6OBkjCBjzAdBgNVHQ4EFgQU/B+ifVH11zYa\n\
XWp8UiwmDjaYAzQwHwYDVR0jBBgwFoAU/B+ifVH11zYaXWp8UiwmDjaYAzQwDAYD\n\
VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw\n\
GgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAoGCCqGSM49BAMCA0gAMEUCIQCz\n\
9GsCyPJE+UOtEPnyDEhEwCIYqZ5f0YsWU4YNHLZY0QIgEBO1OjqnTwX5ThahpJIJ\n\
izyFlB/DzKTG/ay4vFsnxsk=\n\
-----END CERTIFICATE-----\n";

const TEST_TLS_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgOH8y1Vr70WCcJnsT\n\
Q6RzrtgYe9MQeSn82IN9QkzjJAuhRANCAAS4ftRlMd/mEBx/T00PC9QXFBDqxD57\n\
/uf3/gItmUFe532TQao4m0jWWlXkTAZUE9uX+dRpxozIxjcGBv+oGV9/\n\
-----END PRIVATE KEY-----\n";

async fn connect_tls_authenticated_client(
    addr: SocketAddr,
    auth: &JwtAuthenticator,
    username: &str,
    connector: &TlsConnector,
) -> (
    FrameReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
    FrameWriter<tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
) {
    let tcp_stream = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls_stream = connector.connect(server_name, tcp_stream).await.unwrap();
    let (read_half, write_half) = tokio::io::split(tls_stream);
    let mut reader = FrameReader::new(read_half);
    let mut writer = FrameWriter::new(write_half);

    let token = auth
        .issue_token(username, Role::User, Duration::from_secs(60))
        .unwrap();
    writer
        .write_frame(&Frame::new(Message::Auth(AuthPayload {
            username: username.to_string(),
            token,
        })))
        .await
        .unwrap();
    assert_eq!(
        reader.read_frame().await.unwrap().unwrap().message,
        Message::AuthOk(AuthOkPayload)
    );
    (reader, writer)
}

#[tokio::test]
async fn tcp_tls_termination_encrypted_chat_and_plaintext_rejection() {
    let storage = Arc::new(InMemoryStorage::new());
    let acceptor = TlsAcceptorConfig::from_pem_slices(
        TEST_TLS_CERT_PEM.as_bytes(),
        TEST_TLS_KEY_PEM.as_bytes(),
        Duration::from_secs(5),
    )
    .unwrap();

    let mut roots = RootCertStore::empty();
    for cert in rustls_pki_types::CertificateDer::pem_slice_iter(TEST_TLS_CERT_PEM.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_tls_test_server(Arc::clone(&storage) as Arc<dyn ChatStorage>, acceptor).await;

    let (mut alice_r, mut alice_w) =
        connect_tls_authenticated_client(addr, &auth, "alice", &connector).await;
    let (mut bob_r, mut bob_w) =
        connect_tls_authenticated_client(addr, &auth, "bob", &connector).await;

    // Plaintext TCP client sending binary Auth bytes directly fails TLS handshake & gets closed.
    let raw_tcp = TcpStream::connect(addr).await.unwrap();
    let (raw_read, raw_write) = raw_tcp.into_split();
    let mut raw_writer = FrameWriter::new(raw_write);
    let mut raw_reader = FrameReader::new(raw_read);
    let bad_token = auth
        .issue_token("mallory", Role::User, Duration::from_secs(60))
        .unwrap();
    let _ = raw_writer
        .write_frame(&Frame::new(Message::Auth(AuthPayload {
            username: "mallory".to_string(),
            token: bad_token,
        })))
        .await;
    assert!(matches!(raw_reader.read_frame().await, Ok(None) | Err(_)));

    // Healthy TLS clients continue exchanging messages smoothly.
    alice_w
        .write_frame(&Frame::new(Message::PrivateMessage(
            PrivateMessagePayload::new("bob", "tls-cipher-secret"),
        )))
        .await
        .unwrap();
    let msg_id = match alice_r.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(
        bob_r.read_frame().await.unwrap().unwrap().message,
        Message::PrivateMessage(
            PrivateMessagePayload::new("bob", "tls-cipher-secret").with_message_id(msg_id),
        )
    );
    bob_w
        .write_frame(&Frame::new(Message::Ack(AckPayload { message_id: msg_id })))
        .await
        .unwrap();
    bob_w
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    assert_eq!(
        bob_r.read_frame().await.unwrap().unwrap().message,
        Message::Pong(PongPayload)
    );

    let audits = storage.list_audit_logs(20).await.unwrap();
    assert!(
        audits
            .iter()
            .any(|entry| entry.event_type == "tls_handshake_failed")
    );

    drop((alice_w, alice_r, bob_w, bob_r));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_rate_limiting_and_payload_size_enforcement() {
    let storage = Arc::new(InMemoryStorage::new());
    let security = SecurityConfig {
        rate_limit: RateLimitConfig {
            messages_per_sec: 1,
            burst_size: 4,
            typing_per_sec: 1,
            typing_burst_size: 1,
            auth_attempts_per_min: 10,
        },
        max_message_bytes: 32,
        ..SecurityConfig::default()
    };

    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server_with_security(Arc::clone(&storage) as Arc<dyn ChatStorage>, security)
        .await;

    let (mut alice_r, mut alice_w) = connect_authenticated_client(addr, &auth, "alice").await;

    // 4 pings exhaust general burst_size == 4; 5th yields 429 Too Many Requests.
    for _ in 0..4 {
        alice_w
            .write_frame(&Frame::new(Message::Ping(PingPayload)))
            .await
            .unwrap();
        assert_eq!(
            alice_r.read_frame().await.unwrap().unwrap().message,
            Message::Pong(PongPayload)
        );
    }
    alice_w
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await
        .unwrap();
    match alice_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_TOO_MANY_REQUESTS),
        other => panic!("expected 429 rate limit error, got {other:?}"),
    }

    // Separate client tests max_message_bytes == 32 (returns 413 Payload Too Large).
    let (mut bob_r, mut bob_w) = connect_authenticated_client(addr, &auth, "bob").await;
    bob_w
        .write_frame(&Frame::new(Message::PrivateMessage(
            PrivateMessagePayload::new("alice", "a".repeat(33)),
        )))
        .await
        .unwrap();
    match bob_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_PAYLOAD_TOO_LARGE),
        other => panic!("expected 413 payload too large error, got {other:?}"),
    }

    drop((alice_w, alice_r, bob_w, bob_r));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_rbac_db_roles_kick_ban_force_disconnect_and_audit_logs() {
    let storage = Arc::new(InMemoryStorage::new());
    storage.upsert_user("admin", "admin").await.unwrap();
    storage.upsert_user("moduser", "moderator").await.unwrap();
    storage.upsert_user("alice", "user").await.unwrap();

    let TestServer {
        addr,
        auth,
        room_manager,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server_with_storage(
        Arc::clone(&storage) as Arc<dyn ChatStorage>,
        storage::DEFAULT_HISTORY_LIMIT,
    )
    .await;

    let (mut admin_r, mut admin_w) = connect_authenticated_client(addr, &auth, "admin").await;
    let (mut mod_r, mut mod_w) = connect_authenticated_client(addr, &auth, "moduser").await;
    let (mut alice_r, mut alice_w) = connect_authenticated_client(addr, &auth, "alice").await;

    // Alice joins room 99, then moderator kicks alice.
    alice_w
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 99,
        })))
        .await
        .unwrap();
    assert_eq!(
        alice_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 99 })
    );
    assert_eq!(room_manager.subscriber_count(99), 1);

    mod_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::KickFromRoom {
                room_id: 99,
                target_username: "alice".to_string(),
            },
        })))
        .await
        .unwrap();
    assert_eq!(
        mod_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 99 })
    );
    match alice_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
        other => panic!("expected kick 403 error, got {other:?}"),
    }
    assert_eq!(room_manager.subscriber_count(99), 0);

    // Moderator tries to promote self to admin -> 403 denied.
    mod_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::SetUserRole {
                target_username: "moduser".to_string(),
                role: "admin".to_string(),
            },
        })))
        .await
        .unwrap();
    match mod_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
        other => panic!("expected 403 forbidden, got {other:?}"),
    }

    // Admin bans alice -> alice receives Error(403), gets force-disconnected, and reconnect is denied.
    admin_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::BanUser {
                target_username: "alice".to_string(),
                reason: "live tcp ban".to_string(),
            },
        })))
        .await
        .unwrap();
    assert_eq!(
        admin_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 0 })
    );
    match alice_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
        other => panic!("expected ban disconnect error, got {other:?}"),
    }
    assert_eq!(alice_r.read_frame().await.unwrap(), None);
    drop((alice_w, alice_r));

    let blocked_stream = TcpStream::connect(addr).await.unwrap();
    let (br, bw) = blocked_stream.into_split();
    let mut blocked_reader = FrameReader::new(br);
    let mut blocked_writer = FrameWriter::new(bw);
    let alice_token = auth
        .issue_token("alice", Role::User, Duration::from_secs(60))
        .unwrap();
    blocked_writer
        .write_frame(&Frame::new(Message::Auth(AuthPayload {
            username: "alice".to_string(),
            token: alice_token,
        })))
        .await
        .unwrap();
    assert_eq!(
        blocked_reader.read_frame().await.unwrap().unwrap().message,
        Message::AuthFailed(AuthFailedPayload)
    );
    assert_eq!(blocked_reader.read_frame().await.unwrap(), None);
    drop((blocked_writer, blocked_reader));

    // Admin unbans alice -> alice can reconnect cleanly.
    admin_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::UnbanUser {
                target_username: "alice".to_string(),
            },
        })))
        .await
        .unwrap();
    assert_eq!(
        admin_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 0 })
    );
    let (alice2_r, alice2_w) = connect_authenticated_client(addr, &auth, "alice").await;

    let audits = storage.list_audit_logs(50).await.unwrap();
    assert!(
        audits.iter().any(|entry| entry.event_type == "auth_failed"
            && entry.detail.as_deref() == Some("user_banned"))
    );
    assert!(
        audits
            .iter()
            .any(|entry| entry.event_type == "admin_set_user_role" && entry.outcome == "denied")
    );
    assert!(
        audits
            .iter()
            .any(|entry| entry.event_type == "admin_ban_user" && entry.outcome == "success")
    );

    drop((admin_w, admin_r, mod_w, mod_r, alice2_w, alice2_r));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_ip_auth_rate_limiting_persists_across_reconnects() {
    let storage = Arc::new(InMemoryStorage::new());
    let security = SecurityConfig {
        rate_limit: RateLimitConfig {
            auth_attempts_per_min: 2,
            ..RateLimitConfig::default()
        },
        ..SecurityConfig::default()
    };

    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server_with_security(Arc::clone(&storage) as Arc<dyn ChatStorage>, security)
        .await;

    // Two failed auth attempts across separate TCP sockets consume the per-IP auth burst (2).
    for attempt in 1..=2 {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, w) = stream.into_split();
        let mut reader = FrameReader::new(r);
        let mut writer = FrameWriter::new(w);
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: format!("attacker_{attempt}"),
                token: "invalid.jwt.token".to_string(),
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    // 3rd attempt on a fresh TCP reconnect from 127.0.0.1 is rejected with 429 Too Many Requests.
    let stream = TcpStream::connect(addr).await.unwrap();
    let (r, w) = stream.into_split();
    let mut reader = FrameReader::new(r);
    let mut writer = FrameWriter::new(w);
    let token = auth
        .issue_token("alice", Role::User, Duration::from_secs(60))
        .unwrap();
    writer
        .write_frame(&Frame::new(Message::Auth(AuthPayload {
            username: "alice".to_string(),
            token,
        })))
        .await
        .unwrap();
    match reader.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_TOO_MANY_REQUESTS),
        other => panic!("expected 429 too many auth attempts error, got {other:?}"),
    }
    assert_eq!(reader.read_frame().await.unwrap(), None);

    wait_for_zero_connections(&active_connections).await;
    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_cross_node_kick_and_ban_enforce_across_nodes() {
    let storage = Arc::new(InMemoryStorage::new());
    storage.upsert_user("admin", "admin").await.unwrap();
    storage.upsert_user("bob", "user").await.unwrap();

    let hub = InMemoryPubSubHub::default();
    let pubsub_a = Arc::new(hub.node("node-a"));
    let pubsub_b = Arc::new(hub.node("node-b"));

    let node_a = spawn_cluster_node(
        "node-a",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub_a.clone() as Arc<dyn PubSubBackend>,
    )
    .await;
    let node_b = spawn_cluster_node(
        "node-b",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub_b.clone() as Arc<dyn PubSubBackend>,
    )
    .await;

    let (mut admin_r, mut admin_w) =
        connect_authenticated_client(node_a.addr, &node_a.auth, "admin").await;
    let (mut bob_r, mut bob_w) =
        connect_authenticated_client(node_b.addr, &node_b.auth, "bob").await;

    // Both join room 77 on different nodes.
    admin_w
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 77,
        })))
        .await
        .unwrap();
    assert_eq!(
        admin_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 77 })
    );
    bob_w
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 77,
        })))
        .await
        .unwrap();
    assert_eq!(
        bob_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 77 })
    );

    // Admin on node-a kicks Bob on node-b from room 77.
    admin_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::KickFromRoom {
                room_id: 77,
                target_username: "bob".to_string(),
            },
        })))
        .await
        .unwrap();
    assert_eq!(
        admin_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 77 })
    );
    match bob_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => {
            assert_eq!(err.code, ERR_FORBIDDEN);
            assert!(err.message.contains("kicked from room 77 by admin"));
        }
        other => panic!("expected cross-node kick 403 error, got {other:?}"),
    }

    // Bob is no longer subscribed to room 77 on node-b.
    bob_w
        .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            77,
            "am i still in?",
        ))))
        .await
        .unwrap();
    match bob_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
        other => panic!("expected 403 not subscribed after kick, got {other:?}"),
    }

    // Admin on node-a bans Bob -> Bob on node-b is force-disconnected immediately across nodes.
    admin_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::BanUser {
                target_username: "bob".to_string(),
                reason: "cross-node abuse".to_string(),
            },
        })))
        .await
        .unwrap();
    assert_eq!(
        admin_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 0 })
    );
    match bob_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => {
            assert_eq!(err.code, ERR_FORBIDDEN);
            assert!(err.message.contains("account banned: cross-node abuse"));
        }
        other => panic!("expected cross-node ban 403 error, got {other:?}"),
    }
    assert_eq!(bob_r.read_frame().await.unwrap(), None);
    drop((bob_w, bob_r));

    // Reconnecting to node-b with a valid JWT is rejected because DB banned=true.
    let blocked_stream = TcpStream::connect(node_b.addr).await.unwrap();
    let (br, bw) = blocked_stream.into_split();
    let mut blocked_r = FrameReader::new(br);
    let mut blocked_w = FrameWriter::new(bw);
    let bob_token = node_b
        .auth
        .issue_token("bob", Role::User, Duration::from_secs(60))
        .unwrap();
    blocked_w
        .write_frame(&Frame::new(Message::Auth(AuthPayload {
            username: "bob".to_string(),
            token: bob_token,
        })))
        .await
        .unwrap();
    assert_eq!(
        blocked_r.read_frame().await.unwrap().unwrap().message,
        Message::AuthFailed(AuthFailedPayload)
    );
    assert_eq!(blocked_r.read_frame().await.unwrap(), None);
    drop((blocked_w, blocked_r));

    drop((admin_w, admin_r));
    wait_for_zero_connections(&node_a.active_connections).await;
    wait_for_zero_connections(&node_b.active_connections).await;

    node_a.shutdown_tx.send(()).unwrap();
    node_b.shutdown_tx.send(()).unwrap();
    node_a.server_handle.await.unwrap().unwrap();
    node_b.server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_horizontal_scaling_three_nodes_partitioning_and_failover() {
    let storage = Arc::new(InMemoryStorage::new());
    let pubsub_hub = InMemoryPubSubHub::default();
    let pubsub1 = Arc::new(pubsub_hub.node("node-1"));
    let pubsub2 = Arc::new(pubsub_hub.node("node-2"));
    let pubsub3 = Arc::new(pubsub_hub.node("node-3"));

    let cluster_hub = InMemoryClusterHub::default();
    let cluster1 = Arc::new(
        cluster_hub
            .register_node(
                NodeInfo::new("node-1".to_string(), "eu-west-1".to_string(), 0)
                    .with_advertise_addr("chat-node-1:8080"),
                Duration::from_millis(50),
                Duration::from_millis(250),
            )
            .unwrap(),
    );
    let cluster2 = Arc::new(
        cluster_hub
            .register_node(
                NodeInfo::new("node-2".to_string(), "eu-west-1".to_string(), 0)
                    .with_advertise_addr("chat-node-2:8080"),
                Duration::from_millis(50),
                Duration::from_millis(250),
            )
            .unwrap(),
    );
    let cluster3 = Arc::new(
        cluster_hub
            .register_node(
                NodeInfo::new("node-3".to_string(), "eu-west-1".to_string(), 0)
                    .with_advertise_addr("chat-node-3:8080"),
                Duration::from_millis(50),
                Duration::from_millis(250),
            )
            .unwrap(),
    );

    let node1 = spawn_cluster_node_with_membership(
        "node-1",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub1.clone() as Arc<dyn PubSubBackend>,
        cluster1.clone() as Arc<dyn ClusterMembership>,
    )
    .await;
    let node2 = spawn_cluster_node_with_membership(
        "node-2",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub2.clone() as Arc<dyn PubSubBackend>,
        cluster2.clone() as Arc<dyn ClusterMembership>,
    )
    .await;
    let node3 = spawn_cluster_node_with_membership(
        "node-3",
        storage.clone() as Arc<dyn ChatStorage>,
        pubsub3.clone() as Arc<dyn PubSubBackend>,
        cluster3.clone() as Arc<dyn ClusterMembership>,
    )
    .await;

    // Wait for all 3 stateless nodes to converge on the identical 3-node consistent hash ring.
    let expected_three = vec![
        "node-1".to_string(),
        "node-2".to_string(),
        "node-3".to_string(),
    ];
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if node1.room_partitioner.active_nodes() == expected_three
                && node2.room_partitioner.active_nodes() == expected_three
                && node3.room_partitioner.active_nodes() == expected_three
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("timed out waiting for 3-node consistent hash ring convergence");

    let mut observed_owners = std::collections::BTreeSet::new();
    for room_id in 1..=50u64 {
        let o1 = node1.room_partitioner.owner_for_room(room_id).unwrap();
        let o2 = node2.room_partitioner.owner_for_room(room_id).unwrap();
        let o3 = node3.room_partitioner.owner_for_room(room_id).unwrap();
        assert_eq!(o1, o2);
        assert_eq!(o2, o3);
        observed_owners.insert(o1);
    }
    assert_eq!(observed_owners.len(), 3);

    // Connect 3 clients distributed across all 3 stateless nodes (simulating L4 load balancing).
    let (mut alice_r, mut alice_w) =
        connect_authenticated_client(node1.addr, &node1.auth, "alice").await;
    let (mut bob_r, mut bob_w) = connect_authenticated_client(node2.addr, &node2.auth, "bob").await;
    let (mut carol_r, mut carol_w) =
        connect_authenticated_client(node3.addr, &node3.auth, "carol").await;

    for (r, w) in [
        (&mut alice_r, &mut alice_w),
        (&mut bob_r, &mut bob_w),
        (&mut carol_r, &mut carol_w),
    ] {
        w.write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 100,
        })))
        .await
        .unwrap();
        assert_eq!(
            r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(AckPayload { message_id: 100 })
        );
    }

    alice_w
        .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            100,
            "hello-3-node-cluster",
        ))))
        .await
        .unwrap();
    let msg1_id = match alice_r.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    let expected1 = Message::RoomMessage(
        RoomMessagePayload::new(100, "hello-3-node-cluster").with_message_id(msg1_id),
    );
    assert_eq!(
        bob_r.read_frame().await.unwrap().unwrap().message,
        expected1
    );
    assert_eq!(
        carol_r.read_frame().await.unwrap().unwrap().message,
        expected1
    );

    // Gracefully scale down node-3 and verify node-1 & node-2 reconcile the ring and keep serving.
    drop((carol_w, carol_r));
    wait_for_zero_connections(&node3.active_connections).await;
    node3.shutdown_tx.send(()).unwrap();
    node3.server_handle.await.unwrap().unwrap();

    let expected_two = vec!["node-1".to_string(), "node-2".to_string()];
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if node1.room_partitioner.active_nodes() == expected_two
                && node2.room_partitioner.active_nodes() == expected_two
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("timed out waiting for 2-node ring convergence after scale-in");

    for room_id in 1..=50u64 {
        let o1 = node1.room_partitioner.owner_for_room(room_id).unwrap();
        let o2 = node2.room_partitioner.owner_for_room(room_id).unwrap();
        assert_eq!(o1, o2);
        assert_ne!(o1, "node-3");
    }

    bob_w
        .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            100,
            "still-healthy-after-scale-in",
        ))))
        .await
        .unwrap();
    let msg2_id = match bob_r.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => ack.message_id,
        other => panic!("expected Ack, got {other:?}"),
    };
    assert_eq!(
        alice_r.read_frame().await.unwrap().unwrap().message,
        Message::RoomMessage(
            RoomMessagePayload::new(100, "still-healthy-after-scale-in").with_message_id(msg2_id),
        )
    );

    drop((alice_w, alice_r, bob_w, bob_r));
    wait_for_zero_connections(&node1.active_connections).await;
    wait_for_zero_connections(&node2.active_connections).await;

    node1.shutdown_tx.send(()).unwrap();
    node2.shutdown_tx.send(()).unwrap();
    node1.server_handle.await.unwrap().unwrap();
    node2.server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_proxy_protocol_v2_isolates_per_client_ip_rate_limits_behind_lb() {
    let storage = Arc::new(InMemoryStorage::new());
    let security = SecurityConfig {
        trust_proxy_protocol: true,
        rate_limit: RateLimitConfig {
            auth_attempts_per_min: 1,
            ..RateLimitConfig::default()
        },
        ..SecurityConfig::default()
    };

    let TestServer {
        addr,
        auth,
        active_connections,
        shutdown_tx,
        server_handle,
        ..
    } = spawn_test_server_with_security(Arc::clone(&storage) as Arc<dyn ChatStorage>, security)
        .await;

    // Bare TCP health probe (connect + immediate EOF) closes cleanly without writing audit spam.
    let probe = TcpStream::connect(addr).await.unwrap();
    drop(probe);

    let dst = addr;
    let client_a_1: SocketAddr = "203.0.113.10:50001".parse().unwrap();
    let client_a_2: SocketAddr = "203.0.113.10:50002".parse().unwrap();
    let client_b: SocketAddr = "203.0.113.20:50003".parse().unwrap();

    // Client A attempt 1 (bad JWT) -> AuthFailed, consumes Client A's 1/min IP auth token.
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(&encode_proxy_v2_header(client_a_1, dst))
            .await
            .unwrap();
        let (r, w) = stream.into_split();
        let mut reader = FrameReader::new(r);
        let mut writer = FrameWriter::new(w);
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "attacker".to_string(),
                token: "bad.jwt".to_string(),
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthFailed(AuthFailedPayload)
        );
        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    // Client A attempt 2 (reconnect from same real IP 203.0.113.10) -> 429 Too Many Requests.
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(&encode_proxy_v2_header(client_a_2, dst))
            .await
            .unwrap();
        let (r, w) = stream.into_split();
        let mut reader = FrameReader::new(r);
        let mut writer = FrameWriter::new(w);
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "attacker".to_string(),
                token: "bad.jwt".to_string(),
            })))
            .await
            .unwrap();
        match reader.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_TOO_MANY_REQUESTS),
            other => panic!("expected 429 for rate-limited Client A, got {other:?}"),
        }
        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    // Client B (different real IP 203.0.113.20 behind the same LB) authenticates cleanly -> AuthOk!
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(&encode_proxy_v2_header(client_b, dst))
            .await
            .unwrap();
        let (r, w) = stream.into_split();
        let mut reader = FrameReader::new(r);
        let mut writer = FrameWriter::new(w);
        let token = auth
            .issue_token("bob", Role::User, Duration::from_secs(60))
            .unwrap();
        writer
            .write_frame(&Frame::new(Message::Auth(AuthPayload {
                username: "bob".to_string(),
                token,
            })))
            .await
            .unwrap();
        assert_eq!(
            reader.read_frame().await.unwrap().unwrap().message,
            Message::AuthOk(AuthOkPayload)
        );
    }

    let audits = storage.list_audit_logs(20).await.unwrap();
    assert!(
        !audits
            .iter()
            .any(|entry| entry.event_type == "proxy_protocol_failed")
    );

    wait_for_zero_connections(&active_connections).await;
    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8(buf).unwrap()
}

#[tokio::test]
async fn tcp_observability_metrics_health_readyz_alerts_and_otlp_export() {
    // 1. Start a loopback mock OTLP/HTTP collector to verify real OTLP/JSON span export.
    let otlp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let otlp_addr = otlp_listener.local_addr().unwrap();
    let (otlp_tx, otlp_rx) = oneshot::channel::<String>();
    let otlp_mock = tokio::spawn(async move {
        let (mut sock, _) = otlp_listener.accept().await.unwrap();
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
            let text = String::from_utf8_lossy(&req_buf);
            if text.contains("resourceSpans") && text.contains("chat.handle_frame") {
                break;
            }
        }
        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = otlp_tx.send(String::from_utf8_lossy(&req_buf).into_owned());
    });

    // 2. Configure low error-rate spike threshold so the test can deterministically trigger an alert.
    let obs_cfg = ObservabilityConfig {
        error_rate_window_secs: 60,
        error_rate_threshold_pct: 20,
        error_rate_min_samples: 4,
        alert_cooldown_secs: 60,
        ..ObservabilityConfig::default()
    };
    let metrics = ServerMetrics::new("obs-node", "eu-west-1", &obs_cfg);
    let tracer = OtlpTracer::spawn_http_exporter(
        format!("http://{otlp_addr}/v1/traces"),
        "chat-node",
        "obs-node",
    )
    .unwrap();

    // 3. Start ObservabilityServer (/metrics, /healthz, /readyz, /alerts) + chat Server.
    let obs_server = ObservabilityServer::new("127.0.0.1", 0, metrics.clone());
    let obs_listener = obs_server.bind().await.unwrap();
    let obs_addr = obs_listener.local_addr().unwrap();
    let (obs_shutdown_tx, obs_shutdown_rx) = watch::channel(false);
    let obs_handle = tokio::spawn(async move {
        obs_server
            .run_with_listener(obs_listener, obs_shutdown_rx)
            .await
            .unwrap();
    });

    let auth = Arc::new(JwtAuthenticator::from_secret("obs-secret").unwrap());
    let server = Server::new(
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
        },
        NodeInfo::new("obs-node".to_string(), "eu-west-1".to_string(), 0),
        Arc::clone(&auth) as Arc<dyn auth::Authenticator>,
    )
    .with_metrics(metrics.clone())
    .with_tracer(tracer);
    let chat_listener = server.bind().await.unwrap();
    let chat_addr = chat_listener.local_addr().unwrap();
    let active_connections = server.active_connections_counter();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
        server
            .run_with_listener(chat_listener, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    // Wait briefly until server marks itself ready.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !metrics.is_ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let health = http_get(obs_addr, "/healthz").await;
    assert!(health.starts_with("HTTP/1.1 200 OK"));
    assert!(health.contains("\"status\":\"ok\""));
    assert!(health.contains("\"node_id\":\"obs-node\""));

    let ready = http_get(obs_addr, "/readyz").await;
    assert!(ready.starts_with("HTTP/1.1 200 OK"));
    assert!(ready.contains("\"ready\":true"));

    // Connect an authenticated client, send a room message, then trigger 4xx errors to trip alert.
    let (mut alice_r, mut alice_w) = connect_authenticated_client(chat_addr, &auth, "alice").await;
    alice_w
        .write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 1,
        })))
        .await
        .unwrap();
    assert_eq!(
        alice_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 1 })
    );
    alice_w
        .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
            1,
            "obs-hello",
        ))))
        .await
        .unwrap();
    assert!(matches!(
        alice_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(_)
    ));

    // Trigger 3 forbidden room-message errors (room 999 not joined) -> pushes error rate >= 20%.
    for _ in 0..3 {
        alice_w
            .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                999, "denied",
            ))))
            .await
            .unwrap();
        match alice_r.read_frame().await.unwrap().unwrap().message {
            Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
            other => panic!("expected 403 error, got {other:?}"),
        }
    }

    let prom = http_get(obs_addr, "/metrics").await;
    assert!(prom.starts_with("HTTP/1.1 200 OK"));
    assert!(prom.contains("chat_active_connections 1"));
    assert!(prom.contains("chat_messages_total{kind=\"room\"} 4"));
    assert!(prom.contains("chat_errors_total{class=\"4xx\"} 3"));
    assert!(prom.contains("chat_error_rate_alert_active 1"));
    assert!(prom.contains("chat_frame_handle_duration_seconds_bucket{le=\"+Inf\"}"));

    let alerts = http_get(obs_addr, "/alerts").await;
    assert!(alerts.starts_with("HTTP/1.1 200 OK"));
    assert!(alerts.contains("\"alert_active\":true"));
    assert!(alerts.contains("\"alerts_triggered_total\":1"));

    let not_found = http_get(obs_addr, "/unknown").await;
    assert!(not_found.starts_with("HTTP/1.1 404 Not Found"));

    // Shut down chat server -> /readyz flips immediately to 503 Service Unavailable.
    drop((alice_w, alice_r));
    wait_for_zero_connections(&active_connections).await;
    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();

    let not_ready = http_get(obs_addr, "/readyz").await;
    assert!(not_ready.starts_with("HTTP/1.1 503 Service Unavailable"));
    assert!(not_ready.contains("\"ready\":false"));

    // Verify OTLP/HTTP collector received the exported span batch.
    let otlp_payload = tokio::time::timeout(Duration::from_secs(5), otlp_rx)
        .await
        .expect("timed out waiting for OTLP span export")
        .unwrap();
    assert!(otlp_payload.contains("POST /v1/traces"));
    assert!(otlp_payload.contains("chat.handle_frame"));
    otlp_mock.await.unwrap();

    let _ = obs_shutdown_tx.send(true);
    obs_handle.await.unwrap();
}

#[tokio::test]
async fn tcp_max_connections_cap_rejects_excess_and_updates_metrics() {
    let auth = Arc::new(JwtAuthenticator::from_secret("perf-secret").unwrap());
    let metrics = ServerMetrics::new("perf-node", "local", &ObservabilityConfig::default());
    let perf = PerformanceConfig {
        max_connections: 2,
        outbound_channel_capacity: 16,
        slow_consumer_timeout_ms: 25,
        socket_read_buf_bytes: 1024,
        ..PerformanceConfig::default()
    };

    let server = Server::new(
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
        },
        NodeInfo::new("perf-node".to_string(), "local".to_string(), 0),
        Arc::clone(&auth) as Arc<dyn auth::Authenticator>,
    )
    .with_performance_config(perf)
    .with_metrics(metrics.clone());
    let listener = server.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let active_connections = server.active_connections_counter();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
        server
            .run_with_listener(listener, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    // Connections 1 and 2 authenticate cleanly (fills max_connections == 2).
    let (r1, w1) = connect_authenticated_client(addr, &auth, "alice").await;
    let (r2, w2) = connect_authenticated_client(addr, &auth, "bob").await;
    assert_eq!(active_connections.load(Ordering::Relaxed), 2);

    // Connection 3 exceeds max_connections == 2 -> immediately dropped by server.
    let overflow = TcpStream::connect(addr).await.unwrap();
    let (or, ow) = overflow.into_split();
    let mut overflow_r = FrameReader::new(or);
    let mut overflow_w = FrameWriter::new(ow);
    let _ = overflow_w
        .write_frame(&Frame::new(Message::Ping(PingPayload)))
        .await;
    assert!(matches!(overflow_r.read_frame().await, Ok(None) | Err(_)));

    let prom = metrics.render_prometheus();
    assert!(prom.contains("chat_connections_rejected_total{reason=\"max_connections\"} 1"));
    assert!(prom.contains("chat_backpressure_dropped_total 0"));

    drop((r1, w1, r2, w2, overflow_r, overflow_w));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_media_presign_read_receipts_paginated_history_and_gdpr_purge() {
    let auth = Arc::new(JwtAuthenticator::from_secret("enterprise-test-secret").unwrap());
    let storage = Arc::new(InMemoryStorage::new());
    let media_storage = Arc::new(InMemoryMediaStorage::new("chat-media"));

    let server = Server::new(
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
        },
        NodeInfo::new("enterprise-node".to_string(), "local".to_string(), 0),
        auth.clone(),
    )
    .with_storage(storage.clone())
    .with_media_storage(media_storage)
    .with_room_history_limit(10);

    let listener = server.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let active_connections = server.active_connections_counter();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
        server
            .run_with_listener(listener, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    storage.upsert_user("alice", "admin").await.unwrap();
    let (mut alice_r, mut alice_w) = connect_authenticated_client(addr, &auth, "alice").await;
    let (mut bob_r, mut bob_w) = connect_authenticated_client(addr, &auth, "bob").await;

    // 1. S3 presigned media URL upload/download + path traversal rejection.
    alice_w
        .write_frame(&Frame::new(Message::MediaRequest(MediaRequestPayload {
            operation: MediaOperation::Upload,
            key: "attachments/room-9/pic.bin".to_string(),
        })))
        .await
        .unwrap();
    match alice_r.read_frame().await.unwrap().unwrap().message {
        Message::MediaResponse(resp) => {
            assert_eq!(resp.operation, MediaOperation::Upload);
            assert!(resp.url.contains("attachments/room-9/pic.bin"));
            assert_eq!(resp.expires_in_secs, 900);
        }
        other => panic!("expected MediaResponse, got {other:?}"),
    }

    alice_w
        .write_frame(&Frame::new(Message::MediaRequest(MediaRequestPayload {
            operation: MediaOperation::Download,
            key: "../etc/passwd".to_string(),
        })))
        .await
        .unwrap();
    match alice_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, 400),
        other => panic!("expected 400 Error for invalid media key, got {other:?}"),
    }

    // 2. Join room 9, send 3 messages, verify ReadReceipt broadcast & persistence.
    for (r, w) in [(&mut alice_r, &mut alice_w), (&mut bob_r, &mut bob_w)] {
        w.write_frame(&Frame::new(Message::JoinRoom(JoinRoomPayload {
            room_id: 9,
        })))
        .await
        .unwrap();
        assert!(matches!(
            r.read_frame().await.unwrap().unwrap().message,
            Message::Ack(_)
        ));
    }

    let mut msg_ids = Vec::new();
    for i in 1..=3 {
        alice_w
            .write_frame(&Frame::new(Message::RoomMessage(RoomMessagePayload::new(
                9,
                format!("cipher-msg-{i}"),
            ))))
            .await
            .unwrap();
        let ack_id = match alice_r.read_frame().await.unwrap().unwrap().message {
            Message::Ack(ack) => ack.message_id,
            other => panic!("expected Ack, got {other:?}"),
        };
        msg_ids.push(ack_id);
        assert!(matches!(
            bob_r.read_frame().await.unwrap().unwrap().message,
            Message::RoomMessage(_)
        ));
    }

    bob_w
        .write_frame(&Frame::new(Message::ReadReceipt(ReadReceiptPayload {
            message_id: msg_ids[2],
            room_id: Some(9),
            reader: "spoofed".to_string(),
        })))
        .await
        .unwrap();
    assert_eq!(
        bob_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload {
            message_id: msg_ids[2]
        })
    );
    assert_eq!(
        alice_r.read_frame().await.unwrap().unwrap().message,
        Message::ReadReceipt(ReadReceiptPayload {
            message_id: msg_ids[2],
            room_id: Some(9),
            reader: "bob".to_string(),
        })
    );
    assert_eq!(
        storage.list_read_receipts(msg_ids[2]).await.unwrap(),
        vec!["bob".to_string()]
    );

    // 3. On-demand paginated history fetch strictly before msg_ids[2] with limit 2.
    bob_w
        .write_frame(&Frame::new(Message::FetchHistory(FetchHistoryPayload {
            room_id: 9,
            before_message_id: Some(msg_ids[2]),
            limit: 2,
        })))
        .await
        .unwrap();
    let h1 = bob_r.read_frame().await.unwrap().unwrap().message;
    let h2 = bob_r.read_frame().await.unwrap().unwrap().message;
    let h_ack = bob_r.read_frame().await.unwrap().unwrap().message;
    assert_eq!(
        h1,
        Message::RoomMessage(
            RoomMessagePayload::new(9, "cipher-msg-1").with_message_id(msg_ids[0])
        )
    );
    assert_eq!(
        h2,
        Message::RoomMessage(
            RoomMessagePayload::new(9, "cipher-msg-2").with_message_id(msg_ids[1])
        )
    );
    assert_eq!(h_ack, Message::Ack(AckPayload { message_id: 2 }));

    // 4. GDPR delete: bob cannot delete alice (403), bob can delete own data, admin can purge.
    bob_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::DeleteUserData {
                target_username: "alice".to_string(),
            },
        })))
        .await
        .unwrap();
    match bob_r.read_frame().await.unwrap().unwrap().message {
        Message::Error(err) => assert_eq!(err.code, ERR_FORBIDDEN),
        other => panic!("expected 403 Error, got {other:?}"),
    }

    bob_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::DeleteUserData {
                target_username: "bob".to_string(),
            },
        })))
        .await
        .unwrap();
    match bob_r.read_frame().await.unwrap().unwrap().message {
        Message::Ack(ack) => assert!(ack.message_id >= 1),
        other => panic!("expected GDPR self-delete Ack, got {other:?}"),
    }
    assert!(storage.get_user_by_username("bob").await.unwrap().is_none());

    alice_w
        .write_frame(&Frame::new(Message::AdminAction(AdminActionPayload {
            command: AdminCommand::PurgeExpiredMessages { older_than_secs: 0 },
        })))
        .await
        .unwrap();
    assert_eq!(
        alice_r.read_frame().await.unwrap().unwrap().message,
        Message::Ack(AckPayload { message_id: 3 })
    );
    assert!(storage.fetch_room_history(9, 10).await.unwrap().is_empty());

    drop((alice_r, alice_w, bob_r, bob_w));
    wait_for_zero_connections(&active_connections).await;

    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
}
