use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use auth::{Claims, JwtAuthenticator, Role};
use cluster::{ClusterEvent, ClusterMembership, InMemoryClusterHub, NodeInfo};
use config::{ReliabilityConfig, ServerConfig};
use protocol::{
    AckPayload, AuthFailedPayload, AuthOkPayload, AuthPayload, Frame, HEADER_SIZE, JoinRoomPayload,
    LeaveRoomPayload, MAGIC, Message, MessageType, PingPayload, PongPayload, PresenceQueryPayload,
    PresenceSubscribePayload, PresenceUpdatePayload, PrivateMessagePayload, RoomMessagePayload,
    TypingIndicatorPayload, TypingTarget, Version,
};
use pubsub::{InMemoryPubSubHub, PubSubBackend};
use server::{
    ERR_NOT_FOUND, ERR_PROTOCOL_ERROR, ERR_UNAUTHORIZED, FrameReader, FrameWriter, RoomManager,
    Server, SessionRegistry,
};
use storage::{ChatStorage, InMemoryStorage};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;

struct TestServer {
    addr: SocketAddr,
    auth: Arc<JwtAuthenticator>,
    room_manager: RoomManager,
    session_registry: SessionRegistry,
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
    let listener = server.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let room_manager = server.room_manager().clone();
    let session_registry = server.session_registry().clone();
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
