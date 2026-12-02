use config::DatabaseConfig;
use storage::{ChatStorage, NewAuditLog, NewPrivateMessage, NewRoomMessage, PgStorage};
use uuid::Uuid;

fn test_database_url() -> Option<String> {
    if let Ok(url) = std::env::var("TEST_DATABASE_URL") {
        let trimmed = url.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if std::env::var("RUN_POSTGRES_TESTS").as_deref() == Ok("1")
        && let Ok(url) = std::env::var("DATABASE_URL")
    {
        let trimmed = url.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

#[tokio::test]
async fn postgres_migrations_room_ciphertext_history_and_offline_flush() {
    let Some(database_url) = test_database_url() else {
        return;
    };

    let storage = PgStorage::connect_with_config(&DatabaseConfig::from_url(database_url))
        .await
        .expect("failed to connect to test Postgres database");
    storage.migrate().await.expect("failed to run migrations");

    let tag = Uuid::new_v4().simple().to_string();
    let alice = format!("alice-{tag}");
    let bob = format!("bob-{tag}");
    let room_id =
        900_000_000 + u64::from(u32::from_be_bytes(tag.as_bytes()[..4].try_into().unwrap()));

    let stored_alice = storage.upsert_user(&alice, "user").await.unwrap();
    let stored_bob = storage.upsert_user(&bob, "moderator").await.unwrap();
    assert_eq!(stored_bob.role, "moderator");
    assert!(!stored_bob.banned);

    // ensure_user_on_login must preserve existing authoritative DB role and ban state.
    let preserved_bob = storage.ensure_user_on_login(&bob, "user").await.unwrap();
    assert_eq!(preserved_bob.role, "moderator");

    // Promote, ban, and unban lifecycle + durable audit logs.
    let promoted = storage.update_user_role(&alice, "admin").await.unwrap();
    assert_eq!(promoted.role, "admin");
    let banned = storage
        .set_user_banned(&alice, true, Some("abuse check"))
        .await
        .unwrap();
    assert!(banned.banned);
    assert_eq!(banned.ban_reason.as_deref(), Some("abuse check"));
    let unbanned = storage.set_user_banned(&alice, false, None).await.unwrap();
    assert!(!unbanned.banned);
    assert_eq!(unbanned.ban_reason, None);
    storage.update_user_role(&alice, "user").await.unwrap();

    let audit = storage
        .record_audit_log(NewAuditLog {
            event_type: "pg_security_test".to_string(),
            actor_username: Some(alice.clone()),
            actor_role: Some("user".to_string()),
            target_username: Some(bob.clone()),
            room_id: Some(room_id),
            peer_addr: Some("127.0.0.1:42000".to_string()),
            outcome: "success".to_string(),
            detail: Some("migration 0003 verified".to_string()),
        })
        .await
        .unwrap();
    assert!(audit.id > 0);
    let logs = storage.list_audit_logs(10).await.unwrap();
    assert!(logs.iter().any(|entry| entry.id == audit.id));

    storage
        .ensure_room(room_id, Some("encrypted-test-room"), Some(stored_alice.id))
        .await
        .unwrap();

    // Verify arbitrary opaque non-UTF8 ciphertext round-trips untouched via BYTEA.
    let raw_cipher_1 = vec![0xca, 0xfe, 0x00, 0x01, 0xff];
    let raw_cipher_2 = vec![0xde, 0xad, 0xbe, 0xef];
    let r1 = storage
        .store_room_message_idempotent(NewRoomMessage {
            sender_username: alice.clone(),
            room_id,
            ciphertext: raw_cipher_1.clone(),
            media_key: None,
            client_msg_id: Some("pg-room-dedup-1".to_string()),
        })
        .await
        .unwrap();
    assert!(!r1.deduplicated);
    let r1_dup = storage
        .store_room_message_idempotent(NewRoomMessage {
            sender_username: alice.clone(),
            room_id,
            ciphertext: raw_cipher_1.clone(),
            media_key: None,
            client_msg_id: Some("pg-room-dedup-1".to_string()),
        })
        .await
        .unwrap();
    assert!(r1_dup.deduplicated);
    assert_eq!(r1_dup.message.message_id, r1.message.message_id);

    storage
        .store_room_message(NewRoomMessage {
            sender_username: bob.clone(),
            room_id,
            ciphertext: raw_cipher_2.clone(),
            media_key: Some("attachments/room-blob.bin".to_string()),
            client_msg_id: None,
        })
        .await
        .unwrap();

    let history = storage.fetch_room_history(room_id, 10).await.unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].ciphertext, raw_cipher_1);
    assert_eq!(history[1].ciphertext, raw_cipher_2);
    assert_eq!(
        history[1].media_key.as_deref(),
        Some("attachments/room-blob.bin")
    );

    let dm_stored = storage
        .store_private_message(NewPrivateMessage {
            sender_username: alice.clone(),
            recipient_username: bob.clone(),
            ciphertext: b"offline-dm-cipher".to_vec(),
            media_key: None,
            client_msg_id: Some("pg-dm-1".to_string()),
            queue_offline: true,
        })
        .await
        .unwrap();
    assert_eq!(storage.offline_message_count(&bob).await.unwrap(), 1);
    assert_eq!(storage.list_offline_messages(&bob).await.unwrap().len(), 1);
    assert_eq!(storage.offline_message_count(&bob).await.unwrap(), 1);

    // Explicitly acknowledge message -> clears offline queue and records idempotent ack.
    assert!(
        !storage
            .is_message_acked(&bob, dm_stored.message_id)
            .await
            .unwrap()
    );
    assert!(
        storage
            .ack_message(&bob, dm_stored.message_id)
            .await
            .unwrap()
    );
    assert!(
        !storage
            .ack_message(&bob, dm_stored.message_id)
            .await
            .unwrap()
    );
    assert!(
        storage
            .is_message_acked(&bob, dm_stored.message_id)
            .await
            .unwrap()
    );
    assert_eq!(storage.offline_message_count(&bob).await.unwrap(), 0);
    assert!(
        !storage
            .enqueue_offline_message(&bob, dm_stored.message_id)
            .await
            .unwrap()
    );

    storage
        .store_private_message(NewPrivateMessage {
            sender_username: alice.clone(),
            recipient_username: bob.clone(),
            ciphertext: b"offline-dm-flush".to_vec(),
            media_key: None,
            client_msg_id: None,
            queue_offline: true,
        })
        .await
        .unwrap();
    let flushed = storage.flush_offline_messages(&bob).await.unwrap();
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].ciphertext, b"offline-dm-flush");
    assert_eq!(storage.offline_message_count(&bob).await.unwrap(), 0);

    // Clean up test rows.
    let room_id_i64 = i64::try_from(room_id).unwrap();
    sqlx::query("DELETE FROM rooms WHERE id = $1")
        .bind(room_id_i64)
        .execute(storage.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE username IN ($1, $2)")
        .bind(&alice)
        .bind(&bob)
        .execute(storage.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(audit.id)
        .execute(storage.pool())
        .await
        .unwrap();
}
