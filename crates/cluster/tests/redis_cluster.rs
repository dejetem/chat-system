use std::time::Duration;

use cluster::{ClusterEvent, ClusterMembership, NodeInfo, RedisClusterMembership};
use config::RedisConfig;
use tokio::time::timeout;

fn test_redis_url() -> Option<String> {
    if let Ok(url) = std::env::var("TEST_REDIS_URL") {
        let trimmed = url.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if std::env::var("RUN_REDIS_TESTS").as_deref() == Ok("1")
        && let Ok(url) = std::env::var("REDIS_URL")
    {
        let trimmed = url.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

#[tokio::test]
async fn redis_cluster_register_discover_ttl_expiry_and_graceful_leave() {
    let Some(redis_url) = test_redis_url() else {
        return;
    };

    let prefix = format!(
        "cluster-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let mut cfg = RedisConfig::from_url(redis_url);
    cfg.key_prefix = prefix;

    let node_a = RedisClusterMembership::connect_with_durations(
        &cfg,
        NodeInfo::new("node-a".to_string(), "eu-west-1".to_string(), 8081),
        Duration::from_millis(50),
        Duration::from_millis(200),
    )
    .await
    .unwrap();
    let node_b = RedisClusterMembership::connect_with_durations(
        &cfg,
        NodeInfo::new("node-b".to_string(), "us-east-1".to_string(), 8082),
        Duration::from_millis(50),
        Duration::from_millis(160),
    )
    .await
    .unwrap();
    let node_c = RedisClusterMembership::connect_with_durations(
        &cfg,
        NodeInfo::new("node-c".to_string(), "ap-south-1".to_string(), 8083),
        Duration::from_millis(50),
        Duration::from_millis(200),
    )
    .await
    .unwrap();

    let mut rx_a = node_a.subscribe_events();
    node_a.register_self().await.unwrap();
    node_b.register_self().await.unwrap();
    node_c.register_self().await.unwrap();

    let discovered = node_a.discover_nodes().await.unwrap();
    assert_eq!(discovered.len(), 3);
    assert!(node_a.reap_expired_nodes().await.unwrap().is_empty());

    // Keep node-a and node-c alive via heartbeats while letting node-b expire without deregistering.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        node_a.refresh_heartbeat(1).await.unwrap();
        node_c.refresh_heartbeat(0).await.unwrap();
    }

    let expired = node_a.reap_expired_nodes().await.unwrap();
    assert_eq!(expired, vec!["node-b".to_string()]);

    let mut saw_expired = false;
    while let Ok(Ok(ev)) = timeout(Duration::from_millis(50), rx_a.recv()).await {
        if ev
            == (ClusterEvent::NodeExpired {
                node_id: "node-b".to_string(),
            })
        {
            saw_expired = true;
            break;
        }
    }
    assert!(saw_expired, "expected NodeExpired event for node-b");

    // Graceful leave by node-c produces NodeLeft and no spurious expiry.
    node_c.deregister_self().await.unwrap();
    assert!(node_a.reap_expired_nodes().await.unwrap().is_empty());
    let ev = timeout(Duration::from_millis(200), rx_a.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ev,
        ClusterEvent::NodeLeft {
            node_id: "node-c".to_string()
        }
    );

    node_a.deregister_self().await.unwrap();
}
