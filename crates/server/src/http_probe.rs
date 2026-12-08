use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::metrics::ServerMetrics;

const MAX_HTTP_REQUEST_BYTES: usize = 8192;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Lightweight HTTP/1.1 observability server exposing `/metrics`, `/healthz`, `/readyz`, and `/alerts`.
pub struct ObservabilityServer {
    bind_addr: String,
    metrics: ServerMetrics,
}

impl ObservabilityServer {
    pub fn new(host: &str, port: u16, metrics: ServerMetrics) -> Self {
        Self {
            bind_addr: format!("{host}:{port}"),
            metrics,
        }
    }

    pub async fn bind(&self) -> anyhow::Result<TcpListener> {
        TcpListener::bind(&self.bind_addr).await.with_context(|| {
            format!(
                "failed to bind observability listener on {}",
                self.bind_addr
            )
        })
    }

    pub async fn run_with_listener(
        self,
        listener: TcpListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let local_addr = listener
            .local_addr()
            .context("failed to read observability listener address")?;
        tracing::info!(
            node_id = %self.metrics.node_id(),
            listen_addr = %local_addr,
            "observability HTTP server listening (/metrics, /healthz, /readyz, /alerts)"
        );

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            let metrics = self.metrics.clone();
                            tokio::spawn(async move {
                                handle_http_connection(stream, peer_addr, metrics).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "observability accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    metrics: ServerMetrics,
) {
    let mut buf = [0u8; MAX_HTTP_REQUEST_BYTES];
    let read_res = tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut buf)).await;
    let n = match read_res {
        Ok(Ok(0)) => return,
        Ok(Ok(n)) => n,
        Ok(Err(err)) => {
            tracing::debug!(peer = %peer_addr, error = %err, "observability HTTP read error");
            return;
        }
        Err(_) => return,
    };

    let req = String::from_utf8_lossy(&buf[..n]);
    let request_line = req.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let raw_path = parts.next().unwrap_or_default();
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let (status, content_type, body) = match (method, path) {
        ("GET", "/metrics") => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            metrics.render_prometheus(),
        ),
        ("GET", "/healthz") => (
            "200 OK",
            "application/json",
            json!({
                "status": "ok",
                "node_id": metrics.node_id(),
                "region": metrics.region(),
                "uptime_secs": metrics.uptime_secs(),
                "active_connections": metrics.active_connections(),
            })
            .to_string(),
        ),
        ("GET", "/readyz") => {
            let ready = metrics.is_ready();
            let status = if ready {
                "200 OK"
            } else {
                "503 Service Unavailable"
            };
            (
                status,
                "application/json",
                json!({
                    "ready": ready,
                    "node_id": metrics.node_id(),
                    "cluster_nodes": metrics.cluster_nodes(),
                    "active_connections": metrics.active_connections(),
                })
                .to_string(),
            )
        }
        ("GET", "/alerts") => (
            "200 OK",
            "application/json",
            serde_json::to_string(&metrics.alert_snapshot()).unwrap_or_else(|_| "{}".to_string()),
        ),
        ("GET", _) => (
            "404 Not Found",
            "application/json",
            json!({ "error": "not found" }).to_string(),
        ),
        _ => (
            "405 Method Not Allowed",
            "application/json",
            json!({ "error": "method not allowed" }).to_string(),
        ),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}
