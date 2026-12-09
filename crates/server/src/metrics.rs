use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use config::ObservabilityConfig;
use serde::Serialize;

/// Standard latency histogram upper bounds (in seconds) for binary chat frame handling.
pub const LATENCY_BUCKETS_SECS: [f64; 10] =
    [0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0];

/// Lock-free Prometheus-compatible latency histogram backed by atomic bucket counters.
#[derive(Debug)]
pub struct LatencyHistogram {
    buckets: [AtomicU64; 10],
    overflow: AtomicU64,
    sum_micros: AtomicU64,
    count: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            overflow: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Records a single latency observation.
    pub fn observe(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);

        for (idx, bound) in LATENCY_BUCKETS_SECS.iter().enumerate() {
            if secs <= *bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        self.overflow.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns total recorded observations.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Renders this histogram in Prometheus text exposition format (cumulative buckets).
    pub fn render_prometheus(&self, metric_name: &str, help: &str) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "# HELP {metric_name} {help}");
        let _ = writeln!(out, "# TYPE {metric_name} histogram");

        let mut cumulative = 0u64;
        for (idx, bound) in LATENCY_BUCKETS_SECS.iter().enumerate() {
            cumulative += self.buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(out, "{metric_name}_bucket{{le=\"{bound}\"}} {cumulative}");
        }
        let inf = cumulative + self.overflow.load(Ordering::Relaxed);
        let sum_secs = (self.sum_micros.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        let total = self.count.load(Ordering::Relaxed);
        let _ = writeln!(out, "{metric_name}_bucket{{le=\"+Inf\"}} {inf}");
        let _ = writeln!(out, "{metric_name}_sum {sum_secs:.6}");
        let _ = writeln!(out, "{metric_name}_count {total}");
        out
    }
}

/// Snapshot of the rolling-window error-rate spike monitor, serialized for `GET /alerts`.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorRateAlertSnapshot {
    pub node_id: String,
    pub window_secs: u64,
    pub threshold_pct: u8,
    pub min_samples: u64,
    pub total_samples: u64,
    pub error_samples: u64,
    pub error_rate_pct: f64,
    pub alert_active: bool,
    pub alerts_triggered_total: u64,
}

#[derive(Debug)]
struct ErrorRateState {
    window_secs: u64,
    threshold_pct: u8,
    min_samples: u64,
    cooldown: Duration,
    /// Per-second rolling buckets `(unix_sec, total, errors)`.
    buckets: VecDeque<(u64, u64, u64)>,
    alert_active: bool,
    alerts_triggered_total: u64,
    last_alert_at: Option<Instant>,
}

impl ErrorRateState {
    fn new(config: &ObservabilityConfig) -> Self {
        Self {
            window_secs: config.error_rate_window_secs.max(1),
            threshold_pct: config.error_rate_threshold_pct.clamp(1, 100),
            min_samples: config.error_rate_min_samples.max(1),
            cooldown: Duration::from_secs(config.alert_cooldown_secs.max(1)),
            buckets: VecDeque::new(),
            alert_active: false,
            alerts_triggered_total: 0,
            last_alert_at: None,
        }
    }

    fn prune(&mut self, now_sec: u64) {
        let cutoff = now_sec.saturating_sub(self.window_secs.saturating_sub(1));
        while let Some(&(sec, _, _)) = self.buckets.front() {
            if sec < cutoff {
                self.buckets.pop_front();
            } else {
                break;
            }
        }
    }

    fn totals(&self) -> (u64, u64, f64) {
        let mut total = 0u64;
        let mut errors = 0u64;
        for &(_, t, e) in &self.buckets {
            total += t;
            errors += e;
        }
        let pct = if total == 0 {
            0.0
        } else {
            (errors as f64 / total as f64) * 100.0
        };
        (total, errors, pct)
    }

    /// Records one outcome and returns `Some(snapshot)` when a new alert firing should be emitted.
    fn record(
        &mut self,
        node_id: &str,
        is_error: bool,
        now_sec: u64,
        now_inst: Instant,
    ) -> Option<ErrorRateAlertSnapshot> {
        self.prune(now_sec);
        if let Some((sec, total, errors)) = self.buckets.back_mut()
            && *sec == now_sec
        {
            *total += 1;
            if is_error {
                *errors += 1;
            }
        } else {
            self.buckets.push_back((now_sec, 1, u64::from(is_error)));
        }

        let (total_samples, error_samples, error_rate_pct) = self.totals();
        let breaching =
            total_samples >= self.min_samples && error_rate_pct >= f64::from(self.threshold_pct);
        self.alert_active = breaching;

        if breaching {
            let cooldown_elapsed = self
                .last_alert_at
                .is_none_or(|prev| now_inst.saturating_duration_since(prev) >= self.cooldown);
            if cooldown_elapsed {
                self.last_alert_at = Some(now_inst);
                self.alerts_triggered_total += 1;
                return Some(ErrorRateAlertSnapshot {
                    node_id: node_id.to_string(),
                    window_secs: self.window_secs,
                    threshold_pct: self.threshold_pct,
                    min_samples: self.min_samples,
                    total_samples,
                    error_samples,
                    error_rate_pct,
                    alert_active: true,
                    alerts_triggered_total: self.alerts_triggered_total,
                });
            }
        }
        None
    }

    fn snapshot(&mut self, node_id: &str, now_sec: u64) -> ErrorRateAlertSnapshot {
        self.prune(now_sec);
        let (total_samples, error_samples, error_rate_pct) = self.totals();
        let breaching =
            total_samples >= self.min_samples && error_rate_pct >= f64::from(self.threshold_pct);
        self.alert_active = breaching;
        ErrorRateAlertSnapshot {
            node_id: node_id.to_string(),
            window_secs: self.window_secs,
            threshold_pct: self.threshold_pct,
            min_samples: self.min_samples,
            total_samples,
            error_samples,
            error_rate_pct,
            alert_active: self.alert_active,
            alerts_triggered_total: self.alerts_triggered_total,
        }
    }
}

#[derive(Debug)]
struct MetricsInner {
    node_id: String,
    region: String,
    started_at: Instant,
    ready: AtomicBool,
    active_connections: AtomicUsize,
    cluster_nodes: AtomicUsize,
    connections_accepted_total: AtomicU64,
    connections_closed_total: AtomicU64,
    connections_rejected_total: AtomicU64,
    backpressure_dropped_total: AtomicU64,
    auth_success_total: AtomicU64,
    auth_failed_total: AtomicU64,
    messages_room_total: AtomicU64,
    messages_private_total: AtomicU64,
    messages_typing_total: AtomicU64,
    messages_ack_total: AtomicU64,
    messages_admin_total: AtomicU64,
    frames_processed_total: AtomicU64,
    errors_4xx_total: AtomicU64,
    errors_5xx_total: AtomicU64,
    rate_limited_total: AtomicU64,
    tls_failures_total: AtomicU64,
    frame_handle_latency: LatencyHistogram,
    error_rate: Mutex<ErrorRateState>,
    alert_webhook_url: Option<String>,
    http_client: Option<reqwest::Client>,
}

/// Shared node-level observability registry exporting Prometheus metrics, health, and alerts.
#[derive(Debug, Clone)]
pub struct ServerMetrics {
    inner: Arc<MetricsInner>,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self::new("local-node", "local", &ObservabilityConfig::default())
    }
}

impl ServerMetrics {
    pub fn new(
        node_id: impl Into<String>,
        region: impl Into<String>,
        config: &ObservabilityConfig,
    ) -> Self {
        let http_client = config.alert_webhook_url.as_ref().and_then(|_| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(3))
                .build()
                .ok()
        });
        Self {
            inner: Arc::new(MetricsInner {
                node_id: node_id.into(),
                region: region.into(),
                started_at: Instant::now(),
                ready: AtomicBool::new(false),
                active_connections: AtomicUsize::new(0),
                cluster_nodes: AtomicUsize::new(1),
                connections_accepted_total: AtomicU64::new(0),
                connections_closed_total: AtomicU64::new(0),
                connections_rejected_total: AtomicU64::new(0),
                backpressure_dropped_total: AtomicU64::new(0),
                auth_success_total: AtomicU64::new(0),
                auth_failed_total: AtomicU64::new(0),
                messages_room_total: AtomicU64::new(0),
                messages_private_total: AtomicU64::new(0),
                messages_typing_total: AtomicU64::new(0),
                messages_ack_total: AtomicU64::new(0),
                messages_admin_total: AtomicU64::new(0),
                frames_processed_total: AtomicU64::new(0),
                errors_4xx_total: AtomicU64::new(0),
                errors_5xx_total: AtomicU64::new(0),
                rate_limited_total: AtomicU64::new(0),
                tls_failures_total: AtomicU64::new(0),
                frame_handle_latency: LatencyHistogram::new(),
                error_rate: Mutex::new(ErrorRateState::new(config)),
                alert_webhook_url: config.alert_webhook_url.clone(),
                http_client,
            }),
        }
    }

    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    pub fn region(&self) -> &str {
        &self.inner.region
    }

    pub fn uptime_secs(&self) -> u64 {
        self.inner.started_at.elapsed().as_secs()
    }

    pub fn set_ready(&self, ready: bool) {
        self.inner.ready.store(ready, Ordering::Relaxed);
    }

    pub fn is_ready(&self) -> bool {
        self.inner.ready.load(Ordering::Relaxed)
    }

    pub fn set_active_connections(&self, count: usize) {
        self.inner
            .active_connections
            .store(count, Ordering::Relaxed);
    }

    pub fn active_connections(&self) -> usize {
        self.inner.active_connections.load(Ordering::Relaxed)
    }

    pub fn set_cluster_nodes(&self, count: usize) {
        self.inner.cluster_nodes.store(count, Ordering::Relaxed);
    }

    pub fn cluster_nodes(&self) -> usize {
        self.inner.cluster_nodes.load(Ordering::Relaxed)
    }

    pub fn inc_connections_accepted(&self) {
        self.inner
            .connections_accepted_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_connections_closed(&self) {
        self.inner
            .connections_closed_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_connections_rejected(&self) {
        self.inner
            .connections_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        self.record_outcome(true);
    }

    pub fn add_backpressure_dropped(&self, count: usize) {
        if count > 0 {
            self.inner
                .backpressure_dropped_total
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    pub fn inc_auth_success(&self) {
        self.inner
            .auth_success_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_auth_failed(&self) {
        self.inner.auth_failed_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_room_message(&self) {
        self.inner
            .messages_room_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_private_message(&self) {
        self.inner
            .messages_private_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_typing(&self) {
        self.inner
            .messages_typing_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_ack(&self) {
        self.inner
            .messages_ack_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_admin_action(&self) {
        self.inner
            .messages_admin_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rate_limited(&self) {
        self.inner
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tls_failure(&self) {
        self.inner
            .tls_failures_total
            .fetch_add(1, Ordering::Relaxed);
        self.record_outcome(true);
    }

    pub fn record_error_code(&self, code: u16) {
        if code >= 500 {
            self.inner.errors_5xx_total.fetch_add(1, Ordering::Relaxed);
        } else if code >= 400 {
            self.inner.errors_4xx_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a framing/protocol error that aborts before `handle_frame` / `observe_frame`.
    pub fn record_protocol_error(&self, code: u16) {
        self.record_error_code(code);
        self.record_outcome(true);
    }

    pub fn observe_frame(&self, elapsed: Duration, is_error: bool) {
        self.inner
            .frames_processed_total
            .fetch_add(1, Ordering::Relaxed);
        self.inner.frame_handle_latency.observe(elapsed);
        self.record_outcome(is_error);
    }

    /// Records a request outcome into the rolling error-rate spike monitor.
    pub fn record_outcome(&self, is_error: bool) {
        let now_sec = current_unix_secs();
        let now_inst = Instant::now();
        let triggered = {
            let mut guard = self
                .inner
                .error_rate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.record(&self.inner.node_id, is_error, now_sec, now_inst)
        };

        if let Some(alert) = triggered {
            tracing::error!(
                target: "alert",
                node_id = %alert.node_id,
                error_rate_pct = alert.error_rate_pct,
                threshold_pct = alert.threshold_pct,
                error_samples = alert.error_samples,
                total_samples = alert.total_samples,
                window_secs = alert.window_secs,
                "error rate spike alert triggered"
            );
            if let (Some(url), Some(client)) = (
                self.inner.alert_webhook_url.clone(),
                self.inner.http_client.clone(),
            ) && let Ok(handle) = tokio::runtime::Handle::try_current()
            {
                handle.spawn(async move {
                    if let Err(err) = client
                        .post(&url)
                        .header("content-type", "application/json")
                        .body(serde_json::to_string(&alert).unwrap_or_default())
                        .send()
                        .await
                    {
                        tracing::warn!(error = %err, "failed to deliver error-rate alert webhook");
                    }
                });
            }
        }
    }

    /// Returns the current rolling-window error-rate alert snapshot.
    pub fn alert_snapshot(&self) -> ErrorRateAlertSnapshot {
        let mut guard = self
            .inner
            .error_rate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.snapshot(&self.inner.node_id, current_unix_secs())
    }

    /// Renders all node metrics in Prometheus text exposition format (v0.0.4).
    pub fn render_prometheus(&self) -> String {
        let alert = self.alert_snapshot();
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP chat_node_ready Whether this node is ready to accept traffic (1=ready, 0=draining)."
        );
        let _ = writeln!(out, "# TYPE chat_node_ready gauge");
        let _ = writeln!(out, "chat_node_ready {}", u8::from(self.is_ready()));

        let _ = writeln!(
            out,
            "# HELP chat_active_connections Current number of active TCP client connections."
        );
        let _ = writeln!(out, "# TYPE chat_active_connections gauge");
        let _ = writeln!(out, "chat_active_connections {}", self.active_connections());

        let _ = writeln!(
            out,
            "# HELP chat_cluster_nodes Number of active cluster nodes tracked in the consistent hash ring."
        );
        let _ = writeln!(out, "# TYPE chat_cluster_nodes gauge");
        let _ = writeln!(out, "chat_cluster_nodes {}", self.cluster_nodes());

        let _ = writeln!(
            out,
            "# HELP chat_connections_total Total TCP connections accepted and closed."
        );
        let _ = writeln!(out, "# TYPE chat_connections_total counter");
        let _ = writeln!(
            out,
            "chat_connections_total{{event=\"accepted\"}} {}",
            self.inner
                .connections_accepted_total
                .load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "chat_connections_total{{event=\"closed\"}} {}",
            self.inner.connections_closed_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "chat_connections_rejected_total{{reason=\"max_connections\"}} {}",
            self.inner
                .connections_rejected_total
                .load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP chat_backpressure_dropped_total Total outbound frames dropped due to slow-consumer backpressure."
        );
        let _ = writeln!(out, "# TYPE chat_backpressure_dropped_total counter");
        let _ = writeln!(
            out,
            "chat_backpressure_dropped_total {}",
            self.inner
                .backpressure_dropped_total
                .load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP chat_auth_total Total client authentication outcomes."
        );
        let _ = writeln!(out, "# TYPE chat_auth_total counter");
        let _ = writeln!(
            out,
            "chat_auth_total{{outcome=\"success\"}} {}",
            self.inner.auth_success_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "chat_auth_total{{outcome=\"failed\"}} {}",
            self.inner.auth_failed_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP chat_messages_total Total chat frames handled by message kind."
        );
        let _ = writeln!(out, "# TYPE chat_messages_total counter");
        let _ = writeln!(
            out,
            "chat_messages_total{{kind=\"room\"}} {}",
            self.inner.messages_room_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "chat_messages_total{{kind=\"private\"}} {}",
            self.inner.messages_private_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "chat_messages_total{{kind=\"typing\"}} {}",
            self.inner.messages_typing_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "chat_messages_total{{kind=\"ack\"}} {}",
            self.inner.messages_ack_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "chat_messages_total{{kind=\"admin\"}} {}",
            self.inner.messages_admin_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP chat_frames_processed_total Total inbound protocol frames processed."
        );
        let _ = writeln!(out, "# TYPE chat_frames_processed_total counter");
        let _ = writeln!(
            out,
            "chat_frames_processed_total {}",
            self.inner.frames_processed_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP chat_errors_total Total protocol/application errors by status class."
        );
        let _ = writeln!(out, "# TYPE chat_errors_total counter");
        let _ = writeln!(
            out,
            "chat_errors_total{{class=\"4xx\"}} {}",
            self.inner.errors_4xx_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "chat_errors_total{{class=\"5xx\"}} {}",
            self.inner.errors_5xx_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP chat_rate_limited_total Total frames rejected by rate limiters."
        );
        let _ = writeln!(out, "# TYPE chat_rate_limited_total counter");
        let _ = writeln!(
            out,
            "chat_rate_limited_total {}",
            self.inner.rate_limited_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP chat_tls_failures_total Total failed TLS handshakes."
        );
        let _ = writeln!(out, "# TYPE chat_tls_failures_total counter");
        let _ = writeln!(
            out,
            "chat_tls_failures_total {}",
            self.inner.tls_failures_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP chat_error_rate_pct Rolling window error rate percentage."
        );
        let _ = writeln!(out, "# TYPE chat_error_rate_pct gauge");
        let _ = writeln!(out, "chat_error_rate_pct {:.2}", alert.error_rate_pct);

        let _ = writeln!(
            out,
            "# HELP chat_error_rate_alert_active Whether the error-rate spike alert is currently firing (1=active, 0=ok)."
        );
        let _ = writeln!(out, "# TYPE chat_error_rate_alert_active gauge");
        let _ = writeln!(
            out,
            "chat_error_rate_alert_active {}",
            u8::from(alert.alert_active)
        );

        let _ = writeln!(
            out,
            "# HELP chat_error_rate_alerts_triggered_total Total error-rate spike alerts triggered."
        );
        let _ = writeln!(out, "# TYPE chat_error_rate_alerts_triggered_total counter");
        let _ = writeln!(
            out,
            "chat_error_rate_alerts_triggered_total {}",
            alert.alerts_triggered_total
        );

        out.push_str(&self.inner.frame_handle_latency.render_prometheus(
            "chat_frame_handle_duration_seconds",
            "End-to-end handling latency for inbound binary protocol frames in seconds.",
        ));
        out
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use config::ObservabilityConfig;

    use super::{LatencyHistogram, ServerMetrics};

    #[test]
    fn latency_histogram_renders_cumulative_prometheus_buckets() {
        let hist = LatencyHistogram::new();
        hist.observe(Duration::from_micros(400)); // <= 0.0005
        hist.observe(Duration::from_millis(8)); // <= 0.01
        hist.observe(Duration::from_secs(2)); // +Inf overflow

        assert_eq!(hist.count(), 3);
        let rendered = hist.render_prometheus("test_latency_seconds", "Test latency.");
        assert!(rendered.contains("test_latency_seconds_bucket{le=\"0.0005\"} 1"));
        assert!(rendered.contains("test_latency_seconds_bucket{le=\"0.01\"} 2"));
        assert!(rendered.contains("test_latency_seconds_bucket{le=\"+Inf\"} 3"));
        assert!(rendered.contains("test_latency_seconds_count 3"));
    }

    #[test]
    fn error_rate_monitor_triggers_with_cooldown_and_exports_prometheus() {
        let cfg = ObservabilityConfig {
            error_rate_window_secs: 60,
            error_rate_threshold_pct: 20,
            error_rate_min_samples: 5,
            alert_cooldown_secs: 60,
            ..ObservabilityConfig::default()
        };
        let metrics = ServerMetrics::new("node-obs", "eu-west-1", &cfg);
        metrics.set_ready(true);
        metrics.set_active_connections(7);
        metrics.set_cluster_nodes(3);
        metrics.inc_room_message();
        metrics.observe_frame(Duration::from_millis(3), false);
        metrics.observe_frame(Duration::from_millis(4), false);
        metrics.observe_frame(Duration::from_millis(5), false);

        // 3 successes -> below min_samples, no alert.
        assert!(!metrics.alert_snapshot().alert_active);

        // Add 2 errored frames -> exactly 2/5 = 40.0% >= 20% -> triggers alert once!
        metrics.record_error_code(500);
        metrics.observe_frame(Duration::from_millis(2), true);
        metrics.record_error_code(429);
        metrics.observe_frame(Duration::from_millis(2), true);
        let snap1 = metrics.alert_snapshot();
        assert!(snap1.alert_active);
        assert_eq!(snap1.total_samples, 5);
        assert_eq!(snap1.error_samples, 2);
        assert!((snap1.error_rate_pct - 40.0).abs() < 1e-6);
        assert_eq!(snap1.alerts_triggered_total, 1);

        // Additional protocol error within 60s cooldown does not increment alerts_triggered_total again.
        metrics.record_protocol_error(500);
        let snap2 = metrics.alert_snapshot();
        assert!(snap2.alert_active);
        assert_eq!(snap2.alerts_triggered_total, 1);

        let prom = metrics.render_prometheus();
        assert!(prom.contains("chat_node_ready 1"));
        assert!(prom.contains("chat_active_connections 7"));
        assert!(prom.contains("chat_cluster_nodes 3"));
        assert!(prom.contains("chat_messages_total{kind=\"room\"} 1"));
        assert!(prom.contains("chat_errors_total{class=\"5xx\"} 2"));
        assert!(prom.contains("chat_errors_total{class=\"4xx\"} 1"));
        assert!(prom.contains("chat_error_rate_alert_active 1"));
        assert!(prom.contains("chat_frame_handle_duration_seconds_count 5"));
    }
}
