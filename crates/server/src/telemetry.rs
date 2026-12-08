use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

const OTLP_CHANNEL_CAPACITY: usize = 2048;
const OTLP_BATCH_SIZE: usize = 64;
const OTLP_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// W3C Trace Context identifier (`trace_id` = 32 hex chars, `span_id` = 16 hex chars).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
}

impl TraceContext {
    /// Generates a fresh root [`TraceContext`] with cryptographically random UUIDv4 hex IDs.
    pub fn new_root() -> Self {
        let trace_hex = Uuid::new_v4().simple().to_string();
        let span_hex = Uuid::new_v4().simple().to_string()[..16].to_string();
        Self {
            trace_id: trace_hex,
            span_id: span_hex,
            parent_span_id: None,
        }
    }

    /// Creates a child span inheriting `trace_id` and setting `parent_span_id = Some(self.span_id)`.
    pub fn child_span(&self) -> Self {
        let span_hex = Uuid::new_v4().simple().to_string()[..16].to_string();
        Self {
            trace_id: self.trace_id.clone(),
            span_id: span_hex,
            parent_span_id: Some(self.span_id.clone()),
        }
    }

    /// Formats this context as a W3C `traceparent` header (`00-<trace_id>-<span_id>-01`).
    pub fn to_traceparent(&self) -> String {
        format!("00-{}-{}-01", self.trace_id, self.span_id)
    }

    /// Parses a W3C `traceparent` header into a [`TraceContext`].
    pub fn from_traceparent(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().split('-');
        let version = parts.next()?;
        let trace_id = parts.next()?;
        let span_id = parts.next()?;
        let _flags = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if version != "00" || trace_id.len() != 32 || span_id.len() != 16 {
            return None;
        }
        if !trace_id.chars().all(|c| c.is_ascii_hexdigit())
            || !span_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            return None;
        }
        Some(Self {
            trace_id: trace_id.to_ascii_lowercase(),
            span_id: span_id.to_ascii_lowercase(),
            parent_span_id: None,
        })
    }
}

/// Completed distributed trace span exported via OTLP/HTTP JSON (`POST /v1/traces`).
#[derive(Debug, Clone, Serialize)]
pub struct OtlpSpanRecord {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub attributes: Vec<(String, String)>,
    pub status_ok: bool,
}

impl OtlpSpanRecord {
    /// Converts a batch of spans into an OpenTelemetry OTLP/HTTP JSON `ExportTraceServiceRequest`.
    pub fn encode_otlp_batch(service_name: &str, node_id: &str, spans: &[OtlpSpanRecord]) -> Value {
        let otlp_spans: Vec<Value> = spans
            .iter()
            .map(|span| {
                let attrs: Vec<Value> = span
                    .attributes
                    .iter()
                    .map(|(k, v)| {
                        json!({
                            "key": k,
                            "value": { "stringValue": v }
                        })
                    })
                    .collect();
                let mut obj = json!({
                    "traceId": span.trace_id,
                    "spanId": span.span_id,
                    "name": span.name,
                    "kind": 2, // SPAN_KIND_SERVER
                    "startTimeUnixNano": span.start_time_unix_nano.to_string(),
                    "endTimeUnixNano": span.end_time_unix_nano.to_string(),
                    "attributes": attrs,
                    "status": {
                        "code": if span.status_ok { 1 } else { 2 }
                    }
                });
                if let Some(parent) = &span.parent_span_id {
                    obj["parentSpanId"] = json!(parent);
                }
                obj
            })
            .collect();

        json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": service_name } },
                        { "key": "service.instance.id", "value": { "stringValue": node_id } }
                    ]
                },
                "scopeSpans": [{
                    "scope": {
                        "name": "chat-system.server",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "spans": otlp_spans
                }]
            }]
        })
    }
}

/// Active span builder that records wall-clock timestamps and exports on [`ActiveSpan::finish`].
#[derive(Debug)]
pub struct ActiveSpan {
    ctx: TraceContext,
    name: String,
    start_unix_nano: u64,
    attributes: Vec<(String, String)>,
    tracer: OtlpTracer,
}

impl ActiveSpan {
    pub fn context(&self) -> &TraceContext {
        &self.ctx
    }

    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.push((key.into(), value.into()));
        self
    }

    pub fn finish(self, status_ok: bool) {
        if !self.tracer.is_enabled() {
            return;
        }
        let end_unix_nano = current_unix_nanos().max(self.start_unix_nano);
        self.tracer.record(OtlpSpanRecord {
            trace_id: self.ctx.trace_id,
            span_id: self.ctx.span_id,
            parent_span_id: self.ctx.parent_span_id,
            name: self.name,
            start_time_unix_nano: self.start_unix_nano,
            end_time_unix_nano: end_unix_nano,
            attributes: self.attributes,
            status_ok,
        });
    }
}

/// Non-blocking OpenTelemetry OTLP/HTTP JSON span exporter.
///
/// When disabled (`OtlpTracer::noop()`), span operations are zero-allocation no-ops.
#[derive(Debug, Clone, Default)]
pub struct OtlpTracer {
    tx: Option<mpsc::Sender<OtlpSpanRecord>>,
}

impl OtlpTracer {
    /// Creates a disabled no-op tracer.
    pub fn noop() -> Self {
        Self { tx: None }
    }

    /// Spawns a background OTLP/HTTP JSON batch exporter targeting `endpoint` (e.g., `http://otel-collector:4318/v1/traces`).
    pub fn spawn_http_exporter(
        endpoint: impl Into<String>,
        service_name: impl Into<String>,
        node_id: impl Into<String>,
    ) -> anyhow::Result<Self> {
        let endpoint = endpoint.into();
        let service_name = service_name.into();
        let node_id = node_id.into();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?;
        let (tx, rx) = mpsc::channel(OTLP_CHANNEL_CAPACITY);

        tokio::spawn(run_otlp_exporter(
            client,
            endpoint,
            service_name,
            node_id,
            rx,
        ));
        Ok(Self { tx: Some(tx) })
    }

    /// Returns `true` when an OTLP exporter pipeline is active.
    pub fn is_enabled(&self) -> bool {
        self.tx.is_some()
    }

    /// Starts a new root span if tracing is enabled.
    pub fn start_span(&self, name: impl Into<String>) -> ActiveSpan {
        ActiveSpan {
            ctx: TraceContext::new_root(),
            name: name.into(),
            start_unix_nano: current_unix_nanos(),
            attributes: Vec::new(),
            tracer: self.clone(),
        }
    }

    /// Enqueues a completed span without blocking the caller; drops silently if the buffer is full.
    pub fn record(&self, span: OtlpSpanRecord) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(span);
        }
    }
}

async fn run_otlp_exporter(
    client: reqwest::Client,
    endpoint: String,
    service_name: String,
    node_id: String,
    mut rx: mpsc::Receiver<OtlpSpanRecord>,
) {
    let mut batch: Vec<OtlpSpanRecord> = Vec::with_capacity(OTLP_BATCH_SIZE);
    let mut flush_tick = tokio::time::interval(OTLP_FLUSH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    flush_tick.tick().await;

    loop {
        tokio::select! {
            maybe_span = rx.recv() => {
                match maybe_span {
                    Some(span) => {
                        batch.push(span);
                        if batch.len() >= OTLP_BATCH_SIZE {
                            flush_batch(&client, &endpoint, &service_name, &node_id, &mut batch).await;
                        }
                    }
                    None => {
                        if !batch.is_empty() {
                            flush_batch(&client, &endpoint, &service_name, &node_id, &mut batch).await;
                        }
                        break;
                    }
                }
            }
            _ = flush_tick.tick() => {
                if !batch.is_empty() {
                    flush_batch(&client, &endpoint, &service_name, &node_id, &mut batch).await;
                }
            }
        }
    }
}

async fn flush_batch(
    client: &reqwest::Client,
    endpoint: &str,
    service_name: &str,
    node_id: &str,
    batch: &mut Vec<OtlpSpanRecord>,
) {
    let payload = OtlpSpanRecord::encode_otlp_batch(service_name, node_id, batch);
    batch.clear();
    if let Err(err) = client
        .post(endpoint)
        .header("content-type", "application/json")
        .body(payload.to_string())
        .send()
        .await
    {
        tracing::debug!(error = %err, endpoint = %endpoint, "OTLP span batch export failed");
    }
}

fn current_unix_nanos() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    u64::try_from(nanos).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{OtlpSpanRecord, OtlpTracer, TraceContext};

    #[test]
    fn trace_context_round_trips_w3c_traceparent_and_child_spans() {
        let root = TraceContext::new_root();
        assert_eq!(root.trace_id.len(), 32);
        assert_eq!(root.span_id.len(), 16);
        assert_eq!(root.parent_span_id, None);

        let child = root.child_span();
        assert_eq!(child.trace_id, root.trace_id);
        assert_eq!(child.parent_span_id.as_deref(), Some(root.span_id.as_str()));

        let header = root.to_traceparent();
        let parsed = TraceContext::from_traceparent(&header).unwrap();
        assert_eq!(parsed.trace_id, root.trace_id);
        assert_eq!(parsed.span_id, root.span_id);

        assert!(TraceContext::from_traceparent("invalid").is_none());
        assert!(TraceContext::from_traceparent("01-abcd-1234-01").is_none());
    }

    #[test]
    fn otlp_batch_encoding_matches_otlp_json_schema() {
        let span = OtlpSpanRecord {
            trace_id: "0123456789abcdef0123456789abcdef".to_string(),
            span_id: "0123456789abcdef".to_string(),
            parent_span_id: Some("fedcba9876543210".to_string()),
            name: "chat.room_message".to_string(),
            start_time_unix_nano: 1_000_000,
            end_time_unix_nano: 2_500_000,
            attributes: vec![("room.id".to_string(), "42".to_string())],
            status_ok: true,
        };
        let encoded = OtlpSpanRecord::encode_otlp_batch("chat-node", "node-1", &[span]);
        assert_eq!(
            encoded["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "chat-node"
        );
        assert_eq!(
            encoded["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"],
            "chat.room_message"
        );
        assert_eq!(
            encoded["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["parentSpanId"],
            "fedcba9876543210"
        );
        assert!(!OtlpTracer::noop().is_enabled());
    }
}
