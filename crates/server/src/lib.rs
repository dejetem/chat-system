pub mod audit;
pub mod connection;
pub mod error;
pub mod framed;
pub mod http_probe;
pub mod metrics;
pub mod presence;
pub mod proxy_protocol;
pub mod rate_limit;
pub mod reliability;
pub mod room;
pub mod server;
pub mod session;
pub mod telemetry;
pub mod tls;

pub use audit::{AuditEvent, AuditLogger, AuditOutcome};
pub use connection::{
    Connection, ConnectionHandle, ConnectionId, ConnectionState, DEFAULT_AUTH_TIMEOUT,
};
pub use error::{
    ConnectionError, ERR_BAD_REQUEST, ERR_FORBIDDEN, ERR_INTERNAL_ERROR, ERR_NOT_FOUND,
    ERR_NOT_IMPLEMENTED, ERR_PAYLOAD_TOO_LARGE, ERR_PROTOCOL_ERROR, ERR_TOO_MANY_REQUESTS,
    ERR_UNAUTHORIZED,
};
pub use framed::{FrameReader, FrameWriter};
pub use http_probe::ObservabilityServer;
pub use metrics::{ErrorRateAlertSnapshot, LATENCY_BUCKETS_SECS, LatencyHistogram, ServerMetrics};
pub use presence::PresenceManager;
pub use proxy_protocol::{encode_proxy_v2_header, read_proxy_v2_peer};
pub use rate_limit::{ConnectionRateLimiter, IpRateLimiter, TokenBucket};
pub use reliability::{DeliveryKind, DeliveryTracker, IdempotencyStore, RetryBatch};
pub use room::{BroadcastOutcome, RoomId, RoomManager};
pub use server::Server;
pub use session::{DirectDelivery, RegisterOutcome, SessionRegistry, UnregisterOutcome};
pub use telemetry::{ActiveSpan, OtlpSpanRecord, OtlpTracer, TraceContext};
pub use tls::{TlsAcceptorConfig, load_tls_acceptor};
