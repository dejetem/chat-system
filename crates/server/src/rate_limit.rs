use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use config::RateLimitConfig;
use tokio::time::Instant;

const DEFAULT_IP_LIMITER_MAX_ENTRIES: usize = 16_384;
const DEFAULT_IP_LIMITER_IDLE_TTL: Duration = Duration::from_secs(600);

/// Continuous token-bucket rate limiter backed by `f64` tokens and monotonic `Instant`.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    /// Creates a full [`TokenBucket`] with `burst` capacity and `refill_per_sec` sustained rate.
    ///
    /// Both `capacity` and `refill_per_sec` clamp at non-zero safety floors (`1` burst, `0.0` min rate).
    pub fn new(refill_per_sec: f64, burst: u32, now: Instant) -> Self {
        let capacity = f64::from(burst.max(1));
        Self {
            capacity,
            refill_per_sec: refill_per_sec.max(0.0),
            tokens: capacity,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        if now > self.last_refill {
            let elapsed = now.duration_since(self.last_refill).as_secs_f64();
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    /// Attempts to consume `1.0` token at `now`, returning `true` when permitted.
    pub fn try_acquire(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Returns the currently available (refilled) token count at `now`.
    pub fn available_tokens(&mut self, now: Instant) -> f64 {
        self.refill(now);
        self.tokens
    }
}

/// Per-connection token buckets covering general frames, typing indicators, and auth handshakes.
#[derive(Debug, Clone)]
pub struct ConnectionRateLimiter {
    general: TokenBucket,
    typing: TokenBucket,
    auth: TokenBucket,
}

impl ConnectionRateLimiter {
    /// Constructs a [`ConnectionRateLimiter`] seeded from [`RateLimitConfig`] at `now`.
    pub fn new(config: &RateLimitConfig, now: Instant) -> Self {
        let general_rate = f64::from(config.messages_per_sec.max(1));
        let general_burst = config.burst_size.max(config.messages_per_sec).max(1);

        let typing_rate = f64::from(config.typing_per_sec.max(1));
        let typing_burst = config.typing_burst_size.max(config.typing_per_sec).max(1);

        let auth_per_min = config.auth_attempts_per_min.max(1);
        let auth_rate = f64::from(auth_per_min) / 60.0;

        Self {
            general: TokenBucket::new(general_rate, general_burst, now),
            typing: TokenBucket::new(typing_rate, typing_burst, now),
            auth: TokenBucket::new(auth_rate, auth_per_min, now),
        }
    }

    /// Checks and consumes one general control/chat message token.
    pub fn allow_general(&mut self, now: Instant) -> bool {
        self.general.try_acquire(now)
    }

    /// Checks and consumes one ephemeral typing-indicator token.
    pub fn allow_typing(&mut self, now: Instant) -> bool {
        self.typing.try_acquire(now)
    }

    /// Checks and consumes one authentication-attempt token.
    pub fn allow_auth(&mut self, now: Instant) -> bool {
        self.auth.try_acquire(now)
    }
}

#[derive(Debug)]
struct IpRateLimiterInner {
    auth_attempts_per_min: u32,
    max_entries: usize,
    idle_ttl: Duration,
    entries: HashMap<IpAddr, (TokenBucket, Instant)>,
}

/// Shared per-IP authentication rate limiter enforced across TCP reconnects.
#[derive(Debug, Clone)]
pub struct IpRateLimiter {
    inner: Arc<Mutex<IpRateLimiterInner>>,
}

impl Default for IpRateLimiter {
    fn default() -> Self {
        Self::new(&RateLimitConfig::default())
    }
}

impl IpRateLimiter {
    /// Creates an [`IpRateLimiter`] seeded from [`RateLimitConfig`].
    pub fn new(config: &RateLimitConfig) -> Self {
        Self::with_capacity(
            config.auth_attempts_per_min,
            DEFAULT_IP_LIMITER_MAX_ENTRIES,
            DEFAULT_IP_LIMITER_IDLE_TTL,
        )
    }

    /// Creates an [`IpRateLimiter`] with explicit capacity and idle eviction bounds.
    pub fn with_capacity(
        auth_attempts_per_min: u32,
        max_entries: usize,
        idle_ttl: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(IpRateLimiterInner {
                auth_attempts_per_min: auth_attempts_per_min.max(1),
                max_entries: max_entries.max(1),
                idle_ttl,
                entries: HashMap::new(),
            })),
        }
    }

    /// Checks and consumes one authentication attempt token for `ip` at `now`.
    pub fn allow_auth(&self, ip: IpAddr, now: Instant) -> bool {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let auth_per_min = inner.auth_attempts_per_min;
        let max_entries = inner.max_entries;
        let idle_ttl = inner.idle_ttl;

        if let Some((bucket, last_seen)) = inner.entries.get_mut(&ip) {
            *last_seen = now;
            return bucket.try_acquire(now);
        }

        if inner.entries.len() >= max_entries {
            inner
                .entries
                .retain(|_, (_, last_seen)| now.saturating_duration_since(*last_seen) < idle_ttl);
            if inner.entries.len() >= max_entries
                && let Some(oldest_ip) = inner
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, last_seen))| *last_seen)
                    .map(|(entry_ip, _)| *entry_ip)
            {
                inner.entries.remove(&oldest_ip);
            }
        }

        let auth_rate = f64::from(auth_per_min) / 60.0;
        let mut bucket = TokenBucket::new(auth_rate, auth_per_min, now);
        let allowed = bucket.try_acquire(now);
        inner.entries.insert(ip, (bucket, now));
        allowed
    }

    /// Returns the number of currently tracked client IP addresses.
    pub fn tracked_ips(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use config::RateLimitConfig;
    use tokio::time::Instant;

    use super::{ConnectionRateLimiter, IpRateLimiter, TokenBucket};

    #[test]
    fn token_bucket_exhausts_burst_and_refills_over_time() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(10.0, 3, t0);

        assert!(bucket.try_acquire(t0));
        assert!(bucket.try_acquire(t0));
        assert!(bucket.try_acquire(t0));
        assert!(!bucket.try_acquire(t0));

        // 50ms -> 0.5 tokens (not yet 1.0).
        let t_half = t0 + Duration::from_millis(50);
        assert!(!bucket.try_acquire(t_half));
        assert!((bucket.available_tokens(t_half) - 0.5).abs() < 1e-6);

        // Another 60ms -> 1.1 tokens -> allows 1 acquisition, leaves ~0.1.
        let t_full = t_half + Duration::from_millis(60);
        assert!(bucket.try_acquire(t_full));
        assert!(!bucket.try_acquire(t_full));

        // Long idle clamps cleanly to burst capacity (3.0).
        let t_idle = t_full + Duration::from_secs(60);
        assert_eq!(bucket.available_tokens(t_idle), 3.0);
    }

    #[test]
    fn connection_rate_limiter_isolates_general_typing_and_auth_buckets() {
        let cfg = RateLimitConfig {
            messages_per_sec: 1,
            burst_size: 2,
            typing_per_sec: 1,
            typing_burst_size: 1,
            auth_attempts_per_min: 2,
        };
        let t0 = Instant::now();
        let mut limiter = ConnectionRateLimiter::new(&cfg, t0);

        // Exhaust general bucket (burst 2) without affecting typing or auth.
        assert!(limiter.allow_general(t0));
        assert!(limiter.allow_general(t0));
        assert!(!limiter.allow_general(t0));

        assert!(limiter.allow_typing(t0));
        assert!(!limiter.allow_typing(t0));

        assert!(limiter.allow_auth(t0));
        assert!(limiter.allow_auth(t0));
        assert!(!limiter.allow_auth(t0));

        // Zero config fields clamp safely to non-zero minimums instead of deadlocking permanently.
        let zero_cfg = RateLimitConfig {
            messages_per_sec: 0,
            burst_size: 0,
            typing_per_sec: 0,
            typing_burst_size: 0,
            auth_attempts_per_min: 0,
        };
        let mut clamped = ConnectionRateLimiter::new(&zero_cfg, t0);
        assert!(clamped.allow_general(t0));
        assert!(clamped.allow_typing(t0));
        assert!(clamped.allow_auth(t0));
    }

    #[test]
    fn ip_rate_limiter_enforces_across_connections_and_evicts_at_capacity() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        let t0 = Instant::now();

        let limiter = IpRateLimiter::with_capacity(2, 2, Duration::from_secs(60));
        assert!(limiter.allow_auth(ip1, t0));
        assert!(limiter.allow_auth(ip1, t0));
        assert!(!limiter.allow_auth(ip1, t0));

        // Distinct IP keeps its own isolated token bucket.
        assert!(limiter.allow_auth(ip2, t0));
        assert!(limiter.allow_auth(ip2, t0));
        assert!(!limiter.allow_auth(ip2, t0));
        assert_eq!(limiter.tracked_ips(), 2);

        // Refills over time (2/min -> 1 token every 30s).
        let t_later = t0 + Duration::from_secs(30);
        assert!(limiter.allow_auth(ip1, t_later));

        // Exceeding max_entries evicts oldest/stale IP cleanly.
        assert!(limiter.allow_auth(ip3, t_later + Duration::from_secs(1)));
        assert!(limiter.tracked_ips() <= 2);
    }
}
