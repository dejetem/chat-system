use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsConfig {
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub handshake_timeout_secs: u64,
}

impl TlsConfig {
    pub fn with_handshake_timeout(mut self, secs: u64) -> Self {
        self.handshake_timeout_secs = secs;
        self
    }

    pub fn is_enabled(&self) -> bool {
        self.cert_path.is_some() && self.key_path.is_some()
    }

    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs.max(1))
    }

    pub fn validate(&self) -> Result<(), String> {
        let cert = self
            .cert_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let key = self
            .key_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(raw) = &self.cert_path
            && raw.trim().is_empty()
        {
            return Err("TLS_CERT_PATH cannot be blank".to_string());
        }
        if let Some(raw) = &self.key_path
            && raw.trim().is_empty()
        {
            return Err("TLS_KEY_PATH cannot be blank".to_string());
        }

        match (cert, key) {
            (Some(_), Some(_)) | (None, None) => Ok(()),
            (Some(_), None) => {
                Err("TLS_KEY_PATH must be set when TLS_CERT_PATH is configured".to_string())
            }
            (None, Some(_)) => {
                Err("TLS_CERT_PATH must be set when TLS_KEY_PATH is configured".to_string())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub messages_per_sec: u32,
    pub burst_size: u32,
    pub typing_per_sec: u32,
    pub typing_burst_size: u32,
    pub auth_attempts_per_min: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            messages_per_sec: 20,
            burst_size: 40,
            typing_per_sec: 10,
            typing_burst_size: 20,
            auth_attempts_per_min: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityConfig {
    pub tls: TlsConfig,
    pub rate_limit: RateLimitConfig,
    pub max_message_bytes: usize,
    pub max_frame_bytes: usize,
    pub max_rooms_per_conn: usize,
    pub max_presence_watches_per_conn: usize,
    pub trust_proxy_protocol: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            tls: TlsConfig {
                cert_path: None,
                key_path: None,
                handshake_timeout_secs: 10,
            },
            rate_limit: RateLimitConfig::default(),
            max_message_bytes: 16 * 1024,
            max_frame_bytes: 128 * 1024,
            max_rooms_per_conn: 64,
            max_presence_watches_per_conn: 256,
            trust_proxy_protocol: false,
        }
    }
}

impl SecurityConfig {
    pub fn validate(&self) -> Result<(), String> {
        self.tls.validate()?;
        if self.max_message_bytes == 0 {
            return Err("SECURITY_MAX_MESSAGE_BYTES must be greater than 0".to_string());
        }
        if self.max_frame_bytes == 0 {
            return Err("SECURITY_MAX_FRAME_BYTES must be greater than 0".to_string());
        }
        if self.max_frame_bytes < self.max_message_bytes {
            return Err(
                "SECURITY_MAX_FRAME_BYTES must be greater than or equal to SECURITY_MAX_MESSAGE_BYTES"
                    .to_string(),
            );
        }
        if self.max_rooms_per_conn == 0 {
            return Err("SECURITY_MAX_ROOMS_PER_CONN must be greater than 0".to_string());
        }
        if self.max_presence_watches_per_conn == 0 {
            return Err(
                "SECURITY_MAX_PRESENCE_WATCHES_PER_CONN must be greater than 0".to_string(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{RateLimitConfig, SecurityConfig, TlsConfig};

    #[test]
    fn defaults_and_tls_validation_behave_as_expected() {
        let cfg = SecurityConfig::default();
        assert!(!cfg.tls.is_enabled());
        assert_eq!(cfg.tls.handshake_timeout_secs, 10);
        assert_eq!(cfg.tls.handshake_timeout(), Duration::from_secs(10));
        assert!(cfg.tls.validate().is_ok());

        assert_eq!(
            cfg.rate_limit,
            RateLimitConfig {
                messages_per_sec: 20,
                burst_size: 40,
                typing_per_sec: 10,
                typing_burst_size: 20,
                auth_attempts_per_min: 10,
            }
        );
        assert_eq!(cfg.max_message_bytes, 16 * 1024);
        assert_eq!(cfg.max_frame_bytes, 128 * 1024);
        assert_eq!(cfg.max_rooms_per_conn, 64);
        assert_eq!(cfg.max_presence_watches_per_conn, 256);

        let valid_tls = TlsConfig {
            cert_path: Some("/etc/certs/server.crt".to_string()),
            key_path: Some("/etc/certs/server.key".to_string()),
            handshake_timeout_secs: 15,
        };
        assert!(valid_tls.is_enabled());
        assert!(valid_tls.validate().is_ok());

        let cert_only = TlsConfig {
            cert_path: Some("/etc/certs/server.crt".to_string()),
            key_path: None,
            handshake_timeout_secs: 10,
        };
        assert!(!cert_only.is_enabled());
        assert!(cert_only.validate().is_err());

        let key_only = TlsConfig {
            cert_path: None,
            key_path: Some("/etc/certs/server.key".to_string()),
            handshake_timeout_secs: 10,
        };
        assert!(!key_only.is_enabled());
        assert!(key_only.validate().is_err());

        let blank_cert = TlsConfig {
            cert_path: Some("   ".to_string()),
            key_path: Some("/etc/certs/server.key".to_string()),
            handshake_timeout_secs: 10,
        };
        assert!(blank_cert.validate().is_err());
        assert!(cfg.validate().is_ok());

        let zero_msg = SecurityConfig {
            max_message_bytes: 0,
            ..SecurityConfig::default()
        };
        assert!(zero_msg.validate().is_err());

        let zero_frame = SecurityConfig {
            max_frame_bytes: 0,
            ..SecurityConfig::default()
        };
        assert!(zero_frame.validate().is_err());

        let inverted_bounds = SecurityConfig {
            max_message_bytes: 2048,
            max_frame_bytes: 1024,
            ..SecurityConfig::default()
        };
        assert!(inverted_bounds.validate().is_err());

        let zero_rooms = SecurityConfig {
            max_rooms_per_conn: 0,
            ..SecurityConfig::default()
        };
        assert!(zero_rooms.validate().is_err());

        let zero_watches = SecurityConfig {
            max_presence_watches_per_conn: 0,
            ..SecurityConfig::default()
        };
        assert!(zero_watches.validate().is_err());
    }
}
