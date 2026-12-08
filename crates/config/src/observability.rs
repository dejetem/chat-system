use std::fmt;

#[derive(Clone, PartialEq, Eq)]
pub struct ObservabilityConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub log_format: String,
    pub otlp_endpoint: Option<String>,
    pub service_name: String,
    pub error_rate_window_secs: u64,
    pub error_rate_threshold_pct: u8,
    pub error_rate_min_samples: u64,
    pub alert_cooldown_secs: u64,
    pub alert_webhook_url: Option<String>,
}

impl fmt::Debug for ObservabilityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservabilityConfig")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("log_format", &self.log_format)
            .field("otlp_endpoint", &self.otlp_endpoint)
            .field("service_name", &self.service_name)
            .field("error_rate_window_secs", &self.error_rate_window_secs)
            .field("error_rate_threshold_pct", &self.error_rate_threshold_pct)
            .field("error_rate_min_samples", &self.error_rate_min_samples)
            .field("alert_cooldown_secs", &self.alert_cooldown_secs)
            .field(
                "alert_webhook_url",
                &self.alert_webhook_url.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            host: "0.0.0.0".to_string(),
            port: 9090,
            log_format: "compact".to_string(),
            otlp_endpoint: None,
            service_name: "chat-node".to_string(),
            error_rate_window_secs: 60,
            error_rate_threshold_pct: 5,
            error_rate_min_samples: 20,
            alert_cooldown_secs: 60,
            alert_webhook_url: None,
        }
    }
}

impl ObservabilityConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.host.trim().is_empty() {
            return Err("OBSERVABILITY_HOST cannot be blank".to_string());
        }
        if self.service_name.trim().is_empty() {
            return Err("OTEL_SERVICE_NAME cannot be blank".to_string());
        }
        let fmt_lower = self.log_format.trim().to_ascii_lowercase();
        if !matches!(fmt_lower.as_str(), "compact" | "pretty" | "json") {
            return Err(format!(
                "Invalid OBSERVABILITY_LOG_FORMAT '{}': expected compact, pretty, or json",
                self.log_format
            ));
        }
        if self.error_rate_window_secs == 0 {
            return Err("OBSERVABILITY_ERROR_WINDOW_SECS must be greater than 0".to_string());
        }
        if self.error_rate_threshold_pct == 0 || self.error_rate_threshold_pct > 100 {
            return Err("OBSERVABILITY_ERROR_THRESHOLD_PCT must be between 1 and 100".to_string());
        }
        if self.error_rate_min_samples == 0 {
            return Err("OBSERVABILITY_ERROR_MIN_SAMPLES must be greater than 0".to_string());
        }
        if self.alert_cooldown_secs == 0 {
            return Err("OBSERVABILITY_ALERT_COOLDOWN_SECS must be greater than 0".to_string());
        }
        if let Some(url) = &self.otlp_endpoint {
            let trimmed = url.trim();
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                return Err(
                    "OTEL_EXPORTER_OTLP_ENDPOINT must start with http:// or https://".to_string(),
                );
            }
        }
        if let Some(url) = &self.alert_webhook_url {
            let trimmed = url.trim();
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                return Err(
                    "OBSERVABILITY_ALERT_WEBHOOK_URL must start with http:// or https://"
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ObservabilityConfig;

    #[test]
    fn defaults_validation_and_redaction_behave_as_expected() {
        let cfg = ObservabilityConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.port, 9090);
        assert_eq!(cfg.log_format, "compact");
        assert_eq!(cfg.otlp_endpoint, None);
        assert_eq!(cfg.service_name, "chat-node");
        assert_eq!(cfg.error_rate_window_secs, 60);
        assert_eq!(cfg.error_rate_threshold_pct, 5);
        assert_eq!(cfg.error_rate_min_samples, 20);
        assert_eq!(cfg.alert_cooldown_secs, 60);
        assert!(cfg.validate().is_ok());

        let with_webhook = ObservabilityConfig {
            alert_webhook_url: Some("https://hooks.example.com/secret-token".to_string()),
            otlp_endpoint: Some("http://otel-collector:4318/v1/traces".to_string()),
            ..ObservabilityConfig::default()
        };
        assert!(with_webhook.validate().is_ok());
        let debug_str = format!("{with_webhook:?}");
        assert!(!debug_str.contains("secret-token"));
        assert!(debug_str.contains("[REDACTED]"));

        let bad_fmt = ObservabilityConfig {
            log_format: "xml".to_string(),
            ..ObservabilityConfig::default()
        };
        assert!(bad_fmt.validate().is_err());

        let bad_threshold = ObservabilityConfig {
            error_rate_threshold_pct: 101,
            ..ObservabilityConfig::default()
        };
        assert!(bad_threshold.validate().is_err());

        let bad_otlp = ObservabilityConfig {
            otlp_endpoint: Some("ftp://collector:4318".to_string()),
            ..ObservabilityConfig::default()
        };
        assert!(bad_otlp.validate().is_err());
    }
}
