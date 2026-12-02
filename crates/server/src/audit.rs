use std::sync::Arc;

use storage::{ChatStorage, MAX_AUDIT_DETAIL_LEN, NewAuditLog};

/// Outcome classification attached to structured security audit log events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Success,
    Denied,
    Failure,
}

impl AuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditOutcome::Success => "success",
            AuditOutcome::Denied => "denied",
            AuditOutcome::Failure => "failure",
        }
    }
}

/// Builder describing a security or administration audit event (without plaintext chat content).
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub event_type: String,
    pub actor_username: Option<String>,
    pub actor_role: Option<String>,
    pub target_username: Option<String>,
    pub room_id: Option<u64>,
    pub peer_addr: Option<String>,
    pub outcome: AuditOutcome,
    pub detail: Option<String>,
}

impl AuditEvent {
    pub fn new(event_type: impl Into<String>, outcome: AuditOutcome) -> Self {
        Self {
            event_type: event_type.into(),
            actor_username: None,
            actor_role: None,
            target_username: None,
            room_id: None,
            peer_addr: None,
            outcome,
            detail: None,
        }
    }

    pub fn with_actor(mut self, username: impl Into<String>, role: impl Into<String>) -> Self {
        self.actor_username = Some(username.into());
        self.actor_role = Some(role.into());
        self
    }

    pub fn with_actor_username(mut self, username: impl Into<String>) -> Self {
        self.actor_username = Some(username.into());
        self
    }

    pub fn with_target(mut self, target_username: impl Into<String>) -> Self {
        self.target_username = Some(target_username.into());
        self
    }

    pub fn with_room_id(mut self, room_id: u64) -> Self {
        self.room_id = Some(room_id);
        self
    }

    pub fn with_peer_addr(mut self, peer_addr: impl Into<String>) -> Self {
        self.peer_addr = Some(peer_addr.into());
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

fn sanitize_audit_detail(raw: Option<String>) -> Option<String> {
    let value = raw?;
    let replaced: String = value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = replaced.trim();
    if trimmed.is_empty() {
        return None;
    }
    let truncated: String = trimmed.chars().take(MAX_AUDIT_DETAIL_LEN).collect();
    let final_trimmed = truncated.trim_end();
    if final_trimmed.is_empty() {
        None
    } else {
        Some(final_trimmed.to_string())
    }
}

/// Emits structured `tracing` audit logs and persists them when [`ChatStorage`] is attached.
#[derive(Clone, Default)]
pub struct AuditLogger {
    storage: Option<Arc<dyn ChatStorage>>,
}

impl std::fmt::Debug for AuditLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLogger")
            .field("has_storage", &self.storage.is_some())
            .finish()
    }
}

impl AuditLogger {
    pub fn new(storage: Option<Arc<dyn ChatStorage>>) -> Self {
        Self { storage }
    }

    /// Emits a structured tracing event and durably persists the audit record if storage is enabled.
    pub async fn log(&self, mut event: AuditEvent) {
        event.detail = sanitize_audit_detail(event.detail);
        let outcome_str = event.outcome.as_str();
        match event.outcome {
            AuditOutcome::Success => {
                tracing::info!(
                    target: "audit",
                    event_type = %event.event_type,
                    outcome = outcome_str,
                    actor = ?event.actor_username,
                    actor_role = ?event.actor_role,
                    target_user = ?event.target_username,
                    room_id = ?event.room_id,
                    peer = ?event.peer_addr,
                    detail = ?event.detail,
                    "security audit event"
                );
            }
            AuditOutcome::Denied | AuditOutcome::Failure => {
                tracing::warn!(
                    target: "audit",
                    event_type = %event.event_type,
                    outcome = outcome_str,
                    actor = ?event.actor_username,
                    actor_role = ?event.actor_role,
                    target_user = ?event.target_username,
                    room_id = ?event.room_id,
                    peer = ?event.peer_addr,
                    detail = ?event.detail,
                    "security audit event"
                );
            }
        }

        if let Some(storage) = &self.storage
            && let Err(err) = storage
                .record_audit_log(NewAuditLog {
                    event_type: event.event_type,
                    actor_username: event.actor_username,
                    actor_role: event.actor_role,
                    target_username: event.target_username,
                    room_id: event.room_id,
                    peer_addr: event.peer_addr,
                    outcome: outcome_str.to_string(),
                    detail: event.detail,
                })
                .await
        {
            tracing::warn!(error = %err, "failed to persist security audit log record");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use storage::{ChatStorage, InMemoryStorage, MAX_AUDIT_DETAIL_LEN};

    use super::{AuditEvent, AuditLogger, AuditOutcome};

    #[tokio::test]
    async fn audit_logger_persists_events_when_storage_is_attached() {
        let storage = Arc::new(InMemoryStorage::new());
        let logger = AuditLogger::new(Some(Arc::clone(&storage) as Arc<dyn ChatStorage>));

        logger
            .log(
                AuditEvent::new("admin_ban_user", AuditOutcome::Success)
                    .with_actor("root", "admin")
                    .with_target("mallory")
                    .with_peer_addr("127.0.0.1:41000")
                    .with_detail("repeated spam"),
            )
            .await;

        let rows = storage.list_audit_logs(10).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_type, "admin_ban_user");
        assert_eq!(rows[0].actor_username.as_deref(), Some("root"));
        assert_eq!(rows[0].actor_role.as_deref(), Some("admin"));
        assert_eq!(rows[0].target_username.as_deref(), Some("mallory"));
        assert_eq!(rows[0].outcome, "success");
        assert_eq!(rows[0].detail.as_deref(), Some("repeated spam"));
    }

    #[tokio::test]
    async fn audit_logger_sanitizes_control_chars_and_truncates_long_details() {
        let storage = Arc::new(InMemoryStorage::new());
        let logger = AuditLogger::new(Some(Arc::clone(&storage) as Arc<dyn ChatStorage>));

        let long_dirty = format!("line1\r\nline2\t{}", "x".repeat(MAX_AUDIT_DETAIL_LEN + 100));
        logger
            .log(
                AuditEvent::new("tls_handshake_failed", AuditOutcome::Failure)
                    .with_peer_addr("127.0.0.1:42000")
                    .with_detail(long_dirty),
            )
            .await;

        let rows = storage.list_audit_logs(10).await.unwrap();
        assert_eq!(rows.len(), 1);
        let stored_detail = rows[0].detail.as_deref().unwrap();
        assert!(!stored_detail.chars().any(char::is_control));
        assert!(stored_detail.chars().count() <= MAX_AUDIT_DETAIL_LEN);
        assert!(stored_detail.starts_with("line1  line2 "));
    }
}
