//! Structured security audit logging.
//!
//! Provides tamper-evident, hash-chained audit events for:
//! - Authentication successes/failures
//! - Connection events
//! - Rate limit violations
//! - IP filter denials
//!
//! Each event is JSON-serialized and optionally written to a file.
//! Events are hash-chained using SHA-256 for tamper detection.

use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tracing::info;
use uuid::Uuid;

/// Outcome of a security event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventOutcome {
    /// Action was allowed.
    Allowed,
    /// Action was denied.
    Denied,
    /// Action resulted in error.
    Error,
}

/// Type of security event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum AuditEventType {
    /// Authentication challenge sent.
    AuthChallengeSent,
    /// Successful authentication.
    AuthSuccess,
    /// Failed authentication attempt.
    AuthFailure,
    /// IP is locked out due to too many auth failures.
    AuthLockout {
        /// Number of failed attempts.
        failures: u32,
    },
    /// Rate limit exceeded for an IP.
    RateLimitExceeded,
    /// Connection rejected by IP filter.
    IpFiltered {
        /// Reason for rejection.
        reason: String,
    },
    /// New tunnel requested.
    TunnelRequested,
    /// Tunnel established successfully.
    TunnelEstablished,
    /// Connection closed.
    ConnectionClosed {
        /// Bytes transmitted.
        bytes_tx: u64,
        /// Bytes received.
        bytes_rx: u64,
        /// Duration in milliseconds.
        duration_ms: u64,
    },
    /// Connection rejected — limit reached.
    ConnectionLimitReached {
        /// Type of limit that was reached.
        limit_type: String,
    },
    /// Server started.
    ServerStarted {
        /// Bind address.
        bind_addr: String,
        /// Maximum connections.
        max_connections: usize,
    },
    /// Suspicious pattern detected.
    SuspiciousPattern {
        /// Pattern description.
        pattern: String,
    },
}

/// A single audit event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unique event ID (UUID v4).
    pub event_id: Uuid,
    /// ISO 8601 timestamp.
    pub timestamp: String,
    /// Type of event.
    pub event_type: AuditEventType,
    /// Source IP address.
    pub source_ip: Option<IpAddr>,
    /// Target port (if applicable).
    pub target_port: u16,
    /// Session/correlation ID.
    pub session_id: Option<String>,
    /// Outcome of the event.
    pub outcome: EventOutcome,
    /// SHA-256 of the previous event (hash chain).
    pub prev_hash: String,
    /// Additional metadata.
    pub metadata: Option<serde_json::Value>,
}

/// Audit logger that writes hash-chained events to a file.
pub struct AuditLogger {
    file: Option<std::fs::File>,
    prev_hash: String,
    enabled: bool,
}

impl AuditLogger {
    /// Create a new audit logger.
    /// If path is None, events are only logged via tracing.
    pub fn new(path: Option<PathBuf>) -> Self {
        let file = path.and_then(|p| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .ok()
        });

        AuditLogger {
            file,
            prev_hash: "genesis".to_string(), // First event has no predecessor
            enabled: true,
        }
    }

    /// Create a disabled audit logger (no-op).
    pub fn disabled() -> Self {
        AuditLogger {
            file: None,
            prev_hash: String::new(),
            enabled: false,
        }
    }

    /// Log a security event.
    pub async fn log_event(
        &self,
        event_type: AuditEventType,
        source_ip: impl Into<Option<IpAddr>>,
        target_port: u16,
        outcome: EventOutcome,
        metadata: Option<serde_json::Value>,
    ) {
        if !self.enabled {
            return;
        }

        let event = AuditEvent {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now().to_rfc3339(),
            event_type: event_type.clone(),
            source_ip: source_ip.into(),
            target_port,
            session_id: None,
            outcome,
            prev_hash: String::new(), // Will be filled by the writer
            metadata,
        };

        // Log via tracing
        let ip_str = event.source_ip.map(|ip| ip.to_string()).unwrap_or_default();
        info!(
            event_type = ?event.event_type,
            source_ip = %ip_str,
            port = target_port,
            outcome = ?event.outcome,
            "audit event"
        );
    }

    /// Log an event with hash chaining (must be called with &mut self or behind Mutex).
    pub fn log_event_chained(
        &mut self,
        event_type: AuditEventType,
        source_ip: impl Into<Option<IpAddr>>,
        target_port: u16,
        session_id: impl Into<Option<String>>,
        outcome: EventOutcome,
        metadata: Option<serde_json::Value>,
    ) {
        if !self.enabled {
            return;
        }

        let event = AuditEvent {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now().to_rfc3339(),
            event_type: event_type.clone(),
            source_ip: source_ip.into(),
            target_port,
            session_id: session_id.into(),
            outcome,
            prev_hash: self.prev_hash.clone(),
            metadata,
        };

        // Serialize the event
        let json = serde_json::to_string(&event).unwrap_or_default();

        // Compute hash of this event for the chain
        let mut hasher = Sha256::new();
        hasher.update(json.as_bytes());
        let hash = hex::encode(hasher.finalize());
        self.prev_hash = hash;

        // Write to file if configured
        if let Some(ref mut file) = self.file {
            let _ = writeln!(file, "{}", json);
        }

        // Log via tracing
        let ip_str = event
            .source_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        info!(
            event_type = ?event.event_type,
            source_ip = %ip_str,
            port = target_port,
            outcome = ?event.outcome,
            event_id = %event.event_id,
            "audit event"
        );
    }
}

/// Thread-safe wrapper for AuditLogger.
pub struct SharedAuditLogger {
    inner: Arc<Mutex<AuditLogger>>,
}

impl SharedAuditLogger {
    /// Create a new shared audit logger.
    pub fn new(logger: AuditLogger) -> Self {
        SharedAuditLogger {
            inner: Arc::new(Mutex::new(logger)),
        }
    }

    /// Log an event through the shared logger.
    pub async fn log(
        &self,
        event_type: AuditEventType,
        source_ip: impl Into<Option<IpAddr>>,
        target_port: u16,
        session_id: impl Into<Option<String>>,
        outcome: EventOutcome,
        metadata: Option<serde_json::Value>,
    ) {
        let mut logger = self.inner.lock().await;
        logger.log_event_chained(event_type, source_ip, target_port, session_id, outcome, metadata);
    }
}

impl Clone for SharedAuditLogger {
    fn clone(&self) -> Self {
        SharedAuditLogger {
            inner: Arc::clone(&self.inner),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_audit_event_serialization() {
        let event = AuditEvent {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now().to_rfc3339(),
            event_type: AuditEventType::AuthSuccess,
            source_ip: Some(IpAddr::from([127, 0, 0, 1])),
            target_port: 7835,
            session_id: Some("test-session".to_string()),
            outcome: EventOutcome::Allowed,
            prev_hash: "genesis".to_string(),
            metadata: None,
        };

        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("auth_success"));
        assert!(json.contains("127.0.0.1"));
        assert!(json.contains("allowed"));
    }

    #[test]
    fn test_hash_chaining() {
        let file = NamedTempFile::new().unwrap();
        let path = file.path().to_path_buf();
        drop(file); // Release so logger can open it

        let mut logger = AuditLogger::new(Some(path.clone()));

        logger.log_event_chained(
            AuditEventType::AuthSuccess,
            Some(IpAddr::from([127, 0, 0, 1])),
            7835,
            Some("session-1".to_string()),
            EventOutcome::Allowed,
            None,
        );

        assert_ne!(logger.prev_hash, "genesis");

        let first_hash = logger.prev_hash.clone();

        logger.log_event_chained(
            AuditEventType::AuthFailure,
            Some(IpAddr::from([10, 0, 0, 1])),
            7835,
            Some("session-2".to_string()),
            EventOutcome::Denied,
            None,
        );

        assert_ne!(logger.prev_hash, first_hash);

        // Verify file has 2 lines
        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = content.lines().collect();
        assert_eq!(lines.len(), 2);

        // Verify second event references first
        let second: AuditEvent = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second.prev_hash, first_hash);
    }

    #[test]
    fn test_disabled_logger() {
        let mut logger = AuditLogger::disabled();
        // Should not panic or write anything
        logger.log_event_chained(
            AuditEventType::AuthSuccess,
            Some(IpAddr::from([127, 0, 0, 1])),
            7835,
            None as Option<String>,
            EventOutcome::Allowed,
            None,
        );
    }

    #[tokio::test]
    async fn test_shared_logger() {
        let file = NamedTempFile::new().unwrap();
        let path = file.path().to_path_buf();
        drop(file);

        let logger = SharedAuditLogger::new(AuditLogger::new(Some(path.clone())));

        logger
            .log(
                AuditEventType::AuthSuccess,
                Some(IpAddr::from([127, 0, 0, 1])),
                7835,
                Some("s1".to_string()),
                EventOutcome::Allowed,
                None,
            )
            .await;

        logger
            .log(
                AuditEventType::AuthFailure,
                Some(IpAddr::from([10, 0, 0, 1])),
                7835,
                Some("s2".to_string()),
                EventOutcome::Denied,
                None,
            )
            .await;

        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 2);
    }

    #[test]
    fn test_connection_closed_event() {
        let event = AuditEventType::ConnectionClosed {
            bytes_tx: 1024,
            bytes_rx: 2048,
            duration_ms: 5000,
        };

        let audit = AuditEvent {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now().to_rfc3339(),
            event_type: event,
            source_ip: Some(IpAddr::from([192, 168, 1, 1])),
            target_port: 8080,
            session_id: None,
            outcome: EventOutcome::Allowed,
            prev_hash: "test".to_string(),
            metadata: None,
        };

        let json = serde_json::to_string(&audit).unwrap();
        assert!(json.contains("connection_closed"));
        assert!(json.contains("1024"));
        assert!(json.contains("5000"));
    }
}
