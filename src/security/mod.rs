//! Security hardening module for bore.
//!
//! Provides:
//! - IP-based access control (allowlist/blocklist with CIDR)
//! - Per-IP rate limiting (token bucket via governor)
//! - Global + per-IP connection limits (RAII guards)
//! - Structured security audit logging
//! - Constant-time auth comparison
//! - Brute-force protection

pub mod audit;
pub mod connection_guard;
pub mod ip_filter;
pub mod rate_limiter;

pub use audit::{AuditEvent, AuditEventType, AuditLogger, EventOutcome};
pub use connection_guard::ConnectionLimiter;
pub use ip_filter::IpFilter;
pub use rate_limiter::RateLimiter;
