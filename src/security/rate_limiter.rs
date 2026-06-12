//! Per-IP rate limiting using token bucket algorithm.
//!
//! Uses the `governor` crate for efficient, GCRA-based rate limiting.
//! Tracks per-IP connection attempt rates to prevent brute-force and flooding.

use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

use governor::Quota;
use tokio::sync::Mutex;
use tracing::warn;

use crate::security::audit::{AuditEventType, AuditLogger, EventOutcome};

/// Configuration for rate limiting.
#[derive(Clone, Debug)]
pub struct RateLimitConfig {
    /// Maximum number of requests per IP per second.
    pub requests_per_second: u32,
    /// Burst size (max concurrent requests allowed).
    pub burst_size: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        RateLimitConfig {
            requests_per_second: 5,
            burst_size: 10,
        }
    }
}

/// Per-IP rate limiter with audit logging.
pub struct RateLimiter {
    limiter: Arc<governor::RateLimiter<IpAddr, governor::state::keyed::DefaultKeyedStateStore<IpAddr>, governor::clock::DefaultClock>>,
    config: RateLimitConfig,
    audit: Arc<Mutex<Option<AuditLogger>>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("config", &self.config)
            .finish()
    }
}

impl RateLimiter {
    /// Create a new rate limiter with the given configuration.
    pub fn new(config: RateLimitConfig) -> Self {
        let quota = Quota::per_second(NonZeroU32::new(config.requests_per_second).unwrap_or(NonZeroU32::new(5).unwrap()))
            .allow_burst(NonZeroU32::new(config.burst_size).unwrap_or(NonZeroU32::new(10).unwrap()));

        RateLimiter {
            limiter: Arc::new(governor::RateLimiter::keyed(quota)),
            config,
            audit: Arc::new(Mutex::new(None)),
        }
    }

    /// Create with default configuration.
    pub fn default_limiter() -> Self {
        Self::new(RateLimitConfig::default())
    }

    /// Set the audit logger.
    pub fn set_audit(&mut self, audit: AuditLogger) {
        let audit = Arc::new(Mutex::new(Some(audit)));
        self.audit = audit;
    }

    /// Check if a request from the given IP is allowed.
    /// Returns true if allowed, false if rate limited.
    pub async fn check(&self, ip: IpAddr) -> bool {
        match self.limiter.check_key(&ip) {
            Ok(_) => true,
            Err(_) => {
                warn!(%ip, "rate limit exceeded");
                let audit = self.audit.lock().await;
                if let Some(ref logger) = *audit {
                    logger.log_event(
                        AuditEventType::RateLimitExceeded,
                        ip,
                        0,
                        EventOutcome::Denied,
                        None,
                    ).await;
                }
                false
            }
        }
    }

    /// Get the current configuration.
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_rate_limiter_allows_within_limit() {
        let config = RateLimitConfig {
            requests_per_second: 100,
            burst_size: 100,
        };
        let limiter = RateLimiter::new(config);
        let ip = IpAddr::from([127, 0, 0, 1]);

        for _ in 0..10 {
            assert!(limiter.check(ip).await);
        }
    }

    #[tokio::test]
    async fn test_rate_limiter_blocks_excess() {
        let config = RateLimitConfig {
            requests_per_second: 1,
            burst_size: 3,
        };
        let limiter = RateLimiter::new(config);
        let ip = IpAddr::from([127, 0, 0, 2]);

        assert!(limiter.check(ip).await);
        assert!(limiter.check(ip).await);
        assert!(limiter.check(ip).await);
        assert!(!limiter.check(ip).await);
    }

    #[tokio::test]
    async fn test_rate_limiter_per_ip_isolation() {
        let config = RateLimitConfig {
            requests_per_second: 1,
            burst_size: 2,
        };
        let limiter = RateLimiter::new(config);
        let ip1 = IpAddr::from([127, 0, 0, 1]);
        let ip2 = IpAddr::from([127, 0, 0, 2]);

        assert!(limiter.check(ip1).await);
        assert!(limiter.check(ip1).await);
        assert!(!limiter.check(ip1).await);

        assert!(limiter.check(ip2).await);
        assert!(limiter.check(ip2).await);
    }
}
