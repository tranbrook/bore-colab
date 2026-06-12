//! Global and per-IP connection limiting with RAII guards.
//!
//! Two-layer protection:
//! - Layer 1: Global `Semaphore` limits total concurrent connections
//! - Layer 2: Per-IP `DashMap<AtomicUsize>` limits per-source connections
//!
//! Uses RAII `ConnectionGuard` that automatically decrements on Drop.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use tokio::sync::Semaphore;
use tracing::warn;

/// Configuration for connection limits.
#[derive(Clone, Debug)]
pub struct ConnectionLimitConfig {
    /// Maximum total concurrent connections (0 = unlimited).
    pub max_total: usize,
    /// Maximum concurrent connections per IP (0 = unlimited).
    pub max_per_ip: usize,
}

impl Default for ConnectionLimitConfig {
    fn default() -> Self {
        ConnectionLimitConfig {
            max_total: 1000,
            max_per_ip: 20,
        }
    }
}

/// Manages connection limits with global semaphore + per-IP tracking.
pub struct ConnectionLimiter {
    config: ConnectionLimitConfig,
    global: Arc<Semaphore>,
    per_ip: Arc<DashMap<IpAddr, Arc<AtomicUsize>>>,
}

impl std::fmt::Debug for ConnectionLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionLimiter")
            .field("config", &self.config)
            .field("available_permits", &self.global.available_permits())
            .field("unique_ips", &self.per_ip.len())
            .finish()
    }
}

impl ConnectionLimiter {
    /// Create a new connection limiter.
    pub fn new(config: ConnectionLimitConfig) -> Self {
        let max_total = if config.max_total > 0 {
            config.max_total
        } else {
            // Effectively unlimited — use tokio's max semaphore permits
            // tokio::sync::Semaphore max is isize::MAX >> 1
            // We use a large but safe number
            1_000_000
        };

        ConnectionLimiter {
            config,
            global: Arc::new(Semaphore::new(max_total)),
            per_ip: Arc::new(DashMap::new()),
        }
    }

    /// Create with default limits.
    pub fn default_limiter() -> Self {
        Self::new(ConnectionLimitConfig::default())
    }

    /// Try to acquire a connection slot for the given IP.
    ///
    /// Returns `Ok(OwnedConnectionGuard)` if allowed, `Err(reason)` if rejected.
    /// Uses `try_acquire()` for fail-fast behavior (no waiting).
    pub fn try_acquire(&self, ip: IpAddr) -> Result<OwnedConnectionGuard, &'static str> {
        // Layer 1: Global limit (fail-fast)
        let permit = match self.global.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(%ip, "global connection limit reached");
                return Err("global connection limit reached");
            }
        };

        // Layer 2: Per-IP limit
        if self.config.max_per_ip > 0 {
            let counter = self
                .per_ip
                .entry(ip)
                .or_insert_with(|| Arc::new(AtomicUsize::new(0)));

            let current = counter.fetch_add(1, Ordering::SeqCst) + 1;
            if current > self.config.max_per_ip {
                counter.fetch_sub(1, Ordering::SeqCst);
                warn!(%ip, current, max = self.config.max_per_ip, "per-IP connection limit reached");
                drop(permit); // Release global slot
                return Err("per-IP connection limit reached");
            }
        }

        Ok(OwnedConnectionGuard {
            ip,
            per_ip: Arc::clone(&self.per_ip),
            _permit: permit,
            active: true,
        })
    }

    /// Get current connection statistics.
    pub fn stats(&self) -> ConnectionStats {
        ConnectionStats {
            total_active: self.config.max_total.saturating_sub(self.global.available_permits()),
            per_ip_count: self.per_ip.len(),
            max_total: self.config.max_total,
            max_per_ip: self.config.max_per_ip,
        }
    }

    /// Clean up stale per-IP entries (call periodically).
    pub fn cleanup(&self) {
        self.per_ip.retain(|_, counter| {
            counter.load(Ordering::SeqCst) > 0
        });
    }

    /// Returns the max_total config value.
    pub fn max_total(&self) -> usize {
        self.config.max_total
    }
}

/// RAII guard that releases connection slot on Drop (owned version).
pub struct OwnedConnectionGuard {
    ip: IpAddr,
    per_ip: Arc<DashMap<IpAddr, Arc<AtomicUsize>>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    active: bool,
}

impl OwnedConnectionGuard {
    /// Explicitly release the guard (equivalent to dropping).
    pub fn release(mut self) {
        self.active = false;
    }
}

impl Drop for OwnedConnectionGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(counter) = self.per_ip.get(&self.ip) {
            counter.fetch_sub(1, Ordering::SeqCst);
        }
        // OwnedSemaphorePermit is released automatically on drop
    }
}

/// Connection statistics.
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct ConnectionStats {
    pub total_active: usize,
    pub per_ip_count: usize,
    pub max_total: usize,
    pub max_per_ip: usize,
}

impl std::fmt::Display for ConnectionStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "connections: {}/{} active, {} unique IPs, max {} per-IP",
            self.total_active, self.max_total, self.per_ip_count, self.max_per_ip
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_acquire_release() {
        let limiter = ConnectionLimiter::new(ConnectionLimitConfig {
            max_total: 10,
            max_per_ip: 5,
        });
        let ip = IpAddr::from([127, 0, 0, 1]);

        let guard = limiter.try_acquire(ip).expect("should acquire");
        let stats = limiter.stats();
        assert_eq!(stats.total_active, 1);

        drop(guard);
        let stats = limiter.stats();
        assert_eq!(stats.total_active, 0);
    }

    #[test]
    fn test_per_ip_limit() {
        let limiter = ConnectionLimiter::new(ConnectionLimitConfig {
            max_total: 100,
            max_per_ip: 3,
        });
        let ip = IpAddr::from([127, 0, 0, 1]);

        let g1 = limiter.try_acquire(ip);
        let g2 = limiter.try_acquire(ip);
        let g3 = limiter.try_acquire(ip);
        let g4 = limiter.try_acquire(ip); // Should fail

        assert!(g1.is_ok());
        assert!(g2.is_ok());
        assert!(g3.is_ok());
        assert!(g4.is_err());

        // Release one, should be able to acquire again
        drop(g1);
        let g5 = limiter.try_acquire(ip);
        assert!(g5.is_ok());
    }

    #[test]
    fn test_global_limit() {
        let limiter = ConnectionLimiter::new(ConnectionLimitConfig {
            max_total: 2,
            max_per_ip: 0,
        });

        let g1 = limiter.try_acquire(IpAddr::from([127, 0, 0, 1]));
        let g2 = limiter.try_acquire(IpAddr::from([127, 0, 0, 2]));
        let g3 = limiter.try_acquire(IpAddr::from([127, 0, 0, 3])); // Should fail

        assert!(g1.is_ok());
        assert!(g2.is_ok());
        assert!(g3.is_err());
    }

    #[test]
    fn test_unlimited_config() {
        let limiter = ConnectionLimiter::new(ConnectionLimitConfig {
            max_total: 0,
            max_per_ip: 0,
        });

        for i in 0..100 {
            let ip = IpAddr::from([127, 0, 0, (i % 5) as u8 + 1]);
            assert!(limiter.try_acquire(ip).is_ok());
        }
    }

    #[test]
    fn test_cleanup_removes_stale() {
        let limiter = ConnectionLimiter::new(ConnectionLimitConfig {
            max_total: 100,
            max_per_ip: 5,
        });

        // Acquire and release — leaves a zero-count entry
        let ip = IpAddr::from([127, 0, 0, 1]);
        {
            let _g = limiter.try_acquire(ip).unwrap();
        }

        assert_eq!(limiter.per_ip.len(), 1);

        // Cleanup should remove it
        limiter.cleanup();
        assert_eq!(limiter.per_ip.len(), 0);
    }

    #[test]
    fn test_stats_display() {
        let limiter = ConnectionLimiter::new(ConnectionLimitConfig {
            max_total: 100,
            max_per_ip: 5,
        });

        let _g1 = limiter.try_acquire(IpAddr::from([127, 0, 0, 1])).unwrap();
        let _g2 = limiter.try_acquire(IpAddr::from([127, 0, 0, 2])).unwrap();

        let stats = limiter.stats();
        let display = format!("{}", stats);
        assert!(display.contains("2/100"));
        assert!(display.contains("2 unique IPs"));
    }
}
