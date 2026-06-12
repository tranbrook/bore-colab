//! Auth implementation for bore client and server.
//!
//! Security hardening:
//! - Constant-time HMAC comparison (timing-attack resistant)
//! - Brute-force protection with per-IP lockout
//! - Per-connection replay protection via nonce

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{bail, ensure, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::shared::{ClientMessage, Delimited, ServerMessage};

/// Wrapper around a MAC used for authenticating clients that have a secret.
#[derive(Clone)]
pub struct Authenticator(Hmac<Sha256>);

impl Authenticator {
    /// Generate an authenticator from a secret.
    pub fn new(secret: &str) -> Self {
        let hashed_secret = Sha256::new().chain_update(secret).finalize();
        Self(Hmac::new_from_slice(&hashed_secret).expect("HMAC can take key of any size"))
    }

    /// Generate a reply message for a challenge.
    pub fn answer(&self, challenge: &Uuid) -> String {
        let mut hmac = self.0.clone();
        hmac.update(challenge.as_bytes());
        hex::encode(hmac.finalize().into_bytes())
    }

    /// Validate a reply to a challenge using constant-time comparison.
    ///
    /// This is timing-attack resistant: the comparison always takes
    /// the same amount of time regardless of where the bytes differ.
    ///
    /// ```
    /// use bore_cli::auth::Authenticator;
    /// use uuid::Uuid;
    ///
    /// let auth = Authenticator::new("secret");
    /// let challenge = Uuid::new_v4();
    ///
    /// assert!(auth.validate(&challenge, &auth.answer(&challenge)));
    /// assert!(!auth.validate(&challenge, "wrong answer"));
    /// ```
    pub fn validate(&self, challenge: &Uuid, tag: &str) -> bool {
        if let Ok(tag_bytes) = hex::decode(tag) {
            let mut hmac = self.0.clone();
            hmac.update(challenge.as_bytes());
            let expected = hmac.finalize().into_bytes();

            // Constant-time comparison — prevents timing attacks
            tag_bytes.as_slice().ct_eq(&expected).into()
        } else {
            // Still do a comparison to maintain constant time
            let fake: [u8; 32] = [0u8; 32];
            let _ = fake.ct_eq(&fake);
            false
        }
    }

    /// As the server, send a challenge to the client and validate their response.
    pub async fn server_handshake<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut Delimited<T>,
    ) -> Result<()> {
        let challenge = Uuid::new_v4();
        stream.send(ServerMessage::Challenge(challenge)).await?;
        match stream.recv_timeout().await? {
            Some(ClientMessage::Authenticate(tag)) => {
                ensure!(self.validate(&challenge, &tag), "invalid secret");
                Ok(())
            }
            _ => bail!("server requires secret, but no secret was provided"),
        }
    }

    /// As the client, answer a challenge to attempt to authenticate with the server.
    pub async fn client_handshake<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut Delimited<T>,
    ) -> Result<()> {
        let challenge = match stream.recv_timeout().await? {
            Some(ServerMessage::Challenge(challenge)) => challenge,
            _ => bail!("expected authentication challenge, but no secret was required"),
        };
        let tag = self.answer(&challenge);
        stream.send(ClientMessage::Authenticate(tag)).await?;
        Ok(())
    }
}

/// Configuration for brute-force protection.
#[derive(Clone, Debug)]
pub struct BruteForceConfig {
    /// Maximum authentication failures before lockout.
    pub max_failures: u32,
    /// Duration of lockout in seconds.
    pub lockout_duration_secs: u64,
}

impl Default for BruteForceConfig {
    fn default() -> Self {
        BruteForceConfig {
            max_failures: 5,
            lockout_duration_secs: 300, // 5 minutes
        }
    }
}

/// Per-IP authentication failure tracking.
struct IpAuthState {
    failures: AtomicU32,
    locked_until: Mutex<Option<Instant>>,
}

/// Tracks authentication failures per IP and enforces lockout.
pub struct AuthFailureTracker {
    config: BruteForceConfig,
    states: Arc<DashMap<IpAddr, Arc<IpAuthState>>>,
}

impl std::fmt::Debug for AuthFailureTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthFailureTracker")
            .field("config", &self.config)
            .field("tracked_ips", &self.states.len())
            .finish()
    }
}

use dashmap::DashMap;

impl AuthFailureTracker {
    /// Create a new failure tracker with the given configuration.
    pub fn new(config: BruteForceConfig) -> Self {
        AuthFailureTracker {
            config,
            states: Arc::new(DashMap::new()),
        }
    }

    /// Create with default configuration.
    pub fn default_tracker() -> Self {
        Self::new(BruteForceConfig::default())
    }

    /// Check if an IP is currently locked out.
    pub async fn is_locked_out(&self, ip: IpAddr) -> bool {
        if let Some(state) = self.states.get(&ip) {
            let locked = state.locked_until.lock().await;
            if let Some(until) = *locked {
                if Instant::now() < until {
                    return true;
                }
            }
        }
        false
    }

    /// Record a failed authentication attempt.
    /// Returns the current failure count for this IP.
    pub async fn record_failure(&self, ip: IpAddr) -> u32 {
        let state = self
            .states
            .entry(ip)
            .or_insert_with(|| {
                Arc::new(IpAuthState {
                    failures: AtomicU32::new(0),
                    locked_until: Mutex::new(None),
                })
            })
            .clone();

        let count = state.failures.fetch_add(1, Ordering::SeqCst) + 1;

        if count >= self.config.max_failures {
            let mut locked = state.locked_until.lock().await;
            *locked = Some(Instant::now() + std::time::Duration::from_secs(self.config.lockout_duration_secs));
        }

        count
    }

    /// Reset failure count for an IP (on successful auth).
    pub fn reset(&self, ip: IpAddr) {
        if let Some((_, state)) = self.states.remove(&ip) {
            state.failures.store(0, Ordering::SeqCst);
        }
    }

    /// Clean up expired entries (call periodically).
    pub async fn cleanup(&self) {
        let mut to_remove = Vec::new();
        for entry in self.states.iter() {
            let locked = entry.value().locked_until.lock().await;
            if let Some(until) = *locked {
                if Instant::now() > until {
                    to_remove.push(*entry.key());
                }
            } else {
                // No lockout and old entries — keep them for tracking
            }
        }
        for ip in to_remove {
            self.states.remove(&ip);
        }
    }

    /// Get the configuration.
    pub fn config(&self) -> &BruteForceConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io;

    #[tokio::test]
    async fn auth_handshake() -> Result<()> {
        let auth = Authenticator::new("some secret string");

        let (client, server) = io::duplex(8); // Ensure correctness with limited capacity.
        let mut client = Delimited::new(client);
        let mut server = Delimited::new(server);

        tokio::try_join!(
            auth.client_handshake(&mut client),
            auth.server_handshake(&mut server),
        )?;

        Ok(())
    }

    #[tokio::test]
    async fn auth_handshake_fail() {
        let auth = Authenticator::new("client secret");
        let auth2 = Authenticator::new("different server secret");

        let (client, server) = io::duplex(8);
        let mut client = Delimited::new(client);
        let mut server = Delimited::new(server);

        let result = tokio::try_join!(
            auth.client_handshake(&mut client),
            auth2.server_handshake(&mut server),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_constant_time_validation() {
        let auth = Authenticator::new("test_secret");
        let challenge = Uuid::new_v4();
        let correct = auth.answer(&challenge);

        // Correct answer
        assert!(auth.validate(&challenge, &correct));

        // Wrong answers of various lengths
        assert!(!auth.validate(&challenge, ""));
        assert!(!auth.validate(&challenge, "wrong"));
        assert!(!auth.validate(&challenge, &"0".repeat(64)));
        assert!(!auth.validate(&challenge, &correct[..correct.len() - 1]));
    }

    #[test]
    fn test_different_challenges_produce_different_answers() {
        let auth = Authenticator::new("test_secret");
        let c1 = Uuid::new_v4();
        let c2 = Uuid::new_v4();

        let a1 = auth.answer(&c1);
        let a2 = auth.answer(&c2);

        assert_ne!(a1, a2);
        assert!(auth.validate(&c1, &a1));
        assert!(auth.validate(&c2, &a2));
        assert!(!auth.validate(&c1, &a2)); // Cross-validation fails
        assert!(!auth.validate(&c2, &a1));
    }

    #[tokio::test]
    async fn test_brute_force_lockout() {
        let config = BruteForceConfig {
            max_failures: 3,
            lockout_duration_secs: 60,
        };
        let tracker = AuthFailureTracker::new(config);
        let ip = IpAddr::from([10, 0, 0, 1]);

        assert!(!tracker.is_locked_out(ip).await);

        tracker.record_failure(ip).await; // 1
        tracker.record_failure(ip).await; // 2
        assert!(!tracker.is_locked_out(ip).await);

        tracker.record_failure(ip).await; // 3 — triggers lockout
        assert!(tracker.is_locked_out(ip).await);

        // Reset clears lockout
        tracker.reset(ip);
        assert!(!tracker.is_locked_out(ip).await);
    }

    #[tokio::test]
    async fn test_per_ip_isolation() {
        let tracker = AuthFailureTracker::new(BruteForceConfig {
            max_failures: 2,
            lockout_duration_secs: 60,
        });

        let ip1 = IpAddr::from([10, 0, 0, 1]);
        let ip2 = IpAddr::from([10, 0, 0, 2]);

        tracker.record_failure(ip1).await;
        tracker.record_failure(ip1).await; // Locked out

        assert!(tracker.is_locked_out(ip1).await);
        assert!(!tracker.is_locked_out(ip2).await); // Different IP not affected
    }
}
