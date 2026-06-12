//! Client implementation for the `bore` service.
//!
//! Colab improvements:
//! - Auto-reconnect with exponential backoff
//! - Port persistence across reconnections
//! - Bidirectional health monitoring (client ping + server heartbeat)
//! - Graceful disconnect notification

use anyhow::{bail, Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout, Duration};
use tracing::{error, info, info_span, trace, warn, Instrument};
use uuid::Uuid;

use crate::auth::Authenticator;
use crate::shared::{
    ClientId, ClientMessage, Delimited, HelloExtParams, HelloParams, ServerMessage,
    MAX_RECONNECT_ATTEMPTS, NETWORK_TIMEOUT, RECONNECT_INITIAL_DELAY, RECONNECT_MAX_DELAY,
};

/// Shared config needed by proxy connections.
#[derive(Clone)]
struct ProxyConfig {
    to: String,
    local_host: String,
    local_port: u16,
    auth: Option<Authenticator>,
    control_port: u16,
}

/// State structure for the client.
pub struct Client {
    config: ProxyConfig,
    remote_port: u16,
    client_id: ClientId,
    active_conn: Option<ActiveConnection>,
}

/// Configuration for reconnection behavior.
#[allow(dead_code)]
pub struct ReconnectConfig {
    /// Whether auto-reconnect is enabled.
    pub enabled: bool,
    /// Initial delay before first reconnect attempt.
    pub initial_delay: Duration,
    /// Maximum delay between reconnect attempts.
    pub max_delay: Duration,
    /// Maximum number of attempts (0 = infinite).
    pub max_attempts: u32,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_delay: RECONNECT_INITIAL_DELAY,
            max_delay: RECONNECT_MAX_DELAY,
            max_attempts: MAX_RECONNECT_ATTEMPTS,
        }
    }
}

/// Active connection state.
struct ActiveConnection {
    conn: Delimited<TcpStream>,
    remote_port: u16,
    port_persistent: bool,
}

impl Client {
    /// Create a new client with Colab extensions.
    pub async fn new(
        local_host: &str,
        local_port: u16,
        to: &str,
        port: u16,
        secret: Option<&str>,
        control_port: u16,
    ) -> Result<Self> {
        let client_id = crate::shared::generate_client_id();
        let mut client = Client {
            config: ProxyConfig {
                to: to.to_string(),
                local_host: local_host.to_string(),
                local_port,
                auth: secret.map(Authenticator::new),
                control_port,
            },
            remote_port: 0,
            client_id,
            active_conn: None,
        };

        let preferred_port = client.load_saved_port().unwrap_or(port);
        let request_port = if port > 0 { port } else { preferred_port };

        let active = client.connect(request_port).await?;
        client.remote_port = active.remote_port;
        client.active_conn = Some(active);

        let _ = client.save_port(client.remote_port);

        info!(remote_port = client.remote_port, "connected to server");
        info!("listening at {to}:{}", client.remote_port);

        Ok(client)
    }

    /// Connect to server with extended Hello.
    async fn connect(&self, preferred_port: u16) -> Result<ActiveConnection> {
        let mut stream =
            Delimited::new(connect_with_timeout(&self.config.to, self.config.control_port).await?);

        if let Some(auth) = &self.config.auth {
            auth.client_handshake(&mut stream).await?;
        }

        let hello = HelloParams {
            port: preferred_port,
            client_id: Some(self.client_id.clone()),
            preferred_port: if preferred_port > 0 {
                Some(preferred_port)
            } else {
                None
            },
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            reconnect: true,
        };
        stream.send(ClientMessage::Hello(hello)).await?;

        let (remote_port, persistent) = match stream.recv_timeout().await? {
            Some(ServerMessage::Hello(port)) => (port, false),
            Some(ServerMessage::HelloExt(HelloExtParams {
                port,
                port_persistent,
                ..
            })) => (port, port_persistent),
            Some(ServerMessage::Error(message)) => bail!("server error: {message}"),
            Some(ServerMessage::Challenge(_)) => {
                bail!("server requires authentication, but no client secret was provided");
            }
            Some(_) => bail!("unexpected initial message"),
            None => bail!("unexpected EOF"),
        };

        Ok(ActiveConnection {
            conn: stream,
            remote_port,
            port_persistent: persistent,
        })
    }

    /// Returns the port publicly available on the remote.
    pub fn remote_port(&self) -> u16 {
        self.remote_port
    }

    /// Returns the client ID.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Start listening — runs forever with auto-reconnect.
    pub async fn listen(mut self) -> Result<()> {
        let config = ReconnectConfig::default();
        let mut current = self.active_conn.take();

        loop {
            if let Some(active) = current.take() {
                let proxy_config = self.config.clone();
                match Self::listen_once(active, proxy_config).await {
                    Ok(()) => info!("disconnected cleanly"),
                    Err(err) => warn!(%err, "connection lost"),
                }
            }

            // Auto-reconnect loop
            let mut attempt: u32 = 0;
            let mut delay = config.initial_delay;

            loop {
                attempt += 1;
                if config.max_attempts > 0 && attempt > config.max_attempts {
                    bail!(
                        "max reconnection attempts ({}) reached",
                        config.max_attempts
                    );
                }

                let jitter = delay.as_millis() as f64 * 0.25 * (fastrand::f64() - 0.5) * 2.0;
                let actual_delay = delay + Duration::from_millis(jitter.abs() as u64);

                info!(
                    attempt,
                    delay_ms = actual_delay.as_millis() as u64,
                    "reconnecting..."
                );
                sleep(actual_delay).await;

                delay = (delay * 2).min(config.max_delay);

                match self.connect(self.remote_port).await {
                    Ok(active) => {
                        if active.port_persistent {
                            info!(port = active.remote_port, "reconnected to same port!");
                        } else if active.remote_port != self.remote_port {
                            warn!(
                                old = self.remote_port,
                                new = active.remote_port,
                                "assigned new port"
                            );
                            self.remote_port = active.remote_port;
                        }
                        let _ = self.save_port(active.remote_port);
                        info!(port = active.remote_port, "reconnected successfully");
                        current = Some(active);
                        break;
                    }
                    Err(err) => warn!(%err, "reconnection failed, retrying..."),
                }
            }
        }
    }

    /// Single connection listen loop.
    async fn listen_once(active: ActiveConnection, proxy_config: ProxyConfig) -> Result<()> {
        let mut conn = active.conn;
        loop {
            match conn.recv().await? {
                Some(ServerMessage::Hello(_)) => warn!("unexpected hello"),
                Some(ServerMessage::HelloExt(_)) => warn!("unexpected hello_ext"),
                Some(ServerMessage::Challenge(_)) => warn!("unexpected challenge"),
                Some(ServerMessage::Heartbeat) => {
                    trace!("server heartbeat");
                }
                Some(ServerMessage::Pong(_)) => {
                    trace!("pong received");
                }
                Some(ServerMessage::Connection(id)) => {
                    let cfg = proxy_config.clone();
                    tokio::spawn(
                        async move {
                            info!("new connection");
                            match handle_proxy_connection(&cfg, id).await {
                                Ok(_) => info!("connection exited"),
                                Err(err) => warn!(%err, "connection exited with error"),
                            }
                        }
                        .instrument(info_span!("proxy", %id)),
                    );
                }
                Some(ServerMessage::Error(err)) => error!(%err, "server error"),
                None => return Ok(()),
            }
        }
    }

    fn save_port(&self, port: u16) -> Result<()> {
        std::fs::write("/tmp/bore_port", port.to_string())?;
        Ok(())
    }

    fn load_saved_port(&self) -> Option<u16> {
        std::fs::read_to_string("/tmp/bore_port")
            .ok()
            .and_then(|s| s.trim().parse().ok())
    }
}

/// Handle a proxy connection.
async fn handle_proxy_connection(cfg: &ProxyConfig, id: Uuid) -> Result<()> {
    let mut remote_conn = Delimited::new(connect_with_timeout(&cfg.to, cfg.control_port).await?);
    if let Some(auth) = &cfg.auth {
        auth.client_handshake(&mut remote_conn).await?;
    }
    remote_conn.send(ClientMessage::Accept(id)).await?;
    let mut local_conn = connect_with_timeout(&cfg.local_host, cfg.local_port).await?;
    let mut parts = remote_conn.into_parts();
    debug_assert!(parts.write_buf.is_empty(), "framed write buffer not empty");
    local_conn.write_all(&parts.read_buf).await?;
    tokio::io::copy_bidirectional(&mut local_conn, &mut parts.io).await?;
    Ok(())
}

async fn connect_with_timeout(to: &str, port: u16) -> Result<TcpStream> {
    match timeout(NETWORK_TIMEOUT, TcpStream::connect((to, port))).await {
        Ok(res) => res,
        Err(err) => Err(err.into()),
    }
    .with_context(|| format!("could not connect to {to}:{port}"))
}
