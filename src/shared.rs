//! Shared data structures, utilities, and protocol definitions.
//!
//! Extended for Colab: client_id for port persistence, client heartbeats,
//! and reconnect acknowledgment.

use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tokio_util::codec::{AnyDelimiterCodec, Framed, FramedParts};
use tracing::trace;
use uuid::Uuid;

/// TCP port used for control connections with the server.
pub const CONTROL_PORT: u16 = 7835;

/// Maximum byte length for a JSON frame in the stream.
pub const MAX_FRAME_LENGTH: usize = 1024;

/// Timeout for network connections and initial protocol messages.
pub const NETWORK_TIMEOUT: Duration = Duration::from_secs(5);

/// Colab-optimized heartbeat interval (well under proxy's ~60s idle timeout).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

/// How long to wait for a heartbeat response before declaring dead.
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);

/// Max missed heartbeats before triggering reconnect.
pub const MAX_MISSED_HEARTBEATS: u32 = 3;

/// How long the server reserves a port for a disconnected client.
pub const PORT_RESERVATION_TTL: Duration = Duration::from_secs(300);

/// Initial backoff delay for reconnection attempts.
pub const RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(1);

/// Maximum backoff delay for reconnection attempts.
pub const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(60);

/// Maximum reconnection attempts before giving up (0 = infinite).
pub const MAX_RECONNECT_ATTEMPTS: u32 = 0;

/// A unique identifier for a client, used for port persistence.
pub type ClientId = String;

/// Generate a stable client ID from machine info.
pub fn generate_client_id() -> ClientId {
    // Use hostname + username + a hash to make a stable but unique ID
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();

    // Mix in various identifying info
    if let Ok(hostname) = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .or_else(|_| {
            std::process::Command::new("hostname")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
    {
        hasher.update(hostname.as_bytes());
    }

    // Colab-specific: use COLAB_VM_ID if available
    if let Ok(colab_id) = std::env::var("COLAB_VM_ID") {
        hasher.update(colab_id.as_bytes());
    }

    // Add a random component for uniqueness per session
    hasher.update(uuid::Uuid::new_v4().as_bytes());

    let hash = hasher.finalize();
    hex::encode(&hash[..8]) // 16-char hex string
}

/// A message from the client on the control connection.
#[derive(Debug, Serialize, Deserialize)]
pub enum ClientMessage {
    /// Response to an authentication challenge from the server.
    Authenticate(String),

    /// Initial client message specifying a port to forward.
    /// Extended with client_id and preferred_port for persistence.
    Hello(HelloParams),

    /// Legacy hello for backward compatibility.
    #[serde(rename = "HelloLegacy")]
    HelloLegacy(u16),

    /// Accepts an incoming TCP connection, using this stream as a proxy.
    Accept(Uuid),

    /// Client heartbeat — lets server know client is alive.
    /// Also used to measure round-trip latency.
    Ping(u64), // timestamp millis

    /// Client is gracefully disconnecting (planned shutdown).
    Disconnect,
}

/// Parameters for the Hello message with Colab extensions.
#[derive(Debug, Serialize, Deserialize)]
pub struct HelloParams {
    /// Requested port (0 = any available).
    pub port: u16,

    /// Client identifier for port persistence across reconnections.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// Preferred port from previous session (for reconnection).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_port: Option<u16>,

    /// Client version string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,

    /// Whether client supports reconnection.
    #[serde(default)]
    pub reconnect: bool,
}

impl From<u16> for HelloParams {
    fn from(port: u16) -> Self {
        HelloParams {
            port,
            client_id: None,
            preferred_port: None,
            version: None,
            reconnect: false,
        }
    }
}

/// A message from the server on the control connection.
#[derive(Debug, Serialize, Deserialize)]
pub enum ServerMessage {
    /// Authentication challenge, sent as the first message, if enabled.
    Challenge(Uuid),

    /// Response to a client's initial message, with actual public port.
    Hello(u16),

    /// Extended hello response with Colab metadata.
    #[serde(rename = "HelloExt")]
    HelloExt(HelloExtParams),

    /// No-op used to test if the client is still reachable.
    Heartbeat,

    /// Server pong in response to client ping.
    Pong(u64), // echo back the timestamp

    /// Asks the client to accept a forwarded TCP connection.
    Connection(Uuid),

    /// Indicates a server error that terminates the connection.
    Error(String),
}

/// Extended hello response with Colab-specific metadata.
#[derive(Debug, Serialize, Deserialize)]
pub struct HelloExtParams {
    /// The assigned public port.
    pub port: u16,

    /// Whether port persistence is active (reconnected to same port).
    #[serde(default)]
    pub port_persistent: bool,

    /// Server-assigned client ID (echoed back).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// Transport stream with JSON frames delimited by null characters.
pub struct Delimited<U>(Framed<U, AnyDelimiterCodec>);

impl<U: AsyncRead + AsyncWrite + Unpin> Delimited<U> {
    /// Construct a new delimited stream.
    pub fn new(stream: U) -> Self {
        let codec = AnyDelimiterCodec::new_with_max_length(vec![0], vec![0], MAX_FRAME_LENGTH);
        Self(Framed::new(stream, codec))
    }

    /// Read the next null-delimited JSON instruction from a stream.
    pub async fn recv<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        trace!("waiting to receive json message");
        if let Some(next_message) = self.0.next().await {
            let byte_message = next_message.context("frame error, invalid byte length")?;
            let serialized_obj =
                serde_json::from_slice(&byte_message).context("unable to parse message")?;
            Ok(serialized_obj)
        } else {
            Ok(None)
        }
    }

    /// Read the next null-delimited JSON instruction, with a default timeout.
    pub async fn recv_timeout<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        timeout(NETWORK_TIMEOUT, self.recv())
            .await
            .context("timed out waiting for initial message")?
    }

    /// Read with a custom timeout (for heartbeat monitoring).
    pub async fn recv_with_timeout<T: DeserializeOwned>(
        &mut self,
        dur: Duration,
    ) -> Result<Option<T>> {
        timeout(dur, self.recv())
            .await
            .context("timed out waiting for message")?
    }

    /// Send a null-terminated JSON instruction on a stream.
    pub async fn send<T: Serialize>(&mut self, msg: T) -> Result<()> {
        trace!("sending json message");
        self.0.send(serde_json::to_string(&msg)?).await?;
        Ok(())
    }

    /// Consume this object, returning current buffers and the inner transport.
    pub fn into_parts(self) -> FramedParts<U, AnyDelimiterCodec> {
        self.0.into_parts()
    }
}
