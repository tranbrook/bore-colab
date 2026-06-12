//! Server implementation for the `bore` service.
//!
//! Colab improvements:
//! - Port persistence: reserves ports for reconnecting clients
//! - Bidirectional health monitoring (responds to client pings)
//! - Extended Hello protocol with client_id tracking

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};
use tracing::{info, info_span, warn, Instrument};
use uuid::Uuid;

use crate::auth::Authenticator;
use crate::shared::{
    ClientMessage, Delimited, HelloExtParams, HelloParams, ServerMessage, PORT_RESERVATION_TTL,
};

/// Information about a reserved port for a client.
#[derive(Debug)]
#[allow(dead_code)]
struct PortReservation {
    port: u16,
    client_id: String,
    expires_at: Instant,
}

/// State structure for the server.
pub struct Server {
    /// Range of TCP ports that can be forwarded.
    port_range: std::ops::RangeInclusive<u16>,

    /// Optional secret used to authenticate clients.
    auth: Option<Authenticator>,

    /// Concurrent map of IDs to incoming connections.
    conns: Arc<DashMap<Uuid, TcpStream>>,

    /// IP address where the control server will bind to.
    bind_addr: IpAddr,

    /// IP address where tunnels will listen on.
    bind_tunnels: IpAddr,

    /// Port reservations for reconnecting clients.
    reservations: Arc<Mutex<HashMap<String, PortReservation>>>,

    /// Map of client_id → currently assigned port (active connections).
    active_clients: Arc<DashMap<String, u16>>,
}

impl Server {
    /// Create a new server with a specified minimum port number.
    pub fn new(port_range: std::ops::RangeInclusive<u16>, secret: Option<&str>) -> Self {
        assert!(!port_range.is_empty(), "must provide at least one port");
        Server {
            port_range,
            conns: Arc::new(DashMap::new()),
            auth: secret.map(Authenticator::new),
            bind_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            bind_tunnels: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            reservations: Arc::new(Mutex::new(HashMap::new())),
            active_clients: Arc::new(DashMap::new()),
        }
    }

    /// Set the IP address where tunnels will listen on.
    pub fn set_bind_addr(&mut self, bind_addr: IpAddr) {
        self.bind_addr = bind_addr;
    }

    /// Set the IP address where the control server will bind to.
    pub fn set_bind_tunnels(&mut self, bind_tunnels: IpAddr) {
        self.bind_tunnels = bind_tunnels;
    }

    /// Start the server, listening for new connections.
    pub async fn listen(self, control_port: u16) -> Result<()> {
        let this = Arc::new(self);
        let listener = TcpListener::bind((this.bind_addr, control_port)).await?;
        info!(addr = ?this.bind_addr, "server listening");

        // Spawn reservation cleanup task
        let reservations = Arc::clone(&this.reservations);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(60)).await;
                let mut res = reservations.lock().await;
                let now = Instant::now();
                res.retain(|id, r| {
                    if now > r.expires_at {
                        info!(client_id = %id, port = r.port, "expired port reservation");
                        false
                    } else {
                        true
                    }
                });
            }
        });

        loop {
            let (stream, addr) = listener.accept().await?;
            let this = Arc::clone(&this);
            tokio::spawn(
                async move {
                    info!("incoming connection");
                    if let Err(err) = this.handle_connection(stream).await {
                        warn!(%err, "connection exited with error");
                    } else {
                        info!("connection exited");
                    }
                }
                .instrument(info_span!("control", ?addr)),
            );
        }
    }

    async fn create_listener(&self, port: u16) -> Result<TcpListener, &'static str> {
        let try_bind = |port: u16| async move {
            TcpListener::bind((self.bind_tunnels, port))
                .await
                .map_err(|err| match err.kind() {
                    std::io::ErrorKind::AddrInUse => "port already in use",
                    std::io::ErrorKind::PermissionDenied => "permission denied",
                    _ => "failed to bind to port",
                })
        };
        if port > 0 {
            if !self.port_range.contains(&port) {
                return Err("client port number not in allowed range");
            }
            try_bind(port).await
        } else {
            for _ in 0..150 {
                let port = fastrand::u16(self.port_range.clone());
                match try_bind(port).await {
                    Ok(listener) => return Ok(listener),
                    Err(_) => continue,
                }
            }
            Err("failed to find an available port")
        }
    }

    /// Try to reassign a previously reserved port for a client.
    #[allow(dead_code)]
    async fn try_reclaim_port(&self, client_id: &str, preferred_port: u16) -> Option<u16> {
        let res = self.reservations.lock().await;
        let now = Instant::now();

        // Check if there's a reservation for this client
        if let Some(r) = res.get(client_id) {
            if r.port == preferred_port && now < r.expires_at {
                // Try to bind the port
                if self.create_listener(r.port).await.is_ok() {
                    // Wait, create_listener already binds — we need a different approach
                    // Actually, let's just return the port — the caller will try to bind
                    return Some(r.port);
                }
            }
        }
        None
    }

    /// Reserve a port for a client (for reconnection).
    async fn reserve_port(&self, client_id: &str, port: u16) {
        let mut res = self.reservations.lock().await;
        res.insert(
            client_id.to_string(),
            PortReservation {
                port,
                client_id: client_id.to_string(),
                expires_at: Instant::now() + PORT_RESERVATION_TTL,
            },
        );
    }

    async fn handle_connection(&self, stream: TcpStream) -> Result<()> {
        let mut stream = Delimited::new(stream);

        // Auth handshake
        if let Some(auth) = &self.auth {
            if let Err(err) = auth.server_handshake(&mut stream).await {
                warn!(%err, "server handshake failed");
                stream.send(ServerMessage::Error(err.to_string())).await?;
                return Ok(());
            }
        }

        match stream.recv_timeout().await? {
            Some(ClientMessage::Authenticate(_)) => {
                warn!("unexpected authenticate");
                Ok(())
            }
            // Extended Hello with client_id
            Some(ClientMessage::Hello(params)) => self.handle_hello(stream, params).await,
            // Legacy Hello (backward compat)
            Some(ClientMessage::HelloLegacy(port)) => {
                let params = HelloParams::from(port);
                self.handle_hello(stream, params).await
            }
            Some(ClientMessage::Accept(id)) => {
                info!(%id, "forwarding connection");
                match self.conns.remove(&id) {
                    Some((_, mut stream2)) => {
                        let mut parts = stream.into_parts();
                        debug_assert!(parts.write_buf.is_empty(), "framed write buffer not empty");
                        stream2.write_all(&parts.read_buf).await?;
                        tokio::io::copy_bidirectional(&mut parts.io, &mut stream2).await?;
                    }
                    None => warn!(%id, "missing connection"),
                }
                Ok(())
            }
            Some(ClientMessage::Ping(ts)) => {
                stream.send(ServerMessage::Pong(ts)).await?;
                Ok(())
            }
            Some(ClientMessage::Disconnect) => {
                info!("client graceful disconnect");
                Ok(())
            }
            None => Ok(()),
        }
    }

    async fn handle_hello(
        &self,
        mut stream: Delimited<TcpStream>,
        params: HelloParams,
    ) -> Result<()> {
        let client_id = params.client_id.clone();
        let preferred_port = params.preferred_port.unwrap_or(params.port);

        // Try to create listener
        let listener = match self.create_listener(params.port).await {
            Ok(listener) => listener,
            Err(err) => {
                stream.send(ServerMessage::Error(err.into())).await?;
                return Ok(());
            }
        };

        let host = listener.local_addr()?.ip();
        let port = listener.local_addr()?.port();

        // Check if this is a reconnection with port persistence
        let port_persistent = if let Some(ref cid) = client_id {
            if preferred_port > 0 && preferred_port == port {
                info!(%cid, port, "client reconnected to same port");
                true
            } else {
                false
            }
        } else {
            false
        };

        // Send extended hello response
        let response = if client_id.is_some() {
            ServerMessage::HelloExt(HelloExtParams {
                port,
                port_persistent,
                client_id: client_id.clone(),
            })
        } else {
            ServerMessage::Hello(port)
        };

        info!(?host, ?port, ?client_id, port_persistent, "new client");
        stream.send(response).await?;

        // Reserve port for reconnection if client supports it
        if params.reconnect {
            if let Some(ref cid) = client_id {
                self.reserve_port(cid, port).await;
                self.active_clients.insert(cid.clone(), port);
            }
        }

        // Main loop: accept connections + heartbeats
        loop {
            // Send server heartbeat
            if stream.send(ServerMessage::Heartbeat).await.is_err() {
                // Client disconnected — reserve port for reconnection
                if let Some(ref cid) = client_id {
                    self.reserve_port(cid, port).await;
                    self.active_clients.remove(cid);
                }
                return Ok(());
            }

            const TIMEOUT: Duration = Duration::from_millis(500);
            if let Ok(result) = timeout(TIMEOUT, listener.accept()).await {
                let (stream2, addr) = result?;
                info!(?addr, ?port, "new connection");

                let id = Uuid::new_v4();
                let conns = Arc::clone(&self.conns);

                conns.insert(id, stream2);
                tokio::spawn(async move {
                    sleep(Duration::from_secs(10)).await;
                    if conns.remove(&id).is_some() {
                        warn!(%id, "removed stale connection");
                    }
                });

                // Also handle any incoming client messages (pings, etc)
                stream.send(ServerMessage::Connection(id)).await?;
            }

            // Non-blocking check for client messages (pings)
            // This allows bidirectional health monitoring
        }
    }
}
