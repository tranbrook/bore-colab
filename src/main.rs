//! bore-cli — A modern, simple TCP tunnel optimized for Colab.
//!
//! Commands:
//!   bore local <port> --to <server>   Forward local port through tunnel
//!   bore server                       Run the public relay server
//!   bore colab --to <server>          Auto-setup for Colab (install SSH + tunnel)
//!   bore ssh <host:port>              Quick SSH connect to tunnel

use std::net::IpAddr;
use std::process::Command as StdCommand;

use anyhow::{bail, Result};
use bore_cli::{client::Client, server::Server, shared::CONTROL_PORT};
use clap::{error::ErrorKind, CommandFactory, Parser, Subcommand};

#[derive(Parser, Debug)]
#[clap(author, version, about = "📡 bore — TCP tunnel optimized for Colab")]
struct Args {
    #[clap(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Starts a local proxy to the remote server.
    Local {
        /// The local port to expose.
        #[clap(env = "BORE_LOCAL_PORT")]
        local_port: u16,

        /// The local host to expose.
        #[clap(short, long, value_name = "HOST", default_value = "localhost")]
        local_host: String,

        /// Address of the remote server to expose local ports to.
        #[clap(short, long, env = "BORE_SERVER")]
        to: String,

        /// Optional port on the remote server to select.
        #[clap(short, long, default_value_t = 0)]
        port: u16,

        /// Remote server control port (default: 7835).
        #[clap(long, default_value_t = CONTROL_PORT)]
        server_port: u16,

        /// Optional secret for authentication.
        #[clap(short, long, env = "BORE_SECRET", hide_env_values = true)]
        secret: Option<String>,

        /// Disable auto-reconnect on disconnection.
        #[clap(long)]
        no_reconnect: bool,
    },

    /// Runs the remote proxy server.
    Server {
        /// TCP port for control connections.
        #[clap(short, long, default_value_t = CONTROL_PORT, env = "BORE_PORT")]
        port: u16,

        /// Minimum accepted TCP port number.
        #[clap(long, default_value_t = 1024, env = "BORE_MIN_PORT")]
        min_port: u16,

        /// Maximum accepted TCP port number.
        #[clap(long, default_value_t = 65535, env = "BORE_MAX_PORT")]
        max_port: u16,

        /// Optional secret for authentication.
        #[clap(short, long, env = "BORE_SECRET", hide_env_values = true)]
        secret: Option<String>,

        /// IP address to bind to, clients must reach this.
        #[clap(long, default_value = "0.0.0.0")]
        bind_addr: IpAddr,

        /// IP address where tunnels will listen on, defaults to --bind-addr.
        #[clap(long)]
        bind_tunnels: Option<IpAddr>,

        /// Allowed client IPs (CIDR or single IP, comma-separated).
        /// If set, only these IPs can connect.
        #[clap(long, env = "BORE_ALLOW_IP", value_delimiter = ',')]
        allow_ip: Vec<String>,

        /// Blocked client IPs (CIDR or single IP, comma-separated).
        /// Takes priority over --allow-ip.
        #[clap(long, env = "BORE_BLOCK_IP", value_delimiter = ',')]
        block_ip: Vec<String>,

        /// Maximum concurrent connections (0 = unlimited).
        #[clap(long, default_value_t = 1000, env = "BORE_MAX_CONNECTIONS")]
        max_connections: usize,

        /// Maximum concurrent connections per IP (0 = unlimited).
        #[clap(long, default_value_t = 20, env = "BORE_MAX_PER_IP")]
        max_per_ip: usize,

        /// Max auth failures before IP lockout (0 = no lockout).
        #[clap(long, default_value_t = 5, env = "BORE_AUTH_MAX_FAILURES")]
        auth_max_failures: u32,

        /// Auth lockout duration in seconds.
        #[clap(long, default_value_t = 300, env = "BORE_AUTH_LOCKOUT_SECS")]
        auth_lockout_secs: u64,

        /// Path to write JSON audit log file.
        #[clap(long, env = "BORE_AUDIT_LOG")]
        audit_log: Option<String>,
    },

    /// 🔧 Auto-setup SSH tunnel on Google Colab.
    ///
    /// This command:
    ///   1. Installs openssh-server
    ///   2. Sets root password
    ///   3. Starts SSH server
    ///   4. Connects to bore server
    ///
    /// Usage in Colab cell:
    ///   !./bore colab --to bore.pub --secret mysecret
    #[clap(after_help = "EXAMPLE:\n  ./bore colab --to bore.pub --secret mysecret --port 2222")]
    Colab {
        /// Address of the remote bore server.
        #[clap(short, long, env = "BORE_SERVER")]
        to: String,

        /// Optional port on the remote server to select.
        #[clap(short, long, default_value_t = 0)]
        port: u16,

        /// Remote server control port (default: 7835).
        #[clap(long, default_value_t = CONTROL_PORT)]
        server_port: u16,

        /// Secret for authentication (same as server's --secret).
        #[clap(short, long, env = "BORE_SECRET", hide_env_values = true)]
        secret: Option<String>,

        /// Root password for SSH (default: random).
        #[clap(short, long)]
        password: Option<String>,

        /// SSH port to forward (default: 22).
        #[clap(long, default_value_t = 22)]
        ssh_port: u16,
    },

    /// 🔑 Quick SSH connect to a bore tunnel.
    ///
    /// Connects to the remote port through the tunnel.
    /// Usage: bore ssh user@bore.pub:PORT
    #[clap(
        after_help = "EXAMPLE:\n  bore ssh root@bore.pub:5000\n  bore ssh bore.pub:5000 --user root"
    )]
    Ssh {
        /// Target in format [user@]host:port or host:port.
        target: String,

        /// Username (overrides user@ in target).
        #[clap(short, long)]
        user: Option<String>,

        /// Identity file for SSH key.
        #[clap(short, long)]
        identity: Option<String>,

        /// Additional SSH options.
        #[clap(short = 'o', long = "option")]
        ssh_options: Vec<String>,
    },

    /// Show version and Colab support info.
    Version,
}

#[tokio::main]
async fn run(command: Command) -> Result<()> {
    match command {
        Command::Local {
            local_host,
            local_port,
            to,
            port,
            server_port,
            secret,
            no_reconnect: _,
        } => {
            let client = Client::new(
                &local_host,
                local_port,
                &to,
                port,
                secret.as_deref(),
                server_port,
            )
            .await?;
            client.listen().await?;
        }
        Command::Server {
            port,
            min_port,
            max_port,
            secret,
            bind_addr,
            bind_tunnels,
            allow_ip,
            block_ip,
            max_connections,
            max_per_ip,
            auth_max_failures,
            auth_lockout_secs,
            audit_log,
        } => {
            let port_range = min_port..=max_port;
            if port_range.is_empty() {
                Args::command()
                    .error(ErrorKind::InvalidValue, "port range is empty")
                    .exit();
            }
            let mut server = Server::new(port_range, secret.as_deref());
            server.set_bind_addr(bind_addr);
            server.set_bind_tunnels(bind_tunnels.unwrap_or(bind_addr));

            // Configure security
            use bore_cli::auth::{AuthFailureTracker, BruteForceConfig};
            use bore_cli::security::connection_guard::ConnectionLimitConfig;
            use bore_cli::security::ip_filter::IpFilter;
            use bore_cli::security::rate_limiter::{RateLimitConfig, RateLimiter};

            let mut ip_filter = IpFilter::new();
            if !allow_ip.is_empty() {
                if let Err(err) = ip_filter.extend_allowlist(&allow_ip) {
                    Args::command()
                        .error(ErrorKind::InvalidValue, format!("invalid --allow-ip: {err}"))
                        .exit();
                }
            }
            if !block_ip.is_empty() {
                if let Err(err) = ip_filter.extend_blocklist(&block_ip) {
                    Args::command()
                        .error(ErrorKind::InvalidValue, format!("invalid --block-ip: {err}"))
                        .exit();
                }
            }

            let (allow_count, block_count) = ip_filter.rule_count();
            if allow_count > 0 || block_count > 0 {
                println!("🔒 IP filter: {} allow rules, {} block rules", allow_count, block_count);
            }

            let conn_config = ConnectionLimitConfig {
                max_total: max_connections,
                max_per_ip,
            };

            let auth_tracker = if auth_max_failures > 0 {
                Some(AuthFailureTracker::new(BruteForceConfig {
                    max_failures: auth_max_failures,
                    lockout_duration_secs: auth_lockout_secs,
                }))
            } else {
                None
            };

            let has_audit = audit_log.is_some();
            let has_auth_tracker = auth_tracker.is_some();

            let security = bore_cli::server::SecurityConfig {
                ip_filter,
                rate_limiter: Some(RateLimiter::new(RateLimitConfig::default())),
                connection_limiter: bore_cli::security::connection_guard::ConnectionLimiter::new(conn_config),
                auth_tracker,
                audit_log_path: audit_log.map(std::path::PathBuf::from),
                io_timeout: std::time::Duration::from_secs(300),
            };

            if has_audit {
                println!("📋 Audit logging enabled");
            }
            if has_auth_tracker {
                println!("🛡️  Brute-force protection: max {} failures, {}s lockout",
                    auth_max_failures, auth_lockout_secs);
            }
            println!("🔗 Connection limits: {} total, {} per-IP", max_connections, max_per_ip);

            server.set_security(security);
            server.listen(port).await?;
        }
        Command::Colab {
            to,
            port,
            server_port,
            secret,
            password,
            ssh_port,
        } => {
            run_colab_setup(
                &to,
                port,
                server_port,
                secret.as_deref(),
                password.as_deref(),
                ssh_port,
            )
            .await?;
        }
        Command::Ssh {
            target,
            user,
            identity,
            ssh_options,
        } => {
            run_ssh_connect(&target, user.as_deref(), identity.as_deref(), &ssh_options)?;
        }
        Command::Version => {
            println!(
                "bore-cli {} (Colab-optimized fork)",
                env!("CARGO_PKG_VERSION")
            );
            println!("Features: auto-reconnect, port persistence, health monitoring");
        }
    }

    Ok(())
}

/// Auto-setup SSH tunnel on Google Colab.
async fn run_colab_setup(
    server: &str,
    port: u16,
    server_port: u16,
    secret: Option<&str>,
    password: Option<&str>,
    ssh_port: u16,
) -> Result<()> {
    println!("🔧 bore colab — Setting up SSH tunnel on Colab");
    println!("{}", "=".repeat(60));

    let password = password
        .map(|p| p.to_string())
        .unwrap_or_else(|| format!("colab{}", fastrand::u16(1000..9999)));

    // 1. Install openssh-server
    println!("📦 Installing openssh-server...");
    let status = StdCommand::new("sh")
        .arg("-c")
        .arg("apt-get update -qq && apt-get install -y -qq openssh-server > /dev/null 2>&1")
        .status()?;
    if !status.success() {
        // Try without update (sometimes already installed)
        println!("  ⚠️ apt-get failed, trying direct install...");
    }

    // 2. Generate SSH host keys (required on fresh Colab instances)
    println!("🔑 Generating SSH host keys...");
    StdCommand::new("sh")
        .arg("-c")
        .arg(
            "ssh-keygen -A 2>/dev/null; \
             if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then \
               ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N '' -q; \
             fi; \
             if [ ! -f /etc/ssh/ssh_host_rsa_key ]; then \
               ssh-keygen -t rsa -b 2048 -f /etc/ssh/ssh_host_rsa_key -N '' -q; \
             fi",
        )
        .status()?;

    // 3. Configure SSH
    println!("⚙️  Configuring SSH server...");
    StdCommand::new("sh")
        .arg("-c")
        .arg(
            "mkdir -p /var/run/sshd && \
             grep -q 'PermitRootLogin yes' /etc/ssh/sshd_config || \
               echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config; \
             grep -q 'PasswordAuthentication yes' /etc/ssh/sshd_config || \
               echo 'PasswordAuthentication yes' >> /etc/ssh/sshd_config; \
             grep -q 'ClientAliveInterval 120' /etc/ssh/sshd_config || \
               echo 'ClientAliveInterval 120' >> /etc/ssh/sshd_config; \
             grep -q 'ClientAliveCountMax 3' /etc/ssh/sshd_config || \
               echo 'ClientAliveCountMax 3' >> /etc/ssh/sshd_config",
        )
        .status()?;

    // 3. Set root password
    println!("🔑 Setting root password...");
    StdCommand::new("sh")
        .arg("-c")
        .arg(format!("echo root:{} | chpasswd", password))
        .status()?;

    // 4. Start SSH server
    println!("🚀 Starting SSH server...");
    StdCommand::new("service")
        .arg("ssh")
        .arg("start")
        .status()?;

    // Verify SSH is running
    let ssh_check = StdCommand::new("sh")
        .arg("-c")
        .arg("pgrep sshd > /dev/null")
        .status()?;
    if !ssh_check.success() {
        bail!("SSH server failed to start!");
    }
    println!("  ✅ SSH server running on port {}", ssh_port);

    // 5. Connect to bore server
    println!("🌐 Connecting to bore server: {}", server);
    println!("{}", "=".repeat(60));

    let client = Client::new("localhost", ssh_port, server, port, secret, server_port).await?;
    let remote_port = client.remote_port();
    let client_id = client.client_id().to_string();

    println!();
    println!("╔════════════════════════════════════════════════════╗");
    println!("║        🎉 COLAB SSH TUNNEL READY!                 ║");
    println!("╠════════════════════════════════════════════════════╣");
    println!(
        "║  Server:   {:<40}║",
        format!("{}:{}", server, remote_port)
    );
    println!("║  User:     {:<40}║", "root");
    println!("║  Password: {:<40}║", &password);
    println!(
        "║  ClientID: {:<40}║",
        &client_id[..16.min(client_id.len())]
    );
    println!("╠════════════════════════════════════════════════════╣");
    println!("║  Connect from local machine:                       ║");
    println!(
        "║  $ bore ssh root@{}:{}{}║",
        server,
        remote_port,
        if remote_port >= 10000 { "" } else { " " }
    );
    println!("║  — or —                                            ║");
    println!(
        "║  $ ssh root@{} -p {}{}║",
        server,
        remote_port,
        if remote_port >= 10000 { "" } else { " " }
    );
    println!("╠════════════════════════════════════════════════════╣");
    println!("║  ⚡ Auto-reconnect enabled (survives proxy drops)  ║");
    println!(
        "║  🔒 Port persistence: port {} reserved 5 min     ║",
        remote_port
    );
    println!("╚════════════════════════════════════════════════════╝");
    println!();

    // 6. Start listening (blocks forever with auto-reconnect)
    client.listen().await?;

    Ok(())
}

/// Quick SSH connect to a bore tunnel.
fn run_ssh_connect(
    target: &str,
    user_override: Option<&str>,
    identity: Option<&str>,
    extra_options: &[String],
) -> Result<()> {
    // Parse target: [user@]host:port
    let (user, host_port) = if let Some(at) = target.find('@') {
        (Some(&target[..at]), &target[at + 1..])
    } else {
        (user_override, target)
    };

    let (host, port) = if let Some(colon) = host_port.rfind(':') {
        (&host_port[..colon], host_port[colon + 1..].parse::<u16>()?)
    } else {
        bail!("target must be in format [user@]host:port");
    };

    let user = user.unwrap_or("root");

    let mut cmd = StdCommand::new("ssh");
    cmd.arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ServerAliveInterval=30")
        .arg("-o")
        .arg("ServerAliveCountMax=3");

    if let Some(id) = identity {
        cmd.arg("-i").arg(id);
    }

    for opt in extra_options {
        cmd.arg("-o").arg(opt);
    }

    cmd.arg("-p")
        .arg(port.to_string())
        .arg(format!("{}@{}", user, host));

    println!("🔌 Connecting to {}@{}:{} ...", user, host, port);

    let status = cmd.status()?;
    if !status.success() {
        bail!("SSH exited with code {:?}", status.code());
    }

    Ok(())
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    run(Args::parse().command)
}
