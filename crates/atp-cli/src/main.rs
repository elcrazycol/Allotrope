//! Allotrope CLI (`atp`) — M2: ATP/1 core over UDP (PoC) or TLS 1.3 + WebSocket
//! with a decoy website, plus a SOCKS5 proxy plan.
//!
//! Commands:
//! * `keygen`  — generate a server identity (seed + public key).
//! * `certgen` — generate a dev CA + server certificate for the TLS carrier.
//! * `server`  — run a self-hosted ingress+exit node (`--carrier udp|tls`).
//! * `ping`    — OSH handshake + encrypted PING/PONG RTT measurement.
//! * `echo`    — send an encrypted datagram and verify the echo.
//! * `bench`   — reliable stream upload benchmark (SACK/ARQ/NewReno).
//! * `socks`   — local SOCKS5 proxy tunnelled through a TLS/WS exit node.

use atp_cli::{client, helper, node, profile, server, tun};

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use client::CarrierArgs;

#[derive(Parser, Debug)]
#[command(
    name = "atp",
    version,
    about = "Allotrope Transport Protocol (ATP/1)",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate a server identity (32-byte seed + Ed25519 public key).
    Keygen,
    /// Generate a dev CA and server certificate (PEM) for the TLS/WS carrier.
    Certgen(CertgenArgs),
    /// Run a self-hosted ingress+exit node.
    Server(ServerArgs),
    /// OSH handshake, then measure encrypted PING/PONG RTT.
    Ping(PingArgs),
    /// OSH handshake, then send an encrypted datagram and verify the echo.
    Echo(EchoArgs),
    /// Reliable stream upload benchmark (SACK ARQ + NewReno congestion control).
    Bench(BenchArgs),
    /// Local SOCKS5 proxy (TCP CONNECT) tunnelled through a TLS/WS or media exit node.
    Socks(SocksArgs),
    /// Full L3 VPN client: route IPv4 traffic through a TUN device (requires root).
    Tun(TunArgs),
    /// Generate a compact subscription key (`ATP1-...`) for desktop/mobile clients.
    ProfileKey(ProfileKeyArgs),
    /// Merge several `ATP1-...` keys (or files with keys) into one multi-server subscription.
    ProfileMerge(ProfileMergeArgs),
    /// Initialize multi-user DB and print/update the owner subscription key (idempotent).
    PanelInit(PanelInitArgs),
    /// Update the installed Linux server to the latest release and restart services.
    Update,
    /// Run the privileged desktop helper daemon (macOS menu-bar app backend).
    Helper(HelperArgs),
}

#[derive(Args, Debug)]
struct ProfileKeyArgs {
    /// Server hostname used for TLS SNI and to connect (e.g. status.example.com).
    #[arg(long)]
    host: String,
    /// Server Ed25519 public key (hex, 32 bytes).
    #[arg(long)]
    pubkey: String,
    #[arg(long, default_value = "Allotrope")]
    name: String,
    #[arg(long, default_value_t = 443)]
    port: u16,
    /// TLS SNI / certificate hostname (defaults to --host).
    #[arg(long)]
    sni: Option<String>,
    /// Default carrier: `tls` or `media`.
    #[arg(long, default_value = "tls")]
    carrier: String,
    #[arg(long, default_value = "/api/events")]
    ws_path: String,
    #[arg(long, default_value = "10.7.0.2")]
    tls_address: String,
    #[arg(long, default_value = "10.7.0.1")]
    tls_peer: String,
    #[arg(long, default_value = "voice")]
    media_profile: String,
    #[arg(long, default_value = "10.8.0.2")]
    media_address: String,
    #[arg(long, default_value = "10.8.0.1")]
    media_peer: String,
    #[arg(long, default_value = "255.255.255.0")]
    netmask: String,
    #[arg(long, default_value_t = 1280)]
    mtu: u16,
    #[arg(long, default_value = "4+1")]
    fec: String,
    /// Optional per-key auth token for future multi-user panels (key v3).
    #[arg(long)]
    auth_token: Option<String>,
    /// Optional user display name/id stored in key v3 auth metadata.
    #[arg(long)]
    user: Option<String>,
    /// Optional device identifier stored in key v3 auth metadata.
    #[arg(long)]
    device_id: Option<String>,
    /// Optional panel key identifier stored in key v3 auth metadata.
    #[arg(long)]
    key_id: Option<String>,
    /// Optional traffic quota hint in bytes (key v3 metadata).
    #[arg(long)]
    quota_bytes: Option<u64>,
    /// Optional expiry hint as Unix timestamp seconds (key v3 metadata).
    #[arg(long)]
    expires_at: Option<u64>,
    /// Optional maximum simultaneous devices/sessions (key v3 metadata).
    #[arg(long)]
    max_devices: Option<u16>,
}

#[derive(Args, Debug)]
struct ProfileMergeArgs {
    /// Subscription display name stored in the merged key.
    #[arg(long, default_value = "Allotrope")]
    name: String,
    /// Also write the merged key to this file.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Subscription keys (`ATP1-...`) or paths to files containing one or more keys.
    #[arg(required = true, value_name = "KEY_OR_FILE")]
    keys: Vec<String>,
}

#[derive(Args, Debug)]
struct PanelInitArgs {
    /// Users SQLite database path.
    #[arg(long)]
    users_db: PathBuf,
    /// Hex-encoded 32-byte server identity seed.
    #[arg(long)]
    seed: String,
    /// Carrier name for the user DB lease pool (`tls` or `media`).
    #[arg(long, default_value = "tls")]
    carrier: String,
    /// Server-side tunnel IPv4 address (e.g. 10.7.0.1 or 10.8.0.1).
    #[arg(long, default_value = "10.7.0.1")]
    tun_address: String,
    /// Template subscription key used to build the owner's user key.
    #[arg(long)]
    profile_key_file: PathBuf,
    /// Owner user name when creating the DB.
    #[arg(long, default_value = "owner")]
    name: String,
    /// Max simultaneous devices for the owner key.
    #[arg(long, default_value_t = 16)]
    max_devices: i64,
    /// Where to write the resulting owner subscription key (optional).
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct HelperArgs {
    /// Socket (Unix) or named pipe (Windows) the desktop app connects to.
    #[arg(long)]
    socket: String,
    /// Run under the Windows Service Control Manager (installed service mode).
    #[arg(long)]
    service: bool,
}

#[derive(Args, Debug)]
struct CertgenArgs {
    /// Comma-separated DNS names for the server certificate.
    #[arg(long, default_value = "localhost,decoy.allotrope.test")]
    domains: String,
    /// Output directory for ca.pem, cert.pem, key.pem.
    #[arg(long, default_value = "certs")]
    out_dir: PathBuf,
}

#[derive(Args, Debug)]
struct ServerArgs {
    /// Listen address (UDP or TCP depending on --carrier).
    #[arg(long, default_value = "127.0.0.1:4433")]
    bind: String,
    /// Carrier: `udp` (M1 plain UDP PoC), `tls` (TLS 1.3 + WebSocket + decoy
    /// site) or `media` (DTLS 1.2 + SRTP over UDP, WebRTC-style).
    #[arg(long, default_value = "udp")]
    carrier: String,
    /// Hex-encoded 32-byte identity seed (from `atp keygen`). Random if omitted.
    #[arg(long)]
    seed: Option<String>,
    /// Log handshakes and per-frame diagnostics.
    #[arg(long)]
    verbose: bool,
    /// Server certificate PEM (required for --carrier tls).
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Server private key PEM (required for --carrier tls).
    #[arg(long)]
    key: Option<PathBuf>,
    /// WebSocket path used by tunnel clients and by the decoy site's own JS.
    #[arg(long, default_value = "/api/events")]
    ws_path: String,
    /// Enable L3 exit forwarding: server-side TUN IPv4 address (e.g. 10.7.0.1).
    /// Requires root and `--carrier tls` or `--carrier media`.
    #[arg(long)]
    tun_address: Option<String>,
    /// Client tunnel IPv4 address (peer for macOS utun; clients are learned by
    /// source IP on the exit router).
    #[arg(long, default_value = "10.7.0.2")]
    tun_peer: String,
    /// Netmask for the exit TUN interface.
    #[arg(long, default_value = "255.255.255.0")]
    tun_netmask: String,
    /// MTU for the exit TUN interface.
    #[arg(long, default_value_t = 1280)]
    tun_mtu: u16,
    /// FEC for L3 datagrams: `K+R` (e.g. `4+1`), optional `@flush_ms`, or `none`.
    #[arg(long, default_value = "4+1")]
    l3_fec: String,
    /// Media-carrier shaping profile: `plain`, `voice` or `video`.
    #[arg(long, default_value = "plain")]
    media_profile: String,
    /// Enable multi-user auth/quotas using this SQLite database (required for panel).
    #[arg(long)]
    users_db: Option<PathBuf>,
    /// Subscription key template used by the panel to generate user keys.
    #[arg(long, default_value = "/etc/allotrope/subscription.txt")]
    profile_key_file: PathBuf,
    /// Bind the built-in admin panel here (recommended: 127.0.0.1:8088).
    #[arg(long)]
    panel_bind: Option<String>,
    /// Admin bearer token for the panel (overrides --panel-token-file).
    #[arg(long)]
    panel_token: Option<String>,
    /// File where the panel admin token is stored/read (chmod 600).
    #[arg(long, default_value = "/etc/allotrope/panel.token")]
    panel_token_file: PathBuf,
    /// Enable central multi-server panel backed by this SQLite database.
    #[arg(long)]
    central_db: Option<PathBuf>,
    /// Bind the remote agent API here (e.g. 0.0.0.0:8443) for a central panel.
    #[arg(long)]
    agent_bind: Option<String>,
    /// Agent bearer token (overrides --agent-token-file).
    #[arg(long)]
    agent_token: Option<String>,
    /// File where the agent token is stored/read (chmod 600).
    #[arg(long, default_value = "/etc/allotrope/agent.token")]
    agent_token_file: PathBuf,
    /// Public base URL for live subscription links (default: https://<template host>).
    #[arg(long)]
    subscription_base_url: Option<String>,
}

#[derive(Args, Debug)]
struct TunArgs {
    #[arg(long)]
    server: String,
    #[arg(long)]
    pubkey: String,
    /// Local tunnel IPv4 address.
    #[arg(long, default_value = "10.7.0.2")]
    address: String,
    /// Peer (exit) tunnel IPv4 address.
    #[arg(long, default_value = "10.7.0.1")]
    peer: String,
    #[arg(long, default_value = "255.255.255.0")]
    netmask: String,
    #[arg(long, default_value_t = 1280)]
    mtu: u16,
    /// Comma-separated CIDR routes to add via the tunnel, or `none`.
    #[arg(long, default_value = "0.0.0.0/1,128.0.0.0/1")]
    routes: String,
    /// Open the TUN device only; skip interface/route configuration.
    #[arg(long)]
    no_config: bool,
    #[arg(long)]
    verbose: bool,
    /// FEC for L3 datagrams: `K+R` (e.g. `4+1`), optional `@flush_ms`, or `none`.
    #[arg(long, default_value = "4+1")]
    l3_fec: String,
    #[command(flatten)]
    carrier: CarrierArgs,
}

#[derive(Args, Debug)]
struct PingArgs {
    /// Server address (host:port or ip:port).
    #[arg(long)]
    server: String,
    /// Server public key (hex, 32 bytes).
    #[arg(long)]
    pubkey: String,
    /// Number of pings.
    #[arg(long, default_value_t = 20)]
    count: u32,
    /// Interval between pings in milliseconds.
    #[arg(long, default_value_t = 100)]
    interval_ms: u64,
    #[command(flatten)]
    carrier: CarrierArgs,
}

#[derive(Args, Debug)]
struct EchoArgs {
    #[arg(long)]
    server: String,
    #[arg(long)]
    pubkey: String,
    /// Message to echo.
    #[arg(long, default_value = "hello allotrope")]
    message: String,
    #[command(flatten)]
    carrier: CarrierArgs,
}

#[derive(Args, Debug)]
struct BenchArgs {
    #[arg(long)]
    server: String,
    #[arg(long)]
    pubkey: String,
    /// Amount of application data to upload, in MiB.
    #[arg(long, default_value_t = 16)]
    size_mb: u64,
    /// Maximum stream payload per ATP frame.
    #[arg(long, default_value_t = atp_core::stream::DEFAULT_MSS)]
    mss: usize,
    /// Overall benchmark timeout in seconds.
    #[arg(long, default_value_t = 120)]
    timeout_secs: u64,
    #[command(flatten)]
    carrier: CarrierArgs,
}

#[derive(Args, Debug)]
struct SocksArgs {
    #[arg(long)]
    server: String,
    #[arg(long)]
    pubkey: String,
    /// Local SOCKS5 listen address.
    #[arg(long, default_value = "127.0.0.1:1080")]
    listen: String,
    /// Log per-connection SOCKS5 activity.
    #[arg(long)]
    verbose: bool,
    #[command(flatten)]
    carrier: CarrierArgs,
}

/// Parse a hex-encoded 32-byte value.
pub fn parse_hex32(input: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(input.trim()).context("invalid hex")?;
    let len = bytes.len();
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("expected 32 bytes, got {len}"))?;
    Ok(arr)
}

/// Resolve `host:port` or `ip:port` to a socket address.
pub async fn resolve_addr(input: &str) -> Result<SocketAddr> {
    if let Ok(addr) = input.parse::<SocketAddr>() {
        return Ok(addr);
    }
    tokio::net::lookup_host(input)
        .await
        .with_context(|| format!("cannot resolve {input}"))?
        .next()
        .ok_or_else(|| anyhow!("no addresses resolved for {input}"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen => {
            let id = atp_core::crypto::IdentityKey::generate();
            println!("seed={}", hex::encode(id.seed()));
            println!("pubkey={}", hex::encode(id.public_bytes()));
            Ok(())
        }
        Command::Certgen(args) => {
            let domains: Vec<String> = args
                .domains
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            atp_carriers::write_dev_certs(&args.out_dir, &domains)
                .context("failed to write dev certificates")?;
            let dir = args.out_dir.display();
            println!("wrote {dir}/ca.pem, {dir}/cert.pem, {dir}/key.pem");
            println!("server: --carrier tls --cert {dir}/cert.pem --key {dir}/key.pem");
            println!("client: --carrier tls --sni <name from --domains> --tls-ca {dir}/ca.pem");
            Ok(())
        }
        Command::Server(args) => {
            let seed = match args.seed.as_deref() {
                Some(s) => Some(parse_hex32(s).context("invalid --seed")?),
                None => None,
            };
            let carrier = args.carrier.to_ascii_lowercase();
            let tun_local = match args.tun_address.as_deref() {
                Some(addr_str) => Some(
                    addr_str
                        .parse::<Ipv4Addr>()
                        .with_context(|| format!("invalid --tun-address {addr_str}"))?,
                ),
                None => None,
            };
            let exit_l3 = if let Some(local) = tun_local {
                if carrier == "udp" {
                    bail!("--tun-address requires --carrier tls or media");
                }
                let peer: Ipv4Addr = args
                    .tun_peer
                    .parse()
                    .with_context(|| format!("invalid --tun-peer {}", args.tun_peer))?;
                let l3_fec =
                    node::parse_l3_fec(&args.l3_fec).map_err(|e| anyhow!("--l3-fec: {e}"))?;
                let exit =
                    tun::ExitL3::start(local, Some(peer), &args.tun_netmask, args.tun_mtu, l3_fec)
                        .context("failed to create exit TUN (run as root / administrator)")?;
                println!(
                    "exit TUN {} up: local {local}, peer {peer}, netmask {}, mtu {}",
                    exit.ifname, args.tun_netmask, args.tun_mtu
                );
                println!(
                    "enable IPv4 forwarding and NAT/masquerade for the tunnel subnet on this host (see README)"
                );
                Some(Arc::new(exit))
            } else {
                None
            };

            let mut central_store: Option<Arc<atp_server::central::CentralStore>> = None;
            let authenticator: Option<atp_node::auth::SharedAuthenticator> =
                if let Some(db_path) = args.users_db.as_deref() {
                    if carrier == "udp" {
                        bail!("--users-db requires --carrier tls or media");
                    }
                    let seed_bytes =
                        seed.ok_or_else(|| anyhow!("--seed is required when --users-db is set"))?;
                    let local = tun_local.unwrap_or_else(|| {
                        if carrier == "media" {
                            Ipv4Addr::new(10, 8, 0, 1)
                        } else {
                            Ipv4Addr::new(10, 7, 0, 1)
                        }
                    });
                    let auth = Arc::new(atp_server::users::AuthService::new(
                        db_path, seed_bytes, &carrier, local,
                    )?);
                    let needs_template = args.panel_bind.is_some()
                        || args.agent_bind.is_some()
                        || args.central_db.is_some();
                    let template = if needs_template {
                        let content = std::fs::read_to_string(&args.profile_key_file)
                            .with_context(|| {
                                format!(
                                    "cannot read --profile-key-file {}",
                                    args.profile_key_file.display()
                                )
                            })?;
                        Some(
                            profile::Profile::decode(&content)
                                .context("invalid --profile-key-file (expected ATP1-... key)")?,
                        )
                    } else {
                        None
                    };
                    if args.central_db.is_some() && args.panel_bind.is_none() {
                        bail!("--central-db requires --panel-bind");
                    }
                    if let Some(bind) = args.panel_bind.as_deref() {
                        let template = template.clone().ok_or_else(|| anyhow!("no template"))?;
                        let central = if let Some(central_db) = args.central_db.as_deref() {
                            let store = atp_server::central::CentralStore::new(
                                central_db,
                                auth.clone(),
                                template.clone(),
                                args.subscription_base_url.clone(),
                            )?;
                            store.spawn_sync_loop();
                            Some(store)
                        } else {
                            None
                        };
                        central_store = central.clone();
                        atp_server::panel::spawn_panel(
                            bind,
                            args.panel_token.clone(),
                            &args.panel_token_file,
                            auth.clone(),
                            template,
                            central,
                        )?;
                    }
                    if let Some(bind) = args.agent_bind.as_deref() {
                        let template = template.ok_or_else(|| anyhow!("no template"))?;
                        let agent_cert = args.cert.clone();
                        let agent_key = args.key.clone();
                        atp_server::panel::spawn_agent(
                            bind,
                            args.agent_token.clone(),
                            &args.agent_token_file,
                            auth.clone(),
                            template,
                            agent_cert,
                            agent_key,
                            central_store.clone(),
                        )?;
                    }
                    Some(auth)
                } else {
                    if args.panel_bind.is_some()
                        || args.agent_bind.is_some()
                        || args.central_db.is_some()
                    {
                        bail!("--panel-bind/--agent-bind/--central-db require --users-db");
                    }
                    None
                };

            match carrier.as_str() {
                "udp" => server::run_udp(&args.bind, seed, args.verbose).await,
                "tls" => {
                    let cert = args.cert.ok_or_else(|| {
                        anyhow!("--cert <cert.pem> is required for --carrier tls")
                    })?;
                    let key = args
                        .key
                        .ok_or_else(|| anyhow!("--key <key.pem> is required for --carrier tls"))?;
                    let http_handler: Option<atp_carriers::HttpHandler> =
                        central_store.clone().map(|store| {
                            Arc::new(move |method: &str, path: &str| {
                                atp_server::panel::subscription_http_response(&store, method, path)
                            }) as atp_carriers::HttpHandler
                        });
                    server::run_tls(
                        &args.bind,
                        seed,
                        args.verbose,
                        cert,
                        key,
                        args.ws_path.clone(),
                        exit_l3,
                        authenticator,
                        http_handler,
                    )
                    .await
                }
                "media" => {
                    let shaping = atp_carriers::MediaShaping::parse(&args.media_profile)
                        .ok_or_else(|| {
                            anyhow!(
                                "invalid --media-profile {:?}; expected `plain`, `voice` or `video`",
                                args.media_profile
                            )
                        })?;
                    server::run_media(
                        &args.bind,
                        seed,
                        args.verbose,
                        exit_l3,
                        shaping,
                        authenticator,
                    )
                    .await
                }
                other => bail!("unknown carrier {other:?}; expected `udp`, `tls` or `media`"),
            }
        }
        Command::Ping(args) => {
            let server_addr = resolve_addr(&args.server).await?;
            let pubkey = parse_hex32(&args.pubkey).context("invalid --pubkey")?;
            client::run_ping(
                &args.server,
                server_addr,
                &args.carrier,
                pubkey,
                args.count,
                Duration::from_millis(args.interval_ms),
            )
            .await
        }
        Command::Echo(args) => {
            let server_addr = resolve_addr(&args.server).await?;
            let pubkey = parse_hex32(&args.pubkey).context("invalid --pubkey")?;
            client::run_echo(
                &args.server,
                server_addr,
                &args.carrier,
                pubkey,
                &args.message,
            )
            .await
        }
        Command::Bench(args) => {
            let server_addr = resolve_addr(&args.server).await?;
            let pubkey = parse_hex32(&args.pubkey).context("invalid --pubkey")?;
            client::run_bench(
                &args.server,
                server_addr,
                &args.carrier,
                pubkey,
                args.size_mb,
                args.mss,
                Duration::from_secs(args.timeout_secs),
            )
            .await
        }
        Command::Socks(args) => {
            let server_addr = resolve_addr(&args.server).await?;
            let pubkey = parse_hex32(&args.pubkey).context("invalid --pubkey")?;
            client::run_socks(
                &args.server,
                server_addr,
                &args.carrier,
                pubkey,
                &args.listen,
                args.verbose,
            )
            .await
        }
        Command::Tun(args) => {
            let server_addr = resolve_addr(&args.server).await?;
            let pubkey = parse_hex32(&args.pubkey).context("invalid --pubkey")?;
            let l3_fec = node::parse_l3_fec(&args.l3_fec).map_err(|e| anyhow!("--l3-fec: {e}"))?;
            client::run_tun(
                &args.server,
                server_addr,
                &args.carrier,
                pubkey,
                &args.address,
                &args.peer,
                &args.netmask,
                args.mtu,
                &args.routes,
                args.no_config,
                args.verbose,
                l3_fec,
            )
            .await
        }
        Command::ProfileKey(args) => {
            let mut p = profile::default_profile(&args.host, &args.pubkey);
            p.name = args.name.clone();
            let srv = &mut p.servers[0];
            srv.name = args.name;
            srv.port = args.port;
            srv.carrier = args.carrier;
            srv.tls.sni = args.sni.unwrap_or_else(|| args.host.clone());
            srv.tls.path = args.ws_path;
            srv.tls.address = args.tls_address;
            srv.tls.peer = args.tls_peer;
            srv.media.media_profile = args.media_profile;
            srv.media.address = args.media_address;
            srv.media.peer = args.media_peer;
            srv.netmask = args.netmask;
            srv.mtu = args.mtu;
            srv.fec = args.fec;
            if args.auth_token.is_some()
                || args.user.is_some()
                || args.device_id.is_some()
                || args.key_id.is_some()
                || args.quota_bytes.is_some()
                || args.expires_at.is_some()
                || args.max_devices.is_some()
            {
                srv.auth = Some(profile::AuthProfile {
                    token: args.auth_token,
                    user: args.user,
                    device_id: args.device_id,
                    key_id: args.key_id,
                    quota_bytes: args.quota_bytes,
                    expires_at: args.expires_at,
                    max_devices: args.max_devices,
                });
            }
            let key = p.encode()?;
            println!("{key}");
            Ok(())
        }
        Command::ProfileMerge(args) => {
            let mut profiles = Vec::new();
            for item in &args.keys {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                if item.starts_with(profile::KEY_PREFIX) {
                    profiles.push(profile::Profile::decode(item)?);
                } else {
                    let content = std::fs::read_to_string(item)
                        .with_context(|| format!("cannot read key file {item}"))?;
                    let mut found = 0usize;
                    for token in content.split_whitespace() {
                        if token.starts_with(profile::KEY_PREFIX) {
                            profiles.push(profile::Profile::decode(token)?);
                            found += 1;
                        }
                    }
                    if found == 0 {
                        bail!(
                            "no {prefix} key found in {item}",
                            prefix = profile::KEY_PREFIX
                        );
                    }
                }
            }
            let merged = profile::Profile::merge(profiles, Some(&args.name))?;
            let key = merged.encode()?;
            if let Some(path) = &args.output {
                std::fs::write(path, format!("{key}\n"))
                    .with_context(|| format!("cannot write {}", path.display()))?;
            }
            eprintln!(
                "merged {} server(s): {}",
                merged.servers.len(),
                merged
                    .servers
                    .iter()
                    .map(|s| format!("{} ({})", s.name, s.host))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!("{key}");
            Ok(())
        }
        Command::PanelInit(args) => run_panel_init(args),
        Command::Update => run_update(),
        Command::Helper(args) => helper::run_helper_entry(&args.socket, args.service).await,
    }
}

fn run_panel_init(args: PanelInitArgs) -> Result<()> {
    let seed = parse_hex32(&args.seed).context("invalid --seed")?;
    let local: Ipv4Addr = args
        .tun_address
        .parse()
        .with_context(|| format!("invalid --tun-address {}", args.tun_address))?;
    let template_text = std::fs::read_to_string(&args.profile_key_file)
        .with_context(|| format!("cannot read {}", args.profile_key_file.display()))?;
    let template = profile::Profile::decode(&template_text)
        .context("invalid --profile-key-file (expected ATP1-... key)")?;
    let auth = atp_server::users::AuthService::new(&args.users_db, seed, &args.carrier, local)?;
    let users = auth.list_users()?;
    let key = if users.is_empty() {
        let uid = auth.create_user(&args.name, None, None, args.max_devices)?;
        auth.create_key(uid, Some("owner"))?;
        let user = auth.get_user(uid)?;
        let rec = user
            .keys
            .iter()
            .rev()
            .find(|k| k.revoked_at.is_none())
            .cloned()
            .ok_or_else(|| anyhow!("owner key was not created"))?;
        auth.generate_subscription_key(&template, &user, &rec)?
    } else if template
        .servers
        .first()
        .and_then(|s| s.auth_token())
        .is_some()
    {
        template_text.trim().to_string()
    } else {
        let user = users
            .iter()
            .find(|u| u.name == args.name)
            .cloned()
            .or_else(|| users.first().cloned())
            .ok_or_else(|| anyhow!("no users found"))?;
        let rec = user
            .keys
            .iter()
            .rev()
            .find(|k| k.revoked_at.is_none())
            .cloned()
            .ok_or_else(|| anyhow!("user {:?} has no active key", user.name))?;
        auth.generate_subscription_key(&template, &user, &rec)?
    };
    if let Some(path) = &args.output {
        std::fs::write(path, format!("{key}\n"))
            .with_context(|| format!("cannot write {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
    println!("{key}");
    Ok(())
}

/// Update an installed Allotrope Linux server: fetch the latest installer
/// (which downloads the latest release binary, refreshes units/NAT and
/// restarts services while keeping the identity + Let's Encrypt certificate).
fn run_update() -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!(
            "`atp update` is for the Linux server.\nDesktop/mobile clients are updated from GitHub Releases: https://github.com/elcrazycol/Allotrope/releases/latest"
        );
    }
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            bail!("`atp update` must be run as root: sudo atp update");
        }
    }
    let path = format!("/tmp/atp-update-install-{}.sh", std::process::id());
    println!("==> Downloading latest Allotrope installer...");
    let status = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "3",
            "--connect-timeout",
            "15",
            "-o",
            &path,
            "https://raw.githubusercontent.com/elcrazycol/Allotrope/main/scripts/install.sh",
        ])
        .status()
        .context("failed to run curl (is curl installed?)")?;
    if !status.success() {
        let _ = std::fs::remove_file(&path);
        bail!("failed to download installer from GitHub");
    }
    let has_config = std::path::Path::new("/etc/allotrope/install.env").exists();
    let mut cmd = std::process::Command::new("bash");
    cmd.arg(&path);
    if has_config {
        cmd.arg("--yes");
    }
    let status = cmd.status().context("failed to run installer")?;
    let _ = std::fs::remove_file(&path);
    if !status.success() {
        bail!("atp update failed (see output above)");
    }
    Ok(())
}
