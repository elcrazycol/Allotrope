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

mod client;
mod node;
mod proxy_proto;
mod server;

use std::net::SocketAddr;
use std::path::PathBuf;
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
    /// Local SOCKS5 proxy (TCP CONNECT) tunnelled through a TLS/WS exit node.
    Socks(SocksArgs),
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
            match args.carrier.to_ascii_lowercase().as_str() {
                "udp" => server::run_udp(&args.bind, seed, args.verbose).await,
                "tls" => {
                    let cert = args.cert.ok_or_else(|| {
                        anyhow!("--cert <cert.pem> is required for --carrier tls")
                    })?;
                    let key = args
                        .key
                        .ok_or_else(|| anyhow!("--key <key.pem> is required for --carrier tls"))?;
                    server::run_tls(&args.bind, seed, args.verbose, cert, key, args.ws_path).await
                }
                "media" => server::run_media(&args.bind, seed, args.verbose).await,
                other => bail!("unknown --carrier {other:?}; expected `udp`, `tls` or `media`"),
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
    }
}
