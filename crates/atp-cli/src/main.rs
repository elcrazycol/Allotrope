//! Allotrope CLI (`atp`) — M1 UDP PoC.
//!
//! Commands:
//! * `keygen` — generate a server identity (seed + public key).
//! * `server` — run an ingress+exit node over the plain UDP carrier.
//! * `ping`   — OSH handshake + encrypted PING/PONG RTT measurement.
//! * `echo`   — send an encrypted datagram and check the echo.
//! * `bench`  — reliable stream upload benchmark (ARQ + NewReno CC).
//!
//! The M1 UDP carrier is deliberately NOT stealthy. It exists to validate the
//! ATP core end to end before cover carriers are added.

mod client;
mod server;

use anyhow::{anyhow, Context, Result};
use clap::{Args, Parser, Subcommand};
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "atp",
    version,
    about = "Allotrope Transport Protocol (ATP/1) — M1 core PoC over plain UDP",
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
    /// Run an Allotrope ingress+exit node over the plain UDP carrier.
    Server(ServerArgs),
    /// OSH handshake, then measure encrypted PING/PONG RTT.
    Ping(PingArgs),
    /// OSH handshake, then send an encrypted datagram and verify the echo.
    Echo(EchoArgs),
    /// Reliable stream upload benchmark (SACK ARQ + NewReno congestion control).
    Bench(BenchArgs),
}

#[derive(Args, Debug)]
pub struct ServerArgs {
    /// UDP listen address.
    #[arg(long, default_value = "127.0.0.1:4433")]
    pub bind: String,
    /// Hex-encoded 32-byte identity seed (from `atp keygen`). Random if omitted.
    #[arg(long)]
    pub seed: Option<String>,
    /// Log handshakes and per-frame diagnostics.
    #[arg(long)]
    pub verbose: bool,
}

#[derive(Args, Debug)]
pub struct PingArgs {
    /// Server address (host:port or IP:port).
    #[arg(long)]
    pub server: String,
    /// Server public key (hex, 32 bytes, from `atp keygen` or server startup).
    #[arg(long)]
    pub pubkey: String,
    /// Number of pings.
    #[arg(long, default_value_t = 20)]
    pub count: u32,
    /// Interval between pings in milliseconds.
    #[arg(long, default_value_t = 100)]
    pub interval_ms: u64,
}

#[derive(Args, Debug)]
pub struct EchoArgs {
    #[arg(long)]
    pub server: String,
    #[arg(long)]
    pub pubkey: String,
    /// Message to echo.
    #[arg(long, default_value = "hello allotrope")]
    pub message: String,
}

#[derive(Args, Debug)]
pub struct BenchArgs {
    #[arg(long)]
    pub server: String,
    #[arg(long)]
    pub pubkey: String,
    /// Amount of application data to upload, in MiB.
    #[arg(long, default_value_t = 16)]
    pub size_mb: u64,
    /// Maximum stream payload per ATP frame.
    #[arg(long, default_value_t = atp_core::stream::DEFAULT_MSS)]
    pub mss: usize,
    /// Overall benchmark timeout in seconds.
    #[arg(long, default_value_t = 120)]
    pub timeout_secs: u64,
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
        Command::Server(args) => {
            let seed = match args.seed.as_deref() {
                Some(s) => Some(parse_hex32(s).context("invalid --seed")?),
                None => None,
            };
            server::run(&args.bind, seed, args.verbose).await
        }
        Command::Ping(args) => {
            let server = resolve_addr(&args.server).await?;
            let pubkey = parse_hex32(&args.pubkey).context("invalid --pubkey")?;
            client::run_ping(
                server,
                pubkey,
                args.count,
                Duration::from_millis(args.interval_ms),
            )
            .await
        }
        Command::Echo(args) => {
            let server = resolve_addr(&args.server).await?;
            let pubkey = parse_hex32(&args.pubkey).context("invalid --pubkey")?;
            client::run_echo(server, pubkey, &args.message).await
        }
        Command::Bench(args) => {
            let server = resolve_addr(&args.server).await?;
            let pubkey = parse_hex32(&args.pubkey).context("invalid --pubkey")?;
            client::run_bench(
                server,
                pubkey,
                args.size_mb,
                args.mss,
                Duration::from_secs(args.timeout_secs),
            )
            .await
        }
    }
}
