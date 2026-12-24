//! Privileged desktop helper daemon (`atp helper --socket <path>`).
//!
//! Runs as root (installed by the macOS app as a launchd daemon) and is the
//! only component that opens the TUN device and edits routes/DNS. The
//! unprivileged menu-bar app talks to it over a user-scoped Unix socket with
//! one JSON request per connection.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Mutex};

use crate::client::{run_l3, L3Options};
use crate::node::parse_l3_fec;
use crate::profile::Profile;
use crate::status::{ClientStatus, StatusSnapshot};

#[derive(Debug, Deserialize)]
struct Request {
    cmd: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    carrier: Option<String>,
}

#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    status: StatusSnapshot,
}

struct SessionHandle {
    cancel: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

struct Shared {
    status: Arc<ClientStatus>,
    name: std::sync::Mutex<String>,
    session: Mutex<Option<SessionHandle>>,
}

impl Shared {
    fn response(&self, ok: bool, error: Option<String>) -> Response {
        Response {
            ok,
            error,
            name: Some(self.name.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            status: self.status.snapshot(),
        }
    }
}

/// Run the privileged helper server on `socket_path`.
pub async fn run_helper(socket_path: &str) -> Result<()> {
    if let Some(parent) = Path::new(socket_path).parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create helper socket dir {}", parent.display()))?;
    }
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("cannot bind helper socket {socket_path}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666));
    }

    let shared = Arc::new(Shared {
        status: Arc::new(ClientStatus::new()),
        name: std::sync::Mutex::new(String::new()),
        session: Mutex::new(None),
    });
    println!("allotrope helper listening on {socket_path}");

    loop {
        let (stream, _) = listener.accept().await?;
        let shared = shared.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, shared).await {
                eprintln!("helper: connection error: {e:#}");
            }
        });
    }
}

async fn handle_connection(stream: UnixStream, shared: Arc<Shared>) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(());
    }
    let req: Request = match serde_json::from_str(line.trim()) {
        Ok(req) => req,
        Err(e) => {
            let resp = shared.response(false, Some(format!("bad request: {e}")));
            write_half
                .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                .await?;
            return Ok(());
        }
    };

    let resp = match req.cmd.as_str() {
        "status" => shared.response(true, None),
        "connect" => handle_connect(&shared, req).await,
        "disconnect" => handle_disconnect(&shared).await,
        "ping" => shared.response(true, None),
        other => shared.response(false, Some(format!("unknown command {other:?}"))),
    };
    write_half
        .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
        .await?;
    write_half.shutdown().await.ok();
    Ok(())
}

async fn handle_connect(shared: &Arc<Shared>, req: Request) -> Response {
    let Some(key) = req.key.as_deref() else {
        return shared.response(false, Some("missing subscription key".to_string()));
    };
    let profile = match Profile::decode(key) {
        Ok(p) => p,
        Err(e) => return shared.response(false, Some(format!("{e:#}"))),
    };
    let carrier_override = req.carrier.as_deref();
    let l3 = match profile.l3_profile(carrier_override) {
        Ok(l3) => l3,
        Err(e) => return shared.response(false, Some(format!("{e:#}"))),
    };
    let carrier_args = match profile.carrier_args(carrier_override) {
        Ok(args) => args,
        Err(e) => return shared.response(false, Some(format!("{e:#}"))),
    };
    let pubkey = match profile.pubkey_bytes() {
        Ok(pk) => pk,
        Err(e) => return shared.response(false, Some(format!("{e:#}"))),
    };
    let fec = match parse_l3_fec(&l3.fec) {
        Ok(fec) => fec,
        Err(e) => return shared.response(false, Some(format!("invalid FEC: {e}"))),
    };
    let server_addr = match tokio::net::lookup_host(&l3.server).await {
        Ok(mut addrs) => match addrs.next() {
            Some(addr) => addr,
            None => return shared.response(false, Some(format!("cannot resolve {}", l3.server))),
        },
        Err(e) => {
            return shared.response(false, Some(format!("cannot resolve {}: {e}", l3.server)));
        }
    };
    let local_ip = match l3.address.parse() {
        Ok(ip) => ip,
        Err(_) => return shared.response(false, Some("invalid profile address".to_string())),
    };
    let peer_ip = match l3.peer.parse() {
        Ok(ip) => ip,
        Err(_) => return shared.response(false, Some("invalid profile peer".to_string())),
    };

    let mut session = shared.session.lock().await;
    if let Some(existing) = session.as_ref() {
        if !existing.join.is_finished() {
            return shared.response(true, None);
        }
    }
    // Drop a finished handle before starting a new session.
    *session = None;

    *shared.name.lock().unwrap_or_else(|e| e.into_inner()) = profile.name.clone();
    shared.status.set_connecting(&carrier_args.carrier);

    let options = L3Options {
        server_input: l3.server.clone(),
        server_addr,
        carrier: carrier_args,
        server_pub: pubkey,
        local_ip,
        peer_ip,
        netmask: l3.netmask.clone(),
        mtu: l3.mtu,
        routes: "0.0.0.0/1,128.0.0.0/1".to_string(),
        configure: true,
        auto_ping: true,
        verbose: false,
        l3_fec: fec,
    };
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let status = shared.status.clone();
    let shared_weak = Arc::downgrade(shared);
    let join = tokio::spawn(async move {
        let backup = setup_network().await;
        let result = match crate::tun::open_tun() {
            Ok(dev) => run_l3(dev, &options, Some(cancel_rx), status.clone()).await,
            Err(e) => {
                let msg = format!("failed to open TUN device: {e}");
                status.set_error(msg.clone());
                Err(anyhow::anyhow!(msg))
            }
        };
        if let Some(backup) = backup {
            restore_network(backup).await;
        }
        if let Err(e) = result {
            status.set_error(format!("{e:#}"));
            eprintln!("helper: tunnel ended: {e:#}");
        }
        if let Some(shared) = shared_weak.upgrade() {
            let mut guard = shared.session.lock().await;
            // Only clear the slot if it still belongs to this finished task.
            if guard.as_ref().is_some_and(|h| h.join.is_finished()) {
                *guard = None;
            }
        }
    });
    *session = Some(SessionHandle {
        cancel: cancel_tx,
        join,
    });
    shared.response(true, None)
}

async fn handle_disconnect(shared: &Arc<Shared>) -> Response {
    let handle = shared.session.lock().await.take();
    if let Some(handle) = handle {
        let _ = handle.cancel.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(4), handle.join).await;
    }
    shared.status.set_disconnected();
    shared.response(true, None)
}

// ---------------------------------------------------------------------------
// macOS system DNS / IPv6 management (best effort, restored on disconnect)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[derive(Clone, Debug)]
struct NetworkBackup {
    service: String,
    dns_changed: bool,
    dns: Vec<String>,
    ipv6_was_on: bool,
}

#[cfg(target_os = "macos")]
fn cmd_output(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn primary_service() -> Option<String> {
    let route = cmd_output("/sbin/route", &["-n", "get", "default"])?;
    let iface = route
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(|s| s.trim().to_string())?;
    let order = cmd_output("/usr/sbin/networksetup", &["-listnetworkserviceorder"])?;
    let mut pending_service: Option<String> = None;
    for line in order.lines() {
        let line = line.trim();
        if line.starts_with('(') && !line.contains("Hardware Port:") {
            // "(1) Wi-Fi" -> "Wi-Fi"
            if let Some(idx) = line.find(')') {
                pending_service = Some(line[idx + 1..].trim().to_string());
            }
        } else if line.contains("Hardware Port:") {
            let has_device = line.contains(&format!("Device: {iface})"))
                || line.contains(&format!("Device: {iface},"))
                || line.ends_with(&format!("Device: {iface})"));
            if has_device {
                return pending_service;
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
async fn setup_network() -> Option<NetworkBackup> {
    let service = primary_service()?;
    let dns_out =
        cmd_output("/usr/sbin/networksetup", &["-getdnsservers", &service]).unwrap_or_default();
    let dns: Vec<String> = if dns_out.contains("aren't any DNS Servers") {
        Vec::new()
    } else {
        dns_out
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    };
    let info = cmd_output("/usr/sbin/networksetup", &["-getinfo", &service]).unwrap_or_default();
    let ipv6_line = info
        .lines()
        .find(|l| l.trim_start().starts_with("IPv6:"))
        .map(|l| l.trim().to_string())
        .unwrap_or_default();
    let ipv6_was_on = !ipv6_line.eq_ignore_ascii_case("IPv6: Off");

    // Switch DNS to a public resolver reachable through the exit node and
    // disable IPv6 (the v1 data plane is IPv4-only).
    let dns_changed = if dns != ["1.1.1.1"] {
        cmd_output(
            "/usr/sbin/networksetup",
            &["-setdnsservers", &service, "1.1.1.1"],
        )
        .is_some()
    } else {
        false
    };
    let mut ipv6_changed = false;
    if ipv6_was_on {
        ipv6_changed = cmd_output("/usr/sbin/networksetup", &["-setv6off", &service]).is_some();
    }
    eprintln!(
        "helper: network {service}: dns {:?} -> 1.1.1.1 ({dns_changed}), ipv6 was on={ipv6_was_on} (changed={ipv6_changed})",
        dns
    );
    if !dns_changed && !ipv6_changed {
        return None;
    }
    Some(NetworkBackup {
        service,
        dns_changed,
        dns,
        ipv6_was_on: ipv6_changed && ipv6_was_on,
    })
}

#[cfg(target_os = "macos")]
async fn restore_network(backup: NetworkBackup) {
    if backup.dns_changed {
        let mut dns_args: Vec<String> = vec!["-setdnsservers".into(), backup.service.clone()];
        if backup.dns.is_empty() {
            dns_args.push("Empty".into());
        } else {
            dns_args.extend(backup.dns.iter().cloned());
        }
        let refs: Vec<&str> = dns_args.iter().map(|s| s.as_str()).collect();
        cmd_output("/usr/sbin/networksetup", &refs);
    }
    if backup.ipv6_was_on {
        cmd_output(
            "/usr/sbin/networksetup",
            &["-setv6automatic", &backup.service],
        );
    }
    eprintln!("helper: restored network settings for {}", backup.service);
}

#[cfg(not(target_os = "macos"))]
struct NetworkBackup;

#[cfg(not(target_os = "macos"))]
async fn setup_network() -> Option<NetworkBackup> {
    None
}

#[cfg(not(target_os = "macos"))]
async fn restore_network(_backup: NetworkBackup) {}
