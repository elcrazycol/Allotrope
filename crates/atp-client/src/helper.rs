//! Privileged desktop helper daemon (`atp helper --socket <path>`).
//!
//! Runs as root (installed by the macOS app as a launchd daemon) and is the
//! only component that opens the TUN device and edits routes/DNS. The
//! unprivileged menu-bar app talks to it over a user-scoped Unix socket with
//! one JSON request per connection.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Mutex};

use crate::client::{
    l3_plan_with_failover, normalize_carrier_override, ping_all_servers, run_l3_with_failover,
    select_endpoint_for_connect, ServerPing,
};
use crate::status::{ClientStatus, StatusSnapshot};
use atp_profile::Profile;

#[derive(Debug, Deserialize)]
struct Request {
    cmd: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    carrier: Option<String>,
    /// Server display name, or `auto` / empty to pick the lowest-ping server.
    #[serde(default)]
    server: Option<String>,
    /// Subscription URL for `fetch_subscription`.
    #[serde(default)]
    url: Option<String>,
    /// Human-readable device label shown in the central panel.
    #[serde(default)]
    device: Option<String>,
}

#[derive(Debug, Serialize)]
struct ServerInfo {
    name: String,
    host: String,
}

#[derive(Debug, Default, Clone)]
struct SubscriptionMeta {
    user: Option<String>,
    quota_bytes: Option<u64>,
    expires_at: Option<u64>,
    max_devices: Option<u16>,
}

impl SubscriptionMeta {
    fn from_profile(profile: &Profile) -> Self {
        let auth = profile
            .first_server()
            .and_then(|s| s.auth.as_ref())
            .or_else(|| profile.servers.iter().find_map(|s| s.auth.as_ref()));
        match auth {
            Some(auth) => Self {
                user: auth.user.clone(),
                quota_bytes: auth.quota_bytes,
                expires_at: auth.expires_at,
                max_devices: auth.max_devices,
            },
            None => Self::default(),
        }
    }
}

#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    servers: Option<Vec<ServerInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pings: Option<Vec<ServerPing>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quota_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_devices: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    used_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_leases: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_status: Option<String>,
    status: StatusSnapshot,
}

struct SessionHandle {
    cancel: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

struct Shared {
    status: Arc<ClientStatus>,
    name: std::sync::Mutex<String>,
    meta: std::sync::Mutex<SubscriptionMeta>,
    session: Mutex<Option<SessionHandle>>,
    session_gen: AtomicU64,
}

impl Shared {
    fn remember_profile(&self, profile: &Profile) {
        *self.name.lock().unwrap_or_else(|e| e.into_inner()) = profile.name.clone();
        *self.meta.lock().unwrap_or_else(|e| e.into_inner()) =
            SubscriptionMeta::from_profile(profile);
    }

    fn response(&self, ok: bool, error: Option<String>) -> Response {
        self.response_full(ok, error, None, None)
    }

    fn response_full(
        &self,
        ok: bool,
        error: Option<String>,
        servers: Option<Vec<ServerInfo>>,
        pings: Option<Vec<ServerPing>>,
    ) -> Response {
        let meta = self.meta.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Response {
            ok,
            error,
            name: Some(self.name.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            servers,
            pings,
            user: meta.user,
            quota_bytes: meta.quota_bytes,
            expires_at: meta.expires_at,
            max_devices: meta.max_devices,
            key: None,
            used_bytes: None,
            active_leases: None,
            sub_status: None,
            status: self.status.snapshot(),
        }
    }
}

fn server_infos(profile: &Profile) -> Vec<ServerInfo> {
    profile
        .servers
        .iter()
        .map(|s| ServerInfo {
            name: s.name.clone(),
            host: s.host.clone(),
        })
        .collect()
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
        meta: std::sync::Mutex::new(SubscriptionMeta::default()),
        session: Mutex::new(None),
        session_gen: AtomicU64::new(0),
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
        "describe" => handle_describe(&shared, &req),
        "fetch_subscription" => handle_fetch_subscription(&shared, &req).await,
        "connect" => handle_connect(&shared, req).await,
        "ping_servers" => handle_ping_servers(&shared, req).await,
        "disconnect" => handle_disconnect(&shared).await,
        other => shared.response(false, Some(format!("unknown command {other:?}"))),
    };
    write_half
        .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
        .await?;
    write_half.shutdown().await.ok();
    Ok(())
}

fn handle_describe(shared: &Arc<Shared>, req: &Request) -> Response {
    let Some(key) = req.key.as_deref() else {
        return shared.response(false, Some("missing subscription key".to_string()));
    };
    let profile = match Profile::decode(key) {
        Ok(p) => p,
        Err(e) => return shared.response(false, Some(format!("{e:#}"))),
    };
    shared.remember_profile(&profile);
    let servers = server_infos(&profile);
    shared.response_full(true, None, Some(servers), None)
}

async fn handle_fetch_subscription(shared: &Arc<Shared>, req: &Request) -> Response {
    let Some(url) = req.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) else {
        return shared.response(false, Some("missing subscription URL".to_string()));
    };
    match crate::subscription::fetch_subscription(url).await {
        Ok(data) => {
            let mut resp = shared.response(true, None);
            resp.key = Some(data.key);
            if !data.user.is_empty() {
                resp.user = Some(data.user);
            }
            resp.quota_bytes = data.quota_bytes.map(|v| v.max(0) as u64);
            resp.expires_at = data.expires_at.map(|v| v.max(0) as u64);
            resp.max_devices = Some(data.max_devices.max(1).min(u16::MAX as i64) as u16);
            resp.used_bytes = Some(data.used_bytes);
            resp.active_leases = Some(data.active_leases);
            resp.sub_status = Some(data.sub_status);
            if !data.servers.is_empty() {
                resp.servers = Some(
                    data.servers
                        .into_iter()
                        .map(|s| ServerInfo {
                            name: s.name,
                            host: s.host,
                        })
                        .collect(),
                );
            }
            resp
        }
        Err(e) => shared.response(false, Some(e)),
    }
}

async fn handle_ping_servers(shared: &Arc<Shared>, req: Request) -> Response {
    let Some(key) = req.key.as_deref() else {
        return shared.response(false, Some("missing subscription key".to_string()));
    };
    let profile = match Profile::decode(key) {
        Ok(p) => p,
        Err(e) => return shared.response(false, Some(format!("{e:#}"))),
    };
    shared.remember_profile(&profile);
    let carrier = req
        .carrier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pings = ping_all_servers(&profile, carrier).await;
    let servers = server_infos(&profile);
    shared.response_full(true, None, Some(servers), Some(pings))
}

async fn handle_connect(shared: &Arc<Shared>, req: Request) -> Response {
    let Some(key) = req.key.as_deref() else {
        return shared.response(false, Some("missing subscription key".to_string()));
    };
    let profile = match Profile::decode(key) {
        Ok(p) => p,
        Err(e) => return shared.response(false, Some(format!("{e:#}"))),
    };
    let carrier_override = req
        .carrier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let selection = req
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    if let Some(sel) = &selection {
        let auto = sel.eq_ignore_ascii_case("auto") || sel == "__auto__";
        if !auto && profile.server(sel).is_none() {
            return shared.response(false, Some(format!("unknown server {sel:?}")));
        }
    }
    if let Err(e) = normalize_carrier_override(carrier_override.as_deref()) {
        return shared.response(false, Some(format!("{e:#}")));
    }

    let mut session = shared.session.lock().await;
    if let Some(existing) = session.as_ref() {
        if !existing.join.is_finished() {
            return shared.response(true, None);
        }
    }
    // Drop a finished handle before starting a new session.
    *session = None;

    shared.remember_profile(&profile);
    let initial_carrier = profile
        .first_server()
        .and_then(|s| s.effective_carrier(carrier_override.as_deref()).ok())
        .unwrap_or_else(|| "tls".to_string());
    shared.status.set_connecting_on(&initial_carrier, "");
    if selection.is_none()
        || selection
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("auto") || s == "__auto__")
    {
        shared.status.set_message("Выбор сервера…");
    }

    let device = req
        .device
        .clone()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty());
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let status = shared.status.clone();
    let shared_weak = Arc::downgrade(shared);
    let gen = shared.session_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let user_auto_protocol = normalize_carrier_override(carrier_override.as_deref())
        .ok()
        .flatten()
        .is_none();
    let join = tokio::spawn(async move {
        let mut forced_carrier: Option<String> = None;
        let backup = setup_network().await;
        let result: Result<()> = loop {
            if *cancel_rx.borrow() {
                status.set_disconnected();
                break Ok(());
            }
            status.clear_switch_carrier();
            let effective_override = forced_carrier.clone().or_else(|| carrier_override.clone());
            let endpoint = match select_endpoint_for_connect(
                &profile,
                effective_override.as_deref(),
                selection.as_deref(),
            )
            .await
            {
                Ok(endpoint) => endpoint,
                Err(e) => {
                    status.set_error(format!("{e:#}"));
                    eprintln!("helper: endpoint selection failed: {e:#}");
                    break Err(e);
                }
            };
            if *cancel_rx.borrow() {
                status.set_disconnected();
                break Ok(());
            }
            let mut plan = match l3_plan_with_failover(
                &profile,
                &endpoint.server,
                Some(&endpoint.carrier),
                user_auto_protocol,
                true,
                "0.0.0.0/1,128.0.0.0/1",
                true,
                false,
            )
            .await
            {
                Ok(plan) => plan,
                Err(e) => {
                    status.set_error(format!("{e:#}"));
                    eprintln!("helper: cannot prepare tunnel: {e:#}");
                    break Err(e);
                }
            };
            for opts in std::iter::once(&mut plan.primary)
                .chain(plan.failovers.iter_mut())
                .chain(plan.protocol_alternates.iter_mut())
            {
                opts.device = device.clone();
            }
            if *cancel_rx.borrow() {
                status.set_disconnected();
                break Ok(());
            }
            let run = match atp_node::tun::open_tun() {
                Ok(dev) => {
                    run_l3_with_failover(
                        dev,
                        &plan.primary,
                        plan.failovers,
                        plan.protocol_alternates,
                        Some(cancel_rx.clone()),
                        status.clone(),
                    )
                    .await
                }
                Err(e) => {
                    let msg = format!("failed to open TUN device: {e}");
                    status.set_error(msg.clone());
                    Err(anyhow::anyhow!(msg))
                }
            };
            if let Some(next) = status.switch_carrier() {
                status.clear_switch_carrier();
                eprintln!("helper: switching protocol to {next}");
                forced_carrier = Some(next);
                continue;
            }
            break run;
        };
        if let Some(backup) = backup {
            restore_network(backup).await;
        }
        if let Err(e) = result {
            status.set_error(format!("{e:#}"));
            eprintln!("helper: tunnel ended: {e:#}");
        }
        if let Some(shared) = shared_weak.upgrade() {
            if shared.session_gen.load(Ordering::SeqCst) == gen {
                let mut guard = shared.session.lock().await;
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
