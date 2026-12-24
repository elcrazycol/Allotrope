//! Android JNI bridge for the Allotrope VpnService client.
//!
//! Kotlin/Java side: `wtfchan.allotrope.android.AtpNative`
//!  * `describe(key, carrier, server)` → subscription servers + preview server params
//!  * `startSession(fd, key, carrier, server)` → starts L3 (resolves Auto if needed)
//!  * `statusJson()` → connection state / selected server / handshake / RTT
//!  * `requestPing()` → one encrypted PING/PONG to the active server
//!  * `startPingAll(key, carrier)` / `pingsJson()` → concurrent probe of every server
//!  * `stopSession()` → cancels the active session
//!  * `setDeviceName(name)` → stable device label shown in the central panel
//!  * `fetchSubscription(url)` → fetch live subscription JSON

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

type ProbeOutcome = Result<(f64, String), String>;
use atp_client::client::{
    connect_with_auth, l3_plan_with_failover, normalize_carrier_override,
    probe_server_best_carrier, run_l3_preconnected, run_l3_with_failover,
    select_endpoint_for_connect, Conn, ConnectAuth,
};
use atp_client::status::ClientStatus;
use atp_node::tun::TunDevice;
use atp_profile::{Profile, ServerProfile};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;
use serde::Serialize;
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinSet;

struct Current {
    status: Arc<ClientStatus>,
    cancel: watch::Sender<bool>,
}

fn current_slot() -> &'static Mutex<Option<Current>> {
    static CURRENT: OnceLock<Mutex<Option<Current>>> = OnceLock::new();
    CURRENT.get_or_init(|| Mutex::new(None))
}

#[derive(Clone, Debug, Serialize)]
struct PingEntry {
    name: String,
    host: String,
    done: bool,
    rtt_ms: Option<f64>,
    error: Option<String>,
    carrier: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct PingSnapshot {
    pending: bool,
    results: Vec<PingEntry>,
}

struct PingState {
    generation: u64,
    snapshot: PingSnapshot,
}

fn ping_state() -> &'static Mutex<PingState> {
    static STATE: OnceLock<Mutex<PingState>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(PingState {
            generation: 0,
            snapshot: PingSnapshot {
                pending: false,
                results: Vec::new(),
            },
        })
    })
}

fn ping_generation() -> &'static AtomicU64 {
    static GEN: OnceLock<AtomicU64> = OnceLock::new();
    GEN.get_or_init(|| AtomicU64::new(0))
}

struct PendingConn {
    key: String,
    profile: Profile,
    server: ServerProfile,
    carrier: String,
    conn: Conn,
}

fn pending_conn_slot() -> &'static Mutex<Option<PendingConn>> {
    static PENDING: OnceLock<Mutex<Option<PendingConn>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(None))
}

fn device_name_slot() -> &'static Mutex<String> {
    static DEVICE: OnceLock<Mutex<String>> = OnceLock::new();
    DEVICE.get_or_init(|| Mutex::new("Android".to_string()))
}

fn device_name() -> Option<String> {
    let value = device_name_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .trim()
        .to_string();
    if value.is_empty() {
        None
    } else {
        Some(value.chars().take(120).collect())
    }
}

fn jstring(env: &mut JNIEnv, value: String) -> jstring {
    match env.new_string(value) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn jstr(env: &mut JNIEnv, value: &JString) -> Result<String, String> {
    env.get_string(value)
        .map(|s| s.into())
        .map_err(|e| format!("bad string argument: {e}"))
}

fn parse_carrier(carrier: &str) -> Option<String> {
    let c = carrier.trim();
    if c.is_empty() || c.eq_ignore_ascii_case("auto") || c == "__auto__" {
        None
    } else {
        Some(c.to_string())
    }
}

fn is_auto(selection: &str) -> bool {
    let s = selection.trim();
    s.is_empty() || s.eq_ignore_ascii_case("auto") || s == "__auto__"
}

fn preview_server<'a>(profile: &'a Profile, selection: &str) -> Result<&'a ServerProfile, String> {
    if is_auto(selection) {
        profile
            .first_server()
            .ok_or_else(|| "subscription has no servers".to_string())
    } else {
        profile
            .server(selection.trim())
            .ok_or_else(|| format!("unknown server {:?}", selection.trim()))
    }
}

fn describe(key: &str, carrier: &str, selection: &str) -> Result<String, String> {
    let profile = Profile::decode(key).map_err(|e| format!("{e:#}"))?;
    let carrier_override = parse_carrier(carrier);
    let normalized_override =
        normalize_carrier_override(carrier_override.as_deref()).map_err(|e| format!("{e:#}"))?;
    let preview = preview_server(&profile, selection)?;
    let l3 = preview
        .l3_profile(normalized_override.as_deref())
        .map_err(|e| format!("{e:#}"))?;
    let _ = preview
        .carrier_args(normalized_override.as_deref())
        .map_err(|e| format!("{e:#}"))?;
    let _ = preview.pubkey_bytes().map_err(|e| format!("{e:#}"))?;
    let _ = atp_node::node::parse_l3_fec(&l3.fec).map_err(|e| format!("invalid FEC: {e}"))?;
    let servers: Vec<_> = profile
        .servers
        .iter()
        .map(|s| json!({"name": s.name, "host": s.host}))
        .collect();
    let auth = preview
        .auth
        .as_ref()
        .or_else(|| profile.servers.iter().find_map(|s| s.auth.as_ref()));
    let meta_user = auth.and_then(|a| a.user.clone());
    let meta_quota = auth.and_then(|a| a.quota_bytes);
    let meta_expires = auth.and_then(|a| a.expires_at);
    let meta_max_devices = auth.and_then(|a| a.max_devices);
    Ok(json!({
        "ok": true,
        "name": profile.name,
        "servers": servers,
        "server": l3.name,
        "carrier": l3.carrier,
        "address": l3.address,
        "peer": l3.peer,
        "mtu": l3.mtu,
        "fec": l3.fec,
        "server_input": l3.server,
        "user": meta_user,
        "quota_bytes": meta_quota,
        "expires_at": meta_expires,
        "max_devices": meta_max_devices,
    })
    .to_string())
}

fn status_json() -> String {
    let slot = current_slot().lock().unwrap_or_else(|e| e.into_inner());
    match slot.as_ref() {
        Some(current) => serde_json::to_string(&current.status.snapshot())
            .unwrap_or_else(|_| "{\"state\":\"disconnected\"}".to_string()),
        None => "{\"state\":\"disconnected\",\"carrier\":\"\",\"server\":\"\",\"handshake_ms\":null,\"rtt_ms\":null,\"ping_pending\":false,\"uptime_secs\":0,\"message\":\"\"}".to_string(),
    }
}

fn pings_json() -> String {
    let state = ping_state().lock().unwrap_or_else(|e| e.into_inner());
    serde_json::to_string(&state.snapshot)
        .unwrap_or_else(|_| "{\"pending\":false,\"results\":[]}".to_string())
}

fn start_session(
    fd: jint,
    key: &str,
    carrier: &str,
    selection: &str,
    auto_protocol: bool,
) -> Result<(), String> {
    if fd < 0 {
        return Err("invalid VPN file descriptor".to_string());
    }
    let profile = Profile::decode(key).map_err(|e| format!("{e:#}"))?;
    let carrier_override = parse_carrier(carrier);
    let normalized_override =
        normalize_carrier_override(carrier_override.as_deref()).map_err(|e| format!("{e:#}"))?;
    let preview = preview_server(&profile, selection)?;
    // Validate carrier / pubkey synchronously for fast UI feedback.
    let _ = preview
        .carrier_args(normalized_override.as_deref())
        .map_err(|e| format!("{e:#}"))?;
    let _ = preview.pubkey_bytes().map_err(|e| format!("{e:#}"))?;
    if let Some(srv) = profile.first_server() {
        let _ = srv
            .l3_profile(normalized_override.as_deref())
            .map_err(|e| format!("{e:#}"))?;
        let _ = atp_node::node::parse_l3_fec(&srv.fec).map_err(|e| format!("invalid FEC: {e}"))?;
    }

    let auto_choice = is_auto(selection) && profile.servers.len() > 1;
    let status = Arc::new(ClientStatus::new());
    let default_carrier = preview
        .effective_carrier(normalized_override.as_deref())
        .unwrap_or_else(|_| "tls".to_string());
    status.set_connecting_on(&default_carrier, "");
    if auto_choice {
        status.set_message("Выбор сервера…");
    }
    let (cancel_tx, cancel_rx) = watch::channel(false);

    {
        let mut slot = current_slot().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = slot.take() {
            let _ = old.cancel.send(true);
        }
        *slot = Some(Current {
            status: status.clone(),
            cancel: cancel_tx,
        });
    }

    let selection = selection.trim().to_string();
    let carrier_owned = carrier_override.clone();
    let key_for_pending = key.trim().to_string();
    let profile_owned = profile.clone();
    let status_worker = status.clone();
    std::thread::Builder::new()
        .name("atp-tun".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    status_worker.set_error(format!("cannot start async runtime: {e}"));
                    return;
                }
            };
            runtime.block_on(async move {
                let prepared = {
                    let mut slot = pending_conn_slot()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    match slot.take() {
                        Some(p) if p.key == key_for_pending => Some(p),
                        _ => None,
                    }
                };
                let (profile, chosen, carrier, preconnected) = if let Some(p) = prepared {
                    (p.profile, p.server, p.carrier, Some(p.conn))
                } else {
                    let endpoint = match select_endpoint_for_connect(
                        &profile_owned,
                        carrier_owned.as_deref(),
                        Some(selection.as_str()),
                    )
                    .await
                    {
                        Ok(endpoint) => endpoint,
                        Err(e) => {
                            status_worker.set_error(format!("{e:#}"));
                            return;
                        }
                    };
                    (
                        profile_owned.clone(),
                        endpoint.server,
                        endpoint.carrier,
                        None,
                    )
                };
                if *cancel_rx.borrow() {
                    status_worker.set_disconnected();
                    return;
                }
                let mut plan = match l3_plan_with_failover(
                    &profile,
                    &chosen,
                    Some(&carrier),
                    auto_protocol,
                    false,
                    "none",
                    false,
                    false,
                )
                .await
                {
                    Ok(plan) => plan,
                    Err(e) => {
                        status_worker.set_error(format!("{e:#}"));
                        return;
                    }
                };
                for opts in std::iter::once(&mut plan.primary)
                    .chain(plan.failovers.iter_mut())
                    .chain(plan.protocol_alternates.iter_mut())
                {
                    opts.device = device_name();
                }
                let dev = match TunDevice::from_fd(fd, "vpn") {
                    Ok(dev) => dev,
                    Err(e) => {
                        status_worker.set_error(format!("cannot attach VPN fd: {e}"));
                        return;
                    }
                };
                let result = if let Some(conn) = preconnected {
                    run_l3_preconnected(
                        dev,
                        &plan.primary,
                        plan.failovers,
                        plan.protocol_alternates,
                        conn,
                        Some(cancel_rx),
                        status_worker.clone(),
                    )
                    .await
                } else {
                    run_l3_with_failover(
                        dev,
                        &plan.primary,
                        plan.failovers,
                        plan.protocol_alternates,
                        Some(cancel_rx),
                        status_worker.clone(),
                    )
                    .await
                };
                if let Err(e) = result {
                    status_worker.set_error(format!("{e:#}"));
                }
            });
        })
        .map_err(|e| format!("cannot spawn tunnel thread: {e}"))?;

    Ok(())
}

fn start_ping_all(key: &str, carrier: &str) -> Result<(), String> {
    let profile = Profile::decode(key).map_err(|e| format!("{e:#}"))?;
    let carrier_override = parse_carrier(carrier);
    let gen = ping_generation().fetch_add(1, Ordering::SeqCst) + 1;
    {
        let mut state = ping_state().lock().unwrap_or_else(|e| e.into_inner());
        state.generation = gen;
        state.snapshot = PingSnapshot {
            pending: true,
            results: profile
                .servers
                .iter()
                .map(|s| PingEntry {
                    name: s.name.clone(),
                    host: s.host.clone(),
                    done: false,
                    rtt_ms: None,
                    error: None,
                    carrier: None,
                })
                .collect(),
        };
    }

    std::thread::Builder::new()
        .name("atp-ping-all".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => {
                    let mut state = ping_state().lock().unwrap_or_else(|e| e.into_inner());
                    if state.generation == gen {
                        state.snapshot.pending = false;
                    }
                    return;
                }
            };
            runtime.block_on(async move {
                let mut set: JoinSet<(usize, ProbeOutcome)> = JoinSet::new();
                for (idx, server) in profile.servers.iter().cloned().enumerate() {
                    let carrier = carrier_override.clone();
                    set.spawn(async move {
                        let result = tokio::time::timeout(
                            std::time::Duration::from_secs(7),
                            probe_server_best_carrier(&server, carrier.as_deref()),
                        )
                        .await;
                        let mapped = match result {
                            Ok(Ok((ms, chosen))) => Ok((ms, chosen)),
                            Ok(Err(e)) => Err(format!("{e:#}")),
                            Err(_) => Err("ping timeout".to_string()),
                        };
                        (idx, mapped)
                    });
                }
                while let Some(joined) = set.join_next().await {
                    let Ok((idx, result)) = joined else {
                        continue;
                    };
                    let mut state = ping_state().lock().unwrap_or_else(|e| e.into_inner());
                    if state.generation != gen {
                        continue;
                    }
                    if let Some(entry) = state.snapshot.results.get_mut(idx) {
                        entry.done = true;
                        match result {
                            Ok((ms, carrier)) => {
                                entry.rtt_ms = Some(ms);
                                entry.error = None;
                                entry.carrier = Some(carrier);
                            }
                            Err(e) => {
                                entry.rtt_ms = None;
                                entry.error = Some(e);
                                entry.carrier = None;
                            }
                        }
                    }
                }
                let mut state = ping_state().lock().unwrap_or_else(|e| e.into_inner());
                if state.generation == gen {
                    state.snapshot.pending = false;
                }
            });
        })
        .map_err(|e| format!("cannot spawn ping thread: {e}"))?;
    Ok(())
}

/// Resolve best server+carrier for the connection (probes both protocols in
/// Auto mode). Called from a background Java thread before building VpnService
/// so the TUN address matches the selected carrier.
fn choose_carrier(key: &str, carrier: &str, selection: &str) -> Result<String, String> {
    let profile = Profile::decode(key).map_err(|e| format!("{e:#}"))?;
    let carrier_override = parse_carrier(carrier);
    let _ =
        normalize_carrier_override(carrier_override.as_deref()).map_err(|e| format!("{e:#}"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start async runtime: {e}"))?;
    let endpoint = runtime
        .block_on(select_endpoint_for_connect(
            &profile,
            carrier_override.as_deref(),
            Some(selection),
        ))
        .map_err(|e| format!("{e:#}"))?;
    let l3 = endpoint
        .server
        .l3_profile(Some(&endpoint.carrier))
        .map_err(|e| format!("{e:#}"))?;
    let carrier_args = endpoint
        .server
        .carrier_args(Some(&endpoint.carrier))
        .map_err(|e| format!("{e:#}"))?;
    let pubkey = endpoint
        .server
        .pubkey_bytes()
        .map_err(|e| format!("{e:#}"))?;
    let auth = endpoint.server.auth_token().map(|token| ConnectAuth {
        token: token.to_string(),
        requested_ip: None,
        device: device_name(),
    });
    let addr = runtime
        .block_on(resolve_server_addr(&l3.server))
        .map_err(|e| e.to_string())?;
    let resolved = runtime
        .block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(8),
                connect_with_auth(&l3.server, addr, &carrier_args, pubkey, auth.as_ref()),
            )
            .await
        })
        .map_err(|_| "connection timed out".to_string())?;
    let conn = resolved.map_err(|e| format!("{e:#}"))?;
    let assigned = conn.assigned_ip().unwrap_or_else(|| {
        l3.address
            .parse()
            .unwrap_or(std::net::Ipv4Addr::new(10, 7, 0, 2))
    });
    let peer = conn.peer_ip().unwrap_or_else(|| {
        l3.peer
            .parse()
            .unwrap_or(std::net::Ipv4Addr::new(10, 7, 0, 1))
    });
    {
        let mut slot = pending_conn_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = Some(PendingConn {
            key: key.trim().to_string(),
            profile: profile.clone(),
            server: endpoint.server.clone(),
            carrier: endpoint.carrier.clone(),
            conn,
        });
    }
    let servers: Vec<_> = profile
        .servers
        .iter()
        .map(|s| json!({"name": s.name, "host": s.host}))
        .collect();
    Ok(json!({
        "ok": true,
        "name": profile.name,
        "servers": servers,
        "server": l3.name,
        "carrier": endpoint.carrier,
        "rtt_ms": endpoint.rtt_ms,
        "auto_carrier": endpoint.auto_carrier,
        "address": assigned.to_string(),
        "peer": peer.to_string(),
        "mtu": l3.mtu,
        "fec": l3.fec,
        "server_input": l3.server,
    })
    .to_string())
}

async fn resolve_server_addr(server_input: &str) -> Result<std::net::SocketAddr, String> {
    let mut addrs = tokio::net::lookup_host(server_input)
        .await
        .map_err(|e| format!("cannot resolve {server_input}: {e}"))?;
    addrs
        .next()
        .ok_or_else(|| format!("no addresses resolved for {server_input}"))
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_chooseCarrier(
    mut env: JNIEnv,
    _class: JClass,
    key: JString,
    carrier: JString,
    server: JString,
) -> jstring {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let key = jstr(&mut env, &key)?;
        let carrier = jstr(&mut env, &carrier)?;
        let server = jstr(&mut env, &server)?;
        choose_carrier(&key, &carrier, &server)
    }));
    let json = match out {
        Ok(Ok(json)) => json,
        Ok(Err(error)) => json!({"ok": false, "error": error}).to_string(),
        Err(_) => json!({"ok": false, "error": "native panic"}).to_string(),
    };
    jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_describe(
    mut env: JNIEnv,
    _class: JClass,
    key: JString,
    carrier: JString,
    server: JString,
) -> jstring {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let key = jstr(&mut env, &key)?;
        let carrier = jstr(&mut env, &carrier)?;
        let server = jstr(&mut env, &server)?;
        describe(&key, &carrier, &server)
    }));
    let json = match out {
        Ok(Ok(json)) => json,
        Ok(Err(error)) => json!({"ok": false, "error": error}).to_string(),
        Err(_) => json!({"ok": false, "error": "native panic"}).to_string(),
    };
    jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_startSession(
    mut env: JNIEnv,
    _class: JClass,
    fd: jint,
    key: JString,
    carrier: JString,
    server: JString,
    auto_protocol: jboolean,
) -> jstring {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let key = jstr(&mut env, &key)?;
        let carrier = jstr(&mut env, &carrier)?;
        let server = jstr(&mut env, &server)?;
        start_session(fd, &key, &carrier, &server, auto_protocol != 0)
    }));
    let json = match out {
        Ok(Ok(())) => json!({"ok": true}).to_string(),
        Ok(Err(error)) => json!({"ok": false, "error": error}).to_string(),
        Err(_) => json!({"ok": false, "error": "native panic"}).to_string(),
    };
    jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_statusJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let out = std::panic::catch_unwind(status_json);
    let json = match out {
        Ok(json) => json,
        Err(_) => json!({"state": "error", "message": "native panic"}).to_string(),
    };
    jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_requestPing(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = std::panic::catch_unwind(|| {
        let slot = current_slot().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = slot.as_ref() {
            current.status.request_ping();
        }
    });
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_startPingAll(
    mut env: JNIEnv,
    _class: JClass,
    key: JString,
    carrier: JString,
) -> jstring {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let key = jstr(&mut env, &key)?;
        let carrier = jstr(&mut env, &carrier)?;
        start_ping_all(&key, &carrier)
    }));
    let json = match out {
        Ok(Ok(())) => json!({"ok": true}).to_string(),
        Ok(Err(error)) => json!({"ok": false, "error": error}).to_string(),
        Err(_) => json!({"ok": false, "error": "native panic"}).to_string(),
    };
    jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_pingsJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let out = std::panic::catch_unwind(pings_json);
    let json = match out {
        Ok(json) => json,
        Err(_) => json!({"pending": false, "results": []}).to_string(),
    };
    jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_requestReconnect(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = std::panic::catch_unwind(|| {
        let slot = current_slot().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = slot.as_ref() {
            current.status.request_reconnect();
        }
    });
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_stopSession(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = std::panic::catch_unwind(|| {
        let mut slot = current_slot().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = slot.take() {
            let _ = current.cancel.send(true);
        }
        let mut pending = pending_conn_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        pending.take();
    });
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_setDeviceName(
    mut env: JNIEnv,
    _class: JClass,
    name: JString,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(value) = jstr(&mut env, &name) {
            *device_name_slot().lock().unwrap_or_else(|e| e.into_inner()) = value;
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_fetchSubscription(
    mut env: JNIEnv,
    _class: JClass,
    url: JString,
) -> jstring {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let url = jstr(&mut env, &url)?;
        atp_client::subscription::fetch_subscription_blocking(&url)
    }));
    let json = match out {
        Ok(Ok(data)) => json!({
            "ok": true,
            "key": data.key,
            "status": data.sub_status,
            "issued_at": data.issued_at,
            "user": {
                "name": data.user,
                "enabled": data.enabled,
                "quota_bytes": data.quota_bytes,
                "used_bytes": data.used_bytes,
                "expires_at": data.expires_at,
                "max_devices": data.max_devices,
                "active_leases": data.active_leases,
            },
            "servers": data.servers,
        })
        .to_string(),
        Ok(Err(error)) => json!({"ok": false, "error": error}).to_string(),
        Err(_) => json!({"ok": false, "error": "native panic"}).to_string(),
    };
    jstring(&mut env, json)
}
