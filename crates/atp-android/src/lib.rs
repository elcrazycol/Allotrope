//! Android JNI bridge for the Allotrope VpnService client.
//!
//! Kotlin/Java side: `wtfchan.allotrope.android.AtpNative`
//!  * `describe(key, carrier)` → JSON with tunnel address/MTU before TUN setup
//!  * `startSession(fd, key, carrier)` → starts an L3 session on the VPN fd
//!  * `statusJson()` → current connection state / handshake / RTT
//!  * `stopSession()` → cancels the active session

use std::sync::{Arc, Mutex, OnceLock};

use atp_cli::client::{run_l3, L3Options};
use atp_cli::node::parse_l3_fec;
use atp_cli::profile::Profile;
use atp_cli::status::ClientStatus;
use atp_cli::tun::TunDevice;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jstring};
use jni::JNIEnv;
use serde_json::json;
use tokio::sync::watch;

struct Current {
    status: Arc<ClientStatus>,
    cancel: watch::Sender<bool>,
}

fn current_slot() -> &'static Mutex<Option<Current>> {
    static CURRENT: OnceLock<Mutex<Option<Current>>> = OnceLock::new();
    CURRENT.get_or_init(|| Mutex::new(None))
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

fn describe(key: &str, carrier: Option<&str>) -> Result<String, String> {
    let profile = Profile::decode(key).map_err(|e| format!("{e:#}"))?;
    let l3 = profile.l3_profile(carrier).map_err(|e| format!("{e:#}"))?;
    // Validate carrier args and pubkey now so mistakes surface in the UI.
    let _ = profile
        .carrier_args(carrier)
        .map_err(|e| format!("{e:#}"))?;
    let _ = profile.pubkey_bytes().map_err(|e| format!("{e:#}"))?;
    let _ = parse_l3_fec(&l3.fec).map_err(|e| format!("invalid FEC: {e}"))?;
    Ok(json!({
        "ok": true,
        "name": profile.name,
        "carrier": l3.carrier,
        "address": l3.address,
        "peer": l3.peer,
        "mtu": l3.mtu,
        "fec": l3.fec,
        "server": l3.server,
    })
    .to_string())
}

fn status_json() -> String {
    let slot = current_slot().lock().unwrap_or_else(|e| e.into_inner());
    match slot.as_ref() {
        Some(current) => serde_json::to_string(&current.status.snapshot())
            .unwrap_or_else(|_| "{\"state\":\"disconnected\"}".to_string()),
        None => "{\"state\":\"disconnected\",\"carrier\":\"\",\"handshake_ms\":null,\"rtt_ms\":null,\"ping_pending\":false,\"uptime_secs\":0,\"message\":\"\"}".to_string(),
    }
}

fn start_session(fd: jint, key: &str, carrier: Option<&str>) -> Result<(), String> {
    if fd < 0 {
        return Err("invalid VPN file descriptor".to_string());
    }
    let profile = Profile::decode(key).map_err(|e| format!("{e:#}"))?;
    let l3 = profile.l3_profile(carrier).map_err(|e| format!("{e:#}"))?;
    let carrier_args = profile
        .carrier_args(carrier)
        .map_err(|e| format!("{e:#}"))?;
    let pubkey = profile.pubkey_bytes().map_err(|e| format!("{e:#}"))?;
    let fec = parse_l3_fec(&l3.fec).map_err(|e| format!("invalid FEC: {e}"))?;
    let local_ip = l3
        .address
        .parse()
        .map_err(|_| "invalid profile address".to_string())?;
    let peer_ip = l3
        .peer
        .parse()
        .map_err(|_| "invalid profile peer".to_string())?;

    let status = Arc::new(ClientStatus::new());
    status.set_connecting(&carrier_args.carrier);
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

    let options = L3Options {
        server_input: l3.server.clone(),
        // Resolved inside the worker thread so DNS never blocks the UI.
        server_addr: "0.0.0.0:0".parse().unwrap(),
        carrier: carrier_args,
        server_pub: pubkey,
        local_ip,
        peer_ip,
        netmask: l3.netmask.clone(),
        mtu: l3.mtu,
        routes: "none".to_string(),
        configure: false,
        auto_ping: false,
        verbose: false,
        l3_fec: fec,
    };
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
                let server_input = options.server_input.clone();
                let resolved = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    tokio::net::lookup_host(&server_input),
                )
                .await;
                let server_addr = match resolved {
                    Ok(Ok(mut addrs)) => match addrs.next() {
                        Some(addr) => addr,
                        None => {
                            status_worker
                                .set_error(format!("cannot resolve {}", options.server_input));
                            return;
                        }
                    },
                    Ok(Err(e)) => {
                        status_worker
                            .set_error(format!("cannot resolve {}: {e}", options.server_input));
                        return;
                    }
                    Err(_) => {
                        status_worker
                            .set_error(format!("DNS timeout resolving {}", options.server_input));
                        return;
                    }
                };
                let dev = match TunDevice::from_fd(fd, "vpn") {
                    Ok(dev) => dev,
                    Err(e) => {
                        status_worker.set_error(format!("cannot attach VPN fd: {e}"));
                        return;
                    }
                };
                let mut opts = options;
                opts.server_addr = server_addr;
                if let Err(e) = run_l3(dev, &opts, Some(cancel_rx), status_worker.clone()).await {
                    status_worker.set_error(format!("{e:#}"));
                }
            });
        })
        .map_err(|e| format!("cannot spawn tunnel thread: {e}"))?;

    Ok(())
}

#[no_mangle]
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_describe(
    mut env: JNIEnv,
    _class: JClass,
    key: JString,
    carrier: JString,
) -> jstring {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let key = jstr(&mut env, &key)?;
        let carrier = jstr(&mut env, &carrier)?;
        let carrier = if carrier.trim().is_empty() {
            None
        } else {
            Some(carrier.as_str())
        };
        describe(&key, carrier)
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
) -> jstring {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let key = jstr(&mut env, &key)?;
        let carrier = jstr(&mut env, &carrier)?;
        let carrier = if carrier.trim().is_empty() {
            None
        } else {
            Some(carrier.as_str())
        };
        start_session(fd, &key, carrier)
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
pub extern "system" fn Java_wtfchan_allotrope_android_AtpNative_stopSession(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = std::panic::catch_unwind(|| {
        let mut slot = current_slot().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = slot.take() {
            let _ = current.cancel.send(true);
        }
    });
}
