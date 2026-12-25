//! Minimal built-in admin panel: HTTP/1.1 JSON API + embedded single-page UI.
//! Intended to bind on 127.0.0.1 behind an SSH tunnel; authenticated with a
//! bearer token stored in a root-only file.

use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use atp_profile::Profile;
use rand::RngCore;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::api::{ApiContext, ApiStore};
use crate::central::CentralStore;
use crate::users::{AuthService, PanelUser};

const PANEL_HTML: &str = include_str!("panel.html");

/// Rustls 0.23 has both ring and aws-lc-rs enabled via dependencies, so a
/// process-level CryptoProvider must be selected explicitly before any TLS
/// server/client config is built. We use ring everywhere (same as carriers).
#[allow(deprecated)]
pub fn ensure_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

struct PanelState {
    token: String,
    auth: Arc<AuthService>,
    template: Profile,
    central: Option<Arc<CentralStore>>,
    api: Arc<ApiContext>,
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn resolve_token(explicit: Option<String>, token_file: &Path) -> Result<String> {
    if let Some(token) = explicit
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Ok(token);
    }
    if let Ok(existing) = std::fs::read_to_string(token_file) {
        let existing = existing.trim().to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let token = random_hex(24);
    if let Some(parent) = token_file.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(token_file, format!("{token}\n"))
        .with_context(|| format!("cannot write panel token file {}", token_file.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(token_file, std::fs::Permissions::from_mode(0o600));
    }
    eprintln!(
        "panel: generated admin token in {} (read with: sudo cat {})",
        token_file.display(),
        token_file.display()
    );
    Ok(token)
}

/// Start the embedded panel server in a background tokio task.
pub fn spawn_panel(
    listen: &str,
    token: Option<String>,
    token_file: &Path,
    auth: Arc<AuthService>,
    template: Profile,
    central: Option<Arc<CentralStore>>,
) -> Result<()> {
    ensure_tls_provider();
    let token = resolve_token(token, token_file)?;
    let listen = listen.to_string();
    let backend_db = central
        .as_ref()
        .map(|c| c.db_path().to_path_buf())
        .unwrap_or_else(|| auth.db_path().to_path_buf());
    let api_store = ApiStore::new(&backend_db)?;
    let api = Arc::new(ApiContext::new(
        token.clone(),
        auth.clone(),
        template.clone(),
        central.clone(),
        api_store,
    ));
    let state = Arc::new(PanelState {
        token,
        auth,
        template,
        central,
        api,
    });
    tokio::spawn(async move {
        if let Err(e) = serve(&listen, state).await {
            eprintln!("panel: server stopped: {e:#}");
        }
    });
    Ok(())
}

async fn serve(listen: &str, state: Arc<PanelState>) -> Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("panel: cannot bind {listen}"))?;
    eprintln!(
        "panel: listening on http://{} (use SSH tunnel: ssh -L 8088:127.0.0.1:8088 root@<vps>)",
        listener.local_addr()?
    );
    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, state).await {
                let _ = e;
            }
        });
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: std::collections::HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<HttpRequest>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if buf.len() > 64 * 1024 {
            bail!("request headers too large");
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("request timeout"))??;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.lines();
    let request_line = lines.next().ok_or_else(|| anyhow!("empty request"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path, String::new()),
    };
    let mut headers = std::collections::HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > 1024 * 1024 {
        bail!("request body too large");
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_len {
        let need = content_len - body.len();
        let read_len = need.min(tmp.len());
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read(&mut tmp[..read_len]),
        )
        .await
        .map_err(|_| anyhow!("body timeout"))??;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await.ok();
    Ok(())
}

async fn write_json<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    value: Value,
) -> Result<()> {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, status, "application/json; charset=utf-8", &body).await
}

fn authorized_token(req: &HttpRequest, expected: &str) -> bool {
    let Some(header) = req.headers.get("authorization") else {
        return false;
    };
    let Some(token) = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
    else {
        return false;
    };
    token.len() == expected.len()
        && token
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn authorized(req: &HttpRequest, state: &PanelState) -> bool {
    authorized_token(req, &state.token)
}

fn parse_body(body: &[u8]) -> Result<Map<String, Value>> {
    let value: Value = serde_json::from_slice(body).context("invalid JSON body")?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| anyhow!("JSON object expected"))
}

fn parse_id(segment: &str) -> Result<i64> {
    segment
        .trim_matches('"')
        .parse::<i64>()
        .map_err(|_| anyhow!("invalid user id"))
}

fn user_json(state: &PanelState, mut user: PanelUser) -> Value {
    if let Some(key) = user
        .keys
        .iter()
        .rev()
        .find(|k| k.revoked_at.is_none())
        .cloned()
    {
        user.token_key_id = Some(key.key_id.clone());
        user.full_key = state
            .auth
            .generate_subscription_key(&state.template, &user, &key)
            .ok();
    }
    serde_json::to_value(&user).unwrap_or(Value::Null)
}

async fn handle_api_v1(api: &ApiContext, req: &HttpRequest) -> (u16, Value) {
    let auth = match crate::api::authenticate(api, &req.headers) {
        Ok(auth) => auth,
        Err(e) => {
            return (e.status, json!({"ok": false, "error": e.message}));
        }
    };
    let segments: Vec<&str> = req.path.trim_matches('/').split('/').collect();
    match crate::api::route(api, &auth, &req.method, &segments, &req.query, &req.body).await {
        Ok(result) => result,
        Err(e) => (e.status, json!({"ok": false, "error": e.message})),
    }
}

async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<PanelState>,
) -> Result<()> {
    let Some(req) = read_request(&mut stream).await? else {
        return Ok(());
    };
    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
        return write_response(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            PANEL_HTML.as_bytes(),
        )
        .await;
    }
    if req.path == "/api/v1" || req.path.starts_with("/api/v1/") {
        let (status, value) = handle_api_v1(&state.api, &req).await;
        return write_json(&mut stream, status, value).await;
    }
    if !req.path.starts_with("/api/") {
        return write_json(&mut stream, 404, json!({"ok": false, "error": "not found"})).await;
    }
    if !authorized(&req, &state) {
        return write_json(
            &mut stream,
            401,
            json!({"ok": false, "error": "unauthorized"}),
        )
        .await;
    }
    let segments: Vec<&str> = req.path.trim_matches('/').split('/').collect();
    if let Some(central) = &state.central {
        let result = match (req.method.as_str(), segments.as_slice()) {
            ("GET", ["api", "state"]) => central.state().map(|v| (200, v)),
            ("POST", ["api", "users"]) => api_central_create_user(central, &req.body).await,
            ("POST", ["api", "users", id, "update"]) => {
                api_central_update_user(central, parse_id(id)?, &req.body).await
            }
            ("POST", ["api", "users", id, "kick"]) => {
                api_central_simple(central.kick_user(parse_id(id)?).await)
            }
            ("POST", ["api", "users", id, "reset-usage"]) => {
                api_central_simple(central.reset_usage(parse_id(id)?).await)
            }
            ("POST", ["api", "users", id, "rekey"]) => {
                api_central_simple(central.rekey_user(parse_id(id)?).await)
            }
            ("DELETE", ["api", "users", id]) => {
                api_central_simple(central.delete_user(parse_id(id)?).await)
            }
            ("POST", ["api", "servers"]) => api_central_add_server(central, &req.body).await,
            ("POST", ["api", "servers", id, "rename"]) => {
                api_central_rename_server(central, parse_id(id)?, &req.body)
            }
            ("DELETE", ["api", "servers", id]) => {
                api_central_simple_sync(central.remove_server(parse_id(id)?))
            }
            ("POST", ["api", "users", id, "devices", lease, "kick"]) => {
                api_central_simple(central.kick_device(parse_id(id)?, lease).await)
            }
            ("POST", ["api", "qr"]) => api_qr(&req.body).await,
            _ => Ok((404, json!({"ok": false, "error": "not found"}))),
        };
        return match result {
            Ok((status, value)) => write_json(&mut stream, status, value).await,
            Err(e) => {
                write_json(
                    &mut stream,
                    400,
                    json!({"ok": false, "error": format!("{e:#}")}),
                )
                .await
            }
        };
    }
    // segments[0] == "api"
    let result = match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["api", "state"]) => api_state(&state).await,
        ("POST", ["api", "users"]) => api_create_user(&state, &req.body).await,
        ("POST", ["api", "qr"]) => api_qr(&req.body).await,
        ("POST", ["api", "users", id, "update"]) => {
            api_update_user(&state, parse_id(id)?, &req.body).await
        }
        ("POST", ["api", "users", id, "kick"]) => api_kick(&state, parse_id(id)?).await,
        ("POST", ["api", "users", id, "reset-usage"]) => {
            api_reset_usage(&state, parse_id(id)?).await
        }
        ("POST", ["api", "users", id, "rekey"]) => api_rekey(&state, parse_id(id)?).await,
        ("POST", ["api", "users", id, "devices", lease, "kick"]) => {
            api_kick_device(&state, parse_id(id)?, lease)
        }
        ("DELETE", ["api", "users", id]) => api_delete_user(&state, parse_id(id)?).await,
        _ => Ok((404, json!({"ok": false, "error": "not found"}))),
    };
    match result {
        Ok((status, value)) => write_json(&mut stream, status, value).await,
        Err(e) => {
            write_json(
                &mut stream,
                400,
                json!({"ok": false, "error": format!("{e:#}")}),
            )
            .await
        }
    }
}

fn api_central_simple(result: Result<Value>) -> Result<(u16, Value)> {
    result.map(|v| (200, v))
}

fn api_central_simple_sync(result: Result<Value>) -> Result<(u16, Value)> {
    result.map(|v| (200, v))
}

async fn api_central_create_user(central: &CentralStore, body: &[u8]) -> Result<(u16, Value)> {
    let map = parse_body(body)?;
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("name is required"))?;
    let quota_bytes = optional_i64(&map, "quota_bytes").unwrap_or(None);
    let expires_at = optional_i64(&map, "expires_at").unwrap_or(None);
    let max_devices = map.get("max_devices").and_then(Value::as_i64).unwrap_or(3);
    let (value, errors) = central
        .create_user(name, quota_bytes, expires_at, max_devices)
        .await?;
    let mut value = value;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("errors".to_string(), json!(errors));
    }
    Ok((201, value))
}

async fn api_central_update_user(
    central: &CentralStore,
    user_id: i64,
    body: &[u8],
) -> Result<(u16, Value)> {
    let map = parse_body(body)?;
    let name = map.get("name").and_then(Value::as_str);
    let enabled = map.get("enabled").and_then(Value::as_bool);
    let quota_bytes = optional_i64(&map, "quota_bytes");
    let expires_at = optional_i64(&map, "expires_at");
    let max_devices = map.get("max_devices").and_then(Value::as_i64);
    let value = central
        .update_user(user_id, name, enabled, quota_bytes, expires_at, max_devices)
        .await?;
    Ok((200, value))
}

async fn api_central_add_server(central: &CentralStore, body: &[u8]) -> Result<(u16, Value)> {
    let map = parse_body(body)?;
    let base_url = map
        .get("base_url")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("base_url is required"))?;
    let agent_token = map
        .get("agent_token")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("agent_token is required"))?;
    let name = map.get("name").and_then(Value::as_str);
    let value = central.add_server(base_url, agent_token, name).await?;
    Ok((200, value))
}

fn api_central_rename_server(
    central: &CentralStore,
    server_id: i64,
    body: &[u8],
) -> Result<(u16, Value)> {
    let map = parse_body(body)?;
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("name is required"))?;
    let value = central.rename_server(server_id, name)?;
    Ok((200, value))
}

fn api_kick_device(state: &PanelState, user_id: i64, lease_id: &str) -> Result<(u16, Value)> {
    let user = state.auth.get_user(user_id)?;
    if !user
        .devices
        .iter()
        .any(|d| d.lease_id == lease_id.trim_matches('"'))
    {
        bail!("device not found");
    }
    let kicked = state
        .auth
        .kick_lease_for_user(user_id, lease_id.trim_matches('"'))?;
    Ok((
        200,
        json!({"ok": true, "kicked": if kicked { 1 } else { 0 }}),
    ))
}

async fn api_state(state: &PanelState) -> Result<(u16, Value)> {
    let users = state.auth.list_users()?;
    let users: Vec<Value> = users.into_iter().map(|u| user_json(state, u)).collect();
    let server = state.template.servers.first();
    Ok((
        200,
        json!({
            "ok": true,
            "server": {
                "name": server.map(|s| s.name.clone()).unwrap_or_else(|| "Allotrope".into()),
                "host": server.map(|s| s.host.clone()).unwrap_or_default(),
                "carrier": state.auth.carrier(),
            },
            "users": users,
        }),
    ))
}

fn optional_i64(map: &Map<String, Value>, key: &str) -> Option<Option<i64>> {
    if !map.contains_key(key) {
        return None;
    }
    let v = &map[key];
    if v.is_null() {
        Some(None)
    } else {
        v.as_i64().map(Some)
    }
}

async fn api_create_user(state: &PanelState, body: &[u8]) -> Result<(u16, Value)> {
    let map = parse_body(body)?;
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("name is required"))?;
    let quota_bytes = optional_i64(&map, "quota_bytes").unwrap_or(None);
    let expires_at = optional_i64(&map, "expires_at").unwrap_or(None);
    let max_devices = map.get("max_devices").and_then(Value::as_i64).unwrap_or(3);
    let user_id = state
        .auth
        .create_user(name, quota_bytes, expires_at, max_devices)?;
    state.auth.create_key(user_id, Some("main"))?;
    let user = state.auth.get_user(user_id)?;
    Ok((201, json!({"ok": true, "user": user_json(state, user)})))
}

async fn api_update_user(state: &PanelState, user_id: i64, body: &[u8]) -> Result<(u16, Value)> {
    let map = parse_body(body)?;
    let name = map.get("name").and_then(Value::as_str);
    let enabled = map.get("enabled").and_then(Value::as_bool);
    let quota_bytes = optional_i64(&map, "quota_bytes");
    let expires_at = optional_i64(&map, "expires_at");
    let max_devices = map.get("max_devices").and_then(Value::as_i64);
    state
        .auth
        .update_user(user_id, name, enabled, quota_bytes, expires_at, max_devices)?;
    let user = state.auth.get_user(user_id)?;
    Ok((200, json!({"ok": true, "user": user_json(state, user)})))
}

async fn api_kick(state: &PanelState, user_id: i64) -> Result<(u16, Value)> {
    let count = state.auth.kick_user(user_id)?;
    Ok((200, json!({"ok": true, "kicked": count})))
}

async fn api_reset_usage(state: &PanelState, user_id: i64) -> Result<(u16, Value)> {
    state.auth.reset_usage(user_id)?;
    let user = state.auth.get_user(user_id)?;
    Ok((200, json!({"ok": true, "user": user_json(state, user)})))
}

async fn api_rekey(state: &PanelState, user_id: i64) -> Result<(u16, Value)> {
    state.auth.rekey_user(user_id)?;
    let user = state.auth.get_user(user_id)?;
    Ok((200, json!({"ok": true, "user": user_json(state, user)})))
}

async fn api_delete_user(state: &PanelState, user_id: i64) -> Result<(u16, Value)> {
    state.auth.delete_user(user_id)?;
    Ok((200, json!({"ok": true})))
}

async fn api_qr(body: &[u8]) -> Result<(u16, Value)> {
    let map = parse_body(body)?;
    let text = map
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("text is required"))?;
    if text.len() > 4096 {
        bail!("text is too long");
    }
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| anyhow!("QR: {e}"))?;
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(qrcode::render::svg::Color("#0b0f14"))
        .light_color(qrcode::render::svg::Color("#f2f5f9"))
        .build();
    Ok((200, json!({"ok": true, "svg": svg})))
}

/// HTTP route for the live subscription endpoint on TLS 443 and on the agent
/// listener (useful for local HTTP tests). Returns `None` for other paths so
/// the TLS listener can serve the decoy site.
pub fn subscription_http_response(
    central: &CentralStore,
    method: &str,
    path: &str,
) -> Option<atp_carriers::HttpResponse> {
    if method != "GET" {
        return None;
    }
    let token = path.strip_prefix("/sub/")?;
    let token = token.split('?').next().unwrap_or(token).trim_matches('/');
    let (status, value) =
        if token.is_empty() || token.len() > 128 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
            (
                404,
                json!({"ok": false, "error": "subscription not found or revoked"}),
            )
        } else {
            match central.subscription_payload(token) {
                Ok(Some(v)) => (200, v),
                Ok(None) => (
                    404,
                    json!({"ok": false, "error": "subscription not found or revoked"}),
                ),
                Err(e) => (500, json!({"ok": false, "error": format!("{e:#}")})),
            }
        };
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    Some(atp_carriers::HttpResponse {
        status,
        content_type: "application/json; charset=utf-8".to_string(),
        body,
        headers: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Agent server (remote servers controlled by the central panel)
// ---------------------------------------------------------------------------

struct AgentState {
    token: String,
    auth: Arc<AuthService>,
    template: Profile,
    central: Option<Arc<CentralStore>>,
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_agent(
    listen: &str,
    token: Option<String>,
    token_file: &Path,
    auth: Arc<AuthService>,
    template: Profile,
    cert: Option<std::path::PathBuf>,
    key: Option<std::path::PathBuf>,
    central: Option<Arc<CentralStore>>,
) -> Result<()> {
    ensure_tls_provider();
    let token = resolve_token(token, token_file)?;
    let template = crate::central::sanitize_template_profile(&template);
    let listen = listen.to_string();
    let state = Arc::new(AgentState {
        token,
        auth,
        template,
        central,
    });
    let tls = match (cert, key) {
        (Some(cert), Some(key)) => Some(load_tls_acceptor(&cert, &key)?),
        _ => None,
    };
    tokio::spawn(async move {
        if let Err(e) = serve_agent(&listen, state, tls).await {
            eprintln!("agent: server stopped: {e:#}");
        }
    });
    Ok(())
}

#[allow(deprecated)]
fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<tokio_rustls::TlsAcceptor> {
    let mut cert_reader = std::io::BufReader::new(
        std::fs::File::open(cert_path)
            .with_context(|| format!("cannot open cert {}", cert_path.display()))?,
    );
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("invalid cert PEM")?;
    let mut key_reader = std::io::BufReader::new(
        std::fs::File::open(key_path)
            .with_context(|| format!("cannot open key {}", key_path.display()))?,
    );
    let key = rustls_pemfile::private_key(&mut key_reader)
        .context("invalid key PEM")?
        .ok_or_else(|| anyhow!("no private key found"))?;
    ensure_tls_provider();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("cannot build agent TLS config")?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

async fn serve_agent(
    listen: &str,
    state: Arc<AgentState>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("agent: cannot bind {listen}"))?;
    eprintln!(
        "agent: listening on {} (TLS: {})",
        listener.local_addr()?,
        tls.is_some()
    );
    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            if let Some(acceptor) = tls {
                if let Ok(tls_stream) = acceptor.accept(stream).await {
                    let _ = handle_agent_conn(tls_stream, state).await;
                }
            } else {
                let _ = handle_agent_conn(stream, state).await;
            }
        });
    }
}

async fn handle_agent_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<AgentState>,
) -> Result<()> {
    let Some(req) = read_request(&mut stream).await? else {
        return Ok(());
    };
    if req.path.starts_with("/sub/") {
        if let Some(central) = &state.central {
            if let Some(resp) = subscription_http_response(central, &req.method, &req.path) {
                return write_response(&mut stream, resp.status, &resp.content_type, &resp.body)
                    .await;
            }
        }
        return write_json(&mut stream, 404, json!({"ok": false, "error": "not found"})).await;
    }
    if !req.path.starts_with("/agent/") {
        return write_json(&mut stream, 404, json!({"ok": false, "error": "not found"})).await;
    }
    if !authorized_token(&req, &state.token) {
        return write_json(
            &mut stream,
            401,
            json!({"ok": false, "error": "unauthorized"}),
        )
        .await;
    }
    let segments: Vec<&str> = req.path.trim_matches('/').split('/').collect();
    let result: Result<(u16, Value)> = match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["agent", "info"]) => Ok((
            200,
            json!({
                "ok": true,
                "server": state.template.servers.first().cloned(),
                "carrier": state.auth.carrier(),
                "version": env!("CARGO_PKG_VERSION"),
            }),
        )),
        ("POST", ["agent", "users", "upsert"]) => agent_upsert(&state, &req.body),
        ("POST", ["agent", "users", "kick"]) => {
            let map = parse_body(&req.body)?;
            let cid = map
                .get("central_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("central_id is required"))?;
            state.auth.kick_external(cid)?;
            Ok((200, json!({"ok": true})))
        }
        ("POST", ["agent", "users", "reset-usage"]) => {
            let map = parse_body(&req.body)?;
            let cid = map
                .get("central_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("central_id is required"))?;
            state.auth.reset_usage_external(cid)?;
            Ok((200, json!({"ok": true})))
        }
        ("POST", ["agent", "users", "delete"]) => {
            let map = parse_body(&req.body)?;
            let cid = map
                .get("central_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("central_id is required"))?;
            state.auth.delete_external(cid)?;
            Ok((200, json!({"ok": true})))
        }
        ("POST", ["agent", "leases", "kick"]) => {
            let map = parse_body(&req.body)?;
            let lease_id = map
                .get("lease_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("lease_id is required"))?;
            let kicked = state.auth.kick_lease_any(lease_id)?;
            Ok((
                200,
                json!({"ok": true, "kicked": if kicked { 1 } else { 0 }}),
            ))
        }
        ("GET", ["agent", "usage"]) => {
            let rows = state.auth.external_usage()?;
            let mut by_user: std::collections::HashMap<String, Vec<Value>> =
                std::collections::HashMap::new();
            for (cid, lease) in state.auth.external_leases()? {
                by_user.entry(cid).or_default().push(json!({
                    "lease_id": lease.lease_id,
                    "device": lease.device,
                    "ip": lease.ip,
                    "carrier": lease.carrier,
                    "created_at": lease.created_at,
                    "updated_at": lease.updated_at,
                }));
            }
            let users: Vec<Value> = rows
                .into_iter()
                .map(|(cid, used, leases)| {
                    let entries = by_user.remove(&cid).unwrap_or_default();
                    json!({
                        "central_id": cid,
                        "used_bytes": used,
                        "active_leases": leases,
                        "leases": entries,
                    })
                })
                .collect();
            Ok((200, json!({"ok": true, "users": users})))
        }
        _ => Ok((404, json!({"ok": false, "error": "not found"}))),
    };
    match result {
        Ok((status, value)) => write_json(&mut stream, status, value).await,
        Err(e) => {
            write_json(
                &mut stream,
                400,
                json!({"ok": false, "error": format!("{e:#}")}),
            )
            .await
        }
    }
}

fn agent_upsert(state: &AgentState, body: &[u8]) -> Result<(u16, Value)> {
    let map = parse_body(body)?;
    let central_id = map
        .get("central_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("central_id is required"))?;
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("name is required"))?;
    let enabled = map.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    let quota_bytes = optional_i64(&map, "quota_bytes").unwrap_or(None);
    let expires_at = optional_i64(&map, "expires_at").unwrap_or(None);
    let max_devices = map.get("max_devices").and_then(Value::as_i64).unwrap_or(3);
    let rekey = map.get("rekey").and_then(Value::as_bool).unwrap_or(false);
    let (key_id, token) = state.auth.sync_external_user(
        central_id,
        name,
        enabled,
        quota_bytes,
        expires_at,
        max_devices,
        rekey,
    )?;
    Ok((200, json!({"ok": true, "key_id": key_id, "token": token})))
}
