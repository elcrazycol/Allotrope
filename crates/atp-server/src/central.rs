//! Central multi-server control plane: users, remote servers, token fan-out,
//! global quota enforcement via effective per-server quotas and usage polling.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use atp_profile::{AuthProfile, Profile, ServerProfile};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::users::AuthService;

const SYNC_INTERVAL_SECS: u64 = 10;
const UNLIMITED_SENTINEL: i64 = -1;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for c in cols {
        if c? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone, Debug, Serialize)]
pub struct CentralServer {
    pub id: i64,
    pub name: String,
    pub host: String,
    pub base_url: Option<String>,
    pub kind: String,
    pub is_local: bool,
    pub online: bool,
    pub last_seen: Option<i64>,
    pub last_error: Option<String>,
    pub agent_version: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ServerUsageView {
    pub server_id: i64,
    pub server_name: String,
    pub used_bytes: i64,
    pub active_leases: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CentralDeviceView {
    pub lease_id: String,
    pub server_id: i64,
    pub server_name: String,
    pub device: Option<String>,
    pub ip: String,
    pub carrier: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CentralUserView {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub quota_bytes: Option<i64>,
    pub used_bytes: i64,
    pub expires_at: Option<i64>,
    pub max_devices: i64,
    pub created_at: i64,
    pub active_leases: i64,
    pub full_key: Option<String>,
    pub subscription_url: Option<String>,
    pub server_usage: Vec<ServerUsageView>,
    pub devices: Vec<CentralDeviceView>,
}

struct StoredUser {
    id: i64,
    name: String,
    enabled: bool,
    quota_bytes: Option<i64>,
    expires_at: Option<i64>,
    max_devices: i64,
    created_at: i64,
    sub_token: String,
}

struct StoredServer {
    id: i64,
    name: String,
    host: String,
    base_url: Option<String>,
    agent_token: Option<String>,
    kind: String,
    profile: ServerProfile,
}

struct SyncLease {
    lease_id: String,
    device: Option<String>,
    ip: String,
    carrier: String,
    created_at: i64,
    updated_at: i64,
}

struct SyncUser {
    central_id: String,
    used_bytes: i64,
    active_leases: i64,
    leases: Vec<SyncLease>,
}

pub struct CentralStore {
    db_path: PathBuf,
    db: Mutex<Connection>,
    auth: Arc<AuthService>,
    sub_base_url: String,
}

impl CentralStore {
    pub fn new(
        db_path: &Path,
        auth: Arc<AuthService>,
        template: Profile,
        sub_base_url: Option<String>,
    ) -> Result<Arc<Self>> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("cannot create directory for {}", db_path.display()))?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("cannot open central DB {}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS central_users (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               name TEXT NOT NULL,
               enabled INTEGER NOT NULL DEFAULT 1,
               quota_bytes INTEGER,
               expires_at INTEGER,
               max_devices INTEGER NOT NULL DEFAULT 3,
               created_at INTEGER NOT NULL,
               sub_token TEXT
             );
             CREATE TABLE IF NOT EXISTS central_servers (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               name TEXT NOT NULL,
               host TEXT NOT NULL,
               base_url TEXT,
               agent_token TEXT,
               kind TEXT NOT NULL DEFAULT 'remote',
               profile_json TEXT NOT NULL,
               last_seen INTEGER,
               last_error TEXT,
               agent_version TEXT,
               created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS central_user_keys (
               central_user_id INTEGER NOT NULL,
               server_id INTEGER NOT NULL,
               key_id TEXT NOT NULL,
               token TEXT NOT NULL,
               pushed_quota INTEGER NOT NULL DEFAULT -1,
               PRIMARY KEY (central_user_id, server_id)
             );
             CREATE TABLE IF NOT EXISTS central_usage (
               central_user_id INTEGER NOT NULL,
               server_id INTEGER NOT NULL,
               used_bytes INTEGER NOT NULL DEFAULT 0,
               active_leases INTEGER NOT NULL DEFAULT 0,
               updated_at INTEGER,
               PRIMARY KEY (central_user_id, server_id)
             );
             CREATE TABLE IF NOT EXISTS central_leases (
               server_id INTEGER NOT NULL,
               lease_id TEXT NOT NULL,
               central_user_id INTEGER NOT NULL,
               device TEXT,
               ip TEXT NOT NULL,
               carrier TEXT NOT NULL,
               created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL,
               PRIMARY KEY (server_id, lease_id)
             );",
        )?;
        if !has_column(&conn, "central_users", "sub_token")? {
            conn.execute("ALTER TABLE central_users ADD COLUMN sub_token TEXT", [])?;
        }
        if !has_column(&conn, "central_servers", "agent_version")? {
            conn.execute(
                "ALTER TABLE central_servers ADD COLUMN agent_version TEXT",
                [],
            )?;
        }
        {
            let mut stmt = conn.prepare(
                "SELECT id FROM central_users WHERE sub_token IS NULL OR sub_token = ''",
            )?;
            let ids: Vec<i64> = stmt
                .query_map([], |r| r.get(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            for id in ids {
                conn.execute(
                    "UPDATE central_users SET sub_token = ?1 WHERE id = ?2",
                    params![random_hex(24), id],
                )?;
            }
        }
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_central_users_sub_token ON central_users(sub_token) WHERE sub_token IS NOT NULL",
            [],
        )?;
        let local_profile = sanitize_profile(
            template
                .servers
                .first()
                .cloned()
                .ok_or_else(|| anyhow!("template profile has no servers"))?,
        );
        let has_local: i64 = conn.query_row(
            "SELECT COUNT(*) FROM central_servers WHERE kind = 'local'",
            [],
            |r| r.get(0),
        )?;
        if has_local == 0 {
            conn.execute(
                "INSERT INTO central_servers(name, host, base_url, agent_token, kind, profile_json, created_at) VALUES (?1, ?2, NULL, NULL, 'local', ?3, ?4)",
                params![
                    local_profile.name,
                    local_profile.host,
                    serde_json::to_string(&local_profile)?,
                    now_unix()
                ],
            )?;
        }
        let default_base = if local_profile.port == 443 {
            format!("https://{}", local_profile.host)
        } else {
            format!("https://{}:{}", local_profile.host, local_profile.port)
        };
        let sub_base_url = sub_base_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or(default_base);
        Ok(Arc::new(Self {
            db_path: db_path.to_path_buf(),
            db: Mutex::new(conn),
            auth,
            sub_base_url,
        }))
    }

    /// Path of the central SQLite database.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn lock_db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn servers(&self) -> Result<Vec<StoredServer>> {
        let conn = self.lock_db();
        let mut stmt = conn.prepare(
            "SELECT id, name, host, base_url, agent_token, kind, profile_json FROM central_servers ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, host, base_url, agent_token, kind, profile_json) = row?;
            let profile: ServerProfile = serde_json::from_str(&profile_json)
                .with_context(|| format!("bad profile_json for server {name}"))?;
            out.push(StoredServer {
                id,
                name,
                host,
                base_url,
                agent_token,
                kind,
                profile,
            });
        }
        Ok(out)
    }

    fn users(&self) -> Result<Vec<StoredUser>> {
        let conn = self.lock_db();
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, quota_bytes, expires_at, max_devices, created_at, sub_token FROM central_users ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(StoredUser {
                id: r.get(0)?,
                name: r.get(1)?,
                enabled: r.get::<_, i64>(2)? != 0,
                quota_bytes: r.get(3)?,
                expires_at: r.get(4)?,
                max_devices: r.get(5)?,
                created_at: r.get(6)?,
                sub_token: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn user(&self, user_id: i64) -> Result<StoredUser> {
        self.users()?
            .into_iter()
            .find(|u| u.id == user_id)
            .ok_or_else(|| anyhow!("user not found"))
    }

    fn build_key_with_conn(&self, conn: &Connection, user: &StoredUser) -> Result<Option<String>> {
        let servers = {
            let mut stmt = conn.prepare(
                "SELECT id, name, host, base_url, agent_token, kind, profile_json FROM central_servers ORDER BY id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, name, host, base_url, agent_token, kind, profile_json) = row?;
                let profile: ServerProfile = serde_json::from_str(&profile_json)
                    .with_context(|| format!("bad profile_json for server {name}"))?;
                out.push(StoredServer {
                    id,
                    name,
                    host,
                    base_url,
                    agent_token,
                    kind,
                    profile,
                });
            }
            out
        };
        if servers.is_empty() {
            return Ok(None);
        }
        let mut entries = Vec::new();
        for server in &servers {
            let token: Option<String> = conn
                .query_row(
                    "SELECT token FROM central_user_keys WHERE central_user_id = ?1 AND server_id = ?2",
                    params![user.id, server.id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(token) = token else {
                continue;
            };
            let key_id: String = conn
                .query_row(
                    "SELECT key_id FROM central_user_keys WHERE central_user_id = ?1 AND server_id = ?2",
                    params![user.id, server.id],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or_default();
            let mut profile = sanitize_profile(server.profile.clone());
            profile.name = server.name.clone();
            profile.auth = Some(AuthProfile {
                token: Some(token),
                user: Some(user.name.clone()),
                device_id: None,
                key_id: Some(key_id),
                quota_bytes: user.quota_bytes.map(|v| v.max(0) as u64),
                expires_at: user.expires_at.map(|v| v.max(0) as u64),
                max_devices: Some(user.max_devices.max(1).min(u16::MAX as i64) as u16),
            });
            entries.push(profile);
        }
        if entries.is_empty() {
            return Ok(None);
        }
        let base_name = entries
            .first()
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "Allotrope".to_string());
        let profile = Profile {
            v: atp_profile::PROFILE_VERSION,
            name: format!("{base_name} · {}", user.name),
            servers: entries,
        }
        .normalize();
        Ok(Some(profile.encode()?))
    }

    pub fn state(&self) -> Result<Value> {
        let servers = self.servers()?;
        let users = self.users()?;
        let conn = self.lock_db();
        let now = now_unix();
        let mut server_views = Vec::new();
        for s in &servers {
            let (last_seen, last_error, agent_version, profile): (
                Option<i64>,
                Option<String>,
                Option<String>,
                String,
            ) = conn
                .query_row(
                    "SELECT last_seen, last_error, agent_version, profile_json FROM central_servers WHERE id = ?1",
                    params![s.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?
                .unwrap_or((None, None, None, String::new()));
            let profile: ServerProfile =
                serde_json::from_str(&profile).unwrap_or_else(|_| s.profile.clone());
            let online = if s.kind == "local" {
                true
            } else {
                last_error.is_none()
                    && last_seen.is_some_and(|t| now - t <= (SYNC_INTERVAL_SECS as i64 * 3 + 15))
            };
            server_views.push(CentralServer {
                id: s.id,
                name: s.name.clone(),
                host: profile.host,
                base_url: s.base_url.clone(),
                kind: s.kind.clone(),
                is_local: s.kind == "local",
                online,
                last_seen,
                last_error,
                agent_version,
            });
        }
        let mut user_views = Vec::new();
        for u in &users {
            let mut total_used = 0i64;
            let mut total_leases = 0i64;
            let mut server_usage = Vec::new();
            for s in &servers {
                let (used, leases): (i64, i64) = conn
                    .query_row(
                        "SELECT used_bytes, active_leases FROM central_usage WHERE central_user_id = ?1 AND server_id = ?2",
                        params![u.id, s.id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?
                    .unwrap_or((0, 0));
                total_used += used;
                total_leases += leases;
                server_usage.push(ServerUsageView {
                    server_id: s.id,
                    server_name: s.name.clone(),
                    used_bytes: used,
                    active_leases: leases,
                });
            }
            let mut dstmt = conn.prepare(
                "SELECT l.lease_id, l.server_id, COALESCE(s.name, 'server'), l.device, l.ip, l.carrier, l.created_at, l.updated_at
                 FROM central_leases l LEFT JOIN central_servers s ON s.id = l.server_id
                 WHERE l.central_user_id = ?1 ORDER BY l.updated_at DESC",
            )?;
            let devices: Vec<CentralDeviceView> = dstmt
                .query_map(params![u.id], |r| {
                    Ok(CentralDeviceView {
                        lease_id: r.get(0)?,
                        server_id: r.get(1)?,
                        server_name: r.get(2)?,
                        device: r.get(3)?,
                        ip: r.get(4)?,
                        carrier: r.get(5)?,
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let subscription_url = if u.sub_token.is_empty() {
                None
            } else {
                Some(format!(
                    "{}/sub/{}",
                    self.sub_base_url.trim_end_matches('/'),
                    u.sub_token
                ))
            };
            user_views.push(CentralUserView {
                id: u.id,
                name: u.name.clone(),
                enabled: u.enabled,
                quota_bytes: u.quota_bytes,
                used_bytes: total_used,
                expires_at: u.expires_at,
                max_devices: u.max_devices,
                created_at: u.created_at,
                active_leases: total_leases,
                full_key: self.build_key_with_conn(&conn, u)?,
                subscription_url,
                server_usage,
                devices,
            });
        }
        Ok(json!({
            "ok": true,
            "central": true,
            "server": {
                "name": servers.first().map(|s| s.name.clone()).unwrap_or_else(|| "Allotrope".into()),
                "host": servers.first().map(|s| s.host.clone()).unwrap_or_default(),
            },
            "servers": server_views,
            "users": user_views,
        }))
    }

    async fn server_upsert(
        &self,
        server: &StoredServer,
        user: &StoredUser,
        effective_quota: Option<i64>,
        rekey: bool,
    ) -> Result<(String, String)> {
        if server.kind == "local" {
            return self.auth.sync_external_user(
                &user.id.to_string(),
                &user.name,
                user.enabled,
                effective_quota,
                user.expires_at,
                user.max_devices,
                rekey,
            );
        }
        let body = json!({
            "central_id": user.id.to_string(),
            "name": user.name,
            "enabled": user.enabled,
            "quota_bytes": effective_quota,
            "expires_at": user.expires_at,
            "max_devices": user.max_devices,
            "rekey": rekey,
        });
        let resp = agent_request(
            server.base_url.as_deref().unwrap_or(""),
            "POST",
            "/agent/users/upsert",
            server.agent_token.as_deref().unwrap_or(""),
            Some(&body),
        )
        .await?;
        let key_id = resp
            .get("key_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("agent returned no key_id"))?
            .to_string();
        let token = resp
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("agent returned no token"))?
            .to_string();
        Ok((key_id, token))
    }

    async fn sync_user_all_servers(
        &self,
        user: &StoredUser,
        rekey: bool,
        effective_quota_override: Option<Option<i64>>,
    ) -> Vec<String> {
        let servers = match self.servers() {
            Ok(s) => s,
            Err(e) => return vec![format!("{e:#}")],
        };
        let mut errors = Vec::new();
        for server in &servers {
            let quota = effective_quota_override.unwrap_or(user.quota_bytes);
            match self.server_upsert(server, user, quota, rekey).await {
                Ok((key_id, token)) => {
                    let conn = self.lock_db();
                    let _ = conn.execute(
                        "INSERT INTO central_user_keys(central_user_id, server_id, key_id, token, pushed_quota)
                         VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(central_user_id, server_id) DO UPDATE SET key_id = excluded.key_id, token = excluded.token, pushed_quota = excluded.pushed_quota",
                        params![
                            user.id,
                            server.id,
                            key_id,
                            token,
                            quota.unwrap_or(UNLIMITED_SENTINEL)
                        ],
                    );
                }
                Err(e) => errors.push(format!("{}: {e:#}", server.name)),
            }
        }
        errors
    }

    pub async fn create_user(
        &self,
        name: &str,
        quota_bytes: Option<i64>,
        expires_at: Option<i64>,
        max_devices: i64,
    ) -> Result<(Value, Vec<String>)> {
        let name = name.trim();
        if name.is_empty() {
            bail!("user name is empty");
        }
        if max_devices < 1 {
            bail!("max_devices must be >= 1");
        }
        let sub_token = random_hex(24);
        let user_id = {
            let conn = self.lock_db();
            conn.execute(
                "INSERT INTO central_users(name, enabled, quota_bytes, expires_at, max_devices, created_at, sub_token) VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6)",
                params![name, quota_bytes, expires_at, max_devices, now_unix(), sub_token],
            )?;
            conn.last_insert_rowid()
        };
        let user = self.user(user_id)?;
        let errors = self.sync_user_all_servers(&user, false, None).await;
        let state = self.state()?;
        let user_view = state["users"]
            .as_array()
            .and_then(|arr| arr.iter().find(|u| u["id"] == user_id))
            .cloned()
            .unwrap_or(Value::Null);
        Ok((
            json!({"ok": true, "user": user_view, "errors": errors}),
            errors,
        ))
    }

    pub async fn update_user(
        &self,
        user_id: i64,
        name: Option<&str>,
        enabled: Option<bool>,
        quota_bytes: Option<Option<i64>>,
        expires_at: Option<Option<i64>>,
        max_devices: Option<i64>,
    ) -> Result<Value> {
        let _ = self.user(user_id)?;
        {
            let conn = self.lock_db();
            if let Some(n) = name {
                let n = n.trim();
                if n.is_empty() {
                    bail!("user name is empty");
                }
                conn.execute(
                    "UPDATE central_users SET name = ?1 WHERE id = ?2",
                    params![n, user_id],
                )?;
            }
            if let Some(e) = enabled {
                conn.execute(
                    "UPDATE central_users SET enabled = ?1 WHERE id = ?2",
                    params![if e { 1 } else { 0 }, user_id],
                )?;
            }
            if let Some(q) = quota_bytes {
                conn.execute(
                    "UPDATE central_users SET quota_bytes = ?1 WHERE id = ?2",
                    params![q, user_id],
                )?;
            }
            if let Some(e) = expires_at {
                conn.execute(
                    "UPDATE central_users SET expires_at = ?1 WHERE id = ?2",
                    params![e, user_id],
                )?;
            }
            if let Some(m) = max_devices {
                if m < 1 {
                    bail!("max_devices must be >= 1");
                }
                conn.execute(
                    "UPDATE central_users SET max_devices = ?1 WHERE id = ?2",
                    params![m, user_id],
                )?;
            }
        }
        let user = self.user(user_id)?;
        // Push new enabled/expiry/max_devices; effective quotas are recalculated
        // by the background sync loop (starting from the total quota).
        let errors = self.sync_user_all_servers(&user, false, None).await;
        Ok(json!({"ok": true, "errors": errors}))
    }

    pub async fn rekey_user(&self, user_id: i64) -> Result<Value> {
        let _ = self.user(user_id)?;
        {
            let conn = self.lock_db();
            conn.execute(
                "UPDATE central_users SET sub_token = ?1 WHERE id = ?2",
                params![random_hex(24), user_id],
            )?;
            conn.execute(
                "DELETE FROM central_leases WHERE central_user_id = ?1",
                params![user_id],
            )?;
        }
        let user = self.user(user_id)?;
        let errors = self.sync_user_all_servers(&user, true, None).await;
        Ok(json!({"ok": true, "errors": errors}))
    }

    pub async fn kick_user(&self, user_id: i64) -> Result<Value> {
        let user = self.user(user_id)?;
        let servers = self.servers()?;
        let mut errors = Vec::new();
        for s in &servers {
            if s.kind == "local" {
                let _ = self.auth.kick_external(&user.id.to_string());
            } else {
                let body = json!({"central_id": user.id.to_string()});
                if let Err(e) = agent_request(
                    s.base_url.as_deref().unwrap_or(""),
                    "POST",
                    "/agent/users/kick",
                    s.agent_token.as_deref().unwrap_or(""),
                    Some(&body),
                )
                .await
                {
                    errors.push(format!("{}: {e:#}", s.name));
                }
            }
        }
        Ok(json!({"ok": true, "errors": errors}))
    }

    pub async fn reset_usage(&self, user_id: i64) -> Result<Value> {
        let user = self.user(user_id)?;
        let servers = self.servers()?;
        let mut errors = Vec::new();
        for s in &servers {
            if s.kind == "local" {
                let _ = self.auth.reset_usage_external(&user.id.to_string());
            } else {
                let body = json!({"central_id": user.id.to_string()});
                if let Err(e) = agent_request(
                    s.base_url.as_deref().unwrap_or(""),
                    "POST",
                    "/agent/users/reset-usage",
                    s.agent_token.as_deref().unwrap_or(""),
                    Some(&body),
                )
                .await
                {
                    errors.push(format!("{}: {e:#}", s.name));
                }
            }
            let conn = self.lock_db();
            let _ = conn.execute(
                "UPDATE central_usage SET used_bytes = 0 WHERE central_user_id = ?1 AND server_id = ?2",
                params![user_id, s.id],
            );
        }
        Ok(json!({"ok": true, "errors": errors}))
    }

    pub async fn delete_user(&self, user_id: i64) -> Result<Value> {
        let user = self.user(user_id)?;
        let servers = self.servers()?;
        let mut errors = Vec::new();
        for s in &servers {
            if s.kind == "local" {
                let _ = self.auth.delete_external(&user.id.to_string());
            } else {
                let body = json!({"central_id": user.id.to_string()});
                if let Err(e) = agent_request(
                    s.base_url.as_deref().unwrap_or(""),
                    "POST",
                    "/agent/users/delete",
                    s.agent_token.as_deref().unwrap_or(""),
                    Some(&body),
                )
                .await
                {
                    errors.push(format!("{}: {e:#}", s.name));
                }
            }
        }
        let conn = self.lock_db();
        conn.execute(
            "DELETE FROM central_user_keys WHERE central_user_id = ?1",
            params![user_id],
        )?;
        conn.execute(
            "DELETE FROM central_usage WHERE central_user_id = ?1",
            params![user_id],
        )?;
        conn.execute(
            "DELETE FROM central_leases WHERE central_user_id = ?1",
            params![user_id],
        )?;
        conn.execute("DELETE FROM central_users WHERE id = ?1", params![user_id])?;
        Ok(json!({"ok": true, "errors": errors}))
    }

    pub async fn add_server(
        &self,
        base_url: &str,
        agent_token: &str,
        name_override: Option<&str>,
    ) -> Result<Value> {
        let base_url = base_url.trim().trim_end_matches('/').to_string();
        if !(base_url.starts_with("https://") || base_url.starts_with("http://")) {
            bail!("base_url must start with https:// (or http:// for local tests)");
        }
        let info = agent_request(&base_url, "GET", "/agent/info", agent_token, None).await?;
        let mut server: ServerProfile = serde_json::from_value(
            info.get("server")
                .cloned()
                .ok_or_else(|| anyhow!("agent returned no server profile"))?,
        )
        .context("agent returned an invalid server profile")?;
        server = sanitize_profile(server);
        let name = name_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| server.name.clone());
        server.name = name.clone();
        let host = server.host.clone();
        // Refuse duplicate host+port+pubkey.
        {
            for existing in self.servers()? {
                if existing.profile.host.eq_ignore_ascii_case(&server.host)
                    && existing.profile.port == server.port
                    && existing.profile.pubkey.eq_ignore_ascii_case(&server.pubkey)
                {
                    bail!("server {}:{} is already added", server.host, server.port);
                }
            }
            let conn = self.lock_db();
            let agent_version = info
                .get("version")
                .and_then(Value::as_str)
                .or_else(|| info.get("agent_version").and_then(Value::as_str));
            conn.execute(
                "INSERT INTO central_servers(name, host, base_url, agent_token, kind, profile_json, last_seen, last_error, agent_version, created_at) VALUES (?1, ?2, ?3, ?4, 'remote', ?5, ?6, NULL, ?7, ?8)",
                params![
                    name,
                    host,
                    base_url,
                    agent_token,
                    serde_json::to_string(&server)?,
                    now_unix(),
                    agent_version,
                    now_unix()
                ],
            )?;
        }
        // Push all existing central users to the new server.
        let users = self.users()?;
        let servers = self.servers()?;
        if let Some(new_server) = servers
            .iter()
            .find(|s| s.host == host && s.kind == "remote")
        {
            for user in &users {
                let _ = self
                    .server_upsert(new_server, user, user.quota_bytes, false)
                    .await
                    .map(|(key_id, token)| {
                        let conn = self.lock_db();
                        let _ = conn.execute(
                            "INSERT INTO central_user_keys(central_user_id, server_id, key_id, token, pushed_quota)
                             VALUES (?1, ?2, ?3, ?4, ?5)
                             ON CONFLICT(central_user_id, server_id) DO UPDATE SET key_id = excluded.key_id, token = excluded.token, pushed_quota = excluded.pushed_quota",
                            params![
                                user.id,
                                new_server.id,
                                key_id,
                                token,
                                user.quota_bytes.unwrap_or(UNLIMITED_SENTINEL)
                            ],
                        );
                    });
            }
        }
        Ok(json!({"ok": true}))
    }

    pub fn remove_server(&self, server_id: i64) -> Result<Value> {
        let conn = self.lock_db();
        let kind: Option<String> = conn
            .query_row(
                "SELECT kind FROM central_servers WHERE id = ?1",
                params![server_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(kind) = kind else {
            bail!("server not found");
        };
        if kind == "local" {
            bail!("cannot remove the local server");
        }
        conn.execute(
            "DELETE FROM central_user_keys WHERE server_id = ?1",
            params![server_id],
        )?;
        conn.execute(
            "DELETE FROM central_usage WHERE server_id = ?1",
            params![server_id],
        )?;
        conn.execute(
            "DELETE FROM central_leases WHERE server_id = ?1",
            params![server_id],
        )?;
        conn.execute(
            "DELETE FROM central_servers WHERE id = ?1",
            params![server_id],
        )?;
        Ok(json!({"ok": true}))
    }

    pub fn rename_server(&self, server_id: i64, name: &str) -> Result<Value> {
        let name = name.trim();
        if name.is_empty() {
            bail!("server name is empty");
        }
        let conn = self.lock_db();
        let profile_json: Option<String> = conn
            .query_row(
                "SELECT profile_json FROM central_servers WHERE id = ?1",
                params![server_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(profile_json) = profile_json else {
            bail!("server not found");
        };
        let profile_json = match serde_json::from_str::<ServerProfile>(&profile_json) {
            Ok(mut profile) => {
                profile.name = name.to_string();
                serde_json::to_string(&profile)?
            }
            Err(_) => profile_json,
        };
        conn.execute(
            "UPDATE central_servers SET name = ?1, profile_json = ?2 WHERE id = ?3",
            params![name, profile_json, server_id],
        )?;
        Ok(json!({"ok": true}))
    }

    pub async fn kick_device(&self, user_id: i64, lease_id: &str) -> Result<Value> {
        let _ = self.user(user_id)?;
        let lease_id = lease_id.trim();
        if lease_id.is_empty() {
            bail!("lease id is empty");
        }
        let server_id: Option<i64> = {
            let conn = self.lock_db();
            conn.query_row(
                "SELECT server_id FROM central_leases WHERE central_user_id = ?1 AND lease_id = ?2",
                params![user_id, lease_id],
                |r| r.get(0),
            )
            .optional()?
        };
        let Some(server_id) = server_id else {
            bail!("device not found");
        };
        let servers = self.servers()?;
        let Some(server) = servers.iter().find(|s| s.id == server_id) else {
            bail!("server not found");
        };
        let mut errors = Vec::new();
        if server.kind == "local" {
            if let Err(e) = self.auth.kick_lease_any(lease_id) {
                errors.push(format!("{}: {e:#}", server.name));
            }
        } else {
            let body = json!({"lease_id": lease_id});
            if let Err(e) = agent_request(
                server.base_url.as_deref().unwrap_or(""),
                "POST",
                "/agent/leases/kick",
                server.agent_token.as_deref().unwrap_or(""),
                Some(&body),
            )
            .await
            {
                errors.push(format!("{}: {e:#}", server.name));
            }
        }
        let conn = self.lock_db();
        let _ = conn.execute(
            "DELETE FROM central_leases WHERE central_user_id = ?1 AND lease_id = ?2",
            params![user_id, lease_id],
        );
        Ok(json!({"ok": true, "errors": errors}))
    }

    /// Build the live subscription payload for a secret subscription token.
    pub fn subscription_payload(&self, token: &str) -> Result<Option<Value>> {
        let token = token.trim();
        if token.is_empty() {
            return Ok(None);
        }
        let user_id: Option<i64> = {
            let conn = self.lock_db();
            conn.query_row(
                "SELECT id FROM central_users WHERE sub_token = ?1",
                params![token],
                |r| r.get(0),
            )
            .optional()?
        };
        let Some(user_id) = user_id else {
            return Ok(None);
        };
        let user = self.user(user_id)?;
        let servers = self.servers()?;
        let now = now_unix();
        let (used_total, leases_total): (i64, i64) = {
            let conn = self.lock_db();
            conn.query_row(
                "SELECT COALESCE(SUM(used_bytes), 0), COALESCE(SUM(active_leases), 0) FROM central_usage WHERE central_user_id = ?1",
                params![user.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
        };
        let key = {
            let conn = self.lock_db();
            self.build_key_with_conn(&conn, &user)?
        };
        let mut server_views = Vec::new();
        {
            let conn = self.lock_db();
            for s in &servers {
                let (last_seen, last_error): (Option<i64>, Option<String>) = conn
                    .query_row(
                        "SELECT last_seen, last_error FROM central_servers WHERE id = ?1",
                        params![s.id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?
                    .unwrap_or((None, None));
                let online = if s.kind == "local" {
                    true
                } else {
                    last_error.is_none()
                        && last_seen
                            .is_some_and(|t| now - t <= (SYNC_INTERVAL_SECS as i64 * 3 + 15))
                };
                let (used, leases): (i64, i64) = conn
                    .query_row(
                        "SELECT used_bytes, active_leases FROM central_usage WHERE central_user_id = ?1 AND server_id = ?2",
                        params![user.id, s.id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?
                    .unwrap_or((0, 0));
                server_views.push(json!({
                    "name": s.name,
                    "host": s.host,
                    "online": online,
                    "used_bytes": used,
                    "active_leases": leases,
                }));
            }
        }
        let status = if !user.enabled {
            "disabled"
        } else if user.expires_at.is_some_and(|e| e > 0 && e <= now) {
            "expired"
        } else if user.quota_bytes.is_some_and(|q| q >= 0 && used_total >= q) {
            "quota_exceeded"
        } else if key.is_none() {
            "unavailable"
        } else {
            "active"
        };
        Ok(Some(json!({
            "ok": true,
            "v": 1,
            "issued_at": now,
            "key": key,
            "status": status,
            "user": {
                "name": user.name,
                "enabled": user.enabled,
                "quota_bytes": user.quota_bytes,
                "used_bytes": used_total,
                "expires_at": user.expires_at,
                "max_devices": user.max_devices,
                "active_leases": leases_total,
            },
            "servers": server_views,
        })))
    }

    /// One synchronous pass: poll usage from every server and adjust effective
    /// local quotas so a user's total traffic across servers cannot exceed the
    /// global quota (with a small sync overshoot window).
    pub async fn sync_once(&self) {
        let servers = match self.servers() {
            Ok(s) => s,
            Err(_) => return,
        };
        let now = now_unix();
        for server in &servers {
            let result: Result<Vec<SyncUser>> = if server.kind == "local" {
                let usage = self.auth.external_usage().map_err(|e| anyhow!("{e:#}"));
                let leases = self.auth.external_leases().map_err(|e| anyhow!("{e:#}"));
                match (usage, leases) {
                    (Ok(usage), Ok(leases)) => {
                        let mut by_user: std::collections::HashMap<String, Vec<SyncLease>> =
                            std::collections::HashMap::new();
                        for (cid, lease) in leases {
                            by_user.entry(cid).or_default().push(SyncLease {
                                lease_id: lease.lease_id,
                                device: lease.device,
                                ip: lease.ip,
                                carrier: lease.carrier,
                                created_at: lease.created_at,
                                updated_at: lease.updated_at,
                            });
                        }
                        Ok(usage
                            .into_iter()
                            .map(|(cid, used, active)| {
                                let leases = by_user.remove(&cid).unwrap_or_default();
                                SyncUser {
                                    central_id: cid,
                                    used_bytes: used,
                                    active_leases: active,
                                    leases,
                                }
                            })
                            .collect())
                    }
                    (Err(e), _) | (_, Err(e)) => Err(e),
                }
            } else {
                let response = agent_request(
                    server.base_url.as_deref().unwrap_or(""),
                    "GET",
                    "/agent/usage",
                    server.agent_token.as_deref().unwrap_or(""),
                    None,
                )
                .await;
                match response {
                    Ok(v) => {
                        let mut out = Vec::new();
                        if let Some(arr) = v.get("users").and_then(Value::as_array) {
                            for item in arr {
                                let cid = item
                                    .get("central_id")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_string();
                                if cid.is_empty() {
                                    continue;
                                }
                                let used =
                                    item.get("used_bytes").and_then(Value::as_i64).unwrap_or(0);
                                let active = item
                                    .get("active_leases")
                                    .and_then(Value::as_i64)
                                    .unwrap_or(0);
                                let mut leases = Vec::new();
                                if let Some(arr) = item.get("leases").and_then(Value::as_array) {
                                    for lease in arr {
                                        let Some(lease_id) =
                                            lease.get("lease_id").and_then(Value::as_str)
                                        else {
                                            continue;
                                        };
                                        leases.push(SyncLease {
                                            lease_id: lease_id.to_string(),
                                            device: lease
                                                .get("device")
                                                .and_then(Value::as_str)
                                                .map(str::to_string),
                                            ip: lease
                                                .get("ip")
                                                .and_then(Value::as_str)
                                                .unwrap_or_default()
                                                .to_string(),
                                            carrier: lease
                                                .get("carrier")
                                                .and_then(Value::as_str)
                                                .unwrap_or_default()
                                                .to_string(),
                                            created_at: lease
                                                .get("created_at")
                                                .and_then(Value::as_i64)
                                                .unwrap_or(0),
                                            updated_at: lease
                                                .get("updated_at")
                                                .and_then(Value::as_i64)
                                                .unwrap_or(0),
                                        });
                                    }
                                }
                                out.push(SyncUser {
                                    central_id: cid,
                                    used_bytes: used,
                                    active_leases: active,
                                    leases,
                                });
                            }
                        }
                        Ok(out)
                    }
                    Err(e) => Err(e),
                }
            };
            match result {
                Ok(items) => {
                    let conn = self.lock_db();
                    // Reset snapshots for this server so deleted agent users/leases drop out.
                    let _ = conn.execute(
                        "UPDATE central_usage SET used_bytes = 0, active_leases = 0, updated_at = ?1 WHERE server_id = ?2",
                        params![now, server.id],
                    );
                    let _ = conn.execute(
                        "DELETE FROM central_leases WHERE server_id = ?1",
                        params![server.id],
                    );
                    for item in items {
                        let Ok(uid) = item.central_id.parse::<i64>() else {
                            continue;
                        };
                        let _ = conn.execute(
                            "INSERT INTO central_usage(central_user_id, server_id, used_bytes, active_leases, updated_at)
                             VALUES (?1, ?2, ?3, ?4, ?5)
                             ON CONFLICT(central_user_id, server_id) DO UPDATE SET used_bytes = excluded.used_bytes, active_leases = excluded.active_leases, updated_at = excluded.updated_at",
                            params![uid, server.id, item.used_bytes, item.active_leases, now],
                        );
                        for lease in item.leases {
                            let _ = conn.execute(
                                "INSERT OR REPLACE INTO central_leases(server_id, lease_id, central_user_id, device, ip, carrier, created_at, updated_at)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                                params![
                                    server.id,
                                    lease.lease_id,
                                    uid,
                                    lease.device,
                                    lease.ip,
                                    lease.carrier,
                                    lease.created_at,
                                    lease.updated_at
                                ],
                            );
                        }
                    }
                    let _ = conn.execute(
                        "UPDATE central_servers SET last_seen = ?1, last_error = NULL WHERE id = ?2",
                        params![now, server.id],
                    );
                }
                Err(e) => {
                    let conn = self.lock_db();
                    let _ = conn.execute(
                        "UPDATE central_servers SET last_error = ?1 WHERE id = ?2",
                        params![format!("{e:#}"), server.id],
                    );
                }
            }
        }

        // Recalculate effective local quotas from aggregate usage.
        let users = self.users().unwrap_or_default();
        for user in &users {
            let total_used: i64 = {
                let conn = self.lock_db();
                conn.query_row(
                    "SELECT COALESCE(SUM(used_bytes), 0) FROM central_usage WHERE central_user_id = ?1",
                    params![user.id],
                    |r| r.get(0),
                )
                .unwrap_or(0)
            };
            for server in &servers {
                let (server_used, pushed): (i64, i64) = {
                    let conn = self.lock_db();
                    let used: i64 = conn
                        .query_row(
                            "SELECT used_bytes FROM central_usage WHERE central_user_id = ?1 AND server_id = ?2",
                            params![user.id, server.id],
                            |r| r.get(0),
                        )
                        .optional()
                        .ok()
                        .flatten()
                        .unwrap_or(0);
                    let pushed: i64 = conn
                        .query_row(
                            "SELECT pushed_quota FROM central_user_keys WHERE central_user_id = ?1 AND server_id = ?2",
                            params![user.id, server.id],
                            |r| r.get(0),
                        )
                        .optional()
                        .ok()
                        .flatten()
                        .unwrap_or(UNLIMITED_SENTINEL);
                    (used, pushed)
                };
                let desired = user.quota_bytes.map(|q| {
                    let others = total_used.saturating_sub(server_used);
                    (q - others).max(0)
                });
                let desired_sentinel = desired.unwrap_or(UNLIMITED_SENTINEL);
                let updated = if desired_sentinel != pushed {
                    self.server_upsert(server, user, desired, false)
                        .await
                        .is_ok()
                } else {
                    false
                };
                if updated {
                    let conn = self.lock_db();
                    let _ = conn.execute(
                        "UPDATE central_user_keys SET pushed_quota = ?1 WHERE central_user_id = ?2 AND server_id = ?3",
                        params![desired_sentinel, user.id, server.id],
                    );
                }
            }
        }
    }

    pub fn spawn_sync_loop(self: &Arc<Self>) {
        let store = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                store.sync_once().await;
                tokio::time::sleep(Duration::from_secs(SYNC_INTERVAL_SECS)).await;
            }
        });
    }
}

fn sanitize_profile(mut server: ServerProfile) -> ServerProfile {
    server.auth = None;
    server
}

/// Minimal HTTP(S) JSON client for talking to remote agents.
#[allow(deprecated)]
pub async fn agent_request(
    base_url: &str,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&Value>,
) -> Result<Value> {
    crate::panel::ensure_tls_provider();
    let url = base_url.trim_end_matches('/');
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| anyhow!("invalid server URL"))?;
    let (host_port, base_path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{}", p.trim_matches('/'))),
        None => (rest, String::new()),
    };
    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
        (
            h.to_string(),
            p.parse::<u16>().context("invalid port in URL")?,
        )
    } else if scheme == "https" {
        (host_port.to_string(), 443)
    } else {
        (host_port.to_string(), 80)
    };
    let body_bytes = body
        .map(|b| serde_json::to_vec(b).unwrap_or_default())
        .unwrap_or_default();
    let request = format!(
        "{method} {base_path}{path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    );
    let exchange = async {
        let tcp = tokio::time::timeout(
            Duration::from_secs(8),
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| anyhow!("connect timeout"))?
        .with_context(|| format!("cannot connect to {host}:{port}"))?;
        let mut stream: Box<dyn AsyncStream> = if scheme == "https" {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|_| anyhow!("invalid TLS server name {host}"))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .context("TLS handshake with agent failed")?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        stream.write_all(request.as_bytes()).await?;
        stream.write_all(&body_bytes).await?;
        stream.flush().await?;
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(12), stream.read_to_end(&mut response))
            .await
            .map_err(|_| anyhow!("agent response timeout"))??;
        let split = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow!("malformed agent HTTP response"))?;
        let head = String::from_utf8_lossy(&response[..split]);
        let status_line = head.lines().next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = &response[split + 4..];
        let value: Value = serde_json::from_slice(body)
            .with_context(|| format!("agent returned invalid JSON (HTTP {status})"))?;
        if status != 200 || value.get("ok").and_then(Value::as_bool) == Some(false) {
            let msg = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("agent request failed");
            bail!("agent HTTP {status}: {msg}");
        }
        Ok(value)
    };
    tokio::time::timeout(Duration::from_secs(15), exchange)
        .await
        .map_err(|_| anyhow!("agent request timeout"))?
}

trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Convenience for local tests: make a local-only central template.
pub fn sanitize_template_profile(profile: &Profile) -> Profile {
    let mut p = profile.clone();
    for server in &mut p.servers {
        server.auth = None;
    }
    p
}

#[allow(dead_code)]
fn _keep_ipv4_import(_: Ipv4Addr) {}
