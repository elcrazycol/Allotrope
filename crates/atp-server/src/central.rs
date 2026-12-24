//! Central multi-server control plane: users, remote servers, token fan-out,
//! global quota enforcement via effective per-server quotas and usage polling.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use atp_profile::{AuthProfile, Profile, ServerProfile};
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
}

#[derive(Clone, Debug, Serialize)]
pub struct ServerUsageView {
    pub server_id: i64,
    pub server_name: String,
    pub used_bytes: i64,
    pub active_leases: i64,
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
    pub server_usage: Vec<ServerUsageView>,
}

struct StoredUser {
    id: i64,
    name: String,
    enabled: bool,
    quota_bytes: Option<i64>,
    expires_at: Option<i64>,
    max_devices: i64,
    created_at: i64,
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

pub struct CentralStore {
    db: Mutex<Connection>,
    auth: Arc<AuthService>,
}

impl CentralStore {
    pub fn new(db_path: &Path, auth: Arc<AuthService>, template: Profile) -> Result<Arc<Self>> {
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
               created_at INTEGER NOT NULL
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
             );",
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
        Ok(Arc::new(Self {
            db: Mutex::new(conn),
            auth,
        }))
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
            "SELECT id, name, enabled, quota_bytes, expires_at, max_devices, created_at FROM central_users ORDER BY id",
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
            let (last_seen, last_error, profile): (Option<i64>, Option<String>, String) = conn
                .query_row(
                    "SELECT last_seen, last_error, profile_json FROM central_servers WHERE id = ?1",
                    params![s.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?
                .unwrap_or((None, None, String::new()));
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
                server_usage,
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
        let user_id = {
            let conn = self.lock_db();
            conn.execute(
                "INSERT INTO central_users(name, enabled, quota_bytes, expires_at, max_devices, created_at) VALUES (?1, 1, ?2, ?3, ?4, ?5)",
                params![name, quota_bytes, expires_at, max_devices, now_unix()],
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
            conn.execute(
                "INSERT INTO central_servers(name, host, base_url, agent_token, kind, profile_json, last_seen, last_error, created_at) VALUES (?1, ?2, ?3, ?4, 'remote', ?5, ?6, NULL, ?7)",
                params![
                    name,
                    host,
                    base_url,
                    agent_token,
                    serde_json::to_string(&server)?,
                    now_unix(),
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
            "DELETE FROM central_servers WHERE id = ?1",
            params![server_id],
        )?;
        Ok(json!({"ok": true}))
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
            let result: Result<Vec<(String, i64, i64)>> = if server.kind == "local" {
                self.auth.external_usage().map_err(|e| anyhow!("{e:#}"))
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
                                let used =
                                    item.get("used_bytes").and_then(Value::as_i64).unwrap_or(0);
                                let leases = item
                                    .get("active_leases")
                                    .and_then(Value::as_i64)
                                    .unwrap_or(0);
                                if !cid.is_empty() {
                                    out.push((cid, used, leases));
                                }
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
                    // Reset snapshot for this server so deleted agent users drop out.
                    let _ = conn.execute(
                        "UPDATE central_usage SET used_bytes = 0, active_leases = 0, updated_at = ?1 WHERE server_id = ?2",
                        params![now, server.id],
                    );
                    for (external_id, used, leases) in items {
                        if let Ok(uid) = external_id.parse::<i64>() {
                            let _ = conn.execute(
                                "INSERT INTO central_usage(central_user_id, server_id, used_bytes, active_leases, updated_at)
                                 VALUES (?1, ?2, ?3, ?4, ?5)
                                 ON CONFLICT(central_user_id, server_id) DO UPDATE SET used_bytes = excluded.used_bytes, active_leases = excluded.active_leases, updated_at = excluded.updated_at",
                                params![uid, server.id, used, leases, now],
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
