//! SQLite-backed users, per-user subscription keys, leases, quotas and auth.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use atp_node::auth::{AuthDecision, AuthGrant, Authenticator};
use atp_profile::{AuthProfile, Profile};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

const LEASE_STALE_SECS: i64 = 45;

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

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut o_key = [0x5cu8; BLOCK];
    let mut i_key = [0x36u8; BLOCK];
    for i in 0..BLOCK {
        o_key[i] ^= k[i];
        i_key[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(o_key);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone, Debug, Serialize)]
pub struct PanelKey {
    pub id: i64,
    pub user_id: i64,
    pub key_id: String,
    pub name: Option<String>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LeaseInfo {
    pub lease_id: String,
    pub key_id: String,
    pub device: Option<String>,
    pub ip: String,
    pub carrier: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PanelUser {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub quota_bytes: Option<i64>,
    pub used_bytes: i64,
    pub expires_at: Option<i64>,
    pub max_devices: i64,
    pub created_at: i64,
    pub keys: Vec<PanelKey>,
    pub active_leases: i64,
    pub devices: Vec<LeaseInfo>,
    pub full_key: Option<String>,
    pub token_key_id: Option<String>,
}

pub struct AuthService {
    db_path: std::path::PathBuf,
    seed: [u8; 32],
    carrier: String,
    tun_local: Ipv4Addr,
    pool_base: [u8; 3],
    pool_min: u8,
    pool_max: u8,
    db: Mutex<Connection>,
}

impl AuthService {
    pub fn new(db_path: &Path, seed: [u8; 32], carrier: &str, tun_local: Ipv4Addr) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("cannot create directory for {}", db_path.display()))?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("cannot open users database {}", db_path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS users (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               name TEXT NOT NULL,
               enabled INTEGER NOT NULL DEFAULT 1,
               quota_bytes INTEGER,
               used_bytes INTEGER NOT NULL DEFAULT 0,
               expires_at INTEGER,
               max_devices INTEGER NOT NULL DEFAULT 3,
               created_at INTEGER NOT NULL,
               external_id TEXT
             );
             CREATE TABLE IF NOT EXISTS user_keys (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
               key_id TEXT NOT NULL UNIQUE,
               name TEXT,
               created_at INTEGER NOT NULL,
               revoked_at INTEGER,
               last_used_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS leases (
               lease_id TEXT PRIMARY KEY,
               user_id INTEGER NOT NULL,
               key_id TEXT NOT NULL,
               carrier TEXT NOT NULL,
               ip TEXT NOT NULL,
               created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL,
               UNIQUE(carrier, ip)
             );",
        )?;
        // Migration for databases created before central-agent support.
        let has_external_id = {
            let mut stmt = conn.prepare("PRAGMA table_info(users)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for c in cols {
                if c? == "external_id" {
                    found = true;
                }
            }
            found
        };
        if !has_external_id {
            conn.execute("ALTER TABLE users ADD COLUMN external_id TEXT", [])?;
        }
        let has_lease_device = {
            let mut stmt = conn.prepare("PRAGMA table_info(leases)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for c in cols {
                if c? == "device" {
                    found = true;
                }
            }
            found
        };
        if !has_lease_device {
            conn.execute("ALTER TABLE leases ADD COLUMN device TEXT", [])?;
        }
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_external_id ON users(external_id) WHERE external_id IS NOT NULL",
            [],
        )?;
        // A restarted carrier process cannot have live sessions: clear its
        // stale leases immediately so reconnecting devices can reclaim IPs.
        conn.execute("DELETE FROM leases WHERE carrier = ?1", params![carrier])?;
        let octets = tun_local.octets();
        Ok(Self {
            db_path: db_path.to_path_buf(),
            seed,
            carrier: carrier.to_string(),
            tun_local,
            pool_base: [octets[0], octets[1], octets[2]],
            pool_min: 10,
            pool_max: 250,
            db: Mutex::new(conn),
        })
    }

    fn lock_db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn carrier(&self) -> &str {
        &self.carrier
    }

    /// Path of the SQLite database backing this auth service.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Generate a per-key token bound to `key_id` and `user_id` using the
    /// server seed (HMAC-SHA256). Nothing secret needs to be stored in DB.
    pub fn make_token(&self, key_id: &str, user_id: i64) -> String {
        let msg = format!("ATP1 user key v1:{key_id}:{user_id}");
        let mac = hmac_sha256(&self.seed, msg.as_bytes());
        format!("atp1u.{key_id}.{}", hex::encode(mac))
    }

    fn parse_and_verify_token(&self, token: &str) -> Result<(String, i64), String> {
        let mut parts = token.trim().split('.');
        let prefix = parts
            .next()
            .ok_or_else(|| "invalid key token".to_string())?;
        let key_id = parts
            .next()
            .ok_or_else(|| "invalid key token".to_string())?;
        let sig = parts
            .next()
            .ok_or_else(|| "invalid key token".to_string())?;
        if prefix != "atp1u" || parts.next().is_some() || key_id.is_empty() || sig.is_empty() {
            return Err("invalid key token".to_string());
        }
        let user_id: i64 = {
            let conn = self.lock_db();
            conn.query_row(
                "SELECT user_id FROM user_keys WHERE key_id = ?1",
                params![key_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("database error: {e}"))?
            .ok_or_else(|| "unknown or revoked key".to_string())?
        };
        let expected = self.make_token(key_id, user_id);
        let expected_sig = expected.rsplit('.').next().unwrap_or("");
        if !constant_time_eq(sig.as_bytes(), expected_sig.as_bytes()) {
            return Err("invalid key token".to_string());
        }
        Ok((key_id.to_string(), user_id))
    }

    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        o[0..3] == self.pool_base && (self.pool_min..=self.pool_max).contains(&o[3])
    }

    pub fn list_users(&self) -> Result<Vec<PanelUser>> {
        let conn = self.lock_db();
        let now = now_unix();
        conn.execute(
            "DELETE FROM leases WHERE updated_at < ?1",
            params![now - LEASE_STALE_SECS],
        )?;
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, quota_bytes, used_bytes, expires_at, max_devices, created_at FROM users ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut users = Vec::new();
        for row in rows {
            let (id, name, enabled, quota_bytes, used_bytes, expires_at, max_devices, created_at) =
                row?;
            let mut kstmt = conn.prepare(
                "SELECT id, user_id, key_id, name, created_at, revoked_at, last_used_at FROM user_keys WHERE user_id = ?1 ORDER BY id",
            )?;
            let keys: Vec<PanelKey> = kstmt
                .query_map(params![id], |r| {
                    Ok(PanelKey {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        key_id: r.get(2)?,
                        name: r.get(3)?,
                        created_at: r.get(4)?,
                        revoked_at: r.get(5)?,
                        last_used_at: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let active_leases: i64 = conn.query_row(
                "SELECT COUNT(*) FROM leases WHERE user_id = ?1 AND updated_at >= ?2",
                params![id, now - LEASE_STALE_SECS],
                |r| r.get(0),
            )?;
            let mut lstmt = conn.prepare(
                "SELECT lease_id, key_id, device, ip, carrier, created_at, updated_at FROM leases WHERE user_id = ?1 AND updated_at >= ?2 ORDER BY updated_at DESC",
            )?;
            let devices: Vec<LeaseInfo> = lstmt
                .query_map(params![id, now - LEASE_STALE_SECS], |r| {
                    Ok(LeaseInfo {
                        lease_id: r.get(0)?,
                        key_id: r.get(1)?,
                        device: r.get(2)?,
                        ip: r.get(3)?,
                        carrier: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            users.push(PanelUser {
                id,
                name,
                enabled: enabled != 0,
                quota_bytes,
                used_bytes,
                expires_at,
                max_devices,
                created_at,
                keys,
                active_leases,
                devices,
                full_key: None,
                token_key_id: None,
            });
        }
        Ok(users)
    }

    pub fn get_user(&self, user_id: i64) -> Result<PanelUser> {
        self.list_users()?
            .into_iter()
            .find(|u| u.id == user_id)
            .ok_or_else(|| anyhow::anyhow!("user not found"))
    }

    pub fn create_user(
        &self,
        name: &str,
        quota_bytes: Option<i64>,
        expires_at: Option<i64>,
        max_devices: i64,
    ) -> Result<i64> {
        let name = name.trim();
        if name.is_empty() {
            bail!("user name is empty");
        }
        if max_devices < 1 {
            bail!("max_devices must be >= 1");
        }
        let conn = self.lock_db();
        conn.execute(
            "INSERT INTO users(name, enabled, quota_bytes, used_bytes, expires_at, max_devices, created_at) VALUES (?1, 1, ?2, 0, ?3, ?4, ?5)",
            params![name, quota_bytes, expires_at, max_devices, now_unix()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn create_key(&self, user_id: i64, name: Option<&str>) -> Result<PanelKey> {
        let conn = self.lock_db();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            bail!("user not found");
        }
        let key_id = random_hex(8);
        let now = now_unix();
        conn.execute(
            "INSERT INTO user_keys(user_id, key_id, name, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![user_id, key_id, name, now],
        )?;
        let id = conn.last_insert_rowid();
        Ok(PanelKey {
            id,
            user_id,
            key_id,
            name: name.map(str::to_string),
            created_at: now,
            revoked_at: None,
            last_used_at: None,
        })
    }

    /// Revoke all keys of a user and issue a fresh one.
    pub fn rekey_user(&self, user_id: i64) -> Result<PanelKey> {
        let mut conn = self.lock_db();
        let tx = conn.transaction()?;
        let now = now_unix();
        tx.execute(
            "UPDATE user_keys SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
            params![now, user_id],
        )?;
        tx.execute("DELETE FROM leases WHERE user_id = ?1", params![user_id])?;
        let key_id = random_hex(8);
        tx.execute(
            "INSERT INTO user_keys(user_id, key_id, name, created_at) VALUES (?1, ?2, 'key', ?3)",
            params![user_id, key_id, now],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(PanelKey {
            id,
            user_id,
            key_id,
            name: Some("key".to_string()),
            created_at: now,
            revoked_at: None,
            last_used_at: None,
        })
    }

    pub fn update_user(
        &self,
        user_id: i64,
        name: Option<&str>,
        enabled: Option<bool>,
        quota_bytes: Option<Option<i64>>,
        expires_at: Option<Option<i64>>,
        max_devices: Option<i64>,
    ) -> Result<()> {
        let conn = self.lock_db();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            bail!("user not found");
        }
        if let Some(n) = name {
            let n = n.trim();
            if n.is_empty() {
                bail!("user name is empty");
            }
            conn.execute(
                "UPDATE users SET name = ?1 WHERE id = ?2",
                params![n, user_id],
            )?;
        }
        if let Some(e) = enabled {
            conn.execute(
                "UPDATE users SET enabled = ?1 WHERE id = ?2",
                params![if e { 1 } else { 0 }, user_id],
            )?;
            if !e {
                conn.execute("DELETE FROM leases WHERE user_id = ?1", params![user_id])?;
            }
        }
        if let Some(q) = quota_bytes {
            conn.execute(
                "UPDATE users SET quota_bytes = ?1 WHERE id = ?2",
                params![q, user_id],
            )?;
        }
        if let Some(e) = expires_at {
            conn.execute(
                "UPDATE users SET expires_at = ?1 WHERE id = ?2",
                params![e, user_id],
            )?;
        }
        if let Some(m) = max_devices {
            if m < 1 {
                bail!("max_devices must be >= 1");
            }
            conn.execute(
                "UPDATE users SET max_devices = ?1 WHERE id = ?2",
                params![m, user_id],
            )?;
        }
        Ok(())
    }

    pub fn reset_usage(&self, user_id: i64) -> Result<()> {
        let conn = self.lock_db();
        conn.execute(
            "UPDATE users SET used_bytes = 0 WHERE id = ?1",
            params![user_id],
        )?;
        Ok(())
    }

    pub fn kick_user(&self, user_id: i64) -> Result<usize> {
        let conn = self.lock_db();
        let n = conn.execute("DELETE FROM leases WHERE user_id = ?1", params![user_id])?;
        Ok(n)
    }

    /// Kick one active session/device of a specific user.
    pub fn kick_lease_for_user(&self, user_id: i64, lease_id: &str) -> Result<bool> {
        let conn = self.lock_db();
        let n = conn.execute(
            "DELETE FROM leases WHERE user_id = ?1 AND lease_id = ?2",
            params![user_id, lease_id],
        )?;
        Ok(n > 0)
    }

    /// Kick one active session by lease id (used by central panel devices).
    pub fn kick_lease_any(&self, lease_id: &str) -> Result<bool> {
        let conn = self.lock_db();
        let n = conn.execute("DELETE FROM leases WHERE lease_id = ?1", params![lease_id])?;
        Ok(n > 0)
    }

    pub fn set_lease_device(&self, lease_id: &str, device: &str) -> Result<()> {
        let clean: String = device.trim().chars().take(120).collect();
        if clean.is_empty() {
            return Ok(());
        }
        let conn = self.lock_db();
        conn.execute(
            "UPDATE leases SET device = ?1 WHERE lease_id = ?2",
            params![clean, lease_id],
        )?;
        Ok(())
    }

    /// Active leases for all central-managed users, keyed by external_id.
    pub fn external_leases(&self) -> Result<Vec<(String, LeaseInfo)>> {
        let conn = self.lock_db();
        let now = now_unix();
        let mut stmt = conn.prepare(
            "SELECT u.external_id, l.lease_id, l.key_id, l.device, l.ip, l.carrier, l.created_at, l.updated_at
             FROM leases l JOIN users u ON u.id = l.user_id
             WHERE u.external_id IS NOT NULL AND l.updated_at >= ?1
             ORDER BY l.updated_at DESC",
        )?;
        let rows = stmt.query_map(params![now - LEASE_STALE_SECS], |r| {
            Ok((
                r.get::<_, String>(0)?,
                LeaseInfo {
                    lease_id: r.get(1)?,
                    key_id: r.get(2)?,
                    device: r.get(3)?,
                    ip: r.get(4)?,
                    carrier: r.get(5)?,
                    created_at: r.get(6)?,
                    updated_at: r.get(7)?,
                },
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_user(&self, user_id: i64) -> Result<()> {
        let mut conn = self.lock_db();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM leases WHERE user_id = ?1", params![user_id])?;
        tx.execute("DELETE FROM user_keys WHERE user_id = ?1", params![user_id])?;
        tx.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
        tx.commit()?;
        Ok(())
    }

    /// Upsert a user synchronized from the central panel. Returns
    /// `(key_id, token)` for embedding into the central multi-server key.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_external_user(
        &self,
        external_id: &str,
        name: &str,
        enabled: bool,
        quota_bytes: Option<i64>,
        expires_at: Option<i64>,
        max_devices: i64,
        rekey: bool,
    ) -> Result<(String, String)> {
        let name = name.trim();
        if name.is_empty() {
            bail!("user name is empty");
        }
        let max_devices = max_devices.max(1);
        let mut conn = self.lock_db();
        let tx = conn.transaction()?;
        let now = now_unix();
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM users WHERE external_id = ?1",
                params![external_id],
                |r| r.get(0),
            )
            .optional()?;
        let user_id = if let Some(id) = existing {
            tx.execute(
                "UPDATE users SET name = ?1, enabled = ?2, quota_bytes = ?3, expires_at = ?4, max_devices = ?5 WHERE id = ?6",
                params![
                    name,
                    if enabled { 1 } else { 0 },
                    quota_bytes,
                    expires_at,
                    max_devices,
                    id
                ],
            )?;
            if !enabled || rekey {
                tx.execute("DELETE FROM leases WHERE user_id = ?1", params![id])?;
            }
            if rekey {
                tx.execute(
                    "UPDATE user_keys SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                    params![now, id],
                )?;
            }
            id
        } else {
            tx.execute(
                "INSERT INTO users(name, enabled, quota_bytes, used_bytes, expires_at, max_devices, created_at, external_id) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7)",
                params![
                    name,
                    if enabled { 1 } else { 0 },
                    quota_bytes,
                    expires_at,
                    max_devices,
                    now,
                    external_id
                ],
            )?;
            tx.last_insert_rowid()
        };
        let active_key: Option<String> = tx
            .query_row(
                "SELECT key_id FROM user_keys WHERE user_id = ?1 AND revoked_at IS NULL ORDER BY id DESC LIMIT 1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        let key_id = match (rekey, active_key) {
            (false, Some(key_id)) => key_id,
            _ => {
                let key_id = random_hex(8);
                tx.execute(
                    "INSERT INTO user_keys(user_id, key_id, name, created_at) VALUES (?1, ?2, 'central', ?3)",
                    params![user_id, key_id, now],
                )?;
                key_id
            }
        };
        tx.commit()?;
        let token = self.make_token(&key_id, user_id);
        Ok((key_id, token))
    }

    /// Usage snapshots for all central-managed (external) users.
    pub fn external_usage(&self) -> Result<Vec<(String, i64, i64)>> {
        let conn = self.lock_db();
        let now = now_unix();
        let mut stmt = conn.prepare(
            "SELECT u.external_id, u.used_bytes,
                    (SELECT COUNT(*) FROM leases l WHERE l.user_id = u.id AND l.updated_at >= ?1)
             FROM users u WHERE u.external_id IS NOT NULL ORDER BY u.id",
        )?;
        let rows = stmt.query_map(params![now - LEASE_STALE_SECS], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn kick_external(&self, external_id: &str) -> Result<()> {
        let conn = self.lock_db();
        conn.execute(
            "DELETE FROM leases WHERE user_id IN (SELECT id FROM users WHERE external_id = ?1)",
            params![external_id],
        )?;
        Ok(())
    }

    pub fn reset_usage_external(&self, external_id: &str) -> Result<()> {
        let conn = self.lock_db();
        conn.execute(
            "UPDATE users SET used_bytes = 0 WHERE external_id = ?1",
            params![external_id],
        )?;
        Ok(())
    }

    pub fn delete_external(&self, external_id: &str) -> Result<()> {
        let mut conn = self.lock_db();
        let tx = conn.transaction()?;
        let id: Option<i64> = tx
            .query_row(
                "SELECT id FROM users WHERE external_id = ?1",
                params![external_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = id {
            tx.execute("DELETE FROM leases WHERE user_id = ?1", params![id])?;
            tx.execute("DELETE FROM user_keys WHERE user_id = ?1", params![id])?;
            tx.execute("DELETE FROM users WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn generate_subscription_key(
        &self,
        template: &Profile,
        user: &PanelUser,
        key: &PanelKey,
    ) -> Result<String> {
        if key.revoked_at.is_some() {
            bail!("key is revoked");
        }
        let token = self.make_token(&key.key_id, user.id);
        let mut profile = template.clone();
        profile.v = atp_profile::PROFILE_VERSION;
        let base_name = template
            .servers
            .first()
            .map(|s| s.name.clone())
            .unwrap_or_else(|| template.name.clone());
        profile.name = format!("{base_name} · {}", user.name);
        if let Some(server) = profile.servers.first_mut() {
            server.auth = Some(AuthProfile {
                token: Some(token),
                user: Some(user.name.clone()),
                device_id: None,
                key_id: Some(key.key_id.clone()),
                quota_bytes: user.quota_bytes.map(|v| v.max(0) as u64),
                expires_at: user.expires_at.map(|v| v.max(0) as u64),
                max_devices: Some(user.max_devices.max(1).min(u16::MAX as i64) as u16),
            });
        }
        profile.normalize().encode()
    }
}

impl Authenticator for AuthService {
    fn authorize(&self, token: &str, requested_ip: Option<Ipv4Addr>) -> Result<AuthGrant, String> {
        let (key_id, user_id) = self.parse_and_verify_token(token)?;
        let mut conn = self.lock_db();
        let tx = conn.transaction().map_err(|e| format!("db error: {e}"))?;
        let now = now_unix();
        tx.execute(
            "DELETE FROM leases WHERE updated_at < ?1",
            params![now - LEASE_STALE_SECS],
        )
        .map_err(|e| format!("db error: {e}"))?;

        type UserRow = (i64, Option<i64>, i64, Option<i64>, i64, Option<i64>);
        let row: Option<UserRow> = tx
            .query_row(
                "SELECT u.enabled, u.quota_bytes, u.used_bytes, u.expires_at, u.max_devices, k.revoked_at
                 FROM users u JOIN user_keys k ON k.user_id = u.id
                 WHERE u.id = ?1 AND k.key_id = ?2",
                params![user_id, key_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("db error: {e}"))?;
        let Some((enabled, quota, used, expires, max_devices, key_revoked)) = row else {
            return Err("unknown key".to_string());
        };
        if key_revoked.is_some() {
            return Err("key revoked".to_string());
        }
        if enabled == 0 {
            return Err("user disabled".to_string());
        }
        if let Some(exp) = expires {
            if exp <= now {
                return Err("key expired".to_string());
            }
        }
        if let Some(q) = quota {
            if q >= 0 && used >= q {
                return Err("traffic quota exceeded".to_string());
            }
        }

        let carrier = self.carrier.as_str();
        // Reuse/validate requested IP (reconnect of an existing TUN session).
        let mut existing_lease_for_requested: Option<String> = None;
        if let Some(ip) = requested_ip {
            if !self.in_pool(ip) {
                return Err("requested tunnel IP is not in pool".to_string());
            }
            let existing: Option<(String, i64)> = tx
                .query_row(
                    "SELECT lease_id, user_id FROM leases WHERE carrier = ?1 AND ip = ?2",
                    params![carrier, ip.to_string()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| format!("db error: {e}"))?;
            if let Some((lease_id, owner)) = existing {
                if owner == user_id {
                    existing_lease_for_requested = Some(lease_id);
                } else {
                    return Err("requested tunnel IP is busy".to_string());
                }
            }
        }
        if let Some(old_lease) = &existing_lease_for_requested {
            tx.execute("DELETE FROM leases WHERE lease_id = ?1", params![old_lease])
                .map_err(|e| format!("db error: {e}"))?;
        }

        let active: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM leases WHERE user_id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("db error: {e}"))?;
        let max_devices = max_devices.max(1);
        if active >= max_devices {
            return Err(format!("device limit reached ({max_devices})"));
        }

        let assigned = if let Some(ip) = requested_ip {
            ip
        } else {
            let mut used_ips = std::collections::HashSet::new();
            {
                let mut stmt = tx
                    .prepare("SELECT ip FROM leases WHERE carrier = ?1")
                    .map_err(|e| format!("db error: {e}"))?;
                let iter = stmt
                    .query_map(params![carrier], |r| r.get::<_, String>(0))
                    .map_err(|e| format!("db error: {e}"))?;
                for v in iter {
                    used_ips.insert(v.map_err(|e| format!("db error: {e}"))?);
                }
            }
            let mut found = None;
            for last in self.pool_min..=self.pool_max {
                let ip = Ipv4Addr::new(
                    self.pool_base[0],
                    self.pool_base[1],
                    self.pool_base[2],
                    last,
                );
                if !used_ips.contains(&ip.to_string()) {
                    found = Some(ip);
                    break;
                }
            }
            found.ok_or_else(|| "no free tunnel IPs".to_string())?
        };

        let lease_id = random_hex(12);
        tx.execute(
            "INSERT INTO leases(lease_id, user_id, key_id, carrier, ip, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![lease_id, user_id, key_id, carrier, assigned.to_string(), now],
        )
        .map_err(|e| format!("db error: {e}"))?;
        tx.execute(
            "UPDATE user_keys SET last_used_at = ?1 WHERE key_id = ?2",
            params![now, key_id],
        )
        .map_err(|e| format!("db error: {e}"))?;
        tx.commit().map_err(|e| format!("db error: {e}"))?;
        Ok(AuthGrant {
            user_id,
            lease_id,
            assigned_ip: assigned,
            peer_ip: self.tun_local,
        })
    }

    fn refresh(&self, lease_id: &str, bytes: u64) -> AuthDecision {
        let conn = self.lock_db();
        let now = now_unix();
        let lease: Option<(i64, String)> = conn
            .query_row(
                "SELECT user_id, key_id FROM leases WHERE lease_id = ?1",
                params![lease_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or(None);
        let Some((user_id, key_id)) = lease else {
            return AuthDecision::Kick("session revoked".to_string());
        };
        let revoked: Option<Option<i64>> = conn
            .query_row(
                "SELECT revoked_at FROM user_keys WHERE key_id = ?1",
                params![key_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if !matches!(revoked, Some(None)) {
            let _ = conn.execute("DELETE FROM leases WHERE lease_id = ?1", params![lease_id]);
            return AuthDecision::Kick("key revoked".to_string());
        }
        let user: Option<(i64, Option<i64>, i64, Option<i64>)> = conn
            .query_row(
                "SELECT enabled, quota_bytes, used_bytes, expires_at FROM users WHERE id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None);
        let Some((enabled, quota, used, expires)) = user else {
            let _ = conn.execute("DELETE FROM leases WHERE lease_id = ?1", params![lease_id]);
            return AuthDecision::Kick("user deleted".to_string());
        };
        if enabled == 0 {
            let _ = conn.execute("DELETE FROM leases WHERE lease_id = ?1", params![lease_id]);
            return AuthDecision::Kick("user disabled".to_string());
        }
        if let Some(exp) = expires {
            if exp <= now {
                let _ = conn.execute("DELETE FROM leases WHERE lease_id = ?1", params![lease_id]);
                return AuthDecision::Kick("key expired".to_string());
            }
        }
        let new_used = used.saturating_add(bytes as i64);
        let _ = conn.execute(
            "UPDATE users SET used_bytes = ?1 WHERE id = ?2",
            params![new_used, user_id],
        );
        if let Some(q) = quota {
            if q >= 0 && new_used > q {
                let _ = conn.execute("DELETE FROM leases WHERE lease_id = ?1", params![lease_id]);
                return AuthDecision::Kick("traffic quota exceeded".to_string());
            }
        }
        let _ = conn.execute(
            "UPDATE leases SET updated_at = ?1 WHERE lease_id = ?2",
            params![now, lease_id],
        );
        AuthDecision::Continue
    }

    fn release(&self, lease_id: &str) {
        let conn = self.lock_db();
        let _ = conn.execute("DELETE FROM leases WHERE lease_id = ?1", params![lease_id]);
    }

    fn set_device(&self, lease_id: &str, device: &str) {
        let _ = self.set_lease_device(lease_id, device);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_db(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("atp-users-{tag}-{}-{nanos}.db", std::process::id()))
    }

    #[test]
    fn user_auth_leases_quota_and_rekey() {
        let db = temp_db("auth");
        let svc = AuthService::new(&db, [7u8; 32], "tls", Ipv4Addr::new(10, 7, 0, 1)).unwrap();
        let uid = svc.create_user("alice", Some(1000), None, 1).unwrap();
        let key = svc.create_key(uid, Some("phone")).unwrap();
        let template = atp_profile::default_profile("example.test", &"11".repeat(32));
        let user = svc.get_user(uid).unwrap();
        let full_key = svc
            .generate_subscription_key(&template, &user, &key)
            .unwrap();
        let decoded = Profile::decode(&full_key).unwrap();
        let token = decoded.servers[0].auth_token().unwrap().to_string();
        assert!(decoded.servers[0].auth.as_ref().unwrap().max_devices == Some(1));

        let grant = svc.authorize(&token, None).unwrap();
        assert_eq!(grant.assigned_ip, Ipv4Addr::new(10, 7, 0, 10));
        assert_eq!(grant.peer_ip, Ipv4Addr::new(10, 7, 0, 1));
        // max_devices = 1
        assert!(svc.authorize(&token, None).is_err());

        // Reconnect requesting the same IP reclaims it after release.
        svc.release(&grant.lease_id);
        let grant2 = svc
            .authorize(&token, Some(Ipv4Addr::new(10, 7, 0, 10)))
            .unwrap();
        assert_eq!(grant2.assigned_ip, Ipv4Addr::new(10, 7, 0, 10));
        svc.set_lease_device(&grant2.lease_id, "Test Phone")
            .unwrap();
        let user = svc.get_user(uid).unwrap();
        assert!(user
            .devices
            .iter()
            .any(|d| d.device.as_deref() == Some("Test Phone")));
        assert_eq!(svc.refresh(&grant2.lease_id, 600), AuthDecision::Continue);
        // 600 + 600 > 1000 -> quota kick
        assert!(matches!(
            svc.refresh(&grant2.lease_id, 600),
            AuthDecision::Kick(_)
        ));
        let user = svc.get_user(uid).unwrap();
        assert!(user.used_bytes >= 1200);

        // Rekey revokes the old token and kicks leases.
        let key2 = svc.rekey_user(uid).unwrap();
        assert!(svc.authorize(&token, None).is_err());
        let token2 = svc.make_token(&key2.key_id, uid);
        svc.reset_usage(uid).unwrap();
        assert!(svc.authorize(&token2, None).is_ok());

        svc.update_user(uid, None, Some(false), None, None, None)
            .unwrap();
        assert!(svc.authorize(&token2, None).is_err());
        svc.update_user(uid, None, Some(true), None, None, None)
            .unwrap();
        let grant3 = svc.authorize(&token2, None).unwrap();
        assert!(svc.refresh(&grant3.lease_id, 0) == AuthDecision::Continue);
        svc.delete_user(uid).unwrap();
        assert!(svc.list_users().unwrap().is_empty());
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(db.with_extension("db-wal"));
        let _ = std::fs::remove_file(db.with_extension("db-shm"));
    }
}
