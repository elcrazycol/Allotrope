//! Versioned panel API v1 for bots and external integrations.
//!
//! Bots authenticate with scoped API tokens created in the panel
//! (`Authorization: Bearer atp_…` or `X-API-Key`). The master panel token is
//! also accepted as a full-access master credential.
//!
//! Storage for API tokens, subscription plans and subscriber metadata lives in
//! the same SQLite database as the active panel backend (`central.db` in
//! central mode, `users.db` in local mode) so it is covered by the existing
//! backups.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use atp_profile::Profile;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::central::CentralStore;
use crate::users::AuthService;

pub const API_SCOPES: [&str; 4] = ["users:read", "users:write", "plans:read", "plans:write"];
const DEFAULT_TOKEN_SCOPES: [&str; 3] = ["users:read", "users:write", "plans:read"];
const MAX_METADATA_BYTES: usize = 8192;

/// Error mapped directly to an HTTP status and JSON error envelope.
#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
}

impl ApiError {
    pub fn bad(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            message: message.into(),
        }
    }
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: 401,
            message: message.into(),
        }
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: 403,
            message: message.into(),
        }
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: 404,
            message: message.into(),
        }
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: 409,
            message: message.into(),
        }
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            status: 500,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

type ApiResult<T> = std::result::Result<T, ApiError>;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

// ---------------------------------------------------------------------------
// Storage: tokens, plans, subscriber metadata
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct ApiPlan {
    pub id: i64,
    pub code: String,
    pub name: String,
    pub description: String,
    pub duration_days: i64,
    pub quota_bytes: Option<i64>,
    pub max_devices: i64,
    pub price_cents: i64,
    pub currency: String,
    pub enabled: bool,
    pub sort_order: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApiTokenPublic {
    pub id: i64,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub revoked: bool,
}

#[derive(Clone, Debug)]
pub struct SubscriberMeta {
    pub external_id: Option<String>,
    pub plan_code: Option<String>,
    pub metadata: Value,
    pub updated_at: i64,
}

impl Default for SubscriberMeta {
    fn default() -> Self {
        Self {
            external_id: None,
            plan_code: None,
            metadata: json!({}),
            updated_at: 0,
        }
    }
}

pub struct ApiStore {
    db_path: PathBuf,
    db: Mutex<Connection>,
}

fn row_to_plan(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiPlan> {
    Ok(ApiPlan {
        id: row.get(0)?,
        code: row.get(1)?,
        name: row.get(2)?,
        description: row.get(3)?,
        duration_days: row.get(4)?,
        quota_bytes: row.get(5)?,
        max_devices: row.get(6)?,
        price_cents: row.get(7)?,
        currency: row.get(8)?,
        enabled: row.get::<_, i64>(9)? != 0,
        sort_order: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

const PLAN_COLUMNS: &str = "id, code, name, description, duration_days, quota_bytes, max_devices, price_cents, currency, enabled, sort_order, created_at, updated_at";

impl ApiStore {
    pub fn new(db_path: &Path) -> Result<Arc<Self>> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("cannot create API store directory {}", parent.display())
            })?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("cannot open API store database {}", db_path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS panel_plans (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               code TEXT NOT NULL COLLATE NOCASE UNIQUE,
               name TEXT NOT NULL,
               description TEXT NOT NULL DEFAULT '',
               duration_days INTEGER NOT NULL,
               quota_bytes INTEGER,
               max_devices INTEGER NOT NULL DEFAULT 3,
               price_cents INTEGER NOT NULL DEFAULT 0,
               currency TEXT NOT NULL DEFAULT 'RUB',
               enabled INTEGER NOT NULL DEFAULT 1,
               sort_order INTEGER NOT NULL DEFAULT 0,
               created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS panel_api_tokens (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               name TEXT NOT NULL,
               prefix TEXT NOT NULL,
               token_hash TEXT NOT NULL UNIQUE,
               scopes TEXT NOT NULL,
               created_at INTEGER NOT NULL,
               last_used_at INTEGER,
               revoked_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS panel_subscribers_meta (
               user_id INTEGER PRIMARY KEY,
               external_id TEXT,
               plan_code TEXT,
               metadata TEXT NOT NULL DEFAULT '{}',
               updated_at INTEGER NOT NULL
             );
             CREATE UNIQUE INDEX IF NOT EXISTS idx_panel_meta_external_id
               ON panel_subscribers_meta(external_id) WHERE external_id IS NOT NULL;",
        )?;
        Ok(Arc::new(Self {
            db_path: db_path.to_path_buf(),
            db: Mutex::new(conn),
        }))
    }

    fn lock_db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    // ----- API tokens -----

    fn normalize_scopes(scopes: &[String]) -> ApiResult<Vec<String>> {
        let mut wanted = HashSet::new();
        for scope in scopes {
            let s = scope.trim();
            if !API_SCOPES.contains(&s) {
                return Err(ApiError::bad(format!("unknown scope {s:?}")));
            }
            wanted.insert(s.to_string());
        }
        if wanted.is_empty() {
            return Err(ApiError::bad("at least one scope is required"));
        }
        Ok(API_SCOPES
            .iter()
            .filter(|s| wanted.contains(**s))
            .map(|s| s.to_string())
            .collect())
    }

    fn row_to_token(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiTokenPublic> {
        let scopes_raw: String = row.get(3)?;
        let revoked_at: Option<i64> = row.get(6)?;
        Ok(ApiTokenPublic {
            id: row.get(0)?,
            name: row.get(1)?,
            prefix: row.get(2)?,
            scopes: scopes_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            created_at: row.get(4)?,
            last_used_at: row.get(5)?,
            revoked_at,
            revoked: revoked_at.is_some(),
        })
    }

    pub fn create_token(
        &self,
        name: &str,
        scopes: &[String],
    ) -> ApiResult<(ApiTokenPublic, String)> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err(ApiError::bad("token name must be 1..=64 characters"));
        }
        let scopes = if scopes.is_empty() {
            DEFAULT_TOKEN_SCOPES.iter().map(|s| s.to_string()).collect()
        } else {
            Self::normalize_scopes(scopes)?
        };
        let secret = format!("atp_{}", random_hex(24));
        let prefix: String = secret.chars().take(12).collect();
        let token_hash = sha256_hex(secret.as_bytes());
        let scope_str = scopes.join(",");
        let now = now_unix();
        let id = {
            let conn = self.lock_db();
            conn.execute(
                "INSERT INTO panel_api_tokens(name, prefix, token_hash, scopes, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![name, prefix, token_hash, scope_str, now],
            )
            .map_err(|e| ApiError::internal(format!("cannot store API token: {e}")))?;
            conn.last_insert_rowid()
        };
        let token = self
            .get_token_public(id)?
            .ok_or_else(|| ApiError::internal("API token was not stored"))?;
        Ok((token, secret))
    }

    fn get_token_public(&self, id: i64) -> ApiResult<Option<ApiTokenPublic>> {
        let conn = self.lock_db();
        conn.query_row(
            "SELECT id, name, prefix, scopes, created_at, last_used_at, revoked_at FROM panel_api_tokens WHERE id = ?1",
            params![id],
            Self::row_to_token,
        )
        .optional()
        .map_err(|e| ApiError::internal(format!("cannot read API token: {e}")))
    }

    pub fn list_tokens(&self) -> ApiResult<Vec<ApiTokenPublic>> {
        let conn = self.lock_db();
        let mut stmt = conn
            .prepare("SELECT id, name, prefix, scopes, created_at, last_used_at, revoked_at FROM panel_api_tokens ORDER BY id DESC")
            .map_err(|e| ApiError::internal(format!("cannot list API tokens: {e}")))?;
        let rows = stmt
            .query_map([], Self::row_to_token)
            .map_err(|e| ApiError::internal(format!("cannot list API tokens: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| ApiError::internal(format!("cannot read API token: {e}")))?);
        }
        Ok(out)
    }

    pub fn revoke_token(&self, id: i64) -> ApiResult<bool> {
        let conn = self.lock_db();
        let changed = conn
            .execute(
                "UPDATE panel_api_tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                params![now_unix(), id],
            )
            .map_err(|e| ApiError::internal(format!("cannot revoke API token: {e}")))?;
        Ok(changed > 0)
    }

    pub fn verify_token(&self, raw: &str) -> ApiResult<Option<VerifiedToken>> {
        if raw.is_empty() || raw.len() > 256 {
            return Ok(None);
        }
        let hash = sha256_hex(raw.as_bytes());
        let conn = self.lock_db();
        let row: Option<(i64, String, String)> = conn
            .query_row(
                "SELECT id, name, scopes FROM panel_api_tokens WHERE token_hash = ?1 AND revoked_at IS NULL",
                params![hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| ApiError::internal(format!("cannot verify API token: {e}")))?;
        let Some((id, name, scopes_raw)) = row else {
            return Ok(None);
        };
        let _ = conn.execute(
            "UPDATE panel_api_tokens SET last_used_at = ?1 WHERE id = ?2",
            params![now_unix(), id],
        );
        let scopes = scopes_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Ok(Some(VerifiedToken { id, name, scopes }))
    }

    // ----- Plans -----

    pub fn list_plans(&self, include_disabled: bool) -> ApiResult<Vec<ApiPlan>> {
        let conn = self.lock_db();
        let sql = format!(
            "SELECT {PLAN_COLUMNS} FROM panel_plans {} ORDER BY sort_order ASC, id ASC",
            if include_disabled {
                ""
            } else {
                "WHERE enabled = 1"
            }
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| ApiError::internal(format!("cannot list plans: {e}")))?;
        let rows = stmt
            .query_map([], row_to_plan)
            .map_err(|e| ApiError::internal(format!("cannot list plans: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| ApiError::internal(format!("cannot read plan: {e}")))?);
        }
        Ok(out)
    }

    pub fn get_plan_by_id(&self, id: i64) -> ApiResult<Option<ApiPlan>> {
        let conn = self.lock_db();
        conn.query_row(
            &format!("SELECT {PLAN_COLUMNS} FROM panel_plans WHERE id = ?1"),
            params![id],
            row_to_plan,
        )
        .optional()
        .map_err(|e| ApiError::internal(format!("cannot read plan: {e}")))
    }

    pub fn get_plan_by_ref(&self, reference: &str) -> ApiResult<Option<ApiPlan>> {
        let reference = reference.trim();
        if reference.is_empty() {
            return Ok(None);
        }
        if let Ok(id) = reference.parse::<i64>() {
            if let Some(plan) = self.get_plan_by_id(id)? {
                return Ok(Some(plan));
            }
        }
        let conn = self.lock_db();
        conn.query_row(
            &format!("SELECT {PLAN_COLUMNS} FROM panel_plans WHERE code = ?1 COLLATE NOCASE"),
            params![reference],
            row_to_plan,
        )
        .optional()
        .map_err(|e| ApiError::internal(format!("cannot read plan: {e}")))
    }

    pub fn create_plan(&self, input: &PlanInput) -> ApiResult<ApiPlan> {
        let input = input.clone().validate()?;
        {
            let conn = self.lock_db();
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT id FROM panel_plans WHERE code = ?1 COLLATE NOCASE",
                    params![input.code],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| ApiError::internal(format!("cannot check plan code: {e}")))?;
            if exists.is_some() {
                return Err(ApiError::conflict(format!(
                    "plan with code {:?} already exists",
                    input.code
                )));
            }
            let now = now_unix();
            conn.execute(
                "INSERT INTO panel_plans(code, name, description, duration_days, quota_bytes, max_devices, price_cents, currency, enabled, sort_order, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                params![
                    input.code,
                    input.name,
                    input.description,
                    input.duration_days,
                    input.quota_bytes,
                    input.max_devices,
                    input.price_cents,
                    input.currency,
                    if input.enabled { 1 } else { 0 },
                    input.sort_order,
                    now,
                ],
            )
            .map_err(|e| ApiError::internal(format!("cannot create plan: {e}")))?;
            let id = conn.last_insert_rowid();
            drop(conn);
            self.get_plan_by_id(id)?
                .ok_or_else(|| ApiError::internal("plan was not stored"))
        }
    }

    pub fn update_plan(&self, id: i64, input: &PlanInput) -> ApiResult<ApiPlan> {
        let input = input.clone().validate()?;
        let conn = self.lock_db();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM panel_plans WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ApiError::internal(format!("cannot read plan: {e}")))?;
        if exists.is_none() {
            return Err(ApiError::not_found("plan not found"));
        }
        let dup: Option<i64> = conn
            .query_row(
                "SELECT id FROM panel_plans WHERE code = ?1 COLLATE NOCASE AND id != ?2",
                params![input.code, id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ApiError::internal(format!("cannot check plan code: {e}")))?;
        if dup.is_some() {
            return Err(ApiError::conflict(format!(
                "plan with code {:?} already exists",
                input.code
            )));
        }
        let old_code: Option<String> = conn
            .query_row(
                "SELECT code FROM panel_plans WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ApiError::internal(format!("cannot read plan: {e}")))?;
        conn.execute(
            "UPDATE panel_plans SET code = ?1, name = ?2, description = ?3, duration_days = ?4, quota_bytes = ?5, max_devices = ?6, price_cents = ?7, currency = ?8, enabled = ?9, sort_order = ?10, updated_at = ?11 WHERE id = ?12",
            params![
                input.code,
                input.name,
                input.description,
                input.duration_days,
                input.quota_bytes,
                input.max_devices,
                input.price_cents,
                input.currency,
                if input.enabled { 1 } else { 0 },
                input.sort_order,
                now_unix(),
                id,
            ],
        )
        .map_err(|e| ApiError::internal(format!("cannot update plan: {e}")))?;
        if let Some(old) = old_code {
            if old != input.code {
                conn.execute(
                    "UPDATE panel_subscribers_meta SET plan_code = ?1 WHERE plan_code = ?2 COLLATE NOCASE",
                    params![input.code, old],
                )
                .map_err(|e| ApiError::internal(format!("cannot update subscribers plan code: {e}")))?;
            }
        }
        drop(conn);
        self.get_plan_by_id(id)?
            .ok_or_else(|| ApiError::internal("plan disappeared"))
    }

    pub fn delete_plan(&self, id: i64) -> ApiResult<bool> {
        let conn = self.lock_db();
        let changed = conn
            .execute("DELETE FROM panel_plans WHERE id = ?1", params![id])
            .map_err(|e| ApiError::internal(format!("cannot delete plan: {e}")))?;
        Ok(changed > 0)
    }

    // ----- Subscriber metadata -----

    fn metadata_from_raw(raw: Option<String>) -> Value {
        raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}))
    }

    pub fn get_meta(&self, user_id: i64) -> ApiResult<SubscriberMeta> {
        let conn = self.lock_db();
        let row: Option<(Option<String>, Option<String>, String, i64)> = conn
            .query_row(
                "SELECT external_id, plan_code, metadata, updated_at FROM panel_subscribers_meta WHERE user_id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| ApiError::internal(format!("cannot read subscriber metadata: {e}")))?;
        Ok(match row {
            Some((external_id, plan_code, metadata, updated_at)) => SubscriberMeta {
                external_id,
                plan_code,
                metadata: Self::metadata_from_raw(Some(metadata)),
                updated_at,
            },
            None => SubscriberMeta::default(),
        })
    }

    pub fn all_meta(&self) -> ApiResult<HashMap<i64, SubscriberMeta>> {
        let conn = self.lock_db();
        let mut stmt = conn
            .prepare("SELECT user_id, external_id, plan_code, metadata, updated_at FROM panel_subscribers_meta")
            .map_err(|e| ApiError::internal(format!("cannot list subscriber metadata: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| ApiError::internal(format!("cannot list subscriber metadata: {e}")))?;
        let mut out = HashMap::new();
        for row in rows {
            let (user_id, external_id, plan_code, metadata, updated_at) = row
                .map_err(|e| ApiError::internal(format!("cannot read subscriber metadata: {e}")))?;
            out.insert(
                user_id,
                SubscriberMeta {
                    external_id,
                    plan_code,
                    metadata: Self::metadata_from_raw(Some(metadata)),
                    updated_at,
                },
            );
        }
        Ok(out)
    }

    pub fn save_meta(&self, user_id: i64, meta: &SubscriberMeta) -> ApiResult<()> {
        let external_id = meta
            .external_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if external_id
            .as_ref()
            .is_some_and(|e| e.chars().count() > 128)
        {
            return Err(ApiError::bad("external_id must be at most 128 characters"));
        }
        let plan_code = meta
            .plan_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let metadata_value = if meta.metadata.is_object() {
            meta.metadata.clone()
        } else {
            json!({})
        };
        let metadata_text = serde_json::to_string(&metadata_value)
            .map_err(|e| ApiError::bad(format!("invalid metadata: {e}")))?;
        if metadata_text.len() > MAX_METADATA_BYTES {
            return Err(ApiError::bad(format!(
                "metadata is too large (max {MAX_METADATA_BYTES} bytes)"
            )));
        }
        let conn = self.lock_db();
        if let Some(ext) = &external_id {
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT user_id FROM panel_subscribers_meta WHERE external_id = ?1",
                    params![ext],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| ApiError::internal(format!("cannot check external_id: {e}")))?;
            if let Some(other) = existing {
                if other != user_id {
                    return Err(ApiError::conflict(format!(
                        "external_id {ext:?} is already used by subscription #{other}"
                    )));
                }
            }
        }
        conn.execute(
            "INSERT INTO panel_subscribers_meta(user_id, external_id, plan_code, metadata, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(user_id) DO UPDATE SET
               external_id = excluded.external_id,
               plan_code = excluded.plan_code,
               metadata = excluded.metadata,
               updated_at = excluded.updated_at",
            params![user_id, external_id, plan_code, metadata_text, now_unix()],
        )
        .map_err(|e| ApiError::internal(format!("cannot store subscriber metadata: {e}")))?;
        Ok(())
    }

    pub fn delete_meta(&self, user_id: i64) -> ApiResult<()> {
        let conn = self.lock_db();
        conn.execute(
            "DELETE FROM panel_subscribers_meta WHERE user_id = ?1",
            params![user_id],
        )
        .map_err(|e| ApiError::internal(format!("cannot delete subscriber metadata: {e}")))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// API context + authentication
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct VerifiedToken {
    pub id: i64,
    pub name: String,
    pub scopes: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum ApiAuth {
    Master,
    Token {
        id: i64,
        name: String,
        scopes: Vec<String>,
    },
}

impl ApiAuth {
    pub fn is_master(&self) -> bool {
        matches!(self, ApiAuth::Master)
    }

    /// `users:write` implies read access; `plans:write` implies plan read.
    pub fn can(&self, required: &str) -> bool {
        match self {
            ApiAuth::Master => true,
            ApiAuth::Token { scopes, .. } => {
                scopes.iter().any(|s| s == required)
                    || (required == "users:read" && scopes.iter().any(|s| s == "users:write"))
                    || (required == "plans:read" && scopes.iter().any(|s| s == "plans:write"))
            }
        }
    }

    pub fn require(&self, required: &str) -> ApiResult<()> {
        if self.can(required) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "insufficient scope: {required} required"
            )))
        }
    }

    fn describe(&self) -> Value {
        match self {
            ApiAuth::Master => json!({"master": true, "name": "master", "scopes": API_SCOPES}),
            ApiAuth::Token { id, name, scopes } => {
                json!({"master": false, "token_id": id, "name": name, "scopes": scopes})
            }
        }
    }
}

pub struct ApiContext {
    pub master_token: String,
    pub auth: Arc<AuthService>,
    pub template: Profile,
    pub central: Option<Arc<CentralStore>>,
    pub store: Arc<ApiStore>,
}

impl ApiContext {
    pub fn new(
        master_token: String,
        auth: Arc<AuthService>,
        template: Profile,
        central: Option<Arc<CentralStore>>,
        store: Arc<ApiStore>,
    ) -> Self {
        Self {
            master_token,
            auth,
            template,
            central,
            store,
        }
    }
}

pub fn authenticate(ctx: &ApiContext, headers: &HashMap<String, String>) -> ApiResult<ApiAuth> {
    let header = headers.get("authorization");
    let bearer = header.and_then(|h| {
        h.strip_prefix("Bearer ")
            .or_else(|| h.strip_prefix("bearer "))
            .or_else(|| h.strip_prefix("BEARER "))
    });
    let token = bearer
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-api-key")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            ApiError::unauthorized("missing Authorization: Bearer <token> or X-API-Key header")
        })?;
    if constant_time_eq(token, &ctx.master_token) {
        return Ok(ApiAuth::Master);
    }
    match ctx.store.verify_token(token)? {
        Some(VerifiedToken { id, name, scopes }) => Ok(ApiAuth::Token { id, name, scopes }),
        None => Err(ApiError::unauthorized("invalid or revoked API token")),
    }
}

// ---------------------------------------------------------------------------
// Request parsing helpers
// ---------------------------------------------------------------------------

fn parse_object(body: &[u8]) -> ApiResult<Map<String, Value>> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Map::new());
    }
    let value: Value = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad(format!("invalid JSON body: {e}")))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| ApiError::bad("JSON object expected in request body"))
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(url_decode(raw_k), url_decode(raw_v));
    }
    out
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &input[i + 1..i + 3];
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_i64(query: &HashMap<String, String>, key: &str) -> ApiResult<Option<i64>> {
    match query.get(key).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => v
            .parse::<i64>()
            .map(Some)
            .map_err(|_| ApiError::bad(format!("query parameter {key} must be an integer"))),
    }
}

fn query_bool(query: &HashMap<String, String>, key: &str) -> ApiResult<bool> {
    match query.get(key).map(|v| v.trim().to_ascii_lowercase()) {
        None => Ok(false),
        Some(v) if ["1", "true", "yes", "on"].contains(&v.as_str()) => Ok(true),
        Some(v) if ["0", "false", "no", "off"].contains(&v.as_str()) => Ok(false),
        Some(_) => Err(ApiError::bad(format!(
            "query parameter {key} must be a boolean"
        ))),
    }
}

/// `None` = field absent, `Some(None)` = explicit null, `Some(Some(v))` = value.
fn opt_i64(map: &Map<String, Value>, key: &str) -> ApiResult<Option<Option<i64>>> {
    let Some(value) = map.get(key) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(Some(None));
    }
    value
        .as_i64()
        .map(|v| Some(Some(v)))
        .ok_or_else(|| ApiError::bad(format!("field {key} must be an integer or null")))
}

fn opt_bool(map: &Map<String, Value>, key: &str) -> ApiResult<Option<bool>> {
    let Some(value) = map.get(key) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| ApiError::bad(format!("field {key} must be a boolean")))
}

fn opt_string(map: &Map<String, Value>, key: &str) -> ApiResult<Option<Option<String>>> {
    let Some(value) = map.get(key) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(Some(None));
    }
    value
        .as_str()
        .map(|s| Some(Some(s.to_string())))
        .ok_or_else(|| ApiError::bad(format!("field {key} must be a string or null")))
}

fn validate_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad("field name must be 1..=64 characters"));
    }
    Ok(name.to_string())
}

fn validate_max_devices(value: i64) -> ApiResult<i64> {
    if !(1..=1000).contains(&value) {
        return Err(ApiError::bad("field max_devices must be in 1..=1000"));
    }
    Ok(value)
}

fn validate_quota(value: i64) -> ApiResult<i64> {
    if value < 0 {
        return Err(ApiError::bad("field quota_bytes must be >= 0 or null"));
    }
    Ok(value)
}

fn validate_expires_at(value: i64) -> ApiResult<i64> {
    if value <= 0 {
        return Err(ApiError::bad(
            "field expires_at must be a positive Unix timestamp or null",
        ));
    }
    Ok(value)
}

fn validate_days(value: i64) -> ApiResult<i64> {
    if !(1..=3650).contains(&value) {
        return Err(ApiError::bad("duration_days must be in 1..=3650"));
    }
    Ok(value)
}

fn parse_metadata(map: &Map<String, Value>) -> ApiResult<Option<Value>> {
    let Some(value) = map.get("metadata") else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(Some(json!({})));
    }
    if !value.is_object() {
        return Err(ApiError::bad("field metadata must be a JSON object"));
    }
    let text = serde_json::to_string(value)
        .map_err(|e| ApiError::bad(format!("invalid metadata: {e}")))?;
    if text.len() > MAX_METADATA_BYTES {
        return Err(ApiError::bad(format!(
            "metadata is too large (max {MAX_METADATA_BYTES} bytes)"
        )));
    }
    Ok(Some(value.clone()))
}

fn plan_ref_from_map(map: &Map<String, Value>) -> ApiResult<Option<String>> {
    let Some(value) = map.get("plan") else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    if let Some(s) = value.as_str() {
        let s = s.trim();
        return Ok(if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        });
    }
    if let Some(id) = value.as_i64() {
        return Ok(Some(id.to_string()));
    }
    Err(ApiError::bad("field plan must be a plan code, id or null"))
}

// ---------------------------------------------------------------------------
// Plan parsing helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct PlanInput {
    pub code: String,
    pub name: String,
    pub description: String,
    pub duration_days: i64,
    pub quota_bytes: Option<i64>,
    pub max_devices: i64,
    pub price_cents: i64,
    pub currency: String,
    pub enabled: bool,
    pub sort_order: i64,
}

impl PlanInput {
    fn from_plan(plan: &ApiPlan) -> Self {
        Self {
            code: plan.code.clone(),
            name: plan.name.clone(),
            description: plan.description.clone(),
            duration_days: plan.duration_days,
            quota_bytes: plan.quota_bytes,
            max_devices: plan.max_devices,
            price_cents: plan.price_cents,
            currency: plan.currency.clone(),
            enabled: plan.enabled,
            sort_order: plan.sort_order,
        }
    }

    fn from_create_map(map: &Map<String, Value>) -> ApiResult<Self> {
        let code = map
            .get("code")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad("field code is required"))?
            .to_string();
        let name = map
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad("field name is required"))?
            .to_string();
        let duration_days = map
            .get("duration_days")
            .and_then(Value::as_i64)
            .ok_or_else(|| ApiError::bad("field duration_days is required"))?;
        let quota_bytes = opt_i64(map, "quota_bytes")?.unwrap_or(None);
        let max_devices = match map.get("max_devices") {
            None | Some(Value::Null) => 3,
            Some(v) => v
                .as_i64()
                .ok_or_else(|| ApiError::bad("field max_devices must be an integer"))?,
        };
        let price_cents = match map.get("price_cents") {
            None | Some(Value::Null) => 0,
            Some(v) => v
                .as_i64()
                .ok_or_else(|| ApiError::bad("field price_cents must be an integer"))?,
        };
        let currency = map
            .get("currency")
            .and_then(Value::as_str)
            .unwrap_or("RUB")
            .to_string();
        let description = map
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let enabled = map.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let sort_order = map.get("sort_order").and_then(Value::as_i64).unwrap_or(0);
        Ok(Self {
            code,
            name,
            description,
            duration_days,
            quota_bytes,
            max_devices,
            price_cents,
            currency,
            enabled,
            sort_order,
        })
    }

    fn apply_updates(&mut self, map: &Map<String, Value>) -> ApiResult<()> {
        if let Some(Value::String(v)) = map.get("code") {
            self.code = v.clone();
        } else if map.contains_key("code") {
            return Err(ApiError::bad("field code must be a string"));
        }
        if let Some(Value::String(v)) = map.get("name") {
            self.name = v.clone();
        } else if map.contains_key("name") {
            return Err(ApiError::bad("field name must be a string"));
        }
        if let Some(Value::String(v)) = map.get("description") {
            self.description = v.clone();
        } else if map.contains_key("description") {
            return Err(ApiError::bad("field description must be a string"));
        }
        if let Some(v) = map.get("duration_days") {
            self.duration_days = v
                .as_i64()
                .ok_or_else(|| ApiError::bad("field duration_days must be an integer"))?;
        }
        if let Some(q) = opt_i64(map, "quota_bytes")? {
            self.quota_bytes = q;
        }
        if let Some(v) = map.get("max_devices") {
            if !v.is_null() {
                self.max_devices = v
                    .as_i64()
                    .ok_or_else(|| ApiError::bad("field max_devices must be an integer"))?;
            }
        }
        if let Some(v) = map.get("price_cents") {
            if !v.is_null() {
                self.price_cents = v
                    .as_i64()
                    .ok_or_else(|| ApiError::bad("field price_cents must be an integer"))?;
            }
        }
        if let Some(Value::String(v)) = map.get("currency") {
            self.currency = v.clone();
        } else if map.contains_key("currency") {
            return Err(ApiError::bad("field currency must be a string"));
        }
        if let Some(b) = map.get("enabled") {
            self.enabled = b
                .as_bool()
                .ok_or_else(|| ApiError::bad("field enabled must be a boolean"))?;
        }
        if let Some(v) = map.get("sort_order") {
            self.sort_order = v
                .as_i64()
                .ok_or_else(|| ApiError::bad("field sort_order must be an integer"))?;
        }
        Ok(())
    }

    fn validate(self) -> ApiResult<Self> {
        let code = self.code.trim().to_ascii_lowercase();
        if code.is_empty()
            || code.len() > 48
            || !code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ApiError::bad(
                "plan code must be 1..=48 chars: a-z, 0-9, '-' or '_'",
            ));
        }
        let name = self.name.trim().to_string();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(ApiError::bad("plan name must be 1..=80 characters"));
        }
        let description = self.description.trim().to_string();
        if description.chars().count() > 500 {
            return Err(ApiError::bad(
                "plan description must be at most 500 characters",
            ));
        }
        if !(1..=3650).contains(&self.duration_days) {
            return Err(ApiError::bad("duration_days must be in 1..=3650"));
        }
        if let Some(q) = self.quota_bytes {
            if q < 1 {
                return Err(ApiError::bad(
                    "quota_bytes must be a positive number or null (unlimited)",
                ));
            }
        }
        if !(1..=1000).contains(&self.max_devices) {
            return Err(ApiError::bad("max_devices must be in 1..=1000"));
        }
        if !(0..=1_000_000_000_000).contains(&self.price_cents) {
            return Err(ApiError::bad("price_cents must be in 0..=1000000000000"));
        }
        let currency = self.currency.trim().to_ascii_uppercase();
        if !(3..=8).contains(&currency.len())
            || !currency.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err(ApiError::bad(
                "currency must be 3..=8 alphanumeric chars (e.g. RUB, USD)",
            ));
        }
        if !(-100_000..=100_000).contains(&self.sort_order) {
            return Err(ApiError::bad("sort_order must be in -100000..=100000"));
        }
        Ok(Self {
            code,
            name,
            description,
            quota_bytes: self.quota_bytes,
            currency,
            ..self
        })
    }
}

// ---------------------------------------------------------------------------
// Subscriber views
// ---------------------------------------------------------------------------

fn extract_warnings(value: &Value) -> Vec<String> {
    value
        .get("errors")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn local_user_value(ctx: &ApiContext, user: &crate::users::PanelUser) -> ApiResult<Value> {
    let full_key = user
        .keys
        .iter()
        .rev()
        .find(|k| k.revoked_at.is_none())
        .and_then(|key| {
            ctx.auth
                .generate_subscription_key(&ctx.template, user, key)
                .ok()
        });
    let devices: Vec<Value> = user
        .devices
        .iter()
        .map(|d| {
            json!({
                "lease_id": d.lease_id,
                "server_id": 0,
                "server_name": "local",
                "device": d.device,
                "ip": d.ip,
                "carrier": d.carrier,
                "created_at": d.created_at,
                "updated_at": d.updated_at,
            })
        })
        .collect();
    Ok(json!({
        "id": user.id,
        "name": user.name,
        "enabled": user.enabled,
        "quota_bytes": user.quota_bytes,
        "used_bytes": user.used_bytes,
        "expires_at": user.expires_at,
        "max_devices": user.max_devices,
        "created_at": user.created_at,
        "active_leases": user.active_leases,
        "full_key": full_key,
        "subscription_url": null,
        "server_usage": [],
        "devices": devices,
    }))
}

fn fetch_raw_users(ctx: &ApiContext) -> ApiResult<Vec<Value>> {
    if let Some(central) = &ctx.central {
        let state = central
            .state()
            .map_err(|e| ApiError::internal(format!("cannot read panel state: {e:#}")))?;
        Ok(state
            .get("users")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    } else {
        let users = ctx
            .auth
            .list_users()
            .map_err(|e| ApiError::internal(format!("cannot list users: {e:#}")))?;
        let mut out = Vec::with_capacity(users.len());
        for user in &users {
            out.push(local_user_value(ctx, user)?);
        }
        Ok(out)
    }
}

fn raw_user_id(raw: &Value) -> i64 {
    raw.get("id").and_then(Value::as_i64).unwrap_or(0)
}

fn find_raw_user(ctx: &ApiContext, user_id: i64) -> ApiResult<Value> {
    if user_id <= 0 {
        return Err(ApiError::bad("subscription id must be a positive integer"));
    }
    fetch_raw_users(ctx)?
        .into_iter()
        .find(|u| raw_user_id(u) == user_id)
        .ok_or_else(|| ApiError::not_found(format!("subscription #{user_id} not found")))
}

fn subscriber_status(raw: &Value, now: i64) -> &'static str {
    let enabled = raw.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let quota = raw.get("quota_bytes").and_then(Value::as_i64);
    let used = raw.get("used_bytes").and_then(Value::as_i64).unwrap_or(0);
    let expires_at = raw.get("expires_at").and_then(Value::as_i64);
    let key_present = raw
        .get("full_key")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    if !enabled {
        "disabled"
    } else if expires_at.is_some_and(|e| e > 0 && e <= now) {
        "expired"
    } else if quota.is_some_and(|q| q >= 0 && used >= q) {
        "quota_exceeded"
    } else if !key_present {
        "unavailable"
    } else {
        "active"
    }
}

fn build_subscriber(
    raw: &Value,
    meta: &SubscriberMeta,
    plan: Option<&ApiPlan>,
    detailed: bool,
) -> Value {
    let now = now_unix();
    let enabled = raw.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    let quota_bytes = raw.get("quota_bytes").and_then(Value::as_i64);
    let used_bytes = raw.get("used_bytes").and_then(Value::as_i64).unwrap_or(0);
    let expires_at = raw.get("expires_at").and_then(Value::as_i64);
    let status = subscriber_status(raw, now);
    let expires_in_seconds = expires_at.and_then(|e| if e > 0 { Some(e - now) } else { None });
    let plan_json = plan.map(|p| {
        json!({
            "id": p.id,
            "code": p.code,
            "name": p.name,
            "duration_days": p.duration_days,
            "quota_bytes": p.quota_bytes,
            "max_devices": p.max_devices,
            "price_cents": p.price_cents,
            "currency": p.currency,
        })
    });
    let mut out = json!({
        "id": raw_user_id(raw),
        "name": raw.get("name").cloned().unwrap_or(Value::Null),
        "external_id": meta.external_id,
        "enabled": enabled,
        "status": status,
        "quota_bytes": quota_bytes,
        "used_bytes": used_bytes,
        "remaining_bytes": quota_bytes.map(|q| (q - used_bytes).max(0)),
        "expires_at": expires_at,
        "expires_in_seconds": expires_in_seconds,
        "max_devices": raw.get("max_devices").cloned().unwrap_or(json!(3)),
        "active_devices": raw.get("active_leases").and_then(Value::as_i64).unwrap_or(0),
        "created_at": raw.get("created_at").cloned().unwrap_or(Value::Null),
        "plan_code": meta.plan_code,
        "plan": plan_json,
        "metadata": if meta.metadata.is_object() { meta.metadata.clone() } else { json!({}) },
        "subscription_url": raw.get("subscription_url").cloned().unwrap_or(Value::Null),
        "key": raw.get("full_key").cloned().unwrap_or(Value::Null),
    });
    if detailed {
        let servers: Vec<Value> = raw
            .get("server_usage")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|s| {
                        json!({
                            "server_id": s.get("server_id").cloned().unwrap_or(Value::Null),
                            "server_name": s.get("server_name").cloned().unwrap_or(Value::Null),
                            "used_bytes": s.get("used_bytes").cloned().unwrap_or(json!(0)),
                            "active_devices": s.get("active_leases").cloned().unwrap_or(json!(0)),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let devices: Vec<Value> = raw
            .get("devices")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|d| {
                        json!({
                            "lease_id": d.get("lease_id").cloned().unwrap_or(Value::Null),
                            "server_id": d.get("server_id").cloned().unwrap_or(Value::Null),
                            "server_name": d.get("server_name").cloned().unwrap_or(Value::Null),
                            "device": d.get("device").cloned().unwrap_or(Value::Null),
                            "ip": d.get("ip").cloned().unwrap_or(Value::Null),
                            "carrier": d.get("carrier").cloned().unwrap_or(Value::Null),
                            "created_at": d.get("created_at").cloned().unwrap_or(Value::Null),
                            "updated_at": d.get("updated_at").cloned().unwrap_or(Value::Null),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("servers".to_string(), json!(servers));
            obj.insert("devices".to_string(), json!(devices));
        }
    }
    out
}

fn get_subscriber(ctx: &ApiContext, user_id: i64) -> ApiResult<Value> {
    let raw = find_raw_user(ctx, user_id)?;
    let meta = ctx.store.get_meta(user_id)?;
    let plan = match meta.plan_code.as_deref() {
        Some(code) => ctx.store.get_plan_by_ref(code)?,
        None => None,
    };
    Ok(build_subscriber(&raw, &meta, plan.as_ref(), true))
}

fn list_subscribers(ctx: &ApiContext, query: &HashMap<String, String>) -> ApiResult<Value> {
    let raw_users = fetch_raw_users(ctx)?;
    let metas = ctx.store.all_meta()?;
    let plans = ctx.store.list_plans(true)?;
    let plan_map: HashMap<String, ApiPlan> = plans
        .into_iter()
        .map(|p| (p.code.to_ascii_lowercase(), p))
        .collect();
    let now = now_unix();
    let text_query = query
        .get("query")
        .or_else(|| query.get("q"))
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let external_filter = query
        .get("external_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let status_filter = query
        .get("status")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let plan_filter = query
        .get("plan")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let expiring_before = query_i64(query, "expiring_before")?;
    let limit = query_i64(query, "limit")?.unwrap_or(50).clamp(1, 200) as usize;
    let offset = query_i64(query, "offset")?.unwrap_or(0).max(0) as usize;

    let mut filtered: Vec<Value> = Vec::new();
    for raw in raw_users {
        let id = raw_user_id(&raw);
        let meta = metas.get(&id).cloned().unwrap_or_default();
        let name = raw
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        let plan_code = meta.plan_code.clone().unwrap_or_default();
        if let Some(q) = &text_query {
            let id_str = id.to_string();
            let ext = meta.external_id.clone().unwrap_or_default().to_lowercase();
            if !name.contains(q) && !id_str.contains(q) && !ext.contains(q) {
                continue;
            }
        }
        if let Some(ext) = &external_filter {
            if meta.external_id.as_deref() != Some(ext.as_str()) {
                continue;
            }
        }
        if let Some(plan) = &plan_filter {
            if plan_code.to_lowercase() != *plan {
                continue;
            }
        }
        if let Some(status) = &status_filter {
            if subscriber_status(&raw, now) != status.as_str() {
                continue;
            }
        }
        if let Some(before) = expiring_before {
            let expires = raw.get("expires_at").and_then(Value::as_i64);
            if !expires.is_some_and(|e| e > 0 && e <= before) {
                continue;
            }
        }
        let plan = if plan_code.is_empty() {
            None
        } else {
            plan_map.get(&plan_code.to_lowercase())
        };
        filtered.push(build_subscriber(&raw, &meta, plan, false));
    }
    let total = filtered.len();
    let page: Vec<Value> = filtered.into_iter().skip(offset).take(limit).collect();
    Ok(json!({
        "ok": true,
        "subscriptions": page,
        "total": total,
        "limit": limit,
        "offset": offset,
    }))
}

// ---------------------------------------------------------------------------
// Mutations on subscribers
// ---------------------------------------------------------------------------

async fn create_subscriber(ctx: &ApiContext, body: &Map<String, Value>) -> ApiResult<(u16, Value)> {
    let external_id = match opt_string(body, "external_id")? {
        Some(Some(v)) => {
            let v = v.trim().to_string();
            if v.is_empty() {
                None
            } else if v.chars().count() > 128 {
                return Err(ApiError::bad("external_id must be at most 128 characters"));
            } else {
                Some(v)
            }
        }
        _ => None,
    };
    let name = match body.get("name").and_then(Value::as_str) {
        Some(v) => validate_name(v)?,
        None => match external_id.as_deref() {
            Some(ext) => validate_name(ext)?,
            None => return Err(ApiError::bad("field name is required")),
        },
    };
    let plan = match plan_ref_from_map(body)? {
        Some(reference) => {
            let plan = ctx
                .store
                .get_plan_by_ref(&reference)?
                .ok_or_else(|| ApiError::bad(format!("plan {reference:?} not found")))?;
            if !plan.enabled {
                return Err(ApiError::bad(format!("plan {:?} is disabled", plan.code)));
            }
            Some(plan)
        }
        None => None,
    };
    let metadata = parse_metadata(body)?.unwrap_or_else(|| json!({}));
    let explicit_days = match body.get("duration_days") {
        None | Some(Value::Null) => None,
        Some(v) => Some(validate_days(v.as_i64().ok_or_else(|| {
            ApiError::bad("field duration_days must be an integer")
        })?)?),
    };
    let expires_at = match opt_i64(body, "expires_at")? {
        Some(Some(v)) => Some(validate_expires_at(v)?),
        Some(None) => None,
        None => {
            let days = explicit_days.or_else(|| plan.as_ref().map(|p| p.duration_days));
            match days {
                Some(days) => Some(
                    now_unix()
                        .checked_add(days.checked_mul(86_400).unwrap_or(0))
                        .ok_or_else(|| ApiError::bad("expiry timestamp overflow"))?,
                ),
                None => None,
            }
        }
    };
    let quota_bytes = match opt_i64(body, "quota_bytes")? {
        Some(Some(v)) => Some(validate_quota(v)?),
        Some(None) => None,
        None => plan.as_ref().and_then(|p| p.quota_bytes),
    };
    let max_devices = match body.get("max_devices") {
        Some(Value::Null) | None => plan.as_ref().map(|p| p.max_devices).unwrap_or(3),
        Some(v) => validate_max_devices(
            v.as_i64()
                .ok_or_else(|| ApiError::bad("field max_devices must be an integer"))?,
        )?,
    };
    if let Some(ext) = &external_id {
        let existing = ctx.store.all_meta()?.into_iter().find_map(|(uid, m)| {
            if m.external_id.as_deref() == Some(ext.as_str()) {
                Some(uid)
            } else {
                None
            }
        });
        if let Some(other) = existing {
            return Err(ApiError::conflict(format!(
                "external_id {ext:?} is already used by subscription #{other}"
            )));
        }
    }

    let (user_id, warnings) = if let Some(central) = &ctx.central {
        let (value, errors) = central
            .create_user(&name, quota_bytes, expires_at, max_devices)
            .await
            .map_err(|e| ApiError::bad(format!("cannot create subscription: {e:#}")))?;
        let id = value
            .get("user")
            .and_then(|u| u.get("id"))
            .and_then(Value::as_i64)
            .ok_or_else(|| ApiError::internal("created user id is missing"))?;
        (id, errors)
    } else {
        let id = ctx
            .auth
            .create_user(&name, quota_bytes, expires_at, max_devices)
            .map_err(|e| ApiError::bad(format!("cannot create subscription: {e:#}")))?;
        ctx.auth
            .create_key(id, Some("main"))
            .map_err(|e| ApiError::bad(format!("cannot create user key: {e:#}")))?;
        (id, Vec::new())
    };

    let meta = SubscriberMeta {
        external_id,
        plan_code: plan.as_ref().map(|p| p.code.clone()),
        metadata,
        updated_at: now_unix(),
    };
    if let Err(e) = ctx.store.save_meta(user_id, &meta) {
        // Roll back the created user so uniqueness/metadata failures do not
        // leave an orphaned subscription behind.
        if let Some(central) = &ctx.central {
            let _ = central.delete_user(user_id).await;
        } else {
            let _ = ctx.auth.delete_user(user_id);
        }
        return Err(e);
    }
    let subscription = get_subscriber(ctx, user_id)?;
    let mut response = json!({"ok": true, "subscription": subscription});
    if !warnings.is_empty() {
        response["warnings"] = json!(warnings);
    }
    Ok((201, response))
}

async fn update_subscriber_fields(
    ctx: &ApiContext,
    user_id: i64,
    name: Option<&str>,
    enabled: Option<bool>,
    quota_bytes: Option<Option<i64>>,
    expires_at: Option<Option<i64>>,
    max_devices: Option<i64>,
) -> ApiResult<Vec<String>> {
    if let Some(central) = &ctx.central {
        let value = central
            .update_user(user_id, name, enabled, quota_bytes, expires_at, max_devices)
            .await
            .map_err(|e| {
                let msg = format!("{e:#}");
                if msg.contains("not found") {
                    ApiError::not_found(format!("subscription #{user_id} not found"))
                } else {
                    ApiError::bad(msg)
                }
            })?;
        Ok(extract_warnings(&value))
    } else {
        ctx.auth
            .update_user(user_id, name, enabled, quota_bytes, expires_at, max_devices)
            .map_err(|e| {
                let msg = format!("{e:#}");
                if msg.contains("not found") {
                    ApiError::not_found(format!("subscription #{user_id} not found"))
                } else {
                    ApiError::bad(msg)
                }
            })?;
        Ok(Vec::new())
    }
}

async fn reset_subscriber_usage(ctx: &ApiContext, user_id: i64) -> ApiResult<Vec<String>> {
    if let Some(central) = &ctx.central {
        let value = central
            .reset_usage(user_id)
            .await
            .map_err(|e| ApiError::bad(format!("cannot reset traffic: {e:#}")))?;
        Ok(extract_warnings(&value))
    } else {
        ctx.auth
            .reset_usage(user_id)
            .map_err(|e| ApiError::internal(format!("cannot reset traffic: {e:#}")))?;
        Ok(Vec::new())
    }
}

async fn kick_subscriber(ctx: &ApiContext, user_id: i64) -> ApiResult<Vec<String>> {
    if let Some(central) = &ctx.central {
        let value = central
            .kick_user(user_id)
            .await
            .map_err(|e| ApiError::bad(format!("cannot kick sessions: {e:#}")))?;
        Ok(extract_warnings(&value))
    } else {
        ctx.auth
            .kick_user(user_id)
            .map_err(|e| ApiError::internal(format!("cannot kick sessions: {e:#}")))?;
        Ok(Vec::new())
    }
}

async fn delete_subscriber(ctx: &ApiContext, user_id: i64) -> ApiResult<Vec<String>> {
    let warnings = if let Some(central) = &ctx.central {
        let value = central
            .delete_user(user_id)
            .await
            .map_err(|e| ApiError::bad(format!("cannot delete subscription: {e:#}")))?;
        extract_warnings(&value)
    } else {
        ctx.auth
            .delete_user(user_id)
            .map_err(|e| ApiError::bad(format!("cannot delete subscription: {e:#}")))?;
        Vec::new()
    };
    ctx.store.delete_meta(user_id)?;
    Ok(warnings)
}

async fn patch_subscriber(
    ctx: &ApiContext,
    user_id: i64,
    body: &Map<String, Value>,
) -> ApiResult<Value> {
    // Ensure the subscriber exists before preparing any optional validation.
    let current = find_raw_user(ctx, user_id)?;
    let _ = current;
    let name_owned = match opt_string(body, "name")? {
        Some(Some(v)) => Some(validate_name(&v)?),
        Some(None) => return Err(ApiError::bad("field name cannot be null")),
        None => None,
    };
    let enabled = opt_bool(body, "enabled")?;
    let quota_patch = match opt_i64(body, "quota_bytes")? {
        Some(Some(v)) => Some(Some(validate_quota(v)?)),
        Some(None) => Some(None),
        None => None,
    };
    let expires_patch = match opt_i64(body, "expires_at")? {
        Some(Some(v)) => Some(Some(validate_expires_at(v)?)),
        Some(None) => Some(None),
        None => None,
    };
    let max_devices = match body.get("max_devices") {
        None | Some(Value::Null) => None,
        Some(v) => Some(validate_max_devices(v.as_i64().ok_or_else(|| {
            ApiError::bad("field max_devices must be an integer")
        })?)?),
    };
    let external_patch = opt_string(body, "external_id")?;
    let metadata_patch = parse_metadata(body)?;
    let meta_update = external_patch.is_some() || metadata_patch.is_some();
    let mut meta = ctx.store.get_meta(user_id)?;
    if let Some(ext_opt) = external_patch {
        let ext = ext_opt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ext) = &ext {
            if ext.chars().count() > 128 {
                return Err(ApiError::bad("external_id must be at most 128 characters"));
            }
        }
        meta.external_id = ext;
    }
    if let Some(metadata) = metadata_patch {
        meta.metadata = metadata;
    }
    if meta_update {
        ctx.store.save_meta(user_id, &meta)?;
    }
    let warnings = update_subscriber_fields(
        ctx,
        user_id,
        name_owned.as_deref(),
        enabled,
        quota_patch,
        expires_patch,
        max_devices,
    )
    .await?;
    let subscription = get_subscriber(ctx, user_id)?;
    let mut response = json!({"ok": true, "subscription": subscription});
    if !warnings.is_empty() {
        response["warnings"] = json!(warnings);
    }
    Ok(response)
}

async fn renew_subscriber(
    ctx: &ApiContext,
    user_id: i64,
    body: &Map<String, Value>,
) -> ApiResult<(u16, Value)> {
    let raw = find_raw_user(ctx, user_id)?;
    let plan = match plan_ref_from_map(body)? {
        Some(reference) => Some(
            ctx.store
                .get_plan_by_ref(&reference)?
                .ok_or_else(|| ApiError::bad(format!("plan {reference:?} not found")))?,
        ),
        None => None,
    };
    let explicit_days = match body.get("days") {
        None | Some(Value::Null) => None,
        Some(v) => {
            Some(validate_days(v.as_i64().ok_or_else(|| {
                ApiError::bad("field days must be an integer")
            })?)?)
        }
    };
    let days = match explicit_days.or_else(|| plan.as_ref().map(|p| p.duration_days)) {
        Some(d) => d,
        None => return Err(ApiError::bad("field plan or days is required")),
    };
    let now = now_unix();
    let current_expires = raw.get("expires_at").and_then(Value::as_i64);
    let start_from = body
        .get("start_from")
        .and_then(Value::as_str)
        .unwrap_or("expiry")
        .trim()
        .to_ascii_lowercase();
    let base = match start_from.as_str() {
        "now" => now,
        "expiry" => current_expires.map(|e| e.max(now)).unwrap_or(now),
        _ => {
            return Err(ApiError::bad(
                "field start_from must be \"expiry\" or \"now\"",
            ))
        }
    };
    let new_expires = base
        .checked_add(days.checked_mul(86_400).unwrap_or(0))
        .ok_or_else(|| ApiError::bad("expiry timestamp overflow"))?;
    let enable = opt_bool(body, "enabled")?;
    let reset_traffic = match body.get("reset_traffic") {
        None | Some(Value::Null) => true,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| ApiError::bad("field reset_traffic must be a boolean"))?,
    };
    let reset_devices = match body.get("reset_devices") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| ApiError::bad("field reset_devices must be a boolean"))?,
    };
    let quota_patch = plan.as_ref().map(|p| p.quota_bytes);
    let max_devices = plan.as_ref().map(|p| p.max_devices);
    let mut warnings = update_subscriber_fields(
        ctx,
        user_id,
        None,
        enable,
        quota_patch,
        Some(Some(new_expires)),
        max_devices,
    )
    .await?;
    if reset_traffic {
        warnings.extend(reset_subscriber_usage(ctx, user_id).await?);
    }
    if reset_devices {
        warnings.extend(kick_subscriber(ctx, user_id).await?);
    }
    if let Some(plan) = &plan {
        let mut meta = ctx.store.get_meta(user_id)?;
        meta.plan_code = Some(plan.code.clone());
        ctx.store.save_meta(user_id, &meta)?;
    }
    let subscription = get_subscriber(ctx, user_id)?;
    let mut response = json!({"ok": true, "subscription": subscription});
    if !warnings.is_empty() {
        response["warnings"] = json!(warnings);
    }
    Ok((200, response))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

async fn plan_response(plan: ApiPlan, status: u16) -> ApiResult<(u16, Value)> {
    Ok((status, json!({"ok": true, "plan": plan})))
}

pub async fn route(
    ctx: &ApiContext,
    auth: &ApiAuth,
    method: &str,
    segments: &[&str],
    query: &str,
    body: &[u8],
) -> ApiResult<(u16, Value)> {
    if segments.len() < 2 || segments[0] != "api" || segments[1] != "v1" {
        return Err(ApiError::not_found("unknown API endpoint"));
    }
    let rest = &segments[2..];
    let q = parse_query(query);
    match (method, rest) {
        ("GET", ["me"]) => Ok((
            200,
            json!({
                "ok": true,
                "auth": auth.describe(),
                "version": env!("CARGO_PKG_VERSION"),
                "central": ctx.central.is_some(),
            }),
        )),

        // --- Plans ---
        ("GET", ["plans"]) => {
            auth.require("plans:read")?;
            let include_disabled = query_bool(&q, "include_disabled")?;
            if include_disabled {
                auth.require("plans:write")?;
            }
            let plans = ctx.store.list_plans(include_disabled)?;
            Ok((200, json!({"ok": true, "plans": plans})))
        }
        ("GET", ["plans", reference]) => {
            auth.require("plans:read")?;
            let plan = ctx
                .store
                .get_plan_by_ref(reference)?
                .ok_or_else(|| ApiError::not_found("plan not found"))?;
            plan_response(plan, 200).await
        }
        ("POST", ["plans"]) => {
            auth.require("plans:write")?;
            let map = parse_object(body)?;
            let input = PlanInput::from_create_map(&map)?;
            let plan = ctx.store.create_plan(&input)?;
            plan_response(plan, 201).await
        }
        ("PATCH" | "PUT", ["plans", reference]) => {
            auth.require("plans:write")?;
            let existing = ctx
                .store
                .get_plan_by_ref(reference)?
                .ok_or_else(|| ApiError::not_found("plan not found"))?;
            let map = parse_object(body)?;
            let mut input = PlanInput::from_plan(&existing);
            input.apply_updates(&map)?;
            let plan = ctx.store.update_plan(existing.id, &input)?;
            plan_response(plan, 200).await
        }
        ("DELETE", ["plans", reference]) => {
            auth.require("plans:write")?;
            let existing = ctx
                .store
                .get_plan_by_ref(reference)?
                .ok_or_else(|| ApiError::not_found("plan not found"))?;
            ctx.store.delete_plan(existing.id)?;
            Ok((200, json!({"ok": true})))
        }

        // --- API token management (master panel token only) ---
        ("GET", ["api-tokens"]) => {
            if !auth.is_master() {
                return Err(ApiError::forbidden("master panel token required"));
            }
            let tokens = ctx.store.list_tokens()?;
            Ok((200, json!({"ok": true, "tokens": tokens})))
        }
        ("POST", ["api-tokens"]) => {
            if !auth.is_master() {
                return Err(ApiError::forbidden("master panel token required"));
            }
            let map = parse_object(body)?;
            let name = map
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::bad("field name is required"))?;
            let scopes: Vec<String> = match map.get("scopes") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        let s = item
                            .as_str()
                            .ok_or_else(|| ApiError::bad("scopes must be an array of strings"))?;
                        out.push(s.to_string());
                    }
                    out
                }
                Some(_) => return Err(ApiError::bad("scopes must be an array of strings")),
            };
            let (token, secret) = ctx.store.create_token(name, &scopes)?;
            Ok((
                201,
                json!({
                    "ok": true,
                    "token": token,
                    "secret": secret,
                    "notice": "Store this secret now: it is shown only once.",
                }),
            ))
        }
        ("DELETE", ["api-tokens", id]) => {
            if !auth.is_master() {
                return Err(ApiError::forbidden("master panel token required"));
            }
            let id: i64 = id.parse().map_err(|_| ApiError::bad("invalid token id"))?;
            if !ctx.store.revoke_token(id)? {
                return Err(ApiError::not_found(
                    "API token not found or already revoked",
                ));
            }
            Ok((200, json!({"ok": true})))
        }

        // --- Subscriptions ---
        ("GET", ["subscriptions"]) | ("GET", ["users"]) => {
            auth.require("users:read")?;
            Ok((200, list_subscribers(ctx, &q)?))
        }
        ("POST", ["subscriptions"]) | ("POST", ["users"]) => {
            auth.require("users:write")?;
            let map = parse_object(body)?;
            create_subscriber(ctx, &map).await
        }
        ("GET", ["subscriptions", id]) | ("GET", ["users", id]) => {
            auth.require("users:read")?;
            let id: i64 = id
                .parse()
                .map_err(|_| ApiError::bad("invalid subscription id"))?;
            Ok((
                200,
                json!({"ok": true, "subscription": get_subscriber(ctx, id)?}),
            ))
        }
        ("PATCH" | "PUT", ["subscriptions", id]) | ("PATCH" | "PUT", ["users", id]) => {
            auth.require("users:write")?;
            let id: i64 = id
                .parse()
                .map_err(|_| ApiError::bad("invalid subscription id"))?;
            let map = parse_object(body)?;
            let value = patch_subscriber(ctx, id, &map).await?;
            Ok((200, value))
        }
        ("DELETE", ["subscriptions", id]) | ("DELETE", ["users", id]) => {
            auth.require("users:write")?;
            let id: i64 = id
                .parse()
                .map_err(|_| ApiError::bad("invalid subscription id"))?;
            let _ = find_raw_user(ctx, id)?;
            let warnings = delete_subscriber(ctx, id).await?;
            let mut response = json!({"ok": true});
            if !warnings.is_empty() {
                response["warnings"] = json!(warnings);
            }
            Ok((200, response))
        }
        ("POST", ["subscriptions", id, "renew"]) | ("POST", ["users", id, "renew"]) => {
            auth.require("users:write")?;
            let id: i64 = id
                .parse()
                .map_err(|_| ApiError::bad("invalid subscription id"))?;
            let map = parse_object(body)?;
            renew_subscriber(ctx, id, &map).await
        }
        ("POST", ["subscriptions", id, "reset-traffic"])
        | ("POST", ["users", id, "reset-traffic"])
        | ("POST", ["subscriptions", id, "reset-usage"])
        | ("POST", ["users", id, "reset-usage"]) => {
            auth.require("users:write")?;
            let id: i64 = id
                .parse()
                .map_err(|_| ApiError::bad("invalid subscription id"))?;
            let _ = find_raw_user(ctx, id)?;
            let warnings = reset_subscriber_usage(ctx, id).await?;
            let mut response = json!({"ok": true});
            if !warnings.is_empty() {
                response["warnings"] = json!(warnings);
            }
            Ok((200, response))
        }
        ("POST", ["subscriptions", id, "kick"]) | ("POST", ["users", id, "kick"]) => {
            auth.require("users:write")?;
            let id: i64 = id
                .parse()
                .map_err(|_| ApiError::bad("invalid subscription id"))?;
            let _ = find_raw_user(ctx, id)?;
            let warnings = kick_subscriber(ctx, id).await?;
            let mut response = json!({"ok": true});
            if !warnings.is_empty() {
                response["warnings"] = json!(warnings);
            }
            Ok((200, response))
        }
        ("POST", ["subscriptions", id, "rekey"]) | ("POST", ["users", id, "rekey"]) => {
            auth.require("users:write")?;
            let id: i64 = id
                .parse()
                .map_err(|_| ApiError::bad("invalid subscription id"))?;
            let _ = find_raw_user(ctx, id)?;
            let warnings = if let Some(central) = &ctx.central {
                let value = central
                    .rekey_user(id)
                    .await
                    .map_err(|e| ApiError::bad(format!("cannot rekey subscription: {e:#}")))?;
                extract_warnings(&value)
            } else {
                ctx.auth
                    .rekey_user(id)
                    .map_err(|e| ApiError::bad(format!("cannot rekey subscription: {e:#}")))?;
                Vec::new()
            };
            let subscription = get_subscriber(ctx, id)?;
            let mut response = json!({"ok": true, "subscription": subscription});
            if !warnings.is_empty() {
                response["warnings"] = json!(warnings);
            }
            Ok((200, response))
        }
        ("POST", ["subscriptions", id, "devices", lease, "kick"])
        | ("POST", ["users", id, "devices", lease, "kick"]) => {
            auth.require("users:write")?;
            let id: i64 = id
                .parse()
                .map_err(|_| ApiError::bad("invalid subscription id"))?;
            let _ = find_raw_user(ctx, id)?;
            let lease = lease.trim();
            if lease.is_empty() {
                return Err(ApiError::bad("lease id is empty"));
            }
            let warnings = if let Some(central) = &ctx.central {
                let value = central.kick_device(id, lease).await.map_err(|e| {
                    let msg = format!("{e:#}");
                    if msg.contains("not found") {
                        ApiError::not_found(msg)
                    } else {
                        ApiError::bad(msg)
                    }
                })?;
                extract_warnings(&value)
            } else {
                let user = ctx
                    .auth
                    .get_user(id)
                    .map_err(|e| ApiError::bad(format!("{e:#}")))?;
                if !user.devices.iter().any(|d| d.lease_id == lease) {
                    return Err(ApiError::not_found("device not found"));
                }
                ctx.auth
                    .kick_lease_for_user(id, lease)
                    .map_err(|e| ApiError::internal(format!("cannot kick device: {e:#}")))?;
                Vec::new()
            };
            let mut response = json!({"ok": true});
            if !warnings.is_empty() {
                response["warnings"] = json!(warnings);
            }
            Ok((200, response))
        }

        _ => Err(ApiError::not_found("unknown API endpoint")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("atp-api-test-{name}-{}.db", random_hex(6)))
    }

    #[test]
    fn token_lifecycle() {
        let path = temp_db("tokens");
        let store = ApiStore::new(&path).unwrap();
        let (token, secret) = store
            .create_token("telegram-bot", &["users:read".into(), "users:write".into()])
            .unwrap();
        assert!(secret.starts_with("atp_"));
        assert_eq!(token.scopes, vec!["users:read", "users:write"]);
        let verified = store.verify_token(&secret).unwrap().unwrap();
        assert_eq!(verified.name, "telegram-bot");
        assert!(verified.scopes.contains(&"users:write".to_string()));
        assert!(store.list_tokens().unwrap()[0].last_used_at.is_some());
        assert!(store.revoke_token(token.id).unwrap());
        assert!(store.verify_token(&secret).unwrap().is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn plan_crud_and_validation() {
        let path = temp_db("plans");
        let store = ApiStore::new(&path).unwrap();
        let mut input = PlanInput {
            code: "Month_100GB".into(),
            name: "Месяц 100 ГБ".into(),
            description: "30 дней".into(),
            duration_days: 30,
            quota_bytes: Some(100 * 1024 * 1024 * 1024),
            max_devices: 3,
            price_cents: 19900,
            currency: "rub".into(),
            enabled: true,
            sort_order: 1,
        };
        let created = store.create_plan(&input).unwrap();
        assert_eq!(created.code, "month_100gb");
        assert_eq!(created.currency, "RUB");
        assert!(store.get_plan_by_ref("MONTH_100GB").unwrap().is_some());
        assert!(store.get_plan_by_ref("missing").unwrap().is_none());
        input.name = "Месяц 200 ГБ".into();
        input.code = "month_200gb".into();
        input.quota_bytes = Some(200 * 1024 * 1024 * 1024);
        let updated = store.update_plan(created.id, &input).unwrap();
        assert_eq!(updated.code, "month_200gb");
        assert_eq!(updated.name, "Месяц 200 ГБ");
        assert!(store.delete_plan(created.id).unwrap());
        assert!(store.get_plan_by_ref("month_200gb").unwrap().is_none());
        input.code = "bad code!".into();
        assert!(store.create_plan(&input).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn subscriber_meta_uniqueness() {
        let path = temp_db("meta");
        let store = ApiStore::new(&path).unwrap();
        let meta = SubscriberMeta {
            external_id: Some("tg:42".into()),
            plan_code: Some("month_100gb".into()),
            metadata: json!({"telegram": 42}),
            updated_at: 0,
        };
        store.save_meta(1, &meta).unwrap();
        let loaded = store.get_meta(1).unwrap();
        assert_eq!(loaded.external_id.as_deref(), Some("tg:42"));
        assert_eq!(loaded.metadata["telegram"], 42);
        assert_eq!(store.all_meta().unwrap().len(), 1);
        let err = store.save_meta(2, &meta).unwrap_err();
        assert_eq!(err.status, 409);
        store.delete_meta(1).unwrap();
        assert!(store.get_meta(1).unwrap().external_id.is_none());
        let _ = std::fs::remove_file(&path);
    }
}
