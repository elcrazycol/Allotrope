//! Subscription keys (`ATP1-...`).
//!
//! A key carries one subscription with one or more servers. Every server has
//! its own name, hostname/port, Ed25519 identity, carrier settings and L3
//! tunnel addresses. Version 1 single-server keys are still accepted and are
//! transparently converted into a one-server subscription.
//!
//! Version 2 payload (base64url JSON after `ATP1-`):
//! `{ "v": 2, "name": "My subscription", "servers": [ { "name": "...", ... } ] }`

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::client::CarrierArgs;

pub const KEY_PREFIX: &str = "ATP1-";
pub const PROFILE_VERSION: u8 = 2;
/// Hard cap to keep keys small and UIs sane.
pub const MAX_SERVERS: usize = 64;
const DEFAULT_NETMASK: &str = "255.255.255.0";
const DEFAULT_MTU: u16 = 1280;
const DEFAULT_FEC: &str = "4+1";
const DEFAULT_WS_PATH: &str = "/api/events";

fn default_v() -> u8 {
    PROFILE_VERSION
}
fn default_name() -> String {
    "Allotrope".to_string()
}
fn default_port() -> u16 {
    443
}
fn default_carrier() -> String {
    "tls".to_string()
}
fn default_ws_path() -> String {
    DEFAULT_WS_PATH.to_string()
}
fn default_media_profile() -> String {
    "voice".to_string()
}
fn default_netmask() -> String {
    DEFAULT_NETMASK.to_string()
}
fn default_mtu() -> u16 {
    DEFAULT_MTU
}
fn default_fec() -> String {
    DEFAULT_FEC.to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsProfile {
    pub sni: String,
    #[serde(default = "default_ws_path")]
    pub path: String,
    pub address: String,
    pub peer: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaProfile {
    #[serde(default = "default_media_profile")]
    pub media_profile: String,
    pub address: String,
    pub peer: String,
}

/// One server inside a subscription.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerProfile {
    #[serde(default = "default_name")]
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub pubkey: String,
    /// Default carrier: `tls` or `media`.
    #[serde(default = "default_carrier")]
    pub carrier: String,
    pub tls: TlsProfile,
    pub media: MediaProfile,
    #[serde(default = "default_netmask")]
    pub netmask: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_fec")]
    pub fec: String,
}

/// Subscription: a display name plus an ordered list of servers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default = "default_v")]
    pub v: u8,
    #[serde(default = "default_name")]
    pub name: String,
    pub servers: Vec<ServerProfile>,
}

/// Old v1 single-server payload, accepted on decode for backward compatibility.
#[derive(Deserialize)]
struct LegacyProfileV1 {
    #[serde(default = "default_v")]
    v: u8,
    #[serde(default = "default_name")]
    name: String,
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    pubkey: String,
    #[serde(default = "default_carrier")]
    carrier: String,
    tls: TlsProfile,
    media: MediaProfile,
    #[serde(default = "default_netmask")]
    netmask: String,
    #[serde(default = "default_mtu")]
    mtu: u16,
    #[serde(default = "default_fec")]
    fec: String,
}

/// L3 launch parameters for one carrier and one server.
#[derive(Clone, Debug)]
pub struct L3Profile {
    /// Server display name (for status/UI).
    pub name: String,
    pub carrier: String,
    pub server: String,
    pub pubkey: String,
    pub tls_sni: Option<String>,
    pub ws_path: String,
    pub media_profile: String,
    pub address: String,
    pub peer: String,
    pub netmask: String,
    pub mtu: u16,
    pub fec: String,
}

impl ServerProfile {
    pub fn default_for(host: &str, pubkey: &str, name: &str) -> Self {
        Self {
            name: name.to_string(),
            host: host.to_string(),
            port: 443,
            pubkey: pubkey.to_string(),
            carrier: default_carrier(),
            tls: TlsProfile {
                sni: host.to_string(),
                path: default_ws_path(),
                address: "10.7.0.2".to_string(),
                peer: "10.7.0.1".to_string(),
            },
            media: MediaProfile {
                media_profile: default_media_profile(),
                address: "10.8.0.2".to_string(),
                peer: "10.8.0.1".to_string(),
            },
            netmask: default_netmask(),
            mtu: default_mtu(),
            fec: default_fec(),
        }
    }

    pub fn normalize(mut self) -> Self {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            self.name = if self.host.trim().is_empty() {
                default_name()
            } else {
                self.host.trim().to_string()
            };
        }
        if self.port == 0 {
            self.port = 443;
        }
        if self.netmask.is_empty() {
            self.netmask = DEFAULT_NETMASK.to_string();
        }
        if self.mtu == 0 {
            self.mtu = DEFAULT_MTU;
        }
        if self.fec.is_empty() {
            self.fec = DEFAULT_FEC.to_string();
        }
        if self.tls.path.is_empty() {
            self.tls.path = DEFAULT_WS_PATH.to_string();
        }
        if self.media.media_profile.is_empty() {
            self.media.media_profile = "voice".to_string();
        }
        if self.carrier.trim().is_empty() {
            self.carrier = default_carrier();
        }
        self
    }

    pub fn server(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn pubkey_bytes(&self) -> Result<[u8; 32]> {
        let bytes = hex::decode(self.pubkey.trim()).context("invalid profile pubkey hex")?;
        let len = bytes.len();
        bytes
            .try_into()
            .map_err(|_| anyhow!("invalid profile pubkey length: expected 32 bytes, got {len}"))
    }

    pub fn effective_carrier(&self, override_carrier: Option<&str>) -> Result<String> {
        let carrier = override_carrier
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.carrier.trim().to_ascii_lowercase());
        match carrier.as_str() {
            "tls" | "media" => Ok(carrier),
            other => bail!("unsupported carrier {other:?}; expected `tls` or `media`"),
        }
    }

    pub fn l3_profile(&self, override_carrier: Option<&str>) -> Result<L3Profile> {
        let carrier = self.effective_carrier(override_carrier)?;
        let (address, peer) = match carrier.as_str() {
            "tls" => (self.tls.address.clone(), self.tls.peer.clone()),
            "media" => (self.media.address.clone(), self.media.peer.clone()),
            _ => unreachable!(),
        };
        for (label, value) in [("address", &address), ("peer", &peer)] {
            let _: std::net::Ipv4Addr = value
                .parse()
                .with_context(|| format!("invalid {carrier} tunnel {label} {value:?}"))?;
        }
        let _: std::net::Ipv4Addr = self.netmask.parse().context("invalid profile netmask")?;
        Ok(L3Profile {
            name: self.name.clone(),
            carrier: carrier.clone(),
            server: self.server(),
            pubkey: self.pubkey.trim().to_string(),
            tls_sni: (carrier == "tls").then(|| self.tls.sni.clone()),
            ws_path: self.tls.path.clone(),
            media_profile: self.media.media_profile.clone(),
            address,
            peer,
            netmask: self.netmask.clone(),
            mtu: self.mtu,
            fec: self.fec.clone(),
        })
    }

    pub fn carrier_args(&self, override_carrier: Option<&str>) -> Result<CarrierArgs> {
        let carrier = self.effective_carrier(override_carrier)?;
        Ok(match carrier.as_str() {
            "tls" => CarrierArgs {
                carrier: "tls".to_string(),
                sni: Some(self.tls.sni.clone()),
                tls_ca: None,
                ws_path: self.tls.path.clone(),
                media_profile: "plain".to_string(),
            },
            "media" => CarrierArgs {
                carrier: "media".to_string(),
                sni: None,
                tls_ca: None,
                ws_path: self.tls.path.clone(),
                media_profile: self.media.media_profile.clone(),
            },
            _ => unreachable!(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            bail!("server name is empty");
        }
        if self.name.chars().count() > 64 {
            bail!("server name is too long (max 64 chars)");
        }
        if self.host.trim().is_empty() {
            bail!("profile host is empty");
        }
        if self.port == 0 {
            bail!("profile port is 0");
        }
        self.pubkey_bytes()?;
        let carrier = self.effective_carrier(None)?;
        self.l3_profile(Some(&carrier))?;
        if carrier == "tls" && self.tls.sni.trim().is_empty() {
            bail!("profile TLS SNI is empty");
        }
        Ok(())
    }
}

impl Profile {
    /// Normalize names/fields and make server display names unique.
    pub fn normalize(mut self) -> Self {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            self.name = default_name();
        }
        let mut out = Vec::with_capacity(self.servers.len());
        let mut used: HashSet<String> = HashSet::new();
        for server in self.servers.into_iter().map(ServerProfile::normalize) {
            let base = server.name.clone();
            let mut candidate = base.clone();
            let mut n = 2usize;
            while used.contains(&candidate) {
                candidate = format!("{base} {n}");
                n += 1;
            }
            used.insert(candidate.clone());
            let mut server = server;
            server.name = candidate;
            out.push(server);
        }
        if self.v == 0 {
            self.v = PROFILE_VERSION;
        }
        self.servers = out;
        self
    }

    pub fn server(&self, name: &str) -> Option<&ServerProfile> {
        self.servers.iter().find(|s| s.name == name)
    }

    pub fn first_server(&self) -> Option<&ServerProfile> {
        self.servers.first()
    }

    /// Merge one or more subscriptions/keys into a single multi-server profile.
    /// Identical servers (host+port+pubkey) are kept once; duplicate names get
    /// a numeric suffix so selection can be stored by name.
    pub fn merge(profiles: Vec<Profile>, subscription_name: Option<&str>) -> Result<Profile> {
        if profiles.is_empty() {
            bail!("nothing to merge: no subscription keys");
        }
        let mut servers: Vec<ServerProfile> = Vec::new();
        let mut seen: HashSet<(String, u16, String)> = HashSet::new();
        for profile in profiles {
            for server in profile.servers {
                let key = (
                    server.host.trim().to_ascii_lowercase(),
                    server.port,
                    server.pubkey.trim().to_ascii_lowercase(),
                );
                if seen.insert(key) {
                    servers.push(server);
                }
            }
        }
        if servers.is_empty() {
            bail!("nothing to merge: no servers found");
        }
        let default_name = profiles_name_or_default(subscription_name);
        let profile = Profile {
            v: PROFILE_VERSION,
            name: default_name,
            servers,
        }
        .normalize();
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != PROFILE_VERSION {
            bail!("unsupported profile version {}", self.v);
        }
        if self.name.trim().is_empty() {
            bail!("subscription name is empty");
        }
        if self.servers.is_empty() {
            bail!("subscription has no servers");
        }
        if self.servers.len() > MAX_SERVERS {
            bail!("too many servers (max {MAX_SERVERS})");
        }
        let mut names = HashSet::new();
        for (idx, server) in self.servers.iter().enumerate() {
            server
                .validate()
                .with_context(|| format!("server #{} ({:?})", idx + 1, server.name))?;
            if !names.insert(server.name.clone()) {
                bail!("duplicate server name {:?}", server.name);
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        let json = serde_json::to_vec(self)?;
        Ok(format!("{KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    pub fn decode(key: &str) -> Result<Self> {
        let mut input = key.trim();
        // Tolerate keys pasted with surrounding text / URIs.
        if let Some(pos) = input.find(KEY_PREFIX) {
            input = &input[pos..];
        } else if let Some(rest) = input.strip_prefix("atp://") {
            input = rest;
        }
        let payload = input
            .strip_prefix(KEY_PREFIX)
            .or_else(|| input.strip_prefix("ATP1_"))
            .ok_or_else(|| anyhow!("invalid subscription key: expected prefix {KEY_PREFIX}"))?;
        let compact: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = URL_SAFE_NO_PAD
            .decode(compact.as_bytes())
            .or_else(|_| {
                base64::engine::general_purpose::STANDARD
                    .decode(compact.trim_end_matches('=').as_bytes())
            })
            .context("invalid subscription key: bad base64")?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).context("invalid subscription key: bad payload")?;

        let profile = if value.get("servers").is_some() {
            let profile: Profile =
                serde_json::from_value(value).context("invalid subscription key: bad payload")?;
            profile.normalize()
        } else {
            // Legacy v1 single-server payload.
            let legacy: LegacyProfileV1 =
                serde_json::from_value(value).context("invalid subscription key: bad payload")?;
            if legacy.v != 0 && legacy.v != 1 {
                bail!("unsupported profile version {}", legacy.v);
            }
            let server_name = if legacy.name.trim().is_empty() {
                default_name()
            } else {
                legacy.name.clone()
            };
            let server = ServerProfile {
                name: server_name.clone(),
                host: legacy.host,
                port: legacy.port,
                pubkey: legacy.pubkey,
                carrier: legacy.carrier,
                tls: legacy.tls,
                media: legacy.media,
                netmask: legacy.netmask,
                mtu: legacy.mtu,
                fec: legacy.fec,
            }
            .normalize();
            Profile {
                v: PROFILE_VERSION,
                name: server_name,
                servers: vec![server],
            }
            .normalize()
        };
        profile.validate()?;
        Ok(profile)
    }
}

fn profiles_name_or_default(name: Option<&str>) -> String {
    match name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => default_name(),
    }
}

/// Build a single-server subscription (keeps the old helper signature).
pub fn default_profile(host: &str, pubkey: &str) -> Profile {
    let name = default_name();
    Profile {
        v: PROFILE_VERSION,
        name: name.clone(),
        servers: vec![ServerProfile::default_for(host, pubkey, &name)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_server(host: &str, pubkey: &str, name: &str) -> ServerProfile {
        let mut s = ServerProfile::default_for(host, pubkey, name);
        s.media.media_profile = "voice".to_string();
        s
    }

    fn sample() -> Profile {
        let pubkey = "11".repeat(32);
        default_profile("status.example.test", &pubkey)
    }

    #[test]
    fn profile_roundtrip_and_whitespace() {
        let p = sample();
        let key = p.encode().unwrap();
        assert!(key.starts_with(KEY_PREFIX));
        let decoded = Profile::decode(&format!("  \n{key}\n")).unwrap();
        assert_eq!(decoded.v, 2);
        assert_eq!(decoded.servers.len(), 1);
        let srv = decoded.first_server().unwrap();
        assert_eq!(srv.host, "status.example.test");
        assert_eq!(srv.port, 443);
        assert_eq!(srv.pubkey, p.servers[0].pubkey);
        assert_eq!(srv.effective_carrier(None).unwrap(), "tls");
        assert_eq!(srv.effective_carrier(Some("MEDIA")).unwrap(), "media");
        let l3 = srv.l3_profile(Some("media")).unwrap();
        assert_eq!(l3.name, "Allotrope");
        assert_eq!(l3.address, "10.8.0.2");
        assert_eq!(l3.peer, "10.8.0.1");
        assert_eq!(l3.media_profile, "voice");
        let tls = srv.l3_profile(None).unwrap();
        assert_eq!(tls.address, "10.7.0.2");
        assert_eq!(tls.tls_sni.as_deref(), Some("status.example.test"));
    }

    #[test]
    fn multi_server_roundtrip_and_selection_by_name() {
        let pubkey = "22".repeat(32);
        let profile = Profile {
            v: 2,
            name: "My VPN".to_string(),
            servers: vec![
                sample_server("nl.example.test", &pubkey, "Netherlands"),
                sample_server("fi.example.test", &pubkey, "Finland"),
            ],
        }
        .normalize();
        let key = profile.encode().unwrap();
        let decoded = Profile::decode(&key).unwrap();
        assert_eq!(decoded.name, "My VPN");
        assert_eq!(decoded.servers.len(), 2);
        assert_eq!(decoded.servers[0].name, "Netherlands");
        assert_eq!(decoded.servers[1].name, "Finland");
        assert_eq!(
            decoded.server("Finland").unwrap().server(),
            "fi.example.test:443"
        );
        assert!(decoded.server("Germany").is_none());
    }

    #[test]
    fn legacy_v1_key_is_accepted() {
        let old = serde_json::json!({
            "v": 1,
            "name": "Old server",
            "host": "old.example.test",
            "port": 443,
            "pubkey": "33".repeat(32),
            "carrier": "tls",
            "tls": {"sni": "old.example.test", "path": "/api/events", "address": "10.7.0.2", "peer": "10.7.0.1"},
            "media": {"media_profile": "voice", "address": "10.8.0.2", "peer": "10.8.0.1"},
            "netmask": "255.255.255.0",
            "mtu": 1280,
            "fec": "4+1"
        });
        let key = format!(
            "{KEY_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&old).unwrap())
        );
        let p = Profile::decode(&key).unwrap();
        assert_eq!(p.v, 2);
        assert_eq!(p.servers.len(), 1);
        assert_eq!(p.servers[0].name, "Old server");
        assert_eq!(p.servers[0].host, "old.example.test");
    }

    #[test]
    fn merge_renames_duplicates_and_dedups_same_server() {
        let pk1 = "44".repeat(32);
        let pk2 = "55".repeat(32);
        let a = Profile {
            v: 2,
            name: "A".to_string(),
            servers: vec![sample_server("a.example.test", &pk1, "Allotrope")],
        }
        .normalize();
        let b = Profile {
            v: 2,
            name: "B".to_string(),
            servers: vec![
                sample_server("b.example.test", &pk2, "Allotrope"),
                sample_server("a.example.test", &pk1, "Duplicate"),
            ],
        }
        .normalize();
        let merged = Profile::merge(vec![a, b], Some("All servers")).unwrap();
        assert_eq!(merged.name, "All servers");
        assert_eq!(merged.servers.len(), 2);
        assert_eq!(merged.servers[0].name, "Allotrope");
        assert_eq!(merged.servers[1].name, "Allotrope 2");
        assert_eq!(merged.servers[1].host, "b.example.test");
    }

    #[test]
    fn profile_rejects_garbage_and_bad_fields() {
        assert!(Profile::decode("not-a-key").is_err());
        assert!(Profile::decode("ATP1-AAAA").is_err());
        let mut p = sample();
        p.servers[0].pubkey = "zz".repeat(32);
        assert!(p.encode().is_err());
        let mut p = sample();
        p.servers[0].carrier = "quic".to_string();
        assert!(p.encode().is_err());
        let key = sample().encode().unwrap();
        let mut raw: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(key.strip_prefix(KEY_PREFIX).unwrap())
                .unwrap(),
        )
        .unwrap();
        raw["v"] = serde_json::json!(99);
        let bad = format!(
            "{KEY_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&raw).unwrap())
        );
        assert!(Profile::decode(&bad).is_err());
    }
}
