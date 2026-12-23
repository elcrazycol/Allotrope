//! Subscription profile keys (`ATP1-...`).
//!
//! A single compact string carries everything a client needs: server
//! hostname / port, Ed25519 identity, TLS/WS and media carrier parameters and
//! L3 tunnel addresses. Both desktop and mobile clients paste/scan the same
//! key; parsing lives here so every platform accepts the same format.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::client::CarrierArgs;

pub const KEY_PREFIX: &str = "ATP1-";
const DEFAULT_NETMASK: &str = "255.255.255.0";
const DEFAULT_MTU: u16 = 1280;
const DEFAULT_FEC: &str = "4+1";
const DEFAULT_WS_PATH: &str = "/api/events";

fn default_v() -> u8 {
    1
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsProfile {
    pub sni: String,
    #[serde(default = "default_ws_path")]
    pub path: String,
    pub address: String,
    pub peer: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MediaProfile {
    #[serde(default = "default_media_profile")]
    pub media_profile: String,
    pub address: String,
    pub peer: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default = "default_v")]
    pub v: u8,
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

/// L3 launch parameters for one carrier.
#[derive(Clone, Debug)]
pub struct L3Profile {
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

impl Profile {
    pub fn normalize(mut self) -> Self {
        if self.v == 0 {
            self.v = 1;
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
        let netmask: std::net::Ipv4Addr =
            self.netmask.parse().context("invalid profile netmask")?;
        let _ = netmask;
        Ok(L3Profile {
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
        if self.v != 1 {
            bail!("unsupported profile version {}", self.v);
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
        if let Some(ca) = self.carrier_args(None)?.tls_ca {
            let _ = ca;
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
        // Tolerate keys pasted with URIs / whitespace.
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
        let profile: Profile =
            serde_json::from_slice(&bytes).context("invalid subscription key: bad payload")?;
        let profile = profile.normalize();
        profile.validate()?;
        Ok(profile)
    }
}

pub fn default_profile(host: &str, pubkey: &str) -> Profile {
    Profile {
        v: 1,
        name: default_name(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Profile {
        let pubkey = "11".repeat(32);
        let mut p = default_profile("status.example.test", &pubkey);
        p.media.media_profile = "voice".to_string();
        p
    }

    #[test]
    fn profile_roundtrip_and_whitespace() {
        let p = sample();
        let key = p.encode().unwrap();
        assert!(key.starts_with(KEY_PREFIX));
        let decoded = Profile::decode(&format!("  \n{key}\n")).unwrap();
        assert_eq!(decoded.host, "status.example.test");
        assert_eq!(decoded.port, 443);
        assert_eq!(decoded.pubkey, p.pubkey);
        assert_eq!(decoded.effective_carrier(None).unwrap(), "tls");
        assert_eq!(decoded.effective_carrier(Some("MEDIA")).unwrap(), "media");
        let l3 = decoded.l3_profile(Some("media")).unwrap();
        assert_eq!(l3.address, "10.8.0.2");
        assert_eq!(l3.peer, "10.8.0.1");
        assert_eq!(l3.media_profile, "voice");
        let tls = decoded.l3_profile(None).unwrap();
        assert_eq!(tls.address, "10.7.0.2");
        assert_eq!(tls.tls_sni.as_deref(), Some("status.example.test"));
    }

    #[test]
    fn profile_rejects_garbage_and_bad_fields() {
        assert!(Profile::decode("not-a-key").is_err());
        assert!(Profile::decode("ATP1-AAAA").is_err());
        let mut p = sample();
        p.pubkey = "zz".repeat(32);
        assert!(p.encode().is_err());
        let mut p = sample();
        p.carrier = "quic".to_string();
        assert!(p.encode().is_err());
        let key = sample().encode().unwrap();
        let mut raw: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(key.strip_prefix(KEY_PREFIX).unwrap())
                .unwrap(),
        )
        .unwrap();
        raw["v"] = serde_json::json!(2);
        let bad = format!(
            "{KEY_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&raw).unwrap())
        );
        assert!(Profile::decode(&bad).is_err());
    }
}
