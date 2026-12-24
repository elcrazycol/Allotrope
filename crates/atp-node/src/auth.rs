//! Per-user authentication codec and server-side authenticator interface.
//!
//! Auth frames are ordinary encrypted ATP frames (`FrameType::Auth`,
//! `AuthOk`, `AuthFail`) exchanged immediately after the OSH handshake (and
//! again after a ticket resume). The token never appears on the wire in
//! plaintext outside the ATP session.

use std::net::Ipv4Addr;
use std::sync::Arc;

pub const MAX_TOKEN_LEN: usize = 512;
pub const MAX_REASON_LEN: usize = 512;

/// Client -> server auth request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthRequest {
    pub token: String,
    /// Desired tunnel IP (used when reconnecting an existing TUN session).
    pub requested_ip: Option<Ipv4Addr>,
}

impl AuthRequest {
    pub fn encode(&self) -> Vec<u8> {
        let token = self.token.as_bytes();
        let token_len = token.len().min(MAX_TOKEN_LEN);
        let mut out =
            Vec::with_capacity(3 + token_len + if self.requested_ip.is_some() { 4 } else { 0 });
        out.extend_from_slice(&(token_len as u16).to_be_bytes());
        out.extend_from_slice(&token[..token_len]);
        match self.requested_ip {
            Some(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            None => out.push(0),
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() < 3 {
            return Err("short auth request");
        }
        let token_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if token_len > MAX_TOKEN_LEN || buf.len() < 3 + token_len {
            return Err("bad auth token length");
        }
        let token = std::str::from_utf8(&buf[2..2 + token_len])
            .map_err(|_| "auth token is not utf-8")?
            .to_string();
        let flag = buf[2 + token_len];
        let rest = &buf[3 + token_len..];
        let requested_ip = match flag {
            0 if rest.is_empty() => None,
            1 if rest.len() == 4 => Some(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3])),
            _ => return Err("bad auth requested_ip"),
        };
        Ok(Self {
            token,
            requested_ip,
        })
    }
}

/// Server -> client auth success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthOk {
    pub assigned_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
}

impl AuthOk {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8);
        out.extend_from_slice(&self.assigned_ip.octets());
        out.extend_from_slice(&self.peer_ip.octets());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() != 8 {
            return Err("bad auth ok length");
        }
        Ok(Self {
            assigned_ip: Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]),
            peer_ip: Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
        })
    }
}

/// Server -> client auth failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthFail {
    pub reason: String,
}

impl AuthFail {
    pub fn encode(&self) -> Vec<u8> {
        let bytes = self.reason.as_bytes();
        let len = bytes.len().min(MAX_REASON_LEN);
        let mut out = Vec::with_capacity(2 + len);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&bytes[..len]);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() < 2 {
            return Err("short auth fail");
        }
        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if len > MAX_REASON_LEN || buf.len() < 2 + len {
            return Err("bad auth fail length");
        }
        let reason = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
        Ok(Self { reason })
    }
}

/// Result of server-side token authorization.
#[derive(Clone, Debug)]
pub struct AuthGrant {
    pub user_id: i64,
    pub lease_id: String,
    pub assigned_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
}

/// Periodic decision for an active authenticated session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthDecision {
    Continue,
    Kick(String),
}

/// Server-side authenticator abstraction implemented by the user database.
/// Methods are synchronous because they perform short SQLite transactions.
pub trait Authenticator: Send + Sync {
    fn authorize(&self, token: &str, requested_ip: Option<Ipv4Addr>) -> Result<AuthGrant, String>;
    /// Add `bytes` of traffic to the user's counter and refresh the lease.
    fn refresh(&self, lease_id: &str, bytes: u64) -> AuthDecision;
    /// Release a lease when the session/node ends.
    fn release(&self, lease_id: &str);
    /// Attach a human-readable device name to a lease (optional extension).
    fn set_device(&self, _lease_id: &str, _device: &str) {}
}

pub type SharedAuthenticator = Arc<dyn Authenticator>;
