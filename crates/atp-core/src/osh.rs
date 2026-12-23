//! OSH — Oblivious Stealth Handshake (M1, 1-RTT, inside the cover channel).
//!
//! Wire layout (M1, plain carrier; in future milestones this is carried inside
//! DTLS/TLS/QUIC application data and bound to the cover channel via
//! `cover_exporter`):
//!
//! `OshInit` (1252 bytes):
//! ```text
//! [0..2]   version (u16 BE) = 1
//! [2..4]   suite (u16 BE) = 1 (X25519+ML-KEM-768 / Ed25519 / ChaCha20-Poly1305)
//! [4..36]  client_random (32)
//! [36..]   client hybrid KEM public key (1216)
//! ```
//! `OshResp` (1220 bytes):
//! ```text
//! [0..2]     version
//! [2..4]     suite
//! [4..36]    server_random (32)
//! [36..1156] hybrid KEM ciphertext (1120)
//! [1156..1220] Ed25519 signature (64) over "ATP1 OSH resp v1" || SHA256(init) || resp_unsigned
//! ```
//!
//! Session keys are derived from the hybrid shared secret, the transcript hash
//! and an optional cover-channel exporter (empty in M1).

use std::collections::{HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;

use crate::crypto::{
    derive_session_keys, session_id_from_transcript, sha256_parts, AeadKey, IdentityKey,
    IdentityVerifier, KemPublic, KemSecret, KEM_CIPHERTEXT_LEN, KEM_PUBLIC_LEN,
};
use crate::error::{Error, Result};

pub const OSH_VERSION: u16 = 1;
pub const OSH_SUITE_X25519_MLKEM768: u16 = 1;

pub const OSH_INIT_LEN: usize = 4 + 32 + KEM_PUBLIC_LEN; // 1252
pub const OSH_RESP_UNSIGNED_LEN: usize = 4 + 32 + KEM_CIPHERTEXT_LEN; // 1156
/// Length of the signed part of `OshResp` (unsigned response + signature).
/// A `[ticket_len u16][ticket]` tail may follow.
pub const OSH_RESP_LEN: usize = OSH_RESP_UNSIGNED_LEN + 64; // 1220

const RESP_SIGN_DOMAIN: &[u8] = b"ATP1 OSH resp v1";
const TRANSCRIPT_DOMAIN: &[u8] = b"ATP1 OSH transcript v1";
const MAX_SEEN_INITS: usize = 4096;

/// Session ticket wire format (57 bytes):
/// `[version u8 = 1][nonce 12][AEAD(payload 28) + tag 16]`
/// where payload = `[ticket_id u64][session_id u32][issued_at u64][expires_at u64]`.
pub const OSH_TICKET_VERSION: u8 = 1;
const OSH_TICKET_PAYLOAD_LEN: usize = 28;
const OSH_TICKET_NONCE_LEN: usize = 12;
const OSH_TICKET_TAG_LEN: usize = 16;
pub const OSH_TICKET_LEN: usize =
    1 + OSH_TICKET_NONCE_LEN + OSH_TICKET_PAYLOAD_LEN + OSH_TICKET_TAG_LEN; // 57
pub const OSH_DEFAULT_TICKET_LIFETIME_SECS: u64 = 86_400;
const MAX_USED_TICKETS: usize = 8192;

/// Resume hello: `[version u16][suite u16][client_random 32][ticket_len u16][ticket]`.
pub const OSH_RESUME_MIN_LEN: usize = 4 + 32 + 2 + OSH_TICKET_LEN;
/// Resume ack: `[version u16][suite u16][server_random 32][confirm 32][ticket_len u16][fresh_ticket]`.
pub const OSH_RESUME_ACK_MIN_LEN: usize = 4 + 32 + 32 + 2 + OSH_TICKET_LEN;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resume_secret(ticket: &[u8]) -> [u8; 32] {
    sha256_parts(&[b"ATP1 resume secret v1", ticket])
}

fn resume_transcript(hello: &[u8]) -> [u8; 32] {
    sha256_parts(&[b"ATP1 resume transcript v1", hello])
}

fn resume_confirm(secret: &[u8; 32], hello: &[u8], server_random: &[u8; 32]) -> [u8; 32] {
    sha256_parts(&[b"ATP1 resume confirm v1", secret, hello, server_random])
}

/// Payload for a `RESUME_FAIL` notification (echoes version/suite/client_random
/// so the client can abort resumption and fall back to a full handshake).
pub fn resume_fail_payload(resume_msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&OSH_VERSION.to_be_bytes());
    out.extend_from_slice(&OSH_SUITE_X25519_MLKEM768.to_be_bytes());
    if resume_msg.len() >= 36 {
        out.extend_from_slice(&resume_msg[4..36]);
    } else {
        out.extend_from_slice(&[0u8; 32]);
    }
    out
}

/// Which side of the handshake a session belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Result of a successful OSH exchange (full or resumed).
#[derive(Clone, Debug)]
pub struct OshEstablished {
    pub role: Role,
    pub session_id: u32,
    pub send_key: AeadKey,
    pub recv_key: AeadKey,
    pub transcript_hash: [u8; 32],
    /// Session ticket for future 0-RTT resumption (if issued).
    pub ticket: Option<Vec<u8>>,
}

/// Client side of OSH (initiator).
pub struct OshClient {
    secret: Option<KemSecret>,
    init: Vec<u8>,
    kem_public: KemPublic,
}

impl OshClient {
    /// Start a new handshake: generates an ephemeral hybrid KEM keypair.
    pub fn start() -> Self {
        let secret = KemSecret::generate();
        let kem_public = secret.public();

        let mut client_random = [0u8; 32];
        OsRng.fill_bytes(&mut client_random);

        let mut init = Vec::with_capacity(OSH_INIT_LEN);
        init.extend_from_slice(&OSH_VERSION.to_be_bytes());
        init.extend_from_slice(&OSH_SUITE_X25519_MLKEM768.to_be_bytes());
        init.extend_from_slice(&client_random);
        init.extend_from_slice(&kem_public.to_bytes());
        debug_assert_eq!(init.len(), OSH_INIT_LEN);

        Self {
            secret: Some(secret),
            init,
            kem_public,
        }
    }

    /// Serialized `OshInit` message to send to the server.
    pub fn init_bytes(&self) -> &[u8] {
        &self.init
    }

    /// Client ephemeral hybrid KEM public key (for tests/diagnostics).
    pub fn kem_public_bytes(&self) -> [u8; KEM_PUBLIC_LEN] {
        self.kem_public.to_bytes()
    }

    /// Verify the server response, decapsulate and derive session keys.
    pub fn finish(
        mut self,
        resp_bytes: &[u8],
        server: &IdentityVerifier,
        cover_exporter: &[u8],
    ) -> Result<OshEstablished> {
        if resp_bytes.len() < OSH_RESP_LEN {
            return Err(Error::Handshake("bad OSH response length"));
        }
        let version = u16::from_be_bytes([resp_bytes[0], resp_bytes[1]]);
        let suite = u16::from_be_bytes([resp_bytes[2], resp_bytes[3]]);
        if version != OSH_VERSION {
            return Err(Error::Handshake("unsupported OSH version"));
        }
        if suite != OSH_SUITE_X25519_MLKEM768 {
            return Err(Error::Handshake("unsupported OSH suite"));
        }

        let resp_unsigned = &resp_bytes[..OSH_RESP_UNSIGNED_LEN];
        let sig: [u8; 64] = resp_bytes[OSH_RESP_UNSIGNED_LEN..OSH_RESP_LEN]
            .try_into()
            .map_err(|_| Error::Handshake("bad OSH signature length"))?;

        // Optional session ticket issued by the server after the signature.
        let ticket = if resp_bytes.len() == OSH_RESP_LEN {
            None
        } else {
            if resp_bytes.len() < OSH_RESP_LEN + 2 {
                return Err(Error::Handshake("truncated OSH ticket"));
            }
            let tlen = u16::from_be_bytes([resp_bytes[OSH_RESP_LEN], resp_bytes[OSH_RESP_LEN + 1]])
                as usize;
            if tlen == 0 || resp_bytes.len() != OSH_RESP_LEN + 2 + tlen {
                return Err(Error::Handshake("bad OSH ticket length"));
            }
            Some(resp_bytes[OSH_RESP_LEN + 2..].to_vec())
        };

        let init_hash = sha256_parts(&[&self.init]);
        let mut signed = Vec::with_capacity(RESP_SIGN_DOMAIN.len() + 32 + OSH_RESP_UNSIGNED_LEN);
        signed.extend_from_slice(RESP_SIGN_DOMAIN);
        signed.extend_from_slice(&init_hash);
        signed.extend_from_slice(resp_unsigned);
        server.verify(&signed, &sig)?;

        let mut ct = [0u8; KEM_CIPHERTEXT_LEN];
        ct.copy_from_slice(&resp_unsigned[36..]);
        let secret = self
            .secret
            .take()
            .ok_or(Error::Handshake("OSH client already finished"))?;
        let shared = secret.decapsulate(&ct)?;

        let transcript_hash = sha256_parts(&[TRANSCRIPT_DOMAIN, &self.init, resp_unsigned, &sig]);
        let session_id = session_id_from_transcript(&transcript_hash);
        let keys = derive_session_keys(&shared, &transcript_hash, cover_exporter);

        Ok(OshEstablished {
            role: Role::Client,
            session_id,
            send_key: keys.client_to_server,
            recv_key: keys.server_to_client,
            transcript_hash,
            ticket,
        })
    }
}

/// Client side of ticket-based OSH resumption.
///
/// Keys are derived immediately from `(ticket, client_random)`, so the very
/// same `established_0rtt()` state can be used to send early frames right
/// after `resume_bytes()` without waiting for the server's ack (0-RTT).
/// `finish()` verifies the server's confirmation and returns a fresh ticket.
pub struct OshResumeClient {
    hello: Vec<u8>,
    resume_secret: [u8; 32],
    session_id: u32,
    send_key: AeadKey,
    recv_key: AeadKey,
    transcript_hash: [u8; 32],
}

impl OshResumeClient {
    /// Begin resumption using a ticket from a previous handshake.
    pub fn start(ticket: &[u8], session_id: u32, cover_exporter: &[u8]) -> Result<Self> {
        if ticket.len() != OSH_TICKET_LEN {
            return Err(Error::Handshake("bad session ticket length"));
        }
        let mut client_random = [0u8; 32];
        OsRng.fill_bytes(&mut client_random);
        let mut hello = Vec::with_capacity(38 + ticket.len());
        hello.extend_from_slice(&OSH_VERSION.to_be_bytes());
        hello.extend_from_slice(&OSH_SUITE_X25519_MLKEM768.to_be_bytes());
        hello.extend_from_slice(&client_random);
        hello.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        hello.extend_from_slice(ticket);

        let secret = resume_secret(ticket);
        let transcript_hash = resume_transcript(&hello);
        let keys = derive_session_keys(&secret, &transcript_hash, cover_exporter);
        Ok(Self {
            hello,
            resume_secret: secret,
            session_id,
            send_key: keys.client_to_server,
            recv_key: keys.server_to_client,
            transcript_hash,
        })
    }

    /// Wire message to send to the server (as a `KIND_OSH_RESUME` payload).
    pub fn resume_bytes(&self) -> &[u8] {
        &self.hello
    }

    /// Session state usable immediately for 0-RTT early data, before the
    /// server's resume ack arrives.
    pub fn established_0rtt(&self) -> OshEstablished {
        OshEstablished {
            role: Role::Client,
            session_id: self.session_id,
            send_key: self.send_key.clone(),
            recv_key: self.recv_key.clone(),
            transcript_hash: self.transcript_hash,
            ticket: None,
        }
    }

    /// Verify the server's resume ack and return the established session with
    /// a fresh single-use ticket.
    pub fn finish(self, ack_bytes: &[u8]) -> Result<OshEstablished> {
        if ack_bytes.len() < OSH_RESUME_ACK_MIN_LEN {
            return Err(Error::Handshake("bad OSH resume ack length"));
        }
        let version = u16::from_be_bytes([ack_bytes[0], ack_bytes[1]]);
        let suite = u16::from_be_bytes([ack_bytes[2], ack_bytes[3]]);
        if version != OSH_VERSION || suite != OSH_SUITE_X25519_MLKEM768 {
            return Err(Error::Handshake("unsupported OSH resume ack version/suite"));
        }
        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&ack_bytes[4..36]);
        let mut confirm = [0u8; 32];
        confirm.copy_from_slice(&ack_bytes[36..68]);
        let tlen = u16::from_be_bytes([ack_bytes[68], ack_bytes[69]]) as usize;
        if tlen == 0 || ack_bytes.len() != 70 + tlen {
            return Err(Error::Handshake("bad OSH resume ack ticket"));
        }
        let expected = resume_confirm(&self.resume_secret, &self.hello, &server_random);
        if confirm != expected {
            return Err(Error::Handshake("bad OSH resume confirmation"));
        }
        let fresh_ticket = ack_bytes[70..].to_vec();
        Ok(OshEstablished {
            role: Role::Client,
            session_id: self.session_id,
            send_key: self.send_key,
            recv_key: self.recv_key,
            transcript_hash: self.transcript_hash,
            ticket: Some(fresh_ticket),
        })
    }
}

/// Decrypted ticket payload.
struct TicketPayload {
    ticket_id: u64,
    session_id: u32,
    #[allow(dead_code)]
    issued_at: u64,
}

/// Server side of OSH (responder).
pub struct OshServer {
    identity: IdentityKey,
    seen: HashSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
    max_seen: usize,
    ticket_key: AeadKey,
    ticket_lifetime_secs: u64,
    used_tickets: HashSet<u64>,
    used_ticket_order: VecDeque<u64>,
}

impl OshServer {
    pub fn new(identity: IdentityKey) -> Self {
        let seed = identity.seed();
        let ticket_key = AeadKey::from_bytes(sha256_parts(&[b"ATP1 ticket key v1", &seed]));
        Self {
            identity,
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            max_seen: MAX_SEEN_INITS,
            ticket_key,
            ticket_lifetime_secs: OSH_DEFAULT_TICKET_LIFETIME_SECS,
            used_tickets: HashSet::new(),
            used_ticket_order: VecDeque::new(),
        }
    }

    /// Override the lifetime of issued session tickets (seconds; 0 = immediately expired).
    pub fn with_ticket_lifetime(mut self, lifetime_secs: u64) -> Self {
        self.ticket_lifetime_secs = lifetime_secs;
        self
    }

    /// Server identity public key (to be distributed in signed pool descriptors).
    pub fn public_key(&self) -> [u8; 32] {
        self.identity.public_bytes()
    }

    fn issue_ticket_at(&self, session_id: u32, now: u64) -> Result<Vec<u8>> {
        let mut id_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut id_bytes);
        let ticket_id = u64::from_be_bytes(id_bytes);
        let expires_at = now.saturating_add(self.ticket_lifetime_secs);
        let mut payload = Vec::with_capacity(OSH_TICKET_PAYLOAD_LEN);
        payload.extend_from_slice(&ticket_id.to_be_bytes());
        payload.extend_from_slice(&session_id.to_be_bytes());
        payload.extend_from_slice(&now.to_be_bytes());
        payload.extend_from_slice(&expires_at.to_be_bytes());
        let mut nonce = [0u8; OSH_TICKET_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = self.ticket_key.seal(&nonce, b"ATP1 ticket v1", &payload)?;
        let mut ticket = Vec::with_capacity(OSH_TICKET_LEN);
        ticket.push(OSH_TICKET_VERSION);
        ticket.extend_from_slice(&nonce);
        ticket.extend_from_slice(&ciphertext);
        debug_assert_eq!(ticket.len(), OSH_TICKET_LEN);
        Ok(ticket)
    }

    fn open_ticket(&self, ticket: &[u8], now: u64) -> Result<TicketPayload> {
        if ticket.len() != OSH_TICKET_LEN || ticket[0] != OSH_TICKET_VERSION {
            return Err(Error::Handshake("bad session ticket"));
        }
        let mut nonce = [0u8; OSH_TICKET_NONCE_LEN];
        nonce.copy_from_slice(&ticket[1..1 + OSH_TICKET_NONCE_LEN]);
        let payload = self
            .ticket_key
            .open(
                &nonce,
                b"ATP1 ticket v1",
                &ticket[1 + OSH_TICKET_NONCE_LEN..],
            )
            .map_err(|_| Error::Handshake("bad session ticket"))?;
        if payload.len() != OSH_TICKET_PAYLOAD_LEN {
            return Err(Error::Handshake("bad session ticket payload"));
        }
        let ticket_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
        let session_id = u32::from_be_bytes(payload[8..12].try_into().unwrap());
        let issued_at = u64::from_be_bytes(payload[12..20].try_into().unwrap());
        let expires_at = u64::from_be_bytes(payload[20..28].try_into().unwrap());
        if now >= expires_at {
            return Err(Error::Handshake("expired session ticket"));
        }
        Ok(TicketPayload {
            ticket_id,
            session_id,
            issued_at,
        })
    }

    /// Resume a session from a ticket (single-use, time-limited). Returns the
    /// resume ack bytes and the server-side established state with a fresh
    /// ticket. Replayed, expired or tampered tickets are rejected.
    pub fn resume(
        &mut self,
        msg: &[u8],
        cover_exporter: &[u8],
    ) -> Result<(Vec<u8>, OshEstablished)> {
        if msg.len() < OSH_RESUME_MIN_LEN {
            return Err(Error::Handshake("bad OSH resume length"));
        }
        let version = u16::from_be_bytes([msg[0], msg[1]]);
        let suite = u16::from_be_bytes([msg[2], msg[3]]);
        if version != OSH_VERSION || suite != OSH_SUITE_X25519_MLKEM768 {
            return Err(Error::Handshake("unsupported OSH resume version/suite"));
        }
        let tlen = u16::from_be_bytes([msg[36], msg[37]]) as usize;
        if tlen != OSH_TICKET_LEN || msg.len() != 38 + tlen {
            return Err(Error::Handshake("bad OSH resume ticket length"));
        }
        let ticket = &msg[38..];
        let now = unix_now();
        let payload = self.open_ticket(ticket, now)?;
        if self.used_tickets.contains(&payload.ticket_id) {
            return Err(Error::Handshake("replayed session ticket"));
        }
        if self.used_tickets.len() >= MAX_USED_TICKETS {
            if let Some(old) = self.used_ticket_order.pop_front() {
                self.used_tickets.remove(&old);
            }
        }
        self.used_tickets.insert(payload.ticket_id);
        self.used_ticket_order.push_back(payload.ticket_id);

        let secret = resume_secret(ticket);
        let transcript_hash = resume_transcript(msg);
        let keys = derive_session_keys(&secret, &transcript_hash, cover_exporter);

        let mut server_random = [0u8; 32];
        OsRng.fill_bytes(&mut server_random);
        let fresh_ticket = self.issue_ticket_at(payload.session_id, now)?;
        let confirm = resume_confirm(&secret, msg, &server_random);

        let mut ack = Vec::with_capacity(70 + fresh_ticket.len());
        ack.extend_from_slice(&OSH_VERSION.to_be_bytes());
        ack.extend_from_slice(&OSH_SUITE_X25519_MLKEM768.to_be_bytes());
        ack.extend_from_slice(&server_random);
        ack.extend_from_slice(&confirm);
        ack.extend_from_slice(&(fresh_ticket.len() as u16).to_be_bytes());
        ack.extend_from_slice(&fresh_ticket);

        let established = OshEstablished {
            role: Role::Server,
            session_id: payload.session_id,
            send_key: keys.server_to_client,
            recv_key: keys.client_to_server,
            transcript_hash,
            ticket: Some(fresh_ticket),
        };
        Ok((ack, established))
    }

    /// Handle an `OshInit`, return `(resp_bytes, established_state)`.
    ///
    /// Duplicate INITs (same bytes) are rejected as replays. Retransmission over
    /// a lossy carrier is a carrier-layer concern; M1 does not retransmit.
    pub fn respond(
        &mut self,
        init_bytes: &[u8],
        cover_exporter: &[u8],
    ) -> Result<(Vec<u8>, OshEstablished)> {
        if init_bytes.len() != OSH_INIT_LEN {
            return Err(Error::Handshake("bad OSH init length"));
        }
        let version = u16::from_be_bytes([init_bytes[0], init_bytes[1]]);
        let suite = u16::from_be_bytes([init_bytes[2], init_bytes[3]]);
        if version != OSH_VERSION {
            return Err(Error::Handshake("unsupported OSH version"));
        }
        if suite != OSH_SUITE_X25519_MLKEM768 {
            return Err(Error::Handshake("unsupported OSH suite"));
        }

        let init_hash = sha256_parts(&[init_bytes]);
        if self.seen.contains(&init_hash) {
            return Err(Error::Handshake("replayed OSH init"));
        }
        if self.seen.len() >= self.max_seen {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(init_hash);
        self.seen_order.push_back(init_hash);

        let client_kem = KemPublic::from_bytes(&init_bytes[36..])?;
        let (ct, shared) = client_kem.encapsulate()?;

        let mut server_random = [0u8; 32];
        OsRng.fill_bytes(&mut server_random);

        let mut resp_unsigned = Vec::with_capacity(OSH_RESP_UNSIGNED_LEN);
        resp_unsigned.extend_from_slice(&OSH_VERSION.to_be_bytes());
        resp_unsigned.extend_from_slice(&OSH_SUITE_X25519_MLKEM768.to_be_bytes());
        resp_unsigned.extend_from_slice(&server_random);
        resp_unsigned.extend_from_slice(&ct);
        debug_assert_eq!(resp_unsigned.len(), OSH_RESP_UNSIGNED_LEN);

        let mut signed = Vec::with_capacity(RESP_SIGN_DOMAIN.len() + 32 + OSH_RESP_UNSIGNED_LEN);
        signed.extend_from_slice(RESP_SIGN_DOMAIN);
        signed.extend_from_slice(&init_hash);
        signed.extend_from_slice(&resp_unsigned);
        let sig = self.identity.sign(&signed);

        let mut resp = Vec::with_capacity(OSH_RESP_LEN);
        resp.extend_from_slice(&resp_unsigned);
        resp.extend_from_slice(&sig);
        debug_assert_eq!(resp.len(), OSH_RESP_LEN);

        let transcript_hash = sha256_parts(&[TRANSCRIPT_DOMAIN, init_bytes, &resp_unsigned, &sig]);
        let session_id = session_id_from_transcript(&transcript_hash);
        let keys = derive_session_keys(&shared, &transcript_hash, cover_exporter);

        // Issue a resumption ticket and append it after the signed prefix.
        let ticket = self.issue_ticket_at(session_id, unix_now())?;
        resp.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        resp.extend_from_slice(&ticket);

        let established = OshEstablished {
            role: Role::Server,
            session_id,
            send_key: keys.server_to_client,
            recv_key: keys.client_to_server,
            transcript_hash,
            ticket: Some(ticket),
        };

        Ok((resp, established))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::nonce_for;

    fn handshake() -> (OshEstablished, OshEstablished) {
        let server_identity = IdentityKey::generate();
        let verifier = server_identity.verifier();
        let mut server = OshServer::new(server_identity);
        let client = OshClient::start();

        let (resp, server_est) = server.respond(client.init_bytes(), b"").unwrap();
        let client_est = client.finish(&resp, &verifier, b"").unwrap();
        assert_eq!(client_est.session_id, server_est.session_id);
        (client_est, server_est)
    }

    #[test]
    fn handshake_sizes_and_keys_match() {
        assert_eq!(OSH_INIT_LEN, 1252);
        assert_eq!(OSH_RESP_LEN, 1220);
        let (client, server) = handshake();

        let nonce = nonce_for(1);
        let ct = client.send_key.seal(&nonce, b"aad", b"hello").unwrap();
        assert_eq!(server.recv_key.open(&nonce, b"aad", &ct).unwrap(), b"hello");

        let ct = server.send_key.seal(&nonce, b"aad", b"world").unwrap();
        assert_eq!(client.recv_key.open(&nonce, b"aad", &ct).unwrap(), b"world");

        // Wrong direction must fail.
        assert!(client
            .recv_key
            .open(
                &nonce,
                b"aad",
                &client.send_key.seal(&nonce, b"aad", b"x").unwrap()
            )
            .is_err());
    }

    #[test]
    fn wrong_server_key_fails() {
        let mut server = OshServer::new(IdentityKey::generate());
        let client = OshClient::start();
        let (resp, _) = server.respond(client.init_bytes(), b"").unwrap();

        let other = IdentityKey::generate().verifier();
        assert!(client.finish(&resp, &other, b"").is_err());
    }

    #[test]
    fn tampered_response_fails() {
        let mut server = OshServer::new(IdentityKey::generate());
        let verifier = server.public_key();
        let verifier = IdentityVerifier::from_bytes(&verifier).unwrap();
        let client = OshClient::start();
        let (mut resp, _) = server.respond(client.init_bytes(), b"").unwrap();
        resp[40] ^= 0x01;
        assert!(client.finish(&resp, &verifier, b"").is_err());
    }

    #[test]
    fn replayed_init_is_rejected() {
        let mut server = OshServer::new(IdentityKey::generate());
        let client = OshClient::start();
        let init = client.init_bytes().to_vec();
        server.respond(&init, b"").unwrap();
        assert!(server.respond(&init, b"").is_err());
    }

    #[test]
    fn bad_lengths_are_rejected() {
        let mut server = OshServer::new(IdentityKey::generate());
        assert!(server.respond(&[0u8; 10], b"").is_err());
        let client = OshClient::start();
        let verifier = IdentityKey::generate().verifier();
        assert!(client.finish(&[0u8; 10], &verifier, b"").is_err());
    }

    #[test]
    fn cover_exporter_binds_keys() {
        let identity = IdentityKey::generate();
        let verifier = identity.verifier();
        let mut server = OshServer::new(identity);

        let c1 = OshClient::start();
        let (r1, s1) = server.respond(c1.init_bytes(), b"exporter-a").unwrap();
        let c1 = c1.finish(&r1, &verifier, b"exporter-a").unwrap();
        let nonce = nonce_for(5);
        let frame = c1.send_key.seal(&nonce, b"aad", b"data").unwrap();
        assert!(s1.recv_key.open(&nonce, b"aad", &frame).is_ok());

        // Same handshake bytes with a different exporter must yield different keys.
        let keys_a = derive_session_keys(&[3u8; 32], &[4u8; 32], b"exporter-a");
        let keys_b = derive_session_keys(&[3u8; 32], &[4u8; 32], b"exporter-b");
        let nonce = nonce_for(1);
        let ct = keys_a.client_to_server.seal(&nonce, b"a", b"x").unwrap();
        assert!(keys_b.client_to_server.open(&nonce, b"a", &ct).is_err());
    }

    fn full_ticket_handshake(
        server: &mut OshServer,
        verifier: &IdentityVerifier,
    ) -> OshEstablished {
        let client = OshClient::start();
        let (resp, _server_est) = server.respond(client.init_bytes(), b"").unwrap();
        let client_est = client.finish(&resp, verifier, b"").unwrap();
        assert!(client_est.ticket.is_some());
        client_est
    }

    #[test]
    fn ticket_resume_0rtt_and_single_use() {
        let identity = IdentityKey::generate();
        let verifier = identity.verifier();
        let mut server = OshServer::new(identity);

        let client = OshClient::start();
        let (resp, server_full) = server.respond(client.init_bytes(), b"").unwrap();
        // Full response carries the signed prefix plus [len][ticket].
        assert_eq!(resp.len(), OSH_RESP_LEN + 2 + OSH_TICKET_LEN);
        let client_full = client.finish(&resp, &verifier, b"").unwrap();
        let ticket = client_full.ticket.clone().expect("client ticket");
        assert_eq!(server_full.ticket.as_deref(), Some(ticket.as_slice()));

        // Client derives resumed keys immediately (0-RTT state) and seals early data.
        let hello = {
            let resume = OshResumeClient::start(&ticket, client_full.session_id, b"").unwrap();
            let early = resume.established_0rtt();
            assert_eq!(early.session_id, client_full.session_id);
            assert!(early.ticket.is_none());
            let n1 = nonce_for(1);
            let early_ct = early.send_key.seal(&n1, b"aad", b"early").unwrap();
            // The old session key must not decrypt new-epoch data.
            assert!(client_full.recv_key.open(&n1, b"aad", &early_ct).is_err());

            let resume_msg = resume.resume_bytes().to_vec();
            let (ack, server_resumed) = server.resume(&resume_msg, b"").unwrap();
            assert_eq!(server_resumed.session_id, client_full.session_id);
            assert_eq!(
                server_resumed
                    .recv_key
                    .open(&n1, b"aad", &early_ct)
                    .unwrap(),
                b"early"
            );
            let client_resumed = resume.finish(&ack).unwrap();
            assert_eq!(client_resumed.session_id, client_full.session_id);
            let fresh = client_resumed.ticket.clone().expect("fresh ticket");
            assert_ne!(fresh, ticket);

            // Bidirectional traffic with resumed keys.
            let n2 = nonce_for(2);
            let up = client_resumed.send_key.seal(&n2, b"aad", b"up").unwrap();
            assert_eq!(
                server_resumed.recv_key.open(&n2, b"aad", &up).unwrap(),
                b"up"
            );
            let down = server_resumed.send_key.seal(&n2, b"aad", b"down").unwrap();
            assert_eq!(
                client_resumed.recv_key.open(&n2, b"aad", &down).unwrap(),
                b"down"
            );

            // Fresh ticket can be used for a further resume...
            let resume2 = OshResumeClient::start(&fresh, client_resumed.session_id, b"").unwrap();
            let (ack2, server2) = server.resume(resume2.resume_bytes(), b"").unwrap();
            let client2 = resume2.finish(&ack2).unwrap();
            assert_eq!(server2.session_id, client_full.session_id);
            assert_eq!(client2.session_id, client_full.session_id);

            resume_msg
        };

        // ...while replaying the already-used ticket is rejected.
        assert!(server.resume(&hello, b"").is_err());
    }

    #[test]
    fn tampered_ticket_and_resume_ack_are_rejected() {
        let identity = IdentityKey::generate();
        let verifier = identity.verifier();
        let mut server = OshServer::new(identity);
        let client = full_ticket_handshake(&mut server, &verifier);
        let ticket = client.ticket.clone().unwrap();

        // Tampered ticket bytes fail ticket authentication.
        let mut bad_ticket = ticket.clone();
        bad_ticket[20] ^= 0x01;
        let bad_resume = OshResumeClient::start(&bad_ticket, client.session_id, b"").unwrap();
        assert!(server.resume(bad_resume.resume_bytes(), b"").is_err());

        // Tampered resume ack fails confirmation verification.
        let resume = OshResumeClient::start(&ticket, client.session_id, b"").unwrap();
        let (mut ack, _server_est) = server.resume(resume.resume_bytes(), b"").unwrap();
        ack[40] ^= 0x01; // flip a confirmation bit
        assert!(resume.finish(&ack).is_err());
    }

    #[test]
    fn expired_ticket_is_rejected() {
        let identity = IdentityKey::generate();
        let verifier = identity.verifier();
        let mut server = OshServer::new(identity).with_ticket_lifetime(0);
        let client = full_ticket_handshake(&mut server, &verifier);
        let ticket = client.ticket.clone().unwrap();
        let resume = OshResumeClient::start(&ticket, client.session_id, b"").unwrap();
        assert!(server.resume(resume.resume_bytes(), b"").is_err());
    }
}
