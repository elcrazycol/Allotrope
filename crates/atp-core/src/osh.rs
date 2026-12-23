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
pub const OSH_RESP_LEN: usize = OSH_RESP_UNSIGNED_LEN + 64; // 1220

const RESP_SIGN_DOMAIN: &[u8] = b"ATP1 OSH resp v1";
const TRANSCRIPT_DOMAIN: &[u8] = b"ATP1 OSH transcript v1";
const MAX_SEEN_INITS: usize = 4096;

/// Which side of the handshake a session belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Result of a successful OSH exchange.
#[derive(Clone, Debug)]
pub struct OshEstablished {
    pub role: Role,
    pub session_id: u32,
    pub send_key: AeadKey,
    pub recv_key: AeadKey,
    pub transcript_hash: [u8; 32],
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
        if resp_bytes.len() != OSH_RESP_LEN {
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
        let sig: [u8; 64] = resp_bytes[OSH_RESP_UNSIGNED_LEN..]
            .try_into()
            .map_err(|_| Error::Handshake("bad OSH signature length"))?;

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
        })
    }
}

/// Server side of OSH (responder).
pub struct OshServer {
    identity: IdentityKey,
    seen: HashSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
    max_seen: usize,
}

impl OshServer {
    pub fn new(identity: IdentityKey) -> Self {
        Self {
            identity,
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            max_seen: MAX_SEEN_INITS,
        }
    }

    /// Server identity public key (to be distributed in signed pool descriptors).
    pub fn public_key(&self) -> [u8; 32] {
        self.identity.public_bytes()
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

        let established = OshEstablished {
            role: Role::Server,
            session_id,
            send_key: keys.server_to_client,
            recv_key: keys.client_to_server,
            transcript_hash,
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
}
