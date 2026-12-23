//! Cryptographic primitives for ATP/1.
//!
//! * Identity: Ed25519 (server authentication).
//! * Key exchange: hybrid X25519 + ML-KEM-768 (post-quantum confidentiality).
//! * AEAD: ChaCha20-Poly1305.
//! * KDF: HKDF-SHA256.
//!
//! No custom cryptography is implemented here; this module only wires
//! well-reviewed crates together with domain separation.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

use crate::error::{Error, Result};

pub const X25519_KEY_LEN: usize = 32;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
pub const MLKEM_SHARED_LEN: usize = 32;

/// Serialized hybrid KEM public key: X25519 (32) || ML-KEM-768 ek (1184).
pub const KEM_PUBLIC_LEN: usize = X25519_KEY_LEN + MLKEM_EK_LEN; // 1216
/// Serialized hybrid KEM ciphertext: X25519 ephemeral pub (32) || ML-KEM-768 ct (1088).
pub const KEM_CIPHERTEXT_LEN: usize = X25519_KEY_LEN + MLKEM_CT_LEN; // 1120

pub const AEAD_KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;

type MlKemEk = ml_kem::kem::EncapsulationKey<MlKem768Params>;
type MlKemDk = ml_kem::kem::DecapsulationKey<MlKem768Params>;
type MlKemCt = ml_kem::Ciphertext<MlKem768>;

// ---------------------------------------------------------------------------
// Hash / KDF helpers
// ---------------------------------------------------------------------------

/// SHA-256 over a sequence of byte slices.
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hkdf_expand(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    hk.expand(info, out)
        .map_err(|_| Error::Crypto("hkdf expand failed"))
}

/// Combine X25519 and ML-KEM shared secrets into one 32-byte secret.
fn combine_shared_secret(x_ss: &[u8; 32], ml_ss: &[u8]) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(x_ss);
    ikm[32..].copy_from_slice(&ml_ss[..MLKEM_SHARED_LEN]);
    let mut out = [0u8; 32];
    // Fixed-length input cannot fail; fall back to zeros is impossible here.
    hkdf_expand(
        Some(b"ATP1 hybrid KEM X25519MLKEM768 v1"),
        &ikm,
        b"ATP1 shared secret",
        &mut out,
    )
    .expect("32-byte HKDF-SHA256 output is valid");
    out
}

// ---------------------------------------------------------------------------
// Server identity (Ed25519)
// ---------------------------------------------------------------------------

/// Server identity: an Ed25519 signing key.
#[derive(Clone)]
pub struct IdentityKey {
    signing: SigningKey,
}

impl IdentityKey {
    /// Generate a fresh identity from the OS RNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(&seed)
    }

    /// Construct from a 32-byte secret seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// Secret seed (for persistence). Handle with care.
    pub fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// Public identity key bytes.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Return a verification handle for this identity.
    pub fn verifier(&self) -> IdentityVerifier {
        IdentityVerifier {
            key: self.signing.verifying_key(),
        }
    }

    /// Sign a message.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }
}

/// Verifier for a server identity public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityVerifier {
    key: VerifyingKey,
}

impl IdentityVerifier {
    /// Parse a 32-byte Ed25519 public key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let key = VerifyingKey::from_bytes(bytes)
            .map_err(|_| Error::Crypto("invalid Ed25519 public key"))?;
        Ok(Self { key })
    }

    /// Raw public key bytes.
    pub fn as_bytes(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    /// Verify a signature over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<()> {
        let signature = Signature::from_bytes(sig);
        self.key
            .verify(msg, &signature)
            .map_err(|_| Error::Crypto("signature verification failed"))
    }
}

// ---------------------------------------------------------------------------
// Hybrid KEM: X25519 + ML-KEM-768
// ---------------------------------------------------------------------------

/// Hybrid KEM public key (client ephemeral key in OSH).
#[derive(Clone)]
pub struct KemPublic {
    x: XPublicKey,
    ml: MlKemEk,
}

impl std::fmt::Debug for KemPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemPublic")
            .field("x25519", &hex_short(self.x.as_bytes()))
            .finish_non_exhaustive()
    }
}

/// Hybrid KEM secret key.
pub struct KemSecret {
    x: XStaticSecret,
    ml: MlKemDk,
}

impl std::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemSecret(..)")
    }
}

fn hex_short(bytes: &[u8]) -> String {
    bytes.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

impl KemSecret {
    /// Generate a fresh ephemeral keypair.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let x = XStaticSecret::from(seed);
        let (ml, _ek) = MlKem768::generate(&mut OsRng);
        Self { x, ml }
    }

    /// Corresponding public key.
    pub fn public(&self) -> KemPublic {
        KemPublic {
            x: XPublicKey::from(&self.x),
            ml: self.ml.encapsulation_key().clone(),
        }
    }

    /// Decapsulate a hybrid ciphertext.
    pub fn decapsulate(&self, ct: &[u8; KEM_CIPHERTEXT_LEN]) -> Result<[u8; 32]> {
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&ct[..32]);
        let x_pub = XPublicKey::from(x_bytes);
        let x_ss = self.x.diffie_hellman(&x_pub).to_bytes();

        let ml_ct = MlKemCt::try_from(&ct[32..])
            .map_err(|_| Error::Crypto("invalid ML-KEM ciphertext length"))?;
        let ml_ss = self
            .ml
            .decapsulate(&ml_ct)
            .map_err(|_| Error::Crypto("ML-KEM decapsulation failed"))?;

        Ok(combine_shared_secret(&x_ss, ml_ss.as_slice()))
    }
}

impl KemPublic {
    /// Serialize to `KEM_PUBLIC_LEN` bytes.
    pub fn to_bytes(&self) -> [u8; KEM_PUBLIC_LEN] {
        let mut out = [0u8; KEM_PUBLIC_LEN];
        out[..32].copy_from_slice(self.x.as_bytes());
        let ml_bytes = self.ml.as_bytes();
        out[32..].copy_from_slice(ml_bytes.as_slice());
        out
    }

    /// Parse from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEM_PUBLIC_LEN {
            return Err(Error::Crypto("invalid hybrid KEM public key length"));
        }
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&bytes[..32]);
        let x = XPublicKey::from(x_bytes);

        let ml_enc = Encoded::<MlKemEk>::try_from(&bytes[32..])
            .map_err(|_| Error::Crypto("invalid ML-KEM public key encoding"))?;
        let ml = MlKemEk::from_bytes(&ml_enc);

        Ok(Self { x, ml })
    }

    /// Encapsulate: returns ciphertext and a 32-byte hybrid shared secret.
    pub fn encapsulate(&self) -> Result<([u8; KEM_CIPHERTEXT_LEN], [u8; 32])> {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let eph = XStaticSecret::from(seed);
        let eph_pub = XPublicKey::from(&eph);
        let x_ss = eph.diffie_hellman(&self.x).to_bytes();

        let (ml_ct, ml_ss) = self
            .ml
            .encapsulate(&mut OsRng)
            .map_err(|_| Error::Crypto("ML-KEM encapsulation failed"))?;

        let mut ct = [0u8; KEM_CIPHERTEXT_LEN];
        ct[..32].copy_from_slice(eph_pub.as_bytes());
        ct[32..].copy_from_slice(ml_ct.as_slice());

        let shared = combine_shared_secret(&x_ss, ml_ss.as_slice());
        Ok((ct, shared))
    }
}

// ---------------------------------------------------------------------------
// AEAD
// ---------------------------------------------------------------------------

/// Directional AEAD key (ChaCha20-Poly1305).
#[derive(Clone)]
pub struct AeadKey {
    key: [u8; AEAD_KEY_LEN],
}

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadKey(..)")
    }
}

impl AeadKey {
    pub fn from_bytes(key: [u8; AEAD_KEY_LEN]) -> Self {
        Self { key }
    }

    pub fn seal(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        cipher
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto("AEAD encryption failed"))
    }

    /// Derive the next traffic key for a key-update epoch (`phase` is 0 or 1).
    /// Both directions apply the same chained KDF to their own directional key.
    pub fn derive_update(&self, phase: u8) -> AeadKey {
        let hk = Hkdf::<Sha256>::new(Some(b"ATP1 key update v1"), &self.key);
        let mut info = Vec::with_capacity(22);
        info.extend_from_slice(b"ATP1 key update v1");
        info.push(phase);
        let mut out = [0u8; AEAD_KEY_LEN];
        hk.expand(&info, &mut out)
            .expect("32-byte HKDF-SHA256 output is valid");
        AeadKey::from_bytes(out)
    }

    pub fn open(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Decrypt)
    }
}

/// Session keys derived from OSH.
#[derive(Clone, Debug)]
pub struct DerivedSessionKeys {
    pub client_to_server: AeadKey,
    pub server_to_client: AeadKey,
}

/// Derive directional session keys bound to the OSH transcript and (optionally)
/// to a cover-channel key exporter.
pub fn derive_session_keys(
    shared: &[u8; 32],
    transcript_hash: &[u8; 32],
    cover_exporter: &[u8],
) -> DerivedSessionKeys {
    let context = sha256_parts(&[
        b"ATP1 context v1",
        transcript_hash,
        &(cover_exporter.len() as u32).to_be_bytes(),
        cover_exporter,
    ]);

    let mut info = Vec::with_capacity(32 + 32);
    info.extend_from_slice(b"ATP1 session keys v1");
    info.extend_from_slice(&context);

    let mut okm = [0u8; 64];
    hkdf_expand(Some(transcript_hash), shared, &info, &mut okm)
        .expect("64-byte HKDF-SHA256 output is valid");

    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[..32]);
    s2c.copy_from_slice(&okm[32..]);

    DerivedSessionKeys {
        client_to_server: AeadKey::from_bytes(c2s),
        server_to_client: AeadKey::from_bytes(s2c),
    }
}

/// Session identifier derived from the transcript hash.
pub fn session_id_from_transcript(transcript_hash: &[u8; 32]) -> u32 {
    let id_hash = sha256_parts(&[b"ATP1 session id v1", transcript_hash]);
    u32::from_be_bytes([id_hash[0], id_hash[1], id_hash[2], id_hash[3]])
}

/// Build the 12-byte AEAD nonce for a 48-bit packet number.
pub fn nonce_for(pn: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[4..].copy_from_slice(&pn.to_be_bytes());
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_kem_roundtrip() {
        let secret = KemSecret::generate();
        let public = secret.public();
        let encoded = public.to_bytes();
        let parsed = KemPublic::from_bytes(&encoded).unwrap();

        let (ct, shared_a) = parsed.encapsulate().unwrap();
        let shared_b = secret.decapsulate(&ct).unwrap();
        assert_eq!(shared_a, shared_b);

        // Tampering with the ciphertext changes the decapsulated secret.
        let mut bad = ct;
        bad[10] ^= 0x01;
        let shared_c = secret.decapsulate(&bad).unwrap();
        assert_ne!(shared_a, shared_c);
    }

    #[test]
    fn identity_sign_verify() {
        let id = IdentityKey::from_seed(&[7u8; 32]);
        let public = id.public_bytes();
        let verifier = IdentityVerifier::from_bytes(&public).unwrap();
        let msg = b"allotrope";
        let sig = id.sign(msg);
        verifier.verify(msg, &sig).unwrap();
        verifier.verify(b"other", &sig).unwrap_err();

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x80;
        verifier.verify(msg, &bad_sig).unwrap_err();
    }

    #[test]
    fn aead_roundtrip_and_aad_binding() {
        let key = AeadKey::from_bytes([9u8; 32]);
        let nonce = nonce_for(42);
        let ct = key.seal(&nonce, b"aad", b"hello").unwrap();
        assert_eq!(ct.len(), 5 + AEAD_TAG_LEN);
        assert_eq!(key.open(&nonce, b"aad", &ct).unwrap(), b"hello");
        assert!(key.open(&nonce, b"other", &ct).is_err());

        let wrong_nonce = nonce_for(43);
        assert!(key.open(&wrong_nonce, b"aad", &ct).is_err());
    }

    #[test]
    fn key_derivation_is_deterministic_and_exporter_bound() {
        let shared = [1u8; 32];
        let transcript = [2u8; 32];
        let a = derive_session_keys(&shared, &transcript, b"");
        let b = derive_session_keys(&shared, &transcript, b"");
        let c = derive_session_keys(&shared, &transcript, b"exporter");
        let nonce = nonce_for(1);
        let ca = a.client_to_server.seal(&nonce, b"x", b"y").unwrap();
        assert_eq!(ca, b.client_to_server.seal(&nonce, b"x", b"y").unwrap());
        assert!(b.client_to_server.open(&nonce, b"x", &ca).is_ok());
        assert!(c.client_to_server.open(&nonce, b"x", &ca).is_err());
    }
}
