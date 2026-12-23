//! # Allotrope Transport Protocol (ATP/1) — core
//!
//! M1 scope:
//! * [`crypto`] — hybrid X25519 + ML-KEM-768 KEM, Ed25519 identity,
//!   ChaCha20-Poly1305 AEAD, HKDF-SHA256 key schedule.
//! * [`osh`] — Oblivious Stealth Handshake (1-RTT, decoupled from the cover
//!   channel via an exporter hook).
//! * [`frame`] / [`session`] — authenticated, replay-protected frames and
//!   multiplexed event types (datagrams, streams, ACKs, ping/pong, control).
//! * [`fec`] — systematic Reed-Solomon-style erasure coding over GF(256).
//! * [`stream`] — reliable byte streams with ACK/SACK, ARQ, NewReno CC.
//! * [`cc`] — RFC 6298 RTT/RTO + NewReno baseline congestion controller.
//!
//! Not in M1: TLS/DTLS/QUIC cover carriers, decoy services, pool selection,
//! TUN integration, 0-RTT tickets, client authentication, key updates.

// Deliberate index loops in GF(256) arithmetic and the replay bitmap; explicit
// loop/drain constructs where `while let` would obscure the protocol logic.
#![allow(clippy::needless_range_loop)]
#![allow(clippy::while_let_loop)]

pub mod cc;
pub mod crypto;
pub mod error;
pub mod fec;
pub mod frame;
pub mod osh;
pub mod replay;
pub mod session;
pub mod stream;

pub use error::{Error, Result};
