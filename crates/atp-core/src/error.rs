//! Error type shared across `atp-core`.

/// Errors returned by the Allotrope core.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("crypto error: {0}")]
    Crypto(&'static str),
    #[error("malformed packet: {0}")]
    Malformed(&'static str),
    #[error("handshake failed: {0}")]
    Handshake(&'static str),
    #[error("replay detected")]
    Replay,
    #[error("decryption failed")]
    Decrypt,
    #[error("protocol error: {0}")]
    Protocol(&'static str),
    #[error("fec error: {0}")]
    Fec(&'static str),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, Error>;
