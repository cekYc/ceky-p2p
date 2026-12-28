//! Crypto error types.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("malformed handshake message")]
    MalformedHandshake,

    #[error("decryption failed: data was tampered with or the key is wrong")]
    DecryptionFailed,

    #[error("the peer could not prove its identity")]
    InvalidIdentityProof,

    #[error("the peer sent a degenerate public key")]
    WeakPublicKey,

    #[error("invalid peer ID: expected 64 hexadecimal characters")]
    InvalidPeerId,

    #[error("message {nonce} was already received")]
    Replayed { nonce: u64 },

    #[error("session exhausted its nonces and must be re-established")]
    NonceExhausted,

    #[error("identity file is damaged: expected 64 bytes, found {len}")]
    DamagedIdentityFile { len: usize },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
