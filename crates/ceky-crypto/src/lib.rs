//! # ceky-crypto
//!
//! Node identity and encrypted sessions for cekyP2P.
//!
//! ```text
//! Identity (long-term, on disk)
//!   Ed25519 key ── PeerId = SHA-256(public key)
//!   X25519 key  ── used by the handshake, signed by the Ed25519 key
//!        │
//!        ▼
//! Noise XX handshake ── both sides prove who they are, ephemeral keys
//!        │              give forward secrecy
//!        ▼
//! Session ── ChaCha20-Poly1305, one key per direction, replay protection
//! ```

pub mod error;
pub mod identity;
pub mod noise;
pub mod peer_id;
pub mod session;

pub use error::CryptoError;
pub use identity::Identity;
pub use noise::{Established, Initiator, Responder};
pub use peer_id::PeerId;
pub use session::{Opener, Sealer};
