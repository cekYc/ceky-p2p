//! # ceky-protocol
//!
//! The cekyP2P wire format: a fixed binary header followed by a payload,
//! protected by CRC32C, plus the typed messages carried in those payloads.
//!
//! ```text
//! ┌──────────┬──────┬──────┬──────┬───────────────┬───────────┬───────────┬─────────┐
//! │ Magic 2B │ V 1B │ T 1B │ F 1B │ PayloadLen 4B │ ReqId 8B  │ CRC32C 4B │ Payload │
//! └──────────┴──────┴──────┴──────┴───────────────┴───────────┴───────────┴─────────┘
//! ```

pub mod codec;
pub mod error;
pub mod frame;
pub mod message;
pub mod transfer;
mod wire;

pub use codec::FrameCodec;
pub use error::{DecodeError, ProtocolError};
pub use frame::{Flags, Frame, MessageType};

/// Protocol magic bytes: 0xCE4B ("CEKY" tribute).
pub const MAGIC: u16 = 0xCE4B;

/// Current protocol version.
///
/// Version 2 authenticates the PeerId during the handshake and is not
/// compatible with version 1 nodes.
pub const VERSION: u8 = 2;

/// Fixed header size in bytes:
/// magic(2) + version(1) + type(1) + flags(1) + payload_len(4) + request_id(8) + checksum(4).
pub const HEADER_SIZE: usize = 21;

/// Largest payload a frame may carry.
pub const MAX_PAYLOAD_SIZE: usize = 1024 * 1024;

/// Largest payload accepted from a peer that has not authenticated yet.
pub const MAX_HANDSHAKE_PAYLOAD_SIZE: usize = 1024;
