//! Protocol error types.

use thiserror::Error;

/// Errors raised while framing or unframing bytes on a connection.
///
/// All of them are fatal for the connection: the stream can no longer be
/// trusted to be aligned on a frame boundary.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid magic bytes: expected 0x{:04X}, got 0x{got:04X}", crate::MAGIC)]
    InvalidMagic { got: u16 },

    #[error("unsupported protocol version {version} (this node speaks {})", crate::VERSION)]
    UnsupportedVersion { version: u8 },

    #[error("unknown message type: 0x{code:02X}")]
    UnknownMessageType { code: u8 },

    #[error("payload too large: {size} bytes (max {max})")]
    PayloadTooLarge { size: usize, max: usize },

    #[error("checksum mismatch: expected 0x{expected:08X}, got 0x{got:08X}")]
    ChecksumMismatch { expected: u32, got: u32 },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Errors raised while decoding the payload of a well-formed frame.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    #[error("payload too short: need {needed} more bytes, got {got}")]
    TooShort { needed: usize, got: usize },

    #[error("{0} trailing bytes after the message")]
    TrailingBytes(usize),

    #[error("invalid value for {field}")]
    Invalid { field: &'static str },
}
