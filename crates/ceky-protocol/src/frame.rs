//! Frames, the unit of exchange between two nodes.

use bytes::Bytes;
use std::fmt;

/// Declares [`MessageType`] once, so the wire codes, the decoder and the
/// display names cannot drift apart.
macro_rules! message_types {
    ($($(#[$doc:meta])* $name:ident = $code:literal => $label:literal,)+) => {
        /// Kind of message carried by a [`Frame`].
        ///
        /// - `0x01-0x0F`: connection lifecycle
        /// - `0x10-0x1F`: DHT
        /// - `0x20-0x2F`: application data and files
        /// - `0x30-0x3F`: relaying
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum MessageType {
            $($(#[$doc])* $name = $code,)+
        }

        impl MessageType {
            /// Every message type, in wire-code order.
            pub const ALL: &'static [Self] = &[$(Self::$name),+];

            /// Decode a wire byte.
            pub fn from_byte(byte: u8) -> Option<Self> {
                match byte {
                    $($code => Some(Self::$name),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for MessageType {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self { $(Self::$name => $label,)+ })
            }
        }
    };
}

message_types! {
    /// Noise handshake message. The only type accepted unencrypted.
    Handshake = 0x01 => "HANDSHAKE",
    /// Keep-alive, sent by both sides on a fixed interval.
    Ping = 0x02 => "PING",
    /// The sender is closing the connection on purpose.
    Disconnect = 0x04 => "DISCONNECT",
    /// First encrypted message in each direction, describes the node.
    Hello = 0x05 => "HELLO",

    /// Ask for the nodes closest to a PeerId.
    FindNode = 0x10 => "FIND_NODE",
    /// Answer to `FindNode`.
    FindNodeResp = 0x11 => "FIND_NODE_RESP",

    /// Application message.
    Data = 0x20 => "DATA",
    /// The application on the other side has taken a `Data` message.
    DataAck = 0x21 => "DATA_ACK",
    FileOffer = 0x23 => "FILE_OFFER",
    FileAccept = 0x24 => "FILE_ACCEPT",
    FileReject = 0x25 => "FILE_REJECT",
    FileChunk = 0x26 => "FILE_CHUNK",
    FileChunkAck = 0x27 => "FILE_CHUNK_ACK",
    FileComplete = 0x28 => "FILE_COMPLETE",
    FileCancel = 0x29 => "FILE_CANCEL",

    /// Traffic forwarded between two peers that cannot reach each other.
    Relay = 0x34 => "RELAY",
}

impl MessageType {
    /// Encode as a wire byte.
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Frame flags. Bit 0 marks an AEAD-encrypted payload, the rest is reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags(u8);

impl Flags {
    pub const NONE: Self = Self(0);
    pub const ENCRYPTED: Self = Self(0b0000_0001);

    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_encrypted(self) -> bool {
        self.0 & Self::ENCRYPTED.0 != 0
    }
}

/// A complete protocol frame.
///
/// The payload is reference-counted, so frames are cheap to clone and pass
/// between tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub msg_type: MessageType,
    pub flags: Flags,
    /// Correlation id. For encrypted frames this is the AEAD nonce counter.
    pub request_id: u64,
    pub payload: Bytes,
}

impl Frame {
    /// Create an unencrypted frame.
    pub fn plain(msg_type: MessageType, payload: impl Into<Bytes>) -> Self {
        Self { msg_type, flags: Flags::NONE, request_id: 0, payload: payload.into() }
    }

    /// Create a frame whose payload was sealed with the given nonce counter.
    pub fn encrypted(msg_type: MessageType, nonce: u64, ciphertext: impl Into<Bytes>) -> Self {
        Self { msg_type, flags: Flags::ENCRYPTED, request_id: nonce, payload: ciphertext.into() }
    }

    /// Total size of this frame on the wire.
    pub fn wire_size(&self) -> usize {
        crate::HEADER_SIZE + self.payload.len()
    }
}

impl fmt::Display for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Frame[{} encrypted={} id={} payload={}B]",
            self.msg_type,
            self.flags.is_encrypted(),
            self.request_id,
            self.payload.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_type_codes_roundtrip() {
        for &msg_type in MessageType::ALL {
            assert_eq!(MessageType::from_byte(msg_type.as_byte()), Some(msg_type));
        }
        assert_eq!(MessageType::from_byte(0x00), None);
        assert_eq!(MessageType::from_byte(0xFF), None);
    }

    #[test]
    fn encrypted_frames_carry_the_flag() {
        assert!(!Frame::plain(MessageType::Handshake, Bytes::new()).flags.is_encrypted());
        assert!(Frame::encrypted(MessageType::Data, 7, Bytes::new()).flags.is_encrypted());
    }
}
