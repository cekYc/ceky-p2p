//! [`FrameCodec`]: turns a byte stream into frames and back.
//!
//! Decoding never copies the payload, it is split off the receive buffer.

use bytes::{Buf, BufMut, BytesMut};
use tokio_util::codec::{Decoder, Encoder};

use crate::error::ProtocolError;
use crate::frame::{Flags, Frame, MessageType};
use crate::{HEADER_SIZE, MAGIC, MAX_PAYLOAD_SIZE, VERSION};

/// The part of the header covered by the checksum (everything before it).
const CHECKSUM_OFFSET: usize = HEADER_SIZE - 4;

/// Frame encoder/decoder for `tokio_util::codec::Framed`.
#[derive(Debug)]
pub struct FrameCodec {
    /// Largest payload accepted while decoding.
    max_payload: usize,
}

impl Default for FrameCodec {
    fn default() -> Self {
        Self::new(MAX_PAYLOAD_SIZE)
    }
}

impl FrameCodec {
    /// Create a codec that rejects incoming payloads above `max_payload`.
    pub fn new(max_payload: usize) -> Self {
        Self { max_payload }
    }

    /// Change the incoming payload limit, e.g. once the peer authenticated.
    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload;
    }

    /// Encode a single frame into its own buffer.
    pub fn encode_to_bytes(frame: Frame) -> Result<BytesMut, ProtocolError> {
        let mut buf = BytesMut::with_capacity(frame.wire_size());
        Self::default().encode(frame, &mut buf)?;
        Ok(buf)
    }

    /// Decode a buffer that must hold exactly one frame.
    pub fn decode_exact(bytes: impl Into<BytesMut>) -> Result<Frame, ProtocolError> {
        let mut bytes = bytes.into();
        match Self::default().decode(&mut bytes)? {
            Some(frame) if bytes.is_empty() => Ok(frame),
            _ => Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into()),
        }
    }
}

/// CRC32C over the header fields (without the checksum) and the payload.
fn checksum(header: &[u8], payload: &[u8]) -> u32 {
    crc32c::crc32c_append(crc32c::crc32c(header), payload)
}

impl Decoder for FrameCodec {
    type Item = Frame;
    type Error = ProtocolError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>, ProtocolError> {
        if src.len() < HEADER_SIZE {
            src.reserve(HEADER_SIZE - src.len());
            return Ok(None);
        }

        let mut header = &src[..HEADER_SIZE];
        let magic = header.get_u16();
        if magic != MAGIC {
            return Err(ProtocolError::InvalidMagic { got: magic });
        }
        let version = header.get_u8();
        if version != VERSION {
            return Err(ProtocolError::UnsupportedVersion { version });
        }
        let code = header.get_u8();
        let msg_type =
            MessageType::from_byte(code).ok_or(ProtocolError::UnknownMessageType { code })?;
        let flags = Flags::from_bits(header.get_u8());
        let payload_len = header.get_u32() as usize;
        let request_id = header.get_u64();
        let expected = header.get_u32();

        if payload_len > self.max_payload {
            return Err(ProtocolError::PayloadTooLarge {
                size: payload_len,
                max: self.max_payload,
            });
        }

        let total = HEADER_SIZE + payload_len;
        if src.len() < total {
            src.reserve(total - src.len());
            return Ok(None);
        }

        let got = checksum(&src[..CHECKSUM_OFFSET], &src[HEADER_SIZE..total]);
        if got != expected {
            return Err(ProtocolError::ChecksumMismatch { expected, got });
        }

        let mut payload = src.split_to(total);
        payload.advance(HEADER_SIZE);
        Ok(Some(Frame { msg_type, flags, request_id, payload: payload.freeze() }))
    }
}

impl Encoder<Frame> for FrameCodec {
    type Error = ProtocolError;

    fn encode(&mut self, frame: Frame, dst: &mut BytesMut) -> Result<(), ProtocolError> {
        if frame.payload.len() > MAX_PAYLOAD_SIZE {
            return Err(ProtocolError::PayloadTooLarge {
                size: frame.payload.len(),
                max: MAX_PAYLOAD_SIZE,
            });
        }

        dst.reserve(frame.wire_size());
        let start = dst.len();
        dst.put_u16(MAGIC);
        dst.put_u8(VERSION);
        dst.put_u8(frame.msg_type.as_byte());
        dst.put_u8(frame.flags.bits());
        dst.put_u32(frame.payload.len() as u32);
        dst.put_u64(frame.request_id);
        let checksum = checksum(&dst[start..], &frame.payload);
        dst.put_u32(checksum);
        dst.put_slice(&frame.payload);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn encode(frame: Frame) -> BytesMut {
        FrameCodec::encode_to_bytes(frame).unwrap()
    }

    #[test]
    fn every_message_type_roundtrips() {
        for (i, &msg_type) in MessageType::ALL.iter().enumerate() {
            let frame = Frame::encrypted(msg_type, i as u64, vec![i as u8; i]);
            assert_eq!(FrameCodec::decode_exact(encode(frame.clone())).unwrap(), frame);
        }
    }

    #[test]
    fn partial_input_waits_for_more_bytes() {
        let frame = Frame::plain(MessageType::Data, Bytes::from_static(b"hello"));
        let bytes = encode(frame.clone());

        let mut codec = FrameCodec::default();
        let mut buf = BytesMut::new();
        for &byte in &bytes[..bytes.len() - 1] {
            buf.put_u8(byte);
            assert!(codec.decode(&mut buf).unwrap().is_none());
        }
        buf.put_u8(*bytes.last().unwrap());
        assert_eq!(codec.decode(&mut buf).unwrap(), Some(frame));
        assert!(buf.is_empty());
    }

    #[test]
    fn consecutive_frames_decode_in_order() {
        let mut buf = encode(Frame::plain(MessageType::Ping, Bytes::new()));
        buf.extend_from_slice(&encode(Frame::plain(MessageType::Data, &b"hi"[..])));

        let mut codec = FrameCodec::default();
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap().msg_type, MessageType::Ping);
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap().payload, &b"hi"[..]);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[test]
    fn corruption_is_detected_anywhere_in_the_frame() {
        let clean = encode(Frame::plain(MessageType::Data, &b"important"[..]));
        for i in 0..clean.len() {
            // The length field is special: a larger value just waits for more data.
            if (5..9).contains(&i) {
                continue;
            }
            let mut bytes = clean.clone();
            bytes[i] ^= 0xFF;
            assert!(FrameCodec::default().decode(&mut bytes).is_err(), "byte {i}");
        }
    }

    #[test]
    fn oversized_payload_is_rejected_from_the_header_alone() {
        let mut bytes = encode(Frame::plain(MessageType::Data, vec![0; 100]));
        bytes.truncate(HEADER_SIZE);
        let err = FrameCodec::new(99).decode(&mut bytes).unwrap_err();
        assert!(matches!(err, ProtocolError::PayloadTooLarge { size: 100, max: 99 }));
    }

    #[test]
    fn oversized_payload_cannot_be_encoded() {
        let frame = Frame::plain(MessageType::Data, vec![0; MAX_PAYLOAD_SIZE + 1]);
        assert!(FrameCodec::encode_to_bytes(frame).is_err());
    }
}
