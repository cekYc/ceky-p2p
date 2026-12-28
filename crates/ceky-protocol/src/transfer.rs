//! Payloads of the file transfer messages.
//!
//! ```text
//! sender                                   receiver
//!   │── FileOffer(id, name, size, hash) ────►│   user decides
//!   │◄── FileAccept(id, next_chunk) ─────────│   >0 resumes a partial file
//!   │── FileChunk(id, index, data) ─────────►│   in order, windowed
//!   │◄── FileChunkAck(id, next_chunk) ───────│   cumulative
//!   │◄── FileComplete(id) ───────────────────│   hash verified
//! ```
//!
//! Either side may send `FileCancel` at any point.

use crate::DecodeError;
use crate::wire::Reader;
use bytes::{BufMut, Bytes, BytesMut};
use std::fmt;

/// Longest file name accepted, in bytes.
pub const MAX_FILE_NAME_LEN: usize = 255;

/// Largest chunk a sender may announce.
pub const MAX_CHUNK_SIZE: u32 = 256 * 1024;

/// Random id chosen by the sender of a file.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferId(pub [u8; 16]);

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransferId({self})")
    }
}

impl std::str::FromStr for TransferId {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Self, DecodeError> {
        let err = DecodeError::Invalid { field: "transfer id" };
        if s.len() != 32 || !s.is_ascii() {
            return Err(err);
        }
        let mut id = [0u8; 16];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| err.clone())?;
        }
        Ok(Self(id))
    }
}

/// Number of chunks needed for a file, or `None` if it does not fit in `u32`.
pub fn chunk_count(file_size: u64, chunk_size: u32) -> Option<u32> {
    u32::try_from(file_size.div_ceil(u64::from(chunk_size.max(1)))).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOffer {
    pub id: TransferId,
    /// Name suggested by the sender. Untrusted: sanitize before using as a path.
    pub name: String,
    pub size: u64,
    pub chunk_size: u32,
    /// Hash over the hashes of all chunks.
    pub hash: [u8; 32],
}

impl FileOffer {
    pub fn total_chunks(&self) -> u32 {
        // `decode` and the sender both guarantee that this fits.
        chunk_count(self.size, self.chunk_size).unwrap_or(u32::MAX)
    }

    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(60 + self.name.len());
        buf.put_slice(&self.id.0);
        buf.put_u64(self.size);
        buf.put_u32(self.chunk_size);
        buf.put_slice(&self.hash);
        buf.put_slice(self.name.as_bytes());
        buf.freeze()
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        let id = TransferId(r.array()?);
        let size = r.u64()?;
        let chunk_size = r.u32()?;
        let hash = r.array()?;
        let name = r.rest();

        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(DecodeError::Invalid { field: "chunk size" });
        }
        if chunk_count(size, chunk_size).is_none() {
            return Err(DecodeError::Invalid { field: "file size" });
        }
        if name.is_empty() || name.len() > MAX_FILE_NAME_LEN {
            return Err(DecodeError::Invalid { field: "file name" });
        }
        let name = String::from_utf8(name.to_vec())
            .map_err(|_| DecodeError::Invalid { field: "file name" })?;
        Ok(Self { id, name, size, chunk_size, hash })
    }
}

/// Position in a transfer. Shared layout of `FileAccept` and `FileChunkAck`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProgress {
    pub id: TransferId,
    /// First chunk the receiver does not have yet.
    pub next_chunk: u32,
}

impl FileProgress {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(20);
        buf.put_slice(&self.id.0);
        buf.put_u32(self.next_chunk);
        buf.freeze()
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        let msg = Self { id: TransferId(r.array()?), next_chunk: r.u32()? };
        r.finish()?;
        Ok(msg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChunk {
    pub id: TransferId,
    pub index: u32,
    pub data: Bytes,
}

impl FileChunk {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(20 + self.data.len());
        buf.put_slice(&self.id.0);
        buf.put_u32(self.index);
        buf.put_slice(&self.data);
        buf.freeze()
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        Ok(Self { id: TransferId(r.array()?), index: r.u32()?, data: r.rest() })
    }
}

/// Payload of the messages that only name a transfer:
/// `FileReject`, `FileComplete` and `FileCancel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    pub id: TransferId,
}

impl FileRef {
    pub fn encode(&self) -> Bytes {
        Bytes::copy_from_slice(&self.id.0)
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        let msg = Self { id: TransferId(r.array()?) };
        r.finish()?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: TransferId = TransferId([0xAB; 16]);

    fn offer() -> FileOffer {
        FileOffer {
            id: ID,
            name: "tatil fotoğrafı.jpg".into(),
            size: 10_000,
            chunk_size: 1024,
            hash: [0xCD; 32],
        }
    }

    #[test]
    fn messages_roundtrip() {
        assert_eq!(FileOffer::decode(offer().encode()).unwrap(), offer());
        let progress = FileProgress { id: ID, next_chunk: 12 };
        assert_eq!(FileProgress::decode(progress.encode()).unwrap(), progress);
        let chunk = FileChunk { id: ID, index: 7, data: Bytes::from_static(b"chunk") };
        assert_eq!(FileChunk::decode(chunk.encode()).unwrap(), chunk);
        let file_ref = FileRef { id: ID };
        assert_eq!(FileRef::decode(file_ref.encode()).unwrap(), file_ref);
        assert_eq!(ID.to_string().parse::<TransferId>().unwrap(), ID);
    }

    #[test]
    fn chunk_counts() {
        assert_eq!(chunk_count(0, 1024), Some(0));
        assert_eq!(chunk_count(1, 1024), Some(1));
        assert_eq!(chunk_count(1024, 1024), Some(1));
        assert_eq!(chunk_count(1025, 1024), Some(2));
        assert_eq!(chunk_count(u64::MAX, 1), None);
    }

    #[test]
    fn hostile_offers_are_rejected() {
        for bad in [
            FileOffer { chunk_size: 0, ..offer() },
            FileOffer { chunk_size: MAX_CHUNK_SIZE + 1, ..offer() },
            FileOffer { size: u64::MAX, ..offer() },
            FileOffer { name: String::new(), ..offer() },
            FileOffer { name: "x".repeat(MAX_FILE_NAME_LEN + 1), ..offer() },
        ] {
            assert!(FileOffer::decode(bad.encode()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn transfer_id_parsing_never_panics() {
        for bad in ["", "ab", &"ğ".repeat(16), &"zz".repeat(16)] {
            assert!(bad.parse::<TransferId>().is_err());
        }
    }
}
