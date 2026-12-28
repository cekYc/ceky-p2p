//! Bounds-checked reading and writing of message payloads.

use crate::DecodeError;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::net::{IpAddr, SocketAddr};

/// Cursor over a payload. Every read is checked, so malformed input from a
/// peer becomes a [`DecodeError`] instead of a panic.
pub(crate) struct Reader(Bytes);

impl Reader {
    pub fn new(payload: Bytes) -> Self {
        Self(payload)
    }

    fn need(&self, needed: usize) -> Result<(), DecodeError> {
        let got = self.0.remaining();
        if got < needed {
            return Err(DecodeError::TooShort { needed, got });
        }
        Ok(())
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        self.need(1)?;
        Ok(self.0.get_u8())
    }

    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        self.need(2)?;
        Ok(self.0.get_u16())
    }

    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        self.need(4)?;
        Ok(self.0.get_u32())
    }

    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        self.need(8)?;
        Ok(self.0.get_u64())
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.need(N)?;
        let mut out = [0u8; N];
        self.0.copy_to_slice(&mut out);
        Ok(out)
    }

    /// Everything that has not been read yet.
    pub fn rest(self) -> Bytes {
        self.0
    }

    /// Assert that the whole payload was consumed.
    pub fn finish(self) -> Result<(), DecodeError> {
        match self.0.remaining() {
            0 => Ok(()),
            extra => Err(DecodeError::TrailingBytes(extra)),
        }
    }

    pub fn addr(&mut self) -> Result<SocketAddr, DecodeError> {
        let ip: IpAddr = match self.u8()? {
            4 => self.array::<4>()?.into(),
            6 => self.array::<16>()?.into(),
            _ => return Err(DecodeError::Invalid { field: "address family" }),
        };
        Ok(SocketAddr::new(ip, self.u16()?))
    }
}

pub(crate) fn put_addr(buf: &mut BytesMut, addr: &SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            buf.put_u8(4);
            buf.put_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            buf.put_u8(6);
            buf.put_slice(&ip.octets());
        }
    }
    buf.put_u16(addr.port());
}
