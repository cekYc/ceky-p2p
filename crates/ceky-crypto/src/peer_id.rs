//! [`PeerId`], the permanent address of a node.

use crate::CryptoError;
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

/// `SHA-256(Ed25519 public key)`.
///
/// Displays as 64 hex characters. Use [`PeerId::short`] where space is tight.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId([u8; 32]);

impl PeerId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_public_key(key: &VerifyingKey) -> Self {
        Self(Sha256::digest(key.as_bytes()).into())
    }

    /// Abbreviated form for logs and labels, e.g. `d6473038…b2a1`.
    pub fn short(&self) -> String {
        let hex = self.to_string();
        format!("{}…{}", &hex[..8], &hex[60..])
    }

    /// Kademlia XOR distance.
    pub fn xor_distance(&self, other: &PeerId) -> [u8; 32] {
        std::array::from_fn(|i| self.0[i] ^ other.0[i])
    }

    /// Which k-bucket `other` belongs to: `floor(log2(distance))`.
    ///
    /// 255 is the far half of the id space, 0 differs only in the last bit.
    /// `None` if both ids are equal.
    pub fn bucket_index(&self, other: &PeerId) -> Option<usize> {
        let distance = self.xor_distance(other);
        let byte = distance.iter().position(|&b| b != 0)?;
        Some(255 - (byte * 8 + distance[byte].leading_zeros() as usize))
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({})", self.short())
    }
}

impl FromStr for PeerId {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, CryptoError> {
        // The ASCII check also keeps the byte slicing below on char boundaries.
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CryptoError::InvalidPeerId);
        }
        let mut id = [0u8; 32];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| CryptoError::InvalidPeerId)?;
        }
        Ok(Self(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_parse_roundtrip() {
        let id = PeerId::from_bytes(std::array::from_fn(|i| i as u8 * 7));
        assert_eq!(id.to_string().len(), 64);
        assert_eq!(id.to_string().parse::<PeerId>().unwrap(), id);
        assert_eq!(id.to_string().to_uppercase().parse::<PeerId>().unwrap(), id);
    }

    #[test]
    fn parsing_garbage_is_an_error_not_a_panic() {
        for bad in ["", "0011", &"g".repeat(64), &"ğ".repeat(32), &"+1".repeat(32)] {
            assert!(bad.parse::<PeerId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn bucket_index_grows_with_distance() {
        let local = PeerId::from_bytes([0; 32]);
        let mut previous = None;
        for bit in 0..256 {
            let mut bytes = [0u8; 32];
            bytes[31 - bit / 8] = 1 << (bit % 8);
            let index = local.bucket_index(&PeerId::from_bytes(bytes));
            assert_eq!(index, Some(bit));
            assert!(index > previous);
            previous = index;
        }
        assert_eq!(local.bucket_index(&local), None);
    }
}
