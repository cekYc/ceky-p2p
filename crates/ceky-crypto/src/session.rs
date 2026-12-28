//! Encrypted traffic after the handshake.
//!
//! Each direction has its own key, held by a [`Sealer`] on the sending side
//! and an [`Opener`] on the receiving side. They are separate values so that
//! reading and writing can run independently.

use crate::CryptoError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

/// Bytes added to every message by the Poly1305 tag.
pub const TAG_SIZE: usize = 16;

/// Nonces at or above this value are refused, far below any reuse.
const MAX_NONCE: u64 = 1 << 48;

/// How far behind the newest message an out-of-order one may arrive.
const REPLAY_WINDOW: u64 = 128;

pub(crate) fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(key))
}

/// Noise nonce layout: 4 zero bytes, then the counter in little endian.
pub(crate) fn nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    bytes.into()
}

/// Encrypts outgoing messages.
pub struct Sealer {
    cipher: ChaCha20Poly1305,
    next_nonce: u64,
}

impl Sealer {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self { cipher: cipher(key), next_nonce: 0 }
    }

    /// Encrypt `plaintext`, authenticating `ad` along with it.
    /// Returns the nonce counter the receiver needs, and the ciphertext.
    pub fn seal(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<(u64, Vec<u8>), CryptoError> {
        let counter = self.next_nonce;
        if counter >= MAX_NONCE {
            return Err(CryptoError::NonceExhausted);
        }
        let ciphertext = self
            .cipher
            .encrypt(&nonce(counter), Payload { msg: plaintext, aad: ad })
            .map_err(|_| CryptoError::NonceExhausted)?;
        self.next_nonce += 1;
        Ok((counter, ciphertext))
    }
}

/// Decrypts incoming messages, accepting each one once.
pub struct Opener {
    cipher: ChaCha20Poly1305,
    window: ReplayWindow,
}

impl Opener {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self { cipher: cipher(key), window: ReplayWindow::default() }
    }

    /// Decrypt a message sealed with the same `ad`.
    pub fn open(
        &mut self,
        counter: u64,
        ad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if counter >= MAX_NONCE || !self.window.is_fresh(counter) {
            return Err(CryptoError::Replayed { nonce: counter });
        }
        let plaintext = self
            .cipher
            .decrypt(&nonce(counter), Payload { msg: ciphertext, aad: ad })
            .map_err(|_| CryptoError::DecryptionFailed)?;
        // Only after authentication, otherwise a forged message could use up
        // the nonce of a genuine one.
        self.window.mark(counter);
        Ok(plaintext)
    }
}

/// Remembers which of the last [`REPLAY_WINDOW`] nonces were received.
#[derive(Default)]
struct ReplayWindow {
    /// One past the highest nonce received.
    end: u64,
    /// Bit `i` is set if nonce `end - 1 - i` was received.
    seen: u128,
}

impl ReplayWindow {
    fn is_fresh(&self, nonce: u64) -> bool {
        if nonce >= self.end {
            return true;
        }
        let age = self.end - 1 - nonce;
        age < REPLAY_WINDOW && self.seen & (1 << age) == 0
    }

    fn mark(&mut self, nonce: u64) {
        if nonce >= self.end {
            let shift = nonce + 1 - self.end;
            self.seen = if shift < REPLAY_WINDOW { self.seen << shift } else { 0 };
            self.end = nonce + 1;
        }
        self.seen |= 1 << (self.end - 1 - nonce);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Sealer, Opener) {
        (Sealer::new(&[7; 32]), Opener::new(&[7; 32]))
    }

    #[test]
    fn seal_open_roundtrip() {
        let (mut sealer, mut opener) = pair();
        for i in 0..5 {
            let (nonce, ciphertext) = sealer.seal(b"header", b"payload").unwrap();
            assert_eq!(nonce, i);
            assert_eq!(ciphertext.len(), 7 + TAG_SIZE);
            assert_eq!(opener.open(nonce, b"header", &ciphertext).unwrap(), b"payload");
        }
    }

    #[test]
    fn tampering_is_detected() {
        let (mut sealer, mut opener) = pair();
        let (nonce, ciphertext) = sealer.seal(b"header", b"payload").unwrap();

        let mut corrupted = ciphertext.clone();
        corrupted[0] ^= 1;
        assert!(opener.open(nonce, b"header", &corrupted).is_err());
        assert!(opener.open(nonce, b"other header", &ciphertext).is_err());
        assert!(opener.open(nonce + 1, b"header", &ciphertext).is_err());

        // None of the forgeries may block the genuine message.
        assert_eq!(opener.open(nonce, b"header", &ciphertext).unwrap(), b"payload");
    }

    #[test]
    fn replays_are_rejected_and_reordering_is_not() {
        let (mut sealer, mut opener) = pair();
        let sealed: Vec<_> = (0..300).map(|_| sealer.seal(b"", b"x").unwrap()).collect();

        for i in [2, 0, 1, 200, 199, 73] {
            let (nonce, ciphertext) = &sealed[i];
            opener.open(*nonce, b"", ciphertext).unwrap();
            assert!(matches!(
                opener.open(*nonce, b"", ciphertext),
                Err(CryptoError::Replayed { .. })
            ));
        }
        // 200 is the newest, so 72 has just fallen out of the 128 wide window.
        assert!(opener.open(72, b"", &sealed[72].1).is_err());
        opener.open(299, b"", &sealed[299].1).unwrap();
    }
}
