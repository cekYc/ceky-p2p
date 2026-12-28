//! `Noise_XX_25519_ChaChaPoly_SHA256` handshake.
//!
//! ```text
//! Initiator                               Responder
//!     │── e ──────────────────────────────────►│
//!     │◄─ e, ee, s, es, {identity proof} ──────│
//!     │── s, se, {identity proof} ────────────►│
//! ```
//!
//! After the exchange both sides hold a pair of session keys and the
//! *verified* PeerId of the other side. Each step consumes the previous state,
//! so messages cannot be processed out of order.

use crate::identity::{Identity, PROOF_SIZE};
use crate::session::{Opener, Sealer, TAG_SIZE, cipher, nonce};
use crate::{CryptoError, PeerId};
use chacha20poly1305::aead::{Aead, Payload};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Exactly 32 bytes, so by the Noise spec it is the initial hash as is.
const PROTOCOL_NAME: &[u8; 32] = b"Noise_XX_25519_ChaChaPoly_SHA256";

/// Both sides must agree on this, which keeps other protocols and
/// incompatible versions of ours from completing a handshake.
const PROLOGUE: &[u8] = b"cekyp2p/v2";

const KEY_SIZE: usize = 32;
const SEALED_KEY_SIZE: usize = KEY_SIZE + TAG_SIZE;
const SEALED_PROOF_SIZE: usize = PROOF_SIZE + TAG_SIZE;

type Secret = Zeroizing<[u8; 32]>;

/// Result of a successful handshake.
pub struct Established {
    /// Who we are talking to. Proven by the peer's signature.
    pub peer_id: PeerId,
    pub sealer: Sealer,
    pub opener: Opener,
}

/// Initiator waiting for the responder's message.
pub struct Initiator {
    identity: Arc<Identity>,
    state: SymmetricState,
    ephemeral: StaticSecret,
}

impl Initiator {
    /// Begin a handshake. Returns the state and message 1.
    pub fn start(identity: Arc<Identity>) -> (Self, Vec<u8>) {
        Self::start_with(identity, StaticSecret::random_from_rng(OsRng))
    }

    fn start_with(identity: Arc<Identity>, ephemeral: StaticSecret) -> (Self, Vec<u8>) {
        let mut state = SymmetricState::new();
        let public = PublicKey::from(&ephemeral);
        state.mix_hash(public.as_bytes());
        state.mix_hash(&[]); // empty payload of message 1
        (Self { identity, state, ephemeral }, public.as_bytes().to_vec())
    }

    /// Process message 2. Returns message 3 and the finished session.
    pub fn finish(mut self, message2: &[u8]) -> Result<(Vec<u8>, Established), CryptoError> {
        if message2.len() != KEY_SIZE + SEALED_KEY_SIZE + SEALED_PROOF_SIZE {
            return Err(CryptoError::MalformedHandshake);
        }
        let (their_ephemeral, rest) = message2.split_at(KEY_SIZE);
        let (sealed_static, sealed_proof) = rest.split_at(SEALED_KEY_SIZE);

        let their_ephemeral = to_key(their_ephemeral)?;
        self.state.mix_hash(&their_ephemeral);
        self.state.mix_key(&dh(&self.ephemeral, &their_ephemeral)?); // ee
        let their_static = to_key(&self.state.decrypt_and_hash(sealed_static)?)?; // s
        self.state.mix_key(&dh(&self.ephemeral, &their_static)?); // es
        let proof = self.state.decrypt_and_hash(sealed_proof)?;
        let peer_id = Identity::verify_proof(&proof, &their_static)?;

        let mut message3 = self.state.encrypt_and_hash(self.identity.static_public().as_bytes())?; // s
        self.state.mix_key(&dh(self.identity.static_secret(), &their_ephemeral)?); // se
        message3.extend(self.state.encrypt_and_hash(&self.identity.proof())?);

        let (ours, theirs) = self.state.split();
        let session =
            Established { peer_id, sealer: Sealer::new(&ours), opener: Opener::new(&theirs) };
        Ok((message3, session))
    }
}

/// Responder waiting for the initiator's final message.
pub struct Responder {
    state: SymmetricState,
    ephemeral: StaticSecret,
}

impl Responder {
    /// Answer message 1. Returns the state and message 2.
    pub fn respond(identity: &Identity, message1: &[u8]) -> Result<(Self, Vec<u8>), CryptoError> {
        let their_ephemeral = to_key(message1)?;
        let mut state = SymmetricState::new();
        state.mix_hash(&their_ephemeral);
        state.mix_hash(&[]); // empty payload of message 1

        let ephemeral = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&ephemeral);
        let mut message2 = public.as_bytes().to_vec();
        state.mix_hash(public.as_bytes());
        state.mix_key(&dh(&ephemeral, &their_ephemeral)?); // ee
        message2.extend(state.encrypt_and_hash(identity.static_public().as_bytes())?); // s
        state.mix_key(&dh(identity.static_secret(), &their_ephemeral)?); // es
        message2.extend(state.encrypt_and_hash(&identity.proof())?);
        Ok((Self { state, ephemeral }, message2))
    }

    /// Process message 3 and finish the handshake.
    pub fn finish(mut self, message3: &[u8]) -> Result<Established, CryptoError> {
        if message3.len() != SEALED_KEY_SIZE + SEALED_PROOF_SIZE {
            return Err(CryptoError::MalformedHandshake);
        }
        let (sealed_static, sealed_proof) = message3.split_at(SEALED_KEY_SIZE);
        let their_static = to_key(&self.state.decrypt_and_hash(sealed_static)?)?; // s
        self.state.mix_key(&dh(&self.ephemeral, &their_static)?); // se
        let proof = self.state.decrypt_and_hash(sealed_proof)?;
        let peer_id = Identity::verify_proof(&proof, &their_static)?;

        let (theirs, ours) = self.state.split();
        Ok(Established { peer_id, sealer: Sealer::new(&ours), opener: Opener::new(&theirs) })
    }
}

/// The spec's `SymmetricState` including its `CipherState`.
struct SymmetricState {
    hash: [u8; 32],
    chaining_key: Secret,
    key: Option<Secret>,
    nonce: u64,
}

impl SymmetricState {
    fn new() -> Self {
        let mut state = Self {
            hash: *PROTOCOL_NAME,
            chaining_key: Zeroizing::new(*PROTOCOL_NAME),
            key: None,
            nonce: 0,
        };
        state.mix_hash(PROLOGUE);
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = Sha256::new().chain_update(self.hash).chain_update(data).finalize().into();
    }

    fn mix_key(&mut self, input: &Secret) {
        let (chaining_key, key) = hkdf(&self.chaining_key, input.as_slice());
        self.chaining_key = chaining_key;
        self.key = Some(key);
        self.nonce = 0;
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let key = self.key.as_ref().ok_or(CryptoError::MalformedHandshake)?;
        let sealed = cipher(key)
            .encrypt(&nonce(self.nonce), Payload { msg: plaintext, aad: &self.hash })
            .map_err(|_| CryptoError::MalformedHandshake)?;
        self.nonce += 1;
        self.mix_hash(&sealed);
        Ok(sealed)
    }

    fn decrypt_and_hash(&mut self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let key = self.key.as_ref().ok_or(CryptoError::MalformedHandshake)?;
        let plaintext = cipher(key)
            .decrypt(&nonce(self.nonce), Payload { msg: sealed, aad: &self.hash })
            .map_err(|_| CryptoError::DecryptionFailed)?;
        self.nonce += 1;
        self.mix_hash(sealed);
        Ok(Zeroizing::new(plaintext))
    }

    /// Final keys: (initiator to responder, responder to initiator).
    fn split(self) -> (Secret, Secret) {
        hkdf(&self.chaining_key, &[])
    }
}

fn to_key(bytes: &[u8]) -> Result<[u8; 32], CryptoError> {
    bytes.try_into().map_err(|_| CryptoError::MalformedHandshake)
}

fn dh(secret: &StaticSecret, public: &[u8; 32]) -> Result<Secret, CryptoError> {
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    if !shared.was_contributory() {
        return Err(CryptoError::WeakPublicKey);
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

/// The two-output HKDF of the Noise spec.
fn hkdf(chaining_key: &[u8; 32], input: &[u8]) -> (Secret, Secret) {
    let temp = Zeroizing::new(hmac_sha256(chaining_key, &[input]));
    let first = Zeroizing::new(hmac_sha256(&temp, &[&[1]]));
    let second = Zeroizing::new(hmac_sha256(&temp, &[first.as_slice(), &[2]]));
    (first, second)
}

fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let pad = |byte: u8| {
        let mut block = Zeroizing::new([byte; 64]);
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        block
    };
    let mut inner = Sha256::new().chain_update(pad(0x36).as_slice());
    parts.iter().for_each(|part| inner.update(part));
    let outer = Sha256::new().chain_update(pad(0x5c).as_slice());
    outer.chain_update(inner.finalize()).finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identities() -> (Arc<Identity>, Arc<Identity>) {
        (Arc::new(Identity::generate()), Arc::new(Identity::generate()))
    }

    fn assert_can_talk(a: &mut Established, b: &mut Established) {
        for (from, to) in [(&mut a.sealer, &mut b.opener), (&mut b.sealer, &mut a.opener)] {
            let (nonce, sealed) = from.seal(b"ad", b"merhaba").unwrap();
            assert_eq!(to.open(nonce, b"ad", &sealed).unwrap(), b"merhaba");
        }
    }

    #[test]
    fn both_sides_learn_the_verified_peer_id() {
        let (alice, bob) = identities();
        let (initiator, message1) = Initiator::start(alice.clone());
        let (responder, message2) = Responder::respond(&bob, &message1).unwrap();
        let (message3, mut a) = initiator.finish(&message2).unwrap();
        let mut b = responder.finish(&message3).unwrap();

        assert_eq!(a.peer_id, bob.peer_id());
        assert_eq!(b.peer_id, alice.peer_id());
        assert_can_talk(&mut a, &mut b);
    }

    #[test]
    fn any_modified_byte_aborts_the_handshake() {
        let (alice, bob) = identities();
        let (_, message1) = Initiator::start(alice.clone());
        let (_, message2) = Responder::respond(&bob, &message1).unwrap();
        for i in (0..message2.len()).step_by(7) {
            let (initiator, message1) = Initiator::start(alice.clone());
            let (_, mut message2) = Responder::respond(&bob, &message1).unwrap();
            message2[i] ^= 1;
            assert!(initiator.finish(&message2).is_err(), "message 2, byte {i}");
        }
        for i in (0..SEALED_KEY_SIZE + SEALED_PROOF_SIZE).step_by(7) {
            let (initiator, message1) = Initiator::start(alice.clone());
            let (responder, message2) = Responder::respond(&bob, &message1).unwrap();
            let (mut message3, _) = initiator.finish(&message2).unwrap();
            message3[i] ^= 1;
            assert!(responder.finish(&message3).is_err(), "message 3, byte {i}");
        }
    }

    #[test]
    fn malformed_messages_are_errors_not_panics() {
        let (alice, bob) = identities();
        for len in [0, 31, 33, 500] {
            assert!(Responder::respond(&bob, &vec![9; len]).is_err());
            let (initiator, message1) = Initiator::start(alice.clone());
            assert!(initiator.finish(&vec![9; len]).is_err());
            let (responder, _) = Responder::respond(&bob, &message1).unwrap();
            assert!(responder.finish(&vec![9; len]).is_err());
        }
        // An all-zero key would force a predictable shared secret.
        assert!(matches!(Responder::respond(&bob, &[0; 32]), Err(CryptoError::WeakPublicKey)));
    }

    #[test]
    fn a_stolen_proof_cannot_be_used_with_another_key() {
        // Mallory claims to be Alice by sending Alice's public proof, but has
        // to use a different X25519 key since Alice's secret is unknown.
        let (alice, bob) = identities();
        let mallory_secret = StaticSecret::random_from_rng(OsRng);
        let mut mallory = snow(&mallory_secret).build_initiator().unwrap();
        let (mut out, mut scratch) = ([0u8; 512], [0u8; 512]);

        let n = mallory.write_message(&[], &mut out).unwrap();
        let (responder, message2) = Responder::respond(&bob, &out[..n]).unwrap();
        mallory.read_message(&message2, &mut scratch).unwrap();
        let n = mallory.write_message(&alice.proof(), &mut out).unwrap();
        assert!(matches!(responder.finish(&out[..n]), Err(CryptoError::InvalidIdentityProof)));
    }

    fn snow(secret: &StaticSecret) -> snow::Builder<'_> {
        snow::Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap())
            .prologue(PROLOGUE)
            .unwrap()
            .local_private_key(secret.as_bytes())
            .unwrap()
    }

    /// Our initiator against an independent implementation of the spec.
    #[test]
    fn interoperates_with_snow_as_initiator() {
        let (alice, bob) = identities();
        let mut theirs = snow(bob.static_secret()).build_responder().unwrap();
        let (mut out, mut scratch) = ([0u8; 512], [0u8; 512]);

        let (initiator, message1) = Initiator::start(alice.clone());
        theirs.read_message(&message1, &mut scratch).unwrap();
        let n = theirs.write_message(&bob.proof(), &mut out).unwrap();
        let (message3, mut ours) = initiator.finish(&out[..n]).unwrap();
        let n = theirs.read_message(&message3, &mut scratch).unwrap();
        assert_eq!(&scratch[..n], &alice.proof());

        let mut theirs = theirs.into_transport_mode().unwrap();
        let (_, sealed) = ours.sealer.seal(&[], b"ping").unwrap();
        let n = theirs.read_message(&sealed, &mut scratch).unwrap();
        assert_eq!(&scratch[..n], b"ping");
        let n = theirs.write_message(b"pong", &mut out).unwrap();
        assert_eq!(ours.opener.open(0, &[], &out[..n]).unwrap(), b"pong");
    }

    /// Our responder against an independent implementation of the spec.
    #[test]
    fn interoperates_with_snow_as_responder() {
        let (alice, bob) = identities();
        let mut theirs = snow(alice.static_secret()).build_initiator().unwrap();
        let (mut out, mut scratch) = ([0u8; 512], [0u8; 512]);

        let n = theirs.write_message(&[], &mut out).unwrap();
        let (responder, message2) = Responder::respond(&bob, &out[..n]).unwrap();
        let n = theirs.read_message(&message2, &mut scratch).unwrap();
        assert_eq!(&scratch[..n], &bob.proof());
        let n = theirs.write_message(&alice.proof(), &mut out).unwrap();
        let mut ours = responder.finish(&out[..n]).unwrap();
        assert_eq!(ours.peer_id, alice.peer_id());

        let mut theirs = theirs.into_transport_mode().unwrap();
        let n = theirs.write_message(b"ping", &mut out).unwrap();
        assert_eq!(ours.opener.open(0, &[], &out[..n]).unwrap(), b"ping");
    }

    /// RFC 4231, test case 2 (key padded to 32 bytes, which HMAC treats alike).
    #[test]
    fn hmac_matches_the_rfc() {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        let expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        let mac = hmac_sha256(&key, &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(PeerId::from_bytes(mac).to_string(), expected);
    }
}
