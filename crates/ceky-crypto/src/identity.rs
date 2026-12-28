//! Long-term cryptographic identity of a node.

use crate::{CryptoError, PeerId};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

/// Prefix of the message signed to bind an X25519 key to an identity, so the
/// signature cannot be mistaken for one made for another purpose.
const BINDING_CONTEXT: &[u8] = b"cekyp2p/v2/static-key";

/// Size of an encoded identity proof: Ed25519 public key + signature.
pub(crate) const PROOF_SIZE: usize = 32 + 64;

/// Size of the identity file: Ed25519 secret + X25519 secret.
const FILE_SIZE: usize = 64;

/// The keys of a node.
///
/// Whoever holds the identity file *is* the node, so it is written with
/// owner-only permissions and never leaves the machine.
pub struct Identity {
    signing_key: SigningKey,
    static_secret: X25519Secret,
    static_public: X25519PublicKey,
    peer_id: PeerId,
}

impl Identity {
    /// Create an identity with fresh random keys.
    pub fn generate() -> Self {
        Self::from_secrets(SigningKey::generate(&mut OsRng), X25519Secret::random_from_rng(OsRng))
    }

    fn from_secrets(signing_key: SigningKey, static_secret: X25519Secret) -> Self {
        Self {
            peer_id: PeerId::from_public_key(&signing_key.verifying_key()),
            static_public: X25519PublicKey::from(&static_secret),
            signing_key,
            static_secret,
        }
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub(crate) fn static_secret(&self) -> &X25519Secret {
        &self.static_secret
    }

    pub(crate) fn static_public(&self) -> &X25519PublicKey {
        &self.static_public
    }

    /// Proof, sent inside the handshake, that our X25519 key belongs to our PeerId.
    pub(crate) fn proof(&self) -> [u8; PROOF_SIZE] {
        let signature = self.signing_key.sign(&binding_message(self.static_public.as_bytes()));
        let mut proof = [0u8; PROOF_SIZE];
        proof[..32].copy_from_slice(self.signing_key.verifying_key().as_bytes());
        proof[32..].copy_from_slice(&signature.to_bytes());
        proof
    }

    /// Check a peer's proof for the X25519 key it used and return its PeerId.
    pub(crate) fn verify_proof(
        proof: &[u8],
        static_public: &[u8; 32],
    ) -> Result<PeerId, CryptoError> {
        let invalid = |_| CryptoError::InvalidIdentityProof;
        let proof: &[u8; PROOF_SIZE] =
            proof.try_into().map_err(|_| CryptoError::InvalidIdentityProof)?;
        let (key, signature) = proof.split_at(32);
        let key = VerifyingKey::try_from(key).map_err(invalid)?;
        let signature = Signature::from_slice(signature).map_err(invalid)?;
        key.verify_strict(&binding_message(static_public), &signature).map_err(invalid)?;
        Ok(PeerId::from_public_key(&key))
    }

    /// Load the identity stored at `path`, creating it on first use.
    pub fn load_or_create(path: &Path) -> Result<Self, CryptoError> {
        match Self::load(path) {
            Err(CryptoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                let identity = Self::generate();
                identity.save_new(path)?;
                Ok(identity)
            }
            result => result,
        }
    }

    /// Load an identity file.
    pub fn load(path: &Path) -> Result<Self, CryptoError> {
        let data = Zeroizing::new(std::fs::read(path)?);
        let data: &[u8; FILE_SIZE] = data
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::DamagedIdentityFile { len: data.len() })?;
        let mut signing = Zeroizing::new([0u8; 32]);
        let mut secret = Zeroizing::new([0u8; 32]);
        signing.copy_from_slice(&data[..32]);
        secret.copy_from_slice(&data[32..]);
        Ok(Self::from_secrets(SigningKey::from_bytes(&signing), X25519Secret::from(*secret)))
    }

    /// Write the identity to a new file. Refuses to overwrite an existing one.
    pub fn save_new(&self, path: &Path) -> Result<(), CryptoError> {
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);

        let mut data = Zeroizing::new([0u8; FILE_SIZE]);
        data[..32].copy_from_slice(self.signing_key.as_bytes());
        data[32..].copy_from_slice(self.static_secret.as_bytes());

        let mut file = options.open(path)?;
        file.write_all(data.as_slice())?;
        file.sync_all()?;
        Ok(())
    }
}

fn binding_message(static_public: &[u8; 32]) -> Vec<u8> {
    [BINDING_CONTEXT, static_public].concat()
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").field("peer_id", &self.peer_id).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_verifies_only_for_its_own_key() {
        let a = Identity::generate();
        let b = Identity::generate();
        let verified = Identity::verify_proof(&a.proof(), a.static_public().as_bytes()).unwrap();
        assert_eq!(verified, a.peer_id());

        // B replaying A's proof for B's own handshake key must fail.
        assert!(Identity::verify_proof(&a.proof(), b.static_public().as_bytes()).is_err());
        assert!(Identity::verify_proof(&[], a.static_public().as_bytes()).is_err());
    }

    #[test]
    fn identity_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/identity.key");
        let created = Identity::load_or_create(&path).unwrap();
        let loaded = Identity::load_or_create(&path).unwrap();
        assert_eq!(created.peer_id(), loaded.peer_id());
        assert_eq!(created.static_public(), loaded.static_public());
    }

    #[test]
    fn existing_or_damaged_files_are_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        std::fs::write(&path, b"oops").unwrap();
        assert!(matches!(
            Identity::load_or_create(&path),
            Err(CryptoError::DamagedIdentityFile { len: 4 })
        ));
        assert!(Identity::generate().save_new(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"oops");
    }

    #[cfg(unix)]
    #[test]
    fn identity_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        Identity::generate().save_new(&path).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}
