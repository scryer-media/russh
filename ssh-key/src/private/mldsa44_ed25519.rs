//! `ssh-mldsa44-ed25519` private keys.

use crate::{
    Error, Result,
    mldsa44_ed25519::{PRIVATE_KEY_SIZE, public_key},
    public::MlDsa44Ed25519PublicKey,
};
use core::fmt;
use ctutils::{Choice, CtEq};
use encoding::{CheckedSum, Decode, Encode, Reader, Writer};
use zeroize::Zeroizing;

#[cfg(feature = "rand_core")]
use rand_core::CryptoRng;

/// ML-DSA-44 + Ed25519 composite keypair.
///
/// The private half is the 32-byte ML-DSA-44 seed followed by the 32-byte
/// Ed25519 seed, and is zeroed on drop. The public half is always the one the
/// seeds expand to.
#[derive(Clone)]
pub struct MlDsa44Ed25519Keypair {
    seeds: Zeroizing<[u8; PRIVATE_KEY_SIZE]>,
    public: MlDsa44Ed25519PublicKey,
}

impl MlDsa44Ed25519Keypair {
    /// Size of the composite private key in bytes.
    pub const PRIVATE_KEY_SIZE: usize = PRIVATE_KEY_SIZE;

    /// Generate a random keypair.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if AWS-LC cannot expand the seeds.
    #[cfg(feature = "rand_core")]
    pub fn random<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut seeds = Zeroizing::new([0u8; PRIVATE_KEY_SIZE]);
        rng.fill_bytes(seeds.as_mut_slice());
        Self::from_seeds(&seeds)
    }

    /// Expand a keypair from the ML-DSA-44 seed followed by the Ed25519 seed.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if AWS-LC cannot expand the seeds.
    pub fn from_seeds(seeds: &[u8; PRIVATE_KEY_SIZE]) -> Result<Self> {
        let seeds = Zeroizing::new(*seeds);
        let public = MlDsa44Ed25519PublicKey(public_key(&seeds)?);
        Ok(Self { seeds, public })
    }

    /// The public half.
    #[must_use]
    pub fn public(&self) -> &MlDsa44Ed25519PublicKey {
        &self.public
    }

    /// The private half: the ML-DSA-44 seed, then the Ed25519 seed.
    #[must_use]
    pub fn private_bytes(&self) -> &[u8; PRIVATE_KEY_SIZE] {
        &self.seeds
    }

    /// Sign with composite context `ctx` (empty in SSH).
    pub(crate) fn sign_raw(&self, message: &[u8]) -> Result<alloc::vec::Vec<u8>> {
        crate::mldsa44_ed25519::sign(&self.seeds, self.public.as_bytes(), message, b"")
    }
}

impl CtEq for MlDsa44Ed25519Keypair {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.public == other.public))
            & self.seeds.as_slice().ct_eq(other.seeds.as_slice())
    }
}

impl Eq for MlDsa44Ed25519Keypair {}

impl PartialEq for MlDsa44Ed25519Keypair {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Decode for MlDsa44Ed25519Keypair {
    type Error = Error;

    /// `string public_key`, `string private_key`, as OpenSSH writes them. The
    /// private key must expand to the stored public key.
    fn decode(reader: &mut impl Reader) -> Result<Self> {
        let public = MlDsa44Ed25519PublicKey::decode(reader)?;
        let mut seeds = Zeroizing::new([0u8; PRIVATE_KEY_SIZE]);
        if reader.read_byten(seeds.as_mut_slice())?.len() != PRIVATE_KEY_SIZE {
            return Err(encoding::Error::Length.into());
        }
        let keypair = Self::from_seeds(&seeds)?;
        if keypair.public == public {
            Ok(keypair)
        } else {
            Err(Error::Crypto)
        }
    }
}

impl Encode for MlDsa44Ed25519Keypair {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [self.public.encoded_len()?, 4, PRIVATE_KEY_SIZE].checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.public.encode(writer)?;
        self.seeds.as_slice().encode(writer)
    }
}

impl From<&MlDsa44Ed25519Keypair> for MlDsa44Ed25519PublicKey {
    fn from(keypair: &MlDsa44Ed25519Keypair) -> MlDsa44Ed25519PublicKey {
        keypair.public.clone()
    }
}

impl fmt::Debug for MlDsa44Ed25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa44Ed25519Keypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}
