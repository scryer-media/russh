//! `ssh-mldsa44-ed25519` public keys.

use crate::{Error, Result, mldsa44_ed25519::PUBLIC_KEY_SIZE};
use alloc::boxed::Box;
use core::fmt;
use encoding::{CheckedSum, Decode, Encode, Reader, Writer};

/// ML-DSA-44 + Ed25519 composite public key: the 1312-byte ML-DSA-44 key
/// followed by the 32-byte Ed25519 key.
#[derive(Clone, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct MlDsa44Ed25519PublicKey(pub(crate) Box<[u8; PUBLIC_KEY_SIZE]>);

impl MlDsa44Ed25519PublicKey {
    /// Size of the composite public key in bytes.
    pub const BYTE_SIZE: usize = PUBLIC_KEY_SIZE;

    /// Parse the raw composite key.
    ///
    /// # Errors
    /// Returns [`encoding::Error::Length`] if `bytes` is not exactly
    /// [`Self::BYTE_SIZE`] long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; PUBLIC_KEY_SIZE] = bytes
            .try_into()
            .map_err(|_| Error::from(encoding::Error::Length))?;
        Ok(Self(Box::new(bytes)))
    }

    /// Borrow the raw composite key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }
}

impl AsRef<[u8]> for MlDsa44Ed25519PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl TryFrom<&[u8]> for MlDsa44Ed25519PublicKey {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl Decode for MlDsa44Ed25519PublicKey {
    type Error = Error;

    fn decode(reader: &mut impl Reader) -> Result<Self> {
        // `read_byten` refuses a longer string; a shorter one is refused here.
        let mut bytes = Box::new([0u8; PUBLIC_KEY_SIZE]);
        if reader.read_byten(bytes.as_mut_slice())?.len() != PUBLIC_KEY_SIZE {
            return Err(encoding::Error::Length.into());
        }
        Ok(Self(bytes))
    }
}

impl Encode for MlDsa44Ed25519PublicKey {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [4, PUBLIC_KEY_SIZE].checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.0.as_slice().encode(writer)
    }
}

impl fmt::Debug for MlDsa44Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa44Ed25519PublicKey(")?;
        for byte in &self.0[..16] {
            write!(f, "{byte:02X}")?;
        }
        f.write_str("..)")
    }
}
