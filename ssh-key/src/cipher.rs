//! Symmetric ciphers that protect OpenSSH private keys, on AWS-LC.
//!
//! Each call encrypts or decrypts one whole private-key section: there is no
//! streaming interface. AES-CBC, AES-CTR and 3DES-CBC take a whole number of
//! blocks; AES-GCM and `chacha20-poly1305@openssh.com` produce and check a
//! detached 16-byte tag.

use core::{fmt, str};
use encoding::{Label, LabelError};

use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    cipher::{
        AES_128, AES_192, AES_256, Algorithm, DecryptingKey, DecryptionContext, EncryptingKey,
        EncryptionContext, UnboundCipherKey,
    },
    iv::FixedLength,
};

const AES128_CBC: &str = "aes128-cbc";
const AES192_CBC: &str = "aes192-cbc";
const AES256_CBC: &str = "aes256-cbc";

const AES128_CTR: &str = "aes128-ctr";
const AES192_CTR: &str = "aes192-ctr";
const AES256_CTR: &str = "aes256-ctr";

const AES128_GCM: &str = "aes128-gcm@openssh.com";
const AES256_GCM: &str = "aes256-gcm@openssh.com";

const CHACHA20_POLY1305: &str = "chacha20-poly1305@openssh.com";

const TDES_CBC: &str = "3des-cbc";

/// Authentication tag of an AEAD cipher.
pub type Tag = [u8; 16];

/// Result type with this module's [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

/// Cipher errors.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// The ciphertext or its tag did not verify, or a tag was given to a
    /// cipher that has none.
    Crypto,
    /// Invalid key size.
    KeySize,
    /// The input is not a whole number of blocks.
    Length,
    /// Invalid initialization vector or nonce size.
    IvSize,
    /// An AEAD cipher was given no tag.
    TagSize,
    /// The cipher is not supported in this build.
    UnsupportedCipher(Cipher),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Crypto => write!(f, "cryptographic error"),
            Error::KeySize => write!(f, "invalid key size"),
            Error::Length => write!(f, "invalid input length"),
            Error::IvSize => write!(f, "invalid initialization vector size"),
            Error::TagSize => write!(f, "invalid AEAD tag size"),
            Error::UnsupportedCipher(cipher) => write!(f, "unsupported cipher: {cipher}"),
        }
    }
}

impl core::error::Error for Error {}

/// Cipher algorithms.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Cipher {
    /// No cipher.
    None,
    /// AES-128 in cipher block chaining (CBC) mode.
    Aes128Cbc,
    /// AES-192 in cipher block chaining (CBC) mode.
    Aes192Cbc,
    /// AES-256 in cipher block chaining (CBC) mode.
    Aes256Cbc,
    /// AES-128 in counter (CTR) mode.
    Aes128Ctr,
    /// AES-192 in counter (CTR) mode.
    Aes192Ctr,
    /// AES-256 in counter (CTR) mode.
    Aes256Ctr,
    /// AES-128 in Galois/Counter Mode (GCM).
    Aes128Gcm,
    /// AES-256 in Galois/Counter Mode (GCM).
    Aes256Gcm,
    /// ChaCha20-Poly1305, as OpenSSH defines it.
    ChaCha20Poly1305,
    /// Triple-DES in cipher block chaining (CBC) mode.
    TdesCbc,
}

impl Cipher {
    /// Decode a cipher algorithm from its SSH name.
    ///
    /// # Errors
    /// Returns [`LabelError`] for an unknown name.
    pub fn new(ciphername: &str) -> core::result::Result<Self, LabelError> {
        ciphername.parse()
    }

    /// The SSH name of this cipher.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Aes128Cbc => AES128_CBC,
            Self::Aes192Cbc => AES192_CBC,
            Self::Aes256Cbc => AES256_CBC,
            Self::Aes128Ctr => AES128_CTR,
            Self::Aes192Ctr => AES192_CTR,
            Self::Aes256Ctr => AES256_CTR,
            Self::Aes128Gcm => AES128_GCM,
            Self::Aes256Gcm => AES256_GCM,
            Self::ChaCha20Poly1305 => CHACHA20_POLY1305,
            Self::TdesCbc => TDES_CBC,
        }
    }

    /// The key and IV sizes for this cipher in bytes, or `None` for
    /// [`Cipher::None`].
    #[must_use]
    pub fn key_and_iv_size(self) -> Option<(usize, usize)> {
        match self {
            Self::None => None,
            Self::Aes128Cbc | Self::Aes128Ctr => Some((16, 16)),
            Self::Aes192Cbc | Self::Aes192Ctr => Some((24, 16)),
            Self::Aes256Cbc | Self::Aes256Ctr => Some((32, 16)),
            Self::Aes128Gcm => Some((16, 12)),
            Self::Aes256Gcm => Some((32, 12)),
            Self::ChaCha20Poly1305 => Some((32, 8)),
            Self::TdesCbc => Some((24, 8)),
        }
    }

    /// The block size for this cipher in bytes.
    #[must_use]
    pub fn block_size(self) -> usize {
        match self {
            Self::None | Self::ChaCha20Poly1305 | Self::TdesCbc => 8,
            Self::Aes128Cbc
            | Self::Aes192Cbc
            | Self::Aes256Cbc
            | Self::Aes128Ctr
            | Self::Aes192Ctr
            | Self::Aes256Ctr
            | Self::Aes128Gcm
            | Self::Aes256Gcm => 16,
        }
    }

    /// The number of padding bytes that bring `input_size` to a whole number
    /// of blocks.
    #[must_use]
    pub fn padding_len(self, input_size: usize) -> usize {
        match input_size % self.block_size() {
            0 => 0,
            input_rem => self.block_size() - input_rem,
        }
    }

    /// Does this cipher produce an authentication tag?
    #[must_use]
    pub fn has_tag(self) -> bool {
        matches!(
            self,
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305
        )
    }

    /// Is this [`Cipher::None`]?
    #[must_use]
    pub fn is_none(self) -> bool {
        self == Self::None
    }

    /// Is this a cipher other than [`Cipher::None`]?
    #[must_use]
    pub fn is_some(self) -> bool {
        !self.is_none()
    }

    /// Decrypt `buffer` in place, checking `tag` for an AEAD cipher.
    ///
    /// # Errors
    /// Returns an [`Error`] for wrong key, IV or input sizes, a missing or
    /// unexpected tag, or a ciphertext that does not verify.
    pub fn decrypt(self, key: &[u8], iv: &[u8], buffer: &mut [u8], tag: Option<Tag>) -> Result<()> {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => {
                let tag = tag.ok_or(Error::TagSize)?;
                self.gcm_key(key)?
                    .open_in_place_separate_tag(gcm_nonce(iv)?, Aad::empty(), &tag, buffer)
                    .map_err(|_| Error::Crypto)?;
                Ok(())
            }
            Self::ChaCha20Poly1305 => {
                let tag = tag.ok_or(Error::TagSize)?;
                chacha20_poly1305::decrypt(key, iv, buffer, &tag)
            }
            _ => {
                // Non-AEAD modes don't take a tag.
                if tag.is_some() {
                    return Err(Error::Crypto);
                }
                let (algorithm, mode) = self.block_mode()?;
                let key = UnboundCipherKey::new(algorithm, key).map_err(|_| Error::KeySize)?;
                let key = match mode {
                    BlockMode::Cbc => DecryptingKey::cbc(key),
                    BlockMode::Ctr => DecryptingKey::ctr(key),
                }
                .map_err(|_| Error::KeySize)?;
                let context = decryption_context(algorithm, iv)?;
                check_blocks(algorithm, buffer)?;
                key.decrypt(buffer, context).map_err(|_| Error::Crypto)?;
                Ok(())
            }
        }
    }

    /// Encrypt `buffer` in place, returning the tag for an AEAD cipher.
    ///
    /// # Errors
    /// Returns an [`Error`] for wrong key, IV or input sizes.
    pub fn encrypt(self, key: &[u8], iv: &[u8], buffer: &mut [u8]) -> Result<Option<Tag>> {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => {
                let tag = self
                    .gcm_key(key)?
                    .seal_in_place_separate_tag(gcm_nonce(iv)?, Aad::empty(), buffer)
                    .map_err(|_| Error::Crypto)?;
                Ok(Some(tag.as_ref().try_into().map_err(|_| Error::TagSize)?))
            }
            Self::ChaCha20Poly1305 => chacha20_poly1305::encrypt(key, iv, buffer).map(Some),
            _ => {
                let (algorithm, mode) = self.block_mode()?;
                let key = UnboundCipherKey::new(algorithm, key).map_err(|_| Error::KeySize)?;
                let key = match mode {
                    BlockMode::Cbc => EncryptingKey::cbc(key),
                    BlockMode::Ctr => EncryptingKey::ctr(key),
                }
                .map_err(|_| Error::KeySize)?;
                let context = encryption_context(algorithm, iv)?;
                check_blocks(algorithm, buffer)?;
                key.less_safe_encrypt(buffer, context)
                    .map_err(|_| Error::Crypto)?;
                Ok(None)
            }
        }
    }

    fn gcm_key(self, key: &[u8]) -> Result<LessSafeKey> {
        let algorithm = match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            _ => &aead::AES_256_GCM,
        };
        UnboundKey::new(algorithm, key)
            .map(LessSafeKey::new)
            .map_err(|_| Error::KeySize)
    }

    fn block_mode(self) -> Result<(&'static Algorithm, BlockMode)> {
        Ok(match self {
            Self::Aes128Cbc => (&AES_128, BlockMode::Cbc),
            Self::Aes192Cbc => (&AES_192, BlockMode::Cbc),
            Self::Aes256Cbc => (&AES_256, BlockMode::Cbc),
            Self::Aes128Ctr => (&AES_128, BlockMode::Ctr),
            Self::Aes192Ctr => (&AES_192, BlockMode::Ctr),
            Self::Aes256Ctr => (&AES_256, BlockMode::Ctr),
            #[cfg(feature = "tdes")]
            #[allow(deprecated)] // 3DES is offered only behind the `tdes` feature
            Self::TdesCbc => (
                &aws_lc_rs::cipher::DES_EDE3_FOR_LEGACY_USE_ONLY,
                BlockMode::Cbc,
            ),
            _ => return Err(Error::UnsupportedCipher(self)),
        })
    }
}

#[derive(Clone, Copy)]
enum BlockMode {
    Cbc,
    Ctr,
}

/// Private key sections are padded to whole blocks, in every mode.
fn check_blocks(algorithm: &Algorithm, buffer: &[u8]) -> Result<()> {
    if buffer.len().is_multiple_of(algorithm.block_len()) {
        Ok(())
    } else {
        Err(Error::Length)
    }
}

fn gcm_nonce(iv: &[u8]) -> Result<Nonce> {
    Nonce::try_assume_unique_for_key(iv).map_err(|_| Error::IvSize)
}

fn encryption_context(algorithm: &Algorithm, iv: &[u8]) -> Result<EncryptionContext> {
    if iv.len() != algorithm.block_len() {
        return Err(Error::IvSize);
    }
    if let Ok(iv) = <[u8; 16]>::try_from(iv) {
        return Ok(EncryptionContext::Iv128(FixedLength::from(iv)));
    }
    #[cfg(feature = "tdes")]
    if let Ok(iv) = <[u8; 8]>::try_from(iv) {
        return Ok(EncryptionContext::Iv64(FixedLength::from(iv)));
    }
    Err(Error::IvSize)
}

fn decryption_context(algorithm: &Algorithm, iv: &[u8]) -> Result<DecryptionContext> {
    if iv.len() != algorithm.block_len() {
        return Err(Error::IvSize);
    }
    if let Ok(iv) = <[u8; 16]>::try_from(iv) {
        return Ok(DecryptionContext::Iv128(FixedLength::from(iv)));
    }
    #[cfg(feature = "tdes")]
    if let Ok(iv) = <[u8; 8]>::try_from(iv) {
        return Ok(DecryptionContext::Iv64(FixedLength::from(iv)));
    }
    Err(Error::IvSize)
}

/// `chacha20-poly1305@openssh.com` without associated data, as OpenSSH
/// applies it to private keys: ChaCha20 with a 64-bit nonce, the Poly1305
/// key taken from keystream block 0 and the data encrypted from block 1,
/// with the tag over the ciphertext. The primitives are AWS-LC's.
mod chacha20_poly1305 {
    use super::{Error, Result, Tag};
    use zeroize::Zeroizing;

    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 8;

    fn key_and_nonce(key: &[u8], iv: &[u8]) -> Result<([u8; KEY_LEN], [u8; 12])> {
        let key = <[u8; KEY_LEN]>::try_from(key).map_err(|_| Error::KeySize)?;
        let iv = <[u8; NONCE_LEN]>::try_from(iv).map_err(|_| Error::IvSize)?;
        // AWS-LC takes the IETF 96-bit nonce; the original 64-bit nonce is
        // its last eight bytes, the first four being the counter's high word.
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&iv);
        Ok((key, nonce))
    }

    fn apply_keystream(key: &[u8; KEY_LEN], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        // SAFETY: AWS-LC allows `out` and `in` to be the same buffer; the
        // key and nonce are the sizes it reads.
        unsafe {
            aws_lc_sys::CRYPTO_chacha_20(
                data.as_mut_ptr(),
                data.as_ptr(),
                data.len(),
                key.as_ptr(),
                nonce.as_ptr(),
                counter,
            );
        }
    }

    fn tag(key: &[u8; KEY_LEN], nonce: &[u8; 12], ciphertext: &[u8]) -> Tag {
        let mut poly_key = Zeroizing::new([0u8; 32]);
        apply_keystream(key, nonce, 0, &mut poly_key[..]);
        let mut state: Zeroizing<aws_lc_sys::poly1305_state> =
            Zeroizing::new([0u8; core::mem::size_of::<aws_lc_sys::poly1305_state>()]);
        let mut tag = Tag::default();
        // SAFETY: `state` is a `poly1305_state`, the key is 32 bytes and the
        // tag 16, as AWS-LC requires.
        unsafe {
            aws_lc_sys::CRYPTO_poly1305_init(&mut *state, poly_key.as_ptr());
            aws_lc_sys::CRYPTO_poly1305_update(&mut *state, ciphertext.as_ptr(), ciphertext.len());
            aws_lc_sys::CRYPTO_poly1305_finish(&mut *state, tag.as_mut_ptr());
        }
        tag
    }

    pub(super) fn encrypt(key: &[u8], iv: &[u8], buffer: &mut [u8]) -> Result<Tag> {
        let (key, nonce) = key_and_nonce(key, iv)?;
        let key = Zeroizing::new(key);
        apply_keystream(&key, &nonce, 1, buffer);
        Ok(tag(&key, &nonce, buffer))
    }

    pub(super) fn decrypt(key: &[u8], iv: &[u8], buffer: &mut [u8], expected: &Tag) -> Result<()> {
        let (key, nonce) = key_and_nonce(key, iv)?;
        let key = Zeroizing::new(key);
        let actual = tag(&key, &nonce, buffer);
        aws_lc_rs::constant_time::verify_slices_are_equal(&actual, expected)
            .map_err(|_| Error::Crypto)?;
        apply_keystream(&key, &nonce, 1, buffer);
        Ok(())
    }
}

impl AsRef<str> for Cipher {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Label for Cipher {}

impl fmt::Display for Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl str::FromStr for Cipher {
    type Err = LabelError;

    fn from_str(ciphername: &str) -> core::result::Result<Self, LabelError> {
        match ciphername {
            "none" => Ok(Self::None),
            AES128_CBC => Ok(Self::Aes128Cbc),
            AES192_CBC => Ok(Self::Aes192Cbc),
            AES256_CBC => Ok(Self::Aes256Cbc),
            AES128_CTR => Ok(Self::Aes128Ctr),
            AES192_CTR => Ok(Self::Aes192Ctr),
            AES256_CTR => Ok(Self::Aes256Ctr),
            AES128_GCM => Ok(Self::Aes128Gcm),
            AES256_GCM => Ok(Self::Aes256Gcm),
            CHACHA20_POLY1305 => Ok(Self::ChaCha20Poly1305),
            TDES_CBC => Ok(Self::TdesCbc),
            _ => Err(LabelError::new(ciphername)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `chacha20-poly1305@openssh.com` without associated data is ChaCha20
    /// from block 1 with a Poly1305 tag keyed by block 0. The keystream is
    /// the RFC 7539 section 2.3.2 vector key with a zero nonce.
    #[test]
    fn chacha20_poly1305_round_trip_and_tamper() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv = [0u8; 8];
        let plain = *b"0123456789abcdef0123456789abcdef";
        let mut buf = plain;
        let tag = Cipher::ChaCha20Poly1305
            .encrypt(&key, &iv, &mut buf)
            .unwrap()
            .unwrap();
        assert_ne!(buf, plain);

        let mut tampered = buf;
        tampered[3] ^= 1;
        assert_eq!(
            Cipher::ChaCha20Poly1305.decrypt(&key, &iv, &mut tampered, Some(tag)),
            Err(Error::Crypto)
        );
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        let mut copy = buf;
        assert_eq!(
            Cipher::ChaCha20Poly1305.decrypt(&key, &iv, &mut copy, Some(bad_tag)),
            Err(Error::Crypto)
        );
        // The ciphertext is left as it was when the tag fails.
        assert_eq!(copy, buf);
        assert_eq!(
            Cipher::ChaCha20Poly1305.decrypt(&key, &iv, &mut buf.clone(), None),
            Err(Error::TagSize)
        );

        Cipher::ChaCha20Poly1305
            .decrypt(&key, &iv, &mut buf, Some(tag))
            .unwrap();
        assert_eq!(buf, plain);
    }

    #[test]
    fn sizes_and_tags_are_checked() {
        let mut buf = [0u8; 32];
        assert_eq!(
            Cipher::Aes256Ctr.encrypt(&[0; 31], &[0; 16], &mut buf),
            Err(Error::KeySize)
        );
        assert_eq!(
            Cipher::Aes256Ctr.encrypt(&[0; 32], &[0; 15], &mut buf),
            Err(Error::IvSize)
        );
        assert_eq!(
            Cipher::Aes256Cbc.encrypt(&[0; 32], &[0; 16], &mut buf[..31]),
            Err(Error::Length)
        );
        assert_eq!(
            Cipher::Aes256Ctr.decrypt(&[0; 32], &[0; 16], &mut buf, Some([0; 16])),
            Err(Error::Crypto)
        );
        assert_eq!(
            Cipher::Aes256Gcm.encrypt(&[0; 32], &[0; 16], &mut buf),
            Err(Error::IvSize)
        );
        assert_eq!(
            Cipher::None.encrypt(&[], &[], &mut buf),
            Err(Error::UnsupportedCipher(Cipher::None))
        );
    }

    #[test]
    fn block_and_gcm_round_trip() {
        for cipher in [
            Cipher::Aes128Cbc,
            Cipher::Aes192Cbc,
            Cipher::Aes256Cbc,
            Cipher::Aes128Ctr,
            Cipher::Aes192Ctr,
            Cipher::Aes256Ctr,
            Cipher::Aes128Gcm,
            Cipher::Aes256Gcm,
        ] {
            let (key_len, iv_len) = cipher.key_and_iv_size().unwrap();
            let key: [u8; 32] = core::array::from_fn(|i| i as u8);
            let key = &key[..key_len];
            let iv: [u8; 16] = core::array::from_fn(|i| i as u8 ^ 0x5a);
            let iv = &iv[..iv_len];
            let plain = [0x42u8; 48];
            let mut buf = plain;
            let tag = cipher.encrypt(&key, &iv, &mut buf).unwrap();
            assert_eq!(tag.is_some(), cipher.has_tag());
            assert_ne!(buf, plain);
            cipher.decrypt(key, iv, &mut buf, tag).unwrap();
            assert_eq!(buf, plain, "{cipher}");
        }
    }
}
