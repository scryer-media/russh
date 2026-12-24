// Format documentation:
// https://tartarus.org/~simon/putty-snapshots/htmldoc/AppendixC.html

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use argon2::Argon2;
use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use aws_lc_rs::hmac::{self, HMAC_SHA1_FOR_LEGACY_USE_ONLY, HMAC_SHA256};
use core::fmt::{Debug, Display};
use core::num::ParseIntError;
use core::str::FromStr;
use zeroize::{Zeroize, Zeroizing};

use crate::private::KeypairData;
use crate::public::KeyData;
use crate::{Algorithm, Error, PublicKey};
use encoding::base64::{self, Base64, Encoding};
use encoding::{Decode, Encode, LabelError, Reader};

/// Maximum Argon2 memory cost in KiB (1 GiB).
// These are resource limits imposed by this crate, not limits of the PPK format.
const MAX_ARGON2_MEMORY: u32 = 1 << 20;

/// Maximum number of Argon2 passes.
const MAX_ARGON2_PASSES: u32 = 1 << 10;

/// Maximum Argon2 parallelism.
const MAX_ARGON2_PARALLELISM: u32 = 64;

#[derive(Debug)]
pub(crate) enum Kdf {
    Argon2 { kdf: Argon2<'static>, salt: Vec<u8> },
    PpkV2,
}

impl Kdf {
    pub(crate) fn new_v2() -> Self {
        Self::PpkV2
    }

    pub(crate) fn new_v3(algorithm: &str, ppk: &PpkWrapper) -> Result<Self, PpkParseError> {
        let argon_algorithm = match algorithm {
            "Argon2i" => Ok(argon2::Algorithm::Argon2i),
            "Argon2d" => Ok(argon2::Algorithm::Argon2d),
            "Argon2id" => Ok(argon2::Algorithm::Argon2id),
            _ => Err(PpkParseError::UnsupportedKdf(algorithm.into())),
        }?;

        let parse_int = |key: PpkKey| -> Result<u32, PpkParseError> {
            ppk.values
                .get(&key)
                .ok_or(PpkParseError::MissingValue(key))
                .and_then(|v| v.parse().map_err(PpkParseError::InvalidInteger))
        };

        let params = argon2::Params::new(
            parse_int(PpkKey::Argon2Memory)?,
            parse_int(PpkKey::Argon2Passes)?,
            parse_int(PpkKey::Argon2Parallelism)?,
            None,
        )
        .map_err(PpkParseError::Argon2)?;
        validate_argon2_params(&params)?;
        let argon = Argon2::new(argon_algorithm, argon2::Version::V0x13, params);

        let salt = from_hex(
            ppk.values
                .get(&PpkKey::Argon2Salt)
                .ok_or(PpkParseError::MissingValue(PpkKey::Argon2Salt))?,
        )?;

        Ok(Self::Argon2 { kdf: argon, salt })
    }

    pub(crate) fn derive(&self, password: &[u8], output: &mut [u8]) -> Result<(), PpkParseError> {
        match self {
            Kdf::Argon2 { kdf, salt } => {
                validate_argon2_params(kdf.params())?;
                kdf.hash_password_into(password, salt, output)
                    .map_err(PpkParseError::Argon2)
            }
            Kdf::PpkV2 => Ok(()),
        }
    }
}

/// Check resource limits before accepting Argon2 parameters or deriving a key.
fn validate_argon2_params(params: &argon2::Params) -> Result<(), PpkParseError> {
    for (key, value, max) in [
        (PpkKey::Argon2Memory, params.m_cost(), MAX_ARGON2_MEMORY),
        (PpkKey::Argon2Passes, params.t_cost(), MAX_ARGON2_PASSES),
        (
            PpkKey::Argon2Parallelism,
            params.p_cost(),
            MAX_ARGON2_PARALLELISM,
        ),
    ] {
        if value > max {
            return Err(PpkParseError::ValueFormat {
                key,
                value: value.to_string(),
            });
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum Cipher {
    Aes256Cbc,
}

type Aes256CbcKey = Zeroizing<[u8; 32]>;
type Aes256CbcIv = Zeroizing<[u8; 16]>;
type HmacKey = Zeroizing<Vec<u8>>;

const PPK_V2_MAC_PREFIX: &str = "putty-private-key-file-mac-key";

/// SHA-1 over the concatenation of `parts`.
fn sha1(parts: &[&[u8]]) -> HmacKey {
    let mut hash = digest::Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    for part in parts {
        hash.update(part);
    }
    Zeroizing::new(hash.finish().as_ref().to_vec())
}

/// Decode a hex string of either case.
fn from_hex(hex: &str) -> Result<Vec<u8>, PpkParseError> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let hex = hex.as_bytes();
    if !hex.len().is_multiple_of(2) {
        return Err(PpkParseError::HexFormat("odd number of digits".into()));
    }
    hex.chunks_exact(2)
        .map(|pair| match (nibble(pair[0]), nibble(pair[1])) {
            (Some(high), Some(low)) => Ok(high << 4 | low),
            _ => Err(PpkParseError::HexFormat("invalid hex digit".into())),
        })
        .collect()
}

impl Cipher {
    fn derive_aes_params(
        kdf: &Kdf,
        password: &str,
    ) -> Result<(Aes256CbcKey, Aes256CbcIv, HmacKey), Error> {
        match &kdf {
            Kdf::Argon2 { .. } => {
                let mut key_iv_mac = Zeroizing::new([0u8; 80]);
                kdf.derive(password.as_bytes(), &mut key_iv_mac[..])?;
                let key = &key_iv_mac[..32];
                let iv = &key_iv_mac[32..48];
                let mac_key = &key_iv_mac[48..80];
                Ok((
                    #[allow(clippy::unwrap_used)] // const size
                    Zeroizing::new(key.try_into().unwrap()),
                    #[allow(clippy::unwrap_used)] // const size
                    Zeroizing::new(iv.try_into().unwrap()),
                    Zeroizing::new(mac_key.to_vec()),
                ))
            }
            Kdf::PpkV2 => {
                let mut aes_key = Aes256CbcKey::default();
                aes_key[..20].copy_from_slice(&sha1(&[&[0, 0, 0, 0], password.as_bytes()]));
                aes_key[20..].copy_from_slice(&sha1(&[&[0, 0, 0, 1], password.as_bytes()])[..12]);
                let iv = Aes256CbcIv::default();

                let mac_key = sha1(&[PPK_V2_MAC_PREFIX.as_bytes(), password.as_bytes()]);

                Ok((aes_key, iv, mac_key))
            }
        }
    }

    // Both keys come from the same derivation. Drop the AES material
    // immediately after decrypting and retain only the authentication key.
    fn decrypt(&self, buf: &mut [u8], kdf: &Kdf, password: &str) -> Result<HmacKey, Error> {
        let (key, iv, mac) = Cipher::derive_aes_params(kdf, password)?;
        match self {
            Cipher::Aes256Cbc => crate::Cipher::Aes256Cbc.decrypt(&key[..], &iv[..], buf, None)?,
        }
        Ok(mac)
    }
}

pub(crate) struct PpkEncryption {
    pub cipher: Cipher,
    pub kdf: Kdf,
    pub passphrase: Zeroizing<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PpkKey {
    Encryption,
    Comment,
    Mac,
    KeyDerivation,
    Argon2Memory,
    Argon2Passes,
    Argon2Parallelism,
    Argon2Salt,
}

impl TryFrom<&str> for PpkKey {
    type Error = ();

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "Encryption" => Ok(PpkKey::Encryption),
            "Comment" => Ok(PpkKey::Comment),
            "Private-MAC" => Ok(PpkKey::Mac),
            "Key-Derivation" => Ok(PpkKey::KeyDerivation),
            "Argon2-Memory" => Ok(PpkKey::Argon2Memory),
            "Argon2-Passes" => Ok(PpkKey::Argon2Passes),
            "Argon2-Parallelism" => Ok(PpkKey::Argon2Parallelism),
            "Argon2-Salt" => Ok(PpkKey::Argon2Salt),
            _ => Err(()),
        }
    }
}

pub(crate) struct PpkWrapper {
    pub version: u8,
    pub algorithm: Algorithm,
    pub public_key: Option<Vec<u8>>,
    pub private_key: Option<Zeroizing<Vec<u8>>>,
    pub values: BTreeMap<PpkKey, String>,
}

impl Debug for PpkWrapper {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PpkWrapper")
            .field("version", &self.version)
            .field("algorithm", &self.algorithm)
            .field("public_key", &self.public_key)
            .field("values", &self.values)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PpkParseError {
    Algorithm(LabelError),
    Header(String),
    Syntax(String),
    ValueFormat { key: PpkKey, value: String },
    HexFormat(String), // FromHexError does not implement Eq
    InvalidInteger(ParseIntError),
    IncorrectMac,
    UnknownKey(String),
    MissingValue(PpkKey),
    MissingPublicKey,
    MissingPrivateKey,
    Base64(base64::Error),
    Eof,
    UnsupportedFormatVersion(u8),
    UnsupportedEncryption(String),
    UnsupportedKdf(String),
    Argon2(argon2::Error),
    Encrypted,
}

impl Display for PpkParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Algorithm(err) => write!(f, "invalid algorithm: {:?}", err),
            Self::Header(header) => write!(f, "invalid header: {:?}", header),
            Self::Syntax(line) => write!(f, "invalid syntax: {:?}", line),
            Self::ValueFormat { key, value } => {
                write!(f, "invalid value format for key {:?}: {:?}", key, value)
            }
            Self::HexFormat(err) => write!(f, "invalid hex format: {}", err),
            Self::InvalidInteger(err) => write!(f, "invalid integer: {}", err),
            Self::IncorrectMac => write!(f, "incorrect MAC"),
            Self::UnknownKey(key) => write!(f, "unknown key: {:?}", key),
            Self::MissingValue(key) => write!(f, "missing value for key: {:?}", key),
            Self::MissingPublicKey => write!(f, "missing public key"),
            Self::MissingPrivateKey => write!(f, "missing private key"),
            Self::Base64(err) => write!(f, "base64 decode: {}", err),
            Self::Eof => write!(f, "unexpected end of file"),
            Self::UnsupportedFormatVersion(version) => {
                write!(f, "unsupported format version: {}", version)
            }
            Self::UnsupportedEncryption(encryption) => {
                write!(f, "unsupported encryption mode: {:?}", encryption)
            }
            Self::UnsupportedKdf(kdf) => write!(f, "unsupported KDF: {:?}", kdf),
            Self::Argon2(err) => write!(f, "Argon2 error: {:?}", err),
            Self::Encrypted => write!(f, "private key is encrypted"),
        }
    }
}

impl From<PpkParseError> for Error {
    fn from(err: PpkParseError) -> Self {
        Error::Ppk(err)
    }
}

const PPK_HEADER_PREFIX: &str = "PuTTY-User-Key-File-";

impl TryFrom<&str> for PpkWrapper {
    type Error = PpkParseError;

    fn try_from(contents: &str) -> Result<Self, Self::Error> {
        let mut lines = contents.lines();
        let header = lines.next().ok_or(PpkParseError::Eof)?;
        let Some(header) = header.strip_prefix(PPK_HEADER_PREFIX) else {
            return Err(PpkParseError::Header(header.into()));
        };

        let (header_version, header_algorithm) = header
            .split_once(": ")
            .ok_or(PpkParseError::Header(header.into()))?;

        let version = header_version
            .parse()
            .map_err(|_| PpkParseError::Header(header.into()))?;
        if version != 3 && version != 2 {
            return Err(PpkParseError::UnsupportedFormatVersion(version));
        }

        let algorithm = Algorithm::from_str(header_algorithm).map_err(PpkParseError::Algorithm)?;
        let mut public_key = None;
        let mut private_key = None;

        let mut values = BTreeMap::new();
        while let Some(line) = lines.next() {
            let (key, value) = line
                .split_once(": ")
                .ok_or(PpkParseError::Syntax(line.into()))?;

            if key.ends_with("-Lines") {
                let n_lines: usize = value.parse().map_err(PpkParseError::InvalidInteger)?;

                // Reserve once so a growing allocation cannot leave a copy
                // of an earlier base64 fragment behind.
                let size = lines.clone().take(n_lines).map(str::len).sum();
                let mut content = Zeroizing::new(Vec::with_capacity(size));
                for _ in 0..n_lines {
                    let line = lines.next().ok_or(PpkParseError::Eof)?;
                    content.extend_from_slice(line.as_bytes());
                }

                let decoded = Base64::decode_in_place(&mut content)
                    .map_err(|e| PpkParseError::Base64(e.into()))?;

                match key {
                    "Public-Lines" => public_key = Some(decoded.to_vec()),
                    "Private-Lines" => {
                        let len = decoded.len();
                        // Clear the remaining base64 before retaining the decoded prefix.
                        content[len..].zeroize();
                        content.truncate(len);
                        private_key = Some(content);
                    }
                    _ => return Err(PpkParseError::UnknownKey(key.into())),
                }
            } else {
                let key =
                    PpkKey::try_from(key).map_err(|_| PpkParseError::UnknownKey(key.into()))?;

                values.insert(key, value.to_string());
            }
        }

        Ok(PpkWrapper {
            version,
            algorithm,
            public_key,
            private_key,
            values,
        })
    }
}

#[derive(Debug)]
pub(crate) struct PpkContainer {
    pub public_key: PublicKey,
    pub keypair_data: KeypairData,
}

impl PpkContainer {
    pub(crate) fn new(
        mut ppk: PpkWrapper,
        passphrase: Option<Zeroizing<String>>,
    ) -> Result<Self, Error> {
        let encryption = match ppk.values.get(&PpkKey::Encryption).map(String::as_str) {
            None | Some("none") => None,
            Some("aes256-cbc") => {
                let Some(passphrase) = passphrase else {
                    return Err(PpkParseError::Encrypted.into());
                };
                match ppk.version {
                    2 => Some(PpkEncryption {
                        kdf: Kdf::new_v2(),
                        cipher: Cipher::Aes256Cbc,
                        passphrase,
                    }),
                    3 => match ppk.values.get(&PpkKey::KeyDerivation).map(String::as_str) {
                        None => {
                            return Err(PpkParseError::MissingValue(PpkKey::KeyDerivation).into());
                        }
                        Some(kdf) => Some(PpkEncryption {
                            kdf: Kdf::new_v3(kdf, &ppk)?,
                            cipher: Cipher::Aes256Cbc,
                            passphrase,
                        }),
                    },
                    v => return Err(PpkParseError::UnsupportedFormatVersion(v).into()),
                }
            }
            Some(v) => return Err(PpkParseError::UnsupportedEncryption(v.into()).into()),
        };

        let mac = from_hex(
            ppk.values
                .get(&PpkKey::Mac)
                .ok_or(PpkParseError::MissingValue(PpkKey::Mac))?,
        )?;

        let comment = ppk.values.remove(&PpkKey::Comment);
        let public_key = ppk.public_key.ok_or(PpkParseError::MissingPublicKey)?;
        let mut private_key = ppk.private_key.ok_or(PpkParseError::MissingPrivateKey)?;

        let hmac_key = match &encryption {
            None => match ppk.version {
                2 => sha1(&[PPK_V2_MAC_PREFIX.as_bytes()]),
                3 => HmacKey::default(),
                _ => unreachable!(),
            },
            Some(enc) => enc
                .cipher
                .decrypt(&mut private_key, &enc.kdf, &enc.passphrase)?,
        };

        let mac_buffer = {
            let mut buf = Zeroizing::new(Vec::new());
            ppk.algorithm.encode(&mut *buf)?;
            ppk.values
                .get(&PpkKey::Encryption)
                .map(String::as_bytes)
                .unwrap_or_default()
                .encode(&mut *buf)?;
            comment
                .as_ref()
                .map(String::as_bytes)
                .unwrap_or_default()
                .encode(&mut *buf)?;
            public_key.encode(&mut *buf)?;
            private_key.as_slice().encode(&mut *buf)?;
            buf
        };

        let hmac_algorithm = match ppk.version {
            3 => HMAC_SHA256,
            2 => HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            _ => unreachable!(),
        };
        // Compares in constant time.
        hmac::verify(
            &hmac::Key::new(hmac_algorithm, &hmac_key),
            &mac_buffer,
            &mac,
        )
        .map_err(|_| Error::Ppk(PpkParseError::IncorrectMac))?;

        let mut public_key = PublicKey::from_bytes(&public_key)?;
        let mut private_key_cursor = &private_key[..];
        let keypair_data =
            decode_private_key_as(&mut private_key_cursor, public_key.clone(), ppk.algorithm)?;

        public_key.comment = comment.unwrap_or_default().into();

        Ok(PpkContainer {
            public_key,
            keypair_data,
        })
    }
}

fn decode_private_key_as(
    reader: &mut impl Reader,
    public: PublicKey,
    algorithm: Algorithm,
) -> Result<KeypairData, Error> {
    match (&algorithm, public.key_data()) {
        (Algorithm::Dsa, KeyData::Dsa(pk)) => {
            use crate::private::{DsaKeypair, DsaPrivateKey};

            Ok(KeypairData::Dsa(DsaKeypair::new(
                pk.clone(),
                DsaPrivateKey::decode(reader)?,
            )?))
        }

        #[cfg(feature = "rsa")]
        (Algorithm::Rsa { .. }, KeyData::Rsa(pk)) => {
            use crate::Mpint;
            use crate::private::{RsaKeypair, RsaPrivateKey};

            let d = Mpint::decode(reader)?;
            let p = Mpint::decode(reader)?;
            let q = Mpint::decode(reader)?;
            let iqmp = Mpint::decode(reader)?;
            let private = RsaPrivateKey::new(d, iqmp, p, q)?;
            Ok(KeypairData::Rsa(RsaKeypair::new(pk.clone(), private)?))
        }

        #[cfg(feature = "ed25519")]
        (Algorithm::Ed25519, KeyData::Ed25519(pk)) => {
            // PPK encodes Ed25519 private exponent as an mpint
            use crate::Mpint;
            use crate::private::{Ed25519Keypair, Ed25519PrivateKey};

            // Copy and pad exponent
            let mut buf = Zeroizing::new([0u8; Ed25519PrivateKey::BYTE_SIZE]);
            let e = Mpint::decode(reader)?;
            let e_bytes = e.as_bytes();

            if e_bytes.len() > buf.len() {
                return Err(Error::Crypto);
            }

            #[allow(clippy::arithmetic_side_effects)] // length checked
            buf[Ed25519PrivateKey::BYTE_SIZE - e_bytes.len()..].copy_from_slice(e_bytes);

            let private = Ed25519PrivateKey::from_bytes(&buf);
            Ok(KeypairData::Ed25519(Ed25519Keypair {
                public: *pk,
                private,
            }))
        }

        #[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
        (Algorithm::Ecdsa { curve }, KeyData::Ecdsa(public)) => {
            // PPK encodes EcDSA private exponent as an mpint
            use crate::private::EcdsaKeypair;
            use crate::public::EcdsaPublicKey;
            use crate::{EcdsaCurve, Mpint};

            // Copy and pad exponent
            let e = Mpint::decode(reader)?;
            let e_bytes = e.as_positive_bytes().ok_or(Error::Crypto)?;
            if e_bytes.len() > curve.field_size() {
                return Err(Error::Crypto);
            }

            type Ec = EcdsaCurve;
            type Epk = EcdsaPublicKey;
            type Ekp = EcdsaKeypair;

            let keypair: Ekp = match (curve, public) {
                #[cfg(feature = "p256")]
                (Ec::NistP256, Epk::NistP256(public)) => Ekp::NistP256 {
                    public: *public,
                    private: p256::SecretKey::from_slice(e_bytes)
                        .map_err(|_| Error::Crypto)?
                        .into(),
                },
                #[cfg(feature = "p384")]
                (Ec::NistP384, Epk::NistP384(public)) => Ekp::NistP384 {
                    public: *public,
                    private: p384::SecretKey::from_slice(e_bytes)
                        .map_err(|_| Error::Crypto)?
                        .into(),
                },
                #[cfg(feature = "p521")]
                (Ec::NistP521, Epk::NistP521(public)) => Ekp::NistP521 {
                    public: *public,
                    private: p521::SecretKey::from_slice(e_bytes)
                        .map_err(|_| Error::Crypto)?
                        .into(),
                },
                _ => return Err(Error::Crypto),
            };
            Ok(keypair.into())
        }
        _ => Err(algorithm.unsupported_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_lines_keep_the_guarded_decode_buffer() {
        let ppk = PpkWrapper::try_from(
            "PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 2\nYWJj\nZA==",
        )
        .unwrap();
        let private = ppk.private_key.unwrap();
        assert_eq!(private.as_slice(), b"abcd");
        assert!(private.capacity() >= 8);
    }

    #[test]
    fn invalid_private_lines() {
        let header = "PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 2\nYWJj";
        assert!(matches!(
            PpkWrapper::try_from(header),
            Err(PpkParseError::Eof)
        ));
        let malformed = alloc::format!("{header}\n!!!!");
        assert!(matches!(
            PpkWrapper::try_from(malformed.as_str()),
            Err(PpkParseError::Base64(_))
        ));
    }

    #[test]
    fn encrypted_private_lines_reject_wrong_password() {
        for input in [
            include_str!("../tests/examples/id_rsa_3072_enc.ppk2"),
            include_str!("../tests/examples/id_ed25519_enc.ppk"),
        ] {
            assert!(matches!(
                crate::PrivateKey::from_ppk(input, Some("incorrect".into())),
                Err(Error::Ppk(PpkParseError::IncorrectMac))
            ));
        }
    }

    #[test]
    fn argon2_params_boundaries() {
        let mut ppk =
            PpkWrapper::try_from(include_str!("../tests/examples/id_ed25519_enc.ppk")).unwrap();

        for (key, min, max) in [
            (PpkKey::Argon2Memory, 8, MAX_ARGON2_MEMORY),
            (PpkKey::Argon2Passes, 1, MAX_ARGON2_PASSES),
            (PpkKey::Argon2Parallelism, 1, MAX_ARGON2_PARALLELISM),
        ] {
            let original = ppk.values[&key].clone();
            for (value, valid) in [
                (min - 1, false),
                (min, true),
                (max, true),
                (max + 1, false),
                (u32::MAX, false),
            ] {
                ppk.values.insert(key, value.to_string());
                for algorithm in ["Argon2d", "Argon2i", "Argon2id"] {
                    // Constructing a KDF checks the boundaries without allocating its memory
                    // or performing expensive key derivation at the accepted upper limits.
                    assert_eq!(
                        Kdf::new_v3(algorithm, &ppk).is_ok(),
                        valid,
                        "{algorithm}, {key:?}: {value}"
                    );
                }
            }
            ppk.values.insert(key, original);
        }
    }
}
