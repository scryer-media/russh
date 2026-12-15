//! Password-based encryption of PKCS#8 keys (PBES2, RFC 8018 section 6.2),
//! with PBKDF2 or scrypt (RFC 7914) as the key derivation function and
//! AES-CBC as the cipher.

use std::num::NonZeroU32;

use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, Algorithm, DecryptionContext, EncryptionContext,
    PaddedBlockDecryptingKey, PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::pbkdf2;
use zeroize::Zeroizing;

use super::der::{self, Reader};
use crate::keys::Error;
use crate::keys::key::fill_random;

const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const SCRYPT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b];
const HMAC_WITH_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const HMAC_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const HMAC_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const HMAC_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const AES_128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const AES_192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const AES_256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

/// The most memory scrypt may use to decrypt a key: 512 MiB, well above
/// the 16 MiB of OpenSSL's defaults.
const SCRYPT_MAX_MEMORY: usize = 512 * 1024 * 1024;

const AES_IV_LEN: usize = 16;

enum Kdf<'a> {
    Pbkdf2 {
        salt: &'a [u8],
        iterations: NonZeroU32,
        prf: pbkdf2::Algorithm,
    },
    Scrypt {
        salt: &'a [u8],
        n: u64,
        r: u64,
        p: u64,
    },
}

impl Kdf<'_> {
    fn derive(&self, password: &[u8], key: &mut [u8]) -> Result<(), Error> {
        match *self {
            Kdf::Pbkdf2 {
                salt,
                iterations,
                prf,
            } => {
                pbkdf2::derive(prf, iterations, salt, password, key);
                Ok(())
            }
            Kdf::Scrypt { salt, n, r, p } => {
                // SAFETY: every pointer and length pair describes a live
                // slice, and EVP_PBE_scrypt writes exactly `key.len()` bytes.
                let ok = unsafe {
                    aws_lc_sys::EVP_PBE_scrypt(
                        password.as_ptr().cast(),
                        password.len(),
                        salt.as_ptr(),
                        salt.len(),
                        n,
                        r,
                        p,
                        SCRYPT_MAX_MEMORY,
                        key.as_mut_ptr(),
                        key.len(),
                    )
                };
                if ok == 1 {
                    Ok(())
                } else {
                    Err(Error::InvalidParameters)
                }
            }
        }
    }
}

fn aes_cbc(oid: &[u8]) -> Option<&'static Algorithm> {
    match oid {
        AES_128_CBC => Some(&AES_128),
        AES_192_CBC => Some(&AES_192),
        AES_256_CBC => Some(&AES_256),
        _ => None,
    }
}

fn key_len(algorithm: &Algorithm) -> usize {
    if *algorithm == AES_128 {
        16
    } else if *algorithm == AES_192 {
        24
    } else {
        32
    }
}

fn parse_kdf<'a>(mut algorithm: Reader<'a>) -> Result<(Kdf<'a>, Option<u64>), Error> {
    let oid = algorithm.read(der::OBJECT_IDENTIFIER)?;
    let mut params = algorithm.sequence()?;
    algorithm.finish()?;

    let salt = params.read(der::OCTET_STRING)?;
    let parsed = match oid {
        PBKDF2 => {
            let iterations = u32::try_from(params.read_u64()?)
                .ok()
                .and_then(NonZeroU32::new)
                .ok_or(Error::InvalidParameters)?;
            let key_length = if params.peek_tag() == Some(der::INTEGER) {
                Some(params.read_u64()?)
            } else {
                None
            };
            let prf = match params.read_optional(der::SEQUENCE)? {
                None => pbkdf2::PBKDF2_HMAC_SHA1,
                Some(prf) => {
                    let mut prf = Reader::new(prf);
                    let oid = prf.read(der::OBJECT_IDENTIFIER)?;
                    prf.read_optional(der::NULL)?;
                    prf.finish()?;
                    match oid {
                        HMAC_WITH_SHA1 => pbkdf2::PBKDF2_HMAC_SHA1,
                        HMAC_WITH_SHA256 => pbkdf2::PBKDF2_HMAC_SHA256,
                        HMAC_WITH_SHA384 => pbkdf2::PBKDF2_HMAC_SHA384,
                        HMAC_WITH_SHA512 => pbkdf2::PBKDF2_HMAC_SHA512,
                        other => return Err(Error::UnknownAlgorithm(der::oid_to_string(other))),
                    }
                }
            };
            (
                Kdf::Pbkdf2 {
                    salt,
                    iterations,
                    prf,
                },
                key_length,
            )
        }
        SCRYPT => {
            let n = params.read_u64()?;
            let r = params.read_u64()?;
            let p = params.read_u64()?;
            let key_length = if params.is_empty() {
                None
            } else {
                Some(params.read_u64()?)
            };
            (Kdf::Scrypt { salt, n, r, p }, key_length)
        }
        other => return Err(Error::UnknownAlgorithm(der::oid_to_string(other))),
    };
    params.finish()?;
    Ok(parsed)
}

/// Decrypts an `EncryptedPrivateKeyInfo` and returns the `PrivateKeyInfo`
/// inside it.
pub(crate) fn decrypt(der: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut outer = Reader::new(der);
    let mut info = outer.sequence()?;
    outer.finish()?;

    let mut algorithm = info.sequence()?;
    let ciphertext = info.read(der::OCTET_STRING)?;
    info.finish()?;

    if algorithm.read(der::OBJECT_IDENTIFIER)? != PBES2 {
        return Err(Error::InvalidParameters);
    }
    let mut params = algorithm.sequence()?;
    algorithm.finish()?;
    let (kdf, key_length) = parse_kdf(params.sequence()?)?;
    let mut scheme = params.sequence()?;
    params.finish()?;

    let cipher_oid = scheme.read(der::OBJECT_IDENTIFIER)?;
    let cipher = aes_cbc(cipher_oid)
        .ok_or_else(|| Error::UnknownAlgorithm(der::oid_to_string(cipher_oid)))?;
    let iv = <[u8; AES_IV_LEN]>::try_from(scheme.read(der::OCTET_STRING)?)
        .map_err(|_| Error::InvalidParameters)?;
    scheme.finish()?;

    let len = key_len(cipher);
    if key_length.is_some_and(|key_length| key_length != len as u64) {
        return Err(Error::InvalidParameters);
    }
    let mut key = Zeroizing::new(vec![0u8; len]);
    kdf.derive(password, &mut key)?;

    let key = UnboundCipherKey::new(cipher, &key)
        .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
        .map_err(|_| Error::InvalidParameters)?;
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    let len = key
        .decrypt(
            &mut plaintext,
            DecryptionContext::Iv128(FixedLength::from(iv)),
        )
        // A wrong password almost always leaves invalid padding.
        .map_err(|_| Error::KeyIsCorrupt)?
        .len();
    plaintext.truncate(len);
    Ok(plaintext)
}

/// Encrypts a `PrivateKeyInfo` with PBKDF2-HMAC-SHA256 over `rounds`
/// iterations and AES-256-CBC, with a random 32-byte salt and IV.
pub(crate) fn encrypt(
    private_key_info: &[u8],
    password: &[u8],
    rounds: u32,
) -> Result<Vec<u8>, Error> {
    let iterations = NonZeroU32::new(rounds).ok_or(Error::InvalidParameters)?;
    let mut salt = [0u8; 32];
    fill_random(&mut salt);
    let mut iv = [0u8; AES_IV_LEN];
    fill_random(&mut iv);

    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        password,
        &mut key[..],
    );
    let key = UnboundCipherKey::new(&AES_256, &key[..])
        .and_then(PaddedBlockEncryptingKey::cbc_pkcs7)
        .map_err(|_| Error::InvalidParameters)?;
    let mut ciphertext = private_key_info.to_vec();
    key.less_safe_encrypt(
        &mut ciphertext,
        EncryptionContext::Iv128(FixedLength::from(iv)),
    )
    .map_err(|_| Error::InvalidParameters)?;

    let kdf = der::sequence(&[
        &der::encode(der::OBJECT_IDENTIFIER, PBKDF2),
        &der::sequence(&[
            &der::encode(der::OCTET_STRING, &salt),
            &der::integer(u64::from(rounds)),
            &der::sequence(&[
                &der::encode(der::OBJECT_IDENTIFIER, HMAC_WITH_SHA256),
                &der::encode(der::NULL, &[]),
            ]),
        ]),
    ]);
    let scheme = der::sequence(&[
        &der::encode(der::OBJECT_IDENTIFIER, AES_256_CBC),
        &der::encode(der::OCTET_STRING, &iv),
    ]);
    let algorithm = der::sequence(&[
        &der::encode(der::OBJECT_IDENTIFIER, PBES2),
        &der::sequence(&[&kdf, &scheme]),
    ]);
    Ok(der::sequence(&[
        &algorithm,
        &der::encode(der::OCTET_STRING, &ciphertext),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Ed25519 `PrivateKeyInfo`, and that key encrypted by OpenSSL with
    /// the password "Rabbit".
    const PLAIN: &str = "MC4CAQAwBQYDK2VwBCIEILbORC9njX4NUIrqG2UZ8ht735Cxt0gS9yGb8vTap3/k";
    /// `openssl pkcs8 -topk8 -v2 aes-256-cbc -scrypt`
    const SCRYPT_AES_256: &str = "MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSsGAQQB2kcECzAcBBBixSfSrqnzQoM5LBU11/qnAgJAAAIBCAIBATAdBglghkgBZQMEASoEEJUGJz6BUpdWYvWc1oeF98wEQMIZGDPDU0PfOU7lFWrgW+Jdiej5ZYfh6tYes20RiijLS4TPbeOBHWBL0K23GO2URP6qQkpMO9q4x7Q4lao33Xg=";
    /// `-v2 aes-128-cbc -v2prf hmacWithSHA1 -iter 1000`: the PRF is left
    /// out, as the default.
    const PBKDF2_SHA1_AES_128: &str = "MIGVMFEGCSqGSIb3DQEFDTBEMCMGCSqGSIb3DQEFDDAWBBCE8TdhOJ1JzU+qtZTlYov+AgID6DAdBglghkgBZQMEAQIEEMNd/5lWW+EJ8oDabiDPLH4EQPzDVXC9mnyDHhimZ35zI1eKb+GVBK4wAomBH2nh1Q5BU7sG/LS/dzFWIv2aaaQbaxCMDGF01WcEqkAzw8/FwnA=";
    /// `-v2 aes-192-cbc -v2prf hmacWithSHA512 -iter 1000`
    const PBKDF2_SHA512_AES_192: &str = "MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBYzHfTIPUJYUMJBNzZR9BQAgID6DAMBggqhkiG9w0CCwUAMB0GCWCGSAFlAwQBFgQQ3iPFWRkes2w63WL+mz/6oQRANxkM2IhFc6GgGoGPR4LH1liIina7GqX5NG2g8L3nFLrfuJ1dyMzv3dgT16Uy3QZtD58nKc6WSfxZxHoJpjiWaA==";

    fn base64(s: &str) -> Vec<u8> {
        data_encoding::BASE64.decode(s.as_bytes()).unwrap()
    }

    #[test]
    fn round_trip() {
        let plaintext = b"private key info";
        let mut password = [0u8; 32];
        fill_random(&mut password);
        let encrypted = encrypt(plaintext, &password, 2048).unwrap();
        assert_eq!(&decrypt(&encrypted, &password).unwrap()[..], plaintext);
        // CBC padding is not authentication. With a random salt and IV
        // the wrong password can still produce valid padding. Check that
        // it never recovers the plaintext. The fixed OpenSSL vectors below
        // separately verify rejection of known padding errors.
        password[0] ^= 1;
        if let Ok(other) = decrypt(&encrypted, &password) {
            assert_ne!(&other[..], plaintext);
        }
    }

    #[test]
    fn zero_rounds_are_refused() {
        assert!(encrypt(b"x", b"password", 0).is_err());
    }

    #[test]
    fn truncated_input_is_refused() {
        let encrypted = encrypt(b"private key info", b"password", 2048).unwrap();
        for len in 0..encrypted.len() {
            assert!(decrypt(&encrypted[..len], b"password").is_err());
        }
    }

    #[test]
    fn keys_from_openssl() {
        for encrypted in [SCRYPT_AES_256, PBKDF2_SHA1_AES_128, PBKDF2_SHA512_AES_192] {
            let der = base64(encrypted);
            assert_eq!(&decrypt(&der, b"Rabbit").unwrap()[..], &base64(PLAIN)[..]);
            assert!(decrypt(&der, b"rabbit").is_err());
        }
    }

    /// A keyLength that disagrees with the cipher is refused.
    #[test]
    fn mismatched_key_length_is_refused() {
        let encrypted = encrypt(b"private key info", b"password", 2048).unwrap();
        let mut reader = Reader::new(&encrypted);
        let mut info = reader.sequence().unwrap();
        let mut alg = info.sequence().unwrap();
        alg.read(der::OBJECT_IDENTIFIER).unwrap();
        let mut params = alg.sequence().unwrap();
        let mut kdf = params.sequence().unwrap();
        kdf.read(der::OBJECT_IDENTIFIER).unwrap();
        let pbkdf2_params = kdf.read(der::SEQUENCE).unwrap();
        let scheme = params.read(der::SEQUENCE).unwrap();
        let ciphertext = info.read(der::OCTET_STRING).unwrap();
        // Rebuild it with a keyLength of 16 for AES-256, between the
        // iteration count and the PRF.
        let mut p = Reader::new(pbkdf2_params);
        let salt = p.read(der::OCTET_STRING).unwrap();
        let rounds = p.read_u64().unwrap();
        let prf = p.read(der::SEQUENCE).unwrap();
        let rebuilt = der::sequence(&[
            &der::sequence(&[
                &der::encode(der::OBJECT_IDENTIFIER, PBES2),
                &der::sequence(&[
                    &der::sequence(&[
                        &der::encode(der::OBJECT_IDENTIFIER, PBKDF2),
                        &der::sequence(&[
                            &der::encode(der::OCTET_STRING, salt),
                            &der::integer(rounds),
                            &der::integer(16),
                            &der::encode(der::SEQUENCE, prf),
                        ]),
                    ]),
                    &der::encode(der::SEQUENCE, scheme),
                ]),
            ]),
            &der::encode(der::OCTET_STRING, ciphertext),
        ]);
        assert!(decrypt(&rebuilt, b"password").is_err());
    }
}
