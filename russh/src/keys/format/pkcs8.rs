use std::convert::TryInto;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
#[cfg(feature = "ecdsa")]
use p256::NistP256;
#[cfg(feature = "ecdsa")]
use p384::NistP384;
#[cfg(feature = "ecdsa")]
use p521::NistP521;
#[cfg(feature = "ecdsa")]
use pkcs8::{AssociatedOid, EncodePrivateKey};
use ssh_key::PrivateKey;
#[cfg(feature = "ecdsa")]
use ssh_key::private::EcdsaKeypair;
use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use ssh_key::public::Ed25519PublicKey;
use zeroize::Zeroizing;

use super::der::{self, Reader};
use super::pbes2;
use crate::keys::Error;

/// id-Ed25519, RFC 8410.
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// rsaEncryption, RFC 8017.
#[cfg(feature = "rsa")]
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// id-ecPublicKey, RFC 5480.
#[cfg(feature = "ecdsa")]
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// `[0] IMPLICIT Attributes` in a `OneAsymmetricKey`.
const ATTRIBUTES: u8 = 0xa0;
/// `[1] IMPLICIT BIT STRING` public key in a `OneAsymmetricKey`.
const PUBLIC_KEY: u8 = 0x81;

const ED25519_LEN: usize = 32;

/// A PKCS#8 `PrivateKeyInfo` (version 1) or `OneAsymmetricKey` (version 2,
/// RFC 5958).
struct PrivateKeyInfo<'a> {
    algorithm: &'a [u8],
    /// What follows the algorithm OID in its `AlgorithmIdentifier`.
    parameters: Reader<'a>,
    private_key: &'a [u8],
    /// The public key bits, without the unused-bits octet.
    public_key: Option<&'a [u8]>,
}

impl<'a> PrivateKeyInfo<'a> {
    fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut outer = Reader::new(der);
        let mut info = outer.sequence()?;
        outer.finish()?;

        let version = info.read_u64()?;
        let mut algorithm = info.sequence()?;
        let oid = algorithm.read(der::OBJECT_IDENTIFIER)?;
        let private_key = info.read(der::OCTET_STRING)?;
        info.read_optional(ATTRIBUTES)?;
        let public_key = info.read_optional(PUBLIC_KEY)?;
        info.finish()?;

        let public_key = match (version, public_key) {
            (0 | 1, None) => None,
            (1, Some([0, bits @ ..])) => Some(bits),
            _ => return Err(Error::CouldNotReadKey),
        };
        Ok(Self {
            algorithm: oid,
            parameters: algorithm,
            private_key,
            public_key,
        })
    }
}

/// Decode a PKCS#8-encoded private key (ASN.1 or X9.62)
pub fn decode_pkcs8(
    ciphertext: &[u8],
    password: Option<&[u8]>,
) -> Result<ssh_key::PrivateKey, Error> {
    let decrypted;
    let der = if let Some(password) = password {
        decrypted = pbes2::decrypt(ciphertext, password)?;
        &decrypted[..]
    } else {
        ciphertext
    };

    // With the `ecdsa` feature off the EC branches below are compiled out, and
    // an EC key falls through to the PKCS#8 decoder, which reports its
    // algorithm OID as `Error::UnknownAlgorithm`.
    #[cfg(feature = "ecdsa")]
    if let Ok(key) = sec1::EcPrivateKey::try_from(der) {
        // X9.62 EC private key
        let Some(curve) = key.parameters.and_then(|x| x.named_curve()) else {
            return Err(Error::CouldNotReadKey);
        };
        let kp = ec_key_data_into_keypair(curve.as_bytes(), key)?;
        return Ok(PrivateKey::new(KeypairData::Ecdsa(kp), "")?);
    }

    // SEC1 key with full domain parameters (not a named curve OID)
    #[cfg(feature = "ecdsa")]
    if let Ok(kp) = explicit_curve_params::decode_sec1_with_full_domain_params(der) {
        return Ok(PrivateKey::new(KeypairData::Ecdsa(kp), "")?);
    }

    // ASN.1 key (PKCS#8)
    Ok(pkcs8_pki_into_keypair_data(PrivateKeyInfo::parse(der)?)?.try_into()?)
}

fn pkcs8_pki_into_keypair_data(pki: PrivateKeyInfo<'_>) -> Result<KeypairData, Error> {
    match pki.algorithm {
        ED25519 => {
            // RFC 8410: no parameters, and the private key is the 32-byte
            // seed as an OCTET STRING.
            pki.parameters.finish()?;
            let mut private_key = Reader::new(pki.private_key);
            let seed = private_key.read(der::OCTET_STRING)?;
            private_key.finish()?;
            let seed = Zeroizing::new(
                <[u8; ED25519_LEN]>::try_from(seed).map_err(|_| Error::CouldNotReadKey)?,
            );
            // A public key stored beside the seed must be the one it derives.
            let pair = match pki.public_key {
                Some(public) => Ed25519KeyPair::from_seed_and_public_key(&seed[..], public),
                None => Ed25519KeyPair::from_seed_unchecked(&seed[..]),
            }
            .map_err(|_| Error::KeyIsCorrupt)?;
            let public = <[u8; ED25519_LEN]>::try_from(pair.public_key().as_ref())
                .map_err(|_| Error::KeyIsCorrupt)?;
            Ok(KeypairData::Ed25519(Ed25519Keypair {
                public: Ed25519PublicKey(public),
                private: Ed25519PrivateKey::from_bytes(&seed),
            }))
        }
        #[cfg(feature = "rsa")]
        RSA_ENCRYPTION => {
            let sk = &pkcs1::RsaPrivateKeyRef::try_from(pki.private_key)?;
            let pk = rsa::PrivateKey::from_components(
                rsa::BoxedUint::from_be_slice_vartime(sk.modulus.as_bytes()),
                rsa::BoxedUint::from_be_slice_vartime(sk.public_exponent.as_bytes()),
                rsa::BoxedUint::from_be_slice_vartime(sk.private_exponent.as_bytes()),
                vec![
                    rsa::BoxedUint::from_be_slice_vartime(sk.prime1.as_bytes()),
                    rsa::BoxedUint::from_be_slice_vartime(sk.prime2.as_bytes()),
                ],
            )?;
            Ok(KeypairData::Rsa(pk.try_into()?))
        }
        #[cfg(feature = "ecdsa")]
        EC_PUBLIC_KEY => {
            let mut parameters = pki.parameters;
            let curve = parameters.read(der::OBJECT_IDENTIFIER)?;
            parameters.finish()?;
            let key = sec1::EcPrivateKey::try_from(pki.private_key)?;
            Ok(KeypairData::Ecdsa(ec_key_data_into_keypair(curve, key)?))
        }
        oid => Err(Error::UnknownAlgorithm(der::oid_to_string(oid))),
    }
}

#[cfg(feature = "ecdsa")]
fn ec_key_data_into_keypair(
    curve_oid: &[u8],
    private_key: sec1::EcPrivateKey<'_>,
) -> Result<EcdsaKeypair, Error> {
    Ok(if curve_oid == NistP256::OID.as_bytes() {
        let sk = p256::SecretKey::try_from(private_key)?;
        EcdsaKeypair::NistP256 {
            public: sk.public_key().into(),
            private: sk.into(),
        }
    } else if curve_oid == NistP384::OID.as_bytes() {
        let sk = p384::SecretKey::try_from(private_key)?;
        EcdsaKeypair::NistP384 {
            public: sk.public_key().into(),
            private: sk.into(),
        }
    } else if curve_oid == NistP521::OID.as_bytes() {
        let sk = p521::SecretKey::try_from(private_key)?;
        EcdsaKeypair::NistP521 {
            public: sk.public_key().into(),
            private: sk.into(),
        }
    } else {
        return Err(Error::UnknownAlgorithm(der::oid_to_string(curve_oid)));
    })
}

#[cfg(feature = "ecdsa")]
mod explicit_curve_params {
    use ::der::asn1::ObjectIdentifier;

    use super::*;

    use ::der::{
        Reader, SliceReader, Tag, TagNumber, Tagged,
        asn1::{AnyRef, ContextSpecific, UintRef},
    };

    /// Try to parse an SEC1 EC key with full domain parameters.
    ///
    /// Some key generators (e.g. OpenSSL with certain options) produce SEC1 keys
    /// where the `[0]` parameters field contains full EC domain parameters instead
    /// of a named curve OID. The `sec1` crate does not support this format.
    pub fn decode_sec1_with_full_domain_params(der_bytes: &[u8]) -> Result<EcdsaKeypair, Error> {
        let mut reader = SliceReader::new(der_bytes)?;
        reader.sequence(|seq| {
            let version: u8 = seq.decode()?;
            if version < 1 {
                return Err(Error::CouldNotReadKey);
            }

            let priv_key: AnyRef = seq.decode()?;
            priv_key.tag().assert_eq(Tag::OctetString)?;

            let params = ContextSpecific::<AnyRef>::decode_explicit(seq, TagNumber(0))?
                .ok_or(Error::CouldNotReadKey)?;

            let curve_oid = extract_curve_from_domain_params(params.value)?;

            let keypair = build_ec_keypair_from_bytes(curve_oid, priv_key.value())?;

            // Drain any remaining optional fields (e.g. [1] publicKey) so finish() succeeds
            seq.drain(seq.remaining_len())?;
            Ok(keypair)
        })
    }

    /// Extract the named curve OID from full EC domain parameters.
    /// Handles two formats:
    /// 1. Standard ECParameters: SEQUENCE { FieldID, Curve, base, order, cofactor }
    /// 2. Wrapped ECParameters: SEQUENCE { INTEGER version, SEQUENCE { FieldID, ... } }
    fn extract_curve_from_domain_params(params: AnyRef<'_>) -> Result<ObjectIdentifier, Error> {
        params.tag().assert_eq(Tag::Sequence)?;

        // Use a standalone SliceReader so we aren't required to consume all of ECParams
        // (Curve, base, order, cofactor follow FieldID but are irrelevant here).
        let mut seq = SliceReader::new(params.value())?;

        // Skip optional ECParameters version INTEGER
        if Tag::peek(&seq)? == Tag::Integer {
            seq.decode::<u8>()?;
        }

        // FieldID ::= SEQUENCE { fieldType OID, parameters ANY }
        seq.sequence(|field_id| {
            let _field_oid: ObjectIdentifier = field_id.decode()?;
            // prime INTEGER — as_bytes() strips DER sign-extension leading zero
            let prime: UintRef = field_id.decode()?;
            Ok(match prime.as_bytes().len() {
                32 => NistP256::OID,
                48 => NistP384::OID,
                66 => NistP521::OID,
                _ => return Err(Error::CouldNotReadKey),
            })
        })
    }

    /// Build an EcdsaKeypair from raw private key bytes and a curve OID.
    fn build_ec_keypair_from_bytes(
        curve_oid: ObjectIdentifier,
        private_key_bytes: &[u8],
    ) -> Result<EcdsaKeypair, Error> {
        if curve_oid.as_bytes() == NistP256::OID.as_bytes() {
            let sk = p256::SecretKey::from_slice(private_key_bytes)
                .map_err(|_| Error::CouldNotReadKey)?;
            Ok(EcdsaKeypair::NistP256 {
                public: sk.public_key().into(),
                private: sk.into(),
            })
        } else if curve_oid.as_bytes() == NistP384::OID.as_bytes() {
            let sk = p384::SecretKey::from_slice(private_key_bytes)
                .map_err(|_| Error::CouldNotReadKey)?;
            Ok(EcdsaKeypair::NistP384 {
                public: sk.public_key().into(),
                private: sk.into(),
            })
        } else if curve_oid.as_bytes() == NistP521::OID.as_bytes() {
            let sk = p521::SecretKey::from_slice(private_key_bytes)
                .map_err(|_| Error::CouldNotReadKey)?;
            Ok(EcdsaKeypair::NistP521 {
                public: sk.public_key().into(),
                private: sk.into(),
            })
        } else {
            Err(Error::UnknownAlgorithm(curve_oid.to_string()))
        }
    }
}

/// Encode into a password-protected PKCS#8-encoded private key: PBES2 with
/// PBKDF2-HMAC-SHA256 over `rounds` iterations and AES-256-CBC.
pub fn encode_pkcs8_encrypted(
    pass: &[u8],
    rounds: u32,
    key: &PrivateKey,
) -> Result<Vec<u8>, Error> {
    let private_key_info = Zeroizing::new(encode_pkcs8(key)?);
    pbes2::encrypt(&private_key_info, pass, rounds)
}

/// Encode into a PKCS#8-encoded private key.
pub fn encode_pkcs8(key: &ssh_key::PrivateKey) -> Result<Vec<u8>, Error> {
    let v = match key.key_data() {
        ssh_key::private::KeypairData::Ed25519(pair) => {
            // A version 2 `OneAsymmetricKey` carrying the public key, which
            // must be the one the seed derives.
            let pair = Ed25519KeyPair::from_seed_and_public_key(
                pair.private.as_ref(),
                pair.public.as_ref(),
            )
            .map_err(|_| Error::KeyIsCorrupt)?;
            pair.to_pkcs8()
                .map_err(|_| Error::KeyIsCorrupt)?
                .as_ref()
                .to_vec()
        }
        #[cfg(feature = "rsa")]
        ssh_key::private::KeypairData::Rsa(pair) => {
            use rsa::pkcs8::EncodePrivateKey;
            let sk: rsa::PrivateKey = pair.try_into()?;
            sk.to_pkcs8_der()?.as_bytes().to_vec()
        }
        #[cfg(feature = "ecdsa")]
        ssh_key::private::KeypairData::Ecdsa(pair) => match pair {
            EcdsaKeypair::NistP256 { private, .. } => {
                let sk = p256::SecretKey::from_slice(private.as_slice())?;
                sk.to_pkcs8_der()?.as_bytes().to_vec()
            }
            EcdsaKeypair::NistP384 { private, .. } => {
                let sk = p384::SecretKey::from_slice(private.as_slice())?;
                sk.to_pkcs8_der()?.as_bytes().to_vec()
            }
            EcdsaKeypair::NistP521 { private, .. } => {
                let sk = p521::SecretKey::from_slice(private.as_slice())?;
                sk.to_pkcs8_der()?.as_bytes().to_vec()
            }
        },
        _ => {
            let algo = key.algorithm();
            let kt = algo.as_str();
            return Err(Error::UnsupportedKeyType {
                key_type_string: kt.into(),
                key_type_raw: kt.as_bytes().into(),
            });
        }
    };
    Ok(v)
}
