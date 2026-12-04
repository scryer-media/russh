//! Elliptic Curve Digital Signature Algorithm (ECDSA) public keys.

use crate::{Algorithm, EcdsaCurve, Error, Result};
use core::{cmp::Ordering, fmt, hash};
use encoding::{CheckedSum, Decode, Encode, Reader, Writer};

/// ECDSA/NIST P-256 public key.
pub(super) type EcdsaNistP256PublicKey = Sec1Point<32>;

/// ECDSA/NIST P-384 public key.
pub(super) type EcdsaNistP384PublicKey = Sec1Point<48>;

/// ECDSA/NIST P-521 public key.
pub(super) type EcdsaNistP521PublicKey = Sec1Point<66>;

/// Elliptic curve point in the SEC1 `Elliptic-Curve-Point-to-Octet-String`
/// encoding, for a curve whose field elements are `FIELD_SIZE` bytes long.
///
/// Only the encoding is checked: the leading tag byte and the length it implies.
/// Whether the point lies on the curve is checked when it is used to verify a
/// signature.
#[derive(Copy, Clone)]
pub struct Sec1Point<const FIELD_SIZE: usize> {
    bytes: [u8; EcdsaPublicKey::MAX_SIZE],
    len: usize,
}

impl<const FIELD_SIZE: usize> Sec1Point<FIELD_SIZE> {
    /// Parse a SEC1-encoded point.
    ///
    /// Accepts the tags SEC1 defines (identity `0x00`, compressed `0x02`/`0x03`,
    /// uncompressed `0x04`, compact `0x05`) with exactly the length each implies.
    ///
    /// # Errors
    /// Returns [`Error::Ecdsa`] if the tag is unknown or the length does not
    /// match it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let body_len = match bytes.first() {
            Some(0x00) => 0,
            Some(0x02 | 0x03 | 0x05) => FIELD_SIZE,
            Some(0x04) => FIELD_SIZE.checked_mul(2).ok_or(Error::Ecdsa)?,
            _ => return Err(Error::Ecdsa),
        };
        let len = body_len.checked_add(1).ok_or(Error::Ecdsa)?;
        if bytes.len() != len || len > EcdsaPublicKey::MAX_SIZE {
            return Err(Error::Ecdsa);
        }
        let mut buf = [0u8; EcdsaPublicKey::MAX_SIZE];
        buf[..len].copy_from_slice(bytes);
        Ok(Self { bytes: buf, len })
    }

    /// Wrap an uncompressed encoding produced by a curve implementation.
    #[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
    #[allow(
        clippy::expect_used,
        reason = "the curve crate emits 1 + 2 * FIELD_SIZE bytes"
    )]
    fn from_uncompressed(bytes: &[u8]) -> Self {
        debug_assert_eq!(bytes.first(), Some(&0x04));
        Self::from_bytes(bytes).expect("uncompressed point of the curve's size")
    }

    /// Borrow the encoded point as bytes, including the tag byte.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The SEC1 tag byte.
    #[must_use]
    pub fn tag(&self) -> u8 {
        self.bytes[0]
    }

    /// Is this a compressed point (tag `0x02` or `0x03`)?
    #[must_use]
    pub fn is_compressed(&self) -> bool {
        matches!(self.tag(), 0x02 | 0x03)
    }
}

impl<const FIELD_SIZE: usize> AsRef<[u8]> for Sec1Point<FIELD_SIZE> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<const FIELD_SIZE: usize> TryFrom<&[u8]> for Sec1Point<FIELD_SIZE> {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl<const FIELD_SIZE: usize> PartialEq for Sec1Point<FIELD_SIZE> {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const FIELD_SIZE: usize> Eq for Sec1Point<FIELD_SIZE> {}

impl<const FIELD_SIZE: usize> PartialOrd for Sec1Point<FIELD_SIZE> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<const FIELD_SIZE: usize> Ord for Sec1Point<FIELD_SIZE> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<const FIELD_SIZE: usize> hash::Hash for Sec1Point<FIELD_SIZE> {
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl<const FIELD_SIZE: usize> fmt::Debug for Sec1Point<FIELD_SIZE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sec1Point(")?;
        for byte in self.as_bytes() {
            write!(f, "{byte:02X}")?;
        }
        f.write_str(")")
    }
}

/// Elliptic Curve Digital Signature Algorithm (ECDSA) public key.
///
/// Public keys are represented as [`Sec1Point`]s and require the `ecdsa`
/// feature of this crate (which is on by default).
///
/// Described in [FIPS 186-4](https://csrc.nist.gov/publications/detail/fips/186/4/final).
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum EcdsaPublicKey {
    /// NIST P-256 ECDSA public key.
    NistP256(EcdsaNistP256PublicKey),

    /// NIST P-384 ECDSA public key.
    NistP384(EcdsaNistP384PublicKey),

    /// NIST P-521 ECDSA public key.
    NistP521(EcdsaNistP521PublicKey),
}

impl EcdsaPublicKey {
    /// Maximum size of a SEC1-encoded ECDSA public key (i.e. curve point).
    ///
    /// This is the size of 2 * P-521 field elements (2 * 66 = 132) which
    /// represent the affine coordinates of a curve point plus one additional
    /// byte for the SEC1 "tag" identifying the curve point encoding.
    pub(crate) const MAX_SIZE: usize = 133;

    /// Parse an ECDSA public key from a SEC1-encoded point.
    ///
    /// Determines the key type from the SEC1 tag byte and length.
    ///
    /// # Errors
    /// Returns [`Error::Encoding`] in the event of an encoding error.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes {
            [tag, rest @ ..] => {
                let point_size = match *tag {
                    0x02 | 0x03 => rest.len(),
                    #[allow(clippy::integer_division_remainder_used, reason = "public input")]
                    0x04 => rest.len() / 2,
                    // Identity and compact points are valid SEC1 but not SSH keys.
                    0x00 | 0x05 => return Err(Error::FormatEncoding),
                    _ => return Err(Error::Ecdsa),
                };

                match point_size {
                    32 => Ok(Self::NistP256(EcdsaNistP256PublicKey::from_bytes(bytes)?)),
                    48 => Ok(Self::NistP384(EcdsaNistP384PublicKey::from_bytes(bytes)?)),
                    66 => Ok(Self::NistP521(EcdsaNistP521PublicKey::from_bytes(bytes)?)),
                    _ => Err(encoding::Error::Length.into()),
                }
            }
            _ => Err(encoding::Error::Length.into()),
        }
    }

    /// Borrow the SEC1-encoded key data as bytes.
    #[must_use]
    pub fn as_sec1_bytes(&self) -> &[u8] {
        match self {
            EcdsaPublicKey::NistP256(point) => point.as_bytes(),
            EcdsaPublicKey::NistP384(point) => point.as_bytes(),
            EcdsaPublicKey::NistP521(point) => point.as_bytes(),
        }
    }

    /// Get the [`Algorithm`] for this public key type.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        Algorithm::Ecdsa {
            curve: self.curve(),
        }
    }

    /// Get the [`EcdsaCurve`] for this key.
    #[must_use]
    pub fn curve(&self) -> EcdsaCurve {
        match self {
            EcdsaPublicKey::NistP256(_) => EcdsaCurve::NistP256,
            EcdsaPublicKey::NistP384(_) => EcdsaCurve::NistP384,
            EcdsaPublicKey::NistP521(_) => EcdsaCurve::NistP521,
        }
    }
}

impl AsRef<[u8]> for EcdsaPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.as_sec1_bytes()
    }
}

impl Decode for EcdsaPublicKey {
    type Error = Error;

    fn decode(reader: &mut impl Reader) -> Result<Self> {
        let curve = EcdsaCurve::decode(reader)?;

        let mut buf = [0u8; Self::MAX_SIZE];
        let key = Self::from_sec1_bytes(reader.read_byten(&mut buf)?)?;

        if key.curve() == curve {
            Ok(key)
        } else {
            Err(Error::AlgorithmUnknown)
        }
    }
}

impl Encode for EcdsaPublicKey {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.curve().encoded_len()?,
            4, // uint32 length prefix
            self.as_ref().len(),
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.curve().encode(writer)?;
        self.as_ref().encode(writer)?;
        Ok(())
    }
}

impl fmt::Display for EcdsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:X}")
    }
}

impl fmt::LowerHex for EcdsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.as_sec1_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::UpperHex for EcdsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.as_sec1_bytes() {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

macro_rules! impl_ecdsa_for_curve {
    ($krate:ident, $feature:expr, $curve:ident, $size:literal) => {
        #[cfg(feature = $feature)]
        impl TryFrom<EcdsaPublicKey> for $krate::ecdsa::VerifyingKey {
            type Error = Error;

            fn try_from(key: EcdsaPublicKey) -> Result<$krate::ecdsa::VerifyingKey> {
                $krate::ecdsa::VerifyingKey::try_from(&key)
            }
        }

        #[cfg(feature = $feature)]
        impl TryFrom<&EcdsaPublicKey> for $krate::ecdsa::VerifyingKey {
            type Error = Error;

            fn try_from(public_key: &EcdsaPublicKey) -> Result<$krate::ecdsa::VerifyingKey> {
                match public_key {
                    EcdsaPublicKey::$curve(key) => {
                        $krate::ecdsa::VerifyingKey::from_sec1_bytes(key.as_bytes())
                            .map_err(|_| Error::Crypto)
                    }
                    _ => Err(Error::AlgorithmUnknown),
                }
            }
        }

        #[cfg(feature = $feature)]
        impl From<$krate::ecdsa::VerifyingKey> for EcdsaPublicKey {
            fn from(key: $krate::ecdsa::VerifyingKey) -> EcdsaPublicKey {
                EcdsaPublicKey::from(&key)
            }
        }

        #[cfg(feature = $feature)]
        impl From<&$krate::ecdsa::VerifyingKey> for EcdsaPublicKey {
            fn from(key: &$krate::ecdsa::VerifyingKey) -> EcdsaPublicKey {
                EcdsaPublicKey::$curve(Sec1Point::from_uncompressed(
                    key.to_sec1_point(false).as_bytes(),
                ))
            }
        }

        #[cfg(feature = $feature)]
        impl From<$krate::PublicKey> for Sec1Point<$size> {
            fn from(key: $krate::PublicKey) -> Sec1Point<$size> {
                Sec1Point::from(&key)
            }
        }

        #[cfg(feature = $feature)]
        impl From<&$krate::PublicKey> for Sec1Point<$size> {
            fn from(key: &$krate::PublicKey) -> Sec1Point<$size> {
                use $krate::elliptic_curve::sec1::ToSec1Point;
                Sec1Point::from_uncompressed(key.to_sec1_point(false).as_bytes())
            }
        }
    };
}

impl_ecdsa_for_curve!(p256, "p256", NistP256, 32);
impl_ecdsa_for_curve!(p384, "p384", NistP384, 48);
impl_ecdsa_for_curve!(p521, "p521", NistP521, 66);

#[cfg(test)]
mod tests {
    use super::{EcdsaPublicKey, Sec1Point};
    use crate::Error;

    fn point(tag: u8, body_len: usize) -> [u8; EcdsaPublicKey::MAX_SIZE] {
        let mut bytes = [0x11u8; EcdsaPublicKey::MAX_SIZE];
        bytes[0] = tag;
        bytes[body_len + 1..].fill(0);
        bytes
    }

    #[test]
    fn sec1_point_checks_tag_and_length() {
        let uncompressed = point(0x04, 64);
        let p = Sec1Point::<32>::from_bytes(&uncompressed[..65]).unwrap();
        assert_eq!(p.as_bytes(), &uncompressed[..65]);
        assert!(!p.is_compressed());

        for tag in [0x02, 0x03] {
            let compressed = point(tag, 32);
            assert!(
                Sec1Point::<32>::from_bytes(&compressed[..33])
                    .unwrap()
                    .is_compressed()
            );
            assert!(matches!(
                Sec1Point::<32>::from_bytes(&compressed[..34]),
                Err(Error::Ecdsa)
            ));
        }

        assert!(Sec1Point::<32>::from_bytes(&[0x00]).is_ok());
        assert!(matches!(
            Sec1Point::<32>::from_bytes(&[]),
            Err(Error::Ecdsa)
        ));
        assert!(matches!(
            Sec1Point::<32>::from_bytes(&uncompressed[..64]),
            Err(Error::Ecdsa)
        ));
        assert!(matches!(
            Sec1Point::<32>::from_bytes(&uncompressed[..66]),
            Err(Error::Ecdsa)
        ));
        assert!(matches!(
            Sec1Point::<48>::from_bytes(&uncompressed[..65]),
            Err(Error::Ecdsa)
        ));

        let mut unknown = uncompressed;
        unknown[0] = 0x06;
        assert!(matches!(
            Sec1Point::<32>::from_bytes(&unknown[..65]),
            Err(Error::Ecdsa)
        ));
    }

    #[test]
    fn sec1_point_compares_by_encoding() {
        let a = Sec1Point::<32>::from_bytes(&point(0x02, 32)[..33]).unwrap();
        let b = Sec1Point::<32>::from_bytes(&point(0x03, 32)[..33]).unwrap();
        let c = Sec1Point::<32>::from_bytes(&point(0x04, 64)[..65]).unwrap();
        assert!(a < b && b < c);
        assert_eq!(a, Sec1Point::<32>::from_bytes(a.as_bytes()).unwrap());
    }

    #[test]
    fn public_key_selects_curve_from_encoding() {
        let p384 = point(0x04, 96);
        assert!(matches!(
            EcdsaPublicKey::from_sec1_bytes(&p384[..97]),
            Ok(EcdsaPublicKey::NistP384(_))
        ));
        let p521 = point(0x03, 66);
        assert!(matches!(
            EcdsaPublicKey::from_sec1_bytes(&p521[..67]),
            Ok(EcdsaPublicKey::NistP521(_))
        ));
        assert!(matches!(
            EcdsaPublicKey::from_sec1_bytes(&[0x00]),
            Err(Error::FormatEncoding)
        ));
        assert!(matches!(
            EcdsaPublicKey::from_sec1_bytes(&point(0x05, 32)[..33]),
            Err(Error::FormatEncoding)
        ));
        assert!(matches!(
            EcdsaPublicKey::from_sec1_bytes(&point(0x07, 32)[..33]),
            Err(Error::Ecdsa)
        ));
    }
}
