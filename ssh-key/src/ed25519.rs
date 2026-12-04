//! Ed25519 signing and verification on AWS-LC.

use crate::{Error, Result};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

pub(crate) const SIGNATURE_SIZE: usize = 64;

/// The public key of the private key `seed`.
pub(crate) fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    #[allow(clippy::expect_used)] // any 32-byte seed is a valid key
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).expect("32-byte Ed25519 seed");
    let mut public = [0u8; 32];
    public.copy_from_slice(pair.public_key().as_ref());
    public
}

/// Sign `message` with `seed`, refusing a keypair whose `public` half the
/// seed does not derive.
pub(crate) fn sign(seed: &[u8; 32], public: &[u8; 32], message: &[u8]) -> Result<[u8; 64]> {
    let pair =
        Ed25519KeyPair::from_seed_and_public_key(seed, public).map_err(|_| Error::PublicKey)?;
    let mut signature = [0u8; SIGNATURE_SIZE];
    signature.copy_from_slice(pair.sign(message).as_ref());
    Ok(signature)
}

/// Verify an Ed25519 signature.
///
/// AWS-LC requires `S < L` and that `[S]B - [k]A` encodes to exactly the
/// signature's `R` bytes, so a non-canonical `R` never verifies. On top of
/// that, a public key `A` or commitment `R` of small order is refused, in
/// any encoding, as `ed25519-dalek`'s `verify_strict` does: such a key
/// admits signatures that verify for more than one message.
pub(crate) fn verify(public: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<()> {
    let r: &[u8; 32] = signature
        .get(..32)
        .and_then(|r| r.try_into().ok())
        .ok_or(Error::Crypto)?;
    if signature.len() != SIGNATURE_SIZE || has_small_order(public) || has_small_order(r) {
        return Err(Error::Crypto);
    }
    UnparsedPublicKey::new(&ED25519, public)
        .verify(message, signature)
        .map_err(|_| Error::Crypto)
}

/// p = 2^255 - 19, little-endian.
const P: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// The y-coordinates, reduced mod p, of the eight points of small order:
/// 1 (the identity), p - 1 (order 2), 0 (the two points of order 4) and the
/// pair below (the four points of order 8).
const SMALL_ORDER_Y: [[u8; 32]; 5] = [
    {
        let mut one = [0; 32];
        one[0] = 1;
        one
    },
    {
        let mut p_minus_one = P;
        p_minus_one[0] = 0xec;
        p_minus_one
    },
    [0; 32],
    hex_32(b"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    hex_32(b"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
];

const fn hex_32(hex: &[u8; 64]) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("hex digit"),
        }
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nibble(hex[2 * i]) << 4 | nibble(hex[2 * i + 1]);
        i += 1;
    }
    out
}

/// Does the point encoded as `bytes` have small order? The x sign bit is
/// ignored, and a y of p or more is reduced, so every encoding of the eight
/// small-order points is caught, canonical or not. Public data: this need
/// not run in constant time.
fn has_small_order(bytes: &[u8; 32]) -> bool {
    let mut y = *bytes;
    y[31] &= 0x7f;
    // y < 2^255 < 2p, so one subtraction reduces it.
    if !less_than(&y, &P) {
        let mut borrow = 0u16;
        for (y, p) in y.iter_mut().zip(P) {
            let d = u16::from(*y)
                .wrapping_sub(u16::from(p))
                .wrapping_sub(borrow);
            *y = d as u8;
            borrow = (d >> 15) & 1;
        }
    }
    SMALL_ORDER_Y.contains(&y)
}

/// `a < b` for little-endian integers.
fn less_than(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().rev().lt(b.iter().rev())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two order-8 y values are each other's negation.
    #[test]
    fn order_8_points_are_negations() {
        let (a, b) = (SMALL_ORDER_Y[3], SMALL_ORDER_Y[4]);
        let mut carry = 0u16;
        let mut sum = [0u8; 32];
        for i in 0..32 {
            let s = u16::from(a[i]) + u16::from(b[i]) + carry;
            sum[i] = s as u8;
            carry = s >> 8;
        }
        assert_eq!(sum, P);
    }

    /// Every encoding of a small-order point, with either x sign bit and in
    /// non-canonical form where one exists (y = p, y = p + 1).
    #[test]
    fn small_order_encodings_are_caught() {
        let mut p_plus_one = P;
        p_plus_one[0] += 1;
        for y in SMALL_ORDER_Y.into_iter().chain([P, p_plus_one]) {
            for sign in [0, 0x80] {
                let mut encoding = y;
                encoding[31] |= sign;
                assert!(has_small_order(&encoding), "{encoding:02x?}");
            }
        }
        // The base point and an ordinary public key are not.
        let mut base = [0x66u8; 32];
        base[0] = 0x58;
        assert!(!has_small_order(&base));
        assert!(!has_small_order(&public_key(&[7; 32])));
    }

    #[test]
    fn sign_and_verify() {
        let seed = [7u8; 32];
        let public = public_key(&seed);
        let signature = sign(&seed, &public, b"message").unwrap();
        verify(&public, b"message", &signature).unwrap();
        assert!(verify(&public, b"massage", &signature).is_err());
        assert!(verify(&public, b"message", &signature[..63]).is_err());
        let mut long = [0u8; 65];
        long[..64].copy_from_slice(&signature);
        assert!(verify(&public, b"message", &long).is_err());

        // A keypair whose halves do not match does not sign.
        assert!(matches!(
            sign(&seed, &public_key(&[8; 32]), b"message"),
            Err(Error::PublicKey)
        ));
    }

    /// With A and R the identity and S = 0, `[S]B - [k]A` is the identity
    /// for every message, so the signature "verifies" any message. AWS-LC
    /// accepts it; the small-order check refuses it.
    #[test]
    fn identity_key_and_commitment_are_refused() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&identity);

        assert!(
            UnparsedPublicKey::new(&ED25519, &identity)
                .verify(b"any message", &signature)
                .is_ok()
        );
        assert!(verify(&identity, b"any message", &signature).is_err());
    }

    /// A small-order R alone is refused for an ordinary key.
    #[test]
    fn small_order_commitment_is_refused() {
        let seed = [7u8; 32];
        let public = public_key(&seed);
        let mut signature = sign(&seed, &public, b"message").unwrap();
        signature[..32].copy_from_slice(&SMALL_ORDER_Y[0]);
        assert!(verify(&public, b"message", &signature).is_err());
    }
}
