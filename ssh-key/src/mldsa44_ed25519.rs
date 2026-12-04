//! `ssh-mldsa44-ed25519` composite signatures on AWS-LC.
//!
//! This is the ML-DSA-44 + Ed25519 composite signature algorithm that OpenSSH
//! ships, specified for SSH by draft-ietf-sshm-composite-sigs on top of the
//! `COMPSIG-MLDSA44-Ed25519-SHA512` scheme of
//! draft-ietf-lamps-pq-composite-sigs.
//!
//! - public key: the 1312-byte ML-DSA-44 public key, then the 32-byte Ed25519
//!   public key;
//! - private key: the 32-byte ML-DSA-44 seed, then the 32-byte Ed25519 seed;
//! - signature: the 2420-byte ML-DSA-44 signature, then the 64-byte Ed25519
//!   signature.
//!
//! Both components sign the message representative
//! `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)`, with an empty `ctx`
//! in SSH; ML-DSA-44 signs `M'` with `Label` as its FIPS 204 context string.
//! A signature is valid only if both components verify.

mod ffi;

use crate::{Error, Result};
use alloc::{boxed::Box, vec::Vec};
use aws_lc_rs::{
    digest,
    signature::{KeyPair as _, ML_DSA_44_SIGNING, PqdsaKeyPair},
};
use zeroize::Zeroizing;

/// Length of the ML-DSA-44 public key component.
pub(crate) const MLDSA44_PUBLIC_KEY_SIZE: usize = 1312;
/// Length of the Ed25519 public key component.
pub(crate) const ED25519_PUBLIC_KEY_SIZE: usize = 32;
/// Length of the composite public key.
pub(crate) const PUBLIC_KEY_SIZE: usize = MLDSA44_PUBLIC_KEY_SIZE + ED25519_PUBLIC_KEY_SIZE;
/// Length of each component seed.
pub(crate) const SEED_SIZE: usize = 32;
/// Length of the composite private key.
pub(crate) const PRIVATE_KEY_SIZE: usize = 2 * SEED_SIZE;
/// Length of the ML-DSA-44 signature component.
pub(crate) const MLDSA44_SIGNATURE_SIZE: usize = 2420;
/// Length of the composite signature.
pub(crate) const SIGNATURE_SIZE: usize = MLDSA44_SIGNATURE_SIZE + crate::ed25519::SIGNATURE_SIZE;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

/// `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)`.
fn message_representative(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::Crypto)?;
    let hash = digest::digest(&digest::SHA512, message);
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(hash.as_ref());
    Ok(out)
}

fn split_public(public: &[u8; PUBLIC_KEY_SIZE]) -> (&[u8], &[u8; ED25519_PUBLIC_KEY_SIZE]) {
    let (mldsa, ed25519) = public.split_at(MLDSA44_PUBLIC_KEY_SIZE);
    #[allow(clippy::expect_used, reason = "the split leaves exactly 32 bytes")]
    (
        mldsa,
        ed25519.try_into().expect("32-byte Ed25519 public key"),
    )
}

fn ed25519_seed(seeds: &[u8; PRIVATE_KEY_SIZE]) -> Zeroizing<[u8; SEED_SIZE]> {
    let mut seed = Zeroizing::new([0u8; SEED_SIZE]);
    seed.copy_from_slice(&seeds[SEED_SIZE..]);
    seed
}

/// The composite public key the two seeds expand to.
pub(crate) fn public_key(seeds: &[u8; PRIVATE_KEY_SIZE]) -> Result<Box<[u8; PUBLIC_KEY_SIZE]>> {
    let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seeds[..SEED_SIZE])
        .map_err(|_| Error::Crypto)?;
    let mldsa_public = mldsa.public_key().as_ref();
    if mldsa_public.len() != MLDSA44_PUBLIC_KEY_SIZE {
        return Err(Error::Crypto);
    }
    let mut public = Box::new([0u8; PUBLIC_KEY_SIZE]);
    let (mldsa_part, ed25519_part) = public.split_at_mut(MLDSA44_PUBLIC_KEY_SIZE);
    mldsa_part.copy_from_slice(mldsa_public);
    ed25519_part.copy_from_slice(&crate::ed25519::public_key(&ed25519_seed(seeds)));
    Ok(public)
}

/// The raw composite signature over `message` with composite context `ctx`.
///
/// Refuses to sign when the Ed25519 seed does not derive the Ed25519 half of
/// `public`; callers check the ML-DSA half when the keypair is built.
pub(crate) fn sign(
    seeds: &[u8; PRIVATE_KEY_SIZE],
    public: &[u8; PUBLIC_KEY_SIZE],
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>> {
    let m_prime = message_representative(message, ctx)?;
    let mut signature = ffi::mldsa44_sign(&seeds[..SEED_SIZE], &m_prime, LABEL)?;
    let (_, ed25519_public) = split_public(public);
    let ed25519 = crate::ed25519::sign(&ed25519_seed(seeds), ed25519_public, &m_prime)?;
    signature.extend_from_slice(&ed25519);
    if signature.len() != SIGNATURE_SIZE {
        return Err(Error::Crypto);
    }
    Ok(signature)
}

/// Verifies a raw composite signature. Both components must verify; the
/// Ed25519 half is checked with [`crate::ed25519::verify`].
pub(crate) fn verify(
    public: &[u8; PUBLIC_KEY_SIZE],
    message: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> Result<()> {
    if signature.len() != SIGNATURE_SIZE {
        return Err(Error::Crypto);
    }
    let (mldsa_signature, ed25519_signature) = signature.split_at(MLDSA44_SIGNATURE_SIZE);
    let (mldsa_public, ed25519_public) = split_public(public);
    let m_prime = message_representative(message, ctx)?;
    ffi::mldsa44_verify(mldsa_public, &m_prime, LABEL, mldsa_signature)?;
    crate::ed25519::verify(ed25519_public, &m_prime, ed25519_signature)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{PRIVATE_KEY_SIZE, PUBLIC_KEY_SIZE, public_key, sign, verify};
    use alloc::{format, vec::Vec};
    use encoding::base64::Encoding as _;

    /// The composite KAT from draft-ietf-lamps-pq-composite-sigs.
    fn kat(field: &str) -> Vec<u8> {
        let json = include_str!("../tests/examples/mldsa44_ed25519/composite-kat.json");
        let start = json.find(&format!("\"{field}\": \"")).unwrap() + field.len() + 5;
        let len = json[start..].find('"').unwrap();
        let mut out = alloc::vec![0u8; len];
        let decoded = encoding::base64::Base64::decode(&json[start..start + len], &mut out)
            .unwrap()
            .len();
        out.truncate(decoded);
        out
    }

    #[test]
    fn composite_kat() {
        let (m, ctx, pk, sk) = (kat("m"), kat("ctx"), kat("pk"), kat("sk"));
        let (s, s_with_context) = (kat("s"), kat("sWithContext"));
        let pk: [u8; PUBLIC_KEY_SIZE] = pk.try_into().unwrap();
        let sk: [u8; PRIVATE_KEY_SIZE] = sk.try_into().unwrap();

        // Key expansion from the two seeds reproduces the KAT public key.
        assert_eq!(*public_key(&sk).unwrap(), pk);

        verify(&pk, &m, b"", &s).unwrap();
        verify(&pk, &m, &ctx, &s_with_context).unwrap();
        assert!(verify(&pk, &m, &ctx, &s).is_err());
        assert!(verify(&pk, &m, b"", &s_with_context).is_err());

        let ours = sign(&sk, &pk, &m, &ctx).unwrap();
        verify(&pk, &m, &ctx, &ours).unwrap();
    }

    #[test]
    fn both_components_must_verify() {
        let (pk, sk) = (kat("pk"), kat("sk"));
        let pk: [u8; PUBLIC_KEY_SIZE] = pk.try_into().unwrap();
        let sk: [u8; PRIVATE_KEY_SIZE] = sk.try_into().unwrap();
        let signature = sign(&sk, &pk, b"exchange hash", b"").unwrap();
        verify(&pk, b"exchange hash", b"", &signature).unwrap();
        assert!(verify(&pk, b"another hash", b"", &signature).is_err());
        for flip in [0, super::MLDSA44_SIGNATURE_SIZE + 1] {
            let mut tampered = signature.clone();
            tampered[flip] ^= 1;
            assert!(verify(&pk, b"exchange hash", b"", &tampered).is_err());
        }
        for len in [0, 64, super::MLDSA44_SIGNATURE_SIZE, signature.len() - 1] {
            assert!(verify(&pk, b"exchange hash", b"", &signature[..len]).is_err());
        }
    }

    #[test]
    fn refuses_mismatched_ed25519_half() {
        let (pk, sk) = (kat("pk"), kat("sk"));
        let mut pk: [u8; PUBLIC_KEY_SIZE] = pk.try_into().unwrap();
        let sk: [u8; PRIVATE_KEY_SIZE] = sk.try_into().unwrap();
        pk[PUBLIC_KEY_SIZE - 1] ^= 1;
        assert!(sign(&sk, &pk, b"m", b"").is_err());
    }
}
