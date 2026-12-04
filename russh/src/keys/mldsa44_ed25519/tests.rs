//! Vectors under `testdata/` come from OpenSSH's own unit tests: keys and an
//! SSHSIG signature made by `ssh-keygen`, and the composite KAT from
//! draft-ietf-lamps-pq-composite-sigs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use data_encoding::{BASE64, BASE64_MIME};
use sha2::{Digest, Sha512};

use super::*;

const PRIVATE: &str = include_str!("testdata/mldsa44_ed25519_1");
const PRIVATE_PW: &str = include_str!("testdata/mldsa44_ed25519_1_pw");
const PUBLIC: &str = include_str!("testdata/mldsa44_ed25519_1.pub");
const FINGERPRINT: &str = include_str!("testdata/mldsa44_ed25519_1.fp");
const PASSPHRASE: &[u8] = b"mekmitasdigoat";
const COMMENT: &str = "MLDSA44-ED25519 test key #1";

fn kat(field: &str) -> Vec<u8> {
    let json = include_str!("testdata/composite-kat.json");
    let start = json.find(&format!("\"{field}\": \"")).unwrap() + field.len() + 5;
    let len = json[start..].find('"').unwrap();
    BASE64.decode(json[start..start + len].as_bytes()).unwrap()
}

fn pem_body(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    BASE64_MIME.decode(body.as_bytes()).unwrap()
}

fn seeds(raw: &[u8]) -> [u8; PRIVATE_KEY_LEN] {
    raw.try_into().unwrap()
}

fn blob(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        put_string(&mut out, field).unwrap();
    }
    out
}

#[test]
fn composite_kat() {
    let (m, ctx, pk, sk) = (kat("m"), kat("ctx"), kat("pk"), kat("sk"));
    let (s, s_with_context) = (kat("s"), kat("sWithContext"));
    let public = PublicKey::from_bytes(&pk).unwrap();

    // Key expansion from the two seeds reproduces the KAT public key.
    assert_eq!(derive_public_key(&seeds(&sk)).unwrap(), public);

    composite_verify(&public, &m, b"", &s).unwrap();
    composite_verify(&public, &m, &ctx, &s_with_context).unwrap();
    assert!(composite_verify(&public, &m, &ctx, &s).is_err());
    assert!(composite_verify(&public, &m, b"", &s_with_context).is_err());

    let ours = composite_sign(&seeds(&sk), &m, &ctx).unwrap();
    composite_verify(&public, &m, &ctx, &ours).unwrap();
}

#[test]
fn both_components_must_verify() {
    let key = PrivateKey::generate().unwrap();
    let message = b"exchange hash";
    let signature = key.sign(message).unwrap();
    key.public_key().verify(message, &signature).unwrap();
    assert!(matches!(
        key.public_key().verify(b"another hash", &signature),
        Err(Error::BadSignature)
    ));

    let sig_offset = signature.len() - SIGNATURE_LEN;
    for flip in [sig_offset, sig_offset + MLDSA44_SIGNATURE_LEN + 1] {
        let mut tampered = signature.clone();
        tampered[flip] ^= 1;
        assert!(key.public_key().verify(message, &tampered).is_err());
    }

    let other = PrivateKey::generate().unwrap();
    assert!(other.public_key().verify(message, &signature).is_err());
}

#[test]
fn reads_openssh_private_key() {
    let key = PrivateKey::from_openssh(PRIVATE, None).unwrap();
    assert_eq!(key.comment(), COMMENT);
    assert_eq!(*key.public_key(), PublicKey::from_openssh(PUBLIC).unwrap());
    assert_eq!(key.public_key().fingerprint_sha256(), FINGERPRINT.trim());
    assert_eq!(key.public_key().to_openssh(COMMENT), PUBLIC.trim());
}

#[test]
fn reads_encrypted_openssh_private_key() {
    let plain = PrivateKey::from_openssh(PRIVATE, None).unwrap();
    let key = PrivateKey::from_openssh(PRIVATE_PW, Some(PASSPHRASE)).unwrap();
    assert_eq!(key.public_key(), plain.public_key());
    assert_eq!(*key.seeds, *plain.seeds);
    assert!(matches!(
        PrivateKey::from_openssh(PRIVATE_PW, None),
        Err(Error::Encrypted)
    ));
    assert!(matches!(
        PrivateKey::from_openssh(PRIVATE_PW, Some(b"wrong")),
        Err(Error::Decrypt)
    ));
}

#[test]
fn writes_openssh_private_key() {
    let mut key = PrivateKey::generate().unwrap();
    key.set_comment("synthetic@example");
    for passphrase in [None, Some(&b"synthetic passphrase"[..])] {
        let pem = key.to_openssh(passphrase).unwrap();
        let back = PrivateKey::from_openssh(&pem, passphrase).unwrap();
        assert_eq!(back.public_key(), key.public_key());
        assert_eq!(*back.seeds, *key.seeds);
        assert_eq!(back.comment(), "synthetic@example");
    }

    // The unencrypted encoding of the OpenSSH fixture is reproduced byte for
    // byte, apart from the random check integers.
    let fixture = PrivateKey::from_openssh(PRIVATE, None).unwrap();
    let ours = pem_body(&fixture.to_openssh(None).unwrap());
    let theirs = pem_body(PRIVATE);
    assert_eq!(ours.len(), theirs.len());
    let checkints = theirs
        .windows(8)
        .position(|w| w[..4] == w[4..] && w != [0; 8])
        .unwrap();
    let mut masked = ours.clone();
    masked[checkints..checkints + 8].copy_from_slice(&theirs[checkints..checkints + 8]);
    assert_eq!(masked, theirs);
}

/// An SSHSIG signature made by `ssh-keygen -Y sign` verifies: the composite
/// signature is the inner signature over the SSHSIG signed-data structure.
#[test]
fn verifies_openssh_sshsig_signature() {
    let raw = pem_body(include_str!("testdata/sshsig.sig"));
    let mut r = raw.as_slice();
    assert_eq!(take(&mut r, 6).unwrap(), b"SSHSIG");
    assert_eq!(read_u32(&mut r).unwrap(), 1);
    let public = PublicKey::from_blob(read_string(&mut r).unwrap()).unwrap();
    let namespace = read_string(&mut r).unwrap();
    let reserved = read_string(&mut r).unwrap();
    let hash_alg = read_string(&mut r).unwrap();
    let signature = read_string(&mut r).unwrap();
    assert!(r.is_empty());

    assert_eq!(
        public,
        PublicKey::from_openssh(include_str!("testdata/sshsig.pub")).unwrap()
    );
    assert_eq!(namespace, include_bytes!("testdata/sshsig-namespace"));
    assert_eq!(hash_alg, b"sha512");

    let mut signed = b"SSHSIG".to_vec();
    put_string(&mut signed, namespace).unwrap();
    put_string(&mut signed, reserved).unwrap();
    put_string(&mut signed, hash_alg).unwrap();
    put_string(
        &mut signed,
        &Sha512::digest(include_bytes!("testdata/sshsig-signed-data")),
    )
    .unwrap();

    public.verify(&signed, signature).unwrap();
    assert!(public.verify(b"something else", signature).is_err());
}

#[test]
fn rejects_malformed_public_keys() {
    let key = PublicKey::from_openssh(PUBLIC).unwrap();
    let good = key.to_blob();
    assert_eq!(PublicKey::from_blob(&good).unwrap(), key);

    for len in 0..good.len() {
        assert!(PublicKey::from_blob(&good[..len]).is_err(), "truncated to {len}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(PublicKey::from_blob(&trailing).is_err());

    let raw = key.as_bytes();
    assert!(matches!(
        PublicKey::from_blob(&blob(&[b"ssh-ed25519", raw])),
        Err(Error::WrongAlgorithm)
    ));
    assert!(matches!(
        PublicKey::from_blob(&blob(&[b"ssh-mldsa44-ed25519@openssh.com", raw])),
        Err(Error::WrongAlgorithm)
    ));
    for len in [0, 32, MLDSA44_PUBLIC_KEY_LEN, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
        let data = vec![0x11; len];
        assert!(PublicKey::from_blob(&blob(&[ALGORITHM_NAME.as_bytes(), &data])).is_err());
    }
    // A length prefix larger than the input.
    let mut huge = Vec::new();
    put_string(&mut huge, ALGORITHM_NAME.as_bytes()).unwrap();
    huge.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(PublicKey::from_blob(&huge), Err(Error::Malformed)));

    assert!(PublicKey::from_openssh("ssh-ed25519 AAAA").is_err());
    assert!(PublicKey::from_openssh("ssh-mldsa44-ed25519 !!!").is_err());
    assert!(PublicKey::from_openssh(&"x".repeat(MAX_PUBLIC_KEY_LINE_LEN + 1)).is_err());
}

#[test]
fn rejects_malformed_signatures() {
    let key = PrivateKey::generate().unwrap();
    let message = b"session data";
    let good = key.sign(message).unwrap();
    let public = key.public_key();

    for len in 0..good.len() {
        assert!(public.verify(message, &good[..len]).is_err(), "truncated to {len}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(public.verify(message, &trailing).is_err());

    let raw = decode_signature_blob(&good).unwrap();
    assert!(matches!(
        public.verify(message, &blob(&[b"ssh-ed25519", raw])),
        Err(Error::WrongAlgorithm)
    ));
    assert!(matches!(
        public.verify(message, &blob(&[b"rsa-sha2-512", raw])),
        Err(Error::WrongAlgorithm)
    ));
    for len in [0, ED25519_SIGNATURE_LEN, MLDSA44_SIGNATURE_LEN, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
        let data = vec![0x22; len];
        assert!(matches!(
            public.verify(message, &blob(&[ALGORITHM_NAME.as_bytes(), &data])),
            Err(Error::Malformed)
        ));
    }
    // A correctly sized signature of all zeros.
    let zeros = vec![0; SIGNATURE_LEN];
    assert!(public
        .verify(message, &blob(&[ALGORITHM_NAME.as_bytes(), &zeros]))
        .is_err());
}

#[test]
fn rejects_malformed_private_keys() {
    assert!(PrivateKey::from_private_bytes(&[0; PRIVATE_KEY_LEN - 1]).is_err());
    assert!(PrivateKey::from_private_bytes(&[0; PRIVATE_KEY_LEN + 1]).is_err());
    assert!(PrivateKey::from_openssh("", None).is_err());
    assert!(PrivateKey::from_openssh(&PRIVATE[..PRIVATE.len() / 2], None).is_err());
    assert!(PrivateKey::from_openssh(&"A".repeat(MAX_PRIVATE_KEY_FILE_LEN + 1), None).is_err());

    let raw = pem_body(PRIVATE);
    for len in (0..raw.len()).step_by(7) {
        assert!(PrivateKey::from_openssh_bytes(&raw[..len], None).is_err(), "truncated to {len}");
    }
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(PrivateKey::from_openssh_bytes(&trailing, None).is_err());

    // A private section whose seeds do not produce the stored public key.
    let fixture = PrivateKey::from_openssh(PRIVATE, None).unwrap();
    let seeds_at = raw
        .windows(PRIVATE_KEY_LEN)
        .position(|w| w == fixture.seeds.as_slice())
        .unwrap();
    let mut mismatched = raw.clone();
    mismatched[seeds_at] ^= 1;
    assert!(matches!(
        PrivateKey::from_openssh_bytes(&mismatched, None),
        Err(Error::KeyMismatch)
    ));
}

#[test]
fn generated_keys_differ() {
    let a = PrivateKey::generate().unwrap();
    let b = PrivateKey::generate().unwrap();
    assert_ne!(a.public_key(), b.public_key());
    assert_eq!(a.public_key().as_bytes().len(), PUBLIC_KEY_LEN);
}
