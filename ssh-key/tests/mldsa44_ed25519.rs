//! `ssh-mldsa44-ed25519` tests.
//!
//! The vectors under `examples/mldsa44_ed25519/` come from OpenSSH's own unit
//! tests: keys and an SSHSIG signature made by `ssh-keygen`.

#![cfg(feature = "mldsa44-ed25519")]

use encoding::{Decode, Encode};
use signature::{Signer, Verifier};
use ssh_key::{
    Algorithm, Error, HashAlg, LineEnding, PrivateKey, PublicKey, Signature, SshSig,
    private::{KeypairData, MlDsa44Ed25519Keypair},
    public::MlDsa44Ed25519PublicKey,
};

const PRIVATE: &str = include_str!("examples/mldsa44_ed25519/mldsa44_ed25519_1");
const PRIVATE_PW: &str = include_str!("examples/mldsa44_ed25519/mldsa44_ed25519_1_pw");
const PUBLIC: &str = include_str!("examples/mldsa44_ed25519/mldsa44_ed25519_1.pub");
const FINGERPRINT: &str = include_str!("examples/mldsa44_ed25519/mldsa44_ed25519_1.fp");
const PASSPHRASE: &[u8] = b"mekmitasdigoat";
const COMMENT: &str = "MLDSA44-ED25519 test key #1";

fn synthetic_key(seed: u8) -> PrivateKey {
    let keypair = MlDsa44Ed25519Keypair::from_seeds(&[seed; 64]).unwrap();
    PrivateKey::new(KeypairData::from(keypair), "synthetic@example").unwrap()
}

#[test]
fn algorithm_name() {
    let algorithm = Algorithm::new("ssh-mldsa44-ed25519").unwrap();
    assert_eq!(algorithm, Algorithm::MlDsa44Ed25519);
    assert_eq!(algorithm.as_str(), "ssh-mldsa44-ed25519");
    assert_eq!(
        Algorithm::new_certificate("ssh-mldsa44-ed25519-cert-v01@openssh.com").unwrap(),
        Algorithm::MlDsa44Ed25519
    );
}

#[test]
fn reads_openssh_keys() {
    let key = PrivateKey::from_openssh(PRIVATE).unwrap();
    assert_eq!(key.algorithm(), Algorithm::MlDsa44Ed25519);
    assert_eq!(key.comment().as_bytes(), COMMENT.as_bytes());

    let public = PublicKey::from_openssh(PUBLIC).unwrap();
    assert_eq!(key.public_key().key_data(), public.key_data());
    assert_eq!(
        public.fingerprint(HashAlg::Sha256).to_string(),
        FINGERPRINT.trim()
    );
    assert_eq!(public.to_openssh().unwrap(), PUBLIC.trim());

    // Re-encoding the OpenSSH fixture reproduces it byte for byte.
    assert_eq!(
        key.to_openssh(LineEnding::LF).unwrap().trim(),
        PRIVATE.trim()
    );
}

#[test]
fn reads_encrypted_openssh_key() {
    let plain = PrivateKey::from_openssh(PRIVATE).unwrap();
    let encrypted = PrivateKey::from_openssh(PRIVATE_PW).unwrap();
    assert!(encrypted.is_encrypted());
    assert_eq!(
        encrypted.public_key().key_data(),
        plain.public_key().key_data()
    );
    assert!(encrypted.decrypt(b"wrong").is_err());
    let decrypted = encrypted.decrypt(PASSPHRASE).unwrap();
    assert_eq!(decrypted.key_data(), plain.key_data());
}

#[test]
fn encrypted_round_trip() {
    let key = synthetic_key(0x11);
    let encrypted = key
        .encrypt(
            &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
            b"synthetic",
        )
        .unwrap();
    let pem = encrypted.to_openssh(LineEnding::LF).unwrap();
    let back = PrivateKey::from_openssh(&pem)
        .unwrap()
        .decrypt(b"synthetic")
        .unwrap();
    assert_eq!(back.key_data(), key.key_data());
}

#[test]
fn verifies_openssh_sshsig() {
    let public =
        PublicKey::from_openssh(include_str!("examples/mldsa44_ed25519/sshsig.pub")).unwrap();
    let sig = SshSig::from_pem(include_str!("examples/mldsa44_ed25519/sshsig.sig")).unwrap();
    let namespace = include_str!("examples/mldsa44_ed25519/sshsig-namespace");
    let message = include_bytes!("examples/mldsa44_ed25519/sshsig-signed-data");
    assert_eq!(sig.algorithm(), Algorithm::MlDsa44Ed25519);
    assert_eq!(sig.hash_alg(), HashAlg::Sha512);
    public.verify(namespace, message, &sig).unwrap();
    assert!(public.verify(namespace, b"something else", &sig).is_err());
}

#[test]
fn signs_and_verifies() {
    let key = synthetic_key(0x22);
    let message = b"exchange hash";
    let signature: Signature = key.try_sign(message).unwrap();
    assert_eq!(signature.algorithm(), Algorithm::MlDsa44Ed25519);
    assert_eq!(signature.as_bytes().len(), 2420 + 64);
    key.public_key()
        .key_data()
        .verify(message, &signature)
        .unwrap();
    assert!(
        key.public_key()
            .key_data()
            .verify(b"another hash", &signature)
            .is_err()
    );

    // Each component is checked.
    for flip in [0, 2420 + 1] {
        let mut data = signature.as_bytes().to_vec();
        data[flip] ^= 1;
        let tampered = Signature::new(Algorithm::MlDsa44Ed25519, data).unwrap();
        assert!(
            key.public_key()
                .key_data()
                .verify(message, &tampered)
                .is_err()
        );
    }

    // Another key's signature does not verify.
    let other = synthetic_key(0x33);
    assert!(
        other
            .public_key()
            .key_data()
            .verify(message, &signature)
            .is_err()
    );

    // A signature naming another algorithm is refused.
    let ed25519 = Signature::new(Algorithm::Ed25519, vec![0; 64]).unwrap();
    assert!(
        key.public_key()
            .key_data()
            .verify(message, &ed25519)
            .is_err()
    );
}

#[test]
fn rejects_malformed_signatures() {
    for len in [0, 64, 2420, 2420 + 63, 2420 + 65] {
        assert!(Signature::new(Algorithm::MlDsa44Ed25519, vec![0x22; len]).is_err());
    }
    let key = synthetic_key(0x44);
    let zeros = Signature::new(Algorithm::MlDsa44Ed25519, vec![0; 2420 + 64]).unwrap();
    assert!(key.public_key().key_data().verify(b"m", &zeros).is_err());
}

#[test]
fn rejects_malformed_public_keys() {
    let public = PublicKey::from_openssh(PUBLIC).unwrap();
    let blob = public.key_data().encode_vec().unwrap();
    assert_eq!(
        PublicKey::from_bytes(&blob).unwrap().key_data(),
        public.key_data()
    );
    for len in 0..blob.len() {
        assert!(
            PublicKey::from_bytes(&blob[..len]).is_err(),
            "truncated to {len}"
        );
    }

    // The key string must be exactly 1344 bytes.
    let raw = public
        .key_data()
        .mldsa44_ed25519()
        .unwrap()
        .as_bytes()
        .to_vec();
    for len in [0, 32, 1312, 1343, 1345] {
        let mut data = Vec::new();
        "ssh-mldsa44-ed25519".encode(&mut data).unwrap();
        vec![0x11u8; len].encode(&mut data).unwrap();
        assert!(PublicKey::from_bytes(&data).is_err(), "key string of {len}");
    }
    assert!(MlDsa44Ed25519PublicKey::from_bytes(&raw[..1343]).is_err());
    assert_eq!(
        MlDsa44Ed25519PublicKey::from_bytes(&raw)
            .unwrap()
            .as_bytes()
            .as_slice(),
        raw.as_slice()
    );
}

#[test]
fn rejects_mismatched_private_key() {
    let key = PrivateKey::from_openssh(PRIVATE).unwrap();
    let keypair = key.key_data().mldsa44_ed25519().unwrap();
    let mut encoded = keypair.encode_vec().unwrap();
    // The seeds are the last 64 bytes; flip one so they no longer derive the
    // stored public key.
    let at = encoded.len() - 1;
    encoded[at] ^= 1;
    assert!(matches!(
        MlDsa44Ed25519Keypair::decode(&mut encoded.as_slice()),
        Err(Error::Crypto)
    ));
}
