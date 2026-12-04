use curve25519_dalek::montgomery::MontgomeryPoint;
use ml_kem::Kem;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{KeyExport, MlKem768, TryKeyInit};
use sha2::Digest;
use ssh_encoding::Encode;

use super::*;

type ReferencePublicKey = ml_kem::kem::EncapsulationKey<MlKem768>;
type ReferenceCiphertext = ml_kem::Ciphertext<MlKem768>;

fn exchange_for(client_ephemeral: Vec<u8>) -> Exchange {
    Exchange {
        client_id: b"SSH-2.0-Test_Client".to_vec(),
        server_id: b"SSH-2.0-Test_Server".to_vec(),
        client_kex_init: bytes::Bytes::from_static(b"client_kex_init"),
        server_kex_init: bytes::Bytes::from_static(b"server_kex_init"),
        client_ephemeral,
        server_ephemeral: Vec::new(),
        gex: None,
    }
}

fn hybrid_init(c_init: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    msg::KEX_HYBRID_INIT.encode(&mut payload).unwrap();
    c_init.encode(&mut payload).unwrap();
    payload
}

/// The exchange hash computed independently of the code under test, with the
/// RustCrypto implementations the kex used before it moved to AWS-LC.
fn reference_exchange_hash(exchange: &Exchange, key: &[u8], k_pq: &[u8], k_cl: &[u8]) -> Vec<u8> {
    let mut k = sha2::Sha256::new();
    k.update(k_pq);
    k.update(k_cl);
    let k = k.finalize();

    let mut buffer = Vec::new();
    exchange.client_id.encode(&mut buffer).unwrap();
    exchange.server_id.encode(&mut buffer).unwrap();
    exchange.client_kex_init.encode(&mut buffer).unwrap();
    exchange.server_kex_init.encode(&mut buffer).unwrap();
    buffer.extend_from_slice(key);
    exchange.client_ephemeral.encode(&mut buffer).unwrap();
    exchange.server_ephemeral.encode(&mut buffer).unwrap();
    k.as_slice().encode(&mut buffer).unwrap();
    sha2::Sha256::digest(&buffer).to_vec()
}

#[test]
fn test_mlkem768x25519_key_exchange() {
    let mut client_kex = MlKem768X25519Kex::default();
    let mut server_kex = MlKem768X25519Kex::default();

    let mut client_ephemeral = Vec::new();
    let mut client_init_msg = Vec::new();
    client_kex
        .client_dh(&mut client_ephemeral, &mut client_init_msg)
        .unwrap();
    assert_eq!(
        client_ephemeral.len(),
        MLKEM768_PUBLIC_KEY_SIZE + X25519_LEN
    );

    let mut exchange = exchange_for(client_ephemeral);
    server_kex
        .server_dh(&mut exchange, &client_init_msg)
        .unwrap();
    assert_eq!(
        exchange.server_ephemeral.len(),
        MLKEM768_CIPHERTEXT_SIZE + X25519_LEN
    );

    client_kex
        .compute_shared_secret(&exchange.server_ephemeral)
        .unwrap();

    assert_eq!(client_kex.k_pq, server_kex.k_pq);
    assert_eq!(client_kex.k_cl, server_kex.k_cl);

    let mut buffer = CryptoVec::new();
    let client_hash = client_kex
        .compute_exchange_hash(b"test_host_key", &exchange, &mut buffer)
        .unwrap();
    let server_hash = server_kex
        .compute_exchange_hash(b"test_host_key", &exchange, &mut buffer)
        .unwrap();
    assert_eq!(client_hash, server_hash);
    assert_eq!(client_hash.len(), 32);
}

/// An AWS-LC client against a server built from the RustCrypto `ml-kem` and
/// `curve25519-dalek` crates.
#[test]
fn client_interoperates_with_reference_server() {
    let mut client_kex = MlKem768X25519Kex::default();
    let mut client_ephemeral = Vec::new();
    let mut init = Vec::new();
    client_kex.client_dh(&mut client_ephemeral, &mut init).unwrap();

    // The message on the wire is exactly C_INIT as a string.
    let mut expected_init = vec![msg::KEX_HYBRID_INIT];
    client_ephemeral.as_slice().encode(&mut expected_init).unwrap();
    assert_eq!(init, expected_init);

    let (c_pk2, c_pk1) = client_ephemeral.split_at(MLKEM768_PUBLIC_KEY_SIZE);
    let c_pk2 = ReferencePublicKey::new_from_slice(c_pk2).unwrap();
    let (s_ct2, k_pq) = c_pk2.encapsulate_with_rng(&mut crate::keys::key::AwsLcRng);
    let s_secret = crate::keys::key::random_array::<32>();
    let s_pk1 = MontgomeryPoint::mul_base_clamped(s_secret);
    let mut c_pk1_point = MontgomeryPoint([0; 32]);
    c_pk1_point.0.copy_from_slice(c_pk1);
    let k_cl = c_pk1_point.mul_clamped(s_secret);

    let mut exchange = exchange_for(client_ephemeral);
    exchange.server_ephemeral.extend_from_slice(s_ct2.as_slice());
    exchange.server_ephemeral.extend_from_slice(&s_pk1.0);

    client_kex
        .compute_shared_secret(&exchange.server_ephemeral)
        .unwrap();
    assert_eq!(&client_kex.k_pq.as_ref().unwrap()[..], k_pq.as_slice());
    assert_eq!(&client_kex.k_cl.as_ref().unwrap()[..], &k_cl.0[..]);

    let mut buffer = CryptoVec::new();
    let hash = client_kex
        .compute_exchange_hash(b"host key blob", &exchange, &mut buffer)
        .unwrap();
    assert_eq!(
        hash,
        reference_exchange_hash(&exchange, b"host key blob", k_pq.as_slice(), &k_cl.0)
    );
}

/// An AWS-LC server against a client built from the RustCrypto crates.
#[test]
fn server_interoperates_with_reference_client() {
    let (c_sk2, c_pk2) = MlKem768::generate_keypair_from_rng(&mut crate::keys::key::AwsLcRng);
    let c_secret = crate::keys::key::random_array::<32>();
    let c_pk1 = MontgomeryPoint::mul_base_clamped(c_secret);
    let mut c_init = Vec::new();
    c_init.extend(c_pk2.to_bytes());
    c_init.extend(&c_pk1.0);

    let mut server_kex = MlKem768X25519Kex::default();
    let mut exchange = exchange_for(c_init.clone());
    server_kex
        .server_dh(&mut exchange, &hybrid_init(&c_init))
        .unwrap();

    let (s_ct2, s_pk1) = exchange
        .server_ephemeral
        .split_at(MLKEM768_CIPHERTEXT_SIZE);
    let s_ct2 = ReferenceCiphertext::try_from(s_ct2).unwrap();
    let k_pq = c_sk2.decapsulate(&s_ct2);
    let mut s_pk1_point = MontgomeryPoint([0; 32]);
    s_pk1_point.0.copy_from_slice(s_pk1);
    let k_cl = s_pk1_point.mul_clamped(c_secret);

    assert_eq!(&server_kex.k_pq.as_ref().unwrap()[..], k_pq.as_slice());
    assert_eq!(&server_kex.k_cl.as_ref().unwrap()[..], &k_cl.0[..]);

    let mut buffer = CryptoVec::new();
    let hash = server_kex
        .compute_exchange_hash(b"host key blob", &exchange, &mut buffer)
        .unwrap();
    assert_eq!(
        hash,
        reference_exchange_hash(&exchange, b"host key blob", k_pq.as_slice(), &k_cl.0)
    );
}

#[test]
fn test_mlkem768x25519_invalid_ciphertext_length() {
    for len in [
        0,
        100,
        MLKEM768_CIPHERTEXT_SIZE + X25519_LEN - 1,
        MLKEM768_CIPHERTEXT_SIZE + X25519_LEN + 1,
    ] {
        let mut client_kex = MlKem768X25519Kex::default();
        let mut client_ephemeral = Vec::new();
        let mut client_init_msg = Vec::new();
        client_kex
            .client_dh(&mut client_ephemeral, &mut client_init_msg)
            .unwrap();

        let result = client_kex.compute_shared_secret(&vec![1u8; len]);
        assert!(result.is_err(), "accepted a {len}-byte S_REPLY");
    }
}

#[test]
fn test_mlkem768x25519_invalid_init_length() {
    for len in [
        100,
        MLKEM768_PUBLIC_KEY_SIZE + X25519_LEN - 1,
        MLKEM768_PUBLIC_KEY_SIZE + X25519_LEN + 1,
    ] {
        let mut server_kex = MlKem768X25519Kex::default();
        let mut exchange = Exchange::default();
        let result = server_kex.server_dh(&mut exchange, &hybrid_init(&vec![1u8; len]));
        assert!(result.is_err(), "accepted a {len}-byte C_INIT");
    }
}

/// A truncated message, whose declared C_INIT length runs past its end.
#[test]
fn server_rejects_truncated_init() {
    let mut payload = hybrid_init(&vec![1u8; MLKEM768_PUBLIC_KEY_SIZE + X25519_LEN]);
    payload.truncate(payload.len() - 1);
    let mut server_kex = MlKem768X25519Kex::default();
    assert!(
        server_kex
            .server_dh(&mut Exchange::default(), &payload)
            .is_err()
    );
    let mut server_kex = MlKem768X25519Kex::default();
    assert!(
        server_kex
            .server_dh(&mut Exchange::default(), &[msg::KEX_HYBRID_INIT, 0, 0])
            .is_err()
    );
}

/// FIPS 203 modulus check: coefficients of 0xFFF are not reduced mod q.
#[test]
fn server_rejects_unreduced_encapsulation_key() {
    let mut c_init = vec![0xFFu8; MLKEM768_PUBLIC_KEY_SIZE];
    let (_, x25519_pk) = x25519_keypair().unwrap();
    c_init.extend_from_slice(&x25519_pk);
    let mut server_kex = MlKem768X25519Kex::default();
    assert!(
        server_kex
            .server_dh(&mut Exchange::default(), &hybrid_init(&c_init))
            .is_err()
    );
}

/// A low-order X25519 key from either side is refused even though the ML-KEM
/// half is sound.
#[test]
fn low_order_x25519_is_rejected_on_both_sides() {
    let mut client_kex = MlKem768X25519Kex::default();
    let mut client_ephemeral = Vec::new();
    let mut init = Vec::new();
    client_kex.client_dh(&mut client_ephemeral, &mut init).unwrap();

    let mut c_init = client_ephemeral.clone();
    c_init.truncate(MLKEM768_PUBLIC_KEY_SIZE);
    c_init.extend_from_slice(&[0u8; X25519_LEN]);
    let mut server_kex = MlKem768X25519Kex::default();
    assert!(
        server_kex
            .server_dh(&mut Exchange::default(), &hybrid_init(&c_init))
            .is_err()
    );

    let mut server_kex = MlKem768X25519Kex::default();
    let mut exchange = exchange_for(client_ephemeral);
    server_kex.server_dh(&mut exchange, &init).unwrap();
    let mut reply = exchange.server_ephemeral.clone();
    reply.truncate(MLKEM768_CIPHERTEXT_SIZE);
    reply.extend_from_slice(&hex_literal::hex!(
        "0100000000000000000000000000000000000000000000000000000000000000"
    ));
    assert!(client_kex.compute_shared_secret(&reply).is_err());
}

#[test]
fn test_mlkem768x25519_message_format() {
    let mut client_kex = MlKem768X25519Kex::default();
    let mut client_ephemeral = Vec::new();
    let mut client_init_msg = Vec::new();
    client_kex
        .client_dh(&mut client_ephemeral, &mut client_init_msg)
        .unwrap();

    assert_eq!(client_init_msg.first(), Some(&msg::KEX_HYBRID_INIT));
    assert_eq!(
        client_init_msg.len(),
        1 + 4 + MLKEM768_PUBLIC_KEY_SIZE + X25519_LEN
    );
}
