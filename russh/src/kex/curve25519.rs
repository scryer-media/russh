use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use byteorder::{BigEndian, ByteOrder};
use log::debug;
use ssh_encoding::{Encode, Writer};
use zeroize::Zeroizing;

use super::{
    KexAlgorithm, KexAlgorithmImplementor, KexType, SharedSecret, Sha256, compute_keys,
    encode_mpint, hash,
};
use crate::mac::{self};
use crate::session::Exchange;
use crate::{CryptoVec, cipher, msg};

/// Length of an X25519 public key and of its shared secret.
pub(crate) const X25519_LEN: usize = 32;

/// A fresh X25519 key pair: the private key and its encoded public key.
pub(crate) fn x25519_keypair() -> Result<(PrivateKey, [u8; X25519_LEN]), crate::Error> {
    let private = PrivateKey::generate(&X25519).map_err(|_| crate::Error::KexInit)?;
    let public = private
        .compute_public_key()
        .map_err(|_| crate::Error::KexInit)?;
    let public = <[u8; X25519_LEN]>::try_from(public.as_ref()).map_err(|_| crate::Error::KexInit)?;
    Ok((private, public))
}

/// X25519 with a peer's public key, which must be exactly 32 bytes.
///
/// A shared secret of all zeros means the peer sent a low-order point and
/// contributed nothing; AWS-LC refuses it, and so does the check here.
pub(crate) fn x25519_agree(
    private: &PrivateKey,
    peer_public: &[u8],
) -> Result<Zeroizing<[u8; X25519_LEN]>, crate::Error> {
    if peer_public.len() != X25519_LEN {
        return Err(crate::Error::Kex);
    }
    let shared = agreement::agree(
        private,
        UnparsedPublicKey::new(&X25519, peer_public),
        crate::Error::Kex,
        |secret| {
            let mut out = Zeroizing::new([0u8; X25519_LEN]);
            if secret.len() != X25519_LEN {
                return Err(crate::Error::Kex);
            }
            out.copy_from_slice(secret);
            Ok(out)
        },
    )?;
    if aws_lc_rs::constant_time::verify_slices_are_equal(&shared[..], &[0u8; X25519_LEN]).is_ok() {
        debug!("peer sent a low-order curve25519 pubkey");
        return Err(crate::Error::Kex);
    }
    Ok(shared)
}

pub struct Curve25519KexType {}

impl KexType for Curve25519KexType {
    fn make(&self) -> KexAlgorithm {
        Curve25519Kex {
            local_secret: None,
            shared_secret: None,
        }
        .into()
    }
}

#[doc(hidden)]
pub struct Curve25519Kex {
    local_secret: Option<PrivateKey>,
    shared_secret: Option<Zeroizing<[u8; X25519_LEN]>>,
}

impl std::fmt::Debug for Curve25519Kex {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "Algorithm {{ local_secret: [hidden], shared_secret: [hidden] }}",
        )
    }
}

// We used to support curve "NIST P-256" here, but the security of
// that curve is controversial, see
// http://safecurves.cr.yp.to/rigid.html
impl KexAlgorithmImplementor for Curve25519Kex {
    fn skip_exchange(&self) -> bool {
        false
    }

    #[doc(hidden)]
    fn server_dh(&mut self, exchange: &mut Exchange, payload: &[u8]) -> Result<(), crate::Error> {
        debug!("server_dh");

        let client_pubkey = {
            if payload.first() != Some(&msg::KEX_ECDH_INIT) {
                return Err(crate::Error::Inconsistent);
            }

            #[allow(clippy::indexing_slicing)] // length checked
            let pubkey_len = BigEndian::read_u32(&payload[1..]) as usize;

            if pubkey_len != X25519_LEN {
                return Err(crate::Error::Kex);
            }

            if payload.len() < 5 + pubkey_len {
                return Err(crate::Error::Inconsistent);
            }

            #[allow(clippy::indexing_slicing)] // length checked
            &payload[5..5 + X25519_LEN]
        };

        let (server_secret, server_pubkey) = x25519_keypair()?;
        let shared = x25519_agree(&server_secret, client_pubkey)?;

        // fill exchange.
        exchange.server_ephemeral.clear();
        exchange.server_ephemeral.extend_from_slice(&server_pubkey);
        self.shared_secret = Some(shared);
        Ok(())
    }

    #[doc(hidden)]
    fn client_dh(
        &mut self,
        client_ephemeral: &mut Vec<u8>,
        writer: &mut impl Writer,
    ) -> Result<(), crate::Error> {
        let (client_secret, client_pubkey) = x25519_keypair()?;

        // fill exchange.
        client_ephemeral.clear();
        client_ephemeral.extend_from_slice(&client_pubkey);

        msg::KEX_ECDH_INIT.encode(writer)?;
        client_pubkey[..].encode(writer)?;

        self.local_secret = Some(client_secret);
        Ok(())
    }

    fn compute_shared_secret(&mut self, remote_pubkey_: &[u8]) -> Result<(), crate::Error> {
        let local_secret = self.local_secret.take().ok_or(crate::Error::KexInit)?;
        self.shared_secret = Some(x25519_agree(&local_secret, remote_pubkey_)?);
        Ok(())
    }

    fn shared_secret_bytes(&self) -> Option<&[u8]> {
        self.shared_secret.as_ref().map(|s| s.as_slice())
    }

    fn compute_exchange_hash(
        &self,
        key: &[u8],
        exchange: &Exchange,
        buffer: &mut CryptoVec,
    ) -> Result<Vec<u8>, crate::Error> {
        // Computing the exchange hash, see page 7 of RFC 5656.
        buffer.clear();
        exchange.client_id.encode(buffer)?;
        exchange.server_id.encode(buffer)?;
        exchange.client_kex_init.encode(buffer)?;
        exchange.server_kex_init.encode(buffer)?;

        buffer.extend(key);
        exchange.client_ephemeral.encode(buffer)?;
        exchange.server_ephemeral.encode(buffer)?;

        if let Some(ref shared) = self.shared_secret {
            encode_mpint(&shared[..], buffer)?;
        }

        Ok(hash::<Sha256>(buffer).as_ref().to_vec())
    }

    fn compute_keys(
        &self,
        session_id: &[u8],
        exchange_hash: &[u8],
        remote_to_local_cipher: cipher::Name,
        local_to_remote_cipher: cipher::Name,
        remote_to_local_mac: mac::Name,
        local_to_remote_mac: mac::Name,
        is_server: bool,
    ) -> Result<super::cipher::CipherPair, crate::Error> {
        let shared_secret = self
            .shared_secret
            .as_ref()
            .map(|x| SharedSecret::from_mpint(&x[..]))
            .transpose()?;

        compute_keys::<Sha256>(
            shared_secret.as_ref(),
            session_id,
            exchange_hash,
            remote_to_local_cipher,
            local_to_remote_cipher,
            remote_to_local_mac,
            local_to_remote_mac,
            is_server,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Exchange;

    fn kex_ecdh_init(pubkey: [u8; 32]) -> Vec<u8> {
        let mut payload = vec![msg::KEX_ECDH_INIT];
        payload.extend_from_slice(&32u32.to_be_bytes());
        payload.extend_from_slice(&pubkey);
        payload
    }

    /// Low-order points make the shared secret non-contributory (all zeros).
    #[test]
    fn server_dh_rejects_low_order_points() {
        // order 2, order 4, and two points of order 8
        let low_order: [[u8; 32]; 4] = [
            [0; 32],
            hex_literal::hex!("0100000000000000000000000000000000000000000000000000000000000000"),
            hex_literal::hex!("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            hex_literal::hex!("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        ];

        for pubkey in low_order {
            let mut kex = Curve25519Kex {
                local_secret: None,
                shared_secret: None,
            };
            let mut exchange = Exchange::new(b"client", b"server");
            assert!(
                kex.server_dh(&mut exchange, &kex_ecdh_init(pubkey)).is_err(),
                "accepted low-order point {pubkey:02x?}"
            );
        }
    }

    #[test]
    fn server_dh_accepts_a_normal_point() {
        let mut kex = Curve25519Kex {
            local_secret: None,
            shared_secret: None,
        };
        let mut exchange = Exchange::new(b"client", b"server");
        let (_, peer) = x25519_keypair().unwrap();
        kex.server_dh(&mut exchange, &kex_ecdh_init(peer)).unwrap();
    }

    #[test]
    fn peer_public_key_must_be_32_bytes() {
        let (private, public) = x25519_keypair().unwrap();
        assert!(x25519_agree(&private, &public[..31]).is_err());
        let mut long = public.to_vec();
        long.push(0);
        assert!(x25519_agree(&private, &long).is_err());
    }

    /// RFC 7748 section 6.1.
    #[test]
    fn rfc7748_vector() {
        let alice = PrivateKey::from_private_key(
            &X25519,
            &hex_literal::hex!("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
        )
        .unwrap();
        let bob_public =
            hex_literal::hex!("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = x25519_agree(&alice, &bob_public).unwrap();
        assert_eq!(
            shared[..],
            hex_literal::hex!("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
        assert_eq!(
            alice.compute_public_key().unwrap().as_ref(),
            hex_literal::hex!("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
    }

    /// The client and server sides agree, and the exchange hash commits to the
    /// shared secret as an mpint.
    #[test]
    fn client_and_server_agree() {
        let mut client = Curve25519Kex {
            local_secret: None,
            shared_secret: None,
        };
        let mut server = Curve25519Kex {
            local_secret: None,
            shared_secret: None,
        };
        let mut client_ephemeral = Vec::new();
        let mut init = Vec::new();
        client.client_dh(&mut client_ephemeral, &mut init).unwrap();
        let mut exchange = Exchange::new(b"SSH-2.0-client", b"SSH-2.0-server");
        exchange.client_ephemeral = client_ephemeral;
        server.server_dh(&mut exchange, &init).unwrap();
        client
            .compute_shared_secret(&exchange.server_ephemeral)
            .unwrap();
        assert_eq!(client.shared_secret_bytes(), server.shared_secret_bytes());
        let mut buffer = CryptoVec::new();
        let h1 = client
            .compute_exchange_hash(b"host-key", &exchange, &mut buffer)
            .unwrap();
        let h2 = server
            .compute_exchange_hash(b"host-key", &exchange, &mut buffer)
            .unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
    }
}
