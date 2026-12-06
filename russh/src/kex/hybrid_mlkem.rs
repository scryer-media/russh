//! `mlkem768x25519-sha256`: ML-KEM-768 combined with X25519, as specified in
//! draft-ietf-sshm-mlkem-hybrid-kex.
//!
//! C_INIT is the client's ML-KEM-768 encapsulation key followed by its X25519
//! public key; S_REPLY is the ML-KEM ciphertext followed by the server's X25519
//! public key. The shared secret K is SHA-256(K_PQ || K_CL), encoded as a
//! string.

use aws_lc_rs::agreement::PrivateKey as X25519PrivateKey;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use byteorder::{BigEndian, ByteOrder};
use log::debug;
use ssh_encoding::{Encode, Writer};
use zeroize::Zeroizing;

use super::curve25519::{X25519_LEN, x25519_agree, x25519_keypair};
use super::{
    KexAlgorithm, KexAlgorithmImplementor, KexType, SharedSecret, Sha256, compute_keys, hash,
};
use crate::mac;
use crate::session::Exchange;
use crate::{CryptoVec, Error, cipher, msg};

const MLKEM768_PUBLIC_KEY_SIZE: usize = 1184;
const MLKEM768_CIPHERTEXT_SIZE: usize = 1088;
const MLKEM768_SHARED_SECRET_SIZE: usize = 32;

pub struct MlKem768X25519KexType {}

impl KexType for MlKem768X25519KexType {
    fn make(&self) -> KexAlgorithm {
        MlKem768X25519Kex::default().into()
    }
}

#[doc(hidden)]
#[derive(Default)]
pub struct MlKem768X25519Kex {
    mlkem_secret: Option<DecapsulationKey>,
    x25519_secret: Option<X25519PrivateKey>,
    k_pq: Option<Zeroizing<[u8; MLKEM768_SHARED_SECRET_SIZE]>>,
    k_cl: Option<Zeroizing<[u8; X25519_LEN]>>,
}

impl std::fmt::Debug for MlKem768X25519Kex {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "MlKem768X25519Kex {{ mlkem_secret: [hidden], x25519_secret: [hidden], k_pq: [hidden], k_cl: [hidden] }}",
        )
    }
}

fn mlkem_shared_secret(
    secret: &[u8],
) -> Result<Zeroizing<[u8; MLKEM768_SHARED_SECRET_SIZE]>, Error> {
    if secret.len() != MLKEM768_SHARED_SECRET_SIZE {
        return Err(Error::Kex);
    }
    let mut out = Zeroizing::new([0u8; MLKEM768_SHARED_SECRET_SIZE]);
    out.copy_from_slice(secret);
    Ok(out)
}

impl MlKem768X25519Kex {
    /// K = SHA-256(K_PQ || K_CL).
    fn combined_secret(&self) -> Result<Zeroizing<[u8; 32]>, Error> {
        let k_pq = self.k_pq.as_ref().ok_or(Error::KexInit)?;
        let k_cl = self.k_cl.as_ref().ok_or(Error::KexInit)?;

        let mut combined = Zeroizing::new([0u8; MLKEM768_SHARED_SECRET_SIZE + X25519_LEN]);
        let (pq, cl) = combined.split_at_mut(MLKEM768_SHARED_SECRET_SIZE);
        pq.copy_from_slice(&k_pq[..]);
        cl.copy_from_slice(&k_cl[..]);

        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(hash::<Sha256>(&combined[..]).as_ref());
        Ok(k)
    }
}

impl KexAlgorithmImplementor for MlKem768X25519Kex {
    fn skip_exchange(&self) -> bool {
        false
    }

    fn server_dh(&mut self, exchange: &mut Exchange, payload: &[u8]) -> Result<(), Error> {
        debug!("server_dh (hybrid ML-KEM)");

        if payload.first() != Some(&msg::KEX_HYBRID_INIT) {
            return Err(Error::Inconsistent);
        }

        let c_init_len = payload
            .get(1..5)
            .map(BigEndian::read_u32)
            .ok_or(Error::Inconsistent)? as usize;

        if c_init_len != MLKEM768_PUBLIC_KEY_SIZE + X25519_LEN {
            return Err(Error::Kex);
        }

        let c_init = payload.get(5..5 + c_init_len).ok_or(Error::Inconsistent)?;
        let (c_pk2, c_pk1) = c_init.split_at(MLKEM768_PUBLIC_KEY_SIZE);

        // AWS-LC applies the FIPS 203 modulus check to the encapsulation key.
        let c_pk2 = EncapsulationKey::new(&ML_KEM_768, c_pk2).map_err(|_| Error::Kex)?;
        let (s_ct2, k_pq) = c_pk2.encapsulate().map_err(|_| Error::Kex)?;
        let s_ct2 = s_ct2.as_ref();
        if s_ct2.len() != MLKEM768_CIPHERTEXT_SIZE {
            return Err(Error::Kex);
        }
        let k_pq = mlkem_shared_secret(k_pq.as_ref())?;

        let (s_secret, s_pk1) = x25519_keypair()?;
        let k_cl = x25519_agree(&s_secret, c_pk1)?;

        exchange.server_ephemeral.clear();
        exchange.server_ephemeral.extend_from_slice(s_ct2);
        exchange.server_ephemeral.extend_from_slice(&s_pk1);

        self.k_pq = Some(k_pq);
        self.k_cl = Some(k_cl);

        Ok(())
    }

    fn client_dh(
        &mut self,
        client_ephemeral: &mut Vec<u8>,
        writer: &mut impl Writer,
    ) -> Result<(), Error> {
        let mlkem_sk = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| Error::KexInit)?;
        let mlkem_pk = mlkem_sk
            .encapsulation_key()
            .and_then(|pk| pk.key_bytes())
            .map_err(|_| Error::KexInit)?;
        if mlkem_pk.as_ref().len() != MLKEM768_PUBLIC_KEY_SIZE {
            return Err(Error::KexInit);
        }

        let (x25519_sk, x25519_pk) = x25519_keypair()?;

        client_ephemeral.clear();
        client_ephemeral.extend_from_slice(mlkem_pk.as_ref());
        client_ephemeral.extend_from_slice(&x25519_pk);

        msg::KEX_HYBRID_INIT.encode(writer)?;
        client_ephemeral.as_slice().encode(writer)?;

        self.mlkem_secret = Some(mlkem_sk);
        self.x25519_secret = Some(x25519_sk);

        Ok(())
    }

    fn compute_shared_secret(&mut self, remote_pubkey_: &[u8]) -> Result<(), Error> {
        if remote_pubkey_.len() != MLKEM768_CIPHERTEXT_SIZE + X25519_LEN {
            return Err(Error::Kex);
        }
        let (s_ct2, s_pk1) = remote_pubkey_.split_at(MLKEM768_CIPHERTEXT_SIZE);

        let mlkem_secret = self.mlkem_secret.take().ok_or(Error::KexInit)?;
        let k_pq = mlkem_secret
            .decapsulate(Ciphertext::from(s_ct2))
            .map_err(|_| Error::Kex)?;
        let k_pq = mlkem_shared_secret(k_pq.as_ref())?;

        let x25519_secret = self.x25519_secret.take().ok_or(Error::KexInit)?;
        let k_cl = x25519_agree(&x25519_secret, s_pk1)?;

        self.k_pq = Some(k_pq);
        self.k_cl = Some(k_cl);

        Ok(())
    }

    fn shared_secret_bytes(&self) -> Option<&[u8]> {
        // For hybrid KEX, the shared secret is a combination of ML-KEM and X25519.
        // The actual combined secret is computed during compute_keys.
        // We return the X25519 portion as that's what's directly available.
        // Users needing the full hybrid secret should use compute_keys.
        self.k_cl.as_ref().map(|k| k.as_slice())
    }

    fn compute_exchange_hash(
        &self,
        key: &[u8],
        exchange: &Exchange,
        buffer: &mut CryptoVec,
    ) -> Result<Vec<u8>, Error> {
        buffer.clear();
        exchange.client_id.encode(buffer)?;
        exchange.server_id.encode(buffer)?;
        exchange.client_kex_init.encode(buffer)?;
        exchange.server_kex_init.encode(buffer)?;

        buffer.extend(key);

        exchange.client_ephemeral.encode(buffer)?;
        exchange.server_ephemeral.encode(buffer)?;

        self.combined_secret()?[..].encode(buffer)?;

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
    ) -> Result<super::cipher::CipherPair, Error> {
        let shared_secret = SharedSecret::from_string(&self.combined_secret()?[..])?;

        compute_keys::<Sha256>(
            Some(&shared_secret),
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
mod tests;
