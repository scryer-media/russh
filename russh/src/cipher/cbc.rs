//! `aes*-cbc` and `3des-cbc`. Each packet is encrypted with the last
//! ciphertext block of the previous one as its IV, as RFC 4253 section 6.3
//! requires.

use aws_lc_rs::cipher::{
    Algorithm, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
    UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;

use super::block::{Decrypt, Encrypt};
use crate::Error;

const MAX_BLOCK_LEN: usize = 16;

/// The IV, sized to the cipher's block: 16 bytes for AES, 8 for 3DES.
#[derive(Clone, Copy)]
struct Iv {
    bytes: [u8; MAX_BLOCK_LEN],
    len: usize,
}

impl Iv {
    fn new(iv: &[u8], block_len: usize) -> Result<Self, Error> {
        if iv.len() != block_len || block_len > MAX_BLOCK_LEN {
            return Err(Error::Kex);
        }
        let mut bytes = [0u8; MAX_BLOCK_LEN];
        #[allow(clippy::indexing_slicing)] // length checked
        bytes[..block_len].copy_from_slice(iv);
        Ok(Self {
            bytes,
            len: block_len,
        })
    }

    /// The last block of `ciphertext`, which chains into the next packet.
    fn last_block_of(&self, ciphertext: &[u8]) -> Result<Self, Error> {
        let start = ciphertext
            .len()
            .checked_sub(self.len)
            .ok_or(Error::Inconsistent)?;
        #[allow(clippy::indexing_slicing)] // start + len == ciphertext.len()
        Self::new(&ciphertext[start..], self.len)
    }

    fn encryption_context(&self) -> Result<EncryptionContext, Error> {
        #[allow(clippy::indexing_slicing)] // len <= MAX_BLOCK_LEN
        let iv = &self.bytes[..self.len];
        if let Ok(iv) = <[u8; 16]>::try_from(iv) {
            return Ok(EncryptionContext::Iv128(FixedLength::from(iv)));
        }
        // 3DES's 8-byte block; AWS-LC only has the context with `legacy-des`.
        #[cfg(feature = "des")]
        if let Ok(iv) = <[u8; 8]>::try_from(iv) {
            return Ok(EncryptionContext::Iv64(FixedLength::from(iv)));
        }
        Err(Error::Inconsistent)
    }

    fn decryption_context(&self) -> Result<DecryptionContext, Error> {
        #[allow(clippy::indexing_slicing)] // len <= MAX_BLOCK_LEN
        let iv = &self.bytes[..self.len];
        if let Ok(iv) = <[u8; 16]>::try_from(iv) {
            return Ok(DecryptionContext::Iv128(FixedLength::from(iv)));
        }
        // 3DES's 8-byte block; AWS-LC only has the context with `legacy-des`.
        #[cfg(feature = "des")]
        if let Ok(iv) = <[u8; 8]>::try_from(iv) {
            return Ok(DecryptionContext::Iv64(FixedLength::from(iv)));
        }
        Err(Error::Inconsistent)
    }
}

pub(crate) struct CbcEncryptor {
    key: EncryptingKey,
    iv: Iv,
}

impl CbcEncryptor {
    pub(crate) fn new(algorithm: &'static Algorithm, key: &[u8], iv: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            // Rejects degenerate 3DES keys as well as wrong lengths.
            key: UnboundCipherKey::new(algorithm, key)
                .and_then(EncryptingKey::cbc)
                .map_err(|_| Error::Kex)?,
            iv: Iv::new(iv, algorithm.block_len())?,
        })
    }
}

impl Encrypt for CbcEncryptor {
    fn encrypt(&mut self, data: &mut [u8]) -> Result<(), Error> {
        if data.is_empty() {
            return Ok(());
        }
        // Fails unless `data` is a whole number of blocks.
        self.key
            .less_safe_encrypt(data, self.iv.encryption_context()?)
            .map_err(|_| Error::Inconsistent)?;
        self.iv = self.iv.last_block_of(data)?;
        Ok(())
    }
}

pub(crate) struct CbcDecryptor {
    key: DecryptingKey,
    iv: Iv,
}

impl CbcDecryptor {
    pub(crate) fn new(algorithm: &'static Algorithm, key: &[u8], iv: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            key: UnboundCipherKey::new(algorithm, key)
                .and_then(DecryptingKey::cbc)
                .map_err(|_| Error::Kex)?,
            iv: Iv::new(iv, algorithm.block_len())?,
        })
    }

    fn decrypt_with(&self, iv: Iv, data: &mut [u8]) -> Result<(), Error> {
        // Fails unless `data` is a whole number of blocks.
        self.key
            .decrypt(data, iv.decryption_context()?)
            .map(|_| ())
            .map_err(|_| Error::DecryptionError)
    }
}

impl Decrypt for CbcDecryptor {
    fn decrypt(&mut self, data: &mut [u8]) -> Result<(), Error> {
        if data.is_empty() {
            return Ok(());
        }
        let next_iv = self.iv.last_block_of(data)?;
        self.decrypt_with(self.iv, data)?;
        self.iv = next_iv;
        Ok(())
    }

    fn decrypt_packet_length_block(&self, first_block: &mut [u8; 16]) -> Result<(), Error> {
        self.decrypt_with(self.iv, first_block)
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::cipher::AES_128;
    #[cfg(feature = "des")]
    #[allow(deprecated)]
    use aws_lc_rs::cipher::DES_EDE3_FOR_LEGACY_USE_ONLY;

    use super::*;

    // NIST SP 800-38A, F.2.1 and F.2.2 (CBC-AES128).
    const KEY: [u8; 16] = hex_literal::hex!("2b7e151628aed2a6abf7158809cf4f3c");
    const IV: [u8; 16] = hex_literal::hex!("000102030405060708090a0b0c0d0e0f");
    const PLAINTEXT: [u8; 64] = hex_literal::hex!(
        "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710"
    );
    const CIPHERTEXT: [u8; 64] = hex_literal::hex!(
        "7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516 3ff1caa1681fac09120eca307586e1a7"
    );

    /// Two packets of two blocks each chain into the same ciphertext as one
    /// four-block message.
    #[test]
    fn aes128_cbc_chains_across_packets() {
        let mut encryptor = CbcEncryptor::new(&AES_128, &KEY, &IV).unwrap();
        let mut data = PLAINTEXT;
        let (first, second) = data.split_at_mut(32);
        encryptor.encrypt(first).unwrap();
        encryptor.encrypt(second).unwrap();
        assert_eq!(data, CIPHERTEXT);

        let mut decryptor = CbcDecryptor::new(&AES_128, &KEY, &IV).unwrap();
        let (first, second) = data.split_at_mut(32);
        decryptor.decrypt(first).unwrap();
        decryptor.decrypt(second).unwrap();
        assert_eq!(data, PLAINTEXT);
    }

    #[test]
    fn packet_length_probe_does_not_advance_cbc_decryptor_state() {
        let mut decryptor = CbcDecryptor::new(&AES_128, &KEY, &IV).unwrap();
        let mut probed = [0u8; 16];
        probed.copy_from_slice(&CIPHERTEXT[..16]);
        decryptor.decrypt_packet_length_block(&mut probed).unwrap();
        assert_eq!(probed[..], PLAINTEXT[..16]);

        let mut data = CIPHERTEXT;
        decryptor.decrypt(&mut data).unwrap();
        assert_eq!(data, PLAINTEXT);
    }

    #[test]
    fn partial_blocks_are_refused() {
        let mut encryptor = CbcEncryptor::new(&AES_128, &KEY, &IV).unwrap();
        assert!(encryptor.encrypt(&mut [0u8; 17]).is_err());
        let mut decryptor = CbcDecryptor::new(&AES_128, &KEY, &IV).unwrap();
        assert!(decryptor.decrypt(&mut [0u8; 15]).is_err());
    }

    #[test]
    fn wrong_key_or_iv_length_is_refused() {
        assert!(CbcEncryptor::new(&AES_128, &KEY[..15], &IV).is_err());
        assert!(CbcDecryptor::new(&AES_128, &KEY, &IV[..8]).is_err());
    }

    #[cfg(feature = "des")]
    const DES_KEY: [u8; 24] = hex_literal::hex!(
        "0123456789abcdef 23456789abcdef01 456789abcdef0123"
    );

    #[cfg(feature = "des")]
    #[allow(deprecated)]
    #[test]
    fn packet_length_probe_respects_3des_block_size() {
        let plaintext = *b"0123456789ABCDEF";
        let iv = hex_literal::hex!("05060708090a0b0c");

        let mut encryptor = CbcEncryptor::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, &DES_KEY, &iv).unwrap();
        let mut ciphertext = plaintext;
        encryptor.encrypt(&mut ciphertext).unwrap();
        assert_ne!(ciphertext, plaintext);

        let mut decryptor =
            CbcDecryptor::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, &DES_KEY, &iv).unwrap();
        let mut probed = ciphertext;
        decryptor.decrypt_packet_length_block(&mut probed).unwrap();
        assert_eq!(probed, plaintext);
        decryptor.decrypt(&mut ciphertext).unwrap();
        assert_eq!(ciphertext, plaintext);
    }

    /// AWS-LC refuses 3DES keys whose three DES keys are not distinct.
    #[cfg(feature = "des")]
    #[allow(deprecated)]
    #[test]
    fn degenerate_3des_keys_are_refused() {
        let mut key = DES_KEY;
        key.copy_within(..8, 16);
        let iv = [0u8; 8];
        assert!(CbcEncryptor::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, &key, &iv).is_err());
        assert!(CbcDecryptor::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, &key, &iv).is_err());
    }
}
