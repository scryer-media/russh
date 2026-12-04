// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

//! Ciphers that are paired with a separate MAC: `aes*-ctr`, and through
//! [`super::cbc`] `aes*-cbc` and `3des-cbc`.

use aws_lc_rs::cipher::{Algorithm, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use zeroize::Zeroize;

use super::super::Error;
use super::PACKET_LENGTH_LEN;
use crate::keys::key::fill_random;
use crate::mac::{Mac, MacAlgorithm};

/// The block chaining mode of an [`SshBlockCipher`].
#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Ctr,
    #[cfg(feature = "aes-cbc")]
    Cbc,
}

/// A cipher algorithm with its key length and mode.
pub struct SshBlockCipher {
    algorithm: &'static Algorithm,
    key_len: usize,
    mode: Mode,
}

impl SshBlockCipher {
    pub(crate) const fn new(algorithm: &'static Algorithm, key_len: usize, mode: Mode) -> Self {
        Self {
            algorithm,
            key_len,
            mode,
        }
    }
}

impl super::Cipher for SshBlockCipher {
    fn key_len(&self) -> usize {
        self.key_len
    }

    fn nonce_len(&self) -> usize {
        self.algorithm.block_len()
    }

    fn needs_mac(&self) -> bool {
        true
    }

    fn make_opening_key(
        &self,
        k: &[u8],
        n: &[u8],
        m: &[u8],
        mac: &dyn MacAlgorithm,
    ) -> Result<Box<dyn super::OpeningKey + Send>, Error> {
        let mac = mac.make_mac(m);
        Ok(match self.mode {
            Mode::Ctr => Box::new(OpeningKey {
                cipher: Ctr::new(self.algorithm, k, n)?,
                mac,
            }),
            #[cfg(feature = "aes-cbc")]
            Mode::Cbc => Box::new(OpeningKey {
                cipher: super::cbc::CbcDecryptor::new(self.algorithm, k, n)?,
                mac,
            }),
        })
    }

    fn make_sealing_key(
        &self,
        k: &[u8],
        n: &[u8],
        m: &[u8],
        mac: &dyn MacAlgorithm,
    ) -> Result<Box<dyn super::SealingKey + Send>, Error> {
        let mac = mac.make_mac(m);
        Ok(match self.mode {
            Mode::Ctr => Box::new(SealingKey {
                cipher: Ctr::new(self.algorithm, k, n)?,
                mac,
            }),
            #[cfg(feature = "aes-cbc")]
            Mode::Cbc => Box::new(SealingKey {
                cipher: super::cbc::CbcEncryptor::new(self.algorithm, k, n)?,
                mac,
            }),
        })
    }
}

/// Encrypts packets in place, carrying the chaining state from one packet to
/// the next.
pub(crate) trait Encrypt {
    fn encrypt(&mut self, data: &mut [u8]) -> Result<(), Error>;
}

/// Decrypts packets in place, carrying the chaining state from one packet to
/// the next.
pub(crate) trait Decrypt {
    fn decrypt(&mut self, data: &mut [u8]) -> Result<(), Error>;

    /// Decrypts the first block of the next packet to read its length,
    /// without advancing the state: the block is decrypted again with the
    /// rest of the packet.
    fn decrypt_packet_length_block(&self, first_block: &mut [u8; 16]) -> Result<(), Error>;
}

/// AES in counter mode, with the 128-bit big-endian counter of RFC 4344
/// section 4 that wraps modulo 2^128.
pub(crate) struct Ctr {
    key: EncryptingKey,
    initial_counter: u128,
    /// Bytes of keystream used so far.
    position: u128,
}

const AES_BLOCK_LEN: usize = 16;

impl Ctr {
    fn new(algorithm: &'static Algorithm, key: &[u8], iv: &[u8]) -> Result<Self, Error> {
        let initial_counter = <[u8; AES_BLOCK_LEN]>::try_from(iv)
            .map(u128::from_be_bytes)
            .map_err(|_| Error::Kex)?;
        let key = UnboundCipherKey::new(algorithm, key)
            .and_then(EncryptingKey::ctr)
            .map_err(|_| Error::Kex)?;
        Ok(Self {
            key,
            initial_counter,
            position: 0,
        })
    }

    /// XORs `data` with the keystream starting at byte `position`, and
    /// returns the position after it.
    fn apply_keystream_at(&self, position: u128, data: &mut [u8]) -> Result<u128, Error> {
        let len = data.len() as u128;
        let block_len = AES_BLOCK_LEN as u128;
        let mut block = position / block_len;
        #[allow(clippy::cast_possible_truncation)] // less than a block
        let offset = (position % block_len) as usize;
        let mut rest = data;

        if offset != 0 {
            // Finish the partly used keystream block.
            let mut keystream = [0u8; AES_BLOCK_LEN];
            self.encrypt_at(block, &mut keystream)?;
            let used = rest.len().min(AES_BLOCK_LEN - offset);
            let (head, tail) = rest.split_at_mut(used);
            for (byte, k) in head.iter_mut().zip(keystream.iter().skip(offset)) {
                *byte ^= k;
            }
            keystream.zeroize();
            block = block.wrapping_add(1);
            rest = tail;
        }
        if !rest.is_empty() {
            self.encrypt_at(block, rest)?;
        }
        Ok(position.wrapping_add(len))
    }

    fn encrypt_at(&self, block: u128, data: &mut [u8]) -> Result<(), Error> {
        let counter = self.initial_counter.wrapping_add(block);
        self.key
            .less_safe_encrypt(
                data,
                EncryptionContext::Iv128(FixedLength::from(counter.to_be_bytes())),
            )
            .map(|_| ())
            .map_err(|_| Error::Inconsistent)
    }
}

impl Encrypt for Ctr {
    fn encrypt(&mut self, data: &mut [u8]) -> Result<(), Error> {
        self.position = self.apply_keystream_at(self.position, data)?;
        Ok(())
    }
}

impl Decrypt for Ctr {
    fn decrypt(&mut self, data: &mut [u8]) -> Result<(), Error> {
        self.position = self.apply_keystream_at(self.position, data)?;
        Ok(())
    }

    fn decrypt_packet_length_block(&self, first_block: &mut [u8; 16]) -> Result<(), Error> {
        self.apply_keystream_at(self.position, first_block)
            .map(|_| ())
    }
}

pub struct OpeningKey<C: Decrypt> {
    pub(crate) cipher: C,
    pub(crate) mac: Box<dyn Mac + Send>,
}

pub struct SealingKey<C: Encrypt> {
    pub(crate) cipher: C,
    pub(crate) mac: Box<dyn Mac + Send>,
}

impl<C: Decrypt> super::OpeningKey for OpeningKey<C> {
    fn packet_length_to_read_for_block_length(&self) -> usize {
        16
    }

    fn decrypt_packet_length(
        &self,
        _sequence_number: u32,
        encrypted_packet_length: &[u8],
    ) -> Result<[u8; 4], Error> {
        let mut first_block = encrypted_packet_length
            .get(..16)
            .and_then(|block| <[u8; 16]>::try_from(block).ok())
            .ok_or(Error::Inconsistent)?;
        if !self.mac.is_etm() {
            self.cipher.decrypt_packet_length_block(&mut first_block)?;
        }
        let mut length = [0u8; PACKET_LENGTH_LEN];
        #[allow(clippy::indexing_slicing)] // 4 of 16 bytes
        length.copy_from_slice(&first_block[..PACKET_LENGTH_LEN]);
        Ok(length)
    }

    fn tag_len(&self) -> usize {
        self.mac.mac_len()
    }

    fn open<'a>(
        &mut self,
        sequence_number: u32,
        ciphertext_and_tag: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let ciphertext_len = ciphertext_and_tag
            .len()
            .checked_sub(self.tag_len())
            .ok_or(Error::PacketAuth)?;
        let (ciphertext_in_plaintext_out, tag) = ciphertext_and_tag.split_at_mut(ciphertext_len);
        if self.mac.is_etm() {
            if !self
                .mac
                .verify(sequence_number, ciphertext_in_plaintext_out, tag)
            {
                return Err(Error::PacketAuth);
            }
            let encrypted = ciphertext_in_plaintext_out
                .get_mut(PACKET_LENGTH_LEN..)
                .ok_or(Error::PacketAuth)?;
            self.cipher
                .decrypt(encrypted)
                .map_err(|_| Error::DecryptionError)?;
        } else {
            self.cipher
                .decrypt(ciphertext_in_plaintext_out)
                .map_err(|_| Error::DecryptionError)?;

            if !self
                .mac
                .verify(sequence_number, ciphertext_in_plaintext_out, tag)
            {
                return Err(Error::PacketAuth);
            }
        }

        #[allow(clippy::indexing_slicing)]
        Ok(&ciphertext_in_plaintext_out[PACKET_LENGTH_LEN..])
    }
}

impl<C: Encrypt> super::SealingKey for SealingKey<C> {
    fn padding_length(&self, payload: &[u8]) -> usize {
        let block_size = 16;

        let pll = if self.mac.is_etm() {
            0
        } else {
            PACKET_LENGTH_LEN
        };

        let extra_len = PACKET_LENGTH_LEN + super::PADDING_LENGTH_LEN + self.mac.mac_len();

        let padding_len = if payload.len() + extra_len <= super::MINIMUM_PACKET_LEN {
            super::MINIMUM_PACKET_LEN - payload.len() - super::PADDING_LENGTH_LEN - pll
        } else {
            block_size - ((pll + super::PADDING_LENGTH_LEN + payload.len()) % block_size)
        };
        if padding_len < PACKET_LENGTH_LEN {
            padding_len + block_size
        } else {
            padding_len
        }
    }

    fn fill_padding(&self, padding_out: &mut [u8]) {
        fill_random(padding_out);
    }

    fn tag_len(&self) -> usize {
        self.mac.mac_len()
    }

    fn seal(
        &mut self,
        sequence_number: u32,
        plaintext_in_ciphertext_out: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), Error> {
        if self.mac.is_etm() {
            let encrypted = plaintext_in_ciphertext_out
                .get_mut(PACKET_LENGTH_LEN..)
                .ok_or(Error::Inconsistent)?;
            self.cipher.encrypt(encrypted)?;
            self.mac
                .compute(sequence_number, plaintext_in_ciphertext_out, tag_out);
        } else {
            self.mac
                .compute(sequence_number, plaintext_in_ciphertext_out, tag_out);
            self.cipher.encrypt(plaintext_in_ciphertext_out)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::cipher::AES_128;
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::sshbuffer::SSHBuffer;

    // NIST SP 800-38A, F.5.1 (CTR-AES128).
    const KEY: [u8; 16] = hex_literal::hex!("2b7e151628aed2a6abf7158809cf4f3c");
    const COUNTER: [u8; 16] = hex_literal::hex!("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    const PLAINTEXT: [u8; 64] = hex_literal::hex!(
        "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710"
    );
    const CIPHERTEXT: [u8; 64] = hex_literal::hex!(
        "874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab 1e031dda2fbe03d1792170a0f3009cee"
    );

    /// The keystream continues across calls of any length, including ones
    /// that end inside a block.
    #[test]
    fn aes128_ctr_matches_nist_vector_in_uneven_pieces() {
        let mut ctr = Ctr::new(&AES_128, &KEY, &COUNTER).unwrap();
        let mut data = PLAINTEXT;
        let mut rest = &mut data[..];
        for len in [5, 16, 20, 23] {
            let (piece, tail) = rest.split_at_mut(len);
            ctr.encrypt(piece).unwrap();
            rest = tail;
        }
        assert!(rest.is_empty());
        assert_eq!(data, CIPHERTEXT);

        let mut ctr = Ctr::new(&AES_128, &KEY, &COUNTER).unwrap();
        ctr.decrypt(&mut data).unwrap();
        assert_eq!(data, PLAINTEXT);
    }

    /// The counter is one 128-bit big-endian integer that wraps to zero.
    #[test]
    fn counter_wraps_modulo_2_128() {
        let mut wrapping = Ctr::new(&AES_128, &KEY, &[0xff; 16]).unwrap();
        let mut keystream = [0u8; 32];
        wrapping.encrypt(&mut keystream).unwrap();

        let mut from_zero = Ctr::new(&AES_128, &KEY, &[0; 16]).unwrap();
        let mut expected = [0u8; 16];
        from_zero.encrypt(&mut expected).unwrap();
        assert_eq!(keystream[16..], expected);
    }

    #[test]
    fn stream_cipher_probe_does_not_advance_cipher_state() {
        let mut ctr = Ctr::new(&AES_128, &KEY, &COUNTER).unwrap();
        let mut probed = [0u8; 16];
        probed.copy_from_slice(&CIPHERTEXT[..16]);
        ctr.decrypt_packet_length_block(&mut probed).unwrap();
        assert_eq!(probed[..], PLAINTEXT[..16]);

        let mut data = CIPHERTEXT;
        ctr.decrypt(&mut data).unwrap();
        assert_eq!(data, PLAINTEXT);
    }

    #[test]
    fn wrong_key_or_counter_length_is_refused() {
        assert!(Ctr::new(&AES_128, &KEY[..15], &COUNTER).is_err());
        assert!(Ctr::new(&AES_128, &KEY, &COUNTER[..15]).is_err());
    }

    #[test]
    fn decrypt_packet_length_uses_independent_cipher_state() -> std::io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let mut opening = OpeningKey {
            cipher: OwnedStateCipher,
            mac: crate::mac::_NONE.make_mac(&[]),
        };
        let mut buffer = SSHBuffer::new();
        let bytes_read = runtime
            .block_on(async {
                let (mut writer, mut reader) = tokio::io::duplex(64);
                writer.write_all(&[0; 17]).await?;
                drop(writer);
                crate::cipher::read(&mut reader, &mut buffer, &mut opening).await
            })
            .map_err(std::io::Error::other)?;

        assert_eq!(bytes_read, 16);
        Ok(())
    }

    /// Reports a packet length of 12 when probed and 13 once the packet is
    /// decrypted, so a read that used the decrypted value would ask for one
    /// byte more than the stream holds.
    struct OwnedStateCipher;

    impl Decrypt for OwnedStateCipher {
        fn decrypt(&mut self, data: &mut [u8]) -> Result<(), Error> {
            if let Some(prefix) = data.get_mut(..4) {
                prefix.copy_from_slice(&[0, 0, 0, 13]);
            }
            Ok(())
        }

        fn decrypt_packet_length_block(&self, first_block: &mut [u8; 16]) -> Result<(), Error> {
            if let Some(prefix) = first_block.get_mut(..4) {
                prefix.copy_from_slice(&[0, 0, 0, 12]);
            }
            Ok(())
        }
    }
}
