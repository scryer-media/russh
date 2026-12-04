use aws_lc_rs::cipher::{AES_128, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use ssh_key::PrivateKey;
use zeroize::Zeroizing;

use super::Encryption;
use crate::keys::Error;

/// Decode a secret key in the PKCS#5 format, possibly deciphering it
/// using the supplied password.
pub fn decode_pkcs5(
    secret: &[u8],
    password: Option<&str>,
    enc: Encryption,
) -> Result<PrivateKey, Error> {
    let Some(pass) = password else {
        return Err(Error::KeyIsEncrypted);
    };
    let sec = match enc {
        Encryption::Aes128Cbc(ref iv) => {
            // OpenSSL's EVP_BytesToKey with MD5, one round: the key is
            // MD5(password || first 8 bytes of the IV).
            let mut c = md5::Context::new();
            c.consume(pass.as_bytes());
            c.consume(iv.get(..8).ok_or(Error::CouldNotReadKey)?);
            let key = Zeroizing::new(c.finalize().0);

            let key = UnboundCipherKey::new(&AES_128, &key[..])
                .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
                .map_err(|_| Error::InvalidParameters)?;
            let mut dec = Zeroizing::new(secret.to_vec());
            let len = key
                .decrypt(&mut dec, DecryptionContext::Iv128(FixedLength::from(*iv)))
                .map_err(|_| Error::KeyIsCorrupt)?
                .len();
            dec.truncate(len);
            dec
        }
        Encryption::Aes256Cbc(_) => return Err(Error::InvalidParameters),
    };
    super::decode_rsa_pkcs1_der(&sec).map(Into::into)
}
