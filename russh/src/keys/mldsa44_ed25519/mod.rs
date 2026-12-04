//! `ssh-mldsa44-ed25519` keys and signatures.
//!
//! This is the ML-DSA-44 + Ed25519 composite signature algorithm that OpenSSH
//! ships (OpenSSH 10.6 offers it by default), specified for SSH by
//! draft-ietf-sshm-composite-sigs on top of the `COMPSIG-MLDSA44-Ed25519-SHA512`
//! scheme of draft-ietf-lamps-pq-composite-sigs.
//!
//! Wire formats:
//!
//! - public key blob: `string "ssh-mldsa44-ed25519"`, `string pk`, where `pk`
//!   is the 1312-byte ML-DSA-44 public key followed by the 32-byte Ed25519
//!   public key;
//! - signature blob: `string "ssh-mldsa44-ed25519"`, `string sig`, where `sig`
//!   is the 2420-byte ML-DSA-44 signature followed by the 64-byte Ed25519
//!   signature;
//! - private key (inside an `openssh-key-v1` file): `string pk`, `string sk`,
//!   where `sk` is the 32-byte ML-DSA-44 seed followed by the 32-byte Ed25519
//!   seed.
//!
//! Both component signatures are computed over the message representative
//! `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)`, with an empty `ctx`
//! in SSH; ML-DSA-44 signs `M'` with `Label` as its FIPS 204 context string.
//! A signature is valid only if both components verify.
//!
//! The `ssh-key` crate cannot represent this algorithm (its name for unknown
//! algorithms must contain `@`), so these are standalone types.

use std::fmt;

use aws_lc_rs::signature::{KeyPair as _, ML_DSA_44_SIGNING, PqdsaKeyPair};
use data_encoding::{BASE64, BASE64_MIME, BASE64_NOPAD};
use ed25519_dalek::Signer as _;
use rand_core::Rng as _;
use sha2::{Digest, Sha256, Sha512};
use ssh_encoding::{Decode, Encode};
use ssh_key::{Cipher, Kdf, KdfAlg};
use zeroize::Zeroizing;

mod ffi;
#[cfg(test)]
mod tests;

/// The SSH public key and signature algorithm name.
pub const ALGORITHM_NAME: &str = "ssh-mldsa44-ed25519";

/// Length of the ML-DSA-44 public key component.
pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
/// Length of the Ed25519 public key component.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of the composite public key.
pub const PUBLIC_KEY_LEN: usize = MLDSA44_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN;
/// Length of each component seed.
pub const SEED_LEN: usize = 32;
/// Length of the composite private key (ML-DSA-44 seed, then Ed25519 seed).
pub const PRIVATE_KEY_LEN: usize = 2 * SEED_LEN;
/// Length of the ML-DSA-44 signature component.
pub const MLDSA44_SIGNATURE_LEN: usize = 2420;
/// Length of the Ed25519 signature component.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Length of the composite signature.
pub const SIGNATURE_LEN: usize = MLDSA44_SIGNATURE_LEN + ED25519_SIGNATURE_LEN;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

const AUTH_MAGIC: &[u8] = b"openssh-key-v1\0";
const PEM_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_END: &str = "-----END OPENSSH PRIVATE KEY-----";
/// An OpenSSH private key file of this type is about 4 KiB.
const MAX_PRIVATE_KEY_FILE_LEN: usize = 64 * 1024;
/// A public key line is about 1.9 KiB plus its comment.
const MAX_PUBLIC_KEY_LINE_LEN: usize = 16 * 1024;
/// Largest cipher block size used by OpenSSH private key encryption.
const MAX_BLOCK_SIZE: usize = 16;

/// Errors from parsing, signing and verifying `ssh-mldsa44-ed25519` material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The key or signature names another algorithm.
    #[error("not an ssh-mldsa44-ed25519 key or signature")]
    WrongAlgorithm,
    /// A length, field or trailing byte does not match the format.
    #[error("malformed ssh-mldsa44-ed25519 encoding")]
    Malformed,
    /// The signature does not verify.
    #[error("ssh-mldsa44-ed25519 signature verification failed")]
    BadSignature,
    /// The private key is encrypted and no passphrase was given.
    #[error("the private key is encrypted")]
    Encrypted,
    /// The passphrase is wrong or the encrypted private key is corrupt.
    #[error("wrong passphrase or corrupt private key")]
    Decrypt,
    /// The private key does not produce the public key stored with it.
    #[error("the private key does not match its public key")]
    KeyMismatch,
    /// The cryptographic backend failed.
    #[error("cryptographic operation failed")]
    Crypto,
    /// Private key file encryption failed.
    #[error(transparent)]
    SshKey(#[from] ssh_key::Error),
}

fn take<'a>(reader: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    let (head, tail) = reader.split_at_checked(len).ok_or(Error::Malformed)?;
    *reader = tail;
    Ok(head)
}

fn read_u32(reader: &mut &[u8]) -> Result<u32, Error> {
    let bytes: [u8; 4] = take(reader, 4)?.try_into().map_err(|_| Error::Malformed)?;
    Ok(u32::from_be_bytes(bytes))
}

/// Reads an SSH `string`. The length is bounded by the input itself.
fn read_string<'a>(reader: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let len = usize::try_from(read_u32(reader)?).map_err(|_| Error::Malformed)?;
    take(reader, len)
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)`.
fn message_representative(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::Malformed)?;
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&Sha512::digest(message));
    Ok(out)
}

fn split_seeds(seeds: &[u8; PRIVATE_KEY_LEN]) -> Result<(&[u8], Zeroizing<[u8; SEED_LEN]>), Error> {
    let (mldsa_seed, ed25519_seed) = seeds.split_at(SEED_LEN);
    let mut ed = Zeroizing::new([0u8; SEED_LEN]);
    ed.copy_from_slice(ed25519_seed);
    Ok((mldsa_seed, ed))
}

/// The raw composite signature over `message` with composite context `ctx`.
fn composite_sign(
    seeds: &[u8; PRIVATE_KEY_LEN],
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    let m_prime = message_representative(message, ctx)?;
    let (mldsa_seed, ed25519_seed) = split_seeds(seeds)?;
    let mut signature = ffi::mldsa44_sign(mldsa_seed, &m_prime, LABEL)?;
    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed25519_seed);
    signature.extend_from_slice(&ed25519.sign(&m_prime).to_bytes());
    if signature.len() != SIGNATURE_LEN {
        return Err(Error::Crypto);
    }
    Ok(signature)
}

/// Verifies a raw composite signature. Both components must verify.
fn composite_verify(
    public_key: &PublicKey,
    message: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if signature.len() != SIGNATURE_LEN {
        return Err(Error::Malformed);
    }
    let (mldsa_signature, ed25519_signature) = signature.split_at(MLDSA44_SIGNATURE_LEN);
    let m_prime = message_representative(message, ctx)?;
    ffi::mldsa44_verify(public_key.mldsa44(), &m_prime, LABEL, mldsa_signature)?;
    let ed25519_signature: &[u8; ED25519_SIGNATURE_LEN] =
        ed25519_signature.try_into().map_err(|_| Error::Malformed)?;
    public_key
        .ed25519()?
        .verify_strict(
            &m_prime,
            &ed25519_dalek::Signature::from_bytes(ed25519_signature),
        )
        .map_err(|_| Error::BadSignature)
}

/// Extracts the raw composite signature from an SSH signature blob.
fn decode_signature_blob(blob: &[u8]) -> Result<&[u8], Error> {
    let mut reader = blob;
    if read_string(&mut reader)? != ALGORITHM_NAME.as_bytes() {
        return Err(Error::WrongAlgorithm);
    }
    let signature = read_string(&mut reader)?;
    if !reader.is_empty() || signature.len() != SIGNATURE_LEN {
        return Err(Error::Malformed);
    }
    Ok(signature)
}

fn encode_signature_blob(signature: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(4 + ALGORITHM_NAME.len() + 4 + SIGNATURE_LEN);
    put_string(&mut out, ALGORITHM_NAME.as_bytes())?;
    put_string(&mut out, signature)?;
    Ok(out)
}

/// An `ssh-mldsa44-ed25519` public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Box<[u8; PUBLIC_KEY_LEN]>);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&self.fingerprint_sha256())
            .finish()
    }
}

impl PublicKey {
    /// From the raw composite key: the ML-DSA-44 key, then the Ed25519 key.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, Error> {
        let raw: [u8; PUBLIC_KEY_LEN] = raw.try_into().map_err(|_| Error::Malformed)?;
        let key = Self(Box::new(raw));
        key.ed25519().map_err(|_| Error::Malformed)?;
        Ok(key)
    }

    /// The raw composite key.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn mldsa44(&self) -> &[u8] {
        self.0.split_at(MLDSA44_PUBLIC_KEY_LEN).0
    }

    fn ed25519(&self) -> Result<ed25519_dalek::VerifyingKey, Error> {
        let bytes: &[u8; ED25519_PUBLIC_KEY_LEN] = self
            .0
            .split_at(MLDSA44_PUBLIC_KEY_LEN)
            .1
            .try_into()
            .map_err(|_| Error::Malformed)?;
        ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| Error::Malformed)
    }

    /// Parses an SSH public key blob (`string name`, `string key`).
    pub fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let mut reader = blob;
        if read_string(&mut reader)? != ALGORITHM_NAME.as_bytes() {
            return Err(Error::WrongAlgorithm);
        }
        let key = read_string(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::Malformed);
        }
        Self::from_bytes(key)
    }

    /// The SSH public key blob, as sent on the wire and hashed for fingerprints.
    pub fn to_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + ALGORITHM_NAME.len() + 4 + PUBLIC_KEY_LEN);
        out.extend_from_slice(&(ALGORITHM_NAME.len() as u32).to_be_bytes());
        out.extend_from_slice(ALGORITHM_NAME.as_bytes());
        out.extend_from_slice(&(PUBLIC_KEY_LEN as u32).to_be_bytes());
        out.extend_from_slice(self.as_bytes());
        out
    }

    /// The OpenSSH `SHA256:<base64>` fingerprint, as `ssh-keygen -l` prints it.
    pub fn fingerprint_sha256(&self) -> String {
        format!(
            "SHA256:{}",
            BASE64_NOPAD.encode(&Sha256::digest(self.to_blob()))
        )
    }

    /// Parses an `authorized_keys`/`.pub` style line: `ssh-mldsa44-ed25519 <base64> [comment]`.
    pub fn from_openssh(line: &str) -> Result<Self, Error> {
        if line.len() > MAX_PUBLIC_KEY_LINE_LEN {
            return Err(Error::Malformed);
        }
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some(ALGORITHM_NAME) {
            return Err(Error::WrongAlgorithm);
        }
        let blob = BASE64
            .decode(fields.next().ok_or(Error::Malformed)?.as_bytes())
            .map_err(|_| Error::Malformed)?;
        Self::from_blob(&blob)
    }

    /// The `.pub` file line, with `comment` appended when it is not empty.
    pub fn to_openssh(&self, comment: &str) -> String {
        let mut line = format!("{ALGORITHM_NAME} {}", BASE64.encode(&self.to_blob()));
        if !comment.is_empty() {
            line.push(' ');
            line.push_str(comment);
        }
        line
    }

    /// Verifies an SSH signature blob over `message`.
    pub fn verify(&self, message: &[u8], signature_blob: &[u8]) -> Result<(), Error> {
        composite_verify(self, message, b"", decode_signature_blob(signature_blob)?)
    }
}

/// An `ssh-mldsa44-ed25519` private key. The seeds are zeroed on drop.
#[derive(Clone)]
pub struct PrivateKey {
    seeds: Zeroizing<[u8; PRIVATE_KEY_LEN]>,
    public: PublicKey,
    comment: String,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// Generates a new key from the system random number generator.
    pub fn generate() -> Result<Self, Error> {
        let mut seeds = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        crate::keys::key::safe_rng().fill_bytes(seeds.as_mut_slice());
        Self::from_private_bytes(seeds.as_slice())
    }

    /// From the raw composite private key: the ML-DSA-44 seed, then the
    /// Ed25519 seed.
    pub fn from_private_bytes(raw: &[u8]) -> Result<Self, Error> {
        let mut seeds = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        if raw.len() != PRIVATE_KEY_LEN {
            return Err(Error::Malformed);
        }
        seeds.copy_from_slice(raw);
        let public = derive_public_key(&seeds)?;
        Ok(Self {
            seeds,
            public,
            comment: String::new(),
        })
    }

    /// The public half.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The comment stored in the key file.
    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// Sets the comment written to the key file.
    pub fn set_comment(&mut self, comment: impl Into<String>) {
        self.comment = comment.into();
    }

    /// Signs `message` and returns the SSH signature blob.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        encode_signature_blob(&composite_sign(&self.seeds, message, b"")?)
    }

    /// Parses an `-----BEGIN OPENSSH PRIVATE KEY-----` file. `passphrase` is
    /// required when the key is encrypted and ignored otherwise.
    pub fn from_openssh(pem: &str, passphrase: Option<&[u8]>) -> Result<Self, Error> {
        if pem.len() > MAX_PRIVATE_KEY_FILE_LEN {
            return Err(Error::Malformed);
        }
        let body = pem
            .trim()
            .strip_prefix(PEM_BEGIN)
            .and_then(|rest| rest.strip_suffix(PEM_END))
            .ok_or(Error::Malformed)?;
        let decoded = Zeroizing::new(
            BASE64_MIME
                .decode(body.trim().as_bytes())
                .map_err(|_| Error::Malformed)?,
        );
        Self::from_openssh_bytes(&decoded, passphrase)
    }

    fn from_openssh_bytes(data: &[u8], passphrase: Option<&[u8]>) -> Result<Self, Error> {
        let mut reader = data;
        if take(&mut reader, AUTH_MAGIC.len())? != AUTH_MAGIC {
            return Err(Error::Malformed);
        }
        let cipher = Cipher::decode(&mut reader).map_err(|_| Error::Malformed)?;
        let kdf = Kdf::decode(&mut reader).map_err(|_| Error::Malformed)?;
        if read_u32(&mut reader)? != 1 {
            return Err(Error::Malformed);
        }
        let outer_public = PublicKey::from_blob(read_string(&mut reader)?)?;
        let section = read_string(&mut reader)?;
        let tag = if cipher.has_tag() {
            Some(
                ssh_key::cipher::Tag::try_from(take(&mut reader, 16)?)
                    .map_err(|_| Error::Malformed)?,
            )
        } else {
            None
        };
        if !reader.is_empty() {
            return Err(Error::Malformed);
        }
        if section.len() % cipher.block_size() != 0 {
            return Err(Error::Malformed);
        }

        let mut plaintext = Zeroizing::new(section.to_vec());
        if cipher.is_some() {
            let passphrase = passphrase.ok_or(Error::Encrypted)?;
            let (key, iv) = kdf.derive_key_and_iv(cipher, passphrase)?;
            cipher
                .decrypt(&key, &iv, plaintext.as_mut_slice(), tag)
                .map_err(|_| Error::Decrypt)?;
        } else if kdf.is_some() {
            return Err(Error::Malformed);
        }

        let mut reader = plaintext.as_slice();
        let checkint1 = read_u32(&mut reader)?;
        let checkint2 = read_u32(&mut reader)?;
        if checkint1 != checkint2 {
            return Err(if cipher.is_some() {
                Error::Decrypt
            } else {
                Error::Malformed
            });
        }
        if read_string(&mut reader)? != ALGORITHM_NAME.as_bytes() {
            return Err(Error::WrongAlgorithm);
        }
        let inner_public = PublicKey::from_bytes(read_string(&mut reader)?)?;
        let mut key = Self::from_private_bytes(read_string(&mut reader)?)?;
        if inner_public != outer_public || key.public != outer_public {
            return Err(Error::KeyMismatch);
        }
        key.comment = String::from_utf8(read_string(&mut reader)?.to_vec())
            .map_err(|_| Error::Malformed)?;
        // Padding is 1, 2, 3, ... up to the block size.
        if reader.len() >= MAX_BLOCK_SIZE.max(cipher.block_size()) {
            return Err(Error::Malformed);
        }
        if reader
            .iter()
            .enumerate()
            .any(|(i, b)| usize::from(*b) != i + 1)
        {
            return Err(Error::Malformed);
        }
        Ok(key)
    }

    /// Writes an OpenSSH private key file. With a passphrase, the key is
    /// encrypted with `aes256-ctr` under a bcrypt-derived key, as
    /// `ssh-keygen` does by default.
    pub fn to_openssh(&self, passphrase: Option<&[u8]>) -> Result<Zeroizing<String>, Error> {
        let mut rng = crate::keys::key::safe_rng();
        let (cipher, kdf) = match passphrase {
            Some(_) => (Cipher::Aes256Ctr, Kdf::new(KdfAlg::Bcrypt, &mut rng)?),
            None => (Cipher::None, Kdf::None),
        };

        let checkint = rng.next_u32();
        let mut section = Zeroizing::new(Vec::with_capacity(4096));
        section.extend_from_slice(&checkint.to_be_bytes());
        section.extend_from_slice(&checkint.to_be_bytes());
        put_string(&mut section, ALGORITHM_NAME.as_bytes())?;
        put_string(&mut section, self.public.as_bytes())?;
        put_string(&mut section, self.seeds.as_slice())?;
        put_string(&mut section, self.comment.as_bytes())?;
        let padding = cipher.padding_len(section.len());
        section.extend((1..=padding).map(|i| i as u8));

        let tag = if let Some(passphrase) = passphrase {
            let (key, iv) = kdf.derive_key_and_iv(cipher, passphrase)?;
            cipher
                .encrypt(&key, &iv, section.as_mut_slice())
                .map_err(|_| Error::Crypto)?
        } else {
            None
        };

        let mut out = Zeroizing::new(Vec::with_capacity(section.len() + 2048));
        out.extend_from_slice(AUTH_MAGIC);
        cipher
            .as_str()
            .encode(&mut *out)
            .map_err(|_| Error::Malformed)?;
        kdf.encode(&mut *out).map_err(|_| Error::Malformed)?;
        out.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut out, &self.public.to_blob())?;
        put_string(&mut out, &section)?;
        if let Some(tag) = tag {
            out.extend_from_slice(tag.as_slice());
        }

        let body = Zeroizing::new(BASE64.encode(&out));
        let mut pem = Zeroizing::new(String::with_capacity(body.len() + body.len() / 70 + 80));
        pem.push_str(PEM_BEGIN);
        pem.push('\n');
        for line in body.as_bytes().chunks(70) {
            // base64 output is ASCII
            pem.push_str(std::str::from_utf8(line).map_err(|_| Error::Malformed)?);
            pem.push('\n');
        }
        pem.push_str(PEM_END);
        pem.push('\n');
        Ok(pem)
    }
}

fn derive_public_key(seeds: &[u8; PRIVATE_KEY_LEN]) -> Result<PublicKey, Error> {
    let (mldsa_seed, ed25519_seed) = split_seeds(seeds)?;
    let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, mldsa_seed).map_err(|_| Error::Crypto)?;
    let mut raw = [0u8; PUBLIC_KEY_LEN];
    let (mldsa_part, ed25519_part) = raw.split_at_mut(MLDSA44_PUBLIC_KEY_LEN);
    let mldsa_public = mldsa.public_key().as_ref();
    if mldsa_public.len() != MLDSA44_PUBLIC_KEY_LEN {
        return Err(Error::Crypto);
    }
    mldsa_part.copy_from_slice(mldsa_public);
    ed25519_part.copy_from_slice(
        ed25519_dalek::SigningKey::from_bytes(&ed25519_seed)
            .verifying_key()
            .as_bytes(),
    );
    PublicKey::from_bytes(&raw)
}
