//! ML-DSA-44 with a FIPS 204 context string, through AWS-LC.
//!
//! aws-lc-rs signs and verifies ML-DSA only with an empty context string; the
//! composite scheme needs its label as the context, so this calls the same
//! AWS-LC build that aws-lc-rs links.

use alloc::{vec, vec::Vec};
use core::ptr;

use aws_lc_sys as sys;

use super::{MLDSA44_SIGNATURE_SIZE, SEED_SIZE};
use crate::{Error, Result};

struct Pkey(*mut sys::EVP_PKEY);

impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an EVP_PKEY constructor and is freed once.
        unsafe { sys::EVP_PKEY_free(self.0) }
    }
}

struct MdCtx(*mut sys::EVP_MD_CTX);

impl Drop for MdCtx {
    fn drop(&mut self) {
        // SAFETY: the pointer came from EVP_MD_CTX_new and is freed once. This
        // also frees the EVP_PKEY_CTX the DigestSign/DigestVerify init created.
        unsafe { sys::EVP_MD_CTX_free(self.0) }
    }
}

fn new_md_ctx() -> Result<MdCtx> {
    // SAFETY: no arguments; a null result is handled.
    let ctx = unsafe { sys::EVP_MD_CTX_new() };
    if ctx.is_null() {
        return Err(Error::Crypto);
    }
    Ok(MdCtx(ctx))
}

fn clear_errors() {
    // SAFETY: clears this thread's AWS-LC error queue.
    unsafe { sys::ERR_clear_error() }
}

/// Signs `message` with the ML-DSA-44 key expanded from `seed`
/// (FIPS 204 `ML-DSA.KeyGen_internal`), using `context` as the context string.
pub(super) fn mldsa44_sign(seed: &[u8], message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    if seed.len() != SEED_SIZE || context.len() > 255 {
        return Err(Error::Crypto);
    }
    let result = (|| {
        // SAFETY: `seed` is a live slice of `seed.len()` bytes; AWS-LC copies it.
        let pkey = unsafe {
            sys::EVP_PKEY_pqdsa_new_raw_private_key(sys::NID_MLDSA44, seed.as_ptr(), seed.len())
        };
        if pkey.is_null() {
            return Err(Error::Crypto);
        }
        let pkey = Pkey(pkey);
        let md = new_md_ctx()?;
        let mut pctx = ptr::null_mut();
        // SAFETY: `md` and `pkey` are valid; `pctx` receives a pointer owned by `md`.
        if unsafe { sys::EVP_DigestSignInit(md.0, &mut pctx, ptr::null(), ptr::null_mut(), pkey.0) }
            != 1
            || pctx.is_null()
        {
            return Err(Error::Crypto);
        }
        // SAFETY: `pctx` is valid while `md` lives; AWS-LC copies the context.
        if unsafe {
            sys::EVP_PKEY_CTX_set1_signature_context_string(pctx, context.as_ptr(), context.len())
        } != 1
        {
            return Err(Error::Crypto);
        }
        let mut signature = vec![0u8; MLDSA44_SIGNATURE_SIZE];
        let mut signature_len = signature.len();
        // SAFETY: `signature` has `signature_len` writable bytes and `message`
        // is a live slice; AWS-LC writes at most `signature_len` bytes.
        if unsafe {
            sys::EVP_DigestSign(
                md.0,
                signature.as_mut_ptr(),
                &mut signature_len,
                message.as_ptr(),
                message.len(),
            )
        } != 1
            || signature_len != MLDSA44_SIGNATURE_SIZE
        {
            return Err(Error::Crypto);
        }
        Ok(signature)
    })();
    if result.is_err() {
        clear_errors();
    }
    result
}

/// Verifies an ML-DSA-44 `signature` over `message` with `context` as the
/// context string.
pub(super) fn mldsa44_verify(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<()> {
    if signature.len() != MLDSA44_SIGNATURE_SIZE || context.len() > 255 {
        return Err(Error::Crypto);
    }
    let result = (|| {
        // SAFETY: `public_key` is a live slice; AWS-LC copies it and checks its length.
        let pkey = unsafe {
            sys::EVP_PKEY_pqdsa_new_raw_public_key(
                sys::NID_MLDSA44,
                public_key.as_ptr(),
                public_key.len(),
            )
        };
        if pkey.is_null() {
            return Err(Error::Crypto);
        }
        let pkey = Pkey(pkey);
        let md = new_md_ctx()?;
        let mut pctx = ptr::null_mut();
        // SAFETY: `md` and `pkey` are valid; `pctx` receives a pointer owned by `md`.
        if unsafe {
            sys::EVP_DigestVerifyInit(md.0, &mut pctx, ptr::null(), ptr::null_mut(), pkey.0)
        } != 1
            || pctx.is_null()
        {
            return Err(Error::Crypto);
        }
        // SAFETY: `pctx` is valid while `md` lives; AWS-LC copies the context.
        if unsafe {
            sys::EVP_PKEY_CTX_set1_signature_context_string(pctx, context.as_ptr(), context.len())
        } != 1
        {
            return Err(Error::Crypto);
        }
        // SAFETY: both slices are live for the call.
        if unsafe {
            sys::EVP_DigestVerify(
                md.0,
                signature.as_ptr(),
                signature.len(),
                message.as_ptr(),
                message.len(),
            )
        } != 1
        {
            return Err(Error::Crypto);
        }
        Ok(())
    })();
    if result.is_err() {
        clear_errors();
    }
    result
}
