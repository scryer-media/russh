use aws_lc_rs::{constant_time, hmac};

use super::{Mac, MacAlgorithm};

/// An HMAC MAC algorithm, in its encrypt-and-MAC or encrypt-then-MAC
/// (`-etm@openssh.com`) form.
pub struct HmacAlgorithm {
    pub(crate) algorithm: hmac::Algorithm,
    pub(crate) etm: bool,
}

impl HmacAlgorithm {
    fn output_len(&self) -> usize {
        self.algorithm.digest_algorithm().output_len()
    }
}

/// An HMAC key for one direction of a connection.
pub struct HmacKey {
    key: hmac::Key,
    mac_len: usize,
    etm: bool,
}

impl HmacKey {
    /// HMAC(key, uint32 sequence_number || payload), per RFC 4253 section 6.4.
    fn tag(&self, sequence_number: u32, payload: &[u8]) -> hmac::Tag {
        let mut context = hmac::Context::with_key(&self.key);
        context.update(&sequence_number.to_be_bytes());
        context.update(payload);
        context.sign()
    }
}

impl MacAlgorithm for HmacAlgorithm {
    fn key_len(&self) -> usize {
        // The HMAC-SHA1/SHA2 MACs in SSH use keys as long as their output.
        self.output_len()
    }

    fn make_mac(&self, mac_key: &[u8]) -> Box<dyn Mac + Send> {
        Box::new(HmacKey {
            key: hmac::Key::new(self.algorithm, mac_key),
            mac_len: self.output_len(),
            etm: self.etm,
        })
    }
}

impl Mac for HmacKey {
    fn mac_len(&self) -> usize {
        self.mac_len
    }

    fn is_etm(&self) -> bool {
        self.etm
    }

    fn compute(&self, sequence_number: u32, payload: &[u8], output: &mut [u8]) {
        output.copy_from_slice(self.tag(sequence_number, payload).as_ref());
    }

    fn verify(&self, sequence_number: u32, payload: &[u8], mac: &[u8]) -> bool {
        constant_time::verify_slices_are_equal(self.tag(sequence_number, payload).as_ref(), mac)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 2202 / RFC 4231 test case 2: key "Jefe", data "what do ya want for
    // nothing?". The first four bytes of the data stand in for the sequence
    // number.
    const KEY: &[u8] = b"Jefe";
    const SEQUENCE_NUMBER: u32 = u32::from_be_bytes(*b"what");
    const PAYLOAD: &[u8] = b" do ya want for nothing?";

    fn check(algorithm: &HmacAlgorithm, expected: &[u8]) {
        let mac = algorithm.make_mac(KEY);
        assert_eq!(mac.mac_len(), expected.len());
        let mut out = vec![0u8; mac.mac_len()];
        mac.compute(SEQUENCE_NUMBER, PAYLOAD, &mut out);
        assert_eq!(out, expected);
        assert!(mac.verify(SEQUENCE_NUMBER, PAYLOAD, expected));
        assert!(!mac.verify(SEQUENCE_NUMBER.wrapping_add(1), PAYLOAD, expected));
        assert!(!mac.verify(SEQUENCE_NUMBER, PAYLOAD, &expected[..expected.len() - 1]));
        let mut flipped = expected.to_vec();
        if let Some(b) = flipped.last_mut() {
            *b ^= 1;
        }
        assert!(!mac.verify(SEQUENCE_NUMBER, PAYLOAD, &flipped));
    }

    #[test]
    fn hmac_sha1() {
        check(
            &crate::mac::_HMAC_SHA1,
            &hex_literal::hex!("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
        );
        assert_eq!(crate::mac::_HMAC_SHA1.key_len(), 20);
    }

    #[test]
    fn hmac_sha256() {
        check(
            &crate::mac::_HMAC_SHA256_ETM,
            &hex_literal::hex!("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        );
        assert_eq!(crate::mac::_HMAC_SHA256.key_len(), 32);
        assert!(crate::mac::_HMAC_SHA256_ETM.make_mac(KEY).is_etm());
        assert!(!crate::mac::_HMAC_SHA256.make_mac(KEY).is_etm());
    }

    #[test]
    fn hmac_sha512() {
        check(
            &crate::mac::_HMAC_SHA512,
            &hex_literal::hex!(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
            ),
        );
        assert_eq!(crate::mac::_HMAC_SHA512.key_len(), 64);
    }
}
