//! The small part of DER that PKCS#8 and PBES2 need: definite-length
//! tag-length-value items, read from a slice and written to a vector.

use crate::keys::Error;

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const NULL: u8 = 0x05;
pub(crate) const OBJECT_IDENTIFIER: u8 = 0x06;
pub(crate) const SEQUENCE: u8 = 0x30;

/// Reads DER items one after another from a slice.
pub(crate) struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.input.first().copied()
    }

    /// Reads the next item, which must have tag `tag`, and returns its value.
    pub(crate) fn read(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        let (&actual, rest) = self.input.split_first().ok_or(Error::CouldNotReadKey)?;
        if actual != tag {
            return Err(Error::CouldNotReadKey);
        }
        let (&first, mut rest) = rest.split_first().ok_or(Error::CouldNotReadKey)?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            // Long form: at most four length octets, no leading zero, and
            // not used for lengths the short form can hold.
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return Err(Error::CouldNotReadKey);
            }
            let (octets, tail) = rest.split_at_checked(count).ok_or(Error::CouldNotReadKey)?;
            rest = tail;
            if octets.first() == Some(&0) {
                return Err(Error::CouldNotReadKey);
            }
            let len = octets
                .iter()
                .fold(0usize, |len, &octet| (len << 8) | usize::from(octet));
            if len < 0x80 {
                return Err(Error::CouldNotReadKey);
            }
            len
        };
        let (value, rest) = rest.split_at_checked(len).ok_or(Error::CouldNotReadKey)?;
        self.input = rest;
        Ok(value)
    }

    /// Reads the next item if it has tag `tag`.
    pub(crate) fn read_optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, Error> {
        if self.peek_tag() == Some(tag) {
            self.read(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Reads a sequence and returns a reader over its contents.
    pub(crate) fn sequence(&mut self) -> Result<Reader<'a>, Error> {
        self.read(SEQUENCE).map(Reader::new)
    }

    /// Reads a non-negative INTEGER that fits in a `u64`.
    pub(crate) fn read_u64(&mut self) -> Result<u64, Error> {
        let value = self.read(INTEGER)?;
        // A leading zero octet is only allowed to clear the sign bit.
        let digits = match value {
            [0] => &[],
            [0, rest @ ..] if rest.first().is_some_and(|b| b & 0x80 != 0) => rest,
            [first, ..] if *first != 0 && first & 0x80 == 0 => value,
            _ => return Err(Error::CouldNotReadKey),
        };
        if digits.len() > 8 {
            return Err(Error::CouldNotReadKey);
        }
        Ok(digits
            .iter()
            .fold(0u64, |n, &digit| (n << 8) | u64::from(digit)))
    }

    /// Fails unless every item has been read.
    pub(crate) fn finish(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::CouldNotReadKey)
        }
    }
}

/// Encodes one item.
pub(crate) fn encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        #[allow(clippy::cast_possible_truncation)] // less than 0x80
        out.push(len as u8);
    } else {
        let octets = len.to_be_bytes();
        let skip = octets.iter().take_while(|&&octet| octet == 0).count();
        let octets = octets.get(skip..).unwrap_or_default();
        #[allow(clippy::cast_possible_truncation)] // at most size_of::<usize>()
        out.push(0x80 | octets.len() as u8);
        out.extend_from_slice(octets);
    }
    out.extend_from_slice(value);
    out
}

/// Encodes a sequence of already encoded items.
pub(crate) fn sequence(items: &[&[u8]]) -> Vec<u8> {
    encode(SEQUENCE, &items.concat())
}

/// Encodes a non-negative INTEGER.
pub(crate) fn integer(n: u64) -> Vec<u8> {
    let octets = n.to_be_bytes();
    let skip = octets
        .iter()
        .take_while(|&&octet| octet == 0)
        .count()
        .min(octets.len() - 1);
    let mut digits = octets.get(skip..).unwrap_or_default().to_vec();
    if digits.first().is_some_and(|&b| b & 0x80 != 0) {
        digits.insert(0, 0);
    }
    encode(INTEGER, &digits)
}

/// Renders an encoded OBJECT IDENTIFIER in dotted-decimal form.
pub(crate) fn oid_to_string(oid: &[u8]) -> String {
    let mut arcs = Vec::new();
    let mut arc: u128 = 0;
    for &octet in oid {
        arc = (arc << 7) | u128::from(octet & 0x7f);
        if octet & 0x80 == 0 {
            arcs.push(arc);
            arc = 0;
        }
    }
    let mut out = String::new();
    if let Some(&first) = arcs.first() {
        let (a, b) = match first {
            0..40 => (0, first),
            40..80 => (1, first - 40),
            _ => (2, first - 80),
        };
        out = format!("{a}.{b}");
    }
    for arc in arcs.iter().skip(1) {
        out.push_str(&format!(".{arc}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_round_trip() {
        for len in [0usize, 1, 0x7f, 0x80, 0xff, 0x100, 0x1_0000] {
            let value = vec![0xa5; len];
            let encoded = encode(OCTET_STRING, &value);
            let mut reader = Reader::new(&encoded);
            assert_eq!(reader.read(OCTET_STRING).unwrap(), &value[..]);
            reader.finish().unwrap();
        }
    }

    #[test]
    fn non_minimal_and_truncated_lengths_are_refused() {
        for bad in [
            &[0x04, 0x81, 0x05, 0, 0, 0, 0, 0][..],
            &[0x04, 0x82, 0x00, 0x80][..],
            &[0x04, 0x80][..],
            &[0x04, 0x02, 0x00][..],
            &[0x04][..],
        ] {
            assert!(Reader::new(bad).read(OCTET_STRING).is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn integers_round_trip() {
        for n in [0u64, 1, 0x7f, 0x80, 0xff, 2048, u64::from(u32::MAX), u64::MAX] {
            let encoded = integer(n);
            assert_eq!(Reader::new(&encoded).read_u64().unwrap(), n);
        }
        assert_eq!(integer(0x80), [0x02, 0x02, 0x00, 0x80]);
        // Negative, and padded with a needless zero.
        assert!(Reader::new(&[0x02, 0x01, 0x80]).read_u64().is_err());
        assert!(Reader::new(&[0x02, 0x02, 0x00, 0x01]).read_u64().is_err());
    }

    #[test]
    fn oids_render_dotted() {
        assert_eq!(oid_to_string(&[0x2b, 0x65, 0x70]), "1.3.101.112");
        assert_eq!(
            oid_to_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]),
            "1.2.840.113549.1.1.1"
        );
    }
}
