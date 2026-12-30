//! A platform signature in DER becomes raw R||S with a low S (SG-06, SG-18), in the core and never in a caller.
//! The encoder here is test code; n and n/2 are written out and not taken from the code under test.

use handsal_core::der::{self, DerError};

const N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const HALF: &str = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8";
// RFC 6979 A.2.5, P-256 with SHA-256, message "sample": a published signature whose S is high
const R: &str = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
const HIGH_S: &str = "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn word(low: u8) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[31] = low;
    out
}

fn integer(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len() - 1);
    let mut content = value[start..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, content.len() as u8];
    out.extend_from_slice(content);
    out
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    sequence(&[integer(r), integer(s)])
}

fn raw(r: &[u8], s: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(r);
    out[32..].copy_from_slice(s);
    out
}

/// a - b for 32-byte big-endian values, a >= b.
fn minus(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut value = a[i] as i16 - b[i] as i16 - borrow;
        borrow = i16::from(value < 0);
        if value < 0 {
            value += 256;
        }
        out[i] = value as u8;
    }
    out
}

#[test]
fn a_low_s_is_left_alone() {
    for s in [word(1), word(200), hex(HALF)] {
        assert_eq!(der::to_raw_low_s(&signature(&hex(R), &s)), Ok(raw(&hex(R), &s)));
    }
}

#[test]
fn a_high_s_becomes_n_minus_s() {
    let n = hex(N);
    let mut lowest_high = hex(HALF);
    lowest_high[31] += 1;
    for (given, want) in [(minus(&n, &word(1)), word(1)), (lowest_high, hex(HALF)), (hex(HIGH_S), minus(&n, &hex(HIGH_S)))] {
        assert_eq!(der::to_raw_low_s(&signature(&hex(R), &given)), Ok(raw(&hex(R), &want)));
    }
}

#[test]
fn r_is_never_touched_and_short_integers_are_padded() {
    let top_r = minus(&hex(N), &word(1));
    assert_eq!(der::to_raw_low_s(&signature(&top_r, &word(7))), Ok(raw(&top_r, &word(7))));
    assert_eq!(der::to_raw_low_s(&signature(&word(1), &word(2))), Ok(raw(&word(1), &word(2))));
    // the sign octet of a value with its top bit set is not part of the value
    assert_eq!(signature(&hex(R), &word(1))[3], 33);
    assert_eq!(&der::to_raw_low_s(&signature(&hex(R), &word(1))).unwrap()[..32], &hex(R)[..]);
}

#[test]
fn a_zero_or_out_of_range_value_is_refused() {
    let ok = hex(R);
    let zero = vec![0u8; 32];
    assert_eq!(der::to_raw_low_s(&signature(&zero, &ok)), Err(DerError::Zero));
    assert_eq!(der::to_raw_low_s(&signature(&ok, &zero)), Err(DerError::Zero));
    let n = hex(N);
    let mut above = hex(N);
    above[31] += 1;
    for big in [n, above, vec![0xff; 32]] {
        assert_eq!(der::to_raw_low_s(&signature(&big, &ok)), Err(DerError::OutOfRange));
        assert_eq!(der::to_raw_low_s(&signature(&ok, &big)), Err(DerError::OutOfRange));
    }
}

#[test]
fn a_negative_integer_is_refused() {
    let negative = tlv(0x02, &[0x80]);
    let one = integer(&word(1));
    assert_eq!(der::to_raw_low_s(&sequence(&[negative.clone(), one.clone()])), Err(DerError::Negative));
    assert_eq!(der::to_raw_low_s(&sequence(&[one, negative])), Err(DerError::Negative));
}

#[test]
fn a_non_minimal_encoding_is_refused() {
    let one = integer(&word(1));
    let padded = tlv(0x02, &[0x00, 0x01]);
    assert_eq!(der::to_raw_low_s(&sequence(&[padded.clone(), one.clone()])), Err(DerError::NonMinimal));
    assert_eq!(der::to_raw_low_s(&sequence(&[one.clone(), padded])), Err(DerError::NonMinimal));
    let body = [one.clone(), one.clone()].concat();
    let mut long_sequence = vec![0x30, 0x81, body.len() as u8];
    long_sequence.extend_from_slice(&body);
    assert_eq!(der::to_raw_low_s(&long_sequence), Err(DerError::NonMinimal));
    let long_integer = vec![0x02, 0x81, 0x01, 0x01];
    assert_eq!(der::to_raw_low_s(&sequence(&[long_integer, one])), Err(DerError::NonMinimal));
}

#[test]
fn an_oversized_integer_or_signature_is_refused() {
    let one = integer(&word(1));
    let mut wide = vec![0x01];
    wide.extend_from_slice(&[0u8; 32]);
    assert_eq!(der::to_raw_low_s(&sequence(&[tlv(0x02, &wide), one])), Err(DerError::Oversized));
    assert_eq!(der::to_raw_low_s(&[0x30; 73]), Err(DerError::Oversized));
}

#[test]
fn trailing_bytes_are_refused_inside_and_outside_the_sequence() {
    let mut outside = signature(&word(1), &word(2));
    outside.push(0);
    assert_eq!(der::to_raw_low_s(&outside), Err(DerError::TrailingBytes));
    let third = integer(&word(3));
    let inside = sequence(&[integer(&word(1)), integer(&word(2)), third]);
    assert_eq!(der::to_raw_low_s(&inside), Err(DerError::TrailingBytes));
}

#[test]
fn a_malformed_signature_is_refused() {
    let good = signature(&hex(R), &hex(HIGH_S));
    // every proper prefix is a truncation, the empty input included
    for length in 0..good.len() {
        assert_eq!(der::to_raw_low_s(&good[..length]), Err(DerError::Truncated), "{length} bytes");
    }
    let mut not_a_sequence = good.clone();
    not_a_sequence[0] = 0x31;
    assert_eq!(der::to_raw_low_s(&not_a_sequence), Err(DerError::NotASequence));
    let mut indefinite = good.clone();
    indefinite[1] = 0x80;
    assert_eq!(der::to_raw_low_s(&indefinite), Err(DerError::NotASequence));
    let one = integer(&word(1));
    for parts in [[tlv(0x04, &[1]), one.clone()], [one.clone(), tlv(0x04, &[1])]] {
        assert_eq!(der::to_raw_low_s(&sequence(&parts)), Err(DerError::NotAnInteger));
    }
    assert_eq!(der::to_raw_low_s(&sequence(&[tlv(0x02, &[]), one.clone()])), Err(DerError::NotAnInteger));
    // one integer only, and an integer that claims more than the sequence holds
    assert_eq!(der::to_raw_low_s(&sequence(&[one.clone()])), Err(DerError::Truncated));
    assert_eq!(der::to_raw_low_s(&sequence(&[one, vec![0x02, 0x05, 0x01]])), Err(DerError::Truncated));
    // a raw 64-byte signature is not DER
    assert_eq!(der::to_raw_low_s(&[1u8; 64]), Err(DerError::NotASequence));
}

// The writer is the reader's inverse, for a platform verifier that takes DER only. The expected bytes come from
// the test encoder above.
#[test]
fn a_raw_signature_is_written_as_minimal_der() {
    let top = minus(&hex(N), &word(1));
    let mut high_bit = vec![0u8; 32];
    high_bit[1] = 0x80;
    for (r, s) in [(hex(R), hex(HALF)), (word(1), word(127)), (word(128), top.clone()), (high_bit, word(1)), (top, hex(HIGH_S))] {
        assert_eq!(der::from_raw(&raw(&r, &s)), signature(&r, &s));
    }
}

#[test]
fn a_written_signature_reads_back_to_the_same_raw_bytes() {
    for (r, s) in [(hex(R), hex(HALF)), (word(1), word(2)), (minus(&hex(N), &word(1)), word(200))] {
        assert_eq!(der::to_raw_low_s(&der::from_raw(&raw(&r, &s))), Ok(raw(&r, &s)));
    }
}

#[test]
fn a_zero_half_is_written_as_the_integer_zero_and_the_reader_refuses_it() {
    let written = der::from_raw(&raw(&[0u8; 32], &word(1)));
    assert_eq!(written, signature(&[0u8; 32], &word(1)));
    assert_eq!(der::to_raw_low_s(&written), Err(DerError::Zero));
}
