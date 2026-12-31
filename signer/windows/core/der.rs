//! A platform's DER ECDSA signature as the signer's raw form: R||S, 64 bytes, with S in the lower half
//! of the group order (SG-06, VR-04). One owner of both steps, so no key backend and no caller converts.
//! `from_raw` is the way back, for a platform whose public key verifier takes DER only.
//!
//! The accepted input is exactly one DER `SEQUENCE { INTEGER r, INTEGER s }` with 1 <= r, s < n. Anything
//! else is refused with the reason in `DerError`; a signature is never repaired and never cut to size.
//! Low S is the one rewrite: S above n/2 becomes n - S, which verifies under the same key.

use crate::devicekey::{self, U256, N};

/// The longest DER form of two P-256 integers: two of 33 content bytes and three headers of 2.
const MAX_DER: usize = 72;

/// Why a signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerError {
    /// longer than any P-256 signature, or an integer longer than 32 bytes
    Oversized,
    /// ends before a length it states, or before both integers
    Truncated,
    /// no definite-length SEQUENCE at the start
    NotASequence,
    /// an element is no INTEGER with content
    NotAnInteger,
    /// a long-form length, or a leading zero that carries no sign
    NonMinimal,
    Negative,
    Zero,
    /// not below the group order
    OutOfRange,
    /// bytes after the two integers, inside or after the sequence
    TrailingBytes,
}

/// The content of the element that starts `input`, and what follows it. `wrong` is the reason for another tag.
fn element(input: &[u8], tag: u8, wrong: DerError) -> Result<(&[u8], &[u8]), DerError> {
    let (&found, rest) = input.split_first().ok_or(DerError::Truncated)?;
    if found != tag {
        return Err(wrong);
    }
    let (&length, rest) = rest.split_first().ok_or(DerError::Truncated)?;
    match length {
        // every length here is below 128, so the short form is the only minimal one
        0x80 => Err(wrong),
        0x81.. => Err(DerError::NonMinimal),
        _ if usize::from(length) > rest.len() => Err(DerError::Truncated),
        _ => Ok(rest.split_at(usize::from(length))),
    }
}

/// The value of an INTEGER's content, in 1..n.
fn scalar(content: &[u8]) -> Result<U256, DerError> {
    let (&first, rest) = content.split_first().ok_or(DerError::NotAnInteger)?;
    if first & 0x80 != 0 {
        return Err(DerError::Negative);
    }
    let magnitude = match rest.first() {
        Some(&next) if first == 0 && next & 0x80 == 0 => return Err(DerError::NonMinimal),
        Some(_) if first == 0 => rest,
        _ => content,
    };
    if magnitude.len() > 32 {
        return Err(DerError::Oversized);
    }
    let mut bytes = [0u8; 32];
    bytes[32 - magnitude.len()..].copy_from_slice(magnitude);
    let value = devicekey::from_be(&bytes);
    if value == [0; 4] {
        return Err(DerError::Zero);
    }
    if !devicekey::less(&value, &N) {
        return Err(DerError::OutOfRange);
    }
    Ok(value)
}

/// Raw R||S with a low S from a DER signature.
pub fn to_raw_low_s(der: &[u8]) -> Result<[u8; 64], DerError> {
    if der.len() > MAX_DER {
        return Err(DerError::Oversized);
    }
    let (body, after) = element(der, 0x30, DerError::NotASequence)?;
    if !after.is_empty() {
        return Err(DerError::TrailingBytes);
    }
    let (r, rest) = element(body, 0x02, DerError::NotAnInteger)?;
    let (s, rest) = element(rest, 0x02, DerError::NotAnInteger)?;
    if !rest.is_empty() {
        return Err(DerError::TrailingBytes);
    }
    let (r, mut s) = (scalar(r)?, scalar(s)?);
    // n is odd, so S is above n/2 exactly when n - S is below S
    let other = devicekey::sub(&N, &s).0;
    if devicekey::less(&other, &s) {
        s = other;
    }
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&devicekey::to_be(&r));
    raw[32..].copy_from_slice(&devicekey::to_be(&s));
    Ok(raw)
}

/// One INTEGER of at most 32 value bytes, in its minimal form.
fn integer(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len() - 1);
    let magnitude = &value[start..];
    let sign = usize::from(magnitude[0] & 0x80 != 0);
    let mut out = vec![0x02, (magnitude.len() + sign) as u8];
    out.resize(2 + sign, 0);
    out.extend_from_slice(magnitude);
    out
}

/// The minimal DER `SEQUENCE { r, s }` of a raw R||S signature. It writes the values as they are: what is out of
/// range is for the verifier to refuse.
pub fn from_raw(raw: &[u8; 64]) -> Vec<u8> {
    let body = [integer(&raw[..32]), integer(&raw[32..])].concat();
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}
