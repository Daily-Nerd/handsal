//! ECDSA over P-256 for test keys (FIPS 186-4), on the point arithmetic of `p256.rs`. Test code only: it is not
//! constant time, its nonce is derived from the key and the message, and the shipped signer verifies with the
//! platform's own implementation through `PublicVerify`.

use super::p256::{hex, multiply, to_affine, add, GX, GY};
use handsal_core::agree::Point65;
use handsal_core::devicekey::{from_be, less, sub_mod, to_be, U256, N};
use handsal_core::sha256;

fn add_n(a: &U256, b: &U256) -> U256 {
    // a and b are below n
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let (v, c1) = a[i].overflowing_add(b[i]);
        let (v, c2) = v.overflowing_add(carry);
        out[i] = v;
        carry = u64::from(c1) + u64::from(c2);
    }
    if carry == 1 || !less(&out, &N) {
        let mut borrow = 0u64;
        for i in 0..4 {
            let (v, b1) = out[i].overflowing_sub(N[i]);
            let (v, b2) = v.overflowing_sub(borrow);
            out[i] = v;
            borrow = u64::from(b1) + u64::from(b2);
        }
    }
    out
}

fn mul_n(a: &U256, b: &U256) -> U256 {
    let mut result = [0u64; 4];
    for bit in (0..256).rev() {
        result = add_n(&result, &result);
        if (b[bit / 64] >> (bit % 64)) & 1 == 1 {
            result = add_n(&result, a);
        }
    }
    result
}

fn inverse_n(a: &U256) -> U256 {
    let exponent = sub_mod(&N, &[2, 0, 0, 0]);
    let mut result: U256 = [1, 0, 0, 0];
    for bit in (0..256).rev() {
        result = mul_n(&result, &result);
        if (exponent[bit / 64] >> (bit % 64)) & 1 == 1 {
            result = mul_n(&result, a);
        }
    }
    result
}

/// A 32-byte value reduced mod n (it is below 2n).
fn scalar_of(bytes: &[u8]) -> U256 {
    let value = from_be(bytes);
    if less(&value, &N) {
        value
    } else {
        sub_mod(&value, &N)
    }
}

fn base() -> (Vec<u8>, Vec<u8>) {
    (hex(GX), hex(GY))
}

pub fn point65(x: &[u8], y: &[u8]) -> Point65 {
    let mut out = [4u8; 65];
    out[1..33].copy_from_slice(x);
    out[33..].copy_from_slice(y);
    out
}

/// The public point of the private scalar `d`.
pub fn public_key(d: &[u8; 32]) -> Point65 {
    let (gx, gy) = base();
    let (x, y) = multiply(d, &gx, &gy).expect("a private scalar");
    point65(&x, &y)
}

/// ES256 over `message`, as `(r, s)`, with S in whichever half it falls.
pub fn sign(d: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 32]) {
    let z = scalar_of(&sha256::digest(message));
    let mut seed = d.to_vec();
    seed.extend_from_slice(message);
    let k = scalar_of(&sha256::digest(&seed));
    let (gx, gy) = base();
    let (rx, _) = multiply(&to_be(&k), &gx, &gy).expect("a nonce");
    let r = scalar_of(&rx);
    let s = mul_n(&inverse_n(&k), &add_n(&z, &mul_n(&r, &scalar_of(d))));
    (to_be(&r), to_be(&s))
}

pub fn verify(key: &Point65, message: &[u8], raw: &[u8; 64]) -> bool {
    let (r, s) = (from_be(&raw[..32]), from_be(&raw[32..]));
    let zero = [0u64; 4];
    if r == zero || s == zero || !less(&r, &N) || !less(&s, &N) {
        return false;
    }
    let w = inverse_n(&s);
    let u1 = mul_n(&scalar_of(&sha256::digest(message)), &w);
    let u2 = mul_n(&r, &w);
    let (gx, gy) = base();
    let affine = |p: Option<([u8; 32], [u8; 32])>| p.map(|(x, y)| (from_be(&x), from_be(&y), [1, 0, 0, 0]));
    let a = affine(multiply(&to_be(&u1), &gx, &gy));
    let b = affine(multiply(&to_be(&u2), &key[1..33], &key[33..]));
    to_affine(&add(&a, &b)).map_or(false, |(x, _)| scalar_of(&x) == r)
}
