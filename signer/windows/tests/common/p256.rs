//! P-256 for test keys, built on the field arithmetic of the core: the point arithmetic here, ECDSA below.
//! Test code only. Nothing in `core/` or `src/` multiplies a point or holds a scalar.
#![allow(dead_code)]

use handsal_core::devicekey::{add_mod, from_be, mul_mod, sub_mod, to_be, U256, P};

pub const GX: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
pub const GY: &str = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn double_mod(a: &U256) -> U256 {
    add_mod(a, a)
}

pub fn pow_mod(base: &U256, exponent: &U256) -> U256 {
    let mut result: U256 = [1, 0, 0, 0];
    for bit in (0..256).rev() {
        result = mul_mod(&result, &result);
        if (exponent[bit / 64] >> (bit % 64)) & 1 == 1 {
            result = mul_mod(&result, base);
        }
    }
    result
}

/// Jacobian coordinates; `None` is the point at infinity.
pub type Jacobian = Option<(U256, U256, U256)>;

pub fn double(p: &Jacobian) -> Jacobian {
    let (x, y, z) = (*p)?;
    if y == [0; 4] {
        return None;
    }
    let delta = mul_mod(&z, &z);
    let gamma = mul_mod(&y, &y);
    let beta = mul_mod(&x, &gamma);
    let alpha = {
        let t = mul_mod(&sub_mod(&x, &delta), &add_mod(&x, &delta));
        add_mod(&double_mod(&t), &t)
    };
    let eight_beta = double_mod(&double_mod(&double_mod(&beta)));
    let x3 = sub_mod(&mul_mod(&alpha, &alpha), &eight_beta);
    let yz = add_mod(&y, &z);
    let z3 = sub_mod(&sub_mod(&mul_mod(&yz, &yz), &gamma), &delta);
    let four_beta = double_mod(&double_mod(&beta));
    let eight_gamma_sq = double_mod(&double_mod(&double_mod(&mul_mod(&gamma, &gamma))));
    let y3 = sub_mod(&mul_mod(&alpha, &sub_mod(&four_beta, &x3)), &eight_gamma_sq);
    Some((x3, y3, z3))
}

pub fn add(a: &Jacobian, b: &Jacobian) -> Jacobian {
    let (Some((x1, y1, z1)), Some((x2, y2, z2))) = (a, b) else { return a.or(*b) };
    let z1z1 = mul_mod(z1, z1);
    let z2z2 = mul_mod(z2, z2);
    let u1 = mul_mod(x1, &z2z2);
    let u2 = mul_mod(x2, &z1z1);
    let s1 = mul_mod(&mul_mod(y1, z2), &z2z2);
    let s2 = mul_mod(&mul_mod(y2, z1), &z1z1);
    if u1 == u2 {
        return if s1 == s2 { double(a) } else { None };
    }
    let h = sub_mod(&u2, &u1);
    let i = mul_mod(&double_mod(&h), &double_mod(&h));
    let j = mul_mod(&h, &i);
    let r = double_mod(&sub_mod(&s2, &s1));
    let v = mul_mod(&u1, &i);
    let x3 = sub_mod(&sub_mod(&mul_mod(&r, &r), &j), &double_mod(&v));
    let y3 = sub_mod(&mul_mod(&r, &sub_mod(&v, &x3)), &double_mod(&mul_mod(&s1, &j)));
    let zz = add_mod(z1, z2);
    let z3 = mul_mod(&sub_mod(&sub_mod(&mul_mod(&zz, &zz), &z1z1), &z2z2), &h);
    Some((x3, y3, z3))
}

/// `scalar * (x, y)` as affine big-endian coordinates, `None` for infinity.
pub fn multiply(scalar: &[u8; 32], x: &[u8], y: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let point: Jacobian = Some((from_be(x), from_be(y), [1, 0, 0, 0]));
    let mut acc: Jacobian = None;
    for byte in scalar {
        for bit in (0..8).rev() {
            acc = double(&acc);
            if (byte >> bit) & 1 == 1 {
                acc = add(&acc, &point);
            }
        }
    }
    to_affine(&acc)
}

pub fn to_affine(point: &Jacobian) -> Option<([u8; 32], [u8; 32])> {
    let (x, y, z) = (*point)?;
    let zinv = pow_mod(&z, &sub_mod(&P, &[2, 0, 0, 0]));
    let zinv2 = mul_mod(&zinv, &zinv);
    Some((to_be(&mul_mod(&x, &zinv2)), to_be(&mul_mod(&y, &mul_mod(&zinv2, &zinv)))))
}
