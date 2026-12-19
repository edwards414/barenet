//! ECDSA 驗章，曲線只有 P-256 與 P-384（a = -3）。

use super::bignum::{Modulus, add_raw, bit, from_be, is_zero, less};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

struct Group<const N: usize> {
    field: Modulus<N>,
    order: Modulus<N>,
    b: [u64; N],
    base: Point<N>,
}

/// Jacobian 座標，z = 0 代表無窮遠點。座標都在 Montgomery 形式。
#[derive(Clone, Copy)]
struct Point<const N: usize> {
    x: [u64; N],
    y: [u64; N],
    z: [u64; N],
}

fn hex_limbs<const N: usize>(text: &str) -> [u64; N] {
    let mut out = [0u64; N];
    let digits = text.as_bytes();
    for i in 0..digits.len() {
        let digit = digits[digits.len() - 1 - i];
        let value = if digit <= b'9' {
            digit - b'0'
        } else {
            digit - b'a' + 10
        };
        out[i / 16] |= (value as u64) << ((i % 16) * 4) as u32;
    }
    out
}

fn group<const N: usize>(p: &str, q: &str, b: &str, gx: &str, gy: &str) -> Option<Group<N>> {
    let field = Modulus::<N>::new(hex_limbs(p))?;
    let order = Modulus::<N>::new(hex_limbs(q))?;
    let base = Point {
        x: field.enter(&hex_limbs(gx)),
        y: field.enter(&hex_limbs(gy)),
        z: field.one,
    };
    let b = field.enter(&hex_limbs(b));
    Some(Group {
        field,
        order,
        b,
        base,
    })
}

fn p256() -> Option<Group<4>> {
    group(
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    )
}

fn p384() -> Option<Group<6>> {
    group(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
    )
}

impl<const N: usize> Group<N> {
    fn double(&self, p: &Point<N>) -> Point<N> {
        let f = &self.field;
        let delta = f.mul(&p.z, &p.z);
        let gamma = f.mul(&p.y, &p.y);
        let beta = f.mul(&p.x, &gamma);
        let product = f.mul(&f.sub(&p.x, &delta), &f.add(&p.x, &delta));
        let alpha = f.add(&f.add(&product, &product), &product);
        let beta2 = f.add(&beta, &beta);
        let beta4 = f.add(&beta2, &beta2);
        let x = f.sub(&f.mul(&alpha, &alpha), &f.add(&beta4, &beta4));
        let sum = f.add(&p.y, &p.z);
        let z = f.sub(&f.sub(&f.mul(&sum, &sum), &gamma), &delta);
        let gamma2 = f.mul(&gamma, &gamma);
        let twice = f.add(&gamma2, &gamma2);
        let four = f.add(&twice, &twice);
        let y = f.sub(&f.mul(&alpha, &f.sub(&beta4, &x)), &f.add(&four, &four));
        Point { x, y, z }
    }

    fn add(&self, p: &Point<N>, q: &Point<N>) -> Point<N> {
        if is_zero(&p.z) {
            return *q;
        }
        if is_zero(&q.z) {
            return *p;
        }
        let f = &self.field;
        let z1 = f.mul(&p.z, &p.z);
        let z2 = f.mul(&q.z, &q.z);
        let u1 = f.mul(&p.x, &z2);
        let u2 = f.mul(&q.x, &z1);
        let s1 = f.mul(&p.y, &f.mul(&q.z, &z2));
        let s2 = f.mul(&q.y, &f.mul(&p.z, &z1));
        let h = f.sub(&u2, &u1);
        let r = f.sub(&s2, &s1);
        if is_zero(&h) {
            if is_zero(&r) {
                return self.double(p);
            }
            return Point {
                x: f.one,
                y: f.one,
                z: [0u64; N],
            };
        }
        let h2 = f.mul(&h, &h);
        let h3 = f.mul(&h, &h2);
        let v = f.mul(&u1, &h2);
        let x = f.sub(&f.sub(&f.mul(&r, &r), &h3), &f.add(&v, &v));
        let y = f.sub(&f.mul(&r, &f.sub(&v, &x)), &f.mul(&s1, &h3));
        let z = f.mul(&h, &f.mul(&p.z, &q.z));
        Point { x, y, z }
    }

    fn on_curve(&self, x: &[u64; N], y: &[u64; N]) -> bool {
        let f = &self.field;
        let cube = f.mul(&f.mul(x, x), x);
        let three = f.add(&f.add(x, x), x);
        f.mul(y, y) == f.add(&f.sub(&cube, &three), &self.b)
    }

    /// `point` 是 04 || X || Y；`r`、`s` 是大端整數。
    fn verify(&self, point: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> Option<bool> {
        let size = N * 8;
        if point.len() != 1 + 2 * size || point[0] != 4 {
            return None;
        }
        let x = from_be::<N>(&point[1..1 + size])?;
        let y = from_be::<N>(&point[1 + size..])?;
        let (f, q) = (&self.field, &self.order);
        if !less(&x, &f.m) || !less(&y, &f.m) {
            return None;
        }
        let key = Point {
            x: f.enter(&x),
            y: f.enter(&y),
            z: f.one,
        };
        if !self.on_curve(&key.x, &key.y) {
            return None;
        }
        let r = from_be::<N>(r)?;
        let s = from_be::<N>(s)?;
        if is_zero(&r) || is_zero(&s) || !less(&r, &q.m) || !less(&s, &q.m) {
            return None;
        }
        // 兩條曲線的階都剛好是 8N bytes，所以取雜湊最左邊的整數個 byte 即可。
        let mut e = from_be::<N>(&digest[..digest.len().min(size)])?;
        if !less(&e, &q.m) {
            e = super::bignum::sub_raw(&e, &q.m).0;
        }
        let mut two = [0u64; N];
        two[0] = 2;
        let exponent = super::bignum::sub_raw(&q.m, &two).0;
        let inverse = q.pow(&q.enter(&s), &exponent);
        // inverse 在 Montgomery 形式，乘一般整數正好離開該形式。
        let u1 = q.mul(&e, &inverse);
        let u2 = q.mul(&r, &inverse);

        let both = self.add(&self.base, &key);
        let mut sum = Point {
            x: f.one,
            y: f.one,
            z: [0u64; N],
        };
        let mut i = N * 64;
        while i > 0 {
            i -= 1;
            sum = self.double(&sum);
            match (bit(&u1, i), bit(&u2, i)) {
                (true, true) => sum = self.add(&sum, &both),
                (true, false) => sum = self.add(&sum, &self.base),
                (false, true) => sum = self.add(&sum, &key),
                (false, false) => {}
            }
        }
        if is_zero(&sum.z) {
            return Some(false);
        }
        let z2 = f.mul(&sum.z, &sum.z);
        if f.mul(&f.enter(&r), &z2) == sum.x {
            return Some(true);
        }
        // x 座標可能落在 [q, p)，那時 r 要加回一個階再比。
        let (shifted, carry) = add_raw(&r, &q.m);
        if carry == 0 && less(&shifted, &f.m) {
            return Some(f.mul(&f.enter(&shifted), &z2) == sum.x);
        }
        Some(false)
    }
}

pub fn verify(curve: Curve, point: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> bool {
    let answer = match curve {
        Curve::P256 => p256().and_then(|g| g.verify(point, digest, r, s)),
        Curve::P384 => p384().and_then(|g| g.verify(point, digest, r, s)),
    };
    answer == Some(true)
}
