//! 固定長度的 Montgomery 模運算。只用在驗章，處理的全是公開資料，所以不要求固定時間。

#[derive(Clone)]
pub struct Modulus<const N: usize> {
    pub m: [u64; N],
    inverse: u64,
    square: [u64; N],
    pub one: [u64; N],
}

pub fn from_be<const N: usize>(bytes: &[u8]) -> Option<[u64; N]> {
    let mut start = 0usize;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let bytes = &bytes[start..];
    if bytes.len() > N * 8 {
        return None;
    }
    let mut out = [0u64; N];
    for i in 0..bytes.len() {
        let byte = bytes[bytes.len() - 1 - i];
        out[i / 8] |= (byte as u64) << ((i % 8) * 8) as u32;
    }
    Some(out)
}

pub fn to_be<const N: usize>(a: &[u64; N], length: usize) -> Vec<u8> {
    let mut out = vec![0u8; length];
    for i in 0..length {
        if i / 8 < N {
            out[length - 1 - i] = (a[i / 8] >> ((i % 8) * 8) as u32) as u8;
        }
    }
    out
}

pub fn less<const N: usize>(a: &[u64; N], b: &[u64; N]) -> bool {
    let mut i = N;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

pub fn is_zero<const N: usize>(a: &[u64; N]) -> bool {
    let mut any = 0u64;
    for i in 0..N {
        any |= a[i];
    }
    any == 0
}

pub fn bit<const N: usize>(a: &[u64; N], index: usize) -> bool {
    (a[index / 64] >> (index % 64) as u32) & 1 == 1
}

/// a + b，回傳進位。
pub fn add_raw<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut carry = 0u64;
    for i in 0..N {
        let sum = a[i] as u128 + b[i] as u128 + carry as u128;
        out[i] = sum as u64;
        carry = (sum >> 64) as u64;
    }
    (out, carry)
}

pub fn sub_raw<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut borrow = 0u64;
    for i in 0..N {
        let (first, under1) = a[i].overflowing_sub(b[i]);
        let (second, under2) = first.overflowing_sub(borrow);
        out[i] = second;
        borrow = (under1 || under2) as u64;
    }
    (out, borrow)
}

impl<const N: usize> Modulus<N> {
    /// 模數必須是大於 1 的奇數。
    pub fn new(m: [u64; N]) -> Option<Modulus<N>> {
        let mut unit = [0u64; N];
        unit[0] = 1;
        if m[0] & 1 == 0 || !less(&unit, &m) {
            return None;
        }
        // 牛頓法求 -m^-1 mod 2^64，每輪正確位數加倍。
        let mut inverse = 1u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inverse)));
        }
        let mut modulus = Modulus {
            m,
            inverse: 0u64.wrapping_sub(inverse),
            square: unit,
            one: unit,
        };
        let mut value = unit;
        for _ in 0..N * 64 {
            value = modulus.add(&value, &value);
        }
        modulus.one = value;
        for _ in 0..N * 64 {
            value = modulus.add(&value, &value);
        }
        modulus.square = value;
        Some(modulus)
    }

    pub fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (sum, carry) = add_raw(a, b);
        if carry != 0 || !less(&sum, &self.m) {
            sub_raw(&sum, &self.m).0
        } else {
            sum
        }
    }

    pub fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (diff, borrow) = sub_raw(a, b);
        if borrow != 0 {
            add_raw(&diff, &self.m).0
        } else {
            diff
        }
    }

    /// Montgomery 乘法（CIOS）：a * b / 2^(64N) mod m。
    pub fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut t = [0u64; N];
        let mut top = 0u64;
        for i in 0..N {
            let by = b[i] as u128;
            let mut carry = 0u64;
            for j in 0..N {
                let sum = t[j] as u128 + a[j] as u128 * by + carry as u128;
                t[j] = sum as u64;
                carry = (sum >> 64) as u64;
            }
            let sum = top as u128 + carry as u128;
            let high = sum as u64;
            let higher = (sum >> 64) as u64;
            let factor = t[0].wrapping_mul(self.inverse) as u128;
            let mut carry = ((t[0] as u128 + factor * self.m[0] as u128) >> 64) as u64;
            for j in 1..N {
                let sum = t[j] as u128 + factor * self.m[j] as u128 + carry as u128;
                t[j - 1] = sum as u64;
                carry = (sum >> 64) as u64;
            }
            let sum = high as u128 + carry as u128;
            t[N - 1] = sum as u64;
            top = higher + (sum >> 64) as u64;
        }
        if top != 0 || !less(&t, &self.m) {
            sub_raw(&t, &self.m).0
        } else {
            t
        }
    }

    pub fn enter(&self, a: &[u64; N]) -> [u64; N] {
        self.mul(a, &self.square)
    }

    pub fn leave(&self, a: &[u64; N]) -> [u64; N] {
        let mut unit = [0u64; N];
        unit[0] = 1;
        self.mul(a, &unit)
    }

    /// 底數與結果都在 Montgomery 形式。
    pub fn pow(&self, base: &[u64; N], exponent: &[u64; N]) -> [u64; N] {
        let mut out = self.one;
        let mut started = false;
        let mut i = N * 64;
        while i > 0 {
            i -= 1;
            if started {
                out = self.mul(&out, &out);
            }
            if bit(exponent, i) {
                out = self.mul(&out, base);
                started = true;
            }
        }
        out
    }
}
