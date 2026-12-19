//! X25519（RFC 7748）：五個 51-bit limb，固定步數的 Montgomery ladder。

type Fe = [u64; 5];
const LOW: u64 = (1u64 << 51) - 1;

fn add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 5];
    for i in 0..5 {
        out[i] = a[i] + b[i];
    }
    out
}

/// a - b，先加 4p 讓每個 limb 都不會借位。
fn sub(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 5];
    out[0] = a[0] + 0x1fffffffffffb4 - b[0];
    for i in 1..5 {
        out[i] = a[i] + 0x1ffffffffffffc - b[i];
    }
    carry(&out)
}

fn carry(a: &Fe) -> Fe {
    let mut out = *a;
    for i in 0..4 {
        out[i + 1] += out[i] >> 51;
        out[i] &= LOW;
    }
    out[0] += (out[4] >> 51) * 19;
    out[4] &= LOW;
    out
}

fn wide(a: u64, b: u64) -> u128 {
    (a as u128) * (b as u128)
}

fn mul(a: &Fe, b: &Fe) -> Fe {
    let b1 = b[1] * 19;
    let b2 = b[2] * 19;
    let b3 = b[3] * 19;
    let b4 = b[4] * 19;
    let mut r = [0u128; 5];
    r[0] = wide(a[0], b[0]) + wide(a[1], b4) + wide(a[2], b3) + wide(a[3], b2) + wide(a[4], b1);
    r[1] = wide(a[0], b[1]) + wide(a[1], b[0]) + wide(a[2], b4) + wide(a[3], b3) + wide(a[4], b2);
    r[2] = wide(a[0], b[2]) + wide(a[1], b[1]) + wide(a[2], b[0]) + wide(a[3], b4) + wide(a[4], b3);
    r[3] =
        wide(a[0], b[3]) + wide(a[1], b[2]) + wide(a[2], b[1]) + wide(a[3], b[0]) + wide(a[4], b4);
    r[4] = wide(a[0], b[4])
        + wide(a[1], b[3])
        + wide(a[2], b[2])
        + wide(a[3], b[1])
        + wide(a[4], b[0]);
    let mut out = [0u64; 5];
    let mut over = 0u128;
    for i in 0..5 {
        let sum = r[i] + over;
        out[i] = (sum as u64) & LOW;
        over = sum >> 51;
    }
    out[0] += (over as u64) * 19;
    carry(&out)
}

fn scale(a: &Fe, by: u64) -> Fe {
    let mut out = [0u64; 5];
    let mut over = 0u128;
    for i in 0..5 {
        let sum = wide(a[i], by) + over;
        out[i] = (sum as u64) & LOW;
        over = sum >> 51;
    }
    out[0] += (over as u64) * 19;
    carry(&out)
}

/// a^(p-2)。p-2 = 2^255 - 21，只有第 2 與第 4 bit 是 0，步驟固定。
fn invert(a: &Fe) -> Fe {
    let mut out: Fe = [1, 0, 0, 0, 0];
    let mut bit = 255usize;
    while bit > 0 {
        bit -= 1;
        out = mul(&out, &out);
        if bit != 2 && bit != 4 {
            out = mul(&out, a);
        }
    }
    out
}

fn swap(a: &mut Fe, b: &mut Fe, choice: u64) {
    let mask = 0u64.wrapping_sub(choice);
    for i in 0..5 {
        let diff = (a[i] ^ b[i]) & mask;
        a[i] ^= diff;
        b[i] ^= diff;
    }
}

fn load(bytes: &[u8; 32]) -> Fe {
    let mut words = [0u64; 4];
    for i in 0..4 {
        for j in 0..8 {
            words[i] |= (bytes[i * 8 + j] as u64) << (8 * j as u32);
        }
    }
    [
        words[0] & LOW,
        ((words[0] >> 51) | (words[1] << 13)) & LOW,
        ((words[1] >> 38) | (words[2] << 26)) & LOW,
        ((words[2] >> 25) | (words[3] << 39)) & LOW,
        (words[3] >> 12) & LOW,
    ]
}

fn store(a: &Fe) -> [u8; 32] {
    let mut h = carry(&carry(a));
    // 加 19 看會不會越過 2^255，越過就減一次 p。
    let mut q = (h[0] + 19) >> 51;
    for i in 1..5 {
        q = (h[i] + q) >> 51;
    }
    h[0] += 19 * q;
    for i in 0..4 {
        h[i + 1] += h[i] >> 51;
        h[i] &= LOW;
    }
    h[4] &= LOW;
    let words = [
        h[0] | (h[1] << 51),
        (h[1] >> 13) | (h[2] << 38),
        (h[2] >> 26) | (h[3] << 25),
        (h[3] >> 39) | (h[4] << 12),
    ];
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&words[i].to_le_bytes());
    }
    out
}

pub fn scalar_mult(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = load(point);
    let mut x2: Fe = [1, 0, 0, 0, 0];
    let mut z2: Fe = [0; 5];
    let mut x3 = x1;
    let mut z3: Fe = [1, 0, 0, 0, 0];
    let mut swapped = 0u64;
    let mut t = 255usize;
    while t > 0 {
        t -= 1;
        let bit = ((k[t / 8] >> (t % 8) as u32) & 1) as u64;
        swapped ^= bit;
        swap(&mut x2, &mut x3, swapped);
        swap(&mut z2, &mut z3, swapped);
        swapped = bit;
        let a = add(&x2, &z2);
        let aa = mul(&a, &a);
        let b = sub(&x2, &z2);
        let bb = mul(&b, &b);
        let e = sub(&aa, &bb);
        let c = add(&x3, &z3);
        let d = sub(&x3, &z3);
        let da = mul(&d, &a);
        let cb = mul(&c, &b);
        let sum = add(&da, &cb);
        let diff = sub(&da, &cb);
        x3 = mul(&sum, &sum);
        z3 = mul(&x1, &mul(&diff, &diff));
        x2 = mul(&aa, &bb);
        z2 = mul(&e, &add(&aa, &scale(&e, 121665)));
    }
    swap(&mut x2, &mut x3, swapped);
    swap(&mut z2, &mut z3, swapped);
    store(&mul(&x2, &invert(&z2)))
}

pub fn public_key(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    scalar_mult(scalar, &base)
}

/// 對方給低階點時結果全零，TLS 1.3 規定要中止。
pub fn shared_secret(scalar: &[u8; 32], peer: &[u8; 32]) -> Option<[u8; 32]> {
    let secret = scalar_mult(scalar, peer);
    let mut any = 0u8;
    for byte in secret {
        any |= byte;
    }
    if any == 0 { None } else { Some(secret) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{array, hex, unhex};

    #[test]
    fn rfc7748_vectors() {
        let k: [u8; 32] = array(&unhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        ));
        let u: [u8; 32] = array(&unhex(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        ));
        assert_eq!(
            hex(&scalar_mult(&k, &u)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for round in 1..=1000 {
            let next = scalar_mult(&k, &u);
            u = k;
            k = next;
            if round == 1 {
                assert_eq!(
                    hex(&k),
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
                );
            }
        }
        assert_eq!(
            hex(&k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
    }

    #[test]
    fn both_sides_agree_and_low_order_points_are_refused() {
        let a = [0x11u8; 32];
        let b = [0x77u8; 32];
        assert_eq!(
            shared_secret(&a, &public_key(&b)),
            shared_secret(&b, &public_key(&a))
        );
        assert_eq!(shared_secret(&a, &[0u8; 32]), None);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(shared_secret(&a, &one), None);
    }
}
