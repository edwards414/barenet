//! ChaCha20-Poly1305（RFC 8439）。純加減與旋轉，沒有查表，執行時間不看資料內容。

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut start = [0u32; 16];
    start[0] = 0x61707865;
    start[1] = 0x3320646e;
    start[2] = 0x79622d32;
    start[3] = 0x6b206574;
    for i in 0..8 {
        start[4 + i] = word(key, i * 4);
    }
    start[12] = counter;
    for i in 0..3 {
        start[13 + i] = word(nonce, i * 4);
    }
    let mut s = start;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let bytes = s[i].wrapping_add(start[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }
    out
}

fn xor_stream(key: &[u8; 32], nonce: &[u8; 12], first_counter: u32, data: &mut [u8]) {
    let mut counter = first_counter;
    let mut at = 0usize;
    while at < data.len() {
        let pad = block(key, counter, nonce);
        let take = (data.len() - at).min(64);
        for i in 0..take {
            data[at + i] ^= pad[i];
        }
        at += take;
        counter = counter.wrapping_add(1);
    }
}

/// 五個 26-bit limb 的 Poly1305。
struct Poly1305 {
    r: [u64; 5],
    h: [u64; 5],
    s: [u32; 4],
}

impl Poly1305 {
    fn new(key: &[u8]) -> Poly1305 {
        Poly1305 {
            r: [
                (word(key, 0) & 0x3ffffff) as u64,
                ((word(key, 3) >> 2) & 0x3ffff03) as u64,
                ((word(key, 6) >> 4) & 0x3ffc0ff) as u64,
                ((word(key, 9) >> 6) & 0x3f03fff) as u64,
                ((word(key, 12) >> 8) & 0x00fffff) as u64,
            ],
            h: [0u64; 5],
            s: [word(key, 16), word(key, 20), word(key, 24), word(key, 28)],
        }
    }

    /// AEAD 的每一段都補零到 16 bytes，所以這裡固定吃補滿的塊。
    fn padded(&mut self, data: &[u8]) {
        let mut at = 0usize;
        while at < data.len() {
            let take = (data.len() - at).min(16);
            let mut chunk = [0u8; 16];
            chunk[..take].copy_from_slice(&data[at..at + take]);
            self.full_block(&chunk);
            at += take;
        }
    }

    fn full_block(&mut self, m: &[u8; 16]) {
        let mask = 0x3ffffffu32;
        let h0 = self.h[0] + (word(m, 0) & mask) as u64;
        let h1 = self.h[1] + ((word(m, 3) >> 2) & mask) as u64;
        let h2 = self.h[2] + ((word(m, 6) >> 4) & mask) as u64;
        let h3 = self.h[3] + ((word(m, 9) >> 6) & mask) as u64;
        let h4 = self.h[4] + ((word(m, 12) >> 8) as u64 | (1u64 << 24));
        let r = self.r;
        let (s1, s2, s3, s4) = (r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5);
        let d0 = h0 * r[0] + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r[1] + h1 * r[0] + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r[2] + h1 * r[1] + h2 * r[0] + h3 * s4 + h4 * s3;
        let d3 = h0 * r[3] + h1 * r[2] + h2 * r[1] + h3 * r[0] + h4 * s4;
        let d4 = h0 * r[4] + h1 * r[3] + h2 * r[2] + h3 * r[1] + h4 * r[0];
        let low = 0x3ffffffu64;
        let d1 = d1 + (d0 >> 26);
        let d2 = d2 + (d1 >> 26);
        let d3 = d3 + (d2 >> 26);
        let d4 = d4 + (d3 >> 26);
        let h0 = (d0 & low) + (d4 >> 26) * 5;
        self.h = [
            h0 & low,
            (d1 & low) + (h0 >> 26),
            d2 & low,
            d3 & low,
            d4 & low,
        ];
    }

    fn finish(self) -> [u8; 16] {
        let low = 0x3ffffffu64;
        let mut h = self.h;
        for _ in 0..2 {
            for i in 0..4 {
                h[i + 1] += h[i] >> 26;
                h[i] &= low;
            }
            h[0] += (h[4] >> 26) * 5;
            h[4] &= low;
        }
        h[1] += h[0] >> 26;
        h[0] &= low;
        // g = h - p；沒有借位就代表 h >= p，用遮罩選，不分支。
        let mut g = [0u64; 5];
        let mut carry = 5u64;
        for i in 0..5 {
            let sum = h[i] + carry;
            g[i] = sum & low;
            carry = sum >> 26;
        }
        let take_g = 0u64.wrapping_sub(carry & 1);
        for i in 0..5 {
            h[i] = (h[i] & !take_g) | (g[i] & take_g);
        }
        let words = [
            (h[0] | (h[1] << 26)) & 0xffffffff,
            ((h[1] >> 6) | (h[2] << 20)) & 0xffffffff,
            ((h[2] >> 12) | (h[3] << 14)) & 0xffffffff,
            ((h[3] >> 18) | (h[4] << 8)) & 0xffffffff,
        ];
        let mut out = [0u8; 16];
        let mut carry = 0u64;
        for i in 0..4 {
            let sum = words[i] + self.s[i] as u64 + carry;
            out[i * 4..i * 4 + 4].copy_from_slice(&(sum as u32).to_le_bytes());
            carry = sum >> 32;
        }
        out
    }
}

fn tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let one_time = block(key, 0, nonce);
    let mut mac = Poly1305::new(&one_time[..32]);
    mac.padded(aad);
    mac.padded(ciphertext);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.full_block(&lengths);
    mac.finish()
}

/// 就地加密，回傳認證標籤。
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    xor_stream(key, nonce, 1, data);
    tag(key, nonce, aad, data)
}

/// 先驗標籤再解密；驗不過時 `data` 保持密文。
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    expected: &[u8],
) -> bool {
    if !super::constant_time_eq(&tag(key, nonce, aad, data), expected) {
        return false;
    }
    xor_stream(key, nonce, 1, data);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{array, hex, unhex};

    #[test]
    fn rfc8439_aead_vector() {
        let key: [u8; 32] = array(&unhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ));
        let nonce: [u8; 12] = array(&unhex("070000004041424344454647"));
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut data = plain.to_vec();
        let mac = seal(&key, &nonce, &aad, &mut data);
        assert_eq!(hex(&data[..16]), "d31a8d34648e60db7b86afbc53ef7ec2");
        assert_eq!(hex(&mac), "1ae10b594f09e26a7e902ecbd0600691");
        assert!(open(&key, &nonce, &aad, &mut data, &mac));
        assert_eq!(data, plain.to_vec());
    }

    #[test]
    fn any_changed_bit_is_refused_and_the_text_stays_sealed() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        for size in [0usize, 1, 15, 16, 17, 63, 64, 65, 200] {
            let mut data: Vec<u8> = (0..size).map(|i| i as u8).collect();
            let mac = seal(&key, &nonce, b"head", &mut data);
            let sealed = data.clone();
            for i in 0..size {
                let mut bad = sealed.clone();
                bad[i] ^= 1;
                assert!(!open(&key, &nonce, b"head", &mut bad, &mac));
            }
            let mut wrong_tag = mac;
            wrong_tag[15] ^= 0x80;
            assert!(!open(&key, &nonce, b"head", &mut data, &wrong_tag));
            assert!(!open(&key, &nonce, b"heaD", &mut data, &mac));
            assert_eq!(data, sealed);
            assert!(open(&key, &nonce, b"head", &mut data, &mac));
        }
    }

    #[test]
    fn poly1305_edge_vectors() {
        // RFC 8439 附錄 A.3 第 7、8、10 組：專打進位與 2^130-5 的最後約減。
        let cases = [
            (
                "02000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffff",
                "03000000000000000000000000000000",
            ),
            (
                "01000000000000000000000000000000",
                "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000",
                "05000000000000000000000000000000",
            ),
            (
                "01000000000000000000000000000000",
                "fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe01010101010101010101010101010101",
                "00000000000000000000000000000000",
            ),
        ];
        for (r, text, expected) in cases {
            let mut key = unhex(r);
            key.extend_from_slice(&[0u8; 16]);
            let mut mac = Poly1305::new(&key);
            mac.padded(&unhex(text));
            assert_eq!(hex(&mac.finish()), expected);
        }
    }
}
