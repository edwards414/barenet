//! RSA 驗章：PKCS#1 v1.5（憑證鏈）與 PSS（TLS 1.3 的 CertificateVerify）。

use super::bignum::{Modulus, from_be, less, to_be};
use super::sha2::Hash;

pub struct PublicKey {
    /// 去掉前導零的大端模數。
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

impl PublicKey {
    /// 只收 2048 到 4096 bits 的奇數模數，指數要是 3 以上的奇數且不超過 64 bits。
    pub fn new(modulus: &[u8], exponent: &[u8]) -> Option<PublicKey> {
        let modulus = trim(modulus);
        let exponent = trim(exponent);
        if modulus.len() < 256 || modulus.len() > 512 || modulus[modulus.len() - 1] & 1 == 0 {
            return None;
        }
        if exponent.is_empty() || exponent.len() > 8 || exponent[exponent.len() - 1] & 1 == 0 {
            return None;
        }
        if exponent.len() == 1 && exponent[0] < 3 {
            return None;
        }
        Some(PublicKey {
            modulus: modulus.to_vec(),
            exponent: exponent.to_vec(),
        })
    }

    fn recover(&self, signature: &[u8]) -> Option<Vec<u8>> {
        if signature.len() != self.modulus.len() {
            return None;
        }
        if self.modulus.len() <= 256 {
            recover::<32>(&self.modulus, &self.exponent, signature)
        } else {
            recover::<64>(&self.modulus, &self.exponent, signature)
        }
    }

    pub fn verify_pkcs1(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        let Some(actual) = self.recover(signature) else {
            return false;
        };
        let prefix: &[u8] = match hash {
            Hash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Hash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Hash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        };
        // 整塊重建再比對，不去解析對方給的填充，避開寬鬆解析的偽造手法。
        let digest = hash.digest(message);
        let tail = prefix.len() + digest.len();
        let mut expected = vec![0xffu8; self.modulus.len()];
        let size = expected.len();
        expected[0] = 0;
        expected[1] = 1;
        expected[size - tail - 1] = 0;
        expected[size - tail..size - digest.len()].copy_from_slice(prefix);
        expected[size - digest.len()..].copy_from_slice(&digest);
        actual == expected
    }

    /// salt 長度固定等於雜湊長度，跟 TLS 1.3 的規定一樣。
    pub fn verify_pss(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        let Some(recovered) = self.recover(signature) else {
            return false;
        };
        let top = self.modulus[0];
        let modulus_bits = self.modulus.len() * 8 - top.leading_zeros() as usize;
        let encoded_bits = modulus_bits - 1;
        let encoded_length = encoded_bits.div_ceil(8);
        let skip = recovered.len() - encoded_length;
        for i in 0..skip {
            if recovered[i] != 0 {
                return false;
            }
        }
        let encoded = &recovered[skip..];
        let size = hash.size();
        if encoded_length < 2 * size + 2 || encoded[encoded_length - 1] != 0xbc {
            return false;
        }
        let mask_length = encoded_length - size - 1;
        let expected = &encoded[mask_length..mask_length + size];
        let unused = (encoded_length * 8 - encoded_bits) as u32;
        let keep = 0xffu8 >> unused;
        if encoded[0] & !keep != 0 {
            return false;
        }
        let mut block = mask(hash, expected, mask_length);
        for i in 0..mask_length {
            block[i] ^= encoded[i];
        }
        block[0] &= keep;
        let salt_at = mask_length - size;
        for i in 0..salt_at - 1 {
            if block[i] != 0 {
                return false;
            }
        }
        if block[salt_at - 1] != 1 {
            return false;
        }
        let mut again = vec![0u8; 8];
        again.extend_from_slice(&hash.digest(message));
        again.extend_from_slice(&block[salt_at..]);
        hash.digest(&again) == expected
    }
}

fn trim(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    &bytes[start..]
}

fn recover<const N: usize>(modulus: &[u8], exponent: &[u8], signature: &[u8]) -> Option<Vec<u8>> {
    let field = Modulus::<N>::new(from_be::<N>(modulus)?)?;
    let value = from_be::<N>(signature)?;
    if !less(&value, &field.m) {
        return None;
    }
    let power = field.pow(&field.enter(&value), &from_be::<N>(exponent)?);
    Some(to_be(&field.leave(&power), modulus.len()))
}

/// MGF1。
fn mask(hash: Hash, seed: &[u8], length: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut counter = 0u32;
    while out.len() < length {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hash.digest(&input));
        counter += 1;
    }
    out.truncate(length);
    out
}
