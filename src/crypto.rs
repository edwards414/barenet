//! TLS 1.3 客戶端需要的最小密碼學。只做用得到的：SHA-2、HMAC、HKDF、
//! ChaCha20-Poly1305、X25519，以及憑證驗章（RSA、ECDSA P-256／P-384）。
//!
//! 這裡是自己寫的、沒有經過外部稽核的實作。

pub mod bignum;
pub mod chacha;
pub mod ecdsa;
pub mod rsa;
pub mod sha1;
pub mod sha2;
pub mod x25519;

use std::fs::File;
use std::io::Read;

/// 從核心取亂數。讀不到就沒有安全的後備，呼叫端必須放棄。
pub fn random_bytes(out: &mut [u8]) -> Result<(), String> {
    let mut file = File::open("/dev/urandom").map_err(|e| format!("開不了 /dev/urandom：{e}"))?;
    file.read_exact(out)
        .map_err(|e| format!("讀不到系統亂數：{e}"))
}

/// 比對時間不隨內容改變，長度不同直接算不相等。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
