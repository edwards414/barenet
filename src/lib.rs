//! 只靠 std 的 TLS 1.3、HTTP/1.1、WebSocket 與 JSON。
//!
//! 同一份原始碼可以用 rustc 編，也可以用 Rattle 的 Rust 方言編（不證明模式），所以
//! 刻意不用外部套件、unsafe 與 async。密碼學沒有經過稽核，不要拿來保護真正重要的東西。

pub mod cancel;
pub mod crypto;
pub mod http;
pub mod json;
pub mod regex;
pub mod stream;
#[cfg(test)]
mod testing;
pub mod time;
pub mod tls;
pub mod url;
pub mod ws;
pub mod x509;
