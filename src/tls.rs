//! TLS 1.3 客戶端（RFC 8446）。
//!
//! 只提供一組參數：X25519、TLS_CHACHA20_POLY1305_SHA256。不做 1.2、不做 0-RTT、
//! 不做連線恢復，也不支援用戶端憑證。伺服器不接受這組就直接失敗，不會降級。

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::crypto::ecdsa::Curve;
use crate::crypto::sha2::{Hash, Sha256, hkdf_expand, hkdf_extract, hmac_sha256, sha256};
use crate::crypto::{chacha, constant_time_eq, random_bytes, x25519};
use crate::x509::{Certificate, PublicKey, Roots, Scheme};

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;
const KEY_UPDATE: u8 = 24;

const CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const MAX_PLAINTEXT: usize = 16384;
const MAX_HANDSHAKE_MESSAGE: usize = 128 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsError {
    Timeout,
    /// 對方送了 close_notify，正常收線。
    Closed,
    /// TCP 斷了卻沒有 close_notify，內容可能被截斷。
    Truncated,
    Io(String),
    Alert(u8),
    Protocol(String),
    Certificate(String),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::Timeout => f.write_str("逾時"),
            TlsError::Closed => f.write_str("對方已關閉連線"),
            TlsError::Truncated => f.write_str("連線中途斷掉"),
            TlsError::Io(what) => f.write_str(&format!("連線錯誤：{what}")),
            TlsError::Alert(code) => f.write_str(&format!("對方回 TLS 警示 {code}")),
            TlsError::Protocol(what) => f.write_str(&format!("TLS 協定錯誤：{what}")),
            TlsError::Certificate(what) => f.write_str(&format!("憑證驗證失敗：{what}")),
        }
    }
}

impl std::error::Error for TlsError {}

fn protocol(what: &str) -> TlsError {
    TlsError::Protocol(what.to_owned())
}

pub(crate) fn io_error(error: std::io::Error) -> TlsError {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => TlsError::Timeout,
        _ => TlsError::Io(error.to_string()),
    }
}

/// 讀之前把剩餘時間設進 socket；已經過期就不讀。
pub(crate) fn arm_read(tcp: &TcpStream, deadline: Option<Instant>) -> Result<(), TlsError> {
    let timeout: Option<Duration> = match deadline {
        Some(deadline) => {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(TlsError::Timeout);
            }
            Some(left)
        }
        None => None,
    };
    tcp.set_read_timeout(timeout).map_err(io_error)
}

// ---- 金鑰

fn expand_label(secret: &[u8; 32], label: &str, context: &[u8], length: usize) -> Vec<u8> {
    let mut info: Vec<u8> = Vec::new();
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, length)
}

fn expand_32(secret: &[u8; 32], label: &str, context: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&expand_label(secret, label, context, 32));
    out
}

struct Keys {
    secret: [u8; 32],
    key: [u8; 32],
    iv: [u8; 12],
    sequence: u64,
}

impl Keys {
    fn new(secret: [u8; 32]) -> Keys {
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&expand_label(&secret, "iv", &[], 12));
        Keys {
            secret,
            key: expand_32(&secret, "key", &[]),
            iv,
            sequence: 0,
        }
    }

    /// 每筆 record 用一次。序號用完前必定早就換鑰了，真的用完就拒絕。
    fn nonce(&mut self) -> Result<[u8; 12], TlsError> {
        if self.sequence == u64::MAX {
            return Err(protocol("record 序號用完"));
        }
        let mut nonce = self.iv;
        let counter = self.sequence.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= counter[i];
        }
        self.sequence += 1;
        Ok(nonce)
    }

    fn advance(&mut self) {
        *self = Keys::new(expand_32(&self.secret, "traffic upd", &[]));
    }
}

/// 把一筆明文包成加密 record，接在 `out` 後面。
fn seal_record(keys: &mut Keys, kind: u8, data: &[u8], out: &mut Vec<u8>) -> Result<(), TlsError> {
    let length = data.len() + 1 + 16;
    let mut header = [APPLICATION_DATA, 3, 3, 0, 0];
    header[3..5].copy_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&header);
    let start = out.len();
    out.extend_from_slice(data);
    out.push(kind);
    let nonce = keys.nonce()?;
    let tag = chacha::seal(&keys.key, &nonce, &header, &mut out[start..]);
    out.extend_from_slice(&tag);
    Ok(())
}

// ---- record 層

struct RecordReader {
    tcp: TcpStream,
    raw: Vec<u8>,
    keys: Option<Keys>,
    /// 握手期間允許的 CCS 次數；結束後歸零。
    spare_ccs: u8,
}

impl RecordReader {
    fn fill(&mut self, deadline: Option<Instant>) -> Result<(), TlsError> {
        arm_read(&self.tcp, deadline)?;
        self.fill_now()
    }

    fn fill_now(&mut self) -> Result<(), TlsError> {
        let mut chunk = [0u8; 8192];
        loop {
            match self.tcp.read(&mut chunk) {
                Ok(0) => return Err(TlsError::Truncated),
                Ok(count) => {
                    self.raw.extend_from_slice(&chunk[..count]);
                    return Ok(());
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(io_error(error)),
            }
        }
    }

    /// 緩衝區裡有完整的一筆就取出來；逾時不會丟掉讀到一半的資料。
    fn take(&mut self) -> Result<Option<(u8, Vec<u8>)>, TlsError> {
        loop {
            if self.raw.len() < 5 {
                return Ok(None);
            }
            let mut header = [0u8; 5];
            header.copy_from_slice(&self.raw[..5]);
            let kind = header[0];
            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            let limit = if self.keys.is_some() {
                MAX_PLAINTEXT + 256
            } else {
                MAX_PLAINTEXT
            };
            if header[1] != 3 || !(CHANGE_CIPHER_SPEC..=APPLICATION_DATA).contains(&kind) {
                return Err(protocol("收到的不是 TLS record"));
            }
            if length > limit {
                return Err(protocol("record 太長"));
            }
            if self.raw.len() < 5 + length {
                return Ok(None);
            }
            let mut body = self.raw[5..5 + length].to_vec();
            self.raw.drain(..5 + length);
            if kind == CHANGE_CIPHER_SPEC {
                if self.spare_ccs == 0 || body != [1u8] {
                    return Err(protocol("不該出現的 change_cipher_spec"));
                }
                self.spare_ccs -= 1;
                continue;
            }
            let mut kind = kind;
            if let Some(keys) = &mut self.keys {
                if kind != APPLICATION_DATA || length < 17 {
                    return Err(protocol("加密階段收到未加密的 record"));
                }
                let tag = body.split_off(length - 16);
                let nonce = keys.nonce()?;
                if !chacha::open(&keys.key, &nonce, &header, &mut body, &tag) {
                    return Err(protocol("record 認證失敗"));
                }
                while !body.is_empty() && body[body.len() - 1] == 0 {
                    body.pop();
                }
                match body.pop() {
                    Some(inner) => kind = inner,
                    None => return Err(protocol("record 沒有內容型別")),
                }
                if body.len() > MAX_PLAINTEXT {
                    return Err(protocol("record 明文太長"));
                }
            }
            if kind == ALERT {
                if body.len() != 2 {
                    return Err(protocol("警示長度不對"));
                }
                return Err(if body[1] == 0 {
                    TlsError::Closed
                } else {
                    TlsError::Alert(body[1])
                });
            }
            if body.is_empty() && kind != APPLICATION_DATA {
                return Err(protocol("空的 record"));
            }
            return Ok(Some((kind, body)));
        }
    }

    fn next(&mut self, deadline: Option<Instant>) -> Result<(u8, Vec<u8>), TlsError> {
        loop {
            if let Some(record) = self.take()? {
                return Ok(record);
            }
            self.fill(deadline)?;
        }
    }
}

// ---- 握手訊息

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], TlsError> {
        let data = self.data;
        if data.len() < count {
            return Err(protocol("握手訊息不完整"));
        }
        self.data = &data[count..];
        Ok(&data[..count])
    }

    fn number(&mut self, size: usize) -> Result<usize, TlsError> {
        let mut value = 0usize;
        for byte in self.take(size)? {
            value = (value << 8) | *byte as usize;
        }
        Ok(value)
    }

    /// 前面帶 `size` bytes 長度的欄位。
    fn vector(&mut self, size: usize) -> Result<&'a [u8], TlsError> {
        let length = self.number(size)?;
        self.take(length)
    }

    fn finished(&self) -> Result<(), TlsError> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(protocol("握手訊息有多餘資料"))
        }
    }
}

/// 從累積的位元組取出一則完整的握手訊息（含 4 bytes 標頭）。
fn take_message(pending: &mut Vec<u8>) -> Result<Option<Vec<u8>>, TlsError> {
    if pending.len() < 4 {
        return Ok(None);
    }
    let length = ((pending[1] as usize) << 16) | ((pending[2] as usize) << 8) | pending[3] as usize;
    if length > MAX_HANDSHAKE_MESSAGE {
        return Err(protocol("握手訊息太長"));
    }
    if pending.len() < 4 + length {
        return Ok(None);
    }
    let message = pending[..4 + length].to_vec();
    pending.drain(..4 + length);
    Ok(Some(message))
}

fn next_message(
    records: &mut RecordReader,
    pending: &mut Vec<u8>,
    expected: u8,
    deadline: Instant,
) -> Result<Vec<u8>, TlsError> {
    loop {
        if let Some(message) = take_message(pending)? {
            if message[0] != expected {
                return Err(TlsError::Protocol(format!(
                    "握手順序不對：等第 {expected} 類訊息，收到第 {} 類",
                    message[0]
                )));
            }
            return Ok(message);
        }
        let (kind, body) = records.next(Some(deadline))?;
        if kind != HANDSHAKE {
            return Err(protocol("握手期間收到其他資料"));
        }
        pending.extend_from_slice(&body);
    }
}

fn put_vector(out: &mut Vec<u8>, size: usize, body: &[u8]) {
    let length = (body.len() as u32).to_be_bytes();
    out.extend_from_slice(&length[4 - size..]);
    out.extend_from_slice(body);
}

fn put_extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    put_vector(out, 2, body);
}

fn client_hello(
    host: &str,
    alpn: &[&str],
    random: &[u8; 32],
    session: &[u8; 32],
    share: &[u8; 32],
) -> Vec<u8> {
    let mut extensions: Vec<u8> = Vec::new();
    if host.parse::<IpAddr>().is_err() {
        let mut entry = vec![0u8];
        put_vector(&mut entry, 2, host.trim_end_matches('.').as_bytes());
        let mut list: Vec<u8> = Vec::new();
        put_vector(&mut list, 2, &entry);
        put_extension(&mut extensions, 0, &list);
    }
    // supported_groups：x25519。
    put_extension(&mut extensions, 10, &[0, 2, 0, 0x1d]);
    // 前五個可用在 CertificateVerify；後三個 PKCS#1 只用在憑證鏈。
    put_extension(
        &mut extensions,
        13,
        &[
            0, 16, 0x04, 0x03, 0x08, 0x04, 0x05, 0x03, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05,
            0x01, 0x06, 0x01,
        ],
    );
    if !alpn.is_empty() {
        let mut names: Vec<u8> = Vec::new();
        for name in alpn {
            put_vector(&mut names, 1, name.as_bytes());
        }
        let mut list: Vec<u8> = Vec::new();
        put_vector(&mut list, 2, &names);
        put_extension(&mut extensions, 16, &list);
    }
    // supported_versions：只有 1.3。
    put_extension(&mut extensions, 43, &[2, 3, 4]);
    let mut entry = vec![0u8, 0x1d];
    put_vector(&mut entry, 2, share);
    let mut shares: Vec<u8> = Vec::new();
    put_vector(&mut shares, 2, &entry);
    put_extension(&mut extensions, 51, &shares);

    let mut body = vec![3u8, 3];
    body.extend_from_slice(random);
    put_vector(&mut body, 1, session);
    put_vector(&mut body, 2, &CHACHA20_POLY1305_SHA256.to_be_bytes());
    put_vector(&mut body, 1, &[0]);
    put_vector(&mut body, 2, &extensions);
    let mut message = vec![1u8];
    put_vector(&mut message, 3, &body);
    message
}

/// 驗完固定欄位後回傳伺服器的 X25519 公鑰。
fn server_share(message: &[u8], session: &[u8; 32]) -> Result<[u8; 32], TlsError> {
    let mut reader = Cursor {
        data: &message[4..],
    };
    if reader.number(2)? != 0x0303 {
        return Err(protocol("伺服器版本欄位不對"));
    }
    let random = reader.take(32)?;
    if random == sha256(b"HelloRetryRequest") {
        return Err(protocol("伺服器不接受 X25519"));
    }
    if reader.vector(1)? != session {
        return Err(protocol("伺服器沒有照抄 session id"));
    }
    if reader.number(2)? != CHACHA20_POLY1305_SHA256 as usize || reader.number(1)? != 0 {
        return Err(protocol("伺服器選了沒提供的加密套件"));
    }
    let mut extensions = Cursor {
        data: reader.vector(2)?,
    };
    reader.finished()?;
    let mut version = false;
    let mut share: Option<[u8; 32]> = None;
    while !extensions.data.is_empty() {
        let kind = extensions.number(2)?;
        let mut body = Cursor {
            data: extensions.vector(2)?,
        };
        match kind {
            43 => {
                version = body.number(2)? == 0x0304;
                body.finished()?;
            }
            51 => {
                if share.is_some() || body.number(2)? != 0x001d {
                    return Err(protocol("伺服器的金鑰交換參數不對"));
                }
                let point = body.vector(2)?;
                body.finished()?;
                if point.len() != 32 {
                    return Err(protocol("X25519 公鑰長度不對"));
                }
                let mut copy = [0u8; 32];
                copy.copy_from_slice(point);
                share = Some(copy);
            }
            _ => return Err(protocol("ServerHello 有沒要求過的擴充")),
        }
    }
    match share {
        Some(share) if version => Ok(share),
        _ => Err(protocol("伺服器不支援 TLS 1.3")),
    }
}

fn chosen_protocol(message: &[u8], offered: &[&str]) -> Result<Option<String>, TlsError> {
    let mut reader = Cursor {
        data: &message[4..],
    };
    let mut extensions = Cursor {
        data: reader.vector(2)?,
    };
    reader.finished()?;
    let mut chosen: Option<String> = None;
    while !extensions.data.is_empty() {
        let kind = extensions.number(2)?;
        let body = extensions.vector(2)?;
        if kind == 16 {
            let mut outer = Cursor { data: body };
            let mut names = Cursor {
                data: outer.vector(2)?,
            };
            outer.finished()?;
            let name = names.vector(1)?;
            names.finished()?;
            for candidate in offered {
                if candidate.as_bytes() == name {
                    chosen = Some((*candidate).to_owned());
                }
            }
            if chosen.is_none() {
                return Err(protocol("伺服器選了沒提供的 ALPN"));
            }
        }
    }
    Ok(chosen)
}

fn certificates(message: &[u8]) -> Result<Vec<Certificate>, TlsError> {
    let mut reader = Cursor {
        data: &message[4..],
    };
    if !reader.vector(1)?.is_empty() {
        return Err(protocol("伺服器憑證帶了 context"));
    }
    let mut list = Cursor {
        data: reader.vector(3)?,
    };
    reader.finished()?;
    let mut out: Vec<Certificate> = Vec::new();
    let mut count = 0usize;
    while !list.data.is_empty() {
        let der = list.vector(3)?;
        list.vector(2)?;
        count += 1;
        if count > 16 {
            return Err(protocol("伺服器給了太多憑證"));
        }
        match Certificate::parse(der) {
            Ok(certificate) => out.push(certificate),
            Err(what) if count == 1 => return Err(TlsError::Certificate(what)),
            // 看不懂的中繼憑證略過，鏈接不起來自然會失敗。
            Err(_) => {}
        }
    }
    if out.is_empty() {
        return Err(TlsError::Certificate("伺服器沒有給憑證".to_owned()));
    }
    Ok(out)
}

fn check_signature(message: &[u8], key: &PublicKey, transcript: &[u8; 32]) -> Result<(), TlsError> {
    let mut reader = Cursor {
        data: &message[4..],
    };
    let scheme = reader.number(2)?;
    let signature = reader.vector(2)?;
    reader.finished()?;
    let curve = match key {
        PublicKey::Ec { curve, .. } => Some(*curve),
        PublicKey::Rsa { .. } => None,
    };
    let scheme = match (scheme, curve) {
        (0x0804, None) => Scheme::RsaPss(Hash::Sha256),
        (0x0805, None) => Scheme::RsaPss(Hash::Sha384),
        (0x0806, None) => Scheme::RsaPss(Hash::Sha512),
        (0x0403, Some(Curve::P256)) => Scheme::Ecdsa(Hash::Sha256),
        (0x0503, Some(Curve::P384)) => Scheme::Ecdsa(Hash::Sha384),
        _ => return Err(protocol("伺服器的簽章演算法不符")),
    };
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    content.extend_from_slice(transcript);
    if key.verify(scheme, &content, signature) {
        Ok(())
    } else {
        Err(TlsError::Certificate(
            "伺服器證明不了自己持有私鑰".to_owned(),
        ))
    }
}

fn now_seconds() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_secs() as i64,
        Err(_) => 0,
    }
}

pub struct Session {
    pub reader: TlsReader,
    pub writer: TlsWriter,
    pub protocol: Option<String>,
}

/// 在已連上的 TCP 上完成握手。`deadline` 管整個握手，之後的讀取各自給期限。
pub fn connect(
    tcp: TcpStream,
    host: &str,
    roots: &Roots,
    alpn: &[&str],
    deadline: Instant,
) -> Result<Session, TlsError> {
    let mut private = [0u8; 32];
    let mut random = [0u8; 32];
    let mut session = [0u8; 32];
    for target in [&mut private, &mut random, &mut session] {
        random_bytes(target).map_err(TlsError::Io)?;
    }
    let hello = client_hello(host, alpn, &random, &session, &x25519::public_key(&private));
    let mut transcript = Sha256::new();
    transcript.update(&hello);
    let mut first = vec![HANDSHAKE, 3, 1];
    put_vector(&mut first, 2, &hello);
    let mut output = tcp.try_clone().map_err(io_error)?;
    output.write_all(&first).map_err(io_error)?;

    let mut records = RecordReader {
        tcp,
        raw: Vec::new(),
        keys: None,
        spare_ccs: 2,
    };
    let mut pending: Vec<u8> = Vec::new();
    let message = next_message(&mut records, &mut pending, SERVER_HELLO, deadline)?;
    let share = server_share(&message, &session)?;
    if !pending.is_empty() {
        return Err(protocol("換金鑰時還有未處理的握手資料"));
    }
    transcript.update(&message);
    let Some(shared) = x25519::shared_secret(&private, &share) else {
        return Err(protocol("伺服器給了無效的 X25519 公鑰"));
    };

    let empty = sha256(&[]);
    let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
    let handshake = hkdf_extract(&expand_32(&early, "derived", &empty), &shared);
    let hello_hash = transcript.clone().finish();
    let client_handshake = expand_32(&handshake, "c hs traffic", &hello_hash);
    let server_handshake = expand_32(&handshake, "s hs traffic", &hello_hash);
    let master = hkdf_extract(&expand_32(&handshake, "derived", &empty), &[0u8; 32]);
    records.keys = Some(Keys::new(server_handshake));

    let message = next_message(&mut records, &mut pending, ENCRYPTED_EXTENSIONS, deadline)?;
    let protocol_name = chosen_protocol(&message, alpn)?;
    transcript.update(&message);

    let message = next_message(&mut records, &mut pending, CERTIFICATE, deadline)?;
    let chain = certificates(&message)?;
    transcript.update(&message);

    let message = next_message(&mut records, &mut pending, CERTIFICATE_VERIFY, deadline)?;
    roots
        .verify(&chain, host, now_seconds())
        .map_err(TlsError::Certificate)?;
    let Some(key) = &chain[0].key else {
        return Err(TlsError::Certificate("伺服器公鑰種類不支援".to_owned()));
    };
    check_signature(&message, key, &transcript.clone().finish())?;
    transcript.update(&message);

    let message = next_message(&mut records, &mut pending, FINISHED, deadline)?;
    let expected = hmac_sha256(
        &expand_32(&server_handshake, "finished", &[]),
        &transcript.clone().finish(),
    );
    if !constant_time_eq(&message[4..], &expected) {
        return Err(protocol("伺服器的 Finished 不對"));
    }
    if !pending.is_empty() {
        return Err(protocol("換金鑰時還有未處理的握手資料"));
    }
    transcript.update(&message);
    let finished_hash = transcript.finish();
    records.keys = Some(Keys::new(expand_32(
        &master,
        "s ap traffic",
        &finished_hash,
    )));
    records.spare_ccs = 0;

    // 先送一個相容用的 CCS，再送我方 Finished。
    let mut last = vec![CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];
    let mut answer = vec![FINISHED];
    let proof = hmac_sha256(
        &expand_32(&client_handshake, "finished", &[]),
        &finished_hash,
    );
    put_vector(&mut answer, 3, &proof);
    seal_record(
        &mut Keys::new(client_handshake),
        HANDSHAKE,
        &answer,
        &mut last,
    )?;
    output.write_all(&last).map_err(io_error)?;

    let update_requested = Arc::new(AtomicBool::new(false));
    Ok(Session {
        reader: TlsReader {
            records,
            plain: Vec::new(),
            at: 0,
            messages: Vec::new(),
            update_requested: Arc::clone(&update_requested),
        },
        writer: TlsWriter {
            tcp: output,
            keys: Keys::new(expand_32(&master, "c ap traffic", &finished_hash)),
            update_requested,
            buffer: Vec::new(),
        },
        protocol: protocol_name,
    })
}

pub struct TlsReader {
    records: RecordReader,
    plain: Vec<u8>,
    at: usize,
    messages: Vec<u8>,
    update_requested: Arc<AtomicBool>,
}

impl TlsReader {
    pub fn tcp(&self) -> &TcpStream {
        &self.records.tcp
    }

    /// 至少讀到 1 byte 才回來；正常收線回 0。逾時後可以再讀，不會掉資料。
    pub fn read(&mut self, out: &mut [u8], deadline: Option<Instant>) -> Result<usize, TlsError> {
        loop {
            let left = self.plain.len() - self.at;
            if left > 0 {
                let count = left.min(out.len());
                out[..count].copy_from_slice(&self.plain[self.at..self.at + count]);
                self.at += count;
                return Ok(count);
            }
            match self.records.next(deadline) {
                Ok((kind, body)) => self.accept(kind, body)?,
                Err(TlsError::Closed) => return Ok(0),
                Err(error) => return Err(error),
            }
        }
    }

    fn accept(&mut self, kind: u8, body: Vec<u8>) -> Result<(), TlsError> {
        if kind == APPLICATION_DATA && self.messages.is_empty() {
            self.plain = body;
            self.at = 0;
            return Ok(());
        }
        if kind != HANDSHAKE {
            return Err(protocol("握手後收到無法處理的資料"));
        }
        self.messages.extend_from_slice(&body);
        while let Some(message) = take_message(&mut self.messages)? {
            match message[0] {
                // 不做連線恢復，票券直接丟掉。
                NEW_SESSION_TICKET => {}
                KEY_UPDATE => {
                    if message.len() != 5 || message[4] > 1 || !self.messages.is_empty() {
                        return Err(protocol("KeyUpdate 格式不對"));
                    }
                    if let Some(keys) = &mut self.records.keys {
                        keys.advance();
                    }
                    if message[4] == 1 {
                        self.update_requested.store(true, Ordering::Release);
                    }
                }
                _ => return Err(protocol("握手後收到無法處理的訊息")),
            }
        }
        Ok(())
    }

    /// 閒置連線重用前的檢查：順手處理票券，只要對方關線或多送資料就回 false。不會等待。
    pub fn still_idle(&mut self) -> bool {
        if self.at < self.plain.len() || self.tcp().set_nonblocking(true).is_err() {
            return false;
        }
        let alive = loop {
            match self.records.take() {
                Ok(Some((HANDSHAKE, body))) => {
                    if self.accept(HANDSHAKE, body).is_err() {
                        break false;
                    }
                }
                Ok(Some(_)) => break false,
                Ok(None) => match self.records.fill_now() {
                    Ok(()) => {}
                    Err(TlsError::Timeout) => break true,
                    Err(_) => break false,
                },
                Err(_) => break false,
            }
        };
        self.tcp().set_nonblocking(false).is_ok() && alive
    }
}

pub struct TlsWriter {
    tcp: TcpStream,
    keys: Keys,
    update_requested: Arc<AtomicBool>,
    buffer: Vec<u8>,
}

impl TlsWriter {
    /// 加密後一次寫出，小請求只會有一次系統呼叫。
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
        self.buffer.clear();
        if self.update_requested.swap(false, Ordering::AcqRel) {
            seal_record(
                &mut self.keys,
                HANDSHAKE,
                &[KEY_UPDATE, 0, 0, 1, 0],
                &mut self.buffer,
            )?;
            self.keys.advance();
        }
        let mut at = 0usize;
        while at < data.len() {
            let take = (data.len() - at).min(MAX_PLAINTEXT);
            seal_record(
                &mut self.keys,
                APPLICATION_DATA,
                &data[at..at + take],
                &mut self.buffer,
            )?;
            at += take;
        }
        self.tcp.write_all(&self.buffer).map_err(io_error)
    }

    /// 盡力通知對方收線；失敗也無妨，反正連線要丟了。
    pub fn close(&mut self) {
        self.buffer.clear();
        if seal_record(&mut self.keys, ALERT, &[1, 0], &mut self.buffer).is_ok() {
            let _ = self.tcp.write_all(&self.buffer);
        }
        let _ = self.tcp.shutdown(Shutdown::Write);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{array, hex, unhex};
    use std::net::TcpListener;

    /// RFC 8448 第 3 節的真實握手：從共享祕密一路算到各階段的流量祕密。
    #[test]
    fn rfc8448_key_schedule() {
        let private: [u8; 32] = array(&unhex(
            "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005",
        ));
        let peer: [u8; 32] = array(&unhex(
            "c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f",
        ));
        let shared = x25519::shared_secret(&private, &peer).unwrap();
        assert_eq!(
            hex(&shared),
            "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"
        );
        let empty = sha256(&[]);
        let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
        assert_eq!(
            hex(&early),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
        let handshake = hkdf_extract(&expand_32(&early, "derived", &empty), &shared);
        assert_eq!(
            hex(&handshake),
            "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
        );
        let master = hkdf_extract(&expand_32(&handshake, "derived", &empty), &[0u8; 32]);
        assert_eq!(
            hex(&master),
            "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
        );
    }

    #[test]
    fn records_survive_a_round_trip_and_refuse_replay() {
        let mut sender = Keys::new([3u8; 32]);
        let mut wire: Vec<u8> = Vec::new();
        seal_record(&mut sender, APPLICATION_DATA, b"one", &mut wire).unwrap();
        let first = wire.clone();
        seal_record(&mut sender, HANDSHAKE, b"two", &mut wire).unwrap();
        wire.extend_from_slice(&first);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut reader = RecordReader {
            tcp,
            raw: Vec::new(),
            keys: Some(Keys::new([3u8; 32])),
            spare_ccs: 0,
        };
        // 一次只給一個 byte，收齊之前都要回 None。
        let mut got: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut failed = false;
        for byte in wire {
            reader.raw.push(byte);
            match reader.take() {
                Ok(Some(record)) => got.push(record),
                Ok(None) => {}
                Err(_) => failed = true,
            }
        }
        assert_eq!(
            got,
            vec![
                (APPLICATION_DATA, b"one".to_vec()),
                (HANDSHAKE, b"two".to_vec())
            ]
        );
        assert!(failed, "重放第一筆必須被拒絕");
    }

    #[test]
    fn a_server_that_talks_nonsense_gets_an_error() {
        let answers: [&[u8]; 5] = [
            b"HTTP/1.1 400 Bad Request\r\n\r\n",
            &[21, 3, 3, 0, 2, 2, 40],
            &[22, 3, 3, 0, 4, 11, 0, 0, 0],
            &[22, 3, 3, 0xff, 0xff],
            b"",
        ];
        for answer in answers {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let answer = answer.to_vec();
            let server = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().unwrap();
                let mut hello = [0u8; 2048];
                let _ = tcp.read(&mut hello);
                let _ = tcp.write_all(&answer);
            });
            let pem = String::from_utf8(crate::testing::fixture("rsa-root.pem")).unwrap();
            let roots = Roots::from_pem(&pem).unwrap();
            let tcp = TcpStream::connect(address).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            assert!(connect(tcp, "hub.test", &roots, &[], deadline).is_err());
            let _ = server.join();
        }
    }
}
