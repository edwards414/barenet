//! 憑證解析與信任鏈驗證。只支援網站伺服器憑證需要的部分；看不懂的關鍵擴充一律拒絕。

use crate::crypto::ecdsa::{self, Curve};
use crate::crypto::rsa;
use crate::crypto::sha2::Hash;

/// DER 讀取器。長度必須用最短寫法，超出範圍就回 Err，不會越界。
#[derive(Clone, Copy)]
pub struct Der<'a> {
    data: &'a [u8],
    at: usize,
}

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;

impl<'a> Der<'a> {
    pub fn new(data: &'a [u8]) -> Der<'a> {
        Der { data, at: 0 }
    }

    fn done(&self) -> bool {
        self.at >= self.data.len()
    }

    fn peek(&self) -> Option<u8> {
        if self.done() {
            None
        } else {
            Some(self.data[self.at])
        }
    }

    /// 回傳（標籤、內容、含標頭的整段）。
    fn next(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
        let data = self.data;
        let start = self.at;
        if data.len() - start < 2 {
            return Err("DER 資料不完整".to_owned());
        }
        let tag = data[start];
        if tag & 0x1f == 0x1f {
            return Err("DER 標籤不支援".to_owned());
        }
        let first = data[start + 1] as usize;
        let mut body = start + 2;
        let mut length = first;
        if first >= 0x80 {
            let count = first & 0x7f;
            if count == 0 || count > 4 || data.len() - body < count {
                return Err("DER 長度不合法".to_owned());
            }
            length = 0;
            for i in 0..count {
                length = (length << 8) | data[body + i] as usize;
            }
            body += count;
            let minimal = if count == 1 {
                0x80
            } else {
                1usize << (8 * (count - 1)) as u32
            };
            if length < minimal {
                return Err("DER 長度不是最短寫法".to_owned());
            }
        }
        if data.len() - body < length {
            return Err("DER 內容不完整".to_owned());
        }
        self.at = body + length;
        Ok((tag, &data[body..body + length], &data[start..body + length]))
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8], String> {
        let (found, body, _) = self.next()?;
        if found != tag {
            return Err(format!("DER 標籤應為 {tag:#x}，實際是 {found:#x}"));
        }
        Ok(body)
    }

    fn finished(&self) -> Result<(), String> {
        if self.done() {
            Ok(())
        } else {
            Err("DER 後面還有多餘資料".to_owned())
        }
    }
}

#[derive(Clone, Debug)]
pub enum PublicKey {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Ec { curve: Curve, point: Vec<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    RsaPkcs1(Hash),
    RsaPss(Hash),
    Ecdsa(Hash),
}

impl PublicKey {
    pub fn verify(&self, scheme: Scheme, message: &[u8], signature: &[u8]) -> bool {
        match (self, scheme) {
            (PublicKey::Rsa { modulus, exponent }, Scheme::RsaPkcs1(hash)) => {
                match rsa::PublicKey::new(modulus, exponent) {
                    Some(key) => key.verify_pkcs1(hash, message, signature),
                    None => false,
                }
            }
            (PublicKey::Rsa { modulus, exponent }, Scheme::RsaPss(hash)) => {
                match rsa::PublicKey::new(modulus, exponent) {
                    Some(key) => key.verify_pss(hash, message, signature),
                    None => false,
                }
            }
            (PublicKey::Ec { curve, point }, Scheme::Ecdsa(hash)) => {
                match ecdsa_signature(signature) {
                    Ok((r, s)) => ecdsa::verify(*curve, point, &hash.digest(message), r, s),
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }
}

fn ecdsa_signature(signature: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let mut outer = Der::new(signature);
    let mut inner = Der::new(outer.expect(SEQUENCE)?);
    outer.finished()?;
    let r = positive(inner.expect(INTEGER)?)?;
    let s = positive(inner.expect(INTEGER)?)?;
    inner.finished()?;
    Ok((r, s))
}

/// 正整數的內容，去掉符號用的前導零。
fn positive(body: &[u8]) -> Result<&[u8], String> {
    if body.is_empty() || body[0] & 0x80 != 0 {
        return Err("整數不是正數".to_owned());
    }
    if body.len() > 1 && body[0] == 0 {
        if body[1] & 0x80 == 0 {
            return Err("整數有多餘的前導零".to_owned());
        }
        return Ok(&body[1..]);
    }
    Ok(body)
}

#[derive(Clone, Debug)]
pub struct Certificate {
    /// 被簽的那一段，含標頭。
    signed: Vec<u8>,
    scheme: Option<Scheme>,
    signature: Vec<u8>,
    issuer: Vec<u8>,
    pub subject: Vec<u8>,
    not_before: i64,
    not_after: i64,
    pub key: Option<PublicKey>,
    dns_names: Vec<String>,
    ip_names: Vec<Vec<u8>>,
    is_ca: bool,
    path_length: Option<usize>,
    may_sign_certificates: bool,
    may_sign: bool,
    serves_tls: bool,
    /// 看不懂的關鍵擴充；有的話這張憑證不能用。
    unknown_critical: bool,
}

fn oid_is(body: &[u8], expected: &[u8]) -> bool {
    body == expected
}

fn scheme_of(algorithm: &[u8]) -> Result<Option<Scheme>, String> {
    let mut reader = Der::new(algorithm);
    let oid = reader.expect(OID)?;
    const PKCS1: [u8; 8] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    const ECDSA: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];
    if oid.len() == 9 && oid[..8] == PKCS1 {
        return Ok(match oid[8] {
            0x0b => Some(Scheme::RsaPkcs1(Hash::Sha256)),
            0x0c => Some(Scheme::RsaPkcs1(Hash::Sha384)),
            0x0d => Some(Scheme::RsaPkcs1(Hash::Sha512)),
            _ => None,
        });
    }
    if oid.len() == 8 && oid[..7] == ECDSA {
        return Ok(match oid[7] {
            0x02 => Some(Scheme::Ecdsa(Hash::Sha256)),
            0x03 => Some(Scheme::Ecdsa(Hash::Sha384)),
            0x04 => Some(Scheme::Ecdsa(Hash::Sha512)),
            _ => None,
        });
    }
    Ok(None)
}

fn public_key(info: &[u8]) -> Result<Option<PublicKey>, String> {
    let mut reader = Der::new(info);
    let mut algorithm = Der::new(reader.expect(SEQUENCE)?);
    let bits = reader.expect(BIT_STRING)?;
    reader.finished()?;
    if bits.is_empty() || bits[0] != 0 {
        return Err("公鑰的位元字串不合法".to_owned());
    }
    let bits = &bits[1..];
    let oid = algorithm.expect(OID)?;
    if oid_is(oid, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]) {
        let mut outer = Der::new(bits);
        let mut inner = Der::new(outer.expect(SEQUENCE)?);
        outer.finished()?;
        let modulus = positive(inner.expect(INTEGER)?)?.to_vec();
        let exponent = positive(inner.expect(INTEGER)?)?.to_vec();
        inner.finished()?;
        return Ok(Some(PublicKey::Rsa { modulus, exponent }));
    }
    if oid_is(oid, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]) {
        let name = algorithm.expect(OID)?;
        let curve = if oid_is(name, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]) {
            Curve::P256
        } else if oid_is(name, &[0x2b, 0x81, 0x04, 0x00, 0x22]) {
            Curve::P384
        } else {
            return Ok(None);
        };
        return Ok(Some(PublicKey::Ec {
            curve,
            point: bits.to_vec(),
        }));
    }
    Ok(None)
}

/// 從 1970-01-01 起算的天數（格里曆）。
pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * shifted + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// UTCTime／GeneralizedTime 轉 Unix 秒；只收憑證規定的 `...SSZ` 寫法。
fn time(tag: u8, body: &[u8]) -> Result<i64, String> {
    let bad = || "憑證時間格式不合法".to_owned();
    let digits = match tag {
        0x17 if body.len() == 13 => 2usize,
        0x18 if body.len() == 15 => 4usize,
        _ => return Err(bad()),
    };
    if body[body.len() - 1] != b'Z' {
        return Err(bad());
    }
    let mut numbers = [0i64; 6];
    let mut at = 0usize;
    for i in 0..6 {
        let width = if i == 0 { digits } else { 2 };
        for _ in 0..width {
            if !body[at].is_ascii_digit() {
                return Err(bad());
            }
            numbers[i] = numbers[i] * 10 + (body[at] - b'0') as i64;
            at += 1;
        }
    }
    let [year, month, day, hour, minute, second] = numbers;
    let year = if digits == 4 {
        year
    } else if year < 50 {
        2000 + year
    } else {
        1900 + year
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(bad());
    }
    Ok(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

impl Certificate {
    pub fn parse(der: &[u8]) -> Result<Certificate, String> {
        let mut outer = Der::new(der);
        let mut whole = Der::new(outer.expect(SEQUENCE)?);
        outer.finished()?;
        let (tag, body, signed) = whole.next()?;
        if tag != SEQUENCE {
            return Err("憑證本文不是 SEQUENCE".to_owned());
        }
        let algorithm = whole.expect(SEQUENCE)?;
        let signature = whole.expect(BIT_STRING)?;
        whole.finished()?;
        if signature.is_empty() || signature[0] != 0 {
            return Err("憑證簽章的位元字串不合法".to_owned());
        }

        let mut tbs = Der::new(body);
        if tbs.peek() == Some(0xa0) {
            tbs.next()?;
        }
        tbs.expect(INTEGER)?;
        let inner_algorithm = tbs.expect(SEQUENCE)?;
        if inner_algorithm != algorithm {
            return Err("憑證內外的簽章演算法不一致".to_owned());
        }
        let issuer = tbs.expect(SEQUENCE)?.to_vec();
        let mut validity = Der::new(tbs.expect(SEQUENCE)?);
        let (tag, body, _) = validity.next()?;
        let not_before = time(tag, body)?;
        let (tag, body, _) = validity.next()?;
        let not_after = time(tag, body)?;
        let subject = tbs.expect(SEQUENCE)?.to_vec();
        let key = public_key(tbs.expect(SEQUENCE)?)?;

        let mut certificate = Certificate {
            signed: signed.to_vec(),
            scheme: scheme_of(algorithm)?,
            signature: signature[1..].to_vec(),
            issuer,
            subject,
            not_before,
            not_after,
            key,
            dns_names: Vec::new(),
            ip_names: Vec::new(),
            is_ca: false,
            path_length: None,
            may_sign_certificates: true,
            may_sign: true,
            serves_tls: true,
            unknown_critical: false,
        };
        while !tbs.done() {
            let (tag, body, _) = tbs.next()?;
            if tag == 0xa3 {
                let mut wrapper = Der::new(body);
                let mut list = Der::new(wrapper.expect(SEQUENCE)?);
                wrapper.finished()?;
                while !list.done() {
                    certificate.extension(list.expect(SEQUENCE)?)?;
                }
            }
        }
        Ok(certificate)
    }

    fn extension(&mut self, body: &[u8]) -> Result<(), String> {
        let mut reader = Der::new(body);
        let oid = reader.expect(OID)?;
        let mut critical = false;
        if reader.peek() == Some(0x01) {
            critical = reader.expect(0x01)? == [0xffu8];
        }
        let value = reader.expect(OCTET_STRING)?;
        reader.finished()?;
        let standard = if oid.len() == 3 && oid[0] == 0x55 && oid[1] == 0x1d {
            oid[2]
        } else {
            0
        };
        let mut value = Der::new(value);
        match standard {
            0x0f => {
                let bits = value.expect(BIT_STRING)?;
                let flags = if bits.len() > 1 { bits[1] } else { 0 };
                self.may_sign = flags & 0x80 != 0;
                self.may_sign_certificates = flags & 0x04 != 0;
            }
            0x11 => {
                let mut names = Der::new(value.expect(SEQUENCE)?);
                while !names.done() {
                    let (tag, name, _) = names.next()?;
                    match tag {
                        0x82 => {
                            if let Ok(text) = std::str::from_utf8(name) {
                                self.dns_names.push(text.to_ascii_lowercase());
                            }
                        }
                        0x87 => self.ip_names.push(name.to_vec()),
                        _ => {}
                    }
                }
            }
            0x13 => {
                let mut basic = Der::new(value.expect(SEQUENCE)?);
                if basic.peek() == Some(0x01) {
                    self.is_ca = basic.expect(0x01)? == [0xffu8];
                }
                if basic.peek() == Some(INTEGER) {
                    let number = basic.expect(INTEGER)?;
                    if number.len() != 1 || number[0] & 0x80 != 0 {
                        return Err("憑證路徑長度不合法".to_owned());
                    }
                    self.path_length = Some(number[0] as usize);
                }
            }
            0x25 => {
                let mut uses = Der::new(value.expect(SEQUENCE)?);
                self.serves_tls = false;
                while !uses.done() {
                    let usage = uses.expect(OID)?;
                    let server = [0x2bu8, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
                    let any = [0x55u8, 0x1d, 0x25, 0x00];
                    if oid_is(usage, &server) || oid_is(usage, &any) {
                        self.serves_tls = true;
                    }
                }
            }
            // 憑證政策：標成關鍵也不影響「這台是不是那個網域」。
            0x20 => {}
            _ => {
                if critical {
                    self.unknown_critical = true;
                }
            }
        }
        Ok(())
    }

    fn valid_at(&self, now: i64) -> bool {
        self.not_before <= now && now <= self.not_after
    }

    fn names_host(&self, host: &str) -> bool {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            let bytes: Vec<u8> = match ip {
                std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            return self.ip_names.contains(&bytes);
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.dns_names.iter().any(|name| dns_matches(name, &host))
    }
}

/// 萬用字元只能是最左邊完整一段，而且只代表一段。
fn dns_matches(pattern: &str, host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return match host.split_once('.') {
            Some((first, rest)) => !first.is_empty() && rest == suffix && suffix.contains('.'),
            None => false,
        };
    }
    pattern == host
}

struct Anchor {
    subject: Vec<u8>,
    key: PublicKey,
}

/// 信任的根憑證。
pub struct Roots {
    anchors: Vec<Anchor>,
}

impl Roots {
    /// 讀 PEM 合集。個別解析不了的根會跳過，一張都沒有才算失敗。
    pub fn from_pem(text: &str) -> Result<Roots, String> {
        let mut anchors = Vec::new();
        for der in pem_certificates(text) {
            if let Ok(certificate) = Certificate::parse(&der)
                && let Some(key) = certificate.key
            {
                anchors.push(Anchor {
                    subject: certificate.subject,
                    key,
                });
            }
        }
        if anchors.is_empty() {
            return Err("根憑證檔裡沒有可用的憑證".to_owned());
        }
        Ok(Roots { anchors })
    }

    /// 依序找 SSL_CERT_FILE、Debian 與 macOS 的預設位置。
    pub fn system() -> Result<Roots, String> {
        let mut paths: Vec<String> = Vec::new();
        if let Ok(path) = std::env::var("SSL_CERT_FILE")
            && !path.is_empty()
        {
            paths.push(path);
        }
        if paths.is_empty() {
            paths.push("/etc/ssl/certs/ca-certificates.crt".to_owned());
            paths.push("/etc/ssl/cert.pem".to_owned());
        }
        for path in &paths {
            if let Ok(text) = std::fs::read_to_string(path) {
                return Roots::from_pem(&text);
            }
        }
        Err(format!("找不到根憑證檔：{}", paths.join("、")))
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// `chain[0]` 是伺服器憑證，其餘是中繼，順序不拘。
    pub fn verify(&self, chain: &[Certificate], host: &str, now: i64) -> Result<(), String> {
        if chain.is_empty() {
            return Err("伺服器沒有給憑證".to_owned());
        }
        let leaf = &chain[0];
        if !leaf.names_host(host) {
            return Err(format!("憑證不是給 {host} 用的"));
        }
        if !leaf.valid_at(now) {
            return Err("伺服器憑證不在有效期內".to_owned());
        }
        if leaf.unknown_critical || !leaf.serves_tls || !leaf.may_sign {
            return Err("伺服器憑證的用途不符".to_owned());
        }
        let mut path: Vec<usize> = vec![0];
        let mut checks = 0usize;
        if self.climb(chain, &mut path, now, &mut checks) {
            Ok(())
        } else {
            Err("憑證鏈接不到信任的根憑證".to_owned())
        }
    }

    fn climb(
        &self,
        chain: &[Certificate],
        path: &mut Vec<usize>,
        now: i64,
        checks: &mut usize,
    ) -> bool {
        let current = &chain[path[path.len() - 1]];
        let Some(scheme) = current.scheme else {
            return false;
        };
        for anchor in &self.anchors {
            if anchor.subject == current.issuer {
                *checks += 1;
                if *checks > 64 {
                    return false;
                }
                if anchor
                    .key
                    .verify(scheme, &current.signed, &current.signature)
                {
                    return true;
                }
            }
        }
        if path.len() >= 8 {
            return false;
        }
        for i in 1..chain.len() {
            let parent = &chain[i];
            if path.contains(&i) || parent.subject != current.issuer {
                continue;
            }
            // 這張中繼底下已經有幾張中繼（不含伺服器憑證）。
            let below = path.len() - 1;
            let within = match parent.path_length {
                Some(limit) => below <= limit,
                None => true,
            };
            if !parent.is_ca
                || !parent.may_sign_certificates
                || parent.unknown_critical
                || !parent.serves_tls
                || !parent.valid_at(now)
                || !within
            {
                continue;
            }
            let Some(key) = &parent.key else {
                continue;
            };
            *checks += 1;
            if *checks > 64 {
                return false;
            }
            if !key.verify(scheme, &current.signed, &current.signature) {
                continue;
            }
            path.push(i);
            if self.climb(chain, path, now, checks) {
                return true;
            }
            path.pop();
        }
        false
    }
}

pub fn pem_certificates(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(encoded) = body.take()
                && let Some(der) = base64_decode(&encoded)
            {
                out.push(der);
            }
        } else if let Some(encoded) = &mut body {
            encoded.push_str(line);
        }
    }
    out
}

pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut padding = 0usize;
    let mut length = 0usize;
    for byte in text.bytes() {
        length += 1;
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            _ => return None,
        };
        if padding > 0 {
            return None;
        }
        bits = (bits << 6) | value as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1u32 << count) - 1;
        }
    }
    if !length.is_multiple_of(4) || padding > 2 || bits != 0 {
        return None;
    }
    Some(out)
}

pub fn base64_encode(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut at = 0usize;
    while at < data.len() {
        let take = (data.len() - at).min(3);
        let mut group = 0u32;
        for i in 0..3 {
            group = (group << 8) | if i < take { data[at + i] as u32 } else { 0 };
        }
        for i in 0..4usize {
            if i <= take {
                let digit = (group >> (18 - 6 * i) as u32) & 63;
                out.push(DIGITS[digit as usize] as char);
            } else {
                out.push('=');
            }
        }
        at += take;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::fixture;

    /// 測試憑證的有效期內：2027-01-01。
    const NOW: i64 = 1_798_761_600;

    fn load(names: &[&str]) -> Vec<Certificate> {
        let mut out = Vec::new();
        for name in names {
            let text = String::from_utf8(fixture(name)).unwrap();
            for der in pem_certificates(&text) {
                out.push(Certificate::parse(&der).unwrap());
            }
        }
        out
    }

    fn roots(name: &str) -> Roots {
        Roots::from_pem(&String::from_utf8(fixture(name)).unwrap()).unwrap()
    }

    #[test]
    fn every_key_kind_builds_a_chain_to_its_root() {
        for kind in ["rsa", "p256", "p384"] {
            let chain = load(&[&format!("{kind}-leaf.pem"), &format!("{kind}-ca.pem")]);
            let trusted = roots(&format!("{kind}-root.pem"));
            assert_eq!(trusted.verify(&chain, "hub.test", NOW), Ok(()), "{kind}");
            assert_eq!(trusted.verify(&chain, "a.wild.test", NOW), Ok(()));
            assert_eq!(trusted.verify(&chain, "127.0.0.1", NOW), Ok(()));
        }
    }

    #[test]
    fn wrong_host_time_root_or_missing_intermediate_is_refused() {
        let chain = load(&["rsa-leaf.pem", "rsa-ca.pem"]);
        let trusted = roots("rsa-root.pem");
        for host in ["other.test", "wild.test", "a.b.wild.test", "127.0.0.2", ""] {
            assert!(trusted.verify(&chain, host, NOW).is_err(), "{host}");
        }
        assert!(trusted.verify(&chain, "hub.test", 0).is_err());
        assert!(trusted.verify(&chain, "hub.test", 99_999_999_999).is_err());
        assert!(trusted.verify(&chain[..1], "hub.test", NOW).is_err());
        assert!(
            roots("p256-root.pem")
                .verify(&chain, "hub.test", NOW)
                .is_err()
        );
        assert!(trusted.verify(&[], "hub.test", NOW).is_err());
    }

    #[test]
    fn a_leaf_cannot_act_as_an_issuer() {
        // forged.pem 由 rsa-leaf 的金鑰簽出，那張不是 CA。
        let chain = load(&["forged.pem", "rsa-leaf.pem", "rsa-ca.pem"]);
        assert!(
            roots("rsa-root.pem")
                .verify(&chain, "hub.test", NOW)
                .is_err()
        );
    }

    #[test]
    fn any_flipped_byte_breaks_the_leaf() {
        let text = String::from_utf8(fixture("p256-leaf.pem")).unwrap();
        let der = pem_certificates(&text).remove(0);
        let trusted = roots("p256-root.pem");
        let mut rest = load(&["p256-ca.pem"]);
        for at in 0..der.len() {
            let mut bad = der.clone();
            bad[at] ^= 0x04;
            if let Ok(certificate) = Certificate::parse(&bad) {
                let mut chain = vec![certificate];
                chain.append(&mut rest.clone());
                assert!(
                    trusted.verify(&chain, "hub.test", NOW).is_err(),
                    "byte {at}"
                );
            }
        }
        rest.clear();
    }

    #[test]
    fn truncated_certificates_never_panic() {
        let text = String::from_utf8(fixture("rsa-leaf.pem")).unwrap();
        let der = pem_certificates(&text).remove(0);
        for size in 0..der.len() {
            assert!(Certificate::parse(&der[..size]).is_err());
        }
    }

    #[test]
    fn times_and_base64() {
        assert_eq!(time(0x17, b"700101000000Z"), Ok(0));
        assert_eq!(time(0x18, b"20000301000000Z"), Ok(951_868_800));
        assert!(time(0x17, b"7001010000Z").is_err());
        for size in 0..10usize {
            let data: Vec<u8> = (0..size as u8).map(|i| i.wrapping_mul(77)).collect();
            assert_eq!(base64_decode(&base64_encode(&data)), Some(data));
        }
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_decode("a==="), None);
        assert_eq!(base64_decode("ab!d"), None);
    }
}
