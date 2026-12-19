//! http(s)／ws(s) 網址與表單編碼，只做客戶端用得到的部分。

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    /// 小寫；IPv6 不含方括號。
    pub host: String,
    pub port: u16,
    /// 一定以 `/` 開頭。
    pub path: String,
    pub query: Option<String>,
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "https" | "wss" => Some(443),
        "http" | "ws" => Some(80),
        _ => None,
    }
}

/// 網址裡不該直接出現的字元改成 %XX，已經編碼過的不重複編。
fn escape(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        let bad = byte <= b' ' || byte >= 0x7f || matches!(byte, b'"' | b'<' | b'>' | b'`');
        if bad {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push(byte as char);
        }
    }
    out
}

fn clean_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let mut slash = false;
    for part in path.split('/').skip(1) {
        slash = part.is_empty() || part == "." || part == "..";
        if part == ".." {
            parts.pop();
        } else if part != "." && !part.is_empty() {
            parts.push(part);
        }
    }
    let mut out = String::new();
    for part in &parts {
        out.push('/');
        out.push_str(part);
    }
    if slash || parts.is_empty() {
        out.push('/');
    }
    out
}

impl Url {
    pub fn parse(text: &str) -> Result<Url, String> {
        let text = text.trim();
        let bad = || format!("網址不合法：{text}");
        let Some((scheme, rest)) = text.split_once("://") else {
            return Err(bad());
        };
        let scheme = scheme.to_ascii_lowercase();
        let Some(default) = default_port(&scheme) else {
            return Err(format!("不支援的網址種類：{scheme}"));
        };
        let rest = rest.split('#').next().unwrap_or("");
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = (&rest[..end], &rest[end..]);
        // 不收網址裡的帳密，免得 `https://好網站@壞網站` 這種寫法混進來。
        if authority.contains('@') {
            return Err(bad());
        }
        let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
            let Some((host, after)) = inner.split_once(']') else {
                return Err(bad());
            };
            (host, after.strip_prefix(':'))
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        let port = match port {
            Some(text) if !text.is_empty() => match text.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => return Err(bad()),
            },
            _ => default,
        };
        let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':');
        if host.is_empty() || !host.chars().all(allowed) {
            return Err(bad());
        }
        let (path, query) = match tail.split_once('?') {
            Some((path, query)) => (path, Some(escape(query))),
            None => (tail, None),
        };
        Ok(Url {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            path: if path.is_empty() {
                "/".to_owned()
            } else {
                escape(path)
            },
            query,
        })
    }

    /// 把頁面裡的相對連結接到這個網址上。
    pub fn join(&self, reference: &str) -> Result<Url, String> {
        let reference = reference.trim();
        if let Some(rest) = reference.strip_prefix("//") {
            return Url::parse(&format!("{}://{rest}", self.scheme));
        }
        let head = reference.split(['/', '?', '#']).next().unwrap_or("");
        if head.contains(':') {
            return Url::parse(reference);
        }
        let reference = reference.split('#').next().unwrap_or("");
        let mut out = self.clone();
        if reference.is_empty() {
            return Ok(out);
        }
        let (path, query) = match reference.split_once('?') {
            Some((path, query)) => (path, Some(escape(query))),
            None => (reference, None),
        };
        out.query = query;
        if path.starts_with('/') {
            out.path = clean_path(&escape(path));
        } else if !path.is_empty() {
            let base = match self.path.rfind('/') {
                Some(at) => &self.path[..at + 1],
                None => "/",
            };
            out.path = clean_path(&format!("{base}{}", escape(path)));
        }
        Ok(out)
    }

    pub fn add_query(&mut self, key: &str, value: &str) {
        let pair = format!("{}={}", form_encode(key), form_encode(value));
        self.query = Some(match &self.query {
            Some(query) if !query.is_empty() => format!("{query}&{pair}"),
            _ => pair,
        });
    }

    pub fn is_secure(&self) -> bool {
        self.scheme == "https" || self.scheme == "wss"
    }

    /// 請求行用的路徑加查詢字串。
    pub fn target(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{query}", self.path),
            None => self.path.clone(),
        }
    }

    /// Host 標頭的值，預設埠省略。
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if default_port(&self.scheme) == Some(self.port) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = format!("{}://{}{}", self.scheme, self.authority(), self.target());
        f.write_str(&text)
    }
}

/// application/x-www-form-urlencoded。
pub fn form_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn form_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut at = 0usize;
    while at < bytes.len() {
        let escaped = match bytes[at] {
            b'%' => text.get(at + 1..at + 3),
            _ => None,
        };
        let value = escaped
            .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match value {
            Some(value) => {
                out.push(value);
                at += 3;
            }
            None => {
                out.push(if bytes[at] == b'+' { b' ' } else { bytes[at] });
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 拆開表單內容，順序照原文。
pub fn parse_form(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in text.split('&') {
        if !pair.is_empty() {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            out.push((form_decode(key), form_decode(value)));
        }
    }
    out
}

pub fn form(fields: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (key, value) in fields {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(&form_encode(key));
        out.push('=');
        out.push_str(&form_encode(value));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_prints() {
        for (text, printed) in [
            ("https://Example.com", "https://example.com/"),
            ("https://a.b:443/x?y=1#z", "https://a.b/x?y=1"),
            ("http://127.0.0.1:8787/", "http://127.0.0.1:8787/"),
            ("ws://[::1]:9/a b", "ws://[::1]:9/a%20b"),
            ("https://a.b?q", "https://a.b/?q"),
        ] {
            assert_eq!(Url::parse(text).unwrap().to_string(), printed);
        }
        for text in [
            "",
            "a.b",
            "ftp://a/",
            "https://",
            "https://u@h/",
            "https://a:0/",
            "https://a:x/",
            "https://a b/",
            "https://[::1/",
        ] {
            assert!(Url::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn joins_like_a_browser() {
        let base = Url::parse("https://h.test/shop/login/index?x=1").unwrap();
        for (reference, joined) in [
            ("captcha?t=2", "https://h.test/shop/login/captcha?t=2"),
            ("../img/a.jpg", "https://h.test/shop/img/a.jpg"),
            ("/a/./b/../c/", "https://h.test/a/c/"),
            ("../../../../z", "https://h.test/z"),
            ("?only", "https://h.test/shop/login/index?only"),
            ("//other.test/p", "https://other.test/p"),
            ("http://x.test/y", "http://x.test/y"),
            ("", "https://h.test/shop/login/index?x=1"),
        ] {
            assert_eq!(base.join(reference).unwrap().to_string(), joined);
        }
        assert!(base.join("javascript:alert(1)").is_err());
    }

    #[test]
    fn encodes_forms() {
        assert_eq!(
            form(&[("a b", "1+2=3&"), ("中", "~*-._")]),
            "a+b=1%2B2%3D3%26&%E4%B8%AD=%7E*-._"
        );
        let mut url = Url::parse("wss://h.test/ws").unwrap();
        url.add_query("token", "a/b c");
        assert_eq!(url.to_string(), "wss://h.test/ws?token=a%2Fb+c");
    }
}
