//! HTTP/1.1 客戶端：keep-alive 連線池、轉址、cookie，以及「到底送出去了沒」的錯誤分類。

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cancel::Cancel;
use crate::json::{self, Value};
use crate::stream::{self, ConnectionInfo, Opened};
use crate::tls::TlsError;
use crate::url::Url;
use crate::x509::Roots;

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 64 * 1024 * 1024;

/// 失敗發生在哪個階段。只有 `Connect` 能保證請求一個 byte 都沒送出去。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Request,
    Connect,
    Send,
    Receive,
}

#[derive(Clone, Debug)]
pub struct HttpError {
    pub phase: Phase,
    pub timeout: bool,
    pub message: String,
}

impl HttpError {
    fn new(phase: Phase, message: String) -> HttpError {
        HttpError {
            phase,
            timeout: false,
            message,
        }
    }

    fn transport(phase: Phase, error: TlsError) -> HttpError {
        HttpError {
            phase,
            timeout: error == TlsError::Timeout,
            message: error.to_string(),
        }
    }

    /// 請求確定沒有送出任何 byte，可以安全換一條連線重送。
    pub fn never_sent(&self) -> bool {
        matches!(self.phase, Phase::Request | Phase::Connect)
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stage = match self.phase {
            Phase::Request => "請求不合法",
            Phase::Connect => "建立連線失敗",
            Phase::Send => "送出請求失敗",
            Phase::Receive => "讀取回應失敗",
        };
        f.write_str(&format!("{stage}：{}", self.message))
    }
}

impl std::error::Error for HttpError {}

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn get(url: Url) -> Request {
        Request {
            method: "GET".to_owned(),
            url,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn post(url: Url, content_type: &str, body: Vec<u8>) -> Request {
        Request {
            method: "POST".to_owned(),
            url,
            headers: vec![("content-type".to_owned(), content_type.to_owned())],
            body,
        }
    }

    pub fn post_form(url: Url, fields: &[(&str, &str)]) -> Request {
        let body = crate::url::form(fields).into_bytes();
        Request::post(url, "application/x-www-form-urlencoded", body)
    }

    pub fn post_json(url: Url, value: &Value) -> Request {
        Request::post(url, "application/json", value.to_string().into_bytes())
    }

    pub fn header(mut self, name: &str, value: &str) -> Request {
        self.headers
            .push((name.to_ascii_lowercase(), value.to_owned()));
        self
    }

    fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|(key, _)| key == name)
    }

    /// 編成可以直接寫上 socket 的 bytes。換行混進標頭會讓一個請求變兩個，所以先擋。
    pub fn encode(&self, user_agent: &str, cookies: Option<&str>) -> Result<Vec<u8>, HttpError> {
        let mut head = format!("{} {} HTTP/1.1\r\n", self.method, self.url.target());
        let mut lines: Vec<(&str, String)> = vec![("host", self.url.authority())];
        for (name, value) in &self.headers {
            lines.push((name.as_str(), value.clone()));
        }
        if let Some(cookies) = cookies
            && !self.has("cookie")
        {
            lines.push(("cookie", cookies.to_owned()));
        }
        if !self.has("user-agent") && !user_agent.is_empty() {
            lines.push(("user-agent", user_agent.to_owned()));
        }
        if !self.has("accept") {
            lines.push(("accept", "*/*".to_owned()));
        }
        if self.method != "GET" || !self.body.is_empty() {
            lines.push(("content-length", self.body.len().to_string()));
        }
        for (name, value) in &lines {
            let good_name = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            let good_value = value
                .bytes()
                .all(|b| b == b'\t' || (b >= b' ' && b != 0x7f));
            if !good_name || !good_value {
                return Err(HttpError::new(
                    Phase::Request,
                    format!("標頭 {name} 含不允許的字元"),
                ));
            }
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        Ok(out)
    }
}

#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    /// 名稱一律小寫。
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub connection: ConnectionInfo,
    /// 對方允許這條連線繼續用，而且回應已完整讀完。
    pub reusable: bool,
    /// 這個請求是不是跑在既有的連線上。
    pub reused: bool,
    /// 轉址後真正回應的網址。
    pub url: Url,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for (key, value) in &self.headers {
            if key == name {
                out.push(value.as_str());
            }
        }
        out
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Result<Value, String> {
        json::parse(&self.text())
    }
}

// ---- cookie

#[derive(Clone, Debug)]
struct Cookie {
    name: String,
    value: String,
    domain: String,
    /// 沒有 Domain 屬性時只回給同一台主機。
    host_only: bool,
    path: String,
    secure: bool,
}

#[derive(Debug, Default)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

fn month(name: &str) -> Option<i64> {
    let names = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    for (i, candidate) in names.iter().enumerate() {
        if name.to_ascii_lowercase() == *candidate {
            return Some(i as i64 + 1);
        }
    }
    None
}

/// `Wed, 21 Oct 2015 07:28:00 GMT` 與用連字號的舊寫法；看不懂回 None。
fn http_date(text: &str) -> Option<i64> {
    let cleaned = text.replace([',', '-'], " ");
    let parts: Vec<&str> = cleaned.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month = month(parts[2])?;
    let mut year: i64 = parts[3].parse().ok()?;
    if year < 70 {
        year += 2000;
    } else if year < 100 {
        year += 1900;
    }
    let clock: Vec<&str> = parts[4].split(':').collect();
    if clock.len() != 3 {
        return None;
    }
    let hour: i64 = clock[0].parse().ok()?;
    let minute: i64 = clock[1].parse().ok()?;
    let second: i64 = clock[2].parse().ok()?;
    let days = crate::x509::days_from_civil(year, month, day);
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|front| front.ends_with('.'))
}

fn path_matches(path: &str, prefix: &str) -> bool {
    path == prefix
        || (path.starts_with(prefix)
            && (prefix.ends_with('/') || path[prefix.len()..].starts_with('/')))
}

impl CookieJar {
    pub fn store(&mut self, url: &Url, line: &str) {
        let mut parts = line.split(';');
        let Some((name, value)) = parts.next().and_then(|pair| pair.split_once('=')) else {
            return;
        };
        let default_path = match url.path.rfind('/') {
            Some(at) if at > 0 => &url.path[..at],
            _ => "/",
        };
        let mut cookie = Cookie {
            name: name.trim().to_owned(),
            value: value.trim().to_owned(),
            domain: url.host.clone(),
            host_only: true,
            path: default_path.to_owned(),
            secure: false,
        };
        if cookie.name.is_empty() {
            return;
        }
        let mut expired = false;
        let mut has_age = false;
        for attribute in parts {
            let (key, value) = match attribute.split_once('=') {
                Some((key, value)) => (key.trim(), value.trim()),
                None => (attribute.trim(), ""),
            };
            match key.to_ascii_lowercase().as_str() {
                "domain" => {
                    let domain = value.trim_start_matches('.').to_ascii_lowercase();
                    if domain.is_empty() {
                        continue;
                    }
                    if !domain.contains('.') || !domain_matches(&url.host, &domain) {
                        return;
                    }
                    cookie.domain = domain;
                    cookie.host_only = false;
                }
                "path" if value.starts_with('/') => cookie.path = value.to_owned(),
                "secure" => cookie.secure = true,
                "max-age" => {
                    if let Ok(age) = value.parse::<i64>() {
                        has_age = true;
                        expired = age <= 0;
                    }
                }
                "expires" if !has_age => {
                    if let Some(at) = http_date(value) {
                        expired = at <= unix_seconds();
                    }
                }
                _ => {}
            }
        }
        self.cookies.retain(|old| {
            old.name != cookie.name || old.domain != cookie.domain || old.path != cookie.path
        });
        if !expired {
            self.cookies.push(cookie);
        }
    }

    /// 這個網址該帶的 Cookie 標頭；沒有就是 None。
    pub fn header(&self, url: &Url) -> Option<String> {
        let mut out = String::new();
        for cookie in &self.cookies {
            let host_fits = if cookie.host_only {
                url.host == cookie.domain
            } else {
                domain_matches(&url.host, &cookie.domain)
            };
            if host_fits
                && path_matches(&url.path, &cookie.path)
                && (!cookie.secure || url.is_secure())
            {
                if !out.is_empty() {
                    out.push_str("; ");
                }
                out.push_str(&cookie.name);
                out.push('=');
                out.push_str(&cookie.value);
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }
}

fn unix_seconds() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_secs() as i64,
        Err(_) => 0,
    }
}

// ---- 客戶端

#[derive(Clone, Debug)]
pub struct Options {
    /// DNS、TCP、TLS 合計。
    pub connect_timeout: Duration,
    /// 從送出到讀完整個回應，含建立連線。
    pub total_timeout: Duration,
    pub user_agent: String,
    pub max_idle: usize,
    /// 0 代表不跟隨轉址，把 3xx 原樣交給呼叫端。
    pub max_redirects: usize,
    pub keep_cookies: bool,
    pub https_only: bool,
}

struct Connection {
    secure: bool,
    host: String,
    port: u16,
    opened: Opened,
}

pub struct Client {
    options: Options,
    roots: Arc<Roots>,
    idle: Mutex<Vec<Connection>>,
    jar: Mutex<CookieJar>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Client {
    pub fn new(options: Options, roots: Arc<Roots>) -> Client {
        Client {
            options,
            roots,
            idle: Mutex::new(Vec::new()),
            jar: Mutex::new(CookieJar::default()),
        }
    }

    pub fn cookies(&self, url: &Url) -> Option<String> {
        locked(&self.jar).header(url)
    }

    /// 送出請求並讀完回應。絕不自動重送：只有閒置連線在寫之前就被發現已關，才會換新的。
    pub fn send(&self, request: &Request) -> Result<Response, HttpError> {
        self.send_by(request, None, None)
    }

    /// 同 `send`，另外加上自己的期限與叫停方式；期限取兩者較早的。
    pub fn send_by(
        &self,
        request: &Request,
        deadline: Option<Instant>,
        cancel: Option<&Cancel>,
    ) -> Result<Response, HttpError> {
        let total = Instant::now() + self.options.total_timeout;
        let deadline = deadline.map_or(total, |deadline| deadline.min(total));
        let mut request = request.clone();
        let mut hops = 0usize;
        loop {
            let response = self.once(&request, deadline, cancel)?;
            let location = match response.header("location") {
                Some(location) if matches!(response.status, 301 | 302 | 303 | 307 | 308) => {
                    location.to_owned()
                }
                _ => return Ok(response),
            };
            if self.options.max_redirects == 0 {
                return Ok(response);
            }
            hops += 1;
            if hops > self.options.max_redirects {
                return Err(HttpError::new(Phase::Receive, "轉址次數太多".to_owned()));
            }
            let next = request
                .url
                .join(&location)
                .map_err(|what| HttpError::new(Phase::Receive, what))?;
            if next.host != request.url.host || next.port != request.url.port {
                request
                    .headers
                    .retain(|(name, _)| name != "cookie" && name != "authorization");
            }
            if response.status == 303 || (response.status < 303 && request.method == "POST") {
                request.method = "GET".to_owned();
                request.body.clear();
                request.headers.retain(|(name, _)| name != "content-type");
            }
            request.url = next;
        }
    }

    /// 先把連線建好放進池子，之後第一個請求就不用付握手的時間。
    pub fn preconnect(&self, url: &Url) -> Result<ConnectionInfo, HttpError> {
        let connection = self.connect(url, Instant::now() + self.options.total_timeout, None)?;
        let info = connection.opened.info;
        self.keep(connection);
        Ok(info)
    }

    fn once(
        &self,
        request: &Request,
        deadline: Instant,
        cancel: Option<&Cancel>,
    ) -> Result<Response, HttpError> {
        let url = &request.url;
        if self.options.https_only && !url.is_secure() {
            return Err(HttpError::new(Phase::Request, "只允許 https".to_owned()));
        }
        let cookies = if self.options.keep_cookies {
            self.cookies(url)
        } else {
            None
        };
        let bytes = request.encode(&self.options.user_agent, cookies.as_deref())?;
        let (mut connection, reused) = match self.take_idle(url) {
            Some(connection) => (connection, true),
            None => (self.connect(url, deadline, cancel)?, false),
        };
        let mut watched: Option<u64> = None;
        if let Some(cancel) = cancel {
            let id = connection
                .opened
                .reader
                .shutdown_handle()
                .and_then(|tcp| cancel.watch(tcp));
            if id.is_none() {
                return Err(HttpError::new(Phase::Connect, "已取消".to_owned()));
            }
            watched = id;
        }
        let answered = self.exchange(&mut connection, &bytes, url, deadline);
        if let (Some(cancel), Some(id)) = (cancel, watched) {
            // 叫停會關掉 socket，就算剛好讀完也不能放回池子。
            if !cancel.release(id) {
                return Err(match answered {
                    Err(error) => error,
                    Ok(_) => HttpError::new(Phase::Receive, "已取消".to_owned()),
                });
            }
        }
        let (answer, reusable) = answered?;
        let info = connection.opened.info;
        if reusable {
            self.keep(connection);
        } else {
            connection.opened.writer.close();
        }
        Ok(Response {
            status: answer.status,
            headers: answer.headers,
            body: answer.body,
            connection: info,
            reusable,
            reused,
            url: url.clone(),
        })
    }

    fn exchange(
        &self,
        connection: &mut Connection,
        bytes: &[u8],
        url: &Url,
        deadline: Instant,
    ) -> Result<(Answer, bool), HttpError> {
        connection
            .opened
            .writer
            .write_all(bytes)
            .map_err(|error| HttpError::transport(Phase::Send, error))?;
        let mut input = Input {
            opened: &mut connection.opened,
            buffer: Vec::new(),
            at: 0,
            deadline,
        };
        let answer = read_response(&mut input)?;
        let clean = input.at == input.buffer.len();
        let reusable = answer.reusable && clean;
        if self.options.keep_cookies {
            let mut jar = locked(&self.jar);
            for (name, value) in &answer.headers {
                if name == "set-cookie" {
                    jar.store(url, value);
                }
            }
        }
        Ok((answer, reusable))
    }

    fn connect(
        &self,
        url: &Url,
        deadline: Instant,
        cancel: Option<&Cancel>,
    ) -> Result<Connection, HttpError> {
        let left = deadline.saturating_duration_since(Instant::now());
        let timeout = self.options.connect_timeout.min(left);
        let started = Instant::now();
        let opened =
            stream::open(url, &self.roots, &["http/1.1"], timeout, cancel).map_err(|message| {
                HttpError {
                    phase: Phase::Connect,
                    timeout: started.elapsed() >= timeout,
                    message,
                }
            })?;
        Ok(Connection {
            secure: url.is_secure(),
            host: url.host.clone(),
            port: url.port,
            opened,
        })
    }

    /// 取最近用過的閒置連線；已經被對方關掉的順手丟掉。
    fn take_idle(&self, url: &Url) -> Option<Connection> {
        loop {
            let mut found: Option<Connection> = None;
            {
                let mut idle = locked(&self.idle);
                let mut i = idle.len();
                while i > 0 {
                    i -= 1;
                    let fits = idle[i].secure == url.is_secure()
                        && idle[i].host == url.host
                        && idle[i].port == url.port;
                    if fits {
                        found = Some(idle.remove(i));
                        break;
                    }
                }
            }
            match found {
                Some(mut connection) => {
                    if connection.opened.reader.still_idle() {
                        return Some(connection);
                    }
                }
                None => return None,
            }
        }
    }

    fn keep(&self, connection: Connection) {
        if self.options.max_idle == 0 {
            return;
        }
        let mut idle = locked(&self.idle);
        while idle.len() >= self.options.max_idle {
            idle.remove(0);
        }
        idle.push(connection);
    }
}

// ---- 讀回應

struct Input<'a> {
    opened: &'a mut Opened,
    buffer: Vec<u8>,
    at: usize,
    deadline: Instant,
}

impl Input<'_> {
    /// 多讀一段；回 false 代表對方收線。
    fn more(&mut self) -> Result<bool, HttpError> {
        let mut chunk = [0u8; 8192];
        match self.opened.reader.read(&mut chunk, Some(self.deadline)) {
            Ok(0) => Ok(false),
            Ok(count) => {
                self.buffer.extend_from_slice(&chunk[..count]);
                Ok(true)
            }
            Err(error) => Err(HttpError::transport(Phase::Receive, error)),
        }
    }

    fn line(&mut self, budget: &mut usize) -> Result<String, HttpError> {
        let mut from = self.at;
        loop {
            while from < self.buffer.len() {
                if self.buffer[from] == b'\n' {
                    let mut end = from;
                    if end > self.at && self.buffer[end - 1] == b'\r' {
                        end -= 1;
                    }
                    let line = String::from_utf8_lossy(&self.buffer[self.at..end]).into_owned();
                    self.at = from + 1;
                    return Ok(line);
                }
                from += 1;
                if *budget == 0 {
                    return Err(received("標頭太大"));
                }
                *budget -= 1;
            }
            if !self.more()? {
                return Err(received("對方在回應完成前收線"));
            }
        }
    }

    fn exactly(&mut self, count: usize, out: &mut Vec<u8>) -> Result<(), HttpError> {
        if count > MAX_BODY || out.len() + count > MAX_BODY {
            return Err(received("回應太大"));
        }
        while self.buffer.len() - self.at < count {
            if !self.more()? {
                return Err(received("對方在回應完成前收線"));
            }
        }
        out.extend_from_slice(&self.buffer[self.at..self.at + count]);
        self.at += count;
        if self.at == self.buffer.len() {
            self.buffer.clear();
            self.at = 0;
        }
        Ok(())
    }
}

fn received(what: &str) -> HttpError {
    HttpError::new(Phase::Receive, what.to_owned())
}

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    reusable: bool,
}

fn has_token(headers: &[(String, String)], name: &str, token: &str) -> bool {
    headers.iter().any(|(key, value)| {
        key == name
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
    })
}

/// 狀態碼、是不是 HTTP/1.1、標頭。
type Head = (u16, bool, Vec<(String, String)>);

fn read_head(input: &mut Input<'_>) -> Result<Head, HttpError> {
    let mut budget = MAX_HEAD;
    let status_line = input.line(&mut budget)?;
    let old = status_line.starts_with("HTTP/1.0 ");
    if !old && !status_line.starts_with("HTTP/1.1 ") {
        return Err(received("狀態行不合法"));
    }
    let code = status_line[9..].split(' ').next().unwrap_or("");
    let status = match code.parse::<u16>() {
        Ok(status) if code.len() == 3 && status >= 100 => status,
        _ => return Err(received("狀態碼不合法")),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let line = input.line(&mut budget)?;
        if line.is_empty() {
            return Ok((status, old, headers));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(received("標頭不合法"));
        };
        if name.is_empty() || name.contains([' ', '\t']) {
            return Err(received("標頭名稱不合法"));
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
}

fn read_response(input: &mut Input<'_>) -> Result<Answer, HttpError> {
    let (status, old, headers) = loop {
        let head = read_head(input)?;
        if head.0 >= 200 || head.0 == 101 {
            break head;
        }
    };
    let mut reusable = if old {
        has_token(&headers, "connection", "keep-alive")
    } else {
        !has_token(&headers, "connection", "close")
    };
    let mut body: Vec<u8> = Vec::new();
    let mut length: Option<usize> = None;
    let mut encoding: Option<String> = None;
    for (name, value) in &headers {
        if name == "content-length" {
            let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
            let parsed = if digits {
                value.parse::<usize>().ok()
            } else {
                None
            };
            if parsed.is_none() || (length.is_some() && length != parsed) {
                return Err(received("Content-Length 不合法"));
            }
            length = parsed;
        } else if name == "transfer-encoding" {
            encoding = Some(value.to_ascii_lowercase());
        }
    }
    if status == 204 || status == 304 || status == 101 {
        return Ok(Answer {
            status,
            headers,
            body,
            reusable,
        });
    }
    if let Some(encoding) = encoding {
        if encoding != "chunked" {
            return Err(received("不支援的 Transfer-Encoding"));
        }
        // 兩種長度同時出現是走私攻擊的特徵，讀完就不再重用。
        if length.is_some() {
            reusable = false;
        }
        loop {
            let mut budget = 1024usize;
            let line = input.line(&mut budget)?;
            let digits = line.split(';').next().unwrap_or("").trim();
            let good = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit());
            let size = match usize::from_str_radix(digits, 16) {
                Ok(size) if good => size,
                _ => return Err(received("chunk 長度不合法")),
            };
            if size == 0 {
                break;
            }
            input.exactly(size, &mut body)?;
            let mut budget = 2usize;
            if !input.line(&mut budget)?.is_empty() {
                return Err(received("chunk 結尾不合法"));
            }
        }
        let mut budget = MAX_HEAD;
        while !input.line(&mut budget)?.is_empty() {}
    } else if let Some(length) = length {
        input.exactly(length, &mut body)?;
    } else {
        reusable = false;
        while input.more()? {
            if input.buffer.len() > MAX_BODY {
                return Err(received("回應太大"));
            }
        }
        body.extend_from_slice(&input.buffer[input.at..]);
        input.at = input.buffer.len();
    }
    Ok(Answer {
        status,
        headers,
        body,
        reusable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    fn options() -> Options {
        Options {
            connect_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(2),
            user_agent: "test/1".to_owned(),
            max_idle: 1,
            max_redirects: 0,
            keep_cookies: false,
            https_only: false,
        }
    }

    fn client(options: Options) -> Client {
        let pem = String::from_utf8(crate::testing::fixture("rsa-root.pem")).unwrap();
        Client::new(options, Arc::new(Roots::from_pem(&pem).unwrap()))
    }

    fn read_request(tcp: &mut TcpStream) -> String {
        let mut data: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let text = String::from_utf8_lossy(&data).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |value| value.parse::<usize>().unwrap());
                if body.len() >= length {
                    return text;
                }
            }
            let count = tcp.read(&mut chunk).unwrap_or(0);
            if count == 0 {
                return text;
            }
            data.extend_from_slice(&chunk[..count]);
        }
    }

    /// 依序回答：一個內層 Vec 是一條連線，裡面每個字串回一個請求。
    fn serve(script: Vec<Vec<&'static str>>) -> (Url, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/a", listener.local_addr().unwrap())).unwrap();
        let server = thread::spawn(move || {
            let mut seen = Vec::new();
            for answers in script {
                let (mut tcp, _) = listener.accept().unwrap();
                for answer in answers {
                    seen.push(read_request(&mut tcp));
                    let _ = tcp.write_all(answer.as_bytes());
                }
            }
            seen
        });
        (url, server)
    }

    #[test]
    fn one_connection_is_reused_and_a_closed_one_is_replaced() {
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let (url, server) = serve(vec![vec![ok, ok], vec![ok]]);
        let client = client(options());
        let first = client.send(&Request::get(url.clone())).unwrap();
        assert_eq!(
            (first.status, first.text().as_str(), first.reused),
            (200, "hi", false)
        );
        let second = client.send(&Request::get(url.clone())).unwrap();
        assert!(second.reused);
        assert_eq!(second.connection, first.connection);
        thread::sleep(Duration::from_millis(50));
        let third = client.send(&Request::get(url)).unwrap();
        assert!(!third.reused);
        assert_ne!(third.connection.local, first.connection.local);
        let seen = server.join().unwrap();
        assert!(seen[0].starts_with("GET /a HTTP/1.1\r\nhost: 127.0.0.1:"));
        assert!(seen[0].contains("\r\nuser-agent: test/1\r\n"));
    }

    #[test]
    fn chunked_close_delimited_and_interim_answers() {
        let (url, server) = serve(vec![
            vec![
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: 1\r\n\r\n",
            ],
            vec!["HTTP/1.0 200 OK\r\n\r\nuntil close"],
        ]);
        let client = client(Options {
            max_idle: 0,
            ..options()
        });
        let chunked = client.send(&Request::get(url.clone())).unwrap();
        assert_eq!((chunked.text().as_str(), chunked.reusable), ("abcde", true));
        let closed = client.send(&Request::get(url)).unwrap();
        assert_eq!(
            (closed.text().as_str(), closed.reusable),
            ("until close", false)
        );
        server.join().unwrap();
    }

    #[test]
    fn broken_answers_are_errors_in_the_receive_phase() {
        for answer in [
            "",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nhi",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n",
            "HTTP/2 200\r\n\r\n",
            "nonsense\r\n\r\n",
            "HTTP/1.1 200 OK\r\nbad header: x\r\n\r\n",
        ] {
            let (url, server) = serve(vec![vec![answer]]);
            let error = client(options()).send(&Request::get(url)).unwrap_err();
            assert_eq!(error.phase, Phase::Receive, "{answer:?}");
            assert!(!error.never_sent());
            server.join().unwrap();
        }
    }

    #[test]
    fn refused_connections_are_known_to_be_unsent_and_silence_times_out() {
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let url = Url::parse(&format!("http://{closed}/")).unwrap();
        let error = client(options()).send(&Request::get(url)).unwrap_err();
        assert!(error.never_sent());

        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", silent.local_addr().unwrap())).unwrap();
        let short = Options {
            total_timeout: Duration::from_millis(200),
            ..options()
        };
        let started = Instant::now();
        let error = client(short).send(&Request::get(url)).unwrap_err();
        assert!(error.timeout && !error.never_sent());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn header_injection_is_refused_before_connecting() {
        let url = Url::parse("http://127.0.0.1:9/").unwrap();
        let request = Request::get(url).header("referer", "a\r\nx-evil: 1");
        let error = client(options()).send(&request).unwrap_err();
        assert_eq!(error.phase, Phase::Request);
    }

    #[test]
    fn redirects_keep_cookies_and_turn_post_into_get() {
        let (url, server) = serve(vec![vec![
            "HTTP/1.1 302 Found\r\nLocation: /b?c=1\r\nSet-Cookie: sid=9; Path=/; HttpOnly\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ]]);
        let client = client(Options {
            max_redirects: 3,
            keep_cookies: true,
            ..options()
        });
        let response = client
            .send(&Request::post_form(url.clone(), &[("k", "v w")]))
            .unwrap();
        assert_eq!(response.url.target(), "/b?c=1");
        assert_eq!(client.cookies(&url).as_deref(), Some("sid=9"));
        let seen = server.join().unwrap();
        assert!(seen[0].starts_with("POST /a ") && seen[0].ends_with("k=v+w"));
        assert!(seen[1].starts_with("GET /b?c=1 ") && seen[1].contains("cookie: sid=9"));
    }

    #[test]
    fn cookies_follow_domain_path_and_expiry() {
        let url = Url::parse("https://shop.example.com/a/b").unwrap();
        let mut jar = CookieJar::default();
        jar.store(&url, "here=1");
        jar.store(&url, "wide=2; Domain=.example.com; Path=/");
        jar.store(&url, "evil=3; Domain=other.com");
        jar.store(&url, "tld=3; Domain=com");
        jar.store(&url, "gone=4; Max-Age=0");
        jar.store(&url, "old=5; Expires=Thu, 01-Jan-1970 00:00:10 GMT");
        jar.store(&url, "new=6; Path=/; Expires=Fri, 31 Dec 9999 23:59:59 GMT");
        assert_eq!(jar.header(&url).as_deref(), Some("here=1; wide=2; new=6"));
        let other = Url::parse("https://www.example.com/a/b").unwrap();
        assert_eq!(jar.header(&other).as_deref(), Some("wide=2"));
        let above = Url::parse("https://shop.example.com/ab").unwrap();
        assert_eq!(jar.header(&above).as_deref(), Some("wide=2; new=6"));
        jar.store(&url, "wide=; Domain=example.com; Path=/; Max-Age=-1");
        assert_eq!(jar.header(&other), None);
    }
}
