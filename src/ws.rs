//! WebSocket 客戶端（RFC 6455），不支援擴充。

use std::time::{Duration, Instant};

use crate::crypto::random_bytes;
use crate::crypto::sha1::sha1;
use crate::stream::{self, Reader, Writer};
use crate::tls::TlsError;
use crate::url::Url;
use crate::x509::{Roots, base64_encode};

const MAX_MESSAGE: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<u16>, String),
}

pub struct WsReader {
    reader: Reader,
    buffer: Vec<u8>,
    partial: Option<(u8, Vec<u8>)>,
}

pub struct WsWriter {
    writer: Writer,
}

fn protocol(what: &str) -> TlsError {
    TlsError::Protocol(format!("WebSocket {what}"))
}

/// 失敗時若伺服器有回 HTTP 狀態，訊息裡會帶上。
pub fn connect(
    url: &Url,
    headers: &[(String, String)],
    roots: &Roots,
    timeout: Duration,
) -> Result<(WsReader, WsWriter), String> {
    let deadline = Instant::now() + timeout;
    let mut opened = stream::open(url, roots, &["http/1.1"], timeout, None)?;
    let mut seed = [0u8; 16];
    random_bytes(&mut seed)?;
    let key = base64_encode(&seed);
    let mut request = crate::http::Request::get(url.clone())
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", &key);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let bytes = request
        .encode("", None)
        .map_err(|error| error.to_string())?;
    opened
        .writer
        .write_all(&bytes)
        .map_err(|error| error.to_string())?;

    let mut buffer: Vec<u8> = Vec::new();
    let end = loop {
        if let Some(at) = find(&buffer, b"\r\n\r\n") {
            break at;
        }
        if buffer.len() > 64 * 1024 {
            return Err("WebSocket 握手回應太大".to_owned());
        }
        let mut chunk = [0u8; 4096];
        match opened.reader.read(&mut chunk, Some(deadline)) {
            Ok(0) => return Err("對方在 WebSocket 握手中收線".to_owned()),
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(error) => return Err(format!("WebSocket 握手失敗：{error}")),
        }
    };
    let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
    buffer.drain(..end + 4);
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("").to_owned();
    if !status.starts_with("HTTP/1.1 101") {
        return Err(format!("WebSocket 握手被拒絕：{status}"));
    }
    let mut accepted = false;
    let mut upgraded = false;
    let mut extended = false;
    let mut expected = key.clone();
    expected.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let expected = base64_encode(&sha1(expected.as_bytes()));
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "sec-websocket-accept" => accepted = value == expected,
            "upgrade" => upgraded = value.eq_ignore_ascii_case("websocket"),
            "sec-websocket-extensions" => extended = true,
            _ => {}
        }
    }
    if !accepted || !upgraded || extended {
        return Err("WebSocket 握手回應不合法".to_owned());
    }
    Ok((
        WsReader {
            reader: opened.reader,
            buffer,
            partial: None,
        },
        WsWriter {
            writer: opened.writer,
        },
    ))
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    let mut at = 0usize;
    while at + needle.len() <= data.len() {
        if &data[at..at + needle.len()] == needle {
            return Some(at);
        }
        at += 1;
    }
    None
}

impl WsReader {
    /// 下一則訊息。逾時回 `TlsError::Timeout`，讀到一半的資料會留著。
    pub fn next(&mut self, deadline: Option<Instant>) -> Result<Message, TlsError> {
        loop {
            if let Some(message) = self.take()? {
                return Ok(message);
            }
            let mut chunk = [0u8; 8192];
            let count = self.reader.read(&mut chunk, deadline)?;
            if count == 0 {
                return Err(TlsError::Closed);
            }
            self.buffer.extend_from_slice(&chunk[..count]);
        }
    }

    fn take(&mut self) -> Result<Option<Message>, TlsError> {
        loop {
            let data = &self.buffer;
            if data.len() < 2 {
                return Ok(None);
            }
            let last = data[0] & 0x80 != 0;
            let kind = data[0] & 0x0f;
            if data[0] & 0x70 != 0 || data[1] & 0x80 != 0 {
                return Err(protocol("訊框旗標不合法"));
            }
            let short = (data[1] & 0x7f) as usize;
            let extra = match short {
                126 => 2usize,
                127 => 8usize,
                _ => 0usize,
            };
            if data.len() < 2 + extra {
                return Ok(None);
            }
            let mut length = short as u64;
            if extra > 0 {
                length = 0;
                for i in 0..extra {
                    length = (length << 8) | data[2 + i] as u64;
                }
            }
            if length > MAX_MESSAGE as u64 {
                return Err(protocol("訊息太大"));
            }
            let start = 2 + extra;
            let end = start + length as usize;
            if data.len() < end {
                return Ok(None);
            }
            let body = data[start..end].to_vec();
            self.buffer.drain(..end);
            if kind >= 8 {
                if !last || body.len() > 125 {
                    return Err(protocol("控制訊框不合法"));
                }
                return match kind {
                    8 if body.len() >= 2 => Ok(Some(Message::Close(
                        Some(u16::from_be_bytes([body[0], body[1]])),
                        String::from_utf8_lossy(&body[2..]).into_owned(),
                    ))),
                    8 => Ok(Some(Message::Close(None, String::new()))),
                    9 => Ok(Some(Message::Ping(body))),
                    10 => Ok(Some(Message::Pong(body))),
                    _ => Err(protocol("未知的控制訊框")),
                };
            }
            let (first, whole) = match (kind, self.partial.take()) {
                (0, Some((first, mut sofar))) => {
                    sofar.extend_from_slice(&body);
                    (first, sofar)
                }
                (1 | 2, None) => (kind, body),
                _ => return Err(protocol("訊框順序不合法")),
            };
            if whole.len() > MAX_MESSAGE {
                return Err(protocol("訊息太大"));
            }
            if !last {
                self.partial = Some((first, whole));
                continue;
            }
            if first == 2 {
                return Ok(Some(Message::Binary(whole)));
            }
            return match String::from_utf8(whole) {
                Ok(text) => Ok(Some(Message::Text(text))),
                Err(_) => Err(protocol("文字不是 UTF-8")),
            };
        }
    }

    pub fn shutdown_handle(&self) -> Option<std::net::TcpStream> {
        self.reader.shutdown_handle()
    }
}

impl WsWriter {
    fn frame(&mut self, kind: u8, body: &[u8]) -> Result<(), TlsError> {
        let mut out = vec![0x80 | kind];
        if body.len() < 126 {
            out.push(0x80 | body.len() as u8);
        } else if body.len() <= 0xffff {
            out.push(0x80 | 126);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(body.len() as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        random_bytes(&mut mask).map_err(TlsError::Io)?;
        out.extend_from_slice(&mask);
        for i in 0..body.len() {
            out.push(body[i] ^ mask[i % 4]);
        }
        self.writer.write_all(&out)
    }

    pub fn send(&mut self, message: &Message) -> Result<(), TlsError> {
        match message {
            Message::Text(text) => self.frame(1, text.as_bytes()),
            Message::Binary(data) => self.frame(2, data),
            Message::Ping(data) => self.frame(9, data),
            Message::Pong(data) => self.frame(10, data),
            Message::Close(code, reason) => {
                let mut body: Vec<u8> = Vec::new();
                if let Some(code) = code {
                    body.extend_from_slice(&code.to_be_bytes());
                    body.extend_from_slice(reason.as_bytes());
                }
                self.frame(8, &body)
            }
        }
    }

    pub fn close(&mut self) {
        let _ = self.send(&Message::Close(Some(1000), String::new()));
        self.writer.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn roots() -> Roots {
        Roots::from_pem(&String::from_utf8(crate::testing::fixture("rsa-root.pem")).unwrap())
            .unwrap()
    }

    /// 握手後把 `frames` 原樣送出，回傳收到的握手與之後的 bytes。
    fn serve(good: bool, frames: Vec<u8>) -> (Url, thread::JoinHandle<(String, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!(
            "ws://{}/api/ws?token=t",
            listener.local_addr().unwrap()
        ));
        let server = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut data = [0u8; 4096];
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                let count = tcp.read(&mut data).unwrap();
                head.push_str(&String::from_utf8_lossy(&data[..count]));
            }
            let key = head
                .lines()
                .find_map(|line| line.strip_prefix("sec-websocket-key: "))
                .unwrap()
                .to_owned();
            let mut accept = base64_encode(&sha1(
                format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
            ));
            if !good {
                accept = "wrong".to_owned();
            }
            let answer = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let mut bytes = answer.into_bytes();
            bytes.extend_from_slice(&frames);
            tcp.write_all(&bytes).unwrap();
            let mut rest = Vec::new();
            let _ = tcp.read_to_end(&mut rest);
            (head, rest)
        });
        (url.unwrap(), server)
    }

    #[test]
    fn messages_fragments_and_masking() {
        let mut frames: Vec<u8> = vec![0x81, 2, b'h', b'i'];
        frames.extend_from_slice(&[0x01, 1, b'a', 0x89, 1, b'p', 0x80, 1, b'b']);
        frames.extend_from_slice(&[0x81, 126, 1, 0]);
        frames.extend_from_slice(&[b'x'; 256]);
        frames.extend_from_slice(&[0x88, 5, 0x03, 0xe8, b'b', b'y', b'e']);
        let (url, server) = serve(true, frames);
        let headers = [("user-agent".to_owned(), "me/1".to_owned())];
        let timeout = Duration::from_secs(2);
        let (mut reader, mut writer) = connect(&url, &headers, &roots(), timeout).unwrap();
        let deadline = Some(Instant::now() + timeout);
        let mut next = || reader.next(deadline).unwrap();
        assert_eq!(next(), Message::Text("hi".to_owned()));
        assert_eq!(next(), Message::Ping(b"p".to_vec()));
        assert_eq!(next(), Message::Text("ab".to_owned()));
        assert_eq!(next(), Message::Text("x".repeat(256)));
        assert_eq!(next(), Message::Close(Some(1000), "bye".to_owned()));
        writer.send(&Message::Text("y".repeat(300))).unwrap();
        writer.close();
        drop(reader);
        drop(writer);
        let (head, rest) = server.join().unwrap();
        assert!(head.starts_with("GET /api/ws?token=t HTTP/1.1\r\n"));
        assert!(head.contains("user-agent: me/1\r\n"));
        assert_eq!(&rest[..4], &[0x81, 0x80 | 126, 1, 44]);
        let mask = [rest[4], rest[5], rest[6], rest[7]];
        for i in 0..300 {
            assert_eq!(rest[8 + i] ^ mask[i % 4], b'y');
        }
        assert_eq!(rest[308], 0x88);
    }

    #[test]
    fn bad_handshakes_and_frames_are_refused() {
        let timeout = Duration::from_secs(2);
        let (url, server) = serve(false, Vec::new());
        assert!(connect(&url, &[], &roots(), timeout).is_err());
        server.join().unwrap();
        for frames in [
            vec![0xc1u8, 0],
            vec![0x81, 0x81, 0, 0, 0, 0, 0],
            vec![0x80, 0],
            vec![0x09, 0],
            vec![0x83, 0],
            vec![0x81, 1, 0xff],
            vec![0x81, 127, 0xff, 0, 0, 0, 0, 0, 0, 0],
            vec![0x01, 0, 0x01, 0],
        ] {
            let (url, server) = serve(true, frames.clone());
            let (mut reader, writer) = connect(&url, &[], &roots(), timeout).unwrap();
            let answer = reader.next(Some(Instant::now() + timeout));
            assert!(matches!(answer, Err(TlsError::Protocol(_))), "{frames:?}");
            drop(reader);
            drop(writer);
            server.join().unwrap();
        }
    }
}
