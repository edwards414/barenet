//! 連線的兩半：明文 TCP 或 TLS。讀寫分開，才能一條執行緒讀、另一條寫。

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::cancel::Cancel;
use crate::tls::{self, TlsError, TlsReader, TlsWriter};
use crate::url::Url;
use crate::x509::Roots;

/// 等待連線時多久看一次有沒有被叫停。
const CANCEL_CHECK: Duration = Duration::from_millis(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

pub enum Reader {
    Plain(TcpStream),
    Tls(TlsReader),
}

pub enum Writer {
    Plain(TcpStream),
    Tls(TlsWriter),
}

impl Reader {
    /// 0 代表對方收線。逾時可以再讀。
    pub fn read(&mut self, out: &mut [u8], deadline: Option<Instant>) -> Result<usize, TlsError> {
        match self {
            Reader::Plain(tcp) => {
                tls::arm_read(tcp, deadline)?;
                loop {
                    match tcp.read(out) {
                        Ok(count) => return Ok(count),
                        Err(error) if error.kind() == ErrorKind::Interrupted => {}
                        Err(error) => return Err(tls::io_error(error)),
                    }
                }
            }
            Reader::Tls(reader) => reader.read(out, deadline),
        }
    }

    /// 閒置中的連線是否還能用；不會等待。
    pub fn still_idle(&mut self) -> bool {
        match self {
            Reader::Plain(tcp) => {
                if tcp.set_nonblocking(true).is_err() {
                    return false;
                }
                let mut one = [0u8; 1];
                let quiet = match tcp.peek(&mut one) {
                    Err(error) => error.kind() == ErrorKind::WouldBlock,
                    Ok(_) => false,
                };
                tcp.set_nonblocking(false).is_ok() && quiet
            }
            Reader::Tls(reader) => reader.still_idle(),
        }
    }

    /// 從別條執行緒叫醒正在等的讀取。
    pub fn shutdown_handle(&self) -> Option<TcpStream> {
        match self {
            Reader::Plain(tcp) => tcp.try_clone().ok(),
            Reader::Tls(reader) => reader.tcp().try_clone().ok(),
        }
    }
}

impl Writer {
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
        match self {
            Writer::Plain(tcp) => tcp.write_all(data).map_err(tls::io_error),
            Writer::Tls(writer) => writer.write_all(data),
        }
    }

    pub fn close(&mut self) {
        match self {
            Writer::Plain(tcp) => {
                let _ = tcp.shutdown(Shutdown::Write);
            }
            Writer::Tls(writer) => writer.close(),
        }
    }
}

/// 查詢與 TCP 連線沒辦法中途叫停，所以放到另一條執行緒：等不到就不管它，
/// 晚到的連線會在那條執行緒裡直接關掉。
fn dial(
    host: &str,
    port: u16,
    deadline: Instant,
    cancel: Option<&Cancel>,
) -> Result<TcpStream, String> {
    let (sender, receiver) = mpsc::channel::<Result<TcpStream, String>>();
    let name = host.to_owned();
    thread::spawn(move || {
        let _ = sender.send(dial_now(&name, port, deadline));
    });
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let slice = if cancel.is_some() {
            left.min(CANCEL_CHECK)
        } else {
            left
        };
        match receiver.recv_timeout(slice) {
            Ok(found) => return found,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!("連線 {host} 的執行緒沒有回報"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancel.is_some_and(|cancel| cancel.is_cancelled()) {
                    return Err("已取消".to_owned());
                }
                if left.is_zero() {
                    return Err(format!("連線 {host} 逾時"));
                }
            }
        }
    }
}

fn dial_now(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, String> {
    let addresses: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(found) => found.collect(),
        Err(error) => return Err(format!("查詢 {host} 失敗：{error}")),
    };
    let mut failure = format!("{host} 查不到位址");
    let count = addresses.len() as u32;
    for (i, address) in addresses.iter().enumerate() {
        // 剩餘時間平分給還沒試的位址，第一個不通時後面的才有機會。
        let left = deadline.saturating_duration_since(Instant::now()) / (count - i as u32);
        if left.is_zero() {
            return Err("連線逾時".to_owned());
        }
        match TcpStream::connect_timeout(address, left) {
            Ok(tcp) => return Ok(tcp),
            Err(error) => failure = format!("連不上 {address}：{error}"),
        }
    }
    Err(failure)
}

pub struct Opened {
    pub reader: Reader,
    pub writer: Writer,
    pub info: ConnectionInfo,
}

/// DNS、TCP、TLS 全部要在 `timeout` 內完成。
pub fn open(
    url: &Url,
    roots: &Roots,
    alpn: &[&str],
    timeout: Duration,
    cancel: Option<&Cancel>,
) -> Result<Opened, String> {
    let deadline = Instant::now() + timeout;
    let tcp = dial(&url.host, url.port, deadline, cancel)?;
    let Some(cancel) = cancel else {
        return finish(tcp, url, roots, alpn, deadline);
    };
    let watched = tcp
        .try_clone()
        .map_err(|error| format!("設定連線失敗：{error}"))?;
    let Some(id) = cancel.watch(watched) else {
        return Err("已取消".to_owned());
    };
    let opened = finish(tcp, url, roots, alpn, deadline);
    if cancel.release(id) {
        opened
    } else {
        Err("已取消".to_owned())
    }
}

fn finish(
    tcp: TcpStream,
    url: &Url,
    roots: &Roots,
    alpn: &[&str],
    deadline: Instant,
) -> Result<Opened, String> {
    let text = |error: std::io::Error| format!("設定連線失敗：{error}");
    tcp.set_nodelay(true).map_err(text)?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(text)?;
    let info = ConnectionInfo {
        local: tcp.local_addr().map_err(text)?,
        remote: tcp.peer_addr().map_err(text)?,
    };
    if !url.is_secure() {
        let writer = tcp.try_clone().map_err(text)?;
        return Ok(Opened {
            reader: Reader::Plain(tcp),
            writer: Writer::Plain(writer),
            info,
        });
    }
    let session = tls::connect(tcp, &url.host, roots, alpn, deadline)
        .map_err(|error| format!("TLS 握手失敗：{error}"))?;
    Ok(Opened {
        reader: Reader::Tls(session.reader),
        writer: Writer::Tls(session.writer),
        info,
    })
}
