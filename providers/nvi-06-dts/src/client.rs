//! The DTS reader's HTTP client: GET only, loopback only, `/metrics` only, bounded in size and time.
//!
//! The request bytes are built from constants and the port alone, so no code path can send another method, host or
//! path: the only inputs a caller gives are checked once, at construction ([`DtsClient::new`]), and a refused one never
//! yields a client. The request is HTTP/1.0 with `Connection: close` and `Accept-Encoding: identity`, so the answer is
//! one close-delimited identity body: a `Transfer-Encoding`, a non-identity `Content-Encoding`, a redirect or any other
//! status is refused (never followed), and so is anything past [`MAX_RESPONSE`] or [`READ_DEADLINE`].
//!
//! The dial is a Local-plane loopback TCP connection named explicitly (SEAM-12 plane `0x00`: "`127.0.0.1`/`::1` only
//! when named explicitly"); it never leaves the card, so it is not an egress row (SEAM-12 §3.5).

use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// The one method the client sends.
pub const METHOD: &str = "GET";
/// The one path the client reads: DTS's Prometheus export (fsp01 evidence `s04-t6-dts-dms-pins-20261108`).
pub const DTS_PATH: &str = "/metrics";
/// DTS's Prometheus port on fsp01 (`clx_config.ini` `prometheus=http://<wildcard>:9100`, same evidence).
pub const DTS_PORT: u16 = 9100;
/// The largest answer read, head and body together.
pub const MAX_RESPONSE: usize = 4 << 20;
/// The largest answer head.
pub const MAX_HEAD: usize = 16 * 1024;
/// The connect deadline.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// The deadline of one whole read, connect included.
pub const READ_DEADLINE: Duration = Duration::from_secs(3);

/// Why [`DtsClient::new`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientRefusal {
    /// Not [`METHOD`].
    Method,
    /// Not a loopback address.
    Host,
    /// Not [`DTS_PATH`].
    Path,
}

/// Why one read failed. Its [`fmt::Display`] is the reason the report carries: short, and never the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The connect failed.
    Connect(std::io::ErrorKind),
    /// The request could not be written.
    Write(std::io::ErrorKind),
    /// A read failed.
    Read(std::io::ErrorKind),
    /// The deadline passed.
    Timeout,
    /// The answer was larger than the bound.
    TooLarge,
    /// The status was not 200 (a redirect included: it is never followed).
    Status(u16),
    /// The answer was not the expected HTTP shape.
    Malformed(&'static str),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(k) => write!(f, "connect: {k}"),
            Self::Write(k) => write!(f, "write: {k}"),
            Self::Read(k) => write!(f, "read: {k}"),
            Self::Timeout => f.write_str("timeout"),
            Self::TooLarge => f.write_str("response_too_large"),
            Self::Status(s) => write!(f, "http_status: {s}"),
            Self::Malformed(w) => write!(f, "malformed: {w}"),
        }
    }
}

/// The DTS reader's client: a loopback address and a port; the method and the path are constants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtsClient {
    addr: SocketAddr,
    max_response: usize,
    deadline: Duration,
}

impl DtsClient {
    /// The production client: `GET http://127.0.0.1:9100/metrics`.
    #[must_use]
    pub const fn dts() -> Self {
        Self {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DTS_PORT),
            max_response: MAX_RESPONSE,
            deadline: READ_DEADLINE,
        }
    }

    /// A client for `method host:port path`: refused unless `method` is [`METHOD`], `host` is a loopback address and
    /// `path` is [`DTS_PATH`]. The port is the only free input (a test's fake export listens on an ephemeral one).
    ///
    /// # Errors
    /// [`ClientRefusal`], checked in that order.
    pub fn new(method: &str, host: IpAddr, port: u16, path: &str) -> Result<Self, ClientRefusal> {
        // SEAM-26 INV-NVP-35: a read-only adapter has no request but GET; there is no vendor-command path
        if method != METHOD {
            return Err(ClientRefusal::Method);
        }
        // SEAM-26 INV-NVP-35: no proxy to another host; the adapter reads only the card-local export
        if !host.is_loopback() {
            return Err(ClientRefusal::Host);
        }
        if path != DTS_PATH {
            return Err(ClientRefusal::Path);
        }
        Ok(Self {
            addr: SocketAddr::new(host, port),
            max_response: MAX_RESPONSE,
            deadline: READ_DEADLINE,
        })
    }

    /// This client with tighter bounds (never looser than [`MAX_RESPONSE`] and [`READ_DEADLINE`]).
    #[must_use]
    pub fn with_bounds(mut self, max_response: usize, deadline: Duration) -> Self {
        self.max_response = max_response.min(MAX_RESPONSE);
        self.deadline = deadline.min(READ_DEADLINE);
        self
    }

    /// The address it dials.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The request bytes: built from constants and the port only.
    fn request(&self) -> Vec<u8> {
        let host = match self.addr.ip() {
            IpAddr::V4(a) => format!("{a}:{}", self.addr.port()),
            IpAddr::V6(a) => format!("[{a}]:{}", self.addr.port()),
        };
        format!(
            "{METHOD} {DTS_PATH} HTTP/1.0\r\nHost: {host}\r\nAccept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    }

    /// One read of the export: the body text of a `200`.
    ///
    /// # Errors
    /// [`FetchError`].
    pub fn get(&self) -> Result<String, FetchError> {
        let start = Instant::now();
        let mut s = TcpStream::connect_timeout(&self.addr, CONNECT_TIMEOUT.min(self.deadline))
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::TimedOut => FetchError::Timeout,
                k => FetchError::Connect(k),
            })?;
        let left = |start: Instant| {
            self.deadline
                .checked_sub(start.elapsed())
                .filter(|d| !d.is_zero())
                .ok_or(FetchError::Timeout)
        };
        s.set_write_timeout(Some(left(start)?))
            .map_err(|e| FetchError::Write(e.kind()))?;
        s.write_all(&self.request())
            .map_err(|e| FetchError::Write(e.kind()))?;
        let mut buf = Vec::with_capacity(64 * 1024);
        let mut chunk = [0u8; 16 * 1024];
        loop {
            s.set_read_timeout(Some(left(start)?))
                .map_err(|e| FetchError::Read(e.kind()))?;
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > self.max_response {
                        return Err(FetchError::TooLarge);
                    }
                    buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(FetchError::Timeout);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(FetchError::Read(e.kind())),
            }
        }
        parse_response(&buf)
    }
}

/// The body of a complete close-delimited answer.
fn parse_response(buf: &[u8]) -> Result<String, FetchError> {
    let head_end = buf
        .windows(4)
        .take(MAX_HEAD)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(FetchError::Malformed("head"))?;
    let head = std::str::from_utf8(buf.get(..head_end).unwrap_or_default())
        .map_err(|_| FetchError::Malformed("head"))?;
    let body = buf.get(head_end.saturating_add(4)..).unwrap_or_default();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let mut parts = status.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(FetchError::Malformed("status_line"));
    }
    let code: u16 = parts
        .next()
        .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|c| c.parse().ok())
        .ok_or(FetchError::Malformed("status_line"))?;
    // a redirect is a status like any other: never followed
    if code != 200 {
        return Err(FetchError::Status(code));
    }
    let mut length: Option<usize> = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or(FetchError::Malformed("header"))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(FetchError::Malformed("transfer_encoding"));
        }
        if name.eq_ignore_ascii_case("content-encoding") && !value.eq_ignore_ascii_case("identity")
        {
            return Err(FetchError::Malformed("content_encoding"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let n = value
                .parse::<usize>()
                .map_err(|_| FetchError::Malformed("content_length"))?;
            if length.is_some_and(|l| l != n) {
                return Err(FetchError::Malformed("content_length"));
            }
            length = Some(n);
        }
    }
    if length.is_some_and(|n| n != body.len()) {
        return Err(FetchError::Malformed("truncated"));
    }
    String::from_utf8(body.to_vec()).map_err(|_| FetchError::Malformed("body_not_utf8"))
}

#[cfg(test)]
mod tests;
