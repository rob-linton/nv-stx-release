//! The one HTTP/1.1 exchange of an import (R6, R7): TLS over the egress-dialled stream with `tls.external`, one `GET`
//! with `Host`, an optional `Authorization: Bearer` and `Connection: close`, then:
//!
//! - a head of at most 16 KiB, read within 30 s of the start (the handshake included);
//! - any 3xx is a redirect, refused and never followed; any other status but 200 is unavailable;
//! - `Transfer-Encoding` (chunked) is refused; exactly one `Content-Length` of decimal digits is required, at most the
//!   source's `max_artifact_bytes` and equal to `expected_size` when given, all checked before a body byte is read;
//! - exactly `Content-Length` body bytes are written to the sink while SHA-256 is computed; a read that waits 30 s, a
//!   total past 60 s plus the size at the source's bandwidth (or at 1 MiB/s when it sets none), or an early end is
//!   unavailable; with `bandwidth_limit_bytes_per_s` set, reads are paced to it. No retry.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep_until, timeout_at};
use tokio_rustls::TlsConnector;

/// The largest response head read.
const MAX_HEAD: usize = 16 * 1024;
/// The handshake, the request and the head (R7: head 30 s).
const HEAD_DEADLINE: Duration = Duration::from_secs(30);
/// The longest wait for one body read (R7: idle read 30 s).
const IDLE: Duration = Duration::from_secs(30);
/// The slack on top of the size at the bandwidth (R7: plus 60 s).
const SLACK: Duration = Duration::from_secs(60);
/// The rate the total deadline assumes when the source sets no bandwidth limit.
const FLOOR_BYTES_PER_S: u64 = 1024 * 1024;

/// What to fetch.
pub(crate) struct Request<'a> {
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) path: &'a str,
    /// The credential line; never logged.
    pub(crate) bearer: Option<&'a str>,
    pub(crate) max_bytes: u64,
    pub(crate) expected_size: Option<u64>,
    pub(crate) bytes_per_s: Option<u64>,
}

/// Why the exchange failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// A 3xx answer (redirects are `Deny`).
    Redirect,
    /// The answer breaks the source's policy: no or a bad `Content-Length`, chunked, over the size, not the expected
    /// size; or the server's certificate does not chain to the source's CA.
    Policy,
    /// The network, TLS transport or HTTP failed (status, timeout, early end).
    Unavailable,
    /// The staging file could not be written.
    Local,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A handshake error: a certificate that does not verify against the source's anchors is a policy refusal; anything
/// else is a transport failure.
fn handshake_failure(e: &std::io::Error) -> Failure {
    match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::InvalidCertificate(_)) => Failure::Policy,
        _ => Failure::Unavailable,
    }
}

/// The status and the `Content-Length` of a head, or the refusal.
fn parse_head(head: &[u8], req: &Request<'_>) -> Result<u64, Failure> {
    let text = std::str::from_utf8(head).map_err(|_| Failure::Unavailable)?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .and_then(|r| r.get(..3))
        .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(Failure::Unavailable)?;
    // SEAM-12 INV-NET-28: a redirect is refused, never followed
    if (300..=399).contains(&status) {
        return Err(Failure::Redirect);
    }
    if status != 200 {
        return Err(Failure::Unavailable);
    }
    let mut lengths = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(Failure::Unavailable);
        };
        let name = name.to_ascii_lowercase();
        if name == "transfer-encoding" {
            return Err(Failure::Policy);
        }
        if name == "content-length" {
            lengths.push(value.trim().to_owned());
        }
    }
    let [len] = lengths.as_slice() else {
        return Err(Failure::Policy);
    };
    if len.is_empty() || len.len() > 20 || !len.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Failure::Policy);
    }
    let len = len.parse::<u64>().map_err(|_| Failure::Policy)?;
    if len > req.max_bytes || req.expected_size.is_some_and(|e| e != len) {
        return Err(Failure::Policy);
    }
    Ok(len)
}

/// Fetches `req` over `tcp` into `sink`: the body's size and its SHA-256 in lowercase hex.
pub(crate) async fn get(
    tcp: tokio::net::TcpStream,
    cfg: Arc<rustls::ClientConfig>,
    name: ServerName<'static>,
    req: &Request<'_>,
    sink: &mut impl Write,
) -> Result<(u64, String), Failure> {
    let start = Instant::now();
    let head_deadline = start + HEAD_DEADLINE;
    let mut tls = timeout_at(head_deadline, TlsConnector::from(cfg).connect(name, tcp))
        .await
        .map_err(|_| Failure::Unavailable)?
        .map_err(|e| handshake_failure(&e))?;
    let host = if req.port == 443 {
        req.host.to_owned()
    } else {
        format!("{}:{}", req.host, req.port)
    };
    let mut head = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: nv-stx-console\r\nAccept: */*\r\n",
        req.path
    );
    if let Some(b) = req.bearer {
        // R4 (interim, OD-CON-13 open): the credential's one use; it is never logged or written anywhere
        head.push_str("Authorization: Bearer ");
        head.push_str(b);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    let sent = timeout_at(head_deadline, tls.write_all(head.as_bytes())).await;
    drop(head);
    sent.map_err(|_| Failure::Unavailable)?
        .map_err(|_| Failure::Unavailable)?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = vec![0u8; 16 * 1024];
    let end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err(Failure::Unavailable);
        }
        let n = timeout_at(head_deadline, tls.read(&mut chunk))
            .await
            .map_err(|_| Failure::Unavailable)?
            .map_err(|_| Failure::Unavailable)?;
        if n == 0 {
            return Err(Failure::Unavailable);
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
    };
    if end > MAX_HEAD {
        return Err(Failure::Unavailable);
    }
    let len = parse_head(buf.get(..end).unwrap_or(&[]), req)?;

    let rate = req.bytes_per_s.unwrap_or(FLOOR_BYTES_PER_S).max(1);
    let total_deadline = start + SLACK + Duration::from_secs(len / rate);
    let body_start = Instant::now();
    let mut hasher = digest::Context::new(&digest::SHA256);
    let mut got: u64 = 0;
    let mut take = |bytes: &[u8], got: &mut u64| -> Result<(), Failure> {
        let room = usize::try_from(len.saturating_sub(*got)).unwrap_or(usize::MAX);
        let part = bytes.get(..bytes.len().min(room)).unwrap_or(&[]);
        sink.write_all(part).map_err(|_| Failure::Local)?;
        hasher.update(part);
        *got = got.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX));
        Ok(())
    };
    take(buf.get(end.saturating_add(4)..).unwrap_or(&[]), &mut got)?;
    while got < len {
        if let Some(bw) = req.bytes_per_s {
            // R7: pace reads to the source's bandwidth
            let due = body_start + Duration::from_millis(got.saturating_mul(1000) / bw.max(1));
            if due > Instant::now() {
                sleep_until(due.min(total_deadline)).await;
            }
        }
        let wait = (Instant::now() + IDLE).min(total_deadline);
        let n = timeout_at(wait, tls.read(&mut chunk))
            .await
            .map_err(|_| Failure::Unavailable)?
            .map_err(|_| Failure::Unavailable)?;
        if n == 0 {
            return Err(Failure::Unavailable);
        }
        take(chunk.get(..n).unwrap_or(&[]), &mut got)?;
    }
    let sum = hasher.finish();
    let hex: String = sum.as_ref().iter().map(|x| format!("{x:02x}")).collect();
    Ok((len, hex))
}

#[cfg(test)]
mod tests {
    use super::{Failure, Request, parse_head};

    fn req(max: u64, expected: Option<u64>) -> Request<'static> {
        Request {
            host: "pkg.example.com",
            port: 443,
            path: "/a.nvx",
            bearer: None,
            max_bytes: max,
            expected_size: expected,
            bytes_per_s: None,
        }
    }

    /// The head rules: ALLOW one length within the bounds; DENY a redirect, another status, chunked, no length, two
    /// lengths, a signed or non-decimal length, one over the maximum and one that is not the expected size.
    #[test]
    fn a_head_needs_200_and_exactly_one_bounded_content_length() {
        let r = req(100, None);
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 42", &r),
            Ok(42)
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\ncontent-length:7", &req(100, Some(7))),
            Ok(7)
        );
        for (head, want) in [
            (
                &b"HTTP/1.1 302 Found\r\nLocation: https://x/\r\nContent-Length: 0"[..],
                Failure::Redirect,
            ),
            (
                b"HTTP/1.1 301 Moved\r\nContent-Length: 0",
                Failure::Redirect,
            ),
            (
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0",
                Failure::Unavailable,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
                Failure::Policy,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked",
                Failure::Policy,
            ),
            (b"HTTP/1.1 200 OK", Failure::Policy),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4",
                Failure::Policy,
            ),
            (b"HTTP/1.1 200 OK\r\nContent-Length: +4", Failure::Policy),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 0x4", Failure::Policy),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 101", Failure::Policy),
            (b"garbage", Failure::Unavailable),
        ] {
            assert_eq!(
                parse_head(head, &r),
                Err(want),
                "{}",
                String::from_utf8_lossy(head)
            );
        }
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 8", &req(100, Some(7))),
            Err(Failure::Policy)
        );
    }
}
