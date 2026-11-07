//! A minimal HTTP/1.1 layer for the D36 load driver and its null sink: heads, `Content-Length` and chunked bodies,
//! keep-alive. Bodies are streamed through a callback in the reader's own buffer, so no object is ever held whole.
//! Bounds: a head is at most [`MAX_HEAD`] bytes and a body at most the caller's `max`; anything larger is an error.

use std::io::{Error, ErrorKind, Result};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The largest request or response head accepted.
pub const MAX_HEAD: usize = 64 * 1024;

fn bad(m: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, m.into())
}

/// Reads one head (through the blank line). `Ok(None)` on a clean EOF before any byte (an idle keep-alive close).
pub async fn read_head<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>> {
    let mut head = Vec::new();
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return if head.is_empty() {
                Ok(None)
            } else {
                Err(Error::new(ErrorKind::UnexpectedEof, "EOF inside a head"))
            };
        }
        let mut used = 0;
        let mut done = false;
        for &b in buf {
            // the bound is per byte: a head never grows past MAX_HEAD, whatever the reader's buffer size
            if head.len() == MAX_HEAD {
                return Err(bad("head larger than 64 KiB"));
            }
            head.push(b);
            used += 1;
            if head.ends_with(b"\r\n\r\n") {
                done = true;
                break;
            }
        }
        r.consume(used);
        if done {
            return Ok(Some(head));
        }
    }
}

/// Header lines of a head (after its first line), as (lower-case name, trimmed value).
fn headers(lines: std::str::Split<'_, &str>) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for l in lines.filter(|l| !l.is_empty()) {
        let (n, v) = l
            .split_once(':')
            .ok_or_else(|| bad(format!("malformed header line {l:?}")))?;
        out.push((n.trim().to_ascii_lowercase(), v.trim().to_owned()));
    }
    Ok(out)
}

/// A parsed response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// A parsed request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

pub fn parse_response(raw: &[u8]) -> Result<ResponseHead> {
    let s = std::str::from_utf8(raw).map_err(|_| bad("head is not UTF-8"))?;
    let mut lines = s.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.splitn(3, ' ');
    let (v, code) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    if v != "HTTP/1.1" && v != "HTTP/1.0" {
        return Err(bad(format!("not an HTTP/1.x status line: {first:?}")));
    }
    let status = code
        .parse()
        .map_err(|_| bad(format!("bad status {code:?}")))?;
    Ok(ResponseHead {
        status,
        headers: headers(lines)?,
    })
}

pub fn parse_request(raw: &[u8]) -> Result<RequestHead> {
    let s = std::str::from_utf8(raw).map_err(|_| bad("head is not UTF-8"))?;
    let mut lines = s.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split(' ');
    let (m, t, v) = (parts.next(), parts.next(), parts.next());
    match (m, t, v, parts.next()) {
        (Some(m), Some(t), Some("HTTP/1.1"), None) if !m.is_empty() && t.starts_with('/') => {
            Ok(RequestHead {
                method: m.to_owned(),
                target: t.to_owned(),
                headers: headers(lines)?,
            })
        }
        _ => Err(bad(format!("malformed request line {first:?}"))),
    }
}

/// The first value of header `name` (lower-case).
pub fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

/// How a message body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Length(u64),
    Chunked,
    /// No body (HEAD responses, 1xx/204/304).
    None,
}

/// The body framing of a message with headers `h` (`no_body` for HEAD responses and 204/304).
pub fn framing(h: &[(String, String)], no_body: bool) -> Result<Framing> {
    if no_body {
        return Ok(Framing::None);
    }
    if let Some(te) = header(h, "transfer-encoding") {
        return if te.eq_ignore_ascii_case("chunked") {
            Ok(Framing::Chunked)
        } else {
            Err(bad(format!("unsupported transfer-encoding {te:?}")))
        };
    }
    match header(h, "content-length") {
        Some(v) => v
            .parse()
            .map(Framing::Length)
            .map_err(|_| bad(format!("bad content-length {v:?}"))),
        None => Ok(Framing::Length(0)),
    }
}

async fn line<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<String> {
    let mut v = Vec::new();
    let mut lim = (&mut *r).take(4096);
    lim.read_until(b'\n', &mut v).await?;
    if !v.ends_with(b"\r\n") {
        return Err(bad("chunk line too long or truncated"));
    }
    v.truncate(v.len() - 2);
    String::from_utf8(v).map_err(|_| bad("chunk line is not UTF-8"))
}

/// Streams `n` body bytes through `f`.
async fn exact<R: AsyncBufRead + Unpin>(
    r: &mut R,
    mut n: u64,
    f: &mut impl FnMut(&[u8]),
) -> Result<()> {
    while n > 0 {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Err(Error::new(ErrorKind::UnexpectedEof, "EOF inside a body"));
        }
        let k = buf.len().min(n.min(usize::MAX as u64) as usize);
        f(&buf[..k]);
        r.consume(k);
        n -= k as u64;
    }
    Ok(())
}

/// Reads a body of `framing`, at most `max` bytes, streaming it through `f`; returns its length.
pub async fn read_body<R: AsyncBufRead + Unpin>(
    r: &mut R,
    framing: Framing,
    max: u64,
    mut f: impl FnMut(&[u8]),
) -> Result<u64> {
    match framing {
        Framing::None => Ok(0),
        Framing::Length(n) => {
            if n > max {
                return Err(bad(format!("body of {n} bytes exceeds {max}")));
            }
            exact(r, n, &mut f).await?;
            Ok(n)
        }
        Framing::Chunked => {
            let mut total = 0u64;
            loop {
                let l = line(r).await?;
                let size_hex = l.split(';').next().unwrap_or_default().trim();
                let n = u64::from_str_radix(size_hex, 16)
                    .map_err(|_| bad(format!("bad chunk size {l:?}")))?;
                if n == 0 {
                    // trailers, up to the blank line
                    while !line(r).await?.is_empty() {}
                    return Ok(total);
                }
                total = total
                    .checked_add(n)
                    .filter(|t| *t <= max)
                    .ok_or_else(|| bad("chunked body exceeds max"))?;
                exact(r, n, &mut f).await?;
                if !line(r).await?.is_empty() {
                    return Err(bad("chunk not followed by CRLF"));
                }
            }
        }
    }
}

/// Writes a head: `first` line, then `headers`, then the blank line.
pub async fn write_head<W: AsyncWrite + Unpin>(
    w: &mut W,
    first: &str,
    headers: &[(String, String)],
) -> Result<()> {
    let mut s = String::with_capacity(256);
    s.push_str(first);
    s.push_str("\r\n");
    for (n, v) in headers {
        if n.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err(bad(
                "header name or value carries CR, LF or a colon in the name",
            ));
        }
        s.push_str(n);
        s.push_str(": ");
        s.push_str(v);
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    w.write_all(s.as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn parses_heads_and_both_body_framings_with_keep_alive() {
        rt().block_on(async {
            let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"abc\"\r\n\r\nhello\
                         HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nT: 1\r\n\r\n";
            let mut r = BufReader::new(&wire[..]);
            let h = parse_response(&read_head(&mut r).await.unwrap().unwrap()).unwrap();
            assert_eq!(h.status, 200);
            assert_eq!(header(&h.headers, "etag"), Some("\"abc\""));
            let mut got = Vec::new();
            let n = read_body(&mut r, framing(&h.headers, false).unwrap(), 100, |b| got.extend_from_slice(b)).await.unwrap();
            assert_eq!((n, got.as_slice()), (5, &b"hello"[..]));
            let head2 = parse_response(&read_head(&mut r).await.unwrap().unwrap()).unwrap();
            assert_eq!(framing(&head2.headers, false).unwrap(), Framing::Chunked);
            let mut got2 = Vec::new();
            let n2 = read_body(&mut r, Framing::Chunked, 100, |b| got2.extend_from_slice(b)).await.unwrap();
            assert_eq!((n2, got2.as_slice()), (5, &b"abcde"[..]));
            // clean EOF between messages is an idle close, not an error
            assert!(read_head(&mut r).await.unwrap().is_none());
        });
    }

    #[test]
    fn refuses_oversized_truncated_and_malformed_input() {
        rt().block_on(async {
            let mut big = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
            big.extend(std::iter::repeat_n(b'a', MAX_HEAD + 10));
            big.extend_from_slice(b"\r\n\r\n");
            assert!(
                read_head(&mut BufReader::new(&big[..])).await.is_err(),
                "head > 64 KiB"
            );
            assert!(
                read_head(&mut BufReader::new(&b"HTTP/1.1 200 OK\r\n"[..]))
                    .await
                    .is_err(),
                "EOF in head"
            );
            let mut short = BufReader::new(&b"abc"[..]);
            assert!(
                read_body(&mut short, Framing::Length(5), 100, |_| {})
                    .await
                    .is_err(),
                "short body"
            );
            let mut over = BufReader::new(&b"abcdef"[..]);
            assert!(
                read_body(&mut over, Framing::Length(6), 5, |_| {})
                    .await
                    .is_err(),
                "body over max"
            );
            assert!(parse_response(b"HTTP/2 200 OK\r\n\r\n").is_err());
            assert!(parse_request(b"GET nopath HTTP/1.1\r\n\r\n").is_err());
            assert!(parse_request(b"PUT /b/k HTTP/1.1\r\nHost: x\r\n\r\n").is_ok());
            assert!(framing(&[("transfer-encoding".into(), "gzip".into())], false).is_err());
            let mut w = Vec::new();
            assert!(
                write_head(&mut w, "GET / HTTP/1.1", &[("x".into(), "a\r\nb".into())])
                    .await
                    .is_err(),
                "header injection"
            );
        });
    }
}
