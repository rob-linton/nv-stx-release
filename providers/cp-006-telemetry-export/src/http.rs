//! The one HTTP/1.1 exchange OTLP export profile v1 needs (`schemas/telemetry/otlp-export-profile.v1.md` §2, §3;
//! S4.22 S2b-2): one `POST` with a protobuf body over an already connected (TLS) stream, `Connection: close`, and a
//! bounded read of the answer. No redirect is followed: the caller sees a 3xx status and refuses it under the egress
//! grant (SEAM-12 INV-NET-28). Hand-written over `std::io`, with no HTTP crate (SEAM-01 Q14: no client stack enters
//! the lock file for this slice).

use std::io::{self, Read, Write};

/// The most bytes of a response head (status line and headers).
pub const MAX_HEAD: usize = 16 * 1024;
/// The most bytes of a response body.
pub const MAX_BODY: usize = 1024 * 1024;

/// A response, with the headers the exporter reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// `Content-Type`, without parameters, lowercase; `None` when absent.
    pub content_type: Option<String>,
    /// `Retry-After` in seconds, when it is a delay in seconds (an HTTP date is ignored).
    pub retry_after_s: Option<u64>,
    /// The body (de-chunked).
    pub body: Vec<u8>,
}

fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Sends `POST <path>` with `body` (`Content-Type: <content_type>`) to `authority` on `s`, then reads the response.
///
/// # Errors
/// An I/O error, or `InvalidData` for a response that is malformed or over [`MAX_HEAD`] / [`MAX_BODY`].
pub fn post<S: Read + Write>(
    s: &mut S,
    authority: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<Response> {
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\nUser-Agent: nv-stx-cp-006\r\n\r\n",
        body.len()
    );
    let mut req = Vec::with_capacity(head.len() + body.len());
    req.extend_from_slice(head.as_bytes());
    req.extend_from_slice(body);
    s.write_all(&req)?;
    s.flush()?;
    read_response(s)
}

/// Reads one response from `s`.
///
/// # Errors
/// As [`post`].
pub fn read_response(s: &mut impl Read) -> io::Result<Response> {
    let mut buf = Vec::with_capacity(1024);
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err(bad("response head too large"));
        }
        let mut chunk = [0u8; 4096];
        let n = read_some(s, &mut chunk)?;
        if n == 0 {
            return Err(bad("connection closed before the response head ended"));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let head = std::str::from_utf8(buf.get(..head_end).unwrap_or_default())
        .map_err(|_| bad("response head is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err(bad("status line"));
    };
    if !version.starts_with("HTTP/1.") || code.len() != 3 {
        return Err(bad("status line"));
    }
    let status: u16 = code.parse().map_err(|_| bad("status code"))?;
    let (mut content_type, mut retry_after_s, mut length, mut chunked) = (None, None, None, false);
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad("header line"));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-type" => {
                content_type = Some(
                    value
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase(),
                );
            }
            "retry-after" => retry_after_s = value.parse().ok(),
            "content-length" => {
                let n: usize = value.parse().map_err(|_| bad("content-length"))?;
                if length.is_some_and(|l| l != n) {
                    return Err(bad("conflicting content-length"));
                }
                length = Some(n);
            }
            "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
            _ => {}
        }
    }
    let rest = buf
        .get(head_end.saturating_add(4)..)
        .unwrap_or_default()
        .to_vec();
    let body = if chunked {
        dechunk(s, rest)?
    } else if let Some(n) = length {
        if n > MAX_BODY {
            return Err(bad("response body too large"));
        }
        let mut body = rest;
        body.truncate(n);
        while body.len() < n {
            let mut chunk = [0u8; 4096];
            let want = (n - body.len()).min(chunk.len());
            let got = read_some(s, chunk.get_mut(..want).unwrap_or_default())?;
            if got == 0 {
                return Err(bad("connection closed inside the body"));
            }
            body.extend_from_slice(chunk.get(..got).unwrap_or_default());
        }
        body
    } else if status == 204 || status == 304 || (100..200).contains(&status) {
        Vec::new()
    } else {
        // no length: the body ends when the server closes (Connection: close)
        let mut body = rest;
        loop {
            if body.len() > MAX_BODY {
                return Err(bad("response body too large"));
            }
            let mut chunk = [0u8; 4096];
            let n = read_some(s, &mut chunk)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(chunk.get(..n).unwrap_or_default());
        }
        body
    };
    Ok(Response {
        status,
        content_type,
        retry_after_s,
        body,
    })
}

/// One read; a peer that closed without a TLS `close_notify` reads as the end of the stream.
fn read_some(s: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match s.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
            Err(e) => return Err(e),
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Decodes a chunked body: `pending` holds bytes already read past the head.
fn dechunk(s: &mut impl Read, mut pending: Vec<u8>) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut fill = |pending: &mut Vec<u8>| -> io::Result<()> {
        let mut chunk = [0u8; 4096];
        let n = read_some(s, &mut chunk)?;
        if n == 0 {
            return Err(bad("connection closed inside a chunked body"));
        }
        pending.extend_from_slice(chunk.get(..n).unwrap_or_default());
        Ok(())
    };
    loop {
        let line_end = loop {
            if let Some(i) = find(&pending, b"\r\n") {
                break i;
            }
            if pending.len() > 1024 {
                return Err(bad("chunk size line"));
            }
            fill(&mut pending)?;
        };
        let line = std::str::from_utf8(pending.get(..line_end).unwrap_or_default())
            .map_err(|_| bad("chunk size line"))?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| bad("chunk size"))?;
        pending.drain(..line_end.saturating_add(2));
        if size == 0 {
            return Ok(body);
        }
        if body.len().saturating_add(size) > MAX_BODY {
            return Err(bad("response body too large"));
        }
        while pending.len() < size.saturating_add(2) {
            fill(&mut pending)?;
        }
        body.extend_from_slice(pending.get(..size).unwrap_or_default());
        pending.drain(..size.saturating_add(2));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A stream that reads `input` and records what is written.
    struct Duplex {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn duplex(answer: &[u8]) -> Duplex {
        Duplex {
            input: io::Cursor::new(answer.to_vec()),
            output: Vec::new(),
        }
    }

    #[test]
    fn the_request_is_one_post_with_length_and_close() {
        let mut d = duplex(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 2\r\n\r\nab");
        let r = post(
            &mut d,
            "h:4318",
            "/v1/metrics",
            "application/x-protobuf",
            b"xyz",
        )
        .unwrap();
        let sent = String::from_utf8(d.output).unwrap();
        assert!(
            sent.starts_with("POST /v1/metrics HTTP/1.1\r\nHost: h:4318\r\n"),
            "{sent}"
        );
        assert!(sent.contains("\r\nContent-Length: 3\r\n"));
        assert!(sent.contains("\r\nConnection: close\r\n"));
        assert!(sent.ends_with("\r\n\r\nxyz"));
        assert_eq!(r.status, 200);
        assert_eq!(r.content_type.as_deref(), Some("application/x-protobuf"));
        assert_eq!(r.body, b"ab");
    }

    #[test]
    fn retry_after_chunked_and_unframed_bodies_are_read() {
        let mut d = duplex(b"HTTP/1.1 503 Busy\r\nRetry-After: 7\r\nContent-Length: 0\r\n\r\n");
        let r = read_response(&mut d).unwrap();
        assert_eq!((r.status, r.retry_after_s), (503, Some(7)));
        let mut d = duplex(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: Application/X-Protobuf; q=1\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        );
        let r = read_response(&mut d).unwrap();
        assert_eq!(r.body, b"abcde");
        assert_eq!(r.content_type.as_deref(), Some("application/x-protobuf"));
        let mut d = duplex(b"HTTP/1.0 200 OK\r\n\r\nuntil-close");
        assert_eq!(read_response(&mut d).unwrap().body, b"until-close");
    }

    #[test]
    fn malformed_or_oversize_answers_are_refused() {
        for answer in [
            &b"garbage\r\n\r\n"[..],
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno-colon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nab",
            b"HTTP/1.1 200 OK",
        ] {
            assert!(read_response(&mut duplex(answer)).is_err(), "{answer:?}");
        }
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert!(read_response(&mut duplex(huge.as_bytes())).is_err());
    }
}
