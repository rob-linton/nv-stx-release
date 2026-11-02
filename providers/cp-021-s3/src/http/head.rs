//! The strict HTTP/1.1 request-head parser (WP-D0-16 plan §3.7; SEAM-07 §3.3 bounds).
//!
//! It is sans-I/O: [`parse_head`] takes the bytes read so far and either returns the parsed head and its length, asks
//! for more (`Incomplete`), or refuses. The parser rejects anything that lets two parsers disagree on where a request
//! ends:
//! - CRLF only: a bare CR or a bare LF is refused;
//! - no obs-fold;
//! - `Content-Length` must be decimal digits and appear once;
//! - `Content-Length` together with `Transfer-Encoding` is refused, and `Transfer-Encoding` must be exactly `chunked`;
//! - exactly one `Host`.
//!
//! Every part is kept as the raw bytes received: SigV4 and byte-exact forwarding need them (SEAM-07 INV-S3-02,
//! SEAM-08 INV-RPC-20).

/// SEAM-07 §3.3 parser bounds (defaults; the configuration keys are SEAM-19's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Request line and target, bytes.
    pub request_line_max: usize,
    /// The header block (every header line), bytes.
    pub header_block_max: usize,
    /// Header lines.
    pub header_count_max: usize,
    /// One header value, bytes.
    pub header_value_max: usize,
}

/// The SEAM-07 §3.3 defaults: 16 KiB, 16 KiB, 100 headers, 8 KiB.
pub const DEFAULT_LIMITS: Limits = Limits {
    request_line_max: 16 << 10,
    header_block_max: 16 << 10,
    header_count_max: 100,
    header_value_max: 8 << 10,
};

/// One header as received: the name and the value, with optional whitespace around the value removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}

/// How the request body is framed at the HTTP layer. aws-chunked is a content encoding over a `Length` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    /// No body (no `Content-Length` and no `Transfer-Encoding`).
    None,
    /// `Content-Length` bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
}

/// A parsed request head. Every slice borrows the caller's buffer, byte-exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestHead<'a> {
    pub method: &'a [u8],
    /// The request target as received (origin-form).
    pub target: &'a [u8],
    /// The target before `?`.
    pub path: &'a [u8],
    /// The target after the first `?`, if any.
    pub query: Option<&'a [u8]>,
    pub headers: Vec<Header<'a>>,
    pub framing: BodyFraming,
    /// `Expect: 100-continue` was sent. The lb sends `100 Continue` only after storage's `Accepted` (SEAM-07 §3.2).
    pub expect_continue: bool,
    /// False when `Connection: close` was sent.
    pub keep_alive: bool,
}

impl<'a> RequestHead<'a> {
    /// The head as the SigV4 verifier takes it (`crate::sigv4::RawRequestHead`): method, raw path, raw query (empty
    /// when absent) and every header pair as received, in wire order. `pairs` is a reused per-connection buffer, so
    /// this allocates nothing after warm-up (WP-D0-16 §5.2).
    pub fn sigv4_head<'s>(
        &'s self,
        pairs: &'s mut Vec<(&'a [u8], &'a [u8])>,
    ) -> crate::sigv4::RawRequestHead<'s>
    where
        'a: 's,
    {
        pairs.clear();
        pairs.extend(self.headers.iter().map(|h| (h.name, h.value)));
        crate::sigv4::RawRequestHead {
            method: self.method,
            raw_path: self.path,
            raw_query: self.query.unwrap_or_default(),
            headers: pairs,
        }
    }

    /// The first header named `name` (ASCII case-insensitive).
    pub fn header(&self, name: &[u8]) -> Option<&'a [u8]> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value)
    }
}

/// Why a head was refused, or that more bytes are needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadError {
    /// Not yet a complete head; read more (bounded by the limits).
    Incomplete,
    RequestLineTooLong,
    HeaderSectionTooLarge,
    TooManyHeaders,
    HeaderValueTooLarge,
    BareCr,
    BareLf,
    ObsFold,
    BadRequestLine,
    BadMethod,
    BadTarget,
    UnsupportedVersion,
    BadHeaderName,
    BadHeaderValue,
    BadContentLength,
    DuplicateContentLength,
    ContentLengthWithTransferEncoding,
    UnsupportedTransferEncoding,
    HostMissingOrDuplicate,
    UnsupportedExpect,
}

impl HeadError {
    /// The HTTP status the lb answers with (SEAM-07 §3.3: `414`-style `InvalidURI` for the request line, `400` for the
    /// header bounds and malformed heads, `505` for the version, `417` for an unknown expectation). `Incomplete` is
    /// not an answer.
    pub fn status(self) -> Option<u16> {
        match self {
            HeadError::Incomplete => None,
            HeadError::RequestLineTooLong => Some(414),
            HeadError::UnsupportedVersion => Some(505),
            HeadError::UnsupportedExpect => Some(417),
            HeadError::UnsupportedTransferEncoding => Some(501),
            _ => Some(400),
        }
    }
}

const CRLF: &[u8] = b"\r\n";

/// RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| is_tchar(*b))
}

/// Field-value octets: HTAB, visible ASCII, space, and obs-text.
fn is_field_value(s: &[u8]) -> bool {
    s.iter()
        .all(|b| *b == b'\t' || (0x20..=0x7E).contains(b) || *b >= 0x80)
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// The headers named `n` (ASCII case-insensitive), in wire order.
fn named<'h, 'a>(
    headers: &'h [Header<'a>],
    n: &'static [u8],
) -> impl Iterator<Item = &'h Header<'a>> {
    headers
        .iter()
        .filter(move |h| h.name.eq_ignore_ascii_case(n))
}

/// The single header named `n`: `Ok(None)` when absent, `Err(())` when it occurs more than once.
fn at_most_one<'h, 'a>(headers: &'h [Header<'a>], n: &[u8]) -> Result<Option<&'h Header<'a>>, ()> {
    let mut it = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(n));
    match (it.next(), it.next()) {
        (None, _) => Ok(None),
        (Some(h), None) => Ok(Some(h)),
        (Some(_), Some(_)) => Err(()),
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Splits `s` at every CRLF (the head without its final empty line).
fn lines(s: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(at) = find(rest, CRLF) {
        let (line, tail) = rest.split_at(at);
        out.push(line);
        rest = tail.get(CRLF.len()..).unwrap_or_default();
    }
    out.push(rest);
    out
}

fn parse_u64_decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.iter().try_fold(0u64, |acc, d| {
        acc.checked_mul(10)?
            .checked_add(u64::from(d.wrapping_sub(b'0')))
    })
}

/// Parse a request head at the start of `buf`.
///
/// # Errors
/// [`HeadError`]; `Incomplete` means read more bytes, within the limits.
pub fn parse_head<'a>(
    buf: &'a [u8],
    limits: &Limits,
) -> Result<(RequestHead<'a>, usize), HeadError> {
    let max_head = limits
        .request_line_max
        .saturating_add(limits.header_block_max)
        .saturating_add(4);
    let window = buf.get(..buf.len().min(max_head)).unwrap_or_default();
    let Some(end) = find(window, b"\r\n\r\n") else {
        // A request line already past its bound, or a head past the whole bound, is refused now.
        let first_line_open = find(window, CRLF).is_none();
        if first_line_open && window.len() > limits.request_line_max {
            return Err(HeadError::RequestLineTooLong);
        }
        if buf.len() >= max_head {
            return Err(HeadError::HeaderSectionTooLarge);
        }
        return Err(HeadError::Incomplete);
    };
    let head = window.get(..end).ok_or(HeadError::Incomplete)?;
    let head_len = end.checked_add(4).ok_or(HeadError::HeaderSectionTooLarge)?;

    let all = lines(head);
    // Inside a line, any CR or LF is a bare one: CRLF pairs were consumed by the split.
    for l in &all {
        if l.contains(&b'\r') {
            return Err(HeadError::BareCr);
        }
        if l.contains(&b'\n') {
            return Err(HeadError::BareLf);
        }
    }
    let (request_line, header_lines) = all.split_first().ok_or(HeadError::BadRequestLine)?;
    if request_line.len() > limits.request_line_max {
        return Err(HeadError::RequestLineTooLong);
    }
    let header_block = head
        .len()
        .checked_sub(request_line.len())
        .ok_or(HeadError::BadRequestLine)?;
    if header_block > limits.header_block_max {
        return Err(HeadError::HeaderSectionTooLarge);
    }

    // Request line: method SP target SP HTTP/1.1, single spaces.
    let mut parts = request_line.splitn(3, |b| *b == b' ');
    let method = parts.next().ok_or(HeadError::BadRequestLine)?;
    let target = parts.next().ok_or(HeadError::BadRequestLine)?;
    let version = parts.next().ok_or(HeadError::BadRequestLine)?;
    if !is_token(method) {
        return Err(HeadError::BadMethod);
    }
    if version.contains(&b' ') {
        return Err(HeadError::BadRequestLine);
    }
    if version != b"HTTP/1.1" {
        return Err(if version.starts_with(b"HTTP/") {
            HeadError::UnsupportedVersion
        } else {
            HeadError::BadRequestLine
        });
    }
    // Origin-form only: no absolute-form, no asterisk-form; visible ASCII.
    if !target.starts_with(b"/") || !target.iter().all(|b| (0x21..=0x7E).contains(b)) {
        return Err(HeadError::BadTarget);
    }
    let (path, query) = match target.iter().position(|b| *b == b'?') {
        Some(q) => (
            target.get(..q).unwrap_or_default(),
            target.get(q.saturating_add(1)..),
        ),
        None => (target, None),
    };

    let mut headers = Vec::new();
    for line in header_lines {
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return Err(HeadError::ObsFold);
        }
        let colon = line
            .iter()
            .position(|b| *b == b':')
            .ok_or(HeadError::BadHeaderName)?;
        let name = line.get(..colon).unwrap_or_default();
        if !is_token(name) {
            return Err(HeadError::BadHeaderName);
        }
        let value = trim_ows(line.get(colon.saturating_add(1)..).unwrap_or_default());
        if value.len() > limits.header_value_max {
            return Err(HeadError::HeaderValueTooLarge);
        }
        if !is_field_value(value) {
            return Err(HeadError::BadHeaderValue);
        }
        if headers.len() >= limits.header_count_max {
            return Err(HeadError::TooManyHeaders);
        }
        headers.push(Header { name, value });
    }

    let content_length = match at_most_one(&headers, b"content-length") {
        Ok(None) => None,
        Ok(Some(h)) => Some(parse_u64_decimal(h.value).ok_or(HeadError::BadContentLength)?),
        Err(()) => return Err(HeadError::DuplicateContentLength),
    };
    let chunked = match at_most_one(&headers, b"transfer-encoding") {
        Ok(None) => false,
        Ok(Some(h)) if h.value.eq_ignore_ascii_case(b"chunked") => true,
        _ => return Err(HeadError::UnsupportedTransferEncoding),
    };
    let framing = match (content_length, chunked) {
        (Some(_), true) => return Err(HeadError::ContentLengthWithTransferEncoding),
        (Some(n), false) => BodyFraming::Length(n),
        (None, true) => BodyFraming::Chunked,
        (None, false) => BodyFraming::None,
    };
    match at_most_one(&headers, b"host") {
        Ok(Some(h)) if !h.value.is_empty() => {}
        _ => return Err(HeadError::HostMissingOrDuplicate),
    }
    let mut expect_continue = false;
    for h in named(&headers, b"expect") {
        if h.value.eq_ignore_ascii_case(b"100-continue") {
            expect_continue = true;
        } else {
            return Err(HeadError::UnsupportedExpect);
        }
    }
    let keep_alive = !named(&headers, b"connection").any(|h| {
        h.value
            .split(|b| *b == b',')
            .any(|t| trim_ows(t).eq_ignore_ascii_case(b"close"))
    });

    Ok((
        RequestHead {
            method,
            target,
            path,
            query,
            headers,
            framing,
            expect_continue,
            keep_alive,
        },
        head_len,
    ))
}

#[cfg(test)]
// Test fixtures, not the untrusted-byte parser the crate-level denies guard.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const PUT: &[u8] = b"PUT /bucket/a%2Fb?x-id=PutObject HTTP/1.1\r\nHost: s3.example\r\n\
x-amz-content-sha256: UNSIGNED-PAYLOAD\r\nContent-Length: 11\r\nExpect: 100-continue\r\n\r\nhello world";

    fn parse(b: &[u8]) -> Result<RequestHead<'_>, HeadError> {
        parse_head(b, &DEFAULT_LIMITS).map(|(h, _)| h)
    }

    #[test]
    fn a_put_head_parses_with_its_raw_parts() {
        let (h, len) = parse_head(PUT, &DEFAULT_LIMITS).unwrap();
        assert_eq!(h.method, b"PUT");
        assert_eq!(h.target, b"/bucket/a%2Fb?x-id=PutObject");
        assert_eq!(h.path, b"/bucket/a%2Fb");
        assert_eq!(h.query, Some(&b"x-id=PutObject"[..]));
        assert_eq!(h.framing, BodyFraming::Length(11));
        assert!(h.expect_continue && h.keep_alive);
        assert_eq!(
            h.header(b"X-AMZ-CONTENT-SHA256"),
            Some(&b"UNSIGNED-PAYLOAD"[..])
        );
        assert_eq!(PUT.get(len..), Some(&b"hello world"[..]));
    }

    #[test]
    fn the_sigv4_head_carries_the_raw_bytes_in_wire_order() {
        use crate::sigv4::{RawRequestHead, Scratch, canonical_request};
        let (h, _) = parse_head(PUT, &DEFAULT_LIMITS).unwrap();
        let mut pairs = Vec::new();
        let v = h.sigv4_head(&mut pairs);
        assert_eq!(v.method, b"PUT");
        assert_eq!(v.raw_path, b"/bucket/a%2Fb");
        assert_eq!(v.raw_query, b"x-id=PutObject");
        let names: Vec<&[u8]> = v.headers.iter().map(|(n, _)| *n).collect();
        let want: [&[u8]; 4] = [
            b"Host",
            b"x-amz-content-sha256",
            b"Content-Length",
            b"Expect",
        ];
        assert_eq!(names, want);
        // The verifier's canonical request from the bridge equals the one from a hand-built head of the same bytes.
        let hand: [(&[u8], &[u8]); 4] = [
            (b"Host", b"s3.example"),
            (b"x-amz-content-sha256", b"UNSIGNED-PAYLOAD"),
            (b"Content-Length", b"11"),
            (b"Expect", b"100-continue"),
        ];
        let by_hand = RawRequestHead {
            method: b"PUT",
            raw_path: b"/bucket/a%2Fb",
            raw_query: b"x-id=PutObject",
            headers: &hand,
        };
        let (mut s1, mut s2) = (Scratch::default(), Scratch::default());
        let signed = b"host;x-amz-content-sha256";
        let a = canonical_request(&v, signed, b"UNSIGNED-PAYLOAD", &mut s1)
            .unwrap()
            .to_vec();
        let b = canonical_request(&by_hand, signed, b"UNSIGNED-PAYLOAD", &mut s2).unwrap();
        assert_eq!(a, b);
        // No query: the verifier gets an empty one, not a missing one.
        let (g, _) = parse_head(b"GET /b HTTP/1.1\r\nHost: h\r\n\r\n", &DEFAULT_LIMITS).unwrap();
        assert_eq!(g.sigv4_head(&mut pairs).raw_query, b"");
    }

    #[test]
    fn a_truncated_head_is_incomplete_then_parses() {
        let cut = PUT.len().saturating_sub(20);
        assert_eq!(parse(PUT.get(..cut).unwrap()), Err(HeadError::Incomplete));
        assert!(parse(PUT).is_ok());
    }

    /// Each defect refused, paired with the same head minus the defect, which parses.
    #[test]
    fn each_framing_defect_is_refused_and_its_fixed_twin_parses() {
        let base = "GET /b/k HTTP/1.1\r\nHost: h\r\n";
        let cases: [(&str, &str, HeadError); 10] = [
            ("Bad\rName: v\r\n", "Good: v\r\n", HeadError::BareCr),
            ("A: x\ny\r\n", "A: xy\r\n", HeadError::BareLf),
            (
                "A: v\r\n continued\r\n",
                "A: v continued\r\n",
                HeadError::ObsFold,
            ),
            (
                "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n",
                "Transfer-Encoding: chunked\r\n",
                HeadError::ContentLengthWithTransferEncoding,
            ),
            (
                "Content-Length: 1\r\nContent-Length: 1\r\n",
                "Content-Length: 1\r\n",
                HeadError::DuplicateContentLength,
            ),
            (
                "Content-Length: +1\r\n",
                "Content-Length: 1\r\n",
                HeadError::BadContentLength,
            ),
            (
                "Transfer-Encoding: gzip\r\n",
                "Transfer-Encoding: Chunked\r\n",
                HeadError::UnsupportedTransferEncoding,
            ),
            ("Na me: v\r\n", "Name: v\r\n", HeadError::BadHeaderName),
            ("A: v\x01\r\n", "A: v\t\r\n", HeadError::BadHeaderValue),
            (
                "Expect: gold\r\n",
                "Expect: 100-Continue\r\n",
                HeadError::UnsupportedExpect,
            ),
        ];
        for (bad, good, want) in cases {
            let b = format!("{base}{bad}\r\n");
            assert_eq!(parse(b.as_bytes()).err(), Some(want), "{bad:?}");
            let g = format!("{base}{good}\r\n");
            assert!(parse(g.as_bytes()).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn request_line_and_host_rules() {
        for (bad, want) in [
            (
                "GET /k HTTP/1.0\r\nHost: h\r\n\r\n",
                HeadError::UnsupportedVersion,
            ),
            (
                "GET http://h/k HTTP/1.1\r\nHost: h\r\n\r\n",
                HeadError::BadTarget,
            ),
            (
                "GET /k\x7f HTTP/1.1\r\nHost: h\r\n\r\n",
                HeadError::BadTarget,
            ),
            // A double space leaves the target empty and the version holding a space: a malformed request line.
            (
                "GET  /k HTTP/1.1\r\nHost: h\r\n\r\n",
                HeadError::BadRequestLine,
            ),
            ("GE(T /k HTTP/1.1\r\nHost: h\r\n\r\n", HeadError::BadMethod),
            ("GET /k HTTP/1.1\r\n\r\n", HeadError::HostMissingOrDuplicate),
            (
                "GET /k HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
                HeadError::HostMissingOrDuplicate,
            ),
        ] {
            assert_eq!(parse(bad.as_bytes()).err(), Some(want), "{bad:?}");
        }
        assert!(parse(b"GET /k HTTP/1.1\r\nHost: h\r\n\r\n").is_ok());
        let close =
            parse(b"GET /k HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, Close\r\n\r\n").unwrap();
        assert!(!close.keep_alive);
        assert_eq!(close.framing, BodyFraming::None);
    }

    #[test]
    fn each_bound_holds_at_its_limit_and_refuses_one_past() {
        let l = DEFAULT_LIMITS;
        // Header value: exactly the limit parses, one more is refused.
        let at = format!(
            "GET /k HTTP/1.1\r\nHost: h\r\nA: {}\r\n\r\n",
            "v".repeat(l.header_value_max)
        );
        assert!(parse(at.as_bytes()).is_ok());
        let over = format!(
            "GET /k HTTP/1.1\r\nHost: h\r\nA: {}\r\n\r\n",
            "v".repeat(l.header_value_max + 1)
        );
        assert_eq!(
            parse(over.as_bytes()).err(),
            Some(HeadError::HeaderValueTooLarge)
        );
        // Header count: 100 headers (Host plus 99) parse, 101 are refused.
        let many = |n: usize| {
            let mut s = String::from("GET /k HTTP/1.1\r\nHost: h\r\n");
            for i in 0..n {
                s.push_str(&format!("X-{i}: v\r\n"));
            }
            s.push_str("\r\n");
            s
        };
        assert!(parse(many(l.header_count_max - 1).as_bytes()).is_ok());
        assert_eq!(
            parse(many(l.header_count_max).as_bytes()).err(),
            Some(HeadError::TooManyHeaders)
        );
        // Request line: a target filling the limit parses, one byte more is refused.
        let fill = l.request_line_max - "GET / HTTP/1.1".len();
        let at = format!("GET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "k".repeat(fill));
        assert!(parse(at.as_bytes()).is_ok());
        let over = format!("GET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "k".repeat(fill + 1));
        assert_eq!(
            parse(over.as_bytes()).err(),
            Some(HeadError::RequestLineTooLong)
        );
        // A request line still open (no CRLF yet) is refused as soon as it passes its bound, not read on to the whole
        // head bound; an open line within the bound is only Incomplete.
        let open = format!("GET /{}", "k".repeat(l.request_line_max));
        assert_eq!(
            parse(open.as_bytes()).err(),
            Some(HeadError::RequestLineTooLong)
        );
        let open_ok = format!("GET /{}", "k".repeat(fill));
        assert_eq!(parse(open_ok.as_bytes()).err(), Some(HeadError::Incomplete));
        // Header block: a block of exactly the limit parses, one byte more is refused. The block is the header lines,
        // each with its CRLF: "Host: h\r\n" plus "A: <value>\r\n", the same length as "\r\nHost: h\r\nA: <value>".
        let block = |extra: usize| {
            let fixed = "\r\nHost: h\r\nA: ".len();
            format!(
                "GET /k HTTP/1.1\r\nHost: h\r\nA: {}\r\n\r\n",
                "v".repeat(l.header_block_max - fixed + extra)
            )
        };
        // Split the long value into lines under the value bound without changing the length: 4091 + "\r\nB: " = 4096.
        let split_values =
            |s: String| s.replace(&"v".repeat(4096), &format!("{}\r\nB: ", "v".repeat(4091)));
        assert!(parse(split_values(block(0)).as_bytes()).is_ok());
        assert_eq!(
            parse(split_values(block(1)).as_bytes()).err(),
            Some(HeadError::HeaderSectionTooLarge)
        );
        // A head that never ends is refused once the whole bound is read, not left Incomplete.
        let endless = format!("GET /k HTTP/1.1\r\nHost: h\r\n{}", "A: v\r\n".repeat(6000));
        assert_eq!(
            parse(endless.as_bytes()).err(),
            Some(HeadError::HeaderSectionTooLarge)
        );
    }
}
