//! NTS Key Establishment records (RFC 8915 §4): the client request and the strict parse of the server's response.
//!
//! The TLS 1.3 session that carries them (ALPN `ntske/1`, the RFC 5705 exporter) is nv-stx-net's (SEAM-12; SEAM-01
//! §3.14 names its rustls holders); this module only builds and judges bytes. Everything the client did not ask for
//! or cannot use refuses the exchange: an `Error` or `Warning` record, an unknown critical record, a protocol other
//! than NTPv4, an AEAD other than `AEAD_AES_SIV_CMAC_256`, a repeated negotiation record, no cookie, or bytes after
//! End of Message (fail closed; a refused exchange leaves the source unqualified, never assumed).

use super::{AEAD_AES_SIV_CMAC_256, PROTOCOL_NTPV4};

/// The most response bytes the client accepts; the record walk stops there.
pub const MAX_RESPONSE: usize = 16 * 1024;
/// The most cookies kept from one exchange (RFC 8915 §4.1.6: servers send eight).
pub const MAX_COOKIES: usize = 8;
/// The longest cookie accepted.
pub const MAX_COOKIE_LEN: usize = 1024;
/// The longest NTPv4 server name accepted (RFC 8915 §4.1.7).
pub const MAX_SERVER_LEN: usize = 255;

const CRITICAL: u16 = 0x8000;
const T_END: u16 = 0;
const T_NEXT_PROTOCOL: u16 = 1;
const T_ERROR: u16 = 2;
const T_WARNING: u16 = 3;
const T_AEAD: u16 = 4;
const T_COOKIE: u16 = 5;
const T_SERVER: u16 = 6;
const T_PORT: u16 = 7;

/// The client's request: NTPv4 next protocol, `AEAD_AES_SIV_CMAC_256`, End of Message, each marked critical.
#[must_use]
pub fn request() -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    for (ty, body) in [
        (T_NEXT_PROTOCOL, PROTOCOL_NTPV4.to_be_bytes().to_vec()),
        (T_AEAD, AEAD_AES_SIV_CMAC_256.to_be_bytes().to_vec()),
        (T_END, Vec::new()),
    ] {
        out.extend_from_slice(&(CRITICAL | ty).to_be_bytes());
        out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&body);
    }
    out
}

/// The length of the record stream that ends with the first End of Message record in `buf`, if `buf` holds it
/// whole. The transport uses it to stop reading; [`parse_response`] judges the bytes.
#[must_use]
pub fn end_of_message_len(buf: &[u8]) -> Option<usize> {
    let mut at = 0usize;
    loop {
        let hdr = buf.get(at..at.checked_add(4)?)?;
        let ty = u16::from_be_bytes([hdr[0], hdr[1]]) & !CRITICAL;
        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let end = at.checked_add(4)?.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        if ty == T_END {
            return Some(end);
        }
        at = end;
    }
}

/// A verified NTS-KE response.
#[derive(Clone, PartialEq, Eq)]
pub struct KeResponse {
    /// The cookies, in the order received (at least one, at most [`MAX_COOKIES`]).
    pub cookies: Vec<Vec<u8>>,
    /// The NTPv4 server to query instead of the KE host (RFC 8915 §4.1.7), when named.
    pub ntp_server: Option<String>,
    /// The NTPv4 port to query instead of 123 (RFC 8915 §4.1.8), when named.
    pub ntp_port: Option<u16>,
}

impl core::fmt::Debug for KeResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeResponse")
            .field("cookies", &self.cookies.len())
            .field("ntp_server", &self.ntp_server)
            .field("ntp_port", &self.ntp_port)
            .finish()
    }
}

/// Why a KE response was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeRefusal {
    /// Longer than [`MAX_RESPONSE`].
    TooLong,
    /// A record runs past the end, or there is no End of Message.
    Truncated,
    /// Bytes follow End of Message, or End of Message has a body.
    TrailingBytes,
    /// The server sent an Error record (RFC 8915 §4.1.3), with its code.
    ServerError(u16),
    /// The server sent a Warning record (§4.1.4), with its code.
    ServerWarning(u16),
    /// A critical record of a type this client does not know.
    UnknownCritical(u16),
    /// A negotiation record appeared twice.
    Repeated(u16),
    /// Next Protocol is missing or is not exactly NTPv4.
    Protocol,
    /// AEAD is missing or is not exactly `AEAD_AES_SIV_CMAC_256`.
    Aead,
    /// No cookie, an empty or oversized cookie.
    Cookie,
    /// A malformed server or port record.
    Endpoint,
}

impl KeRefusal {
    /// The status and log text.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::TooLong => "ke_too_long",
            Self::Truncated => "ke_truncated",
            Self::TrailingBytes => "ke_trailing_bytes",
            Self::ServerError(_) => "ke_server_error",
            Self::ServerWarning(_) => "ke_server_warning",
            Self::UnknownCritical(_) => "ke_unknown_critical",
            Self::Repeated(_) => "ke_repeated_record",
            Self::Protocol => "ke_protocol",
            Self::Aead => "ke_aead",
            Self::Cookie => "ke_cookie",
            Self::Endpoint => "ke_endpoint",
        }
    }
}

fn u16_body(body: &[u8]) -> Option<u16> {
    let b: [u8; 2] = body.try_into().ok()?;
    Some(u16::from_be_bytes(b))
}

/// Parses and judges the server's response records (RFC 8915 §4.1).
///
/// # Errors
/// A [`KeRefusal`] for anything but a well-formed NTPv4 / `AEAD_AES_SIV_CMAC_256` response with at least one cookie.
pub fn parse_response(buf: &[u8]) -> Result<KeResponse, KeRefusal> {
    if buf.len() > MAX_RESPONSE {
        return Err(KeRefusal::TooLong);
    }
    let (mut protocol, mut aead, mut server, mut port) = (None, None, None, None);
    let mut cookies = Vec::new();
    let mut at = 0usize;
    loop {
        let hdr = buf.get(at..at + 4).ok_or(KeRefusal::Truncated)?;
        let raw = u16::from_be_bytes([hdr[0], hdr[1]]);
        let (critical, ty) = (raw & CRITICAL != 0, raw & !CRITICAL);
        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let body = buf.get(at + 4..at + 4 + len).ok_or(KeRefusal::Truncated)?;
        at += 4 + len;
        match ty {
            T_END => {
                if !body.is_empty() || at != buf.len() {
                    return Err(KeRefusal::TrailingBytes);
                }
                break;
            }
            T_ERROR => return Err(KeRefusal::ServerError(u16_body(body).unwrap_or(u16::MAX))),
            T_WARNING => return Err(KeRefusal::ServerWarning(u16_body(body).unwrap_or(u16::MAX))),
            T_NEXT_PROTOCOL => {
                if protocol.replace(body).is_some() {
                    return Err(KeRefusal::Repeated(ty));
                }
            }
            T_AEAD => {
                if aead.replace(body).is_some() {
                    return Err(KeRefusal::Repeated(ty));
                }
            }
            T_COOKIE => {
                if body.is_empty() || body.len() > MAX_COOKIE_LEN {
                    return Err(KeRefusal::Cookie);
                }
                if cookies.len() < MAX_COOKIES {
                    cookies.push(body.to_vec());
                }
            }
            T_SERVER => {
                if server.replace(body).is_some() {
                    return Err(KeRefusal::Repeated(ty));
                }
            }
            T_PORT => {
                if port.replace(body).is_some() {
                    return Err(KeRefusal::Repeated(ty));
                }
            }
            other if critical => return Err(KeRefusal::UnknownCritical(other)),
            _ => {}
        }
    }
    if protocol.and_then(u16_body) != Some(PROTOCOL_NTPV4) {
        return Err(KeRefusal::Protocol);
    }
    if aead.and_then(u16_body) != Some(AEAD_AES_SIV_CMAC_256) {
        return Err(KeRefusal::Aead);
    }
    if cookies.is_empty() {
        return Err(KeRefusal::Cookie);
    }
    let ntp_server = match server {
        None => None,
        Some(b)
            if !b.is_empty()
                && b.len() <= MAX_SERVER_LEN
                && b.iter().all(|c| c.is_ascii_graphic()) =>
        {
            Some(String::from_utf8_lossy(b).into_owned())
        }
        Some(_) => return Err(KeRefusal::Endpoint),
    };
    let ntp_port = match port {
        None => None,
        Some(b) => match u16_body(b) {
            Some(p) if p != 0 => Some(p),
            _ => return Err(KeRefusal::Endpoint),
        },
    };
    Ok(KeResponse {
        cookies,
        ntp_server,
        ntp_port,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn rec(critical: bool, ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = (if critical { CRITICAL | ty } else { ty })
            .to_be_bytes()
            .to_vec();
        v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    pub(crate) fn good_response(cookies: &[&[u8]]) -> Vec<u8> {
        let mut v = rec(true, T_NEXT_PROTOCOL, &[0, 0]);
        v.extend(rec(false, T_AEAD, &[0, 15]));
        for c in cookies {
            v.extend(rec(false, T_COOKIE, c));
        }
        v.extend(rec(true, T_END, &[]));
        v
    }

    #[test]
    fn the_request_is_ntpv4_siv_eom_all_critical() {
        assert_eq!(
            request(),
            [0x80, 1, 0, 2, 0, 0, 0x80, 4, 0, 2, 0, 15, 0x80, 0, 0, 0]
        );
        assert_eq!(end_of_message_len(&request()), Some(16));
    }

    #[test]
    fn allow_a_well_formed_response() {
        let mut v = good_response(&[b"cookie-1", b"cookie-2"]);
        // a non-critical unknown record is ignored; server and port are taken
        let eom = v.split_off(v.len() - 4);
        v.extend(rec(false, 0x4000, b"x"));
        v.extend(rec(true, T_SERVER, b"ntp.example.test"));
        v.extend(rec(true, T_PORT, &1234u16.to_be_bytes()));
        v.extend(eom);
        assert_eq!(end_of_message_len(&v), Some(v.len()));
        let r = parse_response(&v).unwrap();
        assert_eq!(r.cookies, vec![b"cookie-1".to_vec(), b"cookie-2".to_vec()]);
        assert_eq!(r.ntp_server.as_deref(), Some("ntp.example.test"));
        assert_eq!(r.ntp_port, Some(1234));
        assert_eq!(
            format!("{r:?}"),
            "KeResponse { cookies: 2, ntp_server: Some(\"ntp.example.test\"), ntp_port: Some(1234) }"
        );
    }

    #[test]
    fn cookies_beyond_eight_are_dropped() {
        let cs: Vec<&[u8]> = vec![&b"c"[..]; 10];
        assert_eq!(
            parse_response(&good_response(&cs)).unwrap().cookies.len(),
            MAX_COOKIES
        );
    }

    #[test]
    fn deny_each_malformed_or_unwanted_response() {
        let base = good_response(&[b"c"]);
        let body = &base[..base.len() - 4];
        let with = |extra: Vec<u8>| {
            let mut v = body.to_vec();
            v.extend(extra);
            v.extend(rec(true, T_END, &[]));
            v
        };
        assert_eq!(
            parse_response(&with(rec(true, T_ERROR, &[0, 1]))),
            Err(KeRefusal::ServerError(1))
        );
        assert_eq!(
            parse_response(&with(rec(true, T_WARNING, &[0, 2]))),
            Err(KeRefusal::ServerWarning(2))
        );
        assert_eq!(
            parse_response(&with(rec(true, 0x1234, b""))),
            Err(KeRefusal::UnknownCritical(0x1234))
        );
        assert_eq!(
            parse_response(&with(rec(true, T_AEAD, &[0, 15]))),
            Err(KeRefusal::Repeated(T_AEAD))
        );
        assert_eq!(
            parse_response(&with(rec(true, T_COOKIE, b""))),
            Err(KeRefusal::Cookie)
        );
        assert_eq!(
            parse_response(&with(rec(true, T_SERVER, b"bad host"))),
            Err(KeRefusal::Endpoint)
        );
        assert_eq!(
            parse_response(&with(rec(true, T_PORT, &[0, 0]))),
            Err(KeRefusal::Endpoint)
        );
        // wrong protocol, wrong AEAD (AES-128-GCM-SIV, id 30), no cookie
        let mut v = rec(true, T_NEXT_PROTOCOL, &[0x80, 0]);
        v.extend(rec(false, T_AEAD, &[0, 15]));
        v.extend(rec(false, T_COOKIE, b"c"));
        v.extend(rec(true, T_END, &[]));
        assert_eq!(parse_response(&v), Err(KeRefusal::Protocol));
        let mut v = rec(true, T_NEXT_PROTOCOL, &[0, 0]);
        v.extend(rec(false, T_AEAD, &[0, 30]));
        v.extend(rec(false, T_COOKIE, b"c"));
        v.extend(rec(true, T_END, &[]));
        assert_eq!(parse_response(&v), Err(KeRefusal::Aead));
        assert_eq!(parse_response(&good_response(&[])), Err(KeRefusal::Cookie));
        // truncation, no EOM, trailing bytes, EOM with a body, too long
        assert_eq!(
            parse_response(&base[..base.len() - 1]),
            Err(KeRefusal::Truncated)
        );
        assert_eq!(parse_response(body), Err(KeRefusal::Truncated));
        let mut t = base.clone();
        t.push(0);
        assert_eq!(parse_response(&t), Err(KeRefusal::TrailingBytes));
        let mut e = body.to_vec();
        e.extend(rec(true, T_END, b"x"));
        assert_eq!(parse_response(&e), Err(KeRefusal::TrailingBytes));
        assert_eq!(
            parse_response(&vec![0u8; MAX_RESPONSE + 1]),
            Err(KeRefusal::TooLong)
        );
        assert_eq!(end_of_message_len(body), None);
    }
}
