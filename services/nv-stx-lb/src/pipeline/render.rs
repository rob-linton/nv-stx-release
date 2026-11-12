//! The S3 front end's wire framing (WP-D0-16 P5-3d-2): an `S3Response` from CP-021's `render_error` (status,
//! headers, body) becomes HTTP/1.1 bytes. The lb adds only the status line, `Content-Length` (bodies only) and, when the
//! connection ends after this response, `Connection: close` (SEAM-07 §3.2). It never rewrites a header CP-021 chose.

use nv_stx_s3::adapter::S3Response;

/// The reason phrase of the statuses CP-021 renders (RFC 9110 §15); an unlisted status gets an empty phrase, which
/// HTTP/1.1 allows.
pub(crate) fn reason(status: u16) -> &'static str {
    match status {
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        416 => "Range Not Satisfiable",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// The response's bytes. `head_only` (a HEAD request, or a request the lb could not parse as anything but HEAD) sends
/// the status and headers alone, with no `Content-Length` (SEAM-07 §3.22: a HEAD error is the status alone); `close`
/// adds `Connection: close`.
pub(crate) fn frame(r: &S3Response, head_only: bool, close: bool) -> Vec<u8> {
    // every final response head the S3 front end sends is framed here once: counted by status class
    crate::status_count::note(r.status);
    let mut out = format!("HTTP/1.1 {} {}\r\n", r.status, reason(r.status));
    for (name, value) in &r.headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    let mut bytes = out.into_bytes();
    // SEAM-07 INV-S3-14: only the x-amz-meta-* lines CP-021's render_user_metadata admitted (§3.10 Q7: a token name, a
    // field-value with no CR, LF or control byte), written byte for byte
    for (name, value) in &r.meta_headers {
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(b": ");
        bytes.extend_from_slice(value);
        bytes.extend_from_slice(b"\r\n");
    }
    let mut out = String::new();
    // RFC 9110 §8.6: a 204 carries no Content-Length (and no body)
    if !head_only && r.status != 204 {
        out.push_str(&format!("Content-Length: {}\r\n", r.body.len()));
    }
    if close {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    bytes.extend_from_slice(out.as_bytes());
    if !head_only {
        bytes.extend_from_slice(&r.body);
    }
    bytes
}
