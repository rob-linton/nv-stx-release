//! What one S3 operation observed, and the stdout line a DEV-0 runner workload prints for it.
//!
//! The observed guard is the SEAM-20 machine code nv-stx put on the wire, and only that. It comes from the
//! `x-nv-stx-error-code` response header or, failing that, the XML error body's `<NvStxDetail>` element (SEAM-07
//! §3.22). An S3 error code such as `AccessDenied` is kept raw in `s3_code` and is never translated into a SEAM-20
//! name: a refusal that carries no nv-stx code prints no guard line, which the runner records as an empty response
//! (NO DATA), never as a guard it guessed.

/// The response header that carries the SEAM-20 code (SEAM-07 §3.10, §3.22).
pub(crate) const NVSTX_ERROR_HEADER: &str = "x-nv-stx-error-code";

/// One operation's observation. `sha256` is the lower-case hex SHA-256 of a GET body, `None` elsewhere.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OpResult {
    /// HTTP status.
    pub(crate) status: u16,
    /// The S3 error code of an error response, raw.
    pub(crate) s3_code: Option<String>,
    /// The SEAM-20 code from `x-nv-stx-error-code` or `<NvStxDetail>` only.
    pub(crate) nvstx_code: Option<String>,
    /// `x-amz-request-id`.
    pub(crate) request_id: Option<String>,
    /// SHA-256 of the GET body.
    pub(crate) sha256: Option<String>,
}

impl OpResult {
    /// A 2xx status.
    pub(crate) fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// A registered SEAM-20 name has the shape `DOMAIN_NAME` (upper-case letters and digits, at least one `_`, for
/// example `AUZ_ACCESS_DENIED`); anything else on the wire is not a code and is dropped, so a server can never inject a
/// second runner line or a free-form string through it.
pub(crate) fn is_nvstx_code(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=64).contains(&b.len())
        && b[0].is_ascii_uppercase()
        && b.contains(&b'_')
        && !b.starts_with(b"_")
        && !b.ends_with(b"_")
        && !s.contains("__")
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// The text of the first `<NvStxDetail>` element of an XML error body.
pub(crate) fn nvstx_detail(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let start = text.find("<NvStxDetail>")? + "<NvStxDetail>".len();
    let len = text[start..].find("</NvStxDetail>")?;
    Some(text[start..start + len].trim().to_owned())
}

/// The nv-stx code of a response: the header first, else the body's `<NvStxDetail>`; `None` when neither carries a
/// well-formed code. Never derived from the S3 code.
pub(crate) fn nvstx_code(header: Option<&str>, body: Option<&[u8]>) -> Option<String> {
    header
        .map(str::trim)
        .filter(|h| is_nvstx_code(h))
        .map(str::to_owned)
        .or_else(|| body.and_then(nvstx_detail).filter(|d| is_nvstx_code(d)))
}

/// An assertion ID the runner accepts as one whitespace-free token.
fn is_assertion_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// The runner line for assertion `id`: `nvstx-accepted <id>` for a 2xx, `nvstx-guard <id> <CODE>` for a refusal that
/// carries an nv-stx code, and `None` for a refusal without one (an empty response) or a malformed `id`.
pub(crate) fn guard_line(id: &str, r: &OpResult) -> Option<String> {
    if !is_assertion_id(id) {
        return None;
    }
    if r.is_success() {
        return Some(format!("nvstx-accepted {id}"));
    }
    r.nvstx_code
        .as_deref()
        .filter(|c| is_nvstx_code(c))
        .map(|c| format!("nvstx-guard {id} {c}"))
}
