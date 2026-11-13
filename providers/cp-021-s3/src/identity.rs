//! (S4.7, WP-D3-07 task 2, pilot; XO ruling (d)) The four namespace identity-mapping operations of the nv-stx S3
//! extension (SEAM-14 §3.14 SID realm; SEAM-07 §3.8/§3.9 rows owed in the docs PR): their request checks, read before
//! any lookup, and their response documents.
//!
//! | Operation | Request |
//! |---|---|
//! | PutIdentityMapping (65) | `PUT /?x-nv-stx-identity-mapping=<subject>&x-nv-stx-sid=<S-1-...>` |
//! | GetIdentityMapping (66) | `GET /?x-nv-stx-identity-mapping=<subject>` |
//! | DeleteIdentityMapping (67) | `DELETE /?x-nv-stx-identity-mapping=<subject>` |
//! | ListIdentityMappings (68) | `GET /?x-nv-stx-identity-mappings[&max-keys=N][&start-after=<subject>]` |
//!
//! `<subject>` is `principal:<PrincipalId text>` or `group:<GroupId text>` ([`IdentitySubject`]). The SID is checked
//! here against its canonical text grammar only (`S-1-`, the authority in decimal below 2^32 or as `0x` and twelve
//! upper-case hex digits at or above it, then 1..=15 decimal sub-authorities, no leading zeros); its MS-DTYP binary form
//! is the lb's to build (CP-021 has no SEAM-14 edge), with the same grammar.
//!
//! `op::classify` admitted exactly each operation's parameter names; every value is decoded once here. A malformed
//! subject is `DM_INVALID_ID`, a malformed SID or `max-keys` `DM_NON_CANONICAL_TEXT` (both 400 `InvalidArgument`),
//! never 501 and never a default.

use nv_stx_errors::{ErrorCode, dm, err};
use nv_stx_s3::adapter::{IdentityMappingView, IdentitySubject, ParsedRequest, S3Error};
use nv_stx_s3::op::S3OperationId;

/// The largest page ListIdentityMappings serves (CP-019's scan bound), and its default.
pub const LIST_MAX_KEYS: u16 = 256;
/// The longest SID text: `S-1-0x` and 12 hex digits, then 15 sub-authorities of at most 10 digits each.
pub const SID_TEXT_MAX: usize = 18 + 15 * 11;
/// The most sub-authorities a SID carries (MS-DTYP `SubAuthorityCount` ≤ 15).
const MAX_SUB_AUTHORITIES: usize = 15;

/// What an identity-mapping request names, read once before any lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityMappingArgs {
    /// PutIdentityMapping: the subject and the SID's canonical text.
    Put {
        /// The mapped subject.
        subject: IdentitySubject,
        /// The SID text, canonical (the grammar in the module docs).
        sid: String,
    },
    /// GetIdentityMapping.
    Get {
        /// The subject read.
        subject: IdentitySubject,
    },
    /// DeleteIdentityMapping.
    Delete {
        /// The subject whose mapping is removed.
        subject: IdentitySubject,
    },
    /// ListIdentityMappings.
    List {
        /// The page size, 1..=[`LIST_MAX_KEYS`]; [`LIST_MAX_KEYS`] when absent.
        max_keys: u16,
        /// List strictly after this subject (principals sort before groups, then by ID bytes).
        start_after: Option<IdentitySubject>,
    },
}

fn fail(code: ErrorCode) -> S3Error {
    S3Error::code(code)
}

/// Every value of `name` in the raw query, each decoded once (`None` for a parameter with no `=`).
pub(crate) fn values(raw: &[u8], name: &[u8]) -> Result<Vec<Option<Vec<u8>>>, S3Error> {
    let mut out = Vec::new();
    for p in raw.split(|b| *b == b'&').filter(|p| !p.is_empty()) {
        let (n, v) = match p.iter().position(|b| *b == b'=') {
            Some(eq) => (
                p.get(..eq).unwrap_or_default(),
                p.get(eq.saturating_add(1)..),
            ),
            None => (p, None),
        };
        if n != name {
            continue;
        }
        let v = match v {
            Some(v) => Some(
                crate::http::pct::decode_once(v).map_err(|_| fail(dm::DM_NON_CANONICAL_TEXT))?,
            ),
            None => None,
        };
        out.push(v);
    }
    Ok(out)
}

/// The one value of `name`; `bad` when it is absent, repeated, valueless or not UTF-8.
fn one_value(raw: &[u8], name: &[u8], bad: ErrorCode) -> Result<String, S3Error> {
    match values(raw, name)?.as_slice() {
        [Some(v)] => String::from_utf8(v.clone()).map_err(|_| fail(bad)),
        _ => Err(fail(bad)),
    }
}

/// The subject a query value names.
fn subject(text: &str) -> Result<IdentitySubject, S3Error> {
    IdentitySubject::parse_text(text).ok_or_else(|| fail(dm::DM_INVALID_ID))
}

/// A canonical decimal: `0`, or digits with no leading zero.
fn canonical_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

/// Whether `text` is a SID in its canonical text form (module docs) with 1..=15 sub-authorities: exactly what the
/// SEAM-14 `Sid`'s `Display` writes, so text, binary and text again round-trip.
pub fn is_canonical_sid_text(text: &str) -> bool {
    if text.len() > SID_TEXT_MAX {
        return false;
    }
    let Some(rest) = text.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let authority_ok = match parts.next() {
        Some(a) => match a.strip_prefix("0x") {
            Some(hex) => {
                hex.len() == 12
                    && hex
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c))
                    && u64::from_str_radix(hex, 16).is_ok_and(|v| v >= 1 << 32)
            }
            None => canonical_decimal(a).is_some_and(|v| v < 1 << 32),
        },
        None => false,
    };
    let subs: Vec<&str> = parts.collect();
    authority_ok
        && (1..=MAX_SUB_AUTHORITIES).contains(&subs.len())
        && subs
            .iter()
            .all(|s| canonical_decimal(s).is_some_and(|v| u32::try_from(v).is_ok()))
}

/// `max-keys`: a canonical decimal in 1..=[`LIST_MAX_KEYS`].
fn max_keys(raw: &[u8]) -> Result<u16, S3Error> {
    let bad = || fail(dm::DM_NON_CANONICAL_TEXT);
    match values(raw, b"max-keys")?.as_slice() {
        [] => Ok(LIST_MAX_KEYS),
        [Some(v)] => core::str::from_utf8(v)
            .ok()
            .and_then(canonical_decimal)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| (1..=LIST_MAX_KEYS).contains(n))
            .ok_or_else(bad),
        _ => Err(bad()),
    }
}

/// The checks of the four identity-mapping operations, before any lookup: CreateTenantPrincipal's head (the service
/// path, no body, no refused header), then the operation's values (module docs).
///
/// # Errors
/// As [`crate::bucket::create_principal_args`]; `DM_INVALID_ID` (400) for a missing or malformed subject or
/// `start-after`; `DM_NON_CANONICAL_TEXT` (400) for a missing or malformed SID or `max-keys`; `ERR_INTERNAL` for
/// another operation.
pub fn identity_mapping_args(req: &ParsedRequest<'_>) -> Result<IdentityMappingArgs, S3Error> {
    crate::bucket::create_principal_args(req)?;
    let raw = req.raw_query();
    match req.op() {
        S3OperationId::PutIdentityMapping => {
            let s = subject(&one_value(
                raw,
                b"x-nv-stx-identity-mapping",
                dm::DM_INVALID_ID,
            )?)?;
            let sid = one_value(raw, b"x-nv-stx-sid", dm::DM_NON_CANONICAL_TEXT)?;
            if !is_canonical_sid_text(&sid) {
                return Err(fail(dm::DM_NON_CANONICAL_TEXT));
            }
            Ok(IdentityMappingArgs::Put { subject: s, sid })
        }
        S3OperationId::GetIdentityMapping => Ok(IdentityMappingArgs::Get {
            subject: subject(&one_value(
                raw,
                b"x-nv-stx-identity-mapping",
                dm::DM_INVALID_ID,
            )?)?,
        }),
        S3OperationId::DeleteIdentityMapping => Ok(IdentityMappingArgs::Delete {
            subject: subject(&one_value(
                raw,
                b"x-nv-stx-identity-mapping",
                dm::DM_INVALID_ID,
            )?)?,
        }),
        S3OperationId::ListIdentityMappings => {
            let start_after = match values(raw, b"start-after")?.as_slice() {
                [] => None,
                [Some(v)] => Some(subject(
                    core::str::from_utf8(v).map_err(|_| fail(dm::DM_INVALID_ID))?,
                )?),
                _ => return Err(fail(dm::DM_INVALID_ID)),
            };
            Ok(IdentityMappingArgs::List {
                max_keys: max_keys(raw)?,
                start_after,
            })
        }
        _ => Err(fail(err::ERR_INTERNAL)),
    }
}

/// A subject's text, checked against its own closed alphabet (`principal:`/`group:`, the kind's prefix, `_` and
/// lower-case base32), so it needs no XML escaping.
fn safe_subject(s: &IdentitySubject) -> Option<String> {
    let t = s.to_text();
    (IdentitySubject::parse_text(&t) == Some(*s)).then_some(t)
}

/// The `<IdentityMapping>` element of one mapping; `None` when a value is outside its alphabet (never a partial
/// document).
fn mapping_element(m: &IdentityMappingView) -> Option<String> {
    let subject = safe_subject(&m.subject)?;
    if !is_canonical_sid_text(&m.sid) || m.generation == 0 {
        return None;
    }
    let mut e = String::with_capacity(256);
    e.push_str("<IdentityMapping><Subject>");
    e.push_str(&subject);
    e.push_str("</Subject><Sid>");
    e.push_str(&m.sid);
    e.push_str("</Sid><ValidFrom>");
    e.push_str(&crate::list::iso8601_ms(m.valid_from_ms)?);
    e.push_str("</ValidFrom>");
    if m.valid_until_ms != 0 {
        e.push_str("<ValidUntil>");
        e.push_str(&crate::list::iso8601_ms(m.valid_until_ms)?);
        e.push_str("</ValidUntil>");
    }
    e.push_str("<Admin>");
    e.push_str(&m.admin.to_text());
    e.push_str("</Admin><Generation>");
    e.push_str(&m.generation.to_string());
    e.push_str("</Generation></IdentityMapping>");
    Some(e)
}

const XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

/// The PutIdentityMapping and GetIdentityMapping document; `None` for a value outside its alphabet.
pub fn mapping_document(m: &IdentityMappingView) -> Option<Vec<u8>> {
    let mut d = String::from(XML_DECL);
    d.push_str(&mapping_element(m)?);
    Some(d.into_bytes())
}

/// The ListIdentityMappings document: `IsTruncated`, `MaxKeys`, the request's `StartAfter`, one `IdentityMapping` per
/// entry in order, and (only when truncated) `NextStartAfter`, the page's last subject. `None` for a page longer than
/// `max_keys`, a truncated empty page, or a value outside its alphabet.
pub fn list_document(
    mappings: &[IdentityMappingView],
    max_keys: u16,
    start_after: Option<&IdentitySubject>,
    truncated: bool,
) -> Option<Vec<u8>> {
    if mappings.len() > usize::from(max_keys) || (truncated && mappings.is_empty()) {
        return None;
    }
    let mut d = String::from(XML_DECL);
    d.push_str("<ListIdentityMappingsResult><IsTruncated>");
    d.push_str(if truncated { "true" } else { "false" });
    d.push_str("</IsTruncated><MaxKeys>");
    d.push_str(&max_keys.to_string());
    d.push_str("</MaxKeys>");
    if let Some(s) = start_after {
        d.push_str("<StartAfter>");
        d.push_str(&safe_subject(s)?);
        d.push_str("</StartAfter>");
    }
    for m in mappings {
        d.push_str(&mapping_element(m)?);
    }
    if truncated {
        d.push_str("<NextStartAfter>");
        d.push_str(&safe_subject(&mappings.last()?.subject)?);
        d.push_str("</NextStartAfter>");
    }
    d.push_str("</ListIdentityMappingsResult>");
    Some(d.into_bytes())
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
