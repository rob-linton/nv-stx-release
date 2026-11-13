//! (S4.7, WP-D3-07, pilot; the XO's GO and format ruling of 13 November 2026) The three folder-security operations of
//! the nv-stx S3 extension (SEAM-14 §3.14 FolderSecurity; SEAM-07 §3.8/§3.9 rows owed in the docs PR): their request
//! checks, read before any lookup, and their response.
//!
//! | Operation | Request | Answer |
//! |---|---|---|
//! | PutFolderSecurity (69) | `PUT /{b}?x-nv-stx-folder-security=<exact prefix>`, body: the descriptor | 200, no body |
//! | GetFolderSecurity (70) | `GET /{b}?x-nv-stx-folder-security=<exact prefix>` | 200, the descriptor bytes |
//! | DeleteFolderSecurity (71) | `DELETE /{b}?x-nv-stx-folder-security=<exact prefix>` | 204 |
//!
//! The spelling follows the identity mappings' (#1995): the extension parameter's value is the operation's one name
//! (there the subject, here the exact prefix), decoded once. A put and a get answer with `x-nv-stx-descriptor-generation`
//! and `x-nv-stx-guard-generation` (canonical decimals, >= 1) and `Cache-Control: no-store`.
//!
//! - The prefix is 1..=[`PREFIX_MAX`] bytes of UTF-8 (an S3 key's bound, SEAM-07 INV-S3-10), kept byte-exact: `a`, `a/`
//!   and `a/b` are three records. A missing, repeated, empty, over-long or non-UTF-8 one is `DM_NON_CANONICAL_TEXT`
//!   (400 `InvalidArgument`), never 501.
//! - A put's body is PutBucketPolicy's head (a valid bucket name, no refused header, a plain body with a declared
//!   length, at most one digest) with the bound [`DESCRIPTOR_BODY_MAX`] (61,440 bytes, SEAM-03 §3.6.10); a longer
//!   declared length is `AUZ_DESCRIPTOR_UNSUPPORTED` (400) before a byte is read. The bytes are the SEAM-14 0.23
//!   canonical self-relative descriptor, which the lb validates with `SecurityDescriptor::from_self_relative` once the
//!   body is read (CP-021 has no SEAM-14 edge). A get and a delete have DeleteBucket's head (a name, no body).
//!
//! Prefixes and descriptors are tenant data: nothing here logs them (SEAM-18 INV-TEL-10).

use nv_stx_errors::{ErrorCode, auz, dm, err};
use nv_stx_s3::adapter::{DescriptorBytes, ParsedRequest, S3Error, S3Response};
use nv_stx_s3::op::S3OperationId;

use crate::bucket::PolicyArgs;

/// The query parameter that names the exact prefix.
pub const FOLDER_SECURITY_PARAM: &[u8] = b"x-nv-stx-folder-security";
/// The longest exact prefix, an S3 key's bound (SEAM-07 INV-S3-10).
pub const PREFIX_MAX: usize = 1_024;
/// The largest descriptor a put carries: SEAM-03 §3.6.10's 60 KiB (SEAM-14 §3.14 says 64 KiB; the docs PR settles the
/// number, and the smaller one holds until then). Equal to nv-stx-metadata's `MAX_DESCRIPTOR_BYTES` (the lb's tests
/// compare the two; CP-021 has no MD edge).
pub const DESCRIPTOR_BODY_MAX: u64 = 61_440;
/// The response header carrying the descriptor record's generation.
pub const DESCRIPTOR_GENERATION_HEADER: &str = "x-nv-stx-descriptor-generation";
/// The response header carrying the folder record's guard generation.
pub const GUARD_GENERATION_HEADER: &str = "x-nv-stx-guard-generation";

/// What a folder-security request names, read once before any lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderSecurityArgs {
    /// The exact prefix, byte-exact (1..=[`PREFIX_MAX`] bytes of UTF-8).
    pub prefix: Vec<u8>,
    /// A put's body head (its declared length and digest); `None` for a get or delete.
    pub body: Option<PolicyArgs>,
}

fn fail(code: ErrorCode) -> S3Error {
    S3Error::code(code)
}

/// The one exact prefix the query names (module docs).
fn prefix(raw: &[u8]) -> Result<Vec<u8>, S3Error> {
    let bad = || fail(dm::DM_NON_CANONICAL_TEXT);
    match crate::identity::values(raw, FOLDER_SECURITY_PARAM)?.as_slice() {
        [Some(v)] if (1..=PREFIX_MAX).contains(&v.len()) && core::str::from_utf8(v).is_ok() => {
            Ok(v.clone())
        }
        _ => Err(bad()),
    }
}

/// The checks of the three folder-security operations, before any lookup (module docs).
///
/// # Errors
/// - Put: as `bucket::put_bucket_policy_args`, with `AUZ_DESCRIPTOR_UNSUPPORTED` for a declared length past
///   [`DESCRIPTOR_BODY_MAX`]; get and delete: as `bucket::delete_bucket_args` (a body is refused).
/// - `DM_NON_CANONICAL_TEXT` for the prefix (module docs).
/// - `ERR_INTERNAL` for another operation.
pub fn folder_security_args(req: &ParsedRequest<'_>) -> Result<FolderSecurityArgs, S3Error> {
    let body = match req.op() {
        S3OperationId::PutFolderSecurity => {
            // SEAM-07 INV-S3-11: the bound is refused from the declared length, before a byte is read
            let (body_len, digest) = crate::bucket::config_body_head(
                req,
                DESCRIPTOR_BODY_MAX,
                auz::AUZ_DESCRIPTOR_UNSUPPORTED,
            )?;
            Some(PolicyArgs { body_len, digest })
        }
        S3OperationId::GetFolderSecurity | S3OperationId::DeleteFolderSecurity => {
            crate::bucket::bucket_policy_args(req)?;
            None
        }
        _ => return Err(fail(err::ERR_INTERNAL)),
    };
    Ok(FolderSecurityArgs {
        prefix: prefix(req.raw_query())?,
        body,
    })
}

/// A put's (`descriptor` `None`) or a get's answer: `200` with the two generation headers and `Cache-Control:
/// no-store`, and a get's bytes as `application/octet-stream`. A zero generation, or a get's body that is empty or past
/// [`DESCRIPTOR_BODY_MAX`], is a `500` with no body, never a partial answer.
#[must_use]
pub fn folder_response(
    mut headers: Vec<(&'static str, String)>,
    descriptor: Option<DescriptorBytes<'_>>,
    descriptor_generation: u64,
    guard_generation: u64,
) -> S3Response {
    let descriptor = descriptor.map(|d| d.0);
    headers.push(("Cache-Control", "no-store".to_owned()));
    let body_ok = descriptor.is_none_or(|d| {
        !d.is_empty() && u64::try_from(d.len()).is_ok_and(|n| n <= DESCRIPTOR_BODY_MAX)
    });
    if descriptor_generation == 0 || guard_generation == 0 || !body_ok {
        tracing::error!("a folder-security answer cannot be formed");
        return S3Response {
            status: 500,
            headers,
            meta_headers: Vec::new(),
            body: Vec::new(),
        };
    }
    headers.push((
        DESCRIPTOR_GENERATION_HEADER,
        descriptor_generation.to_string(),
    ));
    headers.push((GUARD_GENERATION_HEADER, guard_generation.to_string()));
    let body = match descriptor {
        Some(d) => {
            headers.push(("Content-Type", "application/octet-stream".to_owned()));
            d.to_vec()
        }
        None => Vec::new(),
    };
    S3Response {
        status: 200,
        headers,
        meta_headers: Vec::new(),
        body,
    }
}

#[cfg(test)]
#[path = "folder_tests.rs"]
mod tests;
