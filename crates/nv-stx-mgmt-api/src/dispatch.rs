//! The bodies of contract family `nv-stx.mgmt-handler.v1` (SEAM-17 §3.2.1): [`DispatchRequest`] and
//! [`DispatchResponse`], first slice (KMS 2e (ii-a1); field numbers confirmed by the SEAM-17 owners, 13 November 2026).
//!
//! - **Schema.** `schemas/rpc/mgmt/v1/dispatch.proto` (package `nvstx.mgmt.dispatch.v1`). The prost mirrors are
//!   hand-written from it and held to it by the golden fixtures in `schemas/rpc/fixtures/mgmt-dispatch/v1/`, laid by
//!   `tools/fixture-ref/mgmt_dispatch.py` without a protobuf library (`tests/ct_mgt_80_dispatch_bodies.rs`; the
//!   CT-MGT-80 row is owed to the daily docs PR).
//! - **Fields.** Numbers follow §3.2.1's struct order. This slice declares request 1, 2, 5, 8, 10, 11 and response 1-3.
//!   The others (request 3 authority, 4 principal, 6 path_params, 7 query, 9 idempotency, 12 trace, 13
//!   development_epoch; response 4 location, 5 operation_id, 6 audit_ref, 7 warnings) are defined by the slice that
//!   first fills each, at that number; prost skips them when they arrive.
//! - **Checks.** [`decode_request`] and [`decode_response`] refuse an oversize encoding before decoding, then every
//!   field rule of the schema header. A refusal fails that one dispatch.
//!
//! No I/O.

use core::fmt;

use prost::Message as _;

/// `RequestId` length (SEAM-02 kind 0x0016, raw).
pub const REQUEST_ID_LEN: usize = 16;
/// Longest `operation`, in bytes.
pub const MAX_OPERATION_BYTES: usize = 128;
/// Largest request `body`: the default route request bound, 1 MiB (§3.3).
pub const MAX_REQUEST_BODY_BYTES: usize = 1 << 20;
/// Largest encoded `DispatchRequest`: the request bound plus 64 KiB for the other fields (§3.2.1 rule 2).
pub const MAX_REQUEST_ENCODED_BYTES: usize = (1 << 20) + (64 << 10);
/// Largest encoded `DispatchResponse`: the 4 MiB response cap plus 64 KiB (§3.2.1 rule 2).
pub const MAX_RESPONSE_ENCODED_BYTES: usize = (4 << 20) + (64 << 10);
/// Longest `target_chain`.
pub const MAX_TARGET_CHAIN: usize = 8;

/// One dispatched management request, host → handler (`nvstx.mgmt.dispatch.v1.DispatchRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct DispatchRequest {
    /// SEAM-02 `RequestId`: 16 raw bytes, not all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    /// The `OperationName` (§3.2 spelling).
    #[prost(string, tag = "2")]
    pub operation: String,
    /// The parsed path scopes, outermost first.
    #[prost(message, repeated, tag = "5")]
    pub target_chain: Vec<ScopeRef>,
    /// The request's `If-Match` revision, when it carried one.
    #[prost(uint64, optional, tag = "8")]
    pub if_match: Option<u64>,
    /// The request's JSON body.
    #[prost(bytes = "vec", tag = "10")]
    pub body: Vec<u8>,
    /// The deadline, Unix milliseconds; not 0.
    #[prost(uint64, tag = "11")]
    pub deadline_unix_ms: u64,
}

impl fmt::Debug for DispatchRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchRequest")
            .field("operation", &self.operation)
            .field("target_chain", &self.target_chain)
            .field("if_match", &self.if_match)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("deadline_unix_ms", &self.deadline_unix_ms)
            .finish_non_exhaustive()
    }
}

/// One parsed path scope (`nvstx.mgmt.dispatch.v1.ScopeRef`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScopeRef {
    /// [`ScopeKind`] as its wire value; 0 is refused.
    #[prost(enumeration = "ScopeKind", tag = "1")]
    pub kind: i32,
    /// The scope's 16-byte ID, not all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub id: Vec<u8>,
}

/// `nvstx.mgmt.dispatch.v1.ScopeKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ScopeKind {
    /// 0: refused.
    Unspecified = 0,
    /// A tenant (`tn_`).
    Tenant = 1,
    /// A namespace (`ns_`).
    Namespace = 2,
}

/// The handler's answer, handler → host (`nvstx.mgmt.dispatch.v1.DispatchResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct DispatchResponse {
    /// HTTP status, 100..=599.
    #[prost(uint32, tag = "1")]
    pub status: u32,
    /// JSON resource, page or problem document.
    #[prost(bytes = "vec", tag = "2")]
    pub body: Vec<u8>,
    /// The resource's revision for the `ETag`, when it has one.
    #[prost(uint64, optional, tag = "3")]
    pub etag_revision: Option<u64>,
}

impl fmt::Debug for DispatchResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchResponse")
            .field("status", &self.status)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("etag_revision", &self.etag_revision)
            .finish()
    }
}

/// Why a dispatch body was refused. Carries no body byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchRefusal {
    /// The encoding exceeds its bound; nothing was decoded.
    Oversize {
        /// The encoding's length.
        len: usize,
        /// The bound.
        max: usize,
    },
    /// The bytes are not a valid encoding.
    Malformed,
    /// `request_id` is not 16 bytes, or is all zero.
    RequestId,
    /// `operation` is empty, too long or not §3.2 spelling.
    Operation,
    /// A `target_chain` entry has kind 0 or unknown, or a malformed ID, or the chain is too long.
    TargetChain,
    /// `body` exceeds [`MAX_REQUEST_BODY_BYTES`].
    BodyTooLarge,
    /// `deadline_unix_ms` is 0.
    Deadline,
    /// `status` is outside 100..=599.
    Status,
}

impl fmt::Display for DispatchRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize { len, max } => write!(f, "dispatch body of {len} bytes exceeds {max}"),
            Self::Malformed => f.write_str("dispatch body is not a valid encoding"),
            Self::RequestId => f.write_str("dispatch request_id is malformed"),
            Self::Operation => f.write_str("dispatch operation is malformed"),
            Self::TargetChain => f.write_str("dispatch target_chain is malformed"),
            Self::BodyTooLarge => write!(f, "dispatch body exceeds {MAX_REQUEST_BODY_BYTES} bytes"),
            Self::Deadline => f.write_str("dispatch deadline is 0"),
            Self::Status => f.write_str("dispatch status is outside 100..=599"),
        }
    }
}

impl std::error::Error for DispatchRefusal {}

/// Whether `s` is a §3.2 operation name: 2 or more dot-separated segments of `[a-z0-9_]`, each non-empty, at most
/// [`MAX_OPERATION_BYTES`] bytes in all.
#[must_use]
pub fn is_operation_name(s: &str) -> bool {
    s.len() <= MAX_OPERATION_BYTES
        && s.split('.').count() >= 2
        && s.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn id_ok(id: &[u8]) -> bool {
    id.len() == REQUEST_ID_LEN && id.iter().any(|b| *b != 0)
}

/// Checks every field rule of a request (the schema header).
///
/// # Errors
/// The first rule broken, in field order.
pub fn check_request(r: &DispatchRequest) -> Result<(), DispatchRefusal> {
    if !id_ok(&r.request_id) {
        return Err(DispatchRefusal::RequestId);
    }
    if !is_operation_name(&r.operation) {
        return Err(DispatchRefusal::Operation);
    }
    let scope_ok = |s: &ScopeRef| {
        matches!(
            ScopeKind::try_from(s.kind),
            Ok(ScopeKind::Tenant | ScopeKind::Namespace)
        ) && id_ok(&s.id)
    };
    if r.target_chain.len() > MAX_TARGET_CHAIN || !r.target_chain.iter().all(scope_ok) {
        return Err(DispatchRefusal::TargetChain);
    }
    if r.body.len() > MAX_REQUEST_BODY_BYTES {
        return Err(DispatchRefusal::BodyTooLarge);
    }
    if r.deadline_unix_ms == 0 {
        return Err(DispatchRefusal::Deadline);
    }
    Ok(())
}

/// Decodes and checks an encoded request; an encoding over [`MAX_REQUEST_ENCODED_BYTES`] is refused before decoding.
///
/// # Errors
/// [`DispatchRefusal::Oversize`], [`DispatchRefusal::Malformed`] or the first [`check_request`] rule broken.
pub fn decode_request(encoded: &[u8]) -> Result<DispatchRequest, DispatchRefusal> {
    if encoded.len() > MAX_REQUEST_ENCODED_BYTES {
        return Err(DispatchRefusal::Oversize {
            len: encoded.len(),
            max: MAX_REQUEST_ENCODED_BYTES,
        });
    }
    let r = DispatchRequest::decode(encoded).map_err(|_| DispatchRefusal::Malformed)?;
    check_request(&r)?;
    Ok(r)
}

/// The answer refusing one dispatch with `code`: its SEAM-20 §3.21 problem document (`application/problem+json`), status
/// from the registry (the code's approved override, else its kind's), for request `request_id`, with no revision.
/// `None` for an unregistered code, or one whose effect needs a reconcile reference (INV-ERR-13): a refusal here never
/// claims an effect it cannot name.
#[must_use]
pub fn problem_response(
    code: nv_stx_errors::ErrorCode,
    request_id: &[u8; REQUEST_ID_LEN],
) -> Option<DispatchResponse> {
    problem_response_reconciled(code, request_id, None)
}

/// [`problem_response`] with the `reconcile` reference the handler chose: required for a code whose effect is
/// `unknown` (INV-ERR-13; for example `MD_AMBIGUOUS_COMMIT` with its `Commit` identity). A `Commit` reference is
/// operator-only: the route that answers a tenant caller removes it (`Problem::for_tenant_caller`).
#[must_use]
pub fn problem_response_reconciled(
    code: nv_stx_errors::ErrorCode,
    request_id: &[u8; REQUEST_ID_LEN],
    reconcile: Option<nv_stx_errors::map::problem::ProblemReconcile>,
) -> Option<DispatchResponse> {
    use nv_stx_errors::map::problem::{CONCEALED_CODES, Problem, ProblemRetry, http_status_for};
    let entry = nv_stx_errors::registry::lookup(code)?;
    let rid = nv_stx_types::id::RequestId::from_bytes(*request_id).ok()?;
    let kind = entry.kind().public_code();
    let status = http_status_for(entry);
    let p = Problem {
        type_uri: format!("urn:nv-stx:problem:{kind}"),
        title: entry.kind().title().to_owned(),
        status,
        code: kind.to_owned(),
        // SEAM-20 INV-ERR-06: a concealed rejection never names itself
        detail_code: (!CONCEALED_CODES.contains(&entry.name())).then(|| entry.name().to_owned()),
        detail: entry.message().to_owned(),
        request_id: rid.to_text(),
        retry: ProblemRetry {
            class: entry.retry(),
            after_ms: None,
        },
        effect: entry.effect(),
        reconcile,
        operation_id: None,
        field_errors: Vec::new(),
        params: None,
        guard: None,
        origin: None,
        vendor: None,
    };
    p.check().ok()?;
    Some(DispatchResponse {
        status: u32::from(status),
        body: serde_json::to_vec(&p).ok()?,
        etag_revision: None,
    })
}

/// Decodes and checks an encoded response; an encoding over [`MAX_RESPONSE_ENCODED_BYTES`] is refused before decoding.
/// The 2xx-needs-`audit_ref` rule (INV-MGT-12) binds a route's final response, checked where the route answers; it is
/// not applied here, so an inner hop's answer (CP-019 to the agent forwarding for CP-023) may omit `audit_ref`.
///
/// # Errors
/// [`DispatchRefusal::Oversize`], [`DispatchRefusal::Malformed`] or [`DispatchRefusal::Status`].
pub fn decode_response(encoded: &[u8]) -> Result<DispatchResponse, DispatchRefusal> {
    if encoded.len() > MAX_RESPONSE_ENCODED_BYTES {
        return Err(DispatchRefusal::Oversize {
            len: encoded.len(),
            max: MAX_RESPONSE_ENCODED_BYTES,
        });
    }
    let r = DispatchResponse::decode(encoded).map_err(|_| DispatchRefusal::Malformed)?;
    if !(100..=599).contains(&r.status) {
        return Err(DispatchRefusal::Status);
    }
    Ok(r)
}
