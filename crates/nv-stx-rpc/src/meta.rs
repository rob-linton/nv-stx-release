//! The C2 META service's wire rules (SEAM-08 0.7 §3.20, §3.28 "META bodies"): methods 1 `ResolveRead`,
//! 4 `LookupCredential`, 8 `ReadPolicyState`, 10 `ListObjects` (XO ruling R1, 6 November 2026), 11 `ListBuckets`,
//! 12 `ListUploads` and 13 `ListParts`, (S4.20 slice 1) 7 `AppendMeterCheckpoint` and (S4.21 5b-2) 15
//! `OwnMeterProducer`, both behind feature bit 14, whose bodies are SEAM-03's `md-lb-adapter.v1` messages, and
//! (S6.23 M5a, bed only) 14 `ReadClusterMembership`.
//!
//! `nv-stx-rpc` is L1 and cannot depend on `nv-stx-metadata` (L2), where SEAM-03's prost mirror lives, so it carries
//! each body as its encoded bytes. That is wire-identical to the embedded message. These checks are structural; the
//! strict SEAM-03 decode (`nv_stx_metadata::lb_adapter::wire::decode_*`) runs in the service and is never skipped.

use nv_stx_errors::ErrorKind;
use zeroize::Zeroizing;

use crate::exec::{self, ExecError, service};
use crate::features::{Feature, FeatureSet};
use crate::proto;
use crate::status::RpcStatus;

/// META method IDs (§3.20).
pub mod method {
    /// `ResolveRead`.
    pub const RESOLVE_READ: u32 = 1;
    /// `LookupCredential`.
    pub const LOOKUP_CREDENTIAL: u32 = 4;
    /// `ReadPolicyState` (feature bit 15 `meta.policy-state`).
    pub const READ_POLICY_STATE: u32 = 8;
    /// `ListObjects`: one ListObjectsV2 page (XO ruling R1, 6 November 2026; the next free ID, §3.20). Like methods
    /// 1 and 4 it needs no feature bit: no released storage serves it, and an older one answers `METHOD_UNSUPPORTED`.
    pub const LIST_OBJECTS: u32 = 10;
    /// `ListBuckets`: the namespace's buckets (the next free ID after 10, §3.20). Like method 10 it needs no feature
    /// bit: an older storage answers `METHOD_UNSUPPORTED`.
    pub const LIST_BUCKETS: u32 = 11;
    /// `ListUploads`: one page of a bucket's in-progress multipart uploads (pilot multipart listing; the next free ID
    /// after main's 11 `ListBuckets`, #777). No feature bit, as for `ListObjects`.
    pub const LIST_UPLOADS: u32 = 12;
    /// `ListParts`: one page of an in-progress upload's parts (pilot multipart listing). No feature bit.
    pub const LIST_PARTS: u32 = 13;
    /// `AppendMeterCheckpoint` (S4.20 slice 1): the adapter's single write, one SEAM-25 counter checkpoint. It needs
    /// feature bit 14 `meta.meter-checkpoint` negotiated and declared as required, as method 8 needs bit 15.
    pub const APPEND_METER_CHECKPOINT: u32 = 7;
    /// `ReadClusterMembership` (S6.23 M5a; served by every storage that links CP-019 since S6.23 L1): the cluster's
    /// ClusterMembership `0x22` record, which the lb routes by. An infrastructure read: like SEAM-08's `ReadTimeState`
    /// it carries no `EnvelopeScope`. No feature bit: an older storage that does not serve it answers
    /// `METHOD_UNSUPPORTED`, and the lb then keeps its last view (none at first: it fails static).
    pub const READ_CLUSTER_MEMBERSHIP: u32 = 14;
    /// `OwnMeterProducer` (S4.21 5b-2; the next free ID after main's 14 `ReadClusterMembership`, SEAM-08 owner
    /// nv-stx, 17 November 2026): the calling lb's own SEAM-18 `LbRelay` producer, which storage mints and records the
    /// first time it asks. Gated like method 7: feature bit 14 `meta.meter-checkpoint` negotiated and declared as
    /// required (no new bit). Its envelope carries no `EnvelopeScope` (an infrastructure read, as `ReadTimeState`),
    /// and its request may be zero bytes.
    pub const OWN_METER_PRODUCER: u32 = 15;
}

/// `ReadClusterMembership` request carriage bound: the record's key (`<infrastructure> 22`, a few bytes).
pub const MAX_READ_CLUSTER_MEMBERSHIP: usize = 64;
/// `ReadClusterMembership` answer carriage bound: the stored value of at most 256 members within one 64 KiB frame
/// body; empty when no record exists.
pub const MAX_CLUSTER_MEMBERSHIP_ANSWER: usize = 48 * 1_024;

/// `ResolveReadRequest` carriage bound: 40 KiB since S4.7, whose context may carry a GET's bound `Folder` guards (the
/// guard set's own bound, `exec::MAX_POLICY_GUARD_BYTES`, 33,668 bytes, beside a 1,024-byte key); it was 4,096.
pub const MAX_RESOLVE_READ: usize = 40 * 1_024;
/// `LookupCredentialRequest` carriage bound.
pub const MAX_LOOKUP_CREDENTIAL: usize = 512;
/// `ReadPolicyStateRequest` carriage bound: 4,096 since S4.7 (shape (B), the SEAM-03/SEAM-08 owners' ruling of 13
/// November 2026), the smallest named bound over the 2,048 of the fields before S4.7 plus field 6 (the key once: at
/// most 1,027 bytes with its tag and length) and field 7 (128 packed lengths of at most 2 bytes each: at most 259
/// bytes), 3,334 in all; it was 2,048. The request stays within `exec::FRAME_BODY_MAX`.
pub const MAX_READ_POLICY_STATE: usize = 4_096;
/// `LbReadPlan` carriage bound: 126 KiB since S3.5 slice 3b-i, whose field 18 (a derived version's 64 lineage sources,
/// up to 74,304 wire bytes with S4.7's per-source generation) takes the largest valid plan to 103,655 bytes (CT-MD-65's
/// count), inside the
/// `exec::RESOLVE_READ_BODY_MAX` frame with its envelope, as `MAX_POLICY_STATE_ANSWER` sits in its own. It was 32,768
/// since S4.6 (field 16's tag set; 29,351 bytes) and 16,384 before. The SEAM-08 §3.20 row is owed in the daily docs PR.
pub const MAX_LB_READ_PLAN: usize = 126 * 1_024;
/// `CredentialAnswer` carriage bound.
pub const MAX_CREDENTIAL_ANSWER: usize = 16_384; // the largest valid answer is 9,683 bytes (64 + 64 IDs; SEAM-08 0.15)
/// `PolicyStateAnswer` carriage bound: 126 KiB since S4.7 (it carries SEAM-03 0.16's bucket-policy document, at most
/// 20,480 bytes, and since S4.7 up to 128 folder answers with one 61,440-byte descriptor), inside the
/// `exec::POLICY_STATE_BODY_MAX` frame with its envelope (the one response kind allowed past 64 KiB); it was 32,768.
pub const MAX_POLICY_STATE_ANSWER: usize = 126 * 1_024;
/// `ListObjectsRequest` carriage bound: the context (up to 32 guard pairs), three names of at most 1,024 bytes and a
/// sealed token of at most 2,169 bytes.
pub const MAX_LIST_OBJECTS: usize = 8_192;
/// `ListObjectsAnswer` carriage bound: SEAM-03's page budget, so one page fits the default 64 KiB frame body.
pub const MAX_LIST_OBJECTS_ANSWER: usize = 48 * 1_024;
/// `ListBucketsRequest` carriage bound: the context alone (up to 32 guard pairs).
pub const MAX_LIST_BUCKETS: usize = 4_096;
/// `ListBucketsAnswer` carriage bound: at most 256 buckets of at most ~115 bytes each, within one 64 KiB frame body.
pub const MAX_LIST_BUCKETS_ANSWER: usize = 48 * 1_024;
/// `ListUploadsRequest` / `ListPartsRequest` carriage bound: the context (up to 32 guard pairs) and one name of at most
/// 1,024 bytes.
pub const MAX_LIST_MULTIPART: usize = 8_192;
/// `ListUploadsAnswer` / `ListPartsAnswer` carriage bound: the same page budget as `ListObjectsAnswer`.
pub const MAX_LIST_MULTIPART_ANSWER: usize = 48 * 1_024;
/// `AppendMeterCheckpointRequest` carriage bound (S4.20 slice 1; OD-RPC-19 (a): a checkpoint crosses as one frame): the
/// default 64 KiB frame body less 4 KiB for the envelope's own fields (ids, scope, trace: under 200 bytes). SEAM-03's
/// own bound (52 parts of 16 KiB) is larger; a checkpoint over this one is never sent as one request.
pub const MAX_APPEND_METER_CHECKPOINT: usize = 60 * 1_024;
/// `AppendMeterCheckpointAnswer` carriage bound: one oneof member of one varint (at most 11 bytes).
pub const MAX_METER_ANSWER: usize = 64;
/// `OwnMeterProducerRequest` carriage bound (S4.21 5b-2): the message has no field, so it is zero bytes; a peer's
/// unknown fields are carried up to this bound and ignored by SEAM-03's decode.
pub const MAX_OWN_METER_PRODUCER: usize = 64;
/// `OwnMeterProducerAnswer` carriage bound: a 16-byte ID and two varints (at most 33 bytes).
pub const MAX_OWN_METER_PRODUCER_ANSWER: usize = 64;

/// A structurally valid META request: the method and its SEAM-03 body bytes, borrowed from the envelope.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MetaRequest<'a> {
    /// META 1: `nvstx.md.lb.v1.ResolveReadRequest`, encoded.
    ResolveRead(&'a [u8]),
    /// META 4: `nvstx.md.lb.v1.LookupCredentialRequest`, encoded.
    LookupCredential(&'a [u8]),
    /// META 8: `nvstx.md.lb.v1.ReadPolicyStateRequest`, encoded.
    ReadPolicyState(&'a [u8]),
    /// META 10: `nvstx.md.lb.v1.ListObjectsRequest`, encoded.
    ListObjects(&'a [u8]),
    /// META 11: `nvstx.md.lb.v1.ListBucketsRequest`, encoded.
    ListBuckets(&'a [u8]),
    /// META 12: `nvstx.md.lb.v1.ListUploadsRequest`, encoded.
    ListUploads(&'a [u8]),
    /// META 13: `nvstx.md.lb.v1.ListPartsRequest`, encoded.
    ListParts(&'a [u8]),
    /// META 7 (S4.20): `nvstx.md.lb.v1.AppendMeterCheckpointRequest`, encoded.
    AppendMeterCheckpoint(&'a [u8]),
    /// META 14 (S6.23 M5a): the ClusterMembership key's bytes; the envelope carries no scope.
    ReadClusterMembership(&'a [u8]),
    /// META 15 (S4.21 5b-2): `nvstx.md.lb.v1.OwnMeterProducerRequest`, encoded; may be empty.
    OwnMeterProducer(&'a [u8]),
}

impl core::fmt::Debug for MetaRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MetaRequest::ResolveRead(b) => write!(f, "ResolveRead({} bytes)", b.len()),
            MetaRequest::LookupCredential(b) => write!(f, "LookupCredential({} bytes)", b.len()),
            MetaRequest::ReadPolicyState(b) => write!(f, "ReadPolicyState({} bytes)", b.len()),
            MetaRequest::ListObjects(b) => write!(f, "ListObjects({} bytes)", b.len()),
            MetaRequest::ListBuckets(b) => write!(f, "ListBuckets({} bytes)", b.len()),
            MetaRequest::ListUploads(b) => write!(f, "ListUploads({} bytes)", b.len()),
            MetaRequest::ListParts(b) => write!(f, "ListParts({} bytes)", b.len()),
            MetaRequest::AppendMeterCheckpoint(b) => {
                write!(f, "AppendMeterCheckpoint({} bytes)", b.len())
            }
            MetaRequest::ReadClusterMembership(b) => {
                write!(f, "ReadClusterMembership({} bytes)", b.len())
            }
            MetaRequest::OwnMeterProducer(b) => write!(f, "OwnMeterProducer({} bytes)", b.len()),
        }
    }
}

fn bounded(b: &[u8], max: usize, field: &'static str) -> Result<(), ExecError> {
    if b.is_empty() || b.len() > max {
        Err(ExecError::Length { field })
    } else {
        Ok(())
    }
}

/// Checks a META `REQUEST` envelope (§3.28 "META bodies"): the shared header checks, a supported method, its own
/// non-empty and bounded body, no `ids.commit_id`, bit 15 for method 8 and bit 14 for methods 7 and 15. Methods 14
/// (S6.23 M5a) and 15 (S4.21 5b-2) carry no `EnvelopeScope` (a present one is refused), and method 15's body may be
/// empty. EXEC envelopes go to [`exec::validate_envelope`].
pub fn validate_meta_envelope(
    e: &proto::Envelope,
    negotiated: FeatureSet,
) -> Result<MetaRequest<'_>, ExecError> {
    if e.service != service::META
        || !matches!(
            e.method,
            method::RESOLVE_READ
                | method::LOOKUP_CREDENTIAL
                | method::READ_POLICY_STATE
                | method::LIST_OBJECTS
                | method::LIST_BUCKETS
                | method::LIST_UPLOADS
                | method::LIST_PARTS
                | method::APPEND_METER_CHECKPOINT
                | method::READ_CLUSTER_MEMBERSHIP
                | method::OWN_METER_PRODUCER
        )
    {
        return Err(ExecError::MethodUnsupported {
            service: e.service,
            method: e.method,
        });
    }
    // S6.23 M5a: the membership read is an infrastructure read, bound to no namespace: its envelope carries no scope
    // (as SEAM-08's ReadTimeState), and every other header rule holds
    // SEAM-08 INV-RPC-01: (S4.21 5b-2) method 15 reads only infrastructure records, so it binds no namespace either
    let unscoped = matches!(
        e.method,
        method::READ_CLUSTER_MEMBERSHIP | method::OWN_METER_PRODUCER
    );
    let ids = if unscoped {
        exec::validate_header_unscoped(e, negotiated)?
    } else {
        exec::validate_header(e, negotiated)?.0
    };
    // §3.20: SEAM-03's context fields replace the ContextClaim/capability pair; a META request names no commit
    exec::no_commit_id(ids)?;
    use proto::envelope::Body;
    match (e.method, e.body.as_ref()) {
        (method::RESOLVE_READ, Some(Body::ResolveRead(b))) => {
            bounded(b, MAX_RESOLVE_READ, "resolve_read")?;
            Ok(MetaRequest::ResolveRead(b))
        }
        (method::LOOKUP_CREDENTIAL, Some(Body::LookupCredential(b))) => {
            bounded(b, MAX_LOOKUP_CREDENTIAL, "lookup_credential")?;
            Ok(MetaRequest::LookupCredential(b))
        }
        (method::READ_POLICY_STATE, Some(Body::ReadPolicyState(b))) => {
            // SEAM-08 INV-RPC-05: ReadPolicyState needs bit 15 negotiated and declared as required
            let required = e.required.map(FeatureSet::from).unwrap_or_default();
            if !negotiated.contains(Feature::META_POLICY_STATE)
                || !required.contains(Feature::META_POLICY_STATE)
            {
                return Err(ExecError::RequiredFeatureUnknown);
            }
            bounded(b, MAX_READ_POLICY_STATE, "read_policy_state")?;
            Ok(MetaRequest::ReadPolicyState(b))
        }
        (method::LIST_OBJECTS, Some(Body::ListObjects(b))) => {
            bounded(b, MAX_LIST_OBJECTS, "list_objects")?;
            Ok(MetaRequest::ListObjects(b))
        }
        (method::LIST_BUCKETS, Some(Body::ListBuckets(b))) => {
            bounded(b, MAX_LIST_BUCKETS, "list_buckets")?;
            Ok(MetaRequest::ListBuckets(b))
        }
        (method::LIST_UPLOADS, Some(Body::ListUploads(b))) => {
            bounded(b, MAX_LIST_MULTIPART, "list_uploads")?;
            Ok(MetaRequest::ListUploads(b))
        }
        (method::LIST_PARTS, Some(Body::ListParts(b))) => {
            bounded(b, MAX_LIST_MULTIPART, "list_parts")?;
            Ok(MetaRequest::ListParts(b))
        }
        (method::APPEND_METER_CHECKPOINT, Some(Body::AppendMeterCheckpoint(b))) => {
            // SEAM-08 INV-RPC-05: (S4.20) the adapter's one write needs bit 14 negotiated and declared as required
            let required = e.required.map(FeatureSet::from).unwrap_or_default();
            if !negotiated.contains(Feature::META_METER_CHECKPOINT)
                || !required.contains(Feature::META_METER_CHECKPOINT)
            {
                return Err(ExecError::RequiredFeatureUnknown);
            }
            // SEAM-08 INV-RPC-28: one frame (OD-RPC-19 (a)), never reassembled here
            bounded(b, MAX_APPEND_METER_CHECKPOINT, "append_meter_checkpoint")?;
            Ok(MetaRequest::AppendMeterCheckpoint(b))
        }
        (method::READ_CLUSTER_MEMBERSHIP, Some(Body::ReadClusterMembership(b))) => {
            bounded(b, MAX_READ_CLUSTER_MEMBERSHIP, "read_cluster_membership")?;
            Ok(MetaRequest::ReadClusterMembership(b))
        }
        (method::OWN_METER_PRODUCER, Some(Body::OwnMeterProducer(b))) => {
            // SEAM-08 INV-RPC-05: (S4.21 5b-2) gated like method 7, on bit 14 negotiated and declared as required
            let required = e.required.map(FeatureSet::from).unwrap_or_default();
            if !negotiated.contains(Feature::META_METER_CHECKPOINT)
                || !required.contains(Feature::META_METER_CHECKPOINT)
            {
                return Err(ExecError::RequiredFeatureUnknown);
            }
            // the message has no field: zero bytes is the request (the member's presence is what the oneof carries)
            if b.len() > MAX_OWN_METER_PRODUCER {
                return Err(ExecError::Length {
                    field: "own_meter_producer",
                });
            }
            Ok(MetaRequest::OwnMeterProducer(b))
        }
        (_, None) => Err(ExecError::Missing { field: "body" }),
        _ => Err(ExecError::BodyMismatch),
    }
}

/// Takes the body of an `OK` META response for `method` out of the response (§3.28 "META bodies"): it must be that
/// method's member, non-empty and within its bound. The bytes come back in a zeroizing buffer, because a
/// `CredentialAnswer` holds the scoped signing key (SEAM-07 §3.6.4). A non-`OK` response is refused here; its
/// `ErrorStatus` is the authoritative outcome, and the caller reads it from `r.error`.
pub fn take_response_body(
    r: &mut proto::ResponseEnvelope,
    method: u32,
) -> Result<Zeroizing<Vec<u8>>, ExecError> {
    use proto::response_envelope::Body;
    if r.status != RpcStatus::Ok.to_wire() {
        if r.body.is_some() {
            return Err(ExecError::Unexpected { field: "body" });
        }
        return Err(ExecError::Inconsistent {
            rule: "a non-OK response carries no body; read its ErrorStatus",
        });
    }
    // The body type wipes a CredentialAnswer on drop, so its bytes are moved out in place (never destructured by
    // value), straight into a Zeroizing buffer; the emptied body is then dropped.
    // `may_be_empty`: an empty LIST page (no entries, not truncated) encodes as zero bytes in proto3; the member's
    // presence is what the oneof carries
    let (max, field, may_be_empty) = match (method, r.body.as_ref()) {
        (method::RESOLVE_READ, Some(Body::LbReadPlan(_))) => {
            (MAX_LB_READ_PLAN, "lb_read_plan", false)
        }
        (method::LOOKUP_CREDENTIAL, Some(Body::CredentialAnswer(_))) => {
            (MAX_CREDENTIAL_ANSWER, "credential_answer", false)
        }
        (method::READ_POLICY_STATE, Some(Body::PolicyStateAnswer(_))) => {
            (MAX_POLICY_STATE_ANSWER, "policy_state_answer", false)
        }
        (method::LIST_OBJECTS, Some(Body::ListObjectsAnswer(_))) => {
            (MAX_LIST_OBJECTS_ANSWER, "list_objects_answer", true)
        }
        // an empty namespace's answer (no buckets) is zero bytes too
        (method::LIST_BUCKETS, Some(Body::ListBucketsAnswer(_))) => {
            (MAX_LIST_BUCKETS_ANSWER, "list_buckets_answer", true)
        }
        (method::LIST_UPLOADS, Some(Body::ListUploadsAnswer(_))) => {
            (MAX_LIST_MULTIPART_ANSWER, "list_uploads_answer", true)
        }
        (method::LIST_PARTS, Some(Body::ListPartsAnswer(_))) => {
            (MAX_LIST_MULTIPART_ANSWER, "list_parts_answer", true)
        }
        (method::APPEND_METER_CHECKPOINT, Some(Body::AppendMeterCheckpointAnswer(_))) => {
            (MAX_METER_ANSWER, "append_meter_checkpoint_answer", false)
        }
        // no record yet is zero bytes
        (method::READ_CLUSTER_MEMBERSHIP, Some(Body::ClusterMembership(_))) => {
            (MAX_CLUSTER_MEMBERSHIP_ANSWER, "cluster_membership", true)
        }
        (method::OWN_METER_PRODUCER, Some(Body::OwnMeterProducerAnswer(_))) => (
            MAX_OWN_METER_PRODUCER_ANSWER,
            "own_meter_producer_answer",
            false,
        ),
        (_, None) => return Err(ExecError::Missing { field: "body" }),
        // A foreign body stays in place, untouched, and is refused.
        (_, Some(_)) => return Err(ExecError::BodyMismatch),
    };
    let bytes = match r.body.as_mut() {
        Some(
            Body::LbReadPlan(b)
            | Body::CredentialAnswer(b)
            | Body::PolicyStateAnswer(b)
            | Body::ListObjectsAnswer(b)
            | Body::ListBucketsAnswer(b)
            | Body::ListUploadsAnswer(b)
            | Body::ListPartsAnswer(b)
            | Body::AppendMeterCheckpointAnswer(b)
            | Body::ClusterMembership(b)
            | Body::OwnMeterProducerAnswer(b),
        ) => Zeroizing::new(core::mem::take(b)),
        _ => return Err(ExecError::Missing { field: "body" }),
    };
    r.body = None;
    if !(may_be_empty && bytes.is_empty()) {
        bounded(&bytes, max, field)?;
    }
    Ok(bytes)
}

/// The `RpcStatus` of a C2 failure (SEAM-08 0.11 §3.28 "The status of a C2 failure"; XO ruling, 4 November 2026),
/// from the C2 `method` that failed and the SEAM-20 [`ErrorKind`] of the failure's code. The response carries that
/// code's `ErrorStatus` as well, which stays authoritative.
///
/// - `authority_unavailable`, `quorum_unavailable` → 12 `AUTHORITY_UNAVAILABLE` (fail closed, no routing fallback);
/// - `stale_generation` → 3 `STALE_GENERATION` (the lb refreshes once);
/// - `not_found` from `ResolveRead` (method 1) → 13 `NOT_FOUND` (authoritative absence);
/// - every other kind, the kinds of `AUZ_*` codes included, and `not_found` from any other method → 23 `FAILED`.
///
/// It never returns `OK` or `INTERNAL`. Envelope refusals (unknown method, missing feature bit, malformed envelope)
/// are not C2 failures: they keep [`ExecError::status`].
pub fn meta_status_for(method: u32, kind: ErrorKind) -> RpcStatus {
    match kind {
        // SEAM-08 INV-RPC-32: lost metadata quorum or namespace authority fails the request closed, never a fallback
        ErrorKind::AuthorityUnavailable | ErrorKind::QuorumUnavailable => {
            RpcStatus::AuthorityUnavailable
        }
        ErrorKind::StaleGeneration => RpcStatus::StaleGeneration,
        // SEAM-08 INV-RPC-12: only ResolveRead's authoritative lookup reports absence; elsewhere it is FAILED
        ErrorKind::NotFound if method == method::RESOLVE_READ => RpcStatus::NotFound,
        // ErrorKind is non-exhaustive: a kind SEAM-20 adds later is FAILED until the §3.28 table names it
        // (ct_rpc_51_meta_status_covers_every_kind fails until then)
        _ => RpcStatus::Failed,
    }
}

#[cfg(test)]
mod tests;
