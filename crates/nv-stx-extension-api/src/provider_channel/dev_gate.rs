//! The development gate family `nv-stx.dev-gate.v1` (WP-D1-07 slice 2): one metadata gate carried over `nvpv/1`
//! from a bed's nv-stx-storage to `nv-stx-plugin dev --serve`, which runs the author's worker under the local
//! development launch. Bodies are `schemas/rpc/ext-provider/v1/dev-gate.proto`; the `DISPATCH` method is the hook's
//! §3.9 code (`put.admit` = its `HookId::code`).
//!
//! Development only: the family is bound only by storage's bed feature `dev-gate`, which no default, generic or
//! release graph enables, and nothing it answers is isolation, integration or card evidence.
//!
//! Minor 1 (WP-D1-07 task 5 slice 1) adds the `object.committed` method (code 0x0008): a [`CommittedRequest`]
//! answered by a [`CommittedReply`], delivered after the PUT is acknowledged, so no answer alters it (INV-EXT-24).
//!
//! Minor 5 (WP-D2-05 slice 1) lets the acknowledging reply carry one derived output ([`CommittedReply::output`]),
//! which storage publishes through its `PublicationSink`. Only a request with [`CommittedRequest::output_allowed`]
//! (a channel at minor 5 or above on both sides) may be answered with one.

use prost::Message as _;

use crate::dispatch::{CandidateView, MetadataView, PartView, PrePublishOutcome, WindowView};
use crate::errors::ExtError;
use crate::hooks::{BoundedReason, DenyCode, GateOutcome, PluginCode};
use crate::publication::DerivedOutput;

/// The family ID.
pub const FAMILY: &str = "nv-stx.dev-gate.v1";
/// Its major version.
pub const MAJOR: u32 = 1;
/// Its minor version (1: the `object.committed` method; 2: the `object.pre-publish` method; 3: the `put.inspect`
/// method, one bounded window, [`InspectRequest`]; 4: the `multipart.part-ready` method, [`PartRequest`], no bytes;
/// 5: a committed reply may carry one derived output).
pub const MINOR: u32 = 5;
/// The first minor whose committed reply may carry an output.
pub const MINOR_OUTPUT: u32 = 5;

/// The `multipart.part-ready` `DISPATCH` body (minor 4, WP-D2-03 task 3), answered by a [`GateReply`]: one UploadPart's
/// identity and length, no part bytes (bulk bytes never ride `nvpv/1` outside §3.19.5's one `put.inspect` exception).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PartRequest {
    /// The bucket's canonical ID text.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// The object key.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// The upload's canonical ID text.
    #[prost(bytes = "vec", tag = "3")]
    pub upload_id: Vec<u8>,
    /// The part number, 1..=10000.
    #[prost(uint32, tag = "4")]
    pub part_number: u32,
    /// The part's length in bytes.
    #[prost(uint64, tag = "5")]
    pub size: u64,
}

/// Encodes the `multipart.part-ready` request body of `input`.
pub fn encode_part(input: PartView<'_>) -> Vec<u8> {
    PartRequest {
        bucket: input.bucket.to_vec(),
        key: input.key.to_vec(),
        upload_id: input.upload_id.to_vec(),
        part_number: u32::from(input.part_number),
        size: input.size,
    }
    .encode_to_vec()
}

/// Decodes a `multipart.part-ready` request body: a body that does not decode, carries a field the method does not
/// define, or names a part number outside 1..=10000 is refused (`ProviderUnavailable`).
pub fn decode_part(body: &[u8]) -> Result<PartRequest, ExtError> {
    fields_at_most(body, 5)?;
    let r = PartRequest::decode(body).map_err(|_| ExtError::ProviderUnavailable)?;
    if (1..=10_000).contains(&r.part_number) {
        Ok(r)
    } else {
        Err(ExtError::ProviderUnavailable)
    }
}

/// `PrePublishReply.outcome`: publish, with the worker's proposal.
pub const PREPUBLISH_PUBLISH: u32 = 1;
/// `PrePublishReply.outcome`: deny, with `reason`.
pub const PREPUBLISH_DENY: u32 = 2;
/// `PrePublishReply.outcome`: the worker cannot decide, with `reason`.
pub const PREPUBLISH_INDETERMINATE: u32 = 3;
/// `PrePublishReply.outcome`: the worker answered a typed author error, with `reason`.
pub const PREPUBLISH_ERROR: u32 = 4;

/// The `object.pre-publish` `DISPATCH` body (minor 2).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CandidateRequest {
    /// The bucket's canonical ID text.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// The object key.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// The candidate's length in bytes.
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// The client's `Content-Type`; empty when none.
    #[prost(bytes = "vec", tag = "4")]
    pub content_type: Vec<u8>,
    /// `x-amz-meta-*`, ascending by name.
    #[prost(message, repeated, tag = "5")]
    pub user_metadata: Vec<MetadataEntry>,
}

/// The `object.pre-publish` `DISPATCH_RESULT` body (minor 2).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PrePublishReply {
    /// [`PREPUBLISH_PUBLISH`], [`PREPUBLISH_DENY`], [`PREPUBLISH_INDETERMINATE`] or [`PREPUBLISH_ERROR`]; anything
    /// else fails closed.
    #[prost(uint32, tag = "1")]
    pub outcome: u32,
    /// The reason, bounded by `MAX_REASON_BYTES`.
    #[prost(string, tag = "2")]
    pub reason: String,
    /// The proposal (outcome 1 only), in the worker's order.
    #[prost(message, repeated, tag = "3")]
    pub metadata: Vec<MetadataEntry>,
}

/// Encodes the `object.pre-publish` request body of `input`.
pub fn encode_candidate(input: CandidateView<'_>) -> Vec<u8> {
    CandidateRequest {
        bucket: input.bucket.to_vec(),
        key: input.key.to_vec(),
        size: input.size,
        content_type: input.content_type.to_vec(),
        user_metadata: entries(input.user_metadata),
    }
    .encode_to_vec()
}

/// Decodes an `object.pre-publish` request body.
pub fn decode_candidate(body: &[u8]) -> Result<CandidateRequest, ExtError> {
    fields_at_most(body, 5)?;
    CandidateRequest::decode(body).map_err(|_| ExtError::ProviderUnavailable)
}

/// Refuses a body with a top-level field numbered above `max`, the method's last field, instead of skipping it: only
/// `put.inspect` (minor 3) carries a window (SEAM-16 §3.19.5's one named exception), and every other method refuses a
/// body that carries one (`ProviderUnavailable`), so no window bytes ride another method unseen.
fn fields_at_most(body: &[u8], max: u64) -> Result<(), ExtError> {
    fn varint(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = b.split_first()?;
            *b = rest;
            v |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    let mut b = body;
    while !b.is_empty() {
        let key = varint(&mut b).ok_or(ExtError::ProviderUnavailable)?;
        if key >> 3 > max {
            return Err(ExtError::ProviderUnavailable);
        }
        let skip = match key & 7 {
            0 => varint(&mut b).map(|_| 0),
            1 => Some(8),
            2 => varint(&mut b).and_then(|n| usize::try_from(n).ok()),
            5 => Some(4),
            _ => None,
        };
        b = skip
            .and_then(|n| b.get(n..))
            .ok_or(ExtError::ProviderUnavailable)?;
    }
    Ok(())
}

/// Encodes an `object.pre-publish` reply: the worker's answer, or `Err(reason)` for its typed author error.
pub fn encode_prepublish_reply(outcome: Result<&PrePublishOutcome, &str>) -> Vec<u8> {
    let (outcome, reason, metadata) = match outcome {
        Ok(PrePublishOutcome::Publish { metadata }) => (
            PREPUBLISH_PUBLISH,
            String::new(),
            metadata
                .iter()
                .map(|(n, v)| MetadataEntry {
                    name: n.clone(),
                    value: v.clone(),
                })
                .collect(),
        ),
        Ok(PrePublishOutcome::Deny { reason }) => {
            (PREPUBLISH_DENY, reason.as_str().to_owned(), Vec::new())
        }
        Ok(PrePublishOutcome::Indeterminate { reason }) => (
            PREPUBLISH_INDETERMINATE,
            reason.as_str().to_owned(),
            Vec::new(),
        ),
        Err(r) => (
            PREPUBLISH_ERROR,
            BoundedReason::new(r).as_str().to_owned(),
            Vec::new(),
        ),
    };
    PrePublishReply {
        outcome,
        reason,
        metadata,
    }
    .encode_to_vec()
}

/// Decodes an `object.pre-publish` reply. An author error is `HookError`; a malformed body, an unknown outcome or a
/// proposal on a non-publish outcome is `ProviderUnavailable`: the provider broke its family contract, and the gate
/// fails closed (SEAM-16 INV-EXT-18).
pub fn decode_prepublish_reply(body: &[u8]) -> Result<PrePublishOutcome, ExtError> {
    let r = PrePublishReply::decode(body).map_err(|_| ExtError::ProviderUnavailable)?;
    if r.outcome != PREPUBLISH_PUBLISH && !r.metadata.is_empty() {
        return Err(ExtError::ProviderUnavailable);
    }
    let reason = BoundedReason::new(&r.reason);
    match r.outcome {
        PREPUBLISH_PUBLISH => Ok(PrePublishOutcome::Publish {
            metadata: r.metadata.into_iter().map(|e| (e.name, e.value)).collect(),
        }),
        PREPUBLISH_DENY => Ok(PrePublishOutcome::Deny { reason }),
        PREPUBLISH_INDETERMINATE => Ok(PrePublishOutcome::Indeterminate { reason }),
        PREPUBLISH_ERROR => Err(ExtError::HookError),
        _ => Err(ExtError::ProviderUnavailable),
    }
}

/// The largest window a `put.inspect` `DISPATCH` carries (minor 3): the `nvwk/1` control-body bound, so the worker leg
/// is one `DATA` frame; below `nvpv/1`'s granted `max_body` with room for the request's other fields.
pub const INSPECT_WINDOW_MAX: usize = 64 * 1024;

/// The `put.inspect` `DISPATCH` body (minor 3, WP-D2-03 task 3). SEAM-16 §3.19.5's one named exception to "bulk object
/// bytes never in `nvpv/1` bodies" (owner nv-stx6, XO ruling (A), 9 November 2026): this family only, exactly one
/// window (the PUT's first granted window), at most [`INSPECT_WINDOW_MAX`] bytes, with its length and SHA-256. Local
/// development, never isolation or performance evidence.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct InspectRequest {
    /// The bucket's canonical ID text.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// The object key.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// The object's declared length in bytes.
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// The client's `Content-Type`; empty when none.
    #[prost(bytes = "vec", tag = "4")]
    pub content_type: Vec<u8>,
    /// `x-amz-meta-*`, ascending by name.
    #[prost(message, repeated, tag = "5")]
    pub user_metadata: Vec<MetadataEntry>,
    /// The window's logical byte offset.
    #[prost(uint64, tag = "6")]
    pub offset: u64,
    /// The window's length in bytes; equals `window`'s.
    #[prost(uint32, tag = "7")]
    pub len: u32,
    /// Whether the window ends the object.
    #[prost(bool, tag = "8")]
    pub eos: bool,
    /// SHA-256 of `window`.
    #[prost(bytes = "vec", tag = "9")]
    pub window_sha256: Vec<u8>,
    /// The window's bytes.
    #[prost(bytes = "vec", tag = "10")]
    pub window: Vec<u8>,
}

/// Encodes the `put.inspect` request body of `input`; a window above [`INSPECT_WINDOW_MAX`] is refused
/// (`HookError`), never truncated.
pub fn encode_inspect(input: WindowView<'_>) -> Result<Vec<u8>, ExtError> {
    let len = u32::try_from(input.bytes.len())
        .ok()
        .filter(|_| input.bytes.len() <= INSPECT_WINDOW_MAX)
        .ok_or(ExtError::HookError)?;
    Ok(InspectRequest {
        bucket: input.bucket.to_vec(),
        key: input.key.to_vec(),
        size: input.size,
        content_type: input.content_type.to_vec(),
        user_metadata: entries(input.user_metadata),
        offset: input.offset,
        len,
        eos: input.eos,
        window_sha256: input.sha256.to_vec(),
        window: input.bytes.to_vec(),
    }
    .encode_to_vec())
}

/// Decodes a `put.inspect` request body and checks its window's bounds: a body that does not decode, a window above
/// [`INSPECT_WINDOW_MAX`], a length that is not the window's or a digest that is not 32 bytes is refused
/// (`ProviderUnavailable`). The receiver still checks the digest against the bytes before the gate sees them.
pub fn decode_inspect(body: &[u8]) -> Result<InspectRequest, ExtError> {
    let r = InspectRequest::decode(body).map_err(|_| ExtError::ProviderUnavailable)?;
    let fits = r.window.len() <= INSPECT_WINDOW_MAX
        && u32::try_from(r.window.len()).ok() == Some(r.len)
        && r.window_sha256.len() == 32;
    if fits {
        Ok(r)
    } else {
        Err(ExtError::ProviderUnavailable)
    }
}

fn entries(md: &[(&[u8], &[u8])]) -> Vec<MetadataEntry> {
    md.iter()
        .map(|(n, v)| MetadataEntry {
            name: n.to_vec(),
            value: v.to_vec(),
        })
        .collect()
}

/// `CommittedReply.outcome`: the worker acknowledged the event.
pub const COMMITTED_ACK: u32 = 1;
/// `CommittedReply.outcome`: the worker answered a typed author error, with `reason`.
pub const COMMITTED_ERROR: u32 = 2;

/// What an `object.committed` observer is told of a committed PutObject: no body handle, no version reference yet.
#[derive(Clone, Copy, Debug)]
pub struct CommittedView<'a> {
    /// The bucket name.
    pub bucket: &'a [u8],
    /// The object key.
    pub key: &'a [u8],
    /// The object's length in bytes.
    pub size: u64,
    /// The client's `Content-Type`; empty when none was sent.
    pub content_type: &'a [u8],
    /// `x-amz-meta-*` (name without the prefix, value), ascending by name.
    pub user_metadata: &'a [(&'a [u8], &'a [u8])],
}

/// The `object.committed` `DISPATCH` body.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CommittedRequest {
    /// The bucket name.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// The object key.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// The object's length in bytes.
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// The client's `Content-Type`; empty when none.
    #[prost(bytes = "vec", tag = "4")]
    pub content_type: Vec<u8>,
    /// `x-amz-meta-*`, ascending by name.
    #[prost(message, repeated, tag = "5")]
    pub user_metadata: Vec<MetadataEntry>,
    /// (Minor 5) Set only when the channel's minor is at least [`MINOR_OUTPUT`]; a provider answers
    /// [`CommittedReply::output`] only to a request with it set (nv-stx6, 9 November 2026: a minor-1 host would drop
    /// the output silently).
    #[prost(bool, tag = "6")]
    pub output_allowed: bool,
}

/// (Minor 5) One derived output on the wire; [`crate::publication::DerivedOutput`] once decoded and checked.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct OutputMessage {
    /// The output's object key.
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    /// Its `Content-Type`; empty for none.
    #[prost(bytes = "vec", tag = "2")]
    pub content_type: Vec<u8>,
    /// Its bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
}

/// The `object.committed` `DISPATCH_RESULT` body.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CommittedReply {
    /// [`COMMITTED_ACK`] or [`COMMITTED_ERROR`]; anything else is a broken provider.
    #[prost(uint32, tag = "1")]
    pub outcome: u32,
    /// The author error's reason, bounded by `MAX_REASON_BYTES`.
    #[prost(string, tag = "2")]
    pub reason: String,
    /// (Minor 5) One derived output: only with [`COMMITTED_ACK`], and only in reply to a request with
    /// [`CommittedRequest::output_allowed`].
    #[prost(message, optional, tag = "3")]
    pub output: Option<OutputMessage>,
}

/// Encodes the `object.committed` request body of `input`; `output_allowed` is set only on a channel whose minor is at
/// least [`MINOR_OUTPUT`].
pub fn encode_committed(input: CommittedView<'_>, output_allowed: bool) -> Vec<u8> {
    CommittedRequest {
        output_allowed,
        bucket: input.bucket.to_vec(),
        key: input.key.to_vec(),
        size: input.size,
        content_type: input.content_type.to_vec(),
        user_metadata: input
            .user_metadata
            .iter()
            .map(|(n, v)| MetadataEntry {
                name: n.to_vec(),
                value: v.to_vec(),
            })
            .collect(),
    }
    .encode_to_vec()
}

/// Decodes an `object.committed` request body on a channel at `minor`: the provider's offered minor, which bounds
/// the negotiated one (nvpv/1's HELLO_ACK names no host minor).
pub fn decode_committed(body: &[u8], minor: u32) -> Result<CommittedRequest, ExtError> {
    // minor 5's `output_allowed` is tag 6, the method's last field; below minor 5 it is an unknown field, refused
    // the way older minors refuse later fields (nv-stx6's minor-5 condition 2)
    fields_at_most(body, if minor >= MINOR_OUTPUT { 6 } else { 5 })?;
    CommittedRequest::decode(body).map_err(|_| ExtError::ProviderUnavailable)
}

/// Encodes an `object.committed` reply: `Ok` is [`COMMITTED_ACK`], `Err(reason)` [`COMMITTED_ERROR`].
pub fn encode_committed_reply(outcome: Result<(), &str>) -> Vec<u8> {
    let (outcome, reason) = match outcome {
        Ok(()) => (COMMITTED_ACK, String::new()),
        Err(r) => (COMMITTED_ERROR, BoundedReason::new(r).as_str().to_owned()),
    };
    CommittedReply {
        outcome,
        reason,
        output: None,
    }
    .encode_to_vec()
}

/// (Minor 5) Encodes an acknowledging `object.committed` reply carrying `output`. Only for a request with
/// [`CommittedRequest::output_allowed`].
pub fn encode_committed_output(output: &DerivedOutput) -> Vec<u8> {
    CommittedReply {
        outcome: COMMITTED_ACK,
        reason: String::new(),
        output: Some(OutputMessage {
            key: output.key.clone(),
            content_type: output.content_type.clone(),
            body: output.body.clone(),
        }),
    }
    .encode_to_vec()
}

/// Decodes an `object.committed` reply to a request for the object at `source_key`, sent with `output_allowed`:
/// `Ok(None)` is an ack, `Ok(Some)` an ack with a checked output ([`DerivedOutput::check`]). An author error is
/// `HookError`. A malformed body, an unknown outcome, an output with anything but an ack, an output the request did
/// not allow, or one out of bounds is `ProviderUnavailable`: a broken provider, from which nothing is published.
pub fn decode_committed_reply(
    body: &[u8],
    output_allowed: bool,
    source_key: &[u8],
) -> Result<Option<DerivedOutput>, ExtError> {
    let r = CommittedReply::decode(body).map_err(|_| ExtError::ProviderUnavailable)?;
    match (r.outcome, r.output) {
        (COMMITTED_ACK, None) => Ok(None),
        (COMMITTED_ACK, Some(o)) if output_allowed => {
            let out = DerivedOutput {
                key: o.key,
                content_type: o.content_type,
                body: o.body,
            };
            out.check(source_key)?;
            Ok(Some(out))
        }
        (COMMITTED_ERROR, None) => Err(ExtError::HookError),
        _ => Err(ExtError::ProviderUnavailable),
    }
}

/// `GateReply.outcome`: continue (no additional veto).
pub const OUTCOME_CONTINUE: u32 = 1;
/// `GateReply.outcome`: deny, with `reason`.
pub const OUTCOME_DENY: u32 = 2;
/// `GateReply.outcome`: restrict, with `reason` as the narrowing.
pub const OUTCOME_RESTRICT: u32 = 3;

/// One `x-amz-meta-*` pair.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MetadataEntry {
    /// The name without its prefix.
    #[prost(bytes = "vec", tag = "1")]
    pub name: Vec<u8>,
    /// The value.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// The `DISPATCH` body: the request's read-only metadata.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GateRequest {
    /// The client's `Content-Type`; empty when none.
    #[prost(bytes = "vec", tag = "1")]
    pub content_type: Vec<u8>,
    /// `x-amz-meta-*`, ascending by name.
    #[prost(message, repeated, tag = "2")]
    pub user_metadata: Vec<MetadataEntry>,
}

/// The `DISPATCH_RESULT` body.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GateReply {
    /// [`OUTCOME_CONTINUE`], [`OUTCOME_DENY`] or [`OUTCOME_RESTRICT`]; anything else fails closed.
    #[prost(uint32, tag = "1")]
    pub outcome: u32,
    /// The deny reason or the restriction, bounded by `MAX_REASON_BYTES`.
    #[prost(string, tag = "2")]
    pub reason: String,
    /// On deny only (WP-D2-02 slice 6): the declared code, [`crate::hooks::PLUGIN_CODE_UNDECLARED`], or empty for none.
    #[prost(string, tag = "3")]
    pub code: String,
}

/// Encodes the request body of `input`.
pub fn encode_request(input: MetadataView<'_>) -> Vec<u8> {
    GateRequest {
        content_type: input.content_type.to_vec(),
        user_metadata: input
            .user_metadata
            .iter()
            .map(|(n, v)| MetadataEntry {
                name: n.to_vec(),
                value: v.to_vec(),
            })
            .collect(),
    }
    .encode_to_vec()
}

/// Decodes a request body.
pub fn decode_request(body: &[u8]) -> Result<GateRequest, ExtError> {
    fields_at_most(body, 2)?;
    GateRequest::decode(body).map_err(|_| ExtError::ProviderUnavailable)
}

/// Encodes the reply body of `outcome`. The family carries `Continue`, `Deny` and `Restrict` only: `RequireProfile`
/// and `Indeterminate` have no outcome number, so they are `Err(ProviderUnavailable)`, which the provider answers as a
/// status and the host refuses on (fail closed, SEAM-16 INV-EXT-18).
pub fn encode_reply(outcome: &GateOutcome) -> Result<Vec<u8>, ExtError> {
    let (outcome, reason, code) = match outcome {
        GateOutcome::Continue => (OUTCOME_CONTINUE, String::new(), String::new()),
        GateOutcome::Deny { reason, code } => (
            OUTCOME_DENY,
            reason.as_str().to_owned(),
            code.as_ref()
                .map_or_else(String::new, |c| c.as_str().to_owned()),
        ),
        GateOutcome::Restrict { restriction } => (
            OUTCOME_RESTRICT,
            restriction.as_str().to_owned(),
            String::new(),
        ),
        GateOutcome::RequireProfile { .. } | GateOutcome::Indeterminate { .. } => {
            return Err(ExtError::ProviderUnavailable);
        }
    };
    Ok(GateReply {
        outcome,
        reason,
        code,
    }
    .encode_to_vec())
}

/// The code of a decoded deny: empty is none, a string with V12's syntax the declared code (the provider resolved it
/// against its package), anything else the undeclared marker (SEAM-20 INV-ERR-46). The gate stays deny either way.
fn reply_code(code: &str) -> Option<DenyCode> {
    if code.is_empty() {
        return None;
    }
    Some(PluginCode::new(code).map_or(DenyCode::Undeclared, DenyCode::Declared))
}

/// Decodes a reply body. A malformed body or an outcome this release does not know is `ProviderUnavailable`: the
/// provider broke its family contract, and the gate fails closed, never open (SEAM-16 INV-EXT-18).
pub fn decode_reply(body: &[u8]) -> Result<GateOutcome, ExtError> {
    let r = GateReply::decode(body).map_err(|_| ExtError::ProviderUnavailable)?;
    match r.outcome {
        OUTCOME_CONTINUE => Ok(GateOutcome::Continue),
        OUTCOME_DENY => Ok(GateOutcome::Deny {
            reason: BoundedReason::new(&r.reason),
            code: reply_code(&r.code),
        }),
        OUTCOME_RESTRICT => Ok(GateOutcome::Restrict {
            restriction: BoundedReason::new(&r.reason),
        }),
        _ => Err(ExtError::ProviderUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_round_trip_and_an_unknown_outcome_fails_closed() {
        let deny = |code| GateOutcome::Deny {
            reason: BoundedReason::new("dataset-id metadata is required"),
            code,
        };
        for o in [
            GateOutcome::Continue,
            deny(None),
            // WP-D2-02 slice 6: a declared code and the undeclared marker travel to the host unchanged
            deny(PluginCode::new("missing-dataset-id").map(DenyCode::Declared)),
            deny(Some(DenyCode::Undeclared)),
            GateOutcome::Restrict {
                restriction: BoundedReason::new("narrow"),
            },
        ] {
            assert_eq!(decode_reply(&encode_reply(&o).unwrap()), Ok(o));
        }
        // the marker is the registered name on the wire; a string without V12's syntax is read as the marker, and
        // the gate stays deny
        let wire = |code: &str| {
            GateReply {
                outcome: OUTCOME_DENY,
                reason: "r".to_owned(),
                code: code.to_owned(),
            }
            .encode_to_vec()
        };
        assert_eq!(
            GateReply::decode(
                encode_reply(&deny(Some(DenyCode::Undeclared)))
                    .unwrap()
                    .as_slice()
            )
            .unwrap()
            .code,
            "ERR_PLUGIN_CODE_UNDECLARED"
        );
        for odd in ["Bad Code", "x"] {
            assert!(
                matches!(
                    decode_reply(&wire(odd)),
                    Ok(GateOutcome::Deny {
                        code: Some(DenyCode::Undeclared),
                        ..
                    })
                ),
                "{odd:?}"
            );
        }
        // DENY: an outcome the family cannot carry is never encoded as a pass
        for o in [
            GateOutcome::RequireProfile {
                profile: BoundedReason::new("p"),
            },
            GateOutcome::Indeterminate {
                reason: BoundedReason::new("?"),
            },
        ] {
            assert_eq!(encode_reply(&o), Err(ExtError::ProviderUnavailable));
        }
        // DENY: outcome 0 (an empty body) and an unknown outcome are never a pass
        assert_eq!(decode_reply(&[]), Err(ExtError::ProviderUnavailable));
        let unknown = GateReply {
            outcome: 9,
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(decode_reply(&unknown), Err(ExtError::ProviderUnavailable));
        assert_eq!(decode_reply(&[0xFF]), Err(ExtError::ProviderUnavailable));
    }

    #[test]
    fn pre_publish_round_trips_and_every_non_answer_fails_closed() {
        let md: &[(&[u8], &[u8])] = &[(b"dataset-id", b"ds-42")];
        let body = encode_candidate(CandidateView {
            bucket: b"bk_x",
            key: b"k/1",
            size: 65_536,
            content_type: b"text/csv",
            user_metadata: md,
        });
        let r = decode_candidate(&body).unwrap();
        assert_eq!(
            (r.bucket.as_slice(), r.key.as_slice(), r.size),
            (&b"bk_x"[..], &b"k/1"[..], 65_536)
        );
        assert_eq!(r.user_metadata[0].value, b"ds-42");
        for o in [
            PrePublishOutcome::Publish {
                metadata: vec![(b"schema-version".to_vec(), b"3".to_vec())],
            },
            PrePublishOutcome::Publish { metadata: vec![] },
            PrePublishOutcome::Deny {
                reason: BoundedReason::new("no"),
            },
            PrePublishOutcome::Indeterminate {
                reason: BoundedReason::new("?"),
            },
        ] {
            assert_eq!(
                decode_prepublish_reply(&encode_prepublish_reply(Ok(&o))),
                Ok(o)
            );
        }
        // DENY: an author error is HookError; an empty body, an unknown outcome, garbage and a proposal riding on a
        // deny are all ProviderUnavailable, never a publish
        assert_eq!(
            decode_prepublish_reply(&encode_prepublish_reply(Err("boom"))),
            Err(ExtError::HookError)
        );
        assert_eq!(
            decode_prepublish_reply(&[]),
            Err(ExtError::ProviderUnavailable)
        );
        assert_eq!(
            decode_prepublish_reply(&[0xFF]),
            Err(ExtError::ProviderUnavailable)
        );
        let smuggled = PrePublishReply {
            outcome: PREPUBLISH_DENY,
            reason: String::new(),
            metadata: vec![MetadataEntry {
                name: b"k".to_vec(),
                value: b"v".to_vec(),
            }],
        }
        .encode_to_vec();
        assert_eq!(
            decode_prepublish_reply(&smuggled),
            Err(ExtError::ProviderUnavailable)
        );
        let unknown = PrePublishReply {
            outcome: 9,
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(
            decode_prepublish_reply(&unknown),
            Err(ExtError::ProviderUnavailable)
        );
    }

    #[test]
    fn committed_round_trips_and_only_ack_is_ok() {
        let md: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-7")];
        let body = encode_committed(
            CommittedView {
                bucket: b"b1",
                key: b"k/1",
                size: 65536,
                content_type: b"text/csv",
                user_metadata: &md,
            },
            false,
        );
        let r = decode_committed(&body, MINOR).unwrap();
        assert_eq!(
            (r.bucket.as_slice(), r.key.as_slice(), r.size),
            (&b"b1"[..], &b"k/1"[..], 65536)
        );
        assert_eq!(r.user_metadata.len(), 1);
        assert!(!r.output_allowed);
        // ALLOW: an ack is Ok
        assert_eq!(
            decode_committed_reply(&encode_committed_reply(Ok(())), false, b"k/1"),
            Ok(None)
        );
        // DENY: an author error, an empty body (outcome 0) and an unknown outcome are never Ok
        assert_eq!(
            decode_committed_reply(&encode_committed_reply(Err("bad")), false, b"k/1"),
            Err(ExtError::HookError)
        );
        assert_eq!(
            decode_committed_reply(&[], false, b"k/1"),
            Err(ExtError::ProviderUnavailable)
        );
        let unknown = CommittedReply {
            outcome: 7,
            reason: String::new(),
            output: None,
        }
        .encode_to_vec();
        assert_eq!(
            decode_committed_reply(&unknown, false, b"k/1"),
            Err(ExtError::ProviderUnavailable)
        );
    }

    /// nv-stx6's minor-5 condition 2. ALLOW: tag 6 (`output_allowed`) decodes at minor 5. DENY: at minor 4 it is an
    /// unknown field, refused the way older minors refuse later fields. PRESERVE: a body without tag 6 decodes at both.
    #[test]
    fn tag_6_is_refused_below_minor_5_and_accepted_at_it() {
        let md: [(&[u8], &[u8]); 0] = [];
        let view = CommittedView {
            bucket: b"b1",
            key: b"k/1",
            size: 1,
            content_type: b"",
            user_metadata: &md,
        };
        let with = encode_committed(view, true);
        assert!(
            decode_committed(&with, MINOR_OUTPUT)
                .unwrap()
                .output_allowed
        );
        assert_eq!(
            decode_committed(&with, MINOR_OUTPUT - 1),
            Err(ExtError::ProviderUnavailable)
        );
        let view = CommittedView {
            bucket: b"b1",
            key: b"k/1",
            size: 1,
            content_type: b"",
            user_metadata: &md,
        };
        let without = encode_committed(view, false);
        assert!(decode_committed(&without, MINOR_OUTPUT - 1).is_ok());
        assert!(decode_committed(&without, MINOR_OUTPUT).is_ok());
    }

    /// Minor 5 (WP-D2-05 slice 1, nv-stx6's conditions 1-3). ALLOW: an ack with an output, on a request that allowed
    /// it, decodes to the checked output. DENY: the same output on a request that did not allow it (a minor-1 channel),
    /// an output beside an author error, and an output out of bounds are each a broken provider, never an ack.
    #[test]
    fn an_output_decodes_only_with_an_ack_on_a_request_that_allowed_it() {
        let md: [(&[u8], &[u8]); 0] = [];
        let view = CommittedView {
            bucket: b"b1",
            key: b"k/1",
            size: 1,
            content_type: b"",
            user_metadata: &md,
        };
        assert!(
            decode_committed(&encode_committed(view, true), MINOR_OUTPUT)
                .unwrap()
                .output_allowed
        );
        let out = DerivedOutput {
            key: b".nvstx-derived/k/1.txt".to_vec(),
            content_type: b"text/plain".to_vec(),
            body: b"derived".to_vec(),
        };
        let reply = encode_committed_output(&out);
        assert_eq!(
            decode_committed_reply(&reply, true, b"k/1"),
            Ok(Some(out.clone()))
        );
        assert_eq!(
            decode_committed_reply(&reply, false, b"k/1"),
            Err(ExtError::ProviderUnavailable),
            "an output the request did not allow"
        );
        let beside_error = CommittedReply {
            outcome: COMMITTED_ERROR,
            reason: "bad".into(),
            output: Some(OutputMessage {
                key: out.key.clone(),
                content_type: Vec::new(),
                body: Vec::new(),
            }),
        }
        .encode_to_vec();
        assert_eq!(
            decode_committed_reply(&beside_error, true, b"k/1"),
            Err(ExtError::ProviderUnavailable)
        );
        let outside = DerivedOutput {
            key: b"k/2".to_vec(),
            ..out
        };
        assert_eq!(
            decode_committed_reply(&encode_committed_output(&outside), true, b"k/1"),
            Err(ExtError::ProviderUnavailable),
            "outside the generated prefix"
        );
    }

    #[test]
    fn a_request_carries_the_metadata_in_order() {
        let md: [(&[u8], &[u8]); 2] = [(b"a", b"1"), (b"dataset-id", b"ds-1")];
        let body = encode_request(MetadataView {
            content_type: b"text/csv",
            user_metadata: &md,
        });
        let r = decode_request(&body).unwrap();
        assert_eq!(r.content_type, b"text/csv");
        let got: Vec<(&[u8], &[u8])> = r
            .user_metadata
            .iter()
            .map(|e| (e.name.as_slice(), e.value.as_slice()))
            .collect();
        assert_eq!(got, md.to_vec());
    }

    fn window(bytes: &[u8]) -> WindowView<'_> {
        WindowView {
            bucket: b"bk_x",
            key: b"k/1",
            size: 1 << 20,
            content_type: b"text/csv",
            user_metadata: &[],
            offset: 0,
            eos: false,
            bytes,
            sha256: [0x11; 32],
        }
    }

    /// ALLOW: one window at the bound round-trips with its length, digest and place (SEAM-16 §3.19.5, minor 3).
    #[test]
    fn an_inspect_window_round_trips_up_to_the_bound() {
        let bytes = vec![0xAB; INSPECT_WINDOW_MAX];
        let r = decode_inspect(&encode_inspect(window(&bytes)).unwrap()).unwrap();
        assert_eq!((r.offset, r.eos, r.size), (0, false, 1 << 20));
        assert_eq!(r.len as usize, INSPECT_WINDOW_MAX);
        assert_eq!(r.window, bytes);
        assert_eq!(r.window_sha256, vec![0x11; 32]);
    }

    /// DENY (nv-stx6's conditions 1 and 2): a window over the bound is refused on both sides, never truncated; a length
    /// or digest that is not the window's is refused; and every other method of the family refuses a body that carries
    /// a window, so window bytes ride only `put.inspect`.
    #[test]
    fn an_oversize_or_inconsistent_window_and_a_window_on_another_method_are_refused() {
        let over = vec![0; INSPECT_WINDOW_MAX + 1];
        assert_eq!(encode_inspect(window(&over)), Err(ExtError::HookError));
        let forged = InspectRequest {
            len: over.len() as u32,
            window_sha256: vec![0; 32],
            window: over,
            ..InspectRequest::default()
        };
        assert_eq!(
            decode_inspect(&forged.encode_to_vec()),
            Err(ExtError::ProviderUnavailable)
        );
        let good = InspectRequest {
            len: 3,
            window_sha256: vec![0; 32],
            window: b"abc".to_vec(),
            ..InspectRequest::default()
        };
        assert!(decode_inspect(&good.encode_to_vec()).is_ok());
        for bad in [
            InspectRequest {
                len: 4,
                ..good.clone()
            },
            InspectRequest {
                window_sha256: vec![0; 31],
                ..good.clone()
            },
        ] {
            assert_eq!(
                decode_inspect(&bad.encode_to_vec()),
                Err(ExtError::ProviderUnavailable)
            );
        }
        // a window on put.admit, object.pre-publish or object.committed is refused, never skipped
        let body = encode_inspect(window(b"abc")).unwrap();
        assert_eq!(decode_request(&body), Err(ExtError::ProviderUnavailable));
        assert_eq!(decode_candidate(&body), Err(ExtError::ProviderUnavailable));
        assert_eq!(
            decode_committed(&body, MINOR),
            Err(ExtError::ProviderUnavailable)
        );
        // PRESERVE: their own bodies still decode, and a truncated body is refused
        let md: [(&[u8], &[u8]); 1] = [(b"a", b"1")];
        let own = encode_candidate(CandidateView {
            bucket: b"bk_x",
            key: b"k",
            size: 3,
            content_type: b"",
            user_metadata: &md,
        });
        assert!(decode_candidate(&own).is_ok());
        assert!(decode_committed(&own, MINOR).is_ok());
        assert_eq!(
            decode_candidate(&own[..own.len() - 1]),
            Err(ExtError::ProviderUnavailable)
        );
    }

    /// ALLOW: a part request round-trips; DENY: a part number outside 1..=10000 and a body carrying a window field
    /// are refused, never read as a part.
    #[test]
    fn a_part_request_round_trips_and_a_bad_number_or_a_window_is_refused() {
        let view = |part_number| PartView {
            bucket: b"bk_x",
            key: b"k/1",
            upload_id: b"up_1",
            part_number,
            size: 5 << 20,
        };
        let r = decode_part(&encode_part(view(7))).unwrap();
        assert_eq!(
            (r.upload_id.as_slice(), r.part_number, r.size),
            (&b"up_1"[..], 7, 5 << 20)
        );
        for n in [0u16, 10_001] {
            assert_eq!(
                decode_part(&encode_part(view(n))),
                Err(ExtError::ProviderUnavailable)
            );
        }
        let inspect = InspectRequest {
            len: 3,
            window_sha256: vec![0; 32],
            window: b"abc".to_vec(),
            ..InspectRequest::default()
        };
        assert_eq!(
            decode_part(&inspect.encode_to_vec()),
            Err(ExtError::ProviderUnavailable)
        );
    }
}
