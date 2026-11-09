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
//! Minor 2 (WP-D2-05 slice 1) lets the acknowledging reply carry one derived output ([`CommittedReply::output`]),
//! which storage publishes through its `PublicationSink`. Only a request with [`CommittedRequest::output_allowed`]
//! (a channel at minor 2 or above on both sides) may be answered with one.

use prost::Message as _;

use crate::dispatch::MetadataView;
use crate::errors::ExtError;
use crate::hooks::{BoundedReason, GateOutcome};
use crate::publication::DerivedOutput;

/// The family ID.
pub const FAMILY: &str = "nv-stx.dev-gate.v1";
/// Its major version.
pub const MAJOR: u32 = 1;
/// Its minor version (1: the `object.committed` method; 2: a committed reply may carry one derived output).
pub const MINOR: u32 = 2;
/// The first minor whose committed reply may carry an output.
pub const MINOR_OUTPUT: u32 = 2;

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
    /// (Minor 2) Set only when the channel's minor is at least [`MINOR_OUTPUT`]; a provider answers
    /// [`CommittedReply::output`] only to a request with it set (nv-stx6, 9 November 2026: a minor-1 host would drop
    /// the output silently).
    #[prost(bool, tag = "6")]
    pub output_allowed: bool,
}

/// (Minor 2) One derived output on the wire; [`crate::publication::DerivedOutput`] once decoded and checked.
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
    /// (Minor 2) One derived output: only with [`COMMITTED_ACK`], and only in reply to a request with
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

/// Decodes an `object.committed` request body.
pub fn decode_committed(body: &[u8]) -> Result<CommittedRequest, ExtError> {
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

/// (Minor 2) Encodes an acknowledging `object.committed` reply carrying `output`. Only for a request with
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
    GateRequest::decode(body).map_err(|_| ExtError::ProviderUnavailable)
}

/// Encodes the reply body of `outcome`. The family carries `Continue`, `Deny` and `Restrict` only: `RequireProfile`
/// and `Indeterminate` have no outcome number, so they are `Err(ProviderUnavailable)`, which the provider answers as a
/// status and the host refuses on (fail closed, SEAM-16 INV-EXT-18).
pub fn encode_reply(outcome: &GateOutcome) -> Result<Vec<u8>, ExtError> {
    let (outcome, reason) = match outcome {
        GateOutcome::Continue => (OUTCOME_CONTINUE, String::new()),
        GateOutcome::Deny { reason } => (OUTCOME_DENY, reason.as_str().to_owned()),
        GateOutcome::Restrict { restriction } => {
            (OUTCOME_RESTRICT, restriction.as_str().to_owned())
        }
        GateOutcome::RequireProfile { .. } | GateOutcome::Indeterminate { .. } => {
            return Err(ExtError::ProviderUnavailable);
        }
    };
    Ok(GateReply { outcome, reason }.encode_to_vec())
}

/// Decodes a reply body. A malformed body or an outcome this release does not know is `ProviderUnavailable`: the
/// provider broke its family contract, and the gate fails closed, never open (SEAM-16 INV-EXT-18).
pub fn decode_reply(body: &[u8]) -> Result<GateOutcome, ExtError> {
    let r = GateReply::decode(body).map_err(|_| ExtError::ProviderUnavailable)?;
    match r.outcome {
        OUTCOME_CONTINUE => Ok(GateOutcome::Continue),
        OUTCOME_DENY => Ok(GateOutcome::Deny {
            reason: BoundedReason::new(&r.reason),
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
        for o in [
            GateOutcome::Continue,
            GateOutcome::Deny {
                reason: BoundedReason::new("dataset-id metadata is required"),
            },
            GateOutcome::Restrict {
                restriction: BoundedReason::new("narrow"),
            },
        ] {
            assert_eq!(decode_reply(&encode_reply(&o).unwrap()), Ok(o));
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
            reason: String::new(),
        }
        .encode_to_vec();
        assert_eq!(decode_reply(&unknown), Err(ExtError::ProviderUnavailable));
        assert_eq!(decode_reply(&[0xFF]), Err(ExtError::ProviderUnavailable));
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
        let r = decode_committed(&body).unwrap();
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

    /// Minor 2 (WP-D2-05 slice 1, nv-stx6's conditions 1-3). ALLOW: an ack with an output, on a request that allowed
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
            decode_committed(&encode_committed(view, true))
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
}
