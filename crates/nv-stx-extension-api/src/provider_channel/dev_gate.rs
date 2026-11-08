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

use prost::Message as _;

use crate::dispatch::{CandidateView, MetadataView, PrePublishOutcome};
use crate::errors::ExtError;
use crate::hooks::{BoundedReason, GateOutcome};

/// The family ID.
pub const FAMILY: &str = "nv-stx.dev-gate.v1";
/// Its major version.
pub const MAJOR: u32 = 1;
/// Its minor version (1: the `object.committed` method; 2: the `object.pre-publish` method).
pub const MINOR: u32 = 2;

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
    CandidateRequest::decode(body).map_err(|_| ExtError::ProviderUnavailable)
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
}

/// Encodes the `object.committed` request body of `input`.
pub fn encode_committed(input: CommittedView<'_>) -> Vec<u8> {
    CommittedRequest {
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
    CommittedReply { outcome, reason }.encode_to_vec()
}

/// Decodes an `object.committed` reply: `Ok` only for [`COMMITTED_ACK`]. An author error is `HookError`; a malformed
/// body or an unknown outcome is `ProviderUnavailable`.
pub fn decode_committed_reply(body: &[u8]) -> Result<(), ExtError> {
    let r = CommittedReply::decode(body).map_err(|_| ExtError::ProviderUnavailable)?;
    match r.outcome {
        COMMITTED_ACK => Ok(()),
        COMMITTED_ERROR => Err(ExtError::HookError),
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
        let body = encode_committed(CommittedView {
            bucket: b"b1",
            key: b"k/1",
            size: 65536,
            content_type: b"text/csv",
            user_metadata: &md,
        });
        let r = decode_committed(&body).unwrap();
        assert_eq!(
            (r.bucket.as_slice(), r.key.as_slice(), r.size),
            (&b"b1"[..], &b"k/1"[..], 65536)
        );
        assert_eq!(r.user_metadata.len(), 1);
        // ALLOW: an ack is Ok
        assert_eq!(
            decode_committed_reply(&encode_committed_reply(Ok(()))),
            Ok(())
        );
        // DENY: an author error, an empty body (outcome 0) and an unknown outcome are never Ok
        assert_eq!(
            decode_committed_reply(&encode_committed_reply(Err("bad"))),
            Err(ExtError::HookError)
        );
        assert_eq!(
            decode_committed_reply(&[]),
            Err(ExtError::ProviderUnavailable)
        );
        let unknown = CommittedReply {
            outcome: 7,
            reason: String::new(),
        }
        .encode_to_vec();
        assert_eq!(
            decode_committed_reply(&unknown),
            Err(ExtError::ProviderUnavailable)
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
