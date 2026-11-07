//! The development gate family `nv-stx.dev-gate.v1` (WP-D1-07 slice 2): one metadata gate carried over `nvpv/1`
//! from a bed's nv-stx-storage to `nv-stx-plugin dev --serve`, which runs the author's worker under the local
//! development launch. Bodies are `schemas/rpc/ext-provider/v1/dev-gate.proto`; the `DISPATCH` method is the hook's
//! §3.9 code (`put.admit` = its `HookId::code`).
//!
//! Development only: the family is bound only by storage's bed feature `dev-gate`, which no default, generic or
//! release graph enables, and nothing it answers is isolation, integration or card evidence.

use prost::Message as _;

use crate::dispatch::MetadataView;
use crate::errors::ExtError;
use crate::hooks::{BoundedReason, GateOutcome};

/// The family ID.
pub const FAMILY: &str = "nv-stx.dev-gate.v1";
/// Its major version.
pub const MAJOR: u32 = 1;
/// Its minor version.
pub const MINOR: u32 = 0;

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
