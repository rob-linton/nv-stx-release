//! SEAM-03 §3.6 (P9 9b-1): the administrative ClusterBootstrap `0x2B` body v1 (`schema_id` 0x0324, a pilot allocation
//! in MD's `0x03xx` range), the hand-written prost mirror of `schemas/records/md/cluster-bootstrap.v1.proto`.
//!
//! The cluster's first-tenant bootstrap latch: one system-scope row (`01 20 00 2B`), written once by storage's T1 and
//! never mutated. It records the signed statement's payload digest, the tenant and namespace IDs drawn for it, and the
//! CommitId of the transaction that wrote it, which makes the row its own reconcile marker (nv-stx5's SEAM-03 ruling,
//! Q2). Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire
//! decode, the canonical re-encode check (R4), then [`Body::check`]; every refusal is `MD_VALUE_MALFORMED`.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the ClusterBootstrap body (pilot allocation; 0x0323 is JobIdempotencyEntry's after nv-stx's
/// renumbering of the 0x0321 duplicate, nv-stx5 10 Nov 2026).
pub const CLUSTER_BOOTSTRAP_SCHEMA_ID: u16 = 0x0324;
/// `schema_version` of the ClusterBootstrap body.
pub const CLUSTER_BOOTSTRAP_SCHEMA_VERSION: u16 = 1;

/// ClusterBootstrap body, administrative family `0x2B`, system scope, tuple none.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ClusterBootstrap {
    /// SHA-256 of the signed statement's payload, 32 B.
    #[prost(bytes = "vec", tag = "1")]
    pub statement_digest: Vec<u8>,
    /// The first TenantId, 16 B.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// Its first NamespaceId, 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub namespace_id: Vec<u8>,
    /// The CommitId of the writing transaction, 16 B.
    #[prost(bytes = "vec", tag = "4")]
    pub commit_id: Vec<u8>,
}

impl Body for ClusterBootstrap {
    const SCHEMA_ID: u16 = CLUSTER_BOOTSTRAP_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.statement_digest.len() != 32 || self.statement_digest.iter().all(|b| *b == 0) {
            return Err(bad("latch statement_digest is not 32 non-zero bytes"));
        }
        id(
            &self.tenant_id,
            "latch tenant_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.namespace_id,
            "latch namespace_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.commit_id,
            "latch commit_id is not a 16-byte non-zero id",
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn latch() -> ClusterBootstrap {
        ClusterBootstrap {
            statement_digest: vec![0xD5; 32],
            tenant_id: vec![0x01; 16],
            namespace_id: vec![0x02; 16],
            commit_id: vec![0xC0; 16],
        }
    }

    #[test]
    fn a_latch_round_trips() {
        let bytes = encode_body(&latch()).unwrap();
        assert_eq!(decode_body::<ClusterBootstrap>(&bytes).unwrap(), latch());
    }

    #[test]
    fn a_malformed_latch_is_refused() {
        let mut short = latch();
        short.statement_digest.pop();
        assert!(encode_body(&short).is_err());
        let mut zero = latch();
        zero.statement_digest = vec![0; 32];
        assert!(encode_body(&zero).is_err());
        for f in [
            |l: &mut ClusterBootstrap| l.tenant_id.clear(),
            |l: &mut ClusterBootstrap| l.namespace_id = vec![0; 16],
            |l: &mut ClusterBootstrap| l.commit_id = vec![1; 15],
        ] {
            let mut l = latch();
            f(&mut l);
            assert!(encode_body(&l).is_err());
        }
        // R4: an unknown field (5, varint 1) appended to a valid body is refused, never stripped
        let mut extra = encode_body(&latch()).unwrap();
        extra.extend_from_slice(&[0x28, 0x01]);
        assert!(decode_body::<ClusterBootstrap>(&extra).is_err());
    }
}
