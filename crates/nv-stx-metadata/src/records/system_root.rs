//! SEAM-03 §3.6 (S4.2-D; the XO's and nv-stx7's SEAM-14 rulings of 18 November 2026, with the SEAM-03 owner's
//! approval): the administrative SystemRoot `0x2D` body v1 (`schema_id` 0x0347, a pilot allocation in MD's `0x03xx`
//! range: 0x0341-0x0346 are taken on main or claimed by open lanes), the hand-written prost mirror of
//! `schemas/records/md/system-root.v1.proto`.
//!
//! The cluster's one system-home root: one system-scope row (`01 20 00 2D`), written once, insert-if-absent, by CP-019's
//! `first_tenant::write_system_root` under the system-scope `ClusterBootstrap` scope, in the same transaction as the
//! root's system-home Principal `0x04`, its PrincipalByLoginName `0x05` and its own LocalCredential `0x25`, and never
//! mutated or deleted. It names the principal and credential that transaction wrote, the bootstrap statement it was
//! written for, and the CommitId of the writing transaction (self-marked). Decoding and encoding use
//! [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode, the canonical re-encode check
//! (R4), then [`Body::check`]; every refusal is `MD_VALUE_MALFORMED`.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the SystemRoot body (pilot allocation; 0x0346 is claimed by lane nv-stx, 18 November 2026).
pub const SYSTEM_ROOT_SCHEMA_ID: u16 = 0x0347;
/// `schema_version` of the SystemRoot body.
pub const SYSTEM_ROOT_SCHEMA_VERSION: u16 = 1;

/// SystemRoot body, administrative family `0x2D`, system scope, tuple none.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SystemRoot {
    /// The system root's PrincipalId (SEAM-02 `pi`), 16 B: its system-home Principal `0x04`.
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    /// Its own LocalCredential `0x25`'s CredentialId, 16 B (never the tenant root's).
    #[prost(bytes = "vec", tag = "2")]
    pub credential_id: Vec<u8>,
    /// The bootstrap statement's payload digest (the ClusterBootstrap `0x2B` latch's), 32 B.
    #[prost(bytes = "vec", tag = "3")]
    pub statement_digest: Vec<u8>,
    /// The CommitId of the writing transaction, 16 B.
    #[prost(bytes = "vec", tag = "4")]
    pub commit_id: Vec<u8>,
}

impl Body for SystemRoot {
    const SCHEMA_ID: u16 = SYSTEM_ROOT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.principal_id,
            "system root principal_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.credential_id,
            "system root credential_id is not a 16-byte non-zero id",
        )?;
        if self.statement_digest.len() != 32 || self.statement_digest.iter().all(|b| *b == 0) {
            return Err(bad("system root statement_digest is not 32 non-zero bytes"));
        }
        id(
            &self.commit_id,
            "system root commit_id is not a 16-byte non-zero id",
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn root() -> SystemRoot {
        SystemRoot {
            principal_id: vec![0x5A; 16],
            credential_id: vec![0x25; 16],
            statement_digest: vec![0xD5; 32],
            commit_id: vec![0xC0; 16],
        }
    }

    #[test]
    fn a_root_round_trips() {
        let bytes = encode_body(&root()).unwrap();
        assert_eq!(decode_body::<SystemRoot>(&bytes).unwrap(), root());
    }

    #[test]
    fn a_malformed_root_is_refused() {
        for f in [
            |m: &mut SystemRoot| m.principal_id.clear(),
            |m: &mut SystemRoot| m.principal_id = vec![0; 16],
            |m: &mut SystemRoot| m.credential_id = vec![1; 15],
            |m: &mut SystemRoot| m.credential_id = vec![0; 16],
            |m: &mut SystemRoot| m.statement_digest = vec![1; 31],
            |m: &mut SystemRoot| m.statement_digest.clear(),
            |m: &mut SystemRoot| m.statement_digest = vec![0; 32],
            |m: &mut SystemRoot| m.commit_id = vec![0; 16],
        ] {
            let mut m = root();
            f(&mut m);
            assert!(encode_body(&m).is_err());
        }
        // R4: an unknown field (5, varint 1) appended to a valid body is refused, never stripped
        let mut extra = encode_body(&root()).unwrap();
        extra.extend_from_slice(&[0x28, 0x01]);
        assert!(decode_body::<SystemRoot>(&extra).is_err());
    }
}
