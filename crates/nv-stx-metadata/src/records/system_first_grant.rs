//! SEAM-03 §3.6 (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026, item 2, with the SEAM-03 owner's
//! approval): the administrative SystemFirstGrant `0x2C` body v1 (`schema_id` 0x0345, a pilot allocation in MD's
//! `0x03xx` range: 0x0341-0x0344 are taken on open branches), the hand-written prost mirror of
//! `schemas/records/md/system-first-grant.v1.proto`.
//!
//! The system root's single-use first-grant marker: one system-scope row (`01 20 00 2C`), written once,
//! insert-if-absent, by CP-019 in the same transaction as the first System `system.super-admin` RoleBinding `0x06`
//! (`system_role_binding::create_system_super_admin`), and never mutated or deleted. While it exists the root's
//! first-grant gate stays shut, even if every super-admin binding is later revoked or expires. It records the binding
//! the first grant wrote, its subject and granter, and the CommitId of the transaction that wrote it (the transaction is
//! self-marked). Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire
//! decode, the canonical re-encode check (R4), then [`Body::check`]; every refusal is `MD_VALUE_MALFORMED`.

use super::publication::{Body, id};
use crate::error::MdCodecError;

/// `schema_id` of the SystemFirstGrant body (pilot allocation; 0x0341-0x0344 are on open branches, 18 November 2026).
pub const SYSTEM_FIRST_GRANT_SCHEMA_ID: u16 = 0x0345;
/// `schema_version` of the SystemFirstGrant body.
pub const SYSTEM_FIRST_GRANT_SCHEMA_VERSION: u16 = 1;

/// SystemFirstGrant body, administrative family `0x2C`, system scope, tuple none.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SystemFirstGrant {
    /// The first System `system.super-admin` RoleBinding's ID (SEAM-02 `rb`), 16 B.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// The system-home principal it bound, 16 B.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    /// The system root that granted it, 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub granted_by: Vec<u8>,
    /// The CommitId of the writing transaction, 16 B.
    #[prost(bytes = "vec", tag = "4")]
    pub commit_id: Vec<u8>,
}

impl Body for SystemFirstGrant {
    const SCHEMA_ID: u16 = SYSTEM_FIRST_GRANT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.binding_id,
            "first grant binding_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.principal_id,
            "first grant principal_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.granted_by,
            "first grant granted_by is not a 16-byte non-zero id",
        )?;
        id(
            &self.commit_id,
            "first grant commit_id is not a 16-byte non-zero id",
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn marker() -> SystemFirstGrant {
        SystemFirstGrant {
            binding_id: vec![0xB1; 16],
            principal_id: vec![0x5A; 16],
            granted_by: vec![0x70; 16],
            commit_id: vec![0xC0; 16],
        }
    }

    #[test]
    fn a_marker_round_trips() {
        let bytes = encode_body(&marker()).unwrap();
        assert_eq!(decode_body::<SystemFirstGrant>(&bytes).unwrap(), marker());
    }

    #[test]
    fn a_malformed_marker_is_refused() {
        for f in [
            |m: &mut SystemFirstGrant| m.binding_id.clear(),
            |m: &mut SystemFirstGrant| m.principal_id = vec![0; 16],
            |m: &mut SystemFirstGrant| m.granted_by = vec![1; 15],
            |m: &mut SystemFirstGrant| m.commit_id = vec![0; 16],
        ] {
            let mut m = marker();
            f(&mut m);
            assert!(encode_body(&m).is_err());
        }
        // R4: an unknown field (5, varint 1) appended to a valid body is refused, never stripped
        let mut extra = encode_body(&marker()).unwrap();
        extra.extend_from_slice(&[0x28, 0x01]);
        assert!(decode_body::<SystemFirstGrant>(&extra).is_err());
    }
}
