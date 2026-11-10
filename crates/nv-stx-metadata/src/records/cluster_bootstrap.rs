//! SEAM-03 §3.6 (P9 9b-1; R-CRED v2): the administrative ClusterBootstrap `0x2B` body (`schema_id` 0x0324, a pilot
//! allocation in MD's `0x03xx` range), the hand-written prost mirror of `schemas/records/md/cluster-bootstrap.v1.proto`.
//!
//! The cluster's first-tenant bootstrap latch: one system-scope row (`01 20 00 2B`), written once by storage's T1 and
//! never mutated. It records the signed statement's payload digest, the tenant and namespace IDs drawn for it, and the
//! CommitId of the transaction that wrote it, which makes the row its own reconcile marker (nv-stx5's SEAM-03 ruling,
//! Q2). Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire
//! decode, the canonical re-encode check (R4), then [`Body::check`]; every refusal is `MD_VALUE_MALFORMED`.
//!
//! **v2 (R-CRED; nv-stx5's and nv-stx's SEAM-03 rulings of 10 November 2026, points 1 and 2).** The latch also records
//! the first owner minted in its own transaction: fields 5 `principal_id`, 6 `credential_id`, 7 `access_key_id` and 8
//! `owner_secret_sealed` (the owner's S3 secret HPKE-sealed to the statement's key 11, exactly
//! [`OWNER_SECRET_SEALED_LEN`] bytes; never plaintext). The version is the value header's `schema_version`, never the
//! fields present: a v1 body has none of 5-8, a v2 body all four ([`ClusterBootstrap::check_version`]). Every latch
//! written now is v2; a v1 latch from P9 9b-1 still decodes and resumes with no owner. `Debug` shows field 8 by its
//! length only.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the ClusterBootstrap body (pilot allocation; 0x0323 is JobIdempotencyEntry's after nv-stx's
/// renumbering of the 0x0321 duplicate, nv-stx5 10 Nov 2026).
pub const CLUSTER_BOOTSTRAP_SCHEMA_ID: u16 = 0x0324;
/// `schema_version` of the ClusterBootstrap body every writer uses (v2: the owner fields).
pub const CLUSTER_BOOTSTRAP_SCHEMA_VERSION: u16 = 2;
/// The P9 9b-1 body version, still decoded: no owner fields.
pub const CLUSTER_BOOTSTRAP_SCHEMA_VERSION_V1: u16 = 1;
/// The exact length of `owner_secret_sealed`: HPKE `enc` (65) ‖ ciphertext (30) ‖ tag (16) (nv-stx-identity
/// `first_owner::SEALED_OWNER_LEN`).
pub const OWNER_SECRET_SEALED_LEN: usize = 111;

/// ClusterBootstrap body, administrative family `0x2B`, system scope, tuple none.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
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
    /// (v2) The owner's PrincipalId, 16 B.
    #[prost(bytes = "vec", tag = "5")]
    pub principal_id: Vec<u8>,
    /// (v2) The owner's CredentialId, 16 B.
    #[prost(bytes = "vec", tag = "6")]
    pub credential_id: Vec<u8>,
    /// (v2) The owner credential's access key ID (`NX` and 18 base32 characters; not secret).
    #[prost(string, tag = "7")]
    pub access_key_id: String,
    /// (v2) The owner's secret sealed to the statement's `owner_recipient`, [`OWNER_SECRET_SEALED_LEN`] bytes.
    #[prost(bytes = "vec", tag = "8")]
    pub owner_secret_sealed: Vec<u8>,
}

impl core::fmt::Debug for ClusterBootstrap {
    // SEAM-14 INV-AUZ-42: the sealed owner secret is shown by its length only (nv-stx, point 1)
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterBootstrap")
            .field("statement_digest", &self.statement_digest)
            .field("tenant_id", &self.tenant_id)
            .field("namespace_id", &self.namespace_id)
            .field("commit_id", &self.commit_id)
            .field("principal_id", &self.principal_id)
            .field("credential_id", &self.credential_id)
            .field("access_key_id", &self.access_key_id)
            .field("owner_secret_sealed_len", &self.owner_secret_sealed.len())
            .finish()
    }
}

impl ClusterBootstrap {
    /// Whether none of the v2 owner fields is set (a v1 body).
    pub fn owner_absent(&self) -> bool {
        self.principal_id.is_empty()
            && self.credential_id.is_empty()
            && self.access_key_id.is_empty()
            && self.owner_secret_sealed.is_empty()
    }

    /// The version rule (nv-stx5 and nv-stx, point 1): `schema_version` 1 has none of fields 5-8, 2 has all four (each
    /// well formed by [`Body::check`]); any other version is refused.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a v1 body with an owner field, a v2 body without all four, or another version.
    pub fn check_version(&self, schema_version: u16) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-39: the header's version decides the shape, never the fields present
        match schema_version {
            CLUSTER_BOOTSTRAP_SCHEMA_VERSION_V1 if self.owner_absent() => Ok(()),
            CLUSTER_BOOTSTRAP_SCHEMA_VERSION_V1 => Err(bad("a v1 latch carries an owner field")),
            CLUSTER_BOOTSTRAP_SCHEMA_VERSION if !self.owner_absent() => Ok(()),
            CLUSTER_BOOTSTRAP_SCHEMA_VERSION => Err(bad("a v2 latch lacks its owner fields")),
            _ => Err(bad("unknown latch schema_version")),
        }
    }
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
        )?;
        if self.owner_absent() {
            return Ok(());
        }
        // (v2) all four owner fields, each well formed; a partial owner is refused whatever the version says
        id(
            &self.principal_id,
            "latch principal_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.credential_id,
            "latch credential_id is not a 16-byte non-zero id",
        )?;
        if !super::credential::is_access_key_id(self.access_key_id.as_bytes()) {
            return Err(bad(
                "latch access_key_id is not NX and 18 base32 characters",
            ));
        }
        if self.owner_secret_sealed.len() != OWNER_SECRET_SEALED_LEN {
            return Err(bad("latch owner_secret_sealed is not 111 bytes"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn latch_v1() -> ClusterBootstrap {
        ClusterBootstrap {
            statement_digest: vec![0xD5; 32],
            tenant_id: vec![0x01; 16],
            namespace_id: vec![0x02; 16],
            commit_id: vec![0xC0; 16],
            ..ClusterBootstrap::default()
        }
    }

    fn latch() -> ClusterBootstrap {
        ClusterBootstrap {
            principal_id: vec![0x03; 16],
            credential_id: vec![0x04; 16],
            access_key_id: "NXAAAAAAAAAAAAAAAAAA".to_owned(),
            owner_secret_sealed: vec![0x5E; OWNER_SECRET_SEALED_LEN],
            ..latch_v1()
        }
    }

    #[test]
    fn a_latch_round_trips_in_both_shapes() {
        for l in [latch(), latch_v1()] {
            let bytes = encode_body(&l).unwrap();
            assert_eq!(decode_body::<ClusterBootstrap>(&bytes).unwrap(), l);
        }
        latch().check_version(2).unwrap();
        latch_v1().check_version(1).unwrap();
    }

    /// DENY (nv-stx, point 5): the header and the fields disagree (a v1 header with an owner field, a v2 header
    /// without its owner), or an unknown version.
    #[test]
    fn the_version_and_the_fields_must_agree() {
        assert!(latch().check_version(1).is_err());
        let mut f5_only = latch_v1();
        f5_only.principal_id = vec![0x03; 16];
        assert!(f5_only.check_version(1).is_err());
        assert!(latch_v1().check_version(2).is_err());
        for v in [0, 3, u16::MAX] {
            assert!(latch().check_version(v).is_err());
            assert!(latch_v1().check_version(v).is_err());
        }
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
            // a partial owner (field 8 missing), and each owner field malformed
            |l: &mut ClusterBootstrap| l.owner_secret_sealed.clear(),
            |l: &mut ClusterBootstrap| l.owner_secret_sealed.push(0),
            |l: &mut ClusterBootstrap| {
                l.owner_secret_sealed.pop();
            },
            |l: &mut ClusterBootstrap| l.principal_id = vec![0; 16],
            |l: &mut ClusterBootstrap| l.credential_id = vec![4; 15],
            |l: &mut ClusterBootstrap| l.access_key_id = "XXAAAAAAAAAAAAAAAAAA".to_owned(),
        ] {
            let mut l = latch();
            f(&mut l);
            assert!(encode_body(&l).is_err());
        }
        // R4: an unknown field (9, varint 1) appended to a valid body is refused, never stripped
        let mut extra = encode_body(&latch()).unwrap();
        extra.extend_from_slice(&[0x48, 0x01]);
        assert!(decode_body::<ClusterBootstrap>(&extra).is_err());
    }

    /// DENY (nv-stx, point 5): field 8's bytes never appear in `Debug`.
    #[test]
    fn debug_shows_the_sealed_secret_by_length_only() {
        let mut l = latch();
        l.owner_secret_sealed = vec![0xEE; OWNER_SECRET_SEALED_LEN];
        let d = format!("{l:?}");
        assert!(d.contains("owner_secret_sealed_len: 111"));
        assert!(!d.contains("238"));
    }
}
