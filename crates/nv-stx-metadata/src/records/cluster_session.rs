//! SEAM-03 §3.4.6 / SEAM-14 §3.7 (S1.18 sub-item, the `agent.mgmt.cluster` session verifier): the administrative-domain
//! bodies a cluster session check reads, the hand-written prost mirror of `schemas/records/md/cluster-session.v1.proto`.
//!
//! - [`ClusterSessionRecord`], Session `0x28` (`schema_id` 0x032F), AdminScope System, keyed `(session_id)`.
//! - [`CredentialHashIndexRecord`], CredentialHashIndex `0x29` (0x0330), AdminScope System, keyed
//!   `(credential_kind, token_hash)`.
//! - [`PrincipalRecord`], Principal `0x04` (0x0331), under the principal's home scope, keyed `(principal_id)`: SEAM-14
//!   §3.3 principal.v1 (minimal subset: id, kind, home, state, state generation), what the per-use standing check reads.
//!
//! Layout (nv-stx5's SEAM-03 ruling, 13 November 2026): the session and its index both live at AdminScope System, so a
//! write transaction carries one scope (§3.3); the session's home scope is a value field, checked against the Principal
//! row read under that scope ([`check_session_chain`]), never trusted alone. Each body's [`Body::check`] refuses a
//! malformed value (fail closed): a cluster session never names another authority, never carries a restriction this
//! slice does not enforce, never more than 8 prior refresh hashes, never an unknown state, never a malformed commit
//! identity. Nothing here writes; CP-019's `cluster_issue` is the writer.
//!
//! The Session row is the issue's reconcile row (nv-stx5's ruling (b) of 14 November 2026): field 24 `commit_id` records
//! the issue scope's CommitId, written in the same transaction as its `0x29` index. A row from before that field has
//! no commit identity and never matches a reconcile ([`ClusterSessionRecord::records_commit`]).

use nv_stx_types::id::CommitId;

use super::publication::{Body, bad, id, opt_id};
use crate::error::MdCodecError;

/// `schema_id` of the Session body (pilot allocation; 0x032E is Idempotency's).
pub const CLUSTER_SESSION_SCHEMA_ID: u16 = 0x032F;
/// `schema_id` of the CredentialHashIndex body.
pub const CREDENTIAL_HASH_INDEX_SCHEMA_ID: u16 = 0x0330;
/// `schema_id` of the Principal body.
pub const PRINCIPAL_SCHEMA_ID: u16 = 0x0331;
/// `schema_version` of all three bodies.
pub const CLUSTER_SESSION_SCHEMA_VERSION: u16 = 1;

/// The `credential_kind` of a cluster session access token (the only kind written yet).
pub const KIND_ACCESS_TOKEN: u8 = 1;
/// The most prior refresh hashes a session keeps (SEAM-14 §3.7 `PRIOR_REFRESH`).
pub const MAX_PRIOR_REFRESH: usize = 8;
/// The most mapped groups a session carries.
pub const MAX_MAPPED_GROUPS: usize = 64;
/// The longest cluster session (SEAM-14 §3.7 absolute bound, 24 h).
pub const MAX_ABSOLUTE_MS: u64 = 24 * 60 * 60 * 1_000;

/// Session state `active`.
pub const STATE_ACTIVE: u32 = 1;
/// Session state `revoked`.
pub const STATE_REVOKED: u32 = 2;
/// Session state `expired`.
pub const STATE_EXPIRED: u32 = 3;
/// `revoke_reason` Logout (SEAM-14 §3.7 `RevokeReason::Logout`): the only reason the cluster logout writes (S4.21).
pub const REVOKE_LOGOUT: u32 = 1;
/// Principal state `Active` (SEAM-14 §3.3 principal.v1).
pub const PRINCIPAL_ACTIVE: u32 = 1;
/// Principal state `Suspended`.
pub const PRINCIPAL_SUSPENDED: u32 = 2;
/// Principal state `Deleted` (a tombstone).
pub const PRINCIPAL_DELETED: u32 = 3;

/// A group a claim rule mapped.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct MappedGroup {
    /// 16 B GroupId, non-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub group_id: Vec<u8>,
    /// Unix ms, > 0.
    #[prost(uint64, tag = "2")]
    pub expires_at_ms: u64,
}

/// Session `0x28` body (proto comments for each field's rule).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ClusterSessionRecord {
    /// 16 B CredentialId.
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    /// 16 B PrincipalId.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    /// Empty = system, else a 16 B TenantId.
    #[prost(bytes = "vec", tag = "3")]
    pub home_tenant_id: Vec<u8>,
    /// 16 B ClusterId: authority and audience.
    #[prost(bytes = "vec", tag = "4")]
    pub cluster_id: Vec<u8>,
    /// 16 B RealmId.
    #[prost(bytes = "vec", tag = "5")]
    pub realm_id: Vec<u8>,
    /// Empty, or a 16 B ProviderInstanceId.
    #[prost(bytes = "vec", tag = "6")]
    pub provider_instance_id: Vec<u8>,
    /// 0 exactly when there is no provider.
    #[prost(uint64, tag = "7")]
    pub provider_generation: u64,
    /// 1..=3.
    #[prost(uint32, tag = "8")]
    pub aal: u32,
    /// <= 0xFFFF.
    #[prost(uint32, tag = "9")]
    pub factors: u32,
    /// Unix ms, > 0.
    #[prost(uint64, tag = "10")]
    pub auth_time_ms: u64,
    /// The Principal `0x04` row's `state_generation` at issue, >= 1 (a cluster session is its own credential; 12 is
    /// reserved: role and policy currency is the route's guard, never the session's).
    #[prost(uint64, tag = "11")]
    pub principal_state_generation: u64,
    /// 32 B SHA-256.
    #[prost(bytes = "vec", tag = "13")]
    pub access_hash: Vec<u8>,
    /// Unix ms.
    #[prost(uint64, tag = "14")]
    pub access_expires_at_ms: u64,
    /// Empty, or 32 B SHA-256.
    #[prost(bytes = "vec", tag = "15")]
    pub refresh_hash: Vec<u8>,
    /// Rotations so far.
    #[prost(uint32, tag = "16")]
    pub refresh_seq: u32,
    /// At most 8 hashes of 32 B.
    #[prost(bytes = "vec", repeated, tag = "17")]
    pub prior_refresh: Vec<Vec<u8>>,
    /// Unix ms.
    #[prost(uint64, tag = "18")]
    pub idle_expires_at_ms: u64,
    /// Unix ms.
    #[prost(uint64, tag = "19")]
    pub absolute_expires_at_ms: u64,
    /// 1 active, 2 revoked, 3 expired.
    #[prost(uint32, tag = "20")]
    pub state: u32,
    /// 0 unless revoked; then 1..=3.
    #[prost(uint32, tag = "21")]
    pub revoke_reason: u32,
    /// 0 only.
    #[prost(uint32, tag = "22")]
    pub restriction: u32,
    /// At most 64.
    #[prost(message, repeated, tag = "23")]
    pub mapped_groups: Vec<MappedGroup>,
    /// Empty (a row from before the field: no commit identity), or the 16 B non-zero CommitId of the issue that wrote
    /// the row (append-only, `schema_version` unchanged; nv-stx5's ruling (b) of 14 November 2026).
    #[prost(bytes = "vec", tag = "24")]
    pub commit_id: Vec<u8>,
}

impl ClusterSessionRecord {
    /// Whether this row records `commit` as the CommitId of the issue that wrote it. A row with no commit identity (from
    /// before field 24) never matches.
    #[must_use]
    pub fn records_commit(&self, commit: &CommitId) -> bool {
        // SEAM-03 INV-MD-16: (nv-stx5's ruling (b)) the 0x28 row is the issue's reconcile row; an empty field is no
        // identity, never a wildcard
        !self.commit_id.is_empty() && self.commit_id.as_slice() == commit.as_bytes()
    }
}

/// CredentialHashIndex `0x29` body.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CredentialHashIndexRecord {
    /// Equal to the key's kind.
    #[prost(uint32, tag = "1")]
    pub credential_kind: u32,
    /// 32 B, equal to the key's token_hash.
    #[prost(bytes = "vec", tag = "2")]
    pub token_hash: Vec<u8>,
    /// 16 B: the indexed Session's session_id.
    #[prost(bytes = "vec", tag = "3")]
    pub credential_id: Vec<u8>,
    /// 16 B: the indexed Session's principal_id.
    #[prost(bytes = "vec", tag = "4")]
    pub principal_id: Vec<u8>,
}

/// Principal `0x04` body: SEAM-14 §3.3 principal.v1 (minimal subset). Fields 6-10 are reserved for `login_name`,
/// `display_name`, `created_by`, `created_at_ms` and `revision`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PrincipalRecord {
    /// 16 B PrincipalId.
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    /// SEAM-02 PrincipalKind code 1..=6.
    #[prost(uint32, tag = "2")]
    pub kind: u32,
    /// Empty = System, else a 16 B TenantId.
    #[prost(bytes = "vec", tag = "3")]
    pub home_tenant_id: Vec<u8>,
    /// 1 Active, 2 Suspended, 3 Deleted.
    #[prost(uint32, tag = "4")]
    pub state: u32,
    /// PrincipalStateGeneration, non-zero: the `Principal(p)` guard of SEAM-14 §3.12, bumped on every state change.
    /// Rule (SEAM-14, nv-stx7 18 Nov): only a security-relevant change (state, kind, home) bumps it; a future
    /// `display_name`/`login_name` writer (a rename, fields 6-10) must leave it unchanged, because the `job.requested`
    /// source-context mint compares it EQUAL to the generation the POST's session was verified at.
    #[prost(uint64, tag = "5")]
    pub state_generation: u64,
}

fn hash32(b: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    if b.len() == 32 {
        Ok(())
    } else {
        Err(bad(what))
    }
}

impl Body for ClusterSessionRecord {
    const SCHEMA_ID: u16 = CLUSTER_SESSION_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.session_id,
            "session session_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.principal_id,
            "session principal_id is not a 16-byte non-zero id",
        )?;
        opt_id(&self.home_tenant_id, "session home_tenant_id is malformed")?;
        // SEAM-03 INV-MD-05: (nv-stx5's ruling) a cluster session's authority is a cluster; nothing else is representable
        id(
            &self.cluster_id,
            "session cluster_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.realm_id,
            "session realm_id is not a 16-byte non-zero id",
        )?;
        opt_id(
            &self.provider_instance_id,
            "session provider_instance_id is malformed",
        )?;
        if self.provider_instance_id.is_empty() != (self.provider_generation == 0) {
            return Err(bad(
                "session provider_generation does not match its provider",
            ));
        }
        if !(1..=3).contains(&self.aal) || self.factors > u32::from(u16::MAX) {
            return Err(bad("session assurance is malformed"));
        }
        if self.auth_time_ms == 0 || self.principal_state_generation == 0 {
            return Err(bad(
                "session auth_time_ms or principal_state_generation is 0",
            ));
        }
        hash32(&self.access_hash, "session access_hash is not 32 bytes")?;
        if !self.refresh_hash.is_empty() {
            hash32(&self.refresh_hash, "session refresh_hash is not 32 bytes")?;
        }
        if self.prior_refresh.len() > MAX_PRIOR_REFRESH {
            return Err(bad("session holds more than 8 prior refresh hashes"));
        }
        for h in &self.prior_refresh {
            hash32(h, "session prior_refresh hash is not 32 bytes")?;
        }
        let abs = self.absolute_expires_at_ms;
        if abs <= self.auth_time_ms
            || abs.saturating_sub(self.auth_time_ms) > MAX_ABSOLUTE_MS
            || self.access_expires_at_ms <= self.auth_time_ms
            || self.access_expires_at_ms > abs
            || self.idle_expires_at_ms > abs
        {
            return Err(bad(
                "session deadlines are out of order or over the cluster bound",
            ));
        }
        match (self.state, self.revoke_reason) {
            (STATE_ACTIVE | STATE_EXPIRED, 0) | (STATE_REVOKED, 1..=3) => {}
            _ => return Err(bad("session state or revoke_reason is malformed")),
        }
        // fail closed: no restriction is enforced for cluster sessions yet, so a row carrying one is refused
        if self.restriction != 0 {
            return Err(bad("session carries a restriction"));
        }
        if self.mapped_groups.len() > MAX_MAPPED_GROUPS {
            return Err(bad("session maps more than 64 groups"));
        }
        for g in &self.mapped_groups {
            id(&g.group_id, "session mapped group_id is malformed")?;
            if g.expires_at_ms == 0 {
                return Err(bad("session mapped group expiry is 0"));
            }
        }
        // SEAM-03 INV-MD-16: (nv-stx5's ruling (b)) a commit identity, when named, is a 16-byte non-zero CommitId
        opt_id(&self.commit_id, "session commit_id is malformed")?;
        Ok(())
    }
}

impl Body for CredentialHashIndexRecord {
    const SCHEMA_ID: u16 = CREDENTIAL_HASH_INDEX_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.credential_kind != u32::from(KIND_ACCESS_TOKEN) {
            return Err(bad(
                "credential hash index kind is not a cluster access token",
            ));
        }
        hash32(
            &self.token_hash,
            "credential hash index token_hash is not 32 bytes",
        )?;
        id(
            &self.credential_id,
            "credential hash index credential_id is malformed",
        )?;
        id(
            &self.principal_id,
            "credential hash index principal_id is malformed",
        )
    }
}

impl Body for PrincipalRecord {
    const SCHEMA_ID: u16 = PRINCIPAL_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.principal_id,
            "principal principal_id is not a 16-byte non-zero id",
        )?;
        if !(1..=6).contains(&self.kind) {
            return Err(bad("principal kind is malformed"));
        }
        opt_id(
            &self.home_tenant_id,
            "principal home_tenant_id is malformed",
        )?;
        if !matches!(
            self.state,
            PRINCIPAL_ACTIVE | PRINCIPAL_SUSPENDED | PRINCIPAL_DELETED
        ) {
            return Err(bad("principal state is malformed"));
        }
        if self.state_generation == 0 {
            return Err(bad("principal state_generation is 0"));
        }
        Ok(())
    }
}

/// Why a session chain is not one consistent, live session. Every variant is answered alike by the caller (the
/// concealed miss); the variants exist for tests and logs that name no ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainMismatch {
    /// The index names another session, hash or kind than the key and row it was read with.
    Index,
    /// The session row's key, hash or principal differs from the index's.
    Session,
    /// The principal row is under another home, another principal, not Active, or at another state generation than
    /// the session was issued at.
    Principal,
}

/// The §3.5 owner check across the three rows a cluster session check reads (nv-stx5's ruling, conditions 1 and 4):
/// the index's `token_hash` and kind equal its key's; its `credential_id` and `token_hash` equal the session row's key
/// and `access_hash`; the session's `principal_id` equals the index's; the principal row (read under the session's
/// `home_tenant_id`, `principal_home_scope`) names that principal and that home, is Active, and is at the
/// `state_generation` the session was issued at (nv-stx7's SEAM-14 ruling of 13 November 2026: a suspend and reactivate
/// since issue ends the session). The session's own windows and state are the verifier's (SEAM-14 §3.7).
///
/// # Errors
/// The first [`ChainMismatch`].
pub fn check_session_chain(
    key_kind: u8,
    key_hash: &[u8; 32],
    index: &CredentialHashIndexRecord,
    session_key: &[u8; 16],
    session: &ClusterSessionRecord,
    principal_home_scope: Option<&[u8; 16]>,
    principal: &PrincipalRecord,
) -> Result<(), ChainMismatch> {
    if index.credential_kind != u32::from(key_kind) || index.token_hash.as_slice() != key_hash {
        return Err(ChainMismatch::Index);
    }
    if index.credential_id.as_slice() != session_key
        || session.session_id.as_slice() != session_key
        || session.access_hash != index.token_hash
        || session.principal_id != index.principal_id
    {
        return Err(ChainMismatch::Session);
    }
    let home = principal_home_scope.map_or(&[][..], |t| &t[..]);
    if session.home_tenant_id.as_slice() != home
        || principal.home_tenant_id.as_slice() != home
        || principal.principal_id != session.principal_id
        || principal.state != PRINCIPAL_ACTIVE
        || principal.state_generation != session.principal_state_generation
    {
        return Err(ChainMismatch::Principal);
    }
    Ok(())
}

#[cfg(test)]
#[path = "cluster_session_tests.rs"]
mod tests;
