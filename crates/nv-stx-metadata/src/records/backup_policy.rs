//! SEAM-03 §3.6 / SEAM-24 §3.5.1 (S4.18 B4): the BackupRecord `0xB0` kind `0x01` BackupPolicy body v1 (`schema_id`
//! 0x0338, a pilot allocation in MD's `0x03xx` range), keyed `(kind 0x01, policy_id)`.
//!
//! The minimal subset the first create writes: the policy, its destination (`dest_id`, the MD `0x0E` Destination row it
//! names, and that row's `egress_grant`), its one repository, its schedule and its verification interval. Every other
//! §3.5.1 field keeps its documented default until the slice that changes it, and the body refuses a non-default value
//! (rather than storing one nobody enforces): `required` is false, `state` is `Active`, `backup_encryption` is the
//! explicit `none` code (SEAM-02 family `0x02`, 0x0201; INV-BAK-08: never implied). The tenant and namespace are the
//! value header's (INV-MD-05).
//!
//! Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode,
//! the canonical re-encode check (R4), then [`Body::check`]; every refusal is `MD_VALUE_MALFORMED`.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the BackupPolicy body (pilot allocation).
pub const BACKUP_POLICY_SCHEMA_ID: u16 = 0x0338;
/// `schema_version` of the BackupPolicy body.
pub const BACKUP_POLICY_SCHEMA_VERSION: u16 = 1;
/// SEAM-24 §3.5.1: the scheduled interval bounds, 300 s - 7 d.
pub const MIN_INTERVAL_S: u32 = 300;
/// Upper bound of [`MIN_INTERVAL_S`]'s range.
pub const MAX_INTERVAL_S: u32 = 604_800;
/// The `state` code `Active` (the only one v1 stores; `Paused` and `Retiring` arrive with their routes).
pub const STATE_ACTIVE: u32 = 1;
/// SEAM-02 family `0x02` code `0x0201`, the explicit `none` backup encryption (the only one v1 stores).
pub const ENCRYPTION_NONE: u32 = 0x0201;

/// BackupPolicy body v1, family `0xB0` kind `0x01`, keyed `(kind 0x01, policy_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BackupPolicy {
    /// `BackupPolicyId` (SEAM-02 0x0080 `bp`), 16 B; equal to the key's id.
    #[prost(bytes = "vec", tag = "1")]
    pub policy_id: Vec<u8>,
    /// ≥ 1; + 1 on every change.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    /// The MD `0x0E` Destination row of this namespace, 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub dest_id: Vec<u8>,
    /// That row's SEAM-12 `EgressGrantId`, 16 B.
    #[prost(bytes = "vec", tag = "4")]
    pub egress_grant: Vec<u8>,
    /// `RepositoryId` (SEAM-02 0x0081 `br`), 16 B: one repository per policy.
    #[prost(bytes = "vec", tag = "5")]
    pub repository_id: Vec<u8>,
    /// `Scheduled{interval_s}`, [`MIN_INTERVAL_S`]..=[`MAX_INTERVAL_S`].
    #[prost(uint32, tag = "6")]
    pub interval_s: u32,
    /// The scheduled repository verification interval, ≥ 1 (§3.18.2).
    #[prost(uint32, tag = "7")]
    pub verify_every_s: u32,
    /// [`STATE_ACTIVE`].
    #[prost(uint32, tag = "8")]
    pub state: u32,
    /// false in v1 (a required policy comes from the namespace product profile, a later slice).
    #[prost(bool, tag = "9")]
    pub required: bool,
    /// [`ENCRYPTION_NONE`].
    #[prost(uint32, tag = "10")]
    pub backup_encryption: u32,
}

impl Body for BackupPolicy {
    const SCHEMA_ID: u16 = BACKUP_POLICY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.policy_id,
            "policy policy_id is not a 16-byte non-zero id",
        )?;
        id(&self.dest_id, "policy dest_id is not a 16-byte non-zero id")?;
        id(
            &self.egress_grant,
            "policy egress_grant is not a 16-byte non-zero id",
        )?;
        id(
            &self.repository_id,
            "policy repository_id is not a 16-byte non-zero id",
        )?;
        if self.generation == 0 {
            return Err(bad("policy generation is 0"));
        }
        if !(MIN_INTERVAL_S..=MAX_INTERVAL_S).contains(&self.interval_s) {
            return Err(bad("policy interval_s is outside 300..=604800"));
        }
        if self.verify_every_s == 0 {
            return Err(bad("policy verify_every_s is 0"));
        }
        if self.state != STATE_ACTIVE {
            return Err(bad("policy state is not Active"));
        }
        if self.required {
            return Err(bad("policy required is reserved"));
        }
        // SEAM-24 INV-BAK-08: backup encryption is written explicitly; v1 stores only the explicit none code
        if self.backup_encryption != ENCRYPTION_NONE {
            return Err(bad(
                "policy backup_encryption is not the explicit none code",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "backup_policy_tests.rs"]
mod tests;
