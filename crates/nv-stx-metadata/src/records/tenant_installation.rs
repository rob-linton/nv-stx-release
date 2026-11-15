//! TenantInstallation `0x07` body v1 (S2.7 task 3; `schemas/records/md/tenant-installation.v1.proto`, `schema_id`
//! 0x033C; SEAM-16 §3.8; S3.6 owner nv-stx3's and SEAM-03 owner nv-stx5's rulings of 14 November 2026), the hand-written
//! prost mirror. Administrative domain under the tenant's AdminScope, keyed `(install_id)`; the tenant is the key
//! header's, never a body field (INV-MD-05).
//!
//! [`Body::check`] fails closed (nv-stx3's condition c): an unknown `desired_state` or `effective_state` code, a hook
//! that the SEAM-16 hook catalogue does not mark subscribable (the catalogue-pinned [`HOOK_MODES`] table), allowed hooks
//! that are not strictly increasing, a digest of the wrong length, and generation 0 are each refused. A reserved field
//! (9-16) present in stored bytes is refused by the canonical re-encode check (R4), never dropped.
//!
//! `effective_state` is the CLUSTER summary: `Active` only when every serving node has the release staged (DEV-1 has
//! one node). S3.6 adds per-node state in its own record and never reinterprets field 7 (nv-stx3's condition a).

use super::plugin_binding::{DesiredState, EffectiveState, HOOK_MODES, MAX_SUBSCRIPTIONS};
use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the TenantInstallation body (pilot allocation, nv-stx5, 15 November 2026, renumbered from 0x0337
/// after the LocalCredentialBody collision).
pub const TENANT_INSTALLATION_SCHEMA_ID: u16 = 0x033C;
/// `schema_version` of the body.
pub const TENANT_INSTALLATION_SCHEMA_VERSION: u16 = 1;

/// TenantInstallation `0x07` body v1. Fields 9-16 are reserved (SEAM-16 §3.8's other fields, each a later append).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TenantInstallation {
    /// 16 B InstallationId, non-zero, equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub install_id: Vec<u8>,
    /// >= 1.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    /// Exactly 32 bytes: the pinned admitted release.
    #[prost(bytes = "vec", tag = "3")]
    pub release_digest: Vec<u8>,
    /// Exactly 32 bytes; all-zero only for a configless release.
    #[prost(bytes = "vec", tag = "4")]
    pub schema_digest: Vec<u8>,
    /// 1..=26 subscribable hook codes, strictly increasing.
    #[prost(uint32, repeated, tag = "5")]
    pub allowed_hooks: Vec<u32>,
    /// 1 Enabled, 2 Disabled ([`DesiredState`]).
    #[prost(uint32, tag = "6")]
    pub desired_state: u32,
    /// The cluster summary: 1 Pending, 2 Active, 6 Disabled ([`EffectiveState`]).
    #[prost(uint32, tag = "7")]
    pub effective_state: u32,
    /// 0 on create; non-zero makes the installation unusable until S3.6 defines the check.
    #[prost(uint64, tag = "8")]
    pub revocation_floor: u64,
}

impl TenantInstallation {
    /// The pinned release digest.
    #[must_use]
    pub fn release(&self) -> Option<[u8; 32]> {
        <[u8; 32]>::try_from(self.release_digest.as_slice()).ok()
    }
    /// The pinned schema digest (all-zero: configless).
    #[must_use]
    pub fn schema(&self) -> Option<[u8; 32]> {
        <[u8; 32]>::try_from(self.schema_digest.as_slice()).ok()
    }
    /// Whether a binding may pin this installation now (nv-stx3's conditions b and c; nv-stx5's condition 3): desired
    /// `Enabled`, no revocation floor. The effective state is not a condition: a binding is created `Pending` or
    /// `Active` by its own node's staging (the DEV-1 reconciler), never by this summary.
    #[must_use]
    pub fn pinnable(&self) -> bool {
        self.desired_state == DesiredState::Enabled as u32 && self.revocation_floor == 0
    }
    /// Whether `hook` is one of the installation's allowed hooks.
    #[must_use]
    pub fn allows_hook(&self, hook: u32) -> bool {
        self.allowed_hooks.binary_search(&hook).is_ok()
    }
}

fn digest32(b: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    if b.len() == 32 {
        Ok(())
    } else {
        Err(bad(what))
    }
}

impl Body for TenantInstallation {
    const SCHEMA_ID: u16 = TENANT_INSTALLATION_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.install_id,
            "tenant installation install_id is not a 16-byte non-zero id",
        )?;
        if self.generation == 0 {
            return Err(bad("tenant installation generation is 0"));
        }
        digest32(
            &self.release_digest,
            "tenant installation release_digest is not 32 bytes",
        )?;
        if self.release_digest.iter().all(|b| *b == 0) {
            return Err(bad("tenant installation release_digest is all-zero"));
        }
        digest32(
            &self.schema_digest,
            "tenant installation schema_digest is not 32 bytes",
        )?;
        if self.allowed_hooks.is_empty() || self.allowed_hooks.len() > MAX_SUBSCRIPTIONS {
            return Err(bad(
                "tenant installation allowed_hooks count is out of range",
            ));
        }
        let mut last = 0u32;
        for &h in &self.allowed_hooks {
            // SEAM-16 INV-EXT-18: only a hook the catalogue marks subscribable, each once, in order
            let subscribable = usize::try_from(h)
                .ok()
                .and_then(|i| HOOK_MODES.get(i))
                .is_some_and(|m| *m != 0);
            if !subscribable {
                return Err(bad("tenant installation hook is not a subscribable hook"));
            }
            if h <= last {
                return Err(bad(
                    "tenant installation allowed_hooks are not strictly increasing",
                ));
            }
            last = h;
        }
        if !matches!(
            DesiredState::try_from(i32::try_from(self.desired_state).unwrap_or(-1)),
            Ok(DesiredState::Enabled | DesiredState::Disabled)
        ) {
            return Err(bad("tenant installation desired_state is malformed"));
        }
        // the v1 cluster summary has three states only (nv-stx3's condition a)
        if !matches!(
            EffectiveState::try_from(i32::try_from(self.effective_state).unwrap_or(-1)),
            Ok(EffectiveState::Pending | EffectiveState::Active | EffectiveState::Disabled)
        ) {
            return Err(bad("tenant installation effective_state is malformed"));
        }
        Ok(())
    }
}
