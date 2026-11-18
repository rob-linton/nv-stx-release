//! SEAM-03 §3.6 / SEAM-21 §3.8.1 (S4.19, WP-D3-19 task 3, BudgetGrant issuance): the BudgetGrant `0x0A`
//! (infrastructure domain, under the owning tenant) and GrantInstance `0x62` (namespace domain) bodies, `schema_id`
//! 0x1505 and 0x1506 (pilot allocations in SEAM-21's `0x15xx` range, the next two free after LimitsConfig's 0x1504;
//! the SEAM-03 §3.6.11 rows are owed), the hand-written prost mirrors of `schemas/records/adm/budget-grant.v1.proto`
//! and `schemas/records/adm/grant-instance.v1.proto`.
//!
//! An amount is the SEAM-21 §3.5 `LimitValue` record form exactly as a limits document's entry carries its ceiling
//! (tag 1 `Disabled`, 2 `UnlimitedWithinParent`, 3 `Max` + 8 bytes), checked for shape only: nv-stx-metadata does not
//! depend on nv-stx-admission (OD-MD-25). The body repeats its key's `(tenant_id, grant_kind, namespace_id, user_id)`
//! so it is only ever stored or released under its own key (INV-MD-38). Every refusal is `MD_VALUE_MALFORMED`.

use super::bucket_limits::tagged_form;
use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the BudgetGrant body (pilot allocation in SEAM-21's `0x15xx` range).
pub const BUDGET_GRANT_SCHEMA_ID: u16 = 0x1505;
/// `schema_version` of the BudgetGrant body.
pub const BUDGET_GRANT_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of the GrantInstance body (pilot allocation in SEAM-21's `0x15xx` range).
pub const GRANT_INSTANCE_SCHEMA_ID: u16 = 0x1506;
/// `schema_version` of the GrantInstance body.
pub const GRANT_INSTANCE_SCHEMA_VERSION: u16 = 1;

/// SEAM-21 §3.8.1 `grant_kind` `NamespaceGrant`: `(tenant, namespace, 0)`.
pub const GRANT_KIND_NAMESPACE: u8 = 0x01;
/// SEAM-21 §3.8.1 `grant_kind` `PrincipalNamespaceGrant`: `(tenant, namespace, principal)`.
pub const GRANT_KIND_PRINCIPAL_NAMESPACE: u8 = 0x02;
/// SEAM-21 §3.8.1 `grant_kind` `TenantEnvelope`: `(tenant, 0, 0)`.
pub const GRANT_KIND_TENANT_ENVELOPE: u8 = 0x03;
/// (S4.19 T3 user grant) SEAM-21 §3.8.1 `grant_kind` `PrincipalEnvelope`: `(tenant, 0, principal)`, the user's
/// enforced allowance every one of its PrincipalNamespaceGrants must fit.
pub const GRANT_KIND_PRINCIPAL_ENVELOPE: u8 = 0x04;

/// BudgetGrant `state` `Issued` (step one of §3.8.2).
pub const GRANT_STATE_ISSUED: u32 = 1;
/// BudgetGrant `state` `Accepted` (step two: the namespace authority installed its GrantInstance).
pub const GRANT_STATE_ACCEPTED: u32 = 2;
/// BudgetGrant `state` `Reclaiming` (fenced; `pending` holds the target amounts).
pub const GRANT_STATE_RECLAIMING: u32 = 3;
/// BudgetGrant `state` `Reclaimed`.
pub const GRANT_STATE_RECLAIMED: u32 = 4;

/// GrantInstance `state` `Active`.
pub const INSTANCE_STATE_ACTIVE: u32 = 1;
/// GrantInstance `state` `Shrinking`.
pub const INSTANCE_STATE_SHRINKING: u32 = 2;
/// GrantInstance `state` `Fenced`.
pub const INSTANCE_STATE_FENCED: u32 = 3;
/// GrantInstance `state` `Released`.
pub const INSTANCE_STATE_RELEASED: u32 = 4;

/// At most this many amounts (and pending amounts, and guarantees) per record: one per registered dimension, as a
/// limits document.
pub const MAX_GRANT_AMOUNTS: usize = 64;
/// At most this many `allowed_classes`.
pub const MAX_ALLOWED_CLASSES: usize = 16;

/// The `LimitValue` record form of `Disabled` (tag 1 alone).
const LIMIT_DISABLED: [u8; 1] = [1];

/// One dimension's amount: the same two leading fields as a limits document's `BucketLimitEntry` (dimension, then the
/// `LimitValue` record form).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GrantAmount {
    /// The SEAM-21 §3.4 `DimensionCode`, 1..=0xFFFF.
    #[prost(uint32, tag = "1")]
    pub dimension: u32,
    /// The SEAM-21 §3.5 `LimitValue` record form.
    #[prost(bytes = "vec", tag = "2")]
    pub amount: Vec<u8>,
}

/// One dimension's physical guarantee.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GrantGuarantee {
    /// The SEAM-21 §3.4 `DimensionCode`, 1..=0xFFFF.
    #[prost(uint32, tag = "1")]
    pub dimension: u32,
    /// Guaranteed bytes, > 0 (a zero guarantee is no entry).
    #[prost(uint64, tag = "2")]
    pub bytes: u64,
}

/// BudgetGrant body, infrastructure family `0x0A`, keyed `(tenant_id, grant_kind, namespace_id, user_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BudgetGrant {
    /// SEAM-02 `GrantId` (0x00B1), 16 B non-zero; minted by the storage kernel at issue (the fence is never in it).
    #[prost(bytes = "vec", tag = "1")]
    pub grant_id: Vec<u8>,
    /// SEAM-21 §3.8.1 `grant_kind`: 0x01, 0x02, 0x03 or (S4.19 T3 user grant) 0x04 in this release; equal to the
    /// key's.
    #[prost(uint32, tag = "2")]
    pub grant_kind: u32,
    /// TenantId, 16 B non-zero; equal to the key's.
    #[prost(bytes = "vec", tag = "3")]
    pub tenant_id: Vec<u8>,
    /// NamespaceId, 16 B; all zero exactly when the kind keys no namespace (the envelope); equal to the key's.
    #[prost(bytes = "vec", tag = "4")]
    pub namespace_id: Vec<u8>,
    /// PrincipalId, 16 B; all zero exactly when the kind keys no principal; equal to the key's.
    #[prost(bytes = "vec", tag = "5")]
    pub user_id: Vec<u8>,
    /// The granted amounts, dimensions strictly ascending; a grant (0x01, 0x02) is never `Disabled`.
    #[prost(message, repeated, tag = "6")]
    pub amounts: Vec<GrantAmount>,
    /// Physical guarantees, dimensions strictly ascending; envelopes and namespace grants only.
    #[prost(message, repeated, tag = "7")]
    pub guaranteed: Vec<GrantGuarantee>,
    /// The envelope's SEAM-21 `BurstPolicy` record form, or empty; empty on a grant (this slice writes it empty).
    #[prost(bytes = "vec", tag = "8")]
    pub burst: Vec<u8>,
    /// The envelope's admitted service classes, or empty; empty on a grant.
    #[prost(uint32, repeated, tag = "9")]
    pub allowed_classes: Vec<u32>,
    /// The envelope's service class, 0 = none; 0 on a grant.
    #[prost(uint32, tag = "10")]
    pub service_class: u32,
    /// SEAM-21 `GrantGeneration`, >= 1, advanced on every amount change.
    #[prost(uint64, tag = "11")]
    pub grant_generation: u64,
    /// SEAM-21 fence, >= 1, advanced before any reclaim.
    #[prost(uint64, tag = "12")]
    pub fence: u64,
    /// [`GRANT_STATE_ISSUED`]..=[`GRANT_STATE_RECLAIMED`].
    #[prost(uint32, tag = "13")]
    pub state: u32,
    /// The target amounts while `Reclaiming`; empty in every other state.
    #[prost(message, repeated, tag = "14")]
    pub pending: Vec<GrantAmount>,
    /// The `LimitsGeneration` of the configured document applied (0: none configured).
    #[prost(uint64, tag = "15")]
    pub source_generation: u64,
    /// TSO milliseconds of the issue.
    #[prost(uint64, tag = "16")]
    pub issued_tso_ms: u64,
    /// TSO milliseconds of the acceptance (0 until accepted).
    #[prost(uint64, tag = "17")]
    pub accepted_tso_ms: u64,
}

/// GrantInstance body, namespace family `0x62`, keyed `(grant_kind, grant_id)`: the namespace authority's accepted copy
/// of a grant, from which its escrow shards are sized (`Σ allowance = amount`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GrantInstance {
    /// SEAM-21 `grant_kind`, 0x01 or 0x02 (an envelope has no instance); equal to the key's.
    #[prost(uint32, tag = "1")]
    pub grant_kind: u32,
    /// SEAM-02 `GrantId`, 16 B non-zero; equal to the key's.
    #[prost(bytes = "vec", tag = "2")]
    pub grant_id: Vec<u8>,
    /// The grant's `grant_generation` this instance holds, >= 1.
    #[prost(uint64, tag = "3")]
    pub grant_generation: u64,
    /// The grant's fence this instance holds, >= 1.
    #[prost(uint64, tag = "4")]
    pub fence: u64,
    /// The accepted amounts, dimensions strictly ascending, never `Disabled`.
    #[prost(message, repeated, tag = "5")]
    pub amounts: Vec<GrantAmount>,
    /// [`INSTANCE_STATE_ACTIVE`]..=[`INSTANCE_STATE_RELEASED`].
    #[prost(uint32, tag = "6")]
    pub state: u32,
    /// TSO milliseconds of the acceptance.
    #[prost(uint64, tag = "7")]
    pub accepted_tso_ms: u64,
}

/// A 16-byte ID field that is all zero (`present` false) or a non-zero ID (`present` true).
fn id_or_zero(b: &[u8], present: bool, what: &'static str) -> Result<(), MdCodecError> {
    if b.len() != 16 {
        return Err(bad(what));
    }
    let zero = b.iter().all(|x| *x == 0);
    if zero == present {
        return Err(bad(what));
    }
    Ok(())
}

/// Dimensions strictly ascending in `1..=0xFFFF` (so unique and non-zero), at most [`MAX_GRANT_AMOUNTS`].
fn ascending(
    dims: impl ExactSizeIterator<Item = u32>,
    what: &'static str,
) -> Result<(), MdCodecError> {
    if dims.len() > MAX_GRANT_AMOUNTS {
        return Err(bad(what));
    }
    let mut last = 0u32;
    for d in dims {
        if d <= last || d > u32::from(u16::MAX) {
            return Err(bad(what));
        }
        last = d;
    }
    Ok(())
}

/// The amount rules: ascending dimensions, each a `LimitValue` record form, `Disabled` only where `disabled_ok`.
fn check_amounts(amounts: &[GrantAmount], disabled_ok: bool) -> Result<(), MdCodecError> {
    ascending(
        amounts.iter().map(|a| a.dimension),
        "grant amount dimensions are not strictly ascending codes in 1..=0xFFFF",
    )?;
    for a in amounts {
        // SEAM-21 INV-ADM-16: tag 0 and every unregistered tag are refused, never read as a default
        tagged_form(&a.amount, "grant amount is not a LimitValue record form")?;
        // SEAM-21 INV-ADM-16: §3.8.1 a grant uses Max or UnlimitedWithinParent; only an envelope may say Disabled
        if !disabled_ok && a.amount.as_slice() == LIMIT_DISABLED {
            return Err(bad("a grant amount is Disabled"));
        }
    }
    Ok(())
}

impl Body for BudgetGrant {
    const SCHEMA_ID: u16 = BUDGET_GRANT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.grant_id, "grant_id is not a 16-byte non-zero id")?;
        // (fail closed: kind 0x00 SystemGuaranteeLedger has no writer in this release; S4.19 T3 user grant writes the
        // 0x04 PrincipalEnvelope beside a 0x02 issue)
        let (namespace, user) = match u8::try_from(self.grant_kind) {
            Ok(GRANT_KIND_NAMESPACE) => (true, false),
            Ok(GRANT_KIND_PRINCIPAL_NAMESPACE) => (true, true),
            Ok(GRANT_KIND_TENANT_ENVELOPE) => (false, false),
            Ok(GRANT_KIND_PRINCIPAL_ENVELOPE) => (false, true),
            _ => return Err(bad("grant_kind is not 0x01, 0x02, 0x03 or 0x04")),
        };
        let envelope = !namespace;
        id(
            &self.tenant_id,
            "grant tenant_id is not a 16-byte non-zero id",
        )?;
        id_or_zero(
            &self.namespace_id,
            namespace,
            "grant namespace_id does not match its kind",
        )?;
        id_or_zero(&self.user_id, user, "grant user_id does not match its kind")?;
        if self.grant_generation == 0 {
            return Err(bad("grant_generation is 0"));
        }
        if self.fence == 0 {
            return Err(bad("grant fence is 0"));
        }
        if !(GRANT_STATE_ISSUED..=GRANT_STATE_RECLAIMED).contains(&self.state) {
            return Err(bad("grant state is not 1..=4"));
        }
        check_amounts(&self.amounts, envelope)?;
        // pending amounts exist only while Reclaiming
        if self.state != GRANT_STATE_RECLAIMING && !self.pending.is_empty() {
            return Err(bad("grant pending amounts outside Reclaiming"));
        }
        check_amounts(&self.pending, envelope)?;
        // guarantees: envelopes and namespace grants only
        if user && !self.guaranteed.is_empty() {
            return Err(bad("a principal grant carries guarantees"));
        }
        ascending(
            self.guaranteed.iter().map(|g| g.dimension),
            "grant guarantee dimensions are not strictly ascending codes in 1..=0xFFFF",
        )?;
        if self.guaranteed.iter().any(|g| g.bytes == 0) {
            return Err(bad("a zero guarantee"));
        }
        // burst, allowed classes and the service class are the envelope's
        if !envelope
            && (!self.burst.is_empty()
                || !self.allowed_classes.is_empty()
                || self.service_class != 0)
        {
            return Err(bad("a grant carries envelope-only fields"));
        }
        if !self.burst.is_empty() {
            tagged_form(&self.burst, "grant burst is not a BurstPolicy record form")?;
        }
        if self.allowed_classes.len() > MAX_ALLOWED_CLASSES {
            return Err(bad("more than 16 allowed classes"));
        }
        Ok(())
    }
}

impl Body for GrantInstance {
    const SCHEMA_ID: u16 = GRANT_INSTANCE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // an envelope is never installed in a namespace (fail closed: only the two grant kinds)
        if self.grant_kind != u32::from(GRANT_KIND_NAMESPACE)
            && self.grant_kind != u32::from(GRANT_KIND_PRINCIPAL_NAMESPACE)
        {
            return Err(bad("instance grant_kind is not 0x01 or 0x02"));
        }
        id(
            &self.grant_id,
            "instance grant_id is not a 16-byte non-zero id",
        )?;
        if self.grant_generation == 0 {
            return Err(bad("instance grant_generation is 0"));
        }
        if self.fence == 0 {
            return Err(bad("instance fence is 0"));
        }
        if !(INSTANCE_STATE_ACTIVE..=INSTANCE_STATE_RELEASED).contains(&self.state) {
            return Err(bad("instance state is not 1..=4"));
        }
        check_amounts(&self.amounts, false)
    }
}

#[cfg(test)]
#[path = "budget_grant_tests.rs"]
mod tests;
