//! SEAM-03 Deployment records: the DeploymentDescriptor `0x01` (its v1 body carries the metadata layout, D37 key
//! layout K-1, `schema_id` 0x031A) and §3.6.9's MVCC GC coordination (§3.14): SafePoint `0x02`, RegistrationEpoch `0x03`,
//! GcCoordinatorLease `0x04` and ProtectedTimestampLease `0x05`, body v1 (`schemas/records/md/deployment-gc.v1.proto`,
//! `schema_id` 0x0314-0x0317), their keys (Deployment domain `0x40`, §3.4.7) and their stored values (§3.5 header,
//! owner all-zero, `value_protection` none). Decoding is wire decode, the canonical re-encode check (R4), then
//! [`Body::check`]; every refusal is `MD_VALUE_MALFORMED` (or the key/value codec's own code).
//!
//! Pilot status (the NamespaceFence pattern): the §3.6.11 table rows, the generated `key-layout.v1.toml` `schemas`
//! entries and reference-laid golden fixtures are owed with the seam text (the daily docs PR); until then the `.proto`
//! and this file are the definition of the bytes. Only CP-019's GC coordinator and broker lease read or write them.

use super::publication::{Body, bad, decode_body, encode_body, id, opt_id, required_enum};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The family tags (§3.4.7).
pub const FAMILY_DEPLOYMENT_DESCRIPTOR: u8 = 0x01;
pub const FAMILY_SAFE_POINT: u8 = 0x02;
pub const FAMILY_REGISTRATION_EPOCH: u8 = 0x03;
pub const FAMILY_GC_COORDINATOR_LEASE: u8 = 0x04;
pub const FAMILY_PROTECTED_TS_LEASE: u8 = 0x05;

/// `schema_version` of every body here.
pub const DEPLOYMENT_GC_SCHEMA_VERSION: u16 = 1;

/// `last_gc_call_outcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum GcCallOutcome {
    Unspecified = 0,
    NoneYet = 1,
    Ok = 2,
    PdNewer = 3,
    Failed = 4,
}

/// `owner_scope` of a lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum OwnerScopeKind {
    Unspecified = 0,
    Namespace = 1,
    Infrastructure = 2,
    Administrative = 3,
    Deployment = 4,
}

/// `kind` of a lease (§3.14 table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum LeaseKind {
    Unspecified = 0,
    BrokerInstance = 1,
    SnapshotInventory = 2,
    BackupReader = 3,
    IndexBuild = 4,
    GcSnapshot = 5,
    Changefeed = 6,
    Export = 7,
    Restore = 8,
}

/// `state` of a lease (§3.14 state machine).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum LeaseState {
    Unspecified = 0,
    Active = 1,
    Expired = 2,
    Fenced = 3,
    Released = 4,
}

/// SEAM-02 §3.7 `InstanceRef`: a process instance and its generation.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct InstanceRef {
    #[prost(bytes = "vec", tag = "1")]
    pub instance_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub generation: u64,
}

impl InstanceRef {
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.instance_id,
            "holder_instance.instance_id is not a 16-byte non-zero id",
        )?;
        if self.generation == 0 {
            return Err(bad("holder_instance.generation is 0"));
        }
        Ok(())
    }
}

fn instance(i: Option<&InstanceRef>) -> Result<&InstanceRef, MdCodecError> {
    let i = i.ok_or_else(|| bad("holder_instance is absent"))?;
    i.check()?;
    Ok(i)
}

/// SafePoint `0x02` v1.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SafePoint {
    #[prost(uint64, tag = "1")]
    pub safe_point_ts: u64,
    #[prost(uint64, tag = "2")]
    pub coordinator_epoch: u64,
    #[prost(int64, tag = "3")]
    pub advanced_at_ns: i64,
    #[prost(enumeration = "GcCallOutcome", tag = "4")]
    pub last_gc_call_outcome: i32,
}

impl Body for SafePoint {
    const SCHEMA_ID: u16 = 0x0314;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.safe_point_ts == 0 {
            return Err(bad("safe_point_ts is 0"));
        }
        if self.coordinator_epoch == 0 {
            return Err(bad("coordinator_epoch is 0"));
        }
        required_enum::<GcCallOutcome>(
            self.last_gc_call_outcome,
            "last_gc_call_outcome is not listed",
        )?;
        Ok(())
    }
}

/// The metadata layout a deployment's records use: only [`METADATA_LAYOUT_GROUPED`] is served. 2 = D37 K1 (the
/// ObjectGroup `0xE7` for the version rows); 3 = D37 K2 (ManifestPage `0x20` and RecordDirectory `0x22` grouped too,
/// RecordOwner `0x2B` intents). A K1 store has plain `0x20`/`0x22` rows and no intents, so a K2 broker refuses it
/// (XO ruling, 8 November 2026): its sweep would read every live record of such a store as an orphan.
pub const METADATA_LAYOUT_GROUPED: u32 = 3;

/// DeploymentDescriptor `0x01` v1 (`schema_id` 0x031A, D37 K-1; 0x0318/0x0319 are PluginBinding's, #1347): the
/// deployment's metadata layout, written once by the first broker start (or bed seed) on an empty store and checked at every broker start. 1 = the per-family layout
/// before K1, 2 = ObjectGroup `0xE7`; 0 is refused (never read as a default). §3.4.7's other descriptor fields
/// (deployment ID, schema write ceilings, required capabilities) take later field numbers.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DeploymentDescriptor {
    #[prost(uint32, tag = "1")]
    pub metadata_layout: u32,
}

impl Body for DeploymentDescriptor {
    const SCHEMA_ID: u16 = 0x031A;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.metadata_layout == 0 {
            return Err(bad("metadata_layout is 0"));
        }
        Ok(())
    }
}

/// RegistrationEpoch `0x03` v1.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RegistrationEpoch {
    #[prost(uint64, tag = "1")]
    pub counter: u64,
}

impl Body for RegistrationEpoch {
    const SCHEMA_ID: u16 = 0x0315;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.counter == 0 {
            return Err(bad("counter is 0"));
        }
        Ok(())
    }
}

/// GcCoordinatorLease `0x04` v1.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GcCoordinatorLease {
    #[prost(message, optional, tag = "1")]
    pub holder_instance: Option<InstanceRef>,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(uint64, tag = "3")]
    pub expires_at_tso_ms: u64,
}

impl Body for GcCoordinatorLease {
    const SCHEMA_ID: u16 = 0x0316;
    fn check(&self) -> Result<(), MdCodecError> {
        instance(self.holder_instance.as_ref())?;
        if self.epoch == 0 {
            return Err(bad("epoch is 0"));
        }
        if self.expires_at_tso_ms == 0 {
            return Err(bad("expires_at_tso_ms is 0"));
        }
        Ok(())
    }
}

/// ProtectedTimestampLease `0x05` v1.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ProtectedTimestampLease {
    #[prost(bytes = "vec", tag = "1")]
    pub lease_id: Vec<u8>,
    #[prost(enumeration = "OwnerScopeKind", tag = "2")]
    pub owner_scope: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub owner_tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub owner_namespace: Vec<u8>,
    #[prost(enumeration = "LeaseKind", tag = "5")]
    pub kind: i32,
    #[prost(uint64, tag = "6")]
    pub protected_ts: u64,
    #[prost(uint64, tag = "7")]
    pub registered_ts: u64,
    #[prost(uint64, tag = "8")]
    pub expires_at_tso_ms: u64,
    #[prost(uint64, tag = "9")]
    pub max_until_tso_ms: u64,
    #[prost(message, optional, tag = "10")]
    pub holder_instance: Option<InstanceRef>,
    #[prost(uint64, tag = "11")]
    pub holder_epoch: u64,
    #[prost(enumeration = "LeaseState", tag = "12")]
    pub state: i32,
    #[prost(bytes = "vec", tag = "13")]
    pub job_id: Vec<u8>,
}

impl ProtectedTimestampLease {
    /// The decoded `state` (a checked body always has a listed one).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn lease_state(&self) -> Result<LeaseState, MdCodecError> {
        required_enum(self.state, "state is not listed")
    }

    /// The decoded `kind`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn lease_kind(&self) -> Result<LeaseKind, MdCodecError> {
        required_enum(self.kind, "kind is not listed")
    }
}

impl Body for ProtectedTimestampLease {
    const SCHEMA_ID: u16 = 0x0317;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.lease_id, "lease_id is not a 16-byte non-zero id")?;
        let scope: OwnerScopeKind = required_enum(self.owner_scope, "owner_scope is not listed")?;
        match scope {
            OwnerScopeKind::Namespace => {
                id(
                    &self.owner_tenant,
                    "a namespace owner needs a 16-byte owner_tenant",
                )?;
                id(
                    &self.owner_namespace,
                    "a namespace owner needs a 16-byte owner_namespace",
                )?;
            }
            OwnerScopeKind::Administrative => {
                opt_id(
                    &self.owner_tenant,
                    "owner_tenant is not a 16-byte non-zero id",
                )?;
                if !self.owner_namespace.is_empty() {
                    return Err(bad("an administrative owner has no owner_namespace"));
                }
            }
            _ => {
                if !self.owner_tenant.is_empty() || !self.owner_namespace.is_empty() {
                    return Err(bad(
                        "only a namespace or administrative owner names a tenant",
                    ));
                }
            }
        }
        let kind = self.lease_kind()?;
        self.lease_state()?;
        if self.protected_ts == 0 || self.registered_ts == 0 {
            return Err(bad("protected_ts and registered_ts are never 0"));
        }
        if self.expires_at_tso_ms == 0 {
            return Err(bad("expires_at_tso_ms is 0"));
        }
        let no_max = self.max_until_tso_ms == 0;
        if no_max != (kind == LeaseKind::BrokerInstance)
            || (!no_max && self.max_until_tso_ms < self.expires_at_tso_ms)
        {
            return Err(bad(
                "max_until_tso_ms is 0 exactly for a broker instance lease, else at least expires_at_tso_ms",
            ));
        }
        instance(self.holder_instance.as_ref())?;
        opt_id(&self.job_id, "job_id is not a 16-byte non-zero id")?;
        Ok(())
    }
}

/// A body stored under one fixed Deployment-domain family.
pub trait DeploymentBody: Body {
    const FAMILY: u8;
}

impl DeploymentBody for DeploymentDescriptor {
    const FAMILY: u8 = FAMILY_DEPLOYMENT_DESCRIPTOR;
}
impl DeploymentBody for SafePoint {
    const FAMILY: u8 = FAMILY_SAFE_POINT;
}
impl DeploymentBody for RegistrationEpoch {
    const FAMILY: u8 = FAMILY_REGISTRATION_EPOCH;
}
impl DeploymentBody for GcCoordinatorLease {
    const FAMILY: u8 = FAMILY_GC_COORDINATOR_LEASE;
}
impl DeploymentBody for ProtectedTimestampLease {
    const FAMILY: u8 = FAMILY_PROTECTED_TS_LEASE;
}

fn singleton(family: u8) -> Result<Vec<u8>, MdCodecError> {
    KeyBuf::deployment(family).finish()
}

/// The DeploymentDescriptor key `01 40 01`.
///
/// # Errors
/// The key codec's refusal (never, for this fixed key).
pub fn deployment_descriptor_key() -> Result<Vec<u8>, MdCodecError> {
    singleton(FAMILY_DEPLOYMENT_DESCRIPTOR)
}

/// The SafePoint key `01 40 02`.
///
/// # Errors
/// The key codec's refusal (never, for this fixed key).
pub fn safe_point_key() -> Result<Vec<u8>, MdCodecError> {
    singleton(FAMILY_SAFE_POINT)
}

/// The RegistrationEpoch key `01 40 03`.
///
/// # Errors
/// The key codec's refusal (never, for this fixed key).
pub fn registration_epoch_key() -> Result<Vec<u8>, MdCodecError> {
    singleton(FAMILY_REGISTRATION_EPOCH)
}

/// The GcCoordinatorLease key `01 40 04`.
///
/// # Errors
/// The key codec's refusal (never, for this fixed key).
pub fn coordinator_lease_key() -> Result<Vec<u8>, MdCodecError> {
    singleton(FAMILY_GC_COORDINATOR_LEASE)
}

/// The ProtectedTimestampLease key `01 40 05 lease_id[16]`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for an all-zero `lease_id`.
pub fn lease_key(lease_id: &[u8; 16]) -> Result<Vec<u8>, MdCodecError> {
    let mut k = KeyBuf::deployment(FAMILY_PROTECTED_TS_LEASE);
    k.id(lease_id)?;
    k.finish()
}

/// The half-open range `[01 40 05, 01 40 06)` holding every ProtectedTimestampLease (SEAM-03 INV-MD-07: both ends
/// inside the family).
///
/// # Errors
/// The key codec's refusal (never, for these fixed keys).
pub fn lease_range() -> Result<(Vec<u8>, Vec<u8>), MdCodecError> {
    Ok((
        singleton(FAMILY_PROTECTED_TS_LEASE)?,
        singleton(FAMILY_PROTECTED_TS_LEASE + 1)?,
    ))
}

/// The stored value of `body` at `key` with `record_revision` `revision` (1 for a new record).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside `B`'s Deployment family or a body breaking its rules.
pub fn encode_record<B: DeploymentBody>(
    key: &[u8],
    body: &B,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = deployment_header::<B>(key)?;
    let h = ValueHeader {
        domain: DomainClass::Deployment,
        family: B::FAMILY,
        protection: ValueProtection::None,
        schema_id: B::SCHEMA_ID,
        schema_version: DEPLOYMENT_GC_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The body and `record_revision` of the stored `bytes` at `key`: the §3.5 header (domain, family, owner, CRC), this
/// body's `schema_id` and version, `value_protection` none, no flags, then the body rules. A ProtectedTimestampLease
/// must also name the key's `lease_id`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` (or the value codec's code) for anything else.
pub fn decode_record<B: DeploymentBody>(
    key: &[u8],
    bytes: &[u8],
) -> Result<(B, u64), MdCodecError> {
    let kh = deployment_header::<B>(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != B::SCHEMA_ID
        || v.header.schema_version != DEPLOYMENT_GC_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a deployment GC record with another schema, protection or flags",
        ));
    }
    let body: B = decode_body(&v.body)?;
    Ok((body, v.header.record_revision))
}

/// A lease and its revision from the stored `bytes` at `key`, checking the body's `lease_id` against the key (R9).
///
/// # Errors
/// As [`decode_record`], or `MD_VALUE_MALFORMED` for a `lease_id` other than the key's.
pub fn decode_lease(
    key: &[u8],
    bytes: &[u8],
) -> Result<(ProtectedTimestampLease, u64), MdCodecError> {
    let (lease, rev) = decode_record::<ProtectedTimestampLease>(key, bytes)?;
    let (_, r) = read_header(key)?;
    if r.remaining() != lease.lease_id.as_slice() {
        return Err(bad("lease_id is not the key's"));
    }
    Ok((lease, rev))
}

fn deployment_header<B: DeploymentBody>(key: &[u8]) -> Result<KeyHeader, MdCodecError> {
    let (kh, r) = read_header(key)?;
    let tuple = r.remaining();
    let tuple_ok = if B::FAMILY == FAMILY_PROTECTED_TS_LEASE {
        tuple.len() == 16
    } else {
        tuple.is_empty()
    };
    if kh.domain != DomainClass::Deployment || kh.family != B::FAMILY || !tuple_ok {
        return Err(bad("a key outside the record's Deployment family"));
    }
    Ok(kh)
}

#[cfg(test)]
#[path = "deployment_gc_tests.rs"]
mod tests;
