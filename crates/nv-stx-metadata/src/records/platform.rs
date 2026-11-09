//! The value bodies v1 of infrastructure family `0x10` (SEAM-03 §3.4.5; SEAM-26 §3.6): [`PlatformResourceOwnership`]
//! (`schema_id` 0x1A01, the SEAM-26 §3.5 `ResourceOwnershipRecord`) and [`OwnerCatalogEntry`] (0x1A02, the §3.4
//! `OwnerRecord`, kind `0xFF01`), mirroring `schemas/records/md/nvp/platform-ownership.v1.proto`. SEAM-26 owns the
//! meaning and the `schema_id` (high byte 0x1A = seam 26, SEAM-03 §3.5); MD owns the bytes. Never CBOR here.
//!
//! Hand-written from the `.proto` and held to it by the golden fixtures in
//! `schemas/records/nvp/fixtures/platform-ownership-bodies/v1/` (laid without a protobuf library by
//! `tools/fixture-ref/nvp_platform_ownership.py`; CT-NVP-01). Decoding is [`super::publication::decode_body`]: wire
//! decode, the canonical re-encode check (R4), then [`Body::check`]. Keys: [`ownership_key`] and [`owner_catalog_key`].
//!
//! The store path (who reads and writes family `0x10`, SEAM-26 OD-NVP-01's cluster-desired level) is not here.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;
use crate::key::KeyBuf;
use nv_stx_types::ServiceRole;
use nv_stx_types::platform::{OwnerId, PlatformResourceKind, ResourceId, Selector};

/// `schema_version` of both bodies.
pub const PLATFORM_OWNERSHIP_SCHEMA_VERSION: u16 = 1;
/// The family tag in the infrastructure domain.
pub const FAMILY_PLATFORM_RESOURCE_OWNERSHIP: u8 = 0x10;
/// The registry-metadata kind under which owner-catalogue entries are keyed (SEAM-26 §3.6).
pub const OWNER_CATALOG_KIND: u16 = 0xFF01;
/// The most delegations one record holds (SEAM-26 §3.5).
pub const MAX_DELEGATIONS: usize = 16;
/// The longest SEAM-18 `AuditRef` (SEAM-08 `AuditEvidence.persisted`).
pub const MAX_AUDIT_REF: usize = 128;
/// The longest opaque observer, observation or installation reference this mirror carries (owner decision until
/// their owning sections fix a shape).
pub const MAX_OPAQUE_REF: usize = 64;
/// The most `ObservationRef`s in a dispute (SEAM-26 §3.20).
pub const MAX_DISPUTE_EVIDENCE: usize = 16;

/// The SEAM-26 §3.16 `LifecycleOpId` catalogue a delegation may name, in byte order. `containment.*` runs only through
/// an `EnforcementProposal` (§3.20) and is never delegated.
pub const LIFECYCLE_OPS: [&str; 11] = [
    "card.power-cycle",
    "device.reset",
    "evidence.collect",
    "firmware.activate",
    "firmware.stage",
    "inventory.read",
    "network.apply-requirements",
    "os.reprovision",
    "readiness.read",
    "task.observe",
    "vendor-service.restart",
];

/// SEAM-26 §3.5 `OwnershipState` (its own codes: `Unassigned` is 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum OwnershipState {
    Unassigned = 0,
    Assigned = 1,
    Disputed = 2,
    OwnerUnavailable = 3,
    Releasing = 4,
    Retired = 5,
}

/// SEAM-26 §3.5 `DelegationState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum DelegationState {
    Unspecified = 0,
    Active = 1,
    Revoking = 2,
    Revoked = 3,
}

/// SEAM-26 §3.4 `OwnerKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum OwnerKind {
    Unspecified = 0,
    NvStx = 1,
    OperatorManual = 2,
    PlatformOs = 3,
    ExternalController = 4,
}

/// SEAM-26 §3.4 / §3.25 `TrustBoundaryDecl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum TrustBoundary {
    Unspecified = 0,
    Baseline = 1,
    InsideKmsBoundary = 2,
}

/// An arm with no fields.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Empty {}

/// §3.5 `OwnerBasis`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OwnerBasis {
    #[prost(oneof = "Basis", tags = "1, 2")]
    pub basis: Option<Basis>,
}

/// The arms of [`OwnerBasis`].
#[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
pub enum Basis {
    #[prost(message, tag = "1")]
    AdministratorAssigned(AdministratorAssigned),
    #[prost(message, tag = "2")]
    DesiredState(DesiredState),
}

/// An administrator's assignment and its approval.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AdministratorAssigned {
    #[prost(bytes = "vec", tag = "1")]
    pub approval: Vec<u8>,
}

/// Signed desired configuration (SEAM-26 §3.6).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DesiredState {
    #[prost(uint64, tag = "1")]
    pub config_generation: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub signed_digest: Vec<u8>,
}

/// §3.5 `ServiceRoleRef`: a SEAM-02 `ServiceRole` and a qualifier (`cp-014`, `evidence`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServiceRoleRef {
    #[prost(uint32, tag = "1")]
    pub role: u32,
    #[prost(string, tag = "2")]
    pub qualifier: String,
}

/// §3.5 `DelegatedRights`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DelegatedRights {
    #[prost(oneof = "Rights", tags = "1, 2, 3, 4, 5")]
    pub rights: Option<Rights>,
}

/// The arms of [`DelegatedRights`].
#[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
pub enum Rights {
    #[prost(message, tag = "1")]
    Observe(Empty),
    #[prost(message, tag = "2")]
    Use(Empty),
    #[prost(message, tag = "3")]
    Allocate(Allocate),
    #[prost(message, tag = "4")]
    Operate(Operate),
    #[prost(message, tag = "5")]
    Own(Empty),
}

/// `Allocate { quota }`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Allocate {
    #[prost(uint32, tag = "1")]
    pub quota: u32,
}

/// `Operate { ops }`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Operate {
    #[prost(string, repeated, tag = "1")]
    pub ops: Vec<String>,
}

/// §3.5 `Delegation`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Delegation {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(uint32, tag = "2")]
    pub version: u32,
    #[prost(uint32, tag = "3")]
    pub delegate: u32,
    #[prost(message, optional, tag = "4")]
    pub delegate_role: Option<ServiceRoleRef>,
    #[prost(message, optional, tag = "5")]
    pub rights: Option<DelegatedRights>,
    #[prost(string, tag = "6")]
    pub sub_selector: String,
    #[prost(uint64, optional, tag = "7")]
    pub not_after_ms: Option<u64>,
    #[prost(enumeration = "DelegationState", tag = "8")]
    pub state: i32,
    #[prost(uint32, tag = "9")]
    pub granted_by: u32,
    #[prost(bytes = "vec", tag = "10")]
    pub approval: Vec<u8>,
}

/// §3.5 `ControllerObservation`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ControllerObservation {
    #[prost(bytes = "vec", tag = "1")]
    pub observer: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub observed_boottime_ns: u64,
    #[prost(string, tag = "3")]
    pub controller_hint: String,
    #[prost(bool, tag = "4")]
    pub consistent_with_owner: bool,
}

/// §3.5 `Dispute`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Dispute {
    #[prost(uint64, tag = "1")]
    pub since_boottime_ns: u64,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub evidence: Vec<Vec<u8>>,
    #[prost(string, tag = "3")]
    pub competing_hint: String,
}

/// §3.5 `RecordScope`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RecordScope {
    #[prost(oneof = "Scope", tags = "1, 2")]
    pub scope: Option<Scope>,
}

/// The arms of [`RecordScope`].
#[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
pub enum Scope {
    #[prost(message, tag = "1")]
    NodeLocal(Empty),
    #[prost(message, tag = "2")]
    ClusterDesired(ClusterDesired),
}

/// `ClusterDesired { config_generation }`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ClusterDesired {
    #[prost(uint64, tag = "1")]
    pub config_generation: u64,
}

/// `schema_id` 0x1A01: SEAM-26 §3.5 `ResourceOwnershipRecord`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PlatformResourceOwnership {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub resource: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    #[prost(enumeration = "OwnershipState", tag = "4")]
    pub state: i32,
    #[prost(uint32, tag = "5")]
    pub owner: u32,
    #[prost(message, optional, tag = "6")]
    pub basis: Option<OwnerBasis>,
    #[prost(message, repeated, tag = "7")]
    pub delegations: Vec<Delegation>,
    #[prost(message, optional, tag = "8")]
    pub observation: Option<ControllerObservation>,
    #[prost(message, optional, tag = "9")]
    pub dispute: Option<Dispute>,
    #[prost(message, optional, tag = "10")]
    pub scope: Option<RecordScope>,
    #[prost(bool, tag = "11")]
    pub qualification_eligible: bool,
    #[prost(bytes = "vec", tag = "12")]
    pub updated_by: Vec<u8>,
}

/// `schema_id` 0x1A02: SEAM-26 §3.4 `OwnerRecord`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OwnerCatalogEntry {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(enumeration = "OwnerKind", tag = "2")]
    pub kind: i32,
    #[prost(string, tag = "3")]
    pub product: String,
    #[prost(string, tag = "4")]
    pub instance: String,
    #[prost(bytes = "vec", tag = "5")]
    pub adapter: Vec<u8>,
    #[prost(enumeration = "TrustBoundary", tag = "6")]
    pub trust_boundary: i32,
    #[prost(string, tag = "7")]
    pub runbook_ref: String,
    #[prost(uint64, tag = "8")]
    pub revision: u64,
}

// --- rules ----------------------------------------------------------------------------------------------------------

fn sized(b: &[u8], lo: usize, hi: usize, what: &'static str) -> Result<(), MdCodecError> {
    if (lo..=hi).contains(&b.len()) {
        Ok(())
    } else {
        Err(bad(what))
    }
}

fn audit_ref(b: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    sized(b, 1, MAX_AUDIT_REF, what)
}

fn owner_id(v: u32, what: &'static str) -> Result<OwnerId, MdCodecError> {
    u16::try_from(v)
        .ok()
        .and_then(|v| OwnerId::new(v).ok())
        .ok_or(bad(what))
}

/// `[a-z0-9-]`, `lo..=hi` bytes.
fn label(s: &str, lo: usize, hi: usize, what: &'static str) -> Result<(), MdCodecError> {
    let ok = (lo..=hi).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok { Ok(()) } else { Err(bad(what)) }
}

fn enum_code<E: TryFrom<i32>>(v: i32, what: &'static str) -> Result<E, MdCodecError> {
    E::try_from(v).map_err(|_| bad(what))
}

impl PlatformResourceOwnership {
    /// The resource the body names: `node_id[16] || selector`, checked canonical (SEAM-26 §3.2).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a short resource, an all-zero node or a non-canonical selector.
    pub fn resource_id(&self) -> Result<ResourceId, MdCodecError> {
        // 16 node bytes and a 1-200 byte selector: 17-216 bytes (SEAM-26 §3.5 key 2).
        sized(
            &self.resource,
            17,
            216,
            "resource is not node_id || selector",
        )?;
        let (node, sel) = self.resource.split_at(16);
        id(node, "resource node_id")?;
        let node = <[u8; 16]>::try_from(node).map_err(|_| bad("resource node_id"))?;
        let node =
            nv_stx_types::id::NodeId::from_bytes(node).map_err(|_| bad("resource node_id"))?;
        let sel = core::str::from_utf8(sel).map_err(|_| bad("resource selector"))?;
        let selector =
            Selector::parse(sel).map_err(|_| bad("resource selector is not canonical"))?;
        Ok(ResourceId { node, selector })
    }

    /// The resource kind.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a code outside the SEAM-26 §3.2 registry.
    pub fn resource_kind(&self) -> Result<PlatformResourceKind, MdCodecError> {
        u16::try_from(self.kind)
            .ok()
            .and_then(|k| PlatformResourceKind::from_code(k).ok())
            .ok_or(bad("kind is not a registered PlatformResourceKind"))
    }
}

fn check_delegation(d: &Delegation, owner: u32) -> Result<(), MdCodecError> {
    if d.version == 0 {
        return Err(bad("delegation version starts at 1"));
    }
    owner_id(d.delegate, "delegate is not an OwnerId")?;
    if let Some(r) = &d.delegate_role {
        let code = u16::try_from(r.role).map_err(|_| bad("delegate_role role"))?;
        ServiceRole::from_code(code).map_err(|_| bad("delegate_role is not a ServiceRole"))?;
        label(&r.qualifier, 1, 32, "delegate_role qualifier")?;
    }
    match d.rights.as_ref().and_then(|r| r.rights.as_ref()) {
        None => return Err(bad("delegation has no rights")),
        Some(Rights::Allocate(a)) if a.quota == 0 => return Err(bad("Allocate quota 0")),
        Some(Rights::Operate(o)) => {
            if o.ops.is_empty() || o.ops.len() > LIFECYCLE_OPS.len() {
                return Err(bad("Operate names no op"));
            }
            if !o.ops.windows(2).all(|w| matches!(w, [a, b] if a < b)) {
                return Err(bad("Operate ops are not strictly ascending"));
            }
            if !o.ops.iter().all(|op| LIFECYCLE_OPS.contains(&op.as_str())) {
                return Err(bad("Operate op is not in the LifecycleOpId catalogue"));
            }
        }
        Some(_) => {}
    }
    if !d.sub_selector.is_empty() {
        let ok = d.sub_selector.len() <= 128
            && d.sub_selector.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b':' | b'.' | b'/' | b'_' | b'%' | b'-')
            });
        if !ok {
            return Err(bad("sub_selector outside the selector set"));
        }
    }
    let state: DelegationState = enum_code(d.state, "delegation state")?;
    if state == DelegationState::Unspecified {
        return Err(bad("delegation state 0"));
    }
    // SEAM-26 INV-NVP-01: only the record owner grants a delegation; nv-stx never self-delegates
    if d.granted_by != owner {
        return Err(bad("delegation granted_by is not the record owner"));
    }
    audit_ref(&d.approval, "delegation approval")
}

impl Body for PlatformResourceOwnership {
    const SCHEMA_ID: u16 = 0x1A01;

    fn check(&self) -> Result<(), MdCodecError> {
        let kind = self.resource_kind()?;
        let rid = self.resource_id()?;
        if !kind.admits(&rid.selector) {
            return Err(bad("kind does not name the selector's resource"));
        }
        if self.generation == 0 {
            return Err(bad("generation starts at 1"));
        }
        let state: OwnershipState = enum_code(self.state, "state is not an OwnershipState")?;
        // SEAM-26 INV-NVP-01: OwnerId(0) only while Unassigned, exactly one owner otherwise
        if state == OwnershipState::Unassigned {
            if self.owner != 0 {
                return Err(bad("an Unassigned record names an owner"));
            }
        } else {
            owner_id(self.owner, "owner is not an OwnerId")?;
        }
        match self.basis.as_ref().and_then(|b| b.basis.as_ref()) {
            None => return Err(bad("no basis")),
            Some(Basis::AdministratorAssigned(a)) => audit_ref(&a.approval, "basis approval")?,
            Some(Basis::DesiredState(d)) => {
                if d.config_generation == 0 {
                    return Err(bad("desired config_generation 0"));
                }
                sized(&d.signed_digest, 32, 32, "signed_digest is not 32 bytes")?;
            }
        }
        if self.delegations.len() > MAX_DELEGATIONS {
            return Err(bad("more than 16 delegations"));
        }
        let mut ids: Vec<u32> = self.delegations.iter().map(|d| d.id).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(bad("two delegations share an id"));
        }
        for d in &self.delegations {
            check_delegation(d, self.owner)?;
        }
        if let Some(o) = &self.observation {
            sized(&o.observer, 1, MAX_OPAQUE_REF, "observation observer")?;
            sized(o.controller_hint.as_bytes(), 0, 128, "controller_hint")?;
        }
        match (&self.dispute, state == OwnershipState::Disputed) {
            (Some(d), true) => {
                if !(1..=MAX_DISPUTE_EVIDENCE).contains(&d.evidence.len()) {
                    return Err(bad("dispute evidence count"));
                }
                for e in &d.evidence {
                    sized(e, 1, MAX_OPAQUE_REF, "dispute evidence ref")?;
                }
                sized(d.competing_hint.as_bytes(), 1, 128, "competing_hint")?;
            }
            (None, false) => {}
            _ => return Err(bad("dispute is present exactly when Disputed")),
        }
        match self.scope.as_ref().and_then(|s| s.scope.as_ref()) {
            None => return Err(bad("no scope")),
            Some(Scope::ClusterDesired(c)) if c.config_generation == 0 => {
                return Err(bad("cluster-desired config_generation 0"));
            }
            Some(_) => {}
        }
        audit_ref(&self.updated_by, "updated_by")
    }
}

impl Body for OwnerCatalogEntry {
    const SCHEMA_ID: u16 = 0x1A02;

    fn check(&self) -> Result<(), MdCodecError> {
        let id = owner_id(self.id, "id is not an OwnerId")?;
        let kind: OwnerKind = enum_code(self.kind, "kind")?;
        // OwnerIds 1-3 are nv-stx, operator-manual and platform-os (SEAM-26 §3.2); those kinds have no other id
        let reserved = match kind {
            OwnerKind::Unspecified => return Err(bad("kind 0")),
            OwnerKind::NvStx => Some(OwnerId::NV_STX),
            OwnerKind::OperatorManual => Some(OwnerId::OPERATOR_MANUAL),
            OwnerKind::PlatformOs => Some(OwnerId::PLATFORM_OS),
            OwnerKind::ExternalController => None,
        };
        let ok = match reserved {
            Some(r) => id == r,
            None => id.get() > OwnerId::PLATFORM_OS.get(),
        };
        if !ok {
            return Err(bad("OwnerId and OwnerKind disagree on a reserved ordinal"));
        }
        if !self.product.is_empty() {
            label(&self.product, 1, 48, "product is not an IntegrationId")?;
        }
        sized(self.instance.as_bytes(), 1, 128, "instance")?;
        sized(&self.adapter, 0, MAX_OPAQUE_REF, "adapter")?;
        let trust: TrustBoundary = enum_code(self.trust_boundary, "trust_boundary")?;
        if trust == TrustBoundary::Unspecified {
            return Err(bad("trust_boundary 0"));
        }
        sized(self.runbook_ref.as_bytes(), 0, 256, "runbook_ref")?;
        if self.revision == 0 {
            return Err(bad("revision starts at 1"));
        }
        Ok(())
    }
}

/// The family `0x10` key of a desired-ownership record: `01 10 10 <kind:u16 BE> esc(node_id || selector)` (SEAM-26
/// §3.6).
pub fn ownership_key(kind: PlatformResourceKind, resource: &ResourceId) -> KeyBuf {
    let mut k = KeyBuf::infrastructure(FAMILY_PLATFORM_RESOURCE_OWNERSHIP);
    k.u16(kind.code()).esc(&resource.key_bytes());
    k
}

/// The family `0x10` key of an owner-catalogue entry: `01 10 10 FF 01 esc(owner_id:u16 BE)` (SEAM-26 §3.6).
pub fn owner_catalog_key(owner: OwnerId) -> KeyBuf {
    let mut k = KeyBuf::infrastructure(FAMILY_PLATFORM_RESOURCE_OWNERSHIP);
    k.u16(OWNER_CATALOG_KIND).esc(&owner.get().to_be_bytes());
    k
}

impl PlatformResourceOwnership {
    /// Whether the body names the resource of `key` (the self-key check of a family `0x10` read).
    pub fn is_stored_under(&self, key: &[u8]) -> bool {
        match (self.resource_kind(), self.resource_id()) {
            (Ok(kind), Ok(rid)) => ownership_key(kind, &rid).as_bytes() == key,
            _ => false,
        }
    }
}

impl OwnerCatalogEntry {
    /// Whether the body names the owner of `key`.
    pub fn is_stored_under(&self, key: &[u8]) -> bool {
        owner_id(self.id, "id")
            .map(|id| owner_catalog_key(id).as_bytes() == key)
            .unwrap_or(false)
    }
}
