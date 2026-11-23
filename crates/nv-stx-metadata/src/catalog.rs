//! The metadata catalog (S1.23 P6; moved here from CP-019 by S1.23 P11): the one parser of the
//! `nv-stx.bed-metadata-source.v1` JSON document and the [`Catalog`] it builds. Pure: it reads bytes a caller already
//! holds, never a file, and verifies no signature (INV-MD-59).
//!
//! The document answers the adapter ports that have no record or API yet (SEAM-03 OD-MD-29): the endpoint directory
//! (SEAM-12 EndpointRecord `0x19`), the lb service assignments (SEAM-11 ServiceAssignment `0x0E`), the principal and
//! tenant mirror generations (OD-MD-24), the namespace owner (SEAM-14 §3.3), each namespace's `namespace_authority`
//! stand-in (OD-MD-36), the default bucket profile (explicit `none`, SEAM-07 OD-S3-28 (a)), the cluster's
//! `authority_id`, the ResolveRead holder map, the pool rows (SEAM-03 0.28) and, since P11, the lb's front endpoint
//! directory (the optional `endpoints[].front` object below). Each row still leaves with its owner's record or API.
//!
//! **Two doors, one parser.** [`Catalog::parse_unsigned`] reads a document under a caller's trust-domain gate; CP-019's bed
//! source uses it for the bed's unsigned file under a verified `dev-*` domain (and adds the ring members from 0600
//! key files). [`Catalog::from_verified`] is the product door's half after the signature: the caller has verified the
//! catalog with SEAM-13 `trust::verify_catalog` (the only verifier) under the root pin its trust bundle verified under,
//! and passes the verified generation and document with the bundle's values as plain arguments. It:
//! - refuses a floor of 0 and a generation below the floor ([`DocumentError::FloorRollback`]);
//! - refuses a document whose `trust_domain` is not the bundle's ([`DocumentError::TrustDomainMismatch`]) or whose
//!   `cluster` is not the bundle's cluster;
//! - refuses ring rows (`token_root`, `s3_credential_seal` and their `_active` keys): ring members come from SEAM-13
//!   §3.19 delivery, never from a file, so a product catalog holds no key and names no key file.
//!
//! **The document.** One JSON object, at most [`MAX_FILE_LEN`] bytes, unknown keys refused at every level:
//! `schema` (exactly [`SCHEMA`]), `trust_domain`, `cluster`, and the optional row lists `endpoints[]`, `assignments[]`,
//! `namespaces[]`, `holders[]`, `pools[]`, the bed-only ring rows and (S4.20) the bed-only `producers[]` rows
//! `{node, kind: "lb-relay", index, producer_id}`, which the product door refuses too, and (S4.32 S9) the optional
//! cluster-wide `protection` object `{ack_mode}` ([`AckMode`]: `two-sync`, the default when absent,
//! `one-sync-holders` or (S6.23 S2) `one-sync-windowed`; any other value refuses the document), which both doors read.
//! Each `endpoints[]` row is `endpoint`, `generation`, `tenant`, `namespace` and, optionally, `front`.
//!
//! **`endpoints[].front`** (S1.23 P11, the lb's half of the endpoint row): the S3 front end's binding of an SNI alias
//! to the row's endpoint. It is optional, so every earlier document stays valid; when present it is all or nothing,
//! with no default and no unknown key, and a missing or unknown key inside it refuses the whole document (a shape
//! refusal), never only the row:
//!
//! | Key | Value |
//! |---|---|
//! | `alias` | the DNS name the SNI is matched against: lowercase, 1..=253 bytes, labels of 1..=63 `a-z`, `0-9`, `-` with no leading or trailing `-`; no two rows share one |
//! | `signing_region` | the SigV4 region (SEAM-07 §3.6.4): 1..=32 printable ASCII bytes, no `/` |
//! | `state` | `pending`, `active`, `suspended` or `retired` |
//! | `policy_generation` | the advisory envelope `PolicyGeneration` (SEAM-08 §3.4), non-zero |
//!
//! A row with `front` must name a `namespaces[]` row: [`Catalog::front_endpoints`] carries that namespace's
//! `namespace_authority` values the lb's envelope needs (`profile_id`, `profile_version`, `namespace_epoch`,
//! `storage_format_version`). Every refusal names a key and a rule, never a value (no alias in an error).
// SEAM-03 INV-MD-61 OD-MD-29: every stand-in here leaves when its owner's record or API lands

use core::fmt;
use core::num::{NonZeroU16, NonZeroU64};
use std::path::PathBuf;

use nv_stx_types::generation::{
    EndpointGeneration, InstanceGeneration, NamespaceEpoch, PolicyGeneration, ProfileVersion,
    ProviderProfileGeneration,
};
use nv_stx_types::id::{
    ClusterId, EndpointId, InstanceId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId,
    ProducerId, TenantId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::TrustClass;
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::{Cbe, NamespaceScope, ProviderRef, Selection};
use serde::Deserialize;

use crate::lb_adapter::{
    MembershipFact, NamespaceAuthorityStandIn, PrincipalFacts, ReadAudit, SIGNING_REGION_MAX,
};

/// The schema name the document must carry.
pub const SCHEMA: &str = "nv-stx.bed-metadata-source.v1";
/// The largest file accepted (the bed's JSON file, or a signed catalog).
pub const MAX_FILE_LEN: u64 = 64 * 1024;
/// The most `pools[]` rows a document may list for ONE node. It equals nv-stx-storage's `config::MAX_POOLS` (the storage
/// node's pool bound); D9 E2b adds the cross-crate equality test in storage, which can see both. S6.29 H3: the bound is
/// per node (E4 documents list every holder's rows: 3 hosts x 8 drives is 24 rows); the whole document stays bounded by
/// [`MAX_FILE_LEN`].
pub const MAX_POOLS: usize = 16;

/// Why a document is refused. Each refusal names a key and a rule, never a value; the caller exits 78.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocumentError {
    /// The JSON does not parse as the schema, or names an unknown key. The parser's position only, never a value.
    Shape { line: usize, column: usize },
    /// A field breaks its rule.
    Field {
        key: &'static str,
        rule: &'static str,
    },
    /// ([`Catalog::from_verified`]) The verified generation is below the floor, or the floor is 0 (SEAM-13 INV-ID-12).
    FloorRollback,
    /// ([`Catalog::from_verified`]) The document's `trust_domain` is not the verified bundle's (SEAM-13 INV-ID-17).
    TrustDomainMismatch,
}

impl DocumentError {
    /// The SEAM-19 rule name of a configuration refusal (the storage precedent, `config.rs`), or the SEAM-13 code name
    /// of a trust refusal (`ID_FLOOR_ROLLBACK`, `ID_TRUST_DOMAIN_MISMATCH`).
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Shape { .. } => "DEP_CONFIG_UNKNOWN_KEY",
            Self::Field { .. } => "DEP_CONFIG_INVALID",
            Self::FloorRollback => "ID_FLOOR_ROLLBACK",
            Self::TrustDomainMismatch => "ID_TRUST_DOMAIN_MISMATCH",
        }
    }
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape { line, column } => write!(
                f,
                "not a {SCHEMA} document, or an unknown key (line {line}, column {column})"
            ),
            Self::Field { key, rule } => write!(f, "`{key}`: {rule}"),
            Self::FloorRollback | Self::TrustDomainMismatch => write!(
                f,
                "the node's trust domain refuses the metadata source: {}",
                self.rule()
            ),
        }
    }
}

impl std::error::Error for DocumentError {}

fn field(key: &'static str, rule: &'static str) -> DocumentError {
    DocumentError::Field { key, rule }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schema: String,
    trust_domain: String,
    cluster: String,
    #[serde(default)]
    endpoints: Vec<EndpointRow>,
    #[serde(default)]
    assignments: Vec<AssignmentRow>,
    #[serde(default)]
    namespaces: Vec<NamespaceRow>,
    #[serde(default)]
    token_root: Vec<TokenRootRow>,
    #[serde(default)]
    token_root_active: Option<u32>,
    #[serde(default)]
    s3_credential_seal: Vec<SealRow>,
    /// (S1.14 task 3) The `s3_credential_seal` member new secrets are sealed under, as `token_root_active` names the
    /// token ring's; absent means the bed seals nothing (a create is refused `AUZ_DEPENDENCY_UNAVAILABLE`).
    #[serde(default)]
    s3_credential_seal_active: Option<u32>,
    #[serde(default)]
    holders: Vec<HolderRow>,
    #[serde(default)]
    pools: Vec<PoolRow>,
    /// (S4.20 slice 1, bed only) The producer stand-in of `AppendMeterCheckpoint`'s acceptance rule; the product door
    /// refuses a document that has any.
    #[serde(default)]
    producers: Vec<ProducerRow>,
    /// (S4.32 S9) The cluster's protection settings, one value for the whole cluster, read by both doors; absent is
    /// every default ([`AckMode::TwoSync`]).
    #[serde(default)]
    protection: Option<ProtectionRow>,
}

/// The `protection` object (S4.32 S9, DESIGN §3.8): `ack_mode` only, absent meaning `two-sync`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectionRow {
    #[serde(default)]
    ack_mode: Option<String>,
}

/// The cluster's `protection.ack_mode` (S4.32 S9, DESIGN §3.8): when a copies-layout PUT may be acked. An EC layout
/// is always two-sync whatever this says (§7 Q11).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AckMode {
    /// `two-sync` (the default, and the value of an absent key).
    #[default]
    TwoSync,
    /// `one-sync-holders`: S6.22's multi-holder one-sync over copies, behind the S6.26 cross-server gate.
    OneSyncHolders,
    /// `one-sync-windowed` (S6.23 S2, the XO's ruling (a) of 23 November 2026): case U, single-copy one-sync on a
    /// multi-node cluster whose copies are not bound across servers, each member listing its acknowledged, unpublished
    /// writes in its own NodeWindow rows. Writes over bound copies stay two-sync under it, as under `two-sync`.
    OneSyncWindowed,
}

impl AckMode {
    /// The document's spelling of the value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TwoSync => "two-sync",
            Self::OneSyncHolders => "one-sync-holders",
            Self::OneSyncWindowed => "one-sync-windowed",
        }
    }
}

/// `protection.ack_mode` from the document: absent is two-sync, any other spelling refuses the document.
fn ack_mode_of(p: Option<&ProtectionRow>) -> Result<AckMode, DocumentError> {
    match p.and_then(|p| p.ack_mode.as_deref()) {
        None | Some("two-sync") => Ok(AckMode::TwoSync),
        Some("one-sync-holders") => Ok(AckMode::OneSyncHolders),
        Some("one-sync-windowed") => Ok(AckMode::OneSyncWindowed),
        Some(_) => Err(field(
            "protection.ack_mode",
            "is not one of two-sync, one-sync-holders, one-sync-windowed",
        )),
    }
}

/// One `producers[]` row (S4.20 slice 1; SEAM-03 owner's ruling Q3): the SEAM-18 `ProducerId` the assignment records
/// will map `(node, kind, index)` to, a bed-only stand-in until they exist (OD-MD-29). Every key required, no default.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProducerRow {
    node: String,
    kind: String,
    index: u64,
    producer_id: String,
}

/// One `pools[]` row (SEAM-03 0.28): every key required, no default (a missing key is a shape refusal).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolRow {
    node: String,
    mount: String,
    pool: String,
    fs_uuid: String,
    attachment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HolderRow {
    node: String,
    instance: String,
    instance_generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointRow {
    endpoint: String,
    generation: u64,
    tenant: String,
    namespace: String,
    /// (S1.23 P11) Optional: absent in every earlier document.
    #[serde(default)]
    front: Option<FrontRow>,
}

/// The lb's half of an endpoint row (S1.23 P11): all four keys required, no serde default, no unknown key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrontRow {
    alias: String,
    signing_region: String,
    state: String,
    policy_generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentRow {
    node: String,
    tenant: String,
    namespace: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespaceRow {
    tenant: String,
    namespace: String,
    tenant_mirror: u64,
    #[serde(default)]
    principal_mirrors: Vec<PrincipalMirrorRow>,
    #[serde(default)]
    owner: Option<String>,
    default_bucket_profile: String,
    /// SEAM-03 0.25 (OD-MD-36): required, with every field explicit; no serde default anywhere in it (C3).
    namespace_authority: NamespaceAuthorityRow,
}

/// The namespace-authority stand-in of one namespace (SEAM-03 0.25 §3.16 item (e), OD-MD-36). Every field is required:
/// a missing one is a load error, never a code default (lane nv-stx8's C3).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespaceAuthorityRow {
    /// `NamespaceProfileId` canonical text (`np_…`).
    profile_id: String,
    profile_version: u64,
    /// `trusted-infrastructure`; `confidential-namespace` refuses the file (SEAM-02 INV-DM-11).
    trust_class: String,
    namespace_epoch: u64,
    /// 1..=65535.
    storage_format_version: u64,
    /// The lowercase hex of the exact DM-CBE `Selection<ProviderRef>` bytes (`0001` for the explicit none).
    authz_selection: String,
    /// `not-required` or `required`.
    read_audit: String,
    storage_provider_profile_generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalMirrorRow {
    principal: String,
    generation: u64,
    /// (SEAM-03 0.32) Required. `Option` only so that a missing value is refused by its field name with the fix (a
    /// pre-0.32 file names the re-seed), never as a bare shape error and never as a default.
    #[serde(default)]
    kind: Option<String>,
    /// (0.32) Required: `system` or `tenant:<TenantId>` of the row's own tenant.
    #[serde(default)]
    home: Option<String>,
    /// (0.32) Required: `active` or `inactive`.
    #[serde(default)]
    membership: Option<String>,
}

/// One row's principal facts (SEAM-03 0.32 §3.16 item (e)), checked at load so the source never holds what the adapter
/// would have to refuse: every value explicit, a tenant home only of the row's own tenant (SEAM-02 INV-DM-30).
fn principal_facts_of(
    m: &PrincipalMirrorRow,
    scope: &NamespaceScope,
) -> Result<PrincipalFacts, DocumentError> {
    const KIND: &str = "namespaces[].principal_mirrors[].kind";
    const HOME: &str = "namespaces[].principal_mirrors[].home";
    const MEMBERSHIP: &str = "namespaces[].principal_mirrors[].membership";
    // SEAM-03 INV-MD-38 OD-MD-29: (0.32) every fact is stated explicitly; a missing one refuses the file and names the
    // fix, never a default
    let kind = match m.kind.as_deref() {
        None => {
            return Err(field(
                KIND,
                "is missing (SEAM-03 0.32): re-seed with bed-seed-credential, or add \"kind\": \"local-user\" for the \
                 seed tool's principal",
            ));
        }
        Some("local-user") => PrincipalKind::LocalUser,
        Some("service-account") => PrincipalKind::ServiceAccount,
        Some("mapped-external") => PrincipalKind::MappedExternal,
        Some("service-identity") => PrincipalKind::ServiceIdentity,
        Some("node-maintenance") => PrincipalKind::NodeMaintenance,
        Some(_) => {
            return Err(field(
                KIND,
                "is not one of local-user, service-account, mapped-external, service-identity, node-maintenance",
            ));
        }
    };
    let home = match m.home.as_deref() {
        None => {
            return Err(field(
                HOME,
                "is missing (SEAM-03 0.32): re-seed with bed-seed-credential, or add \"home\": \"tenant:<the row's \
                 tenant>\" for the seed tool's principal",
            ));
        }
        Some("system") => PrincipalHome::System,
        Some(h) => match h.strip_prefix("tenant:").map(str::parse::<TenantId>) {
            Some(Ok(t)) if t == scope.tenant => PrincipalHome::Tenant(t),
            // SEAM-02 INV-DM-30: a tenant principal belongs to its own tenant; a row naming another is a
            // configuration error the adapter must never serve
            Some(Ok(_)) => {
                return Err(field(
                    HOME,
                    "names another tenant than the row's namespace (SEAM-02 INV-DM-30)",
                ));
            }
            _ => {
                return Err(field(HOME, "is not system or tenant:<canonical TenantId>"));
            }
        },
    };
    let membership = match m.membership.as_deref() {
        None => {
            return Err(field(
                MEMBERSHIP,
                "is missing (SEAM-03 0.32): re-seed with bed-seed-credential, or add \"membership\": \"active\" for \
                 the seed tool's principal",
            ));
        }
        Some("active") => MembershipFact::Active,
        Some("inactive") => MembershipFact::Inactive,
        Some(_) => return Err(field(MEMBERSHIP, "is not one of active, inactive")),
    };
    Ok(PrincipalFacts {
        kind,
        home,
        membership,
    })
}

/// One `token_root[]` ring row, which only the bed source reads (it fills the key from the 0600 `key_file`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive] // only the parser builds one
pub struct TokenRootRow {
    pub key_id: u32,
    pub state: String,
    pub not_after_ms: u64,
    pub key_file: PathBuf,
}

/// One `s3_credential_seal[]` ring row, which only the bed source reads.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive] // only the parser builds one
pub struct SealRow {
    pub key_id: u32,
    pub key_file: PathBuf,
}

/// The ring rows of a document, which only the bed source reads (it fills them from 0600 key files); the product door
/// refuses a document that has any.
#[derive(Debug)]
#[non_exhaustive] // only the parser builds one
pub struct RingRows {
    pub token_root: Vec<TokenRootRow>,
    pub token_root_active: Option<u32>,
    pub s3_credential_seal: Vec<SealRow>,
    pub s3_credential_seal_active: Option<u32>,
}

impl RingRows {
    /// No ring row and no `_active` key.
    pub fn is_empty(&self) -> bool {
        self.token_root.is_empty()
            && self.token_root_active.is_none()
            && self.s3_credential_seal.is_empty()
            && self.s3_credential_seal_active.is_none()
    }
}

/// A namespace's default bucket profile. v1 has exactly one value, the explicit `none` (SEAM-07 OD-S3-28 (a): no
/// compression binding, no encryption profile); a missing or other value refuses the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultBucketProfile {
    /// Explicit `none`.
    None,
}

/// One `namespaces[]` row, every value checked at load.
#[derive(Clone, Debug)]
#[non_exhaustive] // only the parser builds one
pub struct NamespaceFacts {
    pub scope: NamespaceScope,
    pub tenant_mirror: NonZeroU64,
    /// `(principal, mirror generation, facts)`: (0.32) the generation fences the facts of the same row.
    pub principal_mirrors: Vec<(PrincipalId, NonZeroU64, PrincipalFacts)>,
    pub owner: Option<PrincipalId>,
    pub default_bucket_profile: DefaultBucketProfile,
    pub authority: NamespaceAuthorityStandIn,
}

/// One XFS pool's registration, a `pools[]` row (SEAM-03 0.28 §3.16 item (e), OD-MD-29 item (11)). The loader has
/// checked every field; D9 E2b pairs it with storage's own `pools` and checks the declared attachment against the
/// observed one (never CP-019's check). The bed source names it `bed_source::BedPoolRow`.
// Exhaustive since the move (S1.23 P11): CP-019's tests build the expected row from the seam's types, now across a
// crate boundary. A value built outside the parser is only a value; a `Catalog` holds only rows the parser checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogPoolRow {
    /// The storage node that opens the pool: a `holders[]` node, the same for every row.
    pub node: NodeId,
    /// The mount path, absolute in its one normalized spelling; it pairs with storage's `pools` entry.
    pub mount: PathBuf,
    /// The pool's ID, never zero.
    pub pool: nv_stx_types::id::PoolId,
    /// The filesystem UUID, never all zero.
    pub fs_uuid: [u8; 16],
    /// The declared attachment class (SEAM-04 §3.10): `DpuPcie`, `DpuHba` or `HostExported`, never `Unknown`.
    pub attachment: nv_stx_format::desc::AttachmentClass,
}

/// An endpoint's lifecycle state, as `endpoints[].front.state` names it (SEAM-12 §3.8.1 `EndpointRecord.state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrontState {
    Pending,
    Active,
    Suspended,
    Retired,
}

/// One endpoint row with a `front` object (S1.23 P11): what the lb's S3 front end binds an SNI to, with the namespace's
/// `namespace_authority` values its SEAM-08 envelope carries. Every value is checked at load.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive] // only the parser builds one
pub struct FrontEndpoint {
    /// The SNI alias: a lowercase DNS name, unique across the document.
    pub alias: String,
    pub endpoint: EndpointId,
    pub generation: EndpointGeneration,
    /// The row's (tenant, namespace): the namespace authority of every request the alias resolves (INV-S3-01).
    pub scope: NamespaceScope,
    /// The SigV4 region (SEAM-07 §3.6.4): 1..=32 printable ASCII bytes, no `/`.
    pub signing_region: String,
    pub state: FrontState,
    /// The advisory envelope policy generation (SEAM-08 §3.4).
    pub policy_generation: PolicyGeneration,
    /// The namespace's `namespace_authority.profile_id`.
    pub profile_id: NamespaceProfileId,
    /// The namespace's `namespace_authority.profile_version`.
    pub profile_version: ProfileVersion,
    /// The namespace's `namespace_authority.namespace_epoch`.
    pub namespace_epoch: NamespaceEpoch,
    /// The namespace's `namespace_authority.storage_format_version`.
    pub storage_format_version: NonZeroU16,
}

impl fmt::Debug for FrontEndpoint {
    // SEAM-07 INV-S3-39: shapes only; no host name in diagnostics
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrontEndpoint")
            .field("alias_len", &self.alias.len())
            .field("endpoint", &self.endpoint)
            .field("generation", &self.generation)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The stand-ins one document states, every row checked at load (see the module note). Built only by
/// [`Catalog::parse_unsigned`] (the bed's unsigned file) or [`Catalog::from_verified`] (the product door, after the signature).
pub struct Catalog {
    /// The verified generation (product door); `None` for the bed's unsigned file.
    generation: Option<u64>,
    trust_domain: String,
    cluster: ClusterId,
    endpoints: Vec<(EndpointId, EndpointGeneration, NamespaceScope)>,
    fronts: Vec<FrontEndpoint>,
    assignments: Vec<(NodeId, NamespaceScope)>,
    namespaces: Vec<NamespaceFacts>,
    holders: Vec<(NodeId, InstanceRef)>,
    pools: Vec<CatalogPoolRow>,
    /// (S4.20 slice 1, bed only) `(node, producer kind code, index, producer)`; always empty from the product door.
    producers: Vec<(NodeId, u8, u16, ProducerId)>,
    /// (S4.32 S9) `protection.ack_mode`.
    ack_mode: AckMode,
}

/// The `producers[].kind` value of a SEAM-18 `LbRelay` producer, the one kind `AppendMeterCheckpoint` accepts.
pub const PRODUCER_KIND_LB_RELAY_NAME: &str = "lb-relay";

impl fmt::Debug for Catalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Catalog")
            .field("trust_domain", &self.trust_domain)
            .field("endpoints", &self.endpoints.len())
            .field("assignments", &self.assignments.len())
            .field("namespaces", &self.namespaces.len())
            .field("holders", &self.holders.len())
            .field("pools", &self.pools.len())
            .field("producers", &self.producers.len())
            .finish_non_exhaustive()
    }
}

fn parse_id<T: core::str::FromStr>(s: &str, key: &'static str) -> Result<T, DocumentError> {
    s.parse()
        .map_err(|_| field(key, "is not a canonical ID of its kind"))
}

fn scope_of(
    tenant: &str,
    namespace: &str,
    key: &'static str,
) -> Result<NamespaceScope, DocumentError> {
    Ok(NamespaceScope {
        tenant: parse_id::<TenantId>(tenant, key)?,
        namespace: parse_id::<NamespaceId>(namespace, key)?,
    })
}

fn generation(g: u64, key: &'static str) -> Result<NonZeroU64, DocumentError> {
    // SEAM-02 INV-DM-22: a generation is never 0
    NonZeroU64::new(g).ok_or_else(|| field(key, "is 0; a generation starts at 1"))
}

/// Lowercase hex, two characters per byte, nothing else.
fn lower_hex(s: &str) -> Option<Vec<u8>> {
    let nibble = |c: u8| match c {
        b'0'..=b'9' | b'a'..=b'f' => char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok()),
        _ => None,
    };
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[hi, lo]| Some(nibble(hi)?.wrapping_shl(4) | nibble(lo)?))
        .collect()
}

/// One namespace's authority stand-in, checked by the SEAM-03 0.25 "Wire form v1" field rules at load, so the source
/// never holds what the adapter's answer check would refuse.
fn authority_of(r: &NamespaceAuthorityRow) -> Result<NamespaceAuthorityStandIn, DocumentError> {
    let gen0 = |key: &'static str| field(key, "is 0; a generation starts at 1");
    // SEAM-03 INV-MD-34 OD-MD-36: a baseline broker answers only trusted-infrastructure (SEAM-02 INV-DM-11); the
    // confidential class refuses the file rather than load a view the adapter would refuse on every read
    let trust_class = match r.trust_class.as_str() {
        t if t == TrustClass::TrustedInfrastructure.as_str() => TrustClass::TrustedInfrastructure,
        t if t == TrustClass::ConfidentialNamespace.as_str() => {
            return Err(field(
                "namespaces[].namespace_authority.trust_class",
                "is the confidential class, which a baseline broker refuses (SEAM-02 INV-DM-11)",
            ));
        }
        _ => {
            return Err(field(
                "namespaces[].namespace_authority.trust_class",
                "is not trusted-infrastructure",
            ));
        }
    };
    // SEAM-03 INV-MD-38 OD-MD-36: read audit is stated explicitly; there is no default and no "unspecified"
    let read_audit = match r.read_audit.as_str() {
        "not-required" => ReadAudit::NotRequired,
        "required" => ReadAudit::Required,
        _ => {
            return Err(field(
                "namespaces[].namespace_authority.read_audit",
                "is not one of not-required, required",
            ));
        }
    };
    Ok(NamespaceAuthorityStandIn {
        profile_id: parse_id::<NamespaceProfileId>(
            &r.profile_id,
            "namespaces[].namespace_authority.profile_id",
        )?,
        profile_version: ProfileVersion::new(r.profile_version)
            .ok_or_else(|| gen0("namespaces[].namespace_authority.profile_version"))?,
        trust_class,
        namespace_epoch: NamespaceEpoch::new(r.namespace_epoch)
            .ok_or_else(|| gen0("namespaces[].namespace_authority.namespace_epoch"))?,
        storage_format_version: u16::try_from(r.storage_format_version)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or_else(|| {
                field(
                    "namespaces[].namespace_authority.storage_format_version",
                    "is not 1..=65535",
                )
            })?,
        authz_selection: lower_hex(&r.authz_selection)
            .and_then(|b| Selection::<ProviderRef>::from_cbe_slice(&b).ok())
            .ok_or_else(|| {
                field(
                    "namespaces[].namespace_authority.authz_selection",
                    "is not the lowercase hex of one DM-CBE Selection<ProviderRef>",
                )
            })?,
        read_audit,
        storage_provider_profile_generation: ProviderProfileGeneration::new(
            r.storage_provider_profile_generation,
        )
        .ok_or_else(|| {
            gen0("namespaces[].namespace_authority.storage_provider_profile_generation")
        })?,
    })
}

/// The `producers[]` rows: a canonical node, the kind `lb-relay` (SEAM-18 `LbRelay`, code 1, the only kind
/// `AppendMeterCheckpoint` accepts), an index of 0..=65535 and a canonical `tp_` ID; no `(node, kind, index)` and no
/// producer listed twice (SEAM-18: one ProducerId per producer).
fn producers_of(rows: &[ProducerRow]) -> Result<Vec<(NodeId, u8, u16, ProducerId)>, DocumentError> {
    let producers = rows
        .iter()
        .map(|r| {
            if r.kind != PRODUCER_KIND_LB_RELAY_NAME {
                return Err(field("producers[].kind", "is not lb-relay"));
            }
            Ok((
                parse_id::<NodeId>(&r.node, "producers[].node")?,
                crate::lb_adapter::PRODUCER_KIND_LB_RELAY,
                u16::try_from(r.index).map_err(|_| field("producers[].index", "is above 65535"))?,
                parse_id::<ProducerId>(&r.producer_id, "producers[].producer_id")?,
            ))
        })
        .collect::<Result<Vec<_>, DocumentError>>()?;
    let slots: Vec<_> = producers.iter().map(|(n, k, i, _)| (*n, *k, *i)).collect();
    let ids: Vec<_> = producers.iter().map(|(.., p)| *p).collect();
    if duplicate(&slots) || duplicate(&ids) {
        return Err(field(
            "producers[]",
            "lists a producer slot or a producer twice",
        ));
    }
    Ok(producers)
}

fn duplicate<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, a)| items.iter().take(i).any(|b| b == a))
}

/// The longest `endpoints[].front.alias` accepted, in bytes (a DNS name's text form).
const MAX_ALIAS_LEN: usize = 253;
/// The longest label of an alias, in bytes.
const MAX_LABEL_LEN: usize = 63;

/// A lowercase DNS name in A-label form: 1..=[`MAX_ALIAS_LEN`] bytes, `.`-separated labels of 1..=[`MAX_LABEL_LEN`]
/// bytes of `a-z`, `0-9` and `-`, none starting or ending with `-`. No empty label, so no leading, trailing or doubled
/// `.`: the lb's one-label-under match must never take an SNI no alias names (SEAM-07 INV-S3-01).
fn is_dns_alias(s: &str) -> bool {
    let label = |l: &str| {
        let b = l.as_bytes();
        (1..=MAX_LABEL_LEN).contains(&b.len())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            && b.first() != Some(&b'-')
            && b.last() != Some(&b'-')
    };
    (1..=MAX_ALIAS_LEN).contains(&s.len()) && s.split('.').all(label)
}

/// A SigV4 signing region (SEAM-07 §3.6.4, the rule of nv-stx-s3's `SigningRegion::new`): 1..=32 printable ASCII
/// bytes, no `/` (the credential scope's separator).
fn is_signing_region(s: &str) -> bool {
    (1..=SIGNING_REGION_MAX).contains(&s.len())
        && s.bytes().all(|c| c.is_ascii_graphic() && c != b'/')
}

/// The `front` object of one endpoint row (S1.23 P11), checked against the namespace rows it must name.
fn front_of(
    f: &FrontRow,
    endpoint: EndpointId,
    generation: EndpointGeneration,
    scope: NamespaceScope,
    namespaces: &[NamespaceFacts],
) -> Result<FrontEndpoint, DocumentError> {
    // SEAM-07 INV-S3-39: the alias is a host name; no refusal ever carries it
    if !is_dns_alias(&f.alias) {
        return Err(field(
            "endpoints[].front.alias",
            "is not a lowercase DNS name (labels of 1..=63 a-z, 0-9 or -, no leading or trailing -)",
        ));
    }
    if !is_signing_region(&f.signing_region) {
        return Err(field(
            "endpoints[].front.signing_region",
            "is not a SigV4 region (1..=32 printable ASCII bytes, no /)",
        ));
    }
    let state = match f.state.as_str() {
        "pending" => FrontState::Pending,
        "active" => FrontState::Active,
        "suspended" => FrontState::Suspended,
        "retired" => FrontState::Retired,
        _ => {
            return Err(field(
                "endpoints[].front.state",
                "is not one of pending, active, suspended, retired",
            ));
        }
    };
    let policy_generation = PolicyGeneration::new(f.policy_generation).ok_or_else(|| {
        field(
            "endpoints[].front.policy_generation",
            "is 0; a generation starts at 1",
        )
    })?;
    // SEAM-03 INV-MD-02: the envelope values come from the row's own whole (tenant, namespace) scope, never another's
    let authority = &namespaces
        .iter()
        .find(|n| n.scope == scope)
        .ok_or_else(|| {
            field(
                "endpoints[].namespace",
                "a row with front names no namespaces[] row",
            )
        })?
        .authority;
    Ok(FrontEndpoint {
        alias: f.alias.clone(),
        endpoint,
        generation,
        scope,
        signing_region: f.signing_region.clone(),
        state,
        policy_generation,
        profile_id: authority.profile_id,
        profile_version: authority.profile_version,
        namespace_epoch: authority.namespace_epoch,
        storage_format_version: authority.storage_format_version,
    })
}

// SEAM-03 OD-MD-29: (11) the pool registration; leaves with the InfraCatalog Pool 0x08 / Node 0x07 records

/// The longest `pools[].mount` accepted, in bytes (`PATH_MAX` less its NUL).
const MAX_MOUNT_LEN: usize = 4095;

/// A mount path in its one normalized spelling: absolute, not `/`, no control character (NUL, newline, tab, ...), at
/// most [`MAX_MOUNT_LEN`] bytes, and no empty, `.` or `..` segment (so no `//` and no trailing `/`). Checked on the
/// raw `/`-split text, because `Path::components` silently drops an interior `.` and repeated or trailing separators.
/// Stricter than storage's `pools` rule, which normalizes: two spellings of one mount can never pass the duplicate
/// and nesting checks. A space or a backslash stays legal (both are path bytes); log lines render the mount escaped.
/// (q192 G5) The Pool `0x08` record's mount (`records::pool`) is held to this same rule, so a record and a catalog row
/// of one pool compare one spelling.
pub(crate) fn bed_mount(s: &str) -> Option<PathBuf> {
    let rest = s.strip_prefix('/')?;
    if rest.is_empty() || s.len() > MAX_MOUNT_LEN || s.chars().any(char::is_control) {
        return None;
    }
    if rest
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }
    Some(PathBuf::from(s))
}

/// A filesystem UUID in its canonical text: lowercase hex in groups of 8-4-4-4-12 joined by `-`, never all zero.
fn bed_fs_uuid(s: &str) -> Option<[u8; 16]> {
    let groups: Vec<&str> = s.split('-').collect();
    if groups.iter().map(|g| g.len()).ne([8, 4, 4, 4, 12]) {
        return None;
    }
    let id: [u8; 16] = lower_hex(&groups.concat())?.try_into().ok()?;
    (id != [0; 16]).then_some(id)
}

/// The declared attachment: exactly one of the SEAM-04 §3.10 names a check can compare. `unknown` is refused, never
/// mapped: a declared class is what E2b checks the observed one against.
fn bed_attachment(s: &str) -> Option<nv_stx_format::desc::AttachmentClass> {
    use nv_stx_format::desc::AttachmentClass;
    match s {
        "dpu-pcie" => Some(AttachmentClass::DpuPcie),
        "dpu-hba" => Some(AttachmentClass::DpuHba),
        "host-exported" => Some(AttachmentClass::HostExported),
        _ => None,
    }
}

/// The `pools[]` rows, each parsed in file order, then refused as a whole for one node's count above [`MAX_POOLS`], a repeated
/// pool or fs UUID, an equal or nested mount on one node, or a node that is not a holder. E4: rows may name several
/// holder nodes; each storage node opens only its own. Every refusal names the key and the rule, never a value.
fn pools_of(
    rows: &[PoolRow],
    holders: &[(NodeId, InstanceRef)],
) -> Result<Vec<CatalogPoolRow>, DocumentError> {
    let pools = rows
        .iter()
        .map(|r| {
            Ok(CatalogPoolRow {
                node: parse_id::<NodeId>(&r.node, "pools[].node")?,
                mount: bed_mount(&r.mount).ok_or_else(|| {
                    field(
                        "pools[].mount",
                        "is not an absolute path in its one normalized spelling",
                    )
                })?,
                pool: parse_id::<nv_stx_types::id::PoolId>(&r.pool, "pools[].pool")?,
                fs_uuid: bed_fs_uuid(&r.fs_uuid).ok_or_else(|| {
                    field(
                        "pools[].fs_uuid",
                        "is not a non-zero lowercase 8-4-4-4-12 UUID",
                    )
                })?,
                attachment: bed_attachment(&r.attachment).ok_or_else(|| {
                    field(
                        "pools[].attachment",
                        "is not one of dpu-pcie, dpu-hba, host-exported",
                    )
                })?,
            })
        })
        .collect::<Result<Vec<_>, DocumentError>>()?;
    // S6.29 H3: storage's bound is per node, and each node opens only its own rows (E4)
    if pools
        .iter()
        .any(|a| pools.iter().filter(|b| b.node == a.node).count() > MAX_POOLS)
    {
        return Err(field("pools", "lists more than 16 rows for one node"));
    }
    let ids: Vec<_> = pools.iter().map(|p| p.pool).collect();
    if duplicate(&ids) {
        return Err(field("pools[].pool", "is listed twice"));
    }
    let uuids: Vec<_> = pools.iter().map(|p| p.fs_uuid).collect();
    if duplicate(&uuids) {
        return Err(field("pools[].fs_uuid", "is listed twice"));
    }
    // SEAM-04 INV-PF-10: no pool root lies under another on one node (component-wise, as storage's `pools` rule); two
    // nodes' mounts are different hosts' filesystems
    let nested = pools.iter().enumerate().any(|(i, a)| {
        pools.iter().take(i).any(|b| {
            a.node == b.node && (a.mount.starts_with(&b.mount) || b.mount.starts_with(&a.mount))
        })
    });
    if nested {
        return Err(field(
            "pools[].mount",
            "repeats or nests another row's mount",
        ));
    }
    if pools
        .iter()
        .any(|p| !holders.iter().any(|(n, _)| *n == p.node))
    {
        return Err(field("pools[].node", "is not a node in holders[]"));
    }
    Ok(pools)
}

impl Catalog {
    /// The product door's half after the signature (see the module note). `generation` and `document` are what SEAM-13
    /// `trust::verify_catalog` returned for a catalog it verified under the root pin the node's trust bundle verified
    /// under; `floor` is the highest generation the node has accepted (at least 1; the caller keeps it durable);
    /// `trust_domain` and `cluster` are the verified bundle's. Plain values: this crate links no identity type.
    ///
    /// # Errors
    /// [`DocumentError::FloorRollback`] for a generation below `floor` (a `floor` of 0 too: it is never a default);
    /// [`DocumentError::TrustDomainMismatch`] when the document's `trust_domain` is not `trust_domain`;
    /// [`DocumentError::Field`] for a `cluster` other than `cluster`, for any ring row, and for every document rule;
    /// [`DocumentError::Shape`] for the schema. Never a value.
    pub fn from_verified(
        generation: u64,
        document: &[u8],
        floor: u64,
        trust_domain: &str,
        cluster: &[u8; 16],
    ) -> Result<Self, DocumentError> {
        // SEAM-13 INV-ID-12: an older catalog signed by the same root never replays; a floor of 0 is refused, never read
        // as "no floor"
        if floor == 0 || generation < floor {
            return Err(DocumentError::FloorRollback);
        }
        let (mut catalog, rings) = Self::parse_unsigned(document, |td| {
            // SEAM-13 INV-ID-17: a catalog of another trust domain never loads, whoever signed it
            if td == trust_domain {
                Ok(())
            } else {
                Err(DocumentError::TrustDomainMismatch)
            }
        })?;
        if catalog.cluster.as_bytes() != cluster {
            return Err(field("cluster", "differs from the trust bundle's cluster"));
        }
        // SEAM-03 INV-MD-61 OD-MD-29: no key material and no key file in a product catalog; rings are SEAM-13 §3.19's
        if !rings.is_empty() {
            return Err(field(
                "token_root",
                "ring members are not read from a signed catalog (SEAM-13 §3.19 delivery)",
            ));
        }
        // SEAM-03 INV-MD-61 OD-MD-29: (S4.20, owner ruling Q3) the producer rows are a bed-only stand-in; a product
        // ProducerId comes from SEAM-18's assignment records, never from a catalog row
        if !catalog.producers.is_empty() {
            return Err(field(
                "producers",
                "is a bed-only stand-in, never read from a signed catalog (SEAM-18 assignment records)",
            ));
        }
        catalog.generation = Some(generation);
        Ok(catalog)
    }

    /// The verified catalog generation (the value a caller raises its floor to), or `None` for the bed's unsigned
    /// file.
    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    /// Parses `bytes` as a v1 document: the schema, then `domain` on its `trust_domain` (the caller's gate), then every
    /// row. Returns the catalog and the ring rows, which only the bed source reads. This is the bed's door (an unsigned
    /// file); a product caller uses [`Self::from_verified`]. Both doors build a catalog from bytes no signature checked
    /// here, so `check-layers` lets only nv-stx-metadata, CP-019 and nv-stx-lb name them (SEAM-03 OD-MD-36 C1).
    ///
    /// # Errors
    /// [`DocumentError::Shape`] for the schema, `domain`'s refusal, and [`DocumentError::Field`] for every document
    /// rule. Never a value.
    pub fn parse_unsigned(
        bytes: &[u8],
        domain: impl FnOnce(&str) -> Result<(), DocumentError>,
    ) -> Result<(Self, RingRows), DocumentError> {
        let file: File = serde_json::from_slice(bytes).map_err(|e| DocumentError::Shape {
            line: e.line(),
            column: e.column(),
        })?;
        if file.schema != SCHEMA {
            return Err(field("schema", "is not nv-stx.bed-metadata-source.v1"));
        }
        domain(&file.trust_domain)?;
        let cluster = parse_id::<ClusterId>(&file.cluster, "cluster")?;
        let endpoints = file
            .endpoints
            .iter()
            .map(|r| {
                let g = generation(r.generation, "endpoints[].generation")?;
                Ok((
                    parse_id::<EndpointId>(&r.endpoint, "endpoints[].endpoint")?,
                    EndpointGeneration::new(g.get())
                        .ok_or_else(|| field("endpoints[].generation", "is 0"))?,
                    scope_of(&r.tenant, &r.namespace, "endpoints[].namespace")?,
                ))
            })
            .collect::<Result<Vec<_>, DocumentError>>()?;
        // one current generation per endpoint: two rows would make the answer depend on list order
        let ids: Vec<_> = endpoints.iter().map(|(e, ..)| *e).collect();
        if duplicate(&ids) {
            return Err(field("endpoints[].endpoint", "is listed twice"));
        }
        let assignments = file
            .assignments
            .iter()
            .map(|r| {
                Ok((
                    parse_id::<NodeId>(&r.node, "assignments[].node")?,
                    scope_of(&r.tenant, &r.namespace, "assignments[].namespace")?,
                ))
            })
            .collect::<Result<Vec<_>, DocumentError>>()?;
        let namespaces = file
            .namespaces
            .iter()
            .map(|r| {
                let scope = scope_of(&r.tenant, &r.namespace, "namespaces[].namespace")?;
                let principal_mirrors = r
                    .principal_mirrors
                    .iter()
                    .map(|m| {
                        Ok((
                            parse_id::<PrincipalId>(
                                &m.principal,
                                "namespaces[].principal_mirrors[].principal",
                            )?,
                            generation(
                                m.generation,
                                "namespaces[].principal_mirrors[].generation",
                            )?,
                            principal_facts_of(m, &scope)?,
                        ))
                    })
                    .collect::<Result<Vec<_>, DocumentError>>()?;
                let principals: Vec<_> = principal_mirrors.iter().map(|(p, ..)| *p).collect();
                if duplicate(&principals) {
                    return Err(field(
                        "namespaces[].principal_mirrors[].principal",
                        "is listed twice",
                    ));
                }
                // SEAM-07 OD-S3-28: v1 knows only the explicit none; anything else is refused, never read as none
                if r.default_bucket_profile != "none" {
                    return Err(field(
                        "namespaces[].default_bucket_profile",
                        "is not the explicit none",
                    ));
                }
                Ok(NamespaceFacts {
                    scope,
                    tenant_mirror: generation(r.tenant_mirror, "namespaces[].tenant_mirror")?,
                    principal_mirrors,
                    owner: r
                        .owner
                        .as_deref()
                        .map(|o| parse_id::<PrincipalId>(o, "namespaces[].owner"))
                        .transpose()?,
                    default_bucket_profile: DefaultBucketProfile::None,
                    authority: authority_of(&r.namespace_authority)?,
                })
            })
            .collect::<Result<Vec<_>, DocumentError>>()?;
        let scopes: Vec<_> = namespaces.iter().map(|n| n.scope).collect();
        if duplicate(&scopes) {
            return Err(field("namespaces[].namespace", "is listed twice"));
        }
        // (S1.23 P11) the lb's front rows, after the namespaces whose authority values they carry; the endpoint rows
        // above are already checked, and `endpoints` is in the same order as `file.endpoints`
        let fronts = file
            .endpoints
            .iter()
            .zip(&endpoints)
            .filter_map(|(r, (e, g, s))| {
                r.front
                    .as_ref()
                    .map(|f| front_of(f, *e, *g, *s, &namespaces))
            })
            .collect::<Result<Vec<_>, DocumentError>>()?;
        // SEAM-07 INV-S3-01: one alias binds one endpoint, whatever the list order
        let aliases: Vec<_> = fronts.iter().map(|f| f.alias.as_str()).collect();
        if duplicate(&aliases) {
            return Err(field("endpoints[].front.alias", "is listed twice"));
        }
        // (0.22) the ResolveRead holder map: node -> storage instance; optional (none gives zero candidates and the
        // LB falls back), each node and each instance at most once
        let holders = file
            .holders
            .iter()
            .map(|r| {
                Ok((
                    parse_id::<NodeId>(&r.node, "holders[].node")?,
                    InstanceRef {
                        id: parse_id::<InstanceId>(&r.instance, "holders[].instance")?,
                        generation: InstanceGeneration::new(
                            generation(r.instance_generation, "holders[].instance_generation")?
                                .get(),
                        )
                        .ok_or_else(|| field("holders[].instance_generation", "is 0"))?,
                    },
                ))
            })
            .collect::<Result<Vec<_>, DocumentError>>()?;
        let hn: Vec<_> = holders.iter().map(|(n, _)| *n).collect();
        // an instance is its id (the generation is only its fence): the same instance at two generations is listed twice
        let hi: Vec<_> = holders.iter().map(|(_, i)| i.id).collect();
        if duplicate(&hn) || duplicate(&hi) {
            return Err(field("holders[]", "lists a node or an instance twice"));
        }
        // (0.28) the pool rows, after the holders they must name
        let pools = pools_of(&file.pools, &holders)?;
        let producers = producers_of(&file.producers)?;
        let ack_mode = ack_mode_of(file.protection.as_ref())?;
        let rings = RingRows {
            token_root: file.token_root,
            token_root_active: file.token_root_active,
            s3_credential_seal: file.s3_credential_seal,
            s3_credential_seal_active: file.s3_credential_seal_active,
        };
        Ok((
            Self {
                generation: None,
                trust_domain: file.trust_domain,
                cluster,
                endpoints,
                fronts,
                assignments,
                namespaces,
                holders,
                pools,
                producers,
                ack_mode,
            },
            rings,
        ))
    }

    /// (S4.20 slice 1, bed only) The `ProducerId` the document's `producers[]` rows name for `(node, kind, index)`, or
    /// `None` when no row does (always `None` from the product door, which refuses the rows). `kind` is the SEAM-18
    /// `ProducerKind` code; only `LbRelay` (1) rows exist.
    // SEAM-25 INV-BIL-30: an exact row, never a guess, a hash or a fallback (SEAM-03 OD-MD-29)
    pub fn producer_of(&self, node: &NodeId, kind: u8, index: u16) -> Option<ProducerId> {
        self.producers
            .iter()
            .find(|(n, k, i, _)| n == node && *k == kind && *i == index)
            .map(|(.., p)| *p)
    }

    /// (S4.20 slice 1) The one scope `node` holds a ServiceAssignment for whose namespace is `namespace`, or `None`
    /// when it holds none (or, never expected, two of different tenants: refused rather than chosen).
    // SEAM-03 INV-MD-61 OD-MD-29: the same rows `is_assigned` answers from
    pub fn assigned_scope(&self, node: &NodeId, namespace: &NamespaceId) -> Option<NamespaceScope> {
        let mut found = self
            .assignments
            .iter()
            .filter(|(n, s)| n == node && s.namespace == *namespace)
            .map(|(_, s)| *s);
        let first = found.next()?;
        found.all(|s| s == first).then_some(first)
    }

    /// The trust domain the document names (checked against the caller's gate at load).
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// The cluster's `authority_id` for sealed tokens (OD-MD-29 stand-in).
    pub fn cluster(&self) -> ClusterId {
        self.cluster
    }

    /// The endpoint rows (`endpoints[]`), in file order: `(endpoint, generation, namespace scope)`, each endpoint once.
    pub fn endpoints(&self) -> &[(EndpointId, EndpointGeneration, NamespaceScope)] {
        &self.endpoints
    }

    /// (S1.23 P11) The endpoint rows that carry a `front` object, in file order, each alias once: the lb's SNI
    /// directory. Empty when no row has one.
    pub fn front_endpoints(&self) -> &[FrontEndpoint] {
        &self.fronts
    }

    /// The service assignment rows (`assignments[]`), in file order.
    pub fn assignments(&self) -> &[(NodeId, NamespaceScope)] {
        &self.assignments
    }

    /// The holder rows (`holders[]`), in file order: each node and each instance once.
    pub fn holders(&self) -> &[(NodeId, InstanceRef)] {
        &self.holders
    }

    /// The pool registrations (`pools[]`, OD-MD-29 item (11)), in file order; empty when the document lists none.
    pub fn pools(&self) -> &[CatalogPoolRow] {
        &self.pools
    }

    /// The nodes the pool rows name, each once, in file order (empty when there are no rows). E4 lifted the bed's
    /// single-node limit: each storage node opens only its own rows.
    pub fn pool_nodes(&self) -> Vec<NodeId> {
        let mut nodes: Vec<NodeId> = Vec::new();
        for p in &self.pools {
            if !nodes.contains(&p.node) {
                nodes.push(p.node);
            }
        }
        nodes
    }

    /// How many storage nodes the document names as record holders (`holders[]`, each node listed once): the nodes a
    /// read may be sent to. With more than one, storage's one-sync runs under the q90 cross-node window.
    pub fn holder_count(&self) -> usize {
        self.holders.len()
    }

    /// (S4.32 S9) The cluster's `protection.ack_mode` ([`AckMode::TwoSync`] when the document states none).
    pub fn ack_mode(&self) -> AckMode {
        self.ack_mode
    }

    /// The storage nodes the document names as record holders (`holders[]`), in file order: q90's DeleteBucket fences
    /// every other one's window row.
    pub fn holder_nodes(&self) -> Vec<NodeId> {
        self.holders.iter().map(|(n, _)| *n).collect()
    }

    /// The namespaces `node` holds a ServiceAssignment for (`assignments[]`, OD-MD-29 stand-in), in file order: the
    /// expansion of a `pool` service scope (D9-4 pilot). Empty for a node the document does not assign.
    // SEAM-03 INV-MD-61 OD-MD-29: the same rows `is_assigned` answers from, never a wider set
    pub fn assigned_namespaces(&self, node: &NodeId) -> Vec<NamespaceScope> {
        self.assignments
            .iter()
            .filter(|(n, _)| n == node)
            .map(|(_, s)| *s)
            .collect()
    }

    /// Every namespace the document lists (`namespaces[]`), in file order, whatever `assignments[]` says. A start-time
    /// check that must cover every namespace this storage node can hold records for (single-node, and assignment rows
    /// may name only the lb's node) takes this superset; serving decisions keep [`Self::assigned_namespaces`].
    pub fn namespaces(&self) -> Vec<NamespaceScope> {
        self.namespaces.iter().map(|n| n.scope).collect()
    }

    /// (S4.19 slice (c), tenant `/usage`) The namespaces the document lists for `tenant` (`namespaces[]` rows of that
    /// tenant), in file order; empty for a tenant it does not list.
    // SEAM-03 INV-MD-02 OD-MD-29: one tenant's rows only, never another's (the stand-in for its NamespaceOwnership rows)
    pub fn tenant_namespaces(&self, tenant: &TenantId) -> Vec<NamespaceId> {
        self.namespaces
            .iter()
            .filter(|n| n.scope.tenant == *tenant)
            .map(|n| n.scope.namespace)
            .collect()
    }

    /// The namespace's default bucket profile, or `None` for a namespace the document does not list (OD-MD-29
    /// stand-in; read by CreateBucket once that path exists).
    pub fn default_bucket_profile(&self, scope: &NamespaceScope) -> Option<DefaultBucketProfile> {
        self.facts(scope).map(|n| n.default_bucket_profile)
    }

    /// The `namespaces[]` row of `scope`, or `None` for a namespace the document does not list.
    pub fn facts(&self, scope: &NamespaceScope) -> Option<&NamespaceFacts> {
        // SEAM-03 INV-MD-02: keyed by the whole (tenant, namespace) scope, never by the namespace ID alone
        self.namespaces.iter().find(|n| n.scope == *scope)
    }
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
