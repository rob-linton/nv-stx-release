//! The metadata catalog (S1.23 P6): the one parser of the `nv-stx.bed-metadata-source.v1` JSON, and the product door
//! [`Catalog::from_signed`], which serves the same stand-ins in every build (`default` and `generic` included).
//!
//! The document answers the adapter ports that have no record or API yet (SEAM-03 OD-MD-29): the endpoint directory
//! (SEAM-12 EndpointRecord `0x19`), the lb service assignments (SEAM-11 ServiceAssignment `0x0E`), the principal and
//! tenant mirror generations (OD-MD-24), the namespace owner (SEAM-14 §3.3), each namespace's `namespace_authority`
//! stand-in (OD-MD-36), the default bucket profile (explicit `none`, SEAM-07 OD-S3-28 (a)), the cluster's
//! `authority_id`, the ResolveRead holder map and the pool rows (SEAM-03 0.28). Each row still leaves with its owner's
//! record or API.
//!
//! **Two doors, one parser.** The bed's `bed_source::BedConfigSource` (feature `bed-config-source` only) reads the file
//! unsigned under a verified `dev-*` domain and adds the ring members from 0600 key files. The product door reads it
//! only as a v1 metadata catalog signed by the cluster identity root (SEAM-13 `trust::verify_catalog`, content type
//! `trust::CATALOG_CONTENT_TYPE`) under the same root pin the node's trust bundle verifies under, and:
//! - refuses an unsigned document, a bad signature or a tampered byte, another root, and a trust bundle presented as a
//!   catalog (`ID_CERT_CHAIN_INVALID`);
//! - refuses a document whose `trust_domain` is not the verified bundle's (`ID_TRUST_DOMAIN_MISMATCH`) or whose
//!   `cluster` is not the bundle's cluster;
//! - refuses ring rows (`token_root`, `s3_credential_seal` and their `_active` keys): ring members come from SEAM-13
//!   §3.19 delivery, never from a file, so a product catalog holds no key and names no key file.
// SEAM-03 INV-MD-61 OD-MD-29: every stand-in here leaves when its owner's record or API lands

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::lb_adapter::{
    EndpointDirectory, FencedFacts, GuardStandIns, HolderDirectory, NamespaceAuthorityStandIn,
    PrincipalFacts, ServiceAssignments,
};
use core::num::{NonZeroU16, NonZeroU64};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::trust::{VerifiedTrustBundle, verify_catalog};
use nv_stx_metadata::lb_adapter::{MembershipFact, ReadAudit};
use nv_stx_types::generation::{
    EndpointGeneration, InstanceGeneration, NamespaceEpoch, ProfileVersion,
    ProviderProfileGeneration,
};
use nv_stx_types::id::{
    ClusterId, EndpointId, InstanceId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId,
    TenantId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::TrustClass;
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::{Cbe, NamespaceScope, ProviderRef, Selection, ServiceInstanceRef};
use serde::Deserialize;

/// The schema name the document must carry.
pub const SCHEMA: &str = "nv-stx.bed-metadata-source.v1";
/// The largest file accepted (the bed's JSON file, or a signed catalog).
pub const MAX_FILE_LEN: u64 = 64 * 1024;
/// The most `pools[]` rows a document may list. It equals nv-stx-storage's `config::MAX_POOLS` (the storage node's pool
/// bound); D9 E2b adds the cross-crate equality test in storage, which can see both.
pub const MAX_POOLS: usize = 16;

/// Why a catalog (or the bed source) refuses to load. Each refusal names a key and a rule, never a value; the caller
/// exits 78.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// The trust gate: the bed's `dev-*` domain gate (C2), or the product catalog's signature and trust domain.
    Identity(IdCode),
    /// The file cannot be read, or is larger than [`MAX_FILE_LEN`].
    File { path: PathBuf, rule: &'static str },
    /// The JSON does not parse as the schema, or names an unknown key. The parser's position only, never a value.
    Shape { line: usize, column: usize },
    /// A field breaks its rule.
    Field {
        key: &'static str,
        rule: &'static str,
    },
    /// A ring key file breaks its rule (the bed source only).
    KeyFile { path: PathBuf, rule: &'static str },
}

impl SourceError {
    /// The SEAM-19 rule name of a configuration refusal (the storage precedent, `config.rs`), or the SEAM-13 code
    /// name of a trust refusal.
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Identity(c) => c.as_str(),
            Self::Shape { .. } => "DEP_CONFIG_UNKNOWN_KEY",
            Self::File { .. } | Self::Field { .. } | Self::KeyFile { .. } => "DEP_CONFIG_INVALID",
        }
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(c) => write!(
                f,
                "the node's trust domain refuses the metadata source: {}",
                c.as_str()
            ),
            Self::File { path, rule } | Self::KeyFile { path, rule } => {
                write!(f, "`{}`: {rule}", path.display())
            }
            Self::Shape { line, column } => write!(
                f,
                "not a {SCHEMA} document, or an unknown key (line {line}, column {column})"
            ),
            Self::Field { key, rule } => write!(f, "`{key}`: {rule}"),
        }
    }
}

impl std::error::Error for SourceError {}

pub(crate) fn field(key: &'static str, rule: &'static str) -> SourceError {
    SourceError::Field { key, rule }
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
) -> Result<PrincipalFacts, SourceError> {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    not(feature = "bed-config-source"),
    allow(dead_code, reason = "only the bed source reads ring rows")
)]
pub(crate) struct TokenRootRow {
    pub(crate) key_id: u32,
    pub(crate) state: String,
    pub(crate) not_after_ms: u64,
    pub(crate) key_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    not(feature = "bed-config-source"),
    allow(dead_code, reason = "only the bed source reads ring rows")
)]
pub(crate) struct SealRow {
    pub(crate) key_id: u32,
    pub(crate) key_file: PathBuf,
}

/// The ring rows of a document, which only the bed source reads (it fills them from 0600 key files); the product door
/// refuses a document that has any.
pub(crate) struct RingRows {
    pub(crate) token_root: Vec<TokenRootRow>,
    pub(crate) token_root_active: Option<u32>,
    pub(crate) s3_credential_seal: Vec<SealRow>,
    pub(crate) s3_credential_seal_active: Option<u32>,
}

impl RingRows {
    fn is_empty(&self) -> bool {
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

struct NamespaceFacts {
    scope: NamespaceScope,
    tenant_mirror: NonZeroU64,
    /// `(principal, mirror generation, facts)`: (0.32) the generation fences the facts of the same row.
    principal_mirrors: Vec<(PrincipalId, NonZeroU64, PrincipalFacts)>,
    owner: Option<PrincipalId>,
    default_bucket_profile: DefaultBucketProfile,
    authority: NamespaceAuthorityStandIn,
}

/// One XFS pool's registration, a `pools[]` row (SEAM-03 0.28 §3.16 item (e), OD-MD-29 item (11)). The loader has
/// checked every field; D9 E2b pairs it with storage's own `pools` and checks the declared attachment against the
/// observed one (never CP-019's check). The bed source names it `bed_source::BedPoolRow`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive] // only the loader builds one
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

/// The stand-ins one document states, every row checked at load (see the module note). Built only by
/// [`Catalog::from_signed`] / [`Catalog::load_signed`] (product) or by the bed source.
pub struct Catalog {
    /// The signed generation (product door); `None` for the bed's unsigned file.
    generation: Option<u64>,
    trust_domain: String,
    cluster: ClusterId,
    endpoints: Vec<(EndpointId, EndpointGeneration, NamespaceScope)>,
    assignments: Vec<(NodeId, NamespaceScope)>,
    namespaces: Vec<NamespaceFacts>,
    holders: Vec<(NodeId, InstanceRef)>,
    pools: Vec<CatalogPoolRow>,
    pool_node: Option<NodeId>,
}

impl fmt::Debug for Catalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Catalog")
            .field("trust_domain", &self.trust_domain)
            .field("endpoints", &self.endpoints.len())
            .field("assignments", &self.assignments.len())
            .field("namespaces", &self.namespaces.len())
            .field("holders", &self.holders.len())
            .field("pools", &self.pools.len())
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_id<T: core::str::FromStr>(
    s: &str,
    key: &'static str,
) -> Result<T, SourceError> {
    s.parse()
        .map_err(|_| field(key, "is not a canonical ID of its kind"))
}

fn scope_of(
    tenant: &str,
    namespace: &str,
    key: &'static str,
) -> Result<NamespaceScope, SourceError> {
    Ok(NamespaceScope {
        tenant: parse_id::<TenantId>(tenant, key)?,
        namespace: parse_id::<NamespaceId>(namespace, key)?,
    })
}

fn generation(g: u64, key: &'static str) -> Result<NonZeroU64, SourceError> {
    // SEAM-02 INV-DM-22: a generation is never 0
    NonZeroU64::new(g).ok_or_else(|| field(key, "is 0; a generation starts at 1"))
}

/// Lowercase hex, two characters per byte, nothing else.
pub(crate) fn lower_hex(s: &str) -> Option<Vec<u8>> {
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|p| Some((nibble(p[0])? << 4) | nibble(p[1])?))
        .collect()
}

/// One namespace's authority stand-in, checked by the SEAM-03 0.25 "Wire form v1" field rules at load, so the source
/// never holds what the adapter's answer check would refuse.
fn authority_of(r: &NamespaceAuthorityRow) -> Result<NamespaceAuthorityStandIn, SourceError> {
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

pub(crate) fn duplicate<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, a)| items[..i].contains(a))
}

// SEAM-03 OD-MD-29: (11) the pool registration; leaves with the InfraCatalog Pool 0x08 / Node 0x07 records

/// The longest `pools[].mount` accepted, in bytes (`PATH_MAX` less its NUL).
const MAX_MOUNT_LEN: usize = 4095;

/// A mount path in its one normalized spelling: absolute, not `/`, no control character (NUL, newline, tab, ...), at
/// most [`MAX_MOUNT_LEN`] bytes, and no empty, `.` or `..` segment (so no `//` and no trailing `/`). Checked on the
/// raw `/`-split text, because `Path::components` silently drops an interior `.` and repeated or trailing separators.
/// Stricter than storage's `pools` rule, which normalizes: two spellings of one mount can never pass the duplicate
/// and nesting checks. A space or a backslash stays legal (both are path bytes); log lines render the mount escaped.
fn bed_mount(s: &str) -> Option<PathBuf> {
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

/// The `pools[]` rows, each parsed in file order, then refused as a whole for a count above [`MAX_POOLS`], a repeated
/// pool or fs UUID, an equal or nested mount, a node that is not a holder, or a second node. Returns the rows and the
/// one node they name (`None` for no rows). Every refusal names the key and the rule, never a value.
fn pools_of(
    rows: &[PoolRow],
    holders: &[(NodeId, InstanceRef)],
) -> Result<(Vec<CatalogPoolRow>, Option<NodeId>), SourceError> {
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
        .collect::<Result<Vec<_>, SourceError>>()?;
    if pools.len() > MAX_POOLS {
        return Err(field("pools", "lists more than 16 rows"));
    }
    let ids: Vec<_> = pools.iter().map(|p| p.pool).collect();
    if duplicate(&ids) {
        return Err(field("pools[].pool", "is listed twice"));
    }
    let uuids: Vec<_> = pools.iter().map(|p| p.fs_uuid).collect();
    if duplicate(&uuids) {
        return Err(field("pools[].fs_uuid", "is listed twice"));
    }
    // SEAM-04 INV-PF-10: no pool root lies under another (component-wise, as storage's `pools` rule)
    let nested = pools.iter().enumerate().any(|(i, a)| {
        pools[..i]
            .iter()
            .any(|b| a.mount.starts_with(&b.mount) || b.mount.starts_with(&a.mount))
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
    // the single-node limit (lane nv-stx's Q1 ruling): it goes when E4/E5 dispatch by locator
    let node = pools.first().map(|p| p.node);
    if pools.iter().any(|p| Some(p.node) != node) {
        return Err(field(
            "pools[].node",
            "names a second node; the bed's rows name one node",
        ));
    }
    Ok((pools, node))
}

/// The file at `path`, at most [`MAX_FILE_LEN`] bytes.
pub(crate) fn read_bounded(path: &Path) -> Result<Vec<u8>, SourceError> {
    let bad = |rule| SourceError::File {
        path: path.to_path_buf(),
        rule,
    };
    let md = std::fs::metadata(path).map_err(|_| bad("cannot be read"))?;
    if md.len() > MAX_FILE_LEN {
        return Err(bad("is larger than 64 KiB"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE_LEN + 1).read_to_end(&mut bytes))
        .map_err(|_| bad("cannot be read"))?;
    if bytes.len() as u64 > MAX_FILE_LEN {
        return Err(bad("is larger than 64 KiB"));
    }
    Ok(bytes)
}

impl Catalog {
    /// Loads the signed catalog at `path` (product door; see the module note).
    ///
    /// # Errors
    /// [`SourceError`]: `File` for an unreadable or oversized file, then as [`from_signed`](Self::from_signed).
    pub fn load_signed(
        path: &Path,
        bundle: &VerifiedTrustBundle,
        floor: u64,
    ) -> Result<Self, SourceError> {
        Self::from_signed(&read_bounded(path)?, bundle, floor)
    }

    /// The catalog in `signed`, a v1 metadata catalog the cluster identity root signed, for a node whose trust bundle
    /// `bundle` verified under its root pin, at a catalog generation not below `floor` (the highest generation the node
    /// has accepted, at least 1; the caller keeps it durable).
    ///
    /// # Errors
    /// [`SourceError::Identity`]: `ID_CERT_CHAIN_INVALID` when `signed` is not a catalog signed by the bundle's pinned
    /// root (unsigned, bad signature, tampered byte, another root, another content type, a malformed payload);
    /// `ID_FLOOR_ROLLBACK` for a generation below `floor` (a `floor` of 0 too: it is never a default);
    /// `ID_TRUST_DOMAIN_MISMATCH` when its `trust_domain` is not the bundle's. [`SourceError::Field`] for a `cluster`
    /// other than the bundle's, for any ring row, and for every document rule; [`SourceError::Shape`] for the schema.
    /// Never a value.
    pub fn from_signed(
        signed: &[u8],
        bundle: &VerifiedTrustBundle,
        floor: u64,
    ) -> Result<Self, SourceError> {
        // SEAM-13 INV-ID-57: the catalog counts only under the root pin its own bundle verified under, with the
        // catalog's own content type; the caller cannot pair another pin
        let verified = verify_catalog(signed, bundle.root_pin())
            .map_err(|e| SourceError::Identity(e.id_code()))?;
        // SEAM-13 INV-ID-12: an older catalog signed by the same root never replays; a floor of 0 is refused, never read
        // as "no floor"
        if floor == 0 || verified.generation < floor {
            return Err(SourceError::Identity(IdCode::FloorRollback));
        }
        let (mut catalog, rings) = Self::parse(&verified.document, |td| {
            // SEAM-13 INV-ID-17: a catalog of another trust domain never loads, whoever signed it
            if td == bundle.trust_domain() {
                Ok(())
            } else {
                Err(SourceError::Identity(IdCode::TrustDomainMismatch))
            }
        })?;
        if catalog.cluster.as_bytes() != &bundle.cluster_id() {
            return Err(field("cluster", "differs from the trust bundle's cluster"));
        }
        // SEAM-03 INV-MD-61 OD-MD-29: no key material and no key file in a product catalog; rings are SEAM-13 §3.19's
        if !rings.is_empty() {
            return Err(field(
                "token_root",
                "ring members are not read from a signed catalog (SEAM-13 §3.19 delivery)",
            ));
        }
        catalog.generation = Some(verified.generation);
        Ok(catalog)
    }

    /// The signed catalog generation (the value a caller raises its floor to), or `None` for the bed's unsigned file.
    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    /// Parses `bytes` as a v1 document: the schema, then `domain` on its `trust_domain` (the caller's gate), then every
    /// row. Returns the catalog and the ring rows, which only the bed source reads.
    pub(crate) fn parse(
        bytes: &[u8],
        domain: impl FnOnce(&str) -> Result<(), SourceError>,
    ) -> Result<(Self, RingRows), SourceError> {
        let file: File = serde_json::from_slice(bytes).map_err(|e| SourceError::Shape {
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
            .collect::<Result<Vec<_>, SourceError>>()?;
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
            .collect::<Result<Vec<_>, SourceError>>()?;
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
                    .collect::<Result<Vec<_>, SourceError>>()?;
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
            .collect::<Result<Vec<_>, SourceError>>()?;
        let scopes: Vec<_> = namespaces.iter().map(|n| n.scope).collect();
        if duplicate(&scopes) {
            return Err(field("namespaces[].namespace", "is listed twice"));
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
            .collect::<Result<Vec<_>, SourceError>>()?;
        let hn: Vec<_> = holders.iter().map(|(n, _)| *n).collect();
        // an instance is its id (the generation is only its fence): the same instance at two generations is listed twice
        let hi: Vec<_> = holders.iter().map(|(_, i)| i.id).collect();
        if duplicate(&hn) || duplicate(&hi) {
            return Err(field("holders[]", "lists a node or an instance twice"));
        }
        // (0.28) the pool rows, after the holders they must name
        let (pools, pool_node) = pools_of(&file.pools, &holders)?;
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
                assignments,
                namespaces,
                holders,
                pools,
                pool_node,
            },
            rings,
        ))
    }

    /// The trust domain the document names (checked against the caller's gate at load).
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// The cluster's `authority_id` for sealed tokens (OD-MD-29 stand-in).
    pub fn cluster(&self) -> ClusterId {
        self.cluster
    }

    /// The pool registrations (`pools[]`, OD-MD-29 item (11)), in file order; empty when the document lists none.
    pub fn pools(&self) -> &[CatalogPoolRow] {
        &self.pools
    }

    /// The one node the pool rows name, or `None` when there are no rows (the single-node limit).
    pub fn pool_node(&self) -> Option<NodeId> {
        self.pool_node
    }

    /// How many storage nodes the document names as record holders (`holders[]`, each node listed once): the nodes a
    /// read may be sent to. Storage's option (A) refuses to start when it is more than one (its read barrier is per
    /// process).
    pub fn holder_count(&self) -> usize {
        self.holders.len()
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

    /// The namespace's default bucket profile, or `None` for a namespace the document does not list (OD-MD-29
    /// stand-in; read by CreateBucket once that path exists).
    pub fn default_bucket_profile(&self, scope: &NamespaceScope) -> Option<DefaultBucketProfile> {
        self.facts(scope).map(|n| n.default_bucket_profile)
    }

    fn facts(&self, scope: &NamespaceScope) -> Option<&NamespaceFacts> {
        // SEAM-03 INV-MD-02: keyed by the whole (tenant, namespace) scope, never by the namespace ID alone
        self.namespaces.iter().find(|n| n.scope == *scope)
    }
}

impl EndpointDirectory for Catalog {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        self.endpoints
            .iter()
            .find(|(id, gen_, _)| id == e && *gen_ == g)
            .map(|(_, _, s)| *s)
    }
}

impl ServiceAssignments for Catalog {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        self.assignments
            .iter()
            .any(|(node, s)| *node == peer.node && s == scope)
    }
}

// SEAM-03 INV-MD-61 OD-MD-29: (S1.23 P6) a CP-019 type, sealed here; its rows are checked at load and, in product, only
// under the cluster root's signature
impl crate::lb_adapter::seal::Sealed for Catalog {}

impl GuardStandIns for Catalog {
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64> {
        self.facts(scope)?
            .principal_mirrors
            .iter()
            .find(|(p, ..)| p == principal)
            .map(|(_, g, _)| *g)
    }
    // SEAM-03 INV-MD-02 OD-MD-29: (0.32) only the asked namespace's row of that principal, never another namespace's
    // SEAM-03 INV-MD-16: (0.32 §12 D13) the facts and the generation come from that one tuple, never two lookups
    fn principal_facts(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<FencedFacts> {
        self.facts(scope)?
            .principal_mirrors
            .iter()
            .find(|(p, ..)| p == principal)
            .map(|(_, g, f)| FencedFacts {
                facts: *f,
                mirror_generation: *g,
            })
    }
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64> {
        self.facts(scope).map(|n| n.tenant_mirror)
    }
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId> {
        self.facts(scope)?.owner
    }
    fn namespace_authority(&self, scope: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        self.facts(scope).map(|n| n.authority.clone())
    }
    // SEAM-03 INV-MD-02 OD-MD-29: (0.30) only the asked scope's endpoint rows, matched on the whole (tenant, namespace)
    fn endpoints_of(&self, scope: &NamespaceScope) -> Vec<(EndpointId, EndpointGeneration)> {
        self.endpoints
            .iter()
            .filter(|(_, _, s)| s == scope)
            .map(|(e, g, _)| (*e, *g))
            .collect()
    }
}

// SEAM-03 INV-MD-33 OD-MD-29: (0.22) the ResolveRead holder map; a hint, never authority
impl HolderDirectory for Catalog {
    fn instance_of(&self, node: &NodeId) -> Option<InstanceRef> {
        self.holders
            .iter()
            .find(|(n, _)| n == node)
            .map(|(_, i)| *i)
    }
}

/// A product build's stand-in source (S1.23 P6; lane nv-stx8's OD-MD-36 conditions): either no catalog, which is
/// exactly [`NoStandIns`](crate::lb_adapter::NoStandIns) (every port answers "not held", so the adapter refuses before
/// any read), or one catalog that [`Catalog::from_signed`] accepted. There is no third source and no fallback: a
/// catalog that fails to load is `None` too (logged by the caller), never a partly served catalog or another source.
#[derive(Clone, Debug, Default)]
pub enum ProductStandIns {
    /// No `[metadata] catalog`: the product path of SEAM-03 OD-MD-36 C1.
    #[default]
    None,
    /// A root-signed catalog at a generation not below its floor.
    Catalog(std::sync::Arc<Catalog>),
}

impl ProductStandIns {
    fn catalog(&self) -> Option<&Catalog> {
        match self {
            Self::None => None,
            Self::Catalog(c) => Some(c),
        }
    }
}

impl EndpointDirectory for ProductStandIns {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        self.catalog()?.namespace_of(e, g)
    }
}

impl ServiceAssignments for ProductStandIns {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        self.catalog().is_some_and(|c| c.is_assigned(peer, scope))
    }
}

// SEAM-03 INV-MD-61 OD-MD-36: (S1.23 P6) sealed here; `None` serves exactly what `NoStandIns` serves
impl crate::lb_adapter::seal::Sealed for ProductStandIns {}

impl GuardStandIns for ProductStandIns {
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64> {
        self.catalog()?.principal_mirror(scope, principal)
    }
    fn principal_facts(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<FencedFacts> {
        self.catalog()?.principal_facts(scope, principal)
    }
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64> {
        self.catalog()?.tenant_mirror(scope)
    }
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId> {
        self.catalog()?.namespace_owner(scope)
    }
    fn namespace_authority(&self, scope: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        self.catalog()?.namespace_authority(scope)
    }
    fn endpoints_of(&self, scope: &NamespaceScope) -> Vec<(EndpointId, EndpointGeneration)> {
        self.catalog()
            .map(|c| c.endpoints_of(scope))
            .unwrap_or_default()
    }
}

impl HolderDirectory for ProductStandIns {
    fn instance_of(&self, node: &NodeId) -> Option<InstanceRef> {
        self.catalog()?.instance_of(node)
    }
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
