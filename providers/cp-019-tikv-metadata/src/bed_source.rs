//! The bed-only metadata source of the LB adapter (SEAM-03 0.21 §3.16, OD-MD-29; the XO's Q1 (b) ruling of 3 November
//! 2026, conditions C1-C5). It exists only in a build with this crate's `bed-config-source` feature, which is in
//! neither `default` nor `generic` and which no other feature of this crate enables (C1).
//!
//! [`BedConfigSource`] answers the adapter ports that have no record or API yet from one JSON file
//! (`nv-stx.bed-metadata-source.v1`, at most 64 KiB, unknown keys refused at every level):
//! - the endpoint directory (SEAM-12 EndpointRecord `0x19`);
//! - the lb service assignments (SEAM-11 ServiceAssignment `0x0E`);
//! - the principal and tenant mirror generations (SEAM-03 OD-MD-24) and the namespace owner (SEAM-14 §3.3
//!   `TenantRecord.root_principal`);
//! - since SEAM-03 0.25, each namespace's `namespace_authority` stand-in (OD-MD-36), every field explicit and checked
//!   at load by the wire rules (`read_audit` must be written; `confidential-namespace` refuses the file);
//! - the namespace default bucket profile, which v1 accepts only as the explicit `none` (SEAM-07 OD-S3-28 (a));
//! - the `cp019-token-root` and `s3-credential-seal` ring members (SEAM-13 §3.19), each a key file holding the 32-byte
//!   key as 64 lowercase hex characters, which the operator fills by SSM parameter name
//!   (`ssm-secrets.py get <name> --out <file>`); the JSON holds paths only (C5);
//! - the cluster's `authority_id` for sealed tokens;
//! - the pool rows (SEAM-03 0.28, OD-MD-29 item (11)): [`BedPoolRow`], each on a `holders[]` node, all on one node.
//!
//! It also supplies [`BedHostClock`], the host wall clock, in place of SEAM-06's trusted clock, which has no
//! implementation yet. Each of these is an OD-MD-29 stand-in that leaves with its owner's record or API, and evidence
//! from a bed build never counts for T1-100 or a DoD row (C4).
//!
//! The S3 credential itself is **not** here: it is the real `0x08` record (SEAM-03 §3.6.11 R17), read from TiKV by the
//! adapter (C3).
//!
//! **The seed writers** (bed tooling, never a product write path). [`seed_credential`] writes that credential and, in
//! the same transaction, creates its namespace's `S` NsPolicy stripes at generation 1 (SEAM-03 §3.8 (b1); the SEAM-03
//! owner's Q9 Q-E answer), insert-if-absent. [`seed_bucket`] writes one bucket (catalog `0x02`, record `0x03` with an
//! explicit-`none` context, `S` bucket stripes, owner-only document `0x06`) only into a namespace that already has its
//! stripes, and never writes a namespace record or anything for the bucket's owner. `S` is a [`PolicyStripes`], which
//! loads only as 16 (the product's stripe selection is `mod 16`) and is passed in until OD-MD-36 exits. Both judge the
//! namespace by one symmetric rule: all `S` stripes stored at one policy generation is a namespace, none is no
//! namespace, and any other set is malformed state, refused with nothing written. Both run their reads and writes
//! through [`SeedTxn`]. [`seed_credential`] also writes the seeded principal's OD-MD-24 (a) mirror row (S1.14 task 3),
//! with the facts the seed tool's fragment states (generation 1, a local user of the tenant, active), insert-if-absent;
//! the adapter reads that row before this source's file values, which stay the fallback for unseeded principals.
//!
//! **Runtime gate (C2).** [`BedConfigSource::load`] takes a [`DevTrustDomain`], which only
//! [`DevTrustDomain::from_verified`] makes: from SEAM-13 `VerifiedLeaf`s (chains verified to the node's trust bundle),
//! never from a configuration string. A `prod` leaf, two leaves of different domains or a domain outside the §3.12
//! ABNF `dev-` + 1..=16 `[a-z0-9]` refuses, so a non-dev node never starts the source. The file's own `trust_domain`
//! must also equal the verified one (a second check, never the gate).
//!
//! **Key files have one door (SEAM-13 INV-ID-14; R1-T6 of the B1 review of #577).** Every private file is judged by
//! this process's own uid view, and the view is never a parameter of a public function, so no caller can make another
//! user's file pass. Outside this crate each of these must fail to compile:
//!
//! ```compile_fail
//! let _ = nv_stx_cp_019_tikv_metadata::bed_source::read_private_file_with;
//! ```
//! ```compile_fail
//! let _ = nv_stx_cp_019_tikv_metadata::bed_source::read_key_file_with;
//! ```
//! ```compile_fail
//! let _ = nv_stx_cp_019_tikv_metadata::bed_source::BedConfigSource::load_with;
//! ```
//! ```compile_fail
//! let _ = nv_stx_cp_019_tikv_metadata::bed_source::BedConfigSource::from_json_with;
//! ```
//! ```compile_fail
//! let _ = nv_stx_cp_019_tikv_metadata::bed_source::process_uids;
//! ```
//!
//! while the doors, which always use this process's own view, compile (so each refusal above is the privacy rule, not
//! a missing module):
//!
//! ```
//! use nv_stx_cp_019_tikv_metadata::bed_source::{
//!     BedConfigSource, read_key_file, read_private_file,
//! };
//! let _ = (read_private_file, read_key_file, BedConfigSource::load, BedConfigSource::from_json);
//! ```
// SEAM-03 INV-MD-61 OD-MD-29: every stand-in here leaves when its owner's record or API lands

use std::fmt;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::lb_adapter::{
    EndpointDirectory, FencedFacts, GuardStandIns, HolderDirectory, NamespaceAuthorityStandIn,
    PrincipalFacts, ServiceAssignments,
};
use crate::record_value::Row;
use crate::token_seal::{RingKey, RingKeyState, TokenRootRing};
use core::num::{NonZeroU16, NonZeroU64};
use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, RingSecretSealer};
use nv_stx_auth::s3cred::{Clock, SECRET_LEN, SealedSecret, SecretOpener, SecretSealer};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::names::{VerifiedLeaf, require_dev};
use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::authority::{
    BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, MdError, NamespaceKey,
    PolicyStripeKey, STRIPES, StripeScope,
};
use nv_stx_metadata::lb_adapter::{MembershipFact, ReadAudit};
use nv_stx_metadata::records::policy_state::{BucketNameEntry, BucketRecord};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_net::proc_ids::{self, OwnerRefusal, ProcIdsError, ProcessIds};
use nv_stx_types::generation::{
    EndpointGeneration, InstanceGeneration, NamespaceEpoch, ProfileVersion,
    ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, ClusterId, CredentialId, EndpointId, InstanceId,
    NamespaceId, NamespaceProfileId, NodeId, PrincipalId, SecurityDomainId, TenantId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::TrustClass;
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::{Cbe, NamespaceScope, ProviderRef, Selection, ServiceInstanceRef};
use serde::Deserialize;
use zeroize::Zeroizing;

/// The schema name the file must carry.
pub const SCHEMA: &str = "nv-stx.bed-metadata-source.v1";
/// The largest file accepted.
pub const MAX_FILE_LEN: u64 = 64 * 1024;
/// A ring key file is exactly this many raw bytes.
pub const RING_KEY_LEN: usize = 32;
/// The most `pools[]` rows a file may list. It equals nv-stx-storage's `config::MAX_POOLS` (the storage node's pool
/// bound); D9 E2b adds the cross-crate equality test in storage, which can see both.
pub const MAX_POOLS: usize = 16;

/// Marks the bed source in a binary: a build without the feature must not contain it (the storage artifact check,
/// D9-1b, looks for these bytes in both halves).
#[used]
static BED_SOURCE_MARKER: [u8; 24] = *b"nvstx-bed-config-source1";

/// The trust domain of the node's verified identity, known to be a development domain (C2). Its only constructor is
/// [`DevTrustDomain::from_verified`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevTrustDomain(String);

impl DevTrustDomain {
    /// The node's development trust domain from its verified service leaf and, where the node holds one, its verified
    /// meta-plane leaf (SEAM-13 §3.1: every leaf of one node carries the same domain).
    ///
    /// # Errors
    /// [`BedSourceError::Identity`]: `ID_TRUST_DOMAIN_MISMATCH` for a `prod` leaf or two leaves of different domains;
    /// the codes `require_dev` names for anything else. Never a fallback.
    pub fn from_verified(
        svc: &VerifiedLeaf,
        meta: Option<&VerifiedLeaf>,
    ) -> Result<Self, BedSourceError> {
        let mut leaves = vec![svc];
        leaves.extend(meta);
        // SEAM-13 INV-ID-17: a production identity never starts the bed source; the domain comes from verified leaves only
        require_dev(&leaves)
            .map(Self)
            .map_err(BedSourceError::Identity)
    }

    /// The domain, `dev-<id>`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why the bed source refuses to start. Each refusal names a key and a rule, never a value; the caller exits 78.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BedSourceError {
    /// The trust-domain gate (C2).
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
    /// A ring key file breaks its rule.
    KeyFile { path: PathBuf, rule: &'static str },
}

impl BedSourceError {
    /// The SEAM-19 rule name of a configuration refusal (the storage precedent, `config.rs`), or the SEAM-13 code
    /// name of a trust-domain refusal.
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Identity(c) => c.as_str(),
            Self::Shape { .. } => "DEP_CONFIG_UNKNOWN_KEY",
            Self::File { .. } | Self::Field { .. } | Self::KeyFile { .. } => "DEP_CONFIG_INVALID",
        }
    }
}

impl fmt::Display for BedSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(c) => write!(
                f,
                "the node's trust domain refuses the bed source: {}",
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

impl std::error::Error for BedSourceError {}

fn field(key: &'static str, rule: &'static str) -> BedSourceError {
    BedSourceError::Field { key, rule }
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
) -> Result<PrincipalFacts, BedSourceError> {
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
struct TokenRootRow {
    key_id: u32,
    state: String,
    not_after_ms: u64,
    key_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealRow {
    key_id: u32,
    key_file: PathBuf,
}

/// One `cp019-token-root` ring member: `(key_id, state, not_after_ms, key)`.
type RingMember = (u32, RingKeyState, u64, Zeroizing<[u8; RING_KEY_LEN]>);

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

/// One XFS pool's registration on the bed, a `pools[]` row (SEAM-03 0.28 §3.16 item (e), OD-MD-29 item (11)). The
/// loader has checked every field; D9 E2b pairs it with storage's own `pools` and checks the declared attachment
/// against the observed one (never CP-019's check).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive] // only the loader builds one
pub struct BedPoolRow {
    /// The storage node that opens the pool: a `holders[]` node, the same for every row on the bed.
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

/// The bed's stand-ins, loaded from one file under a verified development trust domain (see the module note).
pub struct BedConfigSource {
    trust_domain: DevTrustDomain,
    cluster: ClusterId,
    endpoints: Vec<(EndpointId, EndpointGeneration, NamespaceScope)>,
    assignments: Vec<(NodeId, NamespaceScope)>,
    namespaces: Vec<NamespaceFacts>,
    token_root: Vec<RingMember>,
    token_root_active: Option<u32>,
    seal: RingSecretOpener,
    seal_key_ids: Vec<u32>,
    sealer: RingSecretSealer,
    seal_active: Option<u32>,
    holders: Vec<(NodeId, InstanceRef)>,
    pools: Vec<BedPoolRow>,
    pool_node: Option<NodeId>,
}

impl fmt::Debug for BedConfigSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // key bytes are never rendered: ring members show their IDs only
        f.debug_struct("BedConfigSource")
            .field("trust_domain", &self.trust_domain)
            .field("endpoints", &self.endpoints.len())
            .field("assignments", &self.assignments.len())
            .field("namespaces", &self.namespaces.len())
            .field(
                "token_root",
                &self
                    .token_root
                    .iter()
                    .map(|(id, ..)| *id)
                    .collect::<Vec<_>>(),
            )
            .field("s3_credential_seal", &self.seal_key_ids)
            .field("s3_credential_seal_active", &self.seal_active)
            .field("pools", &self.pools.len())
            .finish_non_exhaustive()
    }
}

fn parse_id<T: core::str::FromStr>(s: &str, key: &'static str) -> Result<T, BedSourceError> {
    s.parse()
        .map_err(|_| field(key, "is not a canonical ID of its kind"))
}

fn scope_of(
    tenant: &str,
    namespace: &str,
    key: &'static str,
) -> Result<NamespaceScope, BedSourceError> {
    Ok(NamespaceScope {
        tenant: parse_id::<TenantId>(tenant, key)?,
        namespace: parse_id::<NamespaceId>(namespace, key)?,
    })
}

fn generation(g: u64, key: &'static str) -> Result<NonZeroU64, BedSourceError> {
    // SEAM-02 INV-DM-22: a generation is never 0
    NonZeroU64::new(g).ok_or_else(|| field(key, "is 0; a generation starts at 1"))
}

/// Lowercase hex, two characters per byte, nothing else.
fn lower_hex(s: &str) -> Option<Vec<u8>> {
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
fn authority_of(r: &NamespaceAuthorityRow) -> Result<NamespaceAuthorityStandIn, BedSourceError> {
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

fn duplicate<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, a)| items[..i].contains(a))
}

// SEAM-03 OD-MD-29: (11) the bed pool registration; leaves with the InfraCatalog Pool 0x08 / Node 0x07 records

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
) -> Result<(Vec<BedPoolRow>, Option<NodeId>), BedSourceError> {
    let pools = rows
        .iter()
        .map(|r| {
            Ok(BedPoolRow {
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
        .collect::<Result<Vec<_>, BedSourceError>>()?;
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
    // the bed's single-node limit (lane nv-stx's Q1 ruling): it goes when E4/E5 dispatch by locator
    let node = pools.first().map(|p| p.node);
    if pools.iter().any(|p| Some(p.node) != node) {
        return Err(field(
            "pools[].node",
            "names a second node; the bed's rows name one node",
        ));
    }
    Ok((pools, node))
}

/// Reads one ring key file: an absolute path to a regular file (not a symlink), mode 0600 or tighter, owned by this
/// process's uid, holding the [`RING_KEY_LEN`]-byte key as exactly 64 lowercase hex characters, with one trailing
/// newline allowed. Hex, because an SSM parameter is text: `ssm-secrets.py get <name> --out <file>` writes the key file
/// as stored, with no conversion step. The path is the only thing an error names (C5).
///
/// # Errors
/// [`BedSourceError::KeyFile`] naming the path and the rule.
pub fn read_key_file(path: &Path) -> Result<Zeroizing<[u8; RING_KEY_LEN]>, BedSourceError> {
    read_key_file_with(path, process_uids)
}

/// [`read_key_file`], with ownership judged against `uids` (crate-private: see [`UidView`]).
///
/// # Errors
/// As [`read_key_file`].
pub(crate) fn read_key_file_with(
    path: &Path,
    uids: UidView,
) -> Result<Zeroizing<[u8; RING_KEY_LEN]>, BedSourceError> {
    let mut text = read_private_file_with(path, 2 * RING_KEY_LEN + 1, uids)?;
    if text.last() == Some(&b'\n') {
        text.pop();
    }
    let bad = || BedSourceError::KeyFile {
        path: path.to_path_buf(),
        rule: "is not exactly 64 lowercase hex characters",
    };
    if text.len() != 2 * RING_KEY_LEN {
        return Err(bad());
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut key = Zeroizing::new([0u8; RING_KEY_LEN]);
    // the length is exactly 2 * RING_KEY_LEN (checked above), so there is no remainder
    let (pairs, _) = text.as_chunks::<2>();
    for (k, pair) in key.iter_mut().zip(pairs) {
        *k = (nibble(pair[0]).ok_or_else(bad)? << 4) | nibble(pair[1]).ok_or_else(bad)?;
    }
    Ok(key)
}

/// Reads a secret-bearing file of at most `max` bytes: an absolute path to a regular file (not a symlink), mode 0600 or
/// tighter, owned by this process's uid. The bytes are wiped when dropped; the path is the only thing an error names.
///
/// # Errors
/// [`BedSourceError::KeyFile`] naming the path and the rule.
pub fn read_private_file(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>, BedSourceError> {
    read_private_file_with(path, max, process_uids)
}

/// Where a private-file check reads this process's uids, or the rule that refuses when it cannot. The product always
/// passes [`process_uids`]; only this crate's own tests pass another view. It is never part of a public signature, so
/// no caller outside this crate can supply a view that makes another user's file pass (R1-T6; nv-stx-lb and
/// nv-stx-storage keep their `parse_with` seams `pub(crate)` for the same reason).
pub(crate) type UidView = fn() -> Result<ProcessIds, &'static str>;

/// This process's view, from SEAM-13's one reader ([`proc_ids::current`], INV-ID-58): its effective uid and the
/// kernel overflow uid, which this process's uid and every file owner read as in a user namespace that does not map
/// them. Either source unreadable or malformed fails closed.
///
/// # Errors
/// The rule naming which view could not be read.
pub(crate) fn process_uids() -> Result<ProcessIds, &'static str> {
    // SEAM-13 INV-ID-58: the process's ids come only from nv_stx_net::proc_ids, and a reader refusal refuses the file
    proc_ids::current().map_err(|e| match e {
        ProcIdsError::OverflowUnreadable | ProcIdsError::OverflowMalformed => {
            "cannot establish file ownership (the kernel overflow uid is unreadable)"
        }
        _ => "cannot read this process's uid",
    })
}

/// The owner rule, pure so that it holds in every environment: SEAM-13's one rule ([`proc_ids::owner_rule`]), the
/// file's `owner` against `ids`. When the effective uid is the overflow uid, this process runs in a user namespace that
/// does not map it, and every owner the kernel reports (root's and this process's own included) reads as that same
/// uid, so ownership cannot be established and the file is refused.
pub(crate) fn check_owner(owner: u32, ids: ProcessIds) -> Result<(), &'static str> {
    // SEAM-13 INV-ID-14: a key another user controls is never accepted, nor one whose owner cannot be told from ours
    // SEAM-13 INV-ID-58: the one owner rule, the unmapped refusal first; any refusal refuses the file
    match proc_ids::owner_rule(owner, ids) {
        Ok(()) => Ok(()),
        Err(OwnerRefusal::NotOwner) => Err("must be owned by this process's uid"),
        Err(_) => Err("cannot establish file ownership (this process's uid is unmapped)"),
    }
}

/// [`read_private_file`], with ownership judged against `uids` (crate-private: see [`UidView`]).
///
/// # Errors
/// As [`read_private_file`].
pub(crate) fn read_private_file_with(
    path: &Path,
    max: usize,
    uids: UidView,
) -> Result<Zeroizing<Vec<u8>>, BedSourceError> {
    let bad = |rule| BedSourceError::KeyFile {
        path: path.to_path_buf(),
        rule,
    };
    if !path.is_absolute() {
        return Err(bad("must be an absolute path"));
    }
    let before = std::fs::symlink_metadata(path).map_err(|_| bad("cannot be read"))?;
    if !before.file_type().is_file() {
        return Err(bad("must be a regular file (no symlink)"));
    }
    if before.mode() & 0o077 != 0 {
        return Err(bad("must be mode 0600 or tighter"));
    }
    let ids = uids().map_err(bad)?;
    check_owner(before.uid(), ids).map_err(bad)?;
    let f = std::fs::File::open(path).map_err(|_| bad("cannot be read"))?;
    // the file opened is the file checked: a swap between the check and the open changes the inode
    let after = f.metadata().map_err(|_| bad("cannot be read"))?;
    if (after.dev(), after.ino()) != (before.dev(), before.ino()) {
        return Err(bad("changed while it was being opened"));
    }
    let cap = u64::try_from(max)
        .map_err(|_| bad("cannot be read"))?
        .saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(max.saturating_add(1)));
    f.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|_| bad("cannot be read"))?;
    if bytes.len() > max {
        return Err(bad("is longer than its format allows"));
    }
    Ok(bytes)
}

/// The one write transaction a bed seed runs in: TiKV's optimistic transaction in the tools and their real-TiKV
/// scenarios, an in-memory double in their unit tests. Bed tooling only (OD-MD-29); never a product write path.
pub trait SeedTxn {
    /// The stored value at `key`, read in this transaction.
    ///
    /// # Errors
    /// The store's failure class.
    fn get(&mut self, key: &[u8]) -> impl Future<Output = Result<Option<Vec<u8>>, MdError>>;
    /// Inserts `value` at `key`. A key that already exists fails the transaction, and nothing it holds is written.
    ///
    /// # Errors
    /// The store's failure class.
    fn insert(&mut self, key: Vec<u8>, value: Vec<u8>)
    -> impl Future<Output = Result<(), MdError>>;
}

impl SeedTxn for tikv_client::Transaction {
    async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        tikv_client::Transaction::get(self, key.to_vec())
            .await
            .map_err(|e| crate::authority::map_client_error(&e, None))
    }
    async fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        tikv_client::Transaction::insert(self, key, value)
            .await
            .map_err(|e| crate::authority::map_client_error(&e, None))
    }
}

/// A namespace's policy-stripe count `S`: the NamespaceDescriptor's `policy_stripes` (SEAM-03 §3.6, fixed at creation,
/// default 16), which every bucket of the namespace shares. Known limit: S is passed in, not read from
/// `policy_stripes`, until OD-MD-36 exits (no record carries it yet), so the seeds take it as this value and check the
/// stored stripes against it. Only `STRIPES` (16) loads: the product's `stripe_from_digest` is `mod STRIPES`
/// (OD-MD-07), so a namespace of any other S would guard publications on stripes it does not have, until that function
/// takes S (nv-stx's Q9 ruling R-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyStripes(u16);

impl PolicyStripes {
    /// The bed's `S`: the seam's default, OD-MD-07's `STRIPES`.
    pub const BED_DEFAULT: Self = Self(STRIPES);

    /// `S`, or `None` for any S but `STRIPES`.
    ///
    /// The change that lets this accept an S other than `STRIPES` also brings back the mutant M-stripes-hardcoded
    /// (`0..S` → `0..STRIPES` in the seeds) and its S = 4 and S = 8 tests, retired while S is always `STRIPES` (Q9
    /// plan §10, ruling R-3).
    #[must_use]
    pub fn new(s: u16) -> Option<Self> {
        // SEAM-03 INV-MD-16 OD-MD-07: S must equal the stripe selection's modulus, or a publication's guard stripe
        // could lie outside the namespace's S
        (s == STRIPES).then_some(Self(s))
    }

    /// The count.
    #[must_use]
    pub fn get(self) -> u16 {
        self.0
    }
}

/// What the credential seed did with the namespace's `S` NsPolicy stripes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceStripes {
    /// The namespace had none of its stripes: all `S` were written at generation 1.
    Written,
    /// The namespace had exactly its `S` stripes: every stripe was left as stored.
    Kept,
}

/// The `S` NsPolicy stripes of a new namespace, each at generation 1: `(key, value)`, owned by `scope`.
///
/// # Errors
/// The codecs' refusals.
pub fn namespace_stripe_rows(
    scope: &NamespaceScope,
    s: PolicyStripes,
) -> Result<Vec<Row>, MdError> {
    stripe_rows(scope, StripeScope::Namespace, s)
}

/// The `S` PolicyStripes of `stripes` in `scope`, each at generation 1 (SEAM-03 §3.8 (b1): a guard record that
/// exists by construction is written with the scope that makes it readable, at generation 1).
fn stripe_rows(
    scope: &NamespaceScope,
    stripes: StripeScope,
    s: PolicyStripes,
) -> Result<Vec<Row>, MdError> {
    // SEAM-03 INV-MD-16: exactly the scope's S stripes, never a fixed count
    (0..s.get())
        .map(|stripe| {
            let k = PolicyStripeKey {
                scope: stripes,
                stripe,
            }
            .encode_in(scope)?;
            // SEAM-02 INV-DM-22: a policy generation starts at 1, never 0
            let v = crate::record_value::encode_owned(
                scope,
                &k,
                &PolicyStripe {
                    policy_generation: 1,
                },
            )?;
            Ok((k, v))
        })
        .collect()
}

/// Whether `scope`'s namespace exists, judged from its stored NsPolicy stripes against its `s` (the SEAM-03 owner's
/// symmetric rule, nv-stx's Q9 correction 2): `false` when none of its stripes is stored, `true` when exactly stripes
/// `0..S` are, all at one `policy_generation`. Every index of the stripe key space (`0..STRIPES`, OD-MD-07) is read,
/// so a stripe beyond `S` counts too.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for any other set (stripe 0 without another stripe, another stripe without stripe 0, or a
/// stripe beyond `S`) or for stripes at two generations: malformed state, never filled in or kept; a stored stripe
/// that fails the §3.5 owner check or its body rules; or the store's failure class.
async fn namespace_seeded<T: SeedTxn>(
    txn: &mut T,
    scope: &NamespaceScope,
    s: PolicyStripes,
) -> Result<bool, MdError> {
    let (mut any, mut partial, mut mixed) = (false, false, false);
    // which stripe indices are stored, bit i for stripe i (STRIPES is 16), for the refusal's log line
    let mut present: u32 = 0;
    let mut generation: Option<u64> = None;
    for stripe in 0..STRIPES {
        let k = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe,
        }
        .encode_in(scope)?;
        let here = match txn.get(&k).await? {
            None => false,
            // SEAM-03 INV-MD-05: a stored stripe is read through CP-019's reader, owner stamp included
            Some(v) => {
                let g = crate::authority::decode_record::<PolicyStripe>(&k, &v)?
                    .record
                    .policy_generation;
                // SEAM-03 INV-MD-16: one namespace policy generation on every stripe, never "newer wins"
                mixed |= *generation.get_or_insert(g) != g;
                true
            }
        };
        any |= here;
        present |= u32::from(here) << stripe;
        partial |= here != (stripe < s.get());
    }
    // SEAM-03 INV-MD-16: a namespace with some of its S stripes, or with stripes at two generations, is malformed
    // state; the seed refuses before any insert, so its transaction writes nothing. The two refusals carry their own
    // detail, so a capture names the check that refused
    let refusal = match (any, partial, mixed) {
        (false, _, _) => return Ok(false),
        (true, false, false) => return Ok(true),
        (true, true, _) => {
            "the namespace's NsPolicy stripes are neither all of its S nor none (partial)"
        }
        (true, false, true) => {
            "the namespace's NsPolicy stripes carry two policy generations (mixed)"
        }
    };
    tracing::warn!(
        check = if partial { "partial" } else { "mixed" },
        stripes_present = present,
        s = s.get(),
        "bed seed refused a malformed namespace"
    );
    Err(MdCodecError::ValueMalformed(refusal).into())
}

/// The namespace epoch of a seeded bed namespace: the `namespace_authority.namespace_epoch` the seed tool's bed-source
/// fragment declares, and the epoch of the NamespaceFence the seed writes, so the two always agree.
pub const BED_NAMESPACE_EPOCH: u64 = 1;

/// The NamespaceFence `0x0F` row to insert for `scope` (SEAM-06 §3.17; WP-D0-13 task 5): `Active` at
/// [`BED_NAMESPACE_EPOCH`] when the namespace has none, `None` when one is stored (kept as stored, after CP-019's
/// reader has checked its owner stamp and body). The publication path refuses every write of a namespace without one.
///
/// # Errors
/// A stored fence that fails the §3.5 owner check or its body rules, or the store's failure class.
async fn namespace_fence_row<T: SeedTxn>(
    txn: &mut T,
    scope: &NamespaceScope,
) -> Result<Option<Row>, MdError> {
    use nv_stx_metadata::authority::NamespaceFenceKey;
    use nv_stx_metadata::records::namespace_fence::NamespaceFence;
    let k = NamespaceFenceKey.encode_in(scope)?;
    if let Some(v) = txn.get(&k).await? {
        // SEAM-03 INV-MD-05: a stored fence is read through CP-019's reader, owner stamp included
        crate::authority::decode_record::<NamespaceFence>(&k, &v)?;
        return Ok(None);
    }
    let v =
        crate::record_value::encode_owned(scope, &k, &NamespaceFence::active(BED_NAMESPACE_EPOCH))?;
    Ok(Some((k, v)))
}

/// The OD-MD-24 (a) principal mirror row to insert for the credential's principal (S1.14 task 3): `LocalUser`, homed
/// in the credential's tenant, `Active`, generation 1, when the namespace stores none; `None` when one is stored (kept
/// as stored, after CP-019's reader has checked it). `LookupCredential` and `ReadPolicyState` read this row before the
/// bed file's stand-in.
///
/// # Errors
/// A stored row that fails the §3.5 owner check or its body rules, or the store's failure class.
async fn principal_mirror_row<T: SeedTxn>(
    txn: &mut T,
    rec: &nv_stx_auth::s3cred::S3CredentialRecord,
) -> Result<Option<Row>, MdError> {
    use nv_stx_metadata::authority::PrincipalMirrorKey;
    use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
    let k = PrincipalMirrorKey {
        principal: rec.principal_id,
    }
    .encode_in(&rec.scope)?;
    if let Some(v) = txn.get(&k).await? {
        // SEAM-03 INV-MD-05: a stored row is read through CP-019's reader, owner stamp included
        crate::authority::decode_record::<PrincipalMirror>(&k, &v)?;
        return Ok(None);
    }
    // SEAM-02 INV-DM-30: the seeded principal is homed in the credential's own tenant
    let row = PrincipalMirror::new(
        &rec.principal_id,
        1,
        PrincipalKind::LocalUser,
        PrincipalHome::Tenant(rec.scope.tenant),
        true,
    );
    let v = crate::record_value::encode_owned(&rec.scope, &k, &row)?;
    Ok(Some((k, v)))
}

/// [`seed_credential`]'s writes in `txn`, which the caller commits or rolls back.
///
/// # Errors
/// As [`seed_credential`].
pub async fn seed_credential_in<T: SeedTxn>(
    txn: &mut T,
    rec: &nv_stx_auth::s3cred::S3CredentialRecord,
    s: PolicyStripes,
) -> Result<NamespaceStripes, MdError> {
    use crate::authority::{CoupledWrite, check_bucket_context_coupling};
    use nv_stx_metadata::authority::Record;
    use nv_stx_metadata::records::policy_state::S3CredentialById;
    let [(k08, v08), (k45, v45)] = crate::record_value::credential_rows(rec)?;
    let (mut b08, mut b45) = (Vec::new(), Vec::new());
    crate::record_value::credential_body(rec).encode_body(&mut b08)?;
    S3CredentialById {
        access_key_id: rec.access_key_id.as_bytes().to_vec(),
    }
    .encode_body(&mut b45)?;
    // SEAM-03 INV-MD-38: R18, the pair is coupled before anything is written
    check_bucket_context_coupling([
        CoupledWrite {
            key: &k08,
            put: Some((1, &b08)),
        },
        CoupledWrite {
            key: &k45,
            put: Some((1, &b45)),
        },
    ])?;
    // SEAM-03 INV-MD-16: (Q9, the SEAM-03 owner's Q-E answer and correction 2; §3.8 (b1)) the namespace's S NsPolicy
    // stripes exist by construction: written with the namespace, in this transaction, insert-if-absent. A namespace
    // with all S keeps every stripe as stored; one with none gets all S; any other set is refused before any insert
    let stripes = if namespace_seeded(txn, &rec.scope, s).await? {
        None
    } else {
        Some(namespace_stripe_rows(&rec.scope, s)?)
    };
    let fence = namespace_fence_row(txn, &rec.scope).await?;
    let mirror = principal_mirror_row(txn, rec).await?;
    txn.insert(k08, v08).await?;
    txn.insert(k45, v45).await?;
    if let Some((k, v)) = fence {
        txn.insert(k, v).await?;
    }
    if let Some((k, v)) = mirror {
        txn.insert(k, v).await?;
    }
    let Some(rows) = stripes else {
        return Ok(NamespaceStripes::Kept);
    };
    for (k, v) in rows {
        txn.insert(k, v).await?;
    }
    Ok(NamespaceStripes::Written)
}

/// Writes one S3 credential as its real coupled rows (SEAM-03 §3.6.11 R17 + R18): the `0x08` record and its `0x45`
/// index, owner-stamped to the credential's scope, in one TiKV transaction, each insert-if-absent. CP-019's own
/// coupling check runs over the pair before anything is sent. Used by the bed seed tool and its real-TiKV scenario;
/// it is not a product write path (a product credential write needs SEAM-03 to define a non-publication commit's
/// reconcile identity, SEAM-20 INV-ERR-13, which `TikvTxn` refuses without).
///
/// # Errors
/// The codecs' refusals, `MD_VALUE_MALFORMED` from the coupling check, or the store's failure class; a key that
/// already exists aborts the transaction and writes nothing.
pub async fn seed_credential(
    client: &tikv_client::TransactionClient,
    rec: &nv_stx_auth::s3cred::S3CredentialRecord,
) -> Result<NamespaceStripes, MdError> {
    use crate::authority::map_client_error;
    let mut txn = client
        .begin_optimistic()
        .await
        .map_err(|e| map_client_error(&e, None))?;
    if let Err(r) = crate::layout::check_in(&mut txn).await {
        let _ = txn.rollback().await;
        return Err(r.into_md());
    }
    match seed_credential_in(&mut txn, rec, PolicyStripes::BED_DEFAULT).await {
        Ok(stripes) => match txn.commit().await {
            Ok(_) => Ok(stripes),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        },
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

// The owner-only document and the bucket-name rule are the product's (`bucket_admin`, CreateBucket), shared with the
// bed seed so both give the same verdict and write the same bytes
pub use crate::bucket_admin::{OWNER_ONLY_POLICY, is_bucket_name};

/// One bed bucket to write: every ID drawn by the caller from the OS random source, never derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketSeed {
    /// The namespace, which the credential seed must already have written.
    pub scope: NamespaceScope,
    pub bucket: BucketId,
    /// The bucket name; [`bucket_rows`] refuses one that breaks the SEAM-02 rules ([`is_bucket_name`]).
    pub name: Vec<u8>,
    /// The owner: the bucket's `owner_principal` in both its catalog entry and its record.
    pub owner: PrincipalId,
    /// The ID of the bucket's encryption profile, explicit `none`.
    pub encryption_profile: BucketEncryptionProfileId,
    /// The `none` profile's security domain.
    pub security_domain: SecurityDomainId,
    pub created_at_ns: i64,
    /// The namespace's `S`, which the bucket's own stripes share; the namespace's stored stripes must be exactly
    /// `0..S`.
    pub policy_stripes: PolicyStripes,
}

/// What the bucket seed did. Only `Written` wrote anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BucketSeedOutcome {
    /// The catalog entry, the record, the `S` bucket stripes and the policy document.
    Written,
    /// The name is already a bucket of the namespace, this one; nothing was written.
    NameTaken(BucketId),
    /// The namespace has none of its NsPolicy stripes (the credential seed never wrote it); nothing was written.
    NamespaceUnseeded,
}

/// The rows of one new bucket, `(key, value)`, owned by its namespace.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a name outside the SEAM-02 rules ([`is_bucket_name`]), before anything else; the codecs'
/// refusals.
pub fn bucket_rows(seed: &BucketSeed) -> Result<Vec<Row>, MdError> {
    use crate::authority::{CoupledWrite, check_bucket_context_coupling};
    use nv_stx_metadata::authority::Record;
    // Rule (SEAM-02 §3.3 BucketName): the library refuses an invalid name itself, so no caller of the seed (the tool
    // or any other) can write one
    if !is_bucket_name(&seed.name) {
        return Err(
            MdCodecError::ValueMalformed("the bucket name breaks the SEAM-02 rules").into(),
        );
    }
    let s = &seed.scope;
    // the one builder of a new bucket's records, shared with the product's CreateBucket (bucket_admin)
    let crate::bucket_admin::NewBucketRecords {
        catalog,
        record,
        document,
    } = crate::bucket_admin::new_bucket_records(&crate::bucket_admin::NewBucket {
        bucket: seed.bucket,
        name: &seed.name,
        owner: seed.owner,
        encryption_profile: seed.encryption_profile,
        security_domain: seed.security_domain,
        created_at_ns: seed.created_at_ns,
    })?;
    let k02 = BucketNameKey {
        name: seed.name.clone(),
    }
    .encode_in(s)?;
    let k03 = BucketRecordKey {
        bucket: seed.bucket,
    }
    .encode_in(s)?;
    let (mut b02, mut b03) = (Vec::new(), Vec::new());
    catalog.encode_body(&mut b02)?;
    record.encode_body(&mut b03)?;
    // SEAM-03 INV-MD-38: the catalog entry is written only with its Active record (CP-019's own write-set check)
    check_bucket_context_coupling([
        CoupledWrite {
            key: &k02,
            put: Some((BucketNameEntry::SCHEMA_VERSION, &b02)),
        },
        CoupledWrite {
            key: &k03,
            put: Some((BucketRecord::SCHEMA_VERSION, &b03)),
        },
    ])?;
    let v02 = crate::record_value::encode_owned(s, &k02, &catalog)?;
    let v03 = crate::record_value::encode_owned(s, &k03, &record)?;
    let mut rows = vec![(k02, v02), (k03, v03)];
    rows.extend(stripe_rows(
        s,
        StripeScope::Bucket(seed.bucket),
        seed.policy_stripes,
    )?);
    let k06 = BucketPolicyDocumentKey {
        bucket: seed.bucket,
    }
    .encode_in(s)?;
    let v06 = crate::record_value::encode_owned(s, &k06, &document)?;
    rows.push((k06, v06));
    Ok(rows)
}

/// [`seed_bucket`]'s reads and writes in `txn`; the caller commits only a `Written` outcome.
///
/// # Errors
/// As [`seed_bucket`].
pub async fn seed_bucket_in<T: SeedTxn>(
    txn: &mut T,
    seed: &BucketSeed,
) -> Result<BucketSeedOutcome, MdError> {
    // every row is built and checked before the store is touched
    let rows = bucket_rows(seed)?;
    // SEAM-03 INV-MD-03: (Q9, nv-stx) only a namespace the credential seed created gets a bucket; this tool never
    // writes a namespace record itself, so a namespace with none of its stripes is refused with nothing written, and
    // one with some but not all of its S is malformed state, refused the same way
    if !namespace_seeded(txn, &seed.scope, seed.policy_stripes).await? {
        return Ok(BucketSeedOutcome::NamespaceUnseeded);
    }
    let name_key = BucketNameKey {
        name: seed.name.clone(),
    }
    .encode_in(&seed.scope)?;
    // SEAM-02 INV-DM-04: a bucket name is unique in its namespace; a taken name is reported, never written over
    if let Some(v) = txn.get(&name_key).await? {
        let entry = crate::authority::decode_record::<BucketNameEntry>(&name_key, &v)?.record;
        let existing = crate::bucket_admin::catalog_bucket(&entry)?;
        return Ok(BucketSeedOutcome::NameTaken(existing));
    }
    for (k, v) in rows {
        txn.insert(k, v).await?;
    }
    Ok(BucketSeedOutcome::Written)
}

/// Writes one bed bucket in one TiKV transaction (bed tooling only, like [`seed_credential`]).
///
/// # Errors
/// The codecs' refusals, `MD_VALUE_MALFORMED` from the coupling check or for malformed stored state, or the store's
/// failure class; nothing is written.
pub async fn seed_bucket(
    client: &tikv_client::TransactionClient,
    seed: &BucketSeed,
) -> Result<BucketSeedOutcome, MdError> {
    use crate::authority::map_client_error;
    let mut txn = client
        .begin_optimistic()
        .await
        .map_err(|e| map_client_error(&e, None))?;
    if let Err(r) = crate::layout::check_in(&mut txn).await {
        let _ = txn.rollback().await;
        return Err(r.into_md());
    }
    match seed_bucket_in(&mut txn, seed).await {
        Ok(BucketSeedOutcome::Written) => match txn.commit().await {
            Ok(_) => Ok(BucketSeedOutcome::Written),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        },
        other => {
            let _ = txn.rollback().await;
            other
        }
    }
}

/// One bed binding to write (WP-D1-07 task 3): the bucket's first binding, generation 1, `Enabled` and `Active`, with
/// the bucket's binding-set head row at generation 1 (SEAM-03 §3.6.11 R22, R23). Every ID is drawn by the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingSeed {
    /// The bucket's namespace.
    pub scope: NamespaceScope,
    /// The bucket, which must already exist in `scope` (`bed-seed-bucket`).
    pub bucket: BucketId,
    pub binding: nv_stx_types::id::BindingId,
    pub installation: nv_stx_types::id::InstallationId,
    /// The release the binding pins: the dev gate's `release_digest` on a bed.
    pub release_digest: [u8; 32],
    pub schema_digest: [u8; 32],
    /// The hooks, in strictly increasing hook order (R22).
    pub subscriptions: Vec<nv_stx_metadata::records::plugin_binding::Subscription>,
    /// The binding's settings values (C2, PluginBinding field 32): canonical JSON of one object under a schema that
    /// has settings, or `None` for a configless binding. Written with capability `md.binding-settings`.
    pub settings: Option<Vec<u8>>,
}

/// What the binding seed did. Only `Written` wrote anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingSeedOutcome {
    /// The binding at generation 1 and the bucket's head row at generation 1.
    Written,
    /// The bucket already has a head row (it has been bound before); nothing was written. This seed writes a
    /// bucket's first binding only.
    AlreadyBound,
    /// The namespace has no such bucket; nothing was written.
    BucketAbsent,
}

/// The two rows of a bucket's first binding, `(key, value)`, owned by its namespace, checked by CP-019's own
/// write-set rule ([`crate::authority::check_plugin_binding_coupling`]) before anything is written.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a binding the R22 rules refuse (no subscription, an unoffered mode, ...); the codecs'
/// refusals.
pub fn binding_rows(seed: &BindingSeed) -> Result<Vec<Row>, MdError> {
    use crate::authority::{BindingWrite, check_plugin_binding_coupling};
    use nv_stx_metadata::authority::{PluginBindingKey, Record};
    use nv_stx_metadata::records::plugin_binding::{
        BindingSetHead, DesiredState, EffectiveState, PluginBinding,
    };
    let s = &seed.scope;
    let binding = PluginBinding {
        binding_id: seed.binding.as_bytes().to_vec(),
        generation: 1,
        bucket_id: seed.bucket.as_bytes().to_vec(),
        installation_id: seed.installation.as_bytes().to_vec(),
        installation_generation: 1,
        release_digest: seed.release_digest.to_vec(),
        schema_digest: seed.schema_digest.to_vec(),
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: EffectiveState::Active as i32,
        reason: 0,
        subscriptions: seed.subscriptions.clone(),
        order: 1,
        settings: seed.settings.clone(),
    };
    let head = BindingSetHead {
        binding_set_generation: 1,
    };
    let kb = PluginBindingKey::binding(seed.bucket, seed.binding, 1)?.encode_in(s)?;
    let kh = PluginBindingKey::head(seed.bucket).encode_in(s)?;
    let (mut bb, mut bh) = (Vec::new(), Vec::new());
    binding.encode_body(&mut bb)?;
    head.encode_body(&mut bh)?;
    // SEAM-03 INV-MD-38: R22/R23, the binding is written only with its bucket's head row
    check_plugin_binding_coupling([
        BindingWrite {
            key: &kb,
            put: Some((PluginBinding::SCHEMA_ID, PluginBinding::SCHEMA_VERSION, &bb)),
        },
        BindingWrite {
            key: &kh,
            put: Some((
                BindingSetHead::SCHEMA_ID,
                BindingSetHead::SCHEMA_VERSION,
                &bh,
            )),
        },
    ])?;
    let vb = crate::record_value::encode_owned(s, &kb, &binding)?;
    let vh = crate::record_value::encode_owned(s, &kh, &head)?;
    Ok(vec![(kb, vb), (kh, vh)])
}

/// The ID and time of the `binding.changed` event a bed binding write emits. The bed tool draws both: CP-019 mints no
/// ID (SEAM-03 INV-MD-59).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingEvent {
    pub id: nv_stx_types::id::OutboxEventId,
    /// Advisory wall time in nanoseconds (SEAM-03 §3.6.6: ordering uses `commit_order`).
    pub time_ns: i64,
}

/// Appends one `binding.changed` event carrying `data` to `scope`'s outbox partition 0 (a bucket-level event, SEAM-03
/// §3.12), in the transaction of the binding write it describes (SEAM-16 §3.18.4). It takes the partition head's
/// `next_order` and rewrites the head at its stored revision plus one, so a concurrent writer of the head conflicts at
/// commit. Its `policy_generation` is the namespace's NsPolicy stripe 0.
async fn emit_binding_changed<T: BindingChangeTxn>(
    txn: &mut T,
    scope: &NamespaceScope,
    event: BindingEvent,
    data: &nv_stx_metadata::records::plugin_binding::BindingChanged,
) -> Result<(), MdError> {
    use nv_stx_metadata::authority::{OutboxEventKey, OutboxPartitionHeadKey};
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_metadata::records::outbox::{OutboxEvent, OutboxPartitionHead, event_type};
    let data = data.encode()?;
    let sk = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(scope)?;
    let policy_generation = match txn.get(&sk).await? {
        Some(v) => {
            crate::authority::decode_record::<PolicyStripe>(&sk, &v)?
                .record
                .policy_generation
        }
        // SEAM-03 INV-MD-38: a namespace holding a bucket has its stripes; none here is malformed, never generation 1
        None => {
            return Err(MdCodecError::ValueMalformed(
                "a namespace with a bucket has no NsPolicy stripe 0",
            )
            .into());
        }
    };
    let hk = OutboxPartitionHeadKey { partition: 0 }.encode_in(scope)?;
    let (order, revision) = match txn.get(&hk).await? {
        Some(v) => {
            let h = crate::authority::decode_record::<OutboxPartitionHead>(&hk, &v)?;
            (h.record.next_order, Some(h.revision))
        }
        None => (1, None),
    };
    let overflow = || {
        MdError::from(MdCodecError::ValueMalformed(
            "outbox head next_order exhausted",
        ))
    };
    let next_order = order.checked_add(1).ok_or_else(overflow)?;
    let ek = OutboxEventKey {
        partition: 0,
        commit_order: order,
        event: event.id,
    }
    .encode_in(scope)?;
    let body = OutboxEvent {
        id: event.id.as_bytes().to_vec(),
        r#type: event_type(EventClass::BindingChanged),
        time_ns: event.time_ns,
        partition: 0,
        commit_order: order,
        commit_id: Vec::new(),
        policy_generation,
        trace_id: Vec::new(),
        data: data.to_vec(),
    };
    let head = OutboxPartitionHead {
        next_order,
        last_event_id: event.id.as_bytes().to_vec(),
    };
    let ev = crate::record_value::encode_owned(scope, &ek, &body)?;
    // SEAM-03 INV-MD-31: the event at the head's next order, the head advanced past it at its revision plus one
    let hv = match revision {
        None => crate::record_value::encode_owned(scope, &hk, &head)?,
        Some(r) => {
            let r = r.checked_add(1).ok_or_else(|| {
                MdError::from(MdCodecError::ValueMalformed("record_revision overflows"))
            })?;
            crate::record_value::encode_owned_at(scope, &hk, &head, r)?
        }
    };
    txn.insert(ek, ev).await?;
    txn.put(hk, hv).await?;
    Ok(())
}

/// [`seed_binding`]'s reads and writes in `txn`; the caller commits only a `Written` outcome.
///
/// # Errors
/// As [`seed_binding`].
pub async fn seed_binding_in<T: BindingChangeTxn>(
    txn: &mut T,
    seed: &BindingSeed,
    event: BindingEvent,
) -> Result<BindingSeedOutcome, MdError> {
    use nv_stx_metadata::authority::PluginBindingKey;
    use nv_stx_metadata::records::plugin_binding::{
        BindingChanged, BindingSetHead, DesiredState, DisableMode,
    };
    // every row is built and checked before the store is touched
    let rows = binding_rows(seed)?;
    let rk = BucketRecordKey {
        bucket: seed.bucket,
    }
    .encode_in(&seed.scope)?;
    // SEAM-03 INV-MD-03: only a bucket of this namespace is bound; the record passes the §3.5 owner check
    match txn.get(&rk).await? {
        None => return Ok(BindingSeedOutcome::BucketAbsent),
        Some(v) => {
            crate::authority::decode_record::<BucketRecord>(&rk, &v)?;
        }
    }
    let hk = PluginBindingKey::head(seed.bucket).encode_in(&seed.scope)?;
    // SEAM-03 INV-MD-38: R23, a bound bucket's head row is advanced from its stored value by a writer that can
    // overwrite; this seed inserts only, so it binds a never-bound bucket and reports any other
    if let Some(v) = txn.get(&hk).await? {
        crate::authority::decode_record::<BindingSetHead>(&hk, &v)?;
        return Ok(BindingSeedOutcome::AlreadyBound);
    }
    for (k, v) in rows {
        txn.insert(k, v).await?;
    }
    // Rule (SEAM-16 §3.18.4): the binding's creation emits binding.changed in its own transaction
    let changed = BindingChanged {
        bucket: seed.bucket,
        binding: seed.binding,
        binding_generation: 1,
        binding_set_generation: 1,
        desired: DesiredState::Enabled,
        disable_mode: DisableMode::Unspecified,
    };
    emit_binding_changed(txn, &seed.scope, event, &changed).await?;
    Ok(BindingSeedOutcome::Written)
}

/// Writes a bucket's first binding, with its `binding.changed` event, in one TiKV transaction (bed tooling only, like
/// [`seed_bucket`]).
///
/// # Errors
/// The codecs' refusals, `MD_VALUE_MALFORMED` from the R22/R23 checks or for malformed stored state (a namespace
/// without its NsPolicy stripe 0 included), or the store's failure class; nothing is written.
pub async fn seed_binding(
    client: &tikv_client::TransactionClient,
    seed: &BindingSeed,
    event: BindingEvent,
) -> Result<BindingSeedOutcome, MdError> {
    use crate::authority::map_client_error;
    let mut txn = client
        .begin_optimistic()
        .await
        .map_err(|e| map_client_error(&e, None))?;
    match seed_binding_in(&mut txn, seed, event).await {
        Ok(BindingSeedOutcome::Written) => match txn.commit().await {
            Ok(_) => Ok(BindingSeedOutcome::Written),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        },
        other => {
            let _ = txn.rollback().await;
            other
        }
    }
}

/// [`SeedTxn`] with the overwrite, delete and bounded range read a binding change needs (bed tooling only, like
/// [`SeedTxn`]: TiKV's optimistic transaction, or the tests' in-memory double).
pub trait BindingChangeTxn: SeedTxn {
    /// Writes `value` at `key`, over any stored value.
    ///
    /// # Errors
    /// The store's failure class.
    fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> impl Future<Output = Result<(), MdError>>;
    /// Deletes `key`.
    ///
    /// # Errors
    /// The store's failure class.
    fn delete(&mut self, key: Vec<u8>) -> impl Future<Output = Result<(), MdError>>;
    /// At most `limit` rows of `[start, end)` in key order, read in this transaction.
    ///
    /// # Errors
    /// The store's failure class (never a short answer).
    fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<Row>, MdError>>;
}

impl BindingChangeTxn for tikv_client::Transaction {
    async fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        tikv_client::Transaction::put(self, key, value)
            .await
            .map_err(|e| crate::authority::map_client_error(&e, None))
    }
    async fn delete(&mut self, key: Vec<u8>) -> Result<(), MdError> {
        tikv_client::Transaction::delete(self, key)
            .await
            .map_err(|e| crate::authority::map_client_error(&e, None))
    }
    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<Vec<Row>, MdError> {
        let pairs = tikv_client::Transaction::scan(self, start..end, limit)
            .await
            .map_err(|e| crate::authority::map_client_error(&e, None))?;
        Ok(pairs
            .map(|p| {
                let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
                (Vec::<u8>::from(k), v)
            })
            .collect())
    }
}

/// A change of one binding's desired state (SEAM-16 §3.7.3). On a bed nothing runs under a binding between two tool
/// runs, so the effective state follows at once: `Enable` is `Active`, `Disable` is `Disabled` (a product writer moves
/// through `Pending`, `Draining` or `Cancelling` instead).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingChange {
    Enable,
    /// With its SEAM-16 disable mode (`Drain` or `Cancel`).
    Disable(nv_stx_metadata::records::plugin_binding::DisableMode),
}

/// What a binding change did. Only `Changed` wrote anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingChangeOutcome {
    /// The binding's next generation replaced its current row, and the bucket's head row advanced.
    Changed {
        generation: u64,
        binding_set_generation: u64,
    },
    /// The binding already had that desired state (and disable mode); nothing was written.
    Unchanged { generation: u64 },
    /// The bucket has no such binding (or has never been bound); nothing was written.
    BindingAbsent,
    /// The namespace has no such bucket; nothing was written.
    BucketAbsent,
}

/// The next generation of `current` under `change`, or `None` when `current` already is that state.
fn next_binding(
    current: &nv_stx_metadata::records::plugin_binding::PluginBinding,
    change: BindingChange,
) -> Result<Option<nv_stx_metadata::records::plugin_binding::PluginBinding>, MdError> {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, EffectiveState};
    let (desired, mode, effective) = match change {
        BindingChange::Enable => (DesiredState::Enabled, 0, EffectiveState::Active),
        BindingChange::Disable(m) => (DesiredState::Disabled, m as i32, EffectiveState::Disabled),
    };
    if current.desired_state == desired as i32 && current.disable_mode == mode {
        return Ok(None);
    }
    let generation = current.generation.checked_add(1).ok_or_else(|| {
        MdError::from(MdCodecError::ValueMalformed("binding generation overflows"))
    })?;
    Ok(Some(
        nv_stx_metadata::records::plugin_binding::PluginBinding {
            generation,
            desired_state: desired as i32,
            disable_mode: mode,
            effective_state: effective as i32,
            reason: 0,
            ..current.clone()
        },
    ))
}

/// [`change_binding`]'s reads and writes in `txn`; the caller commits only a `Changed` outcome.
///
/// The change keeps one live row per binding: it inserts the next generation, deletes the current one and advances
/// the bucket's head row (R23), all checked by CP-019's write-set rule first, and appends its `binding.changed` event
/// (`event`) to the namespace's outbox partition 0. A reader of the bucket therefore never sees two generations of one
/// binding.
///
/// # Errors
/// As [`change_binding`].
pub async fn change_binding_in<T: BindingChangeTxn>(
    txn: &mut T,
    scope: &NamespaceScope,
    bucket: BucketId,
    binding: nv_stx_types::id::BindingId,
    change: BindingChange,
    event: BindingEvent,
) -> Result<BindingChangeOutcome, MdError> {
    use crate::authority::{BindingWrite, check_plugin_binding_coupling};
    use nv_stx_metadata::authority::{PluginBindingKey, Record};
    use nv_stx_metadata::records::plugin_binding::{
        BindingChanged, BindingSetHead, DesiredState, DisableMode, PluginBinding,
    };
    if matches!(change, BindingChange::Disable(DisableMode::Unspecified)) {
        return Err(MdCodecError::ValueMalformed("a disable names its mode").into());
    }
    let rk = BucketRecordKey { bucket }.encode_in(scope)?;
    // SEAM-03 INV-MD-03: only a bucket of this namespace is changed; the record passes the §3.5 owner check
    match txn.get(&rk).await? {
        None => return Ok(BindingChangeOutcome::BucketAbsent),
        Some(v) => {
            crate::authority::decode_record::<BucketRecord>(&rk, &v)?;
        }
    }
    // the binding's rows: generations sort newest first (inv_u64), the newest at the generation-u64::MAX key
    let start = PluginBindingKey::binding(bucket, binding, u64::MAX)?.encode_in(scope)?;
    let mut end = PluginBindingKey::binding(bucket, binding, 1)?.encode_in(scope)?;
    end.push(0);
    let rows = txn.scan(start, end, 2).await?;
    let hk = PluginBindingKey::head(bucket).encode_in(scope)?;
    let head = match txn.get(&hk).await? {
        Some(v) => Some(crate::authority::decode_record::<BindingSetHead>(&hk, &v)?),
        None => None,
    };
    let (ck, current, head) = match (rows.as_slice(), head) {
        ([], _) => return Ok(BindingChangeOutcome::BindingAbsent),
        // SEAM-03 INV-MD-38: R23, a binding under a bucket with no head row is malformed, never unbound
        (_, None) => {
            return Err(
                MdCodecError::ValueMalformed("a binding under a bucket with no head row").into(),
            );
        }
        ([(k, v)], Some(h)) => (
            k.clone(),
            crate::authority::decode_record::<PluginBinding>(k, v)?.record,
            h,
        ),
        // SEAM-03 INV-MD-38: this writer keeps one live row per binding; two are refused, never guessed between
        _ => {
            return Err(MdCodecError::ValueMalformed(
                "a binding has more than one live generation",
            )
            .into());
        }
    };
    let Some(next) = next_binding(&current, change)? else {
        return Ok(BindingChangeOutcome::Unchanged {
            generation: current.generation,
        });
    };
    let set_generation = head
        .record
        .binding_set_generation
        .checked_add(1)
        .ok_or_else(|| {
            MdError::from(MdCodecError::ValueMalformed(
                "binding_set_generation overflows",
            ))
        })?;
    // SEAM-03 INV-MD-38: §3.5, a rewrite stamps the stored record_revision plus one
    let head_revision = head
        .revision
        .checked_add(1)
        .ok_or_else(|| MdError::from(MdCodecError::ValueMalformed("record_revision overflows")))?;
    let new_head = BindingSetHead {
        binding_set_generation: set_generation,
    };
    let nk = PluginBindingKey::binding(bucket, binding, next.generation)?.encode_in(scope)?;
    let (mut nb, mut hb) = (Vec::new(), Vec::new());
    next.encode_body(&mut nb)?;
    new_head.encode_body(&mut hb)?;
    // SEAM-03 INV-MD-38: R22/R23, the binding change is written only with its bucket's head row
    check_plugin_binding_coupling([
        BindingWrite {
            key: &nk,
            put: Some((PluginBinding::SCHEMA_ID, PluginBinding::SCHEMA_VERSION, &nb)),
        },
        BindingWrite {
            key: &ck,
            put: None,
        },
        BindingWrite {
            key: &hk,
            put: Some((
                BindingSetHead::SCHEMA_ID,
                BindingSetHead::SCHEMA_VERSION,
                &hb,
            )),
        },
    ])?;
    let nv = crate::record_value::encode_owned(scope, &nk, &next)?;
    let hv = crate::record_value::encode_owned_at(scope, &hk, &new_head, head_revision)?;
    let (desired, disable_mode) = match change {
        BindingChange::Enable => (DesiredState::Enabled, DisableMode::Unspecified),
        BindingChange::Disable(m) => (DesiredState::Disabled, m),
    };
    let changed = BindingChanged {
        bucket,
        binding,
        binding_generation: next.generation,
        binding_set_generation: set_generation,
        desired,
        disable_mode,
    };
    txn.insert(nk, nv).await?;
    txn.delete(ck).await?;
    txn.put(hk, hv).await?;
    // Rule (SEAM-16 §3.18.4): every binding lifecycle transaction emits binding.changed in the same transaction
    emit_binding_changed(txn, scope, event, &changed).await?;
    Ok(BindingChangeOutcome::Changed {
        generation: next.generation,
        binding_set_generation: set_generation,
    })
}

/// Changes one binding's desired state in one TiKV transaction (bed tooling only, like [`seed_binding`]). Two
/// concurrent changes of a bucket both write its head row, so one of them fails at commit and writes nothing.
///
/// # Errors
/// The codecs' refusals, `MD_VALUE_MALFORMED` from the R22/R23 checks or for malformed stored state (a binding without
/// a head row, two live generations of one binding), or the store's failure class; nothing is written.
pub async fn change_binding(
    client: &tikv_client::TransactionClient,
    scope: &NamespaceScope,
    bucket: BucketId,
    binding: nv_stx_types::id::BindingId,
    change: BindingChange,
    event: BindingEvent,
) -> Result<BindingChangeOutcome, MdError> {
    use crate::authority::map_client_error;
    let mut txn = client
        .begin_optimistic()
        .await
        .map_err(|e| map_client_error(&e, None))?;
    match change_binding_in(&mut txn, scope, bucket, binding, change, event).await {
        Ok(out @ BindingChangeOutcome::Changed { .. }) => match txn.commit().await {
            Ok(_) => Ok(out),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        },
        other => {
            let _ = txn.rollback().await;
            other
        }
    }
}

fn ring_state(s: &str) -> Result<RingKeyState, BedSourceError> {
    match s {
        "active" => Ok(RingKeyState::Active),
        "verify-only" => Ok(RingKeyState::VerifyOnly),
        "retired" => Ok(RingKeyState::Retired),
        _ => Err(field(
            "token_root[].state",
            "is not one of active, verify-only, retired",
        )),
    }
}

impl BedConfigSource {
    /// Loads the file at `path` for a node whose verified trust domain is `domain`.
    ///
    /// # Errors
    /// [`BedSourceError`], naming the key or path and the rule; never a value.
    pub fn load(path: &Path, domain: &DevTrustDomain) -> Result<Self, BedSourceError> {
        Self::load_with(path, domain, process_uids)
    }

    /// [`load`](Self::load), with the key files' ownership judged against `uids` (crate-private: see [`UidView`]).
    ///
    /// # Errors
    /// As [`load`](Self::load).
    pub(crate) fn load_with(
        path: &Path,
        domain: &DevTrustDomain,
        uids: UidView,
    ) -> Result<Self, BedSourceError> {
        let bad = |rule| BedSourceError::File {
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
        Self::from_json_with(&bytes, domain, uids)
    }

    /// [`load`](Self::load) over bytes already read (the file checks aside).
    ///
    /// # Errors
    /// As [`load`](Self::load).
    pub fn from_json(bytes: &[u8], domain: &DevTrustDomain) -> Result<Self, BedSourceError> {
        Self::from_json_with(bytes, domain, process_uids)
    }

    /// [`from_json`](Self::from_json), with the key files' ownership judged against `uids` (crate-private: see
    /// [`UidView`]).
    ///
    /// # Errors
    /// As [`load`](Self::load).
    pub(crate) fn from_json_with(
        bytes: &[u8],
        domain: &DevTrustDomain,
        uids: UidView,
    ) -> Result<Self, BedSourceError> {
        let file: File = serde_json::from_slice(bytes).map_err(|e| BedSourceError::Shape {
            line: e.line(),
            column: e.column(),
        })?;
        if file.schema != SCHEMA {
            return Err(field("schema", "is not nv-stx.bed-metadata-source.v1"));
        }
        // a second check, never the gate: the gate is the verified domain the caller holds
        if file.trust_domain != domain.as_str() {
            return Err(field(
                "trust_domain",
                "differs from the node's verified trust domain",
            ));
        }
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
            .collect::<Result<Vec<_>, BedSourceError>>()?;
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
            .collect::<Result<Vec<_>, BedSourceError>>()?;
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
                    .collect::<Result<Vec<_>, BedSourceError>>()?;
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
            .collect::<Result<Vec<_>, BedSourceError>>()?;
        let scopes: Vec<_> = namespaces.iter().map(|n| n.scope).collect();
        if duplicate(&scopes) {
            return Err(field("namespaces[].namespace", "is listed twice"));
        }
        let token_ids: Vec<u32> = file.token_root.iter().map(|r| r.key_id).collect();
        if duplicate(&token_ids) {
            return Err(field("token_root[].key_id", "is listed twice"));
        }
        if file
            .token_root_active
            .is_some_and(|a| !token_ids.contains(&a))
        {
            return Err(field("token_root_active", "names no token_root member"));
        }
        let token_root = file
            .token_root
            .iter()
            .map(|r| {
                Ok((
                    r.key_id,
                    ring_state(&r.state)?,
                    r.not_after_ms,
                    read_key_file_with(&r.key_file, uids)?,
                ))
            })
            .collect::<Result<Vec<_>, BedSourceError>>()?;
        let seal_key_ids: Vec<u32> = file.s3_credential_seal.iter().map(|r| r.key_id).collect();
        if duplicate(&seal_key_ids) {
            return Err(field("s3_credential_seal[].key_id", "is listed twice"));
        }
        if file
            .s3_credential_seal_active
            .is_some_and(|a| !seal_key_ids.contains(&a))
        {
            return Err(field(
                "s3_credential_seal_active",
                "names no s3_credential_seal member",
            ));
        }
        let members = file
            .s3_credential_seal
            .iter()
            .map(|r| Ok((r.key_id, read_key_file_with(&r.key_file, uids)?)))
            .collect::<Result<Vec<_>, BedSourceError>>()?;
        // SEAM-14 INV-AUZ-42: (S1.14 task 3) new secrets are sealed by the named Active member alone; none named holds
        // no sealer key, so a create is refused, never sealed under another member
        let active = file.s3_credential_seal_active.and_then(|a| {
            members
                .iter()
                .find(|(id, _)| *id == a)
                .map(|(id, k)| (*id, k.clone()))
        });
        let sealer = RingSecretSealer::new(active)
            .map_err(|_| field("s3_credential_seal_active", "is not a usable key"))?;
        let seal = RingSecretOpener::new(members)
            .map_err(|_| field("s3_credential_seal", "is not a usable ring"))?;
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
            .collect::<Result<Vec<_>, BedSourceError>>()?;
        let hn: Vec<_> = holders.iter().map(|(n, _)| *n).collect();
        // an instance is its id (the generation is only its fence): the same instance at two generations is listed twice
        let hi: Vec<_> = holders.iter().map(|(_, i)| i.id).collect();
        if duplicate(&hn) || duplicate(&hi) {
            return Err(field("holders[]", "lists a node or an instance twice"));
        }
        // (0.28) the pool rows, after the holders they must name
        let (pools, pool_node) = pools_of(&file.pools, &holders)?;
        Ok(Self {
            trust_domain: domain.clone(),
            cluster,
            endpoints,
            assignments,
            namespaces,
            token_root,
            token_root_active: file.token_root_active,
            seal,
            seal_key_ids,
            sealer,
            seal_active: file.s3_credential_seal_active,
            holders,
            pools,
            pool_node,
        })
    }

    /// The verified development trust domain this source was loaded under.
    pub fn trust_domain(&self) -> &DevTrustDomain {
        &self.trust_domain
    }

    /// The cluster's `authority_id` for sealed tokens (OD-MD-29 stand-in).
    pub fn cluster(&self) -> ClusterId {
        self.cluster
    }

    /// The bed's pool registrations (`pools[]`, OD-MD-29 item (11)), in file order; empty when the file lists none.
    pub fn pools(&self) -> &[BedPoolRow] {
        &self.pools
    }

    /// The one node the pool rows name, or `None` when there are no rows (the bed's single-node limit).
    pub fn pool_node(&self) -> Option<NodeId> {
        self.pool_node
    }

    /// How many storage nodes the bed names as record holders (`holders[]`, each node listed once): the nodes a read
    /// may be sent to. Storage's option (A) refuses to start when it is more than one (its read barrier is per process).
    pub fn holder_count(&self) -> usize {
        self.holders.len()
    }

    /// The storage nodes the bed names as record holders (`holders[]`), in file order: q90's DeleteBucket fences every
    /// other one's window row.
    pub fn holder_nodes(&self) -> Vec<NodeId> {
        self.holders.iter().map(|(n, _)| *n).collect()
    }

    /// The namespaces `node` holds a ServiceAssignment for (`assignments[]`, OD-MD-29 stand-in), in file order: the
    /// bed's expansion of a `pool` service scope (D9-4 pilot). Empty for a node the file does not assign.
    // SEAM-03 INV-MD-61 OD-MD-29: the same rows `is_assigned` answers from, never a wider set
    pub fn assigned_namespaces(&self, node: &NodeId) -> Vec<NamespaceScope> {
        self.assignments
            .iter()
            .filter(|(n, _)| n == node)
            .map(|(_, s)| *s)
            .collect()
    }

    /// Every namespace the file lists (`namespaces[]`), in file order, whatever `assignments[]` says. A start-time
    /// check that must cover every namespace this storage node can hold records for (the bed is single-node, and a
    /// bed's assignment rows may name only the lb's node) takes this superset; serving decisions keep
    /// [`Self::assigned_namespaces`].
    pub fn namespaces(&self) -> Vec<NamespaceScope> {
        self.namespaces.iter().map(|n| n.scope).collect()
    }

    /// The namespace's default bucket profile, or `None` for a namespace the file does not list (OD-MD-29 stand-in;
    /// read by CreateBucket once that path exists).
    pub fn default_bucket_profile(&self, scope: &NamespaceScope) -> Option<DefaultBucketProfile> {
        self.facts(scope).map(|n| n.default_bucket_profile)
    }

    /// The marker's length (keeps the marker referenced by the source's own code).
    pub fn marker_len() -> usize {
        BED_SOURCE_MARKER.len()
    }

    fn facts(&self, scope: &NamespaceScope) -> Option<&NamespaceFacts> {
        // SEAM-03 INV-MD-02: keyed by the whole (tenant, namespace) scope, never by the namespace ID alone
        self.namespaces.iter().find(|n| n.scope == *scope)
    }
}

impl EndpointDirectory for BedConfigSource {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        self.endpoints
            .iter()
            .find(|(id, gen_, _)| id == e && *gen_ == g)
            .map(|(_, _, s)| *s)
    }
}

impl ServiceAssignments for BedConfigSource {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        self.assignments
            .iter()
            .any(|(node, s)| *node == peer.node && s == scope)
    }
}

impl crate::lb_adapter::seal::Sealed for BedConfigSource {}

impl GuardStandIns for BedConfigSource {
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

// SEAM-03 OD-MD-29: the `cp019-token-root` ring of the bed (SEAM-13 §3.19 custody is OD-MD-18), from 0600 key files
impl TokenRootRing for BedConfigSource {
    fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
        self.token_root.iter().find(|(id, ..)| *id == key_id).map(
            |(_, state, not_after_ms, secret)| RingKey {
                secret,
                state: *state,
                not_after_ms: *not_after_ms,
            },
        )
    }
    fn active(&self) -> Option<u32> {
        self.token_root_active
    }
}

// SEAM-03 INV-MD-33 OD-MD-29: (0.22) the ResolveRead holder map of the bed; a hint, never authority
impl HolderDirectory for BedConfigSource {
    fn instance_of(&self, node: &NodeId) -> Option<InstanceRef> {
        self.holders
            .iter()
            .find(|(n, _)| n == node)
            .map(|(_, i)| *i)
    }
}

impl SecretOpener for BedConfigSource {
    fn holds_ring(&self, scope: NamespaceScope) -> bool {
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28) the bed's own ring; an empty `s3_credential_seal` list holds none, so
        // every key answers 503 alike
        self.seal.holds_ring(scope)
    }

    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.seal.open(scope, credential_id, sealed)
    }
}

impl SecretSealer for BedConfigSource {
    fn seal_active(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        secret: &[u8; SECRET_LEN],
    ) -> Result<SealedSecret, AuthError> {
        // SEAM-14 INV-AUZ-42: (S1.14 task 3) the `s3_credential_seal_active` member, or a refusal when none is named
        self.sealer.seal_active(scope, credential_id, secret)
    }
}

/// One loaded [`BedConfigSource`], shared (Q8 Task 0). nv-stx-storage loads the bed source once and fills all six ports
/// of one `LbAdapter` with clones of the same `SharedBedSource` (SEAM-03 OD-MD-36 rule (3): D9's dispatch validation
/// later reads this same instance through [`SharedBedSource::source`], never a second load of the file).
///
/// A newtype over the `Arc`, not impls on `Arc<BedConfigSource>` itself: the orphan rule refuses a foreign trait
/// (SEAM-14's `SecretOpener`) on the foreign `Arc`. Each port impl is concrete for this one type and delegates to the
/// by-value impl; never a blanket `impl<T> … for Arc<T>`, which would widen the `GuardStandIns` seal to any type.
#[derive(Clone)]
pub struct SharedBedSource(std::sync::Arc<BedConfigSource>);

impl SharedBedSource {
    /// Shares `source`.
    pub fn new(source: BedConfigSource) -> Self {
        Self(std::sync::Arc::new(source))
    }

    /// The one loaded source, read-only (for D9's admission checks, which must read this same stand-in).
    pub fn source(&self) -> &BedConfigSource {
        &self.0
    }
}

impl fmt::Debug for SharedBedSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // the source's own Debug, which never renders key bytes
        f.debug_tuple("SharedBedSource").field(&*self.0).finish()
    }
}

impl EndpointDirectory for SharedBedSource {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        self.0.namespace_of(e, g)
    }
}

impl ServiceAssignments for SharedBedSource {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        self.0.is_assigned(peer, scope)
    }
}

// SEAM-03 INV-MD-61 OD-MD-29: the seal is implemented for this one concrete type, beside its GuardStandIns impl
impl crate::lb_adapter::seal::Sealed for SharedBedSource {}

impl GuardStandIns for SharedBedSource {
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64> {
        self.0.principal_mirror(scope, principal)
    }
    fn principal_facts(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<FencedFacts> {
        self.0.principal_facts(scope, principal)
    }
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64> {
        self.0.tenant_mirror(scope)
    }
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId> {
        self.0.namespace_owner(scope)
    }
    fn namespace_authority(&self, scope: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        self.0.namespace_authority(scope)
    }
    fn endpoints_of(&self, scope: &NamespaceScope) -> Vec<(EndpointId, EndpointGeneration)> {
        self.0.endpoints_of(scope)
    }
}

impl TokenRootRing for SharedBedSource {
    fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
        self.0.key(key_id)
    }
    fn active(&self) -> Option<u32> {
        self.0.active()
    }
}

impl HolderDirectory for SharedBedSource {
    fn instance_of(&self, node: &NodeId) -> Option<InstanceRef> {
        self.0.instance_of(node)
    }
}

impl SecretOpener for SharedBedSource {
    fn holds_ring(&self, scope: NamespaceScope) -> bool {
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28) forwarded to the one loaded source, never a default
        self.0.holds_ring(scope)
    }

    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.0.open(scope, credential_id, sealed)
    }
}

impl SecretSealer for SharedBedSource {
    fn seal_active(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        secret: &[u8; SECRET_LEN],
    ) -> Result<SealedSecret, AuthError> {
        // SEAM-14 INV-AUZ-42: forwarded to the one loaded source, never a default
        self.0.seal_active(scope, credential_id, secret)
    }
}

/// The host wall clock, in place of SEAM-06's trusted clock (OD-MD-29 stand-in, bed builds only). SEAM-14 OD-AUZ-05
/// asks for trusted time; no `TrustedClock` implementation exists yet, so the bed reads the host clock and its
/// evidence says so. A clock before 1970 answers "no trusted time", never a guess.
#[derive(Clone, Copy, Debug, Default)]
pub struct BedHostClock;

impl Clock for BedHostClock {
    fn now_ms(&self) -> Option<u64> {
        // the one deliberate wall-clock read: this type exists to stand in for trusted time on the bed (OD-MD-29)
        #[allow(clippy::disallowed_methods)]
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        u64::try_from(d.as_millis()).ok()
    }
}

#[cfg(test)]
#[path = "bed_source_tests.rs"]
mod tests;
