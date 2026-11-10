//! The `SoftwareIntegrationDescriptor` (SEAM-26 §3.11) and its validation (CT-NVP-14; WP-M0-04 task 7).
//!
//! The descriptor is a file inside an adapter's signed package (`manifest.integration`, SEAM-16 §3.4.2): JSON, at most
//! [`DESCRIPTOR_MAX`] bytes, `deny_unknown_fields` everywhere outside `extensions`. The only way in is
//! [`SoftwareIntegrationDescriptor::admit`], which runs the bound, the parse and every check here.
//!
//! This slice types the fields §3.11 defines (schema tag, `required_features`, `integration`, `nvi_area`, `families`,
//! `product`, `artifact`, `availability`, `api`, `platforms`, `placement`, `deployment`, `privileges`,
//! `owned_resources`, `security`). §3.11 names further sub-types without giving their shapes. Until SEAM-26 types
//! them (XO ruling of 8 November 2026, option (a)):
//! - the security-relevant ones, `dependencies`, `known_incompatibilities`, `credentials`, `tenant_projection` and
//!   `extensions`, must be absent or empty: a descriptor that fills one is refused ([`DescriptorError::Untyped`]);
//! - the others, `operations`, `budget`, `coverage`, `evidence` and each platform's `evidence`, are held as bounded
//!   opaque JSON ([`OPAQUE_MAX`] bytes each) and recorded, never interpreted.
//!
//! Owed (not here): the RFC 8785 canonical-form check, the typed sub-trees above, and admission steps 2, 3 and 5 of
//! §3.11 (the platform match, the owned-resource match against the registry, the budget fit), which need the node's
//! observed facts, the registry and the §3.10 budget.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::matrix::BfGeneration;

/// The schema tag of this descriptor version (§3.11).
pub const DESCRIPTOR_SCHEMA: &str = "nv-stx.platform.integration-descriptor/1";
/// The largest descriptor accepted, in bytes (§3.11).
pub const DESCRIPTOR_MAX: usize = 64 * 1024;
/// The largest serialized form of one opaque sub-tree, in bytes [PROPOSED here: §3.11 bounds only the whole file].
pub const OPAQUE_MAX: usize = 8 * 1024;
/// The required features this build knows. None yet: any listed feature is unknown, so the descriptor is refused
/// (§5 "unknown required feature ⇒ installation rejected").
pub const KNOWN_FEATURES: &[&str] = &[];
/// The bound on `platforms`, `dependencies` and `privileges` (§3.11), applied to every list here.
const LIST_MAX: usize = 32;
const NAME_MAX: usize = 64;
const SOURCE_REF_MAX: usize = 512;
const SELECTOR_MAX: usize = 200;
const FAMILY_MAX: usize = 128;

/// What kind of vendor artifact the adapter integrates (§3.11 `artifact.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Library,
    Service,
    Container,
    ControllerApi,
    Cli,
    Firmware,
}

/// An immutable reference to the artifact: a moving branch is never one (§3.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ImmutableRef {
    /// `sha256:` and 64 lowercase hex digits.
    Digest(String),
    /// A commit: 40 lowercase hex digits.
    Commit(String),
}

/// Whether the artifact may be redistributed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Redistribution {
    Allowed,
    Restricted,
    NotAllowed,
    Unknown,
}

/// The artifact's licence: an SPDX expression or a reference to its text, exactly one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct License {
    #[serde(default)]
    pub spdx: Option<String>,
    #[serde(default)]
    pub text_ref: Option<String>,
    pub redistribution: Redistribution,
}

/// The vendor artifact (§3.11 `artifact`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VendorArtifact {
    pub kind: ArtifactKind,
    pub version: String,
    pub immutable_ref: ImmutableRef,
    pub license: License,
}

/// The vendor product, in the vendor's own wording (§3.11 `product`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VendorProduct {
    pub vendor: String,
    pub name: String,
    pub component: String,
}

/// The vendor's availability label (§3.11). `Announced` can never be qualified or effective (§3.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvailabilityStatus {
    Ga,
    Beta,
    TechPreview,
    Alpha,
    EarlyAccess,
    Announced,
    Unknown,
}

/// The availability label and where it comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Availability {
    pub status: AvailabilityStatus,
    pub source_ref: String,
    /// `YYYY-MM-DD`.
    pub source_date: String,
}

/// The vendor interface kind (§3.11 `api.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKind {
    Crd,
    Rest,
    /// A BMC management REST API, on the wire as §3.11's `redfish` (SEAM-01 INV-WS-62: the one allowed literal of this
    /// crate; the identifier carries no banned token).
    #[serde(rename = "redfish")]
    BmcRest,
    Grpc,
    JsonRpc,
    Cli,
    CApi,
    Ipc,
    Prometheus,
    Otlp,
    Syslog,
    Json,
}

/// How the endpoint is found: only from explicit configuration (§3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Discovery {
    Configured,
}

/// The pinned vendor interface (§3.11 `api`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VendorApi {
    pub kind: ApiKind,
    pub schema_version: String,
    /// `sha256:` and 64 lowercase hex digits.
    pub schema_digest: String,
    pub discovery: Discovery,
}

/// The card mode a platform entry supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformMode {
    Dpu,
    NicMode,
    Other,
}

/// Standalone and DPF support are separate dimensions (§3.11).
///
/// Every variant is a struct variant, `Standalone {}` included: serde drops the unknown fields of a unit variant in an
/// internally tagged enum even under `deny_unknown_fields`, so a unit variant would let an untyped sub-tree through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlatformDeployment {
    Standalone {},
    Dpf { version: String },
}

/// The vendor's support status for one platform entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportStatus {
    Supported,
    Beta,
    TechPreview,
    NotSupported,
    Unknown,
}

/// One supported platform (§3.11 `platforms[]`); BF4 DPU and Vera BF4 STX are distinct generations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformSupport {
    pub bf_generation: BfGeneration,
    pub sku: String,
    pub mode: PlatformMode,
    pub bsp: String,
    pub kernel: String,
    pub firmware: String,
    pub doca: String,
    pub deployment: PlatformDeployment,
    pub status: SupportStatus,
    /// `EvidenceRef`s, not yet typed by SEAM-26: bounded opaque JSON, recorded.
    #[serde(default)]
    pub evidence: Vec<Value>,
}

/// Where the integrated software runs; ARM64 availability alone is not BlueField compatibility (§3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    BluefieldResident,
    AttachedHost,
    ExternalController,
}

/// Kubernetes or DPF is never mandatory for the storage service (§3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentProfile {
    Standalone,
    DpfManaged,
    Both,
}

/// A privilege the adapter needs (§3.11 `privileges[]`).
///
/// Struct variants only, for the reason on [`PlatformDeployment`]: `{"kind":"net_admin","credentials":[..]}` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Privilege {
    DeviceAccess { selector: String },
    HostMemoryDma {},
    NetAdmin {},
    KubernetesApi { scope: String },
    BmcSession {},
    RootHelper { verb: String },
}

/// The rights an owned-resource request asks for (§3.11 `owned_resources[].rights`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestedRights {
    Own,
    Use,
    Allocate,
    Observe,
    Operate,
}

/// A request for a platform resource: the administrator assigns, the descriptor never grants (§3.11, §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipRequirement {
    /// A §3.3 resource kind name.
    pub kind: String,
    pub selector_pattern: String,
    pub rights: RequestedRights,
}

/// Where plaintext is exposed to the integrated software.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaintextExposure {
    None,
    Metadata,
    Plaintext,
}

/// How the integrated software sits with confidential namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidentialCompatibility {
    PassThrough,
    ProtectedComponent,
    Incompatible,
    Unassessed,
}

/// The security declaration (§3.11 `security`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityDecl {
    pub plaintext_exposure: PlaintextExposure,
    pub confidential_compatibility: ConfidentialCompatibility,
    pub privileged_observer: bool,
}

/// An admitted descriptor (§3.11). The only way to obtain one is [`SoftwareIntegrationDescriptor::admit`]: it is not
/// `Deserialize` (the JSON form is the private `Wire` below) and `#[non_exhaustive]` stops another crate building one
/// from a struct literal, so no caller holds a descriptor that skipped the size bound, the field rules or the ceiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct SoftwareIntegrationDescriptor {
    /// [`DESCRIPTOR_SCHEMA`].
    pub schema: String,
    /// Must all be in [`KNOWN_FEATURES`].
    pub required_features: Vec<String>,
    /// `[a-z0-9-]{3,48}`.
    pub integration: String,
    /// 1..=16 (NVI §2).
    pub nvi_area: u8,
    pub families: Vec<String>,
    pub product: VendorProduct,
    pub artifact: VendorArtifact,
    pub availability: Availability,
    pub api: VendorApi,
    pub platforms: Vec<PlatformSupport>,
    pub placement: Placement,
    pub deployment: DeploymentProfile,
    /// Untyped by SEAM-26: absent or empty only.
    pub dependencies: Vec<Value>,
    pub privileges: Vec<Privilege>,
    pub owned_resources: Vec<OwnershipRequirement>,
    /// Untyped by SEAM-26 (§3.16 `SupportedOperation`): bounded opaque JSON, recorded; nothing dispatches from it.
    pub operations: Vec<Value>,
    /// Untyped by SEAM-26: absent or empty only.
    pub known_incompatibilities: Vec<Value>,
    /// Untyped by SEAM-26 (`MeasuredBudget`): a bounded opaque object, recorded.
    pub budget: Value,
    /// Untyped by SEAM-26 (`CoverageDecl`): a bounded opaque object, recorded.
    pub coverage: Value,
    /// Untyped by SEAM-26: absent or empty only.
    pub credentials: Vec<Value>,
    pub security: SecurityDecl,
    /// Untyped by SEAM-26: absent or empty only.
    pub tenant_projection: Vec<Value>,
    /// Untyped by SEAM-26 (`EvidenceRef`): bounded opaque JSON, recorded.
    pub evidence: Vec<Value>,
    /// Untyped by SEAM-26 (`ManifestExtension`): absent or empty only.
    pub extensions: BTreeMap<String, Value>,
}

/// The descriptor's JSON form, private to this module: serde's remote derive deserializes straight into
/// [`SoftwareIntegrationDescriptor`] without giving it a public `Deserialize`.
#[derive(Deserialize)]
#[serde(remote = "SoftwareIntegrationDescriptor", deny_unknown_fields)]
struct Wire {
    schema: String,
    required_features: Vec<String>,
    integration: String,
    nvi_area: u8,
    families: Vec<String>,
    product: VendorProduct,
    artifact: VendorArtifact,
    availability: Availability,
    api: VendorApi,
    platforms: Vec<PlatformSupport>,
    placement: Placement,
    deployment: DeploymentProfile,
    #[serde(default)]
    dependencies: Vec<Value>,
    privileges: Vec<Privilege>,
    owned_resources: Vec<OwnershipRequirement>,
    #[serde(default)]
    operations: Vec<Value>,
    #[serde(default)]
    known_incompatibilities: Vec<Value>,
    budget: Value,
    coverage: Value,
    #[serde(default)]
    credentials: Vec<Value>,
    security: SecurityDecl,
    #[serde(default)]
    tenant_projection: Vec<Value>,
    #[serde(default)]
    evidence: Vec<Value>,
    #[serde(default)]
    extensions: BTreeMap<String, Value>,
}

/// Who is installing: the privilege ceiling admission applies (§3.11 admission step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallationCeiling {
    /// A system installation by the node administrator.
    System,
    /// A bucket-bound plugin package: no hardware privilege, platform family or ownership (INV-NVP-39, INV-NVP-41).
    BucketPlugin,
}

/// Why a descriptor is refused; every case is `NVP_DESCRIPTOR_INVALID` (SEAM-26 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorError {
    /// Larger than [`DESCRIPTOR_MAX`].
    TooLarge(usize),
    /// Not JSON of the descriptor shape: a missing required field, an unknown field, a wrong type or label.
    Syntax(String),
    /// A field is out of its bounds or format.
    Invalid(&'static str),
    /// A set holds a duplicate.
    Duplicate(&'static str),
    /// A required feature this build does not know.
    UnknownRequiredFeature(String),
    /// A security-relevant sub-tree SEAM-26 has not typed yet is present and non-empty.
    Untyped(&'static str),
    /// A privilege, family or ownership request above the installation's ceiling.
    Ceiling(&'static str),
}

impl std::fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "descriptor: {n} bytes, over {DESCRIPTOR_MAX}"),
            Self::Syntax(m) => write!(f, "descriptor: not a descriptor: {m}"),
            Self::Invalid(w) => write!(f, "descriptor: invalid {w}"),
            Self::Duplicate(w) => write!(f, "descriptor: duplicate in {w}"),
            Self::UnknownRequiredFeature(n) => {
                write!(f, "descriptor: unknown required feature {n}")
            }
            Self::Untyped(w) => write!(f, "descriptor: {w} is not typed yet and must be empty"),
            Self::Ceiling(w) => write!(f, "descriptor: {w} is above the installation's ceiling"),
        }
    }
}

impl std::error::Error for DescriptorError {}

fn text(s: &str, max: usize, what: &'static str) -> Result<(), DescriptorError> {
    if s.is_empty() || s.len() > max || s.chars().any(char::is_control) {
        return Err(DescriptorError::Invalid(what));
    }
    Ok(())
}

fn is_lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| is_lower_hex(h, 64))
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn opaque(v: &Value, what: &'static str) -> Result<(), DescriptorError> {
    let n = serde_json::to_vec(v)
        .map_err(|_| DescriptorError::Invalid(what))?
        .len();
    if n > OPAQUE_MAX {
        return Err(DescriptorError::Invalid(what));
    }
    Ok(())
}

fn opaque_list(v: &[Value], what: &'static str) -> Result<(), DescriptorError> {
    if v.len() > LIST_MAX {
        return Err(DescriptorError::Invalid(what));
    }
    v.iter().try_for_each(|x| opaque(x, what))
}

fn unique<'a>(
    it: impl Iterator<Item = &'a String>,
    what: &'static str,
) -> Result<(), DescriptorError> {
    let mut seen = std::collections::BTreeSet::new();
    for s in it {
        if !seen.insert(s) {
            return Err(DescriptorError::Duplicate(what));
        }
    }
    Ok(())
}

impl SoftwareIntegrationDescriptor {
    /// Admits a descriptor, the one entry point: the size bound before parsing, the strict parse (an unknown or missing
    /// field is refused), the §3.11 field rules and the installation's privilege ceiling (admission step 4), in that
    /// order.
    ///
    /// # Errors
    /// [`DescriptorError::TooLarge`] before parsing, [`DescriptorError::Syntax`] for anything that is not the shape,
    /// else the first field-rule or ceiling refusal.
    pub fn admit(bytes: &[u8], ceiling: InstallationCeiling) -> Result<Self, DescriptorError> {
        if bytes.len() > DESCRIPTOR_MAX {
            return Err(DescriptorError::TooLarge(bytes.len()));
        }
        let syntax = |e: serde_json::Error| DescriptorError::Syntax(e.to_string());
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let d = Wire::deserialize(&mut de).map_err(syntax)?;
        de.end().map_err(syntax)?;
        d.check()?;
        d.check_ceiling(ceiling)?;
        Ok(d)
    }

    /// The §3.11 field rules (CT-NVP-14), independent of who installs.
    fn check(&self) -> Result<(), DescriptorError> {
        if self.schema != DESCRIPTOR_SCHEMA {
            return Err(DescriptorError::Invalid("schema"));
        }
        unique(self.required_features.iter(), "required_features")?;
        // an unknown required feature rejects the installation, never weakens it (SEAM-26 §5)
        if let Some(f) = self
            .required_features
            .iter()
            .find(|f| !KNOWN_FEATURES.contains(&f.as_str()))
        {
            return Err(DescriptorError::UnknownRequiredFeature(f.clone()));
        }
        let id = self.integration.as_bytes();
        if !(3..=48).contains(&id.len())
            || !id
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(DescriptorError::Invalid("integration"));
        }
        if !(1..=16).contains(&self.nvi_area) {
            return Err(DescriptorError::Invalid("nvi_area"));
        }
        if self.families.len() > LIST_MAX {
            return Err(DescriptorError::Invalid("families"));
        }
        for f in &self.families {
            text(f, FAMILY_MAX, "families")?;
        }
        unique(self.families.iter(), "families")?;
        text(&self.product.vendor, NAME_MAX, "product.vendor")?;
        text(&self.product.name, NAME_MAX, "product.name")?;
        text(&self.product.component, NAME_MAX, "product.component")?;
        text(&self.artifact.version, NAME_MAX, "artifact.version")?;
        // a moving branch is a discovery reference only; a release names a commit or a digest (§3.11)
        let ref_ok = match &self.artifact.immutable_ref {
            ImmutableRef::Digest(d) => is_sha256_digest(d),
            ImmutableRef::Commit(c) => is_lower_hex(c, 40),
        };
        if !ref_ok {
            return Err(DescriptorError::Invalid("artifact.immutable_ref"));
        }
        match (&self.artifact.license.spdx, &self.artifact.license.text_ref) {
            (Some(s), None) => text(s, SOURCE_REF_MAX, "artifact.license.spdx")?,
            (None, Some(t)) => text(t, SOURCE_REF_MAX, "artifact.license.text_ref")?,
            _ => return Err(DescriptorError::Invalid("artifact.license")),
        }
        text(
            &self.availability.source_ref,
            SOURCE_REF_MAX,
            "availability.source_ref",
        )?;
        if !is_date(&self.availability.source_date) {
            return Err(DescriptorError::Invalid("availability.source_date"));
        }
        text(&self.api.schema_version, NAME_MAX, "api.schema_version")?;
        if !is_sha256_digest(&self.api.schema_digest) {
            return Err(DescriptorError::Invalid("api.schema_digest"));
        }
        if self.platforms.len() > LIST_MAX {
            return Err(DescriptorError::Invalid("platforms"));
        }
        for p in &self.platforms {
            for (v, w) in [
                (&p.sku, "platforms.sku"),
                (&p.bsp, "platforms.bsp"),
                (&p.kernel, "platforms.kernel"),
                (&p.firmware, "platforms.firmware"),
                (&p.doca, "platforms.doca"),
            ] {
                text(v, NAME_MAX, w)?;
            }
            if let PlatformDeployment::Dpf { version } = &p.deployment {
                text(version, NAME_MAX, "platforms.deployment.version")?;
            }
            opaque_list(&p.evidence, "platforms.evidence")?;
        }
        if self.privileges.len() > LIST_MAX {
            return Err(DescriptorError::Invalid("privileges"));
        }
        for p in &self.privileges {
            match p {
                Privilege::DeviceAccess { selector } => {
                    text(selector, SELECTOR_MAX, "privileges.selector")?;
                }
                Privilege::KubernetesApi { scope } => text(scope, NAME_MAX, "privileges.scope")?,
                Privilege::RootHelper { verb } => text(verb, NAME_MAX, "privileges.verb")?,
                Privilege::HostMemoryDma {} | Privilege::NetAdmin {} | Privilege::BmcSession {} => {
                }
            }
        }
        if self.owned_resources.len() > LIST_MAX {
            return Err(DescriptorError::Invalid("owned_resources"));
        }
        for o in &self.owned_resources {
            text(&o.kind, NAME_MAX, "owned_resources.kind")?;
            text(
                &o.selector_pattern,
                SELECTOR_MAX,
                "owned_resources.selector_pattern",
            )?;
        }
        // a security-relevant sub-tree SEAM-26 §3.11 has not typed is refused when filled (XO ruling, 8 Nov 2026)
        for (empty, what) in [
            (self.dependencies.is_empty(), "dependencies"),
            (
                self.known_incompatibilities.is_empty(),
                "known_incompatibilities",
            ),
            (self.credentials.is_empty(), "credentials"),
            (self.tenant_projection.is_empty(), "tenant_projection"),
            (self.extensions.is_empty(), "extensions"),
        ] {
            if !empty {
                return Err(DescriptorError::Untyped(what));
            }
        }
        opaque_list(&self.operations, "operations")?;
        opaque_list(&self.evidence, "evidence")?;
        if !self.budget.is_object() {
            return Err(DescriptorError::Invalid("budget"));
        }
        opaque(&self.budget, "budget")?;
        if !self.coverage.is_object() {
            return Err(DescriptorError::Invalid("coverage"));
        }
        opaque(&self.coverage, "coverage")?;
        Ok(())
    }

    /// Admission step 4 (§3.11): the privileges, families and ownership requests within the installation's ceiling.
    fn check_ceiling(&self, ceiling: InstallationCeiling) -> Result<(), DescriptorError> {
        match ceiling {
            // SEAM-26 INV-NVP-41: a bucket plugin never gets host-memory DMA, nor any hardware privilege, platform
            // family or ownership (INV-NVP-39)
            InstallationCeiling::BucketPlugin => {
                if !self.privileges.is_empty() {
                    return Err(DescriptorError::Ceiling("privileges"));
                }
                if !self.families.is_empty() {
                    return Err(DescriptorError::Ceiling("families"));
                }
                if !self.owned_resources.is_empty() {
                    return Err(DescriptorError::Ceiling("owned_resources"));
                }
            }
            // KubernetesApi and BmcSession need explicit credential references (§3.11 step 4); credentials cannot
            // be filled until SEAM-26 types them, so neither privilege is admitted yet
            InstallationCeiling::System => {
                for p in &self.privileges {
                    match p {
                        Privilege::KubernetesApi { .. } => {
                            return Err(DescriptorError::Ceiling("privileges.kubernetes_api"));
                        }
                        Privilege::BmcSession {} => {
                            return Err(DescriptorError::Ceiling("privileges.bmc_session"));
                        }
                        Privilege::DeviceAccess { .. }
                        | Privilege::HostMemoryDma {}
                        | Privilege::NetAdmin {}
                        | Privilege::RootHelper { .. } => {}
                    }
                }
            }
        }
        Ok(())
    }
}
