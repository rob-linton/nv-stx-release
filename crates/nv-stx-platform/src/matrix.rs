//! SEAM-26 §3.13 platform compatibility and qualification matrix: [`PlatformMatrixRow`] in its JSON instance form,
//! the canonical CBOR of its [`MatrixDimensions`], the [`row_id`] over it, and the row's status rules (WP-M0-05
//! task 6, so the SKU/OS/BSP matrix rows can be instances; CT-NVP-16 and CT-NVP-17 unit parts).
//!
//! **Encoding of `dimensions`** [PROPOSED]: nvstx-dcbor-v1 (RFC 8949 deterministic CBOR, SEAM-02 §3.16b) of a map
//! with integer keys `1..=31` in the §3.13 field order ([`dim_key`]). An absent `Option` omits its key; enum variants
//! are text tags; a variant with data is a map `{1: tag, 2..: fields}`; `crypto_providers` and `integrations` are
//! sets, encoded sorted, and a duplicate is refused. `tools/fixture-ref/nvp_matrix_row.py` is the independent
//! encoder of the same table and writes the golden vectors.
//!
//! Deviations from the §3.13 sketch, recorded for the daily seam-docs PR: `nv_stx_release` is optional (no nv-stx
//! release is qualified on the development card yet), `ClaimScope` is a bounded ASCII name, and the row status and
//! evidence links take the JSON shapes below.
#![allow(clippy::module_name_repetitions)]

use nv_stx_dcbor::{DValue, encode};
use serde::{Deserialize, Serialize};

/// `schema` of a row instance.
pub const MATRIX_ROW_SCHEMA: &str = "nv-stx.platform.matrix-row/1";
const SLUG_MAX: usize = 64;
const LIMITATION_MAX: usize = 256;
const URI_MAX: usize = 512;
const NAME_MAX: usize = 128;
const TEXT_MAX: usize = 256;

/// Development or production row (§3.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualificationClass {
    /// A development row, such as the single fsp01 card; it never satisfies a production claim (INV-NVP-10).
    Development,
    /// A production row.
    Production,
}

/// BlueField generation; BF4 DPU and Vera BF4 STX are distinct (§3.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BfGeneration {
    /// BlueField-3.
    Bf3,
    /// BlueField-4 DPU.
    Bf4,
    /// Vera BF4 STX storage processor.
    Bf4Stx,
}

/// Card SKU: part number and PSID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkuIdentity {
    /// Part number as the card reports it.
    pub part_number: String,
    /// PSID.
    pub psid: String,
}

/// Execution mode, the same set as descriptor `platforms[].mode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionMode {
    /// DPU mode (fsp01: `INTERNAL_CPU_MODEL=EMBEDDED_CPU`).
    Dpu,
    /// NIC mode.
    NicMode,
    /// Another mode, named.
    Other {
        /// Mode name (ASCII, at most 32 bytes).
        name: String,
    },
}

/// Client system dimension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSystem {
    /// System (Rubin or other).
    pub system: String,
    /// CPU.
    pub cpu: String,
    /// OS.
    pub os: String,
}

/// Metadata versions: TiKV, PD and the Rust client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataVersions {
    /// TiKV release.
    pub tikv: String,
    /// PD release.
    pub pd: String,
    /// Rust client release.
    pub client: String,
}

/// Switch configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchConfig {
    /// Switch model.
    pub model: String,
    /// Switch OS.
    pub os: String,
    /// Fabric profile reference (MTU/ECN/PFC).
    pub fabric_profile: String,
}

/// Fabric kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FabricKind {
    /// RoCEv2.
    Rocev2,
    /// InfiniBand.
    Infiniband,
    /// No fabric (single card).
    None,
}

/// Storage topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StorageTopology {
    /// DPU-owned NVMe devices.
    DpuOwnedNvme {
        /// Device model.
        model: String,
        /// Device count.
        count: u32,
    },
    /// A host-exported development disk; never qualification evidence for DPU-owned storage.
    HostExportedDevOnly {
        /// Transport, for example `nvme-of-rdma`.
        transport: String,
        /// Capacity as the BOM records it, for example `1 TB`.
        capacity: String,
    },
    /// No storage.
    None,
}

/// Deployment mode; standalone and DPF are separate rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeploymentMode {
    /// systemd, standalone.
    Systemd,
    /// DPF-managed.
    Dpf {
        /// DPF version.
        version: String,
    },
}

/// One integration and its descriptor version.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationRef {
    /// Integration ID.
    pub id: String,
    /// Descriptor version.
    pub descriptor_version: String,
}

/// The dimensions a row's [`row_id`] covers (§3.13); any change gives a new row ID (INV-NVP-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixDimensions {
    /// Client system (Rubin or other, CPU, OS).
    pub client_system: Option<ClientSystem>,
    /// GPU.
    pub gpu: Option<String>,
    /// Client NIC.
    pub client_nic: Option<String>,
    /// CUDA.
    pub cuda: Option<String>,
    /// cuObject client.
    pub cuobject_client: Option<String>,
    /// cuObject server.
    pub cuobject_server: Option<String>,
    /// NIXL release or commit.
    pub nixl: Option<String>,
    /// UCX.
    pub ucx: Option<String>,
    /// BlueField generation.
    pub bf_generation: BfGeneration,
    /// SKU.
    pub bf_sku: SkuIdentity,
    /// Execution mode.
    pub execution_mode: ExecutionMode,
    /// NIC/DPU firmware.
    pub firmware: String,
    /// BFB.
    pub bfb: String,
    /// BlueField release (BSP).
    pub bf_release: String,
    /// DOCA.
    pub doca: String,
    /// OS.
    pub os: String,
    /// Kernel.
    pub kernel: String,
    /// glibc.
    pub glibc: String,
    /// XFS (xfsprogs) version, or what is known of it.
    pub xfs: String,
    /// Metadata versions.
    pub metadata: MetadataVersions,
    /// Crypto providers, a set.
    pub crypto_providers: Vec<String>,
    /// Switch configuration.
    pub switch_config: Option<SwitchConfig>,
    /// Fabric.
    pub fabric: FabricKind,
    /// SEAM-19 §3.3 placement profile ID.
    pub placement_profile: String,
    /// Storage topology.
    pub storage_topology: StorageTopology,
    /// Deployment mode.
    pub deployment_mode: DeploymentMode,
    /// nv-stx release (`sha256:` + 64 lowercase hex, OD-NVP-09); absent while no release is qualified.
    pub nv_stx_release: Option<String>,
    /// Plugin bundle (`sha256:` + 64 lowercase hex).
    pub plugin_bundle: Option<String>,
    /// Integrations, a set by ID.
    pub integrations: Vec<IntegrationRef>,
    /// SEAM-10 vendor-pins profile.
    pub vendor_pins_profile: String,
    /// SEAM-19 preset `id@revision`.
    pub resource_preset: String,
}

/// Row status (§3.13 state diagram).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum RowStatus {
    /// Draft.
    Draft,
    /// Measurement evidence attached.
    Measured,
    /// Every claim has physical evidence and an approval.
    Qualified,
    /// A newer row covers the same dimensions.
    Superseded {
        /// The newer row's ID (64 lowercase hex).
        by: String,
    },
    /// Withdrawn.
    Withdrawn {
        /// Why (at most 256 bytes).
        reason: String,
    },
}

/// One evidence link (§3.13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceLink {
    /// The claim this evidence supports (one of the row's `claims`).
    pub claim: String,
    /// SHA-256 of the SEAM-01 run record (64 lowercase hex).
    pub run_record: String,
    /// Scenarios the run covered.
    pub scenarios: Vec<String>,
    /// Repository path or URI of the record.
    pub uri: Option<String>,
    /// Date, `YYYY-MM-DD`.
    pub date: String,
    /// Physical (real-card) evidence.
    pub physical: bool,
}

/// One approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    /// Who approved.
    pub by: String,
    /// Date, `YYYY-MM-DD`.
    pub date: String,
}

/// A platform matrix row (§3.13), in its JSON instance form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformMatrixRow {
    /// [`MATRIX_ROW_SCHEMA`].
    pub schema: String,
    /// SHA-256 over the canonical CBOR of `dimensions` (64 lowercase hex).
    pub row_id: String,
    /// Slug, `[a-z0-9.-]`, at most 64 bytes.
    pub slug: String,
    /// +1 on any non-dimension change.
    pub version: u32,
    /// Development or production.
    pub class: QualificationClass,
    /// Dimensions.
    pub dimensions: MatrixDimensions,
    /// Features and profiles this row covers.
    pub claims: Vec<String>,
    /// Status.
    pub status: RowStatus,
    /// Evidence.
    pub evidence: Vec<EvidenceLink>,
    /// Limitations (each at most 256 bytes).
    pub limitations: Vec<String>,
    /// Approvals.
    pub approved_by: Vec<ApprovalRecord>,
}

/// Why a row or its dimensions are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatrixError {
    /// Not JSON of the row shape (an unknown field included).
    Syntax(String),
    /// A field is out of its bounds or format.
    Invalid(&'static str),
    /// A set holds a duplicate.
    Duplicate(&'static str),
    /// `row_id` is not the digest of `dimensions`.
    RowIdMismatch {
        /// Recorded.
        recorded: String,
        /// Computed.
        computed: String,
    },
    /// The status rules refuse the row.
    Status(&'static str),
    /// The canonical encoder refused the value.
    Encoding,
}

impl std::fmt::Display for MatrixError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax(m) => write!(f, "matrix row: not a row instance: {m}"),
            Self::Invalid(w) => write!(f, "matrix row: invalid {w}"),
            Self::Duplicate(w) => write!(f, "matrix row: duplicate in {w}"),
            Self::RowIdMismatch { recorded, computed } => {
                write!(
                    f,
                    "matrix row: row_id {recorded} is not the dimensions' {computed}"
                )
            }
            Self::Status(w) => write!(f, "matrix row: {w}"),
            Self::Encoding => write!(f, "matrix row: canonical encoding refused"),
        }
    }
}

impl std::error::Error for MatrixError {}

/// The CBOR map key of each dimension, in §3.13 field order [PROPOSED]. Keys are append-only.
pub fn dim_key(name: &str) -> Option<u64> {
    const ORDER: [&str; 31] = [
        "client_system",
        "gpu",
        "client_nic",
        "cuda",
        "cuobject_client",
        "cuobject_server",
        "nixl",
        "ucx",
        "bf_generation",
        "bf_sku",
        "execution_mode",
        "firmware",
        "bfb",
        "bf_release",
        "doca",
        "os",
        "kernel",
        "glibc",
        "xfs",
        "metadata",
        "crypto_providers",
        "switch_config",
        "fabric",
        "placement_profile",
        "storage_topology",
        "deployment_mode",
        "nv_stx_release",
        "plugin_bundle",
        "integrations",
        "vendor_pins_profile",
        "resource_preset",
    ];
    ORDER
        .iter()
        .position(|n| *n == name)
        .and_then(|i| u64::try_from(i + 1).ok())
}

fn t(s: &str) -> DValue {
    DValue::Text(s.to_owned())
}

fn u(n: u64) -> DValue {
    DValue::Uint(n)
}

fn tagged(tag: &str, fields: Vec<DValue>) -> DValue {
    let mut m = vec![(u(1), t(tag))];
    for (i, f) in fields.into_iter().enumerate() {
        m.push((u(2 + i as u64), f));
    }
    DValue::Map(m)
}

fn bounded(s: &str, max: usize, what: &'static str) -> Result<(), MatrixError> {
    if s.is_empty() || s.len() > max {
        return Err(MatrixError::Invalid(what));
    }
    Ok(())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_artifact_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(is_hex64)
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

impl MatrixDimensions {
    /// The canonical CBOR value of the dimensions (see the module documentation), after the bounds and set checks.
    ///
    /// # Errors
    /// [`MatrixError::Invalid`] for an empty or oversized text, a malformed digest or an over-long mode name;
    /// [`MatrixError::Duplicate`] for a repeated crypto provider or integration ID.
    pub fn to_cbor_value(&self) -> Result<DValue, MatrixError> {
        let mut m: Vec<(DValue, DValue)> = Vec::new();
        let mut put = |name: &str, v: DValue| {
            if let Some(k) = dim_key(name) {
                m.push((u(k), v));
            }
        };
        let opt = |s: &Option<String>, what: &'static str| -> Result<Option<DValue>, MatrixError> {
            match s {
                None => Ok(None),
                Some(v) => bounded(v, TEXT_MAX, what).map(|()| Some(t(v))),
            }
        };
        let req = |s: &str, what: &'static str| bounded(s, TEXT_MAX, what).map(|()| t(s));
        if let Some(c) = &self.client_system {
            for (s, w) in [
                (&c.system, "client_system.system"),
                (&c.cpu, "client_system.cpu"),
                (&c.os, "client_system.os"),
            ] {
                bounded(s, TEXT_MAX, w)?;
            }
            put(
                "client_system",
                DValue::Map(vec![
                    (u(1), t(&c.system)),
                    (u(2), t(&c.cpu)),
                    (u(3), t(&c.os)),
                ]),
            );
        }
        for (name, v) in [
            ("gpu", &self.gpu),
            ("client_nic", &self.client_nic),
            ("cuda", &self.cuda),
            ("cuobject_client", &self.cuobject_client),
            ("cuobject_server", &self.cuobject_server),
            ("nixl", &self.nixl),
            ("ucx", &self.ucx),
        ] {
            if let Some(x) = opt(v, "an optional dimension")? {
                put(name, x);
            }
        }
        put(
            "bf_generation",
            t(match self.bf_generation {
                BfGeneration::Bf3 => "bf3",
                BfGeneration::Bf4 => "bf4",
                BfGeneration::Bf4Stx => "bf4_stx",
            }),
        );
        put(
            "bf_sku",
            DValue::Map(vec![
                (u(1), req(&self.bf_sku.part_number, "bf_sku.part_number")?),
                (u(2), req(&self.bf_sku.psid, "bf_sku.psid")?),
            ]),
        );
        put(
            "execution_mode",
            match &self.execution_mode {
                ExecutionMode::Dpu => tagged("dpu", vec![]),
                ExecutionMode::NicMode => tagged("nic_mode", vec![]),
                ExecutionMode::Other { name } => {
                    if name.is_empty() || name.len() > 32 || !name.is_ascii() {
                        return Err(MatrixError::Invalid("execution_mode.name"));
                    }
                    tagged("other", vec![t(name)])
                }
            },
        );
        for (name, v) in [
            ("firmware", &self.firmware),
            ("bfb", &self.bfb),
            ("bf_release", &self.bf_release),
            ("doca", &self.doca),
            ("os", &self.os),
            ("kernel", &self.kernel),
            ("glibc", &self.glibc),
            ("xfs", &self.xfs),
        ] {
            put(name, req(v, "a required dimension")?);
        }
        put(
            "metadata",
            DValue::Map(vec![
                (u(1), req(&self.metadata.tikv, "metadata.tikv")?),
                (u(2), req(&self.metadata.pd, "metadata.pd")?),
                (u(3), req(&self.metadata.client, "metadata.client")?),
            ]),
        );
        let mut crypto = self.crypto_providers.clone();
        crypto.sort();
        if crypto.windows(2).any(|w| w[0] == w[1]) {
            return Err(MatrixError::Duplicate("crypto_providers"));
        }
        let mut cv = Vec::with_capacity(crypto.len());
        for c in &crypto {
            cv.push(req(c, "crypto_providers")?);
        }
        put("crypto_providers", DValue::Array(cv));
        if let Some(s) = &self.switch_config {
            put(
                "switch_config",
                DValue::Map(vec![
                    (u(1), req(&s.model, "switch_config.model")?),
                    (u(2), req(&s.os, "switch_config.os")?),
                    (
                        u(3),
                        req(&s.fabric_profile, "switch_config.fabric_profile")?,
                    ),
                ]),
            );
        }
        put(
            "fabric",
            t(match self.fabric {
                FabricKind::Rocev2 => "rocev2",
                FabricKind::Infiniband => "infiniband",
                FabricKind::None => "none",
            }),
        );
        put(
            "placement_profile",
            req(&self.placement_profile, "placement_profile")?,
        );
        put(
            "storage_topology",
            match &self.storage_topology {
                StorageTopology::DpuOwnedNvme { model, count } => tagged(
                    "dpu_owned_nvme",
                    vec![req(model, "storage_topology.model")?, u(u64::from(*count))],
                ),
                StorageTopology::HostExportedDevOnly {
                    transport,
                    capacity,
                } => tagged(
                    "host_exported_dev_only",
                    vec![
                        req(transport, "storage_topology.transport")?,
                        req(capacity, "storage_topology.capacity")?,
                    ],
                ),
                StorageTopology::None => tagged("none", vec![]),
            },
        );
        put(
            "deployment_mode",
            match &self.deployment_mode {
                DeploymentMode::Systemd => tagged("systemd", vec![]),
                DeploymentMode::Dpf { version } => {
                    tagged("dpf", vec![req(version, "deployment_mode.version")?])
                }
            },
        );
        for (name, v) in [
            ("nv_stx_release", &self.nv_stx_release),
            ("plugin_bundle", &self.plugin_bundle),
        ] {
            if let Some(d) = v {
                if !is_artifact_digest(d) {
                    return Err(MatrixError::Invalid("an artifact digest (sha256:<64 hex>)"));
                }
                put(name, t(d));
            }
        }
        let mut ints = self.integrations.clone();
        ints.sort();
        if ints.windows(2).any(|w| w[0].id == w[1].id) {
            return Err(MatrixError::Duplicate("integrations"));
        }
        let mut iv = Vec::with_capacity(ints.len());
        for i in &ints {
            iv.push(DValue::Array(vec![
                req(&i.id, "integrations.id")?,
                req(&i.descriptor_version, "integrations.descriptor_version")?,
            ]));
        }
        put("integrations", DValue::Array(iv));
        put(
            "vendor_pins_profile",
            req(&self.vendor_pins_profile, "vendor_pins_profile")?,
        );
        put(
            "resource_preset",
            req(&self.resource_preset, "resource_preset")?,
        );
        Ok(DValue::Map(m))
    }

    /// The canonical CBOR bytes of the dimensions.
    ///
    /// # Errors
    /// As [`Self::to_cbor_value`], plus [`MatrixError::Encoding`] if the encoder refuses the value.
    pub fn canonical_cbor(&self) -> Result<Vec<u8>, MatrixError> {
        encode(&self.to_cbor_value()?).map_err(|_| MatrixError::Encoding)
    }
}

/// SEAM-26 INV-NVP-11: the row ID, SHA-256 over the canonical CBOR of `dimensions`, as 64 lowercase hex.
///
/// # Errors
/// As [`MatrixDimensions::canonical_cbor`].
pub fn row_id(dimensions: &MatrixDimensions) -> Result<String, MatrixError> {
    let bytes = dimensions.canonical_cbor()?;
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    Ok(d.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

impl PlatformMatrixRow {
    /// Parses a row instance (strict: an unknown field is refused) and checks it ([`Self::check`]).
    ///
    /// # Errors
    /// [`MatrixError::Syntax`] for anything that is not the row shape, else the first [`Self::check`] refusal.
    pub fn from_json(text: &str) -> Result<Self, MatrixError> {
        let row: Self =
            serde_json::from_str(text).map_err(|e| MatrixError::Syntax(e.to_string()))?;
        row.check()?;
        Ok(row)
    }

    /// The §3.13 rules: schema tag, bounds, `row_id` over the dimensions (INV-NVP-11), evidence for `Measured`, and
    /// for `Qualified` at least one physical evidence link per claim plus an approval (INV-NVP-10).
    ///
    /// # Errors
    /// The first rule the row breaks.
    pub fn check(&self) -> Result<(), MatrixError> {
        if self.schema != MATRIX_ROW_SCHEMA {
            return Err(MatrixError::Invalid("schema"));
        }
        if self.slug.is_empty()
            || self.slug.len() > SLUG_MAX
            || !self
                .slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            return Err(MatrixError::Invalid("slug"));
        }
        if self.version == 0 {
            return Err(MatrixError::Invalid("version"));
        }
        if !is_hex64(&self.row_id) {
            return Err(MatrixError::Invalid("row_id"));
        }
        // SEAM-26 INV-NVP-11: a changed dimension never keeps an old row ID (or its evidence)
        let computed = row_id(&self.dimensions)?;
        if computed != self.row_id {
            return Err(MatrixError::RowIdMismatch {
                recorded: self.row_id.clone(),
                computed,
            });
        }
        let mut claims = self.claims.clone();
        claims.sort();
        if claims.windows(2).any(|w| w[0] == w[1]) {
            return Err(MatrixError::Duplicate("claims"));
        }
        for c in &self.claims {
            if c.is_empty() || c.len() > NAME_MAX || !c.is_ascii() {
                return Err(MatrixError::Invalid("claims"));
            }
        }
        for l in &self.limitations {
            bounded(l, LIMITATION_MAX, "limitations")?;
        }
        for e in &self.evidence {
            if !self.claims.contains(&e.claim) {
                return Err(MatrixError::Status(
                    "an evidence link names a claim the row does not make",
                ));
            }
            if !is_hex64(&e.run_record) {
                return Err(MatrixError::Invalid("evidence.run_record"));
            }
            if !is_date(&e.date) {
                return Err(MatrixError::Invalid("evidence.date"));
            }
            if let Some(uri) = &e.uri {
                bounded(uri, URI_MAX, "evidence.uri")?;
            }
            for s in &e.scenarios {
                bounded(s, NAME_MAX, "evidence.scenarios")?;
            }
        }
        for a in &self.approved_by {
            bounded(&a.by, NAME_MAX, "approved_by.by")?;
            if !is_date(&a.date) {
                return Err(MatrixError::Invalid("approved_by.date"));
            }
        }
        match &self.status {
            RowStatus::Draft => {}
            RowStatus::Measured => {
                if self.evidence.is_empty() {
                    return Err(MatrixError::Status("Measured needs measurement evidence"));
                }
            }
            RowStatus::Qualified => {
                // SEAM-26 INV-NVP-10: every claim has physical evidence, and someone approved it
                if self.claims.is_empty() {
                    return Err(MatrixError::Status("Qualified needs at least one claim"));
                }
                let all_physical = self
                    .claims
                    .iter()
                    .all(|c| self.evidence.iter().any(|e| &e.claim == c && e.physical));
                if !all_physical {
                    return Err(MatrixError::Status(
                        "Qualified needs a physical evidence link for every claim",
                    ));
                }
                if self.approved_by.is_empty() {
                    return Err(MatrixError::Status("Qualified needs an approval"));
                }
            }
            RowStatus::Superseded { by } => {
                if !is_hex64(by) || *by == self.row_id {
                    return Err(MatrixError::Status("Superseded must name another row"));
                }
            }
            RowStatus::Withdrawn { reason } => bounded(reason, LIMITATION_MAX, "status.reason")?,
        }
        Ok(())
    }

    /// SEAM-26 INV-NVP-10: whether this row may be advertised as qualified for a claim of `required` class. Only a
    /// `Qualified` row is, and a development row never satisfies a production claim.
    pub fn is_qualified_for(&self, required: QualificationClass) -> bool {
        self.status == RowStatus::Qualified
            && self.check().is_ok()
            && (required == QualificationClass::Development
                || self.class == QualificationClass::Production)
    }

    /// SEAM-26 INV-NVP-10: whether a claim of `required` class that depends on the `depends_on` resources may be
    /// advertised from this row. [`Self::is_qualified_for`] first; a production claim is also refused while any
    /// resource it depends on is unrecorded or recorded `qualification_eligible = false` (§3.5 row 11, CT-NVP-42).
    pub fn is_qualified_for_claim<'a>(
        &self,
        required: QualificationClass,
        registry: &crate::ownership::Registry,
        depends_on: impl IntoIterator<
            Item = (
                crate::ownership::PlatformResourceKind,
                &'a crate::ownership::ResourceId,
            ),
        >,
    ) -> bool {
        self.is_qualified_for(required)
            && (required == QualificationClass::Development
                || registry.production_blockers(depends_on).is_empty())
    }
}
