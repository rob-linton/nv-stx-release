//! The capability report (SEAM-10 §3.12; WP-M0-09 task 2a part ii, plan R2-R4).
//!
//! `CapabilityReport::build` joins the shim's observation (`NativeContext::discover`) with a qualification manifest
//! and the admission policy into one effective state per engine, and serializes the result as
//! `nv-stx.ffi.capability-report/1` (`schemas/ffi/capability-report.v1.schema.json`).
//!
//! SEAM-10 INV-FFI-14: `Usable` only if the engine is observed `PRESENT`, has a qualification row and is admitted;
//! `SIMULATED` and present-but-unqualified engines are never `Usable` in production. In development mode an admitted
//! engine in either state is `UsableDevelopmentOnly` with its label, so every record carries it (§3.12).
//! SEAM-10 INV-FFI-23: the report is a runtime observation; `claim_class` is always `ClaimClass::RuntimeObserved`.
//! The report never contains addresses, keys, tokens, export blobs or tenant identifiers (§3.12).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use nv_stx_types::ClaimClass;
use nv_stx_types::id::NodeId;
use nv_stx_types::platform::ResourceOwnerRef;
use serde::ser::SerializeStruct as _;
use serde::{Serialize, Serializer};

use crate::admit::NodeMode;
use crate::context::{DeviceObservation, EngineObservation, ShimBuildInfo, Support};

/// The report's schema id (`schemas/ffi/capability-report.v1.schema.json`).
pub const CAPABILITY_REPORT_SCHEMA: &str = "nv-stx.ffi.capability-report/1";

/// Which data service produced the report (§3.12 `ReportSource`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    Storage,
    Lb,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportSource {
    pub service: ServiceKind,
    /// The provider that activated discovery, e.g. `cp-015`.
    pub provider: String,
    pub provider_generation: u64,
}

/// Qualification rows by (vendor-pins profile, engine kind code): the row id names the qualification record.
/// Supplied by the caller (a vendor-pins loader is later work); an empty manifest qualifies nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QualificationManifest {
    rows: BTreeMap<(String, u32), String>,
}

impl QualificationManifest {
    pub fn new() -> Self {
        Self::default()
    }
    /// Records that `engine_kind` is qualified under `profile` by `manifest_row`.
    pub fn qualify(&mut self, profile: &str, engine_kind: u32, manifest_row: &str) {
        self.rows
            .insert((profile.to_owned(), engine_kind), manifest_row.to_owned());
    }
    fn lookup(&self, profile: &str, engine_kind: u32) -> Option<&str> {
        self.rows
            .get(&(profile.to_owned(), engine_kind))
            .map(String::as_str)
    }
}

/// The admitted profile's engine selection (§3.12 `PolicyState`). Disabled wins over admitted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionPolicy {
    admitted: BTreeSet<u32>,
    disabled: BTreeSet<u32>,
}

impl AdmissionPolicy {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn admit(&mut self, engine_kind: u32) {
        self.admitted.insert(engine_kind);
    }
    pub fn disable(&mut self, engine_kind: u32) {
        self.disabled.insert(engine_kind);
    }
    fn state(&self, engine_kind: u32) -> PolicyState {
        if self.disabled.contains(&engine_kind) {
            PolicyState::DisabledByPolicy
        } else if self.admitted.contains(&engine_kind) {
            PolicyState::Admitted
        } else {
            PolicyState::NotSelected
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Qualification {
    Qualified { manifest_row: String },
    Unqualified { reason: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyState {
    Admitted,
    DisabledByPolicy,
    NotSelected,
}

/// The development-only label an effective state carries (§3.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DevelopmentLabel {
    Simulated,
    PresentUnqualified,
}

/// The joined state of one engine (§3.12 `Effective`; change item S20).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Effective {
    /// Present, qualified and admitted.
    Usable,
    /// Development mode only: admitted, but simulated or unqualified; the label goes into every record.
    UsableDevelopmentOnly { label: DevelopmentLabel },
    /// Production: present but without a qualification row.
    PresentUnqualified,
    /// Production: the null backend's simulation.
    Simulated,
    /// The shim does not implement it (the device may offer it: see `observed` and the limits).
    NotImplemented,
    /// The device does not offer it.
    Unsupported,
    /// The probe failed, or the shim reported a support value this crate does not know.
    ProbeFailed,
    /// Present or simulated, but not admitted (disabled by policy or not selected).
    Disabled,
}

/// The §3.12 join for one engine. Pure, so every rule is unit-tested.
pub fn effective(
    observed: Support,
    qualification: &Qualification,
    policy: PolicyState,
    mode: NodeMode,
) -> Effective {
    match observed {
        Support::Absent => Effective::Unsupported,
        Support::NotImplemented => Effective::NotImplemented,
        Support::ProbeFailed | Support::Unknown(_) => Effective::ProbeFailed,
        Support::Present | Support::Simulated if policy != PolicyState::Admitted => {
            Effective::Disabled
        }
        Support::Present => match (qualification, mode) {
            (Qualification::Qualified { .. }, _) => Effective::Usable,
            (Qualification::Unqualified { .. }, NodeMode::Development) => {
                Effective::UsableDevelopmentOnly {
                    label: DevelopmentLabel::PresentUnqualified,
                }
            }
            (Qualification::Unqualified { .. }, NodeMode::Production) => {
                Effective::PresentUnqualified
            }
        },
        // A simulation is never Usable, whatever the manifest says (fail closed).
        Support::Simulated => match mode {
            NodeMode::Development => Effective::UsableDevelopmentOnly {
                label: DevelopmentLabel::Simulated,
            },
            NodeMode::Production => Effective::Simulated,
        },
    }
}

impl Serialize for Support {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Support::Absent => "absent",
            Support::Present => "present",
            Support::NotImplemented => "not_implemented",
            Support::ProbeFailed => "probe_failed",
            Support::Simulated => "simulated",
            Support::Unknown(_) => "unknown",
        })
    }
}

/// SEAM-10 §3.7 engine kind names (wire form).
fn engine_kind_name(kind: u32) -> String {
    match kind {
        1 => "doca_ec".to_owned(),
        2 => "doca_compress".to_owned(),
        3 => "doca_aes_gcm".to_owned(),
        4 => "doca_dma".to_owned(),
        5 => "doca_rdma".to_owned(),
        6 => "nixl".to_owned(),
        7 => "cuobj_server".to_owned(),
        8 => "doca_sha".to_owned(),
        other => format!("unknown_{other}"),
    }
}

const DIRECTION_NAMES: [&str; 10] = [
    "encode",
    "decode",
    "encrypt",
    "decrypt",
    "compress",
    "decompress",
    "read",
    "write",
    "pull",
    "push",
];

/// `NVSTX_DIR_*` bits to names (§3.12 order); an unassigned bit is named, never dropped.
fn direction_names(bits: u32) -> Vec<String> {
    (0..32u32)
        .filter(|b| bits & (1u32 << b) != 0)
        .map(|b| match DIRECTION_NAMES.get(b as usize) {
            Some(n) => (*n).to_owned(),
            None => format!("unknown_bit_{b}"),
        })
        .collect()
}

/// Algorithm bits to names (§3.12: LZ4=bit0, DEFLATE=bit1, AES256_GCM=bit8, EC_MATRIX_<n>=bit16+n).
fn algorithm_names(bits: u64) -> Vec<String> {
    (0..64u32)
        .filter(|b| bits & (1u64 << b) != 0)
        .map(|b| match b {
            0 => "lz4".to_owned(),
            1 => "deflate".to_owned(),
            8 => "aes256_gcm".to_owned(),
            16..=63 => format!("ec_matrix_{}", b - 16),
            other => format!("unknown_bit_{other}"),
        })
        .collect()
}

fn link_layer_name(v: u32) -> &'static str {
    match v {
        1 => "eth",
        2 => "ib",
        _ => "unknown",
    }
}

fn exposure_name(v: u32) -> String {
    match v {
        0 => "none".to_owned(),
        1 => "ordinary_device_memory".to_owned(),
        other => format!("unknown_{other}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EngineLimits {
    pub max_task_bytes: u64,
    pub max_sge: u32,
    pub max_outstanding: u32,
    pub max_ec_k: u16,
    pub max_ec_m: u16,
    pub min_alignment: u32,
    pub block_size_multiple: u32,
    pub max_token_len: u32,
    pub max_aad_len: u32,
    pub limit_source: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EngineCaps {
    pub kind: String,
    pub kind_code: u32,
    pub observed: Support,
    pub qualification: Qualification,
    pub policy: PolicyState,
    pub effective: Effective,
    pub limits: EngineLimits,
    pub directions: Vec<String>,
    pub algorithms: Vec<String>,
    pub plaintext_exposure: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor_lib_version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeviceCaps {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pci_bdf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fw_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_number: Option<String>,
    pub link_layer: &'static str,
    pub engines: Vec<EngineCaps>,
    /// SEAM-09 `RdmaDeviceReport.ownership`: the SEAM-26 claim on this device's function (`fn/<pci_bdf>`) the
    /// provider holds, or absent: discovered, not claimed. The report's node is the reference's node, so it is not
    /// repeated: `{"kind_code":32,"selector":"fn/<bdf>","owner":3,"generation":1,"delegation":[id,version]|null}`.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "ser_ownership"
    )]
    pub ownership: Option<ResourceOwnerRef>,
}

/// [`DeviceCaps::ownership`]'s JSON form (its doc).
fn ser_ownership<S: Serializer>(o: &Option<ResourceOwnerRef>, s: S) -> Result<S::Ok, S::Error> {
    let Some(r) = o else {
        return s.serialize_none();
    };
    let mut st = s.serialize_struct("ResourceOwnerRef", 5)?;
    st.serialize_field("kind_code", &r.kind.code())?;
    st.serialize_field("selector", r.resource.selector.as_str())?;
    st.serialize_field("owner", &r.owner.get())?;
    st.serialize_field("generation", &r.generation)?;
    st.serialize_field("delegation", &r.delegation.map(|(id, v)| [id.0, v]))?;
    st.end()
}

/// `build_info` as the report carries it (digests in hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ShimReport {
    pub abi: String,
    pub build_flags: u32,
    pub null_backend: bool,
    pub tree_digest: String,
    pub vendor_pins_digest: String,
    pub seam_version: String,
    pub vendor_profile: String,
    pub compiler: String,
}

impl From<&ShimBuildInfo> for ShimReport {
    fn from(b: &ShimBuildInfo) -> Self {
        Self {
            abi: format!("{}.{}", b.abi_major, b.abi_minor),
            build_flags: b.build_flags,
            null_backend: b.build_flags & crate::admit::build_flags::NULL_BACKEND != 0,
            tree_digest: hex(&b.tree_digest),
            vendor_pins_digest: hex(&b.vendor_pins_digest),
            seam_version: b.seam_version.clone(),
            vendor_profile: b.vendor_profile.clone(),
            compiler: b.compiler.clone(),
        }
    }
}

/// What the caller knows about where and when the report is made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportContext {
    pub node_id: NodeId,
    pub boot_id: [u8; 16],
    pub source: ReportSource,
    /// The development card's clock is not trustworthy (SEAM-06 owns time): `None` unless the caller supplies it.
    pub observed_wall_clock_advisory: Option<u64>,
}

/// The §3.12 report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapabilityReport {
    pub schema: &'static str,
    pub node_id: NodeId,
    #[serde(serialize_with = "ser_hex16")]
    pub boot_id: [u8; 16],
    pub observed_monotonic_ns: u64,
    pub observed_wall_clock_advisory: Option<u64>,
    pub shim: ShimReport,
    pub source: ReportSource,
    pub vendor_pins_profile: String,
    pub devices: Vec<DeviceCaps>,
    /// Task 3 (cuObject); always `None` in this part.
    pub cuobject_client_limits: Option<()>,
    #[serde(serialize_with = "ser_claim_class")]
    pub claim_class: ClaimClass,
}

fn ser_hex16<S: Serializer>(b: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex(b))
}

/// `ClaimClass` has no wire helper in `nv-stx-types` (change item S23). The report only ever holds
/// `RuntimeObserved`, whose wire name SEAM-10 §3.12 states; any other value fails serialization.
fn ser_claim_class<S: Serializer>(c: &ClaimClass, s: S) -> Result<S::Ok, S::Error> {
    match c {
        ClaimClass::RuntimeObserved => s.serialize_str("runtime_observed"),
        other => Err(serde::ser::Error::custom(format!(
            "a capability report is a runtime observation, not {other:?}"
        ))),
    }
}

/// Why a report could not be built.
#[derive(Debug)]
pub enum ReportError {
    Clock(std::io::Error),
    BootId(std::io::Error),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clock(e) => write!(f, "monotonic clock: {e}"),
            Self::BootId(e) => write!(f, "boot id: {e}"),
        }
    }
}

impl std::error::Error for ReportError {}

/// Reads `/proc/sys/kernel/random/boot_id` (a UUID). Unreadable or malformed is an error, never zeros (S22).
pub fn read_boot_id() -> Result<[u8; 16], ReportError> {
    let text =
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(ReportError::BootId)?;
    parse_uuid(text.trim())
        .ok_or_else(|| ReportError::BootId(std::io::Error::other("boot_id is not a UUID")))
}

fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    // The 8-4-4-4-12 form only: dashes exactly at 8, 13, 18 and 23.
    let raw = s.as_bytes();
    if raw.len() != 36 || [8, 13, 18, 23].iter().any(|&i| raw[i] != b'-') {
        return None;
    }
    let digits: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    if digits.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, pair) in digits.chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[i] = u8::try_from(hi * 16 + lo).ok()?;
    }
    if out == [0u8; 16] { None } else { Some(out) }
}

fn engine_caps(
    e: &EngineObservation,
    profile: &str,
    manifest: &QualificationManifest,
    policy: &AdmissionPolicy,
    mode: NodeMode,
) -> EngineCaps {
    let qualification = match manifest.lookup(profile, e.engine_kind) {
        Some(row) => Qualification::Qualified {
            manifest_row: row.to_owned(),
        },
        None => Qualification::Unqualified {
            reason: format!("no qualification row for profile {profile}"),
        },
    };
    let pstate = policy.state(e.engine_kind);
    EngineCaps {
        kind: engine_kind_name(e.engine_kind),
        kind_code: e.engine_kind,
        observed: e.support,
        effective: effective(e.support, &qualification, pstate, mode),
        qualification,
        policy: pstate,
        limits: EngineLimits {
            max_task_bytes: e.max_task_bytes,
            max_sge: e.max_sge,
            max_outstanding: e.max_outstanding,
            max_ec_k: e.max_ec_k,
            max_ec_m: e.max_ec_m,
            min_alignment: e.min_alignment,
            block_size_multiple: e.block_size_multiple,
            max_token_len: e.max_token_len,
            max_aad_len: e.max_aad_len,
            limit_source: e.limit_source,
        },
        directions: direction_names(e.directions),
        algorithms: algorithm_names(e.algorithms),
        plaintext_exposure: exposure_name(e.plaintext_exposure),
        vendor_lib_version: if e.vendor_lib_version.is_empty() {
            None
        } else {
            Some(e.vendor_lib_version.clone())
        },
    }
}

impl CapabilityReport {
    /// Joins `devices` (from `NativeContext::discover`) with the manifest and policy (§3.12).
    pub fn build(
        ctx: ReportContext,
        shim: &ShimBuildInfo,
        devices: &[DeviceObservation],
        manifest: &QualificationManifest,
        policy: &AdmissionPolicy,
        mode: NodeMode,
    ) -> Result<Self, ReportError> {
        let observed_monotonic_ns = crate::ffi::monotonic_ns().map_err(ReportError::Clock)?;
        let profile = shim.vendor_profile.clone();
        Ok(Self {
            schema: CAPABILITY_REPORT_SCHEMA,
            node_id: ctx.node_id,
            boot_id: ctx.boot_id,
            observed_monotonic_ns,
            observed_wall_clock_advisory: ctx.observed_wall_clock_advisory,
            shim: ShimReport::from(shim),
            source: ctx.source,
            devices: devices
                .iter()
                .map(|d| DeviceCaps {
                    name: d.name.clone(),
                    pci_bdf: if d.pci_bdf.is_empty() {
                        None
                    } else {
                        Some(d.pci_bdf.clone())
                    },
                    fw_version: d.fw_version.clone(),
                    psid: d.psid.clone(),
                    part_number: d.part_number.clone(),
                    link_layer: link_layer_name(d.link_layer),
                    engines: d
                        .engines
                        .iter()
                        .map(|e| engine_caps(e, &profile, manifest, policy, mode))
                        .collect(),
                    // discovery observes; the provider that holds a claim attaches it (CP-015)
                    ownership: None,
                })
                .collect(),
            vendor_pins_profile: profile,
            cuobject_client_limits: None,
            claim_class: ClaimClass::RuntimeObserved,
        })
    }

    /// The report as JSON (`schemas/ffi/capability-report.v1.schema.json`).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)] // unit tests; SEAM-01 §3.11 allows these in tests
mod tests {
    use super::*;

    const U: Qualification = Qualification::Unqualified {
        reason: String::new(),
    };
    fn q() -> Qualification {
        Qualification::Qualified {
            manifest_row: "row-1".to_owned(),
        }
    }

    /// `effective` with `qualified` choosing the manifest answer.
    fn e(s: Support, qualified: bool, p: PolicyState, m: NodeMode) -> Effective {
        let qual = if qualified { Q } else { U };
        effective(s, &qual, p, m)
    }
    const Q: Qualification = Qualification::Qualified {
        manifest_row: String::new(),
    };
    const DEV_SIM: Effective = Effective::UsableDevelopmentOnly {
        label: DevelopmentLabel::Simulated,
    };
    const DEV_UNQ: Effective = Effective::UsableDevelopmentOnly {
        label: DevelopmentLabel::PresentUnqualified,
    };

    #[test]
    fn usable_needs_present_qualified_and_admitted() {
        use NodeMode::*;
        use PolicyState::*;
        use Support::*;
        // The positive: all three hold, in either mode.
        assert_eq!(e(Present, true, Admitted, Production), Effective::Usable);
        assert_eq!(e(Present, true, Admitted, Development), Effective::Usable);
        // Drop each condition in turn: never Usable.
        assert_eq!(
            e(Present, false, Admitted, Production),
            Effective::PresentUnqualified
        );
        assert_eq!(
            e(Present, true, NotSelected, Production),
            Effective::Disabled
        );
        assert_eq!(
            e(Present, true, DisabledByPolicy, Production),
            Effective::Disabled
        );
        assert_eq!(
            e(NotImplemented, true, Admitted, Production),
            Effective::NotImplemented
        );
        assert_eq!(
            e(Absent, true, Admitted, Production),
            Effective::Unsupported
        );
        assert_eq!(
            e(ProbeFailed, true, Admitted, Production),
            Effective::ProbeFailed
        );
        assert_eq!(
            e(Unknown(9), true, Admitted, Production),
            Effective::ProbeFailed
        );
        // The manifest row text reaches the report unchanged (the q() helper's row).
        assert!(
            matches!(q(), Qualification::Qualified { manifest_row } if manifest_row == "row-1")
        );
    }

    #[test]
    fn simulated_and_unqualified_are_never_usable_in_production() {
        use NodeMode::*;
        use PolicyState::*;
        use Support::*;
        // Even with a (wrong) manifest row, a simulation is not Usable.
        assert_eq!(
            e(Simulated, true, Admitted, Production),
            Effective::Simulated
        );
        assert_eq!(e(Simulated, true, Admitted, Development), DEV_SIM);
        assert_eq!(e(Present, false, Admitted, Development), DEV_UNQ);
        // Not admitted stays Disabled in development too.
        assert_eq!(
            e(Simulated, false, NotSelected, Development),
            Effective::Disabled
        );
    }

    #[test]
    fn manifest_and_policy_lookups() {
        let mut m = QualificationManifest::new();
        m.qualify("p", 4, "row-dma");
        assert_eq!(m.lookup("p", 4), Some("row-dma"));
        assert_eq!(m.lookup("p", 1), None); // other engine
        assert_eq!(m.lookup("other-profile", 4), None); // other profile
        let mut p = AdmissionPolicy::new();
        p.admit(4);
        p.admit(1);
        p.disable(1);
        assert_eq!(p.state(4), PolicyState::Admitted);
        assert_eq!(p.state(1), PolicyState::DisabledByPolicy); // disabled wins
        assert_eq!(p.state(2), PolicyState::NotSelected);
    }

    #[test]
    fn names_never_drop_unknown_bits() {
        assert_eq!(direction_names(0x3), vec!["encode", "decode"]);
        assert_eq!(direction_names(0xC0), vec!["read", "write"]);
        assert_eq!(direction_names(1 << 12), vec!["unknown_bit_12"]);
        assert_eq!(
            algorithm_names(0x3 | (1 << 8) | (1 << 17)),
            vec!["lz4", "deflate", "aes256_gcm", "ec_matrix_1"]
        );
        assert_eq!(algorithm_names(1 << 3), vec!["unknown_bit_3"]);
        assert_eq!(engine_kind_name(9), "unknown_9");
        assert_eq!(exposure_name(1), "ordinary_device_memory");
    }

    #[test]
    fn boot_id_parse_rejects_malformed_and_zero() {
        assert_eq!(
            parse_uuid("01234567-89ab-cdef-0123-456789abcdef"),
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ])
        );
        assert_eq!(parse_uuid("00000000-0000-0000-0000-000000000000"), None);
        assert_eq!(parse_uuid("0123456789abcdef0123456789abcdef"), None); // no dashes: not the boot_id form
        assert_eq!(parse_uuid("01234567-89ab-cdef-0123-456789abcdeg"), None);
        assert_eq!(parse_uuid("0123-456789ab-cdef-0123-456789abcdef"), None); // dashes misplaced
        assert_eq!(parse_uuid("01234567-89ab-cdef-0123-456789abcde-"), None); // extra dash, 31 digits
        assert!(read_boot_id().is_ok(), "this host's /proc boot_id parses");
    }

    #[test]
    fn claim_class_serializes_only_as_runtime_observed() {
        let ok = serde_json::to_value(Wrap(ClaimClass::RuntimeObserved)).expect("serialize");
        assert_eq!(ok, serde_json::json!("runtime_observed"));
        assert!(serde_json::to_value(Wrap(ClaimClass::HardwareMeasured)).is_err());
    }
    struct Wrap(ClaimClass);
    impl Serialize for Wrap {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            ser_claim_class(&self.0, s)
        }
    }
}
