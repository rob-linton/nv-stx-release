//! CP-015 capability discovery at provider activation (S4.13 slice 1, WP-D3-13 task 1; SEAM-10 §3.12; the SEAM-17/19
//! owner's rulings R32 and R32a).
//!
//! - **Once.** [`activate`] runs at provider activation and its [`Discovery`] is held by the service; a later query is
//!   answered from what is held and never runs discovery again (R32a rule 1).
//! - **Source.** A [`ShimSource`] is everything discovery needs: the admitted shim artifact (SEAM-16 package
//!   verification produces `AdmittedArtifact`; SEAM-10 INV-FFI-21), the device allowlist (SEAM-10 INV-FFI-14), the
//!   qualification manifest and the admission policy. No source is [`Discovery::Absent`]: a definite "no report".
//! - **Report.** With a source: `ShimLibrary::load`, `NativeContext::create`, `discover` over the allowlist, then
//!   `CapabilityReport::build` with `ReportSource { storage, "cp-015", generation 1 }`, serialized as compact JSON.
//! - **Unknown is not absent.** A configured source that fails anywhere (load, context, discovery, the report, or a
//!   report over [`MAX_REPORT_JSON_BYTES`]) is [`Discovery::Unavailable`], with one `warn!` naming the stage and the
//!   error kind only: no path, address or report byte is logged.
//! - **Absent, never 0.** The report carries each engine's `observed` word (`absent`, `present`, ...) as SEAM-10 §3.12
//!   writes it; this module adds no number to it.
//! - **Admission** (S4.13 slice 2; rulings R-S413-2b of nv-stx6 and R34 of nv-stx3, 16 November 2026).
//!   [`admitted_artifact`] is the only constructor of the source's `AdmittedArtifact` on this path. Its one input is
//!   the agent's `nv-stx.admitted-native.v1` document (path, digest, signature and vendor-pins digest come from it and
//!   from nothing else, never a default path); it refuses an `unsigned_development` shim unless the node runs in
//!   development mode, a path outside `<native-deps>/nvidia-shim/<release_id>/lib/libnvstx_nvidia_shim.so.1` or reached
//!   through a symlink, a group- or world-writable library and a library whose bytes do not hash to the document's
//!   digest, all before any load. The loader re-hashes the descriptor it loads (`ShimLibrary::load`).
//! - **Ownership** (S4.13 task 5, WP-D3-13; SEAM-26 §3.8, SEAM-09 `RdmaDeviceReport.ownership`). The source carries the
//!   claims the agent's document lists ([`ShimSource::claims`]: SEAM-26 `ResourceOwnerRef`s of the functions nv-stx
//!   may `Use`). Discovery stays an observation over the allowlist and is unchanged; the report's device entry carries
//!   the claim whose selector is `fn/<that device's pci_bdf>` as its `ownership`, and none (discovered, not claimed)
//!   otherwise. Opening a device context goes through [`open_claimed`], which refuses `not_delegated` before any
//!   native call unless such a claim names the device's function.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nv_stx_config::admitted_native::{AdmittedNative, SHIM_LIBRARY, Signature, plain_absolute};
use nv_stx_nvidia::report::{ReportError, read_boot_id};
use nv_stx_nvidia::{
    AdmissionError, AdmissionPolicy, AdmittedArtifact, CapabilityReport, ContextConfig, Device,
    DeviceObservation, NativeContext, NativeError, QualificationManifest, ReportContext,
    ReportSource, ServiceKind, ShimLibrary,
};
use nv_stx_types::id::NodeId;
use nv_stx_types::platform::{PlatformResourceKind, ResourceOwnerRef};

/// The node mode activation runs in (SEAM-10 §3.2 step 4), re-exported so the service that activates CP-015 names it
/// without depending on nv-stx-nvidia itself.
pub use nv_stx_nvidia::NodeMode;
/// The admitted artifact's signature state, re-exported for the same reason (a storage test reads it).
pub use nv_stx_nvidia::SignatureState;
/// S0.9 task 5: the context's fail-stop policy and the dedicated exit status, re-exported for the same reason: the
/// service that hosts CP-015 chooses what a native fail-stop does to its process.
pub use nv_stx_nvidia::{FAIL_STOP_EXIT_STATUS, FailStopPolicy};

/// The device allowlist of an admitted shim source: the BF3's four ports, as `examples/capability-probe.rs` defaults.
// Interim (S4.13 slice 2): no configuration key names devices yet (SEAM-10 INV-FFI-14 needs an allowlist, and these
// are the only device names the dev card has); a device-allowlist key replaces it
pub const DEFAULT_DEVICES: [&str; 4] = ["mlx5_0", "mlx5_1", "mlx5_2", "mlx5_3"];

/// The largest shim library hashed, in bytes; a larger file is refused unread.
pub const MAX_LIBRARY_BYTES: u64 = 512 * 1024 * 1024;

/// Why [`admitted_artifact`] built nothing. Carries no path, address or file byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `unsigned_development` on a node not in development mode (R-S413-2b condition 2, 7; SEAM-10 INV-FFI-24).
    UnsignedInProduction,
    /// The document's path is not a plain absolute path.
    Path,
    /// The shim root or the library is missing.
    NotInstalled,
    /// The library is reached through a symlink, or is not `<shim root>/<release_id>/lib/libnvstx_nvidia_shim.so.1`.
    Escape,
    /// The library is not a regular file.
    NotRegular,
    /// The library is group- or world-writable: its bytes could change between hash and load.
    WritableFile,
    /// Larger than [`MAX_LIBRARY_BYTES`].
    TooLarge,
    /// The library could not be read.
    Io,
    /// The library's bytes do not hash to the document's `native_shim.sha256`.
    DigestMismatch,
    /// No claim names the device's function (`fn/<pci_bdf>`), or the device has no PCI address (SEAM-26 §3.8,
    /// `NVP_NOT_DELEGATED`).
    NotDelegated,
}

impl Refusal {
    /// The refusal's stable name, for a log field.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsignedInProduction => "unsigned_in_production",
            Self::Path => "path",
            Self::NotInstalled => "not_installed",
            Self::Escape => "escape",
            Self::NotRegular => "not_regular",
            Self::WritableFile => "writable_file",
            Self::TooLarge => "too_large",
            Self::Io => "io",
            Self::DigestMismatch => "digest_mismatch",
            Self::NotDelegated => "not_delegated",
        }
    }
}

/// The SEAM-10 `AdmittedArtifact` of the shim the agent's admitted-native document names, for a node in `mode`, with
/// `shim_root` the `nvidia-shim` directory of the native-dependency store (`/var/lib/nv-stx/releases/native-deps/
/// nvidia-shim` on a card). The only `AdmittedArtifact` constructor on the CP-015 activation path (module docs,
/// "Admission").
///
/// # Errors
/// [`Refusal`]: the first check that fails, in this order: signature for the mode, path, containment, the open
/// file's type and mode, size, digest.
pub fn admitted_artifact(
    doc: &AdmittedNative,
    mode: NodeMode,
    shim_root: &Path,
) -> Result<AdmittedArtifact, Refusal> {
    // Rule (SEAM-16 PackageVerifier, interim): admitted_artifacts stand-in (CP-015 static; extension-host activation later)
    let signature = match (doc.native_shim.signature, mode) {
        (Signature::Signed, _) => SignatureState::Signed,
        // R-S413-2b condition 2: an unsigned shim only on a node in development mode
        (Signature::UnsignedDevelopment, NodeMode::Development) => {
            SignatureState::UnsignedDevelopment
        }
        (Signature::UnsignedDevelopment, NodeMode::Production) => {
            return Err(Refusal::UnsignedInProduction);
        }
    };
    let path = library_path(&doc.native_shim.path, shim_root)?;
    let mut file = std::fs::File::open(&path).map_err(|_| Refusal::NotInstalled)?;
    let meta = file.metadata().map_err(|_| Refusal::Io)?; // fstat of the open descriptor
    // the descriptor is the file the path names now, never a symlink swapped in after the canonical check
    let named = std::fs::symlink_metadata(&path).map_err(|_| Refusal::NotInstalled)?;
    if !named.file_type().is_file() || (named.dev(), named.ino()) != (meta.dev(), meta.ino()) {
        return Err(Refusal::Escape);
    }
    if !meta.is_file() {
        return Err(Refusal::NotRegular);
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(Refusal::WritableFile);
    }
    if meta.len() > MAX_LIBRARY_BYTES {
        return Err(Refusal::TooLarge);
    }
    // R34 (3): the bytes are re-hashed before anything is loaded
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; 1 << 16];
    let mut seen: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|_| Refusal::Io)?;
        if n == 0 {
            break;
        }
        seen = seen.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if seen > MAX_LIBRARY_BYTES {
            return Err(Refusal::TooLarge);
        }
        ctx.update(buf.get(..n).ok_or(Refusal::Io)?);
    }
    if ctx.finish().as_ref() != doc.native_shim.sha256.0 {
        return Err(Refusal::DigestMismatch);
    }
    Ok(AdmittedArtifact {
        path,
        sha256: doc.native_shim.sha256.0,
        signature,
        vendor_pins_digest: doc.native_shim.vendor_pins_digest.0,
    })
}

/// The document's library path, checked against `shim_root` on the file system (R-S413-2b condition 3): a plain
/// absolute path that is its own canonical form (no symlink anywhere in it) and is exactly
/// `<canonical shim_root>/<release_id>/lib/libnvstx_nvidia_shim.so.1`.
fn library_path(text: &str, shim_root: &Path) -> Result<PathBuf, Refusal> {
    if !plain_absolute(text) {
        return Err(Refusal::Path);
    }
    let named = Path::new(text);
    let root = shim_root
        .canonicalize()
        .map_err(|_| Refusal::NotInstalled)?;
    let path = named.canonicalize().map_err(|_| Refusal::NotInstalled)?;
    if path != named {
        return Err(Refusal::Escape);
    }
    let rel = path.strip_prefix(&root).map_err(|_| Refusal::Escape)?;
    let release = rel.components().next().ok_or(Refusal::Escape)?;
    let release = Path::new(release.as_os_str());
    let hidden = release
        .to_str()
        .is_none_or(|r| r.starts_with('.') || r.is_empty());
    if hidden || rel != release.join(SHIM_LIBRARY) {
        return Err(Refusal::Escape);
    }
    Ok(path)
}

/// The discovery source of an admitted shim: the [`DEFAULT_DEVICES`] allowlist, no qualification rows and every
/// engine kind 1-8 admitted (as `examples/capability-probe.rs` runs).
// Interim (S4.13 slice 2): the qualification manifest and the engine admission policy have no configured source yet,
// so the report shows every engine's observed state with its effective state unqualified (SEAM-10 §3.12), never
// usable on a claim this node did not qualify
#[must_use]
pub fn shim_source(artifact: AdmittedArtifact) -> ShimSource {
    let mut policy = AdmissionPolicy::new();
    for kind in 1..=8 {
        policy.admit(kind);
    }
    ShimSource {
        artifact,
        devices: DEFAULT_DEVICES.iter().map(|d| (*d).to_owned()).collect(),
        manifest: QualificationManifest::new(),
        policy,
        claims: Vec::new(),
    }
}

/// The provider name the report's `source.provider` carries.
pub const PROVIDER: &str = "cp-015";

/// The provider generation of the activation's report: the first activation of this process is generation 1 (0 is the
/// SCC's explicit absent answer, never a report's).
pub const ACTIVATION_GENERATION: u64 = 1;

/// Largest report JSON, in bytes: the SCC `CapabilityReport.report_json` bound (SEAM-17 §3.21.1, S4.13 slice 1). A
/// larger report is never held, so it can never be answered.
pub const MAX_REPORT_JSON_BYTES: usize = 61_440;

/// What discovery needs (module docs "Source").
#[derive(Clone, Debug)]
pub struct ShimSource {
    /// The admitted shim artifact (SEAM-16 package verification; SEAM-10 §3.14).
    pub artifact: AdmittedArtifact,
    /// The configured device allowlist; discovery looks at nothing else (SEAM-10 INV-FFI-14).
    pub devices: Vec<String>,
    /// Qualification rows by (vendor-pins profile, engine kind).
    pub manifest: QualificationManifest,
    /// The engines the node admits.
    pub policy: AdmissionPolicy,
    /// The SEAM-26 claims on this node's functions that nv-stx may `Use` (module docs, "Ownership"); none by default.
    pub claims: Vec<ResourceOwnerRef>,
}

/// The held result of activation.
#[derive(Clone, PartialEq, Eq)]
pub enum Discovery {
    /// No discovery source (or no CP-015): the definite "no report" answer.
    Absent,
    /// The report, as compact JSON within [`MAX_REPORT_JSON_BYTES`].
    Observed {
        /// The SEAM-10 §3.12 report.
        report_json: Vec<u8>,
        /// The activation generation the report belongs to (not 0).
        provider_generation: u64,
    },
    /// A configured source failed: unknown, never answered as absent.
    Unavailable {
        /// The stage that failed (`load`, `context`, `discover`, `report`, `serialize`, `oversize`).
        stage: &'static str,
    },
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Observed {
                report_json,
                provider_generation,
            } => f
                .debug_struct("Observed")
                .field(
                    "report_json",
                    &format_args!("<{} bytes>", report_json.len()),
                )
                .field("provider_generation", provider_generation)
                .finish(),
            Self::Unavailable { stage } => {
                f.debug_struct("Unavailable").field("stage", stage).finish()
            }
        }
    }
}

/// Discovery at provider activation (module docs): `None` is [`Discovery::Absent`] without touching any library or
/// device; a source is loaded, discovered and reported once, as `node_id` in `mode`. The context is created with
/// `on_fail_stop`, the hosting service's choice (S0.9 task 5: storage passes
/// `FailStopPolicy::ExitProcess(FAIL_STOP_EXIT_STATUS)`).
#[must_use]
pub fn activate(
    source: Option<&ShimSource>,
    node_id: NodeId,
    mode: NodeMode,
    on_fail_stop: FailStopPolicy,
) -> Discovery {
    let Some(src) = source else {
        return Discovery::Absent;
    };
    let lib = match ShimLibrary::load(&src.artifact, mode) {
        Ok(l) => l,
        Err(e) => return unavailable("load", native_kind(&e)),
    };
    let cfg = ContextConfig {
        development_mode: mode == NodeMode::Development,
        // SEAM-10 INV-FFI-08: a product fail-stop ends the process for a supervised restart (SEAM-19), never a latch
        // that waits for an operator; such a context takes no data-path work until a quarantine budget exists.
        on_fail_stop,
        ..ContextConfig::default()
    };
    let ctx = match NativeContext::create(lib.clone(), cfg) {
        Ok(c) => c,
        Err(e) => return unavailable("context", native_kind(&e)),
    };
    let allow: Vec<&str> = src.devices.iter().map(String::as_str).collect();
    let devices = match ctx.discover(&allow) {
        Ok(d) => d,
        Err(e) => return unavailable("discover", native_kind(&e)),
    };
    let boot_id = match read_boot_id() {
        Ok(b) => b,
        Err(e) => return unavailable("report", report_kind(&e)),
    };
    let report = CapabilityReport::build(
        ReportContext {
            node_id,
            boot_id,
            source: ReportSource {
                service: ServiceKind::Storage,
                provider: PROVIDER.to_owned(),
                provider_generation: ACTIVATION_GENERATION,
            },
            observed_wall_clock_advisory: None,
        },
        lib.build_info(),
        &devices,
        &src.manifest,
        &src.policy,
        mode,
    );
    match report {
        Ok(mut r) => {
            attach_ownership(&mut r, &src.claims);
            observed_from(&r, ACTIVATION_GENERATION)
        }
        Err(e) => unavailable("report", report_kind(&e)),
    }
}

/// The claim in `claims` on the function at `pci_bdf`: a `NetworkFunction` reference whose selector is exactly
/// `fn/<pci_bdf>`. An empty (unknown) address matches nothing.
#[must_use]
pub fn claim_for<'a>(
    pci_bdf: &str,
    claims: &'a [ResourceOwnerRef],
) -> Option<&'a ResourceOwnerRef> {
    if pci_bdf.is_empty() {
        return None;
    }
    claims.iter().find(|c| {
        c.kind == PlatformResourceKind::NetworkFunction
            && c.resource
                .selector
                .as_str()
                .strip_prefix("fn/")
                .is_some_and(|b| b == pci_bdf)
    })
}

/// Sets each device entry's `ownership` (SEAM-09 `RdmaDeviceReport.ownership`) to the claim on its function, or none:
/// discovered, not claimed (module docs, "Ownership").
pub fn attach_ownership(report: &mut CapabilityReport, claims: &[ResourceOwnerRef]) {
    for d in &mut report.devices {
        d.ownership = d
            .pci_bdf
            .as_deref()
            .and_then(|b| claim_for(b, claims))
            .cloned();
    }
}

/// Why [`open_claimed`] opened nothing.
#[derive(Debug)]
pub enum OpenError {
    /// Refused before any native call ([`Refusal::NotDelegated`]).
    Refused(Refusal),
    /// The shim's `dev_open` failed.
    Native(NativeError),
}

/// The SEAM-26 device-context-open check (§3.8: `Use` on the `NetworkFunction`): the claim in `claims` on the
/// function at `pci_bdf` (the device's observed PCI address), which the caller keeps as the open's ownership
/// reference.
///
/// # Errors
/// [`Refusal::NotDelegated`] with no such claim, or no address.
pub fn device_claim<'a>(
    pci_bdf: &str,
    claims: &'a [ResourceOwnerRef],
) -> Result<&'a ResourceOwnerRef, Refusal> {
    claim_for(pci_bdf, claims).ok_or(Refusal::NotDelegated)
}

/// Opens `device`'s context on `ctx` only on a claim that names its function ([`device_claim`]): the refusal comes
/// before any native call. The device and the claim it was opened under.
///
/// # Errors
/// [`OpenError::Refused`] without a claim; [`OpenError::Native`] when the shim refuses the open.
pub fn open_claimed(
    ctx: &NativeContext,
    device: &DeviceObservation,
    claims: &[ResourceOwnerRef],
) -> Result<(std::sync::Arc<Device>, ResourceOwnerRef), OpenError> {
    // SEAM-26 INV-NVP-02: CP-015's device-context open presents the function's Use claim before the native open
    let claim = device_claim(&device.pci_bdf, claims).map_err(|r| {
        tracing::warn!(
            provider = PROVIDER,
            reason = r.as_str(),
            "CP-015 device context not opened: no ownership claim names the device's PCI function"
        );
        OpenError::Refused(r)
    })?;
    let dev = ctx.open_device(&device.name).map_err(OpenError::Native)?;
    Ok((dev, claim.clone()))
}

/// The held form of `report` at `provider_generation`: its compact JSON (never the pretty form), or
/// [`Discovery::Unavailable`] when it does not serialize or exceeds [`MAX_REPORT_JSON_BYTES`]. A generation of 0 is
/// the SCC's absent answer and is never a report's: it is unavailable too.
#[must_use]
pub fn observed_from(report: &CapabilityReport, provider_generation: u64) -> Discovery {
    if provider_generation == 0 {
        return unavailable("report", "generation_zero");
    }
    let json = match serde_json::to_vec(report) {
        Ok(j) => j,
        Err(_) => return unavailable("serialize", "serde_json"),
    };
    if json.len() > MAX_REPORT_JSON_BYTES {
        return unavailable("oversize", "report_too_large");
    }
    Discovery::Observed {
        report_json: json,
        provider_generation,
    }
}

fn unavailable(stage: &'static str, kind: &'static str) -> Discovery {
    tracing::warn!(
        provider = PROVIDER,
        stage,
        error_kind = kind,
        "CP-015 capability discovery failed at activation; the node's accelerator report is unavailable (not absent)"
    );
    Discovery::Unavailable { stage }
}

/// A [`NativeError`]'s kind, without its text (an OS error string may name a path).
fn native_kind(e: &NativeError) -> &'static str {
    match e {
        NativeError::Admission(a) => match a {
            AdmissionError::WritableFile => "admission_writable_file",
            AdmissionError::DigestMismatch => "admission_digest_mismatch",
            AdmissionError::AbiMismatch { .. } => "admission_abi_mismatch",
            AdmissionError::UnknownBuildFlags(_) => "admission_unknown_build_flags",
            AdmissionError::VendorPinsMismatch => "admission_vendor_pins_mismatch",
            AdmissionError::TestBuildInProduction(_) => "admission_test_build_in_production",
            AdmissionError::UnsignedInProduction => "admission_unsigned_in_production",
        },
        NativeError::Load(_) => "load",
        NativeError::Call { .. } => "call",
        NativeError::Io(_) => "io",
        NativeError::InvalidName => "invalid_name",
        NativeError::OutOfBounds => "out_of_bounds",
        NativeError::Busy => "busy",
        NativeError::InvalidOp(_) => "invalid_op",
        NativeError::LimitExceeded(_) => "limit_exceeded",
        NativeError::ProtocolViolation(_) => "protocol_violation",
        NativeError::FailStopped => "fail_stopped",
        NativeError::DataPathUnbudgeted => "data_path_unbudgeted",
    }
}

fn report_kind(e: &ReportError) -> &'static str {
    match e {
        ReportError::Clock(_) => "clock",
        ReportError::BootId(_) => "boot_id",
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use nv_stx_nvidia::report::{
        DeviceCaps, EngineCaps, EngineLimits, PolicyState, Qualification, ShimReport, effective,
    };
    use nv_stx_nvidia::{CAPABILITY_REPORT_SCHEMA, ShimBuildInfo, Support};
    use nv_stx_types::ClaimClass;

    fn node() -> NodeId {
        NodeId::from_bytes([7; 16]).unwrap()
    }

    /// A synthetic shim build (the null backend's flag): no library is loaded.
    fn shim() -> ShimBuildInfo {
        ShimBuildInfo {
            abi_major: 1,
            abi_minor: 0,
            build_flags: nv_stx_nvidia::build_flags::NULL_BACKEND,
            tree_digest: [0xab; 32],
            vendor_pins_digest: [0xcd; 32],
            seam_version: "1.0".to_owned(),
            vendor_profile: "dev-bf3-b3220-doca-3_5_0098".to_owned(),
            compiler: "test".to_owned(),
        }
    }

    fn engine(kind: &str, code: u32, observed: Support) -> EngineCaps {
        let qualification = Qualification::Unqualified {
            reason: "no qualification row".to_owned(),
        };
        EngineCaps {
            kind: kind.to_owned(),
            kind_code: code,
            observed,
            effective: effective(
                observed,
                &qualification,
                PolicyState::Admitted,
                NodeMode::Production,
            ),
            qualification,
            policy: PolicyState::Admitted,
            limits: EngineLimits {
                max_task_bytes: 0,
                max_sge: 0,
                max_outstanding: 0,
                max_ec_k: 0,
                max_ec_m: 0,
                min_alignment: 0,
                block_size_multiple: 0,
                max_token_len: 0,
                max_aad_len: 0,
                limit_source: 0,
            },
            directions: Vec::new(),
            algorithms: Vec::new(),
            plaintext_exposure: "none".to_owned(),
            vendor_lib_version: None,
        }
    }

    /// A report as `CapabilityReport::build` lays it, from a synthetic shim and one device with an absent and a
    /// simulated engine.
    fn synthetic(node_id: NodeId) -> CapabilityReport {
        CapabilityReport {
            schema: CAPABILITY_REPORT_SCHEMA,
            node_id,
            boot_id: [0x11; 16],
            observed_monotonic_ns: 42,
            observed_wall_clock_advisory: None,
            shim: ShimReport::from(&shim()),
            source: ReportSource {
                service: ServiceKind::Storage,
                provider: PROVIDER.to_owned(),
                provider_generation: ACTIVATION_GENERATION,
            },
            vendor_pins_profile: shim().vendor_profile,
            devices: vec![DeviceCaps {
                name: "mlx5_0".to_owned(),
                pci_bdf: None,
                fw_version: None,
                psid: None,
                part_number: None,
                link_layer: "eth",
                engines: vec![
                    engine("doca_dma", 4, Support::Absent),
                    engine("doca_ec", 1, Support::Simulated),
                ],
                ownership: None,
            }],
            cuobject_client_limits: None,
            claim_class: ClaimClass::RuntimeObserved,
        }
    }

    /// No source: absent, without loading anything.
    #[test]
    fn s413_no_source_is_absent() {
        assert_eq!(
            activate(
                None,
                node(),
                NodeMode::Production,
                FailStopPolicy::default()
            ),
            Discovery::Absent
        );
    }

    /// A configured source that cannot load is unavailable, never absent (unknown is not absent).
    #[test]
    fn s413_a_failing_source_is_unavailable_not_absent() {
        let src = ShimSource {
            artifact: AdmittedArtifact {
                path: "/nonexistent/libnvstx_nvidia_shim.so.1".into(),
                sha256: [1; 32],
                signature: nv_stx_nvidia::SignatureState::Signed,
                vendor_pins_digest: [2; 32],
            },
            devices: vec!["mlx5_0".to_owned()],
            manifest: QualificationManifest::new(),
            policy: AdmissionPolicy::new(),
            claims: Vec::new(),
        };
        assert_eq!(
            activate(
                Some(&src),
                node(),
                NodeMode::Production,
                FailStopPolicy::default()
            ),
            Discovery::Unavailable { stage: "load" }
        );
    }

    /// A synthetic report is held as compact JSON at its generation; its top level is exactly the SEAM-10 schema's
    /// required members, and an engine whose support is absent is the word "absent", never 0.
    #[test]
    fn s413_a_report_is_held_compact_and_absent_is_a_word() {
        let Discovery::Observed {
            report_json,
            provider_generation,
            ..
        } = observed_from(&synthetic(node()), ACTIVATION_GENERATION)
        else {
            panic!("observed")
        };
        assert_eq!(provider_generation, 1);
        assert!(!report_json.contains(&b'\n'), "compact, never pretty");
        let v: serde_json::Value = serde_json::from_slice(&report_json).unwrap();
        // the schema's own required list, read from the schema file (an independent oracle)
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/ffi/capability-report.v1.schema.json"
        ))
        .unwrap();
        let mut want: Vec<&str> = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let mut got: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        want.sort_unstable();
        got.sort_unstable();
        assert_eq!(got, want);
        assert_eq!(v["node_id"], node().to_text());
        assert_eq!(v["claim_class"], "runtime_observed");
        assert_eq!(v["source"]["provider"], "cp-015");
        assert_eq!(v["source"]["provider_generation"], 1);
        let dma = &v["devices"][0]["engines"][0];
        assert_eq!(dma["kind"], "doca_dma");
        assert_eq!(dma["observed"], "absent");
        assert_eq!(dma["effective"]["state"], "unsupported");
        assert!(!dma["observed"].is_number());
        // the simulated engine in production is reported simulated, never usable
        assert_eq!(
            v["devices"][0]["engines"][1]["effective"]["state"],
            "simulated"
        );
    }

    /// The held report passes the agent's own strict check (`nv_stx_mgmt_api::scc::check_report_json`) for this node
    /// and is refused for another; the held bound is the SCC's.
    #[test]
    fn s413_the_held_report_passes_the_agents_check() {
        use nv_stx_mgmt_api::scc::{self, ReportJsonRefusal};
        let Discovery::Observed { report_json, .. } =
            observed_from(&synthetic(node()), ACTIVATION_GENERATION)
        else {
            panic!("observed")
        };
        let map = scc::check_report_json(&report_json, &node().to_text()).unwrap();
        assert_eq!(map.len(), scc::REPORT_MEMBERS.len());
        let other = NodeId::from_bytes([8; 16]).unwrap().to_text();
        assert_eq!(
            scc::check_report_json(&report_json, &other),
            Err(ReportJsonRefusal::NodeMismatch)
        );
        assert_eq!(MAX_REPORT_JSON_BYTES, scc::MAX_REPORT_JSON_BYTES);
        assert!(scc::CapabilityReport::observed(report_json, ACTIVATION_GENERATION, 0).is_ok());
    }

    fn claim(selector: &str, kind: PlatformResourceKind) -> ResourceOwnerRef {
        use nv_stx_types::platform::{DelegationId, OwnerId, ResourceId, Selector};
        ResourceOwnerRef {
            kind,
            resource: ResourceId {
                node: node(),
                selector: Selector::parse(selector).unwrap(),
            },
            owner: OwnerId::PLATFORM_OS,
            generation: 1,
            delegation: Some((DelegationId(2), 1)),
        }
    }

    /// S4.13 task 5 (SEAM-09 `RdmaDeviceReport.ownership`): the device whose function is claimed carries the claim
    /// in the held report, in its compact form; a device of an unclaimed function and a device without a PCI address
    /// carry none (discovered, not claimed), and the report still passes the agent's check.
    #[test]
    fn s413_the_report_carries_the_claim_of_a_claimed_function_only() {
        let mut r = synthetic(node());
        let mut second = r.devices[0].clone();
        second.name = "mlx5_1".to_owned();
        second.pci_bdf = Some("0000:03:00.1".to_owned());
        let third = r.devices[0].clone(); // no address
        r.devices[0].pci_bdf = Some("0000:03:00.0".to_owned());
        r.devices.push(second);
        r.devices.push(third);
        let claims = [
            claim("fn/0000:03:00.0", PlatformResourceKind::NetworkFunction),
            // a queue budget is no device claim
            claim(
                "q/fn/0000:03:00.1/rdma",
                PlatformResourceKind::QueueAllocation,
            ),
        ];
        attach_ownership(&mut r, &claims);
        assert_eq!(r.devices[0].ownership.as_ref(), Some(&claims[0]));
        assert_eq!(r.devices[1].ownership, None);
        assert_eq!(r.devices[2].ownership, None);
        let Discovery::Observed { report_json, .. } = observed_from(&r, ACTIVATION_GENERATION)
        else {
            panic!("observed")
        };
        let v: serde_json::Value = serde_json::from_slice(&report_json).unwrap();
        assert_eq!(
            v["devices"][0]["ownership"],
            serde_json::json!({"kind_code": 32, "selector": "fn/0000:03:00.0", "owner": 3, "generation": 1,
                               "delegation": [2, 1]})
        );
        assert!(
            v["devices"][1].get("ownership").is_none(),
            "discovered, not claimed"
        );
        assert!(v["devices"][2].get("ownership").is_none());
        assert!(nv_stx_mgmt_api::scc::check_report_json(&report_json, &node().to_text()).is_ok());
        // no claims: the report is the one of before, member for member
        let plain = synthetic(node());
        let mut attached = plain.clone();
        attach_ownership(&mut attached, &[]);
        assert_eq!(
            serde_json::to_vec(&attached).unwrap(),
            serde_json::to_vec(&plain).unwrap()
        );
    }

    /// DENY (S4.13 task 5, SEAM-26 §3.8): the device-context-open check refuses `not_delegated` for a function with no
    /// claim, a claim on another function, a queue-budget claim, a device without a PCI address and an address that
    /// only shares a prefix; this is what `open_claimed` runs before any native call.
    #[test]
    fn s413_deny_a_device_open_without_a_claim_on_its_function() {
        let claims = [
            claim("fn/0000:03:00.0", PlatformResourceKind::NetworkFunction),
            claim(
                "q/fn/0000:03:00.1/rdma",
                PlatformResourceKind::QueueAllocation,
            ),
        ];
        for bdf in [
            "0000:03:00.1",
            "0000:04:00.0",
            "",
            "0000:03:00",
            "0000:03:00.00",
        ] {
            assert_eq!(
                device_claim(bdf, &claims),
                Err(Refusal::NotDelegated),
                "{bdf:?}"
            );
        }
        assert_eq!(
            device_claim("0000:03:00.0", &[]),
            Err(Refusal::NotDelegated)
        );
        assert_eq!(Refusal::NotDelegated.as_str(), "not_delegated");
    }

    /// ALLOW (S4.13 task 5): the function the agent's document claims passes the check with that claim.
    #[test]
    fn s413_allow_a_device_open_on_a_claimed_function() {
        let claims = [
            claim("fn/0000:03:00.1", PlatformResourceKind::NetworkFunction),
            claim("fn/0000:03:00.0", PlatformResourceKind::NetworkFunction),
        ];
        assert_eq!(device_claim("0000:03:00.0", &claims), Ok(&claims[1]));
        assert_eq!(shim_source_claims_default(), 0);
    }

    /// `shim_source` keeps its callers: a source without claims.
    fn shim_source_claims_default() -> usize {
        shim_source(AdmittedArtifact {
            path: "/nonexistent/libnvstx_nvidia_shim.so.1".into(),
            sha256: [1; 32],
            signature: nv_stx_nvidia::SignatureState::Signed,
            vendor_pins_digest: [2; 32],
        })
        .claims
        .len()
    }

    /// Generation 0 is the absent answer's, never a report's; an oversize report is never held.
    #[test]
    fn s413_bounds_of_the_held_report() {
        assert_eq!(
            observed_from(&synthetic(node()), 0),
            Discovery::Unavailable { stage: "report" }
        );
        let mut big = synthetic(node());
        let one = big.devices[0].clone();
        big.devices = vec![one; 400];
        assert_eq!(
            observed_from(&big, 1),
            Discovery::Unavailable { stage: "oversize" }
        );
    }
}
