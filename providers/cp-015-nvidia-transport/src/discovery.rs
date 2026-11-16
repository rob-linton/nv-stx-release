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

use std::time::{SystemTime, UNIX_EPOCH};

use nv_stx_nvidia::report::{ReportError, read_boot_id};
use nv_stx_nvidia::{
    AdmissionError, AdmissionPolicy, AdmittedArtifact, CapabilityReport, ContextConfig,
    NativeContext, NativeError, QualificationManifest, ReportContext, ReportSource, ServiceKind,
    ShimLibrary,
};
use nv_stx_types::id::NodeId;

/// The node mode activation runs in (SEAM-10 §3.2 step 4), re-exported so the service that activates CP-015 names it
/// without depending on nv-stx-nvidia itself.
pub use nv_stx_nvidia::NodeMode;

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
        /// When the report was made (Unix milliseconds; display only, 0 when the wall clock is before the epoch).
        reported_at_ms: u64,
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
                reported_at_ms,
            } => f
                .debug_struct("Observed")
                .field(
                    "report_json",
                    &format_args!("<{} bytes>", report_json.len()),
                )
                .field("provider_generation", provider_generation)
                .field("reported_at_ms", reported_at_ms)
                .finish(),
            Self::Unavailable { stage } => {
                f.debug_struct("Unavailable").field("stage", stage).finish()
            }
        }
    }
}

/// Discovery at provider activation (module docs): `None` is [`Discovery::Absent`] without touching any library or
/// device; a source is loaded, discovered and reported once, as `node_id` in `mode`.
#[must_use]
pub fn activate(source: Option<&ShimSource>, node_id: NodeId, mode: NodeMode) -> Discovery {
    let Some(src) = source else {
        return Discovery::Absent;
    };
    let lib = match ShimLibrary::load(&src.artifact, mode) {
        Ok(l) => l,
        Err(e) => return unavailable("load", native_kind(&e)),
    };
    let cfg = ContextConfig {
        development_mode: mode == NodeMode::Development,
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
        Ok(r) => observed_from(&r, ACTIVATION_GENERATION),
        Err(e) => unavailable("report", report_kind(&e)),
    }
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
        reported_at_ms: now_ms(),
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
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
            }],
            cuobject_client_limits: None,
            claim_class: ClaimClass::RuntimeObserved,
        }
    }

    /// No source: absent, without loading anything.
    #[test]
    fn s413_no_source_is_absent() {
        assert_eq!(
            activate(None, node(), NodeMode::Production),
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
        };
        assert_eq!(
            activate(Some(&src), node(), NodeMode::Production),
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
