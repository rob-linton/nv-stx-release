//! Capability probe (WP-M0-09 task 2a part ii, plan R6; SEAM-10 §3.12, §9 M0): test tooling, not a product binary.
//!
//! Loads a shim through the normal admission path (development mode, unsigned development artifact), discovers the
//! allowlisted devices and prints the `nv-stx.ffi.capability-report/1` JSON on stdout.
//!
//! Usage: capability-probe SHIM.so VENDOR_PINS.toml NODE_ID [DEVICE ...]
//!   NODE_ID  the node's canonical id text (`nd_...`); never invented here.
//!   DEVICE   allowlisted device names (default: mlx5_0 mlx5_1 mlx5_2 mlx5_3).
//! The qualification manifest is empty (nothing is qualified until WP-M0-09 records it) and every engine kind is
//! admitted, so the report shows each engine's observed and effective state. Labels: null backend SIMULATED; on
//! fsp01 "BF3 development"; always a runtime observation.

use std::error::Error;

use nv_stx_nvidia::report::read_boot_id;
use nv_stx_nvidia::{
    AdmissionPolicy, AdmittedArtifact, CapabilityReport, ContextConfig, NativeContext, NodeMode,
    QualificationManifest, ReportContext, ReportSource, ServiceKind, ShimLibrary, SignatureState,
};
use nv_stx_types::id::NodeId;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        return Err("usage: capability-probe SHIM.so VENDOR_PINS.toml NODE_ID [DEVICE ...]".into());
    }
    let shim = std::path::PathBuf::from(&args[1]);
    let artifact = AdmittedArtifact {
        sha256: sha256(&std::fs::read(&shim)?),
        path: shim,
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: sha256(&std::fs::read(&args[2])?),
    };
    let node_id = NodeId::parse_text(&args[3]).map_err(|e| format!("NODE_ID: {e:?}"))?;
    let default = ["mlx5_0", "mlx5_1", "mlx5_2", "mlx5_3"];
    let allow: Vec<&str> = if args.len() > 4 {
        args[4..].iter().map(String::as_str).collect()
    } else {
        default.to_vec()
    };

    let mode = NodeMode::Development;
    // NativeError implements Debug only: carried as text.
    let lib = ShimLibrary::load(&artifact, mode).map_err(|e| format!("load: {e:?}"))?;
    let ctx = NativeContext::create(lib.clone(), ContextConfig::default())
        .map_err(|e| format!("ctx_create: {e:?}"))?;
    let devices = ctx
        .discover(&allow)
        .map_err(|e| format!("discover: {e:?}"))?;
    let mut policy = AdmissionPolicy::new();
    for kind in 1..=8 {
        policy.admit(kind);
    }
    let report = CapabilityReport::build(
        ReportContext {
            node_id,
            boot_id: read_boot_id()?,
            source: ReportSource {
                service: ServiceKind::Storage,
                provider: "capability-probe".to_owned(),
                provider_generation: 0,
            },
            observed_wall_clock_advisory: None,
        },
        lib.build_info(),
        &devices,
        &QualificationManifest::new(),
        &policy,
        mode,
    )?;
    // The report is the program's output (stdout), not a log line.
    use std::io::Write as _;
    writeln!(std::io::stdout().lock(), "{}", report.to_json()?)?;
    Ok(())
}
