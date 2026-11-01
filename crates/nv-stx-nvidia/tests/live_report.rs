//! Task 2a part ii live test (plan V3): the capability report built from the real CMake-built null-backend shim, not
//! a Rust mock. `#[ignore]`: needs NVSTX_SHIM_LIB (the built `libnvstx_nvidia_shim.so.1.0.0`); without it the test
//! is NO DATA. Results are SIMULATED. CT IDs: CT-FFI-12 (report shape: unexposed fields absent, claim class
//! runtime_observed, SIMULATED never Usable).
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::path::{Path, PathBuf};

use nv_stx_nvidia::report::{DevelopmentLabel, read_boot_id};
use nv_stx_nvidia::{
    AdmissionPolicy, AdmittedArtifact, CAPABILITY_REPORT_SCHEMA, CapabilityReport, ContextConfig,
    Effective, NativeContext, NodeMode, QualificationManifest, ReportContext, ReportSource,
    ServiceKind, ShimLibrary, SignatureState,
};
use nv_stx_types::id::NodeId;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[test]
#[ignore = "needs NVSTX_SHIM_LIB; run with the live tests of native/nvidia-shim/tools/qualify.sh"]
fn live_report_from_the_null_shim() {
    use std::os::unix::fs::PermissionsExt;
    let built =
        PathBuf::from(std::env::var("NVSTX_SHIM_LIB").expect("NVSTX_SHIM_LIB unset: NO DATA"));
    let bytes = std::fs::read(&built).expect("read shim");
    let pins_file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native/nvidia-shim/vendor-pins.toml");
    let pins = sha256(&std::fs::read(pins_file).expect("read vendor-pins.toml"));
    let dir = std::env::temp_dir().join(format!("nvstx-live-report-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let lib_path = dir.join("libnvstx_nvidia_shim.so.1");
    std::fs::write(&lib_path, &bytes).expect("install copy");
    std::fs::set_permissions(&lib_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let artifact = AdmittedArtifact {
        path: lib_path,
        sha256: sha256(&bytes),
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: pins,
    };
    let lib = ShimLibrary::load(&artifact, NodeMode::Development).expect("development load");
    let ctx = NativeContext::create(lib.clone(), ContextConfig::default()).expect("context");
    let devices = ctx.discover(&["nvstx_null0"]).expect("discover");
    assert_eq!(devices.len(), 1);
    // §3.12: unexposed fields are absent, not guessed.
    assert!(
        devices[0].fw_version.is_none()
            && devices[0].psid.is_none()
            && devices[0].part_number.is_none()
    );

    let node_id = NodeId::parse_text("nd_0123456789abcdefghjkmnpqrs").expect("test node id");
    let mut admit_all = AdmissionPolicy::new();
    for kind in 1..=8 {
        admit_all.admit(kind);
    }
    let make = |policy: &AdmissionPolicy| {
        CapabilityReport::build(
            ReportContext {
                node_id,
                boot_id: read_boot_id().expect("boot id"),
                source: ReportSource {
                    service: ServiceKind::Storage,
                    provider: "live-test".to_owned(),
                    provider_generation: 1,
                },
                observed_wall_clock_advisory: None,
            },
            lib.build_info(),
            &devices,
            &QualificationManifest::new(),
            policy,
            NodeMode::Development,
        )
        .expect("report")
    };
    let report = make(&admit_all);
    assert_eq!(report.schema, CAPABILITY_REPORT_SCHEMA);
    assert!(report.shim.null_backend);
    let engines = &report.devices[0].engines;
    assert_eq!(engines.len(), 8);
    // SIMULATED is never Usable: development carries the label. NOT_IMPLEMENTED stays so.
    for e in engines {
        assert_ne!(
            e.effective,
            Effective::Usable,
            "{} must not be Usable",
            e.kind
        );
    }
    let dma = engines.iter().find(|e| e.kind == "doca_dma").expect("dma");
    assert_eq!(
        dma.effective,
        Effective::UsableDevelopmentOnly {
            label: DevelopmentLabel::Simulated
        }
    );
    assert_eq!(dma.directions, vec!["read", "write"]);
    let gcm = engines
        .iter()
        .find(|e| e.kind == "doca_aes_gcm")
        .expect("aes-gcm");
    assert_eq!(gcm.effective, Effective::NotImplemented);
    // Paired: with nothing admitted the same simulated engine is Disabled, not usable even in development.
    let none_admitted = make(&AdmissionPolicy::new());
    let dma2 = none_admitted.devices[0]
        .engines
        .iter()
        .find(|e| e.kind == "doca_dma")
        .expect("dma");
    assert_eq!(dma2.effective, Effective::Disabled);

    let json = report.to_json().expect("json");
    assert!(json.contains("\"claim_class\": \"runtime_observed\""));
    assert!(
        !json.contains("fw_version"),
        "an unavailable field is absent from the JSON"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
