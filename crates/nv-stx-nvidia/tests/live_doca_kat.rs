//! `doca-kat` (WP-M0-09 task 2): its vector parsers and delegation gate (always run), and the null-backend positive
//! control of the whole KAT (`#[ignore]`: needs NVSTX_SHIM_LIB, the built `libnvstx_nvidia_shim.so.1.0.0`; run by
//! `native/nvidia-shim/tools/qualify.sh` with the other live tests). The example's own source is compiled in, so the
//! card run and this control execute the same code.

#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

#[path = "../examples/doca-kat/kat.rs"]
mod kat;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_nvidia::{
    AdmittedArtifact, ContextConfig, NativeContext, NodeMode, ShimLibrary, SignatureState,
};

fn fixture(rel: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .expect("fixture")
}

fn ec_text() -> String {
    fixture("schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt")
}

fn lz4_text() -> String {
    fixture("schemas/records/fixtures/ext/cp-010/lz4-records.v1.txt")
}

fn delegation(device: &str) -> kat::Delegation {
    kat::Delegation {
        schema: kat::DELEGATION_SCHEMA.to_owned(),
        device: device.to_owned(),
        resource: "fn/0000:03:00.1".to_owned(),
        record: "R5".to_owned(),
        approved_by: "operator (test)".to_owned(),
    }
}

/// SEAM-26 INV-NVP-02 / F44. ALLOW: the delegated device. DENY: another device, an unapproved or record-less
/// delegation, a non-function resource and a wrong schema; nothing is opened in each.
#[test]
fn doca_kat_delegation_gate() {
    assert_eq!(delegation("mlx5_1").admits("mlx5_1"), Ok(()));
    assert!(delegation("mlx5_1").admits("mlx5_2").is_err());
    let mut d = delegation("mlx5_1");
    d.approved_by = " ".to_owned();
    assert!(d.admits("mlx5_1").is_err());
    let mut d = delegation("mlx5_1");
    d.record.clear();
    assert!(d.admits("mlx5_1").is_err());
    let mut d = delegation("mlx5_1");
    d.resource = "blk/nvme1n1".to_owned();
    assert!(d.admits("mlx5_1").is_err());
    let mut d = delegation("mlx5_1");
    d.schema = "nv-stx.m0.probe-delegation.v1".to_owned();
    assert!(d.admits("mlx5_1").is_err());
}

/// The shim's matrix id 1 equals CP-012's independent Cauchy coefficients for every cauchy case, and the cases that
/// are not that matrix (the non-MDS example, the QR annex) are skipped, never run against id 1.
#[test]
fn doca_kat_ec_cases_are_the_shims_matrix_1() {
    let (use_, skip) = kat::ec_cases(&ec_text()).expect("parse");
    let names: Vec<&str> = use_.iter().map(|c| c.name.as_str()).collect();
    for want in [
        "cauchy-4+2",
        "cauchy-2+1",
        "cauchy-8+3",
        "cauchy-1+1",
        "page-4+2",
    ] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }
    assert!(
        use_.iter()
            .all(|c| c.coefficients == kat::shim_matrix_1(c.k, c.m))
    );
    assert!(
        skip.iter().any(|(n, _)| n.starts_with("non-mds")),
        "{skip:?}"
    );
    assert!(skip.iter().any(|(n, _)| n.starts_with("qr-")), "{skip:?}");
    // a known value: P[0][0] for k=2 is 1/(2 XOR 0) = 1/2 = 0x8E in GF(2^8)/0x11D
    assert_eq!(kat::shim_matrix_1(2, 1), vec![vec![0x8e, 0xf4]]);
}

/// Every CP-010 vector parses to its plaintext, and each frame reference gets exactly one truncated negative.
#[test]
fn doca_kat_lz4_vectors_and_negatives() {
    let v = kat::lz4_vectors(&lz4_text()).expect("parse");
    for form in ["block", "frame-plain", "frame-checked"] {
        assert!(v.iter().any(|x| x.form == form && !x.negative), "{form}");
    }
    let refs = v
        .iter()
        .filter(|x| x.form.starts_with("frame") && x.name.ends_with("/reference"))
        .count();
    let negs: Vec<_> = v.iter().filter(|x| x.negative).collect();
    assert_eq!(negs.len(), refs);
    for n in negs {
        let full = v
            .iter()
            .find(|x| x.name == n.name.replace("truncated-end-mark", "reference"))
            .expect("its reference");
        assert!(n.blob.len() < full.blob.len() && full.blob.starts_with(&n.blob));
    }
    assert!(v.iter().all(|x| !x.plaintext.is_empty()));
}

fn load_null() -> NativeContext {
    use std::os::unix::fs::PermissionsExt;
    let built =
        PathBuf::from(std::env::var("NVSTX_SHIM_LIB").expect("NVSTX_SHIM_LIB unset: NO DATA"));
    let bytes = std::fs::read(&built).expect("read shim");
    let pins = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native/nvidia-shim/vendor-pins.toml"),
    )
    .expect("vendor-pins.toml");
    let dir = std::env::temp_dir().join(format!("nvstx-kat-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let p = dir.join("libnvstx_nvidia_shim.so.1");
    std::fs::write(&p, &bytes).expect("install copy");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let sha = |b: &[u8]| {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
        let mut o = [0u8; 32];
        o.copy_from_slice(d.as_ref());
        o
    };
    let a = AdmittedArtifact {
        sha256: sha(&bytes),
        path: p,
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: sha(&pins),
    };
    let lib = ShimLibrary::load(&a, NodeMode::Development).expect("development load");
    NativeContext::create(
        lib,
        ContextConfig {
            development_mode: true,
            ..ContextConfig::default()
        },
    )
    .expect("context")
}

/// The positive control (SIMULATED, null backend): every EC case encodes to CP-012's parity and recovers its erased
/// data; every block vector decodes to its plaintext; no truncated negative decodes to the plaintext; nothing is
/// quarantined. If this passes and the card run does not, the difference is the device, not the harness.
#[test]
#[ignore = "needs NVSTX_SHIM_LIB; run by native/nvidia-shim/tools/qualify.sh"]
fn doca_kat_null_backend_positive_control() {
    let c = load_null();
    let g = kat::ec_granularity(&c, "nvstx_null0").expect("discover");
    let dev: Arc<_> = c.open_device("nvstx_null0").expect("device");
    let (cases, _) = kat::ec_cases(&ec_text()).expect("parse");
    let ec = kat::run_ec(&dev, &cases, g, 1000).expect("run ec");
    assert_eq!(ec.len(), 2 * cases.len());
    assert!(ec.iter().all(|o| o.accepted && o.matches), "{ec:?}");
    let v = kat::lz4_vectors(&lz4_text()).expect("parse");
    let lz = kat::run_lz4(&dev, &v, 1000).expect("run lz4");
    assert_eq!(lz.len(), v.len());
    for (o, x) in lz.iter().zip(&v) {
        if x.form == "block" {
            assert!(o.accepted && o.matches, "{o:?}");
        }
        if x.negative {
            assert!(
                !(o.accepted && o.matches),
                "a truncated frame decoded: {o:?}"
            );
        }
    }
    assert_eq!(c.quarantined_bytes(), 0);
}
