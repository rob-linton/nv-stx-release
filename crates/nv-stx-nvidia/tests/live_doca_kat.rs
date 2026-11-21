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
    AdmittedArtifact, Completion, ContextConfig, NativeContext, NodeMode, ShimLibrary, ShimStatus,
    SignatureState, TaskId,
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

fn deflate_text() -> String {
    fixture("crates/nv-stx-nvidia/examples/doca-kat/deflate-vectors.v1.txt")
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
    // a subfunction is never a probe target (registry R3, the NVMe-oF SF)
    let mut d = delegation("mlx5_2");
    d.resource = "sf/0000:03:00.0/0".to_owned();
    assert!(d.admits("mlx5_2").is_err());
    let mut d = delegation("mlx5_1");
    d.resource = "fn/".to_owned();
    assert!(d.admits("mlx5_1").is_err());
    let mut d = delegation("mlx5_1");
    d.schema = "nv-stx.m0.probe-delegation.v1".to_owned();
    assert!(d.admits("mlx5_1").is_err());
}

/// A PF-shaped observation: sysfs resolves to the same function DOCA reports.
fn seen(pci_bdf: &str, simulated: bool) -> kat::Observed {
    kat::Observed {
        pci_bdf: pci_bdf.to_owned(),
        sysfs_function: pci_bdf.to_owned(),
        simulated,
        ec_granularity: 64,
    }
}

/// SEAM-26 INV-NVP-02 / F44, the second half after discovery. ALLOW: the device at the delegated BDF (either hex
/// case), and the SIMULATED null device that reports no address. DENY: another function (the NVMe-oF SF's parent PF),
/// and a real device that reports no address.
#[test]
fn doca_kat_delegation_binds_the_function() {
    let d = delegation("mlx5_1");
    assert_eq!(d.binds(&seen("0000:03:00.1", false)), Ok(()));
    let mut upper = delegation("mlx5_1");
    upper.resource = "fn/0000:03:0a.1".to_owned();
    assert_eq!(upper.binds(&seen("0000:03:0A.1", false)), Ok(()));
    assert!(d.binds(&seen("0000:03:00.0", false)).is_err());
    assert!(d.binds(&seen("", false)).is_err());
    assert_eq!(d.binds(&seen("", true)), Ok(()));
    // a simulated device that does report an address still has to match it
    assert!(d.binds(&seen("0000:03:00.0", true)).is_err());
}

/// #1432 follow-up review H1. DENY: the NVMe-oF SF (fsp01 `mlx5_2`), whose DOCA address is its parent PF's, named
/// in a `fn/` record for that PF: its sysfs device resolves to `mlx5_core.sf.N`. ALLOW: the PF itself. A device name
/// that is not a plain name never resolves.
#[test]
fn doca_kat_subfunction_never_binds_as_its_parent() {
    use std::os::unix::fs::symlink;
    let root = std::env::temp_dir().join(format!("nvstx-kat-sysfs-{}", std::process::id()));
    let ib = root.join("class/infiniband");
    for d in ["devices/0000:03:00.0", "devices/mlx5_core.sf.2"] {
        std::fs::create_dir_all(root.join(d)).expect("mkdir");
    }
    for (dev, target) in [
        ("mlx5_0", "devices/0000:03:00.0"),
        ("mlx5_2", "devices/mlx5_core.sf.2"),
    ] {
        std::fs::create_dir_all(ib.join(dev)).expect("mkdir");
        symlink(root.join(target), ib.join(dev).join("device")).expect("symlink");
    }
    assert_eq!(kat::sysfs_function(&root, "mlx5_0"), "0000:03:00.0");
    assert_eq!(kat::sysfs_function(&root, "mlx5_2"), "mlx5_core.sf.2");
    assert_eq!(kat::sysfs_function(&root, "../infiniband/mlx5_0"), "");
    assert_eq!(kat::sysfs_function(&root, "mlx5_9"), "");

    let mut sf = delegation("mlx5_2");
    sf.resource = "fn/0000:03:00.0".to_owned();
    let sf_seen = kat::Observed {
        pci_bdf: "0000:03:00.0".to_owned(),
        sysfs_function: kat::sysfs_function(&root, "mlx5_2"),
        simulated: false,
        ec_granularity: 64,
    };
    assert!(sf.binds(&sf_seen).is_err());
    let mut pf = delegation("mlx5_0");
    pf.resource = "fn/0000:03:00.0".to_owned();
    let pf_seen = kat::Observed {
        sysfs_function: kat::sysfs_function(&root, "mlx5_0"),
        ..sf_seen
    };
    assert_eq!(pf.binds(&pf_seen), Ok(()));
    std::fs::remove_dir_all(&root).expect("cleanup");
}

fn done(correlation: u64) -> Completion {
    Completion::Ok {
        task: TaskId(correlation),
        correlation,
        bytes_out: 1,
    }
}

/// A completion is credited only to the task with its correlation; one for an earlier, timed-out task is counted as
/// late and dropped, never taken for the current task.
#[test]
fn doca_kat_completion_matched_by_correlation() {
    let mut late = 0;
    let late_fail = Completion::Failed {
        task: TaskId(4),
        correlation: 4,
        status: ShimStatus::DataIntegrity,
        quiesced: true,
    };
    let mut polled = vec![late_fail, done(5)];
    assert_eq!(kat::pick(&mut polled, 5, &mut late), Some(done(5)));
    assert_eq!((late, polled.len()), (1, 0));
    let mut polled = vec![done(5)];
    assert_eq!(kat::pick(&mut polled, 6, &mut late), None);
    assert_eq!(late, 2);
}

/// An outcome: `flags` is (accepted, matches, no_data).
fn out(kind: &'static str, case: &str, flags: (bool, bool, bool)) -> kat::Outcome {
    let class = match flags {
        (_, _, true) => kat::NO_DATA,
        (true, true, _) => kat::EQUAL,
        (true, false, _) => kat::WRONG,
        _ => kat::REFUSED,
    };
    kat::Outcome {
        kind,
        case: case.to_owned(),
        accepted: flags.0,
        matches: flags.1,
        class,
        poisoned: true,
        no_data: flags.2,
        ..kat::Outcome::default()
    }
}

const PASS: (bool, bool, bool) = (true, true, false);
const REFUSED: (bool, bool, bool) = (false, false, false);
const TIMED_OUT: (bool, bool, bool) = (false, false, true);

/// A task that never completes is NO DATA (exit 2): not an EC failure, not an LZ4 refusal, not a pass. A real
/// failure or quarantined memory still wins (exit 1).
#[test]
fn doca_kat_timeout_is_no_data() {
    let good = [
        out("ec-encode", "cauchy-4+2", PASS),
        out("lz4", "block/text-4k/reference", PASS),
        out("lz4", "frame-plain/t/truncated-end-mark", REFUSED),
    ];
    assert_eq!(kat::score(&good, 0).exit, 0);
    let mut late = good.to_vec();
    late.push(out("ec-recover", "cauchy-4+2", TIMED_OUT));
    late.push(out("lz4", "frame-plain/t/reference", TIMED_OUT));
    let s = kat::score(&late, 0);
    assert_eq!((s.ec_failed, s.lz4_wrong_output), (0, 0));
    assert_eq!((s.no_data, s.exit), (2, 2));
    assert_eq!(kat::score(&late, 4096).exit, 1);
    // a truncated frame that decodes is wrong output, whatever else timed out
    late.push(out("lz4", "frame-plain/z/truncated-end-mark", PASS));
    assert_eq!(kat::score(&late, 0).exit, 1);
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

/// Every DEFLATE vector parses to its plaintext, every level is present, and each reference gets one truncated
/// negative that is a strict prefix of it.
#[test]
fn doca_kat_deflate_vectors_and_negatives() {
    let v = kat::deflate_vectors(&deflate_text()).expect("parse");
    for form in ["level-0", "level-1", "level-6", "level-9"] {
        assert!(v.iter().any(|x| x.form == form && !x.negative), "{form}");
    }
    let refs: Vec<_> = v.iter().filter(|x| !x.negative).collect();
    let negs: Vec<_> = v.iter().filter(|x| x.negative).collect();
    assert_eq!(negs.len(), refs.len());
    for n in negs {
        let full = refs
            .iter()
            .find(|x| x.name == n.name.replace("truncated-stream", "reference"))
            .expect("its reference");
        assert!(n.blob.len() + 2 == full.blob.len() && full.blob.starts_with(&n.blob));
    }
    assert!(v.iter().all(|x| !x.plaintext.is_empty()));
}

/// A DEFLATE negative that decodes to the plaintext fails the run; a refused or failed one does not.
#[test]
fn doca_kat_deflate_negative_that_decodes_fails() {
    let good = vec![
        out("deflate", "level-6/text-4k/reference", PASS),
        out("deflate", "level-6/text-4k/truncated-stream", REFUSED),
    ];
    let s = kat::score(&good, 0);
    assert_eq!((s.ec_failed, s.deflate_wrong_output, s.exit), (0, 0, 0));
    let mut bad = good.clone();
    bad.push(out("deflate", "level-9/zeros-66000/truncated-stream", PASS));
    let s = kat::score(&bad, 0);
    assert_eq!((s.ec_failed, s.deflate_wrong_output, s.exit), (0, 1, 1));
}

/// Row 50s09 (21 Nov 2026): the file order interleaves negatives and positives, and on the card the first negative's
/// `DeviceError` latched the context, so every later vector was refused `FailStopped` without running. The plan runs
/// every positive first, in file order, and only then the negatives (each in a child process in `main`); the file
/// order itself fails this check.
#[test]
fn doca_kat_negatives_run_after_every_positive() {
    let names = |s: &[kat::Lz4Vector]| s.iter().map(|x| x.name.clone()).collect::<Vec<_>>();
    for v in [
        kat::lz4_vectors(&lz4_text()).expect("lz4"),
        kat::deflate_vectors(&deflate_text()).expect("deflate"),
    ] {
        let first_negative = v.iter().position(|x| x.negative).expect("a negative");
        assert!(
            v[first_negative..].iter().any(|x| !x.negative),
            "the file order runs a positive after a negative (the card's failure)"
        );
        let (pos, neg) = kat::decompress_plan(&v);
        assert!(pos.iter().all(|x| !x.negative), "{:?}", names(&pos));
        assert!(neg.iter().all(|x| x.negative), "{:?}", names(&neg));
        assert!(!neg.is_empty());
        let in_order = |want: bool| {
            names(
                &v.iter()
                    .filter(|x| x.negative == want)
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(names(&pos), in_order(false));
        assert_eq!(names(&neg), in_order(true));
    }
}

/// Row 50s09-r3: every destination is poisoned so that a byte the device never wrote can never compare equal. The
/// poison differs from the known answer at every byte for every plaintext and EC block the kit uses, the all-zero
/// `zeros-66000` included (row 50s09-r2's blind spot: a zero-filled destination "matched" it).
#[test]
fn doca_kat_poison_differs_at_every_byte() {
    let mut known: Vec<Vec<u8>> = kat::lz4_vectors(&lz4_text())
        .expect("lz4")
        .into_iter()
        .chain(kat::deflate_vectors(&deflate_text()).expect("deflate"))
        .map(|v| v.plaintext)
        .collect();
    let (cases, _) = kat::ec_cases(&ec_text()).expect("ec");
    for c in &cases {
        known.extend(c.data.iter().chain(&c.parity).cloned());
    }
    known.push(vec![0; 4096]); // EC zero padding
    assert!(
        known
            .iter()
            .any(|p| p.len() > 1 && p.iter().all(|&b| b == 0)),
        "an all-zero plaintext is in the set"
    );
    for p in &known {
        let q = kat::poison(p);
        assert_eq!(q.len(), p.len());
        assert!(p.iter().zip(&q).all(|(a, b)| a != b));
    }
}

/// The oracle's selftest discipline (row 50s09-r3): on an all-zero vector, a device that reports success but never
/// delivers the last 2 bytes is `wrong`, with those 2 bytes counted as untouched; on a zero-filled destination (row
/// 50s09-r2) the same delivery compared equal, which is why destinations are poisoned. A short `bytes_out` on `Ok` is
/// `wrong` too, never `equal`; a failed completion is `refused`.
#[test]
fn doca_kat_oracle_catches_undelivered_bytes_on_all_zero_vector() {
    let want = vec![0u8; 66_000];
    let mut dst = kat::poison(&want);
    dst[..want.len() - 2].fill(0); // delivered all but the last 2 bytes
    let d = kat::judge(&want, &dst);
    assert_eq!((d.equal, d.differing, d.untouched), (false, 2, 2));
    let zero_filled = vec![0u8; want.len()];
    assert!(
        kat::judge(&want, &zero_filled).equal,
        "the r2 blind spot the poison closes"
    );
    let ok = |bytes_out| Completion::Ok {
        task: TaskId(1),
        correlation: 1,
        bytes_out,
    };
    let full = want.len() as u64;
    let o = kat::outcome(
        "deflate",
        "level-0/zeros-66000/truncated-stream",
        Some(ok(full)),
        full,
        || Ok(kat::judge(&want, &dst)),
    )
    .expect("outcome");
    assert_eq!(
        (o.class, o.accepted, o.matches, o.untouched),
        (kat::WRONG, true, false, Some(2))
    );
    assert!(o.poisoned);
    assert_eq!(
        o.got_sha256.as_deref(),
        Some(kat::sha256_hex(&dst).as_str())
    );
    let good = kat::outcome(
        "deflate",
        "level-0/zeros-66000/reference",
        Some(ok(full)),
        full,
        || Ok(kat::judge(&want, &want)),
    )
    .expect("outcome");
    assert_eq!((good.class, good.matches), (kat::EQUAL, true));
    let short = kat::outcome("lz4", "block/x/reference", Some(ok(full - 2)), full, || {
        Ok(kat::judge(&want, &want))
    })
    .expect("outcome");
    assert_eq!(
        (short.class, short.accepted, short.matches),
        (kat::WRONG, false, false)
    );
    let failed = Completion::Failed {
        task: TaskId(1),
        correlation: 1,
        status: ShimStatus::DeviceError,
        quiesced: false,
    };
    let r = kat::outcome("lz4", "frame-plain/x/reference", Some(failed), full, || {
        panic!("a failed completion is never read")
    })
    .expect("outcome");
    assert_eq!((r.class, r.accepted), (kat::REFUSED, false));
    // a negative that is `wrong` is the device finding, not wrong output; one that is `equal` is wrong output
    let s = kat::score(std::slice::from_ref(&o), 0);
    assert_eq!((s.deflate_wrong_output, s.exit), (0, 0));
    let mut eq = o;
    eq.class = kat::EQUAL;
    assert_eq!(kat::score(&[eq], 0).exit, 1);
    assert_eq!(
        kat::score(&[short], 0).lz4_wrong_output,
        1,
        "a positive with a short bytes_out"
    );
}

/// EC recovery (row 50s09-r3) runs at m >= 2 with at least two erasures and with a single erasure, and every pattern
/// fits the DOCA backend's recover plan: j <= m erased data blocks, rebuilt from parity blocks 0..j.
#[test]
fn doca_kat_recover_patterns() {
    assert_eq!(kat::recover_patterns(1, 1), vec![vec![0]]);
    assert_eq!(kat::recover_patterns(2, 1), vec![vec![0], vec![1]]);
    assert_eq!(
        kat::recover_patterns(4, 2),
        vec![vec![0, 1], vec![2, 3], vec![2]]
    );
    assert_eq!(
        kat::recover_patterns(8, 3),
        vec![vec![0, 1, 2], vec![5, 6, 7], vec![4]]
    );
    let (cases, _) = kat::ec_cases(&ec_text()).expect("ec");
    let mut multi = 0;
    for c in &cases {
        let (k, m) = (c.k as usize, c.m as usize);
        for p in kat::recover_patterns(k, m) {
            assert!(
                !p.is_empty() && p.len() <= m && p.iter().all(|&i| i < k),
                "{p:?}"
            );
            assert!(p.windows(2).all(|w| w[0] < w[1]));
            multi += usize::from(m >= 2 && p.len() >= 2);
        }
    }
    assert!(multi >= 4, "recovers at m >= 2 with >= 2 erasures: {multi}");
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
            on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch, // a harness observes the latch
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
    let seen = kat::observe(&c, "nvstx_null0").expect("discover");
    assert!(seen.simulated, "the null backend reports SIMULATED engines");
    assert_eq!(delegation("nvstx_null0").binds(&seen), Ok(()));
    let dev: Arc<_> = c.open_device("nvstx_null0").expect("device");
    let (cases, _) = kat::ec_cases(&ec_text()).expect("parse");
    let mut late = 0;
    let ec = kat::run_ec(&dev, &cases, seen.ec_granularity, 1000, &mut late).expect("run ec");
    let recovers: usize = cases
        .iter()
        .map(|c| kat::recover_patterns(c.k as usize, c.m as usize).len())
        .sum();
    assert_eq!(ec.len(), cases.len() + recovers);
    assert!(
        ec.iter().all(|o| o.accepted
            && o.matches
            && o.class == kat::EQUAL
            && o.poisoned
            && o.got_hex.is_some()),
        "{ec:?}"
    );
    assert!(
        ec.iter()
            .any(|o| o.kind == "ec-recover" && o.erased.as_deref() == Some("0,1,2"))
    );
    let v = kat::lz4_vectors(&lz4_text()).expect("parse");
    let lz = kat::run_lz4(&dev, &v, 1000, &mut late).expect("run lz4");
    assert_eq!(late, 0);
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
    let v = kat::deflate_vectors(&deflate_text()).expect("parse");
    let dz = kat::run_deflate(&dev, &v, 1000, &mut late).expect("run deflate");
    assert_eq!(late, 0);
    assert_eq!(dz.len(), v.len());
    for (o, x) in dz.iter().zip(&v) {
        if x.negative {
            assert!(
                !(o.accepted && o.matches),
                "a truncated stream decoded: {o:?}"
            );
        } else {
            assert!(o.accepted && o.matches, "{o:?}");
        }
    }
    assert_eq!(c.quarantined_bytes(), 0);
}
