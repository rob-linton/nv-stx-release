//! CT-EXT-93 (load, validate, dispatch) and CT-EXT-94 (panic and hang containment) for the provisional `CAbiModule`
//! loader (SEAM-16 0.19 §3.19.4; the CT-EXT-46 prototype). Runs only with `cabi-prototype`, so in the ci step
//! "test (feature packages, all features)".
//!
//! Each test loads its own copy of the fixture library (a new inode is a separate `dlopen`, with separate statics), so
//! one test's fail-stop never reaches another. A missing or stale fixture is NO DATA and fails, never a pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use nv_stx_extension::providers::cabi::{CANCEL_GRACE, CAbiError, CAbiModule};

/// `<target>/<profile>/examples/lib<name>.so`, checked against cargo's dep-info beside it: the library must not be
/// older than any source it was built from (the #538 rule; a targeted run can leave an uplifted example stale).
fn fixture(name: &str) -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let dir = me.parent().and_then(Path::parent).unwrap().join("examples");
    let so = dir.join(format!("lib{name}.so"));
    assert!(
        so.is_file(),
        "NO DATA: {} is missing; build the examples with `cargo test -p nv-stx-extension --features cabi-prototype`",
        so.display()
    );
    let dep_info = [
        dir.join(format!("lib{name}.d")),
        dir.join(format!("{name}.d")),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .unwrap_or_else(|| panic!("NO DATA: no cargo dep-info beside {}", so.display()));
    let text = std::fs::read_to_string(&dep_info).unwrap();
    let joined = text.replace("\\\n", " ");
    let rule = joined.lines().find(|l| !l.trim().is_empty()).unwrap();
    let (_, deps) = rule.split_once(": ").expect("a dep-info rule");
    let built = std::fs::metadata(&so).unwrap().modified().unwrap();
    let mut listed = 0;
    for src in deps.split_whitespace().filter(|s| s.ends_with(".rs")) {
        let t = std::fs::metadata(src)
            .unwrap_or_else(|e| panic!("NO DATA: {src} listed in the dep-info is gone: {e}"))
            .modified()
            .unwrap();
        assert!(
            t <= built,
            "NO DATA: {} is older than {src}; rebuild the examples",
            so.display()
        );
        listed += 1;
    }
    assert!(listed > 1, "harness: the dep-info lists {listed} sources");
    so
}

/// A private copy of a fixture library: a new inode, so a separate `dlopen` with its own statics.
fn copy_of(name: &str) -> (PathBuf, [u8; 32]) {
    static N: AtomicU32 = AtomicU32::new(0);
    let src = fixture(name);
    let dst = std::env::temp_dir().join(format!(
        "ct-ext-93-{}-{}-{}.so",
        name,
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::copy(&src, &dst).unwrap();
    let digest = nv_stx_package::sha256(&std::fs::read(&dst).unwrap());
    (dst, digest)
}

/// Whether the process maps `path` (the library is loaded and was never unloaded).
fn mapped(path: &Path) -> bool {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let canon = std::fs::canonicalize(path).unwrap();
    maps.lines().any(|l| l.ends_with(canon.to_str().unwrap()))
}

fn xor(b: &[u8]) -> Vec<u8> {
    b.iter().map(|x| x ^ 0x5A).collect()
}

/// The family the xor fixture declares and its admission names.
const XOR: &str = "nv-stx.test.xor.v1";

/// CT-EXT-93 DENY: a timeout so large that its deadline overflows is refused before anything is submitted
/// (`NVSTX_E_INVALID_ARGUMENT`, -1): no completion is owed, the module is not fail-stopped, and the caller's output is
/// untouched. A HANG op is used, so a batch that was submitted anyway would never complete and the module would
/// fail-stop. PRESERVE: the same module's next batch, with an ordinary timeout, round-trips.
#[test]
fn ct_ext_93_an_overflowing_deadline_is_refused_before_submit() {
    let (path, digest) = copy_of("cabi_fixture");
    let mut m = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").expect("load");
    let mut out = vec![0xEEu8; 8];
    let hang: &[u8] = b"HANG....";
    assert_eq!(
        m.run_batch(&[hang], &mut [&mut out], Duration::MAX),
        Err(CAbiError::Provider(-1))
    );
    assert!(!m.is_fail_stopped(), "nothing was submitted");
    assert_eq!(out, vec![0xEEu8; 8]);
    let ok: &[u8] = b"fine";
    let mut out = vec![0u8; ok.len()];
    assert_eq!(
        m.run_batch(&[ok], &mut [&mut out], Duration::from_secs(2)),
        Ok(4)
    );
    assert_eq!(out, xor(ok));
    drop(m);
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-93 DENY (nv-stx3's R1 on #564): the loader binds the admitted family before `init`. (a) The xor library
/// admitted as another family is refused. (b) A library whose family is the admitted one but uses a completion record
/// this loader cannot receive (`cabi_fixture_other`, family `nv-stx.test.other.v1`, not in `BASIC_RECORD_FAMILIES`)
/// is refused. Its `init` panics, so a refusal reported as `Family` and not `InitRefused(-63)` proves init never ran.
/// PRESERVE: the same xor library admitted as its own family loads and round-trips.
#[test]
fn ct_ext_93_the_admitted_family_is_bound_before_init() {
    let (path, digest) = copy_of("cabi_fixture");
    let e = CAbiModule::load(
        &File::open(&path).unwrap(),
        &digest,
        "nv-stx.test.aes-gcm.v1",
        b"",
    )
    .unwrap_err();
    assert!(matches!(e, CAbiError::Family(_)), "{e:?}");
    assert_eq!(e.code_name(), "EXT_PROVIDER_UNAVAILABLE");
    let mut m = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").expect("PRESERVE");
    let mut out = vec![0u8; 3];
    assert_eq!(
        m.run_batch(&[b"abc"], &mut [&mut out], Duration::from_secs(2)),
        Ok(3)
    );
    assert_eq!(out, xor(b"abc"));
    drop(m);

    let (other, other_digest) = copy_of("cabi_fixture_other");
    let e = CAbiModule::load(
        &File::open(&other).unwrap(),
        &other_digest,
        "nv-stx.test.other.v1",
        b"",
    )
    .unwrap_err();
    assert!(
        matches!(e, CAbiError::Family(_)),
        "refused before init, not {e:?}"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&other);
}

/// CT-EXT-93 PRESERVE: the admitted library loads, declares its family and `describe` text, round-trips batches, and
/// stays mapped after the module is dropped (never `dlclose`).
#[test]
fn ct_ext_93_an_admitted_library_loads_and_round_trips() {
    let (path, digest) = copy_of("cabi_fixture");
    let mut m = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").expect("load");
    assert_eq!(m.family(), "nv-stx.test.xor.v1");
    assert_eq!(m.family_version(), (1, 0));
    // the fixture's `describe` text, read through the table the loader validated
    assert_eq!(m.describe().as_deref(), Some("xor fixture"));
    for msg in [&b"hello"[..], b"a longer batch of bytes", b""] {
        let mut out = vec![0u8; msg.len()];
        let n = m
            .run_batch(&[msg], &mut [&mut out], Duration::from_secs(2))
            .expect("batch");
        assert_eq!(n as usize, msg.len());
        assert_eq!(out, xor(msg));
    }
    drop(m);
    assert!(
        mapped(&path),
        "the library stays loaded after the module is dropped"
    );
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-93 DENY: a completion whose `out_len` is above what the batch's outputs hold is refused as a provider defect
/// (`NVSTX_E_INTERNAL`), the caller's outputs are untouched, and the module is not fail-stopped (the completion
/// arrived); the paired positive is the same module's next batch, which round-trips.
#[test]
fn ct_ext_93_an_out_len_above_the_outputs_is_refused() {
    let (path, digest) = copy_of("cabi_fixture");
    let mut m = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").expect("load");
    let mut out = vec![0xEEu8; 8];
    let over: &[u8] = b"OVERLEN.";
    assert_eq!(
        m.run_batch(&[over], &mut [&mut out], Duration::from_secs(2)),
        Err(CAbiError::Provider(-61)),
        "NVSTX_E_INTERNAL"
    );
    assert_eq!(out, vec![0xEEu8; 8], "the caller's output is untouched");
    assert!(!m.is_fail_stopped());
    let ok: &[u8] = b"fine";
    let mut out = vec![0u8; ok.len()];
    assert_eq!(
        m.run_batch(&[ok], &mut [&mut out], Duration::from_secs(2)),
        Ok(4)
    );
    assert_eq!(out, xor(ok));
    drop(m);
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-93 DENY: a library whose bytes do not match the admitted digest is refused before `dlopen` (it is never
/// mapped); the paired positive is the same file with its true digest, which loads and is mapped.
#[test]
fn ct_ext_93_a_wrong_digest_is_refused_before_dlopen() {
    let (path, digest) = copy_of("cabi_fixture");
    let mut wrong = digest;
    wrong[0] ^= 1;
    let e = CAbiModule::load(&File::open(&path).unwrap(), &wrong, XOR, b"").unwrap_err();
    assert_eq!(e, CAbiError::DigestMismatch);
    assert_eq!(e.code_name(), "EXT_PROVIDER_UNAVAILABLE");
    assert!(!mapped(&path), "a refused library is never loaded");
    let m =
        CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").expect("paired positive");
    assert!(mapped(&path));
    drop(m);
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-93 DENY: a library whose query refuses (its family does not fit the table) is refused, and nothing else of
/// it is called.
#[test]
fn ct_ext_93_a_refused_query_refuses_the_library() {
    let (path, digest) = copy_of("cabi_fixture_bad");
    let e = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").unwrap_err();
    assert_eq!(e, CAbiError::QueryRefused(-61), "NVSTX_E_INTERNAL");
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-93 DENY of a silent substitution: dlopen reuses an already-loaded object whose name matches, and
/// `/proc/self/fd/<n>` names a descriptor number the kernel reuses after a close. A library loaded through a
/// descriptor that is then closed must never be handed back for the next library opened on the same number: the
/// second load gets its own code (family `nv-stx.test.xor.v1`), not the first library's refusal. Run alone, the second
/// open reuses the first one's number, which is the falsification case.
#[test]
fn ct_ext_93_a_reused_descriptor_number_never_returns_another_library() {
    let (bad, bad_digest) = copy_of("cabi_fixture_bad");
    let (good, good_digest) = copy_of("cabi_fixture");
    let first = File::open(&bad).unwrap();
    let first_fd = std::os::fd::AsRawFd::as_raw_fd(&first);
    assert_eq!(
        CAbiModule::load(&first, &bad_digest, XOR, b"").unwrap_err(),
        CAbiError::QueryRefused(-61)
    );
    drop(first);
    let second = File::open(&good).unwrap();
    let reused = std::os::fd::AsRawFd::as_raw_fd(&second) == first_fd;
    let m = CAbiModule::load(&second, &good_digest, XOR, b"")
        .unwrap_or_else(|e| panic!("the good library (fd reused: {reused}): {e:?}"));
    assert_eq!(m.family(), "nv-stx.test.xor.v1");
    drop(m);
    let _ = std::fs::remove_file(&bad);
    let _ = std::fs::remove_file(&good);
}

/// CT-EXT-94: a panic inside `submit_batch` is caught by the shim (no unwind crosses the ABI): the batch fails with the
/// module fail-stopped, every later call is refused, the library itself answers NVSTX_E_PANIC from then on, and the
/// host process carries on.
#[test]
fn ct_ext_94_a_panic_fail_stops_the_provider_and_the_host_survives() {
    let (path, digest) = copy_of("cabi_fixture");
    let mut m = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").expect("load");
    let mut out = vec![0u8; 8];
    let ok: &[u8] = b"ok";
    let panic_op: &[u8] = b"PANIC!!!";
    // the paired positive first: the same module answers before the panic
    assert_eq!(
        m.run_batch(&[ok], &mut [&mut out[..2]], Duration::from_secs(2)),
        Ok(2)
    );
    let e = m
        .run_batch(&[panic_op], &mut [&mut out], Duration::from_secs(2))
        .unwrap_err();
    assert_eq!(e, CAbiError::FailStopped);
    assert!(m.is_fail_stopped());
    assert_eq!(
        m.run_batch(&[ok], &mut [&mut out[..2]], Duration::from_secs(2)),
        Err(CAbiError::FailStopped)
    );
    // the same library (same inode, same statics): its query now answers NVSTX_E_PANIC
    let again = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").unwrap_err();
    assert_eq!(
        again,
        CAbiError::QueryRefused(-63),
        "NVSTX_E_PANIC after a fail-stop"
    );
    drop(m);
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-94: a batch whose completion never comes is cancelled at the deadline, waited for through the grace, then
/// the module fail-stops. The caller's output was never lent to the provider and is unchanged.
#[test]
fn ct_ext_94_a_missing_completion_fail_stops_without_touching_caller_buffers() {
    let (path, digest) = copy_of("cabi_fixture");
    let mut m = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").expect("load");
    let mut out = vec![0xEEu8; 8];
    let timeout = Duration::from_millis(100);
    let start = Instant::now();
    let hang: &[u8] = b"HANG....";
    let e = m.run_batch(&[hang], &mut [&mut out], timeout).unwrap_err();
    let took = start.elapsed();
    assert_eq!(e, CAbiError::FailStopped);
    assert!(m.is_fail_stopped());
    assert!(
        took >= timeout + CANCEL_GRACE,
        "waited the deadline and the grace: {took:?}"
    );
    assert_eq!(out, vec![0xEEu8; 8], "the caller's output is untouched");
    drop(m);
    let _ = std::fs::remove_file(&path);
}
