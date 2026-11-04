//! CT-EXT-96 (the leak cap, SEAM-16 0.20 §3.19.4; the XO's condition of 4 November 2026): a fail-stop leaks the lent
//! batch rather than free memory the provider may still hold, so the loader counts each family's leaks in the process
//! and refuses the family once they reach [`LEAK_CAP_BATCHES`] (or [`LEAK_CAP_BYTES`]).
//!
//! This is its own test binary, so the process-wide tally holds only this test's leaks. Each fail-stop uses a fresh
//! copy of the xor fixture (a new inode is a separate `dlopen` with its own fail-stop latch).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nv_stx_extension::providers::cabi::{
    CAbiError, CAbiModule, LEAK_CAP_BATCHES, LentBatch, leaked,
};

const XOR: &str = "nv-stx.test.xor.v1";
/// Another family the loader can receive, never fail-stopped in this binary.
const AES: &str = "nv-stx.test.aes-gcm.v1";
/// The second runnable fixture family (`cabi_fixture_second`), never fail-stopped in this binary.
const SECOND: &str = "nv-stx.test.null.v1";
const T: Duration = Duration::from_secs(2);

/// `<target>/<profile>/examples/lib<name>.so`, checked against cargo's dep-info beside it (the rule of
/// `ct_ext_93_cabi_module.rs`).
fn fixture(name: &str) -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let dir = me.parent().and_then(Path::parent).unwrap().join("examples");
    let so = dir.join(format!("lib{name}.so"));
    assert!(so.is_file(), "NO DATA: {} is missing", so.display());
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
        let t = std::fs::metadata(src).unwrap().modified().unwrap();
        assert!(t <= built, "NO DATA: {} is older than {src}", so.display());
        listed += 1;
    }
    assert!(listed > 1, "harness: the dep-info lists {listed} sources");
    so
}

/// A fresh copy of the xor fixture and its digest.
fn copy(i: u64) -> (PathBuf, [u8; 32]) {
    copy_of("cabi_fixture", i)
}

/// A fresh copy of the fixture `name` and its digest.
fn copy_of(name: &str, i: u64) -> (PathBuf, [u8; 32]) {
    let dst = std::env::temp_dir().join(format!("ct-ext-96-cap-{}-{i}.so", std::process::id()));
    std::fs::copy(fixture(name), &dst).unwrap();
    let digest = nv_stx_package::sha256(&std::fs::read(&dst).unwrap());
    (dst, digest)
}

/// DENY: after `LEAK_CAP_BATCHES` fail-stops of one family, the next load of that family is refused with `LeakCap`
/// before anything is read or loaded (a wrong admitted digest is still `LeakCap`, not `DigestMismatch`), the tally
/// reports the leaked batches and bytes, and a module of the family loaded before the cap is refused its next batch too
/// (the batch returned untouched). The cap is per family, on both paths (PRESERVE): a load naming another family is not
/// refused by it, a module of the second runnable family loaded before the cap still runs a batch after it, and a fresh
/// load of that family still succeeds and answers. PRESERVE: every load below the cap succeeds and its module answers a
/// batch before it is made to fail-stop; the tally grows by exactly one batch per fail-stop, so the cap trips on the
/// count it claims. The byte count and the byte half of the cap are `ct_ext_96_leak_bytes.rs`.
#[test]
fn ct_ext_96_the_leak_cap_disables_a_family_that_keeps_fail_stopping() {
    assert_eq!(
        leaked(XOR),
        (0, 0),
        "harness: a fresh process starts with no leaks"
    );
    let mut paths = Vec::new();
    // a module of the family loaded before the cap, which never fail-stops itself
    let (kp, kd) = copy(1000);
    let mut keeper = CAbiModule::load(&File::open(&kp).unwrap(), &kd, XOR, b"").expect("keeper");
    let small = || LentBatch {
        inputs: vec![Box::from(&b"ok"[..])],
        outputs: vec![vec![0u8; 2].into_boxed_slice()],
    };
    assert!(
        keeper.run_batch_lent(small(), T).is_ok(),
        "PRESERVE: the keeper answers below the cap"
    );
    paths.push(kp);
    // a module of the second runnable family, loaded before the cap
    let (sp, sd) = copy_of("cabi_fixture_second", 3000);
    let mut second =
        CAbiModule::load(&File::open(&sp).unwrap(), &sd, SECOND, b"").expect("second family");
    assert_eq!(second.run_batch_lent(small(), T).map(|r| r.1).ok(), Some(0));
    paths.push(sp);
    for i in 0..LEAK_CAP_BATCHES {
        let (path, digest) = copy(i);
        let mut m = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"")
            .unwrap_or_else(|e| panic!("PRESERVE: load {i} below the cap: {e:?}"));
        let ok = LentBatch {
            inputs: vec![Box::from(&b"ok"[..])],
            outputs: vec![vec![0u8; 2].into_boxed_slice()],
        };
        assert!(
            m.run_batch_lent(ok, T).is_ok(),
            "PRESERVE: module {i} answers"
        );
        let mut input = vec![0u8; 64];
        input[..5].copy_from_slice(b"PANIC");
        let panic_batch = LentBatch {
            inputs: vec![input.into_boxed_slice()],
            outputs: vec![vec![0u8; 64].into_boxed_slice()],
        };
        let e = m.run_batch_lent(panic_batch, T).unwrap_err();
        assert_eq!(e.error, CAbiError::FailStopped);
        assert!(e.returned.is_none());
        let (batches, bytes) = leaked(XOR);
        assert_eq!(batches, i + 1, "one leaked batch per fail-stop");
        // a lower bound only (the descriptor arrays alone exceed it); the byte count is held exactly in
        // ct_ext_96_leak_bytes.rs
        assert!(
            bytes >= 128 * (i + 1),
            "the tally counts the lent bytes: {bytes}"
        );
        drop(m);
        paths.push(path);
    }
    let (path, digest) = copy(LEAK_CAP_BATCHES);
    let e = CAbiModule::load(&File::open(&path).unwrap(), &digest, XOR, b"").unwrap_err();
    let (batches, bytes) = leaked(XOR);
    assert_eq!(e, CAbiError::LeakCap { batches, bytes });
    assert_eq!(batches, LEAK_CAP_BATCHES);
    assert_eq!(e.code_name(), "EXT_PROVIDER_UNAVAILABLE");
    // DENY: the cap is checked before anything is read, so a copy admitted under a digest its bytes do not match is
    // refused with LeakCap too, never DigestMismatch
    let e = CAbiModule::load(&File::open(&path).unwrap(), &[0u8; 32], XOR, b"").unwrap_err();
    assert_eq!(e, CAbiError::LeakCap { batches, bytes });
    // the cap is per family: a load naming another family goes past the cap check to the later ones (here the
    // family binding refuses the xor library admitted as aes-gcm, as in CT-EXT-93), and that family's tally is empty
    let (op, od) = copy(2000);
    let e = CAbiModule::load(&File::open(&op).unwrap(), &od, AES, b"").unwrap_err();
    assert!(
        matches!(e, CAbiError::Family(_)),
        "another family is not capped: {e:?}"
    );
    assert_eq!(leaked(AES), (0, 0));
    paths.push(op);
    // PRESERVE, the batch path: the second family's module loaded before the cap still runs, and a fresh load of that
    // family succeeds and answers
    assert_eq!(
        second.run_batch_lent(small(), T).map(|r| r.1).ok(),
        Some(0),
        "the cap of one family stops no batch of another"
    );
    let (sp2, sd2) = copy_of("cabi_fixture_second", 3001);
    let mut fresh = CAbiModule::load(&File::open(&sp2).unwrap(), &sd2, SECOND, b"")
        .unwrap_or_else(|e| panic!("another family loads after the cap: {e:?}"));
    assert_eq!(fresh.run_batch_lent(small(), T).map(|r| r.1).ok(), Some(0));
    assert_eq!(leaked(SECOND), (0, 0));
    drop((second, fresh));
    paths.push(sp2);
    // DENY: the cap disables the family's already-loaded modules too; the keeper's batch comes back untouched
    let b = small();
    let addr = b.outputs[0].as_ptr() as usize;
    let e = keeper.run_batch_lent(b, T).unwrap_err();
    assert_eq!(e.error, CAbiError::LeakCap { batches, bytes });
    let back = e
        .returned
        .expect("nothing was submitted, so the batch comes back");
    assert_eq!(back.outputs[0].as_ptr() as usize, addr);
    assert_eq!(
        &back.outputs[0][..],
        &[0u8, 0][..],
        "the provider never saw it"
    );
    drop(keeper);
    paths.push(path);
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}
