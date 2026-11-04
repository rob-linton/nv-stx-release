//! CT-EXT-96, the leak tally's bytes, the byte half of the leak cap, and the leak event's fields (§3.19.4; the XO's
//! leak conditions of 4 November 2026).
//!
//! Its own test binary, so the process-wide tally holds only this test's leaks; one `#[test]` runs the steps in order.
//! The leak event is captured by a recording subscriber installed for this thread only (`fail_stop` runs on the calling
//! thread), and its `err` fields are checked against the registered row in `schemas/errors/ext.v1.toml`
//! (`EXT_PROVIDER_UNAVAILABLE`: kind `provider_unavailable`, retry `backoff` with `after_change` allowed, effect
//! `none`), written out here as literals so the test does not read back the code it checks.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_extension::providers::cabi::{
    CAbiError, CAbiModule, LEAK_CAP_BATCHES, LEAK_CAP_BYTES, LentBatch, leaked,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

const XOR: &str = "nv-stx.test.xor.v1";
const T: Duration = Duration::from_secs(2);
const MIB: usize = 1024 * 1024;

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

/// A fresh copy of the xor fixture, loaded under its own digest and family.
fn load(i: u64) -> Result<(CAbiModule, PathBuf), (CAbiError, PathBuf)> {
    let dst = std::env::temp_dir().join(format!("ct-ext-96-bytes-{}-{i}.so", std::process::id()));
    std::fs::copy(fixture("cabi_fixture"), &dst).unwrap();
    let digest = nv_stx_package::sha256(&std::fs::read(&dst).unwrap());
    match CAbiModule::load(&File::open(&dst).unwrap(), &digest, XOR, b"") {
        Ok(m) => Ok((m, dst)),
        Err(e) => Err((e, dst)),
    }
}

/// A batch whose input makes the fixture panic inside `submit_batch` before it touches the output, with an output of
/// `out` bytes (a zeroed allocation the provider never writes, so a large one stays lazily mapped).
fn panic_batch(out: usize) -> LentBatch {
    let mut input = vec![0u8; 64];
    input[..5].copy_from_slice(b"PANIC");
    LentBatch {
        inputs: vec![input.into_boxed_slice()],
        outputs: vec![vec![0u8; out].into_boxed_slice()],
    }
}

fn ok_batch() -> LentBatch {
    LentBatch {
        inputs: vec![Box::from(&b"ok"[..])],
        outputs: vec![vec![0u8; 2].into_boxed_slice()],
    }
}

/// Every event's fields, as text.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<BTreeMap<String, String>>>>);

struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }
}

impl Subscriber for Recorder {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut f = Fields(BTreeMap::new());
        event.record(&mut f);
        self.0.lock().unwrap().push(f.0);
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Fail-stops `m` with an output of `out` bytes under the recorder, and returns the family's byte delta and the one
/// event the fail-stop logged.
fn fail_stop(m: &mut CAbiModule, out: usize) -> (u64, BTreeMap<String, String>) {
    let rec = Recorder::default();
    let (_, before) = leaked(XOR);
    let e = tracing::subscriber::with_default(rec.clone(), || {
        m.run_batch_lent(panic_batch(out), T).unwrap_err()
    });
    assert_eq!(e.error, CAbiError::FailStopped);
    assert!(
        e.returned.is_none(),
        "a fail-stopped batch is never returned"
    );
    let (_, after) = leaked(XOR);
    let mut events = rec.0.lock().unwrap().clone();
    assert_eq!(
        events.len(),
        1,
        "NO DATA unless the recorder saw exactly the one leak event: {events:?}"
    );
    (after - before, events.remove(0))
}

/// DENY and PRESERVE for the bytes:
/// - a fail-stop that leaks a 1 MiB output and a 64-byte input adds at least those 1 MiB + 64 bytes to the family's
///   tally, and less than 4 KiB more (the descriptor arrays), so a tally that dropped the buffer bytes fails;
/// - its event reports the same `leaked_bytes`, and SEAM-18's `err` object with the registered code, kind,
///   `retry = backoff` (the family can still recover) and `effect = none`;
/// - a second fail-stop leaking 64 MiB trips the cap on its **byte** half at 2 batches, below `LEAK_CAP_BATCHES`: its
///   event says `retry = after_change`, and the next load is refused with `LeakCap` before anything is loaded;
/// - PRESERVE: each module answers a batch before its fail-stop, and the load between the two (below the byte cap)
///   succeeds.
#[test]
fn ct_ext_96_the_tally_counts_the_leaked_bytes_and_the_byte_cap_trips() {
    assert_eq!(
        leaked(XOR),
        (0, 0),
        "harness: a fresh process starts with no leaks"
    );
    let mut paths = Vec::new();

    let (mut a, pa) = load(0).unwrap_or_else(|(e, _)| panic!("PRESERVE: first load: {e:?}"));
    paths.push(pa);
    assert!(
        a.run_batch_lent(ok_batch(), T).is_ok(),
        "PRESERVE: module a answers"
    );
    let (delta, ev) = fail_stop(&mut a, MIB);
    let lent = (MIB + 64) as u64;
    assert!(
        delta >= lent && delta < lent + 4096,
        "the tally counts the lent bytes plus a bounded descriptor overhead: {delta}"
    );
    assert_eq!(ev.get("leaked_bytes"), Some(&delta.to_string()), "{ev:?}");
    assert_eq!(
        ev.get("family_leaked_batches").map(String::as_str),
        Some("1")
    );
    for (k, v) in [
        ("err.code", "EXT_PROVIDER_UNAVAILABLE"),
        ("err.kind", "provider_unavailable"),
        ("err.retry", "backoff"),
        ("err.effect", "none"),
    ] {
        assert_eq!(ev.get(k).map(String::as_str), Some(v), "{k} in {ev:?}");
    }
    drop(a);

    let (mut b, pb) =
        load(1).unwrap_or_else(|(e, _)| panic!("PRESERVE: load below the byte cap: {e:?}"));
    paths.push(pb);
    assert!(
        b.run_batch_lent(ok_batch(), T).is_ok(),
        "PRESERVE: module b answers"
    );
    let (delta, ev) = fail_stop(&mut b, 64 * MIB);
    assert!(
        delta >= (64 * MIB + 64) as u64,
        "the 64 MiB output is counted: {delta}"
    );
    assert_eq!(
        ev.get("err.retry").map(String::as_str),
        Some("after_change"),
        "the fail-stop that capped the family: only a restart clears it ({ev:?})"
    );
    drop(b);

    let (batches, bytes) = leaked(XOR);
    assert!(
        batches < LEAK_CAP_BATCHES,
        "harness: the byte half must trip first ({batches})"
    );
    assert!(bytes >= LEAK_CAP_BYTES, "{bytes}");
    match load(2) {
        Err((e, p)) => {
            assert_eq!(e, CAbiError::LeakCap { batches, bytes });
            paths.push(p);
        }
        Ok((_, p)) => {
            let _ = std::fs::remove_file(p);
            panic!(
                "the byte half of the cap must refuse the family at {batches} batches / {bytes} bytes"
            );
        }
    }
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}
