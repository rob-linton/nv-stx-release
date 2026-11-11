//! WP-D1-07 task 5 slice 1: an `object.committed` observer written with the SDK (`#[hook("object.committed")]`,
//! `&CommittedEvent`, `Result<(), Reason>`), on a real scaffolded project, through the built binary: first
//! `dev --invoke object.committed`, then `dev --serve` asked by the very client a bed's nv-stx-storage uses after an
//! acknowledged PUT (`nv_stx_dev_gate::DevGate::committed`, `nv-stx.dev-gate.v1` minor 1). The observer acknowledges
//! an object that carries `dataset-id` and answers an author error otherwise, so each half has an ALLOW and a DENY.
//! Slice 2: a wedged observer on its own session never delays the gate's `put.admit` ALLOW or DENY.
//! Task 7: a failed worker is replaced by a fresh process of the pinned release (typed `EXT_HOOK_TIMEOUT` /
//! `EXT_WORKER_CRASHED` for the failed dispatch), and an executable swapped on disk is never relaunched.
//! Local development, never isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_dev_gate::{DevGate, DevGateConfig};
use nv_stx_extension_api::dispatch::MetadataView;
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::provider_channel::dev_gate::CommittedView;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);
const LABEL: &str = "local development, never isolation evidence";
const DEADLINE: Duration = Duration::from_secs(5);

/// The worker under test: the template's dependencies, with one gate and one observer.
const WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("put.admit")]
fn admit(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata("dataset-id") {
        Some(_) => Decision::Continue,
        None => Decision::Deny(Reason::new("dataset-id metadata is required")),
    }
}

#[hook("object.committed")]
fn seen(ev: &CommittedEvent) -> Result<(), Reason> {
    // a wedged observer: never answers
    if ev.key() == "hang" {
        loop {
            std::hint::spin_loop();
        }
    }
    // a crashing observer: the panic ends the worker
    if ev.key() == "boom" {
        panic!("the observer crashed");
    }
    match ev.user_metadata("dataset-id") {
        Some(_) if ev.bucket() == "b1" && ev.key() == "k/1" && ev.size() == 65536 => Ok(()),
        Some(_) => Err(Reason::new("unexpected object")),
        None => Err(Reason::new("dataset-id metadata is required")),
    }
}

nv_stx_plugin_sdk::plugin!("demo-committed", admit, seen);
"#;

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target")
}

/// A fresh project from the template, locked against this checkout, with [`WORKER`] as its source. Harness health:
/// `cargo` answers and `new` succeeds; otherwise the test is the harness's failure, not the tool's.
fn project(parent: &Path) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let _ = std::fs::remove_dir_all(parent);
    std::fs::create_dir_all(parent).unwrap();
    let out = Command::new(BIN)
        .args(["new", "demo-committed", "--dir"])
        .arg(parent)
        .arg("--sdk-path")
        .arg(SDK)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "harness: new failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let p = parent.join("demo-committed");
    std::fs::write(p.join("src/main.rs"), WORKER).unwrap();
    p
}

fn invoke(project: &Path, extra: &[&str]) -> (i32, Value, String) {
    let out = Command::new(BIN)
        .args(["dev", "--invoke", "object.committed", "--dir"])
        .arg(project)
        .args(["--bucket", "b1", "--key", "k/1", "--size", "65536"])
        .args(extra)
        .env("CARGO_TARGET_DIR", shared_target())
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Replaces `exe` with `bytes` the way a rebuild does: a new file renamed over the old name (mode 0755).
fn replace(exe: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    let tmp = exe.with_extension("swap");
    std::fs::write(&tmp, bytes).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&tmp, exe).unwrap();
}

/// Kills `dev --serve` when the test ends, pass or fail.
struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn an_object_committed_observer_acks_with_dataset_id_and_errs_without() {
    let parent = std::env::temp_dir().join(format!("nvstx-dev-committed-{}", std::process::id()));
    let p = project(&parent);
    // ALLOW: dev --invoke delivers the event and the observer acknowledges it
    let (code, j, err) = invoke(&p, &["--meta", "dataset-id=ds-7"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(j["hook"], "object.committed");
    assert_eq!(j["result"]["outcome"], "ack");
    assert_eq!(j["label"], LABEL);
    // DENY: without dataset-id the observer's author error fails the run (EXT_HOOK_ERROR), never an ack
    let (code, j, err) = invoke(&p, &["--meta", "owner=team-a"]);
    assert_ne!(code, 0, "an author error is no ack: {j}");
    assert!(err.contains("EXT_HOOK_ERROR"), "{err}");

    // dev --serve: the client storage runs after an acknowledged PUT. It serves a copy of the worker the runs above
    // built, in a directory of this test's own, so the swap below touches no other test's build
    let wdir = parent.join("w");
    std::fs::create_dir_all(&wdir).unwrap();
    let exe = wdir.join("demo-committed");
    std::fs::copy(shared_target().join("debug/demo-committed"), &exe).unwrap();
    let sock = parent.join("gate.sock");
    // the serve log is kept: the first-launch pin's refusal (below) is read from it
    let serve_log = parent.join("serve.stderr");
    let mut child = Command::new(BIN)
        .arg("dev")
        .arg("--worker")
        .arg(&exe)
        .arg("--serve")
        .arg(&sock)
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(&serve_log).unwrap())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _serving = Serving(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    let hex = ready["release_digest"].as_str().unwrap();
    let mut release_digest = [0u8; 32];
    for (i, b) in release_digest.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let gate = DevGate::new(DevGateConfig {
        socket: sock.clone(),
        release_digest,
        provider_uid: u32::try_from(ready["provider_uid"].as_u64().unwrap()).unwrap(),
    });
    let committed = HookId::from_name("object.committed").unwrap();
    let with: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-7")];
    let without: [(&[u8], &[u8]); 1] = [(b"owner", b"team-a")];
    let event = |md| CommittedView {
        bucket: b"b1",
        key: b"k/1",
        size: 65536,
        content_type: b"text/csv",
        user_metadata: md,
    };
    // ALLOW: the served observer acknowledges
    assert_eq!(
        gate.committed(1, committed, event(&with), DEADLINE),
        Ok(None)
    );
    // DENY: its author error reaches the host as a hook error, never an ack
    assert_eq!(
        gate.committed(2, committed, event(&without), DEADLINE),
        Err(ExtError::HookError)
    );
    // the author error left the session usable: the same session still answers put.admit
    let put_admit = HookId::from_name("put.admit").unwrap();
    assert_eq!(
        gate.gate(
            3,
            put_admit,
            MetadataView {
                content_type: b"text/csv",
                user_metadata: &with,
            },
            DEADLINE
        ),
        Ok(GateOutcome::Continue)
    );

    // WP-D1-07 task 5 slice 2 (the XO's condition): storage delivers object.committed on a session of its own. While
    // a wedged observer holds that session (and its worker) for its whole deadline, put.admit on the gate's session
    // still answers ALLOW and DENY at once
    let observer = DevGate::new(DevGateConfig {
        socket: sock.clone(),
        release_digest,
        provider_uid: u32::try_from(ready["provider_uid"].as_u64().unwrap()).unwrap(),
    });
    let hung = std::thread::spawn(move || {
        let r = observer.committed(
            4,
            committed,
            CommittedView {
                bucket: b"b1",
                key: b"hang",
                size: 1,
                content_type: b"",
                user_metadata: &[],
            },
            DEADLINE,
        );
        (r, std::time::Instant::now(), observer)
    });
    // the observer is in its loop (well before its deadline) when the gates are asked
    std::thread::sleep(Duration::from_millis(500));
    let fast = Duration::from_secs(1);
    let t = std::time::Instant::now();
    let allow = gate.gate(
        5,
        put_admit,
        MetadataView {
            content_type: b"text/csv",
            user_metadata: &with,
        },
        DEADLINE,
    );
    let allow_took = t.elapsed();
    let t = std::time::Instant::now();
    let deny = gate.gate(
        6,
        put_admit,
        MetadataView {
            content_type: b"text/csv",
            user_metadata: &without,
        },
        DEADLINE,
    );
    let deny_took = t.elapsed();
    let gates_done = std::time::Instant::now();
    let (observed, observer_done, observer) = hung.join().unwrap();
    assert_eq!(allow, Ok(GateOutcome::Continue));
    assert!(
        allow_took < fast,
        "ALLOW waited {allow_took:?} on the observer"
    );
    assert!(
        matches!(deny, Ok(GateOutcome::Deny { .. })),
        "DENY: {deny:?}"
    );
    assert!(
        deny_took < fast,
        "DENY waited {deny_took:?} on the observer"
    );
    // both gates were answered while the observer was still wedged (it gives up only at the served worker's 2 s
    // deadline), and a wedged observer is never an ack
    assert!(
        gates_done < observer_done,
        "the gates finished after the observer gave up"
    );
    // slice 2: typed, so the host sees why (still a failure, never an ack)
    assert_eq!(observed, Err(ExtError::HookTimeout), "a wedged observer");

    // WP-D1-07 task 7: the wedged worker is never asked again. On the same host session, the next event is
    // acknowledged by a fresh worker process (before this, the session stayed broken until `dev --serve` restarted)
    assert_eq!(
        observer.committed(7, committed, event(&with), DEADLINE),
        Ok(None)
    );
    // a crashing observer: its event fails (never an ack), and the session's next event is acknowledged by a fresh
    // worker
    let boom = CommittedView {
        bucket: b"b1",
        key: b"boom",
        size: 1,
        content_type: b"",
        user_metadata: &[],
    };
    let crashed = observer.committed(8, committed, boom, DEADLINE);
    assert_eq!(crashed, Err(ExtError::WorkerCrashed), "a crashed observer");
    assert_eq!(
        observer.committed(9, committed, event(&with), DEADLINE),
        Ok(None)
    );
    // and the gate's own session never noticed
    assert_eq!(
        gate.gate(
            10,
            put_admit,
            MetadataView {
                content_type: b"text/csv",
                user_metadata: &with,
            },
            DEADLINE
        ),
        Ok(GateOutcome::Continue)
    );

    // WP-D1-07 task 7 slice 2 (the XO's M1): the executable is replaced on disk between the session's HELLO and its
    // relaunch, by other bytes that are themselves a working worker (the release plus one byte). DENY: the relaunch
    // is refused, so the swapped bytes never answer, and the gate stays closed
    let original = std::fs::read(&exe).unwrap();
    let mut swapped = original.clone();
    swapped.push(0);
    replace(&exe, &swapped);
    assert_eq!(
        observer.committed(11, committed, boom, DEADLINE),
        Err(ExtError::WorkerCrashed)
    );
    for id in [12, 13] {
        assert_eq!(
            observer.committed(id, committed, event(&with), DEADLINE),
            Err(ExtError::ProviderUnavailable),
            "dispatch {id}: a relaunch of other bytes answered"
        );
    }
    // the gate's own session, whose worker never failed, still answers
    assert_eq!(
        gate.gate(
            14,
            put_admit,
            MetadataView {
                content_type: b"text/csv",
                user_metadata: &with,
            },
            DEADLINE
        ),
        Ok(GateOutcome::Continue)
    );
    // ALLOW twin: the pinned release back in place relaunches and acknowledges, within the relaunch backoff
    replace(&exe, &original);
    let restored = std::time::Instant::now();
    let mut id = 15;
    let acked = loop {
        let r = observer.committed(id, committed, event(&with), DEADLINE);
        if r.is_ok() || restored.elapsed() > Duration::from_secs(12) {
            break r;
        }
        assert_eq!(r, Err(ExtError::ProviderUnavailable), "dispatch {id}");
        id += 1;
        std::thread::sleep(Duration::from_millis(150));
    };
    assert_eq!(
        acked,
        Ok(None),
        "the pinned release never relaunched ({:?})",
        restored.elapsed()
    );

    // #1288 M1 (the XO's follow-up): a NEW host session's first worker runs only the release the ready line announced.
    // DENY: with other bytes on disk, a new session gets no worker (its HELLO never comes, so the gate fails closed),
    // and the serve log names the pre-spawn refusal, `DigestMismatch`, which only the pin check answers: a spawned
    // worker of other bytes would have been refused at HELLO by the host instead, and logged nothing of the kind
    let new_session = || {
        DevGate::new(DevGateConfig {
            socket: sock.clone(),
            release_digest,
            provider_uid: u32::try_from(ready["provider_uid"].as_u64().unwrap()).unwrap(),
        })
    };
    let refusals = |log: &str| log.matches("DigestMismatch").count();
    let before = refusals(&std::fs::read_to_string(&serve_log).unwrap());
    replace(&exe, &swapped);
    assert_eq!(
        new_session().committed(id + 1, committed, event(&with), DEADLINE),
        Err(ExtError::ProviderUnavailable),
        "a new session's first worker ran other bytes"
    );
    let log = std::fs::read_to_string(&serve_log).unwrap();
    assert_eq!(
        refusals(&log),
        before + 1,
        "the first launch was not refused before the spawn: {log}"
    );
    // ALLOW: the announced release back on disk, a new session's first worker acknowledges
    replace(&exe, &original);
    assert_eq!(
        new_session().committed(id + 2, committed, event(&with), DEADLINE),
        Ok(None)
    );

    drop(gate);
    drop(_serving);
    let _ = std::fs::remove_dir_all(&parent);
}
