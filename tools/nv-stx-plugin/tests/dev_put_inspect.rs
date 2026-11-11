//! WP-D2-03 task 3: a `put.inspect` gate written with the SDK (`#[hook("put.inspect")]`, `&WindowContext`,
//! `Decision`), on a real scaffolded project, served by `nv-stx-plugin dev --serve` and asked by the very client a
//! bed's nv-stx-storage runs at W2 (`nv_stx_dev_gate::DevGate::inspect`, `nv-stx.dev-gate.v1` minor 3). The window
//! crosses `nvpv/1` as SEAM-16 §3.19.5's one named exception (one window, at most `INSPECT_WINDOW_MAX` bytes, with its
//! length and SHA-256) and reaches the worker as `nvwk/1` INVOKE + StreamWindow + DATA. The gate sees the bytes and
//! answers on them; a digest that is not the window's and a window over the bound are refused, never inspected or
//! truncated. Local development, never isolation or performance evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_dev_gate::{DevGate, DevGateConfig};
use nv_stx_extension_api::dispatch::WindowView;
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::provider_channel::dev_gate::INSPECT_WINDOW_MAX;
use nv_stx_package::sha256;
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
const DEADLINE: Duration = Duration::from_secs(5);

/// The worker under test: a content gate that vetoes a window carrying a marker and checks what it was shown.
const WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("put.inspect")]
fn inspect(w: &WindowContext) -> Decision {
    if w.offset() != 0 || w.content_type() != "text/plain" || w.key().is_empty() {
        return Decision::deny("unexpected window");
    }
    if w.bytes().windows(6).any(|b| b == b"VIRUS!") {
        return Decision::deny("marker found");
    }
    // the window is all of a small object, or the first 64 KiB of a large one
    let whole = w.eos() && w.bytes().len() as u64 == w.size();
    let first = !w.eos() && w.size() > w.bytes().len() as u64;
    if whole || first {
        Decision::Continue
    } else {
        Decision::deny("window does not match its object")
    }
}

nv_stx_plugin_sdk::plugin!("demo-put-inspect", inspect);
"#;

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
        .args(["new", "demo-put-inspect", "--dir"])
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
    let p = parent.join("demo-put-inspect");
    std::fs::write(p.join("src/main.rs"), WORKER).unwrap();
    p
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
fn a_served_put_inspect_gate_sees_the_window_and_refuses_a_forged_or_oversize_one() {
    let parent = std::env::temp_dir().join(format!("nvstx-dev-put-inspect-{}", std::process::id()));
    let p = project(&parent);
    let sock = parent.join("gate.sock");
    let mut child = Command::new(BIN)
        .arg("dev")
        .arg("--dir")
        .arg(&p)
        .arg("--serve")
        .arg(&sock)
        .env(
            "CARGO_TARGET_DIR",
            Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target"),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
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
        socket: sock,
        release_digest,
        provider_uid: u32::try_from(ready["provider_uid"].as_u64().unwrap()).unwrap(),
    });
    let hook = HookId::from_name("put.inspect").unwrap();
    let op = std::cell::Cell::new(0u128);
    let next = || {
        op.set(op.get() + 1);
        op.get()
    };
    let view = |bytes: &'static [u8], size: u64, eos: bool, sha256: [u8; 32]| WindowView {
        bucket: b"bk_test",
        key: b"k/1",
        size,
        content_type: b"text/plain",
        user_metadata: &[],
        offset: 0,
        eos,
        bytes,
        sha256,
    };
    let ask = |v| gate.inspect(next(), hook, v, DEADLINE);

    // ALLOW: a whole small object, and the first window of a large one at the bound (64 KiB)
    let small: &'static [u8] = b"hello, world";
    assert_eq!(
        ask(view(small, 12, true, sha256(small))),
        Ok(GateOutcome::Continue)
    );
    let big: &'static [u8] = Box::leak(vec![b'a'; INSPECT_WINDOW_MAX].into_boxed_slice());
    assert_eq!(
        ask(view(big, 1 << 30, false, sha256(big))),
        Ok(GateOutcome::Continue)
    );
    // ALLOW: a 0-byte PUT's one empty window (storage sends it at StreamEnd) reaches the worker and is answered
    assert_eq!(
        ask(view(b"", 0, true, sha256(b""))),
        Ok(GateOutcome::Continue)
    );
    // DENY: the gate answers on the bytes it was shown
    let bad: &'static [u8] = b"xx VIRUS! xx";
    assert!(
        matches!(ask(view(bad, 12, true, sha256(bad))), Ok(GateOutcome::Deny { ref reason, .. }) if reason.as_str().contains("marker")),
    );
    // DENY: a window whose digest is not its bytes' is refused before the worker sees it, never a pass
    let forged = ask(view(small, 12, true, sha256(bad)));
    assert!(
        matches!(forged, Err(ExtError::ProviderUnavailable)),
        "{forged:?}"
    );
    // DENY: a window over the bound is refused before it is sent, never truncated
    let over: &'static [u8] = Box::leak(vec![b'a'; INSPECT_WINDOW_MAX + 1].into_boxed_slice());
    assert_eq!(
        ask(view(over, 1 << 30, false, sha256(over))),
        Err(ExtError::HookError)
    );
    // PRESERVE: the session still serves after the refusals
    assert_eq!(
        ask(view(small, 12, true, sha256(small))),
        Ok(GateOutcome::Continue)
    );
    let _ = std::fs::remove_dir_all(&parent);
}
