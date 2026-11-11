//! WP-D2-03 task 3: a `multipart.part-ready` gate written with the SDK (`#[hook("multipart.part-ready")]`,
//! `&PartContext`, `Decision`), on a real scaffolded project, served by `nv-stx-plugin dev --serve` and asked by the
//! very client a bed's nv-stx-storage runs before each part commit (`nv_stx_dev_gate::DevGate::part`,
//! `nv-stx.dev-gate.v1` minor 4). M1 sends no part bytes. The worker answers on the part's identity and length, and a
//! crashed worker fails closed. Local development, never isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_dev_gate::{DevGate, DevGateConfig};
use nv_stx_extension_api::dispatch::PartView;
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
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

/// The worker under test: a part gate that refuses a non-final-sized part below 5 MiB and checks what it was shown.
const WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("multipart.part-ready")]
fn part(p: &PartContext) -> Decision {
    if p.upload_id() == "boom" {
        panic!("the gate crashed");
    }
    if p.key().is_empty() || p.bucket().is_empty() || p.part_number() == 0 {
        return Decision::deny("unexpected part");
    }
    if p.size() < 5 << 20 {
        Decision::deny("part below 5 MiB")
    } else {
        Decision::Continue
    }
}

nv_stx_plugin_sdk::plugin!("demo-part-ready", part);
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
        .args(["new", "demo-part-ready", "--dir"])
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
    let p = parent.join("demo-part-ready");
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
fn a_served_part_ready_gate_answers_on_the_part_and_fails_closed() {
    let parent = std::env::temp_dir().join(format!("nvstx-dev-part-ready-{}", std::process::id()));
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
    let hook = HookId::from_name("multipart.part-ready").unwrap();
    let op = std::cell::Cell::new(0u128);
    let next = || {
        op.set(op.get() + 1);
        op.get()
    };
    let part = |upload_id: &'static [u8], part_number: u16, size: u64| PartView {
        bucket: b"bk_test",
        key: b"k/1",
        upload_id,
        part_number,
        size,
    };
    let ask = |v| gate.part(next(), hook, v, DEADLINE);

    // ALLOW: a 5 MiB part continues
    assert_eq!(ask(part(b"up_1", 1, 5 << 20)), Ok(GateOutcome::Continue));
    // DENY: the gate answers on the part it was shown
    assert!(
        matches!(ask(part(b"up_1", 2, 1024)), Ok(GateOutcome::Deny { ref reason, .. }) if reason.as_str().contains("5 MiB")),
    );
    // DENY: a part number outside 1..=10000 is refused before the worker sees it, never a pass
    let bad = ask(part(b"up_1", 0, 5 << 20));
    assert!(matches!(bad, Err(ExtError::ProviderUnavailable)), "{bad:?}");
    // DENY (XO HIGH, fail closed): a HELLO that fails the host's checks (a release digest that is not the served
    // worker's, or another account) is ProviderUnavailable, the code storage refuses even for an optional gate
    let uid = u32::try_from(ready["provider_uid"].as_u64().unwrap()).unwrap();
    let mut other_digest = release_digest;
    other_digest[0] ^= 0xFF;
    for (digest, provider_uid) in [(other_digest, uid), (release_digest, uid.wrapping_add(1))] {
        let impostor = DevGate::new(DevGateConfig {
            socket: parent.join("gate.sock"),
            release_digest: digest,
            provider_uid,
        });
        assert_eq!(
            impostor.part(next(), hook, part(b"up_1", 1, 5 << 20), DEADLINE),
            Err(ExtError::ProviderUnavailable)
        );
    }
    // a lost worker: typed, and the next part is answered by a fresh worker
    assert_eq!(ask(part(b"boom", 1, 5 << 20)), Err(ExtError::WorkerCrashed));
    assert_eq!(ask(part(b"up_1", 3, 5 << 20)), Ok(GateOutcome::Continue));
    let _ = std::fs::remove_dir_all(&parent);
}
