//! WP-D1-07 slice 2: `nv-stx-plugin dev --serve <socket>` on a real scaffolded project, through the built binary, asked
//! by the very client a bed's nv-stx-storage runs for put.admit (`nv_stx_dev_gate::DevGate`, nvpv/1
//! `nv-stx.dev-gate.v1`, SEAM-16 §3.19.5). The template's `put.admit` requires `dataset-id`, so the pair is: with it the
//! gate continues (ALLOW), without it the gate denies (DENY). Local development, never isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_dev_gate::{DevGate, DevGateConfig};
use nv_stx_extension_api::dispatch::MetadataView;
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
const LABEL: &str = "local development, never isolation evidence";
const DEADLINE: Duration = Duration::from_secs(5);

/// A fresh project from the template, locked against this checkout. Harness health: `cargo` answers and `new`
/// succeeds; otherwise the test is the harness's failure, not the tool's.
fn scaffold(parent: &Path) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let out = Command::new(BIN)
        .args(["new", "demo-dev-serve", "--dir"])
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
    parent.join("demo-dev-serve")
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
fn dev_serve_answers_storage_s_put_admit_continue_with_dataset_id_and_deny_without() {
    let parent = std::env::temp_dir().join(format!("nvstx-dev-serve-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let project = scaffold(&parent);
    let sock = parent.join("gate.sock");
    let mut child = Command::new(BIN)
        .arg("dev")
        .arg("--dir")
        .arg(&project)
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
    // the one ready line: label, socket, the worker's digest and the account, the values storage's [dev_gate] takes
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    assert_eq!(ready["label"], LABEL);
    assert_eq!(ready["socket"], sock.display().to_string());
    let hex = ready["release_digest"].as_str().unwrap();
    assert_eq!(hex.len(), 64, "{ready}");
    let mut release_digest = [0u8; 32];
    for (i, b) in release_digest.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let provider_uid = u32::try_from(ready["provider_uid"].as_u64().unwrap()).unwrap();
    let gate = DevGate::new(DevGateConfig {
        socket: sock.clone(),
        release_digest,
        provider_uid,
    });
    let put_admit = HookId::from_name("put.admit").unwrap();
    // ALLOW: the worker's gate continues when the metadata is there
    let with: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-7")];
    assert_eq!(
        gate.gate(
            1,
            put_admit,
            MetadataView {
                content_type: b"text/csv",
                user_metadata: &with
            },
            DEADLINE
        ),
        Ok(GateOutcome::Continue)
    );
    // DENY: the same served worker denies without it, with the template's own reason
    let without: [(&[u8], &[u8]); 1] = [(b"owner", b"team-a")];
    match gate.gate(
        2,
        put_admit,
        MetadataView {
            content_type: b"text/csv",
            user_metadata: &without,
        },
        DEADLINE,
    ) {
        Ok(GateOutcome::Deny { reason, code }) => {
            assert_eq!(reason.as_str(), "dataset-id metadata is required");
            // the template's plain deny carries no code (WP-D2-02 slice 6)
            assert_eq!(code, None);
        }
        other => panic!("a PUT without dataset-id must be denied: {other:?}"),
    }
    // DENY: a host that pins another release is refused at HELLO, never answered (a real digest: all zeros names no
    // release and is refused before any connection, as EXT_PROVIDER_MISSING)
    let other = DevGate::new(DevGateConfig {
        socket: sock.clone(),
        release_digest: [0x01; 32],
        provider_uid,
    });
    drop(gate);
    assert_eq!(
        other.gate(
            3,
            put_admit,
            MetadataView {
                content_type: b"",
                user_metadata: &with
            },
            DEADLINE
        ),
        Err(ExtError::ProviderUnavailable)
    );
    drop(other);
    // the built worker, run again with --worker (a host with no cargo): same executable, so the same release digest
    let worker = PathBuf::from(ready["worker"].as_str().unwrap());
    // DENY: a second instance on the first one's live socket fails to bind and leaves that socket in place
    let out = Command::new(BIN)
        .args(["dev", "--worker"])
        .arg(&worker)
        .arg("--serve")
        .arg(&sock)
        .output()
        .unwrap();
    assert_ne!(
        out.status.code(),
        Some(0),
        "a bound path is never taken over"
    );
    assert!(sock.exists(), "the first instance's socket was unlinked");
    let again = DevGate::new(DevGateConfig {
        socket: sock.clone(),
        release_digest,
        provider_uid,
    });
    let view = MetadataView {
        content_type: b"text/csv",
        user_metadata: &with,
    };
    assert_eq!(
        again.gate(4, put_admit, view, DEADLINE),
        Ok(GateOutcome::Continue)
    );
    drop(again);
    // ALLOW: --worker serves on a fresh socket with the same digest, and answers the same gate
    let sock2 = parent.join("gate2.sock");
    let mut child = Command::new(BIN)
        .args(["dev", "--worker"])
        .arg(&worker)
        .arg("--serve")
        .arg(&sock2)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _serving2 = Serving(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let ready2: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    assert_eq!(ready2["release_digest"], ready["release_digest"]);
    let second = DevGate::new(DevGateConfig {
        socket: sock2,
        release_digest,
        provider_uid,
    });
    assert_eq!(
        second.gate(5, put_admit, view, DEADLINE),
        Ok(GateOutcome::Continue)
    );
    drop(second);
    drop(_serving2);
    drop(_serving);
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn dev_serve_refuses_a_missing_project_before_binding() {
    let missing = std::env::temp_dir().join(format!("nvstx-dev-serve-none-{}", std::process::id()));
    let out = Command::new(BIN)
        .args(["dev", "--dir"])
        .arg(&missing)
        .args(["--serve", "/nonexistent-dir/gate.sock"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(5),
        "a missing project is not found (SEAM-20 §3.26): {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
