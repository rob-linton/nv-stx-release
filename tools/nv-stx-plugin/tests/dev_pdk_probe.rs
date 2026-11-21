//! WP-D1-08: the PDK probe plugin `plugins/pdk-probe`, the checked-in first-party plugin, built and invoked by the
//! real `nv-stx-plugin dev` binary from its own directory in the nested `plugins/` workspace (its committed lockfile,
//! `--offline --locked`). Each hook has an ALLOW and a DENY: `put.admit` continues with `probe-id` and denies without
//! it; `object.committed` acknowledges with `probe-id` and answers an author error (`EXT_HOOK_ERROR`) without it.
//! Exit 0 is a SEAM-20 §3.26 literal. Local development, never isolation evidence.
//!
//! WP-D1-08 task 3 (S2.8): the probe packs (its author manifest `plugins/pdk-probe/nv-stx-plugin.toml` declares both
//! hooks, `log.emit`, `metric.emit` and one counter), and its `object.committed` observer emits that counter and one
//! bounded log line, which the host accepts; an undeclared metric name, or a host that grants neither capability, is
//! refused without failing the observer.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_extension::sandbox::local_dev::{
    self, CommittedInput, DeclaredMetric, HookId, MetricKind,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const PROBE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../plugins/pdk-probe");
const LABEL: &str = "local development, never isolation evidence";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-pdk-probe-target")
}

/// `dev --dir plugins/pdk-probe <extra>`. Harness health: `cargo` answers and the probe's manifest exists;
/// otherwise the test is the harness's failure, not the tool's.
fn dev(extra: &[&str]) -> (i32, Value, String) {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    assert!(
        Path::new(PROBE).join("Cargo.toml").is_file(),
        "harness: {PROBE}/Cargo.toml is missing (NO DATA)"
    );
    let out = Command::new(BIN)
        .arg("dev")
        .arg("--dir")
        .arg(PROBE)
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

#[test]
fn the_pdk_probe_gates_put_admit_on_probe_id() {
    // ALLOW: with probe-id the gate continues
    let (code, j, err) = dev(&["--invoke", "put.admit", "--meta", "probe-id=p-1"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["label"], LABEL);
    assert_eq!(j["hook"], "put.admit");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    // DENY: without it the gate denies with the probe's reason
    let (code, j, err) = dev(&["--invoke", "put.admit", "--meta", "dataset-id=ds-7"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(j["result"]["reason"], "probe-id metadata is required");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
}

#[test]
fn the_pdk_probe_acknowledges_object_committed_only_with_probe_id() {
    let committed = |meta: &str| {
        dev(&[
            "--invoke",
            "object.committed",
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            "4096",
            "--meta",
            meta,
        ])
    };
    // ALLOW: with probe-id the observer acknowledges
    let (code, j, err) = committed("probe-id=p-1");
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["hook"], "object.committed");
    assert_eq!(j["result"]["outcome"], "ack", "{j}");
    assert_eq!(j["label"], LABEL);
    // DENY: without it the observer's author error fails the run, never an ack
    let (code, j, err) = committed("owner=team-a");
    assert_ne!(code, 0, "an author error is no ack: {j}");
    assert!(err.contains("EXT_HOOK_ERROR"), "{err}");
}

/// The built `nv-stx-pdk-probe` executable under the shared target directory (built by `dev`).
fn probe_binary() -> PathBuf {
    fn walk(d: &Path, depth: u8) -> Option<PathBuf> {
        for e in std::fs::read_dir(d).ok()?.flatten() {
            let p = e.path();
            if p.file_name().is_some_and(|n| n == "nv-stx-pdk-probe") && p.is_file() {
                return Some(p);
            }
            if depth > 0
                && p.is_dir()
                && let Some(f) = walk(&p, depth - 1)
            {
                return Some(f);
            }
        }
        None
    }
    walk(&shared_target(), 3).expect("harness: dev built no nv-stx-pdk-probe (NO DATA)")
}

/// WP-D1-08 task 2 (C1): the real pdk-probe worker, built by `dev`, carries exactly one `#[config]` schema after its
/// marker, equal to the probe's settings, and the agent's own V9 lint (`nv_stx_mgmt_api::pcfg`) admits the packed
/// descriptor that wraps it. The marker and the expected schema are spelled here, independently of the macro and of
/// `pack`. DENY controls: the same lint refuses the descriptor once the schema carries a keyword outside the subset,
/// or a step size of zero on the stepped `max_id_len` (S2.8).
#[test]
fn the_pdk_probe_worker_carries_its_settings_schema() {
    let (code, j, err) = dev(&["--invoke", "put.admit", "--meta", "probe-id=p-1"]);
    assert_eq!(code, 0, "{err}\n{j}");
    let bin = std::fs::read(probe_binary()).unwrap();
    let magic: &[u8] = b"\0nv-stx-plugin-config-schema/v1\0";
    let hits: Vec<usize> = bin
        .windows(magic.len())
        .enumerate()
        .filter(|(_, w)| *w == magic)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(hits.len(), 1, "exactly one embedded schema");
    let at = hits[0] + magic.len();
    let len = u32::from_le_bytes(bin[at..at + 4].try_into().unwrap()) as usize;
    let schema = &bin[at + 4..at + 4 + len];
    let expected = concat!(
        r#"{"additionalProperties":false,"properties":{"#,
        r#""max_id_len":{"maximum":256,"minimum":4,"type":"integer","#,
        r#""x-nv-stx-step":{"base":"4","size":"4"}},"#,
        r#""mode":{"enum":["enforce","observe"],"maxLength":7,"type":"string"},"#,
        r#""probe_key":{"maxLength":64,"type":"string"}},"#,
        r#""required":["max_id_len","mode"],"type":"object"}"#
    );
    assert_eq!(std::str::from_utf8(schema).unwrap(), expected);
    let descriptor = |schema: Value| {
        serde_json::json!({
            "descriptor_version": "1", "schema_version": "1",
            "schema_digest": format!("sha256:{}", "0".repeat(64)), "package_id": "pdk-probe",
            "required_features": [], "scopes": [{"scope": "bucket_binding", "schema": schema}],
            "fields": [], "callbacks": [], "configless": false,
        })
    };
    let mut s: Value = serde_json::from_slice(schema).unwrap();
    let lint = |d: &Value| nv_stx_mgmt_api::pcfg::lint_packed_descriptor(1024, d, "pdk-probe");
    assert_eq!(lint(&descriptor(s.clone())), Ok(()));
    // S2.8 (WP-D1-08 task 2): the stepped integer is admitted for its step, not in spite of it: the lint refuses the
    // same node with a step size of zero
    let mut zero = s.clone();
    zero["properties"]["max_id_len"]["x-nv-stx-step"]["size"] = Value::from("0");
    assert!(lint(&descriptor(zero)).is_err(), "a step size of zero");
    s["properties"]["probe_key"]["pattern"] = Value::from("^p-");
    assert!(
        lint(&descriptor(s)).is_err(),
        "a keyword outside the subset"
    );
}

/// The probe's one approved metric and log message, spelled here independently of `plugins/pdk-probe`.
const COUNTER: &str = "objects_committed";
const LOG_MESSAGE: &str = "pdk-probe observed a committed object";

/// `nv-stx-plugin <args>`: its exit code, stdout as JSON (or `Null`) and stderr.
fn tool(args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(BIN)
        .args(args)
        .env("CARGO_TARGET_DIR", shared_target())
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `pack --dir plugins/pdk-probe --check`: the extension object `pack` derives from the probe's author manifest.
fn pack_check() -> Value {
    assert!(
        Path::new(PROBE).join("Cargo.toml").is_file(),
        "harness: {PROBE}/Cargo.toml is missing (NO DATA)"
    );
    let (code, j, err) = tool(&["pack", "--dir", PROBE, "--check"]);
    assert_eq!(code, 0, "{err}\n{j}");
    j
}

/// WP-D1-08 task 3, pre-build half of "pdk-probe packs": `pack --check` derives the probe's extension with both
/// hooks (the gate required, the observer optional), the two telemetry capabilities and exactly one declared counter,
/// and the V10 projection and V12 text rules admit it. On main before S2.8 the probe had no `nv-stx-plugin.toml` and
/// this exited 5 (`not_found`).
#[test]
fn the_pdk_probe_pack_check_declares_both_hooks_its_telemetry_and_one_counter() {
    let j = pack_check();
    let ext = &j["extension"];
    let hooks: Vec<(&str, bool)> = ext["hooks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            (
                h["hook"].as_str().unwrap(),
                h["required"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        hooks,
        [("object.committed", false), ("put.admit", true)],
        "{ext}"
    );
    let caps: Vec<&str> = ext["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(caps, ["log.emit", "metric.emit"], "{ext}");
    let metrics = ext["metrics"].as_array().unwrap();
    assert_eq!(metrics.len(), 1, "{ext}");
    assert_eq!(
        (metrics[0]["name"].as_str(), metrics[0]["kind"].as_str()),
        (Some(COUNTER), Some("counter"))
    );
    assert_eq!(
        j["privileges"]["capabilities"],
        serde_json::json!(["log.emit", "metric.emit"]),
        "{j}"
    );
}

/// One event the host emitted in this process.
#[derive(Clone, Debug)]
struct Captured {
    target: String,
    level: tracing::Level,
    fields: BTreeMap<String, String>,
}

/// A minimal `tracing` subscriber that keeps every event: the broker's accepted plugin metrics (target
/// `nvstx.plugin.metric`) and plugin logs (target `nvstx_plugin`) are its own record of what it accepted.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<Captured>>>);

impl Capture {
    fn events(&self, target: &str) -> Vec<Captured> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.target == target)
            .cloned()
            .collect()
    }
}

struct Fields<'a>(&'a mut BTreeMap<String, String>);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        self.0.insert(f.name().to_owned(), format!("{v:?}"));
    }
    fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
        self.0.insert(f.name().to_owned(), v.to_owned());
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut fields = BTreeMap::new();
        e.record(&mut Fields(&mut fields));
        self.0.lock().unwrap().push(Captured {
            target: e.metadata().target().to_owned(),
            level: *e.metadata().level(),
            fields,
        });
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// What one `object.committed` delivery to the dev-built probe gave: the observer's answer (`Ok` is its ack, else the
/// EXT code) and the plugin-metric and plugin-log events the host emitted.
struct Observed {
    answer: Result<(), &'static str>,
    metrics: Vec<Captured>,
    logs: Vec<Captured>,
}

/// Delivers one committed object with `probe-id` to the probe worker `exe` under the local-development launch, the
/// way `dev --invoke object.committed` does (`local_dev`): `grant` as the requested capabilities and `metrics` as the
/// binding's approved set (`None`: none declared).
fn observe(
    exe: &Path,
    tag: &str,
    grant: &[String],
    metrics: Option<Vec<DeclaredMetric>>,
) -> Observed {
    use std::os::unix::fs::DirBuilderExt;
    let scratch = std::env::temp_dir().join(format!(
        "nvstx-pdk-probe-observe-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch)
        .unwrap();
    let cap = Capture::default();
    let answer = tracing::subscriber::with_default(cap.clone(), || {
        let mut w = local_dev::launch(exe, &scratch).unwrap();
        w.grant_requested(grant);
        if let Some(m) = metrics {
            w.set_metrics(local_dev::dev_metrics(m).unwrap());
        }
        let input = CommittedInput {
            bucket: "b1".to_owned(),
            key: "k/1".to_owned(),
            size: 4096,
            content_type: "application/octet-stream".to_owned(),
            user_metadata: BTreeMap::from([("probe-id".to_owned(), "p-1".to_owned())]),
            source_handle: Vec::new(),
            // S3.4 (#2109): not a job delivery
            job_handle: Vec::new(),
            output_grant: Vec::new(),
            version_seq: 0,
            version_kind: 0,
        };
        let hook = HookId::from_name("object.committed").unwrap();
        let answer = w.notify(hook, input, Duration::from_secs(2));
        w.finish(Duration::from_secs(2)).unwrap();
        answer.map_err(|e| e.code_name())
    });
    let _ = std::fs::remove_dir_all(&scratch);
    Observed {
        answer,
        metrics: cap.events("nvstx.plugin.metric"),
        logs: cap.events("nvstx_plugin"),
    }
}

/// WP-D1-08 task 3: the probe's `object.committed` observer emits its one approved counter and one bounded log line.
/// - ALLOW: `dev --invoke object.committed` (which grants what the manifest requests and approves its `[[metrics]]`)
///   acknowledges; the same delivery to the dev-built worker with that grant and set gives exactly one accepted
///   counter event (`objects_committed`, +1) and one INFO log line with the fixed message and only the `size` field.
/// - DENY: with an approved set that does not name `objects_committed`, the counter is refused (no metric event) and
///   the observer still acknowledges; with no grant at all (a host that offers neither capability) nothing is emitted
///   and the observer still acknowledges.
///
/// The oracle is the host's own events, read by a test subscriber, never the worker's answer.
#[test]
fn the_pdk_probe_observer_emits_one_approved_counter_and_one_bounded_log_line() {
    let (code, j, err) = dev(&[
        "--invoke",
        "object.committed",
        "--bucket",
        "b1",
        "--key",
        "k/1",
        "--size",
        "4096",
        "--meta",
        "probe-id=p-1",
    ]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "ack", "{j}");
    let exe = probe_binary();
    let ext = pack_check()["extension"].clone();
    let grant: Vec<String> = ext["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_owned())
        .collect();
    let declared: Vec<DeclaredMetric> = ext["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| DeclaredMetric {
            name: m["name"].as_str().unwrap().to_owned(),
            kind: match m["kind"].as_str() {
                Some("counter") => MetricKind::Counter,
                _ => MetricKind::Gauge,
            },
        })
        .collect();

    // ALLOW: the manifest's grant and approved set
    let o = observe(&exe, "allow", &grant, Some(declared));
    assert_eq!(o.answer, Ok(()));
    assert_eq!(o.metrics.len(), 1, "{:?}", o.metrics);
    let f = |e: &Captured, k: &str| e.fields.get(k).cloned();
    let m = &o.metrics[0];
    assert_eq!(f(m, "name").as_deref(), Some(COUNTER));
    assert_eq!(f(m, "kind").as_deref(), Some("counter"));
    assert_eq!(f(m, "value").as_deref(), Some("1"));
    assert_eq!(f(m, "refused").as_deref(), Some("0"));
    assert_eq!(o.logs.len(), 1, "{:?}", o.logs);
    let l = &o.logs[0];
    assert_eq!(l.level, tracing::Level::INFO);
    assert_eq!(f(l, "message").as_deref(), Some(LOG_MESSAGE));
    assert_eq!(f(l, "hook").as_deref(), Some("object.committed"));
    assert_eq!(f(l, "plugin_untrusted").as_deref(), Some("true"));
    assert_eq!(
        f(l, "plugin_fields").as_deref(),
        Some(r#"{"size": "4096"}"#)
    );

    // DENY: an approved set without the probe's name; the counter is refused, the log line and the ack stay
    let other = vec![DeclaredMetric {
        name: "objects_seen".to_owned(),
        kind: MetricKind::Counter,
    }];
    let o = observe(&exe, "undeclared", &grant, Some(other));
    assert_eq!(
        o.answer,
        Ok(()),
        "a refused counter never fails the observer"
    );
    assert!(
        o.metrics.is_empty(),
        "an undeclared name is never emitted: {:?}",
        o.metrics
    );
    assert_eq!(o.logs.len(), 1, "{:?}", o.logs);

    // DENY: no grant and no approved set; both calls are refused, nothing is emitted, the ack stays
    let o = observe(&exe, "ungranted", &[], None);
    assert_eq!(
        o.answer,
        Ok(()),
        "a refused log or counter never fails the observer"
    );
    assert!(
        o.metrics.is_empty() && o.logs.is_empty(),
        "{:?} {:?}",
        o.metrics,
        o.logs
    );
}

/// Copies `from` into `to`, leaving out `target/` and `.git`.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let name = e.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &to.join(&name));
        } else {
            std::fs::copy(e.path(), to.join(&name)).unwrap();
        }
    }
}

/// `pack` of a committed copy of `plugins/` with the SDK path made absolute (as `cp007_new_dev_test_pack.rs` does), since
/// `pack` needs a committed project (Q3) and the builder's tree has no `.git`, for `target` (the `--target` flags):
/// the scratch directory, the written `.nvx` and `pack`'s summary.
fn pack_probe(tag: &str, target: &[&str]) -> (PathBuf, PathBuf, Value) {
    let git = |dir: &Path, args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=test", "-c", "user.email=test@invalid"])
            .args(args)
            .status()
            .is_ok_and(|s| s.success())
    };
    let repo = std::fs::canonicalize(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")).unwrap();
    let t = std::env::temp_dir().join(format!("nvstx-pdk-probe-pack-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&t);
    let ws = t.join("plugins");
    copy_tree(&repo.join("plugins"), &ws);
    let sdk_rel = "path = \"../../crates/";
    let sdk_abs = format!("path = \"{}/crates/", repo.display());
    for e in std::fs::read_dir(&ws).unwrap() {
        let m = e.unwrap().path().join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&m) {
            std::fs::write(&m, text.replace(sdk_rel, &sdk_abs)).unwrap();
        }
    }
    assert!(
        git(&ws, &["init", "-q"])
            && git(&ws, &["add", "-A"])
            && git(&ws, &["commit", "-q", "-m", "plugins"]),
        "harness: could not commit the copy (NO DATA)"
    );
    let member = ws.join("pdk-probe");
    let nvx = t.join("pdk-probe.nvx");
    let mut args = vec!["pack", "--dir", member.to_str().unwrap()];
    args.extend_from_slice(target);
    args.extend_from_slice(&[
        "--kernel-min",
        "6.8",
        "--memory-bytes",
        "67108864",
        "--cpu-milli",
        "500",
        "--allow-cargo-offline",
        "-j",
        "2",
        "--out",
        nvx.to_str().unwrap(),
    ]);
    let (code, s, err) = tool(&args);
    assert_eq!(code, 0, "{err}\n{s}");
    (t, nvx, s)
}

/// WP-D1-08 task 3, build half of "pdk-probe packs": `pack` builds the probe, a member of the nested `plugins/`
/// workspace, into an aarch64 `.nvx` that the development-mode self-verify admits (`pack` writes nothing it refuses),
/// with the probe's own name and build record. It builds a real aarch64 artifact, so it runs only on the aarch64
/// builder.
#[cfg(target_arch = "aarch64")]
#[test]
fn the_pdk_probe_packs_an_aarch64_nvx_that_the_self_verify_admits() {
    let (t, nvx, s) = pack_probe("a64", &["--target", "aarch64-unknown-linux-gnu"]);
    assert_eq!(s["name"], "nv-stx-pdk-probe", "{s}");
    assert!(
        s["artifact_digest"].as_str().is_some_and(|d| !d.is_empty()),
        "{s}"
    );
    assert!(nvx.is_file() && std::fs::metadata(&nvx).unwrap().len() > 0);
    let r: nv_stx_testkit::build_record::BuildRecord =
        serde_json::from_slice(&std::fs::read(s["build"]["record"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(r.binary.elf_machine, "AArch64");
    assert!(!r.source.dirty);
    std::fs::remove_dir_all(&t).ok();
}

/// Every file of a verified package, by path, as the verifier streamed it.
#[derive(Default)]
struct Files {
    files: BTreeMap<String, Vec<u8>>,
    open: Option<String>,
}

impl nv_stx_package::verify::StagingSink for Files {
    fn begin_file(&mut self, path: &str, _size: u64) -> std::io::Result<()> {
        self.files.insert(path.to_owned(), Vec::new());
        self.open = Some(path.to_owned());
        Ok(())
    }
    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        let open = self.open.as_ref().expect("a file is open");
        self.files.get_mut(open).unwrap().extend_from_slice(data);
        Ok(())
    }
    fn end_file(&mut self) -> std::io::Result<()> {
        self.open = None;
        Ok(())
    }
}

/// S2.9b (N2): the probe packs both callbacks its author manifest declares. The written `.nvx` is read back through the
/// package verifier's target-independent steps (container, manifest, digests), so every file is the bytes `files[]`
/// pins: `manifest.json`'s `extension.callbacks` lists `probe_options` and `probe_validate`, each schema reference
/// naming a `files[]` entry with that entry's SHA-256 (the input the `bucket_binding` scope schema, the output its
/// kind's schema), and the packed descriptor's `callbacks` lists both for `bucket_binding` with digests equal to
/// `sha256:` + the hex SHA-256 of those same files' bytes, computed here. The agent's own V9 lint admits the descriptor.
/// The host's own architecture is packed: aarch64 for a card, x86_64 for a generic host.
#[test]
fn the_pdk_probe_packs_both_callbacks_into_its_manifest_and_descriptor() {
    #[cfg(target_arch = "aarch64")]
    let target = ["--target", "aarch64-unknown-linux-gnu"];
    #[cfg(not(target_arch = "aarch64"))]
    let target = [
        "--target",
        "x86_64-unknown-linux-gnu",
        "--deployment-profile",
        "generic-host",
    ];
    let (t, nvx, _) = pack_probe("callbacks", &target);
    let bytes = std::fs::read(&nvx).unwrap();
    let policy = nv_stx_package::PrecheckPolicy {
        mode: nv_stx_package::AdmissionMode::Development {
            epoch: std::num::NonZeroU64::MIN,
        },
        trust: None,
        now_unix_s: None,
        expected_digest: None,
        max_bytes: bytes.len() as u64,
    };
    let mut sink = Files::default();
    let pre = nv_stx_package::verify_target_independent(&bytes[..], &policy, &mut sink)
        .unwrap_or_else(|e| panic!("the packed probe does not read back: {e:?}"));
    let m = serde_json::to_value(&pre.manifest).unwrap();
    let listed: BTreeMap<&str, &str> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["path"].as_str().unwrap(), f["sha256"].as_str().unwrap()))
        .collect();
    let sha = |path: &str| {
        let b = sink
            .files
            .get(path)
            .unwrap_or_else(|| panic!("{path} is not in the package"));
        nv_stx_package::sha256(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    };
    let input = "config/schemas/bucket_binding.schema.json";
    let (vout, oout) = (
        "config/callbacks/validate.output.schema.json",
        "config/callbacks/options.output.schema.json",
    );
    let callbacks = m["extension"]["callbacks"].as_array().unwrap();
    let named: Vec<(&str, &str)> = callbacks
        .iter()
        .map(|c| (c["name"].as_str().unwrap(), c["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(
        named,
        [("probe_options", "options"), ("probe_validate", "validate")],
        "{m}"
    );
    for (c, out) in callbacks.iter().zip([oout, vout]) {
        for (r, path) in [(&c["input_schema"], input), (&c["output_schema"], out)] {
            assert_eq!(r["path"], path, "{c}");
            // the reference resolves to a files[] entry with the same digest, which is the file's own
            assert_eq!(listed.get(path).copied(), r["sha256"].as_str(), "{c}");
            assert_eq!(r["sha256"].as_str(), Some(sha(path).as_str()), "{c}");
        }
        assert_eq!(
            c["budget"],
            serde_json::json!({"cpu_ms": 200, "wall_ms": 2000, "memory_bytes": 67_108_864,
                               "output_bytes": 262_144})
        );
    }
    let descriptor_path = m["config"]["descriptor_path"].as_str().unwrap();
    let raw = &sink.files[descriptor_path];
    let d: Value = serde_json::from_slice(raw).unwrap();
    let digest = |p: &str| format!("sha256:{}", sha(p));
    assert_eq!(
        d["callbacks"],
        serde_json::json!([
            {"name": "probe_options", "kind": "options", "scope": "bucket_binding",
             "input_schema_digest": digest(input), "output_schema_digest": digest(oout),
             "dependencies": []},
            {"name": "probe_validate", "kind": "validate", "scope": "bucket_binding",
             "input_schema_digest": digest(input), "output_schema_digest": digest(vout),
             "dependencies": []},
        ]),
        "{d}"
    );
    assert_eq!(
        nv_stx_mgmt_api::pcfg::lint_packed_descriptor(raw.len(), &d, "nv-stx-pdk-probe"),
        Ok(())
    );
    std::fs::remove_dir_all(&t).ok();
}

/// S2.9b (N5): the probe's two callbacks through `nv-stx-plugin dev --callback`, on the real worker. ALLOW: `enforce`
/// with a `max_id_len` of 16 is valid; `mode`'s page is `enforce` then `observe`, narrowed by the search text. DENY:
/// `enforce` with 4 is invalid with the probe's fixed finding on `max_id_len`; another field's choices are an
/// unavailable resolver (exit 10), never an empty page. Exit numbers are SEAM-20 §3.26 literals.
#[test]
fn the_pdk_probe_answers_its_validate_and_options_callbacks() {
    let validate = |len: &str| {
        dev(&[
            "--callback",
            "config.validate",
            "--field",
            "mode",
            "--value",
            "\"enforce\"",
            "--field",
            "max_id_len",
            "--value",
            len,
        ])
    };
    // ALLOW
    let (code, j, err) = validate("16");
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(
        j["result"],
        serde_json::json!({"valid": true, "field_errors": []}),
        "{j}"
    );
    // DENY: the semantic rule the schema cannot state
    let (code, j, err) = validate("4");
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(
        j["result"],
        serde_json::json!({"valid": false, "field_errors": [{"field_id": "max_id_len",
            "code": "TOO_SHORT_FOR_ENFORCE", "message": "enforce mode takes a max_id_len of 8 or more"}]}),
        "{j}"
    );
    // ALLOW: mode's choices, whole and searched
    let options = |extra: &[&str]| {
        let mut a = vec!["--callback", "config.options", "--field"];
        a.extend_from_slice(extra);
        dev(&a)
    };
    let values = |j: &Value| -> Vec<String> {
        j["result"]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["value"].as_str().unwrap().to_owned())
            .collect()
    };
    let (code, j, err) = options(&["mode"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(values(&j), ["enforce", "observe"], "{j}");
    let (code, j, err) = options(&["mode", "--search", "obs"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(values(&j), ["observe"], "{j}");
    // DENY: a field with no dynamic choices
    let (code, j, err) = options(&["max_id_len"]);
    assert_eq!(code, 10, "{err}\n{j}");
    assert_eq!(j, Value::Null, "no page on stdout");
}
