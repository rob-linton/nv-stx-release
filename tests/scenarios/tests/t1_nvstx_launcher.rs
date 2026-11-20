//! The D36 T1 nv-stx arm launcher (`tests/benchmarks/d36-raw-s3/t1/nvstx/nvstx-launcher.sh`; lane nv-stx2, XO orders of
//! 3 November 2026), run with bash against two stub binaries (storage and lb): a small Python program that sends
//! `READY=1` over the launcher's `NOTIFY_SOCKET` and `STOPPING=1` on SIGTERM, and records its argv and the order of
//! starts and stops. It serves nothing: readiness is sd_notify, never a TCP accept (SEAM-12 INV-NET-10).
//! - **PRESERVE:**
//!   - start runs storage, then lb, each READY before the next; health 0; pid prints the lb's live PID;
//!   - the lb gets exactly `--config <R>/nvstx/lb-config.json` (WP-D0-16 P5-3a, #530). That file is a SEAM-19 §3.10
//!     effective config: digest recomputed here, role `lb`, release the lb's sha256, file 0600. Its `values` are
//!     exactly the `nv-stx.lb-config.v1` bed tree sourced from arm.env, with the interface that holds the address;
//!   - storage gets exactly `--config <R>/nvstx/storage-config.json` (D9-1a, #566): an effective config of role
//!     `storage` whose `values` are exactly the `nv-stx.storage-config.v1` bed tree (`pools` = the data dirs,
//!     `metadata.pd_endpoints`, `runtime_dir`, `identity.files`) sourced from arm.env;
//!   - empty removes only each data dir's `nv-stx/` pool (SEAM-04 §3.4) and `nv-stx-spool/` (storage's S1 audit
//!     spool, its name read from the product), never `nvstx/` or MinIO's `minio/` beside them, and the arm is ready
//!     again;
//!   - stop stops lb, then storage; a second stop is a no-op; health fails once stopped;
//!   - precheck accepts this launcher with lb and storage bed build records (`bed-file-identity`), and its D9 row is
//!     green with the launcher as it stands.
//! - **DENY:**
//!   - a wildcard or public listen is a usage error (2) and nothing starts;
//!   - empty with a mount's `nv-stx-spool` a symlink or a file is NO DATA (3) and removes nothing;
//!   - NO DATA (3), and nothing runs: a binary whose sha256 is not its recorded one; a TLS key, lb service key,
//!     storage service key or metadata key wider than 0600; a missing storage trust bundle; a listen address no
//!     interface holds; a launcher with no config writer;
//!   - an lb that never sends READY, refuses its argv (64) or config (78), or exits 0 before READY makes start NO DATA
//!     (3), and both processes are stopped. Any other exit is 1;
//!   - neither process's argv or config carries an S3 credential (XO Q1 (b): credentials come from seeding; SEAM-08
//!     INV-RPC-19: the lb never holds a client secret);
//!   - precheck A3.1 refuses a record of other bytes, one without `bed-file-identity`, and one of another package.
//!     A3.1-storage refuses other bytes and a record without `bed-file-identity`, and D9-storage-cli is red for a
//!     launcher whose storage line is the old placeholder.
//! - **Harness health:** `python3`, `sha256sum`, `setsid` and `ip` must exist. A test environment without them is NO
//!   DATA, reported as a panic naming the tool, never a pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const STUB: &str = r#"#!/usr/bin/env python3
import os, signal, socket, sys, time
name = os.path.basename(sys.argv[0])
a = sys.argv[1:]
if len(a) == 2 and a[0] == "--config":  # both CLIs (lb P5-3a, storage D9-1a): `--config <path>`, the file in R/nvstx
    run = os.path.dirname(a[1])
else:
    sys.exit(64)
open(os.path.join(run, name + ".argv"), "w").write("\n".join(a))
def note(line):
    open(os.path.join(run, "order.log"), "a").write(line + "\n")
    if os.environ.get("STUB_ORDER_LOG"):  # a copy outside the run dir, for callers that delete it (precheck)
        open(os.environ["STUB_ORDER_LOG"], "a").write(line + "\n")
# STUB_EXIT=<name>:<code>: exit before READY, as a binary refusing its argv (64) or config (78), or the P5-3a lb (0)
if os.environ.get("STUB_EXIT", "").startswith(name + ":"):
    note("exit " + name)
    sys.exit(int(os.environ["STUB_EXIT"].split(":")[1]))
def notify(msg):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.sendto(msg.encode(), os.environ["NOTIFY_SOCKET"])
def stop(*_):
    notify("STOPPING=1")
    note("stop " + name)
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
note("start " + name)
# STUB_BIND=1: the lb binds lb.s3 from its own config (address and port), as the real lb does, before READY
held = []
if os.environ.get("STUB_BIND") == "1" and name == "nv-stx-lb":
    import json
    v = json.load(open(a[1]))
    v = v.get("values", v)
    addr = v["net"]["frontend"]["address"]
    port = int(v["net"]["listeners"]["lb_s3"]["port"])
    s3 = socket.socket()
    try:
        s3.bind((addr, port)); s3.listen(1); held.append(s3)
        note(f"bound {port}")
    except OSError as e:
        note(f"bind-failed {port} errno {e.errno}")
        sys.exit(70)
if os.environ.get("STUB_NO_READY") != name:
    notify("READY=1")
while True:
    time.sleep(1)
"#;

/// The bed's PD endpoint in arm.env (D9-1a storage never dials it before READY).
const PD: &str = "127.0.0.1:23790";

fn launcher() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/benchmarks/d36-raw-s3/t1/nvstx/nvstx-launcher.sh")
}

fn need(tool: &str) {
    let ok = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        ok,
        "NO DATA: {tool} is not installed in this test environment"
    );
}

fn chmod(p: &Path, mode: &str) {
    assert!(
        Command::new("chmod")
            .arg(mode)
            .arg(p)
            .status()
            .unwrap()
            .success()
    );
}

fn sha256(p: &Path) -> String {
    let out = Command::new("sha256sum").arg(p).output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

/// A scratch bed: remote dir, two data dirs, the lb's and storage's bed PKI files (keys 0600), the two stubs and their
/// digests.
struct Bed {
    root: PathBuf,
    rem: PathBuf,
}

impl Bed {
    fn new(name: &str, listen: &str) -> Bed {
        for t in ["python3", "sha256sum", "setsid", "ip"] {
            need(t);
        }
        let root = std::env::temp_dir().join(format!("t1-nvstx-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let rem = root.join("rem");
        for d in ["rem/nvstx", "d1", "d2", "pki"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in [
            "pki/cert.pem",
            "pki/ca.pem",
            "pki/svc-cert.pem",
            "pki/st-svc-cert.pem",
            "pki/meta-cert.pem",
            "pki/st-trust.pem",
            "pki/meta-trust.pem",
        ] {
            std::fs::write(root.join(f), "test certificate").unwrap();
        }
        for k in [
            "pki/key.pem",
            "pki/svc-key.pem",
            "pki/st-svc-key.pem",
            "pki/meta-key.pem",
        ] {
            let key = root.join(k);
            std::fs::write(&key, "test key").unwrap();
            chmod(&key, "600");
        }
        for role in ["storage", "lb"] {
            let bin = root.join(format!("nv-stx-{role}"));
            std::fs::write(&bin, STUB).unwrap();
            chmod(&bin, "755");
            std::fs::write(
                rem.join(format!("nvstx/{role}.sha256")),
                sha256(&bin) + "\n",
            )
            .unwrap();
        }
        let b = Bed { root, rem };
        b.env(listen);
        b
    }

    fn env(&self, listen: &str) {
        let r = &self.root;
        let body = format!(
            "NVSTX_STORAGE_BIN={}\nNVSTX_LB_BIN={}\nNVSTX_LISTEN={listen}\nNVSTX_DATA_DIRS={},{}\n\
             NVSTX_TLS_CERT={}\nNVSTX_TLS_KEY={}\nNVSTX_SERVICE_CERT={}\nNVSTX_SERVICE_KEY={}\nNVSTX_CA={}\n\
             NVSTX_STORAGE_SERVICE_CERT={}\nNVSTX_STORAGE_SERVICE_KEY={}\nNVSTX_METADATA_CERT={}\n\
             NVSTX_METADATA_KEY={}\nNVSTX_STORAGE_TRUST={}\nNVSTX_METADATA_TRUST={}\n\
             NVSTX_PD_ENDPOINTS={PD}\n",
            r.join("nv-stx-storage").display(),
            r.join("nv-stx-lb").display(),
            r.join("d1").display(),
            r.join("d2").display(),
            r.join("pki/cert.pem").display(),
            r.join("pki/key.pem").display(),
            r.join("pki/svc-cert.pem").display(),
            r.join("pki/svc-key.pem").display(),
            r.join("pki/ca.pem").display(),
            r.join("pki/st-svc-cert.pem").display(),
            r.join("pki/st-svc-key.pem").display(),
            r.join("pki/meta-cert.pem").display(),
            r.join("pki/meta-key.pem").display(),
            r.join("pki/st-trust.pem").display(),
            r.join("pki/meta-trust.pem").display(),
        );
        let p = self.rem.join("nvstx/arm.env");
        std::fs::write(&p, body).unwrap();
        chmod(&p, "600");
    }

    fn run(&self, cmd: &str, extra: &[(&str, &str)]) -> Output {
        let mut c = Command::new("bash");
        c.arg(launcher())
            .arg(cmd)
            .arg("--remote-dir")
            .arg(&self.rem)
            .env("NVSTX_START_TIMEOUT_S", "10");
        for (k, v) in extra {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    fn order(&self) -> Vec<String> {
        std::fs::read_to_string(self.rem.join("nvstx/order.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn argv(&self, role: &str) -> String {
        std::fs::read_to_string(self.rem.join(format!("nvstx/nv-stx-{role}.argv")))
            .unwrap_or_default()
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = self.run("stop", &[]);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

/// A launcher-written SEAM-19 §3.10 effective config of `role`: file 0600, canonical, digest recomputed here, release
/// the role's sha256, and no S3 credential in it (XO Q1 (b); SEAM-08 INV-RPC-19). Returns its `values`.
fn effective_values(b: &Bed, path: &Path, role: &str) -> serde_json::Value {
    use std::os::unix::fs::PermissionsExt;
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut env: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // the digest: sha256 of the canonical JSON without `digest`. The file's keys are sorted and it has no whitespace,
    // so re-serializing what was parsed reproduces the canonical bytes whatever serde_json's map order is
    let digest = env
        .as_object_mut()
        .unwrap()
        .remove("digest")
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    let body = serde_json::to_vec(&env).unwrap();
    let hex: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    assert_eq!(digest, hex, "digest");
    assert!(
        !bytes.ends_with(b"\n") && !bytes.contains(&b' '),
        "canonical: no whitespace"
    );
    assert_eq!(env["schema"], "nv-stx.effective-config.v1");
    assert_eq!(env["role"], role);
    assert_eq!(env["generation"], "1");
    assert_eq!(env["preset"], "t1-bed-generic-host");
    assert_eq!(
        env["release"],
        sha256(&b.root.join(format!("nv-stx-{role}"))),
        "release is the {role}'s sha256"
    );
    // no S3 credential in either config: no credential key, no secret value, no fixture path
    let text = String::from_utf8(bytes).unwrap().to_lowercase();
    for word in ["cred", "secret", "access_key", "fixture"] {
        assert!(!text.contains(word), "{role} config names {word}: {text}");
    }
    env["values"].clone()
}

/// The launcher's lb config: `values` are exactly the `nv-stx.lb-config.v1` tree of `services/nv-stx-lb/src/config.rs`
/// in the `bed-file-identity` build, sourced from arm.env.
fn check_lb_config(b: &Bed, path: &Path, port: u16) {
    let r = &b.root;
    let p = |f: &str| r.join(f).display().to_string();
    assert_eq!(
        effective_values(b, path, "lb"),
        serde_json::json!({
            "net": {"frontend": {"interface": "lo", "address": "127.0.0.1"},
                    "listeners": {"lb_s3": {"port": port}}},
            "runtime_dir": b.rem.join("nvstx/run").display().to_string(),
            "identity": {"files": {"service_cert_chain": p("pki/svc-cert.pem"), "service_key": p("pki/svc-key.pem"),
                                   "trust_bundle": p("pki/ca.pem"), "s3_cert_chain": p("pki/cert.pem"),
                                   "s3_key": p("pki/key.pem")}}
        })
    );
}

/// The launcher's storage config: `values` are exactly the `nv-stx.storage-config.v1` tree of
/// `services/nv-stx-storage/src/config.rs` in the `bed-file-identity` build (D9-1a), sourced from arm.env: the pool
/// mounts are the data dirs themselves (storage creates `<mount>/nv-stx/`).
fn check_storage_config(b: &Bed, path: &Path) {
    let r = &b.root;
    let p = |f: &str| r.join(f).display().to_string();
    assert_eq!(
        effective_values(b, path, "storage"),
        serde_json::json!({
            "pools": [p("d1"), p("d2")],
            "metadata": {"pd_endpoints": [PD]},
            "runtime_dir": b.rem.join("nvstx/run").display().to_string(),
            "identity": {"files": {"service_cert_chain": p("pki/st-svc-cert.pem"),
                                   "service_key": p("pki/st-svc-key.pem"), "trust_bundle": p("pki/st-trust.pem"),
                                   "metadata_cert_chain": p("pki/meta-cert.pem"),
                                   "metadata_key": p("pki/meta-key.pem"),
                                   "metadata_trust_bundle": p("pki/meta-trust.pem")}}
        })
    );
}

#[test]
fn storage_starts_before_the_lb_and_stops_after_it() {
    let b = Bed::new("ok", "127.0.0.1:19443");
    let o = b.run("start", &[]);
    assert_eq!(code(&o), 0, "start: {o:?}");
    assert_eq!(b.order(), ["start nv-stx-storage", "start nv-stx-lb"]);
    assert_eq!(code(&b.run("health", &[])), 0);
    let pid = b.run("pid", &[]);
    assert_eq!(code(&pid), 0);
    let pid: u32 = String::from_utf8_lossy(&pid.stdout).trim().parse().unwrap();
    // the lb's P5-3a CLI (#530): `--config <R>/nvstx/lb-config.json`, nothing else
    let cfg_path = b.rem.join("nvstx/lb-config.json");
    assert_eq!(b.argv("lb"), format!("--config\n{}", cfg_path.display()));
    check_lb_config(&b, &cfg_path, 19443);
    assert!(
        Path::new(&format!("/proc/{pid}")).exists(),
        "lb pid {pid} is not alive"
    );
    // storage's D9-1a CLI (#566): `--config <R>/nvstx/storage-config.json`, nothing else (no credential, XO Q1 (b))
    let st_path = b.rem.join("nvstx/storage-config.json");
    assert_eq!(
        b.argv("storage"),
        format!("--config\n{}", st_path.display())
    );
    check_storage_config(&b, &st_path);
    // A3.7: empty removes only each data dir's nv-stx/ pool (SEAM-04 §3.4) and its nv-stx-spool/ (storage's S1
    // audit spool, whose header names the node that wrote it: c1d rehearsal, 18 Nov 2026) and brings the arm back
    // ready. Storage creates both itself, so the test plants them; the old nvstx/ subtree and MinIO's minio/ beside
    // them are kept
    let spool = spool_top();
    for dir in [
        "d1/nv-stx/a",
        "d1/nvstx",
        "d1/minio",
        &format!("d1/{spool}/storage"),
        &format!("d2/{spool}/storage"),
    ] {
        std::fs::create_dir_all(b.root.join(dir)).unwrap();
    }
    std::fs::write(b.root.join("d1/keep"), "kept").unwrap();
    std::fs::write(b.root.join("d1/nv-stx/a/object"), "arm data").unwrap();
    std::fs::write(b.root.join("d1/nvstx/keep"), "kept").unwrap();
    std::fs::write(b.root.join("d1/minio/keep"), "kept").unwrap();
    for d in ["d1", "d2"] {
        let seg = format!("{d}/{spool}/storage/s1-00000001-0000000000000001.nvj");
        std::fs::write(b.root.join(seg), "the last epoch's node").unwrap();
    }
    let o = b.run("empty", &[]);
    assert_eq!(code(&o), 0, "empty: {o:?}");
    for kept in ["d1/keep", "d1/nvstx/keep", "d1/minio/keep"] {
        assert!(
            b.root.join(kept).exists(),
            "empty removed {kept}, outside nv-stx/"
        );
    }
    assert!(
        !b.root.join("d1/nv-stx").exists(),
        "empty left the arm's pool"
    );
    for d in ["d1", "d2"] {
        assert!(
            !b.root.join(format!("{d}/{spool}")).exists(),
            "empty left {d}'s S1 audit spool"
        );
    }
    assert_eq!(code(&b.run("health", &[])), 0, "ready again after empty");
    assert_eq!(code(&b.run("stop", &[])), 0);
    let order = b.order();
    assert_eq!(
        order[order.len() - 2..],
        ["stop nv-stx-lb", "stop nv-stx-storage"],
        "{order:?}"
    );
    assert_eq!(code(&b.run("stop", &[])), 0, "a second stop is a no-op");
    assert_ne!(code(&b.run("health", &[])), 0, "health after stop");
}

/// Storage's S1 audit spool directory under a pool mount, read from the product (`SPOOL_TOP` in
/// services/nv-stx-storage/src/exec/audit_s1.rs), never from the launcher under test.
fn spool_top() -> String {
    let src = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../services/nv-stx-storage/src/exec/audit_s1.rs"),
    )
    .unwrap();
    let line = src
        .lines()
        .find(|l| l.starts_with("const SPOOL_TOP: &str = \""))
        .expect("NO DATA: audit_s1.rs has no SPOOL_TOP line");
    line.split('"').nth(1).unwrap().to_owned()
}

/// A3.7's empty and storage's S1 audit spool (c1d rehearsal, 18 Nov 2026).
/// - **DENY:** a mount's spool entry that is a symlink, or not a directory, is NO DATA (3) after the stop and before
///   any removal: every pool and the symlink's target are untouched.
/// - **PRESERVE:** the removal itself is `storage_starts_before_the_lb_and_stops_after_it`.
#[test]
fn empty_refuses_a_spool_that_is_not_a_real_directory_and_removes_nothing() {
    let spool = spool_top();
    for (n, planted) in ["symlink", "file"].into_iter().enumerate() {
        let b = Bed::new(
            &format!("spool-{planted}"),
            &format!("127.0.0.1:{}", 19460 + n),
        );
        assert_eq!(code(&b.run("start", &[])), 0, "start");
        std::fs::create_dir_all(b.root.join("d1/nv-stx/a")).unwrap();
        std::fs::write(b.root.join("d1/nv-stx/a/object"), "arm data").unwrap();
        std::fs::create_dir_all(b.root.join("elsewhere")).unwrap();
        std::fs::write(b.root.join("elsewhere/keep"), "kept").unwrap();
        // d2 is checked after d1: d1's pool must survive a refusal found on the second mount
        let entry = b.root.join(format!("d2/{spool}"));
        if planted == "symlink" {
            std::os::unix::fs::symlink(b.root.join("elsewhere"), &entry).unwrap();
        } else {
            std::fs::write(&entry, "not a directory").unwrap();
        }
        let o = b.run("empty", &[]);
        assert_eq!(code(&o), 3, "{planted}: {o:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("is not the S1 spool"),
            "{planted}: {o:?}"
        );
        assert!(
            b.root.join("d1/nv-stx/a/object").exists(),
            "{planted}: d1's pool removed"
        );
        assert!(
            b.root.join("elsewhere/keep").exists(),
            "{planted}: the target removed"
        );
        assert!(
            std::fs::symlink_metadata(&entry).is_ok(),
            "{planted}: the entry removed"
        );
        assert_eq!(code(&b.run("stop", &[])), 0);
    }
}

/// D9-1b storage (#576) requires `identity.files.admission_result`, `identity.files.admission_signers` and
/// `topology`; a D9-1a storage refuses them (deny-unknown, 78). The launcher passes them only when arm.env carries all
/// three optional keys.
/// - **PRESERVE:** with the three keys, storage's config is exactly the D9-1a tree plus the two admission paths and the
///   topology labels (and the D9-1a tree alone without them: `storage_starts_before_the_lb_and_stops_after_it`).
/// - **DENY** (NO DATA, nothing runs): one or two of the three keys; an admission file 0644; an admission file that is
///   a symlink; a 64-byte topology label; a topology of two labels.
#[test]
fn d9_1b_storage_inputs_are_all_or_none_private_and_bounded() {
    let with = |b: &Bed, keys: &[(&str, String)]| {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(b.rem.join("nvstx/arm.env"))
            .unwrap();
        for (k, v) in keys {
            writeln!(f, "{k}={v}").unwrap();
        }
    };
    let files = |b: &Bed| {
        for n in ["pki/storage-admission.cose", "pki/signers.cbor"] {
            std::fs::write(b.root.join(n), "fixture").unwrap();
            chmod(&b.root.join(n), "600");
        }
        let p = |f: &str| b.root.join(f).display().to_string();
        vec![
            (
                "NVSTX_STORAGE_ADMISSION_RESULT",
                p("pki/storage-admission.cose"),
            ),
            ("NVSTX_STORAGE_ADMISSION_SIGNERS", p("pki/signers.cbor")),
            ("NVSTX_STORAGE_TOPOLOGY", "bed,rack-1,storage-0".to_owned()),
        ]
    };
    // PRESERVE: all three
    let b = Bed::new("d91b", "127.0.0.1:19449");
    let keys = files(&b);
    with(&b, &keys);
    let o = b.run("start", &[]);
    assert_eq!(code(&o), 0, "{o:?}");
    let r = &b.root;
    let p = |f: &str| r.join(f).display().to_string();
    assert_eq!(
        effective_values(&b, &b.rem.join("nvstx/storage-config.json"), "storage"),
        serde_json::json!({
            "pools": [p("d1"), p("d2")],
            "metadata": {"pd_endpoints": [PD]},
            "runtime_dir": b.rem.join("nvstx/run").display().to_string(),
            "identity": {"files": {"service_cert_chain": p("pki/st-svc-cert.pem"),
                                   "service_key": p("pki/st-svc-key.pem"), "trust_bundle": p("pki/st-trust.pem"),
                                   "metadata_cert_chain": p("pki/meta-cert.pem"),
                                   "metadata_key": p("pki/meta-key.pem"),
                                   "metadata_trust_bundle": p("pki/meta-trust.pem"),
                                   "admission_result": p("pki/storage-admission.cose"),
                                   "admission_signers": p("pki/signers.cbor")}},
            "topology": {"site": "bed", "rack": "rack-1", "server": "storage-0"}
        })
    );
    drop(b);
    // DENY: each malformed input is NO DATA and nothing runs
    let long = "x".repeat(64);
    for (what, reason) in [
        ("one key", "all or none"),
        ("two keys", "all or none"),
        ("0644 file", "admission-file-not-0600"),
        ("symlink", "admission-file-not-0600"),
        ("64-byte label", "topology label"),
        ("two labels", "site,rack,server"),
        ("trailing comma", "site,rack,server"),
    ] {
        let b = Bed::new("d91b-deny", "127.0.0.1:19449");
        let mut keys = files(&b);
        match what {
            "one key" => keys.truncate(1),
            "two keys" => keys.truncate(2),
            "0644 file" => chmod(&b.root.join("pki/signers.cbor"), "644"),
            "symlink" => {
                let link = b.root.join("pki/link.cose");
                std::os::unix::fs::symlink(b.root.join("pki/storage-admission.cose"), &link)
                    .unwrap();
                keys[0].1 = link.display().to_string();
            }
            "64-byte label" => keys[2].1 = format!("bed,{long},storage-0"),
            "trailing comma" => keys[2].1 = "bed,rack-1,storage-0,".to_owned(),
            _ => keys[2].1 = "bed,storage-0".to_owned(),
        }
        with(&b, &keys);
        let o = b.run("start", &[]);
        assert_eq!(code(&o), 3, "{what}: {o:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(reason),
            "{what}: {o:?}"
        );
        assert!(b.order().is_empty(), "{what}: a binary ran");
    }
}

/// The P5-3c-1 lb (nv-stx8) requires `identity.files.admission_result` and `admission_signers`; a P5-3a lb refuses
/// them. The launcher passes them only when arm.env carries both lb keys, independently of storage's D9-1b three.
/// - **PRESERVE:** with the two lb keys, the lb's config is exactly the P5-3a tree plus the two paths, and storage's
///   config is unchanged (no D9-1b keys).
/// - **DENY** (NO DATA, nothing runs): one lb key alone; a 0644 lb admission file.
#[test]
fn p5_3c_1_lb_admission_inputs_are_both_or_none_and_private() {
    let with = |b: &Bed, keys: &[(&str, String)]| {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(b.rem.join("nvstx/arm.env"))
            .unwrap();
        for (k, v) in keys {
            writeln!(f, "{k}={v}").unwrap();
        }
    };
    let files = |b: &Bed| {
        for n in ["pki/lb-admission.cose", "pki/signers.cbor"] {
            std::fs::write(b.root.join(n), "fixture").unwrap();
            chmod(&b.root.join(n), "600");
        }
        let p = |f: &str| b.root.join(f).display().to_string();
        vec![
            ("NVSTX_LB_ADMISSION_RESULT", p("pki/lb-admission.cose")),
            ("NVSTX_LB_ADMISSION_SIGNERS", p("pki/signers.cbor")),
        ]
    };
    let b = Bed::new("lbadm", "127.0.0.1:19450");
    with(&b, &files(&b));
    let o = b.run("start", &[]);
    assert_eq!(code(&o), 0, "{o:?}");
    let r = &b.root;
    let p = |f: &str| r.join(f).display().to_string();
    assert_eq!(
        effective_values(&b, &b.rem.join("nvstx/lb-config.json"), "lb"),
        serde_json::json!({
            "net": {"frontend": {"interface": "lo", "address": "127.0.0.1"},
                    "listeners": {"lb_s3": {"port": 19450}}},
            "runtime_dir": b.rem.join("nvstx/run").display().to_string(),
            "identity": {"files": {"service_cert_chain": p("pki/svc-cert.pem"), "service_key": p("pki/svc-key.pem"),
                                   "trust_bundle": p("pki/ca.pem"), "s3_cert_chain": p("pki/cert.pem"),
                                   "s3_key": p("pki/key.pem"), "admission_result": p("pki/lb-admission.cose"),
                                   "admission_signers": p("pki/signers.cbor")}}
        })
    );
    check_storage_config(&b, &b.rem.join("nvstx/storage-config.json"));
    drop(b);
    for (what, reason) in [
        ("one key", "the lb's admission inputs are all or none"),
        ("0644 file", "admission-file-not-0600"),
        ("symlink", "admission-file-not-0600"),
    ] {
        let b = Bed::new("lbadm-deny", "127.0.0.1:19450");
        let mut keys = files(&b);
        match what {
            "one key" => keys.truncate(1),
            "0644 file" => chmod(&b.root.join("pki/lb-admission.cose"), "644"),
            _ => {
                let link = b.root.join("pki/lb-link.cose");
                std::os::unix::fs::symlink(b.root.join("pki/lb-admission.cose"), &link).unwrap();
                keys[0].1 = link.display().to_string();
            }
        }
        with(&b, &keys);
        let o = b.run("start", &[]);
        assert_eq!(code(&o), 3, "{what}: {o:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(reason),
            "{what}: {o:?}"
        );
        assert!(b.order().is_empty(), "{what}: a binary ran");
    }
}

#[test]
fn the_launcher_refuses_a_wildcard_or_public_listen_and_starts_nothing() {
    for listen in ["0.0.0.0:9443", "8.8.8.8:9443", "*:9443", "[::]:9443"] {
        let b = Bed::new("listen", listen);
        let o = b.run("start", &[]);
        assert_eq!(code(&o), 2, "{listen}: {o:?}");
        assert!(b.order().is_empty(), "{listen}: a binary ran");
    }
}

/// lb.s3's port is one the lb's own uid can bind, and the bed grants no broader privilege (nv-stx8 via the XO,
/// 4 November 2026). The lb runs as the launcher's user with no capability (the product unit's
/// `CAP_NET_BIND_SERVICE` for 443 is SEAM-19's, never the bed's), so the launcher refuses a port below
/// max(1024, `net.ipv4.ip_unprivileged_port_start`) before anything starts.
/// - **DENY:** 443 and 1023 are a usage error (2) naming the floor, with no binary run; an injected higher floor
///   (`T1_TEST_UNPRIV_PORT_FILE`, honoured only with `T1_TEST=1`) refuses a port under it; an injected 0 never lowers
///   the floor below 1024; the launcher script holds no setcap, capsh, setuid, setpriv or runuser, and sudo only as
///   the generic profile's two-account prefixes and their host guard (S1.23 blocker 1, XO GO of 10 November 2026;
///   the guard an allowlist, XO ruling of the same day); the one-user start, pid and stop never call sudo (a
///   recording stand-in first in PATH is never run; M3 of the review of 1d88baa59).
/// - **PRESERVE:** a port at or above the floor (a claimed one, `t1_bed.claim_port`, held for the test) starts; the
///   stub lb binds that address and port from its own config; the lb process runs with the launcher's uid and no
///   capability beyond the launcher's own (none, when not root).
#[test]
fn the_lb_s3_port_is_one_its_own_uid_binds_and_no_capability_is_granted() {
    // (listen, T1_TEST, injected floor file or none, the floor the refusal must name)
    for (listen, t1_test, file, floor) in [
        ("127.0.0.1:443", false, None, "1024"),
        ("127.0.0.1:1023", false, None, "1024"),
        ("127.0.0.1:19452", true, Some("20000\n"), "20000"),
        ("127.0.0.1:1023", true, Some("0\n"), "1024"),
        // the file is honoured only with T1_TEST=1: without it, a 20000 file is ignored (the floor stays 1024)
        ("127.0.0.1:1023", false, Some("20000\n"), "1024"),
    ] {
        let b = Bed::new("port", listen);
        let f = b.root.join("unpriv");
        let fs = f.display().to_string();
        let mut env: Vec<(&str, &str)> = Vec::new();
        if t1_test {
            env.push(("T1_TEST", "1"));
        }
        if let Some(content) = file {
            std::fs::write(&f, content).unwrap();
            env.push(("T1_TEST_UNPRIV_PORT_FILE", fs.as_str()));
        }
        let o = b.run("start", &env);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(code(&o), 2, "{listen}: {o:?}");
        assert!(
            err.contains(&format!("is below {floor} ")),
            "{listen}: {err}"
        );
        assert!(b.order().is_empty(), "{listen}: a binary ran");
    }
    let text = std::fs::read_to_string(launcher()).unwrap();
    for word in ["sudo", "setcap", "capsh", "setuid", "setpriv", "runuser"] {
        let code_lines: Vec<&str> = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && l.contains(word))
            .collect();
        if word == "sudo" {
            // the generic profile's two-account switch only (S1.23 blocker 1, XO GO of 10 November 2026): the two
            // prefix defaults and the host guard's test stand-in rule (a prefix not named sudo, with T1_TEST=1);
            // every other line holds none
            let allowed = ["AS_USER=(sudo -n -u)", "AS_ROOT=(sudo -n)", "!= sudo ]"];
            let other: Vec<&&str> = code_lines
                .iter()
                .filter(|l| !allowed.iter().any(|a| l.contains(a)))
                .collect();
            assert!(other.is_empty(), "the launcher uses sudo: {other:?}");
            assert_eq!(code_lines.len(), 3, "sudo lines: {code_lines:?}");
            continue;
        }
        assert!(
            code_lines.is_empty(),
            "the launcher uses {word}: {code_lines:?}"
        );
    }
    // PRESERVE: a claimed port (outside the kernel's ephemeral range, held by a child for the test's life)
    let bed = launcher().parent().unwrap().parent().unwrap().join("bed");
    let mut holder = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(format!(
            "import sys; sys.path.insert(0, {:?}); import t1_bed\nport, fd = t1_bed.claim_port()\nprint(port, flush=True)\nsys.stdin.read()\n",
            bed.display().to_string()
        ))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(holder.stdout.as_mut().unwrap()),
        &mut line,
    )
    .unwrap();
    let port: u16 = line.trim().parse().expect("a claimed port");
    let b = Bed::new("portok", &format!("127.0.0.1:{port}"));
    // a `sudo` first in PATH that records any call and refuses: the one-user arm must never call it
    let nosudo = b.root.join("nosudo");
    std::fs::create_dir_all(&nosudo).unwrap();
    let ran = b.root.join("sudo-ran");
    std::fs::write(
        nosudo.join("sudo"),
        format!("#!/bin/sh\necho \"$*\" >> '{}'\nexit 1\n", ran.display()),
    )
    .unwrap();
    chmod(&nosudo.join("sudo"), "755");
    let path = format!(
        "{}:{}",
        nosudo.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let o = b.run("start", &[("STUB_BIND", "1"), ("PATH", path.as_str())]);
    assert_eq!(code(&o), 0, "start: {o:?}");
    assert!(
        !ran.exists(),
        "the one-user start called sudo: {:?}",
        std::fs::read_to_string(&ran)
    );
    assert!(
        b.order().contains(&format!("bound {port}")),
        "the lb did not bind its port: {:?}",
        b.order()
    );
    let pid = b.run("pid", &[]);
    let pid: u32 = String::from_utf8_lossy(&pid.stdout).trim().parse().unwrap();
    let field = |pid: &str, key: &str| -> String {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .unwrap()
            .lines()
            .find(|l| l.starts_with(key))
            .unwrap_or_default()
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned()
    };
    let me = std::process::id().to_string();
    let lb = pid.to_string();
    assert_eq!(
        field(&lb, "Uid:"),
        field(&me, "Uid:"),
        "the lb's uid is the launcher's"
    );
    for cap in ["CapEff:", "CapPrm:", "CapAmb:"] {
        let (l, m) = (
            u64::from_str_radix(&field(&lb, cap), 16).unwrap(),
            u64::from_str_radix(&field(&me, cap), 16).unwrap(),
        );
        assert_eq!(
            l & !m,
            0,
            "{cap} the lb holds a capability the launcher lacks: {l:x} vs {m:x}"
        );
        if field(&me, "Uid:") != "0" {
            assert_eq!(l, 0, "{cap} a non-root lb holds a capability: {l:x}");
        }
    }
    // M3: pid and stop in the one-user profile never call sudo either (the lb's own PID, signalled directly)
    assert_eq!(code(&b.run("pid", &[("PATH", path.as_str())])), 0);
    assert_eq!(code(&b.run("stop", &[("PATH", path.as_str())])), 0);
    assert!(
        !ran.exists(),
        "the one-user stop called sudo: {:?}",
        std::fs::read_to_string(&ran)
    );
    let order = b.order();
    assert!(
        ["stop nv-stx-lb", "stop nv-stx-storage"]
            .iter()
            .all(|s| order.iter().any(|l| l == s)),
        "stop did not stop both: {order:?}"
    );
    drop(holder.stdin.take());
    let _ = holder.wait();
}

#[test]
fn only_the_recorded_bytes_run_with_private_keys_and_the_storage_pki() {
    for (what, prep, reason) in [
        ("storage digest", "storage.sha256", "sha256"),
        ("lb digest", "lb.sha256", "sha256"),
        ("tls key", "pki/key.pem", "tls-key-not-0600"),
        ("service key", "pki/svc-key.pem", "service-key-not-0600"),
        (
            "storage service key",
            "pki/st-svc-key.pem",
            "storage-service-key-not-0600",
        ),
        ("metadata key", "pki/meta-key.pem", "metadata-key-not-0600"),
        ("storage trust bundle", "pki/st-trust.pem", "no PKI file"),
        // Q8: the meta-plane CA bundle is its own required file
        ("metadata trust bundle", "pki/meta-trust.pem", "no PKI file"),
    ] {
        let b = Bed::new("deny", "127.0.0.1:19444");
        match prep {
            "pki/st-trust.pem" | "pki/meta-trust.pem" => {
                std::fs::remove_file(b.root.join(prep)).unwrap()
            }
            k if k.starts_with("pki/") => chmod(&b.root.join(k), "644"),
            f => std::fs::write(b.rem.join("nvstx").join(f), "0".repeat(64) + "\n").unwrap(),
        }
        let o = b.run("start", &[]);
        assert_eq!(code(&o), 3, "{what}: {o:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(reason),
            "{what}: {o:?}"
        );
        assert!(b.order().is_empty(), "{what}: a binary ran");
    }
    // PRESERVE (paired): the same bed unchanged starts
    let b = Bed::new("pair", "127.0.0.1:19444");
    assert_eq!(code(&b.run("start", &[])), 0);
}

#[test]
fn an_lb_that_never_sends_ready_is_no_data_and_both_stop() {
    let b = Bed::new("noready", "127.0.0.1:19445");
    let o = b.run(
        "start",
        &[
            ("STUB_NO_READY", "nv-stx-lb"),
            ("NVSTX_START_TIMEOUT_S", "2"),
        ],
    );
    assert_eq!(code(&o), 3, "{o:?}");
    let order = b.order();
    assert!(
        order.contains(&"stop nv-stx-lb".to_owned())
            && order.contains(&"stop nv-stx-storage".to_owned()),
        "{order:?}"
    );
    assert!(!b.rem.join("nvstx/lb.pid").exists() && !b.rem.join("nvstx/storage.pid").exists());
}

/// SEAM-19 L553 during start: an lb that refuses its argv (64) or its config (78), or validates and stops without READY
/// (the P5-3a lb, exit 0), is NO DATA (3), never a pass, and storage is stopped too. Any other exit is a product
/// failure (1). The stderr tail of a 78 is reported.
#[test]
fn an_lb_refusal_or_an_exit_before_ready_is_no_data_and_both_stop() {
    for (exit, want, note) in [
        ("64", 3, "argv"),
        ("78", 3, "config"),
        ("0", 3, "without READY"),
        ("70", 1, "exited 70"),
    ] {
        let b = Bed::new(&format!("lbexit{exit}"), "127.0.0.1:19446");
        let o = b.run("start", &[("STUB_EXIT", &format!("nv-stx-lb:{exit}"))]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(code(&o), want, "lb exit {exit}: {o:?}");
        assert!(err.contains(note), "lb exit {exit}: {err}");
        let order = b.order();
        assert_eq!(
            order,
            [
                "start nv-stx-storage",
                "exit nv-stx-lb",
                "stop nv-stx-storage"
            ],
            "lb exit {exit}"
        );
        assert!(!b.rem.join("nvstx/lb.pid").exists() && !b.rem.join("nvstx/storage.pid").exists());
        assert_ne!(code(&b.run("health", &[])), 0);
    }
}

/// The lb binds a named address on an interface of this host (SEAM-12 INV-NET-01): a private listen address that no
/// interface holds (127.0.0.2 is loopback-routed but not assigned on Linux `lo`), or a launcher with no
/// effective-config writer beside it or in a checkout above it, is NO DATA and nothing runs.
#[test]
fn an_unheld_address_or_an_absent_writer_is_no_data_and_nothing_runs() {
    let b = Bed::new("unheld", "127.0.0.2:19447");
    let o = b.run("start", &[]);
    assert_eq!(code(&o), 3, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("no interface"));
    assert!(b.order().is_empty(), "a binary ran");
    drop(b);
    // a copy of the launcher alone in a scratch directory: no writer beside it, no checkout above it
    let b = Bed::new("nowriter", "127.0.0.1:19448");
    let lone = b.root.join("lone");
    std::fs::create_dir_all(&lone).unwrap();
    std::fs::copy(launcher(), lone.join("nvstx-launcher.sh")).unwrap();
    let o = Command::new("bash")
        .arg(lone.join("nvstx-launcher.sh"))
        .args(["start", "--remote-dir"])
        .arg(&b.rem)
        .output()
        .unwrap();
    assert_eq!(code(&o), 3, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("effective_config_ref.py"));
    assert!(b.order().is_empty(), "a binary ran");
    // PRESERVE (paired): with the writer copied beside it, as the bed procedure does, the same copy starts
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/fixture-ref/effective_config_ref.py"),
        lone.join("effective_config_ref.py"),
    )
    .unwrap();
    let o = Command::new("bash")
        .arg(lone.join("nvstx-launcher.sh"))
        .args(["start", "--remote-dir"])
        .arg(&b.rem)
        .env("NVSTX_START_TIMEOUT_S", "10")
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{o:?}");
    check_lb_config(&b, &b.rem.join("nvstx/lb-config.json"), 19448);
}

/// `t1_bed.py precheck --mode bed` stops naming `nvstx-launcher` and `A3.1` once the launcher exists and the record
/// names the lb binary (the moment the real lb binary and its `xtask dist` record land).
#[test]
fn precheck_accepts_this_launcher_with_a_matching_release_record() {
    need("python3");
    let d = std::env::temp_dir().join(format!("t1-nvstx-pre-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let bin = d.join("nv-stx-lb");
    std::fs::write(&bin, STUB).unwrap();
    let sbin = d.join("nv-stx-storage");
    std::fs::write(&sbin, format!("{STUB}\n# storage")).unwrap();
    let (rec, srec) = (d.join("record.json"), d.join("storage-record.json"));
    let write_rec = |at: &Path, package: &str, features: &str, sha: &str| {
        std::fs::write(
            at,
            format!(
                r#"{{"profile": "release", "artifact_kind": "bin", "package": "{package}", "features": {features},
                    "binary": {{"sha256": "{sha}"}}}}"#
            ),
        )
        .unwrap();
    };
    // the launcher as it stands has the storage CLI (D9-1a); a copy with the old placeholder marker re-added is the D9
    // row's paired DENY
    let text = std::fs::read_to_string(launcher()).unwrap();
    assert!(
        !text.contains("STORAGE_ARGS_STATUS=placeholder")
            && text.contains("\nSTORAGE_ARGS=(--config @STORAGE_CONFIG@)\n"),
        "the launcher's storage line is not the D9-1a CLI"
    );
    let placeholder = d.join("nvstx-launcher.sh");
    std::fs::write(
        &placeholder,
        text.replacen(
            "\nSTORAGE_ARGS=(",
            "\nSTORAGE_ARGS_STATUS=placeholder\nSTORAGE_ARGS=(",
            1,
        ),
    )
    .unwrap();
    chmod(&placeholder, "755");
    // and a copy with no marker whose storage line is not the CLI (the pre-D9 stub's argv): the row reads the line
    let other_line = d.join("nvstx-launcher-other.sh");
    std::fs::write(
        &other_line,
        text.replacen(
            "\nSTORAGE_ARGS=(--config @STORAGE_CONFIG@)\n",
            "\nSTORAGE_ARGS=(--data-dir @DATA_DIR@)\n",
            1,
        ),
    )
    .unwrap();
    chmod(&other_line, "755");
    let cfg = d.join("cfg.json");
    let write_cfg = |l: &Path| {
        std::fs::write(
            &cfg,
            format!(
                r#"{{"hosts": {{"storage": {{"alias": "s"}}, "client": {{"alias": "c"}}}}, "outbox": "{}",
                   "nvstx_launcher": "{}", "nvstx_build_record": "{}", "nvstx_binary": "{}",
                   "nvstx_storage_build_record": "{}", "nvstx_storage_binary": "{}"}}"#,
                d.display(),
                l.display(),
                rec.display(),
                bin.display(),
                srec.display(),
                sbin.display()
            ),
        )
        .unwrap();
    };
    write_cfg(&launcher());
    let t1 = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/benchmarks/d36-raw-s3/t1/bed/t1_bed.py");
    let precheck = || {
        let o = Command::new("python3")
            .args(["-I", "-B"])
            .arg(&t1)
            .args(["precheck", "--mode", "bed", "--config"])
            .arg(&cfg)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    let bed = r#"["generic", "bed-file-identity"]"#;
    let (lb_sha, st_sha) = (sha256(&bin), sha256(&sbin));
    write_rec(&srec, "nv-stx-storage", bed, &st_sha);
    // DENY A3.1: a record of other bytes; the lb's bytes without the bed feature (a production lb refuses the
    // launcher's identity.files, 78); the lb's sha256 under another package
    for (package, features, sha, what) in [
        ("nv-stx-lb", bed, "0".repeat(64), "other bytes"),
        (
            "nv-stx-lb",
            r#"["generic"]"#,
            lb_sha.clone(),
            "no bed-file-identity",
        ),
        ("nv-stx-storage", bed, lb_sha.clone(), "another package"),
    ] {
        write_rec(&rec, package, features, &sha);
        let err = precheck();
        assert!(err.contains("A3.1 "), "{what}: {err}");
        assert!(
            !err.contains("nvstx-launcher "),
            "the launcher is present: {err}"
        );
    }
    // PRESERVE A3.1, A3.1-storage and D9: the bed build records of exactly the launched binaries, with this launcher.
    // The object row is still missing (no nvstx_local_object block: red "not configured", nothing started)
    write_rec(&rec, "nv-stx-lb", bed, &lb_sha);
    let err = precheck();
    assert!(
        !err.contains("A3.1 ")
            && !err.contains("nvstx-launcher ")
            && !err.contains("A3.1-storage ")
            && !err.contains("D9-storage-cli ")
            && err.contains("nvstx-local-object "),
        "{err}"
    );
    // DENY A3.1-storage: a storage record of other bytes; storage's bytes without the bed feature (a production
    // storage refuses the launcher's identity.files, 78)
    for (features, sha, what) in [
        (bed, "0".repeat(64), "other bytes"),
        (r#"["generic"]"#, st_sha.clone(), "no bed-file-identity"),
    ] {
        write_rec(&srec, "nv-stx-storage", features, &sha);
        let err = precheck();
        assert!(err.contains("A3.1-storage "), "{what}: {err}");
        assert!(!err.contains("A3.1 "), "{what}: the lb row moved: {err}");
    }
    write_rec(&srec, "nv-stx-storage", bed, &st_sha);
    // DENY D9: red for a launcher whose storage line carries the old placeholder marker, and for one whose storage
    // line is not the D9-1a CLI though no marker is left
    for l in [&placeholder, &other_line] {
        write_cfg(l);
        let err = precheck();
        assert!(
            err.contains("D9-storage-cli ")
                && !err.contains("A3.1 ")
                && !err.contains("A3.1-storage "),
            "{}: {err}",
            l.display()
        );
    }
    std::fs::remove_dir_all(d).unwrap();
}

/// XO GO (3 November 2026): precheck's `nvstx-local-start` row starts the arm on loopback with the binaries it is
/// given and is green only when both report READY=1. The paid launch never starts with an arm that cannot come up.
/// - **PRESERVE:** two READY stubs are green. So is a foreign-target bed build (the T1-37 arm64 pair on an x86 host,
///   or the reverse) with a host build of the same source revision, tree, package, profile and features.
/// - **DENY** (red, the reason named):
///   - an lb that exits 0 without READY (today's P5-3a lb);
///   - a storage that refuses its argv (64);
///   - an lb that never sends READY;
///   - no storage binary;
///   - a foreign-target build with no host build;
///   - a host build of another revision;
///   - bed and host records that name no source (an absent source never matches).
/// - **No residue:** the scratch directory (under the TMPDIR the test gives precheck) is removed after every case.
#[test]
fn precheck_local_start_is_green_only_when_both_binaries_report_ready() {
    for t in ["python3", "sha256sum", "setsid", "ip", "openssl"] {
        need(t);
    }
    let d = std::env::temp_dir().join(format!("t1-local-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let tmp = d.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let (lb, st) = (d.join("nv-stx-lb"), d.join("nv-stx-storage"));
    for b in [&lb, &st] {
        std::fs::write(b, STUB).unwrap();
        chmod(b, "755");
    }
    let t1 = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/benchmarks/d36-raw-s3/t1/bed/t1_bed.py");
    let cfg = d.join("cfg.json");
    let order = d.join("order.log");
    let row = |extra: serde_json::Value, env: &[(&str, &str)]| {
        let mut c = serde_json::json!({
            "hosts": {"storage": {"alias": "s"}, "client": {"alias": "c"}}, "outbox": d.display().to_string(),
            "nvstx_launcher": launcher().display().to_string(), "nvstx_binary": lb.display().to_string(),
            "nvstx_storage_binary": st.display().to_string(), "nvstx_local_start_timeout_s": 10});
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
        std::fs::write(&cfg, c.to_string()).unwrap();
        let mut p = Command::new("python3");
        p.args(["-I", "-B"])
            .arg(&t1)
            .args(["precheck", "--mode", "bed", "--config"])
            .arg(&cfg)
            .env("TMPDIR", &tmp)
            .env("STUB_ORDER_LOG", &order);
        let _ = std::fs::remove_file(&order);
        for (k, v) in env {
            p.env(k, v);
        }
        let o = p.output().unwrap();
        // no stub outlives the case: every process that started was stopped (an early exit never started)
        let log = std::fs::read_to_string(&order).unwrap_or_default();
        for name in log.lines().filter_map(|l| l.strip_prefix("start ")) {
            assert!(
                log.lines().any(|l| l == format!("stop {name}")),
                "{name} started and was never stopped: {log}"
            );
        }
        let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        let r = doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "nvstx-local-start")
            .expect("the nvstx-local-start row")
            .clone();
        // the object row follows it and is red here, starting nothing (no nvstx_local_object block, no records, or a
        // red local-start); its green paired positive is t1_precheck_object.rs's disk case
        let obj = doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "nvstx-local-object")
            .expect("the nvstx-local-object row")
            .clone();
        let why = obj["what"].as_str().unwrap();
        assert!(
            obj["ok"] == false
                && (why.contains("needs nvstx-local-start green")
                    || why.contains("needs A3.1 and A3.1-storage green")
                    || why.contains("not configured")),
            "{obj}"
        );
        let left: Vec<_> = std::fs::read_dir(&tmp).unwrap().collect();
        assert!(left.is_empty(), "precheck left scratch behind: {left:?}");
        (
            r["ok"].as_bool().unwrap(),
            r["what"].as_str().unwrap().to_owned(),
        )
    };
    let none = serde_json::json!({});
    // PRESERVE: both READY
    let (ok, what) = row(none.clone(), &[]);
    assert!(ok, "{what}");
    // DENY: each way the arm fails to come up is red with its reason
    for (env, want) in [
        (("STUB_EXIT", "nv-stx-lb:0"), "without READY=1"),
        (
            ("STUB_EXIT", "nv-stx-storage:64"),
            "storage refused its argv",
        ),
    ] {
        let (ok, what) = row(none.clone(), &[env]);
        assert!(!ok && what.contains(want), "{env:?}: {what}");
    }
    let (ok, what) = row(
        serde_json::json!({"nvstx_local_start_timeout_s": 2}),
        &[("STUB_NO_READY", "nv-stx-lb")],
    );
    assert!(!ok && what.contains("no READY=1 within"), "{what}");
    let (ok, what) = row(
        serde_json::json!({"nvstx_storage_binary": serde_json::Value::Null}),
        &[],
    );
    assert!(!ok && what.contains("no nvstx_storage_binary"), "{what}");
    // cross-arch: bed records naming the other server triple than this host's
    let (host, foreign) = if std::env::consts::ARCH == "aarch64" {
        ("aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu")
    } else {
        ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")
    };
    let rec = |name: &str, package: &str, target: &str, rev: &str, bin: &Path| {
        let p = d.join(name);
        std::fs::write(
            &p,
            serde_json::json!({"package": package, "profile": "release", "features": ["generic", "bed-file-identity"],
                               "target": target, "source": {"revision": rev, "dirty": false, "tree_sha256": "ab"},
                               "binary": {"sha256": sha256(bin)}})
            .to_string(),
        )
        .unwrap();
        p.display().to_string()
    };
    let bed = serde_json::json!({
        "nvstx_build_record": rec("lb-bed.json", "nv-stx-lb", foreign, "r1", &lb),
        "nvstx_storage_build_record": rec("st-bed.json", "nv-stx-storage", foreign, "r1", &st)});
    let (ok, what) = row(bed.clone(), &[]);
    assert!(
        !ok && what.contains("cannot run on this"),
        "a foreign build with no host build: {what}"
    );
    let (hlb, hst) = (d.join("host-lb"), d.join("host-storage"));
    for b in [&hlb, &hst] {
        std::fs::write(b, STUB).unwrap();
        chmod(b, "755");
    }
    let with_host = |rev: &str| {
        let mut c = bed.clone();
        c["nvstx_local_start"] = serde_json::json!({
            "lb_binary": hlb.display().to_string(),
            "lb_record": rec("lb-host.json", "nv-stx-lb", host, rev, &hlb),
            "storage_binary": hst.display().to_string(),
            "storage_record": rec("st-host.json", "nv-stx-storage", host, rev, &hst)});
        c
    };
    let (ok, what) = row(with_host("r2"), &[]);
    assert!(
        !ok && what.contains("not the bed build's source"),
        "another revision: {what}"
    );
    // DENY: records that name no source revision never match each other (an absent source is not "the same source")
    let unsourced = |p: &serde_json::Value| {
        let p = p.as_str().unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        v.as_object_mut().unwrap().remove("source");
        let q = format!("{p}.unsourced.json");
        std::fs::write(&q, v.to_string()).unwrap();
        serde_json::Value::String(q)
    };
    let mut c = with_host("r1");
    for k in ["nvstx_build_record", "nvstx_storage_build_record"] {
        c[k] = unsourced(&c[k]);
    }
    for k in ["lb_record", "storage_record"] {
        c["nvstx_local_start"][k] = unsourced(&c["nvstx_local_start"][k]);
    }
    let (ok, what) = row(c, &[]);
    assert!(
        !ok && what.contains("not the bed build's source"),
        "records with no source: {what}"
    );
    // PRESERVE (cross-arch): the same revision's host build comes up
    let (ok, what) = row(with_host("r1"), &[]);
    assert!(ok, "{what}");
    std::fs::remove_dir_all(&d).unwrap();
}
