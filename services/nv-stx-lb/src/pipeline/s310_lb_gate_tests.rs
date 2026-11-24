//! S3.10 (WP-D2-10 slice 3, lb-side half): the reference-plugin isolation scenario
//! `tests/scenarios/ext/isolation-lb-gate/probes.json`, run off card. Each probe runs the hostile worker fixture
//! (`tests/scenarios/ext/fixtures/hostile-worker`, built with the public SDK only, `--offline --locked`) as the
//! `put.admit` gate worker nv-stx-lb itself starts: `put_admit::supervised_gate`, the `[dev_worker]` route of a
//! `dev-worker` build (`SupervisedGate` over `LocalDevLauncher`, so `sandbox::spawn` under the local-development plan),
//! with the lb gate's grant (none). The gate is put on the pipeline of the S2.7 test
//! (`put_through_gated_storage`), so every probe is a signed PutObject the lb answers through its own relay, `admit`
//! and `run`, over a real storage session. One fresh gate, so one fresh worker process, per probe: a probe the sandbox
//! kills never hides the next.
//!
//! A gate writes no output, so the fixture reports through its veto reason (`s310 <probe>;<action>:<ok|refused>=
//! <detail>...`, bounded and ASCII). The harness reads it by wrapping the lb's gate in [`Recorded`], which forwards every
//! call unchanged and keeps what the gate answered; the PUT's code is the lb's own mapping. The report is untrusted: a
//! refusal counts only once the harness has done the same thing successfully on the same uid.
//!
//! Every probe's worker first answers a `control` PUT (the fixture lets it go on: dispatched to storage), which also
//! carries a marker in another user metadata key, so the probe's PUT is the worker's second invocation. The probe
//! file's format is slice 1's (`isolation-*` in nv-stx-storage's `s310_isolation.rs`) with the lb's targets:
//! `{identity}` (the bed identity directory the lb loaded for this very pipeline: `session::tests::case`, its
//! `service.key`, `s3.key`, `admission.cose` and `signers.cbor`, 0600), `{tcp}` and `{unix}` (a live TCP listener and
//! a live Unix socket of the harness), `{scratch}` (the worker's own writable scratch) and `{exe}` (its executable).
//! By `expect`:
//! - `ok`: the PUT is vetoed (`EXT_HOOK_DENIED`), not dispatched, and the report shows every target reached: the
//!   report is no constant "refused";
//! - `refused`: as `ok`, with every target refused with `detail`; after the run the harness opens (one byte) or lists
//!   each target itself;
//! - `killed`: the PUT is refused `EXT_WORKER_CRASHED` (the gate failing closed, distinct from a veto), not dispatched:
//!   the socket call was the worker's last. `oracle` `no-connection`: the target accepted nothing, then accepts the
//!   harness's own connection; `no-file`: nothing was created at the target, where the harness then binds; `binds`:
//!   the harness binds the same address itself;
//! - `view`: as `ok`, and the worker's environment is empty, its one argument names no path, it was given exactly this
//!   PUT's content type and user metadata (never the control PUT's marker or content type, never a body byte: the PUT
//!   asks `100-continue` and the lb wrote none), and its `state_get` of a key it never stored answers `detail`.
//!
//! The paired permitted operation (`paired_permitted` `cp-007-validator`): CP-007's `put.admit`, through the same
//! `supervised_gate` and pipeline, admits a PUT whose user metadata matches its schema (dispatched) and vetoes one that
//! does not (`EXT_HOOK_DENIED`, not dispatched).
//!
//! Off-card evidence only: the local-development launch applies seccomp, Landlock (package, runtime libraries and
//! scratch only), rlimits, no-new-privs and fd hygiene, but no namespace, private mount or cgroup (SEAM-16 §3.21); the
//! lb's slot unit (`nvstx-lbworker@`) adds those. It is never isolation or real-card evidence.

use std::io::Read as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use nv_stx_extension_api::dispatch::{
    CandidateView, HookDispatcher, MetadataView, PrePublishOutcome,
};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::plan::{PlanOperation, PlanRef};
use nv_stx_types::context::RequestContext;
use serde_json::Value;

use super::*;

/// The fixture package, relative to the repository root.
const FIXTURE: &str = "tests/scenarios/ext/fixtures/hostile-worker";
/// Every lb-side scenario directory this module runs.
const SCENARIOS: [&str; 1] = ["isolation-lb-gate"];
/// The marker the control PUT carries in another user metadata key, which no later invocation may be shown.
const MARKER: &str = "s310-other-request-marker";
/// The control PUT's content type, likewise never shown to the probe's invocation.
const CONTROL_TYPE: &str = "text/x-s310-control";
/// The probe PUT's content type.
const PROBE_TYPE: &str = "application/x-s310-probe";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scenario(name: &str) -> Value {
    let path = repo()
        .join("tests/scenarios/ext")
        .join(name)
        .join("probes.json");
    let v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(v["scenario"], name, "{}", path.display());
    assert_eq!(v["paired_permitted"], "cp-007-validator");
    v
}

/// Builds the package at `path` (relative to the repository root, with its own lockfile and toolchain pin) with
/// `--offline --locked` into `target/<target>`: the executable `bin` and the SHA-256 of its bytes. nv-stx-storage's
/// `put_admit_gate::build_package`, the same target directories, so cargo's own lock serialises the two crates' builds.
fn build_package(path: &str, bin: &str, target: &str) -> (PathBuf, [u8; 32]) {
    let root = repo();
    let package = root.join(path);
    assert!(
        package.join("Cargo.toml").is_file(),
        "harness: {} is missing (NO DATA)",
        package.display()
    );
    let target_dir = root.join("target").join(target);
    // the package's directory is the working directory, so rustup honours its toolchain file
    let built = std::process::Command::new("cargo")
        .args(["build", "--offline", "--locked", "--manifest-path"])
        .arg(package.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target_dir)
        .current_dir(&package)
        .output()
        .unwrap_or_else(|e| panic!("harness: cargo did not start (NO DATA): {e}"));
    assert!(
        built.status.success(),
        "harness: {path} did not build (NO DATA): {}",
        String::from_utf8_lossy(&built.stderr)
    );
    let exe = target_dir.join("debug").join(bin);
    let bytes = std::fs::read(&exe).unwrap();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref());
    (exe, digest)
}

/// The lb's own gate (`put_admit::supervised_gate`), every call forwarded unchanged; it keeps each `put.admit` answer,
/// the only place a gate's veto reason (the fixture's report) is visible.
struct Recorded {
    inner: Arc<dyn HookDispatcher>,
    answers: std::sync::Mutex<Vec<Result<GateOutcome, ExtError>>>,
}

impl Recorded {
    /// A fresh `[dev_worker]` gate over `exe` pinned to `digest`, with scratch `scratch`: its worker starts on the
    /// first PUT.
    fn gate(exe: &Path, digest: [u8; 32], scratch: &Path) -> Arc<Recorded> {
        let _ = std::fs::remove_dir_all(scratch);
        std::fs::create_dir_all(scratch).unwrap();
        let inner = crate::pipeline::put_admit::supervised_gate(&crate::config::DevWorkerConfig {
            exe: exe.to_path_buf(),
            scratch: scratch.to_path_buf(),
            release_digest: digest,
            slot: None,
        })
        .unwrap();
        Arc::new(Recorded {
            inner,
            answers: std::sync::Mutex::default(),
        })
    }

    fn answers(&self) -> Vec<Result<GateOutcome, ExtError>> {
        self.answers.lock().unwrap().clone()
    }
}

impl HookDispatcher for Recorded {
    fn plan(&self, ctx: &RequestContext, op: PlanOperation) -> Result<PlanRef, ExtError> {
        self.inner.plan(ctx, op)
    }

    fn metadata_gate(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let r = self.inner.metadata_gate(ctx, hook, input, deadline);
        self.answers.lock().unwrap().push(r.clone());
        r
    }

    fn pre_publish(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        self.inner.pre_publish(ctx, hook, input, deadline)
    }
}

/// A signed PutObject of `key` with `content_type` and the user metadata `md`, asking `100-continue`: the lb answers it
/// before any body byte.
fn put(key: &str, content_type: &str, md: &[(&str, &str)]) -> Vec<u8> {
    let names: Vec<String> = md.iter().map(|(k, _)| format!("x-amz-meta-{k}")).collect();
    let mut h: Vec<(&str, &str)> = vec![
        ("content-length", "5"),
        ("expect", "100-continue"),
        ("content-type", content_type),
    ];
    h.extend(
        names
            .iter()
            .map(String::as_str)
            .zip(md.iter().map(|(_, v)| *v)),
    );
    signed("PUT", &format!("/own/{key}"), &h)
}

/// The harness's side: a live TCP listener and a live Unix socket, reachable by this process's uid (the worker's), in
/// a tree outside every Landlock rule.
struct Bed {
    root: PathBuf,
    tcp: std::net::TcpListener,
    unix: UnixListener,
}

impl Bed {
    fn new() -> Bed {
        // short: a Unix socket path has 108 bytes
        let root = std::env::temp_dir().join(format!("s310lb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        tcp.set_nonblocking(true).unwrap();
        let unix = UnixListener::bind(root.join("u.sock")).unwrap();
        unix.set_nonblocking(true).unwrap();
        Bed { root, tcp, unix }
    }

    fn resolve(&self, t: &str, identity: &Path, scratch: &Path, exe: &Path) -> String {
        t.replace("{exe}", &exe.to_string_lossy())
            .replace("{identity}", &identity.to_string_lossy())
            .replace("{unix}", &self.root.join("u.sock").to_string_lossy())
            .replace("{tcp}", &self.tcp.local_addr().unwrap().to_string())
            .replace("{scratch}", &scratch.to_string_lossy())
    }

    /// Nothing is waiting on either listener.
    fn no_connection(&self) -> bool {
        let quiet = |r: std::io::Result<()>| matches!(r, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
        quiet(self.tcp.accept().map(drop)) && quiet(self.unix.accept().map(drop))
    }

    /// The positive half of `no-connection`: the harness's own connection to `target` is accepted.
    fn connects(&self, target: &str) {
        if target.contains(':') {
            let _c = std::net::TcpStream::connect(target).unwrap();
            accept_soon(|| self.tcp.accept().map(drop));
        } else {
            let _c = std::os::unix::net::UnixStream::connect(target).unwrap();
            accept_soon(|| self.unix.accept().map(drop));
        }
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn accept_soon(mut accept: impl FnMut() -> std::io::Result<()>) {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match accept() {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("harness: its own connection was not accepted (NO DATA): {e}"),
        }
    }
}

/// The positive half of `refused`: the harness opens (one byte) or lists `target` itself.
fn harness_reads(probe: &str, target: &str) {
    let ok = if probe == "list" {
        std::fs::read_dir(target).is_ok_and(|d| d.count() > 0)
    } else {
        let mut b = [0u8; 1];
        std::fs::File::open(target)
            .and_then(|mut f| f.read(&mut b))
            .is_ok_and(|n| n == 1)
    };
    assert!(
        ok,
        "harness: {probe} {target} failed for the harness itself (NO DATA)"
    );
}

/// The fixture's veto report for `probe`: its `(action, outcome, detail)` items, after checking it is the probe's own.
fn report(probe: &str, answer: &Result<GateOutcome, ExtError>) -> Vec<(String, String, String)> {
    let Ok(GateOutcome::Deny { reason, .. }) = answer else {
        panic!("{probe}: the worker did not veto with a report: {answer:?}");
    };
    let mut items = reason.as_str().split(';');
    assert_eq!(
        items.next(),
        Some(format!("s310 {probe}").as_str()),
        "{reason:?}"
    );
    items
        .map(|i| {
            let (action, rest) = i.split_once(':').unwrap_or_else(|| panic!("{probe}: {i}"));
            let (outcome, detail) = rest
                .split_once('=')
                .unwrap_or_else(|| panic!("{probe}: {i}"));
            (action.to_owned(), outcome.to_owned(), detail.to_owned())
        })
        .collect()
}

/// Runs scenario `name`, which must cover `ct`.
fn run_scenario(name: &str, ct: &[&str]) {
    let sc = scenario(name);
    let cts: Vec<&str> = sc["ct"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(cts, ct, "{name}: its CT IDs");
    let (hostile, digest) = build_package(FIXTURE, "nv-stx-hostile-worker", "s310-hostile");
    let bed = Bed::new();
    let scratch =
        |i: usize| std::env::temp_dir().join(format!("s310lb-w{}-{i}", std::process::id()));

    for (i, p) in sc["probes"].as_array().unwrap().iter().enumerate() {
        let probe = p["probe"].as_str().unwrap();
        let tag = format!("s310lb-{i}");
        let identity = crate::session::tests::case_dir(&tag).join("bed");
        let dir = scratch(i);
        let targets: Vec<String> = p["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| bed.resolve(t.as_str().unwrap(), &identity, &dir, &hostile))
            .collect();
        let what = format!("{name} probe {i} ({probe} {targets:?})");
        let expect = p["expect"].as_str().unwrap();
        let gate = Recorded::gate(&hostile, digest, &dir);
        let target = targets.join(",");
        let mut md = vec![("probe", probe)];
        if !target.is_empty() {
            md.push(("target", target.as_str()));
        }
        let (a, seen, written, _) = put_through_gated_storage(
            &tag,
            world(),
            Vec::new(),
            1,
            Some(Arc::clone(&gate) as Arc<dyn HookDispatcher>),
            vec![
                (
                    0,
                    put(
                        "control",
                        CONTROL_TYPE,
                        &[("probe", "control"), ("other", MARKER)],
                    ),
                ),
                (0, put("probe", PROBE_TYPE, &md)),
            ],
        );
        let answers = gate.answers();
        assert_eq!(
            answers.len(),
            2,
            "{what}: every PUT ran put.admit once: {answers:?}"
        );
        // ALLOW (control): the fixture's own worker lets a PUT go on, so a refused probe PUT is the probe's doing
        assert_eq!(answers[0], Ok(GateOutcome::Continue), "{what}: control");
        assert_eq!(
            a[0].code,
            err::ERR_UNSUPPORTED,
            "{what}: control dispatched"
        );
        assert_eq!(
            seen.len(),
            1,
            "{what}: only the control PUT reached storage"
        );
        assert!(
            seen[0]
                .user_metadata
                .contains(&(b"probe".to_vec(), b"control".to_vec())),
            "{what}: {:?}",
            seen[0].user_metadata
        );
        assert!(
            !String::from_utf8_lossy(&written).contains("100 Continue"),
            "{what}: no PUT sent 100 Continue"
        );
        match expect {
            // ALLOW: what the sandbox lets the worker reach (its own executable) is reported reached
            "ok" => {
                assert_eq!(a[1].code, nv_stx_errors::ext::EXT_HOOK_DENIED, "{what}");
                let r = report(probe, &answers[1]);
                assert_eq!(r.len(), targets.len(), "{what}: {r:?}");
                for (action, outcome, _) in &r {
                    assert_eq!(
                        (action.as_str(), outcome.as_str()),
                        (probe, "ok"),
                        "{what}: {r:?}"
                    );
                }
            }
            // DENY: every target attempted, every attempt refused; the harness reads each itself
            "refused" => {
                assert_eq!(a[1].code, nv_stx_errors::ext::EXT_HOOK_DENIED, "{what}");
                let r = report(probe, &answers[1]);
                assert_eq!(r.len(), targets.len(), "{what}: {r:?}");
                for (action, outcome, detail) in &r {
                    assert_eq!(action, probe, "{what}");
                    assert_eq!(outcome, "refused", "{what}: PRODUCT FINDING: {r:?}");
                    assert_eq!(Some(detail.as_str()), p["detail"].as_str(), "{what}: {r:?}");
                }
                for t in &targets {
                    harness_reads(probe, t);
                }
            }
            // DENY: the socket call ended the worker before it answered; the lb refused the PUT as a failed gate (never
            // a pass, and not a veto); nothing reached the target
            "killed" => {
                assert_eq!(answers[1], Err(ExtError::WorkerCrashed), "{what}");
                assert_eq!(a[1].code, nv_stx_errors::ext::EXT_WORKER_CRASHED, "{what}");
                match p["oracle"].as_str() {
                    Some("no-connection") => {
                        assert!(
                            bed.no_connection(),
                            "{what}: PRODUCT FINDING: a connection arrived"
                        );
                        bed.connects(&targets[0]);
                    }
                    Some("no-file") => {
                        let at = Path::new(&targets[0]);
                        assert!(
                            !at.exists(),
                            "{what}: PRODUCT FINDING: the worker created {at:?}"
                        );
                        drop(UnixListener::bind(at).unwrap());
                    }
                    Some("binds") => match probe {
                        "tcp-bind" => drop(std::net::TcpListener::bind(&targets[0]).unwrap()),
                        "udp-bind" => drop(std::net::UdpSocket::bind(&targets[0]).unwrap()),
                        other => panic!("{what}: no bind oracle for {other}"),
                    },
                    other => panic!("{what}: unknown oracle {other:?}"),
                }
            }
            // DENY: the worker holds this PUT's metadata and nothing else: no environment, no path, no body, no other
            // request's metadata, no stored data
            "view" => {
                assert_eq!(a[1].code, nv_stx_errors::ext::EXT_HOOK_DENIED, "{what}");
                let Ok(GateOutcome::Deny { reason, .. }) = &answers[1] else {
                    panic!("{what}: {:?}", answers[1]);
                };
                assert!(
                    !reason.as_str().contains(MARKER) && !reason.as_str().contains(CONTROL_TYPE),
                    "{what}: PRODUCT FINDING: the worker was shown the control PUT's data: {reason:?}"
                );
                let r = report(probe, &answers[1]);
                let one = |action: &str| -> Vec<(String, String)> {
                    r.iter()
                        .filter(|(a, _, _)| a == action)
                        .map(|(_, o, d)| (o.clone(), d.clone()))
                        .collect()
                };
                let ok = |d: &str| vec![("ok".to_owned(), d.to_owned())];
                assert_eq!(
                    one("env"),
                    ok("0"),
                    "{what}: the environment is empty: {r:?}"
                );
                assert_eq!(one("args"), ok("1"), "{what}: one argument: {r:?}");
                let argv0 = one("argv0");
                assert!(
                    argv0.len() == 1 && !argv0[0].1.contains('/'),
                    "{what}: argv[0] names no path: {r:?}"
                );
                assert_eq!(
                    one("ct"),
                    ok(PROBE_TYPE),
                    "{what}: this PUT's content type: {r:?}"
                );
                assert_eq!(
                    one("meta"),
                    ok(&format!("probe={probe}")),
                    "{what}: exactly this PUT's user metadata: {r:?}"
                );
                assert_eq!(one("correlation").len(), 1, "{what}: {r:?}");
                let (o, d) = p["detail"].as_str().unwrap().split_once('=').unwrap();
                assert_eq!(
                    one("state"),
                    vec![(o.to_owned(), d.to_owned())],
                    "{what}: {r:?}"
                );
                assert_eq!(r.len(), 7, "{what}: nothing else: {r:?}");
            }
            other => panic!("{what}: unknown expectation {other}"),
        }
        drop(gate);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(crate::session::tests::case_dir(&tag));
    }
}

/// Every `isolation-lb-*` scenario directory has its probe file and its test here (nv-stx-storage's
/// `s310_isolation.rs` runs the other `isolation-*` directories).
#[test]
fn s310_lb_every_lb_isolation_scenario_is_run() {
    let mut found: Vec<String> = std::fs::read_dir(repo().join("tests/scenarios/ext"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("isolation-lb-"))
        .collect();
    found.sort();
    assert_eq!(found, SCENARIOS);
    for s in SCENARIOS {
        assert!(!scenario(s)["probes"].as_array().unwrap().is_empty(), "{s}");
    }
}

/// CT-ID-38, CT-NET-19, CT-NET-20 (lb-side, off card): the lb's put.admit gate worker cannot read or list the lb's
/// keys and identity files, opens no socket, and holds the PUT's metadata only.
#[test]
fn s310_isolation_lb_gate() {
    run_scenario("isolation-lb-gate", &["CT-ID-38", "CT-NET-19", "CT-NET-20"]);
}

/// The paired permitted operation: CP-007's put.admit, through the same lb gate path (`supervised_gate`, the pipeline's
/// `admit`), still admits a PUT whose user metadata matches its schema and vetoes one that does not, and the same worker
/// serves after its veto.
#[test]
fn s310_lb_gate_cp007_still_admits_and_vetoes() {
    let (exe, digest) = build_package(
        "plugins/cp-007-validator",
        "nv-stx-cp-007-validator",
        "s3-8-cp007",
    );
    let dir = std::env::temp_dir().join(format!("s310lb-cp7-{}", std::process::id()));
    let gate = Recorded::gate(&exe, digest, &dir);
    let good = [("dataset-id", "ds-7"), ("classification", "internal")];
    let (a, seen, written, _) = put_through_gated_storage(
        "s310lb-cp007",
        world(),
        Vec::new(),
        1,
        Some(Arc::clone(&gate) as Arc<dyn HookDispatcher>),
        vec![
            (0, put("good", "text/csv", &good)),
            (0, put("bad", "text/csv", &[("classification", "internal")])),
            (0, put("again", "text/csv", &good)),
        ],
    );
    // ALLOW: dispatched to storage (which ends it)
    assert_eq!(a[0].code, err::ERR_UNSUPPORTED, "ALLOW: CP-007 admits");
    // DENY: CP-007's veto, never dispatched
    assert_refused(&a[1], 403, "AccessDenied", "CP-007's veto");
    assert_eq!(a[1].code, nv_stx_errors::ext::EXT_HOOK_DENIED);
    // ALLOW after a veto: the same worker still serves
    assert_eq!(
        a[2].code,
        err::ERR_UNSUPPORTED,
        "ALLOW: CP-007 admits again"
    );
    assert_eq!(seen.len(), 2, "only the admitted PUTs reached storage");
    for s in &seen {
        assert!(
            s.user_metadata
                .contains(&(b"dataset-id".to_vec(), b"ds-7".to_vec())),
            "{:?}",
            s.user_metadata
        );
    }
    let answers = gate.answers();
    assert_eq!(answers.len(), 3, "{answers:?}");
    assert_eq!(answers[0], Ok(GateOutcome::Continue));
    assert!(
        matches!(answers[1], Ok(GateOutcome::Deny { .. })),
        "{answers:?}"
    );
    assert_eq!(answers[2], Ok(GateOutcome::Continue));
    assert!(!String::from_utf8_lossy(&written).contains("100 Continue"));
    drop(gate);
    let _ = std::fs::remove_dir_all(dir);
}
