//! CT-DEP-54 (the helper's half; KMS launch token, slice (a)): a role unit's `UnitControl` in a temporary root laid out
//! as a card (`/run/nv-stx/helper`, `/run/systemd/system`, `roles/kms/active -> ../../releases/<d>`), with a recording
//! [`Systemctl`] and a fixed persisted epoch. Hermetic: no systemctl runs.
//!
//! The oracles are this file's constants: the token is a fresh [`InstanceToken`], the expected file and drop-in texts
//! are spelled out here, and the release is the directory name the bed chose.
//!
//! ALLOW: a start (and a restart) with a token writes the root 0600 file holding exactly the `NVSTX_INSTANCE_TOKEN`
//! line and the drop-in holding only `EnvironmentFile=`, both in place when systemctl starts the unit, and runs exactly
//! `[daemon-reload, start|restart nv-stx-kms.service]`. DENY: the token is on no argv and in no log, refusal, result or
//! done-ring line; stop, and a failed start, leave neither the file nor the drop-in; a start without a token, a token
//! on a provider unit or on a stop, a malformed token, another release, a stale epoch on a start or restart and another
//! op are refused with no systemctl call and no token file. Stop (the co-owners' Stop ruling, Q-c) needs only the compiled
//! row: a stale epoch, another release, an unreadable journal or a unit never started still stop it and leave no token;
//! a stop of a unit outside the row is refused.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use super::*;
use nv_stx_config::instance_token::InstanceToken;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

const OP1: &str = "op_01h00000000000000000000001";
const OP2: &str = "op_01h00000000000000000000002";
const ND: &str = "nd_01h00000000000000000000000";

/// The persisted development epoch the fake journal reports.
const EPOCH: u64 = 10;

/// The role release's directory name, chosen here.
const D: &str = "7a3c5e7d9b1f2a4c6e8d0b2f4a6c8e0d1b3f5a7c9e2d4b6f8a0c2e4d6b8f0a1c";

const KMS: &str = "nv-stx-kms.service";

/// The file and drop-in this slice must write, spelled out (not derived from the code's constants).
const ENV_FILE: &str = "run/nv-stx/helper/launch/nv-stx-kms.service.env";
const DROPIN_FILE: &str = "run/systemd/system/nv-stx-kms.service.d/60-nv-stx-instance-token.conf";
const DROPIN_TEXT: &str =
    "[Service]\nEnvironmentFile=/run/nv-stx/helper/launch/nv-stx-kms.service.env\n";

static SEQ: AtomicU32 = AtomicU32::new(0);

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

struct Bed {
    dir: PathBuf,
    host: Host,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A root laid out as a card for a role unit: the helper's runtime directories, systemd's runtime unit directory and
/// the KMS role's admitted release (`roles/kms/active -> ../../releases/<D>`, `bin/nv-stx-kms` 0555). Owners are this
/// process's uid and gid.
fn bed() -> Bed {
    let dir = std::env::temp_dir().join(format!(
        "ucr-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let state = dir.join("var/lib/nv-stx");
    std::fs::create_dir_all(state.join(format!("releases/{D}/bin"))).unwrap();
    std::fs::write(state.join(format!("releases/{D}/bin/nv-stx-kms")), b"exe").unwrap();
    mode(&state.join(format!("releases/{D}/bin/nv-stx-kms")), 0o555);
    std::fs::create_dir_all(state.join("roles/kms")).unwrap();
    std::os::unix::fs::symlink(
        format!("../../releases/{D}"),
        state.join("roles/kms/active"),
    )
    .unwrap();
    for (rel, m) in [
        ("run/nv-stx/helper", 0o755),
        ("run/nv-stx/helper/queue", 0o770),
        ("run/nv-stx/helper/results", 0o770),
        ("run/systemd/system", 0o755),
    ] {
        std::fs::create_dir_all(dir.join(rel)).unwrap();
        mode(&dir.join(rel), m);
    }
    for p in [
        "run",
        "run/nv-stx",
        "run/systemd",
        "var",
        "var/lib",
        "var/lib/nv-stx",
        "var/lib/nv-stx/releases",
        &format!("var/lib/nv-stx/releases/{D}"),
        &format!("var/lib/nv-stx/releases/{D}/bin"),
        "var/lib/nv-stx/roles",
        "var/lib/nv-stx/roles/kms",
    ] {
        mode(&dir.join(p), 0o755);
    }
    mode(&dir, 0o755);
    let probe = dir.join("probe");
    std::fs::write(&probe, b"").unwrap();
    let pm = std::fs::metadata(&probe).unwrap();
    std::fs::remove_file(&probe).unwrap();
    let (uid, gid) = (pm.uid(), pm.gid());
    let root = rustix::fs::open(
        dir.as_path(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    Bed {
        host: Host {
            root,
            root_path: dir.clone(),
            root_uid: uid,
            root_gid: gid,
            agent: Ok(AgentIds { uid, gid }),
        },
        dir,
    }
}

fn release() -> String {
    format!("sha256:{D}")
}

fn request(
    id: &str,
    unit: &str,
    op: &str,
    release: &str,
    epoch: u64,
    token: Option<&str>,
) -> serde_json::Value {
    let mut v = serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND,
        "journal_seq": 7, "expected_development_epoch": epoch,
        "action": {"verb": "unit_control", "unit": unit, "op": op, "expected_release": release}});
    if let Some(t) = token {
        v["action"]["instance_token"] = serde_json::json!(t);
    }
    v
}

fn launch(id: &str, op: &str, token: Option<&str>) -> serde_json::Value {
    request(id, KMS, op, &release(), EPOCH, token)
}

fn put(b: &Bed, v: &serde_json::Value) {
    let id = v["request_id"].as_str().unwrap();
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(v).unwrap()).unwrap();
    mode(&p, 0o600);
}

fn result_bytes(b: &Bed, id: &str) -> Option<Vec<u8>> {
    std::fs::read(b.dir.join(format!("run/nv-stx/helper/results/{id}.json"))).ok()
}

fn result(b: &Bed, id: &str) -> serde_json::Value {
    serde_json::from_slice(&result_bytes(b, id).unwrap()).unwrap()
}

/// The persisted epoch, fixed; the role rule reads no installation record.
struct Epoch(u64);

impl JournalSource for Epoch {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(self.0).unwrap())
    }
    fn installations(&mut self) -> Result<Fold, Refusal> {
        Err(Refusal::refused(
            "harness: the role rule reads no 0x8032 record",
        ))
    }
}

/// What a launch call saw: the token file's bytes and mode, and the drop-in's text (`None`: absent).
type Seen = (Option<Vec<u8>>, Option<u32>, Option<String>);

/// Records each call; `fail` makes that call exit 1. On a start or restart it records what the unit would launch with.
struct Rec {
    calls: Vec<Call>,
    fail: Option<Call>,
    env: PathBuf,
    dropin: PathBuf,
    at_launch: Vec<Seen>,
}

impl Systemctl for Rec {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        if matches!(call, Call::StartRole(_) | Call::RestartRole(_)) {
            self.at_launch.push((
                std::fs::read(&self.env).ok(),
                std::fs::metadata(&self.env)
                    .ok()
                    .map(|m| m.permissions().mode() & 0o7777),
                std::fs::read_to_string(&self.dropin).ok(),
            ));
        }
        Ok(ChildStatus::Exited(i32::from(self.fail == Some(call))))
    }
}

fn rec(b: &Bed) -> Rec {
    Rec {
        calls: Vec::new(),
        fail: None,
        env: b.dir.join(ENV_FILE),
        dropin: b.dir.join(DROPIN_FILE),
        at_launch: Vec::new(),
    }
}

fn kms() -> &'static RoleUnit {
    role_unit(KMS).unwrap()
}

fn run(b: &Bed, r: &mut Rec) -> Result<Done, Refusal> {
    drain_queue(&b.host, r, &mut Epoch(EPOCH))
}

fn argvs(r: &Rec) -> Vec<Vec<&'static str>> {
    r.calls.iter().map(|c| c.argv()).collect()
}

/// No token file, temporary token file or drop-in remains.
fn no_token_left(b: &Bed) {
    assert!(!b.dir.join(ENV_FILE).exists(), "the token file remains");
    assert!(
        !b.dir
            .join("run/nv-stx/helper/launch/.nv-stx-kms.service.env.tmp")
            .exists(),
        "the temporary token file remains"
    );
    assert!(!b.dir.join(DROPIN_FILE).exists(), "the drop-in remains");
}

/// A refused, parsed request: zero calls, a `refused` result naming `cause`, no token file.
fn denied(b: &Bed, id: &str, cause: &str) {
    let mut r = rec(b);
    let e = run(b, &mut r).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    let res = result(b, id);
    assert_eq!(res["outcome"], "refused");
    assert!(res["detail"].as_str().unwrap().contains(cause));
    no_token_left(b);
}

/// Every event and span field the helper logs while `f` runs, as `name=value` text.
fn captured<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone)]
    struct Capture(Arc<Mutex<String>>);
    struct V<'a>(&'a mut String);
    impl tracing::field::Visit for V<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            span.record(&mut V(&mut self.0.lock().unwrap()));
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            values.record(&mut V(&mut self.0.lock().unwrap()));
        }
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut s = self.0.lock().unwrap();
            s.push('\n');
            event.record(&mut V(&mut s));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let c = Capture(Arc::default());
    let out = tracing::subscriber::with_default(c.clone(), f);
    let text = c.0.lock().unwrap().clone();
    (out, text)
}

/// ALLOW: a start with a token places the 0600 file (exactly the `NVSTX_INSTANCE_TOKEN` line, in a root 0700
/// directory) and the drop-in (only `EnvironmentFile=`) before systemctl starts the unit, and runs exactly
/// `[daemon-reload, start nv-stx-kms.service]`.
#[test]
fn ct_dep_54_allow_role_start_places_the_token_and_starts() {
    let b = bed();
    let token = InstanceToken::generate().unwrap();
    let hex = token.env_value();
    put(&b, &launch(OP1, "start", Some(&hex)));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r).unwrap(), Done::Executed);
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartRole(kms())]);
    assert_eq!(
        argvs(&r),
        [
            vec!["/usr/bin/systemctl", "daemon-reload"],
            vec!["/usr/bin/systemctl", "start", KMS]
        ]
    );
    let line = format!("NVSTX_INSTANCE_TOKEN={hex}\n");
    assert_eq!(
        r.at_launch,
        [(
            Some(line.clone().into_bytes()),
            Some(0o600),
            Some(DROPIN_TEXT.to_owned())
        )]
    );
    // the files stay while the unit runs (systemd re-reads the file on its own restarts)
    assert_eq!(
        std::fs::read(b.dir.join(ENV_FILE)).unwrap(),
        line.as_bytes()
    );
    let dm = std::fs::metadata(b.dir.join("run/nv-stx/helper/launch")).unwrap();
    assert_eq!(dm.permissions().mode() & 0o7777, 0o700);
    assert_eq!(dm.uid(), b.host.root_uid);
    assert_eq!(
        std::fs::read_to_string(b.dir.join(DROPIN_FILE)).unwrap(),
        DROPIN_TEXT
    );
    assert_eq!(result(&b, OP1)["outcome"], "executed");
}

/// ALLOW: a restart with a new token replaces the file's token and runs `[daemon-reload, restart nv-stx-kms.service]`.
#[test]
fn ct_dep_54_allow_role_restart_replaces_the_token() {
    let b = bed();
    let first = InstanceToken::generate().unwrap().env_value();
    let second = InstanceToken::generate().unwrap().env_value();
    put(&b, &launch(OP1, "start", Some(&first)));
    run(&b, &mut rec(&b)).unwrap();
    put(&b, &launch(OP2, "restart", Some(&second)));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r).unwrap(), Done::Executed);
    assert_eq!(r.calls, [Call::DaemonReload, Call::RestartRole(kms())]);
    assert_eq!(argvs(&r)[1], vec!["/usr/bin/systemctl", "restart", KMS]);
    let line = format!("NVSTX_INSTANCE_TOKEN={second}\n");
    assert_eq!(r.at_launch[0].0.as_deref(), Some(line.as_bytes()));
    assert_eq!(r.at_launch[0].2.as_deref(), Some(DROPIN_TEXT));
    assert_eq!(result(&b, OP2)["outcome"], "executed");
}

/// DENY (the token never leaves its file): over an executed start, a refused stop with a token and a failed start,
/// no recorded systemctl argv, logged field, refusal, result file or done-ring byte holds the token, and the
/// drop-in does not either.
#[test]
fn ct_dep_54_deny_the_token_is_on_no_argv_log_result_or_done_ring() {
    let token = InstanceToken::generate().unwrap();
    let hex = token.env_value();
    let leaks = |what: &str, s: &str| {
        assert!(!s.contains(&hex), "{what} holds the token: {s}");
        // no 16-character run of it either (a truncated or split print)
        for w in hex.as_bytes().windows(16) {
            let w = std::str::from_utf8(w).unwrap();
            assert!(!s.contains(w), "{what} holds part of the token: {s}");
        }
    };
    let b = bed();
    let mut seen = String::new();
    // an executed start
    put(&b, &launch(OP1, "start", Some(&hex)));
    let mut r = rec(&b);
    let (out, logs) = captured(|| {
        let out = run(&b, &mut r);
        report(&out);
        out
    });
    assert!(out.is_ok());
    seen.push_str(&logs);
    seen.push_str(&format!("{:?}", argvs(&r)));
    seen.push_str(&String::from_utf8(result_bytes(&b, OP1).unwrap()).unwrap());
    leaks(
        "the drop-in",
        &std::fs::read_to_string(b.dir.join(DROPIN_FILE)).unwrap(),
    );
    // a stop that carries a token is refused
    put(&b, &launch(OP2, "stop", Some(&hex)));
    let mut r = rec(&b);
    let (out, logs) = captured(|| {
        let out = run(&b, &mut r);
        report(&out);
        out
    });
    let e = out.unwrap_err();
    seen.push_str(&e.detail);
    seen.push_str(&format!("{e:?}"));
    seen.push_str(&logs);
    seen.push_str(&String::from_utf8(result_bytes(&b, OP2).unwrap()).unwrap());
    // a failed start, on a fresh bed
    let b2 = bed();
    put(&b2, &launch(OP1, "start", Some(&hex)));
    let mut r = rec(&b2);
    r.fail = Some(Call::StartRole(kms()));
    let (out, logs) = captured(|| {
        let out = run(&b2, &mut r);
        report(&out);
        out
    });
    let e = out.unwrap_err();
    seen.push_str(&e.detail);
    seen.push_str(&logs);
    seen.push_str(&format!("{:?}", argvs(&r)));
    seen.push_str(&String::from_utf8(result_bytes(&b2, OP1).unwrap()).unwrap());
    for bed in [&b, &b2] {
        seen.push_str(
            &String::from_utf8(std::fs::read(bed.dir.join("run/nv-stx/helper/done")).unwrap())
                .unwrap(),
        );
    }
    // the oracle saw something: the logs name the runs, the results and the ring are not empty
    assert!(seen.contains("drain-queue"), "no log was captured: {seen}");
    assert!(seen.contains("executed") && seen.contains("refused"));
    leaks(
        "an argv, a log, a refusal, a result or the done ring",
        &seen,
    );
}

/// DENY (removed on stop): after a start, a stop runs `[stop nv-stx-kms.service, daemon-reload]` and leaves neither
/// the token file nor the drop-in; a stop whose systemctl fails removes them too (and is reported).
#[test]
fn ct_dep_54_deny_stop_removes_the_token_file_and_dropin() {
    for fail in [false, true] {
        let b = bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &launch(OP1, "start", Some(&hex)));
        run(&b, &mut rec(&b)).unwrap();
        assert!(b.dir.join(ENV_FILE).exists());
        put(&b, &launch(OP2, "stop", None));
        let mut r = rec(&b);
        if fail {
            r.fail = Some(Call::StopRole(kms()));
        }
        let out = run(&b, &mut r);
        assert_eq!(r.calls, [Call::StopRole(kms()), Call::DaemonReload]);
        assert_eq!(argvs(&r)[0], vec!["/usr/bin/systemctl", "stop", KMS]);
        assert_eq!(out.is_err(), fail);
        assert_eq!(
            result(&b, OP2)["outcome"],
            if fail { "refused" } else { "executed" }
        );
        no_token_left(&b);
    }
}

/// DENY (a failed launch leaves no token): a start whose `systemctl start` or `daemon-reload` fails, and a start whose
/// drop-in cannot be written, remove the token file and the drop-in and reload.
#[test]
fn ct_dep_54_deny_a_failed_start_leaves_no_token_file() {
    for fail in [Call::StartRole(kms()), Call::DaemonReload] {
        let b = bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &launch(OP1, "start", Some(&hex)));
        let mut r = rec(&b);
        r.fail = Some(fail);
        let e = run(&b, &mut r).unwrap_err();
        assert!(e.transient, "{e:?}");
        assert_eq!(result(&b, OP1)["outcome"], "refused");
        assert_eq!(r.calls.last(), Some(&Call::DaemonReload), "{:?}", r.calls);
        no_token_left(&b);
    }
    // the drop-in's directory is a file: the token file was written first, and is removed
    let b = bed();
    std::fs::write(b.dir.join("run/systemd/system/nv-stx-kms.service.d"), b"").unwrap();
    let hex = InstanceToken::generate().unwrap().env_value();
    put(&b, &launch(OP1, "start", Some(&hex)));
    let mut r = rec(&b);
    assert!(run(&b, &mut r).is_err());
    assert_eq!(r.calls, [Call::DaemonReload]);
    assert!(!b.dir.join(ENV_FILE).exists(), "the token file remains");
}

/// DENY: a start or restart of the role unit without a token is refused.
#[test]
fn ct_dep_54_deny_role_start_or_restart_without_a_token() {
    for op in ["start", "restart"] {
        let b = bed();
        put(&b, &launch(OP1, op, None));
        denied(&b, OP1, "needs an instance_token");
    }
}

/// DENY: a well-formed token on a provider unit, and on a role unit's stop, is refused.
#[test]
fn ct_dep_54_deny_a_token_on_a_provider_unit_or_a_role_stop() {
    let hex = InstanceToken::generate().unwrap().env_value();
    for op in ["start", "stop"] {
        let b = bed();
        put(
            &b,
            &request(
                OP1,
                "nv-stx-provider@cp-023.socket",
                op,
                &release(),
                EPOCH,
                Some(&hex),
            ),
        );
        denied(
            &b,
            OP1,
            "an instance_token is not accepted for a provider socket",
        );
    }
    let b = bed();
    put(&b, &launch(OP1, "stop", Some(&hex)));
    denied(&b, OP1, "accepted only with start or restart");
}

/// DENY: a malformed token (63 characters, uppercase, all zero) is refused before anything is trusted: no result, no
/// systemctl call, no token file.
#[test]
fn ct_dep_54_deny_a_malformed_token() {
    let hex = InstanceToken::generate().unwrap().env_value();
    let mut upper = hex.clone();
    upper.replace_range(..1, "A");
    for bad in [hex[..63].to_owned(), upper, "0".repeat(64)] {
        let b = bed();
        put(&b, &launch(OP1, "start", Some(&bad)));
        let mut r = rec(&b);
        let e = run(&b, &mut r).unwrap_err();
        assert!(e.detail.contains("instance_token"), "{}", e.detail);
        assert!(!e.detail.contains(&bad));
        assert!(r.calls.is_empty());
        assert!(result_bytes(&b, OP1).is_none());
        no_token_left(&b);
    }
}

/// DENY: another release, a stale epoch, an op other than start, restart or stop, and a role unit outside the
/// compiled set are refused with no systemctl call and no token file.
#[test]
fn ct_dep_54_deny_role_release_epoch_op_and_unit() {
    let hex = InstanceToken::generate().unwrap().env_value();
    let b = bed();
    let other = format!("sha256:{}", "ab".repeat(32));
    put(&b, &request(OP1, KMS, "start", &other, EPOCH, Some(&hex)));
    denied(&b, OP1, "is not the admitted release");
    // a stale epoch refuses a launch only: Stop checks no epoch (ruling Q-c; the stop tests below)
    for op in ["start", "restart"] {
        let b = bed();
        put(
            &b,
            &request(OP1, KMS, op, &release(), EPOCH - 1, Some(&hex)),
        );
        denied(&b, OP1, "is not the persisted epoch");
    }
    for op in ["reload", "reload_dropins"] {
        let b = bed();
        put(&b, &launch(OP1, op, Some(&hex)));
        denied(&b, OP1, "is not start, restart or stop of role unit");
    }
    // no roles/kms/active: no admitted release
    let b = bed();
    std::fs::remove_file(b.dir.join("var/lib/nv-stx/roles/kms/active")).unwrap();
    put(&b, &launch(OP1, "start", Some(&hex)));
    denied(&b, OP1, "has no admitted release");
    // a role unit outside the compiled set is not controlled
    let b = bed();
    put(
        &b,
        &request(
            OP1,
            "nv-stx-lb.service",
            "start",
            &release(),
            EPOCH,
            Some(&hex),
        ),
    );
    denied(&b, OP1, "is not a provider socket the helper may control");
}

/// A journal that cannot be read, counting every read: a role unit's Stop must not ask it.
struct Unreadable(u32);

impl JournalSource for Unreadable {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        self.0 += 1;
        Err(Refusal::transient(
            "harness: the host journal cannot be read",
        ))
    }
    fn installations(&mut self) -> Result<Fold, Refusal> {
        self.0 += 1;
        Err(Refusal::transient(
            "harness: the host journal cannot be read",
        ))
    }
}

/// A stop the helper executed: exactly `[stop nv-stx-kms.service, daemon-reload]`, an `executed` result, and neither
/// the token file nor the drop-in left.
fn stopped(b: &Bed, r: &Rec, out: Result<Done, Refusal>, id: &str) {
    assert_eq!(out.unwrap(), Done::Executed);
    assert_eq!(r.calls, [Call::StopRole(kms()), Call::DaemonReload]);
    assert_eq!(argvs(r)[0], vec!["/usr/bin/systemctl", "stop", KMS]);
    assert_eq!(result(b, id)["outcome"], "executed");
    no_token_left(b);
}

/// ALLOW (ruling Q-c): after a start at the persisted epoch, a Stop whose epoch is stale, and one naming another
/// release, still stop the unit and remove the token file and the drop-in.
#[test]
fn ct_dep_54_allow_role_stop_with_a_stale_epoch_or_another_release() {
    let other = format!("sha256:{}", "ab".repeat(32));
    for (epoch, rel) in [
        (EPOCH - 1, release()),
        (EPOCH + 1, release()),
        (EPOCH, other),
    ] {
        let b = bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &launch(OP1, "start", Some(&hex)));
        run(&b, &mut rec(&b)).unwrap();
        assert!(b.dir.join(ENV_FILE).exists() && b.dir.join(DROPIN_FILE).exists());
        put(&b, &request(OP2, KMS, "stop", &rel, epoch, None));
        let mut r = rec(&b);
        let out = run(&b, &mut r);
        stopped(&b, &r, out, OP2);
    }
}

/// ALLOW (ruling Q-c): with the journal unreadable (a harness source that fails every read) or absent (the production
/// reader over a root with no journal), a Stop still stops the unit and removes its token; the journal is never read.
#[test]
fn ct_dep_54_allow_role_stop_with_an_unreadable_or_absent_journal() {
    for absent in [false, true] {
        let b = bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &launch(OP1, "start", Some(&hex)));
        run(&b, &mut rec(&b)).unwrap();
        put(&b, &launch(OP2, "stop", None));
        let mut r = rec(&b);
        let out = if absent {
            assert!(
                read_journal_epoch(&b.host).is_err(),
                "the bed has a journal"
            );
            drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host))
        } else {
            let mut j = Unreadable(0);
            let out = drain_queue(&b.host, &mut r, &mut j);
            assert_eq!(j.0, 0, "Stop read the journal");
            out
        };
        stopped(&b, &r, out, OP2);
    }
}

/// ALLOW (ruling Q-c, idempotent): a Stop of a unit never started (no launch directory, no token file, no drop-in
/// directory) succeeds, and so does a second Stop after it.
#[test]
fn ct_dep_54_allow_role_stop_never_started_is_idempotent() {
    let b = bed();
    assert!(!b.dir.join("run/nv-stx/helper/launch").exists());
    assert!(
        !b.dir
            .join("run/systemd/system/nv-stx-kms.service.d")
            .exists()
    );
    for id in [OP1, OP2] {
        put(&b, &launch(id, "stop", None));
        let mut r = rec(&b);
        let out = run(&b, &mut r);
        stopped(&b, &r, out, id);
    }
}

/// DENY: a Stop of a unit outside the compiled role row (another role's service, a templated KMS name) is still refused
/// with no systemctl call.
#[test]
fn ct_dep_54_deny_role_stop_of_a_unit_outside_the_row() {
    for unit in [
        "nv-stx-lb.service",
        "nv-stx-kms@x.service",
        "nv-stx-kms.socket",
    ] {
        let b = bed();
        put(&b, &request(OP1, unit, "stop", &release(), EPOCH, None));
        denied(&b, OP1, "is not a provider socket the helper may control");
    }
}
