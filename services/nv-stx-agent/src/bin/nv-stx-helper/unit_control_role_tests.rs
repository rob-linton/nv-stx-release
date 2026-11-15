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
    // slice (b0): the generation the active RoleActivation record at ACTIVE_SEQ names (ruling 2, C3)
    std::fs::write(state.join("roles/kms/generation"), b"1\n").unwrap();
    mode(&state.join("roles/kms/generation"), 0o444);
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
        "journal_seq": ACTIVE_SEQ, "expected_development_epoch": epoch,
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

/// The seq of the KMS role's `active` `RoleActivation` record in [`Epoch`]'s journal, the `journal_seq` every launch
/// fixture carries (slice (b0), the co-owners' Q-a).
const ACTIVE_SEQ: u64 = 7;

/// A `RoleActivation` record of the KMS role, encoded by the one codec.
fn activation(release: &str, generation: u64, state: ActivationState) -> Vec<u8> {
    role_activation::encode(&role_activation::RoleActivation {
        role: ServiceRole::Kms,
        artifact: release.parse().unwrap(),
        generation: std::num::NonZeroU64::new(generation).unwrap(),
        state,
    })
    .unwrap()
}

/// A host journal's `RoleActivation` frames `(seq, payload)`, folded by the one fold.
fn folded(frames: &[(u64, Vec<u8>)]) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
    role_activation::fold(frames.iter().map(|(seq, p)| role_activation::Frame {
        seq: *seq,
        record_type: role_activation::RECORD_TYPE,
        payload_version: 1,
        payload: p,
    }))
    .map_err(|e| Refusal::refused(e.to_string()))
}

/// The persisted epoch, fixed, and (slice (b0)) the KMS role activated at generation 1 by the record at
/// [`ACTIVE_SEQ`], `activating` at 6 and `active` at 7, matching the bed's `roles/kms/{active,generation}`; the role
/// rule reads no installation record.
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
    fn role_activations(&mut self) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
        folded(&[
            (6, activation(&release(), 1, ActivationState::Activating)),
            (
                ACTIVE_SEQ,
                activation(&release(), 1, ActivationState::Active),
            ),
        ])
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

fn argvs(r: &Rec) -> Vec<Vec<String>> {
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
    // a service unit outside the compiled set is not controlled (nv-stx-lb.service has a row since S4.22 slice 1b-2;
    // nv-stx-console.service, a shipped service with no row, stands outside the set)
    let b = bed();
    put(
        &b,
        &request(
            OP1,
            "nv-stx-console.service",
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
    fn role_activations(&mut self) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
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

/// DENY: a Stop of a unit outside the compiled role rows (a shipped service with no row, a templated KMS name) is still
/// refused with no systemctl call. (nv-stx-lb.service has a row since S4.22 slice 1b-2; nv-stx-console.service stands
/// outside the set.)
#[test]
fn ct_dep_54_deny_role_stop_of_a_unit_outside_the_row() {
    for unit in [
        "nv-stx-console.service",
        "nv-stx-kms@x.service",
        "nv-stx-kms.socket",
    ] {
        let b = bed();
        put(&b, &request(OP1, unit, "stop", &release(), EPOCH, None));
        denied(&b, OP1, "is not a provider socket the helper may control");
    }
}

// Slice (b0): a role start's journal_seq binds to the activation that set the current roles/kms/active and generation
// (the co-owners' Q-a; ruling 2, C2 and C3).

/// A host journal of `RoleActivation` frames `(seq, payload)` at the persisted epoch [`EPOCH`].
struct Journal(Vec<(u64, Vec<u8>)>);

impl JournalSource for Journal {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(EPOCH).unwrap())
    }
    fn installations(&mut self) -> Result<Fold, Refusal> {
        Err(Refusal::refused(
            "harness: the role rule reads no 0x8032 record",
        ))
    }
    fn role_activations(&mut self) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
        folded(&self.0)
    }
}

/// Another release digest, which no bed directory holds.
const E: &str = "sha256:e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00";

fn launch_at(id: &str, op: &str, token: &str, seq: u64) -> serde_json::Value {
    let mut v = launch(id, op, Some(token));
    v["journal_seq"] = serde_json::json!(seq);
    v
}

/// The start of `b`'s queued request over `journal` was refused naming `cause`, with no systemctl call and no token.
fn denied_over(b: &Bed, id: &str, journal: Vec<(u64, Vec<u8>)>, cause: &str) {
    let mut r = rec(b);
    let e = drain_queue(&b.host, &mut r, &mut Journal(journal)).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    assert_eq!(result(b, id)["outcome"], "refused");
    no_token_left(b);
}

/// DENY: a start or restart whose journal_seq is not the KMS role's current `active` record is refused with no
/// systemctl call and no token: the `activating` record before it (a start never passes on `activating`), a seq with
/// no record, a superseded `active` record, an `active` record of a release the link does not name, a generation
/// file the record does not match or that is absent, and the partial switch C2 leaves fail-closed (the link at the
/// new release, the generation not written).
#[test]
fn b0_deny_role_start_whose_journal_seq_is_not_the_current_activation_record() {
    use ActivationState::{Activating, Active};
    let tok = InstanceToken::generate().unwrap().env_value();
    let d = release();
    let base = || {
        vec![
            (6, activation(&d, 1, Activating)),
            (ACTIVE_SEQ, activation(&d, 1, Active)),
        ]
    };
    // the activating record, and a seq naming nothing
    for (op, seq) in [("start", 6), ("restart", 6), ("start", 99), ("start", 1)] {
        let b = bed();
        put(&b, &launch_at(OP1, op, &tok, seq));
        denied_over(
            &b,
            OP1,
            base(),
            &format!(
                "journal_seq {seq} is not role kms's current active RoleActivation record (seq 7)"
            ),
        );
    }
    // superseded: a later activation of E is active, so seq 7 is no longer current; and that later record names a
    // release the link (still at D) does not
    let superseded = || {
        let mut j = base();
        j.push((8, activation(E, 2, Activating)));
        j.push((9, activation(E, 2, Active)));
        j
    };
    let b = bed();
    put(&b, &launch_at(OP1, "start", &tok, ACTIVE_SEQ));
    denied_over(
        &b,
        OP1,
        superseded(),
        "journal_seq 7 is not role kms's current active RoleActivation record (seq 9)",
    );
    let b = bed();
    put(&b, &launch_at(OP1, "start", &tok, 9));
    denied_over(
        &b,
        OP1,
        superseded(),
        "is not the release roles/kms/active names",
    );
    // the generation file disagrees with the record, or is absent
    let b = bed();
    let g = b.dir.join("var/lib/nv-stx/roles/kms/generation");
    std::fs::remove_file(&g).unwrap();
    std::fs::write(&g, b"2\n").unwrap();
    mode(&g, 0o444);
    put(&b, &launch_at(OP1, "start", &tok, ACTIVE_SEQ));
    denied_over(
        &b,
        OP1,
        base(),
        "roles/kms/generation is 2, not generation 1",
    );
    let b = bed();
    std::fs::remove_file(b.dir.join("var/lib/nv-stx/roles/kms/generation")).unwrap();
    put(&b, &launch_at(OP1, "start", &tok, ACTIVE_SEQ));
    denied_over(
        &b,
        OP1,
        base(),
        "roles/kms/generation is absent, not generation 1",
    );
    // C2's partial switch: E was active at generation 1, an activation of D at generation 2 switched the link to D
    // and never wrote the generation (the bed: link at D, generation 1); neither record authorizes a start
    let partial = vec![
        (3, activation(E, 1, Activating)),
        (4, activation(E, 1, Active)),
        (6, activation(&d, 2, Activating)),
    ];
    for (seq, cause) in [
        (
            4,
            "the active RoleActivation record at seq 4 is not the release roles/kms/active names",
        ),
        (
            6,
            "journal_seq 6 is not role kms's current active RoleActivation record (seq 4)",
        ),
    ] {
        let b = bed();
        put(&b, &launch_at(OP1, "start", &tok, seq));
        denied_over(&b, OP1, partial.clone(), cause);
    }
    // a journal with no RoleActivation record: the role was never activated
    let b = bed();
    put(&b, &launch_at(OP1, "start", &tok, ACTIVE_SEQ));
    denied_over(&b, OP1, Vec::new(), "role kms was never activated");
}

/// ALLOW: a start and a restart whose journal_seq names the KMS role's current `active` record, whose release and
/// generation are the bed's link and generation file, launch; a failed activation after it (an `activating` and a
/// `failed` record of another release at generation 2) changes nothing.
#[test]
fn b0_allow_role_start_whose_journal_seq_is_the_current_activation_record() {
    use ActivationState::{Activating, Active, Failed};
    let d = release();
    let journal = || {
        vec![
            (2, activation(E, 1, Activating)),
            (3, activation(E, 1, Failed)),
            (6, activation(&d, 1, Activating)),
            (ACTIVE_SEQ, activation(&d, 1, Active)),
            (9, activation(E, 2, Activating)),
            (10, activation(E, 2, Failed)),
        ]
    };
    for (op, call) in [
        ("start", Call::StartRole(kms())),
        ("restart", Call::RestartRole(kms())),
    ] {
        let b = bed();
        let tok = InstanceToken::generate().unwrap().env_value();
        put(&b, &launch_at(OP1, op, &tok, ACTIVE_SEQ));
        let mut r = rec(&b);
        assert_eq!(
            drain_queue(&b.host, &mut r, &mut Journal(journal())).unwrap(),
            Done::Executed
        );
        assert_eq!(r.calls, [Call::DaemonReload, call]);
        assert_eq!(result(&b, OP1)["outcome"], "executed");
    }
}

/// One NVJ1 frame of a one-frame batch (the header frame excepted), through the shared encoder.
fn nvj1(seq: u64, record_type: u16, payload: Vec<u8>) -> Vec<u8> {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    let flags = if record_type == JOURNAL_HEADER {
        0
    } else {
        FLAG_BATCH_START | FLAG_BATCH_END
    };
    Frame {
        flags,
        seq,
        record_type,
        payload_version: 1,
        payload,
    }
    .encode()
    .unwrap()
}

/// ALLOW and DENY through the production reader ([`JournalReader`] over a real NVJ1 `log-` segment beneath the bed):
/// the header, the `0x8050` epoch, then the KMS role's `RoleActivation` `activating` (seq 3) and `active` (seq 4)
/// records. A start bound to seq 4 launches; the same start bound to seq 3 (the `activating` record) is refused.
#[test]
fn b0_role_start_binding_through_the_production_journal_reader() {
    use nv_stx_config::devmode::NodeMode;
    use nv_stx_config::devmode_record::DevelopmentModeRecord;
    let d = release();
    let mode = devmode_record::encode(&DevelopmentModeRecord {
        mode: NodeMode::Development,
        development_epoch: DevelopmentEpoch::new(EPOCH).unwrap(),
        actor_uid: 0,
        actor_tty: None,
        requalification: None,
    })
    .unwrap();
    let segment = [
        nvj1(1, JOURNAL_HEADER, header_payload(&[0x42; 16], 1)),
        nvj1(2, devmode_record::RECORD_TYPE, mode),
        nvj1(
            3,
            role_activation::RECORD_TYPE,
            activation(&d, 1, ActivationState::Activating),
        ),
        nvj1(
            4,
            role_activation::RECORD_TYPE,
            activation(&d, 1, ActivationState::Active),
        ),
    ]
    .concat();
    for (seq, allowed) in [(4, true), (3, false)] {
        let b = bed();
        let jd = b.dir.join("var/lib/nv-stx/agent/journal");
        std::fs::create_dir_all(&jd).unwrap();
        std::fs::write(jd.join("log-0000000000000001.nvj"), &segment).unwrap();
        let tok = InstanceToken::generate().unwrap().env_value();
        put(&b, &launch_at(OP1, "start", &tok, seq));
        let mut r = rec(&b);
        let out = drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host));
        if allowed {
            assert_eq!(out.unwrap(), Done::Executed);
            assert_eq!(r.calls, [Call::DaemonReload, Call::StartRole(kms())]);
        } else {
            let e = out.unwrap_err();
            assert!(
                e.detail.contains(
                    "journal_seq 3 is not role kms's current active RoleActivation record (seq 4)"
                ),
                "{}",
                e.detail
            );
            assert!(r.calls.is_empty());
            no_token_left(&b);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The storage launch token (nv-stx3's option (B), 14 November 2026): the storage row is `Activation::NotYet`, so a
// start or restart keeps the token, admitted-release, epoch and role-eligibility checks and skips only the
// RoleActivation binding; no activation verb may name storage. The oracles are spelled out here: the unit, file and
// drop-in names, and the account line (packaging/storage/sysusers.d/nv-stx-storage.conf's `u nvstx-storage`).

const STORAGE: &str = "nv-stx-storage.service";
const S_ENV_FILE: &str = "run/nv-stx/helper/launch/nv-stx-storage.service.env";
const S_DROPIN_FILE: &str =
    "run/systemd/system/nv-stx-storage.service.d/60-nv-stx-instance-token.conf";
const S_DROPIN_TEXT: &str =
    "[Service]\nEnvironmentFile=/run/nv-stx/helper/launch/nv-stx-storage.service.env\n";
/// The storage unit's account (its `User=`), spelled out (not read from the compiled row).
const STORAGE_PW: &str =
    "nvstx-storage:x:992:992:nv-stx storage:/var/lib/nv-stx/storage:/usr/sbin/nologin";

/// The bed's `/etc/passwd` (0644, beneath its root): the base entries and the agent's, plus `extra` lines.
fn write_passwd(b: &Bed, extra: &[&str]) {
    let etc = b.dir.join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    mode(&etc, 0o755);
    let mut text = format!("{}{}\n", crate::tests::BASE_PASSWD, crate::tests::AGENT_PW);
    for l in extra {
        text.push_str(l);
        text.push('\n');
    }
    std::fs::write(etc.join("passwd"), text).unwrap();
    mode(&etc.join("passwd"), 0o644);
}

/// A bed laid out as a storage card: the release `D` also carries `bin/nv-stx-storage` (0555), `roles/storage/active ->
/// ../../releases/<D>` (no `generation` file: storage has no activation), and `/etc/passwd` holds `nvstx-storage`.
fn storage_bed() -> Bed {
    let b = bed();
    let state = b.dir.join("var/lib/nv-stx");
    let exe = state.join(format!("releases/{D}/bin/nv-stx-storage"));
    std::fs::write(&exe, b"exe").unwrap();
    mode(&exe, 0o555);
    std::fs::create_dir_all(state.join("roles/storage")).unwrap();
    mode(&state.join("roles/storage"), 0o755);
    std::os::unix::fs::symlink(
        format!("../../releases/{D}"),
        state.join("roles/storage/active"),
    )
    .unwrap();
    write_passwd(&b, &[STORAGE_PW]);
    b
}

fn storage() -> &'static RoleUnit {
    role_unit(STORAGE).unwrap()
}

/// A recording systemd that snapshots the storage unit's token file and drop-in at launch.
fn s_rec(b: &Bed) -> Rec {
    Rec {
        calls: Vec::new(),
        fail: None,
        env: b.dir.join(S_ENV_FILE),
        dropin: b.dir.join(S_DROPIN_FILE),
        at_launch: Vec::new(),
    }
}

fn s_launch(id: &str, op: &str, token: Option<&str>) -> serde_json::Value {
    request(id, STORAGE, op, &release(), EPOCH, token)
}

/// No storage token file, temporary token file or drop-in remains.
fn s_no_token_left(b: &Bed) {
    assert!(!b.dir.join(S_ENV_FILE).exists(), "the token file remains");
    assert!(
        !b.dir
            .join("run/nv-stx/helper/launch/.nv-stx-storage.service.env.tmp")
            .exists(),
        "the temporary token file remains"
    );
    assert!(!b.dir.join(S_DROPIN_FILE).exists(), "the drop-in remains");
}

/// The queued storage request was refused naming `cause` over a journal with no `RoleActivation` record at all: no
/// systemctl call, a `refused` result and no token.
fn s_denied(b: &Bed, id: &str, cause: &str) {
    let mut r = s_rec(b);
    let e = drain_queue(&b.host, &mut r, &mut Journal(Vec::new())).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    assert_eq!(result(b, id)["outcome"], "refused");
    s_no_token_left(b);
}

/// The compiled rows' activation binding, pinned: kms `Required`, storage and lb (S4.22 slice 1b-2) `NotYet`, and no
/// other role row.
#[test]
fn storage_token_rows_pin_kms_required_and_storage_not_yet() {
    assert_eq!(kms().activation, Activation::Required);
    assert_eq!(storage().activation, Activation::NotYet);
    assert_eq!(lb().activation, Activation::NotYet);
    assert_eq!(
        (
            lb().role,
            lb().entrypoint,
            lb().env_file,
            lb().account,
            lb().service_role,
            lb().kind,
            lb().class
        ),
        (
            "lb",
            "nv-stx-lb",
            "nv-stx-lb.service.env",
            "nvstx-lb",
            ServiceRole::Lb,
            ArtifactKind::DataService,
            ExecutionClass::DataService
        )
    );
    assert_eq!(
        (
            storage().role,
            storage().entrypoint,
            storage().account,
            storage().service_role,
            storage().kind,
            storage().class
        ),
        (
            "storage",
            "nv-stx-storage",
            "nvstx-storage",
            ServiceRole::Storage,
            ArtifactKind::DataService,
            ExecutionClass::DataService
        )
    );
    assert_eq!(ROLE_UNITS.len(), 3);
}

/// DENY (pins `Required`): a kms start or restart over a journal with no current `active` `0x0084` record is still
/// refused, on a node whose `/etc/passwd` holds `nvstx-kms` and `nvstx-storage` (so the storage row's eligibility
/// rule cannot stand in for the kms binding), with no systemctl call and no token.
#[test]
fn storage_token_deny_kms_start_without_a_current_active_record_is_still_refused() {
    let tok = InstanceToken::generate().unwrap().env_value();
    for op in ["start", "restart"] {
        let b = storage_bed();
        write_passwd(
            &b,
            &[
                STORAGE_PW,
                "nvstx-kms:x:991:991:nv-stx kms:/var/lib/nv-stx/kms:/usr/sbin/nologin",
            ],
        );
        put(&b, &launch(OP1, op, Some(&tok)));
        denied_over(&b, OP1, Vec::new(), "role kms was never activated");
        // an activating record only: still no current active record
        let b = storage_bed();
        put(&b, &launch_at(OP1, op, &tok, 6));
        denied_over(
            &b,
            OP1,
            vec![(6, activation(&release(), 1, ActivationState::Activating))],
            "role kms was never activated",
        );
    }
}

/// ALLOW: a storage start and a restart with a token, the admitted release and the persisted epoch, on a node whose
/// `/etc/passwd` holds `nvstx-storage`, launch over a journal with no `RoleActivation` record at all: the 0600 file
/// holds exactly the `NVSTX_INSTANCE_TOKEN` line and the drop-in only `EnvironmentFile=`, both in place when systemctl
/// runs `[daemon-reload, start|restart nv-stx-storage.service]`. Each launch logs exactly one warn naming `role=storage`
/// and `activation=not journalled (interim)`, and the token is in no log.
#[test]
fn storage_token_allow_matching_release_and_token_launches_with_the_dropin() {
    for (op, call, verb) in [
        ("start", Call::StartRole(storage()), "start"),
        ("restart", Call::RestartRole(storage()), "restart"),
    ] {
        let b = storage_bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &s_launch(OP1, op, Some(&hex)));
        let mut r = s_rec(&b);
        let (out, logs) = captured(|| drain_queue(&b.host, &mut r, &mut Journal(Vec::new())));
        assert_eq!(out.unwrap(), Done::Executed);
        assert_eq!(r.calls, [Call::DaemonReload, call]);
        assert_eq!(
            argvs(&r),
            [
                vec!["/usr/bin/systemctl", "daemon-reload"],
                vec!["/usr/bin/systemctl", verb, STORAGE]
            ]
        );
        let line = format!("NVSTX_INSTANCE_TOKEN={hex}\n");
        assert_eq!(
            r.at_launch,
            [(
                Some(line.clone().into_bytes()),
                Some(0o600),
                Some(S_DROPIN_TEXT.to_owned())
            )]
        );
        assert_eq!(
            std::fs::read_to_string(b.dir.join(S_DROPIN_FILE)).unwrap(),
            S_DROPIN_TEXT
        );
        assert_eq!(result(&b, OP1)["outcome"], "executed");
        // the kms unit's token file is untouched
        no_token_left(&b);
        let warns = logs
            .lines()
            .filter(|l| l.contains("activation=not journalled (interim)"))
            .collect::<Vec<_>>();
        assert_eq!(warns.len(), 1, "{logs}");
        assert!(warns[0].contains(" role=storage"), "{logs}");
        assert!(!logs.contains(&hex), "the token reached a log");
    }
}

/// S1.18 (#224), through the helper's real subscriber (`log_sink::LogSubscriber` with `svc` `helper`, the one `main`
/// installs; a file sink here so the test reads the line back, stderr in the process, which the built binary's
/// `tests/helper_log.rs` checks):
/// - ALLOW: a storage launch's interim warn is exactly one `nvstx.log.v1` line, `sev` `WARN`, `svc` `helper`, scope
///   `system`, no `node`, with the SEAM-19 §3.6 message;
/// - DENY/PRESERVE: the line's fields are exactly the warn's own (target, svc, instance, origin, role, activation,
///   `f.unit`, `f.op`): no request or response body field reaches it, so neither the instance token nor the node id,
///   request id or release digest does.
#[test]
fn storage_launch_interim_warn_is_one_nvstx_log_line_without_request_fields() {
    static SINK: crate::log_sink::LogSink = crate::log_sink::LogSink::new(1 << 20);
    let b = storage_bed();
    let logs = b.dir.join("helper-log");
    SINK.attach(&logs).unwrap();
    let hex = InstanceToken::generate().unwrap().env_value();
    put(&b, &s_launch(OP1, "start", Some(&hex)));
    let mut r = s_rec(&b);
    let sub = crate::log_sink::LogSubscriber::for_svc(&SINK, "helper");
    let out = tracing::subscriber::with_default(sub, || {
        drain_queue(&b.host, &mut r, &mut Journal(Vec::new()))
    });
    assert_eq!(out.unwrap(), Done::Executed);
    let text = std::fs::read_to_string(
        logs.join(crate::log_sink::LOG_SUBDIR)
            .join(crate::log_sink::LOG_FILE),
    )
    .unwrap();
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let warns: Vec<&serde_json::Value> = records
        .iter()
        .filter(|r| {
            r["msg"]
                == "drain-queue: role launch without a journalled activation (SEAM-19 §3.6 interim)"
        })
        .collect();
    assert_eq!(warns.len(), 1, "{text}");
    let w = warns[0];
    assert_eq!(w["schema"], "nvstx.log.v1", "{w}");
    assert_eq!(w["sev"], "WARN", "{w}");
    assert_eq!(w["svc"], "helper", "{w}");
    assert_eq!(w["scope"], "system", "{w}");
    assert!(w.get("node").is_none(), "{w}");
    assert_eq!(w["f"]["role"], "storage", "{w}");
    assert_eq!(w["f"]["activation"], "not journalled (interim)", "{w}");
    assert_eq!(w["f"]["f.unit"], STORAGE, "{w}");
    let mut keys: Vec<&str> = w["f"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "activation",
            "f.op",
            "f.unit",
            "instance",
            "origin",
            "role",
            "svc",
            "target"
        ],
        "{w}"
    );
    for body_value in [hex.as_str(), ND, OP1, D] {
        assert!(
            !text.contains(body_value),
            "a request field reached the log: {text}"
        );
    }
}

/// DENY: no `roles/storage/active` (no admitted release) is refused.
#[test]
fn storage_token_deny_no_admitted_release() {
    let b = storage_bed();
    std::fs::remove_file(b.dir.join("var/lib/nv-stx/roles/storage/active")).unwrap();
    let hex = InstanceToken::generate().unwrap().env_value();
    put(&b, &s_launch(OP1, "start", Some(&hex)));
    s_denied(&b, OP1, "role storage has no admitted release");
    // the link's release without the storage entrypoint is no admitted release either
    let b = storage_bed();
    std::fs::remove_file(
        b.dir
            .join(format!("var/lib/nv-stx/releases/{D}/bin/nv-stx-storage")),
    )
    .unwrap();
    put(&b, &s_launch(OP1, "restart", Some(&hex)));
    s_denied(&b, OP1, "role storage has no admitted release");
}

/// DENY: an `expected_release` other than the release `roles/storage/active` names is refused.
#[test]
fn storage_token_deny_expected_release_other_than_the_admitted_link() {
    let b = storage_bed();
    let hex = InstanceToken::generate().unwrap().env_value();
    let other = format!("sha256:{}", "ab".repeat(32));
    put(
        &b,
        &request(OP1, STORAGE, "start", &other, EPOCH, Some(&hex)),
    );
    s_denied(
        &b,
        OP1,
        "is not the admitted release sha256:7a3c5e7d9b1f2a4c6e8d0b2f4a6c8e0d1b3f5a7c9e2d4b6f8a0c2e4d6b8f0a1c of role storage",
    );
}

/// DENY: a storage start or restart without a token, or with a stale epoch, is refused.
#[test]
fn storage_token_deny_no_token_or_a_stale_epoch() {
    for op in ["start", "restart"] {
        let b = storage_bed();
        put(&b, &s_launch(OP1, op, None));
        s_denied(&b, OP1, "needs an instance_token");
        let b = storage_bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(
            &b,
            &request(OP1, STORAGE, op, &release(), EPOCH - 1, Some(&hex)),
        );
        s_denied(&b, OP1, "is not the persisted epoch");
    }
}

/// DENY: `role_eligible` fails: an `/etc/passwd` without `nvstx-storage`, no `/etc/passwd`, and an untrusted one that
/// holds it are refused.
#[test]
fn storage_token_deny_when_role_eligible_fails() {
    let hex = InstanceToken::generate().unwrap().env_value();
    let b = storage_bed();
    write_passwd(&b, &[]);
    put(&b, &s_launch(OP1, "start", Some(&hex)));
    s_denied(
        &b,
        OP1,
        "this node is not a storage card: the nvstx-storage account of nv-stx-storage.service is not in /etc/passwd",
    );
    let b = storage_bed();
    std::fs::remove_file(b.dir.join("etc/passwd")).unwrap();
    put(&b, &s_launch(OP1, "restart", Some(&hex)));
    s_denied(&b, OP1, "etc/passwd");
    let b = storage_bed();
    mode(&b.dir.join("etc/passwd"), 0o666);
    put(&b, &s_launch(OP1, "start", Some(&hex)));
    s_denied(&b, OP1, "/etc/passwd is not trusted");
}

/// DENY: an `ActivateGeneration` naming storage is refused before any journal read or write (a journal source counting
/// every read sees none) and changes nothing under `roles/storage`; the request parser refuses the wire form too.
#[test]
fn storage_token_deny_activate_generation_naming_storage_without_journal_access() {
    use nv_stx_config::helper::ActivationTarget;
    let b = storage_bed();
    let v = serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": OP1, "node_id": ND,
        "journal_seq": ACTIVE_SEQ, "expected_development_epoch": EPOCH,
        "action": {"verb": "activate_generation", "target": {"role": "storage"}, "artifact": release(),
                   "generation": 0}});
    assert!(HelperRequest::parse(&serde_json::to_vec(&v).unwrap()).is_err());
    // the same request built past the parser (a kms target, rewritten to storage) reaches act()
    let mut kms_v = v.clone();
    kms_v["action"]["target"] = serde_json::json!({"role": "kms"});
    let mut req = HelperRequest::parse(&serde_json::to_vec(&kms_v).unwrap()).unwrap();
    req.action = HelperAction::ActivateGeneration {
        target: ActivationTarget::Role(ServiceRole::Storage),
        artifact: release().parse().unwrap(),
        generation: 0,
    };
    let link = |b: &Bed| std::fs::read_link(b.dir.join("var/lib/nv-stx/roles/storage/active")).ok();
    let before = link(&b);
    let mut j = Unreadable(0);
    let mut r = s_rec(&b);
    let agent = b.host.agent.clone().unwrap();
    let e = act(
        &b.host,
        &agent,
        &req,
        &mut r,
        &mut j,
        &mut crate::install::NoFailpoints,
    )
    .unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(e.detail.contains("is reserved"), "{}", e.detail);
    assert_eq!(j.0, 0, "the journal was read");
    assert!(r.calls.is_empty());
    assert_eq!(link(&b), before);
    assert!(
        !b.dir
            .join("var/lib/nv-stx/roles/storage/generation")
            .exists()
    );
}

// ---------------------------------------------------------------------------------------------------------------
// The lb launch token (S4.22 task 2 slice 1b-2): the lb row is `Activation::NotYet` as storage's, and places and
// removes its token exactly as the storage row does. The oracles are spelled out here: the unit, file and drop-in
// names, and the account line (packaging/lb/sysusers.d/nv-stx-lb.conf's `u nvstx-lb`).

const LB: &str = "nv-stx-lb.service";
const L_ENV_FILE: &str = "run/nv-stx/helper/launch/nv-stx-lb.service.env";
const L_DROPIN_FILE: &str = "run/systemd/system/nv-stx-lb.service.d/60-nv-stx-instance-token.conf";
const L_DROPIN_TEXT: &str =
    "[Service]\nEnvironmentFile=/run/nv-stx/helper/launch/nv-stx-lb.service.env\n";
/// The lb unit's account (its `User=`), spelled out (not read from the compiled row).
const LB_PW: &str = "nvstx-lb:x:985:985:nv-stx S3 ingress:/:/usr/sbin/nologin";

/// A bed laid out as an lb card: the release `D` also carries `bin/nv-stx-lb` (0555), `roles/lb/active ->
/// ../../releases/<D>` (no `generation` file: the lb has no activation), and `/etc/passwd` holds `nvstx-lb`.
fn lb_bed() -> Bed {
    let b = bed();
    let state = b.dir.join("var/lib/nv-stx");
    let exe = state.join(format!("releases/{D}/bin/nv-stx-lb"));
    std::fs::write(&exe, b"exe").unwrap();
    mode(&exe, 0o555);
    std::fs::create_dir_all(state.join("roles/lb")).unwrap();
    mode(&state.join("roles/lb"), 0o755);
    std::os::unix::fs::symlink(format!("../../releases/{D}"), state.join("roles/lb/active"))
        .unwrap();
    write_passwd(&b, &[LB_PW]);
    b
}

fn lb() -> &'static RoleUnit {
    role_unit(LB).unwrap()
}

/// A recording systemd that snapshots the lb unit's token file and drop-in at launch.
fn l_rec(b: &Bed) -> Rec {
    Rec {
        calls: Vec::new(),
        fail: None,
        env: b.dir.join(L_ENV_FILE),
        dropin: b.dir.join(L_DROPIN_FILE),
        at_launch: Vec::new(),
    }
}

fn l_launch(id: &str, op: &str, token: Option<&str>) -> serde_json::Value {
    request(id, LB, op, &release(), EPOCH, token)
}

/// No lb token file, temporary token file or drop-in remains.
fn l_no_token_left(b: &Bed) {
    assert!(!b.dir.join(L_ENV_FILE).exists(), "the token file remains");
    assert!(
        !b.dir
            .join("run/nv-stx/helper/launch/.nv-stx-lb.service.env.tmp")
            .exists(),
        "the temporary token file remains"
    );
    assert!(!b.dir.join(L_DROPIN_FILE).exists(), "the drop-in remains");
}

/// The queued lb request was refused naming `cause`: no systemctl call, a `refused` result and no token.
fn l_denied(b: &Bed, id: &str, cause: &str) {
    let mut r = l_rec(b);
    let e = drain_queue(&b.host, &mut r, &mut Journal(Vec::new())).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    assert_eq!(result(b, id)["outcome"], "refused");
    l_no_token_left(b);
}

/// ALLOW (as storage's row): an lb start and a restart with a token, the admitted release and the persisted epoch, on a
/// node whose `/etc/passwd` holds `nvstx-lb`, launch over a journal with no `RoleActivation` record at all: the root
/// 0600 file holds exactly the `NVSTX_INSTANCE_TOKEN` line and the runtime drop-in only `EnvironmentFile=`, both in
/// place when systemctl runs `[daemon-reload, start|restart nv-stx-lb.service]`; the kms and storage token files are
/// untouched; one interim warn names `role=lb`, and the token is in no log.
#[test]
fn lb_token_allow_start_and_restart_place_the_token_file_and_dropin() {
    for (op, call, verb) in [
        ("start", Call::StartRole(lb()), "start"),
        ("restart", Call::RestartRole(lb()), "restart"),
    ] {
        let b = lb_bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &l_launch(OP1, op, Some(&hex)));
        let mut r = l_rec(&b);
        let (out, logs) = captured(|| drain_queue(&b.host, &mut r, &mut Journal(Vec::new())));
        assert_eq!(out.unwrap(), Done::Executed);
        assert_eq!(r.calls, [Call::DaemonReload, call]);
        assert_eq!(
            argvs(&r),
            [
                vec!["/usr/bin/systemctl", "daemon-reload"],
                vec!["/usr/bin/systemctl", verb, LB]
            ]
        );
        let line = format!("NVSTX_INSTANCE_TOKEN={hex}\n");
        assert_eq!(
            r.at_launch,
            [(
                Some(line.into_bytes()),
                Some(0o600),
                Some(L_DROPIN_TEXT.to_owned())
            )]
        );
        assert_eq!(
            std::fs::read_to_string(b.dir.join(L_DROPIN_FILE)).unwrap(),
            L_DROPIN_TEXT
        );
        assert_eq!(result(&b, OP1)["outcome"], "executed");
        no_token_left(&b);
        s_no_token_left(&b);
        let warns = logs
            .lines()
            .filter(|l| l.contains("activation=not journalled (interim)"))
            .collect::<Vec<_>>();
        assert_eq!(warns.len(), 1, "{logs}");
        assert!(warns[0].contains(" role=lb"), "{logs}");
        assert!(!logs.contains(&hex), "the token reached a log");
    }
}

/// DENY (as storage's row): a stop of the launched lb leaves neither the token file nor the drop-in, and reloads; a
/// stop whose systemctl fails removes them too (and is reported).
#[test]
fn lb_token_deny_stop_removes_the_token_file_and_dropin() {
    for fail in [false, true] {
        let b = lb_bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &l_launch(OP1, "start", Some(&hex)));
        drain_queue(&b.host, &mut l_rec(&b), &mut Journal(Vec::new())).unwrap();
        assert!(b.dir.join(L_ENV_FILE).exists());
        assert!(b.dir.join(L_DROPIN_FILE).exists());
        put(&b, &l_launch(OP2, "stop", None));
        let mut r = l_rec(&b);
        if fail {
            r.fail = Some(Call::StopRole(lb()));
        }
        let out = drain_queue(&b.host, &mut r, &mut Journal(Vec::new()));
        assert_eq!(r.calls, [Call::StopRole(lb()), Call::DaemonReload]);
        assert_eq!(argvs(&r)[0], vec!["/usr/bin/systemctl", "stop", LB]);
        assert_eq!(out.is_err(), fail);
        assert_eq!(
            result(&b, OP2)["outcome"],
            if fail { "refused" } else { "executed" }
        );
        l_no_token_left(&b);
    }
}

/// DENY (as storage's row): an lb start without `roles/lb/active`, with another `expected_release`, without a token, or
/// on a node whose `/etc/passwd` lacks `nvstx-lb` is refused with no systemctl call and no token.
#[test]
fn lb_token_deny_release_token_and_role_eligibility() {
    let hex = InstanceToken::generate().unwrap().env_value();
    let b = lb_bed();
    std::fs::remove_file(b.dir.join("var/lib/nv-stx/roles/lb/active")).unwrap();
    put(&b, &l_launch(OP1, "start", Some(&hex)));
    l_denied(&b, OP1, "role lb has no admitted release");
    let b = lb_bed();
    let other = format!("sha256:{}", "ab".repeat(32));
    put(&b, &request(OP1, LB, "restart", &other, EPOCH, Some(&hex)));
    l_denied(&b, OP1, "is not the admitted release");
    let b = lb_bed();
    put(&b, &l_launch(OP1, "start", None));
    l_denied(&b, OP1, "needs an instance_token");
    let b = lb_bed();
    write_passwd(&b, &[STORAGE_PW]);
    put(&b, &l_launch(OP1, "restart", Some(&hex)));
    l_denied(
        &b,
        OP1,
        "this node is not a lb card: the nvstx-lb account of nv-stx-lb.service is not in /etc/passwd",
    );
}
