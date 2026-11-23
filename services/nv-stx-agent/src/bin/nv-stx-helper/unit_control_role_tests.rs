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
    // a role unit outside the compiled set is not controlled (the lb has a row since S4.22; the verifier has none)
    let b = bed();
    put(
        &b,
        &request(
            OP1,
            "nv-stx-verifier.service",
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

/// DENY: a Stop of a unit outside the compiled role row (another role's service, a templated KMS name) is still refused
/// with no systemctl call.
#[test]
fn ct_dep_54_deny_role_stop_of_a_unit_outside_the_row() {
    // the lb has a row since S4.22 (its own Stop is its row's); the verifier has none
    for unit in [
        "nv-stx-verifier.service",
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
// The storage launch token. Since storage became an activated role (PR1 of storage admission without an agent restart,
// the XO's q134) its row is `Activation::Required`: a start or restart keeps the token, admitted-release and epoch
// checks and must name storage's current `active` RoleActivation record, as kms's does; the one difference is the
// adopted link (`RoleUnit::adopts_link`): a generation-1 `active` record of the link's release stands for a link with no
// `generation` file, with the role-eligibility check. The interim `NotYet` rule and its warn are gone. The oracles are
// spelled out here: the unit, file and drop-in names, and the account line
// (packaging/storage/sysusers.d/nv-stx-storage.conf's `u nvstx-storage`).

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
/// ../../releases/<D>` (no `generation` file: the hand-laid card, `tools/bench/s118-b2/b2-root.sh`), and `/etc/passwd`
/// holds `nvstx-storage`.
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
    s_denied_over(b, id, Vec::new(), cause);
}

/// The queued storage request was refused naming `cause` over `journal`'s `RoleActivation` frames: no systemctl call,
/// a `refused` result and no token.
fn s_denied_over(b: &Bed, id: &str, journal: Vec<(u64, Vec<u8>)>, cause: &str) {
    let mut r = s_rec(b);
    let e = drain_queue(&b.host, &mut r, &mut Journal(journal)).unwrap_err();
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

/// A `RoleActivation` record of the storage role, encoded by the one codec.
fn s_activation(release: &str, generation: u64, state: ActivationState) -> Vec<u8> {
    role_activation::encode(&role_activation::RoleActivation {
        role: ServiceRole::Storage,
        artifact: release.parse().unwrap(),
        generation: std::num::NonZeroU64::new(generation).unwrap(),
        state,
    })
    .unwrap()
}

/// The journal the agent's adopt-on-start leaves on a hand-laid card: storage's `active` record of the link's release
/// `D` at generation 1, at [`ACTIVE_SEQ`] (the `journal_seq` every storage launch fixture carries).
fn s_adopted() -> Vec<(u64, Vec<u8>)> {
    vec![(
        ACTIVE_SEQ,
        s_activation(&release(), 1, ActivationState::Active),
    )]
}

/// Writes `roles/storage/generation` as the helper's `ActivateGeneration` does (0444).
fn s_generation(b: &Bed, text: &[u8]) {
    let g = b.dir.join("var/lib/nv-stx/roles/storage/generation");
    std::fs::write(&g, text).unwrap();
    mode(&g, 0o444);
}

/// The compiled rows' activation binding, pinned: kms, storage and (S4.22) lb `Required`, storage and lb adopting a
/// link, kms never, and no other role row.
#[test]
fn storage_token_rows_pin_kms_and_storage_required() {
    assert_eq!(kms().activation, Activation::Required);
    assert_eq!(storage().activation, Activation::Required);
    assert!(!kms().adopts_link);
    assert!(storage().adopts_link);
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
    // S4.22: the lb row, spelled out (packaging/lb/systemd/nv-stx-lb.service's User= and ExecStart=)
    let lb = role_unit("nv-stx-lb.service").unwrap();
    assert_eq!(lb.activation, Activation::Required);
    assert!(lb.adopts_link);
    assert_eq!(
        (
            lb.role,
            lb.entrypoint,
            lb.account,
            lb.env_file,
            lb.service_role,
            lb.kind,
            lb.class
        ),
        (
            "lb",
            "nv-stx-lb",
            "nvstx-lb",
            "nv-stx-lb.service.env",
            ServiceRole::Lb,
            ArtifactKind::DataService,
            ExecutionClass::DataService
        )
    );
    // OQ-D0-17 (B) slice 2: the TiKV and PD rows, spelled out, and each resolved by its unit and by its role
    for (unit, role, entrypoint, env_file, service_role) in [
        (
            "nv-stx-tikv.service",
            "metadata-tikv",
            "tikv-server",
            "nv-stx-tikv.service.env",
            ServiceRole::MetadataTikv,
        ),
        (
            "nv-stx-pd.service",
            "metadata-pd",
            "pd-server",
            "nv-stx-pd.service.env",
            ServiceRole::MetadataPd,
        ),
    ] {
        let row = role_unit(unit).unwrap_or_else(|| panic!("{unit} resolves to no row"));
        assert_eq!(role_row(service_role), Some(row), "{unit}");
        assert_eq!(row.activation, Activation::Required);
        assert!(!row.adopts_link, "{unit}: no hand-laid link to adopt");
        assert_eq!(
            (
                row.role,
                row.entrypoint,
                row.account,
                row.env_file,
                row.kind,
                row.class
            ),
            (
                role,
                entrypoint,
                "nvstx-tikv",
                env_file,
                ArtifactKind::ThirdPartyRuntime,
                ExecutionClass::ThirdPartyRuntime
            )
        );
        // the role is the activation target's wire name (the one `ActivateGeneration {target: {role}}` carries)
        assert_eq!(nv_stx_config::helper::role_target_name(service_role), role);
    }
    assert_eq!(ROLE_UNITS.len(), 5);
}

/// OQ-D0-17 (B) slice 2: the shipped TiKV and PD units (packaging/meta, read byte for byte) run the compiled row's
/// account and exec the row's entrypoint below `roles/<role>/active`, the release the helper admits.
#[test]
fn tpr_rows_match_the_shipped_meta_units() {
    for (unit, text) in [
        (
            "nv-stx-tikv.service",
            include_str!("../../../../../packaging/meta/systemd/nv-stx-tikv.service"),
        ),
        (
            "nv-stx-pd.service",
            include_str!("../../../../../packaging/meta/systemd/nv-stx-pd.service"),
        ),
    ] {
        let row = role_unit(unit).unwrap();
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert!(
            lines.contains(&format!("User={}", row.account).as_str()),
            "{unit}"
        );
        let exec: Vec<&&str> = lines
            .iter()
            .filter(|l| l.starts_with("ExecStart="))
            .collect();
        let [exec] = exec.as_slice() else {
            panic!("{unit}: one ExecStart=");
        };
        assert!(
            exec.starts_with(&format!(
                "ExecStart=/var/lib/nv-stx/roles/{}/active/bin/{} ",
                row.role, row.entrypoint
            )),
            "{unit}: {exec}"
        );
    }
}

/// A bed laid out as a TiKV store: the release `D` also carries `bin/tikv-server` (0555), `roles/metadata-tikv/active
/// -> ../../releases/<D>` with `generation` 1, and `/etc/passwd` holds `nvstx-tikv`.
fn tikv_bed() -> Bed {
    let b = bed();
    let state = b.dir.join("var/lib/nv-stx");
    let exe = state.join(format!("releases/{D}/bin/tikv-server"));
    std::fs::write(&exe, b"exe").unwrap();
    mode(&exe, 0o555);
    let dir = state.join("roles/metadata-tikv");
    std::fs::create_dir_all(&dir).unwrap();
    mode(&dir, 0o755);
    std::os::unix::fs::symlink(format!("../../releases/{D}"), dir.join("active")).unwrap();
    std::fs::write(dir.join("generation"), b"1\n").unwrap();
    mode(&dir.join("generation"), 0o444);
    write_passwd(
        &b,
        &["nvstx-tikv:x:993:993:nv-stx metadata store:/var/lib/nv-stx/tikv:/usr/sbin/nologin"],
    );
    // OQ-D0-17 (B) slice 3, review L4: the member's rendered budget, which a start or restart needs
    let units = b.dir.join(TIKV_PRESET_DIR);
    std::fs::create_dir_all(&units).unwrap();
    std::fs::write(
        units.join(nv_stx_config::preset::PRESET_DROPIN),
        nv_stx_config::preset::meta_role_default("nv-stx-tikv.service")
            .unwrap()
            .render(),
    )
    .unwrap();
    b
}

/// The TiKV unit's drop-in directory beneath a bed's root.
const TIKV_PRESET_DIR: &str = "usr/local/lib/systemd/system/nv-stx-tikv.service.d";

/// OQ-D0-17 (B) slice 3, review L4. DENY: with no rendered `50-nv-stx-preset.conf`, a start and a restart of the TiKV
/// member are refused (everything else valid: token, admitted release, epoch, current `active` record), with no
/// systemctl call and no token left; a drop-in that is not the renderer's is refused the same way. ALLOW is
/// `tpr_unit_control_takes_the_tikv_unit_under_its_active_record` (the bed carries the rendered drop-in).
#[test]
fn meta_deny_a_member_start_without_its_rendered_budget() {
    let tok = InstanceToken::generate().unwrap().env_value();
    let journal = || {
        vec![(
            ACTIVE_SEQ,
            tikv_activation(&release(), 1, ActivationState::Active),
        )]
    };
    for (n, op) in ["start", "restart"].into_iter().enumerate() {
        let b = tikv_bed();
        std::fs::remove_dir_all(b.dir.join(TIKV_PRESET_DIR)).unwrap();
        let id = [OP1, OP2][n];
        put(
            &b,
            &request(id, "nv-stx-tikv.service", op, &release(), EPOCH, Some(&tok)),
        );
        denied_over(
            &b,
            id,
            journal(),
            "has no rendered nv-stx-tikv.service.d/50-nv-stx-preset.conf",
        );
    }
    let b = tikv_bed();
    std::fs::write(
        b.dir
            .join(TIKV_PRESET_DIR)
            .join(nv_stx_config::preset::PRESET_DROPIN),
        "[Service]\nMemoryMax=infinity\n",
    )
    .unwrap();
    put(
        &b,
        &request(
            OP1,
            "nv-stx-tikv.service",
            "restart",
            &release(),
            EPOCH,
            Some(&tok),
        ),
    );
    denied_over(&b, OP1, journal(), "has no rendered");
}

/// OQ-D0-17 (B) slice 3, review L3: a metadata member is stopped only under the quorum-gated roll's journal state.
/// DENY: a stop of the TiKV member with no `RoleActivation` record, or bound to its `active` record (what any agent
/// path could name), or to an `activating` record that is no longer the latest, is refused with nothing stopped
/// (no systemctl call); so is one at a stale epoch. ALLOW: a stop whose `journal_seq` names the member's current
/// `activating` record (the boundary only the roll journals, after its gate and drain) stops it.
#[test]
fn meta_a_member_stop_needs_the_gated_rolls_activating_record() {
    let tikv = role_unit("nv-stx-tikv.service").unwrap();
    let stop = |id: &str, seq: u64, epoch: u64| {
        let mut v = request(id, "nv-stx-tikv.service", "stop", &release(), epoch, None);
        v["journal_seq"] = serde_json::json!(seq);
        v
    };
    let active = |seq| (seq, tikv_activation(&release(), 1, ActivationState::Active));
    let activating = |seq| {
        (
            seq,
            tikv_activation(&release(), 2, ActivationState::Activating),
        )
    };
    let failed = |seq| (seq, tikv_activation(&release(), 2, ActivationState::Failed));
    for (why, seq, journal) in [
        ("no record", ACTIVE_SEQ, Vec::new()),
        ("the active record", ACTIVE_SEQ, vec![active(ACTIVE_SEQ)]),
        (
            "a superseded activating record",
            ACTIVE_SEQ,
            vec![active(5), activating(ACTIVE_SEQ), failed(9)],
        ),
        ("another seq", 9, vec![active(5), activating(ACTIVE_SEQ)]),
    ] {
        let b = tikv_bed();
        put(&b, &stop(OP1, seq, EPOCH));
        let mut r = rec(&b);
        let e = drain_queue(&b.host, &mut r, &mut Journal(journal)).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED", "{why}");
        assert!(
            e.detail
                .contains("needs journal_seq naming role metadata-tikv's current activating"),
            "{why}: {}",
            e.detail
        );
        assert!(r.calls.is_empty(), "{why}: systemctl ran: {:?}", r.calls);
    }
    // a stale epoch, even on the right record
    let b = tikv_bed();
    put(&b, &stop(OP1, ACTIVE_SEQ, EPOCH + 1));
    let mut r = rec(&b);
    let e = drain_queue(
        &b.host,
        &mut r,
        &mut Journal(vec![active(5), activating(ACTIVE_SEQ)]),
    )
    .unwrap_err();
    assert!(
        e.detail.contains("expected_development_epoch"),
        "{}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    // ALLOW: the roll's boundary record binds the stop
    let b = tikv_bed();
    put(&b, &stop(OP1, ACTIVE_SEQ, EPOCH));
    let mut r = rec(&b);
    assert_eq!(
        drain_queue(
            &b.host,
            &mut r,
            &mut Journal(vec![active(5), activating(ACTIVE_SEQ)])
        ),
        Ok(Done::Executed)
    );
    assert!(r.calls.contains(&Call::StopRole(tikv)), "{:?}", r.calls);
}

/// A `RoleActivation` record of the TiKV member, encoded by the one codec.
fn tikv_activation(release: &str, generation: u64, state: ActivationState) -> Vec<u8> {
    role_activation::encode(&role_activation::RoleActivation {
        role: ServiceRole::MetadataTikv,
        artifact: release.parse().unwrap(),
        generation: std::num::NonZeroU64::new(generation).unwrap(),
        state,
    })
    .unwrap()
}

/// OQ-D0-17 (B) slice 2: `UnitControl` accepts `nv-stx-tikv.service` as a role unit. ALLOW: a restart with a token,
/// the admitted release and the persisted epoch, bound to the member's current `active` record, runs exactly
/// `[daemon-reload, restart nv-stx-tikv.service]` with the token's drop-in in place (the recording systemd runs
/// nothing). DENY: the same restart over a journal with no `active` record of the member (only kms's) is refused with
/// no systemctl call: another role's record never binds it.
#[test]
fn tpr_unit_control_takes_the_tikv_unit_under_its_active_record() {
    const ENV: &str = "run/nv-stx/helper/launch/nv-stx-tikv.service.env";
    const DROPIN: &str = "run/systemd/system/nv-stx-tikv.service.d/60-nv-stx-instance-token.conf";
    let tikv = role_unit("nv-stx-tikv.service").unwrap();
    let tok = InstanceToken::generate().unwrap().env_value();
    let b = tikv_bed();
    put(
        &b,
        &request(
            OP1,
            "nv-stx-tikv.service",
            "restart",
            &release(),
            EPOCH,
            Some(&tok),
        ),
    );
    let mut r = Rec {
        calls: Vec::new(),
        fail: None,
        env: b.dir.join(ENV),
        dropin: b.dir.join(DROPIN),
        at_launch: Vec::new(),
    };
    let journal = vec![(
        ACTIVE_SEQ,
        tikv_activation(&release(), 1, ActivationState::Active),
    )];
    assert_eq!(
        drain_queue(&b.host, &mut r, &mut Journal(journal)),
        Ok(Done::Executed)
    );
    assert_eq!(r.calls, [Call::DaemonReload, Call::RestartRole(tikv)]);
    assert_eq!(
        argvs(&r)[1],
        ["/usr/bin/systemctl", "restart", "nv-stx-tikv.service"]
    );
    assert_eq!(
        r.at_launch,
        [(
            Some(format!("NVSTX_INSTANCE_TOKEN={tok}\n").into_bytes()),
            Some(0o600),
            Some(
                "[Service]\nEnvironmentFile=/run/nv-stx/helper/launch/nv-stx-tikv.service.env\n"
                    .to_owned()
            )
        )]
    );
    // DENY: no active record of the member
    let b = tikv_bed();
    put(
        &b,
        &request(
            OP2,
            "nv-stx-tikv.service",
            "restart",
            &release(),
            EPOCH,
            Some(&tok),
        ),
    );
    let mut r = rec(&b);
    let e = drain_queue(
        &b.host,
        &mut r,
        &mut Journal(vec![(
            ACTIVE_SEQ,
            activation(&release(), 1, ActivationState::Active),
        )]),
    )
    .unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains("role metadata-tikv was never activated"),
        "{}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    assert!(!b.dir.join(ENV).exists(), "a token file was left");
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

/// DENY (storage is `Required` now; under `NotYet` this launched): a storage start or restart with a token, the admitted
/// release and the persisted epoch, on a storage card, over a journal with no current `active` storage record is
/// refused with no systemctl call and no token: no record at all, an `activating` record only, kms's `active` record
/// (another role's record never binds storage), and a superseded storage `active` record.
#[test]
fn storage_required_deny_start_without_a_current_active_storage_record() {
    use ActivationState::{Activating, Active};
    let tok = InstanceToken::generate().unwrap().env_value();
    for op in ["start", "restart"] {
        let b = storage_bed();
        put(&b, &s_launch(OP1, op, Some(&tok)));
        s_denied(&b, OP1, "role storage was never activated");
        let b = storage_bed();
        put(&b, &s_launch(OP1, op, Some(&tok)));
        s_denied_over(
            &b,
            OP1,
            vec![(ACTIVE_SEQ, s_activation(&release(), 1, Activating))],
            "role storage was never activated",
        );
        let b = storage_bed();
        put(&b, &s_launch(OP1, op, Some(&tok)));
        s_denied_over(
            &b,
            OP1,
            vec![(ACTIVE_SEQ, activation(&release(), 1, Active))],
            "role storage was never activated",
        );
        let b = storage_bed();
        put(&b, &s_launch(OP1, op, Some(&tok)));
        let mut j = s_adopted();
        j.push((9, s_activation(E, 2, Activating)));
        j.push((10, s_activation(E, 2, Active)));
        s_denied_over(
            &b,
            OP1,
            j,
            "journal_seq 7 is not role storage's current active RoleActivation record (seq 10)",
        );
    }
}

/// DENY (the adopted link is narrow): with storage's current `active` record at the `journal_seq`, a start is still
/// refused when the record names another release than the link, when the `generation` file is not the record's
/// generation, and when the record's generation is not 1 and no `generation` file exists (only the generation-1 record
/// the agent journals for a link stands for a missing file).
#[test]
fn storage_required_deny_adopted_link_outside_its_rule() {
    use ActivationState::Active;
    let tok = InstanceToken::generate().unwrap().env_value();
    let b = storage_bed();
    put(&b, &s_launch(OP1, "start", Some(&tok)));
    s_denied_over(
        &b,
        OP1,
        vec![(ACTIVE_SEQ, s_activation(E, 1, Active))],
        "is not the release roles/storage/active names",
    );
    let b = storage_bed();
    s_generation(&b, b"2\n");
    put(&b, &s_launch(OP1, "restart", Some(&tok)));
    s_denied_over(
        &b,
        OP1,
        s_adopted(),
        "roles/storage/generation is 2, not generation 1",
    );
    let b = storage_bed();
    put(&b, &s_launch(OP1, "start", Some(&tok)));
    s_denied_over(
        &b,
        OP1,
        vec![(ACTIVE_SEQ, s_activation(&release(), 2, Active))],
        "roles/storage/generation is absent, not generation 2",
    );
}

/// ALLOW: a storage start and a restart with a token, the admitted release and the persisted epoch, on a node whose
/// `/etc/passwd` holds `nvstx-storage`, bound to storage's current `active` record, launch: with no `generation` file
/// (the adopted link: the generation-1 record of the link's release) and with a `generation` file equal to the
/// record's. The 0600 file holds exactly the `NVSTX_INSTANCE_TOKEN` line and the drop-in only `EnvironmentFile=`, both
/// in place when systemctl runs `[daemon-reload, start|restart nv-stx-storage.service]`. No launch logs the interim
/// warn of the retired `NotYet` rule, and the token is in no log.
#[test]
fn storage_token_allow_matching_release_and_token_launches_with_the_dropin() {
    for (op, call, verb, generation_file) in [
        ("start", Call::StartRole(storage()), "start", false),
        ("restart", Call::RestartRole(storage()), "restart", false),
        ("start", Call::StartRole(storage()), "start", true),
        ("restart", Call::RestartRole(storage()), "restart", true),
    ] {
        let b = storage_bed();
        if generation_file {
            s_generation(&b, b"1\n");
        }
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &s_launch(OP1, op, Some(&hex)));
        let mut r = s_rec(&b);
        let (out, logs) = captured(|| drain_queue(&b.host, &mut r, &mut Journal(s_adopted())));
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
        assert!(
            !logs.contains("not journalled (interim)"),
            "the retired NotYet warn was logged: {logs}"
        );
        assert!(!logs.contains(&hex), "the token reached a log");
    }
}

/// S1.18 (#224), through the helper's real subscriber (`log_sink::LogSubscriber` with `svc` `helper`, the one `main`
/// installs; a file sink here so the test reads the line back, stderr in the process, which the built binary's
/// `tests/helper_log.rs` checks):
/// - the interim warn of the retired `NotYet` rule (it was one `WARN` line per storage launch) is gone: a storage
///   launch bound to its `active` record writes no line naming it, and every line that is written is an
///   `nvstx.log.v1` line of `svc` `helper`;
/// - DENY/PRESERVE: no request or response body field reaches the helper's log, so neither the instance token nor the
///   node id, request id or release digest does.
#[test]
fn storage_launch_logs_no_interim_warn_and_no_request_fields() {
    static SINK: crate::log_sink::LogSink = crate::log_sink::LogSink::new(1 << 20);
    let b = storage_bed();
    let logs = b.dir.join("helper-log");
    SINK.attach(&logs).unwrap();
    let hex = InstanceToken::generate().unwrap().env_value();
    put(&b, &s_launch(OP1, "start", Some(&hex)));
    let mut r = s_rec(&b);
    let sub = crate::log_sink::LogSubscriber::for_svc(&SINK, "helper");
    let out = tracing::subscriber::with_default(sub, || {
        let out = drain_queue(&b.host, &mut r, &mut Journal(s_adopted()));
        // the capture's positive control: the launch itself writes no line, so without one an empty capture would
        // pass every absence below vacuously (XO)
        tracing::info!("s423-capture-canary");
        out
    });
    assert_eq!(out.unwrap(), Done::Executed);
    let text = std::fs::read_to_string(
        logs.join(crate::log_sink::LOG_SUBDIR)
            .join(crate::log_sink::LOG_FILE),
    )
    .unwrap_or_default();
    let canary = text
        .lines()
        .find(|l| l.contains("s423-capture-canary"))
        .unwrap_or_else(|| panic!("the capture saw no line: {text:?}"));
    let rec: serde_json::Value = serde_json::from_str(canary).unwrap();
    assert_eq!(
        (rec["schema"].as_str(), rec["svc"].as_str()),
        (Some("nvstx.log.v1"), Some("helper")),
        "{rec}"
    );
    for l in text.lines() {
        let rec: serde_json::Value = serde_json::from_str(l).unwrap();
        assert_eq!(rec["schema"], "nvstx.log.v1", "{rec}");
        assert_eq!(rec["svc"], "helper", "{rec}");
    }
    assert!(
        !text.contains("without a journalled activation") && !text.contains("not journalled"),
        "the retired NotYet warn was logged: {text}"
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

/// DENY: the adopted link binds a start only on a storage card (no activation checked `role_eligible` for it): with
/// storage's adopted `active` record at the `journal_seq`, an `/etc/passwd` without `nvstx-storage`, no `/etc/passwd`,
/// and an untrusted one that holds it are refused.
#[test]
fn storage_token_deny_when_role_eligible_fails() {
    let hex = InstanceToken::generate().unwrap().env_value();
    let b = storage_bed();
    write_passwd(&b, &[]);
    put(&b, &s_launch(OP1, "start", Some(&hex)));
    s_denied_over(
        &b,
        OP1,
        s_adopted(),
        "this node is not a storage card: the nvstx-storage account of nv-stx-storage.service is not in /etc/passwd",
    );
    let b = storage_bed();
    std::fs::remove_file(b.dir.join("etc/passwd")).unwrap();
    put(&b, &s_launch(OP1, "restart", Some(&hex)));
    s_denied_over(&b, OP1, s_adopted(), "etc/passwd");
    let b = storage_bed();
    mode(&b.dir.join("etc/passwd"), 0o666);
    put(&b, &s_launch(OP1, "start", Some(&hex)));
    s_denied_over(&b, OP1, s_adopted(), "/etc/passwd is not trusted");
}

/// ALLOW (under `NotYet` this was refused before any journal read): the request parser reads an `ActivateGeneration`
/// naming storage as `Role(Storage)`, and `act()` takes it past the role check to the journal (a journal source
/// counting every read sees one; it cannot be read, so the activation fails closed and changes nothing under
/// `roles/storage`). The activation itself is `install_role_tests`' `storage_activation_verb_is_accepted_on_a_storage_card_only`.
/// DENY pair: the same request rewritten to a role that is still reserved (`verifier`) is refused before any journal
/// read.
#[test]
fn storage_activate_generation_passes_the_role_check_and_a_reserved_role_does_not() {
    use nv_stx_config::helper::ActivationTarget;
    let b = storage_bed();
    let v = serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": OP1, "node_id": ND,
        "journal_seq": ACTIVE_SEQ, "expected_development_epoch": EPOCH,
        "action": {"verb": "activate_generation", "target": {"role": "storage"}, "artifact": release(),
                   "generation": 0}});
    let req = HelperRequest::parse(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(matches!(
        req.action,
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Storage),
            ..
        }
    ));
    let link = |b: &Bed| std::fs::read_link(b.dir.join("var/lib/nv-stx/roles/storage/active")).ok();
    let before = link(&b);
    let agent = b.host.agent.clone().unwrap();
    let mut j = Unreadable(0);
    let mut r = s_rec(&b);
    let e = act(
        &b.host,
        &agent,
        &req,
        &mut r,
        &mut j,
        &mut crate::install::NoFailpoints,
    )
    .unwrap_err();
    assert!(!e.detail.contains("is reserved"), "{}", e.detail);
    assert!(e.detail.contains("cannot be read"), "{}", e.detail);
    assert!(j.0 > 0, "the storage activation never reached the journal");
    assert!(r.calls.is_empty());
    assert_eq!(link(&b), before);
    assert!(
        !b.dir
            .join("var/lib/nv-stx/roles/storage/generation")
            .exists()
    );
    // DENY: a reserved role built past the parser is refused before any journal read (the lb is activated since
    // S4.22; the verifier is still reserved)
    let mut reserved = req.clone();
    reserved.action = HelperAction::ActivateGeneration {
        target: ActivationTarget::Role(ServiceRole::Verifier),
        artifact: release().parse().unwrap(),
        generation: 0,
    };
    let mut j = Unreadable(0);
    let e = act(
        &b.host,
        &agent,
        &reserved,
        &mut r,
        &mut j,
        &mut crate::install::NoFailpoints,
    )
    .unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(e.detail.contains("is reserved"), "{}", e.detail);
    assert_eq!(j.0, 0, "the journal was read for a reserved role");
    assert!(r.calls.is_empty());
    assert_eq!(link(&b), before);
}

// S4.22 (the XO's option (b); the SEAM-19 co-owner's condition (c)): the lb is an activated role. Its row is
// `Required`: a start or restart passes only bound to the lb's current `active` `RoleActivation` record, and the token
// file and drop-in are written only by such a launch. Oracles spelled out here: the unit, file and drop-in names and the
// account line (packaging/lb/sysusers.d/nv-stx-lb.conf's `u nvstx-lb`).

const LB: &str = "nv-stx-lb.service";
const L_ENV_FILE: &str = "run/nv-stx/helper/launch/nv-stx-lb.service.env";
const L_DROPIN_FILE: &str = "run/systemd/system/nv-stx-lb.service.d/60-nv-stx-instance-token.conf";
const L_DROPIN_TEXT: &str =
    "[Service]\nEnvironmentFile=/run/nv-stx/helper/launch/nv-stx-lb.service.env\n";
const LB_PW: &str = "nvstx-lb:x:993:993:nv-stx lb:/var/lib/nv-stx/lb:/usr/sbin/nologin";

/// A bed laid out as an lb card: the release `D` also carries `bin/nv-stx-lb` (0555), `roles/lb/active ->
/// ../../releases/<D>` (no `generation` file: the hand-laid card the agent's adopt-on-start adopts), and `/etc/passwd`
/// holds `nvstx-lb`.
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

/// A `RoleActivation` record of the lb role, encoded by the one codec.
fn l_activation(release: &str, generation: u64, state: ActivationState) -> Vec<u8> {
    role_activation::encode(&role_activation::RoleActivation {
        role: ServiceRole::Lb,
        artifact: release.parse().unwrap(),
        generation: std::num::NonZeroU64::new(generation).unwrap(),
        state,
    })
    .unwrap()
}

/// The queued lb request was refused naming `cause` over `journal`: no systemctl call, a `refused` result, and no lb
/// token file or drop-in.
fn l_denied_over(b: &Bed, id: &str, journal: Vec<(u64, Vec<u8>)>, cause: &str) {
    let mut r = l_rec(b);
    let e = drain_queue(&b.host, &mut r, &mut Journal(journal)).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    assert_eq!(result(b, id)["outcome"], "refused");
    assert!(!b.dir.join(L_ENV_FILE).exists(), "the lb token file exists");
    assert!(!b.dir.join(L_DROPIN_FILE).exists(), "the lb drop-in exists");
}

/// DENY (condition (c)): an lb start or restart with a token, the installed release and the persisted epoch, on an lb
/// card, is refused with no systemctl call and no token file when the lb is not activated: no record at all, an
/// `activating` record only, a `failed` record only, and storage's `active` record (another role's record never binds
/// the lb).
#[test]
fn lb_required_deny_start_of_a_non_activated_lb() {
    use ActivationState::{Activating, Active, Failed};
    let tok = InstanceToken::generate().unwrap().env_value();
    for op in ["start", "restart"] {
        for journal in [
            Vec::new(),
            vec![(ACTIVE_SEQ, l_activation(&release(), 1, Activating))],
            vec![(ACTIVE_SEQ, l_activation(&release(), 1, Failed))],
            vec![(ACTIVE_SEQ, s_activation(&release(), 1, Active))],
        ] {
            let b = lb_bed();
            put(&b, &l_launch(OP1, op, Some(&tok)));
            l_denied_over(&b, OP1, journal, "role lb was never activated");
        }
    }
}

/// ALLOW (condition (c)'s pair): the same start and restart bound to the lb's current `active` record (the adopted
/// link's generation-1 record of the link's release, no `generation` file) launch: the 0600 file holds exactly the
/// `NVSTX_INSTANCE_TOKEN` line and the drop-in only `EnvironmentFile=`, both in place when systemctl runs
/// `[daemon-reload, start|restart nv-stx-lb.service]`; the token is in no log.
#[test]
fn lb_required_allow_start_bound_to_the_active_record_launches_with_the_dropin() {
    for (op, call, verb) in [
        ("start", Call::StartRole(lb()), "start"),
        ("restart", Call::RestartRole(lb()), "restart"),
    ] {
        let b = lb_bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(&b, &l_launch(OP1, op, Some(&hex)));
        let mut r = l_rec(&b);
        let journal = vec![(
            ACTIVE_SEQ,
            l_activation(&release(), 1, ActivationState::Active),
        )];
        let (out, logs) = captured(|| drain_queue(&b.host, &mut r, &mut Journal(journal)));
        assert_eq!(out.unwrap(), Done::Executed);
        assert_eq!(r.calls, [Call::DaemonReload, call]);
        assert_eq!(
            argvs(&r),
            [
                vec!["/usr/bin/systemctl", "daemon-reload"],
                vec!["/usr/bin/systemctl", verb, LB]
            ]
        );
        assert_eq!(
            r.at_launch,
            [(
                Some(format!("NVSTX_INSTANCE_TOKEN={hex}\n").into_bytes()),
                Some(0o600),
                Some(L_DROPIN_TEXT.to_owned())
            )]
        );
        assert_eq!(result(&b, OP1)["outcome"], "executed");
        assert!(!logs.contains(&hex), "the token reached a log");
    }
}

/// ALLOW: an `ActivateGeneration` naming the lb reads as `Role(Lb)` and passes the role check to the journal (an
/// unreadable one here, so it fails closed and nothing under `roles/lb` changes). DENY pair: a stop of the lb needs
/// only the row (no journal), as every role's.
#[test]
fn lb_activate_generation_passes_the_role_check() {
    use nv_stx_config::helper::ActivationTarget;
    let b = lb_bed();
    let v = serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": OP1, "node_id": ND,
        "journal_seq": ACTIVE_SEQ, "expected_development_epoch": EPOCH,
        "action": {"verb": "activate_generation", "target": {"role": "lb"}, "artifact": release(),
                   "generation": 0}});
    let req = HelperRequest::parse(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(matches!(
        req.action,
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Lb),
            ..
        }
    ));
    let link = |b: &Bed| std::fs::read_link(b.dir.join("var/lib/nv-stx/roles/lb/active")).ok();
    let before = link(&b);
    let agent = b.host.agent.clone().unwrap();
    let mut j = Unreadable(0);
    let mut r = l_rec(&b);
    let e = act(
        &b.host,
        &agent,
        &req,
        &mut r,
        &mut j,
        &mut crate::install::NoFailpoints,
    )
    .unwrap_err();
    assert!(!e.detail.contains("is reserved"), "{}", e.detail);
    assert!(e.detail.contains("cannot be read"), "{}", e.detail);
    assert!(j.0 > 0, "the lb activation never reached the journal");
    assert!(r.calls.is_empty());
    assert_eq!(link(&b), before);
    assert!(!b.dir.join("var/lib/nv-stx/roles/lb/generation").exists());
}

/// CP-001 / S4.23 T2 (b) P2: the storage release's worker plumbing units, spelled out (packaging/storage/systemd/).
const WORKER_UNITS: [&str; 2] = [
    "nv-stx-worker-slots.service",
    "nv-stx-worker-ctl-storage.socket",
];

/// CP-001 / S4.23 T2 (b) P2. ALLOW: `start` of each storage worker unit, bound to storage's current `active` record,
/// with storage's admitted release, the persisted epoch and no token, runs exactly `systemctl start <unit>` (no
/// daemon-reload, no token file, no drop-in) and answers `executed`. The compiled list is exactly those two names.
#[test]
fn p2_allow_start_of_the_storage_worker_units() {
    assert_eq!(STORAGE_WORKER_UNITS, WORKER_UNITS);
    for unit in WORKER_UNITS {
        let b = storage_bed();
        put(&b, &request(OP1, unit, "start", &release(), EPOCH, None));
        let mut r = s_rec(&b);
        let out = drain_queue(&b.host, &mut r, &mut Journal(s_adopted()));
        assert_eq!(out.unwrap(), Done::Executed, "{unit}");
        assert_eq!(r.calls, [Call::StartWorkerUnit(unit)]);
        assert_eq!(argvs(&r), [vec!["/usr/bin/systemctl", "start", unit]]);
        assert_eq!(result(&b, OP1)["outcome"], "executed");
        s_no_token_left(&b);
        no_token_left(&b);
    }
}

/// CP-001 / S4.23 T2 (b) P2. DENY, each with no systemctl call and a `refused` result: a stop, restart, reload or
/// reload_dropins of a worker unit; a start with a token, with another release, with a stale epoch, with no storage
/// activation, or bound to a record that is not storage's current `active` one; and a start of a worker unit name
/// that is not in the compiled list (the lb's control socket name for storage's, a provider's rule refusal).
#[test]
fn p2_deny_worker_unit_ops_tokens_releases_epochs_and_bindings() {
    for unit in WORKER_UNITS {
        for op in ["stop", "restart", "reload", "reload_dropins"] {
            let b = storage_bed();
            put(&b, &request(OP1, unit, op, &release(), EPOCH, None));
            s_denied_over(&b, OP1, s_adopted(), "accepts start only");
        }
        let b = storage_bed();
        let hex = InstanceToken::generate().unwrap().env_value();
        put(
            &b,
            &request(OP1, unit, "start", &release(), EPOCH, Some(&hex)),
        );
        s_denied_over(&b, OP1, s_adopted(), "an instance_token is not accepted");
        let b = storage_bed();
        put(&b, &request(OP1, unit, "start", E, EPOCH, None));
        s_denied_over(&b, OP1, s_adopted(), "is not the admitted release");
        let b = storage_bed();
        put(
            &b,
            &request(OP1, unit, "start", &release(), EPOCH + 1, None),
        );
        s_denied_over(&b, OP1, s_adopted(), "expected_development_epoch");
        let b = storage_bed();
        put(&b, &request(OP1, unit, "start", &release(), EPOCH, None));
        s_denied(&b, OP1, "was never activated");
        // a later active record supersedes the one the request names
        let b = storage_bed();
        put(&b, &request(OP1, unit, "start", &release(), EPOCH, None));
        let mut later = s_adopted();
        later.push((
            ACTIVE_SEQ + 5,
            s_activation(&release(), 1, ActivationState::Active),
        ));
        s_denied_over(&b, OP1, later, "is not role storage's current active");
    }
    let b = storage_bed();
    put(
        &b,
        &request(
            OP1,
            "nv-stx-worker-ctl-lb.socket",
            "start",
            &release(),
            EPOCH,
            None,
        ),
    );
    s_denied_over(&b, OP1, s_adopted(), "is not nv-stx-provider@");
}

/// EX-D0-08 PR 2: the role's directories re-created before each storage or lb start, on this module's beds.
#[path = "unit_control_role_tmpfiles_tests.rs"]
mod role_tmpfiles;
