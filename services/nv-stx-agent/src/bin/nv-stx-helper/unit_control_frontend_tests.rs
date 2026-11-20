//! S5.8 slice 9: the helper's `UnitControl` of the HAProxy frontend unit `nv-stx-frontend.service` (SEAM-19 §3.5
//! `ExecReload=`, §3.6 `UnitOp::Reload`; SEAM-12 §3.10.4), in a temporary root holding only the helper's runtime
//! directories, with a recording [`Systemctl`] and a fixed persisted epoch. Hermetic: no systemctl runs.
//!
//! ALLOW: `reload` of `nv-stx-frontend.service` (all-zero `expected_release`, the persisted epoch) runs exactly
//! `systemctl reload nv-stx-frontend.service`. DENY, each with no systemctl call and a `refused` result: `start`,
//! `stop`, `restart` and `reload_dropins` of it; a `reload` with an instance token, a non-zero `expected_release` or a
//! stale epoch; and a `reload` of any other unit (another unit name, a role unit, a provider socket).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

const ND: &str = "nd_01h00000000000000000000000";
const EPOCH: u64 = 10;
/// The unit, spelled out here (not the code's constant).
const FRONTEND: &str = "nv-stx-frontend.service";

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

fn bed() -> Bed {
    let dir = std::env::temp_dir().join(format!(
        "ucf-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for (rel, m) in [
        ("run/nv-stx/helper", 0o755),
        ("run/nv-stx/helper/queue", 0o770),
        ("run/nv-stx/helper/results", 0o770),
    ] {
        std::fs::create_dir_all(dir.join(rel)).unwrap();
        mode(&dir.join(rel), m);
    }
    for p in ["run", "run/nv-stx"] {
        mode(&dir.join(p), 0o755);
    }
    mode(&dir, 0o755);
    let pm = std::fs::metadata(&dir).unwrap();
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

const ZERO: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn request(
    id: &str,
    unit: &str,
    op: &str,
    release: &str,
    epoch: u64,
    token: Option<&str>,
) -> serde_json::Value {
    let mut v = serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND,
        "journal_seq": 5, "expected_development_epoch": epoch,
        "action": {"verb": "unit_control", "unit": unit, "op": op, "expected_release": release}});
    if let Some(t) = token {
        v["action"]["instance_token"] = serde_json::json!(t);
    }
    v
}

fn put(b: &Bed, v: &serde_json::Value) {
    let id = v["request_id"].as_str().unwrap();
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(v).unwrap()).unwrap();
    mode(&p, 0o600);
}

fn result(b: &Bed, id: &str) -> serde_json::Value {
    serde_json::from_slice(
        &std::fs::read(b.dir.join(format!("run/nv-stx/helper/results/{id}.json"))).unwrap(),
    )
    .unwrap()
}

/// The persisted epoch; the frontend rule reads no installation or activation record.
struct Epoch(u64);

impl JournalSource for Epoch {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(self.0).unwrap())
    }
    fn installations(&mut self) -> Result<Fold, Refusal> {
        Err(Refusal::refused(
            "harness: the frontend rule reads no 0x8032 record",
        ))
    }
    fn role_activations(&mut self) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
        Err(Refusal::refused(
            "harness: the frontend rule reads no RoleActivation record",
        ))
    }
}

#[derive(Default)]
struct Rec {
    calls: Vec<Call>,
}

impl Systemctl for Rec {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        Ok(ChildStatus::Exited(0))
    }
}

fn run(b: &Bed, r: &mut Rec) -> Result<Done, Refusal> {
    drain_queue(&b.host, r, &mut Epoch(EPOCH))
}

/// Refused with no systemctl call; the result names `cause`.
fn denied(v: &serde_json::Value, cause: &str) {
    let b = bed();
    put(&b, v);
    let mut r = Rec::default();
    let e = run(&b, &mut r).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED", "{v}");
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    let id = v["request_id"].as_str().unwrap();
    assert_eq!(result(&b, id)["outcome"], "refused");
}

#[test]
fn s58r_allow_reload_of_the_frontend_unit() {
    let b = bed();
    let id = "op_01h00000000000000000000011";
    put(&b, &request(id, FRONTEND, "reload", ZERO, EPOCH, None));
    let mut r = Rec::default();
    run(&b, &mut r).unwrap();
    let argvs: Vec<Vec<String>> = r.calls.iter().map(|c| c.argv()).collect();
    assert_eq!(
        argvs,
        [vec![
            "/usr/bin/systemctl".to_owned(),
            "reload".to_owned(),
            FRONTEND.to_owned()
        ]]
    );
    let res = result(&b, id);
    assert_eq!(res["outcome"], "executed");
}

#[test]
fn s58r_deny_start_stop_restart_and_reload_dropins_of_the_frontend_unit() {
    for (n, op) in ["start", "stop", "restart", "reload_dropins"]
        .into_iter()
        .enumerate()
    {
        let id = format!("op_01h0000000000000000000002{n}");
        denied(
            &request(&id, FRONTEND, op, ZERO, EPOCH, None),
            "accepts reload only",
        );
    }
}

#[test]
fn s58r_deny_a_reload_with_a_token_a_release_or_a_stale_epoch() {
    let token = "ab".repeat(32);
    denied(
        &request(
            "op_01h00000000000000000000031",
            FRONTEND,
            "reload",
            ZERO,
            EPOCH,
            Some(&token),
        ),
        "instance_token",
    );
    denied(
        &request(
            "op_01h00000000000000000000032",
            FRONTEND,
            "reload",
            &format!("sha256:{}", "ab".repeat(32)),
            EPOCH,
            None,
        ),
        "expected_release must be all zero",
    );
    denied(
        &request(
            "op_01h00000000000000000000033",
            FRONTEND,
            "reload",
            ZERO,
            EPOCH + 1,
            None,
        ),
        "expected_development_epoch",
    );
}

/// The frontend rule is this one unit's: a reload of another (unknown, role or provider) unit never runs.
#[test]
fn s58r_deny_a_reload_of_any_other_unit() {
    for (n, (unit, cause)) in [
        (
            "nv-stx-frontend2.service",
            "not nv-stx-provider@<instance>.socket",
        ),
        (
            "nv-stx-haproxy.service",
            "not nv-stx-provider@<instance>.socket",
        ),
        (
            "nv-stx-frontend.socket",
            "not nv-stx-provider@<instance>.socket",
        ),
        ("nv-stx-lb.service", "is not start, restart or stop"),
        ("nv-stx-provider@cp-023.socket", "is not start or stop"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("op_01h0000000000000000000004{n}");
        denied(&request(&id, unit, "reload", ZERO, EPOCH, None), cause);
    }
}

/// A systemctl whose every call fails (HAProxy stopped, or the unit's ExecReload check refusing the candidate).
struct Failing(u32);

impl Systemctl for Failing {
    fn run(&mut self, _call: Call) -> Result<ChildStatus, Refusal> {
        self.0 += 1;
        Ok(ChildStatus::Exited(1))
    }
}

/// The XO's M1, the helper's half: `results/` stays bounded however many requests come. 300 failing frontend Reloads,
/// each answered `refused`, leave at most `DONE_RING_ENTRIES` (256) result files at every step; the oldest requests'
/// files are removed as they leave the done ring, while the newest result, the one its submitter is reading, stays.
#[test]
fn s58r_result_files_stay_bounded_over_many_failing_reloads() {
    let b = bed();
    let results = b.dir.join("run/nv-stx/helper/results");
    let id = |n: usize| format!("op_01h{n:023}");
    let mut sys = Failing(0);
    for n in 0..300 {
        put(&b, &request(&id(n), FRONTEND, "reload", ZERO, EPOCH, None));
        drain_queue(&b.host, &mut sys, &mut Epoch(EPOCH)).unwrap_err();
        assert_eq!(
            result(&b, &id(n))["outcome"],
            "refused",
            "the newest result is there"
        );
        let files = std::fs::read_dir(&results).unwrap().count();
        assert!(
            files <= nv_stx_config::helper::DONE_RING_ENTRIES,
            "{files} result files after {} requests",
            n + 1
        );
    }
    assert_eq!(sys.0, 300, "every request ran");
    assert_eq!(
        std::fs::read_dir(&results).unwrap().count(),
        nv_stx_config::helper::DONE_RING_ENTRIES
    );
    assert!(!results.join(format!("{}.json", id(0))).exists());
    assert!(!results.join(format!("{}.json", id(43))).exists());
    assert!(results.join(format!("{}.json", id(44))).exists());
    // a duplicate of a request still in the ring gets its recorded result again, nothing runs
    put(
        &b,
        &request(&id(299), FRONTEND, "reload", ZERO, EPOCH, None),
    );
    assert!(matches!(
        drain_queue(&b.host, &mut sys, &mut Epoch(EPOCH)),
        Ok(Done::Duplicate)
    ));
    assert_eq!(sys.0, 300);
    assert_eq!(result(&b, &id(299))["outcome"], "refused");
}
