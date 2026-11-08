//! CT-DEP-40 (unit half, S1.18 slice 2a): `drain-queue`'s `UnitControl` in a temporary root laid out as a card, with a
//! recording [`Systemctl`] and an injected persisted epoch. Every DENY asserts zero systemctl calls and, where the
//! request parsed, a `refused` result naming the cause. ALLOW: hosted plus the admitted release gives exactly
//! `[daemon-reload, start nv-stx-provider@cp-023.socket]`, with both drop-ins written from values the helper derived.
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

use crate::release::tests::{D, lay_out};

const OP: &str = "op_01h00000000000000000000000";
const ND: &str = "nd_01h00000000000000000000000";
const NODE: &str = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"bf-1\"\n[management]\nbind = [\"10.9.1.2:7443\"]\ninterface = \"oob_net0\"\n";

static SEQ: AtomicU32 = AtomicU32::new(0);

struct Bed {
    dir: PathBuf,
    state: PathBuf,
    host: Host,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

/// This process's uid and the gid its new files get: read from a fresh file of its own (one name per call, since
/// the tests run in parallel).
fn own() -> (u32, u32) {
    let probe = std::env::temp_dir().join(format!(
        "uc-own-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(&probe, b"").unwrap();
    let pm = std::fs::metadata(&probe).unwrap();
    let _ = std::fs::remove_file(&probe);
    (pm.uid(), pm.gid())
}

/// A root with node.toml (`hosted` line as given), the cp-023 release layout, the helper's runtime directories and the
/// unit directory; owners are this process's uid and gid.
fn bed_with(hosted: Option<&str>) -> Bed {
    let dir = std::env::temp_dir().join(format!(
        "uc-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("etc/nv-stx")).unwrap();
    let mut node = NODE.to_owned();
    if let Some(h) = hosted {
        node.push_str(&format!("[providers]\nhosted = {h}\n"));
    }
    std::fs::write(dir.join("etc/nv-stx/node.toml"), node).unwrap();
    mode(&dir.join("etc/nv-stx/node.toml"), 0o644);
    let state = lay_out(&dir, &CARD_STATE);
    for (rel, m) in [
        ("run/nv-stx/helper", 0o755),
        ("run/nv-stx/helper/queue", 0o770),
        ("run/nv-stx/helper/results", 0o770),
        ("usr/local/lib/systemd/system", 0o755),
    ] {
        std::fs::create_dir_all(dir.join(rel)).unwrap();
        mode(&dir.join(rel), m);
    }
    for p in [
        "run",
        "run/nv-stx",
        "usr",
        "usr/local",
        "usr/local/lib",
        "usr/local/lib/systemd",
        "etc",
        "etc/nv-stx",
    ] {
        mode(&dir.join(p), 0o755);
    }
    mode(&dir, 0o755);
    let (uid, gid) = own();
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
            agent: Ok(AgentIds { uid, gid }),
        },
        dir,
        state,
    }
}

fn bed() -> Bed {
    bed_with(Some("[\"cp-023\"]"))
}

fn admitted() -> String {
    format!("sha256:{D}")
}

fn request(unit: &str, op: &str, release: &str, epoch: u64) -> serde_json::Value {
    serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": OP, "node_id": ND, "journal_seq": 7,
        "expected_development_epoch": epoch,
        "action": {"verb": "unit_control", "unit": unit, "op": op, "expected_release": release}})
}

fn start() -> serde_json::Value {
    request("nv-stx-provider@cp-023.socket", "start", &admitted(), 3)
}

fn queue_dir(b: &Bed) -> PathBuf {
    b.dir.join("run/nv-stx/helper/queue")
}

fn put_bytes(b: &Bed, name: &str, bytes: &[u8], m: u32) {
    let p = queue_dir(b).join(name);
    std::fs::write(&p, bytes).unwrap();
    mode(&p, m);
}

fn put(b: &Bed, v: &serde_json::Value) {
    put_bytes(
        b,
        &format!("{OP}.json"),
        &serde_json::to_vec(v).unwrap(),
        0o600,
    );
}

/// Records each call and whether the queue held only `*.json.tmp` entries at that moment.
#[derive(Default)]
struct Rec {
    calls: Vec<Call>,
    queue: PathBuf,
    drained_when_called: Vec<bool>,
    status: i32,
}

impl Systemctl for Rec {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        let drained = std::fs::read_dir(&self.queue).unwrap().all(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".json.tmp")
        });
        self.drained_when_called.push(drained);
        Ok(ChildStatus::Exited(self.status))
    }
}

struct Epoch(u64);

impl EpochSource for Epoch {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(self.0).unwrap())
    }
}

fn rec(b: &Bed) -> Rec {
    Rec {
        queue: queue_dir(b),
        ..Rec::default()
    }
}

fn run(b: &Bed, r: &mut Rec) -> Result<Done, Refusal> {
    drain_queue(&b.host, r, &mut Epoch(3))
}

fn result(b: &Bed) -> serde_json::Value {
    let p = b.dir.join(format!("run/nv-stx/helper/results/{OP}.json"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

fn dropin(b: &Bed, unit: &str) -> PathBuf {
    b.dir
        .join(format!("usr/local/lib/systemd/system/{unit}.d/{DROPIN}"))
}

/// A refused, parsed request: zero calls, a `refused` result whose detail contains `cause`, no drop-in.
fn denied(b: &Bed, cause: &str) {
    let mut r = rec(b);
    let e = run(b, &mut r).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    let res = result(b);
    assert_eq!(res["outcome"], "refused");
    assert_eq!(res["code"], "DEP_HELPER_REFUSED");
    assert!(res["detail"].as_str().unwrap().contains(cause));
    assert!(!dropin(b, CP023_SERVICE).exists());
    assert!(
        std::fs::read_dir(queue_dir(b)).unwrap().next().is_none(),
        "the queue was not consumed"
    );
}

/// A request refused before it parsed or was trusted: zero calls and no result.
fn denied_unparsed(b: &Bed) {
    let mut r = rec(b);
    assert!(run(b, &mut r).is_err());
    assert!(r.calls.is_empty());
    assert!(
        !b.dir
            .join(format!("run/nv-stx/helper/results/{OP}.json"))
            .exists()
    );
    assert!(
        std::fs::read_dir(queue_dir(b)).unwrap().next().is_none(),
        "the queue was not consumed"
    );
}

#[test]
fn ct_dep_40_allow_start_reloads_then_starts_with_drop_ins_the_helper_derived() {
    let b = bed();
    put(&b, &start());
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket]);
    assert_eq!(
        Call::DaemonReload.argv(),
        ["/usr/bin/systemctl", "daemon-reload"]
    );
    assert_eq!(
        Call::StartSocket.argv(),
        [
            "/usr/bin/systemctl",
            "start",
            "nv-stx-provider@cp-023.socket"
        ]
    );
    // the request was unlinked before the first systemctl call
    assert_eq!(r.drained_when_called, [true, true]);
    let uid = b.host.agent.clone().unwrap().uid;
    assert_eq!(
        std::fs::read_to_string(dropin(&b, CP023_SERVICE)).unwrap(),
        format!(
            "[Service]\nEnvironment=NVSTX_PROVIDER_RELEASE_DIGEST={D}\nEnvironment=NVSTX_PROVIDER_HOST_UID={uid}\n"
        )
    );
    assert_eq!(
        std::fs::read_to_string(dropin(&b, "nv-stx-provider@cp-023.socket")).unwrap(),
        "[Socket]\nSocketUser=nvstx-cp023\nSocketGroup=nvstx-agent\n"
    );
    for u in [CP023_SERVICE, "nv-stx-provider@cp-023.socket"] {
        assert_eq!(
            std::fs::metadata(dropin(&b, u)).unwrap().mode() & 0o7777,
            0o644
        );
    }
    let res = result(&b);
    assert_eq!(res["outcome"], "executed");
    assert_eq!(res["request_id"], OP);
    assert!(res.get("code").is_none());
    assert_eq!(
        std::fs::metadata(b.dir.join(format!("run/nv-stx/helper/results/{OP}.json")))
            .unwrap()
            .mode()
            & 0o7777,
        0o640
    );
}

#[test]
fn ct_dep_40_stop_only_stops_and_writes_no_drop_in() {
    let b = bed();
    put(
        &b,
        &request("nv-stx-provider@cp-023.socket", "stop", &admitted(), 3),
    );
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::StopSocket]);
    assert_eq!(r.drained_when_called, [true]);
    assert!(!dropin(&b, CP023_SERVICE).exists());
    assert!(!dropin(&b, "nv-stx-provider@cp-023.socket").exists());
    assert_eq!(result(&b)["outcome"], "executed");
}

#[test]
fn ct_dep_40_another_unit_or_op_is_refused() {
    for unit in [
        "nv-stx-provider@cp-020.socket",
        "nv-stx-agent.service",
        "nv-stx-provider@cp-023.service",
    ] {
        let b = bed();
        put(&b, &request(unit, "start", &admitted(), 3));
        denied(&b, "is not nv-stx-provider@cp-023.socket");
    }
    for op in ["restart", "reload", "reload_dropins"] {
        let b = bed();
        put(
            &b,
            &request("nv-stx-provider@cp-023.socket", op, &admitted(), 3),
        );
        denied(&b, "is not start or stop");
    }
    let b = bed();
    let mut v = start();
    v["action"]["instance_token"] = serde_json::json!("tok");
    put(&b, &v);
    denied(&b, "instance_token");
}

#[test]
fn ct_dep_40_cp023_not_hosted_is_refused() {
    for hosted in [None, Some("[]")] {
        let b = bed_with(hosted);
        put(&b, &start());
        denied(&b, "not in [providers] hosted");
    }
    // a node.toml others can write is not read
    let b = bed();
    mode(&b.dir.join("etc/nv-stx/node.toml"), 0o666);
    put(&b, &start());
    denied(&b, "node.toml is not trusted");
}

#[test]
fn ct_dep_40_a_release_other_than_the_admitted_one_is_refused() {
    let b = bed();
    put(
        &b,
        &request(
            "nv-stx-provider@cp-023.socket",
            "start",
            &format!("sha256:{}", "ab".repeat(32)),
            3,
        ),
    );
    denied(&b, "is not the admitted release");
    // Stop needs the same proof
    let b = bed();
    put(
        &b,
        &request(
            "nv-stx-provider@cp-023.socket",
            "stop",
            &format!("sha256:{}", "ab".repeat(32)),
            3,
        ),
    );
    denied(&b, "is not the admitted release");
}

#[test]
fn ct_dep_40_an_unadmitted_release_layout_is_refused() {
    let relink = |b: &Bed, t: &str| {
        let l = b.state.join("installations/cp-023/active");
        std::fs::remove_file(&l).unwrap();
        std::os::unix::fs::symlink(t, &l).unwrap();
    };
    for t in ["/tmp/x", "../../../../..", "../../releases/../releases/x"] {
        let b = bed();
        relink(&b, t);
        put(&b, &start());
        denied(&b, "no admitted release");
    }
    let b = bed();
    mode(&b.state.join(format!("releases/{D}")), 0o775);
    put(&b, &start());
    denied(&b, "group- or other-writable");
    let b = bed();
    let exe = b
        .state
        .join(format!("releases/{D}/bin/nv-stx-cp-023-admin"));
    std::fs::remove_file(&exe).unwrap();
    std::os::unix::fs::symlink("/bin/true", &exe).unwrap();
    put(&b, &start());
    denied(&b, "no admitted release");
}

#[test]
fn ct_dep_40_a_stale_epoch_is_refused_and_production_fails_closed() {
    let b = bed();
    put(
        &b,
        &request("nv-stx-provider@cp-023.socket", "start", &admitted(), 2),
    );
    denied(&b, "is not the persisted epoch 3");
    // the production source has no host-journal reader yet: it refuses, never guesses
    let b = bed();
    put(&b, &start());
    let mut r = rec(&b);
    let e = drain_queue(&b.host, &mut r, &mut JournalEpoch).unwrap_err();
    assert!(e.detail.contains("host-journal reader owed"));
    assert!(r.calls.is_empty());
}

#[test]
fn ct_dep_40_an_unknown_verb_member_or_schema_is_refused() {
    let mut cases = Vec::new();
    let mut v = start();
    v["action"]["verb"] = serde_json::json!("install_release");
    cases.push(v);
    let mut v = start();
    v["action"]["force"] = serde_json::json!(true);
    cases.push(v);
    let mut v = start();
    v["extra"] = serde_json::json!(1);
    cases.push(v);
    let mut v = start();
    v["schema"] = serde_json::json!("nv-stx.helper-request.v2");
    cases.push(v);
    for v in cases {
        let b = bed();
        put(&b, &v);
        denied_unparsed(&b);
    }
}

#[test]
fn ct_dep_40_an_untrusted_request_file_is_refused() {
    // mode 0644
    let b = bed();
    put_bytes(
        &b,
        &format!("{OP}.json"),
        &serde_json::to_vec(&start()).unwrap(),
        0o644,
    );
    denied_unparsed(&b);
    // a symlink to a well-formed request elsewhere
    let b = bed();
    let real = b.dir.join("elsewhere.json");
    std::fs::write(&real, serde_json::to_vec(&start()).unwrap()).unwrap();
    mode(&real, 0o600);
    std::os::unix::fs::symlink(&real, queue_dir(&b).join(format!("{OP}.json"))).unwrap();
    denied_unparsed(&b);
    assert!(real.exists(), "the drain removed a symlink's target");
    // not owned by the agent (the agent is another uid here)
    let mut b = bed();
    let (uid, gid) = own();
    b.host.agent = Ok(AgentIds {
        uid: uid.wrapping_add(1),
        gid,
    });
    put(&b, &start());
    denied_unparsed(&b);
    // a file named other than <request_id>.json
    let b = bed();
    put_bytes(
        &b,
        "op_01h00000000000000000000001.json",
        &serde_json::to_vec(&start()).unwrap(),
        0o600,
    );
    denied_unparsed(&b);
    // the queue directory not 0770: drained, nothing run
    let b = bed();
    mode(&queue_dir(&b), 0o777);
    put(&b, &start());
    denied_unparsed(&b);
}

#[test]
fn ct_dep_40_a_duplicate_request_id_returns_the_recorded_result_and_acts_zero_times() {
    let b = bed();
    put(&b, &start());
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls.len(), 2);
    let first = std::fs::read(b.dir.join(format!("run/nv-stx/helper/results/{OP}.json"))).unwrap();
    std::fs::remove_file(b.dir.join(format!("run/nv-stx/helper/results/{OP}.json"))).unwrap();
    // delivered again, even for an op that would otherwise be refused
    put(&b, &start());
    let mut again = rec(&b);
    assert_eq!(run(&b, &mut again), Ok(Done::Duplicate));
    assert!(
        again.calls.is_empty(),
        "a duplicate acted: {:?}",
        again.calls
    );
    assert_eq!(
        std::fs::read(b.dir.join(format!("run/nv-stx/helper/results/{OP}.json"))).unwrap(),
        first
    );
    // a refused request is recorded too, and replays its refusal
    let b = bed();
    put(
        &b,
        &request("nv-stx-agent.service", "start", &admitted(), 3),
    );
    denied(&b, "is not nv-stx-provider@cp-023.socket");
    put(
        &b,
        &request("nv-stx-agent.service", "start", &admitted(), 3),
    );
    let mut again = rec(&b);
    assert_eq!(run(&b, &mut again), Ok(Done::Duplicate));
    assert!(again.calls.is_empty());
    assert_eq!(result(&b)["outcome"], "refused");
}

#[test]
fn ct_dep_40_the_drain_consumes_everything_but_json_tmp_before_acting() {
    let b = bed();
    put(&b, &start());
    put_bytes(
        &b,
        "op_01h00000000000000000000009.json.tmp",
        b"{partial",
        0o600,
    );
    put_bytes(&b, "junk", b"x", 0o644);
    std::fs::create_dir(queue_dir(&b).join("emptydir")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", queue_dir(&b).join("link")).unwrap();
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.drained_when_called, [true, true]);
    let left: Vec<String> = std::fs::read_dir(queue_dir(&b))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(left, ["op_01h00000000000000000000009.json.tmp"]);
    // an empty queue but for the .json.tmp is idle
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Idle));
    assert!(r.calls.is_empty());
}

#[test]
fn ct_dep_40_a_failed_systemctl_is_reported_never_executed() {
    let b = bed();
    put(&b, &start());
    let mut r = rec(&b);
    r.status = 1;
    let e = run(&b, &mut r).unwrap_err();
    assert!(e.transient);
    assert_eq!(r.calls, [Call::DaemonReload]);
    assert_eq!(result(&b)["outcome"], "refused");
}

#[test]
fn ct_dep_40_the_host_uid_comes_from_etc_passwd() {
    let b = bed();
    let (uid, _) = own();
    std::fs::write(
        b.dir.join("etc/passwd"),
        format!("{}{}\n", crate::tests::BASE_PASSWD, crate::tests::AGENT_PW),
    )
    .unwrap();
    let mut group = crate::tests::BASE_GROUP.to_owned();
    for g in crate::tests::AGENT_GR {
        group.push_str(g);
        group.push('\n');
    }
    std::fs::write(b.dir.join("etc/group"), group).unwrap();
    for f in ["etc/passwd", "etc/group"] {
        mode(&b.dir.join(f), 0o644);
    }
    let ids = agent_ids(&b.host.root, uid).unwrap();
    assert_eq!((ids.uid, ids.gid), (990, 990));
    // DENY: a group-writable passwd is not trusted
    mode(&b.dir.join("etc/passwd"), 0o664);
    assert!(agent_ids(&b.host.root, uid).is_err());
}
