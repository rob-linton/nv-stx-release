//! CT-DEP-59 (unit half, WP-D1-05 task 5 S1): the debugger verbs in a temporary root laid out as a card, driven
//! through `drain-queue`'s typed request path (a request file in the queue, `drain_queue_ports`, the result file),
//! with fake [`DevState`], [`Procs`], [`Launcher`] and [`Manifests`] ports.
//!
//! Every DENY asserts the refusal detail, a `refused` result and **zero** launcher calls (no systemd-run, no
//! systemctl show, no stop). ALLOW: install, then launch (the exact systemd-run argv), `TracerPid == MainPID` records
//! the own-table entry, then stop removes it; a launch whose `TracerPid` never matches is stopped and refused.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use super::*;
use std::cell::RefCell;
use std::collections::HashMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_config::dev_grant_record::{DebugCapability, DevelopmentGrantRecord};

use crate::journal_read::tests as jr;
use crate::unit_control::{
    Call, Done, EpochSource, JournalEpoch, Systemctl, drain_queue, drain_queue_ports,
};

const ND: &str = "nd_01h00000000000000000000000";
const OP_INSTALL: &str = "op_01h00000000000000000000001";
const OP_LAUNCH: &str = "op_01h00000000000000000000002";
const OP_STOP: &str = "op_01h00000000000000000000003";
const GRANT: &str = "db_01h00000000000000000000000";
const IO: &str = "a1b2";
const TARGET: u32 = 4242;
const TARGET_START: u64 = 777;
const DEBUGGER: u32 = 4321;
const DEBUGGER_START: u64 = 9001;
const TARGET_UID: u32 = 989;
const TARGET_GID: u32 = 988;
const EPOCH: u64 = 3;
const GDBSERVER: &[u8] = b"\x7fELF not really gdbserver";
const RECIPE: &[u8] = b"{\"name\":\"gdbserver\"}";

static SEQ: AtomicU32 = AtomicU32::new(0);

fn build() -> ArtifactDigest {
    ArtifactDigest([0x5e; 32])
}

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

/// This process's uid and the gid its new files get.
fn own() -> (u32, u32) {
    let probe = std::env::temp_dir().join(format!(
        "dbg-own-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(&probe, b"").unwrap();
    let m = std::fs::metadata(&probe).unwrap();
    let _ = std::fs::remove_file(&probe);
    (m.uid(), m.gid())
}

// ---------------------------------------------------------------------------------------------------------------
// The bed
// ---------------------------------------------------------------------------------------------------------------

struct Bed {
    dir: PathBuf,
    host: Host,
    artifact: ArtifactDigest,
    manifest: Vec<u8>,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn file_entry(path: &str, bytes: &[u8], m: &str) -> serde_json::Value {
    serde_json::json!({"path": path, "size": bytes.len(), "sha256": nv_stx_package::digest::hex(&sha256(bytes)),
        "mode": m, "encoding": "identity"})
}

/// A manifest of the listed shape, in JCS bytes.
fn manifest_with(kind: &str, dev_only: bool, gdb: &[u8]) -> Vec<u8> {
    let v = serde_json::json!({"schema": "nv-stx.artifact.v1", "artifact_kind": kind, "name": "gdbserver",
        "development_only": dev_only,
        "files": [file_entry("bin/gdbserver", gdb, "0555"),
                  file_entry("share/debug-tool-recipe.json", RECIPE, "0444")]});
    jcs(&v).unwrap()
}

/// Writes a staged tree for `manifest` (the agent's layout: `packages/staged/<artifact digest text>/`).
fn stage(dir: &Path, artifact: &ArtifactDigest, gdb: &[u8]) {
    let s = dir.join(format!("var/lib/nv-stx/packages/staged/{artifact}"));
    std::fs::create_dir_all(s.join("bin")).unwrap();
    std::fs::create_dir_all(s.join("share")).unwrap();
    std::fs::write(s.join("bin/gdbserver"), gdb).unwrap();
    std::fs::write(s.join("share/debug-tool-recipe.json"), RECIPE).unwrap();
    for f in ["bin/gdbserver", "share/debug-tool-recipe.json"] {
        mode(&s.join(f), 0o640);
    }
}

fn fifo(dir: &Path, name: &str, m: u32) {
    let d = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    rustix::fs::mknodat(&d, name, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
    mode(&dir.join(name), m);
}

fn fifo_dir(b: &Bed) -> PathBuf {
    b.dir.join(format!("run/nv-stx/agent/dev/debug/{IO}"))
}

fn bed() -> Bed {
    let dir = std::env::temp_dir().join(format!(
        "dbg-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for (rel, m) in [
        ("run/nv-stx/helper", 0o755),
        ("run/nv-stx/helper/queue", 0o770),
        ("run/nv-stx/helper/results", 0o770),
        ("var/lib/nv-stx/packages/staged", 0o750),
        ("var/lib/nv-stx/dev", 0o750),
        (&format!("run/nv-stx/agent/dev/debug/{IO}"), 0o700),
    ] {
        std::fs::create_dir_all(dir.join(rel)).unwrap();
        mode(&dir.join(rel), m);
    }
    let manifest = manifest_with("debug-tool", true, GDBSERVER);
    let artifact = ArtifactDigest(sha256(&manifest));
    stage(&dir, &artifact, GDBSERVER);
    let fd = dir.join(format!("run/nv-stx/agent/dev/debug/{IO}"));
    fifo(&fd, "in", 0o600);
    fifo(&fd, "out", 0o600);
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
        artifact,
        manifest,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The fakes
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum LCall {
    Start(Vec<String>),
    MainPid(String),
    Stop(String),
}

struct World {
    mode: (NodeMode, u64),
    grants: Vec<Grant>,
    procs: HashMap<u32, ProcFacts>,
    scope: u8,
    manifests: HashMap<[u8; 32], Vec<u8>>,
    calls: Vec<LCall>,
    /// Whether a started debugger attaches (sets the target's TracerPid to its MainPID).
    attach: bool,
}

type W = Rc<RefCell<World>>;

struct FDev(W);
struct FProcs(W);
struct FLauncher(W);
struct FMan(W);

impl DevState for FDev {
    fn mode(&mut self) -> Result<(NodeMode, DevelopmentEpoch), Refusal> {
        let (m, e) = self.0.borrow().mode;
        Ok((m, DevelopmentEpoch::new(e).unwrap()))
    }

    fn grants(&mut self) -> Result<Vec<Grant>, Refusal> {
        Ok(self.0.borrow().grants.clone())
    }
}

impl Procs for FProcs {
    fn facts(&mut self, pid: u32) -> Result<Option<ProcFacts>, Refusal> {
        Ok(self.0.borrow().procs.get(&pid).cloned())
    }

    fn ptrace_scope(&mut self) -> Result<u8, Refusal> {
        Ok(self.0.borrow().scope)
    }
}

impl Launcher for FLauncher {
    fn start(&mut self, argv: &[String]) -> Result<ChildStatus, Refusal> {
        let mut w = self.0.borrow_mut();
        w.calls.push(LCall::Start(argv.to_vec()));
        if w.attach
            && let Some(t) = w.procs.get_mut(&TARGET)
        {
            t.tracer_pid = DEBUGGER;
        }
        let mut d = target_facts(Path::new("/"));
        d.start_time_ticks = DEBUGGER_START;
        d.cgroup = format!("/nvstx.slice/nvstx-dev.slice/nvstx-debug-{IO}.service");
        w.procs.insert(DEBUGGER, d);
        Ok(ChildStatus::Exited(0))
    }

    fn main_pid(&mut self, unit: &DebugUnit) -> Result<u32, Refusal> {
        let mut w = self.0.borrow_mut();
        w.calls.push(LCall::MainPid(unit.as_str().to_owned()));
        Ok(if w.procs.contains_key(&DEBUGGER) {
            DEBUGGER
        } else {
            0
        })
    }

    fn stop(&mut self, unit: &DebugUnit) -> Result<ChildStatus, Refusal> {
        let mut w = self.0.borrow_mut();
        w.calls.push(LCall::Stop(unit.as_str().to_owned()));
        w.procs.remove(&DEBUGGER);
        if let Some(t) = w.procs.get_mut(&TARGET) {
            t.tracer_pid = 0;
        }
        Ok(ChildStatus::Exited(0))
    }
}

impl Manifests for FMan {
    fn manifest(&mut self, _: &OwnedFd, artifact: &ArtifactDigest) -> Result<Vec<u8>, Refusal> {
        self.0
            .borrow()
            .manifests
            .get(&artifact.0)
            .cloned()
            .ok_or_else(|| Refusal::refused("no manifest in the fake"))
    }
}

fn target_facts(root: &Path) -> ProcFacts {
    ProcFacts {
        start_time_ticks: TARGET_START,
        uids: [TARGET_UID; 4],
        gids: [TARGET_GID; 4],
        cgroup: "/nvstx.slice/nvstx-prov.slice/nv-stx-provider@cp-023.service".to_owned(),
        exe: root
            .join(format!(
                "var/lib/nv-stx/releases/{}/bin/nv-stx-cp-023-admin",
                nv_stx_package::digest::hex(&build().0)
            ))
            .display()
            .to_string(),
        tracer_pid: 0,
    }
}

fn grant() -> Grant {
    Grant {
        grant_id: GRANT.parse().unwrap(),
        epoch: DevelopmentEpoch::new(EPOCH).unwrap(),
        active: true,
        capabilities: vec![1, 2, 3],
        build_digest: build(),
        pid: TARGET,
        start_time_ticks: TARGET_START,
        remaining_ms: 120_500,
    }
}

struct Fakes {
    w: W,
    dev: FDev,
    procs: FProcs,
    launcher: FLauncher,
    man: FMan,
}

impl Fakes {
    fn ports(&mut self) -> Ports<'_> {
        Ports {
            dev: &mut self.dev,
            procs: &mut self.procs,
            launcher: &mut self.launcher,
            manifests: &mut self.man,
            poll: Duration::from_millis(1),
            attach_deadline: Duration::from_millis(40),
        }
    }

    fn calls(&self) -> Vec<LCall> {
        self.w.borrow().calls.clone()
    }
}

/// A development card at epoch 3 with the target running, the grant issued and the manifest known.
fn fakes(b: &Bed) -> Fakes {
    let mut procs = HashMap::new();
    procs.insert(TARGET, target_facts(&b.dir));
    let mut manifests = HashMap::new();
    manifests.insert(b.artifact.0, b.manifest.clone());
    let w = Rc::new(RefCell::new(World {
        mode: (NodeMode::Development, EPOCH),
        grants: vec![grant()],
        procs,
        scope: 1,
        manifests,
        calls: Vec::new(),
        attach: true,
    }));
    Fakes {
        dev: FDev(w.clone()),
        procs: FProcs(w.clone()),
        launcher: FLauncher(w.clone()),
        man: FMan(w.clone()),
        w,
    }
}

/// systemctl is never reached by a debugger verb.
struct NoSystemctl;

impl Systemctl for NoSystemctl {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        panic!("systemctl {call:?} called by a debugger verb")
    }
}

struct Epoch3;

impl EpochSource for Epoch3 {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(EPOCH).unwrap())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Requests and the drain
// ---------------------------------------------------------------------------------------------------------------

fn envelope(id: &str, epoch: u64, action: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND, "journal_seq": 9,
        "expected_development_epoch": epoch, "action": action})
}

fn install_req(b: &Bed) -> serde_json::Value {
    let a = b.artifact.to_string();
    envelope(
        OP_INSTALL,
        EPOCH,
        serde_json::json!({"verb": "install_debug_tool", "artifact": a, "staged_dir": a}),
    )
}

fn launch_req(b: &Bed) -> serde_json::Value {
    envelope(
        OP_LAUNCH,
        EPOCH,
        serde_json::json!({"verb": "launch_debugger", "debug_tool": b.artifact.to_string(),
            "target_pid": TARGET, "target_build": build().to_string(), "grant_id": GRANT, "io": IO}),
    )
}

fn stop_req(pids: &[u32]) -> serde_json::Value {
    envelope(
        OP_STOP,
        EPOCH,
        serde_json::json!({"verb": "stop_debugger", "pids": pids}),
    )
}

/// Writes a request into the queue as the agent would (0600, `<request_id>.json`).
fn put(b: &Bed, v: &serde_json::Value) {
    let id = v["request_id"].as_str().unwrap();
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(v).unwrap()).unwrap();
    mode(&p, 0o600);
}

fn drain(b: &Bed, f: &mut Fakes) -> Result<Done, Refusal> {
    drain_queue_ports(&b.host, &mut NoSystemctl, &mut Epoch3, &mut f.ports())
}

fn result(b: &Bed, id: &str) -> serde_json::Value {
    let p = b.dir.join(format!("run/nv-stx/helper/results/{id}.json"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

fn tools(b: &Bed) -> PathBuf {
    b.dir.join("var/lib/nv-stx/dev-tools")
}

fn tool_dir(b: &Bed) -> PathBuf {
    tools(b).join(nv_stx_package::digest::hex(&b.artifact.0))
}

fn table_path(b: &Bed) -> PathBuf {
    b.dir.join("run/nv-stx/helper").join(OWN_TABLE)
}

fn table_text(b: &Bed) -> String {
    std::fs::read_to_string(table_path(b)).unwrap_or_default()
}

/// Drains `v` and asserts a refusal naming `cause`, a `refused` result, and zero launcher calls.
fn denied(b: &Bed, f: &mut Fakes, v: &serde_json::Value, cause: &str) -> Refusal {
    let before = f.calls();
    put(b, v);
    let e = drain(b, f).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{:?} does not name {cause:?}",
        e.detail
    );
    let res = result(b, v["request_id"].as_str().unwrap());
    assert_eq!(res["outcome"], "refused");
    assert_eq!(res["code"], "DEP_HELPER_REFUSED");
    assert!(res["detail"].as_str().unwrap().contains(cause));
    assert_eq!(f.calls(), before, "the launcher was called");
    e
}

/// Installs the bed's tool through the queue.
fn installed(b: &Bed, f: &mut Fakes) {
    put(b, &install_req(b));
    assert_eq!(drain(b, f), Ok(Done::Executed));
    assert_eq!(result(b, OP_INSTALL)["outcome"], "executed");
}

/// Drains `v` as a fresh request id each time (so the done ring does not replay an earlier result).
fn with_id(mut v: serde_json::Value, n: u32) -> serde_json::Value {
    v["request_id"] = serde_json::json!(format!("op_01h0000000000000000000{n:04}"));
    v
}

/// A launch refused naming `cause`; `n` labels the case, and the request ID is fresh on every call (a repeated ID
/// would replay the done ring's recorded result).
fn deny_launch(b: &Bed, f: &mut Fakes, n: u32, cause: &str) -> Refusal {
    let fresh = n * 1000 + SEQ.fetch_add(1, Ordering::SeqCst) % 1000;
    let e = denied(b, f, &with_id(launch_req(b), fresh), cause);
    assert!(f.calls().is_empty(), "spawned: {:?}", f.calls());
    assert_eq!(table_text(b), "", "the own table changed");
    e
}

fn expected_argv(b: &Bed) -> Vec<String> {
    let hexd = nv_stx_package::digest::hex(&b.artifact.0);
    let fifo = fifo_dir(b);
    let mut v: Vec<String> = [
        "/usr/bin/systemd-run",
        "--unit=nvstx-debug-a1b2.service",
        "--slice=nvstx-dev.slice",
        "--collect",
        "--quiet",
        "--property=User=989",
        "--property=Group=988",
        "--property=AmbientCapabilities=CAP_SYS_PTRACE",
        "--property=CapabilityBoundingSet=CAP_SYS_PTRACE",
        "--property=NoNewPrivileges=yes",
        "--property=PrivateNetwork=yes",
        "--property=RestrictAddressFamilies=AF_UNIX",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=yes",
        "--property=PrivateTmp=yes",
        "--property=RestrictNamespaces=yes",
        "--property=LockPersonality=yes",
        "--property=RuntimeMaxSec=121",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    v.push(format!(
        "--property=StandardInput=file:{}/in",
        fifo.display()
    ));
    v.push(format!(
        "--property=StandardOutput=file:{}/out",
        fifo.display()
    ));
    v.push("--property=StandardError=journal".to_owned());
    v.push("--".to_owned());
    v.push(format!(
        "{}/var/lib/nv-stx/dev-tools/{hexd}/bin/gdbserver",
        b.dir.display()
    ));
    for a in ["--once", "-", "--attach", "4242"] {
        v.push(a.to_owned());
    }
    v
}

// ---------------------------------------------------------------------------------------------------------------
// ALLOW
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_59_allow_install_then_launch_then_stop_through_the_queue() {
    let b = bed();
    let mut f = fakes(&b);
    // install
    put(&b, &install_req(&b));
    assert_eq!(drain(&b, &mut f), Ok(Done::Executed));
    let res = result(&b, OP_INSTALL);
    assert_eq!(res["outcome"], "executed");
    assert!(
        res["detail"]
            .as_str()
            .unwrap()
            .contains("installed (2 files)")
    );
    let t = tool_dir(&b);
    let perm = |p: &Path| std::fs::symlink_metadata(p).unwrap().mode() & 0o7777;
    assert_eq!(std::fs::read(t.join("bin/gdbserver")).unwrap(), GDBSERVER);
    assert_eq!(perm(&t.join("bin/gdbserver")), 0o755);
    assert_eq!(perm(&t.join("share/debug-tool-recipe.json")), 0o444);
    for d in [t.clone(), t.join("bin"), t.join("share"), tools(&b)] {
        assert_eq!(perm(&d), 0o755, "{}", d.display());
    }
    assert_eq!(perm(&t.join(RECORD_NAME)), 0o444);
    let rec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(t.join(RECORD_NAME)).unwrap()).unwrap();
    assert_eq!(rec["artifact"], b.artifact.to_string());
    assert_eq!(rec["artifact_kind"], "debug-tool");
    assert_eq!(rec["development_only"], true);
    assert_eq!(
        rec["files"][0],
        serde_json::json!({"path": "bin/gdbserver",
            "sha256": nv_stx_package::digest::hex(&sha256(GDBSERVER))})
    );
    // no temporary tree left
    let names: Vec<String> = std::fs::read_dir(tools(&b))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, [nv_stx_package::digest::hex(&b.artifact.0)]);
    assert!(f.calls().is_empty());

    // launch
    put(&b, &launch_req(&b));
    assert_eq!(drain(&b, &mut f), Ok(Done::Executed));
    let res = result(&b, OP_LAUNCH);
    assert_eq!(res["outcome"], "executed", "{res}");
    assert!(
        res["detail"]
            .as_str()
            .unwrap()
            .contains("debugger pid 4321 traces pid 4242")
    );
    let calls = f.calls();
    assert_eq!(calls[0], LCall::Start(expected_argv(&b)));
    assert!(
        calls[1..]
            .iter()
            .all(|c| *c == LCall::MainPid("nvstx-debug-a1b2.service".to_owned()))
    );
    assert!(calls.len() >= 2);
    assert_eq!(table_text(&b), format!("4321 9001 4242 777 {IO} {GRANT}\n"));
    assert_eq!(
        std::fs::metadata(table_path(&b)).unwrap().mode() & 0o7777,
        0o600
    );

    // stop
    let n = calls.len();
    put(&b, &stop_req(&[DEBUGGER]));
    assert_eq!(drain(&b, &mut f), Ok(Done::Executed));
    assert_eq!(result(&b, OP_STOP)["outcome"], "executed");
    assert_eq!(
        f.calls()[n..],
        [LCall::Stop("nvstx-debug-a1b2.service".to_owned())]
    );
    assert_eq!(table_text(&b), "");

    // a re-delivered launch returns its recorded result and spawns nothing
    let n = f.calls().len();
    put(&b, &launch_req(&b));
    assert_eq!(drain(&b, &mut f), Ok(Done::Duplicate));
    assert_eq!(f.calls().len(), n);
    assert_eq!(result(&b, OP_LAUNCH)["outcome"], "executed");
}

#[test]
fn ct_dep_59_a_launch_whose_tracer_never_matches_is_stopped_and_refused() {
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    f.w.borrow_mut().attach = false;
    put(&b, &launch_req(&b));
    let e = drain(&b, &mut f).unwrap_err();
    assert!(
        e.detail.contains("did not become the debugger's MainPID"),
        "{}",
        e.detail
    );
    assert!(!e.transient);
    let calls = f.calls();
    assert_eq!(calls[0], LCall::Start(expected_argv(&b)));
    assert_eq!(
        calls.last(),
        Some(&LCall::Stop("nvstx-debug-a1b2.service".to_owned()))
    );
    assert_eq!(result(&b, OP_LAUNCH)["outcome"], "refused");
    assert_eq!(table_text(&b), "");
}

#[test]
fn ct_dep_59_install_is_idempotent_for_the_same_artifact() {
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    put(&b, &with_id(install_req(&b), 7));
    assert_eq!(drain(&b, &mut f), Ok(Done::Executed));
    assert!(
        result(&b, "op_01h00000000000000000000007")["detail"]
            .as_str()
            .unwrap()
            .contains("already installed")
    );
}

// ---------------------------------------------------------------------------------------------------------------
// The production ports, through the queue
// ---------------------------------------------------------------------------------------------------------------

/// Drains `v` with the production development facts (the host journal beneath the bed's root) and the other ports
/// fake.
fn drain_journal(b: &Bed, f: &mut Fakes, v: &serde_json::Value) -> Result<Done, Refusal> {
    put(b, v);
    let mut journal = JournalDevState(&b.host);
    let mut ports = Ports {
        dev: &mut journal,
        procs: &mut f.procs,
        launcher: &mut f.launcher,
        manifests: &mut f.man,
        poll: Duration::from_millis(1),
        attach_deadline: Duration::from_millis(40),
    };
    drain_queue_ports(&b.host, &mut NoSystemctl, &mut Epoch3, &mut ports)
}

#[test]
fn ct_dep_59_production_dev_state_refuses_every_debugger_verb_with_zero_spawns() {
    // no host journal: every verb refuses, nothing is spawned or installed
    let b = bed();
    let mut f = fakes(&b);
    for (i, v) in [install_req(&b), launch_req(&b), stop_req(&[DEBUGGER])]
        .into_iter()
        .enumerate()
    {
        let v = with_id(v, 20 + u32::try_from(i).unwrap());
        let e = drain_journal(&b, &mut f, &v).unwrap_err();
        assert!(
            e.detail.contains("host journal does not exist"),
            "{}",
            e.detail
        );
        assert_eq!(
            result(&b, v["request_id"].as_str().unwrap())["outcome"],
            "refused"
        );
    }
    assert!(f.calls().is_empty());
    assert!(!tools(&b).exists());
    // a journal in production: refused by the mode, still nothing spawned
    let b = bed();
    let mut f = fakes(&b);
    crate::journal_read::tests::write_journal(&b.dir, &[]);
    let e = drain_journal(&b, &mut f, &install_req(&b)).unwrap_err();
    assert!(e.detail.contains("node mode is production"), "{}", e.detail);
    assert!(f.calls().is_empty());
    assert!(!tools(&b).exists());
    // the production entry point itself (every port the real one) refuses too
    put(&b, &with_id(launch_req(&b), 29));
    let e = drain_queue(&b.host, &mut NoSystemctl, &mut JournalEpoch(&b.host)).unwrap_err();
    assert!(e.detail.contains("node mode is production"), "{}", e.detail);
    // and the production manifest source refuses while the agent has staged no manifest beside the tree
    let mut m = StagedManifests;
    assert!(
        m.manifest(&b.host.root, &b.artifact)
            .unwrap_err()
            .detail
            .contains("is not staged beside its tree")
    );
}

/// The production mode port over a journal in development at the request's epoch: `InstallDebugTool` passes (the mode
/// is read from the journal, the rest of its checks as before), `StopDebugger` reaches its own-table check, and
/// `LaunchDebugger` with no `0x0051` record stops at the grant (and, without the kernel's boot_id, at reading it), with
/// nothing spawned. A stale epoch still refuses.
#[test]
fn ct_dep_59_the_journal_mode_admits_install_and_stop_and_launch_stops_at_the_grants() {
    let b = bed();
    let mut f = fakes(&b);
    crate::journal_read::tests::write_journal(&b.dir, &[(NodeMode::Development, EPOCH)]);
    assert_eq!(
        drain_journal(&b, &mut f, &install_req(&b)),
        Ok(Done::Executed)
    );
    assert_eq!(result(&b, OP_INSTALL)["outcome"], "executed");
    assert_eq!(
        std::fs::read(tool_dir(&b).join("bin/gdbserver")).unwrap(),
        GDBSERVER
    );
    // DENY: the boot_id cannot be read beneath the root, so no grant is judged
    let e = drain_journal(&b, &mut f, &with_id(launch_req(&b), 31)).unwrap_err();
    assert!(e.detail.contains("boot_id"), "{}", e.detail);
    // DENY: the kernel facts readable, no grant written
    crate::journal_read::tests::write_kernel(&b.dir, jr::BOOT_TEXT, "1000.00 1.00\n");
    let e = drain_journal(&b, &mut f, &launch_req(&b)).unwrap_err();
    assert!(e.detail.contains("does not exist"), "{}", e.detail);
    let e = drain_journal(&b, &mut f, &stop_req(&[77])).unwrap_err();
    assert!(
        e.detail.contains("is not a debugger this helper launched"),
        "{}",
        e.detail
    );
    assert!(f.calls().is_empty(), "{:?}", f.calls());
    // the journal one epoch ahead of the request: refused by the epoch
    let b = bed();
    let mut f = fakes(&b);
    crate::journal_read::tests::write_journal(&b.dir, &[(NodeMode::Development, EPOCH + 1)]);
    let e = drain_journal(&b, &mut f, &install_req(&b)).unwrap_err();
    assert!(
        e.detail.contains("is not the persisted epoch 4"),
        "{}",
        e.detail
    );
    nothing_installed(&b);
}

// ---------------------------------------------------------------------------------------------------------------
// LaunchDebugger over the production grants: a real host journal written with the 0x0051 codec
// ---------------------------------------------------------------------------------------------------------------

/// CLOCK_BOOTTIME of the beds' `proc/uptime`: 1000.00 s.
const NOW_MS: u64 = 1_000_000;
const NOW_UPTIME: &str = "1000.00 5.00\n";

/// The matching grant as the agent writes it: epoch 3, this target (pid 4242, start 777, build `0x5e…`), Attach,
/// issued at 880_000 for 240_500 ms, so 120_500 ms remain at [`NOW_MS`] (the fake ALLOW's `remaining_ms`).
fn journal_grant() -> DevelopmentGrantRecord {
    let mut g = jr::grant_record(EPOCH, 880_000, 240_500);
    g.grant_id = GRANT.parse().unwrap();
    g.build_digest = build();
    g.pid = TARGET;
    g.start_time_ticks = TARGET_START;
    g
}

/// A request at `epoch` instead of [`EPOCH`].
fn at_epoch(mut v: serde_json::Value, epoch: u64) -> serde_json::Value {
    v["expected_development_epoch"] = serde_json::json!(epoch);
    v
}

/// A bed whose host journal is in development at `epoch` with `grants`, the kernel at `boot`/`uptime`, the debug tool
/// installed through the production port; the other ports fake (procs, launcher, manifests).
fn journal_bed(
    epoch: u64,
    grants: &[DevelopmentGrantRecord],
    boot: &str,
    uptime: &str,
) -> (Bed, Fakes) {
    let b = bed();
    let mut f = fakes(&b);
    // the fake's grants are never read here: the production DevState reads the journal
    f.w.borrow_mut().grants.clear();
    jr::write_journal_with_grants(&b.dir, &[(NodeMode::Development, epoch)], grants);
    jr::write_kernel(&b.dir, boot, uptime);
    assert_eq!(
        drain_journal(&b, &mut f, &at_epoch(install_req(&b), epoch)),
        Ok(Done::Executed)
    );
    assert!(f.calls().is_empty());
    (b, f)
}

/// The launch over the production grants refuses naming `cause`, with zero launcher calls and no own-table entry.
fn journal_denied(
    epoch: u64,
    grants: &[DevelopmentGrantRecord],
    boot: &str,
    uptime: &str,
    cause: &str,
) {
    let (b, mut f) = journal_bed(epoch, grants, boot, uptime);
    let v = at_epoch(launch_req(&b), epoch);
    let e = drain_journal(&b, &mut f, &v).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{:?} does not name {cause:?}",
        e.detail
    );
    assert_eq!(result(&b, OP_LAUNCH)["outcome"], "refused");
    assert!(f.calls().is_empty(), "spawned: {:?}", f.calls());
    assert_eq!(table_text(&b), "", "the own table changed");
}

/// DENY (XO's list): with the production `JournalDevState` over a real journal, each grant that does not match refuses
/// `LaunchDebugger` through the queue with zero launcher calls: no grant, the wrong build, the wrong pid, the wrong
/// start time, a stale epoch (a grant of epoch 3 while the journal is at 4), an expired grant, another boot_id, and a
/// grant without Attach.
#[test]
fn ct_dep_59_journal_grants_refuse_every_mismatch_with_zero_launches() {
    let boot = jr::BOOT_TEXT;
    journal_denied(EPOCH, &[], boot, NOW_UPTIME, "does not exist");
    let edit = |f: &dyn Fn(&mut DevelopmentGrantRecord)| {
        let mut g = journal_grant();
        f(&mut g);
        vec![g]
    };
    journal_denied(
        EPOCH,
        &edit(&|g| g.build_digest = ArtifactDigest([0xab; 32])),
        boot,
        NOW_UPTIME,
        "names another build",
    );
    journal_denied(
        EPOCH,
        &edit(&|g| g.pid = TARGET + 1),
        boot,
        NOW_UPTIME,
        "names another pid",
    );
    journal_denied(
        EPOCH,
        &edit(&|g| g.start_time_ticks = TARGET_START + 1),
        boot,
        NOW_UPTIME,
        "names another start time",
    );
    journal_denied(
        EPOCH + 1,
        &[journal_grant()],
        boot,
        NOW_UPTIME,
        "is of epoch 3, not the persisted epoch 4",
    );
    // expired: 880_000 + 240_500 = 1_120_500, and the clock reads 1_120.50 s
    journal_denied(
        EPOCH,
        &[journal_grant()],
        boot,
        "1120.50 5.00\n",
        "is not active",
    );
    journal_denied(
        EPOCH,
        &[journal_grant()],
        "b0b0b0b0-b0b0-b0b0-b0b0-b0b0b0b0b0b1\n",
        NOW_UPTIME,
        "is not active",
    );
    journal_denied(
        EPOCH,
        &edit(&|g| g.capabilities = vec![DebugCapability::Breakpoints, DebugCapability::Step]),
        boot,
        NOW_UPTIME,
        "does not carry Attach",
    );
}

/// ALLOW: the matching grant in the journal admits the launch, which reaches the launcher with exactly the systemd-run
/// argv the fake ALLOW asserts (`RuntimeMaxSec=121` from the 120_500 ms the journal grant has left at the bed's clock),
/// and the own table records it.
#[test]
fn ct_dep_59_a_journal_grant_allows_the_launch_with_the_exact_argv() {
    let (b, mut f) = journal_bed(EPOCH, &[journal_grant()], jr::BOOT_TEXT, NOW_UPTIME);
    assert_eq!(NOW_MS, 1_000_000);
    assert_eq!(
        drain_journal(&b, &mut f, &launch_req(&b)),
        Ok(Done::Executed)
    );
    let res = result(&b, OP_LAUNCH);
    assert_eq!(res["outcome"], "executed", "{res}");
    let calls = f.calls();
    assert_eq!(calls[0], LCall::Start(expected_argv(&b)));
    assert!(calls.len() >= 2);
    assert_eq!(table_text(&b), format!("4321 9001 4242 777 {IO} {GRANT}\n"));
}

// ---------------------------------------------------------------------------------------------------------------
// InstallDebugTool DENY
// ---------------------------------------------------------------------------------------------------------------

fn nothing_installed(b: &Bed) {
    if tools(b).exists() {
        assert_eq!(
            std::fs::read_dir(tools(b)).unwrap().count(),
            0,
            "something was copied"
        );
    }
}

/// Re-stages the bed under a manifest of another shape, so the request names a consistent artifact.
fn restage(b: &mut Bed, f: &mut Fakes, manifest: Vec<u8>) {
    b.artifact = ArtifactDigest(sha256(&manifest));
    b.manifest = manifest.clone();
    stage(&b.dir, &b.artifact, GDBSERVER);
    f.w.borrow_mut().manifests.insert(b.artifact.0, manifest);
}

#[test]
fn ct_dep_59_install_refuses_another_kind_or_not_development_only() {
    let mut b = bed();
    let mut f = fakes(&b);
    restage(&mut b, &mut f, manifest_with("plugin", true, GDBSERVER));
    denied(
        &b,
        &mut f,
        &with_id(install_req(&b), 1),
        "artifact_kind \"plugin\" is not debug-tool",
    );
    nothing_installed(&b);
    restage(
        &mut b,
        &mut f,
        manifest_with("debug-tool", false, GDBSERVER),
    );
    denied(
        &b,
        &mut f,
        &with_id(install_req(&b), 2),
        "development_only is not true",
    );
    nothing_installed(&b);
}

#[test]
fn ct_dep_59_install_refuses_a_hash_mismatch_and_copies_nothing() {
    let b = bed();
    let mut f = fakes(&b);
    let staged = b
        .dir
        .join(format!("var/lib/nv-stx/packages/staged/{}", b.artifact));
    // same size, other bytes
    let mut other = GDBSERVER.to_vec();
    other[1] ^= 1;
    std::fs::write(staged.join("bin/gdbserver"), &other).unwrap();
    denied(
        &b,
        &mut f,
        &install_req(&b),
        "does not match the manifest's sha256",
    );
    nothing_installed(&b);
    // a manifest that is not the artifact's
    let b = bed();
    let mut f = fakes(&b);
    f.w.borrow_mut()
        .manifests
        .insert(b.artifact.0, manifest_with("debug-tool", true, b"other"));
    denied(
        &b,
        &mut f,
        &install_req(&b),
        "the manifest is not the artifact's",
    );
    nothing_installed(&b);
    // a staged_dir that is not the artifact's
    let b = bed();
    let mut f = fakes(&b);
    let mut v = install_req(&b);
    v["action"]["staged_dir"] = serde_json::json!(build().to_string());
    denied(
        &b,
        &mut f,
        &v,
        "staged_dir is not the artifact's own staged tree",
    );
    nothing_installed(&b);
    // a staged file that is a symlink
    let b = bed();
    let mut f = fakes(&b);
    let staged = b
        .dir
        .join(format!("var/lib/nv-stx/packages/staged/{}", b.artifact));
    std::fs::write(b.dir.join("elsewhere"), GDBSERVER).unwrap();
    std::fs::remove_file(staged.join("bin/gdbserver")).unwrap();
    std::os::unix::fs::symlink(b.dir.join("elsewhere"), staged.join("bin/gdbserver")).unwrap();
    denied(&b, &mut f, &install_req(&b), "is a symlink");
    nothing_installed(&b);
}

#[test]
fn ct_dep_59_install_refuses_production_mode_or_a_stale_epoch() {
    let b = bed();
    let mut f = fakes(&b);
    f.w.borrow_mut().mode = (NodeMode::Production, EPOCH);
    denied(&b, &mut f, &install_req(&b), "node mode is production");
    nothing_installed(&b);
    let b = bed();
    let mut f = fakes(&b);
    let mut v = install_req(&b);
    v["expected_development_epoch"] = serde_json::json!(2);
    denied(&b, &mut f, &v, "is not the persisted epoch 3");
    nothing_installed(&b);
}

// ---------------------------------------------------------------------------------------------------------------
// LaunchDebugger DENY: one per condition, zero launcher calls
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_59_launch_refuses_production_mode_a_stale_epoch_and_ptrace_scope_3() {
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    f.w.borrow_mut().mode = (NodeMode::Production, EPOCH);
    deny_launch(&b, &mut f, 1, "node mode is production");
    f.w.borrow_mut().mode = (NodeMode::Disabling, EPOCH);
    deny_launch(&b, &mut f, 2, "node mode is disabling");
    f.w.borrow_mut().mode = (NodeMode::Development, EPOCH + 1);
    deny_launch(&b, &mut f, 3, "is not the persisted epoch 4");
    f.w.borrow_mut().mode = (NodeMode::Development, EPOCH);
    f.w.borrow_mut().scope = 3;
    let e = deny_launch(&b, &mut f, 4, PTRACE_SCOPE_3);
    assert!(!e.transient, "ptrace_scope 3 is refused, never transient");
    assert_eq!(e.exit(), crate::EX_CONFIG);
    // PRESERVE: scopes 0-2 pass this check (scope 2 is admin-only, which CAP_SYS_PTRACE satisfies)
    for s in [0, 2] {
        f.w.borrow_mut().scope = s;
        f.w.borrow_mut().grants.clear();
        deny_launch(&b, &mut f, 5 + u32::from(s), "does not exist");
    }
}

#[test]
fn ct_dep_59_launch_refuses_a_missing_writable_or_altered_tool() {
    // not installed
    let b = bed();
    let mut f = fakes(&b);
    deny_launch(&b, &mut f, 1, "is not installed");
    // agent-writable gdbserver, bin/ or tree
    for rel in ["bin/gdbserver", "bin", ""] {
        let b = bed();
        let mut f = fakes(&b);
        installed(&b, &mut f);
        let p = tool_dir(&b).join(rel);
        let m = std::fs::metadata(&p).unwrap().mode() & 0o7777;
        mode(&p, m | 0o020);
        deny_launch(&b, &mut f, 2, "group- or other-writable");
    }
    // sha mismatch: same size, other bytes
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    let g = tool_dir(&b).join("bin/gdbserver");
    mode(&g, 0o755);
    let mut other = GDBSERVER.to_vec();
    other[2] ^= 1;
    std::fs::write(&g, &other).unwrap();
    mode(&g, 0o555);
    deny_launch(&b, &mut f, 3, "does not match the install record's sha256");
    // not executable
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    mode(&tool_dir(&b).join("bin/gdbserver"), 0o444);
    deny_launch(&b, &mut f, 4, "is not executable");
    // a symlinked gdbserver
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    let bin = tool_dir(&b).join("bin");
    mode(&bin, 0o755);
    std::fs::remove_file(bin.join("gdbserver")).unwrap();
    std::os::unix::fs::symlink(b.dir.join("x"), bin.join("gdbserver")).unwrap();
    deny_launch(&b, &mut f, 5, "gdbserver is a symlink");
    // the install record not development_only, or of another artifact
    for (k, v) in [
        ("development_only", serde_json::json!(false)),
        ("artifact_kind", serde_json::json!("plugin")),
        ("artifact", serde_json::json!(build().to_string())),
    ] {
        let b = bed();
        let mut f = fakes(&b);
        installed(&b, &mut f);
        let r = tool_dir(&b).join(RECORD_NAME);
        let mut rec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&r).unwrap()).unwrap();
        rec[k] = v;
        mode(&tool_dir(&b), 0o755);
        std::fs::remove_file(&r).unwrap();
        std::fs::write(&r, rec.to_string()).unwrap();
        mode(&r, 0o444);
        deny_launch(&b, &mut f, 6, "install record is not");
    }
}

#[test]
fn ct_dep_59_a_tool_not_owned_by_root_is_refused() {
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    // the same tree judged with root as another uid: every component is then not root's
    let other = Host {
        root: rustix::fs::open(
            b.dir.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap(),
        root_path: b.dir.clone(),
        root_uid: b.host.root_uid.wrapping_add(1),
        agent: b.host.agent.clone(),
    };
    let e = installed_tool(&other, &b.artifact).unwrap_err();
    assert!(e.detail.contains("not root"), "{}", e.detail);
    // the rule itself, on a non-root gdbserver
    let m = Meta {
        uid: 990,
        gid: 990,
        perm: 0o555,
        kind: Kind::Regular,
        size: 1,
    };
    assert!(
        root_only(&m, 0, "gdbserver")
            .unwrap_err()
            .detail
            .contains("owned by uid 990, not root")
    );
    // PRESERVE
    assert!(installed_tool(&b.host, &b.artifact).is_ok());
}

#[test]
fn ct_dep_59_launch_refuses_a_root_core_or_foreign_target() {
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    let set = |f: &mut Fakes, edit: &dyn Fn(&mut ProcFacts)| {
        let mut t = target_facts(&b.dir);
        edit(&mut t);
        f.w.borrow_mut().procs.insert(TARGET, t);
    };
    // not running
    f.w.borrow_mut().procs.remove(&TARGET);
    deny_launch(&b, &mut f, 1, "is not running");
    // uid 0 in any of the four
    for i in 0..4 {
        set(&mut f, &|t| t.uids[i] = 0);
        deny_launch(&b, &mut f, 2, "runs as uid 0");
    }
    for i in 0..4 {
        set(&mut f, &|t| t.gids[i] = 0);
        deny_launch(&b, &mut f, 2, "runs as gid 0");
    }
    // nvstx-core.slice
    for cg in [
        "/nvstx.slice/nvstx-core.slice/nv-stx-agent.service",
        "/nvstx.slice/nvstx-core.slice/nv-stx-helper.service",
        "/nvstx.slice/nvstx-core.slice",
    ] {
        set(&mut f, &|t| t.cgroup = cg.to_owned());
        deny_launch(&b, &mut f, 3, "nvstx-core.slice");
    }
    // outside the two allowed cgroups
    for cg in [
        "/system.slice/sshd.service",
        "/nvstx.slice/nvstx-data.slice/nv-stx-storage.service",
        "/nvstx.slice/nvstx-prov.slice/nv-stx-provider@cp-023.service/child",
        "/nvstx.slice/nvstx-prov.slice/nv-stx-provider@.service",
        "/nvstx.slice/nvstx-prov.slice/nv-stx-provider@CP-023.service",
        "/nvstx.slice/nvstx-data.slice/nvstx-data-workers.slice/nvstx-worker@01.service",
        "/nvstx.slice/nvstx-data.slice/nvstx-data-workers.slice/nvstx-worker@x.service",
        "/nvstx.slice/nvstx-kms.slice/nv-stx-kms.service",
        "",
    ] {
        set(&mut f, &|t| t.cgroup = cg.to_owned());
        deny_launch(
            &b,
            &mut f,
            4,
            "neither an nv-stx-provider@ nor an nvstx-worker@",
        );
    }
    // exe outside releases/<target_build>/
    let rel = b.dir.join("var/lib/nv-stx/releases");
    let hexb = nv_stx_package::digest::hex(&build().0);
    for exe in [
        "/usr/bin/sleep".to_owned(),
        format!("{}/{}/bin/x", rel.display(), "ab".repeat(32)),
        format!("{}/{hexb}/../{}/bin/x", rel.display(), "ab".repeat(32)),
        format!("{}/{hexb}/", rel.display()),
        format!("{}/{hexb}/bin/x (deleted)", rel.display()),
        format!("{}/sha256:{hexb}/bin/x", rel.display()),
        String::new(),
    ] {
        set(&mut f, &|t| t.exe = exe.clone());
        deny_launch(&b, &mut f, 5, "is not inside releases/");
    }
    // PRESERVE: a plugin worker passes the cgroup rule
    assert!(
        target_cgroup(
            "/nvstx.slice/nvstx-data.slice/nvstx-data-workers.slice/nvstx-worker@61000.service"
        )
        .is_ok()
    );
    assert!(
        target_cgroup("/nvstx.slice/nvstx-prov.slice/nv-stx-provider@nvi-01-dms.service").is_ok()
    );
}

#[test]
fn ct_dep_59_launch_refuses_every_grant_mismatch() {
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    let with = |f: &mut Fakes, edit: &dyn Fn(&mut Grant)| {
        let mut g = grant();
        edit(&mut g);
        f.w.borrow_mut().grants = vec![g];
    };
    f.w.borrow_mut().grants.clear();
    deny_launch(&b, &mut f, 1, "does not exist");
    with(&mut f, &|g| {
        g.grant_id = "db_01h00000000000000000000009".parse().unwrap()
    });
    deny_launch(&b, &mut f, 2, "does not exist");
    with(&mut f, &|g| g.active = false);
    deny_launch(&b, &mut f, 3, "is not active (revoked or expired)");
    with(&mut f, &|g| g.remaining_ms = 0);
    deny_launch(&b, &mut f, 4, "is not active");
    with(&mut f, &|g| g.epoch = DevelopmentEpoch::new(2).unwrap());
    deny_launch(&b, &mut f, 5, "is of epoch 2, not the persisted epoch 3");
    with(&mut f, &|g| g.capabilities = vec![2, 3, 4]);
    deny_launch(&b, &mut f, 6, "does not carry Attach");
    with(&mut f, &|g| g.build_digest = ArtifactDigest([0xab; 32]));
    deny_launch(&b, &mut f, 7, "names another build");
    with(&mut f, &|g| g.pid = TARGET + 1);
    deny_launch(&b, &mut f, 8, "names another pid");
    with(&mut f, &|g| g.start_time_ticks = TARGET_START + 1);
    deny_launch(&b, &mut f, 9, "names another start time");
}

#[test]
fn ct_dep_59_launch_refuses_a_traced_target_a_second_debugger_and_a_fifth_launch() {
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    // already traced by someone else
    f.w.borrow_mut().procs.get_mut(&TARGET).unwrap().tracer_pid = 55;
    deny_launch(&b, &mut f, 1, "is already traced by pid 55");
    f.w.borrow_mut().procs.get_mut(&TARGET).unwrap().tracer_pid = 0;
    // own table: running debuggers (pid, start time alive in the fake)
    let helper = fsview::open_dir(&b.host.root, HELPER_REL).unwrap();
    let entry = |n: u32, target: u32, io: &str| Entry {
        debugger_pid: 5000 + n,
        debugger_start: 100 + u64::from(n),
        target_pid: target,
        target_start: 1,
        io: io.parse().unwrap(),
        grant_id: GRANT.parse().unwrap(),
    };
    let alive = |f: &mut Fakes, es: &[Entry]| {
        for e in es {
            let mut d = target_facts(&b.dir);
            d.start_time_ticks = e.debugger_start;
            f.w.borrow_mut().procs.insert(e.debugger_pid, d);
        }
    };
    let check = |f: &mut Fakes, es: &[Entry], n: u32, cause: &str| {
        write_table(&helper, es).unwrap();
        alive(f, es);
        let before = table_text(&b);
        denied(&b, f, &with_id(launch_req(&b), n), cause);
        assert!(f.calls().is_empty());
        assert_eq!(table_text(&b), before);
    };
    check(
        &mut f,
        &[entry(1, TARGET, "zz")],
        2,
        "already has a debugger this helper launched",
    );
    check(&mut f, &[entry(1, 7, IO)], 3, "io a1b2 is already in use");
    let four: Vec<Entry> = (1..=4)
        .map(|n| entry(n, 10 + n, &format!("x{n}")))
        .collect();
    check(&mut f, &four, 4, "4 debuggers already run on this card");
    // PRESERVE: entries whose debugger has exited hold no slot (the table is pruned at the next launch)
    for e in &four {
        f.w.borrow_mut().procs.remove(&e.debugger_pid);
    }
    put(&b, &with_id(launch_req(&b), 5));
    assert_eq!(drain(&b, &mut f), Ok(Done::Executed));
    assert_eq!(table_text(&b), format!("4321 9001 4242 777 {IO} {GRANT}\n"));
}

#[test]
fn ct_dep_59_launch_refuses_a_missing_foreign_or_symlinked_fifo() {
    let setup = || {
        let b = bed();
        let mut f = fakes(&b);
        installed(&b, &mut f);
        (b, f)
    };
    // missing end
    let (b, mut f) = setup();
    std::fs::remove_file(fifo_dir(&b).join("out")).unwrap();
    deny_launch(&b, &mut f, 1, "FIFO out is missing");
    // missing directory
    let (b, mut f) = setup();
    std::fs::remove_dir_all(fifo_dir(&b)).unwrap();
    deny_launch(&b, &mut f, 2, "FIFO pair directory of io a1b2 is missing");
    // a symlinked end
    let (b, mut f) = setup();
    std::fs::remove_file(fifo_dir(&b).join("in")).unwrap();
    fifo(&b.dir, "realfifo", 0o600);
    std::os::unix::fs::symlink(b.dir.join("realfifo"), fifo_dir(&b).join("in")).unwrap();
    deny_launch(&b, &mut f, 3, "FIFO in is a symlink");
    // a symlinked directory
    let (b, mut f) = setup();
    let real = b.dir.join("run/nv-stx/agent/dev/debug/real");
    std::fs::rename(fifo_dir(&b), &real).unwrap();
    std::os::unix::fs::symlink(&real, fifo_dir(&b)).unwrap();
    deny_launch(&b, &mut f, 4, "is not a directory (or is a symlink)");
    // a regular file, not a FIFO
    let (b, mut f) = setup();
    std::fs::remove_file(fifo_dir(&b).join("out")).unwrap();
    std::fs::write(fifo_dir(&b).join("out"), b"").unwrap();
    mode(&fifo_dir(&b).join("out"), 0o600);
    deny_launch(&b, &mut f, 5, "FIFO out is not a FIFO");
    // wrong mode on an end, or on the directory
    let (b, mut f) = setup();
    mode(&fifo_dir(&b).join("in"), 0o644);
    deny_launch(&b, &mut f, 6, "FIFO in is not the agent's 0600");
    let (b, mut f) = setup();
    mode(&fifo_dir(&b), 0o750);
    deny_launch(&b, &mut f, 7, "FIFO pair directory is not the agent's 0700");
    // wrong owner: the agent is another uid than the pair's owner (driven through the verb with that agent)
    let (b, mut f) = setup();
    let (uid, gid) = own();
    let req = HelperRequest::parse(&serde_json::to_vec(&launch_req(&b)).unwrap()).unwrap();
    let e = run(
        &b.host,
        &AgentIds {
            uid: uid.wrapping_add(1),
            gid,
        },
        &req,
        &mut f.ports(),
    )
    .unwrap_err();
    assert!(
        e.detail.contains("not the agent's 0700 (uid"),
        "{}",
        e.detail
    );
    assert!(f.calls().is_empty());
}

// ---------------------------------------------------------------------------------------------------------------
// StopDebugger DENY
// ---------------------------------------------------------------------------------------------------------------

fn launched() -> (Bed, Fakes) {
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    put(&b, &launch_req(&b));
    assert_eq!(drain(&b, &mut f), Ok(Done::Executed));
    (b, f)
}

fn no_stop(f: &Fakes) {
    assert!(
        !f.calls().iter().any(|c| matches!(c, LCall::Stop(_))),
        "something was stopped: {:?}",
        f.calls()
    );
}

#[test]
fn ct_dep_59_stop_refuses_a_pid_it_did_not_launch_or_a_recycled_pid() {
    // not in the table (the target itself, or another pid), alone or beside a real one
    for pids in [vec![TARGET], vec![77], vec![DEBUGGER, 77]] {
        let (b, mut f) = launched();
        let before = table_text(&b);
        denied(
            &b,
            &mut f,
            &stop_req(&pids),
            "is not a debugger this helper launched",
        );
        no_stop(&f);
        assert_eq!(table_text(&b), before);
    }
    // recycled: the pid now runs with another start time
    let (b, mut f) = launched();
    let before = table_text(&b);
    f.w.borrow_mut()
        .procs
        .get_mut(&DEBUGGER)
        .unwrap()
        .start_time_ticks = DEBUGGER_START + 1;
    denied(&b, &mut f, &stop_req(&[DEBUGGER]), "its start time differs");
    no_stop(&f);
    assert_eq!(table_text(&b), before);
    // outside development mode
    let (b, mut f) = launched();
    f.w.borrow_mut().mode = (NodeMode::Production, EPOCH);
    denied(
        &b,
        &mut f,
        &stop_req(&[DEBUGGER]),
        "node mode is production",
    );
    no_stop(&f);
}

#[test]
fn ct_dep_59_stop_of_an_exited_debugger_signals_nothing_and_clears_it() {
    let (b, mut f) = launched();
    f.w.borrow_mut().procs.remove(&DEBUGGER);
    put(&b, &stop_req(&[DEBUGGER]));
    assert_eq!(drain(&b, &mut f), Ok(Done::Executed));
    no_stop(&f);
    assert!(
        result(&b, OP_STOP)["detail"]
            .as_str()
            .unwrap()
            .contains("1 already exited")
    );
    assert_eq!(table_text(&b), "");
}

/// nv-stx3's amendment (4): StopDebugger is allowed in Disabling, refused in Production and refused for a pid that is
/// not in the own table; every other mode outside development refuses too, and Launch stays Development-only.
#[test]
fn ct_dep_59_stop_is_allowed_in_disabling_refused_in_production_and_for_a_pid_not_in_the_table() {
    // ALLOW: disabling stops the recorded debugger by its unit and clears the table
    let (b, mut f) = launched();
    f.w.borrow_mut().mode = (NodeMode::Disabling, EPOCH);
    let n = f.calls().len();
    put(&b, &stop_req(&[DEBUGGER]));
    assert_eq!(drain(&b, &mut f), Ok(Done::Executed));
    assert_eq!(result(&b, OP_STOP)["outcome"], "executed");
    assert_eq!(
        f.calls()[n..],
        [LCall::Stop("nvstx-debug-a1b2.service".to_owned())]
    );
    assert_eq!(table_text(&b), "");
    // DENY: disabling, but a pid this helper did not launch: nothing stopped, the table kept
    let (b, mut f) = launched();
    f.w.borrow_mut().mode = (NodeMode::Disabling, EPOCH);
    let before = table_text(&b);
    denied(
        &b,
        &mut f,
        &stop_req(&[77]),
        "is not a debugger this helper launched",
    );
    no_stop(&f);
    assert_eq!(table_text(&b), before);
    // DENY: disabling under a stale epoch
    let (b, mut f) = launched();
    f.w.borrow_mut().mode = (NodeMode::Disabling, EPOCH + 1);
    denied(
        &b,
        &mut f,
        &stop_req(&[DEBUGGER]),
        "is not the persisted epoch 4",
    );
    no_stop(&f);
    // DENY: production (after the disable finished), and the other non-development modes
    for (mode, cause) in [
        (
            NodeMode::Production,
            "node mode is production, not development or disabling",
        ),
        (
            NodeMode::EnteringDevelopment,
            "not development or disabling",
        ),
        (
            NodeMode::ProductionIneligible,
            "not development or disabling",
        ),
    ] {
        let (b, mut f) = launched();
        f.w.borrow_mut().mode = (mode, EPOCH);
        let before = table_text(&b);
        denied(&b, &mut f, &stop_req(&[DEBUGGER]), cause);
        no_stop(&f);
        assert_eq!(table_text(&b), before);
    }
    // Launch is still refused in disabling (Development-only)
    let b = bed();
    let mut f = fakes(&b);
    installed(&b, &mut f);
    f.w.borrow_mut().mode = (NodeMode::Disabling, EPOCH);
    denied(&b, &mut f, &launch_req(&b), "node mode is disabling");
}

/// nv-stx-59's ruling Q1: the production manifest source reads `packages/staged/<digest>.manifest.json` beside the
/// tree. ALLOW: the agent's exact bytes install the tool. DENY: bytes that are not the artifact's, or a symlink in
/// the file's place, refuse with nothing installed.
#[test]
fn ct_dep_59_install_reads_the_manifest_staged_beside_the_tree() {
    let staged_manifest = |b: &Bed| {
        b.dir.join(format!(
            "var/lib/nv-stx/packages/staged/{}{MANIFEST_SUFFIX}",
            b.artifact
        ))
    };
    let run = |b: &Bed, f: &mut Fakes| {
        put(b, &install_req(b));
        let mut m = StagedManifests;
        let mut ports = Ports {
            dev: &mut f.dev,
            procs: &mut f.procs,
            launcher: &mut f.launcher,
            manifests: &mut m,
            poll: Duration::from_millis(1),
            attach_deadline: Duration::from_millis(40),
        };
        drain_queue_ports(&b.host, &mut NoSystemctl, &mut Epoch3, &mut ports)
    };
    // ALLOW
    let b = bed();
    let mut f = fakes(&b);
    std::fs::write(staged_manifest(&b), &b.manifest).unwrap();
    mode(&staged_manifest(&b), 0o640);
    assert_eq!(run(&b, &mut f), Ok(Done::Executed));
    assert_eq!(result(&b, OP_INSTALL)["outcome"], "executed");
    assert_eq!(
        std::fs::read(tool_dir(&b).join("bin/gdbserver")).unwrap(),
        GDBSERVER
    );
    // DENY: another manifest's bytes (a debug-tool manifest, but not this artifact's)
    let b = bed();
    let mut f = fakes(&b);
    std::fs::write(
        staged_manifest(&b),
        manifest_with("debug-tool", true, b"another gdbserver"),
    )
    .unwrap();
    let e = run(&b, &mut f).unwrap_err();
    assert!(e.detail.contains("its SHA-256 differs"), "{}", e.detail);
    nothing_installed(&b);
    assert!(f.calls().is_empty());
    // DENY: a symlink to the real manifest
    let b = bed();
    let mut f = fakes(&b);
    let real = b.dir.join("real.manifest.json");
    std::fs::write(&real, &b.manifest).unwrap();
    std::os::unix::fs::symlink(&real, staged_manifest(&b)).unwrap();
    let e = run(&b, &mut f).unwrap_err();
    assert!(e.detail.contains("is a symlink"), "{}", e.detail);
    nothing_installed(&b);
}

// ---------------------------------------------------------------------------------------------------------------
// Parsers and the table
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_59_proc_parsers_read_the_fields_the_checks_use() {
    // a comm holding ") " cannot shift field 22
    let stat = "4242 (evil) 1 2 3) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 777 1000 10 18446744073709551615";
    assert_eq!(parse_stat_start(stat), Some(777));
    assert_eq!(parse_stat_start("4242 (x) S 1"), None);
    let status = "Name:\tx\nTracerPid:\t55\nUid:\t989\t989\t989\t989\nGid:\t988\t988\t988\t988\n";
    assert_eq!(parse_status(status), Some(([989; 4], [988; 4], 55)));
    assert_eq!(parse_status("Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\n"), None);
    assert_eq!(
        unified_cgroup("12:pids:/x\n0::/nvstx.slice/a.service\n"),
        Some("/nvstx.slice/a.service")
    );
    assert_eq!(unified_cgroup("0::/a\n0::/b\n"), None);
    assert_eq!(DEBUG_TOOL_NAME, "gdbserver");
}

#[test]
fn ct_dep_59_the_own_table_is_root_0600_and_bounded() {
    let b = bed();
    let helper = fsview::open_dir(&b.host.root, HELPER_REL).unwrap();
    assert_eq!(read_table(&helper, b.host.root_uid), Ok(Vec::new()));
    std::fs::write(table_path(&b), "1 2 3 4 a1 db_01h00000000000000000000000\n").unwrap();
    mode(&table_path(&b), 0o644);
    assert!(read_table(&helper, b.host.root_uid).is_err());
    mode(&table_path(&b), 0o600);
    assert_eq!(read_table(&helper, b.host.root_uid).unwrap().len(), 1);
    std::fs::write(table_path(&b), "1 2 3 4 A1 db_01h00000000000000000000000\n").unwrap();
    assert!(read_table(&helper, b.host.root_uid).is_err());
    let five: String = (0..5)
        .map(|n| format!("{n} 2 3 4 a{n} db_01h00000000000000000000000\n"))
        .collect();
    std::fs::write(table_path(&b), five).unwrap();
    assert!(read_table(&helper, b.host.root_uid).is_err());
}
