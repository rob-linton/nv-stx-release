//! CT-DEP-40 (unit half, S1.18 slice 2a; WP-D3-07 slices 4c/4d) for a provider instance with no `0x8032` record ever:
//! `drain-queue`'s `UnitControl` under #1808's interim rule (node.toml `[providers] hosted`, the admitted release, the
//! persisted epoch and the service account; Stop on the unit alone), in a temporary root laid out as a card, with a
//! recording [`Systemctl`] and an injected persisted epoch over a journal with no installation record ([`Epoch`]), or
//! the production [`JournalReader`] over a host journal with no `0x8032` frame of the instance. Every DENY asserts zero
//! systemctl calls and, where the request parsed, a `refused` result naming the cause. ALLOW: hosted plus the admitted
//! release gives exactly `[daemon-reload, start nv-stx-provider@cp-023.socket]`, with both drop-ins written from values
//! the helper derived.
//!
//! This is #1808's suite as it stood on main (ed354a7d8), kept whole by the merge into S2.2 5d-b (#1931), whose own
//! suite (`unit_control_tests.rs`) covers an instance the journal decides. Harness changes only: the injected source
//! also answers "no installation record" (`JournalSource::installations`), the production source is
//! [`JournalReader`] (main's `JournalEpoch`), and the temporary directories are named `ucu-` (the other suite's are
//! `uc-`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use super::*;
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::devmode_record::DevelopmentModeRecord;
use nv_stx_config::installation_record::{self as irec, DesiredState, InstallationRecord};
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
use nv_stx_types::id::InstallationId;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::release::tests::{D, lay_out};
use nv_stx_config::bootstrap::INTERIM_PROVIDER_UNITS;

/// CP-023's row of the compiled table.
const CP: &InterimProviderUnit = &INTERIM_PROVIDER_UNITS[0];

const OP: &str = "op_01h00000000000000000000000";
const ND: &str = "nd_01h00000000000000000000000";
const NODE: &str = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"bf-1\"\n[management]\nbind = [\"10.9.1.2:7443\"]\ninterface = \"oob_net0\"\n";

/// CP-023's service account lines (§3.2 account rule: `nvstx-cp023`).
const CP023_PW: &str = "nvstx-cp023:x:989:989:nv-stx cp-023:/nonexistent:/usr/sbin/nologin";
const CP023_GR: &str = "nvstx-cp023:x:989:";

static SEQ: AtomicU32 = AtomicU32::new(0);

/// Writes `/etc/passwd` and `/etc/group` (0644) beneath the bed's root.
fn accounts(dir: &Path, passwd_extra: &str, group_extra: &str) {
    std::fs::write(
        dir.join("etc/passwd"),
        format!(
            "{}{}\n{passwd_extra}",
            crate::tests::BASE_PASSWD,
            crate::tests::AGENT_PW
        ),
    )
    .unwrap();
    let mut group = crate::tests::BASE_GROUP.to_owned();
    for g in crate::tests::AGENT_GR {
        group.push_str(g);
        group.push('\n');
    }
    group.push_str(group_extra);
    std::fs::write(dir.join("etc/group"), group).unwrap();
    for f in ["etc/passwd", "etc/group"] {
        mode(&dir.join(f), 0o644);
    }
}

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
        "ucu-own-{}-{}",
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
        "ucu-{}-{}",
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
    accounts(&dir, &format!("{CP023_PW}\n"), &format!("{CP023_GR}\n"));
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
            root_gid: gid,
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

/// Records each call, whether the queue held only `*.json.tmp` entries at that moment, and the service drop-in's text
/// as it stood when `start` was called (`None`: absent).
#[derive(Default)]
struct Rec {
    calls: Vec<Call>,
    queue: PathBuf,
    service_dropin: PathBuf,
    drained_when_called: Vec<bool>,
    service_dropin_at_start: Vec<Option<String>>,
    status: i32,
}

impl Systemctl for Rec {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        if matches!(call, Call::StartSocket(_)) {
            self.service_dropin_at_start
                .push(std::fs::read_to_string(&self.service_dropin).ok());
        }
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

/// An injected persisted epoch over a journal that holds no `0x8032` record, so the interim rule decides.
struct Epoch(u64);

impl JournalSource for Epoch {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(self.0).unwrap())
    }

    fn installations(&mut self) -> Result<Fold, Refusal> {
        Ok(Fold::default())
    }

    /// A provider request never reads the role records.
    fn role_activations(
        &mut self,
    ) -> Result<std::collections::BTreeMap<u16, nv_stx_config::role_activation::RoleFold>, Refusal>
    {
        panic!("harness: a provider request read the RoleActivation records");
    }
}

fn rec(b: &Bed) -> Rec {
    Rec {
        queue: queue_dir(b),
        service_dropin: dropin(b, CP023_SERVICE),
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
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(CP)]);
    assert_eq!(
        Call::DaemonReload.argv(),
        ["/usr/bin/systemctl", "daemon-reload"]
    );
    assert_eq!(
        Call::StartSocket(CP).argv(),
        [
            "/usr/bin/systemctl",
            "start",
            "nv-stx-provider@cp-023.socket"
        ]
    );
    // the request was unlinked before the first systemctl call
    assert_eq!(r.drained_when_called, [true, true]);
    let uid = b.host.agent.clone().unwrap().uid;
    let want = format!(
        "[Service]\nExecStart=/var/lib/nv-stx/releases/{D}/bin/nv-stx-cp-023-admin\n\
         User=nvstx-cp023\nGroup=nvstx-cp023\n\
         Environment=NVSTX_PROVIDER_RELEASE_DIGEST={D}\nEnvironment=NVSTX_PROVIDER_HOST_UID={uid}\n"
    );
    // ruling (a): when start was called, the drop-in with User= and Group= was already in place
    assert_eq!(r.service_dropin_at_start, [Some(want.clone())]);
    assert_eq!(
        std::fs::read_to_string(dropin(&b, CP023_SERVICE)).unwrap(),
        want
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
    assert_eq!(r.calls, [Call::StopSocket(CP), Call::StopService(CP)]);
    assert_eq!(
        Call::StopSocket(CP).argv(),
        [
            "/usr/bin/systemctl",
            "stop",
            "nv-stx-provider@cp-023.socket"
        ]
    );
    assert_eq!(
        Call::StopService(CP).argv(),
        [
            "/usr/bin/systemctl",
            "stop",
            "nv-stx-provider@cp-023.service"
        ]
    );
    assert_eq!(r.drained_when_called, [true, true]);
    assert!(!dropin(&b, CP023_SERVICE).exists());
    assert!(!dropin(&b, "nv-stx-provider@cp-023.socket").exists());
    assert_eq!(result(&b)["outcome"], "executed");
}

/// Ruling (b): Stop needs only the exact unit and a valid request. It works with cp-023 not hosted, a release that is
/// not the admitted one, no admitted release at all, and an epoch source that refuses; it leaves existing drop-ins
/// alone.
#[test]
fn ct_dep_40_stop_needs_no_hosted_release_or_epoch_and_keeps_existing_drop_ins() {
    for hosted in [None, Some("[]")] {
        let b = bed_with(hosted);
        std::fs::remove_file(b.state.join("installations/cp-023/active")).unwrap();
        put(
            &b,
            &request(
                "nv-stx-provider@cp-023.socket",
                "stop",
                &format!("sha256:{}", "ab".repeat(32)),
                9,
            ),
        );
        let mut r = rec(&b);
        assert_eq!(
            drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host)),
            Ok(Done::Executed)
        );
        assert_eq!(r.calls, [Call::StopSocket(CP), Call::StopService(CP)]);
        assert!(!dropin(&b, CP023_SERVICE).exists());
        assert!(!dropin(&b, "nv-stx-provider@cp-023.socket").exists());
        assert_eq!(result(&b)["outcome"], "executed");
    }
    // after a Start, a Stop leaves both drop-ins byte for byte
    let b = bed();
    put(&b, &start());
    assert_eq!(run(&b, &mut rec(&b)), Ok(Done::Executed));
    let before: Vec<Vec<u8>> = [CP023_SERVICE, "nv-stx-provider@cp-023.socket"]
        .iter()
        .map(|u| std::fs::read(dropin(&b, u)).unwrap())
        .collect();
    let mut v = request("nv-stx-provider@cp-023.socket", "stop", &admitted(), 3);
    v["request_id"] = serde_json::json!("op_01h00000000000000000000002");
    put_bytes(
        &b,
        "op_01h00000000000000000000002.json",
        &serde_json::to_vec(&v).unwrap(),
        0o600,
    );
    let mut r = rec(&b);
    assert_eq!(
        drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host)),
        Ok(Done::Executed)
    );
    assert_eq!(r.calls, [Call::StopSocket(CP), Call::StopService(CP)]);
    let after: Vec<Vec<u8>> = [CP023_SERVICE, "nv-stx-provider@cp-023.socket"]
        .iter()
        .map(|u| std::fs::read(dropin(&b, u)).unwrap())
        .collect();
    assert_eq!(before, after);
}

#[test]
fn ct_dep_40_stop_of_another_unit_is_refused() {
    for unit in [
        // cp-005 is hostable but has no compiled unit row (S4.22 gave cp-006 one)
        "nv-stx-provider@cp-005.socket",
        "nv-stx-provider-mgmt@cp-020.socket",
        "nv-stx-provider@cp-023.service",
        "nv-stx-agent.service",
    ] {
        let b = bed();
        put(&b, &request(unit, "stop", &admitted(), 3));
        denied(&b, "is not a provider socket the helper may control");
        assert!(!dropin(&b, "nv-stx-provider@cp-023.socket").exists());
    }
}

/// Ruling (a): Start needs CP-023's service account from the compiled table in `/etc/passwd` and `/etc/group`, with
/// a uid and gids other than 0; otherwise it is refused with no systemctl call and no drop-in.
#[test]
fn ct_dep_40_start_without_a_usable_service_account_is_refused() {
    let base_gr = format!("{CP023_GR}\n");
    let base_pw = format!("{CP023_PW}\n");
    let cases = [
        (String::new(), base_gr.clone(), "service_user_missing"),
        (base_pw.clone(), String::new(), "service_group_missing"),
        (
            CP023_PW.replace(":989:989:", ":0:989:") + "\n",
            base_gr.clone(),
            "service_user_uid_zero",
        ),
        (
            base_pw.clone(),
            CP023_GR.replace(":989:", ":0:") + "\n",
            "service_group_gid_zero",
        ),
        (
            CP023_PW.replace(":989:989:", ":989:0:") + "\n",
            base_gr.clone(),
            "service_group_gid_zero",
        ),
        (
            format!("{base_pw}{base_pw}"),
            base_gr.clone(),
            "account_duplicate",
        ),
    ];
    for (pw, gr, cause) in cases {
        let b = bed();
        accounts(&b.dir, &pw, &gr);
        put(&b, &start());
        denied(&b, cause);
        assert!(!dropin(&b, "nv-stx-provider@cp-023.socket").exists());
    }
    // an untrusted /etc/passwd is not read
    let b = bed();
    mode(&b.dir.join("etc/passwd"), 0o666);
    put(&b, &start());
    denied(&b, "/etc/passwd is not trusted");
    // PRESERVE: the bed's own accounts pass
    let b = bed();
    let (uid, _) = own();
    assert_eq!(
        service_account(&b.host.root, uid, "cp-023"),
        Ok(("nvstx-cp023", "nvstx-cp023"))
    );
}

#[test]
fn ct_dep_40_an_instance_outside_the_compiled_table_has_no_service_account() {
    let b = bed();
    let (uid, _) = own();
    // even with an account named as %i would format it
    accounts(
        &b.dir,
        "nvstx-cp005:x:988:988:x:/nonexistent:/usr/sbin/nologin\n",
        "nvstx-cp005:x:988:\n",
    );
    for instance in ["cp-005", "cp-0230", "CP-023", "cp-023 ", ""] {
        let e = service_account(&b.host.root, uid, instance).unwrap_err();
        assert!(
            e.detail
                .contains("no service account in the compiled table"),
            "{instance:?}: {}",
            e.detail
        );
    }
    assert_eq!(
        nv_stx_config::bootstrap::interim_provider_service_account("cp-023"),
        Some(("nvstx-cp023", "nvstx-cp023"))
    );
    // S4.22: cp-006's row has its §3.2 account; cp-005, hostable with no row, has none
    assert_eq!(
        nv_stx_config::bootstrap::interim_provider_service_account("cp-006"),
        Some(("nvstx-cp006", "nvstx-cp006"))
    );
    assert_eq!(
        nv_stx_config::bootstrap::interim_provider_service_account("cp-005"),
        None
    );
}

#[test]
fn ct_dep_40_another_unit_or_op_is_refused() {
    for unit in [
        // cp-005 is hostable but has no unit row, so the helper never controls its socket (S4.22 gave cp-006 one)
        "nv-stx-provider@cp-005.socket",
        // cp-020's management socket is started only with its row's nvpv/1 socket, never named by a request
        "nv-stx-provider-mgmt@cp-020.socket",
        "nv-stx-agent.service",
        "nv-stx-provider@cp-023.service",
    ] {
        let b = bed();
        put(&b, &request(unit, "start", &admitted(), 3));
        denied(&b, "is not a provider socket the helper may control");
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
    // a well-formed §3.7 token (the parser refuses any other), still refused for a provider unit
    v["action"]["instance_token"] = serde_json::json!("5e".repeat(32));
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
    // Stop does not need it (ruling (b)): ct_dep_40_stop_needs_no_hosted_release_or_epoch_and_keeps_existing_drop_ins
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
    // the production source over a root with no host journal refuses, never guesses
    let b = bed();
    put(&b, &start());
    journal_denied(&b, "the host journal is missing", false);
}

// The production epoch source over a host journal built with the shared NVJ1 encoder (`nv-stx-journal`) and the
// shared `0x8050` codec (`nv_stx_config::devmode_record`), so the oracle is the real format.

const NODE_ID: [u8; 16] = [0x42; 16];

fn encode(
    seq: u64,
    flags: u16,
    record_type: u16,
    payload_version: u16,
    payload: Vec<u8>,
) -> Vec<u8> {
    Frame {
        flags,
        seq,
        record_type,
        payload_version,
        payload,
    }
    .encode()
    .unwrap()
}

/// A segment's `JournalHeader` at `seq`, as the agent writes it.
fn header(seq: u64) -> Vec<u8> {
    encode(seq, 0, JOURNAL_HEADER, 1, header_payload(&NODE_ID, seq))
}

/// A one-frame batch holding a `0x8050` record of `epoch`, under `payload_version`.
fn mode_record(seq: u64, epoch: u64, payload_version: u16) -> Vec<u8> {
    let payload = devmode_record::encode(&DevelopmentModeRecord {
        mode: NodeMode::Development,
        development_epoch: DevelopmentEpoch::new(epoch).unwrap(),
        actor_uid: 0,
        actor_tty: None,
        requalification: None,
    })
    .unwrap();
    encode(
        seq,
        FLAG_BATCH_START | FLAG_BATCH_END,
        devmode_record::RECORD_TYPE,
        payload_version,
        payload,
    )
}

/// A one-frame batch of another known, non-critical record type (`0x0042`).
fn other_record(seq: u64) -> Vec<u8> {
    encode(
        seq,
        FLAG_BATCH_START | FLAG_BATCH_END,
        0x0042,
        1,
        b"x".to_vec(),
    )
}

fn journal_dir(b: &Bed) -> PathBuf {
    b.state.join("agent/journal")
}

/// Writes the agent's journal directory with one `log-<seq>.nvj` per segment (named by its first seq).
fn write_journal(b: &Bed, segments: &[(u64, Vec<u8>)]) {
    let d = journal_dir(b);
    std::fs::create_dir_all(&d).unwrap();
    for (seq, bytes) in segments {
        std::fs::write(d.join(format!("log-{seq:016x}.nvj")), bytes).unwrap();
    }
}

/// A Start through the production journal source is refused: zero systemctl calls, the cause and the class in the
/// refusal and the recorded result, no drop-in.
fn journal_denied(b: &Bed, cause: &str, transient: bool) {
    let mut r = rec(b);
    let e = drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host)).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED");
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert_eq!(e.transient, transient, "{}", e.detail);
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    let res = result(b);
    assert_eq!(res["outcome"], "refused");
    assert!(res["detail"].as_str().unwrap().contains(cause));
    assert!(!dropin(b, CP023_SERVICE).exists());
}

/// ALLOW: epochs 3 then 5 (in two segments) read 5, and a Start expecting 5 starts the socket once; a journal with no
/// `0x8050` frame reads `DevelopmentEpoch::FIRST` (the SEAM-19 floor reading).
#[test]
fn ct_dep_40_journal_epoch_reads_the_last_0x8050_record_and_a_start_passes() {
    let b = bed();
    write_journal(
        &b,
        &[
            (1, [header(1), mode_record(2, 3, 1)].concat()),
            (3, [header(3), mode_record(4, 5, 1)].concat()),
        ],
    );
    assert_eq!(read_journal_epoch(&b.host).unwrap().get(), 5);
    put(
        &b,
        &request("nv-stx-provider@cp-023.socket", "start", &admitted(), 5),
    );
    let mut r = rec(&b);
    assert_eq!(
        drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host)),
        Ok(Done::Executed)
    );
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(CP)]);
    assert_eq!(result(&b)["outcome"], "executed");
    // the journal was only read
    assert_eq!(
        std::fs::read(journal_dir(&b).join("log-0000000000000003.nvj")).unwrap(),
        [header(3), mode_record(4, 5, 1)].concat()
    );

    let b = bed();
    write_journal(&b, &[(1, [header(1), other_record(2)].concat())]);
    assert_eq!(read_journal_epoch(&b.host), Ok(DevelopmentEpoch::FIRST));
}

/// DENY: no journal directory, or a directory with no `log-` segment, is refused (the epoch is unknown).
#[test]
fn ct_dep_40_journal_epoch_refuses_a_missing_journal() {
    let b = bed();
    put(&b, &start());
    journal_denied(&b, "the host journal is missing", false);
    let b = bed();
    std::fs::create_dir_all(journal_dir(&b)).unwrap();
    put(&b, &start());
    journal_denied(&b, "holds no log- segment", false);
    // an all-empty segment (no frame at all) is damage, not the floor reading of epoch 1 (pilot review M1)
    let b = bed();
    write_journal(&b, &[(1, Vec::new())]);
    put(&b, &start());
    journal_denied(&b, "holds no JournalHeader first frame", false);
}

/// DENY: a torn last frame (cut mid-frame) is transient, and the earlier `0x8050` record is never used instead.
#[test]
fn ct_dep_40_journal_epoch_a_torn_last_frame_is_transient() {
    let b = bed();
    let mut seg = [header(1), mode_record(2, 3, 1), mode_record(3, 5, 1)].concat();
    seg.truncate(seg.len() - 5);
    write_journal(&b, &[(1, seg)]);
    put(&b, &start());
    journal_denied(&b, "torn tail at offset", true);
}

/// DENY: a CRC-bad frame (one flipped payload byte, with more frames after it) is transient; no earlier frame is used.
#[test]
fn ct_dep_40_journal_epoch_a_crc_bad_frame_is_transient() {
    let b = bed();
    let mut bad = mode_record(2, 3, 1);
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    write_journal(&b, &[(1, [header(1), bad, mode_record(3, 5, 1)].concat())]);
    put(&b, &start());
    journal_denied(&b, "fails its CRC", true);
}

/// DENY: a newer journal format (a `JournalHeader` of format 2, or of payload_version 2) or an unknown critical record
/// type is refused, never read as epoch 1.
#[test]
fn ct_dep_40_journal_epoch_refuses_a_newer_journal_or_header_version() {
    let mut format2 = header_payload(&NODE_ID, 1);
    assert_eq!(&format2[..3], [0xa3, 0x01, 0x01]);
    format2[2] = 0x02;
    let cases: [(Vec<u8>, &str); 3] = [
        (
            [encode(1, 0, JOURNAL_HEADER, 1, format2), other_record(2)].concat(),
            "is not format 1",
        ),
        (
            [
                encode(1, 0, JOURNAL_HEADER, 2, header_payload(&NODE_ID, 1)),
                other_record(2),
            ]
            .concat(),
            "is not format 1",
        ),
        (
            [
                header(1),
                encode(
                    2,
                    FLAG_BATCH_START | FLAG_BATCH_END,
                    0x80FE,
                    1,
                    b"x".to_vec(),
                ),
            ]
            .concat(),
            "critical record type 0x80fe is newer",
        ),
    ];
    for (seg, cause) in cases {
        let b = bed();
        write_journal(&b, &[(1, seg)]);
        put(&b, &start());
        journal_denied(&b, cause, false);
    }
}

/// DENY: a `0x8050` frame of an unknown payload_version is refused, even after a readable one.
#[test]
fn ct_dep_40_journal_epoch_refuses_an_unknown_0x8050_payload_version() {
    let b = bed();
    write_journal(
        &b,
        &[(
            1,
            [header(1), mode_record(2, 3, 1), mode_record(3, 5, 3)].concat(),
        )],
    );
    put(&b, &start());
    journal_denied(&b, "unknown payload_version 3", false);
}

/// DENY: a journal past the read bound, and a compacted one (a snapshot), are refused without being read whole.
#[test]
fn ct_dep_40_journal_epoch_refuses_an_oversized_or_compacted_journal() {
    let b = bed();
    write_journal(&b, &[(1, [header(1), mode_record(2, 3, 1)].concat())]);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(journal_dir(&b).join("log-0000000000000001.nvj"))
        .unwrap();
    f.set_len(MAX_JOURNAL_BYTES + 1).unwrap();
    put(&b, &start());
    journal_denied(&b, "exceed", false);
    let b = bed();
    write_journal(&b, &[(1, [header(1), mode_record(2, 3, 1)].concat())]);
    std::fs::write(journal_dir(&b).join("snapshot-0000000000000002.nvj"), b"").unwrap();
    put(&b, &start());
    journal_denied(&b, "a snapshot exists", false);
}

#[test]
fn ct_dep_40_an_unknown_verb_member_or_schema_is_refused() {
    let mut cases = Vec::new();
    let mut v = start();
    v["action"]["verb"] = serde_json::json!("remove_release");
    cases.push(v);
    // a known verb with unit_control's members is still the wrong shape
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
    denied(&b, "is not a provider socket the helper may control");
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

/// WP-D3-07 slice 4c: the reference AuthenticationProvider's service account (§3.2 account rule:
/// `nvstx-authnreference`, no supplementary group).
const AUTHN_PW: &str =
    "nvstx-authnreference:x:988:988:nv-stx authn-reference:/nonexistent:/usr/sbin/nologin";
const AUTHN_GR: &str = "nvstx-authnreference:x:988:";

/// The reference AuthenticationProvider's row of the compiled table.
const AUTHN: &InterimProviderUnit = &INTERIM_PROVIDER_UNITS[1];

/// A bed hosting `hosted`, with both accounts and authn-reference's release beside CP-023's: its entrypoint in
/// `releases/<D>/bin/` and `installations/authn-reference/active -> ../../releases/<D>`.
fn authn_bed(hosted: &str) -> Bed {
    let b = bed_with(Some(hosted));
    accounts(
        &b.dir,
        &format!("{CP023_PW}\n{AUTHN_PW}\n"),
        &format!("{CP023_GR}\n{AUTHN_GR}\n"),
    );
    let exe = b
        .state
        .join(format!("releases/{D}/bin/{}", AUTHN.entrypoint));
    std::fs::write(&exe, b"exe").unwrap();
    mode(&exe, 0o555);
    let inst = b.state.join("installations/authn-reference");
    std::fs::create_dir_all(&inst).unwrap();
    mode(&inst, 0o755);
    std::os::unix::fs::symlink(format!("../../releases/{D}"), inst.join("active")).unwrap();
    b
}

/// ALLOW (WP-D3-07 slice 4c): authn-reference hosted, with its admitted release and account, gives exactly
/// `[daemon-reload, start nv-stx-provider@authn-reference.socket]`. Its service drop-in carries its account, the
/// release, the host uid and the compiled issuer and key-file path (nv-stx4's condition (c): set only here); its
/// socket drop-in its account and `nvstx-agent`. CP-023's drop-ins are not touched.
#[test]
fn ct_dep_40_authn_reference_start_writes_its_drop_ins_and_starts_its_socket() {
    let b = authn_bed("[\"authn-reference\"]");
    put(&b, &request(AUTHN.socket, "start", &admitted(), 3));
    let mut r = Rec {
        service_dropin: dropin(&b, AUTHN.service),
        ..rec(&b)
    };
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(AUTHN)]);
    assert_eq!(
        Call::StartSocket(AUTHN).argv(),
        [
            "/usr/bin/systemctl",
            "start",
            "nv-stx-provider@authn-reference.socket"
        ]
    );
    let uid = b.host.agent.clone().unwrap().uid;
    let want = format!(
        "[Service]\nExecStart=/var/lib/nv-stx/releases/{D}/bin/nv-stx-authn-reference\n\
         User=nvstx-authnreference\nGroup=nvstx-authnreference\n\
         Environment=NVSTX_PROVIDER_RELEASE_DIGEST={D}\nEnvironment=NVSTX_PROVIDER_HOST_UID={uid}\n\
         Environment=NVSTX_AUTHN_REF_ISSUER=nv-stx-authn-reference\n\
         Environment=NVSTX_AUTHN_REF_KEYS=/etc/nv-stx/providers/authn-reference/keys\n"
    );
    assert_eq!(r.service_dropin_at_start, [Some(want)]);
    assert_eq!(
        std::fs::read_to_string(dropin(&b, AUTHN.socket)).unwrap(),
        "[Socket]\nSocketUser=nvstx-authnreference\nSocketGroup=nvstx-agent\n"
    );
    assert!(!dropin(&b, CP023_SERVICE).exists());
    assert!(!dropin(&b, "nv-stx-provider@cp-023.socket").exists());
    assert_eq!(result(&b)["outcome"], "executed");
}

/// ALLOW: authn-reference's Stop stops its own socket, then its own service.
#[test]
fn ct_dep_40_authn_reference_stop_stops_its_own_units() {
    let b = authn_bed("[]");
    put(&b, &request(AUTHN.socket, "stop", &admitted(), 3));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::StopSocket(AUTHN), Call::StopService(AUTHN)]);
    assert_eq!(
        Call::StopService(AUTHN).argv(),
        [
            "/usr/bin/systemctl",
            "stop",
            "nv-stx-provider@authn-reference.service"
        ]
    );
}

/// DENY (WP-D3-07 slice 4c): hosted is checked for the instance the request names. authn-reference's Start with only
/// CP-023 hosted, CP-023's with only authn-reference hosted, and authn-reference's without its account are each
/// refused with no systemctl call and no drop-in.
#[test]
fn ct_dep_40_each_instance_needs_its_own_hosted_entry_and_account() {
    let b = authn_bed("[\"cp-023\"]");
    put(&b, &request(AUTHN.socket, "start", &admitted(), 3));
    denied(&b, "authn-reference is not in [providers] hosted");
    assert!(!dropin(&b, AUTHN.service).exists());
    let b = authn_bed("[\"authn-reference\"]");
    put(&b, &start());
    denied(&b, "cp-023 is not in [providers] hosted");
    let b = authn_bed("[\"authn-reference\"]");
    accounts(&b.dir, &format!("{CP023_PW}\n"), &format!("{CP023_GR}\n"));
    put(&b, &request(AUTHN.socket, "start", &admitted(), 3));
    denied(
        &b,
        "service account nvstx-authnreference:nvstx-authnreference",
    );
    assert!(!dropin(&b, AUTHN.service).exists());
}

/// S4.28 R2b: the BMC inventory adapter's account (§3.2 rule: `nvstx-nvi11bmc`, no supplementary group).
const NVI11_PW: &str =
    "nvstx-nvi11bmc:x:985:985:nv-stx provider nvi-11-bmc:/nonexistent:/usr/sbin/nologin";
const NVI11_GR: &str = "nvstx-nvi11bmc:x:985:";

/// The BMC inventory adapter's row of the compiled table, found by its socket.
fn nvi11() -> &'static InterimProviderUnit {
    interim_provider_unit("nv-stx-provider@nvi-11-bmc.socket").unwrap()
}

const BMC_URL: &str = "https://192.0.2.10";
const BMC_PIN: &str =
    "spki-sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A bed hosting nvi-11-bmc with its account and admitted release, its node.toml ending in `bmc` (a `[bmc]` table's
/// text, or nothing).
fn bmc_bed(bmc: &str) -> Bed {
    let b = bed_with(Some("[\"nvi-11-bmc\"]"));
    let node = b.dir.join("etc/nv-stx/node.toml");
    let text = std::fs::read_to_string(&node).unwrap();
    std::fs::write(&node, format!("{text}{bmc}")).unwrap();
    mode(&node, 0o644);
    accounts(
        &b.dir,
        &format!("{CP023_PW}\n{NVI11_PW}\n"),
        &format!("{CP023_GR}\n{NVI11_GR}\n"),
    );
    let exe = b
        .state
        .join(format!("releases/{D}/bin/{}", nvi11().entrypoint));
    std::fs::write(&exe, b"exe").unwrap();
    mode(&exe, 0o555);
    let inst = b.state.join("installations/nvi-11-bmc");
    std::fs::create_dir_all(&inst).unwrap();
    mode(&inst, 0o755);
    std::os::unix::fs::symlink(format!("../../releases/{D}"), inst.join("active")).unwrap();
    b
}

/// S4.22: CP-006's service account (§3.2 account rule and §3.4 accounts table: `nvstx-cp006`, no supplementary group).
const CP006_PW: &str = "nvstx-cp006:x:987:987:nv-stx cp-006:/nonexistent:/usr/sbin/nologin";
const CP006_GR: &str = "nvstx-cp006:x:987:";

/// CP-006's row of the compiled table, found by its socket (the unit a request names).
fn cp006() -> &'static InterimProviderUnit {
    nv_stx_config::bootstrap::interim_provider_unit("nv-stx-provider@cp-006.socket").unwrap()
}

/// A bed hosting `hosted`, with CP-023's and CP-006's accounts and CP-006's release beside CP-023's: its entrypoint
/// in `releases/<D>/bin/` and `installations/cp-006/active -> ../../releases/<D>`.
fn cp006_bed(hosted: &str) -> Bed {
    let b = bed_with(Some(hosted));
    accounts(
        &b.dir,
        &format!("{CP023_PW}\n{CP006_PW}\n"),
        &format!("{CP023_GR}\n{CP006_GR}\n"),
    );
    let exe = b
        .state
        .join(format!("releases/{D}/bin/{}", cp006().entrypoint));
    std::fs::write(&exe, b"exe").unwrap();
    mode(&exe, 0o555);
    let inst = b.state.join("installations/cp-006");
    std::fs::create_dir_all(&inst).unwrap();
    mode(&inst, 0o755);
    std::os::unix::fs::symlink(format!("../../releases/{D}"), inst.join("active")).unwrap();
    b
}

/// S4.28 R2b, ALLOW: nvi-11-bmc's Start writes its service drop-in with the BMC address and pin node.toml's `[bmc]`
/// sets, as `NVSTX_NVI11BMC_BASE_URL` and `NVSTX_NVI11BMC_TLS_PIN` after the fixed lines, and nothing else from
/// node.toml: no credential, no credential path (the adapter reads its default 0600 file by reference). Its socket
/// drop-in carries its account and `nvstx-agent`.
#[test]
fn ct_dep_40_s428_bmc_adapter_start_writes_its_node_settings_and_no_credential() {
    let row = nvi11();
    let b = bmc_bed(&format!(
        "[bmc]\nbase_url = \"{BMC_URL}\"\ntls_pin = \"{BMC_PIN}\"\n"
    ));
    put(&b, &request(row.socket, "start", &admitted(), 3));
    let mut r = Rec {
        service_dropin: dropin(&b, row.service),
        ..rec(&b)
    };
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(row)]);
    let uid = b.host.agent.clone().unwrap().uid;
    let want = format!(
        "[Service]\nExecStart=/var/lib/nv-stx/releases/{D}/bin/nv-stx-nvi-11-bmc\n\
         User=nvstx-nvi11bmc\nGroup=nvstx-nvi11bmc\n\
         Environment=NVSTX_PROVIDER_RELEASE_DIGEST={D}\nEnvironment=NVSTX_PROVIDER_HOST_UID={uid}\n\
         Environment=NVSTX_NVI11BMC_BASE_URL={BMC_URL}\n\
         Environment=NVSTX_NVI11BMC_TLS_PIN={BMC_PIN}\n"
    );
    assert_eq!(r.service_dropin_at_start, [Some(want.clone())]);
    assert!(!want.contains("CREDENTIAL"), "{want}");
    assert_eq!(
        std::fs::read_to_string(dropin(&b, row.socket)).unwrap(),
        "[Socket]\nSocketUser=nvstx-nvi11bmc\nSocketGroup=nvstx-agent\n"
    );
}

/// S4.28 R2b, DENY: nvi-11-bmc's Start is refused, with no systemctl call and no drop-in, when node.toml sets no
/// `[bmc]` or only one of its values, and when a value breaks its rule (a non-https URL, another port, a userinfo
/// credential in the URL, a malformed pin): node.toml itself is then refused.
#[test]
fn ct_dep_40_s428_bmc_adapter_start_needs_valid_node_settings() {
    let row = nvi11();
    let refused_start = |bmc: &str, cause: &str| {
        let b = bmc_bed(bmc);
        put(&b, &request(row.socket, "start", &admitted(), 3));
        denied(&b, cause);
        assert!(!dropin(&b, row.service).exists(), "{bmc}");
        assert!(!dropin(&b, row.socket).exists(), "{bmc}");
    };
    refused_start("", "node.toml does not set `bmc.base_url`");
    refused_start(
        &format!("[bmc]\nbase_url = \"{BMC_URL}\"\n"),
        "node.toml does not set `bmc.tls_pin`",
    );
    for url in [
        "http://192.0.2.10",
        "https://192.0.2.10:8443",
        "https://user:pw@192.0.2.10",
        "https://bmc.example",
    ] {
        refused_start(
            &format!("[bmc]\nbase_url = \"{url}\"\ntls_pin = \"{BMC_PIN}\"\n"),
            "/etc/nv-stx/node.toml: node.toml: `bmc.base_url`",
        );
    }
    let upper = BMC_PIN.to_uppercase();
    for pin in ["spki-sha256:0123", "sha256:00", upper.as_str()] {
        refused_start(
            &format!("[bmc]\nbase_url = \"{BMC_URL}\"\ntls_pin = \"{pin}\"\n"),
            "/etc/nv-stx/node.toml: node.toml: `bmc.tls_pin`",
        );
    }
}

/// ALLOW (S4.22): cp-006 hosted, with its admitted release and account, gives exactly
/// `[daemon-reload, start nv-stx-provider@cp-006.socket]`. Its service drop-in carries its account, the release, the
/// host uid and the compiled trust-anchor path `NVSTX_CP006_TRUST_ANCHORS` (SEAM-19 co-owner ruling, nv-stx3, 18
/// November 2026: fixed, set only here); its socket drop-in its account and `nvstx-agent`, its host's group (the agent
/// hosts its `nvpv/1` socket). CP-023's drop-ins are not touched.
#[test]
fn ct_dep_40_cp006_start_writes_its_drop_ins_with_the_trust_anchors_and_starts_its_socket() {
    let row = cp006();
    assert_eq!(row.instance, "cp-006");
    let b = cp006_bed("[\"cp-006\"]");
    put(&b, &request(row.socket, "start", &admitted(), 3));
    let mut r = Rec {
        service_dropin: dropin(&b, row.service),
        ..rec(&b)
    };
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(row)]);
    assert_eq!(
        Call::StartSocket(row).argv(),
        [
            "/usr/bin/systemctl",
            "start",
            "nv-stx-provider@cp-006.socket"
        ]
    );
    let uid = b.host.agent.clone().unwrap().uid;
    let want = format!(
        "[Service]\nExecStart=/var/lib/nv-stx/releases/{D}/bin/nv-stx-cp-006-telemetry-export\n\
         User=nvstx-cp006\nGroup=nvstx-cp006\n\
         Environment=NVSTX_PROVIDER_RELEASE_DIGEST={D}\nEnvironment=NVSTX_PROVIDER_HOST_UID={uid}\n\
         Environment=NVSTX_CP006_TRUST_ANCHORS=/etc/nv-stx/providers/cp-006/trust-anchors.pem\n"
    );
    assert_eq!(r.service_dropin_at_start, [Some(want)]);
    assert_eq!(
        std::fs::read_to_string(dropin(&b, row.socket)).unwrap(),
        "[Socket]\nSocketUser=nvstx-cp006\nSocketGroup=nvstx-agent\n"
    );
    assert!(!dropin(&b, CP023_SERVICE).exists());
    assert!(!dropin(&b, "nv-stx-provider@cp-023.socket").exists());
    assert_eq!(result(&b)["outcome"], "executed");
}

/// DENY (S4.22): cp-006's Start with only CP-023 hosted, and with cp-006 hosted but without its account, are each
/// refused with no systemctl call and no drop-in; the socket of a hostable instance with no row (cp-005) on the same
/// bed is still refused by the unit rule.
#[test]
fn ct_dep_40_cp006_start_needs_its_hosted_entry_and_account() {
    let row = cp006();
    let b = cp006_bed("[\"cp-023\"]");
    put(&b, &request(row.socket, "start", &admitted(), 3));
    denied(&b, "cp-006 is not in [providers] hosted");
    assert!(!dropin(&b, row.service).exists());
    let b = cp006_bed("[\"cp-006\"]");
    accounts(&b.dir, &format!("{CP023_PW}\n"), &format!("{CP023_GR}\n"));
    put(&b, &request(row.socket, "start", &admitted(), 3));
    denied(&b, "service account nvstx-cp006:nvstx-cp006");
    assert!(!dropin(&b, row.service).exists());
    let b = cp006_bed("[\"cp-006\", \"cp-005\"]");
    put(
        &b,
        &request("nv-stx-provider@cp-005.socket", "start", &admitted(), 3),
    );
    denied(&b, "is not a provider socket the helper may control");
}

/// The compiled table's CP-023 row keys the admitted-release rule exactly as the agent's supervisor does
/// (`release::CP023`), and every row's units are its own instance's.
#[test]
fn ct_dep_40_the_compiled_rows_match_the_release_keys_and_their_instances() {
    assert_eq!((CP.instance, CP.entrypoint), crate::release::CP023);
    for u in &INTERIM_PROVIDER_UNITS {
        assert_eq!(u.socket, format!("nv-stx-provider@{}.socket", u.instance));
        assert_eq!(u.service, format!("nv-stx-provider@{}.service", u.instance));
        assert!(
            nv_stx_config::bootstrap::HOSTABLE_PROVIDERS.contains(&u.instance),
            "{}",
            u.instance
        );
    }
    assert_eq!(AUTHN.instance, "authn-reference");
}

/// nv-stx4's SEAM-19 condition on #1799: the `nv-stx-provider@.service` template carries no `ExecStart=`, `User=` or
/// `Group=`, so every row's rendered service drop-in carries exactly one absolute `ExecStart=`, the row's entrypoint
/// under `/var/lib/nv-stx/releases/<the digest it names>/bin/`, exactly one `User=` and one `Group=` (the row's
/// compiled account), and its `Environment=` lines. The composition with the template file follows once nv-stx4's
/// template PR is on main.
#[test]
fn ct_dep_40_every_service_drop_in_names_one_execstart_in_the_admitted_release() {
    for row in &INTERIM_PROVIDER_UNITS {
        let (user, group) =
            nv_stx_config::bootstrap::interim_provider_service_account(row.instance).unwrap();
        let text = row.service_dropin(D, 4242, user, group);
        let lines: Vec<&str> = text.lines().collect();
        let only =
            |key: &str| -> Vec<&str> { lines.iter().filter_map(|l| l.strip_prefix(key)).collect() };
        assert_eq!(
            only("ExecStart="),
            [format!(
                "/var/lib/nv-stx/releases/{D}/bin/{}",
                row.entrypoint
            )],
            "{}",
            row.instance
        );
        assert_eq!(only("User="), [user]);
        assert_eq!(only("Group="), [group]);
        let mut env = vec![
            format!("NVSTX_PROVIDER_RELEASE_DIGEST={D}"),
            "NVSTX_PROVIDER_HOST_UID=4242".to_owned(),
        ];
        env.extend(row.environment.iter().map(|(k, v)| format!("{k}={v}")));
        assert_eq!(only("Environment="), env);
        assert_eq!(lines[0], "[Service]");
        assert_eq!(lines.len(), 4 + env.len());
    }
}

/// WP-D3-07 slice 4d, the helper half of the agent's producer: a request written by the agent's writer
/// (`nv_stx_config::helper::enqueue`: `.json.tmp` 0600, renamed) is drained and executed through the production journal
/// source over a never-entered host journal (no `0x8050` frame: the floor reading, epoch 1), which is the epoch the
/// agent's development state machine reports on such a card (the agent half, `mgmt::unit_requests::tests`). The same
/// request expecting epoch 2 is refused.
#[test]
fn ct_dep_40_an_enqueued_request_drains_under_a_never_entered_journal() {
    for (epoch, executed) in [(1, true), (2, false)] {
        let b = bed();
        write_journal(&b, &[(1, [header(1), other_record(2)].concat())]);
        let v = request("nv-stx-provider@cp-023.socket", "start", &admitted(), epoch);
        let req =
            nv_stx_config::helper::HelperRequest::parse(&serde_json::to_vec(&v).unwrap()).unwrap();
        nv_stx_config::helper::enqueue(&queue_dir(&b), &req).unwrap();
        let names: Vec<String> = std::fs::read_dir(queue_dir(&b))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [format!("{OP}.json")]);
        let m = std::fs::metadata(queue_dir(&b).join(format!("{OP}.json"))).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o600);
        let mut r = rec(&b);
        let got = drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host));
        if executed {
            assert_eq!(got, Ok(Done::Executed));
            assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(CP)]);
            assert_eq!(result(&b)["outcome"], "executed");
        } else {
            assert!(
                got.unwrap_err()
                    .detail
                    .contains("is not the persisted epoch 1")
            );
            assert!(r.calls.is_empty());
            assert_eq!(result(&b)["outcome"], "refused");
        }
    }
}

/// SEAM-19 §3.5 (nv-stx4's condition on #1799, now that #1805's template is on main): the shipped template and each
/// rendered drop-in compose into a unit with exactly one `ExecStart=`, `User=` and `Group=`, all from the drop-in. The
/// template sets none of the three (an instance without a drop-in cannot load, never runs as root). The drop-in sets
/// only the allowlisted keys and none of the template's, so it can never weaken or re-set the template's hardening.
#[test]
fn ct_dep_40_the_template_and_each_drop_in_compose_into_one_identity() {
    const TEMPLATE: &str =
        include_str!("../../../../../packaging/core/systemd/nv-stx-provider@.service");
    const DROP_IN_KEYS: [&str; 4] = ["ExecStart", "User", "Group", "Environment"];
    let keys = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
            .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim().to_owned()))
            .collect()
    };
    let template = keys(TEMPLATE);
    for k in ["ExecStart", "User", "Group", "DynamicUser"] {
        assert!(!template.iter().any(|t| t == k), "the template sets {k}=");
    }
    for row in &INTERIM_PROVIDER_UNITS {
        let (user, group) =
            nv_stx_config::bootstrap::interim_provider_service_account(row.instance).unwrap();
        let drop_in = keys(&row.service_dropin(D, 4242, user, group));
        for k in &drop_in {
            assert!(
                DROP_IN_KEYS.contains(&k.as_str()),
                "{}: the drop-in sets {k}=, outside the allowlist",
                row.instance
            );
            assert!(
                k == "Environment" || !template.contains(k),
                "{}: the drop-in re-sets the template's {k}=",
                row.instance
            );
        }
        assert!(
            !template.iter().any(|t| t == "Environment"),
            "the template sets Environment=, which the drop-in's lines would add to"
        );
        let composed: Vec<&String> = template.iter().chain(drop_in.iter()).collect();
        for k in ["ExecStart", "User", "Group"] {
            assert_eq!(
                composed.iter().filter(|c| c.as_str() == k).count(),
                1,
                "{}: {k}= in the composed unit",
                row.instance
            );
        }
    }
}

// The merged rule (#1931 with #1808): an instance with no 0x8032 record ever keeps #1808's interim rule.

/// A one-frame batch holding `instance`'s active, enabled `0x8032` record, through the one codec.
fn active_record(seq: u64, instance: &str) -> Vec<u8> {
    let r = InstallationRecord {
        installation_id: InstallationId::from_bytes([0x17; 16]).unwrap(),
        instance: nv_stx_config::installation_record::Instance::Hosted(instance.parse().unwrap()),
        artifact: [0x5e; 32],
        generation: 1,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    };
    encode(
        seq,
        FLAG_BATCH_START | FLAG_BATCH_END,
        irec::RECORD_TYPE,
        r.payload_version(),
        irec::encode(&r).unwrap(),
    )
}

/// The merged rule, condition (b), ALLOW and DENY, through the production journal reader over a never-entered host
/// journal (epoch 1) that holds no `0x8032` record of the requested instance: a node.toml-hosted instance of #1808's
/// table, cp-023 and authn-reference, has its Start accepted (`[daemon-reload, start <its socket>]`), also when the
/// journal holds the other instance's record (which decides only that instance); the same instance not hosted has its
/// Start refused, with no systemctl call and no drop-in.
#[test]
fn merged_rule_start_of_an_unrecorded_instance_is_allowed_hosted_and_refused_unhosted() {
    for (row, other) in [(CP, AUTHN), (AUTHN, CP)] {
        let journals = [
            [header(1), other_record(2)].concat(),
            [header(1), active_record(2, other.instance)].concat(),
        ];
        for journal in journals {
            // ALLOW: hosted
            let b = authn_bed(&format!("[\"{}\"]", row.instance));
            write_journal(&b, &[(1, journal.clone())]);
            put(&b, &request(row.socket, "start", &admitted(), 1));
            let mut r = Rec {
                service_dropin: dropin(&b, row.service),
                ..rec(&b)
            };
            assert_eq!(
                drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host)),
                Ok(Done::Executed),
                "{}",
                row.instance
            );
            assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(row)]);
            assert_eq!(r.service_dropin_at_start.len(), 1);
            assert!(r.service_dropin_at_start[0].is_some());
            assert_eq!(result(&b)["outcome"], "executed");
            // DENY: not hosted (only the other instance is)
            let b = authn_bed(&format!("[\"{}\"]", other.instance));
            write_journal(&b, &[(1, journal)]);
            put(&b, &request(row.socket, "start", &admitted(), 1));
            let mut r = rec(&b);
            let e = drain_queue(&b.host, &mut r, &mut JournalReader::new(&b.host)).unwrap_err();
            assert_eq!(e.code, "DEP_HELPER_REFUSED");
            let cause = format!("{} is not in [providers] hosted", row.instance);
            assert!(e.detail.contains(&cause), "{}", e.detail);
            assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
            assert_eq!(result(&b)["outcome"], "refused");
            assert!(!dropin(&b, row.service).exists());
            assert!(!dropin(&b, row.socket).exists());
        }
    }
}

/// Queues `action` under `id` (one request per drain; each id distinct, since a re-delivered id replays its result).
fn put_as(b: &Bed, id: &str, action: serde_json::Value) {
    let v = serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND,
        "journal_seq": 7, "expected_development_epoch": 3, "action": action});
    put_bytes(
        b,
        &format!("{id}.json"),
        &serde_json::to_vec(&v).unwrap(),
        0o600,
    );
}

/// S4.7 InstallRelease (piece (b)), ALLOW end to end through the real helper: a staged reference
/// AuthenticationProvider release (kind `provider`, class `auth-provider`, the class `cargo xtask package-provider
/// authn-reference` writes) is installed (`InstallRelease`), activated as installation `authn-reference`
/// (`ActivateGeneration`), and its `UnitControl` Start, naming the digest of the staged manifest's bytes, gives
/// exactly `[daemon-reload, start nv-stx-provider@authn-reference.socket]`, its service drop-in running the
/// installed entrypoint. The oracle is computed here: the release digest is SHA-256 of the manifest bytes, the entrypoint
/// bytes are the published known answer `abc`. DENY on the same bed: a Start naming another release is refused with
/// no systemctl call.
#[test]
fn ct_dep_40_an_installed_authn_reference_release_is_activated_then_started() {
    use crate::install::tests::{files, manifest, stage_in};
    let b = bed_with(Some("[\"authn-reference\"]"));
    accounts(
        &b.dir,
        &format!("{CP023_PW}\n{AUTHN_PW}\n"),
        &format!("{CP023_GR}\n{AUTHN_GR}\n"),
    );
    let staged = b.state.join("packages/staged");
    std::fs::create_dir_all(&staged).unwrap();
    mode(&staged, 0o750);
    mode(&b.state.join("packages"), 0o755);
    let fs = files(AUTHN.entrypoint);
    let m = manifest("provider", "auth-provider", AUTHN.entrypoint, &fs);
    let d = stage_in(&b.state, &m, &fs);
    let hex = nv_stx_package::digest::hex(&nv_stx_package::sha256(&m));
    assert_eq!(d.to_string(), format!("sha256:{hex}"));
    let mut r = Rec {
        service_dropin: dropin(&b, AUTHN.service),
        ..rec(&b)
    };
    let ids = [
        "op_01h00000000000000000000001",
        "op_01h00000000000000000000002",
        "op_01h00000000000000000000003",
        "op_01h00000000000000000000004",
    ];
    put_as(
        &b,
        ids[0],
        serde_json::json!({"verb": "install_release", "artifact": d.to_string()}),
    );
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    put_as(
        &b,
        ids[1],
        serde_json::json!({"verb": "activate_generation", "target": {"installation": "authn-reference"},
            "artifact": d.to_string(), "generation": 0}),
    );
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert!(
        r.calls.is_empty(),
        "install or activate ran systemctl: {:?}",
        r.calls
    );
    assert_eq!(
        std::fs::read_link(b.state.join("installations/authn-reference/active")).unwrap(),
        Path::new(&format!("../../releases/{hex}"))
    );
    assert_eq!(
        std::fs::read(
            b.state
                .join(format!("releases/{hex}/bin/{}", AUTHN.entrypoint))
        )
        .unwrap(),
        b"abc"
    );
    // DENY: a Start naming another release than the one just activated
    put_as(
        &b,
        ids[2],
        serde_json::json!({"verb": "unit_control", "unit": AUTHN.socket, "op": "start",
            "expected_release": admitted()}),
    );
    assert!(run(&b, &mut r).is_err());
    assert!(
        r.calls.is_empty(),
        "a refused Start ran systemctl: {:?}",
        r.calls
    );
    assert!(!dropin(&b, AUTHN.service).exists());
    // ALLOW: the Start naming the activated release
    put_as(
        &b,
        ids[3],
        serde_json::json!({"verb": "unit_control", "unit": AUTHN.socket, "op": "start",
            "expected_release": d.to_string()}),
    );
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(AUTHN)]);
    let exec = format!("ExecStart=/var/lib/nv-stx/releases/{hex}/bin/nv-stx-authn-reference\n");
    let at_start = r.service_dropin_at_start[0].clone().unwrap();
    assert!(at_start.contains(&exec), "{at_start}");
    assert!(
        at_start.contains(&format!(
            "Environment=NVSTX_PROVIDER_RELEASE_DIGEST={hex}\n"
        )),
        "{at_start}"
    );
    let res = b
        .dir
        .join(format!("run/nv-stx/helper/results/{}.json", ids[3]));
    let res: serde_json::Value = serde_json::from_slice(&std::fs::read(res).unwrap()).unwrap();
    assert_eq!(res["outcome"], "executed");
}

// cp-020: a handler of nv-stx.mgmt-handler.v1 whose nvpv/1 host is nv-stx-lb, with its own management socket.

/// CP-020's service account (§3.2 account rule: `nvstx-cp020`) and nv-stx-lb's, each with its own uid.
const CP020_PW: &str = "nvstx-cp020:x:987:987:nv-stx cp-020:/nonexistent:/usr/sbin/nologin";
const CP020_GR: &str = "nvstx-cp020:x:987:";
const LB_PW: &str = "nvstx-lb:x:986:986:nv-stx lb:/nonexistent:/usr/sbin/nologin";
const LB_GR: &str = "nvstx-lb:x:986:";

/// CP-020's row of the compiled table.
const CP020: &InterimProviderUnit = &INTERIM_PROVIDER_UNITS[2];

/// The management socket's unit file, written out here (SEAM-19 §3.5 sketch, with `SocketUser=` set).
const CP020_MGMT_UNIT: &str = "# Rendered by nv-stx-helper's UnitControl Start (SEAM-19 §3.5); no package ships this file.\n\
[Unit]\n\
Description=nv-stx provider %i management socket (nv-stx.mgmt-handler.v1)\n\
\n\
[Socket]\n\
ListenStream=/run/nv-stx/provider-mgmt/%i/mgmt.sock\n\
FileDescriptorName=mgmt\n\
Service=nv-stx-provider@%i.service\n\
SocketMode=0660\n\
SocketUser=nvstx-cp020\n\
SocketGroup=nvstx-agent\n\
RemoveOnStop=yes\n\
IPAccounting=yes\n";

fn mgmt() -> &'static InterimMgmtSocket {
    CP020.mgmt.as_ref().unwrap()
}

fn mgmt_unit(b: &Bed) -> PathBuf {
    b.dir
        .join("usr/local/lib/systemd/system/nv-stx-provider-mgmt@cp-020.socket")
}

/// No management socket's unit file and no drop-in directory of one beside the units.
fn no_mgmt_unit(b: &Bed) {
    for e in std::fs::read_dir(b.dir.join("usr/local/lib/systemd/system")).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with("nv-stx-provider-mgmt@"),
            "{name} was written"
        );
    }
}

/// The accounts with CP-023's, CP-020's and `lb` (nv-stx-lb's lines, or none) beside the agent's.
fn cp020_accounts(b: &Bed, lb: Option<(&str, &str)>) {
    let (lb_pw, lb_gr) = lb.unwrap_or(("", ""));
    accounts(
        &b.dir,
        &format!("{CP023_PW}\n{CP020_PW}\n{lb_pw}\n"),
        &format!("{CP023_GR}\n{CP020_GR}\n{lb_gr}\n"),
    );
}

/// A bed hosting `hosted`, with CP-020's release beside CP-023's (its entrypoint in `releases/<D>/bin/`,
/// `installations/cp-020/active -> ../../releases/<D>`) and the accounts of CP-023, CP-020 and nv-stx-lb.
fn cp020_bed(hosted: &str) -> Bed {
    let b = bed_with(Some(hosted));
    cp020_accounts(&b, Some((LB_PW, LB_GR)));
    let exe = b
        .state
        .join(format!("releases/{D}/bin/{}", CP020.entrypoint));
    std::fs::write(&exe, b"exe").unwrap();
    mode(&exe, 0o555);
    let inst = b.state.join("installations/cp-020");
    std::fs::create_dir_all(&inst).unwrap();
    mode(&inst, 0o755);
    std::os::unix::fs::symlink(format!("../../releases/{D}"), inst.join("active")).unwrap();
    b
}

/// [`Rec`], plus whether the management socket's unit file existed at each call; with `accounts` set,
/// `systemd-sysusers --inline` is applied to the bed's account files as the real one would.
struct MgmtRec {
    rec: Rec,
    unit: PathBuf,
    unit_at_call: Vec<bool>,
    accounts: Option<PathBuf>,
}

impl Systemctl for MgmtRec {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.unit_at_call.push(self.unit.exists());
        if let (Call::SysusersInline(line), Some(root)) = (call, &self.accounts) {
            super::tests::apply_sysusers_line(root, line);
        }
        self.rec.run(call)
    }
}

fn mgmt_rec(b: &Bed) -> MgmtRec {
    MgmtRec {
        rec: Rec {
            service_dropin: dropin(b, CP020.service),
            ..rec(b)
        },
        unit: mgmt_unit(b),
        unit_at_call: Vec::new(),
        accounts: Some(b.dir.clone()),
    }
}

/// CP-020's account line, the first call of its every Start.
fn account_line() -> Call {
    Call::SysusersInline(CP020.helper_account.unwrap())
}

/// `uid` of `name` in the bed's `/etc/passwd`, read with the helper's own parser.
fn passwd_uid(b: &Bed, name: &str) -> u32 {
    let text = std::fs::read_to_string(b.dir.join("etc/passwd")).unwrap();
    crate::accounts::parse_passwd(&text)
        .unwrap()
        .into_iter()
        .find(|e| e.name == name)
        .unwrap()
        .uid
}

/// CP-020's service drop-in, written out here: the base lines, the fast-listener address (the bed's node.toml
/// `[management] bind` IP 10.9.1.2 with SEAM-12 §3.3 row 0x0013's port 7446, S4.21), then the agent uid, both sockets
/// and the management socket's ordering.
fn cp020_service_dropin(host_uid: u32, agent_uid: u32) -> String {
    format!(
        "[Service]\nExecStart=/var/lib/nv-stx/releases/{D}/bin/nv-stx-cp-020-rack-telemetry\n\
         User=nvstx-cp020\nGroup=nvstx-cp020\n\
         Environment=NVSTX_PROVIDER_RELEASE_DIGEST={D}\nEnvironment=NVSTX_PROVIDER_HOST_UID={host_uid}\n\
         Environment=NVSTX_CP020_FAST_ADDR=10.9.1.2:7446\n\
         Environment=NVSTX_PROVIDER_AGENT_UID={agent_uid}\n\
         Sockets=nv-stx-provider@cp-020.socket nv-stx-provider-mgmt@cp-020.socket\n\
         [Unit]\nRequires=nv-stx-provider-mgmt@cp-020.socket\nAfter=nv-stx-provider-mgmt@cp-020.socket\n"
    )
}

/// The compiled table's management rows: only cp-020's, hosted by nv-stx-lb, named
/// `nv-stx-provider-mgmt@cp-020.socket`, which is never a socket a request may name (`provider_socket_instance`), with
/// an account and no group of its own.
#[test]
fn cp020_is_the_only_row_with_a_management_socket_and_it_is_never_requestable() {
    let rows: Vec<&str> = INTERIM_PROVIDER_UNITS
        .iter()
        .filter(|r| r.mgmt.is_some())
        .map(|r| r.instance)
        .collect();
    assert_eq!(rows, ["cp-020"]);
    assert_eq!(CP020.instance, "cp-020");
    let m = mgmt();
    assert_eq!(m.socket, "nv-stx-provider-mgmt@cp-020.socket");
    assert_eq!(m.socket_user, "nvstx-cp020");
    assert_eq!(m.data_host, "nvstx-lb");
    assert_eq!(MGMT_DATA_HOSTS, ["nvstx-lb", "nvstx-storage"]);
    assert_eq!(provider_run::provider_socket_instance(m.socket), None);
    assert_eq!(interim_provider_unit(m.socket), None);
    assert_eq!(
        interim_provider_service_account("cp-020"),
        Some(("nvstx-cp020", "nvstx-cp020"))
    );
    assert_eq!(
        nv_stx_config::bootstrap::interim_provider_account_groups("cp-020"),
        Some(&[][..])
    );
    assert_eq!(m.unit_file(), CP020_MGMT_UNIT);
}

/// ALLOW (cp-020 hosted, its admitted release, accounts nvstx-cp020 and nvstx-lb): the management socket's unit file
/// and both drop-ins are in place before the reload, the management socket is started before the nvpv/1 socket, and
/// the service drop-in names nv-stx-lb's uid as the host and the agent's as the agent, read from the installed
/// accounts (distinct). A second Start rewrites no unit file; nv-stx-lb's account given another uid is what the next
/// Start renders, and the changed drop-in restarts a running service.
#[test]
fn cp020_start_writes_its_units_and_starts_the_mgmt_socket_before_nvpv() {
    let b = cp020_bed("[\"cp-020\"]");
    put(&b, &request(CP020.socket, "start", &admitted(), 3));
    let mut r = mgmt_rec(&b);
    assert_eq!(
        drain_queue(&b.host, &mut r, &mut Epoch(3)),
        Ok(Done::Executed)
    );
    assert_eq!(
        r.rec.calls,
        [
            account_line(),
            Call::DaemonReload,
            Call::StartMgmtSocket(mgmt()),
            Call::StartSocket(CP020)
        ]
    );
    // the account first, before anything is written; the unit file before the reload
    assert_eq!(r.unit_at_call, [false, true, true, true]);
    assert_eq!(
        Call::StartMgmtSocket(mgmt()).argv(),
        [
            "/usr/bin/systemctl",
            "start",
            "nv-stx-provider-mgmt@cp-020.socket"
        ]
    );
    assert_eq!(
        Call::StartSocket(CP020).argv(),
        [
            "/usr/bin/systemctl",
            "start",
            "nv-stx-provider@cp-020.socket"
        ]
    );
    let lb = passwd_uid(&b, "nvstx-lb");
    let agent = b.host.agent.clone().unwrap().uid;
    assert_eq!(lb, 986);
    assert_ne!(lb, agent);
    let want = cp020_service_dropin(lb, agent);
    assert_eq!(r.rec.service_dropin_at_start, [Some(want.clone())]);
    assert_eq!(
        std::fs::read_to_string(dropin(&b, CP020.service)).unwrap(),
        want
    );
    assert_eq!(
        std::fs::read_to_string(dropin(&b, CP020.socket)).unwrap(),
        "[Socket]\nSocketUser=nvstx-cp020\nSocketGroup=nvstx-lb\n"
    );
    assert_eq!(
        std::fs::read_to_string(mgmt_unit(&b)).unwrap(),
        CP020_MGMT_UNIT
    );
    for p in [
        dropin(&b, CP020.service),
        dropin(&b, CP020.socket),
        mgmt_unit(&b),
    ] {
        assert_eq!(
            std::fs::metadata(&p).unwrap().mode() & 0o7777,
            0o644,
            "{}",
            p.display()
        );
    }
    // the management socket has no drop-in: its unit file is whole
    assert!(!dropin(&b, mgmt().socket).exists());
    // CP-023's units are not touched
    assert!(!dropin(&b, CP023_SERVICE).exists());
    assert_eq!(result(&b)["outcome"], "executed");
    // a second Start: the same text, so the unit file is not rewritten and the running service is not restarted
    let ino = std::fs::metadata(mgmt_unit(&b)).unwrap().ino();
    put_as(
        &b,
        "op_01h00000000000000000000011",
        serde_json::json!({"verb": "unit_control", "unit": CP020.socket, "op": "start",
            "expected_release": admitted()}),
    );
    let mut r = mgmt_rec(&b);
    assert_eq!(
        drain_queue(&b.host, &mut r, &mut Epoch(3)),
        Ok(Done::Executed)
    );
    assert_eq!(
        r.rec.calls,
        [
            account_line(),
            Call::DaemonReload,
            Call::StartMgmtSocket(mgmt()),
            Call::StartSocket(CP020)
        ]
    );
    assert_eq!(std::fs::metadata(mgmt_unit(&b)).unwrap().ino(), ino);
    // condition 4: the host uid is read at render time, never compiled
    cp020_accounts(
        &b,
        Some((
            "nvstx-lb:x:985:985:nv-stx lb:/nonexistent:/usr/sbin/nologin",
            "nvstx-lb:x:985:",
        )),
    );
    put_as(
        &b,
        "op_01h00000000000000000000012",
        serde_json::json!({"verb": "unit_control", "unit": CP020.socket, "op": "start",
            "expected_release": admitted()}),
    );
    let mut r = mgmt_rec(&b);
    assert_eq!(
        drain_queue(&b.host, &mut r, &mut Epoch(3)),
        Ok(Done::Executed)
    );
    assert_eq!(passwd_uid(&b, "nvstx-lb"), 985);
    assert_eq!(
        std::fs::read_to_string(dropin(&b, CP020.service)).unwrap(),
        cp020_service_dropin(985, agent)
    );
    assert_eq!(
        r.rec.calls,
        [
            account_line(),
            Call::DaemonReload,
            Call::StartMgmtSocket(mgmt()),
            Call::StartSocket(CP020),
            Call::TryRestartService(CP020)
        ]
    );
}

/// The helper owns `nvstx-cp020` (XO q134: cp-020's release carries no fragment, so an older helper installs it).
/// ALLOW: with no `nvstx-cp020` in `/etc/passwd` (the state an older helper leaves) a Start applies the compiled line
/// first (`systemd-sysusers --inline`, exactly that argv) and executes, the account then present with no
/// supplementary group. DENY: when the line leaves no usable account (the stand-in applies nothing), or an existing
/// `nvstx-cp020` has uid 0, the Start is refused after that one call: no unit file, no drop-in, no socket start.
#[test]
fn cp020_start_creates_its_account_first_and_refuses_an_unusable_one() {
    let b = cp020_bed("[\"cp-020\"]");
    accounts(
        &b.dir,
        &format!("{CP023_PW}\n{LB_PW}\n"),
        &format!("{CP023_GR}\n{LB_GR}\n"),
    );
    assert!(interim_provider_service_account("cp-020").is_some());
    put(&b, &request(CP020.socket, "start", &admitted(), 3));
    let mut r = mgmt_rec(&b);
    assert_eq!(
        drain_queue(&b.host, &mut r, &mut Epoch(3)),
        Ok(Done::Executed)
    );
    assert_eq!(r.rec.calls[0], account_line());
    assert_eq!(
        account_line().argv(),
        [
            "/usr/bin/systemd-sysusers",
            "--inline",
            "u nvstx-cp020 - \"nv-stx provider cp-020\" - -"
        ]
    );
    passwd_uid(&b, "nvstx-cp020");
    let group = std::fs::read_to_string(b.dir.join("etc/group")).unwrap();
    assert!(
        !group
            .lines()
            .any(|l| !l.starts_with("nvstx-cp020:") && l.contains("nvstx-cp020")),
        "nvstx-cp020 joined a group: {group}"
    );
    assert!(mgmt_unit(&b).exists());
    // DENY: the line created nothing usable
    let cases = [
        (None, "service_user_missing"),
        (
            Some("nvstx-cp020:x:0:987:x:/nonexistent:/usr/sbin/nologin"),
            "service_user_uid_zero",
        ),
    ];
    for (pw, cause) in cases {
        let b = cp020_bed("[\"cp-020\"]");
        accounts(
            &b.dir,
            &format!("{CP023_PW}\n{LB_PW}\n{}\n", pw.unwrap_or("")),
            &format!("{CP023_GR}\n{LB_GR}\n{CP020_GR}\n"),
        );
        put(&b, &request(CP020.socket, "start", &admitted(), 3));
        let mut r = MgmtRec {
            accounts: None,
            ..mgmt_rec(&b)
        };
        let e = drain_queue(&b.host, &mut r, &mut Epoch(3)).unwrap_err();
        assert!(e.detail.contains(cause), "{cause}: {}", e.detail);
        assert_eq!(r.rec.calls, [account_line()], "{cause}");
        no_mgmt_unit(&b);
        for u in [CP020.service, CP020.socket] {
            assert!(!dropin(&b, u).exists(), "{cause}: {u}");
        }
        assert_eq!(result(&b)["outcome"], "refused");
    }
}

/// DENY: cp-020 not in `[providers] hosted` (and no installation record) is refused; nv-stx-lb's account missing, or
/// with the agent's uid, is refused; the management socket named directly is refused with cp-020 hosted. Each with no
/// systemctl call, no management unit file and no cp-020 drop-in.
#[test]
fn cp020_start_is_refused_unhosted_without_its_data_host_or_by_its_mgmt_socket_name() {
    let (agent_uid, _) = own();
    let same = format!("nvstx-lb:x:{agent_uid}:986:nv-stx lb:/nonexistent:/usr/sbin/nologin");
    /// The bed's nv-stx-lb lines: unchanged (`None`), or replaced by these (`Some(None)`: no nv-stx-lb).
    type Lb<'a> = Option<Option<(&'a str, &'a str)>>;
    let cases: [(&str, Lb<'_>, &str, &str); 4] = [
        (
            "[\"cp-023\"]",
            None,
            CP020.socket,
            "cp-020 is not in [providers] hosted",
        ),
        (
            "[\"cp-020\"]",
            Some(None),
            CP020.socket,
            "data host account nvstx-lb is not usable: service_user_missing",
        ),
        (
            "[\"cp-020\"]",
            Some(Some((same.as_str(), LB_GR))),
            CP020.socket,
            "has the agent's uid",
        ),
        (
            "[\"cp-020\"]",
            None,
            "nv-stx-provider-mgmt@cp-020.socket",
            "is not a provider socket the helper may control",
        ),
    ];
    for (hosted, lb, unit, cause) in cases {
        let b = cp020_bed(hosted);
        if let Some(lb) = lb {
            cp020_accounts(&b, lb);
        }
        put(&b, &request(unit, "start", &admitted(), 3));
        denied(&b, cause);
        no_mgmt_unit(&b);
        for u in [CP020.service, CP020.socket] {
            assert!(!dropin(&b, u).exists(), "{unit}: {u}");
        }
    }
}

/// DENY (the SEAM-19 owner's condition 1): an instance whose row declares no management socket (cp-023,
/// authn-reference) gets no management unit file, no management drop-in and no management socket start; PRESERVE: its
/// own Start runs.
#[test]
fn a_start_of_a_row_without_a_mgmt_socket_writes_and_starts_none() {
    for row in [CP, AUTHN] {
        assert!(row.mgmt.is_none(), "{}", row.instance);
        let b = authn_bed(&format!("[\"{}\"]", row.instance));
        accounts(
            &b.dir,
            &format!("{CP023_PW}\n{AUTHN_PW}\n{CP020_PW}\n{LB_PW}\n"),
            &format!("{CP023_GR}\n{AUTHN_GR}\n{CP020_GR}\n{LB_GR}\n"),
        );
        put(&b, &request(row.socket, "start", &admitted(), 3));
        let mut r = rec(&b);
        assert_eq!(run(&b, &mut r), Ok(Done::Executed), "{}", row.instance);
        assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(row)]);
        assert!(
            !r.calls
                .iter()
                .any(|c| matches!(c, Call::StartMgmtSocket(_) | Call::StopMgmtSocket(_)))
        );
        no_mgmt_unit(&b);
        let text = std::fs::read_to_string(dropin(&b, row.service)).unwrap();
        assert!(!text.contains("NVSTX_PROVIDER_AGENT_UID"), "{text}");
        // S4.21: a row without a fast listener gets no fast address, though the bed's node.toml has a usable bind
        assert!(row.fast_listener.is_none(), "{}", row.instance);
        assert!(!text.contains("NVSTX_CP020_FAST_ADDR"), "{text}");
        assert!(!text.contains("Sockets="), "{text}");
        assert!(!text.contains("provider-mgmt"), "{text}");
    }
}

/// cp-020's Stop: the nvpv/1 socket, then the management socket, then the service, so neither socket can activate it
/// again; before any Start wrote the management unit file, that socket was never loaded and is not stopped. No drop-in
/// or unit file is written by a Stop.
#[test]
fn cp020_stop_stops_both_sockets_then_the_service() {
    let b = cp020_bed("[]");
    put(&b, &request(CP020.socket, "stop", &admitted(), 3));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::StopSocket(CP020), Call::StopService(CP020)]);
    no_mgmt_unit(&b);
    assert!(!dropin(&b, CP020.service).exists());
    // after a Start wrote the unit file
    let b = cp020_bed("[\"cp-020\"]");
    put(&b, &request(CP020.socket, "start", &admitted(), 3));
    assert_eq!(run(&b, &mut rec(&b)), Ok(Done::Executed));
    put_as(
        &b,
        "op_01h00000000000000000000013",
        serde_json::json!({"verb": "unit_control", "unit": CP020.socket, "op": "stop",
            "expected_release": admitted()}),
    );
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(
        r.calls,
        [
            Call::StopSocket(CP020),
            Call::StopMgmtSocket(mgmt()),
            Call::StopService(CP020)
        ]
    );
    assert_eq!(
        Call::StopMgmtSocket(mgmt()).argv(),
        [
            "/usr/bin/systemctl",
            "stop",
            "nv-stx-provider-mgmt@cp-020.socket"
        ]
    );
}

/// Rule (SEAM-19 §3.5): cp-020's rendered service drop-in composes with the shipped template. Beyond the allowlisted
/// keys it sets only `Sockets=` (which the template does not set) and `Requires=`/`After=` of exactly the management
/// socket, dependency lists that a non-empty value extends and never resets, so the template's own `Requires=`/`After=`
/// of the nvpv/1 socket stand; `Sockets=` names both sockets, the row's own first.
#[test]
fn cp020_rendered_drop_in_composes_with_the_template() {
    const TEMPLATE: &str =
        include_str!("../../../../../packaging/core/systemd/nv-stx-provider@.service");
    let fast: std::net::SocketAddr = "10.9.1.2:7446".parse().unwrap();
    let text =
        CP020.rendered_service_dropin(D, 4242, 4243, "nvstx-cp020", "nvstx-cp020", "", Some(fast));
    let pairs: Vec<(String, String)> = text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('['))
        .map(|l| {
            let (k, v) = l.split_once('=').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect();
    for (k, v) in &pairs {
        match k.as_str() {
            "ExecStart" | "User" | "Group" | "Environment" => {}
            "Sockets" => assert_eq!(
                v,
                "nv-stx-provider@cp-020.socket nv-stx-provider-mgmt@cp-020.socket"
            ),
            "Requires" | "After" => assert_eq!(v, "nv-stx-provider-mgmt@cp-020.socket"),
            other => panic!("the drop-in sets {other}=, outside the allowlist"),
        }
    }
    assert!(!TEMPLATE.lines().any(|l| l.starts_with("Sockets=")));
    assert!(TEMPLATE.contains("Requires=nv-stx-provider@%i.socket\n"));
    assert!(TEMPLATE.contains("After=nv-stx-provider@%i.socket\n"));
    let env: Vec<&str> = pairs
        .iter()
        .filter(|(k, _)| k == "Environment")
        .map(|(_, v)| v.as_str())
        .collect();
    assert!(env.contains(&"NVSTX_PROVIDER_HOST_UID=4242"));
    assert!(env.contains(&"NVSTX_PROVIDER_AGENT_UID=4243"));
    // S4.21: the fast address is a [Service] environment line (checked below: none after [Unit])
    assert!(env.contains(&"NVSTX_CP020_FAST_ADDR=10.9.1.2:7446"));
    // the [Unit] lines come after every [Service] line
    let unit_at = text.find("[Unit]\n").unwrap();
    assert!(text[..unit_at].starts_with("[Service]\n"));
    assert!(!text[unit_at..].contains("Environment="));
}
