//! CT-DEP-40 (unit half, S1.18 slice 2a; S2.2 task 5d-b-1): `drain-queue`'s `UnitControl` in a temporary root laid out
//! as a card, with a recording [`Systemctl`] and the production [`JournalReader`] over a host journal written here with
//! the shared NVJ1 encoder (`nv-stx-journal`) and the owners' codecs (`0x8050` `devmode_record`, `0x8032`
//! `installation_record`), so the oracle is the real format. The release is a real provider manifest (built by hand as
//! JCS in `install_tests.rs`), staged beside a `releases/<digest>/` tree named by its digest.
//!
//! Every DENY asserts zero systemctl calls and, where the request parsed, a `refused` result naming the cause. ALLOW:
//! the latest `0x8032` record active, the unit its instance, gives exactly `[daemon-reload, start
//! nv-stx-provider@cp-023.socket]`, with both drop-ins written from values the helper derived (`ExecStart=` from the
//! release's provider entrypoint).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use super::*;
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::devmode_record::DevelopmentModeRecord;
use nv_stx_config::installation_record::{self as irec, InstallationRecord};
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
use nv_stx_package::artifact_digest;
use nv_stx_package::digest::hex;
use nv_stx_package::json::jcs;
use nv_stx_types::id::InstallationId;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::install::tests::{files, manifest};
use crate::release::tests::lay_out_named;
use nv_stx_config::bootstrap::INTERIM_PROVIDER_UNITS;

const OP: &str = "op_01h00000000000000000000000";
const ND: &str = "nd_01h00000000000000000000000";
const NODE: &str = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"bf-1\"\n[management]\nbind = [\"10.9.1.2:7443\"]\ninterface = \"oob_net0\"\n";

/// CP-023's entrypoint, spelled out (the oracle does not read `INTERIM_PROVIDER_ENTRYPOINTS`).
const EP: &str = "nv-stx-cp-023-admin";

/// The development epoch the bed's journal persists: fsp01's in development mode.
const EPOCH: u64 = 10;

/// The seq of the bed's `active` record (after the header, the `0x8050` record and the `activating` record).
const ACTIVE_SEQ: u64 = 4;

/// CP-023's service account lines (§3.2 account rule: `nvstx-cp023`).
const CP023_PW: &str = "nvstx-cp023:x:989:989:nv-stx cp-023:/nonexistent:/usr/sbin/nologin";
const CP023_GR: &str = "nvstx-cp023:x:989:";

const SOCKET: &str = "nv-stx-provider@cp-023.socket";
const SERVICE: &str = "nv-stx-provider@cp-023.service";

static SEQ: AtomicU32 = AtomicU32::new(0);

/// CP-023's row of the compiled provider-unit table (the helper's units come from it since the merge with #1808).
fn cp023() -> &'static InterimProviderUnit {
    &INTERIM_PROVIDER_UNITS[0]
}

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
    /// The release: its manifest's digest, and that digest as its `releases/` directory name.
    digest: ArtifactDigest,
    name: String,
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

/// CP-023's provider manifest: one `service` entrypoint, `bin/nv-stx-cp-023-admin`, 0555.
fn provider_manifest() -> Vec<u8> {
    manifest("provider", "product-service-provider", EP, &files(EP))
}

/// `m` changed by `f`, re-encoded as JCS.
fn remanifest(m: &[u8], f: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(m).unwrap();
    f(&mut v);
    jcs(&v).unwrap()
}

/// A root laid out as a card: node.toml (`hosted` line as given; none by default, since the journal is the start
/// authority), the accounts, the release of manifest `m` under its digest with `installations/cp-023/active` naming it,
/// its staged manifest as the agent keeps it, the helper's runtime directories, the unit directory, and the host
/// journal [`journal`]. Owners are this process's uid and gid.
fn bed_of(hosted: Option<&str>, m: &[u8]) -> Bed {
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
    accounts(&dir, &format!("{CP023_PW}\n"), &format!("{CP023_GR}\n"));
    let digest = artifact_digest(m);
    let name = hex(&digest.0);
    let state = lay_out_named(&dir, &CARD_STATE, &name);
    // the staged manifest beside its tree, as the agent keeps it (`staged_manifest`): directories 0750, file 0640
    let staged = state.join("packages/staged");
    std::fs::create_dir_all(&staged).unwrap();
    mode(&state.join("packages"), 0o755);
    mode(&staged, 0o750);
    let mp = staged.join(format!("{digest}.manifest.json"));
    std::fs::write(&mp, m).unwrap();
    mode(&mp, 0o640);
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
    let b = Bed {
        host: Host {
            root,
            root_path: dir.clone(),
            root_uid: uid,
            root_gid: gid,
            agent: Ok(AgentIds { uid, gid }),
        },
        dir,
        state,
        digest,
        name,
    };
    write_journal(&b, &[(1, journal(&b, EPOCH))]);
    b
}

fn bed_with(hosted: Option<&str>) -> Bed {
    bed_of(hosted, &provider_manifest())
}

fn bed() -> Bed {
    bed_with(None)
}

fn request(unit: &str, op: &str, release: &str, epoch: u64, seq: u64) -> serde_json::Value {
    serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": OP, "node_id": ND, "journal_seq": seq,
        "expected_development_epoch": epoch,
        "action": {"verb": "unit_control", "unit": unit, "op": op, "expected_release": release}})
}

fn start(b: &Bed) -> serde_json::Value {
    request(SOCKET, "start", &b.digest.to_string(), EPOCH, ACTIVE_SEQ)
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
    /// When set, `systemd-sysusers --inline` is applied to this root's account files ([`apply_sysusers_line`]).
    accounts_root: Option<PathBuf>,
}

/// What `systemd-sysusers --inline <line>` does to `root`'s `/etc/passwd` and `/etc/group` for a `u` line: creates the
/// account and its same-named group (uid and gid 984) unless the account exists; files stay 0644.
pub(super) fn apply_sysusers_line(root: &Path, line: &str) {
    let mut f = line.split_whitespace();
    assert_eq!(
        f.next(),
        Some("u"),
        "the stand-in applies u lines only: {line}"
    );
    let name = f.next().unwrap();
    let passwd = std::fs::read_to_string(root.join("etc/passwd")).unwrap();
    if passwd.lines().any(|l| l.starts_with(&format!("{name}:"))) {
        return;
    }
    let group = std::fs::read_to_string(root.join("etc/group")).unwrap();
    let nl = |s: &str| {
        if s.is_empty() || s.ends_with('\n') {
            ""
        } else {
            "\n"
        }
    };
    std::fs::write(
        root.join("etc/passwd"),
        format!(
            "{passwd}{}{name}:x:984:984::/:/usr/sbin/nologin\n",
            nl(&passwd)
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("etc/group"),
        format!("{group}{}{name}:x:984:\n", nl(&group)),
    )
    .unwrap();
    for p in ["etc/passwd", "etc/group"] {
        mode(&root.join(p), 0o644);
    }
}

impl Systemctl for Rec {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        if let (Call::SysusersInline(line), Some(root)) = (call, &self.accounts_root) {
            apply_sysusers_line(root, line);
        }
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

fn rec(b: &Bed) -> Rec {
    Rec {
        queue: queue_dir(b),
        service_dropin: dropin(b, SERVICE),
        ..Rec::default()
    }
}

/// One run through the production journal reader.
fn run(b: &Bed, r: &mut Rec) -> Result<Done, Refusal> {
    drain_queue(&b.host, r, &mut JournalReader::new(&b.host))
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
    assert!(!dropin(b, SERVICE).exists());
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

// The host journal, built with the shared NVJ1 encoder and the owners' codecs.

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

/// A one-frame batch holding `instance`'s `0x8032` record of `state` for `artifact`, through the one codec.
fn install_of(seq: u64, instance: &str, artifact: [u8; 32], state: InstallationState) -> Vec<u8> {
    install_rec(seq, &record_of(0x17, 1, instance, artifact, state))
}

/// Installation `id` (its ID bytes) of `instance` at `generation`, in `state`, desired enabled.
fn record_of(
    id: u8,
    generation: u64,
    instance: &str,
    artifact: [u8; 32],
    state: InstallationState,
) -> InstallationRecord {
    InstallationRecord {
        installation_id: InstallationId::from_bytes([id; 16]).unwrap(),
        instance: nv_stx_config::installation_record::Instance::Hosted(instance.parse().unwrap()),
        artifact,
        generation,
        state,
        dep_code: (state == InstallationState::Failed).then(|| "DEP_HELPER_REFUSED".to_owned()),
        floor: (state == InstallationState::Revoked).then_some(generation),
        desired: irec::DesiredState::Enabled,
        removal: None,
        reason: None,
    }
}

/// A one-frame batch holding `r` at its own payload version, through the one codec.
fn install_rec(seq: u64, r: &InstallationRecord) -> Vec<u8> {
    encode(
        seq,
        FLAG_BATCH_START | FLAG_BATCH_END,
        irec::RECORD_TYPE,
        r.payload_version(),
        irec::encode(r).unwrap(),
    )
}

/// CP-023's `0x8032` record of `state` for the bed's release.
fn install(b: &Bed, seq: u64, state: InstallationState) -> Vec<u8> {
    install_of(seq, "cp-023", b.digest.0, state)
}

/// The bed's journal: the header, `0x8050` at `epoch`, then cp-023 `activating` and `active` (seq [`ACTIVE_SEQ`]).
fn journal(b: &Bed, epoch: u64) -> Vec<u8> {
    [
        header(1),
        mode_record(2, epoch, 1),
        install(b, 3, InstallationState::Activating),
        install(b, ACTIVE_SEQ, InstallationState::Active),
    ]
    .concat()
}

fn journal_dir(b: &Bed) -> PathBuf {
    b.state.join("agent/journal")
}

/// Replaces the agent's journal directory with one `log-<seq>.nvj` per segment (named by its first seq).
fn write_journal(b: &Bed, segments: &[(u64, Vec<u8>)]) {
    let d = journal_dir(b);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for (seq, bytes) in segments {
        std::fs::write(d.join(format!("log-{seq:016x}.nvj")), bytes).unwrap();
    }
}

/// A Start refused by the journal read: zero systemctl calls, the cause and the class in the refusal and the recorded
/// result, no drop-in.
fn journal_denied(b: &Bed, cause: &str, transient: bool) {
    let mut r = rec(b);
    let e = run(b, &mut r).unwrap_err();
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
    assert!(!dropin(b, SERVICE).exists());
}

/// The card-absolute `ExecStart=` of the bed's release: written out here, not taken from `exec_start.rs`.
fn exec_start_of(b: &Bed, path: &str) -> String {
    format!("/var/lib/nv-stx/releases/{}/{path}", b.name)
}

// ALLOW

/// S2.2 5d-b-1 ALLOW: the latest `0x8032` record (seq 4) is cp-023's, active; the request names it and its unit. The
/// helper reads the epoch (fsp01's development epoch 10) and the record from the same journal read, and starts the
/// socket once, after writing both drop-ins: the service's `ExecStart=` is the release's provider entrypoint, with no
/// argument. node.toml hosts nothing: the journal is the start authority.
#[test]
fn s22_5db1_allow_start_on_the_latest_active_record_with_exec_start_from_the_release() {
    let b = bed();
    put(&b, &start(&b));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(cp023())]);
    assert_eq!(
        Call::DaemonReload.argv(),
        ["/usr/bin/systemctl", "daemon-reload"]
    );
    assert_eq!(
        Call::StartSocket(cp023()).argv(),
        ["/usr/bin/systemctl", "start", SOCKET]
    );
    // the request was unlinked before the first systemctl call
    assert_eq!(r.drained_when_called, [true, true]);
    let uid = b.host.agent.clone().unwrap().uid;
    let want = format!(
        "[Service]\nExecStart={}\nUser=nvstx-cp023\nGroup=nvstx-cp023\nEnvironment=NVSTX_PROVIDER_RELEASE_DIGEST={}\nEnvironment=NVSTX_PROVIDER_HOST_UID={uid}\n",
        exec_start_of(&b, &format!("bin/{EP}")),
        b.name
    );
    // ruling (a), A3: when start was called, the drop-in with ExecStart=, User= and Group= was already in place
    assert_eq!(r.service_dropin_at_start, [Some(want.clone())]);
    assert_eq!(std::fs::read_to_string(dropin(&b, SERVICE)).unwrap(), want);
    assert_eq!(
        std::fs::read_to_string(dropin(&b, SOCKET)).unwrap(),
        "[Socket]\nSocketUser=nvstx-cp023\nSocketGroup=nvstx-agent\n"
    );
    for u in [SERVICE, SOCKET] {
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
    // the journal was only read
    assert_eq!(
        std::fs::read(journal_dir(&b).join("log-0000000000000001.nvj")).unwrap(),
        journal(&b, EPOCH)
    );
    // the dev epoch passes through the reader itself
    let mut reader = JournalReader::new(&b.host);
    assert_eq!(reader.persisted().unwrap().get(), EPOCH);
    assert_eq!(read_journal_epoch(&b.host).unwrap().get(), EPOCH);
}

/// ALLOW, journal-decided cp-020 in the state an older helper leaves after installing it (plugin first, then core):
/// its activating then active `0x8032` records and its release's provider entrypoint are present, but no management
/// unit file and no `nvstx-cp020` account (its release carries no fragment), only nvstx-lb's. This helper's Start
/// applies the account line first (`systemd-sysusers --inline`, the stand-in creating it), writes the management
/// socket's unit file and the drop-ins, starts the management socket before the nvpv/1 socket, and the service
/// drop-in names nv-stx-lb's uid (read from `/etc/passwd`) as the host and the agent's as the agent. node.toml is not
/// read as authority; its `[management] bind` IP gives the fast-listener address (S4.21).
#[test]
fn cp020_journal_start_starts_the_mgmt_socket_before_nvpv_with_both_uids() {
    let b = cp020_journal_bed();
    let mgmt_unit = b
        .dir
        .join("usr/local/lib/systemd/system/nv-stx-provider-mgmt@cp-020.socket");
    let row = &INTERIM_PROVIDER_UNITS[2];
    let m = row.mgmt.as_ref().unwrap();
    put(
        &b,
        &request(
            row.socket,
            "start",
            &b.digest.to_string(),
            EPOCH,
            ACTIVE_SEQ,
        ),
    );
    let mut r = Rec {
        service_dropin: dropin(&b, row.service),
        accounts_root: Some(b.dir.clone()),
        ..rec(&b)
    };
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    let line = row.helper_account.unwrap();
    assert_eq!(
        r.calls,
        [
            Call::SysusersInline(line),
            Call::DaemonReload,
            Call::StartMgmtSocket(m),
            Call::StartSocket(row)
        ]
    );
    assert_eq!(
        Call::SysusersInline(line).argv(),
        [
            "/usr/bin/systemd-sysusers",
            "--inline",
            "u nvstx-cp020 - \"nv-stx provider cp-020\" - -"
        ]
    );
    assert!(
        std::fs::read_to_string(b.dir.join("etc/passwd"))
            .unwrap()
            .contains("\nnvstx-cp020:x:984:984:"),
        "the account was created"
    );
    assert!(mgmt_unit.exists());
    let agent = b.host.agent.clone().unwrap().uid;
    assert_ne!(agent, 986);
    let want = format!(
        "[Service]\nExecStart={}\nUser=nvstx-cp020\nGroup=nvstx-cp020\nEnvironment=NVSTX_PROVIDER_RELEASE_DIGEST={}\n\
         Environment=NVSTX_PROVIDER_HOST_UID=986\nEnvironment=NVSTX_CP020_FAST_ADDR=10.9.1.2:7446\n\
         Environment=NVSTX_PROVIDER_AGENT_UID={agent}\n\
         Sockets=nv-stx-provider@cp-020.socket nv-stx-provider-mgmt@cp-020.socket\n\
         [Unit]\nRequires=nv-stx-provider-mgmt@cp-020.socket\nAfter=nv-stx-provider-mgmt@cp-020.socket\n",
        exec_start_of(&b, &format!("bin/{EP20}")),
        b.name
    );
    assert_eq!(r.service_dropin_at_start, [Some(want.clone())]);
    assert_eq!(
        std::fs::read_to_string(dropin(&b, row.service)).unwrap(),
        want
    );
    assert_eq!(
        std::fs::read_to_string(dropin(&b, row.socket)).unwrap(),
        "[Socket]\nSocketUser=nvstx-cp020\nSocketGroup=nvstx-lb\n"
    );
    let unit = std::fs::read_to_string(
        b.dir
            .join("usr/local/lib/systemd/system/nv-stx-provider-mgmt@cp-020.socket"),
    )
    .unwrap();
    assert!(
        unit.contains("\nSocketUser=nvstx-cp020\nSocketGroup=nvstx-agent\n"),
        "{unit}"
    );
    assert!(
        unit.contains("\nListenStream=/run/nv-stx/provider-mgmt/%i/mgmt.sock\n"),
        "{unit}"
    );
    // a stopped management socket unlinks its file, like the nvpv/1 template's (no stale socket in /run)
    assert!(unit.contains("\nRemoveOnStop=yes\n"), "{unit}");
    assert!(unit.contains("\nSocketMode=0660\n"), "{unit}");
    assert!(!unit.contains("[Install]"), "{unit}");
    assert_eq!(result(&b)["outcome"], "executed");
}

/// cp-020's entrypoint, spelled out.
const EP20: &str = "nv-stx-cp-020-rack-telemetry";

/// A journal-decided cp-020 bed in the state an older helper leaves after installing it (plugin first, then core): its
/// activating then active `0x8032` records and its release's provider entrypoint, no management unit file and no
/// `nvstx-cp020` account, only nvstx-lb's (uid 986). node.toml is the bed's [`NODE`] (bind 10.9.1.2:7443, no hosted).
fn cp020_journal_bed() -> Bed {
    let b = bed_of(
        None,
        &manifest("provider", "product-service-provider", EP20, &files(EP20)),
    );
    accounts(
        &b.dir,
        &format!("{CP023_PW}\nnvstx-lb:x:986:986:x:/nonexistent:/usr/sbin/nologin\n"),
        &format!("{CP023_GR}\nnvstx-lb:x:986:\n"),
    );
    let mgmt_unit = b
        .dir
        .join("usr/local/lib/systemd/system/nv-stx-provider-mgmt@cp-020.socket");
    assert!(
        !mgmt_unit.exists(),
        "the older helper wrote no management unit"
    );
    let exe = b.state.join(format!("releases/{}/bin/{EP20}", b.name));
    std::fs::write(&exe, b"exe").unwrap();
    mode(&exe, 0o555);
    let inst = b.state.join("installations/cp-020");
    std::fs::create_dir_all(&inst).unwrap();
    mode(&inst, 0o755);
    std::os::unix::fs::symlink(format!("../../releases/{}", b.name), inst.join("active")).unwrap();
    write_journal(
        &b,
        &[(
            1,
            [
                header(1),
                mode_record(2, EPOCH, 1),
                install_of(3, "cp-020", b.digest.0, InstallationState::Activating),
                install_of(ACTIVE_SEQ, "cp-020", b.digest.0, InstallationState::Active),
            ]
            .concat(),
        )],
    );
    b
}

/// S4.21 (XO decision (b)): cp-020's journal-decided Start writes `NVSTX_CP020_FAST_ADDR` into its `50-nv-stx.conf`
/// service drop-in from node.toml, never as start authority.
/// - ALLOW: a node.toml whose first `[management] bind` is 10.20.30.40:7443 renders
///   `NVSTX_CP020_FAST_ADDR=10.20.30.40:7446`, the IP with SEAM-12 §3.3 row 0x0013 `lb.telemetry.wt`'s port, in
///   `[Service]`; the value round-trips through CP-020's own parser (`fast::listen_addr`) to that address and to the
///   port CP-020 reads from the registry (`fast::default_port`).
/// - DENY: node.toml absent, with a wildcard bind (0.0.0.0, `::`) or with no `[management]` renders no such line, and
///   the Start still executes with the drop-in otherwise unchanged.
#[test]
fn s421_cp020_start_writes_the_fast_addr_from_node_toml_or_no_line() {
    use nv_stx_cp_020_rack_telemetry::fast;
    const HEAD: &str = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"bf-1\"\n";
    let cases: [(Option<String>, Option<&str>); 5] = [
        (
            Some(format!(
                "{HEAD}[management]\nbind = [\"10.20.30.40:7443\", \"10.9.1.2:7443\"]\ninterface = \"oob_net0\"\n"
            )),
            Some("10.20.30.40:7446"),
        ),
        (None, None),
        (
            Some(format!(
                "{HEAD}[management]\nbind = [\"0.0.0.0:7443\"]\ninterface = \"oob_net0\"\n"
            )),
            None,
        ),
        (
            Some(format!(
                "{HEAD}[management]\nbind = [\"[::]:7443\"]\ninterface = \"oob_net0\"\n"
            )),
            None,
        ),
        (Some(HEAD.to_owned()), None),
    ];
    let row = &INTERIM_PROVIDER_UNITS[2];
    assert_eq!(row.fast_listener, Some(fast::LISTENER_NAME));
    for (node, want) in cases {
        let b = cp020_journal_bed();
        let path = b.dir.join("etc/nv-stx/node.toml");
        match &node {
            Some(text) => std::fs::write(&path, text).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        put(
            &b,
            &request(
                row.socket,
                "start",
                &b.digest.to_string(),
                EPOCH,
                ACTIVE_SEQ,
            ),
        );
        let mut r = Rec {
            service_dropin: dropin(&b, row.service),
            accounts_root: Some(b.dir.clone()),
            ..rec(&b)
        };
        assert_eq!(run(&b, &mut r), Ok(Done::Executed), "{node:?}");
        assert_eq!(result(&b)["outcome"], "executed", "{node:?}");
        let text = std::fs::read_to_string(dropin(&b, row.service)).unwrap();
        assert_eq!(r.service_dropin_at_start, [Some(text.clone())], "{node:?}");
        let values: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix("Environment=NVSTX_CP020_FAST_ADDR="))
            .collect();
        let agent = b.host.agent.clone().unwrap().uid;
        let fast_line = want.map_or(String::new(), |v| {
            format!("Environment=NVSTX_CP020_FAST_ADDR={v}\n")
        });
        assert_eq!(
            text,
            format!(
                "[Service]\nExecStart={}\nUser=nvstx-cp020\nGroup=nvstx-cp020\nEnvironment=NVSTX_PROVIDER_RELEASE_DIGEST={}\n\
                 Environment=NVSTX_PROVIDER_HOST_UID=986\n{fast_line}Environment=NVSTX_PROVIDER_AGENT_UID={agent}\n\
                 Sockets=nv-stx-provider@cp-020.socket nv-stx-provider-mgmt@cp-020.socket\n\
                 [Unit]\nRequires=nv-stx-provider-mgmt@cp-020.socket\nAfter=nv-stx-provider-mgmt@cp-020.socket\n",
                exec_start_of(&b, &format!("bin/{EP20}")),
                b.name
            ),
            "{node:?}"
        );
        match want {
            Some(v) => {
                assert_eq!(values, [v], "{node:?}");
                let addr = fast::listen_addr(values[0]).unwrap();
                assert_eq!(
                    addr,
                    "10.20.30.40:7446".parse::<std::net::SocketAddr>().unwrap()
                );
                assert_eq!(Some(addr.port()), fast::default_port());
                // the line sits in [Service], before [Unit]
                assert!(text.find("NVSTX_CP020_FAST_ADDR").unwrap() < text.find("[Unit]").unwrap());
            }
            None => assert!(values.is_empty(), "{node:?}: {text}"),
        }
    }
}

/// S2.2 5d-b-1 ALLOW: Stop on a latest record that is not active (removed, failed, revoked, activating) stops the
/// socket then the service and writes no drop-in. It needs neither node.toml, nor the admitted release, nor the epoch.
#[test]
fn s22_5db1_allow_stop_on_a_latest_record_that_is_not_active() {
    for (state, hosted) in [
        (InstallationState::Removed, None),
        (InstallationState::Failed, Some("[]")),
        (InstallationState::Revoked, Some("[\"cp-023\"]")),
        (InstallationState::Activating, None),
    ] {
        let b = bed_with(hosted);
        write_journal(
            &b,
            &[(1, [journal(&b, EPOCH), install(&b, 5, state)].concat())],
        );
        std::fs::remove_file(b.state.join("installations/cp-023/active")).unwrap();
        put(
            &b,
            &request(SOCKET, "stop", &format!("sha256:{}", "ab".repeat(32)), 9, 5),
        );
        let mut r = rec(&b);
        assert_eq!(run(&b, &mut r), Ok(Done::Executed), "{state:?}");
        assert_eq!(
            r.calls,
            [Call::StopSocket(cp023()), Call::StopService(cp023())]
        );
        assert_eq!(
            Call::StopSocket(cp023()).argv(),
            ["/usr/bin/systemctl", "stop", SOCKET]
        );
        assert_eq!(
            Call::StopService(cp023()).argv(),
            ["/usr/bin/systemctl", "stop", SERVICE]
        );
        assert_eq!(r.drained_when_called, [true, true]);
        assert!(!dropin(&b, SERVICE).exists());
        assert!(!dropin(&b, SOCKET).exists());
        assert_eq!(result(&b)["outcome"], "executed");
    }
}

/// S2.2 5d-b, the XO ruling (disabled stops), on the helper's own reading (A2). ALLOW: a Stop bound to the current
/// installation's desired-disabled record (`0x8032` payload version 2, seq 5) stops the socket then the service.
/// DENY: a Start bound to it is refused (active but not enabled). ALLOW: after the enable record (seq 6), a Start
/// bound to it executes, and a Stop bound to the disable record is refused as superseded.
#[test]
fn s22_5db_a_stop_on_a_desired_disabled_record_executes_and_an_enable_starts() {
    let disabled = |b: &Bed| InstallationRecord {
        desired: irec::DesiredState::Disabled,
        ..record_of(0x17, 1, "cp-023", b.digest.0, InstallationState::Active)
    };
    let b = bed();
    write_journal(
        &b,
        &[(
            1,
            [journal(&b, EPOCH), install_rec(5, &disabled(&b))].concat(),
        )],
    );
    put(
        &b,
        &request(SOCKET, "stop", &b.digest.to_string(), EPOCH, 5),
    );
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(
        r.calls,
        [Call::StopSocket(cp023()), Call::StopService(cp023())]
    );
    let b = bed();
    write_journal(
        &b,
        &[(
            1,
            [journal(&b, EPOCH), install_rec(5, &disabled(&b))].concat(),
        )],
    );
    put(
        &b,
        &request(SOCKET, "start", &b.digest.to_string(), EPOCH, 5),
    );
    denied(&b, "active but not enabled");
    let enabled = |b: &Bed| {
        [
            journal(b, EPOCH),
            install_rec(5, &disabled(b)),
            install(b, 6, InstallationState::Active),
        ]
        .concat()
    };
    let b = bed();
    write_journal(&b, &[(1, enabled(&b))]);
    put(
        &b,
        &request(SOCKET, "start", &b.digest.to_string(), EPOCH, 6),
    );
    assert_eq!(run(&b, &mut rec(&b)), Ok(Done::Executed));
    let b = bed();
    write_journal(&b, &[(1, enabled(&b))]);
    put(
        &b,
        &request(SOCKET, "stop", &b.digest.to_string(), EPOCH, 5),
    );
    denied(&b, "superseded by the record at seq 6");
}

/// After a Start, a removal record and a Stop at its seq leave both drop-ins byte for byte.
#[test]
fn ct_dep_40_stop_keeps_existing_drop_ins() {
    let b = bed();
    put(&b, &start(&b));
    assert_eq!(run(&b, &mut rec(&b)), Ok(Done::Executed));
    let before: Vec<Vec<u8>> = [SERVICE, SOCKET]
        .iter()
        .map(|u| std::fs::read(dropin(&b, u)).unwrap())
        .collect();
    write_journal(
        &b,
        &[(
            1,
            [
                journal(&b, EPOCH),
                install(&b, 5, InstallationState::Removed),
            ]
            .concat(),
        )],
    );
    let mut v = request(SOCKET, "stop", &b.digest.to_string(), EPOCH, 5);
    v["request_id"] = serde_json::json!("op_01h00000000000000000000002");
    put_bytes(
        &b,
        "op_01h00000000000000000000002.json",
        &serde_json::to_vec(&v).unwrap(),
        0o600,
    );
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(
        r.calls,
        [Call::StopSocket(cp023()), Call::StopService(cp023())]
    );
    let after: Vec<Vec<u8>> = [SERVICE, SOCKET]
        .iter()
        .map(|u| std::fs::read(dropin(&b, u)).unwrap())
        .collect();
    assert_eq!(before, after);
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
            (
                3,
                [
                    header(3),
                    mode_record(4, 5, 1),
                    install(&b, 5, InstallationState::Active),
                ]
                .concat(),
            ),
        ],
    );
    assert_eq!(read_journal_epoch(&b.host).unwrap().get(), 5);
    put(&b, &request(SOCKET, "start", &b.digest.to_string(), 5, 5));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(cp023())]);
    assert_eq!(result(&b)["outcome"], "executed");

    let b = bed();
    write_journal(&b, &[(1, [header(1), other_record(2)].concat())]);
    assert_eq!(read_journal_epoch(&b.host), Ok(DevelopmentEpoch::FIRST));
}

/// S2.3 (the core updater's authority): the `0x8041` record a request's `journal_seq` names is read from the frame at
/// that seq; a seq holding another record type or no frame is `None`; a damaged `0x8041` payload is refused.
#[test]
fn the_core_upgrade_record_at_a_journal_seq_is_read_whole() {
    use nv_stx_config::upgrade_record::{
        self as urec, CheckResult, Drain, PlanCheckRecord, StateCode,
    };
    let r = CoreUpgradeRecord {
        upgrade_id: "op_01h00000000000000000000002".parse().unwrap(),
        to_digest: [9; 32],
        from_digest: [0; 32],
        expected_core_generation: 0,
        expected_config_generation: 0,
        expected_development_epoch: std::num::NonZeroU64::new(5).unwrap(),
        state: StateCode::Started,
        dep_code: None,
        drain: Drain::NotRequired,
        checks: std::array::from_fn(|_| PlanCheckRecord {
            result: CheckResult::Pass,
            detail: None,
        }),
        loaded_digest_after_restart: None,
    };
    let frame = |seq: u64, payload: Vec<u8>| {
        encode(
            seq,
            FLAG_BATCH_START | FLAG_BATCH_END,
            urec::RECORD_TYPE,
            urec::PAYLOAD_VERSION,
            payload,
        )
    };
    let b = bed();
    write_journal(
        &b,
        &[(
            1,
            [
                header(1),
                mode_record(2, 5, 1),
                frame(3, urec::encode(&r).unwrap()),
            ]
            .concat(),
        )],
    );
    let j = read_host_journal(&b.host).unwrap();
    assert_eq!(j.epoch().unwrap().get(), 5);
    assert_eq!(j.core_upgrade_at(3), Ok(Some(r)));
    assert_eq!(j.core_upgrade_at(2), Ok(None), "seq 2 is the 0x8050 record");
    assert_eq!(j.core_upgrade_at(9), Ok(None), "no frame at seq 9");

    let b = bed();
    write_journal(
        &b,
        &[(
            1,
            [header(1), mode_record(2, 5, 1), frame(3, vec![0xa1, 0x63])].concat(),
        )],
    );
    let e = read_host_journal(&b.host)
        .unwrap()
        .core_upgrade_at(3)
        .unwrap_err();
    assert!(
        !e.transient && e.detail.contains("0x8041 record at seq 3"),
        "{}",
        e.detail
    );
}

// DENY: the unit and the record

/// S2.2 5d-b-1 DENY: a hostable unit that is not the instance of the record at `journal_seq` (cp-020 against cp-023's
/// record, with a cp-020 record in the journal so the journal decides cp-020), for Start and Stop. cp-020 has a
/// compiled unit row (its management socket), so its unit passes the unit rule and is refused by the record binding,
/// the expectation from before the merge with #1808. cp-005, hostable with no row, is still refused by the unit rule
/// (S4.22 gave cp-006 a row).
#[test]
fn s22_5db1_deny_a_unit_that_is_not_the_records_instance() {
    for op in ["start", "stop"] {
        let b = bed();
        write_journal(
            &b,
            &[(
                1,
                [
                    journal(&b, EPOCH),
                    install_of(5, "cp-020", b.digest.0, InstallationState::Active),
                ]
                .concat(),
            )],
        );
        put(
            &b,
            &request(
                "nv-stx-provider@cp-020.socket",
                op,
                &b.digest.to_string(),
                EPOCH,
                ACTIVE_SEQ,
            ),
        );
        denied(&b, "unit instance cp-020 is not the instance cp-023");
        assert!(
            !b.dir
                .join("usr/local/lib/systemd/system/nv-stx-provider-mgmt@cp-020.socket")
                .exists()
        );
        let b = bed();
        put(
            &b,
            &request(
                "nv-stx-provider@cp-005.socket",
                op,
                &b.digest.to_string(),
                EPOCH,
                ACTIVE_SEQ,
            ),
        );
        denied(&b, "is not a provider socket the helper may control");
    }
    // a cp-020 record at the seq does not let the cp-023 unit act either
    let b = bed();
    write_journal(
        &b,
        &[(
            1,
            [
                journal(&b, EPOCH),
                install_of(5, "cp-020", b.digest.0, InstallationState::Active),
            ]
            .concat(),
        )],
    );
    put(
        &b,
        &request(SOCKET, "start", &b.digest.to_string(), EPOCH, 5),
    );
    denied(&b, "unit instance cp-023 is not the instance cp-020");
}

/// S2.2 5d-b-1 DENY: a non-template unit, the template itself, a `root` or unknown instance, the service, another
/// template: none is `nv-stx-provider@<hostable>.socket`.
#[test]
fn s22_5db1_deny_a_non_template_or_root_unit() {
    for unit in [
        "nv-stx-agent.service",
        "nv-stx-helper.service",
        "nv-stx-updater.service",
        "nv-stx-provider@.socket",
        "nv-stx-provider@root.socket",
        "nv-stx-provider@cp-005.socket",
        SERVICE,
        "nv-stx-provider-mgmt@cp-020.socket",
    ] {
        for op in ["start", "stop"] {
            let b = bed();
            put(
                &b,
                &request(unit, op, &b.digest.to_string(), EPOCH, ACTIVE_SEQ),
            );
            denied(&b, "is not nv-stx-provider@<instance>.socket");
        }
    }
}

/// S2.2 5d-b-1 DENY: Start on a record that is not active (activating, failed, removed, revoked).
#[test]
fn s22_5db1_deny_start_on_a_record_that_is_not_active() {
    for state in [
        InstallationState::Activating,
        InstallationState::Failed,
        InstallationState::Removed,
        InstallationState::Revoked,
    ] {
        let b = bed();
        write_journal(
            &b,
            &[(1, [journal(&b, EPOCH), install(&b, 5, state)].concat())],
        );
        put(
            &b,
            &request(SOCKET, "start", &b.digest.to_string(), EPOCH, 5),
        );
        denied(&b, &format!("the record at seq 5 is {}", state.name()));
    }
}

/// The merged rule (#1931 with #1808), condition (a), DENY: node.toml's `[providers] hosted` names cp-023, but the
/// journal holds cp-023's `0x8032` records, so the record binding decides and node.toml's fallback never applies. A
/// Start bound to a deciding record that is revoked, or active but desired disabled, is refused with no systemctl
/// call; so is a Start bound the way #1808's start producer binds it (the journal's last committed seq, here a frame of
/// another type). PRESERVE: the same hosted bed whose deciding record is active and enabled starts.
#[test]
fn merged_rule_deny_start_of_a_hosted_instance_whose_record_is_revoked_or_disabled() {
    let hosted = Some("[\"cp-023\"]");
    // cp-023's deciding record at seq 5: revoked, or active but desired disabled
    let record = |b: &Bed, revoked: bool| -> Vec<u8> {
        if revoked {
            install(b, 5, InstallationState::Revoked)
        } else {
            install_rec(
                5,
                &InstallationRecord {
                    desired: irec::DesiredState::Disabled,
                    ..record_of(0x17, 1, "cp-023", b.digest.0, InstallationState::Active)
                },
            )
        }
    };
    for (revoked, cause) in [
        (
            true,
            format!(
                "the record at seq 5 is {}",
                InstallationState::Revoked.name()
            ),
        ),
        (false, "active but not enabled".to_owned()),
    ] {
        let record = |b: &Bed| record(b, revoked);
        let b = bed_with(hosted);
        write_journal(&b, &[(1, [journal(&b, EPOCH), record(&b)].concat())]);
        put(
            &b,
            &request(SOCKET, "start", &b.digest.to_string(), EPOCH, 5),
        );
        denied(&b, &cause);
        // #1808's binding (the last committed seq, a frame of another type): the record binding still refuses it
        let b = bed_with(hosted);
        write_journal(
            &b,
            &[(
                1,
                [journal(&b, EPOCH), record(&b), other_record(6)].concat(),
            )],
        );
        put(
            &b,
            &request(SOCKET, "start", &b.digest.to_string(), EPOCH, 6),
        );
        denied(&b, "journal_seq 6 names no 0x8032 installation record");
    }
    // PRESERVE: hosted, and the deciding record active and enabled
    let b = bed_with(hosted);
    put(&b, &start(&b));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(cp023())]);
}

/// S2.2 5d-b-1 DENY: a version-2 `0x8032` frame that is not a desired-disabled record (a version-1 payload, no key 8)
/// is not read by this helper as enabled: the whole read fails closed for Start. Stop on the same journal passes (a
/// provider can always be stopped; [`s22_5db1_allow_stop_with_an_unreadable_journal`]).
#[test]
fn s22_5db1_deny_a_desired_disabled_record_fails_closed() {
    for op in ["start", "stop"] {
        let b = bed();
        // the version-1 payload under payload_version 2, framed by the encoder (its CRC is the encoder's)
        let r = record_of(0x17, 1, "cp-023", b.digest.0, InstallationState::Active);
        let v2 = encode(
            5,
            FLAG_BATCH_START | FLAG_BATCH_END,
            irec::RECORD_TYPE,
            2,
            irec::encode(&r).unwrap(),
        );
        write_journal(&b, &[(1, [journal(&b, EPOCH), v2].concat())]);
        put(
            &b,
            &request(SOCKET, op, &b.digest.to_string(), EPOCH, ACTIVE_SEQ),
        );
        if op == "start" {
            denied(&b, "`desired` (key 8) is valid only in payload_version 2");
        } else {
            let mut r = rec(&b);
            assert_eq!(run(&b, &mut r), Ok(Done::Executed));
            assert_eq!(
                r.calls,
                [Call::StopSocket(cp023()), Call::StopService(cp023())]
            );
        }
    }
}

/// S2.2 5d-b-1 A2 DENY: a Start whose record was superseded after it was queued (a removal appended at seq 5) is
/// refused at the old seq; Stop at a superseded seq too. PRESERVE: the same Start before the removal starts.
#[test]
fn s22_5db1_deny_start_whose_record_was_superseded() {
    let b = bed();
    put(&b, &start(&b));
    assert_eq!(run(&b, &mut rec(&b)), Ok(Done::Executed));
    for (later, op) in [
        (InstallationState::Removed, "start"),
        (InstallationState::Activating, "start"),
        (InstallationState::Removed, "stop"),
    ] {
        let b = bed();
        write_journal(
            &b,
            &[(1, [journal(&b, EPOCH), install(&b, 5, later)].concat())],
        );
        put(
            &b,
            &request(SOCKET, op, &b.digest.to_string(), EPOCH, ACTIVE_SEQ),
        );
        denied(
            &b,
            "the 0x8032 record at journal_seq 4 is superseded by the record at seq 5",
        );
    }
    // a newer active record (the next generation) also supersedes the old seq
    let b = bed();
    write_journal(
        &b,
        &[(
            1,
            [
                journal(&b, EPOCH),
                install(&b, 5, InstallationState::Active),
            ]
            .concat(),
        )],
    );
    put(&b, &start(&b));
    denied(&b, "superseded by the record at seq 5");
}

/// S2.2 5d-b, two installations on one instance: A (`0x17`, generation 1, active at seq 4) is replaced by B (`0xb2`,
/// generation 2, active at seq 5), then A is disabled (seq 6) and removed (seq 7), so A's records are the newest.
/// ALLOW: a Start bound to B's active record executes: A's newer records never supersede it. DENY: a Stop bound to A's
/// removal, or to B's active record, is refused. Mirror: B revoked (seq 7), then A's removal at seq 8 newest, a Stop
/// bound to B's revoked record executes, and one bound to A's removal is refused.
#[test]
fn s22_5db_a_replaced_installations_records_never_supersede_the_current_one() {
    use InstallationState::{Active, Revoked};
    let a = |b: &Bed| record_of(0x17, 1, "cp-023", b.digest.0, Active);
    let b_of = |b: &Bed, state| record_of(0xb2, 2, "cp-023", b.digest.0, state);
    let a_disabled = |b: &Bed| InstallationRecord {
        desired: irec::DesiredState::Disabled,
        ..a(b)
    };
    let a_removed = |b: &Bed| InstallationRecord {
        state: InstallationState::Removed,
        removal: Some(irec::Removal {
            by: nv_stx_types::id::PrincipalId::from_bytes([7; 16]).unwrap(),
            key: "ik_install_remove_01".to_owned(),
            teardown: irec::Teardown::Cancel,
            prior: Active,
        }),
        ..a(b)
    };
    let replaced = |b: &Bed| {
        [
            journal(b, EPOCH),
            install_rec(5, &b_of(b, Active)),
            install_rec(6, &a_disabled(b)),
            install_rec(7, &a_removed(b)),
        ]
        .concat()
    };
    let b = bed();
    write_journal(&b, &[(1, replaced(&b))]);
    put(
        &b,
        &request(SOCKET, "start", &b.digest.to_string(), EPOCH, 5),
    );
    assert_eq!(run(&b, &mut rec(&b)), Ok(Done::Executed));
    for (seq, cause) in [
        (7, "superseded by the record at seq 5"),
        (5, "is active and enabled"),
    ] {
        let b = bed();
        write_journal(&b, &[(1, replaced(&b))]);
        put(
            &b,
            &request(SOCKET, "stop", &b.digest.to_string(), EPOCH, seq),
        );
        denied(&b, cause);
    }
    // mirror: the current installation B revoked, then A removed (the newest record)
    let revoked = |b: &Bed| {
        [
            journal(b, EPOCH),
            install_rec(5, &b_of(b, Active)),
            install_rec(6, &a_disabled(b)),
            install_rec(7, &b_of(b, Revoked)),
            install_rec(8, &a_removed(b)),
        ]
        .concat()
    };
    let b = bed();
    write_journal(&b, &[(1, revoked(&b))]);
    put(
        &b,
        &request(SOCKET, "stop", &b.digest.to_string(), EPOCH, 7),
    );
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(
        r.calls,
        [Call::StopSocket(cp023()), Call::StopService(cp023())]
    );
    let b = bed();
    write_journal(&b, &[(1, revoked(&b))]);
    put(
        &b,
        &request(SOCKET, "stop", &b.digest.to_string(), EPOCH, 8),
    );
    denied(&b, "superseded by the record at seq 7");
}

/// S2.2 5d-b-1 DENY: a `journal_seq` that names no frame, or a frame of another type (the header, the `0x8050`
/// record), names no installation record.
#[test]
fn s22_5db1_deny_a_missing_or_foreign_journal_seq() {
    for seq in [99, 1, 2] {
        for op in ["start", "stop"] {
            let b = bed();
            put(&b, &request(SOCKET, op, &b.digest.to_string(), EPOCH, seq));
            denied(
                &b,
                &format!("journal_seq {seq} names no 0x8032 installation record"),
            );
        }
    }
}

/// S2.2 5d-b-1 DENY: Stop while the latest record is active and enabled (the provider is meant to run).
#[test]
fn s22_5db1_deny_stop_while_the_latest_record_is_active() {
    let b = bed();
    put(
        &b,
        &request(SOCKET, "stop", &b.digest.to_string(), EPOCH, ACTIVE_SEQ),
    );
    denied(&b, "is active and enabled");
}

/// DENY: an instance token on a provider unit, and every op but start and stop.
#[test]
fn s22_5db1_deny_an_instance_token_or_another_op() {
    let b = bed();
    let mut v = start(&b);
    // a well-formed §3.7 token (the parser refuses any other), still refused for a provider unit
    v["action"]["instance_token"] = serde_json::json!("5e".repeat(32));
    put(&b, &v);
    denied(&b, "instance_token");
    for op in ["restart", "reload", "reload_dropins"] {
        let b = bed();
        put(
            &b,
            &request(SOCKET, op, &b.digest.to_string(), EPOCH, ACTIVE_SEQ),
        );
        denied(&b, "is not start or stop");
    }
}

// DENY: the release and ExecStart= (A3)

/// DENY: `expected_release` other than the record's artifact, and a record whose artifact is not the admitted
/// release.
#[test]
fn ct_dep_40_a_release_other_than_the_records_or_the_admitted_one_is_refused() {
    let b = bed();
    put(
        &b,
        &request(
            SOCKET,
            "start",
            &format!("sha256:{}", "ab".repeat(32)),
            EPOCH,
            ACTIVE_SEQ,
        ),
    );
    denied(&b, "is not the release of the 0x8032 record at seq 4");
    // the record and the request agree on a release, but the active link names another
    let b = bed();
    let other = [0xab; 32];
    write_journal(
        &b,
        &[(
            1,
            [
                journal(&b, EPOCH),
                install_of(5, "cp-023", other, InstallationState::Active),
            ]
            .concat(),
        )],
    );
    put(
        &b,
        &request(
            SOCKET,
            "start",
            &format!("sha256:{}", "ab".repeat(32)),
            EPOCH,
            5,
        ),
    );
    denied(&b, "is not the admitted release");
}

/// S2.2 5d-b-1 A3 DENY: a provider entrypoint that leaves the release tree. The manifest's service entrypoint is
/// `bin/provider-main` (the interim `bin/nv-stx-cp-023-admin` stays a regular `tool`, so the admitted-release walk
/// passes and only the `ExecStart=` derivation sees the escape): a symlink out of the tree, a symlink inside it, and a
/// symlinked directory on the way are each refused; a missing file is refused. A regular `bin/sub/provider-main` in
/// place passes A3, but since the merge with #1808 the drop-in is rendered by the compiled row, whose `ExecStart=` is
/// `bin/nv-stx-cp-023-admin`, so that Start is refused as not the row's entrypoint (the expectation this merge
/// changed: it executed with `ExecStart=` naming `bin/sub/provider-main`).
#[test]
fn s22_5db1_deny_an_entrypoint_outside_the_release_tree() {
    let m = remanifest(&provider_manifest(), |v| {
        v["entrypoints"] = serde_json::json!([
            {"name": EP, "path": format!("bin/{EP}"), "kind": "tool"},
            {"name": "provider-main", "path": "bin/sub/provider-main", "kind": "service"}
        ]);
        v["files"].as_array_mut().unwrap().push(serde_json::json!({
            "path": "bin/sub/provider-main", "size": 3,
            "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "mode": "0555",
            "encoding": "none"}));
    });
    let place = |b: &Bed| {
        let sub = b.state.join(format!("releases/{}/bin/sub", b.name));
        std::fs::create_dir_all(&sub).unwrap();
        mode(&sub, 0o755);
        sub
    };
    // the regular file in place passes A3, but it is not the compiled row's entrypoint, which the drop-in would name
    let b = bed_of(None, &m);
    let sub = place(&b);
    std::fs::write(sub.join("provider-main"), b"abc").unwrap();
    mode(&sub.join("provider-main"), 0o555);
    put(&b, &start(&b));
    denied(
        &b,
        &format!(
            "the release's provider entrypoint {} is not {}",
            exec_start_of(&b, "bin/sub/provider-main"),
            exec_start_of(&b, &format!("bin/{EP}"))
        ),
    );
    // DENY: a symlink out of the tree, and one to a file inside it: seen as a symlink, never followed
    for target in ["/bin/true".to_owned(), "../nv-stx-cp-023-admin".to_owned()] {
        let b = bed_of(None, &m);
        let sub = place(&b);
        std::os::unix::fs::symlink(&target, sub.join("provider-main")).unwrap();
        put(&b, &start(&b));
        denied(&b, "is a symlink in releases/");
    }
    // DENY: the directory on the way is a symlink to a directory outside the tree
    let b = bed_of(None, &m);
    let outside = b.dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("provider-main"), b"abc").unwrap();
    mode(&outside.join("provider-main"), 0o555);
    std::os::unix::fs::symlink(
        &outside,
        b.state.join(format!("releases/{}/bin/sub", b.name)),
    )
    .unwrap();
    put(&b, &start(&b));
    denied(&b, "leaves releases/");
    // DENY: the file is not in the installed tree
    let b = bed_of(None, &m);
    place(&b);
    put(&b, &start(&b));
    denied(&b, "is missing from releases/");
    // DENY: in the tree, but writable by others
    let b = bed_of(None, &m);
    let sub = place(&b);
    std::fs::write(sub.join("provider-main"), b"abc").unwrap();
    mode(&sub.join("provider-main"), 0o777);
    put(&b, &start(&b));
    denied(&b, "is not a root-owned 0555 regular file");
}

/// S2.2 5d-b-1 A3 DENY: no provider entrypoint (only a `tool`), two of them, one outside `bin/`, and one outside the
/// closed charset (a `+` the manifest admits but systemd would read as a prefix elsewhere).
#[test]
fn s22_5db1_deny_a_missing_or_ambiguous_provider_entrypoint() {
    let tool = remanifest(&provider_manifest(), |v| {
        v["entrypoints"][0]["kind"] = serde_json::json!("tool");
    });
    let b = bed_of(None, &tool);
    put(&b, &start(&b));
    denied(&b, "has 0 service entrypoints");
    let two = remanifest(&provider_manifest(), |v| {
        let e = v["entrypoints"][0].clone();
        let mut e2 = e.clone();
        e2["name"] = serde_json::json!("second");
        v["entrypoints"] = serde_json::json!([e, e2]);
    });
    let b = bed_of(None, &two);
    put(&b, &start(&b));
    denied(&b, "has 2 service entrypoints");
    // only a bin/ entrypoint, never one under lib/ or elsewhere in the tree (SEAM-16 §3.6.1, nv-stx6's ack)
    for (path, cause) in [
        ("lib/deep/run", "is not bin/<"),
        ("share/run", "is not bin/<"),
        ("run", "is not bin/<"),
        ("bin/nv+x", "is not bin/<"),
    ] {
        let m = remanifest(&provider_manifest(), |v| {
            v["entrypoints"] = serde_json::json!([
                {"name": EP, "path": format!("bin/{EP}"), "kind": "tool"},
                {"name": "p", "path": path, "kind": "service"}
            ]);
            v["files"].as_array_mut().unwrap().push(serde_json::json!({
                "path": path, "size": 3,
                "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "mode": "0555",
                "encoding": "none"}));
        });
        let b = bed_of(None, &m);
        put(&b, &start(&b));
        denied(&b, cause);
    }
}

/// A Start refused before any drop-in was rendered: the `code`, a detail naming `cause`, zero calls, no drop-in, a
/// consumed queue.
fn refused_before_rendering(b: &Bed, code: &str, cause: &str) {
    let mut r = rec(b);
    let e = run(b, &mut r).unwrap_err();
    assert_eq!(e.code, code, "{}", e.detail);
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    assert_eq!(result(b)["outcome"], "refused");
    assert!(!dropin(b, SERVICE).exists());
    assert!(!dropin(b, SOCKET).exists());
    assert!(
        std::fs::read_dir(queue_dir(b)).unwrap().next().is_none(),
        "the queue was not consumed"
    );
}

/// S2.2 5d-b-1 A3 DENY (SEAM-16 §3.6.1, nv-stx6's ack): a `bin/` service entrypoint that the release's `files[]` does
/// not list is refused before rendering, though the file is laid out 0555 under `bin/`. The staged manifest's own
/// step-3 references refuse it first (`DEP_MANIFEST_UNKNOWN_REQUIRED`); the helper's own check is
/// `exec_start::tests::s22_5db1_deny_an_entrypoint_not_listed_in_files`.
#[test]
fn s22_5db1_deny_an_entrypoint_not_listed_in_files() {
    let m = remanifest(&provider_manifest(), |v| {
        v["entrypoints"] = serde_json::json!([
            {"name": EP, "path": format!("bin/{EP}"), "kind": "tool"},
            {"name": "p", "path": "bin/unlisted", "kind": "service"}
        ]);
    });
    let b = bed_of(None, &m);
    let bin = b.state.join(format!("releases/{}/bin", b.name));
    std::fs::copy(bin.join(EP), bin.join("unlisted")).unwrap();
    put(&b, &start(&b));
    refused_before_rendering(
        &b,
        "DEP_MANIFEST_UNKNOWN_REQUIRED",
        "is not listed in files",
    );
}

/// S2.2 5d-b-1 A3 DENY (SEAM-16 §3.6.1): a `bin/` service entrypoint listed in `files[]` with a mode other than 0555
/// is refused before rendering. As above, the manifest's step-3 references refuse it first; the helper's own check is
/// `exec_start::tests::s22_5db1_deny_an_entrypoint_listed_with_a_mode_other_than_0555`.
#[test]
fn s22_5db1_deny_an_entrypoint_listed_with_a_mode_other_than_0555() {
    let m = remanifest(&provider_manifest(), |v| {
        for f in v["files"].as_array_mut().unwrap() {
            if f["path"] == format!("bin/{EP}") {
                f["mode"] = serde_json::json!("0444");
            }
        }
    });
    let b = bed_of(None, &m);
    put(&b, &start(&b));
    refused_before_rendering(&b, "DEP_MANIFEST_UNKNOWN_REQUIRED", "is not 0555");
}

/// S2.2 5d-b-1 A3 DENY: the request can carry no entrypoint, path or argument: any such member is refused before it
/// is read, and nothing runs.
#[test]
fn s22_5db1_deny_a_request_carrying_an_entrypoint() {
    for (member, value) in [
        ("entrypoint", serde_json::json!("/bin/sh")),
        ("exec_start", serde_json::json!("/bin/sh -c id")),
        ("path", serde_json::json!("bin/nv-stx-cp-023-admin")),
        ("args", serde_json::json!(["--x"])),
    ] {
        let b = bed();
        let mut v = start(&b);
        v["action"][member] = value;
        put(&b, &v);
        denied_unparsed(&b);
        assert!(!dropin(&b, SERVICE).exists());
    }
}

/// DENY: a staged manifest whose bytes are not the record's release is refused (the manifest is bound to the digest).
#[test]
fn s22_5db1_deny_a_staged_manifest_that_is_not_the_release() {
    let b = bed();
    let mp = b
        .state
        .join(format!("packages/staged/{}.manifest.json", b.digest));
    std::fs::write(
        &mp,
        remanifest(&provider_manifest(), |v| {
            v["version"] = serde_json::json!("0.1.1")
        }),
    )
    .unwrap();
    put(&b, &start(&b));
    let mut r = rec(&b);
    let e = run(&b, &mut r).unwrap_err();
    assert_eq!(e.code, "DEP_ARTIFACT_DIGEST_MISMATCH");
    assert!(r.calls.is_empty());
    assert!(!dropin(&b, SERVICE).exists());
}

// The journal read: Start fails closed on the binding; Stop passes on the unit rule alone

/// The ways the bed's journal cannot be read whole, each with the cause the reader names and whether it is transient.
const UNREADABLE: [(&str, &str, bool); 4] = [
    ("missing", "the host journal is missing", false),
    ("undecodable 0x8032", "the 0x8032 record at seq 5", false),
    ("torn tail", "torn tail at offset", true),
    ("compacted", "a snapshot exists", false),
];

/// Breaks the bed's journal the way `kind` names (an [`UNREADABLE`] entry).
fn break_journal(b: &Bed, kind: &str) {
    match kind {
        "missing" => std::fs::remove_dir_all(journal_dir(b)).unwrap(),
        "undecodable 0x8032" => write_journal(
            b,
            &[(
                1,
                [
                    journal(b, EPOCH),
                    encode(
                        5,
                        FLAG_BATCH_START | FLAG_BATCH_END,
                        irec::RECORD_TYPE,
                        irec::PAYLOAD_VERSION,
                        vec![0xff],
                    ),
                ]
                .concat(),
            )],
        ),
        "torn tail" => {
            let mut seg = [journal(b, EPOCH), install(b, 5, InstallationState::Active)].concat();
            seg.truncate(seg.len() - 5);
            write_journal(b, &[(1, seg)]);
        }
        "compacted" => {
            std::fs::write(journal_dir(b).join("snapshot-0000000000000002.nvj"), b"").unwrap();
        }
        other => panic!("{other}"),
    }
}

/// S2.2 5d-b-1 DENY: Start with a journal that cannot be read whole fails closed (missing, an undecodable `0x8032`
/// frame, a torn tail, compacted). A failed read fails the epoch gate and the binding together; an undecodable
/// `0x8032` frame fails the binding (A1) while the `0x8050` epoch still reads.
#[test]
fn s22_5db1_deny_start_with_an_unreadable_journal() {
    for (kind, cause, transient) in UNREADABLE {
        let b = bed();
        break_journal(&b, kind);
        put(&b, &start(&b));
        journal_denied(&b, cause, transient);
        let mut reader = JournalReader::new(&b.host);
        if kind == "undecodable 0x8032" {
            assert!(reader.persisted().is_ok(), "{kind}");
        } else {
            assert_eq!(
                reader.persisted().unwrap_err().transient,
                transient,
                "{kind}"
            );
        }
        assert_eq!(
            reader.installations().unwrap_err().transient,
            transient,
            "{kind}"
        );
    }
}

/// S2.2 5d-b-1 ALLOW (SEAM-19, A2: a provider can always be stopped): Stop with a journal that cannot be read whole
/// still stops the socket then the service, without the record binding or the epoch (a `journal_seq` naming nothing,
/// a stale epoch and another release do not matter), and writes no drop-in.
#[test]
fn s22_5db1_allow_stop_with_an_unreadable_journal() {
    for (kind, _, _) in UNREADABLE {
        for (seq, epoch, release) in [
            (ACTIVE_SEQ, EPOCH, None),
            (99, 9, Some(format!("sha256:{}", "ab".repeat(32)))),
        ] {
            let b = bed();
            break_journal(&b, kind);
            let release = release.unwrap_or_else(|| b.digest.to_string());
            put(&b, &request(SOCKET, "stop", &release, epoch, seq));
            let mut r = rec(&b);
            assert_eq!(run(&b, &mut r), Ok(Done::Executed), "{kind}");
            assert_eq!(
                r.calls,
                [Call::StopSocket(cp023()), Call::StopService(cp023())],
                "{kind}"
            );
            assert!(!dropin(&b, SERVICE).exists());
            assert!(!dropin(&b, SOCKET).exists());
            assert_eq!(result(&b)["outcome"], "executed");
        }
    }
}

/// S2.2 5d-b-1 DENY: Stop with an unreadable journal still needs the unit rule: a non-template or foreign unit, a
/// `root` or unknown instance, the service, and an instance token are each refused with no systemctl call.
#[test]
fn s22_5db1_deny_stop_with_an_unreadable_journal_on_a_non_template_or_foreign_unit() {
    for (kind, _, _) in UNREADABLE {
        for unit in [
            "nv-stx-agent.service",
            "nv-stx-helper.service",
            "nv-stx-provider@.socket",
            "nv-stx-provider@root.socket",
            "nv-stx-provider@cp-005.socket",
            SERVICE,
            "nv-stx-provider-mgmt@cp-020.socket",
        ] {
            let b = bed();
            break_journal(&b, kind);
            put(
                &b,
                &request(unit, "stop", &b.digest.to_string(), EPOCH, ACTIVE_SEQ),
            );
            denied(&b, "is not nv-stx-provider@<instance>.socket");
        }
        let b = bed();
        break_journal(&b, kind);
        let mut v = request(SOCKET, "stop", &b.digest.to_string(), EPOCH, ACTIVE_SEQ);
        v["action"]["instance_token"] = serde_json::json!("5e".repeat(32));
        put(&b, &v);
        denied(&b, "instance_token");
    }
}

/// DENY: a stale epoch is refused (fsp01's epoch 10 persisted, the request 9).
#[test]
fn ct_dep_40_a_stale_epoch_is_refused() {
    let b = bed();
    put(
        &b,
        &request(
            SOCKET,
            "start",
            &b.digest.to_string(),
            EPOCH - 1,
            ACTIVE_SEQ,
        ),
    );
    denied(&b, "is not the persisted epoch 10");
}

/// DENY: no journal directory, or a directory with no `log-` segment, is refused (the epoch is unknown).
#[test]
fn ct_dep_40_journal_epoch_refuses_a_missing_journal() {
    let b = bed();
    std::fs::remove_dir_all(journal_dir(&b)).unwrap();
    put(&b, &start(&b));
    journal_denied(&b, "the host journal is missing", false);
    let b = bed();
    write_journal(&b, &[]);
    put(&b, &start(&b));
    journal_denied(&b, "holds no log- segment", false);
    // an all-empty segment (no frame at all) is damage, not the floor reading of epoch 1 (pilot review M1)
    let b = bed();
    write_journal(&b, &[(1, Vec::new())]);
    put(&b, &start(&b));
    journal_denied(&b, "holds no JournalHeader first frame", false);
}

/// DENY: a CRC-bad frame (one flipped payload byte, with more frames after it) is transient; no earlier frame is used.
#[test]
fn ct_dep_40_journal_epoch_a_crc_bad_frame_is_transient() {
    let b = bed();
    let mut bad = mode_record(2, 3, 1);
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    write_journal(
        &b,
        &[(
            1,
            [
                header(1),
                bad,
                mode_record(3, EPOCH, 1),
                install(&b, 4, InstallationState::Active),
            ]
            .concat(),
        )],
    );
    put(&b, &start(&b));
    journal_denied(&b, "fails its CRC", true);
}

/// DENY: a newer journal format (a `JournalHeader` of format 2, or of payload_version 2) or an unknown critical record
/// type is refused, never read as epoch 1 or as no installation.
#[test]
fn ct_dep_40_journal_epoch_refuses_a_newer_journal_or_header_version() {
    let mut format2 = header_payload(&NODE_ID, 1);
    assert_eq!(&format2[..3], [0xa3, 0x01, 0x01]);
    format2[2] = 0x02;
    /// The segment around a header, the header, and the cause.
    type Case = (fn(&Bed, Vec<u8>) -> Vec<u8>, Vec<u8>, &'static str);
    let cases: [Case; 3] = [
        (
            |b, h| {
                [
                    h,
                    mode_record(2, EPOCH, 1),
                    install(b, 3, InstallationState::Active),
                ]
                .concat()
            },
            encode(1, 0, JOURNAL_HEADER, 1, format2),
            "is not format 1",
        ),
        (
            |b, h| {
                [
                    h,
                    mode_record(2, EPOCH, 1),
                    install(b, 3, InstallationState::Active),
                ]
                .concat()
            },
            encode(1, 0, JOURNAL_HEADER, 2, header_payload(&NODE_ID, 1)),
            "is not format 1",
        ),
        (
            |b, h| {
                [
                    h,
                    encode(
                        2,
                        FLAG_BATCH_START | FLAG_BATCH_END,
                        0x80FE,
                        1,
                        b"x".to_vec(),
                    ),
                    install(b, 3, InstallationState::Active),
                ]
                .concat()
            },
            header(1),
            "critical record type 0x80fe is newer",
        ),
    ];
    for (seg, head, cause) in cases {
        let b = bed();
        write_journal(&b, &[(1, seg(&b, head))]);
        put(
            &b,
            &request(SOCKET, "start", &b.digest.to_string(), EPOCH, 3),
        );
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
            [
                header(1),
                mode_record(2, EPOCH, 1),
                mode_record(3, EPOCH, 3),
                install(&b, 4, InstallationState::Active),
            ]
            .concat(),
        )],
    );
    put(&b, &start(&b));
    journal_denied(&b, "unknown payload_version 3", false);
}

/// DENY: a journal past the read bound, and a compacted one (a snapshot), are refused without being read whole.
#[test]
fn ct_dep_40_journal_epoch_refuses_an_oversized_or_compacted_journal() {
    let b = bed();
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(journal_dir(&b).join("log-0000000000000001.nvj"))
        .unwrap();
    f.set_len(MAX_JOURNAL_BYTES + 1).unwrap();
    put(&b, &start(&b));
    journal_denied(&b, "exceed", false);
    let b = bed();
    std::fs::write(journal_dir(&b).join("snapshot-0000000000000002.nvj"), b"").unwrap();
    put(&b, &start(&b));
    journal_denied(&b, "a snapshot exists", false);
}

// DENY: accounts, layout, request shape and queue (unchanged rules)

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
        put(&b, &start(&b));
        denied(&b, cause);
        assert!(!dropin(&b, SOCKET).exists());
    }
    // an untrusted /etc/passwd is not read
    let b = bed();
    mode(&b.dir.join("etc/passwd"), 0o666);
    put(&b, &start(&b));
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
    // cp-020's row (its management socket) has its §3.2 account
    assert_eq!(
        nv_stx_config::bootstrap::interim_provider_service_account("cp-020"),
        Some(("nvstx-cp020", "nvstx-cp020"))
    );
    // S4.22: cp-006's row (its packaging slice) has its §3.2 account; cp-005, hostable with no row, has none
    assert_eq!(
        nv_stx_config::bootstrap::interim_provider_service_account("cp-006"),
        Some(("nvstx-cp006", "nvstx-cp006"))
    );
    assert_eq!(
        nv_stx_config::bootstrap::interim_provider_service_account("cp-005"),
        None
    );
}

/// The journal is the start authority: node.toml's `hosted` neither gates a Start nor is read (an untrusted node.toml
/// is not refused). PRESERVE for decision 1.
#[test]
fn s22_5db1_node_toml_does_not_gate_a_journal_start() {
    for hosted in [None, Some("[]"), Some("[\"cp-020\"]")] {
        let b = bed_with(hosted);
        put(&b, &start(&b));
        assert_eq!(run(&b, &mut rec(&b)), Ok(Done::Executed), "{hosted:?}");
    }
    let b = bed();
    mode(&b.dir.join("etc/nv-stx/node.toml"), 0o666);
    put(&b, &start(&b));
    assert_eq!(run(&b, &mut rec(&b)), Ok(Done::Executed));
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
        put(&b, &start(&b));
        denied(&b, "no admitted release");
    }
    let b = bed();
    mode(&b.state.join(format!("releases/{}", b.name)), 0o775);
    put(&b, &start(&b));
    denied(&b, "group- or other-writable");
    let b = bed();
    let exe = b.state.join(format!("releases/{}/bin/{EP}", b.name));
    std::fs::remove_file(&exe).unwrap();
    std::os::unix::fs::symlink("/bin/true", &exe).unwrap();
    put(&b, &start(&b));
    denied(&b, "no admitted release");
}

#[test]
fn ct_dep_40_an_unknown_verb_member_or_schema_is_refused() {
    let b0 = bed();
    let mut cases = Vec::new();
    let mut v = start(&b0);
    v["action"]["verb"] = serde_json::json!("remove_release");
    cases.push(v);
    // a known verb with unit_control's members is still the wrong shape
    let mut v = start(&b0);
    v["action"]["verb"] = serde_json::json!("install_release");
    cases.push(v);
    let mut v = start(&b0);
    v["action"]["force"] = serde_json::json!(true);
    cases.push(v);
    let mut v = start(&b0);
    v["extra"] = serde_json::json!(1);
    cases.push(v);
    let mut v = start(&b0);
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
        &serde_json::to_vec(&start(&b)).unwrap(),
        0o644,
    );
    denied_unparsed(&b);
    // a symlink to a well-formed request elsewhere
    let b = bed();
    let real = b.dir.join("elsewhere.json");
    std::fs::write(&real, serde_json::to_vec(&start(&b)).unwrap()).unwrap();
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
    put(&b, &start(&b));
    denied_unparsed(&b);
    // a file named other than <request_id>.json
    let b = bed();
    put_bytes(
        &b,
        "op_01h00000000000000000000001.json",
        &serde_json::to_vec(&start(&b)).unwrap(),
        0o600,
    );
    denied_unparsed(&b);
    // the queue directory not 0770: drained, nothing run
    let b = bed();
    mode(&queue_dir(&b), 0o777);
    put(&b, &start(&b));
    denied_unparsed(&b);
}

#[test]
fn ct_dep_40_a_duplicate_request_id_returns_the_recorded_result_and_acts_zero_times() {
    let b = bed();
    put(&b, &start(&b));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls.len(), 2);
    let first = std::fs::read(b.dir.join(format!("run/nv-stx/helper/results/{OP}.json"))).unwrap();
    std::fs::remove_file(b.dir.join(format!("run/nv-stx/helper/results/{OP}.json"))).unwrap();
    // delivered again, even for an op that would otherwise be refused
    put(&b, &start(&b));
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
    let agent = request(
        "nv-stx-agent.service",
        "start",
        &b.digest.to_string(),
        EPOCH,
        ACTIVE_SEQ,
    );
    put(&b, &agent);
    denied(&b, "is not nv-stx-provider@<instance>.socket");
    put(&b, &agent);
    let mut again = rec(&b);
    assert_eq!(run(&b, &mut again), Ok(Done::Duplicate));
    assert!(again.calls.is_empty());
    assert_eq!(result(&b)["outcome"], "refused");
}

#[test]
fn ct_dep_40_the_drain_consumes_everything_but_json_tmp_before_acting() {
    let b = bed();
    put(&b, &start(&b));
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
    put(&b, &start(&b));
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

/// S2.2 5d-b-1 ALLOW (fsp01, 10 November 2026: the card had no `/usr/local/lib/systemd`): Start on a root without the
/// unit directory creates each missing component, owned by the host's root and 0755 whatever the umask, then writes
/// both drop-ins and runs `[daemon-reload, start]`.
#[test]
fn s22_5db1_allow_start_creates_a_missing_unit_directory() {
    let b = bed();
    std::fs::remove_dir_all(b.dir.join("usr/local/lib/systemd")).unwrap();
    put(&b, &start(&b));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartSocket(cp023())]);
    for rel in ["usr/local/lib/systemd", "usr/local/lib/systemd/system"] {
        let m = std::fs::symlink_metadata(b.dir.join(rel)).unwrap();
        assert!(m.is_dir(), "{rel}");
        assert_eq!(m.uid(), b.host.root_uid, "{rel}");
        assert_eq!(m.mode() & 0o7777, 0o755, "{rel}");
    }
    assert!(dropin(&b, SERVICE).is_file());
    assert!(dropin(&b, SOCKET).is_file());
    assert_eq!(r.service_dropin_at_start.len(), 1);
    assert!(r.service_dropin_at_start[0].is_some());
    assert_eq!(result(&b)["outcome"], "executed");
}

/// Provider upgrade (DCR-01 finding, XO ruling 13 Nov 2026): a Start whose service drop-in replaces a different one (an
/// upgrade or reinstall: its `ExecStart=` names another release) restarts the service if it runs, after the socket
/// start, so the running process cannot keep serving the old release.
#[test]
fn upgrade_start_with_a_changed_service_dropin_try_restarts_the_service() {
    let b = bed();
    let old = dropin(&b, SERVICE);
    let d = old.parent().unwrap();
    std::fs::create_dir_all(d).unwrap();
    mode(d, 0o755);
    let previous = "[Service]\nExecStart=/var/lib/nv-stx/releases/0000-the-previous-release/bin/nv-stx-cp-023-admin\n";
    std::fs::write(&old, previous).unwrap();
    mode(&old, 0o644);
    put(&b, &start(&b));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(
        r.calls,
        [
            Call::DaemonReload,
            Call::StartSocket(cp023()),
            Call::TryRestartService(cp023())
        ]
    );
    assert_eq!(
        Call::TryRestartService(cp023()).argv(),
        ["/usr/bin/systemctl", "try-restart", SERVICE]
    );
    let now = std::fs::read_to_string(&old).unwrap();
    assert!(
        now.contains(&exec_start_of(&b, &format!("bin/{EP}"))),
        "{now}"
    );
    assert_eq!(result(&b)["outcome"], "executed");
}

/// A Start that rewrites the same service drop-in (a socket repair the agent re-issues) never restarts a running
/// service; nor does the first Start, which has no drop-in to replace.
#[test]
fn start_with_an_unchanged_or_absent_service_dropin_never_restarts() {
    let b = bed();
    put(&b, &start(&b));
    let mut first = rec(&b);
    assert_eq!(run(&b, &mut first), Ok(Done::Executed));
    assert_eq!(
        first.calls,
        [Call::DaemonReload, Call::StartSocket(cp023())]
    );
    let before = std::fs::read(dropin(&b, SERVICE)).unwrap();

    let mut v = start(&b);
    v["request_id"] = serde_json::json!("op_01h00000000000000000000003");
    put_bytes(
        &b,
        "op_01h00000000000000000000003.json",
        &serde_json::to_vec(&v).unwrap(),
        0o600,
    );
    let mut again = rec(&b);
    assert_eq!(run(&b, &mut again), Ok(Done::Executed));
    assert_eq!(
        again.calls,
        [Call::DaemonReload, Call::StartSocket(cp023())]
    );
    assert_eq!(std::fs::read(dropin(&b, SERVICE)).unwrap(), before);
}

/// S2.2 5d-b-1 DENY: an existing component of the unit directory that is a symlink (even to a trusted directory) is
/// refused and never followed: nothing is created through it and systemctl never runs.
#[test]
fn s22_5db1_deny_a_unit_directory_component_that_is_a_symlink() {
    let b = bed();
    let elsewhere = b.dir.join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("system")).unwrap();
    mode(&elsewhere, 0o755);
    mode(&elsewhere.join("system"), 0o755);
    std::fs::remove_dir_all(b.dir.join("usr/local/lib/systemd")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, b.dir.join("usr/local/lib/systemd")).unwrap();
    put(&b, &start(&b));
    denied(&b, "usr/local/lib/systemd is not a root-owned");
    assert!(
        std::fs::read_dir(elsewhere.join("system"))
            .unwrap()
            .next()
            .is_none(),
        "a drop-in was written through the symlink"
    );
}

/// S1.4 (a): `install_unit` in this suite's card bed.
#[path = "preset_dropin_tests.rs"]
mod preset_dropin;

/// S2.2 5d-b-1 DENY: an existing group-writable component, a parent or the unit directory itself, is refused.
#[test]
fn s22_5db1_deny_a_group_writable_unit_directory_component() {
    for rel in ["usr/local/lib", "usr/local/lib/systemd/system"] {
        let b = bed();
        mode(&b.dir.join(rel), 0o775);
        put(&b, &start(&b));
        denied(&b, &format!("{rel} is not a root-owned"));
    }
}
