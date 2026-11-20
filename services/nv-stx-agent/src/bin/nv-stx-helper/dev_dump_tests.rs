//! S2.11 slice 2: the `dev_dump` verb and the dump writer. DENY: a production posture, a key-holding unit by name, a
//! key-holding provider (cp-005), a request not bound to the installation's running deciding record; and at the
//! writer a key-holding or unmarked unit (no `/proc` file opened at all) and a process whose cgroup is not the unit's.
//! ALLOW: cp-023 in development mode, end to end through the writer over a fake `/proc`; the writer's core over a fake
//! `/proc` (exact segments, an unreadable mapping left empty, the size cap) and over this test's own `/proc/self`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // test module; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_config::dev_dump::{self as dd, CaptureLabel, DumpReport};
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::helper::{HelperAction, HelperRequest};
use nv_stx_config::installation_record::{
    self as irec, DesiredState, InstallationRecord, InstallationState, Instance,
};
use nv_stx_config::provider_run::{self, Fold};
use nv_stx_config::role_activation::RoleFold;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{CaptureId, DevSessionId, InstallationId, NodeId, OperationId};
use rustix::fs::{Mode, OFlags};

use super::*;
use crate::accounts::AgentIds;

static SEQ: AtomicU32 = AtomicU32::new(0);
const PID: u32 = 4242;
const BOUND_SEQ: u64 = 9;
const EPOCH: u64 = 3;

fn own() -> (u32, u32) {
    let p = std::env::temp_dir().join(format!(
        "dd-own-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(&p, b"").unwrap();
    let m = std::fs::metadata(&p).unwrap();
    let _ = std::fs::remove_file(&p);
    (m.uid(), m.gid())
}

/// cp-023's provider service account (the compiled table's).
const ACCOUNT: &str = "nvstx-cp023";

/// The test account's uid and gid: the bed owner's, or 995 when that is root (the account may not be uid 0).
fn account_ids() -> (u32, u32) {
    let (u, g) = own();
    (if u == 0 { 995 } else { u }, if g == 0 { 995 } else { g })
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
        "dd-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for rel in [
        "run/nv-stx/helper",
        "run/systemd/system",
        "var/lib/nv-stx",
        "proc",
        "etc",
    ] {
        std::fs::create_dir_all(dir.join(rel)).unwrap();
    }
    for rel in [
        "",
        "run",
        "run/nv-stx",
        "run/nv-stx/helper",
        "run/systemd",
        "run/systemd/system",
        "var",
        "var/lib",
        "var/lib/nv-stx",
        "etc",
    ] {
        std::fs::set_permissions(dir.join(rel), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (uid, gid) = own();
    // cp-023's compiled service account, as the bed's owner (or 995 when the tests run as root, who may chown to it)
    let (au, ag) = account_ids();
    std::fs::write(
        dir.join("etc/passwd"),
        format!(
            "{}{}\n{ACCOUNT}:x:{au}:{ag}::/:/usr/sbin/nologin\n",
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
    group.push_str(&format!("{ACCOUNT}:x:{ag}:\n"));
    std::fs::write(dir.join("etc/group"), group).unwrap();
    for f in ["etc/passwd", "etc/group"] {
        std::fs::set_permissions(dir.join(f), std::fs::Permissions::from_mode(0o644)).unwrap();
    }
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

fn installation() -> InstallationId {
    InstallationId::from_bytes([0x17; 16]).unwrap()
}

fn capture() -> CaptureId {
    CaptureId::from_bytes([0x29; 16]).unwrap()
}

fn record(instance: &str, id: InstallationId) -> InstallationRecord {
    InstallationRecord {
        installation_id: id,
        instance: Instance::Hosted(instance.parse().unwrap()),
        artifact: [0xab; 32],
        generation: 1,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    }
}

/// A journal source: a fixed mode and epoch, and `0x8032` records at their seqs.
struct J {
    mode: NodeMode,
    records: Vec<(u64, InstallationRecord)>,
}

impl JournalSource for J {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(EPOCH).unwrap())
    }
    fn installations(&mut self) -> Result<Fold, Refusal> {
        let enc: Vec<(u64, Vec<u8>, u16)> = self
            .records
            .iter()
            .map(|(s, r)| (*s, irec::encode(r).unwrap(), r.payload_version()))
            .collect();
        provider_run::fold(
            enc.iter()
                .map(|(s, b, v)| (*s, irec::RECORD_TYPE, *v, b.as_slice())),
        )
        .map_err(|e| Refusal::refused(format!("{e:?}")))
    }
    fn role_activations(&mut self) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
        Err(Refusal::refused("harness: not read"))
    }
    fn mode(&mut self) -> Result<(NodeMode, DevelopmentEpoch), Refusal> {
        Ok((self.mode, DevelopmentEpoch::new(EPOCH).unwrap()))
    }
}

fn dev_journal(instance: &str) -> J {
    J {
        mode: NodeMode::Development,
        records: vec![(BOUND_SEQ, record(instance, installation()))],
    }
}

fn request(instance: &str) -> HelperRequest {
    HelperRequest {
        request_id: OperationId::from_bytes([0x40; 16]).unwrap(),
        node_id: NodeId::from_bytes([0x41; 16]).unwrap(),
        journal_seq: BOUND_SEQ,
        expected_development_epoch: DevelopmentEpoch::new(EPOCH).unwrap(),
        action: HelperAction::DevDump {
            installation_id: installation(),
            instance: instance.parse().unwrap(),
            capture_id: capture(),
            session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
        },
    }
}

fn target(unit: &str) -> Target {
    Target {
        unit: unit.to_owned(),
        installation_id: installation(),
        capture_id: capture(),
        session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
        profile: None,
    }
}

/// Records each port call; `writer` runs on `start_writer` (the real writer over a fake `/proc`, or nothing).
struct Ports<'a> {
    calls: Vec<String>,
    pid: u32,
    user: String,
    writer: Option<Box<dyn FnMut() -> Result<(), Refusal> + 'a>>,
}

impl DumpPorts for Ports<'_> {
    fn main_pid(&mut self, unit: &str) -> Result<u32, Refusal> {
        self.calls.push(format!("main_pid {unit}"));
        Ok(self.pid)
    }
    fn unit_user(&mut self, unit: &str) -> Result<String, Refusal> {
        self.calls.push(format!("user {unit}"));
        Ok(self.user.clone())
    }
    fn daemon_reload(&mut self) -> Result<(), Refusal> {
        self.calls.push("daemon-reload".into());
        Ok(())
    }
    fn start_writer(&mut self, unit: &str) -> Result<(), Refusal> {
        self.calls.push(format!("start {unit}"));
        self.writer.as_mut().map_or(Ok(()), |w| w())
    }
}

fn ports<'a>() -> Ports<'a> {
    Ports {
        calls: Vec::new(),
        pid: PID,
        user: ACCOUNT.into(),
        writer: None,
    }
}

/// A fake `/proc/<pid>` below `root`: its cgroup naming `unit`, `maps`, a `mem` file whose byte at offset `a` is the
/// byte at address `a` (each `(address, bytes)` written there), `stat`, `status`, `cmdline` and one task.
fn fake_proc(root: &Path, pid: u32, unit: &str, maps: &str, mem: &[(u64, Vec<u8>)]) {
    let d = root.join(pid.to_string());
    std::fs::create_dir_all(d.join(format!("task/{pid}"))).unwrap();
    std::fs::write(
        d.join("cgroup"),
        format!("0::/nvstx.slice/nvstx-prov.slice/{unit}\n"),
    )
    .unwrap();
    std::fs::write(d.join("maps"), maps).unwrap();
    let mut f = std::fs::File::create(d.join("mem")).unwrap();
    for (at, b) in mem {
        f.seek(SeekFrom::Start(*at)).unwrap();
        f.write_all(b).unwrap();
    }
    std::fs::write(
        d.join("stat"),
        format!("{pid} (nv-stx-cp-023) S 1 {pid} {pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0"),
    )
    .unwrap();
    std::fs::write(
        d.join("status"),
        "Name:\tx\nUid:\t990\t990\t990\t990\nGid:\t991\t991\t991\t991\n",
    )
    .unwrap();
    std::fs::write(d.join("cmdline"), b"/usr/bin/x\0--flag\0").unwrap();
    std::fs::write(
        d.join(format!("task/{pid}/syscall")),
        "7 0x1 0x2 0x3 0x4 0x5 0x6 0x7ffd00001000 0x555500002000\n",
    )
    .unwrap();
}

const MAPS: &str = "\
00010000-00012000 r-xp 00000000 08:01 123 /usr/lib/nv-stx/x
00012000-00013000 rw-p 00000000 00:00 0
00013000-00014000 ---p 00000000 00:00 0
00020000-00021000 r--p 00000000 00:00 0 [vvar]
00030000-00031000 rw-s 00000000 00:05 7 /dev/nvidia0
00050000-00052000 rw-p 00000000 00:00 0 [stack]
00060000-00061000 r--p 00000000 00:00 0
";

fn mem() -> Vec<(u64, Vec<u8>)> {
    vec![
        (0x10000, vec![0xa1; 0x2000]),
        (0x12000, vec![0xb2; 0x1000]),
        (0x50000, vec![0xc3; 0x2000]),
    ]
}

/// One program header, as an ELF reader sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ph {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

/// An independent ELF64 core reader: the header's checks and every program header.
fn read_core(b: &[u8]) -> Vec<Ph> {
    assert_eq!(&b[..4], b"\x7fELF");
    assert_eq!(b[4], 2, "ELFCLASS64");
    let u16_at = |o: usize| u16::from_ne_bytes(b[o..o + 2].try_into().unwrap());
    let u32_at = |o: usize| u32::from_ne_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_ne_bytes(b[o..o + 8].try_into().unwrap());
    assert_eq!(u16_at(16), 4, "ET_CORE");
    assert_eq!(u16_at(54), 56);
    let phoff = usize::try_from(u64_at(32)).unwrap();
    (0..usize::from(u16_at(56)))
        .map(|i| {
            let o = phoff + i * 56;
            Ph {
                kind: u32_at(o),
                flags: u32_at(o + 4),
                offset: u64_at(o + 8),
                vaddr: u64_at(o + 16),
                filesz: u64_at(o + 32),
                memsz: u64_at(o + 40),
            }
        })
        .collect()
}

fn bytes_of(core: &[u8], p: &Ph) -> Vec<u8> {
    let o = usize::try_from(p.offset).unwrap();
    core[o..o + usize::try_from(p.filesz).unwrap()].to_vec()
}

// ------------------------------------------------------------------------------------------------- the verb

/// DENY: a production posture is refused before anything else: no port call, no directory or file.
#[test]
fn s211_production_posture_is_refused_before_anything() {
    let b = bed();
    let mut j = dev_journal("cp-023");
    j.mode = NodeMode::Production;
    let mut p = ports();
    let r = serve(&b.host, b.host.root_gid, &request("cp-023"), &mut j, &mut p).unwrap_err();
    assert_eq!(r.code, queue::HELPER_REFUSED);
    assert!(r.detail.contains("not in development mode"), "{}", r.detail);
    assert!(p.calls.is_empty());
    assert!(!b.dir.join("run/nv-stx/helper/dev-dump").exists());
    assert!(!b.dir.join("var/lib/nv-stx/dev").exists());
    // a stale epoch is DEP_MODE_EPOCH_STALE, also before any call
    let mut req = request("cp-023");
    req.expected_development_epoch = DevelopmentEpoch::new(EPOCH + 1).unwrap();
    let r = serve(
        &b.host,
        b.host.root_gid,
        &req,
        &mut dev_journal("cp-023"),
        &mut p,
    )
    .unwrap_err();
    assert_eq!(r.code, MODE_EPOCH_STALE);
    assert!(p.calls.is_empty());
}

/// DENY (CT-DEP-45): every key-holding unit by name, and a key-holding provider (cp-005, with a running record bound
/// to the request), are refused on the unit name: no systemctl call, no request file, no dumps directory.
#[test]
fn s211_key_holding_targets_are_refused_by_name_before_any_call() {
    let b = bed();
    let mut units: Vec<String> = dd::KEY_HOLDING_UNITS
        .iter()
        .map(|u| (*u).to_owned())
        .collect();
    units.push("nvstx-worker@2.service".into());
    units.push("nv-stx-provider@cp-005.service".into());
    units.push("nv-stx-provider@cp-020.service".into());
    units.push("nv-stx-provider@cp-006.service".into());
    for unit in &units {
        let mut p = ports();
        let r = serve_target(
            &b.host,
            b.host.root_gid,
            &request("cp-005"),
            &target(unit),
            &mut dev_journal("cp-005"),
            &mut p,
        )
        .unwrap_err();
        assert_eq!(r.code, queue::HELPER_REFUSED, "{unit}");
        assert!(
            r.detail.contains(dd::KEY_HOLDING_REFUSAL),
            "{unit}: {}",
            r.detail
        );
        assert!(p.calls.is_empty(), "{unit}: {:?}", p.calls);
    }
    // the request form too: cp-005's own request
    let mut p = ports();
    let r = serve(
        &b.host,
        b.host.root_gid,
        &request("cp-005"),
        &mut dev_journal("cp-005"),
        &mut p,
    )
    .unwrap_err();
    assert!(r.detail.contains(dd::KEY_HOLDING_REFUSAL), "{}", r.detail);
    assert!(p.calls.is_empty());
    assert!(!b.dir.join("run/nv-stx/helper/dev-dump").exists());
    assert!(!b.dir.join("var/lib/nv-stx/dev").exists());
}

/// DENY: a request not bound to the installation's running deciding record (another installation's, another seq, a
/// disabled record) is refused before the MainPID is read.
#[test]
fn s211_an_unbound_request_is_refused_before_main_pid() {
    let b = bed();
    let other = InstallationId::from_bytes([0x18; 16]).unwrap();
    let disabled = InstallationRecord {
        desired: DesiredState::Disabled,
        ..record("cp-023", installation())
    };
    for records in [
        vec![(BOUND_SEQ, record("cp-023", other))],
        vec![(BOUND_SEQ + 1, record("cp-023", installation()))],
        vec![(BOUND_SEQ, disabled)],
        vec![],
    ] {
        let mut j = J {
            mode: NodeMode::Development,
            records,
        };
        let mut p = ports();
        let r = serve(&b.host, b.host.root_gid, &request("cp-023"), &mut j, &mut p).unwrap_err();
        assert!(r.detail.contains("deciding record"), "{}", r.detail);
        assert!(p.calls.is_empty());
    }
}

/// The writer as the port's `start_writer` runs it: the real writer over a fake `/proc`, then its files given to the
/// test account (a no-op unless the tests run as root), as the account's own writer would leave them.
fn real_writer<'a>(
    paths: &'a WriterPaths,
    procfs: &'a ProcRoot,
) -> Box<dyn FnMut() -> Result<(), Refusal> + 'a> {
    Box::new(move || {
        run_writer(capture(), paths, procfs, dd::MAX_CORE_BYTES)?;
        let (au, ag) = account_ids();
        for f in [dd::core_name(capture()), dd::label_name(capture())] {
            std::os::unix::fs::chown(paths.dumps.join(f), Some(au), Some(ag)).unwrap();
        }
        Ok(())
    })
}

fn writer_paths(b: &Bed) -> WriterPaths {
    WriterPaths {
        requests: b.dir.join("run/nv-stx/helper/dev-dump"),
        dumps: dumps_below(&b.dir).join(capture().to_string()),
        root_uid: b.host.root_uid,
    }
}

fn dropin_path(b: &Bed) -> PathBuf {
    b.dir.join(format!(
        "run/systemd/system/{}.d/{USER_DROPIN}",
        dd::writer_unit(capture())
    ))
}

/// ALLOW: cp-023 in development mode, end to end. The helper reads the MainPID and the unit's `User=` (cp-023's
/// service account), writes the writer's request file (0640, the account's group), the capture directory (the
/// account's, 0700) and the account drop-in, reloads, starts the writer (here the real writer over a fake `/proc`),
/// removes the request file and the drop-in, reloads, seals the capture (directory root:agent 0750, core root:agent 0440,
/// label root:agent 0440) and reports the core's size and SHA-256 as it reads the file back.
#[test]
fn s211_cp023_in_development_is_dumped_end_to_end() {
    let b = bed();
    let unit = "nv-stx-provider@cp-023.service";
    let proc_dir = b.dir.join("proc");
    fake_proc(&proc_dir, PID, unit, MAPS, &mem());
    let procfs = ProcRoot::new(&proc_dir);
    let paths = writer_paths(&b);
    let seen = std::cell::RefCell::new((0u32, 0u32, String::new()));
    let mut inner = real_writer(&paths, &procfs);
    let mut p = Ports {
        user: ACCOUNT.into(),
        writer: Some(Box::new(|| {
            let m = std::fs::metadata(paths.requests.join(dd::request_name(capture()))).unwrap();
            let d = std::fs::metadata(&paths.dumps).unwrap();
            *seen.borrow_mut() = (
                m.mode() & 0o7777,
                d.mode() & 0o7777,
                std::fs::read_to_string(dropin_path(&b)).unwrap(),
            );
            inner()
        })),
        ..ports()
    };
    let detail = serve(
        &b.host,
        b.host.root_gid,
        &request("cp-023"),
        &mut dev_journal("cp-023"),
        &mut p,
    )
    .unwrap();
    assert_eq!(
        p.calls,
        [
            format!("main_pid {unit}"),
            format!("user {unit}"),
            "daemon-reload".to_owned(),
            format!("start {}", dd::writer_unit(capture())),
            "daemon-reload".to_owned(),
        ]
    );
    let (req_mode, dir_mode, dropin) = seen.borrow().clone();
    assert_eq!(req_mode, 0o640);
    assert_eq!(dir_mode, 0o700);
    assert_eq!(
        dropin,
        format!("[Service]\nUser={ACCOUNT}\nGroup={ACCOUNT}\n")
    );
    assert!(!paths.requests.join(dd::request_name(capture())).exists());
    assert!(!dropin_path(&b).exists());
    let report = DumpReport::from_detail(&detail).unwrap();
    let core = std::fs::read(paths.dumps.join(dd::core_name(capture()))).unwrap();
    assert_eq!(report.size, u64::try_from(core.len()).unwrap());
    assert_eq!(report.sha256, nv_stx_package::sha256(&core));
    assert_eq!(report.unreadable_segments, 1);
    assert_eq!(report.truncated_bytes, 0);
    let lp = paths.dumps.join(dd::label_name(capture()));
    let meta = |p: &Path| {
        let m = std::fs::metadata(p).unwrap();
        (m.uid(), m.mode() & 0o7777)
    };
    let root = b.host.root_uid;
    assert_eq!(meta(&lp), (root, 0o440));
    assert_eq!(
        meta(&paths.dumps.join(dd::core_name(capture()))),
        (root, 0o440)
    );
    assert_eq!(meta(&paths.dumps), (root, 0o750));
    assert_eq!(meta(&dumps_below(&b.dir)), (root, 0o751));
    assert_eq!(meta(&paths.requests), (root, 0o711));
    let label = CaptureLabel::parse(&std::fs::read(&lp).unwrap()).unwrap();
    assert_eq!(label.instance.as_str(), "cp-023");
    assert_eq!(label.installation_id, installation());
    assert_eq!(
        label.release,
        Some(nv_stx_types::artifact::ArtifactDigest([0xab; 32]))
    );
    assert_eq!(label.pid, PID);
    assert_eq!(label.segments, 4);
    assert_eq!(
        label.threads,
        [dd::ThreadRegs {
            tid: PID,
            sp: Some(0x7ffd_0000_1000),
            pc: Some(0x5555_0000_2000)
        }]
    );
}

/// DENY (XO ruling (b)): the writer's account comes only from the target unit's `User=`: empty (unset: root), root,
/// another provider's account or an unknown one is refused after the two reads, with no capture directory, request
/// file or drop-in written and no writer started.
#[test]
fn s211_a_target_without_its_provider_account_is_refused() {
    for user in ["", "root", "0", "nvstx-cp020", "nvstx-agent", "nobody"] {
        let b = bed();
        let unit = "nv-stx-provider@cp-023.service";
        let mut p = Ports {
            user: user.into(),
            ..ports()
        };
        let r = serve(
            &b.host,
            b.host.root_gid,
            &request("cp-023"),
            &mut dev_journal("cp-023"),
            &mut p,
        )
        .unwrap_err();
        assert_eq!(r.code, queue::HELPER_REFUSED, "{user:?}");
        assert!(r.detail.contains("User="), "{user:?}: {}", r.detail);
        assert_eq!(
            p.calls,
            [format!("main_pid {unit}"), format!("user {unit}")],
            "{user:?}"
        );
        assert!(
            !b.dir.join("run/nv-stx/helper/dev-dump").exists(),
            "{user:?}"
        );
        assert!(!b.dir.join("var/lib/nv-stx/dev").exists(), "{user:?}");
        assert!(!dropin_path(&b).exists(), "{user:?}");
    }
    // the right name with an unusable account (absent from /etc/passwd) is refused too
    let b = bed();
    let passwd = std::fs::read_to_string(b.dir.join("etc/passwd")).unwrap();
    std::fs::write(
        b.dir.join("etc/passwd"),
        passwd
            .lines()
            .filter(|l| !l.starts_with(ACCOUNT))
            .map(|l| format!("{l}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let mut p = ports();
    let r = serve(
        &b.host,
        b.host.root_gid,
        &request("cp-023"),
        &mut dev_journal("cp-023"),
        &mut p,
    )
    .unwrap_err();
    assert!(r.detail.contains("service account"), "{}", r.detail);
    assert!(!b.dir.join("var/lib/nv-stx/dev").exists());
}

/// DENY: a capture whose core was hard-linked by the time the helper seals it (the account could link a file of its
/// own into its directory) is refused, the linked file is never re-owned, and the directory is sealed first.
#[test]
fn s211_a_linked_core_is_refused_at_the_seal() {
    let b = bed();
    let unit = "nv-stx-provider@cp-023.service";
    let proc_dir = b.dir.join("proc");
    fake_proc(&proc_dir, PID, unit, MAPS, &mem());
    let procfs = ProcRoot::new(&proc_dir);
    let paths = writer_paths(&b);
    let other = b.dir.join("elsewhere");
    let mut inner = real_writer(&paths, &procfs);
    let mut p = Ports {
        writer: Some(Box::new(|| {
            inner()?;
            std::fs::hard_link(paths.dumps.join(dd::core_name(capture())), &other).unwrap();
            Ok(())
        })),
        ..ports()
    };
    let r = serve(
        &b.host,
        b.host.root_gid,
        &request("cp-023"),
        &mut dev_journal("cp-023"),
        &mut p,
    )
    .unwrap_err();
    assert!(r.detail.contains("one link"), "{}", r.detail);
    let m = std::fs::metadata(&other).unwrap();
    assert_eq!((m.uid(), m.mode() & 0o7777), (account_ids().0, 0o600));
    assert_eq!(
        std::fs::metadata(&paths.dumps).unwrap().mode() & 0o7777,
        0o750
    );
}

/// DENY (review L1): a label the account rewrote before the seal to name another session is refused at the report,
/// never reported as this capture.
#[test]
fn s211_a_label_naming_another_session_is_refused() {
    let b = bed();
    let unit = "nv-stx-provider@cp-023.service";
    let proc_dir = b.dir.join("proc");
    fake_proc(&proc_dir, PID, unit, MAPS, &mem());
    let procfs = ProcRoot::new(&proc_dir);
    let paths = writer_paths(&b);
    let mut inner = real_writer(&paths, &procfs);
    let mut p = Ports {
        writer: Some(Box::new(|| {
            inner()?;
            let lp = paths.dumps.join(dd::label_name(capture()));
            let mut l = CaptureLabel::parse(&std::fs::read(&lp).unwrap()).unwrap();
            l.session = nv_stx_types::id::DevSessionId::from_bytes([0x77; 16]).unwrap();
            std::fs::write(&lp, l.to_json()).unwrap();
            Ok(())
        })),
        ..ports()
    };
    let r = serve(
        &b.host,
        b.host.root_gid,
        &request("cp-023"),
        &mut dev_journal("cp-023"),
        &mut p,
    )
    .unwrap_err();
    assert!(
        r.detail.contains("does not name the requested"),
        "{}",
        r.detail
    );
}

/// DENY: a capture ID already used (its directory exists) is refused before the request file or the writer.
#[test]
fn s211_a_used_capture_id_is_refused() {
    let b = bed();
    let dumps = dumps_dir(&b.host, b.host.root_gid).unwrap();
    rustix::fs::mkdirat(
        &dumps,
        capture().to_string().as_str(),
        Mode::from_raw_mode(0o700),
    )
    .unwrap();
    let mut p = ports();
    let r = serve(
        &b.host,
        b.host.root_gid,
        &request("cp-023"),
        &mut dev_journal("cp-023"),
        &mut p,
    )
    .unwrap_err();
    assert!(r.detail.contains(&capture().to_string()), "{}", r.detail);
    assert_eq!(p.calls.len(), 2, "{:?}", p.calls);
    assert!(
        !b.dir
            .join("run/nv-stx/helper/dev-dump")
            .join(dd::request_name(capture()))
            .exists()
    );
}

// ------------------------------------------------------------------------------------------------- the writer

fn write_request_raw(dir: &Path, unit: &str, instance: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let v = serde_json::json!({"schema": dd::REQUEST_SCHEMA, "capture_id": capture().to_string(), "pid": PID,
        "unit": unit, "instance": instance, "installation_id": installation().to_string(), "release": null,
        "development_epoch": EPOCH, "session": DevSessionId::from_bytes([0x42; 16]).unwrap().to_string()});
    let p = dir.join(dd::request_name(capture()));
    std::fs::write(&p, v.to_string()).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
}

/// DENY at the writer: a request naming a key-holding unit, a key-holding provider or an unmarked one is refused
/// before any `/proc` open (the injectable root records none), and nothing is written.
#[test]
fn s211_the_writer_refuses_a_key_holding_unit_before_any_proc_open() {
    let b = bed();
    let dumps = b.dir.join("dumps");
    std::fs::create_dir_all(&dumps).unwrap();
    for (unit, instance) in [
        ("nv-stx-kms.service", "cp-023"),
        ("nv-stx-storage.service", "cp-023"),
        ("nvstx-worker@1.service", "cp-023"),
        ("nv-stx-provider@cp-005.service", "cp-005"),
        ("nv-stx-provider@cp-020.service", "cp-020"),
    ] {
        let req = b.dir.join("req");
        write_request_raw(&req, unit, instance);
        // the target's /proc exists and would pass the cgroup check: only the name rule stands in the way
        fake_proc(&b.dir.join("proc"), PID, unit, MAPS, &mem());
        let procfs = ProcRoot::new(b.dir.join("proc"));
        let paths = WriterPaths {
            requests: req,
            dumps: dumps.clone(),
            root_uid: b.host.root_uid,
        };
        let r = run_writer(capture(), &paths, &procfs, dd::MAX_CORE_BYTES).unwrap_err();
        assert!(!r.transient, "{unit}");
        assert!(r.detail.contains("key-holding"), "{unit}: {}", r.detail);
        assert!(procfs.opened().is_empty(), "{unit}: {:?}", procfs.opened());
        assert_eq!(std::fs::read_dir(&dumps).unwrap().count(), 0, "{unit}");
    }
}

/// DENY at the writer: a process whose cgroup is not the provider unit's (an exited process whose pid was reused) is
/// refused after reading only its cgroup; no core is written.
#[test]
fn s211_the_writer_refuses_a_process_of_another_unit() {
    let b = bed();
    let dumps = b.dir.join("dumps");
    std::fs::create_dir_all(&dumps).unwrap();
    let req = b.dir.join("req");
    write_request_raw(&req, "nv-stx-provider@cp-023.service", "cp-023");
    fake_proc(&b.dir.join("proc"), PID, "nv-stx-kms.service", MAPS, &mem());
    let procfs = ProcRoot::new(b.dir.join("proc"));
    let paths = WriterPaths {
        requests: req,
        dumps: dumps.clone(),
        root_uid: b.host.root_uid,
    };
    let r = run_writer(capture(), &paths, &procfs, dd::MAX_CORE_BYTES).unwrap_err();
    assert!(r.detail.contains("cgroup"), "{}", r.detail);
    assert_eq!(procfs.opened(), [format!("{PID}/cgroup")]);
    assert_eq!(std::fs::read_dir(&dumps).unwrap().count(), 0);
}

fn core_of(b: &Bed, cap: u64) -> (Vec<u8>, CoreSummary) {
    let proc_dir = b.dir.join("proc");
    fake_proc(
        &proc_dir,
        PID,
        "nv-stx-provider@cp-023.service",
        MAPS,
        &mem(),
    );
    let path = b.dir.join(format!("core-{cap}"));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let s = write_core(&ProcRoot::new(&proc_dir), PID, &mut f, cap).unwrap();
    (std::fs::read(&path).unwrap(), s)
}

/// The core over a fake `/proc`: one `PT_NOTE` (`NT_PRPSINFO`, "CORE") then one `PT_LOAD` per chosen mapping, in
/// order (the guard page, `[vvar]` and the `/dev/` mapping are skipped); each loaded segment holds exactly the bytes
/// at its addresses; the mapping past the end of `mem` reads empty and is left empty and counted.
#[test]
fn s211_the_core_carries_the_chosen_mappings_exactly() {
    let b = bed();
    let (core, s) = core_of(&b, dd::MAX_CORE_BYTES);
    let ph = read_core(&core);
    assert_eq!(ph[0].kind, 4);
    let note = bytes_of(&core, &ph[0]);
    assert_eq!(
        &note[..12],
        [5u32.to_ne_bytes(), 136u32.to_ne_bytes(), 3u32.to_ne_bytes()].concat()
    );
    assert_eq!(&note[12..17], b"CORE\0");
    // pr_pid and pr_fname
    assert_eq!(
        &note[20 + 24..20 + 28],
        i32::try_from(PID).unwrap().to_ne_bytes()
    );
    assert!(note[20 + 40..].starts_with(b"nv-stx-cp-023"));
    let loads: Vec<&Ph> = ph.iter().filter(|p| p.kind == 1).collect();
    assert_eq!(loads.len(), s.segments.len());
    assert_eq!(
        loads
            .iter()
            .map(|p| (p.vaddr, p.vaddr + p.memsz))
            .collect::<Vec<_>>(),
        [
            (0x10000, 0x12000),
            (0x12000, 0x13000),
            (0x50000, 0x52000),
            (0x60000, 0x61000)
        ]
    );
    assert_eq!(
        s.segments,
        [
            (0x10000, 0x12000),
            (0x12000, 0x13000),
            (0x50000, 0x52000),
            (0x60000, 0x61000)
        ]
    );
    assert_eq!(loads[0].flags, 5);
    assert_eq!(loads[1].flags, 6);
    assert_eq!(bytes_of(&core, loads[0]), vec![0xa1; 0x2000]);
    assert_eq!(bytes_of(&core, loads[1]), vec![0xb2; 0x1000]);
    assert_eq!(bytes_of(&core, loads[2]), vec![0xc3; 0x2000]);
    assert_eq!(loads[3].filesz, 0, "the unreadable mapping is left empty");
    assert_eq!(s.unreadable_segments, 1);
    assert_eq!(s.truncated_bytes, 0);
}

/// The size cap: memory past the cap is left out (a partial segment, then empty ones) and counted as truncated; the
/// core is still one `PT_LOAD` per chosen mapping.
#[test]
fn s211_the_size_cap_truncates_and_counts() {
    let b = bed();
    let (core, s) = core_of(&b, 0x2800);
    let loads: Vec<Ph> = read_core(&core)
        .into_iter()
        .filter(|p| p.kind == 1)
        .collect();
    assert_eq!(loads.len(), 4);
    assert_eq!(
        loads.iter().map(|p| p.filesz).collect::<Vec<_>>(),
        [0x2000, 0x800, 0, 0]
    );
    assert_eq!(bytes_of(&core, &loads[1]), vec![0xb2; 0x800]);
    assert_eq!(loads.iter().map(|p| p.filesz).sum::<u64>(), 0x2800);
    assert_eq!(s.truncated_bytes, 0x800 + 0x2000 + 0x1000);
    assert_eq!(s.unreadable_segments, 0, "nothing past the cap is read");
}

static PATTERN: [u8; 64] = *b"nv-stx S2.11 dev dump writer pattern: 0123456789abcdefghijklmnop";

/// The writer against this test's own process (`/proc/self`, no ptrace): a parseable ELF core with one `PT_LOAD` per
/// mapping it chose, and the segment holding a static pattern carries the pattern's bytes.
#[test]
fn s211_the_writer_dumps_its_own_process() {
    let b = bed();
    let path = b.dir.join("self.core");
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let cap = 256 << 20;
    let s = write_core(&ProcRoot::new("/proc"), std::process::id(), &mut f, cap).unwrap();
    drop(f);
    let core = std::fs::read(&path).unwrap();
    let ph = read_core(&core);
    let loads: Vec<&Ph> = ph.iter().filter(|p| p.kind == 1).collect();
    assert!(!loads.is_empty());
    assert_eq!(loads.len(), s.segments.len());
    for (p, (start, end)) in loads.iter().zip(&s.segments) {
        assert_eq!((p.vaddr, p.vaddr + p.memsz), (*start, *end));
        assert!(p.filesz <= p.memsz);
    }
    assert!(loads.iter().map(|p| p.filesz).sum::<u64>() <= cap);
    let addr = PATTERN.as_ptr() as u64;
    let seg = loads
        .iter()
        .find(|p| p.vaddr <= addr && addr + 64 <= p.vaddr + p.memsz)
        .expect("the pattern's mapping is chosen");
    assert_eq!(
        seg.filesz, seg.memsz,
        "the binary's own mappings come first and are whole"
    );
    let o = usize::try_from(seg.offset + (addr - seg.vaddr)).unwrap();
    assert_eq!(&core[o..o + 64], &PATTERN);
}

/// The writer's root refusal reads the EFFECTIVE uid through `nv_stx_net::proc_ids::current()` (no rustix `process`;
/// the backstop's x86 helper dist build of 18 Nov 2026 has no such feature). DENY: effective uid 0, and an unread uid,
/// read as root, so the writer refuses. ALLOW: a non-root effective uid, and this test process's own (not root).
#[test]
fn the_writer_refuses_an_effective_root_uid_and_fails_closed() {
    use super::effective_uid_is_root as root;
    // DENY
    assert!(root(Some(0)));
    assert!(root(None));
    // ALLOW
    assert!(!root(Some(998)));
    let own = nv_stx_net::proc_ids::current().ok().map(|ids| ids.euid);
    assert!(own.is_some(), "this test reads its own process ids");
    if own != Some(0) {
        assert!(!root(own), "this test's own effective uid reads as root");
    }
}

// ------------------------------------------------------------------------------------------------- S2.11 slice 3

fn profile_request(instance: &str, seconds: u64, hz: u64) -> HelperRequest {
    HelperRequest {
        action: HelperAction::DevProfile {
            installation_id: installation(),
            instance: instance.parse().unwrap(),
            capture_id: capture(),
            session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
            spec: dd::ProfileSpec::new(seconds, hz).unwrap(),
        },
        ..request(instance)
    }
}

/// The profile writer over a fake `/proc` with a fake perf that writes `bytes` to its `-o` file; the argv perf got is
/// kept in `seen`.
fn fake_profiler<'a>(
    paths: &'a WriterPaths,
    procfs: &'a ProcRoot,
    bytes: &'a [u8],
    seen: &'a std::cell::RefCell<Vec<String>>,
) -> Box<dyn FnMut() -> Result<(), Refusal> + 'a> {
    use std::os::unix::process::ExitStatusExt;
    Box::new(move || {
        run_profile(capture(), paths, procfs, &mut |args| {
            let a: Vec<String> = args
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            let out = a
                .iter()
                .position(|x| x == "-o")
                .map(|i| a[i + 1].clone())
                .unwrap();
            std::fs::write(&out, bytes).unwrap();
            *seen.borrow_mut() = a;
            Ok(std::process::ExitStatus::from_raw(0))
        })?;
        let (au, ag) = account_ids();
        std::os::unix::fs::chown(
            paths.dumps.join(dd::profile_name(capture())),
            Some(au),
            Some(ag),
        )
        .unwrap();
        Ok(())
    })
}

/// S2.11 slice 3, ALLOW: cp-023 in development mode, end to end. The helper starts the profile writer unit (not the
/// dump writer), which runs perf at the requested spec against the unit's MainPID with frame-pointer call chains and the
/// size cap; the helper seals the profile (root:agent 0440), writes its label itself (root:agent 0440, class
/// dev-profile) and reports the file's size and SHA-256 with the spec.
#[test]
fn s211_cp023_profile_in_development_end_to_end() {
    let b = bed();
    let unit = "nv-stx-provider@cp-023.service";
    let proc_dir = b.dir.join("proc");
    fake_proc(&proc_dir, PID, unit, MAPS, &mem());
    let procfs = ProcRoot::new(&proc_dir);
    let paths = writer_paths(&b);
    let seen = std::cell::RefCell::new(Vec::new());
    let data = b"PERFILE2-fake-profile".to_vec();
    let mut p = Ports {
        writer: Some(fake_profiler(&paths, &procfs, &data, &seen)),
        ..ports()
    };
    let detail = serve(
        &b.host,
        b.host.root_gid,
        &profile_request("cp-023", 5, 99),
        &mut dev_journal("cp-023"),
        &mut p,
    )
    .unwrap();
    assert_eq!(
        p.calls,
        [
            format!("main_pid {unit}"),
            format!("user {unit}"),
            "daemon-reload".to_owned(),
            format!("start {}", dd::profile_unit(capture())),
            "daemon-reload".to_owned(),
        ]
    );
    let a = seen.borrow().join(" ");
    for want in [
        format!("record -p {PID} -F 99 -g --call-graph fp -m 16 -N -B --max-size=64M -o "),
        "-- /usr/bin/sleep 5".to_owned(),
    ] {
        assert!(a.contains(&want), "{a}");
    }
    let r = dd::ProfileReport::from_detail(&detail).unwrap();
    assert_eq!(
        (r.size, r.sha256),
        (
            u64::try_from(data.len()).unwrap(),
            nv_stx_package::sha256(&data)
        )
    );
    assert_eq!((r.spec.seconds(), r.spec.hz()), (5, 99));
    let meta = |p: &Path| {
        let m = std::fs::metadata(p).unwrap();
        (m.uid(), m.mode() & 0o7777)
    };
    let root = b.host.root_uid;
    assert_eq!(
        meta(&paths.dumps.join(dd::profile_name(capture()))),
        (root, 0o440)
    );
    let lp = paths.dumps.join(dd::label_name(capture()));
    assert_eq!(meta(&lp), (root, 0o440));
    assert_eq!(meta(&paths.dumps), (root, 0o750));
    let label = dd::ProfileLabel::parse(&std::fs::read(&lp).unwrap()).unwrap();
    assert_eq!(
        (
            label.instance.as_str(),
            label.installation_id,
            label.pid,
            label.spec
        ),
        (
            "cp-023",
            installation(),
            PID,
            dd::ProfileSpec::new(5, 99).unwrap()
        )
    );
    assert!(!dropin_path_of(&b, &dd::profile_unit(capture())).exists());
}

fn dropin_path_of(b: &Bed, unit: &str) -> PathBuf {
    b.dir
        .join(format!("run/systemd/system/{unit}.d/{USER_DROPIN}"))
}

/// S2.11 slice 3, DENY (CT-DEP-45, XO Q3): a key-holding target is refused on its unit name before any systemctl call,
/// request file or directory, so perf never runs; cp-005's own profile request is refused the same way.
#[test]
fn s211_a_key_holding_target_is_refused_before_any_profile() {
    let b = bed();
    let ran = std::cell::Cell::new(false);
    for unit in ["nv-stx-kms.service", "nv-stx-provider@cp-005.service"] {
        let mut p = Ports {
            writer: Some(Box::new(|| {
                ran.set(true);
                Ok(())
            })),
            ..ports()
        };
        let t = Target {
            profile: dd::ProfileSpec::new(1, 99),
            ..target(unit)
        };
        let r = serve_target(
            &b.host,
            b.host.root_gid,
            &profile_request("cp-005", 1, 99),
            &t,
            &mut dev_journal("cp-005"),
            &mut p,
        )
        .unwrap_err();
        assert!(
            r.detail.contains(dd::KEY_HOLDING_REFUSAL),
            "{unit}: {}",
            r.detail
        );
        assert!(p.calls.is_empty(), "{unit}: {:?}", p.calls);
    }
    let mut p = ports();
    let r = serve(
        &b.host,
        b.host.root_gid,
        &profile_request("cp-005", 1, 99),
        &mut dev_journal("cp-005"),
        &mut p,
    )
    .unwrap_err();
    assert!(r.detail.contains(dd::KEY_HOLDING_REFUSAL), "{}", r.detail);
    assert!(p.calls.is_empty());
    assert!(!ran.get());
    assert!(!b.dir.join("var/lib/nv-stx/dev").exists());
}

/// S2.11 slice 3, DENY: the profile writer refuses a dump request before perf runs or any file is written.
#[test]
fn s211_the_profile_writer_refuses_a_dump_request() {
    use std::os::unix::process::ExitStatusExt;
    let b = bed();
    let unit = "nv-stx-provider@cp-023.service";
    let proc_dir = b.dir.join("proc");
    fake_proc(&proc_dir, PID, unit, MAPS, &mem());
    let procfs = ProcRoot::new(&proc_dir);
    let paths = writer_paths(&b);
    let ran = std::cell::Cell::new(false);
    // a dump request at the profile writer
    let mut p = Ports {
        writer: Some(Box::new(|| {
            let r = run_profile(capture(), &paths, &procfs, &mut |_| {
                ran.set(true);
                Ok(std::process::ExitStatus::from_raw(0))
            });
            assert!(
                r.unwrap_err()
                    .detail
                    .contains("a dump request reached the profile writer")
            );
            Err(Refusal::refused("stop"))
        })),
        ..ports()
    };
    let _ = serve(
        &b.host,
        b.host.root_gid,
        &request("cp-023"),
        &mut dev_journal("cp-023"),
        &mut p,
    );
    assert!(!ran.get());
    assert!(!paths.dumps.join(dd::profile_name(capture())).exists());
}
