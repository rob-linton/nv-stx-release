//! CT-DEP-80: `nv-stx-helper prepare` (SEAM-19 §3.6 "`prepare` rules", INV-DEP-66), run unprivileged against a
//! temporary root, an id map that treats the test's own uid as root and the agent, and fake children.
//!
//! **Oracle.** [`TABLE`] is the directory table transcribed by hand from SEAM-19 §3.9's text (the plan's §2.3 "seam
//! text" column), never derived from the fragment `prepare` reads. The fragments themselves are the shipped ones,
//! read at run time from `packaging/core/` (never through `include_str!`).
//!
//! Every DENY is paired with a PRESERVE on the same fixture, and every refusal asserts its rule, its class and exit
//! (78 `refused`, 70 `transient`) and, where it applies, that `systemd-tmpfiles` was never called.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nv_stx_config::core_layout::{self as layout, Principal};
use rustix::fs::{FileType, Mode, OFlags, XattrFlags};
use rustix::io::Errno;

use crate::accounts::{self, AgentIds};
use crate::prepare::{
    CAPTURE_BYTES, Call, ChildError, ChildOutput, ChildStatus, Class, Exec, Host, IdMap,
    PREPARE_DEADLINE, ProcEntry, ProcScan, Refusal, Summary, Walk, errno_class, parse_status,
    prepare, run_bounded,
};
use crate::{Actions, EX_CONFIG, EX_SOFTWARE, EX_USAGE, Verb, dispatch, parse_argv};

use Principal::{Agent, Root};

/// Holds every `tracing` callsite's interest open for this whole test process. Call it before any capture through a
/// thread-local `tracing::subscriber::with_default`.
///
/// Why: a callsite caches its interest when it first registers, computed from the dispatchers alive at that moment.
/// With no global default, a parallel test that first reaches the callsite with no subscriber computes "never" from
/// `NoSubscriber`. If that races with this test's own dispatcher registration (which rebuilds every callsite's
/// interest), the "never" can be stored last, and the capture then sees no event: the 1-in-7 empty capture of
/// `webhook_install::tests::p1_install_webhook_file_never_logs_the_content` (23 Nov 2026).
///
/// A process-wide default that is interested in everything and records nothing makes every registration compute
/// "always", so no callsite can cache "never". A thread-local default still takes precedence on its own thread, so
/// each capture sees exactly its own thread's events, as before. This is the same fix as nv-stx-storage's
/// `provider_records` capture (#4031).
pub(crate) fn hold_callsite_interest() {
    struct Interested;
    impl tracing::Subscriber for Interested {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, _: &tracing::Event<'_>) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // Another test binary's global default is never this process's; a refusal here means one is already set,
        // and any global default already holds every callsite's interest open the same way.
        let _ = tracing::subscriber::set_global_default(Interested);
    });
}

/// The §2.3 table, transcribed from SEAM-19 §3.9's text: path, owner, group, mode.
const TABLE: [(&str, Principal, Principal, u32); 30] = [
    ("/etc/nv-stx", Root, Root, 0o755),
    ("/etc/nv-stx/trust", Root, Root, 0o755),
    ("/var/lib/nv-stx", Root, Root, 0o755),
    ("/var/lib/nv-stx/agent", Agent, Agent, 0o700),
    ("/var/lib/nv-stx/agent/journal", Agent, Agent, 0o700),
    ("/var/lib/nv-stx/agent/audit", Agent, Agent, 0o700),
    ("/var/lib/nv-stx/agent/log", Agent, Agent, 0o700),
    ("/var/lib/nv-stx/agent/identity", Agent, Agent, 0o700),
    ("/var/lib/nv-stx/agent/recovery", Agent, Agent, 0o700),
    ("/var/lib/nv-stx/core", Root, Root, 0o700),
    ("/var/lib/nv-stx/core-updater", Root, Agent, 0o750),
    ("/var/lib/nv-stx/packages", Agent, Agent, 0o750),
    ("/var/lib/nv-stx/packages/uploads", Agent, Agent, 0o750),
    ("/var/lib/nv-stx/packages/staged", Agent, Agent, 0o750),
    ("/var/lib/nv-stx/releases", Root, Root, 0o755),
    ("/var/lib/nv-stx/roles", Root, Root, 0o755),
    ("/var/lib/nv-stx/installations", Root, Root, 0o755),
    ("/var/lib/nv-stx/services", Root, Root, 0o755),
    ("/var/lib/nv-stx/spool", Root, Root, 0o755),
    ("/var/lib/nv-stx/producers", Root, Root, 0o755),
    ("/var/lib/nv-stx/keys", Root, Root, 0o755),
    ("/var/cache/nv-stx", Root, Root, 0o755),
    ("/var/cache/nv-stx/code", Agent, Agent, 0o750),
    ("/run/nv-stx", Root, Root, 0o755),
    ("/run/nv-stx/helper", Root, Root, 0o755),
    ("/run/nv-stx/helper/queue", Root, Agent, 0o770),
    ("/run/nv-stx/helper/results", Root, Agent, 0o770),
    ("/run/nv-stx/updater", Root, Root, 0o755),
    ("/run/nv-stx/updater/queue", Root, Agent, 0o770),
    ("/run/nv-stx/updater/results", Root, Agent, 0o770),
];

pub(crate) const BASE_PASSWD: &str =
    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
pub(crate) const BASE_GROUP: &str = "root:x:0:\ndaemon:x:1:\n";
pub(crate) const AGENT_PW: &str =
    "nvstx-agent:x:990:990:nv-stx node agent:/var/lib/nv-stx/agent:/usr/sbin/nologin";
pub(crate) const AGENT_GR: [&str; 5] = [
    "nvstx-agent:x:990:",
    "nvstx-admin:x:991:nvstx-agent",
    "nvstx-recovery:x:992:nvstx-agent",
    "nvstx-mdadmin:x:993:nvstx-agent",
    "nvstx-svcadmit:x:994:nvstx-agent",
];
const AGENT_UID: u32 = 990;

/// The `systemd-tmpfiles` stand-in of the role-directory tests (EX-D0-08 PR 2): `argv` must be exactly
/// `[/usr/bin/systemd-tmpfiles, --create, <one absolute file below /var/lib/nv-stx/releases/>]` (never `--remove`,
/// `--clean`, `--boot`, a directory or a glob). It reads that file beneath the test root `root` and, as systemd-tmpfiles
/// would, creates each `d`/`D` path (with its parents) and each `f` path that is absent; `z` creates nothing. Returns
/// the paths of the lines it applied, in file order. It never validates: that is the helper's job under test.
pub(crate) fn tmpfiles_stand_in(root: &Path, argv: &[String]) -> Vec<String> {
    let [prog, op, file] = argv else {
        panic!("systemd-tmpfiles argv is not [program, --create, file]: {argv:?}");
    };
    assert_eq!(prog, "/usr/bin/systemd-tmpfiles");
    assert_eq!(op, "--create");
    assert!(
        file.starts_with("/var/lib/nv-stx/releases/")
            && file.ends_with("/share/tmpfiles.d/nv-stx-role.conf")
            && !file.contains(['*', '?', '[']),
        "{file}"
    );
    let text = std::fs::read_to_string(root.join(file.trim_start_matches('/'))).unwrap();
    let mut applied = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        let p = root.join(f[1].trim_start_matches('/'));
        match f[0] {
            "d" | "D" => std::fs::create_dir_all(&p).unwrap(),
            "f" if !p.exists() => {
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, b"").unwrap();
            }
            "f" | "z" => {}
            other => panic!("the stand-in applies d, D, f and z lines only, not {other}"),
        }
        applied.push(f[1].to_owned());
    }
    applied
}
const AGENT_GID: u32 = 990;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn shipped(name: &str) -> Vec<u8> {
    let path = repo().join("packaging/core").join(name).join("nv-stx.conf");
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("harness: {} unreadable: {e} (NO DATA)", path.display()))
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// The temporary root
// ---------------------------------------------------------------------------------------------------------------

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A unique directory under `std::env::temp_dir()` (no `tempfile` crate, §15.1 R13), removed on drop.
struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("nvstx-prep-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        chmod(&path, 0o755);
        Self { path }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel.trim_start_matches('/'))
    }

    /// Creates `rel` and any missing parent, each 0755, then sets `rel` to `mode`.
    fn mkdir(&self, rel: &str, mode: u32) {
        let mut at = self.path.clone();
        for c in rel.trim_start_matches('/').split('/') {
            at.push(c);
            if std::fs::symlink_metadata(&at).is_err() {
                std::fs::create_dir(&at).unwrap();
                chmod(&at, 0o755);
            }
        }
        chmod(&at, mode);
    }

    fn write(&self, rel: &str, bytes: &[u8], mode: u32) {
        let p = self.p(rel);
        if std::fs::symlink_metadata(&p).is_ok() {
            chmod(&p, 0o644);
        }
        std::fs::write(&p, bytes).unwrap();
        chmod(&p, mode);
    }

    fn fd(&self) -> OwnedFd {
        rustix::fs::open(
            &self.path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Fake children and process table
// ---------------------------------------------------------------------------------------------------------------

/// How the fake `systemd-tmpfiles` behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tmp {
    /// `d` semantics: create a missing directory, set the mode of every listed one (it cannot chown).
    Faithful,
    /// Does nothing and exits 0.
    Noop,
    /// Faithful, then sets one listed directory to a wrong mode.
    WrongMode,
}

/// A fault injected into one call.
#[derive(Debug, Clone, Copy)]
enum Fault {
    Status(ChildStatus),
    Fail(ChildError),
    /// Takes this long (bounded by the timeout it is given, past which it is a timeout), then behaves normally.
    Sleep(Duration),
}

struct FakeExec {
    root: PathBuf,
    tmpfiles: Cell<Tmp>,
    faults: RefCell<Vec<(Call, Fault)>>,
    getent_uid_skew: Cell<bool>,
    calls: RefCell<Vec<(Call, Duration)>>,
}

fn ok(stdout: Vec<u8>) -> ChildOutput {
    ChildOutput {
        status: ChildStatus::Exited(0),
        stdout,
        stderr: Vec::new(),
    }
}

impl FakeExec {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            tmpfiles: Cell::new(Tmp::Faithful),
            faults: RefCell::new(Vec::new()),
            getent_uid_skew: Cell::new(false),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn fault(&self, call: Call, fault: Fault) {
        self.faults.borrow_mut().push((call, fault));
    }

    fn called(&self, call: Call) -> bool {
        self.calls.borrow().iter().any(|(c, _)| *c == call)
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.root.join(rel)).unwrap()
    }

    fn sysusers(&self) {
        let mut passwd = self.read("etc/passwd");
        if !passwd.lines().any(|l| l.starts_with("nvstx-agent:")) {
            passwd.push_str(AGENT_PW);
            passwd.push('\n');
            std::fs::write(self.root.join("etc/passwd"), passwd).unwrap();
        }
        let mut group = self.read("etc/group");
        for line in AGENT_GR {
            let name = line.split(':').next().unwrap();
            if !group.lines().any(|l| l.split(':').next() == Some(name)) {
                group.push_str(line);
                group.push('\n');
            }
        }
        std::fs::write(self.root.join("etc/group"), group).unwrap();
    }

    fn tmpfiles(&self) {
        if self.tmpfiles.get() == Tmp::Noop {
            return;
        }
        let bytes = std::fs::read(
            self.root
                .join(layout::TMPFILES_FRAGMENT.trim_start_matches('/')),
        )
        .unwrap();
        for spec in layout::parse_tmpfiles(&bytes).unwrap() {
            let p = self.root.join(spec.relative());
            if std::fs::symlink_metadata(&p).is_err() {
                std::fs::create_dir_all(&p).unwrap();
            }
            chmod(&p, u32::from(spec.mode));
        }
        if self.tmpfiles.get() == Tmp::WrongMode {
            chmod(&self.root.join("var/lib/nv-stx/core"), 0o755);
        }
    }

    fn getent(&self, file: &str, names: &[&str]) -> ChildOutput {
        let text = self.read(file);
        let mut out = String::new();
        let mut all = true;
        for name in names {
            match text.lines().find(|l| l.split(':').next() == Some(*name)) {
                Some(line) if self.getent_uid_skew.get() && file == "etc/passwd" => {
                    out.push_str(&line.replace(":990:", ":989:"));
                    out.push('\n');
                }
                Some(line) => {
                    out.push_str(line);
                    out.push('\n');
                }
                None => all = false,
            }
        }
        ChildOutput {
            status: ChildStatus::Exited(if all { 0 } else { 2 }),
            stdout: out.into_bytes(),
            stderr: Vec::new(),
        }
    }
}

impl Exec for FakeExec {
    fn run(&self, call: Call, timeout: Duration) -> Result<ChildOutput, ChildError> {
        self.calls.borrow_mut().push((call, timeout));
        let fault = self
            .faults
            .borrow()
            .iter()
            .find(|(c, _)| *c == call)
            .map(|(_, f)| *f);
        match fault {
            Some(Fault::Status(status)) => {
                return Ok(ChildOutput {
                    status,
                    stdout: Vec::new(),
                    stderr: b"fake failure".to_vec(),
                });
            }
            Some(Fault::Fail(e)) => return Err(e),
            Some(Fault::Sleep(d)) => {
                std::thread::sleep(d.min(timeout));
                if d > timeout {
                    return Err(ChildError::Timeout);
                }
            }
            None => {}
        }
        Ok(match call {
            Call::Sysusers => {
                self.sysusers();
                ok(Vec::new())
            }
            Call::Tmpfiles => {
                self.tmpfiles();
                ok(Vec::new())
            }
            Call::GetentPasswd => self.getent("etc/passwd", &["nvstx-agent"]),
            Call::GetentGroup => self.getent(
                "etc/group",
                &[
                    "nvstx-agent",
                    "nvstx-admin",
                    "nvstx-recovery",
                    "nvstx-mdadmin",
                    "nvstx-svcadmit",
                ],
            ),
        })
    }
}

struct FakeProcs {
    euid: Cell<u32>,
    entries: RefCell<Vec<ProcEntry>>,
    error: Cell<Option<Errno>>,
}

impl FakeProcs {
    fn new() -> Self {
        Self {
            euid: Cell::new(0),
            entries: RefCell::new(Vec::new()),
            error: Cell::new(None),
        }
    }
}

impl ProcScan for FakeProcs {
    fn euid(&self) -> Result<u32, Errno> {
        Ok(self.euid.get())
    }

    fn scan(&self) -> Result<Vec<ProcEntry>, Errno> {
        match self.error.get() {
            Some(e) => Err(e),
            None => Ok(self.entries.borrow().clone()),
        }
    }
}

fn proc_entry(pid: u32, state: char, uid: u32, gid: u32, groups: Vec<u32>) -> ProcEntry {
    ProcEntry {
        pid,
        state,
        uids: [uid; 4],
        gids: [gid; 4],
        groups,
        threads: Some(1),
        cgroup: "0::/system.slice/test.service".to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The fixture
// ---------------------------------------------------------------------------------------------------------------

struct Fx {
    root: TempRoot,
    exec: FakeExec,
    procs: FakeProcs,
    ids: IdMap,
    uid: u32,
    gid: u32,
}

impl Fx {
    /// A fresh root: the OS directories, the shipped fragments (0444), and account files without the agent.
    fn new(name: &str) -> Self {
        let root = TempRoot::new(name);
        for d in [
            "etc",
            "var/lib",
            "var/cache",
            "run",
            "usr/lib/nv-stx/core/share/sysusers.d",
        ] {
            root.mkdir(d, 0o755);
        }
        root.mkdir("usr/lib/nv-stx/core/share/tmpfiles.d", 0o755);
        root.write(layout::TMPFILES_FRAGMENT, &shipped("tmpfiles.d"), 0o444);
        root.write(layout::SYSUSERS_FRAGMENT, &shipped("sysusers.d"), 0o444);
        root.write("etc/passwd", BASE_PASSWD.as_bytes(), 0o644);
        root.write("etc/group", BASE_GROUP.as_bytes(), 0o644);
        let meta = std::fs::metadata(&root.path).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        let exec = FakeExec::new(&root.path);
        Self {
            root,
            exec,
            procs: FakeProcs::new(),
            ids: IdMap::for_test(uid, gid).with_agent(uid, gid),
            uid,
            gid,
        }
    }

    /// A root on which one `prepare` has already run, with the call log cleared.
    fn prepared(name: &str) -> Self {
        let fx = Self::new(name);
        fx.run().unwrap();
        fx.exec.calls.borrow_mut().clear();
        fx
    }

    /// Writes account files that hold the agent: `agent` replaces the agent's passwd line, `groups` its group
    /// lines, `extra` is appended to passwd.
    fn accounts(&self, agent: &str, groups: [&str; 5], extra: &str) {
        let passwd = format!("{BASE_PASSWD}{agent}\n{extra}");
        let group = format!("{BASE_GROUP}{}\n", groups.join("\n"));
        self.root.write("etc/passwd", passwd.as_bytes(), 0o644);
        self.root.write("etc/group", group.as_bytes(), 0o644);
    }

    fn host(&self, ids: IdMap) -> Host<'_> {
        Host::for_test(self.root.fd(), ids, &self.exec, &self.procs)
    }

    fn run(&self) -> Result<Summary, Refusal> {
        prepare(&self.host(self.ids))
    }

    fn run_with(&self, ids: IdMap) -> Result<Summary, Refusal> {
        prepare(&self.host(ids))
    }

    fn tmpfiles_called(&self) -> bool {
        self.exec.called(Call::Tmpfiles)
    }

    /// (path, inode, mode, uid, gid) of every table path that exists.
    fn snapshot(&self) -> Vec<(String, u64, u32, u32, u32)> {
        TABLE
            .iter()
            .filter_map(|(path, ..)| {
                let m = std::fs::symlink_metadata(self.root.p(path)).ok()?;
                Some((
                    (*path).to_owned(),
                    m.ino(),
                    m.mode() & 0o7777,
                    m.uid(),
                    m.gid(),
                ))
            })
            .collect()
    }
}

/// Asserts a refusal with `rule`, of `class`, and its exit; returns it.
fn deny(result: Result<Summary, Refusal>, rule: &str, class: Class) -> Refusal {
    let r = match result {
        Ok(s) => panic!("expected a refusal `{rule}`, got success {s:?}"),
        Err(r) => r,
    };
    assert_eq!(r.rule(), rule, "rule (refusal: {r})");
    assert_eq!(r.class(), class, "class (refusal: {r})");
    let exit = match class {
        Class::Refused => EX_CONFIG,
        Class::Transient => EX_SOFTWARE,
    };
    assert_eq!(r.exit(), exit, "exit (refusal: {r})");
    r
}

fn pass(result: Result<Summary, Refusal>) -> Summary {
    match result {
        Ok(s) => s,
        Err(r) => panic!("expected success, got refusal: {r}"),
    }
}

/// A refusal before tmpfiles: refused, and tmpfiles never ran.
fn deny_before_tmpfiles(fx: &Fx, rule: &str, class: Class) -> Refusal {
    // the call log of an earlier PRESERVE run on the same fixture is not this run's
    fx.exec.calls.borrow_mut().clear();
    let r = deny(fx.run(), rule, class);
    assert!(
        !fx.tmpfiles_called(),
        "tmpfiles ran after a refusal `{rule}`"
    );
    r
}

// ---------------------------------------------------------------------------------------------------------------
// U1, U2: symlinks
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_u1_symlink_at_a_listed_path_is_refused() {
    let fx = Fx::prepared("u1");
    let journal = fx.root.p("var/lib/nv-stx/agent/journal");
    // PRESERVE: the same tree with a real journal/
    pass(fx.run());
    std::fs::remove_dir(&journal).unwrap();
    symlink("../../../../etc", &journal).unwrap();
    let etc_before = std::fs::metadata(fx.root.p("etc")).unwrap();
    fx.exec.calls.borrow_mut().clear();
    let r = deny_before_tmpfiles(&fx, "symlink", Class::Refused);
    assert_eq!(
        r.fields().path.as_deref(),
        Some("/var/lib/nv-stx/agent/journal")
    );
    let etc_after = std::fs::metadata(fx.root.p("etc")).unwrap();
    assert_eq!(
        (etc_before.ino(), etc_before.mode(), etc_before.uid()),
        (etc_after.ino(), etc_after.mode(), etc_after.uid()),
        "the symlink's target changed"
    );
}

#[test]
fn ct_dep_80_u2_symlink_at_an_ancestor_is_refused() {
    let fx = Fx::prepared("u2");
    pass(fx.run()); // PRESERVE: a real directory
    let nvstx = fx.root.p("var/lib/nv-stx");
    let elsewhere = fx.root.p("var/elsewhere");
    std::fs::rename(&nvstx, &elsewhere).unwrap();
    symlink("../elsewhere", &nvstx).unwrap();
    fx.exec.calls.borrow_mut().clear();
    let r = deny_before_tmpfiles(&fx, "symlink", Class::Refused);
    assert_eq!(r.fields().path.as_deref(), Some("/var/lib/nv-stx"));
}

// ---------------------------------------------------------------------------------------------------------------
// U3: a foreign owner
// ---------------------------------------------------------------------------------------------------------------

/// An unprivileged test owns every file it creates, so a foreign owner is modelled by mapping root and the agent
/// to uids other than the test's. Steps 2 and 5 would then refuse the fragments and account files first, so the
/// node rule of step 7 is driven directly through `Walk` (the same code `prepare` runs).
#[test]
fn ct_dep_80_u3_a_foreign_owner_is_refused_never_reowned() {
    let fx = Fx::prepared("u3");
    let specs = layout::parse_tmpfiles(&shipped("tmpfiles.d")).unwrap();
    let agent = AgentIds {
        uid: AGENT_UID,
        gid: AGENT_GID,
    };
    let rel = "var/lib/nv-stx/agent";
    let open = || crate::fsview::open_dir(&fx.root.fd(), rel).unwrap();
    // PRESERVE: the test uid is root and the agent
    let host = fx.host(fx.ids);
    Walk::new(&host, &specs, agent)
        .check_node(rel, &open())
        .unwrap();
    pass(fx.run());
    // DENY: root and the agent are other uids, so the test uid is foreign
    let foreign =
        IdMap::for_test(fx.uid.wrapping_add(1), fx.gid).with_agent(fx.uid.wrapping_add(2), fx.gid);
    let host = fx.host(foreign);
    let r = Walk::new(&host, &specs, agent).check_node(rel, &open());
    let r = deny(
        r.map(|_| Summary {
            created: 0,
            adjusted: 0,
            checked: 0,
        }),
        "foreign_owner",
        Class::Refused,
    );
    assert_eq!(r.fields().path.as_deref(), Some("/var/lib/nv-stx/agent"));
    assert_eq!(r.fields().expected_uid, Some(fx.uid.wrapping_add(2)));
    assert_eq!(r.fields().actual_uid, Some(fx.uid));
    // the whole pre-walk refuses too (at the root, which is foreign as well)
    let r = Walk::new(&host, &specs, agent).pre_walk();
    deny(
        r.map(|_| Summary {
            created: 0,
            adjusted: 0,
            checked: 0,
        }),
        "foreign_owner",
        Class::Refused,
    );
    // and a full run refuses before tmpfiles (the fragments are not root's)
    fx.exec.calls.borrow_mut().clear();
    deny(fx.run_with(foreign), "fragment_untrusted", Class::Refused);
    assert!(!fx.tmpfiles_called());
}

// ---------------------------------------------------------------------------------------------------------------
// U4, U5, U22: writers
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_u4_a_world_writable_ancestor_is_refused() {
    let fx = Fx::prepared("u4");
    pass(fx.run()); // PRESERVE: 0755
    chmod(&fx.root.p("var/lib"), 0o777);
    let r = deny_before_tmpfiles(&fx, "foreign_writer", Class::Refused);
    assert_eq!(r.fields().path.as_deref(), Some("/var/lib"));
}

#[test]
fn ct_dep_80_u5_a_group_writer_other_than_the_declared_group_is_refused() {
    let fx = Fx::prepared("u5");
    // PRESERVE: queue 0770 with the declared group
    pass(fx.run());
    // DENY: the agent's group is another gid, so queue's group writer is not the declared one
    let other = IdMap::for_test(fx.uid, fx.gid).with_agent(fx.uid, fx.gid.wrapping_add(1));
    fx.exec.calls.borrow_mut().clear();
    let r = deny(fx.run_with(other), "foreign_writer", Class::Refused);
    assert!(!fx.tmpfiles_called());
    assert_eq!(r.fields().path.as_deref(), Some("/run/nv-stx/helper/queue"));
}

#[test]
fn ct_dep_80_u22_a_group_writable_ancestor_is_refused_while_a_leaf_passes() {
    let fx = Fx::prepared("u22");
    // PRESERVE: queue (a leaf) is 0770 with its declared group
    let queue = std::fs::metadata(fx.root.p("run/nv-stx/helper/queue")).unwrap();
    assert_eq!(queue.mode() & 0o7777, 0o770);
    pass(fx.run());
    // DENY: agent/ at 0770 with the declared group, an ancestor of agent/journal
    chmod(&fx.root.p("var/lib/nv-stx/agent"), 0o770);
    let r = deny_before_tmpfiles(&fx, "group_writable_ancestor", Class::Refused);
    assert_eq!(r.fields().path.as_deref(), Some("/var/lib/nv-stx/agent"));
}

// ---------------------------------------------------------------------------------------------------------------
// U6: non-directories
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_u6_a_regular_file_or_fifo_at_a_listed_path_is_refused() {
    let fx = Fx::prepared("u6");
    pass(fx.run()); // PRESERVE: a directory
    let journal = fx.root.p("var/lib/nv-stx/agent/journal");
    std::fs::remove_dir(&journal).unwrap();
    std::fs::write(&journal, b"x").unwrap();
    fx.exec.calls.borrow_mut().clear();
    let r = deny_before_tmpfiles(&fx, "not_dir", Class::Refused);
    assert_eq!(
        r.fields().path.as_deref(),
        Some("/var/lib/nv-stx/agent/journal")
    );
    std::fs::remove_file(&journal).unwrap();
    let agent = rustix::fs::open(
        fx.root.p("var/lib/nv-stx/agent"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    rustix::fs::mknodat(
        &agent,
        "journal",
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let r = deny_before_tmpfiles(&fx, "not_dir", Class::Refused);
    assert_eq!(
        r.fields().path.as_deref(),
        Some("/var/lib/nv-stx/agent/journal")
    );
}

// ---------------------------------------------------------------------------------------------------------------
// U7, U8, U9: fragments
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_u7_a_tmpfiles_fragment_outside_the_subset_is_refused() {
    let fx = Fx::new("u7");
    pass(fx.run()); // PRESERVE: the shipped fragment
    let base = String::from_utf8(shipped("tmpfiles.d")).unwrap();
    let cases = [
        ("L     /var/lib/nv-stx/x  -  -  -  -  /etc\n", "line_type"),
        ("Z     /var/lib/nv-stx    0755 root root -\n", "line_type"),
        ("r     /var/lib/nv-stx/x\n", "line_type"),
        (
            "d     /var/lib/other     0755 root root -\n",
            "path_outside_roots",
        ),
        (
            "d     /var/lib/nv-stx/../x 0755 root root -\n",
            "path_not_normalised",
        ),
        ("d     /var/lib/nv-stx    0755 root root -\n", "duplicate"),
        (
            "d     /var/lib/nv-stx/x  4755 root root -\n",
            "mode_special_bits",
        ),
    ];
    for (line, grammar) in cases {
        fx.root.write(
            layout::TMPFILES_FRAGMENT,
            format!("{base}{line}").as_bytes(),
            0o444,
        );
        fx.exec.calls.borrow_mut().clear();
        let r = deny(fx.run(), "fragment_grammar", Class::Refused);
        assert_eq!(r.fields().grammar, Some(grammar), "case {line:?}");
        assert!(
            fx.exec.calls.borrow().is_empty(),
            "a child ran after a grammar refusal"
        );
    }
    fx.root
        .write(layout::TMPFILES_FRAGMENT, base.as_bytes(), 0o444);
    pass(fx.run());
}

#[test]
fn ct_dep_80_u8_a_sysusers_fragment_with_a_pinned_id_or_unknown_account_is_refused() {
    let fx = Fx::new("u8");
    // PRESERVE: the shipped fragment, whose u line has a quoted description
    let base = String::from_utf8(shipped("sysusers.d")).unwrap();
    assert!(
        base.contains("\"nv-stx node agent\""),
        "harness: the shipped u line changed (NO DATA)"
    );
    pass(fx.run());
    for (text, grammar) in [
        (
            base.replace("u nvstx-agent     -", "u nvstx-agent     0"),
            "id_pinned",
        ),
        (format!("{base}g nvstx-foo -\n"), "unknown_account"),
    ] {
        fx.root
            .write(layout::SYSUSERS_FRAGMENT, text.as_bytes(), 0o444);
        fx.exec.calls.borrow_mut().clear();
        let r = deny(fx.run(), "fragment_grammar", Class::Refused);
        assert_eq!(r.fields().grammar, Some(grammar));
        assert!(!fx.exec.called(Call::Sysusers));
    }
}

#[test]
fn ct_dep_80_u9_an_untrusted_fragment_is_refused() {
    let fx = Fx::new("u9");
    let rel = layout::TMPFILES_FRAGMENT;
    // PRESERVE: root-owned 0444
    pass(fx.run());
    // a symlink
    let real = fx.root.p("usr/lib/nv-stx/core/share/tmpfiles.d/real.conf");
    std::fs::write(&real, shipped("tmpfiles.d")).unwrap();
    chmod(&real, 0o444);
    std::fs::remove_file(fx.root.p(rel)).unwrap();
    symlink("real.conf", fx.root.p(rel)).unwrap();
    fx.exec.calls.borrow_mut().clear();
    deny(fx.run(), "fragment_untrusted", Class::Refused);
    assert!(fx.exec.calls.borrow().is_empty());
    std::fs::remove_file(fx.root.p(rel)).unwrap();
    // group-writable
    fx.root.write(rel, &shipped("tmpfiles.d"), 0o464);
    deny(fx.run(), "fragment_untrusted", Class::Refused);
    // over 64 KiB (comment padding keeps the grammar valid)
    let mut big = shipped("tmpfiles.d");
    while big.len() <= 64 << 10 {
        big.extend_from_slice(
            b"# padding padding padding padding padding padding padding padding\n",
        );
    }
    fx.root.write(rel, &big, 0o444);
    deny(fx.run(), "fragment_untrusted", Class::Refused);
    // a group-writable ancestor of the fragment
    fx.root.write(rel, &shipped("tmpfiles.d"), 0o444);
    pass(fx.run());
    chmod(&fx.root.p("usr/lib/nv-stx/core/share"), 0o775);
    deny(fx.run(), "fragment_untrusted", Class::Refused);
}

// ---------------------------------------------------------------------------------------------------------------
// U10, U23 (passwd half): accounts
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_u10_each_account_check_refuses() {
    let fx = Fx::new("u10");
    // PRESERVE: the correct entries
    fx.accounts(AGENT_PW, AGENT_GR, "");
    pass(fx.run());
    let g = AGENT_GR;
    // PRESERVE: a supervised role account beside the agent in nvstx-svcadmit (the kms release's
    // `m nvstx-kms nvstx-svcadmit`) is no refusal
    fx.accounts(
        AGENT_PW,
        [
            g[0],
            g[1],
            g[2],
            g[3],
            "nvstx-svcadmit:x:994:nvstx-agent,nvstx-kms",
        ],
        "",
    );
    fx.exec.calls.borrow_mut().clear();
    pass(fx.run());
    let uid0 = AGENT_PW.replace(":990:990:", ":0:990:");
    let uid1000 = AGENT_PW.replace(":990:990:", ":1000:990:");
    let bash = AGENT_PW.replace("/usr/sbin/nologin", "/bin/bash");
    let gid0 = AGENT_PW.replace(":990:990:", ":990:0:");
    let cases: [(&str, [&str; 5], &str, &str); 13] = [
        // a second group entry with the agent group's gid (an alias group, or one of the agent's own groups)
        (
            AGENT_PW,
            [
                g[0],
                g[1],
                g[2],
                "nvstx-mdadmin:x:993:nvstx-agent\nops:x:990:alice",
                g[4],
            ],
            "",
            "account_gid_shared",
        ),
        (
            AGENT_PW,
            [g[0], "nvstx-admin:x:990:nvstx-agent", g[2], g[3], g[4]],
            "",
            "account_gid_shared",
        ),
        (uid0.as_str(), g, "", "account_uid_zero"),
        (uid1000.as_str(), g, "", "account_uid_range"),
        (
            AGENT_PW,
            g,
            "other:x:990:5:x:/:/usr/sbin/nologin\n",
            "account_uid_shared",
        ),
        (bash.as_str(), g, "", "account_shell"),
        (
            gid0.as_str(),
            ["nvstx-agent:x:0:", g[1], g[2], g[3], g[4]],
            "",
            "account_gid_zero",
        ),
        (
            AGENT_PW,
            [g[0], "nvstx-admin:x:991:", g[2], g[3], g[4]],
            "",
            "account_member_missing",
        ),
        // nvstx-svcadmit without the agent: the agent could not give svcadmit.sock its group
        (
            AGENT_PW,
            [g[0], g[1], g[2], g[3], "nvstx-svcadmit:x:994:nvstx-kms"],
            "",
            "account_member_missing",
        ),
        (
            AGENT_PW,
            ["nvstx-agent:x:990:alice", g[1], g[2], g[3], g[4]],
            "",
            "account_extra_member",
        ),
        (
            AGENT_PW,
            [g[0], g[1], g[2], "nvstx-mdadmin:x:0:nvstx-agent", g[4]],
            "",
            "account_group_gid_zero",
        ),
        (
            AGENT_PW,
            [g[0], g[1], g[2], g[3], "nvstx-svcadmit:x:0:nvstx-agent"],
            "",
            "account_group_gid_zero",
        ),
        (
            AGENT_PW,
            g,
            "nvstx-agent:x:991:990:x:/:/usr/sbin/nologin\n",
            "account_duplicate",
        ),
    ];
    for (agent, groups, extra, rule) in cases {
        fx.accounts(agent, groups, extra);
        fx.exec.calls.borrow_mut().clear();
        deny_before_tmpfiles(&fx, rule, Class::Refused);
    }
    // getent disagrees with the files
    fx.accounts(AGENT_PW, AGENT_GR, "");
    fx.exec.getent_uid_skew.set(true);
    fx.exec.calls.borrow_mut().clear();
    deny_before_tmpfiles(&fx, "account_getent_mismatch", Class::Refused);
    fx.exec.getent_uid_skew.set(false);
    // getent exit 2 (key not found) for a name the files list: refused, 78 (§16 R26)
    fx.exec
        .fault(Call::GetentGroup, Fault::Status(ChildStatus::Exited(2)));
    deny_before_tmpfiles(&fx, "account_getent_mismatch", Class::Refused);
}

#[test]
fn ct_dep_80_u23_a_process_or_passwd_entry_holding_the_agent_gid_is_refused() {
    let fx = Fx::new("u23");
    fx.accounts(AGENT_PW, AGENT_GR, "");
    pass(fx.run()); // PRESERVE: no such process or entry
    // a process whose Groups: holds the agent's gid
    fx.procs
        .entries
        .borrow_mut()
        .push(proc_entry(4242, 'S', 1, 1, vec![27, AGENT_GID]));
    fx.exec.calls.borrow_mut().clear();
    let r = deny_before_tmpfiles(&fx, "agent_gid_live", Class::Transient);
    assert_eq!(r.fields().pid, Some(4242));
    assert!(r.err_code().is_none());
    fx.procs.entries.borrow_mut().clear();
    // a passwd entry whose primary gid is the agent's group
    fx.accounts(
        AGENT_PW,
        AGENT_GR,
        "alice:x:1001:990:x:/home/alice:/bin/bash\n",
    );
    deny_before_tmpfiles(&fx, "account_primary_member", Class::Refused);
}

// ---------------------------------------------------------------------------------------------------------------
// U11, R11: live processes
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_u11_a_live_process_with_the_agent_uid_is_refused() {
    let fx = Fx::new("u11");
    pass(fx.run()); // PRESERVE: an empty process list
    fx.procs
        .entries
        .borrow_mut()
        .push(proc_entry(777, 'S', AGENT_UID, 5, vec![]));
    fx.exec.calls.borrow_mut().clear();
    let r = deny_before_tmpfiles(&fx, "agent_uid_live", Class::Transient);
    assert_eq!(r.fields().pid, Some(777));
    assert!(
        r.fields().cgroup.is_some(),
        "the refusal names the process's cgroup (R16)"
    );
}

#[test]
fn ct_dep_80_a_zombie_holding_the_uid_is_not_a_refusal() {
    let fx = Fx::new("r11");
    fx.procs
        .entries
        .borrow_mut()
        .push(proc_entry(778, 'Z', AGENT_UID, AGENT_GID, vec![]));
    pass(fx.run());
    // the same entry alive still refuses
    fx.procs.entries.borrow_mut()[0].state = 'S';
    deny(fx.run(), "agent_uid_live", Class::Transient);
}

#[test]
fn ct_dep_80_a_zombie_leader_with_live_threads_holding_the_uid_is_refused() {
    // nv-stx's A2 ruling: a thread-group leader that called pthread_exit shows State Z while its other threads keep
    // the uid, so only a single-threaded zombie is skipped.
    let fx = Fx::new("r11t");
    let mut leader = proc_entry(779, 'Z', AGENT_UID, AGENT_GID, vec![]);
    leader.threads = Some(3);
    fx.procs.entries.borrow_mut().push(leader);
    deny(fx.run(), "agent_uid_live", Class::Transient);
    // a status with no Threads line is never skipped either (fail closed)
    fx.procs.entries.borrow_mut()[0].threads = None;
    deny(fx.run(), "agent_uid_live", Class::Transient);
    // PRESERVE: once the threads are gone the zombie holds nothing
    fx.procs.entries.borrow_mut()[0].threads = Some(1);
    pass(fx.run());
}

// ---------------------------------------------------------------------------------------------------------------
// U12, U13, R8, R12: children
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_u12_the_post_walk_refuses_what_tmpfiles_left_wrong() {
    let fx = Fx::new("u12");
    fx.exec.tmpfiles.set(Tmp::Noop);
    let r = deny(fx.run(), "postcheck_mismatch", Class::Refused);
    assert!(fx.tmpfiles_called());
    assert_eq!(r.step(), 9);
    fx.exec.tmpfiles.set(Tmp::WrongMode);
    let r = deny(fx.run(), "postcheck_mismatch", Class::Refused);
    assert_eq!(r.fields().path.as_deref(), Some("/var/lib/nv-stx/core"));
    assert_eq!(r.fields().actual_mode, Some(0o755));
    // PRESERVE: the faithful fake
    fx.exec.tmpfiles.set(Tmp::Faithful);
    pass(fx.run());
}

#[test]
fn ct_dep_80_u13_a_failing_child_is_transient_70() {
    let failures = [
        (Call::Sysusers, Fault::Status(ChildStatus::Exited(1))),
        (Call::Sysusers, Fault::Status(ChildStatus::Signaled(9))),
        (Call::Sysusers, Fault::Fail(ChildError::Spawn(Some(2)))),
        (Call::Tmpfiles, Fault::Status(ChildStatus::Exited(1))),
        // getent: NSS unavailable or enumeration unsupported, any status but 0 and 2 (§16 R26)
        (Call::GetentPasswd, Fault::Status(ChildStatus::Exited(3))),
        (Call::GetentGroup, Fault::Status(ChildStatus::Exited(1))),
    ];
    for (i, (call, fault)) in failures.into_iter().enumerate() {
        let fx = Fx::new(&format!("u13-{i}"));
        pass(fx.run()); // PRESERVE: status 0
        fx.exec.fault(call, fault);
        let r = deny(fx.run(), "tool_failed", Class::Transient);
        assert_eq!(r.fields().tool, Some(call.tool()));
        assert!(r.err_code().is_none());
    }
}

#[test]
fn ct_dep_80_a_hung_child_is_killed_and_exits_70() {
    let fx = Fx::new("r8");
    fx.exec
        .fault(Call::Sysusers, Fault::Fail(ChildError::Timeout));
    let r = deny(fx.run(), "tool_failed", Class::Transient);
    assert_eq!(r.fields().status.as_deref(), Some("timeout"));
    assert!(!fx.tmpfiles_called());
    // each child is given at most 10 s
    let fx = Fx::new("r8b");
    pass(fx.run());
    assert!(
        fx.exec
            .calls
            .borrow()
            .iter()
            .all(|(_, t)| *t <= Duration::from_secs(10))
    );
}

#[test]
fn ct_dep_80_the_overall_deadline_ends_the_run_with_a_summary() {
    let fx = Fx::new("r12");
    fx.exec
        .fault(Call::Sysusers, Fault::Sleep(Duration::from_millis(150)));
    let mut host = fx.host(fx.ids);
    host.deadline = Duration::from_millis(100);
    let r = deny(prepare(&host), "tool_failed", Class::Transient);
    assert_eq!(r.fields().status.as_deref(), Some("timeout"));
    let calls = fx.exec.calls.borrow();
    assert!(
        calls[0].1 <= Duration::from_millis(100),
        "the child got more than the time left"
    );
    assert!(!calls.iter().any(|(c, _)| *c == Call::Tmpfiles));
    assert_eq!(PREPARE_DEADLINE, Duration::from_secs(20));
    // PRESERVE: the same fixture inside the deadline
    drop(calls);
    let fx = Fx::new("r12b");
    fx.exec
        .fault(Call::Sysusers, Fault::Sleep(Duration::from_millis(10)));
    pass(fx.run());
}

#[test]
fn ct_dep_80_the_bounded_runner_kills_a_hung_child() {
    let start = Instant::now();
    let r = run_bounded(&["/bin/sleep", "30"], Duration::from_millis(200));
    assert_eq!(r, Err(ChildError::Timeout));
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "the child was not killed"
    );
    // PRESERVE: a quick child finishes
    let out = run_bounded(&["/bin/true"], Duration::from_secs(5)).unwrap();
    assert_eq!(out.status, ChildStatus::Exited(0));
    assert_eq!(
        run_bounded(&["/bin/false"], Duration::from_secs(5))
            .unwrap()
            .status,
        ChildStatus::Exited(1)
    );
    assert_eq!(
        run_bounded(&["/nonexistent/nv-stx-tool"], Duration::from_secs(5)),
        Err(ChildError::Spawn(Some(2)))
    );
}

#[test]
fn ct_dep_80_children_run_with_a_cleared_environment_and_bounded_capture() {
    let out = run_bounded(&["/usr/bin/env"], Duration::from_secs(5)).unwrap();
    assert_eq!(out.status, ChildStatus::Exited(0));
    assert!(
        out.stdout.is_empty(),
        "the child saw an environment: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = run_bounded(
        &["/usr/bin/head", "-c", "100000", "/dev/zero"],
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(out.status, ChildStatus::Exited(0));
    assert_eq!(out.stdout.len(), CAPTURE_BYTES);
    let out = run_bounded(&["/bin/cat"], Duration::from_secs(5)).unwrap();
    assert!(out.stdout.is_empty(), "stdin is not /dev/null");
}

#[test]
fn ct_dep_80_child_argv_is_fixed() {
    assert_eq!(
        Call::Sysusers.argv(),
        [
            "/usr/bin/systemd-sysusers",
            "/usr/lib/nv-stx/core/share/sysusers.d/nv-stx.conf"
        ]
    );
    assert_eq!(
        Call::Tmpfiles.argv(),
        [
            "/usr/bin/systemd-tmpfiles",
            "--create",
            "/usr/lib/nv-stx/core/share/tmpfiles.d/nv-stx.conf"
        ]
    );
    assert_eq!(
        Call::GetentPasswd.argv(),
        ["/usr/bin/getent", "passwd", "nvstx-agent"]
    );
    assert_eq!(
        Call::GetentGroup.argv(),
        [
            "/usr/bin/getent",
            "group",
            "nvstx-agent",
            "nvstx-admin",
            "nvstx-recovery",
            "nvstx-mdadmin",
            "nvstx-svcadmit"
        ]
    );
    for call in [
        Call::Sysusers,
        Call::Tmpfiles,
        Call::GetentPasswd,
        Call::GetentGroup,
    ] {
        assert!(
            !call
                .argv()
                .iter()
                .any(|a| ["--remove", "--clean", "--boot"].contains(a))
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// U14: argv and environment
// ---------------------------------------------------------------------------------------------------------------

fn argv(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

/// Actions that each count a call in `calls` and return 0.
#[allow(clippy::type_complexity)]
fn counting(
    calls: &Cell<u32>,
) -> Actions<
    impl FnOnce() -> u8 + '_,
    impl FnOnce() -> u8 + '_,
    impl FnOnce() -> u8 + '_,
    impl FnOnce() -> u8 + '_,
    impl FnOnce(crate::dev_dump::Writer, nv_stx_types::id::CaptureId) -> u8 + '_,
> {
    let hit = move || {
        calls.set(calls.get() + 1);
        0
    };
    Actions {
        prepare: hit,
        core_update: hit,
        drain: hit,
        readahead: hit,
        dump: move |_, _| hit(),
    }
}

/// Actions where only `verb`'s runs, returning `code`; any other panics.
#[allow(clippy::type_complexity)]
fn only(
    verb: Verb,
    code: u8,
) -> Actions<
    impl FnOnce() -> u8,
    impl FnOnce() -> u8,
    impl FnOnce() -> u8,
    impl FnOnce() -> u8,
    impl FnOnce(crate::dev_dump::Writer, nv_stx_types::id::CaptureId) -> u8,
> {
    let action = move |mine: Verb| {
        move || {
            assert_eq!(verb, mine, "{mine:?} ran for {verb:?}");
            code
        }
    };
    Actions {
        prepare: action(Verb::Prepare),
        core_update: action(Verb::CoreUpdate),
        drain: action(Verb::DrainQueue),
        readahead: action(Verb::PoolReadahead),
        dump: move |k, c| {
            action(match k {
                crate::dev_dump::Writer::Dump => Verb::DevDump(c),
                crate::dev_dump::Writer::Profile => Verb::DevProfile(c),
            })()
        },
    }
}

/// S2.11 slice 2: `dev-dump` takes exactly one capture ID in its canonical text; anything else is a usage error
/// before any read, and the writer runs with the parsed ID.
#[test]
fn s211_dev_dump_argv_is_one_canonical_capture_id() {
    const CP: &str = "cp_01h00000000000000000000000";
    for words in [
        &["dev-dump"][..],
        &["dev-dump", CP, "x"],
        &["dev-dump", "/run/nv-stx/helper/dev-dump/x.json"],
        &["dev-dump", "op_01h00000000000000000000000"],
        &["dev-dump", "CP_01H00000000000000000000000"],
        &["dev-dump", "--capture", CP],
        &["dev_dump", CP],
    ] {
        let calls = Cell::new(0);
        assert_eq!(
            dispatch(&argv(words), counting(&calls)),
            EX_USAGE,
            "{words:?}"
        );
        assert_eq!(calls.get(), 0, "{words:?} reached a verb");
    }
    let id: nv_stx_types::id::CaptureId = CP.parse().unwrap();
    assert_eq!(parse_argv(&argv(&["dev-dump", CP])), Verb::DevDump(id));
    assert_eq!(
        dispatch(&argv(&["dev-dump", CP]), only(Verb::DevDump(id), 70)),
        70
    );
}

/// S2.11 slice 3: `dev-profile` takes the same one canonical capture ID and reaches the profile writer, never the
/// dump writer; anything else is a usage error before any read.
#[test]
fn s211_dev_profile_argv_is_one_canonical_capture_id() {
    const CP: &str = "cp_01h00000000000000000000000";
    for words in [
        &["dev-profile"][..],
        &["dev-profile", CP, "x"],
        &["dev-profile", "/tmp/x.json"],
        &["dev-profile", "--seconds", "5"],
        &["dev_profile", CP],
    ] {
        let calls = Cell::new(0);
        assert_eq!(
            dispatch(&argv(words), counting(&calls)),
            EX_USAGE,
            "{words:?}"
        );
        assert_eq!(calls.get(), 0, "{words:?} reached a verb");
    }
    let id: nv_stx_types::id::CaptureId = CP.parse().unwrap();
    assert_eq!(
        parse_argv(&argv(&["dev-profile", CP])),
        Verb::DevProfile(id)
    );
    assert_eq!(
        dispatch(&argv(&["dev-profile", CP]), only(Verb::DevProfile(id), 70)),
        70
    );
}

#[test]
fn ct_dep_80_u14_argv_other_than_prepare_exits_64_before_any_read() {
    for words in [
        &["prepare", "x"][..],
        &["prepare", "--root", "/tmp/x"],
        &[],
        &["bogus"],
        &["--version", "x"],
        &["drain-queue"],
        &["core-update", "--queue"],
        &["core-update", "--queue", "/q"],
        &["core-update", "--queue", "/run/nv-stx/updater/queue/"],
        &["core-update", "--queue", "/run/nv-stx/helper/queue"],
        &[
            "core-update",
            "--queue",
            "/run/nv-stx/updater/queue",
            "--skip-check",
        ],
        &[
            "core-update",
            "--skip-check",
            "--queue",
            "/run/nv-stx/updater/queue",
        ],
        &["core-update", "--no-verify"],
        &["core-update", "--dev"],
        &["core-update", "--force"],
        &["core-update"],
        // S1.18 slice 2a: drain-queue takes only the fixed queue path; any other is a usage error before any read
        &["drain-queue", "--queue", "/q"],
        &["drain-queue", "--queue", "/run/nv-stx/updater/queue"],
        &["drain-queue", "--queue", "/run/nv-stx/helper/queue/"],
        &["drain-queue", "--queue", "/run/nv-stx/helper/queue", "x"],
        // q121: pool-readahead takes no argument at all
        &["pool-readahead", "x"],
        &["pool-readahead", "/srv/nv-stx/pools/p0"],
        &["pool-readahead", "--kb", "8192"],
        &["pool_readahead"],
    ] {
        let calls = Cell::new(0);
        let code = dispatch(&argv(words), counting(&calls));
        assert_eq!(code, EX_USAGE, "argv {words:?}");
        assert_eq!(calls.get(), 0, "argv {words:?} reached a verb");
        assert_eq!(parse_argv(&argv(words)), Verb::Usage);
    }
    // PRESERVE
    let calls = Cell::new(0);
    assert_eq!(dispatch(&argv(&["prepare"]), counting(&calls)), 0);
    assert_eq!(calls.get(), 1);
    assert_eq!(dispatch(&argv(&["prepare"]), only(Verb::Prepare, 0)), 0);
    assert_eq!(dispatch(&argv(&["--version"]), only(Verb::Version, 0)), 0);
    // the one core-update argv reaches the action, and its status is the action's
    assert_eq!(
        dispatch(
            &argv(&["core-update", "--queue", "/run/nv-stx/updater/queue"]),
            only(Verb::CoreUpdate, 78)
        ),
        78
    );
    // S1.18 slice 2a: drain-queue on the fixed queue runs the drain and returns its status
    assert_eq!(
        dispatch(
            &argv(&["drain-queue", "--queue", "/run/nv-stx/helper/queue"]),
            only(Verb::DrainQueue, 78)
        ),
        78
    );
    // q121: the bare pool-readahead runs its action and returns its status
    assert_eq!(
        dispatch(&argv(&["pool-readahead"]), only(Verb::PoolReadahead, 70)),
        70
    );
    assert_eq!(parse_argv(&argv(&["pool-readahead"])), Verb::PoolReadahead);
    assert_eq!(
        parse_argv(&argv(&[
            "core-update",
            "--queue",
            "/run/nv-stx/updater/queue"
        ])),
        Verb::CoreUpdate
    );
    assert_eq!(
        parse_argv(&argv(&[
            "drain-queue",
            "--queue",
            "/run/nv-stx/helper/queue"
        ])),
        Verb::DrainQueue
    );
}

#[test]
fn ct_dep_80_prepare_reads_no_environment() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bin/nv-stx-helper");
    // run-time reads only: main.rs's compile-time option_env!("NV_STX_SOURCE_REVISION") is the --version report
    let needles = [
        concat!("env", "::var"),
        concat!("var", "_os("),
        concat!("std::env::", "vars"),
    ];
    let mut scanned = 0;
    for file in ["main.rs", "prepare.rs", "fsview.rs", "accounts.rs"] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        scanned += 1;
        for needle in needles {
            assert!(
                !text.contains(needle),
                "{file} reads the environment ({needle})"
            );
        }
    }
    assert_eq!(scanned, 4);
}

// ---------------------------------------------------------------------------------------------------------------
// U15-U20: PRESERVE only
// ---------------------------------------------------------------------------------------------------------------

/// Every directory under the four roots, as absolute paths.
fn tree(fx: &Fx) -> Vec<String> {
    fn walk(base: &Path, at: &Path, out: &mut Vec<String>) {
        let m = std::fs::symlink_metadata(at).unwrap();
        if !m.is_dir() {
            return;
        }
        out.push(format!("/{}", at.strip_prefix(base).unwrap().display()));
        for e in std::fs::read_dir(at).unwrap() {
            walk(base, &e.unwrap().path(), out);
        }
    }
    let mut out = Vec::new();
    for root in layout::ALLOWED_ROOTS {
        let p = fx.root.p(root);
        if p.exists() {
            walk(&fx.root.path, &p, &mut out);
        }
    }
    out.sort();
    out
}

#[test]
fn ct_dep_80_u15_a_fresh_root_yields_exactly_the_table() {
    let fx = Fx::new("u15");
    let s = pass(fx.run());
    assert_eq!(s.created, TABLE.len());
    assert_eq!(s.checked, TABLE.len());
    let mut want: Vec<String> = TABLE.iter().map(|(p, ..)| (*p).to_owned()).collect();
    want.sort();
    assert_eq!(tree(&fx), want);
    for (path, _, _, mode) in TABLE {
        let m = std::fs::symlink_metadata(fx.root.p(path)).unwrap();
        assert_eq!(m.mode() & 0o7777, mode, "{path}");
    }
    // the parsed fragment equals the oracle, owner and group included
    let specs = layout::parse_tmpfiles(&shipped("tmpfiles.d")).unwrap();
    let parsed: Vec<_> = specs
        .iter()
        .map(|s| (s.path.as_str(), s.user, s.group, u32::from(s.mode)))
        .collect();
    assert_eq!(parsed, TABLE.to_vec());
}

#[test]
fn ct_dep_80_u16_u18_a_prepared_root_is_unchanged_by_a_second_run() {
    let fx = Fx::prepared("u16");
    let before = fx.snapshot();
    assert_eq!(before.len(), TABLE.len());
    let s = pass(fx.run());
    assert_eq!((s.created, s.adjusted), (0, 0));
    let after = fx.snapshot();
    assert_eq!(before, after);
    pass(fx.run());
    assert_eq!(fx.snapshot(), after);
}

#[test]
fn ct_dep_80_u17_mode_drift_is_fixed() {
    let fx = Fx::prepared("u17");
    chmod(&fx.root.p("var/lib/nv-stx/agent"), 0o755);
    let s = pass(fx.run());
    assert_eq!((s.created, s.adjusted), (0, 1));
    let m = std::fs::metadata(fx.root.p("var/lib/nv-stx/agent")).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o700);
}

#[test]
fn ct_dep_80_u19_first_enable_creates_the_account() {
    let fx = Fx::new("u19");
    assert!(
        !std::fs::read_to_string(fx.root.p("etc/passwd"))
            .unwrap()
            .contains("nvstx-agent")
    );
    pass(fx.run());
    let passwd = std::fs::read_to_string(fx.root.p("etc/passwd")).unwrap();
    assert!(passwd.lines().any(|l| l == AGENT_PW));
    let ids = accounts::check(
        &accounts::parse_passwd(&passwd).unwrap(),
        &accounts::parse_group(&std::fs::read_to_string(fx.root.p("etc/group")).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        ids,
        AgentIds {
            uid: AGENT_UID,
            gid: AGENT_GID
        }
    );
}

#[test]
fn ct_dep_80_u20_the_production_host_is_pinned() {
    let host = Host::system().unwrap();
    let st = rustix::fs::fstat(&host.root).unwrap();
    let slash = std::fs::metadata("/").unwrap();
    assert_eq!((st.st_dev, st.st_ino), (slash.dev(), slash.ino()));
    assert_eq!(host.ids, IdMap::system());
    assert_eq!(
        host.ids,
        IdMap {
            root_uid: 0,
            root_gid: 0,
            agent: None
        }
    );
    assert!(host.require_root);
    assert_eq!(host.deadline, PREPARE_DEADLINE);
}

// ---------------------------------------------------------------------------------------------------------------
// U21: POSIX ACLs
// ---------------------------------------------------------------------------------------------------------------

const ACL_USER_OBJ: u16 = 0x01;
const ACL_USER: u16 = 0x02;
const ACL_GROUP_OBJ: u16 = 0x04;
const ACL_MASK: u16 = 0x10;
const ACL_OTHER: u16 = 0x20;
const ACL_UNDEFINED_ID: u32 = u32::MAX;

/// A `posix_acl_xattr` v2 blob: owner rwx, a named uid rwx, owning group none, mask r-x, other none. The mode's
/// group bits then show the mask, 0750: a valid-looking drift of the declared 0700.
fn acl_blob(named_uid: u32) -> Vec<u8> {
    let mut b = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (ACL_USER_OBJ, 7u16, ACL_UNDEFINED_ID),
        (ACL_USER, 7, named_uid),
        (ACL_GROUP_OBJ, 0, ACL_UNDEFINED_ID),
        (ACL_MASK, 5, ACL_UNDEFINED_ID),
        (ACL_OTHER, 0, ACL_UNDEFINED_ID),
    ] {
        b.extend_from_slice(&tag.to_le_bytes());
        b.extend_from_slice(&perm.to_le_bytes());
        b.extend_from_slice(&id.to_le_bytes());
    }
    b
}

/// The uid this test process creates files as, as its user namespace sees it, when `/proc/self/uid_map` maps it; `None`
/// when it does not (an unmapped namespace sees the overflow uid, which an ACL entry cannot name: `fsetxattr` EINVAL).
/// The named entry must be a mapped uid: the aarch64 runner's nested namespace maps only the builder's own uid
/// (offcard_build.py `ci_netns_exec`), so the fixture's `uid + 4242` failed there with EINVAL (arm64 main, 6 Nov 2026).
fn mapped_own_uid(tag: &str) -> Option<u32> {
    let probe = std::env::temp_dir().join(format!("nvstx-acl-uid-{}-{tag}", std::process::id()));
    std::fs::write(&probe, b"").ok()?;
    let uid = std::fs::metadata(&probe).ok().map(|m| m.uid());
    let _ = std::fs::remove_file(&probe);
    let uid = uid?;
    let map = std::fs::read_to_string("/proc/self/uid_map").ok()?;
    map.lines()
        .any(|l| {
            let f: Vec<u64> = l
                .split_whitespace()
                .filter_map(|x| x.parse().ok())
                .collect();
            f.len() == 3 && (f[0]..f[0].saturating_add(f[2])).contains(&u64::from(uid))
        })
        .then_some(uid)
}

/// Reports a skipped pair: written to fd 2 directly, past libtest's capture of `eprintln!`, so the line reaches the ci
/// log even though the test returns, and the aarch64 runner lists it under `skipped` (offcard_build.py `CI_SKIP_RE`).
/// A skip is NO DATA for its pair, never evidence and never counted as that pair passing.
fn report_skip(test: &str, reason: &str) {
    use std::io::Write;
    // one write of the whole line: stderr is unbuffered, and a split write could interleave with libtest's own lines
    let line = format!("NVSTX-SKIP {test}: {reason}\n");
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

#[test]
fn ct_dep_80_u21_a_posix_acl_is_refused() {
    for (case, xattr) in [
        ("access", "system.posix_acl_access"),
        ("default", "system.posix_acl_default"),
    ] {
        let test = format!("ct_dep_80_u21_a_posix_acl_is_refused ({case} ACL)");
        let fx = Fx::prepared(&format!("u21-{case}"));
        pass(fx.run()); // PRESERVE: the same tree without the ACL
        let Some(named) = mapped_own_uid(case) else {
            report_skip(
                &test,
                "the test process's uid is not mapped in this user namespace, so no ACL entry can name a uid",
            );
            continue;
        };
        let dir = rustix::fs::open(
            fx.root.p("var/lib/nv-stx/agent"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        match rustix::fs::fsetxattr(&dir, xattr, &acl_blob(named), XattrFlags::empty()) {
            Ok(()) => {}
            Err(Errno::OPNOTSUPP) => {
                report_skip(
                    &test,
                    &format!(
                        "the test filesystem under {} refuses POSIX ACLs (EOPNOTSUPP)",
                        std::env::temp_dir().display()
                    ),
                );
                continue;
            }
            Err(e) => panic!("harness: fsetxattr {xattr} naming mapped uid {named}: {e} (NO DATA)"),
        }
        fx.exec.calls.borrow_mut().clear();
        let r = deny_before_tmpfiles(&fx, "acl", Class::Refused);
        assert_eq!(r.fields().path.as_deref(), Some("/var/lib/nv-stx/agent"));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// U24, U25, R4, R28: root, errno classes, relative paths, the error code
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_not_root_is_refused_78() {
    let fx = Fx::new("u24");
    fx.procs.euid.set(1000);
    let r = deny(fx.run(), "not_root", Class::Refused);
    assert!(fx.exec.calls.borrow().is_empty());
    assert_eq!(r.fields().actual_uid, Some(1000));
    // PRESERVE: as root
    fx.procs.euid.set(0);
    pass(fx.run());
}

#[test]
fn ct_dep_80_io_eio_is_transient_70_and_enoent_is_refused_78() {
    let fx = Fx::new("u25");
    pass(fx.run()); // PRESERVE
    fx.procs.error.set(Some(Errno::IO));
    let r = deny_before_tmpfiles(&fx, "io", Class::Transient);
    assert_eq!(r.fields().errno, Some(Errno::IO.raw_os_error()));
    fx.procs.error.set(None);
    std::fs::remove_file(fx.root.p(layout::SYSUSERS_FRAGMENT)).unwrap();
    let r = deny(fx.run(), "io", Class::Refused);
    assert_eq!(r.fields().errno, Some(Errno::NOENT.raw_os_error()));
    for (e, class) in [
        (Errno::INTR, Class::Transient),
        (Errno::AGAIN, Class::Transient),
        (Errno::IO, Class::Transient),
        (Errno::ACCESS, Class::Refused),
        (Errno::NOENT, Class::Refused),
        (Errno::PERM, Class::Refused),
    ] {
        assert_eq!(errno_class(e), class, "{e:?}");
    }
}

#[test]
fn ct_dep_80_layout_paths_are_relative_before_the_walk() {
    for spec in layout::parse_tmpfiles(&shipped("tmpfiles.d")).unwrap() {
        let rel = spec.relative();
        assert!(!rel.is_empty() && !rel.starts_with('/'), "{rel}");
        assert_eq!(format!("/{rel}"), spec.path);
    }
}

#[test]
fn ct_dep_80_beneath_refuses_an_absolute_path() {
    let root = TempRoot::new("r4");
    root.mkdir("etc", 0o755);
    assert_eq!(
        crate::fsview::open_dir(&root.fd(), "/etc").err(),
        Some(Errno::XDEV)
    );
    assert_eq!(
        crate::fsview::open_dir(&root.fd(), "etc/../..").err(),
        Some(Errno::XDEV)
    );
    assert!(crate::fsview::open_dir(&root.fd(), "etc").is_ok());
}

/// An injected `openat2` stand-in: the results it returns, in order, and how many times it was called.
fn scripted(
    results: Vec<Result<u32, Errno>>,
) -> (impl FnMut() -> Result<u32, Errno>, std::rc::Rc<Cell<u32>>) {
    let calls = std::rc::Rc::new(Cell::new(0_u32));
    let seen = std::rc::Rc::clone(&calls);
    let mut results = results.into_iter();
    let op = move || {
        seen.set(seen.get() + 1);
        results
            .next()
            .expect("the operation was called more often than scripted")
    };
    (op, calls)
}

#[test]
fn ct_dep_80_beneath_eagain_then_ok_is_ok() {
    // ALLOW: a walk the kernel could not prove on the first tries succeeds once it can, below the bound
    let bound = crate::fsview::EAGAIN_ATTEMPTS;
    for k in 1..bound {
        let mut script = vec![Err(Errno::AGAIN); usize::try_from(k).unwrap()];
        script.push(Ok(7));
        let (op, calls) = scripted(script);
        assert_eq!(crate::fsview::retry_eagain(op), Ok(7), "k = {k}");
        assert_eq!(calls.get(), k + 1, "k = {k}");
    }
}

#[test]
fn ct_dep_80_beneath_eagain_every_time_returns_eagain_after_the_bound() {
    let bound = crate::fsview::EAGAIN_ATTEMPTS;
    let (op, calls) = scripted(vec![Err(Errno::AGAIN); usize::try_from(bound).unwrap()]);
    assert_eq!(crate::fsview::retry_eagain(op), Err(Errno::AGAIN));
    assert_eq!(calls.get(), bound);
}

#[test]
fn ct_dep_80_beneath_exdev_is_returned_at_once() {
    // DENY: an escape stays a deny, with no retry
    let (op, calls) = scripted(vec![Err(Errno::XDEV), Ok(7)]);
    assert_eq!(crate::fsview::retry_eagain(op), Err(Errno::XDEV));
    assert_eq!(calls.get(), 1);
    // nor does an escape after an EAGAIN get another try
    let (op, calls) = scripted(vec![Err(Errno::AGAIN), Err(Errno::XDEV), Ok(7)]);
    assert_eq!(crate::fsview::retry_eagain(op), Err(Errno::XDEV));
    assert_eq!(calls.get(), 2);
}

#[test]
fn ct_dep_80_a_trailing_symlink_is_told_apart_from_a_non_directory() {
    let root = TempRoot::new("trail");
    root.mkdir("etc", 0o755);
    root.write("file", b"x", 0o644);
    symlink("etc", root.p("link")).unwrap();
    let fd = root.fd();
    // the open refuses both; the O_PATH probe names the link, follows nothing
    assert!(crate::fsview::open_dir(&fd, "link").is_err());
    assert!(crate::fsview::open_dir(&fd, "file").is_err());
    assert_eq!(crate::fsview::is_symlink(&fd, "link"), Ok(true));
    assert_eq!(crate::fsview::is_symlink(&fd, "file"), Ok(false));
    assert_eq!(crate::fsview::is_symlink(&fd, "etc"), Ok(false));
    // a symlink in a non-final component is refused by the resolution itself
    root.mkdir("etc/sub", 0o755);
    assert_eq!(
        crate::fsview::open_dir(&fd, "link/sub").err(),
        Some(Errno::LOOP)
    );
}

#[test]
fn ct_dep_80_err_code_only_on_the_refused_class() {
    let fx = Fx::new("r28");
    fx.procs.euid.set(5);
    let refused = deny(fx.run(), "not_root", Class::Refused);
    assert_eq!(refused.err_code(), Some("DEP_HELPER_REFUSED"));
    assert!(refused.to_string().contains("code=DEP_HELPER_REFUSED"));
    assert!(refused.to_string().contains("class=refused"));
    fx.procs.euid.set(0);
    fx.procs
        .entries
        .borrow_mut()
        .push(proc_entry(9, 'R', AGENT_UID, 1, vec![]));
    let transient = deny(fx.run(), "agent_uid_live", Class::Transient);
    assert_eq!(transient.err_code(), None);
    assert!(!transient.to_string().contains("code="));
    assert!(transient.to_string().contains("class=transient"));
}

#[test]
fn ct_dep_80_refusal_lines_never_carry_passwd_lines_or_gecos() {
    let fx = Fx::new("gecos");
    fx.accounts(
        &AGENT_PW.replace("/usr/sbin/nologin", "/bin/bash"),
        AGENT_GR,
        "",
    );
    let r = deny(fx.run(), "account_shell", Class::Refused);
    let line = r.to_string();
    assert!(!line.contains("nv-stx node agent"), "{line}");
    assert!(!line.contains("/bin/bash"), "{line}");
    assert!(!line.contains(':'), "{line}");
}

// ---------------------------------------------------------------------------------------------------------------
// The production process-table parser and the account bound
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_80_proc_status_parse() {
    let text = "Name:\tx\nState:\tZ (zombie)\nUid:\t990\t990\t990\t990\nGid:\t5\t5\t5\t5\nGroups:\t4 27 990 \nThreads:\t3\n";
    let e = parse_status(12, text).unwrap();
    assert_eq!(
        (e.pid, e.state, e.uids, e.gids, e.groups, e.threads),
        (12, 'Z', [990; 4], [5; 4], vec![4, 27, 990], Some(3))
    );
    assert_eq!(
        parse_status(1, "State:\tS\nUid:\t1 1 1 1\nGid:\t1 1 1 1\n")
            .unwrap()
            .threads,
        None
    );
    assert!(parse_status(1, "State:\tS\nUid:\t1 1 1 1\nGid:\t1 1 1 1\nThreads:\tx\n").is_none());
    assert!(parse_status(1, "State:\tS\nUid:\t1 2 3\nGid:\t1 1 1 1\n").is_none());
    assert!(parse_status(1, "Uid:\t1 1 1 1\nGid:\t1 1 1 1\n").is_none());
}

#[test]
fn ct_dep_80_worker_ranges_lie_above_the_system_bound() {
    for (base, _) in accounts::WORKER_UID_RANGES {
        assert!(base >= accounts::SYSTEM_UID_LIMIT);
    }
    assert_eq!(accounts::SYSTEM_UID_LIMIT, 1000);
}
