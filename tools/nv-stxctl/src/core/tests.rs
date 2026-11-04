//! CT-DEP-81 (unit half): `nv-stxctl core enable` and `core disable` against a fake system manager, a temporary
//! root and the production process view over that root. Every case asserts the exact call sequence and the exit;
//! every DENY is paired with a PRESERVE on the same fixture.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::sys::HostProc;

const A: &str = AGENT_UNIT;
const H: &str = HELPER_PATH_UNIT;
const U: &str = UPDATER_PATH_UNIT;

/// `is-enabled A H U`, `is-active A H U`: the state query.
const QUERY: [&str; 2] = [
    "is-enabled nv-stx-agent.service nv-stx-helper.path nv-stx-updater.path",
    "is-active nv-stx-agent.service nv-stx-helper.path nv-stx-updater.path",
];

/// The busy check's listing call: the shipped profile's role units as globs, then the helper and updater oneshots.
const LIST: &str = "list-units --all --plain --no-legend --full nv-stx-lb.service nv-stx-storage.service \
                    nv-stx-kms.service nv-stx-verifier.service nv-stx-tikv.service nv-stx-pd.service \
                    nv-stx-provider@*.service nv-stx-provider@*.socket nv-stx-provider-mgmt@*.socket \
                    nv-stx-frontend.service nvstx-worker@*.service nvstx-lbworker@*.service \
                    nv-stx-helper.service nv-stx-updater.service";

const ROLLBACK: &str = "disable --now nv-stx-helper.path nv-stx-updater.path nv-stx-agent.service";

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn shipped(rel: &str) -> Vec<u8> {
    fs::read(repo().join(rel))
        .unwrap_or_else(|e| panic!("harness: cannot read {rel}: {e} (NO DATA)"))
}

// ------------------------------------------------------------------------------------------------------------------
// The fake system manager: a small model of unit states that records every call.
// ------------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Fake {
    calls: Vec<String>,
    /// `is-enabled` state of every unit it knows (default `disabled`).
    enabled: BTreeMap<String, String>,
    /// `is-active` state of every unit it knows (default `inactive`).
    active: BTreeMap<String, String>,
    /// prepare's status (default exit 0) and stderr.
    prepare: Option<Status>,
    prepare_stderr: Vec<u8>,
    /// Calls that fail with this status and change nothing.
    fail: BTreeMap<String, Status>,
    /// After this call, set this unit to this active state.
    after: Option<(String, String, String)>,
    /// The agent's active state after each `pause`, in order; once empty, a pause changes nothing.
    settle: Vec<String>,
}

impl Fake {
    fn dormant() -> Self {
        Self::default()
    }

    fn enabled() -> Self {
        let mut f = Self::default();
        for u in CORE_UNITS {
            f.enabled.insert(u.to_owned(), "enabled".to_owned());
            f.active.insert(u.to_owned(), "active".to_owned());
        }
        f
    }

    fn set_active(&mut self, unit: &str, state: &str) -> &mut Self {
        self.active.insert(unit.to_owned(), state.to_owned());
        self
    }

    fn set_enabled(&mut self, unit: &str, state: &str) -> &mut Self {
        self.enabled.insert(unit.to_owned(), state.to_owned());
        self
    }

    fn failing(&mut self, call: &str, status: Status) -> &mut Self {
        self.fail.insert(call.to_owned(), status);
        self
    }

    fn en(&self, u: &str) -> String {
        self.enabled
            .get(u)
            .cloned()
            .unwrap_or_else(|| "disabled".to_owned())
    }

    fn act(&self, u: &str) -> String {
        self.active
            .get(u)
            .cloned()
            .unwrap_or_else(|| "inactive".to_owned())
    }

    fn reply(status: i32, stdout: String) -> Output {
        Output {
            status: Status::Exited(status),
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
            truncated: false,
        }
    }

    fn glob_match(pattern: &str, unit: &str) -> bool {
        match pattern.split_once('*') {
            Some((pre, post)) => {
                unit.len() >= pre.len() + post.len()
                    && unit.starts_with(pre)
                    && unit.ends_with(post)
            }
            None => pattern == unit,
        }
    }
}

impl Systemd for Fake {
    fn systemctl(&mut self, args: &[&str]) -> Output {
        let call = args.join(" ");
        self.calls.push(call.clone());
        if let Some(status) = self.fail.get(&call) {
            return Output::bare(*status);
        }
        let (verb, rest) = args.split_first().unwrap_or((&"", &[]));
        let out = match *verb {
            "is-enabled" => {
                let states: Vec<String> = rest.iter().map(|u| self.en(u)).collect();
                let rc = i32::from(!states.iter().all(|s| s == "enabled"));
                Self::reply(rc, states.join("\n") + "\n")
            }
            "is-active" => {
                let states: Vec<String> = rest.iter().map(|u| self.act(u)).collect();
                let rc = if states.iter().all(|s| s == "active") {
                    0
                } else {
                    3
                };
                Self::reply(rc, states.join("\n") + "\n")
            }
            "daemon-reload" => Self::reply(0, String::new()),
            "enable" => {
                for u in rest {
                    self.enabled.insert((*u).to_owned(), "enabled".to_owned());
                }
                Self::reply(0, String::new())
            }
            "disable" => {
                let now = rest.first() == Some(&"--now");
                for u in rest.iter().filter(|u| **u != "--now") {
                    self.enabled.insert((*u).to_owned(), "disabled".to_owned());
                    if now {
                        self.active.insert((*u).to_owned(), "inactive".to_owned());
                    }
                }
                Self::reply(0, String::new())
            }
            "reset-failed" => {
                for u in rest {
                    if self.act(u) == "failed" {
                        self.active.insert((*u).to_owned(), "inactive".to_owned());
                    }
                }
                Self::reply(0, String::new())
            }
            "start" => {
                // A unit that hit its start limit refuses `start` until `reset-failed`.
                if rest.iter().any(|u| self.act(u) == "failed") {
                    Self::reply(1, String::new())
                } else {
                    for u in rest {
                        let was_active = self.act(u) == "active";
                        self.active.insert((*u).to_owned(), "active".to_owned());
                        // Starting the agent pulls in the enabled path units (WantedBy=nv-stx-agent.service); a
                        // start of an already active agent is modelled as a no-op for them.
                        if *u == A && !was_active {
                            for p in [H, U] {
                                if self.en(p) == "enabled" {
                                    self.active.insert(p.to_owned(), "active".to_owned());
                                }
                            }
                        }
                    }
                    Self::reply(0, String::new())
                }
            }
            "stop" => {
                for u in rest {
                    self.active.insert((*u).to_owned(), "inactive".to_owned());
                }
                Self::reply(0, String::new())
            }
            "list-units" => {
                let patterns: Vec<&str> = rest
                    .iter()
                    .filter(|a| !a.starts_with("--"))
                    .copied()
                    .collect();
                let mut lines = String::new();
                for (unit, state) in &self.active {
                    if patterns.iter().any(|p| Self::glob_match(p, unit)) {
                        lines.push_str(&format!("{unit} loaded {state} running some unit\n"));
                    }
                }
                Self::reply(0, lines)
            }
            _ => Self::reply(1, String::new()),
        };
        if let Some((after_call, unit, state)) = self.after.clone()
            && after_call == call
        {
            self.active.insert(unit, state);
        }
        out
    }

    fn pause(&mut self, d: std::time::Duration) {
        self.calls.push(format!("pause {}ms", d.as_millis()));
        if !self.settle.is_empty() {
            let next = self.settle.remove(0);
            self.active.insert(A.to_owned(), next);
        }
    }

    fn prepare(&mut self) -> Output {
        self.calls.push("prepare".to_owned());
        Output {
            status: self.prepare.unwrap_or(Status::Exited(0)),
            stdout: Vec::new(),
            stderr: self.prepare_stderr.clone(),
            truncated: false,
        }
    }
}

// ------------------------------------------------------------------------------------------------------------------
// The temporary root: the installed core package, node.toml, /etc/group, /proc/self/status and the cgroup tree.
// ------------------------------------------------------------------------------------------------------------------

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    dir: PathBuf,
    uid: u32,
    gid: u32,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    /// An installed, never enabled core with a valid `node.toml` (root:nvstx-agent 0640), the test uid mapped to
    /// root and group `nvstx-agent` mapped to the test gid.
    fn new(name: &str) -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("nvstx-ctl-{name}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let meta = fs::metadata(&dir).unwrap();
        let fx = Self {
            dir,
            uid: meta.uid(),
            gid: meta.gid(),
        };
        for unit in [A, H, U] {
            fx.write(
                &format!("usr/lib/systemd/system/{unit}"),
                &shipped(&format!("packaging/core/systemd/{unit}")),
                0o644,
            );
        }
        fx.write("usr/lib/nv-stx/core/bin/nv-stx-helper", b"\x7fELF", 0o755);
        fx.write(
            "usr/lib/nv-stx/core/share/supervision-profile.json",
            &shipped("packaging/core/share/supervision-profile.json"),
            0o644,
        );
        fx.write(
            "etc/nv-stx/node.toml",
            &shipped("packaging/core/share/node.toml.example"),
            0o640,
        );
        fx.write(
            "etc/group",
            format!("root:x:0:\nnvstx-agent:x:{}:\n", fx.gid).as_bytes(),
            0o644,
        );
        fx.set_status(fx.uid);
        fx.mkdir("run", 0o755);
        fx.mkdir("sys/fs/cgroup/nvstx.slice/nvstx-core.slice", 0o755);
        fx
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    /// Creates `rel` and gives it and every ancestor inside the fixture `mode`, whatever the builder's umask.
    fn mkdir(&self, rel: &str, mode: u32) {
        let p = self.path(rel);
        fs::create_dir_all(&p).unwrap();
        let mut cur = p.as_path();
        while cur.starts_with(&self.dir) && cur != self.dir {
            fs::set_permissions(cur, fs::Permissions::from_mode(mode)).unwrap();
            cur = cur.parent().unwrap();
        }
    }

    fn write(&self, rel: &str, bytes: &[u8], mode: u32) {
        let p = self.path(rel);
        if let Some(parent) = Path::new(rel)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            let parent = self.path(parent.to_str().unwrap());
            if !parent.is_dir() {
                self.mkdir(
                    parent.strip_prefix(&self.dir).unwrap().to_str().unwrap(),
                    0o755,
                );
            }
        }
        let _ = fs::remove_file(&p);
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `/proc/self/status` with this effective uid.
    fn set_status(&self, euid: u32) {
        self.write(
            "proc/self/status",
            format!(
                "Name:\tnv-stxctl\nUid:\t{0}\t{euid}\t{0}\t{0}\nGid:\t{1}\t{1}\t{1}\t{1}\n",
                self.uid, self.gid
            )
            .as_bytes(),
            0o444,
        );
    }

    fn root(&self) -> Root {
        Root::for_test(self.dir.clone(), self.uid)
    }

    /// Runs `verb` on a fresh lock file; returns the exit, stdout and stderr.
    ///
    /// Harness only: a flock belongs to the open file description, and a child that a parallel test forks while an
    /// earlier run here holds the lock keeps a copy of that description until its `exec` closes it (CLOEXEC), so a
    /// second run on the same inode can see `lock_conflict` (observed: 1 of 3 full-suite runs, slice
    /// 1105-012159-205925). Production `nv-stxctl` is single-threaded and spawns only while it holds the lock itself.
    /// The lock test uses [`Fixture::run_keeping_lock`].
    fn run(&self, verb: Verb, fake: &mut Fake) -> (u8, String, String) {
        let _ = fs::remove_file(self.path("run/nv-stxctl-core.lock"));
        self.run_keeping_lock(verb, fake)
    }

    /// Runs `verb` on whatever is at the lock path.
    fn run_keeping_lock(&self, verb: Verb, fake: &mut Fake) -> (u8, String, String) {
        let root = self.root();
        let proc_ = HostProc::new(&root);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(verb, &root, fake, &proc_, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    /// Every path, mode, uid, gid and content under `rel`, sorted.
    fn snapshot(&self, rel: &str) -> Vec<(String, u32, u32, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![self.path(rel)];
        while let Some(p) = stack.pop() {
            let m = fs::symlink_metadata(&p).unwrap();
            let bytes = if m.is_file() {
                fs::read(&p).unwrap()
            } else {
                Vec::new()
            };
            out.push((p.display().to_string(), m.mode(), m.uid(), m.gid(), bytes));
            if m.is_dir() {
                for e in fs::read_dir(&p).unwrap() {
                    stack.push(e.unwrap().path());
                }
            }
        }
        out.sort();
        out
    }
}

fn seq(calls: &[&str]) -> Vec<String> {
    calls.iter().map(|s| (*s).to_owned()).collect()
}

/// The dormant-core enable sequence: query, prepare, daemon-reload, enable ×3, reset-failed, start, verify.
fn enable_from_dormant() -> Vec<String> {
    seq(&[
        QUERY[0],
        QUERY[1],
        "prepare",
        "daemon-reload",
        "enable nv-stx-agent.service nv-stx-helper.path nv-stx-updater.path",
        "reset-failed nv-stx-agent.service",
        "start nv-stx-agent.service",
        QUERY[0],
        QUERY[1],
    ])
}

/// The repair sequence for an agent that is up (nv-stx's A1 ruling): query, daemon-reload, enable ×3, one settle read
/// before the first and after each of `pauses` pauses, start the path units, verify. Never `prepare`, `reset-failed`
/// or a `start` of the agent.
fn repair_from(pauses: usize) -> Vec<String> {
    let mut s = seq(&[
        QUERY[0],
        QUERY[1],
        "daemon-reload",
        "enable nv-stx-agent.service nv-stx-helper.path nv-stx-updater.path",
        QUERY[0],
        QUERY[1],
    ]);
    for _ in 0..pauses {
        s.extend(seq(&["pause 1000ms", QUERY[0], QUERY[1]]));
    }
    s.extend(seq(&[
        "start nv-stx-helper.path nv-stx-updater.path",
        QUERY[0],
        QUERY[1],
    ]));
    s
}

/// The idle-core disable sequence: query, check A, stop paths, check B, stop agent, disable ×3, verify.
fn disable_idle() -> Vec<String> {
    seq(&[
        QUERY[0],
        QUERY[1],
        LIST,
        "stop nv-stx-helper.path nv-stx-updater.path",
        LIST,
        "stop nv-stx-agent.service",
        "disable nv-stx-agent.service nv-stx-helper.path nv-stx-updater.path",
        QUERY[0],
        QUERY[1],
    ])
}

// ------------------------------------------------------------------------------------------------------------------
// Enable
// ------------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_81_enable_on_a_dormant_core_runs_prepare_then_enables_and_starts() {
    let fx = Fixture::new("c1");
    let mut fake = Fake::dormant();
    let (code, out, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, enable_from_dormant());
    assert!(out.contains("core enabled"), "{out}");
    for u in CORE_UNITS {
        assert_eq!(
            (fake.en(u), fake.act(u)),
            ("enabled".into(), "active".into())
        );
    }
}

#[test]
fn ct_dep_81_enable_on_an_enabled_core_makes_queries_only() {
    let fx = Fixture::new("c2");
    let mut fake = Fake::enabled();
    let (code, out, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0);
    assert_eq!(fake.calls, seq(&QUERY));
    assert!(out.contains("already enabled"), "{out}");
}

#[test]
fn ct_dep_81_enable_converges_from_a_half_enabled_state() {
    // The agent is active but both path units are disabled and stopped: prepare would refuse (agent_uid_live), so
    // it is skipped; the enablement is repaired (no reset-failed, no start of the agent) and the path units are
    // started explicitly.
    let fx = Fixture::new("c11");
    let mut fake = Fake::dormant();
    fake.set_enabled(A, "enabled").set_active(A, "active");
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, repair_from(0));
    // A failure in the repair case never stops the agent this run found active.
    let mut fake = Fake::dormant();
    fake.set_enabled(A, "enabled")
        .set_active(A, "active")
        .failing(
            "enable nv-stx-agent.service nv-stx-helper.path nv-stx-updater.path",
            Status::Exited(1),
        );
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 15, "{err} {:?}", fake.calls);
    assert!(
        !fake.calls.contains(&ROLLBACK.to_owned()),
        "{:?}",
        fake.calls
    );
    assert!(!fake.calls.contains(&"prepare".to_owned()));
    assert_eq!(fake.act(A), "active");
}

#[test]
fn ct_dep_81_enable_resets_a_failed_unit_before_start() {
    // The agent hit StartLimitBurst earlier (ten prepare refusals): start refuses until reset-failed.
    let fx = Fixture::new("c1r");
    let mut fake = Fake::dormant();
    fake.set_active(A, "failed");
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, enable_from_dormant());
    assert_eq!(fake.act(A), "active");
}

#[test]
fn ct_dep_81_enable_while_activating_repairs_without_prepare_then_settles() {
    // nv-stx's A1 ruling: an agent in auto-restart (or its own ExecStartPre in flight) is up; enable never runs a
    // second prepare beside it, repairs the enablement and waits for the unit to settle at active.
    let fx = Fixture::new("c12");
    let mut fake = Fake::dormant();
    fake.set_enabled(A, "enabled").set_active(A, "activating");
    fake.settle = vec!["activating".to_owned(), "active".to_owned()];
    let (code, out, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, repair_from(2));
    assert!(!fake.calls.contains(&"prepare".to_owned()));
    assert!(out.contains("without running prepare"), "{out}");
    for u in CORE_UNITS {
        assert_eq!(
            (fake.en(u), fake.act(u)),
            ("enabled".into(), "active".into())
        );
    }
    // reloading and refreshing take the same path
    for state in ["reloading", "refreshing"] {
        let mut fake = Fake::dormant();
        fake.set_enabled(A, "enabled").set_active(A, state);
        fake.settle = vec!["active".to_owned()];
        let (code, _, err) = fx.run(Verb::Enable, &mut fake);
        assert_eq!(code, 0, "{state}: {err}");
        assert_eq!(fake.calls, repair_from(1), "{state}");
    }
}

#[test]
fn ct_dep_81_enable_while_activating_that_settles_failed_is_15_without_a_second_prepare() {
    let fx = Fixture::new("c13");
    let mut fake = Fake::dormant();
    fake.set_enabled(A, "enabled").set_active(A, "activating");
    fake.settle = vec!["failed".to_owned()];
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 15, "{err} {:?}", fake.calls);
    assert!(err.contains("settled at \"failed\""), "{err}");
    assert!(
        !fake.calls.contains(&"prepare".to_owned()),
        "{:?}",
        fake.calls
    );
    assert!(
        !fake.calls.contains(&ROLLBACK.to_owned()),
        "{:?}",
        fake.calls
    );
    assert!(
        !fake
            .calls
            .iter()
            .any(|c| c.starts_with("start ") || c.starts_with("reset-failed")),
        "{:?}",
        fake.calls
    );
}

#[test]
fn ct_dep_81_enable_while_activating_that_never_settles_is_12() {
    let fx = Fixture::new("c14");
    let mut fake = Fake::dormant();
    fake.set_enabled(A, "enabled").set_active(A, "activating");
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 12, "{err}");
    let pauses = fake.calls.iter().filter(|c| *c == "pause 1000ms").count();
    assert_eq!(pauses, SETTLE_STEPS as usize, "{err}");
    assert!(!fake.calls.contains(&"prepare".to_owned()));
}

#[test]
fn ct_dep_81_the_settle_wait_outlasts_one_start_attempt_of_the_agent_unit() {
    // One start attempt is TimeoutStartSec plus RestartSec of the shipped unit; the wait must be longer, or an agent
    // in a slow first start would be reported unknown (12) after no real wait.
    let unit = String::from_utf8(shipped("packaging/core/systemd/nv-stx-agent.service")).unwrap();
    let secs = |key: &str| -> u64 {
        let line = unit
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap_or_else(|| panic!("harness: {key} not in the shipped agent unit (NO DATA)"));
        line.trim().trim_end_matches('s').parse().unwrap()
    };
    let attempt = secs("TimeoutStartSec=") + secs("RestartSec=");
    assert!(
        SETTLE_STEP * SETTLE_STEPS > std::time::Duration::from_secs(attempt),
        "settle wait {:?} x {SETTLE_STEPS} must exceed one start attempt ({attempt} s)",
        SETTLE_STEP
    );
    assert!(
        SETTLE_STEP >= std::time::Duration::from_millis(500),
        "a step is a real wait"
    );
}

#[test]
fn ct_dep_81_enable_while_deactivating_or_unknown_is_refused_6_with_queries_only() {
    let fx = Fixture::new("c15");
    for state in ["deactivating", "maintenance", "no-such-state"] {
        let mut fake = Fake::dormant();
        fake.set_enabled(A, "enabled").set_active(A, state);
        let (code, _, err) = fx.run(Verb::Enable, &mut fake);
        assert_eq!(code, 6, "{state}: {err}");
        assert_eq!(fake.calls, seq(&QUERY), "{state}: nothing is changed");
        assert_eq!(fake.act(A), state);
    }
    // PRESERVE: the same core once the stop has completed (inactive) takes the dormant path and comes up
    let mut fake = Fake::dormant();
    fake.set_enabled(A, "enabled").set_active(A, "inactive");
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, enable_from_dormant());
}

#[test]
fn ct_dep_81_enable_not_root_is_refused_4_with_no_call() {
    let fx = Fixture::new("c3");
    // DENY: the effective uid is not root.
    fx.set_status(fx.uid + 1);
    let mut fake = Fake::dormant();
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 4);
    assert!(fake.calls.is_empty(), "{:?}", fake.calls);
    assert!(err.contains("must run as root"), "{err}");
    assert!(
        !fx.path("run/nv-stxctl-core.lock").exists(),
        "the lock was taken before the root check"
    );
    // PRESERVE: as root, the dormant enable of C1.
    fx.set_status(fx.uid);
    let mut fake = Fake::dormant();
    let (code, _, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0);
    assert_eq!(fake.calls, enable_from_dormant());
}

#[test]
fn ct_dep_81_disable_not_root_is_refused_4_with_no_call() {
    let fx = Fixture::new("c3d");
    fx.set_status(fx.uid + 1);
    let mut fake = Fake::enabled();
    let (code, _, _) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 4);
    assert!(fake.calls.is_empty());
    fx.set_status(fx.uid);
    let mut fake = Fake::enabled();
    let (code, _, _) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 0);
    assert_eq!(fake.calls, disable_idle());
}

/// Runs enable on a fixture `mutate` changed; asserts exit `want` and no call at all (the node.toml check precedes
/// every systemctl call, so "no mutation" is "no call").
fn enable_refused(name: &str, want: u8, mutate: impl Fn(&Fixture)) -> String {
    let fx = Fixture::new(name);
    mutate(&fx);
    let mut fake = Fake::dormant();
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, want, "{name}: {err}");
    assert!(fake.calls.is_empty(), "{name}: {:?}", fake.calls);
    err
}

#[test]
fn ct_dep_81_enable_refuses_an_unsafe_or_invalid_node_toml_2() {
    let example = shipped("packaging/core/share/node.toml.example");
    // A symlink to an otherwise valid file.
    let err = enable_refused("c4-link", 2, |fx| {
        fx.write("srv/real-node.toml", &example, 0o640);
        fs::remove_file(fx.path("etc/nv-stx/node.toml")).unwrap();
        symlink(
            fx.path("srv/real-node.toml"),
            fx.path("etc/nv-stx/node.toml"),
        )
        .unwrap();
    });
    assert!(err.contains("symlink"), "{err}");
    // Group-writable.
    let err = enable_refused("c4-gw", 2, |fx| {
        fs::set_permissions(
            fx.path("etc/nv-stx/node.toml"),
            fs::Permissions::from_mode(0o660),
        )
        .unwrap();
    });
    assert!(err.contains("writable"), "{err}");
    // In a group-writable /etc/nv-stx.
    enable_refused("c4-dir", 2, |fx| {
        fs::set_permissions(fx.path("etc/nv-stx"), fs::Permissions::from_mode(0o775)).unwrap();
    });
    // An unknown key (DEP_CONFIG_UNKNOWN_KEY).
    let err = enable_refused("c4-key", 2, |fx| {
        let mut text = example.clone();
        text.extend_from_slice(b"\nsurprise = 1\n");
        fx.write("etc/nv-stx/node.toml", &text, 0o640);
    });
    assert!(err.contains("DEP_CONFIG_UNKNOWN_KEY"), "{err}");
    // Larger than MAX_BOOTSTRAP_BYTES.
    let err = enable_refused("c4-big", 2, |fx| {
        let mut text = example.clone();
        text.resize(usize::try_from(MAX_BOOTSTRAP_BYTES).unwrap() + 1, b'#');
        fx.write("etc/nv-stx/node.toml", &text, 0o640);
    });
    assert!(err.contains("larger than"), "{err}");
    // Not UTF-8.
    enable_refused("c4-utf8", 2, |fx| {
        fx.write("etc/nv-stx/node.toml", b"schema = \"\xff\"\n", 0o640);
    });
    // Absent: not_found, 5.
    let err = enable_refused("c4-absent", 5, |fx| {
        fs::remove_file(fx.path("etc/nv-stx/node.toml")).unwrap();
    });
    assert!(err.contains("does not exist"), "{err}");
    // PRESERVE: the shipped example at root:nvstx-agent 0640 enables (C1).
    let fx = Fixture::new("c4-ok");
    let mut fake = Fake::dormant();
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, enable_from_dormant());
}

#[test]
fn ct_dep_81_node_toml_not_owned_by_root_is_unsafe() {
    // An unprivileged test cannot create a file owned by another uid, so the owner rule is checked on the facts the
    // run reads (the same function the run calls), with the fixture's real facts as the PRESERVE.
    let fx = Fixture::new("c4-owner");
    let file = Facts::of(&fs::symlink_metadata(fx.path("etc/nv-stx/node.toml")).unwrap());
    let dir = Facts::of(&fs::symlink_metadata(fx.path("etc/nv-stx")).unwrap());
    assert_eq!(node_toml_unsafe(file, dir, fx.uid), None);
    assert_eq!(
        node_toml_unsafe(
            Facts {
                uid: fx.uid + 1,
                ..file
            },
            dir,
            fx.uid
        ),
        Some("is not owned by root")
    );
    assert!(
        node_toml_unsafe(
            file,
            Facts {
                uid: fx.uid + 1,
                ..dir
            },
            fx.uid
        )
        .is_some()
    );
    assert!(
        node_toml_unsafe(
            file,
            Facts {
                is_symlink: true,
                is_dir: false,
                ..dir
            },
            fx.uid
        )
        .is_some()
    );
}

#[test]
fn ct_dep_81_a_failed_prepare_exits_15_with_no_enable_call() {
    for status in [70, 78] {
        let fx = Fixture::new("c5");
        let mut fake = Fake::dormant();
        fake.prepare = Some(Status::Exited(status));
        fake.prepare_stderr =
            b"nv-stx-helper prepare refused rule=symlink path=/var/lib/nv-stx/agent/journal\n"
                .to_vec();
        let (code, _, err) = fx.run(Verb::Enable, &mut fake);
        assert_eq!(code, 15, "prepare {status}: {err}");
        assert_eq!(
            fake.calls,
            seq(&[QUERY[0], QUERY[1], "prepare"]),
            "prepare {status}"
        );
        // prepare's bounded stderr is relayed to the operator's terminal.
        assert!(err.contains("rule=symlink"), "{err}");
        assert!(err.contains("effect partial"), "{err}");
    }
    // PRESERVE: prepare exits 0 and the enable continues (C1).
    let fx = Fixture::new("c5-ok");
    let mut fake = Fake::dormant();
    let (code, _, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0);
    assert_eq!(fake.calls, enable_from_dormant());
}

#[test]
fn ct_dep_81_a_prepare_timeout_exits_12_and_a_missing_helper_exits_1() {
    let fx = Fixture::new("c5t");
    let mut fake = Fake::dormant();
    fake.prepare = Some(Status::TimedOut);
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 12, "{err}");
    assert_eq!(fake.calls, seq(&[QUERY[0], QUERY[1], "prepare"]));
    // prepare never started: nothing changed, effect none.
    let mut fake = Fake::dormant();
    fake.prepare = Some(Status::SpawnFailed);
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 1, "{err}");
    assert_eq!(fake.calls, seq(&[QUERY[0], QUERY[1], "prepare"]));
}

#[test]
fn ct_dep_81_an_agent_unreadable_node_toml_after_prepare_is_15() {
    // DENY: 0600, so the agent cannot read it; found after prepare ran, so the effect is partial.
    let fx = Fixture::new("c7r");
    fs::set_permissions(
        fx.path("etc/nv-stx/node.toml"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let mut fake = Fake::dormant();
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 15, "{err}");
    assert!(err.contains("root:nvstx-agent 0640"), "{err}");
    assert_eq!(fake.calls, seq(&[QUERY[0], QUERY[1], "prepare"]));
    // DENY: 0640 but its group is not nvstx-agent.
    fs::set_permissions(
        fx.path("etc/nv-stx/node.toml"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    fx.write(
        "etc/group",
        format!("nvstx-agent:x:{}:\n", fx.gid + 1).as_bytes(),
        0o644,
    );
    let mut fake = Fake::dormant();
    let (code, _, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 15);
    // PRESERVE: o+r (0644) is readable whatever the group (nv-stx's Q7 ruling: exactly 0640 is not required).
    fs::set_permissions(
        fx.path("etc/nv-stx/node.toml"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let mut fake = Fake::dormant();
    let (code, _, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0);
    assert_eq!(fake.calls, enable_from_dormant());
}

#[test]
fn ct_dep_81_a_failed_start_rolls_back_to_dormant_15_and_a_failed_rollback_is_12() {
    let fx = Fixture::new("c6");
    let mut fake = Fake::dormant();
    fake.failing("start nv-stx-agent.service", Status::Exited(1));
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 15, "{err}");
    assert_eq!(
        fake.calls,
        seq(&[
            QUERY[0],
            QUERY[1],
            "prepare",
            "daemon-reload",
            "enable nv-stx-agent.service nv-stx-helper.path nv-stx-updater.path",
            "reset-failed nv-stx-agent.service",
            "start nv-stx-agent.service",
            ROLLBACK,
            QUERY[0],
            QUERY[1],
        ])
    );
    for u in CORE_UNITS {
        assert_eq!(fake.en(u), "disabled");
    }
    assert!(err.contains("rolled back"), "{err}");
    // DENY: the rollback itself fails, so the state is unknown: 12, with the commands to reconcile.
    let mut fake = Fake::dormant();
    fake.failing("start nv-stx-agent.service", Status::Exited(1))
        .failing(ROLLBACK, Status::Exited(1));
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 12, "{err}");
    assert_eq!(fake.calls.last().map(String::as_str), Some(ROLLBACK));
    assert!(err.contains("reconcile by hand"), "{err}");
    // DENY: the rollback ran but the state is not dormant afterwards.
    let mut fake = Fake::dormant();
    fake.failing("start nv-stx-agent.service", Status::Exited(1));
    fake.after = Some((ROLLBACK.to_owned(), A.to_owned(), "deactivating".to_owned()));
    let (code, _, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 12);
    // A start that timed out: the outcome is unknown even after a verified rollback.
    let mut fake = Fake::dormant();
    fake.failing("start nv-stx-agent.service", Status::TimedOut);
    let (code, _, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 12);
    assert!(fake.calls.contains(&ROLLBACK.to_owned()));
}

#[test]
fn ct_dep_81_a_second_concurrent_verb_is_refused_6() {
    let fx = Fixture::new("lock");
    // DENY: another run holds the lock.
    let held = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(fx.path("run/nv-stxctl-core.lock"))
        .unwrap();
    held.try_lock().unwrap();
    for verb in [Verb::Enable, Verb::Disable] {
        let mut fake = Fake::dormant();
        let (code, _, err) = fx.run_keeping_lock(verb, &mut fake);
        assert_eq!(code, 6, "{err}");
        assert!(err.contains("lock_conflict"), "{err}");
        assert!(fake.calls.is_empty());
    }
    // PRESERVE: with no holder the same run proceeds; the lock file it creates is the root-owned 0600 file.
    drop(held);
    let mut fake = Fake::dormant();
    let (code, _, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 0);
    let meta = fs::symlink_metadata(fx.path("run/nv-stxctl-core.lock")).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o600);
    // DENY: a symlink planted at the lock path is refused.
    fs::remove_file(fx.path("run/nv-stxctl-core.lock")).unwrap();
    fx.write("srv/elsewhere", b"", 0o600);
    symlink(fx.path("srv/elsewhere"), fx.path("run/nv-stxctl-core.lock")).unwrap();
    let mut fake = Fake::dormant();
    let (code, _, err) = fx.run_keeping_lock(Verb::Enable, &mut fake);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("not a root-owned regular file"), "{err}");
    assert!(fake.calls.is_empty());
}

#[test]
fn ct_dep_81_a_missing_package_is_9_with_no_call() {
    for missing in [
        "usr/lib/systemd/system/nv-stx-agent.service",
        "usr/lib/systemd/system/nv-stx-updater.path",
        "usr/lib/nv-stx/core/bin/nv-stx-helper",
    ] {
        let fx = Fixture::new("pkg");
        fs::remove_file(fx.path(missing)).unwrap();
        let mut fake = Fake::dormant();
        let (code, _, err) = fx.run(Verb::Enable, &mut fake);
        assert_eq!(code, 9, "{missing}: {err}");
        assert!(fake.calls.is_empty());
    }
    // A group-writable helper is not trusted either.
    let fx = Fixture::new("pkg-gw");
    fs::set_permissions(
        fx.path("usr/lib/nv-stx/core/bin/nv-stx-helper"),
        fs::Permissions::from_mode(0o775),
    )
    .unwrap();
    let mut fake = Fake::dormant();
    assert_eq!(fx.run(Verb::Enable, &mut fake).0, 9);
    // disable also needs the supervision profile.
    let fx = Fixture::new("pkg-prof");
    fs::remove_file(fx.path("usr/lib/nv-stx/core/share/supervision-profile.json")).unwrap();
    let mut fake = Fake::enabled();
    assert_eq!(fx.run(Verb::Disable, &mut fake).0, 9);
    assert!(fake.calls.is_empty());
    // PRESERVE: the full package.
    let fx = Fixture::new("pkg-ok");
    let mut fake = Fake::enabled();
    assert_eq!(fx.run(Verb::Disable, &mut fake).0, 0);
}

#[test]
fn ct_dep_81_a_query_timeout_before_any_change_is_13() {
    let fx = Fixture::new("q13");
    let mut fake = Fake::dormant();
    fake.failing(QUERY[0], Status::TimedOut);
    let (code, _, err) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 13, "{err}");
    assert_eq!(fake.calls, seq(&[QUERY[0]]));
    // An unreadable state before any change: internal, effect none.
    let mut fake = Fake::dormant();
    fake.failing(QUERY[1], Status::Exited(1));
    let (code, _, _) = fx.run(Verb::Enable, &mut fake);
    assert_eq!(code, 1);
    assert_eq!(fake.calls, seq(&QUERY));
}

// ------------------------------------------------------------------------------------------------------------------
// Disable
// ------------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_81_disable_on_an_idle_enabled_core_stops_and_disables() {
    let fx = Fixture::new("c7");
    let mut fake = Fake::enabled();
    let (code, out, err) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, disable_idle());
    assert!(out.contains("core disabled"), "{out}");
    for u in CORE_UNITS {
        assert_eq!(
            (fake.en(u), fake.act(u)),
            ("disabled".into(), "inactive".into())
        );
    }
}

#[test]
fn ct_dep_81_disable_refuses_while_a_role_unit_is_live() {
    for (unit, state) in [
        ("nv-stx-lb.service", "active"),
        ("nv-stx-storage.service", "activating"),
        ("nv-stx-provider@cp-023.service", "active"),
        ("nvstx-worker@1000000.service", "deactivating"),
    ] {
        let fx = Fixture::new("c8-role");
        let mut fake = Fake::enabled();
        fake.set_active(unit, state);
        let (code, _, err) = fx.run(Verb::Disable, &mut fake);
        assert_eq!(code, 6, "{unit}: {err}");
        assert_eq!(fake.calls, seq(&[QUERY[0], QUERY[1], LIST]), "{unit}");
        assert!(
            err.contains(unit) && err.contains("state_conflict"),
            "{err}"
        );
    }
    // PRESERVE: the same role units listed but not live do not block.
    let fx = Fixture::new("c8-role-ok");
    let mut fake = Fake::enabled();
    fake.set_active("nv-stx-lb.service", "inactive")
        .set_active("nvstx-worker@1000000.service", "failed");
    let (code, _, err) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, disable_idle());
}

#[test]
fn ct_dep_81_disable_refuses_while_a_worker_cgroup_holds_a_process() {
    // The worker unit is in no listing (the fake reports no live unit): only the cgroup walk can refuse.
    let fx = Fixture::new("c8-cg");
    let worker = "sys/fs/cgroup/nvstx.slice/nvstx-data.slice/nvstx-data-workers.slice/nvstx-worker@1000000.service";
    fx.mkdir(worker, 0o755);
    fx.write(&format!("{worker}/cgroup.procs"), b"4242\n", 0o644);
    let mut fake = Fake::enabled();
    let (code, _, err) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 6, "{err}");
    assert_eq!(fake.calls, seq(&[QUERY[0], QUERY[1], LIST]));
    assert!(err.contains("nvstx-worker@1000000.service"), "{err}");
    // PRESERVE: the worker's cgroup is empty, and the agent's own process in nvstx-core.slice never counts.
    fx.write(&format!("{worker}/cgroup.procs"), b"", 0o644);
    fx.mkdir(
        "sys/fs/cgroup/nvstx.slice/nvstx-core.slice/nv-stx-agent.service",
        0o755,
    );
    fx.write(
        "sys/fs/cgroup/nvstx.slice/nvstx-core.slice/nv-stx-agent.service/cgroup.procs",
        b"77\n",
        0o644,
    );
    let mut fake = Fake::enabled();
    let (code, _, err) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.calls, disable_idle());
}

#[test]
fn ct_dep_81_disable_refuses_while_the_helper_or_updater_runs() {
    for unit in [HELPER_SERVICE, UPDATER_SERVICE] {
        let fx = Fixture::new("c8-oneshot");
        let mut fake = Fake::enabled();
        fake.set_active(unit, "activating");
        let (code, _, err) = fx.run(Verb::Disable, &mut fake);
        assert_eq!(code, 6, "{unit}: {err}");
        assert_eq!(fake.calls, seq(&[QUERY[0], QUERY[1], LIST]));
    }
    // PRESERVE: finished oneshots (inactive) do not block.
    let fx = Fixture::new("c8-oneshot-ok");
    let mut fake = Fake::enabled();
    fake.set_active(HELPER_SERVICE, "inactive")
        .set_active(UPDATER_SERVICE, "inactive");
    assert_eq!(fx.run(Verb::Disable, &mut fake).0, 0);
    assert_eq!(fake.calls, disable_idle());
}

#[test]
fn ct_dep_81_disable_busy_only_at_the_second_check_restarts_the_paths_and_refuses_6() {
    let fx = Fixture::new("c8-b");
    let late_role = || {
        Some((
            "stop nv-stx-helper.path nv-stx-updater.path".to_owned(),
            "nv-stx-storage.service".to_owned(),
            "activating".to_owned(),
        ))
    };
    // A role starts in the window before the path units stopped (a request already queued).
    let mut fake = Fake::enabled();
    fake.after = late_role();
    let (code, _, err) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 6, "{err}");
    assert_eq!(
        fake.calls,
        seq(&[
            QUERY[0],
            QUERY[1],
            LIST,
            "stop nv-stx-helper.path nv-stx-updater.path",
            LIST,
            "start nv-stx-helper.path nv-stx-updater.path",
        ])
    );
    assert_eq!(fake.act(A), "active");
    assert_eq!(fake.act(H), "active");
    assert!(err.contains("effect none"), "{err}");
    // DENY: the restore fails too, so the path units stay stopped: partial, 15.
    let mut fake = Fake::enabled();
    fake.after = late_role();
    fake.failing(
        "start nv-stx-helper.path nv-stx-updater.path",
        Status::Exited(1),
    );
    let (code, _, _) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 15);
    // PRESERVE: nothing becomes busy, the idle disable (C7).
    let mut fake = Fake::enabled();
    assert_eq!(fx.run(Verb::Disable, &mut fake).0, 0);
    assert_eq!(fake.calls, disable_idle());
}

#[test]
fn ct_dep_81_disable_keeps_state() {
    let fx = Fixture::new("c9");
    fx.mkdir("var/lib/nv-stx/agent/journal", 0o700);
    fx.write(
        "var/lib/nv-stx/agent/journal/0001.nvj",
        b"NVJ1 journal bytes",
        0o600,
    );
    fx.write(
        "var/lib/nv-stx/agent/identity/node.key",
        b"key bytes",
        0o600,
    );
    fx.mkdir("var/lib/nv-stx/releases/r1", 0o755);
    fx.mkdir("run/nv-stx/helper/queue", 0o770);
    let before = (
        fx.snapshot("var/lib/nv-stx"),
        fx.snapshot("etc"),
        fx.snapshot("run/nv-stx"),
    );
    let mut fake = Fake::enabled();
    let (code, _, err) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 0, "{err}");
    let after = (
        fx.snapshot("var/lib/nv-stx"),
        fx.snapshot("etc"),
        fx.snapshot("run/nv-stx"),
    );
    assert_eq!(before, after);
    assert!(
        before.0.len() > 5,
        "harness: the state tree is empty (NO DATA)"
    );
}

#[test]
fn ct_dep_81_disable_on_a_dormant_core_makes_queries_only() {
    let fx = Fixture::new("c10");
    let mut fake = Fake::dormant();
    let (code, out, _) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 0);
    assert_eq!(fake.calls, seq(&QUERY));
    assert!(out.contains("already dormant"), "{out}");
    // A failed but disabled agent is dormant too.
    let mut fake = Fake::dormant();
    fake.set_active(A, "failed");
    assert_eq!(fx.run(Verb::Disable, &mut fake).0, 0);
    assert_eq!(fake.calls, seq(&QUERY));
}

#[test]
fn ct_dep_81_disable_fails_closed_when_the_check_cannot_read() {
    // DENY: list-units fails (no bus): an empty listing is never read as idle.
    let fx = Fixture::new("c8-fc");
    let mut fake = Fake::enabled();
    fake.failing(LIST, Status::Exited(1));
    let (code, _, _) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 1);
    assert_eq!(fake.calls, seq(&[QUERY[0], QUERY[1], LIST]));
    // DENY: the cgroup tree cannot be read in full (a cgroup.procs that is a directory cannot be read).
    fx.mkdir(
        "sys/fs/cgroup/nvstx.slice/nvstx-data.slice/cgroup.procs",
        0o755,
    );
    let mut fake = Fake::enabled();
    let (code, _, err) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 1, "{err}");
    assert!(!fake.calls.iter().any(|c| c.starts_with("stop")));
    // PRESERVE: a readable tree.
    fs::remove_dir(fx.path("sys/fs/cgroup/nvstx.slice/nvstx-data.slice/cgroup.procs")).unwrap();
    let mut fake = Fake::enabled();
    assert_eq!(fx.run(Verb::Disable, &mut fake).0, 0);
}

// ------------------------------------------------------------------------------------------------------------------
// argv and names
// ------------------------------------------------------------------------------------------------------------------

#[test]
fn ct_dep_81_argv_is_exactly_core_enable_or_disable() {
    assert_eq!(parse_argv(&["core", "enable"]), Some(Verb::Enable));
    assert_eq!(parse_argv(&["core", "disable"]), Some(Verb::Disable));
    for bad in [
        &[][..],
        &["core"][..],
        &["core", "enable", "--force"][..],
        &["core", "Enable"][..],
        &["development", "enable"][..],
        &["--root", "/tmp/x", "core", "enable"][..],
    ] {
        assert_eq!(parse_argv(bad), None, "{bad:?}");
    }
    // A usage error is invalid_argument, exit 2 (the SEAM-20 section 3.26 table).
    assert_eq!(usage_exit(), 2);
}

#[test]
fn ct_dep_81_unit_and_helper_names_match_the_shipped_package() {
    // SEAM-19 INV-DEP-37: never guess unit names. Each name is checked against the package's own files.
    for unit in [A, H, U, HELPER_SERVICE, UPDATER_SERVICE] {
        assert!(
            repo().join("packaging/core/systemd").join(unit).is_file(),
            "{unit} is not a shipped unit"
        );
    }
    let agent = String::from_utf8(shipped("packaging/core/systemd/nv-stx-agent.service")).unwrap();
    let pre = format!(
        "ExecStartPre=+{} {}",
        crate::sys::HELPER_BIN,
        crate::sys::HELPER_PREPARE
    );
    assert!(
        agent.lines().any(|l| l == pre),
        "the agent unit has no `{pre}`"
    );
    for path_unit in [H, U] {
        let text =
            String::from_utf8(shipped(&format!("packaging/core/systemd/{path_unit}"))).unwrap();
        assert!(
            text.lines().any(|l| l == format!("WantedBy={A}")),
            "{path_unit}"
        );
    }
    let profile =
        SupervisionProfile::parse(&shipped("packaging/core/share/supervision-profile.json"))
            .unwrap();
    assert_eq!(profile.core.unit, A);
    // The busy check covers the worker template (SEAM-19 §3.22, 0.30), and LIST is the profile's own expansion.
    let mut expected = vec!["list-units", "--all", "--plain", "--no-legend", "--full"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    expected.extend(profile.role_unit_globs());
    expected.extend([HELPER_SERVICE.to_owned(), UPDATER_SERVICE.to_owned()]);
    assert_eq!(LIST, expected.join(" "));
    assert!(LIST.contains("nvstx-worker@*.service"));
}

#[test]
fn ct_dep_81_a_corrupt_profile_or_core_unit_mismatch_refuses_before_any_change() {
    let fx = Fixture::new("prof");
    fx.write(
        "usr/lib/nv-stx/core/share/supervision-profile.json",
        b"{",
        0o644,
    );
    let mut fake = Fake::enabled();
    assert_eq!(fx.run(Verb::Disable, &mut fake).0, 1);
    assert!(fake.calls.is_empty());
    let text = String::from_utf8(shipped("packaging/core/share/supervision-profile.json"))
        .unwrap()
        .replace(
            "\"unit\": \"nv-stx-agent.service\"",
            "\"unit\": \"nv-stx-other.service\"",
        );
    assert!(
        text.contains("nv-stx-other.service"),
        "harness: the replace matched nothing (NO DATA)"
    );
    fx.write(
        "usr/lib/nv-stx/core/share/supervision-profile.json",
        text.as_bytes(),
        0o644,
    );
    let mut fake = Fake::enabled();
    let (code, _, err) = fx.run(Verb::Disable, &mut fake);
    assert_eq!(code, 1, "{err}");
    assert!(fake.calls.is_empty());
    // PRESERVE: the shipped profile.
    fx.write(
        "usr/lib/nv-stx/core/share/supervision-profile.json",
        &shipped("packaging/core/share/supervision-profile.json"),
        0o644,
    );
    let mut fake = Fake::enabled();
    assert_eq!(fx.run(Verb::Disable, &mut fake).0, 0);
}

#[test]
fn ct_dep_81_fixture_root_is_the_temporary_directory() {
    let fx = Fixture::new("pin");
    assert_eq!(fx.root().base(), fx.dir.as_path());
    assert_eq!(fx.root().root_uid(), fx.uid);
    assert!(fx.dir.starts_with(std::env::temp_dir()));
}
