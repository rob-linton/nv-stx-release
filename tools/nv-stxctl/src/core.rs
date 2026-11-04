//! `sudo nv-stxctl core enable` and `core disable` (SEAM-19 §3.16 Enable and Disable rows; SEAM-17 §3.24.2: local
//! and offline, no management API and no socket, because the agent is not running while the core is dormant).
//!
//! Exit codes are SEAM-20 §3.26's, chosen by (kind, effect) through `nv_stx_errors::map::cli::exit_code`:
//!
//! | Case | Kind | Effect | Exit |
//! |---|---|---|---|
//! | Success, or already in the requested state | - | - | 0 |
//! | Bad argv | `invalid_argument` | none | 2 |
//! | `node.toml` invalid or unsafe, before any side effect | `validation_failed` | none | 2 |
//! | Not root | `permission_denied` | none | 4 |
//! | `node.toml` absent | `not_found` | none | 5 |
//! | Disable refused, busy | `state_conflict` | none | 6 |
//! | Enable refused: the agent is `deactivating`, or in a state enable does not act on | `state_conflict` | none | 6 |
//! | Enable's repair path: the agent settled `failed` (or not `active`) | `internal` | partial | 15 |
//! | Enable's repair path: the agent did not settle within 45 s | `internal` | unknown | 12 |
//! | Another `core enable|disable` holds the lock | `lock_conflict` | none | 6 |
//! | Core package not installed | `feature_not_installed` | none | 9 |
//! | Any failure once `prepare` ran or a unit was changed, the state known | (any) | partial | 15 |
//! | A mutating call timed out, or the state after a change (or a rollback) could not be verified | `internal` | unknown | 12 |
//! | A read-only `systemctl` query timed out before any change | `deadline_exceeded` | none | 13 |
//! | Anything else before any change (`systemctl` unreadable, `prepare` not startable) | `internal` | none | 1 |

use std::fs::{self, File, Permissions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use nv_stx_config::bootstrap::{MAX_BOOTSTRAP_BYTES, NODE_TOML, NodeBootstrap};
use nv_stx_config::supervision::{MAX_PROFILE_BYTES, PROFILE_PATH, SupervisionProfile};
use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};

use crate::sys::{HELPER_BIN, Output, Proc, Root, STDERR_CAP, Status, Systemd};

/// The agent unit (`packaging/core/systemd/nv-stx-agent.service`; the supervision profile's `core.unit`).
pub(crate) const AGENT_UNIT: &str = "nv-stx-agent.service";
/// The helper request path unit (`packaging/core/systemd/nv-stx-helper.path`).
pub(crate) const HELPER_PATH_UNIT: &str = "nv-stx-helper.path";
/// The updater request path unit (`packaging/core/systemd/nv-stx-updater.path`).
pub(crate) const UPDATER_PATH_UNIT: &str = "nv-stx-updater.path";
/// The helper oneshot (`packaging/core/systemd/nv-stx-helper.service`).
pub(crate) const HELPER_SERVICE: &str = "nv-stx-helper.service";
/// The updater oneshot (`packaging/core/systemd/nv-stx-updater.service`).
pub(crate) const UPDATER_SERVICE: &str = "nv-stx-updater.service";

/// The three units `core enable` enables and `core disable` disables, in that order.
pub(crate) const CORE_UNITS: [&str; 3] = [AGENT_UNIT, HELPER_PATH_UNIT, UPDATER_PATH_UNIT];

/// The rollback's order: the launch path first, then the agent (plan §3.1 step 12).
const ROLLBACK_UNITS: [&str; 3] = [HELPER_PATH_UNIT, UPDATER_PATH_UNIT, AGENT_UNIT];

/// Where the core-only package installs its units.
pub(crate) const UNIT_DIR: &str = "/usr/lib/systemd/system";

/// The lock that serialises two `core enable|disable` runs (plan §14 R9, §15.1 R14). `/run` is root 0755, so only
/// root can create or plant anything here.
pub(crate) const LOCK_PATH: &str = "/run/nv-stxctl-core.lock";

/// The account `node.toml`'s group must name for the agent to read it through `g+r` (SEAM-19 §3.9).
pub(crate) const AGENT_GROUP: &str = "nvstx-agent";

/// `ActiveState` values that mean a unit is live (or about to be).
const LIVE_STATES: [&str; 5] = [
    "active",
    "activating",
    "deactivating",
    "reloading",
    "refreshing",
];

/// `ActiveState` values in which the agent is up or on its way up: `core enable` only repairs enablement then, and
/// never runs `prepare` itself (the unit's own `ExecStartPre=` owns it; nv-stx's A1 ruling, SEAM-19 0.30 §3.16).
const AGENT_UP_STATES: [&str; 4] = ["active", "activating", "reloading", "refreshing"];

/// `ActiveState` values the settle wait keeps polling through.
const AGENT_TRANSIENT_STATES: [&str; 3] = ["activating", "reloading", "refreshing"];

/// One settle-wait step, and how many: past `TimeoutStartSec=30s` plus `RestartSec=2s` of the agent unit
/// (`packaging/core/systemd/nv-stx-agent.service`), so one start attempt has settled.
pub(crate) const SETTLE_STEP: Duration = Duration::from_secs(1);
pub(crate) const SETTLE_STEPS: u32 = 45;

/// How `core enable` treats the agent's `ActiveState` (SEAM-19 §3.16 Enable row).
#[derive(Debug, Clone, PartialEq, Eq)]
enum AgentPhase {
    /// `inactive` or `failed`: prepare, enable, start, verify, roll back on failure.
    Down,
    /// [`AGENT_UP_STATES`]: repair the enablement only, then wait for the unit to settle.
    Up,
    /// `deactivating`: refused (busy), nothing changed.
    Stopping,
    /// Anything else (`maintenance`, an unparseable line): refused, failing closed.
    Unknown(String),
}

fn agent_phase(state: &str) -> AgentPhase {
    match state {
        "inactive" | "failed" => AgentPhase::Down,
        "deactivating" => AgentPhase::Stopping,
        s if AGENT_UP_STATES.contains(&s) => AgentPhase::Up,
        s => AgentPhase::Unknown(s.to_owned()),
    }
}

/// The verbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Enable,
    Disable,
}

impl Verb {
    fn name(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

/// The verb named by `args` (the argv after the program name), or `None` for anything but exactly `core enable` or
/// `core disable`. The global grammar of SEAM-17 §3.24.1 arrives with WP-D0-06.
pub(crate) fn parse_argv(args: &[&str]) -> Option<Verb> {
    match args {
        ["core", "enable"] => Some(Verb::Enable),
        ["core", "disable"] => Some(Verb::Disable),
        _ => None,
    }
}

/// The SEAM-20 §3.26 exit of a usage error (`invalid_argument`, nothing done).
pub(crate) fn usage_exit() -> u8 {
    Fail::new(ErrorKind::InvalidArgument, Effect::None, String::new()).exit()
}

/// A refusal or failure: its SEAM-20 kind and effect, and the operator's message.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fail {
    kind: ErrorKind,
    effect: Effect,
    msg: String,
}

impl Fail {
    fn new(kind: ErrorKind, effect: Effect, msg: String) -> Self {
        Self { kind, effect, msg }
    }

    /// The SEAM-20 §3.26 exit.
    fn exit(&self) -> u8 {
        // SEAM-20 INV-ERR-01: `exit_code` returns None only for (cancelled, committed), which this command never
        // builds; the fallback is still a reconcile exit, never 0.
        exit_code(self.kind, self.effect).unwrap_or(12)
    }
}

/// The three core units' `is-enabled` and `is-active` states, in [`CORE_UNITS`] order.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CoreState {
    enabled: Vec<String>,
    active: Vec<String>,
}

impl CoreState {
    fn all_enabled(&self) -> bool {
        self.enabled.iter().all(|s| s == "enabled")
    }

    fn all_active(&self) -> bool {
        self.active.iter().all(|s| s == "active")
    }

    fn agent_active(&self) -> bool {
        self.active.first().is_some_and(|s| s == "active")
    }

    /// Every unit disabled, none live.
    fn dormant(&self) -> bool {
        self.enabled.iter().all(|s| s == "disabled")
            && !self
                .active
                .iter()
                .any(|s| LIVE_STATES.contains(&s.as_str()))
    }

    fn describe(&self) -> String {
        CORE_UNITS
            .iter()
            .zip(self.enabled.iter().zip(&self.active))
            .map(|(u, (e, a))| format!("{u}: {e}, {a}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// One run's context: the host seams, the output streams, and how far the run got (which decides the effect of a
/// failure).
struct Cx<'a> {
    root: &'a Root,
    systemd: &'a mut dyn Systemd,
    proc_: &'a dyn Proc,
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
    /// `prepare` ran, or a mutating `systemctl` call was issued: a later failure is never effect `none`.
    mutated: bool,
    /// A mutating call timed out, or the state after a change could not be read: the outcome is unknown.
    uncertain: bool,
}

impl Cx<'_> {
    fn effect(&self) -> Effect {
        // SEAM-20 INV-ERR-14: a run whose outcome may differ from what it can observe is reconciled (12), never 0.
        if self.uncertain {
            Effect::Unknown
        // SEAM-20 INV-ERR-27: once prepare ran or a unit changed, a failure never claims that nothing happened.
        } else if self.mutated {
            Effect::Partial
        } else {
            Effect::None
        }
    }

    fn fail(&self, kind: ErrorKind, msg: impl Into<String>) -> Fail {
        Fail::new(kind, self.effect(), msg.into())
    }

    fn note(&mut self, msg: &str) {
        let _ = writeln!(self.out, "nv-stxctl: {msg}");
    }

    fn warn(&mut self, msg: &str) {
        let _ = writeln!(self.err, "nv-stxctl: {msg}");
    }

    /// A mutating `systemctl` call that must exit 0.
    fn mutate(&mut self, args: &[&str]) -> Result<(), Fail> {
        self.mutated = true;
        let out = self.systemd.systemctl(args);
        match out.status {
            Status::Exited(0) => Ok(()),
            Status::TimedOut => {
                self.uncertain = true;
                Err(self.fail(
                    ErrorKind::Internal,
                    format!("systemctl {} did not finish within 60 s", args.join(" ")),
                ))
            }
            _ => Err(self.fail(
                ErrorKind::Internal,
                format!("systemctl {} failed: {}", args.join(" "), describe(&out)),
            )),
        }
    }

    /// A read-only `systemctl` call. `is-enabled` and `is-active` exit non-zero for a disabled or inactive unit and
    /// still print one state per unit (the caller counts them); every other query must exit 0, so an empty listing
    /// from a failed call is never read as "nothing live". A failure before any change is effect `none` (a timeout
    /// is `deadline_exceeded`); after a change the state is unknown.
    fn read(&mut self, args: &[&str]) -> Result<String, Fail> {
        let out = self.systemd.systemctl(args);
        let what = format!("systemctl {}", args.join(" "));
        let per_unit_query = matches!(args.first(), Some(&("is-enabled" | "is-active")));
        match out.status {
            Status::Exited(c) if !out.truncated && (c == 0 || per_unit_query) => {
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            }
            Status::TimedOut if !self.mutated => Err(Fail::new(
                ErrorKind::DeadlineExceeded,
                Effect::None,
                format!("{what} did not finish within 60 s; nothing was changed"),
            )),
            _ => Err(self.unreadable(format!("{what} could not be read: {}", describe(&out)))),
        }
    }

    /// The state could not be read: before any change that is an internal error with nothing done; after one, the
    /// outcome is unknown.
    fn unreadable(&mut self, msg: String) -> Fail {
        if self.mutated {
            self.uncertain = true;
        }
        self.fail(ErrorKind::Internal, msg)
    }

    /// `systemctl <verb> <units>`, one state per unit.
    fn query(&mut self, verb: &str, units: &[&str]) -> Result<Vec<String>, Fail> {
        let mut args = vec![verb];
        args.extend_from_slice(units);
        let text = self.read(&args)?;
        let states: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        if states.len() == units.len() {
            Ok(states)
        } else {
            Err(self.unreadable(format!(
                "systemctl {} returned {} states for {} units",
                args.join(" "),
                states.len(),
                units.len()
            )))
        }
    }

    fn state(&mut self) -> Result<CoreState, Fail> {
        let enabled = self.query("is-enabled", &CORE_UNITS)?;
        let active = self.query("is-active", &CORE_UNITS)?;
        Ok(CoreState { enabled, active })
    }
}

/// Runs `verb` against the host seams and returns the process exit code. Writes progress to `out` and every
/// refusal or failure, with its kind, effect and exit, to `err`.
pub(crate) fn run(
    verb: Verb,
    root: &Root,
    systemd: &mut dyn Systemd,
    proc_: &dyn Proc,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let mut cx = Cx {
        root,
        systemd,
        proc_,
        out,
        err,
        mutated: false,
        uncertain: false,
    };
    let result = guarded(verb, &mut cx);
    match result {
        Ok(()) => 0,
        Err(f) => {
            let code = f.exit();
            cx.warn(&format!(
                "core {}: {} [{}, effect {}, exit {code}]",
                verb.name(),
                f.msg,
                f.kind.public_code(),
                f.effect.name()
            ));
            code
        }
    }
}

/// The root check, then the lock, then the verb. The lock file is held until the verb returns.
fn guarded(verb: Verb, cx: &mut Cx<'_>) -> Result<(), Fail> {
    let euid = cx
        .proc_
        .euid()
        .map_err(|e| Fail::new(ErrorKind::Internal, Effect::None, e))?;
    if euid != cx.root.root_uid() {
        return Err(Fail::new(
            ErrorKind::PermissionDenied,
            Effect::None,
            format!("must run as root (sudo nv-stxctl core {})", verb.name()),
        ));
    }
    let _lock = lock(cx.root)?;
    match verb {
        Verb::Enable => enable(cx),
        Verb::Disable => disable(cx),
    }
}

/// Takes the exclusive lock on [`LOCK_PATH`] without blocking (plan §15.1 R14: std only, no per-architecture
/// `O_NOFOLLOW`; the path must name the very file that was opened, a regular root-owned file).
fn lock(root: &Root) -> Result<File, Fail> {
    let internal = |msg: String| Fail::new(ErrorKind::Internal, Effect::None, msg);
    let path = root.path(LOCK_PATH);
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| internal(format!("cannot open the lock {LOCK_PATH}: {e}")))?;
    let opened = file
        .metadata()
        .map_err(|e| internal(format!("cannot stat the lock {LOCK_PATH}: {e}")))?;
    let named = fs::symlink_metadata(&path)
        .map_err(|e| internal(format!("cannot stat the lock {LOCK_PATH}: {e}")))?;
    if !named.file_type().is_file()
        || named.dev() != opened.dev()
        || named.ino() != opened.ino()
        || opened.uid() != root.root_uid()
    {
        return Err(internal(format!(
            "the lock {LOCK_PATH} is not a root-owned regular file; remove it and retry"
        )));
    }
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|e| internal(format!("cannot set the mode of the lock {LOCK_PATH}: {e}")))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Fail::new(
            ErrorKind::LockConflict,
            Effect::None,
            "another nv-stxctl core enable or disable is running; nothing was changed".to_owned(),
        )),
        Err(TryLockError::Error(e)) => Err(internal(format!("cannot lock {LOCK_PATH}: {e}"))),
    }
}

/// The facts a file check needs, taken from `symlink_metadata` (never following a link).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) is_symlink: bool,
    pub(crate) is_file: bool,
    pub(crate) is_dir: bool,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

impl Facts {
    fn of(meta: &fs::Metadata) -> Self {
        let ft = meta.file_type();
        Self {
            is_symlink: ft.is_symlink(),
            is_file: ft.is_file(),
            is_dir: ft.is_dir(),
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode() & 0o7777,
        }
    }

    fn writable_by_others(self) -> bool {
        self.mode & 0o022 != 0
    }
}

/// The package's files (`core disable` also needs the supervision profile): each a regular file, owned by root and
/// writable by no one else. A missing or untrusted file is `feature_not_installed` (a workstation build of
/// `nv-stxctl`, or a damaged install).
fn package_present(cx: &Cx<'_>, with_profile: bool) -> Result<(), Fail> {
    let units = CORE_UNITS.iter().map(|u| format!("{UNIT_DIR}/{u}"));
    let mut files: Vec<String> = units.chain([HELPER_BIN.to_owned()]).collect();
    if with_profile {
        files.push(PROFILE_PATH.to_owned());
    }
    for abs in files {
        let not_installed = |why: &str| {
            Fail::new(
                ErrorKind::FeatureNotInstalled,
                Effect::None,
                format!("the nv-stx core package is not installed correctly: {abs} {why}"),
            )
        };
        let facts = match fs::symlink_metadata(cx.root.path(&abs)) {
            Ok(meta) => Facts::of(&meta),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(not_installed("is missing"));
            }
            Err(e) => return Err(not_installed(&format!("cannot be read ({e})"))),
        };
        if !facts.is_file || facts.uid != cx.root.root_uid() || facts.writable_by_others() {
            return Err(not_installed(
                "is not a regular file owned and writable only by root",
            ));
        }
    }
    Ok(())
}

/// Why `node.toml` (`file`) in `/etc/nv-stx` (`dir`) is unsafe to read as root, or `None`: the file must be a
/// regular file (never a symlink) of root, writable by no one else, in a root-owned directory writable by no one
/// else.
pub(crate) fn node_toml_unsafe(file: Facts, dir: Facts, root_uid: u32) -> Option<&'static str> {
    if file.is_symlink {
        return Some("is a symlink");
    }
    if !file.is_file {
        return Some("is not a regular file");
    }
    if file.uid != root_uid {
        return Some("is not owned by root");
    }
    if file.writable_by_others() {
        return Some("is writable by its group or others");
    }
    if dir.is_symlink || !dir.is_dir {
        return Some("is not in a real directory /etc/nv-stx");
    }
    if dir.uid != root_uid || dir.writable_by_others() {
        return Some("is in a directory /etc/nv-stx not owned and writable only by root");
    }
    None
}

/// Validates `node.toml` before any side effect (SEAM-19 §3.16 Enable: "validates `node.toml` (before any side
/// effect)"): present, safe to read, bounded, UTF-8, and accepted by the bootstrap parser.
fn check_node_toml(cx: &Cx<'_>) -> Result<(), Fail> {
    let invalid = |msg: String| Fail::new(ErrorKind::ValidationFailed, Effect::None, msg);
    let path = cx.root.path(NODE_TOML);
    let file_meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Fail::new(
                ErrorKind::NotFound,
                Effect::None,
                format!(
                    "{NODE_TOML} does not exist; write it (root:nvstx-agent 0640) from \
                     /usr/lib/nv-stx/core/share/node.toml.example"
                ),
            ));
        }
        Err(e) => return Err(invalid(format!("{NODE_TOML} cannot be read: {e}"))),
    };
    let dir_meta = path
        .parent()
        .map(fs::symlink_metadata)
        .transpose()
        .map_err(|e| invalid(format!("/etc/nv-stx cannot be read: {e}")))?
        .ok_or_else(|| invalid("/etc/nv-stx cannot be read".to_owned()))?;
    if let Some(why) = node_toml_unsafe(
        Facts::of(&file_meta),
        Facts::of(&dir_meta),
        cx.root.root_uid(),
    ) {
        return Err(invalid(format!("{NODE_TOML} {why}")));
    }
    let file =
        File::open(&path).map_err(|e| invalid(format!("{NODE_TOML} cannot be opened: {e}")))?;
    let opened = file
        .metadata()
        .map_err(|e| invalid(format!("{NODE_TOML} cannot be read: {e}")))?;
    if opened.dev() != file_meta.dev() || opened.ino() != file_meta.ino() {
        return Err(invalid(format!("{NODE_TOML} changed while it was checked")));
    }
    let mut bytes = Vec::new();
    file.take(MAX_BOOTSTRAP_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| invalid(format!("{NODE_TOML} cannot be read: {e}")))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_BOOTSTRAP_BYTES) {
        return Err(invalid(format!(
            "{NODE_TOML} is larger than {MAX_BOOTSTRAP_BYTES} bytes"
        )));
    }
    let text =
        String::from_utf8(bytes).map_err(|_| invalid(format!("{NODE_TOML} is not UTF-8")))?;
    NodeBootstrap::parse(&text).map_err(|e| {
        let code = e.code().and_then(|c| c.name());
        invalid(match code {
            Some(name) => format!("{e} ({name})"),
            None => e.to_string(),
        })
    })?;
    Ok(())
}

/// After `prepare` created the accounts: the agent can read `node.toml`, through group `nvstx-agent` with `g+r` or
/// through `o+r`. Exactly 0640 is not required (nv-stx's Q7 ruling: `node.toml` holds no secret).
///
/// OWED (plan §3.1 step 7, nv-stx's Q7 ruling): a POSIX ACL on `node.toml` itself is not checked. A std-only mode
/// check cannot see an access ACL that grants a named uid write (the group bits then show only the mask), and
/// `nv-stxctl` has no `rustix` edge to read `system.posix_acl_access`; adding it is a second SEAM-01 §3.14 row, not
/// taken here. `prepare`'s walk refuses an ACL on `/etc/nv-stx` and its ancestors.
fn agent_can_read(cx: &Cx<'_>) -> Result<(), Fail> {
    let path = cx.root.path(NODE_TOML);
    let facts = fs::symlink_metadata(&path)
        .map(|m| Facts::of(&m))
        .map_err(|e| {
            cx.fail(
                ErrorKind::ValidationFailed,
                format!("{NODE_TOML} cannot be read: {e}"),
            )
        })?;
    if facts.is_symlink || !facts.is_file {
        return Err(cx.fail(
            ErrorKind::ValidationFailed,
            format!("{NODE_TOML} is no longer a regular file"),
        ));
    }
    if facts.mode & 0o004 != 0 {
        return Ok(());
    }
    let agent_gid = group_gid(&cx.root.path("/etc/group"), AGENT_GROUP);
    if facts.mode & 0o040 != 0 && agent_gid == Some(facts.gid) {
        return Ok(());
    }
    Err(cx.fail(
        ErrorKind::ValidationFailed,
        format!(
            "the agent cannot read {NODE_TOML} (mode {:04o}); SEAM-19 §3.9 expects root:nvstx-agent 0640",
            facts.mode
        ),
    ))
}

/// The gid of `name` in a `group(5)` file, or `None`.
fn group_gid(path: &Path, name: &str) -> Option<u32> {
    let text = fs::read_to_string(path).ok()?;
    text.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some(name))
            .then(|| fields.nth(1).and_then(|g| g.parse().ok()))
            .flatten()
    })
}

/// Runs `nv-stx-helper prepare` directly (nv-stx's Q1 ruling) and relays its bounded stderr, so a refusal line is
/// on the operator's terminal and not only in a journal this run never wrote to.
fn run_prepare(cx: &mut Cx<'_>) -> Result<(), Fail> {
    let out = cx.systemd.prepare();
    if out.status != Status::SpawnFailed {
        cx.mutated = true;
    }
    if !out.stderr.is_empty() {
        let _ = cx.err.write_all(&out.stderr);
        if !out.stderr.ends_with(b"\n") {
            let _ = writeln!(cx.err);
        }
    }
    if out.truncated {
        cx.warn(&format!(
            "(nv-stx-helper prepare's output was cut at {STDERR_CAP} bytes)"
        ));
    }
    match out.status {
        Status::Exited(0) => Ok(()),
        Status::Exited(78) => Err(cx.fail(
            ErrorKind::Internal,
            "nv-stx-helper prepare refused (exit 78): the card's state needs an operator (see the lines above); \
             the units are still dormant, accounts and directories it created are kept",
        )),
        Status::Exited(c) => Err(cx.fail(
            ErrorKind::Internal,
            format!(
                "nv-stx-helper prepare failed (exit {c}); the units are still dormant, accounts and directories \
                 it created are kept"
            ),
        )),
        Status::Signalled => Err(cx.fail(
            ErrorKind::Internal,
            "nv-stx-helper prepare was killed by a signal; the units are still dormant",
        )),
        Status::TimedOut => {
            cx.uncertain = true;
            Err(cx.fail(
                ErrorKind::Internal,
                "nv-stx-helper prepare did not finish within 30 s and was killed; the units are still dormant, \
                 what it changed is unknown",
            ))
        }
        Status::SpawnFailed => Err(cx.fail(
            ErrorKind::Internal,
            format!("{HELPER_BIN} could not be started; nothing was changed"),
        )),
    }
}

/// `core enable` (SEAM-19 §3.16 Enable row).
fn enable(cx: &mut Cx<'_>) -> Result<(), Fail> {
    package_present(cx, false)?;
    check_node_toml(cx)?;
    let before = cx.state()?;
    if before.all_enabled() && before.all_active() {
        cx.note("core already enabled");
        return Ok(());
    }
    let agent = before.active.first().cloned().unwrap_or_default();
    match agent_phase(&agent) {
        AgentPhase::Stopping => Err(Fail::new(
            ErrorKind::StateConflict,
            Effect::None,
            format!(
                "{AGENT_UNIT} is deactivating; run core enable again once its stop has completed; nothing was \
                 changed"
            ),
        )),
        AgentPhase::Unknown(s) => Err(Fail::new(
            ErrorKind::StateConflict,
            Effect::None,
            format!(
                "{AGENT_UNIT} is in state {s:?}, which core enable does not act on; nothing was changed"
            ),
        )),
        // nv-stx's Q1 and A1 rulings: an agent that is up, or on its way up, runs prepare as its own ExecStartPre,
        // and a second prepare here could run tmpfiles after the first had let the agent start. Only the enablement
        // is repaired, and a run that found the agent up never stops it.
        AgentPhase::Up => {
            cx.note(&format!(
                "{AGENT_UNIT} is {agent}; repairing unit enablement without running prepare"
            ));
            agent_can_read(cx)?;
            repair_and_settle(cx)?;
            cx.note("core enabled");
            Ok(())
        }
        AgentPhase::Down => {
            run_prepare(cx)?;
            agent_can_read(cx)?;
            match start_and_verify(cx) {
                Ok(()) => {
                    cx.note("core enabled");
                    Ok(())
                }
                Err(f) => Err(rollback(cx, f)),
            }
        }
    }
}

/// The repair path: `daemon-reload`, `enable` the three units, wait for the agent to settle, then start any path unit
/// that is not active and verify. An agent that settles anywhere but `active` is reported with its state (effect
/// `partial`, 15), never followed by a `prepare` of this run's own.
fn repair_and_settle(cx: &mut Cx<'_>) -> Result<(), Fail> {
    cx.mutate(&["daemon-reload"])?;
    cx.mutate(&["enable", AGENT_UNIT, HELPER_PATH_UNIT, UPDATER_PATH_UNIT])?;
    let settled = settle(cx)?;
    if !settled.agent_active() {
        return Err(cx.fail(
            ErrorKind::Internal,
            format!(
                "{AGENT_UNIT} settled at {:?}, not active ({}); its own ExecStartPre ran prepare: read `journalctl \
                 -u {AGENT_UNIT}`, then run core enable again",
                settled.active.first().map_or("", String::as_str),
                settled.describe()
            ),
        ));
    }
    start_paths_and_verify(cx, settled)
}

/// Reads the state until the agent leaves [`AGENT_TRANSIENT_STATES`], at most [`SETTLE_STEPS`] steps of
/// [`SETTLE_STEP`]. A unit still in transit after that is an unknown outcome (12), with the commands to reconcile.
fn settle(cx: &mut Cx<'_>) -> Result<CoreState, Fail> {
    for step in 0..=SETTLE_STEPS {
        let s = cx.state()?;
        let agent = s.active.first().map_or("", String::as_str);
        if !AGENT_TRANSIENT_STATES.contains(&agent) {
            return Ok(s);
        }
        if step < SETTLE_STEPS {
            cx.systemd.pause(SETTLE_STEP);
        }
    }
    cx.uncertain = true;
    Err(cx.fail(
        ErrorKind::Internal,
        format!(
            "{AGENT_UNIT} did not settle within {} s; reconcile by hand: systemctl is-active {AGENT_UNIT}; \
             journalctl -u {AGENT_UNIT}",
            SETTLE_STEP.as_secs() * u64::from(SETTLE_STEPS)
        ),
    ))
}

/// `daemon-reload`, `enable` the three units, `reset-failed` the agent (a unit that hit `StartLimitBurst` refuses
/// `start` until then), `start` the agent, then verify every unit enabled and active, starting a path unit the
/// agent's start did not pull in.
fn start_and_verify(cx: &mut Cx<'_>) -> Result<(), Fail> {
    // The core .deb has no maintainer scripts, so nothing reloaded the manager after install (SEAM-19 §3.16).
    cx.mutate(&["daemon-reload"])?;
    cx.mutate(&["enable", AGENT_UNIT, HELPER_PATH_UNIT, UPDATER_PATH_UNIT])?;
    cx.mutate(&["reset-failed", AGENT_UNIT])?;
    cx.mutate(&["start", AGENT_UNIT])?;
    let after = cx.state()?;
    start_paths_and_verify(cx, after)
}

/// With the agent up: every unit must be enabled; start a path unit the agent's start did not pull in, then verify
/// every unit enabled and active.
fn start_paths_and_verify(cx: &mut Cx<'_>, mut after: CoreState) -> Result<(), Fail> {
    if !after.all_enabled() || !after.agent_active() {
        return Err(cx.fail(
            ErrorKind::Internal,
            format!("the core did not come up: {}", after.describe()),
        ));
    }
    let idle_paths: Vec<&str> = CORE_UNITS
        .iter()
        .zip(&after.active)
        .skip(1)
        .filter(|(_, a)| *a != "active")
        .map(|(u, _)| *u)
        .collect();
    if !idle_paths.is_empty() {
        let mut args = vec!["start"];
        args.extend(&idle_paths);
        cx.mutate(&args)?;
        after = cx.state()?;
    }
    if after.all_enabled() && after.all_active() {
        Ok(())
    } else {
        Err(cx.fail(
            ErrorKind::Internal,
            format!("the core did not come up: {}", after.describe()),
        ))
    }
}

/// Rolls a failed enable back to dormant: `disable --now` the three units and verify. A verified dormant core is
/// `partial` (accounts and directories kept); a rollback that fails, times out or cannot be verified is `unknown`,
/// with the commands to reconcile by hand.
fn rollback(cx: &mut Cx<'_>, cause: Fail) -> Fail {
    cx.warn(&format!(
        "core enable: {}; rolling back to dormant",
        cause.msg
    ));
    let mut args = vec!["disable", "--now"];
    args.extend(ROLLBACK_UNITS);
    let undone = cx.mutate(&args);
    let verified = match &undone {
        Ok(()) => cx.state().map(|s| (s.dormant(), s.describe())),
        Err(f) => Err(f.clone()),
    };
    match verified {
        Ok((true, _)) if !cx.uncertain => cx.fail(
            ErrorKind::Internal,
            "rolled back: the core is dormant again; accounts and directories created by prepare are kept",
        ),
        other => {
            cx.uncertain = true;
            let observed = match other {
                Ok((_, observed)) => observed,
                Err(f) => f.msg,
            };
            cx.fail(
                ErrorKind::Internal,
                format!(
                    "the rollback could not be verified ({observed}); reconcile by hand: systemctl disable --now \
                     {}; systemctl is-enabled {units}; systemctl is-active {units}",
                    ROLLBACK_UNITS.join(" "),
                    units = CORE_UNITS.join(" ")
                ),
            )
        }
    }
}

/// Reads and checks the shipped supervision profile (SEAM-19 §3.22), whose `role_units` the busy check uses.
fn load_profile(cx: &Cx<'_>) -> Result<SupervisionProfile, Fail> {
    let internal = |msg: String| Fail::new(ErrorKind::Internal, Effect::None, msg);
    let file = File::open(cx.root.path(PROFILE_PATH))
        .map_err(|e| internal(format!("cannot open {PROFILE_PATH}: {e}")))?;
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| internal(format!("cannot read {PROFILE_PATH}: {e}")))?;
    let profile =
        SupervisionProfile::parse(&bytes).map_err(|e| internal(format!("{PROFILE_PATH}: {e}")))?;
    if profile.core.unit != AGENT_UNIT {
        return Err(internal(format!(
            "{PROFILE_PATH} names the core unit {:?}, not {AGENT_UNIT}",
            profile.core.unit
        )));
    }
    Ok(profile)
}

/// Why `core disable` must not proceed, or why that could not be decided.
enum Busy {
    /// Something is live; the message names it.
    Live(String),
    /// The check itself failed.
    Unknown(Fail),
}

/// The busy check (SEAM-19 §3.16 Disable row): a `role_units` unit, the helper or updater oneshot, or any process
/// in `nvstx.slice` outside `nvstx-core.slice`.
fn busy(cx: &mut Cx<'_>, profile: &SupervisionProfile) -> Result<(), Busy> {
    // SEAM-19 INV-DEP-37: the role unit names come from the shipped supervision profile, never guessed.
    let globs = profile.role_unit_globs();
    let mut args = vec!["list-units", "--all", "--plain", "--no-legend", "--full"];
    args.extend(globs.iter().map(String::as_str));
    args.extend([HELPER_SERVICE, UPDATER_SERVICE]);
    let listing = cx.read(&args).map_err(Busy::Unknown)?;
    let mut live = Vec::new();
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        let mut cols = line
            .split_whitespace()
            .skip_while(|c| *c == "●" || *c == "*");
        let (Some(unit), Some(_load), Some(active)) = (cols.next(), cols.next(), cols.next())
        else {
            return Err(Busy::Unknown(cx.unreadable(format!(
                "systemctl list-units printed a line that is not a unit: {line:?}"
            ))));
        };
        if LIVE_STATES.contains(&active) {
            live.push(format!("{unit} is {active}"));
        }
    }
    if !live.is_empty() {
        return Err(Busy::Live(live.join(", ")));
    }
    // The independent check: a process in the slice tree, whatever its unit is called (workers included).
    match cx.proc_.live_slice_process() {
        Ok(None) => Ok(()),
        Ok(Some(cgroup)) => Err(Busy::Live(format!("a process runs in {cgroup}"))),
        Err(e) => Err(Busy::Unknown(cx.unreadable(format!(
            "the cgroup tree of nvstx.slice could not be read: {e}"
        )))),
    }
}

/// `core disable` (SEAM-19 §3.16 Disable row). Never touches `/var/lib/nv-stx`, `/etc/nv-stx`, the accounts or the
/// release trees.
fn disable(cx: &mut Cx<'_>) -> Result<(), Fail> {
    package_present(cx, true)?;
    let profile = load_profile(cx)?;
    let before = cx.state()?;
    if before.dormant() {
        cx.note("core already dormant");
        return Ok(());
    }
    match busy(cx, &profile) {
        Ok(()) => {}
        Err(Busy::Live(what)) => {
            return Err(Fail::new(
                ErrorKind::StateConflict,
                Effect::None,
                format!("{what}; drain first (nv-stxctl node service drain); nothing was changed"),
            ));
        }
        Err(Busy::Unknown(f)) => return Err(f),
    }
    // Close the launch path first: the agent starts units only through the helper (SEAM-19 §3.6).
    let paths_were_active: Vec<&str> = CORE_UNITS
        .iter()
        .zip(&before.active)
        .skip(1)
        .filter(|(_, a)| *a == "active")
        .map(|(u, _)| *u)
        .collect();
    cx.mutate(&["stop", HELPER_PATH_UNIT, UPDATER_PATH_UNIT])?;
    let second = busy(cx, &profile);
    if let Err(reason) = second {
        return Err(restore_paths(cx, &paths_were_active, reason));
    }
    cx.mutate(&["stop", AGENT_UNIT])?;
    cx.mutate(&["disable", AGENT_UNIT, HELPER_PATH_UNIT, UPDATER_PATH_UNIT])?;
    let after = cx.state()?;
    if after.dormant() {
        cx.note("core disabled; state kept");
        Ok(())
    } else {
        Err(cx.fail(
            ErrorKind::Internal,
            format!("the core is not dormant: {}", after.describe()),
        ))
    }
}

/// Something became busy (or the check failed) after the path units stopped: start the ones that were active
/// again. Restored, the refusal has effect `none`; otherwise the path units stay stopped (`partial`).
fn restore_paths(cx: &mut Cx<'_>, paths: &[&str], reason: Busy) -> Fail {
    let restored = if paths.is_empty() {
        Ok(())
    } else {
        let mut args = vec!["start"];
        args.extend(paths);
        cx.mutate(&args)
    };
    let (kind, msg) = match reason {
        Busy::Live(what) => (
            ErrorKind::StateConflict,
            format!("{what} (it became busy while the path units were stopped); drain first"),
        ),
        Busy::Unknown(f) => (f.kind, f.msg),
    };
    match restored {
        Ok(()) if !cx.uncertain => Fail::new(
            kind,
            Effect::None,
            format!("{msg}; the path units were restarted, nothing else was changed"),
        ),
        Ok(()) => cx.fail(kind, msg),
        Err(f) => cx.fail(
            kind,
            format!(
                "{msg}; restarting the path units failed ({}), so they are stopped",
                f.msg
            ),
        ),
    }
}

/// A one-line description of how a child ended, with the start of its stderr.
fn describe(out: &Output) -> String {
    let status = match out.status {
        Status::Exited(c) => format!("exit {c}"),
        Status::Signalled => "killed by a signal".to_owned(),
        Status::TimedOut => "timed out".to_owned(),
        Status::SpawnFailed => "could not be started".to_owned(),
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    let first = stderr.lines().next().unwrap_or("").trim();
    if first.is_empty() {
        status
    } else {
        format!("{status}: {first}")
    }
}

#[cfg(test)]
mod tests;
