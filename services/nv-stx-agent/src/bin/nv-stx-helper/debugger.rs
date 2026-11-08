//! `drain-queue`'s development-only debugger verbs (SEAM-19 §3.6, INV-DEP-50; WP-D1-05 task 5, slice S1):
//! `InstallDebugTool`, `LaunchDebugger` and `StopDebugger`.
//!
//! **Why this exists.** This is nv-stx's own first-party plugin developer kit (PDK) feature: a plugin developer
//! source-debugs their own plugin or provider worker on their own development card. The product forbids SSH, debug
//! relays and every extra listener or socket on the card (SEAM-12 INV-NET-20, SEAM-19 INV-DEP-29; no gdb is installed
//! on the card), so the only path is the authenticated core channel plus this privileged helper verb. It is a DEV-1
//! exit (EX-D1-07; EX-D2-08 needs stepping). Every control below must hold; each refusal names the first one that
//! does not, and nothing is spawned before all of them have passed.
//!
//! The queue, the request parse, the done ring, the result file and the refusal mapping are `unit_control.rs`'s,
//! shared with `UnitControl`; a re-delivered request returns its recorded result and runs nothing.
//!
//! - **InstallDebugTool** (nv-stx-59's ruling (b)): development mode under the persisted epoch; the staged tree is the
//!   artifact's own (`packages/staged/<artifact digest text>/`, the agent's `verify_and_stage` layout); the verified
//!   manifest's bytes hash to the artifact digest, its `artifact_kind` is `debug-tool` and `development_only` is true;
//!   every listed file is re-hashed against the manifest before anything is written, and again as it is copied. The
//!   manifest is the one the agent stages beside the tree, `packages/staged/<artifact digest text>.manifest.json`
//!   (nv-stx-59's ruling Q1); its bytes must hash to the artifact digest before any field is read, and a missing one
//!   refuses. The tree goes to `dev-tools/<64 hex>/` (ruling Q2: root, dirs 0755, binaries 0755, other files 0444;
//!   `dev/` stays 0750) through a temporary directory and one rename, with a root 0444 install record
//!   ([`RECORD_NAME`]) naming the artifact, its kind, `development_only` and each file's path and SHA-256.
//! - **LaunchDebugger**: the eight checks of [`launch`], then the transient unit `nvstx-debug-<io>.service` in
//!   `nvstx-dev.slice` running `<tools>/bin/gdbserver --once - --attach <pid>` as the target's uid and gid with
//!   `CAP_SYS_PTRACE` only, then the target's `TracerPid` must become the unit's `MainPID` within the attach deadline
//!   (else the unit is stopped and the launch refused), then the own table records it.
//! - **StopDebugger** (nv-stx3's amendment of its condition 3, nv-stx-59's ruling Q3): allowed in `Development` and in
//!   `Disabling` (stopping only takes privilege away, and §3.21's disable must stop every debugger), under the
//!   persisted epoch; refused in every other mode, and in `Production` the refusal is also a `warn!` finding (the
//!   disable path missed a debugger; `RuntimeMaxSec` still bounds it). Every PID must be a debugger in the own table
//!   whose live start time is the recorded one (a recycled PID refuses the whole request with nothing signalled); each
//!   unit is stopped by its unit name, so systemd signals only the unit's own processes and no bare PID is signalled.
//!
//! The own table ([`OWN_TABLE`], beside the done ring, root 0600, at most [`MAX_DEBUGGERS`] entries) is written
//! atomically. The host-journal facts come through a port: its production implementation reads the mode, the epoch and
//! the `0x0051` grants read-only from the host journal (`journal_read`; the agent's root-only `development grant
//! create` writes them), each grant judged on the current boot and CLOCK_BOOTTIME; the verified manifest of a staged
//! artifact comes through a port whose production implementation reads the staged `.manifest.json` (it fails closed
//! until the agent writes that file, nv-stx-59's follow-up).

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use nv_stx_config::devmode::NodeMode;
use nv_stx_config::helper::{DebugIoId, HelperAction, HelperRequest, StagedDirId};
use nv_stx_package::assemble::DEBUG_TOOL_NAME;
use nv_stx_package::json::{jcs, parse_strict};
use nv_stx_package::sha256;
use nv_stx_package::verify::MAX_MANIFEST_BYTES;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::DebugGrantId;
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, fchmod, fstat, mkdirat, openat, openat2,
    renameat, unlinkat,
};
use rustix::io::Errno;
use serde_json::Value;

use crate::accounts::AgentIds;
use crate::fsview::{self, Kind, Meta};
use crate::journal_read;
use crate::prepare::{ChildStatus, run_bounded};
use crate::queue::{self, HELPER_REL, Refusal, errno};
use crate::unit_control::{Host, SYSTEMCTL};

/// systemd-run, by absolute path.
pub(crate) const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";

/// The slice every debugger unit runs in (SEAM-19 §3.2 slice tree).
pub(crate) const DEV_SLICE: &str = "nvstx-dev.slice";

/// The installed debug tools, relative to `/` (nv-stx-59's ruling Q2: beside `dev/`, never inside it, because `dev/`
/// stays 0750 and a debugger runs as its target's uid, which must reach the tool).
const TOOLS_REL: &str = "var/lib/nv-stx/dev-tools";

/// The directory that holds `dev-tools/`, relative to `/`.
const STATE_REL: &str = "var/lib/nv-stx";

/// The name of [`TOOLS_REL`] inside [`STATE_REL`].
const TOOLS_NAME: &str = "dev-tools";

/// The suffix of the verified manifest the agent stages beside a staged tree (nv-stx-59's ruling Q1):
/// `packages/staged/<artifact digest text>.manifest.json`.
const MANIFEST_SUFFIX: &str = ".manifest.json";

/// The agent's verified, inert staged trees, relative to `/`.
const STAGED_REL: &str = "var/lib/nv-stx/packages/staged";

/// The installed releases, relative to `/`.
const RELEASES_REL: &str = "var/lib/nv-stx/releases";

/// The agent-owned FIFO pairs, relative to `/`: `<io>/{in,out}`.
const FIFO_REL: &str = "run/nv-stx/agent/dev/debug";

/// The directory of the entrypoint inside a `debug-tool` tree (`nv_stx_package::assemble`'s `bin/gdbserver`).
const TOOL_BIN_DIR: &str = "bin";

/// The install record's name inside `dev-tools/<hex>/`.
pub(crate) const RECORD_NAME: &str = ".nvstx-install.json";

/// The install record's schema string.
pub(crate) const RECORD_SCHEMA: &str = "nv-stx.debug-tool-install.v1";

/// The own table's name in the helper's directory.
pub(crate) const OWN_TABLE: &str = "debuggers";

/// The most debuggers running at once on a card (nv-stx3's ruling (d): at most 4 attach streams per card).
pub(crate) const MAX_DEBUGGERS: usize = 4;

/// The `Attach` capability code of a `0x0051` grant (nv-stx3's ruling (a), field 5).
pub(crate) const CAP_ATTACH: u8 = 1;

/// The refusal detail for `kernel.yama.ptrace_scope = 3` (refused class, never transient).
pub(crate) const PTRACE_SCOPE_3: &str =
    "ptrace_scope 3: the kernel forbids attaching; the debugger is unsupported on this card";

/// How long the target's `TracerPid` may take to become the unit's `MainPID`.
pub(crate) const ATTACH_DEADLINE: Duration = Duration::from_secs(5);

/// The `TracerPid` poll interval.
const ATTACH_POLL: Duration = Duration::from_millis(50);

/// The bound of every systemd-run and systemctl call.
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest file of a `debug-tool` tree.
const MAX_TOOL_FILE_BYTES: u64 = 128 << 20;

/// The most files a `debug-tool` tree may list.
const MAX_TOOL_FILES: usize = 64;

/// The deepest path of a `debug-tool` tree.
const MAX_TOOL_DEPTH: usize = 8;

/// The largest install record or manifest the helper reads.
const MAX_RECORD_BYTES: u64 = 1 << 20;

/// The largest own table.
const MAX_TABLE_BYTES: u64 = 4096;

/// The most of a `/proc` text file read.
const MAX_PROC_BYTES: u64 = 64 << 10;

// ---------------------------------------------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------------------------------------------

/// One `0x0051 DevelopmentGrant`, folded (last record per `grant_id` wins), as the helper needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    pub(crate) grant_id: DebugGrantId,
    /// The development epoch it was issued under.
    pub(crate) epoch: DevelopmentEpoch,
    /// Not revoked and not expired, as the reader decides.
    pub(crate) active: bool,
    /// The capability codes (1 `Attach`, ...).
    pub(crate) capabilities: Vec<u8>,
    /// The target's build.
    pub(crate) build_digest: ArtifactDigest,
    /// The target's PID.
    pub(crate) pid: u32,
    /// The target's `/proc/<pid>/stat` field 22.
    pub(crate) start_time_ticks: u64,
    /// The grant's remaining lifetime.
    pub(crate) remaining_ms: u64,
}

/// The host journal's development facts: the persisted node mode and epoch, and the `0x0051` grants.
pub(crate) trait DevState {
    fn mode(&mut self) -> Result<(NodeMode, DevelopmentEpoch), Refusal>;
    fn grants(&mut self) -> Result<Vec<Grant>, Refusal>;
}

/// The production development facts, from the host journal beneath the host's root. The mode and epoch are the
/// `0x8050` floor reading of [`journal_read`]; the grants are its `0x0051 DevelopmentGrant` records
/// ([`journal_read::grants_of`]), judged against the current boot_id and CLOCK_BOOTTIME, both read beneath the root.
pub(crate) struct JournalDevState<'a>(pub(crate) &'a Host);

impl DevState for JournalDevState<'_> {
    fn mode(&mut self) -> Result<(NodeMode, DevelopmentEpoch), Refusal> {
        journal_read::persisted_mode(self.0)
    }

    fn grants(&mut self) -> Result<Vec<Grant>, Refusal> {
        let frames = journal_read::committed_frames(self.0)?;
        let boot_id = journal_read::current_boot_id(self.0)?;
        // the clock is read after the frames, so a grant is never judged at an earlier instant than the read
        let now = journal_read::boottime_ms(self.0)?;
        journal_read::grants_of(&frames, &boot_id, now)
    }
}

/// What `/proc/<pid>` says about one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcFacts {
    /// `/proc/<pid>/stat` field 22.
    pub(crate) start_time_ticks: u64,
    /// `status` `Uid:` real, effective, saved, filesystem.
    pub(crate) uids: [u32; 4],
    /// `status` `Gid:` real, effective, saved, filesystem.
    pub(crate) gids: [u32; 4],
    /// The unified hierarchy's path (`cgroup` line `0::`), or the whole text when there is none.
    pub(crate) cgroup: String,
    /// `readlink /proc/<pid>/exe`.
    pub(crate) exe: String,
    /// `status` `TracerPid:`.
    pub(crate) tracer_pid: u32,
}

/// The process facts. Production reads `/proc` with bounded reads; tests fake it.
pub(crate) trait Procs {
    /// `None` when the process does not exist.
    fn facts(&mut self, pid: u32) -> Result<Option<ProcFacts>, Refusal>;
    /// `kernel.yama.ptrace_scope`; a missing file (no Yama) reads as 0.
    fn ptrace_scope(&mut self) -> Result<u8, Refusal>;
}

/// The real `/proc`.
pub(crate) struct ProcFs;

/// A transient debugger unit's name: only ever `nvstx-debug-<io>.service` from a validated [`DebugIoId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DebugUnit(String);

impl DebugUnit {
    pub(crate) fn of(io: &DebugIoId) -> Self {
        Self(format!("nvstx-debug-{}.service", io.as_str()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Starts, inspects and stops transient debugger units. Production runs systemd-run and systemctl; tests record.
pub(crate) trait Launcher {
    /// Runs systemd-run with `argv` (program first, built by [`LaunchPlan::argv`]).
    fn start(&mut self, argv: &[String]) -> Result<ChildStatus, Refusal>;
    /// The unit's `MainPID` (0 while it has none).
    fn main_pid(&mut self, unit: &DebugUnit) -> Result<u32, Refusal>;
    /// `systemctl stop <unit>`.
    fn stop(&mut self, unit: &DebugUnit) -> Result<ChildStatus, Refusal>;
}

/// The real systemd-run and systemctl: absolute paths, a cleared environment, stdin `/dev/null`, no shell, bounded.
pub(crate) struct SystemdLauncher;

/// The `manifest.json` bytes of a staged artifact, as found; [`read_manifest`] binds them to the digest.
pub(crate) trait Manifests {
    fn manifest(&mut self, root: &OwnedFd, artifact: &ArtifactDigest) -> Result<Vec<u8>, Refusal>;
}

/// The production manifest source (nv-stx-59's ruling Q1): at stage time the agent writes the verified
/// `manifest.json` bytes, exactly as they arrived, to `packages/staged/<artifact digest text>.manifest.json` beside
/// the tree. This reads that file beneath the root, never through a link, as a regular file of at most
/// [`MAX_MANIFEST_BYTES`]; a missing file refuses. Nothing is trusted from the file until [`read_manifest`] has
/// checked that its SHA-256 is the artifact digest. Until the agent's writer lands (nv-stx-59's follow-up) no such
/// file exists, so every install refuses on a card.
pub(crate) struct StagedManifests;

impl Manifests for StagedManifests {
    fn manifest(&mut self, root: &OwnedFd, artifact: &ArtifactDigest) -> Result<Vec<u8>, Refusal> {
        let rel = format!("{STAGED_REL}/{artifact}{MANIFEST_SUFFIX}");
        let what = "the staged manifest";
        let fd = fsview::open_file(root, &rel).map_err(|e| match e {
            Errno::NOENT => Refusal::refused(format!(
                "the verified manifest of {artifact} is not staged beside its tree"
            )),
            Errno::LOOP => Refusal::refused(format!("{what} is a symlink")),
            e => errno(what, e),
        })?;
        let m = fsview::meta(&fd).map_err(|e| errno(what, e))?;
        if m.kind != Kind::Regular {
            return Err(Refusal::refused(format!("{what} is not a regular file")));
        }
        if m.size > MAX_MANIFEST_BYTES {
            return Err(Refusal::refused(format!(
                "{what} is larger than a manifest can be"
            )));
        }
        let b = fsview::read_bounded(fd, MAX_MANIFEST_BYTES).map_err(|e| errno(what, e))?;
        if u64::try_from(b.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
            return Err(Refusal::refused(format!(
                "{what} is larger than a manifest can be"
            )));
        }
        Ok(b)
    }
}

/// Everything the debugger verbs act through.
pub(crate) struct Ports<'a> {
    pub(crate) dev: &'a mut dyn DevState,
    pub(crate) procs: &'a mut dyn Procs,
    pub(crate) launcher: &'a mut dyn Launcher,
    pub(crate) manifests: &'a mut dyn Manifests,
    pub(crate) poll: Duration,
    pub(crate) attach_deadline: Duration,
}

/// The production ports.
pub(crate) struct SystemPorts<'a> {
    dev: JournalDevState<'a>,
    procs: ProcFs,
    launcher: SystemdLauncher,
    manifests: StagedManifests,
}

impl<'a> SystemPorts<'a> {
    pub(crate) const fn new(h: &'a Host) -> Self {
        Self {
            dev: JournalDevState(h),
            procs: ProcFs,
            launcher: SystemdLauncher,
            manifests: StagedManifests,
        }
    }

    pub(crate) fn ports(&mut self) -> Ports<'_> {
        Ports {
            dev: &mut self.dev,
            procs: &mut self.procs,
            launcher: &mut self.launcher,
            manifests: &mut self.manifests,
            poll: ATTACH_POLL,
            attach_deadline: ATTACH_DEADLINE,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// /proc
// ---------------------------------------------------------------------------------------------------------------

fn io_errno(e: &std::io::Error) -> Errno {
    e.raw_os_error().map_or(Errno::IO, Errno::from_raw_os_error)
}

/// Reads at most [`MAX_PROC_BYTES`] of a `/proc` file; `None` when the process (or file) is gone.
fn read_proc(path: &str) -> Result<Option<Vec<u8>>, Refusal> {
    use std::io::Read;
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if matches!(io_errno(&e), Errno::NOENT | Errno::SRCH) => return Ok(None),
        Err(e) => return Err(errno(path, io_errno(&e))),
    };
    let mut b = Vec::new();
    match f.take(MAX_PROC_BYTES).read_to_end(&mut b) {
        Ok(_) => Ok(Some(b)),
        Err(e) if matches!(io_errno(&e), Errno::NOENT | Errno::SRCH) => Ok(None),
        Err(e) => Err(errno(path, io_errno(&e))),
    }
}

/// `/proc/<pid>/stat` field 22 (`starttime`), parsed after the last `)` so a `comm` holding spaces or `)` cannot
/// shift the fields.
/// The one parser, shared with the agent's grant writer (`nv_stx_config::dev_grant_record`), so the start time a grant
/// records and the one this compares are read alike.
pub(crate) fn parse_stat_start(text: &str) -> Option<u64> {
    nv_stx_config::dev_grant_record::stat_start_time_ticks(text)
}

/// `/proc/<pid>/status` `Uid:`, `Gid:` and `TracerPid:`.
pub(crate) fn parse_status(text: &str) -> Option<([u32; 4], [u32; 4], u32)> {
    let four = |v: &str| -> Option<[u32; 4]> {
        let n: Vec<u32> = v
            .split_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        <[u32; 4]>::try_from(n).ok()
    };
    let (mut uids, mut gids, mut tracer) = (None, None, None);
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k {
            "Uid" => uids = Some(four(v)?),
            "Gid" => gids = Some(four(v)?),
            "TracerPid" => tracer = Some(v.trim().parse().ok()?),
            _ => {}
        }
    }
    Some((uids?, gids?, tracer?))
}

/// The unified hierarchy's path from a `/proc/<pid>/cgroup` text: the one `0::` line. `None` when there is none or
/// more than one.
pub(crate) fn unified_cgroup(text: &str) -> Option<&str> {
    let mut found = None;
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("0::") {
            if found.is_some() {
                return None;
            }
            found = Some(p);
        }
    }
    found
}

impl Procs for ProcFs {
    fn facts(&mut self, pid: u32) -> Result<Option<ProcFacts>, Refusal> {
        let stat_path = format!("/proc/{pid}/stat");
        let start = |b: Option<Vec<u8>>| -> Result<Option<u64>, Refusal> {
            b.map(|b| {
                std::str::from_utf8(&b)
                    .ok()
                    .and_then(parse_stat_start)
                    .ok_or_else(|| Refusal::transient(format!("{stat_path}: unreadable")))
            })
            .transpose()
        };
        let Some(before) = start(read_proc(&stat_path)?)? else {
            return Ok(None);
        };
        let Some(status) = read_proc(&format!("/proc/{pid}/status"))? else {
            return Ok(None);
        };
        let (uids, gids, tracer_pid) = std::str::from_utf8(&status)
            .ok()
            .and_then(parse_status)
            .ok_or_else(|| Refusal::transient(format!("/proc/{pid}/status: unreadable")))?;
        let Some(cg) = read_proc(&format!("/proc/{pid}/cgroup"))? else {
            return Ok(None);
        };
        let cg = String::from_utf8_lossy(&cg);
        let cgroup = unified_cgroup(&cg).unwrap_or(&*cg).trim_end().to_owned();
        let exe = match std::fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(p) => p.to_str().map(str::to_owned).unwrap_or_default(),
            Err(e) if matches!(io_errno(&e), Errno::NOENT | Errno::SRCH) => return Ok(None),
            // a kernel thread or a process we may not inspect has no usable exe
            Err(_) => String::new(),
        };
        // the PID may have been recycled while it was read: the start time must not have moved
        match start(read_proc(&stat_path)?)? {
            Some(after) if after == before => Ok(Some(ProcFacts {
                start_time_ticks: before,
                uids,
                gids,
                cgroup,
                exe,
                tracer_pid,
            })),
            Some(_) => Err(Refusal::refused(format!(
                "pid {pid} changed while it was read"
            ))),
            None => Ok(None),
        }
    }

    fn ptrace_scope(&mut self) -> Result<u8, Refusal> {
        let p = "/proc/sys/kernel/yama/ptrace_scope";
        match read_proc(p)? {
            None => Ok(0),
            Some(b) => std::str::from_utf8(&b)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .ok_or_else(|| Refusal::refused(format!("{p} is not a number"))),
        }
    }
}

impl Launcher for SystemdLauncher {
    fn start(&mut self, argv: &[String]) -> Result<ChildStatus, Refusal> {
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        if a.first() != Some(&SYSTEMD_RUN) {
            return Err(Refusal::refused("the launch argv is not systemd-run"));
        }
        // INV-DEP-34 helper: a fixed argv by absolute path, env_clear, stdin /dev/null, no shell
        run_bounded(&a, LAUNCH_TIMEOUT)
            .map(|o| o.status)
            .map_err(|e| Refusal::transient(format!("systemd-run: {e:?}")))
    }

    fn main_pid(&mut self, unit: &DebugUnit) -> Result<u32, Refusal> {
        let o = run_bounded(
            &[SYSTEMCTL, "show", "-p", "MainPID", "--value", unit.as_str()],
            LAUNCH_TIMEOUT,
        )
        .map_err(|e| Refusal::transient(format!("systemctl show: {e:?}")))?;
        if o.status != ChildStatus::Exited(0) {
            return Err(Refusal::transient(format!(
                "systemctl show ended {:?}",
                o.status
            )));
        }
        std::str::from_utf8(&o.stdout)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| Refusal::transient("systemctl show: MainPID is not a number"))
    }

    fn stop(&mut self, unit: &DebugUnit) -> Result<ChildStatus, Refusal> {
        run_bounded(&[SYSTEMCTL, "stop", unit.as_str()], LAUNCH_TIMEOUT)
            .map(|o| o.status)
            .map_err(|e| Refusal::transient(format!("systemctl stop: {e:?}")))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Shared checks
// ---------------------------------------------------------------------------------------------------------------

/// The 64 lowercase hex digits of a digest (the directory-name form, one digest one directory).
fn hex(d: &ArtifactDigest) -> String {
    nv_stx_package::digest::hex(&d.0)
}

/// `rel` below the host's root as an absolute path: `/var/...` on a card.
fn abs(h: &Host, rel: &str) -> Result<String, Refusal> {
    h.root_path
        .join(rel)
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| Refusal::refused("the root path is not UTF-8"))
}

/// Condition 1 of every debugger verb: mode `Development`, and `expected_development_epoch` is the persisted epoch.
fn development(dev: &mut dyn DevState, req: &HelperRequest) -> Result<DevelopmentEpoch, Refusal> {
    let (mode, epoch) = dev.mode()?;
    // INV-DEP-50 helper: development mode only, under the current epoch
    if mode != NodeMode::Development {
        return Err(Refusal::refused(format!(
            "node mode is {}, not development",
            mode.as_str()
        )));
    }
    if epoch != req.expected_development_epoch {
        return Err(Refusal::refused(format!(
            "expected_development_epoch {} is not the persisted epoch {}",
            req.expected_development_epoch.get(),
            epoch.get()
        )));
    }
    Ok(epoch)
}

/// `StopDebugger`'s mode condition (nv-stx3's amendment of its condition 3; nv-stx-59's ruling Q3): `Development` or
/// `Disabling`, under the persisted epoch. Stopping only takes privilege away, and §3.21's disable has to stop every
/// debugger. In `Production` it is refused, and the refusal is a finding: a debugger the disable path should have
/// stopped is still asked for (its unit's `RuntimeMaxSec` still ends it).
fn stoppable(dev: &mut dyn DevState, req: &HelperRequest, pids: &[u32]) -> Result<(), Refusal> {
    let (mode, epoch) = dev.mode()?;
    match mode {
        NodeMode::Development | NodeMode::Disabling => {}
        NodeMode::Production => {
            tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core",
                f.request_id = %req.request_id, f.pids = ?pids,
                "stop-debugger refused in production: the disable path left a debugger asked for (RuntimeMaxSec bounds it)");
            return Err(Refusal::refused(
                "node mode is production, not development or disabling",
            ));
        }
        other => {
            return Err(Refusal::refused(format!(
                "node mode is {}, not development or disabling",
                other.as_str()
            )));
        }
    }
    if epoch != req.expected_development_epoch {
        return Err(Refusal::refused(format!(
            "expected_development_epoch {} is not the persisted epoch {}",
            req.expected_development_epoch.get(),
            epoch.get()
        )));
    }
    Ok(())
}

/// A root-owned file or directory that neither group nor others can write.
pub(crate) fn root_only(m: &Meta, root_uid: u32, what: &str) -> Result<(), Refusal> {
    if m.uid != root_uid {
        return Err(Refusal::refused(format!(
            "{what} is owned by uid {}, not root",
            m.uid
        )));
    }
    if m.group_writable() || m.other_writable() {
        return Err(Refusal::refused(format!(
            "{what} is group- or other-writable (mode {:o})",
            m.perm
        )));
    }
    Ok(())
}

/// A plain relative path of a tree: no empty, `.` or `..` component, no leading `/`, bounded depth.
fn plain_relative(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains('\0')
        && p.split('/').count() <= MAX_TOOL_DEPTH
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn lower_hex64(s: &str) -> bool {
    nv_stx_package::digest::parse_hex64(s).is_some()
}

// ---------------------------------------------------------------------------------------------------------------
// InstallDebugTool
// ---------------------------------------------------------------------------------------------------------------

/// One file of a `debug-tool` tree, as the verified manifest lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ToolFile {
    path: String,
    size: u64,
    sha256: String,
    executable: bool,
}

/// The manifest facts the install needs, from bytes bound to `artifact` (SHA-256 of the JCS bytes).
fn read_manifest(bytes: &[u8], artifact: &ArtifactDigest) -> Result<Vec<ToolFile>, Refusal> {
    if sha256(bytes) != artifact.0 {
        return Err(Refusal::refused(
            "the manifest is not the artifact's (its SHA-256 differs from the artifact digest)",
        ));
    }
    let v = parse_strict(bytes, false)
        .map_err(|_| Refusal::refused("the manifest is not strict JSON"))?;
    if jcs(&v).ok().as_deref() != Some(bytes) {
        return Err(Refusal::refused("the manifest is not JCS-canonical"));
    }
    // INV-DEP-50 helper: only a development_only debug-tool artifact is ever installed (nv-stx-59 ruling (b))
    let kind = v.get("artifact_kind").and_then(Value::as_str).unwrap_or("");
    if kind != "debug-tool" {
        return Err(Refusal::refused(format!(
            "artifact_kind {kind:?} is not debug-tool"
        )));
    }
    if v.get("development_only") != Some(&Value::Bool(true)) {
        return Err(Refusal::refused("development_only is not true"));
    }
    let files = v
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| Refusal::refused("the manifest has no files table"))?;
    if files.is_empty() || files.len() > MAX_TOOL_FILES {
        return Err(Refusal::refused(format!(
            "the manifest lists {} files (1 to {MAX_TOOL_FILES})",
            files.len()
        )));
    }
    let mut out: Vec<ToolFile> = Vec::with_capacity(files.len());
    for f in files {
        let path = f.get("path").and_then(Value::as_str).unwrap_or("");
        let sha = f.get("sha256").and_then(Value::as_str).unwrap_or("");
        let size = f.get("size").and_then(Value::as_u64);
        let mode = f.get("mode").and_then(Value::as_str);
        let (Some(size), Some(executable)) = (
            size,
            match mode {
                Some("0555") => Some(true),
                Some("0444") => Some(false),
                _ => None,
            },
        ) else {
            return Err(Refusal::refused("a manifest file entry is malformed"));
        };
        if !plain_relative(path) || path == RECORD_NAME || !lower_hex64(sha) {
            return Err(Refusal::refused("a manifest file entry is malformed"));
        }
        if size > MAX_TOOL_FILE_BYTES {
            return Err(Refusal::refused(format!(
                "{path} is larger than a debug-tool file can be"
            )));
        }
        // a file path never doubles as another entry's directory
        if out.iter().any(|o| {
            o.path == path
                || o.path.starts_with(&format!("{path}/"))
                || path.starts_with(&format!("{}/", o.path))
        }) {
            return Err(Refusal::refused(format!(
                "{path} collides with another entry"
            )));
        }
        out.push(ToolFile {
            path: path.to_owned(),
            size,
            sha256: sha.to_owned(),
            executable,
        });
    }
    let entry = format!("{TOOL_BIN_DIR}/{DEBUG_TOOL_NAME}");
    if !out.iter().any(|f| f.path == entry && f.executable) {
        return Err(Refusal::refused(format!(
            "the artifact has no executable {entry}"
        )));
    }
    Ok(out)
}

/// Reads one staged file beneath `staged` and checks its size and SHA-256 against the manifest.
fn read_verified(staged: &OwnedFd, f: &ToolFile) -> Result<Vec<u8>, Refusal> {
    let what = format!("staged {}", f.path);
    let fd = fsview::open_file(staged, &f.path).map_err(|e| match e {
        Errno::NOENT => Refusal::refused(format!("{what} is missing")),
        Errno::LOOP | Errno::XDEV => Refusal::refused(format!("{what} is a symlink")),
        e => errno(&what, e),
    })?;
    let m = fsview::meta(&fd).map_err(|e| errno(&what, e))?;
    if m.kind != Kind::Regular || m.size != f.size {
        return Err(Refusal::refused(format!(
            "{what} is not a regular file of the listed size"
        )));
    }
    let b = fsview::read_bounded(fd, f.size).map_err(|e| errno(&what, e))?;
    // INV-DEP-50 helper: every file is re-hashed against the verified manifest (nv-stx-59 ruling (b))
    if u64::try_from(b.len()).ok() != Some(f.size)
        || nv_stx_package::digest::hex(&sha256(&b)) != f.sha256
    {
        return Err(Refusal::refused(format!(
            "{what} does not match the manifest's sha256"
        )));
    }
    Ok(b)
}

/// Removes `name` beneath `parent` without following a link: a file or link itself, a directory with its contents.
fn remove_tree(parent: &OwnedFd, name: &str, depth: usize) -> Result<(), Errno> {
    match unlinkat(parent, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => return Ok(()),
        Err(Errno::ISDIR | Errno::PERM) if depth <= MAX_TOOL_DEPTH => {}
        Err(e) => return Err(e),
    }
    let dir = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut names = Vec::new();
    for e in Dir::read_from(&dir)? {
        let e = e?;
        let n = e.file_name().to_bytes();
        if n != b"." && n != b".." {
            names.push(String::from_utf8_lossy(n).into_owned());
        }
    }
    for n in names {
        remove_tree(&dir, &n, depth.saturating_add(1))?;
    }
    match unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Creates (or opens) the directory `name` beneath `parent`, never through a link. A directory this call creates gets
/// mode 0755 whatever the umask; an existing one is left as it is (its caller checks it).
fn mkdir_0755(parent: &OwnedFd, name: &str) -> Result<OwnedFd, Refusal> {
    let created = match mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(errno(name, e)),
    };
    let fd = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| errno(name, e))?;
    if created {
        fchmod(&fd, Mode::from_raw_mode(0o755)).map_err(|e| errno(name, e))?;
    }
    Ok(fd)
}

/// Writes a new file `name` beneath `dir` with `bytes`, then sets `mode` and syncs it.
fn write_new(dir: &OwnedFd, name: &str, bytes: &[u8], mode: u32) -> Result<(), Refusal> {
    use std::io::Write;
    let fd = openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| errno(name, e))?;
    let mut f = std::fs::File::from(fd);
    f.write_all(bytes)
        .map_err(|e| Refusal::transient(format!("{name}: {}", e.kind())))?;
    fchmod(&f, Mode::from_raw_mode(mode)).map_err(|e| errno(name, e))?;
    f.sync_all()
        .map_err(|e| Refusal::transient(format!("{name}: {}", e.kind())))
}

/// The install record's bytes.
fn record_bytes(artifact: &ArtifactDigest, files: &[ToolFile]) -> Vec<u8> {
    let list: Vec<Value> = files
        .iter()
        .map(|f| serde_json::json!({"path": f.path, "sha256": f.sha256}))
        .collect();
    serde_json::json!({"schema": RECORD_SCHEMA, "artifact": artifact.to_string(),
        "artifact_kind": "debug-tool", "development_only": true, "files": list})
    .to_string()
    .into_bytes()
}

/// Copies the verified files into `tools/<tmp>/`, writes the record, and renames it to `tools/<hex>`.
fn copy_tree(
    staged: &OwnedFd,
    tools: &OwnedFd,
    tmp: &str,
    hex_name: &str,
    artifact: &ArtifactDigest,
    files: &[ToolFile],
) -> Result<(), Refusal> {
    let root = mkdir_0755(tools, tmp)?;
    let mut dirs: Vec<OwnedFd> = Vec::new();
    for f in files {
        let bytes = read_verified(staged, f)?;
        let mut parts: Vec<&str> = f.path.split('/').collect();
        let leaf = parts
            .pop()
            .ok_or_else(|| Refusal::refused("an empty manifest path"))?;
        let mut cur: Option<OwnedFd> = None;
        for p in parts {
            let next = mkdir_0755(cur.as_ref().unwrap_or(&root), p)?;
            if let Some(c) = cur.replace(next) {
                dirs.push(c);
            }
        }
        let dir = cur.as_ref().unwrap_or(&root);
        write_new(dir, leaf, &bytes, if f.executable { 0o755 } else { 0o444 })?;
        if let Some(c) = cur {
            dirs.push(c);
        }
    }
    write_new(&root, RECORD_NAME, &record_bytes(artifact, files), 0o444)?;
    for d in dirs.iter().chain(std::iter::once(&root)) {
        rustix::fs::fsync(d).map_err(|e| errno("the tool tree", e))?;
    }
    renameat(tools, tmp, tools, hex_name).map_err(|e| errno("the tool tree", e))?;
    rustix::fs::fsync(tools).map_err(|e| errno(TOOLS_REL, e))
}

/// `InstallDebugTool` (module doc).
fn install(
    h: &Host,
    req: &HelperRequest,
    artifact: &ArtifactDigest,
    staged_dir: &StagedDirId,
    p: &mut Ports<'_>,
) -> Result<String, Refusal> {
    development(p.dev, req)?;
    if staged_dir.0 != *artifact {
        return Err(Refusal::refused(
            "staged_dir is not the artifact's own staged tree",
        ));
    }
    let files = read_manifest(&p.manifests.manifest(&h.root, artifact)?, artifact)?;
    // the agent's staging layout: packages/staged/<artifact digest text>/ (mgmt::package::verify_and_stage)
    let staged_rel = format!("{STAGED_REL}/{artifact}");
    let staged = fsview::open_dir(&h.root, &staged_rel).map_err(|e| match e {
        Errno::NOENT => Refusal::refused(format!("the staged tree of {artifact} is missing")),
        e => errno("the staged tree", e),
    })?;
    // every file matches before anything is written: a refusal copies nothing
    for f in &files {
        read_verified(&staged, f)?;
    }
    let state = fsview::open_dir(&h.root, STATE_REL).map_err(|e| errno(STATE_REL, e))?;
    let tools = mkdir_0755(&state, TOOLS_NAME)?;
    let m = fsview::meta(&tools).map_err(|e| errno(TOOLS_REL, e))?;
    if m.kind != Kind::Directory {
        return Err(Refusal::refused(format!("{TOOLS_REL} is not a directory")));
    }
    root_only(&m, h.root_uid, TOOLS_REL)?;
    let hex_name = hex(artifact);
    match fsview::open_dir(&tools, &hex_name) {
        Ok(_) => {
            // installed before: it must be this artifact's, whole
            installed_tool(h, artifact)?;
            return Ok(format!("debug tool {artifact} is already installed"));
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(errno("the tool tree", e)),
    }
    let tmp = format!(".tmp-{hex_name}");
    remove_tree(&tools, &tmp, 0).map_err(|e| errno("the temporary tool tree", e))?;
    if let Err(e) = copy_tree(&staged, &tools, &tmp, &hex_name, artifact, &files) {
        let _ = remove_tree(&tools, &tmp, 0);
        return Err(e);
    }
    Ok(format!(
        "debug tool {artifact} installed ({} files)",
        files.len()
    ))
}

// ---------------------------------------------------------------------------------------------------------------
// LaunchDebugger
// ---------------------------------------------------------------------------------------------------------------

/// Opens the installed tool of `debug_tool` and checks it (condition 3); returns the gdbserver's absolute path.
pub(crate) fn installed_tool(h: &Host, debug_tool: &ArtifactDigest) -> Result<String, Refusal> {
    let rel = format!("{TOOLS_REL}/{}", hex(debug_tool));
    let not_installed = || Refusal::refused(format!("debug tool {debug_tool} is not installed"));
    let dir = fsview::open_dir(&h.root, &rel).map_err(|e| match e {
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP => not_installed(),
        e => errno("the tool tree", e),
    })?;
    let m = fsview::meta(&dir).map_err(|e| errno("the tool tree", e))?;
    root_only(&m, h.root_uid, "the tool tree")?;
    // the install record: root, read-only, this artifact, debug-tool, development_only
    let rec_fd = fsview::open_file(&dir, RECORD_NAME).map_err(|e| match e {
        Errno::NOENT | Errno::LOOP => Refusal::refused("the tool's install record is missing"),
        e => errno("the install record", e),
    })?;
    let rm = fsview::meta(&rec_fd).map_err(|e| errno("the install record", e))?;
    if rm.kind != Kind::Regular || rm.size > MAX_RECORD_BYTES {
        return Err(Refusal::refused(
            "the tool's install record is not a regular file",
        ));
    }
    root_only(&rm, h.root_uid, "the tool's install record")?;
    let rb = fsview::read_bounded(rec_fd, MAX_RECORD_BYTES)
        .map_err(|e| errno("the install record", e))?;
    let rv = parse_strict(&rb, false)
        .map_err(|_| Refusal::refused("the tool's install record is not strict JSON"))?;
    if rv.get("schema").and_then(Value::as_str) != Some(RECORD_SCHEMA)
        || rv.get("artifact").and_then(Value::as_str) != Some(debug_tool.to_string().as_str())
    {
        return Err(Refusal::refused(
            "the tool's install record is not the record of this artifact",
        ));
    }
    // INV-DEP-50 helper: only an installed development_only debug-tool runs
    if rv.get("artifact_kind").and_then(Value::as_str) != Some("debug-tool")
        || rv.get("development_only") != Some(&Value::Bool(true))
    {
        return Err(Refusal::refused(
            "the tool's install record is not a development_only debug-tool",
        ));
    }
    let entry = format!("{TOOL_BIN_DIR}/{DEBUG_TOOL_NAME}");
    let want = rv
        .get("files")
        .and_then(Value::as_array)
        .and_then(|fs| {
            fs.iter()
                .find(|f| f.get("path").and_then(Value::as_str) == Some(entry.as_str()))
        })
        .and_then(|f| f.get("sha256"))
        .and_then(Value::as_str)
        .ok_or_else(|| Refusal::refused(format!("the install record lists no {entry}")))?;
    let bin = fsview::open_dir(&dir, TOOL_BIN_DIR).map_err(|e| match e {
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP => {
            Refusal::refused(format!("the tool's {TOOL_BIN_DIR}/ is missing"))
        }
        e => errno("the tool tree", e),
    })?;
    let bm = fsview::meta(&bin).map_err(|e| errno("the tool tree", e))?;
    root_only(&bm, h.root_uid, "the tool's bin directory")?;
    let fd = fsview::open_file(&bin, DEBUG_TOOL_NAME).map_err(|e| match e {
        Errno::NOENT => Refusal::refused(format!("{DEBUG_TOOL_NAME} is missing")),
        Errno::LOOP => Refusal::refused(format!("{DEBUG_TOOL_NAME} is a symlink")),
        e => errno(DEBUG_TOOL_NAME, e),
    })?;
    let gm = fsview::meta(&fd).map_err(|e| errno(DEBUG_TOOL_NAME, e))?;
    if gm.kind != Kind::Regular {
        return Err(Refusal::refused(format!(
            "{DEBUG_TOOL_NAME} is not a regular file"
        )));
    }
    // INV-DEP-50 helper: the entrypoint is root-owned, not group- or other-writable, executable (ruling (b))
    root_only(&gm, h.root_uid, DEBUG_TOOL_NAME)?;
    if gm.perm & 0o111 == 0 {
        return Err(Refusal::refused(format!(
            "{DEBUG_TOOL_NAME} is not executable"
        )));
    }
    if gm.size > MAX_TOOL_FILE_BYTES {
        return Err(Refusal::refused(format!(
            "{DEBUG_TOOL_NAME} is larger than a debug-tool file can be"
        )));
    }
    let b = fsview::read_bounded(fd, MAX_TOOL_FILE_BYTES).map_err(|e| errno(DEBUG_TOOL_NAME, e))?;
    if nv_stx_package::digest::hex(&sha256(&b)) != want {
        return Err(Refusal::refused(format!(
            "{DEBUG_TOOL_NAME} does not match the install record's sha256"
        )));
    }
    abs(h, &format!("{rel}/{entry}"))
}

/// Condition 4's cgroup rule: exactly a provider service or a plugin-worker service, never `nvstx-core.slice`.
pub(crate) fn target_cgroup(cgroup: &str) -> Result<(), Refusal> {
    let shown: String = cgroup.chars().take(200).collect();
    // INV-DEP-50 helper: never the agent, the helper or the updater (attaching the agent would sever the channel)
    if cgroup.starts_with("/nvstx.slice/nvstx-core.slice/")
        || cgroup == "/nvstx.slice/nvstx-core.slice"
    {
        return Err(Refusal::refused(format!(
            "the target is in nvstx-core.slice (nv-stx-agent, nv-stx-helper, nv-stx-updater): {shown}"
        )));
    }
    let provider = cgroup
        .strip_prefix("/nvstx.slice/nvstx-prov.slice/nv-stx-provider@")
        .and_then(|r| r.strip_suffix(".service"))
        .is_some_and(|i| {
            (1..=64).contains(&i.len())
                && i.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !i.starts_with('-')
        });
    let worker = cgroup
        .strip_prefix("/nvstx.slice/nvstx-data.slice/nvstx-data-workers.slice/nvstx-worker@")
        .and_then(|r| r.strip_suffix(".service"))
        .is_some_and(|u| {
            (1..=10).contains(&u.len())
                && u.bytes().all(|b| b.is_ascii_digit())
                && !(u.len() > 1 && u.starts_with('0'))
        });
    if provider || worker {
        Ok(())
    } else {
        Err(Refusal::refused(format!(
            "the target's cgroup is neither an nv-stx-provider@ nor an nvstx-worker@ service: {shown}"
        )))
    }
}

/// Condition 5: the target's executable resolves inside `releases/<target_build hex>/`.
fn exe_in_release(h: &Host, exe: &str, build: &ArtifactDigest) -> Result<(), Refusal> {
    let prefix = format!("{}/", abs(h, &format!("{RELEASES_REL}/{}", hex(build)))?);
    let ok = exe
        .strip_prefix(prefix.as_str())
        .is_some_and(|rest| plain_relative(rest) && !rest.ends_with(" (deleted)"));
    if ok {
        Ok(())
    } else {
        Err(Refusal::refused(format!(
            "the target's executable is not inside releases/{}/",
            hex(build)
        )))
    }
}

/// Condition 6: the grant exists, is active, is of the persisted epoch, carries `Attach` and names this build, pid
/// and start time.
fn grant_for(
    grants: Vec<Grant>,
    id: &DebugGrantId,
    epoch: DevelopmentEpoch,
    build: &ArtifactDigest,
    pid: u32,
    start: u64,
) -> Result<Grant, Refusal> {
    let Some(g) = grants.into_iter().rfind(|g| g.grant_id == *id) else {
        return Err(Refusal::refused(format!("grant {id} does not exist")));
    };
    if !g.active || g.remaining_ms == 0 {
        return Err(Refusal::refused(format!(
            "grant {id} is not active (revoked or expired)"
        )));
    }
    if g.epoch != epoch {
        return Err(Refusal::refused(format!(
            "grant {id} is of epoch {}, not the persisted epoch {}",
            g.epoch.get(),
            epoch.get()
        )));
    }
    if !g.capabilities.contains(&CAP_ATTACH) {
        return Err(Refusal::refused(format!(
            "grant {id} does not carry Attach"
        )));
    }
    if g.build_digest != *build {
        return Err(Refusal::refused(format!(
            "grant {id} names another build than target_build"
        )));
    }
    if g.pid != pid {
        return Err(Refusal::refused(format!(
            "grant {id} names another pid than target_pid"
        )));
    }
    if g.start_time_ticks != start {
        return Err(Refusal::refused(format!(
            "grant {id} names another start time than the target's current one"
        )));
    }
    Ok(g)
}

/// Condition 8, the FIFO pair (owner ruling (a), XO, 8 November 2026): the agent creates and holds
/// `run/nv-stx/agent/dev/debug/<io>/{in,out}`; the helper only verifies them and never creates, opens for I/O or
/// deletes them. The directory is the agent's, 0700; each end is a FIFO of the agent's, 0600, and no component is a
/// symlink. Returns the absolute `in` and `out` paths.
pub(crate) fn fifo_pair(
    h: &Host,
    agent_uid: u32,
    io: &DebugIoId,
) -> Result<(String, String), Refusal> {
    let rel = format!("{FIFO_REL}/{}", io.as_str());
    let dir = fsview::open_dir(&h.root, &rel).map_err(|e| match e {
        Errno::NOENT => Refusal::refused(format!(
            "the FIFO pair directory of io {} is missing",
            io.as_str()
        )),
        Errno::NOTDIR | Errno::LOOP => Refusal::refused(format!(
            "the FIFO pair directory of io {} is not a directory (or is a symlink)",
            io.as_str()
        )),
        e => errno("the FIFO pair directory", e),
    })?;
    let m = fsview::meta(&dir).map_err(|e| errno("the FIFO pair directory", e))?;
    if m.kind != Kind::Directory || m.uid != agent_uid || m.perm != 0o700 {
        return Err(Refusal::refused(format!(
            "the FIFO pair directory is not the agent's 0700 (uid {}, mode {:o})",
            m.uid, m.perm
        )));
    }
    for end in ["in", "out"] {
        let what = format!("FIFO {end}");
        // O_PATH|O_NOFOLLOW: a link is seen as itself and nothing is opened for I/O
        let fd = openat2(
            &dir,
            end,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|e| match e {
            Errno::NOENT => Refusal::refused(format!("{what} is missing")),
            Errno::LOOP => Refusal::refused(format!("{what} is a symlink")),
            e => errno(&what, e),
        })?;
        let st = fstat(&fd).map_err(|e| errno(&what, e))?;
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Fifo => {}
            FileType::Symlink => return Err(Refusal::refused(format!("{what} is a symlink"))),
            _ => return Err(Refusal::refused(format!("{what} is not a FIFO"))),
        }
        if st.st_uid != agent_uid || st.st_mode & 0o7777 != 0o600 {
            return Err(Refusal::refused(format!(
                "{what} is not the agent's 0600 (uid {}, mode {:o})",
                st.st_uid,
                st.st_mode & 0o7777
            )));
        }
    }
    Ok((
        abs(h, &format!("{rel}/in"))?,
        abs(h, &format!("{rel}/out"))?,
    ))
}

/// Everything a launch runs with, derived by the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchPlan {
    pub(crate) unit: DebugUnit,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) runtime_max_s: u64,
    pub(crate) fifo_in: String,
    pub(crate) fifo_out: String,
    pub(crate) gdbserver: String,
    pub(crate) target_pid: u32,
}

impl LaunchPlan {
    /// The systemd-run argv, program first.
    pub(crate) fn argv(&self) -> Vec<String> {
        let mut a: Vec<String> = [
            SYSTEMD_RUN.to_owned(),
            format!("--unit={}", self.unit.as_str()),
            format!("--slice={DEV_SLICE}"),
            "--collect".to_owned(),
            "--quiet".to_owned(),
        ]
        .into_iter()
        .collect();
        // INV-DEP-50 helper: the target's uid and gid, CAP_SYS_PTRACE as the only capability, no network, stdio only
        // (nv-stx-59's ruling (d), nv-stx3's ptrace condition 3)
        for p in [
            format!("User={}", self.uid),
            format!("Group={}", self.gid),
            "AmbientCapabilities=CAP_SYS_PTRACE".to_owned(),
            "CapabilityBoundingSet=CAP_SYS_PTRACE".to_owned(),
            "NoNewPrivileges=yes".to_owned(),
            "PrivateNetwork=yes".to_owned(),
            "RestrictAddressFamilies=AF_UNIX".to_owned(),
            "ProtectSystem=strict".to_owned(),
            "ProtectHome=yes".to_owned(),
            "PrivateTmp=yes".to_owned(),
            "RestrictNamespaces=yes".to_owned(),
            "LockPersonality=yes".to_owned(),
            format!("RuntimeMaxSec={}", self.runtime_max_s),
            format!("StandardInput=file:{}", self.fifo_in),
            format!("StandardOutput=file:{}", self.fifo_out),
            "StandardError=journal".to_owned(),
        ] {
            a.push(format!("--property={p}"));
        }
        // interim argv, qualified in WP-D1-11: one client over stdio, attach to the one pid, exit on detach; never
        // --multi or --wrapper (nv-stx-59's ruling (c), nv-stx3's ptrace condition 1)
        a.extend([
            "--".to_owned(),
            self.gdbserver.clone(),
            "--once".to_owned(),
            "-".to_owned(),
            "--attach".to_owned(),
            self.target_pid.to_string(),
        ]);
        a
    }
}

/// One debugger this helper launched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) debugger_pid: u32,
    pub(crate) debugger_start: u64,
    pub(crate) target_pid: u32,
    pub(crate) target_start: u64,
    pub(crate) io: DebugIoId,
    pub(crate) grant_id: DebugGrantId,
}

impl Entry {
    pub(crate) fn unit(&self) -> DebugUnit {
        DebugUnit::of(&self.io)
    }
}

/// The own table. A missing table is empty; one that is not a root 0600 regular file, does not parse or holds more
/// than [`MAX_DEBUGGERS`] entries is refused (nothing is then launched or stopped).
pub(crate) fn read_table(helper: &OwnedFd, root_uid: u32) -> Result<Vec<Entry>, Refusal> {
    let what = "the debugger table";
    let fd = match fsview::open_file(helper, OWN_TABLE) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Vec::new()),
        Err(e) => return Err(errno(what, e)),
    };
    let m = fsview::meta(&fd).map_err(|e| errno(what, e))?;
    if m.kind != Kind::Regular || m.uid != root_uid || m.perm != 0o600 || m.size > MAX_TABLE_BYTES {
        return Err(Refusal::refused(
            "the debugger table is not a root 0600 regular file",
        ));
    }
    let b = fsview::read_bounded(fd, MAX_TABLE_BYTES).map_err(|e| errno(what, e))?;
    let text =
        String::from_utf8(b).map_err(|_| Refusal::refused("the debugger table is not UTF-8"))?;
    let bad = || Refusal::refused("the debugger table has a malformed line");
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let [dp, ds, tp, ts, io, g] = f.as_slice() else {
            return Err(bad());
        };
        out.push(Entry {
            debugger_pid: dp.parse().map_err(|_| bad())?,
            debugger_start: ds.parse().map_err(|_| bad())?,
            target_pid: tp.parse().map_err(|_| bad())?,
            target_start: ts.parse().map_err(|_| bad())?,
            io: io.parse().map_err(|_| bad())?,
            grant_id: g.parse().map_err(|_| bad())?,
        });
    }
    if out.len() > MAX_DEBUGGERS {
        return Err(Refusal::refused(
            "the debugger table holds more entries than a card may run",
        ));
    }
    Ok(out)
}

/// Writes the own table atomically (root 0600).
pub(crate) fn write_table(helper: &OwnedFd, entries: &[Entry]) -> Result<(), Refusal> {
    let mut s = String::new();
    for e in entries {
        s.push_str(&format!(
            "{} {} {} {} {} {}\n",
            e.debugger_pid,
            e.debugger_start,
            e.target_pid,
            e.target_start,
            e.io.as_str(),
            e.grant_id
        ));
    }
    queue::write_atomic(helper, OWN_TABLE, s.as_bytes(), 0o600, None)
}

/// Whether a table entry's debugger still runs: its PID alive with the recorded start time.
fn still_running(procs: &mut dyn Procs, e: &Entry) -> Result<bool, Refusal> {
    Ok(procs
        .facts(e.debugger_pid)?
        .is_some_and(|f| f.start_time_ticks == e.debugger_start))
}

fn stopped(s: Result<ChildStatus, Refusal>, unit: &DebugUnit) -> Result<(), Refusal> {
    match s? {
        ChildStatus::Exited(0) => Ok(()),
        other => Err(Refusal::transient(format!(
            "systemctl stop {} ended {other:?}",
            unit.as_str()
        ))),
    }
}

/// `LaunchDebugger`: refused, naming the first failing condition, with nothing spawned, unless every condition
/// holds; then the unit starts and the attach is confirmed (module doc).
#[allow(clippy::too_many_arguments)]
fn launch(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    debug_tool: &ArtifactDigest,
    target_pid: u32,
    target_build: &ArtifactDigest,
    grant_id: &DebugGrantId,
    io: &DebugIoId,
    p: &mut Ports<'_>,
) -> Result<String, Refusal> {
    // 1. development mode under the persisted epoch
    let epoch = development(p.dev, req)?;
    // 2. the kernel allows attaching at all (scope 3 is permanent until reboot: refused, never transient)
    if p.procs.ptrace_scope()? == 3 {
        return Err(Refusal::refused(PTRACE_SCOPE_3));
    }
    // 3. the installed, verified debug tool
    let gdbserver = installed_tool(h, debug_tool)?;
    // 4. the target: alive, never uid 0, a provider or plugin-worker service
    let t = p
        .procs
        .facts(target_pid)?
        .ok_or_else(|| Refusal::refused(format!("target pid {target_pid} is not running")))?;
    // INV-DEP-50 helper: never a root target (nv-stx-59's ruling (d)); no uid of the four may be 0, and since the
    // debugger takes the target's group, no gid either
    if t.uids.contains(&0) {
        return Err(Refusal::refused(format!(
            "target pid {target_pid} runs as uid 0"
        )));
    }
    if t.gids.contains(&0) {
        return Err(Refusal::refused(format!(
            "target pid {target_pid} runs as gid 0"
        )));
    }
    target_cgroup(&t.cgroup)?;
    // 5. the target executes from the named release
    exe_in_release(h, &t.exe, target_build)?;
    // 6. the grant
    let grant = grant_for(
        p.dev.grants()?,
        grant_id,
        epoch,
        target_build,
        target_pid,
        t.start_time_ticks,
    )?;
    // 7. one tracer per target, at most MAX_DEBUGGERS per card
    // INV-DEP-50 helper: no second tracer
    if t.tracer_pid != 0 {
        return Err(Refusal::refused(format!(
            "target pid {target_pid} is already traced by pid {}",
            t.tracer_pid
        )));
    }
    let helper = fsview::open_dir(&h.root, HELPER_REL).map_err(|e| errno(HELPER_REL, e))?;
    let mut table = Vec::new();
    for e in read_table(&helper, h.root_uid)? {
        // an entry whose debugger has exited (its unit collected) holds no slot
        if still_running(p.procs, &e)? {
            table.push(e);
        }
    }
    if table.iter().any(|e| e.target_pid == target_pid) {
        return Err(Refusal::refused(format!(
            "target pid {target_pid} already has a debugger this helper launched"
        )));
    }
    if table.iter().any(|e| e.io == *io) {
        return Err(Refusal::refused(format!(
            "io {} is already in use by a running debugger",
            io.as_str()
        )));
    }
    if table.len() >= MAX_DEBUGGERS {
        return Err(Refusal::refused(format!(
            "{MAX_DEBUGGERS} debuggers already run on this card"
        )));
    }
    // 8. the agent's FIFO pair
    let (fifo_in, fifo_out) = fifo_pair(h, agent.uid, io)?;
    let ([uid, ..], [gid, ..]) = (t.uids, t.gids);
    let plan = LaunchPlan {
        unit: DebugUnit::of(io),
        uid,
        gid,
        // INV-DEP-50 helper: the debugger never outlives its grant
        runtime_max_s: grant.remaining_ms.div_ceil(1000),
        fifo_in,
        fifo_out,
        gdbserver,
        target_pid,
    };
    let unit = plan.unit.clone();
    let refuse_after_start = |launcher: &mut dyn Launcher, r: Refusal| -> Refusal {
        if let Err(e) = stopped(launcher.stop(&unit), &unit) {
            tracing::error!(svc = "agent", instance = "nv-stx-helper", origin = "core",
                f.detail = %e.detail, "launch-debugger: the unit could not be stopped");
        }
        r
    };
    match p.launcher.start(&plan.argv()) {
        Ok(ChildStatus::Exited(0)) => {}
        Ok(other) => {
            return Err(refuse_after_start(
                p.launcher,
                Refusal::transient(format!("systemd-run ended {other:?}")),
            ));
        }
        Err(r) => return Err(refuse_after_start(p.launcher, r)),
    }
    // nv-stx3's ptrace condition 4: the target's TracerPid must become the unit's MainPID
    let began = Instant::now();
    let debugger_pid = loop {
        let main = match p.launcher.main_pid(&unit) {
            Ok(m) => m,
            Err(r) => return Err(refuse_after_start(p.launcher, r)),
        };
        match p.procs.facts(target_pid) {
            Ok(Some(f)) if f.start_time_ticks == t.start_time_ticks => {
                if main != 0 && f.tracer_pid == main {
                    break main;
                }
            }
            Ok(_) => {
                return Err(refuse_after_start(
                    p.launcher,
                    Refusal::refused(format!(
                        "target pid {target_pid} exited or changed during the attach"
                    )),
                ));
            }
            Err(r) => return Err(refuse_after_start(p.launcher, r)),
        }
        if began.elapsed() >= p.attach_deadline {
            return Err(refuse_after_start(
                p.launcher,
                Refusal::refused(format!(
                    "the target's TracerPid did not become the debugger's MainPID within {} ms",
                    p.attach_deadline.as_millis()
                )),
            ));
        }
        std::thread::sleep(p.poll);
    };
    let debugger_start = match p.procs.facts(debugger_pid) {
        Ok(Some(f)) => f.start_time_ticks,
        Ok(None) => {
            return Err(refuse_after_start(
                p.launcher,
                Refusal::refused("the debugger exited right after attaching"),
            ));
        }
        Err(r) => return Err(refuse_after_start(p.launcher, r)),
    };
    table.push(Entry {
        debugger_pid,
        debugger_start,
        target_pid,
        target_start: t.start_time_ticks,
        io: io.clone(),
        grant_id: *grant_id,
    });
    if let Err(r) = write_table(&helper, &table) {
        // never leave a debugger the table does not know
        return Err(refuse_after_start(p.launcher, r));
    }
    Ok(format!(
        "{} attached: debugger pid {debugger_pid} traces pid {target_pid}",
        unit.as_str()
    ))
}

// ---------------------------------------------------------------------------------------------------------------
// StopDebugger
// ---------------------------------------------------------------------------------------------------------------

/// `StopDebugger`: every PID is a debugger of the own table whose live start time is the recorded one, or the whole
/// request is refused and nothing is signalled. A recorded debugger that has already exited is removed without a
/// signal.
fn stop(h: &Host, req: &HelperRequest, pids: &[u32], p: &mut Ports<'_>) -> Result<String, Refusal> {
    stoppable(p.dev, req, pids)?;
    let helper = fsview::open_dir(&h.root, HELPER_REL).map_err(|e| errno(HELPER_REL, e))?;
    let table = read_table(&helper, h.root_uid)?;
    let mut live: Vec<Entry> = Vec::new();
    let mut gone: Vec<u32> = Vec::new();
    for &pid in pids {
        // nv-stx3's helper condition 2: only PIDs this helper launched, by pid and start time
        let Some(e) = table.iter().find(|e| e.debugger_pid == pid) else {
            return Err(Refusal::refused(format!(
                "pid {pid} is not a debugger this helper launched"
            )));
        };
        match p.procs.facts(pid)? {
            None => gone.push(pid),
            Some(f) if f.start_time_ticks == e.debugger_start => live.push(e.clone()),
            Some(_) => {
                return Err(Refusal::refused(format!(
                    "pid {pid} is not the debugger this helper launched (its start time differs)"
                )));
            }
        }
    }
    let mut keep: Vec<Entry> = table
        .iter()
        .filter(|e| !pids.contains(&e.debugger_pid))
        .cloned()
        .collect();
    let mut failure = None;
    for e in &live {
        let unit = e.unit();
        if let Err(r) = stopped(p.launcher.stop(&unit), &unit) {
            keep.push(e.clone());
            failure.get_or_insert(r);
        }
    }
    write_table(&helper, &keep)?;
    if let Some(r) = failure {
        return Err(r);
    }
    Ok(format!(
        "{} debugger(s) stopped, {} already exited",
        live.len(),
        gone.len()
    ))
}

/// Runs one debugger verb (module doc).
pub(crate) fn run(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    p: &mut Ports<'_>,
) -> Result<String, Refusal> {
    match &req.action {
        HelperAction::InstallDebugTool {
            artifact,
            staged_dir,
        } => install(h, req, artifact, staged_dir, p),
        HelperAction::LaunchDebugger {
            debug_tool,
            target_pid,
            target_build,
            grant_id,
            io,
        } => launch(
            h,
            agent,
            req,
            debug_tool,
            *target_pid,
            target_build,
            grant_id,
            io,
            p,
        ),
        HelperAction::StopDebugger { pids } => stop(h, req, pids, p),
        HelperAction::UnitControl { .. } => {
            Err(Refusal::refused("unit_control is not a debugger verb"))
        }
    }
}

#[cfg(test)]
#[path = "debugger_tests.rs"]
mod tests;
