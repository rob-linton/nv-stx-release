//! Controlled development dumps (S2.11 slice 2, WP-D1-11; the operator and XO rulings of 17 and 18 November 2026):
//! the `dev_dump` verb of `drain-queue` ([`serve`]) and the writer `nv-stx-helper dev-dump <cp_…>` ([`run_writer`]).
//!
//! **The verb** (`drain-queue`, root, `nvstx-core.slice`, no `CAP_SYS_PTRACE`), in this order, each refusal before the
//! next step:
//! 1. development mode: the host journal's persisted mode (the last `0x8050` record) is `Development`, else
//!    `DEP_HELPER_REFUSED` (a production posture never dumps); its epoch is the request's, else `DEP_MODE_EPOCH_STALE`;
//! 2. the unit NAME (`nv_stx_config::dev_dump::dumpable_unit`): the `LimitCORE=0` key-holding units by name, then the
//!    allowlist (`nv-stx-provider@<instance>.service` of the closed hostable list) and the positive no-key-material
//!    marker; a refusal is `DEP_HELPER_REFUSED`, and no systemctl call, no file and no `/proc` read happens;
//! 3. the journal binding: the request's `journal_seq` is the instance's deciding `0x8032` record, of the request's
//!    installation, and that record runs (active, enabled);
//! 4. the unit's `MainPID`, through systemctl (`show --property=MainPID --value`, a fixed argv as `unit_control.rs`'s
//!    calls; no new IPC); none (0) is a refusal;
//! 5. the writer's account (XO ruling (b)): the target unit's own `User=` through systemctl (`show --property=User
//!    --value`), never request text; empty, root, or not the instance's compiled provider service account (present,
//!    uid and gids other than 0) is a refusal;
//! 6. the writer's request file `/run/nv-stx/helper/dev-dump/<capture>.json` (root, the account's group, 0640, in a
//!    root 0711 directory), `/var/lib/nv-stx/dev/dumps` (root `nvstx-agent` 0751, below a root 0755
//!    `/var/lib/nv-stx/dev`), created when missing, and the capture directory `dumps/<capture>` (new, the account's,
//!    0700);
//! 7. the runtime drop-in naming the account (`User=`, `Group=`), `daemon-reload`, `systemctl start
//!    nvstx-dev-dump@<capture>.service`, bounded; the request file and the drop-in are removed whatever it did;
//! 8. sealed: the capture directory becomes root `nvstx-agent` 0750 before anything in it is touched, the core and
//!    the label root `nvstx-agent` 0440 (so `dev.dumps.list` and `dev.dumps.fetch` can read them; XO, 18 November
//!    2026: the agent is the channel's endpoint for the dump either way), each first checked to be a regular file of
//!    the account's with one link; then the label read back and checked against the request (capture, instance,
//!    installation, session, epoch, release), and the core hashed by the helper itself, at most
//!    [`MAX_CORE_FILE`] bytes, as `DumpReport`'s detail.
//!
//! **The writer** (`nvstx-dev-dump@<capture>.service`: the target's account, `nvstx-dev.slice`, the only holder of
//! `CAP_SYS_PTRACE`, ambient; it refuses to run as root) reads only its request file, checks its unit name again, then opens the target's `/proc/<pid>/cgroup` (the first
//! `/proc` open) and requires its last path component to be that unit. It then writes `<capture>.core` (ELF64
//! `ET_CORE`: one `PT_NOTE` with an `NT_PRPSINFO` from `/proc/<pid>/{stat,cmdline}`, and one `PT_LOAD` per
//! mapping of `/proc/<pid>/maps` that is readable and not `[vvar]`, `[vvar_vclock]`, `[vsyscall]` or a `/dev/`
//! mapping, read from `/proc/<pid>/mem` with seek and read; a failed or empty read leaves that segment empty and is
//! counted; memory past [`nv_stx_config::dev_dump::MAX_CORE_BYTES`] is left out and counted) and `<capture>.label.json`
//! (the SEAM-18 capture label, with each thread's stack and program counter from `/proc/<pid>/task/<tid>/syscall`).
//! The process keeps running: no signal, no ptrace attach or stop, no kernel, sysctl or `core_pattern` change.

use std::cell::RefCell;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use nv_stx_config::bootstrap::interim_provider_service_account;
use nv_stx_config::dev_dump::{
    self as dd, CaptureLabel, DevDumpRequest, DumpReport, MAX_CORE_BYTES, MAX_FILE_BYTES,
    MAX_LABEL_THREADS, ThreadRegs,
};
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::helper::{HelperAction, HelperRequest, HostedInstance};
use nv_stx_config::provider_run;
use nv_stx_package::digest::Hasher;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{CaptureId, InstallationId};
use rustix::fs::{AtFlags, Gid, Mode, Uid, unlinkat};
use rustix::io::Errno;

use crate::accounts;
use crate::fsview::{self, Kind};
use crate::prepare::{ChildStatus, run_bounded};
use crate::queue::{self, HELPER_REL, Refusal, errno};
use crate::unit_control::{self, Host, JournalSource, MODE_EPOCH_STALE, SYSTEMCTL};
use crate::{EX_CONFIG, EX_SOFTWARE};

/// The request directory's name below `/run/nv-stx/helper`.
const REQUEST_DIR_NAME: &str = "dev-dump";
/// `/var/lib/nv-stx`, relative to `/`.
const STATE_REL: &str = "var/lib/nv-stx";
/// `dev` below it, and `dumps` below that.
const DEV_NAME: &str = "dev";
const DUMPS_NAME: &str = "dumps";

/// How long `systemctl show` may take.
const SHOW_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the writer unit may take (its own `TimeoutStartSec=` is 180 s; the helper's is 300 s).
const WRITER_TIMEOUT: Duration = Duration::from_secs(200);

/// The fixed systemctl calls of the verb. Production runs them; tests record them.
pub(crate) trait DumpPorts {
    /// The unit's `MainPID` (0 when it has no main process).
    fn main_pid(&mut self, unit: &str) -> Result<u32, Refusal>;
    /// The unit's `User=` as systemd reports it (`show --property=User --value`; empty when unset).
    fn unit_user(&mut self, unit: &str) -> Result<String, Refusal>;
    /// `systemctl daemon-reload`: after the writer's account drop-in is written, and after it is removed.
    fn daemon_reload(&mut self) -> Result<(), Refusal>;
    /// Starts the writer unit and waits for it (a oneshot: `systemctl start` returns when it exited).
    fn start_writer(&mut self, unit: &str) -> Result<(), Refusal>;
}

/// The real systemctl: a fixed argv by absolute path, `env_clear`, stdin `/dev/null`, no shell (`run_bounded`).
pub(crate) struct SystemDumpPorts;

/// `systemctl show --property=<property> --value <unit>`, trimmed.
fn show(unit: &str, property: &str) -> Result<String, Refusal> {
    let argv = [SYSTEMCTL, "show", property, "--value", unit];
    let out = run_bounded(&argv, SHOW_TIMEOUT)
        .map_err(|e| Refusal::transient(format!("{argv:?}: {e:?}")))?;
    if out.status != ChildStatus::Exited(0) {
        return Err(Refusal::transient(format!(
            "{argv:?} ended {:?}",
            out.status
        )));
    }
    std::str::from_utf8(&out.stdout)
        .map(|s| s.trim().to_owned())
        .map_err(|_| Refusal::transient(format!("{argv:?}: the output is not UTF-8")))
}

impl DumpPorts for SystemDumpPorts {
    fn main_pid(&mut self, unit: &str) -> Result<u32, Refusal> {
        show(unit, "--property=MainPID")?
            .parse::<u32>()
            .map_err(|_| Refusal::transient("systemctl show: MainPID is not a number"))
    }

    fn unit_user(&mut self, unit: &str) -> Result<String, Refusal> {
        show(unit, "--property=User")
    }

    fn daemon_reload(&mut self) -> Result<(), Refusal> {
        let argv = [SYSTEMCTL, "daemon-reload"];
        match run_bounded(&argv, SHOW_TIMEOUT) {
            Ok(o) if o.status == ChildStatus::Exited(0) => Ok(()),
            Ok(o) => Err(Refusal::transient(format!("{argv:?} ended {:?}", o.status))),
            Err(e) => Err(Refusal::transient(format!("{argv:?}: {e:?}"))),
        }
    }

    fn start_writer(&mut self, unit: &str) -> Result<(), Refusal> {
        let argv = [SYSTEMCTL, "start", unit];
        match run_bounded(&argv, WRITER_TIMEOUT) {
            Ok(o) if o.status == ChildStatus::Exited(0) => Ok(()),
            Ok(o) => Err(Refusal::refused(format!(
                "dev_dump: the dump writer {unit} ended {:?} (its journal says why)",
                o.status
            ))),
            Err(e) => Err(Refusal::transient(format!("{argv:?}: {e:?}"))),
        }
    }
}

/// Which writer an argv runs: `dev-dump` (the core writer) or `dev-profile` (S2.11 slice 3, `perf record`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Writer {
    /// `nvstx-dev-dump@<capture>`.
    Dump,
    /// `nvstx-dev-profile@<capture>`.
    Profile,
}

/// The `dev_dump` and `dev_profile` verbs (module doc).
pub(crate) fn serve(
    h: &Host,
    agent_gid: u32,
    req: &HelperRequest,
    journal: &mut dyn JournalSource,
    ports: &mut dyn DumpPorts,
) -> Result<String, Refusal> {
    let target = match &req.action {
        HelperAction::DevDump {
            installation_id,
            instance,
            capture_id,
            session,
        } => Target {
            unit: dd::provider_service(*instance),
            installation_id: *installation_id,
            capture_id: *capture_id,
            session: *session,
            profile: None,
        },
        HelperAction::DevProfile {
            installation_id,
            instance,
            capture_id,
            session,
            spec,
        } => Target {
            unit: dd::provider_service(*instance),
            installation_id: *installation_id,
            capture_id: *capture_id,
            session: *session,
            profile: Some(*spec),
        },
        _ => {
            return Err(Refusal::refused(
                "dev_dump: not a dev_dump or dev_profile request",
            ));
        }
    };
    serve_target(h, agent_gid, req, &target, journal, ports)
}

/// What the verb dumps: the unit is derived from the request's instance in production; tests name any unit.
pub(crate) struct Target {
    pub(crate) unit: String,
    pub(crate) installation_id: InstallationId,
    pub(crate) capture_id: CaptureId,
    pub(crate) session: nv_stx_types::id::DevSessionId,
    /// `Some` for a profile (S2.11 slice 3).
    pub(crate) profile: Option<dd::ProfileSpec>,
}

/// Steps 1-8 of the verb for `t`.
pub(crate) fn serve_target(
    h: &Host,
    agent_gid: u32,
    req: &HelperRequest,
    t: &Target,
    journal: &mut dyn JournalSource,
    ports: &mut dyn DumpPorts,
) -> Result<String, Refusal> {
    // 1. development mode only: a production posture (or any other mode) never dumps
    let (mode, epoch) = journal.mode()?;
    if mode != NodeMode::Development {
        return Err(Refusal::refused(
            "dev_dump: the node is not in development mode; a dump is development-only",
        ));
    }
    if epoch != req.expected_development_epoch {
        return Err(Refusal::coded(
            MODE_EPOCH_STALE,
            format!(
                "expected_development_epoch {} is not the persisted epoch {}",
                req.expected_development_epoch.get(),
                epoch.get()
            ),
        ));
    }
    // 2. CT-DEP-45: the unit name, before any systemctl call, file or /proc read
    let instance =
        dd::dumpable_unit(&t.unit).map_err(|r| Refusal::refused(format!("dev_dump: {r}")))?;
    // 3. the journal binding: the instance's deciding record, of this installation, running
    let fold = journal.installations()?;
    let release = match fold.deciding(instance.as_str()) {
        Some((seq, rec))
            if seq == req.journal_seq
                && rec.installation_id == t.installation_id
                && provider_run::runs(rec) =>
        {
            ArtifactDigest(rec.artifact)
        }
        _ => {
            return Err(Refusal::refused(
                "dev_dump: journal_seq is not the instance's deciding record of this installation, or it does not run",
            ));
        }
    };
    // 4. the main process, through systemctl
    let pid = ports.main_pid(&t.unit)?;
    if pid <= 1 {
        return Err(Refusal::refused(
            "dev_dump: the provider unit has no main process",
        ));
    }
    // 5. the writer's account: only the target unit's own User= as systemd reports it, never request text (XO ruling
    //    (b)): not empty, not root, and exactly the instance's provider service account of the compiled table
    let account = writer_account(h, instance, &ports.unit_user(&t.unit)?)?;
    // 6. the writer's request file (root, the account's group, 0640, in a root 0711 directory), the dumps directory
    //    and the per-capture directory the writer may write (new, the account's, 0700)
    let reqdir = request_dir(h)?;
    let dumps = dumps_dir(h, agent_gid)?;
    capture_dir(&dumps, t.capture_id, &account)?;
    let name = dd::request_name(t.capture_id);
    let file = DevDumpRequest {
        capture_id: t.capture_id,
        pid,
        instance,
        installation_id: t.installation_id,
        release: Some(release),
        development_epoch: epoch,
        session: t.session,
        profile: t.profile,
    };
    queue::write_atomic(&reqdir, &name, &file.to_json(), 0o640, Some(account.gid))?;
    // 7. the writer as the account (a runtime drop-in), bounded; its request file and drop-in go whatever it did
    let writer = if t.profile.is_some() {
        dd::profile_unit(t.capture_id)
    } else {
        dd::writer_unit(t.capture_id)
    };
    let started = unit_control::runtime_dropin_dir(h, &writer)
        .and_then(|d| {
            queue::write_atomic(
                &d,
                USER_DROPIN,
                writer_dropin(&account).as_bytes(),
                0o644,
                None,
            )
        })
        .and_then(|()| ports.daemon_reload())
        .and_then(|()| ports.start_writer(&writer));
    if let Err(e) = unlinkat(&reqdir, name.as_str(), AtFlags::empty()) {
        tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.errno = %e,
            "dev_dump: the writer's request file could not be removed");
    }
    let removed = unit_control::unlink_beneath(
        h,
        &format!("{}/{writer}.d", unit_control::RUNTIME_UNIT_DIR_REL),
        USER_DROPIN,
    )
    .and_then(|()| ports.daemon_reload());
    if let Err(e) = &removed {
        tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.detail = %e.detail,
            "dev_dump: the writer's account drop-in could not be removed");
    }
    started?;
    // 8. sealed: the account loses the directory and the files (root's, read-only), then read back by the helper; a
    //    profile's label is the helper's own, written into the sealed directory
    if let Some(spec) = t.profile {
        let profile = dd::profile_name(t.capture_id);
        let dir = seal(
            h,
            &dumps,
            t.capture_id,
            &account,
            agent_gid,
            &[profile.as_str()],
        )?;
        return report_profile(h, &dir, &file, spec, pid, agent_gid);
    }
    let (core, label) = (dd::core_name(t.capture_id), dd::label_name(t.capture_id));
    let dir = seal(
        h,
        &dumps,
        t.capture_id,
        &account,
        agent_gid,
        &[core.as_str(), label.as_str()],
    )?;
    report(h, &dir, &file)
}

/// The runtime drop-in naming the writer's account (`/run/systemd/system/nvstx-dev-dump@<cp>.service.d/`).
const USER_DROPIN: &str = "60-nv-stx-dev-dump-user.conf";

/// The account the writer runs as: the target provider's own service account.
pub(crate) struct Account {
    user: &'static str,
    group: &'static str,
    uid: u32,
    gid: u32,
}

/// The writer's account from the target unit's `User=` as systemd shows it (`shown`): refused when empty or root, or
/// when it is not the compiled provider service account of `instance`, or that account is not usable (absent, or a
/// uid or gid of 0).
fn writer_account(h: &Host, instance: HostedInstance, shown: &str) -> Result<Account, Refusal> {
    let shown = shown.trim();
    if shown.is_empty() || shown == "root" || shown == "0" {
        return Err(Refusal::refused(
            "dev_dump: the provider unit's User= is empty or root; a dump never runs as root",
        ));
    }
    let Some((user, group)) = interim_provider_service_account(instance.as_str()) else {
        return Err(Refusal::refused(
            "dev_dump: the provider instance has no service account in the compiled table",
        ));
    };
    if shown != user {
        return Err(Refusal::refused(
            "dev_dump: the provider unit's User= is not its provider service account",
        ));
    }
    let (passwd, groups) = unit_control::account_files(&h.root, h.root_uid)?;
    let (uid, gid) = accounts::service_account(&passwd, &groups, user, group).map_err(|e| {
        Refusal::refused(format!(
            "dev_dump: service account {user}:{group}: {}",
            e.rule
        ))
    })?;
    Ok(Account {
        user,
        group,
        uid,
        gid,
    })
}

/// The writer's drop-in: its `User=` and `Group=` only (the unit file holds everything else).
fn writer_dropin(a: &Account) -> String {
    format!("[Service]\nUser={}\nGroup={}\n", a.user, a.group)
}

/// `dumps/<capture>`: created new (a capture ID is used once; an existing entry is refused), then given to the
/// writer's account, 0700.
fn capture_dir(dumps: &OwnedFd, capture: CaptureId, a: &Account) -> Result<(), Refusal> {
    let name = capture.to_string();
    rustix::fs::mkdirat(dumps, name.as_str(), Mode::from_raw_mode(0o700))
        .map_err(|e| errno(&name, e))?;
    let fd = fsview::open_dir(dumps, &name).map_err(|e| errno(&name, e))?;
    rustix::fs::fchown(&fd, Some(Uid::from_raw(a.uid)), Some(Gid::from_raw(a.gid)))
        .map_err(|e| errno(&name, e))?;
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|e| errno(&name, e))
}

/// After the writer: `dumps/<capture>` must still be the account's directory; it becomes root `nvstx-agent` 0750 first
/// (the account can add, swap or link nothing more), then the core and the label become root `nvstx-agent` 0440, each a regular file of the account's with one link (a planted hard link is refused, never
/// re-owned). Returns the sealed directory.
fn seal(
    h: &Host,
    dumps: &OwnedFd,
    capture: CaptureId,
    a: &Account,
    agent_gid: u32,
    files: &[&str],
) -> Result<OwnedFd, Refusal> {
    let name = capture.to_string();
    let dir = fsview::open_dir(dumps, &name).map_err(|e| errno(&name, e))?;
    let m = fsview::meta(&dir).map_err(|e| errno(&name, e))?;
    if m.kind != Kind::Directory || m.uid != a.uid {
        return Err(Refusal::refused(
            "dev_dump: the capture directory is not the writer account's",
        ));
    }
    let root = Some(Uid::from_raw(h.root_uid));
    rustix::fs::fchown(&dir, root, Some(Gid::from_raw(agent_gid))).map_err(|e| errno(&name, e))?;
    rustix::fs::fchmod(&dir, Mode::from_raw_mode(0o750)).map_err(|e| errno(&name, e))?;
    for &file in files {
        let (gid, perm) = (agent_gid, 0o440);
        let fd = fsview::open_file(&dir, file).map_err(|e| errno(file, e))?;
        let st = rustix::fs::fstat(&fd).map_err(|e| errno(file, e))?;
        let regular =
            rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::RegularFile;
        if !regular || st.st_uid != a.uid || st.st_nlink != 1 {
            return Err(Refusal::refused(format!(
                "dev_dump: {file} is not a regular file of the writer account's with one link"
            )));
        }
        rustix::fs::fchown(&fd, root, Some(Gid::from_raw(gid))).map_err(|e| errno(file, e))?;
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(perm)).map_err(|e| errno(file, e))?;
    }
    Ok(dir)
}

/// A root-owned directory `name` beneath `parent` with mode exactly `mode` and group `gid` (root's when `None`),
/// created when missing; a symlink or non-directory in its place is refused, never followed.
fn root_dir(
    h: &Host,
    parent: &OwnedFd,
    shown: &str,
    name: &str,
    mode: u32,
    gid: Option<u32>,
) -> Result<OwnedFd, Refusal> {
    let created = match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(errno(shown, e)),
    };
    let fd = match fsview::open_dir(parent, name) {
        Ok(fd) => fd,
        Err(Errno::NOTDIR | Errno::LOOP) => {
            return Err(Refusal::refused(format!("{shown} is not a directory")));
        }
        Err(e) => return Err(errno(shown, e)),
    };
    let want_gid = gid.unwrap_or(h.root_gid);
    if created {
        if gid.is_some() {
            rustix::fs::fchown(&fd, None, Some(Gid::from_raw(want_gid)))
                .map_err(|e| errno(shown, e))?;
        }
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(|e| errno(shown, e))?;
    }
    let m = fsview::meta(&fd).map_err(|e| errno(shown, e))?;
    if m.kind != Kind::Directory || m.uid != h.root_uid || m.gid != want_gid || m.perm != mode {
        return Err(Refusal::refused(format!(
            "{shown} is not a root-owned {mode:o} directory of gid {want_gid} (uid {}, gid {}, mode {:o})",
            m.uid, m.gid, m.perm
        )));
    }
    Ok(fd)
}

/// `/run/nv-stx/helper/dev-dump`, root 0711: the writer's account may open its own request file, never list.
fn request_dir(h: &Host) -> Result<OwnedFd, Refusal> {
    let helper = fsview::open_dir(&h.root, HELPER_REL).map_err(|e| errno(HELPER_REL, e))?;
    root_dir(
        h,
        &helper,
        dd::DEV_DUMP_REQUEST_DIR,
        REQUEST_DIR_NAME,
        0o711,
        None,
    )
}

/// `/var/lib/nv-stx/dev` (root 0755) and its `dumps` (root `nvstx-agent` 0751: the writer's account may reach its
/// capture directory, never list).
fn dumps_dir(h: &Host, agent_gid: u32) -> Result<OwnedFd, Refusal> {
    let state = fsview::open_dir(&h.root, STATE_REL).map_err(|e| errno(STATE_REL, e))?;
    let dev = root_dir(h, &state, dd::DEV_DIR, DEV_NAME, 0o755, None)?;
    root_dir(
        h,
        &dev,
        dd::DEV_DUMPS_DIR,
        DUMPS_NAME,
        0o751,
        Some(agent_gid),
    )
}

/// A regular file of root's, mode exactly `perm`, beneath `dir`.
fn root_file(h: &Host, dir: &OwnedFd, name: &str, perm: u32) -> Result<OwnedFd, Refusal> {
    let fd = fsview::open_file(dir, name).map_err(|e| errno(name, e))?;
    let m = fsview::meta(&fd).map_err(|e| errno(name, e))?;
    if m.kind != Kind::Regular || m.uid != h.root_uid || m.perm != perm {
        return Err(Refusal::refused(format!(
            "dev_dump: {name} is not a root {perm:o} regular file (uid {}, mode {:o})",
            m.uid, m.perm
        )));
    }
    Ok(fd)
}

/// The largest core the writer can write: its headers for [`MAX_SEGMENTS`] mappings and the note, page-aligned, then
/// [`MAX_CORE_BYTES`] of memory. A longer file grew after the writer (a handle the account still held): refused.
pub(crate) const MAX_CORE_FILE: u64 =
    (EHDR + PHDR * (MAX_SEGMENTS as u64 + 1) + NOTE).div_ceil(PAGE) * PAGE + MAX_CORE_BYTES;
// the agent's `dev.dumps.fetch` bound covers every core the writer can write
const _: () = assert!(MAX_CORE_FILE <= dd::MAX_CORE_FILE_BYTES);

/// Step 8, after [`seal`]: the label (root 0440, checked, naming exactly the request's capture, instance,
/// installation, session, epoch and release) and the core's (root 0440) size and SHA-256, at most [`MAX_CORE_FILE`].
fn report(h: &Host, dir: &OwnedFd, want: &DevDumpRequest) -> Result<String, Refusal> {
    let capture = want.capture_id;
    let label_name = dd::label_name(capture);
    let fd = root_file(h, dir, &label_name, 0o440)?;
    let bytes = fsview::read_bounded(
        fd.try_clone()
            .map_err(|e| Refusal::transient(format!("{label_name}: {e}")))?,
        MAX_FILE_BYTES,
    )
    .map_err(|e| errno(&label_name, e))?;
    let label = CaptureLabel::parse(&bytes)
        .map_err(|e| Refusal::refused(format!("dev_dump: {label_name}: {e}")))?;
    if label.capture_id != capture
        || label.instance != want.instance
        || label.installation_id != want.installation_id
        || label.session != want.session
        || label.development_epoch != want.development_epoch
        || label.release != want.release
    {
        return Err(Refusal::refused(format!(
            "dev_dump: {label_name} does not name the requested capture, instance, installation, session, epoch and release"
        )));
    }
    let core_name = dd::core_name(capture);
    let mut core = File::from(root_file(h, dir, &core_name, 0o440)?);
    let mut hasher = Hasher::new();
    let mut size: u64 = 0;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = core
            .read(&mut buf)
            .map_err(|e| Refusal::transient(format!("{core_name}: {}", e.kind())))?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
        size = size.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if size > MAX_CORE_FILE {
            return Err(Refusal::refused(format!(
                "dev_dump: {core_name} is longer than the writer can write ({MAX_CORE_FILE} bytes)"
            )));
        }
    }
    let r = DumpReport {
        capture_id: capture,
        size,
        sha256: hasher.finish(),
        truncated_bytes: label.truncated_bytes,
        unreadable_segments: label.unreadable_segments,
    };
    tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core",
        f.capture_id = %capture, f.unit = %dd::provider_service(label.instance), f.size = r.size,
        f.truncated_bytes = r.truncated_bytes, f.unreadable_segments = r.unreadable_segments,
        "dev_dump: capture written");
    Ok(r.to_detail())
}

/// Step 8 of a profile, after [`seal`]: the helper writes the profile's label itself (root `nvstx-agent` 0440, into the
/// sealed directory: the account never writes it), then reads the profile back (root 0440, at least one byte and at
/// most [`dd::MAX_PROFILE_FILE_BYTES`]) for its size and SHA-256.
fn report_profile(
    h: &Host,
    dir: &OwnedFd,
    want: &DevDumpRequest,
    spec: dd::ProfileSpec,
    pid: u32,
    agent_gid: u32,
) -> Result<String, Refusal> {
    let capture = want.capture_id;
    let label = dd::ProfileLabel {
        capture_id: capture,
        session: want.session,
        development_epoch: want.development_epoch,
        instance: want.instance,
        installation_id: want.installation_id,
        release: want.release,
        pid,
        spec,
    };
    queue::write_atomic(
        dir,
        &dd::label_name(capture),
        &label.to_json(),
        0o440,
        Some(agent_gid),
    )?;
    let name = dd::profile_name(capture);
    let mut f = File::from(root_file(h, dir, &name, 0o440)?);
    let mut hasher = Hasher::new();
    let mut size: u64 = 0;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| Refusal::transient(format!("{name}: {}", e.kind())))?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
        size = size.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if size > dd::MAX_PROFILE_FILE_BYTES {
            return Err(Refusal::refused(format!(
                "dev_profile: {name} is longer than the writer can write ({} bytes)",
                dd::MAX_PROFILE_FILE_BYTES
            )));
        }
    }
    if size == 0 {
        return Err(Refusal::refused(format!("dev_profile: {name} is empty")));
    }
    let r = dd::ProfileReport {
        capture_id: capture,
        size,
        sha256: hasher.finish(),
        spec,
    };
    tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core",
        f.capture_id = %capture, f.unit = %dd::provider_service(want.instance), f.size = r.size,
        f.seconds = spec.seconds(), f.hz = spec.hz(), "dev_profile: profile written");
    Ok(r.to_detail())
}

// ------------------------------------------------------------------------------------------------- the writer

/// The `/proc` the writer reads, injectable for tests: every file it opens beneath it is recorded, so a test can prove
/// a refused target was never touched.
pub(crate) struct ProcRoot {
    root: PathBuf,
    opened: RefCell<Vec<String>>,
}

impl ProcRoot {
    /// `root` (`/proc` in production).
    pub(crate) fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            opened: RefCell::new(Vec::new()),
        }
    }

    /// Every path opened beneath the root, relative, in order.
    #[cfg(test)]
    pub(crate) fn opened(&self) -> Vec<String> {
        self.opened.borrow().clone()
    }

    fn path(&self, pid: u32, rel: &str) -> PathBuf {
        let rel = format!("{pid}/{rel}");
        self.opened.borrow_mut().push(rel.clone());
        self.root.join(rel)
    }

    fn open(&self, pid: u32, rel: &str) -> std::io::Result<File> {
        File::open(self.path(pid, rel))
    }

    fn read(&self, pid: u32, rel: &str, limit: u64) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.open(pid, rel)?.take(limit).read_to_end(&mut out)?;
        Ok(out)
    }

    fn list(&self, pid: u32, rel: &str) -> std::io::Result<std::fs::ReadDir> {
        std::fs::read_dir(self.path(pid, rel))
    }
}

/// Where the writer reads its request and writes its files.
pub(crate) struct WriterPaths {
    /// `/run/nv-stx/helper/dev-dump`.
    pub(crate) requests: PathBuf,
    /// The capture directory `/var/lib/nv-stx/dev/dumps/<capture>` (the only path the writer unit may write).
    pub(crate) dumps: PathBuf,
    /// The uid the request file must belong to (0 on a card).
    pub(crate) root_uid: u32,
}

/// One mapping of `/proc/<pid>/maps`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mapping {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) exec: bool,
    pub(crate) path: String,
}

/// Parses `/proc/<pid>/maps` text: `start-end perms offset dev inode [path]`; a malformed line is skipped.
pub(crate) fn parse_maps(text: &str) -> Vec<Mapping> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.splitn(6, ' ');
            let range = f.next()?;
            let perms = f.next()?.as_bytes();
            let (_off, _dev, _ino) = (f.next()?, f.next()?, f.next()?);
            let path = f.next().unwrap_or("").trim_start().to_owned();
            let (s, e) = range.split_once('-')?;
            let start = u64::from_str_radix(s, 16).ok()?;
            let end = u64::from_str_radix(e, 16).ok()?;
            (start < end && perms.len() == 4).then(|| Mapping {
                start,
                end,
                read: perms.first() == Some(&b'r'),
                write: perms.get(1) == Some(&b'w'),
                exec: perms.get(2) == Some(&b'x'),
                path,
            })
        })
        .collect()
}

/// Whether the core carries mapping `m`: readable, not a kernel page (`[vvar]`, `[vvar_vclock]`, `[vsyscall]`) and
/// not a device or I/O mapping (a `/dev/` path).
pub(crate) fn chosen(m: &Mapping) -> bool {
    m.read
        && !matches!(m.path.as_str(), "[vvar]" | "[vvar_vclock]" | "[vsyscall]")
        && !m.path.starts_with("/dev/")
}

/// What one core holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CoreSummary {
    /// The mappings it carries, one `PT_LOAD` each, in order: `(start, end)`.
    pub(crate) segments: Vec<(u64, u64)>,
    /// Readable bytes the cap left out.
    pub(crate) truncated_bytes: u64,
    /// Mappings whose read failed or came back empty (left empty).
    pub(crate) unreadable_segments: u64,
}

/// The most mappings one core carries (`e_phnum` is a u16 and `0xffff` is `PN_XNUM`); more are left out and counted.
const MAX_SEGMENTS: usize = 65_000;
const EHDR: u64 = 64;
const PHDR: u64 = 56;
/// `NT_PRPSINFO`'s descriptor on x86_64 and aarch64 (`struct elf_prpsinfo`).
const PRPSINFO: usize = 136;
/// The note: 12-byte header, `"CORE\0"` padded to 8, the descriptor.
const NOTE: u64 = 12 + 8 + 136;
const PAGE: u64 = 4096;
const CHUNK: usize = 1 << 20;

#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = 62;
#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = 183;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const MACHINE: u16 = 0;

#[cfg(target_endian = "little")]
const DATA: u8 = 1;
#[cfg(target_endian = "big")]
const DATA: u8 = 2;

/// `NT_PRPSINFO`'s descriptor from `/proc/<pid>/{stat,cmdline}` (uid and gid 0); a file that cannot be read leaves its fields 0.
fn prpsinfo(proc: &ProcRoot, pid: u32) -> [u8; PRPSINFO] {
    let mut d = [0u8; PRPSINFO];
    let put = |d: &mut [u8; PRPSINFO], at: usize, b: &[u8]| {
        if let Some(dst) = d.get_mut(at..at.saturating_add(b.len())) {
            dst.copy_from_slice(b);
        }
    };
    let stat = proc
        .read(pid, "stat", 4096)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    // `pid (comm) state ppid pgrp session …`; comm may hold spaces and parentheses, so split at the last ')'
    if let Some((head, tail)) = stat.rsplit_once(')') {
        let comm = head.split_once('(').map_or("", |(_, c)| c);
        let mut fname = [0u8; 16];
        for (o, b) in fname.iter_mut().take(15).zip(comm.bytes()) {
            *o = b;
        }
        put(&mut d, 40, &fname);
        let f: Vec<&str> = tail.split_whitespace().collect();
        let state = f.first().and_then(|s| s.bytes().next()).unwrap_or(b'?');
        put(&mut d, 1, &[state]);
        let num = |i: usize| f.get(i).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
        put(&mut d, 24, &i32::try_from(pid).unwrap_or(0).to_ne_bytes());
        put(&mut d, 28, &num(1).to_ne_bytes());
        put(&mut d, 32, &num(2).to_ne_bytes());
        put(&mut d, 36, &num(3).to_ne_bytes());
        // field 19 (nice) is index 16 after the state
        let nice = num(16).clamp(-128, 127);
        put(
            &mut d,
            3,
            &[i8::try_from(nice).unwrap_or(0).to_ne_bytes()[0]],
        );
    }
    // pr_uid and pr_gid (offsets 16 and 20) stay 0: SEAM-13 INV-ID-58 reads uids only through
    // nv_stx_net::proc_ids, and the target's account is the writer's own (the label and the journal name it)
    if let Ok(cmd) = proc.read(pid, "cmdline", 80) {
        let mut args = [0u8; 80];
        for (o, b) in args.iter_mut().take(79).zip(cmd.iter()) {
            *o = if *b == 0 { b' ' } else { *b };
        }
        put(&mut d, 56, &args);
    }
    d
}

fn ehdr(phnum: u16) -> Vec<u8> {
    let mut h = Vec::with_capacity(64);
    h.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, DATA, 1, 0]);
    h.extend_from_slice(&[0u8; 8]);
    h.extend_from_slice(&4u16.to_ne_bytes()); // ET_CORE
    h.extend_from_slice(&MACHINE.to_ne_bytes());
    h.extend_from_slice(&1u32.to_ne_bytes());
    h.extend_from_slice(&0u64.to_ne_bytes()); // e_entry
    h.extend_from_slice(&EHDR.to_ne_bytes()); // e_phoff
    h.extend_from_slice(&0u64.to_ne_bytes()); // e_shoff
    h.extend_from_slice(&0u32.to_ne_bytes()); // e_flags
    h.extend_from_slice(&64u16.to_ne_bytes());
    h.extend_from_slice(&56u16.to_ne_bytes());
    h.extend_from_slice(&phnum.to_ne_bytes());
    h.extend_from_slice(&[0u8; 6]); // e_shentsize, e_shnum, e_shstrndx
    h
}

#[allow(clippy::too_many_arguments)]
fn phdr(
    p_type: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(56);
    p.extend_from_slice(&p_type.to_ne_bytes());
    p.extend_from_slice(&flags.to_ne_bytes());
    p.extend_from_slice(&offset.to_ne_bytes());
    p.extend_from_slice(&vaddr.to_ne_bytes());
    p.extend_from_slice(&0u64.to_ne_bytes());
    p.extend_from_slice(&filesz.to_ne_bytes());
    p.extend_from_slice(&memsz.to_ne_bytes());
    p.extend_from_slice(&align.to_ne_bytes());
    p
}

fn io(what: &str, e: &std::io::Error) -> Refusal {
    Refusal::transient(format!("{what}: {}", e.kind()))
}

/// Reads `m` from `mem` into `out` at `at`: `Ok(Some(n))` with the bytes written (at most `want`), `Ok(None)` when a
/// read failed or came back empty (the caller leaves the segment empty), `Err` only for a write of `out`.
fn copy_segment(
    mem: &mut File,
    out: &mut File,
    m: &Mapping,
    at: u64,
    want: u64,
) -> Result<Option<u64>, Refusal> {
    let mut buf = vec![0u8; CHUNK];
    let mut done: u64 = 0;
    out.seek(SeekFrom::Start(at))
        .map_err(|e| io("the core", &e))?;
    while done < want {
        let n = usize::try_from((want - done).min(CHUNK as u64)).unwrap_or(CHUNK);
        let Some(slice) = buf.get_mut(..n) else {
            return Ok(None);
        };
        if mem
            .seek(SeekFrom::Start(m.start.saturating_add(done)))
            .is_err()
        {
            return Ok(None);
        }
        let got = match mem.read(slice) {
            Ok(0) | Err(_) => return Ok(None),
            Ok(g) => g,
        };
        out.write_all(slice.get(..got).unwrap_or_default())
            .map_err(|e| io("the core", &e))?;
        done = done.saturating_add(u64::try_from(got).unwrap_or(0));
    }
    Ok(Some(done))
}

/// Writes the ELF core of process `pid` to `out` (module doc), at most `cap` bytes of memory.
pub(crate) fn write_core(
    proc: &ProcRoot,
    pid: u32,
    out: &mut File,
    cap: u64,
) -> Result<CoreSummary, Refusal> {
    let maps = proc
        .read(pid, "maps", 16 << 20)
        .map_err(|e| io("/proc/<pid>/maps", &e))?;
    let maps = String::from_utf8_lossy(&maps);
    let all: Vec<Mapping> = parse_maps(&maps).into_iter().filter(chosen).collect();
    let mut summary = CoreSummary::default();
    let (take, over) = all.split_at(all.len().min(MAX_SEGMENTS));
    for m in over {
        summary.truncated_bytes = summary.truncated_bytes.saturating_add(m.end - m.start);
    }
    let phnum = u16::try_from(take.len().saturating_add(1)).unwrap_or(u16::MAX);
    let note_off = EHDR.saturating_add(PHDR.saturating_mul(u64::from(phnum)));
    let data_off = note_off
        .saturating_add(NOTE)
        .div_ceil(PAGE)
        .saturating_mul(PAGE);
    let mut mem = proc.open(pid, "mem").ok();
    let mut at = data_off;
    let mut written: u64 = 0;
    let mut phdrs = Vec::with_capacity(take.len());
    for m in take {
        let size = m.end - m.start;
        let want = size.min(cap.saturating_sub(written));
        let mut filesz = 0;
        if want > 0 {
            match mem.as_mut() {
                Some(f) => match copy_segment(f, out, m, at, want)? {
                    Some(n) => filesz = n,
                    None => {
                        // a failed or empty read leaves the segment empty: cut back what it wrote
                        out.set_len(at).map_err(|e| io("the core", &e))?;
                        summary.unreadable_segments = summary.unreadable_segments.saturating_add(1);
                    }
                },
                None => summary.unreadable_segments = summary.unreadable_segments.saturating_add(1),
            }
        }
        if want < size {
            summary.truncated_bytes = summary.truncated_bytes.saturating_add(size - want);
        }
        let flags = (u32::from(m.read) << 2) | (u32::from(m.write) << 1) | u32::from(m.exec);
        phdrs.push(phdr(1, flags, at, m.start, filesz, size, PAGE));
        at = at.saturating_add(filesz);
        written = written.saturating_add(filesz);
        summary.segments.push((m.start, m.end));
    }
    let mut head = ehdr(phnum);
    head.extend(phdr(4, 0, note_off, 0, NOTE, 0, 4));
    for p in phdrs {
        head.extend(p);
    }
    head.extend_from_slice(&5u32.to_ne_bytes());
    head.extend_from_slice(&u32::try_from(PRPSINFO).unwrap_or(0).to_ne_bytes());
    head.extend_from_slice(&3u32.to_ne_bytes()); // NT_PRPSINFO
    head.extend_from_slice(b"CORE\0\0\0\0");
    head.extend_from_slice(&prpsinfo(proc, pid));
    // the data starts at data_off: the header always fits before it, and the gap stays zero
    if out.metadata().map_err(|e| io("the core", &e))?.len() < data_off {
        out.set_len(data_off).map_err(|e| io("the core", &e))?;
    }
    out.seek(SeekFrom::Start(0))
        .map_err(|e| io("the core", &e))?;
    out.write_all(&head).map_err(|e| io("the core", &e))?;
    out.sync_all().map_err(|e| io("the core", &e))?;
    Ok(summary)
}

/// Each thread's stack and program counter from `/proc/<pid>/task/<tid>/syscall` (no ptrace): the last two fields of a
/// thread blocked in or out of a system call; `running` gives none. At most [`MAX_LABEL_THREADS`].
fn threads(proc: &ProcRoot, pid: u32) -> Vec<ThreadRegs> {
    let mut tids: Vec<u32> = proc
        .list(pid, "task")
        .map(|d| {
            d.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    tids.sort_unstable();
    tids.truncate(MAX_LABEL_THREADS);
    tids.into_iter()
        .map(|tid| {
            let text = proc
                .read(pid, &format!("task/{tid}/syscall"), 512)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            let f: Vec<&str> = text.split_whitespace().collect();
            let hex = |s: Option<&&str>| {
                s.and_then(|v| v.strip_prefix("0x"))
                    .and_then(|v| u64::from_str_radix(v, 16).ok())
            };
            let (sp, pc) = if f.len() >= 3 {
                (hex(f.get(f.len() - 2)), hex(f.last()))
            } else {
                (None, None)
            };
            ThreadRegs { tid, sp, pc }
        })
        .collect()
}

/// The GNU build ID (`NT_GNU_BUILD_ID` in a `PT_NOTE`) of the ELF64 file `f`, if it has one.
pub(crate) fn build_id(f: &mut File) -> Option<String> {
    let mut head = [0u8; 64];
    f.read_exact(&mut head).ok()?;
    if head.get(..4)? != b"\x7fELF" || head.get(4)? != &2 {
        return None;
    }
    let u16_at = |b: &[u8], o: usize| Some(u16::from_ne_bytes(b.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |b: &[u8], o: usize| Some(u32::from_ne_bytes(b.get(o..o + 4)?.try_into().ok()?));
    let u64_at = |b: &[u8], o: usize| Some(u64::from_ne_bytes(b.get(o..o + 8)?.try_into().ok()?));
    let phoff = u64_at(&head, 32)?;
    let phentsize = u64::from(u16_at(&head, 54)?);
    let phnum = u16_at(&head, 56)?;
    for i in 0..u64::from(phnum.min(256)) {
        let mut p = [0u8; 56];
        f.seek(SeekFrom::Start(
            phoff.checked_add(i.checked_mul(phentsize)?)?,
        ))
        .ok()?;
        f.read_exact(&mut p).ok()?;
        if u32_at(&p, 0)? != 4 {
            continue;
        }
        let (off, size) = (u64_at(&p, 8)?, u64_at(&p, 32)?.min(64 << 10));
        let mut note = vec![0u8; usize::try_from(size).ok()?];
        f.seek(SeekFrom::Start(off)).ok()?;
        f.read_exact(&mut note).ok()?;
        let mut at = 0usize;
        while at.checked_add(12)? <= note.len() {
            let namesz = usize::try_from(u32_at(&note, at)?).ok()?;
            let descsz = usize::try_from(u32_at(&note, at + 4)?).ok()?;
            let kind = u32_at(&note, at + 8)?;
            let name_at = at + 12;
            let desc_at = name_at.checked_add(namesz.checked_add(3)? & !3)?;
            let next = desc_at.checked_add(descsz.checked_add(3)? & !3)?;
            if kind == 3 && note.get(name_at..name_at.checked_add(namesz)?)? == b"GNU\0" {
                let d = note.get(desc_at..desc_at.checked_add(descsz)?)?;
                return (!d.is_empty() && d.len() <= 64)
                    .then(|| d.iter().map(|b| format!("{b:02x}")).collect());
            }
            at = next;
        }
    }
    None
}

/// The admitted release's digest named by `/proc/<pid>/exe`'s path (`…/releases/<64 hex>/…`), if it names one.
fn release_of_exe(proc: &ProcRoot, pid: u32) -> Option<ArtifactDigest> {
    let target = std::fs::read_link(proc.path(pid, "exe")).ok()?;
    let mut parts = target.iter().map(|p| p.to_str());
    while let Some(p) = parts.next() {
        if p == Some("releases") {
            return format!("sha256:{}", parts.next()??).parse().ok();
        }
    }
    None
}

/// Both writers' first steps (module doc): the request file (root 0640, one capture's, its unit dumpable) and the
/// process's cgroup (still the unit's: the first `/proc` open). Returns the request and its unit.
fn checked_request(
    capture: CaptureId,
    paths: &WriterPaths,
    proc: &ProcRoot,
) -> Result<(DevDumpRequest, String), Refusal> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let req_path = paths.requests.join(dd::request_name(capture));
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0))
        .open(&req_path)
        .map_err(|e| io("the dump request", &e))?;
    let m = f.metadata().map_err(|e| io("the dump request", &e))?;
    if !m.is_file() || m.uid() != paths.root_uid || m.mode() & 0o7777 != 0o640 {
        return Err(Refusal::refused(
            "the dump request is not a root 0640 regular file",
        ));
    }
    let mut bytes = Vec::new();
    f.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io("the dump request", &e))?;
    // the unit-name rules (dumpable_unit) run inside the parse: a key-holding or unmarked unit stops here, before /proc
    let req = DevDumpRequest::parse(&bytes).map_err(|e| Refusal::refused(e.to_string()))?;
    if req.capture_id != capture {
        return Err(Refusal::refused("the dump request names another capture"));
    }
    let unit = req.unit();
    dd::dumpable_unit(&unit).map_err(Refusal::refused)?;
    // the first /proc open: the process must still be the unit's
    let cgroup = proc
        .read(req.pid, "cgroup", 64 << 10)
        .map_err(|e| io("/proc/<pid>/cgroup", &e))?;
    let cgroup = String::from_utf8_lossy(&cgroup);
    let ours = cgroup.lines().any(|l| {
        l.rsplit(':')
            .next()
            .and_then(|p| p.rsplit('/').next())
            .is_some_and(|last| last == unit)
    });
    if !ours {
        return Err(Refusal::refused(
            "the process's cgroup is not the provider unit's (it exited, or its pid was reused)",
        ));
    }
    Ok((req, unit))
}

/// The dump writer (module doc): request file, unit name, cgroup, core, label.
pub(crate) fn run_writer(
    capture: CaptureId,
    paths: &WriterPaths,
    proc: &ProcRoot,
    cap: u64,
) -> Result<CoreSummary, Refusal> {
    use std::os::unix::fs::OpenOptionsExt;
    let (req, unit) = checked_request(capture, paths, proc)?;
    if req.profile.is_some() {
        return Err(Refusal::refused(
            "a profile request reached the dump writer",
        ));
    }
    let core_path = paths.dumps.join(dd::core_name(capture));
    let mut core = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0))
        .open(&core_path)
        .map_err(|e| io("the core", &e))?;
    let summary = write_core(proc, req.pid, &mut core, cap)?;
    let build_id = proc
        .open(req.pid, "exe")
        .ok()
        .and_then(|mut f| build_id(&mut f));
    let label = CaptureLabel {
        capture_id: capture,
        session: req.session,
        development_epoch: req.development_epoch,
        instance: req.instance,
        installation_id: req.installation_id,
        release: req.release.or_else(|| release_of_exe(proc, req.pid)),
        build_id,
        pid: req.pid,
        segments: u64::try_from(summary.segments.len()).unwrap_or(u64::MAX),
        truncated_bytes: summary.truncated_bytes,
        unreadable_segments: summary.unreadable_segments,
        threads: threads(proc, req.pid),
    };
    let tmp = paths
        .dumps
        .join(format!(".{}.tmp", dd::label_name(capture)));
    let _ = std::fs::remove_file(&tmp);
    let mut lf = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| io("the label", &e))?;
    lf.write_all(&label.to_json())
        .and_then(|()| lf.sync_all())
        .map_err(|e| io("the label", &e))?;
    std::fs::rename(&tmp, paths.dumps.join(dd::label_name(capture)))
        .map_err(|e| io("the label", &e))?;
    File::open(&paths.dumps)
        .and_then(|d| d.sync_all())
        .map_err(|e| io("the dumps directory", &e))?;
    tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core",
        f.capture_id = %capture, f.unit = %unit, f.class = dd::CAPTURE_CLASS, f.may_contain_secrets = true,
        f.segments = summary.segments.len(), f.truncated_bytes = summary.truncated_bytes,
        f.unreadable_segments = summary.unreadable_segments, "dev-dump: core and label written");
    Ok(summary)
}

/// `perf`, as linux-tools installs it on the card (17 November slice-0 read: `perf version 6.8.12`).
pub(crate) const PERF: &str = "/usr/bin/perf";

/// The profile's `perf record` arguments for `pid`, `spec` and the output `out` (S2.11 slice 3): frame-pointer call
/// chains only (`--call-graph fp`: no stack memory is copied, unlike `dwarf`), 16 pages per buffer (inside the per-user
/// `perf_event_mlock_kb` without CAP_IPC_LOCK), no build-ID cache (`-N`, `-B`: nothing is written outside `out`), the
/// size cap, and the bounded `sleep` that ends the recording.
pub(crate) fn perf_args(
    pid: u32,
    spec: dd::ProfileSpec,
    out: &std::path::Path,
) -> Vec<std::ffi::OsString> {
    let mut v: Vec<std::ffi::OsString> = [
        "record".to_owned(),
        "-p".to_owned(),
        pid.to_string(),
        "-F".to_owned(),
        spec.hz().to_string(),
        "-g".to_owned(),
        "--call-graph".to_owned(),
        "fp".to_owned(),
        "-m".to_owned(),
        "16".to_owned(),
        "-N".to_owned(),
        "-B".to_owned(),
        // perf's parser needs a unit (B/K/M/G): a bare number is a usage error (exit 129; review H1)
        format!("--max-size={}M", dd::MAX_PROFILE_BYTES >> 20),
        "-o".to_owned(),
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    v.push(out.as_os_str().to_owned());
    v.extend(["--", "/usr/bin/sleep"].map(Into::into));
    v.push(spec.seconds().to_string().into());
    v
}

/// The profile writer (module doc, S2.11 slice 3): the request (which must carry a spec), the unit name and the cgroup
/// as the dump writer checks them, then `perf record` of the process into `<capture>.perf.data`, which must not exist
/// yet. `run` runs perf (the real command in production).
pub(crate) fn run_profile(
    capture: CaptureId,
    paths: &WriterPaths,
    proc: &ProcRoot,
    run: &mut dyn FnMut(&[std::ffi::OsString]) -> std::io::Result<std::process::ExitStatus>,
) -> Result<(), Refusal> {
    let (req, unit) = checked_request(capture, paths, proc)?;
    let Some(spec) = req.profile else {
        return Err(Refusal::refused(
            "a dump request reached the profile writer",
        ));
    };
    let out = paths.dumps.join(dd::profile_name(capture));
    if std::fs::symlink_metadata(&out).is_ok() {
        return Err(Refusal::refused("the profile file already exists"));
    }
    let args = perf_args(req.pid, spec, &out);
    let status = run(&args).map_err(|e| io("perf", &e))?;
    if !status.success() {
        return Err(Refusal::refused(format!("perf record exited {status}")));
    }
    tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core",
        f.capture_id = %capture, f.unit = %unit, f.class = dd::PROFILE_CLASS, f.may_contain_secrets = true,
        f.seconds = spec.seconds(), f.hz = spec.hz(), "dev-profile: profile recorded");
    Ok(())
}

/// The production writers: `/proc`, the card's directories, [`MAX_CORE_BYTES`] or `perf`; the exit status.
pub(crate) fn run_system(writer: Writer, capture: CaptureId) -> u8 {
    let paths = WriterPaths {
        requests: PathBuf::from(dd::DEV_DUMP_REQUEST_DIR),
        dumps: PathBuf::from(dd::DEV_DUMPS_DIR).join(capture.to_string()),
        root_uid: 0,
    };
    let proc = ProcRoot::new("/proc");
    // a writer runs only as the target's account (the helper's runtime drop-in); without it, it would be root
    // SEAM-13 INV-ID-58: the process's uids come only from nv_stx_net::proc_ids::current()
    let run = if effective_uid_is_root(nv_stx_net::proc_ids::current().ok().map(|ids| ids.euid)) {
        Err(Refusal::refused(
            "the dump writer runs as root: its account drop-in is missing",
        ))
    } else {
        match writer {
            Writer::Dump => run_writer(capture, &paths, &proc, MAX_CORE_BYTES).map(|_| ()),
            Writer::Profile => run_profile(capture, &paths, &proc, &mut |args| {
                std::process::Command::new(PERF)
                    .args(args)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .stdin(std::process::Stdio::null())
                    .status()
            }),
        }
    };
    match run {
        Ok(_) => 0,
        Err(r) => {
            tracing::error!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.code = r.code,
                f.transient = r.transient, f.detail = %r.detail, "dev-dump: refused");
            if r.transient { EX_SOFTWARE } else { EX_CONFIG }
        }
    }
}

/// Whether this process's EFFECTIVE uid (`euid`, from `nv_stx_net::proc_ids::current()`) is root. The agent links
/// rustix with `fs` only (Cargo.toml, SEAM-01 0.60: never libc, process or net), so there is no `geteuid` call here.
/// Fails closed: an unread uid (`None`) reads as root, and the writer refuses.
pub(crate) fn effective_uid_is_root(euid: Option<u32>) -> bool {
    euid.is_none_or(|e| e == 0)
}

/// `Path` of the dumps directory beneath a test root (tests only).
#[cfg(test)]
pub(crate) fn dumps_below(root: &std::path::Path) -> PathBuf {
    root.join(STATE_REL).join(DEV_NAME).join(DUMPS_NAME)
}

#[cfg(test)]
#[path = "dev_dump_tests.rs"]
mod tests;
