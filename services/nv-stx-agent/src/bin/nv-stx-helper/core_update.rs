//! `nv-stx-helper core-update --queue /run/nv-stx/updater/queue`: the root core updater's install step (SEAM-19 §3.6
//! queue protocol, §3.16, §3.18; WP-D0-02 (B) part 2b, XO ruling (ii): the updater runs `dpkg`, the agent stays the
//! only verifier).
//!
//! One run takes one request and, in this order:
//! 1. reads `<request_id>.json` from the queue: a regular file owned by `nvstx-agent`, mode 0600, in a directory
//!    root:`nvstx-agent` 0770, opened beneath `/` with no symlink in any component and `O_NONBLOCK`, bounded; then
//!    **consumes the queue before acting on anything**: every entry but a `*.json.tmp` the agent is still writing is
//!    removed beneath the queue's descriptor and the directory is `fsync`ed, also when the directory or the accounts
//!    fail their checks. A request that could not be removed is not acted on. So every run leaves no `*.json` behind
//!    and `nv-stx-updater.path` (`PathExistsGlob=…/*.json`) cannot loop, whatever the run then does (a refusal, a
//!    panic, a kill at the unit's timeout);
//! 2. parses it ([`CoreUpdateRequest`]), refuses an `upgrade_id` the updater journal already holds a step for (one
//!    run per upgrade: the stand-in for the owed done ring, so a re-delivered request never reinstalls), and binds its
//!    manifest to its artifact digest ([`PinnedCoreManifest`]): the agent verified the artifact, and the manifest bytes
//!    must hash to that digest;
//!    It then re-verifies its authority in the agent's host journal, read whole and read-only (S2.3, WP-D1-03 tasks 3
//!    and 5; SEAM-19 §3.18 "U re-verifies digest + epoch"; INV-DEP-13): the persisted development epoch must equal
//!    `expected_development_epoch` (else `DEP_MODE_EPOCH_STALE`: a development core is never installed after the
//!    mode changed), and the frame at `journal_seq` must be the `0x8041` `started` record of this `upgrade_id`, for
//!    this artifact, at that epoch (else `DEP_HELPER_REFUSED`). A journal that cannot be read refuses; nothing
//!    is installed on doubt;
//! 3. reads the `.deb` once, bounded by the manifest's size, from the agent's staged tree
//!    `/var/lib/nv-stx/packages/staged/<artifact>/<payload path>`, under the same open rules;
//! 4. checks those bytes ([`PinnedCoreManifest::check`], SEAM-19 §3.16) and records `accepted` (`0x8042`);
//! 5. writes exactly the checked bytes ([`CheckedCoreDeb::bytes`]) to a fresh 0600 file in
//!    `/var/lib/nv-stx/core-updater/install/`, a root:root 0700 directory, so no other process can replace what `dpkg`
//!    reads; records `installing` (the unsafe boundary, durable before the package manager starts);
//! 6. runs `/usr/bin/dpkg --install <that file>` (no `--force-*`, a fixed environment, stdin `/dev/null`), then
//!    removes the file whatever the result; records `installed` and `restart_requested`;
//! 7. runs `/usr/bin/systemctl daemon-reload` (the new core's unit files take effect), then
//!    `/usr/bin/systemctl restart nv-stx-agent.service`. The new agent proves the loaded digest (§3.18).
//!
//! Every refusal before step 6 leaves the installed core untouched: `dpkg` is not run. A refusal after the request
//! parsed is recorded as `failed` with its `DEP_*` code, and the exit status is typed: 78 refused (never restarted), 70
//! transient.
//! There is no flag: the argv is exactly `core-update --queue /run/nv-stx/updater/queue` (`main.rs`).
//!
//! Owed (not in this step): the §3.6 results file and done ring, and the `dep.updater.*` failpoints (§3.18.3 U5).

use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use nv_stx_config::core_update::{CoreUpdateRequest, MAX_REQUEST_BYTES};
use nv_stx_config::updater_journal::{JOURNAL_DIR, Step, UpdaterProgress, UpdaterStepRecord};
use nv_stx_config::upgrade_record::{CoreUpgradeRecord, StateCode};
use nv_stx_journal::updater::{ReadError, append_step, read_progress};
use nv_stx_package::core_deb::{CheckedCoreDeb, PinnedCoreManifest};
use nv_stx_package::digest::hex;
use nv_stx_package::{ArtifactDigest, Rejection, sha256};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::OperationId;
use rustix::fs::{AtFlags, Dir, Mode, OFlags, fchmod, mkdirat, openat, unlinkat};
use rustix::io::Errno;

use crate::accounts::{self, AgentIds};
use crate::fsview::{self, Kind};
use crate::prepare::{
    ChildError, ChildOutput, ChildStatus, MAX_ACCOUNT_FILE_BYTES, run_bounded_env,
};
use crate::{EX_CONFIG, EX_SOFTWARE};

/// The queue, relative to `/` (SEAM-19 §3.6).
const QUEUE_REL: &str = "run/nv-stx/updater/queue";
/// The agent's staged trees, relative to `/` (SEAM-19 §3.9; the agent's `PRODUCTION_PACKAGES_DIR`).
const STAGED_REL: &str = "var/lib/nv-stx/packages/staged";
/// The updater's directory, relative to `/`: root:`nvstx-agent` 0750 (`JOURNAL_DIR`).
const UPDATER_REL: &str = "var/lib/nv-stx/core-updater";
/// The root-only directory beneath it that holds the file `dpkg` installs.
const INSTALL_DIR: &str = "install";

const DPKG: &str = "/usr/bin/dpkg";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const AGENT_UNIT: &str = "nv-stx-agent.service";
/// `dpkg` needs a `PATH` (it looks up `ldconfig` and friends); fixed, never the caller's.
const CHILD_ENV: [(&str, &str); 1] = [("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")];
const DPKG_TIMEOUT: Duration = Duration::from_secs(180);
const RESTART_TIMEOUT: Duration = Duration::from_secs(90);

const HELPER_REFUSED: &str = "DEP_HELPER_REFUSED";
/// The persisted development epoch is not the request's (SEAM-19 INV-DEP-13).
const MODE_EPOCH_STALE: &str = "DEP_MODE_EPOCH_STALE";
const INSTALL_INCOMPLETE: &str = "DEP_INSTALL_INCOMPLETE";
const ACTIVATION_UNCERTAIN: &str = "DEP_ACTIVATION_UNCERTAIN";
/// A request naming a retired verb (`launch_debugger`, operator ruling q78): unsupported, never the shape refusal.
const UNSUPPORTED: &str = "ERR_UNSUPPORTED";

/// Why a run stopped: a `DEP_*` code (`ERR_UNSUPPORTED` for a retired verb), whether a restart can clear it, and a detail for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) code: &'static str,
    pub(crate) transient: bool,
    pub(crate) detail: String,
}

impl Refusal {
    pub(crate) fn refused(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            transient: false,
            detail: detail.into(),
        }
    }

    pub(crate) fn transient(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            transient: true,
            detail: detail.into(),
        }
    }

    /// The exit status: 70 transient, 78 refused.
    pub(crate) const fn exit(&self) -> u8 {
        if self.transient {
            EX_SOFTWARE
        } else {
            EX_CONFIG
        }
    }
}

impl From<Rejection> for Refusal {
    fn from(r: Rejection) -> Self {
        Self::refused(r.code.as_str(), r.detail)
    }
}

fn errno(code: &'static str, what: &str, e: Errno) -> Refusal {
    Refusal::transient(code, format!("{what}: {e}"))
}

/// The file `dpkg` installs. Only a [`Ports::write_install_file`] makes one, from a [`CheckedCoreDeb`].
#[derive(Debug)]
pub(crate) struct InstallFile {
    path: PathBuf,
    name: String,
}

/// Everything the updater acts through. Production is [`SystemPorts`]; tests fake it.
pub(crate) trait Ports {
    /// Takes the next request and consumes the queue (module doc, step 1): `None` when it held none. An untrusted
    /// queue directory, untrusted accounts or a request that could not be removed is an error; a request file that
    /// broke a rule is a [`Taken`] whose bytes are the refusal. Either way the queue was drained first.
    fn take_request(&mut self) -> Result<Option<Taken>, Refusal>;
    /// The updater journal's progress of `upgrade_id`.
    fn progress(&mut self, upgrade_id: OperationId) -> Result<UpdaterProgress, Refusal>;
    /// Reads the staged file `rel` of `artifact`, at most `size` bytes, under the open rules.
    fn read_staged(
        &mut self,
        artifact: &ArtifactDigest,
        rel: &str,
        size: u64,
    ) -> Result<Vec<u8>, Refusal>;
    /// Appends one `0x8042` record to the updater journal.
    fn append_step(&mut self, node_id: [u8; 16], rec: &UpdaterStepRecord) -> Result<(), Refusal>;
    /// Writes the checked bytes to a fresh root-only file.
    fn write_install_file(&mut self, deb: &CheckedCoreDeb) -> Result<InstallFile, Refusal>;
    /// Removes it.
    fn remove_install_file(&mut self, file: &InstallFile);
    /// `dpkg --install` of the file.
    fn dpkg_install(&mut self, file: &InstallFile) -> Result<ChildStatus, Refusal>;
    /// What the agent's host journal says about a request: its persisted development epoch and the frame at
    /// `journal_seq` if that frame is a `0x8041` record.
    fn authority(&mut self, journal_seq: u64) -> Result<Authority, Refusal>;
    /// `systemctl daemon-reload`.
    fn daemon_reload(&mut self) -> Result<ChildStatus, Refusal>;
    /// `systemctl restart nv-stx-agent.service`.
    fn restart_agent(&mut self) -> Result<ChildStatus, Refusal>;
}

/// The host journal's word on one request ([`Ports::authority`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Authority {
    /// The persisted development epoch (SEAM-19 §3.21 floor reading of `0x8050`).
    pub(crate) epoch: DevelopmentEpoch,
    /// The `0x8041` record committed at the request's `journal_seq`, if that frame is one.
    pub(crate) at_seq: Option<CoreUpgradeRecord>,
}

/// The request is still authorized (module doc, step 2): the persisted epoch is the request's, and the frame at
/// `journal_seq` is this upgrade's `started` record for this artifact at that epoch.
pub(crate) fn check_authority(req: &CoreUpdateRequest, a: &Authority) -> Result<(), Refusal> {
    // SEAM-19 INV-DEP-13: a request of another development epoch never installs, whatever it carries
    if a.epoch != req.expected_development_epoch {
        return Err(Refusal::refused(
            MODE_EPOCH_STALE,
            format!(
                "expected_development_epoch {} is not the persisted epoch {}",
                req.expected_development_epoch.get(),
                a.epoch.get()
            ),
        ));
    }
    let Some(r) = &a.at_seq else {
        return Err(Refusal::refused(
            HELPER_REFUSED,
            format!(
                "journal_seq {} names no 0x8041 core-upgrade record",
                req.journal_seq
            ),
        ));
    };
    let mismatch = if r.upgrade_id != req.upgrade_id {
        Some("another upgrade")
    } else if r.state != StateCode::Started {
        Some("a record that is not `started`")
    } else if r.to_digest != req.artifact.0 {
        Some("another artifact")
    } else if r.expected_development_epoch.get() != req.expected_development_epoch.get() {
        Some("another development epoch")
    } else {
        None
    };
    match mismatch {
        None => Ok(()),
        Some(what) => Err(Refusal::refused(
            HELPER_REFUSED,
            format!(
                "journal_seq {} names {what}: it does not authorize upgrade {}",
                req.journal_seq, req.upgrade_id
            ),
        )),
    }
}

/// One request file: its name and, if it met every rule, its bytes.
#[derive(Debug)]
pub(crate) struct Taken {
    pub(crate) name: String,
    pub(crate) bytes: Result<Vec<u8>, Refusal>,
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Done {
    /// The queue held no request.
    Idle,
    /// The core was installed and the agent restarted.
    Installed,
}

/// One run: take a request (the queue is consumed first), then act on it.
pub(crate) fn core_update(p: &mut dyn Ports) -> Result<Done, Refusal> {
    let Some(Taken { name, bytes }) = p.take_request()? else {
        return Ok(Done::Idle);
    };
    bytes
        .and_then(|raw| handle(p, &name, &raw))
        .map(|()| Done::Installed)
}

fn handle(p: &mut dyn Ports, name: &str, raw: &[u8]) -> Result<(), Refusal> {
    let req = CoreUpdateRequest::parse(raw).map_err(|e| {
        let code = if e.is_retired_verb() {
            UNSUPPORTED
        } else {
            HELPER_REFUSED
        };
        Refusal::refused(code, e.to_string())
    })?;
    if req.file_name() != name {
        return Err(Refusal::refused(
            HELPER_REFUSED,
            "the request file is not named <request_id>.json",
        ));
    }
    // one run per upgrade: any recorded step means this upgrade already ran (and a step after `failed` would be
    // refused by the fold anyway), so a re-delivered request never runs dpkg again; nothing is recorded for it
    let progress = p.progress(req.upgrade_id)?;
    if let Some(step) = progress.last_step {
        return Err(Refusal::refused(
            HELPER_REFUSED,
            format!(
                "upgrade {} already ran in the updater (last step {})",
                req.upgrade_id,
                step.name()
            ),
        ));
    }
    let node = *req.node_id.as_bytes();
    let rec = |step: Step, code: Option<&str>| UpdaterStepRecord {
        upgrade_id: req.upgrade_id,
        request_id: req.request_id,
        step,
        to_digest: req.artifact.0,
        dep_code: code.map(str::to_owned),
    };
    let result = install(p, &req, node, &rec);
    if let Err(r) = &result
        && let Err(e) = p.append_step(node, &rec(Step::Failed, Some(r.code)))
    {
        tracing::error!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.code = e.code,
            f.detail = %e.detail, "core-update: the failed step could not be recorded");
    }
    result
}

fn install(
    p: &mut dyn Ports,
    req: &CoreUpdateRequest,
    node: [u8; 16],
    rec: &dyn Fn(Step, Option<&str>) -> UpdaterStepRecord,
) -> Result<(), Refusal> {
    let pinned = PinnedCoreManifest::open(&req.manifest, &req.artifact)?;
    // S2.3 task 5, the root side: the epoch and the authorizing record are re-read here, after the agent's checks
    let authority = p.authority(req.journal_seq)?;
    check_authority(req, &authority)?;
    let (path, size) = pinned.payload()?;
    let deb = p.read_staged(&req.artifact, path, size)?;
    // XO ruling (ii) condition 2: the bytes checked here are the bytes written below; nothing is read again
    let checked = pinned.check(deb)?;
    p.append_step(node, &rec(Step::Accepted, None))?;
    let file = p.write_install_file(&checked)?;
    let ran = p
        .append_step(node, &rec(Step::Installing, None))
        .and_then(|()| p.dpkg_install(&file));
    p.remove_install_file(&file);
    match ran? {
        ChildStatus::Exited(0) => {}
        // dpkg's 2: its lock, its database or the command line, before anything is unpacked
        ChildStatus::Exited(2) => {
            return Err(Refusal::transient(
                INSTALL_INCOMPLETE,
                "dpkg exited 2 (lock, database or usage)",
            ));
        }
        other => {
            return Err(Refusal::refused(
                INSTALL_INCOMPLETE,
                format!("dpkg ended {other:?}"),
            ));
        }
    }
    p.append_step(node, &rec(Step::Installed, None))?;
    p.append_step(node, &rec(Step::RestartRequested, None))?;
    // the new core's unit files take effect before the restart (S2.3 gap G4)
    match p.daemon_reload()? {
        ChildStatus::Exited(0) => {}
        other => {
            return Err(Refusal::transient(
                ACTIVATION_UNCERTAIN,
                format!("systemctl daemon-reload ended {other:?}"),
            ));
        }
    }
    match p.restart_agent()? {
        ChildStatus::Exited(0) => Ok(()),
        other => Err(Refusal::transient(
            ACTIVATION_UNCERTAIN,
            format!("systemctl restart ended {other:?}"),
        )),
    }
}

/// `rel` is a plain relative path: no empty, `.` or `..` component, not absolute, no NUL.
fn plain_relative(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\0')
        && rel
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// The on-disk owners the rules name (tests: this process's uid and gid stand for root and the agent).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owners {
    pub(crate) root_uid: u32,
    pub(crate) root_gid: u32,
    pub(crate) agent: AgentIds,
}

/// The real filesystem beneath `root` (`/` in production), the real journal and the real children.
pub(crate) struct SystemPorts {
    root: OwnedFd,
    root_path: PathBuf,
    root_uid: u32,
    root_gid: u32,
    /// The agent's account, or why it could not be trusted: the queue is drained either way.
    agent: Result<AgentIds, Refusal>,
    install_dir: Option<OwnedFd>,
    /// Whether the journal, `dpkg` and `systemctl` are the real ones (off in the filesystem tests).
    live: bool,
    /// The host journal's answer when not `live` (a filesystem test sets it; `None` refuses).
    stub_authority: Option<Authority>,
}

impl SystemPorts {
    /// The only production constructor: `/`, root as uid and gid 0, the agent as its account says.
    pub(crate) fn system() -> Result<Self, Refusal> {
        let root = rustix::fs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| errno(HELPER_REFUSED, "open /", e))?;
        let agent = agent_ids(&root, 0);
        Ok(Self {
            root,
            root_path: PathBuf::from("/"),
            root_uid: 0,
            root_gid: 0,
            agent,
            install_dir: None,
            live: true,
            stub_authority: None,
        })
    }

    /// A test directory as `/`, with the given owners; the journal and children are not touched.
    #[cfg(test)]
    pub(crate) fn for_test(root: OwnedFd, root_path: PathBuf, owners: Owners) -> Self {
        Self {
            root,
            root_path,
            root_uid: owners.root_uid,
            root_gid: owners.root_gid,
            agent: Ok(owners.agent),
            install_dir: None,
            live: false,
            stub_authority: None,
        }
    }

    /// The host journal's answer this test's runs read (the journal itself is not touched when not `live`).
    #[cfg(test)]
    pub(crate) fn with_authority(mut self, a: Authority) -> Self {
        self.stub_authority = Some(a);
        self
    }
}

/// Removes one queue entry beneath the queue's descriptor: a file or symlink itself (never its target), an empty
/// directory; a non-empty directory is refused and left.
fn remove_entry(dir: &OwnedFd, name: &str) -> Result<(), Refusal> {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(Errno::ISDIR | Errno::PERM) => match unlinkat(dir, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(errno(HELPER_REFUSED, "a queue directory entry", e)),
        },
        Err(e) => Err(errno(HELPER_REFUSED, "a queue entry", e)),
    }
}

/// [`remove_entry`] for a name that is not UTF-8; failures are logged.
fn drain_raw(dir: &OwnedFd, name: &std::ffi::CStr) {
    let r = unlinkat(dir, name, AtFlags::empty()).or_else(|e| {
        if e == Errno::ISDIR || e == Errno::PERM {
            unlinkat(dir, name, AtFlags::REMOVEDIR)
        } else {
            Err(e)
        }
    });
    if let Err(e) = r
        && e != Errno::NOENT
    {
        tracing::error!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.errno = %e,
            "core-update: a queue entry could not be removed");
    }
}

/// `nvstx-agent`'s uid and gid from `/etc/passwd` and `/etc/group` (root-owned, not group- or other-writable).
fn agent_ids(root: &OwnedFd, root_uid: u32) -> Result<AgentIds, Refusal> {
    let read = |rel: &str| -> Result<String, Refusal> {
        let fd = fsview::open_file(root, rel).map_err(|e| errno(HELPER_REFUSED, rel, e))?;
        let m = fsview::meta(&fd).map_err(|e| errno(HELPER_REFUSED, rel, e))?;
        if m.kind != Kind::Regular
            || m.uid != root_uid
            || m.group_writable()
            || m.other_writable()
            || m.size > MAX_ACCOUNT_FILE_BYTES
        {
            return Err(Refusal::refused(
                HELPER_REFUSED,
                format!("/{rel} is not trusted"),
            ));
        }
        let b = fsview::read_bounded(fd, MAX_ACCOUNT_FILE_BYTES)
            .map_err(|e| errno(HELPER_REFUSED, rel, e))?;
        String::from_utf8(b)
            .map_err(|_| Refusal::refused(HELPER_REFUSED, format!("/{rel} is not UTF-8")))
    };
    let passwd = accounts::parse_passwd(&read("etc/passwd")?)
        .map_err(|e| Refusal::refused(HELPER_REFUSED, e.rule))?;
    let group = accounts::parse_group(&read("etc/group")?)
        .map_err(|e| Refusal::refused(HELPER_REFUSED, e.rule))?;
    accounts::check(&passwd, &group).map_err(|e| Refusal::refused(HELPER_REFUSED, e.rule))
}

/// One request file beneath the queue directory: a regular file of the agent's, 0600, bounded.
fn read_request(dir: &OwnedFd, name: &str, agent_uid: u32) -> Result<Vec<u8>, Refusal> {
    let refused = |d: String| Refusal::refused(HELPER_REFUSED, d);
    let fd = match fsview::open_file(dir, name) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Err(refused("the request is a symlink".into())),
        Err(e) => return Err(errno(HELPER_REFUSED, "the request", e)),
    };
    let m = fsview::meta(&fd).map_err(|e| errno(HELPER_REFUSED, "the request", e))?;
    if m.kind != Kind::Regular || m.uid != agent_uid || m.perm != 0o600 {
        return Err(refused(format!(
            "the request is not a regular nvstx-agent 0600 file (uid {}, mode {:o})",
            m.uid, m.perm
        )));
    }
    if m.size > MAX_REQUEST_BYTES {
        return Err(refused(
            "the request is larger than a request can be".into(),
        ));
    }
    let bytes = fsview::read_bounded(fd, MAX_REQUEST_BYTES)
        .map_err(|e| errno(HELPER_REFUSED, "the request", e))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_REQUEST_BYTES) {
        return Err(refused(
            "the request is larger than a request can be".into(),
        ));
    }
    Ok(bytes)
}

fn child(
    code: &'static str,
    what: &str,
    r: Result<ChildOutput, ChildError>,
) -> Result<ChildStatus, Refusal> {
    match r {
        Ok(out) => Ok(out.status),
        Err(e) => Err(Refusal::transient(code, format!("{what}: {e:?}"))),
    }
}

impl Ports for SystemPorts {
    fn take_request(&mut self) -> Result<Option<Taken>, Refusal> {
        let what = "the queue directory";
        let dir =
            fsview::open_dir(&self.root, QUEUE_REL).map_err(|e| errno(HELPER_REFUSED, what, e))?;
        let m = fsview::meta(&dir).map_err(|e| errno(HELPER_REFUSED, what, e))?;
        let trust = self.agent.clone().and_then(|agent| {
            if m.kind == Kind::Directory && m.uid == self.root_uid && m.gid == agent.gid && m.perm == 0o770 {
                Ok(agent)
            } else {
                Err(Refusal::refused(
                    HELPER_REFUSED,
                    format!(
                        "the queue directory is not root:nvstx-agent 0770 (uid {}, gid {}, mode {:o})",
                        m.uid, m.gid, m.perm
                    ),
                ))
            }
        });
        let mut names: Vec<String> = Vec::new();
        for entry in Dir::read_from(&dir).map_err(|e| errno(HELPER_REFUSED, what, e))? {
            let entry = entry.map_err(|e| errno(HELPER_REFUSED, what, e))?;
            let Ok(n) = entry.file_name().to_str() else {
                // not UTF-8: no request, and removed by its raw name below
                drain_raw(&dir, entry.file_name());
                continue;
            };
            // a `.json.tmp` is a request the agent is still writing (§3.6 step 1): not a trigger, never removed here
            if n != "." && n != ".." && !n.ends_with(".json.tmp") {
                names.push(n.to_owned());
            }
        }
        names.sort();
        let chosen = names.iter().find(|n| n.ends_with(".json")).cloned();
        // read before the drain; nothing read is acted on until the drain has removed it
        let bytes = match (&trust, &chosen) {
            (Ok(agent), Some(name)) => Some(read_request(&dir, name, agent.uid)),
            _ => None,
        };
        // consume first: every entry goes, also from an untrusted directory (an unlink beneath its descriptor touches
        // nothing else), so the path unit has nothing left to fire on whatever happens next
        let mut kept: Option<Refusal> = None;
        for n in &names {
            if let Err(e) = remove_entry(&dir, n) {
                tracing::error!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.code = e.code,
                    f.detail = %e.detail, "core-update: a queue entry could not be removed");
                if chosen.as_deref() == Some(n.as_str()) {
                    kept = Some(e);
                }
            }
        }
        if let Err(e) = rustix::fs::fsync(&dir) {
            kept.get_or_insert(errno(HELPER_REFUSED, what, e));
        }
        trust?;
        let Some(name) = chosen else {
            return Ok(None);
        };
        if let Some(e) = kept {
            // a request that is still there is never acted on
            return Err(e);
        }
        Ok(Some(Taken {
            name,
            bytes: bytes.unwrap_or_else(|| {
                Err(Refusal::refused(HELPER_REFUSED, "the request was not read"))
            }),
        }))
    }

    fn progress(&mut self, upgrade_id: OperationId) -> Result<UpdaterProgress, Refusal> {
        if !self.live {
            return Ok(UpdaterProgress::default());
        }
        read_progress(JOURNAL_DIR, upgrade_id).map_err(|e| match e {
            ReadError::Corrupt(c) => {
                Refusal::refused(HELPER_REFUSED, format!("updater journal: {}", c.0))
            }
            ReadError::Io(e) => errno(HELPER_REFUSED, "updater journal", e),
        })
    }

    fn read_staged(
        &mut self,
        artifact: &ArtifactDigest,
        rel: &str,
        size: u64,
    ) -> Result<Vec<u8>, Refusal> {
        let tree = artifact.to_string();
        if !plain_relative(rel) || tree.contains('/') {
            return Err(Refusal::refused(
                HELPER_REFUSED,
                "the payload path is not a plain relative path",
            ));
        }
        let path = format!("{STAGED_REL}/{tree}/{rel}");
        let fd = match fsview::open_file(&self.root, &path) {
            Ok(fd) => fd,
            // a symlink in any component: the agent's tree is not what it verified
            Err(Errno::LOOP | Errno::XDEV) => {
                return Err(Refusal::refused(
                    HELPER_REFUSED,
                    "the staged path holds a symlink",
                ));
            }
            Err(e) => return Err(errno(HELPER_REFUSED, "the staged .deb", e)),
        };
        let m = fsview::meta(&fd).map_err(|e| errno(HELPER_REFUSED, "the staged .deb", e))?;
        if m.kind != Kind::Regular {
            return Err(Refusal::refused(
                HELPER_REFUSED,
                "the staged .deb is not a regular file",
            ));
        }
        let bytes = fsview::read_bounded(fd, size)
            .map_err(|e| errno(HELPER_REFUSED, "the staged .deb", e))?;
        // a size other than the verified one is refused by the digest check that follows; only the bound matters here
        Ok(bytes)
    }

    fn append_step(&mut self, node_id: [u8; 16], rec: &UpdaterStepRecord) -> Result<(), Refusal> {
        if !self.live {
            return Ok(());
        }
        match append_step(JOURNAL_DIR, node_id, rec) {
            Ok(_) => Ok(()),
            Err(ReadError::Corrupt(c)) => Err(Refusal::refused(
                HELPER_REFUSED,
                format!("updater journal: {}", c.0),
            )),
            Err(ReadError::Io(e)) => Err(errno(HELPER_REFUSED, "updater journal", e)),
        }
    }

    fn write_install_file(&mut self, deb: &CheckedCoreDeb) -> Result<InstallFile, Refusal> {
        let what = "the install directory";
        let parent = fsview::open_dir(&self.root, UPDATER_REL)
            .map_err(|e| errno(HELPER_REFUSED, what, e))?;
        let pm = fsview::meta(&parent).map_err(|e| errno(HELPER_REFUSED, what, e))?;
        if pm.kind != Kind::Directory
            || pm.uid != self.root_uid
            || pm.group_writable()
            || pm.other_writable()
        {
            return Err(Refusal::refused(
                HELPER_REFUSED,
                "the updater directory is not root's",
            ));
        }
        match mkdirat(&parent, INSTALL_DIR, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(errno(HELPER_REFUSED, what, e)),
        }
        let dir = match fsview::open_dir(&parent, INSTALL_DIR) {
            Ok(d) => d,
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(Refusal::refused(
                    HELPER_REFUSED,
                    "the install directory is not a directory",
                ));
            }
            Err(e) => return Err(errno(HELPER_REFUSED, what, e)),
        };
        let m = fsview::meta(&dir).map_err(|e| errno(HELPER_REFUSED, what, e))?;
        // XO ruling (ii) condition 2: a root-only directory, so no other process can replace the file dpkg reads
        if m.kind != Kind::Directory
            || m.uid != self.root_uid
            || m.gid != self.root_gid
            || m.perm != 0o700
        {
            return Err(Refusal::refused(
                HELPER_REFUSED,
                format!(
                    "the install directory is not root:root 0700 (uid {}, gid {}, mode {:o})",
                    m.uid, m.gid, m.perm
                ),
            ));
        }
        let name = format!("{}.deb", hex(&sha256(deb.bytes())));
        match unlinkat(&dir, name.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(errno(HELPER_REFUSED, "the install file", e)),
        }
        let fd = openat(
            &dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| errno(HELPER_REFUSED, "the install file", e))?;
        fchmod(&fd, Mode::from_raw_mode(0o600))
            .map_err(|e| errno(HELPER_REFUSED, "the install file", e))?;
        let mut f = File::from(fd);
        f.write_all(deb.bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| Refusal::transient(HELPER_REFUSED, format!("the install file: {e}")))?;
        rustix::fs::fsync(&dir).map_err(|e| errno(HELPER_REFUSED, what, e))?;
        self.install_dir = Some(dir);
        Ok(InstallFile {
            path: self
                .root_path
                .join(UPDATER_REL)
                .join(INSTALL_DIR)
                .join(&name),
            name,
        })
    }

    fn remove_install_file(&mut self, file: &InstallFile) {
        if let Some(dir) = self.install_dir.as_ref()
            && let Err(e) = unlinkat(dir, file.name.as_str(), AtFlags::empty())
            && e != Errno::NOENT
        {
            tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.errno = %e,
                "core-update: the install file could not be removed");
        }
    }

    fn dpkg_install(&mut self, file: &InstallFile) -> Result<ChildStatus, Refusal> {
        let Some(path) = file.path.to_str() else {
            return Err(Refusal::refused(
                HELPER_REFUSED,
                "the install path is not UTF-8",
            ));
        };
        if !self.live {
            return Ok(ChildStatus::Exited(0));
        }
        child(
            INSTALL_INCOMPLETE,
            "dpkg",
            run_bounded_env(&[DPKG, "--install", path], &CHILD_ENV, DPKG_TIMEOUT),
        )
    }

    fn authority(&mut self, journal_seq: u64) -> Result<Authority, Refusal> {
        if !self.live {
            return self.stub_authority.clone().ok_or_else(|| {
                Refusal::refused(HELPER_REFUSED, "no host journal answer in this test")
            });
        }
        let from_queue = |r: crate::queue::Refusal| Refusal {
            code: HELPER_REFUSED,
            transient: r.transient,
            detail: format!("host journal: {}", r.detail),
        };
        let journal = crate::unit_control::read_host_journal_beneath(&self.root, &self.root_path)
            .map_err(from_queue)?;
        Ok(Authority {
            epoch: journal.epoch().map_err(from_queue)?,
            at_seq: journal.core_upgrade_at(journal_seq).map_err(from_queue)?,
        })
    }

    fn daemon_reload(&mut self) -> Result<ChildStatus, Refusal> {
        if !self.live {
            return Ok(ChildStatus::Exited(0));
        }
        child(
            ACTIVATION_UNCERTAIN,
            "systemctl",
            run_bounded_env(&[SYSTEMCTL, "daemon-reload"], &CHILD_ENV, RESTART_TIMEOUT),
        )
    }

    fn restart_agent(&mut self) -> Result<ChildStatus, Refusal> {
        if !self.live {
            return Ok(ChildStatus::Exited(0));
        }
        child(
            ACTIVATION_UNCERTAIN,
            "systemctl",
            run_bounded_env(
                &[SYSTEMCTL, "restart", AGENT_UNIT],
                &CHILD_ENV,
                RESTART_TIMEOUT,
            ),
        )
    }
}

/// The production run: report and map to the exit status.
pub(crate) fn run_system() -> u8 {
    let result = SystemPorts::system().and_then(|mut p| core_update(&mut p));
    match result {
        Ok(Done::Idle) => 0,
        Ok(Done::Installed) => {
            tracing::info!(
                svc = "agent",
                instance = "nv-stx-helper",
                origin = "core",
                "core-update: installed; nv-stx-agent restarted"
            );
            0
        }
        Err(r) => {
            tracing::error!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.code = r.code,
                f.transient = r.transient, f.detail = %r.detail, "core-update: refused");
            // no subscriber is installed in the helper yet, so the event above goes nowhere: this line is what
            // journald files under the updater unit (as `prepare`'s `report_refusal`). Without it a refusal left
            // only its code in the updater journal (S1.2 x86 attempt 4, 10 Nov 2026)
            crate::prepare::stderr_line(&refusal_line(&r));
            r.exit()
        }
    }
}

/// The stderr line of a refusal: the code, whether it is transient, the exit status and the detail.
fn refusal_line(r: &Refusal) -> String {
    format!(
        "nv-stx-helper core-update: result=refused code={} transient={} exit={} detail={}",
        r.code,
        r.transient,
        r.exit(),
        r.detail
    )
}

/// The path `dpkg` is given, for tests.
#[cfg(test)]
impl InstallFile {
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(crate) fn for_test(path: PathBuf) -> Self {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        Self { path, name }
    }
}

#[cfg(test)]
#[path = "core_update_tests.rs"]
mod tests;
