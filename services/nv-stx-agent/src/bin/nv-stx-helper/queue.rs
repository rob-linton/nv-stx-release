//! The helper queue (SEAM-19 §3.6 queue protocol; nv-stx-59's ruling (1)): the checks of the queue directory and of
//! a request file, the consume-first drain, the results file and the completed-ID ring. Shared by every verb that
//! reads a queue; `drain-queue` is the first user (`unit_control.rs`).
//!
//! - **Directory.** The queue is `root:nvstx-agent` 0770, opened beneath `/` with no symlink in any component.
//! - **File.** A request is a regular file owned by `nvstx-agent`, mode 0600, opened `O_NOFOLLOW|O_NONBLOCK`, bounded.
//! - **Consume first.** Every entry but a `*.json.tmp` (a request the agent is still writing) is unlinked beneath the
//!   queue's descriptor, and the directory `fsync`ed, BEFORE anything is acted on, also when the directory or the
//!   accounts fail their checks. A request that could not be removed is never acted on. So a run leaves no entry the
//!   path unit can fire on again, whatever it then does.
//! - **Results.** `results/<request_id>.json`, `root:nvstx-agent` 0640, written to a temporary name, `fsync`ed and
//!   renamed in the `root:nvstx-agent` 0770 results directory.
//! - **Done ring.** `/run/nv-stx/helper/done`, root 0600: the last [`DONE_RING_ENTRIES`] completed requests, one line
//!   each, `<request_id> <result JSON>`. A duplicate `request_id` gets its recorded result again and nothing runs.

use std::io::Write;
use std::os::fd::OwnedFd;

use nv_stx_config::helper::{DONE_RING_ENTRIES, HelperResult, MAX_REQUEST_BYTES};
use rustix::fs::{AtFlags, Dir, Gid, Mode, OFlags, fchmod, fchown, openat, renameat, unlinkat};
use rustix::io::Errno;

use crate::accounts::AgentIds;
use crate::fsview::{self, Kind};
use crate::{EX_CONFIG, EX_SOFTWARE};

/// The helper's own directory, relative to `/` (root 0755, core `tmpfiles.d`).
pub(crate) const HELPER_REL: &str = "run/nv-stx/helper";

/// The `DEP_*` code of every helper refusal (SEAM-19 §3.6).
pub(crate) const HELPER_REFUSED: &str = "DEP_HELPER_REFUSED";

/// The largest done ring file: 256 lines of an ID and a bounded result.
const MAX_DONE_BYTES: u64 = 1 << 20;

/// Why a run stopped: a `DEP_*` code, whether a restart can clear it, and a detail for the log and the result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) code: &'static str,
    pub(crate) transient: bool,
    pub(crate) detail: String,
}

impl Refusal {
    pub(crate) fn refused(detail: impl Into<String>) -> Self {
        Self {
            code: HELPER_REFUSED,
            transient: false,
            detail: detail.into(),
        }
    }

    /// A refusal under another registered `DEP_*` code (InstallRelease and ActivateGeneration, S1.7).
    pub(crate) fn coded(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            transient: false,
            detail: detail.into(),
        }
    }

    pub(crate) fn transient(detail: impl Into<String>) -> Self {
        Self {
            code: HELPER_REFUSED,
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

pub(crate) fn errno(what: &str, e: Errno) -> Refusal {
    Refusal::transient(format!("{what}: {e}"))
}

/// One request file: its name and, if it met every rule, its bytes.
#[derive(Debug)]
pub(crate) struct Taken {
    pub(crate) name: String,
    pub(crate) bytes: Result<Vec<u8>, Refusal>,
}

/// Removes one queue entry beneath the queue's descriptor: a file or symlink itself (never its target), an empty
/// directory; a non-empty directory is refused and left. `Ok(true)`: this call removed it; `Ok(false)`: it was already
/// gone (the agent withdrew it, S4.22 row 43r8c: the unlink is the claim, so an entry this call did not remove was
/// never taken).
fn remove_entry(dir: &OwnedFd, name: &std::ffi::CStr) -> Result<bool, Errno> {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(Errno::ISDIR | Errno::PERM) => match unlinkat(dir, name, AtFlags::REMOVEDIR) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    }
}

/// One request file beneath the queue directory: a regular file of the agent's, 0600, bounded.
fn read_request(dir: &OwnedFd, name: &str, agent_uid: u32) -> Result<Vec<u8>, Refusal> {
    let fd = match fsview::open_file(dir, name) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Err(Refusal::refused("the request is a symlink")),
        Err(e) => return Err(errno("the request", e)),
    };
    let m = fsview::meta(&fd).map_err(|e| errno("the request", e))?;
    if m.kind != Kind::Regular || m.uid != agent_uid || m.perm != 0o600 {
        return Err(Refusal::refused(format!(
            "the request is not a regular nvstx-agent 0600 file (uid {}, mode {:o})",
            m.uid, m.perm
        )));
    }
    if m.size > MAX_REQUEST_BYTES {
        return Err(Refusal::refused(
            "the request is larger than a request can be",
        ));
    }
    let bytes = fsview::read_bounded(fd, MAX_REQUEST_BYTES).map_err(|e| errno("the request", e))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_REQUEST_BYTES) {
        return Err(Refusal::refused(
            "the request is larger than a request can be",
        ));
    }
    Ok(bytes)
}

/// Takes the next request from the queue `helper/queue` and consumes the queue first (module doc). `None` when it
/// held no `*.json`. An untrusted queue directory or accounts, or a request that could not be removed, is an error; a
/// request file that broke a rule is a [`Taken`] whose bytes are the refusal. Either way the queue was drained first.
pub(crate) fn take(
    helper: &OwnedFd,
    root_uid: u32,
    agent: &Result<AgentIds, Refusal>,
) -> Result<Option<Taken>, Refusal> {
    let what = "the queue directory";
    let dir = fsview::open_dir(helper, "queue").map_err(|e| errno(what, e))?;
    let m = fsview::meta(&dir).map_err(|e| errno(what, e))?;
    let trust = agent.clone().and_then(|agent| {
        if m.kind == Kind::Directory && m.uid == root_uid && m.gid == agent.gid && m.perm == 0o770 {
            Ok(agent)
        } else {
            Err(Refusal::refused(format!(
                "the queue directory is not root:nvstx-agent 0770 (uid {}, gid {}, mode {:o})",
                m.uid, m.gid, m.perm
            )))
        }
    });
    let mut names: Vec<std::ffi::CString> = Vec::new();
    for entry in Dir::read_from(&dir).map_err(|e| errno(what, e))? {
        let entry = entry.map_err(|e| errno(what, e))?;
        let n = entry.file_name();
        let b = n.to_bytes();
        // a `.json.tmp` is a request the agent is still writing (§3.6 step 1): not a trigger, never removed here
        if b != b"." && b != b".." && !b.ends_with(b".json.tmp") {
            names.push(n.to_owned());
        }
    }
    names.sort();
    let chosen = names
        .iter()
        .filter_map(|n| n.to_str().ok())
        .find(|n| n.ends_with(".json"))
        .map(str::to_owned);
    // read before the drain; nothing read is acted on until the drain has removed it
    let bytes = match (&trust, &chosen) {
        (Ok(agent), Some(name)) => Some(read_request(&dir, name, agent.uid)),
        _ => None,
    };
    // INV-DEP-34 drain: consume first, every entry, also from an untrusted directory (an unlink beneath its
    // descriptor touches nothing else), so the path unit has nothing left to fire on whatever happens next
    let mut kept: Option<Refusal> = None;
    let mut withdrawn = false;
    for n in &names {
        let is_chosen = chosen.as_deref().map(str::as_bytes) == Some(n.to_bytes());
        match remove_entry(&dir, n) {
            Ok(true) => {}
            // S4.22 (row 43r8c review H1): the chosen request was unlinked by someone else between the read and
            // this drain, i.e. the agent withdrew it after a refused start and already settled it: never act on it
            Ok(false) => withdrawn |= is_chosen,
            Err(e) => {
                tracing::error!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.errno = %e,
                    "drain-queue: a queue entry could not be removed");
                if is_chosen {
                    kept = Some(errno("the request could not be removed", e));
                }
            }
        }
    }
    if let Err(e) = rustix::fs::fsync(&dir) {
        kept.get_or_insert(errno(what, e));
    }
    trust?;
    let Some(name) = chosen else {
        return Ok(None);
    };
    if let Some(e) = kept {
        // a request that is still there is never acted on
        return Err(e);
    }
    if withdrawn {
        tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.request = %name,
            "drain-queue: the request was withdrawn before this drain removed it; not acted on");
        return Ok(None);
    }
    Ok(Some(Taken {
        name,
        bytes: bytes.unwrap_or_else(|| Err(Refusal::refused("the request was not read"))),
    }))
}

/// Writes `bytes` to `dir/name` through `.name.tmp`, `fsync`, rename, directory `fsync`; mode `mode`, group `gid`
/// if given.
pub(crate) fn write_atomic(
    dir: &OwnedFd,
    name: &str,
    bytes: &[u8],
    mode: u32,
    gid: Option<u32>,
) -> Result<(), Refusal> {
    let tmp = format!(".{name}.tmp");
    let _ = unlinkat(dir, tmp.as_str(), AtFlags::empty());
    let fd = openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| errno(name, e))?;
    if let Some(g) = gid {
        fchown(&fd, None, Some(Gid::from_raw(g))).map_err(|e| errno(name, e))?;
    }
    fchmod(&fd, Mode::from_raw_mode(mode)).map_err(|e| errno(name, e))?;
    let mut f = std::fs::File::from(fd);
    f.write_all(bytes)
        .map_err(|e| Refusal::transient(format!("{name}: {}", e.kind())))?;
    f.sync_all()
        .map_err(|e| Refusal::transient(format!("{name}: {}", e.kind())))?;
    renameat(dir, tmp.as_str(), dir, name).map_err(|e| errno(name, e))?;
    rustix::fs::fsync(dir).map_err(|e| errno(name, e))
}

/// The results directory `helper/results`, checked `root:nvstx-agent` 0770.
fn results_dir(helper: &OwnedFd, root_uid: u32, agent: &AgentIds) -> Result<OwnedFd, Refusal> {
    let dir = fsview::open_dir(helper, "results").map_err(|e| errno("the results directory", e))?;
    let m = fsview::meta(&dir).map_err(|e| errno("the results directory", e))?;
    if m.kind != Kind::Directory || m.uid != root_uid || m.gid != agent.gid || m.perm != 0o770 {
        return Err(Refusal::refused(format!(
            "the results directory is not root:nvstx-agent 0770 (uid {}, gid {}, mode {:o})",
            m.uid, m.gid, m.perm
        )));
    }
    Ok(dir)
}

/// Writes `results/<request_id>.json` (0640, group `nvstx-agent`).
pub(crate) fn write_result_bytes(
    helper: &OwnedFd,
    root_uid: u32,
    agent: &AgentIds,
    request_id: &str,
    bytes: &[u8],
) -> Result<(), Refusal> {
    let dir = results_dir(helper, root_uid, agent)?;
    write_atomic(
        &dir,
        &format!("{request_id}.json"),
        bytes,
        0o640,
        Some(agent.gid),
    )
}

/// The done ring's entries, oldest first. A missing ring is empty; a ring that is not a root-owned 0600 regular file,
/// or does not parse, is refused (a run then acts on nothing).
pub(crate) fn read_done(
    helper: &OwnedFd,
    root_uid: u32,
) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
    let fd = match fsview::open_file(helper, "done") {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Vec::new()),
        Err(e) => return Err(errno("the done ring", e)),
    };
    let m = fsview::meta(&fd).map_err(|e| errno("the done ring", e))?;
    if m.kind != Kind::Regular || m.uid != root_uid || m.perm != 0o600 || m.size > MAX_DONE_BYTES {
        return Err(Refusal::refused(
            "the done ring is not a root 0600 regular file",
        ));
    }
    let b = fsview::read_bounded(fd, MAX_DONE_BYTES).map_err(|e| errno("the done ring", e))?;
    let text = String::from_utf8(b).map_err(|_| Refusal::refused("the done ring is not UTF-8"))?;
    text.lines()
        .map(|l| {
            l.split_once(' ')
                .map(|(id, r)| (id.to_owned(), r.as_bytes().to_vec()))
                .ok_or_else(|| Refusal::refused("the done ring has a malformed line"))
        })
        .collect()
}

/// Records a completed request: appends it and keeps the last [`DONE_RING_ENTRIES`]. The result file of each request
/// that leaves the ring is removed (S5.8 slice 9, the XO's M1): every result file is written for a request in the ring
/// (a run's own, or a duplicate's recorded one), so `results/` holds at most [`DONE_RING_ENTRIES`] files from here on,
/// however many requests come. A submitter reads its result within its wait while the helper acts on one request per
/// run, so a file is never removed before its reader had it.
pub(crate) fn record_done(
    helper: &OwnedFd,
    root_uid: u32,
    agent: &AgentIds,
    request_id: &str,
    result: &HelperResult,
) -> Result<(), Refusal> {
    let mut ring = read_done(helper, root_uid)?;
    ring.push((request_id.to_owned(), result.to_json()));
    let skip = ring.len().saturating_sub(DONE_RING_ENTRIES);
    let mut out = Vec::new();
    for (id, r) in ring.iter().skip(skip) {
        out.extend_from_slice(id.as_bytes());
        out.push(b' ');
        out.extend_from_slice(r);
        out.push(b'\n');
    }
    write_atomic(helper, "done", &out, 0o600, None)?;
    // the request already ran and its ring line is durable: a prune that fails costs one file, never the run
    if skip > 0
        && let Err(e) = prune_results(helper, root_uid, agent, ring.iter().take(skip))
    {
        tracing::warn!(error = %e.detail, "nv-stx-helper: a result file of a request out of the ring was not removed");
    }
    Ok(())
}

/// Removes `results/<id>.json` for each of `gone` (beneath the checked results directory; a missing file is fine). An
/// ID that is not a plain file-name stem is skipped.
fn prune_results<'a>(
    helper: &OwnedFd,
    root_uid: u32,
    agent: &AgentIds,
    gone: impl Iterator<Item = &'a (String, Vec<u8>)>,
) -> Result<(), Refusal> {
    let dir = results_dir(helper, root_uid, agent)?;
    for (id, _) in gone {
        if id.is_empty() || id.starts_with('.') || id.contains('/') || id.contains('\0') {
            continue;
        }
        let name = format!("{id}.json");
        match unlinkat(&dir, name.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(errno(&name, e)),
        }
    }
    rustix::fs::fsync(&dir).map_err(|e| errno("the results directory", e))
}
