//! The helper's read-only view of the host journal (SEAM-19 §3.20, §3.21): the persisted node mode and development
//! epoch, the facts `unit_control`'s `Start` and every debugger verb compare against. "The helper reads the journal
//! read-only and never writes it" (SEAM-19 §3.6); nothing here opens a journal file for writing, truncates a torn tail,
//! deletes a temporary file or takes the agent's lock.
//!
//! The smallest reader the journal allows today:
//! - the directory is `/var/lib/nv-stx/agent/journal/`, opened beneath the root with no link followed, a directory of
//!   the agent's uid that neither group nor others can write; each segment is a regular file of the agent's uid, not
//!   group- or other-writable, read once with a bound;
//! - only `log-<16 hex>.nvj` segments are read, oldest first; the agent's `journal.lock` is skipped by exact name
//!   (never opened or locked); a `*.nvj.tmp` is a segment the agent is still creating
//!   and is skipped. No product code compacts yet (WP-D0-05 S4c-2d), so a `snapshot-`, a `.tmp-marker-` or any other
//!   name refuses: the helper does not reproduce the agent's compacted-open rules, and never guesses past them;
//! - the frames are [`recover::scan`]'s committed frames: an open batch at the tail (the agent mid-append) is not
//!   read, and any read-only state (a seq gap, a bad frame mid-file, an unknown critical type) refuses;
//! - the mode is the floor reading of `0x8050` (SEAM-19 §3.21, `nv_stx_config::devmode`): `NEVER_ENTERED` with no
//!   `0x8050` frame, else the last record, where every record must decode and follow the one before it (the agent's
//!   `identity_floors::follows`: the epoch rises, or a `Disabling` is completed by `ProductionIneligible` at the same
//!   epoch). An undecodable or out-of-order record refuses; it is never read as `Production` or as any mode.
//!
//! - the grants are the `0x0051 DevelopmentGrant` records ([`grants_of`]; SEAM-17 §3.18.4, the agent's root-only
//!   `development grant create`): every one must decode through `nv_stx_config::dev_grant_record`, or the whole read
//!   refuses (fail closed, as for `0x8050`). A grant is active only on the boot it names, while CLOCK_BOOTTIME is below
//!   its expiry; its remaining lifetime comes from that clock alone, never from wall time. The current boot_id and
//!   CLOCK_BOOTTIME are read beneath the root ([`current_boot_id`], [`boottime_ms`]: `/proc/sys/kernel/random/boot_id`
//!   and `/proc/uptime`, whose first field is CLOCK_BOOTTIME, the same source the agent's writer reads).
//!
//! A read is a snapshot of the committed state at that instant: a frame the agent commits after it is simply not seen,
//! exactly as if the read had run a moment earlier.

use nv_stx_config::dev_grant_record as grant_rec;
use nv_stx_config::devmode::{NEVER_ENTERED, NodeMode};
use nv_stx_config::devmode_record as mode_rec;
use nv_stx_journal::frame::Frame;
use nv_stx_journal::recover::{self, State};
use nv_stx_types::generation::DevelopmentEpoch;
use rustix::fs::Dir;
use rustix::io::Errno;

use crate::debugger::Grant;
use crate::fsview::{self, Kind, Meta};
use crate::queue::{Refusal, errno};
use crate::unit_control::Host;

/// The host journal's directory, relative to `/`.
pub(crate) const JOURNAL_REL: &str = "var/lib/nv-stx/agent/journal";

/// The most bytes the helper reads from one journal: the journal, audit and reserve shares together (SEAM-19 §3.20
/// budgets, 4 + 6 + 1 MiB; the agent refuses a batch past its share before its first write).
pub(crate) const MAX_JOURNAL_BYTES: u64 = 11 << 20;

/// The agent's appender lock file inside the journal directory, held by the running agent (`journal/store.rs`,
/// `Store::open`). The helper skips it by exact name: it never opens it, and never takes the lock.
pub(crate) const AGENT_LOCK: &str = "journal.lock";

/// The most `log-` segments read (1 MiB rolls over [`MAX_JOURNAL_BYTES`], with room for short segments).
pub(crate) const MAX_SEGMENTS: usize = 64;

/// A `log-` segment's name: `log-` + 16 lowercase hex digits + `.nvj`; its seq.
fn log_seq(name: &str) -> Option<u64> {
    let hex = name.strip_prefix("log-")?.strip_suffix(".nvj")?;
    if hex.len() != 16 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// Owned by the agent's uid and not writable by group or others.
fn agents(m: &Meta, agent_uid: u32, what: &str) -> Result<(), Refusal> {
    if m.uid != agent_uid {
        return Err(Refusal::refused(format!(
            "{what} is owned by uid {}, not the agent's",
            m.uid
        )));
    }
    if m.perm & 0o022 != 0 {
        return Err(Refusal::refused(format!(
            "{what} is group- or other-writable (mode {:o})",
            m.perm
        )));
    }
    Ok(())
}

/// The committed frames of the host journal (module doc).
pub(crate) fn committed_frames(h: &Host) -> Result<Vec<Frame>, Refusal> {
    let agent = h.agent.as_ref().map_err(Clone::clone)?;
    let what = "the host journal";
    let dir = fsview::open_dir(&h.root, JOURNAL_REL).map_err(|e| match e {
        Errno::NOENT => Refusal::refused("the host journal does not exist"),
        Errno::LOOP | Errno::NOTDIR => {
            Refusal::refused("the host journal is not a plain directory")
        }
        e => errno(what, e),
    })?;
    let m = fsview::meta(&dir).map_err(|e| errno(what, e))?;
    if m.kind != Kind::Directory {
        return Err(Refusal::refused("the host journal is not a directory"));
    }
    agents(&m, agent.uid, what)?;
    let mut segments: Vec<(u64, String)> = Vec::new();
    for entry in Dir::read_from(&dir).map_err(|e| errno(what, e))? {
        let entry = entry.map_err(|e| errno(what, e))?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        let Ok(name) = std::str::from_utf8(raw) else {
            return Err(Refusal::refused(
                "the host journal holds a name that is not UTF-8",
            ));
        };
        if let Some(seq) = log_seq(name) {
            segments.push((seq, name.to_owned()));
        } else if name.ends_with(".nvj.tmp") {
            // a segment the agent is still creating (§3.20): not part of the journal yet
        } else if name == AGENT_LOCK {
            // the agent's single-appender lock (journal::store, open): never opened or locked here
        } else if name.starts_with("snapshot-") || name.starts_with(".tmp-marker-") {
            return Err(Refusal::refused(
                "the host journal is compacted; the helper reads log- segments only (compacted read owed)",
            ));
        } else {
            return Err(Refusal::refused(format!(
                "the host journal holds an unexpected file {name:?}"
            )));
        }
    }
    if segments.is_empty() {
        return Err(Refusal::refused("the host journal has no segment"));
    }
    if segments.len() > MAX_SEGMENTS {
        return Err(Refusal::refused(
            "the host journal has more segments than its budgets allow",
        ));
    }
    segments.sort();
    let mut bytes: Vec<Vec<u8>> = Vec::with_capacity(segments.len());
    let mut total: u64 = 0;
    for (_, name) in &segments {
        let rel = format!("{JOURNAL_REL}/{name}");
        let fd = fsview::open_file(&h.root, &rel).map_err(|e| match e {
            Errno::NOENT => {
                Refusal::transient(format!("journal segment {name} vanished while it was read"))
            }
            Errno::LOOP => Refusal::refused(format!("journal segment {name} is a symlink")),
            e => errno("a journal segment", e),
        })?;
        let fm = fsview::meta(&fd).map_err(|e| errno("a journal segment", e))?;
        if fm.kind != Kind::Regular {
            return Err(Refusal::refused(format!(
                "journal segment {name} is not a regular file"
            )));
        }
        agents(&fm, agent.uid, "a journal segment")?;
        let left = MAX_JOURNAL_BYTES.saturating_sub(total);
        let b = fsview::read_bounded(fd, left).map_err(|e| errno("a journal segment", e))?;
        let n = u64::try_from(b.len()).unwrap_or(u64::MAX);
        if n > left {
            return Err(Refusal::refused(
                "the host journal is larger than its budgets allow",
            ));
        }
        total = total.saturating_add(n);
        bytes.push(b);
    }
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let r = recover::scan(&refs);
    if let State::ReadOnly(why) = r.state {
        return Err(Refusal::refused(format!(
            "the host journal is read-only for this version ({why:?}); its mode is not read"
        )));
    }
    Ok(r.frames)
}

/// Whether `next` may follow `prev` (the agent's `identity_floors::follows`, SEAM-19 §3.21): every enable and every
/// disable takes epoch + 1; `ProductionIneligible` keeps its `Disabling`'s epoch.
fn follows(prev: (NodeMode, DevelopmentEpoch), next: (NodeMode, DevelopmentEpoch)) -> bool {
    next.1 > prev.1
        || (next.1 == prev.1
            && prev.0 == NodeMode::Disabling
            && next.0 == NodeMode::ProductionIneligible)
}

/// The persisted `(mode, epoch)` of committed frames (the floor reading of `0x8050`, module doc).
pub(crate) fn mode_of(frames: &[Frame]) -> Result<(NodeMode, DevelopmentEpoch), Refusal> {
    let mut last = NEVER_ENTERED;
    for f in frames
        .iter()
        .filter(|f| f.record_type == mode_rec::RECORD_TYPE)
    {
        // per SEAM-19 §3.21, an unreadable mode record is never read as Production
        let rec = mode_rec::decode(&f.payload, f.payload_version).map_err(|e| {
            Refusal::refused(format!(
                "the 0x8050 record at seq {} does not decode ({e})",
                f.seq
            ))
        })?;
        let next = (rec.mode, rec.development_epoch);
        // SEAM-13 INV-ID-12: a replayed or reordered transition never lowers the epoch
        if !follows(last, next) {
            return Err(Refusal::refused(format!(
                "the 0x8050 record at seq {} does not follow the one before it",
                f.seq
            )));
        }
        last = next;
    }
    Ok(last)
}

/// The persisted `(mode, epoch)` of the host journal beneath `h`'s root.
pub(crate) fn persisted_mode(h: &Host) -> Result<(NodeMode, DevelopmentEpoch), Refusal> {
    mode_of(&committed_frames(h)?)
}

/// The kernel's boot_id, relative to `/`.
pub(crate) const BOOT_ID_REL: &str = "proc/sys/kernel/random/boot_id";

/// The kernel's uptime, relative to `/`: its first field is CLOCK_BOOTTIME.
pub(crate) const UPTIME_REL: &str = "proc/uptime";

/// The most bytes read from one of those files.
const MAX_PROC_TEXT: u64 = 256;

/// One kernel text file beneath `h`'s root: a regular file of the root's uid, at most [`MAX_PROC_TEXT`] bytes.
fn kernel_text(h: &Host, rel: &str) -> Result<String, Refusal> {
    let fd = fsview::open_file(&h.root, rel).map_err(|e| errno(rel, e))?;
    let m = fsview::meta(&fd).map_err(|e| errno(rel, e))?;
    if m.kind != Kind::Regular || m.uid != h.root_uid {
        return Err(Refusal::refused(format!(
            "/{rel} is not a regular file of the root's uid"
        )));
    }
    let b = fsview::read_bounded(fd, MAX_PROC_TEXT).map_err(|e| errno(rel, e))?;
    if u64::try_from(b.len()).unwrap_or(u64::MAX) > MAX_PROC_TEXT {
        return Err(Refusal::refused(format!("/{rel} is longer than expected")));
    }
    String::from_utf8(b).map_err(|_| Refusal::refused(format!("/{rel} is not UTF-8")))
}

/// The current boot_id (`/proc/sys/kernel/random/boot_id` beneath the root); unreadable or malformed refuses.
pub(crate) fn current_boot_id(h: &Host) -> Result<[u8; 16], Refusal> {
    grant_rec::parse_boot_id(&kernel_text(h, BOOT_ID_REL)?)
        .ok_or_else(|| Refusal::refused(format!("/{BOOT_ID_REL} is not a boot_id")))
}

/// CLOCK_BOOTTIME in ms (`/proc/uptime` beneath the root); unreadable or malformed refuses.
pub(crate) fn boottime_ms(h: &Host) -> Result<u64, Refusal> {
    grant_rec::boottime_ms_from_uptime(&kernel_text(h, UPTIME_REL)?)
        .ok_or_else(|| Refusal::refused(format!("/{UPTIME_REL} is not an uptime")))
}

/// The `0x0051` grants of committed frames, in seq order, as the debugger's [`Grant`]s (module doc): `active` when the
/// record's boot_id is `boot_id` and `now_boottime_ms` is below its expiry; `remaining_ms` the checked
/// `issued + ttl - now`, or 0 when inactive. One record that does not decode refuses every grant.
pub(crate) fn grants_of(
    frames: &[Frame],
    boot_id: &[u8; 16],
    now_boottime_ms: u64,
) -> Result<Vec<Grant>, Refusal> {
    frames
        .iter()
        .filter(|f| f.record_type == grant_rec::RECORD_TYPE)
        .map(|f| {
            // per SEAM-17 §3.18.4, an unreadable grant is never read as any grant: the whole read fails closed
            let r = grant_rec::decode(&f.payload, f.payload_version).map_err(|e| {
                Refusal::refused(format!(
                    "the 0x0051 record at seq {} does not decode ({e})",
                    f.seq
                ))
            })?;
            // INV-DEP-50 helper: a grant lives on its own boot and by CLOCK_BOOTTIME only
            let remaining = r.remaining_ms(boot_id, now_boottime_ms);
            Ok(Grant {
                grant_id: r.grant_id,
                epoch: r.development_epoch,
                active: remaining.is_some(),
                capabilities: r.capabilities.iter().map(|c| c.code()).collect(),
                build_digest: r.build_digest,
                pid: r.pid,
                start_time_ticks: r.start_time_ticks,
                remaining_ms: remaining.unwrap_or(0),
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "journal_read_tests.rs"]
pub(crate) mod tests;
