//! The 0.44 open's classification (SEAM-19 0.44 §3.20 Recovery; plan §8.19.3 Phase A): which of the open rules 0, 1,
//! 1b, 2, 3, 4 or 5 a journal directory and its `audit/` directory are in, read-only.
//!
//! Mechanism readings (stated for the SEAM-19 reviewer):
//! - **Two runs (R7-2, R8-1).** The live run (the highest valid marker segment upward, or every `log-` with no marker)
//!   is scanned as one 0.43 chain, with the torn-tail allowance on the last segment only; each `log-` below the marker
//!   (a leftover) is scanned on its own and allows no torn tail. Gaps between leftovers are normal. There is never one
//!   scan over every `log-`.
//! - **Markers.** A marker segment is `log-<X>` whose frame 0 is the header at seq X and whose frame 1 is a `0x8002`
//!   at seq X+1 with flags 0 and payload `{0x8002, 1, X-1, Σ}`. A `log-` whose frame 1 decodes as `0x8002` but breaks
//!   any of that is damage in a marker's frames 0 or 1 (rule 5), never a torn tail.
//! - **Each rule's precondition is checked on its own** ([`rules_holding`]); the open takes the one rule that holds
//!   ([`classify`]). The preconditions are exclusive by construction (no snapshot / one marker naming the newest
//!   snapshot with or without `log-` below it / no marker with the chain ending at or above S / one marker naming an
//!   older snapshot), so "exactly one" is the property the crash-matrix test checks for every crash state.
//! - **Fail-closed additions** (the safest reading; reported): rule 0 also requires the chain to start at seq 1 when
//!   it has frames; rules 2 and 3 also require exactly one snapshot, `audit-<S>` present and no `audit-` below it;
//!   rule 4 requires `audit-<S_new>` present; rules 1, 1b, 2 and 4 require the newest snapshot's coverage
//!   (kept + moved + dropped = 1..=S exactly). Every file is read whole at open: the peak is the three shares' file
//!   bytes (`AUDIT_BUDGET` + `JOURNAL_BUDGET` + `RESERVE_BUDGET` = 11,534,336 B). The streaming open (frame by frame,
//!   peak buffer ≤ `HEADER_LEN` + `MAX_PAYLOAD`) and T11 green are preconditions of WP-D0-05 S4c-2d (nv-stx's F7
//!   ruling); nothing outside tests opens the journal before it.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use nv_stx_journal::frame::{
    AUDIT_RECORD, Decoded, FLAG_AUDIT, FLAG_SNAPSHOT, FLAG_TOMBSTONE, Frame, JOURNAL_HEADER, decode,
};
use nv_stx_journal::recover::{self, Recovery, SnapshotScan, State};
use nv_stx_journal::tombstone::{self, RECORD_TYPE as TOMBSTONE, Tombstone};

use super::fold::{FOLD_ELIGIBLE, WHOLE_GROUP_ELIGIBLE};
use super::store::failpoint::{self, Fault};

/// One open rule (§8.19.3's table). The preconditions are mutually exclusive; a state matching none, or more than one,
/// is [`Rule::Five`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Rule {
    /// No snapshot and no `0x8002` in `log-`: the 0.43 open.
    Zero,
    /// The only marker segment names the newest snapshot, with no `log-` below it.
    One,
    /// The marker names the newest snapshot and covered `log-` segments lie below it: finish the unlinks.
    OneB,
    /// A first compaction's snapshot with no marker and no frame above it: roll forward.
    Two,
    /// A first compaction's snapshot with no marker and frames above it: roll back.
    Three,
    /// A second compaction's snapshot above the one the only marker names: roll forward (or back, forged only).
    Four,
    /// Anything else: read-only, nothing written.
    Five,
}

/// `log-<seq:016x>.nvj`.
pub(crate) fn log_name(seq: u64) -> String {
    format!("log-{seq:016x}.nvj")
}

/// `snapshot-<seq:016x>.nvj`.
pub(crate) fn snapshot_name(seq: u64) -> String {
    format!("snapshot-{seq:016x}.nvj")
}

/// `audit-<seq:016x>.nvj`.
pub(crate) fn audit_name(seq: u64) -> String {
    format!("audit-{seq:016x}.nvj")
}

/// `.tmp-marker-<seq:016x>`, the marker segment's temp file (outside the `log-` prefix, so a 0.43 reader skips it).
pub(crate) fn marker_tmp_name(seq: u64) -> String {
    format!(".tmp-marker-{seq:016x}")
}

/// The seq of `<prefix><16 lowercase hex>.nvj`.
pub(crate) fn seq_of(name: &str, prefix: &str) -> Option<u64> {
    let hex = name.strip_prefix(prefix)?.strip_suffix(".nvj")?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// One `log-` file as read.
pub(crate) struct LogFile {
    /// The seq in its name.
    pub(crate) seq: u64,
    /// Its bytes.
    pub(crate) bytes: Vec<u8>,
}

/// A valid marker segment.
pub(crate) struct Marker {
    /// Its index in [`Analysis::logs`].
    pub(crate) index: usize,
    /// The snapshot seq S it names.
    pub(crate) names: u64,
    /// Its payload.
    pub(crate) run: Tombstone,
}

/// One `audit-` file as read: its length, and its frames or the offset of the first refused frame.
pub(crate) struct AuditFile {
    /// File length in bytes.
    pub(crate) len: u64,
    /// The frames, or the offset of the first frame that breaks the `audit-` rules.
    pub(crate) frames: Result<Vec<Frame>, usize>,
}

/// Why the directories are rule 5 (the most specific damage first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Damage {
    /// A `log-`, `snapshot-` or `audit-` name that is not `<prefix><16 lowercase hex>.nvj`.
    BadName(String),
    /// The live run's 0.43 scan.
    Scan(recover::ReadOnly),
    /// The newest snapshot does not scan.
    Snapshot {
        /// Its seq.
        seq: u64,
        /// The refused frame's offset.
        offset: usize,
    },
    /// An `audit-` file at or below T does not scan.
    Audit {
        /// Its seq.
        seq: u64,
        /// The refused frame's offset.
        offset: usize,
    },
    /// The newest snapshot's coverage fails.
    Coverage,
    /// No rule's precondition holds (the first failing check of the most specific rule).
    Layout(&'static str),
}

/// Phase A's read-only view of both directories.
pub(crate) struct Analysis {
    /// Every `log-`, by seq.
    pub(crate) logs: Vec<LogFile>,
    /// `*.nvj.tmp` and `.tmp-marker-*` names in the journal directory.
    pub(crate) journal_tmps: Vec<String>,
    /// `*.nvj.tmp` names in the `audit/` directory.
    pub(crate) audit_tmps: Vec<String>,
    /// The first bad name.
    pub(crate) bad_name: Option<String>,
    /// Every snapshot: its length and scan.
    pub(crate) snapshots: BTreeMap<u64, (u64, Result<SnapshotScan, recover::SnapshotInvalid>)>,
    /// Every `audit-` file.
    pub(crate) audits: BTreeMap<u64, AuditFile>,
    /// The valid marker segments, by index.
    pub(crate) markers: Vec<Marker>,
    /// A `log-` whose frame 1 is a `0x8002` that is not a valid marker.
    pub(crate) bad_marker: bool,
    /// The index of the live run's first segment.
    pub(crate) live_from: usize,
    /// The live run's scan (one 0.43 chain).
    pub(crate) live: Recovery,
    /// The newest snapshot's seq.
    pub(crate) s_new: Option<u64>,
    /// The orphan threshold: max(S_new, the S the highest marker names).
    pub(crate) t: u64,
}

/// Every Phase A read of the open passes through here: the journal and `audit/` directory listings and the whole-file
/// reads of `log-`, `snapshot-` and `audit-` files (SEAM-19 §3.20 Recovery; plan Q-D5 as ruled by nv-stx, the owner).
/// The open fails (`MGT_LOCAL_PERSIST_FAILED`), nothing is written and nothing is latched, so the next start retries
/// it. The log names the file (a fixed journal name, never a path) and the errno class. The open's remaining I/O
/// errors (Phase B's directory listings, `load`'s stat, existence probe and append-open) fail closed without this log
/// line until WP-D0-05 S4c-2d, which logs every open-time I/O error and makes readiness report a failed open. The error
/// is returned unchanged.
fn read_failed(file: &str, e: io::Error) -> io::Error {
    // SEAM-19 INV-DEP-09: an unreadable file fails the open, never a read-only latch and never a partial open
    tracing::error!(
        f.file = file,
        f.errno_class = ?e.kind(),
        "host journal: a file could not be read at open; the open fails and is retried at the next start"
    );
    e
}

/// Reads `dir/name` whole at open, through [`read_failed`] on error.
fn read_whole(dir: &Path, name: &str) -> io::Result<Vec<u8>> {
    fs::read(dir.join(name)).map_err(|e| read_failed(name, e))
}

fn read_dir_names(dir: &Path) -> io::Result<Vec<String>> {
    let fail = |e: io::Error| {
        let name = dir.file_name().map(|n| n.to_string_lossy().into_owned());
        read_failed(name.as_deref().unwrap_or_default(), e)
    };
    let mut v = Vec::new();
    match fs::read_dir(dir) {
        Ok(rd) => {
            for e in rd {
                v.push(e.map_err(fail)?.file_name().to_string_lossy().into_owned());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(e)),
    }
    v.sort();
    Ok(v)
}

/// Parses an `audit-<x>` file whose range starts above `prev`: frames of `0x0100` only, bit1 set, no snapshot or
/// tombstone bit, seqs strictly increasing in (prev, x], no torn tail.
fn parse_audit(bytes: &[u8], prev: u64, x: u64) -> Result<Vec<Frame>, usize> {
    let mut off = 0usize;
    let mut last = prev;
    let mut v = Vec::new();
    while off < bytes.len() {
        let Decoded::Ok(f, n) = decode(bytes.get(off..).unwrap_or_default()) else {
            return Err(off);
        };
        if f.record_type != AUDIT_RECORD
            || f.flags & FLAG_AUDIT == 0
            || f.flags & (FLAG_SNAPSHOT | FLAG_TOMBSTONE) != 0
            || f.seq <= last
            || f.seq > x
        {
            return Err(off);
        }
        last = f.seq;
        v.push(f);
        off = off.saturating_add(n);
    }
    Ok(v)
}

/// The first two frames of a segment, as far as they decode.
fn first_two(bytes: &[u8]) -> (Option<Frame>, Option<Frame>) {
    let Decoded::Ok(f0, n) = decode(bytes) else {
        return (None, None);
    };
    let f1 = match decode(bytes.get(n..).unwrap_or_default()) {
        Decoded::Ok(f1, _) => Some(f1),
        _ => None,
    };
    (Some(f0), f1)
}

/// Phase A: reads both directories and scans them, writing nothing.
///
/// # Errors
/// A directory or file read failed (the open fails; nothing was written).
pub(crate) fn analyse(journal: &Path, audit: &Path) -> io::Result<Analysis> {
    let mut bad_name = None;
    let mut log_seqs = Vec::new();
    let mut journal_tmps = Vec::new();
    let mut snap_seqs = Vec::new();
    for n in read_dir_names(journal)? {
        if n.ends_with(".nvj.tmp") || n.starts_with(".tmp-marker-") {
            journal_tmps.push(n);
        } else if n.starts_with("log-") {
            match seq_of(&n, "log-") {
                Some(s) => log_seqs.push(s),
                None => {
                    bad_name.get_or_insert(n);
                }
            }
        } else if n.starts_with("snapshot-") {
            match seq_of(&n, "snapshot-") {
                Some(s) => snap_seqs.push(s),
                None => {
                    bad_name.get_or_insert(n);
                }
            }
        }
    }
    let mut audit_tmps = Vec::new();
    let mut audit_seqs = Vec::new();
    for n in read_dir_names(audit)? {
        if n.ends_with(".nvj.tmp") {
            audit_tmps.push(n);
        } else if n.starts_with("audit-") {
            match seq_of(&n, "audit-") {
                Some(s) => audit_seqs.push(s),
                None => {
                    bad_name.get_or_insert(n);
                }
            }
        }
    }
    log_seqs.sort_unstable();
    snap_seqs.sort_unstable();
    audit_seqs.sort_unstable();
    let mut logs = Vec::with_capacity(log_seqs.len());
    for s in log_seqs {
        logs.push(LogFile {
            seq: s,
            bytes: read_whole(journal, &log_name(s))?,
        });
    }
    let mut snapshots = BTreeMap::new();
    for s in snap_seqs {
        let b = read_whole(journal, &snapshot_name(s))?;
        let len = u64::try_from(b.len()).unwrap_or(u64::MAX);
        snapshots.insert(s, (len, recover::scan_snapshot(&b, s)));
    }
    let mut audits = BTreeMap::new();
    let mut prev = 0u64;
    for x in audit_seqs {
        if failpoint::fault(Fault::OpenAuditRead) {
            return Err(read_failed(&audit_name(x), io::Error::from_raw_os_error(5)));
        }
        let b = read_whole(audit, &audit_name(x))?;
        let len = u64::try_from(b.len()).unwrap_or(u64::MAX);
        audits.insert(
            x,
            AuditFile {
                len,
                frames: parse_audit(&b, prev, x),
            },
        );
        prev = x;
    }
    // markers: frame 1 of a `log-` decoding as 0x8002
    let mut markers = Vec::new();
    let mut bad_marker = false;
    for (i, l) in logs.iter().enumerate() {
        let (f0, f1) = first_two(&l.bytes);
        let Some(f1) = f1 else { continue };
        if f1.record_type != TOMBSTONE {
            continue;
        }
        let valid = f0
            .as_ref()
            .is_some_and(|h| h.record_type == JOURNAL_HEADER && h.seq == l.seq && h.flags == 0)
            && f1.flags == 0
            && f1.payload_version == tombstone::PAYLOAD_VERSION
            && Some(f1.seq) == l.seq.checked_add(1);
        match tombstone::decode(&f1.payload) {
            Ok(run)
                if valid
                    && run.family == TOMBSTONE
                    && run.first_seq == 1
                    && Some(run.last_seq) == l.seq.checked_sub(1) =>
            {
                markers.push(Marker {
                    index: i,
                    names: run.last_seq,
                    run,
                });
            }
            _ => bad_marker = true,
        }
    }
    let live_from = markers.last().map_or(0, |m| m.index);
    let refs: Vec<&[u8]> = logs
        .iter()
        .skip(live_from)
        .map(|l| l.bytes.as_slice())
        .collect();
    let live = recover::scan(&refs);
    let s_new = snapshots.keys().next_back().copied();
    let t = s_new
        .unwrap_or(0)
        .max(markers.last().map_or(0, |m| m.names));
    Ok(Analysis {
        logs,
        journal_tmps,
        audit_tmps,
        bad_name,
        snapshots,
        audits,
        markers,
        bad_marker,
        live_from,
        live,
        s_new,
        t,
    })
}

// ---- checks ----

type Check = Result<(), &'static str>;

fn need(ok: bool, why: &'static str) -> Check {
    if ok { Ok(()) } else { Err(why) }
}

/// Kept-frame equality (MED-2): type, payload version, seq and payload; never the encoded bytes or flags.
fn eq_kept(k: &Frame, f: &Frame) -> bool {
    k.record_type == f.record_type
        && k.payload_version == f.payload_version
        && k.seq == f.seq
        && k.payload == f.payload
}

fn in_run(runs: &[Tombstone], family: u16, seq: u64) -> bool {
    runs.iter()
        .any(|r| r.family == family && r.first_seq <= seq && seq <= r.last_seq)
}

/// The tombstone family a dropped frame of `record_type` counts in: headers and markers in the `0x8001` run.
fn family_of(record_type: u16) -> u16 {
    if record_type == TOMBSTONE {
        JOURNAL_HEADER
    } else {
        record_type
    }
}

fn sigma(runs: &[Tombstone]) -> u64 {
    runs.iter().fold(0u64, |a, r| a.saturating_add(r.dropped))
}

impl Analysis {
    fn snapshot(&self, s: u64) -> Option<&SnapshotScan> {
        self.snapshots.get(&s).and_then(|(_, r)| r.as_ref().ok())
    }

    fn newest(&self) -> Result<(u64, &SnapshotScan), &'static str> {
        let s = self.s_new.ok_or("no snapshot")?;
        Ok((
            s,
            self.snapshot(s)
                .ok_or("the newest snapshot does not scan")?,
        ))
    }

    fn audit_frames(&self, x: u64) -> Option<&[Frame]> {
        self.audits
            .get(&x)
            .and_then(|a| a.frames.as_ref().ok())
            .map(Vec::as_slice)
    }

    /// The live run's last committed seq.
    pub(crate) fn last_seq(&self) -> Option<u64> {
        self.live.frames.last().map(|f| f.seq)
    }

    /// Every `audit-` file at or below T scans.
    fn audits_valid(&self) -> Check {
        need(
            self.audits.range(..=self.t).all(|(_, a)| a.frames.is_ok()),
            "an audit- file does not scan",
        )
    }

    /// The live run scans (no damage) and holds no snapshot or tombstone bit, and no `0x8002` but the marker at its
    /// frame 1.
    fn live_clean(&self) -> Check {
        need(
            self.live.state == State::Writable,
            "the live run does not scan",
        )?;
        let has_marker = self
            .markers
            .last()
            .is_some_and(|m| m.index == self.live_from);
        for (k, f) in self.live.frames.iter().enumerate() {
            need(
                f.flags & (FLAG_SNAPSHOT | FLAG_TOMBSTONE) == 0,
                "a snapshot or tombstone bit in log-",
            )?;
            if f.record_type == TOMBSTONE {
                need(has_marker && k == 1, "a 0x8002 outside a marker's frame 1")?;
            }
        }
        Ok(())
    }

    fn common(&self) -> Check {
        need(self.bad_name.is_none(), "a bad name")?;
        need(
            !self.bad_marker,
            "damage in a marker segment's frames 0 or 1",
        )?;
        Ok(())
    }

    /// The newest snapshot's coverage: its kept seqs, the moved seqs of every `audit-` file at or below it, and its
    /// runs' `dropped` are 1..=S exactly, and every seq neither kept nor moved lies in a run.
    fn coverage(&self) -> Check {
        let (s, snap) = self.newest()?;
        let mut known: Vec<u64> = snap.kept.iter().map(|f| f.seq).collect();
        for (_, a) in self.audits.range(..=s) {
            let frames = a
                .frames
                .as_ref()
                .map_err(|_| "an audit- file does not scan")?;
            known.extend(frames.iter().map(|f| f.seq));
        }
        known.sort_unstable();
        let n = u64::try_from(known.len()).unwrap_or(u64::MAX);
        need(
            known.windows(2).all(|w| w.first() != w.get(1)) && known.last().is_none_or(|l| *l <= s),
            "a seq is both kept and moved",
        )?;
        need(n.saturating_add(sigma(&snap.tombstones)) == s, "coverage")?;
        // every gap seq lies in a run: the gaps are intervals between known seqs
        let mut prev = 0u64;
        for q in known
            .iter()
            .copied()
            .chain(std::iter::once(s.saturating_add(1)))
        {
            let mut g = prev.saturating_add(1);
            while g < q {
                // the run covering g, extended as far as runs reach
                let reach = snap
                    .tombstones
                    .iter()
                    .filter(|r| r.first_seq <= g && g <= r.last_seq)
                    .map(|r| r.last_seq)
                    .max()
                    .ok_or("a dropped seq outside every run")?;
                g = reach.saturating_add(1);
            }
            prev = q;
        }
        Ok(())
    }

    /// The marker's keys against `snap`: key 4 is the sum of its runs' `dropped`.
    fn keys_match(m: &Marker, snap: &SnapshotScan) -> Check {
        need(
            m.run.dropped == sigma(&snap.tombstones),
            "the marker's key 4",
        )
    }

    fn rule_zero(&self) -> Check {
        self.common()?;
        need(self.snapshots.is_empty(), "a snapshot exists")?;
        need(self.markers.is_empty(), "a marker exists")?;
        // R8-3: at least one log-, or nothing but tmp files
        need(
            !self.logs.is_empty() || self.audits.is_empty(),
            "audit- files without any log-",
        )?;
        need(
            self.live.frames.iter().all(|f| {
                f.record_type != TOMBSTONE && f.flags & (FLAG_SNAPSHOT | FLAG_TOMBSTONE) == 0
            }),
            "a 0x8002, snapshot or tombstone frame in log-",
        )?;
        need(
            self.live.frames.first().is_none_or(|f| f.seq == 1),
            "the chain does not start at seq 1",
        )
    }

    fn rule_one(&self) -> Check {
        self.common()?;
        let (s, snap) = self.newest()?;
        let [m] = self.markers.as_slice() else {
            return Err("not exactly one marker segment");
        };
        need(m.index == 0, "a log- below the marker")?;
        need(m.names == s, "the marker does not name the newest snapshot")?;
        Self::keys_match(m, snap)?;
        self.live_clean()?;
        self.audits_valid()?;
        self.coverage()
    }

    fn rule_one_b(&self) -> Check {
        self.common()?;
        let (s, snap) = self.newest()?;
        let m = self.markers.last().ok_or("no marker")?;
        need(m.names == s, "the marker does not name the newest snapshot")?;
        need(m.index > 0, "no log- below the marker")?;
        Self::keys_match(m, snap)?;
        self.live_clean()?;
        self.audits_valid()?;
        self.coverage()?;
        let kept: BTreeMap<u64, &Frame> = snap.kept.iter().map(|f| (f.seq, f)).collect();
        for l in self.logs.iter().take(m.index) {
            // R7-2: each leftover alone: internally contiguous, no torn tail
            let r = recover::scan(&[l.bytes.as_slice()]);
            need(
                r.state == State::Writable && r.truncate.is_none(),
                "a covered segment does not scan",
            )?;
            need(
                r.frames
                    .first()
                    .is_some_and(|h| h.record_type == JOURNAL_HEADER && h.seq == l.seq),
                "a covered segment's header",
            )?;
            for (k, f) in r.frames.iter().enumerate() {
                need(f.seq <= s, "a straddle below the marker")?;
                need(
                    f.flags & (FLAG_SNAPSHOT | FLAG_TOMBSTONE) == 0,
                    "a snapshot or tombstone bit in log-",
                )?;
                // M-a: keyed by seq
                if let Some(kf) = kept.get(&f.seq) {
                    need(
                        eq_kept(kf, f),
                        "a covered frame differs from the kept frame",
                    )?;
                    continue;
                }
                if f.record_type == AUDIT_RECORD {
                    let held = self
                        .audits
                        .range(f.seq..)
                        .next()
                        .and_then(|(_, a)| a.frames.as_ref().ok())
                        .is_some_and(|v| v.iter().any(|x| x == f));
                    need(held, "a covered audit record is not in audit-")?;
                    continue;
                }
                if f.record_type == TOMBSTONE {
                    // an older marker (§8.16 H1): frame 1 of its segment, naming an older snapshot
                    let older = k == 1
                        && tombstone::decode(&f.payload)
                            .is_ok_and(|t| t.family == TOMBSTONE && t.last_seq < s);
                    need(older, "a 0x8002 below the marker that is no older marker")?;
                }
                let fam = family_of(f.record_type);
                need(
                    fam == JOURNAL_HEADER || FOLD_ELIGIBLE.contains(&fam),
                    "a covered frame of a never-fold type is not kept",
                )?;
                need(
                    in_run(&snap.tombstones, fam, f.seq),
                    "a covered frame outside its run",
                )?;
            }
        }
        Ok(())
    }

    /// Rules 2 and 3's shared precondition: one snapshot, no marker, `audit-<S>` and nothing below it, the chain from
    /// seq 1 through at least S.
    fn first_compaction(&self) -> Result<(u64, &SnapshotScan), &'static str> {
        self.common()?;
        let (s, snap) = self.newest()?;
        need(self.snapshots.len() == 1, "more than one snapshot")?;
        need(self.markers.is_empty(), "a marker exists")?;
        self.live_clean()?;
        self.audits_valid()?;
        need(self.audit_frames(s).is_some(), "audit-<S> is missing")?;
        need(
            self.audits.range(..s).next().is_none(),
            "an audit- file below the snapshot",
        )?;
        need(
            self.live.frames.first().is_some_and(|f| f.seq == 1),
            "the chain is incomplete below the snapshot",
        )?;
        need(
            self.last_seq().is_some_and(|l| l >= s),
            "the chain ends below the snapshot",
        )?;
        Ok((s, snap))
    }

    /// M6: the chain's `0x0100` frames in (lo, hi] equal `audit-<hi>`'s, byte for byte, both ways.
    fn two_way(&self, lo: u64, hi: u64) -> Check {
        let chain: Vec<&Frame> = self
            .live
            .frames
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD && f.seq > lo && f.seq <= hi)
            .collect();
        let file = self.audit_frames(hi).ok_or("audit-<S> is missing")?;
        need(
            chain.len() == file.len() && chain.iter().zip(file).all(|(a, b)| *a == b),
            "the two-way audit check",
        )
    }

    fn rule_two(&self) -> Check {
        let (s, snap) = self.first_compaction()?;
        need(self.last_seq() == Some(s), "frames above the snapshot")?;
        self.coverage()?;
        self.two_way(0, s)?;
        // N-7: the owner-free re-verify
        let kept: BTreeMap<u64, &Frame> = snap.kept.iter().map(|f| (f.seq, f)).collect();
        let chain: BTreeMap<u64, &Frame> = self.live.frames.iter().map(|f| (f.seq, f)).collect();
        for k in &snap.kept {
            need(
                chain.get(&k.seq).is_some_and(|f| eq_kept(k, f)),
                "a kept frame differs from the chain",
            )?;
        }
        let mut counts: BTreeMap<u16, u64> = BTreeMap::new();
        let mut max_of: BTreeMap<u16, u64> = BTreeMap::new();
        for f in self
            .live
            .frames
            .iter()
            .filter(|f| f.record_type != AUDIT_RECORD)
        {
            if f.record_type != JOURNAL_HEADER {
                max_of.insert(f.record_type, f.seq);
            }
            if kept.contains_key(&f.seq) {
                continue;
            }
            let fam = family_of(f.record_type);
            need(
                fam == JOURNAL_HEADER || FOLD_ELIGIBLE.contains(&fam),
                "a dropped frame of a never-fold type",
            )?;
            need(
                in_run(&snap.tombstones, fam, f.seq),
                "a dropped frame outside its run",
            )?;
            let c = counts.entry(fam).or_insert(0);
            *c = c.saturating_add(1);
        }
        need(
            snap.tombstones
                .iter()
                .all(|r| counts.get(&r.family) == Some(&r.dropped))
                && counts.len() == snap.tombstones.len(),
            "a run's count",
        )?;
        // LOW-8: the max-seq frame of every folded type is kept, except a whole-group type's: its last upload may have
        // settled and been dropped whole (the compaction's post-condition proved that drop)
        need(
            FOLD_ELIGIBLE
                .iter()
                .filter(|t| !WHOLE_GROUP_ELIGIBLE.contains(t))
                .filter_map(|t| max_of.get(t))
                .all(|q| kept.contains_key(q)),
            "a folded type's last frame is not kept",
        )
    }

    fn rule_three(&self) -> Check {
        let (s, _) = self.first_compaction()?;
        need(
            self.last_seq().is_some_and(|l| l > s),
            "no frame above the snapshot",
        )?;
        self.two_way(0, s)
    }

    fn rule_four(&self) -> Check {
        self.common()?;
        let (s, snap) = self.newest()?;
        // (ii) exactly one marker segment, naming a present older snapshot, with no log- below it
        let [m] = self.markers.as_slice() else {
            return Err("(ii) not exactly one marker segment");
        };
        // (i) is implied: the marker names S_m < S_new
        need(m.names < s, "(i) the marker names the newest snapshot")?;
        need(m.index == 0, "(ii) a log- below the marker")?;
        let old = self
            .snapshot(m.names)
            .ok_or("(ii) the marker's snapshot is missing")?;
        Self::keys_match(m, old)?;
        self.live_clean()?;
        self.audits_valid()?;
        need(self.audit_frames(s).is_some(), "audit-<S_new> is missing")?;
        // (iii) the chain (S_m, S_new] is complete: the live run from S_m+1 through at least S_new (checked by the scan)
        need(
            self.live
                .frames
                .first()
                .is_some_and(|f| Some(f.seq) == m.names.checked_add(1)),
            "(iii) the live run does not start at S_m + 1",
        )?;
        need(
            self.last_seq().is_some_and(|l| l >= s),
            "(iii) the chain ends below S_new",
        )?;
        self.coverage()?;
        // (iv) the MED-3 base check against snapshot-S_m ∪ chain (S_m, S_new]
        let old_kept: BTreeMap<u64, &Frame> = old.kept.iter().map(|f| (f.seq, f)).collect();
        let new_kept: BTreeMap<u64, &Frame> = snap.kept.iter().map(|f| (f.seq, f)).collect();
        let chain: BTreeMap<u64, &Frame> = self
            .live
            .frames
            .iter()
            .filter(|f| f.seq <= s)
            .map(|f| (f.seq, f))
            .collect();
        for k in &snap.kept {
            let base = if k.seq <= m.names {
                old_kept.get(&k.seq)
            } else {
                chain.get(&k.seq)
            };
            need(
                base.is_some_and(|f| eq_kept(k, f)),
                "(iv) a kept frame differs from its base",
            )?;
        }
        let mut dropped = 0u64;
        let base_frames = old.kept.iter().chain(
            chain
                .values()
                .copied()
                .filter(|f| f.record_type != AUDIT_RECORD),
        );
        for f in base_frames {
            if new_kept.contains_key(&f.seq) {
                continue;
            }
            let fam = family_of(f.record_type);
            need(
                fam == JOURNAL_HEADER || FOLD_ELIGIBLE.contains(&fam),
                "(iv) a dropped frame of a never-fold type",
            )?;
            need(
                in_run(&snap.tombstones, fam, f.seq),
                "(iv) a dropped frame outside its run",
            )?;
            dropped = dropped.saturating_add(1);
        }
        need(
            sigma(&snap.tombstones).checked_sub(sigma(&old.tombstones)) == Some(dropped),
            "(iv) the dropped count",
        )?;
        self.two_way(m.names, s)
    }

    /// Each rule's precondition, checked on its own.
    pub(crate) fn check(&self, rule: Rule) -> Check {
        match rule {
            Rule::Zero => self.rule_zero(),
            Rule::One => self.rule_one(),
            Rule::OneB => self.rule_one_b(),
            Rule::Two => self.rule_two(),
            Rule::Three => self.rule_three(),
            Rule::Four => self.rule_four(),
            Rule::Five => Err("rule 5 is no precondition"),
        }
    }

    /// The rules whose preconditions hold.
    pub(crate) fn holding(&self) -> Vec<Rule> {
        [
            Rule::Zero,
            Rule::One,
            Rule::OneB,
            Rule::Two,
            Rule::Three,
            Rule::Four,
        ]
        .into_iter()
        .filter(|r| self.check(*r).is_ok())
        .collect()
    }

    /// The one rule that holds, else [`Rule::Five`].
    pub(crate) fn rule(&self) -> Rule {
        match self.holding().as_slice() {
            [one] => *one,
            _ => Rule::Five,
        }
    }

    /// Why the directories are rule 5: the most specific damage, else the most specific rule's first failed check.
    pub(crate) fn damage(&self) -> Damage {
        if let Some(n) = &self.bad_name {
            return Damage::BadName(n.clone());
        }
        if let State::ReadOnly(why) = &self.live.state {
            return Damage::Scan(why.clone());
        }
        if let Some(s) = self.s_new
            && let Some((_, Err(e))) = self.snapshots.get(&s)
        {
            return Damage::Snapshot {
                seq: s,
                offset: e.offset,
            };
        }
        if let Some((x, off)) = self
            .audits
            .range(..=self.t)
            .find_map(|(x, a)| a.frames.as_ref().err().map(|o| (*x, *o)))
        {
            return Damage::Audit {
                seq: x,
                offset: off,
            };
        }
        if self.s_new.is_some() && self.coverage() == Err("coverage") {
            return Damage::Coverage;
        }
        let why = if self.markers.is_empty() {
            self.check(if self.s_new.is_some() {
                Rule::Two
            } else {
                Rule::Zero
            })
        } else if self.markers.last().map(|m| m.names) == self.s_new {
            self.check(if self.live_from == 0 {
                Rule::One
            } else {
                Rule::OneB
            })
        } else {
            self.check(Rule::Four)
        };
        Damage::Layout(why.err().unwrap_or("more than one rule holds"))
    }
}

/// The rules whose preconditions hold for the directories (exactly one, for every reachable state).
///
/// # Errors
/// A directory or file read failed.
pub(crate) fn rules_holding(journal: &Path, audit: &Path) -> io::Result<Vec<Rule>> {
    Ok(analyse(journal, audit)?.holding())
}

/// The one rule whose precondition holds, else [`Rule::Five`].
///
/// # Errors
/// A directory or file read failed.
pub(crate) fn classify(journal: &Path, audit: &Path) -> io::Result<Rule> {
    Ok(analyse(journal, audit)?.rule())
}
