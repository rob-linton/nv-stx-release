//! The durable NVJ1 journal store (SEAM-19 §3.20 "Append" and "Recovery"; INV-DEP-09; WP-D0-04 task 3 slice 2).
//!
//! Layout: `log-<seq:016x>.nvj` segments in one directory, each starting with a `JournalHeader`, rolled at 1 MiB and
//! only between batches. A batch is written with one `write_all` and acknowledged only after one `sync_data`
//! (`fdatasync`). A new segment is created as a temp file, `sync_all`ed, renamed, and the directory is then
//! `sync_all`ed. Opening runs the recovery scan: a torn tail is truncated (then `sync_all`, then the directory); a
//! damaged journal is `ReadOnly`, keeps its frames for diagnosis, and is never truncated, deleted or rewritten.
//! One writer only: `open` holds an exclusive lock on `journal.lock`.
//!
//! The management host renders every [`PersistError`] as `MGT_LOCAL_PERSIST_FAILED` (SEAM-17 §3.8). Not yet in scope:
//! snapshots and compaction, `audit-` segments and the audit reserve, group commit.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::frame::{FLAG_BATCH_END, FLAG_BATCH_START, Frame, HEADER_LEN, Invalid, JOURNAL_HEADER};
use super::recover::{self, State};

/// Segments roll at 1 MiB, between batches (SEAM-19 §3.20).
pub(crate) const SEGMENT_MAX: u64 = 1 << 20;
/// The journal share of the 16 MiB state budget (SEAM-19 §3.20 budgets).
pub(crate) const JOURNAL_BUDGET: u64 = 4 << 20;
/// `JournalHeader` payload format version.
const HEADER_FORMAT: u64 = 1;

/// Why an append was refused. Every variant is rendered as `MGT_LOCAL_PERSIST_FAILED`.
#[derive(Debug)]
pub(crate) enum PersistError {
    /// The journal is read-only (damaged at open, or after an earlier I/O failure).
    ReadOnly,
    /// The batch would exceed the journal share of the state budget; nothing was written.
    Budget,
    /// Another store holds the journal directory.
    Locked,
    /// The batch is empty or a record is not encodable; nothing was written.
    Invalid,
    /// A write or sync failed. The outcome is **unknown** (SEAM-20 `Effect::Unknown`): the bytes may survive a crash
    /// and be found complete at the next open, so the caller must never report "not applied" and must reconcile by
    /// identity after a restart. The store is read-only from here on.
    Io(io::Error),
}

impl std::fmt::Display for PersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PersistError::ReadOnly => f.write_str("the host journal is read-only"),
            PersistError::Budget => f.write_str("the host journal budget is full"),
            PersistError::Locked => f.write_str("the host journal is held by another writer"),
            PersistError::Invalid => f.write_str("the journal batch is invalid"),
            PersistError::Io(e) => write!(f, "host journal I/O failed, outcome unknown: {e}"),
        }
    }
}

/// Why the store refuses appends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadOnlyReason {
    Scan(recover::ReadOnly),
    /// A `log-` file whose name is not `log-<16 lowercase hex>.nvj`.
    BadSegmentName(String),
    /// A write or sync failed after open.
    AfterIoError,
}

struct Segment {
    file: File,
    len: u64,
    /// Whether the segment holds anything after its `JournalHeader`.
    has_batches: bool,
}

/// An open journal.
pub(crate) struct Store {
    dir: PathBuf,
    _lock: File,
    node_id: [u8; 16],
    read_only: Option<ReadOnlyReason>,
    frames: Vec<Frame>,
    next_seq: u64,
    segment: Option<Segment>,
    total: u64,
    budget: u64,
    syncs: u64,
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn segment_seq(name: &str) -> Option<u64> {
    let hex = name.strip_prefix("log-")?.strip_suffix(".nvj")?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// CBOR (RFC 8949 §3.1) head of major type `major` with argument `v`, shortest form (deterministic, §4.2.1).
fn cbor_head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    if let Ok(b) = u8::try_from(v)
        && b < 24
    {
        out.push(m | b);
    } else if let Ok(b) = u8::try_from(v) {
        out.extend_from_slice(&[m | 24, b]);
    } else if let Ok(s) = u16::try_from(v) {
        out.push(m | 25);
        out.extend_from_slice(&s.to_be_bytes());
    } else if let Ok(w) = u32::try_from(v) {
        out.push(m | 26);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// `JournalHeader` payload: `{1: format_version, 2: node_id (16-byte bstr), 3: created_seq}`, integer keys ascending.
// SEAM-19 OD-DEP-10: deterministic CBOR is the only body encoding of a state record.
fn header_payload(node_id: &[u8; 16], seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    cbor_head(&mut out, 5, 3); // map(3)
    cbor_head(&mut out, 0, 1);
    cbor_head(&mut out, 0, HEADER_FORMAT);
    cbor_head(&mut out, 0, 2);
    cbor_head(&mut out, 2, 16);
    out.extend_from_slice(node_id);
    cbor_head(&mut out, 0, 3);
    cbor_head(&mut out, 0, seq);
    out
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl Store {
    /// Opens (or creates) the journal in `dir`, holding it exclusively, and runs recovery.
    pub(crate) fn open(dir: &Path, node_id: [u8; 16]) -> Result<Store, PersistError> {
        Self::open_with_budget(dir, node_id, JOURNAL_BUDGET)
    }

    pub(crate) fn open_with_budget(
        dir: &Path,
        node_id: [u8; 16],
        budget: u64,
    ) -> Result<Store, PersistError> {
        fs::create_dir_all(dir).map_err(PersistError::Io)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("journal.lock"))
            .map_err(PersistError::Io)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(PersistError::Locked),
            Err(TryLockError::Error(e)) => return Err(PersistError::Io(e)),
        }
        let mut store = Store {
            dir: dir.to_path_buf(),
            _lock: lock,
            node_id,
            read_only: None,
            frames: Vec::new(),
            next_seq: 1,
            segment: None,
            total: 0,
            budget,
            syncs: 0,
        };
        let mut names: Vec<(u64, String)> = Vec::new();
        for e in fs::read_dir(dir).map_err(PersistError::Io)? {
            let name = e
                .map_err(PersistError::Io)?
                .file_name()
                .to_string_lossy()
                .into_owned();
            if !name.starts_with("log-") {
                continue;
            }
            if name.ends_with(".nvj.tmp") {
                // a segment that was never renamed into place is not part of the journal
                fs::remove_file(dir.join(&name)).map_err(PersistError::Io)?;
                sync_dir(dir).map_err(PersistError::Io)?;
                continue;
            }
            match segment_seq(&name) {
                Some(s) => names.push((s, name)),
                None => {
                    store.read_only = Some(ReadOnlyReason::BadSegmentName(name));
                    return Ok(store);
                }
            }
        }
        names.sort_unstable();
        let mut bytes: Vec<Vec<u8>> = Vec::with_capacity(names.len());
        for (_, n) in &names {
            bytes.push(fs::read(dir.join(n)).map_err(PersistError::Io)?);
        }
        let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
        let r = recover::scan(&refs);
        store.frames = r.frames;
        if let State::ReadOnly(why) = r.state {
            // SEAM-19 INV-DEP-09: a damaged journal keeps its frames for diagnosis and is never truncated or reset
            store.read_only = Some(ReadOnlyReason::Scan(why));
            return Ok(store);
        }
        store.next_seq = store.frames.last().map_or(1, |f| f.seq.saturating_add(1));
        let mut lens: Vec<u64> = bytes.iter().map(|b| len_u64(b.len())).collect();
        if let Some((i, at)) = r.truncate {
            // SEAM-19 INV-DEP-09: the torn tail and its unfinished batch are cut, durably, before any append
            let (_, name) = names.get(i).ok_or(PersistError::Invalid)?;
            let path = dir.join(name);
            let f = OpenOptions::new()
                .write(true)
                .open(&path)
                .map_err(PersistError::Io)?;
            f.set_len(len_u64(at)).map_err(PersistError::Io)?;
            f.sync_all().map_err(PersistError::Io)?;
            if at == 0 {
                // its own JournalHeader was torn: the segment holds nothing, so it goes
                drop(f);
                fs::remove_file(&path).map_err(PersistError::Io)?;
                names.truncate(i);
                lens.truncate(i);
            } else if let Some(l) = lens.get_mut(i) {
                *l = len_u64(at);
            }
            sync_dir(dir).map_err(PersistError::Io)?;
        }
        store.total = lens.iter().fold(0u64, |a, b| a.saturating_add(*b));
        if let (Some((_, name)), Some(len)) = (names.last(), lens.last()) {
            let file = OpenOptions::new()
                .append(true)
                .open(dir.join(name))
                .map_err(PersistError::Io)?;
            let header_only = store
                .frames
                .last()
                .is_some_and(|f| f.record_type == JOURNAL_HEADER);
            store.segment = Some(Segment {
                file,
                len: *len,
                has_batches: !header_only,
            });
        } else {
            store.new_segment()?;
        }
        Ok(store)
    }

    /// Writes a new segment holding only a `JournalHeader`: temp file, `sync_all`, rename, directory `sync_all`.
    fn new_segment(&mut self) -> Result<(), PersistError> {
        let seq = self.next_seq;
        let header = Frame {
            flags: 0,
            seq,
            record_type: JOURNAL_HEADER,
            payload_version: 1,
            payload: header_payload(&self.node_id, seq),
        };
        let bytes = header.encode().map_err(|_| PersistError::Invalid)?;
        let name = format!("log-{seq:016x}.nvj");
        let tmp = self.dir.join(format!("{name}.tmp"));
        let path = self.dir.join(&name);
        let made = (|| -> io::Result<File> {
            let mut t = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            t.write_all(&bytes)?;
            t.sync_all()?;
            drop(t);
            fs::rename(&tmp, &path)?;
            sync_dir(&self.dir)?;
            OpenOptions::new().append(true).open(&path)
        })();
        let file = match made {
            Ok(f) => f,
            Err(e) => {
                self.read_only = Some(ReadOnlyReason::AfterIoError);
                return Err(PersistError::Io(e));
            }
        };
        let len = len_u64(bytes.len());
        self.segment = Some(Segment {
            file,
            len,
            has_batches: false,
        });
        self.total = self.total.saturating_add(len);
        self.next_seq = seq.saturating_add(1);
        self.frames.push(header);
        Ok(())
    }

    /// Appends one mutation as one batch and returns its last `seq`, only after `fdatasync` succeeded.
    pub(crate) fn append_batch(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
        if self.read_only.is_some() {
            return Err(PersistError::ReadOnly);
        }
        if records.is_empty() || records.iter().any(|(t, _, _)| *t == JOURNAL_HEADER) {
            return Err(PersistError::Invalid);
        }
        let size = records.iter().fold(0u64, |a, (_, _, p)| {
            a.saturating_add(len_u64(HEADER_LEN))
                .saturating_add(len_u64(p.len()))
        });
        let roll = self
            .segment
            .as_ref()
            .is_none_or(|s| s.has_batches && s.len.saturating_add(size) > SEGMENT_MAX);
        let header_cost = if roll {
            len_u64(HEADER_LEN).saturating_add(32)
        } else {
            0
        };
        if self.total.saturating_add(size).saturating_add(header_cost) > self.budget {
            return Err(PersistError::Budget);
        }
        if roll {
            self.new_segment()?;
        }
        let first = self.next_seq;
        let last_index = records.len().saturating_sub(1);
        let mut frames = Vec::with_capacity(records.len());
        let mut bytes = Vec::new();
        for (k, (record_type, payload_version, payload)) in records.iter().enumerate() {
            let mut flags = 0u16;
            if k == 0 {
                flags |= FLAG_BATCH_START;
            }
            if k == last_index {
                flags |= FLAG_BATCH_END;
            }
            let f = Frame {
                flags,
                seq: first.saturating_add(len_u64(k)),
                record_type: *record_type,
                payload_version: *payload_version,
                payload: payload.clone(),
            };
            bytes.extend(f.encode().map_err(|_: Invalid| PersistError::Invalid)?);
            frames.push(f);
        }
        let Some(seg) = self.segment.as_mut() else {
            return Err(PersistError::Invalid);
        };
        // SEAM-19 INV-DEP-09: one write and one fdatasync; acknowledged only after the sync succeeded
        let written = seg
            .file
            .write_all(&bytes)
            .and_then(|()| seg.file.sync_data());
        if let Err(e) = written {
            self.read_only = Some(ReadOnlyReason::AfterIoError);
            return Err(PersistError::Io(e));
        }
        self.syncs = self.syncs.saturating_add(1);
        seg.len = seg.len.saturating_add(len_u64(bytes.len()));
        seg.has_batches = true;
        self.total = self.total.saturating_add(len_u64(bytes.len()));
        let last = frames.last().map_or(first, |f| f.seq);
        self.next_seq = last.saturating_add(1);
        self.frames.extend(frames);
        Ok(last)
    }

    /// Committed frames, in order (for diagnosis and for the state layer).
    pub(crate) fn frames(&self) -> &[Frame] {
        &self.frames
    }

    pub(crate) fn read_only(&self) -> Option<&ReadOnlyReason> {
        self.read_only.as_ref()
    }

    /// Batches acknowledged after their `fdatasync` (one sync per batch).
    pub(crate) fn syncs(&self) -> u64 {
        self.syncs
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TmpDir(PathBuf);
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(tag: &str) -> TmpDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "nvstx-journal-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        TmpDir(p)
    }
    const NODE: [u8; 16] = [7; 16];

    fn batch(n: u8, len: usize) -> Vec<(u16, u16, Vec<u8>)> {
        vec![
            (0x8013, 1, vec![n; len]),
            (0x0040, 1, vec![n; 3]),
            (0x0100, 1, vec![n; 5]),
        ]
    }

    fn logs(d: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("log-"))
            .collect();
        v.sort();
        v
    }

    /// LOW-1: the header payload against a hand-written RFC 8949 encoding.
    #[test]
    fn journal_header_payload_is_deterministic_cbor() {
        let mut want = vec![0xA3, 0x01, 0x01, 0x02, 0x50];
        want.extend_from_slice(&NODE);
        want.extend_from_slice(&[0x03, 0x19, 0x01, 0x00]); // 3: 256
        assert_eq!(header_payload(&NODE, 256), want);
        assert_eq!(header_payload(&NODE, 1)[21..], [0x03, 0x01]);
    }

    #[test]
    fn appended_batches_survive_reopen_and_each_sync_precedes_the_ack() {
        let d = tmp("roundtrip");
        let mut s = Store::open(&d.0, NODE).unwrap();
        for n in 0..3 {
            s.append_batch(&batch(n, 10)).unwrap();
        }
        assert_eq!(s.syncs(), 3, "one fdatasync per acknowledged batch");
        let want = s.frames().to_vec();
        drop(s);
        let s = Store::open(&d.0, NODE).unwrap();
        assert_eq!(s.read_only(), None);
        assert_eq!(s.frames(), want.as_slice());
        assert_eq!(s.frames()[0].record_type, JOURNAL_HEADER);
        let seqs: Vec<u64> = s.frames().iter().map(|f| f.seq).collect();
        assert_eq!(seqs, (1..=10).collect::<Vec<_>>());
    }

    #[test]
    fn segments_roll_between_batches_and_each_starts_with_a_header() {
        let d = tmp("roll");
        let mut s = Store::open(&d.0, NODE).unwrap();
        for n in 0..40 {
            s.append_batch(&batch(n, 60_000)).unwrap(); // ~60 KiB per batch: rolls past 1 MiB
        }
        let all = s.frames().to_vec();
        drop(s);
        let files = logs(&d.0);
        assert!(files.len() >= 2, "{files:?}");
        for f in &files {
            let b = fs::read(f).unwrap();
            assert!(b.len() as u64 <= SEGMENT_MAX, "{f:?}");
            let r = recover::scan(&[&b]);
            assert_eq!(r.state, State::Writable, "{f:?}: no batch spans segments");
            assert_eq!(r.frames[0].record_type, JOURNAL_HEADER);
        }
        assert_eq!(Store::open(&d.0, NODE).unwrap().frames(), all.as_slice());
    }

    /// PRESERVE: a torn final batch is cut durably at open; the store stays writable and seq continues.
    #[test]
    fn a_torn_tail_is_truncated_at_open_and_appends_continue() {
        let d = tmp("torn");
        let mut s = Store::open(&d.0, NODE).unwrap();
        s.append_batch(&batch(1, 10)).unwrap();
        let kept = s.frames().to_vec();
        s.append_batch(&batch(2, 10)).unwrap();
        drop(s);
        let last = logs(&d.0).pop().unwrap();
        let len = fs::metadata(&last).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&last)
            .unwrap()
            .set_len(len - 4)
            .unwrap();
        let mut s = Store::open(&d.0, NODE).unwrap();
        assert_eq!(s.read_only(), None);
        assert_eq!(s.frames(), kept.as_slice(), "the torn batch is gone whole");
        let cut = fs::metadata(&last).unwrap().len();
        assert_eq!(
            cut,
            kept.iter()
                .map(|f| 32 + f.payload.len() as u64)
                .sum::<u64>()
        );
        assert_eq!(s.append_batch(&batch(3, 10)).unwrap(), 7);
        drop(s);
        assert_eq!(Store::open(&d.0, NODE).unwrap().frames().len(), 7);
    }

    /// DENY: mid-file damage makes the store read-only, refuses appends and leaves the file byte-identical.
    #[test]
    fn a_damaged_journal_is_read_only_and_never_rewritten() {
        let d = tmp("damaged");
        let mut s = Store::open(&d.0, NODE).unwrap();
        s.append_batch(&batch(1, 10)).unwrap();
        s.append_batch(&batch(2, 10)).unwrap();
        drop(s);
        let last = logs(&d.0).pop().unwrap();
        let mut b = fs::read(&last).unwrap();
        let at = b.len() / 2; // inside a complete frame with data after it
        b[at] ^= 0x40;
        fs::write(&last, &b).unwrap();
        let mut s = Store::open(&d.0, NODE).unwrap();
        assert!(
            matches!(s.read_only(), Some(ReadOnlyReason::Scan(_))),
            "{:?}",
            s.read_only()
        );
        assert!(matches!(
            s.append_batch(&batch(3, 10)),
            Err(PersistError::ReadOnly)
        ));
        drop(s);
        assert_eq!(
            fs::read(&last).unwrap(),
            b,
            "a read-only journal is never touched"
        );
    }

    #[test]
    fn the_budget_refuses_a_batch_that_does_not_fit_and_writes_nothing() {
        let d = tmp("budget");
        let mut s = Store::open_with_budget(&d.0, NODE, 400).unwrap();
        s.append_batch(&batch(1, 10)).unwrap(); // PRESERVE: fits
        let before = s.frames().len();
        let bytes = fs::read(logs(&d.0).pop().unwrap()).unwrap();
        assert!(matches!(
            s.append_batch(&batch(2, 300)),
            Err(PersistError::Budget)
        ));
        assert_eq!(s.frames().len(), before);
        assert_eq!(fs::read(logs(&d.0).pop().unwrap()).unwrap(), bytes);
        assert_eq!(
            s.read_only(),
            None,
            "a budget refusal is not an I/O failure"
        );
    }

    #[test]
    fn empty_batches_header_records_and_bad_segment_names_are_refused() {
        let d = tmp("refusals");
        let mut s = Store::open(&d.0, NODE).unwrap();
        assert!(matches!(s.append_batch(&[]), Err(PersistError::Invalid)));
        assert!(matches!(
            s.append_batch(&[(JOURNAL_HEADER, 1, vec![])]),
            Err(PersistError::Invalid)
        ));
        drop(s);
        fs::write(d.0.join("log-zz.nvj"), b"x").unwrap();
        let s = Store::open(&d.0, NODE).unwrap();
        assert_eq!(
            s.read_only(),
            Some(&ReadOnlyReason::BadSegmentName("log-zz.nvj".into()))
        );
    }

    /// MED-2: one writer. DENY: a second open while the first is alive; PRESERVE: it opens after the first is gone.
    #[test]
    fn only_one_store_holds_the_journal() {
        let d = tmp("lock");
        let s = Store::open(&d.0, NODE).unwrap();
        assert!(matches!(Store::open(&d.0, NODE), Err(PersistError::Locked)));
        drop(s);
        assert!(Store::open(&d.0, NODE).is_ok());
    }

    /// MED-1: an I/O failure is reported as an unknown outcome, never as "not applied".
    #[test]
    fn an_io_failure_reads_as_outcome_unknown() {
        let e = PersistError::Io(io::Error::other("disk"));
        assert_eq!(
            e.to_string(),
            "host journal I/O failed, outcome unknown: disk"
        );
        assert!(!PersistError::Budget.to_string().contains("unknown"));
    }
}
