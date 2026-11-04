//! The core updater's step journal (SEAM-19 §3.18.3, INV-DEP-65; WP-D1-03 tasks 3b and 3c): its reader, the agent,
//! and its one writer, the root updater, sharing one scan so that the writer never writes a journal the reader
//! would refuse.
//!
//! The journal is NVJ1-framed (§3.20): it starts with a `0x8001 JournalHeader` frame, then one `0x8042 UpdaterStep`
//! frame per step, `seq` rising by exactly 1.
//! - [`read_progress`] opens the directory with no symlink in any component, then the file from the directory's
//!   descriptor with `O_NOFOLLOW`. Before going further it runs the U1 check on the `fstat` of each opened
//!   descriptor, never on a path `stat`. It reads at most one byte more than the budget.
//! - [`progress_from_bytes`] turns the bytes into the frames `nv_stx_config::updater_journal::updater_progress`
//!   folds, applying §3.20's framing rules with this crate's codec ([`crate::frame`]).
//! - [`append_step`] appends one step: the same directory open and U1 checks, the file created `0640` with the
//!   directory's group, an exclusive `flock`, the shared scan, the fold run first on the existing steps plus the new
//!   one, a torn tail truncated, the header (into an empty file only) and the step in one write, one `fdatasync`, a
//!   directory `fsync` (on every append, so an entry a crashed run left unsynced is made durable), and only then
//!   `Ok(seq)` (INV-DEP-09).

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt as _;

use nv_stx_config::updater_journal::{
    self as uj, Corrupt, Frame as StepFrame, JournalMeta, UpdaterProgress, UpdaterStepRecord,
};
use nv_stx_types::id::OperationId;
use rustix::fs::{
    CWD, FileType, FlockOperation, Gid, Mode, OFlags, ResolveFlags, Stat, fchmod, fchown,
    fdatasync, flock, fstat, fsync, ftruncate, openat, openat2,
};
use rustix::io::Errno;

use crate::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame, JOURNAL_HEADER};
use crate::header::header_payload;

/// The flags of every `UpdaterStep` frame: a one-frame batch (§3.20; nv-stx ruling, 3 November 2026).
pub const STEP_FLAGS: u16 = FLAG_BATCH_START | FLAG_BATCH_END;

/// The most the journal may hold: the host journal's budget (the agent's `journal::store::JOURNAL_BUDGET`); a larger
/// file is corrupt, and the writer refuses a step that would pass it.
pub const MAX_JOURNAL_BYTES: usize = 4 << 20;

/// The journal's name in its directory (`nv_stx_config::updater_journal::JOURNAL_DIR`).
pub const JOURNAL_FILE: &str = "updater.journal";

/// The journal file's permission bits: root:`nvstx-agent` 0640 (SEAM-19 §3.18.3).
pub const JOURNAL_MODE: u32 = 0o640;

/// Why the journal could not be read, or a step could not be appended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The journal is not to be trusted (U1) or its content is corrupt (§3.20, the fold): an unknown updater outcome.
    /// For a write, nothing was written.
    Corrupt(Corrupt),
    /// An I/O failure that says nothing about the journal itself. For a write after the file was opened, the outcome
    /// is unknown until the journal is read again.
    Io(Errno),
}

/// The writer's error is the reader's: [`ReadError::Corrupt`] or [`ReadError::Io`].
pub type WriteError = ReadError;

impl From<Corrupt> for ReadError {
    fn from(c: Corrupt) -> Self {
        Self::Corrupt(c)
    }
}

fn io(e: &std::io::Error) -> ReadError {
    ReadError::Io(Errno::from_io_error(e).unwrap_or(Errno::IO))
}

/// The progress of `upgrade_id` from the journal in `dir` (production: `JOURNAL_DIR`), trusted only when the opened
/// directory and file are root-owned, of the expected type and not group- or other-writable (U1).
///
/// A missing directory or file means the updater never wrote a step: the default progress.
///
/// # Errors
/// [`ReadError::Corrupt`] for an untrusted, symlinked or corrupt journal; [`ReadError::Io`] for any other failure.
pub fn read_progress(dir: &str, upgrade_id: OperationId) -> Result<UpdaterProgress, ReadError> {
    read_progress_checked(dir, upgrade_id, uj::check_journal_meta)
}

fn meta(st: &Stat) -> JournalMeta {
    JournalMeta {
        uid: st.st_uid,
        mode: st.st_mode,
    }
}

/// Opens the journal directory and checks it (U1) on its own descriptor; returns it with its `fstat`.
fn open_dir(
    dir: &str,
    check: &impl Fn(JournalMeta, bool) -> Result<(), Corrupt>,
) -> Result<(OwnedFd, Stat), ReadError> {
    // SEAM-19 INV-DEP-65: the directory path is resolved with no symlink in any component (nv-stx ruling,
    // 3 November 2026, as CP-014's probe), and the directory is checked on its own descriptor
    let dirfd = match openat2(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    ) {
        Ok(fd) => fd,
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return Err(
                Corrupt("the journal directory's path holds a symlink or a non-directory").into(),
            );
        }
        Err(e) => return Err(ReadError::Io(e)),
    };
    let st = fstat(&dirfd).map_err(ReadError::Io)?;
    check(meta(&st), true)?;
    Ok((dirfd, st))
}

/// Reads at most one byte past the budget, so an oversize journal is seen without reading all of it.
fn read_bounded(file: &File) -> Result<Vec<u8>, ReadError> {
    let limit = u64::try_from(MAX_JOURNAL_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| io(&e))?;
    Ok(bytes)
}

/// [`read_progress`] with the per-descriptor U1 check as a parameter: production passes `check_journal_meta`, and the
/// tests, which do not run as root, map their own uid to root while the type and mode checks stay real.
fn read_progress_checked(
    dir: &str,
    upgrade_id: OperationId,
    check: impl Fn(JournalMeta, bool) -> Result<(), Corrupt>,
) -> Result<UpdaterProgress, ReadError> {
    let dirfd = match open_dir(dir, &check) {
        Ok((fd, _)) => fd,
        Err(ReadError::Io(Errno::NOENT)) => return Ok(UpdaterProgress::default()),
        Err(e) => return Err(e),
    };
    // SEAM-19 INV-DEP-65: the file is opened from the checked directory's descriptor, never through a symlink;
    // NONBLOCK so a FIFO in its place cannot block the open (fstat then refuses it as not a regular file)
    let fd = match openat(
        &dirfd,
        JOURNAL_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(UpdaterProgress::default()),
        Err(Errno::LOOP) => return Err(Corrupt("the journal is a symlink").into()),
        Err(e) => return Err(ReadError::Io(e)),
    };
    check(meta(&fstat(&fd).map_err(ReadError::Io)?), false)?;
    let bytes = read_bounded(&File::from(fd))?;
    Ok(progress_from_bytes(&bytes, upgrade_id)?)
}

/// One frame position of the file, owned, before it is lent to the fold.
enum Item {
    Record(Frame),
    BadCrc,
    TornTail,
}

/// The shared scan of the journal's bytes (reader and writer).
struct Scan {
    /// The frames after the header, then at most one `BadCrc` or `TornTail` where the good frames stop.
    items: Vec<Item>,
    /// Where the good frames end: the file's length, or the offset of the damaged or torn frame.
    valid_end: usize,
    /// The `seq` of the last good frame (the header's when there is no step); `None` for no good frame.
    last_seq: Option<u64>,
}

/// The first frame must be the `0x8001` header, with no flag, and is not an item (a `0x8001` anywhere else reaches
/// the fold, which calls it a frame of another record type). Every later frame is a one-frame batch. `seq` must rise
/// by exactly 1. A frame that ends the file early, a damaged frame whose declared length reaches the end, or zero fill
/// to the end is a torn tail (§3.20, as [`crate::recover`]); other damage is a bad CRC.
fn scan(bytes: &[u8]) -> Result<Scan, Corrupt> {
    if bytes.len() > MAX_JOURNAL_BYTES {
        return Err(Corrupt("the journal is larger than its budget"));
    }
    let mut items = Vec::new();
    let mut off = 0usize;
    let mut prev_seq: Option<u64> = None;
    while let Some(rest) = bytes.get(off..).filter(|r| !r.is_empty()) {
        match frame::decode(rest) {
            Decoded::Ok(f, len) => {
                // SEAM-19 INV-DEP-65: seq rises by exactly 1 (§3.20); a gap or a repeat is corrupt
                if let Some(p) = prev_seq
                    && p.checked_add(1) != Some(f.seq)
                {
                    return Err(Corrupt("a seq gap in the journal"));
                }
                let first = prev_seq.is_none();
                prev_seq = Some(f.seq);
                if first {
                    if f.record_type != JOURNAL_HEADER {
                        return Err(Corrupt("the journal does not start with its header"));
                    }
                    // SEAM-19 INV-DEP-65: the header is written outside a batch, so it carries no batch flag (§3.20)
                    if f.flags != 0 {
                        return Err(Corrupt("the journal header carries flags"));
                    }
                } else {
                    // SEAM-19 INV-DEP-65: every step is a one-frame batch, both flags set (nv-stx ruling, 3 November
                    // 2026), so a frame that is not one is refused rather than taken as a complete step
                    if f.flags != STEP_FLAGS {
                        return Err(Corrupt("a step frame that is not a one-frame batch"));
                    }
                    items.push(Item::Record(f));
                }
                off = off
                    .checked_add(len)
                    .ok_or(Corrupt("a frame length overflows"))?;
            }
            Decoded::Short => {
                items.push(Item::TornTail);
                break;
            }
            Decoded::Invalid {
                extent: Some(n), ..
            } if off.checked_add(n).is_none_or(|end| end >= bytes.len()) => {
                items.push(Item::TornTail);
                break;
            }
            Decoded::Invalid { extent: None, .. } if rest.iter().all(|&b| b == 0) => {
                items.push(Item::TornTail);
                break;
            }
            Decoded::Invalid { .. } => {
                items.push(Item::BadCrc);
                break;
            }
        }
    }
    Ok(Scan {
        items,
        valid_end: off,
        last_seq: prev_seq,
    })
}

/// An item as the fold sees it.
fn step_frame(i: &Item) -> StepFrame<'_> {
    match i {
        Item::Record(f) => StepFrame::Record {
            record_type: f.record_type,
            payload_version: f.payload_version,
            payload: &f.payload,
        },
        Item::BadCrc => StepFrame::BadCrc,
        Item::TornTail => StepFrame::TornTail,
    }
}

/// The progress of `upgrade_id` from the journal file's bytes. Empty bytes mean the updater never wrote a step.
///
/// # Errors
/// [`Corrupt`]: an oversize file, a missing or flagged header, a step frame that is not a one-frame batch, a `seq`
/// gap, or whatever the fold refuses.
pub fn progress_from_bytes(
    bytes: &[u8],
    upgrade_id: OperationId,
) -> Result<UpdaterProgress, Corrupt> {
    let s = scan(bytes)?;
    let frames: Vec<StepFrame<'_>> = s.items.iter().map(step_frame).collect();
    uj::updater_progress(&frames, upgrade_id)
}

/// Appends `rec` to the journal in `dir` (production: `JOURNAL_DIR`) as the updater on node `node_id`, and returns the
/// new frame's `seq` once it is durable. Run by the root core updater only (SEAM-19 §3.18.3).
///
/// The directory is never created here: `prepare` makes it with tmpfiles, so a missing one is `Io(NOENT)`. A new
/// journal starts with its header (`seq` 1). On a [`ReadError::Corrupt`] nothing was written: the updater fails
/// closed.
///
/// # Errors
/// [`ReadError::Corrupt`] for an invalid record, an untrusted, symlinked or corrupt journal, a step the fold refuses
/// (a step after `failed`, out of order) or one that would pass the budget; [`ReadError::Io`] for any other failure.
pub fn append_step(
    dir: &str,
    node_id: [u8; 16],
    rec: &UpdaterStepRecord,
) -> Result<u64, WriteError> {
    append_step_checked(dir, node_id, rec, uj::check_journal_meta)
}

/// [`append_step`] with the per-descriptor U1 check as a parameter, as [`read_progress_checked`].
fn append_step_checked(
    dir: &str,
    node_id: [u8; 16],
    rec: &UpdaterStepRecord,
    check: impl Fn(JournalMeta, bool) -> Result<(), Corrupt>,
) -> Result<u64, WriteError> {
    let payload = uj::encode(rec).map_err(|_| Corrupt("the step record is invalid"))?;
    // 1. the directory, as the reader opens it; the updater never creates it
    let (dirfd, dir_st) = open_dir(dir, &check)?;
    // 2. SEAM-19 INV-DEP-65: the file is opened (or created 0640) from the checked directory's descriptor, never
    // through a symlink, and NONBLOCK so a FIFO in its place cannot block the open
    let fd = match openat(
        &dirfd,
        JOURNAL_FILE,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(JOURNAL_MODE),
    ) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Err(Corrupt("the journal is a symlink").into()),
        Err(Errno::ISDIR) => {
            return Err(Corrupt("the journal is not the expected file type").into());
        }
        Err(e) => return Err(ReadError::Io(e)),
    };
    let st = fstat(&fd).map_err(ReadError::Io)?;
    check(meta(&st), false)?;
    // SEAM-19 INV-DEP-65: a journal with a second hard link is refused before anything (fchown, fchmod, a write)
    // touches it, so the writer never changes an inode that is also reachable under another name
    if st.st_nlink != 1 {
        return Err(Corrupt("the journal has more than one link").into());
    }
    // §3.18.3 of SEAM-19: the journal is root:nvstx-agent 0640, and the directory's group is nvstx-agent (tmpfiles), so
    // an empty regular file (new, or left empty by a crash) takes the directory's gid and exactly 0640, and is checked
    // again on a fresh fstat
    let created = FileType::from_raw_mode(st.st_mode) == FileType::RegularFile && st.st_size == 0;
    if created {
        fchown(&fd, None, Some(Gid::from_raw(dir_st.st_gid))).map_err(ReadError::Io)?;
        fchmod(&fd, Mode::from_raw_mode(JOURNAL_MODE)).map_err(ReadError::Io)?;
        check(meta(&fstat(&fd).map_err(ReadError::Io)?), false)?;
    }
    // SEAM-19 INV-DEP-65: one appender at a time, so two runs can never both write last_seq + 1; held until the file
    // is closed on return
    flock(&fd, FlockOperation::LockExclusive).map_err(ReadError::Io)?;
    let file = File::from(fd);
    // 3. the reader's scan: mid-file damage, an oversize file or a missing header is corrupt, and nothing is written
    let bytes = read_bounded(&file)?;
    let s = scan(&bytes)?;
    // 4. SEAM-19 INV-DEP-65: the fold first, over the existing steps and the new one (a torn tail is cut below, so it
    // is not a frame here); a step the reader would refuse is never written
    let mut frames: Vec<StepFrame<'_>> = s
        .items
        .iter()
        .filter(|i| !matches!(i, Item::TornTail))
        .map(step_frame)
        .collect();
    frames.push(StepFrame::Record {
        record_type: uj::RECORD_TYPE,
        payload_version: uj::PAYLOAD_VERSION,
        payload: &payload,
    });
    uj::updater_progress(&frames, rec.upgrade_id)?;
    // 6 and 7: the header only into an empty journal, then the step, as one buffer
    let mut out = Vec::new();
    let mut last = s.last_seq;
    if s.valid_end == 0 {
        let header = Frame {
            flags: 0,
            seq: 1,
            record_type: JOURNAL_HEADER,
            payload_version: 1,
            payload: header_payload(&node_id, 1),
        };
        out.extend(
            header
                .encode()
                .map_err(|_| Corrupt("the journal header is not encodable"))?,
        );
        last = Some(1);
    }
    let seq = match last {
        Some(n) => n
            .checked_add(1)
            .ok_or(Corrupt("the journal's seq is exhausted"))?,
        None => 1,
    };
    let step = Frame {
        flags: STEP_FLAGS,
        seq,
        record_type: uj::RECORD_TYPE,
        payload_version: uj::PAYLOAD_VERSION,
        payload,
    };
    out.extend(
        step.encode()
            .map_err(|_| Corrupt("the step frame is not encodable"))?,
    );
    // the reader refuses a journal over the budget, so the writer never makes one
    if s.valid_end
        .checked_add(out.len())
        .is_none_or(|end| end > MAX_JOURNAL_BYTES)
    {
        return Err(Corrupt("the step would take the journal past its budget").into());
    }
    let at = u64::try_from(s.valid_end).map_err(|_| Corrupt("a frame length overflows"))?;
    // 5. SEAM-19 INV-DEP-09: a torn tail is cut, durably, before the append (as the host journal's store)
    if s.valid_end < bytes.len() {
        ftruncate(&file, at).map_err(ReadError::Io)?;
        fsync(&file).map_err(ReadError::Io)?;
    }
    // SEAM-19 INV-DEP-09: one write and one fdatasync; the step is acknowledged only after the sync
    file.write_all_at(&out, at).map_err(|e| io(&e))?;
    fdatasync(&file).map_err(ReadError::Io)?;
    // §3.18.3: the updater "creates the file and fsyncs the directory". On every append, not only on create: a run
    // that died after its fdatasync but before this sync left a non-empty file whose directory entry may not be
    // durable, and the next run (which sees no create) must not acknowledge its step on top of it
    fsync(&dirfd).map_err(ReadError::Io)?;
    Ok(seq)
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::expect_used
)]
mod tests {
    use nv_stx_config::updater_journal::{PAYLOAD_VERSION, RECORD_TYPE, Step, encode};

    use super::*;

    fn id(b: u8) -> OperationId {
        OperationId::from_bytes([b; 16]).unwrap()
    }

    fn rec(upgrade: u8, s: Step) -> UpdaterStepRecord {
        UpdaterStepRecord {
            upgrade_id: id(upgrade),
            request_id: id(9),
            step: s,
            to_digest: [0x77; 32],
            dep_code: (s == Step::Failed).then(|| "DEP_INSTALL_INCOMPLETE".to_owned()),
        }
    }

    fn step(upgrade: u8, s: Step) -> Vec<u8> {
        encode(&rec(upgrade, s)).unwrap()
    }

    fn frame(seq: u64, record_type: u16, payload: Vec<u8>) -> Vec<u8> {
        frame_flags(FLAG_BATCH_START | FLAG_BATCH_END, seq, record_type, payload)
    }

    fn frame_flags(flags: u16, seq: u64, record_type: u16, payload: Vec<u8>) -> Vec<u8> {
        Frame {
            flags,
            seq,
            record_type,
            payload_version: PAYLOAD_VERSION,
            payload,
        }
        .encode()
        .unwrap()
    }

    /// A header at seq 1, then `steps` for upgrade 1 at seq 2, 3, ...
    fn journal(steps: &[Step]) -> Vec<u8> {
        let mut out = frame_flags(0, 1, JOURNAL_HEADER, b"hdr".to_vec());
        for (i, s) in steps.iter().enumerate() {
            out.extend(frame(2 + i as u64, RECORD_TYPE, step(1, *s)));
        }
        out
    }

    // PRESERVE
    #[test]
    fn the_happy_path_and_an_empty_journal() {
        let j = journal(&[Step::Accepted, Step::Installing, Step::Installed]);
        let p = progress_from_bytes(&j, id(1)).unwrap();
        assert_eq!(
            (p.last_step, p.boundary_passed, p.reached_installed),
            (Some(Step::Installed), true, true)
        );
        assert_eq!(
            progress_from_bytes(&[], id(1)).unwrap(),
            UpdaterProgress::default()
        );
        // only the header: the updater opened the journal and wrote no step
        assert_eq!(
            progress_from_bytes(&journal(&[]), id(1)).unwrap(),
            UpdaterProgress::default()
        );
    }

    // PRESERVE: a crash mid-append leaves a torn last frame, truncated; zero fill to the end likewise
    #[test]
    fn a_torn_tail_is_truncated() {
        let full = journal(&[Step::Accepted, Step::Installing]);
        let cut = &full[..full.len() - 7];
        let p = progress_from_bytes(cut, id(1)).unwrap();
        assert_eq!(p.last_step, Some(Step::Accepted)); // installing never became durable
        let mut zeros = journal(&[Step::Accepted]);
        zeros.extend([0u8; 64]);
        assert_eq!(
            progress_from_bytes(&zeros, id(1)).unwrap().last_step,
            Some(Step::Accepted)
        );
        // a damaged final frame whose declared length reaches the end
        let mut last_bad = journal(&[Step::Accepted, Step::Installing]);
        let n = last_bad.len();
        last_bad[n - 1] ^= 0xff;
        assert_eq!(
            progress_from_bytes(&last_bad, id(1)).unwrap().last_step,
            Some(Step::Accepted)
        );
    }

    // DENY
    #[test]
    fn corrupt_journals_are_refused() {
        // no header first
        let no_header = frame(1, RECORD_TYPE, step(1, Step::Accepted));
        assert_eq!(
            progress_from_bytes(&no_header, id(1)),
            Err(Corrupt("the journal does not start with its header"))
        );
        // a seq gap, and a repeat
        let mut gap = journal(&[Step::Accepted]);
        gap.extend(frame(4, RECORD_TYPE, step(1, Step::Installing)));
        assert_eq!(
            progress_from_bytes(&gap, id(1)),
            Err(Corrupt("a seq gap in the journal"))
        );
        let mut repeat = journal(&[Step::Accepted]);
        repeat.extend(frame(2, RECORD_TYPE, step(1, Step::Installing)));
        assert_eq!(
            progress_from_bytes(&repeat, id(1)),
            Err(Corrupt("a seq gap in the journal"))
        );
        // a header frame anywhere but first reaches the fold as another record type
        let mut mid_header = journal(&[Step::Accepted]);
        mid_header.extend(frame(3, JOURNAL_HEADER, b"hdr".to_vec()));
        assert_eq!(
            progress_from_bytes(&mid_header, id(1)),
            Err(Corrupt("a frame of another record type"))
        );
        // damage followed by more data: a bad CRC mid-file
        let mut mid_bad = journal(&[Step::Accepted, Step::Installing, Step::Installed]);
        let at = frame(1, JOURNAL_HEADER, b"hdr".to_vec()).len() + 40; // inside the accepted frame's payload
        mid_bad[at] ^= 0xff;
        assert_eq!(
            progress_from_bytes(&mid_bad, id(1)),
            Err(Corrupt("a frame with a bad CRC before the end"))
        );
        // larger than the budget
        let big = vec![0u8; MAX_JOURNAL_BYTES + 1];
        assert_eq!(
            progress_from_bytes(&big, id(1)),
            Err(Corrupt("the journal is larger than its budget"))
        );
        // batch flags (nv-stx ruling, 3 November 2026): the header carries none, every step is a one-frame batch
        let mut flagged_header = frame_flags(FLAG_BATCH_START, 1, JOURNAL_HEADER, b"hdr".to_vec());
        flagged_header.extend(frame(2, RECORD_TYPE, step(1, Step::Accepted)));
        assert_eq!(
            progress_from_bytes(&flagged_header, id(1)),
            Err(Corrupt("the journal header carries flags"))
        );
        for flags in [0, FLAG_BATCH_START, FLAG_BATCH_END] {
            let mut open_batch = journal(&[Step::Accepted]);
            open_batch.extend(frame_flags(
                flags,
                3,
                RECORD_TYPE,
                step(1, Step::Installing),
            ));
            assert_eq!(
                progress_from_bytes(&open_batch, id(1)),
                Err(Corrupt("a step frame that is not a one-frame batch")),
                "step flags {flags:#x}"
            );
        }
        // the fold's own refusal still applies: a step after failed
        let after_failed = journal(&[Step::Failed, Step::Installed]);
        assert_eq!(
            progress_from_bytes(&after_failed, id(1)),
            Err(Corrupt("a step after failed"))
        );
    }

    // ---- the real open path (task 3b-2), in temporary directories

    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};

    /// A temporary root, removed on drop, so a failed test leaves nothing behind.
    struct Root(PathBuf);

    impl Root {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("nvstx-uj-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }

        /// The updater's directory under this root, with `mode`, holding `journal` (if any) with `file_mode`.
        fn updater_dir(&self, name: &str, mode: u32, journal: Option<(&[u8], u32)>) -> String {
            updater_dir_in(&self.0, name, mode, journal)
        }

        /// U1 as production runs it, with this test's own uid standing in for root (type and mode checks real).
        fn as_root(&self) -> impl Fn(JournalMeta, bool) -> Result<(), Corrupt> + Send + use<> {
            let me = std::fs::metadata(&self.0).unwrap().uid();
            move |m, directory| {
                let uid = if m.uid == me { 0 } else { m.uid };
                uj::check_journal_meta(JournalMeta { uid, ..m }, directory)
            }
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn updater_dir_in(base: &Path, name: &str, mode: u32, journal: Option<(&[u8], u32)>) -> String {
        let d = base.join(name);
        std::fs::create_dir(&d).unwrap();
        if let Some((bytes, file_mode)) = journal {
            let f = d.join(JOURNAL_FILE);
            std::fs::write(&f, bytes).unwrap();
            chmod(&f, file_mode);
        }
        chmod(&d, mode);
        d.to_str().unwrap().to_owned()
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn installed() -> Vec<u8> {
        journal(&[Step::Accepted, Step::Installing, Step::Installed])
    }

    fn corrupt(why: &'static str) -> Result<UpdaterProgress, ReadError> {
        Err(ReadError::Corrupt(Corrupt(why)))
    }

    // PRESERVE: a trusted journal read through the real open path; an absent directory or file means no step
    #[test]
    fn the_real_path_reads_a_trusted_journal_and_absent_ones() {
        let root = Root::new("preserve");
        let dir = root.updater_dir("core-updater", 0o750, Some((&installed(), 0o640)));
        let p = read_progress_checked(&dir, id(1), root.as_root()).unwrap();
        assert_eq!(
            (p.last_step, p.reached_installed),
            (Some(Step::Installed), true)
        );
        let missing_dir = root.0.join("never-created");
        assert_eq!(
            read_progress_checked(missing_dir.to_str().unwrap(), id(1), root.as_root()),
            Ok(UpdaterProgress::default())
        );
        let empty = root.updater_dir("empty", 0o750, None);
        assert_eq!(
            read_progress_checked(&empty, id(1), root.as_root()),
            Ok(UpdaterProgress::default())
        );
    }

    // DENY: a symlink in the file's or the directory's place is refused, though its target would be trusted
    #[test]
    fn symlinks_are_refused_not_followed() {
        let root = Root::new("symlinks");
        let real = root.updater_dir("real", 0o750, Some((&installed(), 0o640)));
        let linked_file = root.updater_dir("linked-file", 0o700, None);
        symlink(
            Path::new(&real).join(JOURNAL_FILE),
            Path::new(&linked_file).join(JOURNAL_FILE),
        )
        .unwrap();
        chmod(Path::new(&linked_file), 0o750);
        assert_eq!(
            read_progress_checked(&linked_file, id(1), root.as_root()),
            corrupt("the journal is a symlink")
        );
        let linked_dir = root.0.join("linked-dir");
        symlink(&real, &linked_dir).unwrap();
        assert_eq!(
            read_progress_checked(linked_dir.to_str().unwrap(), id(1), root.as_root()),
            corrupt("the journal directory's path holds a symlink or a non-directory")
        );
        // a symlinked parent (nv-stx ruling, 3 November 2026: openat2 refuses a symlink in any component)
        let parent = root.0.join("parent");
        std::fs::create_dir(&parent).unwrap();
        let trusted = updater_dir_in(&parent, "core-updater", 0o750, Some((&installed(), 0o640)));
        assert!(read_progress_checked(&trusted, id(1), root.as_root()).is_ok());
        let linked_parent = root.0.join("linked-parent");
        symlink(&parent, &linked_parent).unwrap();
        assert_eq!(
            read_progress_checked(
                linked_parent.join("core-updater").to_str().unwrap(),
                id(1),
                root.as_root()
            ),
            corrupt("the journal directory's path holds a symlink or a non-directory")
        );
    }

    // DENY: writable modes and wrong file types, each on the opened descriptor; the directory is checked first
    #[test]
    fn untrusted_modes_and_types_are_refused() {
        let root = Root::new("modes");
        let group_dir = root.updater_dir("group-dir", 0o770, Some((&installed(), 0o640)));
        assert_eq!(
            read_progress_checked(&group_dir, id(1), root.as_root()),
            corrupt("the journal is group- or other-writable")
        );
        let other_file = root.updater_dir("other-file", 0o750, Some((&installed(), 0o646)));
        assert_eq!(
            read_progress_checked(&other_file, id(1), root.as_root()),
            corrupt("the journal is group- or other-writable")
        );
        // a FIFO where the file belongs: the open must not block, and the type check refuses it
        let fifo = root.updater_dir("fifo", 0o700, None);
        rustix::fs::mknodat(
            CWD,
            Path::new(&fifo).join(JOURNAL_FILE),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o640),
            0,
        )
        .unwrap();
        chmod(Path::new(&fifo), 0o750);
        // on a thread with a bounded wait, so an open that blocks fails the test instead of hanging the run
        let (tx, rx) = std::sync::mpsc::channel();
        let check = root.as_root();
        std::thread::spawn(move || {
            let _ = tx.send(read_progress_checked(&fifo, id(1), check));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the open blocked on a FIFO");
        assert_eq!(got, corrupt("the journal is not the expected file type"));
        // a directory where the file belongs
        let subdir = root.updater_dir("subdir", 0o700, None);
        std::fs::create_dir(Path::new(&subdir).join(JOURNAL_FILE)).unwrap();
        chmod(&Path::new(&subdir).join(JOURNAL_FILE), 0o750);
        chmod(Path::new(&subdir), 0o750);
        assert_eq!(
            read_progress_checked(&subdir, id(1), root.as_root()),
            corrupt("the journal is not the expected file type")
        );
    }

    // DENY: an oversize file is refused after a read bounded at one byte past the budget
    #[test]
    fn an_oversize_journal_is_refused() {
        let root = Root::new("oversize");
        let big = vec![0u8; MAX_JOURNAL_BYTES + 1];
        let dir = root.updater_dir("core-updater", 0o750, Some((&big, 0o640)));
        assert_eq!(
            read_progress_checked(&dir, id(1), root.as_root()),
            corrupt("the journal is larger than its budget")
        );
    }

    // Both halves of production's own check: root-only, so a journal this (non-root) test owns is refused
    #[test]
    fn production_trusts_only_a_root_owned_journal() {
        let root = Root::new("production");
        let dir = root.updater_dir("core-updater", 0o750, Some((&installed(), 0o640)));
        let got = read_progress(&dir, id(1));
        if std::fs::metadata(&root.0).unwrap().uid() == 0 {
            assert!(got.unwrap().reached_installed);
        } else {
            assert_eq!(got, corrupt("the journal is not owned by root"));
        }
    }

    // The file name is SEAM-19's path, checked against the config crate's independent constant
    #[test]
    fn the_file_name_is_the_seam_path() {
        assert_eq!(
            format!("{}/{JOURNAL_FILE}", uj::JOURNAL_DIR),
            uj::JOURNAL_PATH
        );
    }

    // ---- the writer, append_step (task 3c), in temporary directories

    const NODE: [u8; 16] = [0x5A; 16];

    fn append(root: &Root, dir: &str, upgrade: u8, s: Step) -> Result<u64, WriteError> {
        append_step_checked(dir, NODE, &rec(upgrade, s), root.as_root())
    }

    fn journal_path(dir: &str) -> PathBuf {
        Path::new(dir).join(JOURNAL_FILE)
    }

    fn file_bytes(dir: &str) -> Vec<u8> {
        std::fs::read(journal_path(dir)).unwrap()
    }

    /// Every frame of a journal file, decoded independently of the scan.
    fn frames_of(bytes: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        let mut off = 0;
        while off < bytes.len() {
            match frame::decode(&bytes[off..]) {
                Decoded::Ok(f, len) => {
                    out.push(f);
                    off += len;
                }
                other => panic!("undecodable frame at {off}: {other:?}"),
            }
        }
        out
    }

    /// The step frame `append_step` must write for upgrade 1's `s` at `seq`.
    fn step_bytes(seq: u64, s: Step) -> Vec<u8> {
        Frame {
            flags: STEP_FLAGS,
            seq,
            record_type: RECORD_TYPE,
            payload_version: PAYLOAD_VERSION,
            payload: step(1, s),
        }
        .encode()
        .unwrap()
    }

    fn write_err(why: &'static str) -> Result<u64, WriteError> {
        Err(ReadError::Corrupt(Corrupt(why)))
    }

    // PRESERVE: three steps into an empty directory; the header once, at seq 1 with no flag, each step a one-frame
    // batch; the reader reaches installed
    #[test]
    fn steps_appended_to_an_empty_directory_reach_installed() {
        let root = Root::new("w-preserve");
        let dir = root.updater_dir("core-updater", 0o750, None);
        let seqs: Vec<u64> = [Step::Accepted, Step::Installing, Step::Installed]
            .iter()
            .map(|s| append(&root, &dir, 1, *s).unwrap())
            .collect();
        assert_eq!(seqs, [2, 3, 4]);
        let p = read_progress_checked(&dir, id(1), root.as_root()).unwrap();
        assert_eq!(
            (p.last_step, p.boundary_passed, p.reached_installed),
            (Some(Step::Installed), true, true)
        );
        let frames = frames_of(&file_bytes(&dir));
        assert_eq!(frames.len(), 4, "{frames:?}");
        assert_eq!(
            frames[0],
            Frame {
                flags: 0,
                seq: 1,
                record_type: JOURNAL_HEADER,
                payload_version: 1,
                payload: header_payload(&NODE, 1),
            }
        );
        for (f, (seq, s)) in frames[1..].iter().zip([
            (2, Step::Accepted),
            (3, Step::Installing),
            (4, Step::Installed),
        ]) {
            assert_eq!(
                (f.flags, f.seq, f.record_type, f.payload_version),
                (
                    FLAG_BATCH_START | FLAG_BATCH_END,
                    seq,
                    RECORD_TYPE,
                    PAYLOAD_VERSION
                )
            );
            assert_eq!(f.payload, step(1, s));
        }
    }

    /// Whether `g` has a mapping in this process's user namespace (`/proc/self/gid_map` lines are
    /// `<first inside> <first outside> <count>`).
    fn gid_is_mapped(g: u32) -> bool {
        std::fs::read_to_string("/proc/self/gid_map")
            .unwrap()
            .lines()
            .any(|l| {
                let f: Vec<u64> = l
                    .split_whitespace()
                    .filter_map(|v| v.parse().ok())
                    .collect();
                f.len() == 3 && f[0] <= u64::from(g) && u64::from(g) < f[0] + f[2]
            })
    }

    /// The test user's supplementary groups other than its effective one that it can chown to, from
    /// `/proc/self/status`. A group with no mapping in this user namespace reads as the kernel's overflow gid and a
    /// chown to it is EINVAL: the aarch64 runner's nested `unshare -U` maps only the builder's own gid, so there every
    /// supplementary group reads 65534 (measured 4 November 2026, gid_map `1000 0 1`)
    fn other_groups() -> Vec<u32> {
        let overflow: u32 = std::fs::read_to_string("/proc/sys/kernel/overflowgid")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = |k: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(k).map(str::to_owned))
                .unwrap_or_default()
        };
        let egid: u32 = line("Gid:")
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        line("Groups:")
            .split_whitespace()
            .filter_map(|g| g.parse().ok())
            .filter(|g| *g != egid && *g != overflow && gid_is_mapped(*g))
            .collect()
    }

    // PRESERVE: a new journal is 0640 and takes the directory's group (SEAM-19 §3.18.3: root:nvstx-agent). When the
    // test user has a second usable group, the directory is given it, so the group is the fchown's doing and not the
    // creating process's. With one mapped gid (the aarch64 runner) no file can have another group, so that half says so
    // on stderr and runs where a second group exists (the x86 builder). An empty journal left by a crash, with a
    // wrong mode, is treated as new in both cases: 0640 then shows the created-file branch ran
    #[test]
    #[allow(clippy::print_stderr)] // reports why the distinct-group half could not run in a one-gid user namespace
    fn a_new_journal_is_0640_with_the_directory_group() {
        let root = Root::new("w-owner");
        let other = other_groups().first().copied();
        if other.is_none() {
            eprintln!(
                "a_new_journal_is_0640_with_the_directory_group: no second mapped group (gid_map {:?}); the gid check \
                 cannot tell the fchown from the creator's egid here",
                std::fs::read_to_string("/proc/self/gid_map").unwrap()
            );
        }
        for (name, journal) in [
            ("core-updater", None),
            ("crashed-empty", Some((&[][..], 0o600))),
        ] {
            let dir = root.updater_dir(name, 0o750, journal);
            if let Some(g) = other {
                std::os::unix::fs::chown(&dir, None, Some(g)).unwrap();
            }
            let dir_gid = std::fs::metadata(&dir).unwrap().gid();
            assert_eq!(append(&root, &dir, 1, Step::Accepted), Ok(2), "{name}");
            let m = std::fs::metadata(journal_path(&dir)).unwrap();
            assert_eq!(m.mode() & 0o7777, JOURNAL_MODE, "{name}");
            assert_eq!(
                m.gid(),
                dir_gid,
                "{name}: supplementary group used: {other:?}"
            );
        }
    }

    // PRESERVE: a torn tail is cut and the next step goes right after the good frames; the reader agrees. A long zero
    // tail shows the cut: an overwrite alone would leave zeros after the new step
    #[test]
    fn a_torn_tail_is_truncated_before_the_next_step() {
        let root = Root::new("w-torn");
        // a frame cut short at the end (a crash mid-append)
        let dir = root.updater_dir("cut", 0o750, None);
        append(&root, &dir, 1, Step::Accepted).unwrap();
        let good = file_bytes(&dir);
        let mut torn = good.clone();
        let half = step_bytes(3, Step::Installing);
        torn.extend_from_slice(&half[..half.len() - 7]);
        std::fs::write(journal_path(&dir), &torn).unwrap();
        assert_eq!(append(&root, &dir, 1, Step::Installing), Ok(3));
        let mut want = good.clone();
        want.extend(step_bytes(3, Step::Installing));
        assert_eq!(file_bytes(&dir), want);
        let p = read_progress_checked(&dir, id(1), root.as_root()).unwrap();
        assert_eq!(p.last_step, Some(Step::Installing));
        // zero fill longer than the new step (a crash after the size update)
        let dir = root.updater_dir("zeros", 0o750, None);
        append(&root, &dir, 1, Step::Accepted).unwrap();
        let good = file_bytes(&dir);
        let mut torn = good.clone();
        torn.extend([0u8; 4096]);
        std::fs::write(journal_path(&dir), &torn).unwrap();
        assert_eq!(append(&root, &dir, 1, Step::Installing), Ok(3));
        let mut want = good;
        want.extend(step_bytes(3, Step::Installing));
        assert_eq!(file_bytes(&dir).len(), want.len());
        assert_eq!(file_bytes(&dir), want);
        // a torn header: the file is cut to nothing and starts again with its header
        let dir = root.updater_dir("torn-header", 0o750, Some((&[0x4E, 0x56, 0x4A], 0o640)));
        assert_eq!(append(&root, &dir, 1, Step::Accepted), Ok(2));
        assert_eq!(frames_of(&file_bytes(&dir))[0].record_type, JOURNAL_HEADER);
    }

    /// Runs `append` and asserts it is refused with `why` and leaves the journal byte-identical.
    fn refused_unchanged(root: &Root, dir: &str, file: &Path, s: Step, why: &'static str) {
        let before = std::fs::read(file).unwrap();
        assert_eq!(append(root, dir, 1, s), write_err(why));
        assert_eq!(std::fs::read(file).unwrap(), before, "{why}");
    }

    // DENY: each refusal writes nothing
    #[test]
    fn refused_appends_leave_the_journal_byte_identical() {
        let root = Root::new("w-deny");
        // a symlinked journal, though its target is a trusted journal
        let real = root.updater_dir("real", 0o750, None);
        append(&root, &real, 1, Step::Accepted).unwrap();
        let linked = root.updater_dir("linked", 0o700, None);
        symlink(journal_path(&real), journal_path(&linked)).unwrap();
        chmod(Path::new(&linked), 0o750);
        refused_unchanged(
            &root,
            &linked,
            &journal_path(&real),
            Step::Installing,
            "the journal is a symlink",
        );
        assert!(
            std::fs::symlink_metadata(journal_path(&linked))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // an untrusted (group-writable) directory
        let group = root.updater_dir("group", 0o770, Some((&journal(&[Step::Accepted]), 0o640)));
        refused_unchanged(
            &root,
            &group,
            &journal_path(&group),
            Step::Installing,
            "the journal is group- or other-writable",
        );
        // mid-file damage
        let mut damaged = journal(&[Step::Accepted, Step::Installing]);
        let at = frame(1, JOURNAL_HEADER, b"hdr".to_vec()).len() + 40;
        damaged[at] ^= 0xff;
        let mid = root.updater_dir("mid", 0o750, Some((&damaged, 0o640)));
        refused_unchanged(
            &root,
            &mid,
            &journal_path(&mid),
            Step::Installed,
            "a frame with a bad CRC before the end",
        );
        // a step after failed: the fold refuses it before anything is written
        let failed = root.updater_dir("failed", 0o750, None);
        append(&root, &failed, 1, Step::Accepted).unwrap();
        append(&root, &failed, 1, Step::Failed).unwrap();
        refused_unchanged(
            &root,
            &failed,
            &journal_path(&failed),
            Step::Installed,
            "a step after failed",
        );
        // an oversize file
        let big = root.updater_dir(
            "big",
            0o750,
            Some((&vec![0u8; MAX_JOURNAL_BYTES + 1], 0o640)),
        );
        refused_unchanged(
            &root,
            &big,
            &journal_path(&big),
            Step::Accepted,
            "the journal is larger than its budget",
        );
    }

    // DENY on the writer's own path (the open is O_CREAT|O_RDWR, so it succeeds on these files and the fstat check is
    // what refuses them): a group- or other-writable file, a file root does not own, a FIFO, and a second hard link;
    // each before any fchown, fchmod or write
    #[test]
    fn the_writer_refuses_untrusted_files_before_touching_them() {
        let root = Root::new("w-untrusted");
        let other = root.updater_dir(
            "other-file",
            0o750,
            Some((&journal(&[Step::Accepted]), 0o646)),
        );
        refused_unchanged(
            &root,
            &other,
            &journal_path(&other),
            Step::Installing,
            "the journal is group- or other-writable",
        );
        assert_eq!(
            std::fs::metadata(journal_path(&other)).unwrap().mode() & 0o7777,
            0o646,
            "the refused file's mode was repaired"
        );
        // a file root does not own: the directory check maps this test's uid to root, the file check does not
        let foreign =
            root.updater_dir("foreign", 0o750, Some((&journal(&[Step::Accepted]), 0o640)));
        let me = std::fs::metadata(&root.0).unwrap().uid();
        let dir_only = move |m: JournalMeta, directory: bool| {
            let uid = if directory && m.uid == me { 0 } else { m.uid };
            uj::check_journal_meta(JournalMeta { uid, ..m }, directory)
        };
        let before = std::fs::read(journal_path(&foreign)).unwrap();
        assert_eq!(
            append_step_checked(&foreign, NODE, &rec(1, Step::Installing), dir_only),
            write_err("the journal is not owned by root")
        );
        assert_eq!(std::fs::read(journal_path(&foreign)).unwrap(), before);
        // a FIFO where the file belongs: the open must not block, and the type check refuses it
        let fifo = root.updater_dir("fifo", 0o700, None);
        rustix::fs::mknodat(
            CWD,
            Path::new(&fifo).join(JOURNAL_FILE),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o640),
            0,
        )
        .unwrap();
        chmod(Path::new(&fifo), 0o750);
        let (tx, rx) = std::sync::mpsc::channel();
        let check = root.as_root();
        std::thread::spawn(move || {
            let _ = tx.send(append_step_checked(
                &fifo,
                NODE,
                &rec(1, Step::Accepted),
                check,
            ));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the writer's open blocked on a FIFO");
        assert_eq!(got, write_err("the journal is not the expected file type"));
        // a second hard link to the journal (empty, so it would otherwise count as new and be fchown'd)
        let linked = root.updater_dir("linked", 0o750, Some((&[], 0o600)));
        let alias = root.0.join("alias");
        std::fs::hard_link(journal_path(&linked), &alias).unwrap();
        refused_unchanged(
            &root,
            &linked,
            &journal_path(&linked),
            Step::Accepted,
            "the journal has more than one link",
        );
        assert_eq!(
            std::fs::metadata(&alias).unwrap().mode() & 0o7777,
            0o600,
            "the linked inode was fchmod'ed"
        );
    }

    // DENY: a missing directory is Io(NOENT), and nothing is created
    #[test]
    fn a_missing_directory_is_not_created() {
        let root = Root::new("w-missing");
        let missing = root.0.join("core-updater");
        assert_eq!(
            append(&root, missing.to_str().unwrap(), 1, Step::Accepted),
            Err(ReadError::Io(Errno::NOENT))
        );
        assert!(!missing.exists());
    }

    // DENY: a step that would take a valid journal past the budget is refused, and the journal stays as it was
    // (PRESERVE: that journal itself reads)
    #[test]
    fn a_step_past_the_budget_is_refused() {
        let root = Root::new("w-budget");
        let mut bytes = frame_flags(0, 1, JOURNAL_HEADER, b"hdr".to_vec());
        let other = step(2, Step::Accepted); // another upgrade's step: the fold skips it
        let next = step_bytes(2, Step::Accepted).len();
        let mut seq = 2;
        loop {
            let f = frame(seq, RECORD_TYPE, other.clone());
            if bytes.len() + f.len() > MAX_JOURNAL_BYTES {
                break;
            }
            bytes.extend(f);
            seq += 1;
        }
        assert!(bytes.len() + next > MAX_JOURNAL_BYTES && bytes.len() <= MAX_JOURNAL_BYTES);
        assert_eq!(
            progress_from_bytes(&bytes, id(1)),
            Ok(UpdaterProgress::default())
        );
        let dir = root.updater_dir("core-updater", 0o750, Some((&bytes, 0o640)));
        refused_unchanged(
            &root,
            &dir,
            &journal_path(&dir),
            Step::Accepted,
            "the step would take the journal past its budget",
        );
    }

    // One appender at a time: while another descriptor holds the exclusive flock, an append waits and writes
    // nothing; once the lock is released it completes with the next seq
    #[test]
    fn an_append_waits_for_the_journal_lock() {
        let root = Root::new("w-flock");
        let dir = root.updater_dir("core-updater", 0o750, None);
        append(&root, &dir, 1, Step::Accepted).unwrap();
        let before = file_bytes(&dir);
        let holder = File::open(journal_path(&dir)).unwrap();
        flock(&holder, FlockOperation::LockExclusive).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let check = root.as_root();
        let d = dir.clone();
        std::thread::spawn(move || {
            let _ = tx.send(append_step_checked(
                &d,
                NODE,
                &rec(1, Step::Installing),
                check,
            ));
        });
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(
            matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
            "the append did not wait for the lock"
        );
        assert_eq!(file_bytes(&dir), before);
        drop(holder);
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the append never completed after the lock was released");
        assert_eq!(got, Ok(3));
        let p = read_progress_checked(&dir, id(1), root.as_root()).unwrap();
        assert_eq!(p.last_step, Some(Step::Installing));
    }

    // Both halves of production's own check on the writer: a directory this (non-root) test owns is refused before
    // the file is created
    #[test]
    fn production_appends_only_under_a_root_owned_directory() {
        let root = Root::new("w-production");
        let dir = root.updater_dir("core-updater", 0o750, None);
        let got = append_step(&dir, NODE, &rec(1, Step::Accepted));
        if std::fs::metadata(&root.0).unwrap().uid() == 0 {
            assert_eq!(got, Ok(2));
        } else {
            assert_eq!(got, write_err("the journal is not owned by root"));
            assert!(!journal_path(&dir).exists());
        }
    }
}
