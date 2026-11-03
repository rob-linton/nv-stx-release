//! Reading the core updater's step journal (SEAM-19 §3.18.3, INV-DEP-65; WP-D1-03 tasks 3b-1 and 3b-2).
//!
//! The journal is NVJ1-framed (§3.20): it starts with a `0x8001 JournalHeader` frame, then one `0x8042 UpdaterStep`
//! frame per step, `seq` rising by exactly 1.
//! - [`read_progress`] opens the directory and then the file, each with `O_NOFOLLOW`, the file from the directory's
//!   descriptor. Before going further it runs the U1 check on the `fstat` of each opened descriptor, never on a path
//!   `stat`. It reads at most one byte more than the budget.
//! - [`progress_from_bytes`] turns the bytes into the frames `nv_stx_config::updater_journal::updater_progress`
//!   folds, applying §3.20's framing rules with this crate's codec (`crate::journal::frame`).
// The journal's bytes are untrusted at the agent's start: the parser must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::io::Read as _;

use nv_stx_config::updater_journal::{
    self as uj, Corrupt, Frame as StepFrame, JournalMeta, UpdaterProgress,
};
use nv_stx_types::id::OperationId;
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, Stat, fstat, openat, openat2};
use rustix::io::Errno;

use crate::journal::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, JOURNAL_HEADER};

/// The flags of every `UpdaterStep` frame: a one-frame batch (§3.20; nv-stx ruling, 3 November 2026).
pub(crate) const STEP_FLAGS: u16 = FLAG_BATCH_START | FLAG_BATCH_END;

/// The most the agent reads: the host journal's budget (`journal::store::JOURNAL_BUDGET`); a larger file is corrupt.
pub(crate) const MAX_JOURNAL_BYTES: usize = 4 << 20;

/// The journal's name in its directory (`nv_stx_config::updater_journal::JOURNAL_DIR`).
pub(crate) const JOURNAL_FILE: &str = "updater.journal";

/// Why the journal could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// The journal is not to be trusted (U1) or its content is corrupt (§3.20, the fold): an unknown updater outcome.
    Corrupt(Corrupt),
    /// An I/O failure that says nothing about the journal itself.
    Io(Errno),
}

impl From<Corrupt> for ReadError {
    fn from(c: Corrupt) -> Self {
        Self::Corrupt(c)
    }
}

/// The progress of `upgrade_id` from the journal in `dir` (production: `JOURNAL_DIR`), trusted only when the opened
/// directory and file are root-owned, of the expected type and not group- or other-writable (U1).
///
/// A missing directory or file means the updater never wrote a step: the default progress.
///
/// # Errors
/// [`ReadError::Corrupt`] for an untrusted, symlinked or corrupt journal; [`ReadError::Io`] for any other failure.
pub(crate) fn read_progress(
    dir: &str,
    upgrade_id: OperationId,
) -> Result<UpdaterProgress, ReadError> {
    read_progress_checked(dir, upgrade_id, uj::check_journal_meta)
}

fn meta(st: &Stat) -> JournalMeta {
    JournalMeta {
        uid: st.st_uid,
        mode: st.st_mode,
    }
}

/// [`read_progress`] with the per-descriptor U1 check as a parameter: production passes `check_journal_meta`, and the
/// tests, which do not run as root, map their own uid to root while the type and mode checks stay real.
fn read_progress_checked(
    dir: &str,
    upgrade_id: OperationId,
    check: impl Fn(JournalMeta, bool) -> Result<(), Corrupt>,
) -> Result<UpdaterProgress, ReadError> {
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
        Err(Errno::NOENT) => return Ok(UpdaterProgress::default()),
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return Err(
                Corrupt("the journal directory's path holds a symlink or a non-directory").into(),
            );
        }
        Err(e) => return Err(ReadError::Io(e)),
    };
    check(meta(&fstat(&dirfd).map_err(ReadError::Io)?), true)?;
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
    // one byte past the budget, so an oversize journal is seen without reading all of it
    let limit = u64::try_from(MAX_JOURNAL_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| ReadError::Io(Errno::from_io_error(&e).unwrap_or(Errno::IO)))?;
    Ok(progress_from_bytes(&bytes, upgrade_id)?)
}

/// One frame position of the file, owned, before it is lent to the fold.
enum Item {
    Record(frame::Frame),
    BadCrc,
    TornTail,
}

/// The progress of `upgrade_id` from the journal file's bytes.
///
/// The first frame must be the `0x8001` header and is skipped (a `0x8001` anywhere else reaches the fold, which calls
/// it a frame of another record type). `seq` must rise by exactly 1. A frame that ends the file early, a damaged frame
/// whose declared length reaches the end, or zero fill to the end is a torn tail (§3.20, as `journal::recover`);
/// other damage is a bad CRC. Empty bytes mean the updater never wrote a step.
///
/// # Errors
/// [`Corrupt`]: an oversize file, a missing header, a `seq` gap, or whatever the fold refuses.
pub(crate) fn progress_from_bytes(
    bytes: &[u8],
    upgrade_id: OperationId,
) -> Result<UpdaterProgress, Corrupt> {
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
    let frames: Vec<StepFrame<'_>> = items
        .iter()
        .map(|i| match i {
            Item::Record(f) => StepFrame::Record {
                record_type: f.record_type,
                payload_version: f.payload_version,
                payload: &f.payload,
            },
            Item::BadCrc => StepFrame::BadCrc,
            Item::TornTail => StepFrame::TornTail,
        })
        .collect();
    uj::updater_progress(&frames, upgrade_id)
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]
mod tests {
    use nv_stx_config::updater_journal::{
        PAYLOAD_VERSION, RECORD_TYPE, Step, UpdaterStepRecord, encode,
    };

    use super::*;
    use crate::journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START, Frame};

    fn id(b: u8) -> OperationId {
        OperationId::from_bytes([b; 16]).unwrap()
    }

    fn step(upgrade: u8, s: Step) -> Vec<u8> {
        encode(&UpdaterStepRecord {
            upgrade_id: id(upgrade),
            request_id: id(9),
            step: s,
            to_digest: [0x77; 32],
            dep_code: (s == Step::Failed).then(|| "DEP_INSTALL_INCOMPLETE".to_owned()),
        })
        .unwrap()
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
}
