//! Reading the core updater's step journal (SEAM-19 §3.18.3, INV-DEP-65; WP-D1-03 task 3b-1).
//!
//! The journal is NVJ1-framed (§3.20): it starts with a `0x8001 JournalHeader` frame, then one `0x8042 UpdaterStep`
//! frame per step, `seq` rising by exactly 1. [`progress_from_bytes`] turns the file's bytes into the frames
//! `nv_stx_config::updater_journal::updater_progress` folds, applying §3.20's framing rules with this crate's codec
//! (`crate::journal::frame`), and [`trust`] is the U1 check on the `fstat` of the opened directory and file. The I/O
//! that produces both (`openat` from the directory fd with `O_NOFOLLOW`, `fstat` of the opened fd, never a path
//! `stat`) is task 3b-2.
// The journal's bytes are untrusted at the agent's start: the parser must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use nv_stx_config::updater_journal::{
    self as uj, Corrupt, Frame as StepFrame, JournalMeta, UpdaterProgress,
};
use nv_stx_types::id::OperationId;

use crate::journal::frame::{self, Decoded, JOURNAL_HEADER};

/// The most the agent reads: the host journal's budget (`journal::store::JOURNAL_BUDGET`); a larger file is corrupt.
pub(crate) const MAX_JOURNAL_BYTES: usize = 4 << 20;

/// U1: the opened directory and file are both root-owned, of the expected type and not group- or other-writable.
///
/// # Errors
/// [`Corrupt`] for the first that is not.
pub(crate) fn trust(dir: JournalMeta, file: JournalMeta) -> Result<(), Corrupt> {
    // SEAM-19 INV-DEP-65: the agent trusts the journal only on the fstat of the opened descriptors
    uj::check_journal_meta(dir, true)?;
    uj::check_journal_meta(file, false)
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
                } else {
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
        Frame {
            flags: FLAG_BATCH_START | FLAG_BATCH_END,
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
        let mut out = frame(1, JOURNAL_HEADER, b"hdr".to_vec());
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
        // the fold's own refusal still applies: a step after failed
        let after_failed = journal(&[Step::Failed, Step::Installed]);
        assert_eq!(
            progress_from_bytes(&after_failed, id(1)),
            Err(Corrupt("a step after failed"))
        );
    }

    /// U1 on the opened descriptors: both halves.
    #[test]
    fn trust_on_the_opened_descriptors() {
        let meta = |uid, mode| JournalMeta { uid, mode };
        assert_eq!(trust(meta(0, 0o040_750), meta(0, 0o100_640)), Ok(()));
        assert!(trust(meta(0, 0o040_770), meta(0, 0o100_640)).is_err()); // group-writable directory
        assert!(trust(meta(1000, 0o040_750), meta(0, 0o100_640)).is_err()); // directory not root's
        assert!(trust(meta(0, 0o040_750), meta(0, 0o100_662)).is_err()); // writable file
        assert!(trust(meta(0, 0o040_750), meta(0, 0o120_777)).is_err()); // a symlink where the file belongs
        assert!(trust(meta(0, 0o120_777), meta(0, 0o100_640)).is_err()); // a symlink where the directory belongs
    }
}
