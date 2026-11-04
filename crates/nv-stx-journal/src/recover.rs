//! Journal recovery scan (SEAM-19 §3.20 "Recovery" rule; INV-DEP-09).
//!
//! Segments are scanned in order. The result is the committed frames (every complete batch and every frame written
//! outside a mutation), the state (`Writable`, or `ReadOnly` with the reason: mutations refused, diagnostics kept),
//! and where a torn tail must be truncated.
//!
//! Mechanism readings of the [PROPOSED] rule (stated here and in the PR for the SEAM-19 reviewer):
//! - A decode failure is a **torn final frame** only in the last segment, and only when the damaged frame reaches
//!   the end of the data: a short read, a frame whose intact header declares an extent reaching the end, or a final
//!   region that is all zero bytes (a crash after the size update). Any other failure is mid-file corruption.
//! - A `batch_end` with no open batch breaks batch nesting the same way as a nested `batch_start`.
//! - An open batch at the end of a segment other than the last is a batch spanning segments, which the append rule
//!   forbids.

use crate::frame::{
    CRITICAL, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame, JOURNAL_HEADER, decode,
};

/// The append-only §3.20 record-type registry this version knows.
const KNOWN_TYPES: &[u16] = &[
    0x8001, 0x8010, 0x8011, 0x8012, 0x8013, 0x8020, 0x8021, 0x0022, 0x8023, 0x8030, 0x0031, 0x8032,
    0x8033, 0x0040, 0x8041, 0x0042, 0x0043, 0x8050, 0x0051, 0x8060, 0x0061, 0x8070, 0x8080, 0x8081,
    0x8090, 0x80A0, 0x80A1, 0x80A2, 0x80A3, 0x00A4, 0x00A5, 0x0100,
];

/// Why the journal is read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOnly {
    /// A damaged frame with more data after it, or in a segment that is not the last.
    Corruption {
        /// Segment index, oldest first.
        segment: usize,
        /// Byte offset of the damaged frame in the segment.
        offset: usize,
    },
    /// A segment whose first record is not `JournalHeader`.
    SegmentWithoutHeader {
        /// Segment index, oldest first.
        segment: usize,
    },
    /// `seq` is not the previous `seq` + 1.
    SeqGap {
        /// Segment index, oldest first.
        segment: usize,
        /// Byte offset of the frame in the segment.
        offset: usize,
        /// The `seq` the frame should carry.
        expected: u64,
        /// The `seq` it carries.
        found: u64,
    },
    /// `batch_start` inside an open batch, or `batch_end` with none open.
    BatchNesting {
        /// Segment index, oldest first.
        segment: usize,
        /// Byte offset of the frame in the segment.
        offset: usize,
    },
    /// An open batch at the end of a segment that is not the last.
    BatchSpansSegments {
        /// Segment index, oldest first.
        segment: usize,
    },
    /// A critical record type this version does not know.
    UnknownCritical {
        /// The unknown record type.
        record_type: u16,
    },
}

/// The journal's state after the scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Appends are allowed.
    Writable,
    /// Mutations are refused; the committed frames stay readable for diagnosis.
    ReadOnly(ReadOnly),
}

/// The result of a recovery scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// Committed frames in order (never a frame of a discarded batch).
    pub frames: Vec<Frame>,
    /// Writable or read-only.
    pub state: State,
    /// `(segment, offset)` to truncate the last segment at, when it ended in a torn frame or an open batch.
    pub truncate: Option<(usize, usize)>,
}

/// Scans the segments, oldest first.
pub fn scan(segments: &[&[u8]]) -> Recovery {
    let mut frames = Vec::new();
    let mut last_seq: Option<u64> = None;
    let last = segments.len().saturating_sub(1);
    for (i, seg) in segments.iter().enumerate() {
        let mut off = 0usize;
        // the open batch: where it started and its frames so far
        let mut open: Option<(usize, Vec<Frame>)> = None;
        let ro = |r: ReadOnly, frames: Vec<Frame>| Recovery {
            frames,
            state: State::ReadOnly(r),
            truncate: None,
        };
        while off < seg.len() {
            let rest = seg.get(off..).unwrap_or_default();
            match decode(rest) {
                Decoded::Ok(f, len) => {
                    if off == 0 && f.record_type != JOURNAL_HEADER {
                        return ro(ReadOnly::SegmentWithoutHeader { segment: i }, frames);
                    }
                    // SEAM-19 INV-DEP-09: seq rises by exactly 1 across all segments (§3.20); a gap is read-only
                    // with diagnosis kept, never a silent reset
                    if let Some(prev) = last_seq {
                        let expected = prev.saturating_add(1);
                        if f.seq != expected || prev == u64::MAX {
                            let r = ReadOnly::SeqGap {
                                segment: i,
                                offset: off,
                                expected,
                                found: f.seq,
                            };
                            return ro(r, frames);
                        }
                    }
                    last_seq = Some(f.seq);
                    // SEAM-19 INV-DEP-09: an unknown critical type makes the journal read-only for this version
                    // (§3.20 bit 15)
                    if f.record_type & CRITICAL != 0 && !KNOWN_TYPES.contains(&f.record_type) {
                        return ro(
                            ReadOnly::UnknownCritical {
                                record_type: f.record_type,
                            },
                            frames,
                        );
                    }
                    let (start, end) = (
                        f.flags & FLAG_BATCH_START != 0,
                        f.flags & FLAG_BATCH_END != 0,
                    );
                    match (open.take(), start) {
                        (Some(_), true) => {
                            return ro(
                                ReadOnly::BatchNesting {
                                    segment: i,
                                    offset: off,
                                },
                                frames,
                            );
                        }
                        (Some((at, mut pending)), false) => {
                            pending.push(f);
                            if end {
                                frames.append(&mut pending);
                            } else {
                                open = Some((at, pending));
                            }
                        }
                        (None, true) => {
                            if end {
                                frames.push(f);
                            } else {
                                open = Some((off, vec![f]));
                            }
                        }
                        (None, false) => {
                            if end {
                                return ro(
                                    ReadOnly::BatchNesting {
                                        segment: i,
                                        offset: off,
                                    },
                                    frames,
                                );
                            }
                            frames.push(f);
                        }
                    }
                    off = off.saturating_add(len);
                }
                bad => {
                    let reaches_end = match bad {
                        Decoded::Short => true,
                        Decoded::Invalid {
                            extent: Some(n), ..
                        } => off.saturating_add(n) >= seg.len(),
                        _ => rest.iter().all(|&b| b == 0),
                    };
                    if i != last || !reaches_end {
                        return ro(
                            ReadOnly::Corruption {
                                segment: i,
                                offset: off,
                            },
                            frames,
                        );
                    }
                    // SEAM-19 INV-DEP-09: the torn frame is dropped together with its unfinished batch
                    let at = open.as_ref().map_or(off, |(start, _)| *start);
                    return Recovery {
                        frames,
                        state: State::Writable,
                        truncate: Some((i, at)),
                    };
                }
            }
        }
        if let Some((at, _discarded)) = open {
            if i != last {
                return ro(ReadOnly::BatchSpansSegments { segment: i }, frames);
            }
            // a batch without `batch_end` at replay is discarded as a whole (SEAM-17 §3.13.1)
            return Recovery {
                frames,
                state: State::Writable,
                truncate: Some((i, at)),
            };
        }
    }
    Recovery {
        frames,
        state: State::Writable,
        truncate: None,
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
    use crate::frame::FLAG_SNAPSHOT;

    const NONE: u16 = 0;
    const START: u16 = FLAG_BATCH_START;
    const END: u16 = FLAG_BATCH_END;
    const BOTH: u16 = FLAG_BATCH_START | FLAG_BATCH_END;

    fn f(seq: u64, record_type: u16, flags: u16) -> Frame {
        Frame {
            flags,
            seq,
            record_type,
            payload_version: 1,
            payload: vec![seq as u8; 5],
        }
    }

    fn seg(frames: &[Frame]) -> Vec<u8> {
        frames.iter().flat_map(|f| f.encode().unwrap()).collect()
    }

    /// Two segments: a header, a one-frame batch, a three-frame batch; then a header and a two-frame batch.
    fn journal() -> (Vec<Vec<u8>>, Vec<Frame>) {
        let a = vec![
            f(1, JOURNAL_HEADER, NONE),
            f(2, 0x8013, BOTH),
            f(3, 0x8021, START),
            f(4, 0x0040, NONE),
            f(5, 0x0100, END),
        ];
        let b = vec![
            f(6, JOURNAL_HEADER, NONE),
            f(7, 0x8033, START),
            f(8, 0x0042, END),
        ];
        let all = a.iter().chain(b.iter()).cloned().collect();
        (vec![seg(&a), seg(&b)], all)
    }

    fn run(segs: &[Vec<u8>]) -> Recovery {
        let refs: Vec<&[u8]> = segs.iter().map(Vec::as_slice).collect();
        scan(&refs)
    }

    #[test]
    fn a_clean_journal_is_writable_with_every_frame() {
        let (segs, all) = journal();
        assert_eq!(
            run(&segs),
            Recovery {
                frames: all,
                state: State::Writable,
                truncate: None
            }
        );
    }

    /// Torn tail: a short final frame, or a final frame whose payload CRC fails and which reaches the end, is cut
    /// together with its unfinished batch; earlier batches stay (PRESERVE).
    #[test]
    fn a_torn_final_frame_is_truncated_with_its_batch() {
        let (mut segs, all) = journal();
        let batch_at = seg(&[f(6, JOURNAL_HEADER, NONE)]).len();
        let full = segs[1].clone();
        segs[1].truncate(full.len() - 2); // short read inside the last frame
        let r = run(&segs);
        assert_eq!(r.state, State::Writable);
        assert_eq!(r.truncate, Some((1, batch_at)));
        assert_eq!(
            r.frames,
            all[..6].to_vec(),
            "segment 1's open batch is dropped, its header kept"
        );
        let mut segs2 = segs.clone();
        segs2[1] = full.clone();
        let n = segs2[1].len();
        segs2[1][n - 1] ^= 0xFF; // payload CRC mismatch on the final frame, which reaches the end
        let r = run(&segs2);
        assert_eq!(
            (r.state, r.truncate),
            (State::Writable, Some((1, batch_at)))
        );
        // an all-zero tail after the last complete batch (a crash after the size update)
        let mut segs3 = segs2;
        segs3[1] = full;
        segs3[1].extend_from_slice(&[0u8; 40]);
        let r = run(&segs3);
        assert_eq!(
            (r.state, r.truncate.map(|t| t.0)),
            (State::Writable, Some(1))
        );
        assert_eq!(r.frames, all);
    }

    /// DENY: a damaged frame with data after it is mid-file corruption ⇒ read-only. PRESERVE: unflipped is writable.
    #[test]
    fn mid_file_corruption_makes_the_journal_read_only() {
        let (mut segs, _) = journal();
        let at = seg(&[f(1, JOURNAL_HEADER, NONE)]).len() + 33; // inside frame 2's payload
        segs[0][at] ^= 0x01;
        let r = run(&segs);
        assert!(
            matches!(
                r.state,
                State::ReadOnly(ReadOnly::Corruption { segment: 0, .. })
            ),
            "{r:?}"
        );
        assert_eq!(r.truncate, None, "a read-only journal is never truncated");
        // the same damage in the last segment, but not at its end, is corruption too
        let (mut segs, _) = journal();
        segs[1][seg(&[f(6, JOURNAL_HEADER, NONE)]).len() + 33] ^= 0x01;
        assert!(matches!(
            run(&segs).state,
            State::ReadOnly(ReadOnly::Corruption { segment: 1, .. })
        ));
        assert_eq!(run(&journal().0).state, State::Writable);
    }

    #[test]
    fn a_seq_gap_makes_the_journal_read_only() {
        let a = seg(&[
            f(1, JOURNAL_HEADER, NONE),
            f(2, 0x8013, BOTH),
            f(4, 0x8013, BOTH),
        ]);
        assert!(matches!(
            run(&[a]).state,
            State::ReadOnly(ReadOnly::SeqGap {
                expected: 3,
                found: 4,
                ..
            })
        ));
        let ok = seg(&[
            f(1, JOURNAL_HEADER, NONE),
            f(2, 0x8013, BOTH),
            f(3, 0x8013, BOTH),
        ]);
        assert_eq!(run(&[ok]).state, State::Writable);
    }

    #[test]
    fn broken_batch_nesting_makes_the_journal_read_only() {
        let nested = seg(&[
            f(1, JOURNAL_HEADER, NONE),
            f(2, 0x8013, START),
            f(3, 0x8021, START),
        ]);
        assert!(matches!(
            run(&[nested]).state,
            State::ReadOnly(ReadOnly::BatchNesting { .. })
        ));
        let orphan = seg(&[f(1, JOURNAL_HEADER, NONE), f(2, 0x8013, END)]);
        assert!(matches!(
            run(&[orphan]).state,
            State::ReadOnly(ReadOnly::BatchNesting { .. })
        ));
        let spans = vec![
            seg(&[f(1, JOURNAL_HEADER, NONE), f(2, 0x8013, START)]),
            seg(&[f(3, JOURNAL_HEADER, NONE), f(4, 0x8013, END)]),
        ];
        assert_eq!(
            run(&spans).state,
            State::ReadOnly(ReadOnly::BatchSpansSegments { segment: 0 })
        );
    }

    #[test]
    fn an_open_batch_at_the_end_is_discarded_whole() {
        let frames = [
            f(1, JOURNAL_HEADER, NONE),
            f(2, 0x8013, BOTH),
            f(3, 0x8021, START),
            f(4, 0x0040, NONE),
        ];
        let r = run(&[seg(&frames)]);
        assert_eq!(r.state, State::Writable);
        assert_eq!(r.frames, frames[..2].to_vec());
        assert_eq!(r.truncate, Some((0, seg(&frames[..2]).len())));
    }

    #[test]
    fn unknown_types_critical_read_only_non_critical_kept() {
        let crit = seg(&[f(1, JOURNAL_HEADER, NONE), f(2, 0x8FFF, BOTH)]);
        assert_eq!(
            run(&[crit]).state,
            State::ReadOnly(ReadOnly::UnknownCritical {
                record_type: 0x8FFF
            })
        );
        let frames = [f(1, JOURNAL_HEADER, NONE), f(2, 0x0FFF, BOTH)];
        let r = run(&[seg(&frames)]);
        assert_eq!((r.state, r.frames), (State::Writable, frames.to_vec()));
    }

    #[test]
    fn every_segment_starts_with_a_journal_header() {
        let segs = vec![
            seg(&[f(1, JOURNAL_HEADER, NONE)]),
            seg(&[f(2, 0x8013, BOTH)]),
        ];
        assert_eq!(
            run(&segs).state,
            State::ReadOnly(ReadOnly::SegmentWithoutHeader { segment: 1 })
        );
        let snap = seg(&[
            f(1, JOURNAL_HEADER, FLAG_SNAPSHOT),
            f(2, 0x8013, FLAG_SNAPSHOT),
        ]);
        assert_eq!(run(&[snap]).state, State::Writable);
    }

    /// No input panics, and no committed frame ever belongs to a batch that lost its `batch_end`: every prefix
    /// length and every single-byte flip of the journal.
    #[test]
    fn prefixes_and_byte_flips_never_panic_or_commit_a_broken_batch() {
        let (segs, all) = journal();
        let committed_ok = |r: &Recovery| {
            // committed frames are always a prefix of the clean journal's frames
            r.frames.len() <= all.len() && r.frames == all[..r.frames.len()]
        };
        for n in 0..=segs[1].len() {
            let s = vec![segs[0].clone(), segs[1][..n].to_vec()];
            let r = run(&s);
            assert!(committed_ok(&r), "prefix {n}: {r:?}");
            assert!(
                !r.frames.iter().any(|x| x.seq == 7) || r.frames.iter().any(|x| x.seq == 8),
                "prefix {n}"
            );
        }
        for s in 0..2 {
            for i in 0..segs[s].len() {
                let mut m = segs.clone();
                m[s][i] ^= 0x5A;
                let r = run(&m);
                assert!(
                    committed_ok(&r) || matches!(r.state, State::ReadOnly(_)),
                    "seg {s} byte {i}: {r:?}"
                );
                assert!(
                    !r.frames.iter().any(|x| x.seq == 7) || r.frames.iter().any(|x| x.seq == 8)
                );
            }
        }
    }
}
