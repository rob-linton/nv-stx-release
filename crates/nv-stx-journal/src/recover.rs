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
//! - (SEAM-19 0.41) The audit bit (bit1) is set on exactly the `0x0100` frames. A frame whose bit1 disagrees with its
//!   type passed both CRCs, so it was written that way: it is corruption, never a torn write, and makes the journal
//!   read-only wherever it is, inside an unfinished batch at the tail included (never truncated as torn). The same
//!   bytes with consistent flags in a torn tail are still truncated.

use crate::frame::{
    AUDIT_RECORD, CRITICAL, Decoded, FLAG_AUDIT, FLAG_BATCH_END, FLAG_BATCH_START, Frame,
    JOURNAL_HEADER, decode,
};
use crate::frame::{FLAG_SNAPSHOT, FLAG_TOMBSTONE};
use crate::tombstone::{self, RECORD_TYPE as TOMBSTONE_TYPE, Tombstone};

/// The append-only §3.20 record-type registry this version knows (SEAM-19 0.44 adds `0x8002` `CompactionTombstone`;
/// S1.18 2b adds `0x8082` `ProviderDesiredState`, codec `nv_stx_config::provider_desired`;
/// S4.22 S1 adds `0x80B0` `ObservabilityConfig`, the number nv-stx assigned, owner TEL, its §3.20 row owed;
/// S4.22 S4 adds `0x80B1` `AuditExportCursor`, assigned by nv-stx's register, critical, owner TEL, codec
/// `nv_stx_config::audit_export_cursor_record`, its §3.20 row in nv-stx's docs PR;
/// the XO's ruling on #3905's MAJOR adds `0x0044` `CoreUpgradeFromFingerprint`, NON-critical, owner DEP, codec
/// `nv_stx_config::upgrade_from_fingerprint`, its §3.20 row owed to the docs PR;
/// CP-001 / S4.23 T2 (b) P1 adds host-journal type `0x0045` `WebhookFileDelivery` (XO grant, 23 November 2026;
/// NON-critical, owner DEP, codec `nv_stx_config::webhook_file`; not SEAM-02 ID kind 0x0045 `JobId`), its §3.20 row owed
/// to the docs PR; q192 G5 PR2 adds `0x0046` `PoolAdoptIntent` (XO NUMBER REGISTER grant, 24 November 2026;
/// NON-critical, owner MGT, codec `nv_stx_mgmt_api::storage_pools`; dead once its `0x0042` exists or under that record's
/// retention, kept whole by compaction as `0x0042` is), its §3.20 row owed to the docs PR.
const KNOWN_TYPES: &[u16] = &[
    0x8001, 0x8002, 0x8010, 0x8011, 0x8012, 0x8013, 0x8020, 0x8021, 0x0022, 0x8023, 0x8030, 0x0031,
    0x8032, 0x8033, 0x0040, 0x8041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x8050, 0x0051, 0x8060,
    0x0061, 0x8070, 0x8080, 0x8081, 0x8082, 0x8090, 0x80A0, 0x80A1, 0x80A2, 0x80A3, 0x00A4, 0x00A5,
    0x80B0, 0x80B1, 0x0100,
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
    /// (SEAM-19 0.41) A CRC-valid frame whose audit bit (bit1) disagrees with its type: a `0x0100` frame without it,
    /// or another type with it.
    AuditFlagMismatch {
        /// Segment index, oldest first.
        segment: usize,
        /// Byte offset of the frame in the segment.
        offset: usize,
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
                    // SEAM-19 INV-DEP-09: bit1 marks exactly the 0x0100 frames (§3.20, 0.41); a CRC-valid frame that
                    // disagrees is corruption, read-only even inside an unfinished tail batch, never truncated
                    if (f.flags & FLAG_AUDIT != 0) != (f.record_type == AUDIT_RECORD) {
                        return ro(
                            ReadOnly::AuditFlagMismatch {
                                segment: i,
                                offset: off,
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

/// What a valid snapshot holds besides its header (SEAM-19 §3.20, 0.44).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotScan {
    /// The kept frames, in seq order, as stored (flags exactly `snapshot`).
    pub kept: Vec<Frame>,
    /// The tombstone runs, in seq order.
    pub tombstones: Vec<Tombstone>,
}

/// Which snapshot rule a frame breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotRule {
    /// The bytes are not a valid frame (a renamed snapshot has no torn tail).
    Frame,
    /// Frame 0 is not a `JournalHeader` with flags exactly `snapshot` and seq S, or a later frame is a header.
    Header,
    /// A kept frame's flags are not exactly `snapshot`, or a tombstone's not exactly `snapshot | tombstone`, or the
    /// tombstone bit is on a type other than `0x8002`.
    Flags,
    /// A `0x0100` frame: audit records live in `audit-` files.
    AuditRecord,
    /// Seqs after frame 0 are not strictly increasing.
    Order,
    /// A seq, or a run's range, lies above S.
    Range,
    /// A tombstone whose payload does not decode, whose seq is not its `last_seq`, or whose family is repeated or not
    /// a record family.
    Tombstone,
    /// A critical record type this version does not know.
    UnknownCritical,
}

/// Why a snapshot is refused: the rule and the byte offset of the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotInvalid {
    /// Byte offset of the frame in the file.
    pub offset: usize,
    /// The rule it breaks.
    pub rule: SnapshotRule,
}

/// Scans `snapshot-<s>` (SEAM-19 §3.20, 0.44): frame 0 is a `JournalHeader` at seq `s` (outside the record order),
/// every later frame is a kept frame (flags exactly `snapshot`) or a `0x8002` tombstone (flags `snapshot | tombstone`,
/// seq equal to its `last_seq`), in strictly increasing seq order, all ≤ `s`, with no `0x0100` and no further header.
/// Any decode failure is refused: a renamed snapshot is complete. Coverage against the `audit-` files is the store's.
///
/// # Errors
/// [`SnapshotInvalid`] naming the first frame that breaks a rule.
pub fn scan_snapshot(bytes: &[u8], s: u64) -> Result<SnapshotScan, SnapshotInvalid> {
    let mut kept = Vec::new();
    let mut tombstones: Vec<Tombstone> = Vec::new();
    let mut off = 0usize;
    let mut last: Option<u64> = None;
    let mut first = true;
    let no = |offset: usize, rule: SnapshotRule| Err(SnapshotInvalid { offset, rule });
    if bytes.is_empty() {
        return no(0, SnapshotRule::Header);
    }
    while off < bytes.len() {
        let rest = bytes.get(off..).unwrap_or_default();
        let (f, len) = match decode(rest) {
            Decoded::Ok(f, len) => (f, len),
            _ => return no(off, SnapshotRule::Frame),
        };
        if first {
            // SEAM-19 INV-DEP-09: frame 0 is the snapshot's own header at seq S, outside the record order
            if f.record_type != JOURNAL_HEADER || f.flags != FLAG_SNAPSHOT || f.seq != s {
                return no(off, SnapshotRule::Header);
            }
            first = false;
            off = off.saturating_add(len);
            continue;
        }
        if f.record_type == JOURNAL_HEADER {
            return no(off, SnapshotRule::Header);
        }
        // SEAM-18 INV-TEL-05: audit records are moved to `audit-`, never kept in a snapshot
        if f.record_type == AUDIT_RECORD {
            return no(off, SnapshotRule::AuditRecord);
        }
        if f.record_type & CRITICAL != 0 && !KNOWN_TYPES.contains(&f.record_type) {
            return no(off, SnapshotRule::UnknownCritical);
        }
        let is_tomb = f.record_type == TOMBSTONE_TYPE;
        let want = if is_tomb {
            FLAG_SNAPSHOT | FLAG_TOMBSTONE
        } else {
            FLAG_SNAPSHOT
        };
        if f.flags != want {
            return no(off, SnapshotRule::Flags);
        }
        if is_tomb {
            let Ok(t) = tombstone::decode(&f.payload) else {
                return no(off, SnapshotRule::Tombstone);
            };
            // a run stands for dropped frames of one record family: never an audit record or a tombstone
            if f.payload_version != tombstone::PAYLOAD_VERSION
                || t.last_seq != f.seq
                || t.family == AUDIT_RECORD
                || t.family == TOMBSTONE_TYPE
                || tombstones.iter().any(|x| x.family == t.family)
            {
                return no(off, SnapshotRule::Tombstone);
            }
            tombstones.push(t);
        }
        if last.is_some_and(|p| f.seq <= p) {
            return no(off, SnapshotRule::Order);
        }
        if f.seq > s || f.seq == 0 {
            return no(off, SnapshotRule::Range);
        }
        last = Some(f.seq);
        if !is_tomb {
            kept.push(f);
        }
        off = off.saturating_add(len);
    }
    Ok(SnapshotScan { kept, tombstones })
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use crate::frame::{FLAG_SNAPSHOT, FLAG_TOMBSTONE};
    use crate::tombstone::{self, RECORD_TYPE as TOMBSTONE};

    fn tomb(seq: u64, t: Tombstone) -> Frame {
        Frame {
            flags: FLAG_SNAPSHOT | FLAG_TOMBSTONE,
            seq,
            record_type: TOMBSTONE,
            payload_version: 1,
            payload: tombstone::encode(&t),
        }
    }

    /// A valid snapshot at S = 12: the header, kept frames 3, 4, 7 and 11, and two runs (0x8001: 1, 6, 10; 0x8013: 2,
    /// 5, 8, 9 with last 9, its frame at seq 9).
    fn snapshot_frames() -> Vec<Frame> {
        let kept = |seq: u64, ty: u16| f(seq, ty, FLAG_SNAPSHOT);
        vec![
            f(12, JOURNAL_HEADER, FLAG_SNAPSHOT),
            kept(3, 0x8021),
            kept(4, 0x8050),
            kept(7, 0x8013),
            tomb(
                9,
                Tombstone {
                    family: 0x8013,
                    first_seq: 2,
                    last_seq: 9,
                    dropped: 4,
                },
            ),
            tomb(
                10,
                Tombstone {
                    family: JOURNAL_HEADER,
                    first_seq: 1,
                    last_seq: 10,
                    dropped: 3,
                },
            ),
            kept(11, 0x0061),
        ]
    }

    /// CT-DEP-10 / CT-DEP-86 (T12, V10). PRESERVE: the valid snapshot gives its kept frames and runs. DENY, each
    /// against that twin, naming the frame's offset: a kept frame without bit0 or with a batch flag, a `0x0100`, a
    /// second header, a seq out of order or above S, a header at another seq, a final frame cut short, the tombstone
    /// bit on another type, a `0x8002` without it, a tombstone whose seq is not its `last_seq`, a repeated family, and
    /// an unknown critical type.
    #[test]
    fn ct_dep_10_snapshot_scan_rules() {
        let good = snapshot_frames();
        let r = scan_snapshot(&seg(&good), 12).unwrap();
        assert_eq!(
            r.kept,
            vec![
                good[1].clone(),
                good[2].clone(),
                good[3].clone(),
                good[6].clone()
            ]
        );
        assert_eq!(r.tombstones.len(), 2);
        assert_eq!(r.tombstones[0].family, 0x8013);
        let at = |frames: &[Frame], k: usize| seg(&frames[..k]).len();
        let deny = |what: &str, frames: Vec<Frame>, k: usize, rule: SnapshotRule| {
            assert_eq!(
                scan_snapshot(&seg(&frames), 12),
                Err(SnapshotInvalid {
                    offset: at(&frames, k),
                    rule
                }),
                "{what}"
            );
        };
        let with = |k: usize, g: &dyn Fn(&mut Frame)| {
            let mut v = snapshot_frames();
            g(&mut v[k]);
            v
        };
        deny("no bit0", with(1, &|x| x.flags = 0), 1, SnapshotRule::Flags);
        deny(
            "a batch flag",
            with(2, &|x| x.flags |= FLAG_BATCH_START),
            2,
            SnapshotRule::Flags,
        );
        deny(
            "an audit record",
            with(3, &|x| {
                x.record_type = AUDIT_RECORD;
                x.flags |= FLAG_AUDIT;
            }),
            3,
            SnapshotRule::AuditRecord,
        );
        deny(
            "a second header",
            with(3, &|x| x.record_type = JOURNAL_HEADER),
            3,
            SnapshotRule::Header,
        );
        deny(
            "seq out of order",
            with(3, &|x| x.seq = 4),
            3,
            SnapshotRule::Order,
        );
        deny(
            "seq above S",
            with(6, &|x| x.seq = 13),
            6,
            SnapshotRule::Range,
        );
        deny(
            "header at another seq",
            with(0, &|x| x.seq = 11),
            0,
            SnapshotRule::Header,
        );
        deny(
            "header without bit0",
            with(0, &|x| x.flags = 0),
            0,
            SnapshotRule::Header,
        );
        deny(
            "tombstone bit on 0x8013",
            with(3, &|x| x.flags |= FLAG_TOMBSTONE),
            3,
            SnapshotRule::Flags,
        );
        deny(
            "0x8002 without the tombstone bit",
            with(4, &|x| x.flags = FLAG_SNAPSHOT),
            4,
            SnapshotRule::Flags,
        );
        deny(
            "tombstone seq is not its last_seq",
            with(4, &|x| x.seq = 8),
            4,
            SnapshotRule::Tombstone,
        );
        deny(
            "an undecodable tombstone",
            with(4, &|x| x.payload = vec![0xA0]),
            4,
            SnapshotRule::Tombstone,
        );
        deny(
            "a repeated family",
            with(5, &|x| {
                x.payload = tombstone::encode(&Tombstone {
                    family: 0x8013,
                    first_seq: 10,
                    last_seq: 10,
                    dropped: 1,
                });
            }),
            5,
            SnapshotRule::Tombstone,
        );
        deny(
            "an unknown critical type",
            with(2, &|x| x.record_type = 0x8FFF),
            2,
            SnapshotRule::UnknownCritical,
        );
        // a cut at the end: a renamed snapshot has no torn tail
        let mut b = seg(&good);
        b.truncate(b.len() - 1);
        assert_eq!(
            scan_snapshot(&b, 12),
            Err(SnapshotInvalid {
                offset: at(&good, 6),
                rule: SnapshotRule::Frame
            })
        );
        assert!(
            matches!(
                scan_snapshot(&[], 12),
                Err(SnapshotInvalid {
                    offset: 0,
                    rule: SnapshotRule::Header
                })
            ),
            "an empty snapshot"
        );
    }

    /// SEAM-19 0.44: `0x8002` is a known critical type, so the scan keeps it (the store decides where it is legal);
    /// before 0.44 it was unknown and made the journal read-only (the frozen oracle's case).
    #[test]
    fn the_0x8002_tombstone_type_is_known() {
        let marker = Frame {
            flags: 0,
            seq: 2,
            record_type: TOMBSTONE,
            payload_version: 1,
            payload: tombstone::encode(&Tombstone {
                family: TOMBSTONE,
                first_seq: 1,
                last_seq: 1,
                dropped: 1,
            }),
        };
        let frames = vec![f(1, JOURNAL_HEADER, NONE), marker, f(3, 0x8013, BOTH)];
        let r = run(&[seg(&frames)]);
        assert_eq!((r.state, r.frames), (State::Writable, frames));
    }

    /// S1.18 2b: `0x8082` `ProviderDesiredState` is a known critical type, so the scan keeps it; its neighbour `0x8083`,
    /// which no seam registers, still makes the journal read-only (the paired negative).
    #[test]
    fn the_0x8082_provider_desired_state_type_is_known() {
        let frames = vec![f(1, JOURNAL_HEADER, NONE), f(2, 0x8082, BOTH)];
        let r = run(&[seg(&frames)]);
        assert_eq!((r.state, r.frames), (State::Writable, frames));
        let unknown = vec![f(1, JOURNAL_HEADER, NONE), f(2, 0x8083, BOTH)];
        assert_eq!(
            run(&[seg(&unknown)]).state,
            State::ReadOnly(ReadOnly::UnknownCritical {
                record_type: 0x8083
            })
        );
    }

    /// KMS launch token slice (b0), the SEAM-19 co-owners' ruling 2, condition C1: `RoleActivation` is non-critical,
    /// code `0x0084` (bit 15 clear; codec `nv_stx_config::role_activation`). This scan does not list it in
    /// `KNOWN_TYPES`, so it is exactly a reader without `RoleActivation` support, as every core before (b0) is: it keeps
    /// the frame, the journal stays writable, and every frame around it is kept, so a rollback past (b0) still opens
    /// the journal. The paired negative: the same frame carrying bit 15 (`0x8084`) makes the journal read-only, which
    /// is why the record is not critical.
    #[test]
    fn a_reader_without_0x0084_keeps_a_role_activation_frame() {
        assert!(
            !KNOWN_TYPES.contains(&0x0084),
            "this test stands for a reader without RoleActivation support"
        );
        let frames = vec![
            f(1, JOURNAL_HEADER, NONE),
            f(2, 0x8013, BOTH),
            f(3, 0x0084, BOTH),
            f(4, 0x8032, BOTH),
        ];
        let r = run(&[seg(&frames)]);
        assert_eq!(
            (r.state, r.frames, r.truncate),
            (State::Writable, frames, None)
        );
        let critical = vec![f(1, JOURNAL_HEADER, NONE), f(2, 0x8084, BOTH)];
        assert_eq!(
            run(&[seg(&critical)]).state,
            State::ReadOnly(ReadOnly::UnknownCritical {
                record_type: 0x8084
            })
        );
    }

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
            // every 0x0100 frame carries bit1 (the store's writer sets it since t3a; 0.41 makes a mismatch read-only)
            f(5, AUDIT_RECORD, END | FLAG_AUDIT),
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

    /// CT-DEP-08 (SEAM-19 0.41, the bit1 rule; nv-stx rulings Q4 and Q13). DENY: a `0x0100` frame without bit1 and a
    /// `0x8013` frame with it, each mid-file and each inside an unfinished batch at the tail (whose last frame is torn),
    /// make the journal `ReadOnly(AuditFlagMismatch)` at that frame, with the frames committed before it kept and no
    /// truncation. PRESERVE: the same journals with correct bits are writable with every frame, and the tail case is
    /// truncated as a torn tail, as before.
    #[test]
    fn ct_dep_08_audit_flag_must_match_the_type() {
        let at = |frames: &[Frame], k: usize| seg(&frames[..k]).len();
        // (type, flags) of the frame under test, wrong and right
        let cases = [
            ("0x0100 without bit1", AUDIT_RECORD, 0, FLAG_AUDIT),
            ("0x8013 with bit1", 0x8013, FLAG_AUDIT, 0),
        ];
        for (what, ty, wrong, right) in cases {
            // mid-file: a one-frame batch with complete batches before and after it
            let mid = |bits: u16| {
                vec![
                    f(1, JOURNAL_HEADER, NONE),
                    f(2, 0x8013, BOTH),
                    f(3, ty, BOTH | bits),
                    f(4, 0x8013, BOTH),
                ]
            };
            let bad = mid(wrong);
            let r = run(&[seg(&bad)]);
            assert_eq!(
                r.state,
                State::ReadOnly(ReadOnly::AuditFlagMismatch {
                    segment: 0,
                    offset: at(&bad, 2)
                }),
                "{what}, mid-file"
            );
            assert_eq!(r.frames, bad[..2].to_vec(), "{what}: earlier frames kept");
            assert_eq!(r.truncate, None, "{what}: a read-only journal is never cut");
            let good = mid(right);
            assert_eq!(
                run(&[seg(&good)]),
                Recovery {
                    frames: good.clone(),
                    state: State::Writable,
                    truncate: None
                },
                "{what}, mid-file PRESERVE"
            );
            // the tail: an unfinished batch whose middle frame is the one under test and whose last frame is torn
            let tail = |bits: u16| {
                vec![
                    f(1, JOURNAL_HEADER, NONE),
                    f(2, 0x8013, BOTH),
                    f(3, 0x8021, START),
                    f(4, ty, bits),
                    f(5, 0x0040, NONE),
                ]
            };
            let torn = |frames: &[Frame]| {
                let mut b = seg(frames);
                b.truncate(b.len() - 2);
                b
            };
            let bad = tail(wrong);
            let r = run(&[torn(&bad)]);
            assert_eq!(
                r.state,
                State::ReadOnly(ReadOnly::AuditFlagMismatch {
                    segment: 0,
                    offset: at(&bad, 3)
                }),
                "{what}, in an unfinished tail batch: corruption, never a torn write"
            );
            assert_eq!(r.frames, bad[..2].to_vec(), "{what}: committed frames kept");
            assert_eq!(r.truncate, None, "{what}: never truncated as torn");
            let good = tail(right);
            let r = run(&[torn(&good)]);
            assert_eq!(
                (r.state, r.truncate),
                (State::Writable, Some((0, at(&good, 2)))),
                "{what}: the consistent twin is a torn tail, cut with its batch"
            );
            assert_eq!(r.frames, good[..2].to_vec());
            // the same, with the frame under test in a second segment (the offset is per segment)
            let first = vec![f(1, JOURNAL_HEADER, NONE), f(2, 0x8013, BOTH)];
            let second = vec![f(3, JOURNAL_HEADER, NONE), f(4, ty, BOTH | wrong)];
            assert_eq!(
                run(&[seg(&first), seg(&second)]).state,
                State::ReadOnly(ReadOnly::AuditFlagMismatch {
                    segment: 1,
                    offset: at(&second, 1)
                }),
                "{what}, second segment"
            );
        }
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
