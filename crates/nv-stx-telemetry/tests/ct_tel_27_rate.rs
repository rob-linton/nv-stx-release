//! CT-TEL-27: rate oracle (SEAM-18 §3.23, INV-TEL-16). Restart, counter reset, duplicate, missing interval,
//! reordering and epoch nonce change never give a negative rate, a false spike or a false zero; a gap gives
//! `GapAverage`. Property cases run over a seeded generator with known ground truth; every negative assertion has
//! a paired positive, and planted faults must change the verdict.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NvtbFrame, NvtfFrame, ProducerBlock, Section, Unit,
    block_flags, nvtb_flags, nvtf_flags,
};
use nv_stx_telemetry::live::rate::{
    AssignmentView, CounterPoint, FrameContext, ProducerEpoch, RateOutcome, SampleVerdict,
    SeenTable, ShardView, classify, nvtf_contains_mirror, rate,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};

const P: [u8; 16] = [0xA1; 16];
const SHARD: [u8; 16] = [0x5A; 16];
const TICK_US: u32 = 33_333;

fn key() -> CounterKey {
    CounterKey {
        src_ix: 0,
        dst_ix: 1,
        class: TrafficClass::EncodedChunkFetch,
        purpose: TransferPurpose::Foreground,
        transport: 2,
        basis: ByteBasis::Payload,
        level: KeyLevel::RackEdge,
    }
}

fn block(
    epoch: (u32, u32),
    seq: u64,
    start: u64,
    end: u64,
    missed: u8,
    flags: u8,
) -> ProducerBlock {
    ProducerBlock {
        producer_id: P,
        boot_seq: epoch.0,
        boot_nonce: epoch.1,
        sample_seq: seq,
        interval_start_wall_ns: i64::MIN,
        interval_end_wall_ns: i64::MIN,
        interval_len_us: TICK_US * (u32::from(missed) + 1),
        clock_uncert_us: u32::MAX,
        coverage: Coverage::Complete,
        clock_state: ClockState::Unqualified,
        flags,
        missed_ticks: missed,
        entries: vec![Entry {
            key: key(),
            kind: EntryKind::CounterPair,
            unit: Unit::Bytes,
            aux: 0,
            v1: end,
            v2: start,
        }],
    }
}

fn point(b: &ProducerBlock) -> CounterPoint {
    CounterPoint::from_entry(b, &b.entries[0]).unwrap()
}

fn view() -> AssignmentView {
    AssignmentView {
        shards: BTreeMap::from([(
            SHARD,
            ShardView {
                installed_generation: 9,
                producers: BTreeSet::from([P]),
            },
        )]),
        topology_revision: 14,
        dictionary_revision: 3,
    }
}

fn ctx() -> FrameContext {
    FrameContext {
        shard_id: SHARD,
        assignment_generation: 9,
        topology_revision: 14,
        dictionary_revision: 3,
        mirror: false,
    }
}

/// INV-TEL-20: an NVTF that "contains warm-mirror data" still carries primary blocks; only mirror-flagged blocks
/// are excluded. An NVTB mirror copy is excluded as a whole.
#[test]
fn ct_tel_27_mirror_flags_exclude_exactly_the_mirror_data() {
    let v = view();
    let seen = SeenTable::default();
    let primary = block((1, 7), 5, 0, 1, 0, 0);
    let mut mirrored = block((1, 7), 5, 0, 1, 0, block_flags::MIRROR_DUPLICATE);
    mirrored.producer_id = P;
    let nvtf = NvtfFrame {
        flags: nvtf_flags::CONTAINS_MIRROR,
        view_id: 1,
        publisher_id: [0xB1; 16],
        publisher_boot_seq: 1,
        publisher_boot_nonce: 1,
        frame_seq: 1,
        shard_id: SHARD,
        assignment_generation: 9,
        topology_revision: 14,
        dictionary_revision: 3,
        reporting_rack_ix: 0,
        subset_index: 0,
        subset_count: 1,
        publish_wall_ns: i64::MIN,
        publish_clock_uncert_us: u32::MAX,
        pub_rate_chz: 3000,
        blocks: vec![primary.clone(), mirrored.clone()],
    };
    assert!(nvtf_contains_mirror(&nvtf));
    let c = FrameContext::from(&nvtf);
    assert_eq!(
        classify(&v, &seen, &c, &primary),
        SampleVerdict::Accept,
        "primary block in a mixed datagram counts"
    );
    assert_eq!(
        classify(&v, &seen, &c, &mirrored),
        SampleVerdict::Mirror,
        "mirror block never counts"
    );

    let nvtb = |flags| NvtbFrame {
        flags,
        collector_id: [0xC1; 16],
        boot_seq: 1,
        boot_nonce: 1,
        batch_seq: 1,
        shard_id: SHARD,
        assignment_generation: 9,
        topology_revision: 14,
        tick_wall_ns: i64::MIN,
        subset_index: 0,
        subset_count: 1,
        sections: vec![Section {
            tenant_id: [0x11; 16],
            namespace_id: [0x22; 16],
            blocks: vec![primary.clone()],
        }],
    };
    let copy = FrameContext::of_nvtb(&nvtb(nvtb_flags::MIRROR_COPY), 3);
    assert_eq!(
        classify(&v, &seen, &copy, &primary),
        SampleVerdict::Mirror,
        "an NVTB mirror copy never counts"
    );
    let original = FrameContext::of_nvtb(&nvtb(0), 3);
    assert_eq!(
        classify(&v, &seen, &original, &primary),
        SampleVerdict::Accept,
        "the original batch counts"
    );
}

#[test]
fn ct_tel_27_steady_series_gives_exact_rates() {
    // 1,000 bytes per 33.333 ms tick = 30,000.3 B/s, truncated to an integer.
    let b0 = block((1, 7), 1, 0, 1_000, 0, 0);
    let b1 = block((1, 7), 2, 1_000, 2_000, 0, 0);
    assert_eq!(
        rate(None, &point(&b0)),
        RateOutcome::Rate {
            bytes_per_s: 30_000,
            interval_ns: 33_333_000
        }
    );
    assert_eq!(
        rate(Some(&point(&b0)), &point(&b1)),
        RateOutcome::Rate {
            bytes_per_s: 30_000,
            interval_ns: 33_333_000
        }
    );
}

#[test]
fn ct_tel_27_restart_and_resets_start_a_new_series_never_a_negative_or_spike() {
    let before = point(&block((1, 7), 50, 49_000, 50_000, 0, 0));
    // New boot_seq: new series, even though the cumulative value dropped to near zero.
    assert_eq!(
        rate(Some(&before), &point(&block((2, 99), 1, 0, 1_000, 0, 0))),
        RateOutcome::Reset
    );
    // Same boot_seq, different nonce (lost persisted state): also a new series.
    assert_eq!(
        rate(Some(&before), &point(&block((1, 8), 51, 0, 1_000, 0, 0))),
        RateOutcome::Reset
    );
    // Same epoch, lower cumulative value (counter reset or wrap).
    assert_eq!(
        rate(Some(&before), &point(&block((1, 7), 51, 10, 20, 0, 0))),
        RateOutcome::Reset
    );
    // Producer-flagged reset.
    assert_eq!(
        rate(
            Some(&before),
            &point(&block(
                (1, 7),
                51,
                50_000,
                51_000,
                0,
                block_flags::RESET_SEEN
            ))
        ),
        RateOutcome::Reset
    );
    // Paired positive: the same epoch continuing normally still gives a rate.
    assert!(matches!(
        rate(
            Some(&before),
            &point(&block((1, 7), 51, 50_000, 51_000, 0, 0))
        ),
        RateOutcome::Rate { .. }
    ));
}

#[test]
fn ct_tel_27_gap_gives_gap_average_over_the_longer_interval() {
    let prev = point(&block((1, 7), 10, 9_000, 10_000, 0, 0));
    // Three ticks missed: the block's own interval spans four ticks and carries 4,000 bytes.
    let cur = point(&block(
        (1, 7),
        14,
        10_000,
        14_000,
        3,
        block_flags::MISSED_TICKS,
    ));
    assert_eq!(
        rate(Some(&prev), &cur),
        RateOutcome::GapAverage {
            bytes_per_s: 30_000,
            interval_ns: 133_332_000,
            missed: 3
        }
    );
}

#[test]
fn ct_tel_27_no_interval_is_unavailable_never_zero() {
    let mut b = block((1, 7), 1, 0, 0, 0, 0);
    b.interval_len_us = 0;
    assert_eq!(rate(None, &point(&b)), RateOutcome::Unavailable);
    // Paired positive: a real zero-traffic interval is a measured zero rate, not unavailable.
    assert_eq!(
        rate(None, &point(&block((1, 7), 1, 5, 5, 0, 0))),
        RateOutcome::Rate {
            bytes_per_s: 0,
            interval_ns: 33_333_000
        }
    );
}

#[test]
fn ct_tel_27_delta_entries_and_invalid_pairs() {
    let mut b = block((1, 7), 1, 0, 0, 0, 0);
    b.entries[0].kind = EntryKind::CounterDelta;
    b.entries[0].v1 = 5_000;
    b.entries[0].v2 = 250;
    let p = point(&b);
    assert_eq!((p.start, p.end), (4_750, 5_000));
    // A delta larger than its end value is not a counter point.
    b.entries[0].v2 = 6_000;
    assert!(CounterPoint::from_entry(&b, &b.entries[0]).is_none());
    // Gauges are not counters.
    b.entries[0].kind = EntryKind::Gauge;
    assert!(CounterPoint::from_entry(&b, &b.entries[0]).is_none());
}

#[test]
fn ct_tel_27_classify_duplicates_reordering_mirrors_and_stale_assignments() {
    let v = view();
    let mut seen = SeenTable::default();
    let b5 = block((1, 7), 5, 0, 1, 0, 0);
    assert_eq!(classify(&v, &seen, &ctx(), &b5), SampleVerdict::Accept);
    seen.record(&b5);
    // Duplicate and reordered (older) samples.
    assert_eq!(
        classify(&v, &seen, &ctx(), &b5),
        SampleVerdict::DuplicateOrOld
    );
    assert_eq!(
        classify(&v, &seen, &ctx(), &block((1, 7), 4, 0, 1, 0, 0)),
        SampleVerdict::DuplicateOrOld
    );
    // Late packet from an older epoch.
    assert_eq!(
        classify(&v, &seen, &ctx(), &block((0, 1), 99, 0, 1, 0, 0)),
        SampleVerdict::DuplicateOrOld
    );
    // Lost-state restart (same boot_seq, new nonce) is accepted, and `rate` then reports Reset.
    assert_eq!(
        classify(&v, &seen, &ctx(), &block((1, 8), 1, 0, 1, 0, 0)),
        SampleVerdict::Accept
    );
    // Next sample of the same series: accepted (paired positive).
    assert_eq!(
        classify(&v, &seen, &ctx(), &block((1, 7), 6, 1, 2, 0, 0)),
        SampleVerdict::Accept
    );
    // Mirrors never contribute, at frame or block level.
    let mirror_ctx = FrameContext {
        mirror: true,
        ..ctx()
    };
    assert_eq!(classify(&v, &seen, &mirror_ctx, &b5), SampleVerdict::Mirror);
    assert_eq!(
        classify(
            &v,
            &seen,
            &ctx(),
            &block((1, 7), 7, 0, 1, 0, block_flags::MIRROR_DUPLICATE)
        ),
        SampleVerdict::Mirror
    );
    // Old generation, unknown shard, producer outside the shard.
    let old_gen = FrameContext {
        assignment_generation: 8,
        ..ctx()
    };
    assert_eq!(
        classify(&v, &seen, &old_gen, &b5),
        SampleVerdict::StaleAssignment
    );
    let other_shard = FrameContext {
        shard_id: [0x5B; 16],
        ..ctx()
    };
    assert_eq!(
        classify(&v, &seen, &other_shard, &b5),
        SampleVerdict::StaleAssignment
    );
    let mut stranger = block((1, 7), 7, 0, 1, 0, 0);
    stranger.producer_id = [0xEE; 16];
    assert_eq!(
        classify(&v, &seen, &ctx(), &stranger),
        SampleVerdict::StaleAssignment
    );
    // Unknown revisions wait for reliable control.
    let new_dict = FrameContext {
        dictionary_revision: 4,
        ..ctx()
    };
    assert_eq!(
        classify(&v, &seen, &new_dict, &block((1, 7), 7, 0, 1, 0, 0)),
        SampleVerdict::UnknownRevision
    );
}

/// Property: over seeded random series with restarts, nonce changes, duplicates, reordering, gaps and planted
/// resets, the consumer pipeline (`classify` then `rate`) never yields a rate above the true peak (no false spike),
/// never a negative value (by type), and never `Unavailable` for a measured interval (no false zero), and every
/// planted reset is reported as `Reset`.
#[test]
fn ct_tel_27_property_no_false_spike_or_false_zero() {
    let mut s: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let v = view();
    for _ in 0..200 {
        let mut seen = SeenTable::default();
        let mut last: Option<CounterPoint> = None;
        let mut epoch = (1u32, 100u32);
        let mut cum: u64 = 0;
        let mut seq: u64 = 0;
        let mut sent: Vec<(ProducerBlock, bool)> = Vec::new();
        for _ in 0..300 {
            let r = next() % 100;
            if r < 2 {
                epoch = (epoch.0 + 1, (next() & 0xFFFF_FFFF) as u32); // restart
                cum = 0;
                seq = 0;
            } else if r < 3 {
                epoch.1 = (next() & 0xFFFF_FFFF) as u32; // lost persisted state
                cum = 0;
                seq = 0;
            }
            let missed = if next() % 20 == 0 {
                (next() % 5) as u8
            } else {
                0
            };
            let bytes = next() % 50_000;
            seq += 1 + u64::from(missed);
            let start = cum;
            cum += bytes;
            let planted_reset = next() % 97 == 0;
            let flags = if planted_reset {
                block_flags::RESET_SEEN
            } else {
                0
            };
            sent.push((block(epoch, seq, start, cum, missed, flags), planted_reset));
        }
        // Network effects: duplicates and local reordering.
        let mut delivered: Vec<(ProducerBlock, bool)> = Vec::new();
        for (i, item) in sent.iter().enumerate() {
            delivered.push(item.clone());
            if next() % 10 == 0 {
                delivered.push(item.clone());
            }
            if i > 0 && next() % 15 == 0 {
                let n = delivered.len();
                delivered.swap(n - 1, n - 2);
            }
        }
        for (b, planted) in delivered {
            if classify(&v, &seen, &ctx(), &b) != SampleVerdict::Accept {
                continue;
            }
            seen.record(&b);
            let cur = point(&b);
            let out = rate(last.as_ref(), &cur);
            let peak = 50_000u64 * 1_000_000_000 / 33_333_000;
            match out {
                RateOutcome::Rate { bytes_per_s, .. }
                | RateOutcome::GapAverage { bytes_per_s, .. } => {
                    assert!(bytes_per_s <= peak, "false spike {bytes_per_s} > {peak}");
                    assert!(!planted, "a planted reset was not reported");
                }
                RateOutcome::Reset => {}
                RateOutcome::Unavailable => panic!("false Unavailable for a measured interval"),
                other => panic!("unexpected outcome {other:?}"),
            }
            if planted {
                assert_eq!(out, RateOutcome::Reset);
            }
            let same_epoch = last.is_some_and(|l| l.epoch == ProducerEpoch::of(&b));
            if !same_epoch && last.is_some() {
                assert_eq!(
                    out,
                    RateOutcome::Reset,
                    "epoch change must start a new series"
                );
            }
            last = Some(cur);
        }
    }
}
