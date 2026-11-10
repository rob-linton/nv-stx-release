//! Shared builders for the baseline core's unit tests: NVTC checkpoints (and the NVTB and NVTF frames that must never
//! feed a baseline) with one counter per producer block, encoded by `nv_stx_telemetry::live::frames`.
#![allow(dead_code, clippy::expect_used, clippy::unwrap_used, clippy::panic)] // test support; SEAM-01 §3.11

use std::time::{Duration, Instant};

use nv_stx_cp_020_rack_telemetry::baseline::{
    Baseline, BaselineConfig, ResetReason, Resume, Scope, View,
};
use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NVTC_FLAG_LAST_SUBSET, NvtbFrame, NvtcFrame, NvtfFrame,
    ProducerBlock, Section, Unit,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};

pub(crate) const KEY: [u8; 32] = [0x42; 32];
pub(crate) const EPOCH: u64 = 0x0102_0304_0506_0708;
pub(crate) const C1: [u8; 16] = [0xc1; 16];
pub(crate) const C2: [u8; 16] = [0xc2; 16];
pub(crate) const SECOND: Duration = Duration::from_secs(1);
pub(crate) const MS: Duration = Duration::from_millis(1);

pub(crate) fn scope_a() -> Scope {
    Scope {
        tenant: [0x01; 16],
        namespace: [0x0a; 16],
    }
}

pub(crate) fn scope_b() -> Scope {
    Scope {
        tenant: [0x02; 16],
        namespace: [0x0b; 16],
    }
}

pub(crate) fn baseline() -> Baseline {
    Baseline::new(&KEY, EPOCH, BaselineConfig::default())
}

/// The producer of `collector`'s block in `scope`: distinct per collector and scope, so a view's edges say whose
/// sections they came from.
pub(crate) fn producer(collector: [u8; 16], scope: &Scope) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[0] = collector[0];
    p[1] = scope.tenant[0];
    p[2] = scope.namespace[0];
    p[15] = 0x01;
    p
}

/// One counter block of interval `k` in producer epoch `boot_seq`: the cumulative value goes from
/// `k * 1000 * boot_seq` to `(k + 1) * 1000 * boot_seq` over one second (k taken modulo 10^9).
pub(crate) fn block(collector: [u8; 16], scope: &Scope, k: u64, boot_seq: u32) -> ProducerBlock {
    let scale = 1_000 * u64::from(boot_seq);
    ProducerBlock {
        producer_id: producer(collector, scope),
        boot_seq,
        boot_nonce: 0x5eed,
        sample_seq: k,
        interval_start_wall_ns: 0,
        interval_end_wall_ns: 1_000_000_000,
        interval_len_us: 1_000_000,
        clock_uncert_us: 0,
        coverage: Coverage::Complete,
        clock_state: ClockState::Unqualified,
        flags: 0,
        missed_ticks: 0,
        entries: vec![Entry {
            key: CounterKey {
                src_ix: 0,
                dst_ix: 1,
                class: TrafficClass::EncodedChunkFetch,
                purpose: TransferPurpose::Foreground,
                transport: 0,
                basis: ByteBasis::Payload,
                level: KeyLevel::NodeEdge,
            },
            kind: EntryKind::CounterPair,
            unit: Unit::Bytes,
            aux: 0,
            // the counter follows k modulo 10^9, so intervals near u64::MAX still build without overflow
            v1: (k % 1_000_000_000 + 1) * scale,
            v2: (k % 1_000_000_000) * scale,
        }],
    }
}

fn sections(collector: [u8; 16], k: u64, scopes: &[Scope], boot_seq: u32) -> Vec<Section> {
    scopes
        .iter()
        .map(|s| Section {
            tenant_id: s.tenant,
            namespace_id: s.namespace,
            blocks: vec![block(collector, s, k, boot_seq)],
        })
        .collect()
}

/// The NVTC frame of `collector` for interval `k`, with one section per scope.
pub(crate) fn nvtc_frame(
    collector: [u8; 16],
    k: u64,
    scopes: &[Scope],
    boot_seq: u32,
) -> NvtcFrame {
    NvtcFrame {
        flags: NVTC_FLAG_LAST_SUBSET,
        collector_id: collector,
        boot_seq: 1,
        boot_nonce: 0x0c01,
        checkpoint_seq: k,
        topology_revision: 1,
        interval_start_wall_ns: 0,
        interval_end_wall_ns: 1_000_000_000,
        interval_len_us: 1_000_000,
        clock_uncert_us: 0,
        tick_wall_ns: 1_000_000_000,
        subset_index: 0,
        subset_count: 1,
        sections: sections(collector, k, scopes, boot_seq),
    }
}

/// [`nvtc_frame`], encoded.
pub(crate) fn checkpoint(collector: [u8; 16], k: u64, scopes: &[Scope]) -> Vec<u8> {
    nvtc_frame(collector, k, scopes, 1).encode().unwrap()
}

/// `collector`'s checkpoint for `k` with one block of `n` distinct counters in `scope`: a view of `n` edges.
pub(crate) fn wide(collector: [u8; 16], k: u64, scope: &Scope, n: u16) -> Vec<u8> {
    let mut f = nvtc_frame(collector, k, &[*scope], 1);
    let template = block(collector, scope, k, 1);
    let e = template.entries[0];
    let entries = (0..n)
        .map(|i| Entry {
            key: CounterKey {
                src_ix: i,
                dst_ix: i.wrapping_add(1),
                ..e.key
            },
            ..e
        })
        .collect();
    f.sections = vec![Section {
        tenant_id: scope.tenant,
        namespace_id: scope.namespace,
        blocks: vec![ProducerBlock {
            entries,
            ..template
        }],
    }];
    f.encode().unwrap()
}

/// An NVTB batch carrying the same sections a checkpoint would.
pub(crate) fn nvtb(collector: [u8; 16], k: u64, scopes: &[Scope]) -> Vec<u8> {
    NvtbFrame {
        flags: 0,
        collector_id: collector,
        boot_seq: 1,
        boot_nonce: 0x0c01,
        batch_seq: k,
        shard_id: [0x5d; 16],
        assignment_generation: 1,
        topology_revision: 1,
        tick_wall_ns: 1_000_000_000,
        subset_index: 0,
        subset_count: 1,
        sections: sections(collector, k, scopes, 1),
    }
    .encode()
    .unwrap()
}

/// An NVTF datagram carrying the same blocks.
pub(crate) fn nvtf(collector: [u8; 16], k: u64, scope: &Scope) -> Vec<u8> {
    NvtfFrame {
        flags: 0,
        view_id: 1,
        publisher_id: [0x9b; 16],
        publisher_boot_seq: 1,
        publisher_boot_nonce: 7,
        frame_seq: k,
        shard_id: [0x5d; 16],
        assignment_generation: 1,
        topology_revision: 1,
        dictionary_revision: 1,
        reporting_rack_ix: 0,
        subset_index: 0,
        subset_count: 1,
        publish_wall_ns: 1_000_000_000,
        publish_clock_uncert_us: 0,
        pub_rate_chz: 3_000,
        blocks: vec![block(collector, scope, k, 1)],
    }
    .encode()
    .unwrap()
}

/// Feeds `collector`'s checkpoints for `ks` to `b` for `scopes`, each arriving 10 ms after its interval's end
/// (interval `k` ends at `t0 + (k - k0) s`; the first arrival anchors the schedule, so every deadline is
/// `end + 410 ms`), then closes everything due by 500 ms after the last one ends.
pub(crate) fn run(
    b: &mut Baseline,
    t0: Instant,
    k0: u64,
    ks: std::ops::RangeInclusive<u64>,
    scopes: &[Scope],
) {
    let mut last = k0;
    for k in ks {
        let end = t0 + SECOND * u32::try_from(k - k0).unwrap();
        b.close_due(end);
        b.ingest(&checkpoint(C1, k, scopes), end + MS * 10).unwrap();
        last = k;
    }
    b.close_due(t0 + SECOND * u32::try_from(last - k0).unwrap() + MS * 500);
}

/// The resumed entries, or a panic naming the reset.
pub(crate) fn resumed(r: Resume) -> (Option<(u64, u64)>, Vec<View>, String) {
    let (retained, entries, next_cursor, _more) = page(r);
    (retained, entries, next_cursor)
}

/// One resumed page with its `more` flag, or a panic naming the reset.
pub(crate) fn page(r: Resume) -> (Option<(u64, u64)>, Vec<View>, String, bool) {
    match r {
        Resume::Resumed {
            retained,
            entries,
            next_cursor,
            more,
        } => (
            retained,
            entries.iter().map(|v| (**v).clone()).collect(),
            next_cursor,
            more,
        ),
        Resume::Reset(reason) => panic!("expected a resume, got reset {reason:?}"),
    }
}

/// The reset reason, or a panic naming the resume.
pub(crate) fn reset(r: Resume) -> ResetReason {
    match r {
        Resume::Reset(reason) => reason,
        Resume::Resumed { entries, .. } => {
            panic!("expected a reset, got {} entries", entries.len())
        }
    }
}

pub(crate) fn seqs(views: &[View]) -> Vec<u64> {
    views.iter().map(|v| v.seq).collect()
}
