//! D36 WP-D0-15 S4a, T4: the CP-014 body path is allocation-free in steady state (operator D36: "allocation-free body
//! path"; measured with the SEAM-01 0.18 counting allocator, CT-WS-56).
//!
//! After one warm-up batch and one warm-up read per range shape, 64 batches of 4 × 1 MiB appends (encode, CRC,
//! `pwritev`, `fdatasync`, receipts), 96 covering-window reads (`read_window`, SEAM-04 0.12, D36 X5-c4) and 256
//! verified range reads allocate nothing. The counter is per thread, so the test harness's other threads do not count.
//!
//! Falsification: the same framing through the allocating `encode_record_prefix` counts allocations, so a zero here
//! means zero, not a counter that never runs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod common;

use common::*;
use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_cp_014_xfs_store::lane::{Lane, ReadScratch, RecordWrite, SegmentReader};
use nv_stx_format::record::{block_crcs, encode_record_prefix};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const MIB: usize = 1 << 20;

#[test]
fn t4_steady_state_appends_and_reads_allocate_nothing() {
    let pool = Pool::new(&OWNER);
    let seg = test_id(0x54, 1);
    let mut lane = Lane::create(pool.fd(), segment_header(&OWNER, seg, 1 << 40)).unwrap();
    let payloads: Vec<Vec<u8>> = (0..4).map(|i| pattern(i, MIB)).collect();
    let mut batch: Vec<RecordWrite<'_>> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| RecordWrite {
            header: record_header(&OWNER, test_id(0xA4, i as u64), MIB as u64),
            payload: p,
        })
        .collect();
    let mut receipts = Vec::with_capacity(8);
    let reader_scratch = &mut ReadScratch::default();
    let mut out = vec![0u8; MIB];

    // warm-up: one batch and one read of each shape grow every scratch buffer to its steady size
    lane.append(&mut batch, &RawCodes, &mut receipts).unwrap();
    let reader = SegmentReader::open(pool.fd(), &seg, &OWNER).unwrap();
    let first = receipts[0];
    reader
        .read_range(
            &first.locator,
            &first.record_id,
            0,
            &mut out,
            &RawCodes,
            reader_scratch,
        )
        .unwrap();

    let mut next = 4u64;
    let ((), stats) = count(|| {
        for _ in 0..64 {
            for r in batch.iter_mut() {
                // a fresh record ID per record, as the kernel would mint (no allocation)
                r.header.record_id = test_id(0xA4, next);
                next += 1;
            }
            lane.append(&mut batch, &RawCodes, &mut receipts).unwrap();
        }
        let last = *receipts.last().unwrap();
        // Rule (SEAM-04 §3.17 step 4, 0.12; X5-c4): range reads of the covering window straight into the caller's
        // buffer, with the window's CRCs copied from the decoded prefix: aligned, unaligned, and the last block
        for i in 0..96u64 {
            let (s, n) = match i % 3 {
                0 => (4096u64, 8192u64),
                1 => (1, 5000),
                _ => (MIB as u64 - 10, 10),
            };
            let w = reader
                .read_window(
                    &last.locator,
                    &last.record_id,
                    s,
                    n,
                    &mut out,
                    &RawCodes,
                    reader_scratch,
                )
                .unwrap();
            assert!(w.window.start <= s && s + n <= w.window.start + w.window.len);
        }
        for i in 0..256u64 {
            // full reads and partial, unaligned ranges
            let (s, n) = match i % 4 {
                0 => (0usize, MIB),
                1 => (1, 5000),
                2 => (4095, 70_000),
                _ => (MIB - 10, 10),
            };
            reader
                .read_range(
                    &last.locator,
                    &last.record_id,
                    s as u64,
                    &mut out[..n],
                    &RawCodes,
                    reader_scratch,
                )
                .unwrap();
        }
    });
    assert_eq!(receipts.len(), 4);
    assert_eq!(receipts[3].sync_seq, 65);
    assert_eq!(&out[..10], &payloads[3][MIB - 10..]);
    assert_eq!(
        (stats.allocs, stats.reallocs),
        (0, 0),
        "steady-state lane I/O allocated: {stats:?}"
    );

    // falsification: the allocating codec path counts, so the counter is live in this thread
    let h = &batch[0].header;
    let ((), alloc_path) = count(|| {
        let crcs = block_crcs(&payloads[0], h.check_block_size).unwrap();
        let _ = encode_record_prefix(h, &crcs, &RawCodes).unwrap();
    });
    assert!(
        alloc_path.allocs >= 2,
        "the counter saw the allocating path: {alloc_path:?}"
    );
}
