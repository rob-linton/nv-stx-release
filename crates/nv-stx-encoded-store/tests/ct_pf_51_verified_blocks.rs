//! CT-PF-51, the type half (SEAM-04 0.12 §3.21a, §3.22; INV-PF-50): `VerifiedBlocks` holds at most
//! `MAX_VERIFIED_BLOCKS` CRCs and reads back exactly the slice it was built from; `StoredRange::covering_window` is the
//! §3.17 step 4 window. Each refusal is paired with an acceptance. The window oracle here is the test's own arithmetic
//! over the §3.17 formula, never the function under test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use nv_stx_encoded_store::store::{
    MAX_READ_WINDOW, MAX_VERIFIED_BLOCKS, StoredRange, VerifiedBlocks,
};
use nv_stx_errors::pf;

#[test]
fn ct_pf_51_the_bounds_are_the_seams() {
    assert_eq!(MAX_READ_WINDOW, 1 << 20, "§3.22: 1 MiB");
    // the smallest check_block_size is 4 KiB (§3.22), so a full window holds 256 blocks
    assert_eq!(MAX_VERIFIED_BLOCKS, 256);
    assert_eq!(MAX_READ_WINDOW / 4096, MAX_VERIFIED_BLOCKS as u64);
}

#[test]
fn ct_pf_51_verified_blocks_holds_at_most_the_bound_and_reads_back_its_slice() {
    let table: Vec<u32> = (0..300u32).map(|i| i.wrapping_mul(0x9E37_79B9)).collect();
    // PRESERVE: up to the bound, the CRCs read back exactly, with the block size and first block
    for n in [0usize, 1, 2, 255, 256] {
        let b = VerifiedBlocks::from_table(4096, 7, &table[7..7 + n]).unwrap();
        assert_eq!(b.check_block_size(), 4096);
        assert_eq!(b.first_block(), 7);
        assert_eq!(b.count() as usize, n);
        assert_eq!(b.crcs(), &table[7..7 + n], "exactly count entries, n = {n}");
        // a Copy value: the copy carries the same table
        let c = b;
        assert_eq!(c.crcs(), b.crcs());
    }
    // DENY: one more than the bound is refused, never truncated
    for n in [257usize, 300] {
        let e = VerifiedBlocks::from_table(4096, 0, &table[..n]).unwrap_err();
        assert_eq!(e.code(), pf::PF_LENGTH_OVERFLOW, "n = {n}");
    }
}

/// The §3.17 step 4 window, computed here independently of the product.
fn oracle(start: u64, len: u64, cbs: u64, stored: u64) -> StoredRange {
    let first = start / cbs * cbs;
    let end = ((start + len).div_ceil(cbs) * cbs).min(stored);
    StoredRange {
        start: first,
        len: end - first,
    }
}

#[test]
fn ct_pf_51_the_covering_window_is_the_block_aligned_cover() {
    let stored = 70_000u64;
    for (s, n) in [
        (0u64, 1u64),
        (100, 5000),
        (4095, 2),
        (4096, 4096),
        (8192, 4096),
        (69_990, 10),
        (0, 70_000),
        (1, 69_999),
    ] {
        let w = StoredRange { start: s, len: n }
            .covering_window(4096, stored)
            .unwrap();
        assert_eq!(w, oracle(s, n, 4096, stored), "[{s}, +{n})");
        assert!(
            w.start <= s && s + n <= w.start + w.len,
            "covers [{s}, +{n})"
        );
    }
    // DENY: a range past the payload, and a zero block size, are refused
    for (r, cbs) in [
        (
            StoredRange {
                start: 69_999,
                len: 2,
            },
            4096u32,
        ),
        (
            StoredRange {
                start: u64::MAX,
                len: 1,
            },
            4096,
        ),
        (StoredRange { start: 0, len: 10 }, 0),
    ] {
        let e = r.covering_window(cbs, stored).unwrap_err();
        assert_eq!(e.code(), pf::PF_LENGTH_OVERFLOW, "{r:?} at {cbs}");
    }
}
