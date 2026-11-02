//! SEAM-04 OD-PF-02 (D36 WP-D0-15): the crc-fast CRC32C behind `crc32c`/`crc32c_append` equals the byte-table
//! reference (`crc32c_table`, the implementation the golden fixtures were verified with) on every input shape the
//! SIMD paths branch on: every length 0..=4100, unaligned starts, 64 KiB, 1 MiB + 3, 64 MiB + 3, continuation at
//! every split point of a short buffer, and continuation split at 4095/4096/4097 and 65535/65536/65537 of a 128 KiB + 3
//! and a 64 MiB + 3 buffer (lane nv-stx's review of #384). Run on x86_64 and natively on aarch64, so both
//! architectures' vector paths are compared with one oracle.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use nv_stx_format::crc32c::{crc32c, crc32c_append, crc32c_table};

/// Deterministic pseudo-random bytes (xorshift64*), so a failure reproduces exactly.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed | 1;
    (0..len)
        .map(|_| {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
        })
        .collect()
}

#[test]
fn rfc3720_known_answers_both_implementations() {
    // RFC 3720 §B.4 vectors and the CRC catalogue check value
    let cases: [(&[u8], u32); 4] = [
        (b"123456789", 0xE306_9283),
        (&[0u8; 32], 0x8A91_36AA),
        (&[0xFFu8; 32], 0x62A8_AB43),
        (&(0..32u8).collect::<Vec<u8>>(), 0x46DD_794E),
    ];
    for (data, want) in cases {
        assert_eq!(crc32c(data), want, "crc-fast on {} bytes", data.len());
        assert_eq!(crc32c_table(0, data), want, "table on {} bytes", data.len());
    }
    // negative twin: one byte changed
    assert_ne!(crc32c(b"123456780"), 0xE306_9283);
}

#[test]
fn every_length_to_4100_and_unaligned_starts() {
    let buf = bytes(0x5EED, 4100 + 16);
    for off in 0..16usize {
        // every length for the first 600 at every offset (the short and tail paths), every length to 4100 at three
        let max = if off < 3 { 4100 } else { 600 };
        for len in 0..=max {
            let s = &buf[off..off + len];
            assert_eq!(crc32c(s), crc32c_table(0, s), "len {len} offset {off}");
        }
    }
}

#[test]
fn large_buffers() {
    for (seed, len) in [
        (1u64, 64 * 1024),
        (2, (1 << 20) + 3),
        (3, 65_537),
        (4, (64 << 20) + 3),
    ] {
        let b = bytes(seed, len);
        assert_eq!(crc32c(&b), crc32c_table(0, &b), "len {len}");
        // a one-bit change anywhere changes the CRC (both sides)
        let mut c = b.clone();
        c[len / 2] ^= 0x10;
        assert_ne!(crc32c(&c), crc32c(&b));
        assert_eq!(crc32c(&c), crc32c_table(0, &c));
    }
}

#[test]
fn continuation_at_every_split() {
    let b = bytes(9, 300);
    let whole = crc32c_table(0, &b);
    for k in 0..=b.len() {
        let (x, y) = b.split_at(k);
        assert_eq!(crc32c_append(crc32c(x), y), whole, "split {k}");
        assert_eq!(
            crc32c_append(crc32c_table(0, x), y),
            whole,
            "mixed split {k}"
        );
    }
    // three-way, with a large middle piece that takes the vector path
    let big = bytes(10, 200_000);
    let want = crc32c_table(0, &big);
    let (a, rest) = big.split_at(7);
    let (m, z) = rest.split_at(150_001);
    assert_eq!(crc32c_append(crc32c_append(crc32c(a), m), z), want);
}

/// Continuation split across the 4 KiB and 64 KiB boundaries (lane nv-stx's review of #384): a 128 KiB + 3 buffer and
/// a 64 MiB + 3 buffer, each split at 4095/4096/4097 and 65535/65536/65537 (the large one also at 32 MiB ± 1). Every
/// split is checked against the byte-table whole, both fully on crc-fast and with a table-computed first piece, and a
/// three-way split 4096 / 65536 / rest is checked too.
#[test]
fn continuation_across_4k_and_64k_boundaries() {
    const SPLITS: [usize; 6] = [4095, 4096, 4097, 65_535, 65_536, 65_537];
    for (seed, len, extra) in [
        (11u64, (128 << 10) + 3, &[][..]),
        (
            12,
            (64 << 20) + 3,
            &[(32 << 20) - 1, 32 << 20, (32 << 20) + 1][..],
        ),
    ] {
        let b = bytes(seed, len);
        let want = crc32c_table(0, &b);
        assert_eq!(crc32c(&b), want, "whole len {len}");
        for &k in SPLITS.iter().chain(extra) {
            let (x, y) = b.split_at(k);
            assert_eq!(crc32c_append(crc32c(x), y), want, "len {len} split {k}");
            assert_eq!(
                crc32c_append(crc32c_table(0, x), y),
                want,
                "len {len} mixed split {k}"
            );
        }
        let (a, rest) = b.split_at(4096);
        let (m, z) = rest.split_at(65_536);
        assert_eq!(
            crc32c_append(crc32c_append(crc32c(a), m), z),
            want,
            "len {len} three-way 4096/65536"
        );
    }
}
