//! Differential tests: every [`Level`] this CPU runs, and the forced baseline, against md-5 0.11 (the RustCrypto
//! scalar MD5, an implementation independent of this crate) over odd lengths, empty bodies and partially filled
//! batches.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use md5::{Digest as _, Md5};

/// RFC 1321 padding: the message, 0x80, zeros to 56 mod 64, the bit length little-endian.
fn padded(msg: &[u8]) -> Vec<[u8; 64]> {
    let mut v = msg.to_vec();
    v.push(0x80);
    while v.len() % 64 != 56 {
        v.push(0);
    }
    v.extend_from_slice(&((msg.len() as u64).wrapping_mul(8)).to_le_bytes());
    v.as_chunks::<64>().0.to_vec()
}

/// Hashes `msgs` (at most `W`) side by side on `W` lanes at `level`: a lane with no message, or whose message has
/// run out of blocks, absorbs a zero block and is never read again, as the lb's idle lanes are.
fn batch<const W: usize>(level: Level, msgs: &[&[u8]]) -> Vec<[u8; 16]> {
    assert!(msgs.len() <= W);
    let blocks: Vec<Vec<[u8; 64]>> = msgs.iter().map(|m| padded(m)).collect();
    let rounds = blocks.iter().map(Vec::len).max().unwrap_or(0);
    let mut st = [[0u32; W]; 4];
    for (w, word) in st.iter_mut().enumerate() {
        *word = [INIT[w]; W];
    }
    let mut done: Vec<Option<[u32; 4]>> = vec![None; msgs.len()];
    let zero = [0u8; 64];
    for r in 0..rounds {
        let b: [&[u8; 64]; W] =
            std::array::from_fn(|l| blocks.get(l).and_then(|bl| bl.get(r)).unwrap_or(&zero));
        level.compress::<W>(&mut st, b);
        for (l, d) in done.iter_mut().enumerate() {
            if d.is_none() && r + 1 == blocks[l].len() {
                *d = Some([st[0][l], st[1][l], st[2][l], st[3][l]]);
            }
        }
    }
    done.into_iter()
        .map(|h| {
            let h = h.unwrap();
            let mut out = [0u8; 16];
            for (w, word) in h.iter().enumerate() {
                out[4 * w..4 * w + 4].copy_from_slice(&word.to_le_bytes());
            }
            out
        })
        .collect()
}

/// Hashes `msgs` at `level` in batches of the width the level picks for them, as the lb does.
fn hash_at(level: Level, msgs: &[&[u8]]) -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    for group in msgs.chunks(level.lanes()) {
        out.extend(match level.width(group.len()) {
            1 => batch::<1>(level, group),
            2 => batch::<2>(level, group),
            4 => batch::<4>(level, group),
            8 => batch::<8>(level, group),
            16 => batch::<16>(level, group),
            w => panic!("width {w} for {} bodies at {}", group.len(), level.name()),
        });
    }
    out
}

fn reference(msgs: &[&[u8]]) -> Vec<[u8; 16]> {
    msgs.iter().map(|m| Md5::digest(m).into()).collect()
}

/// Deterministic bytes (xorshift32), different for every seed.
fn bytes(seed: u32, len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_u32.wrapping_mul(seed.wrapping_add(1)) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x.to_le_bytes()[0]
        })
        .collect()
}

/// Lengths around every padding edge (0, 55, 56, 63, 64, 119, 120, 128) plus odd and multi-block ones.
const LENGTHS: [usize; 16] = [
    0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 191, 1000, 4099,
];

#[test]
fn every_supported_level_equals_md5_crate_for_every_batch_fill_and_odd_lengths() {
    let levels = Level::supported();
    assert_eq!(
        levels.last(),
        Some(&Level::BASELINE),
        "the baseline is always supported and last"
    );
    for level in levels {
        // every fill from one body to a full batch, then more than one batch
        for n in 1..=(level.lanes() + 3) {
            let owned: Vec<Vec<u8>> = (0..n)
                .map(|i| {
                    bytes(
                        i as u32 * 31 + n as u32,
                        LENGTHS[(i * 7 + n) % LENGTHS.len()],
                    )
                })
                .collect();
            let msgs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
            assert_eq!(
                hash_at(level, &msgs),
                reference(&msgs),
                "level {} n {n}",
                level.name()
            );
        }
    }
}

#[test]
fn empty_bodies_alone_and_beside_long_ones_equal_md5_crate_at_every_level() {
    let long = bytes(7, 4099);
    for level in Level::supported() {
        let empties: Vec<&[u8]> = vec![b""; level.lanes()];
        assert_eq!(
            hash_at(level, &empties),
            reference(&empties),
            "all empty, {}",
            level.name()
        );
        let mixed: Vec<&[u8]> = (0..level.lanes())
            .map(|i| if i % 2 == 0 { &b""[..] } else { &long[..] })
            .collect();
        assert_eq!(
            hash_at(level, &mixed),
            reference(&mixed),
            "empty beside long, {}",
            level.name()
        );
    }
}

#[test]
fn every_width_runs_at_every_level_even_wider_than_the_level_picks() {
    // Level::compress is the same function at every N: a 16-lane batch at the baseline, or a 1-lane one at AVX-512,
    // still gives md-5's answer (the lb never asks for these, but nothing in the type stops it).
    let owned: Vec<Vec<u8>> = (0..16)
        .map(|i| bytes(100 + i, LENGTHS[i as usize]))
        .collect();
    let msgs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let want = reference(&msgs);
    for level in Level::supported() {
        assert_eq!(batch::<16>(level, &msgs), want, "16 at {}", level.name());
        assert_eq!(
            batch::<8>(level, &msgs[..8]),
            want[..8],
            "8 at {}",
            level.name()
        );
        assert_eq!(
            batch::<4>(level, &msgs[..3]),
            want[..3],
            "4 (3 filled) at {}",
            level.name()
        );
        assert_eq!(
            batch::<1>(level, &msgs[..1]),
            want[..1],
            "1 at {}",
            level.name()
        );
    }
}

#[test]
fn forced_baseline_hashes_four_lanes_and_equals_md5_crate() {
    let level = Level::BASELINE;
    assert_eq!((level.lanes(), level.name()), (4, "baseline"));
    let owned: Vec<Vec<u8>> = (0..11)
        .map(|i| bytes(200 + i, LENGTHS[(i as usize * 5) % LENGTHS.len()]))
        .collect();
    let msgs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    assert_eq!(hash_at(level, &msgs), reference(&msgs));
}

#[test]
fn width_is_the_narrowest_batch_that_holds_the_bodies_capped_by_the_level() {
    for level in Level::supported() {
        let lanes = level.lanes();
        assert!(
            lanes == 4 || lanes == 8 || lanes == MAX_LANES,
            "{}",
            level.name()
        );
        for n in 0..=MAX_LANES + 2 {
            let w = level.width(n);
            assert!(w <= lanes, "{} n {n} w {w}", level.name());
            assert!(
                [0, 1, 2, 4, 8, 16].contains(&w),
                "{} n {n} w {w}",
                level.name()
            );
            if n <= lanes {
                assert!(
                    w >= n,
                    "{} n {n} w {w}: a batch must hold every body",
                    level.name()
                );
            }
        }
        assert_eq!((level.width(1), level.width(2), level.width(3)), (1, 2, 4));
    }
}

#[test]
fn detected_is_the_widest_supported_level() {
    assert_eq!(Level::detected(), Level::supported()[0]);
    assert!(Level::detected().lanes() >= Level::BASELINE.lanes());
}

/// S6.27 b2: an aarch64 build offers the NEON level, sixteen lanes, widest first, the portable baseline after it.
#[cfg(target_arch = "aarch64")]
#[test]
fn aarch64_offers_neon_sixteen_lanes_before_the_baseline() {
    let names: Vec<&str> = Level::supported().iter().map(|l| l.name()).collect();
    assert_eq!(names, ["neon", "baseline"]);
    assert_eq!(Level::detected().lanes(), MAX_LANES);
}

/// S6.27 b2 (the XO's addition): the batch widths whose lanes span more than one NEON group (a group starts at lane 8,
/// 16 or 32: 12 = 8 + 4, 20 = 16 + 4, 24 = 16 + 8, 36 = 16 + 16 + 4), filled with 12, 17, 24 and 33 bodies of mixed
/// lengths, at every level, against md-5; and 12, 17 and 33 bodies through the widths the level picks.
#[test]
fn multi_group_batches_equal_md5_crate_at_every_level() {
    let owned: Vec<Vec<u8>> = (0..36u32)
        .map(|i| {
            bytes(
                300 + i,
                LENGTHS[(i as usize * 11 + 3) % LENGTHS.len()] + i as usize,
            )
        })
        .collect();
    let msgs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let want = reference(&msgs);
    for level in Level::supported() {
        let name = level.name();
        assert_eq!(
            batch::<12>(level, &msgs[..12]),
            want[..12],
            "12 in 12 at {name}"
        );
        assert_eq!(
            batch::<20>(level, &msgs[..17]),
            want[..17],
            "17 in 20 at {name}"
        );
        assert_eq!(
            batch::<24>(level, &msgs[..24]),
            want[..24],
            "24 in 24 at {name}"
        );
        assert_eq!(
            batch::<36>(level, &msgs[..33]),
            want[..33],
            "33 in 36 at {name}"
        );
        for n in [12, 17, 33] {
            assert_eq!(
                hash_at(level, &msgs[..n]),
                want[..n],
                "{n} bodies at {name}"
            );
        }
    }
}
