//! The MD5 block function on `N` lanes, portable Rust (moved unchanged from nv-stx-lb's `pipeline::md5x`, S6.27).
//!
//! Every step is a loop over the lanes' `u32` words, which the compiler turns into vector instructions of whatever
//! instruction set the calling function is compiled for: the target's baseline here, and AVX2 or AVX-512 when
//! [`crate::Level`] runs it inside a `#[target_feature]` function. No `unsafe` in this module.

/// RFC 1321 per-step additive constants `floor(abs(sin(i + 1)) * 2^32)`, eight to a line as the RFC prints them.
#[rustfmt::skip]
pub(crate) const K: [u32; 64] = [
    0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
    0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
    0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
    0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed, 0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
    0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
    0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
    0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
    0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
];

/// RFC 1321 initial chaining value.
pub const INIT: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

#[inline(always)]
fn f(b: u32, c: u32, d: u32) -> u32 {
    d ^ (b & (c ^ d))
}
#[inline(always)]
fn g(b: u32, c: u32, d: u32) -> u32 {
    c ^ (d & (b ^ c))
}
#[inline(always)]
fn h(b: u32, c: u32, d: u32) -> u32 {
    b ^ c ^ d
}
#[inline(always)]
fn i(b: u32, c: u32, d: u32) -> u32 {
    c ^ (b | !d)
}

/// One MD5 step on every lane: `a = b + rotl(a + fun(b, c, d) + k + m, s)`.
macro_rules! step {
    ($fun:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:expr, $k:expr, $s:expr) => {
        for l in 0..N {
            // `a + k + m` does not wait for the previous step (a is four steps old), so only `fun` and one add sit
            // on the step-to-step dependency chain before the rotate
            let t = $a[l]
                .wrapping_add($k.wrapping_add($m[l]))
                .wrapping_add($fun($b[l], $c[l], $d[l]));
            $a[l] = $b[l].wrapping_add(t.rotate_left($s));
        }
    };
}

/// Four steps with the (a, b, c, d) roles rotated, as RFC 1321 writes each line of a round.
macro_rules! four {
    ($fun:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:ident, $i:expr,
     [$g0:expr, $g1:expr, $g2:expr, $g3:expr], [$s0:expr, $s1:expr, $s2:expr, $s3:expr]) => {
        step!($fun, $a, $b, $c, $d, $m[$g0], K[$i], $s0);
        step!($fun, $d, $a, $b, $c, $m[$g1], K[$i + 1], $s1);
        step!($fun, $c, $d, $a, $b, $m[$g2], K[$i + 2], $s2);
        step!($fun, $b, $c, $d, $a, $m[$g3], K[$i + 3], $s3);
    };
}

/// The MD5 block function on `N` lanes: lane `l`'s chaining value (`state[0..4][l]`) absorbs `blocks[l]`.
#[inline(always)]
pub fn compress<const N: usize>(state: &mut [[u32; N]; 4], blocks: [&[u8; 64]; N]) {
    let mut m = [[0u32; N]; 16];
    for (w, word) in m.iter_mut().enumerate() {
        for (l, block) in blocks.iter().enumerate() {
            word[l] = u32::from_le_bytes([
                block[4 * w],
                block[4 * w + 1],
                block[4 * w + 2],
                block[4 * w + 3],
            ]);
        }
    }
    let [mut a, mut b, mut c, mut d] = *state;
    four!(f, a, b, c, d, m, 0, [0, 1, 2, 3], [7, 12, 17, 22]);
    four!(f, a, b, c, d, m, 4, [4, 5, 6, 7], [7, 12, 17, 22]);
    four!(f, a, b, c, d, m, 8, [8, 9, 10, 11], [7, 12, 17, 22]);
    four!(f, a, b, c, d, m, 12, [12, 13, 14, 15], [7, 12, 17, 22]);
    four!(g, a, b, c, d, m, 16, [1, 6, 11, 0], [5, 9, 14, 20]);
    four!(g, a, b, c, d, m, 20, [5, 10, 15, 4], [5, 9, 14, 20]);
    four!(g, a, b, c, d, m, 24, [9, 14, 3, 8], [5, 9, 14, 20]);
    four!(g, a, b, c, d, m, 28, [13, 2, 7, 12], [5, 9, 14, 20]);
    four!(h, a, b, c, d, m, 32, [5, 8, 11, 14], [4, 11, 16, 23]);
    four!(h, a, b, c, d, m, 36, [1, 4, 7, 10], [4, 11, 16, 23]);
    four!(h, a, b, c, d, m, 40, [13, 0, 3, 6], [4, 11, 16, 23]);
    four!(h, a, b, c, d, m, 44, [9, 12, 15, 2], [4, 11, 16, 23]);
    four!(i, a, b, c, d, m, 48, [0, 7, 14, 5], [6, 10, 15, 21]);
    four!(i, a, b, c, d, m, 52, [12, 3, 10, 1], [6, 10, 15, 21]);
    four!(i, a, b, c, d, m, 56, [8, 15, 6, 13], [6, 10, 15, 21]);
    four!(i, a, b, c, d, m, 60, [4, 11, 2, 9], [6, 10, 15, 21]);
    for l in 0..N {
        state[0][l] = state[0][l].wrapping_add(a[l]);
        state[1][l] = state[1][l].wrapping_add(b[l]);
        state[2][l] = state[2][l].wrapping_add(c[l]);
        state[3][l] = state[3][l].wrapping_add(d[l]);
    }
}
