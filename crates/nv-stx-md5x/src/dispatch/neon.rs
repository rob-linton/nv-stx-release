//! The MD5 block function on AArch64 Advanced SIMD (NEON), written with `core::arch` intrinsics (S6.27 b2).
//!
//! One `uint32x4_t` chain holds four lanes; [`compress`] runs four chains interleaved (sixteen lanes), so that four
//! independent step-to-step dependency chains fill the core's vector pipes (MD5 is latency-bound: on Graviton4 four
//! chains hash 1.74x what two do), then two chains and one chain for narrower batches and remainders.
//! Each lane's block is read with four 16-byte loads and transposed (`trn1`/`trn2`) so that vector `m[w]` holds word
//! `w` of the four lanes; a rotate is `shl` then `sri`. The same function of the same bytes as [`crate::compress`] (the
//! tests compare both with md-5).
//!
//! Every function here is `#[target_feature(enable = "neon")]`, inside which the arithmetic intrinsics are safe
//! functions; the only `unsafe` blocks are the three load and store helpers (the intrinsics that take a pointer). The
//! module is compiled only under `target_feature = "neon"`, so the caller's one `unsafe` call into [`compress`] runs
//! on a CPU that has NEON.

use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vbslq_u32, vdupq_n_u32, veorq_u32, vld1q_u8, vld1q_u32, vornq_u32,
    vreinterpretq_u32_u8, vreinterpretq_u32_u64, vreinterpretq_u64_u32, vshlq_n_u32, vsriq_n_u32,
    vst1q_u32, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
};

use crate::block::K;

/// Four little-endian `u32` words from 16 bytes.
#[inline]
#[target_feature(enable = "neon")]
fn load_words(bytes: &[u8; 16]) -> uint32x4_t {
    // SAFETY: ownership: `bytes` is a shared borrow, only read. bounds: `vld1q_u8` reads exactly 16 bytes from the
    // pointer, and `&[u8; 16]` is 16 readable bytes by its type (LD1 needs no alignment beyond a byte's). aliasing:
    // a read through a shared borrow; nothing writes it meanwhile. lifetime: the borrow outlives the call, and the
    // result is a value that keeps no pointer.
    let v = unsafe { vld1q_u8(bytes.as_ptr()) };
    vreinterpretq_u32_u8(v)
}

/// Four chaining-value words.
#[inline]
#[target_feature(enable = "neon")]
fn load_state(words: &[u32; 4]) -> uint32x4_t {
    // SAFETY: ownership: `words` is a shared borrow, only read. bounds: `vld1q_u32` reads four `u32`s, and `&[u32; 4]`
    // is four aligned, readable `u32`s by its type. aliasing: a read through a shared borrow. lifetime: the borrow
    // outlives the call; the result keeps no pointer.
    unsafe { vld1q_u32(words.as_ptr()) }
}

/// Writes four chaining-value words.
#[inline]
#[target_feature(enable = "neon")]
fn store_state(v: uint32x4_t, words: &mut [u32; 4]) {
    // SAFETY: ownership: `words` is the caller's exclusive borrow. bounds: `vst1q_u32` writes four `u32`s, and
    // `&mut [u32; 4]` is four aligned, writable `u32`s by its type. aliasing: the borrow is exclusive, so nothing else
    // reads or writes those words during the store. lifetime: the borrow outlives the call; no pointer is kept.
    unsafe { vst1q_u32(words.as_mut_ptr(), v) }
}

#[inline]
#[target_feature(enable = "neon")]
fn f(b: uint32x4_t, c: uint32x4_t, d: uint32x4_t) -> uint32x4_t {
    // (b & c) | (!b & d): select c where b is set
    vbslq_u32(b, c, d)
}

#[inline]
#[target_feature(enable = "neon")]
fn g(b: uint32x4_t, c: uint32x4_t, d: uint32x4_t) -> uint32x4_t {
    // (b & d) | (c & !d): select b where d is set
    vbslq_u32(d, b, c)
}

#[inline]
#[target_feature(enable = "neon")]
fn h(b: uint32x4_t, c: uint32x4_t, d: uint32x4_t) -> uint32x4_t {
    veorq_u32(veorq_u32(b, c), d)
}

#[inline]
#[target_feature(enable = "neon")]
fn i(b: uint32x4_t, c: uint32x4_t, d: uint32x4_t) -> uint32x4_t {
    // c ^ (b | !d)
    veorq_u32(c, vornq_u32(b, d))
}

/// `x` rotated left by `s`: `x << s`, then `x >> (32 - s)` inserted below it.
macro_rules! rotl {
    ($x:expr, $s:expr) => {
        vsriq_n_u32::<{ 32 - $s }>(vshlq_n_u32::<{ $s }>($x), $x)
    };
}

/// One MD5 step on every chain: `a = b + rotl(a + fun(b, c, d) + k + m, s)`.
macro_rules! step {
    ($fun:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:expr, $k:expr, $s:expr) => {
        let k = vdupq_n_u32($k);
        for ch in 0..C {
            let t = vaddq_u32(
                vaddq_u32($a[ch], vaddq_u32(k, $m[ch])),
                $fun($b[ch], $c[ch], $d[ch]),
            );
            $a[ch] = vaddq_u32($b[ch], rotl!(t, $s));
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

/// The 64 steps on `C` chains: `st[w][ch]` absorbs the message words `m[w][ch]`.
#[inline]
#[target_feature(enable = "neon")]
fn rounds<const C: usize>(st: &mut [[uint32x4_t; C]; 4], m: &[[uint32x4_t; C]; 16]) {
    let [mut a, mut b, mut c, mut d] = *st;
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
    for ch in 0..C {
        st[0][ch] = vaddq_u32(st[0][ch], a[ch]);
        st[1][ch] = vaddq_u32(st[1][ch], b[ch]);
        st[2][ch] = vaddq_u32(st[2][ch], c[ch]);
        st[3][ch] = vaddq_u32(st[3][ch], d[ch]);
    }
}

/// The 16 message words of four lanes' blocks, transposed: `out[w]` is word `w` of lanes 0..4.
#[inline]
#[target_feature(enable = "neon")]
fn message(blocks: [&[u8; 64]; 4], out: &mut [uint32x4_t; 16]) {
    let rows = blocks.map(|b| b.as_chunks::<16>().0);
    for j in 0..4 {
        // r_l = words 4j..4j+4 of lane l
        let r0 = load_words(&rows[0][j]);
        let r1 = load_words(&rows[1][j]);
        let r2 = load_words(&rows[2][j]);
        let r3 = load_words(&rows[3][j]);
        let t0 = vreinterpretq_u64_u32(vtrn1q_u32(r0, r1)); // r0[0] r1[0] r0[2] r1[2]
        let t1 = vreinterpretq_u64_u32(vtrn2q_u32(r0, r1)); // r0[1] r1[1] r0[3] r1[3]
        let t2 = vreinterpretq_u64_u32(vtrn1q_u32(r2, r3)); // r2[0] r3[0] r2[2] r3[2]
        let t3 = vreinterpretq_u64_u32(vtrn2q_u32(r2, r3)); // r2[1] r3[1] r2[3] r3[3]
        out[4 * j] = vreinterpretq_u32_u64(vtrn1q_u64(t0, t2));
        out[4 * j + 1] = vreinterpretq_u32_u64(vtrn1q_u64(t1, t3));
        out[4 * j + 2] = vreinterpretq_u32_u64(vtrn2q_u64(t0, t2));
        out[4 * j + 3] = vreinterpretq_u32_u64(vtrn2q_u64(t1, t3));
    }
}

/// Lanes `base .. base + 4 * C` of an `N`-lane batch on `C` interleaved chains.
#[inline]
#[target_feature(enable = "neon")]
fn group<const N: usize, const C: usize>(
    state: &mut [[u32; N]; 4],
    blocks: &[&[u8; 64]; N],
    base: usize,
) {
    let q = base / 4;
    let zero = vdupq_n_u32(0);
    let mut st = [[zero; C]; 4];
    for (w, row) in st.iter_mut().enumerate() {
        let words = state[w].as_chunks::<4>().0;
        for (ch, v) in row.iter_mut().enumerate() {
            *v = load_state(&words[q + ch]);
        }
    }
    let mut m = [[zero; C]; 16];
    let mut one = [zero; 16];
    #[allow(clippy::needless_range_loop)] // `ch` picks both the lanes and the column of `m`
    for ch in 0..C {
        let lane = base + 4 * ch;
        message(
            [
                blocks[lane],
                blocks[lane + 1],
                blocks[lane + 2],
                blocks[lane + 3],
            ],
            &mut one,
        );
        for (w, v) in one.iter().enumerate() {
            m[w][ch] = *v;
        }
    }
    rounds::<C>(&mut st, &m);
    for (w, row) in st.iter().enumerate() {
        let words = state[w].as_chunks_mut::<4>().0;
        for (ch, v) in row.iter().enumerate() {
            store_state(*v, &mut words[q + ch]);
        }
    }
}

/// The MD5 block function on `N` lanes, `N` a multiple of 4: sixteen lanes at a time on four interleaved chains, then
/// eight on two, then a four-lane remainder on one.
#[inline]
#[target_feature(enable = "neon")]
pub(super) fn compress<const N: usize>(state: &mut [[u32; N]; 4], blocks: [&[u8; 64]; N]) {
    debug_assert!(N.is_multiple_of(4));
    let mut base = 0;
    while base + 16 <= N {
        group::<N, 4>(state, &blocks, base);
        base += 16;
    }
    while base + 8 <= N {
        group::<N, 2>(state, &blocks, base);
        base += 8;
    }
    if base + 4 <= N {
        group::<N, 1>(state, &blocks, base);
    }
}
