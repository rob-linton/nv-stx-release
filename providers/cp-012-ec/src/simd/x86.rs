//! x86_64 kernels: `gfni512`, `gfni256` (GF2P8AFFINEQB) and `avx2` (VPSHUFB nibble tables). Each public function is
//! safe: it checks the CPU feature and the slice shapes in safe code, then calls its `#[target_feature]` kernel. The
//! kernels' only unsafe operations are the unaligned vector loads and stores, each within the checked `n` bytes.

use core::arch::x86_64::{
    __m256i, __m512i, _mm256_and_si256, _mm256_gf2p8affine_epi64_epi8, _mm256_loadu_si256,
    _mm256_set_epi64x, _mm256_set1_epi8, _mm256_set1_epi64x, _mm256_setzero_si256,
    _mm256_shuffle_epi8, _mm256_srli_epi64, _mm256_storeu_si256, _mm256_xor_si256,
    _mm512_gf2p8affine_epi64_epi8, _mm512_loadu_si512, _mm512_set1_epi64, _mm512_setzero_si512,
    _mm512_storeu_si512, _mm512_xor_si512,
};

use super::{MAX_IN, Tables, checked};

pub(super) fn has_gfni512() -> bool {
    std::arch::is_x86_feature_detected!("avx512f")
        && std::arch::is_x86_feature_detected!("avx512bw")
        && std::arch::is_x86_feature_detected!("gfni")
}

pub(super) fn has_gfni256() -> bool {
    std::arch::is_x86_feature_detected!("avx")
        && std::arch::is_x86_feature_detected!("avx2")
        && std::arch::is_x86_feature_detected!("gfni")
}

pub(super) fn has_avx2() -> bool {
    std::arch::is_x86_feature_detected!("avx2")
}

/// Selects the const output count (1..=4) of a kernel: the accumulators live in registers.
macro_rules! by_outputs {
    ($k:ident, $t:expr, $ins:expr, $outs:expr, $n:expr, $acc:expr) => {
        match $outs.len() {
            1 => $k::<1>($t, $ins, $outs, $n, $acc),
            2 => $k::<2>($t, $ins, $outs, $n, $acc),
            3 => $k::<3>($t, $ins, $outs, $n, $acc),
            4 => $k::<4>($t, $ins, $outs, $n, $acc),
            m => unreachable!("simd kernel with {m} outputs"),
        }
    };
}

/// `outs = (acc ? outs : 0) ^ Σ_j t.gfni[o][j] · ins[j]` on 64-byte vectors.
pub(super) fn gfni512(t: &Tables, ins: &[&[u8]], outs: &mut [&mut [u8]], n: usize, acc: bool) {
    assert!(has_gfni512(), "gfni512 called on a CPU without it");
    fn call<const M: usize>(
        t: &Tables,
        ins: &[&[u8]],
        outs: &mut [&mut [u8]],
        n: usize,
        acc: bool,
    ) {
        // SAFETY:
        //   ownership: the target features this kernel enables (avx512f, avx512bw, gfni) were detected on this CPU
        //     just above (`has_gfni512`); that detection is the only precondition of calling a target_feature fn.
        //   bounds: the kernel checks its slice shapes itself (`checked`) before any memory access.
        //   aliasing: plain safe references are passed; nothing aliases beyond what the borrow checker allows.
        //   lifetime: every reference outlives the call.
        unsafe { gfni512_k::<M>(t, ins, outs, n, acc) }
    }
    by_outputs!(call, t, ins, outs, n, acc);
}

/// `outs = (acc ? outs : 0) ^ Σ_j t.gfni[o][j] · ins[j]` on 32-byte vectors.
pub(super) fn gfni256(t: &Tables, ins: &[&[u8]], outs: &mut [&mut [u8]], n: usize, acc: bool) {
    assert!(has_gfni256(), "gfni256 called on a CPU without it");
    fn call<const M: usize>(
        t: &Tables,
        ins: &[&[u8]],
        outs: &mut [&mut [u8]],
        n: usize,
        acc: bool,
    ) {
        // SAFETY:
        //   ownership: the target features this kernel enables (avx, avx2, gfni) were detected on this CPU just
        //     above (`has_gfni256`); that detection is the only precondition of calling a target_feature fn.
        //   bounds: the kernel checks its slice shapes itself (`checked`) before any memory access.
        //   aliasing: plain safe references are passed; nothing aliases beyond what the borrow checker allows.
        //   lifetime: every reference outlives the call.
        unsafe { gfni256_k::<M>(t, ins, outs, n, acc) }
    }
    by_outputs!(call, t, ins, outs, n, acc);
}

/// `outs = (acc ? outs : 0) ^ Σ_j t.lo/hi[o][j] · ins[j]` on 32-byte vectors.
pub(super) fn avx2(t: &Tables, ins: &[&[u8]], outs: &mut [&mut [u8]], n: usize, acc: bool) {
    assert!(has_avx2(), "avx2 called on a CPU without it");
    fn call<const M: usize>(
        t: &Tables,
        ins: &[&[u8]],
        outs: &mut [&mut [u8]],
        n: usize,
        acc: bool,
    ) {
        // SAFETY:
        //   ownership: the target feature this kernel enables (avx2) was detected on this CPU just above
        //     (`has_avx2`); that detection is the only precondition of calling a target_feature fn.
        //   bounds: the kernel checks its slice shapes itself (`checked`) before any memory access.
        //   aliasing: plain safe references are passed; nothing aliases beyond what the borrow checker allows.
        //   lifetime: every reference outlives the call.
        unsafe { avx2_k::<M>(t, ins, outs, n, acc) }
    }
    by_outputs!(call, t, ins, outs, n, acc);
}

#[target_feature(enable = "avx512f,avx512bw,gfni")]
fn gfni512_k<const M: usize>(
    t: &Tables,
    ins: &[&[u8]],
    outs: &mut [&mut [u8]],
    n: usize,
    acc: bool,
) {
    checked(ins, outs, n, 64, M);
    let k = ins.len();
    let mut a = [[_mm512_setzero_si512(); MAX_IN]; M];
    for (o, row) in a.iter_mut().enumerate() {
        for (j, v) in row.iter_mut().enumerate().take(k) {
            *v = _mm512_set1_epi64(t.gfni[o * MAX_IN + j] as i64);
        }
    }
    let mut i = 0;
    while i < n {
        let mut s: [__m512i; M] = [_mm512_setzero_si512(); M];
        if acc {
            for (v, out) in s.iter_mut().zip(outs.iter()) {
                // SAFETY:
                //   ownership: reads bytes of `out`, a slice this call borrows.
                //   bounds: i + 64 <= n <= out.len() (`checked`; i steps by 64 below n), so the pointer is in it.
                //   aliasing: a read through a shared view of the output; no write is in flight.
                //   lifetime: `out` is borrowed for the whole call.
                *v = unsafe { _mm512_loadu_si512(out.as_ptr().wrapping_add(i).cast()) };
            }
        }
        for (j, inp) in ins.iter().enumerate() {
            // SAFETY:
            //   ownership: reads bytes of `inp`, an input slice this call borrows.
            //   bounds: i + 64 <= n <= inp.len() (`checked`; i steps by 64 below n), so the pointer is in it.
            //   aliasing: inputs are shared borrows, never written; the outputs are distinct `&mut` slices.
            //   lifetime: `inp` is borrowed for the whole call.
            let x = unsafe { _mm512_loadu_si512(inp.as_ptr().wrapping_add(i).cast()) };
            for (v, row) in s.iter_mut().zip(a.iter()) {
                *v = _mm512_xor_si512(*v, _mm512_gf2p8affine_epi64_epi8::<0>(x, row[j]));
            }
        }
        for (v, out) in s.iter().zip(outs.iter_mut()) {
            // SAFETY:
            //   ownership: writes bytes of `out`, a `&mut` slice this call borrows exclusively.
            //   bounds: i + 64 <= n <= out.len() (`checked`; i steps by 64 below n), so the pointer is in it.
            //   aliasing: `out` is an exclusive borrow; no input aliases it.
            //   lifetime: `out` is borrowed for the whole call.
            unsafe { _mm512_storeu_si512(out.as_mut_ptr().wrapping_add(i).cast(), *v) };
        }
        i += 64;
    }
}

#[target_feature(enable = "avx,avx2,gfni")]
fn gfni256_k<const M: usize>(
    t: &Tables,
    ins: &[&[u8]],
    outs: &mut [&mut [u8]],
    n: usize,
    acc: bool,
) {
    checked(ins, outs, n, 32, M);
    let k = ins.len();
    let mut a = [[_mm256_setzero_si256(); MAX_IN]; M];
    for (o, row) in a.iter_mut().enumerate() {
        for (j, v) in row.iter_mut().enumerate().take(k) {
            *v = _mm256_set1_epi64x(t.gfni[o * MAX_IN + j] as i64);
        }
    }
    let mut i = 0;
    while i < n {
        let mut s: [__m256i; M] = [_mm256_setzero_si256(); M];
        if acc {
            for (v, out) in s.iter_mut().zip(outs.iter()) {
                // SAFETY:
                //   ownership: reads bytes of `out`, a slice this call borrows.
                //   bounds: i + 32 <= n <= out.len() (`checked`; i steps by 32 below n), so the pointer is in it.
                //   aliasing: a read through a shared view of the output; no write is in flight.
                //   lifetime: `out` is borrowed for the whole call.
                *v = unsafe { _mm256_loadu_si256(out.as_ptr().wrapping_add(i).cast()) };
            }
        }
        for (j, inp) in ins.iter().enumerate() {
            // SAFETY:
            //   ownership: reads bytes of `inp`, an input slice this call borrows.
            //   bounds: i + 32 <= n <= inp.len() (`checked`; i steps by 32 below n), so the pointer is in it.
            //   aliasing: inputs are shared borrows, never written; the outputs are distinct `&mut` slices.
            //   lifetime: `inp` is borrowed for the whole call.
            let x = unsafe { _mm256_loadu_si256(inp.as_ptr().wrapping_add(i).cast()) };
            for (v, row) in s.iter_mut().zip(a.iter()) {
                *v = _mm256_xor_si256(*v, _mm256_gf2p8affine_epi64_epi8::<0>(x, row[j]));
            }
        }
        for (v, out) in s.iter().zip(outs.iter_mut()) {
            // SAFETY:
            //   ownership: writes bytes of `out`, a `&mut` slice this call borrows exclusively.
            //   bounds: i + 32 <= n <= out.len() (`checked`; i steps by 32 below n), so the pointer is in it.
            //   aliasing: `out` is an exclusive borrow; no input aliases it.
            //   lifetime: `out` is borrowed for the whole call.
            unsafe { _mm256_storeu_si256(out.as_mut_ptr().wrapping_add(i).cast(), *v) };
        }
        i += 32;
    }
}

/// A 16-byte table broadcast to both 128-bit lanes (VPSHUFB looks up within each lane).
#[target_feature(enable = "avx2")]
fn lanes(tbl: &[u8; 16]) -> __m256i {
    let lo = i64::from_le_bytes([
        tbl[0], tbl[1], tbl[2], tbl[3], tbl[4], tbl[5], tbl[6], tbl[7],
    ]);
    let hi = i64::from_le_bytes([
        tbl[8], tbl[9], tbl[10], tbl[11], tbl[12], tbl[13], tbl[14], tbl[15],
    ]);
    _mm256_set_epi64x(hi, lo, hi, lo)
}

#[target_feature(enable = "avx2")]
fn avx2_k<const M: usize>(t: &Tables, ins: &[&[u8]], outs: &mut [&mut [u8]], n: usize, acc: bool) {
    checked(ins, outs, n, 32, M);
    let k = ins.len();
    let mut lo = [[_mm256_setzero_si256(); MAX_IN]; M];
    let mut hi = [[_mm256_setzero_si256(); MAX_IN]; M];
    for (o, (lrow, hrow)) in lo.iter_mut().zip(hi.iter_mut()).enumerate() {
        for (j, (l, h)) in lrow.iter_mut().zip(hrow.iter_mut()).enumerate().take(k) {
            *l = lanes(&t.lo[o * MAX_IN + j]);
            *h = lanes(&t.hi[o * MAX_IN + j]);
        }
    }
    let mask = _mm256_set1_epi8(0x0f);
    let mut i = 0;
    while i < n {
        let mut s: [__m256i; M] = [_mm256_setzero_si256(); M];
        if acc {
            for (v, out) in s.iter_mut().zip(outs.iter()) {
                // SAFETY:
                //   ownership: reads bytes of `out`, a slice this call borrows.
                //   bounds: i + 32 <= n <= out.len() (`checked`; i steps by 32 below n), so the pointer is in it.
                //   aliasing: a read through a shared view of the output; no write is in flight.
                //   lifetime: `out` is borrowed for the whole call.
                *v = unsafe { _mm256_loadu_si256(out.as_ptr().wrapping_add(i).cast()) };
            }
        }
        for (j, inp) in ins.iter().enumerate() {
            // SAFETY:
            //   ownership: reads bytes of `inp`, an input slice this call borrows.
            //   bounds: i + 32 <= n <= inp.len() (`checked`; i steps by 32 below n), so the pointer is in it.
            //   aliasing: inputs are shared borrows, never written; the outputs are distinct `&mut` slices.
            //   lifetime: `inp` is borrowed for the whole call.
            let x = unsafe { _mm256_loadu_si256(inp.as_ptr().wrapping_add(i).cast()) };
            let xl = _mm256_and_si256(x, mask);
            let xh = _mm256_and_si256(_mm256_srli_epi64::<4>(x), mask);
            for ((v, lrow), hrow) in s.iter_mut().zip(lo.iter()).zip(hi.iter()) {
                let p = _mm256_xor_si256(
                    _mm256_shuffle_epi8(lrow[j], xl),
                    _mm256_shuffle_epi8(hrow[j], xh),
                );
                *v = _mm256_xor_si256(*v, p);
            }
        }
        for (v, out) in s.iter().zip(outs.iter_mut()) {
            // SAFETY:
            //   ownership: writes bytes of `out`, a `&mut` slice this call borrows exclusively.
            //   bounds: i + 32 <= n <= out.len() (`checked`; i steps by 32 below n), so the pointer is in it.
            //   aliasing: `out` is an exclusive borrow; no input aliases it.
            //   lifetime: `out` is borrowed for the whole call.
            unsafe { _mm256_storeu_si256(out.as_mut_ptr().wrapping_add(i).cast(), *v) };
        }
        i += 32;
    }
}
