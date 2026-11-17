//! aarch64 kernel: `neon`, the nibble method with `TBL` (klauspost galois_arm64.s:15-29). NEON is part of the
//! aarch64-unknown-linux-gnu baseline, but the intrinsics are `#[target_feature(enable = "neon")]` functions, so the
//! kernel is one too, reached only through [`neon`], which checked the feature at run time first; its other unsafe
//! operations are the vector loads and stores, each within the checked `n` bytes.

use core::arch::aarch64::{
    uint8x16_t, vandq_u8, vcombine_u8, vcreate_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vqtbl1q_u8,
    vshrq_n_u8, vst1q_u8,
};

use super::{MAX_IN, Tables, checked};

pub(super) fn has_neon() -> bool {
    std::arch::is_aarch64_feature_detected!("neon")
}

/// A 16-byte table as one vector.
#[target_feature(enable = "neon")]
fn table(t: &[u8; 16]) -> uint8x16_t {
    let lo = u64::from_le_bytes([t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]]);
    let hi = u64::from_le_bytes([t[8], t[9], t[10], t[11], t[12], t[13], t[14], t[15]]);
    vcombine_u8(vcreate_u8(lo), vcreate_u8(hi))
}

/// `outs = (acc ? outs : 0) ^ Σ_j t.lo/hi[o][j] · ins[j]` on 16-byte vectors.
pub(super) fn neon(t: &Tables, ins: &[&[u8]], outs: &mut [&mut [u8]], n: usize, acc: bool) {
    assert!(has_neon(), "neon called on a CPU without it");
    fn call<const M: usize>(
        t: &Tables,
        ins: &[&[u8]],
        outs: &mut [&mut [u8]],
        n: usize,
        acc: bool,
    ) {
        // SAFETY:
        //   ownership: the target feature this kernel enables (neon) was detected on this CPU just above
        //     (`has_neon`); that detection is the only precondition of calling a target_feature fn.
        //   bounds: the kernel checks its slice shapes itself (`checked`) before any memory access.
        //   aliasing: plain safe references are passed; nothing aliases beyond what the borrow checker allows.
        //   lifetime: every reference outlives the call.
        unsafe { neon_k::<M>(t, ins, outs, n, acc) }
    }
    match outs.len() {
        1 => call::<1>(t, ins, outs, n, acc),
        2 => call::<2>(t, ins, outs, n, acc),
        3 => call::<3>(t, ins, outs, n, acc),
        4 => call::<4>(t, ins, outs, n, acc),
        m => unreachable!("simd kernel with {m} outputs"),
    }
}

#[target_feature(enable = "neon")]
fn neon_k<const M: usize>(t: &Tables, ins: &[&[u8]], outs: &mut [&mut [u8]], n: usize, acc: bool) {
    checked(ins, outs, n, 16, M);
    let k = ins.len();
    let zero = vdupq_n_u8(0);
    let mut lo = [[zero; MAX_IN]; M];
    let mut hi = [[zero; MAX_IN]; M];
    for (o, (lrow, hrow)) in lo.iter_mut().zip(hi.iter_mut()).enumerate() {
        for (j, (l, h)) in lrow.iter_mut().zip(hrow.iter_mut()).enumerate().take(k) {
            *l = table(&t.lo[o * MAX_IN + j]);
            *h = table(&t.hi[o * MAX_IN + j]);
        }
    }
    let mask = vdupq_n_u8(0x0f);
    let mut i = 0;
    while i < n {
        let mut s: [uint8x16_t; M] = [zero; M];
        if acc {
            for (v, out) in s.iter_mut().zip(outs.iter()) {
                // SAFETY:
                //   ownership: reads bytes of `out`, a slice this call borrows.
                //   bounds: i + 16 <= n <= out.len() (`checked`; i steps by 16 below n), so the pointer is in it.
                //   aliasing: a read through a shared view of the output; no write is in flight.
                //   lifetime: `out` is borrowed for the whole call.
                *v = unsafe { vld1q_u8(out.as_ptr().wrapping_add(i)) };
            }
        }
        for (j, inp) in ins.iter().enumerate() {
            // SAFETY:
            //   ownership: reads bytes of `inp`, an input slice this call borrows.
            //   bounds: i + 16 <= n <= inp.len() (`checked`; i steps by 16 below n), so the pointer is in it.
            //   aliasing: inputs are shared borrows, never written; the outputs are distinct `&mut` slices.
            //   lifetime: `inp` is borrowed for the whole call.
            let x = unsafe { vld1q_u8(inp.as_ptr().wrapping_add(i)) };
            let xl = vandq_u8(x, mask);
            let xh = vshrq_n_u8::<4>(x);
            for ((v, lrow), hrow) in s.iter_mut().zip(lo.iter()).zip(hi.iter()) {
                let p = veorq_u8(vqtbl1q_u8(lrow[j], xl), vqtbl1q_u8(hrow[j], xh));
                *v = veorq_u8(*v, p);
            }
        }
        for (v, out) in s.iter().zip(outs.iter_mut()) {
            // SAFETY:
            //   ownership: writes bytes of `out`, a `&mut` slice this call borrows exclusively.
            //   bounds: i + 16 <= n <= out.len() (`checked`; i steps by 16 below n), so the pointer is in it.
            //   aliasing: `out` is an exclusive borrow; no input aliases it.
            //   lifetime: `out` is borrowed for the whole call.
            unsafe { vst1q_u8(out.as_mut_ptr().wrapping_add(i), *v) };
        }
        i += 16;
    }
}
