//! SIMD kernels for the software engine's GF(2^8)/0x11D dot products (XO GO of 17 November 2026: the cp-012 SIMD GF
//! engine; design `design-cp012-simd.md`, technique after klauspost/reedsolomon v1.12.4, MIT, no code copied).
//!
//! Every kernel computes exactly what the scalar code computes, `out_o = Σ_j c_oj · in_j` over the same field, so the
//! parity and the rebuilt data are byte-identical whichever kernel runs (SEAM-16 §3.32 R-J): a kernel is an
//! implementation of the Software engine, never another engine (INV-EXT-39 is untouched). The scalar code stays the
//! oracle (`tests/cp012_simd_differential.rs`) and the fallback.
//!
//! - `gfni512` (x86_64, AVX-512F/BW + GFNI): one `VGF2P8AFFINEQB` per (input, output) per 64 bytes, with the
//!   coefficient's 8x8 bit matrix ([`gfni_matrix`]); klauspost `mulGFNI_4x2_64`, galois_gen_amd64.s:20949-21032.
//! - `gfni256` (AVX2 + GFNI, YMM): the same on 32 bytes; klauspost `mulAvxGFNI_4x2`, galois_gen_amd64.s:21035-21120.
//! - `avx2`: the nibble method, two 16-entry tables per coefficient ([`nibbles`]) looked up with `VPSHUFB`;
//!   klauspost `galMulAVX2Xor`, galois_amd64.s:162-168.
//! - `neon` (aarch64): the nibble method with `TBL`; klauspost galois_arm64.s:15-29.
//!
//! Selection is by runtime CPU detection only ([`Kernel::available`]); every `#[target_feature]` function is reached
//! only through a wrapper that checked it first. The cdylib keeps the baseline target. [`Kernel::active`] is
//! [`Kernel::best`] in a default build (feature `simd-active`, on by default since the paired x86 + aarch64 A/B of
//! 23 November 2026) and the scalar kernel in a `--no-default-features` build (the A/B's A arm).
//!
//! The fragment is walked in blocks of [`BLOCK`] bytes per input, every input read once per block for up to four
//! outputs held in registers (klauspost's per-round cache blocking, reedsolomon.go:479-518), so a fragment is streamed
//! from memory once, not once per parity row as the scalar code does. Bytes past the last whole vector go through the
//! scalar code.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86;

use super::{mul, mul_add};

/// Bytes per input per block: a multiple of every kernel's width (64).
const BLOCK: usize = 32 << 10;
/// Outputs per kernel call (accumulators held in registers).
const MAX_OUT: usize = 4;
/// Inputs per kernel call (their coefficient tables held in registers or on the stack); more are accumulated.
const MAX_IN: usize = 16;

/// A kernel of the Software engine. Every kernel gives the scalar kernel's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kernel {
    /// Byte at a time, log/exp tables: the reference.
    Scalar,
    /// x86_64 AVX-512F + AVX-512BW + GFNI.
    Gfni512,
    /// x86_64 AVX + AVX2 + GFNI.
    Gfni256,
    /// x86_64 AVX2 (nibble tables).
    Avx2,
    /// aarch64 NEON (nibble tables).
    Neon,
}

impl Kernel {
    /// Every kernel, the reference first.
    pub const ALL: [Kernel; 5] = [
        Kernel::Scalar,
        Kernel::Gfni512,
        Kernel::Gfni256,
        Kernel::Avx2,
        Kernel::Neon,
    ];

    /// The kernel's name, as tests, the rate example and evidence print it.
    pub fn name(self) -> &'static str {
        match self {
            Kernel::Scalar => "scalar",
            Kernel::Gfni512 => "gfni512",
            Kernel::Gfni256 => "gfni256",
            Kernel::Avx2 => "avx2",
            Kernel::Neon => "neon",
        }
    }

    /// Whether this CPU runs the kernel (runtime detection; std caches the answer).
    pub fn available(self) -> bool {
        match self {
            Kernel::Scalar => true,
            #[cfg(target_arch = "x86_64")]
            Kernel::Gfni512 => x86::has_gfni512(),
            #[cfg(target_arch = "x86_64")]
            Kernel::Gfni256 => x86::has_gfni256(),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2 => x86::has_avx2(),
            #[cfg(target_arch = "aarch64")]
            Kernel::Neon => aarch64::has_neon(),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// The fastest kernel this CPU runs.
    pub fn best() -> Kernel {
        [Kernel::Gfni512, Kernel::Gfni256, Kernel::Avx2, Kernel::Neon]
            .into_iter()
            .find(|k| k.available())
            .unwrap_or(Kernel::Scalar)
    }

    /// The kernel the engine's `encode_into`/`reconstruct_into` use: [`Kernel::best`] with feature `simd-active` (on
    /// by default since the paired x86 + aarch64 A/B, 23 November 2026), otherwise [`Kernel::Scalar`]
    /// (`--no-default-features`, the A/B's A arm).
    pub fn active() -> Kernel {
        if cfg!(feature = "simd-active") {
            Kernel::best()
        } else {
            Kernel::Scalar
        }
    }

    /// Bytes per vector step.
    fn width(self) -> usize {
        match self {
            Kernel::Scalar => 1,
            Kernel::Gfni512 => 64,
            Kernel::Gfni256 | Kernel::Avx2 => 32,
            Kernel::Neon => 16,
        }
    }
}

/// The 8x8 bit matrix `A` with `GF2P8AFFINEQB(x, A, 0) = c · x` in GF(2^8)/0x11D: output bit `i` is the parity of
/// `x & A.byte[7 - i]`, and bit `j` of that row is bit `i` of `c · 2^j`. Equal to klauspost's
/// `gf2p811dMulMatrices[c]` (galois.go:943; checked in the tests).
pub fn gfni_matrix(c: u8) -> u64 {
    let mut a = 0u64;
    for i in 0..8 {
        let mut row = 0u8;
        for j in 0..8 {
            row |= ((mul(c, 1 << j) >> i) & 1) << j;
        }
        a |= u64::from(row) << (8 * (7 - i));
    }
    a
}

/// `c · x` for the low nibbles `x` (0..16) and for the high nibbles `x << 4`: `c · s = lo[s & 15] ^ hi[s >> 4]`
/// (klauspost `mulTableLow`/`mulTableHigh`, galois.go:336/592, computed here from this crate's own tables).
pub fn nibbles(c: u8) -> ([u8; 16], [u8; 16]) {
    let mut lo = [0u8; 16];
    let mut hi = [0u8; 16];
    for x in 0..16u8 {
        lo[usize::from(x)] = mul(c, x);
        hi[usize::from(x)] = mul(c, x << 4);
    }
    (lo, hi)
}

/// One kernel call's coefficient tables: entry `o * MAX_IN + j` for output `o`, input `j` of the call.
pub(crate) struct Tables {
    pub(crate) gfni: [u64; MAX_OUT * MAX_IN],
    pub(crate) lo: [[u8; 16]; MAX_OUT * MAX_IN],
    pub(crate) hi: [[u8; 16]; MAX_OUT * MAX_IN],
}

/// `outs[o] = Σ_j coef(o, j) · ins[j]` over the first `len` bytes, on `kernel`. The caller checked that every input
/// and output is `len` long and that `kernel` is available (the kernels re-check both before any unsafe access).
pub(crate) fn dot(
    kernel: Kernel,
    coef: impl Fn(usize, usize) -> u8,
    ins: &[&[u8]],
    outs: &mut [&mut [u8]],
    len: usize,
) {
    if kernel == Kernel::Scalar || !kernel.available() {
        scalar(&coef, ins, outs, 0, len);
        return;
    }
    let (k, m) = (ins.len(), outs.len());
    let vec_len = len - len % kernel.width();
    let mut tables = Tables {
        gfni: [0; MAX_OUT * MAX_IN],
        lo: [[0; 16]; MAX_OUT * MAX_IN],
        hi: [[0; 16]; MAX_OUT * MAX_IN],
    };
    let mut start = 0;
    while start < vec_len {
        let n = (vec_len - start).min(BLOCK);
        let mut o0 = 0;
        while o0 < m {
            let mo = (m - o0).min(MAX_OUT);
            let mut j0 = 0;
            while j0 < k {
                let kj = (k - j0).min(MAX_IN);
                for o in 0..mo {
                    for j in 0..kj {
                        let c = coef(o0 + o, j0 + j);
                        let t = o * MAX_IN + j;
                        match kernel {
                            Kernel::Gfni512 | Kernel::Gfni256 => tables.gfni[t] = gfni_matrix(c),
                            _ => (tables.lo[t], tables.hi[t]) = nibbles(c),
                        }
                    }
                }
                let mut in_s: [&[u8]; MAX_IN] = [&[]; MAX_IN];
                for (slot, i) in in_s.iter_mut().zip(&ins[j0..j0 + kj]) {
                    *slot = &i[start..start + n];
                }
                let mut out_s: [&mut [u8]; MAX_OUT] = [&mut [], &mut [], &mut [], &mut []];
                for (slot, o) in out_s.iter_mut().zip(outs[o0..o0 + mo].iter_mut()) {
                    *slot = &mut o[start..start + n];
                }
                run(kernel, &tables, &in_s[..kj], &mut out_s[..mo], n, j0 > 0);
                j0 += kj;
            }
            o0 += mo;
        }
        start += n;
    }
    scalar(&coef, ins, outs, vec_len, len);
}

/// The scalar code on `[from, to)`: the reference every kernel is checked against (byte at a time, log/exp tables).
fn scalar(
    coef: &impl Fn(usize, usize) -> u8,
    ins: &[&[u8]],
    outs: &mut [&mut [u8]],
    from: usize,
    to: usize,
) {
    for (o, out) in outs.iter_mut().enumerate() {
        let out = &mut out[from..to];
        out.fill(0);
        for (j, i) in ins.iter().enumerate() {
            mul_add(out, coef(o, j), &i[from..to]);
        }
    }
}

/// One kernel call over `n` bytes of each slice (`n` a multiple of the kernel's width; `outs.len()` in 1..=4,
/// `ins.len()` in 1..=16); `acc` XORs into the outputs instead of overwriting them.
fn run(kernel: Kernel, t: &Tables, ins: &[&[u8]], outs: &mut [&mut [u8]], n: usize, acc: bool) {
    match kernel {
        #[cfg(target_arch = "x86_64")]
        Kernel::Gfni512 => x86::gfni512(t, ins, outs, n, acc),
        #[cfg(target_arch = "x86_64")]
        Kernel::Gfni256 => x86::gfni256(t, ins, outs, n, acc),
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx2 => x86::avx2(t, ins, outs, n, acc),
        #[cfg(target_arch = "aarch64")]
        Kernel::Neon => aarch64::neon(t, ins, outs, n, acc),
        // `dot` never calls `run` for the scalar kernel or one this target lacks
        #[allow(unreachable_patterns)]
        _ => unreachable!("kernel {kernel:?} has no implementation on this target"),
    }
}

/// The checks every kernel makes in safe code before its first unsafe access: the counts are within the kernel's
/// register budget and every slice holds at least `n` bytes, `n` a multiple of `width`.
fn checked(ins: &[&[u8]], outs: &[&mut [u8]], n: usize, width: usize, m: usize) {
    assert!(
        outs.len() == m && (1..=MAX_IN).contains(&ins.len()) && n.is_multiple_of(width),
        "simd kernel call outside its shape"
    );
    assert!(
        ins.iter().all(|i| i.len() >= n) && outs.iter().all(|o| o.len() >= n),
        "simd kernel call with a short slice"
    );
}
