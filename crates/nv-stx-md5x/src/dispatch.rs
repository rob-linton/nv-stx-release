//! The instruction set [`crate::compress`] runs under, chosen once at run time (S6.27 b1, XO ruling of 12 November 2026).
//!
//! The allowlisted module of this crate (schemas/workspace/unsafe-allowlist.toml): calling a `#[target_feature]`
//! function from code compiled without those features is `unsafe`, and is sound only on a CPU that has them. A
//! [`Level`] other than [`Level::BASELINE`] exists only after the run-time check for its features succeeded
//! ([`Level::detected`], [`Level::supported`]); its field is private, so no caller can make one otherwise. The MD5 code
//! is the portable block function itself, compiled a second and third time for AVX2 and AVX-512: no intrinsic, no
//! pointer, no assembly.
//!
//! On aarch64 (S6.27 b2) the `neon` submodule is a hand-written NEON block function, sixteen lanes on four interleaved
//! chains (eight on two, four on one for narrower batches). It needs no run-time check: Advanced SIMD is mandatory in the AArch64 Linux ABI and enabled by default on
//! `aarch64-unknown-linux-gnu`, so [`Level::supported`] offers it whenever the build has `target_feature = "neon"`
//! (a compile-time `cfg`); its `unsafe` is only the loads and stores through references.
//!
//! Widths: AVX-512 16 lanes, AVX2 8, NEON 16, every other target and CPU 4. Measured on the block function (12 November 2026, one core, 16 bodies in
//! 64 KiB windows, lane nv-stx8's MD5 note): Xeon 8488C baseline 4 lanes 1,552 MiB/s, AVX2 8 lanes 3,410, AVX-512 16
//! lanes 5,873; Graviton4 baseline 4 lanes 1,304 (8 lanes 1,167, 16 lanes 1,021, so wider portable lanes lose there).
//! NEON through nv-stx-lb's `hash_runs` (Graviton4, 16 bodies of 32 MiB, MB/s aggregate on one core): 16 lanes on four
//! chains 2,894, 8 lanes on two 1,663, the portable 4 lanes 1,377 (md5-simd's 8-lane NEON kernel: 2,230 MiB/s).

use std::sync::OnceLock;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon;

/// The widest batch any [`Level`] hashes.
pub const MAX_LANES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Isa {
    Baseline,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    Avx512,
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    Neon,
}

/// An instruction set this CPU was checked to run (module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level(Isa);

impl Level {
    /// The portable block function at the target baseline (SSE2 on x86-64, NEON on aarch64), four lanes: every CPU
    /// runs it.
    pub const BASELINE: Self = Self(Isa::Baseline);

    /// The widest level this CPU runs, checked once per process.
    #[must_use]
    pub fn detected() -> Self {
        static LEVEL: OnceLock<Level> = OnceLock::new();
        *LEVEL.get_or_init(|| Self::supported()[0])
    }

    /// Every level this CPU runs, widest first; [`Level::BASELINE`] is always last.
    #[must_use]
    pub fn supported() -> Vec<Self> {
        let mut v = Vec::with_capacity(3);
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512vl")
            {
                v.push(Self(Isa::Avx512));
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                v.push(Self(Isa::Avx2));
            }
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        v.push(Self(Isa::Neon));
        v.push(Self::BASELINE);
        v
    }

    /// The most bodies one batch at this level hashes side by side.
    #[must_use]
    pub const fn lanes(self) -> usize {
        match self.0 {
            Isa::Baseline => 4,
            #[cfg(target_arch = "x86_64")]
            Isa::Avx2 => 8,
            #[cfg(target_arch = "x86_64")]
            Isa::Avx512 => MAX_LANES,
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Isa::Neon => MAX_LANES,
        }
    }

    /// The level's name, for logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.0 {
            Isa::Baseline => "baseline",
            #[cfg(target_arch = "x86_64")]
            Isa::Avx2 => "avx2",
            #[cfg(target_arch = "x86_64")]
            Isa::Avx512 => "avx512",
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Isa::Neon => "neon",
        }
    }

    /// The batch width for `n` bodies: `n` itself for one or two (a lone body runs the scalar function, never four
    /// lanes of which three hash zeros), else the narrowest of 4, 8 and 16 that holds them, at most [`Level::lanes`].
    #[must_use]
    pub const fn width(self, n: usize) -> usize {
        let w = match n {
            0..=2 => n,
            3..=4 => 4,
            5..=8 => 8,
            _ => MAX_LANES,
        };
        if w < self.lanes() { w } else { self.lanes() }
    }

    /// [`crate::compress`] on `N` lanes, compiled for this level's instruction set: lane `l`'s chaining value
    /// (`state[0..4][l]`) absorbs `blocks[l]`. The same function of the same bytes at every level.
    #[inline]
    pub fn compress<const N: usize>(self, state: &mut [[u32; N]; 4], blocks: [&[u8; 64]; N]) {
        match self.0 {
            Isa::Baseline => crate::block::compress::<N>(state, blocks),
            #[cfg(target_arch = "x86_64")]
            // SAFETY: ownership: `state` and `blocks` are the caller's borrows, passed on unchanged. bounds: the
            // callee is the safe portable block function; the only precondition of the call is that the CPU runs AVX2,
            // and `Isa::Avx2` is built only in `Level::supported` after `is_x86_feature_detected!("avx2")` returned
            // true. aliasing: nothing beyond the borrows the safe signature already checks. lifetime: the borrows end
            // with the call.
            Isa::Avx2 => unsafe { avx2::<N>(state, blocks) },
            #[cfg(target_arch = "x86_64")]
            // SAFETY: ownership: as above. bounds: the call's only precondition is a CPU with AVX-512F and AVX-512VL,
            // and `Isa::Avx512` is built only in `Level::supported` after both were detected at run time. aliasing:
            // nothing beyond the safe signature's borrows. lifetime: the borrows end with the call.
            Isa::Avx512 => unsafe { avx512::<N>(state, blocks) },
            // NEON runs whole groups of four lanes; one or two lanes (a lone body, or a batch of two) stay scalar
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            // SAFETY: ownership: `state` and `blocks` are the caller's borrows, passed on unchanged. bounds: the
            // callee's only precondition is a CPU with NEON, and this arm is compiled only when the build's target
            // features include `neon` (on by default on aarch64-unknown-linux-gnu; Advanced SIMD is mandatory in the
            // AArch64 Linux ABI), so the binary runs on no CPU without it; its own loads and stores go through
            // references. aliasing: nothing beyond the safe signature's borrows. lifetime: the borrows end with the call.
            Isa::Neon if N.is_multiple_of(4) => unsafe { neon::compress::<N>(state, blocks) },
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Isa::Neon => crate::block::compress::<N>(state, blocks),
        }
    }
}

/// The portable block function compiled for AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn avx2<const N: usize>(state: &mut [[u32; N]; 4], blocks: [&[u8; 64]; N]) {
    crate::block::compress::<N>(state, blocks);
}

/// The portable block function compiled for AVX-512 (F for the 512-bit words and rotates, VL for the narrower
/// batches at this level).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vl")]
fn avx512<const N: usize>(state: &mut [[u32; N]; 4], blocks: [&[u8; 64]; N]) {
    crate::block::compress::<N>(state, blocks);
}
