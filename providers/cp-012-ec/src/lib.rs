//! `nv-stx-cp-012-ec`: CP-012 provider (cdylib); implements SEAM-16. D35 item 3c: the software erasure-coding engine.
//!
//! **What this engine computes.** SEAM-04 §3.12: "DOCA computes parity and reconstruction on buffers; nv-stx implements
//! stripe layout, padding, ... persist coding matrix/version, fragment order" [ARCH]. This crate is the parity and
//! reconstruction half, in software: a systematic code over GF(2^8) whose `k` data fragments are kept as they are and
//! whose `m` parity fragments are `parity_i = Σ_j c_ij · data_j`. Stripe layout, padding, placement and the
//! `EC_FRAGMENT`/stripe-descriptor bytes are the caller's (SEAM-04), and EC records are written only from M2.
//!
//! **No scheme is chosen by the engine.** The engine is matrix-agnostic: the caller names the field ([`Field`]) and
//! supplies the `m × k` parity coefficients ([`ParityMatrix`]); there is no default field or matrix. The one scheme
//! code it serves is [`CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL`] (0x8001 v1, registered, SEAM-04 owner ruling
//! 21 Nov); a DOCA scheme is registered only at DOCA's own qualification (OD-PF-14, which "fixes no DOCA buffer-size
//! or matrix fact"). For the same field, matrix and data every engine
//! must give the same parity bytes (SEAM-16 §3.32, XO ruling R-J: CP-012 outputs are byte-identical), which the golden
//! vectors pin (`schemas/records/fixtures/ext/cp-012/`, from the independent `tools/fixture-ref/cp012_ref.py`).
//!
//! **Engines.** [`EngineChoice::Software`] (this crate, any node) and [`EngineChoice::Doca`] (SEAM-10 DOCA erasure
//! coding on a BlueField). Selection is explicit and fails closed: the DOCA engine is not written yet, so
//! [`select_engine`] refuses it and never answers with the software engine (SEAM-16 INV-EXT-39). The DOCA engine's
//! dependency `nv-stx-nvidia` is optional behind feature `doca` (SEAM-16 OD-EXT-31 (a)); a generic-host build has no
//! NVIDIA crate in its graph.
#![deny(unsafe_code)]

// SEAM-01 OD-WS-04: declared link-mode "cdylib" (default (b)). S4.12 (the XO's ruling of 12 November 2026 under SEAM-16
// OD-EXT-03 interim (b)): with feature `cabi-export` this crate exports the engine through the provider C ABI as the
// family `nv-stx.ec.v1`, built as its own cdylib and loaded by nv-stx-storage through the C ABI loader; no core crate
// depends on this crate (zero-plugin core, SEAM-01 INV-WS-60).
// SEAM-01 INV-WS-05: the allowlisted export module, the crate's only `unsafe` (the `export_provider!` expansion)
#[cfg(feature = "cabi-export")]
#[allow(unsafe_code)]
pub mod cabi_export;

// SEAM-01 INV-WS-05: the allowlisted SIMD kernels (XO GO of 17 November 2026), the crate's other `unsafe`: unaligned
// vector loads/stores within checked bounds and target_feature calls behind runtime detection, nothing else
#[allow(unsafe_code)]
pub mod simd;

pub use simd::Kernel;

use std::fmt;

/// S4.12 slice 1 (XO approval, 12 November 2026, option (a)): the SEAM-04 `coding_scheme` of a stripe this engine
/// codes: software Cauchy over GF(2^8)/0x11D, the matrix [`ParityMatrix::cauchy`] builds. Registered, SEAM-04 owner
/// ruling 21 Nov: persistent product data on bound clusters, readable forever; its decoder is never retired. Pinned by
/// the 4+2 known-answer test `tests/ct_pf_ec_8001_kat.rs` and by the Cauchy cases of
/// `schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt` (`tests/cp012_cauchy.rs`). Any change to the matrix
/// or byte order is a new matrix version or scheme code, never an edit of 0x8001. (The constant keeps its historical
/// `_PROVISIONAL` name.)
pub const CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL: u16 = 0x8001;

/// The `coding_matrix_version` of [`CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL`]: 1, the construction of
/// [`ParityMatrix::cauchy`] (registered, SEAM-04 owner ruling 21 Nov; never edited).
pub const CODING_MATRIX_VERSION_CAUCHY_PROVISIONAL: u16 = 1;

/// Largest fragment this engine accepts, in bytes: a software buffer bound, not a SEAM-04 format limit (SEAM-04
/// `fragment_length` is a u64). Checked before any allocation.
pub const MAX_FRAGMENT_LEN: usize = 16 << 20;

/// `k + m` is at most 255: a GF(2^8) code has at most 255 distinct evaluation points.
pub const MAX_FRAGMENTS: usize = 255;

/// The Galois field the code works over. Named by every caller; there is no default. Which field the DOCA engine uses
/// is a card-time qualification fact (SEAM-04 OD-PF-14; "qualify in M0"), not assumed here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// GF(2^8) with reduction polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D) and generator α = 2.
    Gf256Poly11D,
}

/// log/exp tables for GF(2^8) under 0x11D, built at compile time. `EXP` is doubled so `EXP[log a + log b]` needs no
/// modulo.
const fn tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8; // x < 256 here: it is reduced below as soon as bit 8 is set
        log[x as usize] = i as u8; // i < 255
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}

const TABLES: ([u8; 512], [u8; 256]) = tables();
const EXP: [u8; 512] = TABLES.0;
const LOG: [u8; 256] = TABLES.1;

/// α^n in GF(2^8)/0x11D, for `n` in 0..255 (exposed so tests can anchor the field to published constants).
pub fn gf_exp(n: u8) -> u8 {
    EXP[usize::from(n) % 255]
}

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        EXP[usize::from(LOG[usize::from(a)]) + usize::from(LOG[usize::from(b)])]
    }
}

/// a⁻¹ for a ≠ 0.
fn inv(a: u8) -> u8 {
    EXP[255 - usize::from(LOG[usize::from(a)])]
}

/// `dst ^= c · src`, byte by byte.
fn mul_add(dst: &mut [u8], c: u8, src: &[u8]) {
    if c == 0 {
        return;
    }
    let lc = usize::from(LOG[usize::from(c)]);
    for (d, s) in dst.iter_mut().zip(src) {
        if *s != 0 {
            *d ^= EXP[lc + usize::from(LOG[usize::from(*s)])];
        }
    }
}

/// Which engine a provider profile selects. Selection is always explicit (SEAM-16 §3.32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineChoice {
    /// GF(2^8) arithmetic on the CPU cores, on any node.
    Software,
    /// DOCA erasure coding on a BlueField (SEAM-10).
    Doca,
}

/// Why an erasure-coding operation failed. Every failure is explicit; nothing returns guessed or partial bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcError {
    /// The selected engine is not available in this build or on this node. The provider surfaces it as SEAM-16
    /// `EXT_PROVIDER_UNAVAILABLE` (§3.32 R-J; registered when the provider wiring first raises it).
    Unavailable(EngineChoice),
    /// `k` or `m` is 0, or `k + m` exceeds [`MAX_FRAGMENTS`].
    Shape,
    /// The coefficient list is not `m × k` long.
    MatrixSize,
    /// Coefficient (row, column) is 0. Every entry of a systematic MDS code's parity matrix is non-zero (each 1×1
    /// submatrix must be invertible), so a zero is refused before it can lose data.
    ZeroCoefficient { row: u8, col: u8 },
    /// The number of fragments given is not what the call needs (`k` to encode, `k + m` slots to reconstruct).
    FragmentCount,
    /// Fragments differ in length, or a fragment is empty.
    FragmentLength,
    /// A fragment is longer than [`MAX_FRAGMENT_LEN`].
    FragmentTooLarge(usize),
    /// Fewer than `k` fragments are present.
    TooFewFragments { present: usize, k: u8 },
    /// The `k × k` system for the present fragments is singular (the matrix is not MDS for this erasure pattern):
    /// refused, never answered with wrong bytes.
    Singular,
    /// A kernel named explicitly ([`SoftwareEngine::encode_into_with`]) does not run on this CPU: refused, never
    /// replaced by another kernel.
    KernelUnavailable(Kernel),
}

impl fmt::Display for EcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EcError::Unavailable(e) => write!(f, "the {e:?} CP-012 engine is not available"),
            EcError::Shape => f.write_str("k and m must be at least 1 and k + m at most 255"),
            EcError::MatrixSize => f.write_str("the parity matrix must have m × k coefficients"),
            EcError::ZeroCoefficient { row, col } => {
                write!(f, "parity coefficient ({row}, {col}) is zero")
            }
            EcError::FragmentCount => f.write_str("wrong number of fragments for this call"),
            EcError::FragmentLength => {
                f.write_str("fragments must be non-empty and of equal length")
            }
            EcError::FragmentTooLarge(n) => write!(f, "fragment of {n} bytes exceeds the bound"),
            EcError::TooFewFragments { present, k } => {
                write!(f, "{present} fragments present, {k} needed")
            }
            EcError::Singular => {
                f.write_str("the erasure pattern is not recoverable with this matrix")
            }
            EcError::KernelUnavailable(k) => {
                write!(f, "the {} kernel does not run on this CPU", k.name())
            }
        }
    }
}

impl std::error::Error for EcError {}

/// The `m × k` parity coefficients of a systematic code, row-major (row `i` computes parity fragment `i`), over a named
/// field. Constructed only through [`ParityMatrix::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParityMatrix {
    field: Field,
    k: u8,
    m: u8,
    coefficients: Vec<u8>,
}

impl ParityMatrix {
    /// Checks the shape (`1 ≤ k`, `1 ≤ m`, `k + m ≤ 255`), the length (`m × k`) and that no coefficient is zero.
    pub fn new(field: Field, k: u8, m: u8, coefficients: Vec<u8>) -> Result<Self, EcError> {
        if k == 0 || m == 0 || usize::from(k) + usize::from(m) > MAX_FRAGMENTS {
            return Err(EcError::Shape);
        }
        if coefficients.len() != usize::from(k) * usize::from(m) {
            return Err(EcError::MatrixSize);
        }
        if let Some(i) = coefficients.iter().position(|c| *c == 0) {
            let k_us = usize::from(k);
            return Err(EcError::ZeroCoefficient {
                row: u8::try_from(i / k_us).map_err(|_| EcError::Shape)?,
                col: u8::try_from(i % k_us).map_err(|_| EcError::Shape)?,
            });
        }
        Ok(ParityMatrix {
            field,
            k,
            m,
            coefficients,
        })
    }

    /// The Cauchy parity matrix of the scheme [`CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL`] v1 (registered, SEAM-04
    /// owner ruling 21 Nov; pinned by `tests/ct_pf_ec_8001_kat.rs`, never edited): `c_ij = 1 / (x_i + y_j)` with
    /// `x_i = k + i` (parity row `i`) and `y_j = j` (data column `j`), `+` being GF(2^8) addition (XOR). Every `x_i`
    /// and `y_j` is a distinct element, so no denominator is zero and every square submatrix is invertible (the code is
    /// MDS for any `m` erasures). The same construction as `tools/fixture-ref/cp012_ref.py`'s `cauchy_example`, which
    /// wrote the fixture's Cauchy cases.
    ///
    /// # Errors
    /// [`EcError::Shape`] for `k` or `m` of 0 or `k + m` above [`MAX_FRAGMENTS`].
    pub fn cauchy(field: Field, k: u8, m: u8) -> Result<Self, EcError> {
        if k == 0 || m == 0 || usize::from(k) + usize::from(m) > MAX_FRAGMENTS {
            return Err(EcError::Shape);
        }
        let mut coefficients = Vec::with_capacity(usize::from(k) * usize::from(m));
        for i in 0..m {
            // k + i <= 254 here (k + m <= 255), so the sum cannot overflow
            let x = k.checked_add(i).ok_or(EcError::Shape)?;
            for y in 0..k {
                // x >= k > y, so x ^ y is never 0
                coefficients.push(inv(x ^ y));
            }
        }
        Self::new(field, k, m, coefficients)
    }

    /// The field.
    pub fn field(&self) -> Field {
        self.field
    }

    /// Data fragments.
    pub fn k(&self) -> u8 {
        self.k
    }

    /// Parity fragments.
    pub fn m(&self) -> u8 {
        self.m
    }

    fn coefficient(&self, row: usize, col: usize) -> u8 {
        self.coefficients[row * usize::from(self.k) + col]
    }

    /// Row `r` of the generator `[I_k; P]`: a unit vector for a data fragment, a parity row otherwise.
    fn generator_row(&self, r: usize) -> Vec<u8> {
        let k = usize::from(self.k);
        if r < k {
            let mut row = vec![0u8; k];
            row[r] = 1;
            row
        } else {
            (0..k).map(|c| self.coefficient(r - k, c)).collect()
        }
    }
}

/// The common fragment length, checked: equal, non-empty and within [`MAX_FRAGMENT_LEN`].
fn fragment_len<'a>(frags: impl Iterator<Item = &'a [u8]>) -> Result<usize, EcError> {
    let mut len = None;
    for f in frags {
        if f.len() > MAX_FRAGMENT_LEN {
            return Err(EcError::FragmentTooLarge(f.len()));
        }
        match len {
            None => len = Some(f.len()),
            Some(l) if l != f.len() => return Err(EcError::FragmentLength),
            Some(_) => {}
        }
    }
    match len {
        Some(l) if l > 0 => Ok(l),
        _ => Err(EcError::FragmentLength),
    }
}

/// Inverts a `n × n` matrix over GF(2^8) by Gauss-Jordan elimination; `None` when it is singular.
fn invert(mut a: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let n = a.len();
    let mut inv_m: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut r = vec![0u8; n];
            r[i] = 1;
            r
        })
        .collect();
    for col in 0..n {
        let pivot = (col..n).find(|&r| a[r][col] != 0)?;
        a.swap(col, pivot);
        inv_m.swap(col, pivot);
        let p = inv(a[col][col]);
        for c in 0..n {
            a[col][c] = mul(a[col][c], p);
            inv_m[col][c] = mul(inv_m[col][c], p);
        }
        for r in 0..n {
            let factor = a[r][col];
            if r != col && factor != 0 {
                for c in 0..n {
                    let (ac, ic) = (a[col][c], inv_m[col][c]);
                    a[r][c] ^= mul(factor, ac);
                    inv_m[r][c] ^= mul(factor, ic);
                }
            }
        }
    }
    Some(inv_m)
}

/// What [`SoftwareEngine::reconstruct_into`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reconstruction {
    /// Every data fragment was present: the caller reads them where they are, and `out` was not touched (a healthy
    /// read needs no reconstruction and no copy, MVP §9 L609).
    DataPresent,
    /// `out` holds the `k` data fragments, rebuilt from the first `k` present fragments.
    Rebuilt,
}

/// The software erasure-coding engine.
///
/// It holds no state and no per-object registration: a caller selects it once per plan and calls it per stripe or
/// per batch (SEAM-16 INV-EXT-41). The `_into` calls write into caller-owned buffers (for example from a reusable
/// pool) and allocate nothing per stripe except, on a degraded read, the small `k × k` system and the list of the `k`
/// fragments chosen to solve it.
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareEngine;

/// Checks that `out` is exactly `n` buffers of `len` bytes each.
fn check_out(out: &[&mut [u8]], n: usize, len: usize) -> Result<(), EcError> {
    if out.len() != n {
        return Err(EcError::FragmentCount);
    }
    if out.iter().any(|o| o.len() != len) {
        return Err(EcError::FragmentLength);
    }
    Ok(())
}

impl SoftwareEngine {
    /// Computes the `m` parity fragments of exactly `k` equal-length data fragments. Allocates the parity; the data
    /// path uses [`SoftwareEngine::encode_into`].
    pub fn encode(&self, matrix: &ParityMatrix, data: &[&[u8]]) -> Result<Vec<Vec<u8>>, EcError> {
        if data.len() != usize::from(matrix.k) {
            return Err(EcError::FragmentCount);
        }
        let len = fragment_len(data.iter().copied())?;
        let mut parity = vec![vec![0u8; len]; usize::from(matrix.m)];
        let mut out: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
        self.encode_into(matrix, data, &mut out)?;
        Ok(parity)
    }

    /// Computes the `m` parity fragments of exactly `k` equal-length data fragments into `parity`: `m` caller-owned
    /// buffers of the fragment length, overwritten. Nothing is allocated and no data fragment is copied. Runs on
    /// [`Kernel::active`].
    pub fn encode_into(
        &self,
        matrix: &ParityMatrix,
        data: &[&[u8]],
        parity: &mut [&mut [u8]],
    ) -> Result<(), EcError> {
        self.encode_into_with(Kernel::active(), matrix, data, parity)
    }

    /// [`SoftwareEngine::encode_into`] on the named kernel; a kernel this CPU lacks is refused
    /// ([`EcError::KernelUnavailable`]), never replaced. Every kernel writes the same bytes (SEAM-16 §3.32 R-J).
    pub fn encode_into_with(
        &self,
        kernel: Kernel,
        matrix: &ParityMatrix,
        data: &[&[u8]],
        parity: &mut [&mut [u8]],
    ) -> Result<(), EcError> {
        if !kernel.available() {
            return Err(EcError::KernelUnavailable(kernel));
        }
        if data.len() != usize::from(matrix.k) {
            return Err(EcError::FragmentCount);
        }
        let len = fragment_len(data.iter().copied())?;
        check_out(parity, usize::from(matrix.m), len)?;
        simd::dot(kernel, |i, j| matrix.coefficient(i, j), data, parity, len);
        Ok(())
    }

    /// Recovers the `k` data fragments from `k + m` slots, of which at least `k` are present. With every data fragment
    /// present they are returned unchanged (a healthy read needs no reconstruction, MVP §9 L609). Otherwise the first `k`
    /// present fragments are used; if their system is singular the call is refused ([`EcError::Singular`]). Allocates
    /// the output; the data path uses [`SoftwareEngine::reconstruct_into`], which copies nothing on a healthy read.
    pub fn reconstruct(
        &self,
        matrix: &ParityMatrix,
        fragments: &[Option<&[u8]>],
    ) -> Result<Vec<Vec<u8>>, EcError> {
        let k = usize::from(matrix.k);
        let len = check_fragments(matrix, fragments)?;
        let mut data = vec![vec![0u8; len]; k];
        let mut out: Vec<&mut [u8]> = data.iter_mut().map(Vec::as_mut_slice).collect();
        match self.reconstruct_into(matrix, fragments, &mut out)? {
            Reconstruction::DataPresent => Ok(fragments[..k]
                .iter()
                .flatten()
                .map(|b| b.to_vec())
                .collect()),
            Reconstruction::Rebuilt => Ok(data),
        }
    }

    /// Recovers the `k` data fragments into `out` (`k` caller-owned buffers of the fragment length) when a data
    /// fragment is missing, and reports [`Reconstruction::DataPresent`] without touching `out` when none is: the
    /// healthy read uses the stored fragments directly. Every count and length is checked before any write; a
    /// singular system is refused ([`EcError::Singular`]) and `out` holds nothing the caller may use. Runs on
    /// [`Kernel::active`].
    pub fn reconstruct_into(
        &self,
        matrix: &ParityMatrix,
        fragments: &[Option<&[u8]>],
        out: &mut [&mut [u8]],
    ) -> Result<Reconstruction, EcError> {
        self.reconstruct_into_with(Kernel::active(), matrix, fragments, out)
    }

    /// [`SoftwareEngine::reconstruct_into`] on the named kernel; a kernel this CPU lacks is refused
    /// ([`EcError::KernelUnavailable`]), never replaced.
    pub fn reconstruct_into_with(
        &self,
        kernel: Kernel,
        matrix: &ParityMatrix,
        fragments: &[Option<&[u8]>],
        out: &mut [&mut [u8]],
    ) -> Result<Reconstruction, EcError> {
        if !kernel.available() {
            return Err(EcError::KernelUnavailable(kernel));
        }
        let k = usize::from(matrix.k);
        let len = check_fragments(matrix, fragments)?;
        if fragments[..k].iter().all(Option::is_some) {
            return Ok(Reconstruction::DataPresent);
        }
        check_out(out, k, len)?;
        let chosen: Vec<(usize, &[u8])> = fragments
            .iter()
            .enumerate()
            .filter_map(|(i, f)| f.map(|b| (i, b)))
            .take(k)
            .collect();
        let system: Vec<Vec<u8>> = chosen
            .iter()
            .map(|(r, _)| matrix.generator_row(*r))
            .collect();
        // SEAM-16 INV-EXT-39: an unrecoverable pattern is an explicit refusal, never guessed bytes
        let inverse = invert(system).ok_or(EcError::Singular)?;
        let frags: Vec<&[u8]> = chosen.iter().map(|(_, f)| *f).collect();
        simd::dot(kernel, |j, t| inverse[j][t], &frags, out, len);
        Ok(Reconstruction::Rebuilt)
    }
}

/// Checks the `k + m` slots: the count, at least `k` present, and the present fragments' common length.
fn check_fragments(matrix: &ParityMatrix, fragments: &[Option<&[u8]>]) -> Result<usize, EcError> {
    let k = usize::from(matrix.k);
    if fragments.len() != k + usize::from(matrix.m) {
        return Err(EcError::FragmentCount);
    }
    let present = fragments.iter().filter(|f| f.is_some()).count();
    if present < k {
        return Err(EcError::TooFewFragments {
            present,
            k: matrix.k,
        });
    }
    fragment_len(fragments.iter().flatten().copied())
}

/// An engine a profile selected.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Engine {
    /// The software engine.
    Software(SoftwareEngine),
}

impl Engine {
    /// The choice this engine was selected by.
    pub fn choice(&self) -> EngineChoice {
        match self {
            Engine::Software(_) => EngineChoice::Software,
        }
    }

    /// [`SoftwareEngine::encode`]'s contract on the selected engine. Every engine must give byte-identical parity for
    /// the same field, matrix and data (SEAM-16 §3.32 R-J).
    pub fn encode(&self, matrix: &ParityMatrix, data: &[&[u8]]) -> Result<Vec<Vec<u8>>, EcError> {
        match self {
            Engine::Software(e) => e.encode(matrix, data),
        }
    }

    /// [`SoftwareEngine::reconstruct`]'s contract on the selected engine.
    pub fn reconstruct(
        &self,
        matrix: &ParityMatrix,
        fragments: &[Option<&[u8]>],
    ) -> Result<Vec<Vec<u8>>, EcError> {
        match self {
            Engine::Software(e) => e.reconstruct(matrix, fragments),
        }
    }

    /// [`SoftwareEngine::encode_into`]'s contract on the selected engine.
    pub fn encode_into(
        &self,
        matrix: &ParityMatrix,
        data: &[&[u8]],
        parity: &mut [&mut [u8]],
    ) -> Result<(), EcError> {
        match self {
            Engine::Software(e) => e.encode_into(matrix, data, parity),
        }
    }

    /// [`SoftwareEngine::reconstruct_into`]'s contract on the selected engine.
    pub fn reconstruct_into(
        &self,
        matrix: &ParityMatrix,
        fragments: &[Option<&[u8]>],
        out: &mut [&mut [u8]],
    ) -> Result<Reconstruction, EcError> {
        match self {
            Engine::Software(e) => e.reconstruct_into(matrix, fragments, out),
        }
    }
}

/// Selects the engine a provider profile names. `Doca` is refused in every build of this version: without feature
/// `doca` the engine is not compiled in, and with it SEAM-10's DOCA erasure coding is not yet qualified. A refusal is
/// never answered with the software engine.
pub fn select_engine(choice: EngineChoice) -> Result<Engine, EcError> {
    match choice {
        EngineChoice::Software => Ok(Engine::Software(SoftwareEngine)),
        // SEAM-16 INV-EXT-39: a selected engine that is missing fails explicitly, never a silent switch (R-J)
        // SEAM-04 OD-PF-14: when a DOCA engine is written, it may serve 0x8001 v1 only after its device parity equalled
        // the 0x8001 4+2 KAT (`tests/ct_pf_ec_8001_kat.rs`) byte for byte on that node (SEAM-04 owner ruling 21 Nov,
        // condition (c)); BF3 parity was TRANSPOSED for m >= 2 (row 50s09-r2), so until the kMatrixLayout row passes on
        // device parity DOCA serves no 0x8001 stripe, and otherwise DOCA gets its own scheme code at its qualification
        EngineChoice::Doca => Err(EcError::Unavailable(EngineChoice::Doca)),
    }
}
