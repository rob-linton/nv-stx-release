//! `shamir-gf256-v1`: Shamir secret sharing of the 32-byte ARR over GF(2^8) (SEAM-22 §3.6, §3.14).
//!
//! * Field: GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11B, FIPS 197 §4.2), the recommended default
//!   of SEAM-22 OD-KMS-26 (still open).
//! * Byte-wise: each secret byte is coefficient 0 of its own random polynomial of degree k-1; share `x` is the officer
//!   index 1..=n; `y[b] = f_b(x)` by Horner's rule; a share is `x u8 ‖ y[32]` (33 bytes).
//! * Parameters: production `2 ≤ k ≤ n ≤ 16` and `n ≥ 3`; `k = n = 1` only in the colocated development profile.
//!
//! **Review status: awaiting the independent M0 review required by SEAM-22 §3.6 and OD-KMS-04.** No real share exists
//! in M0 and no service uses this module yet. Constant-time design: no lookup tables; multiplication is a fixed
//! eight-round shift-and-xor with masks derived from operand bits (no secret-dependent branch or index); inversion is
//! a fixed exponentiation `a^254` (only of the public x values); Lagrange coefficients depend only on the public x
//! values. Secret-bearing buffers (`y`, coefficients, the result) are zeroized on drop.

use core::fmt;

use aws_lc_rs::rand::SecureRandom;
use zeroize::{Zeroize, Zeroizing};

/// Secret length (the ARR is 32 bytes).
pub const SECRET_LEN: usize = 32;
/// Encoded share length: `x u8 ‖ y[32]`.
pub const SHARE_LEN: usize = 1 + SECRET_LEN;
/// Largest share count `n` and largest share x.
pub const MAX_SHARES: u8 = 16;

// SEAM-22 OD-KMS-26: GF(2^8) multiplication modulo the AES polynomial 0x11B, constant time.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & carry);
        b >>= 1;
    }
    p
}

/// Multiplicative inverse `a^254` (and 0 for 0). Used only on public x values.
fn gf_inv(a: u8) -> u8 {
    // 254 = 0b1111_1110: fixed square-and-multiply sequence.
    let mut result = 1u8;
    let mut base = a;
    let mut e = 254u8;
    while e != 0 {
        if e & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    result
}

/// Sharing parameters (threshold `k`, share count `n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShamirParams {
    k: u8,
    n: u8,
}

impl ShamirParams {
    /// Production parameters: `2 ≤ k ≤ n ≤ 16` and `n ≥ 3` (SEAM-22 §3.6; INV-KMS-41 term 3).
    pub fn production(k: u8, n: u8) -> Result<Self, ShamirError> {
        // SEAM-22 INV-KMS-41: ARR needs several officers in production.
        if k < 2 || n < 3 || k > n || n > MAX_SHARES {
            return Err(ShamirError::BadParameters);
        }
        Ok(ShamirParams { k, n })
    }

    /// The colocated development profile's single share (`k = n = 1`, SEAM-22 §3.22).
    pub const fn development() -> Self {
        ShamirParams { k: 1, n: 1 }
    }

    /// Threshold.
    pub const fn k(self) -> u8 {
        self.k
    }

    /// Share count.
    pub const fn n(self) -> u8 {
        self.n
    }
}

/// One share: `x` in 1..=16 and `y[32]`. Not `Clone`; `Debug` never shows `y`; `y` is zeroized on drop.
pub struct Share {
    x: u8,
    y: Zeroizing<[u8; SECRET_LEN]>,
}

impl Share {
    /// The share's x coordinate (the officer index).
    pub const fn x(&self) -> u8 {
        self.x
    }

    /// Decodes `x u8 ‖ y[32]`; rejects a wrong length and `x` outside 1..=16.
    pub fn decode(bytes: &[u8]) -> Result<Share, ShamirError> {
        let (&x, y) = bytes.split_first().ok_or(ShamirError::MalformedShare)?;
        if bytes.len() != SHARE_LEN || x == 0 || x > MAX_SHARES {
            return Err(ShamirError::MalformedShare);
        }
        let mut out = Zeroizing::new([0u8; SECRET_LEN]);
        out.copy_from_slice(y);
        Ok(Share { x, y: out })
    }

    /// Encodes `x u8 ‖ y[32]` into a buffer that is zeroized on drop.
    pub fn encode(&self) -> Zeroizing<[u8; SHARE_LEN]> {
        let mut out = Zeroizing::new([0u8; SHARE_LEN]);
        let (first, rest) = out.split_at_mut(1);
        if let Some(b) = first.first_mut() {
            *b = self.x;
        }
        rest.copy_from_slice(self.y.as_slice());
        out
    }
}

impl fmt::Debug for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-13: share bytes are never printed or logged.
        f.debug_struct("Share")
            .field("x", &self.x)
            .field("y", &"<redacted>")
            .finish()
    }
}

// SEAM-18 INV-TEL-07: an officer share has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for Share {}

/// Errors. None carries share or secret bytes; attributions carry only public x values.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShamirError {
    /// Parameters outside the allowed range.
    BadParameters,
    /// A share is not `x u8 ‖ y[32]` with `x` in 1..=16.
    MalformedShare,
    /// Fewer than `k` distinct shares.
    Insufficient {
        /// Distinct shares received.
        distinct: usize,
        /// Threshold.
        k: u8,
    },
    /// Two shares carry the same x with different y; neither is chosen.
    ConflictingShare(u8),
    /// The reconstruction failed its commitment and no subset of the shares passes (with exactly `k` shares the bad
    /// one cannot be named).
    CommitmentMismatch,
    /// The random generator failed.
    Rng,
}

impl fmt::Display for ShamirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShamirError::BadParameters => f.write_str("shamir-gf256-v1: bad parameters"),
            ShamirError::MalformedShare => f.write_str("shamir-gf256-v1: malformed share"),
            ShamirError::Insufficient { distinct, k } => {
                write!(
                    f,
                    "shamir-gf256-v1: {distinct} distinct share(s), {k} needed"
                )
            }
            ShamirError::ConflictingShare(x) => {
                write!(f, "shamir-gf256-v1: conflicting shares for x = {x}")
            }
            ShamirError::CommitmentMismatch => {
                f.write_str("shamir-gf256-v1: reconstruction does not match the commitment")
            }
            ShamirError::Rng => f.write_str("shamir-gf256-v1: random generator failure"),
        }
    }
}

impl std::error::Error for ShamirError {}

/// Evaluates the byte-wise polynomials with coefficient 0 = `secret` and coefficients 1..k-1 = `coeffs` at
/// x = 1..=n (Horner's rule).
fn eval_shares(secret: &[u8; SECRET_LEN], coeffs: &[[u8; SECRET_LEN]], n: u8) -> Vec<Share> {
    (1..=n)
        .map(|x| {
            let mut y = Zeroizing::new([0u8; SECRET_LEN]);
            for (b, out) in y.iter_mut().enumerate() {
                let mut acc = 0u8;
                for c in coeffs.iter().rev() {
                    acc = gf_mul(acc, x) ^ c.get(b).copied().unwrap_or(0);
                }
                *out = gf_mul(acc, x) ^ secret.get(b).copied().unwrap_or(0);
            }
            Share { x, y }
        })
        .collect()
}

/// Splits `secret` into `n` shares with threshold `k`, drawing the coefficients from `rng` (the OS-backed
/// `aws_lc_rs::rand::SystemRandom` in production).
pub fn split(
    secret: &[u8; SECRET_LEN],
    params: ShamirParams,
    rng: &dyn SecureRandom,
) -> Result<Vec<Share>, ShamirError> {
    let degree = usize::from(params.k.saturating_sub(1));
    let mut coeffs: Zeroizing<Vec<[u8; SECRET_LEN]>> =
        Zeroizing::new(vec![[0u8; SECRET_LEN]; degree]);
    for c in coeffs.iter_mut() {
        rng.fill(c).map_err(|_| ShamirError::Rng)?;
    }
    Ok(eval_shares(secret, &coeffs, params.n))
}

/// Distinct shares in submission order: exact duplicates ignored, conflicting duplicates refused.
fn distinct(shares: &[Share]) -> Result<Vec<&Share>, ShamirError> {
    let mut out: Vec<&Share> = Vec::with_capacity(shares.len());
    for s in shares {
        match out.iter().find(|d| d.x == s.x) {
            Some(d) if d.y.as_slice() == s.y.as_slice() => {}
            Some(_) => return Err(ShamirError::ConflictingShare(s.x)),
            None => out.push(s),
        }
    }
    Ok(out)
}

/// Lagrange interpolation at 0 over exactly the given shares.
fn interpolate(shares: &[&Share]) -> Zeroizing<[u8; SECRET_LEN]> {
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    for (i, si) in shares.iter().enumerate() {
        // l_i(0) = prod_{j != i} x_j / (x_i - x_j); subtraction is xor in GF(2^8). x values are public.
        let mut li = 1u8;
        for (j, sj) in shares.iter().enumerate() {
            if i != j {
                li = gf_mul(li, gf_mul(sj.x, gf_inv(si.x ^ sj.x)));
            }
        }
        for (out, y) in secret.iter_mut().zip(si.y.iter()) {
            *out ^= gf_mul(li, *y);
        }
    }
    secret
}

/// Reconstructs the secret from the first `k` distinct shares. Exact duplicates are ignored; the same x with a
/// different y is [`ShamirError::ConflictingShare`]; fewer than `k` distinct shares is
/// [`ShamirError::Insufficient`]. The result is not checked: use [`combine_verified`] with the commitment.
pub fn combine(shares: &[Share], k: u8) -> Result<Zeroizing<[u8; SECRET_LEN]>, ShamirError> {
    if k == 0 || k > MAX_SHARES {
        return Err(ShamirError::BadParameters);
    }
    let d = distinct(shares)?;
    let need = usize::from(k);
    let first = d.get(..need).ok_or(ShamirError::Insufficient {
        distinct: d.len(),
        k,
    })?;
    Ok(interpolate(first))
}

/// A verified reconstruction.
pub struct Combined {
    /// The secret, zeroized on drop.
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
    /// x values of submitted shares that took part in no passing subset (attributed as wrong).
    pub rejected: Vec<u8>,
}

impl fmt::Debug for Combined {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Combined")
            .field("secret", &"<redacted>")
            .field("rejected", &self.rejected)
            .finish()
    }
}

// SEAM-18 INV-TEL-07: the recombined secret has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for Combined {}

/// Every k-subset of `0..m` as index vectors (m ≤ 16, so at most C(16, 8) = 12870 subsets).
fn subsets(m: usize, k: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut idx: Vec<usize> = (0..k).collect();
    if k == 0 || k > m {
        return out;
    }
    loop {
        out.push(idx.clone());
        // advance to the next combination in lexicographic order
        let mut i = k;
        loop {
            if i == 0 {
                return out;
            }
            i -= 1;
            let limit = m - k + i;
            if idx.get(i).copied().unwrap_or(limit) < limit {
                break;
            }
        }
        if let Some(v) = idx.get_mut(i) {
            *v += 1;
        }
        let base = idx.get(i).copied().unwrap_or(0);
        for (off, slot) in idx.iter_mut().enumerate().skip(i + 1) {
            *slot = base + (off - i);
        }
    }
}

/// Reconstructs and checks the result with `check` (the commitment comparison). On a mismatch with more than `k`
/// distinct shares, tries every k-subset (SEAM-22 §3.14 "try subsets to name the bad share"): a passing subset gives
/// the secret, and shares that appear in no passing subset are returned in [`Combined::rejected`]. With exactly `k`
/// shares a mismatch is [`ShamirError::CommitmentMismatch`], with no attribution.
pub fn combine_verified(
    shares: &[Share],
    k: u8,
    check: impl Fn(&[u8; SECRET_LEN]) -> bool,
) -> Result<Combined, ShamirError> {
    let first = combine(shares, k)?;
    let d = distinct(shares)?;
    if check(&first) {
        return Ok(Combined {
            secret: first,
            rejected: Vec::new(),
        });
    }
    drop(first);
    let need = usize::from(k);
    if d.len() <= need {
        return Err(ShamirError::CommitmentMismatch);
    }
    let mut good: Option<Zeroizing<[u8; SECRET_LEN]>> = None;
    let mut used = vec![false; d.len()];
    for subset in subsets(d.len(), need) {
        let pick: Vec<&Share> = subset.iter().filter_map(|&i| d.get(i).copied()).collect();
        let mut candidate = interpolate(&pick);
        if check(&candidate) {
            for &i in &subset {
                if let Some(u) = used.get_mut(i) {
                    *u = true;
                }
            }
            if good.is_none() {
                good = Some(candidate);
            } else {
                candidate.zeroize();
            }
        }
    }
    let secret = good.ok_or(ShamirError::CommitmentMismatch)?;
    let rejected = d
        .iter()
        .zip(&used)
        .filter(|(_, u)| !**u)
        .map(|(s, _)| s.x)
        .collect();
    Ok(Combined { secret, rejected })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_field_laws() {
        // FIPS 197 §4.2 worked example: {57} • {83} = {c1}.
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        // FIPS 197 §4.2.1: {57} • {13} = {fe}.
        assert_eq!(gf_mul(0x57, 0x13), 0xFE);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "inverse of {a:#04x}");
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(a, 0), 0);
        }
        for a in [0u8, 1, 2, 0x53, 0x80, 0xFF] {
            for b in 0..=255u8 {
                for c in [0u8, 3, 0xCA, 0xFF] {
                    assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
                }
                assert_eq!(gf_mul(a, b), gf_mul(b, a));
            }
        }
    }

    #[test]
    fn subsets_enumerate_all_combinations() {
        assert_eq!(subsets(4, 2).len(), 6);
        assert_eq!(subsets(16, 8).len(), 12870);
        assert_eq!(subsets(3, 3), vec![vec![0, 1, 2]]);
        assert!(subsets(2, 3).is_empty());
    }

    /// Parses `tests/vectors/shamir-gf256-v1.txt` (written by `tools/fixture-ref/kms_ref.py`).
    #[test]
    fn shamir_matches_reference() {
        let text = include_str!("../../tests/vectors/shamir-gf256-v1.txt");
        let hex = |v: &str| -> Vec<u8> {
            (0..v.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&v[i..i + 2], 16).expect("hex"))
                .collect()
        };
        let mut cases = 0;
        let mut fields = std::collections::BTreeMap::new();
        let run = |f: &std::collections::BTreeMap<String, String>| {
            let k: u8 = f["k"].parse().expect("k");
            let n: u8 = f["n"].parse().expect("n");
            let secret: [u8; 32] = hex(&f["secret"]).try_into().expect("secret");
            let coeffs: Vec<[u8; 32]> = hex(&f["coefficients"])
                .chunks(32)
                .map(|c| c.try_into().expect("32"))
                .collect();
            assert_eq!(coeffs.len(), usize::from(k) - 1);
            let shares = eval_shares(&secret, &coeffs, n);
            let want: Vec<Vec<u8>> = f["shares"].split(',').map(hex).collect();
            assert_eq!(shares.len(), want.len());
            for (s, w) in shares.iter().zip(&want) {
                assert_eq!(s.encode().as_slice(), w.as_slice(), "share x={}", s.x);
            }
            // The reference shares, decoded, combine to the reference secret from the last k shares.
            let decoded: Vec<Share> = want
                .iter()
                .map(|w| Share::decode(w).expect("decode"))
                .collect();
            let tail = decoded.split_at(decoded.len() - usize::from(k)).1;
            let tail: Vec<Share> = tail
                .iter()
                .map(|s| Share::decode(&s.encode()[..]).expect("re"))
                .collect();
            assert_eq!(
                combine(&tail, k).expect("combine").as_slice(),
                secret.as_slice()
            );
        };
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                if !fields.is_empty() {
                    run(&fields);
                    cases += 1;
                    fields.clear();
                }
                continue;
            }
            let (k, v) = line.split_once('=').expect("key=value");
            fields.insert(k.to_string(), v.to_string());
        }
        if !fields.is_empty() {
            run(&fields);
            cases += 1;
        }
        assert!(cases >= 3, "vector file has {cases} cases");
    }
}
