//! CRC32C (Castagnoli, CRC-32/ISCSI: reflected polynomial 0x82F63B78, init and xorout 0xFFFFFFFF).
//!
//! SEAM-04 OD-PF-02: CRC32C is the integrity checksum over the §3.8 ranges (recommended default, D20). [`crc32c`] and
//! [`crc32c_append`] use the `crc-fast` crate, which selects PCLMULQDQ/SSE4.2 on x86_64 and CRC/PMULL on aarch64 at
//! run time (D36 WP-D0-15: the media-rate gate of S5 needs a CRC far above the device rate; T0 measured crc-fast at
//! 51.7 GB/s x86_64 and 58.9 GB/s arm64 per core). The card qualification the OD row names is still open (R-A).
//!
//! [`crc32c_table`] is the byte-at-a-time reference these replaced: the implementation the golden fixtures were
//! verified with. It is kept as the independent oracle for the differential tests and the rate example, and is never
//! used on a hot path.
//!
//! An integrity check only, never a record identity, dedup key or proof of authenticity (§3.1, INV-PF-34).

use crc_fast::{CrcAlgorithm, Digest};

/// CRC32C of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// Continues a CRC32C: `crc32c_append(crc32c(a), b) == crc32c(a ‖ b)`, so a checksum over several slices needs no
/// joined copy (the allocation-free paths of D36 WP-D0-15 S4a).
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    // SEAM-04 OD-PF-02: CRC32C on the hardware path. A finalized CRC is the register XOR 0xFFFFFFFF, so continuing
    // from it starts the register at !crc (crc32c(&[]) = 0 gives the standard 0xFFFFFFFF init)
    let mut d = Digest::new_with_init_state(CrcAlgorithm::Crc32Iscsi, u64::from(!crc));
    d.update(data);
    // CRC-32/ISCSI keeps its register and result in the low 32 bits
    u32::try_from(d.finalize() & 0xFFFF_FFFF).unwrap_or(0)
}

// a const fn cannot call `get`; `i < 256` bounds every index and the cast, so neither can fail
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]
const fn table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i as usize] = c;
        i += 1;
    }
    t
}

static TABLE: [u32; 256] = table();

/// The byte-at-a-time reference CRC32C, continuing from `crc` like [`crc32c_append`]. The oracle for the
/// differential tests and the rate example only: about two orders of magnitude slower than [`crc32c`], never on a hot
/// path.
pub fn crc32c_table(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for b in data {
        let [lo, ..] = (c ^ u32::from(*b)).to_le_bytes();
        // a u8 index into a 256-entry table is always present
        c = TABLE.get(usize::from(lo)).copied().unwrap_or(0) ^ (c >> 8);
    }
    !c
}

/// The reflected CRC-32C polynomial.
const POLY: u32 = 0x82F6_3B78;

/// `a(x) · b(x) mod P(x)` over GF(2), in the reflected bit order of CRC-32C (bit 31 is `x^0`).
fn mul_mod_p(a: u32, mut b: u32) -> u32 {
    let mut p = 0u32;
    let mut m: u32 = 1 << 31;
    while m != 0 {
        if a & m != 0 {
            p ^= b;
        }
        b = if b & 1 == 1 { (b >> 1) ^ POLY } else { b >> 1 };
        m >>= 1;
    }
    p
}

/// `x^(8·n) mod P(x)`: the operator that shifts a CRC past `n` bytes.
fn x_pow_8n(mut n: u64) -> u32 {
    // x^1, squared three times: x^8, one byte
    let mut base: u32 = 1 << 30;
    for _ in 0..3 {
        base = mul_mod_p(base, base);
    }
    let mut p: u32 = 1 << 31;
    while n != 0 {
        if n & 1 == 1 {
            p = mul_mod_p(base, p);
        }
        base = mul_mod_p(base, base);
        n >>= 1;
    }
    p
}

/// `crc32c(a ‖ b)` from `crc32c(a)`, `crc32c(b)` and `b`'s length, without the bytes. CRC-32C's init equals its xorout,
/// so the combination is `crc1 · x^(8·len2) ⊕ crc2`.
pub fn crc32c_combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    mul_mod_p(x_pow_8n(len2), crc1) ^ crc2
}

/// `x^(8·len) mod P(x)`: the operator [`crc32c_combine_shifted`] applies for a `len`-byte second part. Computing it
/// costs about 40 GF(2) multiplies, so a caller combining many parts of the same length computes it once.
pub fn crc32c_shift(len: u64) -> u32 {
    x_pow_8n(len)
}

/// [`crc32c_combine`] with the second part's shift precomputed by [`crc32c_shift`]: one GF(2) multiply.
pub fn crc32c_combine_shifted(crc1: u32, crc2: u32, shift: u32) -> u32 {
    mul_mod_p(shift, crc1) ^ crc2
}

/// The CRC-32C of a `total_len`-byte payload from its block table: `crcs` are the CRCs of its `block_size` blocks in
/// order, the last one possibly short. `None` when the table does not tile `[0, total_len)` exactly: a zero block
/// size, or a count other than `total_len.div_ceil(block_size)`. No payload byte is read; the cost is one GF(2)
/// multiply per block.
pub fn crc32c_of_blocks(crcs: &[u32], block_size: u64, total_len: u64) -> Option<u32> {
    if block_size == 0 {
        return None;
    }
    let n = total_len.div_ceil(block_size);
    if u64::try_from(crcs.len()).ok()? != n {
        return None;
    }
    let Some((last, full)) = crcs.split_last() else {
        // an empty payload has no blocks, and its CRC is crc32c(&[])
        return Some(0);
    };
    let last_len = total_len.checked_sub(block_size.checked_mul(n.checked_sub(1)?)?)?;
    let shift = x_pow_8n(block_size);
    let mut acc = 0u32;
    for c in full {
        acc = mul_mod_p(shift, acc) ^ c;
    }
    Some(mul_mod_p(x_pow_8n(last_len), acc) ^ last)
}

#[cfg(test)]
mod tests {
    /// The combine against a full pass and against crc-fast's own combine: lengths 1..=3×block+1 (single-block,
    /// exact multiples and a short last block), a 4 KiB block over a 1 MiB + 7 payload, and every non-tiling table
    /// refused.
    #[test]
    fn crc_of_blocks_equals_a_full_pass() {
        let data: Vec<u8> = (0u32..(1 << 20) + 7)
            .map(|i| u8::try_from(i.wrapping_mul(2_654_435_761) >> 24).unwrap_or(0))
            .collect();
        let blocks = |d: &[u8], bs: usize| d.chunks(bs).map(super::crc32c).collect::<Vec<u32>>();
        for bs in [1usize, 7, 16, 64] {
            for len in 0..=3 * bs + 1 {
                let d = data.get(..len).unwrap_or(&[]);
                let crcs = blocks(d, bs);
                let bs64 = u64::try_from(bs).unwrap_or(0);
                let len64 = u64::try_from(len).unwrap_or(0);
                assert_eq!(
                    super::crc32c_of_blocks(&crcs, bs64, len64),
                    Some(super::crc32c(d)),
                    "bs {bs} len {len}"
                );
                // a table that does not tile the payload is refused: one entry too many or too few
                let mut more = crcs.clone();
                more.push(0);
                assert_eq!(super::crc32c_of_blocks(&more, bs64, len64), None);
                if !crcs.is_empty() {
                    assert_eq!(
                        super::crc32c_of_blocks(crcs.get(1..).unwrap_or(&[]), bs64, len64),
                        None
                    );
                }
            }
        }
        let crcs = blocks(&data, 4096);
        let total = u64::try_from(data.len()).unwrap_or(0);
        assert_eq!(
            super::crc32c_of_blocks(&crcs, 4096, total),
            Some(super::crc32c(&data))
        );
        assert_eq!(super::crc32c_of_blocks(&crcs, 0, total), None);
        // a wrong CRC anywhere changes the result
        let mut bad = crcs.clone();
        if let Some(c) = bad.get_mut(100) {
            *c ^= 1;
        }
        assert_ne!(
            super::crc32c_of_blocks(&bad, 4096, total),
            Some(super::crc32c(&data))
        );
        // the independent oracle: crc-fast's own combine
        let (a, b) = data.split_at(12_345);
        let want = crc_fast::checksum_combine(
            crc_fast::CrcAlgorithm::Crc32Iscsi,
            u64::from(super::crc32c(a)),
            u64::from(super::crc32c(b)),
            u64::try_from(b.len()).unwrap_or(0),
        );
        assert_eq!(
            u64::from(super::crc32c_combine(
                super::crc32c(a),
                super::crc32c(b),
                u64::try_from(b.len()).unwrap_or(0)
            )),
            want
        );
        // appending nothing leaves the CRC unchanged
        assert_eq!(
            super::crc32c_combine(super::crc32c(a), super::crc32c(b""), 0),
            super::crc32c(a)
        );
    }

    /// The precomputed shift gives the combine, against a full pass, for the lengths a seal pass uses (4 KiB
    /// multiples, a short tail, 0).
    #[test]
    fn combine_with_a_precomputed_shift_equals_a_full_pass() {
        let data: Vec<u8> = (0u32..300_000)
            .map(|i| u8::try_from(i.wrapping_mul(2_654_435_761) >> 24).unwrap_or(0))
            .collect();
        for split in [0usize, 1, 4096, 61_440, 65_536, 123_457] {
            let (a, b) = data.split_at(split);
            let shift = super::crc32c_shift(u64::try_from(b.len()).unwrap_or(0));
            assert_eq!(
                super::crc32c_combine_shifted(super::crc32c(a), super::crc32c(b), shift),
                super::crc32c(&data),
                "split {split}"
            );
        }
        // a wrong shift (one byte short) is detected
        let (a, b) = data.split_at(4096);
        let short = super::crc32c_shift(u64::try_from(b.len().saturating_sub(1)).unwrap_or(0));
        assert_ne!(
            super::crc32c_combine_shifted(super::crc32c(a), super::crc32c(b), short),
            super::crc32c(&data)
        );
    }

    #[test]
    fn rfc3720_check_value() {
        assert_eq!(super::crc32c(b"123456789"), 0xE306_9283);
        assert_ne!(super::crc32c(b"123456788"), 0xE306_9283);
        assert_eq!(super::crc32c_table(0, b"123456789"), 0xE306_9283);
    }

    #[test]
    fn append_equals_one_shot() {
        let a = super::crc32c(b"12345");
        assert_eq!(super::crc32c_append(a, b"6789"), 0xE306_9283);
        assert_eq!(
            super::crc32c_append(super::crc32c(b""), b"123456789"),
            0xE306_9283
        );
        assert_ne!(super::crc32c_append(a, b"6788"), 0xE306_9283);
    }
}
