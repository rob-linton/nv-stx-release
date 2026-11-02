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

#[cfg(test)]
mod tests {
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
