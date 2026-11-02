//! CRC32C (Castagnoli, reflected polynomial 0x82F63B78).
//!
//! SEAM-04 OD-PF-02: CRC32C is the integrity checksum over the §3.8 ranges (recommended default, D20); a software
//! table stands in until WP-M0-10 qualifies a hardware-accelerated crate on the card. An integrity check only, never
//! a record identity, dedup key or proof of authenticity (§3.1, INV-PF-34).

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

/// CRC32C of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// Continues a CRC32C: `crc32c_append(crc32c(a), b) == crc32c(a ‖ b)`, so a checksum over several slices needs no
/// joined copy (the allocation-free paths of D36 WP-D0-15 S4a).
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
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
