//! CRC32C (Castagnoli, reflected polynomial 0x82F63B78) over value bytes.
//!
//! SEAM-03 OD-MD-17: the value CRC is kept on top of TiKV checksums (recommended default, D20). The algorithm follows
//! SEAM-04 OD-PF-02's default; a software table stands in until WP-M0-10 qualifies a hardware-accelerated crate on the
//! card. An integrity check only, never an identity (SEAM-04 §3.1).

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
    !update(!0, data)
}

fn update(mut c: u32, data: &[u8]) -> u32 {
    for b in data {
        let [lo, ..] = (c ^ u32::from(*b)).to_le_bytes();
        // a u8 index into a 256-entry table is always present
        c = TABLE.get(usize::from(lo)).copied().unwrap_or(0) ^ (c >> 8);
    }
    c
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    #[test]
    fn rfc3720_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
        assert_ne!(crc32c(b"123456788"), 0xE306_9283);
    }
}
