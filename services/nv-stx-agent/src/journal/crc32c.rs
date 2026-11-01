//! CRC-32C (Castagnoli), the checksum of the NVJ1 frame header and payload (SEAM-19 §3.20).
//!
//! Table-driven, reflected polynomial `0x82F63B78`, initial value and final XOR `0xFFFF_FFFF`. A local
//! implementation keeps the core-only agent free of a new third-party crate (SEAM-01 §3.14: `crc32c` is classified
//! only as a bench dev-dependency); the known-answer vectors of RFC 3720 Appendix B.4 below are its oracle.

const POLY: u32 = 0x82F6_3B78;

// Evaluated at compile time with loop bounds i < 256 and k < 8: an out-of-range index or overflow would fail the
// build, never a run.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
const fn table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        // i < 256, so the cast cannot truncate
        #[allow(clippy::cast_possible_truncation)]
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static TABLE: [u32; 256] = table();

/// CRC-32C of `data`.
pub(crate) fn crc32c(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        // the index is masked to 0..=255, so the table lookup never misses
        let idx = ((c ^ u32::from(b)) & 0xFF) as usize;
        c = TABLE.get(idx).copied().unwrap_or(0) ^ (c >> 8);
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    /// RFC 3720 Appendix B.4 and the common check value: an independent oracle for the table.
    #[test]
    fn rfc3720_known_answers() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        let inc: Vec<u8> = (0u8..32).collect();
        assert_eq!(crc32c(&inc), 0x46DD_794E);
        assert_eq!(crc32c(b""), 0);
    }
}
