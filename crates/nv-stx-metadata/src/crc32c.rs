//! CRC32C (Castagnoli, CRC-32/ISCSI: reflected polynomial 0x82F63B78, init and xorout 0xFFFFFFFF) over value bytes.
//!
//! SEAM-03 OD-MD-17: the value CRC is kept on top of TiKV checksums (recommended default, D20). The algorithm follows
//! SEAM-04 OD-PF-02's default. [`crc32c`] uses the `crc-fast` crate, as nv-stx-format does (D36 WP-D0-15), which
//! selects PCLMULQDQ/SSE4.2 on x86_64 and CRC/PMULL on aarch64 at run time. Every value encode and decode computes it,
//! so a lease miss, a PUT and every metadata read pay for it. The byte-at-a-time table loop it replaced is kept in
//! the tests as the oracle: the stored bytes are unchanged. An integrity check only, never an identity (SEAM-04 §3.1).

use crc_fast::CrcAlgorithm;

/// CRC32C of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    // CRC-32/ISCSI keeps its result in the low 32 bits
    u32::try_from(crc_fast::checksum(CrcAlgorithm::Crc32Iscsi, data) & 0xFFFF_FFFF).unwrap_or(0)
}

// test code: fixed-size buffers and table indexes, every bound checked by construction
#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::crc32c;
    use std::path::{Path, PathBuf};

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

    /// The byte-at-a-time table CRC this crate used before `crc-fast`, unchanged: the oracle.
    fn reference(data: &[u8]) -> u32 {
        let mut c = !0u32;
        for b in data {
            let [lo, ..] = (c ^ u32::from(*b)).to_le_bytes();
            c = TABLE[usize::from(lo)] ^ (c >> 8);
        }
        !c
    }

    #[test]
    fn rfc3720_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(reference(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
        assert_ne!(crc32c(b"123456788"), 0xE306_9283);
    }

    /// Every length 0..=4100 at every start offset 0..8, so each SIMD block size, tail and alignment is crossed.
    #[test]
    fn crc_fast_equals_the_table_crc_at_every_length_and_offset() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let buf: Vec<u8> = (0..4108)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect();
        for off in 0..8 {
            for len in 0..=4100 {
                let d = &buf[off..off + len];
                assert_eq!(crc32c(d), reference(d), "offset {off} length {len}");
            }
        }
        for d in [&[0u8; 4100][..], &[0xFF; 4100]] {
            assert_eq!(crc32c(d), reference(d));
        }
    }

    fn files(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                files(&p, out);
            } else {
                out.push(p);
            }
        }
    }

    /// The hex bytes of one fixture line: everything before a `#`, hex digits only.
    fn line_bytes(line: &str) -> Vec<u8> {
        let hex: Vec<u8> = line
            .split('#')
            .next()
            .unwrap_or("")
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .collect();
        hex.as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    /// The byte-identity KAT over the existing SEAM-03 fixtures: for every file under `schemas/records/md/fixtures`,
    /// the new CRC equals the table CRC over the raw file, over its decoded bytes and over each line's bytes; and each
    /// value-header fixture's stored CRC is still what the new CRC computes (wrong only where the case says so).
    #[test]
    fn crc_fast_is_byte_identical_over_the_md_fixtures() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/records/md/fixtures");
        let mut all = Vec::new();
        files(&root, &mut all);
        assert!(all.len() > 200, "fixtures found: {}", all.len());
        let mut lines = 0usize;
        for p in &all {
            let raw = std::fs::read(p).unwrap();
            assert_eq!(crc32c(&raw), reference(&raw), "{}", p.display());
            let text = String::from_utf8(raw).unwrap();
            let mut decoded = Vec::new();
            for l in text.lines() {
                let b = line_bytes(l);
                assert_eq!(crc32c(&b), reference(&b), "{}: {l}", p.display());
                decoded.extend_from_slice(&b);
                lines += 1;
            }
            assert_eq!(crc32c(&decoded), reference(&decoded), "{}", p.display());
        }
        assert!(lines > 1000, "fixture lines: {lines}");

        let mut checked = 0;
        for e in std::fs::read_dir(root.join("value-header/v1")).unwrap() {
            let p = e.unwrap().path();
            let text = std::fs::read_to_string(&p).unwrap();
            let v: Vec<u8> = text
                .lines()
                .filter(|l| !l.starts_with('#'))
                .flat_map(line_bytes)
                .collect();
            let (covered, stored) = v.split_at(v.len() - 4);
            let stored = u32::from_be_bytes(stored.try_into().unwrap());
            assert_eq!(crc32c(covered), reference(covered), "{}", p.display());
            let deliberately_wrong = p.file_name().unwrap() == "crc-mismatch.hex";
            assert_eq!(
                crc32c(covered) == stored,
                !deliberately_wrong,
                "{}",
                p.display()
            );
            checked += 1;
        }
        assert_eq!(checked, 5);
    }
}
