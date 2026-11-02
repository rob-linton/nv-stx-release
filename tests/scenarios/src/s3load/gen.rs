//! Seeded, deterministic, unique-per-object data (D36 T1 pre-registration §4, `tests/benchmarks/d36-raw-s3/t1/`).
//!
//! Object `i` of a run with seed `s` is a pure function of `(s, i)` and the byte offset. Its 64-bit words come from
//! SplitMix64 over a key derived from all three, so any range can be produced without the bytes before it, and the
//! data is incompressible. Bytes 0..8 are `s` and bytes 8..16 are `i`, both little-endian, so no two objects of one
//! run are equal, whatever the mixer does.

/// The object key for index `i` of a run with `seed`: `d36/<seed>/<i, 10 digits>`.
pub fn key(seed: u64, i: u64) -> String {
    format!("d36/{seed}/{i:010}")
}

/// Parses a [`key`] back into `(seed, i)`; `None` for anything else.
pub fn parse_key(k: &str) -> Option<(u64, u64)> {
    let rest = k.strip_prefix("d36/")?;
    let (s, i) = rest.split_once('/')?;
    if i.len() != 10 || !i.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((s.parse().ok()?, i.parse().ok()?))
}

fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The 8-byte word `w` of object `i`.
fn word(seed: u64, i: u64, w: u64) -> [u8; 8] {
    match w {
        0 => seed.to_le_bytes(),
        1 => i.to_le_bytes(),
        _ => mix(mix(seed ^ 0x6a09_e667_f3bc_c908) ^ mix(i ^ 0xbb67_ae85_84ca_a73b) ^ w)
            .to_le_bytes(),
    }
}

/// Fills `buf` with the bytes of object `i` starting at byte `offset`.
pub fn fill(seed: u64, i: u64, offset: u64, buf: &mut [u8]) {
    let mut pos = offset;
    let mut k = 0usize;
    while k < buf.len() {
        let w = word(seed, i, pos / 8);
        let start = (pos % 8) as usize;
        let n = (8 - start).min(buf.len() - k);
        buf[k..k + n].copy_from_slice(&w[start..start + n]);
        k += n;
        pos += n as u64;
    }
}

/// Streams object `i` (`size` bytes) through `f` in blocks of at most `block` bytes.
pub fn stream(seed: u64, i: u64, size: u64, block: usize, mut f: impl FnMut(&[u8])) {
    let mut buf = vec![0u8; block.max(8)];
    let mut off = 0u64;
    while off < size {
        let n = (size - off).min(buf.len() as u64) as usize;
        fill(seed, i, off, &mut buf[..n]);
        f(&buf[..n]);
        off += n as u64;
    }
}

/// Lower-case hex of `b`.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The S3 single-PUT ETag body (lower-case hex MD5 of the logical bytes; SEAM-07 §3.11), without quotes.
pub fn md5_hex(seed: u64, i: u64, size: u64) -> String {
    use md5::Digest;
    let mut h = md5::Md5::new();
    stream(seed, i, size, 1 << 20, |b| h.update(b));
    hex(&h.finalize())
}

/// SHA-256 of object `i` (aws-lc-rs, the one crypto provider, INV-WS-10).
pub fn sha256(seed: u64, i: u64, size: u64) -> [u8; 32] {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    stream(seed, i, size, 1 << 20, |b| c.update(b));
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_random_access_and_unique() {
        let mut a = vec![0u8; 1000];
        let mut b = vec![0u8; 1000];
        fill(7, 3, 0, &mut a);
        fill(7, 3, 0, &mut b);
        assert_eq!(a, b, "deterministic");
        // a range produced alone equals the same range of the whole object (random access)
        let mut mid = vec![0u8; 101];
        fill(7, 3, 333, &mut mid);
        assert_eq!(mid, a[333..434]);
        // the header bytes name the seed and the object, so objects differ
        assert_eq!(&a[0..8], &7u64.to_le_bytes());
        assert_eq!(&a[8..16], &3u64.to_le_bytes());
        let mut c = vec![0u8; 1000];
        fill(7, 4, 0, &mut c);
        assert_ne!(a, c);
        let mut d = vec![0u8; 1000];
        fill(8, 3, 0, &mut d);
        assert_ne!(a, d);
        // streamed blocks reassemble the object
        let mut s = Vec::new();
        stream(7, 3, 1000, 64, |x| s.extend_from_slice(x));
        assert_eq!(s, a);
    }

    #[test]
    fn keys_round_trip_and_refuse_others() {
        assert_eq!(key(20261110, 42), "d36/20261110/0000000042");
        assert_eq!(parse_key("d36/20261110/0000000042"), Some((20261110, 42)));
        for bad in [
            "d36/1/42",
            "x/1/0000000042",
            "d36/a/0000000042",
            "d36/1/000000004x",
            "d36/1",
        ] {
            assert_eq!(parse_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn digests_match_independent_computation() {
        let mut all = vec![0u8; 3 << 20];
        fill(1, 2, 0, &mut all);
        use md5::Digest;
        assert_eq!(
            md5_hex(1, 2, all.len() as u64),
            hex(&md5::Md5::digest(&all))
        );
        assert_eq!(
            sha256(1, 2, all.len() as u64).as_slice(),
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &all).as_ref()
        );
        // a known MD5 vector, independent of this module: md5("") and md5("abc")
        assert_eq!(
            hex(&md5::Md5::digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hex(&md5::Md5::digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
    }
}
