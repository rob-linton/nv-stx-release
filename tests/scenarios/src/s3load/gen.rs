//! Seeded, deterministic, unique-per-object data (D36 T1 pre-registration §4, `tests/benchmarks/d36-raw-s3/t1/`).
//!
//! Object `i` of a run with seed `s` is a pure function of `(s, i)` and the byte offset. Its 64-bit words come from
//! SplitMix64 over a key derived from all three, so any range can be produced without the bytes before it. Under
//! [`Content::Random`] (the default, the T1 workload) the data is incompressible; under `compressible:<ratio>` each
//! 4 KiB page keeps its first ⌈4096 / ratio⌉ bytes and zero-fills the tail. Bytes 0..8 are `s` and bytes 8..16 are
//! `i`, both little-endian, under every content, so no two objects of one run are equal, whatever the mixer does.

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

/// The page the compressible layout works in.
pub const PAGE: u64 = 4096;

/// What an object's bytes look like (`--content`; T2-delta, nv-stx6's request on #395).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Content {
    /// The SplitMix64 bytes: incompressible (the T1 workload).
    #[default]
    Random,
    /// In every 4 KiB page, the first ⌈4096 / ratio⌉ bytes are the SplitMix64 bytes at their absolute offsets and
    /// the rest are zero. The ratio is nominal (the zero fraction is 1 − 1/ratio); what a codec achieves is the
    /// server's stored-to-logical ratio. `ratio_milli` is the ratio × 1000, 1000..=256 000.
    Compressible { ratio_milli: u32 },
}

impl Content {
    /// The SplitMix64 bytes at the start of each page (`PAGE` for `Random`); at least 16, so bytes 0..16 (the seed
    /// and the index) always survive and objects stay unique.
    pub fn random_per_page(self) -> u64 {
        match self {
            Content::Random => PAGE,
            // `max(1)`: a hand-built ratio of 0 (FromStr refuses it) is not a division by zero
            Content::Compressible { ratio_milli } => (PAGE * 1000)
                .div_ceil(u64::from(ratio_milli.max(1)))
                .clamp(16, PAGE),
        }
    }
}

impl std::fmt::Display for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Content::Random => f.write_str("random"),
            Content::Compressible { ratio_milli } => {
                write!(
                    f,
                    "compressible:{}.{:03}",
                    ratio_milli / 1000,
                    ratio_milli % 1000
                )
            }
        }
    }
}

impl std::str::FromStr for Content {
    type Err = String;
    /// `random`, or `compressible:<ratio>` with a decimal ratio from 1 to 256 (at most 3 decimals).
    fn from_str(s: &str) -> Result<Self, String> {
        if s == "random" {
            return Ok(Content::Random);
        }
        let r = s
            .strip_prefix("compressible:")
            .ok_or_else(|| format!("content `{s}` is not random or compressible:<ratio>"))?;
        let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
        let (int, frac) = match r.split_once('.') {
            None => (r, ""),
            Some((i, f)) if f.len() <= 3 && digits(f) => (i, f),
            Some(_) => return Err(format!("ratio `{r}` is not a decimal number")),
        };
        if !digits(int) {
            return Err(format!("ratio `{r}` is not a decimal number"));
        }
        let milli = int
            .parse::<u64>()
            .ok()
            .and_then(|i| i.checked_mul(1000))
            .and_then(|i| i.checked_add(format!("{frac:0<3}").parse::<u64>().ok()?))
            .filter(|m| (1000..=256_000).contains(m))
            .ok_or_else(|| format!("ratio `{r}` must be from 1 to 256"))?;
        Ok(Content::Compressible {
            ratio_milli: milli as u32,
        })
    }
}

/// Fills `buf` with the bytes of object `i` under `content`, starting at byte `offset`. Random access holds: a byte
/// depends only on its absolute offset.
pub fn fill_as(content: Content, seed: u64, i: u64, offset: u64, buf: &mut [u8]) {
    fill(seed, i, offset, buf);
    let keep = content.random_per_page();
    if keep >= PAGE {
        return;
    }
    // byte-wise is not a bottleneck: PAGE is a power of two, and in release this runs at about the speed of `fill`
    // itself (7.2 against 5.5 GB/s per core on the x86_64 workstation, 2 November 2026)
    for (k, b) in buf.iter_mut().enumerate() {
        if (offset + k as u64) % PAGE >= keep {
            *b = 0;
        }
    }
}

/// Streams object `i` (`size` bytes) through `f` in blocks of at most `block` bytes.
pub fn stream(seed: u64, i: u64, size: u64, block: usize, f: impl FnMut(&[u8])) {
    stream_as(Content::Random, seed, i, size, block, f)
}

/// [`stream`] under `content`.
pub fn stream_as(
    content: Content,
    seed: u64,
    i: u64,
    size: u64,
    block: usize,
    mut f: impl FnMut(&[u8]),
) {
    let mut buf = vec![0u8; block.max(8)];
    let mut off = 0u64;
    while off < size {
        let n = (size - off).min(buf.len() as u64) as usize;
        fill_as(content, seed, i, off, &mut buf[..n]);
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
    md5_hex_as(Content::Random, seed, i, size)
}

/// [`md5_hex`] under `content`.
pub fn md5_hex_as(content: Content, seed: u64, i: u64, size: u64) -> String {
    use md5::Digest;
    let mut h = md5::Md5::new();
    stream_as(content, seed, i, size, 1 << 20, |b| h.update(b));
    hex(&h.finalize())
}

/// SHA-256 of object `i` (aws-lc-rs, the one crypto provider, INV-WS-10).
pub fn sha256(seed: u64, i: u64, size: u64) -> [u8; 32] {
    sha256_as(Content::Random, seed, i, size)
}

/// [`sha256`] under `content`.
pub fn sha256_as(content: Content, seed: u64, i: u64, size: u64) -> [u8; 32] {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    stream_as(content, seed, i, size, 1 << 20, |b| c.update(b));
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

    /// `Random` through the new path is byte-identical to the old one, so every existing caller is unchanged.
    #[test]
    fn random_content_is_the_old_bytes() {
        let (mut a, mut b) = (vec![0u8; 10_000], vec![0u8; 10_000]);
        fill(5, 9, 77, &mut a);
        fill_as(Content::Random, 5, 9, 77, &mut b);
        assert_eq!(a, b);
        assert_eq!(
            md5_hex(5, 9, 99_999),
            md5_hex_as(Content::Random, 5, 9, 99_999)
        );
    }

    /// The compressible layout, checked by a direct byte count (an oracle independent of `fill_as`): in every page
    /// the bytes from ⌈4096/ratio⌉ on are zero, the zero fraction is 1 − 1/ratio, bytes 0..16 are the seed and the
    /// index, and any offset and split give the same bytes (random access).
    #[test]
    fn compressible_content_layout_and_random_access() {
        let c: Content = "compressible:4".parse().unwrap();
        assert_eq!(c.random_per_page(), 1024);
        let size = 5 * PAGE as usize;
        let mut all = vec![0u8; size];
        fill_as(c, 7, 3, 0, &mut all);
        for p in 0..5 {
            let page = &all[p * 4096..(p + 1) * 4096];
            assert!(
                page[1024..].iter().all(|b| *b == 0),
                "tail of page {p} is zero"
            );
            assert!(
                page[..1024].iter().filter(|b| **b == 0).count() < 32,
                "head of page {p} is random"
            );
        }
        let zeros = all.iter().filter(|b| **b == 0).count() as f64 / size as f64;
        assert!((zeros - 0.75).abs() < 0.01, "zero fraction {zeros}");
        assert_eq!(&all[0..8], &7u64.to_le_bytes());
        assert_eq!(&all[8..16], &3u64.to_le_bytes());
        // each page's head is the SplitMix64 stream at its absolute offsets
        let mut rnd = vec![0u8; size];
        fill(7, 3, 0, &mut rnd);
        for p in 0..5 {
            assert_eq!(
                all[p * 4096..p * 4096 + 1024],
                rnd[p * 4096..p * 4096 + 1024],
                "head of page {p}"
            );
        }
        let mut mid = vec![0u8; 5000];
        fill_as(c, 7, 3, 3000, &mut mid);
        assert_eq!(mid, all[3000..8000]);
        let mut s = Vec::new();
        stream_as(c, 7, 3, size as u64, 777, |x| s.extend_from_slice(x));
        assert_eq!(s, all);
        // the digests follow the content: compressible and random objects differ
        assert_ne!(sha256_as(c, 7, 3, size as u64), sha256(7, 3, size as u64));
    }

    /// The head length at the edges of the ratio range: ratio 1 keeps whole pages, ratio 256 keeps exactly 16 bytes
    /// (the seed and the index), and a hand-built ratio of 0 or under 1 (FromStr refuses both) keeps whole pages
    /// instead of dividing by zero.
    #[test]
    fn the_head_length_is_bounded_at_both_ends() {
        let head = |r: &str| r.parse::<Content>().unwrap().random_per_page();
        assert_eq!(
            (
                head("compressible:1"),
                head("compressible:256"),
                head("compressible:3")
            ),
            (PAGE, 16, 1366)
        );
        assert_eq!(
            Content::Compressible { ratio_milli: 0 }.random_per_page(),
            PAGE
        );
        assert_eq!(
            Content::Compressible { ratio_milli: 500 }.random_per_page(),
            PAGE
        );
        let mut b = vec![0u8; 2 * PAGE as usize];
        fill_as("compressible:256".parse().unwrap(), 9, 10, 0, &mut b);
        assert!(b.iter().filter(|x| **x != 0).count() <= 32);
        assert_eq!(
            (&b[0..8], &b[8..16]),
            (&9u64.to_le_bytes()[..], &10u64.to_le_bytes()[..])
        );
        assert!(b[16..PAGE as usize].iter().all(|x| *x == 0));
    }

    #[test]
    fn content_parsing_refuses_what_it_cannot_honour() {
        assert_eq!("random".parse::<Content>(), Ok(Content::Random));
        assert_eq!(
            "compressible:1.5".parse::<Content>(),
            Ok(Content::Compressible { ratio_milli: 1500 })
        );
        assert_eq!(
            "compressible:256".parse::<Content>(),
            Ok(Content::Compressible {
                ratio_milli: 256_000
            })
        );
        assert_eq!(
            "compressible:2.25".parse::<Content>().unwrap().to_string(),
            "compressible:2.250"
        );
        for bad in [
            "compressible:0.5",
            "compressible:300",
            "compressible:abc",
            "compressible:",
            "compressible:1.2345",
            "compressible:1.",
            "compressible:.5",
            "compressible:1.5.0",
            "compressible:-2",
            "zstd",
            "",
        ] {
            assert!(bad.parse::<Content>().is_err(), "{bad}");
        }
    }
}
