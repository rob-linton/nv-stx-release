//! The fused ingest hasher (WP-D0-16 plan §3.1, §3.2 step 4; §5.2 SHA-256 budget).
//!
//! The lb feeds each decoded sub-block of the body here once, while it is cache-resident.
//! - **The stream SHA-256** over the decoded payload in logical order is two things at once: the SEAM-08 §3.14
//!   permit digest (OD-RPC-12 / OD-TR-03 default) and, for a signed single-shot payload, the value compared with
//!   `x-amz-content-sha256`.
//! - **For aws-chunked bodies, a per-chunk SHA-256** runs over the same sub-block: one memory pass, two compute
//!   passes. Lane nv-stx7's `sigv4::ChunkChain` takes each chunk hash from [`IngestHasher::end_chunk`].
//!
//! Per connection the hashing is serial. Throughput comes from flows across cores (plan §5.2). CRC-32C is the window
//! layer's (transport `WindowCrc`); MD5 waits for the product MD5 crate (SEAM-07 OD-S3-20).

use aws_lc_rs::digest::{Context, SHA256};

/// One body's hashes.
pub struct IngestHasher {
    stream: Context,
    chunk: Option<Context>,
    len: u64,
}

impl std::fmt::Debug for IngestHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IngestHasher")
            .field("per_chunk", &self.chunk.is_some())
            .field("len", &self.len)
            .finish()
    }
}

impl IngestHasher {
    /// A hasher for one body. `per_chunk` for aws-chunked bodies, whose chunk signatures each need their chunk's hash.
    pub fn new(per_chunk: bool) -> Self {
        Self {
            stream: Context::new(&SHA256),
            chunk: per_chunk.then(|| Context::new(&SHA256)),
            len: 0,
        }
    }

    /// Absorb the next decoded bytes, in logical order.
    pub fn absorb(&mut self, data: &[u8]) {
        self.stream.update(data);
        if let Some(c) = self.chunk.as_mut() {
            c.update(data);
        }
        self.len = self
            .len
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
    }

    /// The current chunk is complete: its SHA-256, and a fresh state for the next chunk. `None` when not per-chunk.
    pub fn end_chunk(&mut self) -> Option<[u8; 32]> {
        let done = self.chunk.replace(Context::new(&SHA256))?;
        done.finish().as_ref().try_into().ok()
    }

    /// The stream SHA-256 and the number of decoded bytes.
    pub fn finish(self) -> ([u8; 32], u64) {
        let d = self.stream.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        (out, self.len)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // FIPS 180-2 / NIST CSRC example values: an oracle independent of aws-lc-rs.
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn the_stream_digest_matches_the_published_vectors_in_any_split() {
        let h = IngestHasher::new(false);
        assert_eq!(hex(&h.finish().0), EMPTY);
        for split in [&[3usize][..], &[1, 2], &[1, 1, 1], &[0, 3]] {
            let mut h = IngestHasher::new(false);
            let mut at = 0;
            for n in split {
                h.absorb(&b"abc"[at..at + n]);
                at += n;
            }
            let (d, len) = h.finish();
            assert_eq!(hex(&d), ABC, "split {split:?}");
            assert_eq!(len, 3);
        }
    }

    #[test]
    fn per_chunk_hashes_equal_separate_hashes_and_the_stream_covers_all() {
        let mut h = IngestHasher::new(true);
        h.absorb(b"a");
        h.absorb(b"bc");
        let first = h.end_chunk().unwrap();
        assert_eq!(hex(&first), ABC);
        // The empty final chunk of aws-chunked hashes the empty string.
        let last = h.end_chunk().unwrap();
        assert_eq!(hex(&last), EMPTY);
        let (stream, len) = h.finish();
        assert_eq!(hex(&stream), ABC);
        assert_eq!(len, 3);
        // Without per-chunk mode there is no chunk hash.
        assert_eq!(IngestHasher::new(false).end_chunk(), None);
    }
}
