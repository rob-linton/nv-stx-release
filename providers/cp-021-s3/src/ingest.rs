//! The fused ingest hasher (WP-D0-16 plan §3.1, §3.2 step 4; §5.2 SHA-256 budget).
//!
//! The lb feeds each decoded sub-block of the body here once, while it is cache-resident.
//! - **The stream SHA-256** over the decoded payload in logical order is two things at once: the SEAM-08 §3.14
//!   permit digest (OD-RPC-12 / OD-TR-03 default) and, for a signed single-shot payload, the value compared with
//!   `x-amz-content-sha256`.
//! - **The stream CRC-32C** replaces it for an unsigned PutObject with no SHA-256 checksum whose session negotiated
//!   SEAM-08 bit 18 `permit.crc32c` ([`IngestHasher::crc32c`]): the permit digest is then alg 2. Nothing the client
//!   sent is compared with it; it binds the bytes the lb decoded to the ones storage receives.
//! - **For aws-chunked bodies, a per-chunk SHA-256** runs over the same sub-block: one memory pass, two compute
//!   passes. Lane nv-stx7's `sigv4::ChunkChain` takes each chunk hash from [`IngestHasher::end_chunk`].
//!
//! Per connection the hashing is serial. Throughput comes from flows across cores (plan §5.2). The per-window CRC-32C
//! is the window layer's (transport `WindowCrc`); MD5 waits for the product MD5 crate (SEAM-07 OD-S3-20).

use aws_lc_rs::digest::{Context, SHA256};
use crc_fast::{CrcAlgorithm, Digest};

/// One body's hashes.
pub struct IngestHasher {
    stream: Stream,
    chunk: Option<Context>,
    len: u64,
}

enum Stream {
    Sha(Context),
    Crc(Box<Digest>),
}

/// The stream digest of a finished body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamDigest {
    /// The SHA-256 of the decoded bytes.
    Sha256([u8; 32]),
    /// The CRC-32C of the decoded bytes (an [`IngestHasher::crc32c`] hasher).
    Crc32c(u32),
}

impl StreamDigest {
    /// The SHA-256, when the hasher took one.
    pub fn sha256(self) -> Option<[u8; 32]> {
        match self {
            Self::Sha256(d) => Some(d),
            Self::Crc32c(_) => None,
        }
    }
}

impl std::fmt::Debug for IngestHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IngestHasher")
            .field("crc32c", &matches!(self.stream, Stream::Crc(_)))
            .field("per_chunk", &self.chunk.is_some())
            .field("len", &self.len)
            .finish()
    }
}

impl IngestHasher {
    /// A hasher for one body. `per_chunk` for aws-chunked bodies, whose chunk signatures each need their chunk's hash.
    pub fn new(per_chunk: bool) -> Self {
        Self {
            stream: Stream::Sha(Context::new(&SHA256)),
            chunk: per_chunk.then(|| Context::new(&SHA256)),
            len: 0,
        }
    }

    /// A hasher whose stream digest is a running CRC-32C, never a SHA-256: only for a body with no signed digest and
    /// no signed chunks (the caller's SEAM-08 bit 18 rule), so it has no per-chunk hash either.
    pub fn crc32c() -> Self {
        Self {
            stream: Stream::Crc(Box::new(Digest::new(CrcAlgorithm::Crc32Iscsi))),
            chunk: None,
            len: 0,
        }
    }

    /// Absorb the next decoded bytes, in logical order.
    pub fn absorb(&mut self, data: &[u8]) {
        match &mut self.stream {
            Stream::Sha(c) => c.update(data),
            Stream::Crc(d) => d.update(data),
        }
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

    /// The stream digest and the number of decoded bytes.
    pub fn finish(self) -> (StreamDigest, u64) {
        let d = match self.stream {
            Stream::Sha(c) => {
                let d = c.finish();
                let mut out = [0u8; 32];
                out.copy_from_slice(d.as_ref());
                StreamDigest::Sha256(out)
            }
            // CRC-32/ISCSI keeps its result in the low 32 bits
            Stream::Crc(d) => {
                StreamDigest::Crc32c(u32::try_from(d.finalize() & 0xFFFF_FFFF).unwrap_or(0))
            }
        };
        (d, self.len)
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

    fn sha(d: StreamDigest) -> String {
        hex(&d.sha256().expect("a SHA-256 hasher"))
    }

    #[test]
    fn the_stream_digest_matches_the_published_vectors_in_any_split() {
        let h = IngestHasher::new(false);
        assert_eq!(sha(h.finish().0), EMPTY);
        for split in [&[3usize][..], &[1, 2], &[1, 1, 1], &[0, 3]] {
            let mut h = IngestHasher::new(false);
            let mut at = 0;
            for n in split {
                h.absorb(&b"abc"[at..at + n]);
                at += n;
            }
            let (d, len) = h.finish();
            assert_eq!(sha(d), ABC, "split {split:?}");
            assert_eq!(len, 3);
        }
    }

    /// The CRC-32C stream against the RFC 3720 check value, in any split, and never a SHA-256.
    #[test]
    fn the_crc32c_stream_matches_the_check_value_in_any_split() {
        assert_eq!(IngestHasher::crc32c().finish().0, StreamDigest::Crc32c(0));
        for split in [&[9usize][..], &[1, 8], &[4, 0, 5], &[3, 3, 3]] {
            let mut h = IngestHasher::crc32c();
            let mut at = 0;
            for n in split {
                h.absorb(&b"123456789"[at..at + n]);
                at += n;
            }
            let (d, len) = h.finish();
            assert_eq!(d, StreamDigest::Crc32c(0xE306_9283), "split {split:?}");
            assert_eq!(d.sha256(), None);
            assert_eq!(len, 9);
        }
        assert_eq!(IngestHasher::crc32c().end_chunk(), None);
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
        assert_eq!(sha(stream), ABC);
        assert_eq!(len, 3);
        // Without per-chunk mode there is no chunk hash.
        assert_eq!(IngestHasher::new(false).end_chunk(), None);
    }
}
