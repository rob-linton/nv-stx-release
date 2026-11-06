//! `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` chunk-signature chain (SEAM-07 §3.6.1). The caller (the fused `IngestHasher`,
//! CP-021 P1) hashes each chunk; this only steps the HMAC chain, so chunk hashing can run wherever the bytes are,
//! and the chain itself is cheap (one HMAC per chunk). No allocation per chunk.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;

use super::canonical::{EMPTY_SHA256_HEX, push_hex_lower};
use super::{AuthHeader, SigV4Error, VerifiedHeader, decode_hex32};

/// SHA-256 of the empty string: the hash of the zero-length final chunk.
pub const EMPTY_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// The chunk algorithm line of a chunk string to sign.
const CHUNK_ALGORITHM: &[u8] = b"AWS4-HMAC-SHA256-PAYLOAD\n";
/// The algorithm line of the trailer string to sign (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`).
const TRAILER_ALGORITHM: &[u8] = b"AWS4-HMAC-SHA256-TRAILER\n";

/// The chunk-signature chain of one streaming request, seeded by its verified header signature.
pub struct ChunkChain {
    key: hmac::Key,
    /// `<amz_date>\n<scope>\n`, shared by the chunk and trailer strings to sign
    date_scope: Vec<u8>,
    previous: [u8; 32],
    finished: bool,
    trailer_done: bool,
    sts: Vec<u8>,
}

impl core::fmt::Debug for ChunkChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChunkChain")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl ChunkChain {
    /// A chain for the request whose header `verified`/`auth` passed [`super::verify_header`] with `k_signing`.
    pub fn new(k_signing: &[u8; 32], verified: &VerifiedHeader, auth: &AuthHeader<'_>) -> Self {
        let mut date_scope = Vec::with_capacity(128);
        date_scope.extend_from_slice(&verified.amz_date);
        date_scope.push(b'\n');
        auth.scope_into(&mut date_scope);
        date_scope.push(b'\n');
        Self {
            // SEAM-15 OD-KEY-23: the HMAC key state lives in aws-lc's heap, outside any locked arena.
            key: hmac::Key::new(hmac::HMAC_SHA256, k_signing),
            date_scope,
            previous: verified.seed_signature,
            finished: false,
            trailer_done: false,
            sts: Vec::with_capacity(256),
        }
    }

    /// Verify the trailer signature of a `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` body, after the final chunk.
    /// `trailer_sha256` is the SHA-256 of the canonical trailing headers (each `name:value\n`), and
    /// `declared_signature` the `x-amz-trailer-signature` hex. The string to sign is
    /// `AWS4-HMAC-SHA256-TRAILER\n<amz_date>\n<scope>\n<previous signature>\n<hex(trailer_sha256)>`, where the previous
    /// signature is the final chunk's (SEAM-07 §3.6.1; the AWS SigV4 trailer form).
    ///
    /// # Errors
    /// [`SigV4Error::ChunkSignatureMismatch`] for a bad signature or malformed hex, before the final chunk verified, or
    /// a second trailer signature.
    pub fn step_trailer(
        &mut self,
        trailer_sha256: &[u8; 32],
        declared_signature: &[u8],
    ) -> Result<(), SigV4Error> {
        if !self.finished || self.trailer_done {
            return Err(SigV4Error::ChunkSignatureMismatch);
        }
        self.sts.clear();
        self.sts.extend_from_slice(TRAILER_ALGORITHM);
        self.sts.extend_from_slice(&self.date_scope);
        push_hex_lower(&self.previous, &mut self.sts);
        self.sts.push(b'\n');
        push_hex_lower(trailer_sha256, &mut self.sts);
        let declared =
            decode_hex32(declared_signature).ok_or(SigV4Error::ChunkSignatureMismatch)?;
        let tag = hmac::sign(&self.key, &self.sts);
        // SEAM-07 INV-S3-20: the trailer signature verifies before the body can complete
        verify_slices_are_equal(tag.as_ref(), &declared)
            .map_err(|_| SigV4Error::ChunkSignatureMismatch)?;
        self.previous = declared;
        self.trailer_done = true;
        Ok(())
    }

    /// Whether the trailer signature has verified.
    pub fn is_trailer_verified(&self) -> bool {
        self.trailer_done
    }

    /// Verify the next chunk. `chunk_len` is the chunk's size from its header (`ChunkStart.size`), `chunk_sha256` the
    /// SHA-256 of its data (`IngestHasher::end_chunk`), `declared_signature` the `chunk-signature=` hex. The chunk with
    /// `chunk_len == 0` is the final one, and nothing may follow it.
    ///
    /// # Errors
    /// [`SigV4Error::ChunkSignatureMismatch`] for a bad signature, malformed hex, a chunk after the final one, or a
    /// length and digest that disagree (`0` with a digest other than the empty-string hash, or a non-zero length with
    /// the empty-string hash). A correct hasher never produces that pair; the check is defence in depth.
    pub fn step(
        &mut self,
        chunk_len: u64,
        chunk_sha256: &[u8; 32],
        declared_signature: &[u8],
    ) -> Result<(), SigV4Error> {
        if self.finished {
            return Err(SigV4Error::ChunkSignatureMismatch);
        }
        let is_final = chunk_len == 0;
        if is_final != (chunk_sha256 == &EMPTY_SHA256) {
            return Err(SigV4Error::ChunkSignatureMismatch);
        }
        self.sts.clear();
        self.sts.extend_from_slice(CHUNK_ALGORITHM);
        self.sts.extend_from_slice(&self.date_scope);
        push_hex_lower(&self.previous, &mut self.sts);
        self.sts.push(b'\n');
        self.sts.extend_from_slice(EMPTY_SHA256_HEX);
        self.sts.push(b'\n');
        push_hex_lower(chunk_sha256, &mut self.sts);
        let declared =
            decode_hex32(declared_signature).ok_or(SigV4Error::ChunkSignatureMismatch)?;
        let tag = hmac::sign(&self.key, &self.sts);
        verify_slices_are_equal(tag.as_ref(), &declared)
            .map_err(|_| SigV4Error::ChunkSignatureMismatch)?;
        self.previous = declared;
        // finality depends on the length only (the digest was checked consistent above)
        self.finished = is_final;
        Ok(())
    }

    /// Whether the zero-length final chunk has verified.
    pub fn is_finished(&self) -> bool {
        self.finished
    }
}
