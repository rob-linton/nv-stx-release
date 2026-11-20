//! The record-compression seam (S4.8 task 3; SEAM-05 W3 "compress" and R6 "decode"): the trait through which a PUT
//! compresses and a GET decodes the records of a compressed bucket, with no codec provider in this crate. The provider
//! (CP-010, the software LZ4 codec) stays in nv-stx-storage behind its `provider-cp-010` feature, which implements the
//! trait and injects it, as the record sealer ([`super::seal::RecordSealer`]) and the parity coder are injected. A build
//! without it injects nothing, so a compressed bucket's PUT is refused and a compressed record is never read as raw
//! (SEAM-05 INV-IO-09, INV-IO-11).
//!
//! The representation a record carries is the one applied to it: a record the codec cannot shrink is written as
//! `compression = none` with stored bytes equal to logical bytes (SEAM-02 §3.11, SEAM-04 INV-PF-31), and a compressed
//! one under the codec's own tag with fewer stored bytes than logical bytes.

use nv_stx_types::repr::ReprTag;

/// What [`RecordCodec::encode`] did with one record's logical bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Encoded {
    /// The compressed payload, strictly shorter than the input, under the codec's [`RecordCodec::tag`].
    Compressed(Vec<u8>),
    /// Compression would not shrink the input: the record is written raw (`compression = none`).
    Incompressible,
}

/// Why a codec call failed. Every failure is explicit: nothing is written raw under a compressed tag, and nothing that
/// failed to decode is served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// The record's representation names a codec or form this codec does not decode.
    Unsupported,
    /// The stored bytes did not decode to exactly the record's logical length (malformed, truncated, trailing bytes or
    /// a failed frame checksum). An integrity failure: no byte is released.
    Malformed,
    /// The encoder failed.
    Encode,
}

/// Compresses record payloads for every PUT into a compressed bucket and decodes compressed records for every GET.
/// Stateless per call and shared by the host's sessions.
pub trait RecordCodec: Send + Sync {
    /// The compression tag this codec writes (SEAM-02 §3.11 compression family): what a compressed record carries.
    fn tag(&self) -> ReprTag;

    /// Compresses one record's logical bytes. [`Encoded::Compressed`] must be strictly shorter than `plain`.
    ///
    /// # Errors
    /// [`CodecError::Encode`]: the PUT fails, nothing of the record is written.
    fn encode(&self, plain: &[u8]) -> Result<Encoded, CodecError>;

    /// Decodes one record's whole stored bytes, written under compression tag `tag`, into `out`, whose length is the
    /// record's directory `logical_length` (the caller never sizes it from the stored stream). It must fill exactly
    /// `out`, or refuse; on a refusal `out` holds nothing the caller may use.
    ///
    /// # Errors
    /// [`CodecError::Unsupported`] for a tag this codec does not read; [`CodecError::Malformed`] for bytes that do not
    /// decode to exactly `out.len()` bytes.
    fn decode(&self, tag: ReprTag, stored: &[u8], out: &mut [u8]) -> Result<(), CodecError>;
}
