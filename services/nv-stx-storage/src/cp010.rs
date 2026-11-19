//! S4.8 task 3 (slice A, the data path): CP-010 record compression on storage's data path (cargo feature
//! `provider-cp-010`, in `default` and `generic`; CP-010 is linked as an rlib, as CP-011 is, until OD-EXT-03 (SEAM-16)
//! selects a link mode).
//!
//! A PUT into a compressed bucket compresses every record before it is written, and a GET of a compressed record decodes
//! it before any byte leaves, through object-io's injection point ([`RecordCodec`]); object-io names no codec provider.
//! The codec is CP-010's software LZ4 (lz4_flex, `safe-decode`; no DOCA decoder, which CP-010 refuses until SEAM-10
//! OD-FFI-15 qualifies it). Records are written in the one form [`BUILTIN_CP010_CODEC`] names, `lz4` version 3 (frame
//! with block and content checksums: the content checksum checks the decoded bytes on top of the record's CRC-32C of
//! its stored bytes); the decoder reads versions 1 to 3. A record the codec cannot shrink is written raw, `none`.
//!
//! Fail closed (SEAM-05 INV-IO-09, INV-IO-11; SEAM-16 INV-EXT-39): a bucket whose compression selection is not the
//! built-in release and codec ([`BUILTIN_CP010_PROVIDER`], [`BUILTIN_CP010_CODEC`]), compression together with
//! encryption, an UploadPart into a compressed bucket, and a compressed PUT under an EC layout are each refused
//! `ERR_UNSUPPORTED` before any byte is written ([`codec_for`]). A build without this feature refuses a compressed
//! bucket's PUT (`ERR_FEATURE_NOT_INSTALLED`, `exec::route_put`) and holds no codec, so its GET refuses a compressed
//! record's representation; the store's registry refuses an LZ4 record's code ([`Cp010Repr`] is absent).
//! COPY and CreateMultipartUpload into a compressed bucket are refused by the lb (`pipeline/copy.rs`, `pipeline/mod.rs`).

use std::sync::Arc;

use nv_stx_cp_010_compression::{
    EncodedLen, Lz4Form, MAX_LOGICAL_LEN, SoftwareCodec, max_encoded_len,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::record::{ReprField, ReprRegistry};
use nv_stx_object_io::pipeline::codec::{CodecError, Encoded, RecordCodec};
use nv_stx_types::context::{EncryptionSummary, RequestContext};
use nv_stx_types::profile::{BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER, Selection};
use nv_stx_types::repr::{COMPRESSION_LZ4, ReprTag};

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// The one LZ4 form this build writes: [`BUILTIN_CP010_CODEC`]'s version (3, frame with block and content checksums).
fn write_form() -> Option<Lz4Form> {
    Lz4Form::from_compression_version(BUILTIN_CP010_CODEC.version)
}

/// The representation registry wrapper of a `provider-cp-010` build's pool stores: `inner` (CP-014's baseline, and
/// AES-256-GCM v1 in a `provider-cp-011` build) and `lz4` versions 1 to 3, so the store writes and reads compressed
/// records; any other codec stays `PF_FORMAT_UNSUPPORTED` (SEAM-04 INV-PF-04). Recovery opens the pools with it too.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Cp010Repr<R>(pub(crate) R);

impl<R: ReprRegistry> ReprRegistry for Cp010Repr<R> {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        self.0.accepts(field, code, version)
            || (field == ReprField::Compression
                && code == COMPRESSION_LZ4
                && Lz4Form::from_compression_version(version).is_some())
    }
}

/// CP-010's software LZ4 codec behind object-io's [`RecordCodec`]: writes [`BUILTIN_CP010_CODEC`], decodes `lz4` 1-3.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Cp010Codec;

impl RecordCodec for Cp010Codec {
    fn tag(&self) -> ReprTag {
        BUILTIN_CP010_CODEC
    }

    fn encode(&self, plain: &[u8]) -> Result<Encoded, CodecError> {
        let form = write_form().ok_or(CodecError::Encode)?;
        let need = max_encoded_len(form, plain.len()).ok_or(CodecError::Encode)?;
        let mut out = vec![0u8; need];
        match SoftwareCodec.encode_into(form, plain, &mut out) {
            Ok(EncodedLen::Compressed(n)) => {
                out.truncate(n);
                Ok(Encoded::Compressed(out))
            }
            Ok(EncodedLen::Incompressible) => Ok(Encoded::Incompressible),
            Err(e) => {
                tracing::warn!(error = %e, "storage: CP-010: a record did not encode; the PUT fails");
                Err(CodecError::Encode)
            }
        }
    }

    fn decode(&self, tag: ReprTag, stored: &[u8], out: &mut [u8]) -> Result<(), CodecError> {
        // SEAM-05 INV-IO-11: a record is decoded only by the codec and form its own tag names
        let form = (tag.code == COMPRESSION_LZ4)
            .then(|| Lz4Form::from_compression_version(tag.version))
            .flatten()
            .ok_or(CodecError::Unsupported)?;
        // the output is the directory's logical length, bounded by CP-010's limit before any decode
        if out.len() > MAX_LOGICAL_LEN {
            return Err(CodecError::Malformed);
        }
        SoftwareCodec.decode_into(form, stored, out).map_err(|e| {
            tracing::warn!(error = %e, "storage: CP-010: a compressed record did not decode; nothing is served");
            out.fill(0);
            CodecError::Malformed
        })
    }
}

/// The codec every GET decodes compressed records with (the host injects it once).
pub(crate) fn decoder() -> Arc<dyn RecordCodec> {
    Arc::new(Cp010Codec)
}

/// The codec of a PUT into `ctx`'s bucket: `None` for a bucket that selects no compression (no codec, the raw path),
/// `Some` for a whole-object PUT into a bucket whose selection is the built-in CP-010 release and codec.
///
/// # Errors
/// `ERR_UNSUPPORTED`, before anything is written, for a selection naming another provider or codec, compression
/// together with encryption, an UploadPart (`part`), or an EC layout on this node (`ec_layout`); never a raw write.
pub(crate) fn codec_for(
    ctx: &RequestContext,
    part: bool,
    ec_layout: bool,
) -> Result<Option<Arc<dyn RecordCodec>>, NvStxError> {
    let bucket = ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    let Selection::Selected(sel) = &bucket.compression else {
        return Ok(None);
    };
    // SEAM-16 INV-EXT-39: only the linked release writes; another provider or codec is refused, never substituted
    if sel.provider() != &BUILTIN_CP010_PROVIDER || sel.codec() != BUILTIN_CP010_CODEC {
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    // S4.8 task 3 scope: compression with encryption, multipart parts and EC layouts are not served
    if !matches!(bucket.encryption.mode, EncryptionSummary::None) || part || ec_layout {
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    Ok(Some(Arc::new(Cp010Codec)))
}

// the unit tests live in `cp010/tests.rs`, a child module (the pools scan admits no path attribute)
#[cfg(test)]
mod tests;
