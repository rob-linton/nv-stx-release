//! `nv-stx-cp-010-compression`: CP-010, record compression (SEAM-16 §3.20.1 `CodecProvider`, §3.32 split).
//!
//! The record-level LZ4 codec of D35 item 3b. The **software codec** runs on every node, generic host or BlueField:
//! BF3 has no hardware compression, so compression is always on the CPU cores (SEAM-10 "No hardware compression on
//! BF3; LZ4 compression is budgeted on Arm CPU", [ARCH] MVP §2 L70, §10 L635). A **DOCA decoder** is selected only
//! explicitly, never falls back to the software decoder (SEAM-16 §3.32, XO ruling R-J), and exists only with Cargo
//! feature `doca` (OD-EXT-31 (a)), so a generic-host build carries no NVIDIA crate and refuses it. With the feature it
//! is selected only over a device CP-015 lends ([`select_decoder_with_device`]), decodes the LZ4 block form only, and
//! releases no device byte before it is verified against a CPU decode of the same record ([`VerifiedDeviceDecoder`];
//! SEAM-10 owner's ruling on OD-FFI-15, S4.8 task 2). Without a lent device, `select_decoder(Doca)` is refused.
//!
//! **Both LZ4 forms, never a default.** A record's form is carried by its `compression_version` (`ReprTag.version`) under
//! code `0x0102 lz4`, and SEAM-02 §3.11 (0.11) fixes each version in full: **1** LZ4 block; **2** LZ4 frame, FLG `0x68`,
//! BD `0x40`, no checksums; **3** as 2 with block and content checksums, FLG `0x7C`. Any other version, or a frame whose
//! descriptor differs from its version's, is refused. Every call names an [`Lz4Form`]; this crate picks no default.
//! The DOCA decoder takes version 1 (block) only, by the SEAM-10 owner's ruling on OD-FFI-15 (whether the device
//! decodes it correctly is proved per record by the verifier, and qualified on the card); the software decoder reads
//! all three.
//!
//! Frame form parameters are explicit and recorded in the golden vectors, because OD-FFI-15's DOCA answer may depend on
//! them (whether DOCA's `lz4_stream` task is the LZ4 frame format is itself unconfirmed, SEAM-10's owner): 64 KiB
//! maximum blocks, independent blocks, content size in the header, no dictionary, and either no checksums
//! ([`FrameChecks::None`]) or block and content checksums ([`FrameChecks::BlockAndContent`]). The card run can then pick
//! the variant DOCA accepts without regenerating anything.
//!
//! **Writing LZ4 records.** Since SEAM-02 0.11 the versions are registry text, so a record may be written in any of the
//! three forms, with the version [`Lz4Form::compression_version`] gives. No provider wiring stores records yet; when it
//! does, it records exactly that version and never one the registry does not list.
//!
//! Interchangeable, not byte-identical (SEAM-16 §3.32): an LZ4 stream may differ between encoders and still decode the
//! same. The golden vectors (`schemas/records/fixtures/ext/cp-010/`, `tools/fixture-ref/cp010_ref.py`) prove it both
//! ways against liblz4: this codec decodes liblz4's output, and liblz4 decodes this codec's output.
//!
//! The codec reads untrusted on-disk bytes. lz4_flex is built with `safe-encode` and `safe-decode`, under which it is
//! `#![forbid(unsafe_code)]` and its decoder checks every bound; the output is limited to the record's
//! `logical_length` and never above [`MAX_LOGICAL_LEN`].
#![forbid(unsafe_code)]

// SEAM-01 OD-WS-04: declared link-mode "cdylib" (default (b)); the export shim crate nv-stx-provider-abi is
// created only when SEAM-16 OD-EXT-03 selects cdylib, so no service depends on this crate yet.

use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

use lz4_flex::frame::{BlockMode, BlockSize, FrameDecoder, FrameEncoder, FrameInfo};

// The DOCA engine adapter, only with feature `doca` (its crate, nv-stx-nvidia, is linked only then).
#[cfg(feature = "doca")]
mod doca;
// The device-output verifier: pure Rust, in every build, so its rules are tested off card with a fake device.
mod verified;

#[cfg(feature = "doca")]
pub use doca::DocaLz4Device;
pub use verified::{DeviceFault, Lz4BlockDevice, VerifiedDeviceDecoder};

/// The largest logical (uncompressed) record length the decoder accepts: SEAM-04 §3.22's `max_record_payload` upper
/// bound (16 MiB). A record's payload never exceeds it, so a larger `logical_length` is refused before any allocation.
pub const MAX_LOGICAL_LEN: usize = 16 << 20;

/// The LZ4 form of a record, named by every call; a record's `compression_version` names it (SEAM-02 §3.11, 0.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lz4Form {
    /// The LZ4 block format (no header, no checksum).
    Block,
    /// The LZ4 frame format: 64 KiB independent blocks, content size in the header, no dictionary, these checksums.
    Frame(FrameChecks),
}

/// The checksums of the frame form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameChecks {
    /// No block checksum, no content checksum.
    None,
    /// A checksum per block and one for the whole content.
    BlockAndContent,
}

impl Lz4Form {
    /// The form a record's `compression_version` names under code `0x0102 lz4` (SEAM-02 §3.11, 0.11): 1 = block, 2 =
    /// frame without checksums, 3 = frame with block and content checksums; 0 and every other value name no form and
    /// the record is refused. `tests/cp010_golden_vectors.rs` holds this to `schemas/records/dm/representation-codes.v1.json`.
    pub fn from_compression_version(version: u16) -> Option<Lz4Form> {
        match version {
            1 => Some(Lz4Form::Block),
            2 => Some(Lz4Form::Frame(FrameChecks::None)),
            3 => Some(Lz4Form::Frame(FrameChecks::BlockAndContent)),
            _ => None,
        }
    }

    /// The `compression_version` of this form (SEAM-02 §3.11, 0.11; the inverse of [`Lz4Form::from_compression_version`]).
    pub fn compression_version(self) -> u16 {
        match self {
            Lz4Form::Block => 1,
            Lz4Form::Frame(FrameChecks::None) => 2,
            Lz4Form::Frame(FrameChecks::BlockAndContent) => 3,
        }
    }
}

/// Which decoder a provider profile selects. Selection is always explicit (SEAM-16 §3.32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecoderChoice {
    /// lz4_flex on the CPU cores, on any node.
    Software,
    /// DOCA Compress decompression on a BlueField (SEAM-10 `DOCA_COMPRESS`).
    Doca,
}

/// What encoding produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Encoded {
    /// The compressed payload, strictly shorter than the input.
    Compressed(Vec<u8>),
    /// Compression would not shrink the input: the record is stored with `compression = none` (SEAM-04 INV-PF-31).
    Incompressible,
}

/// Why a codec operation failed. Every failure is explicit; nothing falls back to raw bytes or another decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodecError {
    /// The selected decoder is not available in this build or on this node. The provider surfaces it as SEAM-16
    /// `EXT_PROVIDER_UNAVAILABLE` (§3.32 R-J; registered when the provider wiring first raises it).
    Unavailable(DecoderChoice),
    /// The record's `logical_length` is above [`MAX_LOGICAL_LEN`].
    LogicalLengthTooLarge(usize),
    /// The compressed bytes are malformed, decode to another length than `logical_length`, carry trailing bytes or fail
    /// a frame checksum. No bytes are returned.
    Malformed,
    /// The encoder failed (frame form only; I/O into a `Vec` does not fail in practice).
    Encode,
    /// A caller-supplied output buffer is shorter than the call needs ([`max_encoded_len`] for encoding, exactly the
    /// logical length for decoding); nothing was written that the caller may use.
    OutputTooSmall { need: usize, have: usize },
    /// The device decoder's output was refused: a device error or timeout, an output length other than the record's,
    /// or bytes that differ from the CPU decode of the same record. Nothing was written to the caller's buffer.
    DeviceRefused,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::Unavailable(d) => write!(f, "the {d:?} CP-010 decoder is not available"),
            CodecError::LogicalLengthTooLarge(n) => {
                write!(f, "logical length {n} exceeds {MAX_LOGICAL_LEN}")
            }
            CodecError::Malformed => write!(f, "malformed LZ4 record payload"),
            CodecError::Encode => write!(f, "LZ4 encoding failed"),
            CodecError::OutputTooSmall { need, have } => {
                write!(f, "output buffer of {have} bytes, {need} needed")
            }
            CodecError::DeviceRefused => {
                f.write_str("the device decoder's output failed verification")
            }
        }
    }
}

impl std::error::Error for CodecError {}

fn frame_info(checks: FrameChecks, len: usize) -> FrameInfo {
    let both = checks == FrameChecks::BlockAndContent;
    let mut fi = FrameInfo::new();
    fi.block_size = BlockSize::Max64KB;
    fi.block_mode = BlockMode::Independent;
    fi.block_checksums = both;
    fi.content_checksum = both;
    fi.content_size = u64::try_from(len).ok();
    fi
}

/// The largest encoding of `len` input bytes in `form`: the output buffer [`SoftwareCodec::encode_into`] needs.
/// Block: lz4_flex's bound. Frame: the 19-byte maximum header, then per 64 KiB block a 4-byte size, the block stored
/// uncompressed in the worst case (LZ4 frames keep a block raw when it does not shrink) and a 4-byte block checksum,
/// then the 4-byte end mark and a 4-byte content checksum. `None` on overflow.
pub fn max_encoded_len(form: Lz4Form, len: usize) -> Option<usize> {
    match form {
        Lz4Form::Block => Some(lz4_flex::block::get_maximum_output_size(len)),
        Lz4Form::Frame(_) => {
            let blocks = len.div_ceil(64 << 10).max(1);
            blocks.checked_mul(8)?.checked_add(len)?.checked_add(19 + 8)
        }
    }
}

/// What [`SoftwareCodec::encode_into`] wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodedLen {
    /// The first `n` bytes of the output buffer hold the compressed payload, strictly shorter than the input.
    Compressed(usize),
    /// Compression would not shrink the input: store the record with `compression = none` (SEAM-04 INV-PF-31). The
    /// output buffer holds nothing the caller may use.
    Incompressible,
}

/// The software LZ4 codec (lz4_flex).
///
/// It holds no state and no per-object registration: a caller selects it once per plan and calls it per record or
/// per batch (SEAM-16 INV-EXT-41). The `_into` calls write into caller-owned buffers (for example from a reusable
/// pool). The block form allocates nothing per record when the caller also owns the compressor's hash table
/// ([`EncodeScratch`], through [`SoftwareCodec::encode_into_with`]; D36 counting-allocator test
/// `tests/scenarios/tests/d36_provider_alloc.rs`); [`SoftwareCodec::encode_into`] builds a fresh table on every call
/// (one allocation of the table, about 16 KiB). Block decoding allocates nothing. The frame forms allocate inside
/// lz4_flex's frame encoder and decoder, which the counting-allocator test and the provider-cost benchmark report
/// rather than hide.
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareCodec;

/// The block compressor's hash table, owned by the caller and reused across records (one per worker thread), so a
/// block encode allocates nothing per record. It holds no record data between calls: lz4_flex clears it at the start
/// of every compression, so one record's bytes never influence another's output.
///
/// It keeps both of lz4_flex's tables and picks one by input length exactly as `lz4_flex::block::compress_into` does
/// (16-bit entries below `u16::MAX` bytes, 32-bit otherwise), so the compressed bytes are identical to that call's
/// and the committed software blobs keep matching.
pub struct EncodeScratch {
    small: lz4_flex::block::CompressTable,
    large: lz4_flex::block::CompressTable,
}

impl std::fmt::Debug for EncodeScratch {
    // lz4_flex's tables are not Debug, and their contents are only hash slots
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodeScratch { .. }")
    }
}

impl EncodeScratch {
    /// Both tables, allocated once here and never again.
    pub fn new() -> Self {
        Self {
            small: lz4_flex::block::CompressTable::small(),
            large: lz4_flex::block::CompressTable::large(),
        }
    }

    fn table_for(&mut self, len: usize) -> &mut lz4_flex::block::CompressTable {
        if len < usize::from(u16::MAX) {
            &mut self.small
        } else {
            &mut self.large
        }
    }
}

impl Default for EncodeScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftwareCodec {
    /// Compresses one record payload in the given form. Returns [`Encoded::Incompressible`] when the output would not
    /// be strictly shorter than the input; the caller then stores the record uncompressed. Allocates the output; the
    /// data path uses [`SoftwareCodec::encode_into`].
    pub fn encode(&self, form: Lz4Form, plaintext: &[u8]) -> Result<Encoded, CodecError> {
        let need = max_encoded_len(form, plaintext.len()).ok_or(CodecError::Encode)?;
        let mut out = vec![0u8; need];
        match self.encode_into(form, plaintext, &mut out)? {
            EncodedLen::Compressed(n) => {
                out.truncate(n);
                Ok(Encoded::Compressed(out))
            }
            EncodedLen::Incompressible => Ok(Encoded::Incompressible),
        }
    }

    /// Compresses one record payload into `out`, which must hold at least [`max_encoded_len`] bytes. No copy of the
    /// input is made. It builds a fresh block hash table per call; the data path holds an [`EncodeScratch`] and calls
    /// [`SoftwareCodec::encode_into_with`], which allocates nothing in the block form.
    pub fn encode_into(
        &self,
        form: Lz4Form,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<EncodedLen, CodecError> {
        self.encode_into_with(form, plaintext, out, &mut EncodeScratch::new())
    }

    /// [`SoftwareCodec::encode_into`] with the caller's reusable block hash table: the block form allocates nothing
    /// per record. The output bytes are identical to [`SoftwareCodec::encode_into`]'s (the table is cleared first).
    pub fn encode_into_with(
        &self,
        form: Lz4Form,
        plaintext: &[u8],
        out: &mut [u8],
        scratch: &mut EncodeScratch,
    ) -> Result<EncodedLen, CodecError> {
        let need = max_encoded_len(form, plaintext.len()).ok_or(CodecError::Encode)?;
        if out.len() < need {
            return Err(CodecError::OutputTooSmall {
                need,
                have: out.len(),
            });
        }
        let n = match form {
            Lz4Form::Block => {
                let table = scratch.table_for(plaintext.len());
                lz4_flex::block::compress_into_with_table(plaintext, out, table)
                    .map_err(|_| CodecError::Encode)?
            }
            Lz4Form::Frame(checks) => {
                let mut enc = FrameEncoder::with_frame_info(
                    frame_info(checks, plaintext.len()),
                    std::io::Cursor::new(out),
                );
                enc.write_all(plaintext).map_err(|_| CodecError::Encode)?;
                let cursor = enc.finish().map_err(|_| CodecError::Encode)?;
                usize::try_from(cursor.position()).map_err(|_| CodecError::Encode)?
            }
        };
        // SEAM-04 INV-PF-31: the representation records what was applied; no larger "compressed" payload is stored
        if n >= plaintext.len() {
            return Ok(EncodedLen::Incompressible);
        }
        Ok(EncodedLen::Compressed(n))
    }

    /// Decompresses one record payload to exactly `logical_len` bytes, or refuses it. Allocates the output; the data
    /// path uses [`SoftwareCodec::decode_into`].
    pub fn decode(
        &self,
        form: Lz4Form,
        compressed: &[u8],
        logical_len: usize,
    ) -> Result<Vec<u8>, CodecError> {
        if logical_len > MAX_LOGICAL_LEN {
            return Err(CodecError::LogicalLengthTooLarge(logical_len));
        }
        let mut out = vec![0u8; logical_len];
        self.decode_into(form, compressed, &mut out)?;
        Ok(out)
    }

    /// Decompresses one record payload into `out`, whose length is the record's `logical_length`: it must decode to
    /// exactly that many bytes, or it is refused. On a refusal `out` holds nothing the caller may use.
    pub fn decode_into(
        &self,
        form: Lz4Form,
        compressed: &[u8],
        out: &mut [u8],
    ) -> Result<(), CodecError> {
        let logical_len = out.len();
        if logical_len > MAX_LOGICAL_LEN {
            return Err(CodecError::LogicalLengthTooLarge(logical_len));
        }
        match form {
            Lz4Form::Block => {
                let n = lz4_flex::block::decompress_into(compressed, out)
                    .map_err(|_| CodecError::Malformed)?;
                if n != logical_len {
                    return Err(CodecError::Malformed);
                }
                Ok(())
            }
            Lz4Form::Frame(checks) => {
                // each frame form is fixed in full (SEAM-02 §3.11, 0.11): a descriptor other than this form's
                // is refused, never accepted as "a valid frame". lz4_flex 0.14 also accepts a frame whose end mark is
                // cut short; a truncated frame is malformed, so the structure is checked first, from the frame format
                if !frame_descriptor_matches(compressed, checks) || !frame_ends_exactly(compressed)
                {
                    return Err(CodecError::Malformed);
                }
                // exactly `logical_len` bytes, then end of stream: one more read must return nothing, which is also
                // where a content checksum is verified when the frame has one
                let mut dec = FrameDecoder::new(compressed);
                dec.read_exact(out).map_err(|_| CodecError::Malformed)?;
                let mut extra = [0u8; 1];
                match dec.read(&mut extra) {
                    Ok(0) => Ok(()),
                    _ => Err(CodecError::Malformed),
                }
            }
        }
    }
}

/// Whether the frame descriptor is exactly the one `checks` names: FLG = version 01, independent blocks, block checksum
/// as named, content size present, content checksum as named, reserved 0, no dictionary ID; BD = 64 KiB maximum blocks
/// (code 4), reserved bits 0 (LZ4 frame format, FLG and BD bytes).
fn frame_descriptor_matches(c: &[u8], checks: FrameChecks) -> bool {
    let both = checks == FrameChecks::BlockAndContent;
    let flg: u8 = 0b0100_0000
        | 0b0010_0000
        | if both { 0b0001_0000 } else { 0 }
        | 0b0000_1000
        | if both { 0b0000_0100 } else { 0 };
    c.get(4) == Some(&flg) && c.get(5) == Some(&0x40)
}

/// Walks one LZ4 frame by the frame format (magic, FLG, BD, optional content size and dictionary ID, header checksum,
/// then size-prefixed blocks with optional block checksums, the zero end mark and an optional content checksum) and
/// says whether it ends exactly at the end of `c`. It checks structure only; lz4_flex decodes and verifies checksums.
fn frame_ends_exactly(c: &[u8]) -> bool {
    const MAGIC: [u8; 4] = [0x04, 0x22, 0x4d, 0x18];
    if c.get(..4) != Some(&MAGIC[..]) {
        return false;
    }
    let Some(&flg) = c.get(4) else {
        return false;
    };
    let block_checksum = flg & 0x10 != 0;
    let content_checksum = flg & 0x04 != 0;
    // magic, FLG, BD, then content size (8) and dictionary ID (4) when flagged, then the header checksum byte
    let mut pos: usize =
        6 + if flg & 0x08 != 0 { 8 } else { 0 } + if flg & 0x01 != 0 { 4 } else { 0 } + 1;
    loop {
        let Some(word) = pos.checked_add(4).and_then(|end| c.get(pos..end)) else {
            return false;
        };
        let word = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        pos += 4;
        if word == 0 {
            break; // the end mark
        }
        let size = (word & 0x7fff_ffff) as usize;
        if size == 0 {
            return false; // an empty block with the uncompressed bit is not an end mark
        }
        let step = size + if block_checksum { 4 } else { 0 };
        match pos.checked_add(step) {
            Some(p) => pos = p,
            None => return false,
        }
    }
    if content_checksum {
        pos += 4;
    }
    pos == c.len()
}

/// A decoder a profile selected.
// Copy only without feature `doca`: the DOCA decoder holds the lent device.
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "doca"), derive(Copy))]
#[non_exhaustive]
pub enum Decoder {
    /// The software decoder.
    Software(SoftwareCodec),
    /// The DOCA decoder over a lent device, every output verified before release (feature `doca`).
    #[cfg(feature = "doca")]
    Doca(VerifiedDeviceDecoder),
}

/// The locator a refusal log names when the caller of [`Decoder::decode_into`] gave none.
const NO_LOCATOR: &str = "(none given: Decoder::decode_into)";

impl Decoder {
    /// The choice this decoder was selected by.
    pub fn choice(&self) -> DecoderChoice {
        match self {
            Decoder::Software(_) => DecoderChoice::Software,
            #[cfg(feature = "doca")]
            Decoder::Doca(_) => DecoderChoice::Doca,
        }
    }

    /// Decompresses one record payload with the selected decoder: the same contract as [`SoftwareCodec::decode`].
    /// Every decoder decodes every encoder's records of the named form to the same plaintext (SEAM-16 §3.32 R-J);
    /// encoder outputs need not be byte-identical. The DOCA decoder refuses the frame forms.
    pub fn decode(
        &self,
        form: Lz4Form,
        compressed: &[u8],
        logical_len: usize,
    ) -> Result<Vec<u8>, CodecError> {
        match self {
            Decoder::Software(c) => c.decode(form, compressed, logical_len),
            #[cfg(feature = "doca")]
            Decoder::Doca(_) => {
                if logical_len > MAX_LOGICAL_LEN {
                    return Err(CodecError::LogicalLengthTooLarge(logical_len));
                }
                let mut out = vec![0u8; logical_len];
                self.decode_into(form, compressed, &mut out)?;
                Ok(out)
            }
        }
    }

    /// [`SoftwareCodec::decode_into`]'s contract on the selected decoder; a refusal log names no locator (use
    /// [`Decoder::decode_into_at`]).
    pub fn decode_into(
        &self,
        form: Lz4Form,
        compressed: &[u8],
        out: &mut [u8],
    ) -> Result<(), CodecError> {
        self.decode_into_at(form, compressed, out, &NO_LOCATOR)
    }

    /// [`Decoder::decode_into`], with the record's locator (or the caller's identifying context) for the refusal log
    /// of a device decoder. The software decoder does not log.
    pub fn decode_into_at(
        &self,
        form: Lz4Form,
        compressed: &[u8],
        out: &mut [u8],
        locator: &dyn fmt::Display,
    ) -> Result<(), CodecError> {
        match self {
            Decoder::Software(c) => {
                let _ = locator;
                c.decode_into(form, compressed, out)
            }
            #[cfg(feature = "doca")]
            Decoder::Doca(d) => d.decode_into(form, compressed, out, locator),
        }
    }
}

/// Selects the decoder a provider profile names, with no device lent: `Doca` is refused in every build (without
/// feature `doca` the decoder is not compiled in; with it, there is no device to run it on). A refusal is never
/// answered with the software decoder.
pub fn select_decoder(choice: DecoderChoice) -> Result<Decoder, CodecError> {
    select_decoder_with_device(choice, None)
}

/// Selects the decoder a provider profile names, over the device CP-015 lends (SEAM-10 OD-FFI-17). `Doca` with a
/// device, in a build with feature `doca`, is the [`VerifiedDeviceDecoder`] over it; `Doca` without feature `doca` or
/// without a device is refused. `Software` ignores the device.
pub fn select_decoder_with_device(
    choice: DecoderChoice,
    device: Option<Arc<dyn Lz4BlockDevice>>,
) -> Result<Decoder, CodecError> {
    match choice {
        DecoderChoice::Software => Ok(Decoder::Software(SoftwareCodec)),
        // SEAM-16 INV-EXT-39: a selected engine that is missing fails explicitly, never a silent switch (R-J)
        #[cfg(feature = "doca")]
        DecoderChoice::Doca => match device {
            Some(d) => Ok(Decoder::Doca(VerifiedDeviceDecoder::new(d))),
            None => Err(CodecError::Unavailable(DecoderChoice::Doca)),
        },
        #[cfg(not(feature = "doca"))]
        DecoderChoice::Doca => {
            drop(device);
            Err(CodecError::Unavailable(DecoderChoice::Doca))
        }
    }
}
