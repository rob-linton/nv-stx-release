//! The device-decoder verifier (S4.8 task 2; SEAM-10 owner's ruling on OD-FFI-15, nv-stx8).
//!
//! A decompression device is never trusted: every output it produces is checked before a single byte reaches the
//! caller. The check here is the byte-for-byte compare with a CPU decode of the same record (the ruling's rule 2,
//! first option), because no record this crate decodes carries a cryptographic digest of its decompressed bytes. The
//! device's output length must equal the record's declared length exactly, checked before the bytes (rule 3). A
//! device error, a timeout, a length error or a mismatch refuses the read with a `tracing::warn!` that names the
//! caller's locator and the device status (rule 4); this decoder does not fall back to the CPU result, so the refusal
//! is visible. The caller's buffer is written only after the check passes.
//!
//! Only the LZ4 block form (`lz4` version 1) goes to a device; the frame forms are refused before any device call.
//! The device sits behind [`Lz4BlockDevice`], so the rules are tested off card with a fake device; with feature
//! `doca` the DOCA engine implements it (`doca.rs`). This module names no NVIDIA crate (SEAM-16 OD-EXT-31 (a)).

use std::fmt;
use std::sync::Arc;

use crate::{CodecError, DecoderChoice, Lz4Form, MAX_LOGICAL_LEN, SoftwareCodec};

/// Why a device produced no output the verifier could check.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceFault {
    /// The device or its shim refused or failed the task; the text is its status (for example a `ShimStatus`).
    Status(String),
    /// No completion arrived before the device adapter's deadline.
    TimedOut,
}

impl fmt::Display for DeviceFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceFault::Status(s) => write!(f, "device status {s}"),
            DeviceFault::TimedOut => f.write_str("device timeout"),
        }
    }
}

/// A device that decompresses one LZ4 block record. Implemented by the DOCA engine adapter (feature `doca`) and by
/// test fakes.
pub trait Lz4BlockDevice: Send + Sync {
    /// Decompresses the LZ4 block `compressed` into the device's own exact-range registered destination of
    /// `staging.len()` bytes (the record's declared uncompressed length) and, once the device is done with it, copies
    /// that destination into `staging`. Returns the output length the device reported. `staging` is the verifier's
    /// buffer, never the caller's: nothing in it is released before [`VerifiedDeviceDecoder`] has checked it.
    fn decompress_lz4_block(
        &self,
        compressed: &[u8],
        staging: &mut [u8],
    ) -> Result<u64, DeviceFault>;
}

/// The device decoder: a [`Lz4BlockDevice`] whose every output is verified before release.
#[derive(Clone)]
pub struct VerifiedDeviceDecoder {
    device: Arc<dyn Lz4BlockDevice>,
}

impl fmt::Debug for VerifiedDeviceDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedDeviceDecoder { .. }")
    }
}

impl VerifiedDeviceDecoder {
    /// Wraps a device. Every decode through it is verified; there is no unverified path.
    pub fn new(device: Arc<dyn Lz4BlockDevice>) -> Self {
        Self { device }
    }

    /// Decompresses one record into `out`, whose length is the record's declared `logical_length`, through the
    /// device, and releases the device's bytes only after they equal a CPU decode of the same record. `locator`
    /// identifies the record in the refusal log (its locator, or the caller's identifying context).
    ///
    /// # Errors
    /// [`CodecError::Unavailable`] (`Doca`) for a frame form, before any device call; [`CodecError::LogicalLengthTooLarge`];
    /// [`CodecError::Malformed`] for a record the CPU decoder refuses; [`CodecError::DeviceRefused`] for a device
    /// error or timeout, an output length other than `out.len()`, or device bytes that differ from the CPU decode.
    /// On every error `out` is untouched.
    pub fn decode_into(
        &self,
        form: Lz4Form,
        compressed: &[u8],
        out: &mut [u8],
        locator: &dyn fmt::Display,
    ) -> Result<(), CodecError> {
        // SEAM-16 INV-EXT-39: only the LZ4 block form goes to the device; the frame forms are refused, never decoded
        // on the CPU in its place
        if form != Lz4Form::Block {
            return Err(CodecError::Unavailable(DecoderChoice::Doca));
        }
        let n = out.len();
        if n > MAX_LOGICAL_LEN {
            return Err(CodecError::LogicalLengthTooLarge(n));
        }
        // the oracle: the CPU decode of the same record, to exactly `n` bytes; a record it refuses never reaches the
        // device
        let mut reference = vec![0u8; n];
        SoftwareCodec.decode_into(Lz4Form::Block, compressed, &mut reference)?;
        if n == 0 {
            // an empty record: there are no device bytes to release, and the CPU decode proved it is empty
            return Ok(());
        }
        let mut staged = vec![0u8; n];
        let bytes_out = match self.device.decompress_lz4_block(compressed, &mut staged) {
            Ok(b) => b,
            Err(fault) => {
                tracing::warn!(
                    locator = %locator,
                    device_status = %fault,
                    expected_len = n,
                    "cp-010: the device decoder failed a record; the read is refused"
                );
                return Err(CodecError::DeviceRefused);
            }
        };
        // the declared length first (the ruling's rule 3), then the bytes
        if u64::try_from(n).ok() != Some(bytes_out) {
            tracing::warn!(
                locator = %locator,
                device_status = "success",
                bytes_out,
                expected_len = n,
                "cp-010: the device decoder returned another length than the record's; the read is refused"
            );
            return Err(CodecError::DeviceRefused);
        }
        // SEAM-10 OD-FFI-15: device output verified before release
        if staged != reference {
            let first = staged.iter().zip(&reference).position(|(a, b)| a != b);
            tracing::warn!(
                locator = %locator,
                device_status = "success",
                bytes_out,
                first_difference = first,
                "cp-010: the device decoder's output differs from the CPU decode; the read is refused"
            );
            return Err(CodecError::DeviceRefused);
        }
        out.copy_from_slice(&staged);
        Ok(())
    }
}
