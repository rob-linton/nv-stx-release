//! The CT-EXT-46 measurement providers (S0.15 PR-3; test tooling, never packaged). One source, two uses:
//! - each `cabi_fixture_*` example exports one of them as a cdylib through `export_provider!`;
//! - `provider_dispatch` calls the same type directly through `CAbiProvider::submit`, the static arm.
//!
//! So both arms run byte-for-byte the same provider code, and the difference between them is the dispatch path.
//!
//! - **`Null`** (`nv-stx.test.null.v1`) completes every batch at once with status 0 and `out_len` 0 and touches no
//!   buffer: the dispatch probe.
//! - **`Aes`** (`nv-stx.test.aes-gcm.v1`) seals each window with CP-011's software engine. Output window `i` is the
//!   ciphertext of input window `i` followed by its 16-byte tag. The key is a fixed **test-only** constant, and the
//!   nonce is `op_id` (8 bytes BE) followed by `i` (4 bytes BE). That (key, nonce) pair repeats across runs by
//!   design: a measurement pattern, never a data-path one (SEAM-15 INV-KEY-13 gives each record its own DEK, which is
//!   why a fresh key is built per window here too).
//! - **`Lz4`** (`nv-stx.test.lz4.v1`) encodes each window with CP-010's block codec and an `EncodeScratch` the
//!   instance owns. Output window `i` starts with a 4-byte little-endian length: the compressed length, or 0 when the
//!   input does not shrink, in which case the raw input follows.
// each includer uses only some of these items (a fixture exports one provider; the harness does not use `describe`)
#![allow(dead_code)]

use std::sync::Mutex;

use aws_lc_rs::aead::{AES_256_GCM, UnboundKey};
use nv_stx_cp_010_compression::{
    EncodeScratch, EncodedLen, Lz4Form, SoftwareCodec, max_encoded_len,
};
use nv_stx_cp_011_crypto_at_rest::{SoftwareEngine, TAG_LEN};
use nv_stx_provider_abi::{CAbiProvider, Submitted, abi};

/// The fixed **test-only** AES-256 key (never a data-path pattern).
pub(crate) const KEY: [u8; 32] = [0x42; 32];
/// The fixed record AAD, the same one provider_cost uses.
pub(crate) const AAD: &[u8] = b"nv-stx provider-cost benchmark record AAD";
/// The LZ4 output window's length prefix.
pub(crate) const LZ4_PREFIX: usize = 4;

/// The AES nonce of window `i` of operation `op_id`: `op_id` big-endian, then `i` big-endian.
pub(crate) fn aes_nonce(op_id: u64, i: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&op_id.to_be_bytes());
    n[8..].copy_from_slice(&i.to_be_bytes());
    n
}

/// The output window length each provider needs for an input window of `len` bytes.
pub(crate) fn out_window(provider: &str, len: usize) -> usize {
    match provider {
        "aes" => len + TAG_LEN,
        "lz4" => LZ4_PREFIX + max_encoded_len(Lz4Form::Block, len).unwrap_or(len),
        _ => len,
    }
}

fn written(n: usize) -> Result<u32, abi::Status> {
    u32::try_from(n).map_err(|_| abi::NVSTX_E_LIMIT_EXCEEDED)
}

/// The dispatch probe: no work, no buffer touched.
pub(crate) struct Null;

impl CAbiProvider for Null {
    const FAMILY: &'static str = "nv-stx.test.null.v1";
    const FAMILY_MAJOR: u16 = 1;
    const FAMILY_MINOR: u16 = 0;

    fn describe() -> &'static [u8] {
        b"null dispatch probe"
    }

    fn init(_cfg: &[u8]) -> Result<Self, abi::Status> {
        Ok(Null)
    }

    fn submit(
        &self,
        _op_id: u64,
        _inputs: &[&[u8]],
        _outputs: &mut [&mut [u8]],
    ) -> Result<Submitted, abi::Status> {
        Ok(Submitted::Completed {
            status: abi::NVSTX_OK,
            out_len: 0,
        })
    }
}

/// AES-256-GCM sealing through CP-011's software engine, one key per window.
pub(crate) struct Aes;

impl CAbiProvider for Aes {
    const FAMILY: &'static str = "nv-stx.test.aes-gcm.v1";
    const FAMILY_MAJOR: u16 = 1;
    const FAMILY_MINOR: u16 = 0;

    fn describe() -> &'static [u8] {
        b"cp-011 software AES-256-GCM seal"
    }

    fn init(_cfg: &[u8]) -> Result<Self, abi::Status> {
        Ok(Aes)
    }

    fn submit(
        &self,
        op_id: u64,
        inputs: &[&[u8]],
        outputs: &mut [&mut [u8]],
    ) -> Result<Submitted, abi::Status> {
        if inputs.len() != outputs.len() {
            return Err(abi::NVSTX_E_INVALID_ARGUMENT);
        }
        let mut total = 0usize;
        for (i, (input, output)) in inputs.iter().zip(outputs.iter_mut()).enumerate() {
            let n = input.len();
            if output.len() < n + TAG_LEN {
                return Err(abi::NVSTX_E_INVALID_ARGUMENT);
            }
            let idx = u32::try_from(i).map_err(|_| abi::NVSTX_E_LIMIT_EXCEEDED)?;
            let key = UnboundKey::new(&AES_256_GCM, &KEY).map_err(|_| abi::NVSTX_E_INTERNAL)?;
            let (body, rest) = output.split_at_mut(n);
            body.copy_from_slice(input);
            let params = SoftwareEngine
                .seal_in_place(key, aes_nonce(op_id, idx), AAD, body)
                .map_err(|_| abi::NVSTX_E_INTERNAL)?;
            rest[..TAG_LEN].copy_from_slice(&params.tag);
            total += n + TAG_LEN;
        }
        Ok(Submitted::Completed {
            status: abi::NVSTX_OK,
            out_len: written(total)?,
        })
    }
}

/// LZ4 block encoding through CP-010's software codec, with the instance's reusable hash table.
pub(crate) struct Lz4 {
    scratch: Mutex<EncodeScratch>,
}

impl CAbiProvider for Lz4 {
    const FAMILY: &'static str = "nv-stx.test.lz4.v1";
    const FAMILY_MAJOR: u16 = 1;
    const FAMILY_MINOR: u16 = 0;

    fn describe() -> &'static [u8] {
        b"cp-010 software LZ4 block encode"
    }

    fn init(_cfg: &[u8]) -> Result<Self, abi::Status> {
        Ok(Lz4 {
            scratch: Mutex::new(EncodeScratch::new()),
        })
    }

    fn submit(
        &self,
        _op_id: u64,
        inputs: &[&[u8]],
        outputs: &mut [&mut [u8]],
    ) -> Result<Submitted, abi::Status> {
        if inputs.len() != outputs.len() {
            return Err(abi::NVSTX_E_INVALID_ARGUMENT);
        }
        // one batch is in flight per module (CAbiModule::run_batch takes &mut self), so this lock is never contended
        let mut scratch = self.scratch.lock().map_err(|_| abi::NVSTX_E_INTERNAL)?;
        let mut total = 0usize;
        for (input, output) in inputs.iter().zip(outputs.iter_mut()) {
            let n = input.len();
            if output.len() < out_window("lz4", n) {
                return Err(abi::NVSTX_E_INVALID_ARGUMENT);
            }
            let (prefix, body) = output.split_at_mut(LZ4_PREFIX);
            let len =
                match SoftwareCodec.encode_into_with(Lz4Form::Block, input, body, &mut scratch) {
                    Ok(EncodedLen::Compressed(c)) => c,
                    Ok(EncodedLen::Incompressible) => {
                        body[..n].copy_from_slice(input);
                        0
                    }
                    Err(_) => return Err(abi::NVSTX_E_INTERNAL),
                };
            let len32 = u32::try_from(len).map_err(|_| abi::NVSTX_E_LIMIT_EXCEEDED)?;
            prefix.copy_from_slice(&len32.to_le_bytes());
            total += LZ4_PREFIX + if len == 0 { n } else { len };
        }
        Ok(Submitted::Completed {
            status: abi::NVSTX_OK,
            out_len: written(total)?,
        })
    }
}
