//! The CT-EXT-93/94 fixture provider (SEAM-16 0.19; test tooling, never packaged), built as a `cdylib` only with the
//! `cabi-prototype` feature. Family `nv-stx.test.xor.v1`: the first output becomes the first input XOR 0x5A. Two ops
//! exist for the failure tests: an input starting `PANIC` panics inside `submit_batch` (the shim must catch it and
//! fail-stop, CT-EXT-94), and one starting `HANG` is accepted with its completion never produced (the host must cancel,
//! wait, then fail-stop without freeing what the provider may hold). One starting `OVERLEN` completes claiming one byte
//! more than its outputs hold (the host must refuse the count and leave the caller's outputs untouched, CT-EXT-93).
//! One starting `ADDR` writes the addresses of the first input and output it was handed (u64 little-endian, 16 bytes)
//! into that output, so CT-EXT-96 can check that the provider worked on the caller's own buffers, not on a copy.
// the PANIC op panics on purpose, to prove the shim's catch_unwind
#![allow(clippy::panic)]
// the export_provider! expansion (#[unsafe(no_mangle)] and one unsafe block); test tooling, outside every artifact
#![allow(unsafe_code)]

use nv_stx_provider_abi::{CAbiProvider, Submitted, abi};

struct Xor;

impl CAbiProvider for Xor {
    const FAMILY: &'static str = "nv-stx.test.xor.v1";
    const FAMILY_MAJOR: u16 = 1;
    const FAMILY_MINOR: u16 = 0;

    fn describe() -> &'static [u8] {
        b"xor fixture"
    }

    fn init(_cfg: &[u8]) -> Result<Self, abi::Status> {
        Ok(Xor)
    }

    fn submit(
        &self,
        _op_id: u64,
        inputs: &[&[u8]],
        outputs: &mut [&mut [u8]],
    ) -> Result<Submitted, abi::Status> {
        let (Some(input), Some(output)) = (inputs.first(), outputs.first_mut()) else {
            return Err(abi::NVSTX_E_INVALID_ARGUMENT);
        };
        if input.starts_with(b"PANIC") {
            panic!("cabi_fixture: the PANIC op");
        }
        if input.starts_with(b"HANG") {
            return Ok(Submitted::Pending);
        }
        if input.starts_with(b"OVERLEN") {
            // a completion that claims one byte more than the outputs hold
            let held: usize = outputs.iter().map(|o| o.len()).sum();
            return Ok(Submitted::Completed {
                status: abi::NVSTX_OK,
                out_len: u32::try_from(held + 1).unwrap_or(u32::MAX),
            });
        }
        if input.starts_with(b"ADDR") {
            // the addresses the provider was handed, so a test can compare them with the caller's own buffers
            if output.len() < 16 {
                return Err(abi::NVSTX_E_LIMIT_EXCEEDED);
            }
            let in_addr = input.as_ptr() as u64;
            let out_addr = output.as_ptr() as u64;
            output[..8].copy_from_slice(&in_addr.to_le_bytes());
            output[8..16].copy_from_slice(&out_addr.to_le_bytes());
            return Ok(Submitted::Completed {
                status: abi::NVSTX_OK,
                out_len: 16,
            });
        }
        if output.len() < input.len() {
            return Err(abi::NVSTX_E_LIMIT_EXCEEDED);
        }
        for (o, i) in output.iter_mut().zip(input.iter()) {
            *o = i ^ 0x5A;
        }
        Ok(Submitted::Completed {
            status: abi::NVSTX_OK,
            out_len: u32::try_from(input.len()).unwrap_or(u32::MAX),
        })
    }
}

nv_stx_provider_abi::export_provider!(Xor);
