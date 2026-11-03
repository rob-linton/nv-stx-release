//! A CT-EXT-93 fixture provider whose table cannot be built (SEAM-16 0.19; test tooling, never packaged): its family
//! name is 71 bytes, and `family[64]` holds at most 63 plus the NUL. The shim's query refuses it with
//! `NVSTX_E_INTERNAL`, and the host must refuse the library without calling anything else.
// the export_provider! expansion (#[unsafe(no_mangle)] and one unsafe block); test tooling, outside every artifact
#![allow(unsafe_code)]

use nv_stx_provider_abi::{CAbiProvider, Submitted, abi};

struct TooLong;

impl CAbiProvider for TooLong {
    const FAMILY: &'static str =
        "nv-stx.test.a-family-name-that-is-longer-than-sixty-three-bytes-long.v1";
    const FAMILY_MAJOR: u16 = 1;
    const FAMILY_MINOR: u16 = 0;

    fn describe() -> &'static [u8] {
        b"bad fixture"
    }

    fn init(_cfg: &[u8]) -> Result<Self, abi::Status> {
        Ok(TooLong)
    }

    fn submit(
        &self,
        _op_id: u64,
        _inputs: &[&[u8]],
        _outputs: &mut [&mut [u8]],
    ) -> Result<Submitted, abi::Status> {
        Err(abi::NVSTX_E_UNSUPPORTED)
    }
}

nv_stx_provider_abi::export_provider!(TooLong);
