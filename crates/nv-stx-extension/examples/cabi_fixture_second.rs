//! A CT-EXT-96 fixture (test tooling, never packaged), built as a `cdylib` only with the `cabi-prototype` feature: a
//! second runnable family, `nv-stx.test.null.v1`, which completes every batch with `out_len` 0 and touches nothing. The
//! leak-cap test runs a batch on it after the xor family is capped, to show that the cap is per family on the batch
//! path too. Its name keeps it apart from tests/scenarios' `cabi_fixture_null`, which shares the target's examples
//! directory.
// the export_provider! expansion (#[unsafe(no_mangle)] and one unsafe block); test tooling, outside every artifact
#![allow(unsafe_code)]

use nv_stx_provider_abi::{CAbiProvider, Submitted, abi};

struct Second;

impl CAbiProvider for Second {
    const FAMILY: &'static str = "nv-stx.test.null.v1";
    const FAMILY_MAJOR: u16 = 1;
    const FAMILY_MINOR: u16 = 0;

    fn describe() -> &'static [u8] {
        b"a second runnable test family"
    }

    fn init(_cfg: &[u8]) -> Result<Self, abi::Status> {
        Ok(Second)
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

nv_stx_provider_abi::export_provider!(Second);
