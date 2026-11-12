//! S4.12 slice 2 test tooling (never packaged): a well-formed provider library of the test family `nv-stx.test.xor.v1`,
//! a family whose completion record the C ABI loader can receive, so a refusal of it by storage is storage's family pin
//! (`nv-stx.ec.v1` only, `src/ec/cabi/tests.rs`), not the loader's record list. Every batch is refused.
// the export_provider! expansion (#[unsafe(no_mangle)] and one unsafe block); test tooling, outside every artifact
#![allow(unsafe_code)]

use nv_stx_provider_abi::{CAbiProvider, Submitted, abi};

struct OtherFamily;

impl CAbiProvider for OtherFamily {
    const FAMILY: &'static str = "nv-stx.test.xor.v1";
    const FAMILY_MAJOR: u16 = 1;
    const FAMILY_MINOR: u16 = 0;

    fn describe() -> &'static [u8] {
        b"storage ec fixture: another family"
    }

    fn init(_cfg: &[u8]) -> Result<Self, abi::Status> {
        Ok(OtherFamily)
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

nv_stx_provider_abi::export_provider!(OtherFamily);
