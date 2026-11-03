//! A CT-EXT-93 fixture (SEAM-16 0.19; test tooling, never packaged), built as a `cdylib` only with the
//! `cabi-prototype` feature. Family `nv-stx.test.other.v1` stands for a family whose completion record is not the
//! 16-byte basic record, so the loader must refuse it before `init`. Its `init` panics: a load that reaches `init` is
//! reported as `InitRefused(NVSTX_E_PANIC)`, never as the `Family` refusal the test expects.
// init panics on purpose, to show whether the loader called it
#![allow(clippy::panic)]
// the export_provider! expansion (#[unsafe(no_mangle)] and one unsafe block); test tooling, outside every artifact
#![allow(unsafe_code)]

use nv_stx_provider_abi::{CAbiProvider, Submitted, abi};

struct Other;

impl CAbiProvider for Other {
    const FAMILY: &'static str = "nv-stx.test.other.v1";
    const FAMILY_MAJOR: u16 = 1;
    const FAMILY_MINOR: u16 = 0;

    fn describe() -> &'static [u8] {
        b"a family with another completion record"
    }

    fn init(_cfg: &[u8]) -> Result<Self, abi::Status> {
        panic!("cabi_fixture_other: init must never be reached");
    }

    fn submit(
        &self,
        _op_id: u64,
        _inputs: &[&[u8]],
        _outputs: &mut [&mut [u8]],
    ) -> Result<Submitted, abi::Status> {
        Err(abi::NVSTX_E_INTERNAL)
    }
}

nv_stx_provider_abi::export_provider!(Other);
