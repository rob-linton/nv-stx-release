//! WP-M0-15 T5-08 precursor (SEAM-10 0.7 §3.3; F47 part 1): the shared convention header `native/include/nvstx_common.h`
//! and the shim header compile together in one strict C11 and one C++17 translation unit (built by `build.rs`), and the
//! shared layouts and the new `NVSTX_E_PANIC` hold in both. Each unit returns how many checks it ran, so a unit that
//! ran none is NO DATA and fails here, never a pass. Since SEAM-16 0.16 (F47 part 2) the SEAM-16 provider header
//! `schemas/ffi/ext-provider-abi.v1.h` shares both units, and CT-EXT-86 checks its layout against its golden.
// SEAM-01 INV-WS-05: a test target of nv-stx-nvidia-sys, whose every module is allowlisted
// (schemas/workspace/unsafe-allowlist.toml); the unsafe here calls the two units' check functions only.
#![allow(unsafe_code)]

// the two units are static libraries bundled into this crate by build.rs; naming the crate makes rustc link it (a test
// that uses no item from it would otherwise leave it out, and the symbols below would be undefined)
use nv_stx_nvidia_sys as _;

unsafe extern "C" {
    fn nvstx_common_header_cases_c11(failures: *mut i32) -> i32;
    fn nvstx_common_header_cases_cxx17(failures: *mut i32) -> i32;
}

#[test]
fn t5_08_common_header_holds_in_c11_and_cxx17() {
    let mut c11_failures = -1i32;
    // SAFETY: ownership: the unit writes only through the pointer it is given, a local we own;
    // bounds: one i32, exactly what the unit writes;
    // aliasing: no other reference to `c11_failures` exists during the call;
    // lifetime: the local outlives the call, and the unit keeps no pointer.
    let c11_cases = unsafe { nvstx_common_header_cases_c11(&mut c11_failures) };
    let mut cxx_failures = -1i32;
    // SAFETY: ownership: as above, a local we own; bounds: one i32; aliasing: no other reference during the call;
    // lifetime: the local outlives the call, and the `noexcept` unit keeps no pointer.
    let cxx_cases = unsafe { nvstx_common_header_cases_cxx17(&mut cxx_failures) };
    assert!(
        c11_cases > 0 && cxx_cases > 0,
        "NO DATA: a unit ran no checks ({c11_cases}, {cxx_cases})"
    );
    assert_eq!(
        c11_failures, 0,
        "C11: {c11_failures} of {c11_cases} checks failed"
    );
    assert_eq!(
        cxx_failures, 0,
        "C++17: {cxx_failures} of {cxx_cases} checks failed"
    );
}
