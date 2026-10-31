//! cargo-fuzz target `nvidia-range` (WP-M0-09 task 1 part B3b, plan R7; SEAM-10 INV-FFI-05): the Rust-side range
//! check that runs before every native call. Oracle: the same rule computed in u128, where nothing overflows.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: [u64; 3]| {
    let [region_len, offset, len] = data;
    let got = nv_stx_nvidia::check_range(region_len, offset, len);
    let want = len > 0 && u128::from(offset) + u128::from(len) <= u128::from(region_len);
    assert_eq!(got, want, "check_range({region_len}, {offset}, {len})");
});
