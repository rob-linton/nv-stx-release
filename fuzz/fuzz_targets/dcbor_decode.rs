//! SEAM-02 §3.16b `nvstx-dcbor-v1` strict decode (CT-DM-32 robustness half; nv-stx #80 review R7). Properties: no
//! panic, bounded allocation and recursion, and every accepted input is canonical: `encode` reproduces it byte for
//! byte, so no two accepted byte strings decode to the same value.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_dcbor::{MAX_CAP, decode, encode};

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = decode(data, MAX_CAP) {
        assert_eq!(encode(&v).as_deref(), Ok(data), "accepted input must be canonical");
    }
});
