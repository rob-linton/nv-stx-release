//! SEAM-02 §3.16b COSE_Sign1 profile parse (CT-DM-33 robustness half; nv-stx #80 review R7). `verify1` runs over the
//! input with a verifier that accepts any signature, so the fuzzer reaches every check after the signature: the strict
//! pass, the header rules, the signature length, coset's parse and the payload decode. Properties: no panic, and an
//! accepted object has a signature of its algorithm's fixed length and an empty unprotected header (re-signing it with
//! the same signature reproduces the input byte for byte).
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_dcbor::MAX_CAP;
use nv_stx_dcbor::cose::{sign1, verify1};

fuzz_target!(|data: &[u8]| {
    let mut seen: Option<Vec<u8>> = None;
    let verified = verify1(data, MAX_CAP, b"fuzz-aad", |header, _tbs, sig| {
        assert_eq!(sig.len(), header.alg.signature_len());
        seen = Some(sig.to_vec());
        true
    });
    if let (Ok(v), Some(sig)) = (verified, seen) {
        let again = sign1(&v.header, &v.payload, b"fuzz-aad", |_| Some(sig));
        assert_eq!(again.as_deref(), Ok(data), "an accepted COSE_Sign1 must be the one encoding of its parts");
    }
});
