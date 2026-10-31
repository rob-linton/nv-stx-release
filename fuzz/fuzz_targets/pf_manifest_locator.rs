//! CT-PF-05: the SEAM-04 manifest page body, record locator and seal index payload. The first byte selects the
//! decoder and the mode; CRCs are recomputed (and the seal-index digest set to the stub hash's value) unless the mode
//! keeps the input raw, so the fuzzer reaches the structural rules. Properties: no panic, bounded allocation, and
//! every accepted input is canonical (the encoder reproduces it byte for byte).
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::locator::{LOCATOR_LEN, decode_locator, encode_locator};
use nv_stx_format::manifest::{AuthTagPolicy, decode_manifest_page, encode_manifest_page};
use nv_stx_format::segment::{decode_seal_index, encode_seal_index};

/// A stand-in for SHA-256: the decoders take the hash as a parameter, so a constant lets the fuzzer get past the
/// digest check (the digest rules themselves are covered by the CT-PF tests with aws-lc-rs).
fn stub_hash(_: &[u8]) -> [u8; 32] {
    [0x5A; 32]
}

/// Offset of the seal-index digest: magic 8, version 2, reserved 2, entry_count 4, segment_id 16, generation 8,
/// sealed_length 8.
const SEAL_DIGEST_AT: usize = 48;

fn fix_tail_crc(b: &mut [u8]) {
    if let Some(at) = b.len().checked_sub(4) {
        let crc = crc32c(&b[..at]);
        b[at..].copy_from_slice(&crc.to_le_bytes());
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    // bits 0-1 select the decoder (3 is the seal index too), bit 2 keeps the input raw, bit 3 picks the policy
    let raw = mode & 0x04 != 0;
    match mode & 0x03 {
        0 => {
            let mut b = rest.to_vec();
            if !raw {
                fix_tail_crc(&mut b);
            }
            let policy = if mode & 0x08 != 0 {
                AuthTagPolicy::Required
            } else {
                AuthTagPolicy::Absent
            };
            if let Ok(p) = decode_manifest_page(&b, policy) {
                assert_eq!(encode_manifest_page(&p, policy).expect("re-encodes"), b);
            }
        }
        1 => {
            let mut b = rest.to_vec();
            if !raw {
                b.resize(LOCATOR_LEN, 0);
                fix_tail_crc(&mut b);
            }
            if let Ok(l) = decode_locator(&b) {
                assert_eq!(encode_locator(&l).expect("re-encodes").to_vec(), b);
            }
        }
        _ => {
            let mut b = rest.to_vec();
            if !raw && let Some(d) = b.get_mut(SEAL_DIGEST_AT..SEAL_DIGEST_AT + 32) {
                d.copy_from_slice(&stub_hash(&[]));
            }
            if let Ok(ix) = decode_seal_index(&b, &stub_hash) {
                let enc = encode_seal_index(
                    ix.segment_id,
                    ix.segment_generation,
                    ix.sealed_length,
                    &ix.entries,
                    &stub_hash,
                )
                .expect("re-encodes");
                assert_eq!(enc, b);
            }
        }
    }
});
