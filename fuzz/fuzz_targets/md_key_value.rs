//! SEAM-03 key and value decoders (CT-MD-01..06 robustness half): `families::validate_key`, `key::read_header` with
//! a fuzzer-driven `KeyReader` walk, `strinc`/`prefix_range`, and `value::decode_value`. Input layout: a big-endian
//! u16 key length, the key, then the value. Properties: no panic, bounded allocation, and every value accepted under
//! a decoded key is canonical (`encode_value` reproduces it byte for byte).
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{prefix_range, read_header, strinc};
use nv_stx_metadata::value::{decode_value, encode_value};

fuzz_target!(|data: &[u8]| {
    let Some((len, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let klen = usize::from(u16::from_be_bytes(*len)).min(rest.len());
    let (key, value) = rest.split_at(klen);
    let _ = validate_key(key);
    let _ = strinc(key);
    let _ = prefix_range(key, value);
    let Ok((header, mut r)) = read_header(key) else {
        return;
    };
    // walk the remaining components in an order chosen by the value bytes, until one is refused
    for sel in value.iter().take(64) {
        let ok = match sel % 9 {
            0 => r.byte().is_ok(),
            1 => r.id().is_ok(),
            2 => r.id_or_zero().is_ok(),
            3 => r.u16().is_ok(),
            4 => r.u32().is_ok(),
            5 => r.u64().is_ok(),
            6 => r.inv_u64().is_ok(),
            7 => r.esc().is_ok(),
            _ => r.digest_sha256().is_ok(),
        };
        if !ok {
            break;
        }
    }
    let _ = r.remaining();
    let _ = r.finish();
    if let Ok(v) = decode_value(&header, value, &[]) {
        assert_eq!(
            encode_value(&header, &v.header, &v.body).expect("re-encodes"),
            value,
            "accepted value is not canonical"
        );
    }
});
