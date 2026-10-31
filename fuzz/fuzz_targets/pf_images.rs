//! CT-PF-05: the SEAM-04 4096-byte header images (`POOL.desc`, `ALLOC.desc`, segment header block, seal block).
//! The first byte selects the decoder and the mode; the rest is padded or cut to 4096 bytes and, unless the mode
//! keeps it raw, the CRC at 4092 is recomputed so the fuzzer reaches the field, TLV and terminator rules.
//! Properties: no panic, bounded allocation, and every image accepted outside fixture mode is canonical (the
//! matching encoder reproduces it byte for byte).
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::desc::{
    IMAGE_CRC_AT, IMAGE_LEN, decode_allocation_descriptor, decode_pool_descriptor,
    encode_allocation_descriptor, encode_pool_descriptor,
};
use nv_stx_format::record::DecodeOptions;
use nv_stx_format::segment::{
    decode_seal_block, decode_segment_header, encode_seal_block, encode_segment_header,
};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut img = rest.to_vec();
    img.resize(IMAGE_LEN, 0);
    if mode & 0x04 == 0 {
        let crc = crc32c(&img[..IMAGE_CRC_AT]);
        img[IMAGE_CRC_AT..].copy_from_slice(&crc.to_le_bytes());
    }
    let opts = DecodeOptions {
        allow_test_tlvs: mode & 0x08 != 0,
    };
    let canonical = !opts.allow_test_tlvs;
    match mode & 0x03 {
        0 => {
            if let Ok(p) = decode_pool_descriptor(&img, opts)
                && canonical
            {
                assert_eq!(encode_pool_descriptor(&p).expect("re-encodes"), img);
            }
        }
        1 => {
            if let Ok(a) = decode_allocation_descriptor(&img, opts)
                && canonical
            {
                assert_eq!(encode_allocation_descriptor(&a).expect("re-encodes"), img);
            }
        }
        2 => {
            if let Ok(s) = decode_segment_header(&img, opts)
                && canonical
            {
                assert_eq!(encode_segment_header(&s).expect("re-encodes"), img);
            }
        }
        _ => {
            if let Ok(b) = decode_seal_block(&img) {
                assert_eq!(encode_seal_block(&b).expect("re-encodes"), img);
            }
        }
    }
    // the raw input (any length) must also be refused or accepted without panicking
    let _ = decode_pool_descriptor(rest, opts);
    let _ = decode_seal_block(rest);
});
