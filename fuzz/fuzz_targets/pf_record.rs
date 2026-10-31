//! CT-PF-05: SEAM-04 record framing (`decode_record_prefix`, `verify_trailer`, `verify_payload`). Properties: no
//! panic, no allocation above the run's `-malloc_limit_mb`, and every prefix the decoder accepts (outside fixture
//! mode) is canonical: `encode_record_prefix` reproduces its bytes exactly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_format::record::{
    DecodeOptions, ReprField, ReprRegistry, TRAILER_LEN, decode_record_prefix,
    encode_record_prefix, verify_payload, verify_trailer,
};

/// The SEAM-02 §3.11 codes SEAM-04 §3.10 lists for v1 readers (the same set the CT-PF tests use).
struct V1Codes;

impl ReprRegistry for V1Codes {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        version == 1
            && match field {
                ReprField::Compression => [0x0101, 0x0102].contains(&code),
                ReprField::Encryption => [0x0201, 0x0202].contains(&code),
                ReprField::Chunking => [0x0301, 0x0302].contains(&code),
            }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, buf)) = data.split_first() else {
        return;
    };
    let opts = DecodeOptions {
        allow_test_tlvs: mode & 1 != 0,
    };
    let Ok(d) = decode_record_prefix(buf, &V1Codes, opts) else {
        return;
    };
    if !opts.allow_test_tlvs {
        let (enc, crc) = encode_record_prefix(&d.header, &d.block_crcs, &V1Codes)
            .expect("an accepted prefix re-encodes");
        assert_eq!(
            &enc[..],
            &buf[..d.prefix_len],
            "accepted prefix is not canonical"
        );
        assert_eq!(crc, d.prefix_crc);
    }
    // the payload and the trailer follow the prefix in the span
    let rest = &buf[d.prefix_len..];
    let Ok(stored) = usize::try_from(d.header.stored_length) else {
        return;
    };
    let Some(payload) = rest.get(..stored) else {
        return;
    };
    let Some(t) = rest
        .get(stored..)
        .and_then(|r| r.get(..TRAILER_LEN))
        .and_then(|t| <&[u8; TRAILER_LEN]>::try_from(t).ok())
    else {
        return;
    };
    if let Ok(tr) = verify_trailer(&d.header, d.prefix_crc, t) {
        let _ = verify_payload(&d, &tr, payload);
    }
});
