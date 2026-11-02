//! SEAM-07 §3.6.2 (CT-S3-09 fuzzing): CP-021's single percent-decoder (`http::pct`, #376).
//! The first byte selects the half:
//! - **even, arbitrary bytes:** no panic. `decode_once` and `decode_each` agree with each other and with an
//!   independent reference decoder written here: `%` needs exactly two hex digits, `+` stays `+`, nothing is
//!   normalised. On success the output is the input length minus two bytes per escape.
//! - **odd, round trip:** percent-encoding every byte of the input (`%XX`, hex case chosen by the input) decodes back to
//!   the input exactly. Decoding happens once: an encoded `%25XX` stays `%XX`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_cp_021_s3::http::pct::{PctError, decode_each, decode_once};

/// The independent reference: `(decoded, escapes)` or `None` for a malformed escape.
fn reference(raw: &[u8]) -> Option<(Vec<u8>, usize)> {
    let hex = |b: Option<&u8>| b.and_then(|&c| char::from(c).to_digit(16));
    let (mut out, mut esc, mut i) = (Vec::new(), 0, 0);
    while let Some(&b) = raw.get(i) {
        if b == b'%' {
            let (Some(h), Some(l)) = (hex(raw.get(i + 1)), hex(raw.get(i + 2))) else {
                return None;
            };
            out.push(u8::try_from(h * 16 + l).expect("two hex digits fit a byte"));
            esc += 1;
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some((out, esc))
}

fn arbitrary(raw: &[u8]) {
    let once = decode_once(raw);
    let mut each = Vec::new();
    let each_res = decode_each(raw, |b| each.push(b));
    match (reference(raw), &once) {
        (Some((want, esc)), Ok(got)) => {
            assert_eq!(got, &want);
            assert_eq!(each_res, Ok(()));
            assert_eq!(each, want);
            assert_eq!(got.len(), raw.len() - 2 * esc);
        }
        (None, Err(PctError::MalformedEscape)) => assert_eq!(each_res, Err(PctError::MalformedEscape)),
        (r, o) => panic!("reference {} but decode_once {o:?}", if r.is_some() { "accepts" } else { "refuses" }),
    }
}

fn round_trip(data: &[u8]) {
    let (case, bytes) = data.split_first().map_or((0, &[][..]), |(c, b)| (*c, b));
    let mut enc = Vec::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        let s = if case.rotate_left(u32::try_from(i % 8).unwrap_or(0)) & 1 == 1 {
            format!("%{b:02X}")
        } else {
            format!("%{b:02x}")
        };
        enc.extend_from_slice(s.as_bytes());
    }
    assert_eq!(decode_once(&enc).as_deref(), Ok(bytes), "an encoded string decodes to its bytes");
    // decoding happens once: encoding the encoded string and decoding once gives the encoded string back
    let mut twice = Vec::with_capacity(enc.len() * 3);
    for b in &enc {
        twice.extend_from_slice(format!("%{b:02x}").as_bytes());
    }
    assert_eq!(decode_once(&twice).as_deref(), Ok(&enc[..]), "decoding is single");
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        arbitrary(rest);
    } else {
        round_trip(rest);
    }
});
