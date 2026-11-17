//! CT-PF-01 and CT-PF-04 for the SEAM-04 §3.12 stripe descriptor, v1 (a raw domain's) and v2 (an encrypted domain's,
//! with its authentication tag; S4.12b C2, the SEAM-04 owner's ruling of 15 November 2026). Golden fixtures under
//! `schemas/formats/fixtures/pf/stripe-descriptor/{v1,v2}/` come from the independent reference
//! `tools/fixture-ref/pf_stripe.py` (Python CRC32C and stdlib HMAC-SHA-384 under a fixed test key).
#![cfg(feature = "ec-provisional")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_format::stripe::{
    STRIPE_AUTH_TAG_LEN, StripeAuthKey, decode_stripe_descriptor,
    decode_stripe_descriptor_authenticated, encode_stripe_descriptor, encode_stripe_descriptor_v2,
};
use std::path::PathBuf;

struct Fx {
    name: String,
    meta: Vec<(String, String)>,
    bytes: Vec<u8>,
}

impl Fx {
    fn meta(&self, k: &str) -> Option<&str> {
        self.meta
            .iter()
            .find(|(mk, _)| mk == k)
            .map(|(_, v)| v.as_str())
    }
}

fn load(dir: &str, count: usize) -> Vec<Fx> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/pf/stripe-descriptor")
        .join(dir);
    let mut out: Vec<Fx> = std::fs::read_dir(&d)
        .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
        .map(|e| {
            let p = e.unwrap().path();
            let text = std::fs::read_to_string(&p).unwrap();
            let mut meta = Vec::new();
            let mut bytes = Vec::new();
            for line in text.lines() {
                if let Some(m) = line.strip_prefix("# ") {
                    if let Some((k, v)) = m.split_once(": ") {
                        meta.push((k.into(), v.into()));
                    }
                } else {
                    let data = line.split('#').next().unwrap();
                    bytes.extend(
                        data.split_whitespace()
                            .map(|t| u8::from_str_radix(t, 16).unwrap()),
                    );
                }
            }
            Fx {
                name: p.file_name().unwrap().to_string_lossy().into(),
                meta,
                bytes,
            }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(out.len(), count, "{dir}: fixture set changed or missing");
    out
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hmac_key(f: &Fx) -> aws_lc_rs::hmac::Key {
    aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, &hex(f.meta("key").unwrap()))
}

/// CT-PF-01: the raw domain's v1 fixtures decode and re-encode byte for byte, with no auth part; one of them carries a
/// zero group digest (R-F, operator q44; XO ruling of 17 November 2026, option (d): a raw stripe of several has none).
#[test]
fn a_v1_descriptor_decodes_without_a_tag_and_re_encodes_byte_for_byte() {
    for f in load("v1", 2) {
        assert_eq!(f.meta("expect"), Some("ok"));
        let (d, auth) = decode_stripe_descriptor_authenticated(&f.bytes).unwrap();
        assert!(auth.is_none(), "{}", f.name);
        assert_eq!(
            d.group_sha256 == [0u8; 32],
            f.name.contains("no-group"),
            "{}",
            f.name
        );
        assert_eq!(decode_stripe_descriptor(&f.bytes).unwrap(), d);
        assert_eq!(encode_stripe_descriptor(&d).unwrap(), f.bytes, "{}", f.name);
    }
}

/// CT-PF-01 (v2) and CT-PF-04. ALLOW: the sealed fixture decodes with its key and a tag the test's own HMAC-SHA-384
/// verifies, re-encodes byte for byte through the codec's MAC input, and is refused by the tag-less decoder (no caller
/// reads a v2 descriptor without its check). DENY: a field changed after tagging with the CRC recomputed decodes (the
/// CRC cannot tell) but fails the keyed check; reserved bytes, a zero key ID or version, and a version the length does
/// not imply are `PF_FORMAT_UNSUPPORTED`.
#[test]
fn a_v2_descriptor_carries_a_tag_the_keyed_check_verifies_and_every_bad_one_is_refused() {
    let (mut ok, mut neg) = (0, 0);
    for f in load("v2", 10) {
        let expect = f.meta("expect").unwrap();
        let got = decode_stripe_descriptor_authenticated(&f.bytes);
        match expect {
            "ok" | "tag-mismatch" => {
                let (d, auth) = got.unwrap_or_else(|e| panic!("{}: {e}", f.name));
                let auth = auth.expect("a v2 descriptor has an auth part");
                let key = hmac_key(&f);
                let verified = aws_lc_rs::hmac::verify(&key, &auth.mac_input, &auth.tag).is_ok();
                assert_eq!(verified, expect == "ok", "{}", f.name);
                assert_eq!(
                    decode_stripe_descriptor(&f.bytes).map_err(|e| e.code()),
                    Err("PF_FORMAT_UNSUPPORTED"),
                    "{}: the tag-less decoder refuses v2",
                    f.name
                );
                if expect == "ok" {
                    assert_eq!(
                        auth.key,
                        StripeAuthKey {
                            key_id: [0x7E; 16],
                            key_version: 3
                        }
                    );
                    let again = encode_stripe_descriptor_v2(&d, auth.key, |input| {
                        let t = aws_lc_rs::hmac::sign(&key, input);
                        let mut out = [0u8; STRIPE_AUTH_TAG_LEN];
                        out.copy_from_slice(t.as_ref());
                        Ok::<_, ()>(out)
                    })
                    .unwrap()
                    .unwrap();
                    assert_eq!(again, f.bytes, "{}: re-encoded byte for byte", f.name);
                    ok += 1;
                } else {
                    neg += 1;
                }
            }
            code => {
                assert_eq!(
                    got.map(|_| ()).map_err(|e| e.code()),
                    Err(code),
                    "{}",
                    f.name
                );
                neg += 1;
            }
        }
    }
    // 1 sealed; 1 tampered, 3 CRC-valid rule breaks and their 3 torn halves, 2 versions
    assert_eq!((ok, neg), (1, 9));
    // the writer refuses what the reader refuses: a zero key ID or version
    let (d, _) = decode_stripe_descriptor_authenticated(
        &load("v2", 10)
            .into_iter()
            .find(|f| f.name == "sealed-4-2.hex")
            .unwrap()
            .bytes,
    )
    .unwrap();
    for key in [
        StripeAuthKey {
            key_id: [0; 16],
            key_version: 3,
        },
        StripeAuthKey {
            key_id: [0x7E; 16],
            key_version: 0,
        },
    ] {
        assert_eq!(
            encode_stripe_descriptor_v2(&d, key, |_| Ok::<_, ()>([0; STRIPE_AUTH_TAG_LEN]))
                .map(|_| ())
                .map_err(|e| e.code()),
            Err("PF_FORMAT_UNSUPPORTED")
        );
    }
}
