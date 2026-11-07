//! `https-webhook-v1` (SEAM-16 §3.24, OD-EXT-22, the owner's ruling of 7 November 2026: Standard Webhooks v1) against
//! the independent Python reference `tools/fixture-ref/ext_webhook_ref.py` (`tests/vectors/https-webhook-v1.txt`).
//!
//! Allow: the broker's signature equals the reference byte for byte, and a receiver accepts it under each signing key
//! and at both edges of the ±300 s window. Deny: a changed body, id or timestamp, another key, a flipped signature, a
//! `v2,` entry, a timestamp 301 s off or non-canonical, and the signer's refusal of a bad id or key, which raises a
//! registered EXT code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_errors::registry::lookup_name;
use nv_stx_extension::broker::webhook::{
    MAX_KEYS, TOLERANCE_S, WebhookError, WebhookHeaders, sign, verify,
};

const VECTORS: &str = include_str!("vectors/https-webhook-v1.txt");

struct Case {
    name: String,
    keys: Vec<Vec<u8>>,
    id: String,
    timestamp: u64,
    body: Vec<u8>,
    signature: String,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    let mut cur: Option<Case> = None;
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "case" => {
                cur = Some(Case {
                    name: rest.to_owned(),
                    keys: Vec::new(),
                    id: String::new(),
                    timestamp: 0,
                    body: Vec::new(),
                    signature: String::new(),
                });
            }
            "end" => out.push(cur.take().unwrap()),
            _ => {
                let c = cur.as_mut().unwrap();
                match word {
                    "key" => c.keys.push(unhex(rest)),
                    "id" => c.id = rest.to_owned(),
                    "timestamp" => c.timestamp = rest.parse().unwrap(),
                    "body" => c.body = unhex(rest),
                    "signature" => c.signature = rest.to_owned(),
                    _ => panic!("unknown line {line:?}"),
                }
            }
        }
    }
    out
}

fn signed(c: &Case) -> WebhookHeaders {
    let keys: Vec<&[u8]> = c.keys.iter().map(Vec::as_slice).collect();
    sign(&keys, &c.id, c.timestamp, &c.body).unwrap()
}

#[test]
fn the_signature_equals_the_reference_and_verifies() {
    let all = cases();
    assert_eq!(all.len(), 4, "the committed vector set");
    for c in &all {
        let h = signed(c);
        assert_eq!(h.id, c.id, "{}", c.name);
        assert_eq!(h.timestamp, c.timestamp.to_string(), "{}", c.name);
        assert_eq!(
            h.signature, c.signature,
            "{}: against the reference",
            c.name
        );
        for k in &c.keys {
            for now in [
                c.timestamp,
                c.timestamp + TOLERANCE_S,
                c.timestamp.saturating_sub(TOLERANCE_S),
            ] {
                assert_eq!(verify(k, &h, &c.body, now), Ok(()), "{}: now {now}", c.name);
            }
        }
    }
}

#[test]
fn every_change_is_refused() {
    for c in cases() {
        let n = &c.name;
        let h = signed(&c);
        let k = &c.keys[0];
        let t = c.timestamp;
        assert_eq!(
            verify(k, &h, &c.body, t),
            Ok(()),
            "{n}: the paired positive"
        );

        let mut body = c.body.clone();
        if body.is_empty() {
            body.push(b'x');
        } else {
            body[0] ^= 1;
        }
        assert_eq!(
            verify(k, &h, &body, t),
            Err(WebhookError::Signature),
            "{n}: body"
        );

        let mut other = k.clone();
        other[0] ^= 1;
        assert_eq!(
            verify(&other, &h, &c.body, t),
            Err(WebhookError::Signature),
            "{n}: key"
        );

        let mut id = h.clone();
        id.id.push('x');
        if id.id.len() > 128 {
            id.id = "b".into();
        }
        assert_eq!(
            verify(k, &id, &c.body, t),
            Err(WebhookError::Signature),
            "{n}: id"
        );

        let mut ts = h.clone();
        ts.timestamp = (t + 1).to_string();
        assert_eq!(
            verify(k, &ts, &c.body, t),
            Err(WebhookError::Signature),
            "{n}: timestamp"
        );

        let mut sig = h.clone();
        let last = sig.signature.pop().unwrap();
        sig.signature.push(if last == 'A' { 'B' } else { 'A' });
        if c.keys.len() == 1 {
            assert_eq!(
                verify(k, &sig, &c.body, t),
                Err(WebhookError::Signature),
                "{n}: sig"
            );
        }

        let mut v2 = h.clone();
        v2.signature = h.signature.replace("v1,", "v2,");
        assert_eq!(
            verify(k, &v2, &c.body, t),
            Err(WebhookError::Signature),
            "{n}: v2 only"
        );

        for now in [t + TOLERANCE_S + 1, t.saturating_add(10_000)] {
            assert_eq!(
                verify(k, &h, &c.body, now),
                Err(WebhookError::Stale),
                "{n}: now {now}"
            );
        }
        if t > TOLERANCE_S {
            let now = t - TOLERANCE_S - 1;
            assert_eq!(
                verify(k, &h, &c.body, now),
                Err(WebhookError::Stale),
                "{n}: early"
            );
        }
        for bad in ["", "+1", "01", "1.0", "18446744073709551616"] {
            let mut ts = h.clone();
            ts.timestamp = bad.into();
            assert_eq!(
                verify(k, &ts, &c.body, t),
                Err(WebhookError::Timestamp),
                "{n}: {bad:?}"
            );
        }
    }
}

#[test]
fn the_signer_refuses_bad_ids_and_keys_with_a_registered_code() {
    let k = [7u8; 32];
    assert!(sign(&[&k], "ok_id-1", 1, b"x").is_ok());
    let long = "a".repeat(129);
    for id in ["", "a.b", "a b", "é", long.as_str()] {
        assert_eq!(sign(&[&k], id, 1, b"x"), Err(WebhookError::Id), "{id:?}");
    }
    assert!(sign(&[&k], &"a".repeat(128), 1, b"x").is_ok());
    let (short, min, max, over) = ([1u8; 23], [1u8; 24], [1u8; 64], [1u8; 65]);
    assert!(sign(&[&min], "a", 1, b"").is_ok());
    assert!(sign(&[&max], "a", 1, b"").is_ok());
    assert!(sign(&[&min, &max], "a", 1, b"").is_ok());
    let none: [&[u8]; 0] = [];
    for keys in [
        &none[..],
        &[&short[..]],
        &[&over[..]],
        &[&k[..], &k[..], &k[..]],
    ] {
        assert_eq!(
            sign(keys, "a", 1, b""),
            Err(WebhookError::Key),
            "{} keys",
            keys.len()
        );
    }
    assert_eq!(MAX_KEYS, 2);
    for e in [WebhookError::Id, WebhookError::Key] {
        let code = e.code().unwrap();
        let reg = lookup_name(code).unwrap_or_else(|| panic!("{code} is not registered"));
        assert_eq!(reg.code().domain(), 0x10, "{code}");
    }
    for e in [
        WebhookError::Timestamp,
        WebhookError::Stale,
        WebhookError::Signature,
    ] {
        assert_eq!(e.code(), None);
    }
}

#[test]
fn debug_never_prints_the_signature() {
    for c in cases() {
        let h = signed(&c);
        let shown = format!("{h:?} {h:#?}");
        for sig in h.signature.split(' ') {
            let b64 = sig.strip_prefix("v1,").unwrap();
            assert!(!shown.contains(b64), "{}: signature leaked", c.name);
        }
        // the id and timestamp may be logged (owner's ruling, item 3)
        assert!(
            shown.contains(&h.id) && shown.contains(&h.timestamp),
            "{}",
            c.name
        );
        assert!(shown.contains(&format!("<redacted, {} bytes>", h.signature.len())));
    }
}
