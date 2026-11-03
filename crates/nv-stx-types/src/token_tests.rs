// The scoped-token envelope (SEAM-02 §3.14): structure rules (CT-DM-14, unit half). The DENY half reads the independent
// golden cases in schemas/records/dm/fixtures/token-envelope/v1/cases.hex (tools/fixture-ref/md_token_envelope.py),
// so it is not checked against cases derived from this code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;

const CASES: &str =
    include_str!("../../../schemas/records/dm/fixtures/token-envelope/v1/cases.hex");

struct Case {
    name: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    CASES
        .split("\n\n")
        .filter(|b| b.contains("# name:"))
        .map(|block| {
            let mut name = String::new();
            let mut ok = None;
            let mut hex = String::new();
            for line in block.lines() {
                if let Some(v) = line.strip_prefix("# name: ") {
                    name = v.to_string();
                } else if let Some(v) = line.strip_prefix("# expect: ") {
                    ok = Some(v == "ok");
                } else if !line.starts_with('#') && line != "-" {
                    hex.push_str(line.trim());
                }
            }
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            Case {
                name,
                ok: ok.unwrap(),
                bytes,
            }
        })
        .collect()
}

fn id(b: u8) -> [u8; 16] {
    [b; 16]
}

fn header(bucket: Option<u8>) -> TokenHeader {
    TokenHeader {
        kind: TokenKind::ReadPlan,
        authority: AuthorityScope::Cluster(ClusterId::from_bytes(id(0xC1)).unwrap()),
        scope: NamespaceScope {
            tenant: TenantId::from_bytes(id(0x11)).unwrap(),
            namespace: NamespaceId::from_bytes(id(0x22)).unwrap(),
        },
        bucket: bucket.map(|b| BucketId::from_bytes(id(b)).unwrap()),
        scope_generation: 7,
        expires_at_ms: NonZeroU64::new(1_800_000_000_000).unwrap(),
        sealing_key_id: 1,
    }
}

fn token(h: &TokenHeader, payload_len: usize) -> Vec<u8> {
    let mut t = h.encode(payload_len).unwrap().to_vec();
    t.extend(std::iter::repeat_n(0xAB, payload_len));
    t.extend([0x9C; NONCE_LEN + TAG_LEN]);
    t
}

#[test]
fn ct_dm_14_golden_structure_cases() {
    let all = cases();
    let (ok, bad): (Vec<_>, Vec<_>) = all.iter().partition(|c| c.ok);
    // non-vacuity: the case set is the reference's
    assert_eq!((ok.len(), bad.len()), (5, 19), "case set changed");
    for c in ok {
        let s = split(&c.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
        // the header re-encodes byte for byte (the issuer writes what the verifier reads)
        assert_eq!(
            s.header.encode(s.ciphertext.len()).unwrap().as_slice(),
            s.aad,
            "{}",
            c.name
        );
        assert_eq!(
            s.aad.len() + s.ciphertext.len() + NONCE_LEN + TAG_LEN,
            c.bytes.len()
        );
    }
    for c in bad {
        // DENY: every structural violation is the one uniform error
        assert_eq!(
            split(&c.bytes).unwrap_err(),
            DomainError::TokenInvalid,
            "{}",
            c.name
        );
    }
}

// PRESERVE: the fields read back exactly, with and without a bucket, at the payload bounds
#[test]
fn round_trip_with_and_without_a_bucket() {
    for (h, n) in [
        (header(Some(0x42)), 40),
        (header(None), 0),
        (header(Some(0x42)), PAYLOAD_MAX),
    ] {
        let t = token(&h, n);
        let s = split(&t).unwrap();
        assert_eq!(s.header, h);
        assert_eq!(s.ciphertext.len(), n);
        assert_eq!(s.nonce, &[0x9C; NONCE_LEN]);
        assert_eq!(s.tag, &[0x9C; TAG_LEN]);
    }
}

// DENY: an issuer never builds a header for a payload above 2,048 bytes
#[test]
fn encode_refuses_a_payload_above_the_bound() {
    assert_eq!(
        header(None).encode(PAYLOAD_MAX + 1).unwrap_err(),
        DomainError::TokenInvalid
    );
    // PRESERVE pair: the bound itself is accepted
    assert!(header(None).encode(PAYLOAD_MAX).is_ok());
}

#[test]
fn token_kind_codes_are_the_registered_ones() {
    for c in 1..=8u8 {
        assert_eq!(TokenKind::from_code(c).unwrap().code(), c);
    }
    for c in [0u8, 9, 255] {
        assert_eq!(
            TokenKind::from_code(c).unwrap_err(),
            DomainError::TokenInvalid
        );
    }
}

// DENY: a header byte flip that breaks a rule is refused; one that keeps the structure valid is not this layer's
// to catch (the AEAD tag is), so the test only flips rule-bearing bytes
#[test]
fn every_rule_bearing_header_byte_is_checked() {
    let t = token(&header(Some(0x42)), 8);
    for at in [0usize, 1, 2, 3, 4] {
        let mut x = t.clone();
        x[at] ^= 0xFF;
        assert!(split(&x).is_err(), "byte {at}");
    }
}
