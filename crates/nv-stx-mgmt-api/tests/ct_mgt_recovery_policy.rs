//! The `0x8012` RecoveryPolicy payload v1 against the independent reference's golden vectors
//! (`tools/fixture-ref/recovery_policy_ref.py`, written from the CDDL rule `recovery-policy-v1`; WP-D1-18 slice 1a):
//! every accept vector decodes to its stated fields and re-encodes byte for byte, every refuse vector is refused with
//! its class, and the vectors cover key 2.3 absent and present, a malformed 2.3, and alg 0 and 2.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_mgmt_api::recovery::{
    KeyAlg, PAYLOAD_VERSION, RecoveryPolicy, decode_recovery_policy, encode_recovery_policy,
};

const VECTORS: &str = include_str!("vectors/host-journal-mgt-recovery-policy-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The vector's `<expect>` field rendered from a decoded policy, in the reference's own format.
fn expect_of(p: &RecoveryPolicy) -> String {
    let keys: Vec<String> = p
        .keys
        .iter()
        .map(|k| {
            let pk: String = k.public_key.iter().map(|b| format!("{b:02x}")).collect();
            let pid = k.principal_id.map_or("-".to_owned(), |p| {
                p.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
            });
            format!("{}:{pk}:{}:{pid}", k.alg.code(), k.key_generation)
        })
        .collect();
    format!(
        "gen={};ms={};keys={}",
        p.policy_generation,
        p.set_unix_ms,
        keys.join(",")
    )
}

#[test]
fn the_recovery_policy_codec_matches_the_reference_vectors() {
    let (mut accepts, mut refused) = (Vec::new(), Vec::new());
    for line in VECTORS
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "accept" => {
                let bytes = unhex(f[3]);
                let p = decode_recovery_policy(&bytes, PAYLOAD_VERSION)
                    .unwrap_or_else(|e| panic!("{}: {e}", f[1]));
                assert_eq!(expect_of(&p), f[2], "{}", f[1]);
                assert!(p.keys.iter().all(|k| k.alg == KeyAlg::Ed25519));
                assert_eq!(
                    encode_recovery_policy(&p).unwrap(),
                    bytes,
                    "{}: byte for byte",
                    f[1]
                );
                accepts.push((f[1], p));
            }
            "refuse" => {
                let e = decode_recovery_policy(&unhex(f[3]), PAYLOAD_VERSION).unwrap_err();
                assert_eq!(e.class(), f[2], "{}: {e}", f[1]);
                refused.push((f[1], f[2]));
            }
            "refuse-version" => {
                let v: u16 = f[2].parse().unwrap();
                let e = decode_recovery_policy(&unhex(f[3]), v).unwrap_err();
                assert_eq!(e.class(), "UnknownPayloadVersion", "{}", f[1]);
                refused.push((f[1], "UnknownPayloadVersion"));
            }
            other => panic!("unknown vector line {other}"),
        }
    }
    // key 2.3 is optional in v1: accepted absent and present
    assert!(
        accepts
            .iter()
            .any(|(_, p)| p.keys.iter().all(|k| k.principal_id.is_none()))
    );
    assert!(
        accepts
            .iter()
            .any(|(_, p)| p.keys.iter().any(|k| k.principal_id.is_some()))
    );
    for want in [
        "reserved-key-3",
        "alg-0",
        "alg-2-ml-dsa-65-reserved",
        "principal-15-bytes",
        "principal-17-bytes",
        "principal-all-zero",
        "principal-text-form",
        "keys-empty",
        "keys-9",
        "keys-duplicate",
        "version-2",
    ] {
        assert!(refused.iter().any(|(l, _)| *l == want), "no {want} vector");
    }
    for class in [
        "Malformed",
        "UnknownKey",
        "UnknownAlg",
        "Rule",
        "UnknownPayloadVersion",
    ] {
        assert!(
            refused.iter().any(|(_, c)| *c == class),
            "no {class} vector"
        );
    }
}

/// The encoder never writes what the decoder refuses: alg is a closed enum, so the encoder-side refusals are the
/// payload rules (here an empty key set and a key_generation above the policy's).
#[test]
fn the_encoder_refuses_what_the_decoder_refuses() {
    let line = VECTORS
        .lines()
        .find(|l| l.starts_with("accept one-key-no-principal "))
        .unwrap();
    let p = decode_recovery_policy(&unhex(line.split(' ').nth(3).unwrap()), 1).unwrap();
    let mut empty = p.clone();
    empty.keys.clear();
    assert_eq!(encode_recovery_policy(&empty).unwrap_err().class(), "Rule");
    let mut ahead = p;
    ahead.keys[0].key_generation = 2;
    assert_eq!(encode_recovery_policy(&ahead).unwrap_err().class(), "Rule");
}
