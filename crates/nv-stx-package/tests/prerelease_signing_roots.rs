//! WP-M0-08 task 10, the pre-release signing roots (SEAM-19 §3.15; MASTER_PLAN §9.2.13 Verification, "Signing roots"
//! and F58). The committed pre-release trust policy (`packaging/trust/pre-release.trust-policy.json`) parses as a
//! valid `pre-release`-class `TrustPolicy`. Each listed key's signature over the committed check payload verifies
//! (PRESERVE), and the root key verifies the first trust timestamp the policy's freshness came from. The paired DENY
//! cases: a signature by an unlisted key verifies under no listed key; a changed payload, a changed timestamp and a
//! `fixture-` key in a pre-release policy are refused (INV-DEP-52). No private key is involved: the signatures were
//! made on the fleet signing host and only their public bytes are committed (packaging/trust/SIGNING-ROOTS.md).
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_package::dsse::{b64_decode, pae, verify_signature};
use nv_stx_package::trust::TrustKeyRef;
use nv_stx_package::{PolicyClass, TrustPolicy};

const POLICY: &str = include_str!("../../../packaging/trust/pre-release.trust-policy.json");
const TIMESTAMP: &str =
    include_str!("../../../packaging/trust/pre-release-trust-timestamp-1.dsse.json");
const CHECK: &str = include_str!("../../../packaging/trust/pre-release-signing-check.json");

fn policy() -> TrustPolicy {
    TrustPolicy::from_json(POLICY.as_bytes()).expect("the committed pre-release policy is valid")
}

/// Every key the policy lists: the roots, then the publisher keys, then the builder keys.
fn listed_keys(p: &TrustPolicy) -> Vec<TrustKeyRef> {
    let mut keys = p.roots.clone();
    keys.extend(p.publishers.iter().flat_map(|r| r.keys.iter().cloned()));
    keys.extend(p.builders.iter().flat_map(|r| r.keys.iter().cloned()));
    keys
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).expect("committed JSON parses")
}

fn b64(v: &serde_json::Value) -> Vec<u8> {
    b64_decode(v.as_str().expect("a base64 string")).expect("valid base64")
}

#[test]
fn the_prerelease_policy_lists_three_distinct_prerelease_keys() {
    let p = policy();
    assert_eq!(p.policy_class, PolicyClass::PreRelease);
    let ids: Vec<String> = listed_keys(&p).into_iter().map(|k| k.key_id).collect();
    assert_eq!(
        ids,
        [
            "nvstx-prerelease-root-2026-11",
            "nvstx-prerelease-publisher-2026-11",
            "nvstx-prerelease-builder-2026-11"
        ]
    );
    let keys = listed_keys(&p);
    assert!(
        keys[0].public_key != keys[1].public_key && keys[1].public_key != keys[2].public_key,
        "three distinct keys"
    );
    assert_eq!(p.freshness.sequence, 1);
}

#[test]
fn every_listed_key_verifies_its_check_signature() {
    // PRESERVE: each listed key verifies its own signature over the check payload
    let p = policy();
    let check = json(CHECK);
    let payload = check["payload"].as_str().expect("payload").as_bytes();
    for key in listed_keys(&p) {
        let sig = b64(&check["signatures"][key.key_id.as_str()]);
        assert_eq!(
            verify_signature(&key, payload, &sig),
            Some(true),
            "{} does not verify its check signature",
            key.key_id
        );
    }
}

#[test]
fn an_unlisted_key_and_a_changed_payload_are_refused() {
    // DENY: the throwaway key's signature verifies under no listed key, a listed key's signature does not verify a
    // payload changed by one byte, and no listed key verifies another listed key's signature
    let p = policy();
    let check = json(CHECK);
    let payload = check["payload"]
        .as_str()
        .expect("payload")
        .as_bytes()
        .to_vec();
    let unlisted = b64(&check["unlisted"]["signature"]);
    let keys = listed_keys(&p);
    for key in &keys {
        assert_eq!(
            verify_signature(key, &payload, &unlisted),
            Some(false),
            "{}",
            key.key_id
        );
        let own = b64(&check["signatures"][key.key_id.as_str()]);
        let mut changed = payload.clone();
        changed[0] ^= 1;
        assert_eq!(
            verify_signature(key, &changed, &own),
            Some(false),
            "{}",
            key.key_id
        );
    }
    let root_sig = b64(&check["signatures"][keys[0].key_id.as_str()]);
    assert_eq!(verify_signature(&keys[1], &payload, &root_sig), Some(false));
    // control: the unlisted signature is a real signature of the payload (its own key verifies it), so the refusals
    // above are about the key, not a malformed signature
    let mut throwaway = keys[0].clone();
    throwaway.public_key = b64(&check["unlisted"]["public_key"]);
    assert_eq!(
        verify_signature(&throwaway, &payload, &unlisted),
        Some(true)
    );
}

#[test]
fn the_root_signed_the_trust_timestamp_the_policy_freshness_came_from() {
    let p = policy();
    let env = json(TIMESTAMP);
    let ptype = env["payloadType"].as_str().expect("payloadType");
    assert_eq!(ptype, "application/vnd.nv-stx.trust-timestamp.v1+json");
    let body = b64(&env["payload"]);
    let sig = b64(&env["signatures"][0]["sig"]);
    assert_eq!(env["signatures"][0]["keyid"], p.roots[0].key_id.as_str());
    // PRESERVE: the root verifies the envelope, and the policy's freshness equals the signed timestamp
    assert_eq!(
        verify_signature(&p.roots[0], &pae(ptype, &body), &sig),
        Some(true)
    );
    let ts: serde_json::Value = serde_json::from_slice(&body).expect("timestamp JSON");
    assert_eq!(ts["schema"], "nv-stx.trust-timestamp.v1");
    assert_eq!(ts["sequence"], p.freshness.sequence);
    assert_eq!(ts["issued_at_s"], p.freshness.issued_at_s);
    assert_eq!(ts["expires_at_s"], p.freshness.expires_at_s);
    assert_eq!(
        p.freshness.expires_at_s - p.freshness.issued_at_s,
        u64::from(p.freshness_max_age_s)
    );
    // DENY: a timestamp with its sequence changed does not verify, and neither does the publisher key
    let forged = String::from_utf8(body.clone())
        .expect("utf-8")
        .replace("\"sequence\":1", "\"sequence\":2");
    assert_ne!(
        forged.as_bytes(),
        body.as_slice(),
        "the forgery changed the payload"
    );
    assert_eq!(
        verify_signature(&p.roots[0], &pae(ptype, forged.as_bytes()), &sig),
        Some(false)
    );
    assert_eq!(
        verify_signature(&p.publishers[0].keys[0], &pae(ptype, &body), &sig),
        Some(false)
    );
}

#[test]
fn a_fixture_key_in_the_prerelease_policy_is_refused() {
    // DENY (INV-DEP-52): the same policy with one key ID renamed into the reserved `fixture-` prefix is invalid
    let renamed = POLICY.replace(
        "\"nvstx-prerelease-publisher-2026-11\"",
        "\"fixture-prerelease-publisher-2026-11\"",
    );
    assert_ne!(renamed, POLICY, "the rename applied");
    assert!(TrustPolicy::from_json(renamed.as_bytes()).is_err());
}
