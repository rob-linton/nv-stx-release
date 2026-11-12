//! WP-M0-08 task 10, the production signing roots (SEAM-19 §3.15; operator order of 8 November 2026: D10 overridden for
//! Signing custody and the operational account are outside this source release.
//!
//! The committed production trust policy (`packaging/trust/production.trust-policy.json`) is a valid `production`-class
//! policy pinned to exactly `nvstx-prod-root-2026-11`, `nvstx-prod-publisher-2026-11` and `nvstx-prod-builder-2026-11`.
//! Each key verifies its signature over the committed check payload, and the root verifies the trust timestamp the
//! policy's freshness came from. The paired cases through the real verifier (`verify_slice`, production mode, the card
//! fixture's platform facts):
//! - ALLOW: a test artifact signed with the production publisher and builder keys is accepted, signature and
//!   provenance both `verified`;
//! - DENY: the same artifact signed with the pre-release keys is refused, `DEP_SIGNER_NOT_TRUSTED` at step 10 (and it
//!   IS accepted by the pre-release policy, so the refusal is the policy's, not a malformed artifact);
//! - DENY: a release signed by an unlisted key, and one signed by another key under the production publisher's key ID,
//!   are refused, `DEP_SIGNER_NOT_TRUSTED` at step 10; and the production artifact is refused by the pre-release policy.
//!
//! The artifacts were built by the independent reference `tools/fixture-ref/nvx.py` and signed in the ceremony
//! (`tools/signing/production-ceremony.py`), whose reference verdicts agree with these. No private key is involved here.
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_package::dsse::{b64_decode, pae, verify_signature};
use nv_stx_package::trust::TrustKeyRef;
use nv_stx_package::{
    AbiBasis, AdmissionMode, DepCode, DeploymentProfile, InstallAuthority, PlatformFacts,
    PolicyClass, TrustPolicy, VerificationPolicy, verify_slice,
};

const POLICY: &str = include_str!("../../../packaging/trust/production.trust-policy.json");
const PRE_RELEASE: &str = include_str!("../../../packaging/trust/pre-release.trust-policy.json");
/// Where the policy and its trust timestamps are committed; the timestamps are read at run time, so a re-sign
/// (SIGNING-ROOTS.md, "Freshness re-sign") adds `production-trust-timestamp-<sequence>.dsse.json` with no edit here.
const TRUST_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/trust");
const CHECK: &str = include_str!("../../../packaging/trust/production-signing-check.json");
const PRODUCTION_SIGNED: &[u8] = include_bytes!("data/production-roots/signed-production.nvx");
const PRE_RELEASE_SIGNED: &[u8] = include_bytes!("data/production-roots/signed-pre-release.nvx");
const UNLISTED_SIGNED: &[u8] = include_bytes!("data/production-roots/signed-unlisted.nvx");
const WRONG_KEY_SIGNED: &[u8] = include_bytes!("data/production-roots/signed-wrong-key.nvx");

fn policy(text: &str) -> TrustPolicy {
    TrustPolicy::from_json(text.as_bytes()).expect("a committed policy is valid")
}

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

/// The card fixture's facts (schemas/formats/fixtures/artifact/platform-fixture.json), the platform the reference
/// verified the test artifacts on.
fn platform() -> PlatformFacts {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    PlatformFacts {
        deployment_profile: DeploymentProfile::Bluefield,
        host_class: None,
        triple: "aarch64-unknown-linux-gnu".into(),
        cpu_features: s(&["aes", "crc", "lse", "neon", "sha2"]),
        glibc: "2.39".into(),
        kernel: "6.8".into(),
        os: "ubuntu-24.04".into(),
        bsp: "BF-BSP-4.16.0".into(),
        doca: Some("3.5.0".into()),
        card: "bf3-b3220".into(),
        installed_abis: BTreeMap::from([
            ("mgmt_api".to_owned(), s(&["1.0"])),
            ("supervisor".to_owned(), s(&["1.0"])),
        ]),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    }
}

/// The verdict under `trust` in production mode, one hour after the production timestamp was issued.
fn verdict(blob: &[u8], trust: &TrustPolicy) -> Result<(String, String), (DepCode, u8, String)> {
    let pf = platform();
    let now = policy(POLICY).freshness.issued_at_s + 3600;
    let vp = VerificationPolicy {
        mode: AdmissionMode::Production,
        trust: Some(trust),
        platform: &pf,
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes: 2 << 30,
        expected_digest: None,
        now_unix_s: Some(now),
        install_authority: InstallAuthority::Node,
        ceilings: None,
    };
    match verify_slice(blob, &vp) {
        Ok(v) => Ok((
            v.signature_status.as_str().to_owned(),
            v.provenance_status.as_str().to_owned(),
        )),
        Err(e) => {
            let r = e.rejection().expect("a verdict, not a stream error");
            Err((r.code, r.step(), r.detail.clone()))
        }
    }
}

#[test]
fn the_production_policy_is_pinned_to_the_three_production_keys() {
    let p = policy(POLICY);
    assert_eq!(p.policy_class, PolicyClass::Production);
    assert_eq!(p.generation, 1);
    let ids: Vec<String> = listed_keys(&p).into_iter().map(|k| k.key_id).collect();
    assert_eq!(
        ids,
        [
            "nvstx-prod-root-2026-11",
            "nvstx-prod-publisher-2026-11",
            "nvstx-prod-builder-2026-11"
        ]
    );
    let fps: Vec<String> = listed_keys(&p)
        .iter()
        .map(|k| k.fingerprint.iter().map(|b| format!("{b:02x}")).collect())
        .collect();
    // the ceremony record's fingerprints (SIGNING-ROOTS.md), an independent copy of the policy's
    assert_eq!(
        fps,
        [
            "3772780e859b7c98c073a662d1afa172d1748758c9f1bdc668bb78e87fa6eac3",
            "83c26a9193ae9a26175a4237a8f0ba31119a08b16802129d2642b5461c9d8568",
            "834dbd1d675983b00e2ec21c975f486fa41fa89df11fa11fae52dd762ee96f5c"
        ]
    );
    // no production key is a pre-release key
    let pre = listed_keys(&policy(PRE_RELEASE));
    for k in listed_keys(&p) {
        assert!(
            pre.iter().all(|q| q.public_key != k.public_key),
            "{}",
            k.key_id
        );
    }
}

#[test]
fn every_production_key_verifies_its_check_signature_and_no_other() {
    let p = policy(POLICY);
    let check = json(CHECK);
    let payload = check["payload"]
        .as_str()
        .expect("payload")
        .as_bytes()
        .to_vec();
    let keys = listed_keys(&p);
    let unlisted = b64(&check["unlisted"]["signature"]);
    for key in &keys {
        let own = b64(&check["signatures"][key.key_id.as_str()]);
        // PRESERVE
        assert_eq!(
            verify_signature(key, &payload, &own),
            Some(true),
            "{}",
            key.key_id
        );
        // DENY: the unlisted key's signature, and a payload changed by one bit
        assert_eq!(
            verify_signature(key, &payload, &unlisted),
            Some(false),
            "{}",
            key.key_id
        );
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
}

/// Every committed `production-trust-timestamp-<n>.dsse.json`, by `n` ascending, with its text.
fn timestamps() -> Vec<(u64, String)> {
    let mut out: Vec<(u64, String)> = std::fs::read_dir(TRUST_DIR)
        .expect("packaging/trust is readable")
        .filter_map(|e| {
            let name = e
                .expect("a directory entry")
                .file_name()
                .into_string()
                .ok()?;
            let n = name
                .strip_prefix("production-trust-timestamp-")?
                .strip_suffix(".dsse.json")?
                .parse::<u64>()
                .ok()?;
            let text = std::fs::read_to_string(format!("{TRUST_DIR}/{name}"))
                .expect("a timestamp file reads");
            Some((n, text))
        })
        .collect();
    out.sort_by_key(|(n, _)| *n);
    out
}

/// The timestamp body `text` carries, once its envelope type and the root's signature over it are checked; DENY on
/// the way: the publisher key does not verify the root's timestamp.
fn root_signed_timestamp(p: &TrustPolicy, text: &str) -> serde_json::Value {
    let env = json(text);
    let ptype = env["payloadType"].as_str().expect("payloadType");
    assert_eq!(ptype, "application/vnd.nv-stx.trust-timestamp.v1+json");
    let body = b64(&env["payload"]);
    let sig = b64(&env["signatures"][0]["sig"]);
    assert_eq!(env["signatures"][0]["keyid"], p.roots[0].key_id.as_str());
    assert_eq!(
        verify_signature(&p.roots[0], &pae(ptype, &body), &sig),
        Some(true)
    );
    assert_eq!(
        verify_signature(&p.publishers[0].keys[0], &pae(ptype, &body), &sig),
        Some(false)
    );
    let ts: serde_json::Value = serde_json::from_slice(&body).expect("timestamp JSON");
    assert_eq!(ts["schema"], "nv-stx.trust-timestamp.v1");
    ts
}

/// The newest committed timestamp is the one the policy's freshness came from, so a re-sign needs no edit here
/// (SIGNING-ROOTS.md, "Freshness re-sign"). Every committed timestamp is the root's, names its own sequence in its
/// file name, and the sequences run 1, 2, ... with none skipped.
#[test]
fn the_production_root_signed_the_trust_timestamp_the_policy_freshness_came_from() {
    let p = policy(POLICY);
    let all = timestamps();
    assert!(
        !all.is_empty(),
        "no production-trust-timestamp-<n>.dsse.json in packaging/trust"
    );
    for (i, (n, text)) in all.iter().enumerate() {
        assert_eq!(
            *n,
            i as u64 + 1,
            "timestamp sequences run 1, 2, ... with none skipped"
        );
        let ts = root_signed_timestamp(&p, text);
        assert_eq!(ts["sequence"], *n, "file {n}'s body names another sequence");
    }
    let (_, newest) = all.last().expect("at least one timestamp");
    let ts = root_signed_timestamp(&p, newest);
    assert_eq!(ts["sequence"], p.freshness.sequence);
    assert_eq!(ts["issued_at_s"], p.freshness.issued_at_s);
    assert_eq!(ts["expires_at_s"], p.freshness.expires_at_s);
}

#[test]
fn a_production_signed_artifact_is_accepted_by_the_production_policy() {
    // ALLOW
    assert_eq!(
        verdict(PRODUCTION_SIGNED, &policy(POLICY)),
        Ok(("verified".into(), "verified".into()))
    );
}

#[test]
fn a_pre_release_signed_artifact_is_refused_by_the_production_policy() {
    // DENY, and its control: the same artifact is accepted by the pre-release policy
    let (code, step, detail) = verdict(PRE_RELEASE_SIGNED, &policy(POLICY)).expect_err("refused");
    assert_eq!((code, step), (DepCode::SignerNotTrusted, 10), "{detail}");
    assert_eq!(
        verdict(PRE_RELEASE_SIGNED, &policy(PRE_RELEASE)),
        Ok(("verified".into(), "verified".into()))
    );
    // and the other way round: the pre-release policy does not trust a production signature
    let (code, step, _) = verdict(PRODUCTION_SIGNED, &policy(PRE_RELEASE)).expect_err("refused");
    assert_eq!((code, step), (DepCode::SignerNotTrusted, 10));
}

#[test]
fn an_unlisted_key_is_refused_by_the_production_policy() {
    // DENY: an unlisted key ID, and another key under the listed publisher key ID
    for (what, blob) in [
        ("unlisted", UNLISTED_SIGNED),
        ("wrong key", WRONG_KEY_SIGNED),
    ] {
        let (code, step, detail) = verdict(blob, &policy(POLICY)).expect_err(what);
        assert_eq!(
            (code, step),
            (DepCode::SignerNotTrusted, 10),
            "{what}: {detail}"
        );
    }
}

#[test]
fn a_fixture_key_in_the_production_policy_is_refused() {
    // DENY (INV-DEP-52, F83)
    let renamed = POLICY.replace(
        "\"nvstx-prod-publisher-2026-11\"",
        "\"fixture-prod-publisher-2026-11\"",
    );
    assert_ne!(renamed, POLICY);
    assert!(TrustPolicy::from_json(renamed.as_bytes()).is_err());
}
