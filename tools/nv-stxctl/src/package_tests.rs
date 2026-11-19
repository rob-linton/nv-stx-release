//! `package verify` (S5.3 = WP-D4-03 task 2): the committed production-roots fixtures
//! (`crates/nv-stx-package/tests/data/production-roots/`, signed in the production ceremony; no private key here)
//! verified offline against the committed trust policies, through the verb.
//!
//! - ALLOW: the production-signed package verifies under the production policy (exit 0, the production publisher key
//!   ID in the output), with and without the policy's root-signed trust timestamp.
//! - DENY: the pre-release-signed, unlisted-key and wrong-key packages are refused `DEP_SIGNER_NOT_TRUSTED` (exit 4);
//!   an unsigned package `DEP_SIGNATURE_REQUIRED` (exit 4); an expired freshness `DEP_REVOCATION_STALE` (exit 10).
//! - The policy, not the key, decides: the pre-release-signed package verifies under the pre-release policy, and the
//!   production one is refused there.
//! - The trust inputs: no policy, a fixture policy, a malformed policy and a timestamp that is not the policy's root's
//!   are usage errors (exit 2), never a pass.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;

use super::*;
use crate::remote::Output;

const ROOTS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-package/tests/data/production-roots"
);
const TRUST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/trust");
const UNSIGNED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schemas/formats/fixtures/artifact/unsigned-production.nvx"
);
const FIXTURE_POLICY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schemas/formats/fixtures/artifact/policy-fixture.json"
);
const PROD_PUBLISHER: &str = "nvstx-prod-publisher-2026-11";
const EXIT_PERMISSION: u8 = 4;
const EXIT_UNAVAILABLE: u8 = 10;

fn nvx(name: &str) -> String {
    format!("{ROOTS}/{name}.nvx")
}

fn policy_path(class: &str) -> String {
    format!("{TRUST}/{class}.trust-policy.json")
}

fn timestamp_path(class: &str) -> String {
    format!("{TRUST}/{class}-trust-timestamp-1.dsse.json")
}

fn policy(class: &str) -> TrustPolicy {
    TrustPolicy::from_json(&std::fs::read(policy_path(class)).unwrap()).unwrap()
}

/// One hour after `class`'s policy freshness was issued: inside its window, whatever today's date is.
fn fresh(class: &str) -> u64 {
    policy(class).freshness.issued_at_s + 3600
}

/// Runs the verb at `now` on `package verify <args…>`.
fn run(args: &[&str], now: u64) -> (u8, String, String) {
    let mut argv = vec!["package", "verify"];
    argv.extend_from_slice(args);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let rc = cli_at(&argv, now, &mut out, &mut err);
    (
        rc,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The verb's JSON answer for `file` under `class`'s policy.
fn verify_json(file: &str, class: &str, now: u64) -> (u8, serde_json::Value, String) {
    let p = policy_path(class);
    let (rc, out, err) = run(&[file, "--trust-policy", &p, "--output", "json"], now);
    let v = serde_json::from_str(out.trim()).unwrap_or(serde_json::Value::Null);
    (rc, v, err)
}

/// ALLOW: the production-signed package verifies under the production policy, offline: exit 0, `verified`, the
/// production publisher key, the policy's class and generation, signature and provenance verified, and steps 5-8
/// reported as not evaluated (never a pass). With the policy's root-signed timestamp the freshness is `verified`.
#[test]
fn s53_a_production_signed_package_verifies_under_the_production_policy() {
    let now = fresh("production");
    let (rc, v, err) = verify_json(&nvx("signed-production"), "production", now);
    assert_eq!(rc, 0, "{err}");
    assert!(err.is_empty(), "{err}");
    assert_eq!(v["verified"], true);
    assert_eq!(v["publisher_key_id"], PROD_PUBLISHER);
    assert_eq!(v["signers"][0]["key_id"], PROD_PUBLISHER);
    assert_eq!(v["policy_class"], "production");
    assert_eq!(v["policy_generation"], "1");
    assert_eq!(v["signature_status"], "verified");
    assert_eq!(v["provenance_status"], "verified");
    assert_eq!(v["trust_timestamp"], "not_supplied");
    assert_eq!(v["steps_not_evaluated"], serde_json::json!([5, 6, 7, 8]));
    let digest = v["artifact_digest"].as_str().unwrap();
    assert!(
        digest.starts_with("sha256:") && digest.len() == 71,
        "{digest}"
    );
    // the digest is the verifier's own, independent of this verb's report
    let pc = verify_file(&nvx("signed-production"), &policy("production"), now).unwrap();
    assert_eq!(digest, pc.artifact_digest.to_string());

    // with the policy's root-signed trust timestamp
    let (rc, out, err) = run(
        &[
            &nvx("signed-production"),
            "--trust-policy",
            &policy_path("production"),
            "--trust-timestamp",
            &timestamp_path("production"),
            "--output",
            "json",
        ],
        now,
    );
    assert_eq!(rc, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["trust_timestamp"], "verified");
    assert_eq!(v["freshness_sequence"], "1");

    // the human line names the digest and the key
    let (rc, out, _) = run(
        &[
            &nvx("signed-production"),
            "--trust-policy",
            &policy_path("production"),
        ],
        now,
    );
    assert_eq!(rc, 0);
    assert!(out.starts_with("verified: sha256:"), "{out}");
    assert!(out.contains(PROD_PUBLISHER), "{out}");
    assert!(out.contains("production policy generation 1"), "{out}");
}

/// DENY: the same artifact signed with the pre-release keys, with an unlisted key, and with another key under the
/// production publisher's key ID are each refused `DEP_SIGNER_NOT_TRUSTED` at step 10, exit 4 (permission_denied).
#[test]
fn s53_pre_release_unlisted_and_wrong_key_packages_are_refused_signer_not_trusted() {
    let now = fresh("production");
    for name in ["signed-pre-release", "signed-unlisted", "signed-wrong-key"] {
        let (rc, v, err) = verify_json(&nvx(name), "production", now);
        assert_eq!(rc, EXIT_PERMISSION, "{name}: {err}");
        assert!(err.contains("DEP_SIGNER_NOT_TRUSTED"), "{name}: {err}");
        assert_eq!(v["verified"], false, "{name}");
        assert_eq!(v["code"], "DEP_SIGNER_NOT_TRUSTED", "{name}");
        assert_eq!(v["step"], 10, "{name}");
        assert_eq!(
            v["error"]["detail_code"], "DEP_SIGNER_NOT_TRUSTED",
            "{name}"
        );
        // the human form refuses the same way, with nothing on stdout
        let (rc, out, err) = run(
            &[&nvx(name), "--trust-policy", &policy_path("production")],
            now,
        );
        assert_eq!(rc, EXIT_PERMISSION, "{name}");
        assert!(out.is_empty(), "{name}: {out}");
        assert!(err.contains("DEP_SIGNER_NOT_TRUSTED"), "{name}: {err}");
    }
}

/// DENY: an unsigned package (the reference fixture with provenance and no release envelope) is refused
/// `DEP_SIGNATURE_REQUIRED` at step 10, exit 4.
#[test]
fn s53_an_unsigned_package_is_refused_signature_required() {
    let (rc, v, err) = verify_json(UNSIGNED, "production", fresh("production"));
    assert_eq!(rc, EXIT_PERMISSION, "{err}");
    assert_eq!(v["code"], "DEP_SIGNATURE_REQUIRED");
    assert_eq!(v["step"], 10);
    assert!(err.contains("DEP_SIGNATURE_REQUIRED"), "{err}");
}

/// The policy, not the key, decides: the pre-release-signed package verifies under the pre-release policy (its
/// publisher key named), and the production-signed one is refused there.
#[test]
fn s53_the_policy_decides_pre_release_signed_verifies_under_the_pre_release_policy() {
    let now = fresh("pre-release");
    let pre = policy("pre-release");
    let (rc, v, err) = verify_json(&nvx("signed-pre-release"), "pre-release", now);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(v["verified"], true);
    assert_eq!(v["policy_class"], "pre-release");
    assert_eq!(
        v["publisher_key_id"].as_str(),
        Some(pre.publishers[0].keys[0].key_id.as_str())
    );
    assert_ne!(v["publisher_key_id"], PROD_PUBLISHER);
    let (rc, v, _) = verify_json(&nvx("signed-production"), "pre-release", now);
    assert_eq!(rc, EXIT_PERMISSION);
    assert_eq!(v["code"], "DEP_SIGNER_NOT_TRUSTED");
}

/// DENY: once the policy's freshness has expired, step 12 refuses the production-signed package
/// `DEP_REVOCATION_STALE`, exit 10 (freshness_unavailable): this host's clock is never a reason to pass.
#[test]
fn s53_an_expired_freshness_is_refused_revocation_stale() {
    let after = policy("production").freshness.expires_at_s + 1;
    let (rc, v, err) = verify_json(&nvx("signed-production"), "production", after);
    assert_eq!(rc, EXIT_UNAVAILABLE, "{err}");
    assert_eq!(v["code"], "DEP_REVOCATION_STALE");
    assert_eq!(v["step"], 12);
}

/// DENY, the trust inputs: no policy, an unreadable or malformed policy, a fixture-class policy (SEAM-19 INV-DEP-52)
/// and a timestamp the policy's roots did not sign are usage errors (exit 2) with nothing on stdout; an unreadable
/// package is exit 1. None is ever a pass.
#[test]
fn s53_missing_malformed_or_fixture_trust_inputs_are_refused() {
    let now = fresh("production");
    let prod = nvx("signed-production");
    let p = policy_path("production");
    let bad = std::env::temp_dir().join(format!("nvstx-ctl-pkg-bad-{}.json", std::process::id()));
    std::fs::write(&bad, b"{\"schema\":\"not a policy\"}").unwrap();
    let bad = bad.to_str().unwrap().to_owned();
    let cases: [(&str, Vec<&str>); 6] = [
        ("no policy", vec![prod.as_str()]),
        ("no package", vec!["--trust-policy", p.as_str()]),
        (
            "unreadable policy",
            vec![prod.as_str(), "--trust-policy", "/nonexistent/policy.json"],
        ),
        (
            "malformed policy",
            vec![prod.as_str(), "--trust-policy", bad.as_str()],
        ),
        (
            "fixture policy",
            vec![prod.as_str(), "--trust-policy", FIXTURE_POLICY],
        ),
        (
            "undeclared option",
            vec![prod.as_str(), "--trust-policy", p.as_str(), "--key", "x"],
        ),
    ];
    for (what, args) in cases {
        let (rc, out, err) = run(&args, now);
        assert_eq!(rc, EXIT_USAGE, "{what}: {err}");
        assert!(out.is_empty(), "{what}: {out}");
        assert!(err.contains(USAGE), "{what}: {err}");
    }
    let (_, _, err) = run(&[&prod, "--trust-policy", FIXTURE_POLICY], now);
    assert!(err.contains("fixture-class"), "{err}");
    // the pre-release root's timestamp is not the production root's: refused before any verification
    let pre_ts = timestamp_path("pre-release");
    let (rc, out, err) = run(
        &[&prod, "--trust-policy", &p, "--trust-timestamp", &pre_ts],
        now,
    );
    assert_eq!(rc, EXIT_USAGE, "{err}");
    assert!(out.is_empty());
    assert!(
        err.contains("does not verify under the policy's roots (signature)"),
        "{err}"
    );
    // the production timestamp under the pre-release policy: not its root's either
    let (rc, _, err) = run(
        &[
            &nvx("signed-pre-release"),
            "--trust-policy",
            &policy_path("pre-release"),
            "--trust-timestamp",
            &timestamp_path("production"),
        ],
        fresh("pre-release"),
    );
    assert_eq!(rc, EXIT_USAGE, "{err}");
    // an unreadable package
    let (rc, _, err) = run(&["/nonexistent/x.nvx", "--trust-policy", &p], now);
    assert_eq!(rc, EXIT_INTERNAL, "{err}");
    let _ = std::fs::remove_file(&bad);
    assert!(is_package_verify(&["package", "verify"]));
    assert!(!is_package_verify(&["package", "list"]));
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

/// Through `main`'s path (`--output agent`, the default): the command is in the table, so the envelope is
/// `nv-stxctl.v1/package.verify` at authority `none`; a refusal's error names the verifier's code and its registered
/// kind. Step 10 refuses before step 12 reads the clock, so this run does not depend on today's date.
#[test]
fn s53_the_agent_envelope_names_the_command_and_the_refusal() {
    let file = nvx("signed-unlisted");
    let p = policy_path("production");
    let argv = [
        "package",
        "verify",
        file.as_str(),
        "--trust-policy",
        p.as_str(),
    ];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let rc = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(rc, EXIT_PERMISSION, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["schema"], "nv-stxctl.v1/package.verify");
    assert_eq!(v["authority"], "none");
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["kind"], "permission_denied");
    assert_eq!(v["error"]["detail_code"], "DEP_SIGNER_NOT_TRUSTED");
    assert_eq!(v["result"]["verified"], false);

    // ALLOW through the same envelope at a fixed time (the agent runner with the verb at `now`)
    let file = nvx("signed-production");
    let argv = [
        "package",
        "verify",
        file.as_str(),
        "--trust-policy",
        p.as_str(),
    ];
    let command = crate::agent::identify(&argv, false);
    assert_eq!(command.map(|c| c.id), Some("package.verify"));
    let mut inner = argv.to_vec();
    inner.extend(["--output", "json"]);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let now = fresh("production");
    let rc = crate::agent::run(
        Output::Agent,
        &argv,
        command,
        |mut o, mut e| cli_at(&inner, now, &mut o, &mut e),
        &mut out,
        &mut err,
    );
    let out = String::from_utf8(out).unwrap();
    assert_eq!(rc, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["result"]["verified"], true);
    assert_eq!(v["result"]["publisher_key_id"], PROD_PUBLISHER);
}
