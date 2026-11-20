//! `nv-stxctl package verify <file.nvx> --trust-policy <policy.json> [--trust-timestamp <envelope.dsse.json>]
//! [--output json]` (S5.3 = WP-D4-03 task 2, production signing): verifies a signed `.nvx` against a trust root,
//! offline, with no node, no management API and no profile.
//!
//! - The checks are `nv_stx_package::verify_target_independent` in production mode: SEAM-19 §3.15 steps 2-4 and 9-14
//!   (container, manifest, digests, source rules, the release signature by an admitted publisher key, provenance,
//!   revocation and freshness, anti-rollback, `development_only`), the console precheck path of SEAM-23 §3.16.3. Steps
//!   5-8 need a target's facts and are never run here, so they are reported as not evaluated, never as a pass: a card
//!   still runs the full `verify_stream` when the package is uploaded (INV-CON-20).
//! - The trust policy is parsed only by `TrustPolicy::from_json`, as the console and the agent do. A `fixture`-class
//!   policy is never a trust root (SEAM-19 INV-DEP-52; the agent's `admissible_policy`): a usage error, never a pass.
//! - `--trust-timestamp`: the trust-root-signed timestamp the policy's `freshness` came from. It must verify under
//!   `verify_trust_timestamp` against the policy's own roots and its block must equal the policy's `freshness` exactly
//!   (the console's rule for a first policy, SEAM-23 INV-CON-53); otherwise a usage error. Without it the policy's
//!   `freshness` is taken as given (the operator supplied the policy file) and the output says so.
//! - Time is this host's clock (seconds since the Unix epoch): step 12 refuses a policy whose freshness has expired
//!   (`DEP_REVOCATION_STALE`).
//! - A refusal is the verifier's SEAM-19 §6 code (`DEP_SIGNER_NOT_TRUSTED`, `DEP_SIGNATURE_REQUIRED`, ...), whose
//!   registered kind gives the exit (SEAM-20 §3.26: `permission_denied` is 4); `--output json` also prints
//!   `{"verified":false,"code":…,"step":…,"reason":…,"error":{"detail_code":…}}`, so the agent envelope's error names it.

use std::io::{BufReader, Write};

use nv_stx_errors::{Effect, registry};
use nv_stx_package::trust::{TrustPolicy, verify_trust_timestamp};
use nv_stx_package::{
    AdmissionMode, DiscardSink, PolicyClass, Precheck, PrecheckPolicy, StepResult, VerifyError,
    verify_target_independent,
};

use crate::remote::{EXIT_INTERNAL, EXIT_USAGE};

pub(crate) const USAGE: &str = "usage: nv-stxctl package verify <file.nvx> --trust-policy <policy.json> \
     [--trust-timestamp <envelope.dsse.json>] [--output json]";

/// The most bytes read from one `.nvx`: twice SEAM-19's 2 GiB artifact bound, for the container's own overhead (the
/// bound `cargo xtask package-profile` reads a pin with); one more byte is `DEP_ARTIFACT_LAYOUT_INVALID`.
const MAX_NVX_BYTES: u64 = 2 * nv_stx_package::manifest::MAX_ARTIFACT_BYTES;

/// Whether `argv` is `package verify …`.
pub(crate) fn is_package_verify(argv: &[&str]) -> bool {
    matches!(argv, ["package", "verify", ..])
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Args<'a> {
    file: &'a str,
    policy: &'a str,
    timestamp: Option<&'a str>,
    json: bool,
}

/// Parses `package verify …`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv<'a>(argv: &[&'a str]) -> Result<Args<'a>, String> {
    let mut file = None;
    let mut policy = None;
    let mut timestamp = None;
    let mut json = false;
    let mut it = argv.iter().skip(2);
    while let Some(a) = it.next() {
        match *a {
            "--trust-policy" if policy.is_none() => {
                policy = Some(*it.next().ok_or("--trust-policy needs a file")?);
            }
            "--trust-timestamp" if timestamp.is_none() => {
                timestamp = Some(*it.next().ok_or("--trust-timestamp needs a file")?);
            }
            // `main` passes `json` under `--output agent|json|raw` and `table` under `--output table`
            "--output" => match it.next() {
                Some(&"json") => json = true,
                Some(&"table") => json = false,
                _ => return Err("--output takes json or table".to_owned()),
            },
            f if !f.starts_with("--") && file.is_none() => file = Some(f),
            other => return Err(format!("unexpected argument {other}")),
        }
    }
    Ok(Args {
        file: file.ok_or("no .nvx file given")?,
        policy: policy.ok_or("--trust-policy is required (the trust root to verify against)")?,
        timestamp,
        json,
    })
}

/// The policy at `policy` (and, with `timestamp`, its freshness proven by the root-signed envelope there), or a usage
/// message. Never a fixture policy.
fn load_policy(policy: &str, timestamp: Option<&str>) -> Result<TrustPolicy, String> {
    let bytes =
        std::fs::read(policy).map_err(|e| format!("cannot read the trust policy {policy}: {e}"))?;
    let p = TrustPolicy::from_json(&bytes).map_err(|e| {
        format!(
            "the trust policy {policy} is not a valid trust-policy.v1: {}",
            e.0
        )
    })?;
    // SEAM-19 INV-DEP-52: a fixture policy is never a trust root outside the fixture beds
    if p.policy_class == PolicyClass::Fixture {
        return Err(format!(
            "the trust policy {policy} is fixture-class: it is never a trust root (SEAM-19 INV-DEP-52)"
        ));
    }
    if let Some(ts) = timestamp {
        let env =
            std::fs::read(ts).map_err(|e| format!("cannot read the trust timestamp {ts}: {e}"))?;
        // the console's first-policy rule (INV-CON-53): the policy's own roots sign it, and its block IS the policy's
        let verified = verify_trust_timestamp(&env, &p.roots).map_err(|e| {
            format!(
                "the trust timestamp {ts} does not verify under the policy's roots ({})",
                e.reason()
            )
        })?;
        if verified != p.freshness {
            return Err(format!(
                "the trust timestamp {ts} (sequence {}) is not the one the policy's freshness came from (sequence {})",
                verified.sequence, p.freshness.sequence
            ));
        }
    }
    Ok(p)
}

/// The policy class's schema word.
fn class_name(c: PolicyClass) -> &'static str {
    match c {
        PolicyClass::Production => "production",
        PolicyClass::PreRelease => "pre-release",
        PolicyClass::Fixture => "fixture",
    }
}

/// Verifies the `.nvx` at `file` under `policy` at `now` (seconds since the Unix epoch): the target-independent half of
/// SEAM-19 §3.15 in production mode.
///
/// # Errors
/// The first refusing step's rejection, or a read error.
pub(crate) fn verify_file(
    file: &str,
    policy: &TrustPolicy,
    now: u64,
) -> Result<Precheck, VerifyError> {
    let f = std::fs::File::open(file).map_err(VerifyError::Io)?;
    let pre = PrecheckPolicy {
        mode: AdmissionMode::Production,
        trust: Some(policy),
        now_unix_s: Some(now),
        expected_digest: None,
        max_bytes: MAX_NVX_BYTES,
    };
    verify_target_independent(BufReader::new(f), &pre, &mut DiscardSink)
}

/// This host's clock, seconds since the Unix epoch (0 before it: step 12 then refuses, never a pass).
fn now_unix_s() -> u64 {
    // the workstation's wall clock bounds the trust policy's validity window, as `nv-stx-plugin`'s core self-verify
    // and the console's precheck use their own: an offline verify has no SEAM-06 trusted time, it admits nothing on a
    // card (the card re-verifies under its own time at upload), and nothing here fences or orders
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The verb at this host's clock. Returns the exit code.
pub(crate) fn cli(argv: &[&str], out: &mut impl Write, err: &mut impl Write) -> u8 {
    cli_at(argv, now_unix_s(), out, err)
}

/// The verb at `now`: parse, load the policy, verify, report. Returns the exit code.
pub(crate) fn cli_at(argv: &[&str], now: u64, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let args = match parse_argv(argv) {
        Ok(a) => a,
        Err(m) => {
            let _ = writeln!(err, "nv-stxctl: {m}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    let policy = match load_policy(args.policy, args.timestamp) {
        Ok(p) => p,
        Err(m) => {
            let _ = writeln!(err, "nv-stxctl: {m}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match verify_file(args.file, &policy, now) {
        Ok(pc) => {
            report(&pc, &policy, args.timestamp.is_some(), args.json, out);
            0
        }
        Err(VerifyError::Rejected(r)) => {
            let code = r.code.as_str();
            // the code's registered kind gives the exit; every verification refusal has effect none (INV-DEP-13)
            let exit = registry::lookup_name(code)
                .and_then(|e| nv_stx_errors::map::cli::exit_code(e.kind(), Effect::None))
                .unwrap_or(EXIT_INTERNAL);
            if args.json {
                let doc = serde_json::json!({
                    "verified": false,
                    "code": code,
                    "step": r.step(),
                    "reason": r.detail,
                    "error": { "detail_code": code },
                });
                let _ = writeln!(out, "{doc}");
            }
            let _ = writeln!(
                err,
                "nv-stxctl: {code} (step {}): {} (policy {} generation {})",
                r.step(),
                r.detail,
                class_name(policy.policy_class),
                policy.generation
            );
            exit
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: cannot read the package {}: {e}", args.file);
            EXIT_INTERNAL
        }
    }
}

/// Prints a verified precheck: one JSON document, or one human line.
fn report(pc: &Precheck, policy: &TrustPolicy, timestamp: bool, json: bool, out: &mut impl Write) {
    let not_evaluated: Vec<u8> = pc
        .steps
        .iter()
        .filter(|(_, s)| *s == StepResult::NotEvaluated)
        .map(|(n, _)| *n)
        .collect();
    let key = pc.signers.first().map(|s| s.key_id.as_str());
    let m = &pc.manifest;
    if json {
        let signers: Vec<serde_json::Value> = pc
            .signers
            .iter()
            .map(|s| {
                serde_json::json!({
                    "key_id": s.key_id,
                    "publisher_id": s.publisher_id,
                    "alg": s.alg.as_str(),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "verified": true,
            "artifact_digest": pc.artifact_digest.to_string(),
            "artifact_kind": m.artifact_kind.as_str(),
            "name": m.name,
            "version": m.version,
            "publisher_id": m.publisher.id,
            "publisher_key_id": key,
            "signers": signers,
            "signature_status": pc.signature_status.as_str(),
            "provenance_status": pc.provenance_status.as_str(),
            "policy_class": class_name(policy.policy_class),
            "policy_generation": pc.trust_generation.to_string(),
            "freshness_sequence": policy.freshness.sequence.to_string(),
            "freshness_expires_at_s": policy.freshness.expires_at_s.to_string(),
            "trust_timestamp": if timestamp { "verified" } else { "not_supplied" },
            "steps_not_evaluated": not_evaluated,
        });
        let _ = writeln!(out, "{doc}");
    } else {
        let _ = writeln!(
            out,
            "verified: {} {} {} ({}), publisher {} key {}, {} policy generation {}; steps {:?} need a target and are \
             checked by the card",
            pc.artifact_digest,
            m.name,
            m.version,
            m.artifact_kind.as_str(),
            m.publisher.id,
            key.unwrap_or("-"),
            class_name(policy.policy_class),
            pc.trust_generation,
            not_evaluated
        );
    }
}

#[cfg(test)]
#[path = "package_tests.rs"]
mod tests;
