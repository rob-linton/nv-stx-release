//! Declarative `trust apply --file <policy.json> [--dry-run] [--idempotency-key <k>] [--timestamp <envelope>]` (S2.19
//! slice 13; plan `PLANS/implementation/notes/S2.19-agent-cli.md` §2 rule 9), on the shared pieces of
//! [`super`]. `trust get` is the same read as `trust show`.
//!
//! - **Read first.** `GET /v1/system/trust` (`system.trust.get`): the policy's generation and its view. The view never
//!   carries public key bytes (S1.6 S6-R20), so the stored document is rebuilt in the document's own form
//!   ([`stored_document`]: each key's `key_id`, `alg` and `fingerprint` as `sha256:<hex>`, the freshness times in
//!   seconds) and the file's document is compared without each key's `public_key` ([`comparable`]). That is still a
//!   proof: the file is first parsed with the node's own parser, `nv_stx_package::TrustPolicy::from_json`, which refuses
//!   a key whose fingerprint is not the SHA-256 of its `public_key`, so equal fingerprints are equal keys. A file that
//!   parser refuses is never called equal: it is sent, and the node judges it.
//! - **What the view drops.** A retired `allowed_kinds` or `allowed_classes` entry (operator ruling q78) is skipped by
//!   the parser and absent from the view: a file naming one differs from the read, so it is written; a stored one the
//!   file omits cannot be seen, and the two are equal by everything the verifier enforces.
//! - **No policy.** With no admissible policy the view has no generation, and the node refuses every `If-Match`: the
//!   first policy comes only from operator provisioning (`trust reprovision`). The run says so and exits 6
//!   (`state_conflict`) with nothing written.
//! - **Write.** `PUT /v1/system/trust` of the file's exact bytes (at most [`MAX_POLICY_BYTES`]) with `If-Match:
//!   "<generation read>"`, the caller's `Idempotency-Key` or one from the OS CSPRNG (echoed), and with `--timestamp` the
//!   envelope a changed `freshness` needs, as `trust update` sends it. A stale generation is the node's 412, exit 6.
//! - **`--dry-run`.** The node has no trust validate route (no `system.trust.validate` in the route registry), so the
//!   dry run sends nothing after the read: the RFC 6902 patch, `"validated_by":"none"`.

use std::io::Write;
use std::path::Path;

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_mgmt_api::health::get_request;
use nv_stx_mgmt_api::package::UploadClient;
use nv_stx_mgmt_api::trust::{KeyView, TRUST_PATH, TrustView};
use nv_stx_package::TrustPolicy;
use serde_json::{Value, json};

use super::super::{
    EXIT_INTERNAL, EXIT_USAGE, Remote, USER_AGENT, exchange, print_body, print_identity,
    problem_exit, read_trust_timestamp, replay_line, report_failure, request_error, transport_exit,
};
use super::{
    VALIDATED_BY_NONE, compare, dry_run_line, patch_text, unchanged_line, write_key, write_once,
};

/// The largest policy file sent: `system.trust.update`'s `body.max_bytes` in the route registry.
pub(crate) const MAX_POLICY_BYTES: usize = 16 * 1024;
/// The policy document's `schema` (the only one `TrustPolicy::from_json` takes).
pub(crate) const POLICY_SCHEMA: &str = "nv-stx.trust-policy.v1";

/// A key of the view in the document's form, without its public key bytes (the view never has them).
fn key_doc(k: &KeyView) -> Value {
    json!({"key_id": k.key_id, "alg": k.alg, "fingerprint": format!("sha256:{}", k.fingerprint)})
}

/// Whole seconds of an RFC 3339 view time (the node makes it from seconds); `None` for anything else.
fn seconds(t: &nv_stx_mgmt_api::meta::Rfc3339Millis) -> Option<u64> {
    t.to_unix_millis()
        .filter(|ms| ms.is_multiple_of(1000))
        .map(|ms| ms / 1000)
}

/// The stored policy the read `view` describes, in the document's own form without public keys, with its generation;
/// `Ok(None)` when the node has no policy (no generation), `Err(())` when the view cannot be one (a generation that is
/// not decimal, or a policy member missing).
pub(crate) fn stored_document(view: &TrustView) -> Result<Option<(u64, Value)>, ()> {
    let Some(g) = view.generation.as_deref() else {
        return Ok(None);
    };
    let generation = g
        .parse::<u64>()
        .ok()
        .filter(|_| g.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(())?;
    let (Some(class), Some(f), Some(max_age)) = (
        view.policy_class.as_deref(),
        view.freshness.as_ref(),
        view.freshness_max_age_s,
    ) else {
        return Err(());
    };
    let (issued, expires) = (
        seconds(&f.issued_at).ok_or(())?,
        seconds(&f.expires_at).ok_or(())?,
    );
    let keys = |ks: &[KeyView]| ks.iter().map(key_doc).collect::<Vec<_>>();
    let doc = json!({
        "schema": POLICY_SCHEMA,
        "policy_class": class,
        "generation": generation,
        "roots": keys(&view.roots),
        "publishers": view.publishers.iter().map(|p| json!({
            "publisher_id": p.publisher_id,
            "keys": keys(&p.keys),
            "allowed_kinds": p.allowed_kinds,
            "allowed_classes": p.allowed_classes,
        })).collect::<Vec<_>>(),
        "builders": view.builders.iter().map(|b| json!({
            "builder_id": b.builder_id,
            "keys": keys(&b.keys),
            "allowed_source_repos": b.allowed_source_repos,
        })).collect::<Vec<_>>(),
        "freshness": {
            "sequence": f.sequence,
            "issued_at_s": issued,
            "expires_at_s": expires,
            "revoked_digests": f.revoked_digests,
            "revoked_keys": f.revoked_keys,
            "min_security_version": f.min_security_version,
        },
        "freshness_max_age_s": max_age,
        "anti_rollback": view.anti_rollback,
    });
    Ok(Some((generation, doc)))
}

/// The file's document without each key's `public_key` (roots, publishers' and builders' keys): what the read can be
/// compared with. Call it only on a document `TrustPolicy::from_json` accepted (its fingerprints are proven).
pub(crate) fn comparable(doc: &Value) -> Value {
    let mut doc = doc.clone();
    let strip = |keys: Option<&mut Value>| {
        for k in keys.and_then(Value::as_array_mut).into_iter().flatten() {
            if let Some(o) = k.as_object_mut() {
                o.remove("public_key");
            }
        }
    };
    strip(doc.get_mut("roots"));
    for rules in ["publishers", "builders"] {
        for r in doc
            .get_mut(rules)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            strip(r.get_mut("keys"));
        }
    }
    doc
}

/// Whether the file must be written and the patch from the stored document (`None` for a file the node's parser
/// refuses: never equal, the node judges it).
pub(crate) fn plan(current: &Value, file: &[u8]) -> (bool, Option<Vec<Value>>) {
    let wanted = TrustPolicy::from_json(file)
        .ok()
        .and_then(|_| serde_json::from_slice::<Value>(file).ok());
    match wanted {
        Some(doc) => {
            let (changed, patch) = compare(current, &comparable(&doc), &[]);
            (changed, Some(patch))
        }
        None => (true, None),
    }
}

/// The run: see the module documentation.
#[allow(clippy::too_many_arguments)]
pub(in crate::remote) fn apply(
    r: &Remote,
    pin: MgmtPin,
    client: &UploadClient<'_>,
    host: &str,
    token: Option<&str>,
    (file, key, dry_run, timestamp): (&Path, Option<&str>, bool, Option<&Path>),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    // the files first: an unreadable or oversized one is refused before anything is sent
    let payload = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: cannot read {}: {e}", file.display());
            return EXIT_USAGE;
        }
    };
    if payload.len() > MAX_POLICY_BYTES {
        let _ = writeln!(
            err,
            "nv-stxctl: {} is larger than {MAX_POLICY_BYTES} bytes",
            file.display()
        );
        return EXIT_USAGE;
    }
    let ts = match timestamp.map(read_trust_timestamp).transpose() {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    // the read: the generation and the stored policy
    let req = match get_request(TRUST_PATH, host, token, USER_AGENT) {
        Ok(q) => q,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
            return EXIT_USAGE;
        }
    };
    let (status, body) = match exchange(r, pin, &[req.as_bytes()]) {
        Ok(a) => a,
        Err(f) => {
            report_failure(r, &f, err);
            // a GET: nothing was done
            return transport_exit(&f, false);
        }
    };
    print_identity(r, pin, err);
    if !(200..300).contains(&status) {
        print_body(r, &body, out);
        let _ = writeln!(err, "HTTP {status}");
        return problem_exit(&body);
    }
    let stored = serde_json::from_slice::<TrustView>(&body)
        .map_err(drop)
        .and_then(|v| stored_document(&v));
    let (generation, current) = match stored {
        Ok(Some(s)) => s,
        Ok(None) => {
            let _ = writeln!(
                err,
                "nv-stxctl: the node has no trust policy to replace (no generation): the first policy comes only from \
                 operator provisioning (`trust reprovision`); nothing written"
            );
            return exit_code(ErrorKind::StateConflict, Effect::None).unwrap_or(EXIT_INTERNAL);
        }
        Err(()) => {
            let _ = writeln!(
                err,
                "nv-stxctl: HTTP {status} without a trust policy view and its decimal generation"
            );
            return EXIT_INTERNAL;
        }
    };
    let (changed, patch) = plan(&current, &payload);
    let g = generation.to_string();
    if dry_run {
        // no trust validate route exists: a client diff only, nothing sent after the read
        let _ = writeln!(
            out,
            "{}",
            dry_run_line(
                (changed, &g, &g),
                (&patch_text(patch.as_deref()), "[]"),
                "none",
                &Value::from(VALIDATED_BY_NONE).to_string(),
            )
        );
        return 0;
    }
    if !changed {
        let _ = writeln!(out, "{}", unchanged_line(&g));
        return 0;
    }
    // per SEAM-17 §3.24.1: the caller's key, else one from the OS CSPRNG; a failed source sends nothing
    let key = match write_key(key) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    // the replay is the same PUT: `trust update` with this generation, key, file and envelope
    let replay = replay_line(&key, generation, ts.is_some());
    let head = match client.trust_update_head(generation, &key, ts.as_deref(), payload.len()) {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
            return EXIT_USAGE;
        }
    };
    write_once((r, pin), (&head, &payload), (&g, "[]"), &replay, out, err)
}
