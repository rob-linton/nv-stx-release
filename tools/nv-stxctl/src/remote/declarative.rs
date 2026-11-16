//! Declarative `apply` (S2.19 slice 3; plan `PLANS/implementation/notes/S2.19-agent-cli.md` §2 rule 9):
//! `system observability apply --file <sinks.json> [--dry-run] [--if-match <g>] [--idempotency-key <k>]`.
//!
//! - **Read first.** `GET /v1/system/observability/config`, then the file's document is compared, as canonical JSON
//!   (member order and whitespace ignored), with the stored document the answer describes. Equal: the result is
//!   `{"changed":false,…}`, exit 0, and no write is sent.
//! - **What the node never serves.** A sink's `endpoint` is class S3 (SEAM-18 §3.2): the read omits it, so a document
//!   holding one can never be proven equal to the stored one. Its paths are listed in `unverifiable` (never their
//!   values) and the document is written: an unproven equality never skips a write.
//! - **Write.** `PUT` of the file's exact bytes with `If-Match` set to the generation just read (an explicit
//!   `--if-match` wins; the node takes `"0"` while nothing is stored), under the caller's `Idempotency-Key` or one from
//!   the OS CSPRNG ([`super::idem::generate`]), which the envelope echoes. A stale generation is the node's 412, exit 6
//!   (SEAM-20 §3.26); a lost answer is 12 with the key to replay.
//! - **`--dry-run`.** No write: `POST /v1/system/observability/config/validate` of the same bytes, and the result is the
//!   RFC 6902 patch from the stored document to the file's ([`diff`]) with `"validated_by":"server"` and the node's
//!   answer. If the validate route is not reachable the result says `"validated_by":"none"` and why: a client diff
//!   only, never called server-validated. A refused document exits by its problem.
//! - **Modes.** This runs under `--output agent` (the default) and for every `--dry-run`. `--output json|table` without
//!   `--dry-run` keep the single `PUT` they always sent, so their bytes stay what callers read.

use std::io::Write;
use std::path::Path;

use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_mgmt_api::health::get_request;
use nv_stx_mgmt_api::observability::{
    CONFIG_PATH, MAX_CONFIG_BYTES, ObservabilityConfigView, SINKS_SCHEMA,
};
use nv_stx_mgmt_api::package::UploadClient;
use serde_json::{Value, json};

use super::{
    EXIT_INTERNAL, EXIT_USAGE, Remote, USER_AGENT, apply_replay_line, exchange, idem, print_body,
    print_identity, problem_exit, report_failure, request_error, transport_exit,
};

/// One RFC 6901 reference token: `~` as `~0`, `/` as `~1`.
pub(crate) fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// The RFC 6902 JSON Patch that turns `from` into `to`: `add`, `remove` and `replace` operations only, objects member
/// by member (in key order), arrays index by index (extra elements added in order, surplus ones removed from the end
/// first, so every index is valid when its operation applies), anything else replaced whole. Equal values give `[]`.
pub(crate) fn diff(from: &Value, to: &Value) -> Vec<Value> {
    let mut ops = Vec::new();
    diff_at(&mut ops, String::new(), from, to);
    ops
}

fn diff_at(ops: &mut Vec<Value>, path: String, from: &Value, to: &Value) {
    if from == to {
        return;
    }
    match (from, to) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, va) in a {
                let p = format!("{path}/{}", escape(k));
                match b.get(k) {
                    Some(vb) => diff_at(ops, p, va, vb),
                    None => ops.push(json!({"op": "remove", "path": p})),
                }
            }
            for (k, vb) in b.iter().filter(|(k, _)| !a.contains_key(*k)) {
                ops.push(
                    json!({"op": "add", "path": format!("{path}/{}", escape(k)), "value": vb}),
                );
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for (i, (va, vb)) in a.iter().zip(b).enumerate() {
                diff_at(ops, format!("{path}/{i}"), va, vb);
            }
            for (i, vb) in b.iter().enumerate().skip(a.len()) {
                ops.push(json!({"op": "add", "path": format!("{path}/{i}"), "value": vb}));
            }
            for i in (b.len()..a.len()).rev() {
                ops.push(json!({"op": "remove", "path": format!("{path}/{i}")}));
            }
        }
        _ => ops.push(json!({"op": "replace", "path": path, "value": to})),
    }
}

/// The stored document a read describes, in the document's own form (`schema`, then each sink's `name`, `kind`,
/// `planes` and `audit_ack`); `None` while nothing is stored (generation 0). The endpoint is not in the read.
pub(crate) fn stored_document(view: &ObservabilityConfigView) -> Option<Value> {
    if view.generation == "0" {
        return None;
    }
    let sinks: Vec<Value> = view
        .sinks
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "kind": s.kind,
                "planes": s.planes,
                "audit_ack": s.audit_ack,
            })
        })
        .collect();
    Some(json!({"schema": SINKS_SCHEMA, "sinks": sinks}))
}

/// The file's document without what the node never serves (each sink's `endpoint`), and those members' paths.
pub(crate) fn comparable(doc: &Value) -> (Value, Vec<String>) {
    let mut doc = doc.clone();
    let mut hidden = Vec::new();
    if let Some(sinks) = doc.get_mut("sinks").and_then(Value::as_array_mut) {
        for (i, s) in sinks.iter_mut().enumerate() {
            if let Some(o) = s.as_object_mut()
                && o.remove("endpoint").is_some()
            {
                hidden.push(format!("/sinks/{i}/endpoint"));
            }
        }
    }
    (doc, hidden)
}

/// What a read and the file give: the stored generation, whether a write is needed, the patch and the unverifiable
/// paths (`None` for the patch when the file is not JSON: the node judges it).
pub(crate) struct Plan {
    pub(crate) generation: u64,
    pub(crate) changed: bool,
    pub(crate) patch: Option<Vec<Value>>,
    pub(crate) unverifiable: Vec<String>,
}

/// Compares the file's bytes with the read `view`.
pub(crate) fn plan(view: &ObservabilityConfigView, file: &[u8]) -> Option<Plan> {
    let generation = view
        .generation
        .parse::<u64>()
        .ok()
        .filter(|_| view.generation.bytes().all(|b| b.is_ascii_digit()))?;
    let stored = stored_document(view);
    let Ok(doc) = serde_json::from_slice::<Value>(file) else {
        return Some(Plan {
            generation,
            changed: true,
            patch: None,
            unverifiable: Vec::new(),
        });
    };
    let (wanted, unverifiable) = comparable(&doc);
    let current = stored.unwrap_or(Value::Null);
    let patch = diff(&current, &wanted);
    // equal only when proven: something stored, no difference, nothing the read could not show
    let changed = current.is_null() || !patch.is_empty() || !unverifiable.is_empty();
    Some(Plan {
        generation,
        changed,
        patch: Some(patch),
        unverifiable,
    })
}

/// `body` as a JSON value text: spliced when it is one well-formed JSON text, else a JSON string.
fn spliced(body: &[u8]) -> String {
    if serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok() {
        String::from_utf8_lossy(body).trim().to_owned()
    } else {
        Value::String(String::from_utf8_lossy(body).into_owned()).to_string()
    }
}

/// The run: see the module documentation.
#[allow(clippy::too_many_arguments)]
pub(super) fn observability_apply(
    r: &Remote,
    pin: MgmtPin,
    client: &UploadClient<'_>,
    host: &str,
    token: Option<&str>,
    (file, if_match, key, dry_run): (&Path, Option<u64>, Option<&str>, bool),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    // the file first: an unreadable or oversized one is refused before anything is sent
    let payload = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: cannot read {}: {e}", file.display());
            return EXIT_USAGE;
        }
    };
    if payload.len() > MAX_CONFIG_BYTES {
        let _ = writeln!(
            err,
            "nv-stxctl: {} is larger than {MAX_CONFIG_BYTES} bytes",
            file.display()
        );
        return EXIT_USAGE;
    }
    // the read: the generation and the stored document
    let req = match get_request(CONFIG_PATH, host, token, USER_AGENT) {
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
    let Some(p) = serde_json::from_slice::<ObservabilityConfigView>(&body)
        .ok()
        .and_then(|v| plan(&v, &payload))
    else {
        let _ = writeln!(
            err,
            "nv-stxctl: HTTP {status} without an observability configuration and its decimal generation"
        );
        return EXIT_INTERNAL;
    };
    let tag = if_match.unwrap_or(p.generation);
    let patch = p
        .patch
        .as_ref()
        .map_or_else(|| "null".to_owned(), |d| Value::from(d.clone()).to_string());
    let unverifiable = Value::from(p.unverifiable.clone()).to_string();
    if dry_run {
        return dry_run_validate(
            (r, pin, client, host),
            &payload,
            &p,
            tag,
            (&patch, &unverifiable),
            out,
            err,
        );
    }
    if !p.changed {
        let _ = writeln!(
            out,
            "{{\"changed\":false,\"generation\":\"{}\"}}",
            p.generation
        );
        return 0;
    }
    // per SEAM-17 §3.24.1: the caller's key, else one from the OS CSPRNG; a failed source sends nothing
    let key = match key.map_or_else(idem::generate, |k| Ok(k.to_owned())) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    let replay = apply_replay_line(&key, Some(tag));
    let head = match client.observability_apply_head(Some(tag), &key, payload.len()) {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
            return EXIT_USAGE;
        }
    };
    match exchange(r, pin, &[head.as_bytes(), &payload]) {
        Ok((status, body)) if (200..300).contains(&status) => {
            let _ = writeln!(
                out,
                "{{\"changed\":true,\"if_match\":\"{tag}\",\"unverifiable\":{unverifiable},\"response\":{}}}",
                spliced(&body)
            );
            0
        }
        Ok((status, body)) => {
            // a stale generation is the node's 412: exit 6 by its problem (SEAM-20 §3.26)
            print_body(r, &body, out);
            let _ = writeln!(err, "HTTP {status}");
            let _ = writeln!(err, "{replay}");
            problem_exit(&body)
        }
        Err(f) => {
            report_failure(r, &f, err);
            // SEAM-20 INV-ERR-14: a lost answer to a mutation names the key that replays it, never a new one
            let _ = writeln!(err, "{replay}");
            transport_exit(&f, true)
        }
    }
}

/// `--dry-run`: the node's validate route on the same bytes, then the result; nothing is written.
fn dry_run_validate(
    (r, pin, client, host): (&Remote, MgmtPin, &UploadClient<'_>, &str),
    payload: &[u8],
    p: &Plan,
    tag: u64,
    (patch, unverifiable): (&str, &str),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let head = match client.observability_validate_head(payload.len()) {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
            return EXIT_USAGE;
        }
    };
    let (validated_by, validation) = match exchange(r, pin, &[head.as_bytes(), payload]) {
        Ok((status, body)) if (200..300).contains(&status) => ("server", spliced(&body)),
        Ok((status, body)) => {
            // the node refused the document: that is the dry run's answer
            print_body(r, &body, out);
            let _ = writeln!(err, "HTTP {status}");
            return problem_exit(&body);
        }
        Err(f) => {
            // never claimed: the validate route gave no answer, so the result is a client diff only
            report_failure(r, &f, err);
            let why = format!("the validate route gave no answer: {}", f.msg);
            ("none", Value::String(why).to_string())
        }
    };
    let _ = writeln!(
        out,
        "{{\"dry_run\":true,\"changed\":{},\"generation\":\"{}\",\"if_match\":\"{tag}\",\"diff\":{patch},\
         \"unverifiable\":{unverifiable},\"validated_by\":\"{validated_by}\",\"validation\":{validation}}}",
        p.changed, p.generation
    );
    0
}

#[cfg(test)]
mod tests;
