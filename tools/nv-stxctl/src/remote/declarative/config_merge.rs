//! `config apply --merge <file> [--idempotency-key <k>]` (CP-001 / S4.23 T2 (b) P1): read, merge, apply, so a partial
//! document (for example one `[webhook_egress]` table) never drops the rest of the node's desired configuration.
//!
//! Why: the agent renders `services.<role>.values` verbatim as the role's whole effective configuration
//! (`nv-stx-agent` `desired_config::RoleConfig::install`), so a plain `config apply` of a document holding only the
//! new table replaces every other value of that role. `--merge` is the read-modify-write the operator would otherwise
//! do by hand, under the node's own revision check.
//!
//! - **Read.** `GET /v1/system/config` (`system.config.get`): the applied document (`desired`, `null` before the
//!   first apply, read as `{"services":[]}`) and its `generation`.
//! - **Merge** ([`merge_documents`]). `services` is an array of `{service, values}` entries: each entry of the file is
//!   matched to the read document's entry by its `service` name, never by position, and the array is never replaced
//!   whole. Inside a matched entry, every member but `service` is deep-merged: objects recurse, and a scalar or an
//!   array replaces the read value. A file entry for a role the read document has no entry for is appended, so the
//!   result always holds it. Any other top-level member is deep-merged the same way (the node judges it).
//! - **Apply.** `POST /v1/system/config/apply` of the merged document with `If-Match: "<generation read>"` and the
//!   caller's `Idempotency-Key` or one from the OS CSPRNG (echoed). A document equal to the read one is not sent
//!   (`changed:false`). Another writer between the read and the apply is the node's 412: exit 6 (SEAM-20 §3.26), and
//!   the CLI never retries it. The merge is idempotent (merging the file again onto its own result gives the same
//!   document), so a lost answer is replayed by running the same command with the same key.

use std::io::Write;
use std::path::Path;

use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_mgmt_api::config::{CONFIG_PATH, DesiredDocumentView, MAX_APPLY_BYTES};
use nv_stx_mgmt_api::health::get_request;
use nv_stx_mgmt_api::package::UploadClient;
use serde_json::{Value, json};

use super::super::{
    EXIT_INTERNAL, EXIT_USAGE, Remote, USER_AGENT, exchange, print_body, print_identity,
    problem_exit, report_failure, request_error, transport_exit,
};
use super::{unchanged_line, write_key, write_once};

/// The `services` member of a desired document.
const SERVICES: &str = "services";
/// An entry's role name.
const SERVICE: &str = "service";

/// `overlay` deep-merged onto `base`: objects recurse member by member; anything else in `overlay` replaces.
pub(crate) fn deep_merge(base: &mut Value, overlay: &Value) {
    match (base, overlay) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(slot) => deep_merge(slot, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, o) => *b = o.clone(),
    }
}

/// The role name of a `services` entry, or why it has none.
fn service_of(entry: &Value) -> Result<&str, String> {
    entry
        .get(SERVICE)
        .and_then(Value::as_str)
        .ok_or_else(|| "every services entry of the merge file needs a string `service`".to_owned())
}

/// `overlay` (the file's document) merged onto `base` (the read document): see the module documentation.
///
/// # Errors
/// A usage message when either document is not an object, or `services` is not an array of entries with a string
/// `service`.
pub(crate) fn merge_documents(base: &Value, overlay: &Value) -> Result<Value, String> {
    let (Value::Object(b), Value::Object(o)) = (base, overlay) else {
        return Err(
            "the merge file and the node's desired document must be JSON objects".to_owned(),
        );
    };
    let mut out = b.clone();
    for (k, v) in o {
        if k != SERVICES {
            match out.get_mut(k) {
                Some(slot) => deep_merge(slot, v),
                None => {
                    out.insert(k.clone(), v.clone());
                }
            }
            continue;
        }
        let Value::Array(entries) = v else {
            return Err("`services` of the merge file must be an array".to_owned());
        };
        let slot = out
            .entry(SERVICES.to_owned())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Value::Array(have) = slot else {
            return Err("`services` of the node's desired document is not an array".to_owned());
        };
        for e in entries {
            let name = service_of(e)?;
            let Value::Object(fields) = e else {
                return Err("every services entry of the merge file must be an object".to_owned());
            };
            // matched by role name, never by position; a role the node has no entry for is appended
            match have
                .iter_mut()
                .find(|h| h.get(SERVICE).and_then(Value::as_str) == Some(name))
            {
                Some(found) => {
                    for (fk, fv) in fields.iter().filter(|(fk, _)| fk.as_str() != SERVICE) {
                        match found.get_mut(fk) {
                            Some(dst) => deep_merge(dst, fv),
                            None => {
                                if let Value::Object(m) = found {
                                    m.insert(fk.clone(), fv.clone());
                                }
                            }
                        }
                    }
                }
                None => have.push(e.clone()),
            }
        }
    }
    Ok(Value::Object(out))
}

/// The generation and the applied document of a `GET /v1/system/config` answer; `None` when it is not one (a
/// generation that is not canonical decimal text, or a `desired` that is neither `null` nor a desired document).
pub(crate) fn read_view(body: &[u8]) -> Option<(u64, Value)> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let g = v.get("generation")?.as_str()?;
    if g.is_empty() || !g.bytes().all(|b| b.is_ascii_digit()) || (g.len() > 1 && g.starts_with('0'))
    {
        return None;
    }
    let generation = g.parse::<u64>().ok()?;
    let doc = match v.get("desired")? {
        Value::Null => json!({ SERVICES: [] }),
        d => {
            // the node's own document type: a read that is not one is never merged onto
            serde_json::from_value::<DesiredDocumentView>(d.clone()).ok()?;
            d.clone()
        }
    };
    Some((generation, doc))
}

/// The line a failed merge apply ends with: the key, and the same command that replays it.
pub(crate) fn merge_replay_line(key: &str) -> String {
    format!(
        "idempotency key: {key} (replay: nv-stxctl ... config apply --merge <same file> --idempotency-key {key})"
    )
}

/// The run: see the module documentation.
pub(in crate::remote) fn apply(
    (r, pin, client): (&Remote, MgmtPin, &UploadClient<'_>),
    host: &str,
    token: Option<&str>,
    (file, key): (&Path, Option<&str>),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    // the file first: an unreadable, oversized or malformed one is refused before anything is sent
    let overlay = match std::fs::read(file) {
        Ok(b) if b.len() > MAX_APPLY_BYTES => {
            let _ = writeln!(
                err,
                "nv-stxctl: {} is larger than {MAX_APPLY_BYTES} bytes",
                file.display()
            );
            return EXIT_USAGE;
        }
        Ok(b) => match serde_json::from_slice::<Value>(&b) {
            Ok(v) => v,
            Err(_) => {
                let _ = writeln!(err, "nv-stxctl: {} is not a JSON document", file.display());
                return EXIT_USAGE;
            }
        },
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: cannot read {}: {e}", file.display());
            return EXIT_USAGE;
        }
    };
    if let Err(e) = merge_documents(&json!({ SERVICES: [] }), &overlay) {
        let _ = writeln!(err, "nv-stxctl: {e}");
        return EXIT_USAGE;
    }
    // the read: the applied document and its generation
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
    let Some((generation, current)) = read_view(&body) else {
        let _ = writeln!(
            err,
            "nv-stxctl: HTTP {status} without a desired configuration view and its decimal generation"
        );
        return EXIT_INTERNAL;
    };
    let merged = match merge_documents(&current, &overlay) {
        Ok(m) => m,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    let g = generation.to_string();
    // nothing applied yet always writes (the first generation); an unchanged document sends nothing
    if generation != 0 && merged == current {
        let _ = writeln!(out, "{}", unchanged_line(&g));
        return 0;
    }
    let payload = match serde_json::to_vec(&merged) {
        Ok(p) => p,
        Err(_) => return EXIT_INTERNAL,
    };
    if payload.len() > MAX_APPLY_BYTES {
        let _ = writeln!(
            err,
            "nv-stxctl: the merged document is larger than {MAX_APPLY_BYTES} bytes; nothing written"
        );
        return EXIT_USAGE;
    }
    // per SEAM-17 §3.24.1: the caller's key, else one from the OS CSPRNG; a failed source sends nothing
    let key = match write_key(key) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    let head = match client.config_apply_head(generation, &key, payload.len()) {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
            return EXIT_USAGE;
        }
    };
    // one write under the generation read; a 412 (another writer) exits 6 and is never retried here
    write_once(
        (r, pin),
        (&head, &payload),
        (&g, "[]"),
        &merge_replay_line(&key),
        out,
        err,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Objects recurse; scalars and arrays replace; members only in the base survive.
    #[test]
    fn deep_merge_recurses_objects_and_replaces_the_rest() {
        let mut b = json!({"a": {"x": 1, "y": [1, 2]}, "keep": "k"});
        deep_merge(&mut b, &json!({"a": {"y": [3], "z": {"n": 1}}, "s": "v"}));
        assert_eq!(
            b,
            json!({"a": {"x": 1, "y": [3], "z": {"n": 1}}, "keep": "k", "s": "v"})
        );
    }

    /// DENY: a file whose `services` is not an array of named entries is refused, never merged.
    #[test]
    fn merge_refuses_a_malformed_file() {
        let base = json!({"services": []});
        for bad in [
            json!([]),
            json!({"services": {}}),
            json!({"services": [{"values": {}}]}),
            json!({"services": [{"service": 7}]}),
        ] {
            assert!(merge_documents(&base, &bad).is_err(), "{bad}");
        }
    }

    /// The read: a canonical decimal generation and `null` or a desired document; anything else is not a view.
    #[test]
    fn read_view_takes_the_generation_and_the_document() {
        assert_eq!(
            read_view(br#"{"generation":"0","desired":null,"x":1}"#),
            Some((0, json!({"services": []})))
        );
        let d = json!({"services": [{"service": "kms", "values": {"a": 1}}]});
        let body = json!({"generation": "4", "desired": d}).to_string();
        assert_eq!(read_view(body.as_bytes()), Some((4, d)));
        for bad in [
            r#"{"generation":"04","desired":null}"#,
            r#"{"generation":4,"desired":null}"#,
            r#"{"generation":"4"}"#,
            r#"{"generation":"4","desired":{"services":[],"other":1}}"#,
        ] {
            assert_eq!(read_view(bad.as_bytes()), None, "{bad}");
        }
    }
}
