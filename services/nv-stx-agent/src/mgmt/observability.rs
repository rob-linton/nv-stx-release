//! `POST /v1/system/observability/config/validate` (`system.observability.config.validate`; WP-D3-22 task 3): a
//! side-effect-free check of a candidate `nv-stx.telemetry-sinks.v1` export-sink document for this node's system scope
//! (SEAM-17 §3.12 Observability row, the validate subresource of `S/observability/config`; SEAM-18 §3.29, §3.32).
//!
//! - **Order.** The session (the caller, 401); node.admin (403; a store that cannot say is 503), before the body is
//!   read; a query is 422 on `query`; the body at most [`MAX_BODY_BYTES`] (413); then the document: its JSON shape
//!   here, in document order, then SEAM-18's [`SinkSet::configure`] for [`ScopeKind::System`], which checks every
//!   value (S3-S7) before the audit rule (S2).
//! - **Refusals.** An ill-formed field is 422 `MGT_FIELD_INVALID` naming its path in `field_errors[]`; an audit sink
//!   that is not a qualified R2 sink with durable acknowledgment is 422 `TEL_AUDIT_SINK_UNQUALIFIED`, naming the sink.
//!   Neither echoes a value.
//! - **No side effects.** Nothing is stored, built, connected or audited, and the host holds no sink factory: a valid
//!   document answers each sink's name, kind and planes, never its endpoint (class S3, SEAM-18 §3.2).

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{err, tel};
use nv_stx_mgmt_api::observability::{
    AuditCopy, MAX_BODY_BYTES, SINKS_SCHEMA, SinkValidationView, SinksValidationView,
};
use nv_stx_telemetry::audit::proto::ScopeKind;
use nv_stx_telemetry::export::sink::{
    self, PATH_SCHEMA, PATH_SINKS, Plane, SinkField, SinkRefusal, SinkSet, SinkSpec,
};
use serde_json::Value;
use tokio::io::AsyncRead;

use super::local::{ClaimHost, Refusal};
use super::session::{Answer, Head, read_body};

/// The members of one sink, in the document's order (S4).
const SINK_MEMBERS: [&str; 5] = ["name", "kind", "endpoint", "planes", "audit_ack"];

/// One sink as decoded from JSON, before any value is checked.
struct DecodedSink {
    name: String,
    kind: String,
    endpoint: String,
    planes: Vec<String>,
    audit_ack: String,
}

/// The route: node.admin, no query, the bounded body, then [`validate`].
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    // SEAM-14 INV-AUZ-13: the node's observability configuration is node.admin's, never the claim's restricted
    // session; checked before a byte of the body is read
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // the route takes no query parameter: any query is refused, never ignored
    if head.target.contains('?') {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    match read_body(s, &head, MAX_BODY_BYTES).await {
        Ok(body) => validate(&body),
        Err(r) => Answer::Refused(r),
    }
}

/// Validates one candidate document for the system scope.
pub(crate) fn validate(body: &[u8]) -> Answer {
    let sinks = match decode(body) {
        Ok(s) => s,
        Err(path) => return refused(SinkRefusal::FieldInvalid { path }),
    };
    let planes: Vec<Vec<&str>> = sinks
        .iter()
        .map(|s| s.planes.iter().map(String::as_str).collect())
        .collect();
    let specs: Vec<SinkSpec<'_>> = sinks
        .iter()
        .zip(&planes)
        .map(|(s, p)| SinkSpec {
            name: &s.name,
            kind: &s.kind,
            endpoint: &s.endpoint,
            planes: p,
            audit_ack: &s.audit_ack,
        })
        .collect();
    let set = match SinkSet::configure(ScopeKind::System, &specs) {
        Ok(set) => set,
        Err(r) => return refused(r),
    };
    // SEAM-18 INV-TEL-10: the answer names each sink and never echoes its endpoint
    let view = SinksValidationView {
        schema: SINKS_SCHEMA.to_owned(),
        sinks: set
            .views()
            .map(|v| SinkValidationView {
                name: v.name().to_owned(),
                kind: v.kind().as_str().to_owned(),
                planes: v.planes().iter().map(|p| p.as_str().to_owned()).collect(),
                // SEAM-18 INV-TEL-06: acceptance is not qualification evidence, so an audit sink's independent copy
                // stays unavailable (ruling S8)
                audit_copy: v
                    .planes()
                    .contains(Plane::Audit)
                    .then_some(AuditCopy::Unavailable),
            })
            .collect(),
    };
    match serde_json::to_vec(&view) {
        Ok(b) => Answer::Json(200, b),
        Err(_) => {
            tracing::error!("observability validate: the view did not encode; nothing is served");
            Answer::Refused(Refusal::problem(err::ERR_INTERNAL))
        }
    }
}

/// The problem of a refusal: the field's path, or the unqualified sink's, never a value.
fn refused(r: SinkRefusal) -> Answer {
    tracing::debug!(
        code = r.code(),
        path = r.path(),
        "observability validate: refused"
    );
    Answer::Refused(match r {
        SinkRefusal::Unqualified { .. } => Refusal::Problem {
            code: tel::TEL_AUDIT_SINK_UNQUALIFIED,
            status: None,
            field: Some(r.path()),
            reconcile: None,
        },
        SinkRefusal::FieldInvalid { path } => Refusal::field(path),
    })
}

/// The document's JSON shape, in document order: an object of exactly `schema` (checked by SEAM-18's
/// [`sink::check_schema`]) and `sinks`, an array of at most [`sink::MAX_SINKS`] objects of exactly the five members,
/// each a string but `planes`, an array of strings. The first shape error's path; no value is checked here.
fn decode(body: &[u8]) -> Result<Vec<DecodedSink>, &'static str> {
    let Ok(Value::Object(top)) = serde_json::from_slice::<Value>(body) else {
        return Err(PATH_SCHEMA);
    };
    match top.get("schema") {
        Some(Value::String(s)) => sink::check_schema(s).map_err(|r| r.path())?,
        _ => return Err(PATH_SCHEMA),
    }
    // any other member makes it no v1 document (additionalProperties false)
    if top.keys().any(|k| k != "schema" && k != "sinks") {
        return Err(PATH_SCHEMA);
    }
    let Some(Value::Array(items)) = top.get("sinks") else {
        return Err(PATH_SINKS);
    };
    if items.len() > sink::MAX_SINKS {
        return Err(PATH_SINKS);
    }
    items
        .iter()
        .enumerate()
        .map(|(i, v)| decode_sink(i, v))
        .collect()
}

/// One sink's shape; a missing or mistyped member is that member's path, an unknown member the sink's.
fn decode_sink(i: usize, v: &Value) -> Result<DecodedSink, &'static str> {
    let at = |f: SinkField| sink::sink_path(i, f);
    let Value::Object(m) = v else {
        return Err(at(SinkField::Sink));
    };
    if m.keys().any(|k| !SINK_MEMBERS.contains(&k.as_str())) {
        return Err(at(SinkField::Sink));
    }
    let text = |key: &str, f: SinkField| match m.get(key) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(at(f)),
    };
    let name = text("name", SinkField::Name)?;
    let kind = text("kind", SinkField::Kind)?;
    let endpoint = text("endpoint", SinkField::Endpoint)?;
    let planes = match m.get("planes") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|p| {
                p.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| at(SinkField::Planes))
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(at(SinkField::Planes)),
    };
    let audit_ack = text("audit_ack", SinkField::AuditAck)?;
    Ok(DecodedSink {
        name,
        kind,
        endpoint,
        planes,
        audit_ack,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The owner crate's code names are the registered codes this route renders, and both crates name one schema.
    #[test]
    fn the_refusal_codes_and_the_schema_agree_with_the_registry() {
        assert_eq!(SINKS_SCHEMA, sink::SCHEMA);
        for (r, want) in [
            (
                SinkRefusal::Unqualified { index: 0 },
                tel::TEL_AUDIT_SINK_UNQUALIFIED,
            ),
            (
                SinkRefusal::FieldInvalid { path: PATH_SINKS },
                nv_stx_errors::mgt::MGT_FIELD_INVALID,
            ),
        ] {
            let entry = nv_stx_errors::registry::lookup_name(r.code()).unwrap();
            assert_eq!(entry.code(), want, "{}", r.code());
            assert_eq!(entry.kind(), nv_stx_errors::ErrorKind::ValidationFailed);
        }
    }

    /// The decoder names the first shape error in document order, and a well-shaped document reaches `configure`.
    #[test]
    fn the_decoder_names_the_first_shape_error() {
        let doc =
            |sinks: &str| format!(r#"{{"schema":"nv-stx.telemetry-sinks.v1","sinks":{sinks}}}"#);
        for (body, want) in [
            ("[]".to_owned(), "schema"),
            (r#"{"sinks":[]}"#.to_owned(), "schema"),
            (r#"{"schema":1,"sinks":[]}"#.to_owned(), "schema"),
            (
                r#"{"schema":"nv-stx.telemetry-sinks.v1"}"#.to_owned(),
                "sinks",
            ),
            (doc("[1]"), "sinks[0]"),
            (doc(r#"[{"name":1}]"#), "sinks[0].name"),
            (
                doc(
                    r#"[{"name":"a","kind":"otlp","endpoint":"https://h","planes":"metrics","audit_ack":"none"}]"#,
                ),
                "sinks[0].planes",
            ),
            (
                doc(
                    r#"[{"name":"a","kind":"otlp","endpoint":"https://h","planes":[1],"audit_ack":"none"}]"#,
                ),
                "sinks[0].planes",
            ),
            (
                doc(r#"[{"name":"a","kind":"otlp","endpoint":"https://h","planes":["metrics"]}]"#),
                "sinks[0].audit_ack",
            ),
        ] {
            assert_eq!(decode(body.as_bytes()).err(), Some(want), "{body}");
        }
        let ok = doc(
            r#"[{"name":"a","kind":"otlp","endpoint":"https://h","planes":["metrics"],"audit_ack":"none"}]"#,
        );
        assert_eq!(decode(ok.as_bytes()).unwrap().len(), 1);
    }
}
