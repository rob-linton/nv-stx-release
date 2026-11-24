//! `POST /v1/system/observability/config/validate` (`system.observability.config.validate`; WP-D3-22 task 3): a
//! side-effect-free check of a candidate `nv-stx.telemetry-sinks.v1` export-sink document for this node's system scope
//! (SEAM-17 §3.12 Observability row, the validate subresource of `S/observability/config`; SEAM-18 §3.29, §3.32).
//!
//! - **Order.** The session (the caller, 401); node.admin (403; a store that cannot say is 503), before the body is
//!   read; a query is 422 on `query`; the body at most [`MAX_BODY_BYTES`] (413); then the document: a repeated object
//!   member at any depth first (422 on the repeated member's path), its JSON shape here, in document order, then
//!   SEAM-18's [`SinkSet::configure`] for [`ScopeKind::System`], which checks every value (S3-S7) before the audit
//!   rule (S2).
//! - **Refusals.** An ill-formed field is 422 `MGT_FIELD_INVALID` naming its path in `field_errors[]`; an audit sink
//!   that is not a qualified R2 sink with durable acknowledgment is 422 `TEL_AUDIT_SINK_UNQUALIFIED`, naming the sink.
//!   Neither echoes a value.
//! - **No side effects.** Nothing is stored, built, connected or audited, and the host holds no sink factory: a valid
//!   document answers each sink's name, kind and planes, never its endpoint (class S3, SEAM-18 §3.2).
//! - **`credential_ref`** (S4.22 ruling Q5). A sink carrying it, once the document's shape is good, is 501
//!   `ERR_FEATURE_PLANNED` naming the sink: secret references are planned (SEAM-18 §3.29), and nothing is stored.
//!
//! S4.22 S1 adds the stored configuration (`super::observability_store`): `GET /v1/system/observability/config`
//! ([`get_route`]) and `PUT` ([`update_route`]), whose body is checked by the same [`check`].
//!
//! S4.22 S2a: both answers carry `provider`, the CP-006 process's state from its own supervisor ([`provider_view`]),
//! the same word its `/services` entry reports.

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{err, tel};
use nv_stx_mgmt_api::observability::{
    AuditCopy, CREDENTIAL_REF, MAX_BODY_BYTES, MAX_CONFIG_BYTES, PROVIDER_INSTANCE, ProviderView,
    SINKS_SCHEMA, SinkValidationView, SinksValidationView,
};
use nv_stx_telemetry::audit::proto::ScopeKind;
use nv_stx_telemetry::export::sink::{
    self, PATH_SCHEMA, PATH_SINKS, Plane, SinkField, SinkRefusal, SinkSet, SinkSpec,
};
use nv_stx_types::id::RequestId;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::cell::Cell;
use std::collections::BTreeSet;
use tokio::io::AsyncRead;

use super::local::{ClaimHost, Refusal};
use super::session::{Answer, Head, read_body};

/// The members of one sink, in the document's order (S4), and [`CREDENTIAL_REF`], read only to be refused as planned.
const SINK_MEMBERS: [&str; 6] = [
    "name",
    "kind",
    "endpoint",
    "planes",
    "audit_ack",
    CREDENTIAL_REF,
];

/// One sink as decoded from JSON, before any value is checked.
struct DecodedSink {
    name: String,
    kind: String,
    endpoint: String,
    planes: Vec<String>,
    audit_ack: String,
    /// The sink carries a `credential_ref` member (any value).
    credential_ref: bool,
}

/// Why a candidate document is refused.
#[derive(Debug)]
pub(crate) enum DocRefusal {
    /// SEAM-18's refusal: an ill-formed field or an unqualified audit sink.
    Sink(SinkRefusal),
    /// The sink at this path carries a `credential_ref` (ruling Q5: planned).
    Planned(&'static str),
}

/// Checks one candidate document for the system scope, as validate, apply and the journal's read-back do: the shape
/// in document order, then `credential_ref`, then SEAM-18's [`SinkSet::configure`].
///
/// # Errors
/// [`DocRefusal`].
pub(crate) fn check(body: &[u8]) -> Result<SinkSet, DocRefusal> {
    let sinks =
        decode(body).map_err(|path| DocRefusal::Sink(SinkRefusal::FieldInvalid { path }))?;
    // S4.22 ruling Q5: secrets are references only (SEAM-18 §3.29), and references are not built yet
    if let Some(i) = sinks.iter().position(|s| s.credential_ref) {
        return Err(DocRefusal::Planned(sink::sink_path(i, SinkField::Sink)));
    }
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
    SinkSet::configure(ScopeKind::System, &specs).map_err(DocRefusal::Sink)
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
    let set = match check(body) {
        Ok(set) => set,
        Err(r) => return refused("observability validate", r),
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

/// The problem of a refusal (`route` names the caller in the log): the field's path, the unqualified sink's or the
/// planned member's sink, never a value.
pub(crate) fn refused(route: &'static str, r: DocRefusal) -> Answer {
    let r = match r {
        DocRefusal::Sink(r) => r,
        DocRefusal::Planned(path) => {
            tracing::debug!(
                code = "ERR_FEATURE_PLANNED",
                path,
                route,
                "observability document: refused"
            );
            return Answer::Refused(Refusal::Problem {
                code: err::ERR_FEATURE_PLANNED,
                status: None,
                field: Some(path.into()),
                reconcile: None,
            });
        }
    };
    tracing::debug!(
        code = r.code(),
        path = r.path(),
        route,
        "observability document: refused"
    );
    Answer::Refused(match r {
        SinkRefusal::Unqualified { .. } => Refusal::Problem {
            code: tel::TEL_AUDIT_SINK_UNQUALIFIED,
            status: None,
            field: Some(r.path().into()),
            reconcile: None,
        },
        SinkRefusal::FieldInvalid { path } => Refusal::field(path),
    })
}

/// The export provider's member of the view (S4.22 S2a): instance `cp-006` in the state of its own supervisor, the
/// status the services list reads for `nv-stx-provider@cp-006` (`not_installed` when node.toml does not host it).
pub(crate) fn provider_view(host: &ClaimHost) -> ProviderView {
    // SEAM-17 INV-MGT-06: the provider's state is reported, never assumed: one source with its /services entry
    ProviderView {
        instance: PROVIDER_INSTANCE.to_owned(),
        state: host.cp006.get().as_str().to_owned(),
    }
}

/// `GET /v1/system/observability/config` (`system.observability.config.get`, S4.22 S1): node.admin, no query, then
/// the stored configuration's view under its entity tag (generation `"0"` and no sinks when none is stored).
pub(crate) fn get_route(target: &str, session: &VerifiedSession, host: &ClaimHost) -> Answer {
    // SEAM-14 INV-AUZ-13: the node's observability configuration is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    if target.contains('?') {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    // SEAM-17 INV-MGT-34: no store, no configuration to read; never an empty one
    let Some(store) = host.observability.as_deref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    // S4.22 S2b-2: the export provider's last report is display data; it never changes the entity tag
    let report = host.cp006_export.get();
    // S4.22 S4: each R2 sink's journalled cursor is display data too; it never changes the entity tag
    let cursors = host.audit_export.as_deref().map(|a| a.cursor_views());
    let (view, tag) = store.view_with_r2(provider_view(host), report.as_ref(), cursors.as_ref());
    match serde_json::to_vec(&view) {
        Ok(b) => Answer::Tagged(200, b, tag),
        Err(_) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

/// `PUT /v1/system/observability/config` (`system.observability.config.update`, S4.22 S1), in this order: node.admin
/// (the session is verified by the caller: 401 before this), Idempotency-Key, no query, at most one If-Match (two are
/// 412), the body within [`MAX_CONFIG_BYTES`] (413), then [`super::observability_store::ObservabilityHost::update`].
/// Every refusal journals nothing.
pub(crate) async fn update_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &ClaimHost,
    request: &RequestId,
) -> Answer {
    // SEAM-14 INV-AUZ-13: node configuration is node.admin's; checked before a byte of the body is read
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    let key = match super::package::idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    if head.target.contains('?') {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    let if_match = match head.headers.all("if-match").as_slice() {
        [] => None,
        [one] => Some((*one).to_owned()),
        _ => return Answer::Refused(Refusal::problem(err::ERR_REVISION_CONFLICT)),
    };
    let body = match read_body(s, &head, MAX_CONFIG_BYTES).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    match host.observability.as_deref() {
        Some(store) => store.update(
            session.principal_id,
            &key,
            if_match.as_deref(),
            &body,
            request,
            provider_view(host),
        ),
        // SEAM-17 INV-MGT-34: no store, nothing can be made durable
        None => Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
    }
}

/// The document's JSON shape, in document order: no object anywhere repeats a member ([`first_duplicate`]); then an
/// object of exactly `schema` (checked by SEAM-18's [`sink::check_schema`]) and `sinks`, an array of at most
/// [`sink::MAX_SINKS`] objects of exactly the five members (and, read only to be refused, [`CREDENTIAL_REF`] of any
/// value), each a string but `planes`, an array of strings. The first shape error's path; no value is checked here.
fn decode(body: &[u8]) -> Result<Vec<DecodedSink>, &'static str> {
    // SEAM-18 INV-TEL-06: duplicate members are refused, so validate never passes a document a first-wins reader sees as carrying audit
    if let Some(path) = first_duplicate(body)? {
        return Err(path);
    }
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
        credential_ref: m.contains_key(CREDENTIAL_REF),
    })
}

/// The path of the first object member, in document order, whose name repeats an earlier member of the same object,
/// at any depth; `Ok(None)` when no member repeats. `serde_json::Value` keeps the last of two equal names and another
/// reader may keep the first, so a repeated member is refused before any shape or value is read. A document the walk
/// cannot read (not JSON, trailing bytes, too deep) is `Err(schema)`: it fails closed, never on to the `Value` decode.
fn first_duplicate(body: &[u8]) -> Result<Option<&'static str>, &'static str> {
    let dup = Cell::new(None);
    let mut de = serde_json::Deserializer::from_slice(body);
    Walk {
        at: At::Top,
        dup: &dup,
    }
    .deserialize(&mut de)
    .and_then(|()| de.end())
    .map_err(|_| PATH_SCHEMA)?;
    Ok(dup.get())
}

/// Where a JSON value sits in the sink document, which fixes the path a repeated member at or below it is named by:
/// the `MGT_FIELD_INVALID` paths of the shape decoder, never the member's name or value.
#[derive(Clone, Copy)]
enum At {
    /// The document.
    Top,
    /// The value of the top-level `sinks` member.
    Sinks,
    /// `sinks[<i>]`.
    Sink(usize),
    /// At or below the member with this path.
    Under(&'static str),
}

impl At {
    /// The path a repeated member `key` of an object here is named by, which is also the context of its value.
    fn member(self, key: &str) -> (&'static str, At) {
        match self {
            At::Top if key == "sinks" => (PATH_SINKS, At::Sinks),
            // `schema`, and any other member, which makes it no v1 document (the decoder's `schema`)
            At::Top => (PATH_SCHEMA, At::Under(PATH_SCHEMA)),
            At::Sinks => (PATH_SINKS, At::Under(PATH_SINKS)),
            At::Sink(i) => {
                let field = match key {
                    "name" => SinkField::Name,
                    "kind" => SinkField::Kind,
                    "endpoint" => SinkField::Endpoint,
                    "planes" => SinkField::Planes,
                    "audit_ack" => SinkField::AuditAck,
                    _ => SinkField::Sink,
                };
                let path = sink::sink_path(i, field);
                (path, At::Under(path))
            }
            At::Under(p) => (p, At::Under(p)),
        }
    }

    /// The context of the `i`th element of an array here.
    fn element(self, i: usize) -> At {
        match self {
            At::Top => At::Under(PATH_SCHEMA),
            At::Sinks => At::Sink(i),
            At::Sink(s) => At::Under(sink::sink_path(s, SinkField::Sink)),
            At::Under(p) => At::Under(p),
        }
    }
}

/// A walk of one JSON value with serde's visitor API that records the first repeated member in `dup` and reads on,
/// so a syntax error after it still fails the document. It accepts every value `serde_json::Value` accepts.
struct Walk<'c> {
    at: At,
    dup: &'c Cell<Option<&'static str>>,
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_i128<E>(self, _: i128) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u128<E>(self, _: u128) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        self.deserialize(d)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut i = 0;
        while seq
            .next_element_seed(Walk {
                at: self.at.element(i),
                dup: self.dup,
            })?
            .is_some()
        {
            i += 1;
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let (path, at) = self.at.member(&key);
            if !seen.insert(key) && self.dup.get().is_none() {
                self.dup.set(Some(path));
            }
            map.next_value_seed(Walk { at, dup: self.dup })?;
        }
        Ok(())
    }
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

    /// A repeated member at any depth is named by the decoder's path for it, ahead of every shape error, and only a
    /// document that is JSON throughout gets that path; equal names after unescaping repeat.
    #[test]
    fn the_decoder_refuses_repeated_members() {
        let s = r#"{"name":"a","kind":"otlp","endpoint":"https://h","planes":["metrics"],"audit_ack":"none"}"#;
        let audit = r#"{"name":"a","kind":"otlp","endpoint":"https://h","planes":["audit"],"audit_ack":"none"}"#;
        let doc =
            |sinks: &str| format!(r#"{{"schema":"nv-stx.telemetry-sinks.v1","sinks":{sinks}}}"#);
        // `kind` again, spelt with a JSON escape: equal after unescaping
        let escaped_kind = format!(r#""kind":"x","kin{}u0064""#, '\\');
        for (body, want) in [
            (
                doc(&format!(
                    "[{}]",
                    audit.replacen(r#""audit_ack""#, r#""planes":["metrics"],"audit_ack""#, 1)
                )),
                "sinks[0].planes",
            ),
            (
                doc(&format!(
                    "[{},{}]",
                    s,
                    s.replacen(r#""name":"a""#, r#""name":"b","name":"c""#, 1)
                )),
                "sinks[1].name",
            ),
            (
                doc(&format!("[{}]", s.replacen('{', r#"{"x":1,"x":2,"#, 1))),
                "sinks[0]",
            ),
            (
                format!(r#"{{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{audit}],"sinks":[]}}"#),
                "sinks",
            ),
            (
                r#"{"schema":"nv-stx.telemetry-sinks.v1","schema":"x","sinks":[]}"#.to_owned(),
                "schema",
            ),
            (
                r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[],"x":{"y":1,"y":1}}"#.to_owned(),
                "schema",
            ),
            (doc(r#"{"a":1,"a":1}"#), "sinks"),
            (doc(r#"[[{"a":1,"a":1}]]"#), "sinks[0]"),
            (
                doc(&format!(
                    "[{}]",
                    s.replacen(r#"["metrics"]"#, r#"[{"p":1,"p":2}]"#, 1)
                )),
                "sinks[0].planes",
            ),
            (
                doc(&format!("[{}]", s.replacen(r#""kind""#, &escaped_kind, 1))),
                "sinks[0].kind",
            ),
            // the first repeat in document order, before an earlier shape error
            (r#"{"schema":1,"sinks":[],"sinks":[]}"#.to_owned(), "sinks"),
            // not JSON after the repeat: the document, never the repeated member
            (
                r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[],"sinks":[]"#.to_owned(),
                "schema",
            ),
        ] {
            assert_eq!(decode(body.as_bytes()).err(), Some(want), "{body}");
        }
        // PRESERVE: equal values under distinct members, and equal names in distinct objects, are no repeat
        let two = doc(&format!(
            "[{},{}]",
            s,
            s.replacen(r#""name":"a""#, r#""name":"b""#, 1)
        ));
        assert_eq!(decode(two.as_bytes()).unwrap().len(), 2);
        assert_eq!(first_duplicate(two.as_bytes()), Ok(None));
    }
}
