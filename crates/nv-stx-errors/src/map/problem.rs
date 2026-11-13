//! The management problem document model (SEAM-20 §3.21; SEAM-17 §3.8 uses it unchanged).
//!
//! RFC 9457 `application/problem+json` with the nv-stx extension members. This module is the data model with its
//! serde form only (feature `serde`): rendering an `NvStxError` into a `Problem` for an audience (the per-kind title
//! and status table, detail templates, redaction) comes with a later slice. Unlike the renderers in `map`, the
//! model owns `String`s.
//!
//! - Reading is tolerant: an unknown member is ignored (SEAM-17 §5 "Response schemas"). That includes `partial`,
//!   which this model does not carry until `PartialOutcome` exists (SEAM-20 §3.18).
//! - Emitting is strict: only §3.21 members are written, and a document that breaks a §3.21 rule is refused with a
//!   serialization error rather than written (see [`Problem::check`]).
//! - `retry.class`, `effect` and `reconcile.kind` are closed vocabularies; an unknown value is refused on read.
//!   `code` stays a string, because SEAM-17 §5 has clients treat an unknown code by its HTTP status class.

use std::collections::BTreeMap;

use serde::de::Error as _;
use serde::ser::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::registry::{CodeEntry, lookup, lookup_name};
use crate::{Effect, ErrorKind, NvStxError, RetryClass};

/// Prefix of `type`: the member is `urn:nv-stx:problem:<code>` (SEAM-20 §3.21).
pub const TYPE_PREFIX: &str = "urn:nv-stx:problem:";
/// Most `field_errors` entries in one document (SEAM-20 §3.21).
pub const MAX_FIELD_ERRORS: usize = 64;
/// Longest `title`, in characters (SEAM-20 §3.21).
pub const MAX_TITLE_CHARS: usize = 120;
/// Longest `detail`, in characters (SEAM-20 §3.21).
pub const MAX_DETAIL_CHARS: usize = 512;

/// A management problem document (SEAM-20 §3.21).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Problem {
    /// `type`: `urn:nv-stx:problem:<code>`.
    #[serde(rename = "type")]
    pub type_uri: String,
    /// Fixed per kind, at most 120 characters.
    pub title: String,
    /// HTTP status (SEAM-20 §3.21 per-kind table, or the code's approved override).
    pub status: u16,
    /// `ErrorKind` public code.
    pub code: String,
    /// Registered code name (`MGT_FIELD_INVALID`, ...); omitted when it would disclose foreign state.
    #[serde(default)]
    pub detail_code: Option<String>,
    /// Rendered registry template for the audience, at most 512 characters.
    pub detail: String,
    /// `rq_` text form of the SEAM-02 `RequestId`.
    pub request_id: String,
    /// What the caller may do next.
    pub retry: ProblemRetry,
    /// What may already have happened.
    pub effect: Effect,
    /// Required when `effect` is `unknown` (INV-ERR-13).
    #[serde(default)]
    pub reconcile: Option<ProblemReconcile>,
    /// The asynchronous operation involved, if any; never grants access to another scope.
    #[serde(default)]
    pub operation_id: Option<String>,
    /// One entry per offending field, for kind `validation_failed`; omitted when empty.
    #[serde(default)]
    pub field_errors: Vec<FieldError>,
    /// Registered parameters rendered for the audience (for example `params.missing`).
    #[serde(default)]
    pub params: Option<BTreeMap<String, ParamValue>>,
    /// Operator audience only: the rejecting guard.
    #[serde(default)]
    pub guard: Option<String>,
    /// Operator audience only: where the error originated.
    #[serde(default)]
    pub origin: Option<String>,
    /// Operator audience only: the vendor status.
    #[serde(default)]
    pub vendor: Option<String>,
}

/// `retry`: `{class, after_ms?}` (SEAM-20 §3.21).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemRetry {
    /// The SEAM-20 `RetryClass`, snake case.
    pub class: RetryClass,
    /// Server hint in milliseconds, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_ms: Option<u64>,
}

/// `reconcile`: `{kind, id}` (SEAM-20 §3.21).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemReconcile {
    /// What `id` names.
    pub kind: ProblemReconcileKind,
    /// Own-scope identifier of that kind.
    pub id: String,
}

impl ProblemReconcile {
    /// The one rendering of an idempotency reference (nv-stx's SEAM-20 ruling, 13 November 2026): kind `idempotency`,
    /// `id` the key's 8-byte fingerprint (`idempotency::key_fingerprint`) as 16 lowercase hex characters. Never the
    /// key itself.
    #[must_use]
    pub fn idempotency(key_fingerprint: &[u8; 8]) -> Self {
        use core::fmt::Write as _;
        let mut id = String::with_capacity(16);
        for b in key_fingerprint {
            let _ = write!(id, "{b:02x}");
        }
        Self {
            kind: ProblemReconcileKind::Idempotency,
            id,
        }
    }

    /// The fingerprint an idempotency reference names, read back; `None` for another kind or any `id` that is not
    /// exactly 16 lowercase hex characters.
    #[must_use]
    pub fn idempotency_fingerprint(&self) -> Option<[u8; 8]> {
        let b = self.id.as_bytes();
        if self.kind != ProblemReconcileKind::Idempotency
            || b.len() != 16
            || !b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let mut out = [0u8; 8];
        let (pairs, _) = b.as_chunks::<2>();
        for (o, pair) in out.iter_mut().zip(pairs) {
            *o = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some(out)
    }
}

/// The `reconcile.kind` vocabulary (SEAM-20 §3.21). `commit` is operator audience only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemReconcileKind {
    /// An asynchronous operation.
    Operation,
    /// An idempotency record.
    Idempotency,
    /// An upload session.
    Upload,
    /// A job.
    Job,
    /// A commit identity (operator only).
    Commit,
    /// The request itself: `id` is the document's `request_id` (`rq_` text). Allowed only where the route's journal
    /// batch carries an audit record holding that same request ID, so the record's presence is exactly the batch's
    /// durability (SEAM-20 owner ruling, 8 November 2026). Appended; never reordered.
    Request,
}

/// One field error (SEAM-20 §3.21; PCFG §4 L93). Never echoes a credential, foreign ID or sensitive value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    /// Registered code (`MGT_FIELD_NOT_INTEGER`, ...).
    pub code: String,
    /// Stable field ID.
    pub field_id: String,
    /// JSON Pointer into the submitted document.
    pub pointer: String,
    /// Digest of the schema the field was checked against.
    pub schema_digest: String,
    /// The violated constraint.
    pub constraint: String,
    /// Safe correction information.
    pub correction: String,
}

/// A `params` value. Exact values only: strings, integers, booleans, lists and maps. A JSON float or `null` is
/// refused, so no value is ever round-tripped through `f64` (SEAM-17 §3.3 "Numbers").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    /// `true` or `false`.
    Bool(bool),
    /// A non-negative integer.
    Unsigned(u64),
    /// A negative integer.
    Signed(i64),
    /// A string.
    Text(String),
    /// A list.
    List(Vec<ParamValue>),
    /// A map with string keys, in key order.
    Map(BTreeMap<String, ParamValue>),
}

/// Why a document may not be emitted (SEAM-20 §3.21 rules).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProblemRuleViolation {
    /// `type` is not `urn:nv-stx:problem:<code>`.
    TypeMismatch,
    /// `status` is not an HTTP error status (400-599).
    StatusNotError,
    /// `title` is longer than 120 characters.
    TitleTooLong,
    /// `detail` is longer than 512 characters.
    DetailTooLong,
    /// More than 64 field errors.
    TooManyFieldErrors,
    /// `effect = unknown` without `reconcile` (INV-ERR-13).
    UnknownEffectWithoutReconcile,
    /// `effect = partial` needs the `partial` member, which waits for `PartialOutcome` (SEAM-20 §3.18).
    PartialNotModelled,
    /// `request_id` is not the SEAM-02 `rq_` canonical text form (INV-ERR-04).
    RequestIdInvalid,
    /// `detail_code` names a concealed code, whose name never reaches the caller (SEAM-20 §3.9).
    ConcealedDetailCode,
    /// A `commit` reconcile reference is operator-only (SEAM-20 §3.21); a tenant caller needs an own-scope one.
    OperatorOnlyReconcile,
    /// `status` is not the document's management status (SEAM-20 §3.21): the registered `detail_code`'s approved
    /// per-code override when it has one, otherwise the status of the `code` kind (413 is also allowed for
    /// `limit_exceeded`, the §3.21 400 row's call-site choice).
    StatusMismatch,
    /// A `request` reconcile reference whose `id` is not this document's `request_id` (an empty one included): it would
    /// send the client to another request's audit record (SEAM-20 owner ruling, 8 November 2026).
    RequestReconcileNotThisRequest,
}

/// Registered codes whose names are never rendered as `detail_code` (SEAM-20 §3.9; `schemas/errors/err.v1.toml`).
pub const CONCEALED_CODES: [&str; 2] = ["ERR_CONCEALED_NOT_FOUND", "ERR_CONCEALED_DENIED"];

/// Prefix of a SEAM-02 `RequestId` text form.
pub const REQUEST_ID_PREFIX: &str = "rq_";

/// `true` for the SEAM-02 canonical text form of a `RequestId` (SEAM-02 §3.2): `rq_` and 26 lowercase Crockford
/// base32 characters (no `i`, `l`, `o`, `u`), the first one `0`-`7`.
pub fn is_request_id(s: &str) -> bool {
    let Some(body) = s.strip_prefix(REQUEST_ID_PREFIX) else {
        return false;
    };
    let crockford = |b: &u8| matches!(b, b'0'..=b'9' | b'a'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b't' | b'v'..=b'z');
    match body.as_bytes().split_first() {
        Some((first, rest)) => {
            rest.len() == 25 && matches!(first, b'0'..=b'7') && rest.iter().all(crockford)
        }
        None => false,
    }
}

/// The management HTTP status of a registered code (SEAM-20 §3.21): its approved per-code override, else its kind's
/// status ([`http_status`]). This is the problem document's `status` only. It never affects S3, which follows SEAM-20
/// §3.20 (the kind default or the code's `s3`, [`crate::map::s3::to_s3`]); RPC and CLI renderings stay kind-based.
pub const fn http_status_for(entry: &CodeEntry) -> u16 {
    match entry.http_override() {
        Some(s) => s,
        None => http_status(entry.kind()),
    }
}

/// The management HTTP status of an error: [`http_status_for`] its registered code, or its kind's status when the code
/// is not registered here (a peer's newer code decodes to its kind, SEAM-20 §3.22).
pub fn http_status_of(err: &NvStxError) -> u16 {
    match lookup(err.code()) {
        Some(e) => http_status_for(e),
        None => http_status(err.kind()),
    }
}

/// The management HTTP status of a kind (SEAM-20 §3.21 "Management HTTP status per kind"; OD-ERR-04).
///
/// Kind-only: a code's approved per-code override (§3.21 approved list, the fragment's `http` field) is applied by
/// [`http_status_for`], never here, so no kind maps to 429. The 400 row's "413 when the body itself is too large" is a
/// call-site choice for `limit_exceeded`, not this table.
pub const fn http_status(kind: ErrorKind) -> u16 {
    use ErrorKind as K;
    match kind {
        K::InvalidArgument | K::LimitExceeded | K::PayloadInvalid | K::ProtocolViolation => 400,
        K::Unauthenticated => 401,
        K::PermissionDenied | K::GateRejected => 403,
        K::NotFound => 404,
        K::AlreadyExists
        | K::StateConflict
        | K::LockConflict
        | K::IdempotencyConflict
        | K::RetentionProtected
        | K::Fenced
        | K::StaleGeneration
        | K::QuotaExceeded
        | K::ParentLimitExceeded
        | K::InsufficientCapacity
        | K::GateIndeterminate
        | K::NotReleased
        | K::RuntimeAbiIncompatible => 409,
        K::RevisionConflict => 412,
        K::Misdirected => 421,
        K::ValidationFailed => 422,
        K::PreconditionRequired => 428,
        K::Internal | K::IntegrityFailure | K::OutcomeUnknown => 500,
        K::UnsupportedFeature | K::FeatureNotInstalled => 501,
        K::PluginMissing
        | K::ProviderUnavailable
        | K::DependencyUnavailable
        | K::AuthorityUnavailable
        | K::QuorumUnavailable
        | K::KeyUnavailable
        | K::FreshnessUnavailable
        | K::DeviceLost
        | K::NotReady
        | K::Overloaded
        | K::ResourceExhausted
        | K::Cancelled => 503,
        K::DeadlineExceeded | K::TransportFailure => 504,
    }
}

impl ProblemRuleViolation {
    /// Short description, used as the serialization error text.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::TypeMismatch => "problem type is not urn:nv-stx:problem:<code>",
            Self::StatusNotError => "problem status is not 400-599",
            Self::TitleTooLong => "problem title is longer than 120 characters",
            Self::DetailTooLong => "problem detail is longer than 512 characters",
            Self::TooManyFieldErrors => "problem has more than 64 field errors",
            Self::UnknownEffectWithoutReconcile => "effect unknown requires reconcile (INV-ERR-13)",
            Self::PartialNotModelled => "effect partial requires PartialOutcome, not modelled yet",
            Self::RequestIdInvalid => "problem request_id is not an rq_ RequestId text form",
            Self::ConcealedDetailCode => "a concealed code is never rendered as detail_code",
            Self::OperatorOnlyReconcile => "a commit reconcile reference is operator-only",
            Self::StatusMismatch => {
                "problem status is not the detail_code's management status (SEAM-20 §3.21)"
            }
            Self::RequestReconcileNotThisRequest => {
                "a request reconcile reference must name this document's request_id"
            }
        }
    }
}

impl Problem {
    /// Checks the SEAM-20 §3.21 rules a document must meet before it is emitted.
    pub fn check(&self) -> Result<(), ProblemRuleViolation> {
        if self.type_uri.strip_prefix(TYPE_PREFIX) != Some(self.code.as_str()) {
            return Err(ProblemRuleViolation::TypeMismatch);
        }
        if !(400..=599).contains(&self.status) {
            return Err(ProblemRuleViolation::StatusNotError);
        }
        if self.title.chars().count() > MAX_TITLE_CHARS {
            return Err(ProblemRuleViolation::TitleTooLong);
        }
        if self.detail.chars().count() > MAX_DETAIL_CHARS {
            return Err(ProblemRuleViolation::DetailTooLong);
        }
        if self.field_errors.len() > MAX_FIELD_ERRORS {
            return Err(ProblemRuleViolation::TooManyFieldErrors);
        }
        // SEAM-20 INV-ERR-04: every external error carries the request ID, in its one canonical spelling.
        if !is_request_id(&self.request_id) {
            return Err(ProblemRuleViolation::RequestIdInvalid);
        }
        // SEAM-20 INV-ERR-06: a concealed rejection never names itself.
        if self
            .detail_code
            .as_deref()
            .is_some_and(|c| CONCEALED_CODES.contains(&c))
        {
            return Err(ProblemRuleViolation::ConcealedDetailCode);
        }
        // SEAM-20 OD-ERR-04: §3.21, the status is the registered detail_code's approved per-code override when it has one, and
        // otherwise the status of the kind the document renders as `code` (which may differ from the detail_code's own
        // kind, as OD-ERR-18 renders quorum loss), with the 400 row's 413 for a body too large.
        let overridden = self
            .detail_code
            .as_deref()
            .and_then(lookup_name)
            .and_then(CodeEntry::http_override);
        let kind = ErrorKind::ALL
            .iter()
            .copied()
            .find(|k| k.public_code() == self.code);
        let expected = overridden.or(kind.map(http_status));
        let body_too_large = kind == Some(ErrorKind::LimitExceeded) && self.status == 413;
        if expected.is_some_and(|s| s != self.status) && !(overridden.is_none() && body_too_large) {
            return Err(ProblemRuleViolation::StatusMismatch);
        }
        // SEAM-20 INV-ERR-13: a `request` reference names this request, whose batch carries its audit record; any other
        // ID (an empty one included, as request_id is never empty) would point at another request's record.
        if self
            .reconcile
            .as_ref()
            .is_some_and(|r| r.kind == ProblemReconcileKind::Request && r.id != self.request_id)
        {
            return Err(ProblemRuleViolation::RequestReconcileNotThisRequest);
        }
        match self.effect {
            // SEAM-20 INV-ERR-13: an unknown effect always carries the identity to reconcile by.
            Effect::Unknown if self.reconcile.is_none() => {
                Err(ProblemRuleViolation::UnknownEffectWithoutReconcile)
            }
            Effect::Partial => Err(ProblemRuleViolation::PartialNotModelled),
            _ => Ok(()),
        }
    }

    /// The form a tenant `ManagementCaller` (or an S3 client) may see (SEAM-20 §3.9, §3.21): `guard`, `origin` and
    /// `vendor` are removed, and a `commit` reconcile reference is refused rather than dropped, because dropping it
    /// would leave `effect = unknown` without its identity (INV-ERR-13); the renderer must supply an own-scope one.
    /// Every other member is kept unchanged.
    ///
    /// Not covered here: `params` and `detail`. Per-param sensitivity (`Public`, `OwnScope`, `Operator`) comes from
    /// the SEAM-20 §3.9 detail-key registry, which does not exist yet, so this function cannot filter them. They must
    /// already be rendered for the audience before the document gets here; this is not a complete sanitiser.
    pub fn for_tenant_caller(mut self) -> Result<Problem, ProblemRuleViolation> {
        // SEAM-20 INV-ERR-05: operator-only members never reach a tenant audience.
        if self
            .reconcile
            .as_ref()
            .is_some_and(|r| r.kind == ProblemReconcileKind::Commit)
        {
            return Err(ProblemRuleViolation::OperatorOnlyReconcile);
        }
        self.guard = None;
        self.origin = None;
        self.vendor = None;
        Ok(self)
    }
}

/// The emitted form: exactly the §3.21 members, absent options and an empty `field_errors` omitted.
#[derive(Serialize)]
struct ProblemOut<'a> {
    #[serde(rename = "type")]
    type_uri: &'a str,
    title: &'a str,
    status: u16,
    code: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail_code: Option<&'a str>,
    detail: &'a str,
    request_id: &'a str,
    retry: &'a ProblemRetry,
    effect: Effect,
    #[serde(skip_serializing_if = "Option::is_none")]
    reconcile: Option<&'a ProblemReconcile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_id: Option<&'a str>,
    #[serde(skip_serializing_if = "<[FieldError]>::is_empty")]
    field_errors: &'a [FieldError],
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<&'a BTreeMap<String, ParamValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guard: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vendor: Option<&'a str>,
}

impl Serialize for Problem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.check().map_err(|v| S::Error::custom(v.describe()))?;
        ProblemOut {
            type_uri: &self.type_uri,
            title: &self.title,
            status: self.status,
            code: &self.code,
            detail_code: self.detail_code.as_deref(),
            detail: &self.detail,
            request_id: &self.request_id,
            retry: &self.retry,
            effect: self.effect,
            reconcile: self.reconcile.as_ref(),
            operation_id: self.operation_id.as_deref(),
            field_errors: &self.field_errors,
            params: self.params.as_ref(),
            guard: self.guard.as_deref(),
            origin: self.origin.as_deref(),
            vendor: self.vendor.as_deref(),
        }
        .serialize(serializer)
    }
}

impl Serialize for RetryClass {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for RetryClass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        RetryClass::ALL
            .into_iter()
            .find(|c| c.name() == name)
            .ok_or_else(|| D::Error::custom("unknown retry class"))
    }
}

impl Serialize for Effect {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Effect {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        Effect::ALL
            .into_iter()
            .find(|e| e.name() == name)
            .ok_or_else(|| D::Error::custom("unknown effect"))
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;

    /// The idempotency reference's one rendering: 16 lowercase hex characters of the fingerprint, read back to the
    /// same bytes, serialised as `{"kind": "idempotency", "id": ...}`. DENY: another kind, upper case, a wrong length or
    /// a non-hex character reads back as nothing.
    #[test]
    fn the_idempotency_reference_round_trips_as_lowercase_hex() {
        let fp = [0xd5, 0xd1, 0x6b, 0x18, 0x94, 0x6e, 0x48, 0x7c];
        let r = ProblemReconcile::idempotency(&fp);
        assert_eq!(r.id, "d5d16b18946e487c");
        assert_eq!(r.idempotency_fingerprint(), Some(fp));
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({"kind": "idempotency", "id": "d5d16b18946e487c"})
        );
        let zero = ProblemReconcile::idempotency(&[0; 8]);
        assert_eq!(zero.id, "0000000000000000");
        assert_eq!(zero.idempotency_fingerprint(), Some([0; 8]));
        for (kind, id) in [
            (ProblemReconcileKind::Operation, "d5d16b18946e487c"),
            (ProblemReconcileKind::Idempotency, "D5D16B18946E487C"),
            (ProblemReconcileKind::Idempotency, "d5d16b18946e48"),
            (ProblemReconcileKind::Idempotency, "d5d16b18946e487c00"),
            (ProblemReconcileKind::Idempotency, "d5d16b18946e487g"),
            (ProblemReconcileKind::Idempotency, "+5d16b18946e487c"),
        ] {
            let r = ProblemReconcile {
                kind,
                id: id.into(),
            };
            assert_eq!(r.idempotency_fingerprint(), None, "{kind:?} {id}");
        }
    }

    /// The SEAM-20 §3.21 example, copied from the seam document (the `schema_digest` ellipsis kept as written).
    const SEAM20_EXAMPLE: &str = r#"{
      "type": "urn:nv-stx:problem:validation_failed",
      "title": "Validation failed",
      "status": 422,
      "code": "validation_failed",
      "detail_code": "MGT_FIELD_INVALID",
      "detail": "One or more configuration fields are invalid.",
      "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz",
      "retry": { "class": "no" },
      "effect": "none",
      "field_errors": [
        { "code": "MGT_FIELD_NOT_INTEGER", "field_id": "batch_size", "pointer": "/batch_size",
          "schema_digest": "sha256:9f2c…", "constraint": "type integer, minimum 1, maximum 64",
          "correction": "Use an integer between 1 and 64." }
      ]
    }"#;

    /// The SEAM-17 §3.8 example, copied from the seam document.
    const SEAM17_EXAMPLE: &str = r#"{
      "type": "urn:nv-stx:problem:feature_not_installed",
      "title": "Feature not installed",
      "status": 501,
      "code": "feature_not_installed",
      "detail_code": "ERR_FEATURE_NOT_INSTALLED",
      "detail": "Tenant administration requires the product administration provider.",
      "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz",
      "retry": {"class": "after_change"},
      "effect": "none",
      "params": {"missing": [{"feature_id": "API-B04", "provider_role": "product_admin"}]}
    }"#;

    /// Every top-level member SEAM-20 §3.21 defines.
    const MEMBERS: [&str; 17] = [
        "type",
        "title",
        "status",
        "code",
        "detail_code",
        "detail",
        "request_id",
        "retry",
        "effect",
        "reconcile",
        "operation_id",
        "field_errors",
        "partial",
        "params",
        "guard",
        "origin",
        "vendor",
    ];

    fn round_trip(doc: &str) -> (Problem, Value) {
        let original: Value = serde_json::from_str(doc).unwrap();
        let problem: Problem = serde_json::from_str(doc).unwrap();
        let emitted = serde_json::to_value(&problem).unwrap();
        assert_eq!(
            emitted, original,
            "emitted document differs from the seam example"
        );
        (problem, emitted)
    }

    #[test]
    fn seam20_example_round_trips() {
        let (p, _) = round_trip(SEAM20_EXAMPLE);
        assert_eq!(p.retry.class, RetryClass::No);
        assert_eq!(p.effect, Effect::None);
        assert_eq!(p.field_errors[0].field_id, "batch_size");
    }

    #[test]
    fn seam17_example_round_trips_with_params() {
        let (p, _) = round_trip(SEAM17_EXAMPLE);
        assert_eq!(p.retry.class, RetryClass::AfterChange);
        let missing = &p.params.as_ref().unwrap()["missing"];
        let ParamValue::List(items) = missing else {
            panic!("missing is not a list")
        };
        let ParamValue::Map(first) = &items[0] else {
            panic!("missing[0] is not a map")
        };
        assert_eq!(
            first["provider_role"],
            ParamValue::Text("product_admin".into())
        );
    }

    #[test]
    fn emitted_members_are_section_3_21_members_only() {
        for doc in [SEAM20_EXAMPLE, SEAM17_EXAMPLE] {
            let (_, v) = round_trip(doc);
            for k in v.as_object().unwrap().keys() {
                assert!(
                    MEMBERS.contains(&k.as_str()),
                    "member {k} is not a SEAM-20 §3.21 member"
                );
            }
            // The retired members never appear (SEAM-17 §3.8, CT-MGT-65).
            for gone in [
                "errors",
                "hint",
                "retry_after_ms",
                "missing",
                "authority_scope",
            ] {
                assert!(v.get(gone).is_none(), "{gone} emitted");
            }
        }
    }

    #[test]
    fn unknown_members_are_ignored_on_read_and_not_re_emitted() {
        let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        v["future_member"] = json!({"x": 1});
        v["partial"] = json!({"succeeded": 1, "failed": 1});
        let p: Problem = serde_json::from_value(v).unwrap();
        let out = serde_json::to_value(&p).unwrap();
        assert!(out.get("future_member").is_none());
        assert!(out.get("partial").is_none());
        assert_eq!(out, serde_json::from_str::<Value>(SEAM17_EXAMPLE).unwrap());
    }

    #[test]
    fn closed_vocabularies_refuse_unknown_values() {
        let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        v["retry"]["class"] = json!("sometimes");
        assert!(serde_json::from_value::<Problem>(v).is_err());
        let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        v["effect"] = json!("maybe");
        assert!(serde_json::from_value::<Problem>(v).is_err());
        // PRESERVE: every registered name decodes.
        for c in RetryClass::ALL {
            let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
            v["retry"]["class"] = json!(c.name());
            assert_eq!(serde_json::from_value::<Problem>(v).unwrap().retry.class, c);
        }
    }

    #[test]
    fn unknown_effect_requires_reconcile() {
        let mut p: Problem = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        p.effect = Effect::Unknown;
        assert_eq!(
            p.check(),
            Err(ProblemRuleViolation::UnknownEffectWithoutReconcile)
        );
        assert!(serde_json::to_value(&p).is_err());
        p.reconcile = Some(ProblemReconcile {
            kind: ProblemReconcileKind::Operation,
            id: "op_x".into(),
        });
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["reconcile"], json!({"kind": "operation", "id": "op_x"}));
        assert_eq!(v["effect"], json!("unknown"));
    }

    /// DENY: a `request` reconcile reference with an empty ID is refused by `check` and never serialised.
    #[test]
    fn ct_err_05_a_request_reconcile_without_an_id_is_refused() {
        let mut p: Problem = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        p.effect = Effect::Unknown;
        p.reconcile = Some(ProblemReconcile {
            kind: ProblemReconcileKind::Request,
            id: String::new(),
        });
        assert_eq!(
            p.check(),
            Err(ProblemRuleViolation::RequestReconcileNotThisRequest)
        );
        assert!(serde_json::to_value(&p).is_err());
    }

    /// DENY: a `request` reconcile reference naming ANOTHER request (a valid `rq_` text, not this document's
    /// `request_id`) is refused: it would send the client to reconcile on another request's audit record.
    #[test]
    fn ct_err_05_a_request_reconcile_naming_another_request_is_refused() {
        let mut p: Problem = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        p.effect = Effect::Unknown;
        let other = "rq_7zzzzzzzzzzzzzzzzzzzzzzzzz".to_owned();
        assert_ne!(other, p.request_id);
        p.reconcile = Some(ProblemReconcile {
            kind: ProblemReconcileKind::Request,
            id: other,
        });
        assert_eq!(
            p.check(),
            Err(ProblemRuleViolation::RequestReconcileNotThisRequest)
        );
        assert!(serde_json::to_value(&p).is_err());
    }

    /// ALLOW: a `request` reconcile reference naming the document's own request ID passes, renders as
    /// `{"kind": "request", "id": <rq_ text>}` and reads back equal.
    #[test]
    fn ct_err_05_a_request_reconcile_with_the_request_id_passes() {
        let mut p: Problem = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        p.effect = Effect::Unknown;
        p.reconcile = Some(ProblemReconcile {
            kind: ProblemReconcileKind::Request,
            id: p.request_id.clone(),
        });
        assert_eq!(p.check(), Ok(()));
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(
            v["reconcile"],
            json!({"kind": "request", "id": p.request_id.clone()})
        );
        assert_eq!(serde_json::from_value::<Problem>(v).unwrap(), p);
    }

    /// DENY: an unknown `reconcile.kind` is still refused on read; PRESERVE: each known one, `request` included, reads.
    #[test]
    fn ct_err_05_an_unknown_reconcile_kind_is_refused_on_read() {
        let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        v["effect"] = json!("unknown");
        for (kind, reads) in [
            ("request", true),
            ("operation", true),
            ("requests", false),
            ("Request", false),
            ("transaction", false),
        ] {
            v["reconcile"] = json!({"kind": kind, "id": "rq_x"});
            assert_eq!(
                serde_json::from_value::<Problem>(v.clone()).is_ok(),
                reads,
                "{kind}"
            );
        }
    }

    /// DENY: INV-ERR-13 is unchanged by the `request` kind: `effect: unknown` without `reconcile` is still refused.
    #[test]
    fn ct_err_05_unknown_effect_without_reconcile_is_still_refused() {
        let mut p: Problem = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        p.effect = Effect::Unknown;
        p.reconcile = None;
        assert_eq!(
            p.check(),
            Err(ProblemRuleViolation::UnknownEffectWithoutReconcile)
        );
        assert!(serde_json::to_value(&p).is_err());
    }

    #[test]
    fn partial_effect_is_read_but_never_emitted() {
        let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        v["effect"] = json!("partial");
        let p: Problem = serde_json::from_value(v).unwrap();
        assert_eq!(p.effect, Effect::Partial);
        assert!(serde_json::to_value(&p).is_err());
    }

    #[test]
    fn emit_rules_refuse_and_preserve() {
        let ok: Problem = serde_json::from_str(SEAM20_EXAMPLE).unwrap();
        assert_eq!(ok.check(), Ok(()));
        let mut p = ok.clone();
        p.type_uri = "about:blank".into();
        assert_eq!(p.check(), Err(ProblemRuleViolation::TypeMismatch));
        let mut p = ok.clone();
        p.status = 200;
        assert_eq!(p.check(), Err(ProblemRuleViolation::StatusNotError));
        let mut p = ok.clone();
        p.title = "t".repeat(MAX_TITLE_CHARS + 1);
        assert_eq!(p.check(), Err(ProblemRuleViolation::TitleTooLong));
        p.title = "t".repeat(MAX_TITLE_CHARS);
        assert_eq!(p.check(), Ok(()));
        let mut p = ok.clone();
        p.detail = "d".repeat(MAX_DETAIL_CHARS + 1);
        assert_eq!(p.check(), Err(ProblemRuleViolation::DetailTooLong));
        let mut p = ok.clone();
        p.field_errors = vec![ok.field_errors[0].clone(); MAX_FIELD_ERRORS + 1];
        assert_eq!(p.check(), Err(ProblemRuleViolation::TooManyFieldErrors));
        p.field_errors.truncate(MAX_FIELD_ERRORS);
        assert_eq!(p.check(), Ok(()));
    }

    #[test]
    fn params_refuse_floats_and_null_and_keep_exact_integers() {
        let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        v["params"] = json!({"ratio": 0.5});
        assert!(serde_json::from_value::<Problem>(v).is_err());
        let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        v["params"] = json!({"x": null});
        assert!(serde_json::from_value::<Problem>(v).is_err());
        let mut v: Value = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        v["params"] = json!({"big": u64::MAX, "neg": -5, "flag": true});
        let p: Problem = serde_json::from_value(v.clone()).unwrap();
        let params = p.params.as_ref().unwrap();
        assert_eq!(params["big"], ParamValue::Unsigned(u64::MAX));
        assert_eq!(params["neg"], ParamValue::Signed(-5));
        assert_eq!(serde_json::to_value(&p).unwrap(), v);
    }

    #[test]
    fn empty_field_errors_and_absent_options_are_omitted() {
        let p: Problem = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        let v = serde_json::to_value(&p).unwrap();
        for k in [
            "field_errors",
            "reconcile",
            "operation_id",
            "guard",
            "origin",
            "vendor",
        ] {
            assert!(v.get(k).is_none(), "{k} emitted");
        }
        let mut p2 = p.clone();
        p2.retry.after_ms = Some(1500);
        assert_eq!(
            serde_json::to_value(&p2).unwrap()["retry"],
            json!({"class": "after_change", "after_ms": 1500})
        );
    }

    // ---- CT-ERR-05: problem.v1.schema.json, per-kind status, tenant audience, request ID ------------------------

    const SEAM20_DOC: &str =
        include_str!("../../../../PLANS/architecture/seams/SEAM-20-errors-retries.md");
    const SCHEMA: &str = include_str!("../../../../schemas/errors/problem.v1.schema.json");

    /// The §3.21 "Management HTTP status per kind" table, parsed from the seam document (the oracle). A row's
    /// back-ticked names must all be kind codes; the 429 row is recognised by its "No kind by default" text.
    fn doc_status_table() -> BTreeMap<String, u16> {
        let section = SEAM20_DOC
            .split("Management HTTP status per kind")
            .nth(1)
            .expect("§3.21 status table present");
        let codes: Vec<&str> = ErrorKind::ALL.iter().map(|k| k.public_code()).collect();
        let mut map = BTreeMap::new();
        let mut in_table = false;
        for l in section.lines().skip(1) {
            if !l.starts_with('|') {
                if in_table {
                    break;
                }
                continue;
            }
            in_table = true;
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            let (Some(status), Some(kinds)) = (cells.get(1), cells.get(2)) else {
                continue;
            };
            let Ok(status) = status.parse::<u16>() else {
                continue; // header and separator
            };
            if kinds.starts_with("No kind by default") {
                assert_eq!(status, 429, "only the 429 row may name no kind");
                continue;
            }
            for name in kinds.split('`').skip(1).step_by(2) {
                assert!(
                    codes.contains(&name),
                    "§3.21 status {status}: `{name}` is not a kind code"
                );
                let prev = map.insert(name.to_owned(), status);
                assert!(
                    prev.is_none(),
                    "§3.21: kind {name} appears in two status rows"
                );
            }
        }
        map
    }

    #[test]
    fn ct_err_05_http_status_matches_the_seam_document_table() {
        let table = doc_status_table();
        assert_eq!(
            table.len(),
            ErrorKind::ALL.len(),
            "the §3.21 table must cover every kind"
        );
        for k in ErrorKind::ALL {
            assert_eq!(
                table.get(k.public_code()),
                Some(&http_status(k)),
                "{}",
                k.public_code()
            );
        }
        assert!(
            ErrorKind::ALL.iter().all(|k| http_status(*k) != 429),
            "no kind is 429 by default"
        );
    }

    fn schema() -> Value {
        serde_json::from_str(SCHEMA).unwrap()
    }

    fn strings(v: &Value) -> BTreeSet<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect()
    }

    fn names<I: IntoIterator<Item = &'static str>>(i: I) -> BTreeSet<String> {
        i.into_iter().map(str::to_owned).collect()
    }

    #[test]
    fn ct_err_05_schema_agrees_with_the_code_model() {
        let s = schema();
        let p = &s["properties"];
        let props: BTreeSet<String> = p.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            props,
            names(MEMBERS),
            "schema members are exactly the §3.21 list"
        );
        assert_eq!(s["additionalProperties"], json!(false));
        assert_eq!(
            strings(&s["required"]),
            names([
                "type",
                "title",
                "status",
                "code",
                "detail",
                "request_id",
                "retry",
                "effect"
            ])
        );
        assert_eq!(
            strings(&p["code"]["enum"]),
            names(ErrorKind::ALL.map(|k| k.public_code()))
        );
        assert_eq!(
            strings(&p["retry"]["properties"]["class"]["enum"]),
            names(RetryClass::ALL.map(|r| r.name()))
        );
        assert_eq!(
            strings(&p["effect"]["enum"]),
            names(Effect::ALL.map(|e| e.name()))
        );
        let kinds = [
            ProblemReconcileKind::Operation,
            ProblemReconcileKind::Idempotency,
            ProblemReconcileKind::Upload,
            ProblemReconcileKind::Job,
            ProblemReconcileKind::Commit,
            ProblemReconcileKind::Request,
        ];
        let kind_names: BTreeSet<String> = kinds
            .iter()
            .map(|k| {
                serde_json::to_value(k)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            strings(&p["reconcile"]["properties"]["kind"]["enum"]),
            kind_names
        );
        assert_eq!(p["title"]["maxLength"], json!(MAX_TITLE_CHARS));
        assert_eq!(p["detail"]["maxLength"], json!(MAX_DETAIL_CHARS));
        assert_eq!(p["field_errors"]["maxItems"], json!(MAX_FIELD_ERRORS));
        assert_eq!(
            strings(&p["detail_code"]["not"]["enum"]),
            names(CONCEALED_CODES)
        );
        assert_eq!(s["x-nv-stx-seam"], json!("SEAM-20"));
        assert_eq!(s["x-nv-stx-seam-version"], json!(crate::SEAM_VERSION));
    }

    /// What the code does with each golden fixture. Every fixture file must have a row here.
    #[derive(Debug)]
    enum Expect {
        RoundTrip,
        DecodeRefused,
        CheckRefused(ProblemRuleViolation),
        /// Read tolerantly, but the member is never re-emitted (the schema refuses the document).
        DroppedOnEmit(&'static str),
    }

    fn expectation(name: &str) -> Expect {
        match name {
            "valid-seam20-validation-failed.json"
            | "valid-seam17-feature-not-installed.json"
            | "valid-unknown-with-reconcile.json" => Expect::RoundTrip,
            "invalid-extra-member-hint.json" => Expect::DroppedOnEmit("hint"),
            "invalid-float-param.json" | "invalid-retry-class.json" => Expect::DecodeRefused,
            "invalid-unknown-without-reconcile.json" => {
                Expect::CheckRefused(ProblemRuleViolation::UnknownEffectWithoutReconcile)
            }
            "invalid-request-id.json" => {
                Expect::CheckRefused(ProblemRuleViolation::RequestIdInvalid)
            }
            "invalid-status-200.json" => Expect::CheckRefused(ProblemRuleViolation::StatusNotError),
            "invalid-title-121.json" => Expect::CheckRefused(ProblemRuleViolation::TitleTooLong),
            "invalid-concealed-detail-code.json" => {
                Expect::CheckRefused(ProblemRuleViolation::ConcealedDetailCode)
            }
            other => panic!("fixture {other} has no expectation"),
        }
    }

    #[test]
    fn ct_err_05_golden_fixtures_through_the_code() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/errors/fixtures/err/problem");
        let mut seen = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            let text = std::fs::read_to_string(&path).unwrap();
            let original: Value = serde_json::from_str(&text).unwrap();
            let decoded = serde_json::from_str::<Problem>(&text);
            match expectation(&name) {
                Expect::RoundTrip => {
                    let p = decoded.unwrap();
                    assert_eq!(p.check(), Ok(()), "{name}");
                    assert_eq!(serde_json::to_value(&p).unwrap(), original, "{name}");
                }
                Expect::DecodeRefused => assert!(decoded.is_err(), "{name} decoded"),
                Expect::CheckRefused(v) => {
                    let p = decoded.unwrap();
                    assert_eq!(p.check(), Err(v), "{name}");
                    assert!(serde_json::to_value(&p).is_err(), "{name} emitted");
                }
                Expect::DroppedOnEmit(member) => {
                    let out = serde_json::to_value(decoded.unwrap()).unwrap();
                    assert!(out.get(member).is_none(), "{name}: {member} re-emitted");
                }
            }
            seen += 1;
        }
        assert_eq!(seen, 11, "fixture count");
    }

    fn operator_document() -> Problem {
        let mut p: Problem = serde_json::from_str(include_str!(
            "../../../../schemas/errors/fixtures/err/problem/valid-unknown-with-reconcile.json"
        ))
        .unwrap();
        p.guard = Some("G7".into());
        p.origin = Some("nv-stx-agent".into());
        p.vendor = Some("0x2a".into());
        p
    }

    #[test]
    fn ct_err_05_tenant_form_drops_operator_members_and_keeps_the_rest() {
        let operator = operator_document();
        let op_json = serde_json::to_value(&operator).unwrap();
        for k in ["guard", "origin", "vendor"] {
            assert!(op_json.get(k).is_some(), "operator form keeps {k}");
        }
        // DENY: the tenant form has none of the operator-only members.
        let tenant = operator.clone().for_tenant_caller().unwrap();
        let t_json = serde_json::to_value(&tenant).unwrap();
        for k in ["guard", "origin", "vendor"] {
            assert!(t_json.get(k).is_none(), "tenant form leaked {k}");
        }
        // PRESERVE: every other member is unchanged, the own-scope reconcile included.
        let mut expected = op_json.clone();
        for k in ["guard", "origin", "vendor"] {
            expected.as_object_mut().unwrap().remove(k);
        }
        assert_eq!(t_json, expected);
        assert_eq!(
            t_json["reconcile"],
            json!({"kind": "operation", "id": "op_01jbx7q8m2a0n5v3k9t4c6h1pz"})
        );
        // DENY: a commit reference is operator-only and is refused, never silently dropped.
        let mut commit = operator;
        commit.reconcile = Some(ProblemReconcile {
            kind: ProblemReconcileKind::Commit,
            id: "ci_x".into(),
        });
        assert_eq!(
            commit.clone().for_tenant_caller(),
            Err(ProblemRuleViolation::OperatorOnlyReconcile)
        );
        assert_eq!(
            commit.check(),
            Ok(()),
            "the operator may still see a commit reference"
        );
    }

    #[test]
    fn ct_err_05_request_id_is_the_canonical_rq_form() {
        assert!(is_request_id("rq_01jbx7q8m2a0n5v3k9t4c6h1pz"));
        assert!(is_request_id("rq_7zzzzzzzzzzzzzzzzzzzzzzzzz"));
        for bad in [
            "rq_01jbx7q8m2a0n5v3k9t4c6h1p",   // 25 characters
            "rq_01jbx7q8m2a0n5v3k9t4c6h1pzz", // 27 characters
            "rq_01JBX7Q8M2A0N5V3K9T4C6H1PZ",  // uppercase
            "rq_01ibx7q8m2a0n5v3k9t4c6h1pz",  // i
            "rq_01lbx7q8m2a0n5v3k9t4c6h1pz",  // l
            "rq_01obx7q8m2a0n5v3k9t4c6h1pz",  // o
            "rq_01ubx7q8m2a0n5v3k9t4c6h1pz",  // u
            "rq_81jbx7q8m2a0n5v3k9t4c6h1pz",  // first character above 7
            "op_01jbx7q8m2a0n5v3k9t4c6h1pz",  // another kind's prefix
            "rq_",
            "",
        ] {
            assert!(!is_request_id(bad), "{bad}");
        }
        let mut p: Problem = serde_json::from_str(SEAM17_EXAMPLE).unwrap();
        p.request_id = "rq_81jbx7q8m2a0n5v3k9t4c6h1pz".into();
        assert_eq!(p.check(), Err(ProblemRuleViolation::RequestIdInvalid));
    }
}
