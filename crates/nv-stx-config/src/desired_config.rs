//! The node's desired configuration document (SEAM-17 §3.22 `NodeDesiredConfig`) and its host-journal record `0x8081`,
//! `payload_version` 1 (SEAM-19 §3.20 register row `0x8081 NodeDesiredConfig`; payload owner SEAM-17).
//!
//! **The interim document** (SEAM-17 §3.22 interim, owner ruling of nv-stx3, 14 November 2026, S1.6 part 3). Apply
//! slice 1 accepts one section, `services`, and refuses every other §3.22 section as planned, never as a silent no-op:
//!
//! ```json
//! { "services": [ { "service": "kms", "values": { "state_dir": "/var/lib/nv-stx/kms" } } ] }
//! ```
//!
//! - `service` is a role the helper launches ([`ROLES`]), each at most once.
//! - `values` is a JSON object inside the effective-config canonical subset ([`crate::effective::canonical`]: integers
//!   only, printable ASCII strings), every dotted key path a SEAM-19 §3.10 key ([`crate::layering::KeyPath::new`]: the
//!   mode, epoch, unsigned and debug keys are refused). The role's own schema is the role's: it refuses an unknown key
//!   at its start (exit 78), and the agent does not know it.
//! - No secret: a key whose name contains `share`, `secret`, `password`, `token` or `private`, or a string holding a
//!   PEM block, is refused (the intent of nv-stx-kms's `scan_secrets` rule, SEAM-17 INV-MGT-13).
//! - The document's canonical bytes are at most [`MAX_DOCUMENT`], so the record always fits one 65,536-byte journal
//!   frame (the `0x80B0` and `0x8011` ceiling).
//!
//! **The record** is one `nvstx-dcbor-v1` map with uint keys: 1 `document` (bstr, the document's canonical JSON bytes),
//! 2 `generation` (uint, at least 1), 3 `document_sha256` (bstr 32, the SHA-256 of key 1), 4 `issuer_principal`
//! (bstr 16, the SEAM-02 `PrincipalId` of the node administrator who applied it: issuer `NodeAdmin`, the only issuer
//! of v1). Unknown keys are refused. The node holds one desired document, so every frame has the same key and the
//! journal folds to the last frame.

use aws_lc_rs::digest;
use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use serde_json::{Map, Value};

use crate::effective;
use crate::layering::KeyPath;

/// The `0x8081` record type (SEAM-19 §3.20 register; the critical bit is set).
pub const RECORD_TYPE: u16 = 0x8081;
/// The only `payload_version` this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;
/// The ceiling on the document's canonical bytes (key 1): 61,440 bytes, as `0x80B0`'s and `0x8011`'s, so the whole
/// record fits one host-journal frame. `POST /v1/system/config/apply` takes no larger body.
pub const MAX_DOCUMENT: usize = 61_440;
/// The roles a `services` entry may name: the roles the helper launches.
pub const ROLES: [&str; 3] = ["kms", "storage", "lb"];
/// The SEAM-17 §3.22 sections apply slice 1 refuses as planned (`ERR_FEATURE_PLANNED`).
pub const PLANNED_SECTIONS: [&str; 8] = [
    "network",
    "roles",
    "topology_tags",
    "observability",
    "certificates",
    "resource_policy",
    "console_channel",
    "upgrade_policy",
];
/// The field path of the document as a whole (not a JSON object, a repeated member, an unknown member).
pub const FIELD_DOCUMENT: &str = "document";
/// The field path of `services`.
pub const FIELD_SERVICES: &str = "services";
/// The field path of an entry's `service`.
pub const FIELD_SERVICE: &str = "services[].service";
/// The field path of an entry's `values`.
pub const FIELD_VALUES: &str = "services[].values";

/// Key-name fragments a desired value never names (lower case; nv-stx-kms `config::SECRET_KEY_WORDS`).
const SECRET_KEY_WORDS: [&str; 5] = ["share", "secret", "password", "token", "private"];

const K_DOCUMENT: u64 = 1;
const K_GENERATION: u64 = 2;
const K_SHA256: u64 = 3;
const K_ISSUER: u64 = 4;

/// Why a candidate document is refused. Every variant names a fixed field path, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentError {
    /// A §3.22 section apply slice 1 does not accept yet (one of [`PLANNED_SECTIONS`]).
    Planned(&'static str),
    /// An ill-formed field: its fixed path.
    Field(&'static str),
    /// A key or value that looks like a secret, at this fixed path.
    Secret(&'static str),
    /// The canonical bytes are longer than [`MAX_DOCUMENT`].
    TooLarge,
}

impl DocumentError {
    /// The fixed field path the refusal names.
    pub fn path(&self) -> &'static str {
        match self {
            DocumentError::Planned(p) | DocumentError::Field(p) | DocumentError::Secret(p) => p,
            DocumentError::TooLarge => FIELD_DOCUMENT,
        }
    }
}

impl std::fmt::Display for DocumentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DocumentError::Planned(s) => write!(f, "section `{s}` is planned"),
            DocumentError::Field(p) => write!(f, "`{p}` is invalid"),
            DocumentError::Secret(p) => write!(f, "`{p}` looks like a secret"),
            DocumentError::TooLarge => write!(f, "document over {MAX_DOCUMENT} bytes"),
        }
    }
}

impl std::error::Error for DocumentError {}

/// One role's desired values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceDesired {
    /// The role, one of [`ROLES`].
    pub service: String,
    /// The values, inside the canonical subset.
    pub values: Map<String, Value>,
}

/// A checked desired document and its canonical bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredDocument {
    /// The `services` entries, in document order.
    pub services: Vec<ServiceDesired>,
    /// The canonical JSON bytes (RFC 8785 subset) of the whole document.
    pub canonical: Vec<u8>,
}

impl DesiredDocument {
    /// The values for `role`, if the document has an entry for it.
    pub fn values_for(&self, role: &str) -> Option<&Map<String, Value>> {
        self.services
            .iter()
            .find(|s| s.service == role)
            .map(|s| &s.values)
    }
}

/// Checks a candidate document (module doc), in this order: strict JSON (a repeated member at any depth is refused), an
/// object; a planned section (the first in §3.22 order) is refused as planned, then any member but `services`; then
/// each `services` entry; then the size of the canonical bytes.
///
/// # Errors
/// [`DocumentError`].
pub fn check_document(body: &[u8]) -> Result<DesiredDocument, DocumentError> {
    let text = std::str::from_utf8(body).map_err(|_| DocumentError::Field(FIELD_DOCUMENT))?;
    // a repeated member is refused, so the canonical bytes never drop a value the sender meant
    let Ok(Value::Object(top)) = crate::strict_json::parse(text) else {
        return Err(DocumentError::Field(FIELD_DOCUMENT));
    };
    // SEAM-17 INV-MGT-34: a planned section is refused as planned, never accepted and ignored
    if let Some(s) = PLANNED_SECTIONS.iter().find(|s| top.contains_key(**s)) {
        return Err(DocumentError::Planned(s));
    }
    if top.keys().any(|k| k != FIELD_SERVICES) {
        return Err(DocumentError::Field(FIELD_DOCUMENT));
    }
    let Some(Value::Array(items)) = top.get(FIELD_SERVICES) else {
        return Err(DocumentError::Field(FIELD_SERVICES));
    };
    let mut services: Vec<ServiceDesired> = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(entry) = item else {
            return Err(DocumentError::Field(FIELD_SERVICES));
        };
        if entry.len() != 2 || !entry.contains_key("service") || !entry.contains_key("values") {
            return Err(DocumentError::Field(FIELD_SERVICES));
        }
        let service = match entry.get("service") {
            Some(Value::String(s)) if ROLES.contains(&s.as_str()) => s.clone(),
            _ => return Err(DocumentError::Field(FIELD_SERVICE)),
        };
        if services.iter().any(|s| s.service == service) {
            return Err(DocumentError::Field(FIELD_SERVICE));
        }
        let Some(Value::Object(values)) = entry.get("values") else {
            return Err(DocumentError::Field(FIELD_VALUES));
        };
        check_values(values, "")?;
        services.push(ServiceDesired {
            service,
            values: values.clone(),
        });
    }
    let canonical = effective::canonical(&Value::Object(top))
        .map_err(|_| DocumentError::Field(FIELD_VALUES))?;
    if canonical.len() > MAX_DOCUMENT {
        return Err(DocumentError::TooLarge);
    }
    Ok(DesiredDocument {
        services,
        canonical,
    })
}

/// Every key of `values` (at dotted `prefix`) is a SEAM-19 §3.10 key and names no secret; every value is inside the
/// canonical subset and holds no PEM block. Array elements keep their array's prefix.
fn check_values(values: &Map<String, Value>, prefix: &str) -> Result<(), DocumentError> {
    for (k, v) in values {
        let lower = k.to_ascii_lowercase();
        // SEAM-17 INV-MGT-13: a configuration never carries a secret, so a key naming one is refused, never stored
        if SECRET_KEY_WORDS.iter().any(|w| lower.contains(w)) {
            return Err(DocumentError::Secret(FIELD_VALUES));
        }
        let path = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        // SEAM-19 INV-DEP-14: the mode, epoch, unsigned and debug keys are refused at every layer
        if KeyPath::new(&path).is_err() {
            return Err(DocumentError::Field(FIELD_VALUES));
        }
        check_value(v, &path)?;
    }
    Ok(())
}

fn check_value(v: &Value, path: &str) -> Result<(), DocumentError> {
    match v {
        Value::Null | Value::Bool(_) => Ok(()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Ok(()),
        // limits are integers, never floats (SEAM-19 §3.10)
        Value::Number(_) => Err(DocumentError::Field(FIELD_VALUES)),
        Value::String(s) => {
            if !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
                return Err(DocumentError::Field(FIELD_VALUES));
            }
            if s.contains("-----BEGIN") || s.contains("PRIVATE KEY") {
                return Err(DocumentError::Secret(FIELD_VALUES));
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(|x| check_value(x, path)),
        Value::Object(o) => check_values(o, path),
    }
}

/// A `0x8081` payload's fields; key 3 is derived, never held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredRecord {
    /// Key 1: the document's canonical JSON bytes.
    pub document: Vec<u8>,
    /// Key 2: the configuration generation, at least 1.
    pub generation: u64,
    /// Key 4: the applying node administrator's `PrincipalId` bytes.
    pub issuer_principal: [u8; 16],
}

/// Why a `0x8081` payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item.
    Malformed(DcborError),
    /// A top-level key other than uint 1..4.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// Key 1 is longer than [`MAX_DOCUMENT`].
    TooLarge,
    /// Key 3 is not the SHA-256 of key 1.
    Digest,
    /// A missing key, a value of the wrong type, a generation of 0 or an invalid principal; the text names it.
    Rule(&'static str),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Malformed(e) => write!(f, "0x8081 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x8081 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x8081 payload: unknown payload_version {v}")
            }
            RecordError::TooLarge => write!(f, "0x8081 payload: document over 61,440 bytes"),
            RecordError::Digest => write!(
                f,
                "0x8081 payload: document_sha256 is not the SHA-256 of document"
            ),
            RecordError::Rule(r) => write!(f, "0x8081 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

/// The SHA-256 of `b`.
pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, b).as_ref());
    out
}

fn principal_ok(p: &[u8; 16]) -> bool {
    nv_stx_types::id::PrincipalId::from_bytes(*p).is_ok()
}

/// Encodes `record`, with key 3 computed from key 1.
///
/// # Errors
/// [`RecordError::TooLarge`], [`RecordError::Rule`] (generation 0, an invalid principal), [`RecordError::Malformed`].
pub fn encode(record: &DesiredRecord) -> Result<Vec<u8>, RecordError> {
    if record.document.len() > MAX_DOCUMENT {
        return Err(RecordError::TooLarge);
    }
    // SEAM-19 INV-DEP-62: encode refuses what decode refuses
    if record.generation == 0 {
        return Err(RecordError::Rule("generation is 0"));
    }
    if !principal_ok(&record.issuer_principal) {
        return Err(RecordError::Rule("issuer_principal is not a PrincipalId"));
    }
    let map = vec![
        (
            DValue::Uint(K_DOCUMENT),
            DValue::Bytes(record.document.clone()),
        ),
        (DValue::Uint(K_GENERATION), DValue::Uint(record.generation)),
        (
            DValue::Uint(K_SHA256),
            DValue::Bytes(sha256(&record.document).to_vec()),
        ),
        (
            DValue::Uint(K_ISSUER),
            DValue::Bytes(record.issuer_principal.to_vec()),
        ),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

/// Decodes a `0x8081` payload of the given `payload_version`. The document's own rules are the caller's
/// ([`check_document`]).
///
/// # Errors
/// [`RecordError`].
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<DesiredRecord, RecordError> {
    // SEAM-19 INV-DEP-62: an unknown payload_version is a typed refusal, before any byte is parsed
    if payload_version != PAYLOAD_VERSION {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    // SEAM-19 INV-DEP-62: a key outside the v1 table is refused, never skipped
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (K_DOCUMENT..=K_ISSUER).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    let Some(DValue::Bytes(document)) = field(K_DOCUMENT) else {
        return Err(RecordError::Rule("document is missing or not a bstr"));
    };
    let Some(DValue::Uint(generation)) = field(K_GENERATION) else {
        return Err(RecordError::Rule("generation is missing or not a uint"));
    };
    let Some(DValue::Bytes(sha)) = field(K_SHA256) else {
        return Err(RecordError::Rule(
            "document_sha256 is missing or not a bstr",
        ));
    };
    let Some(DValue::Bytes(issuer)) = field(K_ISSUER) else {
        return Err(RecordError::Rule(
            "issuer_principal is missing or not a bstr",
        ));
    };
    if *generation == 0 {
        return Err(RecordError::Rule("generation is 0"));
    }
    let issuer_principal: [u8; 16] = issuer
        .as_slice()
        .try_into()
        .map_err(|_| RecordError::Rule("issuer_principal is not 16 bytes"))?;
    if !principal_ok(&issuer_principal) {
        return Err(RecordError::Rule("issuer_principal is not a PrincipalId"));
    }
    if document.len() > MAX_DOCUMENT {
        return Err(RecordError::TooLarge);
    }
    if sha.as_slice() != sha256(document) {
        return Err(RecordError::Digest);
    }
    Ok(DesiredRecord {
        document: document.clone(),
        generation: *generation,
        issuer_principal,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const ADMIN: [u8; 16] = [0x70, 0x72, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07];

    /// The words, written out, and a round trip that pins the key order of the encoding.
    #[test]
    fn the_record_words_and_layout_are_pinned() {
        assert_eq!(RECORD_TYPE, 0x8081);
        assert_eq!(PAYLOAD_VERSION, 1);
        assert_eq!(MAX_DOCUMENT, crate::observability_record::MAX_DOCUMENT);
        assert_eq!(ROLES, ["kms", "storage", "lb"]);
        let r = DesiredRecord {
            document: b"{}".to_vec(),
            generation: 3,
            issuer_principal: ADMIN,
        };
        let b = encode(&r).unwrap();
        // map(4), 1: bstr(2) "{}", 2: 3, 3: bstr(32) ..., 4: bstr(16)
        assert_eq!(
            &b[..9],
            &[0xa4, 0x01, 0x42, b'{', b'}', 0x02, 0x03, 0x03, 0x58]
        );
        assert_eq!(b[9], 32);
        assert_eq!(&b[10..42], &sha256(b"{}"));
        assert_eq!(&b[42..44], &[0x04, 0x50]);
        assert_eq!(&b[44..], &ADMIN);
        assert_eq!(decode(&b, 1).unwrap(), r);
        assert_eq!(
            decode(&b, 2).unwrap_err(),
            RecordError::UnknownPayloadVersion(2)
        );
    }

    /// DENY: encode refuses what decode refuses (generation 0, a document over the ceiling, an all-zero principal),
    /// decode refuses a bad digest and an unknown key; PRESERVE: the ceiling itself encodes.
    #[test]
    fn encode_refuses_what_decode_refuses() {
        let mk = |document: Vec<u8>, generation, issuer_principal| DesiredRecord {
            document,
            generation,
            issuer_principal,
        };
        assert!(matches!(
            encode(&mk(b"{}".to_vec(), 0, ADMIN)),
            Err(RecordError::Rule(_))
        ));
        assert!(matches!(
            encode(&mk(b"{}".to_vec(), 1, [0; 16])),
            Err(RecordError::Rule(_))
        ));
        assert_eq!(
            encode(&mk(vec![b' '; MAX_DOCUMENT + 1], 1, ADMIN)).unwrap_err(),
            RecordError::TooLarge
        );
        let edge = mk(vec![b' '; MAX_DOCUMENT], 1, ADMIN);
        assert_eq!(decode(&encode(&edge).unwrap(), 1).unwrap(), edge);
        let mut b = encode(&mk(b"{}".to_vec(), 1, ADMIN)).unwrap();
        b[12] ^= 1;
        assert_eq!(decode(&b, 1).unwrap_err(), RecordError::Digest);
        let extra =
            nv_stx_dcbor::encode(&DValue::Map(vec![(DValue::Uint(5), DValue::Uint(1))])).unwrap();
        assert_eq!(decode(&extra, 1).unwrap_err(), RecordError::UnknownKey);
    }

    /// ALLOW: a services document is accepted and canonicalised (keys sorted, no whitespace), its entries kept in order.
    #[test]
    fn a_services_document_is_accepted_and_canonical() {
        let body = br#"{ "services": [ { "values": { "tls": { "key_file": "/k" }, "client_uids": [ 7 ] }, "service": "kms" }, { "service": "lb", "values": {} } ] }"#;
        let d = check_document(body).unwrap();
        assert_eq!(
            d.canonical,
            br#"{"services":[{"service":"kms","values":{"client_uids":[7],"tls":{"key_file":"/k"}}},{"service":"lb","values":{}}]}"#
        );
        assert_eq!(d.services.len(), 2);
        assert!(d.values_for("kms").unwrap().contains_key("tls"));
        assert!(d.values_for("storage").is_none());
        assert_eq!(check_document(&d.canonical).unwrap(), d);
        // an empty services list is a document too
        assert!(
            check_document(br#"{"services":[]}"#)
                .unwrap()
                .services
                .is_empty()
        );
    }

    /// DENY: every refusal names its fixed path, never a value.
    #[test]
    fn every_bad_document_is_refused_with_its_path() {
        use DocumentError::{Field, Planned, Secret};
        let svc = |v: &str| format!(r#"{{"services":[{{"service":"kms","values":{v}}}]}}"#);
        for (body, want) in [
            ("[]".to_owned(), Field(FIELD_DOCUMENT)),
            ("not json".to_owned(), Field(FIELD_DOCUMENT)),
            (r#"{"network":{}}"#.to_owned(), Planned("network")),
            (
                r#"{"services":[],"upgrade_policy":{}}"#.to_owned(),
                Planned("upgrade_policy"),
            ),
            (r#"{"services":[],"x":1}"#.to_owned(), Field(FIELD_DOCUMENT)),
            (
                r#"{"generation":"1","services":[]}"#.to_owned(),
                Field(FIELD_DOCUMENT),
            ),
            ("{}".to_owned(), Field(FIELD_SERVICES)),
            (r#"{"services":{}}"#.to_owned(), Field(FIELD_SERVICES)),
            (r#"{"services":[1]}"#.to_owned(), Field(FIELD_SERVICES)),
            (
                r#"{"services":[{"service":"kms"}]}"#.to_owned(),
                Field(FIELD_SERVICES),
            ),
            (
                r#"{"services":[{"service":"kms","values":{},"x":1}]}"#.to_owned(),
                Field(FIELD_SERVICES),
            ),
            (
                r#"{"services":[{"service":"agent","values":{}}]}"#.to_owned(),
                Field(FIELD_SERVICE),
            ),
            (
                r#"{"services":[{"service":"kms","values":{}},{"service":"kms","values":{}}]}"#
                    .to_owned(),
                Field(FIELD_SERVICE),
            ),
            (
                r#"{"services":[{"service":"kms","values":[]}]}"#.to_owned(),
                Field(FIELD_VALUES),
            ),
            (svc(r#"{"limit":1.5}"#), Field(FIELD_VALUES)),
            (svc(r#"{"a":{"b":[1,2.0]}}"#), Field(FIELD_VALUES)),
            (svc("{\"name\":\"caf\u{e9}\"}"), Field(FIELD_VALUES)),
            (svc(r#"{"mode":"x"}"#), Field(FIELD_VALUES)),
            (svc(r#"{"development":{"epoch":2}}"#), Field(FIELD_VALUES)),
            (svc(r#"{"allow_unsigned":true}"#), Field(FIELD_VALUES)),
            (svc(r#"{"x":{"debug_port":1}}"#), Field(FIELD_VALUES)),
            (svc(r#"{"Upper":1}"#), Field(FIELD_VALUES)),
            (svc(r#"{"admin_password":"x"}"#), Secret(FIELD_VALUES)),
            (svc(r#"{"tls":{"private_key":"/k"}}"#), Secret(FIELD_VALUES)),
            (svc(r#"{"unseal_share":"x"}"#), Secret(FIELD_VALUES)),
            (svc(r#"{"api_token":"x"}"#), Secret(FIELD_VALUES)),
            (
                svc(r#"{"cert":"-----BEGIN CERTIFICATE-----"}"#),
                Secret(FIELD_VALUES),
            ),
            (svc(r#"{"a":1,"a":2}"#), Field(FIELD_DOCUMENT)),
        ] {
            assert_eq!(check_document(body.as_bytes()).unwrap_err(), want, "{body}");
        }
        let big = svc(&format!(r#"{{"pad":"{}"}}"#, "x".repeat(MAX_DOCUMENT)));
        assert_eq!(
            check_document(big.as_bytes()).unwrap_err(),
            DocumentError::TooLarge
        );
        assert_eq!(DocumentError::TooLarge.path(), FIELD_DOCUMENT);
    }
}
