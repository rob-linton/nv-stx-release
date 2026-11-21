//! The descriptor admission lint SEAM-16 runs as V9 inside SEAM-19 verification step 8 (SEAM-16 §3.6 V9, §3.22.6):
//! a bounded, fail-closed **subset** of the SEAM-17 §3.16.2-§3.16.8 profile, applied to the packed `ReleaseDescriptor`
//! of a `plugin` or `provider` artifact (`config.descriptor_path`). Pure: no I/O, no clock, no crypto; the caller
//! parses the bytes strictly (I-JSON, duplicate keys refused) and supplies the digest of the canonical scopes.
//!
//! Ruling of the SEAM-17 owner (nv-stx3, 7 November 2026): until the full PCFG engine exists, admission accepts only
//! what this module understands, and refuses everything else. Nothing is ignored, stripped or defaulted (SEAM-16
//! INV-EXT-05, INV-EXT-08). Two refusals, both SEAM-16 §3.6 V9 subcodes of `EXT_PACKAGE_REJECTED`:
//!
//! - [`Refusal::DescriptorInvalid`] (`descriptor_invalid`): the descriptor or one of its scope schemas is outside the
//!   subset below.
//! - [`Refusal::SchemaDigestMismatch`] (`schema_digest_mismatch`): the descriptor's `schema_digest` is not the
//!   manifest's `config.schema_sha256` (SEAM-19 §3.14 `config`: the packed descriptor's `schema_digest` as bare
//!   lowercase hex), or not the SHA-256 of the JCS bytes of its `scopes` (SEAM-17 §3.16.2 `schema_digest`, D1).
//!
//! The lint runs first, completely; the digest check runs only on a descriptor the lint accepted.
//!
//! # The accepted subset
//!
//! **Descriptor** (the SEAM-17 §3.16.2 packed form): at most [`MAX_DESCRIPTOR_BYTES`] bytes; an object with exactly
//! the keys `descriptor_version` (`"1"`), `schema_version` (1-64 printable ASCII bytes), `schema_digest`
//! (`"sha256:"` + 64 lowercase hex), `required_features` (`[]`: no descriptor feature is supported), `scopes`,
//! `fields` (`[]`), `callbacks` (declared `validate` and `options` callbacks, [`MAX_CALLBACKS`] at most; see
//! `lint_callbacks`) and
//! `configless` (a boolean), plus an optional `package_id` that must equal the artifact manifest's `name`. `release_id`
//! and `artifact_digest` are refused (packed form). Any other key is refused.
//!
//! **Scopes**: 1-4 objects of exactly `{scope, schema}`; `scope` is one of `system`, `tenant_installation`,
//! `namespace_provider`, `bucket_binding` (snake_case `ConfigScope`), listed in that order with no duplicate. With
//! `configless: true` every schema is exactly `{"additionalProperties":false,"type":"object"}`.
//!
//! **Schema nodes** (JSON Schema 2020-12 keywords; at most [`MAX_SCHEMA_DEPTH`] levels and [`MAX_SCHEMA_NODES`]
//! nodes per descriptor). Every node is an object with a `type`, one of `object`, `string`, `integer`, `boolean`,
//! `array` (no `number`, no `null`, no type list). Allowed keywords, by type:
//!
//! | Type | Keywords besides `type`, `title`, `description` |
//! |---|---|
//! | `object` | `properties` (names `[a-z][a-z0-9_]{0,63}`), `required` (unique names of `properties`), `additionalProperties` (required, and only `false`) |
//! | `string` | `maxLength` (required, ≤ 65 536), `minLength` (≤ `maxLength`), `enum` (1-64 unique strings) |
//! | `string` with `x-nv-stx-exact-number` | `maxLength` (required, 1-64: the field's token limit), `x-nv-stx-exact-number` |
//! | `integer` | `minimum`, `maximum` (`minimum` ≤ `maximum`), `enum` (1-64 unique integers), `x-nv-stx-step` |
//! | `boolean` | none |
//! | `array` | `items` (required, one schema node), `maxItems` (required, ≤ 4 096), `minItems` (≤ `maxItems`) |
//!
//! `$schema` is allowed on a scope's root node only, and only as `https://json-schema.org/draft/2020-12/schema`.
//! `title` and `description` are plain text of at most [`MAX_TEXT_BYTES`] bytes with no control character and none of
//! the invisible format characters listed in [`invisible`]. Integers are the I-JSON integers the strict parser admits.
//!
//! **Exact numbers** (SEAM-17 §3.16.4, the [`exact`] engine; the R5 refusal of `x-nv-stx-*` lifted for these two):
//!
//! - `x-nv-stx-exact-number` is an object of `kind` (required, `"integer"` or `"decimal"`) and the optional members
//!   `minimum` and `maximum` (inclusive canonical-string bounds, the names SEAM-02 §3.8 uses), `step` and `step_base`
//!   (canonical strings, both or neither). Bounds of kind `integer` are whole numbers. No other member is accepted:
//!   inclusivity has no member name in the seam text yet, so an exclusive bound is not expressible.
//! - `x-nv-stx-step` on an `integer` field is exactly `{size, base}`, canonical strings.
//! - Every numeric field's controls must pass [`exact::NumericSpec::admit`]: an empty range, a step size ≤ 0, a
//!   fractional step of an integer field or a non-canonical string is `descriptor_invalid`, naming the member. The
//!   admitted constraint is [`LintedDescriptor::numeric_constraint`]; [`exact::NumericConstraint::validate`] checks a
//!   submitted value's original token text.
//!
//! Refused, among everything else not listed: `$ref`, `$defs`, `$id`, `$comment`, `pattern`, `patternProperties`,
//! `format`, `oneOf`, `anyOf`, `allOf`, `not`, `if`/`then`/`else`, `dependentRequired`, `prefixItems`,
//! `uniqueItems`, `const`, `default`, `examples`, `readOnly`, `writeOnly`, `deprecated`, `multipleOf`,
//! `exclusiveMinimum`, `exclusiveMaximum`, every other `x-nv-stx-*` extension and every unknown keyword. Each is a
//! later widening of this subset towards SEAM-17 §3.16.3, never a silent acceptance. The type `number` stays refused:
//! its bounds are JSON numbers (the profile types `minimum`/`maximum` so), the descriptor reaches the lint as a
//! `serde_json::Value`, which keeps no token text for a fraction, and V9's strict parser admits integers only, so a
//! `number` field could be admitted only through a binary-float path. `multipleOf` and the exclusive bounds are not
//! part of this widening.

pub mod exact;
pub mod settings;

use exact::{
    Bound, ExactDecimal, MAX_NUMERIC_TOKEN_CHARS, NumberKind, NumericConstraint, NumericSpec, Step,
    Wire,
};
use serde_json::{Map, Value};

/// The exact-number keyword (SEAM-17 §3.16.4).
const EXACT_NUMBER: &str = "x-nv-stx-exact-number";
/// The offset-step keyword (SEAM-17 §3.16.4).
const STEP: &str = "x-nv-stx-step";

/// The largest packed descriptor (SEAM-17 §3.16.8 "Descriptor (all scopes) size").
pub const MAX_DESCRIPTOR_BYTES: usize = 256 * 1024;
/// The deepest schema nesting (SEAM-17 §3.16.8 "Schema nesting depth"); a scope's root node is level 1.
pub const MAX_SCHEMA_DEPTH: usize = 16;
/// The most schema nodes in one descriptor (bounded by SEAM-17 §3.16.8 "Fields per descriptor").
pub const MAX_SCHEMA_NODES: usize = 512;
/// The largest string `maxLength` (SEAM-17 §3.16.8 "String field `maxLength` ceiling").
pub const MAX_STRING_LENGTH: u64 = 65_536;
/// The largest array `maxItems` (SEAM-17 §3.16.8 "Array `maxItems` ceiling").
pub const MAX_ARRAY_ITEMS: u64 = 4_096;
/// The most `enum` values this subset accepts.
pub const MAX_ENUM_VALUES: usize = 64;
/// The longest `title` or `description` in bytes.
pub const MAX_TEXT_BYTES: usize = 1_024;
/// The only `$schema` value (SEAM-17 §3.16.3 Core row).
pub const SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
/// The `ConfigScope` wire values in declaration order (SEAM-17 §3.16.2, snake_case, D1).
pub const SCOPES: [&str; 4] = [
    "system",
    "tenant_installation",
    "namespace_provider",
    "bucket_binding",
];

/// Why V9 refused the descriptor; the detail names the member, never a value from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Outside the accepted subset (SEAM-16 §3.6 V9 subcode `descriptor_invalid`).
    DescriptorInvalid(String),
    /// The digests disagree (SEAM-16 §3.6 V9 subcode `schema_digest_mismatch`).
    SchemaDigestMismatch(String),
}

impl Refusal {
    /// The SEAM-16 §3.6 subcode.
    pub fn subcode(&self) -> &'static str {
        match self {
            Refusal::DescriptorInvalid(_) => "descriptor_invalid",
            Refusal::SchemaDigestMismatch(_) => "schema_digest_mismatch",
        }
    }

    /// The detail, without the subcode.
    pub fn detail(&self) -> &str {
        match self {
            Refusal::DescriptorInvalid(d) | Refusal::SchemaDigestMismatch(d) => d,
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.subcode(), self.detail())
    }
}

fn invalid<T>(detail: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::DescriptorInvalid(detail.into()))
}

/// The invisible format characters `title` and `description` may not carry (besides every control character): the
/// zero-width and joiner characters, the bidirectional embeddings, overrides and isolates, the invisible operators and
/// the byte-order mark. An explicit list, so that both verifiers agree without Unicode tables.
pub fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn text_ok(s: &str) -> bool {
    s.len() <= MAX_TEXT_BYTES && !s.chars().any(|c| c.is_control() || invisible(c))
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn name_ok(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && s.len() <= 64
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Only these keys, and every key of `required` present.
fn keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    required: &[&str],
    at: &str,
) -> Result<(), Refusal> {
    if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return invalid(format!(
            "{at}: keyword or member {k:?} is outside the accepted subset"
        ));
    }
    if let Some(k) = required.iter().find(|k| !obj.contains_key(**k)) {
        return invalid(format!("{at}: {k} is required"));
    }
    Ok(())
}

fn uint(v: Option<&Value>, at: &str, what: &str) -> Result<Option<u64>, Refusal> {
    match v {
        None => Ok(None),
        Some(x) => x
            .as_u64()
            .map(Some)
            .ok_or_else(|| Refusal::DescriptorInvalid(format!("{at}.{what}: not an integer"))),
    }
}

/// A canonical exact-number string member (SEAM-17 §3.16.4), if present.
fn canonical(v: Option<&Value>, at: &str, what: &str) -> Result<Option<ExactDecimal>, Refusal> {
    match v {
        None => Ok(None),
        Some(x) => x
            .as_str()
            .and_then(|s| ExactDecimal::parse_canonical(s).ok())
            .map(Some)
            .ok_or_else(|| {
                Refusal::DescriptorInvalid(format!(
                    "{at}.{what}: not a canonical exact-number string"
                ))
            }),
    }
}

/// A canonical exact-number string member that must be present.
fn canonical_required(
    obj: &Map<String, Value>,
    at: &str,
    what: &str,
) -> Result<ExactDecimal, Refusal> {
    canonical(obj.get(what), at, what)?
        .ok_or_else(|| Refusal::DescriptorInvalid(format!("{at}: {what} is required")))
}

/// The engine's admission (SEAM-17 §3.16.4: contradictory or unusable controls are refused at admission).
fn admitted(spec: NumericSpec, at: &str) -> Result<NumericConstraint, Refusal> {
    // SEAM-16 INV-EXT-08: a control the engine cannot check refuses the descriptor; it is never dropped
    spec.admit()
        .map_err(|e| Refusal::DescriptorInvalid(format!("{at}: {e}")))
}

/// An `integer` node's controls: inclusive integer bounds and an optional `x-nv-stx-step {size, base}`.
fn integer_constraint(obj: &Map<String, Value>, at: &str) -> Result<NumericConstraint, Refusal> {
    let bound = |what: &str| -> Result<Option<Bound>, Refusal> {
        Ok(uint(obj.get(what), at, what)?.map(|n| Bound {
            value: ExactDecimal::from(n),
            exclusive: false,
        }))
    };
    let step = match obj.get(STEP) {
        None => None,
        Some(s) => {
            let at = format!("{at}.{STEP}");
            let Some(o) = s.as_object() else {
                return invalid(format!("{at}: not an object"));
            };
            keys(o, &["size", "base"], &["size", "base"], &at)?;
            Some(Step {
                size: canonical_required(o, &at, "size")?,
                base: canonical_required(o, &at, "base")?,
            })
        }
    };
    admitted(
        NumericSpec {
            kind: NumberKind::Integer,
            wire: Wire::Json,
            minimum: bound("minimum")?,
            maximum: bound("maximum")?,
            multiple_of: None,
            step,
            max_token_chars: MAX_NUMERIC_TOKEN_CHARS,
        },
        at,
    )
}

/// A string node's `x-nv-stx-exact-number` (SEAM-17 §3.16.4): the value travels as a canonical exact-number string of
/// at most `maxLength` characters.
fn exact_number_constraint(
    obj: &Map<String, Value>,
    at: &str,
) -> Result<NumericConstraint, Refusal> {
    let max_token_chars = uint(obj.get("maxLength"), at, "maxLength")?
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (1..=MAX_NUMERIC_TOKEN_CHARS).contains(n))
        .ok_or_else(|| {
            Refusal::DescriptorInvalid(format!(
                "{at}.maxLength: an exact-number field takes 1-{MAX_NUMERIC_TOKEN_CHARS}"
            ))
        })?;
    let at = format!("{at}.{EXACT_NUMBER}");
    let Some(k) = obj.get(EXACT_NUMBER).and_then(Value::as_object) else {
        return invalid(format!("{at}: not an object"));
    };
    // SEAM-16 INV-EXT-05: a member the engine does not understand (an inclusivity flag among them) refuses
    keys(
        k,
        &["kind", "minimum", "maximum", "step", "step_base"],
        &["kind"],
        &at,
    )?;
    let kind = match k.get("kind").and_then(Value::as_str) {
        Some("integer") => NumberKind::Integer,
        Some("decimal") => NumberKind::Decimal,
        _ => return invalid(format!("{at}.kind: not integer or decimal")),
    };
    let bound = |what: &str| -> Result<Option<Bound>, Refusal> {
        let b = canonical(k.get(what), &at, what)?;
        if kind == NumberKind::Integer && b.as_ref().is_some_and(|b| !b.is_integer()) {
            return invalid(format!("{at}.{what}: not a whole number, for kind integer"));
        }
        Ok(b.map(|value| Bound {
            value,
            exclusive: false,
        }))
    };
    let step = match (k.contains_key("step"), k.contains_key("step_base")) {
        (false, false) => None,
        (true, true) => Some(Step {
            size: canonical_required(k, &at, "step")?,
            base: canonical_required(k, &at, "step_base")?,
        }),
        _ => return invalid(format!("{at}: step and step_base go together")),
    };
    admitted(
        NumericSpec {
            kind,
            wire: Wire::ExactString,
            minimum: bound("minimum")?,
            maximum: bound("maximum")?,
            multiple_of: None,
            step,
            max_token_chars,
        },
        &at,
    )
}

/// The numeric constraint of a schema node the lint accepted: `integer` and exact-number string nodes only.
fn numeric(v: &Value, at: &str) -> Result<Option<NumericConstraint>, Refusal> {
    let Some(obj) = v.as_object() else {
        return Ok(None);
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("integer") => integer_constraint(obj, at).map(Some),
        Some("string") if obj.contains_key(EXACT_NUMBER) => {
            exact_number_constraint(obj, at).map(Some)
        }
        _ => Ok(None),
    }
}

struct Walk {
    nodes: usize,
}

impl Walk {
    fn node(&mut self, v: &Value, at: &str, depth: usize, root: bool) -> Result<(), Refusal> {
        if depth > MAX_SCHEMA_DEPTH {
            return invalid(format!("{at}: deeper than {MAX_SCHEMA_DEPTH} levels"));
        }
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_SCHEMA_NODES {
            return invalid(format!("more than {MAX_SCHEMA_NODES} schema nodes"));
        }
        let Some(obj) = v.as_object() else {
            return invalid(format!("{at}: a schema node must be an object"));
        };
        if let Some(d) = obj.get("$schema")
            && (!root || d.as_str() != Some(SCHEMA_DIALECT))
        {
            return invalid(format!(
                "{at}.$schema: only the 2020-12 dialect, on a scope's root"
            ));
        }
        for t in ["title", "description"] {
            if let Some(x) = obj.get(t)
                && !x.as_str().is_some_and(text_ok)
            {
                return invalid(format!(
                    "{at}.{t}: not plain text of at most {MAX_TEXT_BYTES} bytes"
                ));
            }
        }
        let common = ["type", "title", "description", "$schema"];
        let ty = obj.get("type").and_then(Value::as_str);
        let with = |extra: &[&'static str]| -> Vec<&'static str> {
            common.iter().chain(extra.iter()).copied().collect()
        };
        match ty {
            Some("object") => {
                keys(
                    obj,
                    &with(&["properties", "required", "additionalProperties"]),
                    &["additionalProperties"],
                    at,
                )?;
                if obj.get("additionalProperties") != Some(&Value::Bool(false)) {
                    return invalid(format!("{at}.additionalProperties: only false is accepted"));
                }
                let empty = Map::new();
                let props = match obj.get("properties") {
                    None => &empty,
                    Some(p) => p.as_object().ok_or_else(|| {
                        Refusal::DescriptorInvalid(format!("{at}.properties: not an object"))
                    })?,
                };
                for (name, child) in props {
                    if !name_ok(name) {
                        return invalid(format!(
                            "{at}.properties: a property name outside [a-z][a-z0-9_]{{0,63}}"
                        ));
                    }
                    self.node(
                        child,
                        &format!("{at}.properties.{name}"),
                        depth.saturating_add(1),
                        false,
                    )?;
                }
                if let Some(r) = obj.get("required") {
                    let list = r.as_array().ok_or_else(|| {
                        Refusal::DescriptorInvalid(format!("{at}.required: not an array"))
                    })?;
                    let mut seen = std::collections::BTreeSet::new();
                    for n in list {
                        let Some(s) = n.as_str().filter(|s| props.contains_key(*s)) else {
                            return invalid(format!(
                                "{at}.required: an entry that names no property"
                            ));
                        };
                        if !seen.insert(s) {
                            return invalid(format!("{at}.required: a duplicate entry"));
                        }
                    }
                }
            }
            Some("string") if obj.contains_key(EXACT_NUMBER) => {
                keys(obj, &with(&["maxLength", EXACT_NUMBER]), &["maxLength"], at)?;
                exact_number_constraint(obj, at)?;
            }
            Some("string") => {
                keys(
                    obj,
                    &with(&["maxLength", "minLength", "enum"]),
                    &["maxLength"],
                    at,
                )?;
                let max = uint(obj.get("maxLength"), at, "maxLength")?.unwrap_or(0);
                if max > MAX_STRING_LENGTH {
                    return invalid(format!("{at}.maxLength: above {MAX_STRING_LENGTH}"));
                }
                if uint(obj.get("minLength"), at, "minLength")?.is_some_and(|m| m > max) {
                    return invalid(format!("{at}.minLength: above maxLength"));
                }
                enum_values(obj, at, |x| x.is_string())?;
            }
            Some("integer") => {
                keys(obj, &with(&["minimum", "maximum", "enum", STEP]), &[], at)?;
                let lo = uint(obj.get("minimum"), at, "minimum")?;
                let hi = uint(obj.get("maximum"), at, "maximum")?;
                if let (Some(lo), Some(hi)) = (lo, hi)
                    && lo > hi
                {
                    return invalid(format!("{at}: minimum above maximum"));
                }
                enum_values(obj, at, |x| x.is_u64())?;
                integer_constraint(obj, at)?;
            }
            Some("boolean") => keys(obj, &common, &[], at)?,
            Some("array") => {
                keys(
                    obj,
                    &with(&["items", "maxItems", "minItems"]),
                    &["items", "maxItems"],
                    at,
                )?;
                let max = uint(obj.get("maxItems"), at, "maxItems")?.unwrap_or(0);
                if max > MAX_ARRAY_ITEMS {
                    return invalid(format!("{at}.maxItems: above {MAX_ARRAY_ITEMS}"));
                }
                if uint(obj.get("minItems"), at, "minItems")?.is_some_and(|m| m > max) {
                    return invalid(format!("{at}.minItems: above maxItems"));
                }
                if let Some(items) = obj.get("items") {
                    self.node(
                        items,
                        &format!("{at}.items"),
                        depth.saturating_add(1),
                        false,
                    )?;
                }
            }
            _ => {
                return invalid(format!(
                    "{at}.type: missing, or not one of object, string, integer, boolean, array"
                ));
            }
        }
        Ok(())
    }
}

fn enum_values(
    obj: &Map<String, Value>,
    at: &str,
    ok: impl Fn(&Value) -> bool,
) -> Result<(), Refusal> {
    let Some(e) = obj.get("enum") else {
        return Ok(());
    };
    let list = e
        .as_array()
        .filter(|l| !l.is_empty() && l.len() <= MAX_ENUM_VALUES)
        .ok_or_else(|| {
            Refusal::DescriptorInvalid(format!(
                "{at}.enum: not an array of 1-{MAX_ENUM_VALUES} values"
            ))
        })?;
    for (i, x) in list.iter().enumerate() {
        if !ok(x) || list.iter().take(i).any(|y| y == x) {
            return invalid(format!(
                "{at}.enum: a value of another type, or a duplicate"
            ));
        }
    }
    Ok(())
}

/// The empty object schema of a configless scope (SEAM-17 §3.16.2 `configless`; SEAM-16 INV-EXT-45).
fn configless_schema(v: &Value) -> bool {
    v.as_object().is_some_and(|o| {
        o.len() == 2
            && o.get("type").and_then(Value::as_str) == Some("object")
            && o.get("additionalProperties") == Some(&Value::Bool(false))
    })
}

/// A packed descriptor [`linted_descriptor`] accepted: the only source of its fields' numeric constraints.
#[derive(Clone, Copy, Debug)]
pub struct LintedDescriptor<'a> {
    descriptor: &'a Value,
}

impl LintedDescriptor<'_> {
    /// The name of the `validate` callback declared for `scope`, if any. While the broker cannot run callbacks, a
    /// settings write for such a scope is refused with `MGT_VALIDATION_UNAVAILABLE`: values are never accepted
    /// without the callback the release declares (SEAM-17 INV-MGT-39).
    #[must_use]
    pub fn validate_callback(&self, scope: &str) -> Option<&str> {
        self.descriptor
            .get("callbacks")
            .and_then(Value::as_array)?
            .iter()
            .find(|c| {
                c.get("kind").and_then(Value::as_str) == Some("validate")
                    && c.get("scope").and_then(Value::as_str) == Some(scope)
            })
            .and_then(|c| c.get("name").and_then(Value::as_str))
    }

    /// (S2.9 G3) The name of the `options` callback that resolves dynamic choices for `field_id` in `scope`, if any:
    /// the scope declares an `options` callback and `field_id` names a top-level property of the scope's schema. Until
    /// `fields` exist (`FieldDescriptor.options_resolver`), a field ID is a top-level property name, as the validate
    /// query names a candidate's fields; a field the scope does not declare has no choices.
    #[must_use]
    pub fn options_callback(&self, scope: &str, field_id: &str) -> Option<&str> {
        self.scope_schema(scope)?
            .get("properties")
            .and_then(|p| p.get(field_id))?;
        self.descriptor
            .get("callbacks")
            .and_then(Value::as_array)?
            .iter()
            .find(|c| {
                c.get("kind").and_then(Value::as_str) == Some("options")
                    && c.get("scope").and_then(Value::as_str) == Some(scope)
            })
            .and_then(|c| c.get("name").and_then(Value::as_str))
    }

    /// The admitted exact-arithmetic constraint of the field at `pointer`, an RFC 6901 JSON Pointer into the `scope`
    /// schema's instance (as `FieldDescriptor.pointer`; an array element is named by its index). `Some` for an
    /// `integer` field and an `x-nv-stx-exact-number` string field; `None` when the scope or pointer names no field,
    /// or a field with no numeric controls. Enforce a submitted value with [`NumericConstraint::validate`] on its
    /// original token text (the JSON number's text, or the exact-number string's contents), never on a re-serialised
    /// number.
    ///
    /// # Errors
    /// None for a descriptor the lint accepted; the lint's own [`Refusal`] otherwise.
    pub fn numeric_constraint(
        &self,
        scope: &str,
        pointer: &str,
    ) -> Result<Option<NumericConstraint>, Refusal> {
        let Some(mut node) = self
            .descriptor
            .get("scopes")
            .and_then(Value::as_array)
            .and_then(|s| {
                s.iter()
                    .find(|s| s.get("scope").and_then(Value::as_str) == Some(scope))
            })
            .and_then(|s| s.get("schema"))
        else {
            return Ok(None);
        };
        if let Some(rest) = pointer.strip_prefix('/') {
            // property names are [a-z][a-z0-9_]* (no `~` or `/`), so an escaped segment names nothing
            for seg in rest.split('/') {
                let index = seg == "0"
                    || (seg.starts_with(|c: char| ('1'..='9').contains(&c))
                        && seg.bytes().all(|b| b.is_ascii_digit()));
                let next = match node.get("type").and_then(Value::as_str) {
                    Some("object") => node.get("properties").and_then(|p| p.get(seg)),
                    Some("array") if index => node.get("items"),
                    _ => None,
                };
                let Some(n) = next else {
                    return Ok(None);
                };
                node = n;
            }
        } else if !pointer.is_empty() {
            return Ok(None);
        }
        numeric(node, &format!("{scope}{pointer}"))
    }
}

/// V9's lint alone: checks a strictly parsed packed descriptor of `byte_len` bytes against the subset (module doc).
/// `package_name` is the artifact manifest's `name`.
pub fn lint_packed_descriptor(
    byte_len: usize,
    descriptor: &Value,
    package_name: &str,
) -> Result<(), Refusal> {
    linted_descriptor(byte_len, descriptor, package_name).map(|_| ())
}

/// [`lint_packed_descriptor`], returning the accepted descriptor's [`LintedDescriptor`] view.
///
/// # Errors
/// The first [`Refusal`] the lint finds.
pub fn linted_descriptor<'a>(
    byte_len: usize,
    descriptor: &'a Value,
    package_name: &str,
) -> Result<LintedDescriptor<'a>, Refusal> {
    // SEAM-16 INV-EXT-08: a bound exceeded or a member not understood refuses; nothing is skipped
    if byte_len > MAX_DESCRIPTOR_BYTES {
        return invalid(format!("larger than {MAX_DESCRIPTOR_BYTES} bytes"));
    }
    let Some(d) = descriptor.as_object() else {
        return invalid("not a JSON object");
    };
    if d.contains_key("release_id") || d.contains_key("artifact_digest") {
        return invalid(
            "release_id and artifact_digest belong to the registered form, never the packed one",
        );
    }
    keys(
        d,
        &[
            "descriptor_version",
            "schema_version",
            "schema_digest",
            "package_id",
            "required_features",
            "scopes",
            "fields",
            "callbacks",
            "configless",
        ],
        &[
            "descriptor_version",
            "schema_version",
            "schema_digest",
            "required_features",
            "scopes",
            "fields",
            "callbacks",
            "configless",
        ],
        "descriptor",
    )?;
    if d.get("descriptor_version").and_then(Value::as_str) != Some("1") {
        return invalid("descriptor_version: only \"1\"");
    }
    let sv_ok = d
        .get("schema_version")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
        });
    if !sv_ok {
        return invalid("schema_version: not 1-64 printable ASCII bytes");
    }
    if !d
        .get("schema_digest")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("sha256:"))
        .is_some_and(hex64)
    {
        return invalid("schema_digest: not sha256: and 64 lowercase hex");
    }
    if let Some(p) = d.get("package_id")
        && p.as_str() != Some(package_name)
    {
        return invalid("package_id: not the artifact manifest's name");
    }
    for k in ["required_features", "fields"] {
        if !d
            .get(k)
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            return invalid(format!(
                "{k}: only [] is accepted by this verifier's subset"
            ));
        }
    }
    let Some(configless) = d.get("configless").and_then(Value::as_bool) else {
        return invalid("configless: not a boolean");
    };
    let Some(scopes) = d
        .get("scopes")
        .and_then(Value::as_array)
        .filter(|s| !s.is_empty() && s.len() <= SCOPES.len())
    else {
        return invalid("scopes: not an array of 1-4 entries");
    };
    let mut last: Option<usize> = None;
    let mut walk = Walk { nodes: 0 };
    for (i, s) in scopes.iter().enumerate() {
        let at = format!("scopes[{i}]");
        let Some(o) = s.as_object() else {
            return invalid(format!("{at}: not an object"));
        };
        keys(o, &["scope", "schema"], &["scope", "schema"], &at)?;
        let Some(pos) = o
            .get("scope")
            .and_then(Value::as_str)
            .and_then(|n| SCOPES.iter().position(|x| *x == n))
        else {
            return invalid(format!("{at}.scope: not a ConfigScope"));
        };
        if last.is_some_and(|l| pos <= l) {
            return invalid(format!(
                "{at}.scope: out of declaration order, or a duplicate"
            ));
        }
        last = Some(pos);
        let schema = o.get("schema").unwrap_or(&Value::Null);
        if configless && !configless_schema(schema) {
            return invalid(format!(
                "{at}.schema: a configless descriptor carries only the empty object schema"
            ));
        }
        walk.node(schema, &format!("{at}.schema"), 1, true)?;
    }
    lint_callbacks(d, scopes, configless)?;
    Ok(LintedDescriptor { descriptor })
}

/// The most callbacks one descriptor declares.
pub const MAX_CALLBACKS: usize = 16;

/// The members of one declared callback, every one required.
const CALLBACK_KEYS: [&str; 6] = [
    "name",
    "kind",
    "scope",
    "input_schema_digest",
    "output_schema_digest",
    "dependencies",
];

/// `callbacks` (SEAM-17 §3.16.2 `CallbackDecl`, packed form; nv-stx3's SEAM-17 ruling of 14 November 2026): at most
/// [`MAX_CALLBACKS`] objects of exactly [`CALLBACK_KEYS`]. `name` is `[a-z][a-z0-9_]{0,63}`, unique; `kind` is
/// `validate` or (S2.9 G3) `options`, the latter resolving the top-level fields of its scope until `fields` bring
/// `FieldDescriptor.options_resolver` ([`LintedDescriptor::options_callback`]); `scope` is a
/// scope the descriptor declares, spelled as `scopes[].scope`; both digests are `sha256:` + 64 lowercase hex;
/// `dependencies` is `[]` (field IDs come with `fields`). A configless descriptor declares none.
fn lint_callbacks(
    d: &Map<String, Value>,
    scopes: &[Value],
    configless: bool,
) -> Result<(), Refusal> {
    let Some(cbs) = d
        .get("callbacks")
        .and_then(Value::as_array)
        .filter(|c| c.len() <= MAX_CALLBACKS)
    else {
        return invalid(format!(
            "callbacks: not an array of at most {MAX_CALLBACKS} entries"
        ));
    };
    if configless && !cbs.is_empty() {
        return invalid("callbacks: a configless descriptor declares none");
    }
    let declared: Vec<&str> = scopes
        .iter()
        .filter_map(|s| s.get("scope").and_then(Value::as_str))
        .collect();
    let mut names: Vec<&str> = Vec::with_capacity(cbs.len());
    for (i, c) in cbs.iter().enumerate() {
        let at = format!("callbacks[{i}]");
        let Some(o) = c.as_object() else {
            return invalid(format!("{at}: not an object"));
        };
        keys(o, &CALLBACK_KEYS, &CALLBACK_KEYS, &at)?;
        let Some(name) = o.get("name").and_then(Value::as_str).filter(|n| name_ok(n)) else {
            return invalid(format!("{at}.name: not [a-z][a-z0-9_]{{0,63}}"));
        };
        if names.contains(&name) {
            return invalid(format!("{at}.name: a duplicate"));
        }
        names.push(name);
        // SEAM-17 INV-MGT-39: the validate and (S2.9 G3) options kinds are admitted; any other value is refused here
        if !matches!(
            o.get("kind").and_then(Value::as_str),
            Some("validate" | "options")
        ) {
            return invalid(format!(
                "{at}.kind: only \"validate\" or \"options\" is accepted"
            ));
        }
        if !o
            .get("scope")
            .and_then(Value::as_str)
            .is_some_and(|s| declared.contains(&s))
        {
            return invalid(format!("{at}.scope: not a scope this descriptor declares"));
        }
        for k in ["input_schema_digest", "output_schema_digest"] {
            if !o
                .get(k)
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("sha256:"))
                .is_some_and(hex64)
            {
                return invalid(format!("{at}.{k}: not sha256: and 64 lowercase hex"));
            }
        }
        if !o
            .get("dependencies")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            return invalid(format!(
                "{at}.dependencies: only [] is accepted by this verifier's subset"
            ));
        }
    }
    Ok(())
}

/// V9 (SEAM-16 §3.6, §3.22.6): [`lint_packed_descriptor`], then the digest check. `config_schema_sha256` is the
/// manifest's `config.schema_sha256`; `scopes_digest` returns the SHA-256 of the JCS bytes of the descriptor's
/// `scopes` (`None` if it cannot be computed, which refuses).
pub fn admit_packed_descriptor(
    byte_len: usize,
    descriptor: &Value,
    package_name: &str,
    config_schema_sha256: &str,
    scopes_digest: impl FnOnce(&Value) -> Option<[u8; 32]>,
) -> Result<(), Refusal> {
    lint_packed_descriptor(byte_len, descriptor, package_name)?;
    let mismatch = |d: &str| Err(Refusal::SchemaDigestMismatch(d.to_owned()));
    let declared = descriptor
        .get("schema_digest")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("sha256:"))
        .unwrap_or_default();
    // SEAM-16 INV-EXT-08: the manifest pins the descriptor's schema digest; any difference refuses
    if declared != config_schema_sha256 {
        return mismatch(
            "the descriptor's schema_digest is not the manifest's config.schema_sha256",
        );
    }
    let computed = descriptor.get("scopes").and_then(scopes_digest).map(|d| {
        d.iter().fold(String::with_capacity(64), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
    });
    if computed.as_deref() != Some(declared) {
        return mismatch("schema_digest is not the SHA-256 of the canonical (JCS) scopes");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)] // test module; SEAM-01 §3.11
    use super::*;
    use serde_json::json;

    fn desc(scopes: Value, configless: bool) -> Value {
        json!({"descriptor_version": "1", "schema_version": "1", "schema_digest": format!("sha256:{}", "ab".repeat(32)),
               "package_id": "dev0-noop", "required_features": [], "scopes": scopes, "fields": [], "callbacks": [],
               "configless": configless})
    }

    fn configless() -> Value {
        desc(
            json!([{"scope": "bucket_binding", "schema": {"additionalProperties": false, "type": "object"}}]),
            true,
        )
    }

    fn lint(d: &Value) -> Result<(), Refusal> {
        lint_packed_descriptor(100, d, "dev0-noop")
    }

    fn refused(d: &Value, what: &str) {
        match lint(d) {
            Err(Refusal::DescriptorInvalid(m)) => assert!(m.contains(what), "{what}: {m}"),
            other => panic!("{what}: {other:?}"),
        }
    }

    #[test]
    fn the_configless_descriptor_passes() {
        lint(&configless()).unwrap();
    }

    #[test]
    fn unknown_keywords_ref_and_pattern_are_refused() {
        let schema = |extra: Value| {
            let mut s = json!({"type": "object", "additionalProperties": false,
                               "properties": {"name": {"type": "string", "maxLength": 8}}});
            for (k, v) in extra.as_object().unwrap() {
                s["properties"]["name"][k] = v.clone();
            }
            desc(json!([{"scope": "bucket_binding", "schema": s}]), false)
        };
        lint(&schema(json!({}))).unwrap(); // paired positive
        for (kw, v) in [
            ("pattern", json!("^a")),
            ("$ref", json!("#/$defs/x")),
            ("format", json!("uuid")),
            ("x-nv-stx-step", json!({"size": "1"})),
            ("frobnicate", json!(1)),
        ] {
            refused(&schema(json!({ kw: v })), kw);
        }
    }

    #[test]
    fn bounds_are_refused() {
        let mut deep = json!({"type": "boolean"});
        for _ in 0..MAX_SCHEMA_DEPTH {
            deep = json!({"type": "array", "maxItems": 1, "items": deep});
        }
        refused(
            &desc(json!([{"scope": "system", "schema": deep}]), false),
            "deeper",
        );
        let wide = json!({"type": "string", "maxLength": 65_537});
        refused(
            &desc(json!([{"scope": "system", "schema": wide}]), false),
            "maxLength",
        );
        assert!(lint_packed_descriptor(262_145, &configless(), "dev0-noop").is_err());
        let mut d = configless();
        d["release_id"] = json!("r");
        refused(&d, "registered form");
        let mut d = configless();
        d["package_id"] = json!("other");
        refused(&d, "package_id");
        let mut d = configless();
        d["fields"] = json!([{"field_id": "a"}]);
        refused(&d, "fields");
        let open = json!({"type": "object", "additionalProperties": true});
        refused(
            &desc(json!([{"scope": "system", "schema": open}]), false),
            "additionalProperties",
        );
        let two = json!([{"scope": "bucket_binding", "schema": {"type": "boolean"}},
                         {"scope": "system", "schema": {"type": "boolean"}}]);
        refused(&desc(two, false), "order");
    }

    #[test]
    fn digest_mismatches_are_refused() {
        let d = configless();
        let hex = "ab".repeat(32);
        let ok = admit_packed_descriptor(10, &d, "dev0-noop", &hex, |_| Some([0xab; 32]));
        assert_eq!(ok, Ok(()));
        let other = "cd".repeat(32);
        let e = admit_packed_descriptor(10, &d, "dev0-noop", &other, |_| Some([0xab; 32]));
        assert_eq!(e.unwrap_err().subcode(), "schema_digest_mismatch");
        let e = admit_packed_descriptor(10, &d, "dev0-noop", &hex, |_| Some([0xcd; 32]));
        assert_eq!(e.unwrap_err().subcode(), "schema_digest_mismatch");
        let e = admit_packed_descriptor(10, &d, "dev0-noop", &hex, |_| None);
        assert_eq!(e.unwrap_err().subcode(), "schema_digest_mismatch");
    }

    /// A settings descriptor declaring `callbacks` (SEAM-17 §3.16.2, nv-stx3's ruling of 14 November 2026).
    fn with_callbacks(callbacks: Value) -> Value {
        let mut d = desc(
            json!([{"scope": "bucket_binding", "schema": {"type": "object", "additionalProperties": false,
                    "properties": {"mode": {"type": "string", "maxLength": 8}}}}]),
            false,
        );
        d["callbacks"] = callbacks;
        d
    }

    fn validate_cb(name: &str) -> Value {
        json!({"name": name, "kind": "validate", "scope": "bucket_binding",
               "input_schema_digest": format!("sha256:{}", "ab".repeat(32)),
               "output_schema_digest": format!("sha256:{}", "cd".repeat(32)), "dependencies": []})
    }

    /// ALLOW: a declared validate callback is admitted and found by its scope; a scope without one finds none.
    #[test]
    fn a_declared_validate_callback_is_admitted_and_found_by_scope() {
        let d = with_callbacks(json!([validate_cb("check_mode")]));
        let l = linted_descriptor(100, &d, "dev0-noop").unwrap();
        assert_eq!(l.validate_callback("bucket_binding"), Some("check_mode"));
        assert_eq!(l.validate_callback("system"), None);
        let none = with_callbacks(json!([]));
        let l = linted_descriptor(100, &none, "dev0-noop").unwrap();
        assert_eq!(l.validate_callback("bucket_binding"), None);
    }

    /// (S2.9 G3) ALLOW: a declared options callback is admitted and resolves the scope's declared top-level fields;
    /// DENY: a field the scope does not declare, another scope, a validate callback and no callback resolve none.
    #[test]
    fn a_declared_options_callback_resolves_the_scopes_fields_only() {
        let mut opts = validate_cb("mode_choices");
        opts["kind"] = json!("options");
        let d = with_callbacks(json!([validate_cb("check_mode"), opts]));
        let l = linted_descriptor(100, &d, "dev0-noop").unwrap();
        assert_eq!(
            l.options_callback("bucket_binding", "mode"),
            Some("mode_choices")
        );
        assert_eq!(l.options_callback("bucket_binding", "level"), None);
        assert_eq!(l.options_callback("bucket_binding", ""), None);
        assert_eq!(l.options_callback("system", "mode"), None);
        assert_eq!(l.validate_callback("bucket_binding"), Some("check_mode"));
        let validate_only = with_callbacks(json!([validate_cb("check_mode")]));
        let l = linted_descriptor(100, &validate_only, "dev0-noop").unwrap();
        assert_eq!(l.options_callback("bucket_binding", "mode"), None);
    }

    /// DENY: every malformed declaration is refused at admission, each by its member.
    #[test]
    fn malformed_callbacks_are_refused() {
        let with = |f: &dyn Fn(&mut Value)| {
            let mut c = validate_cb("check_mode");
            f(&mut c);
            with_callbacks(json!([c]))
        };
        refused(&with(&|c| c["kind"] = json!("mutate")), "kind");
        refused(&with(&|c| c["kind"] = json!("Options")), "kind");
        refused(&with(&|c| c["scope"] = json!("system")), "scope");
        refused(&with(&|c| c["scope"] = json!("BucketBinding")), "scope");
        refused(&with(&|c| c["name"] = json!("Check")), "name");
        refused(
            &with(&|c| c["input_schema_digest"] = json!("sha256:AB")),
            "input_schema_digest",
        );
        refused(
            &with(&|c| c["dependencies"] = json!(["mode"])),
            "dependencies",
        );
        refused(&with(&|c| c["url"] = json!("http://x")), "url");
        refused(
            &with(&|c| {
                c.as_object_mut().unwrap().remove("output_schema_digest");
            }),
            "output_schema_digest",
        );
        refused(
            &with_callbacks(json!([validate_cb("a"), validate_cb("a")])),
            "duplicate",
        );
        let many: Vec<Value> = (0..=MAX_CALLBACKS)
            .map(|i| validate_cb(&format!("c{i}")))
            .collect();
        refused(&with_callbacks(json!(many)), "at most");
        let mut cl = configless();
        cl["callbacks"] = json!([validate_cb("a")]);
        refused(&cl, "configless");
    }
}
