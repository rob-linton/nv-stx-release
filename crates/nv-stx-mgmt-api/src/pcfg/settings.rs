//! A scope's settings values against its linted schema (SEAM-17 §3.16.6 steps 3, 5 and 7): the partial-change merge
//! and the complete-candidate validation the PCFG pipeline runs before it persists a binding's or an installation's
//! settings, and that `nv-stx-plugin dev --config` runs on an author's file.
//!
//! - [`LintedDescriptor::apply_changes`] (steps 3 and 5): a `changes` list of `set`/`unset` operations by RFC 6901
//!   JSON Pointer, merged into the current values. A pointer names an object property of the scope's schema, one
//!   segment per level; the root, an array element, a name the schema does not declare, a duplicate path and two
//!   overlapping paths (one a prefix of the other) are refused as a whole, before any value is looked at
//!   (`MGT_PATCH_PATH_INVALID`). Omitted fields keep their values; `unset` of an absent field changes nothing.
//! - [`LintedDescriptor::validate_settings`] (step 7): the complete candidate against the scope's schema, in the
//!   subset the lint admits. Objects take only declared properties and every `required` one; strings their
//!   `maxLength`/`minLength` (Unicode scalar values) and `enum`; booleans; arrays their `maxItems`/`minItems` and
//!   `items`; integers and exact-number strings go through the exact engine ([`super::exact::NumericConstraint`]:
//!   bounds and `x-nv-stx-step`) and their `enum`. `null` is never a value (no type admits it).
//!
//! Every refusal is a [`FieldError`]: the field's pointer and a stable [`Reason`], never the submitted value, so a
//! problem document can name it without echoing tenant data (SEAM-17 §3.8). [`Reason::code`] is the SEAM-17 code it
//! renders as. Validation reports at most [`MAX_FIELD_ERRORS`] errors, in schema order.
//!
//! Defaults, parent ceilings, field rights and secret references (steps 4 and 6) are not in the subset the lint
//! admits yet; nothing here invents them.

use serde_json::{Map, Value};

use super::exact::NumError;
use super::{LintedDescriptor, numeric};

/// The most operations one `changes` list may carry.
pub const MAX_CHANGES: usize = 256;
/// The most field errors one validation reports.
pub const MAX_FIELD_ERRORS: usize = 64;

/// One partial-change operation (SEAM-17 §3.16.6).
#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    /// Set the field at `path` to `value`.
    Set {
        /// The field's RFC 6901 pointer.
        path: String,
        /// The new value.
        value: Value,
    },
    /// Remove the field at `path`.
    Unset {
        /// The field's RFC 6901 pointer.
        path: String,
    },
}

impl Change {
    fn path(&self) -> &str {
        match self {
            Self::Set { path, .. } | Self::Unset { path } => path,
        }
    }
}

/// Why a field or a change was refused. [`Reason::as_str`] is its stable text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A pointer that names no declared object property (the root, an array element, an unknown name, bad syntax).
    PathInvalid,
    /// The same pointer twice in one list.
    PathDuplicate,
    /// One pointer a prefix of another in one list.
    PathOverlap,
    /// More than [`MAX_CHANGES`] operations.
    TooManyChanges,
    /// A property the schema does not declare.
    UnknownField,
    /// A `required` property is absent.
    Required,
    /// Not of the field's type (`object`, `string`, `boolean`, `array`).
    WrongType,
    /// An `integer` field's value is not an integer (a fraction, an exponent or another type).
    NotAnInteger,
    /// Longer than `maxLength`.
    MaxLength,
    /// Shorter than `minLength`.
    MinLength,
    /// Not one of the field's `enum` values.
    NotInEnum,
    /// More items than `maxItems`.
    MaxItems,
    /// Fewer items than `minItems`.
    MinItems,
    /// The exact engine's refusal (bounds, step, syntax).
    Number(NumError),
    /// The schema node is outside the subset this engine checks: the descriptor did not pass the lint as expected.
    /// Fails closed.
    SchemaUnsupported,
}

impl Reason {
    /// The stable reason text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathInvalid => "path_invalid",
            Self::PathDuplicate => "path_duplicate",
            Self::PathOverlap => "path_overlap",
            Self::TooManyChanges => "too_many_changes",
            Self::UnknownField => "unknown_field",
            Self::Required => "required",
            Self::WrongType => "wrong_type",
            Self::NotAnInteger => "not_an_integer",
            Self::MaxLength => "max_length",
            Self::MinLength => "min_length",
            Self::NotInEnum => "not_in_enum",
            Self::MaxItems => "max_items",
            Self::MinItems => "min_items",
            Self::Number(e) => e.reason(),
            Self::SchemaUnsupported => "schema_unsupported",
        }
    }

    /// The SEAM-17 code a refusal for this reason renders as (`schemas/errors/mgt.v1.toml`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::PathInvalid | Self::PathDuplicate | Self::PathOverlap | Self::TooManyChanges => {
                "MGT_PATCH_PATH_INVALID"
            }
            Self::NotAnInteger | Self::Number(NumError::Type) => "MGT_FIELD_NOT_INTEGER",
            _ => "MGT_FIELD_INVALID",
        }
    }
}

/// One refused field: its pointer and why. Never carries the submitted value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldError {
    /// The field's RFC 6901 pointer (`""` is the settings object itself).
    pub pointer: String,
    /// Why.
    pub reason: Reason,
}

fn field_error(pointer: &str, reason: Reason) -> FieldError {
    FieldError {
        pointer: pointer.to_owned(),
        reason,
    }
}

impl LintedDescriptor<'_> {
    /// The schema of `scope`, when the descriptor declares that scope.
    #[must_use]
    pub fn scope_schema(&self, scope: &str) -> Option<&Value> {
        self.descriptor
            .get("scopes")
            .and_then(Value::as_array)
            .and_then(|s| {
                s.iter()
                    .find(|s| s.get("scope").and_then(Value::as_str) == Some(scope))
            })
            .and_then(|s| s.get("schema"))
    }

    /// Merges `changes` into `current` (an object, the scope's stored values) under `scope`'s schema (module doc,
    /// steps 3 and 5). The result still needs [`LintedDescriptor::validate_settings`].
    ///
    /// # Errors
    /// Every refused change (the pointer and why), or one [`Reason::PathInvalid`] at `""` when the scope is not
    /// declared or `current` is not an object.
    pub fn apply_changes(
        &self,
        scope: &str,
        current: &Value,
        changes: &[Change],
    ) -> Result<Value, Vec<FieldError>> {
        let (Some(schema), Some(current)) = (self.scope_schema(scope), current.as_object()) else {
            return Err(vec![field_error("", Reason::PathInvalid)]);
        };
        if changes.len() > MAX_CHANGES {
            return Err(vec![field_error("", Reason::TooManyChanges)]);
        }
        // step 3: every pointer is checked, and the list refused as a whole, before any value is merged
        let mut errors = Vec::new();
        let mut paths: Vec<Vec<&str>> = Vec::with_capacity(changes.len());
        for c in changes {
            let Some(segs) = segments(schema, c.path()) else {
                errors.push(field_error(c.path(), Reason::PathInvalid));
                continue;
            };
            // overlap: one path is a prefix of the other (zip stops at the shorter)
            if let Some(other) = paths
                .iter()
                .find(|p| p.iter().zip(&segs).all(|(a, b)| a == b))
            {
                let reason = if *other == segs {
                    Reason::PathDuplicate
                } else {
                    Reason::PathOverlap
                };
                errors.push(field_error(c.path(), reason));
                continue;
            }
            paths.push(segs);
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        // step 5: the merge into the complete server-held state; omitted fields are unchanged
        let mut out = current.clone();
        for (c, segs) in changes.iter().zip(&paths) {
            if !merge(&mut out, segs, c) {
                // beneath a stored value that is not an object: that value is out of schema
                errors.push(field_error(c.path(), Reason::WrongType));
            }
        }
        if errors.is_empty() {
            Ok(Value::Object(out))
        } else {
            Err(errors)
        }
    }

    /// Validates the complete `candidate` against `scope`'s schema (module doc, step 7).
    ///
    /// # Errors
    /// Up to [`MAX_FIELD_ERRORS`] refused fields, or one [`Reason::SchemaUnsupported`] at `""` when the scope is not
    /// declared.
    pub fn validate_settings(&self, scope: &str, candidate: &Value) -> Result<(), Vec<FieldError>> {
        let Some(schema) = self.scope_schema(scope) else {
            return Err(vec![field_error("", Reason::SchemaUnsupported)]);
        };
        let mut errors = Vec::new();
        check(schema, candidate, "", &mut errors);
        errors.truncate(MAX_FIELD_ERRORS);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

/// The property names `pointer` walks through `schema`'s object nodes, or `None` when it names no declared property.
/// Property names are `[a-z][a-z0-9_]{0,63}` (the lint), so a segment with `~` or an escape names nothing.
fn segments<'p>(schema: &Value, pointer: &'p str) -> Option<Vec<&'p str>> {
    let rest = pointer.strip_prefix('/')?;
    let mut node = schema;
    let mut out = Vec::new();
    for seg in rest.split('/') {
        if node.get("type").and_then(Value::as_str) != Some("object") {
            return None;
        }
        node = node.get("properties").and_then(|p| p.get(seg))?;
        out.push(seg);
    }
    Some(out)
}

/// Applies `c` at the property path `segs` beneath `obj`: a `set` creates the missing parent objects, an `unset` of a
/// field whose parent is absent changes nothing. `false` when a parent on the path is stored as a non-object.
fn merge(obj: &mut Map<String, Value>, segs: &[&str], c: &Change) -> bool {
    match (segs, c) {
        ([last], Change::Set { value, .. }) => {
            obj.insert((*last).to_owned(), value.clone());
            true
        }
        ([last], Change::Unset { .. }) => {
            obj.remove(*last);
            true
        }
        ([first, rest @ ..], Change::Set { .. }) => {
            match obj
                .entry((*first).to_owned())
                .or_insert_with(|| Value::Object(Map::new()))
            {
                Value::Object(m) => merge(m, rest, c),
                _ => false,
            }
        }
        ([first, rest @ ..], Change::Unset { .. }) => match obj.get_mut(*first) {
            None => true,
            Some(Value::Object(m)) => merge(m, rest, c),
            Some(_) => false,
        },
        ([], _) => false,
    }
}

fn push(errors: &mut Vec<FieldError>, at: &str, reason: Reason) {
    if errors.len() < MAX_FIELD_ERRORS {
        errors.push(field_error(at, reason));
    }
}

/// `value` against the schema node `node`, at pointer `at`.
fn check(node: &Value, value: &Value, at: &str, errors: &mut Vec<FieldError>) {
    let Some(n) = node.as_object() else {
        return push(errors, at, Reason::SchemaUnsupported);
    };
    match n.get("type").and_then(Value::as_str) {
        Some("object") => {
            let Some(v) = value.as_object() else {
                return push(errors, at, Reason::WrongType);
            };
            let props = n.get("properties").and_then(Value::as_object);
            for (k, item) in v {
                let child = format!("{at}/{k}");
                match props.and_then(|p| p.get(k)) {
                    Some(s) => check(s, item, &child, errors),
                    None => push(errors, &child, Reason::UnknownField),
                }
            }
            for r in n
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !v.contains_key(r) {
                    push(errors, &format!("{at}/{r}"), Reason::Required);
                }
            }
        }
        Some("string") => {
            let Some(s) = value.as_str() else {
                return push(errors, at, Reason::WrongType);
            };
            let len = u64::try_from(s.chars().count()).unwrap_or(u64::MAX);
            let limit = |k: &str| n.get(k).and_then(Value::as_u64);
            if limit("maxLength").is_some_and(|m| len > m) {
                return push(errors, at, Reason::MaxLength);
            }
            if limit("minLength").is_some_and(|m| len < m) {
                return push(errors, at, Reason::MinLength);
            }
            if let Some(e) = n.get("enum").and_then(Value::as_array)
                && !e.iter().any(|x| x.as_str() == Some(s))
            {
                return push(errors, at, Reason::NotInEnum);
            }
            // an x-nv-stx-exact-number string: its contents are the token
            numeric_check(node, s, at, errors);
        }
        Some("integer") => {
            let Some(num) = value.as_number().filter(|x| x.is_i64() || x.is_u64()) else {
                return push(errors, at, Reason::NotAnInteger);
            };
            // an integer's token text is its decimal digits, which is what the exact engine reads
            if !numeric_check(node, &num.to_string(), at, errors) {
                return;
            }
            if let Some(e) = n.get("enum").and_then(Value::as_array)
                && !e.iter().any(|x| x.as_number() == Some(num))
            {
                push(errors, at, Reason::NotInEnum);
            }
        }
        Some("boolean") => {
            if !value.is_boolean() {
                push(errors, at, Reason::WrongType);
            }
        }
        Some("array") => {
            let Some(items) = value.as_array() else {
                return push(errors, at, Reason::WrongType);
            };
            let count = u64::try_from(items.len()).unwrap_or(u64::MAX);
            if n.get("maxItems")
                .and_then(Value::as_u64)
                .is_some_and(|m| count > m)
            {
                return push(errors, at, Reason::MaxItems);
            }
            if n.get("minItems")
                .and_then(Value::as_u64)
                .is_some_and(|m| count < m)
            {
                return push(errors, at, Reason::MinItems);
            }
            let Some(item) = n.get("items") else {
                return push(errors, at, Reason::SchemaUnsupported);
            };
            for (i, v) in items.iter().enumerate() {
                check(item, v, &format!("{at}/{i}"), errors);
            }
        }
        _ => push(errors, at, Reason::SchemaUnsupported),
    }
}

/// The exact engine's check of `token` against `node`'s numeric controls, if it has any; `false` when it refused.
fn numeric_check(node: &Value, token: &str, at: &str, errors: &mut Vec<FieldError>) -> bool {
    match numeric(node, at) {
        Ok(None) => true,
        Ok(Some(c)) => match c.validate(token) {
            Ok(_) => true,
            Err(NumError::Type) => {
                push(errors, at, Reason::NotAnInteger);
                false
            }
            Err(e) => {
                push(errors, at, Reason::Number(e));
                false
            }
        },
        // the lint admitted these controls, so a refusal here is a descriptor that bypassed it: fail closed
        Err(_) => {
            push(errors, at, Reason::SchemaUnsupported);
            false
        }
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
