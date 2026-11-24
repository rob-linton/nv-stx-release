//! A system installation's `system`-scope settings (EX-D0-04 "configure", the storage half; SEAM-17 §3.14.3
//! `InstallationCreate.initial_config` and `InstallationPatch.config`, §3.16.6 steps 3, 5, 7 and 8): the request's
//! `ConfigChanges` and the pure check that turns them into the settings an installation stores, against the release
//! descriptor's `system` scope. Owner conditions of 24 November 2026: nv-stx (SEAM-17/19) (1)-(8), nv-stx3 (SEAM-18),
//! nv-stx6 (SEAM-16) (a)-(f). Pure: no I/O; the agent reads the descriptor and journals the result.
//!
//! **Wire.** `ConfigChanges` is `{"changes": [...]}`, each change `{"op":"set","path":<RFC 6901>,"value":<json>}` or
//! `{"op":"unset","path":<RFC 6901>}` and nothing else, the binding PATCH's form (`PluginBindingConfigPatch`). An
//! absent `changes` is the empty list, so `{}` is a change list with no change.
//!
//! **The check** ([`configure_system`]), in order; every refusal is all or nothing and names at most the first field's
//! JSON Pointer, never a value (SEAM-17 §3.8, INV-MGT-13):
//! 1. no change (`{}` or `{"changes":[]}`): [`Configured::NoOp`], before the descriptor is read. The `{}` decision
//!    (XO, 24 November 2026): an empty change list is accepted as a no-op on every installation, configless or not;
//!    nothing is journalled and the revision does not move.
//! 2. the descriptor must pass the lint again (it passed SEAM-16 V9 at staging): otherwise `ERR_INTERNAL`, fail closed;
//!    step 3 is checked first, on the raw descriptor.
//! 3. a descriptor declaring a secret-bearing field (a `fields` entry whose `sensitivity` is anything but `plain`, or in
//!    the `system` scope's schema a `writeOnly`, a `format` of `nv-stx-secret-ref` or an `x-nv-stx-secret*` keyword) is
//!    refused before any value is merged: `ERR_FEATURE_PLANNED` (nv-stx's condition (3), nv-stx6's (c); the binding
//!    PATCH's rule R27 item 5). Secret references are a later slice's, never a plain value.
//! 4. the changes merge into the stored settings (`{}` when none) and the complete candidate is validated against the
//!    `system` scope: `MGT_PATCH_PATH_INVALID` (a path naming no declared property: an undeclared key, and every key
//!    of a configless descriptor or one without a `system` scope), `MGT_FIELD_INVALID` or `MGT_FIELD_NOT_INTEGER` (a
//!    value the schema refuses: a wrong type).
//! 5. a declared `validate` callback for the `system` scope: `MGT_VALIDATION_UNAVAILABLE` (INV-MGT-39): the agent runs
//!    no callback, so values are never accepted without it.
//! 6. the canonical settings text above [`MAX_SETTINGS_BYTES`] (16 KiB): `ERR_LIMIT_EXCEEDED` (nv-stx3's bound).
//! 7. a candidate equal to the stored settings: [`Configured::NoOp`]; otherwise [`Configured::Settings`] with the
//!    descriptor's `schema_digest` and the changed paths (sorted and de-duplicated, at most [`MAX_CHANGED_PATHS`], with
//!    a truncated flag set only past that many) for the `ext.installation.configured` audit record, never the values.
//!    A changed path over [`MAX_CHANGED_PATH_BYTES`] or named paths over [`MAX_CHANGED_PATHS_TEXT`] bytes in all is
//!    `ERR_LIMIT_EXCEEDED` (nv-stx3's SEAM-18 bounds: a path is never cut short).
//!
//! **Release change** ([`revalidate`]; nv-stx's condition (4), nv-stx6's (a)): stored settings re-checked against
//! another release's descriptor; an undeclared key refuses the change, never a silent drop. No route changes an
//! installation's release today (`InstallationPatch.release` stays `unsupported_feature`; a new release is a new
//! installation, created with its own `initial_config`), so its one caller is the refusal site that would take it.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use nv_stx_config::installation_record::{MAX_SETTINGS_BYTES, Settings};
use nv_stx_errors::{ErrorCode, err, mgt};

use crate::pcfg::LintedDescriptor;
use crate::pcfg::settings::{Change, FieldError};

/// The PCFG scope a system installation's settings belong to (SEAM-17 §3.16.2 `ConfigScope::System`).
pub const SYSTEM_SCOPE: &str = "system";

/// The most changed JSON Pointer paths one audit record names (nv-stx3's SEAM-18 condition); more set the truncated
/// flag.
pub const MAX_CHANGED_PATHS: usize = 32;

/// The longest changed path one audit record names, in bytes (nv-stx3's SEAM-18 bound): a longer one refuses the change.
pub const MAX_CHANGED_PATH_BYTES: usize = 256;

/// The most bytes of the named changed paths, each with its separator (the audit record's packed, LF-separated text): 4
/// KiB, inside the SEAM-18 6 KiB `details` bound with the record's fixed fields. 32 paths of 256 bytes would pass the
/// per-path bound and not this one; such a change is refused `ERR_LIMIT_EXCEEDED`, nothing journalled.
pub const MAX_CHANGED_PATHS_TEXT: usize = 4096;

/// The request's change list, SEAM-17 §3.14.3 `ConfigChanges` (module doc, "Wire").
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigChanges {
    /// `set`/`unset` operations by JSON Pointer; absent is none.
    #[serde(default)]
    pub changes: Vec<Map<String, Value>>,
}

impl ConfigChanges {
    /// The changes as the PCFG engine takes them; `None` when one is not exactly `{"op":"set","path","value"}` or
    /// `{"op":"unset","path"}`, or there are more than the engine's [`crate::pcfg::settings::MAX_CHANGES`].
    #[must_use]
    pub fn to_changes(&self) -> Option<Vec<Change>> {
        if self.changes.len() > crate::pcfg::settings::MAX_CHANGES {
            return None;
        }
        self.changes
            .iter()
            .map(|c| {
                let path = c.get("path")?.as_str()?.to_owned();
                match (c.get("op")?.as_str()?, c.get("value"), c.len()) {
                    ("set", Some(value), 3) => Some(Change::Set {
                        path,
                        value: value.clone(),
                    }),
                    ("unset", None, 2) => Some(Change::Unset { path }),
                    _ => None,
                }
            })
            .collect()
    }
}

/// Why a configure was refused: the registered code and, when one field is to blame, its JSON Pointer (never a value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigRefusal {
    /// The SEAM-20 registered code.
    pub code: ErrorCode,
    /// The first refused field's pointer, when the refusal names one.
    pub pointer: Option<String>,
}

const fn refusal(code: ErrorCode) -> ConfigRefusal {
    ConfigRefusal {
        code,
        pointer: None,
    }
}

/// What an accepted configure stores.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Configured {
    /// Nothing changes: no record, the revision stays.
    NoOp,
    /// The new settings, and the paths whose value changed (for the audit record; never a value).
    Settings {
        /// The settings to store, with the descriptor's `schema_digest`.
        settings: Settings,
        /// The changed paths, at most [`MAX_CHANGED_PATHS`].
        changed_paths: Vec<String>,
        /// More paths changed than [`MAX_CHANGED_PATHS`].
        truncated: bool,
    },
}

/// The code a field refusal renders as (`pcfg::settings::Reason::code`).
fn field_refusal(errors: &[FieldError]) -> ConfigRefusal {
    let first = errors.first();
    let code = match first.map(|e| e.reason.code()) {
        Some("MGT_PATCH_PATH_INVALID") => mgt::MGT_PATCH_PATH_INVALID,
        Some("MGT_FIELD_NOT_INTEGER") => mgt::MGT_FIELD_NOT_INTEGER,
        _ => mgt::MGT_FIELD_INVALID,
    };
    ConfigRefusal {
        code,
        pointer: first.map(|e| e.pointer.clone()),
    }
}

/// [`field_refusal`] for a request's `changes`: a pointer strictly under one of its `set` paths names a key that came
/// from inside the caller's VALUE (an undeclared member of a set object), so the refusal names that `set` path instead.
/// Under nv-stx3's SEAM-17 field term (a) (review M1), the problem field and the refusal log carry only the request's
/// own path, never a key taken from a value.
fn change_refusal(errors: &[FieldError], changes: &[Change]) -> ConfigRefusal {
    let mut r = field_refusal(errors);
    if let Some(p) = r.pointer.as_deref() {
        let own = changes.iter().find_map(|c| match c {
            Change::Set { path, .. }
                if p.len() > path.len()
                    && p.starts_with(path.as_str())
                    && p.as_bytes().get(path.len()) == Some(&b'/') =>
            {
                Some(path.clone())
            }
            _ => None,
        });
        if let Some(own) = own {
            r.pointer = Some(own);
        }
    }
    r
}

/// Whether the raw `descriptor` declares a secret-bearing field for the `system` scope (module doc, step 3), read fail
/// closed from the raw descriptor rather than the lint's subset, so a later widening of the lint cannot let a plain
/// write store a secret.
#[must_use]
pub fn declares_secret(descriptor: &Value) -> bool {
    fn secret_keyword(v: &Value) -> bool {
        match v {
            Value::Object(m) => m.iter().any(|(k, x)| {
                k == "writeOnly"
                    || k.starts_with("x-nv-stx-secret")
                    || (k == "format" && x.as_str() == Some("nv-stx-secret-ref"))
                    || secret_keyword(x)
            }),
            Value::Array(a) => a.iter().any(secret_keyword),
            _ => false,
        }
    }
    let field_secret = descriptor
        .get("fields")
        .and_then(Value::as_array)
        .is_some_and(|f| {
            f.iter()
                .any(|f| f.get("sensitivity").and_then(Value::as_str) != Some("plain"))
        });
    let scope_secret = descriptor
        .get("scopes")
        .and_then(Value::as_array)
        .is_some_and(|s| {
            s.iter()
                .filter(|s| s.get("scope").and_then(Value::as_str) == Some(SYSTEM_SCOPE))
                .any(|s| s.get("schema").is_some_and(secret_keyword))
        });
    field_secret || scope_secret
}

/// The descriptor's `schema_digest` (`"sha256:"` + 64 lowercase hex) as bytes.
fn schema_digest(descriptor: &Value) -> Option<[u8; 32]> {
    let hex = descriptor
        .get("schema_digest")?
        .as_str()?
        .strip_prefix("sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The linted descriptor and its secret check (module doc, steps 2 and 3).
fn admitted<'a>(
    descriptor: &'a Value,
    byte_len: usize,
    package: &str,
) -> Result<LintedDescriptor<'a>, ConfigRefusal> {
    // SEAM-17 INV-MGT-13: a secret-bearing field is refused before any value is merged (secret references are planned);
    // read from the raw descriptor first, so the lint's own refusal of the same keywords never hides this answer
    if declares_secret(descriptor) {
        return Err(refusal(err::ERR_FEATURE_PLANNED));
    }
    // SEAM-16 INV-EXT-08: the staged descriptor passed V9; one that no longer lints is refused, never read loosely
    crate::pcfg::linted_descriptor(byte_len, descriptor, package)
        .map_err(|_| refusal(err::ERR_INTERNAL))
}

/// The stored settings as a JSON object (`{}` when none).
fn stored(current: Option<&Settings>) -> Result<Value, ConfigRefusal> {
    match current {
        None => Ok(Value::Object(Map::new())),
        Some(s) => serde_json::from_str(s.json()).map_err(|_| refusal(err::ERR_INTERNAL)),
    }
}

/// Checks `changes` against the release `descriptor` (its packed JSON, `byte_len` bytes, of package `package`) on top
/// of the `current` settings (module doc, "The check").
///
/// # Errors
/// The first [`ConfigRefusal`] of the module doc's order.
pub fn configure_system(
    descriptor: &Value,
    byte_len: usize,
    package: &str,
    current: Option<&Settings>,
    changes: &[Change],
) -> Result<Configured, ConfigRefusal> {
    // 1. the {} decision: no change is a no-op, whatever the release
    if changes.is_empty() {
        return Ok(Configured::NoOp);
    }
    let linted = admitted(descriptor, byte_len, package)?;
    let before = stored(current)?;
    // SEAM-17 INV-MGT-20: omitted fields keep their values; the complete candidate is what is validated
    let candidate = linted
        .apply_changes(SYSTEM_SCOPE, &before, changes)
        .map_err(|e| change_refusal(&e, changes))?;
    linted
        .validate_settings(SYSTEM_SCOPE, &candidate)
        .map_err(|e| change_refusal(&e, changes))?;
    // SEAM-17 INV-MGT-39: a declared validate callback must run, and the agent runs none: never accepted without it
    if linted.validate_callback(SYSTEM_SCOPE).is_some() {
        return Err(refusal(mgt::MGT_VALIDATION_UNAVAILABLE));
    }
    let json = serde_json::to_string(&candidate).map_err(|_| refusal(err::ERR_INTERNAL))?;
    // nv-stx3's SEAM-18 bound: past 16 KiB of canonical text is refused, nothing journalled, never truncated
    if json.len() > MAX_SETTINGS_BYTES {
        return Err(refusal(err::ERR_LIMIT_EXCEEDED));
    }
    if candidate == before {
        return Ok(Configured::NoOp);
    }
    let digest = schema_digest(descriptor).ok_or_else(|| refusal(err::ERR_INTERNAL))?;
    let settings = Settings::new(json, digest).map_err(|_| refusal(err::ERR_INTERNAL))?;
    let mut changed: Vec<String> = changes
        .iter()
        .map(|c| match c {
            Change::Set { path, .. } | Change::Unset { path } => path,
        })
        .filter(|p| before.pointer(p) != candidate.pointer(p))
        .cloned()
        .collect();
    // nv-stx3's SEAM-18 bounds: the audit record names whole paths of at most 256 bytes, never one cut short, so a
    // longer changed path refuses the change (nothing journalled), naming it
    if let Some(long) = changed.iter().find(|p| p.len() > MAX_CHANGED_PATH_BYTES) {
        return Err(ConfigRefusal {
            code: err::ERR_LIMIT_EXCEEDED,
            pointer: Some(long.clone()),
        });
    }
    // nv-stx3's SEAM-18 bounds: sorted and de-duplicated, so one change set has one audit text; the first
    // MAX_CHANGED_PATHS of that order are named
    changed.sort_unstable();
    changed.dedup();
    let truncated = changed.len() > MAX_CHANGED_PATHS;
    changed.truncate(MAX_CHANGED_PATHS);
    // the packed text (LF-separated) stays inside the audit record's 6 KiB details bound: 32 paths of 256 bytes would
    // not, so a change set past MAX_CHANGED_PATHS_TEXT is refused, never truncated past the flag's meaning
    let text = changed
        .iter()
        .fold(0_usize, |n, p| n.saturating_add(p.len()).saturating_add(1));
    if text > MAX_CHANGED_PATHS_TEXT {
        return Err(ConfigRefusal {
            code: err::ERR_LIMIT_EXCEEDED,
            pointer: changed.first().cloned(),
        });
    }
    Ok(Configured::Settings {
        settings,
        changed_paths: changed,
        truncated,
    })
}

/// Re-checks `current` against another release's `descriptor` (module doc, "Release change"): the settings must be a
/// valid complete candidate of its `system` scope. A configless descriptor takes only empty settings.
///
/// # Errors
/// As [`configure_system`]'s steps 2-5: an undeclared key is `MGT_FIELD_INVALID` naming its pointer.
pub fn revalidate(
    descriptor: &Value,
    byte_len: usize,
    package: &str,
    current: &Settings,
) -> Result<(), ConfigRefusal> {
    let linted = admitted(descriptor, byte_len, package)?;
    let values = stored(Some(current))?;
    if values.as_object().is_some_and(Map::is_empty) && linted.scope_schema(SYSTEM_SCOPE).is_none()
    {
        return Ok(());
    }
    // SEAM-16 INV-EXT-18: the stored values are checked against the new release's schema; a key it no longer declares
    // refuses the change, never dropped
    linted
        .validate_settings(SYSTEM_SCOPE, &values)
        .map_err(|e| field_refusal(&e))?;
    if linted.validate_callback(SYSTEM_SCOPE).is_some() {
        return Err(refusal(mgt::MGT_VALIDATION_UNAVAILABLE));
    }
    Ok(())
}

#[cfg(test)]
#[path = "installation_config_tests.rs"]
mod tests;
