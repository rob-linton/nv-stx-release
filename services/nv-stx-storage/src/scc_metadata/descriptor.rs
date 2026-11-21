//! S2.7 task 3 slice 2: the staged release's packed configuration descriptor (`config/descriptor.json`, as
//! `nv-stx-plugin pack` writes it), and a binding create's settings checked against it (SEAM-17 §3.16.6 step 7).
//!
//! - The descriptor comes from `[dev_gate] descriptor` (a bed `dev-gate` build; S3.6's registered releases replace
//!   it). It is read once at start and admitted as the verifier admits a package's (SEAM-16 §3.6 V9): the lint
//!   subset, then its `schema_digest` against the SHA-256 of the canonical (JCS) bytes of its `scopes`. A descriptor
//!   that fails either is a start error, never a configless fallback.
//! - An installation of the staged release pins that `schema_digest`; with no descriptor configured it pins the
//!   all-zero digest of a configless release, as slice 1 did.
//! - A binding's settings are the `bucket_binding` scope's values: validated by `validate_settings` and stored as
//!   canonical JSON (SEAM-03 field 32). Under a configless schema, or one without that scope, a binding carries none
//!   and a request that sends some is refused.
//!
//! Canonical bytes: the lint admits property names `[a-z][a-z0-9_]{0,63}` only, numbers as integers or exact-number
//! strings, and this workspace's `serde_json` keeps object keys sorted (no `preserve_order`), so `serde_json::to_vec`
//! of a validated value is its JCS form. MD checks that form again on write (`binding_settings::check_settings`).
//!
//! (S2.8) A release that declares a `validate` callback for the `bucket_binding` scope has it run on the schema-valid
//! candidate by the broker's [`SettingsCallback`] (the binding resolver on a product start; SEAM-17 §3.16.6 step 8).
//! Its verdict decides: VALID stores the settings, INVALID refuses them (`MGT_FIELD_INVALID`), and anything else (no
//! runner, a candidate the query cannot carry, a failed, crashed or late callback) is `MGT_VALIDATION_UNAVAILABLE`,
//! never an accepted value (SEAM-17 INV-MGT-39).
//!
//! (S2.9 G3) A release that declares an `options` callback for the `bucket_binding` scope answers that scope's
//! dynamic choices through the same runner ([`binding_options`]): a page within the query's bounds, or
//! `MGT_VALIDATION_UNAVAILABLE`, never an empty list in its place.

use nv_stx_errors::ErrorCode;
use nv_stx_extension::rpc::callback::{
    CallbackScope, OptionsPage, OptionsQuery, ValidateQuery, ValidateVerdict,
};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_mgmt_api::pcfg::settings::FieldError;
use serde_json::Value;

/// The scope whose values a bucket binding carries (SEAM-17 §3.16.2).
const BINDING_SCOPE: &str = "bucket_binding";

/// The staged release's admitted descriptor.
#[derive(Debug)]
pub(crate) struct StagedDescriptor {
    value: Value,
    byte_len: usize,
    package: String,
    schema_digest: [u8; 32],
}

/// SHA-256 of `bytes`.
fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

impl StagedDescriptor {
    /// Admits `bytes` as a packed descriptor (module doc).
    ///
    /// # Errors
    /// Why it is refused: not JSON, the lint's refusal, or a `schema_digest` that is not its scopes' digest.
    // its one caller is the start of a `dev-gate` build (`[dev_gate] descriptor`)
    #[cfg_attr(not(any(feature = "dev-gate", test)), allow(dead_code))]
    pub(crate) fn admit(bytes: &[u8]) -> Result<Self, String> {
        let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
        // the packed form names no manifest here: a present package_id is compared with itself, never skipped
        let package = value
            .get("package_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let declared = value
            .get("schema_digest")
            .and_then(Value::as_str)
            .and_then(|s| s.strip_prefix("sha256:"))
            .unwrap_or_default()
            .to_owned();
        // SEAM-16 INV-EXT-08: the lint subset, then the digest over the canonical scopes; any refusal stops the start
        nv_stx_mgmt_api::pcfg::admit_packed_descriptor(
            bytes.len(),
            &value,
            &package,
            &declared,
            |scopes| serde_json::to_vec(scopes).ok().map(|b| sha256(&b)),
        )
        .map_err(|r| format!("{}: {}", r.subcode(), r.detail()))?;
        let schema_digest = super::plugin_binding::sha256_text(&format!("sha256:{declared}"))
            .ok_or_else(|| "schema_digest: not sha256: and 64 lowercase hex".to_owned())?;
        Ok(Self {
            value,
            byte_len: bytes.len(),
            package,
            schema_digest,
        })
    }

    /// The `schema_digest` an installation of the staged release pins.
    pub(crate) fn schema_digest(&self) -> [u8; 32] {
        self.schema_digest
    }

    /// Whether a binding under this descriptor carries settings: a schema with settings that declares the
    /// `bucket_binding` scope.
    fn has_binding_settings(&self) -> bool {
        !nv_stx_metadata::records::binding_settings::is_configless(&self.schema_digest)
            && self.value.get("configless").and_then(Value::as_bool) == Some(false)
            && self
                .linted()
                .is_some_and(|l| l.scope_schema(BINDING_SCOPE).is_some())
    }

    fn linted(&self) -> Option<nv_stx_mgmt_api::pcfg::LintedDescriptor<'_>> {
        nv_stx_mgmt_api::pcfg::linted_descriptor(self.byte_len, &self.value, &self.package).ok()
    }

    /// (S2.7 task 3 slice 4; ruling R27 item 5) Whether this descriptor declares any secret-bearing field, read fail
    /// closed from the raw descriptor rather than from the lint's subset: a `fields` entry whose `sensitivity` is
    /// anything but `plain` (absent included), or anywhere in the `bucket_binding` scope's schema a `writeOnly`, a
    /// `format` of `nv-stx-secret-ref` (SEAM-17 §3.16.3) or an `x-nv-stx-secret*` keyword. The lint refuses all of
    /// these at admission today; this check keeps a later widening of the lint from letting a PATCH write a secret.
    fn has_secret_field(&self) -> bool {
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
        let field_secret = self
            .value
            .get("fields")
            .and_then(Value::as_array)
            .is_some_and(|fields| {
                fields
                    .iter()
                    .any(|f| f.get("sensitivity").and_then(Value::as_str) != Some("plain"))
            });
        let scope_secret = self
            .value
            .get("scopes")
            .and_then(Value::as_array)
            .is_some_and(|scopes| {
                scopes
                    .iter()
                    .filter(|s| s.get("scope").and_then(Value::as_str) == Some(BINDING_SCOPE))
                    .any(|s| s.get("schema").is_some_and(secret_keyword))
            });
        field_secret || scope_secret
    }
}

/// The SEAM-17 code a field refusal renders as.
fn field_code(errors: &[FieldError]) -> ErrorCode {
    match errors.first().map(|e| e.reason.code()) {
        Some("MGT_FIELD_NOT_INTEGER") => nv_stx_errors::mgt::MGT_FIELD_NOT_INTEGER,
        // (slice 4) a PATCH's refused change list: a path naming nothing, a duplicate or an overlap
        Some("MGT_PATCH_PATH_INVALID") => nv_stx_errors::mgt::MGT_PATCH_PATH_INVALID,
        _ => nv_stx_errors::mgt::MGT_FIELD_INVALID,
    }
}

/// (S2.8) The broker's runner of a release's `config.validate` callback (module docs).
pub(crate) trait SettingsCallback: Send + Sync {
    /// Runs the `config.validate` callback of `release` on `query`, for a binding of `namespace`. `Ok` is the verdict
    /// the worker stated; every `Err` is an unavailable validator, never valid.
    ///
    /// # Errors
    /// The worker's or the launch's own (`EXT_PROVIDER_MISSING`, `EXT_PROVIDER_UNAVAILABLE`, a timeout, a crash).
    fn validate(
        &self,
        release: [u8; 32],
        namespace: [u8; 16],
        query: &ValidateQuery,
    ) -> Result<ValidateVerdict, ExtError>;

    /// (S2.9 G3) Runs the `config.options` callback of `release` on `query`, for a binding of `namespace`. `Ok` is a
    /// page within the query's bounds; every `Err` is an unavailable resolver, never an empty page.
    ///
    /// # Errors
    /// As [`Self::validate`].
    fn options(
        &self,
        release: [u8; 32],
        namespace: [u8; 16],
        query: &OptionsQuery,
    ) -> Result<OptionsPage, ExtError>;
}

/// (S2.8) Where a binding's declared callback runs: the release the binding pins, the broker-derived scope of the
/// create (the `[tenant, namespace, bucket]` the kernel's grant was minted for, over the live view) with the
/// namespace's live policy generation, and the runner (`None`: no runner in this build, every write under a declared
/// callback is refused `MGT_VALIDATION_UNAVAILABLE`).
pub(crate) struct CallbackSite<'a> {
    pub(crate) runner: Option<&'a dyn SettingsCallback>,
    pub(crate) release: [u8; 32],
    pub(crate) scope: nv_stx_types::NamespaceScope,
    pub(crate) bucket: [u8; 16],
    pub(crate) policy_generation: u64,
}

/// The scope and generations a callback query at `site` carries under `schema_digest`.
fn broker_scope(site: &CallbackSite<'_>, schema_digest: [u8; 32]) -> CallbackScope {
    // Rule (SEAM-17 §3.16.7): the scope is the broker's (the verified chain), never the plugin's
    CallbackScope {
        authority: 0,
        tenant_id: Some(*site.scope.tenant.as_bytes()),
        namespace_id: Some(*site.scope.namespace.as_bytes()),
        bucket_id: Some(site.bucket),
        schema_digest: Some(schema_digest),
        policy_generation: site.policy_generation,
        development_epoch: 0,
    }
}

/// (S2.8) Runs the declared callback on `candidate` (one value per top-level field, as JSON text) under the
/// descriptor's `schema_digest` (module docs for the verdicts).
fn run_callback(
    site: &CallbackSite<'_>,
    callback: &str,
    schema_digest: [u8; 32],
    candidate: &Value,
) -> Result<(), ErrorCode> {
    let unavailable = nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE;
    let Some(runner) = site.runner else {
        tracing::info!(
            scope = BINDING_SCOPE,
            callback,
            "binding settings write: the release declares a validate callback this build cannot run; settings refused"
        );
        return Err(unavailable);
    };
    // the query carries the candidate's fields only; one it cannot carry (no field, or outside its bounds) is never
    // validated by omission
    let mut fields = candidate.as_object().into_iter().flatten();
    let query = fields
        .next()
        .ok_or(())
        .and_then(|(f, v)| ValidateQuery::new(f, &v.to_string()).map_err(|_| ()))
        .and_then(|q| fields.try_fold(q, |q, (f, v)| q.value(f, &v.to_string()).map_err(|_| ())));
    let Ok(query) = query else {
        tracing::info!(
            callback,
            "binding settings write: the candidate settings do not fit a validate query; settings refused"
        );
        return Err(unavailable);
    };
    let query = query.scope(broker_scope(site, schema_digest));
    match runner.validate(site.release, *site.scope.namespace.as_bytes(), &query) {
        Ok(ValidateVerdict::Valid) => Ok(()),
        Ok(ValidateVerdict::Invalid(findings)) => {
            // the finding's field and code only: its message is the author's text about tenant values
            let found: Vec<(&str, &str)> = findings
                .iter()
                .map(|f| (f.field_id.as_str(), f.code.as_str()))
                .collect();
            tracing::info!(callback, findings = ?found, "binding settings write: the validate callback refused the settings");
            Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
        }
        Err(e) => {
            tracing::warn!(callback, error = ?e, "binding settings write: the validate callback did not answer; settings refused");
            Err(unavailable)
        }
    }
}

/// A binding create's settings under `descriptor` (`None`: no descriptor configured, a configless release): the
/// schema digest the binding must pin and the canonical settings it stores.
///
/// - Settings that pass `validate_settings` under the `bucket_binding` scope: stored canonical. Absent settings are
///   the empty object, validated the same way (a schema with a required field refuses them).
/// - A configless descriptor, or one without that scope: no settings; sent ones are refused.
///
/// # Errors
/// `MGT_FIELD_INVALID` (settings where none are taken, or a refused field), `MGT_FIELD_NOT_INTEGER` (the first
/// refused field needs an integer), `MGT_FIELD_INVALID` too when (S2.8) the declared validate callback refused the
/// settings, `MGT_VALIDATION_UNAVAILABLE` (the release declares a `validate` callback for the scope that `site`
/// cannot run or that did not answer; 503, retry with backoff). The problem never echoes a value (SEAM-17 §3.8).
pub(crate) fn binding_settings(
    descriptor: Option<&StagedDescriptor>,
    settings: Option<Value>,
    site: &CallbackSite<'_>,
) -> Result<([u8; 32], Option<Vec<u8>>), ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let Some(d) = descriptor.filter(|d| d.has_binding_settings()) else {
        let digest = descriptor.map_or([0; 32], StagedDescriptor::schema_digest);
        return match settings {
            None => Ok((digest, None)),
            Some(_) => Err(invalid),
        };
    };
    let candidate = settings.unwrap_or_else(|| Value::Object(serde_json::Map::new()));
    let linted = d.linted().ok_or(invalid)?;
    linted
        .validate_settings(BINDING_SCOPE, &candidate)
        .map_err(|errors| {
            let pointers: Vec<&str> = errors.iter().map(|e| e.pointer.as_str()).collect();
            tracing::info!(fields = ?pointers, "binding create: settings refused by the descriptor");
            field_code(&errors)
        })?;
    // SEAM-17 INV-MGT-39: (S2.8) a declared validate callback runs on the schema-valid candidate before any value is
    // accepted (§3.16.6 step 8); only its explicit VALID verdict lets the settings be stored
    if let Some(callback) = linted.validate_callback(BINDING_SCOPE) {
        run_callback(site, callback, d.schema_digest, &candidate)?;
    }
    let bytes = serde_json::to_vec(&candidate).map_err(|_| invalid)?;
    Ok((d.schema_digest, Some(bytes)))
}

/// (S2.7 task 3 slice 4) A binding's stored settings as the configuration's `values`: the object they hold, or `{}` for a
/// configless binding.
///
/// # Errors
/// `ERR_INTERNAL` for stored bytes that are not a JSON object (MD checks their canonical form on every read).
pub(crate) fn config_values(settings: Option<&[u8]>) -> Result<Value, ErrorCode> {
    match settings {
        None => Ok(Value::Object(serde_json::Map::new())),
        Some(b) => serde_json::from_slice::<Value>(b)
            .ok()
            .filter(Value::is_object)
            .ok_or(nv_stx_errors::err::ERR_INTERNAL),
    }
}

/// (S2.7 task 3 slice 4) A `PATCH P/config`'s new settings (SEAM-17 §3.16.6 steps 3, 5 and 7, the minimal subset) for a
/// binding pinning `pinned` whose stored settings are `current`, under `descriptor` (the pinned release's: the staged
/// one, or the installed one; `None`: no descriptor here): the canonical settings to store (`None` for a configless
/// binding) and how many of the changes' paths changed value.
///
/// - A configless pinned schema takes no settings: an empty change list changes nothing, any change is refused.
/// - Otherwise the descriptor must be the one the binding pins; `changes` merge into the stored values
///   (`apply_changes`), the complete candidate is validated under the `bucket_binding` scope (`validate_settings`), and
///   (S2.9 G2) a declared `validate` callback runs on it at `site`, as on create.
///
/// # Errors
/// `MGT_PATCH_PATH_INVALID` (a change list `apply_changes` refuses), `MGT_FIELD_INVALID` or `MGT_FIELD_NOT_INTEGER` (a
/// refused value, or the callback's INVALID verdict; a change of a configless binding), `MGT_VALIDATION_UNAVAILABLE` (a
/// declared `validate` callback `site` cannot run or that did not answer), `EXT_PROVIDER_MISSING` (this node does not
/// hold the pinned release's descriptor),
/// `ERR_FEATURE_PLANNED` (the pinned descriptor declares a secret field, refused fail closed), `ERR_INTERNAL`
/// (stored settings that do not parse). The problem never echoes a value or a path (SEAM-17 §3.8).
pub(crate) fn binding_patch(
    descriptor: Option<&StagedDescriptor>,
    pinned: &[u8],
    current: Option<&[u8]>,
    changes: &[nv_stx_mgmt_api::pcfg::settings::Change],
    site: &CallbackSite<'_>,
) -> Result<(Option<Vec<u8>>, u32), ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    if nv_stx_metadata::records::binding_settings::is_configless(pinned) {
        // a configless binding has no values to change
        return if changes.is_empty() {
            Ok((current.map(<[u8]>::to_vec), 0))
        } else {
            tracing::info!(
                changes = changes.len(),
                "binding config update: a configless binding takes no settings; refused"
            );
            Err(invalid)
        };
    }
    // SEAM-16 INV-EXT-18: values are checked only against the descriptor the binding pins, never another release's
    let Some(d) = descriptor.filter(|d| d.schema_digest.as_slice() == pinned) else {
        tracing::warn!(
            "binding config update: this node holds no descriptor of the pinned schema; refused"
        );
        return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
    };
    // ruling R27 item 5: a descriptor with a secret field is refused before any value is merged or validated, fail
    // closed; secret references (SEAM-17 §3.16.6 step 6) are a later slice's, never a plain write
    if d.has_secret_field() {
        tracing::info!(
            "binding config update: the pinned descriptor declares a secret field; refused (planned)"
        );
        return Err(nv_stx_errors::err::ERR_FEATURE_PLANNED);
    }
    if !d.has_binding_settings() {
        return Err(invalid);
    }
    let linted = d.linted().ok_or(invalid)?;
    let stored = config_values(current)?;
    let refused = |what: &'static str| {
        move |errors: Vec<FieldError>| {
            let pointers: Vec<&str> = errors.iter().map(|e| e.pointer.as_str()).collect();
            tracing::info!(fields = ?pointers, what, "binding config update refused by the descriptor");
            field_code(&errors)
        }
    };
    let candidate = linted
        .apply_changes(BINDING_SCOPE, &stored, changes)
        .map_err(refused("changes"))?;
    linted
        .validate_settings(BINDING_SCOPE, &candidate)
        .map_err(refused("values"))?;
    // SEAM-17 INV-MGT-39: a declared validate callback runs on the schema-valid candidate before any value is
    // accepted (§3.16.6 step 8, as on create); only its explicit VALID verdict lets the settings be stored
    if let Some(callback) = linted.validate_callback(BINDING_SCOPE) {
        run_callback(site, callback, d.schema_digest, &candidate)?;
    }
    let changed = changes
        .iter()
        .filter(|c| {
            let path = match c {
                nv_stx_mgmt_api::pcfg::settings::Change::Set { path, .. }
                | nv_stx_mgmt_api::pcfg::settings::Change::Unset { path } => path.as_str(),
            };
            stored.pointer(path) != candidate.pointer(path)
        })
        .count();
    let bytes = serde_json::to_vec(&candidate).map_err(|_| invalid)?;
    Ok((Some(bytes), u32::try_from(changed).map_err(|_| invalid)?))
}

/// (S2.9 G3) One page of dynamic choices for `query`'s field of a binding pinning `pinned` (SEAM-17 `POST
/// P/config-options/{field_id}/queries`), under `descriptor` (the pinned release's: the staged one, or the installed
/// one; `None`: no descriptor here): the page the release's declared `options` callback for the `bucket_binding`
/// scope answers at `site` (the pinned release's preview worker, the broker's scope, the live policy generation). A
/// read: nothing is written.
///
/// # Errors
/// `MGT_FIELD_INVALID` (a configless binding, or a field the pinned descriptor declares no `options` callback for),
/// `EXT_PROVIDER_MISSING` (this node does not hold the pinned release's descriptor), `MGT_VALIDATION_UNAVAILABLE` (no
/// runner in this build, or a callback that failed, crashed, timed out or answered out of bounds; 503, never an empty
/// page). The problem never echoes the field or a value (SEAM-17 §3.8).
pub(crate) fn binding_options(
    descriptor: Option<&StagedDescriptor>,
    pinned: &[u8],
    query: OptionsQuery,
    site: &CallbackSite<'_>,
) -> Result<OptionsPage, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    if nv_stx_metadata::records::binding_settings::is_configless(pinned) {
        tracing::info!("binding config options: a configless binding has no fields; refused");
        return Err(invalid);
    }
    // SEAM-16 INV-EXT-18: choices come only from the release the binding pins, never another release's
    let Some(d) = descriptor.filter(|d| d.schema_digest.as_slice() == pinned) else {
        tracing::warn!(
            "binding config options: this node holds no descriptor of the pinned schema; refused"
        );
        return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
    };
    let linted = d.linted().ok_or(invalid)?;
    let Some(callback) = linted.options_callback(BINDING_SCOPE, query.field_id()) else {
        tracing::info!(
            "binding config options: the pinned descriptor declares no options callback for the field; refused"
        );
        return Err(invalid);
    };
    let unavailable = nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE;
    let Some(runner) = site.runner else {
        tracing::info!(
            callback,
            "binding config options: the release declares an options callback this build cannot run; refused"
        );
        return Err(unavailable);
    };
    let field_id = query.field_id().to_owned();
    let query = query.scope(broker_scope(site, d.schema_digest));
    // SEAM-17 INV-MGT-39: a callback that does not answer within its bounds is an unavailable resolver, never an
    // empty list
    let page = runner
        .options(site.release, *site.scope.namespace.as_bytes(), &query)
        .map_err(|e| {
            tracing::warn!(callback, error = ?e, "binding config options: the options callback did not answer; refused");
            unavailable
        })?;
    // Rule (SEAM-17 owner nv-stx3, 21 Nov, G3 condition (c)): every choice is a value the field accepts. A choice's
    // value is the wire string of a string-valued field (the SDK's form), checked against the field's schema in the
    // pinned descriptor; one value it refuses refuses the whole page, never a filtered, partial list
    let pointer = format!("/{field_id}");
    let refused = page.options.iter().any(|c| {
        let mut candidate = serde_json::Map::new();
        candidate.insert(field_id.clone(), Value::String(c.value.clone()));
        linted
            .validate_settings(BINDING_SCOPE, &Value::Object(candidate))
            .err()
            .is_some_and(|errors| {
                errors
                    .iter()
                    .any(|e| e.pointer == pointer || e.pointer.starts_with(&format!("{pointer}/")))
            })
    });
    if refused {
        tracing::warn!(
            callback,
            "binding config options: the callback answered a value the field's schema refuses; refused"
        );
        return Err(unavailable);
    }
    Ok(page)
}

#[cfg(test)]
mod tests;
