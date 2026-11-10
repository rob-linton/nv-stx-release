//! Configuration callbacks, broker side (SEAM-16 §3.22.5, SEAM-17 §3.16.7; WP-D2-02 task 3): the bounded
//! `config.options` and `config.validate` queries the broker sends over `nvwk/1`, and the checked page or verdict it
//! accepts back.
//!
//! The broker derives every scope and generation field of the query; nothing comes from plugin context. The worker's
//! answer is untrusted: a page is accepted only if it is a `ConfigCallbackResponse` within the bounds below and within
//! the query's `page_size`. Anything else (an author error, a decision, an empty result, a page out of bounds, a
//! timeout, a crash) is an error, which the management route reports as an unavailable resolver
//! (`dependency_unavailable`, `MGT_VALIDATION_UNAVAILABLE`), never as an empty list (SEAM-16 §3.22.5 "A missing resolver
//! returns an explicit unavailable result"). A verdict is accepted only if it states `VERDICT_VALID` with no finding,
//! or `VERDICT_INVALID` with findings within the bounds; a missing, unknown or contradictory verdict is the same error,
//! never "valid" (SEAM-17 §3.16.6 step 8: "unavailable … never accept"). The callback is side-effect free: it gets the
//! query alone, no host handle (INV-EXT-47).
//!
//! [DESIGN] interim (WP-D2-02 task 3): the per-item bounds are this slice's; `page_size`, the 2 s wall time and the
//! 256 KiB output are SEAM-17 §3.16.7's. The SDK checks the same bounds before sending
//! (`nv-stx-plugin-sdk::options`, `::validate`), and a test holds the two sets equal.

use std::collections::BTreeSet;
use std::time::Duration;

use super::proto;
use super::recv::{self, ConfigCallbackView, InvokeResultView, ResultView};
use nv_stx_extension_api::errors::ExtError;

/// The largest `page_size` (SEAM-17 §3.16.7).
pub const MAX_PAGE_SIZE: u16 = 200;
/// A field ID is 1 to this many bytes.
pub const MAX_FIELD_ID_BYTES: usize = 128;
/// A search text is at most this many characters (SEAM-17 §3.16.7).
pub const MAX_SEARCH_CHARS: usize = 128;
/// Dependency field IDs and values together are at most this many bytes (SEAM-17 §3.16.7).
pub const MAX_DEPENDENCY_BYTES: usize = 16 * 1024;
/// A cursor is at most this many bytes of printable ASCII.
pub const MAX_CURSOR_BYTES: usize = 512;
/// A choice's value is 1 to this many bytes, without control characters.
pub const MAX_VALUE_BYTES: usize = 256;
/// A choice's label is 1 to this many bytes, without control characters.
pub const MAX_LABEL_BYTES: usize = 256;
/// Why a choice is unavailable, at most this many bytes, without control characters.
pub const MAX_CHOICE_REASON_BYTES: usize = 256;
/// The whole answer is at most this many bytes (SEAM-17 §3.16.7 output budget).
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// The wall time of one callback (SEAM-17 §3.16.7); a longer deadline is cut to it.
pub const CALLBACK_WALL_TIME: Duration = Duration::from_secs(2);
/// A `config.validate` query carries 1 to this many candidate values.
pub const MAX_CANDIDATE_VALUES: usize = 64;
/// The candidate values' field IDs and JSON texts together are at most this many bytes.
pub const MAX_CANDIDATE_BYTES: usize = 32 * 1024;
/// An invalid verdict names 1 to this many findings.
pub const MAX_FIELD_ERRORS: usize = 64;
/// A finding's code is 1 to this many bytes of `[A-Za-z0-9_.-]`.
pub const MAX_FINDING_CODE_BYTES: usize = 64;
/// A finding's message is 1 to this many bytes, without control characters.
pub const MAX_FINDING_MESSAGE_BYTES: usize = 256;

/// Why a query was not built: it would carry a field outside its bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// The field ID is empty, longer than [`MAX_FIELD_ID_BYTES`] or holds a control character.
    FieldId,
    /// `page_size` is 0 or above [`MAX_PAGE_SIZE`].
    PageSize,
    /// The search text is longer than [`MAX_SEARCH_CHARS`] or holds a control character.
    Search,
    /// The cursor is empty, longer than [`MAX_CURSOR_BYTES`] or not printable ASCII.
    Cursor,
    /// The dependencies exceed [`MAX_DEPENDENCY_BYTES`], or one names an invalid or repeated field (or, in a
    /// `config.validate` query, a candidate field).
    Dependencies,
    /// A `config.validate` query has no candidate value, more than [`MAX_CANDIDATE_VALUES`], values over
    /// [`MAX_CANDIDATE_BYTES`], an empty value, or a field that is invalid, repeated or also a dependency.
    Candidate,
}

/// The scope and generations the broker derived for a query (SEAM-17 §3.16.7); the default states none of them (local
/// development).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallbackScope {
    /// SEAM-02 `AuthorityScope` ordinal; 0 = not stated.
    pub authority: u32,
    /// The target's tenant, if the parent chain has one.
    pub tenant_id: Option<[u8; 16]>,
    /// The target's namespace, if the parent chain has one.
    pub namespace_id: Option<[u8; 16]>,
    /// The target's bucket, if the parent chain has one.
    pub bucket_id: Option<[u8; 16]>,
    /// The pinned schema digest, if known.
    pub schema_digest: Option<[u8; 32]>,
    /// The parent-policy generation.
    pub policy_generation: u64,
    /// SEAM-02 `DevelopmentEpoch`; 0 = not stated.
    pub development_epoch: u64,
}

/// A bounded `config.options` query: built only within the bounds, so the broker never sends one outside them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptionsQuery {
    field_id: String,
    page_size: u16,
    dependencies: Vec<(String, String)>,
    dependency_bytes: usize,
    search: String,
    cursor: String,
    scope: CallbackScope,
}

fn plain(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

fn field_id_ok(s: &str) -> bool {
    (1..=MAX_FIELD_ID_BYTES).contains(&s.len()) && plain(s)
}

impl OptionsQuery {
    /// A query for the first page of at most `page_size` choices of `field_id`.
    pub fn new(field_id: &str, page_size: u16) -> Result<OptionsQuery, QueryError> {
        if !field_id_ok(field_id) {
            return Err(QueryError::FieldId);
        }
        if !(1..=MAX_PAGE_SIZE).contains(&page_size) {
            return Err(QueryError::PageSize);
        }
        Ok(OptionsQuery {
            field_id: field_id.to_owned(),
            page_size,
            dependencies: Vec::new(),
            dependency_bytes: 0,
            search: String::new(),
            cursor: String::new(),
            scope: CallbackScope::default(),
        })
    }

    /// Adds a declared dependency field with its draft value as JSON text.
    pub fn dependency(mut self, field_id: &str, value_json: &str) -> Result<Self, QueryError> {
        let bytes = self.dependency_bytes + field_id.len() + value_json.len();
        if !field_id_ok(field_id)
            || self.dependencies.iter().any(|(f, _)| f == field_id)
            || bytes > MAX_DEPENDENCY_BYTES
        {
            return Err(QueryError::Dependencies);
        }
        self.dependencies
            .push((field_id.to_owned(), value_json.to_owned()));
        self.dependency_bytes = bytes;
        Ok(self)
    }

    /// Sets the search text.
    pub fn search(mut self, search: &str) -> Result<Self, QueryError> {
        if search.chars().count() > MAX_SEARCH_CHARS || !plain(search) {
            return Err(QueryError::Search);
        }
        search.clone_into(&mut self.search);
        Ok(self)
    }

    /// Asks for the page after `cursor` (a cursor an earlier page returned).
    pub fn cursor(mut self, cursor: &str) -> Result<Self, QueryError> {
        if !cursor_ok(cursor) {
            return Err(QueryError::Cursor);
        }
        cursor.clone_into(&mut self.cursor);
        Ok(self)
    }

    /// Binds the scope and generations the broker derived (never values from the plugin).
    pub fn scope(mut self, scope: CallbackScope) -> Self {
        self.scope = scope;
        self
    }

    /// The field asked about.
    pub fn field_id(&self) -> &str {
        &self.field_id
    }

    /// How many choices fit on the page.
    pub fn page_size(&self) -> u16 {
        self.page_size
    }

    /// The wire request, bound to the release the worker was launched from.
    pub(crate) fn to_wire(&self, release_digest: [u8; 32]) -> proto::ConfigCallbackRequest {
        let (scope, schema_digest, policy_generation, development_epoch) = wire_scope(&self.scope);
        proto::ConfigCallbackRequest {
            kind: proto::CallbackKind::Options as i32,
            release_digest: release_digest.to_vec(),
            schema_digest,
            scope,
            policy_generation,
            development_epoch,
            field_id: self.field_id.clone(),
            dependencies: wire_pairs(&self.dependencies),
            candidate_json: String::new(),
            search: self.search.clone(),
            cursor: self.cursor.clone(),
            page_size: u32::from(self.page_size),
            candidate_values: Vec::new(),
        }
    }
}

fn wire_pairs(pairs: &[(String, String)]) -> Vec<proto::Dependency> {
    pairs
        .iter()
        .map(|(f, v)| proto::Dependency {
            field_id: f.clone(),
            value_json: v.clone(),
        })
        .collect()
}

fn wire_scope(s: &CallbackScope) -> (Option<proto::DerivedScope>, Vec<u8>, u64, u64) {
    let id = |v: Option<[u8; 16]>| v.map(|b| b.to_vec()).unwrap_or_default();
    (
        Some(proto::DerivedScope {
            authority: s.authority,
            tenant_id: id(s.tenant_id),
            namespace_id: id(s.namespace_id),
            bucket_id: id(s.bucket_id),
        }),
        s.schema_digest.map(|d| d.to_vec()).unwrap_or_default(),
        s.policy_generation,
        s.development_epoch,
    )
}

/// A bounded `config.validate` query: the candidate's field values and the declared dependency values, each as JSON
/// text. Built only within the bounds, so the broker never sends one outside them; [`ValidateQuery::new`] takes the
/// first candidate value, so a query never validates nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateQuery {
    values: Vec<(String, String)>,
    value_bytes: usize,
    dependencies: Vec<(String, String)>,
    dependency_bytes: usize,
    scope: CallbackScope,
}

impl ValidateQuery {
    /// A query validating a candidate that holds `field_id` = `value_json`.
    pub fn new(field_id: &str, value_json: &str) -> Result<ValidateQuery, QueryError> {
        ValidateQuery {
            values: Vec::new(),
            value_bytes: 0,
            dependencies: Vec::new(),
            dependency_bytes: 0,
            scope: CallbackScope::default(),
        }
        .value(field_id, value_json)
    }

    /// Adds one more candidate field value.
    pub fn value(mut self, field_id: &str, value_json: &str) -> Result<Self, QueryError> {
        let bytes = self.value_bytes + field_id.len() + value_json.len();
        if !field_id_ok(field_id)
            || value_json.is_empty()
            || self.values.len() >= MAX_CANDIDATE_VALUES
            || self.values.iter().any(|(f, _)| f == field_id)
            || self.dependencies.iter().any(|(f, _)| f == field_id)
            || bytes > MAX_CANDIDATE_BYTES
        {
            return Err(QueryError::Candidate);
        }
        self.values
            .push((field_id.to_owned(), value_json.to_owned()));
        self.value_bytes = bytes;
        Ok(self)
    }

    /// Adds a declared dependency field with its draft value as JSON text (never a candidate field).
    pub fn dependency(mut self, field_id: &str, value_json: &str) -> Result<Self, QueryError> {
        let bytes = self.dependency_bytes + field_id.len() + value_json.len();
        if !field_id_ok(field_id)
            || self.dependencies.iter().any(|(f, _)| f == field_id)
            || self.values.iter().any(|(f, _)| f == field_id)
            || bytes > MAX_DEPENDENCY_BYTES
        {
            return Err(QueryError::Dependencies);
        }
        self.dependencies
            .push((field_id.to_owned(), value_json.to_owned()));
        self.dependency_bytes = bytes;
        Ok(self)
    }

    /// Binds the scope and generations the broker derived (never values from the plugin).
    pub fn scope(mut self, scope: CallbackScope) -> Self {
        self.scope = scope;
        self
    }

    /// The candidate's field IDs, in order.
    pub fn fields(&self) -> impl Iterator<Item = &str> {
        self.values.iter().map(|(f, _)| f.as_str())
    }

    /// The wire request, bound to the release the worker was launched from.
    pub(crate) fn to_wire(&self, release_digest: [u8; 32]) -> proto::ConfigCallbackRequest {
        let (scope, schema_digest, policy_generation, development_epoch) = wire_scope(&self.scope);
        proto::ConfigCallbackRequest {
            kind: proto::CallbackKind::Validate as i32,
            release_digest: release_digest.to_vec(),
            schema_digest,
            scope,
            policy_generation,
            development_epoch,
            field_id: String::new(),
            dependencies: wire_pairs(&self.dependencies),
            candidate_json: String::new(),
            search: String::new(),
            cursor: String::new(),
            page_size: 0,
            candidate_values: wire_pairs(&self.values),
        }
    }
}

/// One accepted field-scoped finding of a `config.validate` verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The field the finding is about.
    pub field_id: String,
    /// The author's code.
    pub code: String,
    /// What is wrong.
    pub message: String,
}

/// An accepted `config.validate` verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidateVerdict {
    /// The worker stated the candidate valid, with no finding.
    Valid,
    /// The worker stated the candidate invalid, with these findings in its order (1 to [`MAX_FIELD_ERRORS`]).
    Invalid(Vec<Finding>),
}

fn code_ok(s: &str) -> bool {
    (1..=MAX_FINDING_CODE_BYTES).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// The verdict an `INVOKE_RESULT` answers a `config.validate` query with, or why it is refused (fail closed: a missing,
/// unknown or contradictory verdict, an answer of another kind and every finding out of bounds are an error, never
/// [`ValidateVerdict::Valid`]).
pub(crate) fn accept_verdict(
    r: &InvokeResultView<'_>,
    body: &[u8],
) -> Result<ValidateVerdict, ExtError> {
    let view: ConfigCallbackView<'_> = match r.outcome.and_then(|o| o.result) {
        Some(ResultView::ConfigCallback(v)) => v,
        // SEAM-16 INV-EXT-47: an author error, a hook answer or no answer is an unavailable validator, never valid
        Some(_) | None => return Err(ExtError::HookError),
    };
    // an options page in a verdict is an answer of the other kind
    if body.len() > MAX_OUTPUT_BYTES
        || view.options != 0
        || !view.next_cursor.is_empty()
        || view.options_revision != 0
    {
        return Err(ExtError::HookError);
    }
    let valid = proto::Verdict::Valid as i32;
    let invalid = proto::Verdict::Invalid as i32;
    match (view.verdict, view.field_errors) {
        (v, 0) if v == valid => return Ok(ValidateVerdict::Valid),
        (v, 1..=MAX_FIELD_ERRORS) if v == invalid => {}
        // SEAM-16 INV-EXT-47: no verdict, an unknown verdict, "valid" with findings, "invalid" with none or too many
        // are never accepted (SEAM-17 §3.16.6 step 8, "never accept")
        _ => return Err(ExtError::HookError),
    }
    let mut findings = Vec::with_capacity(view.field_errors);
    let mut bad = false;
    recv::read_config_field_errors(body, |e| {
        let ok = field_id_ok(e.field_id)
            && code_ok(e.code)
            && (1..=MAX_FINDING_MESSAGE_BYTES).contains(&e.message.len())
            && plain(e.message);
        bad |= !ok;
        if ok {
            findings.push(Finding {
                field_id: e.field_id.to_owned(),
                code: e.code.to_owned(),
                message: e.message.to_owned(),
            });
        }
    })
    .map_err(|_| ExtError::HookError)?;
    // the walk and the reader count the same entries; a disagreement is a reader fault, refused
    if bad || findings.len() != view.field_errors {
        return Err(ExtError::HookError);
    }
    let mut seen = BTreeSet::new();
    if !findings
        .iter()
        .all(|f| seen.insert((f.field_id.as_str(), f.code.as_str())))
    {
        return Err(ExtError::HookError);
    }
    Ok(ValidateVerdict::Invalid(findings))
}

fn cursor_ok(s: &str) -> bool {
    (1..=MAX_CURSOR_BYTES).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// One accepted choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    /// The stable wire value.
    pub value: String,
    /// The label.
    pub label: String,
    /// Whether the caller may choose it now.
    pub available: bool,
    /// Why not, when unavailable (may be empty).
    pub reason: String,
}

/// One accepted page of choices, in the worker's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptionsPage {
    /// The choices.
    pub options: Vec<Choice>,
    /// The cursor of the next page; `None` on the last page.
    pub next_cursor: Option<String>,
    /// The revision of the option set; `None` when not stated.
    pub options_revision: Option<u64>,
}

/// The page an `INVOKE_RESULT` answers a `config.options` query of `page_size` with, or why it is refused (fail closed:
/// every refusal is an error, never an empty page).
pub(crate) fn accept_page(
    r: &InvokeResultView<'_>,
    body: &[u8],
    page_size: u16,
) -> Result<OptionsPage, ExtError> {
    let view: ConfigCallbackView<'_> = match r.outcome.and_then(|o| o.result) {
        Some(ResultView::ConfigCallback(v)) => v,
        // SEAM-16 INV-EXT-47: an author error, a hook answer or no answer is an unavailable resolver (§3.22.5), never
        // a page
        Some(_) | None => return Err(ExtError::HookError),
    };
    // a verdict or a finding in a page is an answer of the other kind (config.validate)
    if body.len() > MAX_OUTPUT_BYTES
        || view.verdict != 0
        || view.field_errors != 0
        || view.options > usize::from(page_size)
        || !(view.next_cursor.is_empty() || cursor_ok(view.next_cursor))
    {
        return Err(ExtError::HookError);
    }
    let mut options = Vec::with_capacity(view.options);
    let mut bad = false;
    recv::read_config_options(body, |o| {
        let ok = (1..=MAX_VALUE_BYTES).contains(&o.value.len())
            && plain(o.value)
            && (1..=MAX_LABEL_BYTES).contains(&o.label.len())
            && plain(o.label)
            && o.reason.len() <= MAX_CHOICE_REASON_BYTES
            && plain(o.reason);
        bad |= !ok;
        if ok {
            options.push(Choice {
                value: o.value.to_owned(),
                label: o.label.to_owned(),
                available: o.available,
                reason: o.reason.to_owned(),
            });
        }
    })
    .map_err(|_| ExtError::HookError)?;
    // the walk and the reader count the same entries; a disagreement is a reader fault, refused
    if bad || options.len() != view.options {
        return Err(ExtError::HookError);
    }
    let mut seen = BTreeSet::new();
    if !options.iter().all(|c| seen.insert(c.value.as_str())) {
        return Err(ExtError::HookError);
    }
    Ok(OptionsPage {
        options,
        next_cursor: (!view.next_cursor.is_empty()).then(|| view.next_cursor.to_owned()),
        options_revision: (view.options_revision != 0).then_some(view.options_revision),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_built_only_within_its_bounds() {
        assert!(OptionsQuery::new("compression", 1).is_ok());
        assert!(OptionsQuery::new("compression", 200).is_ok());
        assert_eq!(
            OptionsQuery::new("compression", 0).err(),
            Some(QueryError::PageSize)
        );
        assert_eq!(
            OptionsQuery::new("compression", 201).err(),
            Some(QueryError::PageSize)
        );
        assert_eq!(OptionsQuery::new("", 5).err(), Some(QueryError::FieldId));
        assert_eq!(
            OptionsQuery::new(&"f".repeat(129), 5).err(),
            Some(QueryError::FieldId)
        );
        assert_eq!(
            OptionsQuery::new("a\nb", 5).err(),
            Some(QueryError::FieldId)
        );
        let q = || OptionsQuery::new("compression", 5).unwrap();
        assert!(q().search(&"é".repeat(128)).is_ok());
        assert_eq!(q().search(&"s".repeat(129)).err(), Some(QueryError::Search));
        assert_eq!(q().cursor("").err(), Some(QueryError::Cursor));
        assert_eq!(q().cursor("tab\t").err(), Some(QueryError::Cursor));
        assert_eq!(q().cursor(&"c".repeat(513)).err(), Some(QueryError::Cursor));
        let deps = q().dependency("family", "\"lossless\"").unwrap();
        assert_eq!(
            deps.clone().dependency("family", "1").err(),
            Some(QueryError::Dependencies)
        );
        assert_eq!(
            deps.dependency("big", &"x".repeat(MAX_DEPENDENCY_BYTES))
                .err(),
            Some(QueryError::Dependencies)
        );
        let w = q()
            .dependency("family", "\"lossless\"")
            .unwrap()
            .search("z")
            .unwrap()
            .to_wire([7; 32]);
        assert_eq!(w.kind, proto::CallbackKind::Options as i32);
        assert_eq!(
            (w.field_id.as_str(), w.page_size, w.search.as_str()),
            ("compression", 5, "z")
        );
        assert_eq!(w.release_digest, vec![7; 32]);
        assert_eq!(w.dependencies.len(), 1);
    }

    #[test]
    fn a_validate_query_is_built_only_within_its_bounds() {
        let q = || ValidateQuery::new("level", "5").unwrap();
        // allow: values and dependencies up to their bounds
        let mut full = q();
        for i in 1..MAX_CANDIDATE_VALUES {
            full = full.value(&format!("f{i}"), "1").unwrap();
        }
        assert_eq!(full.fields().count(), MAX_CANDIDATE_VALUES);
        assert!(
            ValidateQuery::new("big", &"x".repeat(MAX_CANDIDATE_BYTES - 3)).is_ok(),
            "exactly at the byte bound"
        );
        // deny: each bound
        assert_eq!(
            full.value("one-more", "1").err(),
            Some(QueryError::Candidate)
        );
        assert_eq!(
            ValidateQuery::new("", "1").err(),
            Some(QueryError::Candidate)
        );
        assert_eq!(
            ValidateQuery::new("level", "").err(),
            Some(QueryError::Candidate)
        );
        assert_eq!(
            ValidateQuery::new("a\tb", "1").err(),
            Some(QueryError::Candidate)
        );
        assert_eq!(
            ValidateQuery::new("big", &"x".repeat(MAX_CANDIDATE_BYTES - 2)).err(),
            Some(QueryError::Candidate)
        );
        assert_eq!(q().value("level", "6").err(), Some(QueryError::Candidate));
        // a field is a candidate value or a dependency, never both, in either order
        assert_eq!(
            q().dependency("level", "6").err(),
            Some(QueryError::Dependencies)
        );
        let d = q().dependency("family", "\"lossless\"").unwrap();
        assert_eq!(
            d.clone().value("family", "1").err(),
            Some(QueryError::Candidate)
        );
        let w = d.value("mode", "\"fast\"").unwrap().to_wire([9; 32]);
        assert_eq!(w.kind, proto::CallbackKind::Validate as i32);
        assert_eq!(w.release_digest, vec![9; 32]);
        let pairs = |v: &[proto::Dependency]| {
            v.iter()
                .map(|d| (d.field_id.clone(), d.value_json.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            pairs(&w.candidate_values),
            [
                ("level".to_owned(), "5".to_owned()),
                ("mode".to_owned(), "\"fast\"".to_owned())
            ]
        );
        assert_eq!(
            pairs(&w.dependencies),
            [("family".to_owned(), "\"lossless\"".to_owned())]
        );
        // nothing of the options kind travels with it
        assert_eq!(
            (w.field_id.as_str(), w.page_size, w.search.as_str()),
            ("", 0, "")
        );
    }
}
