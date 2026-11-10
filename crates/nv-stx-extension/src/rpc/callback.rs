//! Configuration callbacks, broker side (SEAM-16 §3.22.5, SEAM-17 §3.16.7; WP-D2-02 task 3): the bounded
//! `config.options` query the broker sends over `nvwk/1` and the checked page it accepts back.
//!
//! The broker derives every scope and generation field of the query; nothing comes from plugin context. The worker's
//! answer is untrusted: a page is accepted only if it is a `ConfigCallbackResponse` within the bounds below and within
//! the query's `page_size`. Anything else (an author error, a decision, an empty result, a page out of bounds, a
//! timeout, a crash) is an error, which the management route reports as an unavailable resolver
//! (`dependency_unavailable`, `MGT_VALIDATION_UNAVAILABLE`), never as an empty list (SEAM-16 §3.22.5 "A missing resolver
//! returns an explicit unavailable result"). The callback is side-effect free: it gets the query alone, no host handle
//! (INV-EXT-47).
//!
//! [DESIGN] interim (WP-D2-02 task 3): the per-item bounds are this slice's; `page_size`, the 2 s wall time and the
//! 256 KiB output are SEAM-17 §3.16.7's. The SDK checks the same bounds before sending
//! (`nv-stx-plugin-sdk::options`), and a test holds the two sets equal.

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
    /// The dependencies exceed [`MAX_DEPENDENCY_BYTES`], or one names an invalid or repeated field.
    Dependencies,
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
        let id = |v: Option<[u8; 16]>| v.map(|b| b.to_vec()).unwrap_or_default();
        proto::ConfigCallbackRequest {
            kind: proto::CallbackKind::Options as i32,
            release_digest: release_digest.to_vec(),
            schema_digest: self
                .scope
                .schema_digest
                .map(|d| d.to_vec())
                .unwrap_or_default(),
            scope: Some(proto::DerivedScope {
                authority: self.scope.authority,
                tenant_id: id(self.scope.tenant_id),
                namespace_id: id(self.scope.namespace_id),
                bucket_id: id(self.scope.bucket_id),
            }),
            policy_generation: self.scope.policy_generation,
            development_epoch: self.scope.development_epoch,
            field_id: self.field_id.clone(),
            dependencies: self
                .dependencies
                .iter()
                .map(|(f, v)| proto::Dependency {
                    field_id: f.clone(),
                    value_json: v.clone(),
                })
                .collect(),
            candidate_json: String::new(),
            search: self.search.clone(),
            cursor: self.cursor.clone(),
            page_size: u32::from(self.page_size),
        }
    }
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
    if body.len() > MAX_OUTPUT_BYTES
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
}
