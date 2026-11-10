//! What a `config.options` configuration callback sees and returns (SEAM-16 §3.22.5, SEAM-17 §3.16.7; WP-D2-02
//! task 3).
//!
//! A choice callback resolves one page of scoped dynamic choices for one configuration field, for example the
//! profiles a bucket binding may select. It is side-effect free: it sees the broker's query and nothing else, holds no
//! host handle, and cannot mutate configuration, grant a permission or reach the network (SEAM-16 INV-EXT-47). The
//! broker derives the scope; the callback never chooses it.
//!
//! ```text
//! use nv_stx_plugin_sdk::prelude::*;
//!
//! #[callback("config.options")]
//! fn choices(q: &OptionsQuery) -> Result<OptionsPage, Reason> {
//!     match q.field_id() {
//!         "compression" => Ok(OptionsPage::new([
//!             Choice::new("zstd", "Zstandard"),
//!             Choice::new("lz4", "LZ4").unavailable("not qualified on this card"),
//!         ])),
//!         _ => Err(Reason::new("no dynamic choices for this field")),
//!     }
//! }
//! ```
//!
//! [DESIGN] interim (WP-D2-02 task 3): the bounds below are checked when the page is converted for the wire, so a page
//! outside them never leaves the worker as a page: it becomes a typed author error, which the broker reads as an
//! unavailable resolver, never as an empty list. The broker checks the same bounds again (`nv-stx-extension`
//! `rpc::callback`). Values are strings (the stable wire value of a string-valued field); typed values arrive with the
//! PCFG engine's option types.

use std::collections::BTreeSet;

use nv_stx_plugin_sdk_rt::proto;

use crate::decision::Reason;

/// At most this many choices on one page, and the largest `page_size` a query carries (SEAM-17 §3.16.7).
pub const MAX_PAGE_SIZE: u16 = 200;
/// A choice's value is 1 to this many bytes, without control characters.
pub const MAX_VALUE_BYTES: usize = 256;
/// A choice's label is 1 to this many bytes, without control characters.
pub const MAX_LABEL_BYTES: usize = 256;
/// Why a choice is unavailable, at most this many bytes, without control characters.
pub const MAX_CHOICE_REASON_BYTES: usize = 256;
/// A next-page cursor is at most this many bytes of printable ASCII.
pub const MAX_CURSOR_BYTES: usize = 512;
/// The strings of a whole page, with a fixed 16 bytes per choice for its framing, fit in this many bytes, so the
/// answer fits one `nvwk/1` control body (64 KiB, SEAM-16 §3.12.3) inside SEAM-17's 256 KiB output budget.
pub const MAX_PAGE_BYTES: usize = 60 * 1024;

/// The broker's query: which field, the declared dependency values of the draft, an optional search text, the cursor
/// of the page asked for and how many choices fit on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptionsQuery {
    field_id: String,
    dependencies: Vec<(String, String)>,
    search: Option<String>,
    cursor: Option<String>,
    page_size: u16,
}

impl OptionsQuery {
    /// A query for `field_id`'s first page of at most `page_size` choices (capped at [`MAX_PAGE_SIZE`]). The runtime
    /// builds queries from `INVOKE`; authors' unit tests build them here.
    pub fn new(field_id: &str, page_size: u16) -> OptionsQuery {
        OptionsQuery {
            field_id: field_id.to_owned(),
            dependencies: Vec::new(),
            search: None,
            cursor: None,
            page_size: page_size.min(MAX_PAGE_SIZE),
        }
    }

    /// The same query with a declared dependency field and its draft value as JSON text.
    pub fn with_dependency(mut self, field_id: &str, value_json: &str) -> OptionsQuery {
        self.dependencies
            .push((field_id.to_owned(), value_json.to_owned()));
        self
    }

    /// The same query with a search text.
    pub fn with_search(mut self, search: &str) -> OptionsQuery {
        self.search = Some(search.to_owned());
        self
    }

    /// The same query asking for the page after `cursor`.
    pub fn with_cursor(mut self, cursor: &str) -> OptionsQuery {
        self.cursor = Some(cursor.to_owned());
        self
    }

    pub(crate) fn from_wire(r: &proto::ConfigCallbackRequest) -> OptionsQuery {
        let non_empty = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        OptionsQuery {
            field_id: r.field_id.clone(),
            dependencies: r
                .dependencies
                .iter()
                .map(|d| (d.field_id.clone(), d.value_json.clone()))
                .collect(),
            search: non_empty(&r.search),
            cursor: non_empty(&r.cursor),
            // a page size the broker sent out of range never widens the page: 0 asks for no choice at all
            page_size: u16::try_from(r.page_size.min(u32::from(MAX_PAGE_SIZE)))
                .unwrap_or(MAX_PAGE_SIZE),
        }
    }

    /// The field whose choices are asked for.
    pub fn field_id(&self) -> &str {
        &self.field_id
    }

    /// The draft value of a declared dependency field, as JSON text; `None` if the query does not carry it.
    pub fn dependency(&self, field_id: &str) -> Option<&str> {
        self.dependencies
            .iter()
            .find(|(f, _)| f == field_id)
            .map(|(_, v)| v.as_str())
    }

    /// The search text, if any.
    pub fn search(&self) -> Option<&str> {
        self.search.as_deref()
    }

    /// The cursor of the page asked for; `None` asks for the first page.
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    /// How many choices fit on the page.
    pub fn page_size(&self) -> u16 {
        self.page_size
    }
}

/// One choice: its stable wire value and label, and whether the caller may choose it now (with why not).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    value: String,
    label: String,
    unavailable: Option<String>,
}

impl Choice {
    /// An available choice.
    pub fn new(value: impl Into<String>, label: impl Into<String>) -> Choice {
        Choice {
            value: value.into(),
            label: label.into(),
            unavailable: None,
        }
    }

    /// The same choice, shown but not choosable now, with why.
    pub fn unavailable(mut self, why: &str) -> Choice {
        self.unavailable = Some(why.to_owned());
        self
    }

    /// The stable wire value.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The label.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Whether the caller may choose it now.
    pub fn is_available(&self) -> bool {
        self.unavailable.is_none()
    }

    /// Why it is unavailable, if it is.
    pub fn reason(&self) -> Option<&str> {
        self.unavailable.as_deref()
    }
}

/// One page of choices, in order, with the cursor of the next page and the revision of the option set, if any.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptionsPage {
    choices: Vec<Choice>,
    next_cursor: Option<String>,
    revision: Option<u64>,
}

impl OptionsPage {
    /// A page holding these choices, in order (possibly none: the field has no choice in this scope now).
    pub fn new(choices: impl IntoIterator<Item = Choice>) -> OptionsPage {
        OptionsPage {
            choices: choices.into_iter().collect(),
            next_cursor: None,
            revision: None,
        }
    }

    /// The same page, with more choices after it at `cursor`.
    pub fn next_cursor(mut self, cursor: impl Into<String>) -> OptionsPage {
        self.next_cursor = Some(cursor.into());
        self
    }

    /// The same page, stating the revision of the option set it was cut from (1 or more).
    pub fn revision(mut self, revision: u64) -> OptionsPage {
        self.revision = Some(revision);
        self
    }

    /// The choices, in order.
    pub fn choices(&self) -> &[Choice] {
        &self.choices
    }

    /// Checks the page against the query and the SDK's bounds. Authors' unit tests may call it; the runtime calls it
    /// before anything is sent.
    pub fn check(&self, q: &OptionsQuery) -> Result<(), Reason> {
        if self.choices.len() > usize::from(q.page_size()) {
            return Err(Reason::new(&format!(
                "{} choices, the page holds at most {}",
                self.choices.len(),
                q.page_size()
            )));
        }
        let mut values = BTreeSet::new();
        let mut total = 0usize;
        for c in &self.choices {
            if !bounded_text(&c.value, 1, MAX_VALUE_BYTES) {
                return Err(Reason::new(
                    "a value is 1-256 bytes without control characters",
                ));
            }
            if !values.insert(c.value.as_str()) {
                return Err(Reason::new(&format!(
                    "the value {:?} is offered twice",
                    c.value
                )));
            }
            if !bounded_text(&c.label, 1, MAX_LABEL_BYTES) {
                return Err(Reason::new(&format!(
                    "the label of {:?} is not 1-256 bytes without control characters",
                    c.value
                )));
            }
            let why = c.unavailable.as_deref().unwrap_or("");
            if !bounded_text(why, 0, MAX_CHOICE_REASON_BYTES) {
                return Err(Reason::new(&format!(
                    "the reason of {:?} is not at most 256 bytes without control characters",
                    c.value
                )));
            }
            total += c.value.len() + c.label.len() + why.len() + 16;
        }
        if let Some(cursor) = &self.next_cursor {
            if cursor.is_empty()
                || cursor.len() > MAX_CURSOR_BYTES
                || !cursor.bytes().all(|b| (0x20..=0x7E).contains(&b))
            {
                return Err(Reason::new(
                    "a next cursor is 1-512 bytes of printable ASCII",
                ));
            }
            total += cursor.len();
        }
        if self.revision == Some(0) {
            return Err(Reason::new("an option-set revision starts at 1"));
        }
        if total > MAX_PAGE_BYTES {
            return Err(Reason::new(&format!(
                "the page is {total} bytes, at most {MAX_PAGE_BYTES}"
            )));
        }
        Ok(())
    }

    /// The wire form (`HookResult.config_callback`): a checked page, or a typed author error for a page outside the
    /// bounds.
    pub(crate) fn to_wire(&self, q: &OptionsQuery) -> proto::hook_result::Result {
        use proto::hook_result::Result as R;
        if let Err(why) = self.check(q) {
            return R::Error(proto::WorkerError {
                code: String::new(),
                detail: Reason::new(&format!("options page refused: {}", why.as_str()))
                    .as_str()
                    .to_owned(),
            });
        }
        R::ConfigCallback(proto::ConfigCallbackResponse {
            options: self
                .choices
                .iter()
                .map(|c| proto::OptionItem {
                    value: c.value.clone(),
                    label: c.label.clone(),
                    available: c.is_available(),
                    reason: c.unavailable.clone().unwrap_or_default(),
                })
                .collect(),
            next_cursor: self.next_cursor.clone().unwrap_or_default(),
            options_revision: self.revision.unwrap_or(0),
            // a page states no verdict and no finding (those are config.validate's)
            field_errors: Vec::new(),
            verdict: 0,
        })
    }
}

/// `min..=max` bytes with no control character (the text is shown to an administrator, never interpreted).
fn bounded_text(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && !s.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(n: u16) -> OptionsQuery {
        OptionsQuery::new("compression", n)
    }

    #[test]
    fn a_page_within_the_bounds_goes_out_in_order() {
        let p = OptionsPage::new([
            Choice::new("zstd", "Zstandard"),
            Choice::new("lz4", "LZ4").unavailable("not qualified"),
        ])
        .next_cursor("p2")
        .revision(3);
        assert_eq!(p.check(&q(2)), Ok(()));
        let proto::hook_result::Result::ConfigCallback(r) = p.to_wire(&q(2)) else {
            panic!("a page");
        };
        let got: Vec<_> = r
            .options
            .iter()
            .map(|o| {
                (
                    o.value.as_str(),
                    o.label.as_str(),
                    o.available,
                    o.reason.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("zstd", "Zstandard", true, ""),
                ("lz4", "LZ4", false, "not qualified")
            ]
        );
        assert_eq!((r.next_cursor.as_str(), r.options_revision), ("p2", 3));
        // an empty page is a page: the field has no choice in this scope now
        assert!(matches!(
            OptionsPage::new([]).to_wire(&q(1)),
            proto::hook_result::Result::ConfigCallback(r) if r.options.is_empty()
        ));
    }

    #[test]
    fn a_page_outside_the_bounds_never_leaves_as_a_page() {
        let one = || Choice::new("a", "A");
        let refused = [
            (OptionsPage::new([one(), Choice::new("b", "B")]), q(1)),
            (OptionsPage::new([one(), one()]), q(5)),
            (OptionsPage::new([Choice::new("", "empty")]), q(5)),
            (
                OptionsPage::new([Choice::new("x".repeat(257), "long")]),
                q(5),
            ),
            (OptionsPage::new([Choice::new("a\u{7}", "bell")]), q(5)),
            (OptionsPage::new([Choice::new("a", "")]), q(5)),
            (OptionsPage::new([Choice::new("a", "line\nbreak")]), q(5)),
            (
                OptionsPage::new([one().unavailable(&"r".repeat(257))]),
                q(5),
            ),
            (OptionsPage::new([one()]).next_cursor(""), q(5)),
            (OptionsPage::new([one()]).next_cursor("tab\there"), q(5)),
            (OptionsPage::new([one()]).next_cursor("c".repeat(513)), q(5)),
            (OptionsPage::new([one()]).revision(0), q(5)),
            (
                OptionsPage::new(
                    (0..200).map(|i| Choice::new(format!("{i:0>256}"), "l".repeat(256))),
                ),
                q(200),
            ),
        ];
        for (page, query) in refused {
            assert!(page.check(&query).is_err(), "{page:?}");
            assert!(
                matches!(page.to_wire(&query), proto::hook_result::Result::Error(e)
                    if e.detail.starts_with("options page refused") && e.detail.len() <= 256),
                "{page:?}"
            );
        }
    }

    #[test]
    fn a_query_from_the_wire_never_widens_the_page() {
        let wire = |page_size| proto::ConfigCallbackRequest {
            kind: proto::CallbackKind::Options as i32,
            field_id: "compression".to_owned(),
            dependencies: vec![proto::Dependency {
                field_id: "family".to_owned(),
                value_json: "\"lossless\"".to_owned(),
            }],
            search: "z".to_owned(),
            page_size,
            ..Default::default()
        };
        let a = OptionsQuery::from_wire(&wire(1_000_000));
        assert_eq!(a.page_size(), MAX_PAGE_SIZE);
        assert_eq!(a.dependency("family"), Some("\"lossless\""));
        assert_eq!(a.dependency("other"), None);
        assert_eq!((a.search(), a.cursor()), (Some("z"), None));
        assert_eq!(OptionsQuery::from_wire(&wire(0)).page_size(), 0);
        assert_eq!(OptionsQuery::new("f", 900).page_size(), MAX_PAGE_SIZE);
    }
}
