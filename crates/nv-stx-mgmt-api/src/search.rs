//! Typed metadata search (SEAM-17 API-B09; SEAM-03 §3.11): `POST /v1/search`, v1 = one bucket, a `KeyPrefix` filter.
//!
//! The agent forwards the request to the CP-019 broker over `storage.broker.local` (SEAM-03 OD-MD-09) with the
//! session's principal. The namespace named here is the caller's selection, never authority: the broker admits it only
//! through that principal's `Active` membership, then `s3:ListBucket` on the bucket. Every scope, bucket or
//! authorization miss is one concealed 404.
//!
//! S4.2 slice f: `want_count` and `facets` ask for the count and the facets of the hits the caller may read; the
//! broker rechecks `s3:GetObject` on every hit, and a hit the caller may not read is never returned, counted or
//! faceted (SEAM-03 INV-MD-29).
//!
//! S4.2 slice h: `size` asks for the objects whose size is in an inclusive range, through the built-in `size` index,
//! in (size, key) order; its bounds are decimal strings like every other u64 on this API.
//!
//! The request refuses unknown members. The page is a response view and tolerates them when read, so a newer agent's
//! additions never break an older `nv-stxctl`. A cursor travels as lowercase hex of the sealed token's bytes.

use serde::{Deserialize, Serialize};

/// `POST /v1/search`.
pub const SEARCH_PATH: &str = "/v1/search";
/// The largest page (SEAM-03 §3.11).
pub const PAGE_SIZE_MAX: u16 = 1000;
/// The page size when the request names none.
pub const PAGE_SIZE_DEFAULT: u16 = 100;
/// The facet fields a request may name at most.
pub const FACETS_MAX: usize = 4;
/// The one facet field v1 serves.
pub const FACET_CONTENT_TYPE: &str = "content_type";

/// The search request, v1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    /// The tenant of the namespace, in its SEAM-02 text form.
    pub tenant_id: String,
    /// The namespace to search, in its SEAM-02 text form.
    pub namespace_id: String,
    /// The bucket name.
    pub bucket: String,
    /// Keys starting with these bytes (UTF-8); empty is every key.
    #[serde(default)]
    pub key_prefix: String,
    /// 1..=1000 hits per page; [`PAGE_SIZE_DEFAULT`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<u16>,
    /// The previous page's `next_cursor`; absent for the first page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Only objects of exactly this content type (1..=1,024 bytes), through the bucket's built-in `content_type`
    /// index; answered only when that index is `Ready` (otherwise 503 `MD_INDEX_NOT_READY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Ask for the count of the hits the caller may read, from this page's start.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub want_count: bool,
    /// Facet fields, at most [`FACETS_MAX`], each named once; v1 serves [`FACET_CONTENT_TYPE`] only (any other is a
    /// `ERR_FEATURE_DISABLED` problem).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facets: Vec<String>,
    /// S4.2 (h): only objects whose size is in this inclusive range, through the bucket's built-in `size` index, in
    /// (size, key) order; answered only when that index is `Ready` (otherwise 503 `MD_INDEX_NOT_READY`). Never
    /// together with `content_type` (`ERR_FEATURE_DISABLED`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<SizeFilter>,
}

/// The `size` filter of a [`SearchRequest`]: inclusive bounds in bytes, as canonical decimal strings (no sign, no
/// leading zero, at most `u64::MAX`). At least one bound; `min` ≤ `max` when both are given.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SizeFilter {
    /// The smallest size, inclusive; absent is 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<String>,
    /// The largest size, inclusive; absent is unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<String>,
}

/// A size bound in [`SizeFilter`] form as a `u64`, or `None` when it is not canonical decimal (a sign, a leading
/// zero, an empty string, anything past `u64::MAX`).
#[must_use]
pub fn size_bound(s: &str) -> Option<u64> {
    let canonical =
        matches!(s.as_bytes(), [b'0'] | [b'1'..=b'9', ..]) && s.bytes().all(|c| c.is_ascii_digit());
    if !canonical {
        return None;
    }
    s.parse().ok()
}

/// One hit: an object whose key starts with the prefix (delete markers are not hits).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHitView {
    /// The object key.
    pub key: String,
    /// The object's size in bytes, as a decimal string.
    pub size_bytes: String,
    /// The S3 ETag, quotes included.
    pub etag: String,
    /// The last-modified time, milliseconds since the Unix epoch.
    pub last_modified_ms: u64,
}

/// The count of the hits the caller may read, from the page's start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchCountView {
    /// The hits counted.
    pub value: u64,
    /// False when the search budget ended the count early.
    pub exact: bool,
}

/// One facet value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchFacetValueView {
    /// The value (UTF-8).
    pub value: String,
    /// The readable hits carrying it.
    pub count: u64,
}

/// One facet over the hits the caller may read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchFacetView {
    /// The field, as requested.
    pub field: String,
    /// At most 100 values, most frequent first, ties by value.
    pub values: Vec<SearchFacetValueView>,
    /// False when the search budget ended the scan early or more than 100 values were seen.
    pub exact: bool,
}

/// One page, in key order ((size, key) order for a `size` search). A hit the caller may not read is never a hit, and never counted or faceted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchPageView {
    /// The hits.
    pub hits: Vec<SearchHitView>,
    /// The cursor for the next page, or `null` on the last one.
    pub next_cursor: Option<String>,
    /// An indexed (`content_type` or `size`) search's index watermark: what the hits reflect. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark: Option<SearchWatermarkView>,
    /// The count, present exactly when the request set `want_count`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<SearchCountView>,
    /// One facet per requested field, in the request's order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facets: Vec<SearchFacetView>,
}

/// The index watermark of an indexed page (SEAM-03 §3.11 `IndexWatermark`): every committed change up to the outbox
/// position `frontier` (the last commit order per partition) is reflected, as of the metadata timestamp `snapshot_ts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchWatermarkView {
    /// The metadata timestamp, as a decimal string.
    pub snapshot_ts: String,
    /// The last outbox commit order reflected, per partition, as decimal strings.
    pub frontier: Vec<String>,
}

/// Lowercase hex of `b`.
#[must_use]
pub fn cursor_text(b: &[u8]) -> String {
    use core::fmt::Write as _;
    b.iter().fold(
        String::with_capacity(b.len().saturating_mul(2)),
        |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        },
    )
}

/// The bytes of a cursor in [`cursor_text`] form, or `None` when it is not even-length lowercase hex.
#[must_use]
pub fn cursor_bytes(s: &str) -> Option<Vec<u8>> {
    // lowercase only: `from_str_radix` alone would also take uppercase and a sign
    if !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|p| {
            core::str::from_utf8(p)
                .ok()
                .and_then(|t| u8::from_str_radix(t, 16).ok())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_request_refuses_unknown_members_and_takes_its_defaults() {
        let r: SearchRequest =
            serde_json::from_str(r#"{"tenant_id":"t","namespace_id":"n","bucket":"photos"}"#)
                .unwrap();
        assert_eq!(r.key_prefix, "");
        assert_eq!(r.page_size, None);
        assert!(!r.want_count && r.facets.is_empty());
        // the new members round trip, and a request without them serializes as before
        let c: SearchRequest = serde_json::from_str(
            r#"{"tenant_id":"t","namespace_id":"n","bucket":"photos","want_count":true,"facets":["content_type"]}"#,
        )
        .unwrap();
        assert!(c.want_count);
        assert_eq!(c.facets, ["content_type"]);
        assert_eq!(
            serde_json::from_str::<SearchRequest>(&serde_json::to_string(&c).unwrap()).unwrap(),
            c
        );
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"tenant_id":"t","namespace_id":"n","bucket":"photos","key_prefix":""}"#
        );
        assert!(
            serde_json::from_str::<SearchRequest>(
                r#"{"tenant_id":"t","namespace_id":"n","bucket":"b","scope":"x"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn the_size_filter_round_trips_and_its_bounds_are_canonical_decimal() {
        let r: SearchRequest = serde_json::from_str(
            r#"{"tenant_id":"t","namespace_id":"n","bucket":"photos","size":{"min":"1048576","max":"67108864"}}"#,
        )
        .unwrap();
        let s = r.size.clone().unwrap();
        assert_eq!(
            (s.min.as_deref(), s.max.as_deref()),
            (Some("1048576"), Some("67108864"))
        );
        assert_eq!(
            serde_json::from_str::<SearchRequest>(&serde_json::to_string(&r).unwrap()).unwrap(),
            r
        );
        let only_max: SearchRequest = serde_json::from_str(
            r#"{"tenant_id":"t","namespace_id":"n","bucket":"b","size":{"max":"0"}}"#,
        )
        .unwrap();
        assert_eq!(only_max.size.unwrap().min, None);
        // the filter refuses unknown members and numbers (bounds are strings)
        for bad in [
            r#"{"tenant_id":"t","namespace_id":"n","bucket":"b","size":{"lo":"1"}}"#,
            r#"{"tenant_id":"t","namespace_id":"n","bucket":"b","size":{"min":1}}"#,
        ] {
            assert!(serde_json::from_str::<SearchRequest>(bad).is_err(), "{bad}");
        }
        assert_eq!(size_bound("0"), Some(0));
        assert_eq!(size_bound("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1e3",
            "0x10",
            "18446744073709551616",
        ] {
            assert_eq!(size_bound(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_cursor_round_trips_as_lowercase_hex_only() {
        let b = vec![0x00, 0x7f, 0xab, 0xff];
        assert_eq!(cursor_text(&b), "007fabff");
        assert_eq!(cursor_bytes("007fabff").unwrap(), b);
        assert!(cursor_bytes("007FABFF").is_none());
        assert!(cursor_bytes("abc").is_none());
        assert!(cursor_bytes("zz").is_none());
    }

    #[test]
    fn the_page_wire_form() {
        let p = SearchPageView {
            hits: vec![SearchHitView {
                key: "a/1".into(),
                size_bytes: "7".into(),
                etag: "\"e\"".into(),
                last_modified_ms: 5,
            }],
            next_cursor: None,
            watermark: None,
            count: None,
            facets: vec![],
        };
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"hits":[{"key":"a/1","size_bytes":"7","etag":"\"e\"","last_modified_ms":5}],"next_cursor":null}"#
        );
        // an indexed page carries its watermark; an older reader's view without the member still reads it
        let w = SearchPageView {
            hits: vec![],
            next_cursor: None,
            watermark: Some(SearchWatermarkView {
                snapshot_ts: "9".into(),
                frontier: vec!["3".into()],
            }),
            count: None,
            facets: vec![],
        };
        let text = serde_json::to_string(&w).unwrap();
        assert_eq!(
            text,
            r#"{"hits":[],"next_cursor":null,"watermark":{"snapshot_ts":"9","frontier":["3"]}}"#
        );
        assert_eq!(serde_json::from_str::<SearchPageView>(&text).unwrap(), w);
        // with a count and a facet; an older page without them still reads
        let q = SearchPageView {
            hits: vec![],
            next_cursor: None,
            watermark: None,
            count: Some(SearchCountView {
                value: 3,
                exact: true,
            }),
            facets: vec![SearchFacetView {
                field: "content_type".into(),
                values: vec![SearchFacetValueView {
                    value: "image/jpeg".into(),
                    count: 3,
                }],
                exact: false,
            }],
        };
        let text = serde_json::to_string(&q).unwrap();
        assert_eq!(
            text,
            r#"{"hits":[],"next_cursor":null,"count":{"value":3,"exact":true},"facets":[{"field":"content_type","values":[{"value":"image/jpeg","count":3}],"exact":false}]}"#
        );
        assert_eq!(serde_json::from_str::<SearchPageView>(&text).unwrap(), q);
        let old: SearchPageView =
            serde_json::from_str(r#"{"hits":[],"next_cursor":null}"#).unwrap();
        assert!(old.count.is_none() && old.facets.is_empty() && old.watermark.is_none());
    }
}
