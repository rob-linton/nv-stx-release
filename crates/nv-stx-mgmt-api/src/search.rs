//! Typed metadata search (SEAM-17 API-B09; SEAM-03 §3.11): `POST /v1/search`, v1 = one bucket, a `KeyPrefix` filter.
//!
//! The agent forwards the request to the CP-019 broker over `storage.broker.local` (SEAM-03 OD-MD-09) with the
//! session's principal. The namespace named here is the caller's selection, never authority: the broker admits it only
//! through that principal's `Active` membership, then `s3:ListBucket` on the bucket. Every scope, bucket or
//! authorization miss is one concealed 404.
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

/// One page, in key order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchPageView {
    /// The hits.
    pub hits: Vec<SearchHitView>,
    /// The cursor for the next page, or `null` on the last one.
    pub next_cursor: Option<String>,
    /// An indexed (`content_type`) search's index watermark: what the hits reflect. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark: Option<SearchWatermarkView>,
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
        assert!(
            serde_json::from_str::<SearchRequest>(
                r#"{"tenant_id":"t","namespace_id":"n","bucket":"b","scope":"x"}"#
            )
            .is_err()
        );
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
        };
        let text = serde_json::to_string(&w).unwrap();
        assert_eq!(
            text,
            r#"{"hits":[],"next_cursor":null,"watermark":{"snapshot_ts":"9","frontier":["3"]}}"#
        );
        assert_eq!(serde_json::from_str::<SearchPageView>(&text).unwrap(), w);
    }
}
