//! CP-021's GET (200 and 206) and HEAD success renders (SEAM-07 §3.11, multipart plan row C; the shapes agreed with
//! lane nv-stx7's HEAD/Range lb work). Oracle: RFC 9110 §14.4 `Content-Range` (`bytes first-last/complete-length`) and
//! §15.3.7 (206), written here as literals, never derived from the renderer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroU64;

use nv_stx_cp_021_s3::adapter::Cp021Adapter;
use nv_stx_s3::adapter::{ContentRange, S3ProtocolAdapter, S3Response, SuccessOutcome};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::RequestId;

fn adapter() -> Cp021Adapter {
    Cp021Adapter::new(ArtifactDigest([7u8; 32]), NonZeroU64::new(3).unwrap())
}

fn rid() -> RequestId {
    RequestId::from_bytes([0x5a; 16]).unwrap()
}

fn header<'a>(r: &'a S3Response, name: &str) -> Vec<&'a str> {
    r.headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

fn get(range: Option<ContentRange>, body: &[u8]) -> S3Response {
    adapter().render_success(
        SuccessOutcome::GetObject {
            etag: b"\"e1\"",
            content_type: b"text/plain",
            last_modified_ms: 0,
            version_id: None,
            range,
            user_metadata: &[],
            tag_count: 0,
            body: body.to_vec(),
        },
        &rid(),
    )
}

#[test]
fn a_whole_get_is_200_with_no_content_range() {
    let r = get(None, b"0123456789");
    assert_eq!(r.status, 200);
    assert!(header(&r, "Content-Range").is_empty());
    assert_eq!(header(&r, "Accept-Ranges"), ["bytes"]);
    assert_eq!(r.body, b"0123456789");
}

#[test]
fn a_ranged_get_is_206_with_its_content_range_and_only_its_bytes() {
    // bytes 2-5 of a 10-byte object: four bytes
    let r = get(
        Some(ContentRange {
            first: 2,
            last: 5,
            total: 10,
        }),
        b"2345",
    );
    assert_eq!(r.status, 206);
    assert_eq!(header(&r, "Content-Range"), ["bytes 2-5/10"]);
    assert_eq!(header(&r, "ETag"), ["\"e1\""]);
    assert_eq!(header(&r, "Content-Type"), ["text/plain"]);
    assert_eq!(
        header(&r, "Last-Modified"),
        ["Thu, 01 Jan 1970 00:00:00 GMT"]
    );
    assert_eq!(header(&r, "Accept-Ranges"), ["bytes"]);
    assert_eq!(header(&r, "x-amz-request-id"), [rid().to_text().as_str()]);
    assert!(
        header(&r, "Content-Length").is_empty(),
        "the lb frames it from the body"
    );
    assert_eq!(r.body, b"2345");
    // the last byte alone
    let r = get(
        Some(ContentRange {
            first: 9,
            last: 9,
            total: 10,
        }),
        b"9",
    );
    assert_eq!(
        (r.status, header(&r, "Content-Range")),
        (206, vec!["bytes 9-9/10"])
    );
}

#[test]
fn a_range_that_does_not_describe_the_body_is_500_never_a_lying_206() {
    let bad = [
        // the body is one byte short
        (2, 5, 10, &b"234"[..]),
        // last beyond the object
        (2, 10, 10, &b"23456789X"[..]),
        // first after last
        (5, 2, 10, &b""[..]),
    ];
    for (first, last, total, body) in bad {
        let r = get(Some(ContentRange { first, last, total }), body);
        assert_eq!(r.status, 500, "{first}-{last}/{total}");
        assert!(header(&r, "Content-Range").is_empty());
        assert_eq!(header(&r, "x-amz-request-id"), [rid().to_text().as_str()]);
    }
}

fn streamed(range: Option<ContentRange>, content_length: u64) -> S3Response {
    adapter().render_success(
        SuccessOutcome::GetObjectHead {
            etag: b"\"e1\"",
            content_type: b"text/plain",
            last_modified_ms: 0,
            version_id: Some(b"1abc"),
            range,
            user_metadata: &[],
            tag_count: 0,
            content_length,
        },
        &rid(),
    )
}

#[test]
fn a_streamed_gets_head_is_the_gets_status_and_headers_with_its_content_length_and_no_body() {
    // whole object: 200, the object's length, no Content-Range
    let r = streamed(None, 1_073_741_824);
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty());
    assert_eq!(header(&r, "Content-Length"), ["1073741824"]);
    assert!(header(&r, "Content-Range").is_empty());
    assert_eq!(header(&r, "ETag"), ["\"e1\""]);
    assert_eq!(header(&r, "Content-Type"), ["text/plain"]);
    assert_eq!(header(&r, "x-amz-version-id"), ["1abc"]);
    assert_eq!(header(&r, "Accept-Ranges"), ["bytes"]);
    // bytes 2-5 of a 10-byte object: 206, four bytes follow
    let r = streamed(
        Some(ContentRange {
            first: 2,
            last: 5,
            total: 10,
        }),
        4,
    );
    assert_eq!(r.status, 206);
    assert!(r.body.is_empty());
    assert_eq!(header(&r, "Content-Range"), ["bytes 2-5/10"]);
    assert_eq!(header(&r, "Content-Length"), ["4"]);
    // a range that is not the bytes that follow is a 500 before any byte, never a lying 206
    let r = streamed(
        Some(ContentRange {
            first: 2,
            last: 5,
            total: 10,
        }),
        3,
    );
    assert_eq!(r.status, 500);
    assert!(header(&r, "Content-Range").is_empty());
}

#[test]
fn head_object_is_200_with_the_object_length_and_no_body() {
    let r = adapter().render_success(
        SuccessOutcome::HeadObject {
            etag: b"\"e1\"",
            content_type: b"",
            last_modified_ms: 1_000,
            version_id: Some(b"1abc"),
            user_metadata: &[],
            tag_count: 0,
            content_length: 104_857_600,
        },
        &rid(),
    );
    assert!(r.meta_headers.is_empty(), "none stored, none rendered");
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty());
    assert_eq!(header(&r, "Content-Length"), ["104857600"]);
    assert_eq!(header(&r, "ETag"), ["\"e1\""]);
    assert!(
        header(&r, "Content-Type").is_empty(),
        "none stored, none rendered"
    );
    assert_eq!(header(&r, "x-amz-version-id"), ["1abc"]);
    assert_eq!(
        header(&r, "Last-Modified"),
        ["Thu, 01 Jan 1970 00:00:01 GMT"]
    );
    assert_eq!(header(&r, "Accept-Ranges"), ["bytes"]);
    assert!(header(&r, "Content-Range").is_empty());
}

/// WP-D1-07 slice 2 part B, ALLOW: the stored user metadata comes back on GET (gathered and streamed) and HEAD as
/// `x-amz-meta-<name>: <value>`, in stored order, values byte for byte (oracle: the literals stored); DENY: an entry a
/// header cannot carry (a CR in its value) is omitted, never escaped or spliced, and counted in `x-amz-missing-meta`
/// (§3.10 Q7). Content-Type rides the version headers, unchanged.
#[test]
fn stored_user_metadata_is_rendered_on_get_and_head() {
    let stored: [(&[u8], &[u8]); 2] = [(b"camera", b"x100v"), (b"color", b"blue sky")];
    let want = vec![
        (b"x-amz-meta-camera".to_vec(), b"x100v".to_vec()),
        (b"x-amz-meta-color".to_vec(), b"blue sky".to_vec()),
    ];
    let a = adapter();
    let gathered = a.render_success(
        SuccessOutcome::GetObject {
            etag: b"\"e1\"",
            content_type: b"image/jpeg",
            last_modified_ms: 0,
            version_id: None,
            range: None,
            user_metadata: &stored,
            tag_count: 3,
            body: b"abc".to_vec(),
        },
        &rid(),
    );
    let head_of_stream = a.render_success(
        SuccessOutcome::GetObjectHead {
            etag: b"\"e1\"",
            content_type: b"image/jpeg",
            last_modified_ms: 0,
            version_id: None,
            range: None,
            user_metadata: &stored,
            tag_count: 3,
            content_length: 3,
        },
        &rid(),
    );
    let head = a.render_success(
        SuccessOutcome::HeadObject {
            etag: b"\"e1\"",
            content_type: b"image/jpeg",
            last_modified_ms: 0,
            version_id: None,
            user_metadata: &stored,
            tag_count: 3,
            content_length: 3,
        },
        &rid(),
    );
    for r in [&gathered, &head_of_stream, &head] {
        assert_eq!(r.status, 200);
        assert_eq!(r.meta_headers, want);
        assert_eq!(header(r, "Content-Type"), ["image/jpeg"]);
        assert!(!format!("{r:?}").contains("x100v"), "Debug shows a count");
        // S4.6: a tagged version's count on GET, the streamed GET's head and HEAD
        assert_eq!(header(r, "x-amz-tagging-count"), ["3"]);
    }
    let bad: [(&[u8], &[u8]); 2] = [(b"ok", b"v"), (b"evil", b"a\r\nSet-Cookie: x")];
    let r = a.render_success(
        SuccessOutcome::HeadObject {
            etag: b"\"e1\"",
            content_type: b"",
            last_modified_ms: 0,
            version_id: None,
            user_metadata: &bad,
            tag_count: 0,
            content_length: 0,
        },
        &rid(),
    );
    assert_eq!(
        r.meta_headers,
        vec![
            (b"x-amz-meta-ok".to_vec(), b"v".to_vec()),
            (b"x-amz-missing-meta".to_vec(), b"1".to_vec()),
        ]
    );
    // PRESERVE (S4.6): an untagged version sends no x-amz-tagging-count
    assert!(header(&r, "x-amz-tagging-count").is_empty());
}

/// S4.6: GetObjectTagging renders the stored set in its `TagSet`, text escaped, with the version ID when versioned;
/// an untagged version renders an empty `TagSet`.
#[test]
fn get_object_tagging_renders_the_stored_set() {
    let a = adapter();
    let tags: [(&[u8], &[u8]); 2] = [(b"env", b"prod"), (b"note", b"a<b&c")];
    let r = a.render_success(
        SuccessOutcome::GetObjectTagging {
            version_id: Some(b"1abc"),
            tags: &tags,
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(header(&r, "x-amz-version-id"), ["1abc"]);
    let body = String::from_utf8(r.body.clone()).unwrap();
    assert!(
        body.ends_with(
            "<TagSet><Tag><Key>env</Key><Value>prod</Value></Tag><Tag><Key>note</Key><Value>a&lt;b&amp;c</Value></Tag>\
             </TagSet></Tagging>"
        ),
        "{body}"
    );
    let empty = a.render_success(
        SuccessOutcome::GetObjectTagging {
            version_id: None,
            tags: &[],
        },
        &rid(),
    );
    let body = String::from_utf8(empty.body).unwrap();
    assert!(body.ends_with("<TagSet></TagSet></Tagging>"), "{body}");
}
