//! ListObjects v1: query values (served, refused) and the v1 `ListBucketResult` document.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::versions::VersionRow;

fn code(e: S3Error) -> nv_stx_errors::ErrorCode {
    e.error().code()
}

fn row(key: &str) -> VersionRow {
    VersionRow {
        version: None,
        key: key.as_bytes().to_vec(),
        size: 5,
        etag: b"\"5d41402abc4b2a76b9719d911017c592\"".to_vec(),
        last_modified_ms: 1_762_473_600_000,
    }
}

fn doc(args: &VersionsArgs, page: &VersionsPage, owner: Option<&str>) -> String {
    String::from_utf8(list_v1_document(b"bkt", args, page, owner).unwrap()).unwrap()
}

#[test]
fn list_v1_query_serves_every_listed_name() {
    let a = list_v1_query(
        b"prefix=a%2F&delimiter=%2F&marker=a%2Fb&max-keys=5000&encoding-type=url&x-id=ListObjects",
    )
    .unwrap();
    assert_eq!(a.prefix, b"a/");
    assert_eq!(a.delimiter, b"/");
    assert_eq!(a.key_marker, b"a/b");
    assert_eq!(a.version_id_marker, None);
    assert_eq!(a.max_keys, PAGE_MAX, "max-keys is clamped to 1,000");
    assert!(a.encoding_url);
    let empty = list_v1_query(b"").unwrap();
    assert_eq!(
        (
            empty.prefix.len(),
            empty.key_marker.len(),
            empty.max_keys,
            empty.encoding_url
        ),
        (0, 0, PAGE_MAX, false)
    );
}

#[test]
fn list_v1_query_refuses_a_repeated_unknown_or_malformed_name() {
    for q in [
        &b"prefix=a&prefix=b"[..],
        b"start-after=a",
        b"continuation-token=x",
        b"encoding-type=base64",
        b"max-keys=-1",
        b"max-keys=x",
    ] {
        assert_eq!(
            code(list_v1_query(q).unwrap_err()),
            s3_codes::S3_URI_INVALID,
            "{}",
            String::from_utf8_lossy(q)
        );
    }
}

#[test]
fn list_v1_document_names_the_marker_keys_and_prefixes() {
    let args = list_v1_query(b"marker=a").unwrap();
    let page = VersionsPage {
        versions: vec![row("b"), row("c")],
        common_prefixes: vec![],
        is_truncated: false,
    };
    let d = doc(&args, &page, Some("pi_owner"));
    assert!(
        d.starts_with(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult \
             xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>bkt</Name><Prefix></Prefix><Marker>a</Marker>\
             <MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated><Contents><Key>b</Key>\
             <LastModified>2025-11-07T00:00:00.000Z</LastModified>\
             <ETag>&quot;5d41402abc4b2a76b9719d911017c592&quot;</ETag><Size>5</Size><Owner><ID>pi_owner</ID></Owner>\
             <StorageClass>STANDARD</StorageClass></Contents><Contents><Key>c</Key>"
        ),
        "{d}"
    );
    assert!(d.ends_with("</Contents></ListBucketResult>"), "{d}");
    assert!(!d.contains("NextMarker"), "{d}");
}

#[test]
fn next_marker_is_written_only_for_a_truncated_page_with_a_delimiter() {
    let page = VersionsPage {
        versions: vec![row("a/x"), row("c")],
        common_prefixes: vec![b"b/".to_vec()],
        is_truncated: true,
    };
    let with = doc(&list_v1_query(b"delimiter=%2F").unwrap(), &page, None);
    assert!(
        with.contains("<Marker></Marker><NextMarker>c</NextMarker><MaxKeys>1000</MaxKeys><Delimiter>/</Delimiter>"),
        "{with}"
    );
    assert!(
        with.contains("<CommonPrefixes><Prefix>b/</Prefix></CommonPrefixes>"),
        "{with}"
    );
    let prefix_last = VersionsPage {
        versions: vec![row("a")],
        common_prefixes: vec![b"b/".to_vec()],
        is_truncated: true,
    };
    let p = doc(
        &list_v1_query(b"delimiter=%2F").unwrap(),
        &prefix_last,
        None,
    );
    assert!(
        p.contains("<NextMarker>b/</NextMarker>"),
        "the last returned item: {p}"
    );
    let without = doc(
        &list_v1_query(b"").unwrap(),
        &VersionsPage {
            versions: vec![row("a"), row("b")],
            common_prefixes: vec![],
            is_truncated: true,
        },
        None,
    );
    assert!(!without.contains("NextMarker"), "{without}");
    assert!(
        without.contains("<IsTruncated>true</IsTruncated>"),
        "{without}"
    );
}

#[test]
fn a_page_outside_its_shape_is_never_rendered() {
    let args = list_v1_query(b"max-keys=1").unwrap();
    let two = VersionsPage {
        versions: vec![row("a"), row("b")],
        common_prefixes: vec![],
        is_truncated: false,
    };
    assert_eq!(
        code(list_v1_document(b"bkt", &args, &two, None).unwrap_err()),
        err::ERR_INTERNAL
    );
    let unordered = VersionsPage {
        versions: vec![row("b"), row("a")],
        common_prefixes: vec![],
        is_truncated: false,
    };
    assert_eq!(
        code(list_v1_document(b"bkt", &list_v1_query(b"").unwrap(), &unordered, None).unwrap_err()),
        err::ERR_INTERNAL
    );
    let empty_truncated = VersionsPage {
        versions: vec![],
        common_prefixes: vec![],
        is_truncated: true,
    };
    assert_eq!(
        code(
            list_v1_document(b"bkt", &list_v1_query(b"").unwrap(), &empty_truncated, None)
                .unwrap_err()
        ),
        err::ERR_INTERNAL
    );
}
