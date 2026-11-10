//! ListObjectVersions: query values (served, refused) and the `ListVersionsResult` document.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;

/// A canonical versioned `versionId` (`1` plus the 26 digits of a generation ID).
const VID: &str = "10123456789abcdefghjkmnpqrs";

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
    String::from_utf8(versions_document(b"bkt", args, page, owner).unwrap()).unwrap()
}

#[test]
fn versions_query_serves_every_listed_name() {
    let a = versions_query(
        format!(
            "versions&prefix=a%2F&delimiter=%2F&key-marker=a%2Fb&version-id-marker={VID}&max-keys=5000&encoding-type=url"
        )
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(a.prefix, b"a/");
    assert_eq!(a.delimiter, b"/");
    assert_eq!(a.key_marker, b"a/b");
    assert_eq!(
        a.version_id_marker.map(|v| v.to_string()).as_deref(),
        Some(VID)
    );
    assert_eq!(a.max_keys, PAGE_MAX, "clamped, never refused");
    assert!(a.encoding_url);
    let bare = versions_query(b"versions").unwrap();
    assert_eq!(
        (bare.max_keys, bare.key_marker.is_empty()),
        (PAGE_MAX, true)
    );
    assert_eq!(
        versions_query(b"versions&key-marker=k&version-id-marker=null")
            .unwrap()
            .version_id_marker,
        Some(PublicVersionId::Null)
    );
    assert_eq!(versions_query(b"versions=&max-keys=0").unwrap().max_keys, 0);
}

#[test]
fn versions_query_refuses_what_it_cannot_serve() {
    // a version-id-marker needs a key-marker
    for q in [
        format!("versions&version-id-marker={VID}"),
        "versions&version-id-marker=null".to_owned(),
        "versions&prefix=a&prefix=b".to_owned(),
        "versions&bogus=1".to_owned(),
        "versions=1".to_owned(),
        "versions&encoding-type=xml".to_owned(),
        "versions&max-keys=x".to_owned(),
    ] {
        assert_eq!(
            code(versions_query(q.as_bytes()).unwrap_err()),
            s3_codes::S3_URI_INVALID,
            "{q}"
        );
    }
    // a malformed versionId is 400 InvalidArgument (SEAM-07 §3.12)
    for q in [
        "versions&key-marker=k&version-id-marker=nope",
        "versions&key-marker=k&version-id-marker=NULL",
        "versions&key-marker=k&version-id-marker=10000000000000000000000000",
    ] {
        assert_eq!(
            code(versions_query(q.as_bytes()).unwrap_err()),
            dm::DM_INVALID_ID,
            "{q}"
        );
    }
}

#[test]
fn a_full_page_renders_every_version_as_the_null_latest_version() {
    let args = versions_query(b"versions&delimiter=%2F&max-keys=3").unwrap();
    let page = VersionsPage {
        versions: vec![row("a"), row("c")],
        common_prefixes: vec![b"b/".to_vec()],
        is_truncated: false,
    };
    let d = doc(&args, &page, Some("pr_owner"));
    assert!(d.starts_with(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListVersionsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>bkt</Name>"
    ));
    assert!(d.contains("<KeyMarker></KeyMarker><VersionIdMarker></VersionIdMarker><MaxKeys>3</MaxKeys><Delimiter>/</Delimiter><IsTruncated>false</IsTruncated>"));
    assert!(!d.contains("NextKeyMarker"), "{d}");
    assert_eq!(
        d.matches("<VersionId>null</VersionId><IsLatest>true</IsLatest>")
            .count(),
        2
    );
    assert!(d.contains(
        "<Version><Key>a</Key><VersionId>null</VersionId><IsLatest>true</IsLatest><LastModified>2025-11-07T00:00:00.000Z</LastModified><ETag>&quot;5d41402abc4b2a76b9719d911017c592&quot;</ETag><Size>5</Size><Owner><ID>pr_owner</ID></Owner><StorageClass>STANDARD</StorageClass></Version>"
    ), "{d}");
    assert!(
        d.ends_with("<CommonPrefixes><Prefix>b/</Prefix></CommonPrefixes></ListVersionsResult>")
    );
    // no owner: no Owner element
    assert!(!doc(&args, &page, None).contains("<Owner>"));
}

/// S4.6 slice 3b: a versioned bucket's rows name their versions: a delete marker renders `<DeleteMarker>` with no
/// ETag, size or storage class; each version's `VersionId` and `IsLatest` are its own; the next version marker is the
/// last returned version's ID. DENY: a page mixing head rows with version rows, or a key that descends, is refused.
#[test]
fn a_versioned_page_names_each_version_and_its_delete_markers() {
    let vid: PublicVersionId = VID.parse().unwrap();
    let ver = |key: &str, id: PublicVersionId, latest: bool, delete_marker: bool| VersionRow {
        version: Some(RowVersion {
            id,
            latest,
            delete_marker,
        }),
        ..row(key)
    };
    let args = versions_query(b"versions&max-keys=3").unwrap();
    let page = VersionsPage {
        versions: vec![
            VersionRow {
                size: 0,
                etag: Vec::new(),
                ..ver("a", vid, true, true)
            },
            ver("a", PublicVersionId::Null, false, false),
            ver("b", vid, true, false),
        ],
        common_prefixes: Vec::new(),
        is_truncated: true,
    };
    let d = doc(&args, &page, Some("owner"));
    assert!(
        d.contains(&format!(
            "<DeleteMarker><Key>a</Key><VersionId>{VID}</VersionId><IsLatest>true</IsLatest><LastModified>2025-11-07T00:00:00.000Z</LastModified><Owner><ID>owner</ID></Owner></DeleteMarker>"
        )),
        "{d}"
    );
    assert!(
        d.contains("<Version><Key>a</Key><VersionId>null</VersionId><IsLatest>false</IsLatest>"),
        "{d}"
    );
    assert!(
        d.contains(&format!(
            "<Version><Key>b</Key><VersionId>{VID}</VersionId><IsLatest>true</IsLatest>"
        )),
        "{d}"
    );
    assert!(
        d.contains(&format!(
            "<NextKeyMarker>b</NextKeyMarker><NextVersionIdMarker>{VID}</NextVersionIdMarker>"
        )),
        "{d}"
    );
    // DENY: head rows mixed into a versions page, and a key that descends
    for bad in [
        vec![ver("a", vid, true, false), row("b")],
        vec![ver("b", vid, true, false), ver("a", vid, true, false)],
    ] {
        let p = VersionsPage {
            versions: bad,
            common_prefixes: Vec::new(),
            is_truncated: false,
        };
        assert_eq!(
            code(versions_document(b"bkt", &args, &p, None).unwrap_err()),
            err::ERR_INTERNAL
        );
    }
}

#[test]
fn a_truncated_page_names_its_last_returned_item_as_the_next_marker() {
    let args = versions_query(
        format!("versions&key-marker=a&version-id-marker={VID}&encoding-type=url").as_bytes(),
    )
    .unwrap();
    // last returned is a version: both next markers
    let page = VersionsPage {
        versions: vec![row("b"), row("d e")],
        common_prefixes: vec![b"c/".to_vec()],
        is_truncated: true,
    };
    let d = doc(&args, &page, None);
    assert!(d.contains(&format!("<KeyMarker>a</KeyMarker><VersionIdMarker>{VID}</VersionIdMarker><NextKeyMarker>d%20e</NextKeyMarker><NextVersionIdMarker>null</NextVersionIdMarker>")), "{d}");
    assert!(d.contains("<EncodingType>url</EncodingType><IsTruncated>true</IsTruncated>"));
    // last returned is a common prefix: no version marker
    let page = VersionsPage {
        versions: vec![row("b")],
        common_prefixes: vec![b"c/".to_vec()],
        is_truncated: true,
    };
    let d = doc(&args, &page, None);
    assert!(
        d.contains("<NextKeyMarker>c/</NextKeyMarker><MaxKeys>"),
        "{d}"
    );
    assert!(!d.contains("NextVersionIdMarker"));
}

#[test]
fn a_page_outside_its_shape_is_never_rendered() {
    let args = versions_query(b"versions&max-keys=1").unwrap();
    let too_many = VersionsPage {
        versions: vec![row("a"), row("b")],
        common_prefixes: vec![],
        is_truncated: false,
    };
    let unordered = VersionsPage {
        versions: vec![row("b"), row("a")],
        common_prefixes: vec![],
        is_truncated: false,
    };
    let empty_truncated = VersionsPage {
        versions: vec![],
        common_prefixes: vec![],
        is_truncated: true,
    };
    let wide = versions_query(b"versions").unwrap();
    for (a, p) in [
        (&args, &too_many),
        (&wide, &unordered),
        (&wide, &empty_truncated),
    ] {
        assert_eq!(
            code(versions_document(b"bkt", a, p, None).unwrap_err()),
            err::ERR_INTERNAL
        );
    }
    // max-keys=0: an empty, complete page
    let zero = versions_query(b"versions&max-keys=0").unwrap();
    let d = doc(
        &zero,
        &VersionsPage {
            versions: vec![],
            common_prefixes: vec![],
            is_truncated: false,
        },
        None,
    );
    assert!(
        d.contains("<MaxKeys>0</MaxKeys><IsTruncated>false</IsTruncated></ListVersionsResult>")
    );
}

#[test]
fn debug_never_prints_a_key_or_prefix() {
    let a = versions_query(b"versions&prefix=secretprefix&key-marker=secretkey").unwrap();
    let s = format!("{a:?} {:?}", row("secretkey"));
    assert!(!s.contains("secret"), "{s}");
}
