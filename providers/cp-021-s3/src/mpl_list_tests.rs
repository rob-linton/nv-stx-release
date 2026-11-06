//! Pilot multipart listing: query values (served, clamped, refused) and the two result documents.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;

const UP: &str = "up_0123456789abcdefghjkmnpqrs";

fn code(e: S3Error) -> nv_stx_errors::ErrorCode {
    e.error().code()
}

#[test]
fn uploads_query_serves_prefix_and_max_uploads_and_refuses_the_rest() {
    let a = uploads_query(b"uploads&prefix=a%2Fb&max-uploads=5000").unwrap();
    assert_eq!(a.prefix, b"a/b");
    assert_eq!(a.max_uploads, 1_000, "clamped, never refused");
    assert_eq!(uploads_query(b"uploads").unwrap().max_uploads, 1_000);
    // the markers are served; upload-id-marker alone is ignored, as S3 does
    let m = uploads_query(format!("uploads&key-marker=a%2Fb&upload-id-marker={UP}").as_bytes())
        .unwrap();
    assert_eq!(m.key_marker, b"a/b");
    assert_eq!(
        m.upload_id_marker.map(|u| u.to_string()).as_deref(),
        Some(UP)
    );
    let alone = uploads_query(format!("uploads&upload-id-marker={UP}").as_bytes()).unwrap();
    assert_eq!(alone.upload_id_marker, None);
    for q in ["uploads&delimiter=%2F", "uploads&encoding-type=url"] {
        assert_eq!(
            code(uploads_query(q.as_bytes()).unwrap_err()),
            s3_codes::S3_OPERATION_UNSUPPORTED,
            "{q}"
        );
    }
    for q in [
        "uploads&max-uploads=x",
        "uploads&prefix=a&prefix=b",
        "uploads&bogus=1",
        "uploads&key-marker=a&upload-id-marker=nope",
    ] {
        assert_eq!(
            code(uploads_query(q.as_bytes()).unwrap_err()),
            s3_codes::S3_URI_INVALID,
            "{q}"
        );
    }
}

#[test]
fn parts_query_serves_the_marker_and_max_parts_and_conceals_a_bad_upload() {
    let a =
        parts_query(format!("uploadId={UP}&part-number-marker=2&max-parts=3").as_bytes()).unwrap();
    assert_eq!(a.upload.to_string(), UP);
    assert_eq!((a.part_number_marker, a.max_parts), (2, 3));
    assert_eq!(
        code(parts_query(b"uploadId=nope").unwrap_err()),
        err::ERR_CONCEALED_NOT_FOUND,
        "NoSuchUpload, as an unknown upload"
    );
    for q in [
        format!("uploadId={UP}&part-number-marker=10001"),
        format!("uploadId={UP}&part-number-marker=-1"),
        format!("uploadId={UP}&max-parts=x"),
        format!("uploadId={UP}&bogus"),
    ] {
        assert_eq!(
            code(parts_query(q.as_bytes()).unwrap_err()),
            s3_codes::S3_URI_INVALID,
            "{q}"
        );
    }
}

#[test]
fn the_documents_name_every_upload_and_part() {
    let up: UploadId = UP.parse().unwrap();
    let args = UploadsArgs {
        prefix: b"k".to_vec(),
        max_uploads: 10,
        key_marker: Vec::new(),
        upload_id_marker: None,
    };
    let doc = String::from_utf8(
        uploads_document(
            b"bkt",
            &args,
            &[(b"k<1".to_vec(), up, 1_762_000_000_000)],
            false,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(doc.contains("<ListMultipartUploadsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>bkt</Bucket>"));
    assert!(doc.contains(&format!(
        "<Upload><Key>k&lt;1</Key><UploadId>{UP}</UploadId>"
    )));
    assert!(doc.contains("<Initiated>2025-11-01T12:26:40.000Z</Initiated>"));
    assert!(doc.contains("<IsTruncated>false</IsTruncated>"));
    assert!(!doc.contains("<NextKeyMarker>"));
    // a truncated page names its last upload as the next markers, and echoes the request's
    let after = UploadsArgs {
        key_marker: b"j".to_vec(),
        upload_id_marker: Some(up),
        ..args.clone()
    };
    let doc = String::from_utf8(
        uploads_document(
            b"bkt",
            &after,
            &[(b"k<1".to_vec(), up, 1_762_000_000_000)],
            true,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(doc.contains(&format!(
        "<KeyMarker>j</KeyMarker><UploadIdMarker>{UP}</UploadIdMarker><NextKeyMarker>k&lt;1</NextKeyMarker><NextUploadIdMarker>{UP}</NextUploadIdMarker>"
    )));
    assert!(doc.contains("<IsTruncated>true</IsTruncated>"));
    assert_eq!(
        code(uploads_document(b"bkt", &after, &[], true).unwrap_err()),
        err::ERR_INTERNAL,
        "a truncated empty page names no next marker"
    );
    let pargs = PartsArgs {
        upload: up,
        part_number_marker: 0,
        max_parts: 2,
    };
    let parts = [
        (1u16, 5u64 << 20, b"\"aa\"".to_vec(), 1_762_000_000_000),
        (2, 7, b"\"bb\"".to_vec(), 1_762_000_000_000),
    ];
    let doc = String::from_utf8(
        parts_document(b"bkt", b"k", &pargs, "pi_init", "pi_own", &parts, true, 2).unwrap(),
    )
    .unwrap();
    assert!(doc.contains(&format!(
        "<Key>k</Key><UploadId>{UP}</UploadId><Initiator><ID>pi_init</ID></Initiator><Owner><ID>pi_own</ID></Owner><StorageClass>"
    )));
    assert!(doc.contains("<NextPartNumberMarker>2</NextPartNumberMarker><MaxParts>2</MaxParts><IsTruncated>true</IsTruncated>"));
    assert!(doc.contains("<Part><PartNumber>1</PartNumber><LastModified>2025-11-01T12:26:40.000Z</LastModified><ETag>&quot;aa&quot;</ETag><Size>5242880</Size></Part>"));
    // a marker that is not the last part's number is never rendered
    assert_eq!(
        code(
            parts_document(b"bkt", b"k", &pargs, "pi_init", "pi_own", &parts, true, 1).unwrap_err()
        ),
        err::ERR_INTERNAL
    );
}
