//! CopyObject's checks and result (SEAM-07 §3.16). Oracles: the AWS `CopyObjectResult` shape written as a literal,
//! Python's `datetime` for the time, and this seam's §3.23 codes read by name. Every DENY is paired with a PRESERVE.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use nv_stx_errors::{ErrorCode, dm, s3 as codes};
use nv_stx_s3::adapter::{ParsedParts, SuccessOutcome};
use nv_stx_s3::op::{Addressing, S3OperationId};
use nv_stx_s3::sigv4::{AccessKeyId, SigV4Date};
use nv_stx_types::id::{RequestId, TypedId};

use super::*;

fn rid() -> RequestId {
    TypedId::from_bytes([0x45; 16]).expect("id")
}

fn req<'a>(
    bucket: &[u8],
    key: &[u8],
    framing: Framing,
    headers: Vec<(&'a [u8], &'a [u8])>,
) -> ParsedRequest<'a> {
    ParsedRequest::new(ParsedParts {
        head_len: 0,
        method: b"PUT",
        raw_path: b"/",
        raw_query: b"",
        headers,
        authority: b"s3.example",
        framing,
        expect_continue: false,
        keep_alive: true,
        op: S3OperationId::CopyObject,
        bucket: Some(bucket.to_vec()),
        key: Some(key.to_vec()),
        addressing: Addressing::Path,
        access_key_id: AccessKeyId::new(b"AKIDEXAMPLE").expect("akid"),
        date: SigV4Date::new(*b"20261106").expect("date"),
        region: SigningRegion::new(b"us-east-1").expect("region"),
        request_id: rid(),
    })
}

/// An `Authorization` whose `SignedHeaders` covers `x-amz-copy-source` (the signature itself is verify's, later).
const SIGNS_SOURCE: &[u8] =
    b"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261106/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-copy-source;x-amz-date, \
Signature=0000000000000000000000000000000000000000000000000000000000000000";
/// The same, with `x-amz-copy-source` outside `SignedHeaders`.
const SOURCE_UNSIGNED: &[u8] =
    b"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261106/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-date, \
Signature=0000000000000000000000000000000000000000000000000000000000000000";

fn copy_with(
    source: &[u8],
    auth: &[u8],
    extra: Vec<(&[u8], &[u8])>,
) -> Result<CopySource, S3Error> {
    let mut headers: Vec<(&[u8], &[u8])> =
        vec![(b"x-amz-copy-source", source), (b"authorization", auth)];
    headers.extend(extra);
    copy_object_args(&req(b"dst", b"k2", Framing::None, headers))
}

fn copy(source: &[u8], extra: Vec<(&[u8], &[u8])>) -> Result<CopySource, S3Error> {
    copy_with(source, SIGNS_SOURCE, extra)
}

/// SEAM-07 INV-S3-02 (XO, #818): the copy source names the object read, so it counts only when signed. DENY: one
/// outside `SignedHeaders` is 403 SignatureDoesNotMatch (`S3_SIGNATURE_MISMATCH`), before any lookup, whatever it
/// names. PRESERVE: the same request with it signed is served.
#[test]
fn an_unsigned_copy_source_is_refused_and_a_signed_one_is_served() {
    assert_eq!(
        code(copy_with(b"/src/k1", SOURCE_UNSIGNED, vec![])),
        codes::S3_SIGNATURE_MISMATCH
    );
    // a signed header of another name does not stand in for it (case-insensitive name match only)
    let other: &[u8] =
        b"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261106/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-copy-source-range;x-amz-date, \
Signature=0000000000000000000000000000000000000000000000000000000000000000";
    assert_eq!(
        code(copy_with(b"/src/k1", other, vec![])),
        codes::S3_SIGNATURE_MISMATCH
    );
    assert_eq!(
        copy_with(b"/src/k1", SIGNS_SOURCE, vec![]).expect("signed"),
        src(b"src", b"k1")
    );
}

fn code<T: core::fmt::Debug>(r: Result<T, S3Error>) -> ErrorCode {
    r.expect_err("refused").error().code()
}

fn src(bucket: &[u8], key: &[u8]) -> CopySource {
    CopySource {
        bucket: bucket.to_vec(),
        key: key.to_vec(),
    }
}

#[test]
fn a_copy_source_names_one_bucket_and_key_decoded_once() {
    // PRESERVE: with and without the leading slash, an escaped key (decoded once: %2F is a key slash, %25 a percent),
    // the COPY directives and the headers a PUT serves
    assert_eq!(copy(b"/src/k1", vec![]).expect("plain"), src(b"src", b"k1"));
    assert_eq!(
        copy(b"src/k1", vec![]).expect("no slash"),
        src(b"src", b"k1")
    );
    assert_eq!(
        copy(b"/src/a%20b%2Fc%252F", vec![]).expect("escaped"),
        src(b"src", b"a b/c%2F")
    );
    assert_eq!(
        copy(
            b"/src/k1",
            vec![
                (b"x-amz-metadata-directive", b"COPY"),
                (b"x-amz-tagging-directive", b"COPY"),
                (b"x-amz-storage-class", b"STANDARD"),
                (b"x-amz-acl", b"private"),
            ]
        )
        .expect("directives"),
        src(b"src", b"k1")
    );
    // DENY: every other form is 400 InvalidArgument (S3_KEY_INVALID), never a lookup
    for bad in [
        &b""[..],
        b"/",
        b"/src",
        b"/src/",
        b"src",
        b"arn:aws:s3:::src/k1",
        b"/SRC/k1",
        b"/s/k1",
        b"/src/k1?partNumber=1",
        b"/src/k%1",
        b"/src/k1?",
    ] {
        assert_eq!(code(copy(bad, vec![])), codes::S3_KEY_INVALID, "{bad:?}");
    }
    // DENY: no source and a repeated one
    assert_eq!(
        code(copy_object_args(&req(b"dst", b"k2", Framing::None, vec![]))),
        codes::S3_KEY_INVALID
    );
    assert_eq!(
        code(copy(b"/src/k1", vec![(b"x-amz-copy-source", b"/src/k3")])),
        codes::S3_KEY_INVALID
    );
    // DENY: a version source is 501, never the current version read instead
    assert_eq!(
        code(copy(b"/src/k1?versionId=abc", vec![])),
        codes::S3_HEADER_UNSUPPORTED
    );
    // DENY: a copy onto itself (PRESERVE: the same key in another bucket, another key in the same bucket)
    assert_eq!(code(copy(b"/dst/k2", vec![])), codes::S3_KEY_INVALID);
    assert_eq!(
        copy(b"/src/k2", vec![]).expect("other bucket"),
        src(b"src", b"k2")
    );
    assert_eq!(
        copy(b"/dst/k1", vec![]).expect("other key"),
        src(b"dst", b"k1")
    );
    // DENY: an over-long source key
    let long = [b"/src/".as_slice(), &[b'k'; 1025]].concat();
    assert_eq!(code(copy(&long, vec![])), codes::S3_KEY_TOO_LONG);
}

#[test]
fn a_copy_header_this_version_cannot_honour_is_refused_never_ignored() {
    for (name, value) in [
        (&b"x-amz-metadata-directive"[..], &b"REPLACE"[..]),
        (b"x-amz-tagging-directive", b"REPLACE"),
        (b"x-amz-copy-source-if-match", b"\"e\""),
        (b"x-amz-copy-source-if-none-match", b"\"e\""),
        (b"x-amz-copy-source-if-modified-since", b"x"),
        (b"x-amz-copy-source-range", b"bytes=0-1"),
        (
            b"x-amz-copy-source-server-side-encryption-customer-key",
            b"x",
        ),
        (b"x-amz-meta-a", b"b"),
        (b"content-type", b"text/plain"),
        (b"content-md5", b"1B2M2Y8AsgTpgAmY7PhCfg=="),
        (b"if-match", b"\"e\""),
        (b"x-amz-server-side-encryption", b"AES256"),
        (b"x-amz-tagging", b"a=b"),
        (b"x-amz-object-lock-mode", b"GOVERNANCE"),
        (b"cache-control", b"no-cache"),
    ] {
        assert_eq!(
            code(copy(b"/src/k1", vec![(name, value)])),
            codes::S3_HEADER_UNSUPPORTED,
            "{}",
            String::from_utf8_lossy(name)
        );
    }
    assert_eq!(
        code(copy(b"/src/k1", vec![(b"x-amz-storage-class", b"GLACIER")])),
        codes::S3_STORAGE_CLASS_INVALID
    );
    assert_eq!(
        code(copy(b"/src/k1", vec![(b"x-amz-rdma-token", b"t")])),
        codes::S3_CUOBJECT_NOT_QUALIFIED
    );
    // a request body: the copy reads its bytes from the source, never from the request; an empty one is no body
    let headers: Vec<(&[u8], &[u8])> = vec![
        (b"x-amz-copy-source", b"/src/k1"),
        (b"authorization", SIGNS_SOURCE),
    ];
    assert_eq!(
        code(copy_object_args(&req(
            b"dst",
            b"k2",
            Framing::Length(3),
            headers.clone()
        ))),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert!(copy_object_args(&req(b"dst", b"k2", Framing::Length(0), headers.clone())).is_ok());
    // the destination is checked as any object operation's
    assert_eq!(
        code(copy_object_args(&req(
            b"D",
            b"k2",
            Framing::None,
            headers.clone()
        ))),
        dm::DM_INVALID_NAME
    );
}

#[test]
fn the_copy_result_names_the_destination_etag_and_time() {
    let a = Cp021Adapter::new(
        ArtifactDigest([7u8; 32]),
        NonZeroU64::new(3).expect("non-zero"),
    );
    let r = a.render_success(
        SuccessOutcome::CopyObject {
            etag: b"\"9e107d9d372bb6826bd81d3542a419d6\"",
            // Python: datetime.fromtimestamp(1762434123.456, timezone.utc) = 2025-11-06T13:02:03.456Z
            last_modified_ms: 1_762_434_123_456,
            version_id: None,
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("application/xml"));
    assert_eq!(r.header("x-amz-version-id"), None);
    assert_eq!(
        core::str::from_utf8(&r.body).expect("utf-8"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CopyObjectResult \
         xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LastModified>2025-11-06T13:02:03.456Z</LastModified>\
         <ETag>&quot;9e107d9d372bb6826bd81d3542a419d6&quot;</ETag></CopyObjectResult>"
    );
    // a versioned destination names its version
    let v = a.render_success(
        SuccessOutcome::CopyObject {
            etag: b"\"e\"",
            last_modified_ms: 1,
            version_id: Some(b"v1"),
        },
        &rid(),
    );
    assert_eq!(v.header("x-amz-version-id"), Some("v1"));
    // DENY: an ETag that cannot be rendered is a 500 before any byte, never an empty field
    let bad = a.render_success(
        SuccessOutcome::CopyObject {
            etag: b"",
            last_modified_ms: 1,
            version_id: None,
        },
        &rid(),
    );
    assert_eq!(bad.status, 500);
}
