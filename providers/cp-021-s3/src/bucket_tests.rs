//! The bucket operations' checks and documents (SEAM-07 §3.8 rows 1-3, §3.23 ordinal 40). Oracles: the AWS
//! `CreateBucketConfiguration` and `ListAllMyBucketsResult` shapes written as literals, Python's `datetime` for the
//! creation times, and this seam's §3.23 codes read by name. Every DENY is paired with a PRESERVE on the same request.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use nv_stx_errors::{ErrorCode, dm, err, s3 as codes};
use nv_stx_s3::adapter::{ParsedParts, S3ProtocolAdapter as _, SuccessOutcome};
use nv_stx_s3::op::{Addressing, S3OperationId};
use nv_stx_s3::sigv4::{AccessKeyId, SigV4Date};
use nv_stx_types::id::{RequestId, TypedId};

use super::*;

fn rid() -> RequestId {
    TypedId::from_bytes([0x44; 16]).expect("id")
}

fn region() -> SigningRegion {
    SigningRegion::new(b"us-east-1").expect("region")
}

fn req<'a>(
    op: S3OperationId,
    bucket: Option<&[u8]>,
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
        op,
        bucket: bucket.map(<[u8]>::to_vec),
        key: None,
        addressing: Addressing::Path,
        access_key_id: AccessKeyId::new(b"AKIDEXAMPLE").expect("akid"),
        date: SigV4Date::new(*b"20261106").expect("date"),
        region: region(),
        request_id: rid(),
    })
}

fn code<T: core::fmt::Debug>(r: Result<T, S3Error>) -> ErrorCode {
    r.expect_err("refused").error().code()
}

fn create(framing: Framing, headers: Vec<(&[u8], &[u8])>) -> Result<CreateBucketArgs, S3Error> {
    create_bucket_args(&req(
        S3OperationId::CreateBucket,
        Some(b"photos"),
        framing,
        headers,
    ))
}

#[test]
fn create_bucket_head_preserve_and_deny() {
    // PRESERVE: no body, an empty one, a configuration-sized one, lock disabled, a private ACL, the served ownership
    assert_eq!(create(Framing::None, vec![]).expect("plain").body_len, 0);
    assert_eq!(
        create(Framing::Length(0), vec![]).expect("empty").body_len,
        0
    );
    assert_eq!(
        create(Framing::Length(153), vec![])
            .expect("config")
            .body_len,
        153
    );
    assert_eq!(
        create(Framing::Length(1_024), vec![])
            .expect("at the bound")
            .body_len,
        1_024
    );
    for h in [
        (&b"x-amz-bucket-object-lock-enabled"[..], &b"false"[..]),
        (b"x-amz-acl", b"private"),
        (b"x-amz-object-ownership", b"BucketOwnerEnforced"),
        (b"content-type", b"application/xml"),
    ] {
        let args = create(Framing::None, vec![h]).expect("plain");
        // a plain create, never a lock-enabled one
        assert!(!args.object_lock, "{h:?}");
    }
    assert!(!create(Framing::None, vec![]).expect("plain").object_lock);
    // ALLOW (S4.6 Object Lock slice 2): the lock flag `true`, in any ASCII case, asks for a lock-enabled bucket;
    // repeated alike it is still one request
    for v in [&b"true"[..], b"TRUE", b"True"] {
        assert!(
            create(
                Framing::None,
                vec![(b"x-amz-bucket-object-lock-enabled", v)]
            )
            .expect("lock-enabled")
            .object_lock
        );
    }
    assert!(
        create(
            Framing::None,
            vec![
                (b"x-amz-bucket-object-lock-enabled", b"true"),
                (b"x-amz-bucket-object-lock-enabled", b"true"),
            ]
        )
        .expect("repeated alike")
        .object_lock
    );
    // DENY: two lock flags that disagree are refused, in either order, never resolved by order
    for (a, b) in [(&b"true"[..], &b"false"[..]), (b"false", b"true")] {
        assert_eq!(
            code(create(
                Framing::None,
                vec![
                    (b"x-amz-bucket-object-lock-enabled", a),
                    (b"x-amz-bucket-object-lock-enabled", b),
                ]
            )),
            codes::S3_HEADER_UNSUPPORTED
        );
    }
    // DENY: headers this version cannot honour
    for h in [
        (&b"x-amz-bucket-object-lock-enabled"[..], &b"maybe"[..]),
        (b"x-amz-bucket-object-lock-enabled", b""),
        (b"x-amz-acl", b"public-read"),
        (b"x-amz-object-ownership", b"ObjectWriter"),
        (b"x-amz-grant-read", b"id=x"),
        (b"x-amz-server-side-encryption", b"AES256"),
        (b"if-match", b"\"x\""),
        (b"x-amz-checksum-crc32", b"AAAAAA=="),
        (b"content-encoding", b"aws-chunked"),
        (b"x-amz-expected-bucket-owner", b"1"),
    ] {
        assert_eq!(
            code(create(Framing::None, vec![h])),
            codes::S3_HEADER_UNSUPPORTED,
            "{h:?}"
        );
    }
    // DENY: a chunked body, a body over the bound, a bad name
    assert_eq!(
        code(create(Framing::Chunked, vec![])),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(create(Framing::Length(1_025), vec![])),
        codes::S3_XML_MALFORMED
    );
    assert_eq!(
        code(create_bucket_args(&req(
            S3OperationId::CreateBucket,
            Some(b"Photos"),
            Framing::None,
            vec![]
        ))),
        dm::DM_INVALID_NAME
    );
}

const BOTO_US_EAST_1: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CreateBucketConfiguration \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LocationConstraint>us-east-1</LocationConstraint>\
</CreateBucketConfiguration>";

fn config(body: &str) -> Result<(), S3Error> {
    create_bucket_config(body.as_bytes(), &region())
}

#[test]
fn create_bucket_config_preserve() {
    for body in [
        "",
        "  \r\n",
        BOTO_US_EAST_1,
        "<CreateBucketConfiguration><LocationConstraint>us-east-1</LocationConstraint></CreateBucketConfiguration>",
        "<CreateBucketConfiguration xmlns='http://s3.amazonaws.com/doc/2006-03-01/'>\n  \
         <LocationConstraint></LocationConstraint>\n</CreateBucketConfiguration>\n",
        "<CreateBucketConfiguration><LocationConstraint/></CreateBucketConfiguration>",
        "<CreateBucketConfiguration></CreateBucketConfiguration>",
        "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>",
    ] {
        assert!(config(body).is_ok(), "{body}");
    }
}

#[test]
fn create_bucket_config_deny() {
    // another region: ordinal 40, 400 InvalidLocationConstraint (the PRESERVE is the same body naming us-east-1)
    assert_eq!(
        code(config(&BOTO_US_EAST_1.replace("us-east-1", "eu-west-1"))),
        codes::S3_LOCATION_CONSTRAINT_INVALID
    );
    assert_eq!(
        code(config(&BOTO_US_EAST_1.replace("us-east-1", "EU"))),
        codes::S3_LOCATION_CONSTRAINT_INVALID
    );
    // a configuration element this version does not serve: 501, never ignored
    assert_eq!(
        code(config(
            "<CreateBucketConfiguration><Location><Name>x</Name></Location></CreateBucketConfiguration>"
        )),
        codes::S3_OPERATION_UNSUPPORTED
    );
    // anything the recognizer does not accept is MalformedXML, including every expandable construct
    for body in [
        "<!DOCTYPE x [<!ENTITY e \"us-east-1\">]><CreateBucketConfiguration><LocationConstraint>&e;</LocationConstraint></CreateBucketConfiguration>",
        "<CreateBucketConfiguration><LocationConstraint>us-east-&#49;</LocationConstraint></CreateBucketConfiguration>",
        "<CreateBucketConfiguration><!-- c --></CreateBucketConfiguration>",
        "<CreateBucketConfiguration><LocationConstraint><![CDATA[us-east-1]]></LocationConstraint></CreateBucketConfiguration>",
        "<?xml-stylesheet href=\"x\"?><CreateBucketConfiguration/>",
        "<CreateBucketConfiguration><LocationConstraint>us-east-1</LocationConstraint><LocationConstraint>us-east-1</LocationConstraint></CreateBucketConfiguration>",
        "<CreateBucketConfiguration></CreateBucketConfiguration><x/>",
        "<CreateBucketConfiguration></CreateBucketConfiguration>junk",
        "<CreateBucketConfiguration foo=\"bar\"></CreateBucketConfiguration>",
        "<CreateBucketConfigurationX></CreateBucketConfigurationX>",
        "<CreateBucketConfiguration><LocationConstraint>us-east-1</CreateBucketConfiguration>",
        "<CreateBucketConfiguration>",
        "<Other/>",
        "us-east-1",
    ] {
        assert_eq!(code(config(body)), codes::S3_XML_MALFORMED, "{body}");
    }
    assert_eq!(
        code(create_bucket_config(b"\xff\xfe", &region())),
        codes::S3_XML_MALFORMED
    );
    let mut big = BOTO_US_EAST_1.to_owned();
    big.push_str(&" ".repeat(1_025 - big.len()));
    assert_eq!(code(config(&big)), codes::S3_XML_MALFORMED);
    big.pop();
    assert!(config(&big).is_ok(), "1,024 bytes is within the bound");
}

#[test]
fn delete_and_list_bucket_args_preserve_and_deny() {
    let del = |framing, headers| {
        delete_bucket_args(&req(
            S3OperationId::DeleteBucket,
            Some(b"photos"),
            framing,
            headers,
        ))
    };
    let list = |framing, headers| {
        list_buckets_args(&req(S3OperationId::ListBuckets, None, framing, headers))
    };
    assert!(del(Framing::None, vec![]).is_ok());
    assert!(del(Framing::Length(0), vec![]).is_ok());
    assert!(list(Framing::None, vec![]).is_ok());
    assert_eq!(
        code(del(Framing::Length(1), vec![])),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(list(Framing::Chunked, vec![])),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(del(Framing::None, vec![(b"if-match", b"\"x\"")])),
        codes::S3_HEADER_UNSUPPORTED
    );
    assert_eq!(
        code(list(
            Framing::None,
            vec![(b"x-amz-expected-bucket-owner", b"1")]
        )),
        codes::S3_HEADER_UNSUPPORTED
    );
    assert_eq!(
        code(delete_bucket_args(&req(
            S3OperationId::DeleteBucket,
            Some(b"a"),
            Framing::None,
            vec![]
        ))),
        dm::DM_INVALID_NAME
    );
    assert_eq!(
        code(list_buckets_args(&req(
            S3OperationId::ListBuckets,
            Some(b"photos"),
            Framing::None,
            vec![]
        ))),
        codes::S3_OPERATION_UNSUPPORTED
    );
}

/// PutBucketPolicy's head (WP-D0-17 PR-2). PRESERVE: what a current AWS SDK sends, a CRC32 checksum header with its
/// matching `x-amz-sdk-checksum-algorithm`; CRC32C; SHA256; the CRC64NVME a stock aws-cli 2.31.35 sends; `Content-MD5`;
/// no digest; the 20 KiB bound itself. DENY: a checksum algorithm not served (SHA1) and an SDK algorithm naming another or no checksum header (501, never
/// ignored); a malformed or second digest (400 InvalidDigest); an empty, chunked or over-bound body.
#[test]
fn put_bucket_policy_args_take_a_named_digest_and_refuse_what_they_cannot_check() {
    let put = |framing, headers| {
        put_bucket_policy_args(&req(
            S3OperationId::PutBucketPolicy,
            Some(b"photos"),
            framing,
            headers,
        ))
    };
    let n = Framing::Length(52);
    let a = put(
        n,
        vec![
            (b"x-amz-checksum-crc32", b"hN8cNg=="),
            (b"x-amz-sdk-checksum-algorithm", b"CRC32"),
        ],
    )
    .expect("the SDK's CRC32");
    assert_eq!(a.body_len, 52);
    assert_eq!(
        a.digest,
        Some(BodyDigest::Checksum(
            Algorithm::Crc32,
            vec![0x84, 0xdf, 0x1c, 0x36]
        ))
    );
    assert!(put(n, vec![(b"x-amz-checksum-crc32c", b"B6fTbA==")]).is_ok());
    assert!(
        put(
            n,
            vec![(
                b"x-amz-checksum-sha256",
                b"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="
            )]
        )
        .is_ok()
    );
    assert!(matches!(
        put(n, vec![(b"content-md5", b"1B2M2Y8AsgTpgAmY7PhCfg==")]).map(|a| a.digest),
        Ok(Some(BodyDigest::Md5(_)))
    ));
    // the aws-cli's header for the 52-byte document (independent Python CRC-64/NVME: 3e52aa73c224d911)
    assert_eq!(
        put(
            n,
            vec![
                (b"x-amz-checksum-crc64nvme", b"PlKqc8Ik2RE="),
                (b"x-amz-sdk-checksum-algorithm", b"CRC64NVME"),
            ]
        )
        .expect("the aws-cli's CRC64NVME")
        .digest,
        Some(BodyDigest::Checksum(
            Algorithm::Crc64Nvme,
            vec![0x3e, 0x52, 0xaa, 0x73, 0xc2, 0x24, 0xd9, 0x11]
        ))
    );
    assert_eq!(put(n, vec![]).expect("no digest").digest, None);
    assert!(put(Framing::Length(POLICY_BODY_MAX), vec![]).is_ok());
    for (headers, want) in [
        (
            vec![(
                &b"x-amz-checksum-sha1"[..],
                &b"AAAAAAAAAAAAAAAAAAAAAAAAAAA="[..],
            )],
            codes::S3_HEADER_UNSUPPORTED,
        ),
        (
            vec![
                (&b"x-amz-checksum-crc32"[..], &b"hN8cNg=="[..]),
                (b"x-amz-sdk-checksum-algorithm", b"CRC32C"),
            ],
            codes::S3_HEADER_UNSUPPORTED,
        ),
        (
            vec![(&b"x-amz-sdk-checksum-algorithm"[..], &b"CRC32"[..])],
            codes::S3_HEADER_UNSUPPORTED,
        ),
        (
            vec![(&b"x-amz-checksum-crc32"[..], &b"hN8c"[..])],
            codes::S3_DIGEST_MALFORMED,
        ),
        (
            vec![
                (&b"x-amz-checksum-crc32"[..], &b"hN8cNg=="[..]),
                (b"content-md5", b"1B2M2Y8AsgTpgAmY7PhCfg=="),
            ],
            codes::S3_DIGEST_MALFORMED,
        ),
    ] {
        assert_eq!(code(put(n, headers.clone())), want, "{headers:?}");
    }
    assert_eq!(
        code(put(Framing::Length(0), vec![])),
        codes::S3_MISSING_BODY
    );
    assert_eq!(code(put(Framing::None, vec![])), codes::S3_MISSING_BODY);
    assert_eq!(
        code(put(Framing::Chunked, vec![])),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(put(Framing::Length(POLICY_BODY_MAX + 1), vec![])),
        codes::S3_POLICY_MALFORMED
    );
}

#[test]
fn list_buckets_document_is_the_aws_shape() {
    let buckets = [
        BucketEntry {
            name: b"alpha",
            created_ms: 1_762_400_000_000,
        },
        BucketEntry {
            name: b"beta.2",
            created_ms: 1_700_000_000_123,
        },
    ];
    let d = list_buckets_document(&buckets, Some("pr_owner&1"), &region()).expect("rendered");
    assert_eq!(
        core::str::from_utf8(&d).expect("utf-8"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListAllMyBucketsResult \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Owner><ID>pr_owner&amp;1</ID></Owner><Buckets>\
<Bucket><Name>alpha</Name><CreationDate>2025-11-06T03:33:20.000Z</CreationDate><BucketRegion>us-east-1</BucketRegion></Bucket>\
<Bucket><Name>beta.2</Name><CreationDate>2023-11-14T22:13:20.123Z</CreationDate><BucketRegion>us-east-1</BucketRegion></Bucket>\
</Buckets></ListAllMyBucketsResult>"
    );
    // an empty answer is an empty list, rendered as such
    let e = list_buckets_document(&[], None, &region()).expect("empty");
    assert!(
        core::str::from_utf8(&e)
            .expect("utf-8")
            .ends_with("<Buckets></Buckets></ListAllMyBucketsResult>")
    );
    // a corrupt entry is never rendered as a partial list
    let bad = [
        buckets[0],
        BucketEntry {
            name: b"Bad<Name>",
            created_ms: 1,
        },
    ];
    assert_eq!(
        code(list_buckets_document(&bad, None, &region())),
        err::ERR_INTERNAL
    );
}

#[test]
fn render_success_frames_the_bucket_outcomes() {
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let doc = b"<ListAllMyBucketsResult/>".to_vec();
    let r = a.render_success(
        SuccessOutcome::ListBuckets {
            document: doc.clone(),
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("application/xml"));
    assert_eq!(r.header("x-amz-request-id"), Some(rid().to_text().as_str()));
    assert_eq!(r.body, doc);

    let r = a.render_success(SuccessOutcome::CreateBucket { bucket: b"photos" }, &rid());
    assert_eq!((r.status, r.header("location")), (200, Some("/photos")));
    assert!(r.body.is_empty());
    // a name outside the rules is never put in a header
    let r = a.render_success(
        SuccessOutcome::CreateBucket {
            bucket: b"x\r\nSet-Cookie: a",
        },
        &rid(),
    );
    assert_eq!((r.status, r.header("location")), (200, None));

    let r = a.render_success(SuccessOutcome::DeleteBucket, &rid());
    assert_eq!(r.status, 204);
    assert!(r.body.is_empty());
    assert_eq!(r.header("x-amz-request-id"), Some(rid().to_text().as_str()));

    // GetBucketLocation: us-east-1 is the empty constraint, as S3 answers it; another region is named, escaped
    let xmlns = "<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">";
    let r = a.render_success(
        SuccessOutcome::GetBucketLocation { region: &region() },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("application/xml"));
    assert_eq!(r.header("x-amz-request-id"), Some(rid().to_text().as_str()));
    assert_eq!(
        core::str::from_utf8(&r.body).expect("utf-8"),
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{xmlns}</LocationConstraint>")
    );
    for (raw, want) in [("eu-west-1", "eu-west-1"), ("a<b&c", "a&lt;b&amp;c")] {
        let other = SigningRegion::new(raw.as_bytes()).expect("region");
        let r = a.render_success(SuccessOutcome::GetBucketLocation { region: &other }, &rid());
        let body = String::from_utf8(r.body).expect("utf-8");
        assert!(
            body.ends_with(&format!("{xmlns}{want}</LocationConstraint>")),
            "{raw}: {body}"
        );
    }

    // GetBucketVersioning of a never-versioned bucket: an empty configuration, no `Status` (S3's answer)
    let r = a.render_success(SuccessOutcome::GetBucketVersioningUnversioned, &rid());
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("application/xml"));
    assert_eq!(r.header("x-amz-request-id"), Some(rid().to_text().as_str()));
    assert_eq!(
        core::str::from_utf8(&r.body).expect("utf-8"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<VersioningConfiguration \
         xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></VersioningConfiguration>"
    );
    // S4.6 slice 2: an Enabled or Suspended bucket names its state
    for (enabled, status) in [(true, "Enabled"), (false, "Suspended")] {
        let r = a.render_success(
            SuccessOutcome::GetBucketVersioningStatus { enabled },
            &rid(),
        );
        assert_eq!(r.status, 200);
        assert_eq!(r.header("content-type"), Some("application/xml"));
        assert_eq!(
            core::str::from_utf8(&r.body).expect("utf-8"),
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<VersioningConfiguration \
                 xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>{status}</Status></VersioningConfiguration>"
            )
        );
    }
}

/// S4.6 slice 2: a DELETE that made a delete marker current is `204` naming the marker
/// (`x-amz-delete-marker: true`, `x-amz-version-id`). DENY: a version that is empty or cannot be a header value is a
/// `500` before any byte, never a `204` without its version or with a split header.
#[test]
fn render_success_names_a_delete_marker_and_refuses_a_version_it_cannot_render() {
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    for v in ["null", "100000000000000000000000001"] {
        let r = a.render_success(
            SuccessOutcome::DeleteMarker {
                version_id: v.as_bytes(),
            },
            &rid(),
        );
        assert_eq!(r.status, 204, "{v}");
        assert_eq!(r.header("x-amz-delete-marker"), Some("true"), "{v}");
        assert_eq!(r.header("x-amz-version-id"), Some(v), "{v}");
        assert_eq!(r.header("x-amz-request-id"), Some(rid().to_text().as_str()));
        assert!(r.body.is_empty(), "{v}");
    }
    for bad in [&b""[..], b"1\r\nSet-Cookie: a"] {
        let r = a.render_success(SuccessOutcome::DeleteMarker { version_id: bad }, &rid());
        assert_eq!(r.status, 500, "{bad:?}");
        assert_eq!(r.header("x-amz-delete-marker"), None, "{bad:?}");
        assert_eq!(r.header("x-amz-version-id"), None, "{bad:?}");
    }
}

#[test]
fn location_constraint_invalid_renders_400_invalid_location_constraint() {
    // §3.23 ordinal 40 rendered through the SEAM-20 §3.20 mapping
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let e = config(&BOTO_US_EAST_1.replace("us-east-1", "eu-west-1")).expect_err("refused");
    let target = nv_stx_s3::adapter::ErrorTarget {
        head_only: false,
        op: Some(S3OperationId::CreateBucket),
        version_selected: false,
    };
    let r = a.render_error(&e, target, &rid());
    assert_eq!(r.status, 400);
    assert!(
        core::str::from_utf8(&r.body)
            .expect("utf-8")
            .contains("<Code>InvalidLocationConstraint</Code>")
    );
}

/// S1.14 task 3: CreateTenantPrincipal's head is ListBuckets': PRESERVE the bare service request; DENY a bucket, a
/// body and a refused header.
#[test]
fn create_principal_args_preserve_the_service_root_and_deny_a_bucket_body_or_header() {
    let op = S3OperationId::CreateTenantPrincipal;
    assert!(create_principal_args(&req(op, None, Framing::None, vec![])).is_ok());
    assert!(create_principal_args(&req(op, None, Framing::Length(0), vec![])).is_ok());
    assert_eq!(
        code(create_principal_args(&req(
            op,
            Some(b"photos"),
            Framing::None,
            vec![]
        ))),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(create_principal_args(&req(
            op,
            None,
            Framing::Length(1),
            vec![]
        ))),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(create_principal_args(&req(
            op,
            None,
            Framing::None,
            vec![(b"if-match", b"\"x\"")]
        ))),
        codes::S3_HEADER_UNSUPPORTED
    );
}

/// Synthetic values only (never a real credential).
const SYNTH_PRINCIPAL: &str = "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa";
const SYNTH_AKID: &str = "NXSYNTHETICAAAAAAAAA";
const SYNTH_SECRET: &str = "SYNTHETICsecretSYNTHETICsecretSYNTHETIC+";

/// S1.14 task 3, the KEYS test at the CP-021 boundary (SEAM-07 INV-S3-39, XO ruling (a)). ALLOW: the one 2xx body
/// carries the principal, the access key ID and the secret, once each, with `Cache-Control: no-store`. DENY: no header
/// carries the secret (nor the access key ID), `Debug` of the outcome and of the response shows neither, and a value
/// outside its alphabet renders a 500 with no body, never a partial document.
#[test]
fn create_tenant_principal_renders_the_secret_once_in_the_body_only() {
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let created = nv_stx_s3::adapter::CreatedPrincipalCredential::new(
        SYNTH_PRINCIPAL.to_owned(),
        SYNTH_AKID.to_owned(),
        zeroize::Zeroizing::new(SYNTH_SECRET.to_owned()),
    );
    let outcome = SuccessOutcome::CreateTenantPrincipal { created: &created };
    let shown = format!("{outcome:?}");
    assert!(
        !shown.contains(SYNTH_SECRET) && !shown.contains(SYNTH_AKID),
        "{shown}"
    );
    let r = a.render_success(outcome, &rid());
    assert_eq!(r.status, 200);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("content-type"), Some("application/xml"));
    assert_eq!(r.header("x-amz-request-id"), Some(rid().to_text().as_str()));
    let body = core::str::from_utf8(&r.body).expect("utf-8");
    assert_eq!(
        body,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CreateTenantPrincipalResult><Principal>{SYNTH_PRINCIPAL}\
             </Principal><AccessKeyId>{SYNTH_AKID}</AccessKeyId><SecretAccessKey>{SYNTH_SECRET}</SecretAccessKey>\
             </CreateTenantPrincipalResult>"
        )
    );
    assert_eq!(body.matches(SYNTH_SECRET).count(), 1);
    for (n, v) in &r.headers {
        assert!(!v.contains(SYNTH_SECRET) && !v.contains(SYNTH_AKID), "{n}");
    }
    let shown = format!("{r:?}");
    assert!(
        !shown.contains(SYNTH_SECRET) && !shown.contains(SYNTH_AKID),
        "{shown}"
    );

    // a value outside its alphabet: a 500, no body, still no-store
    for (p, k, s) in [
        ("pr_a<b", SYNTH_AKID, SYNTH_SECRET),
        ("bk_aaaa", SYNTH_AKID, SYNTH_SECRET),
        (SYNTH_PRINCIPAL, "NXshort", SYNTH_SECRET),
        (SYNTH_PRINCIPAL, SYNTH_AKID, "a</SecretAccessKey>"),
        (SYNTH_PRINCIPAL, SYNTH_AKID, ""),
    ] {
        let c = nv_stx_s3::adapter::CreatedPrincipalCredential::new(
            p.to_owned(),
            k.to_owned(),
            zeroize::Zeroizing::new(s.to_owned()),
        );
        let r = a.render_success(
            SuccessOutcome::CreateTenantPrincipal { created: &c },
            &rid(),
        );
        assert_eq!((r.status, r.body.len()), (500, 0), "{p} {k}");
        assert_eq!(r.header("cache-control"), Some("no-store"));
        assert!(r.header("content-type").is_none());
    }
}

/// S4.6 slice 1: the `VersioningConfiguration` a stock AWS SDK sends (oracle: the AWS PutBucketVersioning request
/// shape, written as literals). PRESERVE: Enabled and Suspended, with the declaration and namespace, and with
/// `MfaDelete` `Disabled`. DENY: no Status (nothing to change), an unknown state, a second Status, an unknown element,
/// a DTD, trailing bytes, an over-bound and an empty body; `MfaDelete` `Enabled` is 501, never ignored.
#[test]
fn parse_versioning_preserve_and_deny() {
    let ns = "xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"";
    let doc =
        |inner: &str| format!("<VersioningConfiguration {ns}>{inner}</VersioningConfiguration>");
    assert_eq!(
        parse_versioning(
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}",
                doc("<Status>Enabled</Status>")
            )
            .as_bytes()
        )
        .expect("Enabled"),
        VersioningStatus::Enabled
    );
    assert_eq!(
        parse_versioning(doc("<Status>Suspended</Status>").as_bytes()).expect("Suspended"),
        VersioningStatus::Suspended
    );
    assert_eq!(
        parse_versioning(doc("<MfaDelete>Disabled</MfaDelete><Status>Enabled</Status>").as_bytes())
            .expect("MfaDelete Disabled"),
        VersioningStatus::Enabled
    );
    assert_eq!(VersioningStatus::Enabled.wire(), 2);
    assert_eq!(VersioningStatus::Suspended.wire(), 3);
    for bad in [
        doc(""),
        doc("<Status>enabled</Status>"),
        doc("<Status>Enabled</Status><Status>Suspended</Status>"),
        doc("<Status>Enabled</Status><Other>x</Other>"),
        format!("<!DOCTYPE x>{}", doc("<Status>Enabled</Status>")),
        format!("{}<x/>", doc("<Status>Enabled</Status>")),
        format!("{}{}", doc("<Status>Enabled</Status>"), " ".repeat(1024)),
    ] {
        assert_eq!(
            code(parse_versioning(bad.as_bytes())),
            codes::S3_XML_MALFORMED,
            "{bad}"
        );
    }
    assert_eq!(code(parse_versioning(b"")), codes::S3_MISSING_BODY);
    assert_eq!(
        code(parse_versioning(
            doc("<Status>Enabled</Status><MfaDelete>Enabled</MfaDelete>").as_bytes()
        )),
        codes::S3_HEADER_UNSUPPORTED
    );
}

/// S4.6 slice 1: PutBucketVersioning's head. PRESERVE: a body with an SDK's Content-MD5, and with none. DENY: an
/// `x-amz-mfa` header (501), an empty body, a body over 1 KiB (from its declared length), a bad bucket name. And the
/// success is `200` with no body.
#[test]
fn put_bucket_versioning_args_preserve_and_deny() {
    let put = |bucket: &[u8], framing, headers| {
        put_bucket_versioning_args(&req(
            S3OperationId::PutBucketVersioning,
            Some(bucket),
            framing,
            headers,
        ))
    };
    let n = Framing::Length(120);
    assert_eq!(put(b"photos", n, vec![]).expect("no digest").body_len, 120);
    assert!(matches!(
        put(
            b"photos",
            n,
            vec![(b"content-md5", b"1B2M2Y8AsgTpgAmY7PhCfg==")]
        )
        .map(|a| a.digest),
        Ok(Some(BodyDigest::Md5(_)))
    ));
    assert_eq!(
        code(put(b"photos", n, vec![(b"x-amz-mfa", b"1234 567890")])),
        codes::S3_HEADER_UNSUPPORTED
    );
    assert_eq!(
        code(put(b"photos", Framing::Length(0), vec![])),
        codes::S3_MISSING_BODY
    );
    assert_eq!(
        code(put(
            b"photos",
            Framing::Length(VERSIONING_BODY_MAX + 1),
            vec![]
        )),
        codes::S3_XML_MALFORMED
    );
    assert!(put(b"photos", Framing::Length(VERSIONING_BODY_MAX), vec![]).is_ok());
    assert_eq!(code(put(b"Bad_Name", n, vec![])), dm::DM_INVALID_NAME);
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let r = a.render_success(SuccessOutcome::PutBucketVersioning, &rid());
    assert_eq!((r.status, r.body.len()), (200, 0));
}

/// A request of `op` on bucket `photos` with the raw query `query`.
fn grant_req<'a>(
    op: S3OperationId,
    query: &'a [u8],
    framing: Framing,
    headers: Vec<(&'a [u8], &'a [u8])>,
) -> ParsedRequest<'a> {
    grant_req_on(op, b"photos", query, framing, headers)
}

/// A request of `op` on `bucket` with the raw query `query`.
fn grant_req_on<'a>(
    op: S3OperationId,
    bucket: &[u8],
    query: &'a [u8],
    framing: Framing,
    headers: Vec<(&'a [u8], &'a [u8])>,
) -> ParsedRequest<'a> {
    ParsedRequest::new(ParsedParts {
        head_len: 0,
        method: if op == S3OperationId::CreateDestinationGrant {
            b"POST"
        } else {
            b"DELETE"
        },
        raw_path: b"/photos",
        raw_query: query,
        headers,
        authority: b"s3.example",
        framing,
        expect_continue: false,
        keep_alive: true,
        op,
        bucket: Some(bucket.to_vec()),
        key: None,
        addressing: Addressing::Path,
        access_key_id: AccessKeyId::new(b"AKIDEXAMPLE").expect("akid"),
        date: SigV4Date::new(*b"20261106").expect("date"),
        region: region(),
        request_id: rid(),
    })
}

/// WP-D2-05 task 2 PR-2: CreateDestinationGrant's head. PRESERVE: 64 lowercase hex digits read as the 32 digest bytes
/// (oracle: the bytes written as literals), with no body and with an empty one. DENY, each 400 `InvalidArgument`
/// (`DM_NON_CANONICAL_TEXT`): no value, an empty, a 63- and a 65-digit value, uppercase hex, a non-hex digit; a body
/// is refused (`S3_OPERATION_UNSUPPORTED`), as for every no-body bucket op; a bad bucket name is `DM_INVALID_NAME`.
#[test]
fn create_destination_grant_args_preserve_and_deny() {
    let args = |q: &str, framing| {
        create_destination_grant_args(&grant_req(
            S3OperationId::CreateDestinationGrant,
            q.as_bytes(),
            framing,
            vec![],
        ))
    };
    let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let want: [u8; 32] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
        0xEE, 0xFF,
    ];
    let q = format!("x-nv-stx-destination-grants={hex}");
    let plain = args(&q, Framing::None).expect("a digest");
    assert_eq!(plain.release_digest, want);
    // S4.25 PRESERVE: the actions header absent is the write-only grant
    assert!(!plain.allow_delete);
    // S3.9 1b REGRESSION: no source-bucket or grantee header is main's grant
    assert_eq!((plain.source_bucket, plain.grantee), (None, None));
    let empty = args(&q, Framing::Length(0)).expect("an empty body");
    assert_eq!(empty.release_digest, want);
    assert!(!empty.allow_delete);
    let upper = format!("x-nv-stx-destination-grants={}", hex.to_ascii_uppercase());
    let short = format!("x-nv-stx-destination-grants={}", &hex[1..]);
    let long = format!("x-nv-stx-destination-grants={hex}0");
    let nonhex = format!("x-nv-stx-destination-grants=g{}", &hex[1..]);
    for bad in [
        "x-nv-stx-destination-grants",
        "x-nv-stx-destination-grants=",
        short.as_str(),
        long.as_str(),
        upper.as_str(),
        nonhex.as_str(),
    ] {
        let e = args(bad, Framing::None).expect_err(bad);
        assert_eq!(e.error().code(), dm::DM_NON_CANONICAL_TEXT, "{bad}");
        let s3 =
            nv_stx_errors::map::s3::to_s3(e.error(), nv_stx_errors::map::s3::S3Resource::Bucket);
        assert_eq!((s3.http, s3.code), (400, "InvalidArgument"), "{bad}");
    }
    assert_eq!(
        code(args(&q, Framing::Length(1))),
        codes::S3_OPERATION_UNSUPPORTED
    );
    let bad_name = grant_req_on(
        S3OperationId::CreateDestinationGrant,
        b"Bad_Name",
        q.as_bytes(),
        Framing::None,
        vec![],
    );
    assert_eq!(
        code(create_destination_grant_args(&bad_name)),
        dm::DM_INVALID_NAME
    );
}

/// S3.9 1b: CreateDestinationGrant's two optional headers (already signed: `parse_head` refuses either unsigned).
/// ALLOW: a source bucket name with a canonical `PrincipalId` grantee reads as that name and that principal (oracle:
/// `PrincipalId::to_text` of known bytes); the request's own bucket as source needs no grantee; a grantee alone is
/// read. DENY: a repeated or invalid source name (`DM_INVALID_NAME`), a repeated, uppercase, other-kind or all-zero
/// grantee (`DM_INVALID_ID`), and another source bucket with no grantee (`DM_INVALID_ID`), each 400 `InvalidArgument`.
#[test]
fn create_destination_grant_source_and_grantee_headers() {
    let leak = |s: String| -> &'static [u8] { Box::leak(s.into_boxed_str()).as_bytes() };
    let q = leak(format!("x-nv-stx-destination-grants={}", "d1".repeat(32)));
    let args = |headers: Vec<(&'static [u8], &'static [u8])>| {
        create_destination_grant_args(&grant_req(
            S3OperationId::CreateDestinationGrant,
            q,
            Framing::None,
            headers,
        ))
    };
    let p = nv_stx_types::id::PrincipalId::from_bytes([0x50; 16]).expect("id");
    let text: &'static str = Box::leak(p.to_text().into_boxed_str());
    assert!(text.starts_with("pr_"), "{text}");
    let src: &[u8] = b"x-nv-stx-grant-source-bucket";
    let who: &[u8] = b"x-nv-stx-grant-grantee";
    // ALLOW
    let a = args(vec![(src, b"thumbs".as_slice()), (who, text.as_bytes())]).expect("both");
    assert_eq!(
        (a.source_bucket.as_deref(), a.grantee),
        (Some(b"thumbs".as_slice()), Some(p))
    );
    let same = args(vec![(
        b"X-Nv-Stx-Grant-Source-Bucket".as_slice(),
        b"photos".as_slice(),
    )])
    .expect("its own bucket");
    assert_eq!(
        (same.source_bucket.as_deref(), same.grantee),
        (Some(b"photos".as_slice()), None)
    );
    let alone = args(vec![(who, text.as_bytes())]).expect("a grantee alone");
    assert_eq!((alone.source_bucket, alone.grantee), (None, Some(p)));
    // DENY
    let upper = leak(text.to_ascii_uppercase());
    let other_kind = leak(
        nv_stx_types::id::BucketId::from_bytes([0x50; 16])
            .expect("id")
            .to_text(),
    );
    let zero = leak(format!("pr_{}", "0".repeat(26)));
    for (what, headers, want) in [
        (
            "two source buckets",
            vec![
                (src, b"thumbs".as_slice()),
                (src, b"thumbs".as_slice()),
                (who, text.as_bytes()),
            ],
            dm::DM_INVALID_NAME,
        ),
        (
            "an invalid source name",
            vec![(src, b"Bad_Name".as_slice()), (who, text.as_bytes())],
            dm::DM_INVALID_NAME,
        ),
        (
            "an empty source name",
            vec![(src, b"".as_slice()), (who, text.as_bytes())],
            dm::DM_INVALID_NAME,
        ),
        (
            "two grantees",
            vec![
                (src, b"thumbs".as_slice()),
                (who, text.as_bytes()),
                (who, text.as_bytes()),
            ],
            dm::DM_INVALID_ID,
        ),
        (
            "an uppercase grantee",
            vec![(src, b"thumbs".as_slice()), (who, upper)],
            dm::DM_INVALID_ID,
        ),
        (
            "another kind's ID",
            vec![(src, b"thumbs".as_slice()), (who, other_kind)],
            dm::DM_INVALID_ID,
        ),
        (
            "the all-zero grantee",
            vec![(src, b"thumbs".as_slice()), (who, zero)],
            dm::DM_INVALID_ID,
        ),
        (
            "another source bucket with no grantee",
            vec![(src, b"thumbs".as_slice())],
            dm::DM_INVALID_ID,
        ),
    ] {
        let e = args(headers).expect_err(what);
        assert_eq!(e.error().code(), want, "{what}");
        let s3 =
            nv_stx_errors::map::s3::to_s3(e.error(), nv_stx_errors::map::s3::S3Resource::Bucket);
        assert_eq!((s3.http, s3.code), (400, "InvalidArgument"), "{what}");
    }
}

/// S4.25: CreateDestinationGrant's `x-nv-stx-grant-actions` header. ALLOW: `mutation.delete`, given once (any case of
/// the header name), sets `allow_delete` beside the digest. PRESERVE: the header absent is the write-only grant
/// (`allow_delete` false). DENY, each 400 `InvalidArgument` (`DM_NON_CANONICAL_TEXT`): an empty value, another action,
/// the full action ID, another case, a list, and the header given twice (even both `mutation.delete`).
#[test]
fn create_destination_grant_actions_header_allow_and_deny() {
    let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let q = format!("x-nv-stx-destination-grants={hex}");
    let args = |headers: Vec<(&[u8], &[u8])>| {
        create_destination_grant_args(&grant_req(
            S3OperationId::CreateDestinationGrant,
            q.as_bytes(),
            Framing::None,
            headers,
        ))
    };
    let absent = args(vec![]).expect("no header");
    assert!(!absent.allow_delete, "no header is a write-only grant");
    assert_eq!(absent.release_digest[..2], [0x00, 0x11]);
    for name in [&b"x-nv-stx-grant-actions"[..], b"X-Nv-Stx-Grant-Actions"] {
        let a = args(vec![(name, GRANT_ACTION_MUTATION_DELETE)]).expect("mutation.delete");
        assert!(a.allow_delete, "{}", String::from_utf8_lossy(name));
        assert_eq!(a.release_digest, absent.release_digest);
    }
    let one = |v: &'static str| vec![(GRANT_ACTIONS_HEADER, v.as_bytes())];
    let twice = vec![
        (GRANT_ACTIONS_HEADER, GRANT_ACTION_MUTATION_DELETE),
        (GRANT_ACTIONS_HEADER, GRANT_ACTION_MUTATION_DELETE),
    ];
    for bad in [
        one(""),
        one("derived.create"),
        one("nvstx:mutation.delete"),
        one("Mutation.Delete"),
        one("mutation.delete,derived.create"),
        twice,
    ] {
        let shown = format!("{bad:?}");
        let e = args(bad).expect_err(&shown);
        assert_eq!(e.error().code(), dm::DM_NON_CANONICAL_TEXT, "{shown}");
        let s3 =
            nv_stx_errors::map::s3::to_s3(e.error(), nv_stx_errors::map::s3::S3Resource::Bucket);
        assert_eq!((s3.http, s3.code), (400, "InvalidArgument"), "{shown}");
    }
}

/// WP-D2-05 task 2 PR-2: RevokeDestinationGrant's head. PRESERVE: a grant's canonical text reads as that grant (oracle:
/// `DestinationGrantId::to_text` of known bytes). DENY, each 400 `InvalidArgument` (`DM_INVALID_ID`): no value, an
/// empty one, uppercase text, another kind's prefix, a truncated one, the all-zero ID; a body is refused.
#[test]
fn revoke_destination_grant_args_preserve_and_deny() {
    let args = |q: &str, framing| {
        revoke_destination_grant_args(&grant_req(
            S3OperationId::RevokeDestinationGrant,
            q.as_bytes(),
            framing,
            vec![],
        ))
    };
    let g = nv_stx_types::id::DestinationGrantId::from_bytes([0xD8; 16]).expect("id");
    let text = g.to_text();
    assert!(text.starts_with("gt_") && text.len() == 29, "{text}");
    let q = format!("x-nv-stx-destination-grant={text}");
    assert_eq!(args(&q, Framing::None).expect("a grant"), g);
    let upper = format!("x-nv-stx-destination-grant={}", text.to_ascii_uppercase());
    let other_kind = format!(
        "x-nv-stx-destination-grant={}",
        nv_stx_types::id::BucketId::from_bytes([0xD8; 16])
            .expect("id")
            .to_text()
    );
    let truncated = format!("x-nv-stx-destination-grant={}", &text[..28]);
    let zero = format!("x-nv-stx-destination-grant=gt_{}", "0".repeat(26));
    for bad in [
        "x-nv-stx-destination-grant",
        "x-nv-stx-destination-grant=",
        upper.as_str(),
        other_kind.as_str(),
        truncated.as_str(),
        zero.as_str(),
    ] {
        let e = args(bad, Framing::None).expect_err(bad);
        assert_eq!(e.error().code(), dm::DM_INVALID_ID, "{bad}");
        let s3 =
            nv_stx_errors::map::s3::to_s3(e.error(), nv_stx_errors::map::s3::S3Resource::Object);
        assert_eq!((s3.http, s3.code), (400, "InvalidArgument"), "{bad}");
    }
    assert_eq!(
        code(args(&q, Framing::Length(4))),
        codes::S3_OPERATION_UNSUPPORTED
    );
}

/// WP-D2-05 task 2 PR-2: the success renderings. CreateDestinationGrant is `200` with the `CreateDestinationGrantResult`
/// document naming the grant's canonical text exactly once; a value outside the canonical form is a 500 with no body,
/// never a partial document. RevokeDestinationGrant is `204` with no body.
#[test]
fn destination_grant_successes_render() {
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let text = nv_stx_types::id::DestinationGrantId::from_bytes([0xD8; 16])
        .expect("id")
        .to_text();
    let r = a.render_success(
        SuccessOutcome::CreateDestinationGrant { grant_id: &text },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("application/xml"));
    assert_eq!(
        core::str::from_utf8(&r.body).expect("utf-8"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CreateDestinationGrantResult><GrantId>{text}</GrantId></CreateDestinationGrantResult>"
        )
    );
    for bad in ["", "gt_<x>", "bk_0123456789abcdefghjkmnpqrs", "gt_short"] {
        let r = a.render_success(
            SuccessOutcome::CreateDestinationGrant { grant_id: bad },
            &rid(),
        );
        assert_eq!((r.status, r.body.len()), (500, 0), "{bad}");
    }
    let r = a.render_success(SuccessOutcome::RevokeDestinationGrant, &rid());
    assert_eq!((r.status, r.body.len()), (204, 0));
}

/// S4.6 Object Lock slice 2: the `ObjectLockConfiguration` document. Oracle: the AWS PutObjectLockConfiguration
/// request shape written as literals. PRESERVE: Object Lock enabled alone; a GOVERNANCE rule in Days and a COMPLIANCE
/// rule in Years at their bounds; whitespace and the XML declaration. DENY: each on the same document, one change at
/// a time: no body, no `ObjectLockEnabled`, `Disabled`, both Days and Years, neither, 0, a leading zero, past the
/// bound, a second Rule, an unknown element, another mode, a DTD, and a body past 1 KiB.
#[test]
fn parse_object_lock_configuration_preserve_and_deny() {
    let ns = "xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"";
    let doc =
        |inner: &str| format!("<ObjectLockConfiguration {ns}>{inner}</ObjectLockConfiguration>");
    let enabled = "<ObjectLockEnabled>Enabled</ObjectLockEnabled>";
    let rule = |r: &str| format!("{enabled}<Rule><DefaultRetention>{r}</DefaultRetention></Rule>");
    let parse = |s: &str| parse_object_lock_configuration(s.as_bytes());
    let malformed = |s: &str| assert_eq!(code(parse(s)), codes::S3_XML_MALFORMED, "{s}");

    assert_eq!(
        parse(&doc(enabled)).expect("enabled only"),
        ObjectLockConfiguration {
            default_retention: None
        }
    );
    let gov = parse(&format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}",
        doc(&format!(
            "\n  {}\n",
            rule("<Mode>GOVERNANCE</Mode>\n<Days>36500</Days>")
        ))
    ))
    .expect("GOVERNANCE, Days at the bound");
    assert_eq!(
        gov.default_retention,
        Some(DefaultRetention {
            mode: RetentionMode::Governance,
            period: RetentionPeriod::Days(36_500)
        })
    );
    let comp = parse(&doc(&rule("<Years>100</Years><Mode>COMPLIANCE</Mode>")))
        .expect("COMPLIANCE, Years at the bound, either order");
    assert_eq!(
        comp.default_retention,
        Some(DefaultRetention {
            mode: RetentionMode::Compliance,
            period: RetentionPeriod::Years(100)
        })
    );
    assert!(parse(&doc(&rule("<Mode>GOVERNANCE</Mode><Days>1</Days>"))).is_ok());

    assert_eq!(code(parse("")), codes::S3_MISSING_BODY);
    malformed(&doc(""));
    malformed(&doc("<ObjectLockEnabled>Disabled</ObjectLockEnabled>"));
    malformed(&doc(&format!("{enabled}{enabled}")));
    malformed(&doc(&rule(
        "<Mode>GOVERNANCE</Mode><Days>1</Days><Years>1</Years>",
    )));
    malformed(&doc(&rule("<Mode>GOVERNANCE</Mode>")));
    malformed(&doc(&rule("<Days>1</Days>")));
    malformed(&doc(&rule("<Mode>GOVERNANCE</Mode><Days>0</Days>")));
    malformed(&doc(&rule("<Mode>GOVERNANCE</Mode><Days>01</Days>")));
    malformed(&doc(&rule("<Mode>GOVERNANCE</Mode><Days>36501</Days>")));
    malformed(&doc(&rule("<Mode>GOVERNANCE</Mode><Years>101</Years>")));
    malformed(&doc(&rule("<Mode>GOVERNANCE</Mode><Days>-1</Days>")));
    malformed(&doc(&rule("<Mode>governance</Mode><Days>1</Days>")));
    malformed(&doc(&rule(
        "<Mode>GOVERNANCE</Mode><Mode>COMPLIANCE</Mode><Days>1</Days>",
    )));
    malformed(&doc(&format!(
        "{}<Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule>",
        rule("<Mode>GOVERNANCE</Mode><Days>1</Days>")
    )));
    malformed(&doc(&format!("{enabled}<Rule></Rule>")));
    malformed(&doc(&format!("{enabled}<Token>x</Token>")));
    malformed(&doc(&rule(
        "<Mode>GOVERNANCE</Mode><Days>1</Days><Expiration>1</Expiration>",
    )));
    malformed(&format!(
        "<!DOCTYPE x [<!ENTITY e \"Enabled\">]>{}",
        doc(enabled)
    ));
    let long = doc(&format!("{enabled}{}", " ".repeat(1_024)));
    malformed(&long);
}

/// S4.6 Object Lock slice 2: the GET document renders the configuration the parser reads back unchanged (round
/// trip), with Object Lock always `Enabled`.
#[test]
fn render_object_lock_configuration_round_trips() {
    for c in [
        ObjectLockConfiguration {
            default_retention: None,
        },
        ObjectLockConfiguration {
            default_retention: Some(DefaultRetention {
                mode: RetentionMode::Governance,
                period: RetentionPeriod::Days(30),
            }),
        },
        ObjectLockConfiguration {
            default_retention: Some(DefaultRetention {
                mode: RetentionMode::Compliance,
                period: RetentionPeriod::Years(7),
            }),
        },
    ] {
        let body = render_object_lock_configuration(&c);
        assert!(body.starts_with(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert_eq!(
            parse_object_lock_configuration(&body).expect("round trip"),
            c
        );
    }
    assert_eq!(
        render_object_lock_configuration(&ObjectLockConfiguration {
            default_retention: Some(DefaultRetention {
                mode: RetentionMode::Compliance,
                period: RetentionPeriod::Years(7),
            }),
        }),
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ObjectLockConfiguration \
          xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule>\
          <DefaultRetention><Mode>COMPLIANCE</Mode><Years>7</Years></DefaultRetention></Rule>\
          </ObjectLockConfiguration>"
            .to_vec()
    );
}

/// S4.6 Object Lock slice 2: PutObjectLockConfiguration's head. PRESERVE: a body with an SDK's Content-MD5, and with
/// none. DENY on the same request: `x-amz-bucket-object-lock-token` and `x-amz-mfa` (501, refused, never ignored),
/// an empty body, a body over 1 KiB (from its declared length), a bad bucket name.
#[test]
fn put_object_lock_configuration_args_preserve_and_deny() {
    let put = |bucket: &[u8], framing, headers| {
        put_object_lock_configuration_args(&req(
            S3OperationId::PutObjectLockConfiguration,
            Some(bucket),
            framing,
            headers,
        ))
    };
    let n = Framing::Length(200);
    assert_eq!(put(b"photos", n, vec![]).expect("no digest").body_len, 200);
    assert!(matches!(
        put(
            b"photos",
            n,
            vec![(b"content-md5", b"1B2M2Y8AsgTpgAmY7PhCfg==")]
        )
        .map(|a| a.digest),
        Ok(Some(BodyDigest::Md5(_)))
    ));
    for h in [&b"x-amz-bucket-object-lock-token"[..], b"x-amz-mfa"] {
        assert_eq!(
            code(put(b"photos", n, vec![(h, b"token")])),
            codes::S3_HEADER_UNSUPPORTED
        );
    }
    assert_eq!(
        code(put(b"photos", Framing::Length(0), vec![])),
        codes::S3_MISSING_BODY
    );
    assert_eq!(
        code(put(
            b"photos",
            Framing::Length(OBJECT_LOCK_BODY_MAX + 1),
            vec![]
        )),
        codes::S3_XML_MALFORMED
    );
    assert!(put(b"photos", Framing::Length(OBJECT_LOCK_BODY_MAX), vec![]).is_ok());
    assert_eq!(code(put(b"Bad_Name", n, vec![])), dm::DM_INVALID_NAME);
}

/// S4.6 Object Lock slice 2: PutObjectLockConfiguration renders 200 with no body; GetObjectLockConfiguration 200 with
/// the document framed verbatim, `application/xml`.
#[test]
fn object_lock_configuration_outcomes_render_as_s3_answers() {
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let r = a.render_success(SuccessOutcome::PutObjectLockConfiguration, &rid());
    assert_eq!((r.status, r.body.len()), (200, 0));
    let document = render_object_lock_configuration(&ObjectLockConfiguration {
        default_retention: Some(DefaultRetention {
            mode: RetentionMode::Governance,
            period: RetentionPeriod::Days(30),
        }),
    });
    let r = a.render_success(
        SuccessOutcome::GetObjectLockConfiguration {
            document: document.clone(),
        },
        &rid(),
    );
    assert_eq!((r.status, &r.body), (200, &document));
    assert!(
        r.headers
            .iter()
            .any(|(n, v)| *n == "Content-Type" && v == "application/xml")
    );
}

/// SEAM-21 slice 1: GetBucketLimits' head is DeleteBucket's. PRESERVE: no body, an empty one. DENY: a body
/// (`S3_OPERATION_UNSUPPORTED`), a conditional (`S3_HEADER_UNSUPPORTED`: the read is never conditional), a bad name.
#[test]
fn get_bucket_limits_args_preserve_and_deny() {
    let get = |bucket: &[u8], framing, headers| {
        get_bucket_limits_args(&req(
            S3OperationId::GetBucketLimits,
            Some(bucket),
            framing,
            headers,
        ))
    };
    assert!(get(b"photos", Framing::None, vec![]).is_ok());
    assert!(get(b"photos", Framing::Length(0), vec![]).is_ok());
    assert_eq!(
        code(get(b"photos", Framing::Length(2), vec![])),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(get(
            b"photos",
            Framing::None,
            vec![(b"if-match", b"\"lim-1\"")]
        )),
        codes::S3_HEADER_UNSUPPORTED
    );
    assert_eq!(
        code(get(b"Bad_Name", Framing::None, vec![])),
        dm::DM_INVALID_NAME
    );
}

/// SEAM-21 slice 1: PutBucketLimits' head. PRESERVE: a body with `If-Match: "lim-0"` (no document yet) and
/// `"lim-17"`, read as generations 0 and 17, with or without a digest; a body at the 4 KiB bound. DENY: no `If-Match`
/// (`ERR_PRECONDITION_REQUIRED`), two of them, `*`, a weak or another ETag (`ERR_REVISION_CONFLICT`, 412
/// `PreconditionFailed`), another conditional (`S3_HEADER_UNSUPPORTED`), no body (`S3_MISSING_BODY`), a body over the
/// bound (`ADM_LIMIT_ENCODING_INVALID`, 400 `InvalidArgument`), a chunked body, a bad name.
#[test]
fn put_bucket_limits_args_preserve_and_deny() {
    let put = |bucket: &[u8], framing, headers| {
        put_bucket_limits_args(&req(
            S3OperationId::PutBucketLimits,
            Some(bucket),
            framing,
            headers,
        ))
    };
    let n = Framing::Length(64);
    let m: &[u8] = b"if-match";
    let a0 = put(b"photos", n, vec![(m, b"\"lim-0\"")]).expect("lim-0");
    assert_eq!((a0.body_len, a0.expected_generation), (64, 0));
    assert!(a0.digest.is_none());
    let a17 = put(
        b"photos",
        n,
        vec![
            (b"If-Match", b"\"lim-17\""),
            (b"content-md5", b"1B2M2Y8AsgTpgAmY7PhCfg=="),
        ],
    )
    .expect("lim-17");
    assert_eq!(a17.expected_generation, 17);
    assert!(matches!(a17.digest, Some(BodyDigest::Md5(_))));
    assert!(
        put(
            b"photos",
            Framing::Length(LIMITS_BODY_MAX),
            vec![(m, b"\"lim-1\"")]
        )
        .is_ok()
    );
    // DENY: the If-Match
    assert_eq!(
        code(put(b"photos", n, vec![])),
        err::ERR_PRECONDITION_REQUIRED
    );
    for bad in [
        &b"*"[..],
        b"W/\"lim-1\"",
        b"\"lim-01\"",
        b"\"lim-\"",
        b"\"lim-1\", \"lim-2\"",
        b"\"abc\"",
        b"lim-1",
    ] {
        let e = put(b"photos", n, vec![(m, bad)]).expect_err("a bad If-Match");
        assert_eq!(
            e.error().code(),
            err::ERR_REVISION_CONFLICT,
            "{}",
            String::from_utf8_lossy(bad)
        );
        let s3 =
            nv_stx_errors::map::s3::to_s3(e.error(), nv_stx_errors::map::s3::S3Resource::Bucket);
        assert_eq!((s3.http, s3.code), (412, "PreconditionFailed"));
    }
    assert_eq!(
        code(put(
            b"photos",
            n,
            vec![(m, b"\"lim-1\""), (m, b"\"lim-1\"")]
        )),
        err::ERR_REVISION_CONFLICT
    );
    // DENY: every other conditional is still refused
    assert_eq!(
        code(put(
            b"photos",
            n,
            vec![(m, b"\"lim-1\""), (b"if-none-match", b"*")]
        )),
        codes::S3_HEADER_UNSUPPORTED
    );
    // DENY: the body
    assert_eq!(
        code(put(b"photos", Framing::Length(0), vec![(m, b"\"lim-1\"")])),
        codes::S3_MISSING_BODY
    );
    let e = put(
        b"photos",
        Framing::Length(LIMITS_BODY_MAX + 1),
        vec![(m, b"\"lim-1\"")],
    )
    .expect_err("over the bound");
    assert_eq!(
        e.error().code(),
        nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID
    );
    let s3 = nv_stx_errors::map::s3::to_s3(e.error(), nv_stx_errors::map::s3::S3Resource::Bucket);
    assert_eq!((s3.http, s3.code), (400, "InvalidArgument"));
    assert_eq!(
        code(put(b"photos", Framing::Chunked, vec![(m, b"\"lim-1\"")])),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(put(b"Bad_Name", n, vec![(m, b"\"lim-1\"")])),
        dm::DM_INVALID_NAME
    );
}

/// SEAM-21 slice 1: the success renderings. GetBucketLimits is `200` with the view verbatim, `application/json` and
/// the document's ETag (`"lim-0"` for none); PutBucketLimits is `200` with no body and the new ETag.
#[test]
fn bucket_limits_successes_render() {
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let view = br#"{"scope":"bucket","generation":"0"}"#.to_vec();
    let r = a.render_success(
        SuccessOutcome::GetBucketLimits {
            document: view.clone(),
            generation: 0,
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(r.header("etag"), Some("\"lim-0\""));
    assert_eq!(r.body, view);
    let r = a.render_success(SuccessOutcome::PutBucketLimits { generation: 18 }, &rid());
    assert_eq!((r.status, r.body.len()), (200, 0));
    assert_eq!(r.header("etag"), Some("\"lim-18\""));
}
