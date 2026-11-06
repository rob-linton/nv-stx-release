//! DeleteObjects' checks, digest, document and result (SEAM-07 §3.14, §3.3). Oracles: the document botocore sends for
//! `aws s3 rm --recursive` written as a literal; its MD5, CRC32 and SHA-256 computed by Python's `hashlib`/`zlib`
//! (independent of this crate); the AWS `DeleteResult` shape. Every DENY is paired with a PRESERVE on the same input.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests"
)]

use nv_stx_errors::{ErrorCode, auz, err, s3 as codes};
use nv_stx_s3::adapter::ParsedParts;
use nv_stx_s3::op::{Addressing, S3OperationId};
use nv_stx_s3::sigv4::{AccessKeyId, SigV4Date, SigningRegion};
use nv_stx_types::id::TypedId;

use super::*;

/// What botocore sends (declaration, namespace, an escaped `&`, Quiet last).
const BODY: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Object><Key>p/a.txt</Key></Object><Object><Key>p/b &amp; c.txt</Key></Object><Quiet>true</Quiet></Delete>";
/// Python: `base64.b64encode(hashlib.md5(BODY).digest())`.
const MD5: &[u8] = b"QsGfEdLjEB79JO30F4394A==";
/// Python: `base64.b64encode(zlib.crc32(BODY).to_bytes(4, "big"))`.
const CRC32: &[u8] = b"WNTDEA==";
/// Python: `base64.b64encode(hashlib.sha256(BODY).digest())`.
const SHA256: &[u8] = b"ubjJr43aSf98NzcEuXM9ViGE7KRBY6bpc8PZ0eIlU3U=";

fn req<'a>(framing: Framing, headers: Vec<(&'a [u8], &'a [u8])>) -> ParsedRequest<'a> {
    ParsedRequest::new(ParsedParts {
        head_len: 0,
        method: b"POST",
        raw_path: b"/b",
        raw_query: b"delete",
        headers,
        authority: b"s3.example",
        framing,
        expect_continue: false,
        keep_alive: true,
        op: S3OperationId::DeleteObjects,
        bucket: Some(b"b".to_vec()),
        key: None,
        addressing: Addressing::Path,
        access_key_id: AccessKeyId::new(b"AKIDEXAMPLE").expect("akid"),
        date: SigV4Date::new(*b"20261106").expect("date"),
        region: SigningRegion::new(b"us-east-1").expect("region"),
        request_id: TypedId::from_bytes([0x44; 16]).expect("id"),
    })
}

fn code<T: core::fmt::Debug>(r: Result<T, S3Error>) -> ErrorCode {
    r.expect_err("refused").error().code()
}

fn len() -> Framing {
    Framing::Length(BODY.len() as u64)
}

#[test]
fn the_head_needs_a_length_framed_body_and_exactly_one_digest() {
    // PRESERVE: each served digest header
    let a = delete_objects_args(&req(len(), vec![(b"Content-MD5", MD5)])).expect("md5");
    assert_eq!(a.body_len, BODY.len() as u64);
    assert!(matches!(a.digest, BodyDigest::Md5(_)));
    for (h, v, alg) in [
        (&b"x-amz-checksum-crc32"[..], CRC32, Algorithm::Crc32),
        (b"X-Amz-Checksum-Sha256", SHA256, Algorithm::Sha256),
    ] {
        let a = delete_objects_args(&req(
            len(),
            vec![(h, v), (b"x-amz-sdk-checksum-algorithm", b"CRC32")],
        ))
        .expect("checksum");
        assert!(matches!(a.digest, BodyDigest::Checksum(x, _) if x == alg));
    }
    // DENY: no digest, a malformed one, two of them, an algorithm not served
    for (headers, want) in [
        (vec![], codes::S3_DIGEST_MALFORMED),
        (
            vec![(&b"content-md5"[..], &b"not base64!"[..])],
            codes::S3_DIGEST_MALFORMED,
        ),
        (vec![(b"content-md5", CRC32)], codes::S3_DIGEST_MALFORMED),
        (
            vec![(b"x-amz-checksum-crc32", MD5)],
            codes::S3_DIGEST_MALFORMED,
        ),
        (
            vec![(b"content-md5", MD5), (b"x-amz-checksum-crc32", CRC32)],
            codes::S3_DIGEST_MALFORMED,
        ),
        (
            vec![(b"x-amz-checksum-sha1", MD5)],
            codes::S3_HEADER_UNSUPPORTED,
        ),
        (
            vec![
                (b"content-md5", MD5),
                (b"x-amz-bypass-governance-retention", b"true"),
            ],
            codes::S3_HEADER_UNSUPPORTED,
        ),
        (
            vec![
                (b"content-md5", MD5),
                (b"x-amz-expected-bucket-owner", b"1"),
            ],
            codes::S3_HEADER_UNSUPPORTED,
        ),
    ] {
        assert_eq!(
            code(delete_objects_args(&req(len(), headers.clone()))),
            want,
            "{headers:?}"
        );
    }
    // DENY: framing (the same digest accepted above)
    let md5 = || vec![(&b"Content-MD5"[..], MD5)];
    assert_eq!(
        code(delete_objects_args(&req(Framing::None, md5()))),
        codes::S3_MISSING_BODY
    );
    assert_eq!(
        code(delete_objects_args(&req(Framing::Length(0), md5()))),
        codes::S3_MISSING_BODY
    );
    assert_eq!(
        code(delete_objects_args(&req(Framing::Chunked, md5()))),
        codes::S3_MISSING_CONTENT_LENGTH
    );
    assert!(delete_objects_args(&req(Framing::Length(BODY_MAX), md5())).is_ok());
    assert_eq!(
        code(delete_objects_args(&req(
            Framing::Length(BODY_MAX + 1),
            md5()
        ))),
        codes::S3_CONTROL_TOO_LARGE
    );
}

#[test]
fn the_body_is_compared_with_its_digest() {
    for (h, v, bad) in [
        (&b"content-md5"[..], MD5, codes::S3_CONTENT_MD5_MISMATCH),
        (b"x-amz-checksum-crc32", CRC32, codes::S3_CHECKSUM_MISMATCH),
        (
            b"x-amz-checksum-sha256",
            SHA256,
            codes::S3_CHECKSUM_MISMATCH,
        ),
    ] {
        let a = delete_objects_args(&req(len(), vec![(h, v)])).unwrap();
        // PRESERVE: the body the digest was computed over
        check_digest(&a.digest, BODY).expect("matches");
        // DENY: one byte changed
        let mut other = BODY.to_vec();
        *other.last_mut().unwrap() = b' ';
        assert_eq!(code(check_digest(&a.digest, &other)), bad);
    }
}

#[test]
fn botocores_document_parses_and_duplicates_count_once() {
    let d = parse_delete(BODY).unwrap();
    assert!(d.quiet);
    assert_eq!(d.keys, vec![b"p/a.txt".to_vec(), b"p/b & c.txt".to_vec()]);
    // no declaration, no namespace, whitespace, no Quiet, a repeated key, UTF-8 bytes kept
    let other = "<Delete>\n  <Object><Key>k1</Key></Object>\n  <Object><Key>caf\u{e9}</Key></Object>\n  \
                 <Object><Key>k1</Key></Object>\n</Delete>\n";
    let d = parse_delete(other.as_bytes()).unwrap();
    assert!(!d.quiet);
    assert_eq!(
        d.keys,
        vec![b"k1".to_vec(), "caf\u{e9}".as_bytes().to_vec()]
    );
}

#[test]
fn a_thousand_keys_parse_and_a_thousand_and_one_are_malformed() {
    let doc = |n: usize| {
        let mut s = String::from("<Delete>");
        for i in 0..n {
            s.push_str(&format!("<Object><Key>k{i}</Key></Object>"));
        }
        s.push_str("</Delete>");
        s
    };
    assert_eq!(
        parse_delete(doc(KEYS_MAX).as_bytes()).unwrap().keys.len(),
        KEYS_MAX
    );
    assert_eq!(
        code(parse_delete(doc(KEYS_MAX + 1).as_bytes())),
        codes::S3_XML_MALFORMED
    );
}

#[test]
fn each_document_defect_is_refused() {
    let long_key = format!(
        "<Delete><Object><Key>{}</Key></Object></Delete>",
        "k".repeat(KEY_MAX + 1)
    );
    let max_key = format!(
        "<Delete><Object><Key>{}</Key></Object></Delete>",
        "k".repeat(KEY_MAX)
    );
    assert!(parse_delete(max_key.as_bytes()).is_ok(), "a 1,024-byte key");
    for (bad, want) in [
        ("", codes::S3_MISSING_BODY),
        ("<Delete></Delete>", codes::S3_XML_MALFORMED),
        (
            "<Delete><Object></Object></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><Object><Key></Key></Object></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><Object><Key>a&#1;b</Key></Object></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><Object><Key>a</Key><Key>b</Key></Object></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><Object><Key>a</Key><Size>1</Size></Object></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><Object><Key>a</Key></Object><Quiet>yes</Quiet></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><Object><Key>a</Key></Object><Quiet>true</Quiet><Quiet>true</Quiet></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><Object><Key>a</Key></Object></Delete><x/>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<!DOCTYPE d><Delete><Object><Key>a</Key></Object></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><!-- c --><Object><Key>a</Key></Object></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Delete><Object><Key>&ext;</Key></Object></Delete>",
            codes::S3_XML_MALFORMED,
        ),
        (
            "<Other><Object><Key>a</Key></Object></Other>",
            codes::S3_XML_MALFORMED,
        ),
        (long_key.as_str(), codes::S3_XML_MALFORMED),
        (
            "<Delete><Object><Key>a</Key><VersionId>1abc</VersionId></Object></Delete>",
            codes::S3_HEADER_UNSUPPORTED,
        ),
    ] {
        assert_eq!(code(parse_delete(bad.as_bytes())), want, "{bad:?}");
    }
    // a key that is not UTF-8 (a lone continuation byte) is not a key
    assert_eq!(
        code(parse_delete(
            b"<Delete><Object><Key>a\x80b</Key></Object></Delete>"
        )),
        codes::S3_XML_MALFORMED
    );
}

#[test]
fn the_result_reports_each_key_and_quiet_keeps_only_errors() {
    let denied = S3Error::code(auz::AUZ_DENIED);
    let internal = S3Error::code(err::ERR_INTERNAL);
    let outcomes = [
        KeyOutcome {
            key: b"a<1>",
            error: None,
        },
        KeyOutcome {
            key: b"b",
            error: Some(denied.error()),
        },
        KeyOutcome {
            key: b"c",
            error: Some(internal.error()),
        },
    ];
    let loud = String::from_utf8(delete_result_document(false, &outcomes)).unwrap();
    assert!(loud.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"));
    assert!(
        loud.contains("<Deleted><Key>a&lt;1&gt;</Key></Deleted>"),
        "{loud}"
    );
    assert!(
        loud.contains("<Error><Key>b</Key><Code>AccessDenied</Code><Message>"),
        "{loud}"
    );
    assert!(
        loud.contains("<Error><Key>c</Key><Code>InternalError</Code><Message>"),
        "{loud}"
    );
    assert!(loud.ends_with("</DeleteResult>"));
    let quiet = String::from_utf8(delete_result_document(true, &outcomes)).unwrap();
    assert!(!quiet.contains("<Deleted>"), "{quiet}");
    assert_eq!(quiet.matches("<Error>").count(), 2);
}
