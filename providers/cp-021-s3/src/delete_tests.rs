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
    // PRESERVE (S4.6): the GOVERNANCE bypass header is accepted; the lb reads it and it acts only on version entries
    delete_objects_args(&req(
        len(),
        vec![
            (b"Content-MD5", MD5),
            (b"x-amz-bypass-governance-retention", b"true"),
        ],
    ))
    .expect("bypass header");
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
            vec![(b"content-md5", MD5), (b"x-amz-mfa", b"serial 123456")],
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
    let keys = |d: &DeleteRequest| -> Vec<Vec<u8>> {
        assert!(d.entries.iter().all(|e| e.version.is_none()));
        d.entries.iter().map(|e| e.key.clone()).collect()
    };
    let d = parse_delete(BODY).unwrap();
    assert!(d.quiet);
    assert_eq!(keys(&d), vec![b"p/a.txt".to_vec(), b"p/b & c.txt".to_vec()]);
    // no declaration, no namespace, whitespace, no Quiet, a repeated key, UTF-8 bytes kept
    let other = "<Delete>\n  <Object><Key>k1</Key></Object>\n  <Object><Key>caf\u{e9}</Key></Object>\n  \
                 <Object><Key>k1</Key></Object>\n</Delete>\n";
    let d = parse_delete(other.as_bytes()).unwrap();
    assert!(!d.quiet);
    assert_eq!(
        keys(&d),
        vec![b"k1".to_vec(), "caf\u{e9}".as_bytes().to_vec()]
    );
}

/// S4.6: an entry's `VersionId` (what botocore sends for `delete-objects` with versions).
/// ALLOW: kept as sent beside its key; the same key with another version, or with none, is another entry; the same key
/// and version twice is one entry; `null` and SEAM-02's canonical text select that version (`entry_version`).
/// DENY: two `VersionId`s in one `Object`, or one over `VERSION_ID_MAX`, are malformed; a `VersionId` that is empty, not
/// canonical or not decodable is `DM_INVALID_ID` for that entry only (never the current version).
#[test]
fn a_version_id_names_its_entry_and_a_bad_one_is_that_entrys_error() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let t =
        VersionToken::of(nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap());
    let v = PublicVersionId::Versioned(t).to_string();
    let doc = format!(
        "<Delete><Object><Key>k</Key><VersionId>{v}</VersionId></Object><Object><Key>k</Key></Object>\
         <Object><Key>k</Key><VersionId>null</VersionId></Object><Object><Key>k</Key><VersionId>{v}</VersionId>\
         </Object><Object><VersionId>bad</VersionId><Key>j</Key></Object></Delete>"
    );
    let d = parse_delete(doc.as_bytes()).unwrap();
    let got: Vec<(&[u8], Option<&[u8]>)> = d
        .entries
        .iter()
        .map(|e| (e.key.as_slice(), e.version.as_deref()))
        .collect();
    assert_eq!(
        got,
        vec![
            (&b"k"[..], Some(v.as_bytes())),
            (&b"k"[..], None),
            (&b"k"[..], Some(&b"null"[..])),
            (&b"j"[..], Some(&b"bad"[..])),
        ],
        "four entries: the repeated (k, v) once"
    );
    // ALLOW: the selectors, exactly as `?versionId=` reads them
    assert_eq!(entry_version(None).unwrap(), PublicVersionSelector::Current);
    assert_eq!(
        entry_version(Some(b"null")).unwrap(),
        PublicVersionSelector::Null
    );
    assert_eq!(
        entry_version(Some(v.as_bytes())).unwrap(),
        PublicVersionSelector::Id(t)
    );
    // DENY: a bad one is that entry's DM_INVALID_ID, never the current version
    let lower = v.to_ascii_lowercase();
    for bad in [&b""[..], b"bad", b"1abc", b"\xff", lower.as_bytes()] {
        if bad == v.as_bytes() {
            continue;
        }
        assert_eq!(
            code(entry_version(Some(bad))),
            nv_stx_errors::dm::DM_INVALID_ID,
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    // DENY: two VersionIds in one Object, and one too long, are malformed documents
    let long = "1".repeat(VERSION_ID_MAX + 1);
    for bad in [
        "<Delete><Object><Key>a</Key><VersionId>null</VersionId><VersionId>null</VersionId></Object></Delete>"
            .to_owned(),
        format!("<Delete><Object><Key>a</Key><VersionId>{long}</VersionId></Object></Delete>"),
        "<Delete><Object><VersionId>null</VersionId></Object></Delete>".to_owned(),
    ] {
        assert_eq!(code(parse_delete(bad.as_bytes())), codes::S3_XML_MALFORMED, "{bad}");
    }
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
        parse_delete(doc(KEYS_MAX).as_bytes())
            .unwrap()
            .entries
            .len(),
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
            version: None,
            error: None,
            marker: None,
        },
        KeyOutcome {
            key: b"b",
            version: None,
            error: Some(denied.error()),
            marker: None,
        },
        KeyOutcome {
            key: b"c",
            version: None,
            error: Some(internal.error()),
            marker: None,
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

/// S4.6: a version entry's result (the AWS `DeleteResult` shape). ALLOW: a removed version echoes its `VersionId`; a
/// removed delete marker adds `DeleteMarker` and `DeleteMarkerVersionId`; a current delete that created a marker names
/// the marker. DENY: a version entry's absence renders `NoSuchVersion` (a key entry's renders `NoSuchKey`), with the
/// `VersionId` it named.
#[test]
fn a_version_entry_echoes_its_version_and_names_a_delete_marker() {
    let gone = S3Error::code(err::ERR_CONCEALED_NOT_FOUND);
    let outcomes = [
        KeyOutcome {
            key: b"k",
            version: Some(b"null"),
            error: None,
            marker: None,
        },
        KeyOutcome {
            key: b"m",
            version: Some(b"1v"),
            error: None,
            marker: Some("1v"),
        },
        KeyOutcome {
            key: b"c",
            version: None,
            error: None,
            marker: Some("1new"),
        },
        KeyOutcome {
            key: b"x",
            version: Some(b"1gone"),
            error: Some(gone.error()),
            marker: None,
        },
        KeyOutcome {
            key: b"y",
            version: None,
            error: Some(gone.error()),
            marker: None,
        },
    ];
    let doc = String::from_utf8(delete_result_document(false, &outcomes)).unwrap();
    for want in [
        "<Deleted><Key>k</Key><VersionId>null</VersionId></Deleted>",
        "<Deleted><Key>m</Key><VersionId>1v</VersionId><DeleteMarker>true</DeleteMarker>\
         <DeleteMarkerVersionId>1v</DeleteMarkerVersionId></Deleted>",
        "<Deleted><Key>c</Key><DeleteMarker>true</DeleteMarker><DeleteMarkerVersionId>1new</DeleteMarkerVersionId>\
         </Deleted>",
        "<Error><Key>x</Key><VersionId>1gone</VersionId><Code>NoSuchVersion</Code><Message>",
        "<Error><Key>y</Key><Code>NoSuchKey</Code><Message>",
    ] {
        assert!(doc.contains(want), "{want} in {doc}");
    }
}
