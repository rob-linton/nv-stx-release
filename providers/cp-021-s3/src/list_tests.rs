//! ListObjectsV2 query values and `ListBucketResult` (SEAM-07 §3.13). Oracles: RFC 4648 §10 for base64 (url alphabet
//! §5), Python's `datetime` for the times and `urllib.parse.unquote_plus`/`unquote` for the url encoding (both read
//! `a%20b%2Bc/%C3%A9` back as `a b+c/é`), and the §3.13 rules for the refusals.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use nv_stx_errors::ErrorCode;
use nv_stx_types::id::{RequestId, TypedId};

use super::*;

fn code(r: Result<ListV2Args, S3Error>) -> ErrorCode {
    r.expect_err("refused").error().code()
}

#[test]
fn base64url_matches_rfc4648_and_is_strict() {
    for (bytes, text) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
        (&[0xFB, 0xFF, 0xBF], "-_-_"),
        (&[0xFB, 0xFF], "-_8"),
    ] {
        assert_eq!(token_text(bytes), text);
        assert_eq!(token_bytes(text.as_bytes()).as_deref(), Some(bytes));
    }
    // DENY: padding, dangling bits, a lone character, the standard alphabet's + and /
    for bad in ["Zg==", "Zh", "Zm9", "Z", "Zm9vY", "+_8", "/_8", "Zm 9"] {
        assert_eq!(token_bytes(bad.as_bytes()), None, "{bad}");
    }
}

#[test]
fn query_values_decode_once_and_default() {
    let a = parse_query(b"").expect("defaults");
    assert_eq!(
        (a.prefix.len(), a.delimiter.len(), a.start_after.len()),
        (0, 0, 0)
    );
    assert_eq!(
        (a.continuation, a.max_keys, a.encoding_url),
        (None, 1_000, false)
    );
    let a = parse_query(
        b"list-type=2&x-id=ListObjectsV2&prefix=a%2Fb%20c&delimiter=%2F&start-after=a%2Fb&max-keys=7\
          &continuation-token=Zm9vYmFy&encoding-type=url&fetch-owner=false",
    )
    .expect("values");
    assert_eq!(a.prefix, b"a/b c");
    assert_eq!(a.delimiter, b"/");
    assert_eq!(a.start_after, b"a/b");
    assert_eq!(a.max_keys, 7);
    assert_eq!(a.continuation.as_deref(), Some(&b"foobar"[..]));
    assert!(a.encoding_url);
    // Per SEAM-07 §3.13, above 1,000 is clamped, 0 is an empty page, leading zeros are a number
    for (q, n) in [
        ("max-keys=5000", 1_000),
        ("max-keys=99999999999999999999", 1_000),
        ("max-keys=0", 0),
        ("max-keys=0012", 12),
        ("max-keys=1000", 1_000),
    ] {
        assert_eq!(parse_query(q.as_bytes()).expect(q).max_keys, n, "{q}");
    }
}

#[test]
fn malformed_values_are_refused_with_their_code() {
    use nv_stx_errors::{md, s3 as c};
    let long = format!("prefix={}", "a".repeat(NAME_MAX + 1));
    let at_bound = format!("prefix={}", "a".repeat(NAME_MAX));
    let token_long = format!("continuation-token={}", "A".repeat(TOKEN_TEXT_MAX + 4));
    let token_at_bound = format!("continuation-token={}", "A".repeat(TOKEN_TEXT_MAX));
    for (q, want) in [
        ("max-keys=", c::S3_URI_INVALID),
        ("max-keys=-1", c::S3_URI_INVALID),
        ("max-keys=1e3", c::S3_URI_INVALID),
        ("prefix=a&prefix=b", c::S3_URI_INVALID),
        ("list-type=1", c::S3_URI_INVALID),
        ("encoding-type=URL", c::S3_URI_INVALID),
        ("fetch-owner=yes", c::S3_URI_INVALID),
        ("versions", c::S3_URI_INVALID),
        ("prefix=%G1", c::S3_URI_INVALID),
        ("prefix=%FF", c::S3_KEY_INVALID),
        (long.as_str(), c::S3_KEY_TOO_LONG),
        ("continuation-token=", md::MD_TOKEN_INVALID),
        ("continuation-token=Zg%3D%3D", md::MD_TOKEN_INVALID),
        ("continuation-token=Zh", md::MD_TOKEN_INVALID),
        (token_long.as_str(), md::MD_TOKEN_INVALID),
    ] {
        assert_eq!(code(parse_query(q.as_bytes())), want, "{q}");
    }
    // PRESERVE: the bounds themselves are served
    assert_eq!(
        parse_query(at_bound.as_bytes())
            .expect("1,024")
            .prefix
            .len(),
        NAME_MAX
    );
    assert_eq!(
        parse_query(token_at_bound.as_bytes())
            .expect("4,096")
            .continuation
            .map(|t| t.len()),
        Some(3_072)
    );
}

#[test]
fn times_render_as_iso8601_with_milliseconds() {
    for (ms, want) in [
        (0, "1970-01-01T00:00:00.000Z"),
        (1_000_000_000_123, "2001-09-09T01:46:40.123Z"),
        (951_782_400_000, "2000-02-29T00:00:00.000Z"),
        (1_793_923_199_999, "2026-11-05T23:59:59.999Z"),
    ] {
        assert_eq!(iso8601_ms(ms).as_deref(), Some(want), "{ms}");
    }
}

fn rid() -> RequestId {
    TypedId::from_bytes([0x44; 16]).expect("id")
}

fn entry(key: &[u8]) -> ListV2Entry {
    ListV2Entry {
        key: key.to_vec(),
        size: 5,
        etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
        last_modified_ms: 1_000_000_000_123,
    }
}

fn args(q: &str) -> ListV2Args {
    parse_query(q.as_bytes()).expect("args")
}

fn body(d: &[u8]) -> &str {
    core::str::from_utf8(d).expect("utf-8")
}

#[test]
fn render_success_frames_the_document_as_xml() {
    use nv_stx_s3::adapter::{S3ProtocolAdapter as _, SuccessOutcome};
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let document = b"<ListBucketResult/>".to_vec();
    let r = a.render_success(
        SuccessOutcome::ListObjectsV2 {
            document: document.clone(),
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("x-amz-request-id"), Some(rid().to_text().as_str()));
    assert_eq!(r.header("content-type"), Some("application/xml"));
    assert_eq!(r.body, document);
}

#[test]
fn a_truncated_page_renders_every_element_once() {
    let page = ListV2Page {
        entries: vec![entry(b"photos/a&b.jpg")],
        common_prefixes: vec![b"photos/2026/".to_vec()],
        is_truncated: true,
        next_continuation: Some(b"foobar".to_vec()),
    };
    let a = args(
        "list-type=2&prefix=photos%2F&delimiter=%2F&max-keys=2&continuation-token=Zm9v&start-after=p",
    );
    let r = list_document(b"own", &a, &page).expect("rendered");
    assert_eq!(
        body(&r),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>own</Name>\
         <Prefix>photos/</Prefix><Delimiter>/</Delimiter><MaxKeys>2</MaxKeys><KeyCount>2</KeyCount>\
         <IsTruncated>true</IsTruncated><ContinuationToken>Zm9v</ContinuationToken>\
         <NextContinuationToken>Zm9vYmFy</NextContinuationToken><StartAfter>p</StartAfter>\
         <Contents><Key>photos/a&amp;b.jpg</Key><LastModified>2001-09-09T01:46:40.123Z</LastModified>\
         <ETag>&quot;0123456789abcdef0123456789abcdef&quot;</ETag><Size>5</Size>\
         <StorageClass>STANDARD</StorageClass></Contents>\
         <CommonPrefixes><Prefix>photos/2026/</Prefix></CommonPrefixes></ListBucketResult>"
    );
}

#[test]
fn an_empty_page_is_not_truncated_and_names_no_token() {
    let page = ListV2Page {
        entries: Vec::new(),
        common_prefixes: Vec::new(),
        is_truncated: false,
        next_continuation: None,
    };
    let r = list_document(b"own", &args("list-type=2&max-keys=0"), &page).expect("rendered");
    let b = body(&r);
    assert!(b.contains("<Prefix></Prefix><MaxKeys>0</MaxKeys><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>"), "{b}");
    assert!(!b.contains("Token"), "{b}");
}

#[test]
fn url_encoding_and_od_s3_14() {
    let page = |key: &[u8]| ListV2Page {
        entries: vec![entry(key)],
        common_prefixes: Vec::new(),
        is_truncated: false,
        next_continuation: None,
    };
    // encoding-type=url: every byte but the unreserved set and '/' is %XX, so unquote and unquote_plus agree
    let r = list_document(
        b"own",
        &args("list-type=2&encoding-type=url&prefix=a%20"),
        &page("a b+c/é".as_bytes()),
    )
    .expect("encoded");
    let b = body(&r);
    assert!(b.contains("<Prefix>a%20</Prefix>"), "{b}");
    assert!(b.contains("<EncodingType>url</EncodingType>"), "{b}");
    assert!(b.contains("<Key>a%20b%2Bc/%C3%A9</Key>"), "{b}");
    // DENY (OD-S3-14): an unencoded page holding a character XML 1.0 cannot carry is refused, never altered
    let e = list_document(b"own", &args("list-type=2"), &page(b"a\x01b")).expect_err("refused");
    assert_eq!(e.error().code(), nv_stx_errors::s3::S3_KEY_INVALID);
    // PRESERVE: the same key under encoding-type=url, and a carriage return as a character reference
    let r = list_document(
        b"own",
        &args("list-type=2&encoding-type=url"),
        &page(b"a\x01b"),
    )
    .expect("encoded");
    assert!(body(&r).contains("<Key>a%01b</Key>"));
    let r = list_document(b"own", &args("list-type=2"), &page(b"a\rb\tc")).expect("cr");
    assert!(body(&r).contains("<Key>a&#13;b\tc</Key>"));
}

#[test]
fn a_page_outside_its_shape_is_never_rendered() {
    let ok = ListV2Page {
        entries: vec![entry(b"a"), entry(b"b")],
        common_prefixes: Vec::new(),
        is_truncated: false,
        next_continuation: None,
    };
    let internal = nv_stx_errors::err::ERR_INTERNAL;
    // DENY: more items than max-keys; a token without truncation; truncation without a token
    let e = list_document(b"own", &args("max-keys=1"), &ok).expect_err("count");
    assert_eq!(e.error().code(), internal);
    let mut t = ok.clone();
    t.next_continuation = Some(b"x".to_vec());
    let e = list_document(b"own", &args("max-keys=2"), &t).expect_err("token");
    assert_eq!(e.error().code(), internal);
    let mut t = ok.clone();
    t.is_truncated = true;
    let e = list_document(b"own", &args("max-keys=2"), &t).expect_err("truncated");
    assert_eq!(e.error().code(), internal);
    // PRESERVE: the same page at max-keys 2
    assert!(list_document(b"own", &args("max-keys=2"), &ok).is_ok());
}

#[test]
fn fetch_owner_names_the_owner_in_every_object_and_only_when_asked() {
    let page = ListV2Page {
        entries: vec![entry(b"a"), entry(b"b")],
        common_prefixes: vec![b"p/".to_vec()],
        is_truncated: false,
        next_continuation: None,
    };
    assert!(args("list-type=2&fetch-owner=true").fetch_owner);
    assert!(!args("list-type=2&fetch-owner=false").fetch_owner);
    assert!(!args("list-type=2").fetch_owner);
    // PRESERVE: fetch-owner=true names the owner in each Contents (not in CommonPrefixes), the ID escaped as text
    let r = list_document_for(
        b"own",
        &args("list-type=2&fetch-owner=true"),
        &page,
        Some("pr_owner&1"),
    )
    .expect("rendered");
    let b = body(&r);
    assert_eq!(
        b.matches(
            "<StorageClass>STANDARD</StorageClass><Owner><ID>pr_owner&amp;1</ID></Owner></Contents>"
        )
        .count(),
        2,
        "{b}"
    );
    assert!(
        b.contains("<CommonPrefixes><Prefix>p/</Prefix></CommonPrefixes>"),
        "{b}"
    );
    // fetch-owner=false (or absent) never names one, even when the caller has it
    for q in ["list-type=2&fetch-owner=false", "list-type=2"] {
        let r = list_document_for(b"own", &args(q), &page, Some("pr_owner")).expect("rendered");
        assert!(!body(&r).contains("<Owner>"), "{q}");
    }
    // DENY (INV-S3-22): fetch-owner=true with no owner to name is refused, never a page without it
    for owner in [None, Some("")] {
        let e = list_document_for(b"own", &args("list-type=2&fetch-owner=true"), &page, owner)
            .expect_err("no owner");
        assert_eq!(e.error().code(), nv_stx_errors::err::ERR_INTERNAL);
    }
}
