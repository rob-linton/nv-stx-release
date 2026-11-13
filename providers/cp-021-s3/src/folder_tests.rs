//! S4.7 (WP-D3-07): the folder-security request checks and the answer. Oracles: literal queries, lengths and headers.
//! Every DENY is paired with a PRESERVE on the same request shape.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use nv_stx_errors::{auz, dm, s3 as codes};
use nv_stx_s3::adapter::{Framing, ParsedParts, S3ProtocolAdapter as _, SuccessOutcome};
use nv_stx_s3::op::Addressing;
use nv_stx_s3::sigv4::{AccessKeyId, SigV4Date, SigningRegion};
use nv_stx_types::id::{RequestId, TypedId};

use super::*;

fn rid() -> RequestId {
    TypedId::from_bytes([0x44; 16]).expect("id")
}

fn req<'a>(
    op: S3OperationId,
    query: &'a [u8],
    bucket: &[u8],
    framing: Framing,
    headers: Vec<(&'a [u8], &'a [u8])>,
) -> ParsedRequest<'a> {
    ParsedRequest::new(ParsedParts {
        head_len: 0,
        method: b"PUT",
        raw_path: b"/bkt-1",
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
        date: SigV4Date::new(*b"20261113").expect("date"),
        region: SigningRegion::new(b"us-east-1").expect("region"),
        request_id: rid(),
    })
}

fn put(query: &str, len: u64) -> Result<FolderSecurityArgs, ErrorCode> {
    folder_security_args(&req(
        S3OperationId::PutFolderSecurity,
        query.as_bytes(),
        b"bkt-1",
        Framing::Length(len),
        vec![],
    ))
    .map_err(|e| e.error().code())
}

fn read(op: S3OperationId, query: &str, framing: Framing) -> Result<FolderSecurityArgs, ErrorCode> {
    folder_security_args(&req(op, query.as_bytes(), b"bkt-1", framing, vec![]))
        .map_err(|e| e.error().code())
}

/// The prefix: decoded once, kept byte-exact (`a`, `a/` and `a/b` differ), 1..=1,024 bytes of UTF-8. DENY: missing,
/// valueless, empty, repeated, over-long, non-UTF-8, a bad escape.
#[test]
fn the_prefix_is_one_exact_value() {
    for (q, want) in [
        ("x-nv-stx-folder-security=a", &b"a"[..]),
        ("x-nv-stx-folder-security=a%2F", b"a/"),
        ("x-nv-stx-folder-security=a%2Fb", b"a/b"),
        ("x-nv-stx-folder-security=a/b%20c", b"a/b c"),
    ] {
        let a = read(S3OperationId::GetFolderSecurity, q, Framing::None).unwrap();
        assert_eq!(a.prefix, want, "{q}");
        assert_eq!(a.body, None);
    }
    let long = format!("x-nv-stx-folder-security={}", "k".repeat(1_024));
    assert_eq!(
        read(S3OperationId::DeleteFolderSecurity, &long, Framing::None)
            .unwrap()
            .prefix
            .len(),
        1_024
    );
    let over = format!("x-nv-stx-folder-security={}", "k".repeat(1_025));
    for q in [
        "",
        "x-nv-stx-folder-security",
        "x-nv-stx-folder-security=",
        "x-nv-stx-folder-security=a&x-nv-stx-folder-security=b",
        over.as_str(),
        "x-nv-stx-folder-security=%FF",
        "x-nv-stx-folder-security=%G1",
    ] {
        assert_eq!(
            read(S3OperationId::GetFolderSecurity, q, Framing::None),
            Err(dm::DM_NON_CANONICAL_TEXT),
            "{q}"
        );
    }
}

/// SEAM-03 §3.6.10, the 60 KiB bound from the declared length, before a byte is read. ALLOW exactly 61,440; DENY
/// 61,441 (`AUZ_DESCRIPTOR_UNSUPPORTED`), an empty body and a chunked one.
#[test]
fn a_put_body_is_bounded_at_60_kib() {
    assert_eq!(DESCRIPTOR_BODY_MAX, 61_440);
    let q = "x-nv-stx-folder-security=a%2F";
    let a = put(q, 61_440).unwrap();
    assert_eq!(a.prefix, b"a/");
    assert_eq!(a.body.unwrap().body_len, 61_440);
    assert_eq!(put(q, 1).unwrap().body.unwrap().body_len, 1);
    assert_eq!(put(q, 61_441), Err(auz::AUZ_DESCRIPTOR_UNSUPPORTED));
    assert_eq!(put(q, 0), Err(codes::S3_MISSING_BODY));
    assert_eq!(
        folder_security_args(&req(
            S3OperationId::PutFolderSecurity,
            q.as_bytes(),
            b"bkt-1",
            Framing::None,
            vec![],
        ))
        .map_err(|e| e.error().code()),
        Err(codes::S3_MISSING_BODY)
    );
}

/// A get or delete carries no body; a bad bucket name is refused first; another operation is internal.
#[test]
fn a_read_or_delete_has_no_body_and_a_valid_bucket() {
    let q = "x-nv-stx-folder-security=a";
    assert!(read(S3OperationId::GetFolderSecurity, q, Framing::None).is_ok());
    assert!(read(S3OperationId::GetFolderSecurity, q, Framing::Length(4)).is_err());
    assert!(read(S3OperationId::DeleteFolderSecurity, q, Framing::Length(4)).is_err());
    let bad_bucket = folder_security_args(&req(
        S3OperationId::GetFolderSecurity,
        q.as_bytes(),
        b"B!",
        Framing::None,
        vec![],
    ))
    .map_err(|e| e.error().code());
    assert_eq!(bad_bucket, Err(dm::DM_INVALID_NAME));
    assert_eq!(
        read(S3OperationId::GetIdentityMapping, q, Framing::None),
        Err(nv_stx_errors::err::ERR_INTERNAL)
    );
}

fn header<'a>(r: &'a S3Response, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The answer: a put's 200 with the two generations and no body, a get's with the bytes as octet-stream, a delete's
/// 204. DENY: a zero generation or an empty or over-long get body is a 500 with no body.
#[test]
fn the_answers_carry_the_generations() {
    let a = crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    );
    let put = a.render_success(
        SuccessOutcome::FolderSecurity {
            descriptor: None,
            descriptor_generation: 2,
            guard_generation: 5,
        },
        &rid(),
    );
    assert_eq!(put.status, 200);
    assert!(put.body.is_empty());
    assert_eq!(header(&put, "x-nv-stx-descriptor-generation"), Some("2"));
    assert_eq!(header(&put, "x-nv-stx-guard-generation"), Some("5"));
    assert_eq!(header(&put, "cache-control"), Some("no-store"));
    let bytes = [1u8, 0, 4, 0x80];
    let get = a.render_success(
        SuccessOutcome::FolderSecurity {
            descriptor: Some(DescriptorBytes(&bytes)),
            descriptor_generation: 1,
            guard_generation: 1,
        },
        &rid(),
    );
    assert_eq!(get.status, 200);
    assert_eq!(get.body, bytes);
    assert_eq!(
        header(&get, "content-type"),
        Some("application/octet-stream")
    );
    let del = a.render_success(SuccessOutcome::DeleteFolderSecurity, &rid());
    assert_eq!(del.status, 204);
    // SEAM-18 INV-TEL-10: the outcome's Debug shows the descriptor's length, never its bytes
    let shown = format!(
        "{:?}",
        SuccessOutcome::FolderSecurity {
            descriptor: Some(DescriptorBytes(&[0xAB; 8])),
            descriptor_generation: 1,
            guard_generation: 1,
        }
    );
    assert!(shown.contains("len=8") && !shown.contains("171"), "{shown}");
    let over = vec![0u8; 61_441];
    for (d, dg, gg) in [
        (None, 0, 1),
        (None, 1, 0),
        (Some(DescriptorBytes(&[][..])), 1, 1),
        (Some(DescriptorBytes(over.as_slice())), 1, 1),
    ] {
        let r = a.render_success(
            SuccessOutcome::FolderSecurity {
                descriptor: d,
                descriptor_generation: dg,
                guard_generation: gg,
            },
            &rid(),
        );
        assert_eq!(r.status, 500);
        assert!(r.body.is_empty());
        assert_eq!(header(&r, "x-nv-stx-descriptor-generation"), None);
    }
}
