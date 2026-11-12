//! S4.7: the identity-mapping request checks and documents. Oracles: subject texts built from SEAM-02 `to_text` of
//! known bytes, SIDs written as literals in the MS-DTYP §2.4.2.1 text form, and the documents written as literals.
//! Every DENY is paired with a PRESERVE on the same request shape.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use nv_stx_errors::{dm, s3 as codes};
use nv_stx_s3::adapter::{Framing, ParsedParts, S3ProtocolAdapter as _, SuccessOutcome};
use nv_stx_s3::op::Addressing;
use nv_stx_s3::sigv4::{AccessKeyId, SigV4Date, SigningRegion};
use nv_stx_types::id::{GroupId, PrincipalId, RequestId, TypedId};

use super::*;

fn rid() -> RequestId {
    TypedId::from_bytes([0x44; 16]).expect("id")
}

fn principal(b: u8) -> PrincipalId {
    PrincipalId::from_bytes([b; 16]).expect("id")
}

fn group(b: u8) -> GroupId {
    GroupId::from_bytes([b; 16]).expect("id")
}

fn req<'a>(
    op: S3OperationId,
    query: &'a [u8],
    bucket: Option<&[u8]>,
    framing: Framing,
    headers: Vec<(&'a [u8], &'a [u8])>,
) -> ParsedRequest<'a> {
    ParsedRequest::new(ParsedParts {
        head_len: 0,
        method: b"PUT",
        raw_path: b"/",
        raw_query: query,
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
        date: SigV4Date::new(*b"20261112").expect("date"),
        region: SigningRegion::new(b"us-east-1").expect("region"),
        request_id: rid(),
    })
}

/// The arguments, or the refusal's code (`S3Error` has no equality).
fn args(op: S3OperationId, query: &str) -> Result<IdentityMappingArgs, ErrorCode> {
    identity_mapping_args(&req(op, query.as_bytes(), None, Framing::None, vec![]))
        .map_err(|e| e.error().code())
}

fn code(r: Result<IdentityMappingArgs, S3Error>) -> ErrorCode {
    r.expect_err("refused").error().code()
}

fn refused(r: Result<IdentityMappingArgs, ErrorCode>) -> ErrorCode {
    r.expect_err("refused")
}

/// The subject texts: SEAM-02 canonical text after the kind prefix (`pr_`/`gr_` and 26 base32 characters).
#[test]
fn subject_text_round_trips_and_refuses_another_form() {
    let p = IdentitySubject::Principal(principal(0x0F));
    let g = IdentitySubject::Group(group(0xD2));
    for s in [p, g] {
        assert_eq!(IdentitySubject::parse_text(&s.to_text()), Some(s));
    }
    assert!(p.to_text().starts_with("principal:pr_"));
    assert!(g.to_text().starts_with("group:gr_"));
    let pt = principal(0x0F).to_text();
    let gt = group(0xD2).to_text();
    for bad in [
        String::new(),
        pt.clone(),                // no kind prefix
        format!("group:{pt}"),     // a principal ID under the group kind
        format!("principal:{gt}"), // and the reverse
        format!("Principal:{pt}"), // a prefix is case-sensitive
        format!("principal:{}", pt.to_uppercase()),
        format!("principal: {pt}"),
        format!("principal:{pt}x"),
        "principal:pr_aaaaaaaaaaaaaaaaaaaaaaaaaa".replace('a', "0"), // the all-zero ID
        "principal:pr_aaaaaaaaaaaaaaaaaaaaaaaaaa".replace('a', "u"), // outside the alphabet
    ] {
        assert_eq!(IdentitySubject::parse_text(&bad), None, "{bad}");
    }
}

/// The SID text grammar. PRESERVE: well-known and domain SIDs, the 2^32 boundary in hex, 15 sub-authorities, u32::MAX.
/// DENY: another revision, no sub-authority, 16 of them, leading zeros, a decimal authority at or above 2^32, a hex one
/// below it or in lower case, a sub-authority above u32::MAX, signs, spaces, empties and over-long text.
#[test]
fn sid_text_grammar_preserve_and_deny() {
    let fifteen = format!("S-1-5{}", "-4294967295".repeat(15));
    for good in [
        "S-1-5-32-544",
        "S-1-1-0",
        "S-1-0-0",
        "S-1-5-21-3623811015-3361044348-30300820-1013",
        "S-1-4294967295-1",
        "S-1-0x000100000000-7",
        "S-1-0xFFFFFFFFFFFF-7",
        fifteen.as_str(),
    ] {
        assert!(is_canonical_sid_text(good), "{good}");
    }
    let sixteen = format!("S-1-5{}", "-1".repeat(16));
    let long = format!("S-1-5{}", "-1".repeat(200));
    for bad in [
        "",
        "S-1-5",
        "S-2-5-32",
        "s-1-5-32",
        "S-1--32",
        "S-1-5-32-",
        "S-1-05-32",
        "S-1-5-032",
        "S-1-4294967296-1",
        "S-1-0x0000FFFFFFFF-1",
        "S-1-0x000100000000",
        "S-1-0x00010000000a-1",
        "S-1-0x1-1",
        "S-1-5-4294967296",
        "S-1-5-+1",
        "S-1-5- 1",
        "S-1-5-1 ",
        sixteen.as_str(),
        long.as_str(),
    ] {
        assert!(!is_canonical_sid_text(bad), "{bad}");
    }
}

/// PRESERVE each operation's arguments (the values decoded once: `%3A` is `:`); DENY each malformed value with its
/// 400 code, never 501.
#[test]
fn identity_mapping_args_preserve_and_deny() {
    let p = IdentitySubject::Principal(principal(0x0F));
    let g = IdentitySubject::Group(group(0xD2));
    let pt = p.to_text();
    let gt = g.to_text();
    assert_eq!(
        args(
            S3OperationId::PutIdentityMapping,
            &format!("x-nv-stx-identity-mapping={pt}&x-nv-stx-sid=S-1-5-21-1-2-3-1013")
        ),
        Ok(IdentityMappingArgs::Put {
            subject: p,
            sid: "S-1-5-21-1-2-3-1013".to_owned()
        })
    );
    let encoded = gt.replace(':', "%3A");
    assert_eq!(
        args(
            S3OperationId::GetIdentityMapping,
            &format!("x-nv-stx-identity-mapping={encoded}")
        ),
        Ok(IdentityMappingArgs::Get { subject: g })
    );
    assert_eq!(
        args(
            S3OperationId::DeleteIdentityMapping,
            &format!("x-nv-stx-identity-mapping={pt}")
        ),
        Ok(IdentityMappingArgs::Delete { subject: p })
    );
    assert_eq!(
        args(
            S3OperationId::ListIdentityMappings,
            "x-nv-stx-identity-mappings"
        ),
        Ok(IdentityMappingArgs::List {
            max_keys: LIST_MAX_KEYS,
            start_after: None
        })
    );
    assert_eq!(
        args(
            S3OperationId::ListIdentityMappings,
            &format!("x-nv-stx-identity-mappings&max-keys=1&start-after={gt}")
        ),
        Ok(IdentityMappingArgs::List {
            max_keys: 1,
            start_after: Some(g)
        })
    );
    assert_eq!(
        args(
            S3OperationId::ListIdentityMappings,
            "x-nv-stx-identity-mappings&max-keys=256"
        ),
        Ok(IdentityMappingArgs::List {
            max_keys: 256,
            start_after: None
        })
    );
    // DENY: a malformed subject
    for q in [
        "x-nv-stx-identity-mapping",
        "x-nv-stx-identity-mapping=",
        "x-nv-stx-identity-mapping=user:pr_aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "x-nv-stx-identity-mapping=principal:gr_aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "x-nv-stx-identity-mapping=principal:pr_x",
    ] {
        assert_eq!(
            refused(args(S3OperationId::GetIdentityMapping, q)),
            dm::DM_INVALID_ID,
            "{q}"
        );
        assert_eq!(
            refused(args(S3OperationId::DeleteIdentityMapping, q)),
            dm::DM_INVALID_ID,
            "{q}"
        );
    }
    assert_eq!(
        refused(args(
            S3OperationId::PutIdentityMapping,
            "x-nv-stx-identity-mapping=nobody&x-nv-stx-sid=S-1-5-32-544"
        )),
        dm::DM_INVALID_ID
    );
    // DENY: a malformed SID on a well-formed subject
    for sid in [
        "",
        "S-1-5",
        "S-1-5-032",
        "X-1-5-1",
        "S-1-5-32-544%20",
        "S-1-0x1-1",
    ] {
        let q = format!("x-nv-stx-identity-mapping={pt}&x-nv-stx-sid={sid}");
        assert_eq!(
            refused(args(S3OperationId::PutIdentityMapping, &q)),
            dm::DM_NON_CANONICAL_TEXT,
            "{sid}"
        );
    }
    assert_eq!(
        refused(args(
            S3OperationId::PutIdentityMapping,
            &format!("x-nv-stx-identity-mapping={pt}&x-nv-stx-sid")
        )),
        dm::DM_NON_CANONICAL_TEXT
    );
    // DENY: max-keys outside 1..=256 or not canonical, a malformed start-after
    for mk in ["0", "257", "01", "-1", "1x", ""] {
        let q = format!("x-nv-stx-identity-mappings&max-keys={mk}");
        assert_eq!(
            refused(args(S3OperationId::ListIdentityMappings, &q)),
            dm::DM_NON_CANONICAL_TEXT,
            "{mk}"
        );
    }
    assert_eq!(
        refused(args(
            S3OperationId::ListIdentityMappings,
            "x-nv-stx-identity-mappings&start-after=principal:"
        )),
        dm::DM_INVALID_ID
    );
}

/// The shared head: the service path, no body, no refused header (CreateTenantPrincipal's checks).
#[test]
fn identity_mapping_args_refuse_a_bucket_body_or_header() {
    let q = "x-nv-stx-identity-mappings";
    let op = S3OperationId::ListIdentityMappings;
    assert!(
        identity_mapping_args(&req(op, q.as_bytes(), None, Framing::Length(0), vec![])).is_ok()
    );
    assert_eq!(
        code(identity_mapping_args(&req(
            op,
            q.as_bytes(),
            Some(b"photos"),
            Framing::None,
            vec![]
        ))),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(identity_mapping_args(&req(
            op,
            q.as_bytes(),
            None,
            Framing::Length(1),
            vec![]
        ))),
        codes::S3_OPERATION_UNSUPPORTED
    );
    assert_eq!(
        code(identity_mapping_args(&req(
            op,
            q.as_bytes(),
            None,
            Framing::None,
            vec![(b"if-match", b"\"x\"")]
        ))),
        codes::S3_HEADER_UNSUPPORTED
    );
}

fn view(subject: IdentitySubject, sid: &str, until: u64) -> IdentityMappingView {
    IdentityMappingView {
        subject,
        sid: sid.to_owned(),
        valid_from_ms: 1_762_905_600_123,
        valid_until_ms: until,
        admin: principal(0x0A),
        generation: 2,
    }
}

fn adapter() -> crate::adapter::Cp021Adapter {
    crate::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7u8; 32]),
        core::num::NonZeroU64::new(3).expect("non-zero"),
    )
}

/// The mapping and list documents (literal oracles; 1762905600123 ms is 2025-11-12T00:00:00.123Z by Python's
/// `datetime.fromtimestamp(1762905600.123, timezone.utc)`), `Cache-Control: no-store`; the delete is 204. DENY: a SID or
/// a generation outside its form renders a 500 with no body, never a partial document; `Debug` of the outcome shows
/// neither the subject nor the SID.
#[test]
fn identity_mapping_successes_render() {
    let a = adapter();
    let p = IdentitySubject::Principal(principal(0x0F));
    let g = IdentitySubject::Group(group(0xD2));
    let pt = p.to_text();
    let gt = g.to_text();
    let admin = principal(0x0A).to_text();
    let m = view(p, "S-1-5-21-1-2-3-1013", 0);
    let outcome = SuccessOutcome::IdentityMapping { mapping: &m };
    let shown = format!("{outcome:?}");
    assert!(
        !shown.contains("S-1-5-21") && !shown.contains(&pt),
        "{shown}"
    );
    let r = a.render_success(outcome, &rid());
    assert_eq!(r.status, 200);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("content-type"), Some("application/xml"));
    assert_eq!(r.header("x-amz-request-id"), Some(rid().to_text().as_str()));
    let one = format!(
        "<IdentityMapping><Subject>{pt}</Subject><Sid>S-1-5-21-1-2-3-1013</Sid>\
         <ValidFrom>2025-11-12T00:00:00.123Z</ValidFrom><Admin>{admin}</Admin><Generation>2</Generation>\
         </IdentityMapping>"
    );
    assert_eq!(
        core::str::from_utf8(&r.body).unwrap(),
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{one}")
    );
    // a bounded validity renders its end
    let ended = view(g, "S-1-5-32-544", 1_762_905_600_123);
    let body = crate::identity::mapping_document(&ended).unwrap();
    assert!(
        core::str::from_utf8(&body)
            .unwrap()
            .contains("<ValidUntil>2025-11-12T00:00:00.123Z</ValidUntil>")
    );
    // the list, truncated after its one entry
    let page = [m.clone()];
    let r = a.render_success(
        SuccessOutcome::ListIdentityMappings {
            mappings: &page,
            max_keys: 1,
            start_after: Some(&g),
            truncated: true,
        },
        &rid(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(
        core::str::from_utf8(&r.body).unwrap(),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListIdentityMappingsResult><IsTruncated>true</IsTruncated>\
             <MaxKeys>1</MaxKeys><StartAfter>{gt}</StartAfter>{one}<NextStartAfter>{pt}</NextStartAfter>\
             </ListIdentityMappingsResult>"
        )
    );
    // an empty, complete page
    let r = a.render_success(
        SuccessOutcome::ListIdentityMappings {
            mappings: &[],
            max_keys: 256,
            start_after: None,
            truncated: false,
        },
        &rid(),
    );
    assert_eq!(
        core::str::from_utf8(&r.body).unwrap(),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListIdentityMappingsResult><IsTruncated>false</IsTruncated>\
         <MaxKeys>256</MaxKeys></ListIdentityMappingsResult>"
    );
    let r = a.render_success(SuccessOutcome::DeleteIdentityMapping, &rid());
    assert_eq!(r.status, 204);
    assert!(r.body.is_empty());
    // DENY: values outside their forms
    for bad in [
        view(p, "S-1-5-21-1-2-3-1013<x/>", 0),
        view(p, "", 0),
        IdentityMappingView {
            generation: 0,
            ..m.clone()
        },
    ] {
        let r = a.render_success(SuccessOutcome::IdentityMapping { mapping: &bad }, &rid());
        assert_eq!(r.status, 500);
        assert!(r.body.is_empty());
    }
    let two = [m.clone(), m.clone()];
    for (mappings, max_keys, truncated) in [(&two[..], 1, false), (&[][..], 5, true)] {
        let r = a.render_success(
            SuccessOutcome::ListIdentityMappings {
                mappings,
                max_keys,
                start_after: None,
                truncated,
            },
            &rid(),
        );
        assert_eq!(r.status, 500);
        assert!(r.body.is_empty());
    }
}
