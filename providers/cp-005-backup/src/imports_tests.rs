//! S4.18 T5-2: CP-005's `namespaces.imports.create` and `.get` over backups_tests' stand-in agent forward.
//! - ALLOW: the owner's create forwards one `metadata.import.admit` with the checked body and the open dispatch's
//!   caller fields, and passes storage's 202 through with its audit reference; the get forwards one
//!   `metadata.import.get` naming the import and passes the 200 through; storage's refusal problem passes through.
//! - DENY: a caller of another tenant is concealed, nothing forwarded (both routes); an unknown member, a bad dest_id,
//!   anchor or bucket name, an empty or 65-entry mapping (`MGT_FIELD_INVALID`), an export or import text of another kind
//!   (concealed): nothing forwarded. A 202 without this namespace's T1 audit reference, or naming no import, is outcome
//!   unknown, never a 202.

use super::*;
use crate::imports::{OPERATION_CREATE as IMPORT_CREATE, OPERATION_GET as IMPORT_GET};
use nv_stx_types::id::{ExportId, ImportId};

const IM: [u8; 16] = [0x1a; 16];

fn xp_text() -> String {
    ExportId::from_bytes([0xe7; 16]).unwrap().to_text()
}

fn im_text() -> String {
    ImportId::from_bytes(IM).unwrap().to_text()
}

fn body_with(dest_id: &str, export_id: &str, anchor: &str, mapping: &serde_json::Value) -> String {
    serde_json::json!({
        "source": { "dest_id": dest_id, "export_id": export_id },
        "source_anchor_spki": anchor,
        "bucket_mapping": mapping,
    })
    .to_string()
}

fn one_mapping() -> serde_json::Value {
    serde_json::json!([{ "source": "photos", "destination": "photos-copy" }])
}

fn import_body() -> String {
    body_with(
        &"0d".repeat(16),
        &xp_text(),
        "MFkwEwYHKoZIzj0CAQ==",
        &one_mapping(),
    )
}

fn import_request(body: &str) -> DispatchRequest {
    DispatchRequest {
        operation: IMPORT_CREATE.into(),
        ..create_request(body)
    }
}

fn import_get_request(import: &str) -> DispatchRequest {
    DispatchRequest {
        operation: IMPORT_GET.into(),
        body: Vec::new(),
        idempotency: None,
        path_params: vec![dispatch::PathParam {
            name: "import_id".into(),
            value: import.into(),
        }],
        ..create_request("")
    }
}

fn admitted_body() -> Vec<u8> {
    format!(
        r#"{{"import_id":"{}","export_id":"{}","state":"admitted","objects_published":"0","objects_total":"3"}}"#,
        im_text(),
        xp_text()
    )
    .into_bytes()
}

/// ALLOW (owner): one `metadata.import.admit` with the checked body and the open dispatch's request ID, chain and
/// fields 4, 9 and 14, no field 3; storage's 202 passes through with its audit reference.
#[test]
fn t52_allow_the_create_forwards_the_admit_and_passes_the_202_through() {
    let f = Fwd::new(|| answered(202, admitted_body(), t1(TENANT, NS)));
    let req = import_request(&import_body());
    let r = crate::imports::create(&req, &f);
    assert_eq!(r.status, 202);
    assert_eq!((r.body, r.audit_ref), (admitted_body(), t1(TENANT, NS)));
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(inner.operation, dispatch::OPERATION_IMPORT_ADMIT);
    assert_eq!(
        (&inner.request_id, &inner.target_chain, &inner.principal),
        (&req.request_id, &req.target_chain, &req.principal)
    );
    assert_eq!(inner.idempotency, req.idempotency);
    assert!(inner.authority.is_none());
    let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
    let want: serde_json::Value = serde_json::from_str(&import_body()).unwrap();
    assert_eq!(b, want);
}

/// ALLOW: the get forwards one `metadata.import.get` naming the import; its 200 passes through. Storage's refusal of a
/// create (the import refused at I3, its problem document) passes through unchanged.
#[test]
fn t52_allow_the_get_forwards_the_read_and_refusals_pass_through() {
    let f = Fwd::new(|| answered(200, admitted_body(), Vec::new()));
    let r = crate::imports::get(&import_get_request(&im_text()), &f);
    assert_eq!((r.status, r.body), (200, admitted_body()));
    let seen = f.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].operation, dispatch::OPERATION_IMPORT_GET);
    let b: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(b, serde_json::json!({ "import_id": im_text() }));
    let code = nv_stx_errors::bak::BAK_TRUST_CLASS_MISMATCH;
    let f = Fwd::new(move || Forwarded::Answered(dispatch::problem_response(code, &RID).unwrap()));
    let r = crate::imports::create(&import_request(&import_body()), &f);
    let want = dispatch::problem_response(code, &RID).unwrap();
    assert_eq!((r.status, r.body), (want.status, want.body));
}

/// DENY (tenancy): a principal of another tenant gets the concealed 404 on both routes, and nothing is forwarded.
#[test]
fn t52_deny_a_foreign_tenant_is_concealed_and_nothing_is_forwarded() {
    let f = Fwd::new(|| answered(202, admitted_body(), t1(TENANT, NS)));
    let mut c = import_request(&import_body());
    c.principal = Some(principal([0x62; 16]));
    assert_eq!(crate::imports::create(&c, &f).status, 404);
    let mut g = import_get_request(&im_text());
    g.principal = Some(principal([0x62; 16]));
    assert_eq!(crate::imports::get(&g, &f).status, 404);
    assert!(f.seen.borrow().is_empty());
}

/// DENY: a malformed body or a text of another kind; nothing forwarded.
#[test]
fn t52_deny_a_malformed_create_or_get_forwards_nothing() {
    let dest = "0d".repeat(16);
    let anchor = "MFkwEwYHKoZIzj0CAQ==";
    let many: Vec<_> = (0..65)
        .map(|i| serde_json::json!({ "source": format!("src-{i:03}"), "destination": "photos-copy" }))
        .collect();
    let cases: [(&str, String, &str); 8] = [
        (
            "an unknown member",
            r#"{"source":{"dest_id":"x","export_id":"y"},"source_anchor_spki":"AAAA","bucket_mapping":[],"x":1}"#
                .into(),
            "MGT_FIELD_INVALID",
        ),
        (
            "an uppercase dest_id",
            body_with(&"0D".repeat(16), &xp_text(), anchor, &one_mapping()),
            "MGT_FIELD_INVALID",
        ),
        (
            "an anchor that is not base64",
            body_with(&dest, &xp_text(), "not base64!", &one_mapping()),
            "MGT_FIELD_INVALID",
        ),
        (
            "an empty mapping",
            body_with(&dest, &xp_text(), anchor, &serde_json::json!([])),
            "MGT_FIELD_INVALID",
        ),
        (
            "65 mapping entries",
            body_with(&dest, &xp_text(), anchor, &serde_json::Value::Array(many)),
            "MGT_FIELD_INVALID",
        ),
        (
            "an invalid bucket name",
            body_with(
                &dest,
                &xp_text(),
                anchor,
                &serde_json::json!([{ "source": "Photos_X", "destination": "photos-copy" }]),
            ),
            "MGT_FIELD_INVALID",
        ),
        (
            "an export text of another kind",
            body_with(&dest, &policy_text(), anchor, &one_mapping()),
            "ERR_CONCEALED_NOT_FOUND",
        ),
        (
            "a missing key",
            body_with(&dest, &xp_text(), anchor, &one_mapping()),
            "ERR_MALFORMED_MESSAGE",
        ),
    ];
    for (name, body, want) in cases {
        let f = Fwd::new(|| answered(202, admitted_body(), t1(TENANT, NS)));
        let mut req = import_request(&body);
        if name == "a missing key" {
            req.idempotency = None;
        }
        let r = crate::imports::create(&req, &f);
        // the concealed answer is the 404 of an unknown resource (its problem names no code)
        if want == "ERR_CONCEALED_NOT_FOUND" {
            assert_eq!(r.status, 404, "{name}");
        } else {
            assert_eq!(code_of(&r), want, "{name}");
        }
        assert!(f.seen.borrow().is_empty(), "{name}");
    }
    let f = Fwd::new(|| answered(200, admitted_body(), Vec::new()));
    let r = crate::imports::get(&import_get_request(&ck_text()), &f);
    assert_eq!(r.status, 404);
    assert!(f.seen.borrow().is_empty());
}

/// DENY: a 202 without this namespace's T1 audit reference, or naming no import, is outcome unknown; a forward with no
/// answer is outcome unknown; one never sent is a dependency refusal.
#[test]
fn t52_deny_an_unproven_202_or_a_lost_answer_is_never_a_success() {
    for (name, answer) in [
        (
            "another namespace's audit",
            answered(202, admitted_body(), t1(TENANT, [0x82; 16])),
        ),
        ("no audit", answered(202, admitted_body(), Vec::new())),
        (
            "no import named",
            answered(202, br#"{"state":"admitted"}"#.to_vec(), t1(TENANT, NS)),
        ),
    ] {
        let a = RefCell::new(Some(answer));
        let f = Fwd::new(move || a.borrow_mut().take().unwrap());
        let r = crate::imports::create(&import_request(&import_body()), &f);
        assert_eq!(code_of(&r), "ERR_OUTCOME_UNKNOWN", "{name}");
    }
    let f = Fwd::new(|| Forwarded::Unknown);
    let r = crate::imports::create(&import_request(&import_body()), &f);
    assert_eq!(code_of(&r), "ERR_OUTCOME_UNKNOWN");
    let f = Fwd::new(|| Forwarded::NotSent);
    let r = crate::imports::create(&import_request(&import_body()), &f);
    assert_eq!(code_of(&r), "ERR_DEPENDENCY_UNAVAILABLE");
}
