//! P3a of the product data path: storage's HELLO_ACK credentials checked on the lb's product identity (the signed
//! SEAM-13 §3.4 bundle) at an injected clock. ALLOW: a storage chain under the svc plane with a member's production
//! decision. DENY, one input each: a leaf from a retired svc CA, a non-member signer, a development decision in a
//! production domain, an Lb decision presented by storage.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use nv_stx_identity::decision::DecisionMode;
use nv_stx_identity::trust::cert_spki_sha256;
use nv_stx_types::topology::ServiceRole;

use super::{IdRefusal, VerifiedDecision, registered, verify_storage_credentials};
use crate::admission::load_product;
use crate::admission::product_tests::{World, at_now};
use nv_stx_identity::evidence::IdCode;

fn outcome(r: Result<(Vec<u8>, VerifiedDecision), IdRefusal>) -> String {
    match r {
        Ok(_) => "accepted".to_owned(),
        Err((rule, code)) => format!("{code:?} {rule}"),
    }
}

#[test]
fn storage_checks_on_the_product_identity() {
    let w = World::new("session");
    let mut content = w.content();
    let s = w.lb_store(&content, ServiceRole::Lb);
    let (me, anchors) = load_product(&s, at_now, "test").unwrap();
    let now = at_now().unwrap();
    let prod = DecisionMode::Production;
    let check = |me, anchors: &[_], (chain, d): &(Vec<Vec<u8>>, Vec<u8>)| {
        outcome(verify_storage_credentials(me, anchors, chain, d, now))
    };

    // ALLOW
    let next = w.storage(&w.next_ca, ServiceRole::Storage, &w.member, prod);
    assert_eq!(check(&me, &anchors, &next), "accepted");

    // DENY: the bundle retires next_ca; the lb reloads, and the same storage is refused
    content.retired = vec![cert_spki_sha256(w.next_ca.cert_der()).unwrap()];
    w.write_bundle(&s, &content);
    let (retired, retired_anchors) = load_product(&s, at_now, "test").unwrap();
    let got = check(&retired, &retired_anchors, &next);
    assert!(
        got.starts_with(&format!("{:?}", registered(IdCode::CertChainInvalid))),
        "retired: {got}"
    );

    // DENY: a decision signed by a key no bundle member holds
    let rogue = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let r = w.storage(&w.svc_ca, ServiceRole::Storage, &rogue, prod);
    assert_ne!(check(&me, &anchors, &r), "accepted");

    // DENY: a development decision in a production domain
    let dev = w.storage(
        &w.svc_ca,
        ServiceRole::Storage,
        &w.member,
        DecisionMode::Development,
    );
    assert_ne!(check(&me, &anchors, &dev), "accepted");

    // DENY: an Lb decision presented by storage
    let lb = w.storage(&w.svc_ca, ServiceRole::Lb, &w.member, prod);
    assert!(
        check(&me, &anchors, &lb)
            .starts_with(&format!("{:?}", nv_stx_errors::id::ID_ROLE_MISMATCH)),
        "role"
    );
}
