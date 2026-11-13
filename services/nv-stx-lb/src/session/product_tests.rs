//! P3a of the product data path: storage's HELLO_ACK credentials checked on the lb's product identity (the signed
//! SEAM-13 §3.4 bundle) at an injected clock. ALLOW: a storage chain under the svc plane with a member's production
//! decision. DENY, one input each: a leaf from a retired svc CA, a non-member signer, a development decision in a
//! production domain, an Lb decision presented by storage.
//!
//! S1.23: the product build's `SO_PEERCRED` rule through the real [`check_peer`], and the storage side of the product
//! start test (`config/tests.rs`): the session tests' in-process acceptor (shared by path, independent of the lb's
//! initiator), its identity issued in the product [`World`].
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use nv_stx_identity::decision::DecisionMode;
#[cfg(not(feature = "bed-file-identity"))]
use nv_stx_identity::keystore::ServiceKeyStore as _;
use nv_stx_identity::trust::cert_spki_sha256;
use nv_stx_types::topology::ServiceRole;

use super::{IdRefusal, VerifiedDecision, registered, verify_storage_credentials};
#[cfg(not(feature = "bed-file-identity"))]
use super::{PeerCred, PeerRule, SessionError, check_peer};
use crate::admission::load_product;
#[cfg(not(feature = "bed-file-identity"))]
use crate::admission::product_tests::pki;
use crate::admission::product_tests::{World, at_now};
use nv_stx_identity::evidence::IdCode;

// the acceptor's identity fixtures (`super::fixtures` from inside it): its in-memory key store
#[cfg(not(feature = "bed-file-identity"))]
use crate::admission::fixtures;

// a bed build's tests have their own copy (`session::tests::acceptor`)
#[cfg(not(feature = "bed-file-identity"))]
#[path = "acceptor.rs"]
pub(crate) mod acceptor;

/// Storage's identity for [`acceptor`] in the product world: its key `svc` in the acceptor's in-memory store, a leaf
/// from the world's svc CA and the member's production Storage decision, naming the acceptor's node, admission and
/// generation (its HELLO_ACK `admission_ref`).
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn product_storage(w: &World) -> acceptor::StorageId {
    let store = fixtures::MemStore::default();
    let spki = store.generate("svc").unwrap();
    let point = pki::p256_point(&spki).unwrap().to_vec();
    let (leaf, decision) = w.storage_session(
        &point,
        acceptor::STORAGE_NODE,
        acceptor::STORAGE_ADMISSION,
        acceptor::STORAGE_GENERATION,
    );
    let spki_sha256 = nv_stx_identity::peer_binding::leaf_spki_sha256(&leaf).unwrap();
    acceptor::StorageId {
        store,
        ca_pem: fixtures::pem("CERTIFICATE", w.svc_ca.cert_der()),
        chain: vec![leaf],
        spki_sha256,
        decision,
    }
}

/// S1.23, the product build's `SO_PEERCRED` rule ([`PeerRule::Account`], SEAM-09 OD-TR-05) on `SO_PEERCRED` values,
/// through the real [`check_peer`]. ALLOW: the peer runs as the `nvstx-storage` uid. DENY: another uid; this process's
/// own uid (the bed's same-uid rule is bed-only), even when the account lookup names it; a peer whose uid is the
/// overflow uid; this process's own uid unmapped; an unreadable uid view.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn the_product_peer_rule_admits_the_storage_account_only() {
    const LB: u32 = 4_242;
    const STORAGE: u32 = 4_243;
    const OVERFLOW: u32 = 65_534;
    let lb: crate::config::UidView = |_| {
        Ok(nv_stx_net::proc_ids::ProcessIds {
            euid: LB,
            overflow: OVERFLOW,
        })
    };
    let unmapped: crate::config::UidView = |_| {
        Ok(nv_stx_net::proc_ids::ProcessIds {
            euid: LB,
            overflow: LB,
        })
    };
    let unreadable: crate::config::UidView = |k| Err(crate::config::field(k, "unreadable"));
    let storage = PeerRule::Account { uid: STORAGE };
    let peer = |uid| PeerCred {
        pid: 77,
        uid,
        gid: 5,
    };

    // ALLOW
    assert_eq!(check_peer(peer(STORAGE), lb, storage), Ok(77));

    // DENY
    assert_eq!(
        check_peer(peer(STORAGE + 1), lb, storage),
        Err(SessionError::PeerUid { peer: STORAGE + 1 })
    );
    assert_eq!(
        check_peer(peer(LB), lb, storage),
        Err(SessionError::PeerUid { peer: LB }),
        "the lb's own uid is never storage's"
    );
    assert_eq!(
        check_peer(peer(LB), lb, PeerRule::Account { uid: LB }),
        Err(SessionError::PeerUid { peer: LB }),
        "distinct uids even if the lookup names the lb's own"
    );
    assert_eq!(
        check_peer(peer(OVERFLOW), lb, PeerRule::Account { uid: OVERFLOW }),
        Err(SessionError::PeerUid { peer: OVERFLOW }),
        "an unmapped peer names no account"
    );
    assert!(matches!(
        check_peer(peer(STORAGE), unmapped, storage),
        Err(SessionError::PeerCred(_))
    ));
    assert!(matches!(
        check_peer(peer(STORAGE), unreadable, storage),
        Err(SessionError::PeerCred(_))
    ));
}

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
    let (me, anchors, _) = load_product(&s, at_now, "test").unwrap();
    let now = at_now().unwrap();
    let prod = DecisionMode::Production;
    let check = |me, anchors: &[_], (chain, d): &(Vec<Vec<u8>>, Vec<u8>)| {
        outcome(verify_storage_credentials(me, anchors, None, chain, d, now))
    };

    // ALLOW
    let next = w.storage(&w.next_ca, ServiceRole::Storage, &w.member, prod);
    assert_eq!(check(&me, &anchors, &next), "accepted");

    // DENY: the bundle retires next_ca; the lb reloads, and the same storage is refused
    content.retired = vec![cert_spki_sha256(w.next_ca.cert_der()).unwrap()];
    w.write_bundle(&s, &content);
    let (retired, retired_anchors, _) = load_product(&s, at_now, "test").unwrap();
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
