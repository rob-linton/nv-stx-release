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

/// WP-D3-17 L2b: the feed client's clock in these tests, the world's now.
#[cfg(not(feature = "bed-file-identity"))]
fn feed_now() -> u64 {
    crate::admission::product_tests::NOW_MS
}

/// The product world's storage node (`World::storage`'s leaf and decision name it).
#[cfg(not(feature = "bed-file-identity"))]
const L2B_STORAGE_NODE: [u8; 16] = [0x3A; 16];

/// A feed entry revoking every decision of `node` (SEAM-13 §3.16 subject `Node`, no key-epoch bound), issued by the
/// world's member.
#[cfg(not(feature = "bed-file-identity"))]
fn l2b_revoke_node(node: [u8; 16]) -> nv_stx_identity::revocation::RevocationEntry {
    nv_stx_identity::revocation::RevocationEntry {
        id: [0xE6; 16],
        subject: nv_stx_identity::revocation::Subject::Node {
            node_id: node,
            below_key_epoch: None,
        },
        reason: 1,
        effective_generation: 1,
        effective_from_ms: feed_now() - 1,
        issued_by: [0x4D; 16],
    }
}

/// WP-D3-17 L2b, the SEAM-19 key owner's condition (b), on the lb's product identity ([`super::configure_feed`] with
/// [`super::FeedKeys::product`]). DENY: no `[identity.feed]` in the `prod` trust domain (the verified bundle's) is a
/// refusal naming `identity.feed`. ALLOW: the same identity in a `dev-*` domain starts unconfigured (the advisory
/// `revocation_feed_unconfigured`, `main::watch_feed`).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_no_feed_refuses_a_production_lb_and_leaves_a_dev_one_unconfigured() {
    let w = World::new("l2b-absent");
    let s = w.lb_store(&w.content(), ServiceRole::Lb);
    let (mut me, _, bundle) = load_product(&s, at_now, "test").unwrap();
    assert_eq!(
        me.peers.trust_domain, "prod",
        "harness: a production domain"
    );
    let keys = super::FeedKeys::product(&bundle);
    // DENY
    let Err(e) = super::configure_feed(&me, &mut [], None, &keys, feed_now) else {
        panic!("DENY: a production lb without [identity.feed] starts");
    };
    assert!(e.to_string().contains("identity.feed"), "{e}");
    assert_eq!(e.rule(), "DEP_CONFIG_INVALID");
    // ALLOW
    me.peers.trust_domain = "dev-0123456789abcdef".to_owned();
    assert!(matches!(
        super::configure_feed(&me, &mut [], None, &keys, feed_now),
        Ok(super::FeedSetup::Unconfigured)
    ));
}

/// WP-D3-17 L2b, the SEAM-19 key owner's condition (d) and the XO's HIGH 2, in a product build (no bed feature): the
/// lb's real parser takes `[identity.feed]`, the product start's step starts the watch on the product identity (the
/// bundle's feed-sign members as the voters' keys, the product leaf and key store), and a revoked storage is refused.
/// ALLOW: before the revocation storage's credentials verify on the stale feed (an advisory, never a refusal). DENY:
/// after the feed applied a revocation of storage's node, its credentials are refused with `ID_ADMISSION_REVOKED`; a
/// feed naming another cluster is refused at start.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_product_build_parses_the_feed_starts_the_watch_and_refuses_a_revoked_storage() {
    use nv_stx_config::readiness::AdvisoryCode;
    use std::sync::Arc;
    let cfg = crate::config::tests::l2b_parsed_with_feed(crate::config::tests::l2b_world_feed());
    let feed_cfg = cfg
        .identity_feed
        .as_ref()
        .expect("parsed in a product build");
    let w = World::new("l2b-product-feed");
    let s = w.lb_store(&w.content(), ServiceRole::Lb);
    let (me, anchors, bundle) = load_product(&s, at_now, "test").unwrap();
    let keys = super::FeedKeys::product(&bundle);
    // the product start's storage targets (`main::load`), whose svc anchors the feed client's server check uses
    let mut targets = super::Inputs::product_targets(&cfg, &anchors, 4_243);
    let Ok(super::FeedSetup::Running(feed)) =
        super::configure_feed(&me, &mut targets, Some(feed_cfg), &keys, feed_now)
    else {
        panic!("the watch starts on the product identity");
    };
    assert!(
        !targets.is_empty()
            && targets
                .iter()
                .all(|t| t.feed.as_ref().is_some_and(|f| Arc::ptr_eq(f, &feed))),
        "every storage target checks storage against the running feed"
    );
    assert_eq!(
        feed.advisories(),
        vec![AdvisoryCode::RevocationFeedStale],
        "never read yet: stale, an advisory"
    );
    let now = at_now().unwrap();
    let storage = w.storage(
        &w.svc_ca,
        ServiceRole::Storage,
        &w.member,
        DecisionMode::Production,
    );
    let check = || {
        outcome(verify_storage_credentials(
            &me,
            &anchors,
            Some(&*feed),
            &storage.0,
            &storage.1,
            now,
        ))
    };
    // ALLOW
    assert_eq!(check(), "accepted");
    // DENY: storage's node revoked by an entry the running feed applied
    feed.client
        .test_enforce(&[l2b_revoke_node(L2B_STORAGE_NODE)])
        .unwrap();
    let got = check();
    assert!(
        got.starts_with(&format!("{:?}", registered(IdCode::AdmissionRevoked))),
        "revoked: {got}"
    );
    // DENY: another cluster's feed
    let mut other = crate::config::tests::l2b_world_feed();
    other["cluster_id"] = serde_json::json!("5d".repeat(16));
    let other = crate::config::tests::l2b_parsed_with_feed(other);
    let mut targets = super::Inputs::product_targets(&other, &anchors, 4_243);
    let Err(e) = super::configure_feed(
        &me,
        &mut targets,
        other.identity_feed.as_ref(),
        &keys,
        feed_now,
    ) else {
        panic!("DENY: a feed of another cluster starts");
    };
    assert!(e.to_string().contains("identity.feed.cluster_id"), "{e}");
}

/// WP-D3-17 L2b MED 2, the established-session cut-off on the lb's side: [`super::PeerGate`] over storage's decision
/// verified at HELLO_ACK, and the session's [`streams::Client`] that consults it before every request it opens.
/// ALLOW: before the revocation the gate passes and a request reaches the session task. DENY: once the running feed
/// applied a revocation of storage's node, the gate refuses and `Client::open` returns `NotAdmitted` with nothing sent.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_med2_a_revoked_storage_gets_no_request_on_its_established_session() {
    use super::streams::{Client, OpenError};
    use std::sync::Arc;
    use zeroize::Zeroizing;
    let cfg = crate::config::tests::l2b_parsed_with_feed(crate::config::tests::l2b_world_feed());
    let w = World::new("l2b-med2");
    let s = w.lb_store(&w.content(), ServiceRole::Lb);
    let (me, anchors, bundle) = load_product(&s, at_now, "test").unwrap();
    let mut targets = super::Inputs::product_targets(&cfg, &anchors, 4_243);
    let Ok(super::FeedSetup::Running(feed)) = super::configure_feed(
        &me,
        &mut targets,
        cfg.identity_feed.as_ref(),
        &super::FeedKeys::product(&bundle),
        feed_now,
    ) else {
        panic!("harness: the watch starts");
    };
    let storage = w.storage(
        &w.svc_ca,
        ServiceRole::Storage,
        &w.member,
        DecisionMode::Production,
    );
    let Ok((_, v)) = verify_storage_credentials(
        &me,
        &anchors,
        Some(&*feed),
        &storage.0,
        &storage.1,
        at_now().unwrap(),
    ) else {
        panic!("harness: storage admitted at HELLO_ACK");
    };
    let gate = Arc::new(super::PeerGate {
        feed: Arc::clone(&feed),
        check: nv_stx_identity::revocation::watch::RevocationCheck::new(v.decision.clone()),
        logged: std::sync::atomic::AtomicBool::new(false),
    });
    let (client, mut queue) = Client::test_gated(Arc::clone(&gate));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // ALLOW
        assert_eq!(gate.check(), Ok(()));
        let (opened, reached) = tokio::join!(
            client.open(Zeroizing::new(vec![0xA0]), true),
            queue.opened()
        );
        assert!(reached, "ALLOW: the request reached the session task");
        assert!(
            matches!(opened, Err(OpenError::Lost)),
            "harness: answered Lost"
        );
        // DENY: storage revoked on its established session
        feed.client
            .test_enforce(&[l2b_revoke_node(L2B_STORAGE_NODE)])
            .unwrap();
        assert!(gate.check().is_err(), "DENY: the gate refuses");
        let refused = client.open(Zeroizing::new(vec![0xA0]), true).await;
        assert!(
            matches!(refused, Err(OpenError::NotAdmitted)),
            "DENY: NotAdmitted"
        );
        assert!(
            queue.nothing_sent(),
            "DENY: nothing reached the session task"
        );
    });
}
