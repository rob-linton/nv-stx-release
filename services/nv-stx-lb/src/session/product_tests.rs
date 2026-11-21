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
        own: None,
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

// ---- WP-D3-17 L2b coverage (the XO's cells before the PR): a stale feed alerts and never refuses; revoked and expired
// ---- are refused on every path

/// The lb's own uid as an in-process Unix session sees it: another uid than the kernel reports for this process, so for
/// the in-process acceptor too (storage's account, SEAM-09 OD-TR-05).
#[cfg(not(feature = "bed-file-identity"))]
fn l2b_lb_uids(
    key: &'static str,
) -> Result<nv_stx_net::proc_ids::ProcessIds, crate::config::LbConfigError> {
    let me = crate::config::process_uids(key)?.euid;
    Ok(nv_stx_net::proc_ids::ProcessIds {
        euid: me.wrapping_add(1),
        overflow: u32::MAX,
    })
}

/// The lb's product identity in `w`, its refreshed identity (WP-D3-17 L2a: what the supervisor re-forms every session on,
/// the agent's generation-2 decision through `Identity::adopt`), the svc anchors, and the feed the product start's step
/// starts over the parsed `[identity.feed]` (its voter never answers: never read, stale), and the lb's store.
#[cfg(not(feature = "bed-file-identity"))]
fn l2b_stale_lb(
    w: &World,
) -> (
    crate::admission::Identity,
    crate::admission::Identity,
    Vec<nv_stx_identity::cert::TrustAnchor<'static>>,
    std::sync::Arc<super::LbFeed>,
    crate::config::IdentityStore,
) {
    let cfg = crate::config::tests::l2b_parsed_with_feed(crate::config::tests::l2b_world_feed());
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
    let refreshed = me
        .adopt(
            &w.served_with(&s, None, |_| {}),
            crate::admission::product_tests::NOW_MS,
        )
        .expect("harness: a good refresh");
    assert_ne!(
        refreshed.admission_ref.generation, me.admission_ref.generation,
        "harness: the re-formed sessions present another decision"
    );
    (me, refreshed, anchors, feed, s)
}

/// WP-D3-17 L2b coverage, the lb refusing a revoked storage over Unix (`rpc.sock`), end to end through the real
/// handshake (`establish`, the start's first session; `establish_as`, the supervisor's re-establish after a loss and its
/// re-form on a refreshed identity, `main.rs`), every session on the target inputs the feed runs on, the feed STALE
/// throughout (never read: the advisory `revocation_feed_stale`, the age gauge unset).
/// - ALLOW: the initial session and a re-formed one (the refreshed identity) reach Ready against a valid storage: a
///   stale feed never refuses; storage verified the lb's HELLO_FINISH.
/// - DENY, once the running feed applied an entry revoking storage's node (the feed still stale): the initial
///   session's entry point, a re-established session (same identity, after the previous one was lost) and a re-formed
///   session are each refused at HELLO_ACK with `ID_ADMISSION_REVOKED` (SESSION_ERROR sent), never Ready.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_stale_feed_a_revoked_storage_is_refused_at_every_unix_session_and_a_valid_one_is_served() {
    use super::harness::rt;
    use super::{
        Inputs, PeerRule, SessionError, SessionKind, StartParams, establish, establish_as,
    };
    use nv_stx_config::readiness::AdvisoryCode;
    use nv_stx_rpc::frame::FrameType;
    use std::sync::Arc;
    let w = World::new("l2b-unix-cells");
    let (me, refreshed, anchors, feed, _) = l2b_stale_lb(&w);
    let dir = std::env::temp_dir().join(format!("nvstx-l2b-lb-unix-{}", std::process::id()));
    let path = dir.join("rpc.sock");
    let inputs = Inputs {
        path: path.clone(),
        anchors,
        topology: crate::config::Topology {
            site: "s1".into(),
            rack: "r1".into(),
            server: "lb-0".into(),
        },
        // the in-process acceptor runs as this process's uid: storage's account here
        peer: PeerRule::Account {
            uid: nv_stx_net::proc_ids::current().unwrap().euid,
        },
        feed: Some(Arc::clone(&feed)),
        tcp: None,
        svc_anchors: Vec::new(),
        meter: false,
    };
    let params = StartParams {
        budget: std::time::Duration::from_secs(10),
        uids: l2b_lb_uids,
        ..StartParams::default()
    };
    let storage = product_storage(&w);
    // one session: storage's stand-in serves one connection; the lb forms it as `who`, through `initial` (`establish`)
    // or the supervisor's entry point (`establish_as`), and drops it (a lost session)
    let session = |who: &crate::admission::Identity, initial: bool| {
        let mut script = acceptor::Script::conformant(&storage);
        script.trust_bundle_generation = me.bundle_generation;
        let h = acceptor::spawn(&path, storage.clone(), script);
        let out = rt().block_on(async {
            if initial {
                establish(who, &inputs, &params).await.map(drop)
            } else {
                establish_as(who, &inputs, &params, SessionKind::Exec)
                    .await
                    .map(drop)
            }
        });
        (out, h.join().expect("harness: the acceptor thread"))
    };
    let stale = |when: &str| {
        assert!(feed.client.is_stale(), "{when}: harness: the feed is stale");
        assert_eq!(
            feed.advisories(),
            vec![AdvisoryCode::RevocationFeedStale],
            "{when}: the stale alert is an advisory"
        );
        assert_eq!(
            feed.client.age_seconds(),
            None,
            "{when}: never applied: no gauge value, never a fake one"
        );
    };

    // ALLOW, stale
    stale("before");
    for (phase, who, initial) in [("initial", &me, true), ("re-formed", &refreshed, false)] {
        let (out, r) = session(who, initial);
        assert_eq!(out, Ok(()), "ALLOW {phase}: {r:?}");
        assert_eq!(r.finish_verified, Some(true), "ALLOW {phase}: {r:?}");
    }

    // storage's node revoked by an entry the running feed applied; the feed stays stale
    feed.client
        .test_enforce(&[l2b_revoke_node(acceptor::STORAGE_NODE)])
        .unwrap();
    stale("after the revocation");

    // DENY
    for (phase, who, initial) in [
        ("initial", &me, true),
        ("re-established", &me, false),
        ("re-formed", &refreshed, false),
    ] {
        let (out, r) = session(who, initial);
        assert!(
            matches!(out, Err(SessionError::Identity { code, .. }) if code == registered(IdCode::AdmissionRevoked)),
            "DENY {phase}: {out:?}"
        );
        assert_eq!(
            r.after_ack,
            Some(FrameType::SessionError),
            "DENY {phase}: {r:?}"
        );
        assert_eq!(r.finish_verified, None, "DENY {phase}: never Ready");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- SEAM-13 CT-ID-12, the lb's half (S5.4 P7): a revocation applied mid-session closes the live storage session ----

/// One META request on `client`, answered within 5 s: `Ok` with the answer's END_STREAM flag, or why not.
#[cfg(not(feature = "bed-file-identity"))]
async fn ct_id_12_ask(client: &super::streams::Client) -> Result<bool, String> {
    use prost::Message as _;
    let env = zeroize::Zeroizing::new(nv_stx_rpc::proto::Envelope::default().encode_to_vec());
    let mut s = client
        .open_unary(env, std::time::Duration::from_secs(5))
        .await
        .map_err(|e| format!("open: {e:?}"))?;
    match tokio::time::timeout(std::time::Duration::from_secs(5), s.recv()).await {
        Ok(Ok(super::streams::Inbound::Response { end, .. })) => Ok(end),
        Ok(Ok(other)) => Err(format!("not a RESPONSE: {other:?}")),
        Ok(Err(ending)) => Err(format!("ended: {ending:?}")),
        Err(_) => Err("no answer within 5 s".to_owned()),
    }
}

/// CT-ID-12's live session on the lb's side: the lb's product identity whose feed is STALE (never read, so only the
/// entries a test applies count), its storage target on that feed, and storage's stand-in serving META answers on one
/// Unix connection. `body` gets the feed, the session's [`super::streams::Client`] and its task (the real session task,
/// [`super::serve`]), Ready and served once; then the acceptor's report.
#[cfg(not(feature = "bed-file-identity"))]
fn ct_id_12_live<F>(tag: &str, body: F) -> acceptor::Report
where
    F: AsyncFnOnce(
        &super::LbFeed,
        &super::streams::Client,
        std::pin::Pin<&mut (dyn core::future::Future<Output = super::Held> + '_)>,
        tokio::sync::oneshot::Sender<()>,
    ),
{
    use super::harness::rt;
    use super::{Inputs, PeerRule, StartParams, establish};
    let w = World::new(tag);
    let (me, _, anchors, feed, _) = l2b_stale_lb(&w);
    let dir = std::env::temp_dir().join(format!("nvstx-{tag}-{}", std::process::id()));
    let path = dir.join("rpc.sock");
    let inputs = Inputs {
        path: path.clone(),
        anchors,
        topology: crate::config::Topology {
            site: "s1".into(),
            rack: "r1".into(),
            server: "lb-0".into(),
        },
        // the in-process acceptor runs as this process's uid: storage's account here
        peer: PeerRule::Account {
            uid: nv_stx_net::proc_ids::current().unwrap().euid,
        },
        feed: Some(std::sync::Arc::clone(&feed)),
        tcp: None,
        svc_anchors: Vec::new(),
        meter: false,
    };
    let params = StartParams {
        budget: std::time::Duration::from_secs(10),
        uids: l2b_lb_uids,
        ..StartParams::default()
    };
    let storage = product_storage(&w);
    let mut script = acceptor::Script::meta(
        &storage,
        vec![acceptor::Answer::Golden("meta-response-credential-answer")],
    );
    script.trust_bundle_generation = me.bundle_generation;
    let h = acceptor::spawn(&path, storage.clone(), script);
    rt().block_on(async {
        let ready = establish(&me, &inputs, &params)
            .await
            .expect("harness: Ready");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (client, task) = super::serve(ready, async move {
            let _ = stop_rx.await;
        });
        let mut task = std::pin::pin!(task);
        // the live session: one META request answered
        let first = tokio::select! {
            r = ct_id_12_ask(&client) => r,
            held = &mut task => panic!("harness: the session ended: {held:?}"),
        };
        assert_eq!(first, Ok(true), "harness: a live session");
        body(&feed, &client, task.as_mut(), stop_tx).await;
    });
    let r = h.join().expect("harness: the acceptor thread");
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// SEAM-13 CT-ID-12 (the lb's half; INV-ID-10, INV-ID-11), DENY: a live, established storage session whose storage
/// decision is revoked by a feed entry applied mid-session (storage's node, the feed still stale) is closed by the lb
/// within the budget `watch::WATCH_TICK`, with no request to trigger it: the session task ends `Lost` with the
/// identity refusal `ID_ADMISSION_REVOKED`, and storage received GOAWAY then SESSION_ERROR `FAILED`
/// `ID_ADMISSION_REVOKED`. The next request on the session is refused `NotAdmitted` (the revoked storage's refusal) with
/// nothing sent: storage saw only the first request. The pair: `ct_id_12_lb_keeps_a_live_session_the_entry_does_not_cover`.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn ct_id_12_lb_closes_a_live_session_whose_storage_decision_is_revoked() {
    use super::streams::OpenError;
    use super::{Held, SessionError};
    use nv_stx_identity::revocation::watch::WATCH_TICK;
    let r = ct_id_12_live("ct-id-12-lb-deny", async |feed, client, mut task, _stop| {
        let applied = std::time::Instant::now();
        feed.client
            .test_enforce(&[l2b_revoke_node(acceptor::STORAGE_NODE)])
            .unwrap();
        let held = tokio::time::timeout(WATCH_TICK, &mut task)
            .await
            .unwrap_or_else(|_| panic!("DENY: not closed within {WATCH_TICK:?}"));
        let took = applied.elapsed();
        assert!(
            matches!(&held, Held::Lost(SessionError::Identity { code, .. }) if *code == registered(IdCode::AdmissionRevoked)),
            "DENY: closed as revoked: {held:?}"
        );
        assert!(took <= WATCH_TICK, "DENY: {took:?}");
        // the next request on the session is refused, nothing sent
        let next = client
            .open_unary(
                zeroize::Zeroizing::new(vec![0xA0]),
                std::time::Duration::from_secs(5),
            )
            .await;
        assert!(
            matches!(next, Err(OpenError::NotAdmitted)),
            "DENY: the next request is refused NotAdmitted"
        );
    });
    assert!(r.goaway, "DENY: storage received the GOAWAY: {r:?}");
    assert_eq!(
        r.lb_session_error,
        Some((
            nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
            nv_stx_errors::id::ID_ADMISSION_REVOKED.get()
        )),
        "DENY: storage received the revoked code"
    );
    assert_eq!(
        r.meta.len(),
        1,
        "DENY: only the request before the revocation reached storage"
    );
}

/// SEAM-13 CT-ID-12 (the lb's half; INV-ID-11, review MED 2), DENY: an entry revoking the lb's OWN node, applied by the
/// lb's feed mid-session, closes the live storage session within the budget `watch::WATCH_TICK` with no request to
/// trigger it (the lb fences itself; storage's feed never applied the entry): the task ends `Lost` with
/// `ID_ADMISSION_REVOKED`, storage received GOAWAY then SESSION_ERROR `ID_ADMISSION_REVOKED`, and the next request on the
/// session is refused `NotAdmitted` with nothing sent. The ALLOW pair is
/// `ct_id_12_lb_keeps_a_live_session_the_entry_does_not_cover` (another node's entry).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn ct_id_12_lb_closes_its_live_sessions_when_its_own_decision_is_revoked() {
    use super::streams::OpenError;
    use super::{Held, SessionError};
    use nv_stx_identity::revocation::watch::WATCH_TICK;
    let r = ct_id_12_live("ct-id-12-lb-own", async |feed, client, mut task, _stop| {
        let applied = std::time::Instant::now();
        feed.client
            .test_enforce(&[l2b_revoke_node(crate::admission::product_tests::LB_NODE)])
            .unwrap();
        let held = tokio::time::timeout(WATCH_TICK, &mut task)
            .await
            .unwrap_or_else(|_| panic!("DENY own: not closed within {WATCH_TICK:?}"));
        let took = applied.elapsed();
        assert!(
            matches!(&held, Held::Lost(SessionError::Identity { code, .. }) if *code == registered(IdCode::AdmissionRevoked)),
            "DENY own: closed as revoked: {held:?}"
        );
        assert!(took <= WATCH_TICK, "DENY own: {took:?}");
        let next = client
            .open_unary(
                zeroize::Zeroizing::new(vec![0xA0]),
                std::time::Duration::from_secs(5),
            )
            .await;
        assert!(
            matches!(next, Err(OpenError::NotAdmitted)),
            "DENY own: the next request is refused NotAdmitted"
        );
    });
    assert!(r.goaway, "DENY own: storage received the GOAWAY: {r:?}");
    assert_eq!(
        r.lb_session_error,
        Some((
            nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
            nv_stx_errors::id::ID_ADMISSION_REVOKED.get()
        )),
        "DENY own: storage received the revoked code"
    );
    assert_eq!(
        r.meta.len(),
        1,
        "DENY own: only the request before the revocation reached storage"
    );
}

/// SEAM-13 CT-ID-12 (the lb's half), ALLOW, one input departing from the DENY (the entry's subject): an entry revoking
/// another node, applied mid-session, leaves the live session open past the budget (the session task still runs), and
/// the next request on it succeeds (storage answers it). The session then stops as usual: GOAWAY, no SESSION_ERROR.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn ct_id_12_lb_keeps_a_live_session_the_entry_does_not_cover() {
    use super::Held;
    use nv_stx_identity::revocation::watch::WATCH_TICK;
    let r = ct_id_12_live("ct-id-12-lb-allow", async |feed, client, mut task, stop| {
        feed.client
            .test_enforce(&[l2b_revoke_node([0x77; 16])])
            .unwrap();
        tokio::select! {
            () = tokio::time::sleep(WATCH_TICK + std::time::Duration::from_millis(300)) => {}
            held = &mut task => panic!("ALLOW: the session ended: {held:?}"),
        }
        let next = tokio::select! {
            r = ct_id_12_ask(client) => r,
            held = &mut task => panic!("ALLOW: the session ended: {held:?}"),
        };
        assert_eq!(next, Ok(true), "ALLOW: the next request succeeds");
        let _ = stop.send(());
        assert_eq!(task.await, Held::Stopped);
    });
    assert_eq!(r.meta.len(), 2, "ALLOW: both requests reached storage");
    assert_eq!(r.lb_session_error, None, "ALLOW: never refused");
}

/// WP-D3-17 L2b coverage: a stale feed never extends an expired decision on the lb's side, and the lifetime check runs on
/// each refreshed decision on a stale feed (`LbFeed::check_lifetime`, what `main::on_each_refresh` calls).
/// - ALLOW: storage's decision inside its lifetime is accepted at HELLO_ACK on the stale feed.
/// - DENY: the same decision past its `not_after` (leaf still valid) is refused `ID_ADMISSION_EXPIRED`, the feed still
///   stale; an expired refreshed decision of the lb's own is never adopted.
/// - ALERT: a refreshed decision whose lifetime is not above `max_staleness_s` (120 s) adds the advisory
///   `revocation_feed_staleness_not_below_admission_lifetime` beside `revocation_feed_stale`; the next, longer one clears
///   it while the stale advisory stays.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_stale_feed_never_extends_an_expired_decision_and_checks_each_refreshed_lifetime() {
    use crate::admission::product_tests::NOW_MS;
    use nv_stx_config::readiness::AdvisoryCode;
    let w = World::new("l2b-expired");
    let (me, refreshed, anchors, feed, s) = l2b_stale_lb(&w);
    let short = w.storage_with(|d| d.common.not_after_ms = NOW_MS + 2_000);
    let at = |ms: u64| {
        (
            ms,
            rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_millis(ms)),
        )
    };
    let check = |now| {
        outcome(verify_storage_credentials(
            &me,
            &anchors,
            Some(&*feed),
            &short.0,
            &short.1,
            now,
        ))
    };
    // ALLOW
    assert_eq!(check(at(NOW_MS)), "accepted");
    // DENY
    let got = check(at(NOW_MS + 3_000));
    assert!(
        got.starts_with(&format!("{:?}", registered(IdCode::AdmissionExpired))),
        "expired: {got}"
    );
    assert!(feed.client.is_stale());
    assert!(
        me.adopt(
            &w.served_with(&s, None, |d| d.common.not_after_ms = NOW_MS - 1),
            NOW_MS
        )
        .is_err(),
        "an expired refresh is never adopted"
    );
    // ALERT on each refreshed decision's lifetime
    feed.check_lifetime(NOW_MS, NOW_MS + 120_000);
    assert_eq!(
        feed.advisories(),
        vec![
            AdvisoryCode::RevocationFeedStale,
            AdvisoryCode::RevocationFeedStalenessNotBelowAdmissionLifetime
        ]
    );
    feed.check_lifetime(refreshed.issued_at_ms, refreshed.not_after_ms);
    assert_eq!(feed.advisories(), vec![AdvisoryCode::RevocationFeedStale]);
}

// ---- S5.6-3a slice 1a: the lb's storage.rpc client (TCP + tls.service mTLS) ------------------------------------------

#[cfg(not(feature = "bed-file-identity"))]
mod storage_rpc {
    use std::sync::Arc;
    use std::time::Duration;

    use nv_stx_net::egress::{EgressOwner, EgressPermit, EgressPolicy, ResolvedDestination};
    use nv_stx_net::error::NetError;
    use rustls::client::danger::HandshakeSignatureValid;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use zeroize::Zeroizing;

    use super::super::harness::rt;
    use super::super::{
        Hop, Inputs, PeerRule, SessionError, StartParams, establish, registered, streams, tls,
    };
    use super::acceptor::{
        self, Fault, Report, STORAGE_ADMISSION, STORAGE_GENERATION, STORAGE_INSTANCE, STORAGE_NODE,
        Script,
    };
    use super::{fixtures, pki};
    use crate::admission::load_product;
    use crate::admission::product_tests::{World, at_now};
    use nv_stx_identity::evidence::IdCode;
    use nv_stx_identity::keystore::ServiceKeyStore as _;
    use nv_stx_types::topology::{InstanceRef, ServiceRole};

    /// (S5.6-3a slice 1c) Key 39 of storage's decision, and the `instance.id` its HELLO_ACK asserts.
    #[derive(Clone, Copy)]
    struct Inst {
        decision: Option<[u8; 16]>,
        asserted: [u8; 16],
    }

    /// The ALLOW: the decision admits the instance storage asserts.
    const MATCHING: Inst = Inst {
        decision: Some(STORAGE_INSTANCE),
        asserted: STORAGE_INSTANCE,
    };

    /// Admits loopback only: the test's stand-in for a policy that admits the configured peer (production refuses
    /// loopback, SEAM-12 INV-NET-28; the bed's loopback policy is slice 1b).
    struct LoopbackOnly;

    impl EgressPolicy for LoopbackOnly {
        fn authorize(
            &self,
            _owner: &EgressOwner,
            dest: &ResolvedDestination,
        ) -> Result<EgressPermit, NetError> {
            if dest.addr().ip().is_loopback() {
                Ok(EgressPermit::for_resolved(dest))
            } else {
                Err(NetError::EgressUnreachable)
            }
        }
    }

    /// The stand-in's client check: any certificate, its TLS 1.3 signature verified (the lb's key is proven); the lb's
    /// leaf is then bound by its HELLO_FINISH proof, which the acceptor verifies under that leaf.
    #[derive(Debug)]
    struct AnyClient(Arc<rustls::crypto::CryptoProvider>);

    impl ClientCertVerifier for AnyClient {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: UnixTime,
        ) -> Result<ClientCertVerified, rustls::Error> {
            Ok(ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.2".into()))
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    /// One input of a case, departing from the ALLOW.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Leaf {
        /// Storage's leaf names the decision's node, role `storage`, from the bundle's svc CA, its decision a member's.
        Conformant,
        /// The leaf's identity URI names another node than its decision.
        OtherNode,
        /// The leaf is of role `agent`.
        AgentRole,
        /// The leaf is from a CA outside the bundle.
        ForeignCa,
        /// The decision is signed by a key no bundle member holds.
        NonMember,
        /// (S6.29 H2) The leaf carries only its identity URI: no admission URI (SAN URI 2), as provision-identity
        /// issued before H2.
        NoAdmissionUri,
    }

    /// A Ready session's outcome: the body's result, the hop, how the session task ended, and the routed instance.
    type Outcome<T> = Result<(T, Hop, String, InstanceRef), SessionError>;

    /// The lb's product identity and a `tcp://127.0.0.1:<port>` target; storage's stand-in on that port. A Ready session
    /// also gives the instance it routes to (`Ready::storage_instance`).
    fn run<T>(
        tag: &str,
        leaf: Leaf,
        inst: Inst,
        fault: Fault,
        events: Vec<Vec<u8>>,
        body: impl AsyncFnOnce(streams::Client) -> T,
    ) -> (Outcome<T>, Report) {
        let w = World::new(tag);
        let content = w.content();
        let s = w.lb_store(&content, ServiceRole::Lb);
        let (me, anchors, _) = load_product(&s, at_now, "test").unwrap();

        let store = fixtures::MemStore::default();
        let spki = store.generate("svc").unwrap();
        let point = pki::p256_point(&spki).unwrap().to_vec();
        let foreign = pki::new_root(pki_nb(), pki_na())
            .unwrap()
            .issue_ca("foreign", pki_nb(), pki_na())
            .unwrap();
        let rogue = aws_lc_rs::signature::EcdsaKeyPair::generate(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        )
        .unwrap();
        let (ca, signer, leaf_name) = match leaf {
            Leaf::Conformant => (&w.svc_ca, &w.member, (STORAGE_NODE, "storage")),
            Leaf::OtherNode => (&w.svc_ca, &w.member, ([0x3C; 16], "storage")),
            Leaf::AgentRole => (&w.svc_ca, &w.member, (STORAGE_NODE, "agent")),
            Leaf::ForeignCa => (&foreign, &w.member, (STORAGE_NODE, "storage")),
            Leaf::NonMember => (&w.svc_ca, &rogue, (STORAGE_NODE, "storage")),
            Leaf::NoAdmissionUri => (&w.svc_ca, &w.member, (STORAGE_NODE, "storage")),
        };
        let (leaf_der, decision) = w.storage_rpc_session_uris(
            ca,
            signer,
            &point,
            leaf_name,
            (STORAGE_NODE, STORAGE_ADMISSION, STORAGE_GENERATION),
            inst.decision,
            leaf != Leaf::NoAdmissionUri,
        );
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(store.pkcs8("svc")));
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(AnyClient(provider)))
            .with_single_cert(vec![CertificateDer::from(leaf_der.clone())], key)
            .unwrap();
        server.alpn_protocols = vec![b"nvrpc/1".to_vec()];
        let id = acceptor::StorageId {
            spki_sha256: nv_stx_identity::peer_binding::leaf_spki_sha256(&leaf_der).unwrap(),
            ca_pem: fixtures::pem("CERTIFICATE", ca.cert_der()),
            chain: vec![leaf_der],
            decision,
            store,
        };
        let mut script = Script::meta(&id, Vec::new());
        script.fault = fault;
        script.exec_offer = true;
        script.instance_id = inst.asserted;
        // the product bundle's generation (World::content), which both sides sign with
        script.trust_bundle_generation = me.bundle_generation;
        script.events = Some(Arc::new(move |_| events.clone()));
        script.responder = Some(Arc::new(|_, _| {
            use prost::Message as _;
            nv_stx_rpc::proto::ResponseEnvelope {
                status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                error: None,
                required: None,
                body: None,
            }
            .encode_to_vec()
        }));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let inputs = Inputs {
            path: format!("tcp://127.0.0.1:{port}").into(),
            anchors,
            topology: crate::config::Topology {
                site: "s1".into(),
                rack: "r1".into(),
                server: "lb-0".into(),
            },
            peer: PeerRule::Account { uid: u32::MAX - 1 },
            feed: None,
            tcp: Some(tls::TcpTarget {
                host: crate::config::TcpHost::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
                port,
                enabled_by: nv_stx_types::generation::ConfigGeneration::new(1).unwrap(),
                policy: Arc::new(LoopbackOnly),
            }),
            svc_anchors: vec![
                CertificateDer::from(w.svc_ca.cert_der().to_vec()),
                CertificateDer::from(w.next_ca.cert_der().to_vec()),
            ],
            meter: false,
        };
        let h = acceptor::spawn_tls(listener, Arc::new(server), id, script);
        let p = StartParams {
            budget: Duration::from_secs(10),
            ..StartParams::default()
        };
        let out = rt().block_on(async {
            let ready = establish(&me, &inputs, &p).await?;
            let routed = ready.storage_instance();
            let (live, exec) = ready.split();
            let hop = exec.hop;
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let (client, task) = streams::serve(live, async move {
                let _ = stop_rx.await;
            });
            let task = tokio::spawn(task);
            let out = body(client).await;
            let _ = stop_tx.send(());
            // how the session task ended, for a failure's message
            let held = format!("{:?}", task.await);
            drop(exec);
            Ok((out, hop, held, routed))
        });
        (out, h.join().expect("harness: the acceptor thread"))
    }

    fn pki_nb() -> u64 {
        crate::admission::product_tests::TLS_NB
    }

    fn pki_na() -> u64 {
        crate::admission::product_tests::NOW_S + 86_400 * 30
    }

    /// `len` bytes of a pattern seeded by `seed`.
    fn pattern(seed: usize, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i * 31 + seed * 7) % 251) as u8)
            .collect()
    }

    /// S5.6-3a slice 1a, ALLOW: the lb dials `tcp://127.0.0.1:<port>` through the egress funnel, completes TLS 1.3 under
    /// `tls.service` (storage's §3.12 leaf judged by `ServicePeerServerVerifier`) and the nvrpc/1 handshake in its mTLS
    /// form: no chain, no key share, no payload transport and no bit 19 in its HELLO; storage's proof checked over the
    /// session's peer-binding exporter and its leaf naming its decision's node and admission; the lb's HELLO_FINISH proof
    /// verifies at the acceptor over the same exporter. The session is a cross-machine hop. Inline events cross the TLS
    /// stream byte-exact both ways: a GET's 24 storage events (1 B to 61 KiB) and a PUT's 12 lb events (3 B to 63 KiB),
    /// within SEAM-08's 64 KiB EVENT bound, most spanning several TLS records. The `rpc.sock` path is `config/tests.rs`'s
    /// product start test (PRESERVE).
    #[test]
    fn an_lb_forms_a_storage_rpc_session_over_mtls_and_inline_events_cross_byte_exact() {
        let get: Vec<Vec<u8>> = (0..24).map(|i| pattern(i, 1 + i * 2_731)).collect();
        let put: Vec<Vec<u8>> = (0..12).map(|i| pattern(100 + i, 3 + i * 5_861)).collect();
        let to_send = put.clone();
        let want = get.len();
        let (out, r) = run(
            "tls-ok",
            Leaf::Conformant,
            MATCHING,
            Fault::None,
            get.clone(),
            async move |client: streams::Client| {
                let envelope = {
                    use prost::Message as _;
                    Zeroizing::new(nv_stx_rpc::proto::Envelope::default().encode_to_vec())
                };
                let mut s = client.open(envelope, false).await.expect("open");
                let last = to_send.len() - 1;
                for (i, e) in to_send.into_iter().enumerate() {
                    if let Err(e) = s.send_event(Zeroizing::new(e), i == last).await {
                        return Err(format!("PUT event {i}: {e:?}"));
                    }
                }
                let mut got = Vec::new();
                loop {
                    match s.recv().await {
                        Ok(streams::Inbound::Event { body, .. }) => {
                            got.push(body.as_slice().to_vec());
                        }
                        Ok(streams::Inbound::Response { .. }) => break,
                        Ok(streams::Inbound::Cancel { .. }) => return Err("cancelled".into()),
                        Err(e) => return Err(format!("after {} events: {e:?}", got.len())),
                    }
                }
                // let the acceptor read the lb's last events before the stop
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(got.len(), want);
                Ok(got)
            },
        );
        let (got, hop, held, _) = out.expect("a Ready storage.rpc session");
        let got = got.unwrap_or_else(|e| {
            panic!(
                "{e}; the session {held}; storage: finish {:?}, sent {}, lb events {}",
                r.finish_verified,
                r.events_sent,
                r.lb_events.len()
            )
        });
        assert_eq!(hop, Hop::CrossMachine);
        assert_eq!(r.finish_verified, Some(true), "{r:?}");
        assert!(!r.tls_failed && r.hello_invalid.is_none());
        assert_eq!(
            r.lb_offered_relay,
            Some(false),
            "bit 19 is never offered over TCP"
        );
        assert_eq!(r.lb_payload_transports, Some(Vec::new()));
        assert_eq!(got, get, "GET: storage's events byte-exact at the lb");
        let sent: Vec<Vec<u8>> = r.lb_events.iter().map(|(b, _)| b.clone()).collect();
        assert_eq!(sent, put, "PUT: the lb's events byte-exact at storage");
        assert!(r.lb_events.last().is_some_and(|(_, end)| *end));
    }

    /// S5.6-3a slice 1a, DENY, one input each from the ALLOW above, never Ready:
    /// * storage's TLS leaf names another node than its decision (a certificate for the wrong node identity): refused at
    ///   HELLO_ACK, `ID_ADMISSION_MISSING`, sent as SESSION_ERROR;
    /// * a leaf of role `agent` (not storage), or from a CA outside the bundle: the TLS handshake refuses it, no nvrpc/1
    ///   byte read by storage;
    /// * a decision signed by a key outside the bundle's admission members (a peer not in the admitted record): refused;
    /// * storage's proof made over another connection's exporter (a replayed binding): `ID_KEY_POSSESSION_FAILED`.
    #[test]
    fn an_lb_refuses_a_wrong_node_role_ca_member_or_replayed_binding_over_storage_rpc() {
        let refused = |tag, leaf, fault| {
            let (out, r) = run(tag, leaf, MATCHING, fault, Vec::new(), async |_| ());
            (out.err(), r)
        };
        let (e, r) = refused("tls-node", Leaf::OtherNode, Fault::None);
        assert!(
            matches!(e, Some(SessionError::Identity { code, .. }) if code == registered(IdCode::AdmissionMissing)),
            "{e:?}"
        );
        assert_eq!(
            r.after_ack,
            Some(nv_stx_rpc::frame::FrameType::SessionError)
        );
        for (tag, leaf) in [("tls-role", Leaf::AgentRole), ("tls-ca", Leaf::ForeignCa)] {
            let (e, r) = refused(tag, leaf, Fault::None);
            assert!(matches!(e, Some(SessionError::Transport(_))), "{e:?}");
            assert!(r.tls_failed && !r.hello_seen, "{r:?}");
        }
        let (e, _) = refused("tls-member", Leaf::NonMember, Fault::None);
        assert!(matches!(e, Some(SessionError::Identity { .. })), "{e:?}");
        // S6.29 H2 DENY: storage's leaf without its admission URI (SAN URI 2), as provision-identity issued it before
        // H2, is refused in the TLS handshake itself (`tls.service`'s server verifier: not a §3.12 leaf), before any
        // HELLO, so never Ready (`service_peer` check 3a, "exactly one admission
        // URI", `ID_CERT_CHAIN_INVALID`). The ALLOW is
        // the Conformant case (the shape provision-identity issue now signs; its own test checks the same names)
        let (e, r) = refused("tls-no-adm", Leaf::NoAdmissionUri, Fault::None);
        assert!(matches!(e, Some(SessionError::Transport(_))), "{e:?}");
        assert!(r.tls_failed && !r.hello_seen, "{r:?}");
        let (e, r) = refused("tls-replay", Leaf::Conformant, Fault::ReplayedBinding);
        assert!(
            matches!(e, Some(SessionError::Identity { code, .. }) if code == registered(IdCode::KeyPossessionFailed)),
            "{e:?}"
        );
        assert_eq!(r.finish_verified, None, "never Ready");
    }

    /// S5.6-3a slice 1c (SEAM-13 decision key 39; nv-stx7's terms, XO ruling of 13 November 2026), over TCP:
    /// * ALLOW: storage's decision admits the instance its HELLO_ACK asserts: Ready, routed to the decision's instance;
    /// * DENY: node C (this stand-in, its decision admitting C's instance) asserts node b's instance: refused at
    ///   HELLO_ACK with `ID_ROLE_MISMATCH`, never Ready, so nothing is routed to C and no request or event reaches it;
    /// * DENY: a decision without key 39: refused with `ID_ADMISSION_MISSING`, never Ready.
    ///
    /// The Unix path is unchanged (`session::tests::the_ready_session_keeps_storages_verified_facts`, PRESERVE).
    #[test]
    fn an_lb_routes_a_tcp_storage_session_only_by_its_decisions_instance() {
        const NODE_B_INSTANCE: [u8; 16] = [0xB0; 16];
        const NODE_C_INSTANCE: [u8; 16] = [0xC0; 16];
        let go = |tag, inst| {
            run(
                tag,
                Leaf::Conformant,
                inst,
                Fault::None,
                Vec::new(),
                async |_| (),
            )
        };
        let never_ready = |r: &Report| {
            assert_eq!(
                r.after_ack,
                Some(nv_stx_rpc::frame::FrameType::SessionError)
            );
            assert_eq!(r.finish_verified, None, "never Ready: {r:?}");
            assert!(r.meta.is_empty() && r.lb_events.is_empty(), "{r:?}");
        };

        // ALLOW
        let (out, r) = go(
            "tls-inst-ok",
            Inst {
                decision: Some(NODE_C_INSTANCE),
                asserted: NODE_C_INSTANCE,
            },
        );
        let (_, _, _, routed) = out.expect("a Ready storage.rpc session");
        assert_eq!(routed.id.as_bytes(), &NODE_C_INSTANCE);
        assert_eq!(r.finish_verified, Some(true), "{r:?}");

        // DENY: node C asserts node b's instance
        let (out, r) = go(
            "tls-inst-other",
            Inst {
                decision: Some(NODE_C_INSTANCE),
                asserted: NODE_B_INSTANCE,
            },
        );
        let e = out.err();
        assert!(
            matches!(e, Some(SessionError::Identity { code, .. }) if code == nv_stx_errors::id::ID_ROLE_MISMATCH),
            "{e:?}"
        );
        never_ready(&r);

        // DENY: no key 39
        let (out, r) = go(
            "tls-inst-none",
            Inst {
                decision: None,
                asserted: NODE_C_INSTANCE,
            },
        );
        let e = out.err();
        assert!(
            matches!(e, Some(SessionError::Identity { code, .. }) if code == registered(IdCode::AdmissionMissing)),
            "{e:?}"
        );
        never_ready(&r);
    }

    /// WP-D3-17 L2b coverage, the lb refusing a revoked storage over `storage.rpc` (loopback TCP and `tls.service`
    /// mTLS, S5.6-3a `verify_storage_with`), end to end through the real handshake on the TCP target inputs the feed
    /// runs on, the feed STALE throughout (never read: the advisory `revocation_feed_stale`).
    /// - ALLOW: the initial session (`establish`) and a re-formed one (the refreshed identity, `establish_as`) reach
    ///   Ready against a conformant storage, routed to its decision's instance: a stale feed never refuses.
    /// - DENY, once the running feed applied an entry revoking storage's node (still stale): the initial session's entry
    ///   point, a re-established session (same identity) and a re-formed one are each refused at HELLO_ACK with
    ///   `ID_ADMISSION_REVOKED` (SESSION_ERROR sent), never Ready, nothing routed.
    #[test]
    fn l2b_stale_feed_a_revoked_storage_is_refused_at_every_storage_rpc_session_and_a_valid_one_is_served()
     {
        use super::super::{SessionKind, establish_as};
        use nv_stx_config::readiness::AdvisoryCode;
        let w = World::new("l2b-tls-cells");
        let (me, refreshed, anchors, feed, _) = super::l2b_stale_lb(&w);
        let store = fixtures::MemStore::default();
        let spki = store.generate("svc").unwrap();
        let point = pki::p256_point(&spki).unwrap().to_vec();
        let (leaf_der, decision) = w.storage_rpc_session(
            &w.svc_ca,
            &w.member,
            &point,
            (STORAGE_NODE, "storage"),
            STORAGE_NODE,
            STORAGE_ADMISSION,
            STORAGE_GENERATION,
            Some(STORAGE_INSTANCE),
        );
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(store.pkcs8("svc")));
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(AnyClient(provider)))
            .with_single_cert(vec![CertificateDer::from(leaf_der.clone())], key)
            .unwrap();
        server.alpn_protocols = vec![b"nvrpc/1".to_vec()];
        let server = Arc::new(server);
        let id = acceptor::StorageId {
            spki_sha256: nv_stx_identity::peer_binding::leaf_spki_sha256(&leaf_der).unwrap(),
            ca_pem: fixtures::pem("CERTIFICATE", w.svc_ca.cert_der()),
            chain: vec![leaf_der],
            decision,
            store,
        };
        let svc_anchors = vec![
            CertificateDer::from(w.svc_ca.cert_der().to_vec()),
            CertificateDer::from(w.next_ca.cert_der().to_vec()),
        ];
        let p = StartParams {
            budget: Duration::from_secs(10),
            ..StartParams::default()
        };
        // one session: storage's stand-in serves one TLS connection on a fresh port; the lb forms it as `who` through
        // `initial` (`establish`) or the supervisor's entry point (`establish_as`), then drops it (a lost session)
        let session = |who: &crate::admission::Identity, initial: bool| {
            let mut script = Script::conformant(&id);
            script.exec_offer = true;
            script.instance_id = STORAGE_INSTANCE;
            script.trust_bundle_generation = me.bundle_generation;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let inputs = Inputs {
                path: format!("tcp://127.0.0.1:{port}").into(),
                anchors: anchors.clone(),
                topology: crate::config::Topology {
                    site: "s1".into(),
                    rack: "r1".into(),
                    server: "lb-0".into(),
                },
                peer: PeerRule::Account { uid: u32::MAX - 1 },
                feed: Some(Arc::clone(&feed)),
                tcp: Some(tls::TcpTarget {
                    host: crate::config::TcpHost::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
                    port,
                    enabled_by: nv_stx_types::generation::ConfigGeneration::new(1).unwrap(),
                    policy: Arc::new(LoopbackOnly),
                }),
                svc_anchors: svc_anchors.clone(),
                meter: false,
            };
            let h = acceptor::spawn_tls(listener, Arc::clone(&server), id.clone(), script);
            let out = rt().block_on(async {
                let r = if initial {
                    establish(who, &inputs, &p).await
                } else {
                    establish_as(who, &inputs, &p, SessionKind::Exec).await
                };
                r.map(|ready| ready.storage_instance())
            });
            (out, h.join().expect("harness: the acceptor thread"))
        };
        let stale = |when: &str| {
            assert!(feed.client.is_stale(), "{when}: harness: the feed is stale");
            assert_eq!(
                feed.advisories(),
                vec![AdvisoryCode::RevocationFeedStale],
                "{when}: the stale alert is an advisory"
            );
        };

        // ALLOW, stale
        stale("before");
        for (phase, who, initial) in [("initial", &me, true), ("re-formed", &refreshed, false)] {
            let (out, r) = session(who, initial);
            let routed = out.unwrap_or_else(|e| panic!("ALLOW {phase}: {e:?}; {r:?}"));
            assert_eq!(routed.id.as_bytes(), &STORAGE_INSTANCE, "ALLOW {phase}");
            assert_eq!(r.finish_verified, Some(true), "ALLOW {phase}: {r:?}");
            assert!(!r.tls_failed, "ALLOW {phase}: {r:?}");
        }

        // storage's node revoked by an entry the running feed applied; the feed stays stale
        feed.client
            .test_enforce(&[super::l2b_revoke_node(STORAGE_NODE)])
            .unwrap();
        stale("after the revocation");

        // DENY
        for (phase, who, initial) in [
            ("initial", &me, true),
            ("re-established", &me, false),
            ("re-formed", &refreshed, false),
        ] {
            let (out, r) = session(who, initial);
            let e = out.err();
            assert!(
                matches!(e, Some(SessionError::Identity { code, .. }) if code == registered(IdCode::AdmissionRevoked)),
                "DENY {phase}: {e:?}"
            );
            assert!(
                r.hello_seen && !r.tls_failed,
                "DENY {phase}: refused at HELLO_ACK: {r:?}"
            );
            assert_eq!(
                r.after_ack,
                Some(nv_stx_rpc::frame::FrameType::SessionError),
                "DENY {phase}: {r:?}"
            );
            assert_eq!(r.finish_verified, None, "DENY {phase}: never Ready");
        }
    }
}
