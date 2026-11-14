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
        outcome(verify_storage_credentials(me, anchors, chain, d, now))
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
        };
        let (leaf_der, decision) = w.storage_rpc_session(
            ca,
            signer,
            &point,
            leaf_name,
            STORAGE_NODE,
            STORAGE_ADMISSION,
            STORAGE_GENERATION,
            inst.decision,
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
}
