//! `nvkms-peer/1` header codec and session gate (SEAM-22 §3.13): golden header bytes, the header rules, and the
//! keys-path deny/allow pairs (INV-KMS-09 no consensus, snapshot or unseal frame before admission; INV-KMS-10
//! `UNSEAL_TRANSFER` only as `SECRET_BODY`, only after admission, only as the answer to this session's request).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const ALL: [PeerFrameType; 12] = [
    PeerFrameType::PeerHello,
    PeerFrameType::PeerHelloAck,
    PeerFrameType::Consensus,
    PeerFrameType::SnapshotChunk,
    PeerFrameType::SnapshotAck,
    PeerFrameType::UnsealRequest,
    PeerFrameType::UnsealTransfer,
    PeerFrameType::MembershipNotice,
    PeerFrameType::Goaway,
    PeerFrameType::SessionError,
    PeerFrameType::Ping,
    PeerFrameType::Pong,
];

fn hdr(t: PeerFrameType, len: u32) -> [u8; PEER_HEADER_LEN] {
    PeerFrameHeader {
        frame_type: t,
        body_len: len,
    }
    .encode()
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---- header codec -----------------------------------------------------------------------------------------------

#[test]
fn golden_headers() {
    // magic NVKP, version 1, type, flags, stream 0, body_len, reserved 0
    assert_eq!(
        hex(&hdr(PeerFrameType::PeerHello, 0x1234)),
        concat!(
            "4e564b50",
            "01",
            "01",
            "0000",
            "0000000000000000",
            "00001234",
            "00000000"
        )
    );
    assert_eq!(
        hex(&hdr(PeerFrameType::UnsealTransfer, 96)),
        concat!(
            "4e564b50",
            "01",
            "21",
            "0002",
            "0000000000000000",
            "00000060",
            "00000000"
        )
    );
    assert_eq!(
        hex(&hdr(PeerFrameType::SnapshotChunk, PEER_MAX_BODY)),
        concat!(
            "4e564b50",
            "01",
            "11",
            "0000",
            "0000000000000000",
            "00101000",
            "00000000"
        )
    );
}

#[test]
fn every_type_round_trips_with_its_flags() {
    for t in ALL {
        let b = hdr(t, 7);
        let h = PeerFrameHeader::decode(&b).unwrap();
        assert_eq!((h.frame_type, h.body_len), (t, 7));
        assert_eq!(PeerFrameType::from_code(t.code()), Some(t));
        assert_eq!(
            h.flags() == Flags::SECRET_BODY,
            t == PeerFrameType::UnsealTransfer,
            "{t:?}"
        );
    }
}

#[test]
fn header_rules_refuse_in_order() {
    let good = hdr(PeerFrameType::Ping, 8);
    let with = |i: usize, v: u8| {
        let mut b = good;
        b[i] = v;
        PeerFrameHeader::decode(&b)
    };
    assert_eq!(with(3, b'M'), Err(PeerFrameError::BadMagic)); // "NVKM" is the client protocol, never a peer frame
    assert_eq!(with(4, 2), Err(PeerFrameError::BadVersion(2)));
    assert_eq!(with(5, 0x13), Err(PeerFrameError::UnknownType(0x13)));
    assert_eq!(with(7, 0x04), Err(PeerFrameError::UndefinedFlags(0x0004)));
    assert_eq!(with(23, 1), Err(PeerFrameError::ReservedSet));
    assert_eq!(with(8, 1), Err(PeerFrameError::StreamId));
    assert_eq!(with(15, 1), Err(PeerFrameError::StreamId));
    // END_STREAM has no place in the peer protocol
    assert_eq!(with(7, 0x01), Err(PeerFrameError::FlagPlacement));
    let mut big = good;
    big[16..20].copy_from_slice(&(PEER_MAX_BODY + 1).to_be_bytes());
    assert_eq!(
        PeerFrameHeader::decode(&big),
        Err(PeerFrameError::Oversize(PEER_MAX_BODY + 1))
    );
    // the sender refuses what the receiver would
    let over = PeerFrameHeader {
        frame_type: PeerFrameType::SnapshotChunk,
        body_len: PEER_MAX_BODY + 1,
    };
    assert_eq!(
        over.encode(),
        Err(PeerFrameError::Oversize(PEER_MAX_BODY + 1))
    );
}

/// Keys (INV-KMS-10): deny an `UNSEAL_TRANSFER` without `SECRET_BODY` and `SECRET_BODY` on any other frame; allow
/// the transfer with it.
#[test]
fn deny_secret_body_against_the_type_allow_it_on_unseal_transfer() {
    for t in ALL {
        let mut b = hdr(t, 32);
        let flipped = if t == PeerFrameType::UnsealTransfer {
            0x00
        } else {
            0x02
        };
        b[7] = flipped;
        assert_eq!(
            PeerFrameHeader::decode(&b),
            Err(PeerFrameError::FlagPlacement),
            "{t:?}"
        );
    }
    let ok = PeerFrameHeader::decode(&hdr(PeerFrameType::UnsealTransfer, 32)).unwrap();
    assert_eq!(ok.flags(), Flags::SECRET_BODY);
}

// ---- session gate -----------------------------------------------------------------------------------------------

/// Both ends of one session after the hello exchange (initiator, responder).
pub(crate) fn after_hello() -> (PeerSession, PeerSession) {
    let mut i = PeerSession::new(PeerRole::Initiator);
    let mut r = PeerSession::new(PeerRole::Responder);
    i.send(PeerFrameType::PeerHello).unwrap();
    r.receive(PeerFrameType::PeerHello).unwrap();
    r.send(PeerFrameType::PeerHelloAck).unwrap();
    i.receive(PeerFrameType::PeerHelloAck).unwrap();
    assert!(i.hello_done() && r.hello_done());
    (i, r)
}

#[test]
fn hello_order_and_nothing_before_it() {
    for t in ALL {
        if matches!(
            t,
            PeerFrameType::PeerHello | PeerFrameType::PeerHelloAck | PeerFrameType::SessionError
        ) {
            continue;
        }
        let mut s = PeerSession::new(PeerRole::Responder);
        let want = if t == PeerFrameType::Goaway {
            Ok(())
        } else {
            Err(PeerGateError::BeforeHello(t))
        };
        assert_eq!(s.receive(t), want, "{t:?}");
    }
    // the responder never sends PEER_HELLO, never answers before the hello arrived, never twice
    let mut r = PeerSession::new(PeerRole::Responder);
    assert_eq!(
        r.send(PeerFrameType::PeerHelloAck),
        Err(PeerGateError::HelloOrder(PeerFrameType::PeerHelloAck))
    );
    let mut r = PeerSession::new(PeerRole::Responder);
    assert_eq!(
        r.send(PeerFrameType::PeerHello),
        Err(PeerGateError::HelloOrder(PeerFrameType::PeerHello))
    );
    let (mut i, _) = after_hello();
    assert_eq!(
        i.send(PeerFrameType::PeerHello),
        Err(PeerGateError::HelloOrder(PeerFrameType::PeerHello))
    );
    // a refusal closes the session
    assert_eq!(i.send(PeerFrameType::Ping), Err(PeerGateError::Closed));
    // admission needs the hello exchange first
    let mut s = PeerSession::new(PeerRole::Initiator);
    assert_eq!(
        s.admit(&World::ok().facts()),
        Err(PeerAdmitError::Gate(PeerGateError::AdmitBeforeHello))
    );
    assert!(s.is_closed());
    // after the hello, PING/PONG flow without admission
    let (mut i, mut r) = after_hello();
    i.send(PeerFrameType::Ping).unwrap();
    r.receive(PeerFrameType::Ping).unwrap();
    r.send(PeerFrameType::Pong).unwrap();
    i.receive(PeerFrameType::Pong).unwrap();
}

/// Keys (INV-KMS-09): deny every consensus, snapshot, unseal and membership frame, both ways, before the peer
/// admission checks pass; allow them after.
#[test]
fn deny_admission_frames_before_admit_allow_after() {
    for t in ALL.into_iter().filter(|t| t.needs_admission()) {
        let (mut i, mut r) = after_hello();
        assert_eq!(i.send(t), Err(PeerGateError::NotAdmitted(t)), "send {t:?}");
        assert_eq!(
            r.receive(t),
            Err(PeerGateError::NotAdmitted(t)),
            "receive {t:?}"
        );
        assert_eq!(r.receive(PeerFrameType::Ping), Err(PeerGateError::Closed));
    }
    for t in [
        PeerFrameType::Consensus,
        PeerFrameType::SnapshotChunk,
        PeerFrameType::SnapshotAck,
        PeerFrameType::MembershipNotice,
    ] {
        let (mut i, mut r) = after_hello();
        i.admit(&World::ok().facts()).unwrap();
        r.admit(&World::ok().facts()).unwrap();
        i.send(t).unwrap();
        r.receive(t).unwrap();
    }
}

/// Keys (INV-KMS-10): ARR and SEKs move only as the answer to this session's own `UNSEAL_REQUEST`, once, after
/// admission. Deny an unsolicited transfer in either direction and a second transfer for one request; allow the
/// request/transfer pair.
#[test]
fn deny_unsolicited_or_repeated_unseal_transfer_allow_the_answer_to_a_request() {
    // the sealed member (initiator) asks; the unsealed peer (responder) answers once
    let (mut sealed, mut peer) = after_hello();
    sealed.admit(&World::ok().facts()).unwrap();
    peer.admit(&World::ok().facts()).unwrap();
    // deny: the unsealed peer pushes ARR/SEK nobody asked for
    let mut push = peer.clone();
    assert_eq!(
        push.send(PeerFrameType::UnsealTransfer),
        Err(PeerGateError::UnsolicitedTransfer)
    );
    // deny: a sealed member accepts no transfer it did not request
    let mut unasked = sealed.clone();
    assert_eq!(
        unasked.receive(PeerFrameType::UnsealTransfer),
        Err(PeerGateError::UnsolicitedTransfer)
    );
    // allow: request, then exactly one transfer
    sealed.send(PeerFrameType::UnsealRequest).unwrap();
    peer.receive(PeerFrameType::UnsealRequest).unwrap();
    peer.send(PeerFrameType::UnsealTransfer).unwrap();
    sealed.receive(PeerFrameType::UnsealTransfer).unwrap();
    // deny: a second transfer for the same request, either way
    let mut again = peer.clone();
    assert_eq!(
        again.send(PeerFrameType::UnsealTransfer),
        Err(PeerGateError::UnsolicitedTransfer)
    );
    assert_eq!(
        sealed.clone().receive(PeerFrameType::UnsealTransfer),
        Err(PeerGateError::UnsolicitedTransfer)
    );
    // deny: a second request while one is outstanding
    sealed.send(PeerFrameType::UnsealRequest).unwrap();
    assert_eq!(
        sealed.send(PeerFrameType::UnsealRequest),
        Err(PeerGateError::RequestOutstanding)
    );
}

#[test]
fn goaway_and_session_error_close() {
    for t in [PeerFrameType::Goaway, PeerFrameType::SessionError] {
        let (mut i, _) = after_hello();
        i.receive(t).unwrap();
        assert_eq!(i.send(PeerFrameType::Ping), Err(PeerGateError::Closed));
        assert_eq!(
            i.admit(&World::ok().facts()),
            Err(PeerAdmitError::Gate(PeerGateError::Closed))
        );
    }
}

#[test]
fn constants() {
    assert_eq!(PEER_ALPN, b"nvkms-peer/1");
    assert_eq!(PEER_MAGIC, [0x4E, 0x56, 0x4B, 0x50]);
}

// ---- peer admission (§3.13, INV-KMS-09) ---------------------------------------------------------------------

pub(crate) fn mid(b: u8) -> KmsMemberId {
    KmsMemberId::from_bytes([b; 16]).unwrap()
}

fn authority(b: u8) -> KeyAuthorityId {
    KeyAuthorityId::from_bytes([b; 16]).unwrap()
}

/// Member 0x31's record: its certificate's SPKI hash and hardening digest.
pub(crate) fn member_31() -> PeerMemberView {
    PeerMemberView {
        member_id: mid(0x31),
        kms_cert_spki_sha256: [0xc1; 32],
        hardening_digest: Some([0xd1; 32]),
        admission_id: [0xa1; 16],
    }
}

/// Another card, admitted for its own certificate (SPKI `c2`), presenting that certificate.
fn another_card(w: &mut World) {
    w.peer_spki_sha256 = [0xc2; 32];
    w.admission.as_mut().unwrap().subject_spki_sha256 = [0xc2; 32];
}

/// The owned facts of one admission: member 0x31 of authority 0x0a, epoch 4, `prod`, every check passing.
pub(crate) struct World {
    chain_valid: bool,
    peer_spki_sha256: [u8; 32],
    admission: Option<PeerAdmissionDecision>,
    tls_profile_verified: bool,
    presented_hardening_digest: Option<[u8; 32]>,
    hello: PeerHelloView,
    authority_id: KeyAuthorityId,
    epoch: u32,
    trust_domain: TrustDomain,
    pub(crate) committed: Vec<PeerMemberView>,
    pub(crate) pending_joins: Vec<PeerMemberView>,
    removed: Vec<KmsMemberId>,
}

impl World {
    pub(crate) fn ok() -> World {
        let other = PeerMemberView {
            member_id: mid(0x32),
            kms_cert_spki_sha256: [0xc2; 32],
            hardening_digest: Some([0xd2; 32]),
            admission_id: [0xa2; 16],
        };
        World {
            chain_valid: true,
            peer_spki_sha256: member_31().kms_cert_spki_sha256,
            admission: Some(PeerAdmissionDecision {
                role_kms: true,
                current: true,
                admission_id: member_31().admission_id,
                subject_spki_sha256: member_31().kms_cert_spki_sha256,
                floor: AdmissionFloorRead::Clear,
            }),
            tls_profile_verified: true,
            presented_hardening_digest: member_31().hardening_digest,
            hello: PeerHelloView {
                authority_id: authority(0x0a),
                epoch: 4,
                member_id: mid(0x31),
                trust_domain: TrustDomain::production(),
                admission_result: vec![],
            },
            authority_id: authority(0x0a),
            epoch: 4,
            trust_domain: TrustDomain::production(),
            committed: vec![member_31(), other],
            pending_joins: vec![],
            removed: vec![mid(0x29)],
        }
    }

    pub(crate) fn facts(&self) -> PeerAdmissionFacts<'_> {
        PeerAdmissionFacts {
            chain_valid: self.chain_valid,
            peer_spki_sha256: self.peer_spki_sha256,
            admission: self.admission,
            tls_profile_verified: self.tls_profile_verified,
            presented_hardening_digest: self.presented_hardening_digest,
            hello: &self.hello,
            authority_id: self.authority_id,
            epoch: self.epoch,
            trust_domain: &self.trust_domain,
            committed: &self.committed,
            pending_joins: &self.pending_joins,
            removed: &self.removed,
        }
    }
}

/// Allow: a committed member with every fact in order, and an approved pending join (learner not yet added) that
/// matches its approved record.
#[test]
fn allow_a_committed_member_and_an_approved_pending_join() {
    let w = World::ok();
    assert_eq!(
        check_peer_admission(&w.facts()),
        Ok(PeerAdmitted {
            member_id: mid(0x31),
            pending_join: false
        })
    );
    let mut j = World::ok();
    j.committed.retain(|m| m.member_id != mid(0x31));
    j.pending_joins.push(member_31());
    assert_eq!(
        check_peer_admission(&j.facts()),
        Ok(PeerAdmitted {
            member_id: mid(0x31),
            pending_join: true
        })
    );
}

/// Deny (keys, INV-KMS-09): each §3.13 check failing alone refuses with its own cause and
/// `KMS_MEMBER_NOT_ADMITTED`, for a committed member and for an approved pending join.
#[test]
fn deny_each_of_the_eight_checks_alone() {
    type Break = fn(&mut World);
    let cases: [(Break, PeerAdmissionRefusal); 16] = [
        // 1. chain
        (
            |w| w.chain_valid = false,
            PeerAdmissionRefusal::ChainInvalid,
        ),
        // 2. admission decision: none, another role, stale, for another SPKI, floored, stale feed watermark
        (|w| w.admission = None, PeerAdmissionRefusal::NoAdmission),
        (
            |w| w.admission.as_mut().unwrap().role_kms = false,
            PeerAdmissionRefusal::AdmissionNotKms,
        ),
        (
            |w| w.admission.as_mut().unwrap().current = false,
            PeerAdmissionRefusal::AdmissionStale,
        ),
        (
            |w| w.admission.as_mut().unwrap().subject_spki_sha256 = [0xc2; 32],
            PeerAdmissionRefusal::AdmissionSubjectMismatch,
        ),
        (
            |w| w.admission.as_mut().unwrap().floor = AdmissionFloorRead::Floored,
            PeerAdmissionRefusal::AdmissionFloored,
        ),
        (
            |w| w.admission.as_mut().unwrap().floor = AdmissionFloorRead::FeedStale,
            PeerAdmissionRefusal::AdmissionFeedStale,
        ),
        // 3. membership: an unknown ID; another card's certificate claiming this member; a decision for another
        //    admission than the member's record names
        (
            |w| w.hello.member_id = mid(0x77),
            PeerAdmissionRefusal::NotAMember,
        ),
        (another_card, PeerAdmissionRefusal::CertificateMismatch),
        (
            |w| w.admission.as_mut().unwrap().admission_id = [0xa2; 16],
            PeerAdmissionRefusal::AdmissionIdMismatch,
        ),
        // 4. a removed ID, even if it still sits in a list
        (
            |w| {
                w.removed.push(mid(0x31));
            },
            PeerAdmissionRefusal::RemovedMember,
        ),
        // 5. authority and epoch
        (
            |w| w.hello.authority_id = authority(0x0b),
            PeerAdmissionRefusal::AuthorityMismatch,
        ),
        (|w| w.hello.epoch = 3, PeerAdmissionRefusal::EpochMismatch),
        // 6. trust domain
        (
            |w| w.hello.trust_domain = TrustDomain::new("dev-a1").unwrap(),
            PeerAdmissionRefusal::TrustDomainMismatch,
        ),
        // 7. TLS profile
        (
            |w| w.tls_profile_verified = false,
            PeerAdmissionRefusal::TlsProfileUnverified,
        ),
        // 8. hardening digest: another one (absent is checked below)
        (
            |w| w.presented_hardening_digest = Some([0xd2; 32]),
            PeerAdmissionRefusal::HardeningMismatch,
        ),
    ];
    for pending in [false, true] {
        for (i, (brk, want)) in cases.iter().enumerate() {
            let mut w = World::ok();
            if pending {
                w.committed.retain(|m| m.member_id != mid(0x31));
                w.pending_joins.push(member_31());
            }
            brk(&mut w);
            let got = check_peer_admission(&w.facts());
            assert_eq!(got, Err(*want), "case {i} pending={pending}");
            assert_eq!(want.as_str(), "KMS_MEMBER_NOT_ADMITTED");
        }
        let mut w = World::ok();
        w.presented_hardening_digest = None;
        assert_eq!(
            check_peer_admission(&w.facts()),
            Err(PeerAdmissionRefusal::HardeningMismatch)
        );
    }
}

/// [`World::ok`] moved into the development trust domain `dev-a1` (this member's and the hello's).
fn dev_world() -> World {
    let mut w = World::ok();
    let dev = TrustDomain::new("dev-a1").unwrap();
    w.trust_domain = dev.clone();
    w.hello.trust_domain = dev;
    w
}

/// Check 8 by trust domain (SEAM-22 INV-KMS-38 / INV-KMS-27, the [PROPOSED] reading of §3.13 check 8). DENY: a
/// production-domain peer with every other fact valid and no presented digest is refused `HardeningMismatch` (no
/// source produces one yet: production peers stay refused). ALLOW (the paired case): the same peer in a `dev-*` domain
/// is admitted, with or without a digest in the member's record.
#[test]
fn check_8_absent_digest_refused_in_prod_and_accepted_in_dev() {
    let mut prod = World::ok();
    prod.presented_hardening_digest = None;
    assert_eq!(
        check_peer_admission(&prod.facts()),
        Err(PeerAdmissionRefusal::HardeningMismatch),
        "prod: no presented digest"
    );
    // prod refuses an absent digest even when the record holds none either
    prod.committed[0].hardening_digest = None;
    assert_eq!(
        check_peer_admission(&prod.facts()),
        Err(PeerAdmissionRefusal::HardeningMismatch),
        "prod: neither side holds a digest"
    );
    let admitted = Ok(PeerAdmitted {
        member_id: mid(0x31),
        pending_join: false,
    });
    let mut dev = dev_world();
    dev.presented_hardening_digest = None;
    assert_eq!(
        check_peer_admission(&dev.facts()),
        admitted,
        "dev: no presented digest"
    );
    dev.committed[0].hardening_digest = None;
    assert_eq!(
        check_peer_admission(&dev.facts()),
        admitted,
        "dev: no digest in the record either"
    );
    // a dev peer that does present the record's digest is admitted too
    assert_eq!(check_peer_admission(&dev_world().facts()), admitted);
}

/// DENY: in a `dev-*` domain a presented digest must still equal the member's record: another digest, or one the
/// record does not name, is refused `HardeningMismatch`.
#[test]
fn check_8_dev_presented_digest_must_equal_the_record() {
    let mut w = dev_world();
    w.presented_hardening_digest = Some([0xd2; 32]);
    assert_eq!(
        check_peer_admission(&w.facts()),
        Err(PeerAdmissionRefusal::HardeningMismatch)
    );
    let mut w = dev_world();
    w.committed[0].hardening_digest = None;
    assert_eq!(
        check_peer_admission(&w.facts()),
        Err(PeerAdmissionRefusal::HardeningMismatch),
        "a digest the record does not name"
    );
}

/// Through the session: a refused admission closes the gate, so no consensus, snapshot or unseal frame can follow;
/// an admitted peer opens it.
#[test]
fn a_refused_admission_closes_the_session_an_admitted_one_opens_it() {
    let (mut i, mut r) = after_hello();
    let mut bad = World::ok();
    another_card(&mut bad);
    assert_eq!(
        r.admit(&bad.facts()),
        Err(PeerAdmitError::Refused(
            PeerAdmissionRefusal::CertificateMismatch
        ))
    );
    assert!(r.is_closed() && !r.admitted());
    assert_eq!(
        r.receive(PeerFrameType::UnsealRequest),
        Err(PeerGateError::Closed)
    );
    assert_eq!(
        r.admit(&World::ok().facts()),
        Err(PeerAdmitError::Gate(PeerGateError::Closed))
    );
    // allow
    assert_eq!(
        i.admit(&World::ok().facts()).map(|a| a.member_id),
        Ok(mid(0x31))
    );
    i.send(PeerFrameType::UnsealRequest).unwrap();
    // close() ends a session the caller gives up on
    i.close();
    assert_eq!(i.send(PeerFrameType::Ping), Err(PeerGateError::Closed));
}

/// Keys (§3.13 `UNSEAL_TRANSFER` row, INV-KMS-10): deny every unseal frame, both ways, on a session whose peer is an
/// approved pending join (not yet in committed membership), while consensus and snapshots still flow; allow the
/// unseal exchange for a committed member.
#[test]
fn deny_unseal_frames_to_a_pending_join_allow_them_to_a_committed_member() {
    let mut join = World::ok();
    join.committed.retain(|m| m.member_id != mid(0x31));
    join.pending_joins.push(member_31());
    for (t, outbound) in [
        (PeerFrameType::UnsealRequest, true),
        (PeerFrameType::UnsealRequest, false),
        (PeerFrameType::UnsealTransfer, true),
        (PeerFrameType::UnsealTransfer, false),
    ] {
        let (mut s, _) = after_hello();
        assert!(s.admit(&join.facts()).unwrap().pending_join);
        s.send(PeerFrameType::Consensus).unwrap();
        s.receive(PeerFrameType::SnapshotChunk).unwrap();
        let got = if outbound { s.send(t) } else { s.receive(t) };
        assert_eq!(
            got,
            Err(PeerGateError::NotCommitted(t)),
            "{t:?} outbound={outbound}"
        );
        assert!(s.is_closed());
    }
    // allow: the same peer once committed
    let (mut sealed, mut peer) = after_hello();
    sealed.admit(&World::ok().facts()).unwrap();
    assert!(!peer.admit(&World::ok().facts()).unwrap().pending_join);
    sealed.send(PeerFrameType::UnsealRequest).unwrap();
    peer.receive(PeerFrameType::UnsealRequest).unwrap();
    peer.send(PeerFrameType::UnsealTransfer).unwrap();
    sealed.receive(PeerFrameType::UnsealTransfer).unwrap();
}
