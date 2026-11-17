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
fn after_hello() -> (PeerSession, PeerSession) {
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
    assert!(s.admit().is_err());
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
        i.admit().unwrap();
        r.admit().unwrap();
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
    sealed.admit().unwrap();
    peer.admit().unwrap();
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
        assert_eq!(i.admit(), Err(PeerGateError::Closed));
    }
}

#[test]
fn constants() {
    assert_eq!(PEER_ALPN, b"nvkms-peer/1");
    assert_eq!(PEER_MAGIC, [0x4E, 0x56, 0x4B, 0x50]);
}
