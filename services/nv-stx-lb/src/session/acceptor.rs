//! Test support: an in-process nv-stx-storage acceptor on a SEQPACKET listener, for the lb's session tests and
//! `tests/ct_ffi_11_artifact.rs` (shared by path, so it names no item of the lb crate). It is built from the acceptor
//! side of `nv-stx-rpc` (`machine::Session` as `Side::Acceptor`, `validate_hello`, `negotiate_hello`,
//! `validate_hello_finish`), SEAM-13's `peer_binding` and SEAM-14's capability key, independent of the lb's initiator
//! code. It verifies the lb's HELLO_FINISH proof itself and reports what it saw; a [`Fault`] makes it misbehave in one
//! way. Its own identity ([`StorageId`]) is written by nv-stx-identity's writers, through the shared `fixtures`.
#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test support; each includer uses a subset"
)]

use std::num::NonZeroU64;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::{CapKeyShare, SessionCapKey};
use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_mgmt_chain};
use nv_stx_identity::decision::AdmissionDecision;
use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{
    self, DEFAULT_MAX_FRAME_BODY, DecodeLimits, FrameHeader, FrameType, HEADER_LEN,
};
use nv_stx_rpc::hello::{self, LocalHello, Transport};
use nv_stx_rpc::machine::{Session, SessionConfig};
use nv_stx_rpc::permit::PermitKey;
use nv_stx_rpc::proto;
use nv_stx_rpc::session::{Limits, Offer, Side, Versions};
use nv_stx_transport::local_ipc::seqpacket::{SeqpacketError, SeqpacketListener, SeqpacketSocket};
use nv_stx_types::id::NodeId;
use prost::Message as _;

use super::fixtures::{MemStore, Member, lb_decision, pem};

/// Storage's node id in the fixtures (the lb's is `[0x5A; 16]`).
pub(crate) const STORAGE_NODE: [u8; 16] = [0x5B; 16];
/// Storage's admission id in the fixtures.
pub(crate) const STORAGE_ADMISSION: [u8; 16] = [0xAE; 16];
/// The generation `lb_decision` writes (7).
pub(crate) const STORAGE_GENERATION: u64 = 7;
/// SEAM-02 `ServiceRole` codes.
pub(crate) const ROLE_LB: u64 = 2;
pub(crate) const ROLE_STORAGE: u64 = 3;

/// Storage's identity: a `[leaf, issuer]` chain from `issue_mgmt_chain` (serverAuth leaf), its key in a `MemStore`
/// (`"svc"`), the issuer as PEM (the lb's trust bundle), and its decision signed by the bed's member.
pub(crate) struct StorageId {
    pub(crate) store: MemStore,
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) ca_pem: String,
    pub(crate) spki_sha256: [u8; 32],
    pub(crate) decision: Vec<u8>,
}

/// A kind-2 decision for storage (`role`, normally [`ROLE_STORAGE`]), bound to `spki_sha256`, issued at `now_ms`.
pub(crate) fn storage_decision(
    spki_sha256: [u8; 32],
    member: &Member,
    now_ms: u64,
    role: u64,
) -> AdmissionDecision {
    let mut d = lb_decision(spki_sha256, member, now_ms);
    d.common.admission_id = STORAGE_ADMISSION;
    d.common.node_id = STORAGE_NODE;
    d.service.as_mut().expect("service terms").role = role;
    d
}

impl StorageId {
    /// A fresh storage identity issued at `now_ms`, its decision signed by `member`.
    pub(crate) fn new(member: &Member, now_ms: u64) -> StorageId {
        let store = MemStore::default();
        store.generate("mk").expect("mk");
        let chain = issue_mgmt_chain(
            &store,
            "mk",
            "svc",
            &NodeId::from_bytes(STORAGE_NODE).expect("node"),
            &[MgmtSan::Dns("storage.bed.invalid".to_owned())],
            IssueTime(now_ms / 1000),
        )
        .expect("storage chain");
        let chain: Vec<Vec<u8>> = chain.chain.iter().map(|c| c.as_ref().to_vec()).collect();
        let spki_sha256 = peer_binding::leaf_spki_sha256(&chain[0]).expect("spki");
        let ca_pem = pem("CERTIFICATE", &chain[1]);
        let decision = member.sign(&storage_decision(spki_sha256, member, now_ms, ROLE_STORAGE));
        StorageId {
            store,
            chain,
            ca_pem,
            spki_sha256,
            decision,
        }
    }
}

/// One way the acceptor misbehaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// None: a conformant storage.
    None,
    /// Storage's proof is signed with the initiator's side (a reflected proof, B1).
    ReflectedProof,
    /// Storage's proof is made with a key other than its leaf's.
    ForeignProofKey,
    /// Storage's `cap_key_share` is 33 bytes: within the HELLO bound (`validate_hello_ack` takes 1-256), but not an
    /// X25519 share, so `derive_uds` refuses it. Storage's proof covers that share, so only the share is wrong.
    BadShare,
    /// Instead of HELLO_ACK: the script's SESSION_ERROR body, then close with the lb's HELLO unread.
    SessionErrorThenClose,
    /// Instead of HELLO_ACK: one packet one byte over the PRE_HELLO frame bound plus the receive slack.
    Oversized,
    /// Never answers; waits for the lb to close.
    Silent,
}

/// What the acceptor does after its side of the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
    /// Close at once.
    Close,
    /// Send the golden PING body, record the PONG, then close.
    Ping,
    /// Read until the lb closes, recording a GOAWAY.
    HoldUntilEof,
}

/// The acceptor's script.
pub(crate) struct Script {
    pub(crate) fault: Fault,
    pub(crate) after: After,
    /// The decision bytes HELLO_ACK carries.
    pub(crate) decision: Vec<u8>,
    /// The chain HELLO_ACK carries.
    pub(crate) chain: Vec<Vec<u8>>,
    /// The admission id HELLO_ACK's `admission_ref` names (normally the decision's, [`STORAGE_ADMISSION`]).
    pub(crate) admission_id: [u8; 16],
    /// The trust-bundle generation HELLO_ACK sends and storage's proof is signed with (a bed: 1, SEAM-13 §3.15a).
    pub(crate) trust_bundle_generation: u64,
    /// For [`Fault::SessionErrorThenClose`]: the SESSION_ERROR body.
    pub(crate) session_error_body: Vec<u8>,
    /// For [`After::Ping`]: the PING body.
    pub(crate) ping_body: Vec<u8>,
}

impl Script {
    /// A conformant script for `id`.
    pub(crate) fn conformant(id: &StorageId) -> Script {
        Script {
            fault: Fault::None,
            after: After::Close,
            decision: id.decision.clone(),
            chain: id.chain.clone(),
            admission_id: STORAGE_ADMISSION,
            trust_bundle_generation: 1,
            session_error_body: Vec::new(),
            ping_body: Vec::new(),
        }
    }
}

/// What the acceptor saw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Report {
    /// A connection was accepted.
    pub(crate) accepted: bool,
    /// The lb's HELLO arrived.
    pub(crate) hello_seen: bool,
    /// Why `validate_hello` refused it, if it did.
    pub(crate) hello_invalid: Option<&'static str>,
    /// The first frame after HELLO_ACK.
    pub(crate) after_ack: Option<FrameType>,
    /// Whether the lb's HELLO_FINISH proof verified (initiator side, the lb's `SO_PEERCRED`).
    pub(crate) finish_verified: Option<bool>,
    /// Whether the lb's HELLO chain carries clientAuth on its leaf and verifies to its own issuer now, as the real
    /// storage requires of an initiator (SEAM-13 0.23 §3.15a "Symmetric bed checks" item 1, `KeyUsage::client_auth()`).
    /// The anchor is the chain's own last certificate: this checks the usage and validity, not the trust root.
    pub(crate) lb_client_auth: Option<bool>,
    /// A SESSION_ERROR from the lb: (status, wire code).
    pub(crate) lb_session_error: Option<(u32, u32)>,
    /// The PONG body received.
    pub(crate) pong: Option<Vec<u8>>,
    /// A GOAWAY arrived.
    pub(crate) goaway: bool,
    /// The cap_key_id and permit-key generation sent.
    pub(crate) cap_key_id: Option<u32>,
    pub(crate) permit_key_generation: Option<u64>,
}

/// Storage's offer: as storage's own (#576), `CORE_V1` required.
fn storage_hello() -> LocalHello {
    let supported = FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256);
    LocalHello {
        role: nv_stx_types::topology::ServiceRole::Storage,
        versions: Versions {
            major_min: 1,
            major_max: 1,
            minor: 0,
        },
        offer: Offer::new(supported, FeatureSet::EMPTY.with(Feature::CORE_V1)).expect("offer"),
        limits: Limits {
            max_frame_body: DEFAULT_MAX_FRAME_BODY,
            max_streams: 1_024,
            initial_event_credits: 16,
        },
    }
}

fn send(sock: &SeqpacketSocket, t: FrameType, body: &[u8]) {
    let h = FrameHeader::new(
        t,
        0,
        0,
        u32::try_from(body.len()).expect("len"),
        DecodeLimits::PRE_HELLO,
    )
    .expect("header");
    let mut p = h.encode().to_vec();
    p.extend_from_slice(body);
    let _ = sock.send(&p);
}

/// One frame, or `None` when the lb closed (or a read failed or timed out).
fn recv(sock: &SeqpacketSocket, buf: &mut [u8]) -> Option<(FrameHeader, Vec<u8>)> {
    loop {
        match sock.recv(buf) {
            Ok(n) => {
                let (h, body) = frame::decode_datagram(&buf[..n], DecodeLimits::PRE_HELLO).ok()?;
                return Some((h, body.to_vec()));
            }
            Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// Reads until the lb closes, recording its SESSION_ERROR and GOAWAY.
fn drain(sock: &SeqpacketSocket, buf: &mut [u8], r: &mut Report) {
    while let Some((h, body)) = recv(sock, buf) {
        match h.frame_type() {
            FrameType::SessionError => {
                let e = proto::SessionError::decode(body.as_slice()).expect("SESSION_ERROR");
                r.lb_session_error = Some((e.status, e.error.map_or(0, |s| s.code)));
            }
            FrameType::GoAway => r.goaway = true,
            _ => {}
        }
    }
}

fn own_creds() -> (u32, u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
        u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).expect("pid"),
    )
}

/// Binds `path` (its parent created) and serves one connection with `script` on a thread. The thread gives up after
/// 30 s without a connection, so a test whose lb never connects still ends.
pub(crate) fn spawn(path: &Path, id: StorageId, script: Script) -> std::thread::JoinHandle<Report> {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("socket dir");
    let _ = std::fs::remove_file(path);
    let listener = SeqpacketListener::bind(path, 0o600).expect("bind");
    rustix::io::ioctl_fionbio(&listener, true).expect("non-blocking listener");
    let path: PathBuf = path.to_path_buf();
    std::thread::spawn(move || {
        let start = Instant::now();
        let sock = loop {
            match listener.accept() {
                Ok(s) => break s,
                Err(_) if start.elapsed() < Duration::from_secs(30) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Report::default(),
            }
        };
        rustix::net::sockopt::set_socket_timeout(
            &sock,
            rustix::net::sockopt::Timeout::Recv,
            Some(Duration::from_secs(30)),
        )
        .expect("timeout");
        serve(&sock, &path, &id, &script)
    })
}

/// The real storage's usage check on the lb's chain (`cert::verify_chain_to_bundle` with `KeyUsage::client_auth()`),
/// anchored at the chain's own last certificate.
fn lb_chain_has_client_auth(chain: &[Vec<u8>]) -> bool {
    use nv_stx_identity::cert::{self, CertificateDer, KeyUsage, UnixTime};
    let Some(top) = chain.last() else {
        return false;
    };
    let Ok(anchors) = cert::trust_anchors(pem("CERTIFICATE", top).as_bytes()) else {
        return false;
    };
    let certs: Vec<CertificateDer<'_>> = chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    #[allow(
        clippy::disallowed_methods,
        reason = "test support: the bed's system clock, as the real storage reads it in a bed build (SEAM-13 §3.15a)"
    )]
    let now = UnixTime::now();
    cert::verify_chain_to_bundle(&certs, &anchors, now, KeyUsage::client_auth()).is_ok()
}

fn serve(sock: &SeqpacketSocket, path: &Path, id: &StorageId, s: &Script) -> Report {
    let mut r = Report {
        accepted: true,
        ..Report::default()
    };
    let mut buf = vec![0u8; HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize + 1];
    match s.fault {
        Fault::Silent => {
            drain(sock, &mut buf, &mut r);
            return r;
        }
        Fault::SessionErrorThenClose => {
            // the lb's HELLO stays unread in this socket's queue, so the close resets the lb's side (Linux)
            std::thread::sleep(Duration::from_millis(300));
            send(sock, FrameType::SessionError, &s.session_error_body);
            return r;
        }
        Fault::Oversized => {
            let _ = sock.send(&vec![
                0xA5u8;
                HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize + 2
            ]);
            drain(sock, &mut buf, &mut r);
            return r;
        }
        Fault::None | Fault::ReflectedProof | Fault::ForeignProofKey | Fault::BadShare => {}
    }
    let cred = sock.peer_cred().expect("SO_PEERCRED");
    let mut machine = Session::new(Side::Acceptor, SessionConfig::default(), 0);
    let Some((h, body)) = recv(sock, &mut buf) else {
        return r;
    };
    assert!(
        machine.on_frame(h, &body, 0).is_empty(),
        "the machine took the HELLO"
    );
    r.hello_seen = h.frame_type() == FrameType::Hello;
    let raw = proto::Hello::decode(body.as_slice()).expect("HELLO body");
    let vh = match hello::validate_hello(raw, Transport::Uds, Side::Initiator) {
        Ok(v) => v,
        Err(e) => {
            r.hello_invalid = Some(e.name());
            return r;
        }
    };
    r.lb_client_auth = Some(lb_chain_has_client_auth(&vh.service_cert_chain));
    let ours = storage_hello();
    let negotiated = hello::negotiate_hello(&ours, &vh).expect("negotiation");
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 32];
    rng.fill(&mut nonce).expect("nonce");
    let cap_key_id = 0x0102_0304;
    let share = CapKeyShare::generate().expect("share");
    let mut our_share = share.public_share().to_vec();
    if s.fault == Fault::BadShare {
        our_share.push(0);
    }
    let fields = TranscriptFields {
        transport: BindingTransport::UnixSeqpacket,
        initiator: Endpoint {
            node_id: *vh.admission_ref.service.node.as_bytes(),
            role: u16::try_from(ROLE_LB).expect("role"),
            instance_generation: vh.instance.generation.get(),
        },
        acceptor: Endpoint {
            node_id: STORAGE_NODE,
            role: u16::try_from(ROLE_STORAGE).expect("role"),
            instance_generation: 1,
        },
        initiator_nonce: vh.nonce,
        acceptor_nonce: nonce,
        transport_binding: {
            let (uid, gid, pid) = own_creds();
            peer_binding::unix_transport_binding(path.as_os_str().as_bytes(), uid, gid, pid)
        },
        cap_key_shares_digest: peer_binding::cap_key_shares_digest(&vh.cap_key_share, &our_share)
            .expect("digest"),
    };
    let foreign = MemStore::default();
    foreign.generate("svc").expect("foreign key");
    let (store, side) = match s.fault {
        Fault::ReflectedProof => (&id.store, SignerSide::Initiator),
        Fault::ForeignProofKey => (&foreign, SignerSide::Acceptor),
        _ => (&id.store, SignerSide::Acceptor),
    };
    let proof = peer_binding::sign_proof(store, "svc", &fields, side, s.trust_bundle_generation)
        .expect("proof");
    let _cap_key =
        SessionCapKey::derive_uds(share, &vh.cap_key_share, &vh.nonce, &nonce, cap_key_id)
            .expect("cap key");
    let permit = PermitKey::generate(NonZeroU64::new(9).expect("gen")).expect("permit key");
    let mut ack = proto::HelloAck {
        hello: Some(proto::Hello {
            protocol_major_min: 1,
            protocol_major_max: 1,
            protocol_minor: 0,
            schema_bundle_digest: vec![0; 32],
            features_supported: Some(ours.offer.supported().into()),
            features_required: Some(ours.offer.required().into()),
            role: u32::try_from(ROLE_STORAGE).expect("role"),
            instance: Some(proto::InstanceRef {
                instance_id: vec![0x1D; 16],
                generation: 1,
            }),
            topology: Some(proto::Topology {
                site: "bed".into(),
                rack: "bed".into(),
                server: "storage".into(),
                topology_generation: 1,
            }),
            admission_result: s.decision.clone(),
            admission_ref: Some(proto::AdmissionRef {
                admission_id: s.admission_id.to_vec(),
                generation: STORAGE_GENERATION,
                service: Some(proto::ServiceInstanceRef {
                    node_id: STORAGE_NODE.to_vec(),
                    role: u32::try_from(ROLE_STORAGE).expect("role"),
                }),
            }),
            authorized_namespaces_generation: 1,
            max_frame_body: DEFAULT_MAX_FRAME_BODY,
            max_streams: 1_024,
            initial_event_credits: 16,
            payload_transports: vec![1],
            nonce: nonce.to_vec(),
            channel_binding_proof: proof,
            trust_bundle_generation: s.trust_bundle_generation,
            service_cert_chain: s.chain.clone(),
            cap_key_share: our_share,
        }),
        cap_key_id,
        permit_key_ref: Vec::new(),
        permit_key: Vec::new(),
        permit_key_generation: 0,
    };
    permit.write_to_ack(&mut ack);
    send(sock, FrameType::HelloAck, &ack.encode_to_vec());
    r.cap_key_id = Some(cap_key_id);
    r.permit_key_generation = Some(permit.generation().get());
    machine.hello_verified(negotiated, 0).expect("hello order");

    // HELLO_FINISH must be the next frame (the machine refuses anything else before Ready)
    let Some((h, body)) = recv(sock, &mut buf) else {
        return r;
    };
    r.after_ack = Some(h.frame_type());
    if h.frame_type() == FrameType::SessionError {
        let e = proto::SessionError::decode(body.as_slice()).expect("SESSION_ERROR");
        r.lb_session_error = Some((e.status, e.error.map_or(0, |s| s.code)));
        drain(sock, &mut buf, &mut r);
        return r;
    }
    assert!(
        machine.on_frame(h, &body, 0).is_empty(),
        "the machine took the HELLO_FINISH"
    );
    let finish = hello::validate_hello_finish(&body).expect("HELLO_FINISH");
    let lb_spki = peer_binding::leaf_spki(&vh.service_cert_chain[0]).expect("lb leaf");
    let lb_fields = TranscriptFields {
        transport_binding: peer_binding::unix_transport_binding(
            path.as_os_str().as_bytes(),
            cred.uid,
            cred.gid,
            u32::try_from(cred.pid).expect("pid"),
        ),
        ..fields
    };
    let ok = peer_binding::verify_proof(
        &lb_spki,
        &lb_fields,
        SignerSide::Initiator,
        vh.trust_bundle_generation.get(),
        &finish.channel_binding_proof,
    )
    .is_ok();
    r.finish_verified = Some(ok);
    if !ok {
        return r;
    }
    machine.finish_verified(0).expect("finish order");
    match s.after {
        After::Close => {}
        After::Ping => {
            send(sock, FrameType::Ping, &s.ping_body);
            while let Some((h, body)) = recv(sock, &mut buf) {
                if h.frame_type() == FrameType::Pong {
                    r.pong = Some(body);
                    break;
                }
            }
        }
        After::HoldUntilEof => drain(sock, &mut buf, &mut r),
    }
    r
}
