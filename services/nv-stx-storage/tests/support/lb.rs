//! An in-process nvrpc/1 initiator (the lb's side of the bed session), built from the same crates as storage: the
//! HELLO it sends, the HELLO_ACK checks it makes (SEAM-13 0.23 §3.15a, the lb's half of the symmetric checks) and its
//! HELLO_FINISH proof. Each [`Lb`] field can be changed to break one rule.

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nv_stx_auth::capability::{CapKeyShare, SessionCapKey};
use nv_stx_identity::cert::bed_pki::{BedLeaf, LeafUsage};
use nv_stx_identity::cert::{
    CertificateDer, KeyUsage, UnixTime, trust_anchors, verify_chain_to_bundle,
};
use nv_stx_identity::decision::signers::AdmissionSigners;
use nv_stx_identity::decision::{AdmissionDecision, DecisionKind, VerifyContext, verify_decision};
use nv_stx_identity::keystore::Pkcs8KeyStore;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{
    DecodeLimits, END_STREAM, FrameHeader, FrameType, HEADER_LEN, decode_datagram,
};
use nv_stx_rpc::hello::{self, Transport, ValidHelloAck};
use nv_stx_rpc::proto;
use nv_stx_transport::local_ipc::seqpacket::{SeqpacketError, SeqpacketSocket, connect};
use nv_stx_types::topology::ServiceRole;
use prost::Message;
use zeroize::Zeroizing;

use super::bed::{Bed, ROLE_LB, now};

/// One received frame.
#[derive(Debug)]
pub struct Frame {
    pub header: FrameHeader,
    pub body: Vec<u8>,
}

/// What a receive saw.
#[derive(Debug)]
pub enum Got {
    Frame(Frame),
    /// The peer closed the connection.
    Closed,
    /// Nothing within the wait.
    Timeout,
}

/// A connected initiator socket.
pub struct Conn {
    pub sock: SeqpacketSocket,
}

impl Conn {
    pub fn open(path: &Path) -> Self {
        // a connection that never reaches storage is NO DATA, never a refusal
        Conn {
            sock: connect(path).expect("harness: NO DATA, rpc.sock refused the connection"),
        }
    }

    pub fn send(&self, t: FrameType, flags: u16, stream: u64, body: &[u8]) {
        assert!(self.try_send(t, flags, stream, body), "harness: send");
    }

    /// Sends one frame; `false` when the peer has already closed (a frame pipelined behind a refused one).
    pub fn try_send(&self, t: FrameType, flags: u16, stream: u64, body: &[u8]) -> bool {
        let h = FrameHeader::new(
            t,
            flags,
            stream,
            u32::try_from(body.len()).expect("len"),
            DecodeLimits::PRE_HELLO,
        )
        .expect("harness: header");
        let mut p = h.encode().to_vec();
        p.extend_from_slice(body);
        self.sock.send(&p).is_ok()
    }

    pub fn recv(&self, wait: Duration) -> Got {
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Got::Timeout;
            }
            let ms = i64::try_from(left.as_millis().min(200)).expect("ms");
            let t = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: ms * 1_000_000,
            };
            let mut fds = [rustix::event::PollFd::new(
                &self.sock,
                rustix::event::PollFlags::IN,
            )];
            match rustix::event::poll(&mut fds, Some(&t)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => panic!("harness: poll {e}"),
            }
            let mut buf = vec![0u8; HEADER_LEN + 1024 * 1024 + 1];
            return match self.sock.recv(&mut buf) {
                Ok(n) => {
                    let (h, body) = decode_datagram(
                        &buf[..n],
                        DecodeLimits {
                            max_body: 1024 * 1024,
                            inline_payload: false,
                        },
                    )
                    .expect("storage sent a well-formed frame");
                    Got::Frame(Frame {
                        header: h,
                        body: body.to_vec(),
                    })
                }
                Err(SeqpacketError::Closed) => Got::Closed,
                Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    Got::Closed
                }
                Err(e) => panic!("harness: recv {e}"),
            };
        }
    }

    /// The next frame; a close or a timeout fails the test.
    pub fn frame(&self, wait: Duration) -> Frame {
        match self.recv(wait) {
            Got::Frame(f) => f,
            other => panic!("expected a frame, got {other:?}"),
        }
    }

    /// Asserts the peer sends one SESSION_ERROR with `status` and SEAM-20 `code`, then closes.
    pub fn expect_session_error(
        &self,
        status: u32,
        code: nv_stx_errors::ErrorCode,
        wait: Duration,
    ) {
        let f = self.frame(wait);
        assert_eq!(
            f.header.frame_type(),
            FrameType::SessionError,
            "expected a SESSION_ERROR, got {:?}",
            f.header.frame_type()
        );
        let e = proto::SessionError::decode(f.body.as_slice()).expect("SESSION_ERROR body");
        let got = e.error.as_ref().map(|s| s.code);
        assert_eq!(
            (e.status, got),
            (status, Some(code.get())),
            "SESSION_ERROR status/code"
        );
        assert!(
            matches!(self.recv(Duration::from_secs(5)), Got::Closed),
            "the session stayed open after its SESSION_ERROR"
        );
    }

    /// Asserts a PING is answered with a PONG of the same nonce (the session is Ready).
    pub fn ping(&self, nonce: u64) {
        self.send(
            FrameType::Ping,
            0,
            0,
            &proto::Ping { nonce }.encode_to_vec(),
        );
        loop {
            let f = self.frame(Duration::from_secs(5));
            match f.header.frame_type() {
                FrameType::Pong => {
                    let p = proto::Ping::decode(f.body.as_slice()).expect("PONG");
                    assert_eq!(p.nonce, nonce);
                    return;
                }
                // storage's own liveness PING is answered and skipped
                FrameType::Ping => self.send(FrameType::Pong, 0, 0, &f.body),
                t => panic!("expected PONG, got {t:?}"),
            }
        }
    }
}

/// The transport binding the HELLO_FINISH proof is signed over (SEAM-13 §3.14: the signer's own `SO_PEERCRED` values
/// over the exact socket path).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofBinding {
    /// The lb's own euid, egid and pid over the path it dialled (valid).
    Own,
    /// Storage's pid, as `SO_PEERCRED` reports it on this socket, in place of the lb's own (the acceptor's binding
    /// reflected: in the one-uid bed only the pid tells the two sides apart).
    PeerPid,
    /// The lb's own pid plus one.
    OtherPid,
    /// The lb's own credentials over another socket path.
    OtherPath,
}

/// The lb's identity and HELLO choices.
pub struct Lb {
    pub leaf: BedLeaf,
    /// `service_cert_chain` (DER, leaf first).
    pub chain: Vec<Vec<u8>>,
    pub decision: Vec<u8>,
    pub payload: AdmissionDecision,
    /// The HELLO `role` and the `admission_ref` role.
    pub role: u32,
    /// The HELLO `admission_ref` (derived from the decision unless changed).
    pub admission_ref: proto::AdmissionRef,
    pub features_supported: FeatureSet,
    pub features_required: FeatureSet,
    /// The key that signs the HELLO_FINISH proof, PKCS#8 (the leaf's unless changed).
    pub proof_key: Vec<u8>,
    /// The side the proof is made with (`Initiator` unless changed).
    pub proof_side: SignerSide,
    /// The transport binding the proof is made over (`Own` unless changed).
    pub proof_binding: ProofBinding,
    /// Q8: whether the HELLO_ACK must offer SEAM-08 bit 15 (only a storage with a META host does; `false` unless
    /// changed). Bit 15 is never required either way.
    pub storage_offers_bit15: bool,
    /// The HELLO `instance.instance_id` (random unless set): Q8 shows storage takes the lb's node from the verified
    /// decision, never from this field.
    pub hello_instance: Option<[u8; 16]>,
}

impl Lb {
    /// A valid lb under `bed`: a clientAuth leaf and an Lb decision bound to it.
    pub fn valid(bed: &Bed) -> Self {
        Self::with_leaf(bed, bed.leaf("lb", LeafUsage::Client), ROLE_LB)
    }

    /// An lb presenting `leaf` with a decision for `role` bound to it.
    pub fn with_leaf(bed: &Bed, leaf: BedLeaf, role: u64) -> Self {
        let (decision, payload) = bed.decision(&leaf.cert_der, role, |_| {});
        Self::from_parts(leaf, decision, payload)
    }

    pub fn from_parts(leaf: BedLeaf, decision: Vec<u8>, payload: AdmissionDecision) -> Self {
        let admission_ref = proto::AdmissionRef {
            admission_id: payload.common.admission_id.to_vec(),
            generation: payload.common.generation,
            service: Some(proto::ServiceInstanceRef {
                node_id: payload.common.node_id.to_vec(),
                role: 2,
            }),
        };
        let proof_key = leaf.key_pkcs8_der.to_vec();
        Lb {
            chain: vec![leaf.cert_der.clone()],
            leaf,
            decision,
            payload,
            role: 2,
            admission_ref,
            // nv-stx8's offer (plan §7): bit 15 is supported, never required
            features_supported: FeatureSet::EMPTY
                .with(Feature::CORE_V1)
                .with(Feature::TRANSPORT_LOCAL_OWNED)
                .with(Feature::PERMIT_SHA256)
                .with(Feature::META_POLICY_STATE),
            features_required: FeatureSet::EMPTY.with(Feature::CORE_V1),
            proof_key,
            proof_side: SignerSide::Initiator,
            proof_binding: ProofBinding::Own,
            storage_offers_bit15: false,
            hello_instance: None,
        }
    }
}

/// The lb's side of one handshake in progress.
pub struct Initiator {
    pub conn: Conn,
    path: PathBuf,
    share: Option<CapKeyShare>,
    share_pub: [u8; 32],
    nonce: [u8; 32],
}

/// What a verified HELLO_ACK gave the lb.
pub struct Acked {
    pub ack: ValidHelloAck,
    fields: TranscriptFields,
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut b)
        .expect("harness: rng");
    b
}

impl Initiator {
    pub fn connect(path: &Path) -> Self {
        let share = CapKeyShare::generate().expect("harness: share");
        Initiator {
            conn: Conn::open(path),
            path: path.to_path_buf(),
            share_pub: share.public_share(),
            share: Some(share),
            nonce: random32(),
        }
    }

    /// The lb's HELLO body (no proof: it travels in HELLO_FINISH).
    pub fn hello_body(&self, lb: &Lb) -> Vec<u8> {
        let mut id = random32()[..16].to_vec();
        id[0] |= 1;
        if let Some(fixed) = lb.hello_instance {
            id = fixed.to_vec();
        }
        proto::Hello {
            protocol_major_min: 1,
            protocol_major_max: 1,
            protocol_minor: 0,
            schema_bundle_digest: vec![0u8; 32],
            features_supported: Some(lb.features_supported.into()),
            features_required: Some(lb.features_required.into()),
            role: lb.role,
            instance: Some(proto::InstanceRef {
                instance_id: id,
                generation: 1,
            }),
            topology: Some(proto::Topology {
                site: "bed".into(),
                rack: "bed".into(),
                server: "lb-0".into(),
                topology_generation: 1,
            }),
            admission_result: lb.decision.clone(),
            admission_ref: Some(lb.admission_ref.clone()),
            authorized_namespaces_generation: 1,
            max_frame_body: 65_536,
            max_streams: 64,
            initial_event_credits: 16,
            payload_transports: vec![1],
            nonce: self.nonce.to_vec(),
            channel_binding_proof: Vec::new(),
            trust_bundle_generation: 1,
            service_cert_chain: lb.chain.clone(),
            cap_key_share: self.share_pub.to_vec(),
            max_early_windows: 0,
        }
        .encode_to_vec()
    }

    pub fn send_hello(&self, lb: &Lb) {
        self.conn.send(FrameType::Hello, 0, 0, &self.hello_body(lb));
    }

    /// Receives the HELLO_ACK and runs the lb's half of the symmetric checks on it: storage's chain to the bundle
    /// (serverAuth), its decision bound to its leaf with role Storage, the ack's `admission_ref` naming it, and its
    /// proof with the acceptor's side over storage's `SO_PEERCRED` transport binding.
    pub fn expect_ack(&mut self, lb: &Lb, bed: &Bed) -> Acked {
        let f = self.conn.frame(Duration::from_secs(10));
        self.check_ack(f, lb, &bed.ca.cert_pem(), &bed.signers)
    }

    /// [`Initiator::expect_ack`] on a frame already received, against `bundle_pem` (the CA storage's chain verifies to)
    /// and `signers` (whose members sign storage's decision, in their cluster): S4.17 (a1)'s verifier-issued bed.
    pub fn check_ack(
        &mut self,
        f: Frame,
        lb: &Lb,
        bundle_pem: &str,
        signers: &AdmissionSigners,
    ) -> Acked {
        assert_eq!(
            f.header.frame_type(),
            FrameType::HelloAck,
            "expected HELLO_ACK, got {:?}: {:?}",
            f.header.frame_type(),
            proto::SessionError::decode(f.body.as_slice()).ok()
        );
        let raw = hello::decode_hello_ack(&f.body).expect("HELLO_ACK decodes");
        let ack = hello::validate_hello_ack(raw, Transport::Uds, ServiceRole::Lb)
            .expect("HELLO_ACK valid");
        let h = &ack.hello;
        assert_eq!(h.role, ServiceRole::Storage);
        assert!(
            ack.permit_key.is_some(),
            "a Storage ack to an Lb carries the permit key"
        );
        // storage's offer (plan §7)
        assert_eq!(
            h.features_required,
            FeatureSet::EMPTY.with(Feature::CORE_V1)
        );
        // Q8: bit 15 is offered exactly when storage hosts the META adapter, and never required
        assert_eq!(
            h.features_supported.contains(Feature::META_POLICY_STATE),
            lb.storage_offers_bit15,
            "storage's bit 15 offer"
        );
        let (now_s, now_ms) = now();
        let anchors = trust_anchors(bundle_pem.as_bytes()).expect("anchors");
        let chain: Vec<CertificateDer<'_>> = h
            .service_cert_chain
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let leaf = verify_chain_to_bundle(
            &chain,
            &anchors,
            UnixTime::since_unix_epoch(Duration::from_secs(now_s)),
            KeyUsage::server_auth(),
        )
        .expect("storage's chain verifies to the bundle");
        let keys = signers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let v = verify_decision(
            &h.admission_result,
            &VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: peer_binding::leaf_spki_sha256(leaf.as_ref()),
            },
        )
        .expect("storage's decision verifies bound to its leaf");
        let svc = v.decision.service.as_ref().expect("service");
        assert_eq!(svc.role, 3);
        let c = &v.decision.common;
        assert_eq!(h.admission_ref.admission.as_bytes(), &c.admission_id);
        assert_eq!(h.admission_ref.service.node.as_bytes(), &c.node_id);
        let storage = self.conn.sock.peer_cred().expect("SO_PEERCRED");
        let share = self.share.take().expect("share");
        let digest = peer_binding::cap_key_shares_digest(&share.public_share(), &h.cap_key_share)
            .expect("digest");
        let mut fields = TranscriptFields {
            transport: BindingTransport::UnixSeqpacket,
            initiator: Endpoint {
                node_id: lb.payload.common.node_id,
                role: 2,
                instance_generation: 1,
            },
            acceptor: Endpoint {
                node_id: c.node_id,
                role: 3,
                instance_generation: h.instance.generation.get(),
            },
            initiator_nonce: self.nonce,
            acceptor_nonce: h.nonce,
            transport_binding: peer_binding::unix_transport_binding(
                self.path.as_os_str().as_bytes(),
                storage.uid,
                storage.gid,
                u32::try_from(storage.pid).expect("pid"),
            ),
            cap_key_shares_digest: digest,
        };
        peer_binding::verify_proof(
            &peer_binding::leaf_spki(leaf.as_ref()).expect("spki"),
            &fields,
            SignerSide::Acceptor,
            h.trust_bundle_generation.get(),
            &h.channel_binding_proof,
        )
        .expect("storage's proof verifies as the acceptor's");
        // the lb derives the same session capability key (SEAM-14 §3.15.1)
        SessionCapKey::derive_uds(
            share,
            &h.cap_key_share,
            &self.nonce,
            &h.nonce,
            ack.cap_key_id.get(),
        )
        .expect("the session capability key derives");
        // the lb signs with its own credentials (SEAM-13 §3.14), unless `proof_binding` breaks one of them
        let own_pid = u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).expect("pid");
        let storage_pid = u32::try_from(storage.pid).expect("pid");
        let mut path = self.path.as_os_str().as_bytes().to_vec();
        let pid = match lb.proof_binding {
            ProofBinding::Own => own_pid,
            ProofBinding::PeerPid => storage_pid,
            ProofBinding::OtherPid => own_pid.wrapping_add(1),
            ProofBinding::OtherPath => {
                path.extend_from_slice(b".other");
                own_pid
            }
        };
        fields.transport_binding = peer_binding::unix_transport_binding(
            &path,
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            pid,
        );
        Acked { ack, fields }
    }

    /// Sends HELLO_FINISH with `lb`'s proof choices.
    pub fn send_finish(&self, lb: &Lb, acked: &Acked) {
        let store = Pkcs8KeyStore::new("lb-service", Zeroizing::new(lb.proof_key.clone()))
            .expect("harness: proof key");
        let proof = peer_binding::sign_proof(&store, "lb-service", &acked.fields, lb.proof_side, 1)
            .expect("harness: proof");
        self.conn.send(
            FrameType::HelloFinish,
            0,
            0,
            &proto::HelloFinish {
                channel_binding_proof: proof,
            }
            .encode_to_vec(),
        );
    }

    /// A full valid handshake: Ready on return (a PING is answered).
    pub fn ready(path: &Path, lb: &Lb, bed: &Bed) -> Initiator {
        let mut i = Initiator::connect(path);
        i.send_hello(lb);
        let acked = i.expect_ack(lb, bed);
        i.send_finish(lb, &acked);
        i.conn.ping(7);
        i
    }

    /// A REQUEST on stream `id` with END_STREAM (its body is never read before D9-1).
    pub fn request(&self, id: u64) {
        self.request_with(id, &proto::Envelope::default());
    }

    /// A REQUEST carrying `env` on stream `id` with END_STREAM (Q8: a META call).
    pub fn request_with(&self, id: u64, env: &proto::Envelope) {
        self.conn
            .send(FrameType::Request, END_STREAM, id, &env.encode_to_vec());
    }
}
