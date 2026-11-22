//! Test support: an in-process nv-stx-storage acceptor on a SEQPACKET listener, for the lb's session tests and
//! `tests/ct_ffi_11_artifact.rs` (shared by path, so it names no item of the lb crate). It is built from the acceptor
//! side of `nv-stx-rpc` (`machine::Session` as `Side::Acceptor`, `validate_hello`, `negotiate_hello`,
//! `validate_hello_finish`), SEAM-13's `peer_binding` and SEAM-14's capability key, independent of the lb's initiator
//! code. It verifies the lb's HELLO_FINISH proof itself and reports what it saw; a [`Fault`] makes it misbehave in one
//! way. Its own identity ([`StorageId`]) is written by nv-stx-identity's writers, through the shared `fixtures`.
//!
//! S5.6-3a slice 1a: it also serves `storage.rpc` ([`spawn_tls`]): the same session over a TLS 1.3 stream on loopback
//! TCP, with the mTLS form of the handshake (no chain or key share in the HELLOs; each proof over the TLS session's
//! `EXPORTER-nv-stx-peer-binding-v1`, from nv-stx-identity's `peer_binding::mtls_transport_binding`).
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
use nv_stx_errors::{ErrorCode, NvStxError, err};
use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_mgmt_chain};
use nv_stx_identity::decision::AdmissionDecision;
use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{
    self, DEFAULT_MAX_FRAME_BODY, DecodeLimits, END_STREAM, FrameHeader, FrameType,
    HARD_MAX_FRAME_BODY, HEADER_LEN,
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
#[derive(Clone)]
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
    /// (S5.6-3a, `storage.rpc` only) Storage's proof is made over another connection's transport binding (a replayed
    /// channel-binding proof): every other field and the key are right.
    ReplayedBinding,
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
    /// (P5-3d-1) Serve the lb's META requests with [`Script::answers`] until the lb closes.
    Meta,
}

/// (P5-3d-1) How the acceptor answers one META request. The OK bodies are SEAM-08's golden `exec.v1` META responses
/// (`tools/fixture-ref/`, through `schemas/rpc/v1/fixtures/exec.v1/cases.tsv`) and the errors are encoded by
/// nv-stx-errors, never by the lb's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The golden `exec.v1` case of this name (a `ResponseEnvelope`), as the RESPONSE with END_STREAM.
    Golden(&'static str),
    /// These `ResponseEnvelope` bytes as the RESPONSE with END_STREAM (a META answer no golden case holds yet: the
    /// test builds it with SEAM-03's encoder and nv-stx-rpc's prost mirror).
    Envelope(&'static [u8]),
    /// A `FAILED` response carrying this code's `ErrorStatus` (nv-stx-errors' encoder).
    Code(ErrorCode),
    /// A `FAILED` response whose code is [`code_for`] the request's `RequestId`: each stream's answer names its own
    /// request.
    CodeOfRequest,
    /// The golden case as a RESPONSE on a stream the lb never opened (its stream id + 200).
    ForeignStream(&'static str),
    /// The golden case as a RESPONSE without END_STREAM.
    NoEnd(&'static str),
    /// This many EVENTs, each sent only with a credit of the acceptor's machine (waiting for the lb's STREAM_CREDIT),
    /// then the golden `meta-response-credential-answer` RESPONSE with END_STREAM.
    Events(u32),
    /// This many EVENTs with no regard for credit (one beyond the allowance is a violation at the lb).
    EventsUnmetered(u32),
    /// Close the connection instead of answering.
    Close,
    /// Never answer this request (and go on serving the next ones).
    Never,
    /// Instead of answering: a GOAWAY (`DRAIN`) whose `last_accepted_stream` is the previous request's stream (0 when
    /// there is none), so this request is unprocessed (SEAM-08 §3.6 rule 11) and the previous one stays accepted; then
    /// read until the lb closes.
    GoAway,
}

/// (P5-3d-1) The registered codes [`Answer::CodeOfRequest`] picks from, by the request id's last byte.
pub(crate) const CODES: [ErrorCode; 16] = [
    err::ERR_INTERNAL,
    err::ERR_DEADLINE_EXCEEDED,
    err::ERR_DEADLINE_TOO_SHORT,
    err::ERR_CANCELLED,
    err::ERR_FEATURE_NOT_INSTALLED,
    err::ERR_PROVIDER_UNAVAILABLE,
    err::ERR_DEPENDENCY_UNAVAILABLE,
    err::ERR_UNSUPPORTED,
    err::ERR_FEATURE_PLANNED,
    err::ERR_FEATURE_UNQUALIFIED,
    err::ERR_FEATURE_DISABLED,
    err::ERR_NOT_AVAILABLE,
    err::ERR_UNKNOWN_REQUIRED_CAPABILITY,
    err::ERR_IDEMPOTENCY_KEY_REQUIRED,
    err::ERR_IDEMPOTENCY_KEY_INVALID,
    err::ERR_IDEMPOTENCY_KEY_REUSED,
];

/// The code [`Answer::CodeOfRequest`] sends for a request id.
pub(crate) fn code_for(request_id: &[u8]) -> ErrorCode {
    CODES[usize::from(request_id.last().copied().unwrap_or(0)) % CODES.len()]
}

/// One SEAM-08 golden `exec.v1` case's bytes (column 3 of `cases.tsv`).
pub(crate) fn golden_exec(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/v1/fixtures/exec.v1/cases.tsv");
    let t = std::fs::read_to_string(&p).expect("harness: the golden exec.v1 cases");
    for line in t.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols[0] == name {
            return (0..cols[2].len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&cols[2][i..i + 2], 16).expect("hex"))
                .collect();
        }
    }
    panic!("harness: no golden exec.v1 case {name}");
}

/// (P5-3d-1) One META request as the acceptor saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetaSeen {
    /// The stream it opened.
    pub(crate) stream: u64,
    /// Its REQUEST carried END_STREAM.
    pub(crate) end_stream: bool,
    /// `validate_meta_envelope` (the acceptor's side) on it: `None` when it passed, else the refusal's name.
    pub(crate) refused: Option<&'static str>,
    /// The method.
    pub(crate) method: u32,
    /// The SEAM-03 body bytes it carried.
    pub(crate) body: Vec<u8>,
    /// Its `ids.request_id`.
    pub(crate) request_id: Vec<u8>,
    /// Its `required` feature bits (word 0).
    pub(crate) required: Option<FeatureSet>,
    /// (P5-3d-2) Its scope's tenant.
    pub(crate) tenant: Vec<u8>,
    /// Its scope's namespace, `budget_ms`, `trace` and `config_generation`.
    pub(crate) namespace: Vec<u8>,
    pub(crate) budget_ms: u32,
    pub(crate) trace: Vec<u8>,
    pub(crate) config_generation: u64,
    /// (SEAM-08 0.14 revision 2) The REQUEST body exactly as it arrived (any service: an EXEC `Dispatch` is recorded
    /// too, with `refused` naming why it is not a META envelope).
    pub(crate) envelope: Vec<u8>,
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
    /// (P5-3d-1) Storage offers feature bit 15 `meta.policy-state` (storage's own offer, #576, does not yet).
    pub(crate) policy_state: bool,
    /// (P5-3d-1) Storage's `max_streams` (the agreed value is the smaller of both).
    pub(crate) max_streams: u32,
    /// (P5-3d-1) For [`After::Meta`]: the answer to the n-th request (the last one repeats).
    pub(crate) answers: Vec<Answer>,
    /// (P5-3d-1) For [`After::Meta`]: the first requests are held until this many (at least 1) have arrived, then
    /// answered latest first; every later request is answered as it arrives.
    pub(crate) batch: usize,
    /// (P5-3d-1) For [`After::Meta`]: the full first batch waits for one message here before it is answered.
    pub(crate) release: Option<std::sync::mpsc::Receiver<()>>,
    /// (P5-3d-2) For [`After::Meta`]: when set, every request is answered with the `ResponseEnvelope` bytes this
    /// returns for it (the request as seen, and its index in arrival order), instead of [`Script::answers`]. The S3 front
    /// end's tests key their answers by the envelope's namespace with it, so a namespace the lb must not bind is
    /// answered differently from the endpoint's own.
    pub(crate) responder: Option<Responder>,
    /// Storage's exec offer as the real storage makes it (SEAM-08 §3.3): `max_frame_body` 1 MiB and feature bit 17
    /// `exec.complete-continuation`. Off, the double offers 64 KiB and no bit 17.
    pub(crate) exec_offer: bool,
    /// Storage offers feature bit 12 `exec.reserve-inline` (OD-RPC-15 (b)), as the real storage does.
    pub(crate) reserve_inline: bool,
    /// With [`Script::responder`]: the EVENT bodies sent on a request's stream, each with a credit of the acceptor's
    /// machine, before the responder's RESPONSE (an EXEC GET's `Accepted`, windows and `StreamEnd`).
    pub(crate) events: Option<EventsFor>,
    /// (S4.32 S3b) With [`Script::events`]: once this many EVENTs have been sent in all, the acceptor closes the
    /// connection at once, with no further frame (storage lost mid-stream: the lb's session ends under the stream).
    pub(crate) cut_after_events: Option<u32>,
    /// (S4.6 slice 3b) With [`Script::policy_state`], storage also offers bit 21 `meta.list-versions`, as a META host
    /// does; off, it is an older storage that would answer a versions request with a head page.
    pub(crate) list_versions: bool,
    /// (S4.7 task 3) With [`Script::policy_state`], storage also offers bit 24 `meta.resolve-pin`, as a META host
    /// does; off, it is an older storage that would drop a ResolveRead pin as an unknown field.
    pub(crate) resolve_pin: bool,
    /// (S4.6 slice 3c) Storage offers bit 22 `exec.delete-version`, as every storage of slice 3c does; off, it is an
    /// older storage that would run a version DELETE as a key DELETE.
    pub(crate) delete_version: bool,
    /// (S4.6 Object Lock slice 2) Storage offers bit 23 `exec.object-lock-config`, as every storage of slice 2 does;
    /// off, it is an older storage that would read a lock-enabled create as a plain one and refuse ops 8/9.
    pub(crate) object_lock: bool,
    /// (S4.7 folder ACL slice B) Storage offers bit 25 `exec.put-pin`, as every storage of slice B does; off, it is an
    /// older storage that would drop a PutTarget pin as an unknown field and publish unpinned.
    pub(crate) put_pin: bool,
    /// (S3 If-None-Match) Storage offers bit 26 `exec.put-if-none-match`; off, it is an older storage that would drop
    /// `PutTarget.if_none_match_any` as an unknown field and overwrite.
    pub(crate) put_if_none_match: bool,
    /// (S1.16) Storage offers bit 11 `reconcile.fence` (a storage whose exec host serves EXEC 4 `Reconcile`).
    pub(crate) reconcile_fence: bool,
    /// (S1.16 G4 PR-2) Storage offers bit 27 `exec.complete-permit` (a storage that gates a Complete on its permit).
    pub(crate) complete_permit: bool,
    /// (S5.6-3a slice 1c) The `instance.id` HELLO_ACK asserts (normally [`STORAGE_INSTANCE`]).
    pub(crate) instance_id: [u8; 16],
    /// (S4.20) Storage offers feature bit 14 `meta.meter-checkpoint`, as a META host with meter ports does; off, it is
    /// a storage that would answer method 7 `ERR_FEATURE_DISABLED` (every product host).
    pub(crate) meter_checkpoint: bool,
}

/// (S5.6-3a slice 1c) The instance a conformant acceptor asserts in its HELLO_ACK.
pub(crate) const STORAGE_INSTANCE: [u8; 16] = [0x1D; 16];

/// The EVENT bodies (encoded `StreamEvent`s, by the test's own prost mirror) a stream carries before its RESPONSE.
pub(crate) type EventsFor = std::sync::Arc<dyn Fn(&MetaSeen) -> Vec<Vec<u8>> + Send + Sync>;

impl Script {
    /// The `max_frame_body` this script's storage offers.
    fn max_frame_body(&self) -> u32 {
        if self.exec_offer {
            HARD_MAX_FRAME_BODY
        } else {
            DEFAULT_MAX_FRAME_BODY
        }
    }
}

/// (P5-3d-2) A computed META answer: the `ResponseEnvelope` bytes for one request, encoded by the test's own oracles
/// (SEAM-03's `wire::encode_*`, nv-stx-rpc's prost mirror, nv-stx-errors), never by the lb.
pub(crate) type Responder = std::sync::Arc<dyn Fn(&MetaSeen, usize) -> Vec<u8> + Send + Sync>;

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
            policy_state: false,
            max_streams: 1_024,
            answers: Vec::new(),
            batch: 1,
            release: None,
            responder: None,
            exec_offer: false,
            reserve_inline: false,
            events: None,
            cut_after_events: None,
            list_versions: true,
            resolve_pin: true,
            delete_version: true,
            object_lock: true,
            put_pin: true,
            put_if_none_match: true,
            reconcile_fence: false,
            complete_permit: false,
            instance_id: STORAGE_INSTANCE,
            meter_checkpoint: false,
        }
    }

    /// (P5-3d-1) A conformant META script answering with `answers`.
    pub(crate) fn meta(id: &StorageId, answers: Vec<Answer>) -> Script {
        Script {
            after: After::Meta,
            answers,
            ..Script::conformant(id)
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
    /// (P5-3d-1) The HELLO_ACK's `instance` and `admission_ref` as sent.
    pub(crate) instance: Option<(Vec<u8>, u64)>,
    pub(crate) admission_ref: Option<([u8; 16], u64, [u8; 16])>,
    /// (P5-3d-1) The META requests, in arrival order.
    pub(crate) meta: Vec<MetaSeen>,
    /// (P5-3d-1) The control-event credits the lb returned (the sum of its STREAM_CREDITs).
    pub(crate) credits: u64,
    /// The lb's STREAM_CREDIT frames (credit batching: one per `credit_batch` of consumed events).
    pub(crate) credit_frames: u32,
    /// (pilot goal 1, review H2) The lb's CANCEL frames: (stream, END_STREAM set).
    pub(crate) cancels: Vec<(u64, bool)>,
    /// (P5-3d-1) The EVENTs sent.
    pub(crate) events_sent: u32,
    /// (P5-3d-1) The META requests received when the first batch was released.
    pub(crate) at_release: Option<usize>,
    /// The lb's EVENT bodies, in arrival order, with END_STREAM.
    pub(crate) lb_events: Vec<(Vec<u8>, bool)>,
    /// (WP-D3-17 L2) The decision bytes the lb's HELLO carried.
    pub(crate) lb_admission_result: Vec<u8>,
    /// (S5.6-3a) The TLS handshake of a `storage.rpc` connection failed: no nvrpc/1 byte was read.
    pub(crate) tls_failed: bool,
    /// (S5.6-3a) Whether the lb's HELLO offered feature bit 19 `transport.local-relay`.
    pub(crate) lb_offered_relay: Option<bool>,
    /// (S5.6-3a) The lb's HELLO `payload_transports`.
    pub(crate) lb_payload_transports: Option<Vec<u32>>,
    /// (lb_ready L2 stop race) When [`spawn_each`] accepted the connection; `None` for the other acceptors.
    pub(crate) accepted_at: Option<Instant>,
    /// (lb_ready L2 stop race) When the lb's HELLO_FINISH proof was checked (the handshake's end, verified or not).
    pub(crate) handshake_at: Option<Instant>,
}

/// Storage's offer: as storage's own (#576), `CORE_V1` required; P5-3d-1 scripts may add bit 15 and lower
/// `max_streams`.
fn storage_hello(s: &Script) -> LocalHello {
    let mut supported = FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256);
    if s.policy_state {
        supported = supported.with(Feature::META_POLICY_STATE);
    }
    if s.policy_state && s.list_versions {
        supported = supported.with(Feature::META_LIST_VERSIONS);
    }
    if s.policy_state && s.resolve_pin {
        supported = supported.with(Feature::META_RESOLVE_PIN);
    }
    if s.delete_version {
        supported = supported.with(Feature::EXEC_DELETE_VERSION);
    }
    if s.object_lock {
        supported = supported.with(Feature::EXEC_OBJECT_LOCK_CONFIG);
    }
    if s.put_pin {
        supported = supported.with(Feature::EXEC_PUT_PIN);
    }
    if s.put_if_none_match {
        supported = supported.with(Feature::EXEC_PUT_IF_NONE_MATCH);
    }
    if s.reconcile_fence {
        supported = supported.with(Feature::RECONCILE_FENCE);
    }
    if s.complete_permit {
        supported = supported.with(Feature::EXEC_COMPLETE_PERMIT);
    }
    if s.exec_offer {
        supported = supported.with(Feature::EXEC_COMPLETE_CONTINUATION);
    }
    if s.reserve_inline {
        supported = supported.with(Feature::EXEC_RESERVE_INLINE);
    }
    if s.meter_checkpoint {
        supported = supported.with(Feature::META_METER_CHECKPOINT);
    }
    LocalHello {
        role: nv_stx_types::topology::ServiceRole::Storage,
        versions: Versions {
            major_min: 1,
            major_max: 1,
            minor: 0,
        },
        offer: Offer::new(supported, FeatureSet::EMPTY.with(Feature::CORE_V1)).expect("offer"),
        limits: Limits {
            max_frame_body: s.max_frame_body(),
            max_streams: s.max_streams,
            initial_event_credits: 16,
        },
    }
}

/// The acceptor's frame transport: a SEQPACKET socket (one frame per packet) or (S5.6-3a) a TLS stream.
pub(crate) trait Wire {
    /// Sends one whole frame; a failed send shows at the next read.
    fn put(&self, p: &[u8]);
    /// Reads one whole frame into `buf`, giving its length; `None` when the lb closed (or a read failed or timed out).
    fn get(&self, buf: &mut [u8]) -> Option<usize>;
}

impl Wire for SeqpacketSocket {
    fn put(&self, p: &[u8]) {
        let _ = self.send(p);
    }

    fn get(&self, buf: &mut [u8]) -> Option<usize> {
        loop {
            match self.recv(buf) {
                Ok(n) => return Some(n),
                Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
    }
}

/// (S5.6-3a) A `storage.rpc` connection: frames cut from the TLS stream by their headers, independent of the lb's
/// `StreamDecoder`.
pub(crate) struct TlsWire(
    std::cell::RefCell<rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>>,
);

impl Wire for TlsWire {
    fn put(&self, p: &[u8]) {
        use std::io::Write as _;
        let mut s = self.0.borrow_mut();
        let _ = s.write_all(p).and_then(|()| s.flush());
    }

    fn get(&self, buf: &mut [u8]) -> Option<usize> {
        use std::io::Read as _;
        let mut s = self.0.borrow_mut();
        let mut head = [0u8; HEADER_LEN];
        s.read_exact(&mut head).ok()?;
        let h = FrameHeader::decode(
            &head,
            DecodeLimits {
                max_body: HARD_MAX_FRAME_BODY,
                inline_payload: true,
            },
        )
        .ok()?;
        let n = HEADER_LEN.checked_add(usize::try_from(h.body_len()).ok()?)?;
        buf.get_mut(..HEADER_LEN)?.copy_from_slice(&head);
        s.read_exact(buf.get_mut(HEADER_LEN..n)?).ok()?;
        Some(n)
    }
}

fn send(sock: &dyn Wire, t: FrameType, body: &[u8]) {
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
    sock.put(&p);
}

/// One frame, or `None` when the lb closed (or a read failed or timed out).
fn recv(sock: &dyn Wire, buf: &mut [u8]) -> Option<(FrameHeader, Vec<u8>)> {
    let n = sock.get(buf)?;
    let (h, body) = frame::decode_datagram(&buf[..n], DecodeLimits::PRE_HELLO).ok()?;
    Some((h, body.to_vec()))
}

/// Reads until the lb closes, recording its SESSION_ERROR and GOAWAY.
fn drain(sock: &dyn Wire, buf: &mut [u8], r: &mut Report) {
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
        let Some(sock) = accept_within(&listener) else {
            return Report::default();
        };
        serve(&sock, &path, &id, &script)
    })
}

/// [`spawn`], then the next connection with `then` once the first has ended: a session lost after READY and the one
/// the lb forms in its place. The second report is the default if the lb never connects again within 30 s.
#[allow(
    dead_code,
    reason = "only lb_ready's re-established session test serves a second connection"
)]
pub(crate) fn spawn_then(
    path: &Path,
    id: StorageId,
    first: Script,
    then: Script,
) -> std::thread::JoinHandle<(Report, Report)> {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("socket dir");
    let _ = std::fs::remove_file(path);
    let listener = SeqpacketListener::bind(path, 0o600).expect("bind");
    rustix::io::ioctl_fionbio(&listener, true).expect("non-blocking listener");
    let path: PathBuf = path.to_path_buf();
    std::thread::spawn(move || {
        let Some(sock) = accept_within(&listener) else {
            return (Report::default(), Report::default());
        };
        let one = serve(&sock, &path, &id, &first);
        drop(sock);
        let Some(sock) = accept_within(&listener) else {
            return (one, Report::default());
        };
        (one, serve(&sock, &path, &id, &then))
    })
}

/// q81: [`spawn`], then storage goes away for `away` once the first connection has ended (its socket closed and its
/// path removed, as a stopped storage leaves it: every connect meanwhile is refused), then binds the same path again
/// and serves the next connection with `then`. The second report is the default if the lb never connects again
/// within 30 s of the return.
#[allow(
    dead_code,
    reason = "only lb_ready's storage-outage test lets storage go away and come back"
)]
pub(crate) fn spawn_away_then(
    path: &Path,
    id: StorageId,
    first: Script,
    away: Duration,
    then: Script,
) -> std::thread::JoinHandle<(Report, Report)> {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("socket dir");
    let _ = std::fs::remove_file(path);
    let listener = SeqpacketListener::bind(path, 0o600).expect("bind");
    rustix::io::ioctl_fionbio(&listener, true).expect("non-blocking listener");
    let path: PathBuf = path.to_path_buf();
    std::thread::spawn(move || {
        let Some(sock) = accept_within(&listener) else {
            return (Report::default(), Report::default());
        };
        let one = serve(&sock, &path, &id, &first);
        drop(sock);
        drop(listener);
        let _ = std::fs::remove_file(&path);
        std::thread::sleep(away);
        let listener = SeqpacketListener::bind(&path, 0o600).expect("bind again");
        rustix::io::ioctl_fionbio(&listener, true).expect("non-blocking listener");
        let Some(sock) = accept_within(&listener) else {
            return (one, Report::default());
        };
        (one, serve(&sock, &path, &id, &then))
    })
}

/// What [`spawn_limited`]'s storage did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LimitReport {
    /// Sessions that reached Ready (the lb's HELLO_FINISH verified), all held open until the stop.
    pub(crate) ready: usize,
    /// Connections over the limit, closed at once with nothing read or sent.
    pub(crate) refused: usize,
}

/// WP-D3-17 L2: binds `path` and serves every connection on its own thread with `make`'s script for `id` (a session the
/// lb re-forms on a refreshed decision is accepted while its predecessor is still open), until `stop` is set or `max`
/// connections were accepted; the reports in connection order once every session has ended.
#[allow(
    dead_code,
    reason = "only lb_ready's make-before-break test serves concurrent sessions"
)]
pub(crate) fn spawn_each(
    path: &Path,
    id: StorageId,
    make: impl Fn(&StorageId) -> Script + Send + 'static,
    max: usize,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<Vec<Report>> {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("socket dir");
    let _ = std::fs::remove_file(path);
    let listener = SeqpacketListener::bind(path, 0o600).expect("bind");
    rustix::io::ioctl_fionbio(&listener, true).expect("non-blocking listener");
    let path: PathBuf = path.to_path_buf();
    std::thread::spawn(move || {
        let mut sessions = Vec::new();
        while sessions.len() < max && !stop.load(std::sync::atomic::Ordering::SeqCst) {
            let Ok(sock) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            let at = Instant::now();
            let (id, script, path) = (id.clone(), make(&id), path.clone());
            sessions.push(std::thread::spawn(move || Report {
                accepted_at: Some(at),
                ..serve(&sock, &path, &id, &script)
            }));
        }
        sessions
            .into_iter()
            .map(|t| t.join().expect("harness: a session thread"))
            .collect()
    })
}

/// Storage's session limit (nv-stx-storage `acceptor::MAX_SESSIONS`, a further connection closed at once with no
/// wire signal): binds `path` and serves conformant handshakes ([`Script::conformant`], [`After::Close`]) to the first
/// `limit` connections, holding each socket open until `stop`, and closes every later connection as soon as it is
/// accepted. The connections are served one at a time, as the lb's start forms its sessions one after another.
#[allow(
    dead_code,
    reason = "only the session-share start tests run storage's session limit"
)]
pub(crate) fn spawn_limited(
    path: &Path,
    id: StorageId,
    limit: usize,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<LimitReport> {
    use std::sync::atomic::Ordering;
    std::fs::create_dir_all(path.parent().expect("parent")).expect("socket dir");
    let _ = std::fs::remove_file(path);
    let listener = SeqpacketListener::bind(path, 0o600).expect("bind");
    rustix::io::ioctl_fionbio(&listener, true).expect("non-blocking listener");
    let path: PathBuf = path.to_path_buf();
    std::thread::spawn(move || {
        let start = Instant::now();
        let mut held = Vec::new();
        let mut r = LimitReport::default();
        // bounded: a test that never stops it still ends
        while !stop.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(120) {
            let Ok(sock) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            };
            if held.len() >= limit {
                r.refused += 1;
                drop(sock);
                continue;
            }
            rustix::net::sockopt::set_socket_timeout(
                &sock,
                rustix::net::sockopt::Timeout::Recv,
                Some(Duration::from_secs(30)),
            )
            .expect("timeout");
            let seen = serve(&sock, &path, &id, &Script::conformant(&id));
            if seen.finish_verified == Some(true) {
                r.ready += 1;
            }
            held.push(sock);
        }
        r
    })
}

/// The next connection, with a 30 s receive timeout; `None` after 30 s without one.
fn accept_within(listener: &SeqpacketListener) -> Option<SeqpacketSocket> {
    let start = Instant::now();
    let sock = loop {
        match listener.accept() {
            Ok(s) => break s,
            Err(_) if start.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    };
    rustix::net::sockopt::set_socket_timeout(
        &sock,
        rustix::net::sockopt::Timeout::Recv,
        Some(Duration::from_secs(30)),
    )
    .expect("timeout");
    Some(sock)
}

/// (S5.6-3a) Serves one `storage.rpc` connection on `listener` (loopback TCP) with `script` on a thread: the TLS 1.3
/// handshake under `tls` (storage's server configuration), then the nvrpc/1 handshake in its mTLS form and `script`
/// after it. The thread gives up after 30 s without a connection; a failed TLS handshake reports `tls_failed`.
pub(crate) fn spawn_tls(
    listener: std::net::TcpListener,
    tls: std::sync::Arc<rustls::ServerConfig>,
    id: StorageId,
    script: Script,
) -> std::thread::JoinHandle<Report> {
    listener
        .set_nonblocking(true)
        .expect("non-blocking listener");
    std::thread::spawn(move || {
        let start = Instant::now();
        let tcp = loop {
            match listener.accept() {
                Ok((t, _)) => break t,
                Err(_) if start.elapsed() < Duration::from_secs(30) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Report::default(),
            }
        };
        let failed = Report {
            accepted: true,
            tls_failed: true,
            ..Report::default()
        };
        tcp.set_nonblocking(false).expect("blocking stream");
        tcp.set_read_timeout(Some(Duration::from_secs(30)))
            .expect("timeout");
        let conn = rustls::ServerConnection::new(tls).expect("a TLS server connection");
        let mut s = rustls::StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            if s.conn.complete_io(&mut s.sock).is_err() {
                return failed;
            }
        }
        let Ok(binding) = peer_binding::mtls_transport_binding(&*s.conn) else {
            return failed;
        };
        let lb_chain: Vec<Vec<u8>> = s
            .conn
            .peer_certificates()
            .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
            .unwrap_or_default();
        let wire = TlsWire(std::cell::RefCell::new(s));
        serve_on(&wire, &Chan::Mtls { binding, lb_chain }, &id, &script)
    })
}

/// How the lb reached the acceptor: what its transport binding is made of, and where the lb's chain is.
enum Chan<'a> {
    /// `rpc.sock`: the socket's path and the lb's `SO_PEERCRED`; the chain is the HELLO's.
    Uds {
        sock: &'a SeqpacketSocket,
        path: &'a Path,
    },
    /// `storage.rpc`: the TLS session's peer-binding exporter and the lb's TLS chain.
    Mtls {
        binding: [u8; 32],
        lb_chain: Vec<Vec<u8>>,
    },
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
    serve_on(sock, &Chan::Uds { sock, path }, id, s)
}

fn serve_on(sock: &dyn Wire, chan: &Chan<'_>, id: &StorageId, s: &Script) -> Report {
    let mut r = Report {
        accepted: true,
        ..Report::default()
    };
    let mut buf = vec![0u8; HEADER_LEN + s.max_frame_body() as usize + 1];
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
            sock.put(&vec![
                0xA5u8;
                HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize + 2
            ]);
            drain(sock, &mut buf, &mut r);
            return r;
        }
        Fault::None
        | Fault::ReflectedProof
        | Fault::ForeignProofKey
        | Fault::BadShare
        | Fault::ReplayedBinding => {}
    }
    let cred = match chan {
        Chan::Uds { sock, .. } => Some(sock.peer_cred().expect("SO_PEERCRED")),
        Chan::Mtls { .. } => None,
    };
    let mtls = matches!(chan, Chan::Mtls { .. });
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
    r.lb_offered_relay = raw
        .features_supported
        .map(|f| FeatureSet::from(f).contains(Feature::TRANSPORT_LOCAL_RELAY));
    r.lb_payload_transports = Some(raw.payload_transports.clone());
    let transport = if mtls {
        Transport::Mtls
    } else {
        Transport::Uds
    };
    let vh = match hello::validate_hello(raw, transport, Side::Initiator) {
        Ok(v) => v,
        Err(e) => {
            r.hello_invalid = Some(e.name());
            return r;
        }
    };
    // over mTLS the lb's chain is its TLS chain, judged by the TLS handshake (its time is the injected clock's)
    if !mtls {
        r.lb_client_auth = Some(lb_chain_has_client_auth(&vh.service_cert_chain));
    }
    r.lb_admission_result = vh.admission_result.clone();
    let ours = storage_hello(s);
    let negotiated = hello::negotiate_hello(&ours, &vh).expect("negotiation");
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 32];
    rng.fill(&mut nonce).expect("nonce");
    let cap_key_id = 0x0102_0304;
    // an mTLS session carries no key share (SEAM-13); the capability key comes from the TLS exporter
    let share = if mtls {
        None
    } else {
        Some(CapKeyShare::generate().expect("share"))
    };
    let mut our_share = share
        .as_ref()
        .map(|s| s.public_share().to_vec())
        .unwrap_or_default();
    if s.fault == Fault::BadShare {
        our_share.push(0);
    }
    let (binding_transport, transport_binding, shares_digest) = match chan {
        Chan::Uds { path, .. } => {
            let (uid, gid, pid) = own_creds();
            (
                BindingTransport::UnixSeqpacket,
                peer_binding::unix_transport_binding(path.as_os_str().as_bytes(), uid, gid, pid),
                peer_binding::cap_key_shares_digest(&vh.cap_key_share, &our_share).expect("digest"),
            )
        }
        Chan::Mtls { binding, .. } => (
            BindingTransport::Mtls,
            if s.fault == Fault::ReplayedBinding {
                // another connection's exporter value
                let mut other = *binding;
                other[0] ^= 0x01;
                other
            } else {
                *binding
            },
            peer_binding::MTLS_CAP_KEY_SHARES_DIGEST,
        ),
    };
    let fields = TranscriptFields {
        transport: binding_transport,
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
        transport_binding,
        cap_key_shares_digest: shares_digest,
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
    if let Some(share) = share {
        let _cap_key =
            SessionCapKey::derive_uds(share, &vh.cap_key_share, &vh.nonce, &nonce, cap_key_id)
                .expect("cap key");
    }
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
                instance_id: s.instance_id.to_vec(),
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
            max_frame_body: s.max_frame_body(),
            max_streams: s.max_streams,
            initial_event_credits: 16,
            // over mTLS the compat profile: inline payload only, no local transport offered
            payload_transports: if mtls { Vec::new() } else { vec![1] },
            nonce: nonce.to_vec(),
            channel_binding_proof: proof,
            trust_bundle_generation: s.trust_bundle_generation,
            service_cert_chain: if mtls { Vec::new() } else { s.chain.clone() },
            cap_key_share: our_share,
            // D36 (c): only a storage worker holds early windows
            max_early_windows: 0,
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
    r.instance = Some((s.instance_id.to_vec(), 1));
    r.admission_ref = Some((s.admission_id, STORAGE_GENERATION, STORAGE_NODE));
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
    let (lb_leaf, lb_binding) = match (chan, cred) {
        (Chan::Uds { path, .. }, Some(cred)) => (
            &vh.service_cert_chain[0],
            peer_binding::unix_transport_binding(
                path.as_os_str().as_bytes(),
                cred.uid,
                cred.gid,
                u32::try_from(cred.pid).expect("pid"),
            ),
        ),
        (Chan::Mtls { binding, lb_chain }, _) => (&lb_chain[0], *binding),
        (Chan::Uds { .. }, None) => panic!("a Unix session has SO_PEERCRED"),
    };
    let lb_spki = peer_binding::leaf_spki(lb_leaf).expect("lb leaf");
    let lb_fields = TranscriptFields {
        transport_binding: lb_binding,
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
    r.handshake_at = Some(Instant::now());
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
        After::Meta => meta(sock, &mut machine, negotiated.features, s, &mut buf, &mut r),
    }
    r
}

/// One frame after Ready, decoded at the session's own limits; `None` when the lb closed (or a read failed).
fn recv_live(sock: &dyn Wire, buf: &mut [u8], machine: &Session) -> Option<(FrameHeader, Vec<u8>)> {
    let n = sock.get(buf)?;
    let (h, body) = frame::decode_datagram(&buf[..n], machine.decode_limits()).ok()?;
    Some((h, body.to_vec()))
}

fn send_live(sock: &dyn Wire, machine: &Session, t: FrameType, flags: u16, id: u64, body: &[u8]) {
    let h = FrameHeader::new(
        t,
        flags,
        id,
        u32::try_from(body.len()).expect("len"),
        machine.decode_limits(),
    )
    .expect("header");
    let mut p = h.encode().to_vec();
    p.extend_from_slice(body);
    sock.put(&p);
}

/// A `FAILED` response carrying `code`'s `ErrorStatus`, encoded by nv-stx-errors.
fn failed(code: ErrorCode) -> Vec<u8> {
    proto::ResponseEnvelope {
        status: nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
        error: Some(NvStxError::builder(code).build().to_status().into()),
        required: None,
        body: None,
    }
    .encode_to_vec()
}

/// Feeds one frame of the lb to the acceptor's machine and records what the lb said; `false` when the session ended.
fn take_lb_frame(machine: &mut Session, h: FrameHeader, body: &[u8], r: &mut Report) -> bool {
    let actions = machine.on_frame(h, body, 0);
    match h.frame_type() {
        FrameType::SessionError => {
            let e = proto::SessionError::decode(body).expect("SESSION_ERROR");
            r.lb_session_error = Some((e.status, e.error.map_or(0, |s| s.code)));
            return false;
        }
        FrameType::GoAway => r.goaway = true,
        FrameType::StreamCredit => {
            r.credits += u64::from(proto::Credit::decode(body).expect("credit").events);
            r.credit_frames += 1;
        }
        FrameType::Cancel => r.cancels.push((h.stream_id(), h.flags() & END_STREAM != 0)),
        FrameType::Event => r
            .lb_events
            .push((body.to_vec(), h.flags() & END_STREAM != 0)),
        _ => {}
    }
    !actions
        .iter()
        .any(|a| matches!(a, nv_stx_rpc::machine::Action::Close { .. }))
}

/// (P5-3d-1) Serves META requests: each REQUEST is decoded and checked with `validate_meta_envelope` (the receiver's
/// side, independent of the lb's sender), recorded, and answered from the script once its batch is full.
fn meta(
    sock: &dyn Wire,
    machine: &mut Session,
    negotiated: FeatureSet,
    s: &Script,
    buf: &mut [u8],
    r: &mut Report,
) {
    let mut pending: Vec<(u64, usize)> = Vec::new();
    let mut first = true;
    while let Some((h, body)) = recv_live(sock, buf, machine) {
        if !take_lb_frame(machine, h, &body, r) {
            drain(sock, buf, r);
            return;
        }
        if h.frame_type() != FrameType::Request {
            continue;
        }
        let e = proto::Envelope::decode(body.as_slice()).expect("an Envelope");
        let refused = nv_stx_rpc::meta::validate_meta_envelope(&e, negotiated)
            .err()
            .map(nv_stx_rpc::exec::ExecError::name);
        use proto::envelope::Body;
        let inner = match &e.body {
            Some(
                Body::ResolveRead(b)
                | Body::LookupCredential(b)
                | Body::ReadPolicyState(b)
                | Body::ListObjects(b)
                | Body::ListBuckets(b)
                | Body::ListUploads(b)
                | Body::ListParts(b)
                // S4.20: method 7's body, so a test double sees the checkpoint the lb sent
                | Body::AppendMeterCheckpoint(b),
            ) => b.clone(),
            _ => Vec::new(),
        };
        let ids = e.ids.clone().unwrap_or_default();
        let scope = e.scope.clone().unwrap_or_default();
        r.meta.push(MetaSeen {
            stream: h.stream_id(),
            end_stream: h.flags() & END_STREAM != 0,
            refused,
            method: e.method,
            body: inner,
            request_id: ids.request_id,
            required: e.required.map(FeatureSet::from),
            tenant: scope.tenant,
            namespace: scope.namespace,
            budget_ms: e.budget_ms,
            trace: e.trace.clone(),
            config_generation: e.config_generation,
            envelope: body,
        });
        pending.push((h.stream_id(), r.meta.len() - 1));
        let batch = if first { s.batch.max(1) } else { 1 };
        if pending.len() < batch {
            continue;
        }
        if first {
            first = false;
            if let Some(rx) = &s.release {
                let _ = rx.recv_timeout(Duration::from_secs(30));
                r.at_release = Some(r.meta.len());
            }
        }
        for (id, n) in pending.drain(..).rev() {
            if let Some(respond) = &s.responder {
                let events = s.events.as_ref().map(|f| f(&r.meta[n])).unwrap_or_default();
                for ev in events {
                    // each EVENT with a credit of the acceptor's machine: wait for the lb's STREAM_CREDIT
                    while machine.send_event(id).is_err() {
                        let Some((h, body)) = recv_live(sock, buf, machine) else {
                            return;
                        };
                        if !take_lb_frame(machine, h, &body, r) {
                            drain(sock, buf, r);
                            return;
                        }
                    }
                    send_live(sock, machine, FrameType::Event, 0, id, &ev);
                    r.events_sent += 1;
                    // S4.32 S3b: storage lost mid-stream (the connection closes when the acceptor returns)
                    if s.cut_after_events == Some(r.events_sent) {
                        return;
                    }
                }
                let body = respond(&r.meta[n], n);
                send_live(sock, machine, FrameType::Response, END_STREAM, id, &body);
                let _ = machine.local_end(id);
                continue;
            }
            let answer = s
                .answers
                .get(n)
                .or(s.answers.last())
                .copied()
                .unwrap_or(Answer::Close);
            if !answer_one(
                sock,
                machine,
                id,
                &r.meta[n].request_id.clone(),
                answer,
                buf,
                r,
            ) {
                return;
            }
        }
    }
}

/// Sends one answer; `false` when the acceptor closes (or the lb ended the session).
fn answer_one(
    sock: &dyn Wire,
    machine: &mut Session,
    id: u64,
    request_id: &[u8],
    answer: Answer,
    buf: &mut [u8],
    r: &mut Report,
) -> bool {
    let end = |machine: &mut Session| {
        let _ = machine.local_end(id);
    };
    match answer {
        Answer::Golden(name) => {
            send_live(
                sock,
                machine,
                FrameType::Response,
                END_STREAM,
                id,
                &golden_exec(name),
            );
            end(machine);
        }
        Answer::Envelope(bytes) => {
            send_live(sock, machine, FrameType::Response, END_STREAM, id, bytes);
            end(machine);
        }
        Answer::Code(code) => {
            send_live(
                sock,
                machine,
                FrameType::Response,
                END_STREAM,
                id,
                &failed(code),
            );
            end(machine);
        }
        Answer::CodeOfRequest => {
            let body = failed(code_for(request_id));
            send_live(sock, machine, FrameType::Response, END_STREAM, id, &body);
            end(machine);
        }
        Answer::ForeignStream(name) => {
            send_live(
                sock,
                machine,
                FrameType::Response,
                END_STREAM,
                id + 200,
                &golden_exec(name),
            );
            // the lb ends the session: read its SESSION_ERROR
            drain(sock, buf, r);
            return false;
        }
        Answer::NoEnd(name) => {
            send_live(
                sock,
                machine,
                FrameType::Response,
                0,
                id,
                &golden_exec(name),
            );
        }
        Answer::Events(n) => {
            let mut sent = 0;
            while sent < n {
                if machine.send_event(id).is_ok() {
                    send_live(sock, machine, FrameType::Event, 0, id, &[0xE0, sent as u8]);
                    sent += 1;
                    r.events_sent += 1;
                    continue;
                }
                // no credit left: wait for the lb's STREAM_CREDIT
                let Some((h, body)) = recv_live(sock, buf, machine) else {
                    return false;
                };
                if !take_lb_frame(machine, h, &body, r) {
                    drain(sock, buf, r);
                    return false;
                }
            }
            let body = golden_exec("meta-response-credential-answer");
            send_live(sock, machine, FrameType::Response, END_STREAM, id, &body);
            end(machine);
        }
        Answer::EventsUnmetered(n) => {
            for i in 0..n {
                send_live(sock, machine, FrameType::Event, 0, id, &[0xE1, i as u8]);
                r.events_sent += 1;
            }
            drain(sock, buf, r);
            return false;
        }
        Answer::Close => return false,
        Answer::Never => {}
        Answer::GoAway => {
            let g = proto::GoAway {
                last_accepted_stream: r.meta.iter().rev().nth(1).map_or(0, |m| m.stream),
                reason: 1,
                drain_budget_ms: 30_000,
            }
            .encode_to_vec();
            send_live(sock, machine, FrameType::GoAway, 0, 0, &g);
            drain(sock, buf, r);
            return false;
        }
    }
    true
}
