//! One `nvkms/1` session on `kms.local` (SEAM-15 §3.12-§3.13; WP-D3-14 slice 1 PR-B), after the peer was admitted by
//! its `SO_PEERCRED` uid ([`crate::serve`]):
//!
//! 1. the `kms-mtls-v1` handshake (`nv_stx_identity::tls::kms_server_config`), then `verify_negotiated` before the
//!    first frame is read (SEAM-15 INV-KEY-15);
//! 2. `HELLO` → `HELLO_ACK` (or `SESSION_ERROR` and close): the `admission_result` is verified as the client's SEAM-13
//!    service decision, bound to this session's client leaf, before any state is read
//!    ([`crate::client_admission`]); any failure is `SESSION_ERROR` `DENIED_ADMISSION` with no detail;
//! 3. `REQUEST` `AcquireLease` → `decide_lease` (SEAM-22 §3.10) over the state store's view at the next entry
//!    (`Store::view`, a `StateView` of persisted state) → on `Granted`, `Store::record_lease` at that entry, then
//!    `RESPONSE` with the `LeaseGrant`; otherwise a refusal status and its `ErrorStatus`, until the client closes.
//!
//! While the authority is sealed ([`run_sealed`]), the handshake runs the same way and the first `HELLO` or `REQUEST`
//! is answered with `SESSION_ERROR` `KEY_UNAVAILABLE` (detail `sealed`): no key operation before unseal.
//!
//! Frames come and go through PR-A's codec (`nv_stx_kms_proto::frame`, `messages`), with its session limits: the
//! header is checked before the body is allocated, `max_body` is the smaller of the client's and ours (64 KiB), and
//! every refused frame is answered with the codec's `SESSION_ERROR` (none for a bad magic) before closing.
//!
//! **Entries.** Every decision runs at the entry one above the last applied one, under one lock (as a log would
//! serialise them); the store's `applied` stamp is the starting point, so entry indices stay monotone across restarts
//! (the store refuses a stale entry). A grant exists only once its lease record is committed in the store; a record
//! that does not commit refuses the grant. A refusal writes nothing.
//!
//! **Decision only.** No key is generated or released: the genesis policy admits only `prewrapped-pool`, so a grant
//! carries no material and its frame never sets `SECRET_BODY`. Nothing is committed through consensus and no K1 audit
//! record is written: `audit_ref` names the entry's audit index.
//!
//! **Admission.** The session's admission ID, generation, admitted role and admission expiry are the verified
//! decision's ([`crate::client_admission`]); the session must also name a node and instance the store assigns to its
//! namespace under that role.
//!
//! **Development stand-ins** (no source exists for them yet): no revocation feed is read on this path (no decision is
//! revoked here; owed); evidence runs to one hour past receipt and the admission feed generation is 1; the audit
//! reserve tier is `Normal` (no K1 store); time, for the decision's expiry as for every lease, is the wall clock ± 1 s;
//! lease IDs come from `SystemRandom`.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_errors::{ErrorCode, NvStxError, err, id, tel};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::{NegotiatedSecurity, PeerAuthAlg, TlsProfile, verify_negotiated};
use nv_stx_kms_core::policy::{
    AuditIndex, AuditReserveTier, DenyDetail, DenyRow, KeyVersionState, LeaseDecision, LeaseKind,
    LeaseProposal, LeaseRecord, Recipient, SessionFacts, StateView, decide_lease,
};
use nv_stx_kms_core::seal::unseal::UnsealedStore;
use nv_stx_kms_core::state::store::NamespaceRoots;
use nv_stx_kms_core::state::{EntryContext, Store, ViewContext};
use nv_stx_kms_proto::frame::{
    self, DEFAULT_MAX_BODY, FrameError, FrameHeader, HEADER_LEN, encode_frame,
};
use nv_stx_kms_proto::lease_types::{
    AuthClass, AuthorityStamp, KeyTransportReport, KeyTransportReportParts, KxClass, Separation,
    TransportKind,
};
use nv_stx_kms_proto::messages::{
    self as wire, Message, NODE_MODE_DEVELOPMENT, ProtocolVersion, VERSION_STATE_ACTIVE,
    VERSION_STATE_DECRYPT_ONLY,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::canon::Cbe;
use nv_stx_types::generation::{InstanceGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    AdmissionId, InstanceId, KeyAuthorityId, KeyRequestId, KmsMemberId, LeaseId, NodeId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::client_admission::{self, Admission, Presented};

/// Bound on the handshake and on every later read and write of a session (an idle client is closed).
pub(crate) const SESSION_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest lease the development genesis policy grants (`kms-feasibility genesis`), announced in `HELLO_ACK`; the
/// stored policy is what `decide_lease` applies.
pub(crate) const DEV_MAX_TTL_MS: u32 = 900_000;
/// The transport profile of every `kms-mtls-v1` session (SEAM-15 §3.12.2).
const SESSION_PROFILE: &str = "hybrid-kms";
/// The development evidence horizon past receipt (stand-in: no verifier evidence expiry reaches the session).
const DEV_FACTS_MS: u64 = 3_600_000;
/// Half-width of the development time interval (stand-in for SEAM-06 trusted time).
const CLOCK_UNCERTAINTY_MS: i64 = 1_000;
/// The custody profile of the colocated development KMS (SEAM-22 §3.22).
pub(crate) const CUSTODY_DEV: &str = "kms-custody-colocated-dev";
/// TLS `SignatureScheme` codes of the `KeyTransportReport` auth algorithms.
const SIG_ECDSA_P256: u16 = 0x0403;
const SIG_ECDSA_P384: u16 = 0x0503;
/// The `ErrorStatus` origin of every refusal.
const ORIGIN: &str = "nv-stx-kms";

/// The session limits this server announces (`HelloAck.limits`, within the codec's bounds, SEAM-15 §3.24): requests
/// are served one at a time, no batch method is carried, the lease TTL is the development policy's.
const LIMITS: wire::Limits = wire::Limits {
    max_inflight: 1,
    max_batch: 1,
    max_unwrap_batch: 1,
    max_ttl_ms: DEV_MAX_TTL_MS,
    max_body: DEFAULT_MAX_BODY,
};

/// What every session shares: the unsealed state store, the term and member of its entries, the operator's separation
/// statement, and the last entry index applied (one lock serialises decisions and their writes, as a log would).
pub(crate) struct Authority {
    /// Sessions read and record leases under the read lock; a `KmsAdmin` destruction step takes the write lock
    /// (`handle_destroy` needs `&mut Store`, one op at a time; [`crate::admin`]). Lock order: `applied` first, then
    /// this, never the reverse.
    store: RwLock<Store>,
    /// The store's authority (read once at open; it never changes).
    authority_id: KeyAuthorityId,
    /// The term of every entry: the store's last applied stamp's (the development authority's epoch).
    pub(crate) term: u64,
    /// The single development member that applies every entry.
    pub(crate) member: KmsMemberId,
    pub(crate) separation: Separation,
    /// The last entry index applied, from the store's AuSK-authenticated `applied` stamp at open.
    pub(crate) applied: Mutex<u64>,
    /// Every `local-software` namespace's NRK, opened at unseal (kms-core keeps them in locked slots); lent only to
    /// a rotation's CP-022 KEK generation ([`crate::admin`]).
    pub(crate) roots: NamespaceRoots,
}

impl core::fmt::Debug for Authority {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-22 INV-KMS-30: the store's own redacted form and the entry facts; no key byte, and no lock is taken
        f.debug_struct("Authority")
            .field("store", &self.store)
            .field("term", &self.term)
            .field("member", &self.member)
            .field("separation", &self.separation)
            .field("roots", &self.roots)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the unsealed store (its SEK source and AuSK signer, S5)
impl nv_stx_telemetry::scope::NeverEmit for Authority {}

impl Authority {
    /// The authority of an unsealed store.
    pub(crate) fn new(opened: UnsealedStore, separation: Separation) -> Authority {
        Authority {
            term: opened.applied.term(),
            member: opened.applied.member_id(),
            applied: Mutex::new(opened.applied.commit_index()),
            authority_id: opened.store.authority(),
            store: RwLock::new(opened.store),
            separation,
            roots: opened.roots,
        }
    }

    pub(crate) fn authority_id(&self) -> KeyAuthorityId {
        self.authority_id
    }

    /// The store for reads and lease records (a poisoned lock is refused: a writer panicked mid-step).
    ///
    /// # Errors
    /// The lock is poisoned.
    pub(crate) fn store(&self) -> Result<RwLockReadGuard<'_, Store>, &'static str> {
        self.store
            .read()
            .map_err(|_| "the state store lock is poisoned")
    }

    /// The store for one `KmsAdmin` destruction step ([`crate::admin`]): exclusive, so the step's reads and writes
    /// see no lease record land between them.
    ///
    /// # Errors
    /// The lock is poisoned.
    pub(crate) fn store_mut(&self) -> Result<RwLockWriteGuard<'_, Store>, &'static str> {
        self.store
            .write()
            .map_err(|_| "the state store lock is poisoned")
    }

    /// Entry `index` at the leader's time `now`; its K1 audit index is its index.
    pub(crate) fn entry(&self, index: u64, now: QualifiedNow) -> EntryContext {
        EntryContext {
            stamp: AuthorityStamp::new(self.term, index, self.member),
            audit: AuditIndex(index),
            now,
        }
    }

    /// A read view at entry `index` (audit tier `Normal`: no K1 store exists yet).
    fn view_ctx(&self, index: u64, now: QualifiedNow) -> ViewContext {
        ViewContext {
            entry: self.entry(index, now),
            audit_tier: AuditReserveTier::Normal,
        }
    }
}

fn session_profile() -> Result<ProfileRef, String> {
    Ok(ProfileRef {
        id: SESSION_PROFILE
            .parse()
            .map_err(|e| format!("profile {SESSION_PROFILE}: {e:?}"))?,
        version: 1,
    })
}

/// How a session ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The client closed after `requests` answered requests.
    Closed { requests: u32 },
    /// A `SESSION_ERROR` with this status was sent (or, for a bad magic, the session closed without reply).
    SessionError(Option<KeyStatus>),
}

/// The wall clock in Unix milliseconds: the development stand-in for SEAM-06 trusted time.
pub(crate) fn wall_clock_ms() -> Result<i64, String> {
    #[allow(
        clippy::disallowed_methods,
        reason = "WP-D3-14 slice 1 stand-in: the colocated development KMS has no SEAM-06 time source yet; the interval is labelled a stand-in"
    )]
    let now = std::time::SystemTime::now();
    let d = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the wall clock is before 1970".to_owned())?;
    i64::try_from(d.as_millis()).map_err(|_| "the wall clock is out of range".to_owned())
}

/// The revocation feed client's clock (`FeedClientConfig::now_ms`, SEAM-13 §3.16 rule 3 on `QualifiedNow.upper`): the
/// upper edge of [`qualified_now`]'s stand-in interval. A clock that cannot be read gives 0, so every feed message is
/// then future-dated and refused (fail closed), never accepted.
pub(crate) fn feed_clock_ms() -> u64 {
    wall_clock_ms()
        .ok()
        .and_then(|ms| u64::try_from(ms.saturating_add(CLOCK_UNCERTAINTY_MS)).ok())
        .unwrap_or(0)
}

/// The time of `backup restore`'s entries: the same wall-clock stand-in as a session's, labelled with the all-ones
/// node, since a restore has no requesting node. Used only to expire, never to extend.
pub(crate) fn restore_now() -> Result<QualifiedNow, String> {
    qualified_now(NodeId::from_bytes([0xff; 16]).map_err(|e| format!("node: {e:?}"))?)
}

pub(crate) fn qualified_now(node: NodeId) -> Result<QualifiedNow, String> {
    let ms = wall_clock_ms()?;
    QualifiedNow::new(
        UnixMillis::from_millis(ms.saturating_sub(CLOCK_UNCERTAINTY_MS)),
        UnixMillis::from_millis(ms.saturating_add(CLOCK_UNCERTAINTY_MS)),
        TimePolicyGeneration::new(1).ok_or("time policy generation")?,
        TimeEvidenceId::new(1).ok_or("time evidence")?,
        node,
    )
    .map_err(|e| format!("time interval: {e:?}"))
}

/// 16 random, non-zero bytes (a lease ID; stand-in for the kernel allocation route of SEAM-22 OD-KMS-27).
fn random16() -> Result<[u8; 16], String> {
    let rng = SystemRandom::new();
    loop {
        let mut b = [0u8; 16];
        rng.fill(&mut b)
            .map_err(|_| "system random failed".to_owned())?;
        if b != [0u8; 16] {
            return Ok(b);
        }
    }
}

/// The refusal's `ErrorStatus` code (SEAM-15 §6 → SEAM-20 §3.6). Only registered codes can be sent: the KEY domain
/// `0x0F` fragment (`schemas/errors/key.v1.toml`) is not registered yet, so a `KEY_*` code has no wire value. Until it
/// is, a status whose SEAM-15 §6 code is registered sends it; a concealed `permission_denied` status sends
/// `ERR_CONCEALED_DENIED` (same kind and retry class); `PROTOCOL_VIOLATION` sends `ERR_MALFORMED_MESSAGE`; every
/// other status sends `ERR_UNKNOWN_CODE` (internal, no retry: fail closed), and the `KeyStatus` names the refusal.
fn error_code(status: KeyStatus, detail: Option<DenyDetail>) -> ErrorCode {
    match (status, detail) {
        (KeyStatus::DeniedAdmission, Some(d)) if d.row == DenyRow::AdmissionFloor => {
            id::ID_ADMISSION_REVOKED
        }
        (KeyStatus::DeniedAdmission, _) => id::ID_ADMISSION_EXPIRED,
        (KeyStatus::Unavailable, Some(d)) if d.code == Some("TEL_AUDIT_RESERVE_FULL") => {
            tel::TEL_AUDIT_RESERVE_FULL
        }
        (KeyStatus::DeniedRole | KeyStatus::NamespaceMismatch, _) => err::ERR_CONCEALED_DENIED,
        (KeyStatus::ProtocolViolation, _) => err::ERR_MALFORMED_MESSAGE,
        _ => err::ERR_UNKNOWN_CODE,
    }
}

/// A refusal `RESPONSE` body: the status and, as SEAM-15 OD-KEY-20 (a) requires, its `ErrorStatus`.
pub(crate) fn refusal(status: KeyStatus, detail: Option<DenyDetail>) -> wire::Response {
    let e = NvStxError::builder(error_code(status, detail))
        .origin(ORIGIN)
        .build();
    wire::Response {
        status: u32::from(status.code()),
        error: Some(e.to_status().into()),
        body: None,
    }
}

/// What reading one frame gave.
// Decoded once per frame and consumed at once (as `nv_stx_kms_proto::messages::Message` itself); boxing would only add
// an allocation per frame.
#[allow(clippy::large_enum_variant)]
enum Inbound {
    Frame(FrameHeader, Message, Vec<u8>),
    /// The client closed at a frame boundary.
    Closed,
}

/// Why a frame could not be read.
enum ReadError {
    /// The codec refused it: answered with its `SESSION_ERROR` (none for a bad magic).
    Frame(FrameError),
    /// The stream failed or ended inside a frame.
    Io(String),
}

/// Reads one frame: the 24-byte header is checked before the body is allocated (`max_body` is the session's).
fn read_frame(r: &mut impl Read, max_body: u32) -> Result<Inbound, ReadError> {
    let mut head = [0u8; HEADER_LEN];
    loop {
        match r.read(&mut head[..1]) {
            Ok(0) => return Ok(Inbound::Closed),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // a client that drops the socket without close_notify between frames
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Inbound::Closed),
            Err(e) => return Err(ReadError::Io(format!("read: {e}"))),
        }
    }
    let rest = head
        .get_mut(1..)
        .ok_or(ReadError::Io("header".to_owned()))?;
    r.read_exact(rest)
        .map_err(|e| ReadError::Io(format!("read header: {e}")))?;
    let header = FrameHeader::decode(&head, max_body).map_err(ReadError::Frame)?;
    let len =
        usize::try_from(header.body_len).map_err(|_| ReadError::Io("body length".to_owned()))?;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)
        .map_err(|e| ReadError::Io(format!("read body: {e}")))?;
    let msg = frame::decode_body(&header, &body).map_err(ReadError::Frame)?;
    Ok(Inbound::Frame(header, msg, body))
}

fn send(w: &mut impl Write, stream_id: u64, msg: &Message, max_body: u32) -> Result<(), String> {
    let f = encode_frame(stream_id, msg, max_body).map_err(|e| format!("encode: {e}"))?;
    w.write_all(f.wire())
        .and_then(|()| w.flush())
        .map_err(|e| format!("write: {e}"))
}

/// The session as admitted by `HELLO`.
struct Admitted {
    /// The session scope as the client sent it (every request repeats it).
    scope: Option<wire::SessionScope>,
    role: KmsClientRole,
    instance_generation: InstanceGeneration,
    node: NodeId,
    instance: InstanceId,
    /// The verified decision's admission ID, the role it admits and its `not_after_ms`.
    admission: AdmissionId,
    admitted_role: ServiceRole,
    admission_expires: UnixMillis,
    report: KeyTransportReport,
    max_body: u32,
}

/// The `KeyTransportReport` v2 of this session as the server observed it (SEAM-15 INV-KEY-20, INV-KEY-39).
fn transport_report(
    authority: KeyAuthorityId,
    neg: &NegotiatedSecurity,
    separation: Separation,
) -> Result<KeyTransportReport, String> {
    let client_auth_alg = match neg.peer_auth_alg {
        PeerAuthAlg::EcdsaP256 => SIG_ECDSA_P256,
        PeerAuthAlg::EcdsaP384 => SIG_ECDSA_P384,
        _ => return Err("the client certificate key is not ECDSA P-256 or P-384".to_owned()),
    };
    // SEAM-15 INV-KEY-39: the observed values, the colocated custody and its development boundary
    KeyTransportReport::new(KeyTransportReportParts {
        authority,
        profile: session_profile()?,
        transport: TransportKind::LocalUds,
        tls_version: neg.tls_version,
        cipher_suite: neg.cipher_suite,
        kx_group: neg.kx_group,
        kx_class: if neg.pq_key_establishment {
            KxClass::HybridPq
        } else {
            KxClass::Classical
        },
        server_auth_alg: SIG_ECDSA_P256,
        client_auth_alg,
        auth_class: AuthClass::Classical,
        resumed: neg.resumed,
        fresh_kx_on_resumption: false,
        custody: ProfileRef {
            id: CUSTODY_DEV
                .parse()
                .map_err(|e| format!("profile {CUSTODY_DEV}: {e:?}"))?,
            version: 1,
        },
        downstream_hops: Vec::new(),
        development_boundary: true,
        separation: Some(separation),
    })
    .map_err(|e| format!("transport report refused: {e:?}"))
}

struct Session<'a> {
    auth: &'a Authority,
    admission: &'a Admission,
    neg: NegotiatedSecurity,
    /// SHA-256 of the SPKI of this TLS session's client leaf (computed from the handshake, never sent by the client).
    client_spki_sha256: [u8; 32],
}

impl Session<'_> {
    /// `HELLO` → `HELLO_ACK`, or the `SESSION_ERROR` status. The codec already checked every field's bounds.
    fn hello(&self, hello: &wire::Hello) -> Result<(wire::HelloAck, Admitted), KeyStatus> {
        // SEAM-22 INV-KMS-27: the colocated development KMS serves development nodes only
        if hello.node_mode != NODE_MODE_DEVELOPMENT {
            tracing::warn!(
                node_mode = hello.node_mode,
                "HELLO refused: not a development node"
            );
            return Err(KeyStatus::DevelopmentModeConflict);
        }
        let role = u8::try_from(hello.role)
            .ok()
            .and_then(KmsClientRole::from_code)
            .ok_or(KeyStatus::ProtocolViolation)?;
        let instance_generation = InstanceGeneration::new(hello.instance_generation)
            .ok_or(KeyStatus::ProtocolViolation)?;
        let id16 = |b: &[u8]| <[u8; 16]>::try_from(b).ok();
        let node = id16(&hello.node_id)
            .and_then(|b| NodeId::from_bytes(b).ok())
            .ok_or(KeyStatus::ProtocolViolation)?;
        let instance = id16(&hello.instance_id)
            .and_then(|b| InstanceId::from_bytes(b).ok())
            .ok_or(KeyStatus::ProtocolViolation)?;
        let at = qualified_now(node).map_err(|e| {
            tracing::error!(error = %e, "HELLO refused: no time");
            KeyStatus::KeyUnavailable
        })?;
        let now_ms = u64::try_from(at.upper().as_millis()).map_err(|_| {
            tracing::error!("HELLO refused: the time is before 1970");
            KeyStatus::KeyUnavailable
        })?;
        // SEAM-22 INV-KMS-39: the admission result is verified as a service decision bound to this session's client
        // leaf (also SEAM-13 INV-ID-08), before any state is read; a refusal says DENIED_ADMISSION and nothing more
        let verified = client_admission::verify(
            self.admission,
            &Presented {
                decision: &hello.admission_result,
                client_spki_sha256: self.client_spki_sha256,
                role,
                node,
                now_ms,
            },
        )
        .map_err(|why| {
            tracing::warn!(refusal = ?why, "HELLO refused: the admission result is not a current decision");
            KeyStatus::DeniedAdmission
        })?;
        let admission_expires =
            UnixMillis::from_millis(i64::try_from(verified.not_after_ms).unwrap_or(i64::MAX));
        // the session must also name a node and instance the store assigns to its namespace, as storage
        let Some(scope) = hello
            .scope
            .as_ref()
            .and_then(|s| s.namespace_scope().ok().flatten())
        else {
            tracing::warn!("HELLO refused: the development KMS serves namespace sessions only");
            return Err(KeyStatus::DeniedAdmission);
        };
        let applied = *self.auth.applied.lock().map_err(|_| {
            tracing::error!("HELLO refused: the entry lock is poisoned");
            KeyStatus::KeyUnavailable
        })?;
        let store = self.auth.store().map_err(|e| {
            tracing::error!(error = e, "HELLO refused: no store");
            KeyStatus::KeyUnavailable
        })?;
        let view = store
            .view(self.auth.view_ctx(applied, at))
            .map_err(|e| {
                tracing::error!(code = e.code().unwrap_or("-"), error = %e, "HELLO refused: no store view");
                KeyStatus::KeyUnavailable
            })?;
        let recipient = Recipient {
            node_id: node,
            admitted_role: verified.role,
            role,
            instance_id: instance,
            instance_generation,
            admission_id: verified.admission,
            client_spki_sha256: self.client_spki_sha256,
        };
        let assigned = view.instance_assigned(&scope, &recipient);
        let revocation_seq = view.revocation_seq();
        // SEAM-22 INV-KMS-05: a read that faulted never admits (the member is quarantined)
        if let Some(fault) = view.fault() {
            tracing::error!(code = fault.code().unwrap_or("-"), error = %fault, "HELLO refused: a store read failed");
            return Err(KeyStatus::KeyUnavailable);
        }
        drop(view);
        if !assigned {
            tracing::warn!(
                "HELLO refused: the node and instance are not assigned to the namespace"
            );
            return Err(KeyStatus::DeniedAdmission);
        }
        let authority = self.auth.authority_id();
        let report = transport_report(authority, &self.neg, self.auth.separation).map_err(|e| {
            tracing::error!(error = %e, "HELLO refused: no transport report");
            KeyStatus::TransportProfileMismatch
        })?;
        let stamp = AuthorityStamp::new(self.auth.term, applied, self.auth.member);
        // No revocation item log is kept yet, so a client behind (or ahead of) the sequence resyncs
        let resync = hello.last_revocation_seq != revocation_seq.0;
        let ack = wire::HelloAck {
            version: Some(ProtocolVersion::CURRENT),
            accepted_features: 0,
            authority_id: authority.as_bytes().to_vec(),
            stamp: Some(wire::AuthorityStamp::from_typed(&stamp)),
            transport: Some(wire::TransportReport {
                report: report.to_cbe_vec(),
            }),
            custody_profile: Some(wire::ProfileRef::from_typed(report.custody())),
            limits: Some(LIMITS),
            revocation_seq: revocation_seq.0,
            catch_up: Vec::new(),
            resync,
            server_time_unix_ms: wall_clock_ms()
                .ok()
                .and_then(|t| u64::try_from(t).ok())
                .unwrap_or(0),
        };
        let admitted = Admitted {
            scope: hello.scope.clone(),
            role,
            instance_generation,
            node,
            instance,
            admission: verified.admission,
            admitted_role: verified.role,
            admission_expires,
            report,
            max_body: hello.max_body.min(LIMITS.max_body),
        };
        tracing::info!(
            admission = %verified.admission,
            admission_generation = verified.generation.get(),
            admitted_role = ?verified.role,
            "HELLO admitted on a verified service decision"
        );
        Ok((ack, admitted))
    }

    /// One `AcquireLease`: the decision over the store's view, as a `RESPONSE` body.
    fn acquire(&self, a: &Admitted, req: &wire::Request, body: &[u8]) -> wire::Response {
        match self.decide(a, req, body) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "AcquireLease answered KEY_UNAVAILABLE");
                refusal(KeyStatus::KeyUnavailable, None)
            }
        }
    }

    fn decide(
        &self,
        a: &Admitted,
        req: &wire::Request,
        body: &[u8],
    ) -> Result<wire::Response, String> {
        // a request names the session's own scope (SEAM-15 §3.12.1); the codec tied the key domain to it
        if req.scope != a.scope {
            return Ok(refusal(KeyStatus::NamespaceMismatch, None));
        }
        let Some(wire::request::Body::AcquireLease(acq)) = &req.body else {
            return Ok(refusal(KeyStatus::ProtocolViolation, None));
        };
        let domain = acq.domain().map_err(|e| format!("domain: {e}"))?;
        let selector = acq.selector().map_err(|e| format!("selector: {e}"))?;
        let ops = u16::try_from(acq.ops)
            .ok()
            .and_then(KeyOps::from_bits)
            .ok_or("ops")?;
        let mode = u8::try_from(acq.mode)
            .ok()
            .and_then(ReleaseMode::from_code)
            .ok_or("mode")?;
        let request_id = <[u8; 16]>::try_from(req.request_id.as_slice())
            .ok()
            .and_then(|b| KeyRequestId::from_bytes(b).ok())
            .ok_or("request_id")?;
        let scope: NamespaceScope = *domain.scope();
        let at = qualified_now(a.node)?;
        let until = at
            .upper()
            .checked_add_ms(DEV_FACTS_MS)
            .ok_or("development horizon out of range")?;
        let session = SessionFacts {
            recipient: Recipient {
                node_id: a.node,
                admitted_role: a.admitted_role,
                role: a.role,
                instance_id: a.instance,
                instance_generation: a.instance_generation,
                admission_id: a.admission,
                client_spki_sha256: self.client_spki_sha256,
            },
            // SEAM-13 INV-ID-09: the verified decision's not_after_ms; decide_lease refuses once it is possibly reached
            // and never grants past it
            admission_expires: a.admission_expires,
            evidence_expires: until,
            admission_feed_generation: 1,
            scope,
            transport: a.report.clone(),
        };
        let body_digest: [u8; 32] = digest(&SHA256, body)
            .as_ref()
            .try_into()
            .map_err(|_| "digest length")?;
        let lease_id = LeaseId::from_bytes(random16()?).map_err(|e| format!("lease id: {e:?}"))?;
        let proposal = LeaseProposal {
            request_id,
            body_digest,
            lease_id,
            session,
            kind: LeaseKind::Acquire,
            domain,
            selector,
            ops,
            mode,
            requested_ttl_ms: acq.requested_ttl_ms,
            leader_received_at: at,
        };
        // one entry at a time, one above the last applied (module docs "Entries")
        let mut applied = self
            .auth
            .applied
            .lock()
            .map_err(|_| "the entry lock is poisoned")?;
        let index = applied.checked_add(1).ok_or("entry index overflow")?;
        let ctx = self.auth.view_ctx(index, at);
        let store = self.auth.store()?;
        let view = store.view(ctx).map_err(|e| format!("store view: {e}"))?;
        // SEAM-22 INV-KMS-05: the answer is the pure decision over the persisted state at this entry (a revocation
        // committed at an earlier entry is read here, INV-KMS-06), and a grant exists only once its record commits
        match decide_lease(&view, &proposal) {
            LeaseDecision::Granted {
                record,
                renew_after_ms,
            } => {
                let version_state = view
                    .version(&scope, *record.key.key_id(), record.key.version())
                    .map(|v| v.state);
                if let Some(fault) = view.fault() {
                    return Err(format!("store read: {fault}"));
                }
                drop(view);
                let grant = lease_grant(version_state, &record, renew_after_ms)?;
                if let Err(e) = store.record_lease(&ctx.entry, &record) {
                    drop(applied);
                    let status = e.key_status().unwrap_or(KeyStatus::KeyUnavailable);
                    tracing::error!(
                        code = e.code().unwrap_or("-"),
                        error = %e,
                        status = status.name(),
                        "AcquireLease refused: the lease record did not commit"
                    );
                    return Ok(refusal(status, None));
                }
                *applied = index;
                drop(applied);
                tracing::info!(
                    key_version = grant_version(&grant),
                    ttl_ms = grant.ttl_ms,
                    entry = index,
                    "AcquireLease granted (decision only, no material)"
                );
                Ok(wire::Response {
                    status: u32::from(KeyStatus::Ok.code()),
                    error: None,
                    body: Some(wire::response::Body::LeaseGrant(grant)),
                })
            }
            LeaseDecision::Denied(status, detail) => {
                if let Some(fault) = view.fault() {
                    tracing::error!(code = fault.code().unwrap_or("-"), error = %fault, "a store read failed");
                }
                drop(view);
                drop(applied);
                tracing::info!(status = status.name(), row = ?detail.row, "AcquireLease refused");
                Ok(refusal(status, Some(detail)))
            }
            other => Err(format!("an Acquire decided as {other:?}")),
        }
    }
}

fn grant_version(g: &wire::LeaseGrant) -> u64 {
    g.key_ref().map_or(0, |k| k.version().get())
}

/// The wire `LeaseGrant` of a granted record, given the state of its version in the same view. No material: the
/// grant is pool mode (module docs).
fn lease_grant(
    version_state: Option<KeyVersionState>,
    record: &LeaseRecord,
    renew_after_ms: u32,
) -> Result<wire::LeaseGrant, String> {
    let version_state = match version_state {
        Some(KeyVersionState::Active) => VERSION_STATE_ACTIVE,
        Some(KeyVersionState::DecryptOnly) => VERSION_STATE_DECRYPT_ONLY,
        other => return Err(format!("a grant on a version in state {other:?}")),
    };
    // stand-in: no durable K1 record exists; the reference is the entry's K1 audit index
    let mut audit_ref = [0u8; 16];
    audit_ref
        .get_mut(8..)
        .ok_or("audit ref")?
        .copy_from_slice(&record.audit.0.to_be_bytes());
    let r = &record.recipient;
    Ok(wire::LeaseGrant {
        lease_id: record.lease_id.as_bytes().to_vec(),
        key: record.key.to_bytes().to_vec(),
        ops: u32::from(record.ops.bits()),
        mode: u32::from(record.mode.code()),
        recipient: Some(wire::Recipient {
            node_id: r.node_id.as_bytes().to_vec(),
            role: u32::from(r.role.code()),
            instance_id: r.instance_id.as_bytes().to_vec(),
            instance_generation: r.instance_generation.get(),
            admission_id: r.admission_id.as_bytes().to_vec(),
            client_spki_sha256: r.client_spki_sha256.to_vec(),
        }),
        ttl_ms: record.ttl_ms,
        renew_after_ms,
        confirm_within_ms: 0,
        max_wraps: 0,
        stamp: Some(wire::AuthorityStamp::from_typed(&record.issued)),
        policy_generation: record.policy_generation.get(),
        revocation_seq: record.revocation_seq_at_issue.0,
        version_state,
        // decision only: no key material is generated or released, so the frame carries no SECRET_BODY
        material: None,
        audit_ref: audit_ref.to_vec(),
    })
}

/// Sends a `SESSION_ERROR` with `status` and closes.
fn session_error(
    tls: &mut StreamOwned<ServerConnection, UnixStream>,
    status: KeyStatus,
    max_body: u32,
) -> Ended {
    session_error_with(tls, status, "", max_body)
}

/// [`session_error`] with a `detail` (at most 256 bytes, never secret).
fn session_error_with(
    tls: &mut StreamOwned<ServerConnection, UnixStream>,
    status: KeyStatus,
    detail: &str,
    max_body: u32,
) -> Ended {
    let msg = Message::SessionError(wire::SessionError {
        status: u32::from(status.code()),
        detail: detail.to_owned(),
    });
    if let Err(e) = send(tls, 0, &msg, max_body) {
        tracing::warn!(error = %e, "SESSION_ERROR could not be sent");
    }
    close(tls);
    Ended::SessionError(Some(status))
}

fn close(tls: &mut StreamOwned<ServerConnection, UnixStream>) {
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

type ServerTls = StreamOwned<ServerConnection, UnixStream>;

/// The `kms-mtls-v1` handshake every session starts with, sealed or not, and the negotiated-security check before any
/// frame is read.
fn handshake(
    cfg: Arc<ServerConfig>,
    sock: UnixStream,
) -> Result<(ServerTls, NegotiatedSecurity), String> {
    sock.set_read_timeout(Some(SESSION_IO_TIMEOUT))
        .and_then(|()| sock.set_write_timeout(Some(SESSION_IO_TIMEOUT)))
        .map_err(|e| format!("socket timeouts: {e}"))?;
    let conn = ServerConnection::new(cfg).map_err(|e| format!("TLS server: {e:?}"))?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("TLS handshake: {e}"))?;
    }
    // SEAM-15 INV-KEY-15: the version, group and suite are checked before the first frame is read
    match verify_negotiated(&tls.conn, TlsProfile::KmsMtlsV1) {
        Ok(n) => Ok((tls, n)),
        Err(e) => {
            close(&mut tls);
            Err(format!("negotiated security refused: {e:?}"))
        }
    }
}

/// The `SessionError.detail` of a sealed member's refusal (never secret).
pub(crate) const SEALED_DETAIL: &str = "sealed";

/// Serves one admitted connection while the authority is sealed ([`crate::serve`] "Sealed start"): the handshake as
/// [`run`], then the first frame. `HELLO` and a `REQUEST` (`AcquireLease`) are key operations, refused with
/// `KEY_UNAVAILABLE` (detail [`SEALED_DETAIL`]) and a log line that says sealed; any other frame is a protocol
/// violation. Nothing of the state is read: a sealed member holds no store.
pub(crate) fn run_sealed(cfg: Arc<ServerConfig>, sock: UnixStream) -> Result<Ended, String> {
    let (mut tls, _neg) = handshake(cfg, sock)?;
    let max_body = DEFAULT_MAX_BODY;
    match read_frame(&mut tls, max_body) {
        Ok(Inbound::Closed) => Ok(Ended::Closed { requests: 0 }),
        Ok(Inbound::Frame(_, Message::Hello(_) | Message::Request(_), _)) => {
            // SEAM-22 INV-KMS-14: a sealed member serves no key operation until k officer shares unseal it; its
            // READY=1 means bound, never unsealed
            tracing::warn!(
                status = "KEY_UNAVAILABLE",
                "kms.local: the authority is sealed; key operation refused"
            );
            Ok(session_error_with(
                &mut tls,
                KeyStatus::KeyUnavailable,
                SEALED_DETAIL,
                max_body,
            ))
        }
        Ok(Inbound::Frame(..)) => Ok(session_error(
            &mut tls,
            KeyStatus::ProtocolViolation,
            max_body,
        )),
        Err(e) => refused_frame(&mut tls, e, max_body),
    }
}

/// Serves one admitted connection to its end (module docs). `Err` is a session that failed before or outside the
/// frame protocol (handshake, negotiated security, I/O): it is closed, never answered.
pub(crate) fn run(
    auth: &Authority,
    admission: &Admission,
    cfg: Arc<ServerConfig>,
    sock: UnixStream,
) -> Result<Ended, String> {
    let (mut tls, neg) = handshake(cfg, sock)?;
    // SEAM-13 INV-ID-08: the key the admission decision must bind is the one this handshake proved
    let client_spki_sha256 = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|leaf| leaf_spki_sha256(leaf.as_ref()))
        .ok_or("the client presented no readable leaf")?;
    let s = Session {
        auth,
        admission,
        neg,
        client_spki_sha256,
    };
    let mut max_body = DEFAULT_MAX_BODY;
    let admitted = match read_frame(&mut tls, max_body) {
        Ok(Inbound::Closed) => return Ok(Ended::Closed { requests: 0 }),
        Ok(Inbound::Frame(_, Message::Hello(h), _)) => match s.hello(&h) {
            Ok((ack, admitted)) => {
                send(&mut tls, 0, &Message::HelloAck(ack), max_body)?;
                admitted
            }
            Err(status) => return Ok(session_error(&mut tls, status, max_body)),
        },
        Ok(Inbound::Frame(..)) => {
            return Ok(session_error(
                &mut tls,
                KeyStatus::ProtocolViolation,
                max_body,
            ));
        }
        Err(e) => return refused_frame(&mut tls, e, max_body),
    };
    max_body = admitted.max_body;
    let mut requests = 0u32;
    let mut last_stream = 0u64;
    loop {
        match read_frame(&mut tls, max_body) {
            Ok(Inbound::Closed) => {
                close(&mut tls);
                return Ok(Ended::Closed { requests });
            }
            // each request opens a new, higher odd stream (the codec checked it is odd)
            Ok(Inbound::Frame(h, Message::Request(req), body)) if h.stream_id > last_stream => {
                last_stream = h.stream_id;
                let resp = s.acquire(&admitted, &req, &body);
                send(&mut tls, h.stream_id, &Message::Response(resp), max_body)?;
                requests = requests.saturating_add(1);
            }
            Ok(Inbound::Frame(..)) => {
                return Ok(session_error(
                    &mut tls,
                    KeyStatus::ProtocolViolation,
                    max_body,
                ));
            }
            Err(e) => return refused_frame(&mut tls, e, max_body),
        }
    }
}

/// A frame the codec refused: its `SESSION_ERROR` (none for a bad magic), then close. A stream failure is `Err`.
fn refused_frame(
    tls: &mut StreamOwned<ServerConnection, UnixStream>,
    e: ReadError,
    max_body: u32,
) -> Result<Ended, String> {
    match e {
        ReadError::Io(e) => Err(e),
        ReadError::Frame(f) => {
            tracing::warn!(refusal = %f, "frame refused");
            Ok(match f.key_status() {
                Some(status) => session_error(tls, status, max_body),
                None => {
                    close(tls);
                    Ended::SessionError(None)
                }
            })
        }
    }
}
