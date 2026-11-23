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
//! 4. (WP-M0-20 task 4c slice 2a) `REQUEST` `IssueDekBatch` → the same decision for a `DekBatch` proposal (SEAM-22
//!    §3.10 "Pool batches"): decided first with no key operation, then the batch is generated and wrapped through
//!    CP-022 under the exact current version (`aes256-kwp-ctx-v1`, the KEK opened from its `Software` form under the
//!    namespace's NRK), decided again with its `wrapped_digest`, its pool lease recorded, and only then sent: a
//!    `LeaseGrant` whose material is the `DekBatch`, in a `SECRET_BODY` frame;
//! 5. `REQUEST` `UnwrapDeks` → the whole-entry rows and per-item checks of SEAM-22 §3.10 "Remote unwrap"; each granted
//!    item is unwrapped through CP-022 under the KMS's own version record and derived `WrapContext v1`, and the answer
//!    carries one DEK or status per item (`SECRET_BODY` when a DEK is carried). Nothing is written for it.
//! 6. (S4.3) `REQUEST` `RewrapEnvelopes` → the whole-entry rows and per-item checks of SEAM-22 §3.10 "Same-profile
//!    rewrap"; each granted item's DEK is moved through CP-022 from its `DecryptOnly` source version to the `Active`
//!    target under the KMS's own version records and the two derived `WrapContext v1`, inside one custody call, and the
//!    answer carries one new WRAPPED_DEK value or status per item (never `SECRET_BODY`: no DEK leaves the KMS). Nothing
//!    is written for it.
//!
//! **Material.** An `AcquireLease` grant carries none, except in mode 1 (`leased-working-key`, S4.12b C2b-1; S4.15
//! `metadata-value` too): the version's working key, unwrapped through CP-022 under its domain's KEK before the lease
//! record commits. The first `fingerprint` lease of a namespace (S4.9 slice 1; q134: no operator step) creates that
//! key: `StoreView::first_use_fingerprint` offers it, the decision sees it through `WithFirstUseFingerprint`, and its
//! KEK and working key are generated through CP-022 inside the transaction that records the lease
//! (`Store::record_first_use_fingerprint_lease`); a concurrent first use that lost is decided again as an ordinary
//! lease. Pool DEKs
//! leave only as above; every DEK the server holds sits in a locked slot until it is copied into a wiped frame buffer.
//! Nothing is committed through consensus and no K1 audit record is written: `audit_ref` names the entry's audit
//! index.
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
use nv_stx_kms_core::custody::working_key_wrap_context;
use nv_stx_kms_core::policy::{
    AuditIndex, AuditReserveTier, DenyDetail, DenyRow, KeyVersionState, LeaseDecision, LeaseKind,
    LeaseProposal, LeaseRecord, Recipient, RewrapGrant, RewrapItem, SessionFacts, StateView,
    UnwrapItem, decide_lease,
};
use nv_stx_kms_core::seal::unseal::UnsealedStore;
use nv_stx_kms_core::state::records::{KeyClass, KeyMaterialRef, NamespaceKeyDomainRecord};
use nv_stx_kms_core::state::store::{
    NO_FIRST_KEY, NamespaceRoots, StoreView, WithFirstUseBep, WithFirstUseFingerprint,
};
use nv_stx_kms_core::state::{EntryContext, Store, StoreError, ViewContext};
use nv_stx_kms_proto::envelope::WrappedDek;
use nv_stx_kms_proto::frame::{
    self, DEFAULT_MAX_BODY, FrameError, FrameHeader, HEADER_LEN, encode_frame,
};
use nv_stx_kms_proto::keyref::{KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::{
    AuthClass, AuthorityStamp, KeySelector, KeyTransportReport, KeyTransportReportParts, KxClass,
    Separation, TransportKind,
};
use nv_stx_kms_proto::messages::{
    self as wire, MATERIAL_CHANNEL_ONLY, MAX_BATCH_HARD, MAX_UNWRAP_BATCH_HARD, Message,
    NODE_MODE_DEVELOPMENT, ProtocolVersion, VERSION_STATE_ACTIVE, VERSION_STATE_DECRYPT_ONLY,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_kms_proto::wrap_context::{WrapAlg, WrapContext, WrapContextFields};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::canon::Cbe;
use nv_stx_types::generation::{InstanceGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    AdmissionId, InstanceId, KeyAuthorityId, KeyId, KeyRequestId, KmsMemberId, LeaseId, NodeId,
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
/// are served one at a time; `IssueDekBatch` and `UnwrapDeks` up to the hard limits (the policy's `pool.max_batch`
/// may refuse a smaller batch); the lease TTL is the development policy's.
const LIMITS: wire::Limits = wire::Limits {
    max_inflight: 1,
    max_batch: MAX_BATCH_HARD,
    max_unwrap_batch: MAX_UNWRAP_BATCH_HARD,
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
    /// CP-022 custody calls: a rotation's KEK generation ([`crate::admin`]) and the pool DEK issue and unwrap, which
    /// open a version's KEK under it for the call.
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

    /// One request (`AcquireLease`, `IssueDekBatch`, `UnwrapDeks` or `RewrapEnvelopes`): the decision over the store's
    /// view, as a `RESPONSE` body.
    fn answer(&self, a: &Admitted, req: &wire::Request, body: &[u8]) -> wire::Response {
        // a request names the session's own scope (SEAM-15 §3.12.1); the codec tied the key domain to it
        if req.scope != a.scope {
            return refusal(KeyStatus::NamespaceMismatch, None);
        }
        let (method, r) = match &req.body {
            Some(wire::request::Body::AcquireLease(acq)) => {
                ("AcquireLease", self.decide(a, req, acq, body))
            }
            Some(wire::request::Body::IssueDekBatch(b)) => {
                ("IssueDekBatch", self.issue_dek_batch(a, req, b))
            }
            Some(wire::request::Body::UnwrapDeks(u)) => ("UnwrapDeks", self.unwrap_deks(a, req, u)),
            Some(wire::request::Body::RewrapEnvelopes(r)) => {
                ("RewrapEnvelopes", self.rewrap_envelopes(a, req, r))
            }
            None => return refusal(KeyStatus::ProtocolViolation, None),
        };
        match r {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(method, error = %e, "request answered KEY_UNAVAILABLE");
                refusal(KeyStatus::KeyUnavailable, None)
            }
        }
    }

    /// The session facts of a request on this session (SEAM-22 §3.10 `SessionFacts`).
    fn facts(
        &self,
        a: &Admitted,
        scope: NamespaceScope,
        at: &QualifiedNow,
    ) -> Result<SessionFacts, String> {
        let until = at
            .upper()
            .checked_add_ms(DEV_FACTS_MS)
            .ok_or("development horizon out of range")?;
        Ok(SessionFacts {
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
        })
    }

    fn decide(
        &self,
        a: &Admitted,
        req: &wire::Request,
        acq: &wire::AcquireLease,
        body: &[u8],
    ) -> Result<wire::Response, String> {
        self.decide_acquire(a, req, acq, body, true)
    }

    /// One `AcquireLease`; with `first_use`, the lease may create its namespace's `fingerprint` key (module docs
    /// "Material"). A first use that lost a race is decided once more with `first_use` false, as an ordinary lease.
    fn decide_acquire(
        &self,
        a: &Admitted,
        req: &wire::Request,
        acq: &wire::AcquireLease,
        body: &[u8],
        first_use: bool,
    ) -> Result<wire::Response, String> {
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
        let request_id = request_id(req)?;
        let scope: NamespaceScope = *domain.scope();
        let at = qualified_now(a.node)?;
        let session = self.facts(a, scope, &at)?;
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
        let store_view = store.view(ctx).map_err(|e| format!("store view: {e}"))?;
        // S4.9 slice 1 (SEAM-22 FirstUse-Fingerprint, nv-stx7 ruling (ii)): the namespace's fingerprint key is created
        // at its first CurrentForWrite lease, only for the session's own namespace; the decision sees it pending, and
        // it is written only with the lease record the grant commits, after every rule is checked again there
        let session_scope = a
            .scope
            .as_ref()
            .and_then(|s| s.namespace_scope().ok().flatten());
        let first = if first_use {
            session_scope.and_then(|s| store_view.first_use_fingerprint(&s, &domain, selector, ops))
        } else {
            None
        };
        let view = WithFirstUseFingerprint::new(&store_view, first.as_ref());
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
                // per SEAM-15 mode 1: the working key is unwrapped before the lease record commits, so a grant never
                // exists without its material and no material leaves without a committed grant (a first-use key is
                // generated inside the transaction that records the lease, below)
                let material = if record.mode == ReleaseMode::LeasedWorkingKey && first.is_none() {
                    match self.working_key(&store_view, &record.key) {
                        Ok(m) => Some(m),
                        Err(status) => {
                            drop(store_view);
                            drop(applied);
                            tracing::warn!(
                                status = status.name(),
                                "AcquireLease refused: custody could not release the working key"
                            );
                            return Ok(refusal(status, None));
                        }
                    }
                } else {
                    None
                };
                if let Some(fault) = store_view.fault() {
                    return Err(format!("store read: {fault}"));
                }
                drop(store_view);
                let mut grant = lease_grant(version_state, &record, renew_after_ms)?;
                let committed = match &first {
                    None => store.record_lease(&ctx.entry, &record).map(|()| None),
                    Some(f) => {
                        let made = core::cell::RefCell::new(None);
                        let rule =
                            |d: &NamespaceKeyDomainRecord, kek: &KeyRef, working: &KeyRef| {
                                let (keys, slot) =
                                    pool::first_fingerprint(&self.auth.roots, d, kek, working)?;
                                *made.borrow_mut() = Some(slot);
                                Some(keys)
                            };
                        store
                            .record_first_use_fingerprint_lease(&ctx.entry, &record, f, &rule)
                            .map(|()| made.into_inner())
                    }
                };
                let first_key = match committed {
                    Ok(slot) => slot,
                    // a concurrent first use committed version 1 first: this request is an ordinary lease on it
                    Err(StoreError::Conflict(why)) if first.is_some() => {
                        drop(store);
                        drop(applied);
                        tracing::info!(
                            why,
                            "AcquireLease: the fingerprint key was created meanwhile; deciding again as an ordinary lease"
                        );
                        return self.decide_acquire(a, req, acq, body, false);
                    }
                    Err(e) => {
                        drop(applied);
                        let status = e.key_status().unwrap_or(KeyStatus::KeyUnavailable);
                        // NO_FIRST_KEY and a namespace without a key domain are ERR_UNSUPPORTED here; the client sees
                        // KEY_UNAVAILABLE (storage: ERR_DEPENDENCY_UNAVAILABLE before any byte)
                        let unsupported = matches!(e, StoreError::Unsupported(_));
                        tracing::error!(
                            code = e.code().unwrap_or(if unsupported { "ERR_UNSUPPORTED" } else { "-" }),
                            no_first_key = matches!(e, StoreError::Unsupported(NO_FIRST_KEY)),
                            error = %e,
                            status = status.name(),
                            "AcquireLease refused: the lease record did not commit"
                        );
                        return Ok(refusal(status, None));
                    }
                };
                let created = first_key.is_some();
                let material = match first_key {
                    // SEAM-22 INV-KMS-03: only the working key leaves, and only on a mode-1 grant
                    Some(slot) if record.mode == ReleaseMode::LeasedWorkingKey => {
                        // SEAM-15 INV-KEY-12: the key leaves its locked slot only into a buffer wiped on drop
                        let bytes = slot
                            .expose(|b| zeroize::Zeroizing::new(b.to_vec()))
                            .ok_or("the first-use working key slot could not be read")?;
                        Some(wire::Material::working_key(bytes))
                    }
                    Some(_) | None => material,
                };
                *applied = index;
                drop(applied);
                if created {
                    // SEAM-15 INV-KEY-27: no key byte or key ID
                    tracing::info!(
                        cause = "first-use",
                        entry = index,
                        policy_created = first.as_ref().is_some_and(|f| f.creates_policy()),
                        "AcquireLease created the namespace's fingerprint key, version 1, with its first lease"
                    );
                }
                let leased = material.is_some();
                grant.material = material;
                // SEAM-15 INV-KEY-27: versions and sizes only, never a key byte or key ID
                tracing::info!(
                    key_version = grant_version(&grant),
                    ttl_ms = grant.ttl_ms,
                    entry = index,
                    working_key = leased,
                    "AcquireLease granted"
                );
                Ok(wire::Response {
                    status: u32::from(KeyStatus::Ok.code()),
                    error: None,
                    body: Some(wire::response::Body::LeaseGrant(grant)),
                })
            }
            LeaseDecision::Denied(status, detail) => {
                if let Some(fault) = store_view.fault() {
                    tracing::error!(code = fault.code().unwrap_or("-"), error = %fault, "a store read failed");
                }
                drop(store_view);
                drop(applied);
                tracing::info!(status = status.name(), row = ?detail.row, "AcquireLease refused");
                Ok(refusal(status, Some(detail)))
            }
            other => Err(format!("an Acquire decided as {other:?}")),
        }
    }

    /// The working key of a mode-1 grant on working-key version `key` (SEAM-22 §3.4): its `Software` material is
    /// `kms-kwp-ctx-v1(KEK, WorkingKeyWrapContext, key)` under the KEK version it names, of the same domain; the KEK is
    /// lent from its own `Software` form under the NRK, and the key is unwrapped through CP-022 into a locked slot,
    /// then copied once into the wiped grant buffer. Any other shape releases nothing (`KEY_UNAVAILABLE`).
    fn working_key(&self, view: &StoreView<'_>, key: &KeyRef) -> Result<wire::Material, KeyStatus> {
        let scope = key.domain().scope();
        let record = |k: &KeyRef| {
            view.version_record(scope, k.key_id(), k.version())
                .ok()
                .flatten()
                .ok_or(KeyStatus::KeyUnavailable)
        };
        let working = record(key)?;
        let kek_ref = working.wrapped_under.ok_or(KeyStatus::KeyUnavailable)?;
        // SEAM-22 INV-KMS-04: a working key is wrapped under its own domain's (namespace, domain, purpose) KEK
        if kek_ref.domain() != key.domain() || kek_ref.authority() != key.authority() {
            return Err(KeyStatus::KeyUnavailable);
        }
        // SEAM-22 INV-KMS-03: a KEK never leaves custody; only a version of a working-key lineage whose parent is that
        // KEK's lineage is released (S4.15 MV-a: a KEK version selected exactly in mode 1 releases nothing)
        let lineage = view
            .lineage(scope, key.key_id())
            .ok()
            .flatten()
            .ok_or(KeyStatus::KeyUnavailable)?;
        if lineage.class != KeyClass::WorkingKey || lineage.parent != Some(*kek_ref.key_id()) {
            return Err(KeyStatus::KeyUnavailable);
        }
        let KeyMaterialRef::Software { blob } = &working.material else {
            return Err(KeyStatus::KeyUnavailable);
        };
        let kek = record(&kek_ref)?;
        let ctx = working_key_wrap_context(key, &kek_ref);
        let slot = pool::working_key(&self.auth.roots, &kek, ctx, blob)?;
        // SEAM-15 INV-KEY-12: the key leaves its locked slot only into a buffer wiped on drop
        let bytes = slot
            .expose(|b| zeroize::Zeroizing::new(b.to_vec()))
            .ok_or(KeyStatus::KeyUnavailable)?;
        Ok(wire::Material::working_key(bytes))
    }

    /// One `IssueDekBatch` (SEAM-22 §3.10 "Pool batches"; SEAM-15 mode 2): the leader resolves the current version,
    /// decides the batch once with no key operation (a refused requester causes none), then generates and wraps the
    /// DEKs under that exact version through CP-022 and decides the proposal carrying their `wrapped_digest`; a grant
    /// exists once its pool lease record commits, and only then do the DEKs leave, in a `SECRET_BODY` frame.
    ///
    /// First use (WP-M0-20 task 4c slice 2c): for a BEP the store does not hold, the batch may create it, pinned to
    /// the registered default of a security domain of this session's namespace (`StoreView::first_use_bep`); the BEP
    /// commits with the pool lease record and never changes after. `UnwrapDeks` never creates one.
    fn issue_dek_batch(
        &self,
        a: &Admitted,
        req: &wire::Request,
        b: &wire::IssueDekBatch,
    ) -> Result<wire::Response, String> {
        let domain = b.domain().map_err(|e| format!("domain: {e}"))?;
        let (bep, suite_code, count) = (
            b.bep().map_err(|e| format!("bep: {e}"))?,
            b.suite().map_err(|e| format!("suite: {e}"))?,
            b.count().map_err(|e| format!("count: {e}"))?,
        );
        let scope: NamespaceScope = *domain.scope();
        let at = qualified_now(a.node)?;
        let lease_id = LeaseId::from_bytes(random16()?).map_err(|e| format!("lease id: {e:?}"))?;
        let mut applied = self
            .auth
            .applied
            .lock()
            .map_err(|_| "the entry lock is poisoned")?;
        let index = applied.checked_add(1).ok_or("entry index overflow")?;
        let ctx = self.auth.view_ctx(index, at);
        let store = self.auth.store()?;
        let store_view = store.view(ctx).map_err(|e| format!("store view: {e}"))?;
        // WP-M0-20 task 4c slice 2c (XO rulings of 13 Nov 2026, option (B)): a BEP the store does not hold is created at
        // this first lease only for a security domain registered (op 0x0201) to this session's own namespace and only
        // at its registered default suite; otherwise nothing is pending and the batch is refused as before. The
        // decision sees the pending BEP; it is written only with the pool lease record the grant commits, after
        // `record_pool_lease` checks every rule again in that transaction.
        let session_scope = a
            .scope
            .as_ref()
            .and_then(|s| s.namespace_scope().ok().flatten());
        let first_use =
            session_scope.and_then(|s| store_view.first_use_bep(&s, &domain, bep, suite_code));
        let view = WithFirstUseBep::new(&store_view, first_use.as_ref());
        // the leader fixes the exact version before wrapping (a batch proposal is never CurrentForWrite); with no
        // current version, a key ID that cannot exist reads as missing at row 6, so the earlier rows still refuse
        // first, in table order
        let version = view.current_version(&domain);
        let selector = match version {
            Some(v) => KeySelector::Exact {
                key_id: *v.key.key_id(),
                version: v.key.version(),
            },
            None => KeySelector::Exact {
                key_id: KeyId::from_bytes(random16()?).map_err(|e| format!("key id: {e:?}"))?,
                version: KeyVersion::new(1).map_err(|e| format!("version: {e:?}"))?,
            },
        };
        let proposal = |wrapped_digest: [u8; 32]| -> Result<LeaseProposal, String> {
            Ok(LeaseProposal {
                request_id: request_id(req)?,
                // IssueDekBatch is not idempotent (no RequestDedup row): the digest is the batch's, for audit
                body_digest: wrapped_digest,
                lease_id,
                session: self.facts(a, scope, &at)?,
                kind: LeaseKind::DekBatch {
                    count,
                    bep,
                    suite_code,
                    wrapped_digest,
                },
                domain,
                selector,
                ops: KeyOps::WRAP,
                mode: ReleaseMode::PrewrappedPool,
                // the pool lease takes the policy's longest TTL (row 9 clamps; the request carries none)
                requested_ttl_ms: u32::MAX,
                leader_received_at: at,
            })
        };
        // SEAM-22 INV-KMS-05: first the pure decision with no key operation
        match decide_lease(&view, &proposal([0u8; 32])?) {
            LeaseDecision::Granted { .. } => {}
            LeaseDecision::Denied(status, detail) => {
                if let Some(fault) = store_view.fault() {
                    tracing::error!(code = fault.code().unwrap_or("-"), error = %fault, "a store read failed");
                }
                tracing::info!(status = status.name(), row = ?detail.row, "IssueDekBatch refused");
                return Ok(refusal(status, Some(detail)));
            }
            other => return Err(format!("a DekBatch decided as {other:?}")),
        }
        let version = version.ok_or("a batch granted without a current version")?;
        // the stored BEP, or the pending first-use one the decision granted on (the registered default's suite)
        let profile = view
            .bep(&scope, bep)
            .ok_or("a batch granted without its BEP")?;
        let record = store_view
            .version_record(&scope, version.key.key_id(), version.key.version())
            .map_err(|e| format!("version record: {e}"))?
            .ok_or("a batch granted without its version record")?;
        // SEAM-15 INV-KEY-14: the wrap context binds the scope, the BEP and its domain and suite, the purpose, the
        // exact wrapping version and the construction
        let wrap_ctx = WrapContext::new(WrapContextFields {
            scope,
            bep,
            security_domain: Some(profile.security_domain),
            purpose: domain.purpose(),
            key_version: version.key.version(),
            key_id: *version.key.key_id(),
            suite_code,
            suite_version: profile.suite_version,
            wrap_alg: WrapAlg::Aes256KwpCtxV1,
        })
        .map_err(|e| format!("wrap context: {e:?}"))?;
        let deks = match pool::issue(&self.auth.roots, &record, wrap_ctx, count) {
            Ok(d) => d,
            Err(status) => {
                drop(store_view);
                tracing::warn!(
                    status = status.name(),
                    "IssueDekBatch refused: custody could not issue the batch"
                );
                return Ok(refusal(status, None));
            }
        };
        let mut items = Vec::with_capacity(deks.len());
        let mut digest_input = Vec::with_capacity(2 + deks.len() * 64);
        digest_input.extend_from_slice(&count.to_be_bytes());
        for d in &deks {
            let value = WrappedDek {
                wrap_alg: WrapAlg::Aes256KwpCtxV1,
                key_id: *version.key.key_id(),
                key_version: version.key.version(),
                wrapped: d.wrapped.to_vec(),
                release_mode: ReleaseMode::PrewrappedPool,
                sig_alg: None,
                release_transport: None,
            }
            .to_bytes()
            .map_err(|e| format!("wrapped dek: {e:?}"))?;
            let len = u16::try_from(value.len()).map_err(|_| "wrapped dek length")?;
            digest_input.extend_from_slice(&len.to_be_bytes());
            digest_input.extend_from_slice(&value);
            items.push(value);
        }
        // (SEAM-22 §3.10) wrapped_digest = SHA-256(count u16 ‖ for each item: length u16 ‖ wrapped_dek_value)
        let wrapped_digest: [u8; 32] = digest(&SHA256, &digest_input)
            .as_ref()
            .try_into()
            .map_err(|_| "digest length")?;
        match decide_lease(&view, &proposal(wrapped_digest)?) {
            LeaseDecision::Granted {
                record,
                renew_after_ms,
            } => {
                if record.pool.map(|p| p.wrapped_digest) != Some(wrapped_digest) {
                    return Err("the pool record does not carry the batch digest".to_owned());
                }
                let version_state = view
                    .version(&scope, *record.key.key_id(), record.key.version())
                    .map(|v| v.state);
                if let Some(fault) = store_view.fault() {
                    return Err(format!("store read: {fault}"));
                }
                drop(store_view);
                let mut grant = lease_grant(version_state, &record, renew_after_ms)?;
                // SEAM-02 INV-DM-13: a first-use BEP commits with the pool lease or not at all, and never changes after
                match store.record_pool_lease(&ctx.entry, &record, first_use.as_ref()) {
                    Ok(true) => tracing::info!(
                        entry = index,
                        "IssueDekBatch created the bucket's BEP projection at its first lease"
                    ),
                    Ok(false) => {}
                    Err(e) => {
                        drop(applied);
                        let status = match &e {
                            // a first-use rule no longer held inside the transaction: refused as an unknown BEP
                            StoreError::Conflict(_) if first_use.is_some() => {
                                KeyStatus::NamespaceMismatch
                            }
                            e => e.key_status().unwrap_or(KeyStatus::KeyUnavailable),
                        };
                        tracing::error!(
                            code = e.code().unwrap_or("-"),
                            error = %e,
                            status = status.name(),
                            "IssueDekBatch refused: the pool lease record did not commit"
                        );
                        // the DEKs are dropped (their locked slots are wiped) and never sent
                        return Ok(refusal(status, None));
                    }
                }
                *applied = index;
                drop(applied);
                // SEAM-15 INV-KEY-12: each DEK leaves its locked slot only into a wiped frame buffer
                let mut batch = Vec::with_capacity(deks.len());
                for (d, wrapped_dek_value) in deks.iter().zip(items) {
                    let dek = d
                        .dek
                        .expose(wire::wiped_bytes)
                        .ok_or("a DEK slot could not be read")?;
                    batch.push(wire::DekItem {
                        dek,
                        wrapped_dek_value,
                    });
                }
                grant.material = Some(wire::Material {
                    kind: Some(wire::material::Kind::DekBatch(wire::DekBatch {
                        items: batch,
                    })),
                    material_protection: MATERIAL_CHANNEL_ONLY,
                });
                // SEAM-15 INV-KEY-27: counts and versions only, never a key byte
                tracing::info!(
                    key_version = grant_version(&grant),
                    count,
                    ttl_ms = grant.ttl_ms,
                    entry = index,
                    "IssueDekBatch granted"
                );
                Ok(wire::Response {
                    status: u32::from(KeyStatus::Ok.code()),
                    error: None,
                    body: Some(wire::response::Body::DekBatchGrant(grant)),
                })
            }
            LeaseDecision::Denied(status, detail) => {
                // the state cannot change between the two decisions (one entry, under the lock): defensive only
                tracing::warn!(status = status.name(), row = ?detail.row, "IssueDekBatch refused on its batch");
                Ok(refusal(status, Some(detail)))
            }
            other => Err(format!("a DekBatch decided as {other:?}")),
        }
    }

    /// One `UnwrapDeks` (SEAM-22 §3.10 "Remote unwrap"): the whole-entry rows and the per-item checks decide over
    /// the store's view; each granted item is unwrapped through CP-022 under the KMS's own version record and the
    /// `WrapContext v1` the decision derived (never the client's key ID or context). Nothing is written: no lease
    /// record exists for this kind, and no K1 store exists yet (module docs), so the entry index is not consumed.
    fn unwrap_deks(
        &self,
        a: &Admitted,
        req: &wire::Request,
        u: &wire::UnwrapDeks,
    ) -> Result<wire::Response, String> {
        let domain = u.domain().map_err(|e| format!("domain: {e}"))?;
        let mut items = Vec::with_capacity(u.items.len());
        for i in &u.items {
            let (bep, key_context, wrapped, record_id) =
                i.parts().map_err(|e| format!("item: {e}"))?;
            items.push(UnwrapItem {
                bep,
                key_context,
                wrapped_dek_value: wrapped.to_vec(),
                record_id,
            });
        }
        let scope: NamespaceScope = *domain.scope();
        let at = qualified_now(a.node)?;
        let proposal = LeaseProposal {
            request_id: request_id(req)?,
            body_digest: [0u8; 32],
            // not read for this kind
            lease_id: LeaseId::from_bytes(random16()?).map_err(|e| format!("lease id: {e:?}"))?,
            session: self.facts(a, scope, &at)?,
            kind: LeaseKind::Unwrap {
                items: items.clone(),
            },
            domain,
            selector: KeySelector::CurrentForWrite,
            ops: KeyOps::UNWRAP,
            mode: ReleaseMode::PrewrappedPool,
            requested_ttl_ms: 0,
            leader_received_at: at,
        };
        let applied = *self
            .auth
            .applied
            .lock()
            .map_err(|_| "the entry lock is poisoned")?;
        let index = applied.checked_add(1).ok_or("entry index overflow")?;
        let store = self.auth.store()?;
        let view = store
            .view(self.auth.view_ctx(index, at))
            .map_err(|e| format!("store view: {e}"))?;
        let decided = match decide_lease(&view, &proposal) {
            LeaseDecision::Unwrapped { items, .. } => items,
            LeaseDecision::Denied(status, detail) => {
                if let Some(fault) = view.fault() {
                    tracing::error!(code = fault.code().unwrap_or("-"), error = %fault, "a store read failed");
                }
                tracing::info!(status = status.name(), row = ?detail.row, "UnwrapDeks refused");
                return Ok(refusal(status, Some(detail)));
            }
            other => return Err(format!("an Unwrap decided as {other:?}")),
        };
        let mut outcomes = Vec::with_capacity(decided.len());
        let mut granted = 0u32;
        for (item, outcome) in items.iter().zip(decided) {
            let result = match outcome {
                // the step is for audit and tests; the client receives the status only
                Err(r) => Err(r.status),
                Ok(grant) => view
                    .version_record(&scope, grant.key.key_id(), grant.key.version())
                    .map_err(|e| {
                        tracing::error!(code = e.code().unwrap_or("-"), error = %e, "a store read failed");
                        KeyStatus::KeyUnavailable
                    })
                    .and_then(|r| r.ok_or(KeyStatus::KeyUnavailable))
                    .and_then(|record| {
                        let wd = WrappedDek::from_bytes(&item.wrapped_dek_value)
                            .map_err(|_| KeyStatus::EnvelopeInvalid)?;
                        pool::unwrap(&self.auth.roots, &record, grant.wrap_context, &wd.wrapped)
                    }),
            };
            outcomes.push(match result {
                Ok(slot) => {
                    granted = granted.saturating_add(1);
                    // SEAM-15 INV-KEY-12: the DEK leaves its locked slot only into a wiped frame buffer
                    let dek = slot
                        .expose(wire::wiped_bytes)
                        .ok_or("a DEK slot could not be read")?;
                    wire::UnwrappedDek {
                        outcome: Some(wire::unwrapped_dek::Outcome::Dek(dek)),
                    }
                }
                Err(status) => wire::UnwrappedDek {
                    outcome: Some(wire::unwrapped_dek::Outcome::Status(u32::from(
                        status.code(),
                    ))),
                },
            });
        }
        if let Some(fault) = view.fault() {
            return Err(format!("store read: {fault}"));
        }
        // SEAM-15 INV-KEY-27: counts only, never a key byte
        tracing::info!(
            items = outcomes.len(),
            granted,
            entry = index,
            "UnwrapDeks answered"
        );
        Ok(wire::Response {
            status: u32::from(KeyStatus::Ok.code()),
            error: None,
            body: Some(wire::response::Body::UnwrappedDeks(
                wire::UnwrapDeksResult { items: outcomes },
            )),
        })
    }

    /// One `RewrapEnvelopes` (SEAM-22 §3.10 "Same-profile rewrap"): the whole-entry rows and the per-item checks decide
    /// over the store's view; each granted item's DEK is moved through CP-022 from the source version to the target
    /// under the KMS's own version records and the two `WrapContext v1` the decision derived (never a context, key ID
    /// or version record the client named). The new WRAPPED_DEK keeps the item's `wrap_alg` and release mode, names
    /// the target version, and carries neither `KEY_RECORD_SIG_ALG` nor `RELEASE_TRANSPORT` (no key was released).
    /// Nothing is written: no lease record exists for this kind, and no K1 store exists yet (module docs).
    fn rewrap_envelopes(
        &self,
        a: &Admitted,
        req: &wire::Request,
        r: &wire::RewrapEnvelopes,
    ) -> Result<wire::Response, String> {
        let domain = r.domain().map_err(|e| format!("domain: {e}"))?;
        let to = r.to_version().map_err(|e| format!("to_version: {e}"))?;
        let mut items = Vec::with_capacity(r.items.len());
        for i in &r.items {
            let (key_context, wrapped) = i.parts().map_err(|e| format!("item: {e}"))?;
            items.push(RewrapItem {
                key_context,
                wrapped_dek_value: wrapped.to_vec(),
            });
        }
        let scope: NamespaceScope = *domain.scope();
        let at = qualified_now(a.node)?;
        let proposal = LeaseProposal {
            request_id: request_id(req)?,
            body_digest: [0u8; 32],
            // not read for this kind
            lease_id: LeaseId::from_bytes(random16()?).map_err(|e| format!("lease id: {e:?}"))?,
            session: self.facts(a, scope, &at)?,
            kind: LeaseKind::Rewrap {
                to,
                items: items.clone(),
            },
            domain,
            selector: KeySelector::CurrentForWrite,
            // the KMS unwraps the source and wraps the target (SEAM-22 §3.10 "Same-profile rewrap")
            ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
            mode: ReleaseMode::PrewrappedPool,
            requested_ttl_ms: 0,
            leader_received_at: at,
        };
        let applied = *self
            .auth
            .applied
            .lock()
            .map_err(|_| "the entry lock is poisoned")?;
        let index = applied.checked_add(1).ok_or("entry index overflow")?;
        let store = self.auth.store()?;
        let view = store
            .view(self.auth.view_ctx(index, at))
            .map_err(|e| format!("store view: {e}"))?;
        let decided = match decide_lease(&view, &proposal) {
            LeaseDecision::Rewrapped { items, .. } => items,
            LeaseDecision::Denied(status, detail) => {
                if let Some(fault) = view.fault() {
                    tracing::error!(code = fault.code().unwrap_or("-"), error = %fault, "a store read failed");
                }
                tracing::info!(status = status.name(), row = ?detail.row, "RewrapEnvelopes refused");
                return Ok(refusal(status, Some(detail)));
            }
            other => return Err(format!("a Rewrap decided as {other:?}")),
        };
        let record = |key: &nv_stx_kms_proto::keyref::KeyRef| {
            view.version_record(&scope, key.key_id(), key.version())
                .map_err(|e| {
                    tracing::error!(code = e.code().unwrap_or("-"), error = %e, "a store read failed");
                    KeyStatus::KeyUnavailable
                })
                .and_then(|r| r.ok_or(KeyStatus::KeyUnavailable))
        };
        let rewrap_one = |item: &RewrapItem, grant: RewrapGrant| -> Result<Vec<u8>, KeyStatus> {
            let mut wd = WrappedDek::from_bytes(&item.wrapped_dek_value)
                .map_err(|_| KeyStatus::EnvelopeInvalid)?;
            let (source, target) = (record(&grant.source)?, record(&grant.target)?);
            // SEAM-15 INV-KEY-14: (nv-stx7's condition) both contexts are the decision's, derived from the KMS's
            // records and the checked envelope, never taken from the request
            let moved = pool::rewrap(
                &self.auth.roots,
                &source,
                grant.source_context,
                &wd.wrapped,
                &target,
                grant.target_context,
            )?;
            wd.key_version = grant.target.version();
            wd.wrapped = moved.to_vec();
            wd.release_mode = grant.release_mode;
            wd.sig_alg = None;
            wd.release_transport = None;
            wd.to_bytes().map_err(|_| KeyStatus::KeyUnavailable)
        };
        let mut outcomes = Vec::with_capacity(decided.len());
        let mut granted = 0u32;
        for (item, outcome) in items.iter().zip(decided) {
            // the step is for audit and tests; the client receives the status only
            let result = outcome
                .map_err(|refused| refused.status)
                .and_then(|grant| rewrap_one(item, grant));
            outcomes.push(wire::RewrappedEnvelope {
                outcome: Some(match result {
                    Ok(value) => {
                        granted = granted.saturating_add(1);
                        wire::rewrapped_envelope::Outcome::WrappedDekValue(value)
                    }
                    Err(status) => {
                        wire::rewrapped_envelope::Outcome::Status(u32::from(status.code()))
                    }
                }),
            });
        }
        if let Some(fault) = view.fault() {
            return Err(format!("store read: {fault}"));
        }
        // SEAM-15 INV-KEY-27: counts only, never a key byte
        tracing::info!(
            items = outcomes.len(),
            granted,
            to = to.get(),
            entry = index,
            "RewrapEnvelopes answered"
        );
        Ok(wire::Response {
            status: u32::from(KeyStatus::Ok.code()),
            error: None,
            body: Some(wire::response::Body::RewrappedEnvelopes(
                wire::RewrapEnvelopesResult { items: outcomes },
            )),
        })
    }
}

/// The request's `KeyRequestId` (the codec checked it is 16 non-zero bytes).
fn request_id(req: &wire::Request) -> Result<KeyRequestId, String> {
    <[u8; 16]>::try_from(req.request_id.as_slice())
        .ok()
        .and_then(|b| KeyRequestId::from_bytes(b).ok())
        .ok_or_else(|| "request_id".to_owned())
}

/// Pool DEKs through CP-022 custody (SEAM-22 §3.17 `IssuePoolDeks` / `UnwrapPoolDek`): the version's KEK is lent as
/// its `Software` persistence form under the namespace's NRK, which the unsealed member holds in a locked slot; one
/// custody session per call, bound to the version's namespace. A version with other material (a decision-only
/// provider handle, a destroyed key) or wrapped under another NRK or construction releases nothing.
mod pool {
    use nv_stx_kms_core::custody::{
        KEY_WRAP_V1_WRAPPED_LEN, PoolDek, SecretSlot, WorkingKeyWrapContext, WrapContext,
    };
    use nv_stx_kms_core::state::records::{KeyVersionRecord, NamespaceKeyDomainRecord};
    use nv_stx_kms_core::state::store::{FirstFingerprintKeys, NamespaceRoots};
    use nv_stx_kms_proto::keyref::KeyRef;
    use nv_stx_kms_proto::registry::KeyStatus;

    /// `count` pool DEKs wrapped under `record`'s KEK with `wrap_ctx`. A build without CP-022 has no custody to issue
    /// them: `PROFILE_UNSUPPORTED`, never a key from elsewhere.
    pub(super) fn issue(
        roots: &NamespaceRoots,
        record: &KeyVersionRecord,
        wrap_ctx: WrapContext,
        count: u16,
    ) -> Result<Vec<PoolDek>, KeyStatus> {
        #[cfg(feature = "provider-cp-022")]
        {
            imp::issue(roots, record, wrap_ctx, count)
        }
        #[cfg(not(feature = "provider-cp-022"))]
        {
            let _ = (roots, record, wrap_ctx, count);
            Err(KeyStatus::ProfileUnsupported)
        }
    }

    /// One working key unwrapped under `kek`'s KEK with `ctx`, into a locked slot of its purpose's length.
    pub(super) fn working_key(
        roots: &NamespaceRoots,
        kek: &KeyVersionRecord,
        ctx: WorkingKeyWrapContext,
        blob: &[u8],
    ) -> Result<SecretSlot, KeyStatus> {
        #[cfg(feature = "provider-cp-022")]
        {
            imp::working_key(roots, kek, ctx, blob)
        }
        #[cfg(not(feature = "provider-cp-022"))]
        {
            let _ = (roots, kek, ctx, blob);
            Err(KeyStatus::ProfileUnsupported)
        }
    }

    /// The first-use material of a namespace's `fingerprint` key (S4.9 slice 1): version 1 of its KEK, a fresh KEK from
    /// CP-022 wrapped under the namespace's NRK (the NRK the key domain record names; the rule of op 0x0201's first
    /// key, never exported), and version 1 of its working key, 32 fresh bytes in a locked slot wrapped under that KEK
    /// with `kms-kwp-ctx-v1` and its `NXK1` 0x0302 context (export permitted), plus that slot for the mode-1 grant.
    /// `None` (refused `NO_FIRST_KEY`, nothing written) when the namespace has no roots here, they are not the record's
    /// NRK, or custody fails; a build without CP-022 makes none.
    pub(super) fn first_fingerprint(
        roots: &NamespaceRoots,
        domain: &NamespaceKeyDomainRecord,
        kek: &KeyRef,
        working: &KeyRef,
    ) -> Option<(FirstFingerprintKeys, SecretSlot)> {
        #[cfg(feature = "provider-cp-022")]
        {
            imp::first_fingerprint(roots, domain, kek, working)
        }
        #[cfg(not(feature = "provider-cp-022"))]
        {
            let _ = (roots, domain, kek, working);
            None
        }
    }

    /// One pool DEK unwrapped under `record`'s KEK with `wrap_ctx`, into a locked slot.
    pub(super) fn unwrap(
        roots: &NamespaceRoots,
        record: &KeyVersionRecord,
        wrap_ctx: WrapContext,
        wrapped: &[u8],
    ) -> Result<SecretSlot, KeyStatus> {
        #[cfg(feature = "provider-cp-022")]
        {
            imp::unwrap(roots, record, wrap_ctx, wrapped)
        }
        #[cfg(not(feature = "provider-cp-022"))]
        {
            let _ = (roots, record, wrap_ctx, wrapped);
            Err(KeyStatus::ProfileUnsupported)
        }
    }

    /// One pool DEK moved from `source`'s KEK under `source_ctx` to `target`'s KEK under `target_ctx`, inside one
    /// custody call: the new wrap only. A build without CP-022 rewraps nothing: `PROFILE_UNSUPPORTED`.
    pub(super) fn rewrap(
        roots: &NamespaceRoots,
        source: &KeyVersionRecord,
        source_ctx: WrapContext,
        wrapped: &[u8],
        target: &KeyVersionRecord,
        target_ctx: WrapContext,
    ) -> Result<[u8; KEY_WRAP_V1_WRAPPED_LEN], KeyStatus> {
        #[cfg(feature = "provider-cp-022")]
        {
            imp::rewrap(roots, source, source_ctx, wrapped, target, target_ctx)
        }
        #[cfg(not(feature = "provider-cp-022"))]
        {
            let _ = (roots, source, source_ctx, wrapped, target, target_ctx);
            Err(KeyStatus::ProfileUnsupported)
        }
    }

    #[cfg(feature = "provider-cp-022")]
    mod imp {
        use nv_stx_cp_022_kms_adapters::software::LocalSoftwareProvider;
        use nv_stx_kms_core::custody::{
            CustodyProviderId, KEY_WRAP_V1_WRAPPED_LEN, KMS_KWP_CTX_V1, NamespaceScope,
            NamespaceSession, PoolDek, PoolKek, ProviderCredentialRef, ProviderOperation,
            ProviderResult, SecretSlot, WorkingKeyWrapContext, WrapContext, kek_wrap_context,
        };
        use nv_stx_kms_core::state::records::{
            KeyMaterialRef, KeyVersionRecord, NamespaceKeyDomainRecord,
        };
        use nv_stx_kms_core::state::store::{FirstFingerprintKeys, NamespaceRoots, VersionCreate};
        use nv_stx_kms_proto::keyref::KeyRef;
        use nv_stx_kms_proto::registry::KeyStatus;

        /// The custody provider ID of a pool session (in memory only; nothing persists it).
        const POOL_SESSION_PROVIDER: [u8; 16] = *b"nvstx-kms-pool-1";

        /// `record`'s KEK, lent for one call: its `Software` form under the namespace's NRK and the NRK's slot.
        fn lend<'a>(
            roots: &'a NamespaceRoots,
            record: &'a KeyVersionRecord,
        ) -> Result<PoolKek<'a>, KeyStatus> {
            let kek = record.key;
            let (nrk, slot) = roots
                .nrk_slot(kek.domain().scope())
                .ok_or(KeyStatus::KeyUnavailable)?;
            let KeyMaterialRef::Software { blob } = &record.material else {
                return Err(KeyStatus::KeyUnavailable);
            };
            if record.wrapped_under != Some(*nrk) || record.wrap_alg != KMS_KWP_CTX_V1 {
                return Err(KeyStatus::KeyUnavailable);
            }
            Ok(PoolKek {
                kek,
                root: *nrk,
                nrk: slot,
                kek_blob: blob,
                kek_ctx: kek_wrap_context(&kek, nrk),
            })
        }

        /// A custody session bound to `scope`.
        fn open(scope: &NamespaceScope) -> Result<NamespaceSession, KeyStatus> {
            let provider = LocalSoftwareProvider::new(
                CustodyProviderId::from_bytes(POOL_SESSION_PROVIDER)
                    .map_err(|_| KeyStatus::KeyUnavailable)?,
            );
            NamespaceSession::open(&provider, scope, &ProviderCredentialRef::None)
                .map_err(|e| e.key_status())
        }

        fn with_session<R>(
            roots: &NamespaceRoots,
            record: &KeyVersionRecord,
            op: impl FnOnce(&mut NamespaceSession, PoolKek<'_>) -> Result<R, KeyStatus>,
        ) -> Result<R, KeyStatus> {
            let kek = lend(roots, record)?;
            let mut session = open(kek.kek.domain().scope())?;
            op(&mut session, kek)
        }

        pub(super) fn rewrap(
            roots: &NamespaceRoots,
            source: &KeyVersionRecord,
            source_ctx: WrapContext,
            wrapped: &[u8],
            target: &KeyVersionRecord,
            target_ctx: WrapContext,
        ) -> Result<[u8; KEY_WRAP_V1_WRAPPED_LEN], KeyStatus> {
            let (source, target) = (lend(roots, source)?, lend(roots, target)?);
            // one session: the custody check binds both KEKs to its namespace and to one lineage
            let mut session = open(target.kek.domain().scope())?;
            match session.execute(ProviderOperation::RewrapPoolDek {
                source,
                source_ctx,
                wrapped,
                target,
                target_ctx,
            }) {
                Ok(ProviderResult::PoolRewrapped { wrapped, .. }) => Ok(wrapped),
                Ok(_) => Err(KeyStatus::KeyUnavailable),
                // a tampered or foreign wrap does not authenticate: the item's ENVELOPE_INVALID
                Err(e) => Err(e.key_status()),
            }
        }

        pub(super) fn issue(
            roots: &NamespaceRoots,
            record: &KeyVersionRecord,
            wrap_ctx: WrapContext,
            count: u16,
        ) -> Result<Vec<PoolDek>, KeyStatus> {
            with_session(roots, record, |s, k| {
                match s.execute(ProviderOperation::IssuePoolDeks(k, wrap_ctx, count)) {
                    Ok(ProviderResult::PoolDeks { deks, .. }) => Ok(deks),
                    Ok(_) => Err(KeyStatus::KeyUnavailable),
                    Err(e) => {
                        // SEAM-22 INV-KMS-30: the custody error names no key byte
                        tracing::warn!(error = %e, "pool batch: custody refused");
                        Err(e.key_status())
                    }
                }
            })
        }

        pub(super) fn working_key(
            roots: &NamespaceRoots,
            kek: &KeyVersionRecord,
            ctx: WorkingKeyWrapContext,
            blob: &[u8],
        ) -> Result<SecretSlot, KeyStatus> {
            with_session(roots, kek, |s, k| {
                match s.execute(ProviderOperation::UnwrapWorkingKey(k, ctx, blob)) {
                    Ok(ProviderResult::Unwrapped { secret, .. }) => Ok(secret),
                    Ok(_) => Err(KeyStatus::KeyUnavailable),
                    Err(e) => {
                        // SEAM-22 INV-KMS-30: the custody error names no key byte
                        tracing::warn!(error = %e, "working key: custody refused");
                        Err(e.key_status())
                    }
                }
            })
        }

        pub(super) fn first_fingerprint(
            roots: &NamespaceRoots,
            domain: &NamespaceKeyDomainRecord,
            kek: &KeyRef,
            working: &KeyRef,
        ) -> Option<(FirstFingerprintKeys, SecretSlot)> {
            use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
            use nv_stx_kms_core::custody::{
                SecretArena, working_key_len, working_key_wrap_context,
            };
            let scope = kek.domain().scope();
            let Some((nrk, nrk_slot)) = roots.nrk_slot(scope) else {
                tracing::warn!(
                    code = "ERR_UNSUPPORTED",
                    "first-use fingerprint: no roots are held here for this namespace"
                );
                return None;
            };
            // the rule of op 0x0201's first key: only under the NRK the key domain record names
            if *nrk != domain.nrk {
                tracing::warn!(
                    code = "ERR_UNSUPPORTED",
                    "first-use fingerprint: the held roots are not this namespace's NRK"
                );
                return None;
            }
            let mut session = open(scope).ok()?;
            // SEAM-22 INV-KMS-03: the KEK is generated in custody and persisted only wrapped under its NRK
            let kek_blob = match session.execute(ProviderOperation::GenerateKekUnderRoot {
                key: *kek,
                root: *nrk,
                nrk: nrk_slot,
                ctx: kek_wrap_context(kek, nrk),
            }) {
                Ok(ProviderResult::KekWrapped { blob, .. }) => blob,
                Ok(_) => return None,
                Err(e) => {
                    // SEAM-22 INV-KMS-30: the custody error names no key byte
                    tracing::warn!(code = "ERR_UNSUPPORTED", error = %e, "first-use fingerprint: CP-022 KEK generation failed");
                    return None;
                }
            };
            let len = working_key_len(working.domain().purpose())?;
            // SEAM-22 INV-KMS-31: the working key lives in a locked, non-dumpable slot
            let mut slot = SecretArena::new(1, len).ok()?.alloc().ok()?;
            // SEAM-22 INV-KMS-04: generated independently from the OS-backed generator, never derived
            slot.fill(|b| SystemRandom::new().fill(b).ok()).flatten()?;
            let wrapped = match session.execute(ProviderOperation::Wrap {
                wrapping: *kek,
                ctx: working_key_wrap_context(working, kek),
                secret: &slot,
            }) {
                Ok(ProviderResult::Wrapped { blob, .. }) => blob,
                Ok(_) => return None,
                Err(e) => {
                    tracing::warn!(code = "ERR_UNSUPPORTED", error = %e, "first-use fingerprint: CP-022 wrap failed");
                    return None;
                }
            };
            let keys = FirstFingerprintKeys {
                kek: VersionCreate {
                    material: KeyMaterialRef::Software { blob: kek_blob },
                    wrap_alg: KMS_KWP_CTX_V1,
                    wrapped_under: Some(*nrk),
                    export_permitted: false,
                },
                working: VersionCreate {
                    material: KeyMaterialRef::Software { blob: wrapped },
                    wrap_alg: KMS_KWP_CTX_V1,
                    wrapped_under: Some(*kek),
                    export_permitted: true,
                },
            };
            Some((keys, slot))
        }

        pub(super) fn unwrap(
            roots: &NamespaceRoots,
            record: &KeyVersionRecord,
            wrap_ctx: WrapContext,
            wrapped: &[u8],
        ) -> Result<SecretSlot, KeyStatus> {
            with_session(roots, record, |s, k| {
                match s.execute(ProviderOperation::UnwrapPoolDek(k, wrap_ctx, wrapped)) {
                    Ok(ProviderResult::Unwrapped { secret, .. }) => Ok(secret),
                    Ok(_) => Err(KeyStatus::KeyUnavailable),
                    // a tampered or foreign wrap does not authenticate: the item's ENVELOPE_INVALID
                    Err(e) => Err(e.key_status()),
                }
            })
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
                let resp = s.answer(&admitted, &req, &body);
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
