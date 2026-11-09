//! One `nvkms/1` session on `kms.local` (SEAM-15 §3.12-§3.13; WP-D3-14 slice 1 PR-B), after the peer was admitted by
//! its `SO_PEERCRED` uid ([`crate::serve`]):
//!
//! 1. the `kms-mtls-v1` handshake (`nv_stx_identity::tls::kms_server_config`), then `verify_negotiated` before the
//!    first frame is read (SEAM-15 INV-KEY-15);
//! 2. `HELLO` → `HELLO_ACK` (or `SESSION_ERROR` and close);
//! 3. `REQUEST` `AcquireLease` → `decide_lease` (SEAM-22 §3.10) over the stand-in view ([`crate::dev_state`]) →
//!    `RESPONSE` with a `LeaseGrant` or a refusal status and its `ErrorStatus`, until the client closes.
//!
//! Frames come and go through PR-A's codec (`nv_stx_kms_proto::frame`, `messages`), with its session limits: the
//! header is checked before the body is allocated, `max_body` is the smaller of the client's and ours (64 KiB), and
//! every refused frame is answered with the codec's `SESSION_ERROR` (none for a bad magic) before closing.
//!
//! **Decision only.** No key is generated or released: the policy admits only `prewrapped-pool`, so a grant carries
//! no material and its frame never sets `SECRET_BODY`. Nothing is committed through consensus and no K1 audit record
//! is written: granted leases live in this process's memory (the stand-in log), and `audit_ref` names the decision's
//! position in it.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_errors::{ErrorCode, NvStxError, err, id, tel};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::{NegotiatedSecurity, PeerAuthAlg, TlsProfile, verify_negotiated};
use nv_stx_kms_core::policy::{
    DenyDetail, DenyRow, KeyVersionState, LeaseDecision, LeaseKind, LeaseProposal, LeaseRecord,
    Recipient, SessionFacts, decide_lease,
};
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
use nv_stx_types::id::{KeyRequestId, LeaseId, NodeId};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::dev_state::{DEV_MAX_TTL_MS, DevState, DevView};

/// Bound on the handshake and on every later read and write of a session (an idle client is closed).
pub(crate) const SESSION_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The development admission, evidence and feed horizon past receipt (stand-in: no verifier).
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

/// What every session shares: where the stand-in state lives, the operator's separation statement, and the leases
/// this process granted (the stand-in log; one lock serialises decisions, as a log would).
pub(crate) struct Authority {
    pub(crate) state_dir: PathBuf,
    pub(crate) ausk_public: Vec<u8>,
    pub(crate) separation: Separation,
    pub(crate) leases: Mutex<Vec<LeaseRecord>>,
}

impl Authority {
    fn load(&self) -> Result<DevState, String> {
        DevState::load(&self.state_dir, &self.ausk_public)
    }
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

fn qualified_now(node: NodeId) -> Result<QualifiedNow, String> {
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
    state: DevState,
    report: KeyTransportReport,
    max_body: u32,
}

/// The `KeyTransportReport` v2 of this session as the server observed it (SEAM-15 INV-KEY-20, INV-KEY-39).
fn transport_report(
    state: &DevState,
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
        authority: state.authority,
        profile: state.required.clone(),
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
    neg: NegotiatedSecurity,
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
        let state = self.auth.load().map_err(|e| {
            tracing::error!(error = %e, "HELLO refused: the authority state cannot be loaded");
            KeyStatus::KeyUnavailable
        })?;
        // Stand-in for the SEAM-13 admission check (owed): the admission result is not verified, and the session must
        // name the development recipient's node and instance from the key state.
        if hello.node_id != state.node.as_bytes() || hello.instance_id != state.instance.as_bytes()
        {
            tracing::warn!("HELLO refused: not the development recipient's node and instance");
            return Err(KeyStatus::DeniedAdmission);
        }
        let role = u8::try_from(hello.role)
            .ok()
            .and_then(KmsClientRole::from_code)
            .ok_or(KeyStatus::ProtocolViolation)?;
        let instance_generation = InstanceGeneration::new(hello.instance_generation)
            .ok_or(KeyStatus::ProtocolViolation)?;
        let report = transport_report(&state, &self.neg, self.auth.separation).map_err(|e| {
            tracing::error!(error = %e, "HELLO refused: no transport report");
            KeyStatus::TransportProfileMismatch
        })?;
        // SEAM-22 INV-KMS-05: a poisoned lease log has no trustworthy applied index, so HELLO is refused rather than
        // stamped with a guessed one
        let applied = self.auth.leases.lock().map(|l| l.len()).map_err(|_| {
            tracing::error!("HELLO refused: the lease log lock is poisoned");
            KeyStatus::KeyUnavailable
        })?;
        let stamp = AuthorityStamp::new(
            state.term,
            u64::try_from(applied).unwrap_or(u64::MAX),
            state.member,
        );
        // The stand-in keeps no revocation item log, so a client behind (or ahead of) the sequence resyncs
        let resync = hello.last_revocation_seq != state.revocation_seq.0;
        let ack = wire::HelloAck {
            version: Some(ProtocolVersion::CURRENT),
            accepted_features: 0,
            authority_id: state.authority.as_bytes().to_vec(),
            stamp: Some(wire::AuthorityStamp::from_typed(&stamp)),
            transport: Some(wire::TransportReport {
                report: report.to_cbe_vec(),
            }),
            custody_profile: Some(wire::ProfileRef::from_typed(report.custody())),
            limits: Some(LIMITS),
            revocation_seq: state.revocation_seq.0,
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
            state,
            report,
            max_body: hello.max_body.min(LIMITS.max_body),
        };
        Ok((ack, admitted))
    }

    /// One `AcquireLease`: the decision over the stand-in view, as a `RESPONSE` body.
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
        // re-read per request, so a revocation written since HELLO is seen (SEAM-22 INV-KMS-06)
        let state = self.auth.load()?;
        if state.authority != a.state.authority {
            return Err("the authority changed under the session".to_owned());
        }
        let at = qualified_now(state.node)?;
        let until = at
            .upper()
            .checked_add_ms(DEV_FACTS_MS)
            .ok_or("development horizon out of range")?;
        let session = SessionFacts {
            recipient: Recipient {
                node_id: state.node,
                // stand-in: the development recipient is admitted as storage (no SEAM-13 decision is read yet)
                admitted_role: ServiceRole::Storage,
                role: a.role,
                instance_id: state.instance,
                instance_generation: a.instance_generation,
                admission_id: state.admission,
                client_spki_sha256: self.client_spki_sha256,
            },
            admission_expires: until,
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
        let mut leases = self
            .auth
            .leases
            .lock()
            .map_err(|_| "the lease log lock is poisoned")?;
        let view = DevView {
            state: &state,
            leases: &leases,
            facts_until: until,
        };
        // SEAM-22 INV-KMS-05: the answer is the pure decision over the state view, and a grant is recorded before it
        // is answered
        match decide_lease(&view, &proposal) {
            LeaseDecision::Granted {
                record,
                renew_after_ms,
            } => {
                let grant = lease_grant(&state, &record, renew_after_ms)?;
                leases.push(*record);
                drop(leases);
                tracing::info!(
                    key_version = grant_version(&grant),
                    ttl_ms = grant.ttl_ms,
                    "AcquireLease granted (decision only, no material)"
                );
                Ok(wire::Response {
                    status: u32::from(KeyStatus::Ok.code()),
                    error: None,
                    body: Some(wire::response::Body::LeaseGrant(grant)),
                })
            }
            LeaseDecision::Denied(status, detail) => {
                drop(leases);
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

/// The wire `LeaseGrant` of a committed record. No material: the grant is pool mode (module docs).
fn lease_grant(
    state: &DevState,
    record: &LeaseRecord,
    renew_after_ms: u32,
) -> Result<wire::LeaseGrant, String> {
    let version_state = match state.version_state(&record.key) {
        Some(KeyVersionState::Active) => VERSION_STATE_ACTIVE,
        Some(KeyVersionState::DecryptOnly) => VERSION_STATE_DECRYPT_ONLY,
        other => return Err(format!("a grant on a version in state {other:?}")),
    };
    // stand-in: no durable K1 record exists; the reference is the decision's index in this process's lease log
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
    let msg = Message::SessionError(wire::SessionError {
        status: u32::from(status.code()),
        detail: String::new(),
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

/// Serves one admitted connection to its end (module docs). `Err` is a session that failed before or outside the
/// frame protocol (handshake, negotiated security, I/O): it is closed, never answered.
pub(crate) fn run(
    auth: &Authority,
    cfg: Arc<ServerConfig>,
    sock: UnixStream,
) -> Result<Ended, String> {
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
    let neg = match verify_negotiated(&tls.conn, TlsProfile::KmsMtlsV1) {
        Ok(n) => n,
        Err(e) => {
            close(&mut tls);
            return Err(format!("negotiated security refused: {e:?}"));
        }
    };
    let client_spki_sha256 = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|leaf| leaf_spki_sha256(leaf.as_ref()))
        .ok_or("the client presented no readable leaf")?;
    let s = Session {
        auth,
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
