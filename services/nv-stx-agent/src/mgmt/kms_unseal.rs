//! `POST /v1/system/kms/unseal-shares` on `agent.mgmt` of a KMS card (`system.kms.unseal_shares.create`; WP-D3-14
//! task 5, MASTER_PLAN S4.14; SEAM-22 §3.14 U2, the member-local officer ceremony): an operator submits one officer
//! unseal share to this card's sealed nv-stx-kms. The agent sends it to its own KMS as `SubmitUnsealShare` (kms-proto
//! admin op `0x0121`) over the KMS supervisor socket and answers the KMS's `UnsealProgress` as JSON
//! ([`nv_stx_mgmt_api::kms::UnsealProgressView`]). Never the share.
//!
//! - **Who.** A normal session at node authority holding `node.kms-officer` (the registry row's role); as an interim
//!   (the SEAM-17 owner's ruling of 16 November 2026, until the unseal manifest grants the officer role), also
//!   `node.admin`, but only while the node is in development mode. Checked before a byte of the body is read: no
//!   session is 401; the claim's restricted session, `node.operator`, `node.read-only`, or `node.admin` in production
//!   is 403 `AUZ_DENIED`. Never a service caller's client certificate (that is the KmsAdmin relay's,
//!   `super::kms_relay`), never over the console channel (the row is not channel-delegable).
//! - **Where.** Only when this node runs the KMS role (`ClaimHost::kms_unseal` attached at start, as the relay). Off a
//!   KMS card the route answers as absent: 401 without a session, 403 without the role, the concealed 404 with it (a
//!   `Content-Length` above the published bound is 413 on any card, as every body row's).
//! - **Body.** The raw share (`application/octet-stream`), at most `nv_stx_kms_proto::admin::MAX_SHARE` bytes by
//!   `Content-Length`: a larger one is 413 `ERR_LIMIT_EXCEEDED` before a byte of it is read and before any socket is
//!   dialled; one the codec refuses (empty) is 400 `ERR_MALFORMED_MESSAGE`, nothing sent. The exact length is the KMS's
//!   to judge against its manifest (`malformed_share`).
//! - **Share handling** (SEAM-22 INV-KMS-13, INV-KMS-23; SEAM-17 INV-MGT-13): the body is read straight into one
//!   zeroizing buffer (`session::read_secret_body`), re-encoded into a zeroizing packet, sent, and both are wiped on
//!   drop. It is never logged, traced, journalled, audited, put in an error string or echoed: the log line, the audit
//!   record and the answer carry the progress counts, the seal state and the refusal kind only.
//! - **Audit** (SEAM-18 INV-TEL-02; SEAM-22 §3.14 "audit records only officer ID, ceremony ID, outcome"; audit_code
//!   116). The audit share is checked before the body is read: at `mutation-floor` the route is 503
//!   `TEL_AUDIT_RESERVE_FULL` with nothing read or sent. Every submission past the read then writes one J1
//!   `kms.unseal.share_submitted` record ([`audit_record`]) before its answer: the session's principal and session, the
//!   outcome (`accepted`, the KMS's refusal word, `dependency_unavailable`, `answer_invalid`) and the held and
//!   threshold counts. It is built from those values only, never from the share or its length. A record that cannot be
//!   written is 503 `ERR_DEPENDENCY_UNAVAILABLE` (`ERR_OUTCOME_UNKNOWN` when it may be durable), never the KMS's answer.
//! - **KMS end.** One fresh unseal connection per request on `<runtime>/supervisor/kms/supervisor.sock` (`AF_UNIX`
//!   `SOCK_SEQPACKET`; the KMS judges the agent's `SO_PEERCRED` uid): its first packet, the unseal request, makes it an
//!   unseal connection (`nv-stx-kms` `supervisor` module docs, "Mode"), answered by one `UnsealProgress` packet. It
//!   is dialled only while the agent holds a launch it supervises (the relay's rule, `super::kms_relay`), and after the
//!   connect, before any byte is written, the listening peer's sealed `SO_PEERCRED` uid must be the KMS unit account's
//!   (`nvstx-kms`, resolved from `/etc/passwd` at start, [`SupervisorUnseal`]): the share goes to nothing else that could
//!   bind the path. No launch, no resolved account, another peer uid, no connection or no answer is 503
//!   `ERR_DEPENDENCY_UNAVAILABLE` (retryable) with nothing written; an answer that does not decode as the
//!   progress of this op is 500 `ERR_INTERNAL`. A refusal inside the progress (an already submitted share, a set that
//!   does not match the commitment, ...) is the KMS's and is answered 200 with its `refusal` word.
//!
//! **Status** (`GET /v1/system/kms/status`, `system.kms.status.get`; the SEAM-17 owner's ruling of 16 November 2026):
//! the same KMS end asked `GetMemberStatus` (kms-proto admin op `0x0120`), its `UnsealProgress` answered as
//! [`nv_stx_mgmt_api::kms::KmsStatusView`]: the seal state, the threshold and the held count only (the ruling's C1).
//! [`status_route`] reads no body and writes no audit record (a read). Any of `node.admin`, `node.operator`,
//! `node.read-only` and `node.kms-officer` ([`STATUS_ROLES`], no development-mode interim), checked before the KMS-card
//! check, so a caller without one (the claim's restricted session, a principal holding none) gets the same 403 on a KMS
//! card and off one; off a KMS card a caller holding one gets the concealed 404. The KMS end, its launch rule and its
//! peer-uid rule are the share's ([`SupervisorUnseal`]): no answer is 503, an answer that is not the status progress
//! (another op, a refusal, an unknown state) 500.
//!
//! **Interim, owed:** the KMS's own K1 records of the ceremony (`kms.unseal.share_received`, SEAM-22) are its to write;
//! this J1 record is the node's account of who submitted what outcome. The seam documents name the route
//! `S/kms/members/{member_id}/unseal-shares`; this member-local path without a member ID is the SEAM-17 owner's ruled
//! interim (16 November 2026): the member is this card's own KMS, and no member ID crosses the kms-proto request.

use std::sync::Arc;
use std::time::Duration;

use nv_stx_auth::local::StoreError;
use nv_stx_auth::node::journal::NODE_ADMIN_ROLE;
use nv_stx_errors::{err, tel};
use nv_stx_kms_proto::admin::{
    AdminOp, AdminRequest, Body, MAX_SHARE, SealState, SubmitUnsealShare, UnsealProgress,
    UnsealRefusal,
};
use nv_stx_mgmt_api::kms::{
    KmsStatusView, OPERATION, STATUS_PATH, SealStateView, UNSEAL_SHARES_PATH, UnsealProgressView,
    UnsealRefusalView,
};
use nv_stx_telemetry::audit::AuditCodecError;
use nv_stx_types::id::RequestId;
use tokio::io::AsyncRead;

use super::kms_relay::SupervisorScc;
use super::listener::OsEntropy;
use super::local::{ClaimHost, Refusal, request_reconcile};
use super::session::{Answer, Head, read_secret_body};
use nv_stx_auth::session::VerifiedSession;

/// `action` of `kms.unseal.share_submitted`: SEAM-17's MGT audit_code 116, `system.kms.unseal_shares.create` (the
/// registry row's `audit_code`).
pub(crate) const ACTION_UNSEAL_SHARES_CREATE: u32 = 116;
/// The registry row's role (SEAM-14 §3.19 `node.kms-officer`).
pub(crate) const KMS_OFFICER_ROLE: &str = "node.kms-officer";
/// The status row's roles (the SEAM-17 owner's ruling of 16 November 2026): every node role and the officer's, in any
/// mode.
pub(crate) const STATUS_ROLES: [&str; 4] = [
    NODE_ADMIN_ROLE,
    "node.operator",
    "node.read-only",
    KMS_OFFICER_ROLE,
];

/// The bound on the unseal connection's send and receive: inside the request deadline (`listener::HEAD_TIMEOUT`).
const UNSEAL_TIMEOUT: Duration = Duration::from_secs(4);
/// The receive buffer for the answer: far above any valid `UnsealProgress` (five varints); a packet filling it is
/// refused as malformed.
const MAX_ANSWER: usize = 256;

/// Why the KMS end gave no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnsealError {
    /// No launch held, no connection, or the socket failed or closed: retryable.
    Unavailable,
}

/// The KMS end of the route: one unseal request packet in, the one answer packet out.
pub(crate) trait KmsUnseal: Send + Sync {
    /// Sends `packet` (an encoded unseal request: a share, wiped by the caller, or a status read) on a fresh unseal
    /// connection and returns the KMS's one answer packet.
    ///
    /// # Errors
    /// [`UnsealError`].
    fn submit(&self, packet: &[u8]) -> Result<Vec<u8>, UnsealError>;
}

/// The production KMS end: the KMS role's supervisor socket and launch ([`SupervisorScc`], shared with the relay) and
/// the uid of the KMS unit account, the only peer a share is written to.
pub(crate) struct SupervisorUnseal {
    scc: Arc<SupervisorScc>,
    /// The KMS unit account's uid; `None` (unresolved at start) refuses every submission before a dial.
    kms_uid: Option<u32>,
}

impl SupervisorUnseal {
    /// The end over `scc`, writing only to a peer running as `kms_uid`.
    pub(crate) fn new(scc: Arc<SupervisorScc>, kms_uid: Option<u32>) -> Self {
        Self { scc, kms_uid }
    }
}

impl KmsUnseal for SupervisorUnseal {
    fn submit(&self, packet: &[u8]) -> Result<Vec<u8>, UnsealError> {
        // as the relay: nothing is dialled without a launch this agent supervises (fail closed)
        let _launch = self.scc.current().ok_or(UnsealError::Unavailable)?;
        let Some(expected) = self.kms_uid else {
            tracing::warn!(
                socket = %self.scc.socket.display(),
                "kms unseal: the KMS unit account's uid is unresolved; nothing is dialled"
            );
            return Err(UnsealError::Unavailable);
        };
        let conn = nv_stx_net::bind::connect_unix_seqpacket(&self.scc.socket, UNSEAL_TIMEOUT)
            .map_err(|_| UnsealError::Unavailable)?;
        // SEAM-22 INV-KMS-13: an officer share is written only to the KMS unit account, judged by the listening peer's
        // sealed SO_PEERCRED uid after the connect and before any byte (per SEAM-13 INV-ID-58's peer rule)
        let peer = conn.peer().map_err(|_| UnsealError::Unavailable)?;
        let ids = nv_stx_net::proc_ids::current().map_err(|_| UnsealError::Unavailable)?;
        if let Err(why) = nv_stx_net::proc_ids::peer_uid_allowed(peer.uid(), &[expected], ids) {
            tracing::warn!(
                socket = %self.scc.socket.display(),
                expected_uid = expected,
                peer_uid = peer.uid(),
                refusal = %why,
                "kms unseal: the supervisor socket's peer is not the KMS unit account; nothing is written"
            );
            return Err(UnsealError::Unavailable);
        }
        conn.send(packet).map_err(|_| UnsealError::Unavailable)?;
        let mut buf = vec![0u8; MAX_ANSWER];
        let n = conn.recv(&mut buf).map_err(|_| UnsealError::Unavailable)?;
        if n == 0 {
            return Err(UnsealError::Unavailable);
        }
        buf.truncate(n);
        Ok(buf)
    }
}

/// The roles that may submit a share on `host` now: the registry row's [`KMS_OFFICER_ROLE`], and, as an interim,
/// `node.admin` while the node is in development mode (never in production).
fn roles(host: &ClaimHost) -> &'static [&'static str] {
    // per SEAM-22 §3.19 and SEAM-14 §3.19, node.kms-officer is granted "only on a KMS card from the unseal manifest"
    // (nv-stx-auth node/accounts.rs), which is not built yet; until it is, the SEAM-17 owner's ruling of 16 November
    // 2026 admits node.admin in development mode only, so a production card takes the officer role alone
    if super::session::in_development(host) {
        &[KMS_OFFICER_ROLE, NODE_ADMIN_ROLE]
    } else {
        &[KMS_OFFICER_ROLE]
    }
}

/// Whether `head` is this route's request: `POST` on exactly [`UNSEAL_SHARES_PATH`] (a query string is not it).
pub(crate) fn is_route(head: &Head) -> bool {
    head.method == "POST" && head.target == UNSEAL_SHARES_PATH
}

/// Whether `head` is the status route's request: `GET` on exactly [`STATUS_PATH`] (a query string is not it).
pub(crate) fn is_status_route(head: &Head) -> bool {
    head.method == "GET" && head.target == STATUS_PATH
}

/// Serves one status request of the verified `session` (module docs, "Status"): no body is read, nothing is audited.
pub(crate) async fn status_route(session: &VerifiedSession, host: &Arc<ClaimHost>) -> Answer {
    // the role before the route's presence: a caller without one learns nothing about whether this is a KMS card
    if let Err(r) = host.require_any_role(session, &STATUS_ROLES) {
        return Answer::Refused(r);
    }
    // off a KMS card the route is absent
    let Some(end) = host.kms_unseal.clone() else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    let Ok(packet) = AdminRequest::Status.encode_packet() else {
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    let view = match tokio::task::spawn_blocking(move || end.submit(&packet)).await {
        Ok(Ok(answer)) => match status_view(&answer) {
            Some(view) => view,
            None => {
                tracing::warn!(
                    route = STATUS_PATH,
                    answer_len = answer.len(),
                    "kms status: the KMS answer is not the progress of GetMemberStatus"
                );
                return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
            }
        },
        Ok(Err(UnsealError::Unavailable)) => {
            tracing::warn!(
                route = STATUS_PATH,
                "kms status: the KMS role is unavailable on its supervisor socket"
            );
            return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        Err(_) => return Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    };
    tracing::debug!(
        route = STATUS_PATH,
        principal = %session.principal_id.to_text(),
        held = view.held,
        threshold = view.threshold,
        state = ?view.state,
        "kms status: read"
    );
    match serde_json::to_vec(&view) {
        Ok(b) => Answer::Json(200, b),
        Err(_) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

/// Serves one request `request` of the verified `session` (module docs).
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &Arc<ClaimHost>,
    request: &RequestId,
) -> Answer {
    // the published bound (the row's max_bytes, the codec's MAX_SHARE) by Content-Length, on any card and for any
    // verified caller, as every body row's, before a byte of the body is read: it says nothing about this card
    if head.declared > MAX_SHARE {
        return Answer::Refused(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    // the role before the route's presence and before a byte of the body: a caller without it learns nothing about
    // whether this is a KMS card
    if let Err(r) = host.require_any_role(session, roles(host)) {
        return Answer::Refused(r);
    }
    // off a KMS card the route is absent
    let Some(end) = host.kms_unseal.clone() else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    // SEAM-18 INV-TEL-02: the submission changes the KMS's state outside the journal, so the audit share is checked
    // before the body is read and anything is sent: refused rather than performed unaudited
    match host.store.audit_admits_mutation() {
        Ok(true) => {}
        Ok(false) => return Answer::Refused(Refusal::problem(tel::TEL_AUDIT_RESERVE_FULL)),
        Err(_) => return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
    }
    // SEAM-22 INV-KMS-13: the share lands in one zeroizing buffer, bounded by the codec's MAX_SHARE before it is read
    let share = match read_secret_body(s, head, MAX_SHARE).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    let submit = AdminRequest::SubmitUnsealShare(SubmitUnsealShare { share });
    // the codec's field rules (an empty share) refuse before anything is dialled; the error names no byte
    let Ok(packet) = submit.encode_packet() else {
        return Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    };
    drop(submit);
    let sent = tokio::task::spawn_blocking(move || end.submit(&packet)).await;
    let submitted = match sent {
        Ok(Ok(answer)) => match progress_view(&answer) {
            Some(view) => Submitted::Answered(view),
            None => {
                tracing::warn!(
                    route = UNSEAL_SHARES_PATH,
                    answer_len = answer.len(),
                    "kms unseal: the KMS answer is not the progress of SubmitUnsealShare"
                );
                Submitted::Unreadable
            }
        },
        Ok(Err(UnsealError::Unavailable)) => {
            tracing::warn!(
                route = UNSEAL_SHARES_PATH,
                "kms unseal: the KMS role is unavailable on its supervisor socket"
            );
            Submitted::Unavailable
        }
        Err(_) => return Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    };
    // SEAM-18 INV-TEL-02: the J1 record of this submission is durable before the answer (SEAM-22 §3.14: the officer,
    // the outcome and the counts; never a share byte, its length or anything derived from it)
    if let Err(e) = write_audit(host, session, request, submitted) {
        tracing::warn!(
            route = UNSEAL_SHARES_PATH,
            error = ?e,
            outcome = submitted.word(),
            "kms unseal: the submission's J1 audit record was not written"
        );
        return Answer::Refused(match e {
            StoreError::OutcomeUnknown => Refusal::outcome_unknown(request_reconcile(request)),
            _ => Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE),
        });
    }
    let view = match submitted {
        Submitted::Answered(view) => view,
        Submitted::Unavailable => {
            return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        Submitted::Unreadable => return Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    };
    // SEAM-22 INV-KMS-13: the counts, the state and the refusal kind only, never a share byte
    tracing::info!(
        route = UNSEAL_SHARES_PATH,
        principal = %session.principal_id.to_text(),
        held = view.held,
        threshold = view.threshold,
        state = ?view.state,
        refusal = ?view.refusal,
        "kms unseal: officer share submitted"
    );
    match serde_json::to_vec(&view) {
        Ok(b) => Answer::Json(200, b),
        Err(_) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

/// What came of one submission past the read, as its audit record states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Submitted {
    /// The KMS answered with its progress (accepted, or a refusal word inside it).
    Answered(UnsealProgressView),
    /// No answer: no launch, no KMS account peer, no connection or no answer packet.
    Unavailable,
    /// An answer that is not the progress of this op: the KMS may hold the share.
    Unreadable,
}

impl Submitted {
    /// The `KmsUnsealShareSubmitted.outcome` code (audit-event.v1.proto).
    pub(crate) fn code(self) -> u32 {
        match self {
            Submitted::Answered(v) => match v.refusal {
                UnsealRefusalView::None => 1,
                UnsealRefusalView::MalformedShare => 2,
                UnsealRefusalView::NotAnOfficer => 3,
                UnsealRefusalView::AlreadySubmitted => 4,
                UnsealRefusalView::CommitmentMismatch => 5,
                UnsealRefusalView::AlreadyUnsealed => 6,
                UnsealRefusalView::UnsealFailed => 7,
            },
            Submitted::Unavailable => 8,
            Submitted::Unreadable => 9,
        }
    }

    /// The outcome's word, for the log line.
    pub(crate) fn word(self) -> &'static str {
        match self.code() {
            1 => "accepted",
            2 => "malformed_share",
            3 => "not_an_officer",
            4 => "already_submitted",
            5 => "commitment_mismatch",
            6 => "already_unsealed",
            7 => "unseal_failed",
            8 => "dependency_unavailable",
            _ => "answer_invalid",
        }
    }
}

/// Writes the J1 `kms.unseal.share_submitted` record of `submitted` by `session` answering `request` through the
/// journal's audit-only door. Blocking: one `fdatasync`.
fn write_audit(
    host: &ClaimHost,
    session: &VerifiedSession,
    request: &RequestId,
    submitted: Submitted,
) -> Result<(), StoreError> {
    let at = host.store.now_unix_ns().ok_or(StoreError::Unavailable)?;
    let bytes = audit_record(
        *host.node.as_bytes(),
        at,
        session,
        *request.as_bytes(),
        submitted,
    )
    .map_err(|e| {
        tracing::warn!(error = %e, "kms unseal: the audit record could not be encoded");
        StoreError::Unavailable
    })?;
    host.store.append_audit_bytes(&bytes)
}

/// The encoded J1 record (SEAM-18 §3.5) of `submitted` by `session` on `node` at `occurred_unix_ns`, answering
/// `request`: actor the session's principal with the session (the officer), target the node's KMS member (no member
/// ID is known on this member-local path), action 116, the envelope outcome the route's answer (succeeded when the KMS
/// answered, failed `ERR_DEPENDENCY_UNAVAILABLE` without an answer, ambiguous for an unreadable one), details the
/// outcome code and the KMS's counts. It is built from those values only: no share byte or length reaches it.
///
/// # Errors
/// The codec's refusal, or no event ID from the CSPRNG.
pub(crate) fn audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    session: &VerifiedSession,
    request: [u8; 16],
    submitted: Submitted,
) -> Result<Vec<u8>, AuditCodecError> {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    use nv_stx_telemetry::audit::{SCHEMA_VERSION, encode, kinds};
    let id = nv_stx_types::id::AuditEventId::generate(&mut OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| AuditCodecError::Invalid("event_id"))?;
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (held, threshold, seal_state, outcome) = match submitted {
        Submitted::Answered(v) => (
            v.held,
            v.threshold,
            match v.state {
                SealStateView::Sealed => 1,
                SealStateView::Unsealed => 2,
            },
            Outcome::Succeeded(proto::Succeeded {}),
        ),
        Submitted::Unavailable => (
            0,
            0,
            0,
            Outcome::Failed(proto::Failed {
                error_code: err::ERR_DEPENDENCY_UNAVAILABLE
                    .name()
                    .unwrap_or_default()
                    .into(),
            }),
        ),
        Submitted::Unreadable => (0, 0, 0, Outcome::Ambiguous(proto::Ambiguous {})),
    };
    let ev = proto::AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: id.as_bytes().to_vec(),
        kind_code: kinds::KMS_UNSEAL_SHARE_SUBMITTED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: session.principal_id.as_bytes().to_vec(),
                realm: "local".into(),
                session_id: session.session_id.as_bytes().to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "kms_member".into(),
            resource_id: vec![],
        }),
        action: ACTION_UNSEAL_SHARES_CREATE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        request_id: request.to_vec(),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::KmsUnsealShareSubmitted(
                proto::KmsUnsealShareSubmitted {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::HttpNode as i32,
                        operation_name: OPERATION.into(),
                        route_registry_version: 1,
                        accepted_async: false,
                    }),
                    outcome: submitted.code(),
                    held,
                    threshold,
                    seal_state,
                    member_id: Vec::new(),
                },
            )),
        }),
        ..Default::default()
    };
    encode(&ev)
}

/// The strictly decoded `UnsealProgress` in `bytes` answering `op`, with its seal state; `None` for anything else.
fn progress_of(bytes: &[u8], op: AdminOp) -> Option<(UnsealProgress, SealStateView)> {
    let p = UnsealProgress::decode_body(bytes).ok()?;
    if p.op != u32::from(op.code()) {
        return None;
    }
    let state = match p.seal_state()? {
        SealState::Sealed => SealStateView::Sealed,
        SealState::Unsealed => SealStateView::Unsealed,
    };
    Some((p, state))
}

/// The status view of the KMS's answer `bytes`: a strictly decoded `UnsealProgress` of `GetMemberStatus` with no
/// refusal (a status read refuses nothing); `None` for anything else. Its counts and seal state only.
pub(crate) fn status_view(bytes: &[u8]) -> Option<KmsStatusView> {
    let (p, state) = progress_of(bytes, AdminOp::GetMemberStatus)?;
    if p.unseal_refusal()? != UnsealRefusal::None {
        return None;
    }
    Some(KmsStatusView {
        state,
        held: p.received,
        threshold: p.k,
    })
}

/// The JSON view of the KMS's answer `bytes`: a strictly decoded `UnsealProgress` of `SubmitUnsealShare`; `None` for
/// anything else.
pub(crate) fn progress_view(bytes: &[u8]) -> Option<UnsealProgressView> {
    let (p, state) = progress_of(bytes, AdminOp::SubmitUnsealShare)?;
    let refusal = match p.unseal_refusal()? {
        UnsealRefusal::None => UnsealRefusalView::None,
        UnsealRefusal::MalformedShare => UnsealRefusalView::MalformedShare,
        UnsealRefusal::NotAnOfficer => UnsealRefusalView::NotAnOfficer,
        UnsealRefusal::AlreadySubmitted => UnsealRefusalView::AlreadySubmitted,
        UnsealRefusal::CommitmentMismatch => UnsealRefusalView::CommitmentMismatch,
        UnsealRefusal::AlreadyUnsealed => UnsealRefusalView::AlreadyUnsealed,
        UnsealRefusal::UnsealFailed => UnsealRefusalView::UnsealFailed,
    };
    Some(UnsealProgressView {
        state,
        held: p.received,
        threshold: p.k,
        refusal,
    })
}

#[cfg(test)]
pub(crate) mod tests;
