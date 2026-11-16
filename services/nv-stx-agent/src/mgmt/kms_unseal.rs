//! `POST /v1/system/kms/unseal-shares` on `agent.mgmt` of a KMS card (`system.kms.unseal_shares.create`; WP-D3-14
//! task 5, MASTER_PLAN S4.14; SEAM-22 §3.14 U2, the member-local officer ceremony): an operator submits one officer
//! unseal share to this card's sealed nv-stx-kms. The agent sends it to its own KMS as `SubmitUnsealShare` (kms-proto
//! admin op `0x0121`) over the KMS supervisor socket and answers the KMS's `UnsealProgress` as JSON
//! ([`nv_stx_mgmt_api::kms::UnsealProgressView`]). Never the share.
//!
//! - **Who.** A normal operator session at node authority holding `node.admin` (the registry row's roles), checked
//!   before a byte of the body is read: no session is 401, the claim's restricted session or an account without the
//!   role 403 `AUZ_DENIED`. Never a service caller's client certificate (that is the KmsAdmin relay's,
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
//!   drop. It is never logged, traced, journalled, audited, put in an error string or echoed: the log line and the
//!   answer carry the progress counts, the seal state and the refusal kind only.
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
//! **Interim, owed:** no audit record is written for a submission yet (the row's `audit_code` is null, as the relay's):
//! the KMS's own K1 stream is the place for the ceremony's events, and the unseal connection carries no actor. The
//! seam documents name the route `S/kms/members/{member_id}/unseal-shares` with role `node.kms-officer`; this slice
//! serves the member-local route without a member ID under `node.admin`, the node role the agent can gate today.

use std::sync::Arc;
use std::time::Duration;

use nv_stx_errors::err;
use nv_stx_kms_proto::admin::{
    AdminOp, AdminRequest, Body, MAX_SHARE, SealState, SubmitUnsealShare, UnsealProgress,
    UnsealRefusal,
};
use nv_stx_mgmt_api::kms::{
    SealStateView, UNSEAL_SHARES_PATH, UnsealProgressView, UnsealRefusalView,
};
use tokio::io::AsyncRead;

use super::kms_relay::SupervisorScc;
use super::local::{ClaimHost, Refusal};
use super::session::{Answer, Head, read_secret_body};
use nv_stx_auth::session::VerifiedSession;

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
    /// Sends `packet` (an encoded unseal request, wiped by the caller) on a fresh unseal connection and returns the
    /// KMS's one answer packet.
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
                route = UNSEAL_SHARES_PATH,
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
                route = UNSEAL_SHARES_PATH,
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

/// Whether `head` is this route's request: `POST` on exactly [`UNSEAL_SHARES_PATH`] (a query string is not it).
pub(crate) fn is_route(head: &Head) -> bool {
    head.method == "POST" && head.target == UNSEAL_SHARES_PATH
}

/// Serves one request of the verified `session` (module docs).
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &Arc<ClaimHost>,
) -> Answer {
    // the role first, before the route's presence and before a byte of the body: a caller without it learns nothing
    // about whether this is a KMS card
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // the published bound (the row's max_bytes, the codec's MAX_SHARE) by Content-Length, on any card, before a byte of
    // the body is read
    if head.declared > MAX_SHARE {
        return Answer::Refused(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    // off a KMS card the route is absent
    let Some(end) = host.kms_unseal.clone() else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    // SEAM-22 INV-KMS-13: the share lands in one zeroizing buffer, bounded by the codec's MAX_SHARE before it is read
    let share = match read_secret_body(s, head, MAX_SHARE).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    let request = AdminRequest::SubmitUnsealShare(SubmitUnsealShare { share });
    // the codec's field rules (an empty share) refuse before anything is dialled; the error names no byte
    let Ok(packet) = request.encode_packet() else {
        return Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    };
    drop(request);
    let sent = tokio::task::spawn_blocking(move || end.submit(&packet)).await;
    let answer = match sent {
        Ok(Ok(a)) => a,
        Ok(Err(UnsealError::Unavailable)) => {
            tracing::warn!(
                route = UNSEAL_SHARES_PATH,
                "kms unseal: the KMS role is unavailable on its supervisor socket"
            );
            return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        Err(_) => return Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    };
    let Some(view) = progress_view(&answer) else {
        tracing::warn!(
            route = UNSEAL_SHARES_PATH,
            answer_len = answer.len(),
            "kms unseal: the KMS answer is not the progress of SubmitUnsealShare"
        );
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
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

/// The JSON view of the KMS's answer `bytes`: a strictly decoded `UnsealProgress` of `SubmitUnsealShare`; `None` for
/// anything else.
pub(crate) fn progress_view(bytes: &[u8]) -> Option<UnsealProgressView> {
    let p = UnsealProgress::decode_body(bytes).ok()?;
    if p.op != u32::from(AdminOp::SubmitUnsealShare.code()) {
        return None;
    }
    let state = match p.seal_state()? {
        SealState::Sealed => SealStateView::Sealed,
        SealState::Unsealed => SealStateView::Unsealed,
    };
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
mod tests;
