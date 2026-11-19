//! Replication over `nvkms-peer/1` (SEAM-22 §3.13; WP-D4-07 S5.7 slice 3): the openraft network of a KMS member.
//!
//! Every openraft RPC between members is one `CONSENSUS` frame and its answer, carried only on a session whose hello
//! exchange and §3.13 peer admission passed on both ends ([`PeerSession`], INV-KMS-09). The admitted peer may only
//! speak for itself: a vote or append whose sender is another member closes the session.
//!
//! The transport here is [`peer_link`], an in-process loopback that carries whole frames (24-byte header ‖ body) as
//! bytes, for the engine harness. The TLS listener `kms.peer` 7461 (SEAM-12, `kms-mtls-v1`) replaces it in the
//! service; what that TLS session says about the far end arrives as [`PeerTlsFacts`]. Several members in one process
//! are never quorum or HA evidence (SEAM-22).
//!
//! Not here yet: snapshots travel as `SNAPSHOT_CHUNK` with member add (slice 5), so `install_snapshot` answers
//! unreachable; unseal frames are slice 4.

// openraft's `RaftNetwork` signatures fix the error type to `openraft::error::RPCError`, which is large; boxing it in
// the helper would only be unboxed again at the trait boundary.
#![allow(clippy::result_large_err)]

use core::fmt;
use std::sync::Arc;

use openraft::error::{InstallSnapshotError, PayloadTooLarge, RPCError, RaftError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{EmptyNode, Raft};
use tokio::sync::mpsc;

use nv_stx_types::id::{KeyAuthorityId, KmsMemberId};

use super::adapter::KmsRaftConfig;
use super::codec::{
    decode_entry, decode_opt_log_id, decode_vote, encode_entry, encode_opt_log_id, encode_vote,
};
use super::peer::{
    PEER_HEADER_LEN, PEER_MAX_BODY, PeerAdmissionDecision, PeerAdmissionFacts,
    PeerAdmissionRefusal, PeerAdmitError, PeerFrameError, PeerFrameHeader, PeerFrameType,
    PeerGateError, PeerHelloView, PeerMemberView, PeerRole, PeerSession,
};
use crate::state::records::TrustDomain;

type C = KmsRaftConfig;

/// Frames buffered per direction of a loopback link.
const LINK_DEPTH: usize = 64;

/// Why a peer link failed. Every variant closes the session; none carries body bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerNetError {
    /// The link went away (the far end closed, refused admission or stopped).
    LinkClosed,
    /// A header the codec refuses.
    Frame(PeerFrameError),
    /// The session gate refused the frame.
    Gate(PeerGateError),
    /// The far end failed the §3.13 peer admission checks (`KMS_MEMBER_NOT_ADMITTED`).
    Refused(PeerAdmissionRefusal),
    /// A frame type with no place at this point of the exchange.
    UnexpectedFrame(PeerFrameType),
    /// A body that does not decode.
    Body(&'static str),
    /// The admitted member is not the one dialled, or has no consensus node ID.
    WrongPeer,
    /// The admitted peer sent a vote or append in another member's name.
    Impersonation,
}

impl fmt::Display for PeerNetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerNetError::LinkClosed => f.write_str("nvkms-peer/1: link closed"),
            PeerNetError::Frame(e) => write!(f, "nvkms-peer/1: frame refused: {e}"),
            PeerNetError::Gate(e) => e.fmt(f),
            PeerNetError::Refused(e) => e.fmt(f),
            PeerNetError::UnexpectedFrame(t) => write!(f, "nvkms-peer/1: unexpected {t:?}"),
            PeerNetError::Body(what) => write!(f, "nvkms-peer/1: body refused: {what}"),
            PeerNetError::WrongPeer => f.write_str("nvkms-peer/1: admitted peer is not the target"),
            PeerNetError::Impersonation => {
                f.write_str("nvkms-peer/1: consensus message in another member's name")
            }
        }
    }
}

impl std::error::Error for PeerNetError {}

// ---- loopback link ----------------------------------------------------------------------------------------------

/// One end of a loopback link: whole frames as bytes, in order.
#[derive(Debug)]
pub struct PeerLinkEnd {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

/// A connected pair of loopback ends (engine harness transport).
pub fn peer_link() -> (PeerLinkEnd, PeerLinkEnd) {
    let (a_tx, b_rx) = mpsc::channel(LINK_DEPTH);
    let (b_tx, a_rx) = mpsc::channel(LINK_DEPTH);
    (
        PeerLinkEnd { tx: a_tx, rx: a_rx },
        PeerLinkEnd { tx: b_tx, rx: b_rx },
    )
}

// ---- hello body ---------------------------------------------------------------------------------------------------

/// The largest `admission_result` a hello carries: a SEAM-13 admission decision is at most 4 KiB (§3.10).
pub const HELLO_ADMISSION_RESULT_MAX: usize = 4096;

/// Encodes the hello fields the §3.13 checks compare: `authority_id`(16) ‖ `epoch` u32 ‖ `member_id`(16) ‖
/// `trust_domain` (u8 length ‖ text) ‖ `admission_result` (u16 length ‖ the signed SEAM-13 service decision for the
/// sender's `kms` leaf, at most [`HELLO_ADMISSION_RESULT_MAX`] bytes; empty when the sender holds none), big-endian.
/// [PROPOSED reading: the remaining §3.13 hello fields and `peer.proto` arrive with later slices.]
///
/// # Errors
/// `Body` for an `admission_result` over [`HELLO_ADMISSION_RESULT_MAX`] or a trust domain over 255 bytes: a sender
/// never emits a hello its peer must refuse.
pub fn encode_hello(h: &PeerHelloView) -> Result<Vec<u8>, PeerNetError> {
    let td = h.trust_domain.as_str().as_bytes();
    let td_len = u8::try_from(td.len()).map_err(|_| PeerNetError::Body("hello trust domain"))?;
    let adm = h.admission_result.as_slice();
    let adm_len = u16::try_from(adm.len())
        .ok()
        .filter(|&n| usize::from(n) <= HELLO_ADMISSION_RESULT_MAX)
        .ok_or(PeerNetError::Body("hello admission_result"))?;
    let mut b = Vec::with_capacity(16 + 4 + 16 + 1 + td.len() + 2 + adm.len());
    b.extend_from_slice(h.authority_id.as_bytes());
    b.extend_from_slice(&h.epoch.to_be_bytes());
    b.extend_from_slice(h.member_id.as_bytes());
    b.push(td_len);
    b.extend_from_slice(td);
    b.extend_from_slice(&adm_len.to_be_bytes());
    b.extend_from_slice(adm);
    Ok(b)
}

/// Decodes [`encode_hello`]'s bytes; a short, long or invalid body, or an `admission_result` over
/// [`HELLO_ADMISSION_RESULT_MAX`], is refused (before it is copied).
///
/// # Errors
/// `Body` for any malformed hello.
pub fn decode_hello(b: &[u8]) -> Result<PeerHelloView, PeerNetError> {
    const FIXED: usize = 16 + 4 + 16 + 1;
    let bad = PeerNetError::Body("hello");
    if b.len() < FIXED + 2 {
        return Err(bad);
    }
    let arr16 = |o: usize| -> Result<[u8; 16], PeerNetError> {
        b.get(o..o + 16)
            .and_then(|s| s.try_into().ok())
            .ok_or(PeerNetError::Body("hello"))
    };
    let authority_id = KeyAuthorityId::from_bytes(arr16(0)?).map_err(|_| bad.clone())?;
    let epoch = u32::from_be_bytes(
        b.get(16..20)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| bad.clone())?,
    );
    let member_id = KmsMemberId::from_bytes(arr16(20)?).map_err(|_| bad.clone())?;
    let len = usize::from(b[36]);
    let td_end = FIXED + len;
    let adm_len = b
        .get(td_end..td_end + 2)
        .map(|s| usize::from(u16::from_be_bytes([s[0], s[1]])))
        .ok_or_else(|| bad.clone())?;
    if adm_len > HELLO_ADMISSION_RESULT_MAX || b.len() != td_end + 2 + adm_len {
        return Err(bad);
    }
    let td = core::str::from_utf8(&b[FIXED..td_end]).map_err(|_| bad.clone())?;
    let trust_domain = TrustDomain::new(td).map_err(|_| bad)?;
    Ok(PeerHelloView {
        authority_id,
        epoch,
        member_id,
        trust_domain,
        admission_result: b[td_end + 2..].to_vec(),
    })
}

// ---- consensus body -----------------------------------------------------------------------------------------------

const MSG_APPEND_REQ: u8 = 1;
const MSG_APPEND_RESP: u8 = 2;
const MSG_VOTE_REQ: u8 = 3;
const MSG_VOTE_RESP: u8 = 4;
const MSG_FAILED: u8 = 5;

const APPEND_SUCCESS: u8 = 0;
const APPEND_PARTIAL: u8 = 1;
const APPEND_CONFLICT: u8 = 2;
const APPEND_HIGHER_VOTE: u8 = 3;

/// The openraft message a `CONSENSUS` frame carries (§3.13 "opaque library message bytes"; this is candidate (b)'s
/// form, OD-KMS-02). Values inside use the adapter's `KCE1` encodings.
#[derive(Debug)]
pub enum ConsensusMsg {
    /// Replication or heartbeat from the leader.
    AppendReq(AppendEntriesRequest<C>),
    /// Its answer.
    AppendResp(AppendEntriesResponse<u64>),
    /// A candidate's vote request.
    VoteReq(VoteRequest<u64>),
    /// Its answer.
    VoteResp(VoteResponse<u64>),
    /// The far end's engine failed on the request; the outcome is unknown.
    Failed,
}

fn put(b: &mut Vec<u8>, v: &[u8]) -> Result<(), PeerNetError> {
    let n = u32::try_from(v.len()).map_err(|_| PeerNetError::Body("value too long"))?;
    b.extend_from_slice(&n.to_be_bytes());
    b.extend_from_slice(v);
    Ok(())
}

/// Encodes a consensus message.
///
/// # Errors
/// `Body` if an entry does not encode.
pub fn encode_msg(m: &ConsensusMsg) -> Result<Vec<u8>, PeerNetError> {
    let mut b = Vec::new();
    match m {
        ConsensusMsg::AppendReq(r) => {
            b.push(MSG_APPEND_REQ);
            put(&mut b, &encode_vote(&r.vote))?;
            put(&mut b, &encode_opt_log_id(&r.prev_log_id))?;
            put(&mut b, &encode_opt_log_id(&r.leader_commit))?;
            let n = u32::try_from(r.entries.len()).map_err(|_| PeerNetError::Body("entries"))?;
            b.extend_from_slice(&n.to_be_bytes());
            for e in &r.entries {
                put(
                    &mut b,
                    &encode_entry(e).map_err(|_| PeerNetError::Body("entry"))?,
                )?;
            }
        }
        ConsensusMsg::AppendResp(r) => {
            b.push(MSG_APPEND_RESP);
            match r {
                AppendEntriesResponse::Success => b.push(APPEND_SUCCESS),
                AppendEntriesResponse::PartialSuccess(id) => {
                    b.push(APPEND_PARTIAL);
                    put(&mut b, &encode_opt_log_id(id))?;
                }
                AppendEntriesResponse::Conflict => b.push(APPEND_CONFLICT),
                AppendEntriesResponse::HigherVote(v) => {
                    b.push(APPEND_HIGHER_VOTE);
                    put(&mut b, &encode_vote(v))?;
                }
            }
        }
        ConsensusMsg::VoteReq(r) => {
            b.push(MSG_VOTE_REQ);
            put(&mut b, &encode_vote(&r.vote))?;
            put(&mut b, &encode_opt_log_id(&r.last_log_id))?;
        }
        ConsensusMsg::VoteResp(r) => {
            b.push(MSG_VOTE_RESP);
            put(&mut b, &encode_vote(&r.vote))?;
            b.push(u8::from(r.vote_granted));
            put(&mut b, &encode_opt_log_id(&r.last_log_id))?;
        }
        ConsensusMsg::Failed => b.push(MSG_FAILED),
    }
    Ok(b)
}

struct Cursor<'a> {
    b: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PeerNetError> {
        if self.b.len() < n {
            return Err(PeerNetError::Body("truncated"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, PeerNetError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, PeerNetError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn value(&mut self) -> Result<&'a [u8], PeerNetError> {
        let n = usize::try_from(self.u32()?).map_err(|_| PeerNetError::Body("length"))?;
        self.take(n)
    }
    fn finish(&self) -> Result<(), PeerNetError> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(PeerNetError::Body("trailing bytes"))
        }
    }
}

fn val<T, E>(r: Result<T, E>, what: &'static str) -> Result<T, PeerNetError> {
    r.map_err(|_| PeerNetError::Body(what))
}

/// Decodes [`encode_msg`]'s bytes; an unknown kind, a value the adapter codec refuses, a short body or trailing bytes
/// are refused.
///
/// # Errors
/// `Body` naming what failed.
pub fn decode_msg(b: &[u8]) -> Result<ConsensusMsg, PeerNetError> {
    let mut c = Cursor { b };
    let m = match c.u8()? {
        MSG_APPEND_REQ => {
            let vote = val(decode_vote(c.value()?), "vote")?;
            let prev_log_id = val(decode_opt_log_id(c.value()?), "log id")?;
            let leader_commit = val(decode_opt_log_id(c.value()?), "log id")?;
            let n = c.u32()?;
            // every entry takes at least its 4-byte length, so a count beyond the body is refused before allocation
            if usize::try_from(n).ok().is_none_or(|n| n > c.b.len() / 4) {
                return Err(PeerNetError::Body("entries"));
            }
            let mut entries = Vec::new();
            for _ in 0..n {
                entries.push(val(decode_entry(c.value()?), "entry")?);
            }
            ConsensusMsg::AppendReq(AppendEntriesRequest {
                vote,
                prev_log_id,
                leader_commit,
                entries,
            })
        }
        MSG_APPEND_RESP => ConsensusMsg::AppendResp(match c.u8()? {
            APPEND_SUCCESS => AppendEntriesResponse::Success,
            APPEND_PARTIAL => {
                AppendEntriesResponse::PartialSuccess(val(decode_opt_log_id(c.value()?), "log id")?)
            }
            APPEND_CONFLICT => AppendEntriesResponse::Conflict,
            APPEND_HIGHER_VOTE => {
                AppendEntriesResponse::HigherVote(val(decode_vote(c.value()?), "vote")?)
            }
            _ => return Err(PeerNetError::Body("append response")),
        }),
        MSG_VOTE_REQ => {
            let vote = val(decode_vote(c.value()?), "vote")?;
            let last_log_id = val(decode_opt_log_id(c.value()?), "log id")?;
            ConsensusMsg::VoteReq(VoteRequest { vote, last_log_id })
        }
        MSG_VOTE_RESP => {
            let vote = val(decode_vote(c.value()?), "vote")?;
            let vote_granted = match c.u8()? {
                0 => false,
                1 => true,
                _ => return Err(PeerNetError::Body("vote granted")),
            };
            let last_log_id = val(decode_opt_log_id(c.value()?), "log id")?;
            ConsensusMsg::VoteResp(VoteResponse {
                vote,
                vote_granted,
                last_log_id,
            })
        }
        MSG_FAILED => ConsensusMsg::Failed,
        _ => return Err(PeerNetError::Body("message kind")),
    };
    c.finish()?;
    Ok(m)
}

/// The admitted peer speaks only for itself: a request names its sender in its vote, which must be the peer's
/// consensus node ID. Answers never arrive as requests.
///
/// # Errors
/// `Impersonation` for a request in another member's name; `UnexpectedFrame` for an answer sent as a request.
pub fn check_sender(peer: u64, m: &ConsensusMsg) -> Result<(), PeerNetError> {
    let sender = match m {
        ConsensusMsg::AppendReq(r) => r.vote.leader_id.node_id,
        ConsensusMsg::VoteReq(r) => r.vote.leader_id.node_id,
        _ => return Err(PeerNetError::UnexpectedFrame(PeerFrameType::Consensus)),
    };
    if sender == peer {
        Ok(())
    } else {
        Err(PeerNetError::Impersonation)
    }
}

// ---- admission context --------------------------------------------------------------------------------------------

/// What one member holds for peer admission: its own hello and its committed membership view.
#[derive(Clone, Debug)]
pub struct PeerMemberContext {
    /// This member's hello (its authority, epoch, member ID and trust domain are the ones the checks compare against).
    pub hello: PeerHelloView,
    /// The committed membership.
    pub committed: Vec<PeerMemberView>,
    /// Approved pending joins.
    pub pending_joins: Vec<PeerMemberView>,
    /// Removed member IDs.
    pub removed: Vec<KmsMemberId>,
    /// The consensus node ID each member runs as.
    pub node_ids: Vec<(KmsMemberId, u64)>,
}

impl PeerMemberContext {
    fn node_id(&self, m: KmsMemberId) -> Option<u64> {
        self.node_ids
            .iter()
            .find(|(id, _)| *id == m)
            .map(|(_, n)| *n)
    }
}

/// What this end's TLS session (`kms-mtls-v1`) and the verifier say about the far end of one link.
#[derive(Clone, Copy, Debug)]
pub struct PeerTlsFacts {
    /// The far end's `kms`-plane chain verified.
    pub chain_valid: bool,
    /// SHA-256 of the SPKI the far end presented.
    pub peer_spki_sha256: [u8; 32],
    /// The verifier's decision for that certificate.
    pub admission: Option<PeerAdmissionDecision>,
    /// The negotiated profile was checked.
    pub tls_profile_verified: bool,
    /// The hardening digest the far end's admission evidence carries.
    pub presented_hardening_digest: Option<[u8; 32]>,
}

// ---- session over a link ------------------------------------------------------------------------------------------

/// An `nvkms-peer/1` session over one link. Any failure closes it.
#[derive(Debug)]
pub struct PeerConn {
    session: PeerSession,
    link: PeerLinkEnd,
    /// The admitted far end's consensus node ID (set by the handshake).
    peer: u64,
}

impl PeerConn {
    fn fail(&mut self, e: PeerNetError) -> PeerNetError {
        self.session.close();
        e
    }

    /// The admitted far end's consensus node ID.
    pub fn peer(&self) -> u64 {
        self.peer
    }

    async fn send(&mut self, t: PeerFrameType, body: &[u8]) -> Result<(), PeerNetError> {
        self.session.send(t).map_err(PeerNetError::Gate)?;
        let body_len = match u32::try_from(body.len()) {
            Ok(n) => n,
            Err(_) => {
                return Err(self.fail(PeerNetError::Frame(PeerFrameError::Oversize(u32::MAX))));
            }
        };
        let h = match (PeerFrameHeader {
            frame_type: t,
            body_len,
        })
        .encode()
        {
            Ok(h) => h,
            Err(e) => return Err(self.fail(PeerNetError::Frame(e))),
        };
        let mut f = Vec::with_capacity(PEER_HEADER_LEN + body.len());
        f.extend_from_slice(&h);
        f.extend_from_slice(body);
        if self.link.tx.send(f).await.is_err() {
            return Err(self.fail(PeerNetError::LinkClosed));
        }
        Ok(())
    }

    async fn recv(&mut self) -> Result<(PeerFrameType, Vec<u8>), PeerNetError> {
        let Some(mut f) = self.link.rx.recv().await else {
            return Err(self.fail(PeerNetError::LinkClosed));
        };
        let Some(h) = f
            .get(..PEER_HEADER_LEN)
            .and_then(|s| <&[u8; PEER_HEADER_LEN]>::try_from(s).ok())
        else {
            return Err(self.fail(PeerNetError::Body("short frame")));
        };
        let h = match PeerFrameHeader::decode(h) {
            Ok(h) => h,
            Err(e) => return Err(self.fail(PeerNetError::Frame(e))),
        };
        let body = f.split_off(PEER_HEADER_LEN);
        if u32::try_from(body.len()).ok() != Some(h.body_len) {
            return Err(self.fail(PeerNetError::Body("length")));
        }
        self.session
            .receive(h.frame_type)
            .map_err(PeerNetError::Gate)?;
        Ok((h.frame_type, body))
    }

    /// Runs the §3.13 checks on the far end's hello and binds the session to the admitted member's node ID.
    fn admit(
        &mut self,
        ctx: &PeerMemberContext,
        tls: &PeerTlsFacts,
        hello: &PeerHelloView,
    ) -> Result<u64, PeerNetError> {
        let facts = PeerAdmissionFacts {
            chain_valid: tls.chain_valid,
            peer_spki_sha256: tls.peer_spki_sha256,
            admission: tls.admission,
            tls_profile_verified: tls.tls_profile_verified,
            presented_hardening_digest: tls.presented_hardening_digest,
            hello,
            authority_id: ctx.hello.authority_id,
            epoch: ctx.hello.epoch,
            trust_domain: &ctx.hello.trust_domain,
            committed: &ctx.committed,
            pending_joins: &ctx.pending_joins,
            removed: &ctx.removed,
        };
        let a = self.session.admit(&facts).map_err(|e| match e {
            PeerAdmitError::Gate(g) => PeerNetError::Gate(g),
            PeerAdmitError::Refused(r) => PeerNetError::Refused(r),
        })?;
        // consensus is between committed members; a pending join waits for its learner entry (slice 5)
        if a.pending_join {
            return Err(self.fail(PeerNetError::WrongPeer));
        }
        match ctx.node_id(a.member_id) {
            Some(n) => {
                self.peer = n;
                Ok(n)
            }
            None => Err(self.fail(PeerNetError::WrongPeer)),
        }
    }
}

/// Opens a session as the initiator: `PEER_HELLO`, then the far end's `PEER_HELLO_ACK`, then admission of the far end,
/// which must be the member running as `target`.
///
/// # Errors
/// Any link, codec, gate or admission failure, or `WrongPeer`.
pub async fn initiate(
    link: PeerLinkEnd,
    ctx: &PeerMemberContext,
    tls: &PeerTlsFacts,
    target: u64,
) -> Result<PeerConn, PeerNetError> {
    let mut c = PeerConn {
        session: PeerSession::new(PeerRole::Initiator),
        link,
        peer: 0,
    };
    let mine = match encode_hello(&ctx.hello) {
        Ok(b) => b,
        Err(e) => return Err(c.fail(e)),
    };
    c.send(PeerFrameType::PeerHello, &mine).await?;
    let (t, body) = c.recv().await?;
    if t != PeerFrameType::PeerHelloAck {
        return Err(c.fail(PeerNetError::UnexpectedFrame(t)));
    }
    let hello = match decode_hello(&body) {
        Ok(h) => h,
        Err(e) => return Err(c.fail(e)),
    };
    if c.admit(ctx, tls, &hello)? != target {
        return Err(c.fail(PeerNetError::WrongPeer));
    }
    Ok(c)
}

/// Accepts a session as the responder: the far end's `PEER_HELLO`, this member's `PEER_HELLO_ACK`, then admission of
/// the far end. A refused far end is dropped with nothing more sent.
///
/// # Errors
/// Any link, codec, gate or admission failure.
pub async fn respond(
    link: PeerLinkEnd,
    ctx: &PeerMemberContext,
    tls: &PeerTlsFacts,
) -> Result<PeerConn, PeerNetError> {
    let mut c = PeerConn {
        session: PeerSession::new(PeerRole::Responder),
        link,
        peer: 0,
    };
    let (t, body) = c.recv().await?;
    if t != PeerFrameType::PeerHello {
        return Err(c.fail(PeerNetError::UnexpectedFrame(t)));
    }
    let hello = match decode_hello(&body) {
        Ok(h) => h,
        Err(e) => return Err(c.fail(e)),
    };
    let mine = match encode_hello(&ctx.hello) {
        Ok(b) => b,
        Err(e) => return Err(c.fail(e)),
    };
    c.send(PeerFrameType::PeerHelloAck, &mine).await?;
    c.admit(ctx, tls, &hello)?;
    Ok(c)
}

/// Answers the admitted far end's `CONSENSUS` frames from this member's engine until the link or session ends; returns
/// why it ended.
pub async fn serve(mut conn: PeerConn, raft: Raft<C>) -> PeerNetError {
    loop {
        let (t, body) = match conn.recv().await {
            Ok(x) => x,
            Err(e) => return e,
        };
        if t != PeerFrameType::Consensus {
            return conn.fail(PeerNetError::UnexpectedFrame(t));
        }
        let msg = match decode_msg(&body).and_then(|m| check_sender(conn.peer, &m).map(|()| m)) {
            Ok(m) => m,
            Err(e) => return conn.fail(e),
        };
        let reply = match msg {
            ConsensusMsg::AppendReq(r) => raft
                .append_entries(r)
                .await
                .map_or(ConsensusMsg::Failed, ConsensusMsg::AppendResp),
            ConsensusMsg::VoteReq(r) => raft
                .vote(r)
                .await
                .map_or(ConsensusMsg::Failed, ConsensusMsg::VoteResp),
            // check_sender let only requests through
            _ => ConsensusMsg::Failed,
        };
        let sent = match encode_msg(&reply) {
            Ok(b) => conn.send(PeerFrameType::Consensus, &b).await,
            Err(e) => Err(conn.fail(e)),
        };
        if let Err(e) = sent {
            return e;
        }
    }
}

// ---- openraft network ---------------------------------------------------------------------------------------------

/// How a member reaches another: the harness loopback, later the TLS dialer of `kms.peer` 7461.
pub trait PeerDialer: Send + Sync + 'static {
    /// Opens a link from `from` to the member running as `target`, with what this end's TLS session says about the
    /// far end; `None` if it cannot be reached.
    fn dial(&self, from: u64, target: u64) -> Option<(PeerLinkEnd, PeerTlsFacts)>;
}

/// openraft's network factory for one member over `nvkms-peer/1`.
#[derive(Clone)]
pub struct PeerNetworkFactory {
    node_id: u64,
    ctx: Arc<PeerMemberContext>,
    dialer: Arc<dyn PeerDialer>,
}

impl PeerNetworkFactory {
    /// The network of the member running as `node_id` with admission context `ctx`.
    pub fn new(node_id: u64, ctx: Arc<PeerMemberContext>, dialer: Arc<dyn PeerDialer>) -> Self {
        PeerNetworkFactory {
            node_id,
            ctx,
            dialer,
        }
    }
}

/// One member's client to another: a session opened on first use and reopened after any failure.
pub struct PeerNetwork {
    from: u64,
    target: u64,
    ctx: Arc<PeerMemberContext>,
    dialer: Arc<dyn PeerDialer>,
    conn: Option<PeerConn>,
}

impl RaftNetworkFactory<C> for PeerNetworkFactory {
    type Network = PeerNetwork;
    async fn new_client(&mut self, target: u64, _node: &EmptyNode) -> PeerNetwork {
        PeerNetwork {
            from: self.node_id,
            target,
            ctx: Arc::clone(&self.ctx),
            dialer: Arc::clone(&self.dialer),
            conn: None,
        }
    }
}

impl PeerNetwork {
    /// One request and its answer. The session is taken out for the exchange and put back only after a whole
    /// exchange whose answer is of the kind `answers` accepts: frames carry no correlation ID, so a call openraft
    /// cancels (its per-RPC deadline drops this future between send and receive) drops the link with it, and the next
    /// call never reads a stale answer as its own (which would let the leader count entries a follower never stored).
    async fn call(
        &mut self,
        body: &[u8],
        answers: fn(&ConsensusMsg) -> bool,
    ) -> Result<ConsensusMsg, PeerNetError> {
        let mut c = match self.conn.take() {
            Some(c) => c,
            None => {
                let (link, tls) = self
                    .dialer
                    .dial(self.from, self.target)
                    .ok_or(PeerNetError::LinkClosed)?;
                initiate(link, &self.ctx, &tls, self.target).await?
            }
        };
        c.send(PeerFrameType::Consensus, body).await?;
        let (t, b) = c.recv().await?;
        if t != PeerFrameType::Consensus {
            return Err(c.fail(PeerNetError::UnexpectedFrame(t)));
        }
        let m = decode_msg(&b)?;
        if !answers(&m) {
            return Err(PeerNetError::Body("answer kind"));
        }
        self.conn = Some(c);
        Ok(m)
    }

    /// Encodes `m`; a body over the frame limit asks openraft for a smaller batch.
    fn body<E: std::error::Error>(
        m: &ConsensusMsg,
        entries: usize,
    ) -> Result<Vec<u8>, RPCError<u64, EmptyNode, E>> {
        let b = encode_msg(m).map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        if u32::try_from(b.len())
            .ok()
            .is_none_or(|n| n > PEER_MAX_BODY)
        {
            let hint = u64::try_from(entries / 2).unwrap_or(1).max(1);
            return Err(RPCError::PayloadTooLarge(
                PayloadTooLarge::new_entries_hint(hint),
            ));
        }
        Ok(b)
    }
}

fn unreachable<E: std::error::Error>(e: &PeerNetError) -> RPCError<u64, EmptyNode, E> {
    RPCError::Unreachable(Unreachable::new(e))
}

impl RaftNetwork<C> for PeerNetwork {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<C>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, EmptyNode, RaftError<u64>>> {
        let n = rpc.entries.len();
        let body = Self::body(&ConsensusMsg::AppendReq(rpc), n)?;
        let answers =
            |m: &ConsensusMsg| matches!(m, ConsensusMsg::AppendResp(_) | ConsensusMsg::Failed);
        match self.call(&body, answers).await {
            Ok(ConsensusMsg::AppendResp(r)) => Ok(r),
            Ok(_) => Err(unreachable(&PeerNetError::Body(
                "the far end's engine failed",
            ))),
            Err(e) => Err(unreachable(&e)),
        }
    }

    async fn install_snapshot(
        &mut self,
        _rpc: InstallSnapshotRequest<C>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, EmptyNode, RaftError<u64, InstallSnapshotError>>,
    > {
        // snapshots travel as SNAPSHOT_CHUNK with member add (S5.7 slice 5), never inside CONSENSUS
        Err(unreachable(&PeerNetError::UnexpectedFrame(
            PeerFrameType::SnapshotChunk,
        )))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, EmptyNode, RaftError<u64>>> {
        let body = Self::body(&ConsensusMsg::VoteReq(rpc), 0)?;
        let answers =
            |m: &ConsensusMsg| matches!(m, ConsensusMsg::VoteResp(_) | ConsensusMsg::Failed);
        match self.call(&body, answers).await {
            Ok(ConsensusMsg::VoteResp(r)) => Ok(r),
            Ok(_) => Err(unreachable(&PeerNetError::Body(
                "the far end's engine failed",
            ))),
            Err(e) => Err(unreachable(&e)),
        }
    }
}

#[cfg(test)]
#[path = "peer_net_tests.rs"]
mod tests;
