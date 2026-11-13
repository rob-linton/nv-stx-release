//! Storage failpoints over the SCC (S2.13 PR-3; SEAM-17 §3.18.6; the SEAM-17/19 owner's ruling of 13 November 2026):
//! `FaultArm` (tag 7) and `FaultDisarm` (tag 8), agent → nv-stx-storage, answered by `FaultResult` (tag 9).
//!
//! - **Builds.** `FaultArm`, `FaultDisarm`, their checks and the agent's relay exist only with this crate's
//!   `dev-failpoints` feature; without it tags 7 and 8 are unknown to [`super::ScMessage`] and decode as an empty
//!   envelope (no decoder: the ruling's condition 2). `FaultResult` and [`CAP_DEV_FAULTS_V1`] exist in every build, so
//!   a release storage build can answer the typed refusal of a body it does not know.
//! - **Capability.** [`may_relay_dev_faults`]: only to the storage role that offered [`CAP_DEV_FAULTS_V1`] in the
//!   checked `HelloAck` of the same session.
//! - **Relay.** [`relay_fault`] is the agent's whole session for one request: `Hello`, the checked `HelloAck`, the
//!   capability, the caller's audit step (nothing is sent when it fails), the request, its `FaultResult`.

#[cfg(feature = "dev-failpoints")]
use core::fmt;

#[cfg(feature = "dev-failpoints")]
use nv_stx_config::instance_token::InstanceToken;

use super::{CheckedHelloAck, Role};
#[cfg(feature = "dev-failpoints")]
use super::{Hello, ScBody, SccRefusal, SccTransport, all_zero, check_hello_ack, encode_packet};

/// The capability a storage role offers in `HelloAck.capabilities` when it accepts `FaultArm` and `FaultDisarm`: only
/// a `dev-failpoints` build offers it.
///
/// The build split, checked by these doctests (the SEAM-17/18/19 owner's ruling of 13 November 2026, item 2): every
/// build exports the answer side,
/// ```
/// use nv_stx_mgmt_api::scc::{CAP_DEV_FAULTS_V1, FaultResult, FaultState, may_relay_dev_faults};
/// ```
/// and a default-features build exports none of the request side (each block must fail to compile):
#[cfg_attr(
    not(feature = "dev-failpoints"),
    doc = "```compile_fail\nuse nv_stx_mgmt_api::scc::FaultArm;\n```",
    doc = "```compile_fail\nuse nv_stx_mgmt_api::scc::FaultDisarm;\n```",
    doc = "```compile_fail\nuse nv_stx_mgmt_api::scc::FaultSelector;\n```",
    doc = "```compile_fail\nuse nv_stx_mgmt_api::scc::FaultRequest;\n```",
    doc = "```compile_fail\nuse nv_stx_mgmt_api::scc::FaultRelayError;\n```",
    doc = "```compile_fail\nuse nv_stx_mgmt_api::scc::relay_fault;\n```",
    doc = "```compile_fail\nuse nv_stx_mgmt_api::scc::check_fault_arm;\n```"
)]
pub const CAP_DEV_FAULTS_V1: &str = "dev.faults.v1";

/// Whether the agent may send `FaultArm`/`FaultDisarm` to the role behind `ack`: only the storage role, and only when
/// it offered exactly [`CAP_DEV_FAULTS_V1`] in this session's `HelloAck`. Like [`super::may_relay_kms_admin`] it
/// takes only a [`CheckedHelloAck`].
#[must_use]
pub fn may_relay_dev_faults(ack: &CheckedHelloAck) -> bool {
    ack.role == Role::Storage && ack.dev_faults_v1
}

/// `nvstx.mgmt.scc.v1.FaultState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum FaultState {
    /// 0: never sent.
    Unspecified = 0,
    /// `FaultArm`: the entry is live.
    Armed = 1,
    /// `FaultDisarm`: the live entry is gone (with `all`: every entry).
    Disarmed = 2,
    /// `FaultDisarm`: the entry had already ended at `max_hits` or its expiry; its record is gone.
    Ended = 3,
    /// `FaultDisarm`: storage holds no entry under the id (never armed, or armed before a restart).
    NotArmed = 4,
    /// Refused: `error_code` names why; nothing changed.
    Refused = 5,
}

/// Storage's answer to one fault message, or to a body it does not know (`nvstx.mgmt.scc.v1.FaultResult`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FaultResult {
    /// The request's id; empty for a `FaultDisarm` with `all` and for an unknown body.
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    /// [`FaultState`].
    #[prost(enumeration = "FaultState", tag = "2")]
    pub state: i32,
    /// The entry's hits.
    #[prost(uint64, tag = "3")]
    pub hits: u64,
    /// The SEAM-20 code name, set only with [`FaultState::Refused`].
    #[prost(string, tag = "4")]
    pub error_code: String,
    /// The entries a `FaultDisarm` with `all` dropped.
    #[prost(uint32, tag = "5")]
    pub cleared: u32,
}

impl FaultResult {
    /// The refusal of the request `id` with the SEAM-20 code name `code`.
    #[must_use]
    pub fn refused(id: Vec<u8>, code: &str) -> Self {
        Self {
            id,
            state: FaultState::Refused as i32,
            hits: 0,
            error_code: code.to_owned(),
            cleared: 0,
        }
    }
}

/// Length of `FaultArm.id`/`FaultDisarm.id`: the development session (16 bytes) and the console's seq (4, big-endian).
#[cfg(feature = "dev-failpoints")]
pub const FAULT_ID_LEN: usize = 20;
/// Most `max_hits` (SEAM-17 §3.18.6; the console's `FAULT_MAX_HITS` bound).
#[cfg(feature = "dev-failpoints")]
pub const FAULT_MAX_HITS_MAX: u64 = 1_000_000;
/// Most `expires_ms`: one hour (SEAM-17 §3.18.6 "bounded; ≤ 1 h").
#[cfg(feature = "dev-failpoints")]
pub const FAULT_EXPIRES_MS_MAX: u64 = 3_600_000;
/// Longest `FaultSelector.key_prefix`, in bytes (an S3 object key's own bound).
#[cfg(feature = "dev-failpoints")]
pub const MAX_FAULT_KEY_PREFIX_BYTES: usize = 1024;
/// Most live entries storage holds (the agent's registry bound).
#[cfg(feature = "dev-failpoints")]
pub const MAX_STORAGE_FAULTS: usize = 64;

/// The fault id of the console's `seq` in the development session `dev_session`.
#[cfg(feature = "dev-failpoints")]
#[must_use]
pub fn fault_id(dev_session: [u8; 16], seq: u32) -> [u8; FAULT_ID_LEN] {
    let mut id = [0u8; FAULT_ID_LEN];
    let (s, q) = id.split_at_mut(16);
    s.copy_from_slice(&dev_session);
    q.copy_from_slice(&seq.to_be_bytes());
    id
}

/// Whose writes an armed storage failpoint may catch (`nvstx.mgmt.scc.v1.FaultSelector`). `Debug` prints the key
/// prefix's length only.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct FaultSelector {
    /// 16 bytes, not all zero: the `NamespaceId` the write's request context must name.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace_id: Vec<u8>,
    /// 16 bytes, not all zero: the write's `BucketId`.
    #[prost(bytes = "vec", tag = "2")]
    pub bucket_id: Vec<u8>,
    /// 1..=[`MAX_FAULT_KEY_PREFIX_BYTES`] bytes: the object key's prefix.
    #[prost(bytes = "vec", tag = "3")]
    pub key_prefix: Vec<u8>,
}

#[cfg(feature = "dev-failpoints")]
impl fmt::Debug for FaultSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FaultSelector")
            .field("namespace_id", &self.namespace_id)
            .field("bucket_id", &self.bucket_id)
            .field("key_prefix_len", &self.key_prefix.len())
            .finish()
    }
}

/// Arms one storage failpoint, agent → nv-stx-storage (`nvstx.mgmt.scc.v1.FaultArm`).
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FaultArm {
    /// [`FAULT_ID_LEN`] bytes, not all zero ([`fault_id`]).
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    /// A SEAM-05 §3.29 name; storage re-checks it against its own compiled set.
    #[prost(string, tag = "2")]
    pub failpoint: String,
    /// Required.
    #[prost(message, optional, tag = "3")]
    pub selector: Option<FaultSelector>,
    /// 1..=[`FAULT_MAX_HITS_MAX`].
    #[prost(uint64, tag = "4")]
    pub max_hits: u64,
    /// 1..=[`FAULT_EXPIRES_MS_MAX`], from storage's receipt, on its monotonic clock.
    #[prost(uint64, tag = "5")]
    pub expires_ms: u64,
    /// 16 bytes: the nvcc/1 request that asked (logged, never acted on).
    #[prost(bytes = "vec", tag = "6")]
    pub request_id: Vec<u8>,
}

/// Disarms one storage failpoint or, with `all`, every one (`nvstx.mgmt.scc.v1.FaultDisarm`).
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FaultDisarm {
    /// As `FaultArm.id`; empty with `all`.
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    /// Every entry (a development-mode transition, the agent's start).
    #[prost(bool, tag = "2")]
    pub all: bool,
    /// 16 bytes, or empty (a transition has no request).
    #[prost(bytes = "vec", tag = "3")]
    pub request_id: Vec<u8>,
}

/// The form check of `a` (the proto's field rules), which storage runs before anything else and the agent before it
/// sends: `None` when every rule holds, else the rule broken. Whether the failpoint is compiled is storage's own check.
#[cfg(feature = "dev-failpoints")]
#[must_use]
pub fn check_fault_arm(a: &FaultArm) -> Option<&'static str> {
    let id16 = |b: &[u8]| b.len() == 16 && !all_zero(b);
    if a.id.len() != FAULT_ID_LEN || all_zero(&a.id) {
        return Some("id is not 20 bytes, or is all zero");
    }
    let Some(s) = &a.selector else {
        return Some("selector is missing");
    };
    if !id16(&s.namespace_id) || !id16(&s.bucket_id) {
        return Some("selector namespace_id or bucket_id is not a 16-byte ID");
    }
    if s.key_prefix.is_empty() || s.key_prefix.len() > MAX_FAULT_KEY_PREFIX_BYTES {
        return Some("selector key_prefix is not 1..=1024 bytes");
    }
    if !(1..=FAULT_MAX_HITS_MAX).contains(&a.max_hits) {
        return Some("max_hits is not 1..=1000000");
    }
    if !(1..=FAULT_EXPIRES_MS_MAX).contains(&a.expires_ms) {
        return Some("expires_ms is not 1..=3600000");
    }
    if a.request_id.len() != 16 {
        return Some("request_id is not 16 bytes");
    }
    None
}

/// One request [`relay_fault`] carries.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FaultRequest {
    /// `FaultArm`.
    Arm(FaultArm),
    /// `FaultDisarm`.
    Disarm(FaultDisarm),
}

#[cfg(feature = "dev-failpoints")]
impl FaultRequest {
    fn id(&self) -> &[u8] {
        match self {
            Self::Arm(a) => &a.id,
            Self::Disarm(d) => &d.id,
        }
    }

    fn body(self) -> ScBody {
        match self {
            Self::Arm(a) => ScBody::FaultArm(a),
            Self::Disarm(d) => ScBody::FaultDisarm(d),
        }
    }
}

/// Why [`relay_fault`] sent nothing, or got no answer. Carries no prefix byte.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultRelayError {
    /// The request does not fit one SCC packet; nothing was sent.
    Oversize,
    /// The role's `HelloAck` failed [`check_hello_ack`]; the request was not sent.
    Refused(SccRefusal),
    /// The checked role is not storage offering [`CAP_DEV_FAULTS_V1`] in this session; the request was not sent.
    NotOffered,
    /// The caller's audit step failed; the request was not sent.
    Audit,
    /// The socket failed or timed out, the role closed, or it answered with another message, another id or bytes
    /// that do not decode.
    Unavailable,
}

#[cfg(feature = "dev-failpoints")]
impl fmt::Display for FaultRelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize => f.write_str("the fault request does not fit one SCC packet"),
            Self::Refused(r) => write!(f, "the role's HelloAck was refused: {r}"),
            Self::NotOffered => f.write_str("the role did not offer dev.faults.v1 in this session"),
            Self::Audit => f.write_str("the audit record was not written; nothing was sent"),
            Self::Unavailable => f.write_str("the SCC session failed or got no FaultResult"),
        }
    }
}

#[cfg(feature = "dev-failpoints")]
impl std::error::Error for FaultRelayError {}

/// The agent's relay of one fault request over a fresh SCC session `t` to the storage role launched with `token`
/// (the SEAM-17/19 owner's ruling of 13 November 2026, condition 1): `Hello`; the role's `HelloAck` checked as
/// [`Role::Storage`]; [`may_relay_dev_faults`] on THIS session's ack (never a remembered one); then `audit`, the
/// caller's record of the request, and only if it returns `true` the request; then its `FaultResult`, which must
/// carry the request's id. The caller has already checked the mode, the grant and the bound.
///
/// # Errors
/// [`FaultRelayError`]; every error but [`FaultRelayError::Unavailable`] means the request did not leave this process.
#[cfg(feature = "dev-failpoints")]
pub fn relay_fault<T: SccTransport + ?Sized>(
    t: &mut T,
    token: &InstanceToken,
    request: FaultRequest,
    audit: &mut dyn FnMut() -> bool,
) -> Result<FaultResult, FaultRelayError> {
    let id = request.id().to_vec();
    // encoded first, so an oversize request is refused before the session opens
    let packet = encode_packet(request.body()).map_err(|_| FaultRelayError::Oversize)?;
    let hello =
        encode_packet(ScBody::Hello(Hello::current())).map_err(|_| FaultRelayError::Oversize)?;
    t.send(&hello).map_err(|_| FaultRelayError::Unavailable)?;
    let ack = match next(t)? {
        ScBody::HelloAck(ack) => ack,
        _ => return Err(FaultRelayError::Unavailable),
    };
    let checked = check_hello_ack(token, Role::Storage, &ack).map_err(FaultRelayError::Refused)?;
    // the ruling's condition 1: this session's HelloAck offered the capability
    if !may_relay_dev_faults(&checked) {
        return Err(FaultRelayError::NotOffered);
    }
    // the ruling's condition 1: the audit record is written before the send; no record, no send
    if !audit() {
        return Err(FaultRelayError::Audit);
    }
    t.send(&packet).map_err(|_| FaultRelayError::Unavailable)?;
    match next(t)? {
        ScBody::FaultResult(r) if r.id == id => Ok(r),
        _ => Err(FaultRelayError::Unavailable),
    }
}

#[cfg(feature = "dev-failpoints")]
fn next<T: SccTransport + ?Sized>(t: &mut T) -> Result<ScBody, FaultRelayError> {
    super::next(t).map_err(|_| FaultRelayError::Unavailable)
}
