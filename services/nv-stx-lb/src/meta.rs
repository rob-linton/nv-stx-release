//! The lb's C2 META client (WP-D0-16 P5-3d-1; plan `PLANS/implementation/notes/WP-D0-16-P5-3d-s3-pipeline.md` §3
//! P5-3d-1): `LookupCredential` (method 4), `ReadPolicyState` (method 8, only with feature bit 15 negotiated),
//! `ResolveRead` (method 1), `ListObjects` (method 10) and `ListBuckets` (method 11), (S4.20)
//! `AppendMeterCheckpoint` (method 7) and (S4.21 5b-2b) `OwnMeterProducer` (method 15, no envelope scope), each one
//! unary stream on the storage session
//! ([`crate::session::streams`]).
//!
//! Each call, in order, through the owners' code and never a second copy of it:
//! 1. the body: SEAM-03's `nv_stx_metadata::lb_adapter::wire::encode_*` (its shape check first);
//! 2. the envelope: the caller's [`MetaHeader`] (SEAM-08 §3.4; the generation fields are the caller's: this module
//!    invents none), checked with `nv_stx_rpc::meta::validate_meta_envelope` against the negotiated features before it
//!    is sent, so method 8 without bit 15 is refused here and never sent (SEAM-08 INV-RPC-05);
//! 3. one REQUEST with END_STREAM, then the stream's RESPONSE within the envelope's own `budget_ms` (SEAM-08
//!    INV-RPC-27); a unary call's RESPONSE is terminal, so it must carry END_STREAM;
//! 4. `nv_stx_rpc::meta::take_response_body`: an `OK` answer's own body, within its bound, into a zeroizing buffer; a
//!    non-`OK` answer without a body is its `ErrorStatus`, classified by SEAM-20's `map::rpc` decoder as a read and
//!    returned with its code unchanged (SEAM-08 §3.28 "Responses"); anything else is refused;
//! 5. SEAM-03's strict `decode_*` (the credential answer against the endpoint's namespace, the policy answer against
//!    its request, the read plan against its window).
//!
//! The signing key of a `CredentialAnswer` stays in `Zeroizing` buffers and SEAM-03's `SigningKey`; nothing here logs a
//! body, a key or an object key (SEAM-08 INV-RPC-19).

use core::num::NonZeroU64;
use std::time::Duration;

use nv_stx_errors::map::rpc::{Call, DecodedStatus, decode_missing, decode_status};
use nv_stx_errors::{Deadline, ErrorCode, HopReserve, NvStxError, auz, err, md};
use nv_stx_metadata::lb_adapter::wire;
use nv_stx_metadata::lb_adapter::{
    AppendMeterCheckpoint, AppendMeterCheckpointResult, CredentialAnswer, LbReadPlan, ListBuckets,
    ListBucketsAnswer, ListObjects, ListObjectsAnswer, ListParts, ListPartsAnswer, ListUploads,
    ListUploadsAnswer, LookupCredential, OwnMeterProducerAnswer, PolicyStateAnswer,
    ReadPolicyState, ResolveRead,
};
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, cluster_membership_key, decode_cluster_membership,
};
use nv_stx_rpc::exec::service;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::meta::{self as rpc_meta, method};
use nv_stx_rpc::proto;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::RequestId;
use prost::Message as _;
use zeroize::Zeroizing;

use crate::session::streams::{Client, Ending, Inbound, OpenError};
use crate::signing::{CredentialFetch, FetchError};

/// The request header of one META call (SEAM-08 §3.4, §3.5). Every value is the caller's: the `RequestId` from the lb
/// kernel's minter, the scope and generations from the endpoint and namespace view (plan §6 Q1), the budget left of
/// the client request's deadline, its `TraceContext` and the configuration generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetaHeader {
    /// SEAM-02 `RequestId`.
    pub(crate) request_id: RequestId,
    /// SEAM-08 `EnvelopeScope`: the namespace this stream binds (INV-RPC-01).
    pub(crate) scope: proto::EnvelopeScope,
    /// The client request's deadline on this node's monotonic clock (SEAM-20 §3.13). Each call forwards what is left
    /// of it after the hop reserve (`Deadline::forward`, `HopReserve::STANDARD`) as `budget_ms`, and waits for the
    /// stream's open, the REQUEST's send and the answer together within that forwarded budget (#652 review MED-1).
    pub(crate) deadline: Deadline,
    /// SEAM-18 `TraceContext` v1.
    pub(crate) trace: [u8; 32],
    /// SEAM-19 `ConfigGeneration`.
    pub(crate) config_generation: NonZeroU64,
}

/// (S4.21 5b-2b) The request header of a META call that binds no namespace: `OwnMeterProducer` (method 15), an
/// infrastructure read whose envelope carries no `EnvelopeScope` (SEAM-08 INV-RPC-01; `validate_header_unscoped`).
/// The other values are as in [`MetaHeader`].
#[cfg_attr(
    feature = "bed-file-identity",
    allow(
        dead_code,
        reason = "a bed build installs its configured producer; only its tests ask"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InfraHeader {
    /// SEAM-02 `RequestId`.
    pub(crate) request_id: RequestId,
    /// The call's deadline on this node's monotonic clock.
    pub(crate) deadline: Deadline,
    /// SEAM-18 `TraceContext` v1.
    pub(crate) trace: [u8; 32],
    /// SEAM-19 `ConfigGeneration`.
    pub(crate) config_generation: NonZeroU64,
}

/// The envelope header values of one call: a [`MetaHeader`]'s (scoped) or an [`InfraHeader`]'s (no scope).
#[derive(Clone, Copy, Debug)]
struct Head<'a> {
    request_id: &'a RequestId,
    scope: Option<&'a proto::EnvelopeScope>,
    deadline: Deadline,
    trace: &'a [u8; 32],
    config_generation: NonZeroU64,
}

impl MetaHeader {
    fn head(&self) -> Head<'_> {
        Head {
            request_id: &self.request_id,
            scope: Some(&self.scope),
            deadline: self.deadline,
            trace: &self.trace,
            config_generation: self.config_generation,
        }
    }
}

impl InfraHeader {
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(
            dead_code,
            reason = "a bed build installs its configured producer; only its tests ask"
        )
    )]
    fn head(&self) -> Head<'_> {
        Head {
            request_id: &self.request_id,
            scope: None,
            deadline: self.deadline,
            trace: &self.trace,
            config_generation: self.config_generation,
        }
    }
}

/// Why a META call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MetaError {
    /// Refused by the lb before anything was sent: `status` names the SEAM-08 rule.
    Refused {
        /// The status of the rule.
        status: RpcStatus,
        /// The rule.
        rule: &'static str,
    },
    /// Storage answered non-`OK`: its status and its `ErrorStatus` as SEAM-20 classified it, code unchanged.
    Peer {
        /// The answer's `RpcStatus` (`None` for an unknown number).
        status: Option<RpcStatus>,
        /// The decoded `ErrorStatus`.
        error: Box<DecodedStatus>,
    },
    /// The answer broke a carriage or SEAM-03 shape rule: it is never used.
    Malformed {
        /// The rule.
        rule: &'static str,
    },
    /// No answer within the call's budget.
    Timeout,
    /// The stream ended without an answer.
    Lost(Ending),
    /// (Fix round 3e) A `CredentialAnswer` naming another namespace than the endpoint's: SEAM-03's decoder refused it
    /// with `rule` ([`FOREIGN_NAMESPACE_REJECT`]) and handed nothing of it back. The signing path answers it as an
    /// unknown key and raises its rate-limited alarm (`crate::signing::FetchError::ForeignNamespace`).
    ForeignNamespace {
        /// The decoder's rule.
        rule: &'static str,
    },
}

impl MetaError {
    /// A stable class name for logs.
    pub(crate) fn class(&self) -> &'static str {
        match self {
            MetaError::Refused { .. } => "refused",
            MetaError::Peer { .. } => "peer",
            MetaError::Malformed { .. } => "malformed",
            MetaError::Timeout => "timeout",
            MetaError::Lost(_) => "lost",
            MetaError::ForeignNamespace { .. } => "foreign_namespace",
        }
    }

    /// The SEAM-20 code of a credential lookup that failed this way (the signing path's codes): storage's own code
    /// unchanged; an answer outside its shape `AUZ_DEPENDENCY_UNAVAILABLE` (CP-019 failed; as the cache's own shape
    /// check; never `AUZ_PROVIDER_UNAVAILABLE`, which SEAM-14 §6 keeps for an external authentication provider); no
    /// answer `AUZ_DEPENDENCY_UNAVAILABLE` (the uncached path's 503 in an outage); an answer naming another namespace
    /// `AUZ_CREDENTIAL_UNKNOWN`, the code of a key that exists nowhere (fix round 3e).
    pub(crate) fn credential_code(&self) -> ErrorCode {
        match self {
            MetaError::Peer { error, .. } => error.code,
            MetaError::Malformed { .. } => auz::AUZ_DEPENDENCY_UNAVAILABLE,
            MetaError::Refused { status, .. } => refused_code(*status),
            MetaError::Timeout | MetaError::Lost(_) => auz::AUZ_DEPENDENCY_UNAVAILABLE,
            // SEAM-14 INV-AUZ-41: a foreign-namespace answer is answered as a miss, never as a peer failure (503)
            MetaError::ForeignNamespace { .. } => auz::AUZ_CREDENTIAL_UNKNOWN,
        }
    }

    /// (P5-3d-2, plan D7.6) The SEAM-20 code of a `ReadPolicyState` that failed this way. A peer's code passes through
    /// only if it is one SEAM-03 §3.16 lets `ReadPolicyState` answer with ([`POLICY_PEER_CODES`]); any other code is an
    /// answer outside the contract: `ERR_INTERNAL`, logged. A load or availability refusal ([`OVERLOAD_PEER_CODES`])
    /// also passes, on every C2 call: a retryable 503, never a 500. The rest as [`MetaError::credential_code`].
    pub(crate) fn policy_code(&self) -> ErrorCode {
        match self {
            MetaError::Peer { error, .. } => {
                // SEAM-03 INV-MD-34: a non-OK answer outside the closed set is never passed to the client as is
                if POLICY_PEER_CODES.contains(&error.code)
                    || OVERLOAD_PEER_CODES.contains(&error.code)
                {
                    error.code
                } else {
                    tracing::error!(
                        err.code = error.code.name(),
                        "a storage ReadPolicyState answered a code outside SEAM-03 §3.16's set"
                    );
                    err::ERR_INTERNAL
                }
            }
            other => other.credential_code(),
        }
    }

    /// (S6.23 MAJOR-B) The `Retry-After` hint, in milliseconds, of a peer's refusal whose code `c` the lb passes to the
    /// client as is (CP-019's held-key 503, `MD_AUTHORITY_UNAVAILABLE`, carries one). `None` for any other answer, and
    /// for a peer code the lb rewrote, so a hint never rides on a code it was not sent with.
    pub(crate) fn retry_after_for(&self, c: ErrorCode) -> Option<u32> {
        match self {
            MetaError::Peer { error, .. } if error.code == c => {
                error.retry_after.map(|r| r.as_millis())
            }
            _ => None,
        }
    }

    /// The answer is `ResolveRead`'s concealed refusal of a key with no current version (SEAM-03 §3.16 item (f): an
    /// absent head, or one whose `current` is empty after a DELETE).
    pub(crate) fn is_not_found(&self) -> bool {
        matches!(self, MetaError::Peer { error, .. } if error.code == err::ERR_CONCEALED_NOT_FOUND)
    }

    /// The SEAM-20 code of a C2 `ListObjects` that failed this way: the codes only `ListObjects` answers
    /// ([`LIST_PEER_CODES`]: a token that does not open, a guard that moved since the decision, no trusted time) pass
    /// through; the rest as [`MetaError::policy_code`] (the acceptance, folder and availability codes it shares).
    pub(crate) fn list_code(&self) -> ErrorCode {
        match self {
            // S4.6 slice 3b review H2: no storage of this pool lists versions yet: 501, as before slice 3b, never a
            // head page in its place
            MetaError::Refused { rule, .. } if *rule == LIST_VERSIONS_UNNEGOTIATED => {
                err::ERR_FEATURE_NOT_INSTALLED
            }
            MetaError::Peer { error, .. } if LIST_PEER_CODES.contains(&error.code) => error.code,
            other => other.policy_code(),
        }
    }

    /// The SEAM-20 code of a `ListParts` that failed this way: the concealed unknown upload passes through (NoSuchUpload
    /// 404 by resource), as do [`LIST_PEER_CODES`]; every other answer is as [`MetaError::policy_code`].
    pub(crate) fn parts_code(&self) -> ErrorCode {
        match self {
            MetaError::Peer { error, .. }
                if error.code == err::ERR_CONCEALED_NOT_FOUND
                    || LIST_PEER_CODES.contains(&error.code) =>
            {
                error.code
            }
            other => other.policy_code(),
        }
    }

    /// The SEAM-20 code of a `ResolveRead` that failed this way (#735 follow-up). A missing key passes through
    /// ([`RESOLVE_MISS_CODES`]: SEAM-03 §3.16 item (f) answers an absent ObjectHead or current version
    /// `ERR_CONCEALED_NOT_FOUND`; `IO_NOT_FOUND` is the object path's own miss), so the client gets `NoSuchKey` 404. A
    /// key of another namespace and a key that exists nowhere answer alike (SEAM-03 INV-MD-34). The two retryable
    /// refusals of item (f) pass through too ([`RESOLVE_RETRY_CODES`]), each rendering its kind's `ServiceUnavailable`
    /// 503. Every other answer is as [`MetaError::policy_code`].
    pub(crate) fn resolve_code(&self) -> ErrorCode {
        match self {
            // SEAM-07 INV-S3-14: a miss renders as the own-scope NoSuchKey, whichever namespace the key is in
            MetaError::Peer { error, .. } if RESOLVE_MISS_CODES.contains(&error.code) => error.code,
            MetaError::Peer { error, .. } if RESOLVE_RETRY_CODES.contains(&error.code) => {
                error.code
            }
            // (S4.7 task 3) a pin the chosen session cannot carry: nothing was sent; a retryable 503, never a 500 and
            // never an unpinned read in its place
            MetaError::Refused { rule, .. } if *rule == RESOLVE_PIN_UNNEGOTIATED => {
                auz::AUZ_DEPENDENCY_UNAVAILABLE
            }
            other => other.policy_code(),
        }
    }
}

impl MetaError {
    /// The SEAM-20 code of a C2 `ListBuckets` that failed this way: a guard that moved since the read and a namespace
    /// over the listing bound pass through; the rest as [`MetaError::policy_code`].
    pub(crate) fn bucket_list_code(&self) -> ErrorCode {
        match self {
            MetaError::Peer { error, .. } if BUCKET_LIST_PEER_CODES.contains(&error.code) => {
                error.code
            }
            other => other.policy_code(),
        }
    }
}

/// The codes a `ListBuckets` answers non-`OK` with beyond [`POLICY_PEER_CODES`] (CP-019 `lb_adapter_buckets`): a policy
/// guard that no longer matches the read, and a namespace holding more buckets than one answer lists.
pub(crate) const BUCKET_LIST_PEER_CODES: [ErrorCode; 2] =
    [auz::AUZ_POLICY_CHANGED, md::MD_BOUND_EXCEEDED];

/// The codes a `ListObjects` answers non-`OK` with beyond [`POLICY_PEER_CODES`] (CP-019 `lb_adapter_list`): every
/// continuation-token failure (SEAM-07 §3.13, rendered 400 `InvalidArgument`), a policy guard that no longer matches the
/// decision, and a store without trusted time.
pub(crate) const LIST_PEER_CODES: [ErrorCode; 3] = [
    md::MD_TOKEN_INVALID,
    auz::AUZ_POLICY_CHANGED,
    auz::AUZ_TIME_UNTRUSTED,
];

/// The retryable refusals SEAM-03 §3.16 item (f) lets a `ResolveRead` answer besides a miss: `AUZ_POLICY_CHANGED` (the
/// verified context no longer holds at the read timestamp; OD-MD-32, `stale_generation`) and `AUZ_TIME_UNTRUSTED` (no
/// trusted time; `freshness_unavailable`). Both render `ServiceUnavailable` 503 (SEAM-20 §3.20 kind defaults), never a
/// 500. The pilot relay does not yet run SEAM-14 §3.11's one re-read and re-evaluation before answering
/// `AUZ_POLICY_CHANGED`; the client's retry is a fresh request that re-reads policy.
/// (S4.7 task 3) `MD_SELECTION_MOVED` too: a pinned `ResolveRead` whose head moved (kind `overloaded`, `SlowDown`
/// 503); the pipeline decides and resolves once more before it answers it.
pub(crate) const RESOLVE_RETRY_CODES: [ErrorCode; 3] = [
    auz::AUZ_POLICY_CHANGED,
    auz::AUZ_TIME_UNTRUSTED,
    md::MD_SELECTION_MOVED,
];

/// (#735 follow-up) The codes a `ResolveRead` answers a missing key with: SEAM-03 §3.16 item (f)'s concealed miss and
/// the object path's `IO_NOT_FOUND`. Both render `NoSuchKey` 404 for an object (SEAM-20 §3.20 `not_found` by resource).
pub(crate) const RESOLVE_MISS_CODES: [ErrorCode; 2] = [
    err::ERR_CONCEALED_NOT_FOUND,
    nv_stx_errors::io::IO_NOT_FOUND,
];

/// (P5-3d-2) The codes a `ReadPolicyState` may answer non-`OK` with (SEAM-03 §3.16 skeleton item (d), §6): the
/// assignment refusal (the lb rereads its endpoint view and retries once), the concealed unknown-key refusal (refresh
/// once), the folder refusal, and the availability codes.
pub(crate) const POLICY_PEER_CODES: [ErrorCode; 7] = [
    auz::AUZ_SERVICE_NOT_ASSIGNED,
    md::MD_GUARD_KEY_UNKNOWN,
    err::ERR_FEATURE_DISABLED,
    auz::AUZ_DEPENDENCY_UNAVAILABLE,
    auz::AUZ_PROVIDER_UNAVAILABLE,
    err::ERR_DEPENDENCY_UNAVAILABLE,
    err::ERR_DEADLINE_EXCEEDED,
];

/// The load and availability codes any C2 call may be refused with, which pass on every C2 call
/// ([`MetaError::policy_code`] and the codes that delegate to it) as a retryable 503, `ServiceUnavailable` or `SlowDown`
/// by kind (`schemas/errors/s3-mapping.v1.toml`), never as the 500 an answer outside the contract gets:
/// - storage shedding load (its session admission is full): SEAM-20's `ERR_RESERVE_EXHAUSTED`, kind
///   `resource_exhausted`;
/// - CP-019 mapping a TiKV failure (SEAM-03 §3.16 (d), §3.7a; a `ServerIsBusy` past the client's backoff included):
///   `MD_QUORUM_UNAVAILABLE` (kind `quorum_unavailable`) and `MD_AUTHORITY_UNAVAILABLE` (kind `authority_unavailable`),
///   both `backoff` (SEAM-03 §6);
/// - CP-019 mapping a TiKV `KeyError` (§3.7a: a lock or write conflict, such as a lock a killed transaction left
///   behind): `MD_CONFLICT`, kind `overloaded` (`SlowDown` 503), `backoff`. The S1.14 recovery matrix (#951) saw a
///   ResolveRead answer it right after a TiKV or storage kill, and the DELETE got 500.
pub(crate) const OVERLOAD_PEER_CODES: [ErrorCode; 4] = [
    err::ERR_RESERVE_EXHAUSTED,
    md::MD_QUORUM_UNAVAILABLE,
    md::MD_AUTHORITY_UNAVAILABLE,
    md::MD_CONFLICT,
];

/// (P5-3d-2, #652 review LOW-2) A refusal of the lb's own is mapped by its cause, never to one retryable 503: a full
/// stream table or a draining session is load (`AUZ_DEPENDENCY_UNAVAILABLE`, 503); a budget too short to forward is
/// `ERR_DEADLINE_TOO_SHORT`; every other refusal (a body over `max_frame_body`, a request outside its SEAM-03 shape, an
/// envelope scope other than the endpoint's, a structural envelope rule) is the lb's own defect, `ERR_INTERNAL`.
fn refused_code(status: RpcStatus) -> ErrorCode {
    match status {
        RpcStatus::ResourceExhausted | RpcStatus::Draining => auz::AUZ_DEPENDENCY_UNAVAILABLE,
        RpcStatus::DeadlineExceeded => err::ERR_DEADLINE_TOO_SHORT,
        _ => err::ERR_INTERNAL,
    }
}

/// The rule a versions-mode `ListObjects` is refused by on a session without bit 21 `meta.list-versions`.
pub(crate) const LIST_VERSIONS_UNNEGOTIATED: &str =
    "a versions-mode ListObjects needs bit 21 meta.list-versions negotiated";

/// (S4.20) The rule an `AppendMeterCheckpoint` is refused by on a session without bit 14 `meta.meter-checkpoint`.
pub(crate) const METER_UNNEGOTIATED: &str =
    "an AppendMeterCheckpoint needs bit 14 meta.meter-checkpoint negotiated";

/// (S4.21 5b-2b) The rule an `OwnMeterProducer` is refused by on a session without bit 14 `meta.meter-checkpoint`
/// (storage does not serve it there: never sent).
pub(crate) const OWN_PRODUCER_UNNEGOTIATED: &str =
    "an OwnMeterProducer needs bit 14 meta.meter-checkpoint negotiated";

/// (S4.20) The rule an `AppendMeterCheckpoint` over one frame is refused by (OD-RPC-19 (a): never split, never sent).
pub(crate) const METER_OVER_FRAME: &str =
    "an AppendMeterCheckpoint request exceeds one frame (OD-RPC-19 (a))";

/// (S4.7 task 3) The rule a pinned `ResolveRead` is refused by on a session without bit 24 `meta.resolve-pin` (a
/// session to an older storage formed after the decision): never sent unpinned instead.
pub(crate) const RESOLVE_PIN_UNNEGOTIATED: &str =
    "a pinned ResolveRead needs bit 24 meta.resolve-pin negotiated";

fn refused(status: RpcStatus, rule: &'static str) -> MetaError {
    MetaError::Refused { status, rule }
}

/// The `ShapeReject::why` of SEAM-03's `CredentialAnswer::check_namespace` (nv-stx-metadata `lb_adapter.rs`); the
/// `meta::tests` case `a_foreign_namespace_answer_is_rejected_by_its_namespace_rule` pins that the decoder still uses it,
/// so a foreign answer always reaches [`MetaError::ForeignNamespace`] (an unknown key's answer), never `Malformed` (503).
const FOREIGN_NAMESPACE_REJECT: &str = "answer namespace differs from the endpoint's";

fn malformed(rule: &'static str) -> MetaError {
    MetaError::Malformed { rule }
}

impl From<OpenError> for MetaError {
    fn from(e: OpenError) -> MetaError {
        match e {
            // SEAM-08 INV-RPC-16: a full stream table refuses the call; it never evicts an open stream
            OpenError::TooManyStreams => refused(
                RpcStatus::ResourceExhausted,
                "the session's max_streams are open",
            ),
            OpenError::IdsExhausted => refused(
                RpcStatus::ResourceExhausted,
                "the session's stream ids are spent",
            ),
            OpenError::NotReady => refused(RpcStatus::Draining, "the session is draining"),
            OpenError::TooLarge => refused(
                RpcStatus::ProtocolViolation,
                "the envelope is over max_frame_body",
            ),
            OpenError::Lost => MetaError::Lost(Ending::Lost),
            // WP-D3-17 L2b: a revoked storage serves nothing more on this session; nothing was sent, as a draining one
            OpenError::NotAdmitted => refused(
                RpcStatus::Draining,
                "storage's admission decision is revoked",
            ),
        }
    }
}

/// The C2 META client over the storage sessions.
///
/// Each call goes to the next session in turn. Storage answers a META call on the session's own thread, one at a
/// time. So on a single session every lb request's lookups, `ReadPolicyState` calls included, queued behind each
/// other and behind that session's exec work. On the b1 bed, a 1 MiB PUT's authorization took 14 ms at c1 and 215 ms
/// at c32, and the queue capped PUT near 61 obj/s.
///
/// Clones share the sessions: `main` keeps one to put a re-established session in a lost one's place
/// ([`MetaClient::replace`]).
#[derive(Clone, Debug)]
pub(crate) struct MetaClient {
    sessions: std::sync::Arc<[std::sync::RwLock<Client>]>,
    /// Per place: its session is lost (set by `main` after READY, cleared by [`MetaClient::replace`]).
    lost: std::sync::Arc<[std::sync::atomic::AtomicBool]>,
    /// D503: per place, its session task has ended ([`MetaClient::mark_lost`]); a place only `lost` is a running session
    /// of a node another of whose sessions ended ([`MetaClient::mark_suspect`]).
    ended: std::sync::Arc<[std::sync::atomic::AtomicBool]>,
    /// D503: per place, the storage target (node) its session dials: a call lost before any answer is retried once on a
    /// place of another node.
    targets: std::sync::Arc<[usize]>,
    next: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// S6.23 M5a (lb owner MED-1): the membership META places are routed by, and per place its session's storage node
    /// ([`MetaClient::with_membership`], [`MetaClient::set_node`]); `None`: no filter (none wired). CP-021
    /// builds only: the membership view lives in the S3 front end.
    #[cfg(feature = "provider-cp-021")]
    routing: Option<MetaRouting>,
}

/// S6.23 M5a: a META client's membership view and each place's storage node.
#[cfg(feature = "provider-cp-021")]
#[derive(Clone, Debug)]
struct MetaRouting {
    view: std::sync::Arc<crate::membership::MembershipView>,
    nodes: std::sync::Arc<[std::sync::RwLock<[u8; 16]>]>,
}

/// The place for turn `turn` of `n`: the turn's own place, or the next one whose session is not lost (#830 review
/// MED-2). When every place is lost, the next one whose session still runs (D503: a place only suspect, [`MetaClient::
/// mark_suspect`]); only when every session has ended is the turn's own place used (its call fails: the 503 it then
/// deserves).
fn live_place(
    turn: usize,
    n: usize,
    lost: impl Fn(usize) -> bool,
    ended: impl Fn(usize) -> bool,
) -> usize {
    let n = n.max(1);
    let order = || (0..n).map(|k| (turn.wrapping_add(k)) % n);
    order()
        .find(|&i| !lost(i))
        .or_else(|| order().find(|&i| !ended(i)))
        .unwrap_or(turn % n)
}

fn flag(flags: &[std::sync::atomic::AtomicBool], i: usize) -> bool {
    flags
        .get(i)
        .is_some_and(|l| l.load(std::sync::atomic::Ordering::Acquire))
}

impl MetaClient {
    /// A client on `session` alone.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn new(session: Client) -> MetaClient {
        Self::over(vec![session]).unwrap_or_else(|| unreachable!("one session"))
    }

    /// A client over `sessions`, taken in turn, all on one storage target; `None` for none.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn over(sessions: Vec<Client>) -> Option<MetaClient> {
        Self::over_targets(sessions.into_iter().map(|c| (0, c)).collect())
    }

    /// D503: a client over `sessions`, each tagged with the storage target (node) it dials, taken in turn; `None` for
    /// none.
    pub(crate) fn over_targets(sessions: Vec<(usize, Client)>) -> Option<MetaClient> {
        if sessions.is_empty() {
            return None;
        }
        let flags = || {
            sessions
                .iter()
                .map(|_| std::sync::atomic::AtomicBool::new(false))
                .collect()
        };
        Some(MetaClient {
            lost: flags(),
            ended: flags(),
            targets: sessions.iter().map(|(t, _)| *t).collect(),
            sessions: sessions
                .into_iter()
                .map(|(_, c)| std::sync::RwLock::new(c))
                .collect(),
            next: std::sync::Arc::default(),
            #[cfg(feature = "provider-cp-021")]
            routing: None,
        })
    }

    /// S6.23 M5a: the client whose calls go to the places `view` routes ([`MetaClient::session_at`]), `nodes` naming each
    /// place's storage node in place order; `None` (none wired), or a count other than the places': no filter.
    #[cfg(feature = "provider-cp-021")]
    pub(crate) fn with_membership(
        mut self,
        view: Option<std::sync::Arc<crate::membership::MembershipView>>,
        nodes: Vec<[u8; 16]>,
    ) -> MetaClient {
        self.routing = view
            .filter(|_| nodes.len() == self.sessions.len())
            .map(|view| MetaRouting {
                view,
                nodes: nodes.into_iter().map(std::sync::RwLock::new).collect(),
            });
        self
    }

    /// S6.23 M5a: place `i`'s session is now `node`'s (a re-established session); `false` when there is no place `i` or
    /// no membership.
    #[cfg(feature = "provider-cp-021")]
    pub(crate) fn set_node(&self, i: usize, node: [u8; 16]) -> bool {
        let Some(n) = self.routing.as_ref().and_then(|r| r.nodes.get(i)) else {
            return false;
        };
        *n.write().unwrap_or_else(std::sync::PoisonError::into_inner) = node;
        true
    }

    /// S6.23 M5a: whether the membership routes place `i`'s node (always with no membership).
    #[cfg(feature = "provider-cp-021")]
    fn routed(&self, i: usize) -> bool {
        let Some(r) = &self.routing else {
            return true;
        };
        r.nodes.get(i).is_none_or(|n| {
            let node = *n.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            r.view.route(&node) != crate::membership::Route::Nothing
        })
    }

    /// Without CP-021 there is no membership: every place is routed.
    #[cfg(not(feature = "provider-cp-021"))]
    fn routed(&self, _i: usize) -> bool {
        true
    }

    /// Marks place `i`'s session lost: calls pass it over until [`MetaClient::replace`] fills it again. `false` when
    /// there is no place `i`.
    pub(crate) fn mark_lost(&self, i: usize) -> bool {
        let (Some(l), Some(e)) = (self.lost.get(i), self.ended.get(i)) else {
            return false;
        };
        e.store(true, std::sync::atomic::Ordering::Release);
        l.store(true, std::sync::atomic::Ordering::Release);
        true
    }

    /// D503: marks place `i` lost while its session still runs, because another session of its node ended: calls pass
    /// it over while another place is live, and prefer it to an ended place. [`MetaClient::mark_live`] or
    /// [`MetaClient::replace`] clears it. `false` when there is no place `i`.
    pub(crate) fn mark_suspect(&self, i: usize) -> bool {
        let Some(l) = self.lost.get(i) else {
            return false;
        };
        l.store(true, std::sync::atomic::Ordering::Release);
        true
    }

    /// D503: place `i`'s running session is live again (its node formed a new session); a place whose session ended
    /// stays lost until [`MetaClient::replace`]. `false` when there is no place `i` or its session ended.
    pub(crate) fn mark_live(&self, i: usize) -> bool {
        let Some(l) = self.lost.get(i) else {
            return false;
        };
        if flag(&self.ended, i) {
            return false;
        }
        l.store(false, std::sync::atomic::Ordering::Release);
        true
    }

    /// q81: whether any place's session is lost and not yet replaced (the lb is re-establishing it).
    pub(crate) fn any_lost(&self) -> bool {
        self.lost
            .iter()
            .any(|l| l.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Puts `session` in place `i` (a re-established session in a lost one's place). `false` when there is no place
    /// `i`.
    pub(crate) fn replace(&self, i: usize, session: Client) -> bool {
        let Some(place) = self.sessions.get(i) else {
            return false;
        };
        *place
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = session;
        if let Some(e) = self.ended.get(i) {
            e.store(false, std::sync::atomic::Ordering::Release);
        }
        if let Some(l) = self.lost.get(i) {
            l.store(false, std::sync::atomic::Ordering::Release);
        }
        true
    }

    /// The session for the next call, in turn, passing over lost places (a handle: cloning a [`Client`] is cheap).
    #[cfg(all(test, feature = "bed-file-identity"))]
    fn session(&self) -> Client {
        self.session_at().1
    }

    /// [`MetaClient::session`] and its place. S6.23 M5a (lb owner MED-1): among the places whose node the membership
    /// routes; among all only when it routes none (so the membership read itself is never starved).
    fn session_at(&self) -> (usize, Client) {
        let turn = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let n = self.sessions.len();
        let i = if (0..n).any(|p| self.routed(p)) {
            live_place(
                turn,
                n,
                |p| !self.routed(p) || flag(&self.lost, p),
                |p| !self.routed(p) || flag(&self.ended, p),
            )
        } else {
            live_place(turn, n, |p| flag(&self.lost, p), |p| flag(&self.ended, p))
        };
        (i, self.client_at(i))
    }

    fn client_at(&self, i: usize) -> Client {
        self.sessions
            .get(i)
            .unwrap_or_else(|| unreachable!("at least one session"))
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// D503: the next live place after `place` whose storage target (node) is another than `place`'s; `None` when every
    /// other node's places are lost, or there is no other node.
    fn live_place_of_another_node(&self, place: usize) -> Option<usize> {
        let n = self.sessions.len();
        let node = self.targets.get(place).copied();
        (1..n)
            .map(|k| place.wrapping_add(k) % n)
            .find(|&j| self.targets.get(j).copied() != node && !flag(&self.lost, j))
    }

    /// C2 `LookupCredential` (method 4): the date- and region-scoped signing key of one access key, checked against
    /// the endpoint's namespace.
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn lookup_credential(
        &self,
        h: &MetaHeader,
        req: &LookupCredential,
        endpoint: &NamespaceScope,
    ) -> Result<CredentialAnswer, MetaError> {
        let endpoint_namespace = &endpoint.namespace;
        // SEAM-08 INV-RPC-01: the stream binds the endpoint's tenant and namespace (#652 review LOW-3: the tenant too),
        // and the answer is checked against that namespace
        if h.scope.namespace.as_slice() != endpoint_namespace.as_bytes().as_slice()
            || h.scope.tenant.as_slice() != endpoint.tenant.as_bytes().as_slice()
        {
            return Err(refused(
                RpcStatus::NamespaceMismatch,
                "the envelope scope is not the endpoint's tenant and namespace",
            ));
        }
        let body = wire::encode_lookup_credential(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the LookupCredential request is outside its SEAM-03 shape",
            )
        })?;
        // D37 item C: the C2 round trip, session queueing included, as the child span `meta.lookup_credential`
        let timer = crate::spans::Timer::start();
        let bytes = self
            .call(
                h,
                method::LOOKUP_CREDENTIAL,
                proto::envelope::Body::LookupCredential(body),
            )
            .await;
        timer.end("meta.lookup_credential", bytes.is_ok());
        let bytes = bytes?;
        // SEAM-03 INV-MD-34: the answer's shape and its namespace (the endpoint's), else it is never used
        wire::decode_credential_answer(&bytes, endpoint_namespace).map_err(|e| {
            // SEAM-03 INV-MD-34: an answer for another namespace is a peer contract violation, never a binding answer;
            // it is returned as its own error, which the signing path answers as an unknown key (SEAM-14 INV-AUZ-41)
            // and logs through its rate-limited alarm (`path` "meta": the endpoint's namespace ID and this rule only;
            // the decoder hands back nothing of the answer). Fix round 3e, the SEAM-14 owner's revised ruling on G2.
            // Interim until SEAM-03 gives its decode refusals a typed discriminator: the refusal is classified as a
            // namespace refusal ONLY by the pinned rule string (`meta::tests` case
            // `a_foreign_namespace_answer_is_rejected_by_its_namespace_rule`). Every other decode refusal is a
            // key-independent peer-protocol fault and stays `Malformed` (503 `AUZ_DEPENDENCY_UNAVAILABLE`), no alarm.
            if e.why == FOREIGN_NAMESPACE_REJECT {
                return MetaError::ForeignNamespace { rule: e.why };
            }
            fail(
                method::LOOKUP_CREDENTIAL,
                malformed("the CredentialAnswer is outside its SEAM-03 shape or namespace"),
            )
        })
    }

    /// C2 `ReadPolicyState` (method 8): the guard generations, bucket context, bucket policy and owners at one read
    /// timestamp. Refused locally, never sent, without feature bit 15 negotiated.
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn read_policy_state(
        &self,
        h: &MetaHeader,
        req: &ReadPolicyState,
    ) -> Result<PolicyStateAnswer, MetaError> {
        let body = wire::encode_read_policy_state(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ReadPolicyState request is outside its SEAM-03 shape",
            )
        })?;
        // D37 item C: as `meta.lookup_credential`, the child span `meta.read_policy_state`
        let timer = crate::spans::Timer::start();
        let bytes = self
            .call(
                h,
                method::READ_POLICY_STATE,
                proto::envelope::Body::ReadPolicyState(body),
            )
            .await;
        timer.end("meta.read_policy_state", bytes.is_ok());
        let bytes = bytes?;
        let mut answer = wire::decode_policy_state_answer(&bytes, req).map_err(|_| {
            fail(
                method::READ_POLICY_STATE,
                malformed("the PolicyStateAnswer is outside its SEAM-03 shape or does not answer the request"),
            )
        })?;
        // S4.7 task 3 (the SEAM-03 co-owner's condition 1): an owner answer the lb cannot pin into its ResolveRead is
        // never used. Unless every META session negotiated bit 24 `meta.resolve-pin`, the owner is unknown: a CREATOR
        // OWNER allow is dropped and a CREATOR OWNER deny refuses (cp-018 `ObjectOwner::Unknown`)
        if answer.caller_is_owner.is_some() && !self.resolve_pin_everywhere() {
            tracing::debug!(
                reason = RESOLVE_PIN_UNNEGOTIATED,
                "an owner answer treated as unknown: the ResolveRead pin is not negotiated"
            );
            answer.caller_is_owner = None;
            answer.evaluated_selection = None;
            answer.evaluated_delete_marker = false;
        }
        Ok(answer)
    }

    /// (S4.7 task 3) Whether every META session negotiated bit 24 `meta.resolve-pin`, so a pinned `ResolveRead` can go
    /// to whichever one the next call takes.
    pub(crate) fn resolve_pin_everywhere(&self) -> bool {
        (0..self.sessions.len()).all(|i| {
            self.client_at(i)
                .features()
                .contains(Feature::META_RESOLVE_PIN)
        })
    }

    /// C2 `ResolveRead` (method 1): the GET's authoritative lookup, as an `LbReadPlan`.
    ///
    /// # Errors
    /// [`MetaError`].
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the GET dispatch of WP-D0-16 P5-3d-3 calls it; unit-tested here"
        )
    )]
    pub(crate) async fn resolve_read(
        &self,
        h: &MetaHeader,
        req: &ResolveRead,
    ) -> Result<LbReadPlan, MetaError> {
        // SEAM-08 INV-RPC-01: the stream binds the namespace of the verified context it carries
        let s = &req.ctx.scope;
        if h.scope.namespace.as_slice() != s.namespace.as_bytes().as_slice()
            || h.scope.tenant.as_slice() != s.tenant.as_bytes().as_slice()
        {
            return Err(refused(
                RpcStatus::NamespaceMismatch,
                "the envelope scope is not the verified context's namespace",
            ));
        }
        let body = wire::encode_resolve_read(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ResolveRead request is outside its SEAM-03 shape",
            )
        })?;
        // S4.7 task 3 (the SEAM-03 co-owner's condition 1): a pin only on a session that negotiated bit 24
        // `meta.resolve-pin`; an older storage would drop fields 8/9 and serve whatever its head selects, so the call is
        // refused here and never sent (and never sent again without the pin)
        let need = if req.expected_selection.is_some() {
            FeatureSet::EMPTY.with(Feature::META_RESOLVE_PIN)
        } else {
            FeatureSet::EMPTY
        };
        // R4: as `meta.lookup_credential`, the child span `meta.resolve_read`
        let timer = crate::spans::Timer::start();
        let bytes = self
            .call_needing(
                h,
                method::RESOLVE_READ,
                proto::envelope::Body::ResolveRead(body),
                need,
            )
            .await;
        timer.end("meta.resolve_read", bytes.is_ok());
        let bytes = bytes?;
        wire::decode_lb_read_plan(&bytes, req.window_pages).map_err(|_| {
            fail(
                method::RESOLVE_READ,
                malformed("the LbReadPlan is outside its SEAM-03 shape or window"),
            )
        })
    }

    /// C2 `ListObjects` (method 10, XO ruling R1 of 6 November 2026; read-only, no capability): one ListObjectsV2 page.
    /// The continuation token travels both ways as opaque bytes (SEAM-07 INV-S3-12: CP-019 seals and opens it).
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn list_objects(
        &self,
        h: &MetaHeader,
        req: &ListObjects,
    ) -> Result<ListObjectsAnswer, MetaError> {
        // SEAM-08 INV-RPC-01: the stream binds the namespace of the verified context it carries
        let s = &req.ctx.scope;
        if h.scope.namespace.as_slice() != s.namespace.as_bytes().as_slice()
            || h.scope.tenant.as_slice() != s.tenant.as_bytes().as_slice()
        {
            return Err(refused(
                RpcStatus::NamespaceMismatch,
                "the envelope scope is not the verified context's namespace",
            ));
        }
        let body = wire::encode_list_objects(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ListObjects request is outside its SEAM-03 shape",
            )
        })?;
        // S4.6 slice 3b review H2: the versions mode only on a session that negotiated bit 21 `meta.list-versions`
        let need = if req.versions.is_some() {
            FeatureSet::EMPTY.with(Feature::META_LIST_VERSIONS)
        } else {
            FeatureSet::EMPTY
        };
        let bytes = self
            .call_needing(
                h,
                method::LIST_OBJECTS,
                proto::envelope::Body::ListObjects(body),
                need,
            )
            .await?;
        let a = wire::decode_list_objects_answer(&bytes).map_err(|_| {
            fail(
                method::LIST_OBJECTS,
                malformed("the ListObjectsAnswer is outside its SEAM-03 shape"),
            )
        })?;
        // a versions page names every entry's version, and a head page none: any other answer is a peer that read the
        // request as another, and is never rendered
        if a.entries
            .iter()
            .any(|e| e.version.is_some() != req.versions.is_some())
        {
            return Err(fail(
                method::LIST_OBJECTS,
                malformed(
                    "the ListObjectsAnswer's entries do not match the request's versions mode",
                ),
            ));
        }
        // SEAM-07 INV-S3-12: a page larger than the request's max-keys is never rendered
        let items = a.entries.len().saturating_add(a.common_prefixes.len());
        if items > usize::from(req.max_keys) {
            return Err(fail(
                method::LIST_OBJECTS,
                malformed("the ListObjectsAnswer holds more items than max-keys"),
            ));
        }
        Ok(a)
    }

    /// The envelope's scope is the verified context's namespace (SEAM-08 INV-RPC-01).
    fn same_scope(h: &MetaHeader, s: &nv_stx_types::NamespaceScope) -> Result<(), MetaError> {
        if h.scope.namespace.as_slice() != s.namespace.as_bytes().as_slice()
            || h.scope.tenant.as_slice() != s.tenant.as_bytes().as_slice()
        {
            return Err(refused(
                RpcStatus::NamespaceMismatch,
                "the envelope scope is not the verified context's namespace",
            ));
        }
        Ok(())
    }

    /// C2 `ListBuckets` (method 11, bucket ops PR2a; read-only, no capability): every bucket of the verified context's
    /// namespace with its owner, which the pipeline filters per bucket (SEAM-14 §3.11.1 rule 3).
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn list_buckets(
        &self,
        h: &MetaHeader,
        req: &ListBuckets,
    ) -> Result<ListBucketsAnswer, MetaError> {
        // SEAM-08 INV-RPC-01: the stream binds the namespace of the verified context it carries
        Self::same_scope(h, &req.ctx.scope)?;
        let body = wire::encode_list_buckets(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ListBuckets request is outside its SEAM-03 shape",
            )
        })?;
        let bytes = self
            .call(
                h,
                method::LIST_BUCKETS,
                proto::envelope::Body::ListBuckets(body),
            )
            .await?;
        // SEAM-03 INV-MD-34: names valid and strictly ascending, at most LIST_BUCKETS_MAX, checked by the decoder
        wire::decode_list_buckets_answer(&bytes).map_err(|_| {
            fail(
                method::LIST_BUCKETS,
                malformed("the ListBucketsAnswer is outside its SEAM-03 shape"),
            )
        })
    }

    /// C2 `ListUploads` (method 12, pilot multipart listing): one page of the bucket's in-progress uploads.
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn list_uploads(
        &self,
        h: &MetaHeader,
        req: &ListUploads,
    ) -> Result<ListUploadsAnswer, MetaError> {
        Self::same_scope(h, &req.ctx.scope)?;
        let body = wire::encode_list_uploads(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ListUploads request is outside its SEAM-03 shape",
            )
        })?;
        let bytes = self
            .call(
                h,
                method::LIST_UPLOADS,
                proto::envelope::Body::ListUploads(body),
            )
            .await?;
        let a = wire::decode_list_uploads_answer(&bytes).map_err(|_| {
            fail(
                method::LIST_UPLOADS,
                malformed("the ListUploadsAnswer is outside its SEAM-03 shape"),
            )
        })?;
        // SEAM-07 INV-S3-12: a page larger than the request's max-uploads is never rendered
        if a.uploads.len() > usize::from(req.max_uploads) {
            return Err(fail(
                method::LIST_UPLOADS,
                malformed("the ListUploadsAnswer holds more uploads than max-uploads"),
            ));
        }
        // the page starts after the request's markers (its order is the answer's shape check)
        if a.uploads
            .first()
            .is_some_and(|u| !req.after_markers(&u.key, &u.upload))
        {
            return Err(fail(
                method::LIST_UPLOADS,
                malformed("the ListUploadsAnswer starts at or before the request's markers"),
            ));
        }
        Ok(a)
    }

    /// C2 `ListParts` (method 13, pilot multipart listing): one page of an in-progress upload's parts.
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn list_parts(
        &self,
        h: &MetaHeader,
        req: &ListParts,
    ) -> Result<ListPartsAnswer, MetaError> {
        Self::same_scope(h, &req.ctx.scope)?;
        let body = wire::encode_list_parts(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ListParts request is outside its SEAM-03 shape",
            )
        })?;
        let bytes = self
            .call(
                h,
                method::LIST_PARTS,
                proto::envelope::Body::ListParts(body),
            )
            .await?;
        let a = wire::decode_list_parts_answer(&bytes).map_err(|_| {
            fail(
                method::LIST_PARTS,
                malformed("the ListPartsAnswer is outside its SEAM-03 shape"),
            )
        })?;
        // SEAM-07 INV-S3-12: never more than max-parts, and never a part at or below the marker
        if a.parts.len() > usize::from(req.max_parts)
            || a.parts
                .first()
                .is_some_and(|p| p.part_number <= req.part_number_marker)
        {
            return Err(fail(
                method::LIST_PARTS,
                malformed("the ListPartsAnswer is outside max-parts or the marker"),
            ));
        }
        Ok(a)
    }

    /// C2 `AppendMeterCheckpoint` (method 7, S4.20 slice 1; SEAM-03 §3.16, SEAM-25 §3.9): one sealed SEAM-25 counter
    /// checkpoint of the envelope's namespace, sent as its sealed bytes. Only on a session that negotiated bit 14
    /// `meta.meter-checkpoint` (declared required); never split: a request over one frame (OD-RPC-19 (a),
    /// `nv_stx_rpc::meta::MAX_APPEND_METER_CHECKPOINT`) is refused here with [`METER_OVER_FRAME`] and never sent. The D503
    /// resend on another node is safe: the append is idempotent on (`producer_id`, `boot_epoch`, `seq`).
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn append_meter_checkpoint(
        &self,
        h: &MetaHeader,
        req: &AppendMeterCheckpoint,
    ) -> Result<AppendMeterCheckpointResult, MetaError> {
        // SEAM-08 INV-RPC-01: the stream binds the checkpoint's own namespace
        if h.scope.namespace.as_slice() != req.namespace.as_bytes().as_slice() {
            return Err(refused(
                RpcStatus::NamespaceMismatch,
                "the envelope scope is not the checkpoint's namespace",
            ));
        }
        let body = wire::encode_append_meter_checkpoint(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the AppendMeterCheckpoint request is outside its SEAM-03 shape",
            )
        })?;
        // SEAM-08 INV-RPC-28: OD-RPC-19 (a), one frame; the checkpoint is never split
        if body.len() > rpc_meta::MAX_APPEND_METER_CHECKPOINT {
            return Err(refused(RpcStatus::ProtocolViolation, METER_OVER_FRAME));
        }
        let bytes = self
            .call_needing(
                h,
                method::APPEND_METER_CHECKPOINT,
                proto::envelope::Body::AppendMeterCheckpoint(body),
                FeatureSet::EMPTY.with(Feature::META_METER_CHECKPOINT),
            )
            .await?;
        wire::decode_append_meter_checkpoint_answer(&bytes).map_err(|_| {
            fail(
                method::APPEND_METER_CHECKPOINT,
                malformed("the AppendMeterCheckpointAnswer is outside its SEAM-03 shape"),
            )
        })
    }

    /// C2 `OwnMeterProducer` (method 15, S4.21 5b-2b; SEAM-03 §3.16, SEAM-08 §3.20 rows owed to the docs PR): this lb's
    /// own SEAM-18 `LbRelay` producer, which storage answers for the authenticated peer's node (minting and recording it
    /// on the first ask). The request names nothing and its envelope carries no `EnvelopeScope`. Only on a session that
    /// negotiated bit 14 `meta.meter-checkpoint` (declared required, as method 7): without it the call is refused here
    /// with [`OWN_PRODUCER_UNNEGOTIATED`] and never sent. The D503 resend on another node is safe: the answer is a read
    /// (or the one mint the record converges on).
    ///
    /// # Errors
    /// [`MetaError`]; storage's refusals (`ERR_FEATURE_DISABLED`, `BIL_EVIDENCE_REJECTED`, ...) as
    /// [`MetaError::Peer`] with their code unchanged.
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(
            dead_code,
            reason = "a bed build installs its configured producer; only its tests ask"
        )
    )]
    pub(crate) async fn own_meter_producer(
        &self,
        h: &InfraHeader,
    ) -> Result<OwnMeterProducerAnswer, MetaError> {
        let body = wire::encode_own_meter_producer();
        let bytes = self
            .call_head(
                h.head(),
                method::OWN_METER_PRODUCER,
                proto::envelope::Body::OwnMeterProducer(body),
                FeatureSet::EMPTY.with(Feature::META_METER_CHECKPOINT),
            )
            .await?;
        // SEAM-03 INV-MD-34: the answer's own shape (a non-zero 16-byte id, an index ≤ 65535, a generation ≥ 1)
        wire::decode_own_meter_producer_answer(&bytes).map_err(|_| {
            fail(
                method::OWN_METER_PRODUCER,
                malformed("the OwnMeterProducerAnswer is outside its SEAM-03 shape"),
            )
        })
    }

    /// S6.23 M5a: C2 `ReadClusterMembership` (method 14; S6.23 L1: bed and product): the cluster's ClusterMembership
    /// `0x22` record as storage read it from TiKV (`None`: no record exists), decoded through SEAM-03's own codec. The
    /// envelope carries no scope (an infrastructure read); `h.scope` is not sent.
    ///
    /// # Errors
    /// [`MetaError`] (a storage that does not serve it answers `METHOD_UNSUPPORTED`).
    pub(crate) async fn read_cluster_membership(
        &self,
        h: &MetaHeader,
    ) -> Result<Option<ClusterMembership>, MetaError> {
        let key = cluster_membership_key().map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ClusterMembership key does not encode",
            )
        })?;
        let bytes = self
            .call(
                h,
                method::READ_CLUSTER_MEMBERSHIP,
                proto::envelope::Body::ReadClusterMembership(key.clone()),
            )
            .await?;
        if bytes.is_empty() {
            return Ok(None);
        }
        decode_cluster_membership(&key, &bytes)
            .map(|(record, _revision)| Some(record))
            .map_err(|_| {
                fail(
                    method::READ_CLUSTER_MEMBERSHIP,
                    malformed("the ClusterMembership value is outside its SEAM-03 shape"),
                )
            })
    }

    /// One unary META call: the envelope checked and sent, the answer's body handed over (module documentation, steps
    /// 2-4).
    async fn call(
        &self,
        h: &MetaHeader,
        method: u32,
        body: proto::envelope::Body,
    ) -> Result<Zeroizing<Vec<u8>>, MetaError> {
        self.call_needing(h, method, body, FeatureSet::EMPTY).await
    }

    /// [`MetaClient::call`] for a request that needs `need` negotiated on the session it goes out on (and declares it
    /// required): without it the call is refused here and never sent ([`LIST_VERSIONS_UNNEGOTIATED`]).
    ///
    /// D503: a call whose session was lost before any answer ([`MetaError::Lost`]: the stream did not open, or ended
    /// before its RESPONSE) is sent once more, on the next live place of another storage node, at `route_attempt` 2.
    /// Never twice, and never after an answer or on any other failure (a timeout, a refusal, a peer's code): the
    /// second failure is the answer. With no live place of another node, the first failure is the answer.
    async fn call_needing(
        &self,
        h: &MetaHeader,
        method: u32,
        body: proto::envelope::Body,
        need: FeatureSet,
    ) -> Result<Zeroizing<Vec<u8>>, MetaError> {
        self.call_head(h.head(), method, body, need).await
    }

    /// [`MetaClient::call_needing`] on the header values `h` (scoped or not).
    async fn call_head(
        &self,
        h: Head<'_>,
        method: u32,
        body: proto::envelope::Body,
        need: FeatureSet,
    ) -> Result<Zeroizing<Vec<u8>>, MetaError> {
        let (place, session) = self.session_at();
        match self
            .call_on(session, h, method, body.clone(), need, 1)
            .await
        {
            Err(MetaError::Lost(ending)) => {
                let Some(again) = self.live_place_of_another_node(place) else {
                    return Err(MetaError::Lost(ending));
                };
                tracing::warn!(
                    method,
                    meta.place = place,
                    target.index = self.targets.get(place).copied().unwrap_or(usize::MAX),
                    retry.meta.place = again,
                    retry.target.index = self.targets.get(again).copied().unwrap_or(usize::MAX),
                    reason = "transport lost before any answer",
                    route_attempt = 2u32,
                    "D503: a META call's session was lost before any answer; it is sent once more on a live session \
                     of another node"
                );
                self.call_on(self.client_at(again), h, method, body, need, 2)
                    .await
            }
            other => other,
        }
    }

    /// [`MetaClient::call_needing`] on `session`, as `route_attempt` `attempt`.
    async fn call_on(
        &self,
        session: Client,
        h: Head<'_>,
        method: u32,
        body: proto::envelope::Body,
        need: FeatureSet,
        attempt: u32,
    ) -> Result<Zeroizing<Vec<u8>>, MetaError> {
        let negotiated = session.features();
        // S4.6 slice 3b review H2: a storage that did not negotiate a request's feature would ignore its fields and
        // answer another request (a head page for a versions page): refused before anything is sent
        if !need.is_subset_of(negotiated) {
            let rule = if method == method::OWN_METER_PRODUCER {
                OWN_PRODUCER_UNNEGOTIATED
            } else if need.contains(Feature::META_METER_CHECKPOINT) {
                METER_UNNEGOTIATED
            } else if need.contains(Feature::META_RESOLVE_PIN) {
                RESOLVE_PIN_UNNEGOTIATED
            } else {
                LIST_VERSIONS_UNNEGOTIATED
            };
            return Err(refused(RpcStatus::RequiredFeatureUnknown, rule));
        }
        // SEAM-20 INV-ERR-19: (#652 review MED-1) the forwarded budget is what is left of the request's deadline after
        // this hop's reserve, sent as a relative budget; too little to forward refuses the call before anything is sent
        let sent_at = std::time::Instant::now();
        let budget = h
            .deadline
            .forward(sent_at, &HopReserve::STANDARD)
            .map_err(|_| {
                refused(
                    RpcStatus::DeadlineExceeded,
                    "the request's deadline leaves no budget to forward",
                )
            })?;
        let mut required = FeatureSet::EMPTY.with(Feature::CORE_V1).union(need);
        if method == method::READ_POLICY_STATE {
            required = required.with(Feature::META_POLICY_STATE);
        }
        let e = proto::Envelope {
            service: service::META,
            method,
            required: Some(required.into()),
            ids: Some(proto::RequestIds {
                request_id: h.request_id.as_bytes().to_vec(),
                route_attempt: attempt,
                // SEAM-08 INV-RPC-08: lb to storage is depth 1
                delegation_depth: 1,
                commit_id: Vec::new(),
            }),
            // SEAM-08 INV-RPC-01: every META stream binds the caller's namespace, except an infrastructure read
            // (`InfraHeader`, method 15), which carries none; S6.23 M5a: the membership read (method 14) binds no
            // namespace either, so its `MetaHeader`'s scope is not sent
            scope: h
                .scope
                .filter(|_| method != method::READ_CLUSTER_MEMBERSHIP)
                .cloned(),
            budget_ms: budget.millis(),
            trace: h.trace.to_vec(),
            config_generation: h.config_generation.get(),
            ext: Vec::new(),
            body: Some(body),
        };
        // SEAM-08 INV-RPC-05: the receiver's own structural rules, before anything is sent; method 8 needs bit 15 in
        // the negotiated set (and in `required`), so without it the call is refused here and never sent
        rpc_meta::validate_meta_envelope(&e, negotiated)
            .map_err(|x| refused(x.status(), x.name()))?;
        let wait = Duration::from_millis(u64::from(budget.millis()));
        let envelope = Zeroizing::new(e.encode_to_vec());
        // SEAM-08 INV-RPC-27: (#652 review MED-1) one deadline covers the stream's open (the command queue and the
        // session task included), the REQUEST's send and the answer, on this node's monotonic clock, from the instant
        // the budget was forwarded
        let until = tokio::time::Instant::from_std(sent_at)
            .checked_add(wait)
            .unwrap_or_else(tokio::time::Instant::now);
        let first = tokio::time::timeout_at(until, async {
            let mut stream = session.open_unary(envelope, wait).await?;
            stream.recv().await.map_err(MetaError::Lost)
        })
        .await
        .map_err(|_| MetaError::Timeout)??;
        let Inbound::Response { body, end } = first else {
            return Err(fail(
                method,
                malformed("a META stream carried a frame other than its RESPONSE"),
            ));
        };
        // The terminal RESPONSE of a unary call carries END_STREAM (SEAM-08 §3.3)
        if !end {
            return Err(fail(
                method,
                malformed("a META RESPONSE without END_STREAM"),
            ));
        }
        let mut r = proto::ResponseEnvelope::decode(body.as_slice())
            .map_err(|_| fail(method, malformed("a META RESPONSE that does not decode")))?;
        drop(body);
        // SEAM-08 INV-RPC-05: a response relying on a feature outside the session's set is refused, never stripped
        if let Some(req) = r.required
            && !FeatureSet::from(req).is_subset_of(negotiated)
        {
            return Err(fail(
                method,
                malformed("a META RESPONSE requires a feature outside the session's"),
            ));
        }
        match rpc_meta::take_response_body(&mut r, method) {
            Ok(b) => Ok(b),
            // SEAM-20 INV-ERR-01: the decoder never yields success; a non-OK answer carries no body, and its ErrorStatus
            // is authoritative (SEAM-08 §3.28)
            Err(_) if r.status != RpcStatus::Ok.to_wire() && r.body.is_none() => {
                let error = match r.error.take() {
                    Some(s) => {
                        let len = s.encoded_len();
                        decode_status(&s.into(), len, Call::Read)
                    }
                    None => decode_missing(Call::Read),
                };
                Err(MetaError::Peer {
                    status: RpcStatus::from_wire(r.status),
                    error: Box::new(error),
                })
            }
            Err(x) => Err(fail(method, malformed(x.name()))),
        }
    }
}

/// Logs a refused answer (rule and method only, never bytes) and returns it.
fn fail(method: u32, e: MetaError) -> MetaError {
    if let MetaError::Malformed { rule } = &e {
        tracing::warn!(method, rule, "a storage META answer was refused");
    }
    e
}

/// The signing path's C2 read through this client ([`crate::signing::LbSigningKeyProvider::grant_for`]).
#[derive(Debug)]
pub(crate) struct MetaCredentialFetch<'a> {
    /// The client.
    pub(crate) client: &'a MetaClient,
    /// The call's header.
    pub(crate) header: &'a MetaHeader,
}

impl CredentialFetch for MetaCredentialFetch<'_> {
    async fn fetch(
        &self,
        req: &LookupCredential,
        endpoint: &NamespaceScope,
    ) -> Result<CredentialAnswer, FetchError> {
        self.client
            .lookup_credential(self.header, req, endpoint)
            .await
            .map_err(|e| match e {
                // SEAM-03 INV-MD-34: the provider answers it as an unknown key and raises the alarm ("meta")
                MetaError::ForeignNamespace { rule } => FetchError::ForeignNamespace { rule },
                other => FetchError::Status(NvStxError::builder(other.credential_code()).build()),
            })
    }
}

// The session tests build their envelopes from these tests' golden readers (both on the bed's harness).
#[cfg(feature = "bed-file-identity")]
#[cfg(test)]
pub(crate) mod tests;
