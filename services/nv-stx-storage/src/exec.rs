//! D36 D9-1: the storage-side admission of one `Dispatch` (SEAM-08 §3.8 checks 1-5, §3.9, §3.12; plan
//! `PLANS/implementation/notes/D36-D9-1-dispatch-admission-plan.md`).
//!
//! [`admit`] runs after `nv_stx_rpc::exec::validate_envelope` (the structural rules) and before any execution. The
//! checks run in a fixed order, the first failure refuses, nothing is done for a refused `Dispatch`, and the credit
//! grant is consumed last:
//!
//! | # | Check | Refusal |
//! |---|---|---|
//! | 0 | the worker has a live authority source | 12 `AUTHORITY_UNAVAILABLE` + `MD_AUTHORITY_UNAVAILABLE` |
//! | 1 | the envelope namespace is one the session peer is authorized for (§3.8 row 1) | 5 `NAMESPACE_MISMATCH` + `DM_OWNERSHIP`, concealed |
//! | T | the target by kind (D9-3a): a GET names a `ReadTarget`, a PUT a `PutTarget` | 21 `PROTOCOL_VIOLATION` + `DM_MALFORMED_ENCODING` |
//! | Put0 | a PUT declares its decoded length (D9-3a): refused before any live read or token check | 8 `METHOD_UNSUPPORTED` + `ERR_UNSUPPORTED` |
//! | a | `route.chosen` is this worker's `InstanceRef`, id and generation (INV-RPC-24) | 3 `STALE_GENERATION` + `DM_STALE_GENERATION` |
//! | c | the pinned namespace epoch is current | absent: as row 1; stale: 3 |
//! | b0 | the `ContextClaim` decodes | 21 `PROTOCOL_VIOLATION` + `DM_MALFORMED_ENCODING` |
//! | b | SEAM-14 `capability::verify` steps 1-7 with the kind's facts (a PUT: `PutTarget.generation`, [0, declared length), `STAGE`); the token is the one `capability_id` names (§3.8 rows 2-5) | 4 `CAPABILITY_INVALID`, 3, or 12 |
//! | d | kernel `revalidate` mints a fresh context from the claim (SEAM-02 §3.13) | as row 1, 3, 23 `FAILED` or 21 |
//! | d2 | the minted context names the envelope's scope, request, bucket and key, and its generations | as row 1, or 3 |
//! | d3 | the token's binding names that context: object, range, operation, worker, fence, policy, principal | 4 |
//! | 2 | dedupe on (`request_id`, `route_attempt`), after every authorization check | `Duplicate`; mismatched: as row 1; full: 20 `RESOURCE_EXHAUSTED` |
//! | w | a PUT only: no version of any kind exists at its generation (SEAM-05 W1) | 22 `INTERNAL` + `IO_GENERATION_EXISTS`; a failed read: 12 + `MD_AUTHORITY_UNAVAILABLE` |
//! | e | the credit grant is this session's, live, unconsumed, of the kind's class (GET `Read`, PUT `Write`) and for these terms; it is consumed | 1 `DECLINED_OVERLOAD` + `ERR_RESERVE_EXHAUSTED` |
//!
//! `admit` is §3.8 checks 1-5 only: checks 6 (the namespace capability set) and 7 (plugin gates) land with the engine
//! in D9-4, so `admit` is never the whole of §3.8. The codes marked interim in the plan (`DM_OWNERSHIP`,
//! `DM_STALE_GENERATION`, `ERR_RESERVE_EXHAUSTED` for status 1 and 20) stand until SEAM-08's `RPC_*` codes are
//! registered (X9). `PROTOCOL_VIOLATION` closes the session in SEAM-08 §6.1; whether a bad claim ends the session is
//! D9-4's (it owns the session), so `admit` only reports it.
//!
//! The authority is passed per call (D9 E3), never kept on the session. Since D9 E3 the bed build has a CP-019-backed
//! one (X8): `bed_authority::ExecReads` reads one snapshot per `Dispatch` into an `ExecView` (`bed-config-source`
//! only). Its guard digest and writer fence still fail closed (see `bed_authority`), so step 6 refuses every token
//! until the carried guard set and SEAM-03's `WriterLock` exist. Not wired yet: the session (E4) passes the view, the
//! production peer constructor arrives with D9-4, and an admitted `Dispatch` has no engine yet.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use nv_stx_auth::capability::{
    self, CapOps, HolderContext, Refusal, RequestFacts, SeenTable, SessionCapKey,
    VerifiedCapability,
};
use nv_stx_auth::error::AuthError;
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, RemainingBudget, auz, dm, err, io, md};
use nv_stx_kernel::authority::{self, AuthenticatedPeer, LiveAuthority, LocalService};
use nv_stx_rpc::exec::TargetKind;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::{ContextClaim, ObjectTarget, RequestContext};
use nv_stx_types::generation::FencingCounter;
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, NamespaceId, TenantId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::version::ObjectIdentity;
use nv_stx_types::{Cbe, DomainError};

#[cfg(feature = "bed-config-source")]
pub(crate) mod bed_authority;
mod credits;
mod currency;
#[cfg(test)]
mod tests;

pub(crate) use credits::{CreditClass, Decline, GrantFor, SessionId, WorkerCredits};

/// SEAM-08 `exec.dedupe_entries_per_session` default (L1108).
pub(crate) const DEDUPE_ENTRIES: usize = 2_048;
/// The SEAM-14 step 4 first-seen table's bound per session (the same as the dedupe table's).
pub(crate) const SEEN_ENTRIES: usize = 2_048;

/// A failed read of current authority (fail closed: it refuses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadFailed;

/// The receiver's current authority for exec admission (plan §2.1): the kernel's `LiveAuthority` reads plus the two
/// SEAM-14 step 6 reads the token binds. nv-stx-storage implements it over CP-019 (X8) in the bed build:
/// `bed_authority::ExecView` (D9 E3), whose step 6 reads still fail closed. Every other build has none, and
/// [`AuthoritySource`] is `None`.
pub(crate) trait ExecAuthority: LiveAuthority + Send + Sync {
    /// The SEAM-14 §3.12 guard digest of the bucket's current guard set, in a scope that owns it.
    fn guard_digest(
        &self,
        scope: &NamespaceScope,
        bucket: BucketId,
    ) -> Result<[u8; 16], ReadFailed>;
    /// The current SEAM-06 writer fence of the key, if one is held.
    fn writer_fence(
        &self,
        scope: &NamespaceScope,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<FencingCounter>, ReadFailed>;
    /// The commit of the version of any kind (an object or a delete marker) at (bucket, key, generation), in a scope
    /// that owns the bucket: the SEAM-05 W1 point read of a PUT's generation (D9-3 plan §6).
    fn version_at(
        &self,
        scope: &NamespaceScope,
        bucket: BucketId,
        key: &ObjectKey,
        generation: InternalGenerationId,
    ) -> Result<Option<CommitId>, ReadFailed>;
}

/// One call's authority (D9 E3): the view read for this `Dispatch` or `ReserveCredits`, passed per call and never kept
/// on the session, so a failed read can never fall back to an earlier call's view. `None` refuses before anything is
/// decoded (plan §2.1): a `LiveAuthority` answering `None` cannot stand for "down", because `revalidate` reads that as
/// the concealed "not yours".
pub(crate) type AuthoritySource<'a> = Option<&'a dyn ExecAuthority>;

/// This worker as the token's holder and the context's issuer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LocalExec {
    /// Its SEAM-11 instance and current generation (its HELLO `instance`).
    pub(crate) instance: InstanceRef,
    /// Its service instance and admission.
    pub(crate) service: LocalService,
    /// SEAM-14 `device_context_digest` over its own service decision.
    pub(crate) device_context_digest: [u8; 16],
}

/// The table bounds of one session.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExecLimits {
    /// The SEAM-14 first-seen table.
    pub(crate) seen_entries: usize,
    /// The SEAM-08 dedupe table.
    pub(crate) dedupe_entries: usize,
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            seen_entries: SEEN_ENTRIES,
            dedupe_entries: DEDUPE_ENTRIES,
        }
    }
}

/// Which check refused. Diagnostic only and never sent; it is also what the falsification mutants are told apart by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmitCheck {
    /// The message lacks what `validate_envelope` guarantees (admit was called without it).
    Structure,
    /// 0.
    Authority,
    /// 1.
    Namespace,
    /// Put0: a PUT with no declared length (D9-3a).
    Put,
    /// w: a PUT's generation already names a version (SEAM-05 W1).
    Generation,
    /// a.
    Route,
    /// c.
    Epoch,
    /// b0.
    ClaimDecode,
    /// b.
    Capability,
    /// d.
    Revalidate,
    /// d2.
    ContextBinding,
    /// d3.
    TokenBinding,
    /// 2.
    Dedupe,
    /// e.
    Credit,
}

/// A refused `Dispatch` (or reservation): the response status and its SEAM-20 error, with no params.
#[derive(Debug)]
pub(crate) struct Refused {
    /// The SEAM-08 §6.1 status.
    pub(crate) status: RpcStatus,
    /// The registered error.
    pub(crate) error: NvStxError,
    /// The check that refused (never on the wire).
    pub(crate) check: AdmitCheck,
    /// SEAM-14 step 3a: a token for another worker or device was presented. D9-4 audits it (X10).
    pub(crate) security_event: bool,
}

impl Refused {
    /// The `ResponseEnvelope` D9-4 sends: status and `ErrorStatus`, no body.
    pub(crate) fn to_response(&self) -> proto::ResponseEnvelope {
        proto::ResponseEnvelope {
            status: self.status.to_wire(),
            error: Some(self.error.to_status().into()),
            required: None,
            body: None,
        }
    }
}

fn refused(check: AdmitCheck, status: RpcStatus, code: ErrorCode, security_event: bool) -> Refused {
    if matches!(
        status,
        RpcStatus::CapabilityInvalid | RpcStatus::NamespaceMismatch
    ) {
        // SEAM-08 INV-RPC-19: only the check, the status and the 3a flag are logged, no token, key, bucket or object
        // bytes (also SEAM-18 INV-TEL-10). A capability or namespace refusal is a security record (SEAM-08 §7);
        // no SEAM-18 audit kind exists for it yet (X10), so this is a log line, never called audit
        tracing::warn!(
            check = ?check,
            status = status.name(),
            security_event,
            "exec dispatch refused"
        );
    } else {
        tracing::debug!(check = ?check, status = status.name(), "exec dispatch refused");
    }
    Refused {
        status,
        error: NvStxError::builder(code).build(),
        check,
        security_event,
    }
}

// SEAM-02 INV-DM-18: a scope, bucket, peer or reused-id mismatch is one set of bytes with no params, whichever it is
fn concealed(check: AdmitCheck) -> Refused {
    refused(check, RpcStatus::NamespaceMismatch, dm::DM_OWNERSHIP, false)
}

fn structure() -> Refused {
    refused(
        AdmitCheck::Structure,
        RpcStatus::ProtocolViolation,
        dm::DM_MALFORMED_ENCODING,
        false,
    )
}

fn stale(check: AdmitCheck) -> Refused {
    refused(
        check,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
        false,
    )
}

fn capability_invalid(check: AdmitCheck) -> Refused {
    refused(
        check,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
        false,
    )
}

/// Where row w's security event says it came from.
const W1_ORIGIN: &str = "nv-stx-storage/exec.w1";

/// Row w: the PUT's generation already names a version (SEAM-05 W1, D9-3 plan §6.1). Never retried.
fn generation_exists(ctx: &RequestContext, generation: InternalGenerationId) -> Refused {
    let e = refused(
        AdmitCheck::Generation,
        RpcStatus::Internal,
        io::IO_GENERATION_EXISTS,
        false,
    );
    // SEAM-05 INV-IO-54: a PUT naming a committed version's generation is refused at W1 and logged as a security event
    // with X5-b2's field set: the request, the generation and the error, never the key, the bucket or token bytes
    // (SEAM-18 INV-TEL-10). Not audit: no SEAM-18 kind exists for it (SEAM-05 §6)
    tracing::error!(
        request_id = %ctx.request_id(),
        generation = %generation,
        err.code = %e.error.code(),
        err.kind = e.error.kind().public_code(),
        err.retry = e.error.retry().name(),
        err.effect = e.error.effect().name(),
        origin = W1_ORIGIN,
        "exec.w1: the PUT's generation already names a version; refused (security event)"
    );
    e
}

fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

fn envelope_scope(s: &proto::EnvelopeScope) -> Option<NamespaceScope> {
    Some(NamespaceScope {
        tenant: TenantId::from_bytes(id16(&s.tenant)?).ok()?,
        namespace: NamespaceId::from_bytes(id16(&s.namespace)?).ok()?,
    })
}

/// A dedupe key (SEAM-08 L1108).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DedupeKey {
    /// `RequestIds.request_id`.
    pub(crate) request_id: [u8; 16],
    /// `RequestIds.route_attempt`.
    pub(crate) route_attempt: u32,
}

/// What an admitted `Dispatch` was admitted for; a duplicate is `Duplicate` only when it names exactly this.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DedupeTerms {
    scope: NamespaceScope,
    capability_id: [u8; 16],
    bucket: [u8; 16],
    key: Vec<u8>,
    generation: [u8; 16],
    /// `PutTarget.declared_len` for a PUT, `None` for a GET: a re-sent PUT that declares another length is not the
    /// admitted attempt.
    declared_len: Option<u64>,
}

#[derive(Debug)]
struct DedupeEntry {
    terms: DedupeTerms,
    expires: Instant,
}

/// An admitted `Dispatch`. Not `Clone`: one admission, one execution (D9-4).
#[derive(Debug)]
pub(crate) struct Admitted {
    /// The context `revalidate` minted, with this worker as issuer.
    pub(crate) ctx: Arc<RequestContext>,
    /// The verified token.
    pub(crate) capability: VerifiedCapability,
    /// The consumed grant.
    pub(crate) grant: u64,
    /// The recorded dedupe entry.
    pub(crate) dedupe: DedupeKey,
    /// What the `Dispatch` names, by kind.
    pub(crate) target: AdmittedTarget,
}

/// The target an admitted `Dispatch` names, by kind (D9-3 plan §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmittedTarget {
    /// A GET of `ReadTarget.generation`.
    Read {
        /// The generation read.
        generation: InternalGenerationId,
    },
    /// A PUT. `generation` is the decoded `PutTarget.generation`, the lb-minted one the token was checked against: the
    /// only source the publication reads, never the token's own value (SEAM-05 INV-IO-54).
    Put {
        /// The generation the PUT publishes.
        generation: InternalGenerationId,
        /// The decoded length the PUT declares.
        declared_len: u64,
    },
}

/// The outcome of a `Dispatch` that passed every check.
#[derive(Debug)]
pub(crate) enum Admission {
    /// A new execution (boxed: the verified token makes it some 400 bytes, the duplicate 20).
    New(Box<Admitted>),
    /// SEAM-08 §3.9: a duplicate (`request_id`, `route_attempt`) for the same scope, token and target attaches to the
    /// existing execution (D9-4 attaches; no new context, no grant).
    Duplicate(DedupeKey),
}

/// One `nvrpc/1` session's exec state: the D9-1b session key, the authenticated peer, the first-seen and dedupe tables
/// and the revocation list, plus a handle into the worker's shared credit table.
pub(crate) struct ExecSession {
    peer: AuthenticatedPeer,
    cap_key: SessionCapKey,
    local: LocalExec,
    credits: Arc<WorkerCredits>,
    session: Option<SessionId>,
    seen: SeenTable,
    dedupe: HashMap<DedupeKey, DedupeEntry>,
    dedupe_max: usize,
    revoked: BTreeSet<[u8; 16]>,
    epoch: Instant,
}

impl core::fmt::Debug for ExecSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: SessionCapKey's own Debug shows no key; nothing else here is secret
        f.debug_struct("ExecSession")
            .field("peer", &self.peer.instance())
            .field("cap_key", &self.cap_key)
            .field("session", &self.session)
            .field("dedupe", &self.dedupe.len())
            .finish_non_exhaustive()
    }
}

impl ExecSession {
    /// A session's exec state. `epoch` is the session's start on the monotonic clock; `received_at` instants are
    /// measured from it (SEAM-14 step 4 lifetime). A table that cannot open a session leaves it with no session, and
    /// every grant then refuses (fail closed).
    pub(crate) fn new(
        peer: AuthenticatedPeer,
        cap_key: SessionCapKey,
        local: LocalExec,
        credits: Arc<WorkerCredits>,
        epoch: Instant,
        limits: ExecLimits,
    ) -> Self {
        let session = credits.open_session();
        Self {
            peer,
            cap_key,
            local,
            credits,
            session,
            seen: SeenTable::new(limits.seen_entries),
            dedupe: HashMap::new(),
            dedupe_max: limits.dedupe_entries,
            revoked: BTreeSet::new(),
            epoch,
        }
    }

    /// Live dedupe entries.
    pub(crate) fn dedupe_len(&self) -> usize {
        self.dedupe.len()
    }

    /// `ReserveCredits` (SEAM-08 §3.9) on this session, after the same rows 0 and 1 as a `Dispatch`.
    pub(crate) fn reserve_credits(
        &mut self,
        authority: AuthoritySource<'_>,
        env: &proto::Envelope,
        r: &px::ReserveCredits,
        now: Instant,
    ) -> Result<px::CreditGrant, Refused> {
        if authority.is_none() {
            return Err(refused(
                AdmitCheck::Authority,
                RpcStatus::AuthorityUnavailable,
                md::MD_AUTHORITY_UNAVAILABLE,
                false,
            ));
        }
        let (Some(ids), Some(wire)) = (env.ids.as_ref(), env.scope.as_ref()) else {
            return Err(structure());
        };
        let scope = envelope_scope(wire).ok_or_else(structure)?;
        // SEAM-08 INV-RPC-01: row 1, and the reservation names the envelope's namespace
        if !self.peer.authorizes(&scope.namespace) || r.namespace != wire.namespace {
            return Err(concealed(AdmitCheck::Namespace));
        }
        let ineligible = || {
            refused(
                AdmitCheck::Credit,
                RpcStatus::DeclinedIneligible,
                err::ERR_UNSUPPORTED,
                false,
            )
        };
        let class = CreditClass::from_op_class(r.op_class).ok_or_else(ineligible)?;
        let request_id = id16(&ids.request_id).ok_or_else(structure)?;
        let session = self.session.ok_or_else(|| overload(AdmitCheck::Credit))?;
        let what = GrantFor {
            scope,
            class,
            request_id,
            route_attempt: ids.route_attempt,
        };
        match self.credits.reserve(session, what, now) {
            Ok(g) => Ok(px::CreditGrant {
                grant_id: g.grant_id,
                credits: 1,
                staging_bytes: 0,
                ttl_ms: g.ttl_ms,
            }),
            Err(Decline::Overload) => Err(overload(AdmitCheck::Credit)),
            Err(Decline::Ineligible) => Err(ineligible()),
        }
    }

    fn now_ns(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX)
    }
}

impl Drop for ExecSession {
    fn drop(&mut self) {
        // SEAM-08 INV-RPC-16: a session's grants go back to the worker's shared bound at teardown (§3.12; plan §10b)
        if let Some(s) = self.session {
            self.credits.release_session(s);
        }
    }
}

fn overload(check: AdmitCheck) -> Refused {
    refused(
        check,
        RpcStatus::DeclinedOverload,
        err::ERR_RESERVE_EXHAUSTED,
        false,
    )
}

fn capability_refusal(r: Refusal) -> Refused {
    let (status, code) = match r.error {
        AuthError::StaleGeneration => (RpcStatus::StaleGeneration, auz::AUZ_STALE_GENERATION),
        AuthError::DependencyUnavailable => (
            RpcStatus::AuthorityUnavailable,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        ),
        _ => (RpcStatus::CapabilityInvalid, auz::AUZ_CAPABILITY_INVALID),
    };
    refused(AdmitCheck::Capability, status, code, r.security_event)
}

fn revalidate_refusal(e: DomainError) -> Refused {
    match e {
        DomainError::StaleGeneration => stale(AdmitCheck::Revalidate),
        DomainError::UnsupportedSchema => refused(
            AdmitCheck::Revalidate,
            RpcStatus::Failed,
            dm::DM_UNSUPPORTED_SCHEMA,
            false,
        ),
        DomainError::MalformedEncoding => refused(
            AdmitCheck::Revalidate,
            RpcStatus::ProtocolViolation,
            dm::DM_MALFORMED_ENCODING,
            false,
        ),
        // ScopeMismatch, and anything else, is the concealed answer (fail closed)
        _ => concealed(AdmitCheck::Revalidate),
    }
}

/// Admits one `Dispatch` on `s` (see the module table). `env` and `d` have passed `validate_envelope`; `kind` is the
/// target kind it returned; `received_at` is when the frame arrived, on the monotonic clock.
///
/// # Errors
/// The first refused check, as a [`Refused`]. Nothing is executed, recorded or consumed for a refusal, except the
/// SEAM-14 step 4 first sight of a token that reached step 4 (a consequence of SEAM-14's step order; plan §7).
pub(crate) fn admit(
    s: &mut ExecSession,
    authority: AuthoritySource<'_>,
    env: &proto::Envelope,
    d: &px::Dispatch,
    kind: TargetKind,
    received_at: Instant,
) -> Result<Admission, Refused> {
    // 0: no authority, no admission; refused before anything is decoded (SEAM-08 §6.1 status 12: fail closed)
    // SEAM-14 INV-AUZ-48: nothing stands in for a missing authority; with none, every Dispatch is refused
    let Some(source) = authority else {
        return Err(refused(
            AdmitCheck::Authority,
            RpcStatus::AuthorityUnavailable,
            md::MD_AUTHORITY_UNAVAILABLE,
            false,
        ));
    };
    let (Some(ids), Some(wire)) = (env.ids.as_ref(), env.scope.as_ref()) else {
        return Err(structure());
    };
    let scope = envelope_scope(wire).ok_or_else(structure)?;
    // 1: SEAM-08 INV-RPC-01, before anything about the scope is read
    if !s.peer.authorizes(&scope.namespace) {
        return Err(concealed(AdmitCheck::Namespace));
    }
    // T: the target by kind (D9-3 plan §4); validate_envelope already tied `kind` to the body's target
    let (bucket_wire, key_wire, generation_wire, declared_len, target_range) =
        match (kind, d.target.as_ref().and_then(|t| t.kind.as_ref())) {
            (TargetKind::Read, Some(px::target_identity::Kind::Read(t))) => {
                (&t.bucket, &t.key, &t.generation, None, t.range)
            }
            (TargetKind::Put, Some(px::target_identity::Kind::Put(t))) => {
                // Put0: a PUT names its decoded length (the lb always knows it; SEAM-08 §5). Without one it is
                // refused straight after row 1, so it reads no live authority and consumes no grant
                let Some(len) = t.declared_len else {
                    return Err(refused(
                        AdmitCheck::Put,
                        RpcStatus::MethodUnsupported,
                        err::ERR_UNSUPPORTED,
                        false,
                    ));
                };
                (&t.bucket, &t.key, &t.generation, Some(len), None)
            }
            _ => return Err(structure()),
        };
    // SEAM-08 INV-RPC-24: (a) the route names this worker at its current generation
    let chosen = d
        .route
        .as_ref()
        .and_then(|r| r.chosen.as_ref())
        .ok_or_else(structure)?;
    if chosen.instance_id.as_slice() != s.local.instance.id.as_bytes()
        || chosen.generation != s.local.instance.generation.get()
    {
        return Err(stale(AdmitCheck::Route));
    }
    // SEAM-08 INV-RPC-24: (c) the pinned namespace epoch is current (validate_dispatch tied pins to the envelope)
    let pins = d.pins.as_ref().ok_or_else(structure)?;
    let Some(live) = source.namespace(&scope) else {
        return Err(concealed(AdmitCheck::Epoch));
    };
    if pins.namespace_epoch != live.namespace_epoch.get()
        || wire.namespace_epoch != live.namespace_epoch.get()
    {
        return Err(stale(AdmitCheck::Epoch));
    }
    // b0
    let claim = ContextClaim::from_cbe_slice(&d.context).map_err(|_| {
        refused(
            AdmitCheck::ClaimDecode,
            RpcStatus::ProtocolViolation,
            dm::DM_MALFORMED_ENCODING,
            false,
        )
    })?;
    // b: SEAM-14 §3.15 steps 1-7 against the request the envelope names
    let bucket = id16(bucket_wire)
        .and_then(|b| BucketId::from_bytes(b).ok())
        .ok_or_else(structure)?;
    let key = ObjectKey::from_wire_bytes(key_wire).map_err(|_| structure())?;
    // SEAM-08 INV-RPC-37: for a PUT this is `PutTarget.generation`, which validate_target refused when absent, short
    // or all zeros
    let generation = id16(generation_wire)
        .and_then(|g| InternalGenerationId::from_bytes(g).ok())
        .ok_or_else(structure)?;
    let object = ObjectIdentity {
        bucket: BucketScope { ns: scope, bucket },
        key,
    };
    // the range the request touches. A GET: the target's, else the claim's authorized range; with neither, nothing to
    // bound. A PUT: [0, declared length), which the token's range must contain
    let range = match (declared_len, target_range) {
        (Some(len), _) => ByteRange::new(0, len),
        (None, Some(r)) => ByteRange::new(r.start, r.end_exclusive),
        (None, None) => claim.authorized_range,
    }
    .ok_or_else(|| capability_invalid(AdmitCheck::Capability))?;
    let (ops, class) = match declared_len {
        Some(_) => (CapOps::STAGE, CreditClass::Write),
        None => (CapOps::READ, CreditClass::Read),
    };
    let holder = HolderContext {
        key: &s.cap_key,
        instance: s.local.instance,
        device_context_digest: s.local.device_context_digest,
        now_ns: s.now_ns(received_at),
        // the bed has no SEAM-06 trusted time; step 4 is monotonic only (plan §7)
        trusted_now_ms: None,
    };
    // SEAM-14 INV-AUZ-64: step 5 compares PutTarget.generation, never the token's
    let facts = RequestFacts {
        object: &object,
        generation,
        range,
        operation: claim.operation,
        ops,
    };
    let currency = currency::Currency {
        authority: source,
        local_admission: s.local.service.admission,
        revoked: &s.revoked,
    };
    // SEAM-14 INV-AUZ-32: verified at every process boundary, in the fixed step order
    let cap = capability::verify(&d.capability, &holder, &facts, &currency, &mut s.seen)
        .map_err(capability_refusal)?;
    if cap.header().capability_id.as_bytes().as_slice() != d.capability_id.as_slice() {
        return Err(capability_invalid(AdmitCheck::Capability));
    }
    // SEAM-02 INV-DM-09: (d) a claim is re-validated and a fresh context minted, never converted
    let budget = RemainingBudget::from_millis(env.budget_ms).ok_or_else(structure)?;
    let live_authority: &dyn LiveAuthority = source;
    let ctx = authority::revalidate(
        &claim,
        &s.peer,
        live_authority,
        &s.local.service,
        Deadline::from_wire(budget, received_at),
    )
    .map_err(revalidate_refusal)?;
    // d2: SEAM-08 INV-RPC-01, the context is the envelope's: scope, request, bucket and exact key (concealed), and the
    // envelope's generations (stale)
    let same_object = matches!(
        ctx.object(),
        Some(ObjectTarget::Unresolved { key, .. }) if key.as_bytes() == key_wire.as_slice()
    );
    if *ctx.scope() != scope
        || ctx.request_id().as_bytes().as_slice() != ids.request_id.as_slice()
        || ctx.bucket().map(|b| b.bucket) != Some(bucket)
        || !same_object
    {
        return Err(concealed(AdmitCheck::ContextBinding));
    }
    let profile = ctx.profile();
    if profile.profile_id.as_bytes().as_slice() != wire.profile_id.as_slice()
        || profile.profile_version.get() != wire.profile_version
        || ctx.policy_generation().get() != wire.policy_generation
        || u32::from(ctx.storage_format().0) != wire.storage_format_version
        || ctx.fencing().namespace_epoch.get() != wire.namespace_epoch
    {
        return Err(stale(AdmitCheck::ContextBinding));
    }
    // d3: SEAM-14 INV-AUZ-31, the token's binding names this context (CT-DM-35's `is_claimed_by` needs a kernel-built
    // binding, which exists only after R1 resolution, D9-4)
    let binding = &cap.body().binding;
    let bound = binding.object == object
        && ctx.authorized_range().is_none_or(|r| *r == binding.range)
        && binding.operation == ctx.operation()
        && binding.worker == s.local.service.issuer
        && binding.fence == ctx.fencing().writer.map(|w| w.fencing_counter)
        && binding.policy == ctx.policy_generation()
        && cap.body().principal == ctx.principal().principal;
    if !bound {
        return Err(capability_invalid(AdmitCheck::TokenBinding));
    }
    // 2: SEAM-08 INV-RPC-16, dedupe after every authorization check (a Duplicate is a path to an execution's bytes)
    let request_id = id16(&ids.request_id).ok_or_else(structure)?;
    let dedupe = DedupeKey {
        request_id,
        route_attempt: ids.route_attempt,
    };
    let terms = DedupeTerms {
        scope,
        capability_id: *cap.header().capability_id.as_bytes(),
        bucket: *bucket.as_bytes(),
        key: key_wire.clone(),
        generation: *generation.as_bytes(),
        declared_len,
    };
    // an entry lives admission time + grant_ttl_ms until D9-4 binds it to its stream (SEAM-08 L1108: stream lifetime
    // plus grant_ttl_ms); an expired entry frees its slot, a live one is never evicted
    s.dedupe.retain(|_, e| e.expires > received_at);
    if let Some(e) = s.dedupe.get(&dedupe) {
        return if e.terms == terms {
            Ok(Admission::Duplicate(dedupe))
        } else {
            // a reused id never crosses scope, token or target
            Err(concealed(AdmitCheck::Dedupe))
        };
    }
    if s.dedupe.len() >= s.dedupe_max {
        return Err(refused(
            AdmitCheck::Dedupe,
            RpcStatus::ResourceExhausted,
            err::ERR_RESERVE_EXHAUSTED,
            false,
        ));
    }
    let expires = received_at
        .checked_add(credits::GRANT_TTL)
        .ok_or_else(|| overload(AdmitCheck::Dedupe))?;
    // w: SEAM-05 W1, a PUT's generation names no version yet. After rows 1, d, d2 and d3, so the read only touches the
    // authorized namespace's bucket; after row 2, so a duplicate of an admitted attempt attaches instead (plan §6.2).
    // W6's expected-absent E2 write stays the authoritative refusal
    let target = match declared_len {
        Some(declared_len) => {
            match source.version_at(&scope, bucket, &object.key, generation) {
                Ok(None) => {}
                Ok(Some(_)) => return Err(generation_exists(&ctx, generation)),
                Err(ReadFailed) => {
                    return Err(refused(
                        AdmitCheck::Generation,
                        RpcStatus::AuthorityUnavailable,
                        md::MD_AUTHORITY_UNAVAILABLE,
                        false,
                    ));
                }
            }
            AdmittedTarget::Put {
                generation,
                declared_len,
            }
        }
        None => AdmittedTarget::Read { generation },
    };
    // e: SEAM-08 INV-RPC-09, the grant is consumed last, so no refusal above spends one
    let grant = match d.credit.as_ref().and_then(|c| c.kind.as_ref()) {
        Some(px::credit_ref::Kind::GrantId(g)) => *g,
        None => return Err(structure()),
    };
    // the grant's class is the kind's: a Read grant never pays for a PUT, nor a Write grant for a GET
    let what = GrantFor {
        scope,
        class,
        request_id,
        route_attempt: ids.route_attempt,
    };
    let redeemed = s
        .session
        .is_some_and(|session| s.credits.redeem(session, grant, what, received_at));
    if !redeemed {
        return Err(overload(AdmitCheck::Credit));
    }
    s.dedupe.insert(dedupe, DedupeEntry { terms, expires });
    Ok(Admission::New(Box::new(Admitted {
        ctx,
        capability: cap,
        grant,
        dedupe,
        target,
    })))
}
