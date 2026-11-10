//! S4.6 writer locks: admission of a `Dispatch` whose target is SEAM-08 `TargetIdentity::WriterLock` (EXEC tag 11),
//! carrying a SEAM-14 kind 15 `WriterLock` token (nv-stx7's OK of 9 November 2026,
//! `/var/tmp/nvstx-nv-stx8/s46-locks-nvstx7-ok.md`), and the bed lock-token key.
//!
//! The rows run in [`super::bucket`]'s order with the lock's forms: 0 an authority; 1 the namespace is the peer's
//! (SEAM-08 INV-RPC-01); a, c the route and the pinned epoch are current (INV-RPC-24); b0 the claim decodes; b1 its
//! operation is the target's (58, 59, 60); f the presented lock token's `lock_token_fp` is computed over the received
//! bytes BEFORE anything opens it (nv-stx7's condition (c)); b `verify_writer_lock` (SEAM-14 §3.15 steps 1-7), whose
//! step 5 compares that fingerprint with the one the capability binds, so a capability for token A carried with token B
//! is refused with nothing opened; d `revalidate` mints a fresh context (SEAM-02 INV-DM-09); d2 the context is the
//! envelope's (scope, request, the target's bucket, the exact key unresolved); d3 the binding names this context; e the
//! Write grant is consumed last (INV-RPC-09).
//!
//! The token is opened only after admission ([`lock_token_key`] and `nv_stx_locks::token::open`, in the handler), and
//! the payload is checked against the record inside the lock transaction (`nv_stx_object_io::pipeline::writer_lock`).

use std::sync::Arc;
use std::time::Instant;

use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use nv_stx_auth::capability::{
    CapHeader, VerifiedWriterLock, WriterLockBodyClaim, WriterLockCurrencyCheck,
    WriterLockRequestFacts, verify_writer_lock,
};
use nv_stx_auth::error::AuthError;
use nv_stx_cp_019_tikv_metadata::token_seal::{RingKeyState, TokenRootRing};
use nv_stx_errors::{Deadline, NvStxError, RemainingBudget, md};
use nv_stx_kernel::authority::{self, LiveAuthority};
use nv_stx_metadata::authority::MetadataAuthority;
use nv_stx_object_io::pipeline::writer_lock::{
    LockOp, LockOutcome, LockRequest, WindowGuard, writer_lock,
};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::{ContextClaim, ObjectTarget, RequestContext};
use nv_stx_types::id::{BucketId, ScopedCapabilityId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::{Cbe, PublicVersionSelector};
use zeroize::Zeroizing;

use super::credits::{CreditClass, GrantFor, GrantSlot};
use super::{
    AdmitCheck, AuthoritySource, ExecAuthority, ExecSession, Refused, capability_invalid,
    capability_refusal, concealed, envelope_scope, holder_ctx, id16, overload, refused,
    revalidate_refusal, stale, structure,
};

/// The HKDF `info` label of the bed lock-token key (SEAM-06 INV-LK-15; SEAM-13 §3.19's `lock-token` ring is owed).
const LOCK_TOKEN_KEY_LABEL: &[u8] = b"nv-stx/SEAM-06/lock-token/v1";

/// A `WriterLock` target that passed every row.
#[derive(Debug)]
pub(crate) struct LockAdmitted {
    /// The context `revalidate` minted, with this worker as issuer.
    pub(crate) ctx: Arc<RequestContext>,
    /// The verified token.
    pub(crate) capability: VerifiedWriterLock,
    /// The exact key.
    pub(crate) key: ObjectKey,
    /// The bucket.
    pub(crate) bucket: BucketId,
    /// The consumed grant, freed when this admission drops.
    pub(crate) grant: GrantSlot,
}

/// Steps 6 and 7 for a `WriterLock` token at this worker: the holder admission is this worker's, the namespace's
/// policy generation is the token's, and the bucket's guard digest is current (as a DeleteBucket's).
pub(crate) struct LockCurrency<'a> {
    pub(crate) authority: &'a dyn ExecAuthority,
    pub(crate) local_admission: nv_stx_types::context::AdmissionRef,
    pub(crate) revoked: &'a std::collections::BTreeSet<[u8; 16]>,
}

impl WriterLockCurrencyCheck for LockCurrency<'_> {
    // SEAM-14 INV-AUZ-32: step 6, every bound generation is current; a failed read refuses (fail closed)
    fn is_current(&self, _: &CapHeader, body: &WriterLockBodyClaim) -> Result<bool, AuthError> {
        if body.admission != self.local_admission {
            return Ok(false);
        }
        let Some(ns) = self.authority.namespace(&body.binding.scope) else {
            return Ok(false);
        };
        if body.binding.policy != ns.policy_generation {
            return Ok(false);
        }
        let digest = self
            .authority
            .guard_digest(&body.binding.scope, body.binding.bucket)
            .map_err(|_| AuthError::DependencyUnavailable)?;
        Ok(digest == body.guard_digest)
    }

    // SEAM-14 INV-AUZ-32: step 7, a revoked token is refused
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(self.revoked.contains(id.as_bytes()))
    }
}

/// The SEAM-07 §3.9 operation a target's op names (`validate_target` refused every other op).
fn operation_of(t: &px::WriterLockTarget) -> Result<nv_stx_types::context::OperationCode, Refused> {
    match t.op {
        px::WRITER_LOCK_OP_ACQUIRE => Ok(authority::op::WRITER_LOCK_ACQUIRE),
        px::WRITER_LOCK_OP_HEARTBEAT => Ok(authority::op::WRITER_LOCK_HEARTBEAT),
        px::WRITER_LOCK_OP_RELEASE => Ok(authority::op::WRITER_LOCK_RELEASE),
        _ => Err(structure()),
    }
}

/// Admits a `WriterLock` `Dispatch` (rows in the module doc's order); the first refusal ends it with nothing executed
/// and nothing opened.
pub(crate) fn admit_writer_lock(
    s: &mut ExecSession,
    authority: AuthoritySource<'_>,
    env: &proto::Envelope,
    d: &px::Dispatch,
    t: &px::WriterLockTarget,
    received_at: Instant,
) -> Result<LockAdmitted, Refused> {
    // 0: SEAM-14 INV-AUZ-48: nothing stands in for a missing authority
    let Some(source) = authority else {
        super::release_named_grant(s, d);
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
    let bucket = id16(&t.bucket)
        .and_then(|b| BucketId::from_bytes(b).ok())
        .ok_or_else(structure)?;
    let key = ObjectKey::from_wire_bytes(&t.key).map_err(|_| structure())?;
    // a: SEAM-08 INV-RPC-24, the route names this worker at its current generation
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
    // c: SEAM-08 INV-RPC-24, the pinned namespace epoch is current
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
            nv_stx_errors::dm::DM_MALFORMED_ENCODING,
            false,
        )
    })?;
    // b1: SEAM-14 INV-AUZ-31, the claim's operation is the one the target names
    let operation = operation_of(t)?;
    if claim.operation != operation {
        return Err(capability_invalid(AdmitCheck::TokenBinding));
    }
    // f: the SEAM-14 owner's conditions (a) and (c): the one fingerprint function over the received bytes, before
    // anything opens them (validate_target required 210 bytes for heartbeat and release, none for acquire)
    let token_fp =
        (!t.lock_token.is_empty()).then(|| nv_stx_locks::token::lock_token_fp(&t.lock_token));
    // b: SEAM-14 §3.15 steps 1-7 against the request the envelope names; step 5 compares the fingerprint
    let holder = holder_ctx(s.cap_key.as_ref(), &s.local, s.now_ns(received_at))
        .ok_or_else(|| capability_invalid(AdmitCheck::Capability))?;
    let facts = WriterLockRequestFacts {
        scope: &scope,
        bucket: &bucket,
        key: key.as_bytes(),
        operation,
        token_fp: token_fp.as_ref(),
    };
    let currency = LockCurrency {
        authority: source,
        local_admission: s.local.service.admission,
        revoked: &s.revoked,
    };
    // SEAM-14 INV-AUZ-32: verified at every process boundary, in the fixed step order
    let cap = verify_writer_lock(&d.capability, &holder, &facts, &currency, &mut s.seen)
        .map_err(capability_refusal)?;
    if cap.header().capability_id.as_bytes().as_slice() != d.capability_id.as_slice() {
        return Err(capability_invalid(AdmitCheck::Capability));
    }
    // d: SEAM-02 INV-DM-09, a claim is re-validated and a fresh context minted, never converted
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
    // d2: SEAM-08 INV-RPC-01, the context is the envelope's: the target's bucket and its exact key, unresolved
    let object_ok = matches!(
        ctx.object(),
        Some(ObjectTarget::Unresolved { key: k, selector: PublicVersionSelector::Current }) if *k == key
    );
    if *ctx.scope() != scope
        || ctx.request_id().as_bytes().as_slice() != ids.request_id.as_slice()
        || ctx.bucket().map(|b| b.bucket) != Some(bucket)
        || !object_ok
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
    // d3: SEAM-14 INV-AUZ-31, the token's binding names this context
    let binding = &cap.body().binding;
    let bound = binding.scope == *ctx.scope()
        && binding.operation == ctx.operation()
        && binding.worker == s.local.service.issuer
        && binding.policy == ctx.policy_generation()
        && cap.body().principal == ctx.principal().principal;
    if !bound {
        return Err(capability_invalid(AdmitCheck::TokenBinding));
    }
    // e: SEAM-08 INV-RPC-09, the grant is consumed last; a lock operation pays from Write
    let request_id = id16(&ids.request_id).ok_or_else(structure)?;
    let credit = d
        .credit
        .as_ref()
        .and_then(|c| c.kind.as_ref())
        .ok_or_else(structure)?;
    let what = GrantFor {
        scope,
        class: CreditClass::Write,
        request_id,
        route_attempt: ids.route_attempt,
    };
    let Some(grant) = s.session.and_then(|session| match credit {
        px::credit_ref::Kind::GrantId(g) => {
            GrantSlot::redeem(&s.credits, session, *g, what, received_at)
        }
        // OD-RPC-15 (b), bit 12: reserved here, declined before any work
        px::credit_ref::Kind::ReserveInline(_) => {
            GrantSlot::reserve_inline(&s.credits, session, what, received_at)
        }
    }) else {
        return Err(overload(AdmitCheck::Credit));
    };
    Ok(LockAdmitted {
        ctx,
        capability: cap,
        key,
        bucket,
        grant,
    })
}

struct Len32;

impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// The bed lock-token key of `scope` under ring member `key_id` (PILOT: SEAM-06 INV-LK-15 puts the `lock-token` ring in
/// storage and the management host only; until SEAM-13 §3.19 delivers that ring, it is derived from the bed's
/// `cp019-token-root` member by HKDF-SHA-256 with its own label and the namespace, so it is never the root's own key
/// and never another namespace's). `seal` asks for a member that may seal (`Active`); opening also takes `VerifyOnly`.
/// `None`: no such member, or `Retired`.
pub(crate) fn lock_token_key(
    ring: &dyn TokenRootRing,
    key_id: u32,
    scope: &NamespaceScope,
    seal: bool,
) -> Option<Zeroizing<[u8; 32]>> {
    let member = ring.key(key_id)?;
    match member.state {
        RingKeyState::Active => {}
        RingKeyState::VerifyOnly if !seal => {}
        _ => return None,
    }
    let info: [&[u8]; 3] = [
        LOCK_TOKEN_KEY_LABEL,
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
    ];
    let prk = Salt::new(HKDF_SHA256, &[]).extract(member.secret.as_slice());
    let okm = prk.expand(&info, Len32).ok()?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(out.as_mut_slice()).ok()?;
    Some(out)
}

/// SEAM-06 §3.8 steps 2-6 for the lock token a heartbeat or release presents: plaintext checks against `cluster` and the
/// envelope's `scope`, the namespace's lock-token key from `ring`, the AEAD open and the identity. `None` for any
/// failure (the caller answers the one `LK_TOKEN_INVALID`, INV-LK-17).
///
/// The SEAM-14 owner's condition (c): it takes the [`LockAdmitted`] by reference, and a `LockAdmitted` exists only after
/// `verify_writer_lock` matched the capability's fingerprint with `lock_token_fp` over these same bytes, so no code path
/// can touch the ring for a token the capability does not name.
pub(crate) fn open_presented(
    _admitted: &LockAdmitted,
    raw: &[u8],
    cluster: nv_stx_types::id::ClusterId,
    scope: &NamespaceScope,
    identity: &nv_stx_locks::LockIdentity,
    ring: &dyn TokenRootRing,
) -> Option<nv_stx_locks::LockTokenPayload> {
    use nv_stx_locks::token::{applies_to, check_bytes, open};
    let checked = check_bytes(raw, cluster, scope).ok()?;
    let key = lock_token_key(ring, checked.header().sealing_key_id.get(), scope, false)?;
    let payload = open(&checked, &key).ok()?;
    // SEAM-06 INV-LK-01: the token names exactly this lock's identity (§3.8 step 6)
    applies_to(&checked, &payload, identity).then_some(payload)
}

/// S6.25 slice 2b: the whole writer-lock change of `(req.bucket, req.key)`, generic over the metadata authority so the
/// handler (`SessionExec::writer_lock`, over CP-019) and the tests (over an in-memory one) run the same steps:
/// 1. the local fence ([`super::serve::fenced_lock_txn`], slice 1: no new early place for the key on this node, then
///    every answered PUT of the key here settles, at most `min(READ_BARRIER, deadline)`), held until step 4 ends;
/// 2. with more than one storage node ([`super::bench_ack::lock_window`]), for an acquire or a release: the cross-node
///    barrier ([`super::bench_ack::cross_node_barrier_within`], q90 #1830: every other node's answered PUTs of the
///    bucket published past this arrival);
/// 3. the lock transaction (`nv_stx_object_io::pipeline::writer_lock`) with its [`WindowGuard`]: it reads the other
///    holders' NodeWindow rows locked and refuses while one lists the bucket, which closes the race between the
///    barrier's read and the commit;
/// 4. on that refusal, steps 2 and 3 again, all of them within one bound, `min(READ_BARRIER, deadline)`.
///
/// A heartbeat takes step 1 and the plain transaction only: it never changes the lock's state, and while a lock is
/// active no one-sync PUT of its key is answered anywhere (each reads the lock in its permit view), so there is nothing
/// to drain; a heartbeat held up by a busy bucket elsewhere would only orphan a live lock.
///
/// `holders` are the bed's record holders (`BedConfigSource::holder_nodes`); `own` is this node's service identity (the
/// issuer's node), never its window: a node with no window of its own (two-sync at its start, or one-sync off, so no
/// `BenchAck` or no window) still runs steps 3 and 4 against the others, skipping only its own barrier half (pilot
/// review HIGH-1: the other nodes' answered one-sync PUTs are not this node's to see). `deadline` is the request's.
///
/// # Errors
/// - `MD_AUTHORITY_UNAVAILABLE` (retryable 503, nothing written): an answered PUT of the key on this node did not settle,
///   or another node's window did not clear the bucket (a node down, its replay pending, or still writing the bucket)
///   within the bound, or there is more than one holder and this node's identity is unknown. A lock is never changed
///   over pendings it could not see settle.
/// - The transaction's own errors, unchanged.
#[allow(clippy::too_many_arguments)]
pub(crate) fn lock_change<Md: MetadataAuthority>(
    authority: &Md,
    rt: &tokio::runtime::Handle,
    bench: Option<&Arc<super::bench_ack::BenchAck>>,
    holders: &[nv_stx_types::id::NodeId],
    own: Option<nv_stx_types::id::NodeId>,
    deadline: Deadline,
    req: LockRequest<'_>,
    op: &LockOp<'_>,
) -> Result<LockOutcome, NvStxError> {
    let cross = match op {
        LockOp::Heartbeat { .. } => None,
        LockOp::Acquire { .. } | LockOp::Release { .. } => match own {
            Some(own) => super::bench_ack::lock_window(own, holders),
            // SEAM-06 INV-LK-04: fail closed; with more than one holder a node that cannot name itself cannot tell the
            // others apart, so it never changes a lock over their unseen pendings
            None if holders.len() > 1 => {
                tracing::error!(
                    holders = holders.len(),
                    "exec: a writer-lock change on a multi-node bed with no node identity; refused as unavailable"
                );
                return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
            }
            None => None,
        },
    };
    let (bucket, key) = (req.bucket, req.key);
    let fenced = super::serve::fenced_lock_txn(bench, bucket, key, deadline, || match &cross {
        // SEAM-06 INV-LK-04: every other holder is drained, whether or not this node keeps a window (review HIGH-1)
        Some((own, others)) => drain_and_change(
            authority,
            rt,
            bench.map(|a| &**a),
            *own,
            others,
            deadline,
            &req,
            op,
        ),
        // one storage node, or a heartbeat: the transaction alone, no window row read (PRESERVE)
        None => rt.block_on(writer_lock(authority, &req, op)),
    });
    match fenced {
        Ok(done) => done,
        Err(e) => {
            tracing::info!(
                code = %e.code(),
                "exec: a writer-lock change refused: an answered PUT of the key on this node is still being published"
            );
            Err(e)
        }
    }
}

/// [`lock_change`] steps 2 to 4 (the local fence is held by the caller). With no `ack` (one-sync off on this node) the
/// barrier half has no window to read and passes; the guarded transaction and its retries still drain the others.
#[allow(clippy::too_many_arguments)]
fn drain_and_change<Md: MetadataAuthority>(
    authority: &Md,
    rt: &tokio::runtime::Handle,
    ack: Option<&super::bench_ack::BenchAck>,
    own: nv_stx_types::id::NodeId,
    others: &[nv_stx_types::id::NodeId],
    deadline: Deadline,
    req: &LockRequest<'_>,
    op: &LockOp<'_>,
) -> Result<LockOutcome, NvStxError> {
    use super::bench_ack::READ_BARRIER;
    use std::time::Duration;
    let started = Instant::now();
    let bound = deadline
        .remaining(started)
        .map_or(Duration::ZERO, |left| left.min(READ_BARRIER));
    let scope = *req.ctx.scope();
    let req = &LockRequest {
        window: Some(WindowGuard { own, others }),
        ..*req
    };
    let mut rounds = 0u32;
    loop {
        rounds = rounds.saturating_add(1);
        let left = bound.saturating_sub(started.elapsed());
        // q90 Q3: every other node's answered PUTs of the bucket are published past this arrival
        if !ack.is_none_or(|ack| {
            super::bench_ack::cross_node_barrier_within(ack, &scope, req.bucket, left)
        }) {
            tracing::warn!(
                rounds,
                bound_ms = bound.as_millis(),
                holders = others.len(),
                "exec: a writer-lock change waited out another node's window for the bucket; refused as unavailable \
                 (retryable), nothing written"
            );
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        // SEAM-06 INV-LK-04: the transaction re-reads the other nodes' rows locked; a listing it sees refuses it
        match rt.block_on(writer_lock(authority, req, op)) {
            Err(e) if e.code() == md::MD_AUTHORITY_UNAVAILABLE => {
                let left = bound.saturating_sub(started.elapsed());
                if left.is_zero() {
                    tracing::warn!(
                        rounds,
                        bound_ms = bound.as_millis(),
                        "exec: a writer-lock change still refused by another node's window at its bound; refused as \
                         unavailable (retryable), nothing written"
                    );
                    return Err(e);
                }
                // a fresh barrier round after one row period (the other node's next rewrite), never a tight loop
                #[cfg(feature = "bed-config-source")]
                let period = super::node_window::ROW_PERIOD;
                // no window outside a bed (a product source names no other holder, so no drain reaches here): the bound
                #[cfg(not(feature = "bed-config-source"))]
                let period = left;
                std::thread::sleep(period.min(left));
            }
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use nv_stx_cp_019_tikv_metadata::token_seal::RingKey;

    struct Ring(Zeroizing<[u8; 32]>, RingKeyState);

    impl TokenRootRing for Ring {
        fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
            (key_id == 1).then_some(RingKey {
                secret: &self.0,
                state: self.1,
                not_after_ms: u64::MAX,
            })
        }
        fn active(&self) -> Option<u32> {
            Some(1)
        }
    }

    fn scope(ns: u8) -> NamespaceScope {
        NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([1; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([ns; 16]).unwrap(),
        }
    }

    /// The key is per namespace and never the root itself; a verify-only member opens and never seals; a retired or
    /// absent member gives none.
    #[test]
    fn the_lock_token_key_is_per_namespace_and_follows_the_member_state() {
        let ring = Ring(Zeroizing::new([7; 32]), RingKeyState::Active);
        let a = lock_token_key(&ring, 1, &scope(2), true).unwrap();
        let b = lock_token_key(&ring, 1, &scope(3), true).unwrap();
        assert_ne!(*a, *b);
        assert_ne!(*a, [7; 32]);
        assert_eq!(*a, *lock_token_key(&ring, 1, &scope(2), false).unwrap());
        assert!(lock_token_key(&ring, 2, &scope(2), false).is_none());
        let old = Ring(Zeroizing::new([7; 32]), RingKeyState::VerifyOnly);
        assert!(lock_token_key(&old, 1, &scope(2), true).is_none());
        assert_eq!(*lock_token_key(&old, 1, &scope(2), false).unwrap(), *a);
        let gone = Ring(Zeroizing::new([7; 32]), RingKeyState::Retired);
        assert!(lock_token_key(&gone, 1, &scope(2), false).is_none());
    }
}
