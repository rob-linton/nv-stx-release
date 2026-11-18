//! S4.6 writer locks: admission of a `Dispatch` whose target is SEAM-08 `TargetIdentity::WriterLock` (EXEC tag 11),
//! carrying a SEAM-14 kind 15 `WriterLock` token (nv-stx7's OK of 9 November 2026,
//! `/var/tmp/nvstx-nv-stx8/s46-locks-nvstx7-ok.md`), and the bed lock-token key.
//!
//! The rows run in [`super::bucket`]'s order with the lock's forms: 0 an authority; 1 the namespace is the peer's
//! (SEAM-08 INV-RPC-01); a, c the route and the pinned epoch are current (INV-RPC-24); b0 the claim decodes; b1 its
//! operation is the target's (58-62); f the presented lock token's `lock_token_fp` is computed over the received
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
    FreshWindows, LockOp, LockOutcome, LockRequest, WindowGuard, writer_lock,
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
use super::lock_fp::LockFpMatched;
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
    /// The presented lock token (heartbeat, release, reconcile), which `verify_writer_lock` matched by fingerprint
    /// with the capability before anything opened it; `None` for acquire and break.
    pub(crate) presented: Option<LockFpMatched>,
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
        px::WRITER_LOCK_OP_RECONCILE => Ok(authority::op::WRITER_LOCK_RECONCILE),
        px::WRITER_LOCK_OP_BREAK => Ok(authority::op::WRITER_LOCK_BREAK),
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
    // anything opens them (validate_target required 210 bytes for heartbeat, release and reconcile, none for acquire
    // and break)
    let token_fp =
        (!t.lock_token.is_empty()).then(|| nv_stx_locks::token::lock_token_fp(&t.lock_token));
    // the break's expected counter as the request carries it (validate_target: >= 1 exactly for break, else 0); step 5
    // compares it with the capability's, so a break capability never acts on another incarnation of the lock
    let expected_fencing_counter = (t.expected_counter != 0).then_some(t.expected_counter);
    // b: SEAM-14 §3.15 steps 1-7 against the request the envelope names; step 5 compares the fingerprint
    let holder = holder_ctx(s.cap_key.as_ref(), &s.local, s.now_ns(received_at))
        .ok_or_else(|| capability_invalid(AdmitCheck::Capability))?;
    let facts = WriterLockRequestFacts {
        scope: &scope,
        bucket: &bucket,
        key: key.as_bytes(),
        operation,
        token_fp: token_fp.as_ref(),
        expected_fencing_counter,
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
    // the SEAM-14 owner's condition (c): step 5 of `verify_writer_lock` compared `token_fp` (over these bytes) with the
    // capability's, so these bytes are the ones the capability names
    let presented =
        (!t.lock_token.is_empty()).then(|| LockFpMatched::after_writer_lock_verify(&t.lock_token));
    Ok(LockAdmitted {
        ctx,
        capability: cap,
        key,
        bucket,
        grant,
        presented,
    })
}

/// The most locks one storage process keeps an observation of. A new lock that finds the table full first evicts the
/// [`EVICT_OBSERVED_LOCKS`] stalest sights (the oldest `at`), so a process never wedges on entries left by locks that
/// other storage processes released (#1719 review M3).
pub(crate) const MAX_OBSERVED_LOCKS: usize = 65_536;

/// How many of the stalest sights one eviction drops (1/16 of the bound), so the O(n) scan runs once per this many
/// new locks while the table stays full.
pub(crate) const EVICT_OBSERVED_LOCKS: usize = MAX_OBSERVED_LOCKS / 16;

/// One observation: the `heartbeat_seq` and `record_revision` of an active lock, and when this process saw them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    heartbeat_seq: u64,
    record_revision: u64,
    at: Instant,
}

/// SEAM-06 §3.11 step 2 at the use site (S4.6 slice 3; nv-stx5's interim OK of 9 November 2026): this process's
/// observations of active locks, keyed by the SEAM-06 §3.5 identity digest, updated by every acquire, heartbeat,
/// reconcile and break it serves (the post-transaction seq and revision) and by a break's or reconcile's refusal (a
/// fresh read). The use-site orphaning compares them with the record inside its transaction
/// (`nv_stx_object_io::pipeline::writer_lock`).
///
/// The clock is `std::time::Instant`, `CLOCK_MONOTONIC` on Linux: this crate has no `CLOCK_BOOTTIME` source (the
/// `MonotonicClock` the SEAM-06 rule names). `CLOCK_MONOTONIC` stops while the host is suspended, so the elapsed time
/// it measures is never more than `CLOCK_BOOTTIME`'s: orphaning can only come later, never earlier. A restart drops
/// the table, so the first sight after it starts the clock again (later, never earlier).
#[derive(Debug, Default)]
pub(crate) struct LockObservations {
    seen: std::sync::Mutex<std::collections::HashMap<[u8; 32], Seen>>,
}

impl LockObservations {
    /// What this process saw of the lock `identity` and how long ago at `now`; `None` when it has not seen it (the
    /// caller then refuses `LK_LOCK_HELD`, and its refusal records a first sight).
    pub(crate) fn observed(
        &self,
        identity: &[u8; 32],
        now: Instant,
    ) -> Option<nv_stx_object_io::pipeline::writer_lock::Observed> {
        // a poisoned table is no observation: orphaning waits, never comes early
        let seen = self.seen.lock().ok()?;
        let s = seen.get(identity)?;
        let elapsed = now.saturating_duration_since(s.at).as_millis();
        Some(nv_stx_object_io::pipeline::writer_lock::Observed {
            heartbeat_seq: s.heartbeat_seq,
            record_revision: s.record_revision,
            elapsed_ms: u64::try_from(elapsed).unwrap_or(u64::MAX),
        })
    }

    /// Records the lock `identity` as `rec` left it, seen at `now`. An active lock seen at the same seq and revision as
    /// before keeps its first sight (the clock keeps running); a new pair starts the clock at `now`. Any other state, or
    /// no record, forgets the lock.
    pub(crate) fn record(
        &self,
        identity: [u8; 32],
        rec: Option<&nv_stx_locks::WriterLockRecord>,
        now: Instant,
    ) {
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        let Some(r) = rec.filter(|r| r.state == nv_stx_locks::WriterLockState::Active) else {
            seen.remove(&identity);
            return;
        };
        let pair = (r.heartbeat_seq, r.record_revision);
        if let Some(s) = seen.get_mut(&identity) {
            // SEAM-06 INV-LK-36: an unchanged pair keeps the earlier sight; a changed one restarts the clock
            if (s.heartbeat_seq, s.record_revision) != pair {
                *s = Seen {
                    heartbeat_seq: pair.0,
                    record_revision: pair.1,
                    at: now,
                };
            }
            return;
        }
        if seen.len() >= MAX_OBSERVED_LOCKS {
            // SEAM-06 INV-LK-36: evicting a sight only delays that lock's orphaning (its next sight starts the clock
            // again, later), never brings it forward. The stalest sights go first: mostly locks released through
            // another storage process, which this one never sees leave.
            let mut by_age: Vec<(Instant, [u8; 32])> =
                seen.iter().map(|(k, s)| (s.at, *k)).collect();
            by_age.select_nth_unstable_by_key(EVICT_OBSERVED_LOCKS - 1, |(at, _)| *at);
            for (_, k) in &by_age[..EVICT_OBSERVED_LOCKS] {
                seen.remove(k);
            }
            tracing::debug!(
                bound = MAX_OBSERVED_LOCKS,
                evicted = EVICT_OBSERVED_LOCKS,
                "exec: the writer-lock observation table was full; evicted the stalest sights"
            );
        }
        seen.insert(
            identity,
            Seen {
                heartbeat_seq: pair.0,
                record_revision: pair.1,
                at: now,
            },
        );
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.lock().map(|s| s.len()).unwrap_or(0)
    }
}

struct Len32;

impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// Slice 3 step 2 (SEAM-06 §3.7 "acquire by anyone else"): the refusals of an acquire that `lk.writer_lock.acquire_denied`
/// records, a lock another session holds in any of its held states. Every other refusal (a fence, a malformed record,
/// a concealed bucket, a store fault) is not a denial of the lock and is not recorded as one.
pub(crate) fn is_acquire_denial(code: nv_stx_errors::ErrorCode) -> bool {
    use nv_stx_errors::lk;
    code == lk::LK_LOCK_HELD || code == lk::LK_LOCK_ORPHANED || code == lk::LK_LOCK_RECOVERY_BLOCKED
}

/// Slice 3 step 2: the IDs one lock operation's `lock.changed` and `audit.required` events take (SEAM-02 0x0022 and
/// 0x00A3), drawn from the kernel's CSPRNG; `None` when the entropy source fails, never a substitute (INV-DM-24).
pub(crate) fn mint_event_ids(
    entropy: &mut impl nv_stx_types::id::IdEntropy,
) -> Option<nv_stx_object_io::pipeline::writer_lock_events::LockEventIds> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_types::id::{AuditEventKind, OutboxEventKind};
    let mut outbox = || ids::mint::<Storage, OutboxEventKind>(entropy).ok();
    let lock_changed = [outbox()?, outbox()?];
    let audit_outbox = [outbox()?, outbox()?];
    let audit = [
        ids::mint::<Storage, AuditEventKind>(entropy).ok()?,
        ids::mint::<Storage, AuditEventKind>(entropy).ok()?,
    ];
    Some(
        nv_stx_object_io::pipeline::writer_lock_events::LockEventIds {
            lock_changed,
            audit_outbox,
            audit,
        },
    )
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

/// SEAM-06 §3.8 steps 2-6 for the lock token a heartbeat, release, reconcile or (slice 3) the holder's PutObject
/// presents: plaintext checks against `cluster` and the envelope's `scope`, the namespace's lock-token key from `ring`,
/// the AEAD open and the identity. `None` for any failure (the caller answers the one `LK_TOKEN_INVALID`, INV-LK-17).
///
/// The SEAM-14 owner's condition (c), type-enforced: the only token it opens is the one inside a [`LockFpMatched`],
/// which exists only after the capability's fingerprint was compared with `lock_token_fp` over those same bytes, so no
/// code path can touch the ring for a token the capability does not name.
pub(crate) fn open_presented(
    proof: &LockFpMatched,
    cluster: nv_stx_types::id::ClusterId,
    scope: &NamespaceScope,
    identity: &nv_stx_locks::LockIdentity,
    ring: &dyn TokenRootRing,
) -> Option<nv_stx_locks::LockTokenPayload> {
    use nv_stx_locks::token::{applies_to, check_bytes, open};
    let checked = check_bytes(proof.bytes(), cluster, scope).ok()?;
    let key = lock_token_key(ring, checked.header().sealing_key_id.get(), scope, false)?;
    let payload = open(&checked, &key).ok()?;
    // SEAM-06 INV-LK-01: the token names exactly this lock's identity (§3.8 step 6)
    applies_to(&checked, &payload, identity).then_some(payload)
}

/// S6.25 slice 2b: the whole writer-lock change of `(req.bucket, req.key)`, generic over the metadata authority so the
/// handler (`SessionExec::writer_lock`, over CP-019) and the tests (over an in-memory one) run the same steps:
/// 1. the local fence ([`super::serve::fenced_lock_txn`], slice 1: no new early place for the key on this node, then
///    every answered PUT of the key here settles, at most `min(READ_BARRIER, deadline)`), held until step 4 ends;
/// 2. on a bed (`windows` set: S6.23 M1, every bed node keeps a window, a lone one too), for every state change
///    (acquire, release, and slice 3's reconcile and break): the cross-node barrier
///    ([`super::bench_ack::cross_node_barrier_within`], q90 #1830: every other node's answered PUTs of the bucket
///    published past this arrival; it reads every row already);
/// 3. the lock transaction (`nv_stx_object_io::pipeline::writer_lock`) with its [`WindowGuard`]: it reads the other
///    nodes' NodeWindow rows locked, then (S6.23 M3) locks the bucket record and scans every row of the namespace at a
///    fresh snapshot, and refuses while a row of any other node lists the bucket, which closes the race between the
///    barrier's read and the commit, a joiner's first listing included;
/// 4. on that refusal, steps 2 and 3 again, all of them within one bound, `min(READ_BARRIER, deadline)`.
///
/// A heartbeat takes step 1 and the plain transaction only: it never changes the lock's state, and while a lock is
/// active no one-sync PUT of its key is answered anywhere (each reads the lock in its permit view), so there is nothing
/// to drain; a heartbeat held up by a busy bucket elsewhere would only orphan a live lock.
///
/// S6.23 M3: the other nodes are every node with a NodeWindow row in the namespace, read from `windows` (CP-019's
/// fresh scan on a bed), never the bed's static `holders[]`; `None` (a lone product node, which keeps no window): the
/// transaction alone, no NodeWindow or ClusterMembership read. S6.29-P4b: a multi-holder product node passes its
/// window's rows too, with `membership`: step 3 then also point-reads the ClusterMembership `0x22` record locked in the
/// lock transaction, after the bucket record's lock and before the fresh scan, and skips the rows of members in a state
/// that holds no ack (Fenced, Removed, Drained, Declared-api: the set `super::membership::activate` lets pass); with no
/// record every row counts. A bed passes `membership` off (every row counts, as before). `own` is this node's service
/// identity (the issuer's node), never its window: a node with no
/// window of its own (two-sync at its start, or one-sync off, so no `BenchAck` or no window) still runs steps 3 and 4
/// against the others, skipping only its own barrier half (pilot review HIGH-1: the other nodes' answered one-sync PUTs
/// are not this node's to see). `deadline` is the request's.
///
/// # Errors
/// - `MD_AUTHORITY_UNAVAILABLE` (retryable 503, nothing written): an answered PUT of the key on this node did not settle,
///   or another node's window did not clear the bucket (a node down, its replay pending, or still writing the bucket)
///   within the bound, or this bed node's identity is unknown. A lock is never changed over pendings it could not see
///   settle.
/// - The rows' read failure, and the transaction's own errors, unchanged.
#[allow(clippy::too_many_arguments)]
pub(crate) fn lock_change<Md: MetadataAuthority>(
    authority: &Md,
    rt: &tokio::runtime::Handle,
    bench: Option<&Arc<super::bench_ack::BenchAck>>,
    windows: Option<&dyn FreshWindows>,
    membership: bool,
    own: Option<nv_stx_types::id::NodeId>,
    deadline: Deadline,
    req: LockRequest<'_>,
    op: &LockOp<'_>,
) -> Result<LockOutcome, NvStxError> {
    let cross = match (op, windows) {
        // a heartbeat, or a lone product node (no window): the transaction alone, no window row read (PRESERVE)
        (LockOp::Heartbeat { .. }, _) | (_, None) => None,
        // every state change drains, slice 3's reconcile and break included. For those two it is redundant today (both
        // start from an active or orphaned lock, whose permit view refuses every one-sync PUT of the key, and a
        // holder's PUT is never one-sync), so it only keeps the rule uniform: fail-safe, at the cost of latency
        (
            LockOp::Acquire { .. }
            | LockOp::Release { .. }
            | LockOp::Reconcile { .. }
            | LockOp::Break { .. },
            Some(fresh),
        ) => {
            // SEAM-06 INV-LK-04: fail closed; a bed node that cannot name itself cannot tell its own row from the
            // others', so it never changes a lock over their unseen pendings (S6.23 M3: whatever holders[] counts)
            let Some(own) = own else {
                tracing::error!(
                    "exec: a writer-lock change on a bed with no node identity; refused as unavailable"
                );
                return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
            };
            // S6.23 M3: the others are read now, never holders[]; the transaction's fresh scan covers a later joiner
            let rows = rt.block_on(fresh.rows()).inspect_err(|e| {
                tracing::warn!(
                    code = %e.code(),
                    "exec: a writer-lock change could not read the namespace's window rows; refused, nothing written"
                );
            })?;
            Some((super::bench_ack::lock_window(own, &rows), fresh))
        }
    };
    let (bucket, key) = (req.bucket, req.key);
    let fenced = super::serve::fenced_lock_txn(bench, bucket, key, deadline, || match &cross {
        // SEAM-06 INV-LK-04: every other node is drained, whether or not this node keeps a window (review HIGH-1)
        Some(((own, others), fresh)) => drain_and_change(
            authority,
            rt,
            bench.map(|a| &**a),
            WindowGuard {
                own: *own,
                others,
                fresh: Some(*fresh),
                membership,
            },
            deadline,
            &req,
            op,
        ),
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

/// S6.23 M3: the [`FreshWindows`] of a node that keeps a window (a bed node; S6.29-P4b: a multi-holder product node):
/// CP-019's `bed_node_windows` (every NodeWindow row of `ns`, at one fresh snapshot taken by the call, paged and
/// bounded).
pub(crate) struct MetaWindows<'a> {
    pub(crate) meta: &'a nv_stx_cp_019_tikv_metadata::authority::TikvAuthority,
    pub(crate) ns: NamespaceScope,
}

impl core::fmt::Debug for MetaWindows<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetaWindows").finish_non_exhaustive()
    }
}

impl FreshWindows for MetaWindows<'_> {
    fn rows(
        &self,
    ) -> core::pin::Pin<
        Box<
            dyn core::future::Future<
                    Output = Result<
                        Vec<nv_stx_metadata::records::node_window::NodeWindow>,
                        NvStxError,
                    >,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move { self.meta.bed_node_windows(&self.ns).await.map(|(_, r)| r) })
    }
}

/// [`lock_change`] steps 2 to 4 (the local fence is held by the caller). With no `ack` (one-sync off on this node) the
/// barrier half has no window to read and passes; the guarded transaction and its retries still drain the others.
fn drain_and_change<Md: MetadataAuthority>(
    authority: &Md,
    rt: &tokio::runtime::Handle,
    ack: Option<&super::bench_ack::BenchAck>,
    guard: WindowGuard<'_>,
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
        window: Some(guard),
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
                others = guard.others.len(),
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
                // (S6.29-P4b: a multi-holder product node's too)
                std::thread::sleep(super::node_window::ROW_PERIOD.min(left));
            }
            done => return done,
        }
    }
}

/// S4.6 slice 3: the holder's own PutObject. Opens the fingerprint-matched token (`proof`, see
/// [`super::lock_fp::match_put_lock`]) against the admitted context's namespace, bucket and exact key, and names the
/// writer lock the publication is guarded by: the token's fence and the requesting principal as the owner (SEAM-06
/// §3.9; CP-019 compares both with the 0x0602 record inside the publication's one locked batch). `None` for any open
/// failure, or a context with no bucket or no unresolved key: the caller answers the one `LK_TOKEN_INVALID`
/// (INV-LK-17).
pub(crate) fn open_put_lock(
    proof: &LockFpMatched,
    ctx: &RequestContext,
    cluster: nv_stx_types::id::ClusterId,
    ring: &dyn TokenRootRing,
) -> Option<nv_stx_object_io::pipeline::publication::HeldWriter> {
    let scope = ctx.scope();
    let Some(ObjectTarget::Unresolved { key, .. }) = ctx.object() else {
        return None;
    };
    let identity = nv_stx_locks::LockIdentity {
        tenant: scope.tenant,
        namespace: scope.namespace,
        bucket: ctx.bucket()?.bucket,
        key: key.clone(),
    };
    let p = open_presented(proof, cluster, scope, &identity, ring)?;
    Some(nv_stx_object_io::pipeline::publication::HeldWriter {
        fence: nv_stx_types::generation::WriterFenceRef {
            identity_digest: p.identity_digest,
            fencing_counter: p.fencing_counter,
            session: p.lock_session_id,
            namespace_epoch: p.namespace_epoch,
        },
        owner: ctx.principal().principal,
    })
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

    fn active_lock(seq: u64, rev: u64) -> nv_stx_locks::WriterLockRecord {
        use nv_stx_types::generation::{
            FencingCounter, LockPolicyGeneration, LockTokenKeyGeneration, NamespaceEpoch,
        };
        nv_stx_locks::WriterLockRecord {
            format_version: 1,
            kind: nv_stx_locks::LockKind::Workflow,
            state: nv_stx_locks::WriterLockState::Active,
            owner_principal: nv_stx_types::id::PrincipalId::from_bytes([8; 16]).unwrap(),
            owner_session: nv_stx_types::id::LockSessionId::from_bytes([9; 16]).unwrap(),
            client_session_label: None,
            fencing_counter: FencingCounter::new(1).unwrap(),
            acquired_epoch: NamespaceEpoch::new(1).unwrap(),
            base_generation: None,
            last_published_generation: None,
            lock_policy_generation: LockPolicyGeneration::new(1).unwrap(),
            token_key_generation: LockTokenKeyGeneration::new(1).unwrap(),
            heartbeat_seq: seq,
            heartbeat_interval_ms: 10_000,
            orphan_after_ms: 60_000,
            acquired_at: nv_stx_locks::UnixMillis::from_millis(0),
            last_heartbeat_at: nv_stx_locks::UnixMillis::from_millis(0),
            state_changed_at: nv_stx_locks::UnixMillis::from_millis(0),
            idempotency: Vec::new(),
            record_revision: rev,
        }
    }

    /// SEAM-06 INV-LK-36 at the use site. DENY (no early orphaning): an unseen lock has no observation (a first sight
    /// only starts the clock), and a new seq or revision restarts it. ALLOW: an unchanged pair keeps its first sight, so
    /// the elapsed time grows; a released lock or a vanished record is forgotten; at the bound a known lock is still
    /// updated in place (no eviction).
    #[test]
    fn lock_observations_start_keep_and_restart_the_clock() {
        let t = LockObservations::default();
        let id = [0x5A; 32];
        let t0 = Instant::now();
        let later = t0 + std::time::Duration::from_secs(61);
        assert!(t.observed(&id, later).is_none(), "never seen");
        t.record(id, Some(&active_lock(0, 1)), t0);
        let o = t.observed(&id, later).unwrap();
        assert_eq!((o.heartbeat_seq, o.record_revision), (0, 1));
        assert_eq!(o.elapsed_ms, 61_000);
        // the same pair seen again keeps the first sight
        t.record(id, Some(&active_lock(0, 1)), later);
        assert_eq!(t.observed(&id, later).unwrap().elapsed_ms, 61_000);
        // a heartbeat (new seq and revision) restarts the clock
        t.record(id, Some(&active_lock(1, 2)), later);
        let o = t.observed(&id, later).unwrap();
        assert_eq!(
            (o.heartbeat_seq, o.record_revision, o.elapsed_ms),
            (1, 2, 0)
        );
        // a released lock and an absent record are forgotten
        let mut released = active_lock(1, 3);
        released.state = nv_stx_locks::WriterLockState::Released;
        t.record(id, Some(&released), later);
        assert!(t.observed(&id, later).is_none());
        t.record(id, Some(&active_lock(0, 4)), later);
        t.record(id, None, later);
        assert!(t.observed(&id, later).is_none());
        // at the bound a known lock is updated in place and nothing is evicted
        let full = LockObservations::default();
        fill(&full, 0, MAX_OBSERVED_LOCKS, t0);
        let known = [0u8; 32];
        full.record(known, Some(&active_lock(5, 6)), later);
        assert_eq!(full.observed(&known, later).unwrap().heartbeat_seq, 5);
        assert_eq!(full.len(), MAX_OBSERVED_LOCKS);
    }

    /// Records `n` distinct active locks, keys `start..start + n`, seen at `at`.
    fn fill(t: &LockObservations, start: u64, n: usize, at: Instant) {
        for i in start..start + n as u64 {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&i.to_be_bytes());
            t.record(k, Some(&active_lock(0, 1)), at);
        }
    }

    /// #1719 review M3, SEAM-06 INV-LK-36: a table filled past its bound by locks released through other storage
    /// processes never wedges this one. A new lock evicts the stalest sights and is recorded, so the orphaning that a
    /// reconcile or break runs (`nv_stx_locks::orphan`, the decision of the use-site transaction) still answers
    /// correctly. ALLOW: once `orphan_after_ms` has passed since its first sight, the lock orphans, even while the table
    /// keeps churning. DENY: before that, or after a heartbeat changed its seq, it does not (LK_LOCK_HELD stands).
    #[test]
    fn a_full_observation_table_evicts_the_stalest_and_orphaning_still_answers() {
        let t = LockObservations::default();
        let t0 = Instant::now();
        let t1 = t0 + std::time::Duration::from_secs(1);
        // stale sights: locks released elsewhere, never seen leaving
        fill(&t, 0, MAX_OBSERVED_LOCKS, t0);
        assert_eq!(t.len(), MAX_OBSERVED_LOCKS);
        // a reconcile or break refused LK_LOCK_HELD records its first sight of lock X (serve.rs)
        let x = [0xFF; 32];
        let rec = active_lock(3, 7);
        t.record(x, Some(&rec), t1);
        assert_eq!(t.len(), MAX_OBSERVED_LOCKS - EVICT_OBSERVED_LOCKS + 1);
        // keep churning past the bound twice over: the stalest (t0) go, X (t1) stays
        fill(&t, 1 << 32, 2 * EVICT_OBSERVED_LOCKS, t1);
        assert!(t.len() <= MAX_OBSERVED_LOCKS);
        let now = |ms: u64| t1 + std::time::Duration::from_millis(ms);
        let orphan_at = |ms: u64, r: &nv_stx_locks::WriterLockRecord| {
            let o = t.observed(&x, now(ms)).expect("X is still observed");
            nv_stx_locks::orphan(
                r,
                o.heartbeat_seq,
                o.record_revision,
                o.elapsed_ms,
                nv_stx_locks::UnixMillis::from_millis(0),
            )
            .unwrap()
        };
        // DENY: one millisecond early, the lock is not orphaned
        assert!(!orphan_at(u64::from(rec.orphan_after_ms) - 1, &rec).changed);
        // ALLOW: at orphan_after_ms the retried reconcile or break orphans it in its transaction
        let due = orphan_at(u64::from(rec.orphan_after_ms), &rec);
        assert!(due.changed);
        assert_eq!(due.record.state, nv_stx_locks::WriterLockState::Orphaned);
        // DENY: a heartbeat committed since the sight (new seq and revision) keeps it active
        assert!(!orphan_at(u64::from(rec.orphan_after_ms), &active_lock(4, 8)).changed);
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

    /// Slice 3 step 2. ALLOW: an acquire refused because the lock is held, orphaned or recovery-blocked is an
    /// `acquire_denied`. DENY: a fence, a stale token, a malformed record, a concealed bucket or a store fault is not.
    /// The event IDs are six distinct fresh draws.
    #[test]
    fn acquire_denials_are_the_held_refusals_and_event_ids_are_fresh() {
        use nv_stx_errors::{err, lk, md};
        for c in [
            lk::LK_LOCK_HELD,
            lk::LK_LOCK_ORPHANED,
            lk::LK_LOCK_RECOVERY_BLOCKED,
        ] {
            assert!(is_acquire_denial(c), "{c}");
        }
        for c in [
            lk::LK_NAMESPACE_EPOCH_STALE,
            lk::LK_FENCED,
            lk::LK_UNSUPPORTED_RECORD,
            err::ERR_CONCEALED_NOT_FOUND,
            md::MD_QUORUM_UNAVAILABLE,
        ] {
            assert!(!is_acquire_denial(c), "{c}");
        }
        let mut entropy = super::super::entropy::OsEntropy::new();
        let ids = mint_event_ids(&mut entropy).unwrap();
        let mut all: Vec<[u8; 16]> = ids
            .lock_changed
            .iter()
            .chain(ids.audit_outbox.iter())
            .map(|i| *i.as_bytes())
            .chain(ids.audit.iter().map(|i| *i.as_bytes()))
            .collect();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 6);
    }
}
