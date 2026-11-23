//! S2.7 task 3 slice 1: one bucket's new PluginBinding `0x80`, written for a `metadata.plugin_bindings.create` dispatch
//! that CP-023 forwarded over the supervisor channel (SEAM-17 §3.2.1), with its `binding.changed` event, its T1 audit
//! row and its idempotency record in the same transaction (SEAM-03 owner nv-stx5's ruling of 14 November 2026,
//! conditions 1-5; SEAM-14 owner nv-stx7's owner-only ruling; S3.6 owner nv-stx3's rulings).
//!
//! - **Scope.** Only a self-marked `BindingAdmin` scope built from a kernel-minted `BucketBindingGrant`, naming the
//!   dispatch's principal as its actor and the grant's bucket (`MetadataScope::for_binding_admin`). The store's gate
//!   admits under it only that bucket's `0x80` rows and head row, its `0x03` record, the actor's `0x0B` rows, outbox
//!   partition 0 and one locked read of an installation of the scope's own tenant (`nv_stx_metadata::scope_gate`).
//! - **Owner check, first** (SEAM-14: owner-only until S4.7; nv-stx5's condition 3). Before any `0x80` access the
//!   bucket's record is read with a lock: a bucket that is absent, not `Active`, does not decode or is owned by another
//!   principal is `ERR_CONCEALED_NOT_FOUND`, the same answer as a bucket of another namespace (whose key the scope
//!   cannot build). Namespace admins, roles and the super-admin are refused until S4.7's role bindings exist.
//! - **Replay.** The actor's `0x0B` record for the key fingerprint: same binding digest, the first outcome is answered
//!   (its `resource_id` is the binding) and nothing is written; another digest is `ERR_IDEMPOTENCY_KEY_REUSED`.
//! - **Pin** (nv-stx5's item 3, nv-stx3's conditions b and h). The installation is read with a lock under the scope's
//!   own tenant (so a concurrent delete conflicts with this commit). Absent or not decoding: `ERR_CONCEALED_NOT_FOUND`.
//!   Not `Enabled`, a revocation floor, another release, or a subscribed hook outside its allowed hooks:
//!   `MGT_FIELD_INVALID` (422: the request names an installation it cannot pin, a client-correctable value). Nothing
//!   is written.
//! - **Output grant** (S3.5 (b)). A request naming `output.destination_grant` has its DestinationGrant `0x44` read
//!   with a lock under the scope's own namespace: absent, unreadable or another namespace's is
//!   `ERR_CONCEALED_NOT_FOUND`; revoked, expired, for another release, without `nvstx:derived.create` or (for the
//!   binding's own bucket) tied to a binding is `MGT_FIELD_INVALID`. (CT-AUZ-34, operator Q11; SEAM-16 owner nv-stx6's
//!   claim-at-bind ruling) A grant for ANOTHER bucket of the same namespace, which that bucket's owner issued, live for
//!   this release: when it names no binding, this transaction claims it on the locked row (this binding's ID written
//!   into its binding field; first claim wins, never released); when it names this binding it is already held; any
//!   other case (taken by another binding, not live, another release) is the concealed `ERR_CONCEALED_NOT_FOUND`. The
//!   binding stores it as field 17 (`md.binding-output` in its header).
//! - **DEV-1 reconciler** (S3.6 replaces it). The binding is created `Active` when its release is staged on this node
//!   ([`ReleaseStaging::staged_here`], in-memory: no I/O, no await), else `Pending`; a required gate of a `Pending` binding
//!   refuses the PUT (SEAM-16 INV-EXT-18). A binding created before its release is staged stays `Pending` until the
//!   owner re-enables it.
//! - **One transaction** (R22/R23): the binding at generation 1 (insert-if-absent), the bucket's head row advanced from
//!   its locked read, `binding.changed` and the T1 audit event at partition 0, and the `0x0B` record with the binding
//!   as its `resource_id`. All of it commits together or not at all.
//!
//! S2.7 task 3 slice 3: the owner's enable and disable of an existing binding ([`change_binding`], the inner
//! `metadata.plugin_bindings.enable` and `.disable`), under the same scope, owner check and replay, in one transaction:
//! - **The binding's live row.** Its generations sort newest first (`inv_u64`), and a writer keeps one live row per
//!   binding (the plan reader reads every row of the bucket as a binding). A bucket with no head row or no row of that
//!   binding is `ERR_CONCEALED_NOT_FOUND`, the answer a non-owner gets; two live rows are `MD_VALUE_MALFORMED`.
//! - **Enable** re-runs the create's pin and staging check ([`pin_and_stage`], one function for both and for S3.6's
//!   later sweep) against the binding's own pinned installation, release, schema and hooks: an installation that can
//!   no longer be pinned refuses as on create, with nothing written (SEAM-16 §3.7.3: configuration requiring an
//!   unavailable selected handler never succeeds; INV-EXT-13: an enable never revives a revoked parent). Otherwise the
//!   binding becomes desired `Enabled`, effective `Active` when its release is staged here, else `Pending`.
//! - **Disable** needs no installation, release or staging (SEAM-16 INV-EXT-12): desired `Disabled` with DEV-1's
//!   drain (no in-flight work exists yet), effective `Disabled`. Drain with in-flight work is S3.6's.
//! - **Cancel** (S3.9, CT-EXT-38; SEAM-16 owner nv-stx6's ruling): the disable with teardown `cancel`, desired
//!   `Disabled` with mode `Cancel`, in the same one transaction that bumps the binding's generation (CT-EXT-34's bump,
//!   no separate epoch). A binding disabled with drain is moved on to cancel (a new generation), so its drained work is
//!   fenced too; one already cancelled is unchanged. Open jobs are fenced on their Job field 21 and lease (storage's
//!   job coordinator), and every publication transaction rechecks the binding's generation, so no output of the old
//!   generation commits once this transaction has.
//! - **A change** writes the next generation (insert-if-absent), deletes the current row, advances the head row by
//!   compare-and-set at its locked revision, emits `binding.changed` and the T1 audit event, and records the outcome
//!   (status 200, ETag the new generation), all or nothing.
//! - **No change** (enable of a binding already enabled at the state the check gives, disable of a disabled one) writes
//!   no generation, no head row and no `binding.changed`: only its T1 audit event (from and to the same state) and its
//!   idempotency record, so the 200 carries its audit reference (SEAM-17 INV-MGT-12) and a replay answers it.
//!
//! The owner's read of one binding ([`read_binding`], the inner `metadata.plugin_bindings.get`; ADMIN §5 L167;
//! SEAM-03 owner nv-stx5's conditions of 19 November 2026): the same `BindingAdmin` scope and the same scope check as
//! the writes (no new purpose, accessor, key or family), the same owner check and the same live-row lookup
//! ([`live_binding`], which the change shares, so the two cannot drift), in ONE read-only transaction: optimistic, no
//! mutation budget, one start timestamp, every read unlocked, rolled back. The scope is the kernel grant's; the bucket
//! and binding are checked in the key (the scan's bucket prefix, the key's binding) and in the record (its `bucket_id`
//! and `binding_id`; its value header's tenant and namespace are checked against the key on decode, INV-MD-05). Any
//! mismatch, a non-owner, an absent bucket and an unknown binding are the one concealed not-found.

use nv_stx_errors::{ErrorCode, NvStxError, err, md};
use nv_stx_metadata::authority::{
    BucketRecordKey, DestinationGrantKey, GuardedTxn, IdempotencyRecordKey, MdError,
    MetadataAuthority, MetadataScope, OutboxEventDraft, OutboxPosition, PluginBindingKey,
    PrincipalMirrorKey, ScopePurpose, ScopedRange, TenantInstallationKey, TxnMode, TxnOptions,
    Versioned,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::plugin_binding::{
    BindingChanged, BindingOutput, BindingSetHead, DesiredState, DisableMode, EffectiveState,
    PluginBinding, Subscription,
};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::tenant_installation::TenantInstallation;
use nv_stx_types::id::{
    BindingId, BucketId, DestinationGrantId, InstallationId, OutboxEventId, PrincipalId,
};

/// DEV-1 reconciler hook (S3.6 replaces it; nv-stx3's condition i): whether `release` is staged on this node. In
/// memory only (no I/O, no await: it is asked inside the transaction). A build with no staged release answers `false`
/// always, so every binding it creates stays `Pending` and fails closed.
pub trait ReleaseStaging: Send + Sync {
    fn staged_here(&self, release: &[u8; 32]) -> bool;
}

/// No release is staged on this node: every binding is created `Pending`.
pub struct NothingStaged;

impl ReleaseStaging for NothingStaged {
    fn staged_here(&self, _: &[u8; 32]) -> bool {
        false
    }
}

/// Exactly one release is staged on this node (the DEV-1 bed's `[dev_gate] release_digest`).
pub struct StagedRelease(pub [u8; 32]);

impl ReleaseStaging for StagedRelease {
    fn staged_here(&self, release: &[u8; 32]) -> bool {
        &self.0 == release
    }
}

/// What the bucket owner asked for (the route body, already parsed and bounded by the caller).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingCreate {
    /// The new binding's ID, minted fresh by the caller (never a request field).
    pub binding: BindingId,
    pub installation: InstallationId,
    /// Must equal the installation's (the binding pins the installation's schema digest as it is).
    pub release_digest: [u8; 32],
    /// At least one; R22's rules apply (each hook subscribable, a mode it offers, strictly increasing).
    pub subscriptions: Vec<Subscription>,
    /// The binding's validated settings (canonical JSON, field 32), or `None` for a configless binding.
    pub settings: Option<Vec<u8>>,
    /// The schema digest `settings` were validated against (S2.7 task 3 slice 2); must equal the installation's, so a
    /// binding never stores values checked against another schema than the one it pins.
    pub schema_digest: [u8; 32],
    /// (S3.5 (b)) The binding's output grant (field 17 `output.destination_grant`), or `None`: no derived output. It
    /// must name a live DestinationGrant `0x44` of the scope's namespace covering this release and either this bucket
    /// (naming no binding) or (CT-AUZ-34) another bucket of the namespace, unclaimed (the create claims it for
    /// [`Self::binding`]) or already this binding's.
    pub output: Option<DestinationGrantId>,
}

/// The route's idempotency binding as the agent filled it (SEAM-17 §3.2.1 fields 4 and 9): never the key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateIdempotency {
    /// The dispatch's principal; equal to the scope's actor.
    pub actor: PrincipalId,
    pub key_fingerprint: [u8; 8],
    pub binding_digest: [u8; 32],
    /// The committed operation, recorded with the outcome.
    pub operation: String,
    /// Unix ms, > 0.
    pub committed_unix_ms: i64,
}

/// The committed outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingCreated {
    pub binding: BindingId,
    /// The binding's generation (1 on create).
    pub generation: u64,
    /// The bucket's `BindingSetGeneration` after the create; 0 on a replay (the record does not keep it).
    pub binding_set_generation: u64,
    /// `Active` or `Pending` (DEV-1 reconciler) on a create; on a replay, the stored binding's current state.
    pub effective: EffectiveState,
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// The two events a create or a change appends at partition 0: the `binding.changed` event's ID and time, and the
/// caller's T1 audit event of the binding as written (`audit.required` draft, partition 0, with its 16-byte SEAM-18
/// event ID). A change that changes nothing appends only the audit event.
pub struct CreateEvents<F> {
    pub changed_id: OutboxEventId,
    pub time_ns: i64,
    /// The namespace's `policy_generation` the events carry (≥ 1).
    pub policy_generation: u64,
    pub audit: F,
    /// (CT-AUZ-34 1a, create only) The caller's T1 `auz.destination_grant.claimed` event (`audit.required` draft,
    /// partition 0) for the create's output grant, appended in the bind transaction only when that transaction claims a
    /// second bucket's grant; never otherwise, and a refused claim appends nothing. A claim with no draft here is
    /// refused (`ERR_INTERNAL`): nothing commits without its audit row. A change and a configuration write ignore it.
    pub claim_audit: Option<OutboxEventDraft>,
}

fn concealed() -> MdError {
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

fn prerequisite() -> MdError {
    NvStxError::builder(nv_stx_errors::mgt::MGT_FIELD_INVALID).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// Whether a read failed on the record itself (it does not decode, is stamped for another owner, ...), which the owner
/// and pin checks answer as their concealed refusal, never as a code that tells the cases apart.
pub(crate) fn record_fault(e: &MdError) -> bool {
    const FAULTS: [ErrorCode; 5] = [
        md::MD_VALUE_MALFORMED,
        md::MD_OWNERSHIP_MISMATCH,
        md::MD_UNKNOWN_REQUIRED_CAPABILITY,
        md::MD_SCHEMA_TOO_NEW,
        md::MD_KEY_MALFORMED,
    ];
    FAULTS.contains(&e.code())
}

/// (S3.5 (b)) The output grant check: `grant`'s DestinationGrant `0x44` row, read with a lock under the scope's own
/// namespace, must exist and decode. Absent, unreadable or another namespace's (whose key the scope cannot build, so
/// the read finds nothing: a cross-namespace grant is refused here) is `ERR_CONCEALED_NOT_FOUND`. Then:
/// - **The binding's own bucket.** The grant must cover an output of `release` into `bucket` at `now_ms` (live,
///   unexpired, this bucket and release, `nvstx:derived.create`; SEAM-14 §3.16) and name no binding (a grant tied to
///   a binding is that binding's, and the created binding's ID is fresh).
/// - **(CT-AUZ-34, operator Q11) another bucket of the namespace: claim at bind** (SEAM-16 owner nv-stx6's ruling,
///   with the XO's conditions). A grant its own bucket's authority issued for another bucket than `bucket` must be
///   [`claimable`] by this binding; then, when it names no binding yet, this transaction CLAIMS it on the locked row:
///   this binding's ID is written into the grant's existing binding field (generation + 1, compare-and-set at the
///   revision read, so a concurrent claim or revoke conflicts and the first claim wins). The claim is never released:
///   no disable, delete or other binding operation writes the grant again. Every refusal of a second bucket's grant
///   (not live, another release, already another binding's) answers exactly as an absent grant does,
///   `ERR_CONCEALED_NOT_FOUND`: no oracle for "exists" or "taken".
///
/// The caller runs this after the owner check (the binding-create authorization on `bucket`), in the same transaction.
/// Any other refusal of the binding's own bucket's grant is `MGT_FIELD_INVALID`. `Ok(true)`: this transaction wrote the
/// claim (the caller appends its `auz.destination_grant.claimed` record in the same transaction).
///
/// (S3.9 1a on 1b, nv-stx7 (a)-(c) and NOD 1-2) A second bucket's grant is claimable only when it names the binding's
/// bucket as its source (field 14, by ID: an empty source is never claimed across buckets, and a bucket re-created
/// under the same name has another ID) and the bind caller `caller` as its grantee (field 15), and only while that
/// grantee is an ACTIVE member of the namespace: its principal mirror, read locked in this transaction (a concurrent
/// disable conflicts), absent or inactive refused. Every such refusal is the same concealed answer.
async fn output_grant<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: nv_stx_types::id::BucketId,
    binding: BindingId,
    caller: PrincipalId,
    grant: DestinationGrantId,
    release: &[u8; 32],
    now_unix_ms: i64,
) -> Result<bool, MdError> {
    let fault = |e: MdError| if record_fault(&e) { concealed() } else { e };
    let key = DestinationGrantKey { grant };
    let Some(row) = txn
        .get_for_update::<DestinationGrant>(&key)
        .await
        .map_err(fault)?
    else {
        tracing::info!("binding create refused: the output grant is not this namespace's");
        return Err(concealed());
    };
    let now_ms = u64::try_from(now_unix_ms).unwrap_or(0);
    if row.record.bucket.as_slice() == bucket.as_bytes() {
        // the binding's own bucket: S3.5 (b)'s rule, with (S3.9 1b) a named source that must be this bucket (its outputs
        // are read from it); an empty source is main's grant
        if let Err(why) =
            row.record
                .covers_from(bucket.as_bytes(), bucket.as_bytes(), release, now_ms)
        {
            tracing::info!(why = ?why, "binding create refused: the output grant does not cover this binding");
            return Err(prerequisite());
        }
        if !row.record.binding_id.is_empty() {
            tracing::info!("binding create refused: the output grant is tied to another binding");
            return Err(prerequisite());
        }
        return Ok(false);
    }
    // SEAM-14 INV-AUZ-36: (CT-AUZ-34) a second bucket's grant: claimable by this binding, else the concealed refusal
    if let Err(why) = claimable(&row.record, bucket, binding, caller, release, now_ms) {
        tracing::info!(why = ?why, "binding create refused: a second bucket's output grant is not claimable");
        return Err(concealed());
    }
    // SEAM-14 INV-AUZ-30: (S3.9 1a, nv-stx7's NOD 1) the grantee (the caller, checked above) is an ACTIVE member of the
    // namespace now: its principal mirror, read locked in this transaction, so a disable since the decision refuses and
    // one racing it conflicts; the one exact key the BindingAdmin gate admits
    let member = txn
        .get_for_update::<PrincipalMirror>(&PrincipalMirrorKey { principal: caller })
        .await
        .map_err(fault)?
        .is_some_and(|m| {
            m.record.principal_id.as_slice() == caller.as_bytes().as_slice()
                && matches!(m.record.membership_active(), Ok(true))
        });
    if !member {
        tracing::info!(
            "binding create refused: a second bucket's grantee is not an active member of the namespace"
        );
        return Err(concealed());
    }
    if row.record.binding_id.is_empty() {
        // SEAM-03 INV-MD-16: the claim, by compare-and-set on the locked row at the revision read (CP-019's gate admits
        // exactly this transition under BindingAdmin, `ScopeGate::claims`)
        let mut claimed = row.record.clone();
        claimed.binding_id = binding.as_bytes().to_vec();
        claimed.binding_generation = 1;
        claimed.generation = claimed
            .generation
            .checked_add(1)
            .ok_or_else(|| malformed("the grant generation is exhausted"))?;
        nv_stx_metadata::records::publication::Body::check(&claimed)?;
        txn.put_if_revision(&key, &claimed, Some(row.revision))?;
        tracing::info!("binding create: a second bucket's output grant is claimed by this binding");
        return Ok(true);
    }
    Ok(false)
}

/// (CT-AUZ-34) Why a binding may not claim a second bucket's grant: logged only, never answered (every one is the
/// concealed refusal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NotClaimable {
    /// The grant names the binding's own bucket (that is S3.5 (b)'s rule, never a claim).
    OwnBucket,
    /// Not live, another release, or no `nvstx:derived.create` ([`DestinationGrant::covers`] on its own bucket).
    NotCovering(nv_stx_metadata::records::destination_grant::GrantDenied),
    /// Already claimed by another binding: first claim wins.
    Taken,
    /// (S3.9 1a on 1b) The grant names no source bucket (field 14 empty): never claimed across buckets.
    NoSource,
    /// (S3.9 1a on 1b) The grant names another source bucket than the binding's (by ID: a re-created bucket of the
    /// same name has another).
    OtherSource,
    /// (S3.9 1a on 1b, nv-stx7 (b)) The grant names no grantee, or another principal than the bind caller.
    NotGrantee,
}

/// (CT-AUZ-34, the SEAM-16 owner's claim-at-bind ruling and the XO's conditions) Whether `binding`, being created in
/// `binding_bucket` for `release`, may claim (or already holds) the second bucket's `grant` at `now_ms`. The grantee
/// scope, in order:
/// - **Same namespace:** the grant was read under the binding scope's own namespace; another namespace's is never read.
/// - **Issued by the target bucket's authority:** SEAM-07 56 writes a grant only for its kernel-minted context's bucket,
///   the bucket owner's alone (SEAM-14 §3.16 as built); the grant's bucket is that target.
/// - **Not the binding's own bucket** (the source bucket).
/// - **(S3.9 1b, the XO's MAJOR ruling) The named source is the binding's bucket:** `grant.source_bucket ==
///   binding_bucket`, by ID; a grant naming no source is never claimed across buckets, and a bucket re-created under
///   the same name (another ID) never matches.
/// - **(S3.9 1b, nv-stx7 (b)) The grantee is the caller:** `grant.grantee == caller` (principal only; roles later). The
///   grantee's liveness is the caller's locked mirror read ([`output_grant`]).
/// - **Live and the binding's release**, with `nvstx:derived.create` (`covers` on the grant's own bucket).
/// - **First claim wins:** a grant naming another binding is taken.
fn claimable(
    grant: &DestinationGrant,
    binding_bucket: BucketId,
    binding: BindingId,
    caller: PrincipalId,
    release: &[u8; 32],
    now_ms: u64,
) -> Result<(), NotClaimable> {
    let target: [u8; 16] = grant.bucket.as_slice().try_into().map_err(|_| {
        NotClaimable::NotCovering(
            nv_stx_metadata::records::destination_grant::GrantDenied::OtherBucket,
        )
    })?;
    if &target == binding_bucket.as_bytes() {
        return Err(NotClaimable::OwnBucket);
    }
    // SEAM-14 INV-AUZ-36: (S3.9 1b) a cross-bucket claim needs the grant to name this binding's bucket as its source
    match grant.source_bucket_id() {
        None => return Err(NotClaimable::NoSource),
        Some(source) if source != binding_bucket => return Err(NotClaimable::OtherSource),
        Some(_) => {}
    }
    // SEAM-14 INV-AUZ-36: (S3.9 1b, nv-stx7 (b)) and the bind caller as its grantee
    if grant.grantee_id() != Some(caller) {
        return Err(NotClaimable::NotGrantee);
    }
    grant
        .covers(&target, release, now_ms)
        .map_err(NotClaimable::NotCovering)?;
    if !grant.binding_id.is_empty() && grant.binding_id.as_slice() != binding.as_bytes() {
        return Err(NotClaimable::Taken);
    }
    Ok(())
}

/// The one scope check of every binding operation (create, enable, disable and the read): a self-marked
/// `BindingAdmin` scope (built only from a kernel-minted `BucketBindingGrant`) with a bucket, whose actor is `actor`,
/// the dispatch's principal. Answers the grant's bucket.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` otherwise, before any read.
fn admin_bucket(scope: &MetadataScope, actor: &PrincipalId) -> Result<BucketId, MdError> {
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity, bucket and the dispatch's actor
    match scope.binding_bucket() {
        Some(bucket)
            if scope.purpose() == ScopePurpose::BindingAdmin
                && scope.self_marked_commit().is_some()
                && scope.profile_actor() == Some(actor) =>
        {
            Ok(*bucket)
        }
        _ => Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
    }
}

/// How the owner check reads the bucket's record: locked in a write's transaction (a concurrent owner change conflicts
/// with the commit), unlocked at the snapshot's start timestamp in the read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnerRead {
    Locked,
    Snapshot,
}

/// Creates `req` in the scope's bucket (module docs), or answers the first outcome of a replay.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `BindingAdmin` scope with a bucket whose actor is `idem.actor`.
/// - `ERR_CONCEALED_NOT_FOUND`: the bucket, the installation or (S3.5 (b)) the output grant is absent, unreadable or
///   not the actor's to bind.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`, `MGT_FIELD_INVALID` (module docs); nothing is written.
/// - `MD_VALUE_MALFORMED`: the binding fails R22, or a stored row fails its read; the audit closure's refusal.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the scope's CommitId, or the store's failure class.
pub async fn create_binding<A, F>(
    authority: &A,
    scope: &MetadataScope,
    req: &BindingCreate,
    idem: &CreateIdempotency,
    staging: &(impl ReleaseStaging + ?Sized),
    events: CreateEvents<F>,
) -> Result<BindingCreated, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    F: FnOnce(&PluginBinding) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    admin_bucket(scope, &idem.actor)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage(&mut txn, scope, req, idem, staging, events).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(c) if !c.replayed => txn.commit(None).await.map(|_| c),
        Ok(c) => {
            let _ = txn.rollback().await;
            Ok(c)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<T: GuardedTxn + Send, F>(
    txn: &mut T,
    scope: &MetadataScope,
    req: &BindingCreate,
    idem: &CreateIdempotency,
    staging: &(impl ReleaseStaging + ?Sized),
    events: CreateEvents<F>,
) -> Result<BindingCreated, MdError>
where
    F: FnOnce(&PluginBinding) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    let bucket = *scope
        .binding_bucket()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    owner_check(txn, bucket, &idem.actor, "create", OwnerRead::Locked).await?;
    let key = idem_key(idem);
    if let Some(p) = replay_of(txn, &key, idem).await? {
        // (S3.3) a replay answers the binding's current effective state, read from its live row: the idempotency
        // record does not keep it, and a constant would tell a caller an Active binding is Pending. S2.7's enable and
        // disable step the generation (one live row per binding, SEAM-03 INV-MD-38), so the newest row, never
        // generation 1, as the change path reads it
        let newest = PluginBindingKey::binding(bucket, p.binding, u64::MAX)?;
        let effective = txn
            .scan(
                &ScopedRange::<PluginBinding>::lead(&bucket).after(newest),
                1,
            )
            .await?
            .into_iter()
            .find(|(k, _)| k.binding_id() == Some(p.binding))
            .ok_or_else(|| malformed("idempotency record names a binding that is not stored"))?
            .1
            .record
            .effective()?;
        return Ok(BindingCreated {
            binding: p.binding,
            generation: p.generation,
            binding_set_generation: 0,
            effective,
            audit: p.audit,
            audit_event_id: p.audit_event_id,
            replayed: true,
        });
    }
    let pinned = pin_and_stage(
        txn,
        &PinTarget {
            installation: req.installation,
            release_digest: req.release_digest,
            schema_digest: &req.schema_digest,
            subscriptions: &req.subscriptions,
        },
        staging,
    )
    .await?;
    // SEAM-14 INV-AUZ-36: (S3.5 (b)) the output grant, read with a lock under the scope's own namespace (so a
    // concurrent revoke conflicts with this commit)
    let mut claimed = false;
    let output = match req.output {
        Some(grant) => {
            claimed = output_grant(
                txn,
                bucket,
                req.binding,
                idem.actor,
                grant,
                &req.release_digest,
                idem.committed_unix_ms,
            )
            .await?;
            Some(BindingOutput::of(grant))
        }
        None => None,
    };
    // SEAM-18 INV-TEL-02: (CT-AUZ-34 1a) a claim commits with its A1 record or not at all
    let claim_audit = if claimed {
        let Some(draft) = events.claim_audit else {
            tracing::error!(
                "binding create refused: a grant claim carries no auz.destination_grant.claimed draft; nothing commits"
            );
            return Err(NvStxError::builder(err::ERR_INTERNAL).build());
        };
        Some(draft)
    } else {
        None
    };
    let hk = PluginBindingKey::head(bucket);
    let head = txn.get_for_update::<BindingSetHead>(&hk).await?;
    let (current, head_revision) = head.as_ref().map_or((0, None), |h| {
        (h.record.binding_set_generation, Some(h.revision))
    });
    let set_generation = current
        .checked_add(1)
        .ok_or_else(|| malformed("the binding set generation is exhausted"))?;
    let effective = pinned.effective;
    let binding = PluginBinding {
        binding_id: req.binding.as_bytes().to_vec(),
        generation: 1,
        bucket_id: bucket.as_bytes().to_vec(),
        installation_id: req.installation.as_bytes().to_vec(),
        installation_generation: pinned.installation_generation,
        release_digest: req.release_digest.to_vec(),
        schema_digest: pinned.schema_digest,
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: effective as i32,
        reason: 0,
        subscriptions: req.subscriptions.clone(),
        order: 1,
        output,
        // field 30: the verified dispatch's principal (the scope's own actor, checked above), set once here; every
        // later generation carries it unchanged
        created_by: Some(idem.actor.as_bytes().to_vec()),
        settings: req.settings.clone(),
    };
    // SEAM-03 INV-MD-38: R22/R23, the new binding inserted (never over another) with its bucket's head row advanced from
    // the locked read; CP-019's write-set rule checks the pair at commit
    txn.put_if_revision(
        &PluginBindingKey::binding(bucket, req.binding, 1)?,
        &binding,
        None,
    )?;
    txn.put_if_revision(
        &hk,
        &BindingSetHead {
            binding_set_generation: set_generation,
        },
        head_revision,
    )?;
    // Rule (SEAM-16 §3.18.4): the binding's creation emits binding.changed in its own transaction
    let changed = BindingChanged {
        bucket,
        binding: req.binding,
        binding_generation: 1,
        binding_set_generation: set_generation,
        desired: DesiredState::Enabled,
        disable_mode: DisableMode::Unspecified,
    }
    .encode()?;
    let changed = OutboxEventDraft {
        event_id: events.changed_id,
        class: EventClass::BindingChanged,
        partition: 0,
        time_ns: events.time_ns,
        commit_id: None,
        policy_generation: events.policy_generation,
        trace_id: None,
        data: changed.to_vec(),
    };
    // SEAM-18 INV-TEL-02: the create's T1 audit row commits with it or not at all (SEAM-17 §3.6 "Storage")
    let (audit, audit_event_id) = (events.audit)(&binding)?;
    let mut drafts = vec![changed, audit];
    // (CT-AUZ-34 1a) the claim's record, in the same transaction, after the create's own (whose position the outcome
    // keeps)
    drafts.extend(claim_audit);
    let at = txn.emit_all(drafts).await?;
    let audit_at = *at
        .get(1)
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, in the same transaction, insert-if-absent, naming the
    // created binding (nv-stx5's field 12 ruling)
    record_outcome(
        txn,
        &key,
        idem,
        commit,
        Outcome {
            status: 201,
            binding: req.binding,
            generation: 1,
            audit: audit_at,
            audit_event_id,
        },
    )?;
    Ok(BindingCreated {
        binding: req.binding,
        generation: 1,
        binding_set_generation: set_generation,
        effective,
        audit: audit_at,
        audit_event_id,
        replayed: false,
    })
}

/// SEAM-14 INV-AUZ-62's owner check, first, before any `0x80` access (nv-stx5's condition 3), with a lock in a write
/// and unlocked in the read (`how`): the bucket's record is `Active` and owned by `actor`; anything else (absent,
/// unreadable, another owner) is the concealed not-found. A namespace admin, a role and the super-admin are refused
/// until S4.7's role bindings exist.
async fn owner_check<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    actor: &PrincipalId,
    op: &'static str,
    how: OwnerRead,
) -> Result<(), MdError> {
    let fault = |e: MdError| if record_fault(&e) { concealed() } else { e };
    let key = BucketRecordKey { bucket };
    let record = match how {
        OwnerRead::Locked => txn.get_for_update::<BucketRecord>(&key).await,
        OwnerRead::Snapshot => txn.get::<BucketRecord>(&key).await,
    }
    .map_err(fault)?;
    let owner = record.is_some_and(|r| {
        r.record.state == BucketState::Active as i32
            && r.record.owner_principal.as_slice() == actor.as_bytes().as_slice()
    });
    if !owner {
        tracing::info!(
            op,
            "binding operation refused: the caller does not own an active bucket here"
        );
        return Err(concealed());
    }
    Ok(())
}

fn idem_key(idem: &CreateIdempotency) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    }
}

/// A committed request's first outcome, as its `0x0B` record keeps it.
struct Prior {
    binding: BindingId,
    generation: u64,
    audit: OutboxPosition,
    audit_event_id: [u8; 16],
}

/// SEAM-20 INV-ERR-24: the outcome a key already used committed, or `ERR_IDEMPOTENCY_KEY_REUSED` for a changed request
/// (the binding digest covers the operation, the path and the body, so a create's key never answers an enable).
async fn replay_of<T: GuardedTxn + Send>(
    txn: &mut T,
    key: &IdempotencyRecordKey,
    idem: &CreateIdempotency,
) -> Result<Option<Prior>, MdError> {
    let Some(prior) = txn.get::<IdempotencyRecord>(key).await? else {
        return Ok(None);
    };
    let r = prior.record;
    if r.binding_digest.as_slice() != idem.binding_digest {
        return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
    }
    let (Some(binding), Some(generation), Ok(audit_event_id), Ok(partition)) = (
        <[u8; 16]>::try_from(r.resource_id.as_slice())
            .ok()
            .and_then(|b| BindingId::from_bytes(b).ok()),
        r.etag_revision.filter(|g| *g >= 1),
        <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        u16::try_from(r.audit_partition),
    ) else {
        return Err(malformed(
            "idempotency record names no binding and generation",
        ));
    };
    Ok(Some(Prior {
        binding,
        generation,
        audit: OutboxPosition {
            partition,
            commit_order: r.audit_commit_order,
        },
        audit_event_id,
    }))
}

/// What a committed write's `0x0B` record keeps.
struct Outcome {
    status: u32,
    binding: BindingId,
    generation: u64,
    audit: OutboxPosition,
    audit_event_id: [u8; 16],
}

/// SEAM-20 INV-ERR-24: queues the outcome's idempotency record, insert-if-absent, naming the binding (nv-stx5's field
/// 12 ruling) and its generation as the ETag a replay answers.
fn record_outcome<T: GuardedTxn + Send>(
    txn: &mut T,
    key: &IdempotencyRecordKey,
    idem: &CreateIdempotency,
    commit: &nv_stx_types::id::CommitId,
    o: Outcome,
) -> Result<(), MdError> {
    txn.put_if_revision(
        key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: o.status,
            etag_revision: Some(o.generation),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: o.audit_event_id.to_vec(),
            audit_partition: u32::from(o.audit.partition),
            audit_commit_order: o.audit.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: o.binding.as_bytes().to_vec(),
            answer: Vec::new(),
        },
        None,
    )
}

/// What the pin check is asked to pin: the create's request, or (enable, S3.6's sweep) the stored binding's own pins.
pub struct PinTarget<'a> {
    pub installation: InstallationId,
    pub release_digest: [u8; 32],
    pub schema_digest: &'a [u8],
    pub subscriptions: &'a [Subscription],
}

/// The pin check's answer: the pinned installation's generation and schema digest, and the DEV-1 reconciler's effective
/// state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    pub installation_generation: u64,
    pub schema_digest: Vec<u8>,
    /// `Active` when the pinned release is staged on this node, else `Pending`.
    pub effective: EffectiveState,
}

/// The pin and staging check, in the caller's transaction (create, enable; S3.6's sweep calls it too). The installation
/// is read with a lock under the scope's own tenant (nv-stx5's item 3), so a concurrent delete conflicts with the commit.
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the installation is absent or does not decode (a removed one reads as absent).
/// - `MGT_FIELD_INVALID`: it is not `Enabled`, has a revocation floor, pins another release or schema, or does not
///   allow every subscribed hook (nv-stx3's conditions b and h). Nothing is written.
/// - The store's failure class.
pub async fn pin_and_stage<T: GuardedTxn + Send>(
    txn: &mut T,
    target: &PinTarget<'_>,
    staging: &(impl ReleaseStaging + ?Sized),
) -> Result<Pinned, MdError> {
    let fault = |e: MdError| if record_fault(&e) { concealed() } else { e };
    // SEAM-03 INV-MD-02: (nv-stx5's item 3) the pin, read with a lock under the scope's own tenant
    let install = txn
        .get_for_update::<TenantInstallation>(&TenantInstallationKey {
            install: target.installation,
        })
        .await
        .map_err(fault)?
        .ok_or_else(concealed)?
        .record;
    // SEAM-16 INV-EXT-18: (nv-stx3's conditions b and h) an Enabled, unfloored installation of exactly this release and
    // schema, and every subscribed hook one it allows
    let pins = install.pinnable()
        && install.release() == Some(target.release_digest)
        && install.schema_digest.as_slice() == target.schema_digest
        && !target.subscriptions.is_empty()
        && target
            .subscriptions
            .iter()
            .all(|s| install.allows_hook(s.hook));
    if !pins {
        tracing::info!("binding refused: the installation does not admit this binding");
        return Err(prerequisite());
    }
    // DEV-1 reconciler (S3.6 replaces it): Active only when the pinned release is staged on this node
    let effective = if staging.staged_here(&target.release_digest) {
        EffectiveState::Active
    } else {
        EffectiveState::Pending
    };
    Ok(Pinned {
        installation_generation: install.generation,
        schema_digest: install.schema_digest,
        effective,
    })
}

/// The owner's change of one binding's desired state (SEAM-16 §3.7.3; DEV-1 minimal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Desired `Enabled`: effective `Active` or `Pending` by [`pin_and_stage`].
    Enable,
    /// Desired `Disabled` with DEV-1's drain (no in-flight work): effective `Disabled`.
    Disable,
    /// (S3.9, CT-EXT-38) Desired `Disabled` with teardown `cancel`: effective `Disabled`, a new generation whose
    /// predecessor's output commits are fenced.
    Cancel,
}

/// The state a change moves a binding to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Desired `Enabled` at `effective`, pinning the installation at `installation_generation`.
    Enabled {
        effective: EffectiveState,
        installation_generation: u64,
    },
    /// Desired `Disabled`, mode `Drain`, effective `Disabled`.
    Disabled,
    /// (S3.9, CT-EXT-38) Desired `Disabled`, mode `Cancel`, effective `Disabled`.
    Cancelled,
}

/// `current`'s next generation at `target`, or `None` when `current` already is there (an enabled binding at the same
/// effective state and installation generation, with no reason; for a drain, a disabled binding, whatever its mode;
/// (S3.9) for a cancel, a binding disabled with cancel).
///
/// # Errors
/// - `MD_VALUE_MALFORMED`: `current`'s desired or effective state is unlisted, or its generation is exhausted.
/// - `EXT_BINDING_SUSPENDED`: an enable of a `Suspended` binding; its reason is the host's to clear (S3.6 revives it),
///   never the owner's enable. A disable of one is served and keeps it `Suspended` with its reason (desired
///   `Disabled`), so a disable then an enable is refused the same way.
pub fn next_binding(
    current: &PluginBinding,
    target: Target,
) -> Result<Option<PluginBinding>, MdError> {
    let (desired, effective) = (current.desired()?, current.effective()?);
    let (want, mode, to, installation_generation, reason) = match target {
        Target::Enabled {
            effective: to,
            installation_generation,
        } => {
            // Rule (SEAM-16 §3.7.3): Suspended carries the host's reason (parent revoked, feed gap, runtime or profile
            // unavailable); an owner's enable never clears it, so a suspended binding is refused, nothing written
            if effective == EffectiveState::Suspended {
                tracing::info!(
                    reason = current.reason,
                    "binding enable refused: the binding is suspended"
                );
                return Err(NvStxError::builder(nv_stx_errors::ext::EXT_BINDING_SUSPENDED).build());
            }
            if desired == DesiredState::Enabled
                && effective == to
                && current.reason == 0
                && current.installation_generation == installation_generation
            {
                return Ok(None);
            }
            (DesiredState::Enabled, 0, to, installation_generation, 0)
        }
        Target::Disabled | Target::Cancelled => {
            let cancel = target == Target::Cancelled;
            // a drain of any disabled binding changes nothing (as before S3.9); a cancel changes nothing only on a
            // binding already cancelled, and moves a drained one on, so its drained work is fenced too (CT-EXT-38)
            if desired == DesiredState::Disabled
                && (!cancel || current.disable_mode == DisableMode::Cancel as i32)
            {
                return Ok(None);
            }
            // Rule (SEAM-16 §3.7.3; #2685 L1, XO MAJOR): the owner's disable never clears the host's suspension, so a
            // suspended binding stays Suspended with its reason and a later enable is still refused
            let (to, reason) = if effective == EffectiveState::Suspended {
                (EffectiveState::Suspended, current.reason)
            } else {
                (EffectiveState::Disabled, 0)
            };
            let mode = if cancel {
                DisableMode::Cancel
            } else {
                DisableMode::Drain
            };
            (
                DesiredState::Disabled,
                mode as i32,
                to,
                current.installation_generation,
                reason,
            )
        }
    };
    let generation = current
        .generation
        .checked_add(1)
        .ok_or_else(|| malformed("the binding generation is exhausted"))?;
    Ok(Some(PluginBinding {
        generation,
        installation_generation,
        desired_state: want as i32,
        disable_mode: mode,
        effective_state: to as i32,
        reason,
        ..current.clone()
    }))
}

/// The owner's change request: the binding (from the route's path) and the change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingChange {
    pub binding: BindingId,
    pub change: Change,
}

/// What the audit closure of a change is given: the binding as it stands after (its new generation, or the unchanged
/// row), the effective states before and after (equal when nothing changed), and the bucket's `BindingSetGeneration`
/// after.
pub struct ChangeAudit<'a> {
    pub binding: &'a PluginBinding,
    pub from: EffectiveState,
    pub to: EffectiveState,
    pub binding_set_generation: u64,
}

/// A change's committed outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingChangeDone {
    pub binding: BindingId,
    /// The binding's generation after the change: one above the current one when it changed, else the current one; on
    /// a replay, the first commit's.
    pub generation: u64,
    /// The bucket's `BindingSetGeneration` after; 0 on a replay (the record does not keep it).
    pub binding_set_generation: u64,
    /// The effective states before and after; `None` on a replay (the record does not keep them).
    pub states: Option<(EffectiveState, EffectiveState)>,
    /// `true`: a new generation was written (and `binding.changed` emitted).
    pub changed: bool,
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// Enables or disables `req.binding` in the scope's bucket (module docs), or answers the first outcome of a replay.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `BindingAdmin` scope with a bucket whose actor is `idem.actor`.
/// - `ERR_CONCEALED_NOT_FOUND`: the bucket is absent, unreadable or not the actor's, or has no such binding; (enable)
///   the pinned installation is absent.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`; (enable) `MGT_FIELD_INVALID` from [`pin_and_stage`]; (enable) `EXT_BINDING_SUSPENDED`
///   from [`next_binding`]; nothing is written.
/// - `MD_VALUE_MALFORMED`: two live rows of the binding, a binding without its head row, or a stored row that fails its
///   read; the audit closure's refusal.
/// - `MD_CONFLICT` (the row changed under this transaction), `MD_AMBIGUOUS_COMMIT` with the scope's CommitId, or the
///   store's failure class.
pub async fn change_binding<A, F>(
    authority: &A,
    scope: &MetadataScope,
    req: BindingChange,
    idem: &CreateIdempotency,
    staging: &(impl ReleaseStaging + ?Sized),
    events: CreateEvents<F>,
) -> Result<BindingChangeDone, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    F: FnOnce(&ChangeAudit<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    admin_bucket(scope, &idem.actor)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage_change(&mut txn, scope, req, idem, staging, events).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(c) if !c.replayed => txn.commit(None).await.map(|_| c),
        Ok(c) => {
            let _ = txn.rollback().await;
            Ok(c)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage_change<T: GuardedTxn + Send, F>(
    txn: &mut T,
    scope: &MetadataScope,
    req: BindingChange,
    idem: &CreateIdempotency,
    staging: &(impl ReleaseStaging + ?Sized),
    events: CreateEvents<F>,
) -> Result<BindingChangeDone, MdError>
where
    F: FnOnce(&ChangeAudit<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    let bucket = *scope
        .binding_bucket()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let op = match req.change {
        Change::Enable => "enable",
        Change::Disable | Change::Cancel => "disable",
    };
    owner_check(txn, bucket, &idem.actor, op, OwnerRead::Locked).await?;
    let key = idem_key(idem);
    if let Some(p) = replay_of(txn, &key, idem).await? {
        return Ok(BindingChangeDone {
            binding: p.binding,
            generation: p.generation,
            binding_set_generation: 0,
            states: None,
            changed: false,
            audit: p.audit,
            audit_event_id: p.audit_event_id,
            replayed: true,
        });
    }
    let fault = |e: MdError| if record_fault(&e) { concealed() } else { e };
    let (ck, current) = live_binding(txn, bucket, req.binding, op).await?;
    let target = match req.change {
        Change::Enable => {
            // SEAM-16 INV-EXT-13: the create's pin and staging check again, against the binding's own pins, so an
            // enable never revives a binding whose installation was removed, disabled, floored or changed
            let pinned = pin_and_stage(
                txn,
                &PinTarget {
                    installation: current.record.installation()?,
                    release_digest: current.record.release()?,
                    schema_digest: &current.record.schema_digest,
                    subscriptions: &current.record.subscriptions,
                },
                staging,
            )
            .await?;
            Target::Enabled {
                effective: pinned.effective,
                installation_generation: pinned.installation_generation,
            }
        }
        // SEAM-16 INV-EXT-12: a disable needs no installation, release, staging or valid settings
        Change::Disable => Target::Disabled,
        // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) the cancel's new generation commits in this one transaction with the
        // disabled state; every later publication of the old generation rechecks it and is fenced
        Change::Cancel => Target::Cancelled,
    };
    let hk = PluginBindingKey::head(bucket);
    // SEAM-03 INV-MD-38: R23, a bucket with a binding and no head row is malformed, never unbound
    let head = txn
        .get_for_update::<BindingSetHead>(&hk)
        .await?
        .ok_or_else(|| malformed("a binding under a bucket with no head row"))?;
    // the row read unlocked above, now locked: a concurrent change of it fails this transaction
    let locked = txn
        .get_for_update::<PluginBinding>(&ck)
        .await
        .map_err(fault)?;
    if locked.map(|v| v.revision) != Some(current.revision) {
        return Err(NvStxError::builder(md::MD_CONFLICT).build());
    }
    let from = current.record.effective()?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let next = next_binding(&current.record, target)?;
    let (after, set_generation, mut drafts) = match next {
        None => (
            current.record,
            head.record.binding_set_generation,
            Vec::new(),
        ),
        Some(next) => {
            let set_generation = head
                .record
                .binding_set_generation
                .checked_add(1)
                .ok_or_else(|| malformed("the binding set generation is exhausted"))?;
            // SEAM-03 INV-MD-38: R22/R23, the next generation inserted (never over another), the current row deleted
            // (one live row per binding) and the head row advanced from its locked read, all in this write set;
            // CP-019's write-set rule checks them at commit
            txn.put_if_revision(
                &PluginBindingKey::binding(bucket, req.binding, next.generation)?,
                &next,
                None,
            )?;
            txn.delete::<PluginBinding>(&ck)?;
            txn.put_if_revision(
                &hk,
                &BindingSetHead {
                    binding_set_generation: set_generation,
                },
                Some(head.revision),
            )?;
            let (desired, disable_mode) = match req.change {
                Change::Enable => (DesiredState::Enabled, DisableMode::Unspecified),
                Change::Disable => (DesiredState::Disabled, DisableMode::Drain),
                Change::Cancel => (DesiredState::Disabled, DisableMode::Cancel),
            };
            // Rule (SEAM-16 §3.18.4): every binding lifecycle transaction emits binding.changed in the same transaction
            let changed = BindingChanged {
                bucket,
                binding: req.binding,
                binding_generation: next.generation,
                binding_set_generation: set_generation,
                desired,
                disable_mode,
            }
            .encode()?;
            let changed = OutboxEventDraft {
                event_id: events.changed_id,
                class: EventClass::BindingChanged,
                partition: 0,
                time_ns: events.time_ns,
                commit_id: None,
                policy_generation: events.policy_generation,
                trace_id: None,
                data: changed.to_vec(),
            };
            (next, set_generation, vec![changed])
        }
    };
    let to = after.effective()?;
    let changed = drafts.len() == 1;
    // SEAM-18 INV-TEL-02: the change's T1 audit row commits with it or not at all, a change that changed nothing too
    let (audit, audit_event_id) = (events.audit)(&ChangeAudit {
        binding: &after,
        from,
        to,
        binding_set_generation: set_generation,
    })?;
    drafts.push(audit);
    let at = txn.emit_all(drafts).await?;
    let audit_at = *at
        .last()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, in the same transaction
    record_outcome(
        txn,
        &key,
        idem,
        commit,
        Outcome {
            status: 200,
            binding: req.binding,
            generation: after.generation,
            audit: audit_at,
            audit_event_id,
        },
    )?;
    tracing::info!(
        op,
        changed,
        generation = after.generation,
        binding_set_generation = set_generation,
        "binding change staged"
    );
    Ok(BindingChangeDone {
        binding: req.binding,
        generation: after.generation,
        binding_set_generation: set_generation,
        states: Some((from, to)),
        changed,
        audit: audit_at,
        audit_event_id,
        replayed: false,
    })
}

// S2.7 task 3 slice 4: the owner's read and change of one binding's settings (GET and PATCH P/config, SEAM-17
// §3.16.5/§3.16.6, the minimal subset), under the same scope and owner check as the enable and disable:
// - **Read** ([`read_binding_config`]): the binding's live row, read in a transaction that is rolled back; nothing is
//   written and nothing is audited (a T0 read).
// - **Change** ([`update_binding_config`]): the replay first (a retry of a committed PATCH carries the If-Match its own
//   commit superseded), then the live row and its If-Match (the binding's generation; another is
//   `ERR_REVISION_CONFLICT`), then the caller's apply step on the stored row (schema digest, merge and validation are
//   the caller's: this crate holds no PCFG engine). New settings write the next generation (insert-if-absent), delete
//   the current row, advance the head row by compare-and-set and emit `binding.changed` at the binding's unchanged
//   desired state; settings equal to the stored ones write no generation, head row or `binding.changed`. Either way the
//   T1 audit event and the idempotency record commit in the same transaction. The desired and effective states are
//   never changed, whatever they are.

/// A binding's configuration as its live row holds it. `Debug` shows the settings' length only: they are tenant data.
#[derive(Clone, PartialEq, Eq)]
pub struct BindingConfig {
    pub binding: BindingId,
    /// The binding's generation: the configuration's revision and ETag.
    pub generation: u64,
    /// The schema digest the binding pins (32 bytes).
    pub schema_digest: Vec<u8>,
    /// The canonical settings (field 32); `None` for a configless binding.
    pub settings: Option<Vec<u8>>,
}

impl core::fmt::Debug for BindingConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BindingConfig")
            .field("binding", &self.binding)
            .field("generation", &self.generation)
            .field("settings_len", &self.settings.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

impl BindingConfig {
    fn of(binding: BindingId, row: &PluginBinding) -> Self {
        Self {
            binding,
            generation: row.generation,
            schema_digest: row.schema_digest.clone(),
            settings: row.settings.clone(),
        }
    }
}

/// The scope a binding request is served under (SEAM-03 INV-MD-02): a `BindingAdmin` scope with a bucket whose actor is
/// `actor`; a change needs its self-marked commit too.
fn binding_scope_ok(scope: &MetadataScope, actor: &PrincipalId, write: bool) -> bool {
    scope.purpose() == ScopePurpose::BindingAdmin
        && (!write || scope.self_marked_commit().is_some())
        && scope.binding_bucket().is_some()
        && scope.profile_actor() == Some(actor)
}

/// Reads `binding`'s configuration in the scope's bucket for `actor` (module docs, slice 4): the owner check, then the
/// live row. Nothing is written.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a `BindingAdmin` scope with a bucket whose actor is `actor`.
/// - `ERR_CONCEALED_NOT_FOUND`: the bucket is absent, unreadable or not the actor's, or has no such binding.
/// - `MD_VALUE_MALFORMED` (two live rows), or the store's failure class.
pub async fn read_binding_config<A>(
    authority: &A,
    scope: &MetadataScope,
    actor: &PrincipalId,
    binding: BindingId,
) -> Result<BindingConfig, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    // one read path with the binding GET (#3246): the same scope, owner check, snapshot and live row
    read_binding(authority, scope, actor, binding)
        .await
        .map(|row| BindingConfig::of(binding, &row))
}

/// The one live row of `binding` in `bucket`, as both the change and the read find it (one function, so they cannot
/// drift): an unlocked range read of at most two rows from the binding's newest possible key, inside the bucket's
/// prefix, keeping only rows whose key names `bucket` and `binding`. The one row's record must name them too.
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: no row of the binding, a row whose record names another bucket or binding, or a row
///   that fails its read (stamped for another tenant or namespace, not decoding): the answer a non-owner gets.
/// - `MD_VALUE_MALFORMED`: two live rows of the binding.
/// - The store's failure class.
///
/// (S85) The binding state store's Active check reads the binding through this same function
/// ([`crate::binding_state`]).
pub(crate) async fn live_binding<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    binding: BindingId,
    op: &'static str,
) -> Result<(PluginBindingKey, Versioned<PluginBinding>), MdError> {
    let fault = |e: MdError| if record_fault(&e) { concealed() } else { e };
    // SEAM-03 INV-MD-07: the binding's live row, inside the scope's bucket: generations sort newest first, and the
    // generation-u64::MAX key itself is never written (a change steps the generation by one from 1)
    let newest = PluginBindingKey::binding(bucket, binding, u64::MAX)?;
    let rows = txn
        .scan(
            &ScopedRange::<PluginBinding>::lead(&bucket).after(newest),
            2,
        )
        .await
        .map_err(fault)?;
    let mut mine = rows
        .into_iter()
        .filter(|(k, _)| k.bucket() == bucket && k.binding_id() == Some(binding));
    let (key, row) = match (mine.next(), mine.next()) {
        (None, _) => {
            tracing::info!(
                op,
                "binding operation refused: the bucket has no such binding"
            );
            return Err(concealed());
        }
        (Some(one), None) => one,
        // SEAM-03 INV-MD-38: a writer keeps one live row per binding; two are refused, never guessed between
        (Some(_), Some(_)) => return Err(malformed("a binding has more than one live generation")),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's condition 2) the scope is checked in the record as in the key: a row whose body
    // names another bucket or binding is answered exactly as an absent one (its tenant and namespace were checked
    // against the key's on decode, INV-MD-05)
    if row.record.bucket().ok() != Some(bucket) || row.record.binding().ok() != Some(binding) {
        tracing::warn!(
            op,
            "binding operation refused: the row's record names another bucket or binding than its key"
        );
        return Err(concealed());
    }
    Ok((key, row))
}

/// The owner's read of `binding` in the scope's bucket (module docs): the binding's live row as stored, its generation
/// the one a change last wrote.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `BindingAdmin` scope with a bucket whose actor is `actor`, before any read.
/// - `ERR_CONCEALED_NOT_FOUND`: the bucket is absent, unreadable, not `Active` or not the actor's, or has no such
///   binding, or the binding's row names another bucket or binding (one answer for all).
/// - `MD_VALUE_MALFORMED`: two live rows of the binding.
/// - The store's failure class (`MD_QUORUM_UNAVAILABLE`, `MD_DEADLINE`, ...): never an absent answer.
pub async fn read_binding<A>(
    authority: &A,
    scope: &MetadataScope,
    actor: &PrincipalId,
    binding: BindingId,
) -> Result<PluginBinding, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    let bucket = admin_bucket(scope, actor)?;
    // SEAM-03 INV-MD-02: (nv-stx5's condition 3) one read-only transaction, one start timestamp, no lock: optimistic,
    // no mutation budget, every read below unlocked, and rolled back
    let options = TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    let mut txn = authority.begin(scope, options).await?;
    let read = async {
        owner_check(&mut txn, bucket, actor, "read", OwnerRead::Snapshot).await?;
        let (_, row) = live_binding(&mut txn, bucket, binding, "read").await?;
        Ok::<_, MdError>(row.record)
    }
    .await;
    let _ = txn.rollback().await;
    read
}

/// What a configuration change's apply step answers for the stored row: the binding's new canonical settings (`None`
/// for a configless binding) and how many of the request's changes changed a value.
pub struct NextSettings {
    pub settings: Option<Vec<u8>>,
    pub changed_count: u32,
}

/// The owner's configuration change request: the binding (from the route's path) and the revision its `If-Match` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigChange {
    pub binding: BindingId,
    pub if_match: u64,
}

/// What the audit closure of a configuration change is given: the binding as it stands after (its new generation, or
/// the unchanged row), the bucket's `BindingSetGeneration` after, and the changed count (0 when nothing changed).
pub struct ConfigAudit<'a> {
    pub binding: &'a PluginBinding,
    pub binding_set_generation: u64,
    pub changed_count: u32,
}

/// A configuration change's committed outcome.
#[derive(Debug)]
pub struct BindingConfigDone {
    /// The binding's configuration after; on a replay, at the first commit's generation.
    pub config: BindingConfig,
    /// `false` only on a replay whose generation was since superseded: `config.settings` is then `None`, never the
    /// current row's values under the first commit's revision (the record keeps the revision, not the values).
    pub values_known: bool,
    /// The bucket's `BindingSetGeneration` after; 0 on a replay (the record does not keep it).
    pub binding_set_generation: u64,
    /// `true`: a new generation was written (and `binding.changed` emitted).
    pub changed: bool,
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// Changes `req.binding`'s settings in the scope's bucket (module docs, slice 4), or answers the first outcome of a
/// replay. `apply` is the caller's PCFG step on the stored row, run once inside the transaction after the If-Match
/// check; its refusal is the change's, with nothing written.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `BindingAdmin` scope with a bucket whose actor is `idem.actor`.
/// - `ERR_CONCEALED_NOT_FOUND`: the bucket is absent, unreadable or not the actor's, or has no such binding.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`, `ERR_REVISION_CONFLICT` (an If-Match other than the binding's generation), and
///   `apply`'s refusal; nothing is written.
/// - `MD_VALUE_MALFORMED`: two live rows of the binding, a binding without its head row, a stored row or new settings
///   that fail their checks; the audit closure's refusal.
/// - `MD_CONFLICT` (the row changed under this transaction), `MD_AMBIGUOUS_COMMIT` with the scope's CommitId, or the
///   store's failure class.
pub async fn update_binding_config<A, P, F>(
    authority: &A,
    scope: &MetadataScope,
    req: ConfigChange,
    idem: &CreateIdempotency,
    apply: P,
    events: CreateEvents<F>,
) -> Result<BindingConfigDone, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    P: FnOnce(&PluginBinding) -> Result<NextSettings, MdError> + Send,
    F: FnOnce(&ConfigAudit<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity, bucket and the dispatch's actor
    if !binding_scope_ok(scope, &idem.actor, true) {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage_config(&mut txn, scope, req, idem, apply, events).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(c) if !c.replayed => txn.commit(None).await.map(|_| c),
        Ok(c) => {
            let _ = txn.rollback().await;
            Ok(c)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage_config<T: GuardedTxn + Send, P, F>(
    txn: &mut T,
    scope: &MetadataScope,
    req: ConfigChange,
    idem: &CreateIdempotency,
    apply: P,
    events: CreateEvents<F>,
) -> Result<BindingConfigDone, MdError>
where
    P: FnOnce(&PluginBinding) -> Result<NextSettings, MdError> + Send,
    F: FnOnce(&ConfigAudit<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    const OP: &str = "config update";
    let bucket = *scope
        .binding_bucket()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    owner_check(txn, bucket, &idem.actor, OP, OwnerRead::Locked).await?;
    let key = idem_key(idem);
    // SEAM-20 INV-ERR-24: the replay before the If-Match, which the first commit itself superseded
    if let Some(p) = replay_of(txn, &key, idem).await? {
        let (_, row) = live_binding(txn, bucket, p.binding, OP).await?;
        let values_known = row.record.generation == p.generation;
        let mut config = BindingConfig::of(p.binding, &row.record);
        config.generation = p.generation;
        if !values_known {
            config.settings = None;
        }
        return Ok(BindingConfigDone {
            config,
            values_known,
            binding_set_generation: 0,
            changed: false,
            audit: p.audit,
            audit_event_id: p.audit_event_id,
            replayed: true,
        });
    }
    let fault = |e: MdError| if record_fault(&e) { concealed() } else { e };
    let (ck, current) = live_binding(txn, bucket, req.binding, OP).await?;
    // SEAM-17 INV-MGT-11: a stale If-Match is refused, never applied over a newer generation
    if current.record.generation != req.if_match {
        tracing::info!(
            generation = current.record.generation,
            if_match = req.if_match,
            "binding config update refused: the If-Match is not the binding's generation"
        );
        return Err(NvStxError::builder(err::ERR_REVISION_CONFLICT).build());
    }
    let next = apply(&current.record)?;
    let hk = PluginBindingKey::head(bucket);
    // SEAM-03 INV-MD-38: R23, a bucket with a binding and no head row is malformed, never unbound
    let head = txn
        .get_for_update::<BindingSetHead>(&hk)
        .await?
        .ok_or_else(|| malformed("a binding under a bucket with no head row"))?;
    // the row read unlocked above, now locked: a concurrent change of it fails this transaction
    let locked = txn
        .get_for_update::<PluginBinding>(&ck)
        .await
        .map_err(fault)?;
    if locked.map(|v| v.revision) != Some(current.revision) {
        return Err(NvStxError::builder(md::MD_CONFLICT).build());
    }
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let changed = next.settings != current.record.settings;
    let (after, set_generation, mut drafts) = if changed {
        let generation = current
            .record
            .generation
            .checked_add(1)
            .ok_or_else(|| malformed("the binding generation is exhausted"))?;
        let set_generation = head
            .record
            .binding_set_generation
            .checked_add(1)
            .ok_or_else(|| malformed("the binding set generation is exhausted"))?;
        // Rule (SEAM-17 §3.16.6): a configuration change never moves the binding's desired or effective state
        let desired = current.record.desired()?;
        let disable_mode = match desired {
            DesiredState::Disabled => DisableMode::try_from(current.record.disable_mode)
                .map_err(|_| malformed("disable_mode is not listed"))?,
            _ => DisableMode::Unspecified,
        };
        let next_row = PluginBinding {
            generation,
            settings: next.settings,
            ..current.record.clone()
        };
        // SEAM-03 INV-MD-38: R22/R23, the next generation inserted (never over another), the current row deleted (one
        // live row per binding) and the head row advanced from its locked read, all in this write set; the settings'
        // canonical form and md.binding-settings are checked on write
        txn.put_if_revision(
            &PluginBindingKey::binding(bucket, req.binding, generation)?,
            &next_row,
            None,
        )?;
        txn.delete::<PluginBinding>(&ck)?;
        txn.put_if_revision(
            &hk,
            &BindingSetHead {
                binding_set_generation: set_generation,
            },
            Some(head.revision),
        )?;
        // Rule (SEAM-16 §3.18.4): every binding lifecycle transaction emits binding.changed in the same transaction
        let changed_event = BindingChanged {
            bucket,
            binding: req.binding,
            binding_generation: generation,
            binding_set_generation: set_generation,
            desired,
            disable_mode,
        }
        .encode()?;
        let changed_event = OutboxEventDraft {
            event_id: events.changed_id,
            class: EventClass::BindingChanged,
            partition: 0,
            time_ns: events.time_ns,
            commit_id: None,
            policy_generation: events.policy_generation,
            trace_id: None,
            data: changed_event.to_vec(),
        };
        (next_row, set_generation, vec![changed_event])
    } else {
        (
            current.record,
            head.record.binding_set_generation,
            Vec::new(),
        )
    };
    // SEAM-18 INV-TEL-02: the change's T1 audit row commits with it or not at all, a change that changed nothing too
    let (audit, audit_event_id) = (events.audit)(&ConfigAudit {
        binding: &after,
        binding_set_generation: set_generation,
        changed_count: if changed { next.changed_count } else { 0 },
    })?;
    drafts.push(audit);
    let at = txn.emit_all(drafts).await?;
    let audit_at = *at
        .last()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, in the same transaction
    record_outcome(
        txn,
        &key,
        idem,
        commit,
        Outcome {
            status: 200,
            binding: req.binding,
            generation: after.generation,
            audit: audit_at,
            audit_event_id,
        },
    )?;
    tracing::info!(
        changed,
        generation = after.generation,
        binding_set_generation = set_generation,
        "binding config update staged"
    );
    Ok(BindingConfigDone {
        config: BindingConfig::of(req.binding, &after),
        values_known: true,
        binding_set_generation: set_generation,
        changed,
        audit: audit_at,
        audit_event_id,
        replayed: false,
    })
}
