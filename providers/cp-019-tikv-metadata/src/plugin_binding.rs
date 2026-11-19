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
//!   `ERR_CONCEALED_NOT_FOUND`; revoked, expired, for another bucket or release, without `nvstx:derived.create` or tied
//!   to a binding is `MGT_FIELD_INVALID`. The binding stores it as field 17 (`md.binding-output` in its header).
//! - **DEV-1 reconciler** (S3.6 replaces it). The binding is created `Active` when its release is staged on this node
//!   ([`ReleaseStaging::staged_here`], in-memory: no I/O, no await), else `Pending`; a required gate of a `Pending` binding
//!   refuses the PUT (SEAM-16 INV-EXT-18). A binding created before its release is staged stays `Pending` until the
//!   owner re-enables it.
//! - **One transaction** (R22/R23): the binding at generation 1 (insert-if-absent), the bucket's head row advanced from
//!   its locked read, `binding.changed` and the T1 audit event at partition 0, and the `0x0B` record with the binding
//!   as its `resource_id`. All of it commits together or not at all.

use nv_stx_errors::{ErrorCode, NvStxError, err, md};
use nv_stx_metadata::authority::{
    BucketRecordKey, DestinationGrantKey, GuardedTxn, IdempotencyRecordKey, MdError,
    MetadataAuthority, MetadataScope, OutboxEventDraft, OutboxPosition, PluginBindingKey,
    ScopePurpose, TenantInstallationKey, TxnOptions,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::plugin_binding::{
    BindingChanged, BindingOutput, BindingSetHead, DesiredState, DisableMode, EffectiveState,
    PluginBinding, Subscription,
};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_metadata::records::tenant_installation::TenantInstallation;
use nv_stx_types::id::{BindingId, DestinationGrantId, InstallationId, OutboxEventId, PrincipalId};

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
    /// must name a live DestinationGrant `0x44` of the scope's namespace covering this bucket and release.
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
    /// `Active` or `Pending` (DEV-1 reconciler); `Pending` on a replay (the record does not keep it; read the binding).
    pub effective: EffectiveState,
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// The two events the create appends at partition 0: the `binding.changed` event's ID and time, and the caller's T1
/// audit event of the binding as created (`audit.required` draft, partition 0, with its 16-byte SEAM-18 event ID).
pub struct CreateEvents<F> {
    pub changed_id: OutboxEventId,
    pub time_ns: i64,
    /// The namespace's `policy_generation` the events carry (≥ 1).
    pub policy_generation: u64,
    pub audit: F,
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
/// namespace, must exist, decode and cover an output of `release` into `bucket` at `now_ms` (live, unexpired, this
/// bucket and release, `nvstx:derived.create`; SEAM-14 §3.16), and name no binding (a grant tied to a binding is that
/// binding's, and the created binding's ID is fresh). Absent, unreadable or another namespace's (whose key the scope
/// cannot build, so the read finds nothing) is `ERR_CONCEALED_NOT_FOUND`; any other refusal is `MGT_FIELD_INVALID`.
async fn output_grant<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: nv_stx_types::id::BucketId,
    grant: DestinationGrantId,
    release: &[u8; 32],
    now_unix_ms: i64,
) -> Result<(), MdError> {
    let fault = |e: MdError| if record_fault(&e) { concealed() } else { e };
    let Some(row) = txn
        .get_for_update::<DestinationGrant>(&DestinationGrantKey { grant })
        .await
        .map_err(fault)?
    else {
        tracing::info!("binding create refused: the output grant is not this namespace's");
        return Err(concealed());
    };
    let now_ms = u64::try_from(now_unix_ms).unwrap_or(0);
    if let Err(why) = row.record.covers(bucket.as_bytes(), release, now_ms) {
        tracing::info!(why = ?why, "binding create refused: the output grant does not cover this binding");
        return Err(prerequisite());
    }
    if !row.record.binding_id.is_empty() {
        tracing::info!("binding create refused: the output grant is tied to another binding");
        return Err(prerequisite());
    }
    Ok(())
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
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity, bucket and the dispatch's actor
    if scope.purpose() != ScopePurpose::BindingAdmin
        || scope.self_marked_commit().is_none()
        || scope.binding_bucket().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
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
    let fault = |e: MdError| if record_fault(&e) { concealed() } else { e };
    // SEAM-14 INV-AUZ-62: owner-only, checked first with a lock, before any 0x80 access (nv-stx5's condition 3); a
    // namespace admin, a role and the super-admin are refused until S4.7's role bindings exist
    let record = txn
        .get_for_update::<BucketRecord>(&BucketRecordKey { bucket })
        .await
        .map_err(fault)?;
    let owner = record.is_some_and(|r| {
        r.record.state == BucketState::Active as i32
            && r.record.owner_principal.as_slice() == idem.actor.as_bytes().as_slice()
    });
    if !owner {
        tracing::info!("binding create refused: the caller does not own an active bucket here");
        return Err(concealed());
    }
    let key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        let r = prior.record;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
        }
        let (Some(id), Ok(audit_event_id), Ok(partition)) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice())
                .ok()
                .and_then(|b| BindingId::from_bytes(b).ok()),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            u16::try_from(r.audit_partition),
        ) else {
            return Err(malformed("idempotency record names no created binding"));
        };
        return Ok(BindingCreated {
            binding: id,
            generation: 1,
            binding_set_generation: 0,
            effective: EffectiveState::Pending,
            audit: OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            audit_event_id,
            replayed: true,
        });
    }
    // SEAM-03 INV-MD-02: (nv-stx5's item 3) the pin, read with a lock under the scope's own tenant
    let install = txn
        .get_for_update::<TenantInstallation>(&TenantInstallationKey {
            install: req.installation,
        })
        .await
        .map_err(fault)?
        .ok_or_else(concealed)?
        .record;
    // SEAM-16 INV-EXT-18: (nv-stx3's conditions b and h) an Enabled, unfloored installation of exactly this release and
    // schema, and every subscribed hook one it allows
    let pins = install.pinnable()
        && install.release() == Some(req.release_digest)
        && install.schema_digest.as_slice() == req.schema_digest.as_slice()
        && !req.subscriptions.is_empty()
        && req
            .subscriptions
            .iter()
            .all(|s| install.allows_hook(s.hook));
    if !pins {
        tracing::info!("binding create refused: the installation does not admit this binding");
        return Err(prerequisite());
    }
    // SEAM-14 INV-AUZ-36: (S3.5 (b)) the output grant, read with a lock under the scope's own namespace (so a
    // concurrent revoke conflicts with this commit)
    let output = match req.output {
        Some(grant) => {
            output_grant(
                txn,
                bucket,
                grant,
                &req.release_digest,
                idem.committed_unix_ms,
            )
            .await?;
            Some(BindingOutput::of(grant))
        }
        None => None,
    };
    let hk = PluginBindingKey::head(bucket);
    let head = txn.get_for_update::<BindingSetHead>(&hk).await?;
    let (current, head_revision) = head.as_ref().map_or((0, None), |h| {
        (h.record.binding_set_generation, Some(h.revision))
    });
    let set_generation = current
        .checked_add(1)
        .ok_or_else(|| malformed("the binding set generation is exhausted"))?;
    // DEV-1 reconciler (S3.6 replaces it): Active only when the pinned release is staged on this node
    let effective = if staging.staged_here(&req.release_digest) {
        EffectiveState::Active
    } else {
        EffectiveState::Pending
    };
    let binding = PluginBinding {
        binding_id: req.binding.as_bytes().to_vec(),
        generation: 1,
        bucket_id: bucket.as_bytes().to_vec(),
        installation_id: req.installation.as_bytes().to_vec(),
        installation_generation: install.generation,
        release_digest: req.release_digest.to_vec(),
        schema_digest: install.schema_digest.clone(),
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
    let at = txn.emit_all(vec![changed, audit]).await?;
    let audit_at = *at
        .last()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, in the same transaction, insert-if-absent, naming the
    // created binding (nv-stx5's field 12 ruling)
    txn.put_if_revision(
        &key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: Some(1),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(audit_at.partition),
            audit_commit_order: audit_at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.binding.as_bytes().to_vec(),
        },
        None,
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
