//! Storage's exec reads (SEAM-03 0.30 §3.16 skeleton item (g); D36 D9 E3; every build since S1.23 P3b-2, read-only):
//! the facts nv-stx-storage's
//! `ExecAuthority` answers SEAM-08 `Dispatch` admission from, read in **one** snapshot through the same
//! [`PolicyStateStore`] port and value path `ReadPolicyState` uses. This is not an LB adapter operation: nothing here is
//! reachable from nv-stx-lb, so INV-MD-34's closed set is unchanged.
//!
//! The caller (nv-stx-storage) runs the acceptance rule first: it reads nothing for a namespace the session peer is not
//! authorized for (SEAM-08 §3.8 row 1). Every answer is for the asked scope only:
//! - the namespace: the [`GuardStandIns::namespace_authority`] stand-in (OD-MD-36: the sealed fixture, the bed source
//!   or a product build's [`ProductStandIns`](crate::catalog::ProductStandIns), whose `None` holds no namespace so the
//!   caller refuses before any namespace read) with `policy_generation` from NsPolicy stripe 0 read at the snapshot, the same rule
//!   as `ReadPolicyState` (§3.8 writes all S stripes in one transaction);
//! - the endpoints: the stand-in's `(EndpointId, EndpointGeneration)` rows of that scope (OD-MD-29 item (1));
//! - the bucket: BucketRecord `0x03` by ID under the scope's key, through the §3.5 owner check, answered only when its
//!   `bucket_id` is the asked one and it is `Active` (a `Deleting` bucket keeps its context, so the state is the only
//!   thing that stops a token issued before the delete).

use super::{
    GuardStandIns, GuardsRead, MIXED_VALUE_MAX, PolicySnapshot, PolicyStateStore, Prefetch,
    compare_guards, guard_first_keys, guard_second_keys, malformed, read_record, stripe_generation,
};
use core::num::NonZeroU64;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nv_stx_errors::md;
use nv_stx_types::{PolicyGuardKey, PolicyGuardSet};

use super::resolve::prime_object_read;
use crate::authority::{TikvAuthority, TikvPolicySnapshot};
use crate::read_lease::{ReadLeases, entry_key};
use crate::read_snapshot::ScopedSnapshot;
use nv_stx_auth::decision::PolicySnapshot as AuthzSnapshot;
use nv_stx_metadata::authority::{
    BucketPolicyDocumentKey, BucketRecordKey, DerivedArtifactKey, MdError, MetadataScope,
    MultipartUploadKey, NamespaceKey, ObjectHeadKey, ObjectVersionKey, PolicyStripeKey,
    PrincipalMirrorKey, StripeScope, WriterLockKey,
};
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::lb_adapter::NamespaceAuthorityView;
use nv_stx_metadata::records::derived_artifact::DerivedArtifact;
use nv_stx_metadata::records::multipart::{MultipartUpload, UploadState};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_metadata::records::publication::{EntryKind, ObjectVersion};
use nv_stx_metadata::records::publication::{ObjectHead, PolicyStripe};
use nv_stx_metadata::records::writer_lock::WriterLock;
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::BucketContext;
use nv_stx_types::generation::{EndpointGeneration, PolicyGeneration};
use nv_stx_types::id::InternalGenerationId;
use nv_stx_types::id::UploadId;
use nv_stx_types::id::{BucketId, EndpointId, PrincipalId};
use nv_stx_types::name::ObjectKey;

/// What one snapshot says about one scope and one bucket. Every field is for the asked scope only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecFacts {
    /// The namespace's view, or `None` when no stand-in is held for the scope (refused by the caller, never a default).
    pub namespace: Option<NamespaceAuthorityView>,
    /// The asked bucket's context, or `None` when it is absent, not this namespace's or not `Active`.
    pub bucket: Option<BucketContext>,
    /// S4.6 Object Lock slice 2 step 2d: that bucket's BucketRecord field 64 (its Object Lock attachment, the
    /// provider's bytes in their SEAM-02 header) from the same snapshot, unread; empty when absent (not lock-enabled)
    /// or when [`ExecFacts::bucket`] is `None`. Storage's own read (owner ruling nv-stx-8c condition 3: the lb never
    /// sees field 64, and `ReadPolicyState` is not widened): its PUT admission judges the default rule on it, and a
    /// one-sync PUT's view refuses one-sync for a lock-enabled bucket.
    pub bucket_lock: Vec<u8>,
    /// S6.24 slice 1: that bucket's BucketRecord `versioning` (SEAM-03 §3.6.1, the stored `Versioning` value) from the
    /// same snapshot, so a one-sync PUT's early answer is versioned on the state at its `T`; `0` (`Unspecified`, never
    /// a stored state) when [`ExecFacts::bucket`] is `None`.
    pub bucket_versioning: i32,
    /// The scope's endpoints at their current generation.
    pub endpoints: Vec<(EndpointId, EndpointGeneration)>,
}

/// Reads [`ExecFacts`] for `scope` and `bucket` in one snapshot.
///
/// # Errors
/// The store's failure class (the caller refuses the `Dispatch`: authority unavailable, never "not yours");
/// `MD_VALUE_MALFORMED` for an absent NsPolicy stripe 0 of a namespace with a stand-in (a structural key), or a
/// BucketRecord naming another bucket ID; `MD_OWNERSHIP_MISMATCH` for a record whose owner stamp is another
/// namespace's (INV-MD-05).
pub async fn read_exec_facts<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: Option<BucketId>,
) -> Result<ExecFacts, MdError> {
    Ok(read_exec_facts_at(store, stand_ins, scope, bucket).await?.0)
}

/// [`read_exec_facts`], also returning the fresh TSO the snapshot read at ([`PolicySnapshot::read_ts`]; `None` for a
/// store that takes none). S6.22 slice A: a one-sync PUT's order stamp, taken after the PUT registered its pending
/// place, so every guard of the PUT is decided at that same timestamp.
///
/// # Errors
/// As [`read_exec_facts`].
pub async fn read_exec_facts_at<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: Option<BucketId>,
) -> Result<(ExecFacts, Option<u64>), MdError> {
    let mut snap = store.snapshot().await?;
    let ts = snap.read_ts();
    let mut snap = Prefetch::new(&mut snap);
    let bucket_key = bucket.map(|id| BucketRecordKey { bucket: id }.encode_in(scope));
    prime_view(
        &mut snap,
        scope,
        bucket_key.into_iter().filter_map(Result::ok).collect(),
        stand_ins.namespace_authority(scope).is_some(),
        &[],
    )
    .await?;
    Ok((facts_in(&mut snap, stand_ins, scope, bucket).await?, ts))
}

/// (S4.7, SEAM-14 §3.16) What the folder layer of a derived output's creation needs, read beside its [`ExecFacts`] in
/// the same snapshot ([`read_job_facts`]). The default is "no folder applies": nothing beyond the facts was read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobFolders {
    /// The answered (Active) bucket's `BucketRecord.folders_ever`, from the record the facts read; false reads
    /// nothing more.
    pub bucket_has_folders: bool,
    /// The output key has more candidate folders than one read names, or is no key a chain can carry: nothing was read,
    /// and the caller refuses in a bucket with folders (never decided on a partial chain).
    pub too_long: bool,
    /// The nearest `Present` ancestor of the output key: its prefix length in bytes and its canonical SecurityDescriptor
    /// `0x41` bytes at the generation the folder names; `None` when no candidate is `Present`.
    pub nearest: Option<(usize, Vec<u8>)>,
    /// The invoking principal's own IdentityMapping `0x07` row and its SidLookup `0xFF` state, read beside a `Present`
    /// folder only; `None` for no mapping (or no principal), which the decision denies.
    pub caller_mapping: Option<nv_stx_metadata::lb_adapter::CallerSidMapping>,
}

/// (SEAM-14 §3.16) The product layer of creating a derived output: the decision of `s3:PutObject` on the output's key for
/// its invoking principal, made in the job's fresh snapshot exactly as a PutObject of that key by that principal is
/// decided (the namespace's selected evaluator, the bucket's owner and policy, the principal's Active membership).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum JobProduct {
    /// No output was asked about: nothing was decided (never an allow).
    #[default]
    NotAsked,
    /// Denied, with a diagnostic reason (never a principal, key or ID): no invoking principal, not an Active member of
    /// the namespace, no answered bucket, no admitted evaluator, or the evaluator's deny.
    Denied(&'static str),
    /// Allowed, with the generations the decision bound, which the publication pins: NsPolicy stripe 0 and the bucket's
    /// `BucketRecord.bucket_policy_generation` (the `BucketPolicy(b)` guard), as a PUT's in-transaction re-run does.
    Allowed {
        /// NsPolicy stripe 0's generation.
        policy_generation: u64,
        /// The bucket's policy generation.
        bucket_policy_generation: u64,
    },
}

/// (S4.7, SEAM-14 §3.16) A derived output's fresh read: [`read_exec_facts`] of `scope` and `bucket` and, in the same
/// snapshot, its invoking principal's rights to create `output`'s key:
/// - the product layer ([`JobProduct`]): `s3:PutObject` on the key, decided as search's admission and nv-stx-lb decide
///   (`product_decide` over `ReadPolicyState`'s own bucket read, `read_bucket_by_id`), the evaluator resolved through
///   `providers` (the host's admitted authorization providers; `None` admits none, so a namespace that selects one is
///   denied, never decided owner-only). Its keys (the principal's mirror row, the bucket's stripe 0 and policy
///   document) join the facts' first round; the bucket's name catalog entry is one more.
/// - the folder layer: `ReadPolicyState`'s own folder read (`read_folders`, the same code over the same rows), with the
///   principal named by storage instead of a credential and no owner rows (a creation has no owner yet). The gate is
///   `ReadPolicyState`'s: only an answered bucket whose BucketRecord says `folders_ever` (re-read from the facts'
///   cache, no round trip) reads anything more, and only for a key with candidate folders.
///
/// `output` `None` reads exactly what [`read_exec_facts`] reads and decides nothing.
///
/// # Errors
/// As [`read_exec_facts`], `read_bucket_by_id`'s (`MD_VALUE_MALFORMED` for a catalog entry or stripe that disagrees
/// with the record) and `read_folders`' own (`MD_VALUE_MALFORMED` for a torn or stale descriptor row).
pub async fn read_job_facts<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    providers: Option<&super::AuthzProviders>,
    scope: &NamespaceScope,
    bucket: BucketId,
    output: Option<(&[u8], Option<[u8; 16]>)>,
) -> Result<(ExecFacts, JobFolders, JobProduct), MdError> {
    let mut snap = store.snapshot().await?;
    let mut snap = Prefetch::new(&mut snap);
    let bucket_key = BucketRecordKey { bucket }.encode_in(scope)?;
    let invoker = output
        .and_then(|(_, p)| p)
        .and_then(|p| PrincipalId::from_bytes(p).ok());
    let mut first = vec![bucket_key.clone()];
    if let Some(p) = invoker {
        // the product layer's keys known before any read, in the facts' first round (no round trip of their own)
        first.push(PrincipalMirrorKey { principal: p }.encode_in(scope)?);
        first.push(
            PolicyStripeKey {
                scope: StripeScope::Bucket(bucket),
                stripe: 0,
            }
            .encode_in(scope)?,
        );
        first.push(BucketPolicyDocumentKey { bucket }.encode_in(scope)?);
    }
    prime_view(
        &mut snap,
        scope,
        first,
        stand_ins.namespace_authority(scope).is_some(),
        &[],
    )
    .await?;
    let facts = facts_in(&mut snap, stand_ins, scope, Some(bucket)).await?;
    let Some((key, principal)) = output else {
        return Ok((facts, JobFolders::default(), JobProduct::NotAsked));
    };
    if facts.bucket.is_none() {
        return Ok((
            facts,
            JobFolders::default(),
            JobProduct::Denied("product_no_bucket"),
        ));
    }
    let product = job_product(
        &mut snap,
        stand_ins,
        providers,
        scope,
        &facts,
        (bucket, key, "s3:PutObject"),
        invoker,
    )
    .await?;
    let (facts, folders) =
        job_folders(&mut snap, scope, facts, bucket, bucket_key, key, principal).await?;
    Ok((facts, folders, product))
}

/// (S4.25 task 2; SEAM-14 §3.16, SEAM-16 §3.15 `MutationProposal::Delete`) [`read_exec_facts`] of `bucket` plus, in the
/// same snapshot, its invoking principal's `s3:DeleteObjectVersion` on `key`, decided exactly as [`read_job_facts`]
/// decides `s3:PutObject` (the namespace's selected evaluator through `providers`, the bucket's owner and policy, the
/// principal's Active membership). No folder layer is read: the answer says whether the bucket's BucketRecord says
/// `folders_ever` (read from the facts' cache, no round trip), and the caller defers a delete in such a bucket.
///
/// # Errors
/// As [`read_job_facts`].
pub async fn read_job_delete_facts<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    providers: Option<&super::AuthzProviders>,
    scope: &NamespaceScope,
    bucket: BucketId,
    target: (&[u8], Option<[u8; 16]>),
) -> Result<(ExecFacts, bool, JobProduct), MdError> {
    let (key, principal) = target;
    let mut snap = store.snapshot().await?;
    let mut snap = Prefetch::new(&mut snap);
    let bucket_key = BucketRecordKey { bucket }.encode_in(scope)?;
    let invoker = principal.and_then(|p| PrincipalId::from_bytes(p).ok());
    let mut first = vec![bucket_key.clone()];
    if let Some(p) = invoker {
        first.push(PrincipalMirrorKey { principal: p }.encode_in(scope)?);
        first.push(
            PolicyStripeKey {
                scope: StripeScope::Bucket(bucket),
                stripe: 0,
            }
            .encode_in(scope)?,
        );
        first.push(BucketPolicyDocumentKey { bucket }.encode_in(scope)?);
    }
    prime_view(
        &mut snap,
        scope,
        first,
        stand_ins.namespace_authority(scope).is_some(),
        &[],
    )
    .await?;
    let facts = facts_in(&mut snap, stand_ins, scope, Some(bucket)).await?;
    if facts.bucket.is_none() {
        return Ok((facts, false, JobProduct::Denied("product_no_bucket")));
    }
    // SEAM-03 INV-MD-34: the folder gate, from the BucketRecord the facts read (primed: no round trip)
    let folders_ever = read_record::<BucketRecord, _>(&mut snap, bucket_key)
        .await?
        .is_some_and(|r| r.folders_ever);
    let product = job_product(
        &mut snap,
        stand_ins,
        providers,
        scope,
        &facts,
        (bucket, key, "s3:DeleteObjectVersion"),
        invoker,
    )
    .await?;
    Ok((facts, folders_ever, product))
}

/// [`read_job_facts`]'s product layer, in its snapshot: `action` on `target`'s key. Fail closed: anything but the
/// evaluator's allow is a deny.
async fn job_product<P: PolicySnapshot, G: GuardStandIns>(
    snap: &mut P,
    stand_ins: &G,
    providers: Option<&super::AuthzProviders>,
    scope: &NamespaceScope,
    facts: &ExecFacts,
    target: (BucketId, &[u8], &'static str),
    invoker: Option<PrincipalId>,
) -> Result<JobProduct, MdError> {
    let (bucket, key, action) = target;
    use nv_stx_auth::decision::{AuthzTarget, DecisionEffect};
    // per SEAM-14 §3.16: an event whose source version named no principal has no rights to intersect
    let Some(principal) = invoker else {
        return Ok(JobProduct::Denied("product_no_invoker"));
    };
    let (Some(ns), Some(authority)) = (&facts.namespace, stand_ins.namespace_authority(scope))
    else {
        return Ok(JobProduct::Denied("product_no_namespace"));
    };
    let Some(stripe0) = NonZeroU64::new(ns.policy_generation.get()) else {
        return Err(malformed());
    };
    // SEAM-14 INV-AUZ-13: the invoker acts only as an Active member of the namespace, homed in its tenant
    let Some(member) =
        super::search::active_member(&mut *snap, scope, &principal, stand_ins).await?
    else {
        return Ok(JobProduct::Denied("product_not_member"));
    };
    // SEAM-03 INV-MD-38: the bucket as ReadPolicyState answers it (catalog and record agree on the owner; the record's
    // policy generation is its stripes')
    let Some((assembled, policy, _)) = super::read_bucket_by_id(&mut *snap, scope, bucket).await?
    else {
        return Ok(JobProduct::Denied("product_no_bucket"));
    };
    let Ok(object) = ObjectKey::from_wire_bytes(key) else {
        return Ok(JobProduct::Denied("product_bad_key"));
    };
    let bucket_policy_generation = policy.generation.get();
    let decided = super::search::product_decide(
        providers,
        stand_ins,
        &authority,
        super::search::ProductAsk {
            scope,
            principal: &principal,
            facts: &member,
            stripe0,
            bucket,
            owner: assembled.owner,
            policy,
            action,
            target: AuthzTarget::Object(bucket, object),
        },
    );
    Ok(match decided {
        Ok(d) if d.effect == DecisionEffect::Allow => JobProduct::Allowed {
            policy_generation: stripe0.get(),
            bucket_policy_generation,
        },
        Ok(_) => JobProduct::Denied("product_put_denied"),
        Err(e) if e.code() == md::MD_VALUE_MALFORMED => return Err(malformed()),
        // SEAM-14 INV-AUZ-62: no admitted evaluator (or none that decides) denies; never owner-only, never an allow
        Err(_) => JobProduct::Denied("product_evaluator_unavailable"),
    })
}

/// [`read_job_facts`]'s folder layer, in its snapshot, for an answered bucket.
async fn job_folders<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    facts: ExecFacts,
    bucket: BucketId,
    bucket_key: Vec<u8>,
    key: &[u8],
    principal: Option<[u8; 16]>,
) -> Result<(ExecFacts, JobFolders), MdError> {
    // SEAM-03 INV-MD-34: (S4.7) the gate, from the BucketRecord the facts read (primed: no round trip); a bucket that
    // never had a folder reads nothing more
    let folders_ever = read_record::<BucketRecord, _>(&mut *snap, bucket_key)
        .await?
        .is_some_and(|r| r.folders_ever);
    if !folders_ever {
        return Ok((facts, JobFolders::default()));
    }
    let mut out = JobFolders {
        bucket_has_folders: true,
        ..JobFolders::default()
    };
    let Ok(chain) = nv_stx_metadata::lb_adapter::FolderChain::of(key) else {
        // per SEAM-14 §3.14: never decided without every candidate
        out.too_long = true;
        return Ok((facts, out));
    };
    let prefixes = chain.prefixes();
    if prefixes.len() != chain.len() {
        return Err(malformed());
    }
    if prefixes.is_empty() {
        // a key with no candidate folder: no folder applies, and nothing more is read
        return Ok((facts, out));
    }
    let reads = super::folders::read_folders(
        snap,
        scope,
        bucket,
        &prefixes,
        super::folders::FolderCaller::Principal(principal),
        None,
    )
    .await?;
    if reads.folders.len() != prefixes.len() {
        return Err(malformed());
    }
    // the nearest Present ancestor, the last in chain order; `read_folders` gives it (and only it) its descriptor, and a
    // Present one without it is never read as "no folder" (fail closed)
    let nearest = reads.folders.iter().rposition(|a| {
        matches!(
            a.read,
            nv_stx_metadata::lb_adapter::FolderRead::Present { .. }
        )
    });
    if let Some(i) = nearest {
        let (Some(d), Some(len)) = (
            reads.folders.get(i).and_then(|a| a.descriptor.as_ref()),
            chain.lengths().get(i),
        ) else {
            return Err(malformed());
        };
        out.nearest = Some((usize::from(*len), d.canonical.clone()));
    }
    out.caller_mapping = reads.caller_mapping;
    Ok((facts, out))
}

/// S6.23 A2 (S6.22 v5 §4): the stamp source of a key's head, read at a one-sync PUT's `T`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadOrder {
    /// No head row at all: nothing is ordered before the PUT.
    Absent,
    /// The head's `HeadSummary.tso_ordered`: its stamp is a raw PD TSO, below any later TSO.
    Tso,
    /// Anything else (a head with no summary, `tso_ordered` false, or a row that fails decode or the §3.5 owner check):
    /// its stamp may be ahead of PD, so the PUT takes two-sync (fail-closed, never `Tso`).
    PreTso,
}

/// S6.25 slice 1 (SEAM-06 §3.9 rows 9-13): what the key's WriterLock `0x12` record says about a mutation, read in a
/// one-sync PUT's permit view at its `T`, so a PUT the publication's `Guard::NoWriterLock` would refuse is never
/// answered before its publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLock {
    /// No lock record, or a `released` one ([`WriterLock::publish_refusal`] is `None`): the key admits a mutation.
    Free,
    /// A record the publication guard refuses, with its code (`LK_LOCK_HELD`, `LK_LOCK_ORPHANED`,
    /// `LK_LOCK_RECOVERY_BLOCKED`, `LK_UNSUPPORTED_RECORD`), or a row that fails its read, decode or the §3.5 owner
    /// check, with that failure's code: fail-closed, never `Free`.
    Refuses(nv_stx_errors::ErrorCode),
}

/// [`read_exec_facts_at`] for a PUT of `key` in `bucket`: the same facts and TSO, plus the key's [`HeadOrder`] and its
/// [`KeyLock`] from the same snapshot, its ObjectHead and WriterLock rows primed in the facts' first batch round (two
/// more keys, no extra round trip).
///
/// # Errors
/// As [`read_exec_facts`]; the head row's own failures are answered [`HeadOrder::PreTso`] and the lock row's
/// [`KeyLock::Refuses`], never an error.
pub async fn read_put_facts_at<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
) -> Result<(ExecFacts, Option<u64>, HeadOrder, KeyLock), MdError> {
    let mut snap = store.snapshot().await?;
    let ts = snap.read_ts();
    let mut snap = Prefetch::new(&mut snap);
    let bucket_key = BucketRecordKey { bucket }.encode_in(scope)?;
    let head_key = ObjectHeadKey {
        bucket,
        key: key.clone(),
    }
    .encode_in(scope)?;
    let lock_key = WriterLockKey {
        bucket,
        key: key.clone(),
    }
    .encode_in(scope)?;
    prime_view(
        &mut snap,
        scope,
        vec![bucket_key, head_key.clone(), lock_key.clone()],
        stand_ins.namespace_authority(scope).is_some(),
        &[],
    )
    .await?;
    let facts = facts_in(&mut snap, stand_ins, scope, Some(bucket)).await?;
    // SEAM-03 INV-MD-05: the head passes the §3.5 owner check like every answered row; any failure is PreTso
    let order = match read_record::<ObjectHead, _>(&mut snap, head_key).await {
        Ok(None) => HeadOrder::Absent,
        Ok(Some(h)) if h.summary.as_ref().is_some_and(|s| s.tso_ordered) => HeadOrder::Tso,
        Ok(Some(_)) => HeadOrder::PreTso,
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a PUT's head does not read; it is ordered as pre-TSO");
            HeadOrder::PreTso
        }
    };
    // SEAM-06 INV-LK-47: the lock row is read at the PUT's T like the head (the §3.5 owner check included); any failure,
    // and any record the publication guard refuses, is Refuses: the PUT is never answered before its publication
    let lock = match read_record::<WriterLock, _>(&mut snap, lock_key).await {
        Ok(None) => KeyLock::Free,
        Ok(Some(l)) => l.publish_refusal().map_or(KeyLock::Free, KeyLock::Refuses),
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a PUT's writer-lock row does not read; the key is treated as locked");
            KeyLock::Refuses(e.code())
        }
    };
    Ok((facts, ts, order, lock))
}

/// q87 MP1 (one-sync UploadPart on one node): what a part's early answer needs of its upload, read in its view's
/// snapshot at the part's `T`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartUploadFacts {
    /// The checksum algorithm the upload requested at Create (SEAM-08 code; 0 = none).
    pub checksum_alg: u32,
}

/// [`read_exec_facts_at`] for a one-sync UploadPart of `upload` under `key`: also the upload, read in the same
/// snapshot. `None` when it is absent, another key's or not `Initiated`, or does not read (the part then takes the
/// two-sync path, whose commit refuses it as before: fail-closed, never an early answer).
///
/// # Errors
/// As [`read_exec_facts_at`].
pub async fn read_part_facts_at<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
    upload: UploadId,
) -> Result<(ExecFacts, Option<u64>, Option<PartUploadFacts>), MdError> {
    let mut snap = store.snapshot().await?;
    let ts = snap.read_ts();
    let mut snap = Prefetch::new(&mut snap);
    let bucket_key = BucketRecordKey { bucket }.encode_in(scope)?;
    let upload_key = MultipartUploadKey { bucket, upload }.encode_in(scope)?;
    prime_view(
        &mut snap,
        scope,
        vec![bucket_key, upload_key.clone()],
        stand_ins.namespace_authority(scope).is_some(),
        &[],
    )
    .await?;
    let facts = facts_in(&mut snap, stand_ins, scope, Some(bucket)).await?;
    // SEAM-03 INV-MD-05: the upload passes the §3.5 owner check like every answered row; any failure is no answer
    let upload = match read_record::<MultipartUpload, _>(&mut snap, upload_key).await {
        Ok(Some(u))
            if u.key.as_slice() == key.as_bytes()
                && matches!(u.upload_state(), Ok(UploadState::Initiated)) =>
        {
            Some(PartUploadFacts {
                checksum_alg: u.checksum_alg,
            })
        }
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a part's upload does not read; the part takes two-sync");
            None
        }
    };
    Ok((facts, ts, upload))
}

/// The raw snapshot [`read_exec_facts_held`] read the view at, held so that the same request's object reads (the GET
/// engine's resolve, release row, pages and directory entries) read at the same timestamp: one TSO per GET for both.
/// Only [`HeldSnapshot::into_scoped`] reads through it again, under the request's own kernel-minted scope. S6.11: it
/// carries the view's read-through cache, so the reads primed with the view ([`ObjectPrime`]) are not read again.
pub struct HeldSnapshot {
    raw: Prefetch<TikvPolicySnapshot>,
    ts: u64,
    opened: Instant,
}

/// The snapshot type of a held GET: the §3.7b snapshot over the view's read-through cache.
pub type HeldScoped = ScopedSnapshot<Prefetch<TikvPolicySnapshot>>;

/// S6.11: what a GET reads next in its view's snapshot, fetched in the view's own batch rounds (the reads `ResolveRead`
/// batched for the lb before B3 moved the resolve to storage). Only a cache: every value is read, checked and answered
/// later exactly as an unprimed one, under the request's own scope (a key is matched by its bytes, so a value primed
/// under this namespace is never a hit for another).
#[derive(Clone, Copy, Debug)]
pub struct ObjectPrime<'a> {
    /// The object's key.
    pub key: &'a ObjectKey,
    /// The generation the read names, or `None` for the current version (the head is read, then what it names).
    pub generation: Option<InternalGenerationId>,
    /// The guard pairs the `Dispatch` carries, re-read after admission (B3).
    pub guards: Option<&'a PolicyGuardSet>,
    /// S6.11 A: the process's memory of which keys earlier GETs of this object read.
    pub hints: Option<&'a Arc<GetHints>>,
    /// S6 B1: the process's read leases; a GET of the current version is answered from a live entry with no TiKV read.
    pub leases: Option<&'a Arc<ReadLeases>>,
    /// S6 B1: what besides the object decides which keys the GET reads (the carried guard set and the range, as the
    /// lb sent them); part of the entry's key, so an entry only answers a GET that reads exactly its keys.
    pub shape: &'a [u8],
    /// S6 B1: this GET's own success flag, set once it has sent every byte; only then may its reads be cached.
    pub served: Option<&'a crate::read_lease::Served>,
}

/// S6.11 A: at most this many distinct keys are remembered for one object (a single-record object's GET reads about
/// ten; a larger read's keys are not remembered, and it keeps its two rounds plus its page batches).
pub const HINT_MAX_KEYS: usize = 24;
/// S6.11 A: the bytes all remembered keys may take in one storage process (keys only, never values).
pub const HINT_BUDGET_BYTES: usize = 16 << 20;

/// S6.11 A: which keys the last held GET of each object read, so the next GET of that object puts them in its view's
/// first batch round, with one TSO and one round trip in place of four. Only *which keys* are remembered, never a
/// value. Every value is read in the GET's own snapshot and checked when it is read (SEAM-03 INV-MD-62 unchanged). A
/// stale hint (the object changed) only adds unused keys to that round, and the GET reads what it needs as it would
/// have. Hints are keyed by the object head key (tenant, namespace, bucket and object key) and used only under that same
/// namespace header.
#[derive(Debug, Default)]
pub struct GetHints {
    inner: Mutex<HintMap>,
}

#[derive(Debug, Default)]
struct HintMap {
    map: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    bytes: usize,
}

fn hint_bytes(object: &[u8], keys: &[Vec<u8>]) -> usize {
    keys.iter()
        .map(|k| k.len() + 32)
        .sum::<usize>()
        .saturating_add(object.len() + 64)
}

impl GetHints {
    /// The keys remembered for `object` (empty when none).
    fn get(&self, object: &[u8]) -> Vec<Vec<u8>> {
        // a poisoned lock only loses hints, never correctness
        self.inner
            .lock()
            .map(|m| m.map.get(object).cloned().unwrap_or_default())
            .unwrap_or_default()
    }

    /// Remembers `keys` for `object` (`None` forgets it), within [`HINT_BUDGET_BYTES`].
    fn put(&self, object: Vec<u8>, keys: Option<Vec<Vec<u8>>>) {
        let Ok(mut m) = self.inner.lock() else {
            return;
        };
        if let Some(old) = m.map.remove(&object) {
            m.bytes = m.bytes.saturating_sub(hint_bytes(&object, &old));
        }
        let Some(keys) = keys.filter(|k| !k.is_empty()) else {
            return;
        };
        let b = hint_bytes(&object, &keys);
        if b > HINT_BUDGET_BYTES {
            return;
        }
        // bounded memory: evict arbitrary entries (the map's own order) until the new one fits
        while m.bytes + b > HINT_BUDGET_BYTES {
            let Some(k) = m.map.keys().next().cloned() else {
                break;
            };
            if let Some(v) = m.map.remove(&k) {
                m.bytes = m.bytes.saturating_sub(hint_bytes(&k, &v));
            }
        }
        m.bytes += b;
        m.map.insert(object, keys);
    }

    /// Objects remembered (tests).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().map(|m| m.map.len()).unwrap_or(0)
    }
}

/// S6.11 A: the remembered keys for the object at `head_key` that lie under `scope`'s own `(tenant, namespace)` key
/// header (a hint is only a choice of keys to read; a key outside the request's namespace is never read for it).
pub(crate) fn hinted_keys(
    hints: &GetHints,
    scope: &NamespaceScope,
    head_key: &[u8],
) -> Result<Vec<Vec<u8>>, MdError> {
    // the header is everything before the family byte: `KeyBuf::namespace` ends with it
    let mut header = KeyBuf::namespace(scope.tenant.as_bytes(), scope.namespace.as_bytes(), 0)
        .and_then(KeyBuf::finish)
        .map_err(|_| malformed())?;
    header.pop();
    Ok(hints
        .get(head_key)
        .into_iter()
        .filter(|k| k.starts_with(&header))
        .collect())
}

/// S6.11 A: from here on, `raw` notes the keys this GET reads, and remembers them for `head_key` when the GET ends.
/// S6 B1: with `lease` (the leases, this GET's entry key and its own served flag), the same keys are handed to the
/// lease keeper, which populates the entry once that GET was served (reads them again in its own transaction, never
/// these values).
pub(crate) fn remember_reads<S: PolicySnapshot>(
    raw: &mut Prefetch<S>,
    hints: &Arc<GetHints>,
    head_key: Vec<u8>,
    lease: Option<(&Arc<ReadLeases>, Vec<u8>, &crate::read_lease::Served)>,
) {
    let hints = Arc::clone(hints);
    let lease = lease.map(|(l, k, s)| (Arc::clone(l), k, Arc::clone(s)));
    raw.record_reads(
        HINT_MAX_KEYS,
        Box::new(move |reads| {
            match (lease, reads.as_ref()) {
                (Some((l, k, s)), Some(reads)) => l.want(k, reads.clone(), s),
                (Some((l, _, _)), None) => l.note(crate::read_lease::Stat::LogDropped),
                _ => {}
            }
            hints.put(
                head_key,
                reads.map(|r| r.into_iter().map(|(k, _)| k).collect()),
            );
        }),
    );
}

impl HeldSnapshot {
    /// (S4.18 T5-1b) The snapshot a namespace export's GET reads a pool payload in: at the export's own `T`, taken from
    /// its live, owner-checked ExportRecord under the `BackupTicket` scope `scope` and opened only while its `Export`
    /// lease protects exactly `T` (`crate::backup_export::export_snapshot`, the SEAM-24 owner's design conditions (a) and
    /// (b)). The GET engine then re-scopes it to its own export-read context ([`HeldSnapshot::into_scoped`]), so a
    /// version published after the export opened is never seen. Held no longer than `MAX_SNAPSHOT_HOLD` from now.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a scope of another purpose; `MD_LEASE_FENCED` for an absent, closed, expired or fenced
    /// export (never an empty read); `MD_DEADLINE`; the store's class.
    pub async fn at_export(
        authority: &TikvAuthority,
        scope: &MetadataScope,
        export: nv_stx_types::id::ExportId,
    ) -> Result<Self, MdError> {
        // before the snapshot, so the hold bound is never later than the snapshot's real age allows
        let opened = Instant::now();
        let (ts, raw) = crate::backup_export::export_snapshot(authority, scope, export).await?;
        Ok(Self {
            raw: Prefetch::new(raw),
            ts,
            opened,
        })
    }

    /// The §3.7b snapshot of `scope` at the view's timestamp, held no longer than `MAX_SNAPSHOT_HOLD` from the view's
    /// open.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a non-`ObjectIo` scope, `MD_DEADLINE` past the scope's deadline; no store call.
    pub fn into_scoped(self, scope: &MetadataScope) -> Result<HeldScoped, MdError> {
        crate::read_snapshot::scoped_from_open(self.raw, self.ts, self.opened, scope)
    }

    /// B3: whether every pair of `guards` (the set the lb's decision accepted, carried on the `Dispatch`) is current in
    /// this snapshot: the check `ResolveRead`'s `check_context` made for a GET before the worker resolved it itself, in
    /// the same two batch rounds and with the same `read_guard` (SEAM-14 INV-AUZ-29: a decision bound to a moved guard
    /// never reads). `Ok(false)` for a moved generation and for a caller-named guard with no record (one answer, so
    /// the two are indistinguishable); a failed read is the store's error, never `false`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an absent NsPolicy stripe 0, an NsPolicy stripe that disagrees with stripe 0 or a
    /// structural guard with no record; the store's failure class.
    pub async fn guards_current<G: GuardStandIns>(
        &mut self,
        stand_ins: &G,
        scope: &NamespaceScope,
        guards: &PolicyGuardSet,
    ) -> Result<bool, MdError> {
        guards_current_in(&mut self.raw, stand_ins, scope, guards).await
    }
}

/// [`HeldSnapshot::guards_current`] over any snapshot (the held one in the product, the in-memory one in tests).
pub(crate) async fn guards_current_in<P: PolicySnapshot, G: GuardStandIns>(
    raw: &mut P,
    stand_ins: &G,
    scope: &NamespaceScope,
    guards: &PolicyGuardSet,
) -> Result<bool, MdError> {
    // a moved pair and a caller-named guard with no record are one answer here (SEAM-03 INV-MD-34 OD-MD-32)
    Ok(read_guard_set(raw, stand_ins, scope, guards, None).await? == GuardsRead::Current)
}

/// (S3.5 key-on item 7) The keys [`read_guard_set`] reads in its first round for `keys` under `scope`, all known
/// before any read: NsPolicy stripe 0, then each guard's first keys (the shared [`guard_first_keys`] mapping). The
/// publication's `Guard::PolicyGuards` locks exactly these in its lock request (key-on M2, SEAM-03 OD-MD-06).
///
/// # Errors
/// The key codec's, for stripe 0's key.
pub(crate) fn guard_set_first_keys(
    scope: &NamespaceScope,
    keys: &[PolicyGuardKey],
) -> Result<Vec<Vec<u8>>, MdError> {
    let mut first = vec![
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(scope)?,
    ];
    first.extend(guard_first_keys(scope, keys));
    Ok(first)
}

/// (S3.5 key-on item 7) How `guards` reads in `raw`, in the same two batch rounds `ResolveRead` primes (each guard's
/// first keys, then its second), with NsPolicy stripe 0 read first and the pairs compared by the one shared
/// [`compare_guards`]. Shared by storage's exec re-read ([`guards_current_in`]) and CP-019's publication
/// `Guard::PolicyGuards` (`policy_guards`). `as_read` as [`compare_guards`]'.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for an absent NsPolicy stripe 0 and as [`compare_guards`]; the store's failure class.
pub(crate) async fn read_guard_set<P: PolicySnapshot, G: GuardStandIns>(
    raw: &mut P,
    stand_ins: &G,
    scope: &NamespaceScope,
    guards: &PolicyGuardSet,
    as_read: Option<&mut Vec<(PolicyGuardKey, NonZeroU64)>>,
) -> Result<GuardsRead, MdError> {
    // owned pairs, so the future holds no borrowing iterator across a read (bounded by MAX_POLICY_GUARDS)
    let pairs: Vec<(PolicyGuardKey, NonZeroU64)> =
        guards.pairs().map(|(k, g)| (k.clone(), g)).collect();
    let keys: Vec<PolicyGuardKey> = pairs.iter().map(|(k, _)| k.clone()).collect();
    let ns0 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    };
    let mut snap = Prefetch::new(raw);
    snap.prime(guard_set_first_keys(scope, &keys)?, MIXED_VALUE_MAX)
        .await?;
    let second = guard_second_keys(&mut snap, scope, &keys).await;
    snap.prime(second, MIXED_VALUE_MAX).await?;
    let stripe0 = stripe_generation(&mut snap, scope, ns0)
        .await?
        .ok_or_else(malformed)?;
    compare_guards(&mut snap, scope, &pairs, stand_ins, stripe0, as_read).await
}

impl core::fmt::Debug for HeldSnapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldSnapshot")
            .field("ts", &self.ts)
            .finish_non_exhaustive()
    }
}

/// S6 B1: the shape of a PUT Dispatch view's lease entry (keyed under its BucketRecord key): a tag no GET shape starts
/// with (a GET's begins with its guard length, a `u32` far below `0xFF00_0000`), then the carried set's canonical bytes,
/// so an entry answers only a view of that bucket under exactly that guard set.
pub(crate) fn put_view_shape(guards: &PolicyGuardSet) -> Vec<u8> {
    use nv_stx_types::canon::Cbe as _;
    let mut s = b"\xFFput-view".to_vec();
    s.extend_from_slice(&guards.to_cbe_vec());
    s
}

/// [`read_exec_facts`] over `authority`, also returning the snapshot it read at for the request's object reads.
///
/// `guards` (a request with no `object`, a PutObject): the carried guard set [`HeldSnapshot::guards_current`] re-reads
/// next, fetched in the view's own batch rounds (the PUT twin of S6.11's [`ObjectPrime::guards`]), so that re-read is
/// answered from the snapshot's cache with no round of its own. A cache only: the same snapshot, the same `read_guard`
/// check and answer. Ignored when `object` is given (its own `guards` field) and for a scope with no stand-in.
/// S6 B1: with read leases on, a view with a carried set and no object is answered from a live entry of that bucket
/// and set (no TSO, no TiKV read), and a view read from TiKV populates one ([`put_view_shape`]).
///
/// # Errors
/// As [`read_exec_facts`].
pub async fn read_exec_facts_held<G: GuardStandIns>(
    authority: &TikvAuthority,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: Option<BucketId>,
    object: Option<ObjectPrime<'_>>,
    guards: Option<&PolicyGuardSet>,
) -> Result<(ExecFacts, HeldSnapshot), MdError> {
    // before the TSO, so the hold bound is never later than the snapshot's real age allows
    let opened = Instant::now();
    // SEAM-03 OD-MD-29: a scope with no stand-in is answered "no namespace", and nothing of it is primed (no stripe)
    let has_ns = stand_ins.namespace_authority(scope).is_some();
    // S6 B1 (q40 B): a GET of the current version whose object, guard set and range were read before is answered from
    // the live entry: the same read path over the values its populate read at one timestamp, no TSO, no TiKV read
    if let Some(o) = &object
        && let Some(l) = o.leases
        && !(has_ns && bucket.is_some() && o.generation.is_none() && o.guards.is_some())
    {
        l.note(crate::read_lease::Stat::Skipped);
    }
    let lease = match (has_ns, bucket, object) {
        (true, Some(b), Some(o)) if o.generation.is_none() && o.guards.is_some() => {
            o.leases.map(|l| {
                let head = ObjectHeadKey {
                    bucket: b,
                    key: o.key.clone(),
                }
                .encode_in(scope);
                (l, head.map(|h| entry_key(&h, o.shape)))
            })
        }
        // S6 B1, the PUT's Dispatch view (x86 profile, 10 Nov: a one-sync PUT read TiKV twice before its publication,
        // this view and the permit's): the view of a bucket under a carried guard set is answered from a live entry
        // like a GET's. SEAM-14 INV-AUZ-29: the lease is a validated cache, never an unvalidated one: every writer of
        // a leased record (bucket, policy stripe, credential) revokes it in its own commit and waits out this node
        // before it answers, so a guard decision read here never outlives a write it does not show
        (true, Some(b), None) => match (authority.read_leases(), guards) {
            (Some(l), Some(g)) => Some((
                l,
                BucketRecordKey { bucket: b }
                    .encode_in(scope)
                    .map(|k| entry_key(&k, &put_view_shape(g))),
            )),
            _ => None,
        },
        _ => None,
    };
    let lease = match lease {
        Some((l, k)) => Some((l, k?)),
        None => None,
    };
    if let Some((l, k)) = &lease
        && let Some(values) = l.lookup(k)
    {
        let ts = values.ts;
        let mut raw = Prefetch::new(TikvPolicySnapshot::leased(values, Arc::clone(l), k.clone()));
        let facts = facts_in(&mut raw, stand_ins, scope, bucket).await?;
        return Ok((facts, HeldSnapshot { raw, ts, opened }));
    }
    let (ts, raw) = authority.snapshot_at(None).await?;
    let mut raw = Prefetch::new(raw);
    let bucket_key = bucket.map(|id| BucketRecordKey { bucket: id }.encode_in(scope));
    let bucket_key: Vec<Vec<u8>> = bucket_key.into_iter().filter_map(Result::ok).collect();
    match (has_ns, bucket, object) {
        // S6.11: the view's records, the guards and the object's records in two batch rounds, not one read each
        (true, Some(b), Some(o)) => {
            let guard_keys: Vec<PolicyGuardKey> = o
                .guards
                .map(|g| g.pairs().map(|(k, _)| k.clone()).collect())
                .unwrap_or_default();
            // S6.11 A: the keys earlier GETs of this object read join the first round (one round trip on a hit)
            let head_key = ObjectHeadKey {
                bucket: b,
                key: o.key.clone(),
            }
            .encode_in(scope)?;
            let mut extra = bucket_key;
            if let Some(h) = o.hints {
                extra.extend(hinted_keys(h, scope, &head_key)?);
            }
            prime_object_read(&mut raw, scope, b, o.key, o.generation, &guard_keys, extra).await?;
            if let Some(h) = o.hints {
                // S6 B1: only a GET that carries its own served flag can have its reads cached
                let lease = lease.clone().and_then(|(l, k)| o.served.map(|s| (l, k, s)));
                remember_reads(&mut raw, h, head_key, lease);
            }
        }
        // the PUT guard fold: the carried guards' records join the view's round (none primed without a stand-in)
        _ => {
            let guard_keys: Vec<PolicyGuardKey> = guards
                .filter(|_| has_ns)
                .map(|g| g.pairs().map(|(k, _)| k.clone()).collect())
                .unwrap_or_default();
            prime_view(&mut raw, scope, bucket_key, has_ns, &guard_keys).await?;
        }
    }
    // S6 B1, the PUT's Dispatch view: its reads (this snapshot's, the guard re-read's included, delivered when the held
    // snapshot drops) populate its entry, only once the view itself was read (the GET's rule: a failed read caches
    // nothing)
    let served: Option<crate::read_lease::Served> = match (&lease, object) {
        (Some((l, k)), None) => {
            let served = crate::read_lease::Served::default();
            let (l, k, s) = (Arc::clone(l), k.clone(), Arc::clone(&served));
            raw.record_reads(
                HINT_MAX_KEYS,
                Box::new(move |reads| match reads {
                    Some(reads) => l.want(k, reads, s),
                    None => l.note(crate::read_lease::Stat::LogDropped),
                }),
            );
            Some(served)
        }
        _ => None,
    };
    let facts = facts_in(&mut raw, stand_ins, scope, bucket).await?;
    if let Some(s) = served {
        s.store(true, std::sync::atomic::Ordering::Release);
    }
    Ok((facts, HeldSnapshot { raw, ts, opened }))
}

/// S6.11: the view's records (the BucketRecord, and NsPolicy stripe 0 when the scope has a stand-in) in one batch round.
/// The PUT guard fold: each of `guard_keys`' first records joins that round, and what they name (a credential's body)
/// is a second round only when there is one, the rounds `guards_current_in` would otherwise make itself.
pub(crate) async fn prime_view<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    mut keys: Vec<Vec<u8>>,
    stripe0: bool,
    guard_keys: &[PolicyGuardKey],
) -> Result<(), MdError> {
    if stripe0 {
        keys.push(
            PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            }
            .encode_in(scope)?,
        );
    }
    keys.extend(guard_first_keys(scope, guard_keys));
    snap.prime(keys, MIXED_VALUE_MAX).await?;
    // `prime` reads nothing for an empty list, so no guard (or no credential guard) costs no round
    let second = guard_second_keys(snap, scope, guard_keys).await;
    snap.prime(second, MIXED_VALUE_MAX).await
}

pub(crate) async fn facts_in<P: PolicySnapshot, G: GuardStandIns>(
    snap: &mut P,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: Option<BucketId>,
) -> Result<ExecFacts, MdError> {
    // SEAM-03 OD-MD-29: the stand-ins answer only for the asked scope (the sealed fixture, the bed source or the
    // product catalog)
    let stand_in = stand_ins.namespace_authority(scope);
    let namespace = match stand_in {
        None => None,
        Some(s) => {
            // SEAM-03 INV-MD-16 OD-MD-36: NsPolicy stripe 0, read once in this snapshot, as ReadPolicyState reads it
            let stripe0 = stripe_generation(
                &mut *snap,
                scope,
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: 0,
                },
            )
            .await?;
            Some(namespace_view(&s, stripe0)?)
        }
    };
    let (bucket, bucket_lock, bucket_versioning) = match bucket {
        None => (None, Vec::new(), 0),
        Some(id) => read_active_bucket(snap, scope, id).await?,
    };
    Ok(ExecFacts {
        namespace,
        bucket,
        bucket_lock,
        bucket_versioning,
        endpoints: stand_ins.endpoints_of(scope),
    })
}

/// The namespace's view at NsPolicy stripe 0's generation; a structural key, so an absent or 0 stripe is malformed.
fn namespace_view(
    stand_in: &crate::lb_adapter::NamespaceAuthorityStandIn,
    stripe0: Option<NonZeroU64>,
) -> Result<NamespaceAuthorityView, MdError> {
    let stripe0 = stripe0.ok_or_else(malformed)?;
    let view = stand_in.view(PolicyGeneration::new(stripe0.get()).ok_or_else(malformed)?);
    // SEAM-03 INV-MD-34 OD-MD-36: the same answer rule as ReadPolicyState, so a confidential stand-in is refused here as
    // it is there, never answered
    view.check_shape().map_err(|_| malformed())?;
    Ok(view)
}

/// The D36 permit-view fold: [`ExecFacts`] for `scope` and `bucket` from records a publication transaction already read
/// at its start timestamp (NsPolicy stripe 0 and the BucketRecord, each decoded through the §3.5 owner check by the
/// transaction), by exactly [`read_exec_facts`]'s rules. No I/O.
///
/// # Errors
/// As [`read_exec_facts`]: `MD_VALUE_MALFORMED` for an absent or 0 stripe 0 of a namespace with a stand-in, or a
/// BucketRecord naming another bucket ID.
pub fn exec_facts_of<G: GuardStandIns>(
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: BucketId,
    stripe0: Option<&PolicyStripe>,
    record: Option<&BucketRecord>,
) -> Result<ExecFacts, MdError> {
    let namespace = match stand_ins.namespace_authority(scope) {
        None => None,
        Some(s) => Some(namespace_view(
            &s,
            stripe0.and_then(|s| NonZeroU64::new(s.policy_generation)),
        )?),
    };
    let (bucket, bucket_lock, bucket_versioning) = match record {
        None => (None, Vec::new(), 0),
        Some(r) => active_bucket_and_lock(r, bucket)?,
    };
    Ok(ExecFacts {
        namespace,
        bucket,
        bucket_lock,
        bucket_versioning,
        endpoints: stand_ins.endpoints_of(scope),
    })
}

/// The active bucket's context, its field 64 (empty when there is no active bucket, or no field 64) and its stored
/// `versioning` (`0` when there is no active bucket).
async fn read_active_bucket<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    id: BucketId,
) -> Result<(Option<BucketContext>, Vec<u8>, i32), MdError> {
    // SEAM-03 INV-MD-05: the key is under this scope's header, so another namespace's bucket is simply absent; a value
    // stamped with another owner is refused by the §3.5 check in read_record
    let key = BucketRecordKey { bucket: id }.encode_in(scope)?;
    let Some(record) = read_record::<BucketRecord, _>(snap, key).await? else {
        return Ok((None, Vec::new(), 0));
    };
    active_bucket_and_lock(&record, id)
}

/// [`active_bucket`] with the record's field 64 and (S6.24 slice 1) its `versioning`, only for an active bucket (never
/// another state's bytes or state).
fn active_bucket_and_lock(
    record: &BucketRecord,
    id: BucketId,
) -> Result<(Option<BucketContext>, Vec<u8>, i32), MdError> {
    Ok(match active_bucket(record, id)? {
        Some(ctx) => (
            Some(ctx),
            record.provider_attachment.clone(),
            record.versioning,
        ),
        None => (None, Vec::new(), 0),
    })
}

fn active_bucket(record: &BucketRecord, id: BucketId) -> Result<Option<BucketContext>, MdError> {
    // SEAM-03 INV-MD-05: validated before release: the record under a bucket's key names that bucket; anything else
    // is malformed state
    if record.bucket_id.as_slice() != id.as_bytes().as_slice() {
        return Err(malformed());
    }
    // D9 E3, item (g) (the §3.20 lifecycle): only an Active bucket is answered; a Deleting or Tombstoned one is "not a
    // bucket here"
    if record.state != BucketState::Active as i32 {
        return Ok(None);
    }
    Ok(Some(record.bucket_context()?))
}

// ---- S3.5 slice 4: the derived writer's owner read (SEAM-16 §3.17; XO pre-key item 5) --------------------------------

/// One source version of a derived output, as storage's derived writer names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerSource {
    /// The source's bucket (of the output's namespace).
    pub bucket: BucketId,
    /// Its key.
    pub key: ObjectKey,
    /// Its exact version.
    pub generation: InternalGenerationId,
}

/// What one snapshot says about one [`OwnerSource`] for the binding's owner principal.
#[derive(Clone, Debug)]
pub struct OwnerSourceFacts {
    /// The policy snapshot the owner's read of the source is decided over: read in the asked namespace for the source's
    /// own bucket, with the owner as the confirmed member and the guards the evaluator consumes. `None` when the owner
    /// is no `Active` member homed in the namespace's tenant, the namespace has no NsPolicy stripe 0, or the bucket is
    /// absent, another namespace's or not `Active`: the writer denies each.
    pub snapshot: Option<AuthzSnapshot>,
    /// The source's bucket has ever held a folder (BucketRecord `folders_ever`), so a folder ACL layer may apply to it.
    pub folders_ever: bool,
    /// The source is its key's current version (`s3:GetObject`); any other is `s3:GetObjectVersion`.
    pub current: bool,
    /// The source's own hop count: 0 for an ordinary object version, its DerivedArtifact row's `hop_count` for a
    /// derived one. `None` when the version is absent or not an object version, or its lineage row is absent or names
    /// another artifact.
    pub hop: Option<u32>,
}

/// [`read_owner_sources`]' answer.
#[derive(Clone, Debug)]
pub struct OwnerReadFacts {
    /// The namespace's persisted authorization selection (its stand-in's); `None` when none is held (refused).
    pub authz_selection:
        Option<nv_stx_types::profile::Selection<nv_stx_types::profile::ProviderRef>>,
    /// (S3.5 key-on item (a)) The owner's facts were read from its stored PrincipalMirror `0x05` row in this snapshot;
    /// `false` when they came from a [`GuardStandIns`] stand-in (no stored row: the publication's `PrincipalMirror`
    /// guard has nothing to re-read) or the stored row failed its checks.
    pub owner_mirror_stored: bool,
    /// One per asked source, in order.
    pub sources: Vec<OwnerSourceFacts>,
}

/// (S3.5 slice 4) The facts storage's derived writer decides `owner`'s read of each of `sources` on, all in **one**
/// snapshot of `scope`: the namespace's authorization selection, NsPolicy stripe 0, the owner's membership (the stored
/// mirror row, then the stand-in, as the broker's search admission reads it), each distinct source bucket's record,
/// catalog entry and policy, and each source's head, version and (for a derived source) DerivedArtifact row. A bucket is
/// read once however many sources name it. Not an LB adapter operation: nothing here is reachable from nv-stx-lb.
///
/// # Errors
/// The store's failure class (the writer retries; never a verdict); `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for
/// stored state that fails its checks.
pub async fn read_owner_sources<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    scope: &NamespaceScope,
    owner: &PrincipalId,
    sources: &[OwnerSource],
) -> Result<OwnerReadFacts, MdError> {
    let mut snap = store.snapshot().await?;
    let snap = &mut snap;
    let authz_selection = stand_ins
        .namespace_authority(scope)
        .map(|s| s.authz_selection);
    let stripe0 = stripe_generation(
        &mut *snap,
        scope,
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        },
    )
    .await?;
    // SEAM-14 INV-AUZ-13: the owner acts in the namespace only as an Active member of it, homed in its tenant; a mirror
    // row that fails its checks is no membership (as the broker's search admission reads it)
    let (facts, owner_mirror_stored) = match super::stored_facts(&mut *snap, scope, owner).await {
        Ok(Some(f)) => (Some(f), true),
        Ok(None) => (stand_ins.principal_facts(scope, owner), false),
        Err(e) if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH => {
            (None, false)
        }
        Err(e) => return Err(e),
    };
    let member = facts.filter(|f| {
        f.facts.membership == super::MembershipFact::Active
            && match f.facts.home {
                nv_stx_types::principal::PrincipalHome::Tenant(t) => t == scope.tenant,
                nv_stx_types::principal::PrincipalHome::System => true,
            }
    });
    let mut buckets: Vec<(BucketId, Option<(AuthzSnapshot, bool)>)> = Vec::new();
    let mut out = Vec::with_capacity(sources.len());
    for s in sources {
        if !buckets.iter().any(|(b, _)| *b == s.bucket) {
            let read = match (stripe0, member.as_ref()) {
                (Some(stripe0), Some(m)) => {
                    owner_snapshot(
                        &mut *snap,
                        stand_ins,
                        scope,
                        owner,
                        m.mirror_generation,
                        stripe0,
                        s.bucket,
                    )
                    .await?
                }
                _ => None,
            };
            buckets.push((s.bucket, read));
        }
        let (snapshot, folders_ever) = buckets
            .iter()
            .find(|(b, _)| *b == s.bucket)
            .and_then(|(_, r)| r.clone())
            .map_or((None, false), |(snap, f)| (Some(snap), f));
        let (current, hop) = source_version(&mut *snap, scope, s).await?;
        out.push(OwnerSourceFacts {
            snapshot,
            folders_ever,
            current,
            hop,
        });
    }
    Ok(OwnerReadFacts {
        authz_selection,
        owner_mirror_stored,
        sources: out,
    })
}

/// The owner's policy snapshot for bucket `id` (with its `folders_ever`), read as the broker's search admission reads
/// one: the record by ID, then the catalog by its name, which must name this very bucket; `None` for an absent, foreign
/// or not `Active` bucket.
async fn owner_snapshot<P: PolicySnapshot, G: GuardStandIns>(
    snap: &mut P,
    stand_ins: &G,
    scope: &NamespaceScope,
    owner: &PrincipalId,
    mirror: NonZeroU64,
    stripe0: NonZeroU64,
    id: BucketId,
) -> Result<Option<(AuthzSnapshot, bool)>, MdError> {
    // SEAM-03 INV-MD-05: an ID of another namespace is not under this namespace's key; the same answer as none
    let Some(record) =
        read_record::<BucketRecord, _>(snap, BucketRecordKey { bucket: id }.encode_in(scope)?)
            .await?
    else {
        return Ok(None);
    };
    let name_key = nv_stx_metadata::authority::BucketNameKey {
        name: record.name.clone(),
    }
    .encode_in(scope)?;
    let Some((bucket, policy, _versioning, flags)) =
        super::read_bucket(snap, scope, &record.name, name_key)
            .await?
            .filter(|(b, ..)| b.context.bucket == id)
    else {
        return Ok(None);
    };
    let policy_generation = PolicyGeneration::new(stripe0.get()).ok_or_else(malformed)?;
    let guards = PolicyGuardSet::new(
        [
            Some((PolicyGuardKey::NsPolicy { stripe: 0 }, stripe0)),
            Some((
                PolicyGuardKey::PrincipalMirror { principal: *owner },
                mirror,
            )),
            stand_ins
                .tenant_mirror(scope)
                .map(|g| (PolicyGuardKey::TenantMirror, g)),
            Some((
                PolicyGuardKey::BucketPolicy { bucket: id },
                policy.generation,
            )),
        ]
        .into_iter()
        .flatten()
        .collect(),
    )
    .map_err(|_| super::error(nv_stx_errors::err::ERR_INTERNAL))?;
    Ok(Some((
        AuthzSnapshot {
            // S4.7 slice 3 (#2293): role bindings grant only the bucket limits so far, never a source's owner read
            // (S3.5); `None` leaves the role path closed, as the search snapshot does
            role_grants: None,
            scope: *scope,
            bucket: Some(id),
            policy_generation,
            bucket_owner: Some(bucket.owner),
            namespace_owner: stand_ins.namespace_owner(scope),
            bucket_policy: Some((policy.generation.get(), policy.document.unwrap_or_default())),
            // SEAM-14 INV-AUZ-62: membership only for this principal, confirmed in this snapshot
            namespace_member: Some(*owner),
            guards,
        },
        flags.folders_ever,
    )))
}

/// Whether `s` is its key's current version, and its hop count ([`OwnerSourceFacts::hop`]).
async fn source_version<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    s: &OwnerSource,
) -> Result<(bool, Option<u32>), MdError> {
    let head = read_record::<ObjectHead, _>(
        &mut *snap,
        ObjectHeadKey {
            bucket: s.bucket,
            key: s.key.clone(),
        }
        .encode_in(scope)?,
    )
    .await?;
    let current = head.is_some_and(|h| h.current.as_slice() == s.generation.as_bytes());
    let Some(version) = read_record::<ObjectVersion, _>(
        &mut *snap,
        ObjectVersionKey {
            bucket: s.bucket,
            key: s.key.clone(),
            generation: s.generation,
        }
        .encode_in(scope)?,
    )
    .await?
    else {
        return Ok((current, None));
    };
    if EntryKind::try_from(version.kind) != Ok(EntryKind::Object) {
        return Ok((current, None));
    }
    let hop = match (version.lineage_ref.is_empty(), version.lineage()) {
        (true, _) => Some(0),
        (false, None) => None,
        (false, Some(artifact)) => read_record::<DerivedArtifact, _>(
            snap,
            DerivedArtifactKey {
                bucket: s.bucket,
                key: s.key.clone(),
                generation: s.generation,
                artifact,
            }
            .encode_in(scope)?,
        )
        .await?
        .filter(|r| r.artifact() == Some(artifact))
        .map(|r| r.hop_count),
    };
    Ok((current, hop))
}
