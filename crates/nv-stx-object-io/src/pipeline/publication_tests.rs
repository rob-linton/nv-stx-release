//! X5-b2 publication tests (`PLANS/implementation/notes/D36-X5-b2-publication-plan.md` §6). Every DENY also checks
//! that no row and no marker were written, and counts the transactions begun and committed.
//!
//! Oracles independent of this module: every body passes the metadata crate's own `encode_body`/`decode_body` inside
//! the `Mem` double (goldens from `tools/fixture-ref/md_bodies.py`, `md_record_bodies.py`); the page is read back with
//! SEAM-04's `verify_root`/`decode_manifest_page`; the pipeline digest is SEAM-05 §3.12's literal (Python `hashlib`).
//! `Mem` follows SEAM-03 §3.7a and CP-019's `authority.rs`: writes are buffered and checked at commit (`Expect`
//! `Any`/`Absent`/`Revision`, `next_revision`), an ObjectHead must carry the revision the commit assigns (R8), a
//! RecordDirectory entry is stored only under its own key (R9), the marker is written expected absent, a failed
//! `HeadCondition` guard is `MD_CONFLICT` (never a precondition code), and a write commit needs a marker. It is never
//! integration evidence: real TiKV is D9-5's run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use crate::pipeline::intent::{IntentArgs, IntentsWritten, intent_txns, write_intents};
use nv_stx_encoded_store::store::Representation as StoreRepresentation;
use nv_stx_errors::{Deadline, Effect, ReconcileRef};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::{RecordLocatorV1, decode_locator};
use nv_stx_format::manifest::{decode_manifest_page, verify_root};
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_metadata::authority::RecordOwnerKey;
use nv_stx_metadata::authority::{
    Guard, HeadCondition, NamespaceFenceKey, ObjectSelector, ReadSnapshot, ReadTs, Record,
    RecordKey, SnapshotRecord, VersionRecordView, WriterLockKey, snapshot_key, snapshot_scope,
};
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};
use nv_stx_metadata::records::publication::decode_object_head;
use nv_stx_metadata::records::record_directory::RecordOwner;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketEncryptionSummary, EncryptionSummary, EndpointBinding,
    OperationCode, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, BucketId, ClusterId, CredentialId, EndpointId,
    NamespaceId, NamespaceProfileId, NodeId, PrincipalId, RecordId, RequestId, ScopedCapabilityId,
    SecurityDomainId, StagingLeaseId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::repr::ReprTag as DmReprTag;
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

// ---------------------------------------------------------------- the in-memory MetadataAuthority double

pub(crate) type Rows = BTreeMap<Vec<u8>, (Vec<u8>, u64)>; // key bytes -> (body bytes, revision)
type Hook = Box<dyn FnMut(usize, &mut Rows) + Send>;

#[derive(Default)]
pub(crate) struct Store {
    pub(crate) rows: Rows,
    pub(crate) markers: Vec<PublicationMarker>,
    /// Transactions begun.
    pub(crate) begins: usize,
    /// `commit` calls (each publication attempt that reached its commit).
    pub(crate) commits: usize,
    /// Commit numbers (1-based) answered `MD_CONFLICT` before any check, as a conflict on a non-head guard key.
    pub(crate) conflict_on: BTreeSet<usize>,
    /// Commit numbers answered `MD_AMBIGUOUS_COMMIT`, with nothing applied.
    pub(crate) ambiguous_on: BTreeSet<usize>,
    /// Commit numbers applied in full and then answered `MD_AMBIGUOUS_COMMIT` (the ack lost after the write).
    pub(crate) applied_ambiguous_on: BTreeSet<usize>,
    /// The next this many `begin` calls fail with `MD_QUORUM_UNAVAILABLE` (the store restarting).
    pub(crate) unavailable_begins: usize,
    /// Runs at the start of commit `n`: a concurrent writer acting between this attempt's reads and its commit.
    pub(crate) before_commit: Option<Hook>,
    /// Keys another in-flight transaction holds locked: `get_for_update` on one is `MD_CONFLICT`, as CP-019 maps
    /// TiKV's pessimistic-lock conflict; a plain `get` still reads it.
    pub(crate) held: BTreeSet<Vec<u8>>,
    /// WP-D0-13 task 5: when set, `Guard::NamespaceEpoch` refuses an absent fence row as CP-019 does. Unset, an
    /// absent row passes (the tests that predate the fence seed none); a present row is always checked.
    pub(crate) enforce_fence: bool,
    /// `Guard::NamespaceEpoch` evaluated on its own, outside `get_fenced`: a fence read of its own round trip in
    /// CP-019, which the publication paths fold into their bucket read (the D36 fold), so it stays 0 there.
    pub(crate) separate_fence_reads: usize,
    /// Per-key reads (`get`, `get_for_update`): one store round trip each in CP-019.
    pub(crate) single_reads: usize,
    /// `get_many` calls: CP-019 answers each in a few TiKV batches (`batch_lens`), not one round trip per key.
    pub(crate) batch_reads: usize,
}

/// Writes the NamespaceFence `0x0F` row of `ctx`'s namespace (as the bed seeder does) and turns on the double's
/// fence enforcement.
pub(crate) fn seed_fence(md: &Mem, ctx: &RequestContext, fence: &NamespaceFence) {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let mut body = Vec::new();
    fence.encode_body(&mut body).unwrap();
    let mut s = md.0.lock().unwrap();
    s.rows
        .insert(NamespaceFenceKey.encode(&scope).unwrap(), (body, 1));
    s.enforce_fence = true;
}

#[derive(Clone, Default)]
pub(crate) struct Mem(pub(crate) Arc<Mutex<Store>>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Any,
    Absent,
    Revision(u64),
}

struct Op {
    key: Vec<u8>,
    body: Vec<u8>,
    expect: Expect,
    /// An ObjectHead's `head_revision` (R8).
    head_revision: Option<u64>,
    /// A delete of the row (the pilot DELETE's removals).
    remove: bool,
}

pub(crate) struct MemTxn {
    store: Arc<Mutex<Store>>,
    scope: MetadataScope,
    ops: Vec<Op>,
}

/// A §3.7b read snapshot of the double: the rows as committed when it opened, read through `snapshot_key` (as every
/// implementor's are), decoded through the metadata crate's own decoder. It serves the X5-c3 GET's read path
/// (`ReadSnapshot::resolve`, whose default body is SEAM-03's own) in the PUT tests' read-backs.
pub(crate) struct MemSnap {
    scope: MetadataScope,
    rows: Rows,
}

impl ReadSnapshot for MemSnap {
    fn scope(&self) -> &MetadataScope {
        &self.scope
    }
    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        core::num::NonZeroU64::MIN
    }
    fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, NvStxError>> + Send {
        let r = (|| {
            let key = snapshot_key::<R>(&self.scope, k, Instant::now())?;
            self.rows
                .get(&key)
                .map(|(body, revision)| {
                    Ok(Versioned {
                        record: R::decode_body(body, R::SCHEMA_VERSION)?,
                        revision: *revision,
                    })
                })
                .transpose()
        })();
        std::future::ready(r)
    }
}

impl MetadataAuthority for Mem {
    type Txn<'a> = MemTxn;
    type Snapshot<'a> = MemSnap;
    async fn read_snapshot(
        &self,
        scope: &MetadataScope,
        at: Option<ReadTs>,
    ) -> Result<MemSnap, NvStxError> {
        let kept = snapshot_scope(scope, at, Instant::now())?;
        Ok(MemSnap {
            scope: kept,
            rows: self.0.lock().unwrap().rows.clone(),
        })
    }
    async fn begin(&self, scope: &MetadataScope, o: TxnOptions) -> Result<MemTxn, NvStxError> {
        o.check()?;
        let mut s = self.0.lock().unwrap();
        s.begins += 1;
        if s.unavailable_begins > 0 {
            s.unavailable_begins -= 1;
            return Err(refuse(md::MD_QUORUM_UNAVAILABLE));
        }
        drop(s);
        Ok(MemTxn {
            store: self.0.clone(),
            scope: scope.clone(),
            ops: Vec::new(),
        })
    }
    async fn resolve(
        &self,
        _s: &MetadataScope,
        _sel: &ObjectSelector,
    ) -> Result<VersionRecordView, NvStxError> {
        Err(refuse(err::ERR_UNSUPPORTED))
    }
}

/// CP-019 `head_condition_holds` (`providers/cp-019-tikv-metadata/src/authority.rs`), restated from SEAM-03 §3.7a.
fn head_condition_holds(head: Option<&Versioned<ObjectHead>>, cond: HeadCondition) -> bool {
    match cond {
        HeadCondition::Absent => head.is_none_or(|h| h.record.current.is_empty()),
        HeadCondition::CurrentGeneration(g) => {
            head.is_some_and(|h| h.record.current.as_slice() == g.as_bytes())
        }
        HeadCondition::Revision(r) => head.is_some_and(|h| h.revision == r),
    }
}

impl MemTxn {
    /// As CP-019's `fence_admits`: present, Active and at the admitted epoch, or `LK_NAMESPACE_EPOCH_STALE`.
    fn fence_check(&self, expected: NamespaceEpoch) -> Result<(), NvStxError> {
        let fence = self.read::<NamespaceFence>(&NamespaceFenceKey)?;
        let enforce = self.store.lock().unwrap().enforce_fence;
        match fence {
            None if !enforce => Ok(()),
            Some(f)
                if f.record.namespace_epoch == expected.get()
                    && f.record.state().ok() == Some(FenceState::Active) =>
            {
                Ok(())
            }
            _ => Err(refuse(nv_stx_errors::lk::LK_NAMESPACE_EPOCH_STALE)),
        }
    }

    /// A locking read: `MD_CONFLICT` on a key another transaction holds, as CP-019 maps a pessimistic-lock conflict.
    fn locked_read<R: Record>(&self, k: &R::Key) -> Result<Option<Versioned<R>>, NvStxError> {
        let kb = k.encode(&self.scope)?;
        if self.store.lock().unwrap().held.contains(&kb) {
            return Err(nv_stx_metadata::authority::conflict());
        }
        self.read(k)
    }
    fn read<R: Record>(&self, k: &R::Key) -> Result<Option<Versioned<R>>, NvStxError> {
        let kb = k.encode(&self.scope)?;
        let s = self.store.lock().unwrap();
        match s.rows.get(&kb) {
            None => Ok(None),
            Some((b, rev)) => Ok(Some(Versioned {
                record: R::decode_body(b, R::SCHEMA_VERSION)?,
                revision: *rev,
            })),
        }
    }
    fn queue<R: Record>(&mut self, k: &R::Key, v: &R, expect: Expect) -> Result<(), NvStxError> {
        let key = k.encode(&self.scope)?;
        // R9: a body that names its own key is stored only under it
        if !v.owns_key(&key)? {
            return Err(refuse(md::MD_VALUE_MALFORMED));
        }
        if let Some(own) = v.self_key()?
            && own.encode(&self.scope)? != key
        {
            return Err(refuse(md::MD_VALUE_MALFORMED));
        }
        let mut body = Vec::new();
        // the oracle: SEAM-03's own body validation
        v.encode_body(&mut body)?;
        let head_revision = if R::FAMILY == nv_stx_metadata::authority::FAMILY_OBJECT_HEAD {
            Some(
                <ObjectHead as Record>::decode_body(&body, <ObjectHead as Record>::SCHEMA_VERSION)?
                    .head_revision,
            )
        } else {
            None
        };
        self.ops.push(Op {
            key,
            body,
            expect,
            head_revision,
            remove: false,
        });
        Ok(())
    }
}

impl GuardedTxn for MemTxn {
    fn start_ts(&self) -> u64 {
        1
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, NvStxError> {
        self.store.lock().unwrap().single_reads += 1;
        self.read(k)
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, NvStxError> {
        self.store.lock().unwrap().single_reads += 1;
        self.locked_read(k)
    }
    async fn get_many<R: Record>(
        &mut self,
        ks: &[R::Key],
        lock: bool,
    ) -> Result<Vec<Option<Versioned<R>>>, NvStxError> {
        // as CP-019: one call, and a held key among the locked ones conflicts the read as the per-key lock would
        self.store.lock().unwrap().batch_reads += 1;
        ks.iter()
            .map(|k| {
                if lock {
                    self.locked_read(k)
                } else {
                    self.read(k)
                }
            })
            .collect()
    }
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), NvStxError> {
        self.queue(k, v, Expect::Any)
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), NvStxError> {
        self.queue(k, v, expected.map_or(Expect::Absent, Expect::Revision))
    }
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), NvStxError> {
        let key = k.encode(&self.scope)?;
        self.ops.push(Op {
            key,
            body: Vec::new(),
            expect: Expect::Any,
            head_revision: None,
            remove: true,
        });
        Ok(())
    }
    async fn guard(&mut self, g: Guard) -> Result<(), NvStxError> {
        match g {
            Guard::HeadCondition { bucket, key, cond } => {
                let head = self.read::<ObjectHead>(&ObjectHeadKey { bucket, key })?;
                if head_condition_holds(head.as_ref(), cond) {
                    Ok(())
                } else {
                    // as CP-019: a failed HeadCondition is a conflict, never a precondition code
                    Err(nv_stx_metadata::authority::conflict())
                }
            }
            // as CP-019's `fence_admits`: present, Active and at the admitted epoch, or LK_NAMESPACE_EPOCH_STALE
            Guard::NamespaceEpoch { expected } => {
                self.store.lock().unwrap().separate_fence_reads += 1;
                self.fence_check(expected)
            }
            // as CP-019: a present writer-lock record refuses (no lock can be honoured yet)
            Guard::NoWriterLock { bucket, key } => {
                let k = WriterLockKey { bucket, key }.encode(&self.scope)?;
                if self.store.lock().unwrap().rows.contains_key(&k) {
                    Err(refuse(err::ERR_FEATURE_DISABLED))
                } else {
                    Ok(())
                }
            }
            _ => Err(refuse(err::ERR_FEATURE_DISABLED)),
        }
    }
    async fn get_fenced<R: Record>(
        &mut self,
        k: &R::Key,
        expected: NamespaceEpoch,
    ) -> Result<Option<Versioned<R>>, NvStxError> {
        // as CP-019: the fence first, then the record, from one read
        self.fence_check(expected)?;
        self.read(k)
    }
    // WP-D0-13 task 6 PR-2: the committed rows of the partition after `after`, as CP-019 reads them (SEAM-03's own key
    // range and decoders), for CP-017's outbox consumer
    async fn outbox_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> Result<
        Vec<(
            nv_stx_metadata::authority::OutboxEventKey,
            nv_stx_metadata::records::outbox::OutboxEvent,
        )>,
        NvStxError,
    > {
        use nv_stx_metadata::authority::{OutboxEventKey, outbox_after_range};
        use nv_stx_metadata::records::outbox::OutboxEvent;
        let r = outbox_after_range(&self.scope, partition, after)?;
        let s = self.store.lock().unwrap();
        let mut out = Vec::new();
        for (k, (b, _)) in s.rows.range(r.start..r.end).take(limit as usize) {
            out.push((
                OutboxEventKey::decode_under(&self.scope, k)?,
                OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION)?,
            ));
        }
        Ok(out)
    }
    async fn commit(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, NvStxError> {
        let mut s = self.store.lock().unwrap();
        s.commits += 1;
        let n = s.commits;
        if marker.is_none() && !self.ops.is_empty() {
            return Err(refuse(err::ERR_FEATURE_DISABLED));
        }
        if let Some(mut hook) = s.before_commit.take() {
            hook(n, &mut s.rows);
            s.before_commit = Some(hook);
        }
        if s.conflict_on.contains(&n) {
            return Err(nv_stx_metadata::authority::conflict());
        }
        if s.ambiguous_on.contains(&n) {
            // as CP-019 reports it: outcome unknown, reconciled by the CommitId (SEAM-20 INV-ERR-13)
            let commit = marker.as_ref().unwrap().key().commit();
            return Err(nv_stx_metadata::authority::ambiguous_commit(&commit));
        }
        // every conditional write is checked first; any miss aborts the whole transaction
        for op in &self.ops {
            let current = s.rows.get(&op.key).map(|(_, r)| *r);
            let ok = match op.expect {
                Expect::Any => true,
                Expect::Absent => current.is_none(),
                Expect::Revision(r) => current == Some(r),
            };
            if !ok {
                return Err(nv_stx_metadata::authority::conflict());
            }
            // R8: the head carries the revision this commit assigns
            if op.head_revision.is_some() {
                let next = current.map_or(1, |r| r + 1);
                decode_object_head(&op.body, next).map_err(NvStxError::from)?;
            }
        }
        let mut marker_row = None;
        if let Some(m) = &marker {
            let key = m.key().encode(&self.scope)?;
            if s.rows.contains_key(&key) {
                return Err(nv_stx_metadata::authority::conflict());
            }
            let mut body = Vec::new();
            m.body().encode_body(&mut body)?;
            marker_row = Some((key, body));
        }
        for op in self.ops {
            if op.remove {
                s.rows.remove(&op.key);
                continue;
            }
            let rev = s.rows.get(&op.key).map_or(1, |(_, r)| r + 1);
            s.rows.insert(op.key, (op.body, rev));
        }
        if let (Some((k, b)), Some(m)) = (marker_row, marker) {
            let commit = m.key().commit();
            s.rows.insert(k, (b, 1));
            s.markers.push(m.body().clone());
            if s.applied_ambiguous_on.contains(&n) {
                // a store timeout after the write and before the ack: applied, outcome reported unknown
                return Err(nv_stx_metadata::authority::ambiguous_commit(&commit));
            }
        }
        Ok(CommitOutcome::Committed { commit_ts: 42 })
    }
    async fn rollback(self) -> Result<(), NvStxError> {
        Ok(())
    }
}

// ---------------------------------------------------------------- a virtual clock

pub(crate) struct TestPacer {
    base: Instant,
    skew: Mutex<Duration>,
    /// Added to the clock after every pause (a stalled retry).
    jump: Duration,
    pub(crate) pauses: Mutex<Vec<Duration>>,
}

impl TestPacer {
    pub(crate) fn new() -> Self {
        Self::jumping(Duration::ZERO)
    }
    fn jumping(jump: Duration) -> Self {
        Self {
            base: Instant::now(),
            skew: Mutex::new(Duration::ZERO),
            jump,
            pauses: Mutex::new(Vec::new()),
        }
    }
}

impl Pacer for TestPacer {
    fn now(&self) -> Instant {
        self.base + *self.skew.lock().unwrap()
    }
    fn pause(&self, d: Duration) -> impl Future<Output = ()> + Send {
        self.pauses.lock().unwrap().push(d);
        *self.skew.lock().unwrap() += d + self.jump;
        std::future::ready(())
    }
}

// ---------------------------------------------------------------- a kernel-minted context

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

/// The SEAM-05 §3.12 example selection: no transforms, encryption `none`, pipeline generation 1, profile `[0x0E; 16]`,
/// security domain `[0x0F; 16]`.
pub(crate) fn bucket_ctx() -> BucketContext {
    BucketContext {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        bucket_generation: BucketGeneration::new(1).unwrap(),
        pipeline_generation: PipelineGeneration::new(1).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes([14; 16]).unwrap(),
            mode: EncryptionSummary::None,
            security_domain: SecurityDomainId::from_bytes([15; 16]).unwrap(),
        },
    }
}

pub(crate) fn context() -> Arc<RequestContext> {
    context_with(bucket_ctx(), TrustClass::TrustedInfrastructure)
}

pub(crate) fn context_with(b: BucketContext, trust_class: TrustClass) -> Arc<RequestContext> {
    context_at(b, trust_class, 4)
}

/// [`context_with`] at policy generation `policy`.
pub(crate) fn context_at(
    b: BucketContext,
    trust_class: TrustClass,
    policy: u64,
) -> Arc<RequestContext> {
    let auth = AuthenticatedNamespaceAuthority::for_test(
        ns(2),
        Some(EndpointBinding {
            endpoint: EndpointId::from_bytes([5; 16]).unwrap(),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: PrincipalId::from_bytes([6; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes([1; 16]).unwrap()),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        NamespaceProfileRef {
            profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class,
        },
        PolicyGeneration::new(policy).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    );
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([8; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    let local = LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([10; 16]).unwrap(),
            generation: AdmissionGeneration::new(1).unwrap(),
            service: issuer,
        },
    };
    mint_request_context(
        &auth,
        &local,
        RequestParts {
            request_id: RequestId::from_bytes([11; 16]).unwrap(),
            target_scope: ns(2),
            operation: OperationCode(1),
            access: AccessClass::Write,
            bucket: Some(OwnedBucket {
                scope: BucketScope {
                    ns: ns(2),
                    bucket: b.bucket,
                },
                context: b,
            }),
            object: None,
            authorized_range: None,
            writer: None,
            placement: None,
            deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        },
    )
    .unwrap()
}

// ---------------------------------------------------------------- fixtures

pub(crate) const KEY: &[u8] = b"photos/a.jpg";
const PLACEMENT_GENERATION: u64 = 7;
/// SEAM-05 §3.12's literal pipeline digest of the example selection (Python `hashlib`, #515).
const PIPELINE_DIGEST_HEX: &str =
    "358fa5741531a7db3104902914feadf56a0f9a8eecf8b6679e500228f9f48a14";

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn receipt(id: u8, len: u64, namespace: u8) -> DurabilityReceipt {
    DurabilityReceipt {
        receipt_version: 1,
        record_id: RecordId::from_bytes([id; 16]).unwrap(),
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([namespace; 16]).unwrap(),
        security_domain: SecurityDomainId::from_bytes([15; 16]).unwrap(),
        node: NodeId::from_bytes([8; 16]).unwrap(),
        locator: RecordLocatorV1 {
            span_len: 8192,
            offset: (u64::from(id) + 1) * 8192,
            segment_generation: 1,
            pool_id: [0x31; 16],
            allocation_id: [0x32; 16],
            segment_id: [0x33; 16],
            prefix_crc: 7,
        },
        allocation_generation: 1,
        logical_length: len,
        stored_length: len,
        prefix_crc32c: 0x1111_1111,
        payload_crc32c: 0x2222_2222 ^ u32::from(id),
        representation: StoreRepresentation {
            representation_version: 1,
            chunking: DmReprTag {
                code: 0x0301,
                version: 1,
            },
            checksum_code: 1,
            compression: DmReprTag {
                code: 0x0101,
                version: 1,
            },
            encryption: DmReprTag {
                code: 0x0201,
                version: 1,
            },
        },
        flush_profile: FlushProfile::XfsBufferedFdatasync,
        qualification: Qualification::DevelopmentOnly,
        sync_seq: 1,
        writer_epoch: 1,
        staging_lease_id: StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
        provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
        scope_capability: ScopedCapabilityId::from_bytes([0x43; 16]).unwrap(),
    }
}

/// One publication's inputs. Generation, commit, manifest and record IDs are pairwise distinct (plan §14 L-4).
pub(crate) struct Case {
    pub(crate) put: PutRequest,
    pub(crate) verdict: PermitVerdict,
    pub(crate) receipts: Vec<DurabilityReceipt>,
    pub(crate) commit: CommitId,
    pub(crate) manifest: ManifestId,
    pub(crate) placement_generation: u64,
    /// D37 K2: the proof of this case's RecordOwner intents, written once: by [`Case::intents_in`] into the
    /// authority under test, or else on the first [`Case::req`] into a scratch authority of its own (the publication
    /// never reads the intent rows, and the double's exact begin/commit/marker/row counts and commit-numbered faults
    /// stay the publication's own).
    pub(crate) intents: std::sync::OnceLock<IntentsWritten>,
}

/// Runs a future that never waits (the [`Mem`] double's) to completion on the calling thread, inside or outside a
/// runtime.
pub(crate) fn ready<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    match f
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("the Mem double never waits"),
    }
}

/// The intent commit of a case: distinct from every case's publication commit (`[commit; 16]`) and from every other
/// case's intent commit.
fn intent_commit(generation: u8, commit: u8) -> CommitId {
    let mut b = [0x1C; 16];
    b[1] = generation;
    b[2] = commit;
    CommitId::from_bytes(b).unwrap()
}

/// D37 K2: writes the RecordOwner intents of `receipts` for (`put`'s object and generation) into `md` through
/// [`write_intents`], one CommitId per intent transaction minted as the tests mint others.
pub(crate) fn intents_for(
    md: &Mem,
    ctx: &RequestContext,
    put: &PutRequest,
    receipts: &[DurabilityReceipt],
    commit: u8,
) -> Result<IntentsWritten, NvStxError> {
    let g = put.generation.as_bytes()[0];
    let commit_ids = (0..intent_txns(receipts.len()))
        .map(|n| intent_commit(g, commit.wrapping_add(u8::try_from(n).unwrap())))
        .collect();
    let args = IntentArgs {
        bucket: put.bucket,
        key: put.key.clone(),
        generation: put.generation,
        records: receipts
            .iter()
            .map(|r| (r.record_id, r.staging_lease_id))
            .collect(),
        commit_ids,
    };
    ready(write_intents(md, &scope(ctx), &args))
}

/// The first record byte of a case of `generation`: `0x80 + 8 × (generation mod 16)`, eight records per case.
fn first_record(generation: u8) -> u8 {
    0x80 + ((generation & 0x0F) << 3)
}

impl Case {
    /// Generation `generation`, commit `commit`, manifest `generation + 0x60`, and the records of `lens`, numbered
    /// from [`first_record`] (fresh per generation, as a real minter's are, so two cases never share a record).
    pub(crate) fn new(generation: u8, commit: u8, lens: &[u64]) -> Self {
        let receipts: Vec<_> = lens
            .iter()
            .zip(first_record(generation)..)
            .map(|(l, id)| receipt(id, *l, 2))
            .collect();
        let len = lens.iter().sum();
        let commit = CommitId::from_bytes([commit; 16]).unwrap();
        Self {
            put: PutRequest {
                bucket: BucketId::from_bytes([3; 16]).unwrap(),
                key: ObjectKey::from_wire_bytes(KEY).unwrap(),
                len,
                conditional: PutCondition::None,
                generation: InternalGenerationId::from_bytes([generation; 16]).unwrap(),
                metadata: PutMetadata::default(),
            },
            verdict: PermitVerdict::for_test(commit, len),
            receipts,
            commit,
            manifest: ManifestId::from_bytes([generation.wrapping_add(0x60); 16]).unwrap(),
            placement_generation: PLACEMENT_GENERATION,
            intents: std::sync::OnceLock::new(),
        }
    }
    /// D37 K2: writes this case's intents into `md`, the authority under test (a reader of the intents, the sweep,
    /// finds them there), and keeps the proof for [`Case::req`]. Before the first `req`; once per case.
    pub(crate) fn intents_in(&self, md: &Mem, ctx: &RequestContext) {
        let w = intents_for(md, ctx, &self.put, &self.receipts, self.commit_byte()).unwrap();
        assert!(
            self.intents.set(w).is_ok(),
            "the case's intents are written once, before its first req"
        );
    }
    /// The proof [`Case::req`] passes: [`Case::intents_in`]'s, or one written into a scratch authority. `None` for a
    /// case without records (an empty or inline body needs none).
    pub(crate) fn proof(&self, ctx: &RequestContext) -> Option<&IntentsWritten> {
        if self.receipts.is_empty() {
            return None;
        }
        Some(self.intents.get_or_init(|| {
            intents_for(
                &Mem::default(),
                ctx,
                &self.put,
                &self.receipts,
                self.commit_byte(),
            )
            .unwrap()
        }))
    }
    fn commit_byte(&self) -> u8 {
        self.commit.as_bytes()[0]
    }
    /// D37 K2: page `page` of this case's manifest, in its object's group (where `publish` writes it).
    pub(crate) fn page_key(&self, page: u32) -> ManifestPageKey {
        ManifestPageKey {
            bucket: self.put.bucket,
            key: self.put.key.clone(),
            manifest: self.manifest,
            page,
        }
    }
    /// D37 K2: `record`'s directory entry in this case's object group (where `publish` writes it).
    pub(crate) fn dir_key(&self, record: RecordId) -> RecordDirectoryKey {
        RecordDirectoryKey {
            bucket: self.put.bucket,
            key: self.put.key.clone(),
            record,
        }
    }
    pub(crate) fn with(mut self, cond: PutCondition) -> Self {
        self.put.conditional = cond;
        self
    }
    pub(crate) fn with_metadata(mut self, metadata: PutMetadata) -> Self {
        self.put.metadata = metadata;
        self
    }
    pub(crate) fn req<'a>(&'a self, ctx: &'a RequestContext) -> PublishRequest<'a> {
        PublishRequest {
            ctx,
            put: &self.put,
            verdict: &self.verdict,
            commit_id: self.commit,
            manifest_id: self.manifest,
            receipts: &self.receipts,
            inline: None,
            etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
            committed_at_ns: 1_762_000_000_000_000_000,
            placement_generation: self.placement_generation,
            chunks: &[],
            audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x22; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x23; 16]).unwrap(),
            staged_event_id: Some(nv_stx_types::id::OutboxEventId::from_bytes([0x24; 16]).unwrap()),
            committed_event_id: None,
            gate: None,
            intents: self.proof(ctx),
        }
    }
}

pub(crate) fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(f)
}

fn run(md: &Mem, ctx: &RequestContext, c: &Case) -> Result<PublishOutcome, NvStxError> {
    block_on(publish_paced(md, &c.req(ctx), &TestPacer::new()))
}

fn run_paced(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    p: &TestPacer,
) -> Result<PublishOutcome, NvStxError> {
    block_on(publish_paced(md, &c.req(ctx), p))
}

fn scope(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap()
}

/// Reads one row back through the metadata crate's own decoder.
pub(crate) fn read<R: Record>(md: &Mem, ctx: &RequestContext, k: &R::Key) -> Option<Versioned<R>> {
    MemTxn {
        store: md.0.clone(),
        scope: scope(ctx),
        ops: vec![],
    }
    .read::<R>(k)
    .unwrap()
}

/// WP-D0-13 task 6: every `gc.handoff` event in the outbox, as (partition, commit order, payload), read back through
/// SEAM-03's outbox codec and the payload's own decoder; other classes are skipped.
pub(crate) fn handoffs(
    md: &Mem,
    ctx: &RequestContext,
) -> Vec<(u16, u64, super::gc_handoff::Handoff)> {
    use nv_stx_metadata::records::outbox::OutboxEvent;
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for p in 0..nv_stx_metadata::authority::OUTBOX_PARTITIONS {
        let r = nv_stx_metadata::authority::outbox_after_range(&scope(ctx), p, 0).unwrap();
        for (k, (b, _)) in s.rows.range(r.start..r.end) {
            let ev = OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap();
            if ev.r#type == "nvstx.gc.handoff.v1" {
                let order = u64::from_be_bytes(k[k.len() - 24..k.len() - 16].try_into().unwrap());
                out.push((
                    p,
                    order,
                    super::gc_handoff::Handoff::decode(&ev.data).unwrap(),
                ));
            }
        }
    }
    out
}

/// WP-D1-07 task 5 slice 2: every `object.committed` event in the outbox, as (partition, commit order, payload), read
/// back through SEAM-03's outbox codec and the payload's own decoder; other classes are skipped.
pub(crate) fn committed_events(
    md: &Mem,
    ctx: &RequestContext,
) -> Vec<(u16, u64, crate::pipeline::committed_event::Committed)> {
    use nv_stx_metadata::records::outbox::OutboxEvent;
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for p in 0..nv_stx_metadata::authority::OUTBOX_PARTITIONS {
        let r = nv_stx_metadata::authority::outbox_after_range(&scope(ctx), p, 0).unwrap();
        for (k, (b, _)) in s.rows.range(r.start..r.end) {
            let ev = OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap();
            if ev.r#type == "nvstx.object.committed.v1" {
                let order = u64::from_be_bytes(k[k.len() - 24..k.len() - 16].try_into().unwrap());
                out.push((
                    p,
                    order,
                    crate::pipeline::committed_event::Committed::decode(&ev.data).unwrap(),
                ));
            }
        }
    }
    out
}

/// WP-D1-07 task 5 slice 2 (SEAM-05 §3.28, W6): a publication that names an `object.committed` event ID writes the event
/// in its own transaction, in the audit event's partition at the next commit order, decoding to this version; one
/// that names none (every node without a consumer) writes none.
#[test]
fn object_committed_commits_with_the_version_only_when_named() {
    let ctx = context();
    let c = Case::new(0x11, 0x61, &[4096, 100]);
    let none = Mem::default();
    run(&none, &ctx, &c).unwrap();
    assert!(committed_events(&none, &ctx).is_empty());

    let md = Mem::default();
    let mut req = c.req(&ctx);
    req.committed_event_id = Some(nv_stx_types::id::OutboxEventId::from_bytes([0x25; 16]).unwrap());
    let out = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    let at = out.audit.unwrap();
    let want = crate::pipeline::committed_event::Committed {
        bucket: c.put.bucket,
        key: c.put.key.clone(),
        generation: c.put.generation,
        commit_id: c.commit,
        version_seq: out.version_seq,
        length: 4196,
    };
    assert_eq!(
        committed_events(&md, &ctx),
        vec![(at.partition, at.commit_order + 1, want)]
    );
}

/// Resolves the current version of [`KEY`] as the X5-c3 GET does: one read snapshot, `ReadSnapshot::resolve`.
pub(crate) fn resolve_current(md: &Mem, ctx: &RequestContext) -> VersionRecordView {
    block_on(async {
        let mut snap = md.read_snapshot(&scope(ctx), None).await.unwrap();
        snap.resolve(&ObjectSelector {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            version: nv_stx_types::PublicVersionSelector::Current,
        })
        .await
        .unwrap()
    })
}

pub(crate) fn head_key() -> ObjectHeadKey {
    ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
    }
}

fn version_key(generation: u8) -> ObjectVersionKey {
    ObjectVersionKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: InternalGenerationId::from_bytes([generation; 16]).unwrap(),
    }
}

fn row<R: Record>(ctx: &RequestContext, k: &R::Key, v: &R) -> (Vec<u8>, Vec<u8>) {
    let mut b = Vec::new();
    v.encode_body(&mut b).unwrap();
    (k.encode(&scope(ctx)).unwrap(), b)
}

/// (begins, commits, markers, rows)
fn counts(md: &Mem) -> (usize, usize, usize, usize) {
    let s = md.0.lock().unwrap();
    (s.begins, s.commits, s.markers.len(), s.rows.len())
}

fn sha(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&SHA256, b).as_ref());
    out
}

// ---------------------------------------------------------------- WP-D0-13 task 5: the namespace fence

/// ALLOW (tenancy): the fence present, `Active` and at the admitted epoch, with no writer lock: the PUT commits.
#[test]
fn a_put_commits_under_an_active_fence_at_its_epoch() {
    let ctx = context();
    let md = Mem::default();
    seed_fence(&md, &ctx, &NamespaceFence::active(1));
    let out = run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    assert_eq!(out.version_seq, 1);
    assert_eq!(counts(&md).1, 1);
    // the D36 fold: the fence is read with the BucketRecord (`get_fenced`), never by a round trip of its own
    assert_eq!(md.0.lock().unwrap().separate_fence_reads, 0);
}

/// DENY (tenancy): an absent fence, another epoch (a stale admission) and every non-Active state refuse the PUT
/// with `LK_NAMESPACE_EPOCH_STALE` before its commit; nothing is written.
#[test]
fn a_put_is_refused_by_an_absent_stale_or_inactive_fence() {
    let ctx = context();
    let suspended = NamespaceFence {
        fence_state: FenceState::Suspended as i32,
        ..NamespaceFence::active(1)
    };
    let promoting = NamespaceFence {
        fence_state: FenceState::Promoting as i32,
        restore_id: vec![7; 16],
        ..NamespaceFence::active(1)
    };
    let fenced = NamespaceFence {
        fence_state: FenceState::Fenced as i32,
        successor_ref: b"dr-b".to_vec(),
        ..NamespaceFence::active(1)
    };
    for fence in [
        None,
        Some(NamespaceFence::active(2)),
        Some(suspended),
        Some(promoting),
        Some(fenced),
    ] {
        let md = Mem::default();
        match &fence {
            Some(f) => seed_fence(&md, &ctx, f),
            None => md.0.lock().unwrap().enforce_fence = true,
        }
        let rows = md.0.lock().unwrap().rows.len();
        let e = run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap_err();
        assert_eq!(
            e.code(),
            nv_stx_errors::lk::LK_NAMESPACE_EPOCH_STALE,
            "{fence:?}"
        );
        assert_eq!(counts(&md).1, 0, "no commit");
        assert_eq!(md.0.lock().unwrap().rows.len(), rows, "nothing written");
    }
}

/// DENY: a writer-lock record for the key refuses the PUT (`ERR_FEATURE_DISABLED`), never read as "no lock"; the
/// same lock on another key does not.
#[test]
fn a_writer_lock_record_refuses_the_put_of_its_key_only() {
    let ctx = context();
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let lock_on = |md: &Mem, key: ObjectKey| {
        let k = WriterLockKey {
            bucket: head_key().bucket,
            key,
        }
        .encode(&scope)
        .unwrap();
        md.0.lock().unwrap().rows.insert(k, (vec![1], 1));
    };
    let md = Mem::default();
    seed_fence(&md, &ctx, &NamespaceFence::active(1));
    lock_on(&md, ObjectKey::from_wire_bytes(b"another-key").unwrap());
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    let md = Mem::default();
    seed_fence(&md, &ctx, &NamespaceFence::active(1));
    lock_on(&md, head_key().key);
    let e = run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap_err();
    assert_eq!(e.code(), err::ERR_FEATURE_DISABLED);
    assert_eq!(counts(&md).1, 0);
}

// ---------------------------------------------------------------- PRESERVE

/// P1 PRESERVE: a first PUT of two records writes the §3 record set, every row through SEAM-03's own decoder, field 64
/// absent; and every fact the X5-c3 GET reads back holds on what was written (plan §3).
#[test]
fn preserve_first_put_writes_the_record_set() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[4096, 100]);
    let out = run(&md, &ctx, &c).unwrap();
    assert_eq!((out.version_seq, out.commit_ts), (1, 42));
    // head, version, order, release, page, two directory entries, the marker, and (E11, WP-D0-11 (e)) the outbox
    // event with its partition head
    assert_eq!(counts(&md), (1, 1, 1, 10));
    // E11: the transaction's audit.required outbox event is the T1 io.object.published record of this version, read
    // back through SEAM-03's outbox codec and SEAM-18's audit codec (independent of the producer's builder)
    let at = out.audit.unwrap();
    assert_eq!(at.commit_order, 1, "the partition's first event");
    let ev = read::<nv_stx_metadata::records::outbox::OutboxEvent>(
        &md,
        &ctx,
        &nv_stx_metadata::authority::OutboxEventKey {
            partition: at.partition,
            commit_order: at.commit_order,
            event: nv_stx_types::id::OutboxEventId::from_bytes([0x22; 16]).unwrap(),
        },
    )
    .unwrap()
    .record;
    assert_eq!(ev.r#type, "nvstx.audit.required.v1");
    assert_eq!(ev.commit_id, c.commit.as_bytes().to_vec());
    let audit = nv_stx_telemetry::audit::decode(&ev.data).unwrap();
    let a = audit.event();
    assert_eq!(
        a.kind_code,
        nv_stx_telemetry::audit::kinds::IO_OBJECT_PUBLISHED
    );
    assert_eq!(a.event_id, vec![0xA3; 16]);
    let stream = a.stream.as_ref().unwrap();
    assert_eq!(
        stream.stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T1 as i32
    );
    assert_eq!(stream.partition, at.partition.to_be_bytes().to_vec());
    match a.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(nv_stx_telemetry::audit::proto::audit_details::Details::IoObjectPublished(p)) => {
            assert_eq!(p.commit_id, c.commit.as_bytes().to_vec());
            assert_eq!(p.internal_generation, vec![0x11; 16]);
            assert_eq!((p.public_version_id.as_str(), p.version_seq), ("null", 1));
        }
        other => panic!("not io.object.published details: {other:?}"),
    }

    let h = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!((h.revision, h.record.head_revision), (1, 1));
    assert_eq!(h.record.current, vec![0x11; 16]);
    assert_eq!(h.record.current_kind, EntryKind::Object as i32);
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(0x11))
        .unwrap()
        .record;
    assert!(v.provider_attachment.is_empty(), "field 64 absent (R5)");
    assert_eq!(v.kind, EntryKind::Object as i32);
    assert_eq!(v.public_version, PublicVersionKind::Null as i32);
    assert_eq!(v.logical_length, 4196);
    assert_eq!(v.commit_id, vec![0x61; 16]);
    assert_eq!(v.placement_generation, PLACEMENT_GENERATION);
    assert_eq!(v.binding_set_generation, 0);
    let r = v.representation.as_ref().unwrap();
    assert_eq!(hex(&r.pipeline_digest), PIPELINE_DIGEST_HEX);
    // R19: field 21 is the verdict's digest (here the test verdict's [0xAB; 32]), and the GET's resolve reports it
    assert_eq!(v.payload_digest(), Some(*c.verdict.digest()));
    assert_eq!(resolve_current(&md, &ctx).payload_sha256, Some([0xAB; 32]));
    let order = read::<ObjectVersionOrder>(
        &md,
        &ctx,
        &ObjectVersionOrderKey {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            version_seq: 1,
        },
    )
    .unwrap()
    .record;
    assert_eq!(order.generation, vec![0x11; 16]);
    // the GET releases only a Released version (get.rs L627-642)
    let rel = read::<VersionReleaseRow>(
        &md,
        &ctx,
        &VersionReleaseRowKey {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            generation: InternalGenerationId::from_bytes([0x11; 16]).unwrap(),
        },
    )
    .unwrap()
    .record;
    assert_eq!(rel.release_state, ReleaseStateCode::Released as i32);
    let m = md.0.lock().unwrap().markers[0].clone();
    assert_eq!(
        (m.outcome, m.generation.clone()),
        (MarkerOutcome::Committed as i32, vec![0x11; 16])
    );

    // the manifest root, checked as the reader checks it (get.rs L652-697)
    let root = v.manifest_root.as_ref().unwrap();
    assert_eq!((root.page_count, root.page_format_version), (1, 1));
    assert_eq!(root.manifest_id, vec![0x71; 16]);
    let page = read::<ManifestPageBody>(&md, &ctx, &c.page_key(0))
        .unwrap()
        .record;
    let digest: [u8; 32] = root.root_digest.as_slice().try_into().unwrap();
    let p = verify_root(page.as_bytes(), &digest, AuthTagPolicy::Absent, &sha).unwrap();
    assert_eq!(sha(page.as_bytes()), digest);
    assert_eq!(p.manifest_id, [0x71; 16]);
    assert_eq!((p.tenant_id, p.namespace_id), ([1; 16], [2; 16]));
    assert_eq!(p.object_logical_length, v.logical_length);
    assert!(!p.assembly && p.root);
    let Entries::Leaf(leaves) = p.entries else {
        panic!("a ROOT leaf page")
    };
    assert_eq!(leaves.len(), 2);
    let mut at = 0;
    for (leaf, rc) in leaves.iter().zip(&c.receipts) {
        assert_eq!(leaf.logical_offset, at);
        at += leaf.logical_length;
        assert_eq!(leaf.record_logical_offset, 0);
        let e = read::<RecordDirectoryEntry>(
            &md,
            &ctx,
            &c.dir_key(RecordId::from_bytes(leaf.record_id).unwrap()),
        )
        .unwrap()
        .record;
        assert_eq!(e.record_id, leaf.record_id.to_vec());
        assert_eq!(leaf.record_logical_length, e.logical_length);
        assert_eq!(e.logical_length, e.stored_length);
        let rep = e.representation.as_ref().unwrap();
        assert_eq!(
            (
                rep.encryption.as_ref().unwrap().code,
                rep.compression.as_ref().unwrap().code,
                rep.chunking.as_ref().unwrap().code
            ),
            (0x0201, 0x0101, 0x0301)
        );
        assert_eq!(e.security_domain.len(), 16);
        assert_eq!(e.placements.len(), 1);
        assert_eq!(
            decode_locator(&e.placements[0].locator).unwrap(),
            rc.locator
        );
        assert_eq!(e.placements[0].placement_generation, PLACEMENT_GENERATION);
        assert_eq!(e.payload_crc32c, rc.payload_crc32c);
        assert_eq!(e.live_generation, 1);
    }
    assert_eq!(at, v.logical_length);
}

/// P2 PRESERVE: a second PUT over the head bumps the sequence and the head revision (R8), and keeps the first version
/// (E10).
#[test]
fn preserve_second_put_follows_r8() {
    let ctx = context();
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    let out = run(&md, &ctx, &Case::new(0x12, 0x62, &[20])).unwrap();
    assert_eq!(out.version_seq, 2);
    let h = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!((h.revision, h.record.head_revision), (2, 2));
    assert_eq!(h.record.current, vec![0x12; 16]);
    assert_eq!(h.record.last_version_seq, 2);
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).is_some());
    assert_eq!(counts(&md).2, 2);
}

/// P3 PRESERVE: an empty object publishes one ROOT leaf with zero entries (SEAM-04) and no directory entry.
#[test]
fn preserve_empty_object_publishes() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[]);
    let out = run(&md, &ctx, &c).unwrap();
    assert_eq!(out.version_seq, 1);
    // head, version, order, release, page, the marker, and (E11) the outbox event with its partition head
    assert_eq!(counts(&md), (1, 1, 1, 8));
    let page = read::<ManifestPageBody>(&md, &ctx, &c.page_key(0))
        .unwrap()
        .record;
    let p = decode_manifest_page(page.as_bytes(), AuthTagPolicy::Absent).unwrap();
    assert_eq!(p.object_logical_length, 0);
    assert!(matches!(p.entries, Entries::Leaf(ref l) if l.is_empty()));
}

fn two_entries() -> PutMetadata {
    PutMetadata {
        content_type: b"image/jpeg".to_vec(),
        user_metadata: vec![
            (b"camera".to_vec(), b"x100v".to_vec()),
            (b"color".to_vec(), b"blue sky".to_vec()),
        ],
    }
}

/// PRESERVE (WP-D1-07 slice 2 part B): a PUT's `Content-Type` and `x-amz-meta-*` (SEAM-08 `PutTarget` 5 and 6) are
/// stored in ObjectVersion fields 10 and 12 as carried, entries in their order, and the resolved current version
/// (the snapshot a GET or HEAD plans from) returns them.
#[test]
fn put_metadata_is_stored_in_the_version() {
    let ctx = context();
    let md = Mem::default();
    run(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[10]).with_metadata(two_entries()),
    )
    .unwrap();
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(0x11))
        .unwrap()
        .record;
    assert_eq!(v.content_type, b"image/jpeg");
    let stored: Vec<_> = v
        .user_metadata
        .iter()
        .map(|e| (e.name.as_slice(), e.value.as_slice()))
        .collect();
    assert_eq!(
        stored,
        [
            (&b"camera"[..], &b"x100v"[..]),
            (&b"color"[..], &b"blue sky"[..])
        ]
    );
    assert!(v.system_metadata.is_empty());
    // the resolved view a GET's head is built from (SEAM-08 HeadConfirm 7 and 9) carries both
    let view = resolve_current(&md, &ctx);
    assert_eq!(view.content_type.as_deref(), Some(&b"image/jpeg"[..]));
    assert_eq!(
        view.user_metadata,
        vec![
            (b"camera".to_vec(), b"x100v".to_vec()),
            (b"color".to_vec(), b"blue sky".to_vec()),
        ]
    );
}

/// PRESERVE: a PUT without metadata stores none: an empty content type and no entries (the defaults a GET renders as no
/// header), never a filler value.
#[test]
fn put_without_metadata_stores_none() {
    let ctx = context();
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(0x11))
        .unwrap()
        .record;
    assert!(v.content_type.is_empty());
    assert!(v.user_metadata.is_empty());
}

/// DENY: metadata over SEAM-03 R3 (names plus values above 2 KiB, or a content type above 1 KiB), which the exec
/// server's `validate_target` refuses first, is still refused at the publication by `encode_body`, and nothing is
/// written: storage never stores a version a GET would refuse.
#[test]
fn deny_over_bound_metadata_publishes_nothing() {
    let ctx = context();
    for metadata in [
        PutMetadata {
            content_type: Vec::new(),
            user_metadata: vec![(b"big".to_vec(), vec![b'v'; 2_046])],
        },
        PutMetadata {
            content_type: vec![b't'; 1_025],
            user_metadata: Vec::new(),
        },
    ] {
        let md = Mem::default();
        let c = Case::new(0x11, 0x61, &[10]).with_metadata(metadata);
        assert!(run(&md, &ctx, &c).is_err());
        let (_, commits, markers, rows) = counts(&md);
        assert_eq!((commits, markers, rows), (0, 0, 0));
    }
}

/// P4 PRESERVE (CT-IO-59 PRESERVE, W6 half; INV-IO-54): the generation is the `PutRequest`'s (the token-bound
/// `PutTarget.generation`), byte for byte, everywhere it is written, and never the commit, manifest or record bytes. The
/// versionId half waits for a versioning provider (D37); `WriteContext.generation` is D9-3's.
#[test]
fn ct_io_59_preserve_generation_is_adopted() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[10]);
    let out = run(&md, &ctx, &c).unwrap();
    let g = vec![0x11; 16];
    assert_eq!(out.generation, c.put.generation);
    assert_eq!(out.generation.as_bytes().to_vec(), g);
    let h = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap().record;
    assert_eq!(
        (h.current.clone(), h.null_version.clone()),
        (g.clone(), g.clone())
    );
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(0x11))
        .unwrap()
        .record;
    assert_eq!(v.generation, g);
    let rel = VersionReleaseRowKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: c.put.generation,
    };
    assert!(read::<VersionReleaseRow>(&md, &ctx, &rel).is_some());
    let order = read::<ObjectVersionOrder>(
        &md,
        &ctx,
        &ObjectVersionOrderKey {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            version_seq: 1,
        },
    )
    .unwrap()
    .record;
    assert_eq!(order.generation, g);
    assert_eq!(md.0.lock().unwrap().markers[0].generation, g);
    for other in [[0x61u8; 16], [0x71; 16], [first_record(0x11); 16]] {
        assert_ne!(g, other.to_vec());
    }
}

/// P5 PRESERVE (CT-IO-03, G3 holding): `If-None-Match: *` with no head, then `If-Match` with the current ETag.
#[test]
fn ct_io_03_g3_holds() {
    let ctx = context();
    let md = Mem::default();
    run(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[10]).with(PutCondition::IfNoneMatchAny),
    )
    .unwrap();
    let etag = b"\"0123456789abcdef0123456789abcdef\"".to_vec();
    let out = run(
        &md,
        &ctx,
        &Case::new(0x12, 0x62, &[10]).with(PutCondition::IfMatch(etag)),
    )
    .unwrap();
    assert_eq!(out.version_seq, 2);
    assert_eq!(counts(&md).2, 2);
}

/// P6 PRESERVE (unit half of CT-IO-55): an `If-None-Match: *` PUT whose first commit conflicts on a non-head guard key
/// is retried with every guard re-evaluated and commits once; the wait follows `io.publish_conflict`.
#[test]
fn ct_io_55_conflict_retried_then_committed() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().conflict_on.insert(1);
    let p = TestPacer::new();
    let c = Case::new(0x11, 0x61, &[10]).with(PutCondition::IfNoneMatchAny);
    let out = run_paced(&md, &ctx, &c, &p).unwrap();
    assert_eq!(out.version_seq, 1);
    let (begins, commits, markers, _) = counts(&md);
    assert_eq!((begins, commits, markers), (2, 2, 1));
    let pauses = p.pauses.lock().unwrap().clone();
    assert_eq!(pauses.len(), 1);
    assert!(pauses[0] <= Duration::from_millis(1));
}

// ---------------------------------------------------------------- DENY

/// D1 DENY: receipts that do not tile the declared length publish nothing and open no transaction. The receipts are
/// the engine's own (a client body of the wrong length was refused by the PUT session), so this is a wiring fault:
/// `ERR_INTERNAL`, never a peer's protocol violation (#624 review S1).
#[test]
fn deny_untiled_length_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    let mut c = Case::new(0x11, 0x61, &[10]);
    c.put.len = 11;
    c.verdict = PermitVerdict::for_test(c.commit, 11);
    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert_eq!(counts(&md), (0, 0, 0, 0));
}

/// DeleteBucket committed after the lb's decision (cp-019 `bucket_admin.rs`'s recorded race): the bucket's record is
/// `Deleting`. DENY: the PUT is the concealed not-found, as an absent bucket, and publishes nothing (no commit, no
/// marker, only the bucket's own row). PRESERVE: the same PUT on the `Active` bucket publishes.
#[test]
fn deleting_bucket_refuses_the_put_as_not_found() {
    use crate::pipeline::multipart::tests::seed_bucket_in;
    use nv_stx_metadata::records::policy_state::{BucketState, Versioning};
    let ctx = context();
    let md = Mem::default();
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Deleting);
    let c = Case::new(0x11, 0x61, &[10]);
    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    let (_, commits, markers, rows) = counts(&md);
    assert_eq!((commits, markers, rows), (0, 0, 1), "nothing published");

    let md = Mem::default();
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Active);
    let out = run(&md, &ctx, &c).unwrap();
    assert_eq!(out.generation, c.req(&ctx).put.generation);
    assert_eq!(md.0.lock().unwrap().markers.len(), 1);
}

/// D1b DENY (#624 review S1): the engine's own values out of bounds are wiring faults, `ERR_INTERNAL`, each refused
/// before any transaction opens: an ETag of 65 bytes, and receipts whose logical lengths overflow u64. PRESERVE: each
/// case's neighbour one field away publishes (an ETag of exactly 64 bytes), so neither refusal is vacuous.
#[test]
fn deny_engine_wiring_faults_are_internal() {
    let ctx = context();
    let publish_with_etag = |md: &Mem, c: &Case, etag: Vec<u8>| {
        let mut r = c.req(&ctx);
        r.etag = etag;
        block_on(publish_paced(md, &r, &TestPacer::new()))
    };

    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[10]);
    let e = publish_with_etag(&md, &c, vec![b'e'; 65]).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL, "a 65-byte ETag");
    assert_eq!(counts(&md).0, 0, "no transaction for a 65-byte ETag");
    let out = publish_with_etag(&md, &c, vec![b'e'; 64]).expect("a 64-byte ETag publishes");
    assert_eq!(out.version_seq, 1);
    assert_eq!(counts(&md).1, 1, "one commit");

    // two receipts whose lengths sum past u64::MAX (stored = logical, so the representation check passes)
    let md = Mem::default();
    let mut c = Case::new(0x12, 0x62, &[10, 1]);
    c.receipts[0].logical_length = u64::MAX;
    c.receipts[0].stored_length = u64::MAX;
    c.put.len = u64::MAX;
    c.verdict = PermitVerdict::for_test(c.commit, u64::MAX);
    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL, "overflowing receipt lengths");
    assert_eq!(counts(&md), (0, 0, 0, 0));
}

/// D2 DENY: a receipt of another namespace never reaches a publication (INV-IO-14).
#[test]
fn deny_foreign_namespace_receipt_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    let mut c = Case::new(0x11, 0x61, &[10]);
    c.receipts[0].namespace = NamespaceId::from_bytes([9; 16]).unwrap();
    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert_eq!(counts(&md), (0, 0, 0, 0));
}

/// D3 DENY: a receipt of another security domain, a second staging lease, a repeated record, a non-raw representation
/// and a stored length other than the logical length are each refused before any transaction (INV-IO-13; plan §3).
#[test]
fn deny_receipt_wiring_faults_publish_nothing() {
    let ctx = context();
    type Fault = fn(&mut Vec<DurabilityReceipt>);
    let faults: [(&str, Fault); 5] = [
        ("domain", |r| {
            r[1].security_domain = SecurityDomainId::from_bytes([0x16; 16]).unwrap()
        }),
        ("lease", |r| {
            r[1].staging_lease_id = StagingLeaseId::from_bytes([0x44; 16]).unwrap()
        }),
        ("duplicate", |r| r[1].record_id = r[0].record_id),
        ("representation", |r| {
            r[1].representation.compression = DmReprTag {
                code: 0x0102,
                version: 1,
            }
        }),
        ("stored length", |r| r[1].stored_length += 64),
    ];
    for (name, fault) in faults {
        let md = Mem::default();
        let mut c = Case::new(0x11, 0x61, &[10, 20]);
        fault(&mut c.receipts);
        let e = run(&md, &ctx, &c).unwrap_err();
        assert_eq!(e.code(), err::ERR_INTERNAL, "{name}");
        assert_eq!(counts(&md), (0, 0, 0, 0), "{name}");
    }
}

/// D4 DENY (CT-IO-03, G3 failing alone): `If-None-Match: *` over a current head, an `If-Match` that differs, and an
/// `If-Match` over an absent head each give `IO_PRECONDITION_FAILED` after one begin and write nothing.
#[test]
fn ct_io_03_g3_fails_alone() {
    let ctx = context();
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    let before = counts(&md);
    for (i, cond) in [
        PutCondition::IfNoneMatchAny,
        PutCondition::IfMatch(b"\"other\"".to_vec()),
    ]
    .into_iter()
    .enumerate()
    {
        let e = run(&md, &ctx, &Case::new(0x12, 0x62, &[10]).with(cond)).unwrap_err();
        assert_eq!(e.code(), io::IO_PRECONDITION_FAILED);
        assert_eq!(e.guard(), GuardId::new("io.g3"));
        let now = counts(&md);
        assert_eq!(now, (before.0 + 1 + i, before.1, before.2, before.3));
    }
    let md = Mem::default();
    let e = run(
        &md,
        &ctx,
        &Case::new(0x12, 0x62, &[10]).with(PutCondition::IfMatch(b"\"e\"".to_vec())),
    )
    .unwrap_err();
    assert_eq!(e.code(), io::IO_PRECONDITION_FAILED);
    assert_eq!(counts(&md), (1, 0, 0, 0));
}

/// D4b DENY (CT-IO-55's other half): the head changes between the read and the commit of an `If-None-Match: *` PUT; the
/// conflict is retried, G3 re-evaluated, and only then is the answer 412 (`IO_PRECONDITION_FAILED` after 2 begins).
#[test]
fn ct_io_55_head_moved_gives_precondition_after_retry() {
    let ctx = context();
    let md = Mem::default();
    let other = Case::new(0x13, 0x63, &[10]);
    let theirs = build(&other.req(&ctx), None).unwrap();
    let (k, b) = row(&ctx, &theirs.head_key, &theirs.head);
    md.0.lock().unwrap().before_commit = Some(Box::new(move |n, rows| {
        if n == 1 {
            rows.insert(k.clone(), (b.clone(), 1));
        }
    }));
    let c = Case::new(0x11, 0x61, &[10]).with(PutCondition::IfNoneMatchAny);
    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), io::IO_PRECONDITION_FAILED);
    let (begins, commits, markers, rows) = counts(&md);
    assert_eq!((begins, commits, markers, rows), (2, 1, 0, 1));
}

/// D5 DENY (unit half of CT-IO-55; INV-IO-52): a conflict on every attempt ends `IO_PUBLISH_CONFLICT` after the
/// bounded retries, never 412; four publication commits, one read-only check of the version key, jittered waits
/// under the profile's ceilings (1, 2, 4 ms), and nothing written.
#[test]
fn inv_io_52_conflict_exhausted() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().conflict_on = (1..=4).collect();
    let p = TestPacer::new();
    let c = Case::new(0x11, 0x61, &[10]).with(PutCondition::IfNoneMatchAny);
    let e = run_paced(&md, &ctx, &c, &p).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    assert_ne!(e.code(), io::IO_PRECONDITION_FAILED);
    assert_eq!(counts(&md), (5, 4, 0, 0));
    let pauses = p.pauses.lock().unwrap().clone();
    assert_eq!(pauses.len(), 3);
    for (d, ceiling) in pauses.iter().zip([1u64, 2, 4]) {
        assert!(*d <= Duration::from_millis(ceiling), "{d:?} > {ceiling} ms");
    }
}

/// D6 DENY: an undetermined commit gives `IO_COMMIT_AMBIGUOUS` with `Effect::Unknown` and this publication's
/// `CommitId`, after one commit, never retried, and no outcome (INV-IO-01, INV-IO-21).
#[test]
fn deny_ambiguous_commit_no_outcome() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().ambiguous_on.insert(1);
    let e = run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap_err();
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    assert_eq!(e.effect(), Effect::Unknown);
    assert_eq!(
        e.reconcile(),
        Some(&ReconcileRef::Commit {
            commit_id: u128::from_be_bytes([0x61; 16])
        })
    );
    assert_eq!(counts(&md), (1, 1, 0, 0));
}

/// D7 DENY (CT-IO-59 DENY, W6/E2 half; the W1 half is D9-3's; INV-IO-54): another commit's version at the PUT's
/// generation gives `IO_GENERATION_EXISTS` on the first evaluation (one begin, no commit, never a retried conflict or
/// 412, also under `If-None-Match: *`), and the first version is untouched.
#[test]
fn ct_io_59_deny_generation_exists() {
    let ctx = context();
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    for cond in [PutCondition::None, PutCondition::IfNoneMatchAny] {
        let before = counts(&md);
        let e = run(&md, &ctx, &Case::new(0x11, 0x62, &[20]).with(cond)).unwrap_err();
        assert_eq!(e.code(), io::IO_GENERATION_EXISTS);
        assert_eq!(counts(&md), (before.0 + 1, before.1, before.2, before.3));
    }
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(0x11))
        .unwrap()
        .record;
    assert_eq!(
        v.commit_id,
        vec![0x61; 16],
        "the first version is untouched"
    );
}

/// D7 PRESERVE (CT-IO-59 PRESERVE, own `CommitId`; INV-IO-54, INV-IO-21): a version at the generation that carries the
/// candidate's own `CommitId` is its own commit, sent to reconcile (`IO_COMMIT_AMBIGUOUS`, `Effect::Unknown`,
/// `ReconcileRef::Commit` of that commit), never refused as `IO_GENERATION_EXISTS` and never committed twice, also under
/// `If-None-Match: *` (R3 is evaluated before G3, plan §14 M-1).
#[test]
fn ct_io_59_preserve_own_commit_id_goes_to_reconcile() {
    let ctx = context();
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    let before = counts(&md);
    for cond in [PutCondition::None, PutCondition::IfNoneMatchAny] {
        let e = run(&md, &ctx, &Case::new(0x11, 0x61, &[10]).with(cond)).unwrap_err();
        assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
        assert_ne!(e.code(), io::IO_GENERATION_EXISTS);
        assert_eq!(e.effect(), Effect::Unknown);
        assert_eq!(
            e.reconcile(),
            Some(&ReconcileRef::Commit {
                commit_id: u128::from_be_bytes([0x61; 16])
            })
        );
    }
    assert_eq!(counts(&md).1, before.1, "never committed twice");
    assert_eq!(counts(&md).2, 1);
}

fn foreign_version(ctx: &RequestContext) -> (Vec<u8>, Vec<u8>) {
    let theirs = build(&Case::new(0x11, 0x62, &[20]).req(ctx), None).unwrap();
    row(ctx, &theirs.version_key, &theirs.version)
}

/// D8 DENY (CT-IO-59, concurrent insert; INV-IO-54): a version inserted at the generation between the read and the
/// commit makes the commit conflict; the retry re-reads the version key and ends `IO_GENERATION_EXISTS` at E2, never
/// `IO_PUBLISH_CONFLICT`.
#[test]
fn ct_io_59_deny_generation_race() {
    let ctx = context();
    let md = Mem::default();
    let (k, b) = foreign_version(&ctx);
    md.0.lock().unwrap().before_commit = Some(Box::new(move |n, rows| {
        if n == 1 {
            rows.insert(k.clone(), (b.clone(), 1));
        }
    }));
    let e = run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap_err();
    assert_eq!(e.code(), io::IO_GENERATION_EXISTS);
    assert_eq!(counts(&md), (2, 1, 0, 1));
}

/// D8b DENY (plan §15 M-9): the insert lands on the last attempt's commit; the read-only check after the last conflict
/// still ends `IO_GENERATION_EXISTS`.
#[test]
fn ct_io_59_deny_generation_race_on_last_attempt() {
    let ctx = context();
    let md = Mem::default();
    let (k, b) = foreign_version(&ctx);
    {
        let mut s = md.0.lock().unwrap();
        s.conflict_on = (1..=3).collect();
        s.before_commit = Some(Box::new(move |n, rows| {
            if n == 4 {
                rows.insert(k.clone(), (b.clone(), 1));
            }
        }));
    }
    let e = run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap_err();
    assert_eq!(e.code(), io::IO_GENERATION_EXISTS);
    assert_eq!(counts(&md), (5, 4, 0, 1));
}

/// D9 DENY (G12): a verdict for another commit, or for another length than the PUT's, publishes nothing.
#[test]
fn deny_verdict_for_another_commit_or_length() {
    let ctx = context();
    for (commit, len) in [(0x62u8, 10u64), (0x61, 11)] {
        let md = Mem::default();
        let mut c = Case::new(0x11, 0x61, &[10]);
        c.verdict = PermitVerdict::for_test(CommitId::from_bytes([commit; 16]).unwrap(), len);
        let e = run(&md, &ctx, &c).unwrap_err();
        assert_eq!(e.code(), err::ERR_INTERNAL);
        assert_eq!(counts(&md), (0, 0, 0, 0));
    }
}

/// D10 DENY (plan §14 M-5): the deadline passes while waiting for a retry: `ERR_DEADLINE_EXCEEDED` with no effect, no
/// further begin and no marker.
#[test]
fn deny_deadline_before_retry() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().conflict_on.insert(1);
    let p = TestPacer::jumping(Duration::from_secs(10));
    let e = run_paced(&md, &ctx, &Case::new(0x11, 0x61, &[10]), &p).unwrap_err();
    assert_eq!(e.code(), err::ERR_DEADLINE_EXCEEDED);
    assert_eq!(e.effect(), Effect::None);
    assert_eq!(counts(&md), (1, 1, 0, 0));
}

/// DENY: a PUT naming another bucket than the context's is refused before any transaction, as an absent object.
#[test]
fn deny_foreign_bucket_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    let mut c = Case::new(0x11, 0x61, &[10]);
    c.put.bucket = BucketId::from_bytes([4; 16]).unwrap();
    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(counts(&md), (0, 0, 0, 0));
}

// ---------------------------------------------------------------- the D36 permit-view fold (PublishGate)

/// A scripted [`PublishGate`]: records the NsPolicy stripe 0 generation each attempt read, and refuses with `refusal`
/// on run `refuse_on` (1-based; 0 never).
#[derive(Debug)]
struct ScriptGate {
    runs: Mutex<Vec<Option<u64>>>,
    refuse_on: usize,
    refusal: nv_stx_errors::ErrorCode,
}

impl ScriptGate {
    fn new(refuse_on: usize, refusal: nv_stx_errors::ErrorCode) -> Self {
        Self {
            runs: Mutex::new(Vec::new()),
            refuse_on,
            refusal,
        }
    }

    fn runs(&self) -> Vec<Option<u64>> {
        self.runs.lock().unwrap().clone()
    }
}

impl PublishGate for ScriptGate {
    fn admit(&self, facts: &GateFacts<'_>) -> Result<(), NvStxError> {
        let mut runs = self.runs.lock().unwrap();
        runs.push(facts.policy_stripe0.map(|s| s.policy_generation));
        if runs.len() == self.refuse_on {
            return Err(NvStxError::builder(self.refusal).build());
        }
        Ok(())
    }
}

/// Writes `ctx`'s namespace NsPolicy stripe 0 at `generation`.
fn seed_stripe0(md: &Mem, ctx: &RequestContext, generation: u64) {
    let mut body = Vec::new();
    PolicyStripe {
        policy_generation: generation,
    }
    .encode_body(&mut body)
    .unwrap();
    let key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&scope(ctx))
    .unwrap();
    md.0.lock().unwrap().rows.insert(key, (body, 1));
}

fn run_gated(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    gate: &ScriptGate,
) -> Result<PublishOutcome, NvStxError> {
    let mut req = c.req(ctx);
    req.gate = Some(gate);
    block_on(publish_paced(md, &req, &TestPacer::new()))
}

/// ALLOW (SEAM-14 owner ruling (i); SEAM-05 owner ruling (b)): the gate runs in every attempt on that attempt's own
/// NsPolicy stripe 0 read; the first commit conflicts, the retry runs the gate again and commits once.
#[test]
fn a_gate_runs_in_every_attempt_on_its_own_reads_and_a_plain_retry_commits() {
    let ctx = context();
    let md = Mem::default();
    seed_stripe0(&md, &ctx, 4);
    md.0.lock().unwrap().conflict_on.insert(1);
    let gate = ScriptGate::new(0, nv_stx_errors::auz::AUZ_STALE_GENERATION);
    let out = run_gated(&md, &ctx, &Case::new(0x11, 0x61, &[10]), &gate).unwrap();
    assert_eq!(out.version_seq, 1);
    assert_eq!(gate.runs(), vec![Some(4), Some(4)]);
    let (begins, commits, markers, _) = counts(&md);
    assert_eq!((begins, commits, markers), (2, 2, 1));
}

/// DENY (the XO's test): the first attempt passes the gate and conflicts; the retry's gate refuses. The refusal ends
/// the publication with its own code, never retried and never a conflict: nothing is published (no marker, no row
/// beyond the seeded stripe).
#[test]
fn deny_a_gate_refusal_on_the_retry_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_stripe0(&md, &ctx, 4);
    md.0.lock().unwrap().conflict_on.insert(1);
    let gate = ScriptGate::new(2, nv_stx_errors::auz::AUZ_STALE_GENERATION);
    let e = run_gated(&md, &ctx, &Case::new(0x11, 0x61, &[10]), &gate).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::auz::AUZ_STALE_GENERATION);
    assert_eq!(gate.runs().len(), 2);
    assert_eq!(counts(&md), (2, 1, 0, 1));
}

/// DENY (SEAM-05 owner ruling (b) condition 3): a refusal in the first attempt rolls back before any write: one begin,
/// no commit, no marker, no row written.
#[test]
fn deny_a_gate_refusal_rolls_back_before_any_write() {
    let ctx = context();
    let md = Mem::default();
    seed_stripe0(&md, &ctx, 4);
    let gate = ScriptGate::new(1, nv_stx_errors::auz::AUZ_CAPABILITY_INVALID);
    let e = run_gated(&md, &ctx, &Case::new(0x11, 0x61, &[10]), &gate).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::auz::AUZ_CAPABILITY_INVALID);
    assert_eq!(counts(&md), (1, 0, 0, 1));
}

/// DENY: a gate never asks for a retry; a conflict code from one is a wiring fault, refused `ERR_INTERNAL` after one
/// attempt.
#[test]
fn deny_a_gate_conflict_code_is_never_retried() {
    let ctx = context();
    let md = Mem::default();
    seed_stripe0(&md, &ctx, 4);
    let gate = ScriptGate::new(1, md::MD_CONFLICT);
    let e = run_gated(&md, &ctx, &Case::new(0x11, 0x61, &[10]), &gate).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert_eq!(counts(&md), (1, 0, 0, 1));
}

/// DENY (pilot review HIGH, the D36 fold): a chunked PUT stages its chunks in transactions of their own before the
/// first attempt, so a gate could only refuse after those writes. A gate with chunks is refused `ERR_INTERNAL` before
/// any transaction: no begin, and the gate never runs.
#[test]
fn deny_a_gate_on_a_chunked_put_is_refused_before_any_transaction() {
    let ctx = context();
    let md = Mem::default();
    seed_stripe0(&md, &ctx, 4);
    let c = Case::new(0x11, 0x61, &[10]);
    let chunks = [ChunkIds {
        commit_id: CommitId::from_bytes([0xC1; 16]).unwrap(),
        manifest_id: ManifestId::from_bytes([0xC2; 16]).unwrap(),
    }];
    let gate = ScriptGate::new(0, nv_stx_errors::auz::AUZ_STALE_GENERATION);
    let mut req = c.req(&ctx);
    req.chunks = &chunks;
    req.gate = Some(&gate);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert!(gate.runs().is_empty());
    assert_eq!(counts(&md), (0, 0, 0, 1));
}

// ---------------------------------------------------------------- D37 K2: the RecordOwner intents

/// Asserts that `c` left no publication row in `md`: no head, version, page or directory entry.
fn nothing_of(md: &Mem, ctx: &RequestContext, c: &Case) {
    assert!(
        read::<ObjectHead>(md, ctx, &head_key()).is_none(),
        "no head"
    );
    let g = c.put.generation.as_bytes()[0];
    assert!(
        read::<ObjectVersion>(md, ctx, &version_key(g)).is_none(),
        "no version"
    );
    assert!(
        read::<ManifestPageBody>(md, ctx, &c.page_key(0)).is_none(),
        "no page"
    );
    for r in &c.receipts {
        assert!(
            read::<RecordDirectoryEntry>(md, ctx, &c.dir_key(r.record_id)).is_none(),
            "no directory entry"
        );
    }
}

/// D37 K2 DENY: a publication with records and no intent proof is refused `ERR_INTERNAL` before any transaction: no
/// begin, and no head, version, page or directory row. ALLOW: the same case with its intents written into the
/// authority publishes, and every record's intent and directory entry are there.
#[test]
fn deny_records_without_intents_publish_nothing() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[10, 20]);
    let mut req = c.req(&ctx);
    req.intents = None;
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert_eq!(counts(&md), (0, 0, 0, 0));
    nothing_of(&md, &ctx, &c);

    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[10, 20]);
    c.intents_in(&md, &ctx);
    let out = run(&md, &ctx, &c).unwrap();
    assert_eq!(out.version_seq, 1);
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_some());
    for r in &c.receipts {
        let owner = read::<RecordOwner>(
            &md,
            &ctx,
            &RecordOwnerKey {
                record: r.record_id,
            },
        )
        .unwrap()
        .record;
        assert_eq!(owner.generation, c.put.generation.as_bytes().to_vec());
        assert!(read::<RecordDirectoryEntry>(&md, &ctx, &c.dir_key(r.record_id)).is_some());
    }
}

/// D37 K2 DENY: a proof for another generation, another key, another bucket, or one missing a record of the case, is
/// refused as no proof: `ERR_INTERNAL`, no begin, nothing written. PRESERVE: the case's own proof publishes.
#[test]
fn deny_intents_for_another_object_generation_or_record_set_publish_nothing() {
    let ctx = context();
    let c = Case::new(0x11, 0x61, &[10, 20]);
    // each proof from an authority of its own: the same records' intents are written once per authority
    let with = |f: fn(&mut PutRequest)| {
        let mut put = c.put.clone();
        f(&mut put);
        put
    };
    let other_gen = with(|p| p.generation = InternalGenerationId::from_bytes([0x12; 16]).unwrap());
    let other_key = with(|p| p.key = ObjectKey::from_wire_bytes(b"photos/b.jpg").unwrap());
    let other_bucket = with(|p| p.bucket = BucketId::from_bytes([4; 16]).unwrap());
    let proofs = [
        (
            "generation",
            intents_for(&Mem::default(), &ctx, &other_gen, &c.receipts, 0x71).unwrap(),
        ),
        (
            "key",
            intents_for(&Mem::default(), &ctx, &other_key, &c.receipts, 0x72).unwrap(),
        ),
        (
            "bucket",
            intents_for(&Mem::default(), &ctx, &other_bucket, &c.receipts, 0x73).unwrap(),
        ),
        (
            "a record missing",
            intents_for(&Mem::default(), &ctx, &c.put, &c.receipts[..1], 0x74).unwrap(),
        ),
    ];
    for (name, proof) in &proofs {
        let md = Mem::default();
        let mut req = c.req(&ctx);
        req.intents = Some(proof);
        let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
        assert_eq!(e.code(), err::ERR_INTERNAL, "{name}");
        assert_eq!(counts(&md), (0, 0, 0, 0), "{name}");
        nothing_of(&md, &ctx, &c);
    }
    let md = Mem::default();
    assert_eq!(run(&md, &ctx, &c).unwrap().version_seq, 1);
}

/// D37 K2 PRESERVE: an empty object has no record, so it needs no proof and publishes without one.
#[test]
fn an_object_without_records_publishes_without_intents() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[]);
    let req = c.req(&ctx);
    assert!(req.intents.is_none());
    assert_eq!(
        block_on(publish_paced(&md, &req, &TestPacer::new()))
            .unwrap()
            .version_seq,
        1
    );
}

fn rid(n: u16) -> RecordId {
    let [hi, lo] = n.to_be_bytes();
    RecordId::from_bytes([0x5A, hi, lo, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap()
}

fn lease(n: u8) -> StagingLeaseId {
    StagingLeaseId::from_bytes([n; 16]).unwrap()
}

fn cid(n: u8) -> CommitId {
    CommitId::from_bytes([0x3C, n, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]).unwrap()
}

fn intent_args(records: u16, commits: u8) -> IntentArgs {
    IntentArgs {
        bucket: head_key().bucket,
        key: head_key().key,
        generation: InternalGenerationId::from_bytes([0x11; 16]).unwrap(),
        records: (0..records).map(|n| (rid(n), lease(0x41))).collect(),
        commit_ids: (0..commits).map(cid).collect(),
    }
}

/// D37 K2 ALLOW: `write_intents` writes one RecordOwner per record naming the candidate's object, generation and
/// staging lease, read back through SEAM-03's decoder, and one standalone Committed marker per transaction under its
/// CommitId: two records in one transaction; 201 records in two (200 per transaction).
#[test]
fn write_intents_writes_one_owner_per_record_and_a_marker_per_transaction() {
    let ctx = context();
    for (records, txns) in [(2u16, 1u8), (201, 2)] {
        assert_eq!(intent_txns(usize::from(records)), usize::from(txns));
        let md = Mem::default();
        let args = intent_args(records, txns);
        let w = ready(write_intents(&md, &scope(&ctx), &args)).unwrap();
        assert!(w.cover(
            args.bucket,
            &args.key,
            args.generation,
            args.records.iter().map(|(r, _)| *r)
        ));
        for (r, l) in &args.records {
            let o = read::<RecordOwner>(&md, &ctx, &RecordOwnerKey { record: *r })
                .unwrap()
                .record;
            assert_eq!(o.record_id, r.as_bytes().to_vec());
            assert_eq!(o.bucket_id, vec![3; 16]);
            assert_eq!(o.key, KEY.to_vec());
            assert_eq!(o.generation, vec![0x11; 16]);
            assert_eq!(o.staging_lease, l.as_bytes().to_vec());
        }
        let s = md.0.lock().unwrap();
        assert_eq!(
            (s.begins, s.commits),
            (usize::from(txns), usize::from(txns))
        );
        // the intents and one marker row per transaction, nothing else
        assert_eq!(s.rows.len(), usize::from(records) + usize::from(txns));
        let markers: Vec<_> = s.markers.iter().map(|m| m.commit_id.clone()).collect();
        let want: Vec<_> = (0..txns).map(|n| cid(n).as_bytes().to_vec()).collect();
        assert_eq!(markers, want);
        for m in &s.markers {
            assert_eq!(m.outcome, MarkerOutcome::Committed as i32);
            assert_eq!(
                (
                    m.bucket_id.as_slice(),
                    m.key.as_slice(),
                    m.generation.as_slice()
                ),
                (&[3u8; 16][..], KEY, &[0x11u8; 16][..])
            );
        }
    }
}

/// D37 K2 DENY: a second intent for a record that has one (a reused record ID) is refused, expected absent, and the
/// first intent stays as written; no second marker. PRESERVE: another record under a new commit is written.
#[test]
fn write_intents_refuses_a_second_intent_of_a_record() {
    let ctx = context();
    let md = Mem::default();
    ready(write_intents(&md, &scope(&ctx), &intent_args(1, 1))).unwrap();
    let mut again = intent_args(1, 0);
    again.generation = InternalGenerationId::from_bytes([0x12; 16]).unwrap();
    again.records = vec![(rid(0), lease(0x42))];
    again.commit_ids = vec![cid(9)];
    let e = ready(write_intents(&md, &scope(&ctx), &again)).unwrap_err();
    assert_eq!(e.code(), md::MD_CONFLICT);
    let o = read::<RecordOwner>(&md, &ctx, &RecordOwnerKey { record: rid(0) })
        .unwrap()
        .record;
    assert_eq!(
        (o.generation, o.staging_lease),
        (vec![0x11; 16], vec![0x41; 16])
    );
    assert_eq!(md.0.lock().unwrap().markers.len(), 1);

    again.records = vec![(rid(1), lease(0x42))];
    ready(write_intents(&md, &scope(&ctx), &again)).unwrap();
    assert_eq!(md.0.lock().unwrap().markers.len(), 2);
}

/// D37 K2 DENY: no record, or a CommitId count other than one per transaction, is a wiring fault: `ERR_INTERNAL`
/// before any transaction. PRESERVE: the right count writes.
#[test]
fn write_intents_refuses_no_record_or_a_wrong_commit_count() {
    let ctx = context();
    for (records, commits) in [(0u16, 0u8), (0, 1), (1, 0), (1, 2), (201, 1), (201, 3)] {
        let md = Mem::default();
        let e = ready(write_intents(
            &md,
            &scope(&ctx),
            &intent_args(records, commits),
        ))
        .unwrap_err();
        assert_eq!(e.code(), err::ERR_INTERNAL, "{records} records, {commits}");
        assert_eq!(counts(&md), (0, 0, 0, 0), "{records} records, {commits}");
    }
    let md = Mem::default();
    ready(write_intents(&md, &scope(&ctx), &intent_args(201, 2))).unwrap();
}

/// D37 K2: a proof covers exactly its object and generation and any subset of its records; another bucket, key,
/// generation or record is not covered.
#[test]
fn intents_cover_only_their_object_generation_and_records() {
    let ctx = context();
    let args = intent_args(2, 1);
    let w = ready(write_intents(&Mem::default(), &scope(&ctx), &args)).unwrap();
    let (b, k, g) = (args.bucket, args.key.clone(), args.generation);
    assert!(w.cover(b, &k, g, [rid(0), rid(1)]));
    assert!(w.cover(b, &k, g, [rid(1)]));
    let other_b = BucketId::from_bytes([4; 16]).unwrap();
    let other_k = ObjectKey::from_wire_bytes(b"photos/b.jpg").unwrap();
    let other_g = InternalGenerationId::from_bytes([0x12; 16]).unwrap();
    assert!(!w.cover(other_b, &k, g, [rid(0)]), "bucket");
    assert!(!w.cover(b, &other_k, g, [rid(0)]), "key");
    assert!(!w.cover(b, &k, other_g, [rid(0)]), "generation");
    assert!(!w.cover(b, &k, g, [rid(2)]), "record");
    assert!(!w.cover(b, &k, g, [rid(0), rid(2)]), "one record outside");
}
