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
    /// (S3.4 F7) the TSO's physical milliseconds a transaction begun now reads: `start_ts` is this shifted left 18
    /// bits plus the begin count (0, every earlier test: `start_ts` is the begin count, as before).
    pub(crate) tso_ms: u64,
    /// `commit` calls (each publication attempt that reached its commit).
    pub(crate) commits: usize,
    /// S6.28 L1: the member count of each group commit (`commit_many` with more than one marker), in commit order.
    pub(crate) group_commits: Vec<usize>,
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
    /// S6.25 slice 2b: when set, a commit conflicts (`MD_CONFLICT`, nothing applied) when a key this transaction read
    /// locked (`get_for_update`, `get_many` with `lock`), absent ones included, changed before the commit (a
    /// `before_commit` writer). The outcome CP-019's pessimistic lock gives such a writer: it cannot change the key under
    /// the lock, so either it lands first and this transaction's lock conflicts and is retried, or it lands after.
    /// Unset (every earlier test): locked reads are not checked at commit, as before.
    pub(crate) locked_reads_conflict: bool,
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
    /// D37 K2 (SEAM-05 INV-IO-04 accounting): the rows each applied commit wrote, in commit order, as (key, body);
    /// removals and the marker row are not listed.
    pub(crate) applied: Vec<Vec<(Vec<u8>, Vec<u8>)>>,
    /// S6.25 item 1(b): every outbox event write (`emit_all`'s puts) fails with this code, as CP-019 would answer a
    /// full outbox budget (`MD_OUTBOX_BACKPRESSURE`, SEAM-03 §3.12); nothing of the transaction is applied.
    pub(crate) fail_outbox_put: Option<nv_stx_errors::ErrorCode>,
    /// S6.25 item 1(b): commit numbers (1-based) whose marker write fails after every conditional write was checked
    /// and before any row is applied (`MD_QUORUM_UNAVAILABLE`): the whole transaction is lost, nothing is applied.
    pub(crate) fail_marker_on: BTreeSet<usize>,
    /// S6.25 item 1(b): how many times each key was read inside a transaction (every read path: `get`,
    /// `get_for_update`, `get_many`, the fenced reads), for the "read once per attempt" oracle.
    pub(crate) reads_of: BTreeMap<Vec<u8>, usize>,
    /// S4.9 slice 1 (XO review): reads inside a transaction by key family, the same paths as `reads_of` plus each
    /// `record_pins_locked` scan (counted once under RecordPin `0x23`), for the "no pin read" oracle.
    pub(crate) reads_by_family: BTreeMap<u8, usize>,
    /// S6.29-P4b: the ClusterMembership `0x22` record `cluster_membership_for_update` answers (`None`: no record).
    pub(crate) membership: Option<nv_stx_metadata::records::cluster_membership::ClusterMembership>,
    /// S6.29-P4b: for each `cluster_membership_for_update`, the keys its transaction held locked when it ran.
    pub(crate) membership_reads: Vec<Vec<Vec<u8>>>,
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
    /// Each key read locked and the revision it read (`None`: absent), checked at commit under
    /// [`Store::locked_reads_conflict`].
    locked: Vec<(Vec<u8>, Option<u64>)>,
    /// S4.6 slice 3: each `Guard::WriterLockHeld` declared, as (encoded 0x0602 key, holder). Evaluated at commit, after
    /// `before_commit`, against the rows as they then stand, as CP-019 evaluates it inside apply's one locked batch
    /// (nv-stx5's condition), never from a read earlier in the attempt.
    held: Vec<(Vec<u8>, nv_stx_metadata::records::writer_lock::LockHolder)>,
    /// q87 MP2c: the TSO stand-in, the store's `begins` count when this transaction began (strictly increasing, as PD's
    /// TSO is, so a transaction begun after a read has a later `start_ts`).
    start_ts: u64,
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
        let start_ts = (s.tso_ms << 18) + s.begins as u64;
        drop(s);
        Ok(MemTxn {
            store: self.0.clone(),
            scope: scope.clone(),
            ops: Vec::new(),
            locked: Vec::new(),
            held: Vec::new(),
            start_ts,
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
    /// The key and the revision read are noted for [`Store::locked_reads_conflict`].
    fn locked_read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, NvStxError> {
        let kb = k.encode(&self.scope)?;
        if self.store.lock().unwrap().held.contains(&kb) {
            return Err(nv_stx_metadata::authority::conflict());
        }
        let got = self.read(k)?;
        self.locked.push((kb, got.as_ref().map(|v| v.revision)));
        Ok(got)
    }
    fn read<R: Record>(&self, k: &R::Key) -> Result<Option<Versioned<R>>, NvStxError> {
        let kb = k.encode(&self.scope)?;
        let mut s = self.store.lock().unwrap();
        *s.reads_of.entry(kb.clone()).or_default() += 1;
        *s.reads_by_family.entry(R::FAMILY).or_default() += 1;
        match s.rows.get(&kb) {
            None => Ok(None),
            Some((b, rev)) => Ok(Some(Versioned {
                record: R::decode_body(b, R::SCHEMA_VERSION)?,
                revision: *rev,
            })),
        }
    }
    fn queue<R: Record>(&mut self, k: &R::Key, v: &R, expect: Expect) -> Result<(), NvStxError> {
        if R::FAMILY == nv_stx_metadata::authority::FAMILY_OUTBOX_EVENT
            && let Some(code) = self.store.lock().unwrap().fail_outbox_put
        {
            return Err(refuse(code));
        }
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
        self.start_ts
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
    /// (S3.4 F7) §3.7 `scan` over the committed rows, with the trait's bounds and limit rule, as storage's doubles
    /// read them (the real-TiKV half is CP-019's).
    async fn scan<R: Record>(
        &mut self,
        r: &nv_stx_metadata::authority::ScopedRange<R>,
        limit: u32,
    ) -> Result<nv_stx_metadata::authority::ScanRows<R>, NvStxError>
    where
        R::Key: nv_stx_metadata::authority::ScanKey,
    {
        use nv_stx_metadata::authority::ScanKey;
        nv_stx_metadata::authority::check_scan_limit(limit)?;
        let b = r.bounds(&self.scope)?;
        let s = self.store.lock().unwrap();
        s.rows
            .range(b.start..b.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, (body, revision))| {
                Ok((
                    R::Key::decode_under(&self.scope, k)?,
                    Versioned {
                        record: R::decode_body(body, R::SCHEMA_VERSION)?,
                        revision: *revision,
                    },
                ))
            })
            .collect()
    }
    /// (S4.9 slice 1) As CP-019: the record's own RecordPin prefix, committed rows only (the latest state this double
    /// has), bounded by the trait's limit rule.
    async fn record_pins_locked(
        &mut self,
        record: nv_stx_types::id::RecordId,
        limit: u32,
    ) -> Result<
        nv_stx_metadata::authority::ScanRows<nv_stx_metadata::records::record_directory::RecordPin>,
        NvStxError,
    > {
        use nv_stx_metadata::authority::{RecordPinKey, ScanKey};
        nv_stx_metadata::authority::check_record_pin_limit(limit)?;
        let r = nv_stx_metadata::authority::record_pin_range(&self.scope, record)?;
        let mut s = self.store.lock().unwrap();
        *s.reads_by_family
            .entry(nv_stx_metadata::authority::FAMILY_RECORD_PIN)
            .or_default() += 1;
        s.rows
            .range(r.start..r.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, (body, revision))| {
                Ok((
                    RecordPinKey::decode_under(&self.scope, k)?,
                    Versioned {
                        record: <nv_stx_metadata::records::record_directory::RecordPin as Record>::decode_body(
                            body, 1,
                        )?,
                        revision: *revision,
                    },
                ))
            })
            .collect()
    }
    async fn get_many<R: Record>(
        &mut self,
        ks: &[R::Key],
        lock: bool,
    ) -> Result<Vec<Option<Versioned<R>>>, NvStxError> {
        // as CP-019: one call, and a held key among the locked ones conflicts the read as the per-key lock would
        self.store.lock().unwrap().batch_reads += 1;
        let mut out = Vec::with_capacity(ks.len());
        for k in ks {
            out.push(if lock {
                self.locked_read(k)?
            } else {
                self.read(k)?
            });
        }
        Ok(out)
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
    // S6.29-P4b: as CP-019's locked point read of the 0x22 record, logging what this transaction held locked then
    async fn cluster_membership_for_update(
        &mut self,
    ) -> Result<Option<nv_stx_metadata::records::cluster_membership::ClusterMembership>, NvStxError>
    {
        let held: Vec<Vec<u8>> = self.locked.iter().map(|(k, _)| k.clone()).collect();
        let mut s = self.store.lock().unwrap();
        s.membership_reads.push(held);
        Ok(s.membership.clone())
    }
    fn withdraw(&mut self, m: MarkerPut) -> Result<(), NvStxError> {
        // as CP-019: an Abandoned object marker only, expected absent, in this transaction's write set
        nv_stx_metadata::authority::check_withdrawal(&m)?;
        let key = m.key().encode(&self.scope)?;
        let mut body = Vec::new();
        m.body().encode_body(&mut body)?;
        self.ops.push(Op {
            key,
            body,
            expect: Expect::Absent,
            head_revision: None,
            remove: false,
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
            // as CP-019: a present writer-lock record is decoded and answered by its state (released admits)
            Guard::NoWriterLock { bucket, key } => {
                let lock = self.read::<nv_stx_metadata::records::writer_lock::WriterLock>(
                    &WriterLockKey { bucket, key },
                )?;
                match lock.and_then(|l| l.record.publish_refusal()) {
                    Some(code) => Err(refuse(code)),
                    None => Ok(()),
                }
            }
            // as CP-019 (SEAM-21 slice 2, G10): the reservation read locked; an absent one was released
            Guard::QuotaReservation { key } => {
                use nv_stx_metadata::records::quota::{
                    QuotaReservation, RESERVATION_STATE_RESERVED,
                };
                match self.locked_read::<QuotaReservation>(&key)? {
                    Some(r) if r.record.state == RESERVATION_STATE_RESERVED => Ok(()),
                    _ => Err(refuse(nv_stx_errors::adm::ADM_RESERVATION_FENCED)),
                }
            }
            // S4.6 slice 3: declared now, evaluated at commit (see `held`)
            Guard::WriterLockHeld {
                bucket,
                key,
                holder,
            } => {
                let k = WriterLockKey { bucket, key }.encode(&self.scope)?;
                self.held.push((k, holder));
                Ok(())
            }
            // (S4.9 slice 1) as CP-019: the record's entry, found through its RecordOwner 0x2B row, is present,
            // `Protected` and at the expected live generation (`record_pins::record_live`), else MD_CONFLICT
            Guard::RecordLive {
                record,
                live_generation,
            } => {
                let owner = self.read::<RecordOwner>(&RecordOwnerKey { record })?;
                let entry = match owner {
                    Some(o) => self
                        .read::<nv_stx_metadata::records::record_directory::RecordDirectoryEntry>(
                        &nv_stx_metadata::record_pins::record_entry_key(&o.record, record)?,
                    )?,
                    None => None,
                };
                nv_stx_metadata::record_pins::record_live(
                    entry.as_ref().map(|e| &e.record),
                    live_generation,
                )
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
        self.commit_many(marker.into_iter().collect()).await
    }
    /// S6.28 L1, as CP-019's: every marker expected absent in the one commit, and a group whose members share a key
    /// refused (`ERR_FEATURE_DISABLED`) before anything is applied.
    async fn commit_many(self, markers: Vec<MarkerPut>) -> Result<CommitOutcome, NvStxError> {
        let mut s = self.store.lock().unwrap();
        s.commits += 1;
        let n = s.commits;
        if markers.len() > 1 {
            s.group_commits.push(markers.len());
            let mut seen = std::collections::HashSet::new();
            if !self.ops.iter().all(|op| seen.insert(op.key.clone())) {
                return Err(refuse(err::ERR_FEATURE_DISABLED));
            }
        }
        if markers.is_empty() && !self.ops.is_empty() {
            return Err(refuse(err::ERR_FEATURE_DISABLED));
        }
        if let Some(mut hook) = s.before_commit.take() {
            hook(n, &mut s.rows);
            s.before_commit = Some(hook);
        }
        if s.locked_reads_conflict
            && self
                .locked
                .iter()
                .any(|(k, rev)| s.rows.get(k).map(|(_, r)| *r) != *rev)
        {
            return Err(nv_stx_metadata::authority::conflict());
        }
        if s.conflict_on.contains(&n) {
            return Err(nv_stx_metadata::authority::conflict());
        }
        if s.ambiguous_on.contains(&n) {
            // as CP-019 reports it: outcome unknown, reconciled by the CommitId (SEAM-20 INV-ERR-13)
            let commit = markers.first().unwrap().key().commit();
            return Err(nv_stx_metadata::authority::ambiguous_commit(&commit));
        }
        // S4.6 slice 3, as CP-019's `writer_lock_held`: the 0x0602 row as it stands now, absent → LK_FENCED, present →
        // the record's own `held_refusal` (SEAM-06 §3.9 for the holder's path)
        for (k, holder) in &self.held {
            use nv_stx_metadata::records::writer_lock::{WriterLock, held_absent_refusal};
            let refusal = match s.rows.get(k) {
                None => Some(held_absent_refusal()),
                Some((b, _)) => {
                    <WriterLock as Record>::decode_body(b, <WriterLock as Record>::SCHEMA_VERSION)?
                        .held_refusal(holder)
                }
            };
            if let Some(code) = refusal {
                return Err(refuse(code));
            }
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
        let mut marker_rows = Vec::with_capacity(markers.len());
        for m in &markers {
            if s.fail_marker_on.contains(&n) {
                return Err(refuse(md::MD_QUORUM_UNAVAILABLE));
            }
            let key = m.key().encode(&self.scope)?;
            if s.rows.contains_key(&key) || marker_rows.iter().any(|(k, _)| *k == key) {
                return Err(nv_stx_metadata::authority::conflict());
            }
            let mut body = Vec::new();
            m.body().encode_body(&mut body)?;
            marker_rows.push((key, body));
        }
        let mut wrote = Vec::new();
        for op in self.ops {
            if op.remove {
                s.rows.remove(&op.key);
                continue;
            }
            let rev = s.rows.get(&op.key).map_or(1, |(_, r)| r + 1);
            wrote.push((op.key.clone(), op.body.clone()));
            s.rows.insert(op.key, (op.body, rev));
        }
        s.applied.push(wrote);
        for ((k, b), m) in marker_rows.into_iter().zip(&markers) {
            s.rows.insert(k, (b, 1));
            s.markers.push(m.body().clone());
        }
        if let Some(m) = markers.first()
            && s.applied_ambiguous_on.contains(&n)
        {
            // a store timeout after the write and before the ack: applied, outcome reported unknown
            return Err(nv_stx_metadata::authority::ambiguous_commit(
                &m.key().commit(),
            ));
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
    context_object(b, trust_class, policy, None)
}

/// (S4.6 slice 3c) [`context`] whose object is [`KEY`] as a request named it: `selector` is the version it names.
pub(crate) fn context_naming(selector: nv_stx_types::PublicVersionSelector) -> Arc<RequestContext> {
    let object = nv_stx_types::context::ObjectTarget::Unresolved {
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap(),
        selector,
    };
    context_object(
        bucket_ctx(),
        TrustClass::TrustedInfrastructure,
        4,
        Some(object),
    )
}

/// [`context_at`] with `object` as the context's object target.
fn context_object(
    b: BucketContext,
    trust_class: TrustClass,
    policy: u64,
    object: Option<nv_stx_types::context::ObjectTarget>,
) -> Arc<RequestContext> {
    context_principal(b, trust_class, policy, object, 6)
}

/// S6.28 L1: [`context`] acting as principal `[principal; 16]` (another caller in the same namespace).
pub(crate) fn context_as(principal: u8) -> Arc<RequestContext> {
    context_principal(
        bucket_ctx(),
        TrustClass::TrustedInfrastructure,
        4,
        None,
        principal,
    )
}

/// [`context_object`] acting as principal `[principal; 16]`.
fn context_principal(
    b: BucketContext,
    trust_class: TrustClass,
    policy: u64,
    object: Option<nv_stx_types::context::ObjectTarget>,
    principal: u8,
) -> Arc<RequestContext> {
    let auth = AuthenticatedNamespaceAuthority::for_test(
        ns(2),
        Some(EndpointBinding {
            endpoint: EndpointId::from_bytes([5; 16]).unwrap(),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: PrincipalId::from_bytes([principal; 16]).unwrap(),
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
            object,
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
                expected_head: None,
            },
            verdict: PermitVerdict::for_test(commit, len),
            receipts,
            commit,
            manifest: ManifestId::from_bytes([generation.wrapping_add(0x60); 16]).unwrap(),
            placement_generation: PLACEMENT_GENERATION,
        }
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
    /// (S4.7 folder ACL slice B) This case pinned to `pin` (G3 `HeadIs`).
    pub(crate) fn pinned(mut self, pin: super::super::engine::ExpectedHead) -> Self {
        self.put.expected_head = Some(pin);
        self
    }
    pub(crate) fn with_metadata(mut self, metadata: PutMetadata) -> Self {
        self.put.metadata = metadata;
        self
    }
    pub(crate) fn req<'a>(&'a self, ctx: &'a RequestContext) -> PublishRequest<'a> {
        PublishRequest {
            commit_id: self.commit,
            manifest_id: self.manifest,
            receipts: &self.receipts,
            etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
            committed_at_ns: 1_762_000_000_000_000_000,
            placement_generation: self.placement_generation,
            ..PublishRequest::test_default(ctx, &self.put, &self.verdict)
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
        locked: vec![],
        held: vec![],
        start_ts: 0,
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

/// S4.2 slice (d): the stored keys of family IndexEntry `0x50` (the logical family, through SEAM-03's key reader).
pub(crate) fn index_entry_keys(md: &Mem) -> Vec<Vec<u8>> {
    md.0.lock()
        .unwrap()
        .rows
        .keys()
        .filter(|k| {
            nv_stx_metadata::key::read_header(k)
                .unwrap()
                .0
                .record_family
                == nv_stx_metadata::authority::FAMILY_INDEX_ENTRY
        })
        .cloned()
        .collect()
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
    // S4.2 (d) T-a (the XO's async ruling): the publication writes no IndexEntry 0x50, with or without the event;
    // the content-type index's consumer writes them after the commit
    assert!(index_entry_keys(&none).is_empty());
    assert!(index_entry_keys(&md).is_empty());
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

/// S4.6 writer locks (SEAM-06 §3.9 rows 9-13; nv-stx5's DENY/PRESERVE pair plus Orphaned). DENY: an active lock on
/// the key refuses the PUT with `LK_LOCK_HELD`, an orphaned one with `LK_LOCK_ORPHANED`, a recovery-blocked one with
/// `LK_LOCK_RECOVERY_BLOCKED`, one of an unknown state with `LK_UNSUPPORTED_RECORD`, each with nothing committed.
/// PRESERVE: a released lock on the key, and an active lock on another key, let the PUT through. Interim until slice
/// 3: the lock's own owner is refused too (no token rides a PUT yet).
#[test]
fn a_writer_lock_refuses_the_put_of_its_key_by_state_and_a_released_one_admits_it() {
    use nv_stx_metadata::records::writer_lock::WriterLock;
    let ctx = context();
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let lock_on = |md: &Mem, key: ObjectKey, state: u32| {
        let k = WriterLockKey {
            bucket: head_key().bucket,
            key,
        }
        .encode(&scope)
        .unwrap();
        let lock = WriterLock {
            format_version: 1,
            kind: 1,
            state,
            owner_principal: vec![8; 16],
            owner_session: vec![9; 16],
            fencing_counter: 1,
            acquired_epoch: 1,
            lock_policy_generation: 1,
            token_key_generation: 1,
            ..WriterLock::default()
        };
        let mut body = Vec::new();
        lock.encode_body(&mut body).unwrap();
        md.0.lock().unwrap().rows.insert(k, (body, 1));
    };
    let fresh = || {
        let md = Mem::default();
        seed_fence(&md, &ctx, &NamespaceFence::active(1));
        md
    };
    // PRESERVE: an active lock on another key
    let md = fresh();
    lock_on(&md, ObjectKey::from_wire_bytes(b"another-key").unwrap(), 1);
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    // PRESERVE: a released lock (the tombstone) on this key
    let md = fresh();
    lock_on(&md, head_key().key, 4);
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    // DENY: each holding state, by its own code
    for (state, code) in [
        (1, nv_stx_errors::lk::LK_LOCK_HELD),
        (2, nv_stx_errors::lk::LK_LOCK_ORPHANED),
        (3, nv_stx_errors::lk::LK_LOCK_RECOVERY_BLOCKED),
        (9, nv_stx_errors::lk::LK_UNSUPPORTED_RECORD),
    ] {
        let md = fresh();
        lock_on(&md, head_key().key, state);
        let e = run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap_err();
        assert_eq!(e.code(), code, "state {state}");
        assert_eq!(counts(&md).1, 0, "state {state}: nothing committed");
    }
}

/// S4.6 slice 3 (SEAM-06 §3.9, the holder's path; nv-stx5's ruling): a PUT whose `writer` names the lock it holds
/// declares `Guard::WriterLockHeld`, evaluated inside the commit's one locked batch (the double: at commit, after
/// `before_commit`), never from a read earlier in the attempt. ALLOW: the Active record's own holder (counter, session,
/// owner, epoch) commits. DENY, nothing published: a lock broken between the attempt's reads and its commit (same
/// token) → `LK_FENCED`; an absent record → `LK_FENCED`; another counter or session → `LK_FENCED`; another owner or
/// acquired epoch → `LK_LOCK_HELD`; an orphaned or recovery-blocked record → its own code. The PRESERVE of a no-token
/// PUT on a locked key keeping SEAM-06's codes is `a_writer_lock_refuses_the_put_of_its_key_by_state_...` above.
#[test]
fn the_holders_put_commits_only_under_its_exact_active_lock() {
    use nv_stx_metadata::records::writer_lock::WriterLock;
    use nv_stx_types::generation::{FencingCounter, WriterFenceRef};
    let ctx = context();
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let lock_key = WriterLockKey {
        bucket: head_key().bucket,
        key: head_key().key,
    }
    .encode(&scope)
    .unwrap();
    let owner = *ctx.principal().principal.as_bytes();
    let record = |state: u32, counter: u64, session: u8, owner: [u8; 16], epoch: u64| {
        let lock = WriterLock {
            format_version: 1,
            kind: 1,
            state,
            owner_principal: owner.to_vec(),
            owner_session: vec![session; 16],
            fencing_counter: counter,
            acquired_epoch: epoch,
            lock_policy_generation: 1,
            token_key_generation: 1,
            ..WriterLock::default()
        };
        let mut body = Vec::new();
        lock.encode_body(&mut body).unwrap();
        body
    };
    let holder = HeldWriter {
        fence: WriterFenceRef {
            identity_digest: [0x1D; 32],
            fencing_counter: FencingCounter::new(4).unwrap(),
            session: nv_stx_types::id::LockSessionId::from_bytes([9; 16]).unwrap(),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        },
        owner: ctx.principal().principal,
    };
    let with_lock = |body: Option<Vec<u8>>| {
        let md = Mem::default();
        seed_fence(&md, &ctx, &NamespaceFence::active(1));
        if let Some(b) = body {
            md.0.lock().unwrap().rows.insert(lock_key.clone(), (b, 1));
        }
        md
    };
    let held_put = |md: &Mem| {
        let c = Case::new(0x11, 0x61, &[10]);
        let mut req = c.req(&ctx);
        req.writer = Some(holder);
        block_on(publish_paced(md, &req, &TestPacer::new()))
    };
    // ALLOW: the exact Active holder
    let md = with_lock(Some(record(1, 4, 9, owner, 1)));
    held_put(&md).unwrap();
    assert_eq!(counts(&md).2, 1, "published");
    // DENY: broken between the attempt's reads and its commit, the same token presented (the breaker's counter + 1,
    // released; or already re-acquired by another session)
    for broken in [record(4, 5, 9, owner, 1), record(1, 6, 7, [8; 16], 1)] {
        let md = with_lock(Some(record(1, 4, 9, owner, 1)));
        let (k, b) = (lock_key.clone(), broken);
        md.0.lock().unwrap().before_commit = Some(Box::new(move |_, rows: &mut Rows| {
            rows.insert(k.clone(), (b.clone(), 2));
        }));
        let rows = md.0.lock().unwrap().rows.len();
        let e = held_put(&md).unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::lk::LK_FENCED);
        assert_eq!(counts(&md).2, 0, "nothing published");
        assert_eq!(md.0.lock().unwrap().rows.len(), rows, "nothing written");
    }
    // DENY: every other mismatch, by its §3.9 code
    for (body, code, what) in [
        (None, nv_stx_errors::lk::LK_FENCED, "absent"),
        (
            Some(record(1, 5, 9, owner, 1)),
            nv_stx_errors::lk::LK_FENCED,
            "other counter",
        ),
        (
            Some(record(1, 4, 7, owner, 1)),
            nv_stx_errors::lk::LK_FENCED,
            "other session",
        ),
        (
            Some(record(1, 4, 9, [8; 16], 1)),
            nv_stx_errors::lk::LK_LOCK_HELD,
            "other owner",
        ),
        (
            Some(record(1, 4, 9, owner, 2)),
            nv_stx_errors::lk::LK_LOCK_HELD,
            "other epoch",
        ),
        (
            Some(record(2, 4, 9, owner, 1)),
            nv_stx_errors::lk::LK_LOCK_ORPHANED,
            "orphaned",
        ),
        (
            Some(record(3, 4, 9, owner, 1)),
            nv_stx_errors::lk::LK_LOCK_RECOVERY_BLOCKED,
            "recovery-blocked",
        ),
    ] {
        let md = with_lock(body);
        let rows = md.0.lock().unwrap().rows.len();
        let e = held_put(&md).unwrap_err();
        assert_eq!(e.code(), code, "{what}");
        assert_eq!(counts(&md).2, 0, "{what}: nothing published");
        assert_eq!(
            md.0.lock().unwrap().rows.len(),
            rows,
            "{what}: nothing written"
        );
    }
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
    // head, version, order, release, page, two directory entries with their two RecordOwner rows (D37 K2), the
    // marker, and (E11, WP-D0-11 (e)) the outbox event with its partition head
    assert_eq!(counts(&md), (1, 1, 1, 12));
    assert_every_entry_has_its_owner(&md, &ctx, &c.put, &c.receipts);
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
    assert_eq!(v.payload_digest(), c.verdict.digest().copied());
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

// ---------------------------------------------------------------- S3.3 (WP-D2-03): the release row takes the decision

fn release_key(generation: u8) -> VersionReleaseRowKey {
    VersionReleaseRowKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: InternalGenerationId::from_bytes([generation; 16]).unwrap(),
    }
}

/// The stored body bytes of the release row of `generation`, exactly as the double holds them.
fn release_bytes(md: &Mem, ctx: &RequestContext, generation: u8) -> Option<Vec<u8>> {
    let kb = release_key(generation).encode(&scope(ctx)).unwrap();
    md.0.lock().unwrap().rows.get(&kb).map(|(b, _)| b.clone())
}

fn clean_ref(receipt: u8) -> ReceiptRef {
    ReceiptRef {
        receipt: nv_stx_types::id::ReceiptId::from_bytes([receipt; 16]).unwrap(),
        binding: nv_stx_types::id::BindingId::from_bytes([0xB1; 16]).unwrap(),
        hook: 0x0006,
        evidence: nv_stx_types::processing::EvidenceState::Clean,
        expires_at_ms: Some(1_762_000_100_000),
    }
}

/// PRESERVE (XO): an ungated publication's release row is byte for byte the one main wrote before S3.3: `Released`
/// (field 1 = 1), no `required_receipts`, `binding_set_generation` 0 (both omitted), and `changed_at_ns` the commit's
/// 1_762_000_000_000_000_000. The golden is laid by the independent reference `tools/fixture-ref/md_bodies.py`
/// (`release({"state": 1, "at": 1_762_000_000_000_000_000})`), not by this crate's writer.
#[test]
fn the_ungated_release_row_s_bytes_are_unchanged() {
    const GOLDEN: &str = "0801208080f4f1a1b5f8b918";
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[4096, 100]);
    assert!(c.req(&ctx).release.is_none());
    run(&md, &ctx, &c).unwrap();
    let got: String = release_bytes(&md, &ctx, 0x11)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, GOLDEN);
}

/// ALLOW: a gated publication writes the decision's state, its refs (as v1 `ReceiptRef` bytes, sorted ascending by
/// receipt ID whatever order the decision gave) and its binding-set generation; `receipt_refs()` reads them back.
#[test]
fn a_gated_publication_writes_its_refs_and_generation() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[4096, 100]);
    let decision = ReleaseRecord {
        state: ReleaseState::Released,
        receipts: vec![clean_ref(0x02), clean_ref(0x01)],
        binding_set_generation: BindingSetGeneration::new(7).unwrap(),
    };
    let req = PublishRequest {
        release: Some(&decision),
        ..c.req(&ctx)
    };
    block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    let rel = read::<VersionReleaseRow>(&md, &ctx, &release_key(0x11))
        .unwrap()
        .record;
    assert_eq!(rel.release_state, ReleaseStateCode::Released as i32);
    assert_eq!(rel.binding_set_generation, 7);
    assert_eq!(rel.changed_at_ns, 1_762_000_000_000_000_000);
    // the writer emits sorted bytes
    assert_eq!(
        rel.required_receipts,
        vec![clean_ref(0x01).to_bytes(), clean_ref(0x02).to_bytes()]
    );
    assert_eq!(
        rel.receipt_refs().unwrap(),
        vec![clean_ref(0x01), clean_ref(0x02)]
    );
    // the stored bytes are that row's canonical body
    assert_eq!(
        release_bytes(&md, &ctx, 0x11).unwrap(),
        nv_stx_metadata::records::publication::encode_body(&rel).unwrap()
    );
}

/// DENY: a decision the release row cannot hold (`Released` over a ref that is not `Clean`) is refused by SEAM-03 R6
/// in the writer, so the publication commits nothing: no head and no release row.
#[test]
fn deny_a_released_decision_over_a_non_clean_ref_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[4096, 100]);
    let decision = ReleaseRecord {
        state: ReleaseState::Released,
        receipts: vec![ReceiptRef {
            evidence: nv_stx_types::processing::EvidenceState::Malicious,
            ..clean_ref(0x01)
        }],
        binding_set_generation: BindingSetGeneration::new(7).unwrap(),
    };
    let req = PublishRequest {
        release: Some(&decision),
        ..c.req(&ctx)
    };
    assert!(block_on(publish_paced(&md, &req, &TestPacer::new())).is_err());
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());
    assert!(release_bytes(&md, &ctx, 0x11).is_none());
}

fn two_entries() -> PutMetadata {
    PutMetadata {
        content_type: b"image/jpeg".to_vec(),
        user_metadata: vec![
            (b"camera".to_vec(), b"x100v".to_vec()),
            (b"color".to_vec(), b"blue sky".to_vec()),
        ],
        tags: Vec::new(),
    }
}

fn tags_key(generation: u8) -> ObjectTagsKey {
    ObjectTagsKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: InternalGenerationId::from_bytes([generation; 16]).unwrap(),
    }
}

fn tagged(pairs: &[(&str, &str)]) -> PutMetadata {
    PutMetadata {
        tags: pairs
            .iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect(),
        ..PutMetadata::default()
    }
}

/// ALLOW (S4.6): a PUT's tag set (SEAM-08 `PutTarget` 7) commits as the version's ObjectTags `0x15` row, under the
/// version's own tail, and a read snapshot (what a GET plans from) reads it back. PRESERVE: an untagged PUT writes no
/// row.
#[test]
fn put_tags_are_stored_in_their_own_row() {
    let ctx = context();
    let md = Mem::default();
    run(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[10]).with_metadata(tagged(&[("env", "prod"), ("team", "")])),
    )
    .unwrap();
    let t = read::<ObjectTags>(&md, &ctx, &tags_key(0x11))
        .unwrap()
        .record;
    assert_eq!(t.bucket, [3; 16]);
    assert_eq!(t.key, KEY);
    assert_eq!(t.generation, [0x11; 16]);
    assert_eq!(
        t.pairs(),
        vec![
            (b"env".to_vec(), b"prod".to_vec()),
            (b"team".to_vec(), Vec::new())
        ]
    );
    let via_snapshot = block_on(async {
        let mut snap = md.read_snapshot(&scope(&ctx), None).await.unwrap();
        snap.get::<ObjectTags>(&tags_key(0x11)).await.unwrap()
    });
    assert_eq!(via_snapshot.unwrap().record, t);
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x12, 0x61, &[10])).unwrap();
    assert!(read::<ObjectTags>(&md, &ctx, &tags_key(0x12)).is_none());
}

/// DENY (S4.6): a tag set outside S3's bounds (11 tags, a duplicate key, keys out of order, a 129-character key)
/// publishes nothing, not even the version: the tags body's own rule refuses it inside the commit.
#[test]
fn deny_a_tag_set_outside_the_rule_publishes_nothing() {
    let ctx = context();
    let eleven: Vec<(String, String)> = (0..11)
        .map(|i| (format!("k{i:02}"), String::new()))
        .collect();
    let eleven: Vec<(&str, &str)> = eleven
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let long = "k".repeat(129);
    for metadata in [
        tagged(&eleven),
        tagged(&[("a", "1"), ("a", "2")]),
        tagged(&[("b", ""), ("a", "")]),
        tagged(&[(long.as_str(), "")]),
    ] {
        let md = Mem::default();
        let c = Case::new(0x11, 0x61, &[10]).with_metadata(metadata);
        assert!(run(&md, &ctx, &c).is_err());
        let (_, commits, markers, rows) = counts(&md);
        assert_eq!((commits, markers, rows), (0, 0, 0));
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
            tags: Vec::new(),
        },
        PutMetadata {
            content_type: vec![b't'; 1_025],
            user_metadata: Vec::new(),
            tags: Vec::new(),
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

/// BENCH ARM (A): the head-age guard on the locked head. Every case here is committed at the same time `T`
/// (`Case::req`): over no head it holds; over a current version committed at `T`, an older answer (`T`) and an equal one
/// are refused as G3 and write nothing, so the newer version stays current; a later answer (`T + 1`) replaces it.
#[cfg(feature = "object-meta")]
#[test]
fn the_head_age_guard_never_lets_an_older_put_replace_a_newer_version() {
    const T: i64 = 1_762_000_000_000_000_000;
    let ctx = context();
    let md = Mem::default();
    run(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[10]).with(PutCondition::HeadOlderThan(T)),
    )
    .unwrap();
    let commits = counts(&md).1;
    for older in [T - 1, T] {
        let e = run(
            &md,
            &ctx,
            &Case::new(0x12, 0x62, &[10]).with(PutCondition::HeadOlderThan(older)),
        )
        .unwrap_err();
        assert_eq!(e.code(), io::IO_PRECONDITION_FAILED, "answered at {older}");
    }
    assert_eq!(counts(&md).1, commits, "a refused guard commits nothing");
    let out = run(
        &md,
        &ctx,
        &Case::new(0x13, 0x63, &[10]).with(PutCondition::HeadOlderThan(T + 1)),
    )
    .unwrap();
    assert_eq!(out.version_seq, 2);
}

/// S6.22 slice A2 (XO required test 1, the publication half; storage's
/// `a2_a_put_over_a_pre_tso_head_takes_two_sync_once_then_one_sync` is the route half). A head written before A2
/// (`tso_ordered` false, as every request not stamped from a raw TSO writes it) is stamped 2 s ahead of PD. The
/// two-sync PUT that follows is stamped by PD behind it and publishes unconditionally (no head-age guard): it becomes
/// current, TSO-ordered, and the head names its version. The next PUT, one-sync under the head-age guard at a later
/// TSO, also becomes current.
#[cfg(feature = "object-meta")]
#[test]
fn a2_a_two_sync_publication_replaces_a_pre_tso_head_stamped_ahead_of_pd() {
    const T: i64 = 1_762_000_000_000_000_000;
    let ctx = context();
    let md = Mem::default();
    let head = |md: &Mem| read::<ObjectHead>(md, &ctx, &head_key()).unwrap().record;
    let pre = Case::new(0x11, 0x61, &[10]);
    let mut r = pre.req(&ctx);
    r.committed_at_ns = T + 2_000_000_000;
    block_on(publish_paced(&md, &r, &TestPacer::new())).unwrap();
    let h = head(&md);
    assert!(
        !h.summary.as_ref().unwrap().tso_ordered,
        "a request not stamped from a raw TSO writes a pre-TSO head"
    );
    let two_sync = Case::new(0x12, 0x62, &[10]);
    let mut r = two_sync.req(&ctx);
    r.tso_ordered = true;
    assert!(matches!(two_sync.put.conditional, PutCondition::None));
    let out = block_on(publish_paced(&md, &r, &TestPacer::new())).unwrap();
    assert_eq!(out.version_seq, 2);
    let h = head(&md);
    assert_eq!(
        h.current,
        two_sync.put.generation.as_bytes().to_vec(),
        "current"
    );
    let s = h.summary.unwrap();
    assert!(s.tso_ordered);
    assert_eq!(s.last_modified_ns, T, "behind the replaced head's stamp");
    let one_sync = Case::new(0x13, 0x63, &[10]).with(PutCondition::HeadOlderThan(T + 1));
    let mut r = one_sync.req(&ctx);
    r.committed_at_ns = T + 1;
    r.tso_ordered = true;
    let out = block_on(publish_paced(&md, &r, &TestPacer::new())).unwrap();
    assert_eq!(out.version_seq, 3);
    assert_eq!(
        head(&md).current,
        one_sync.put.generation.as_bytes().to_vec(),
        "the one-sync PUT is current too"
    );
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

/// WP-M0-20 4c slice 2b (SEAM-05 INV-IO-09, INV-IO-11). ALLOW: an encrypted bucket's records sealed under its suite
/// (AES-256-GCM v1) publish. DENY, each before any transaction: one raw record in that encrypted bucket (an encrypted
/// object is never partly plaintext), a record sealed under another suite than the bucket's, and a sealed record in a
/// raw bucket.
#[test]
fn sealed_records_publish_only_into_an_encrypted_bucket_of_their_suite() {
    use nv_stx_types::context::{EncryptionSummary, PayloadSuite};
    let gcm = DmReprTag {
        code: 0x0202,
        version: 1,
    };
    let mut b = bucket_ctx();
    b.encryption.mode = EncryptionSummary::Encrypted {
        suite: PayloadSuite::new(gcm).unwrap(),
    };
    let encrypted = context_with(b, TrustClass::TrustedInfrastructure);
    let sealed = |c: &mut Case| {
        for r in &mut c.receipts {
            r.representation.encryption = gcm;
        }
    };
    // ALLOW
    let md = Mem::default();
    let mut c = Case::new(0x11, 0x61, &[10, 20]);
    sealed(&mut c);
    assert!(run(&md, &encrypted, &c).is_ok());
    // DENY
    type Fault = fn(&mut Case);
    let faults: [(&str, Fault); 2] = [
        ("one raw record", |c| {
            c.receipts[1].representation.encryption = DmReprTag {
                code: 0x0201,
                version: 1,
            }
        }),
        ("another suite", |c| {
            c.receipts[0].representation.encryption = DmReprTag {
                code: 0x0202,
                version: 2,
            }
        }),
    ];
    for (name, fault) in faults {
        let md = Mem::default();
        let mut c = Case::new(0x11, 0x61, &[10, 20]);
        sealed(&mut c);
        fault(&mut c);
        let e = run(&md, &encrypted, &c).unwrap_err();
        assert_eq!(e.code(), err::ERR_INTERNAL, "{name}");
        assert_eq!(counts(&md), (0, 0, 0, 0), "{name}");
    }
    let md = Mem::default();
    let mut c = Case::new(0x11, 0x61, &[10, 20]);
    sealed(&mut c);
    let e = run(&md, &context(), &c).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL, "sealed into a raw bucket");
    assert_eq!(counts(&md), (0, 0, 0, 0));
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

// --- S4.7 folder ACL slice B: G3 HeadIs(Selection), the folder decision's pin (SEAM-05 §6 row 31, INV-IO-07) -------

fn generation(g: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([g; 16]).unwrap()
}

/// ALLOW: an unchanged head publishes in one attempt (one begin, one commit: no extra round trip for the pin). A key
/// with no head pinned to "no version" publishes; the next PUT, pinned to the version that one published, replaces it.
#[test]
fn s47_folder_put_an_unchanged_head_publishes_in_one_attempt() {
    use super::super::engine::ExpectedHead::{NoVersion, Version};
    let ctx = context();
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10]).pinned(NoVersion)).unwrap();
    let (begins, commits, _, _) = counts(&md);
    assert_eq!((begins, commits), (1, 1), "one attempt");
    let out = run(
        &md,
        &ctx,
        &Case::new(0x12, 0x62, &[10]).pinned(Version(generation(0x11))),
    )
    .unwrap();
    assert_eq!(out.version_seq, 2);
    let (begins, commits, _, _) = counts(&md);
    assert_eq!((begins, commits), (2, 2), "one attempt each");
}

/// DENY: a version published between the decision and the commit. Over the current version 0x11, a PUT pinned to "no
/// version" (the decision saw a new key) and one pinned to another version each refuse `IO_SELECTION_MOVED` (guard
/// `io.g3`) in one attempt, never 412 and never `IO_PUBLISH_CONFLICT`, and write nothing: no commit, no row, the head
/// still 0x11 and the PUT's version absent.
#[test]
fn s47_folder_put_a_moved_head_refuses_selection_moved_and_publishes_nothing() {
    use super::super::engine::ExpectedHead::{NoVersion, Version};
    let ctx = context();
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    let before = counts(&md);
    for (i, pin) in [NoVersion, Version(generation(0x13))]
        .into_iter()
        .enumerate()
    {
        let e = run(&md, &ctx, &Case::new(0x12, 0x62, &[10]).pinned(pin)).unwrap_err();
        assert_eq!(e.code(), io::IO_SELECTION_MOVED, "{pin:?}");
        assert_ne!(e.code(), io::IO_PRECONDITION_FAILED);
        assert_eq!(e.guard(), GuardId::new("io.g3"));
        assert_eq!(
            counts(&md),
            (before.0 + 1 + i, before.1, before.2, before.3),
            "{pin:?}: one begin, nothing committed or written"
        );
    }
    // the 0x11 version is still current: a PUT pinned to it publishes
    run(
        &md,
        &ctx,
        &Case::new(0x14, 0x64, &[10]).pinned(Version(generation(0x11))),
    )
    .unwrap();
}

/// DENY (INV-IO-07, the conflict-detecting read): another writer publishes after this attempt read the head and before
/// it commits. The commit conflicts on the head (a guard key, retried as INV-IO-52 says), the retry re-evaluates G3 on
/// the moved head and refuses `IO_SELECTION_MOVED`: two begins, one commit attempt, no marker and only the other
/// writer's row, never `IO_PUBLISH_CONFLICT` and never a third attempt (the miss itself is not retried).
#[test]
fn s47_folder_put_a_head_moved_before_commit_conflicts_then_refuses() {
    use super::super::engine::ExpectedHead::NoVersion;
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
    let c = Case::new(0x11, 0x61, &[10]).pinned(NoVersion);
    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), io::IO_SELECTION_MOVED);
    assert_ne!(e.code(), io::IO_PUBLISH_CONFLICT);
    assert_eq!(counts(&md), (2, 1, 0, 1));
}

/// The client's condition is evaluated first (owner ruling 4). Over the current version 0x11:
/// - DENY 412: `If-None-Match: *` with a pin that also misses gives `IO_PRECONDITION_FAILED`, never the pin's code;
/// - DENY: an `If-Match` that holds with a pin that misses gives `IO_SELECTION_MOVED` (the miss alone), never 412;
/// - ALLOW: the same `If-Match` with the pin on 0x11 publishes.
#[test]
fn s47_folder_put_client_conditions_are_evaluated_before_the_pin() {
    use super::super::engine::ExpectedHead::{NoVersion, Version};
    let ctx = context();
    let md = Mem::default();
    run(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    let both = Case::new(0x12, 0x62, &[10])
        .with(PutCondition::IfNoneMatchAny)
        .pinned(NoVersion);
    let e = run(&md, &ctx, &both).unwrap_err();
    assert_eq!(e.code(), io::IO_PRECONDITION_FAILED, "both fail: 412");
    let etag = b"\"0123456789abcdef0123456789abcdef\"".to_vec();
    let pin_only = Case::new(0x12, 0x62, &[10])
        .with(PutCondition::IfMatch(etag.clone()))
        .pinned(Version(generation(0x13)));
    let e = run(&md, &ctx, &pin_only).unwrap_err();
    assert_eq!(e.code(), io::IO_SELECTION_MOVED, "the pin alone: never 412");
    let fine = Case::new(0x12, 0x62, &[10])
        .with(PutCondition::IfMatch(etag))
        .pinned(Version(generation(0x11)));
    assert_eq!(run(&md, &ctx, &fine).unwrap().version_seq, 2);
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

// ---------------------------------------------------------------- D37 K2: each entry's RecordOwner in its transaction

/// The record a stored row names when it is a RecordDirectory `0x22` row: its key ends `0x22 ‖ record_id` (R9's
/// shape, under any object group) and its body decodes, through SEAM-03's own decoder, as that record's entry.
fn as_directory(key: &[u8], body: &[u8]) -> Option<RecordId> {
    let at = key.len().checked_sub(17)?;
    if key[at] != nv_stx_metadata::authority::FAMILY_RECORD_DIRECTORY {
        return None;
    }
    let tail: [u8; 16] = key[at + 1..].try_into().ok()?;
    let e = <RecordDirectoryEntry as Record>::decode_body(
        body,
        <RecordDirectoryEntry as Record>::SCHEMA_VERSION,
    )
    .ok()?;
    (e.record_id == tail).then(|| RecordId::from_bytes(tail).unwrap())
}

/// The RecordOwner a stored row holds when it is a `0x2B` row: its key is exactly `RecordOwnerKey`'s encoding for the
/// record its tail names, and its body decodes, through SEAM-03's own decoder, as a RecordOwner.
fn as_owner(ctx: &RequestContext, key: &[u8], body: &[u8]) -> Option<(RecordId, RecordOwner)> {
    let at = key.len().checked_sub(16)?;
    let record = RecordId::from_bytes(key[at..].try_into().ok()?).ok()?;
    if (RecordOwnerKey { record }).encode(&scope(ctx)).ok()? != key {
        return None;
    }
    let o =
        <RecordOwner as Record>::decode_body(body, <RecordOwner as Record>::SCHEMA_VERSION).ok()?;
    Some((record, o))
}

/// Every RecordDirectory row in `rows`, as (record, key bytes).
fn directory_in<'a>(
    rows: impl IntoIterator<Item = (&'a Vec<u8>, &'a Vec<u8>)>,
) -> Vec<(RecordId, Vec<u8>)> {
    rows.into_iter()
        .filter_map(|(k, b)| as_directory(k, b).map(|r| (r, k.clone())))
        .collect()
}

/// Every RecordOwner row in `rows`, as (record, owner).
fn owners_in<'a>(
    ctx: &RequestContext,
    rows: impl IntoIterator<Item = (&'a Vec<u8>, &'a Vec<u8>)>,
) -> Vec<(RecordId, RecordOwner)> {
    rows.into_iter()
        .filter_map(|(k, b)| as_owner(ctx, k, b))
        .collect()
}

/// D37 K2: after `put`'s records committed, `md` holds one RecordDirectory row per receipt, in `put`'s object group,
/// and exactly one RecordOwner row per directory row, naming the same record, `put`'s bucket, key and generation and
/// the receipt's staging lease; owner rows and directory rows are equal in number.
pub(crate) fn assert_every_entry_has_its_owner(
    md: &Mem,
    ctx: &RequestContext,
    put: &PutRequest,
    receipts: &[DurabilityReceipt],
) {
    let s = md.0.lock().unwrap();
    let all = || s.rows.iter().map(|(k, (b, _))| (k, b));
    let dirs = directory_in(all());
    let owners = owners_in(ctx, all());
    assert_eq!(dirs.len(), receipts.len(), "one directory row per record");
    assert_eq!(owners.len(), dirs.len(), "one owner row per directory row");
    for (record, key) in &dirs {
        let want = RecordDirectoryKey {
            bucket: put.bucket,
            key: put.key.clone(),
            record: *record,
        };
        assert_eq!(
            *key,
            want.encode(&scope(ctx)).unwrap(),
            "in the object's group"
        );
        let r = receipts
            .iter()
            .find(|r| r.record_id == *record)
            .expect("a directory row of this publication's records");
        let mine: Vec<_> = owners.iter().filter(|(o, _)| o == record).collect();
        assert_eq!(mine.len(), 1, "exactly one owner of {record:?}");
        let o = &mine[0].1;
        assert_eq!(o.record_id, record.as_bytes().to_vec());
        assert_eq!(o.bucket_id, put.bucket.as_bytes().to_vec());
        assert_eq!(o.key, put.key.as_bytes().to_vec());
        assert_eq!(o.generation, put.generation.as_bytes().to_vec());
        assert_eq!(o.staging_lease, r.staging_lease_id.as_bytes().to_vec());
    }
}

/// D37 K2 (SEAM-05 INV-IO-04): per applied commit of `md`, in order, (owner rows, directory rows) it wrote, asserting
/// that each commit's owners name exactly the records of its own directory rows (no entry commits without its owner).
pub(crate) fn owners_per_commit(md: &Mem, ctx: &RequestContext) -> Vec<(usize, usize)> {
    let s = md.0.lock().unwrap();
    s.applied
        .iter()
        .map(|w| {
            let it = || w.iter().map(|(k, b)| (k, b));
            let mut dirs: Vec<_> = directory_in(it()).into_iter().map(|(r, _)| r).collect();
            let mut owners: Vec<_> = owners_in(ctx, it()).into_iter().map(|(r, _)| r).collect();
            dirs.sort();
            owners.sort();
            assert_eq!(owners, dirs, "a commit's owners are its entries' records");
            (owners.len(), dirs.len())
        })
        .collect()
}

/// A case of `n` records of 10 bytes, every receipt on staging lease `0x4E` (not the fixture's default), so an owner
/// row's lease can only have come from the receipt.
fn owned_case(n: usize) -> Case {
    let mut c = Case::new(0x11, 0x61, &vec![10; n]);
    for r in &mut c.receipts {
        r.staging_lease_id = StagingLeaseId::from_bytes([0x4E; 16]).unwrap();
    }
    c
}

/// Fresh chunk identities for `n` chunks, distinct from every case's commit and manifest.
fn owned_chunks(n: usize) -> Vec<ChunkIds> {
    (0..n)
        .map(|i| {
            let i = u8::try_from(i).unwrap();
            ChunkIds {
                commit_id: CommitId::from_bytes([0xD0 + i; 16]).unwrap(),
                manifest_id: ManifestId::from_bytes([0xE0 + i; 16]).unwrap(),
            }
        })
        .collect()
}

/// D37 K2 ALLOW: a whole PUT of [`MAX_INLINE_RECORDS`] records and a chunked PUT of 40 commit every RecordDirectory
/// entry with exactly one RecordOwner naming its record, object, generation and the receipt's staging lease.
#[test]
fn every_directory_entry_commits_with_its_owner() {
    let ctx = context();
    // (i) a whole PUT: one page of 16 records, one transaction
    let md = Mem::default();
    let c = owned_case(MAX_INLINE_RECORDS as usize);
    assert_eq!(run(&md, &ctx, &c).unwrap().version_seq, 1);
    assert_every_entry_has_its_owner(&md, &ctx, &c.put, &c.receipts);
    assert_eq!(counts(&md).0, 1, "no transaction but the publication's");

    // (ii) a chunked PUT: 40 records in three chunk transactions, then the version's
    let md = Mem::default();
    let c = owned_case(40);
    let chunks = owned_chunks(chunk_count(c.receipts.len()));
    assert_eq!(chunks.len(), 3);
    let mut req = c.req(&ctx);
    req.chunks = &chunks;
    assert_eq!(
        block_on(publish_paced(&md, &req, &TestPacer::new()))
            .unwrap()
            .version_seq,
        1
    );
    assert_every_entry_has_its_owner(&md, &ctx, &c.put, &c.receipts);
    assert_eq!(
        counts(&md).0,
        4,
        "three chunk transactions and the version's"
    );
}

/// D37 K2 (SEAM-05 INV-IO-04), through the double's per-commit write log: a 16-record publication writes its 16 owners
/// in its one transaction, and a chunked PUT of 40 records writes at most [`MAX_INLINE_RECORDS`] owners per chunk
/// transaction (16, 16, 8) and none in the version transaction (the assembly has no directory entry).
#[test]
fn a_publication_txn_writes_at_most_max_inline_records_owners() {
    let ctx = context();
    let md = Mem::default();
    let c = owned_case(MAX_INLINE_RECORDS as usize);
    run(&md, &ctx, &c).unwrap();
    assert_eq!(owners_per_commit(&md, &ctx), vec![(16, 16)]);

    let md = Mem::default();
    let c = owned_case(40);
    let chunks = owned_chunks(chunk_count(c.receipts.len()));
    let mut req = c.req(&ctx);
    req.chunks = &chunks;
    block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    let per = owners_per_commit(&md, &ctx);
    assert_eq!(per, vec![(16, 16), (16, 16), (8, 8), (0, 0)]);
    assert!(per.iter().all(|(o, _)| *o <= MAX_INLINE_RECORDS as usize));
}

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

/// D37 K2 DENY: a RecordOwner already present for one of the case's records (a reused record ID) conflicts the
/// publication's expected-absent write on every attempt: `IO_PUBLISH_CONFLICT` after the bounded retries, and no head,
/// version, page, directory entry or other owner row is written; the present row is unchanged. ALLOW: the same case
/// without it publishes.
#[test]
fn a_present_owner_refuses_the_publication_and_nothing_commits() {
    let ctx = context();
    let c = owned_case(3);
    let reused = c.receipts[1].record_id;
    let md = Mem::default();
    let earlier = RecordOwner {
        record_id: reused.as_bytes().to_vec(),
        bucket_id: vec![3; 16],
        key: b"photos/z.jpg".to_vec(),
        generation: vec![0x0E; 16],
        staging_lease: vec![0x40; 16],
    };
    let (k, b) = row(&ctx, &RecordOwnerKey { record: reused }, &earlier);
    md.0.lock().unwrap().rows.insert(k.clone(), (b, 1));
    let before = md.0.lock().unwrap().rows.get(&k).cloned();

    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT, "{e:?}");
    // four attempts conflicted at commit and one read-only check; no marker, and the present row is all there is
    let attempts = PUBLISH_CONFLICT_RETRIES as usize + 1;
    assert_eq!(counts(&md), (attempts + 1, attempts, 0, 1));
    nothing_of(&md, &ctx, &c);
    {
        let s = md.0.lock().unwrap();
        assert_eq!(
            s.rows.get(&k).cloned(),
            before,
            "the present owner is unchanged"
        );
        let owners = owners_in(&ctx, s.rows.iter().map(|(k, (b, _))| (k, b)));
        assert_eq!(owners.len(), 1, "no owner row of this case");
        assert_eq!(owners[0].1, earlier);
    }

    let md = Mem::default();
    assert_eq!(run(&md, &ctx, &c).unwrap().version_seq, 1);
    assert_every_entry_has_its_owner(&md, &ctx, &c.put, &c.receipts);
}

// S6.25 item 1(b): the version's metering.evidence event in the publication transaction (SEAM-25 §3.8)
#[path = "metering_tests.rs"]
mod metering_tests;

// ---------------------------------------------------------------- WP-D2-05 slice 1: the job hook

const JOB: [u8; 16] = [0x77; 16];

/// A leased job row as a derived publication finds it (fence 3).
fn job_row() -> nv_stx_metadata::records::job::Job {
    use nv_stx_metadata::records::job::{JOB_KIND_HOOK_DELIVERY, Job, JobState};
    Job {
        job_id: JOB.to_vec(),
        kind: JOB_KIND_HOOK_DELIVERY,
        hook: "object.committed".into(),
        state: u32::from(JobState::Running.code()),
        fence: 3,
        lease_holder: vec![0xA1; 16],
        lease_expires_ms: 1,
        attempts: 1,
        next_due_ms: 0,
        progress: Vec::new(),
        input_partition: 1,
        input_order: 1,
        input_commit_id: vec![0x21; 16],
        updated_ns: 1,
        outcome: String::new(),
        idempotency_key: vec![0x1D; 32],
        exhausted: false,
        replays: 0,
        output_generation: Vec::new(),
        binding_id: Vec::new(),
        binding_generation: 0,
        delete_cursor: Vec::new(),
    }
}

fn job_key() -> nv_stx_metadata::authority::JobKey {
    nv_stx_metadata::authority::JobKey {
        job: nv_stx_types::id::JobId::from_bytes(JOB).unwrap(),
    }
}

fn seed_job(md: &Mem, ctx: &RequestContext) {
    let mut body = Vec::new();
    job_row().encode_body(&mut body).unwrap();
    let key = job_key().encode(&scope(ctx)).unwrap();
    md.0.lock().unwrap().rows.insert(key, (body, 1));
}

fn read_job(md: &Mem, ctx: &RequestContext) -> nv_stx_metadata::records::job::Job {
    let key = job_key().encode(&scope(ctx)).unwrap();
    let s = md.0.lock().unwrap();
    nv_stx_metadata::records::job::Job::decode_body(&s.rows[&key].0, 1).unwrap()
}

/// The storage kernel's job check, scripted: the fence it expects, and a refusal from the n-th run (0: never).
#[derive(Debug)]
struct ScriptJob {
    fence: u64,
    refuse_on: usize,
    runs: Mutex<usize>,
}

impl PublishJob for ScriptJob {
    fn key(&self) -> nv_stx_metadata::authority::JobKey {
        job_key()
    }
    fn grant(&self) -> DestinationGrantKey {
        grant_key()
    }
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        _grant: Option<&DestinationGrant>,
        generation: InternalGenerationId,
    ) -> Result<nv_stx_metadata::records::job::Job, NvStxError> {
        let mut n = self.runs.lock().unwrap();
        *n += 1;
        let Some(row) = row.filter(|r| r.fence == self.fence && *n != self.refuse_on) else {
            return Err(refuse(nv_stx_errors::ext::EXT_CAPABILITY_DENIED));
        };
        let mut next = row.clone();
        next.output_generation = generation.as_bytes().to_vec();
        Ok(next)
    }
}

fn derived_case() -> Case {
    let mut c = Case::new(0x11, 0x61, &[10]);
    c.verdict = PermitVerdict::for_test_kernel(c.commit, c.put.len);
    c
}

/// The raw payload of every `object.committed` event in the outbox.
fn committed_payloads(md: &Mem, ctx: &RequestContext) -> Vec<Vec<u8>> {
    use nv_stx_metadata::records::outbox::OutboxEvent;
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for p in 0..nv_stx_metadata::authority::OUTBOX_PARTITIONS {
        let r = nv_stx_metadata::authority::outbox_after_range(&scope(ctx), p, 0).unwrap();
        for (_, (b, _)) in s.rows.range(r.start..r.end) {
            let ev = OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap();
            if ev.r#type == "nvstx.object.committed.v1" {
                out.push(ev.data);
            }
        }
    }
    out
}

/// ALLOW (SEAM-16 INV-EXT-33): a derived publication under its job commits the version and the job row, with the
/// output's generation recorded on it, in one transaction; its `object.committed` event is the derived v2 payload.
/// The job check runs again on a conflict retry.
#[test]
fn a_derived_publication_records_its_output_on_the_job_in_the_same_commit() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    md.0.lock().unwrap().conflict_on.insert(1);
    let c = derived_case();
    let job = ScriptJob {
        fence: 3,
        refuse_on: 0,
        runs: Mutex::new(0),
    };
    let mut req = c.req(&ctx);
    req.job = Some(&job);
    req.committed_event_id = Some(nv_stx_types::id::OutboxEventId::from_bytes([0x25; 16]).unwrap());
    let out = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    assert_eq!(out.version_seq, 1);
    assert_eq!(*job.runs.lock().unwrap(), 2, "checked again on the retry");
    assert_eq!(
        read_job(&md, &ctx).output_generation,
        c.put.generation.as_bytes().to_vec()
    );
    let events = committed_payloads(&md, &ctx);
    assert_eq!(events.len(), 1);
    assert!(crate::pipeline::committed_event::Committed::is_derived(
        &events[0]
    ));
}

/// DENY: a fence that moved (a cancelled or taken-over job) refuses the publication before any write: no version, no
/// marker, and the job row as it was.
#[test]
fn deny_a_moved_fence_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    let c = derived_case();
    let job = ScriptJob {
        fence: 4,
        refuse_on: 0,
        runs: Mutex::new(0),
    };
    let mut req = c.req(&ctx);
    req.job = Some(&job);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_CAPABILITY_DENIED);
    assert_eq!(counts(&md), (1, 0, 0, 1), "only the seeded job row");
    assert_eq!(read_job(&md, &ctx), job_row());
}

// ---------------------------------------------------------------- S3.9 (CT-EXT-38): the binding generation recheck

const BD: [u8; 16] = [0xBD; 16];

/// The binding [`BD`] of `bucket` at `generation` in the given states (a well-formed v1 row).
pub(crate) fn binding_at(
    bucket: nv_stx_types::id::BucketId,
    generation: u64,
    desired: nv_stx_metadata::records::plugin_binding::DesiredState,
    mode: nv_stx_metadata::records::plugin_binding::DisableMode,
    effective: nv_stx_metadata::records::plugin_binding::EffectiveState,
) -> nv_stx_metadata::records::plugin_binding::PluginBinding {
    use nv_stx_metadata::records::plugin_binding::{HookMode, PluginBinding, Subscription};
    PluginBinding {
        binding_id: BD.to_vec(),
        generation,
        bucket_id: bucket.as_bytes().to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: vec![0x5E; 32],
        schema_digest: vec![0xCD; 32],
        desired_state: desired as i32,
        disable_mode: mode as i32,
        effective_state: effective as i32,
        reason: 0,
        subscriptions: vec![Subscription {
            hook: 8,
            mode: HookMode::Async as i32,
            required: false,
            deadline_ms: 0,
        }],
        order: 1,
        output: None,
        created_by: None,
        settings: None,
    }
}

fn binding_key(
    bucket: nv_stx_types::id::BucketId,
    generation: u64,
) -> nv_stx_metadata::authority::PluginBindingKey {
    nv_stx_metadata::authority::PluginBindingKey::binding(
        bucket,
        nv_stx_types::id::BindingId::from_bytes(BD).unwrap(),
        generation,
    )
    .unwrap()
}

/// Writes `v` at `k` (revision 1) under `ctx`'s scope, as a seeder would.
pub(crate) fn seed_record<R: Record>(md: &Mem, ctx: &RequestContext, k: &R::Key, v: &R) {
    let (k, v) = row(ctx, k, v);
    md.0.lock().unwrap().rows.insert(k, (v, 1));
}

pub(crate) fn seed_binding(
    md: &Mem,
    ctx: &RequestContext,
    b: &nv_stx_metadata::records::plugin_binding::PluginBinding,
) {
    let bucket =
        nv_stx_types::id::BucketId::from_bytes(b.bucket_id.clone().try_into().unwrap()).unwrap();
    seed_record(md, ctx, &binding_key(bucket, b.generation), b);
}

/// The leased job row (fence 3) recorded under binding [`BD`] at `generation` (Job fields 20/21).
pub(crate) fn bound_job_row(generation: u64) -> nv_stx_metadata::records::job::Job {
    let mut j = job_row();
    j.binding_id = BD.to_vec();
    j.binding_generation = generation;
    j
}

fn seed_bound_job(md: &Mem, ctx: &RequestContext, generation: u64) {
    seed_record(md, ctx, &job_key(), &bound_job_row(generation));
}

/// [`LineageJob`] (fence 3, with a lineage) whose binding lives in `bucket`, so the publication rechecks it.
#[derive(Debug)]
struct BoundJob {
    inner: LineageJob,
    bucket: nv_stx_types::id::BucketId,
}

impl PublishJob for BoundJob {
    fn key(&self) -> nv_stx_metadata::authority::JobKey {
        self.inner.key()
    }
    fn grant(&self) -> DestinationGrantKey {
        self.inner.grant()
    }
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        grant: Option<&DestinationGrant>,
        generation: InternalGenerationId,
    ) -> Result<nv_stx_metadata::records::job::Job, NvStxError> {
        self.inner.admit(row, grant, generation)
    }
    fn lineage(&self) -> Option<nv_stx_metadata::records::derived_artifact::DerivedArtifact> {
        self.inner.lineage()
    }
    fn binding_bucket(&self) -> Option<nv_stx_types::id::BucketId> {
        Some(self.bucket)
    }
}

fn bound_job(c: &Case) -> BoundJob {
    BoundJob {
        inner: LineageJob::new(Some(lineage_row())),
        bucket: c.put.bucket,
    }
}

/// S3.9 (CT-EXT-38) unit: the one rule. Admitted: the job's generation live and not cancelled; gone, with a drain at
/// the next generation. Refused: a cancel at the job's or the next generation, a re-enable or any later generation, a
/// removed binding.
#[test]
fn s39_the_binding_generation_rule() {
    use nv_stx_metadata::records::plugin_binding::{
        DesiredState as D, DisableMode as M, EffectiveState as E,
    };
    let b = nv_stx_types::id::BucketId::from_bytes([3; 16]).unwrap();
    let live = binding_at(b, 1, D::Enabled, M::Unspecified, E::Active);
    let pending = binding_at(b, 1, D::Enabled, M::Unspecified, E::Pending);
    let drained = binding_at(b, 2, D::Disabled, M::Drain, E::Disabled);
    let cancelled = binding_at(b, 2, D::Disabled, M::Cancel, E::Disabled);
    let reenabled = binding_at(b, 2, D::Enabled, M::Unspecified, E::Active);
    assert_eq!(admit_binding_rows(Some(&live), None), Ok(()));
    assert_eq!(admit_binding_rows(Some(&pending), None), Ok(()));
    assert_eq!(admit_binding_rows(None, Some(&drained)), Ok(()));
    let fenced = Err(JobRowRefusal::Fenced);
    assert_eq!(admit_binding_rows(None, Some(&cancelled)), fenced);
    assert_eq!(admit_binding_rows(Some(&cancelled), None), fenced);
    assert_eq!(admit_binding_rows(None, Some(&reenabled)), fenced);
    assert_eq!(admit_binding_rows(None, None), fenced);
}

/// S3.9 DENY (CT-EXT-38): a job started under binding generation 1, then the binding disabled with cancel (generation
/// 1 gone, generation 2 Disabled with cancel, as CP-019's one transaction leaves it): the stale job's publication is
/// refused `EXT_LEASE_FENCED` before any write. The object is absent, no lineage row exists, no commit ran and the job
/// row is as it was.
#[test]
fn s39_deny_a_stale_job_publishes_nothing_once_its_binding_is_cancelled() {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode, EffectiveState};
    let ctx = context();
    let md = Mem::default();
    let c = derived_case();
    seed_bound_job(&md, &ctx, 1);
    seed_binding(
        &md,
        &ctx,
        &binding_at(
            c.put.bucket,
            2,
            DesiredState::Disabled,
            DisableMode::Cancel,
            EffectiveState::Disabled,
        ),
    );
    let before = md.0.lock().unwrap().rows.clone();
    let job = bound_job(&c);
    let mut req = c.req(&ctx);
    req.job = Some(&job);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_LEASE_FENCED, "{e:?}");
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).is_none());
    assert!(!has_lineage_row(&md, &ctx, 0x11), "no lineage row");
    let s = md.0.lock().unwrap();
    assert_eq!((s.commits, s.markers.len()), (0, 0), "nothing committed");
    assert!(s.rows == before, "the store is unchanged");
}

/// S3.9 race (CT-EXT-38): a publication whose transaction read generation 1 live, with the cancel committing between
/// its reads and its commit (the double's `before_commit` writer, under the locked-read conflict CP-019's pessimistic
/// lock gives): its commit conflicts and nothing is applied, and its retry reads the cancelled generation and is
/// refused `EXT_LEASE_FENCED`. No object, no lineage row: no output of the old generation commits after the cancel.
#[test]
fn s39_a_publication_racing_the_cancel_cannot_commit_after_it() {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode, EffectiveState};
    let ctx = context();
    let md = Mem::default();
    let c = derived_case();
    seed_bound_job(&md, &ctx, 1);
    let live = binding_at(
        c.put.bucket,
        1,
        DesiredState::Enabled,
        DisableMode::Unspecified,
        EffectiveState::Active,
    );
    seed_binding(&md, &ctx, &live);
    let (old_key, _) = row(&ctx, &binding_key(c.put.bucket, 1), &live);
    let (new_key, new_body) = row(
        &ctx,
        &binding_key(c.put.bucket, 2),
        &binding_at(
            c.put.bucket,
            2,
            DesiredState::Disabled,
            DisableMode::Cancel,
            EffectiveState::Disabled,
        ),
    );
    {
        let mut s = md.0.lock().unwrap();
        s.locked_reads_conflict = true;
        s.before_commit = Some(Box::new(move |n, rows| {
            // the cancel's one transaction commits while the first attempt is between its reads and its commit
            if n == 1 {
                rows.remove(&old_key);
                rows.insert(new_key.clone(), (new_body.clone(), 1));
            }
        }));
    }
    let job = bound_job(&c);
    let mut req = c.req(&ctx);
    req.job = Some(&job);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_LEASE_FENCED, "{e:?}");
    assert_eq!(
        *job.inner.script.runs.lock().unwrap(),
        2,
        "the first attempt conflicted at its commit, the retry was refused"
    );
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).is_none());
    assert!(!has_lineage_row(&md, &ctx, 0x11));
    assert_eq!(read_job(&md, &ctx).output_generation, Vec::<u8>::new());
}

/// S3.9 ALLOW (CT-EXT-38 pair): the job's generation live publishes (object and lineage row); a drain (generation 1
/// gone, generation 2 Disabled with drain) still lets the recorded old-generation work publish, as before S3.9; after
/// a re-enable, a job of the new generation (rebound to generation 3) publishes. DENY beside it: the stale generation
/// 1 job after that re-enable is still refused.
#[test]
fn s39_allow_the_live_generation_a_drain_and_a_re_enabled_new_generation_publish() {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode, EffectiveState};
    let c = derived_case();
    let enabled = |g| {
        binding_at(
            c.put.bucket,
            g,
            DesiredState::Enabled,
            DisableMode::Unspecified,
            EffectiveState::Active,
        )
    };
    let drained = binding_at(
        c.put.bucket,
        2,
        DesiredState::Disabled,
        DisableMode::Drain,
        EffectiveState::Disabled,
    );
    for (job_generation, rows, publishes) in [
        (1, vec![enabled(1)], true),
        (1, vec![drained], true),
        (3, vec![enabled(3)], true),
        (1, vec![enabled(3)], false),
    ] {
        let ctx = context();
        let md = Mem::default();
        seed_bound_job(&md, &ctx, job_generation);
        for b in &rows {
            seed_binding(&md, &ctx, b);
        }
        let job = bound_job(&c);
        let mut req = c.req(&ctx);
        req.job = Some(&job);
        let out = block_on(publish_paced(&md, &req, &TestPacer::new()));
        if publishes {
            assert_eq!(
                out.unwrap().version_seq,
                1,
                "job generation {job_generation}"
            );
            assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).is_some());
            assert!(has_lineage_row(&md, &ctx, 0x11));
        } else {
            assert_eq!(
                out.unwrap_err().code(),
                nv_stx_errors::ext::EXT_LEASE_FENCED
            );
            assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).is_none());
        }
    }
}

// ---------------------------------------------------------------- S3.5 slice 2: the lineage row

const ARTIFACT: [u8; 16] = [0x47; 16];

/// A well-formed DerivedArtifact `0x17` body naming [`ARTIFACT`] and one source.
pub(crate) fn lineage_row() -> nv_stx_metadata::records::derived_artifact::DerivedArtifact {
    use nv_stx_metadata::records::derived_artifact::{
        DependencyPolicy, DerivedArtifact, SourceDependency,
    };
    DerivedArtifact {
        artifact_id: ARTIFACT.to_vec(),
        sources: vec![SourceDependency {
            bucket_id: vec![3; 16],
            key: b"photos/src.jpg".to_vec(),
            generation: vec![0x52; 16],
        }],
        binding_id: vec![0x43; 16],
        binding_generation: 1,
        release_digest: vec![0x5E; 32],
        config_digest: vec![0; 32],
        hop_count: 1,
        policy: DependencyPolicy::Dependent.code(),
    }
}

/// The 0x17 key of the derived version at `generation` (the case's bucket and key).
pub(crate) fn lineage_key(generation: u8) -> nv_stx_metadata::authority::DerivedArtifactKey {
    let v = version_key(generation);
    nv_stx_metadata::authority::DerivedArtifactKey {
        bucket: v.bucket,
        key: v.key,
        generation: v.generation,
        artifact: nv_stx_types::id::DerivedArtifactId::from_bytes(ARTIFACT).unwrap(),
    }
}

/// Makes the published version at `generation` a derived one, as a derived publication commits it: its field 24 names
/// [`ARTIFACT`] (the row keeps its revision) and its DerivedArtifact 0x17 row is present. For the lifecycle tests.
pub(crate) fn make_derived(md: &Mem, ctx: &RequestContext, generation: u8) {
    let scope = scope(ctx);
    let vk = version_key(generation).encode(&scope).unwrap();
    let mut s = md.0.lock().unwrap();
    let (body, revision) = s.rows.get(&vk).cloned().unwrap();
    let mut v = ObjectVersion::decode_body(&body, ObjectVersion::SCHEMA_VERSION).unwrap();
    v.lineage_ref = ARTIFACT.to_vec();
    let mut body = Vec::new();
    v.encode_body(&mut body).unwrap();
    s.rows.insert(vk, (body, revision));
    let lk = lineage_key(generation).encode(&scope).unwrap();
    let mut row = Vec::new();
    lineage_row().encode_body(&mut row).unwrap();
    s.rows.insert(lk, (row, 1));
}

/// Whether the 0x17 row of the version at `generation` is present.
pub(crate) fn has_lineage_row(md: &Mem, ctx: &RequestContext, generation: u8) -> bool {
    read::<nv_stx_metadata::records::derived_artifact::DerivedArtifact>(
        md,
        ctx,
        &lineage_key(generation),
    )
    .is_some()
}

/// [`ScriptJob`]'s fence check with a lineage (`None`: the default, no lineage).
#[derive(Debug)]
struct LineageJob {
    script: ScriptJob,
    lineage: Option<nv_stx_metadata::records::derived_artifact::DerivedArtifact>,
}

impl LineageJob {
    fn new(lineage: Option<nv_stx_metadata::records::derived_artifact::DerivedArtifact>) -> Self {
        Self {
            script: ScriptJob {
                fence: 3,
                refuse_on: 0,
                runs: Mutex::new(0),
            },
            lineage,
        }
    }
}

impl PublishJob for LineageJob {
    fn key(&self) -> nv_stx_metadata::authority::JobKey {
        self.script.key()
    }
    fn grant(&self) -> DestinationGrantKey {
        self.script.grant()
    }
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        grant: Option<&DestinationGrant>,
        generation: InternalGenerationId,
    ) -> Result<nv_stx_metadata::records::job::Job, NvStxError> {
        self.script.admit(row, grant, generation)
    }
    fn lineage(&self) -> Option<nv_stx_metadata::records::derived_artifact::DerivedArtifact> {
        self.lineage.clone()
    }
}

/// ALLOW (S3.5 slice 2, condition 3; SEAM-16 §3.17): a derived publication with a lineage commits the version naming
/// the artifact (field 24) and its DerivedArtifact 0x17 row in the one transaction that commits the job row, also
/// across a conflict retry (each attempt writes both again or neither).
#[test]
fn s35_a_derived_version_and_its_lineage_row_commit_in_one_transaction() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    md.0.lock().unwrap().conflict_on.insert(1);
    let c = derived_case();
    let job = LineageJob::new(Some(lineage_row()));
    let mut req = c.req(&ctx);
    req.job = Some(&job);
    block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    assert_eq!(
        *job.script.runs.lock().unwrap(),
        2,
        "one conflict, then one commit"
    );
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).unwrap();
    assert_eq!(v.record.lineage_ref, ARTIFACT.to_vec());
    assert_eq!(
        v.record.required_caps(),
        vec![nv_stx_metadata::records::binding_settings::LINEAGE_CAP]
    );
    let row = read::<nv_stx_metadata::records::derived_artifact::DerivedArtifact>(
        &md,
        &ctx,
        &lineage_key(0x11),
    )
    .unwrap();
    assert_eq!(row.record, lineage_row());
    assert_eq!(
        read_job(&md, &ctx).output_generation,
        c.put.generation.as_bytes().to_vec()
    );
}

/// DENY (condition 3, one transaction): a lineage row already present at the version's 0x17 key (expected absent) fails
/// the whole transaction: no version, no lineage written over the old row, and the job row as it was. The row and the
/// version commit together or not at all.
#[test]
fn s35_deny_a_lineage_row_that_cannot_be_written_publishes_no_version() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    let mut stale = lineage_row();
    stale.hop_count = 9;
    let (k, v) = row(&ctx, &lineage_key(0x11), &stale);
    md.0.lock().unwrap().rows.insert(k, (v, 1));
    let c = derived_case();
    let job = LineageJob::new(Some(lineage_row()));
    let mut req = c.req(&ctx);
    req.job = Some(&job);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    // the expected-absent insert conflicts on every attempt: the publication's own conflict answer, never a success
    assert_eq!(e.code(), nv_stx_errors::io::IO_PUBLISH_CONFLICT, "{e:?}");
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).is_none());
    assert!(
        read::<ObjectHead>(
            &md,
            &ctx,
            &ObjectHeadKey {
                bucket: c.put.bucket,
                key: c.put.key.clone(),
            }
        )
        .is_none()
    );
    assert_eq!(
        read::<nv_stx_metadata::records::derived_artifact::DerivedArtifact>(
            &md,
            &ctx,
            &lineage_key(0x11)
        )
        .unwrap()
        .record,
        stale
    );
    assert_eq!(read_job(&md, &ctx), job_row());
}

/// DENY (condition 7, writer OFF by default): a job that names no lineage (the trait's default, as every job built
/// today) publishes an ordinary version: no field 24, no capability, no 0x17 row. PRESERVE: the version itself commits
/// with its job row as before.
#[test]
fn s35_the_lineage_writer_is_off_by_default() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    let c = derived_case();
    let job = ScriptJob {
        fence: 3,
        refuse_on: 0,
        runs: Mutex::new(0),
    };
    assert!(job.lineage().is_none(), "the default names no lineage");
    let mut req = c.req(&ctx);
    req.job = Some(&job);
    block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).unwrap();
    assert!(v.record.lineage_ref.is_empty());
    assert!(v.record.lineage().is_none());
    assert!(v.record.required_caps().is_empty());
    assert!(
        read::<nv_stx_metadata::records::derived_artifact::DerivedArtifact>(
            &md,
            &ctx,
            &lineage_key(0x11)
        )
        .is_none()
    );
}

/// The storage job check's own fence-and-replay rule ([`admit_job_row`]), recording what it refused.
#[derive(Debug)]
struct RuleJob {
    fence: u64,
    seen: Mutex<Option<JobRowRefusal>>,
}

impl RuleJob {
    fn new(fence: u64) -> Self {
        Self {
            fence,
            seen: Mutex::new(None),
        }
    }
}

impl PublishJob for RuleJob {
    fn key(&self) -> nv_stx_metadata::authority::JobKey {
        job_key()
    }
    fn grant(&self) -> DestinationGrantKey {
        grant_key()
    }
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        _grant: Option<&DestinationGrant>,
        generation: InternalGenerationId,
    ) -> Result<nv_stx_metadata::records::job::Job, NvStxError> {
        admit_job_row(row, self.fence, generation).map_err(|r| {
            *self.seen.lock().unwrap() = Some(r);
            refuse(nv_stx_errors::err::ERR_INTERNAL)
        })
    }
}

/// A derived case as storage writes it: if no current version exists (nv-stx6's slice-1 review).
fn derived_if_absent(generation: u8, commit: u8) -> Case {
    let mut c = Case::new(generation, commit, &[10]);
    c.verdict = PermitVerdict::for_test_kernel(c.commit, c.put.len);
    c.put.conditional = PutCondition::IfNoneMatchAny;
    c
}

/// nv-stx6's condition 6 (MKT §10 L499), over the metadata double. ALLOW: the first delivery publishes the output and
/// records its generation on the job. DENY of a second version: the event redelivered under the same lease (its
/// finish lost) is a fresh attempt with a new generation and commit, and is refused as already published, naming the
/// first generation; so is a takeover (the claim moved the fence and kept field 19). One version is committed in all.
#[test]
fn a_redelivered_or_taken_over_derived_output_is_one_version() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    let first = derived_if_absent(0x11, 0x61);
    let job = RuleJob::new(3);
    let mut req = first.req(&ctx);
    req.job = Some(&job);
    block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    let (_, commits, _, _) = counts(&md);
    assert_eq!(commits, 1);
    let recorded = *first.put.generation.as_bytes();
    // redelivery under the same lease
    let again = derived_if_absent(0x12, 0x62);
    let job = RuleJob::new(3);
    let mut req = again.req(&ctx);
    req.job = Some(&job);
    assert!(block_on(publish_paced(&md, &req, &TestPacer::new())).is_err());
    assert_eq!(
        *job.seen.lock().unwrap(),
        Some(JobRowRefusal::Published(recorded))
    );
    // a takeover: the claim moved the fence to 4 and kept field 19
    {
        let key = job_key().encode(&scope(&ctx)).unwrap();
        let mut s = md.0.lock().unwrap();
        let mut row = read_row(&s.rows[&key].0);
        row.fence = 4;
        let mut body = Vec::new();
        row.encode_body(&mut body).unwrap();
        s.rows.insert(key, (body, 9));
    }
    let job = RuleJob::new(4);
    let mut req = again.req(&ctx);
    req.job = Some(&job);
    assert!(block_on(publish_paced(&md, &req, &TestPacer::new())).is_err());
    assert_eq!(
        *job.seen.lock().unwrap(),
        Some(JobRowRefusal::Published(recorded))
    );
    assert_eq!(counts(&md).1, 1, "one version committed");
    assert_eq!(read_job(&md, &ctx).output_generation, recorded.to_vec());
}

/// nv-stx6's slice-1 MED. DENY: a derived output never replaces a client's object at its key: with a current version
/// there, the if-absent derived write is refused `IO_PRECONDITION_FAILED` and the job row is left as it was. (A
/// client PUT is unconditional by default; the derived path alone writes if absent.)
#[test]
fn deny_a_derived_output_onto_a_clients_object() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    let client = Case::new(0x10, 0x60, &[10]);
    block_on(publish_paced(&md, &client.req(&ctx), &TestPacer::new())).unwrap();
    let derived = derived_if_absent(0x11, 0x61);
    let job = RuleJob::new(3);
    let mut req = derived.req(&ctx);
    req.job = Some(&job);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::io::IO_PRECONDITION_FAILED);
    assert_eq!(counts(&md).1, 1, "only the client's commit");
    assert!(read_job(&md, &ctx).output_generation.is_empty());
}

fn read_row(body: &[u8]) -> nv_stx_metadata::records::job::Job {
    nv_stx_metadata::records::job::Job::decode_body(body, 1).unwrap()
}

/// DENY (the per-attempt revocation point, nv-stx7's condition): the first attempt is admitted and conflicts; the
/// grant is gone by the retry, which refuses: nothing is published.
#[test]
fn deny_a_job_refused_on_the_retry_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    md.0.lock().unwrap().conflict_on.insert(1);
    let c = derived_case();
    let job = ScriptJob {
        fence: 3,
        refuse_on: 2,
        runs: Mutex::new(0),
    };
    let mut req = c.req(&ctx);
    req.job = Some(&job);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_CAPABILITY_DENIED);
    assert_eq!(counts(&md).2, 0, "no marker");
    assert_eq!(read_job(&md, &ctx), job_row());
}

/// (S4.7, SEAM-14 §3.16) A derived publication may carry a gate: storage's folder decision rechecks, on each attempt's
/// own NsPolicy stripe 0, the policy generation it decided at. ALLOW: the gate runs on that read and the output commits
/// with its job row. DENY: the gate's refusal in the first attempt publishes nothing (no commit, no marker, no row
/// beyond the seeded job and stripe) and leaves the job row as it was.
#[test]
fn s47_folder_derived_a_job_publication_runs_its_gate_before_any_write() {
    let ctx = context();
    let c = derived_case();
    let job = || ScriptJob {
        fence: 3,
        refuse_on: 0,
        runs: Mutex::new(0),
    };
    // ALLOW
    let md = Mem::default();
    seed_job(&md, &ctx);
    seed_stripe0(&md, &ctx, 4);
    let (j, gate) = (
        job(),
        ScriptGate::new(0, nv_stx_errors::io::IO_PUBLISH_CONFLICT),
    );
    let mut req = c.req(&ctx);
    req.job = Some(&j);
    req.gate = Some(&gate);
    let out = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    assert_eq!(out.version_seq, 1);
    assert_eq!(gate.runs(), vec![Some(4)]);
    assert_eq!(
        read_job(&md, &ctx).output_generation,
        c.put.generation.as_bytes().to_vec()
    );
    // DENY
    let md = Mem::default();
    seed_job(&md, &ctx);
    seed_stripe0(&md, &ctx, 4);
    let (j, gate) = (
        job(),
        ScriptGate::new(1, nv_stx_errors::io::IO_PUBLISH_CONFLICT),
    );
    let mut req = c.req(&ctx);
    req.job = Some(&j);
    req.gate = Some(&gate);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::io::IO_PUBLISH_CONFLICT);
    assert_eq!(
        counts(&md),
        (1, 0, 0, 2),
        "only the seeded job row and stripe"
    );
    assert_eq!(read_job(&md, &ctx), job_row());
}

/// (S4.7, SEAM-14 §3.16) A gate as storage's derived output in a bucket without folders carries: it records the
/// `folders_ever` and the NsPolicy stripe 0 generation its attempt read (the product decision's pin) and refuses a set
/// `folders_ever`.
#[derive(Debug, Default)]
struct BucketGate {
    seen: Mutex<Vec<(Option<bool>, Option<u64>)>>,
}

impl PublishGate for BucketGate {
    fn admit(&self, facts: &GateFacts<'_>) -> Result<(), NvStxError> {
        let ever = facts.bucket.map(|b| b.folders_ever);
        let stripe = facts.policy_stripe0.map(|s| s.policy_generation);
        self.seen.lock().unwrap().push((ever, stripe));
        if ever == Some(true) {
            return Err(NvStxError::builder(nv_stx_errors::io::IO_PUBLISH_CONFLICT).build());
        }
        Ok(())
    }
}

/// `ctx`'s Active, Unversioned bucket, with `folders_ever` as given.
fn seed_bucket_folders(md: &Mem, ctx: &RequestContext, folders_ever: bool) {
    use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
    use nv_stx_types::Cbe as _;
    let b = bucket_ctx();
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: Versioning::Unversioned as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
        provider_attachment: Vec::new(),
        folders_ever,
        require_whole_sha256: false,
    };
    let key = BucketRecordKey { bucket: b.bucket }
        .encode(&scope(ctx))
        .unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(key, (body, 1));
}

/// (S4.7, SEAM-14 §3.16) A derived output in a bucket whose fresh read saw no folder carries a gate on the attempt's
/// own BucketRecord and, for its product decision's pin, NsPolicy stripe 0. PRESERVE: on an unchanged bucket it adds
/// exactly one read, the stripe 0 key, in the fenced BucketRecord's own batch: every other per-key read, the single
/// reads and the batches are those of the same publication with no gate, and it commits. DENY: a first folder created
/// between the fresh read and the publication (`folders_ever` now set) refuses the attempt retryably,
/// `IO_PUBLISH_CONFLICT`, before any write: no commit, no marker, the job row as it was. On a conflict retry the gate runs
/// again, on the retry's own read.
#[test]
fn s47_folder_derived_a_bucket_gate_adds_only_the_stripe_key_and_refuses_a_first_folder() {
    let ctx = context();
    let c = derived_case();
    let job = || ScriptJob {
        fence: 3,
        refuse_on: 0,
        runs: Mutex::new(0),
    };
    let fresh = |folders_ever: bool| {
        let md = Mem::default();
        seed_job(&md, &ctx);
        seed_stripe0(&md, &ctx, 4);
        seed_bucket_folders(&md, &ctx, folders_ever);
        md
    };
    let reads = |md: &Mem| {
        let s = md.0.lock().unwrap();
        (s.reads_of.clone(), s.single_reads, s.batch_reads)
    };
    let stripe_key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&scope(&ctx))
    .unwrap();
    // the baseline: the same derived publication with no gate
    let base = fresh(false);
    let j = job();
    let mut req = c.req(&ctx);
    req.job = Some(&j);
    block_on(publish_paced(&base, &req, &TestPacer::new())).unwrap();
    // PRESERVE
    let md = fresh(false);
    let (j, gate) = (job(), BucketGate::default());
    let mut req = c.req(&ctx);
    req.job = Some(&j);
    req.gate = Some(&gate);
    let out = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    assert_eq!(out.version_seq, 1);
    assert_eq!(*gate.seen.lock().unwrap(), vec![(Some(false), Some(4))]);
    let (mut gated, singles, batches) = reads(&md);
    let (base_keys, base_singles, base_batches) = reads(&base);
    assert!(
        !base_keys.contains_key(&stripe_key),
        "an ungated publication never reads stripe 0"
    );
    assert_eq!(
        gated.remove(&stripe_key),
        Some(1),
        "the gate reads stripe 0 once"
    );
    // this double runs `get_fenced_lock_ahead_also`'s default (the fenced read, then `also` as one plain read); CP-019's
    // implementor joins `also` to the fenced read's own request (authority.rs, "the D36 permit-view fold"), no round trip
    assert_eq!(
        (gated, singles, batches),
        (base_keys, base_singles + 1, base_batches),
        "nothing else: the same keys and batches, and only the stripe's own read"
    );
    // DENY
    let md = fresh(true);
    let (j, gate) = (job(), BucketGate::default());
    let mut req = c.req(&ctx);
    req.job = Some(&j);
    req.gate = Some(&gate);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::io::IO_PUBLISH_CONFLICT);
    assert_eq!(*gate.seen.lock().unwrap(), vec![(Some(true), Some(4))]);
    let (_, commits, markers, rows) = counts(&md);
    assert_eq!(
        (commits, markers, rows),
        (0, 0, 3),
        "only the seeded job, stripe and bucket"
    );
    assert_eq!(read_job(&md, &ctx), job_row());
    // a conflict retry runs the gate again on its own read
    let md = fresh(false);
    md.0.lock().unwrap().conflict_on.insert(1);
    let (j, gate) = (job(), BucketGate::default());
    let mut req = c.req(&ctx);
    req.job = Some(&j);
    req.gate = Some(&gate);
    block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    assert_eq!(
        *gate.seen.lock().unwrap(),
        vec![(Some(false), Some(4)), (Some(false), Some(4))]
    );
}

/// DENY: a kernel verdict never publishes without a job (a client PUT cannot skip its permit), and a job never
/// publishes with a client's permit verdict; both are refused before any transaction.
#[test]
fn deny_a_kernel_verdict_and_a_job_only_come_together() {
    let ctx = context();
    let md = Mem::default();
    let c = derived_case();
    let e = run(&md, &ctx, &c).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    let plain = Case::new(0x11, 0x61, &[10]);
    let job = ScriptJob {
        fence: 3,
        refuse_on: 0,
        runs: Mutex::new(0),
    };
    let mut req = plain.req(&ctx);
    req.job = Some(&job);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert_eq!(counts(&md), (0, 0, 0, 0));
    // PRESERVE: a client publication's event stays v1, never derived
    let md = Mem::default();
    let mut req = plain.req(&ctx);
    req.committed_event_id = Some(nv_stx_types::id::OutboxEventId::from_bytes([0x25; 16]).unwrap());
    block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    let events = committed_payloads(&md, &ctx);
    assert!(!crate::pipeline::committed_event::Committed::is_derived(
        &events[0]
    ));
}

// ---------------------------------------------------------------- WP-D2-05 slice D: the destination grant

use nv_stx_metadata::authority::{DestinationGrantKey, NamespaceKey};
use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, DestinationGrant, GrantDenied, GrantState,
};

const GRANT: [u8; 16] = [0xD8; 16];
const RELEASE: [u8; 32] = [0xD1; 32];
/// The grant check's clock in these tests: after the grant's creation (1 000 ms).
const NOW_MS: u64 = 5_000;

fn grant_key() -> DestinationGrantKey {
    DestinationGrantKey {
        grant: nv_stx_types::id::DestinationGrantId::from_bytes(GRANT).unwrap(),
    }
}

/// An active grant for the cases' bucket (`[3; 16]`) and [`RELEASE`], naming `nvstx:derived.create`.
fn active_grant() -> DestinationGrant {
    DestinationGrant {
        grant_id: GRANT.to_vec(),
        bucket: vec![3; 16],
        release_digest: RELEASE.to_vec(),
        binding_id: Vec::new(),
        binding_generation: 0,
        actions: vec![ACTION_DERIVED_CREATE.into()],
        granted_by: vec![0x08; 16],
        created_ms: 1_000,
        expires_at_ms: 0,
        generation: 1,
        state: u32::from(GrantState::Active.code()),
        revoked_ms: 0,
        source_bucket: Vec::new(),
        grantee: Vec::new(),
    }
}

/// The grant as the revoke writes it: state `Revoked`, `revoked_ms` set, generation + 1.
fn revoked_grant() -> DestinationGrant {
    let mut g = active_grant();
    g.state = u32::from(GrantState::Revoked.code());
    g.revoked_ms = 2_000;
    g.generation = 2;
    g
}

fn grant_body(g: &DestinationGrant) -> Vec<u8> {
    let mut body = Vec::new();
    g.encode_body(&mut body).unwrap();
    body
}

/// Stores `g` under the namespace `ns` at revision `rev`, as CP-019's grant writer would.
fn seed_grant_in(md: &Mem, ns: &NamespaceScope, g: &DestinationGrant, rev: u64) {
    let key = grant_key().encode_in(ns).unwrap();
    md.0.lock().unwrap().rows.insert(key, (grant_body(g), rev));
}

fn seed_grant(md: &Mem, ctx: &RequestContext, g: &DestinationGrant) {
    seed_grant_in(md, ctx.scope(), g, 1);
}

/// The storage kernel's job check in full, from object-io's two shared rules: the job row's fence and replay rule
/// ([`admit_job_row`]) and the grant row's cover rule ([`admit_grant_row`]) for the cases' bucket and [`RELEASE`] at
/// [`NOW_MS`], recording each run and the grant refusal.
#[derive(Debug, Default)]
struct GrantJob {
    runs: Mutex<usize>,
    refused: Mutex<Option<GrantRefusal>>,
}

impl PublishJob for GrantJob {
    fn key(&self) -> nv_stx_metadata::authority::JobKey {
        job_key()
    }
    fn grant(&self) -> DestinationGrantKey {
        grant_key()
    }
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        grant: Option<&DestinationGrant>,
        generation: InternalGenerationId,
    ) -> Result<nv_stx_metadata::records::job::Job, NvStxError> {
        *self.runs.lock().unwrap() += 1;
        let next = admit_job_row(row, 3, generation).map_err(|_| refuse(err::ERR_INTERNAL))?;
        admit_grant_row(
            grant,
            BucketId::from_bytes([3; 16]).unwrap(),
            &RELEASE,
            NOW_MS,
        )
        .map_err(|r| {
            *self.refused.lock().unwrap() = Some(r);
            refuse(nv_stx_errors::ext::EXT_CAPABILITY_DENIED)
        })?;
        Ok(next)
    }
}

/// A grant DENY case: its name, the grant row and the namespace it is stored under (`None`: no row), and the refusal.
type GrantCase = (
    &'static str,
    Option<(NamespaceScope, DestinationGrant)>,
    GrantRefusal,
);

/// One derived publication of a fresh output under a [`GrantJob`].
fn publish_granted(
    md: &Mem,
    ctx: &RequestContext,
    job: &GrantJob,
) -> Result<PublishOutcome, NvStxError> {
    let c = derived_if_absent(0x11, 0x61);
    let mut req = c.req(ctx);
    req.job = Some(job);
    block_on(publish_paced(md, &req, &TestPacer::new()))
}

/// No marker, no `object.committed` event and the job row as seeded: the output was never published.
fn nothing_published(md: &Mem, ctx: &RequestContext) -> bool {
    let (_, _, markers, _) = counts(md);
    markers == 0 && committed_payloads(md, ctx).is_empty() && read_job(md, ctx) == job_row()
}

/// WP-D2-05 slice D (SEAM-14 §3.16, INV-AUZ-36), the grant read in the publication's own transaction. ALLOW: an active
/// grant for the output's bucket and release publishes it and records its generation on the job. DENY, each with
/// `EXT_CAPABILITY_DENIED` and nothing published: a revoked grant, an expired one, one for another bucket, one for
/// another release, no grant row, and another tenant's grant at the same grant ID (the namespace-scoped read conceals
/// it: absent). (A row without `nvstx:derived.create` cannot be stored: the body codec refuses it; storage's unit tests
/// deny it on the check.)
#[test]
fn allow_a_granted_output_and_deny_every_grant_that_does_not_cover_it() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    seed_grant(&md, &ctx, &active_grant());
    let job = GrantJob::default();
    assert_eq!(publish_granted(&md, &ctx, &job).unwrap().version_seq, 1);
    assert_eq!(*job.refused.lock().unwrap(), None);
    assert_eq!(
        read_job(&md, &ctx).output_generation,
        derived_if_absent(0x11, 0x61)
            .put
            .generation
            .as_bytes()
            .to_vec()
    );

    let mut expired = active_grant();
    expired.expires_at_ms = NOW_MS;
    let mut other_bucket = active_grant();
    other_bucket.bucket = vec![4; 16];
    let mut other_release = active_grant();
    other_release.release_digest = vec![0xD2; 32];
    let other_tenant = NamespaceScope {
        tenant: TenantId::from_bytes([9; 16]).unwrap(),
        namespace: ctx.scope().namespace,
    };
    let cases: Vec<GrantCase> = vec![
        (
            "revoked",
            Some((*ctx.scope(), revoked_grant())),
            GrantRefusal::Denied(GrantDenied::Revoked),
        ),
        (
            "expired",
            Some((*ctx.scope(), expired)),
            GrantRefusal::Denied(GrantDenied::Expired),
        ),
        (
            "other bucket",
            Some((*ctx.scope(), other_bucket)),
            GrantRefusal::Denied(GrantDenied::OtherBucket),
        ),
        (
            "other release",
            Some((*ctx.scope(), other_release)),
            GrantRefusal::Denied(GrantDenied::OtherRelease),
        ),
        ("absent", None, GrantRefusal::Absent),
        (
            "another tenant's grant",
            Some((other_tenant, active_grant())),
            GrantRefusal::Absent,
        ),
    ];
    for (what, grant, why) in cases {
        let md = Mem::default();
        seed_job(&md, &ctx);
        if let Some((ns, g)) = &grant {
            seed_grant_in(&md, ns, g, 1);
        }
        let job = GrantJob::default();
        let e = publish_granted(&md, &ctx, &job).unwrap_err();
        assert_eq!(
            e.code(),
            nv_stx_errors::ext::EXT_CAPABILITY_DENIED,
            "{what}"
        );
        assert_eq!(*job.refused.lock().unwrap(), Some(why), "{what}");
        assert_eq!(counts(&md).1, 0, "{what}: no commit");
        assert!(nothing_published(&md, &ctx), "{what}");
    }
}

/// RACE (the XO's slice-D test): the grant is revoked between the attempt's start and its publish. The first attempt
/// reads the grant active and is admitted; the revoke commits before that attempt commits, and TiKV's lock on the
/// grant row (`get_for_update`) makes the attempt conflict (the double scripts the conflict and applies the revoke at
/// that commit). The retry reads the grant again, in its own transaction, sees it revoked and refuses: nothing is
/// published and the job row is as it was. A grant read once, before the transaction, would publish here.
#[test]
fn race_a_revoke_committed_during_the_attempt_refuses_the_retry_and_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    seed_grant(&md, &ctx, &active_grant());
    let key = grant_key().encode(&scope(&ctx)).unwrap();
    let revoked = grant_body(&revoked_grant());
    {
        let mut s = md.0.lock().unwrap();
        s.conflict_on.insert(1);
        s.before_commit = Some(Box::new(move |n, rows| {
            if n == 1 {
                rows.insert(key.clone(), (revoked.clone(), 2));
            }
        }));
    }
    let job = GrantJob::default();
    let e = publish_granted(&md, &ctx, &job).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_CAPABILITY_DENIED);
    assert_eq!(
        *job.runs.lock().unwrap(),
        2,
        "the grant is read again in the retry"
    );
    assert_eq!(
        *job.refused.lock().unwrap(),
        Some(GrantRefusal::Denied(GrantDenied::Revoked))
    );
    assert_eq!(counts(&md).1, 1, "only the conflicted commit");
    assert!(nothing_published(&md, &ctx));
}

/// RACE, the other order: the revoke's transaction holds the grant row locked while the publication runs. Every
/// attempt's locking read of the grant conflicts (a plain read would pass it and publish), so the publication ends
/// `IO_PUBLISH_CONFLICT` with nothing admitted or published; once the revoke commits, the redelivered publication reads
/// the grant revoked and refuses with `EXT_CAPABILITY_DENIED`.
#[test]
fn race_a_revoke_holding_the_grant_row_conflicts_the_publication_and_then_refuses_it() {
    let ctx = context();
    let md = Mem::default();
    seed_job(&md, &ctx);
    seed_grant(&md, &ctx, &active_grant());
    let key = grant_key().encode(&scope(&ctx)).unwrap();
    md.0.lock().unwrap().held.insert(key.clone());
    let job = GrantJob::default();
    let e = publish_granted(&md, &ctx, &job).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    assert_eq!(*job.runs.lock().unwrap(), 0, "never admitted");
    assert_eq!(counts(&md).1, 0, "no commit");
    assert!(nothing_published(&md, &ctx));
    // the revoke commits and releases the row
    {
        let mut s = md.0.lock().unwrap();
        s.held.remove(&key);
        s.rows.insert(key, (grant_body(&revoked_grant()), 2));
    }
    let job = GrantJob::default();
    let e = publish_granted(&md, &ctx, &job).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_CAPABILITY_DENIED);
    assert_eq!(
        *job.refused.lock().unwrap(),
        Some(GrantRefusal::Denied(GrantDenied::Revoked))
    );
    assert!(nothing_published(&md, &ctx));
}

// ---------------------------------------------------------------- SEAM-05 §3.14 W6: the null version by versioning

/// The bucket's record, as `versioning` (Active): re-seeding it between PUTs is a versioning change.
fn set_versioning(md: &Mem, ctx: &RequestContext, versioning: Versioning) {
    crate::pipeline::multipart::tests::seed_bucket_in(md, ctx, versioning, BucketState::Active);
}

/// The head's (current, null_version), read back through the metadata crate's decoder.
fn current_and_null(md: &Mem, ctx: &RequestContext) -> (Vec<u8>, Vec<u8>) {
    let h = read::<ObjectHead>(md, ctx, &head_key()).unwrap().record;
    (h.current, h.null_version)
}

/// [`run`] with a provider bound (S4.6 slice 2a): the AWS table, as the reference provider decides it. With none, a
/// versioned bucket's publication fails closed (501, `versioning::publish_disposition`).
fn run_v(md: &Mem, ctx: &RequestContext, c: &Case) -> Result<PublishOutcome, NvStxError> {
    let p = crate::pipeline::versioning::tests::Aws { attachment: false };
    let mut req = c.req(ctx);
    req.versioning = Some(&p);
    block_on(publish_paced(md, &req, &TestPacer::new()))
}

/// Every `gc.handoff` event's payload, in commit order.
fn handed_off(md: &Mem, ctx: &RequestContext) -> Vec<Handoff> {
    handoffs(md, ctx).into_iter().map(|(_, _, h)| h).collect()
}

fn superseded_of(generation: u8) -> Handoff {
    Handoff::Superseded {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: InternalGenerationId::from_bytes([generation; 16]).unwrap(),
    }
}

/// Unversioned ALLOW: an overwrite makes the new generation the null version. DENY: the replaced generation is no
/// longer the null version, and its one `Superseded` handoff commits with the overwrite.
#[test]
fn unversioned_put_makes_the_new_generation_the_null_version_and_hands_the_old_one_off() {
    let ctx = context();
    let md = Mem::default();
    set_versioning(&md, &ctx, Versioning::Unversioned);
    run_v(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    run_v(&md, &ctx, &Case::new(0x12, 0x62, &[10])).unwrap();
    assert_eq!(
        current_and_null(&md, &ctx),
        (vec![0x12; 16], vec![0x12; 16])
    );
    assert_eq!(handed_off(&md, &ctx), vec![superseded_of(0x11)]);
}

/// Enabled DENY: a PUT over a head whose null version is N0 (written while the bucket was unversioned) never makes the
/// new generation the null version: N0 is carried unchanged, and nothing is handed off (N0 and the old current stay
/// readable).
#[test]
fn enabled_put_carries_the_previous_null_version_and_never_takes_it() {
    let ctx = context();
    let md = Mem::default();
    set_versioning(&md, &ctx, Versioning::Unversioned);
    run_v(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    set_versioning(&md, &ctx, Versioning::Enabled);
    run_v(&md, &ctx, &Case::new(0x12, 0x62, &[10])).unwrap();
    assert_eq!(
        current_and_null(&md, &ctx),
        (vec![0x12; 16], vec![0x11; 16])
    );
    run_v(&md, &ctx, &Case::new(0x13, 0x63, &[10])).unwrap();
    assert_eq!(
        current_and_null(&md, &ctx),
        (vec![0x13; 16], vec![0x11; 16])
    );
    assert!(handed_off(&md, &ctx).is_empty());
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).is_some());
}

/// Enabled ALLOW: the first PUT of a key in an Enabled bucket publishes with no null version (empty), and the head
/// still passes the metadata crate's own checks (`read` decodes it).
#[test]
fn enabled_first_put_publishes_with_no_null_version() {
    let ctx = context();
    let md = Mem::default();
    set_versioning(&md, &ctx, Versioning::Enabled);
    let out = run_v(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    assert_eq!(out.version_seq, 1);
    assert_eq!(current_and_null(&md, &ctx), (vec![0x11; 16], Vec::new()));
    assert!(handed_off(&md, &ctx).is_empty());
}

/// Suspended ALLOW: a PUT makes the new generation the null version and hands the previous null version N0 off once,
/// in its own transaction; the old current (another generation, written while Enabled) is not handed off and stays
/// readable. A second Suspended PUT hands off the first one's null version (null = current there), again once.
#[test]
fn suspended_put_takes_the_null_version_and_hands_off_only_the_previous_null() {
    let ctx = context();
    let md = Mem::default();
    set_versioning(&md, &ctx, Versioning::Unversioned);
    run_v(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    set_versioning(&md, &ctx, Versioning::Enabled);
    run_v(&md, &ctx, &Case::new(0x12, 0x62, &[10])).unwrap();
    assert!(handed_off(&md, &ctx).is_empty());
    set_versioning(&md, &ctx, Versioning::Suspended);
    run_v(&md, &ctx, &Case::new(0x13, 0x63, &[10])).unwrap();
    assert_eq!(
        current_and_null(&md, &ctx),
        (vec![0x13; 16], vec![0x13; 16])
    );
    assert_eq!(handed_off(&md, &ctx), vec![superseded_of(0x11)]);
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x12)).is_some());
    run_v(&md, &ctx, &Case::new(0x14, 0x64, &[10])).unwrap();
    assert_eq!(
        current_and_null(&md, &ctx),
        (vec![0x14; 16], vec![0x14; 16])
    );
    assert_eq!(
        handed_off(&md, &ctx),
        vec![superseded_of(0x11), superseded_of(0x13)]
    );
}

/// Suspended DENY: no previous null version (the key was written only while Enabled) hands nothing off, and the old
/// current stays readable; a previous null version equal to the new generation (a replay) is never handed off.
#[test]
fn suspended_put_without_another_previous_null_hands_nothing_off() {
    let ctx = context();
    let md = Mem::default();
    set_versioning(&md, &ctx, Versioning::Enabled);
    run_v(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    set_versioning(&md, &ctx, Versioning::Suspended);
    run_v(&md, &ctx, &Case::new(0x12, 0x62, &[10])).unwrap();
    assert_eq!(
        current_and_null(&md, &ctx),
        (vec![0x12; 16], vec![0x12; 16])
    );
    assert!(handed_off(&md, &ctx).is_empty());
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(0x11)).is_some());

    // the replay: the head's null version is the generation being published
    let g = InternalGenerationId::from_bytes([0x12; 16]).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(superseded_by(Supersede::NullOnly, Some(&head), g), None);
    let other = InternalGenerationId::from_bytes([0x13; 16]).unwrap();
    assert_eq!(
        superseded_by(Supersede::NullOnly, Some(&head), other),
        Some(g),
        "the same head hands its null version off to any other generation"
    );
}

/// PRESERVE: with no bucket record the new generation is the null version and nothing is handed off; an unknown
/// versioning value fails closed (S4.6 slice 2a). `build` keeps the unversioned rule.
#[test]
fn absent_bucket_record_keeps_the_new_generation_as_null_and_hands_nothing_off() {
    let ctx = context();
    let md = Mem::default();
    run_v(&md, &ctx, &Case::new(0x11, 0x61, &[10])).unwrap();
    run_v(&md, &ctx, &Case::new(0x12, 0x62, &[10])).unwrap();
    assert_eq!(
        current_and_null(&md, &ctx),
        (vec![0x12; 16], vec![0x12; 16])
    );
    assert!(handed_off(&md, &ctx).is_empty());

    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    // S4.6 slice 2a: an unknown versioning value no record may hold now fails closed (ERR_INTERNAL), never a default;
    // Enabled is the provider's Versioned row
    let aws = crate::pipeline::versioning::tests::Aws { attachment: false };
    assert_eq!(
        crate::pipeline::versioning::publish_disposition(Some(&aws), 9)
            .unwrap_err()
            .code(),
        err::ERR_INTERNAL
    );
    assert_eq!(
        crate::pipeline::versioning::publish_disposition(Some(&aws), Versioning::Enabled as i32)
            .unwrap()
            .version,
        PublicVersion::Versioned
    );
    let c = Case::new(0x13, 0x63, &[10]);
    let set = build(&c.req(&ctx), Some(&head)).unwrap();
    assert_eq!(set.head.null_version, vec![0x13; 16]);
}

/// S4.18 T4-3f-2a (nv-stx's Q-S05-2 ruling): a restore places its copies with the PUT's own pure `placement`, so the
/// RecordDirectory `0x22` a restore stages (the source's snapshot body, filled with those placements) equals the one a
/// PUT writes for the same receipts and the same current placement generation, at generation 1 and at a later one.
#[test]
fn ct_bak_20_t43f2_restored_0x22_equals_the_puts_for_the_same_receipt() {
    for (generation, copies) in [(1, 0usize), (5, 0), (1, 2)] {
        let r = receipt(0x71, 4096, 2);
        let extra: Vec<DurabilityReceipt> = (0..copies)
            .map(|i| {
                let mut c = receipt(0x71, 4096, 2);
                c.locator.pool_id = [0x60 + u8::try_from(i).unwrap(); 16];
                c
            })
            .collect();
        let put = directory_entry(&r, &extra, generation).unwrap();
        // the backup carries the entry without its placements (a snapshot body), the restore fills it again
        let snapshot = RecordDirectoryEntry {
            placements: Vec::new(),
            coverage: None,
            stripe: None,
            ..put.clone()
        };
        let placements = core::iter::once(&r)
            .chain(&extra)
            .map(|c| placement(c, generation))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let restored = snapshot.fill(placements).unwrap();
        // SEAM-05 INV-IO-16: one placement rule for both writers
        assert_eq!(
            restored, put,
            "generation {generation}, {copies} extra copies"
        );
    }
    // pure: the same inputs place the same bytes twice
    let r = receipt(0x72, 10, 2);
    assert_eq!(placement(&r, 3).unwrap(), placement(&r, 3).unwrap());
}

// S6.28 L1: group publication (several PUTs in one transaction)
#[path = "group_tests.rs"]
mod group_tests;

// S4.12b A1: the publication of a body of several erasure-coded stripes
#[cfg(feature = "ec-provisional")]
#[path = "publication_ec_tests.rs"]
mod publication_ec_tests;

// S4.18 T2-1c-1: a backup writer's repository publication under its ticket rows
#[path = "publication_backup_tests.rs"]
pub(crate) mod publication_backup_tests;

// S4.3 C2: the publication guard of SEAM-03 ruling R-S43C1-c (a sealed record's DEK lease deadline + G, D)
#[path = "lease_guard_tests.rs"]
pub(crate) mod lease_guard_tests;
