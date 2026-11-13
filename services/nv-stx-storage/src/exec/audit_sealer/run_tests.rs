//! The sealer's run loop over an in-memory metadata double (D37, the XO's L1 check): no periodic sweep queues a
//! partition that no `committed` call named, so a publish whose commit may have landed (an error naming a reconcile)
//! queues its namespace through `publish_failed`, and its audit event is sealed on the next tick even when no reconcile
//! settles it. The double applies a transaction's reads and revisions at commit (a conflict otherwise), as
//! `authority_tests`' `Mem` does, and keeps the outbox as typed events, since `outbox_after` is a range read. It is
//! test-only, never integration evidence: the real-TiKV half is the bed (`tikv-pd-fit` S15).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_metadata::authority::{
    CommitOutcome, Guard, MdError, ObjectSelector, OutboxEventKey, ReadSnapshot, ReadTs, Record,
    RecordKey, ScanKey, ScanRows, ScopedRange, SnapshotRecord, VersionRecordView, Versioned,
    ambiguous_commit, check_scan_limit, conflict,
};
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_telemetry::audit::batch::source_range::Range;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    EndpointBinding, ObjectTarget, OperationCode, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{IdKind, OutboxEventId, TypedId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::PublicVersionSelector;

use super::*;

const P: u16 = 5;
const BUCKET: u8 = 0x14;

// the double and its context builder are shared with the object.committed feed's run tests (`committed_feed/tests.rs`)
pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

pub(crate) fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x02),
    }
}

/// A kernel-minted PUT context (the `windows` tests' builder), whose scope the sealer's maintenance scope copies.
pub(crate) fn ctx() -> Arc<RequestContext> {
    ctx_for(
        ns(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    )
}

/// [`ctx`] in namespace `scope`, its bucket's encryption summary `encryption` (WP-M0-20 4c slice 2b: an encrypted
/// bucket of a KMS fixture's namespace).
pub(crate) fn ctx_for(
    scope: NamespaceScope,
    encryption: BucketEncryptionSummary,
) -> Arc<RequestContext> {
    let ns = || scope;
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    let service = LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    };
    let authority = AuthenticatedNamespaceAuthority::for_test(
        ns(),
        Some(EndpointBinding {
            endpoint: tid(0x0C),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: tid(0x08),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(tid(0x01)),
            credential: CredentialRef {
                id: tid(0x07),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(tid(0x12)),
        },
        NamespaceProfileRef {
            profile_id: tid(0x09),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    );
    let parts = RequestParts {
        request_id: tid(0x0B),
        target_scope: ns(),
        operation: OperationCode(21),
        access: AccessClass::Read,
        bucket: Some(OwnedBucket {
            scope: BucketScope {
                ns: ns(),
                bucket: tid(BUCKET),
            },
            context: BucketContext {
                bucket: tid(BUCKET),
                bucket_generation: BucketGeneration::new(1).unwrap(),
                pipeline_generation: PipelineGeneration::new(1).unwrap(),
                deduplication: Selection::None,
                compression: Selection::None,
                encryption,
            },
        }),
        object: Some(ObjectTarget::Unresolved {
            key: ObjectKey::from_wire_bytes(b"k").unwrap(),
            selector: PublicVersionSelector::Current,
        }),
        authorized_range: ByteRange::new(0, 1 << 30),
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(30)),
    };
    mint_request_context(&authority, &service, parts).unwrap()
}

pub(crate) fn bucket() -> BucketId {
    tid(BUCKET)
}

/// The audit event at `order` of partition `p`, as `emit_all` would have written it.
fn event(p: u16, order: u64) -> (OutboxEventKey, OutboxEvent) {
    let id = OutboxEventId::from_bytes([u8::try_from(order % 250).unwrap() + 1; 16]).unwrap();
    (
        OutboxEventKey {
            partition: p,
            commit_order: order,
            event: id,
        },
        OutboxEvent {
            bytes_through: None,
            id: id.as_bytes().to_vec(),
            r#type: event_type(EventClass::AuditRequired),
            time_ns: 1,
            partition: u32::from(p),
            commit_order: order,
            commit_id: Vec::new(),
            policy_generation: 1,
            trace_id: Vec::new(),
            data: vec![u8::try_from(order % 251).unwrap(); 40],
        },
    )
}

/// key bytes -> (revision, body)
type Rows = BTreeMap<Vec<u8>, (u64, Vec<u8>)>;
/// `(partition, order)` -> the event
type Outbox = BTreeMap<(u16, u64), (OutboxEventKey, OutboxEvent)>;

/// key bytes -> (revision, body); the outbox by `(partition, order)`; transaction counters. Since S6.20 E3 also the
/// markers its commits wrote and the record type of each row a transaction put (E3's crash test runs the real
/// publication over it and counts what that committed).
#[derive(Default)]
pub(crate) struct Mem {
    pub(crate) rows: Mutex<Rows>,
    pub(crate) outbox: Mutex<Outbox>,
    /// Each committed transaction's marker, in commit order.
    pub(crate) markers: Mutex<Vec<MarkerPut>>,
    /// key bytes -> the record type a committed `put` wrote there (`core::any::type_name`).
    types: Mutex<BTreeMap<Vec<u8>, &'static str>>,
    begins: AtomicUsize,
    commits: AtomicUsize,
    rollbacks: AtomicUsize,
    /// Rollbacks of a transaction that took a locking read (on TiKV each is a `PessimisticRollback`, a raft write).
    locked_rollbacks: AtomicUsize,
}

impl Mem {
    /// Every stored row of record type `R`, decoded, in key order.
    pub(crate) fn rows_of<R: Record>(&self) -> Vec<R> {
        let want = core::any::type_name::<R>();
        let types = self.types.lock().unwrap();
        self.rows
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| types.get(*k) == Some(&want))
            .map(|(_, (_, b))| R::decode_body(b, R::SCHEMA_VERSION).unwrap())
            .collect()
    }
    /// Removes every stored row of record type `R` (a test's "the row is gone"); answers how many went.
    pub(crate) fn remove_all<R: Record>(&self) -> usize {
        let want = core::any::type_name::<R>();
        let types = self.types.lock().unwrap();
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|k, _| types.get(k) != Some(&want));
        before - rows.len()
    }
    /// A publication's committed outbox event (its commit is the PUT's, not this test's).
    pub(crate) fn publish(&self, p: u16, order: u64) {
        let (k, e) = event(p, order);
        self.outbox.lock().unwrap().insert((p, order), (k, e));
    }
    pub(crate) fn counts(&self) -> (usize, usize, usize) {
        (
            self.begins.swap(0, Ordering::SeqCst),
            self.commits.swap(0, Ordering::SeqCst),
            self.rollbacks.swap(0, Ordering::SeqCst),
        )
    }
    /// Rollbacks that released a lock since the last call.
    pub(crate) fn locked_rollbacks(&self) -> usize {
        self.locked_rollbacks.swap(0, Ordering::SeqCst)
    }
    pub(crate) fn get<R: Record>(&self, s: &MetadataScope, k: &R::Key) -> Option<R> {
        let key = k.encode(s).unwrap();
        self.rows
            .lock()
            .unwrap()
            .get(&key)
            .map(|(_, b)| R::decode_body(b, R::SCHEMA_VERSION).unwrap())
    }
}

/// The double never opens a read snapshot (the sealer reads only in its transaction).
pub(crate) struct NoSnap(MetadataScope);

impl ReadSnapshot for NoSnap {
    fn scope(&self) -> &MetadataScope {
        &self.0
    }
    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        core::num::NonZeroU64::MIN
    }
    async fn get<R: SnapshotRecord>(
        &mut self,
        _k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
}

pub(crate) struct MemTxn<'a> {
    mem: &'a Mem,
    scope: MetadataScope,
    reads: Vec<(Vec<u8>, Option<u64>)>,
    writes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// A locking read was taken.
    locked: bool,
    /// The record type of each `put`, applied to [`Mem`]'s type map at commit.
    typed: Vec<(Vec<u8>, &'static str)>,
    /// Events this transaction emitted, typed (the sealer's `outbox_after` reads this map), added to it at commit.
    emitted: Vec<(OutboxEventKey, OutboxEvent)>,
    /// S6.25 (F) D3 (SEAM-03 INV-MD-02): the scope purpose's family gate, asked as CP-019 asks it.
    gate: ScopeGate,
}

impl MetadataAuthority for Mem {
    type Txn<'a> = MemTxn<'a>;
    type Snapshot<'a> = NoSnap;
    async fn read_snapshot(
        &self,
        _scope: &MetadataScope,
        _at: Option<ReadTs>,
    ) -> Result<NoSnap, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
    fn begin(
        &self,
        scope: &MetadataScope,
        _opts: TxnOptions,
    ) -> impl Future<Output = Result<MemTxn<'_>, MdError>> + Send {
        self.begins.fetch_add(1, Ordering::SeqCst);
        let t = ScopeGate::new(scope).map(|gate| MemTxn {
            mem: self,
            scope: scope.clone(),
            reads: vec![],
            writes: vec![],
            locked: false,
            typed: vec![],
            gate,
            emitted: vec![],
        });
        async move { t }
    }
    async fn resolve(
        &self,
        _scope: &MetadataScope,
        _sel: &ObjectSelector,
    ) -> Result<VersionRecordView, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
}

impl MemTxn<'_> {
    fn read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        let key = k.encode(&self.scope)?;
        // S6.25 (F) D3: the purpose's family gate, before the rows are asked
        self.gate.get::<R>(&key)?;
        let found = self.mem.rows.lock().unwrap().get(&key).cloned();
        self.reads
            .push((key.clone(), found.as_ref().map(|(r, _)| *r)));
        let got = found
            .map(|(revision, body)| {
                Ok::<_, MdError>(Versioned {
                    record: R::decode_body(&body, R::SCHEMA_VERSION)?,
                    revision,
                })
            })
            .transpose()?;
        self.gate.read::<R>(&key, got.as_ref());
        Ok(got)
    }

    fn write<R: Record>(&mut self, key: Vec<u8>, v: &R) -> Result<(), MdError> {
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        self.typed.push((key.clone(), core::any::type_name::<R>()));
        self.writes.push((key, Some(body)));
        Ok(())
    }
}

impl GuardedTxn for MemTxn<'_> {
    fn start_ts(&self) -> u64 {
        1
    }
    fn get<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        let r = self.read(k);
        async move { r }
    }
    fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        self.locked = true;
        let r = self.read(k);
        async move { r }
    }
    /// §3.7 `scan` over the committed rows, with the trait's bounds and limit rule (the double for storage callers'
    /// unit tests; the real-TiKV half is `tikv-pd-fit` S31).
    fn scan<R: Record>(
        &mut self,
        r: &ScopedRange<R>,
        limit: u32,
    ) -> impl Future<Output = Result<ScanRows<R>, MdError>> + Send
    where
        R::Key: ScanKey,
    {
        let got = (|| {
            check_scan_limit(limit)?;
            // S6.25 (F) D3: the purpose's family gate, as CP-019 asks it
            self.gate.scan_of::<R>()?;
            let b = r.bounds(&self.scope)?;
            let rows = self.mem.rows.lock().unwrap();
            rows.range(b.start..b.end)
                .take(usize::try_from(limit).unwrap())
                .map(|(k, (revision, body))| {
                    Ok((
                        R::Key::decode_under(&self.scope, k)?,
                        Versioned {
                            record: R::decode_body(body, R::SCHEMA_VERSION)?,
                            revision: *revision,
                        },
                    ))
                })
                .collect::<Result<Vec<_>, MdError>>()
        })();
        async move { got }
    }
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.put(&key, v, None)?;
        self.write(key, v)
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.put(&key, v, Some(expected))?;
        self.reads.push((key.clone(), expected));
        self.write(key, v)
    }
    /// As CP-019 (S6.23 D2-1): another commit's `Abandoned` marker, through the purpose's gate, expected absent, in
    /// this transaction's write set (the blind DELETE's withdrawal, E3b-3 residual test).
    fn withdraw(&mut self, m: MarkerPut) -> Result<(), MdError> {
        nv_stx_metadata::authority::check_withdrawal(&m)?;
        self.gate.marker(&m)?;
        let key = m.key().encode(&self.scope)?;
        let mut body = Vec::new();
        m.body().encode_body(&mut body)?;
        self.reads.push((key.clone(), None));
        self.writes.push((key, Some(body)));
        Ok(())
    }
    /// The typed outbox's `emit_all`: each event at the partition's next order (the head row is not modelled), kept in
    /// the typed map the sealer reads and also stored as its `OutboxEvent` row, as CP-019 stores it (a publication test
    /// reads the committed `audit.required` rows with [`Mem::rows_of`]).
    fn emit_all(
        &mut self,
        evs: Vec<nv_stx_metadata::authority::OutboxEventDraft>,
    ) -> impl Future<Output = Result<Vec<nv_stx_metadata::authority::OutboxPosition>, MdError>> + Send
    {
        let mut out = Vec::new();
        let mut failed = None;
        for ev in evs {
            let p = ev.partition;
            let next = {
                let outbox = self.mem.outbox.lock().unwrap();
                let stored = outbox
                    .range((p, 0)..=(p, u64::MAX))
                    .next_back()
                    .map_or(0, |(k, _)| k.1);
                let pending = self
                    .emitted
                    .iter()
                    .filter(|(k, _)| k.partition == p)
                    .map(|(k, _)| k.commit_order)
                    .max()
                    .unwrap_or(0);
                stored.max(pending) + 1
            };
            let key = OutboxEventKey {
                partition: p,
                commit_order: next,
                event: ev.event_id,
            };
            let event = OutboxEvent {
                id: ev.event_id.as_bytes().to_vec(),
                r#type: event_type(ev.class),
                time_ns: ev.time_ns,
                partition: u32::from(p),
                commit_order: next,
                commit_id: ev
                    .commit_id
                    .map(|c| c.as_bytes().to_vec())
                    .unwrap_or_default(),
                policy_generation: ev.policy_generation,
                trace_id: ev.trace_id.map(|t| t.to_vec()).unwrap_or_default(),
                data: ev.data,
                bytes_through: None,
            };
            if let Err(e) = self.put(&key, &event) {
                failed = Some(e);
                break;
            }
            self.emitted.push((key, event));
            out.push(nv_stx_metadata::authority::OutboxPosition {
                partition: p,
                commit_order: next,
            });
        }
        async move { failed.map_or(Ok(out), Err) }
    }
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.delete::<R>(&key)?;
        self.writes.push((key, None));
        Ok(())
    }
    async fn guard(&mut self, _g: Guard) -> Result<(), MdError> {
        self.gate.unchecked()
    }
    fn get_fenced<R: Record>(
        &mut self,
        k: &R::Key,
        _expected: NamespaceEpoch,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        let r = self.gate.unchecked().and_then(|()| self.read(k));
        async move { r }
    }
    fn outbox_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError>> + Send {
        // S6.25 (F) D3: the range read through the purpose's family gate (OutboxEvent 0x70)
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_OUTBOX_EVENT);
        let outbox = self.mem.outbox.lock().unwrap();
        let page: Vec<_> = outbox
            .range((partition, after + 1)..=(partition, u64::MAX))
            .take(usize::try_from(limit).unwrap())
            .map(|(_, v)| v.clone())
            .collect();
        // as CP-019: a run past `after + 1` with nothing retained at or below `after` is a trimmed prefix
        let gap = nv_stx_metadata::authority::outbox_leading_gap(after, &page)
            && outbox
                .range((partition, 0)..=(partition, after))
                .next()
                .is_none();
        drop(outbox);
        async move {
            gate?;
            if gap {
                Err(nv_stx_metadata::authority::feed_gap())
            } else {
                Ok(page)
            }
        }
    }
    fn outbox_from(
        &mut self,
        partition: u16,
        from: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError>> + Send {
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_OUTBOX_EVENT);
        let page: Vec<_> = self
            .mem
            .outbox
            .lock()
            .unwrap()
            .range((partition, from)..=(partition, u64::MAX))
            .take(usize::try_from(limit).unwrap())
            .map(|(_, v)| v.clone())
            .collect();
        async move { gate.map(|()| page) }
    }
    fn heads_after(
        &mut self,
        bucket: nv_stx_types::id::BucketId,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> impl Future<
        Output = Result<
            Vec<(
                nv_stx_metadata::authority::ObjectHeadKey,
                nv_stx_metadata::records::publication::ObjectHead,
            )>,
            MdError,
        >,
    > + Send {
        // S6.25 (F) D3: the range read through the purpose's family gate (ObjectHead 0x10)
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_OBJECT_HEAD);
        let r =
            nv_stx_metadata::authority::heads_after_range(&self.scope, &bucket, after.as_deref())
                .unwrap();
        let rows: Vec<_> = self
            .mem
            .rows
            .lock()
            .unwrap()
            .range(r.start..r.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, (_, b))| {
                (
                    nv_stx_metadata::authority::ObjectHeadKey::decode_under(&self.scope, k).unwrap(),
                    <nv_stx_metadata::records::publication::ObjectHead as Record>::decode_body(
                        b,
                        <nv_stx_metadata::records::publication::ObjectHead as Record>::SCHEMA_VERSION,
                    )
                    .unwrap(),
                )
            })
            .collect();
        async move { gate.map(|()| rows) }
    }
    fn index_definitions_after(
        &mut self,
        after: Option<nv_stx_metadata::authority::IndexDefinitionKey>,
        limit: u32,
    ) -> impl Future<
        Output = Result<
            Vec<(
                nv_stx_metadata::authority::IndexDefinitionKey,
                nv_stx_metadata::records::index::IndexDefinition,
            )>,
            MdError,
        >,
    > + Send {
        type Def = nv_stx_metadata::records::index::IndexDefinition;
        // S6.25 (F) D3: the range read through the purpose's family gate (IndexDefinition 0x51)
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_INDEX_DEFINITION);
        let r =
            nv_stx_metadata::authority::index_definitions_after_range(&self.scope, after.as_ref())
                .unwrap();
        let rows: Vec<_> = self
            .mem
            .rows
            .lock()
            .unwrap()
            .range(r.start..r.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, (_, b))| {
                (
                    nv_stx_metadata::authority::IndexDefinitionKey::decode_under(&self.scope, k)
                        .unwrap(),
                    <Def as Record>::decode_body(b, <Def as Record>::SCHEMA_VERSION).unwrap(),
                )
            })
            .collect();
        async move { gate.map(|()| rows) }
    }
    fn job_queue_after(
        &mut self,
        state: u8,
        after: Option<nv_stx_metadata::authority::JobQueueIndexKey>,
        limit: u32,
    ) -> impl Future<
        Output = Result<
            Vec<(
                nv_stx_metadata::authority::JobQueueIndexKey,
                nv_stx_metadata::records::job::JobQueueEntry,
            )>,
            MdError,
        >,
    > + Send {
        // the committed rows of the one state's range, in key order (WP-D2-04 task 2, slice 2); S6.25 (F) D3: through
        // the purpose's family gate (JobQueueIndex 0x83)
        let page = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_JOB_QUEUE_INDEX)
            .and_then(|()| {
                nv_stx_metadata::authority::job_queue_range(&self.scope, state, after.as_ref())
            })
            .map(|r| {
                self.mem
                    .rows
                    .lock()
                    .unwrap()
                    .range(r.start..r.end)
                    .take(usize::try_from(limit).unwrap())
                    .map(|(k, (_, b))| {
                        (
                            nv_stx_metadata::authority::JobQueueIndexKey::decode_under(
                                &self.scope,
                                k,
                            )
                            .unwrap(),
                            <nv_stx_metadata::records::job::JobQueueEntry as Record>::decode_body(
                                b, 1,
                            )
                            .unwrap(),
                        )
                    })
                    .collect()
            });
        async move { page }
    }
    fn last_audit_batch(
        &mut self,
        stream_kind: u8,
        partition: u16,
    ) -> impl Future<Output = Result<Option<(AuditBatchKey, AuditBatchBody)>, MdError>> + Send {
        // the test chains stay short: the newest of the first 64 sequence numbers; S6.25 (F) D3: through the purpose's
        // family gate (AuditBatch 0x90)
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_AUDIT_BATCH);
        let rows = self.mem.rows.lock().unwrap();
        let r = (1..=64u64)
            .rev()
            .map(|batch_seq| AuditBatchKey {
                stream_kind,
                partition,
                batch_seq,
            })
            .find_map(|k| {
                let key = k.encode(&self.scope).unwrap();
                rows.get(&key).map(|(_, b)| {
                    (
                        k,
                        AuditBatchBody::decode_body(b, AuditBatchBody::SCHEMA_VERSION).unwrap(),
                    )
                })
            });
        async move { gate.map(|()| r) }
    }
    fn commit(
        self,
        marker: Option<MarkerPut>,
    ) -> impl Future<Output = Result<CommitOutcome, MdError>> + Send {
        let r = (|| {
            // S6.25 (F) D3: the marker (0x16) through the purpose's gate
            if let Some(m) = &marker {
                self.gate.marker(m)?;
            }
            let mut rows = self.mem.rows.lock().unwrap();
            for (k, rev) in &self.reads {
                if rows.get(k).map(|(r, _)| *r) != *rev {
                    return Err(conflict());
                }
            }
            // as CP-019's commit: a marker is required unless the scope is self-marked (the first-tenant latch, P6)
            assert!(
                marker.is_some() || self.scope.self_marked_commit().is_some(),
                "a sealing commit carries its marker"
            );
            self.mem.markers.lock().unwrap().extend(marker);
            self.mem.types.lock().unwrap().extend(self.typed);
            let mut outbox = self.mem.outbox.lock().unwrap();
            for (k, e) in self.emitted {
                outbox.insert((k.partition, k.commit_order), (k, e));
            }
            for (k, v) in self.writes {
                match v {
                    Some(b) => {
                        // as CP-019's commit does: every written key is of a registered family (slice 5 review H1)
                        if let Err(e) = nv_stx_metadata::families::validate_key(&k) {
                            panic!("the double refuses an unregistered key ({e:?}): {k:02x?}");
                        }
                        let rev = rows.get(&k).map_or(1, |(r, _)| r + 1);
                        rows.insert(k, (rev, b));
                    }
                    None => {
                        // the retention trim deletes 0x70 rows, which this double keeps in its typed outbox
                        if let Ok(ok) = OutboxEventKey::decode_under(&self.scope, &k) {
                            // through the guard this commit already holds (a second lock() would self-deadlock)
                            outbox.remove(&(ok.partition, ok.commit_order));
                        }
                        rows.remove(&k);
                    }
                }
            }
            self.mem.commits.fetch_add(1, Ordering::SeqCst);
            Ok(CommitOutcome::Committed { commit_ts: 1 })
        })();
        async move { r }
    }
    async fn rollback(self) -> Result<(), MdError> {
        self.mem.rollbacks.fetch_add(1, Ordering::SeqCst);
        if self.locked {
            self.mem.locked_rollbacks.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

pub(crate) fn scope(c: &RequestContext) -> MetadataScope {
    MetadataScope::for_maintenance(c, Deadline::after(Instant::now(), STEP_DEADLINE))
}

/// The cursor's acked order and the batches of partition `p`, as `(batch_seq, first_order, last_order, events)`.
fn chain(mem: &Mem, c: &RequestContext, p: u16) -> (u64, Vec<(u64, u64, u64, usize)>) {
    let s = scope(c);
    let acked = mem
        .get::<OutboxConsumer>(
            &s,
            &OutboxConsumerKey {
                consumer_id: CONSUMER.into(),
                partition: p,
            },
        )
        .map_or(0, |c| c.acked_order);
    let batches = (1..=64u64)
        .filter_map(|batch_seq| {
            mem.get::<AuditBatchBody>(
                &s,
                &AuditBatchKey {
                    stream_kind: STREAM_T1,
                    partition: p,
                    batch_seq,
                },
            )
        })
        .map(|body| {
            let b = decode_batch(body.as_bytes()).unwrap();
            let Some(Range::Outbox(o)) = b.source_range.as_ref().and_then(|r| r.range.as_ref())
            else {
                panic!("a T1 batch ranges over the outbox");
            };
            (b.batch_seq, o.first_order, o.last_order, b.events.len())
        })
        .collect();
    (acked, batches)
}

/// The sealer with every partition of the test namespace already seen once (its first `committed` queues all of them,
/// the restart resume), and the counters zeroed.
fn primed(mem: &Mem, c: &RequestContext) -> AuditSealer {
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    sealer.committed(c, bucket(), P);
    let run = block_on(sealer.run_once(mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    let _ = mem.counts();
    sealer
}

#[test]
fn a_publish_that_may_have_committed_queues_its_namespace_and_one_that_did_not_queues_nothing() {
    let (mem, c) = (Mem::default(), ctx());
    let sealer = primed(&mem, &c);
    // a PUT's commit landed but its answer was lost (MD_AMBIGUOUS_COMMIT names its reconcile), and no reconcile
    // settles it: no `committed` call names the event's partition
    mem.publish(P, 1);
    let commit = nv_stx_types::id::CommitId::from_bytes([9; 16]).unwrap();
    sealer.publish_failed(&c, bucket(), &ambiguous_commit(&commit));
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(chain(&mem, &c, P), (1, vec![(1, 1, 1, 1)]));
    let _ = mem.counts();
    // a refused publication committed nothing: nothing is queued, nothing begun
    sealer.publish_failed(&c, bucket(), &conflict());
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    assert_eq!(mem.counts(), (0, 0, 0));
}

/// Outbox byte budget (PR-1): the sealer's cursor copies the partition's running byte count from the last event it
/// passed, whatever its class (here a gc.handoff before the audit event), and stays unknown after a pre-PR event.
#[test]
fn the_sealers_cursor_copies_the_bytes_through_of_the_last_event_it_passed() {
    let (mem, c) = (Mem::default(), ctx());
    let sealer = primed(&mem, &c);
    let bytes_acked = || {
        mem.get::<OutboxConsumer>(
            &scope(&c),
            &OutboxConsumerKey {
                consumer_id: CONSUMER.into(),
                partition: P,
            },
        )
        .and_then(|r| r.bytes_acked)
    };
    // a pre-PR event (no count): the cursor moves, its byte count stays unknown
    mem.publish(P, 1);
    sealer.committed(&c, bucket(), P);
    assert_eq!(block_on(sealer.run_once(&mem)).batches, 1);
    assert_eq!(bytes_acked(), None);
    // counted events: a gc.handoff, then the audit event the batch ends at
    let (k2, mut e2) = event(P, 2);
    e2.r#type = event_type(EventClass::GcHandoff);
    e2.bytes_through = Some(500);
    let (k3, mut e3) = event(P, 3);
    e3.bytes_through = Some(900);
    mem.outbox.lock().unwrap().insert((P, 2), (k2, e2));
    mem.outbox.lock().unwrap().insert((P, 3), (k3, e3));
    sealer.committed(&c, bucket(), P);
    assert_eq!(block_on(sealer.run_once(&mem)).batches, 1);
    assert_eq!(chain(&mem, &c, P).0, 3);
    assert_eq!(bytes_acked(), Some(900));
}

/// XO HIGH on #1667: a start replay's quarantine, with no PUT after it, is sealed on the sealer's next tick and
/// readable in its batch: the audit commit queues its outbox partition (0) itself.
#[test]
fn a_quarantine_audit_with_no_later_put_is_sealed_and_readable() {
    use super::super::bench_replay::{QuarantineAudit, commit_quarantine_audit, quarantine_draft};
    use nv_stx_telemetry::audit::kinds::IO_REPLAY_RECORD_QUARANTINED;
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let (mem, c) = (Mem::default(), ctx());
    // a fresh sealer (a restart): nothing has queued any partition, and no PUT follows
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events), (0, 0));
    let q = QuarantineAudit {
        at: ([0x5A; 16], 8192),
        len: 4096,
        reason: nv_stx_errors::pf::PF_FORMAT_UNSUPPORTED,
        named: None,
    };
    let draft = quarantine_draft(&c, &q, (tid(7), tid(8)), 1_000).unwrap();
    block_on(commit_quarantine_audit(&mem, &sealer, &c, draft)).unwrap();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(chain(&mem, &c, 0), (1, vec![(1, 1, 1, 1)]));
    // readable: the sealed batch carries the event's exact bytes
    let body = mem
        .get::<AuditBatchBody>(
            &scope(&c),
            &AuditBatchKey {
                stream_kind: STREAM_T1,
                partition: 0,
                batch_seq: 1,
            },
        )
        .unwrap();
    let batch = decode_batch(body.as_bytes()).unwrap();
    let ev = nv_stx_telemetry::audit::decode(&batch.events[0]).unwrap();
    assert_eq!(ev.event().kind_code, IO_REPLAY_RECORD_QUARANTINED);
    match ev.event().details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::IoReplayRecordQuarantined(d)) => {
            assert_eq!((d.segment_id.clone(), d.offset), (vec![0x5A; 16], 8192));
        }
        other => panic!("not a quarantine event: {other:?}"),
    }
}

/// D36 (XO finding 1): DENY: a seal with nothing to seal takes no lock, so it rolls none back (on TiKV each was one
/// PessimisticRollback, a raft write and its sync, 0.73 per PUT at 64 KiB c1). ALLOW: a partition with an audit event
/// is still locked, sealed and its cursor advanced, and a moved cursor is planned from its locked value.
#[test]
fn a_seal_with_nothing_to_seal_locks_nothing_and_one_with_work_still_seals() {
    let (mem, c) = (Mem::default(), ctx());
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    // the first `committed` queues every partition of the namespace (the restart resume); none has an event
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    let (begins, commits, rollbacks) = mem.counts();
    assert!(
        begins > 1 && commits == 0 && rollbacks == begins,
        "{begins} {commits} {rollbacks}"
    );
    assert_eq!(
        mem.locked_rollbacks(),
        0,
        "an idle seal locked the cursor and rolled the lock back"
    );
    // a queued partition whose events are already sealed: nothing locked either
    mem.publish(P, 1);
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(chain(&mem, &c, P), (1, vec![(1, 1, 1, 1)]));
    let _ = mem.counts();
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    assert_eq!(mem.locked_rollbacks(), 0);
    // work again: sealed from the cursor, the chain whole
    mem.publish(P, 2);
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(chain(&mem, &c, P), (2, vec![(1, 1, 1, 1), (2, 2, 2, 1)]));
    assert_eq!(mem.locked_rollbacks(), 0);
}
