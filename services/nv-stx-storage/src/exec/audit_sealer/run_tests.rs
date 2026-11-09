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
                encryption: BucketEncryptionSummary {
                    id: tid(0x0E),
                    mode: EncryptionSummary::None,
                    security_domain: tid(0x0F),
                },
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
    fn publish(&self, p: u16, order: u64) {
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
    /// The record type of each `put`, applied to [`Mem`]'s type map at commit.
    typed: Vec<(Vec<u8>, &'static str)>,
    /// Events this transaction emitted, typed (the outbox is a typed map), added to it at commit.
    emitted: Vec<(OutboxEventKey, OutboxEvent)>,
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
        let t = MemTxn {
            mem: self,
            scope: scope.clone(),
            reads: vec![],
            writes: vec![],
            typed: vec![],
            emitted: vec![],
        };
        async move { Ok(t) }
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
        let found = self.mem.rows.lock().unwrap().get(&key).cloned();
        self.reads.push((key, found.as_ref().map(|(r, _)| *r)));
        found
            .map(|(revision, body)| {
                Ok(Versioned {
                    record: R::decode_body(&body, R::SCHEMA_VERSION)?,
                    revision,
                })
            })
            .transpose()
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
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        let key = k.encode(&self.scope)?;
        self.typed.push((key.clone(), core::any::type_name::<R>()));
        self.writes.push((key, Some(body)));
        Ok(())
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        self.reads.push((k.encode(&self.scope)?, expected));
        self.put(k, v)
    }
    /// The typed outbox's `emit_all`: each event at the partition's next order (the head row is not modelled).
    fn emit_all(
        &mut self,
        evs: Vec<nv_stx_metadata::authority::OutboxEventDraft>,
    ) -> impl Future<Output = Result<Vec<nv_stx_metadata::authority::OutboxPosition>, MdError>> + Send
    {
        let mut out = Vec::new();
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
            self.emitted.push((
                OutboxEventKey {
                    partition: p,
                    commit_order: next,
                    event: ev.event_id,
                },
                OutboxEvent {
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
                },
            ));
            out.push(nv_stx_metadata::authority::OutboxPosition {
                partition: p,
                commit_order: next,
            });
        }
        async move { Ok(out) }
    }
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        self.writes.push((k.encode(&self.scope)?, None));
        Ok(())
    }
    async fn guard(&mut self, _g: Guard) -> Result<(), MdError> {
        Ok(())
    }
    fn get_fenced<R: Record>(
        &mut self,
        k: &R::Key,
        _expected: NamespaceEpoch,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        let r = self.read(k);
        async move { r }
    }
    fn outbox_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError>> + Send {
        let page: Vec<_> = self
            .mem
            .outbox
            .lock()
            .unwrap()
            .range((partition, after + 1)..=(partition, u64::MAX))
            .take(usize::try_from(limit).unwrap())
            .map(|(_, v)| v.clone())
            .collect();
        async move { Ok(page) }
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
        async move { Ok(rows) }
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
        async move { Ok(rows) }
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
        // the committed rows of the one state's range, in key order (WP-D2-04 task 2, slice 2)
        let page = nv_stx_metadata::authority::job_queue_range(&self.scope, state, after.as_ref())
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
        // the test chains stay short: the newest of the first 64 sequence numbers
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
        async move { Ok(r) }
    }
    fn commit(
        self,
        marker: Option<MarkerPut>,
    ) -> impl Future<Output = Result<CommitOutcome, MdError>> + Send {
        let r = (|| {
            let mut rows = self.mem.rows.lock().unwrap();
            for (k, rev) in &self.reads {
                if rows.get(k).map(|(r, _)| *r) != *rev {
                    return Err(conflict());
                }
            }
            assert!(marker.is_some(), "a sealing commit carries its marker");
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
    let sealer = AuditSealer::new([1; 16], None, None);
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

/// XO HIGH on #1667: a start replay's quarantine, with no PUT after it, is sealed on the sealer's next tick and
/// readable in its batch: the audit commit queues its outbox partition (0) itself.
#[test]
fn a_quarantine_audit_with_no_later_put_is_sealed_and_readable() {
    use super::super::bench_replay::{QuarantineAudit, commit_quarantine_audit, quarantine_draft};
    use nv_stx_telemetry::audit::kinds::IO_REPLAY_RECORD_QUARANTINED;
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let (mem, c) = (Mem::default(), ctx());
    // a fresh sealer (a restart): nothing has queued any partition, and no PUT follows
    let sealer = AuditSealer::new([1; 16], None, None);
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
