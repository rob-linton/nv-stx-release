//! S4.20 P1b-1: the three provider operations over an in-memory store that enforces the real purpose gate
//! (`ScopeGate`) and compare-and-set at commit, through the product arms (`answer_read`, `answer_commit`) with the
//! kernel's real mints behind them. Security-relevant (who reads which outbox events, who writes which administrative
//! rows and moves which cursor): every refusal is paired with the allowed case it must not break.
//!
//! - DENY: another provider (the allowlist, and the handler reached anyway); another consumer; a class outside the
//!   pin; an ack of another consumer's cursor; an ack backwards; an ack past the partition's last order; a family
//!   outside the table; a value whose tenant or namespace differs from its key; a replace with no revision; a plain
//!   put; a wrong `schema_id`; a commit naming two namespaces; an ack of a partition in another namespace; a refused
//!   mint, concealed (the kernel's `ScopeMismatch`).
//! - ALLOW: cp-023's own read and its own ack; an insert-if-absent write with its ack; a compare-and-set replace at the
//!   revision read; two commits racing on one cursor revision, exactly one of them winning.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{
    CommitOutcome, FAMILY_OUTBOX_EVENT, MarkerPut, ObjectSelector, OutboxEventKey, ReadSnapshot,
    ReadTs, Record, RecordKey, SnapshotRecord, VersionRecordView, Versioned,
};
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_metadata::value::{ValueHeader, encode_value};
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH;
use nv_stx_types::DomainError;
use nv_stx_types::id::{NamespaceId, OutboxEventId};

use super::*;
use crate::scc_metadata::tests::{admitted_live, clock, grant_local, grant_scope};
use crate::scc_metadata::{ProfileLive, allowed};

const T0: i128 = 1_800_000_000_000;
const DEADLINE_MS: u64 = 1_800_000_003_000;
const RID: [u8; 16] = [0x52; 16];
const CONSUMER: &str = "cp023.metering";
/// Another provider's consumer, with a row in the same partition.
const OTHER_CONSUMER: &str = "cp005.backup";
const PARTITION: u16 = 3;
/// The seeded cursor: `acked_order` 2 at revision 7.
const ACKED: u64 = 2;
const CURSOR_REVISION: u64 = 7;
/// The partition's head: next order 6, so the last committed order is 5.
const NEXT_ORDER: u64 = 6;

// ---- the in-memory store -------------------------------------------------------------------------------------------

/// A stored row: its body and `record_revision`.
type Row = (Vec<u8>, u64);

#[derive(Clone, Copy)]
enum Expect {
    Any,
    Absent,
    Revision(u64),
}

#[derive(Default)]
struct Store {
    rows: Mutex<BTreeMap<Vec<u8>, Row>>,
    /// The one namespace's outbox events by (partition, commit order).
    events: Mutex<BTreeMap<(u16, u64), OutboxEvent>>,
    begins: AtomicUsize,
    commits: AtomicUsize,
    /// A locking read yields once after it read, so two transactions both read before either commits.
    yield_on_lock: AtomicBool,
    /// (P1b-2a) How many next `begin`s fail with a transient `MD_QUORUM_UNAVAILABLE`.
    fail_begins: AtomicUsize,
    /// (S4.20 P4a) Run once at the next commit, under the store's lock and before its checks: the rows a concurrent
    /// transaction committed between this one's reads and its commit.
    #[allow(clippy::type_complexity)]
    before_commit: Mutex<Option<Box<dyn FnOnce(&mut BTreeMap<Vec<u8>, Row>) + Send>>>,
    /// (S4.20 P5a c6, nv-stx5's L1 on #4138) The options of every `begin`, in order: what a read's transaction asked for.
    begun_with: Mutex<Vec<TxnOptions>>,
}

struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
    buf: Vec<(Vec<u8>, Vec<u8>, Expect)>,
}

fn refused() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

impl StoreTxn<'_> {
    /// TikvTxn's order: the key under this scope, the purpose's gate, then the write set.
    fn queue<R: Record>(&mut self, k: &R::Key, v: &R, expect: Expect) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.put(
            &key,
            v,
            match expect {
                Expect::Any => None,
                Expect::Absent => Some(None),
                Expect::Revision(r) => Some(Some(r)),
            },
        )?;
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        self.buf.push((key, body, expect));
        Ok(())
    }
}

impl GuardedTxn for StoreTxn<'_> {
    fn start_ts(&self) -> u64 {
        1
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.get::<R>(&key)?;
        let row = self.store.rows.lock().unwrap().get(&key).cloned();
        let got = row
            .map(|(b, revision)| {
                Ok::<_, MdError>(Versioned {
                    record: R::decode_body(&b, R::SCHEMA_VERSION)?,
                    revision,
                })
            })
            .transpose()?;
        self.gate.read::<R>(&key, got.as_ref());
        Ok(got)
    }
    async fn scan<R: Record>(
        &mut self,
        r: &nv_stx_metadata::authority::ScopedRange<R>,
        limit: u32,
    ) -> Result<nv_stx_metadata::authority::ScanRows<R>, MdError>
    where
        R::Key: nv_stx_metadata::authority::ScanKey,
    {
        // (P1b-3a) TikvTxn's order: the bounds under this scope, the purpose's gate with them, then the rows in key
        // order, each key parsed back under the scope
        let b = r.bounds(&self.scope)?;
        self.gate.scan_range::<R>(&b)?;
        let rows = self.store.rows.lock().unwrap();
        rows.range(b.start..b.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, (body, revision))| {
                Ok((
                    <R::Key as nv_stx_metadata::authority::ScanKey>::decode_under(&self.scope, k)?,
                    Versioned {
                        record: R::decode_body(body, R::SCHEMA_VERSION)?,
                        revision: *revision,
                    },
                ))
            })
            .collect()
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        let got = GuardedTxn::get::<R>(self, k).await?;
        if self.store.yield_on_lock.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        Ok(got)
    }
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError> {
        self.queue(k, v, Expect::Any)
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        self.queue(k, v, expected.map_or(Expect::Absent, Expect::Revision))
    }
    fn delete<R: Record>(&mut self, _k: &R::Key) -> Result<(), MdError> {
        Err(refused())
    }
    async fn guard(&mut self, _g: nv_stx_metadata::authority::Guard) -> Result<(), MdError> {
        Err(refused())
    }
    async fn get_fenced<R: Record>(
        &mut self,
        _k: &R::Key,
        _expected: nv_stx_types::generation::NamespaceEpoch,
    ) -> Result<Option<Versioned<R>>, MdError> {
        Err(refused())
    }
    async fn outbox_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError> {
        // TikvTxn's order: a range read of 0x70 through the purpose's gate
        self.gate.scan(FAMILY_OUTBOX_EVENT)?;
        let events = self.store.events.lock().unwrap();
        Ok(events
            .range((partition, after.saturating_add(1))..=(partition, u64::MAX))
            .take(usize::try_from(limit).unwrap())
            .map(|(&(p, o), e)| {
                let id = <[u8; 16]>::try_from(e.id.as_slice()).unwrap();
                (
                    OutboxEventKey {
                        partition: p,
                        commit_order: o,
                        event: OutboxEventId::from_bytes(id).unwrap(),
                    },
                    e.clone(),
                )
            })
            .collect())
    }
    async fn commit(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        if let Some(m) = &marker {
            self.gate.marker(m)?;
        }
        // TikvTxn's rule: a write commit needs a reconcile identity (a marker or a self-marked scope)
        if !self.buf.is_empty() && marker.is_none() && self.scope.self_marked_commit().is_none() {
            return Err(refused());
        }
        let mut rows = self.store.rows.lock().unwrap();
        if let Some(concurrent) = self.store.before_commit.lock().unwrap().take() {
            concurrent(&mut rows);
        }
        for (key, _, expect) in &self.buf {
            let stored = rows.get(key).map(|(_, r)| *r);
            let holds = match expect {
                Expect::Any => true,
                Expect::Absent => stored.is_none(),
                Expect::Revision(r) => stored == Some(*r),
            };
            if !holds {
                return Err(nv_stx_metadata::authority::conflict());
            }
        }
        for (key, body, _) in self.buf {
            let next = rows.get(&key).map_or(1, |(_, r)| r.saturating_add(1));
            rows.insert(key, (body, next));
        }
        self.store.commits.fetch_add(1, Ordering::SeqCst);
        Ok(CommitOutcome::Committed { commit_ts: 2 })
    }
    async fn rollback(self) -> Result<(), MdError> {
        Ok(())
    }
}

struct NoSnap(MetadataScope);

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
        Err(refused())
    }
}

impl MetadataAuthority for Store {
    type Txn<'a> = StoreTxn<'a>;
    type Snapshot<'a> = NoSnap;
    async fn read_snapshot(
        &self,
        _scope: &MetadataScope,
        _at: Option<ReadTs>,
    ) -> Result<NoSnap, MdError> {
        Err(refused())
    }
    async fn begin(
        &self,
        scope: &MetadataScope,
        opts: TxnOptions,
    ) -> Result<StoreTxn<'_>, MdError> {
        opts.check()?;
        self.begun_with.lock().unwrap().push(opts);
        self.begins.fetch_add(1, Ordering::SeqCst);
        // (P1b-2a) a transient store failure, as a quorum loss answers
        if self
            .fail_begins
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        Ok(StoreTxn {
            store: self,
            scope: scope.clone(),
            gate: ScopeGate::new(scope)?,
            buf: Vec::new(),
        })
    }
    async fn resolve(
        &self,
        _scope: &MetadataScope,
        _sel: &ObjectSelector,
    ) -> Result<VersionRecordView, MdError> {
        Err(refused())
    }
}

// ---- the deps ------------------------------------------------------------------------------------------------------

/// The dispatch's namespace (live, seeded).
fn ns() -> NamespaceScope {
    grant_scope()
}

/// A second live namespace of the same tenant, where the consumer has no row.
fn other_ns() -> NamespaceScope {
    NamespaceScope {
        tenant: grant_scope().tenant,
        namespace: NamespaceId::from_bytes([0x82; 16]).unwrap(),
    }
}

/// A namespace the live view does not know.
fn unknown_ns() -> NamespaceScope {
    NamespaceScope {
        tenant: grant_scope().tenant,
        namespace: NamespaceId::from_bytes([0x83; 16]).unwrap(),
    }
}

fn commit_id() -> CommitId {
    CommitId::from_bytes([0x47; 16]).unwrap()
}

/// The live view: `ns()` and `other_ns()` are Active; any other namespace is unknown.
fn live_of(scope: NamespaceScope) -> ProfileLive {
    if scope == ns() || scope == other_ns() {
        ProfileLive {
            scope,
            ..admitted_live(grant_scope())
        }
    } else {
        admitted_live(scope)
    }
}

struct Deps {
    store: Store,
    local: LocalService,
    /// Live views read: a grant is minted only after one.
    lives: AtomicUsize,
    rt: tokio::runtime::Runtime,
    /// (P1b-2a) The served set: by default every namespace these tests name, so the store and the kernel decide as
    /// before; the C1 tests narrow it.
    served: ServedNamespaces,
    /// (S4.20 P2-2) What `trusted_now` answers: unqualified unless a test sets it.
    time: Result<
        (
            nv_stx_locks::time::QualifiedNow,
            nv_stx_locks::time::TimeQuality,
        ),
        nv_stx_locks::time::TimeUnavailable,
    >,
    /// (S4.20 P2-2) The node's development flag.
    development: bool,
    /// (S4.20 P2-2) The store's `begin` count at each `trusted_now` call: the order of the sample and the snapshot.
    sampled_at: Mutex<Vec<usize>>,
}

impl Deps {
    fn new() -> Self {
        let d = Self {
            store: Store::default(),
            local: grant_local(),
            lives: AtomicUsize::new(0),
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap(),
            served: ServedNamespaces::of(CONSUMER, &[ns(), other_ns(), unknown_ns()]),
            time: Err(nv_stx_locks::time::TimeUnavailable {
                state: nv_stx_locks::time::TimeState::Unqualified,
            }),
            development: false,
            sampled_at: Mutex::new(Vec::new()),
        };
        d.seed();
        d
    }

    /// (P1b-2a) These deps serving `served` only.
    fn serving(mut self, served: &[NamespaceScope]) -> Self {
        self.served = ServedNamespaces::of(CONSUMER, served);
        self
    }

    /// A purpose-47 scope for cp-023 and `consumer` over `scope`, from the kernel's real mint.
    fn owned_scope(&self, scope: NamespaceScope, consumer: &str) -> MetadataScope {
        let live = live_of(scope);
        let g = nv_stx_kernel::authority::mint_provider_owned_records_grant(
            &live,
            &self.local,
            DispatchOriginRef::Provider {
                code: HOST_METHOD_METADATA_DISPATCH,
                provider: super::super::CP_023,
            },
            scope,
            Deadline::after(Instant::now(), Duration::from_secs(5)),
        )
        .unwrap();
        MetadataScope::for_provider_owned_records(
            g,
            commit_id(),
            consumer,
            &families_of(super::super::CP_023, Caller::Tick),
        )
        .unwrap()
    }

    fn put_row<R: Record>(&self, k: &R::Key, v: &R, revision: u64) {
        let key = k.encode(&self.owned_scope(ns(), CONSUMER)).unwrap();
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        self.store
            .rows
            .lock()
            .unwrap()
            .insert(key, (body, revision));
    }

    fn row<R: Record>(&self, k: &R::Key) -> Option<(R, u64)> {
        let key = k.encode(&self.owned_scope(ns(), CONSUMER)).unwrap();
        let row = self.store.rows.lock().unwrap().get(&key).cloned();
        row.map(|(b, r)| (R::decode_body(&b, R::SCHEMA_VERSION).unwrap(), r))
    }

    /// The raw row stored at `key`.
    fn raw(&self, key: &[u8]) -> Option<Row> {
        self.store.rows.lock().unwrap().get(key).cloned()
    }

    /// (`acked_order`, revision) of `consumer`'s partition-3 row.
    fn cursor(&self, consumer: &str) -> (u64, u64) {
        let (c, r) = self
            .row::<OutboxConsumer>(&OutboxConsumerKey {
                consumer_id: consumer.into(),
                partition: PARTITION,
            })
            .unwrap();
        (c.acked_order, r)
    }

    /// Both consumers' rows in partition 3, its head (last order 5) and events 3..=5 (4 of another class).
    fn seed(&self) {
        for (consumer, class, revision) in [
            (CONSUMER, "metering.evidence", CURSOR_REVISION),
            (OTHER_CONSUMER, "object.committed", 3),
        ] {
            self.put_row(
                &OutboxConsumerKey {
                    consumer_id: consumer.into(),
                    partition: PARTITION,
                },
                &OutboxConsumer {
                    consumer_id: consumer.into(),
                    mandatory: false,
                    class_filter: vec![class.into()],
                    max_evidence_version: 1,
                    acked_order: ACKED,
                    consumer_fence: 1,
                    updated_ns: 1,
                    bytes_acked: None,
                },
                revision,
            );
        }
        self.put_row(
            &OutboxPartitionHeadKey {
                partition: PARTITION,
            },
            &OutboxPartitionHead {
                next_order: NEXT_ORDER,
                last_event_id: vec![5; 16],
                bytes_emitted: None,
            },
            9,
        );
        let mut events = self.store.events.lock().unwrap();
        for (order, class) in [
            (1u64, "metering.evidence"),
            (2, "metering.evidence"),
            (3, "metering.evidence"),
            (4, "object.committed"),
            (5, "metering.evidence"),
        ] {
            let b = u8::try_from(order).unwrap();
            events.insert(
                (PARTITION, order),
                OutboxEvent {
                    id: vec![b; 16],
                    r#type: format!("nvstx.{class}.v1"),
                    time_ns: 1,
                    partition: u32::from(PARTITION),
                    commit_order: order,
                    policy_generation: 1,
                    data: vec![0xAB, b],
                    ..Default::default()
                },
            );
        }
    }

    /// (live views, transactions, commits)
    fn counts(&self) -> (usize, usize, usize) {
        (
            self.lives.load(Ordering::SeqCst),
            self.store.begins.load(Ordering::SeqCst),
            self.store.commits.load(Ordering::SeqCst),
        )
    }
}

impl ProviderOpsDeps for Deps {
    type Authority = Store;
    type Live = ProfileLive;
    fn authority(&self) -> &Store {
        &self.store
    }
    fn local(&self) -> &LocalService {
        &self.local
    }
    fn live(&self, scope: NamespaceScope) -> Result<ProfileLive, ErrorCode> {
        self.lives.fetch_add(1, Ordering::SeqCst);
        Ok(live_of(scope))
    }
    fn commit_id(&self) -> Result<CommitId, ErrorCode> {
        Ok(commit_id())
    }
    fn block_on<F: Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }
    fn served(&self) -> &ServedNamespaces {
        &self.served
    }
    fn trusted_now(
        &self,
    ) -> Result<
        (
            nv_stx_locks::time::QualifiedNow,
            nv_stx_locks::time::TimeQuality,
        ),
        nv_stx_locks::time::TimeUnavailable,
    > {
        self.sampled_at
            .lock()
            .unwrap()
            .push(self.store.begins.load(Ordering::SeqCst));
        self.time
    }
    fn development(&self) -> bool {
        self.development
    }
    fn boot_epoch(&self) -> Option<u32> {
        Some(1)
    }
}

// ---- requests and values -------------------------------------------------------------------------------------------

fn provider(code: u32, name: &str) -> Origin {
    Origin::Provider {
        code,
        provider: name.into(),
        release_digest: [0xc2; 32],
    }
}

fn cp023() -> Origin {
    provider(HOST_METHOD_METADATA_DISPATCH, "cp-023")
}

/// (P1b-3a) The tick's caller as the agent relays it (P1b-2b's `tick_principal`): `ServiceIdentity`, no tenant home,
/// no principal state generation.
fn tick_principal() -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: vec![0x71; 16],
        kind: dispatch::PrincipalKind::ServiceIdentity as i32,
        home_tenant_id: Vec::new(),
        credential_id: vec![0x72; 16],
        credential_generation: 1,
        authority: None,
    }
}

/// (P1b-3a) A route's caller: a local user homed in `home` (none: a system-homed operator).
fn route_principal(home: Option<[u8; 16]>) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: vec![0x73; 16],
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.map(|h| h.to_vec()).unwrap_or_default(),
        credential_id: vec![0x74; 16],
        credential_generation: 1,
        authority: None,
    }
}

/// `request` as a route dispatch of a caller homed in `home` relays it: the session's principal at generation 9.
fn as_route(mut r: DispatchRequest, home: Option<[u8; 16]>) -> DispatchRequest {
    r.principal = Some(route_principal(home));
    r.principal_state_generation = 9;
    r
}

/// A request of `op` as the tick sends it (P1b-3a: every test of the tick's operations carries the tick's caller).
fn request(op: &str, scope: NamespaceScope, body: &serde_json::Value) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: op.into(),
        principal: Some(tick_principal()),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: scope.tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: scope.namespace.as_bytes().to_vec(),
            },
        ],
        body: serde_json::to_vec(body).unwrap(),
        deadline_unix_ms: DEADLINE_MS,
        ..Default::default()
    }
}

/// The product arm for `op`, at a synchronised clock `T0`.
fn call(
    d: &Deps,
    origin: &Origin,
    op: &str,
    scope: NamespaceScope,
    body: &serde_json::Value,
) -> DispatchResponse {
    let req = request(op, scope, body);
    if op == OP_CONSUMER_READ {
        answer_read(d, origin, &RID, &req, clock(T0, 0))
    } else {
        answer_commit(d, origin, None, &RID, &req, clock(T0, 0))
    }
}

fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

fn concealed() -> DispatchResponse {
    dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap()
}

fn read_body(classes: &[&str], limit: u32) -> serde_json::Value {
    serde_json::json!({"consumer": CONSUMER, "classes": classes, "limit": limit, "max_bytes": 1_048_576})
}

fn ack_body(consumer: &str, order: u64) -> serde_json::Value {
    serde_json::json!({"consumer": consumer, "partition": PARTITION, "order": order})
}

/// An IntakeCursor `0x14` key of `scope` named `name`.
fn cursor_key(scope: NamespaceScope, name: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*scope.tenant.as_bytes()), 0x14).unwrap();
    k.id(scope.namespace.as_bytes()).unwrap().u8(1).esc(name);
    k.finish().unwrap()
}

/// A GapRecord `0x1A` key of `ns()`.
fn gap_key(gap: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(*ns().tenant.as_bytes()), 0x1A).unwrap();
    k.id(ns().namespace.as_bytes())
        .unwrap()
        .id(&[gap; 16])
        .unwrap();
    k.finish().unwrap()
}

/// A partition cursor body applied through `order`.
fn cursor_body(order: u64) -> Vec<u8> {
    nv_stx_billing::records::encode_intake_cursor(&nv_stx_billing::records::IntakeCursor {
        cursor_kind: nv_stx_billing::records::CURSOR_KIND_PARTITION,
        last_applied_order: order,
        ..Default::default()
    })
    .unwrap()
}

fn gap_body() -> Vec<u8> {
    nv_stx_billing::records::encode_gap_record(&nv_stx_billing::records::GapRecord {
        reason: nv_stx_billing::records::gap_reason::ATTRIBUTION_OVERFLOW,
        from_ms: 1,
        to_ms: 2,
        ..Default::default()
    })
    .unwrap()
}

/// The whole SEAM-03 value of `body` under `key`, owned as the key's (the tenant, no namespace).
fn value(key: &[u8], schema_id: u16, body: &[u8]) -> Vec<u8> {
    let (h, _) = nv_stx_metadata::families::validate_key(key).unwrap();
    encode_value(
        &h,
        &ValueHeader {
            domain: h.domain,
            family: h.record_family,
            protection: ValueProtection::None,
            schema_id,
            schema_version: 1,
            flags: 0,
            owner_tenant: h.tenant.unwrap(),
            owner_namespace: [0; 16],
            record_revision: 1,
            required_caps: Vec::new(),
            ext: Vec::new(),
        },
        body,
    )
    .unwrap()
}

/// `v` with its owner stamp replaced (bytes 12..28 the tenant, 28..44 the namespace) and its CRC recomputed: a value
/// the codec would never write, as a provider could send it.
fn reowned(mut v: Vec<u8>, tenant: Option<[u8; 16]>, namespace: Option<[u8; 16]>) -> Vec<u8> {
    if let Some(t) = tenant {
        v[12..28].copy_from_slice(&t);
    }
    if let Some(n) = namespace {
        v[28..44].copy_from_slice(&n);
    }
    let at = v.len().saturating_sub(4);
    let crc = nv_stx_metadata::crc32c::crc32c(&v[..at]);
    v[at..].copy_from_slice(&crc.to_be_bytes());
    v
}

fn write(family: u8, key: &[u8], value: &[u8], kind: &str, rev: Option<u64>) -> serde_json::Value {
    let mut w =
        serde_json::json!({"family": family, "key": hex(key), "value": hex(value), "kind": kind});
    if let Some(r) = rev {
        w["expected_revision"] = r.into();
    }
    w
}

fn insert_cursor(name: &[u8], order: u64) -> serde_json::Value {
    insert_cursor_in(ns(), name, order)
}

fn insert_cursor_in(scope: NamespaceScope, name: &[u8], order: u64) -> serde_json::Value {
    let k = cursor_key(scope, name);
    write(
        0x14,
        &k,
        &value(
            &k,
            nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
            &cursor_body(order),
        ),
        "insert",
        None,
    )
}

fn commit_body(
    writes: Vec<serde_json::Value>,
    ack: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut c = serde_json::json!({"writes": writes});
    if let Some(a) = ack {
        c["ack"] = a;
    }
    c
}

/// Runs `f` with a WARN-level subscriber and answers its output beside the result.
fn captured_log<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // a process-wide default that wants WARN (writing nowhere), so no callsite is ever cached as never enabled by a
    // test thread that reaches it with no subscriber of its own: the rebuild below alone still raced with the other
    // threads of this module (S4.20 P3's tests widened that window: the WARN count read 0 in parallel, 1 alone)
    static WARN_INTEREST: std::sync::Once = std::sync::Once::new();
    WARN_INTEREST.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .with_max_level(tracing::Level::WARN)
                .finish(),
        );
    });
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    // another test thread may first reach a callsite with no subscriber and cache it as never enabled: re-ask every
    // callsite once this subscriber is the default, so its WARNs are seen whatever ran first
    let out = tracing::subscriber::with_default(sub, || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

// ---- DENY: who may call, which consumer, which classes -------------------------------------------------------------

/// DENY another provider, cp-023 under another host method and the host, each refused by the allowlist; another
/// provider reaching the arms anyway names no consumer or family of its own (nothing read, no grant). ALLOW cp-023
/// under `0x0101` for each operation.
#[test]
fn p1b1_deny_another_provider() {
    for op in [OP_CONSUMER_READ, OP_CONSUMER_ACK, OP_RECORDS_COMMIT] {
        assert!(allowed(&cp023(), op), "{op}");
        assert!(
            !allowed(&provider(HOST_METHOD_METADATA_DISPATCH, "cp-005"), op),
            "{op}"
        );
        assert!(!allowed(&provider(0x0102, "cp-023"), op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
    }
    let d = Deps::new();
    let cp005 = provider(HOST_METHOD_METADATA_DISPATCH, "cp-005");
    let r = call(&d, &cp005, OP_CONSUMER_READ, ns(), &read_body(&[], 10));
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    let r = call(&d, &cp005, OP_CONSUMER_ACK, ns(), &ack_body(CONSUMER, 3));
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    let r = call(
        &d,
        &cp005,
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![insert_cursor(b"p3", 3)], None),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert_eq!(
        d.counts(),
        (0, 0, 0),
        "a refused provider reached the store"
    );
    assert_eq!(d.cursor(CONSUMER), (ACKED, CURSOR_REVISION));
}

/// DENY cp-023 reading or acking a consumer that is not its own (another provider's, or none); ALLOW its own.
#[test]
fn p1b1_deny_another_consumer() {
    let d = Deps::new();
    for consumer in [OTHER_CONSUMER, "cp023.other"] {
        let body = serde_json::json!({"consumer": consumer, "limit": 10, "max_bytes": 1_048_576});
        let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &body);
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "{consumer}");
    }
    assert_eq!(d.counts(), (0, 0, 0));
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 10));
    assert_eq!(r.status, 200);
}

/// DENY a class outside the consumer's pin (and an unregistered name); ALLOW the pinned class.
#[test]
fn p1b1_deny_a_class_outside_the_pin() {
    let d = Deps::new();
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_READ,
        ns(),
        &read_body(&["object.committed"], 10),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_READ,
        ns(),
        &read_body(&["metering.evidence", "object.committed"], 10),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_READ,
        ns(),
        &read_body(&["no.such"], 10),
    );
    assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    assert_eq!(d.counts(), (0, 0, 0));
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_READ,
        ns(),
        &read_body(&["metering.evidence"], 10),
    );
    assert_eq!(r.status, 200);
}

/// DENY the read bounds: a limit of 0 or past 1000, a byte budget past 4 MiB or under 128 KiB.
#[test]
fn p1b1_deny_a_read_past_its_bounds() {
    let d = Deps::new();
    for (limit, max_bytes) in [
        (0u32, 1_048_576u64),
        (1001, 1_048_576),
        (10, 4 * 1024 * 1024 + 1),
        (10, 1024),
    ] {
        let body =
            serde_json::json!({"consumer": CONSUMER, "limit": limit, "max_bytes": max_bytes});
        let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &body);
        assert_eq!(detail_code(&r), "ERR_LIMIT_EXCEEDED", "{limit} {max_bytes}");
    }
    let body =
        serde_json::json!({"consumer": CONSUMER, "limit": 1000, "max_bytes": 4 * 1024 * 1024});
    assert_eq!(
        call(&d, &cp023(), OP_CONSUMER_READ, ns(), &body).status,
        200
    );
}

// ---- ALLOW: the read ------------------------------------------------------------------------------------------------

/// ALLOW cp-023's own read: its cursor's partition, after its `acked_order`, only its pinned class, through the last
/// event read; a limit stops the page early and names where to go on. The read commits nothing, and the other
/// consumer's row is not read.
#[test]
fn p1b1_allow_cp023s_own_read() {
    let d = Deps::new();
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 100));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a: ConsumerReadAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(a.next_partition, None);
    assert_eq!(a.partitions.len(), 1);
    let p = &a.partitions[0];
    assert_eq!(
        (p.partition, p.acked_order, p.through, p.more, p.feed_gap),
        (PARTITION, ACKED, 5, false, false)
    );
    let orders: Vec<u64> = p.events.iter().map(|e| e.commit_order).collect();
    assert_eq!(orders, [3, 5], "object.committed (4) is outside the pin");
    // (P1b-3c2) the class name, not the stored `nvstx.metering.evidence.v1` type
    assert_eq!(p.events[0].class, "metering.evidence");
    assert_eq!(p.events[0].data, hex(&[0xAB, 3]));
    assert_eq!(p.events[0].event_id, hex(&[3; 16]));
    // a limit of one: the page ends at the first event and the next call starts in this partition
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 1));
    let a: ConsumerReadAnswer = serde_json::from_slice(&r.body).unwrap();
    let p = &a.partitions[0];
    assert_eq!((p.through, p.more, p.events.len()), (3, true, 1));
    assert_eq!(a.next_partition, Some(PARTITION));
    // starting past the partition meets no row of the consumer: (P1b-2a C1) refused, concealed, as an unregistered
    // namespace is (a registered one has a row in every partition)
    let body = serde_json::json!({"consumer": CONSUMER, "limit": 10, "max_bytes": 1_048_576, "start_partition": 4});
    assert_eq!(
        call(&d, &cp023(), OP_CONSUMER_READ, ns(), &body),
        concealed()
    );
    assert_eq!(d.counts().2, 0, "a read committed");
    assert_eq!(d.cursor(CONSUMER), (ACKED, CURSOR_REVISION));
}

// ---- the ack --------------------------------------------------------------------------------------------------------

/// ALLOW cp-023's own ack: forward to the partition's last order, then the same order again is a no-op (no commit).
#[test]
fn p1b1_allow_cp023s_own_ack() {
    let d = Deps::new();
    let r = call(&d, &cp023(), OP_CONSUMER_ACK, ns(), &ack_body(CONSUMER, 5));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a: AckAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!((a.acked_order, a.moved), (5, true));
    assert_eq!(d.cursor(CONSUMER), (5, CURSOR_REVISION + 1));
    let r = call(&d, &cp023(), OP_CONSUMER_ACK, ns(), &ack_body(CONSUMER, 5));
    let a: AckAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!((a.acked_order, a.moved), (5, false));
    assert_eq!(d.cursor(CONSUMER), (5, CURSOR_REVISION + 1));
    assert_eq!(d.counts().2, 1, "an equal ack committed");
    // the other consumer's row never moved
    assert_eq!(d.cursor(OTHER_CONSUMER), (ACKED, 3));
}

/// DENY an ack of another consumer's cursor: refused by the table before any grant, and by the purpose's gate even
/// under a scope built for cp-023's consumer (its own cursor only). ALLOW its own row under that scope.
#[test]
fn p1b1_deny_an_ack_of_another_consumers_cursor() {
    let d = Deps::new();
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_ACK,
        ns(),
        &ack_body(OTHER_CONSUMER, 3),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    let body = commit_body(
        vec![insert_cursor(b"p3", 3)],
        Some(ack_body(OTHER_CONSUMER, 3)),
    );
    let r = call(&d, &cp023(), OP_RECORDS_COMMIT, ns(), &body);
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert_eq!(d.counts(), (0, 0, 0));
    // the store's own gate, under cp-023's purpose-47 scope
    let scope = d.owned_scope(ns(), CONSUMER);
    let other = OutboxConsumerKey {
        consumer_id: OTHER_CONSUMER.into(),
        partition: PARTITION,
    };
    let own = OutboxConsumerKey {
        consumer_id: CONSUMER.into(),
        partition: PARTITION,
    };
    d.rt.block_on(async {
        let mut t = d
            .store
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .unwrap();
        let e = t
            .get_for_update::<OutboxConsumer>(&other)
            .await
            .unwrap_err();
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
        assert!(
            t.get_for_update::<OutboxConsumer>(&own)
                .await
                .unwrap()
                .is_some()
        );
    });
    assert_eq!(d.cursor(OTHER_CONSUMER), (ACKED, 3));
}

/// DENY an ack below the stored order (`MD_CONFLICT`) and one past the partition's last committed order; nothing
/// moves. ALLOW the last order itself.
#[test]
fn p1b1_deny_an_ack_backwards_or_past_the_last_order() {
    let d = Deps::new();
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_ACK,
        ns(),
        &ack_body(CONSUMER, ACKED - 1),
    );
    assert_eq!(detail_code(&r), "MD_CONFLICT");
    for order in [NEXT_ORDER, NEXT_ORDER + 1, u64::MAX] {
        let r = call(
            &d,
            &cp023(),
            OP_CONSUMER_ACK,
            ns(),
            &ack_body(CONSUMER, order),
        );
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "{order}");
    }
    // in a commit, the refused ack takes its writes with it
    let body = commit_body(
        vec![insert_cursor(b"p3", 3)],
        Some(ack_body(CONSUMER, NEXT_ORDER)),
    );
    let r = call(&d, &cp023(), OP_RECORDS_COMMIT, ns(), &body);
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert!(d.raw(&cursor_key(ns(), b"p3")).is_none());
    assert_eq!(d.cursor(CONSUMER), (ACKED, CURSOR_REVISION));
    assert_eq!(d.counts().2, 0);
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_ACK,
        ns(),
        &ack_body(CONSUMER, NEXT_ORDER - 1),
    );
    assert_eq!(r.status, 200);
    assert_eq!(d.cursor(CONSUMER), (NEXT_ORDER - 1, CURSOR_REVISION + 1));
}

/// DENY an ack of a partition in another namespace: one naming another namespace than the dispatch's, and one whose
/// dispatch names a live namespace where the consumer has no row; the seeded namespace's cursor never moves. ALLOW the
/// same ack in the dispatch's own namespace (named or not).
#[test]
fn p1b1_deny_an_ack_partition_in_another_namespace() {
    let d = Deps::new();
    let mut body = ack_body(CONSUMER, 4);
    body["namespace_id"] = hex(other_ns().namespace.as_bytes()).into();
    let r = call(&d, &cp023(), OP_CONSUMER_ACK, ns(), &body);
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert_eq!(d.counts(), (0, 0, 0));
    // (P1b-2a C1) the store's refusal of a partition with no row of the consumer is concealed
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_ACK,
        other_ns(),
        &ack_body(CONSUMER, 4),
    );
    assert_eq!(r, concealed());
    assert_eq!(d.cursor(CONSUMER), (ACKED, CURSOR_REVISION));
    assert_eq!(d.counts().2, 0);
    body["namespace_id"] = hex(ns().namespace.as_bytes()).into();
    let r = call(&d, &cp023(), OP_CONSUMER_ACK, ns(), &body);
    assert_eq!(r.status, 200);
    assert_eq!(d.cursor(CONSUMER), (4, CURSOR_REVISION + 1));
}

// ---- the writes -----------------------------------------------------------------------------------------------------

/// ALLOW an insert-if-absent write with its ack, in one commit: the row is stored as its typed body with the store's
/// own header, and the cursor moves. DENY the same insert again (the row exists): `MD_CONFLICT`, and its ack is not
/// applied either.
#[test]
fn p1b1_allow_an_insert_if_absent_with_its_ack() {
    let d = Deps::new();
    let body = commit_body(vec![insert_cursor(b"p3", 4)], Some(ack_body(CONSUMER, 4)));
    let r = call(&d, &cp023(), OP_RECORDS_COMMIT, ns(), &body);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a: CommitAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!((a.written, a.acked_order), (2, Some(4)));
    assert_eq!(d.raw(&cursor_key(ns(), b"p3")), Some((cursor_body(4), 1)));
    assert_eq!(d.cursor(CONSUMER), (4, CURSOR_REVISION + 1));
    let body = commit_body(vec![insert_cursor(b"p3", 5)], Some(ack_body(CONSUMER, 5)));
    let r = call(&d, &cp023(), OP_RECORDS_COMMIT, ns(), &body);
    assert_eq!(detail_code(&r), "MD_CONFLICT");
    assert_eq!(d.raw(&cursor_key(ns(), b"p3")), Some((cursor_body(4), 1)));
    assert_eq!(d.cursor(CONSUMER), (4, CURSOR_REVISION + 1));
    // a commit with no ack writes under the provider's own consumer
    let k = gap_key(1);
    let w = write(
        0x1A,
        &k,
        &value(
            &k,
            nv_stx_billing::records::GAP_RECORD_SCHEMA_ID,
            &gap_body(),
        ),
        "insert",
        None,
    );
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![w], None),
    );
    let a: CommitAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!((a.written, a.acked_order), (1, None));
    assert_eq!(d.raw(&k), Some((gap_body(), 1)));
}

/// ALLOW a compare-and-set replace at the revision read; DENY the same replace at the now stale revision, and a
/// replace with no revision (and an insert carrying one).
#[test]
fn p1b1_allow_a_cas_replace_at_the_read_revision() {
    let d = Deps::new();
    let k = cursor_key(ns(), b"p3");
    let v = |order| {
        value(
            &k,
            nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
            &cursor_body(order),
        )
    };
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x14, &k, &v(3), "insert", None)], None),
    );
    assert_eq!(r.status, 200);
    // DENY: no revision on a replace, a revision on an insert
    for w in [
        write(0x14, &k, &v(4), "replace", None),
        write(0x14, &k, &v(4), "insert", Some(1)),
    ] {
        let r = call(
            &d,
            &cp023(),
            OP_RECORDS_COMMIT,
            ns(),
            &commit_body(vec![w], None),
        );
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    }
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x14, &k, &v(4), "replace", Some(1))], None),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.raw(&k), Some((cursor_body(4), 2)));
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x14, &k, &v(5), "replace", Some(1))], None),
    );
    assert_eq!(detail_code(&r), "MD_CONFLICT");
    assert_eq!(d.raw(&k), Some((cursor_body(4), 2)));
}

/// DENY a plain put: refused by the request's checks, and by the purpose's gate for a typed put under the scope itself.
/// ALLOW the same row by insert under that scope.
#[test]
fn p1b1_deny_a_plain_put() {
    let d = Deps::new();
    let k = cursor_key(ns(), b"p3");
    let v = value(
        &k,
        nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
        &cursor_body(3),
    );
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x14, &k, &v, "put", None)], None),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert_eq!(d.counts(), (0, 0, 0));
    let scope = d.owned_scope(ns(), CONSUMER);
    let key = ProviderOwnedKey::<0x14>::new(k.clone());
    let body = ProviderOwnedBody::<0x14, { nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID }>::new(
        cursor_body(3),
    );
    d.rt.block_on(async {
        let mut t = d
            .store
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .unwrap();
        assert_eq!(
            t.put(&key, &body).unwrap_err().code(),
            md::MD_SCOPE_VIOLATION
        );
        t.put_if_revision(&key, &body, None).unwrap();
        t.commit(None).await.unwrap();
    });
    assert_eq!(d.raw(&k), Some((cursor_body(3), 1)));
}

/// DENY a family outside the table (a registered administrative family no row names, and a key of another family
/// than the write names); nothing is written. ALLOW each of the four table rows' families by insert.
#[test]
fn p1b1_deny_a_family_outside_the_table() {
    let d = Deps::new();
    let mut k7 = KeyBuf::administrative(AdminScope::Tenant(*ns().tenant.as_bytes()), 0x07).unwrap();
    k7.id(ns().namespace.as_bytes()).unwrap();
    let k7 = k7.finish().unwrap_or_default();
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x07, &k7, &[1], "insert", None)], None),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    // a GapRecord key under the IntakeCursor row
    let k = gap_key(1);
    let v = value(
        &k,
        nv_stx_billing::records::GAP_RECORD_SCHEMA_ID,
        &gap_body(),
    );
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x14, &k, &v, "insert", None)], None),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert_eq!(d.counts(), (0, 0, 0));
    assert_eq!(
        FAMILIES
            .iter()
            .map(|r| (r.family, r.provider, r.schema_id))
            .collect::<Vec<_>>(),
        [
            (0x14, "cp-023", 0x1901),
            (0x15, "cp-023", 0x1902),
            (0x16, "cp-023", 0x1903),
            // (S4.20 P2-2, nv-stx5's Q2) the interval closure rows
            (0x17, "cp-023", 0x1905),
            (0x18, "cp-023", 0x1906),
            (0x1A, "cp-023", 0x1904),
            // (S4.20 P2-5, nv-stx5's Q4) the insert-only UsageCorrection
            (0x1B, "cp-023", 0x1907),
            // (S4.20 P3 prerequisite) the route's Invoice and BillingSystem
            (0x1C, "cp-023", 0x1908),
            // (S4.20 P4b1) the insert-only InvoiceInputPage (a finalization's pages)
            (0x1D, "cp-023", 0x190B),
            // (S4.20 P4a) the insert-only BillingDocument (credit notes, payment records)
            (0x1E, "cp-023", 0x190A),
            (0x1F, "cp-023", 0x1909)
        ]
    );
    // (S4.20 P2-2) only the closure rows' values name their namespace, and (P2-5) the correction's
    assert_eq!(
        FAMILIES
            .iter()
            .filter(|r| r.body_namespace.is_some())
            .map(|r| r.family)
            .collect::<Vec<_>>(),
        [0x17, 0x18, 0x1B]
    );
    // (S4.20 P2-5, nv-stx5's Q4 (1)) every row admits insert and replace, except the correction: insert only, and
    // only its value repeats its whole key; (S4.20 P4a) and the BillingDocument: insert only (SEAM-25 INV-BIL-10)
    for r in FAMILIES {
        // (S4.20 P4b1) and the InvoiceInputPage: insert only (SEAM-25 INV-BIL-08)
        let want: &[WriteKind] = if matches!(r.family, 0x1B | 0x1D | 0x1E) {
            &[WriteKind::Insert]
        } else {
            &[WriteKind::Insert, WriteKind::Replace]
        };
        assert_eq!(r.kinds, want, "{:#04x}", r.family);
        // (S4.20 P3 prerequisite) and the invoice families' values name their keys too; only Invoice and (XO tenancy
        // ruling of 23 November 2026) BillingSystem name their tenant, and only BillingSystem's system-scope key names
        // one beyond its header (its prefix's first 16 bytes); (S4.20 P4a) the BillingDocument's value names its key
        // (doc_kind, doc_id) and its tenant too; (S4.20 P4b1) so does the InvoiceInputPage's (invoice_id, page)
        assert_eq!(
            r.body_key.is_some(),
            matches!(r.family, 0x1B..=0x1F),
            "{:#04x}",
            r.family
        );
        assert_eq!(
            r.body_tenant.is_some(),
            matches!(r.family, 0x1C..=0x1F),
            "{:#04x}",
            r.family
        );
        assert_eq!(
            r.key_tenant.is_some(),
            r.family == 0x1F,
            "{:#04x}",
            r.family
        );
        // (S4.20 P3 prerequisite) the route writes exactly the invoice families, (S4.20 P4a) and the BillingDocument,
        // the tick every other
        // (S4.20 P4b1) and the InvoiceInputPage
        // (S4.20 P4b2) and the UsageCorrection 0x1B, which both write: the tick from intake, the route from a
        // reconciliation accept only (route_audit's accept rules)
        // (S4.20 P5a, XO G1/G2) and the BillingSystem 0x1F, which the tick writes too: only its namespace's correction
        // sequence counter and index rows, beside their corrections (correction_seq's rules)
        // (S4.20 P5a c3) and the BillingDocument 0x1E, which the tick writes too: only an intake-made reconciliation
        // (tick_reconciliation's rules)
        let route = matches!(r.family, 0x1B..=0x1F);
        let tick = matches!(r.family, 0x14..=0x18 | 0x1A | 0x1B | 0x1E | 0x1F);
        assert_eq!(
            r.writers.contains(&Caller::Route),
            route,
            "{:#04x}",
            r.family
        );
        assert_eq!(r.writers.contains(&Caller::Tick), tick, "{:#04x}", r.family);
        assert!(!r.writers.is_empty(), "{:#04x}", r.family);
    }
    assert_eq!(families_of("cp-005", Caller::Tick), Vec::<u8>::new());
    assert_eq!(families_of("cp-005", Caller::Route), Vec::<u8>::new());
    assert_eq!(
        families_of("cp-023", Caller::Tick),
        [0x14, 0x15, 0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1E, 0x1F]
    );
    assert_eq!(
        families_of("cp-023", Caller::Route),
        [0x1B, 0x1C, 0x1D, 0x1E, 0x1F]
    );
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x1A, &k, &v, "insert", None)], None),
    );
    assert_eq!(r.status, 200);
}

/// DENY a value whose owner tenant differs from its key's, and one that names a namespace (an administrative value
/// never does): `MD_OWNERSHIP_MISMATCH`, nothing written. ALLOW the value owned as its key.
#[test]
fn p1b1_deny_a_value_owned_other_than_its_key() {
    let d = Deps::new();
    let k = cursor_key(ns(), b"p3");
    let good = value(
        &k,
        nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
        &cursor_body(3),
    );
    for bad in [
        reowned(good.clone(), Some([0x62; 16]), None),
        reowned(good.clone(), None, Some(*ns().namespace.as_bytes())),
    ] {
        let r = call(
            &d,
            &cp023(),
            OP_RECORDS_COMMIT,
            ns(),
            &commit_body(vec![write(0x14, &k, &bad, "insert", None)], None),
        );
        assert_eq!(detail_code(&r), "MD_OWNERSHIP_MISMATCH");
    }
    assert_eq!(d.counts(), (0, 0, 0));
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x14, &k, &good, "insert", None)], None),
    );
    assert_eq!(r.status, 200);
}

/// DENY a value under another `schema_id` than its family's row, a newer `schema_version`, and a body the row's typed
/// codec refuses: `MD_VALUE_MALFORMED`. ALLOW the row's own body.
#[test]
fn p1b1_deny_a_wrong_schema_id() {
    let d = Deps::new();
    let k = cursor_key(ns(), b"p3");
    let mut newer = value(
        &k,
        nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
        &cursor_body(3),
    );
    newer[8..10].copy_from_slice(&2u16.to_be_bytes());
    let newer = reowned(newer, None, None);
    let bad_body = nv_stx_billing::records::IntakeCursor {
        cursor_kind: 9,
        ..Default::default()
    };
    for v in [
        value(
            &k,
            nv_stx_billing::records::USAGE_BATCH_SCHEMA_ID,
            &cursor_body(3),
        ),
        newer,
        value(
            &k,
            nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
            &prost::Message::encode_to_vec(&bad_body),
        ),
    ] {
        let r = call(
            &d,
            &cp023(),
            OP_RECORDS_COMMIT,
            ns(),
            &commit_body(vec![write(0x14, &k, &v, "insert", None)], None),
        );
        assert_eq!(detail_code(&r), "MD_VALUE_MALFORMED");
    }
    assert_eq!(d.counts(), (0, 0, 0));
    let v = value(
        &k,
        nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
        &cursor_body(3),
    );
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![write(0x14, &k, &v, "insert", None)], None),
    );
    assert_eq!(r.status, 200);
}

/// DENY a commit whose writes name two namespaces (the dispatch's and another), and one whose only key names another
/// namespace than the dispatch's: nothing is written, not even the dispatch namespace's row. ALLOW the one-namespace
/// commit.
#[test]
fn p1b1_deny_a_commit_spanning_two_namespaces() {
    let d = Deps::new();
    let own = insert_cursor(b"p3", 3);
    let k = cursor_key(other_ns(), b"p3");
    let other = write(
        0x14,
        &k,
        &value(
            &k,
            nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
            &cursor_body(3),
        ),
        "insert",
        None,
    );
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![own.clone(), other.clone()], None),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![other], None),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert_eq!(d.counts(), (0, 0, 0));
    assert!(d.raw(&cursor_key(ns(), b"p3")).is_none());
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![own], None),
    );
    assert_eq!(r.status, 200);
}

/// DENY the commit bounds: no writes and no ack, more than 256 writes. ALLOW 256.
#[test]
fn p1b1_deny_a_commit_past_its_bounds() {
    let d = Deps::new();
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(Vec::new(), None),
    );
    assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    let many = |n: usize| {
        (0..n)
            .map(|i| insert_cursor(format!("c{i}").as_bytes(), 3))
            .collect::<Vec<_>>()
    };
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(many(MAX_COMMIT_WRITES + 1), None),
    );
    assert_eq!(detail_code(&r), "ERR_LIMIT_EXCEEDED");
    assert_eq!(d.counts(), (0, 0, 0));
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(many(MAX_COMMIT_WRITES), None),
    );
    assert_eq!(r.status, 200);
    let a: CommitAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(a.written, 256);
}

// ---- the grant ------------------------------------------------------------------------------------------------------

/// DENY a refused mint, concealed: the kernel refuses (`ScopeMismatch`) the host's dispatch, another host method and a
/// namespace the live view does not know, and the arms answer the concealed problem with nothing read. The grant's
/// deadline is cut to 5 s. ALLOW cp-023's grant, naming cp-023.
#[test]
fn p1b1_deny_a_refused_mint_concealed() {
    let live = admitted_live(ns());
    let local = grant_local();
    let far = || Deadline::after(Instant::now(), Duration::from_secs(60));
    for origin in [
        DispatchOriginRef::Host,
        DispatchOriginRef::Provider {
            code: 0x0102,
            provider: "cp-023",
        },
        DispatchOriginRef::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: "",
        },
    ] {
        assert_eq!(
            nv_stx_kernel::authority::mint_provider_owned_records_grant(
                &live,
                &local,
                origin,
                ns(),
                far()
            )
            .unwrap_err(),
            DomainError::ScopeMismatch
        );
        assert_eq!(
            nv_stx_kernel::authority::mint_provider_outbox_read_grant(
                &live,
                &local,
                origin,
                ns(),
                far()
            )
            .unwrap_err(),
            DomainError::ScopeMismatch
        );
    }
    let origin = DispatchOriginRef::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023",
    };
    assert_eq!(
        nv_stx_kernel::authority::mint_provider_owned_records_grant(
            &live,
            &local,
            origin,
            unknown_ns(),
            far()
        )
        .unwrap_err(),
        DomainError::ScopeMismatch
    );
    let g = nv_stx_kernel::authority::mint_provider_owned_records_grant(
        &live,
        &local,
        origin,
        ns(),
        far(),
    )
    .unwrap();
    assert_eq!(g.provider(), "cp-023");
    assert_eq!(g.scope(), ns());
    assert!(
        g.deadline()
            .expired(Instant::now() + nv_stx_kernel::authority::CLUSTER_SESSION_GRANT_MAX)
    );
    let g = nv_stx_kernel::authority::mint_provider_outbox_read_grant(
        &live,
        &local,
        origin,
        ns(),
        far(),
    )
    .unwrap();
    assert!(
        g.deadline()
            .expired(Instant::now() + nv_stx_kernel::authority::CLUSTER_SESSION_GRANT_MAX)
    );
    // through the arms: an unknown namespace and the host's dispatch are concealed, nothing read
    let d = Deps::new();
    for op in [OP_CONSUMER_READ, OP_CONSUMER_ACK, OP_RECORDS_COMMIT] {
        let body = match op {
            OP_CONSUMER_READ => read_body(&[], 10),
            OP_CONSUMER_ACK => ack_body(CONSUMER, 3),
            _ => commit_body(vec![insert_cursor_in(unknown_ns(), b"p3", 3)], None),
        };
        assert_eq!(
            call(&d, &cp023(), op, unknown_ns(), &body),
            concealed(),
            "{op}"
        );
        assert_eq!(
            call(&d, &Origin::Host, op, unknown_ns(), &body),
            concealed(),
            "{op}"
        );
    }
    assert_eq!(d.counts(), (3, 0, 0), "a refused mint reached the store");
}

/// B6: one WARN per refused call, naming its reason code and never a key or a value.
#[test]
fn p1b1_one_warn_per_refusal_naming_the_reason_only() {
    let d = Deps::new();
    let k = cursor_key(ns(), b"secret-cursor-name");
    let v = value(
        &k,
        nv_stx_billing::records::INTAKE_CURSOR_SCHEMA_ID,
        &cursor_body(3),
    );
    let (r, log) = captured_log(|| {
        call(
            &d,
            &cp023(),
            OP_RECORDS_COMMIT,
            ns(),
            &commit_body(vec![write(0x14, &k, &v, "put", None)], None),
        )
    });
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert_eq!(
        log.lines().filter(|l| l.contains("WARN")).count(),
        1,
        "{log}"
    );
    assert!(log.contains("plain_put"), "{log}");
    assert!(!log.contains(&hex(&k)) && !log.contains(&hex(&v)), "{log}");
    let (_, log) = captured_log(|| {
        call(
            &d,
            &cp023(),
            OP_CONSUMER_ACK,
            ns(),
            &ack_body(CONSUMER, NEXT_ORDER),
        )
    });
    assert_eq!(
        log.lines().filter(|l| l.contains("WARN")).count(),
        1,
        "{log}"
    );
    assert!(log.contains("ack_beyond_last_order"), "{log}");
}

// ---- the race -------------------------------------------------------------------------------------------------------

/// ALLOW two commits racing on one cursor revision (nv-stx's condition 3, storage half): both read the cursor at
/// revision 7 before either commits; exactly one commits, the other is refused `MD_CONFLICT` and none of its writes is
/// applied.
#[test]
fn p1b1_two_commits_racing_on_one_cursor_revision_exactly_one_wins() {
    let d = Deps::new();
    d.store.yield_on_lock.store(true, Ordering::SeqCst);
    let ka = gap_key(0xA1);
    let kb = gap_key(0xB2);
    let gap = |k: &[u8]| {
        write(
            0x1A,
            k,
            &value(
                k,
                nv_stx_billing::records::GAP_RECORD_SCHEMA_ID,
                &gap_body(),
            ),
            "insert",
            None,
        )
    };
    let ca = check_commit(
        "cp-023",
        Caller::Tick,
        &ns(),
        &serde_json::to_vec(&commit_body(vec![gap(&ka)], Some(ack_body(CONSUMER, 4)))).unwrap(),
    )
    .unwrap();
    let cb = check_commit(
        "cp-023",
        Caller::Tick,
        &ns(),
        &serde_json::to_vec(&commit_body(vec![gap(&kb)], Some(ack_body(CONSUMER, 5)))).unwrap(),
    )
    .unwrap();
    let (sa, sb) = (d.owned_scope(ns(), CONSUMER), d.owned_scope(ns(), CONSUMER));
    let (a, b) = d.rt.block_on(async {
        tokio::join!(
            commit_records(&d.store, &sa, &ca, 1),
            commit_records(&d.store, &sb, &cb, 1)
        )
    });
    let won: Vec<bool> = [&a, &b].iter().map(|r| r.is_ok()).collect();
    assert_eq!(won.iter().filter(|w| **w).count(), 1, "{a:?} {b:?}");
    let (winner, loser_key, loser) = if won[0] { (4, &kb, b) } else { (5, &ka, a) };
    match loser {
        Err(Failure::Store(e)) => assert_eq!(e.code(), md::MD_CONFLICT),
        other => panic!("{other:?}"),
    }
    assert_eq!(d.cursor(CONSUMER), (winner, CURSOR_REVISION + 1));
    assert!(
        d.raw(loser_key).is_none(),
        "the losing commit's write was applied"
    );
    assert_eq!(d.counts().2, 1);
}

// (S4.20 P1b-2a) the product registration (purpose 49), the served list and C1, over this same store
#[path = "tests_p1b3a.rs"]
mod p1b3a;

#[path = "tests_p1b2a.rs"]
mod p1b2a;

// (S4.20 P2-2) read_time, families 0x17/0x18 and the records.read rows, over this same store
#[path = "tests_p2_2.rs"]
mod p2_2;

// (S4.20 P2-5) the insert-only UsageCorrection 0x1B and its exact-prefix reads, over this same store
#[path = "tests_p2_5.rs"]
mod p2_5;

// (S4.20 P3 prerequisite) route-origin records.commit of Invoice 0x1C and BillingSystem 0x1F, and their route reads
#[path = "tests_p3.rs"]
mod p3;

// (S4.20 P3) a route commit's T1 audit event, its Idempotency 0x0B record, the replay and the probe, over this same store
#[path = "tests_p3_audit.rs"]
mod p3_audit;

// (S4.20 P4a) credit notes and payment records (BillingDocument 0x1E), and P3's storage MED: the transition tied to the
// outer route operation and judged from the stored rows in the commit's own transaction, over this same store
#[path = "tests_p4a.rs"]
mod p4a;

// (S4.20 P4b1) InvoiceInputPage 0x1D inside a finalize only, discard tied to its route, the per-invoice 0x1E key and
// LOW-2's cross-tenant document and marker denies, over this same store
#[path = "tests_p4b1.rs"]
mod p4b1;

// (S4.20 P4b2) adjustments, reconciliations and their accept, #4091 M1/M2/L2 and records.metering_levels, over this same
// store
#[path = "tests_p4b2.rs"]
mod p4b2;

// (S4.20 P5a) the UsageCorrection sequence, its index rows and the carries' fold (XO G1/G2), over this same store
#[path = "tests_p5a.rs"]
mod p5a;

// (S4.20 P5a c3) the tick's intake-made reconciliations (BillingDocument 0x1E doc_kind 4), over this same store
#[path = "tests_p5a_c3.rs"]
mod p5a_c3;
