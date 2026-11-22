//! S85: the product binding state store over an in-memory metadata store that runs the real `ScopeGate` before every
//! read and write (as `TikvTxn` does) and CP-019's own binding state transactions; never integration evidence
//! (SEAM-03 INV-MD-46). Security-relevant (one binding's state, tenancy): each refusal is paired with its allowed case.
//!
//! - ALLOW: through the broker's `StateStore`, called from inside the runtime's `block_on` (as the committed feed calls
//!   a worker), a round trip with versions 1, 2, 3 and a stale version answered `Mismatch(3)`; no nested-runtime panic.
//! - DENY: a disabled binding's state is neither read nor written (`EXT_BINDING_SUSPENDED`, nothing stored); another
//!   binding's store never sees this binding's key; a key or value outside §3.12.4 is `EXT_WORKER_RESOURCE_EXCEEDED`.
//! - The hook path: the product resolver, binding a worker granted `state.private`, gives that worker's unit grant this
//!   binding's store (the one the broker session installs, `HostGrant::install`), and its state calls round-trip
//!   through CP-019 into the store. DENY: a launch for another key, a binding with no tenant or bucket, and a release
//!   that does not request `state.private` get no store.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use nv_stx_errors::NvStxError;
use nv_stx_extension::supervisor::WorkerKey;
use nv_stx_metadata::authority::{
    BindingStateKey, CommitOutcome, GuardedTxn, MarkerPut, ObjectSelector, PluginBindingKey,
    ReadSnapshot, ReadTs, Record, RecordKey, ScanKey, ScanRows, ScopedRange, SnapshotRecord,
    TxnOptions, VersionRecordView, Versioned,
};
use nv_stx_metadata::records::binding_state::BindingStateValue;
use nv_stx_metadata::records::plugin_binding::{
    DesiredState, DisableMode, EffectiveState, HookMode, PluginBinding, Subscription,
};
use nv_stx_metadata::scope_gate::ScopeGate;

use super::*;
use crate::exec::binding_gate::Bound;
use crate::exec::resolver::Resolver;
use crate::exec::resolver::tests::{Answer, GrantResolvers, Launches, NS, TestSlots};
use crate::releases::ReleaseTree;
use crate::releases::tests::{Plugin, WORKER, me, scratch};

const TENANT: [u8; 16] = [0x7E; 16];
const BUCKET: [u8; 16] = [0x3B; 16];
const B1: [u8; 16] = [0xB1; 16];
const B2: [u8; 16] = [0xB2; 16];

// ---- the in-memory store -------------------------------------------------------------------------------------------

/// A stored row: its body and `record_revision`.
type Row = (Vec<u8>, u64);

#[derive(Default)]
struct Store {
    rows: Mutex<BTreeMap<Vec<u8>, Row>>,
}

/// One queued write: the key, the body and the revision it expects (`None`: absent).
type Write = (Vec<u8>, Vec<u8>, Option<u64>);

struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
    writes: Vec<Write>,
}

fn refused() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

impl StoreTxn<'_> {
    fn read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        let key = k.encode(&self.scope)?;
        // TikvTxn's order: the purpose's gate before the store is asked, then the answer shown to it
        self.gate.get::<R>(&key)?;
        let row = self.store.rows.lock().unwrap().get(&key).cloned();
        let got = row
            .map(|(b, revision)| {
                let record = R::decode_body(&b, R::SCHEMA_VERSION)?;
                if !record.owns_key(&key)? {
                    return Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build());
                }
                Ok(Versioned { record, revision })
            })
            .transpose()?;
        self.gate.read::<R>(&key, got.as_ref());
        Ok(got)
    }
}

impl GuardedTxn for StoreTxn<'_> {
    fn start_ts(&self) -> u64 {
        1
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.read(k)
    }
    async fn scan<R: Record>(
        &mut self,
        r: &ScopedRange<R>,
        limit: u32,
    ) -> Result<ScanRows<R>, MdError>
    where
        R::Key: ScanKey,
    {
        let b = r.bounds(&self.scope)?;
        // as `TikvTxn::scan`: the gate sees the bounds
        self.gate.scan_range::<R>(&b)?;
        let rows = self.store.rows.lock().unwrap().clone();
        rows.range(b.start..b.end)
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
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.read(k)
    }
    fn put<R: Record>(&mut self, _k: &R::Key, _v: &R) -> Result<(), MdError> {
        Err(refused())
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.put(&key, v, Some(expected))?;
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        self.writes.push((key, body, expected));
        Ok(())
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
    async fn commit(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        // CP-019's rule: a write commit needs a marker unless the scope is self-marked
        if marker.is_some()
            || (self.scope.self_marked_commit().is_none() && !self.writes.is_empty())
        {
            return Err(refused());
        }
        let mut rows = self.store.rows.lock().unwrap();
        let mut staged = rows.clone();
        for (key, body, expected) in self.writes {
            let current = staged.get(&key).map(|(_, r)| *r);
            if current != expected {
                return Err(NvStxError::builder(md::MD_CONFLICT).build());
            }
            staged.insert(key, (body, current.map_or(1, |r| r + 1)));
        }
        *rows = staged;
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
        Ok(StoreTxn {
            store: self,
            scope: scope.clone(),
            gate: ScopeGate::new(scope)?,
            writes: Vec::new(),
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

// ---- fixtures ------------------------------------------------------------------------------------------------------

fn at(binding: [u8; 16]) -> StateBinding {
    StateBinding {
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
        bucket: BucketId::from_bytes(BUCKET).unwrap(),
        binding: BindingId::from_bytes(binding).unwrap(),
    }
}

/// A scope of `binding`'s namespace, to encode seeded keys exactly as the store's calls encode them.
fn seed_scope(binding: [u8; 16]) -> MetadataScope {
    let a = at(binding);
    MetadataScope::for_binding_state(
        a.tenant,
        a.namespace,
        a.bucket,
        a.binding,
        CommitId::from_bytes([0x5E; 16]).unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

/// Seeds `binding`'s generation-1 row in [`BUCKET`], effective `effective`.
fn seed_binding(store: &Store, binding: [u8; 16], effective: EffectiveState) {
    let (desired, mode) = if effective == EffectiveState::Disabled {
        (DesiredState::Disabled, DisableMode::Cancel as i32)
    } else {
        (DesiredState::Enabled, 0)
    };
    let row = PluginBinding {
        binding_id: binding.to_vec(),
        generation: 1,
        bucket_id: BUCKET.to_vec(),
        installation_id: vec![0x42; 16],
        installation_generation: 1,
        release_digest: vec![0xD1; 32],
        schema_digest: vec![0x5C; 32],
        desired_state: desired as i32,
        disable_mode: mode,
        effective_state: effective as i32,
        reason: 0,
        subscriptions: vec![Subscription {
            hook: 1,
            mode: HookMode::Sync as i32,
            required: true,
            deadline_ms: 50,
        }],
        order: 1,
        settings: None,
        created_by: None,
        output: None,
    };
    let key = PluginBindingKey::binding(at(binding).bucket, at(binding).binding, 1)
        .unwrap()
        .encode(&seed_scope(binding))
        .unwrap();
    let mut body = Vec::new();
    row.encode_body(&mut body).unwrap();
    store.rows.lock().unwrap().insert(key, (body, 1));
}

/// The stored state row of `binding`'s `key`: its body and revision.
fn stored(store: &Store, binding: [u8; 16], key: &[u8]) -> Option<(BindingStateValue, u64)> {
    let k = BindingStateKey {
        binding: at(binding).binding,
        binding_key: key.to_vec(),
    }
    .encode(&seed_scope(binding))
    .unwrap();
    store.rows.lock().unwrap().get(&k).map(|(b, r)| {
        (
            BindingStateValue::decode_body(b, BindingStateValue::SCHEMA_VERSION).unwrap(),
            *r,
        )
    })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

// ---- the store -----------------------------------------------------------------------------------------------------

/// ALLOW: the round trip and version growth, each call made from inside the runtime's `block_on` (the committed
/// feed's shape), so a nested `block_on` would panic here. DENY twin: a stale version and a create on the existing key
/// are mismatches with the current version, and change nothing.
#[test]
fn s85_the_store_round_trips_from_inside_the_runtime() {
    let rt = runtime();
    let store = Arc::new(Store::default());
    seed_binding(&store, B1, EffectiveState::Active);
    let states = BindingStates::new(Arc::clone(&store), rt.handle().clone());
    let s = states.open(at(B1));
    rt.block_on(async {
        assert_eq!(s.get(b"counter"), Ok(None));
        assert_eq!(
            s.compare_exchange(b"counter", None, b"a"),
            Ok(CasOutcome::Swapped(1))
        );
        assert_eq!(
            s.compare_exchange(b"counter", Some(1), b"b"),
            Ok(CasOutcome::Swapped(2))
        );
        assert_eq!(
            s.compare_exchange(b"counter", Some(2), b"c"),
            Ok(CasOutcome::Swapped(3))
        );
        assert_eq!(s.get(b"counter"), Ok(Some((3, b"c".to_vec()))));
        assert_eq!(
            s.compare_exchange(b"counter", Some(2), b"stale"),
            Ok(CasOutcome::Mismatch(3))
        );
        assert_eq!(
            s.compare_exchange(b"counter", None, b"again"),
            Ok(CasOutcome::Mismatch(3))
        );
    });
    // the stored row, read outside the store: the binding in the body, the version as the record revision
    let (body, revision) = stored(&store, B1, b"counter").unwrap();
    assert_eq!(revision, 3);
    assert_eq!(body.binding_id, B1.to_vec());
    assert_eq!(body.value, b"c".to_vec());
}

/// DENY: a disabled binding's state is neither read nor written (`EXT_BINDING_SUSPENDED`); another binding's store
/// never sees this binding's key; a key of 0 or 257 bytes or a value over 61,440 bytes is refused before any metadata
/// call. ALLOW twin: the Active binding's own key and the bound value are served.
#[test]
fn s85_the_store_refuses_a_binding_that_is_not_active_and_out_of_bound_calls() {
    let rt = runtime();
    let store = Arc::new(Store::default());
    seed_binding(&store, B1, EffectiveState::Active);
    seed_binding(&store, B2, EffectiveState::Disabled);
    let states = BindingStates::new(Arc::clone(&store), rt.handle().clone());
    let one = states.open(at(B1));
    let two = states.open(at(B2));
    assert_eq!(
        one.compare_exchange(b"k", None, &vec![1; 61_440]),
        Ok(CasOutcome::Swapped(1))
    );
    // B2 is disabled: refused both ways, nothing stored for it
    assert_eq!(two.get(b"k"), Err(ExtError::BindingSuspended));
    assert_eq!(
        two.compare_exchange(b"k", None, b"v"),
        Err(ExtError::BindingSuspended)
    );
    assert!(stored(&store, B2, b"k").is_none());
    // B2 enabled again: its own key is absent, never B1's
    seed_binding(&store, B2, EffectiveState::Active);
    assert_eq!(two.get(b"k"), Ok(None));
    for k in [Vec::new(), vec![b'k'; 257]] {
        assert_eq!(one.get(&k), Err(ExtError::WorkerResourceExceeded));
        assert_eq!(
            one.compare_exchange(&k, None, b"v"),
            Err(ExtError::WorkerResourceExceeded)
        );
    }
    assert_eq!(
        one.compare_exchange(b"k", Some(1), &vec![1; 61_441]),
        Err(ExtError::WorkerResourceExceeded)
    );
    assert_eq!(stored(&store, B1, b"k").unwrap().1, 1);
}

// ---- the hook path -------------------------------------------------------------------------------------------------

/// A release on `root` requesting `state.private` (and `requesting` false: requesting nothing).
fn release(root: &std::path::Path, requesting: bool) -> [u8; 32] {
    let mut p = Plugin::new(WORKER);
    if requesting {
        p.manifest["extension"]["capabilities"] =
            serde_json::json!([{"name": "state.private", "version": "1", "reason": "r"}]);
    }
    p.install(root)
}

/// The product resolver over `root` with the operator's `state.private` grant and the product state source over
/// `store`, launching through the test slots; with the unit grant each launcher would install.
fn product_resolver(
    root: &std::path::Path,
    store: &Arc<Store>,
    rt: &tokio::runtime::Runtime,
) -> (Resolver, GrantResolvers) {
    let resolvers = GrantResolvers::default();
    let r = Resolver::new(
        Arc::new(ReleaseTree::at(root, me())),
        Arc::new(TestSlots {
            launches: Launches::default(),
            answer: Answer::Policy,
            grants: Default::default(),
            resolvers: Arc::clone(&resolvers),
        }),
        1_000_000..1_000_002,
    )
    .with_operator_grant(vec!["state.private".to_owned()])
    .with_state_source(Some(Arc::new(BindingStates::new(
        Arc::clone(store),
        rt.handle().clone(),
    ))));
    (r, resolvers)
}

/// `binding` of `release` as `resolved_plans` reads it: the request scope's tenant and namespace, the bucket.
fn bound(binding: [u8; 16], release: [u8; 32]) -> Bound {
    Bound {
        binding,
        generation: 1,
        release,
        settings: None,
        output: None,
        namespace: Some(NS),
        tenant: Some(TENANT),
        bucket: Some(BUCKET),
        set_generation: 1,
    }
}

fn key_of(binding: [u8; 16], release: [u8; 32]) -> WorkerKey {
    WorkerKey {
        binding,
        generation: 1,
        digest: release,
        namespace: Some(NS),
    }
}

/// ALLOW (the hook path, user-reachable): a bound product worker granted `state.private` gets its binding's store in
/// its unit grant, and its state calls round-trip through CP-019 into the metadata store under its own binding.
/// DENY: the same launcher's grant for another binding's key carries no store; a binding with no tenant or bucket, and
/// a release that does not request `state.private`, get no store at all.
#[test]
fn s85_a_bound_worker_s_state_calls_reach_the_product_store() {
    let rt = runtime();
    let root = scratch("s85-state");
    let store = Arc::new(Store::default());
    seed_binding(&store, B1, EffectiveState::Active);
    let requesting = release(&root, true);
    let (r, resolvers) = product_resolver(&root, &store, &rt);
    let w = r.bound(&bound(B1, requesting)).unwrap();
    assert_eq!(w.release(), requesting);
    let grant = {
        let g = resolvers.lock().unwrap();
        assert_eq!(g.len(), 1);
        g[0].1.clone().expect("state.private is granted")
    };
    let h = grant(&key_of(B1, requesting)).expect("every launch gets its grant");
    assert!(h.capabilities.contains("state.private"));
    let state = h.state.expect("the binding's state store is in the grant");
    // what the broker session serves to the worker's state_compare_exchange / state_get
    assert_eq!(
        state.compare_exchange(b"seen", None, b"1"),
        Ok(CasOutcome::Swapped(1))
    );
    assert_eq!(
        state.compare_exchange(b"seen", Some(1), b"2"),
        Ok(CasOutcome::Swapped(2))
    );
    assert_eq!(state.get(b"seen"), Ok(Some((2, b"2".to_vec()))));
    let (body, revision) = stored(&store, B1, b"seen").unwrap();
    assert_eq!((body.value, revision), (b"2".to_vec(), 2));
    // DENY: the launcher's grant for another binding's key carries no store
    let other = grant(&key_of(B2, requesting)).unwrap();
    assert!(other.state.is_none());
    drop(w);
    // DENY: no tenant or bucket named: no store, never a defaulted one
    let (r, resolvers) = product_resolver(&root, &store, &rt);
    let nameless = Bound {
        tenant: None,
        ..bound(B1, requesting)
    };
    r.bound(&nameless).unwrap();
    let g = resolvers.lock().unwrap()[0].1.clone().unwrap();
    assert!(g(&key_of(B1, requesting)).unwrap().state.is_none());
    // DENY: a release that does not request state.private: nothing granted, no grant installed
    let plain = release(&root, false);
    let (r, resolvers) = product_resolver(&root, &store, &rt);
    r.bound(&bound(B1, plain)).unwrap();
    assert!(resolvers.lock().unwrap()[0].1.is_none());
    let _ = std::fs::remove_dir_all(&root);
}
