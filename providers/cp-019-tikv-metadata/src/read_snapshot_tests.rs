//! CT-MD-66, CP-019's unit half (SEAM-03 0.24 §3.7b): `ScopedSnapshot` over an in-memory raw store of real §3.5 values,
//! with no TiKV involved. Never integration evidence (INV-MD-46); the real-TiKV half is a `tikv-pd-fit` scenario, owed.
//!
//! The store is an MVCC map (key → versions by commit timestamp) behind the `SnapshotSource` port, so it counts raw
//! snapshots, fresh TSOs and reads, and can fail like a lost quorum. Every value is laid with `encode_value` and read
//! back through CP-019's own `decode_record`, so the owner check (INV-MD-05) and R9 are the product code's.
//! - PRESERVE: a GET-shaped read sequence (head, version, release row, root page, two directory entries) through one
//!   snapshot opens exactly one raw snapshot and takes one TSO; a commit after it opened is invisible; `at` pins.
//! - DENY: another namespace's record is invisible (concealed); a value stamped for another namespace at this
//!   namespace's key is `MD_OWNERSHIP_MISMATCH`; a directory entry under another record's key is R9's
//!   `MD_VALUE_MALFORMED`; an expired deadline opens nothing; a snapshot held past its deadline reads nothing
//!   (`MD_DEADLINE`, no store read) and its `ReadTs` can no longer be pinned (`MD_SNAPSHOT_TOO_OLD`, no raw snapshot);
//!   a store failure is never `Ok(None)`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use crate::authority::decode_record;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_errors::{Deadline, ErrorCode, err};
use nv_stx_metadata::authority::{
    ManifestPageKey, ObjectHeadKey, ObjectSelector, ObjectVersionKey, Record, RecordDirectoryKey,
    TestScopeParts, VersionReleaseRowKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ManifestRootRef, ObjectHead, ObjectVersion, Representation,
    VersionReleaseRow,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, Placement, ProtectionState, RecordDirectoryEntry, RecordRepresentation,
    ReprTag,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::PublicVersionSelector;
use nv_stx_types::generation::{CredentialGeneration, NamespaceEpoch, PolicyGeneration};
use nv_stx_types::id::{
    BucketId, ClusterId, CredentialId, InternalGenerationId, ManifestId, NamespaceId, PrincipalId,
    RecordId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            return v;
        }
    }
}

fn code(e: &MdError) -> ErrorCode {
    e.code()
}

/// key → versions `(commit_ts, value)`, newest last
type Versions = BTreeMap<Vec<u8>, Vec<(u64, Vec<u8>)>>;

/// A TEST-ONLY MVCC store of encoded values behind the `SnapshotSource` port (not a broker, not evidence).
#[derive(Default)]
struct Store {
    rows: Mutex<Versions>,
    ts: Mutex<u64>,
    snapshots: AtomicUsize,
    tso: AtomicUsize,
    reads: AtomicUsize,
    /// `get_many` calls, each one batch read whatever its key count (a batching store's round trips).
    batches: AtomicUsize,
    down: AtomicBool,
}

impl Store {
    /// Commits `writes` at the next timestamp and returns it.
    fn commit(&self, writes: Vec<(Vec<u8>, Vec<u8>)>) -> u64 {
        let mut ts = self.ts.lock().unwrap();
        *ts += 1;
        let mut rows = self.rows.lock().unwrap();
        for (k, v) in writes {
            rows.entry(k).or_default().push((*ts, v));
        }
        *ts
    }
}

#[derive(Clone, Default)]
struct Source(Arc<Store>);

struct Raw {
    store: Arc<Store>,
    ts: u64,
}

impl PolicySnapshot for Raw {
    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        self.store.reads.fetch_add(1, Ordering::SeqCst);
        if self.store.down.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        let rows = self.store.rows.lock().unwrap();
        Ok(rows.get(&key).and_then(|vs| {
            vs.iter()
                .rev()
                .find(|(at, _)| *at <= self.ts)
                .map(|(_, v)| v.clone())
        }))
    }

    async fn get_many(
        &mut self,
        keys: Vec<Vec<u8>>,
        _max_value_len: usize,
    ) -> Result<Vec<Option<Vec<u8>>>, MdError> {
        self.store.batches.fetch_add(1, Ordering::SeqCst);
        if self.store.down.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        let rows = self.store.rows.lock().unwrap();
        Ok(keys
            .iter()
            .map(|key| {
                rows.get(key).and_then(|vs| {
                    vs.iter()
                        .rev()
                        .find(|(at, _)| *at <= self.ts)
                        .map(|(_, v)| v.clone())
                })
            })
            .collect())
    }

    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        // (S4.3 PR-B) the store's range read at this snapshot's timestamp, `[start, end)` in key order, at most
        // `limit` visible rows: what TiKV's snapshot scan answers
        self.store.reads.fetch_add(1, Ordering::SeqCst);
        if self.store.down.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        let rows = self.store.rows.lock().unwrap();
        Ok(rows
            .range(start..end)
            .filter_map(|(k, vs)| {
                vs.iter()
                    .rev()
                    .find(|(at, _)| *at <= self.ts)
                    .map(|(_, v)| (k.clone(), v.clone()))
            })
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect())
    }
}

impl SnapshotSource for Source {
    type Raw = Raw;
    async fn raw_snapshot(&self, at: Option<u64>) -> Result<(u64, Raw), MdError> {
        self.0.snapshots.fetch_add(1, Ordering::SeqCst);
        let ts = match at {
            Some(ts) => ts,
            None => {
                self.0.tso.fetch_add(1, Ordering::SeqCst);
                *self.0.ts.lock().unwrap()
            }
        };
        Ok((
            ts,
            Raw {
                store: Arc::clone(&self.0),
                ts,
            },
        ))
    }
}

fn scope(tenant: u8, namespace: u8) -> MetadataScope {
    scope_until(tenant, namespace, Duration::from_secs(5))
}

fn scope_until(tenant: u8, namespace: u8, budget: Duration) -> MetadataScope {
    MetadataScope::for_test(TestScopeParts {
        tenant: TenantId::from_bytes([tenant; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([namespace; 16]).unwrap(),
        principal: PrincipalContext {
            principal: PrincipalId::from_bytes([6; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes([tenant; 16]).unwrap()),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        namespace_epoch: NamespaceEpoch::new(2).unwrap(),
        deadline: Deadline::after(Instant::now(), budget),
        bucket_admin: None,
    })
}

/// The stored value of `body` under `key`, stamped as owned by `owner` (the CP-019 writer's header), revision 1.
fn value<R: Record>(owner: &MetadataScope, key: &[u8], body: &R) -> Vec<u8> {
    let (kh, _) = validate_key(key).unwrap();
    let mut b = Vec::new();
    body.encode_body(&mut b).unwrap();
    let h = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *owner.tenant_id().unwrap().as_bytes(),
        owner_namespace: *owner.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &h, &b).unwrap();
    // the value round-trips through CP-019's own reader before a test relies on it
    decode_record::<R>(key, &v).unwrap();
    v
}

/// An entry `(key, value)` of `body` at `k` under `owner`.
fn row<R: Record>(owner: &MetadataScope, k: &R::Key, body: &R) -> (Vec<u8>, Vec<u8>) {
    let key = k.encode(owner).unwrap();
    let v = value(owner, &key, body);
    (key, v)
}

const BUCKET: u8 = 0x30;
const MANIFEST: u8 = 0x34;
const RECORDS: [u8; 2] = [0x61, 0x62];

fn bucket() -> BucketId {
    BucketId::from_bytes([BUCKET; 16]).unwrap()
}

fn okey() -> ObjectKey {
    ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap()
}

fn generation(n: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([n; 16]).unwrap()
}

fn manifest_root() -> ManifestRootRef {
    ManifestRootRef {
        manifest_id: vec![MANIFEST; 16],
        page_count: 1,
        root_digest: vec![0x35; 32],
        page_format_version: 1,
    }
}

fn version(g: InternalGenerationId, seq: u64, digest: Option<[u8; 32]>) -> ObjectVersion {
    ObjectVersion {
        generation: g.as_bytes().to_vec(),
        version_seq: seq,
        public_version: 2,
        kind: EntryKind::Object as i32,
        commit_id: vec![0x33; 16],
        committed_at_ns: 1,
        logical_length: 5,
        etag: b"\"e\"".to_vec(),
        manifest_root: Some(manifest_root()),
        representation: Some(Representation {
            encryption_profile: vec![0x36; 16],
            pipeline_digest_alg: 1,
            pipeline_digest: vec![0x37; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        owner_principal: vec![6; 16],
        payload_sha256: digest.map(|d| d.to_vec()).unwrap_or_default(),
        ..Default::default()
    }
}

fn head(g: InternalGenerationId, seq: u64) -> ObjectHead {
    ObjectHead {
        current: g.as_bytes().to_vec(),
        current_kind: EntryKind::Object as i32,
        last_version_seq: seq,
        manifest_root: Some(manifest_root()),
        summary: Some(HeadSummary {
            logical_length: 5,
            etag: vec![],
            last_modified_ns: 1,
            storage_class: 0,
            tso_ordered: false,
        }),
        head_revision: 1,
        last_commit_id: vec![0x33; 16],
        ..Default::default()
    }
}

fn release() -> VersionReleaseRow {
    VersionReleaseRow {
        release_state: 1,
        required_receipts: vec![],
        binding_set_generation: 1,
        changed_at_ns: 1,
    }
}

fn directory_entry(record: u8) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: vec![record; 16],
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 5,
        stored_length: 4096,
        placements: vec![Placement {
            node_id: vec![0x4E; 16],
            pool_id: vec![0x50; 16],
            locator: vec![0xAA; 80],
            placement_generation: 1,
            allocation_generation: 1,
            flush_profile: 1,
            qualification: 2,
            writer_epoch: 1,
        }],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        ..Default::default()
    }
}

fn page_key() -> ManifestPageKey {
    ManifestPageKey {
        bucket: bucket(),
        key: okey(),
        manifest: ManifestId::from_bytes([MANIFEST; 16]).unwrap(),
        page: 0,
    }
}

fn dir_key(record: u8) -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: bucket(),
        key: okey(),
        record: RecordId::from_bytes([record; 16]).unwrap(),
    }
}

/// The rows of one published version `g` under `s`: head, version, release row, root page, two directory entries.
fn publication(
    s: &MetadataScope,
    g: InternalGenerationId,
    seq: u64,
    page: &[u8],
    digest: Option<[u8; 32]>,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut rows = vec![
        row(
            s,
            &ObjectHeadKey {
                bucket: bucket(),
                key: okey(),
            },
            &head(g, seq),
        ),
        row(
            s,
            &ObjectVersionKey {
                bucket: bucket(),
                key: okey(),
                generation: g,
            },
            &version(g, seq, digest),
        ),
        row(
            s,
            &VersionReleaseRowKey {
                bucket: bucket(),
                key: okey(),
                generation: g,
            },
            &release(),
        ),
        row(
            s,
            &page_key(),
            &ManifestPageBody::new(page.to_vec()).unwrap(),
        ),
    ];
    for r in RECORDS {
        rows.push(row(s, &dir_key(r), &directory_entry(r)));
    }
    rows
}

fn current() -> ObjectSelector {
    ObjectSelector {
        bucket: bucket(),
        key: okey(),
        version: PublicVersionSelector::Current,
    }
}

/// One GET's read set through `snap`; returns (generation, digest, release present, page bytes, entries found).
fn get_read_set<S: PolicySnapshot>(
    snap: &mut ScopedSnapshot<S>,
) -> ([u8; 16], Option<[u8; 32]>, bool, Vec<u8>, usize) {
    block_on(async {
        let view = snap.resolve(&current()).await.unwrap();
        let g = InternalGenerationId::from_bytes(view.generation).unwrap();
        let rel = snap
            .get::<VersionReleaseRow>(&VersionReleaseRowKey {
                bucket: bucket(),
                key: okey(),
                generation: g,
            })
            .await
            .unwrap()
            .map(|v| v.record);
        let page = snap
            .get::<ManifestPageBody>(&page_key())
            .await
            .unwrap()
            .unwrap()
            .record;
        let mut entries = 0;
        for r in RECORDS {
            let e = snap.get::<RecordDirectoryEntry>(&dir_key(r)).await.unwrap();
            if e.is_some_and(|e| e.record == directory_entry(r)) {
                entries += 1;
            }
        }
        (
            view.generation,
            view.payload_sha256,
            rel == Some(release()),
            page.as_bytes().to_vec(),
            entries,
        )
    })
}

#[test]
fn ct_md_66_a_get_read_set_opens_one_snapshot_at_one_timestamp() {
    let src = Source::default();
    let s = scope(1, 2);
    let digest = [0x5D; 32];
    let t1 = src.0.commit(publication(
        &s,
        generation(0x41),
        1,
        b"root page g1",
        Some(digest),
    ));

    // PRESERVE: one snapshot, one TSO, one timestamp for the whole GET read set
    let mut snap = block_on(open(&src, &s, None)).unwrap();
    assert_eq!(snap.read_ts().store_version(), t1);
    let ts1 = snap.read_ts();
    let (g, d, released, page, entries) = get_read_set(&mut snap);
    assert_eq!(g, *generation(0x41).as_bytes());
    assert_eq!(d, Some(digest));
    assert!(released);
    assert_eq!(page, b"root page g1");
    assert_eq!(entries, 2);
    assert_eq!(src.0.snapshots.load(Ordering::SeqCst), 1);
    assert_eq!(src.0.tso.load(Ordering::SeqCst), 1);
    // head + version + release row + page + 2 entries
    assert_eq!(src.0.reads.load(Ordering::SeqCst), 6);

    // a commit after the snapshot opened: a new version (no digest) and a new root page
    let t2 = src
        .0
        .commit(publication(&s, generation(0x42), 2, b"root page g2", None));
    // DENY: the open snapshot still reads g1's state, every record of it
    let (g, _, _, page, _) = get_read_set(&mut snap);
    assert_eq!(g, *generation(0x41).as_bytes());
    assert_eq!(page, b"root page g1");
    // PRESERVE: a new snapshot sees g2, with an absent digest read as None
    let mut fresh = block_on(open(&src, &s, None)).unwrap();
    assert_eq!(fresh.read_ts().store_version(), t2);
    let (g, d, _, page, _) = get_read_set(&mut fresh);
    assert_eq!(g, *generation(0x42).as_bytes());
    assert_eq!(d, None);
    assert_eq!(page, b"root page g2");
    // PRESERVE: `at = Some(first snapshot's read_ts)` reopens t1 and takes no TSO
    let tso = src.0.tso.load(Ordering::SeqCst);
    let mut pinned = block_on(open(&src, &s, Some(ts1))).unwrap();
    assert_eq!(pinned.read_ts().store_version(), t1);
    assert_eq!(get_read_set(&mut pinned).0, *generation(0x41).as_bytes());
    assert_eq!(src.0.tso.load(Ordering::SeqCst), tso);
}

#[test]
fn ct_md_66_another_namespace_is_invisible_and_a_misplaced_value_is_refused() {
    let src = Source::default();
    let (a, b) = (scope(1, 2), scope(1, 3));
    src.0.commit(publication(
        &b,
        generation(0x42),
        1,
        b"root page of b",
        None,
    ));
    let mut snap_a = block_on(open(&src, &a, None)).unwrap();
    // DENY: B's head at the same typed key is not A's: the key is built under A, so A finds nothing (concealed)
    assert_eq!(
        code(&block_on(snap_a.resolve(&current())).unwrap_err()),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert!(
        block_on(snap_a.get::<ManifestPageBody>(&page_key()))
            .unwrap()
            .is_none()
    );
    // PRESERVE (paired control): B's own snapshot reads it
    let mut snap_b = block_on(open(&src, &b, None)).unwrap();
    let view = block_on(snap_b.resolve(&current())).unwrap();
    assert_eq!(view.generation, *generation(0x42).as_bytes());
    assert_eq!(view.owner_namespace, b.namespace_id().unwrap());

    // DENY: a value stamped for B planted at A's key (the bytes B's writer produced) is MD_OWNERSHIP_MISMATCH
    let hk = ObjectHeadKey {
        bucket: bucket(),
        key: okey(),
    };
    let (_, b_value) = row(&b, &hk, &head(generation(0x42), 1));
    let a_key = hk.encode(&a).unwrap();
    src.0.commit(vec![(a_key, b_value)]);
    let mut snap_a = block_on(open(&src, &a, None)).unwrap();
    assert_eq!(
        code(&block_on(snap_a.get::<ObjectHead>(&hk)).unwrap_err()),
        md::MD_OWNERSHIP_MISMATCH
    );
    // DENY: a directory entry stored under another record's key is R9's MD_VALUE_MALFORMED
    let wrong_key = dir_key(0x63).encode(&a).unwrap();
    let misplaced = value(&a, &wrong_key, &directory_entry(0x61));
    src.0.commit(vec![(wrong_key, misplaced)]);
    let mut snap_a = block_on(open(&src, &a, None)).unwrap();
    assert_eq!(
        code(&block_on(snap_a.get::<RecordDirectoryEntry>(&dir_key(0x63))).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    // PRESERVE (paired control): an entry under its own key reads back
    src.0
        .commit(vec![row(&a, &dir_key(0x61), &directory_entry(0x61))]);
    let mut snap_a = block_on(open(&src, &a, None)).unwrap();
    assert!(
        block_on(snap_a.get::<RecordDirectoryEntry>(&dir_key(0x61)))
            .unwrap()
            .is_some()
    );
}

#[test]
fn ct_md_66_get_many_answers_as_get_does_in_one_batch() {
    let src = Source::default();
    let (a, b) = (scope(1, 2), scope(1, 3));
    src.0
        .commit(publication(&a, generation(0x41), 1, b"root page", None));
    // B's own entry 0x64, at the same typed key A will ask for
    src.0
        .commit(vec![row(&b, &dir_key(0x64), &directory_entry(0x64))]);
    let mut snap = block_on(open(&src, &a, None)).unwrap();
    // PRESERVE: answers in key order, an absent key `None`, a key asked twice answered twice, B's entry invisible to A
    let ks = [
        dir_key(0x62),
        dir_key(0x70),
        dir_key(0x61),
        dir_key(0x64),
        dir_key(0x62),
    ];
    let reads = src.0.reads.load(Ordering::SeqCst);
    let got: Vec<Option<RecordDirectoryEntry>> =
        block_on(snap.get_many::<RecordDirectoryEntry>(&ks))
            .unwrap()
            .into_iter()
            .map(|v| v.map(|v| v.record))
            .collect();
    assert_eq!(
        got,
        vec![
            Some(directory_entry(0x62)),
            None,
            Some(directory_entry(0x61)),
            None,
            Some(directory_entry(0x62)),
        ]
    );
    // one batch read, no per-key read
    assert_eq!(src.0.batches.load(Ordering::SeqCst), 1);
    assert_eq!(src.0.reads.load(Ordering::SeqCst), reads);
    // and each answer is what `get` answers for that key
    for (k, want) in ks.iter().zip(&got) {
        let one = block_on(snap.get::<RecordDirectoryEntry>(k))
            .unwrap()
            .map(|v| v.record);
        assert_eq!(&one, want);
    }
    // PRESERVE: no keys, no read
    assert!(
        block_on(snap.get_many::<RecordDirectoryEntry>(&[]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(src.0.batches.load(Ordering::SeqCst), 1);

    // DENY: an entry stored under another record's key fails the whole batch with R9's MD_VALUE_MALFORMED
    let wrong_key = dir_key(0x63).encode(&a).unwrap();
    src.0.commit(vec![(
        wrong_key.clone(),
        value(&a, &wrong_key, &directory_entry(0x61)),
    )]);
    let mut snap = block_on(open(&src, &a, None)).unwrap();
    assert_eq!(
        code(
            &block_on(snap.get_many::<RecordDirectoryEntry>(&[dir_key(0x61), dir_key(0x63)]))
                .unwrap_err()
        ),
        md::MD_VALUE_MALFORMED
    );
    // DENY: B's value planted at A's key is MD_OWNERSHIP_MISMATCH, as `get` answers it
    let a_key = dir_key(0x64).encode(&a).unwrap();
    let (_, b_value) = row(&b, &dir_key(0x64), &directory_entry(0x64));
    src.0.commit(vec![(a_key, b_value)]);
    let mut snap = block_on(open(&src, &a, None)).unwrap();
    assert_eq!(
        code(&block_on(snap.get_many::<RecordDirectoryEntry>(&[dir_key(0x64)])).unwrap_err()),
        md::MD_OWNERSHIP_MISMATCH
    );
    // a store failure keeps its class, never a short or empty answer (INV-MD-19)
    src.0.down.store(true, Ordering::SeqCst);
    assert_eq!(
        code(&block_on(snap.get_many::<RecordDirectoryEntry>(&[dir_key(0x61)])).unwrap_err()),
        md::MD_QUORUM_UNAVAILABLE
    );
}

#[test]
fn ct_md_66_refusals_before_the_store_and_store_failures() {
    let src = Source::default();
    let s = scope(1, 2);
    src.0
        .commit(publication(&s, generation(0x41), 1, b"p", None));
    // DENY: an expired deadline opens no raw snapshot and takes no TSO
    let late = scope_until(1, 2, Duration::ZERO);
    assert_eq!(
        code(&block_on(open(&src, &late, None)).err().unwrap()),
        md::MD_DEADLINE
    );
    assert_eq!(src.0.snapshots.load(Ordering::SeqCst), 0);
    assert_eq!(src.0.tso.load(Ordering::SeqCst), 0);
    // PRESERVE (paired control): a live scope opens one
    let mut snap = block_on(open(&src, &s, None)).unwrap();
    assert_eq!(src.0.snapshots.load(Ordering::SeqCst), 1);
    let hk = ObjectHeadKey {
        bucket: bucket(),
        key: okey(),
    };
    assert!(block_on(snap.get::<ObjectHead>(&hk)).unwrap().is_some());
    // DENY: a store failure keeps its class, never Ok(None) (INV-MD-19), for get and for resolve
    src.0.down.store(true, Ordering::SeqCst);
    assert_eq!(
        code(&block_on(snap.get::<ObjectHead>(&hk)).unwrap_err()),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(
        code(&block_on(snap.resolve(&current())).unwrap_err()),
        md::MD_QUORUM_UNAVAILABLE
    );
}

#[test]
fn ct_md_66_a_snapshot_held_past_its_deadline_reads_nothing_and_cannot_be_pinned() {
    let src = Source::default();
    let s = scope(1, 2);
    src.0
        .commit(publication(&s, generation(0x41), 1, b"p", None));
    let hk = ObjectHeadKey {
        bucket: bucket(),
        key: okey(),
    };
    let reads = || src.0.reads.load(Ordering::SeqCst);
    let mut snap = block_on(open(
        &src,
        &scope_until(1, 2, Duration::from_millis(500)),
        None,
    ))
    .unwrap();
    // PRESERVE (paired control): within the deadline, get and resolve read through the store
    let before = reads();
    assert!(block_on(snap.get::<ObjectHead>(&hk)).unwrap().is_some());
    assert!(block_on(snap.resolve(&current())).is_ok());
    assert_eq!(reads(), before + 3);
    let held_ts = snap.read_ts();
    // PRESERVE: while it is live, a fresh scope pins it, with no TSO
    let tso = src.0.tso.load(Ordering::SeqCst);
    assert!(block_on(open(&src, &s, Some(held_ts))).is_ok());
    assert_eq!(src.0.tso.load(Ordering::SeqCst), tso);
    std::thread::sleep(Duration::from_millis(600));
    // DENY: past the deadline every get and resolve is MD_DEADLINE, and the store is never asked
    let before = reads();
    assert_eq!(
        code(&block_on(snap.get::<ObjectHead>(&hk)).unwrap_err()),
        md::MD_DEADLINE
    );
    assert_eq!(
        code(&block_on(snap.resolve(&current())).unwrap_err()),
        md::MD_DEADLINE
    );
    assert_eq!(
        reads(),
        before,
        "a read past the deadline reached the store"
    );
    // DENY: its timestamp is past its hold bound, so even a live scope cannot pin it; no raw snapshot opens
    let opened = src.0.snapshots.load(Ordering::SeqCst);
    assert_eq!(
        code(&block_on(open(&src, &s, Some(held_ts))).err().unwrap()),
        md::MD_SNAPSHOT_TOO_OLD
    );
    assert_eq!(src.0.snapshots.load(Ordering::SeqCst), opened);
}

/// D37 item 2: a raw snapshot CP-019 opened for storage's exec view, re-scoped for the GET (`scoped_from_open`), reads at
/// the view's own timestamp with no snapshot or TSO of its own, and its hold bound counts from the view's open.
#[test]
fn ct_md_66_a_held_view_snapshot_reads_at_the_views_timestamp_and_hold() {
    let src = Source::default();
    let s = scope(1, 2);
    let t1 = src
        .0
        .commit(publication(&s, generation(0x41), 1, b"root page g1", None));
    let opened = Instant::now();
    let (ts, raw) = block_on(src.raw_snapshot(None)).unwrap();
    // a commit after the view's open
    src.0
        .commit(publication(&s, generation(0x42), 2, b"root page g2", None));
    let snaps = src.0.snapshots.load(Ordering::SeqCst);
    let tso = src.0.tso.load(Ordering::SeqCst);
    let mut held = scoped_from_open(raw, ts, opened, &s).unwrap();
    // PRESERVE: the view's timestamp, so g1's whole read set, and no snapshot or TSO taken for it
    assert_eq!(held.read_ts().store_version(), t1);
    let (g, _, released, page, entries) = get_read_set(&mut held);
    assert_eq!(g, *generation(0x41).as_bytes());
    assert!(released);
    assert_eq!(page, b"root page g1");
    assert_eq!(entries, 2);
    assert_eq!(src.0.snapshots.load(Ordering::SeqCst), snaps);
    assert_eq!(src.0.tso.load(Ordering::SeqCst), tso);

    // DENY (tenancy): the same raw snapshot re-scoped under another namespace reads only that namespace's keys, so
    // namespace (1, 2)'s object is concealed from it, exactly as from a fresh snapshot of that scope
    let (ts, raw) = block_on(src.raw_snapshot(None)).unwrap();
    let mut other = scoped_from_open(raw, ts, Instant::now(), &scope(1, 3)).unwrap();
    assert_eq!(
        code(&block_on(other.resolve(&current())).unwrap_err()),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert!(
        block_on(other.get::<ManifestPageBody>(&page_key()))
            .unwrap()
            .is_none()
    );

    // DENY: a raw snapshot opened longer ago than MAX_SNAPSHOT_HOLD reads nothing, though the request's scope is fresh
    let hk = ObjectHeadKey {
        bucket: bucket(),
        key: okey(),
    };
    let (ts, raw) = block_on(src.raw_snapshot(None)).unwrap();
    let old = Instant::now()
        .checked_sub(nv_stx_metadata::authority::MAX_SNAPSHOT_HOLD + Duration::from_secs(1))
        .expect("host uptime above the hold bound");
    let mut stale = scoped_from_open(raw, ts, old, &s).unwrap();
    let reads = src.0.reads.load(Ordering::SeqCst);
    assert_eq!(
        code(&block_on(stale.get::<ObjectHead>(&hk)).unwrap_err()),
        md::MD_DEADLINE
    );
    assert_eq!(src.0.reads.load(Ordering::SeqCst), reads);

    // DENY: a request scope already past its deadline is refused before any read
    let (ts, raw) = block_on(src.raw_snapshot(None)).unwrap();
    let short = scope_until(1, 2, Duration::from_millis(1));
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(
        code(
            &scoped_from_open(raw, ts, Instant::now(), &short)
                .err()
                .unwrap()
        ),
        md::MD_DEADLINE
    );
}

/// ALLOW (S4.3 PR-B, `ReadSnapshot::scan`'s CP-019 half; nv-stx's SEAM-03 ruling, 15 November 2026): one snapshot's
/// range read of one record's SupersedingEnvelope `0x26` rows returns exactly that record's rows of this namespace,
/// newest key version first, at the snapshot's timestamp, each through the owner check and R9. Paired DENY in the
/// same store: another record's row, another namespace's row of the same record, and a row committed after the
/// snapshot opened are never in the answer. The default's refusal is nv-stx-metadata's
/// `a_snapshot_without_a_range_read_refuses_scan`.
#[test]
fn scan_reads_one_records_rows_newest_first_inside_its_namespace() {
    use nv_stx_metadata::authority::{ScopedRange, SupersedingEnvelopeKey};
    use nv_stx_metadata::records::record_directory::SupersedingEnvelope;
    let key = |record: u8, v: u64| SupersedingEnvelopeKey {
        record: RecordId::from_bytes([record; 16]).unwrap(),
        key_id: [0x0D; 16],
        key_version: v,
    };
    // KeyRef v1: key ID at 72..88, version big-endian at 88..96 (R9 against the key)
    let body = |v: u64, mark: u8| {
        let mut key_ref = vec![0x11u8; 96];
        key_ref[72..88].copy_from_slice(&[0x0D; 16]);
        key_ref[88..96].copy_from_slice(&v.to_be_bytes());
        SupersedingEnvelope {
            key_context: vec![0x4B; 40],
            wrapped_dek_value: vec![mark; 72],
            key_ref,
            commit_ts: 9,
            at_ms: 1,
        }
    };
    let src = Source::default();
    let (a, b) = (scope(1, 2), scope(1, 3));
    src.0.commit(vec![
        row(&a, &key(0x31, 2), &body(2, 0xA2)),
        row(&a, &key(0x31, 3), &body(3, 0xA3)),
        row(&a, &key(0x32, 4), &body(4, 0xB4)),
        row(&b, &key(0x31, 5), &body(5, 0xC5)),
    ]);
    let mut snap = block_on(open(&src, &a, None)).unwrap();
    src.0.commit(vec![row(&a, &key(0x31, 6), &body(6, 0xA6))]);
    let record = RecordId::from_bytes([0x31; 16]).unwrap();
    let range = ScopedRange::<SupersedingEnvelope>::of_record(&record);
    let all = block_on(snap.scan(&range, 16)).unwrap();
    let got: Vec<(u64, u8)> = all
        .iter()
        .map(|(k, v)| (k.key_version, v.record.wrapped_dek_value[0]))
        .collect();
    assert_eq!(
        got,
        vec![(3, 0xA3), (2, 0xA2)],
        "this record, this namespace, this snapshot"
    );
    // the GET's read: limit 1 is the newest row
    let newest = block_on(snap.scan(&range, 1)).unwrap();
    assert_eq!(newest.len(), 1);
    assert_eq!(newest[0].0, key(0x31, 3));
    // PRESERVE (paired control): namespace B's own snapshot reads its row of the same record
    let mut snap_b = block_on(open(&src, &b, None)).unwrap();
    let theirs = block_on(snap_b.scan(&range, 16)).unwrap();
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].0, key(0x31, 5));
}

// (S4.3 PR-C C1) the RetireCensus snapshot's census reads, over this module's store and fixtures
#[path = "read_snapshot_census_tests.rs"]
mod census;
