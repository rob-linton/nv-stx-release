//! SEAM-03 §3.7a (0.10) publication-path subset, unit half (D36 WP-D0-14 S1c).
//!
//! - T1 scope isolation, both halves: two namespaces with the same bucket and key get disjoint keys, each decoding to
//!   its own header (INV-MD-02, -04); a non-`ObjectIo` purpose is refused (`MD_SCOPE_VIOLATION`). `from_verified`
//!   maps a kernel-minted `RequestContext` field for field onto the `from_parts` tested here; the minted-context half
//!   runs in the kernel's tests, the only crate that may mint (SEAM-01 `[mint]`).
//! - T2 typed keys: each `RecordKey` validates and equals S1a's `publication_keys` for the same target.
//! - T3 `Record` impls: family and `schema_id` agree with the generated registry; bodies round-trip through the trait,
//!   a rule break is refused, a newer `schema_version` is `MD_SCHEMA_TOO_NEW`.
//! - T4 the trait is usable for the publication sequence: a TEST-ONLY in-memory transaction (never integration
//!   evidence, INV-MD-46; CP-019 is the implementation, slice S2-min) runs begin, guard, get_for_update, put ×4,
//!   commit with the marker, then resolve; a concurrent second publisher conflicts (`MD_CONFLICT`).
//! - CT-MD-66 unit half (SEAM-03 0.24 §3.7b): the read snapshot through the same TEST-ONLY double, now with MVCC
//!   history: one snapshot serves a GET's read set at one timestamp and the store opens it once; a later commit is
//!   invisible to it; `at` pins a timestamp; a key outside the scope or family is refused with no store read (a
//!   crate-internal rogue `SnapshotRecord`, with its paired control); another namespace's record is concealed; `at = 0`,
//!   an expired deadline and `Id` selectors are refused before any read; a store failure is never `Ok(None)`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use super::*;
use crate::families::validate_key;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use nv_stx_errors::ErrorCode;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId};
use nv_stx_types::principal::{AuthorityScope, CredentialRef, PrincipalHome, PrincipalKind};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Test IDs from one repeated byte (every generated ID type has its own `from_bytes`).
trait TestId: Sized {
    fn of(b: [u8; 16]) -> Self;
}
macro_rules! test_id {
    ($($t:ty),*) => {$(impl TestId for $t {
        fn of(b: [u8; 16]) -> Self {
            <$t>::from_bytes(b).unwrap()
        }
    })*};
}
test_id!(
    TenantId,
    NamespaceId,
    BucketId,
    InternalGenerationId,
    CommitId,
    PrincipalId,
    CredentialId,
    ClusterId,
    ManifestId,
    RecordId,
    UploadId,
    OutboxEventId
);

fn id<T: TestId>(b: u8) -> T {
    T::of([b; 16])
}

fn principal() -> PrincipalContext {
    PrincipalContext {
        principal: id::<PrincipalId>(6),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(id(1)),
        credential: CredentialRef {
            id: id::<CredentialId>(7),
            generation: nv_stx_types::generation::CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(id::<ClusterId>(18)),
    }
}

fn scope(ns: u8, purpose: ScopePurpose) -> Result<MetadataScope, MdError> {
    MetadataScope::from_parts(
        ScopeParts {
            tenant: id(1),
            namespace: id(ns),
            principal: Some(principal()),
            policy_generation: PolicyGeneration::new(4).unwrap(),
            namespace_epoch: NamespaceEpoch::new(2).unwrap(),
            deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        },
        purpose,
    )
}

fn code(e: &MdError) -> ErrorCode {
    e.code()
}

fn okey(b: &[u8]) -> ObjectKey {
    ObjectKey::from_wire_bytes(b).unwrap()
}

#[test]
fn t1_scope_isolation_both_halves() {
    let a = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let b = scope(0x2B, ScopePurpose::ObjectIo).unwrap();
    assert_eq!(a.purpose(), ScopePurpose::ObjectIo);
    assert_eq!(a.authority(), AuthorityKind::Kernel);
    assert_eq!(a.domain(), DomainClass::Namespace);
    let k = ObjectHeadKey {
        bucket: id(0x30),
        key: okey(b"photos/a.jpg"),
    };
    let (ka, kb) = (k.encode(&a).unwrap(), k.encode(&b).unwrap());
    // PRESERVE: the same target under the same scope is the same key; it carries the scope's namespace
    assert_eq!(ka, k.encode(&a).unwrap());
    assert_eq!(validate_key(&ka).unwrap().0.namespace, Some([0x2A; 16]));
    // DENY: another namespace never shares a key, and decodes to its own namespace (INV-MD-04)
    assert_ne!(ka, kb);
    assert_eq!(validate_key(&kb).unwrap().0.namespace, Some([0x2B; 16]));
    // every purpose but ObjectIo is deferred and refused
    for p in [
        ScopePurpose::LbAdapter,
        ScopePurpose::Catalog,
        ScopePurpose::Management,
        ScopePurpose::BackupRead,
        ScopePurpose::Export,
        ScopePurpose::Restore,
        ScopePurpose::GcPlanning,
        ScopePurpose::MeteringReconcile,
        ScopePurpose::BucketAdmin,
    ] {
        assert_eq!(code(&scope(0x2A, p).unwrap_err()), md::MD_SCOPE_VIOLATION);
    }
}

#[test]
fn t2b_policy_state_keys_follow_the_registry() {
    // The ReadPolicyState read-set keys (SEAM-03 0.16), spelled out byte for byte from §3.4.4 and validated against
    // the generated registry (an independent reading of the same table)
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let (bucket, cred) = (id::<BucketId>(0x30), id::<CredentialId>(0x43));
    let mut head = vec![0x01, 0x30];
    head.extend_from_slice(&[1; 16]);
    head.extend_from_slice(&[0x2A; 16]);
    let with = |family: u8, tail: &[u8]| {
        let mut k = head.clone();
        k.push(family);
        k.extend_from_slice(tail);
        k
    };
    let name = BucketNameKey {
        name: b"a\x00b".to_vec(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(name, with(0x02, b"a\x00\xffb\x00\x01"));
    assert_eq!(validate_key(&name).unwrap().1.name, "BucketNameCatalog");
    let record = BucketRecordKey { bucket }.encode(&s).unwrap();
    assert_eq!(record, with(0x03, &[0x30; 16]));
    assert_eq!(validate_key(&record).unwrap().1.name, "BucketRecord");
    let doc = BucketPolicyDocumentKey { bucket }.encode(&s).unwrap();
    let mut tail = vec![0x02];
    tail.extend_from_slice(&[0x30; 16]);
    tail.push(0x01);
    assert_eq!(doc, with(0x06, &tail));
    assert_eq!(validate_key(&doc).unwrap().1.name, "PolicyDocument");
    let by_id = S3CredentialByIdKey { credential: cred }.encode(&s).unwrap();
    assert_eq!(by_id, with(0x45, &[0x43; 16]));
    assert_eq!(validate_key(&by_id).unwrap().1.name, "S3CredentialById");
    // Slice 1 of SEAM-21: a bucket's limits document, BucketConfigDocument 0x0A, (bucket_id, config_kind 0x0100 big-endian)
    let limits = crate::authority::BucketLimitsKey { bucket }
        .encode(&s)
        .unwrap();
    let mut tail = vec![0x30; 16];
    tail.extend_from_slice(&[0x01, 0x00]);
    assert_eq!(limits, with(0x0A, &tail));
    assert_eq!(
        validate_key(&limits).unwrap().1.name,
        "BucketConfigDocument"
    );
    // Slice 2 of SEAM-21: a bucket's quota reservation (0x60) and its shard (0x61), scope_kind 0x04 Bucket
    let reservation = nv_stx_types::id::ReservationId::from_bytes([0x51; 16]).unwrap();
    let r = crate::authority::QuotaReservationKey::bucket(bucket, reservation)
        .encode(&s)
        .unwrap();
    let mut tail = vec![0x04];
    tail.extend_from_slice(&[0x30; 16]);
    tail.extend_from_slice(&[0x51; 16]);
    assert_eq!(r, with(0x60, &tail));
    assert_eq!(validate_key(&r).unwrap().1.name, "QuotaReservation");
    let sh = crate::authority::UsageCounterShardKey::bucket(bucket, 0x0004, 0)
        .encode(&s)
        .unwrap();
    let mut tail = vec![0x04];
    tail.extend_from_slice(&[0x30; 16]);
    tail.extend_from_slice(&[0x00, 0x04, 0x00, 0x00]);
    assert_eq!(sh, with(0x61, &tail));
    assert_eq!(validate_key(&sh).unwrap().1.name, "UsageCounterShard");
    // (S4.19 T3) a namespace grant's shard keys scope_kind 0x03 and the namespace's own ID; the bucket shard's bytes
    // above are the pre-change literal, unchanged
    let ns_shard = crate::authority::UsageCounterShardKey::namespace(
        nv_stx_types::id::NamespaceId::from_bytes([0x6E; 16]).unwrap(),
        0x0004,
        1,
    )
    .encode(&s)
    .unwrap();
    let mut tail = vec![0x03];
    tail.extend_from_slice(&[0x6E; 16]);
    tail.extend_from_slice(&[0x00, 0x04, 0x00, 0x01]);
    assert_eq!(ns_shard, with(0x61, &tail));
    assert_eq!(validate_key(&ns_shard).unwrap().1.name, "UsageCounterShard");
    // (S4.19 PR-A) a bucket's shards are one range, `0x04 ‖ bucket_id`, and each key reads back as its tuple
    {
        use crate::records::quota::UsageCounterShard;
        let range = ScopedRange::<UsageCounterShard>::bucket_shards(&bucket)
            .bounds(&s)
            .unwrap();
        let mut prefix = vec![0x04];
        prefix.extend_from_slice(&[0x30; 16]);
        assert_eq!(range.start, with(0x61, &prefix));
        assert!(range.start <= sh && sh < range.end);
        let s7 = UsageCounterShardKey::bucket(bucket, 0x0004, 7);
        let k7 = s7.encode(&s).unwrap();
        assert!(k7 < range.end);
        assert_eq!(UsageCounterShardKey::decode_under(&s, &k7).unwrap(), s7);
        let other = UsageCounterShardKey::bucket(id::<BucketId>(0x31), 0x0004, 0)
            .encode(&s)
            .unwrap();
        assert!(other >= range.end, "another bucket's shard lies outside");
        // (merge of S4.19 T3 with PR-A) a namespace grant's shard lies outside every bucket's range and reads back as
        // its own namespace-scope tuple
        assert!(ns_shard < range.start || ns_shard >= range.end);
        assert_eq!(
            UsageCounterShardKey::decode_under(&s, &ns_shard).unwrap(),
            crate::authority::UsageCounterShardKey::namespace(
                nv_stx_types::id::NamespaceId::from_bytes([0x6E; 16]).unwrap(),
                0x0004,
                1,
            )
        );
    }
    // R14's name bound holds for the key: an empty or 64-byte name never forms a key
    for bad in [Vec::new(), vec![b'n'; 64]] {
        assert!(BucketNameKey { name: bad }.encode(&s).is_err());
    }
    assert!(
        BucketNameKey {
            name: vec![b'n'; 63]
        }
        .encode(&s)
        .is_ok()
    );
    // the name is customer data: Debug shows its length only
    let k = BucketNameKey {
        name: b"secret-bucket".to_vec(),
    };
    let d = format!("{k:?}");
    assert!(!d.contains("secret") && d.contains("name_len: 13"), "{d}");
    // a scope of another namespace builds another key (INV-MD-02: the namespace comes from the scope only)
    let other = scope(0x2B, ScopePurpose::ObjectIo).unwrap();
    assert_ne!(BucketRecordKey { bucket }.encode(&other).unwrap(), record);
}

#[test]
fn t2c_encode_in_equals_encode_under_a_scope_of_that_namespace() {
    // The LB adapter's keys (`encode_in`; SEAM-03 0.17, OD-MD-30) are byte-identical to the scoped ones, and another
    // namespace gives other bytes
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let ns = NamespaceScope {
        tenant: id(1),
        namespace: id(0x2A),
    };
    let other = NamespaceScope {
        tenant: id(1),
        namespace: id(0x2B),
    };
    let (bucket, cred) = (id::<BucketId>(0x30), id::<CredentialId>(0x43));
    fn both<K: NamespaceKey>(
        k: &K,
        s: &MetadataScope,
        ns: &NamespaceScope,
        other: &NamespaceScope,
    ) {
        let a = k.encode(s).unwrap();
        assert_eq!(k.encode_in(ns).unwrap(), a);
        assert_ne!(k.encode_in(other).unwrap(), a);
        validate_key(&a).unwrap();
    }
    both(
        &PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 15,
        },
        &s,
        &ns,
        &other,
    );
    both(
        &PolicyStripeKey {
            scope: StripeScope::Bucket(bucket),
            stripe: 0,
        },
        &s,
        &ns,
        &other,
    );
    both(
        &BucketNameKey {
            name: b"photos".to_vec(),
        },
        &s,
        &ns,
        &other,
    );
    both(&BucketRecordKey { bucket }, &s, &ns, &other);
    both(&BucketPolicyDocumentKey { bucket }, &s, &ns, &other);
    both(&S3CredentialByIdKey { credential: cred }, &s, &ns, &other);
    // the ResolveRead read set (SEAM-03 0.22, §3.16 skeleton item (f))
    let (key, generation) = (okey(b"photos/a.jpg"), id::<InternalGenerationId>(0x77));
    both(
        &ObjectHeadKey {
            bucket,
            key: key.clone(),
        },
        &s,
        &ns,
        &other,
    );
    both(
        &ObjectVersionKey {
            bucket,
            key: key.clone(),
            generation,
        },
        &s,
        &ns,
        &other,
    );
    both(
        &VersionReleaseRowKey {
            bucket,
            key: key.clone(),
            generation,
        },
        &s,
        &ns,
        &other,
    );
    both(
        &ManifestPageKey {
            bucket,
            key: key.clone(),
            manifest: id(0x5C),
            page: 0,
        },
        &s,
        &ns,
        &other,
    );
    both(
        &RecordDirectoryKey {
            bucket,
            key,
            record: id(0x5D),
        },
        &s,
        &ns,
        &other,
    );
    both(&RecordOwnerKey { record: id(0x5D) }, &s, &ns, &other);
    // the same refusals on both paths
    let bad = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: STRIPES,
    };
    assert!(bad.encode(&s).is_err() && bad.encode_in(&ns).is_err());
    let long = BucketNameKey {
        name: vec![b'n'; 64],
    };
    assert!(long.encode(&s).is_err() && long.encode_in(&ns).is_err());
}

#[test]
fn t2_typed_keys_equal_the_s1a_codec() {
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let (bucket, gen_) = (id::<BucketId>(0x30), id::<InternalGenerationId>(0x31));
    let key = okey(b"a\x00b/c.bin");
    let want = publication_keys(
        &PublicationTarget {
            tenant: &[1; 16],
            namespace: &[0x2A; 16],
            bucket: bucket.as_bytes(),
            key: key.as_bytes(),
            generation: gen_.as_bytes(),
            version_seq: 9,
        },
        5,
    )
    .unwrap();
    let got = [
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 5,
        }
        .encode(&s)
        .unwrap(),
        PolicyStripeKey {
            scope: StripeScope::Bucket(bucket),
            stripe: 5,
        }
        .encode(&s)
        .unwrap(),
        ObjectHeadKey {
            bucket,
            key: key.clone(),
        }
        .encode(&s)
        .unwrap(),
        ObjectVersionKey {
            bucket,
            key: key.clone(),
            generation: gen_,
        }
        .encode(&s)
        .unwrap(),
        ObjectVersionOrderKey {
            bucket,
            key: key.clone(),
            version_seq: 9,
        }
        .encode(&s)
        .unwrap(),
        VersionReleaseRowKey {
            bucket,
            key: key.clone(),
            generation: gen_,
        }
        .encode(&s)
        .unwrap(),
    ];
    let w = [
        &want.policy_stripe_ns,
        &want.policy_stripe_bucket,
        &want.head,
        &want.version,
        &want.order,
        &want.release_row,
    ];
    for (g, w) in got.iter().zip(w) {
        assert_eq!(g, w);
        validate_key(g).unwrap();
    }
    // D37 K1: a standalone marker keeps `0x16 commit_id`; an object marker is in the object's group
    let m = PublicationMarkerKey::Standalone { commit: id(0x33) }
        .encode(&s)
        .unwrap();
    assert_eq!(validate_key(&m).unwrap().1.name, "PublicationMarker");
    let m = PublicationMarkerKey::Object {
        bucket: id(0x30),
        key: okey(b"k"),
        commit: id(0x33),
    }
    .encode(&s)
    .unwrap();
    let (kh, f) = validate_key(&m).unwrap();
    assert_eq!(
        (f.name, kh.record_family),
        ("ObjectGroup", FAMILY_PUBLICATION_MARKER)
    );
    // a stripe outside 0..S is refused
    assert!(
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: STRIPES
        }
        .encode(&s)
        .is_err()
    );
}

fn release_row() -> VersionReleaseRow {
    VersionReleaseRow {
        release_state: 1,
        required_receipts: vec![],
        binding_set_generation: 1,
        changed_at_ns: 1,
    }
}

#[test]
fn t3_records_agree_with_the_registry_and_refuse_bad_bodies() {
    let text = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/records/md/key-layout.v1.toml"),
    )
    .unwrap();
    let v: toml::Table = text.parse().unwrap();
    let registry = |tag: u8| -> u16 {
        let f = v["family"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_table().unwrap())
            .find(|t| {
                t["domain"].as_str() == Some("namespace")
                    && t["tag"].as_integer() == Some(i64::from(tag))
            })
            .unwrap();
        u16::try_from(
            f["schemas"].as_array().unwrap()[0].as_table().unwrap()["id"]
                .as_integer()
                .unwrap(),
        )
        .unwrap()
    };
    // the Record constants (Body has its own SCHEMA_ID; both must agree with the registry)
    assert_eq!(
        registry(<ObjectHead as Record>::FAMILY),
        <ObjectHead as Record>::SCHEMA_ID
    );
    assert_eq!(
        registry(<ObjectVersion as Record>::FAMILY),
        <ObjectVersion as Record>::SCHEMA_ID
    );
    assert_eq!(
        registry(<ObjectVersionOrder as Record>::FAMILY),
        <ObjectVersionOrder as Record>::SCHEMA_ID
    );
    assert_eq!(
        registry(<PublicationMarker as Record>::FAMILY),
        <PublicationMarker as Record>::SCHEMA_ID
    );
    assert_eq!(
        registry(<PolicyStripe as Record>::FAMILY),
        <PolicyStripe as Record>::SCHEMA_ID
    );
    assert_eq!(
        registry(<VersionReleaseRow as Record>::FAMILY),
        <VersionReleaseRow as Record>::SCHEMA_ID
    );
    // PRESERVE: a valid body round-trips through the trait
    let mut out = Vec::new();
    release_row().encode_body(&mut out).unwrap();
    assert_eq!(
        VersionReleaseRow::decode_body(&out, 1).unwrap(),
        release_row()
    );
    // DENY: a rule break is refused on encode and on decode; a newer schema is MD_SCHEMA_TOO_NEW
    let bad = PolicyStripe {
        policy_generation: 0,
    };
    assert_eq!(
        code(&bad.encode_body(&mut Vec::new()).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(
        code(&VersionReleaseRow::decode_body(&out, 2).unwrap_err()),
        md::MD_SCHEMA_TOO_NEW
    );
    assert_eq!(
        code(&VersionReleaseRow::decode_body(&[0x08, 0x00], 1).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
}

// ---- T4: a TEST-ONLY in-memory transaction, to prove the trait shape is usable (not a broker, not evidence) ----

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// key bytes -> (record_revision, body bytes)
type Rows = BTreeMap<Vec<u8>, (u64, Vec<u8>)>;

#[derive(Default)]
struct Mem {
    rows: Mutex<Rows>,
    ts: Mutex<u64>,
    /// §3.7b (0.24): the committed state after each commit, by commit timestamp, so a read snapshot sees exactly the
    /// commits at or below its `read_ts` (the MVCC a TiKV snapshot gives).
    history: Mutex<BTreeMap<u64, Rows>>,
    /// Read snapshots opened, and store reads made through them (the "one snapshot per GET" and "no read" oracles).
    snapshots: AtomicUsize,
    snap_reads: AtomicUsize,
    /// When set, a snapshot read fails as the store would (`MD_QUORUM_UNAVAILABLE`).
    fail_reads: AtomicBool,
}

/// §3.7b: a TEST-ONLY read snapshot over [`Mem`]: a copy of the committed state at `ts`.
struct MemSnap<'a> {
    mem: &'a Mem,
    scope: MetadataScope,
    ts: u64,
    rows: Rows,
}

impl ReadSnapshot for MemSnap<'_> {
    fn scope(&self) -> &MetadataScope {
        &self.scope
    }
    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        // the double's commit counter starts at 0 (nothing committed); its store version is that counter + 1
        core::num::NonZeroU64::MIN.saturating_add(self.ts)
    }
    fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        let r = (|| {
            // the key comes only from snapshot_key, as every implementor's must (§3.7b)
            let key = snapshot_key::<R>(&self.scope, k, Instant::now())?;
            self.mem.snap_reads.fetch_add(1, Ordering::SeqCst);
            if self.mem.fail_reads.load(Ordering::SeqCst) {
                return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
            }
            self.rows
                .get(&key)
                .map(|(revision, body)| {
                    Ok(Versioned {
                        record: R::decode_body(body, R::SCHEMA_VERSION)?,
                        revision: *revision,
                    })
                })
                .transpose()
        })();
        async move { r }
    }
}

struct MemTxn<'a> {
    mem: &'a Mem,
    scope: MetadataScope,
    start: u64,
    reads: Vec<(Vec<u8>, Option<u64>)>,
    writes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// S6.25 (F) D3: the purpose's family gate, asked before every typed operation, as CP-019's is.
    gate: crate::scope_gate::ScopeGate,
}

impl MetadataAuthority for Mem {
    type Txn<'a> = MemTxn<'a>;
    type Snapshot<'a> = MemSnap<'a>;
    fn read_snapshot(
        &self,
        scope: &MetadataScope,
        at: Option<ReadTs>,
    ) -> impl Future<Output = Result<MemSnap<'_>, MdError>> + Send {
        let r = crate::scope_gate::refuse_grant_scope(scope)
            .and_then(|()| snapshot_scope(scope, at, Instant::now()))
            .map(|kept| {
                self.snapshots.fetch_add(1, Ordering::SeqCst);
                // one timestamp per snapshot: the given one (store version - 1), or the current one taken once here
                let ts = at.map_or_else(
                    || *self.ts.lock().unwrap(),
                    |t| t.store_version().saturating_sub(1),
                );
                let rows = self
                    .history
                    .lock()
                    .unwrap()
                    .range(..=ts)
                    .next_back()
                    .map(|(_, r)| r.clone())
                    .unwrap_or_default();
                MemSnap {
                    mem: self,
                    scope: kept,
                    ts,
                    rows,
                }
            });
        async move { r }
    }
    fn begin(
        &self,
        scope: &MetadataScope,
        opts: TxnOptions,
    ) -> impl Future<Output = Result<MemTxn<'_>, MdError>> + Send {
        let r = opts.check().and_then(|()| {
            let start = *self.ts.lock().unwrap();
            Ok(MemTxn {
                mem: self,
                scope: scope.clone(),
                start,
                reads: vec![],
                writes: vec![],
                gate: crate::scope_gate::ScopeGate::new(scope)?,
            })
        });
        async move { r }
    }
    fn resolve(
        &self,
        scope: &MetadataScope,
        sel: &ObjectSelector,
    ) -> impl Future<Output = Result<VersionRecordView, MdError>> + Send {
        let r = (|| {
            crate::scope_gate::refuse_grant_scope(scope)?;
            assert_eq!(
                sel.version,
                PublicVersionSelector::Current,
                "the test resolves the current version only"
            );
            let rows = self.rows.lock().unwrap();
            let hk = ObjectHeadKey {
                bucket: sel.bucket,
                key: sel.key.clone(),
            }
            .encode(scope)?;
            let (_, hb) = rows
                .get(&hk)
                .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
            let head = ObjectHead::decode_body(hb, 1)?;
            let generation = <[u8; 16]>::try_from(head.current.as_slice()).unwrap();
            let vk = ObjectVersionKey {
                bucket: sel.bucket,
                key: sel.key.clone(),
                generation: InternalGenerationId::from_bytes(generation).unwrap(),
            }
            .encode(scope)?;
            let v = ObjectVersion::decode_body(&rows.get(&vk).unwrap().1, 1)?;
            Ok(VersionRecordView {
                bucket_id: sel.bucket,
                key: sel.key.clone(),
                generation,
                version_seq: v.version_seq,
                public_version: PublicVersionKind::try_from(v.public_version).unwrap(),
                kind: VersionKind::Object,
                payload_sha256: v.payload_digest(),
                etag: Some(v.etag.clone()),
                content_type: Some(v.content_type.clone()),
                committed_at_ns: Some(v.committed_at_ns),
                user_metadata: metadata_pairs(VersionKind::Object, &v.user_metadata),
                inline_payload: None,
                lineage: v.lineage(),
                manifest_root: v.manifest_root,
                logical_length: Some(v.logical_length),
                owner_tenant: scope.tenant_id().unwrap(),
                owner_namespace: scope.namespace_id().unwrap(),
            })
        })();
        async move { r }
    }
}

impl MemTxn<'_> {
    fn read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        let key = k.encode(&self.scope)?;
        // SEAM-03 INV-MD-02: S6.25 (F) D3, the purpose's family gate, before the store is asked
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
        self.writes.push((key, Some(body)));
        Ok(())
    }
}

impl GuardedTxn for MemTxn<'_> {
    fn start_ts(&self) -> u64 {
        self.start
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
            // SEAM-03 INV-MD-02: S6.25 (F) D3, the purpose's family gate, before the store is asked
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
    /// (S4.9 slice 1) As CP-019: the record's own RecordPin `0x23` prefix over the committed rows (this double's latest
    /// state), bounded by the trait's limit rule.
    fn record_pins_locked(
        &mut self,
        record: RecordId,
        limit: u32,
    ) -> impl Future<Output = Result<ScanRows<crate::records::record_directory::RecordPin>, MdError>>
    + Send {
        use crate::records::record_directory::RecordPin;
        let got = (|| {
            check_record_pin_limit(limit)?;
            let r = record_pin_range(&self.scope, record)?;
            let rows = self.mem.rows.lock().unwrap();
            rows.range(r.start..r.end)
                .take(usize::try_from(limit).unwrap())
                .map(|(k, (revision, body))| {
                    Ok((
                        RecordPinKey::decode_under(&self.scope, k)?,
                        Versioned {
                            record: RecordPin::decode_body(body, RecordPin::SCHEMA_VERSION)?,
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
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.delete::<R>(&key)?;
        self.writes.push((key, None));
        Ok(())
    }
    fn guard(&mut self, g: Guard) -> impl Future<Output = Result<(), MdError>> + Send {
        let r = match g {
            _ if self.gate.restricted() => self.gate.unchecked(),
            Guard::NamespaceEpoch { expected } if expected == self.scope.namespace_epoch() => {
                Ok(())
            }
            Guard::NamespaceEpoch { .. } => Err(conflict()),
            _ => Ok(()),
        };
        async move { r }
    }
    fn get_fenced<R: Record>(
        &mut self,
        k: &R::Key,
        expected: NamespaceEpoch,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        // as `guard`'s NamespaceEpoch arm, then `get`
        let r = if let Err(e) = self.gate.unchecked() {
            Err(e)
        } else if expected == self.scope.namespace_epoch() {
            self.read(k)
        } else {
            Err(conflict())
        };
        async move { r }
    }
    fn commit(
        self,
        marker: Option<MarkerPut>,
    ) -> impl Future<Output = Result<CommitOutcome, MdError>> + Send {
        let r = (|| {
            if let Some(m) = &marker {
                self.gate.marker(m)?;
            }
            // as CP-019's commit: the purpose's commit-time check, marker or not
            self.gate.at_commit()?;
            let mut rows = self.mem.rows.lock().unwrap();
            // every read (and expected revision) must still hold: otherwise another writer won (MD_CONFLICT)
            for (k, rev) in &self.reads {
                if rows.get(k).map(|(r, _)| *r) != *rev {
                    return Err(conflict());
                }
            }
            let mut ts = self.mem.ts.lock().unwrap();
            *ts += 1;
            let mut writes = self.writes;
            if let Some(m) = marker {
                let mut body = Vec::new();
                m.body().encode_body(&mut body)?;
                writes.push((m.key().encode(&self.scope)?, Some(body)));
            }
            for (k, v) in writes {
                match v {
                    Some(b) => {
                        let rev = rows.get(&k).map_or(1, |(r, _)| r + 1);
                        rows.insert(k, (rev, b));
                    }
                    None => {
                        rows.remove(&k);
                    }
                }
            }
            self.mem.history.lock().unwrap().insert(*ts, rows.clone());
            Ok(CommitOutcome::Committed { commit_ts: *ts })
        })();
        async move { r }
    }
    async fn rollback(self) -> Result<(), MdError> {
        Ok(())
    }
}

fn version(gen_: &InternalGenerationId, seq: u64) -> ObjectVersion {
    ObjectVersion {
        generation: gen_.as_bytes().to_vec(),
        version_seq: seq,
        public_version: 2,
        kind: 1,
        commit_id: vec![0x33; 16],
        committed_at_ns: 1,
        logical_length: 5,
        etag: b"\"e\"".to_vec(),
        checksums: vec![],
        content_type: vec![],
        system_metadata: vec![],
        user_metadata: vec![],
        manifest_root: Some(ManifestRootRef {
            manifest_id: vec![0x34; 16],
            page_count: 1,
            root_digest: vec![0x35; 32],
            page_format_version: 1,
        }),
        representation: Some(bodies::Representation {
            encryption_profile: vec![0x36; 16],
            pipeline_digest_alg: 1,
            pipeline_digest: vec![0x37; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        pipeline_generation: 0,
        placement_generation: 0,
        binding_set_generation: 0,
        owner_principal: vec![6; 16],
        payload_sha256: vec![], // R19 (0.24): absent, no whole-object digest recorded
        inline_payload: vec![], // B4: absent, the bytes are in records
        upload_id: vec![],      // q87 MP2: absent, not a Complete's version
        lineage_ref: vec![],    // S3.5 slice 2: absent, an ordinary version
        provider_attachment: vec![], // R5 (0.20): absent, no versioning/lock provider bound
    }
}

fn publish(
    mem: &Mem,
    s: &MetadataScope,
    gen_: InternalGenerationId,
    commit: u8,
) -> Result<CommitOutcome, MdError> {
    publish_with(mem, s, gen_, commit, None)
}

/// [`publish`], with the version's R19 `payload_sha256` set to `digest`.
fn publish_with(
    mem: &Mem,
    s: &MetadataScope,
    gen_: InternalGenerationId,
    commit: u8,
    digest: Option<[u8; 32]>,
) -> Result<CommitOutcome, MdError> {
    block_on(async {
        let mut t = mem.begin(s, TxnOptions::publication(s.deadline())).await?;
        t.guard(Guard::NamespaceEpoch {
            expected: s.namespace_epoch(),
        })
        .await?;
        let (bucket, key) = (id::<BucketId>(0x30), okey(b"k"));
        let hk = ObjectHeadKey {
            bucket,
            key: key.clone(),
        };
        let head: Option<Versioned<ObjectHead>> = t.get_for_update(&hk).await?;
        let seq = head.as_ref().map_or(1, |h| h.record.last_version_seq + 1);
        t.put(
            &ObjectVersionKey {
                bucket,
                key: key.clone(),
                generation: gen_,
            },
            &ObjectVersion {
                payload_sha256: digest.map(|d| d.to_vec()).unwrap_or_default(),
                ..version(&gen_, seq)
            },
        )?;
        t.put(
            &ObjectVersionOrderKey {
                bucket,
                key: key.clone(),
                version_seq: seq,
            },
            &ObjectVersionOrder {
                generation: gen_.as_bytes().to_vec(),
                kind: 1,
            },
        )?;
        t.put(
            &VersionReleaseRowKey {
                bucket,
                key: key.clone(),
                generation: gen_,
            },
            &release_row(),
        )?;
        t.put(
            &hk,
            &ObjectHead {
                current: gen_.as_bytes().to_vec(),
                current_kind: 1,
                last_version_seq: seq,
                null_version: vec![],
                manifest_root: version(&gen_, seq).manifest_root,
                summary: Some(bodies::HeadSummary {
                    logical_length: 5,
                    etag: vec![],
                    last_modified_ns: 1,
                    storage_class: 0,
                    tso_ordered: false,
                }),
                head_revision: head.map_or(1, |h| h.revision + 1),
                last_commit_id: vec![commit; 16],
                payload_inline: false,
                cleared_at_tso: 0,
            },
        )?;
        t.commit(Some(
            MarkerPut::object(PublicationMarker {
                commit_id: vec![commit; 16],
                outcome: 1,
                bucket_id: bucket.as_bytes().to_vec(),
                key: b"k".to_vec(),
                generation: gen_.as_bytes().to_vec(),
                expires_after_ns: 1,
            })
            .unwrap(),
        ))
        .await
    })
}

#[test]
fn t4_publication_sequence_and_conflict_through_the_traits() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let g1 = id::<InternalGenerationId>(0x41);
    // PRESERVE: one publication commits and resolves to its generation
    assert_eq!(
        publish(&mem, &s, g1, 0x51).unwrap(),
        CommitOutcome::Committed { commit_ts: 1 }
    );
    let view = block_on(mem.resolve(
        &s,
        &ObjectSelector {
            bucket: id(0x30),
            key: okey(b"k"),
            version: PublicVersionSelector::Current,
        },
    ))
    .unwrap();
    assert_eq!(view.generation, *g1.as_bytes());
    assert_eq!(view.version_seq, 1);
    assert_eq!(view.owner_namespace, s.namespace_id().unwrap());
    // DENY: two publishers read the same head; the second to commit conflicts (MD_CONFLICT), never both win
    let g2 = id::<InternalGenerationId>(0x42);
    let g3 = id::<InternalGenerationId>(0x43);
    let mut a = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    let mut b = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    let hk = ObjectHeadKey {
        bucket: id(0x30),
        key: okey(b"k"),
    };
    let _: Option<Versioned<ObjectHead>> = block_on(a.get_for_update(&hk)).unwrap();
    let _: Option<Versioned<ObjectHead>> = block_on(b.get_for_update(&hk)).unwrap();
    a.put(
        &ObjectVersionOrderKey {
            bucket: id(0x30),
            key: okey(b"k"),
            version_seq: 2,
        },
        &ObjectVersionOrder {
            generation: g2.as_bytes().to_vec(),
            kind: 1,
        },
    )
    .unwrap();
    a.put(
        &hk,
        &ObjectHead {
            current: g2.as_bytes().to_vec(),
            current_kind: 2,
            last_version_seq: 2,
            null_version: vec![],
            manifest_root: None,
            summary: Some(bodies::HeadSummary {
                logical_length: 0,
                etag: vec![],
                last_modified_ns: 2,
                storage_class: 0,
                tso_ordered: false,
            }),
            head_revision: 2,
            last_commit_id: vec![0x52; 16],
            payload_inline: false,
            cleared_at_tso: 0,
        },
    )
    .unwrap();
    b.put(
        &ObjectVersionOrderKey {
            bucket: id(0x30),
            key: okey(b"k"),
            version_seq: 2,
        },
        &ObjectVersionOrder {
            generation: g3.as_bytes().to_vec(),
            kind: 1,
        },
    )
    .unwrap();
    assert!(block_on(a.commit(None)).is_ok());
    assert_eq!(
        code(&block_on(b.commit(None)).unwrap_err()),
        md::MD_CONFLICT
    );
    // a stale namespace epoch guard is a conflict too
    let mut c = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    let stale = NamespaceEpoch::new(1).unwrap();
    assert_eq!(
        code(&block_on(c.guard(Guard::NamespaceEpoch { expected: stale })).unwrap_err()),
        md::MD_CONFLICT
    );
    // the ambiguous-commit error carries the CommitId to reconcile (INV-MD-60)
    let e = ambiguous_commit(&id(0x51));
    assert_eq!(code(&e), md::MD_AMBIGUOUS_COMMIT);
    assert!(e.reconcile().is_some());
    // transaction bounds (INV-MD-08)
    let mut big = TxnOptions::publication(s.deadline());
    big.max_mutations = MAX_MUTATIONS + 1;
    assert_eq!(
        code(&block_on(mem.begin(&s, big)).err().unwrap()),
        md::MD_BOUND_EXCEEDED
    );
}

// ---- CT-MD-66 unit half: the §3.7b read snapshot (SEAM-03 0.24), through the TEST-ONLY double above ----

use crate::records::record_directory::{Placement, ProtectionState, RecordRepresentation, ReprTag};

/// The manifest every `version()` names (`0x34..`), and the two records its root page references in these tests.
const MANIFEST: u8 = 0x34;
const RECORDS: [u8; 2] = [0x61, 0x62];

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

fn page_key(page: u32) -> ManifestPageKey {
    ManifestPageKey {
        bucket: BucketId::from_bytes([0x4B; 16]).unwrap(),
        key: okey(b"layout/object"),
        manifest: ManifestId::from_bytes([MANIFEST; 16]).unwrap(),
        page,
    }
}

fn dir_key(record: u8) -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: BucketId::from_bytes([0x4B; 16]).unwrap(),
        key: okey(b"layout/object"),
        record: RecordId::from_bytes([record; 16]).unwrap(),
    }
}

/// Writes the root page (`bytes`) and both directory entries in one committed transaction.
fn put_layout(mem: &Mem, s: &MetadataScope, bytes: &[u8]) {
    block_on(async {
        let mut t = mem
            .begin(s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        t.put(
            &page_key(0),
            &ManifestPageBody::new(bytes.to_vec()).unwrap(),
        )
        .unwrap();
        for r in RECORDS {
            t.put(&dir_key(r), &directory_entry(r)).unwrap();
        }
        t.commit(None).await.unwrap();
    });
}

fn current(bucket: u8, key: &[u8]) -> ObjectSelector {
    ObjectSelector {
        bucket: id(bucket),
        key: okey(key),
        version: PublicVersionSelector::Current,
    }
}

/// What one GET reads, all through `snap`: the version, its release row, the root page and both directory entries.
struct GetReadSet {
    view: VersionRecordView,
    release: Option<VersionReleaseRow>,
    page: Option<Vec<u8>>,
    entries: usize,
}

fn read_get_set<S: ReadSnapshot>(snap: &mut S, sel: &ObjectSelector) -> GetReadSet {
    block_on(async {
        let view = snap.resolve(sel).await.unwrap();
        let generation = InternalGenerationId::from_bytes(view.generation).unwrap();
        let release = snap
            .get::<VersionReleaseRow>(&VersionReleaseRowKey {
                bucket: sel.bucket,
                key: sel.key.clone(),
                generation,
            })
            .await
            .unwrap()
            .map(|v| v.record);
        let page = snap
            .get::<ManifestPageBody>(&page_key(0))
            .await
            .unwrap()
            .map(|v| v.record.as_bytes().to_vec());
        let mut entries = 0;
        for r in RECORDS {
            if let Some(e) = snap.get::<RecordDirectoryEntry>(&dir_key(r)).await.unwrap() {
                assert_eq!(e.record, directory_entry(r));
                entries += 1;
            }
        }
        GetReadSet {
            view,
            release,
            page,
            entries,
        }
    })
}

#[test]
fn ct_md_66_one_snapshot_serves_the_get_read_set_at_one_timestamp() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let (g1, g2) = (
        id::<InternalGenerationId>(0x41),
        id::<InternalGenerationId>(0x42),
    );
    let digest = [0x5D; 32];
    publish_with(&mem, &s, g1, 0x51, Some(digest)).unwrap();
    put_layout(&mem, &s, b"root page of g1");

    // PRESERVE: the whole read set through one snapshot, which the store opened exactly once
    let opened = mem.snapshots.load(Ordering::SeqCst);
    let mut snap = block_on(mem.read_snapshot(&s, None)).unwrap();
    let ts1 = snap.read_ts();
    let set = read_get_set(&mut snap, &current(0x30, b"k"));
    assert_eq!(mem.snapshots.load(Ordering::SeqCst), opened + 1);
    assert_eq!(set.view.generation, *g1.as_bytes());
    assert_eq!(set.view.kind, VersionKind::Object);
    assert_eq!(set.view.payload_sha256, Some(digest));
    assert_eq!(set.view.owner_namespace, s.namespace_id().unwrap());
    assert_eq!(set.release, Some(release_row()));
    assert_eq!(set.page.as_deref(), Some(&b"root page of g1"[..]));
    assert_eq!(set.entries, 2);
    // the head + version (resolve) and four more point reads, every one through that one snapshot
    assert_eq!(snap.read_ts().store_version(), ts1.store_version());

    // a write committed after the snapshot opened: a new current version (no digest) and a new root page
    publish(&mem, &s, g2, 0x52).unwrap();
    put_layout(&mem, &s, b"root page of g2");
    // DENY (isolation in time): the open snapshot still answers with g1's state, all of it
    let again = read_get_set(&mut snap, &current(0x30, b"k"));
    assert_eq!(again.view.generation, *g1.as_bytes());
    assert_eq!(again.page.as_deref(), Some(&b"root page of g1"[..]));
    assert_eq!(snap.read_ts().store_version(), ts1.store_version());
    // PRESERVE: a new snapshot sees the new state, with absence of the digest read as None (R19)
    let mut fresh = block_on(mem.read_snapshot(&s, None)).unwrap();
    assert!(fresh.read_ts().store_version() > ts1.store_version());
    let new = read_get_set(&mut fresh, &current(0x30, b"k"));
    assert_eq!(new.view.generation, *g2.as_bytes());
    assert_eq!(new.view.payload_sha256, None);
    assert_eq!(new.page.as_deref(), Some(&b"root page of g2"[..]));
    // PRESERVE: `at = Some(ts1)` pins the earlier timestamp and takes no new one
    let mut pinned = block_on(mem.read_snapshot(&s, Some(ts1))).unwrap();
    assert_eq!(pinned.read_ts().store_version(), ts1.store_version());
    // the pinned snapshot inherits the first one's hold bound, never a fresh one
    assert!(pinned.scope().deadline() <= ts1.hold_until);
    assert!(ts1.hold_until <= Deadline::after(Instant::now(), MAX_SNAPSHOT_HOLD));
    let old = read_get_set(&mut pinned, &current(0x30, b"k"));
    assert_eq!(old.view.generation, *g1.as_bytes());
    // the older version stays readable by generation through the fresh snapshot, and Null has none here
    let by_gen = block_on(fresh.resolve_generation(id(0x30), &okey(b"k"), g1)).unwrap();
    assert_eq!(by_gen.payload_sha256, Some(digest));
    let null = ObjectSelector {
        version: PublicVersionSelector::Null,
        ..current(0x30, b"k")
    };
    assert_eq!(
        code(&block_on(fresh.resolve(&null)).unwrap_err()),
        nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND
    );
}

/// A test-only snapshot record whose key ignores the scope it is given: the raw-bytes route §3.7b closes. It is
/// sealed in only here, inside the crate; outside the crate it cannot exist (the `SnapshotRecord` compile-fail test).
#[derive(Clone)]
struct RogueHead(ObjectHead);

#[derive(Clone, Debug)]
struct RogueKey {
    namespace: u8,
    family: u8,
}

impl RecordKey for RogueKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        let (t, _) = scope.ns_header()?;
        let mut k = KeyBuf::namespace(t.as_bytes(), &[self.namespace; 16], self.family)?;
        k.id(&[0x30; 16])?.esc(b"k");
        Ok(k.finish()?)
    }
}

impl Record for RogueHead {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_OBJECT_HEAD;
    const SCHEMA_ID: u16 = <ObjectHead as Record>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = <ObjectHead as Record>::SCHEMA_VERSION;
    type Key = RogueKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        self.0.encode_body(out)
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        ObjectHead::decode_body(body, schema_version).map(RogueHead)
    }
}

impl sealed::Sealed for RogueHead {}
impl SnapshotRecord for RogueHead {}

#[test]
fn ct_md_66_a_key_outside_the_snapshot_scope_is_refused_without_a_read() {
    let mem = Mem::default();
    let (a, b) = (
        scope(0x2A, ScopePurpose::ObjectIo).unwrap(),
        scope(0x2B, ScopePurpose::ObjectIo).unwrap(),
    );
    publish(&mem, &a, id(0x41), 0x51).unwrap();
    publish(&mem, &b, id(0x42), 0x52).unwrap();
    let mut snap = block_on(mem.read_snapshot(&a, None)).unwrap();
    let reads = || mem.snap_reads.load(Ordering::SeqCst);

    // DENY: a key built under namespace B, and a key of the wrong family, are refused before the store is asked
    for rogue in [
        RogueKey {
            namespace: 0x2B,
            family: FAMILY_OBJECT_HEAD,
        },
        RogueKey {
            namespace: 0x2A,
            family: FAMILY_OBJECT_VERSION,
        },
    ] {
        let before = reads();
        let e = block_on(snap.get::<RogueHead>(&rogue)).err().unwrap();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "{rogue:?}");
        assert_eq!(reads(), before, "{rogue:?} reached the store");
        assert_eq!(
            code(&snapshot_key::<RogueHead>(&a, &rogue, Instant::now()).unwrap_err()),
            md::MD_SCOPE_VIOLATION
        );
    }
    // PRESERVE (paired control): the same rogue type with A's namespace and the right family reads A's head
    let before = reads();
    let own = RogueKey {
        namespace: 0x2A,
        family: FAMILY_OBJECT_HEAD,
    };
    let got = block_on(snap.get::<RogueHead>(&own)).unwrap().unwrap();
    assert_eq!(
        got.record.0.current,
        id::<InternalGenerationId>(0x41).as_bytes()
    );
    assert_eq!(reads(), before + 1);
    // PRESERVE: snapshot_key gives exactly the typed key's bytes under the scope
    let hk = ObjectHeadKey {
        bucket: id(0x30),
        key: okey(b"k"),
    };
    assert_eq!(
        snapshot_key::<ObjectHead>(&a, &hk, Instant::now()).unwrap(),
        hk.encode(&a).unwrap()
    );

    // DENY: B's record at the same typed key is invisible to A's snapshot (concealed), B's own snapshot sees it
    let same = current(0x30, b"k");
    let view_a = block_on(snap.resolve(&same)).unwrap();
    assert_eq!(
        view_a.generation,
        *id::<InternalGenerationId>(0x41).as_bytes()
    );
    let mut snap_b = block_on(mem.read_snapshot(&b, None)).unwrap();
    let view_b = block_on(snap_b.resolve(&same)).unwrap();
    assert_eq!(
        view_b.generation,
        *id::<InternalGenerationId>(0x42).as_bytes()
    );
    assert_eq!(view_b.owner_namespace, b.namespace_id().unwrap());
    // a version of B, asked for by generation under A, is not found (never B's record)
    assert_eq!(
        code(&block_on(snap.resolve_generation(id(0x30), &okey(b"k"), id(0x42))).unwrap_err()),
        nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND
    );
    // and an object only B has is concealed from A (a fresh snapshot of each, after the write)
    publish_other_key(&mem, &b);
    let only_b = current(0x30, b"only-b");
    let mut snap_a = block_on(mem.read_snapshot(&a, None)).unwrap();
    assert_eq!(
        code(&block_on(snap_a.resolve(&only_b)).unwrap_err()),
        nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND
    );
    let mut snap_b = block_on(mem.read_snapshot(&b, None)).unwrap();
    assert!(block_on(snap_b.resolve(&only_b)).is_ok());
}

/// Publishes `(0x30, "only-b")` in `s` only (head + version), for the concealment check.
fn publish_other_key(mem: &Mem, s: &MetadataScope) {
    block_on(async {
        let mut t = mem
            .begin(s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let g = id::<InternalGenerationId>(0x49);
        let key = okey(b"only-b");
        t.put(
            &ObjectVersionKey {
                bucket: id(0x30),
                key: key.clone(),
                generation: g,
            },
            &version(&g, 1),
        )
        .unwrap();
        t.put(
            &ObjectHeadKey {
                bucket: id(0x30),
                key,
            },
            &ObjectHead {
                current: g.as_bytes().to_vec(),
                current_kind: 1,
                last_version_seq: 1,
                null_version: vec![],
                manifest_root: version(&g, 1).manifest_root,
                summary: Some(bodies::HeadSummary {
                    logical_length: 5,
                    etag: vec![],
                    last_modified_ns: 1,
                    storage_class: 0,
                    tso_ordered: false,
                }),
                head_revision: 1,
                last_commit_id: vec![0x59; 16],
                payload_inline: false,
                cleared_at_tso: 0,
            },
        )
        .unwrap();
        t.commit(None).await.unwrap();
    });
}

#[test]
fn ct_md_66_open_refusals_and_store_failures_are_never_an_empty_answer() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    publish(&mem, &s, id(0x41), 0x51).unwrap();
    // a real ReadTs, then the same one past its hold bound (the bound forged in-crate; outside it cannot be built)
    let live = block_on(mem.read_snapshot(&s, None)).unwrap().read_ts();
    let mut stale = live;
    stale.hold_until = Deadline::after(Instant::now(), Duration::ZERO);
    let opened = mem.snapshots.load(Ordering::SeqCst);
    // DENY: a pinned timestamp held past its bound (it could be below the SafePoint) is refused before a snapshot opens
    assert_eq!(
        code(&block_on(mem.read_snapshot(&s, Some(stale))).err().unwrap()),
        md::MD_SNAPSHOT_TOO_OLD
    );
    assert_eq!(mem.snapshots.load(Ordering::SeqCst), opened);
    // PRESERVE (paired control): the same timestamp within its bound pins
    assert!(block_on(mem.read_snapshot(&s, Some(live))).is_ok());
    let opened = mem.snapshots.load(Ordering::SeqCst);
    // DENY: a scope past its deadline opens nothing
    let mut late = s.clone();
    late.deadline = Deadline::after(Instant::now(), Duration::ZERO);
    assert_eq!(
        code(&block_on(mem.read_snapshot(&late, None)).err().unwrap()),
        md::MD_DEADLINE
    );
    // DENY: a scope of any purpose other than ObjectIo opens nothing (from_verified builds only ObjectIo today, so the
    // scope is forged here, inside the crate, as a deferred purpose would arrive)
    for p in [
        ScopePurpose::LbAdapter,
        ScopePurpose::Catalog,
        ScopePurpose::Management,
        ScopePurpose::BackupRead,
        ScopePurpose::Export,
        ScopePurpose::Restore,
        ScopePurpose::GcPlanning,
        ScopePurpose::MeteringReconcile,
        ScopePurpose::BucketAdmin,
    ] {
        let mut other = s.clone();
        other.purpose = p;
        assert_eq!(
            code(&block_on(mem.read_snapshot(&other, None)).err().unwrap()),
            md::MD_SCOPE_VIOLATION,
            "{p:?}"
        );
    }
    assert_eq!(mem.snapshots.load(Ordering::SeqCst), opened);
    // DENY: `Id(VersionToken)` is refused before any read (§3.7a)
    let mut snap = block_on(mem.read_snapshot(&s, None)).unwrap();
    let before = mem.snap_reads.load(Ordering::SeqCst);
    let token = nv_stx_types::version::VersionToken::of(id(0x41));
    let by_id = ObjectSelector {
        version: PublicVersionSelector::Id(token),
        ..current(0x30, b"k")
    };
    assert_eq!(
        code(&block_on(snap.resolve(&by_id)).unwrap_err()),
        nv_stx_errors::err::ERR_FEATURE_DISABLED
    );
    assert_eq!(mem.snap_reads.load(Ordering::SeqCst), before);
    // PRESERVE (paired control): the same snapshot reads the head
    let hk = ObjectHeadKey {
        bucket: id(0x30),
        key: okey(b"k"),
    };
    assert!(block_on(snap.get::<ObjectHead>(&hk)).unwrap().is_some());
    // DENY: a store failure keeps its class; it is never Ok(None) (INV-MD-19)
    mem.fail_reads.store(true, Ordering::SeqCst);
    assert_eq!(
        code(&block_on(snap.get::<ObjectHead>(&hk)).unwrap_err()),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(
        code(&block_on(snap.resolve(&current(0x30, b"k"))).unwrap_err()),
        md::MD_QUORUM_UNAVAILABLE
    );
}

#[test]
fn ct_md_66_a_snapshot_held_past_its_deadline_reads_nothing() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    publish(&mem, &s, id(0x41), 0x51).unwrap();
    let hk = ObjectHeadKey {
        bucket: id(0x30),
        key: okey(b"k"),
    };
    let reads = || mem.snap_reads.load(Ordering::SeqCst);
    // a scope whose deadline passes while the snapshot is held
    let mut short = s.clone();
    short.deadline = Deadline::after(Instant::now(), Duration::from_millis(500));
    let mut snap = block_on(mem.read_snapshot(&short, None)).unwrap();
    // PRESERVE (paired control): within the deadline the same snapshot reads, through get and resolve
    let before = reads();
    assert!(block_on(snap.get::<ObjectHead>(&hk)).unwrap().is_some());
    assert!(block_on(snap.resolve(&current(0x30, b"k"))).is_ok());
    assert_eq!(reads(), before + 3);
    let pinned_ts = snap.read_ts();
    std::thread::sleep(Duration::from_millis(600));
    // DENY: past it, every get and every resolve is MD_DEADLINE with no store read
    let before = reads();
    assert_eq!(
        code(&block_on(snap.get::<ObjectHead>(&hk)).unwrap_err()),
        md::MD_DEADLINE
    );
    assert_eq!(
        code(&block_on(snap.resolve(&current(0x30, b"k"))).unwrap_err()),
        md::MD_DEADLINE
    );
    assert_eq!(
        reads(),
        before,
        "a read past the deadline reached the store"
    );
    // DENY: its timestamp is past its hold bound too, so even a fresh scope cannot pin it
    assert_eq!(
        code(
            &block_on(mem.read_snapshot(&s, Some(pinned_ts)))
                .err()
                .unwrap()
        ),
        md::MD_SNAPSHOT_TOO_OLD
    );
    // PRESERVE: a long request deadline is clamped to MAX_SNAPSHOT_HOLD, never held longer
    let mut long = s.clone();
    long.deadline = Deadline::after(Instant::now(), Duration::from_secs(3_600));
    let held = block_on(mem.read_snapshot(&long, None)).unwrap();
    assert!(held.scope().deadline() <= Deadline::after(Instant::now(), MAX_SNAPSHOT_HOLD));
    assert!(held.read_ts().hold_until <= Deadline::after(Instant::now(), MAX_SNAPSHOT_HOLD));
}

#[test]
fn ct_md_66_a_forged_read_ts_never_holds_past_max_snapshot_hold() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    publish(&mem, &s, id(0x41), 0x51).unwrap();
    // a request whose own deadline (1 h) would not bound the snapshot, so only the hold clamp can
    let mut long = s.clone();
    long.deadline = Deadline::after(Instant::now(), Duration::from_secs(3_600));
    // PRESERVE (paired control): a live ReadTs from a real snapshot pins, held no longer than its own bound
    let live = block_on(mem.read_snapshot(&long, None)).unwrap().read_ts();
    let pinned = block_on(mem.read_snapshot(&long, Some(live))).unwrap();
    assert_eq!(pinned.read_ts().store_version(), live.store_version());
    assert!(pinned.scope().deadline() <= live.hold_until);
    // DENY: a ReadTs carrying a far-future hold (as a rogue ReadSnapshot impl could mint; built here in-crate) is
    // still clamped to MAX_SNAPSHOT_HOLD from this open, never held for its own 10 days
    let mut forged = live;
    forged.hold_until = Deadline::after(Instant::now(), Duration::from_secs(10 * 86_400));
    let opened_before = Instant::now();
    let snap = block_on(mem.read_snapshot(&long, Some(forged))).unwrap();
    let bound = Deadline::after(Instant::now(), MAX_SNAPSHOT_HOLD);
    assert!(
        snap.scope().deadline() <= bound,
        "a forged hold outlived MAX_SNAPSHOT_HOLD"
    );
    assert!(snap.scope().deadline() >= Deadline::after(opened_before, MAX_SNAPSHOT_HOLD));
    // and the ReadTs it mints in turn carries the clamped bound, not the forged one
    assert!(snap.read_ts().hold_until <= bound);
}

#[test]
fn bucket_content_ranges_cover_one_bucket_in_one_namespace() {
    // The DeleteBucket probe ranges (per SEAM-03 0.32 §3.6.1), spelled out byte for byte from §3.4.4 (an independent
    // reading of the key table): [H, strinc(H)) for H = header ‖ family ‖ bucket_id, families 0x10 and 0x30
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let bucket = id::<BucketId>(0x30);
    let [heads, uploads] = bucket_content_ranges(&s, &bucket).unwrap();
    let h = |family: u8, last: u8| {
        let mut k = vec![0x01, 0x30];
        k.extend_from_slice(&[1; 16]);
        k.extend_from_slice(&[0x2A; 16]);
        k.push(family);
        k.extend_from_slice(&[0x30; 15]);
        k.push(last);
        k
    };
    assert_eq!(heads.start, h(0x10, 0x30));
    assert_eq!(heads.end, h(0x10, 0x31));
    assert_eq!(uploads.start, h(0x30, 0x30));
    assert_eq!(uploads.end, h(0x30, 0x31));
    // PRESERVE: a head and an upload key of that bucket lie inside their ranges
    let head = ObjectHeadKey {
        bucket,
        key: okey(b"a"),
    }
    .encode(&s)
    .unwrap();
    assert!(heads.start <= head && head < heads.end);
    let upload = MultipartUploadKey {
        bucket,
        upload: id(0x55),
    }
    .encode(&s)
    .unwrap();
    assert!(uploads.start <= upload && upload < uploads.end);
    // DENY: the same bucket's head under another namespace's scope, and another bucket's head, lie outside
    let other = scope(0x2B, ScopePurpose::ObjectIo).unwrap();
    let foreign = ObjectHeadKey {
        bucket,
        key: okey(b"a"),
    }
    .encode(&other)
    .unwrap();
    assert!(!(heads.start <= foreign && foreign < heads.end));
    let neighbour = ObjectHeadKey {
        bucket: id(0x31),
        key: okey(b"a"),
    }
    .encode(&s)
    .unwrap();
    assert!(!(heads.start <= neighbour && neighbour < heads.end));
}

fn draft(event: u8, partition: u16) -> OutboxEventDraft {
    OutboxEventDraft {
        event_id: id(event),
        class: EventClass::AuditRequired,
        partition,
        time_ns: 7,
        commit_id: Some(id(0x51)),
        policy_generation: 1,
        trace_id: None,
        data: b"payload".to_vec(),
    }
}

/// CT-MD-22 unit half (WP-D0-11 (e)): `emit` writes the event at the partition head's `next_order` and advances the
/// head in the same transaction, so a partition's orders are 1, 2, ... with no gap; a rolled-back transaction
/// consumes no number (INV-MD-30, INV-MD-31); the stored event decodes back through the §3.6.11 codec; and a
/// partition outside `0..P` or a body that breaks a rule writes nothing.
#[test]
fn t5_emit_orders_each_partition_gap_free_and_aborts_consume_no_number() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let emit = |ev: OutboxEventDraft, commit: bool| {
        block_on(async {
            let mut t = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            let pos = t.emit(ev).await;
            if commit && pos.is_ok() {
                t.commit(None).await.unwrap();
            } else {
                t.rollback().await.unwrap();
            }
            pos
        })
    };
    let at = |p: u16, o: u64| OutboxPosition {
        partition: p,
        commit_order: o,
    };
    assert_eq!(emit(draft(0x61, 3), true).unwrap(), at(3, 1));
    // an aborted transaction's event is gone and its number is not consumed
    assert_eq!(emit(draft(0x62, 3), false).unwrap(), at(3, 2));
    assert_eq!(emit(draft(0x63, 3), true).unwrap(), at(3, 2));
    // another partition has its own sequence
    assert_eq!(emit(draft(0x64, 0), true).unwrap(), at(0, 1));
    let read = |k: OutboxEventKey| {
        block_on(async {
            let mut t = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            let v = t.get::<outbox::OutboxEvent>(&k).await.unwrap();
            t.rollback().await.unwrap();
            v
        })
    };
    let first = read(OutboxEventKey {
        partition: 3,
        commit_order: 1,
        event: id(0x61),
    })
    .unwrap()
    .record;
    assert_eq!(first.r#type, "nvstx.audit.required.v1");
    assert_eq!(
        outbox::class_of(&first.r#type),
        Some(EventClass::AuditRequired)
    );
    assert_eq!((first.partition, first.commit_order), (3, 1));
    assert_eq!(first.commit_id, id::<CommitId>(0x51).as_bytes().to_vec());
    assert_eq!(first.data, b"payload");
    assert!(
        read(OutboxEventKey {
            partition: 3,
            commit_order: 2,
            event: id(0x62),
        })
        .is_none(),
        "the aborted event never committed"
    );
    // DENY: a partition outside 0..P, a 0 policy generation and data over 16 KiB are refused, and write nothing
    assert_eq!(
        code(&emit(draft(0x65, OUTBOX_PARTITIONS), true).unwrap_err()),
        md::MD_KEY_MALFORMED
    );
    let mut zero = draft(0x66, 3);
    zero.policy_generation = 0;
    assert_eq!(code(&emit(zero, true).unwrap_err()), md::MD_VALUE_MALFORMED);
    let mut big = draft(0x67, 3);
    big.data = vec![0; outbox::MAX_OUTBOX_DATA_LEN + 1];
    assert_eq!(code(&emit(big, true).unwrap_err()), md::MD_VALUE_MALFORMED);
    assert_eq!(emit(draft(0x68, 3), true).unwrap(), at(3, 3));
    // WP-D0-13 task 6: two events of one transaction take consecutive orders from one head read, and the head names
    // the last; one emit spanning partitions, or of no event, is refused and writes nothing
    let emit_all = |evs: Vec<OutboxEventDraft>| {
        block_on(async {
            let mut t = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            let pos = t.emit_all(evs).await;
            if pos.is_ok() {
                t.commit(None).await.unwrap();
            } else {
                t.rollback().await.unwrap();
            }
            pos
        })
    };
    let mut gc = draft(0x6A, 3);
    gc.class = EventClass::GcHandoff;
    assert_eq!(
        emit_all(vec![draft(0x69, 3), gc]).unwrap(),
        vec![at(3, 4), at(3, 5)]
    );
    let second = read(OutboxEventKey {
        partition: 3,
        commit_order: 5,
        event: id(0x6A),
    })
    .unwrap()
    .record;
    assert_eq!(second.r#type, "nvstx.gc.handoff.v1");
    assert_eq!(emit(draft(0x6B, 3), true).unwrap(), at(3, 6));
    assert_eq!(
        code(&emit_all(vec![draft(0x6C, 3), draft(0x6D, 4)]).unwrap_err()),
        md::MD_KEY_MALFORMED
    );
    assert_eq!(
        code(&emit_all(Vec::new()).unwrap_err()),
        md::MD_KEY_MALFORMED
    );
    assert_eq!(emit(draft(0x6E, 3), true).unwrap(), at(3, 7));
    assert_eq!(emit(draft(0x6F, 4), true).unwrap(), at(4, 1));
    // an object event's partition is the digest's first two bytes mod P = 256 (§3.12; D36), within the Frontier v1
    // bound (a compile-time assertion beside the constant), and its §3.8 stripe is that partition mod 16
    for (digest, want) in [
        ([0xAB; 32], 0xAB_u16),
        ([0x01; 32], 0x01),
        ([0xFF; 32], 0xFF),
    ] {
        let p = outbox_partition_from_digest(&digest);
        assert_eq!(p, want);
        assert_eq!(p % 16, stripe_from_digest(&digest));
    }
    let mut d = [0u8; 32];
    d[0] = 0x12;
    d[1] = 0x34;
    assert_eq!(outbox_partition_from_digest(&d), 0x1234 % 256);
}

/// Outbox byte budget (PR-1): `emit_all` stamps each event with the head's running byte count through itself and
/// stores the total on the head, from 0 on a fresh partition and from 0 at the first counted emit of a pre-PR head;
/// the unit is `event_bytes`, which leaves out the counter's own field; a 0 count is refused on every body.
#[test]
fn t5b_emit_counts_bytes_through_each_event_and_on_the_head() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let emit_all = |evs: Vec<OutboxEventDraft>| {
        block_on(async {
            let mut t = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            t.emit_all(evs).await.unwrap();
            t.commit(None).await.unwrap();
        })
    };
    let get = |order: u64, ev: u8| {
        block_on(async {
            let mut t = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            let e = t
                .get::<outbox::OutboxEvent>(&OutboxEventKey {
                    partition: 5,
                    commit_order: order,
                    event: id(ev),
                })
                .await
                .unwrap()
                .unwrap()
                .record;
            let h = t
                .get::<outbox::OutboxPartitionHead>(&OutboxPartitionHeadKey { partition: 5 })
                .await
                .unwrap()
                .unwrap()
                .record;
            t.rollback().await.unwrap();
            (e, h)
        })
    };
    let mut big = draft(0x72, 5);
    big.data = vec![9; 300];
    emit_all(vec![draft(0x71, 5), big]);
    let (first, _) = get(1, 0x71);
    let (second, head) = get(2, 0x72);
    let (b1, b2) = (outbox::event_bytes(&first), outbox::event_bytes(&second));
    assert!(b2 > b1 + 290, "the unit follows the body");
    assert_eq!(first.bytes_through, Some(b1));
    assert_eq!(second.bytes_through, Some(b1 + b2));
    assert_eq!(head.bytes_emitted, Some(b1 + b2));
    // the counter leaves its own field out: a cleared copy counts the same
    let mut cleared = second.clone();
    cleared.bytes_through = None;
    assert_eq!(outbox::event_bytes(&cleared), b2);
    // a later emit continues the head's count
    emit_all(vec![draft(0x73, 5)]);
    let (third, head) = get(3, 0x73);
    assert_eq!(
        third.bytes_through,
        Some(b1 + b2 + outbox::event_bytes(&third))
    );
    assert_eq!(head.bytes_emitted, third.bytes_through);
    // a pre-PR head (no count) starts counting at 0 with its next emit
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let k = OutboxPartitionHeadKey { partition: 5 };
        let rev = t
            .get_for_update::<outbox::OutboxPartitionHead>(&k)
            .await
            .unwrap()
            .unwrap()
            .revision;
        t.put_if_revision(
            &k,
            &outbox::OutboxPartitionHead {
                next_order: 4,
                last_event_id: id::<OutboxEventId>(0x73).as_bytes().to_vec(),
                bytes_emitted: None,
            },
            Some(rev),
        )
        .unwrap();
        t.commit(None).await.unwrap();
    });
    emit_all(vec![draft(0x74, 5)]);
    let (fourth, head) = get(4, 0x74);
    assert_eq!(fourth.bytes_through, Some(outbox::event_bytes(&fourth)));
    assert_eq!(head.bytes_emitted, fourth.bytes_through);
    // 0 is never a count: refused on every body
    let mut zero = fourth.clone();
    zero.bytes_through = Some(0);
    let mut out = Vec::new();
    assert!(zero.encode_body(&mut out).is_err());
    let mut h0 = head.clone();
    h0.bytes_emitted = Some(0);
    assert!(h0.encode_body(&mut out).is_err());
}

/// WP-D0-11 (e) slice 2c: the OutboxConsumer `0x72` and AuditBatch `0x90` keys validate against the generated
/// registry (the independent oracle: `families_table.rs` from `key-layout.v1.toml`), spelled byte for byte from §3.4.4;
/// a scanned key parses back only under its own scope (DENY: another namespace's key, another family); zero components
/// and a bad consumer ID are refused.
#[test]
fn t6_consumer_and_audit_batch_keys_match_the_registry() {
    let a = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let b = scope(0x2B, ScopePurpose::ObjectIo).unwrap();
    let ck = OutboxConsumerKey {
        consumer_id: "audit-sealer".into(),
        partition: 9,
    }
    .encode(&a)
    .unwrap();
    assert_eq!(validate_key(&ck).unwrap().1.name, "OutboxConsumer");
    let head = |family: u8| {
        let mut k = vec![0x01, 0x30];
        k.extend_from_slice(&[1; 16]);
        k.extend_from_slice(&[0x2A; 16]);
        k.push(family);
        k
    };
    let mut want = head(0x72);
    want.extend_from_slice(b"audit-sealer\x00\x01\x00\x09");
    assert_eq!(ck, want);
    let bk = AuditBatchKey {
        stream_kind: 1,
        partition: 9,
        batch_seq: 0x0102,
    };
    let enc = bk.encode(&a).unwrap();
    assert_eq!(validate_key(&enc).unwrap().1.name, "AuditBatch");
    let mut want = head(0x90);
    want.extend_from_slice(&[1, 0, 9, 0, 0, 0, 0, 0, 0, 1, 2]);
    assert_eq!(enc, want);
    assert_eq!(AuditBatchKey::decode_under(&a, &enc).unwrap(), bk);
    // DENY: the same bytes are not B's, and an outbox event key is not a batch key
    assert_eq!(
        code(&AuditBatchKey::decode_under(&b, &enc).unwrap_err()),
        md::MD_KEY_MALFORMED
    );
    let ek = OutboxEventKey {
        partition: 9,
        commit_order: 4,
        event: id(0x61),
    };
    let ek_bytes = ek.encode(&a).unwrap();
    assert_eq!(OutboxEventKey::decode_under(&a, &ek_bytes).unwrap(), ek);
    assert!(AuditBatchKey::decode_under(&a, &ek_bytes).is_err());
    assert!(OutboxEventKey::decode_under(&b, &ek_bytes).is_err());
    for bad in [
        AuditBatchKey {
            stream_kind: 0,
            ..bk
        },
        AuditBatchKey { batch_seq: 0, ..bk },
    ] {
        assert_eq!(code(&bad.encode(&a).unwrap_err()), md::MD_KEY_MALFORMED);
    }
    for (id_, p) in [
        ("", 1),
        ("has space", 1),
        (&*"x".repeat(65), 1),
        ("ok", OUTBOX_PARTITIONS),
    ] {
        let k = OutboxConsumerKey {
            consumer_id: id_.into(),
            partition: p,
        };
        assert_eq!(code(&k.encode(&a).unwrap_err()), md::MD_KEY_MALFORMED);
    }
}

/// Slice 2c: the read ranges lie inside one partition of the scope's own family header (INV-MD-07): order `after`
/// and the neighbouring partitions fall outside, `after + 1` and the partition's last order inside; the batch range
/// holds every `batch_seq` of its `(stream_kind, partition)` and none of the next partition's.
#[test]
fn t7_read_ranges_stay_in_one_partition_of_the_scope() {
    let a = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let ek = |p: u16, o: u64| {
        OutboxEventKey {
            partition: p,
            commit_order: o,
            event: id(0x61),
        }
        .encode(&a)
        .unwrap()
    };
    let r = outbox_after_range(&a, 5, 7).unwrap();
    let inside = |k: &[u8]| r.start.as_slice() <= k && k < r.end.as_slice();
    assert!(inside(&ek(5, 8)) && inside(&ek(5, u64::MAX)));
    assert!(!inside(&ek(5, 7)) && !inside(&ek(4, u64::MAX)) && !inside(&ek(6, 1)));
    let other = scope(0x2B, ScopePurpose::ObjectIo).unwrap();
    assert!(!inside(
        &OutboxEventKey {
            partition: 5,
            commit_order: 8,
            event: id(0x61),
        }
        .encode(&other)
        .unwrap()
    ));
    assert!(outbox_after_range(&a, OUTBOX_PARTITIONS, 0).is_err());
    assert!(outbox_after_range(&a, 5, u64::MAX).is_err());
    let br = audit_batch_range(&a, 1, 5).unwrap();
    let bk = |p: u16, s: u64| {
        AuditBatchKey {
            stream_kind: 1,
            partition: p,
            batch_seq: s,
        }
        .encode(&a)
        .unwrap()
    };
    let inb = |k: &[u8]| br.start.as_slice() <= k && k < br.end.as_slice();
    assert!(inb(&bk(5, 1)) && inb(&bk(5, u64::MAX)));
    assert!(!inb(&bk(4, u64::MAX)) && !inb(&bk(6, 1)));
    assert!(audit_batch_range(&a, 0, 5).is_err());
}

/// Slice 2c: `check_outbox_run` accepts a gap-free run after `after` whose bodies repeat their keys, and refuses a gap,
/// a run that does not start at `after + 1`, a body naming another order or event, and a run past its limit.
#[test]
fn t8_outbox_runs_are_gap_free_and_bodies_repeat_their_keys() {
    let row = |o: u64, ev: u8| {
        (
            OutboxEventKey {
                partition: 3,
                commit_order: o,
                event: id(ev),
            },
            outbox::OutboxEvent {
                id: id::<OutboxEventId>(ev).as_bytes().to_vec(),
                r#type: outbox::event_type(EventClass::AuditRequired),
                time_ns: 1,
                partition: 3,
                commit_order: o,
                commit_id: Vec::new(),
                policy_generation: 1,
                trace_id: Vec::new(),
                data: vec![1],
                bytes_through: None,
            },
        )
    };
    let ok = [row(5, 0x61), row(6, 0x62), row(7, 0x63)];
    assert!(check_outbox_run(3, 4, 3, &ok).is_ok());
    assert!(check_outbox_run(3, 4, 3, &[]).is_ok());
    let malformed = |run: &[(OutboxEventKey, outbox::OutboxEvent)], after: u64, limit: u32| {
        code(&check_outbox_run(3, after, limit, run).unwrap_err())
    };
    assert_eq!(malformed(&ok, 4, 2), md::MD_VALUE_MALFORMED);
    assert_eq!(malformed(&ok, 3, 3), md::MD_VALUE_MALFORMED);
    assert_eq!(
        malformed(&[row(5, 0x61), row(7, 0x63)], 4, 3),
        md::MD_VALUE_MALFORMED
    );
    let mut wrong_order = row(5, 0x61);
    wrong_order.1.commit_order = 6;
    assert_eq!(malformed(&[wrong_order], 4, 3), md::MD_VALUE_MALFORMED);
    let mut wrong_event = row(5, 0x61);
    wrong_event.1.id = id::<OutboxEventId>(0x62).as_bytes().to_vec();
    assert_eq!(malformed(&[wrong_event], 4, 3), md::MD_VALUE_MALFORMED);
    assert_eq!(
        code(&check_outbox_run(4, 4, 3, &ok).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    // §3.12 retention: a run that starts past `after + 1` is a leading gap. With nothing retained at or below `after` it
    // is a trimmed prefix (MD_FEED_GAP, decided by the implementor); with an older event retained it is a hole, which
    // `check_outbox_run` still refuses as MALFORMED
    assert!(outbox_leading_gap(2, &ok));
    assert!(!outbox_leading_gap(4, &ok));
    assert!(!outbox_leading_gap(4, &[]));
    assert_eq!(malformed(&ok, 2, 3), md::MD_VALUE_MALFORMED);
    assert_eq!(code(&feed_gap()), md::MD_FEED_GAP);
}

/// Slice 2c: the OutboxConsumer body round-trips through `Record` and refuses each `outbox.v1.proto` rule break; the
/// AuditBatch body is stored verbatim within 1..=`MAX_AUDIT_BATCH_BODY`, and the largest one still fits one §3.5 value.
#[test]
fn t9_consumer_and_audit_batch_bodies() {
    let c = outbox::OutboxConsumer {
        consumer_id: "audit-sealer".into(),
        mandatory: true,
        class_filter: vec!["audit.required".into()],
        max_evidence_version: 0,
        acked_order: 12,
        consumer_fence: 1,
        updated_ns: 5,
        bytes_acked: Some(4_096),
    };
    let mut out = Vec::new();
    c.encode_body(&mut out).unwrap();
    assert_eq!(
        <outbox::OutboxConsumer as Record>::decode_body(&out, 1).unwrap(),
        c
    );
    let breaks: [fn(&mut outbox::OutboxConsumer); 5] = [
        |c| c.consumer_id = "has space".into(),
        |c| c.class_filter = vec!["no.such-class".into()],
        |c| c.class_filter = vec!["upload.initiated".into(), "audit.required".into()],
        |c| c.max_evidence_version = 0x1_0000,
        |c| c.consumer_fence = 0,
    ];
    for f in breaks {
        let mut bad = c.clone();
        f(&mut bad);
        assert_eq!(
            code(&bad.encode_body(&mut Vec::new()).unwrap_err()),
            md::MD_VALUE_MALFORMED
        );
    }
    use crate::records::audit_batch::{AuditBatchBody, MAX_AUDIT_BATCH_BODY};
    assert!(AuditBatchBody::new(Vec::new()).is_err());
    assert!(AuditBatchBody::new(vec![0; MAX_AUDIT_BATCH_BODY + 1]).is_err());
    let max = AuditBatchBody::new(vec![0xA5; MAX_AUDIT_BATCH_BODY]).unwrap();
    let mut body = Vec::new();
    max.encode_body(&mut body).unwrap();
    assert_eq!(
        <AuditBatchBody as Record>::decode_body(&body, 1).unwrap(),
        max
    );
    let a = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let key = AuditBatchKey {
        stream_kind: 1,
        partition: 0,
        batch_seq: 1,
    }
    .encode(&a)
    .unwrap();
    let (kh, _) = validate_key(&key).unwrap();
    let header = crate::value::ValueHeader {
        domain: DomainClass::Namespace,
        family: FAMILY_AUDIT_BATCH,
        protection: crate::value::ValueProtection::None,
        schema_id: AUDIT_BATCH_SCHEMA_ID,
        schema_version: 1,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [0x2A; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let v = crate::value::encode_value(&kh, &header, &body).unwrap();
    assert!(v.len() <= crate::value::MAX_VALUE_LEN);
    assert!(
        !format!("{max:?}").contains("165"),
        "the batch bytes stay out of Debug"
    );
}

/// §3.7 `scan` (TEST-ONLY double; the real-TiKV half is `tikv-pd-fit` S31): a `ScopedRange` answers only the
/// transaction's own namespace (ALLOW: A's rows; DENY: B's rows under the same bucket never appear), stays inside its
/// lead, pages with `after`, and refuses a resume key outside its range or a limit outside 1..=256 before any read.
#[test]
fn t11_scan_answers_only_the_scope_and_the_lead() {
    let mem = Mem::default();
    let (a, b) = (
        scope(0x2A, ScopePurpose::ObjectIo).unwrap(),
        scope(0x2B, ScopePurpose::ObjectIo).unwrap(),
    );
    let head = || ObjectHead {
        current: vec![0x61; 16],
        current_kind: 2,
        last_version_seq: 1,
        null_version: vec![],
        manifest_root: None,
        summary: Some(bodies::HeadSummary {
            logical_length: 0,
            etag: vec![],
            last_modified_ns: 1,
            storage_class: 0,
            tso_ordered: false,
        }),
        head_revision: 1,
        last_commit_id: vec![0x62; 16],
        payload_inline: false,
        cleared_at_tso: 0,
    };
    let hk = |bucket: u8, k: &[u8]| ObjectHeadKey {
        bucket: id(bucket),
        key: okey(k),
    };
    let write = |s: &MetadataScope, rows: &[(u8, &[u8])]| {
        let mut t = block_on(mem.begin(s, TxnOptions::publication(s.deadline()))).unwrap();
        for (bucket, k) in rows {
            t.put(&hk(*bucket, k), &head()).unwrap();
        }
        block_on(t.commit(None)).unwrap();
    };
    write(
        &a,
        &[(0x30, b"a"), (0x30, b"b"), (0x30, b"c"), (0x31, b"x")],
    );
    write(&b, &[(0x30, b"z")]);
    let scan = |s: &MetadataScope, r: ScopedRange<ObjectHead>, limit: u32| {
        let mut t = block_on(mem.begin(s, TxnOptions::publication(s.deadline()))).unwrap();
        let got = block_on(t.scan(&r, limit));
        block_on(t.rollback()).unwrap();
        got.map(|rows| {
            rows.into_iter()
                .map(|(k, v)| {
                    assert_eq!(v.record.head_revision, 1);
                    (k.bucket.as_bytes()[0], k.key.as_bytes().to_vec())
                })
                .collect::<Vec<_>>()
        })
    };
    let bucket30: BucketId = id(0x30);
    // ALLOW: A's three rows under bucket 0x30, in key order; the whole family adds bucket 0x31's
    assert_eq!(
        scan(&a, ScopedRange::lead(&bucket30), MAX_SCAN_READ).unwrap(),
        vec![
            (0x30, b"a".to_vec()),
            (0x30, b"b".to_vec()),
            (0x30, b"c".to_vec())
        ]
    );
    assert_eq!(scan(&a, ScopedRange::family(), 10).unwrap().len(), 4);
    // DENY (tenancy): B sees only its own row under the same bucket, never A's
    assert_eq!(
        scan(&b, ScopedRange::lead(&bucket30), MAX_SCAN_READ).unwrap(),
        vec![(0x30, b"z".to_vec())]
    );
    // paging: one row after `a`
    assert_eq!(
        scan(&a, ScopedRange::lead(&bucket30).after(hk(0x30, b"a")), 1).unwrap(),
        vec![(0x30, b"b".to_vec())]
    );
    // DENY: a resume key under another bucket, and limits outside 1..=256, are refused
    for (r, limit) in [
        (ScopedRange::lead(&bucket30).after(hk(0x31, b"x")), 5),
        (ScopedRange::lead(&bucket30), 0),
        (ScopedRange::lead(&bucket30), MAX_SCAN_READ + 1),
    ] {
        assert_eq!(code(&scan(&a, r, limit).unwrap_err()), md::MD_KEY_MALFORMED);
    }
    // the bounds themselves: inside A's 0x10 header and the lead, ending at strinc of that prefix
    let r = ScopedRange::<ObjectHead>::lead(&bucket30)
        .bounds(&a)
        .unwrap();
    let mut prefix = a.key(FAMILY_OBJECT_HEAD).unwrap();
    prefix.id(&[0x30; 16]).unwrap();
    assert_eq!(r.start, prefix.as_bytes());
    assert_eq!(r.end, crate::key::strinc(prefix.as_bytes()).unwrap());
    // DENY (S6.25 (F) D3, SEAM-03 INV-MD-02): under either outbox-grant purpose of A's own namespace the same range read
    // is refused by the family gate with A's rows present (ObjectHead 0x10 is in neither ruled set); the ALLOW above,
    // A's ObjectIo scope, is the PRESERVE half
    for purpose in [ScopePurpose::OutboxScan, ScopePurpose::FeedDelivery] {
        let g = s625f_grant_scope(0x2A, purpose);
        assert_eq!(
            code(&scan(&g, ScopedRange::family(), 10).unwrap_err()),
            md::MD_SCOPE_VIOLATION,
            "{purpose:?}"
        );
    }
}

/// q90 Q1 (TEST-ONLY double; CP-019's owner and R9 checks are its `node_window_rows_*` test): a node writes its own
/// NodeWindow `0x1B` row and reads it back by key, and one family scan answers every node's row of the transaction's
/// namespace in node order (ALLOW). DENY (tenancy): another namespace's row never appears.
#[test]
fn q90_node_window_rows_round_trip_and_scan_only_the_scope() {
    use crate::records::node_window::NodeWindow;
    use nv_stx_types::id::NodeId;
    let mem = Mem::default();
    let (a, b) = (
        scope(0x2A, ScopePurpose::ObjectIo).unwrap(),
        scope(0x2B, ScopePurpose::ObjectIo).unwrap(),
    );
    let key = |n: u8| NodeWindowKey {
        node: NodeId::from_bytes([n; 16]).unwrap(),
    };
    let window = |n: u8, mark: u64| NodeWindow {
        node: vec![n; 16],
        s: 500,
        mark,
        buckets: vec![vec![0x30; 16]],
        epoch: 1,
        seen: 0,
        features: 0,
    };
    let write = |s: &MetadataScope, n: u8, mark: u64| {
        let mut t = block_on(mem.begin(s, TxnOptions::publication(s.deadline()))).unwrap();
        t.put(&key(n), &window(n, mark)).unwrap();
        block_on(t.commit(None)).unwrap();
    };
    write(&a, 0x20, 400);
    write(&a, 0x10, 300);
    write(&b, 0x30, 100);
    let mut t = block_on(mem.begin(&a, TxnOptions::publication(a.deadline()))).unwrap();
    let own = block_on(t.get::<NodeWindow>(&key(0x10))).unwrap().unwrap();
    assert_eq!(own.record, window(0x10, 300));
    assert_eq!(own.record.key().unwrap(), key(0x10));
    let rows = block_on(t.scan(&ScopedRange::<NodeWindow>::family(), MAX_SCAN_READ)).unwrap();
    block_on(t.rollback()).unwrap();
    let seen: Vec<(NodeWindowKey, u64)> =
        rows.into_iter().map(|(k, v)| (k, v.record.mark)).collect();
    assert_eq!(seen, vec![(key(0x10), 300), (key(0x20), 400)]);
}

/// The class filter keeps only its registered class (an unregistered or differently versioned type never matches)
/// and reports how far the read went, `after` for an empty read, and whether it read its full limit.
#[test]
fn outbox_class_page_keeps_one_class_and_reports_how_far_it_read() {
    let ev = |order: u64, ty: &str| {
        let id = OutboxEventId::from_bytes([u8::try_from(order).unwrap(); 16]).unwrap();
        (
            OutboxEventKey {
                partition: 3,
                commit_order: order,
                event: id,
            },
            outbox::OutboxEvent {
                id: id.as_bytes().to_vec(),
                r#type: ty.to_string(),
                time_ns: 1,
                partition: 3,
                commit_order: order,
                commit_id: Vec::new(),
                policy_generation: 1,
                trace_id: Vec::new(),
                data: Vec::new(),
                bytes_through: None,
            },
        )
    };
    let handoff = outbox::event_type(EventClass::GcHandoff);
    let run = vec![
        ev(5, &handoff),
        ev(6, &outbox::event_type(EventClass::AuditRequired)),
        ev(7, "nvstx.gc.handoff.v2"),
        ev(8, "gc.handoff"),
        ev(9, &handoff),
    ];
    let p = outbox_class_page(run.clone(), 4, 5, EventClass::GcHandoff);
    let orders: Vec<u64> = p.events.iter().map(|(k, _)| k.commit_order).collect();
    assert_eq!((orders, p.through, p.more), (vec![5, 9], 9, true));
    let p = outbox_class_page(run, 4, 6, EventClass::ObjectCommitted);
    assert_eq!((p.events.len(), p.through, p.more), (0, 9, false));
    let p = outbox_class_page(Vec::new(), 4, 6, EventClass::GcHandoff);
    assert_eq!((p.events.len(), p.through, p.more), (0, 4, false));
}

/// (S3.9 slice 5a, SEAM-03 owner ruling (ii) point 2) An `Unknown` row (a well-formed type of a class this binary
/// does not register, which now decodes) is passed unseen by every read, while the read still reports it covered:
/// - DENY delivery: a consumer registered for every class (`classes` empty) never receives it;
/// - DENY class filter: no class filter matches it, not even one naming every registered class, and a consumer row
///   cannot register its name (R2 refuses an unregistered class_filter name);
/// - DENY LB stream: the LB's two classes never match it, and it has no `EventClass`, so no `InvalidationEvent` (whose
///   class is an `EventClass` that `check_batch` requires `streams_to_lb`) can carry it.
#[test]
fn an_unknown_row_is_never_delivered_matched_or_streamed() {
    use crate::records::outbox::{OutboxConsumer, OutboxType, type_of};
    let ev = |order: u64, ty: &str| {
        let id = OutboxEventId::from_bytes([u8::try_from(order).unwrap(); 16]).unwrap();
        (
            OutboxEventKey {
                partition: 3,
                commit_order: order,
                event: id,
            },
            outbox::OutboxEvent {
                id: id.as_bytes().to_vec(),
                r#type: ty.to_string(),
                time_ns: 1,
                partition: 3,
                commit_order: order,
                commit_id: Vec::new(),
                policy_generation: 1,
                trace_id: Vec::new(),
                data: Vec::new(),
                bytes_through: None,
            },
        )
    };
    const LATER: &str = "nvstx.some-later-class.v1";
    assert_eq!(
        type_of(LATER),
        Some(OutboxType::Unknown("some-later-class"))
    );
    let routing = outbox::event_type(EventClass::RoutingInvalidate);
    let run = vec![ev(5, LATER), ev(6, &routing), ev(7, LATER)];
    // delivery: a consumer of every class gets only the registered row, and the read covered both unknown rows
    let p = outbox_classes_page(run.clone(), 4, 8, &[]);
    let orders: Vec<u64> = p.events.iter().map(|(k, _)| k.commit_order).collect();
    assert_eq!((orders, p.through), (vec![6], 7));
    // class filter: even every registered class at once never matches it
    let p = outbox_classes_page(run.clone(), 4, 8, EventClass::ALL);
    let orders: Vec<u64> = p.events.iter().map(|(k, _)| k.commit_order).collect();
    assert_eq!(orders, vec![6]);
    let consumer = OutboxConsumer {
        bytes_acked: None,
        consumer_id: "later".into(),
        mandatory: false,
        class_filter: vec!["some-later-class".into()],
        max_evidence_version: 0,
        acked_order: 0,
        consumer_fence: 1,
        updated_ns: 1,
    };
    assert!(crate::records::publication::encode_body(&consumer).is_err());
    // LB stream: its two classes never match it, and it names no EventClass an InvalidationEvent could carry
    let lb: Vec<EventClass> = EventClass::ALL
        .iter()
        .copied()
        .filter(|c| c.streams_to_lb())
        .collect();
    let p = outbox_classes_page(run, 4, 8, &lb);
    let orders: Vec<u64> = p.events.iter().map(|(k, _)| k.commit_order).collect();
    assert_eq!((orders, p.through), (vec![6], 7));
    assert_eq!(outbox::class_of(LATER), None);
}

/// Slice 2c: a `GuardedTxn` without a range read (this test double) refuses both reads with `ERR_FEATURE_DISABLED`,
/// never an empty answer (INV-MD-19).
#[test]
fn t10_range_reads_default_to_feature_disabled() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        assert_eq!(
            code(&t.outbox_after(0, 0, 1).await.unwrap_err()),
            nv_stx_errors::err::ERR_FEATURE_DISABLED
        );
        // the class-filtered read is the same read: refused the same way, never an empty page
        assert_eq!(
            code(
                &t.outbox_class_after(0, 0, 1, EventClass::GcHandoff)
                    .await
                    .unwrap_err()
            ),
            nv_stx_errors::err::ERR_FEATURE_DISABLED
        );
        assert_eq!(
            code(&t.last_audit_batch(1, 0).await.unwrap_err()),
            nv_stx_errors::err::ERR_FEATURE_DISABLED
        );
        t.rollback().await.unwrap();
    });
}

/// WP-D3-02 task 2, CT-MD-57's class rule: an empty request is the registered set; a subset is served; a class outside
/// a non-empty registration is `MD_SCOPE_VIOLATION`; an empty registration (every class the consumer is authorized
/// for) serves any class.
#[test]
fn ct_md_57_a_consumer_is_served_only_classes_it_registered() {
    let metering = vec![EventClass::MeteringEvidence.as_str().to_string()];
    // ALLOW: the registered set, asked for by name or by default
    assert_eq!(
        consumer_read_classes(&metering, &[]).unwrap(),
        vec![EventClass::MeteringEvidence]
    );
    assert_eq!(
        consumer_read_classes(&metering, &[EventClass::MeteringEvidence]).unwrap(),
        vec![EventClass::MeteringEvidence]
    );
    // DENY: an object event to a consumer registered for metering evidence only
    for asked in [
        vec![EventClass::ObjectCommitted],
        vec![EventClass::MeteringEvidence, EventClass::ObjectCommitted],
    ] {
        assert_eq!(
            code(&consumer_read_classes(&metering, &asked).unwrap_err()),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(
        consumer_read_classes(&[], &[EventClass::ObjectCommitted]).unwrap(),
        vec![EventClass::ObjectCommitted]
    );
    assert_eq!(
        code(&consumer_read_classes(&["no.such-class".into()], &[]).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
}

/// WP-D3-02 task 2: the multi-class page keeps exactly the asked classes (all, for none asked) and still reports the
/// whole read as `through`, so the cursor passes the classes it never served.
#[test]
fn outbox_classes_page_keeps_its_classes_and_reports_the_whole_read() {
    let ev = |order: u64, class: EventClass| {
        let id = OutboxEventId::from_bytes([u8::try_from(order).unwrap(); 16]).unwrap();
        (
            OutboxEventKey {
                partition: 0,
                commit_order: order,
                event: id,
            },
            outbox::OutboxEvent {
                id: id.as_bytes().to_vec(),
                r#type: outbox::event_type(class),
                time_ns: 1,
                partition: 0,
                commit_order: order,
                commit_id: Vec::new(),
                policy_generation: 1,
                trace_id: Vec::new(),
                data: Vec::new(),
                bytes_through: None,
            },
        )
    };
    let run = vec![
        ev(1, EventClass::ObjectCommitted),
        ev(2, EventClass::MeteringEvidence),
        ev(3, EventClass::GcHandoff),
    ];
    let orders = |p: OutboxClassPage| -> (Vec<u64>, u64) {
        (
            p.events.iter().map(|(k, _)| k.commit_order).collect(),
            p.through,
        )
    };
    assert_eq!(
        orders(outbox_classes_page(
            run.clone(),
            0,
            10,
            &[EventClass::MeteringEvidence]
        )),
        (vec![2], 3)
    );
    assert_eq!(
        orders(outbox_classes_page(
            run.clone(),
            0,
            10,
            &[EventClass::ObjectCommitted, EventClass::GcHandoff]
        )),
        (vec![1, 3], 3)
    );
    assert_eq!(
        orders(outbox_classes_page(run, 0, 10, &[])),
        (vec![1, 2, 3], 3)
    );
}

/// WP-D3-02 task 2 through a transaction: an unregistered consumer is answered `None` (it registers first); a
/// registration is written once and kept, and another class set for the same consumer is `MD_CONFLICT`. DENY: a
/// registered metering consumer asking for object events is refused before any outbox read (this double's range read
/// would answer `ERR_FEATURE_DISABLED`). ALLOW: its own class reaches the outbox read.
#[test]
fn a_registered_consumer_reads_only_its_classes_and_its_registration_is_kept() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let ck = OutboxConsumerKey {
        consumer_id: "cp023.metering".into(),
        partition: 0,
    };
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        assert_eq!(t.outbox_consumer_after(&ck, &[], 10).await.unwrap(), None);
        assert!(
            t.register_outbox_consumer(&ck, true, &[EventClass::MeteringEvidence], 5)
                .await
                .unwrap()
        );
        t.commit(None).await.unwrap();
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        assert!(
            !t.register_outbox_consumer(&ck, true, &[EventClass::MeteringEvidence], 6)
                .await
                .unwrap()
        );
        assert_eq!(
            code(
                &t.register_outbox_consumer(&ck, true, &[EventClass::ObjectCommitted], 6)
                    .await
                    .unwrap_err()
            ),
            md::MD_CONFLICT
        );
        // DENY: refused on the registration, before the outbox is read
        assert_eq!(
            code(
                &t.outbox_consumer_after(&ck, &[EventClass::ObjectCommitted], 10)
                    .await
                    .unwrap_err()
            ),
            md::MD_SCOPE_VIOLATION
        );
        // ALLOW: the registered class goes on to the outbox read
        assert_eq!(
            code(&t.outbox_consumer_after(&ck, &[], 10).await.unwrap_err()),
            nv_stx_errors::err::ERR_FEATURE_DISABLED
        );
        t.rollback().await.unwrap();
    });
}

#[test]
fn k2_page_and_directory_keys_sit_in_the_object_group_and_the_owner_key_is_plain() {
    // D37 K2: ManifestPage 0x20 and RecordDirectory 0x22 move into their object's ObjectGroup 0xE7 prefix; the
    // RecordOwner 0x2B intent stays a plain namespace key. Bytes written out by hand, then parsed by the
    // registry-driven key validator (an independent reader of the same layout)
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let mut group = vec![0x01, 0x30];
    group.extend_from_slice(&[1; 16]);
    group.extend_from_slice(&[0x2A; 16]);
    let mut plain = group.clone();
    group.push(0xE7);
    group.extend_from_slice(&[0x30; 16]);
    group.extend_from_slice(b"k\x00\x01");
    let (bucket, key) = (id::<BucketId>(0x30), okey(b"k"));
    let page = ManifestPageKey {
        bucket,
        key: key.clone(),
        manifest: id(0x5C),
        page: 7,
    }
    .encode(&s)
    .unwrap();
    let mut want = group.clone();
    want.push(0x20);
    want.extend_from_slice(&[0x5C; 16]);
    want.extend_from_slice(&7u32.to_be_bytes());
    assert_eq!(page, want);
    assert_eq!(validate_key(&page).unwrap().1.name, "ObjectGroup");
    assert_eq!(validate_key(&page).unwrap().0.record_family, 0x20);
    let dir = RecordDirectoryKey {
        bucket,
        key: key.clone(),
        record: id(0x5D),
    }
    .encode(&s)
    .unwrap();
    let mut want = group.clone();
    want.push(0x22);
    want.extend_from_slice(&[0x5D; 16]);
    assert_eq!(dir, want);
    assert_eq!(validate_key(&dir).unwrap().0.record_family, 0x22);
    // the version's release row (grouped by K1) shares the prefix, so a publication's page, directory and version rows
    // are adjacent
    let release = VersionReleaseRowKey {
        bucket,
        key,
        generation: id(0x31),
    }
    .encode(&s)
    .unwrap();
    assert!(release.starts_with(&group));
    let owner = RecordOwnerKey { record: id(0x5D) }.encode(&s).unwrap();
    plain.push(0x2B);
    plain.extend_from_slice(&[0x5D; 16]);
    assert_eq!(owner, plain);
    assert_eq!(validate_key(&owner).unwrap().1.name, "RecordOwner");
}

/// SEAM-24 §3.12.1 (XO ruling (ii) condition 2): the one typed `0x0B` writer puts the dependency and the namespace's
/// coverage as accepted in the same transaction. ALLOW: over no coverage row it writes `Some(accepted_seq)`; over a
/// never-accepted row likewise. PRESERVE: over an accepted row it keeps the first seq (never lowered, never raised past
/// the first). Both keys are the namespace's own (BackupRecord `0xB0`, kinds `0x0C` and `0x0B` with the sub suffix).
#[test]
fn upsert_key_dependency_writes_the_row_and_accepted_coverage_together() {
    use crate::records::backup::{
        BackupCoverage, BackupKeyDependency, RepositoryDependency, RepositoryState,
    };
    let s = scope(0x22, ScopePurpose::ObjectIo).unwrap();
    let ns_id = s.namespace_id().unwrap();
    let ck = BackupCoverageKey { namespace: ns_id };
    let dk = BackupKeyDependencyKey {
        key_id: [0x4B; 16],
        key_version: 3,
    };
    let dep = BackupKeyDependency {
        security_domain: vec![0x0F; 16],
        purpose: 1,
        provider: b"kms-1".to_vec(),
        repositories: vec![RepositoryDependency {
            repository_id: vec![0x22; 16],
            first_seq: 5,
            last_seq: 5,
            state: RepositoryState::Live as i32,
        }],
    };
    let seq = |n| core::num::NonZeroU64::new(n).unwrap();
    let coverage_written = |stored: Option<BackupCoverage>, accepted| {
        let mem = Mem::default();
        if let Some(c) = stored {
            let mut body = Vec::new();
            c.encode_body(&mut body).unwrap();
            mem.rows
                .lock()
                .unwrap()
                .insert(ck.encode(&s).unwrap(), (1, body));
        }
        let mut t = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
        block_on(upsert_key_dependency(
            &mut t,
            ns_id,
            &dk,
            &dep,
            None,
            seq(accepted),
        ))
        .unwrap();
        let find = |k: &[u8]| {
            t.writes
                .iter()
                .find(|(w, _)| w.as_slice() == k)
                .and_then(|(_, b)| b.clone())
        };
        let dep_body = find(&dk.encode(&s).unwrap()).expect("the dependency row is written");
        assert_eq!(BackupKeyDependency::decode_body(&dep_body, 1).unwrap(), dep);
        let c = find(&ck.encode(&s).unwrap()).expect("the coverage row is written");
        BackupCoverage::decode_body(&c, 1)
            .unwrap()
            .first_accepted_seq
    };
    assert_eq!(coverage_written(None, 5), Some(5), "no coverage row");
    assert_eq!(
        coverage_written(
            Some(BackupCoverage {
                first_accepted_seq: None
            }),
            5
        ),
        Some(5),
        "never accepted"
    );
    assert_eq!(
        coverage_written(
            Some(BackupCoverage {
                first_accepted_seq: Some(2)
            }),
            5
        ),
        Some(2),
        "the first stays the first"
    );
    // the keys: family 0xB0, kind 0x0C with the namespace's id; kind 0x0B with key_id and the u64 sub suffix
    let mut tail = vec![0xB0, 0x0C];
    tail.extend_from_slice(ns_id.as_bytes());
    assert!(ck.encode(&s).unwrap().ends_with(&tail));
    let mut tail = vec![0xB0, 0x0B];
    tail.extend_from_slice(&[0x4B; 16]);
    tail.extend_from_slice(&3u64.to_be_bytes());
    assert!(dk.encode(&s).unwrap().ends_with(&tail));
    assert_eq!(
        validate_key(&dk.encode(&s).unwrap()).unwrap().1.name,
        "BackupRecord"
    );
}

/// WP-D2-04 slice 5 review H1: every job family key validates against the generated registry (the one CP-019's
/// commit checks every put against), so a job record family missing from `key-layout.v1.toml` fails here, not on the
/// bed.
#[test]
fn job_family_keys_validate_against_the_registry() {
    let a = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let job = nv_stx_types::id::JobId::from_bytes([0x45; 16]).unwrap();
    let keys = [
        (JobKey { job }.encode(&a).unwrap(), "Job"),
        (
            JobQueueIndexKey {
                state: 8,
                due_ns: 7,
                job,
            }
            .encode(&a)
            .unwrap(),
            "JobQueueIndex",
        ),
        (
            JobIdempotencyKey { key: [0xD1; 32] }.encode(&a).unwrap(),
            "JobIdempotencyIndex",
        ),
    ];
    for (k, name) in keys {
        assert_eq!(validate_key(&k).unwrap().1.name, name);
    }
}

/// S6.23 slice D2-1. DENY: a withdrawal is never a `Committed` marker (INV-MD-60: only the publication writes one) and
/// never a standalone one. ALLOW: [`MarkerPut::withdrawal_of`] is `Abandoned`, names its generation, and passes.
#[test]
fn a_withdrawal_is_an_abandoned_object_marker_only() {
    let bucket = BucketId::from_bytes([0xB1; 16]).unwrap();
    let key = ObjectKey::from_wire_bytes(b"k").unwrap();
    let commit = CommitId::from_bytes([0xC1; 16]).unwrap();
    let generation = InternalGenerationId::from_bytes([0x61; 16]).unwrap();
    let w = MarkerPut::withdrawal_of(bucket, key.clone(), commit, generation);
    assert!(check_withdrawal(&w).is_ok());
    assert_eq!(w.body().outcome, bodies::MarkerOutcome::Abandoned as i32);
    assert_eq!(w.body().generation, generation.as_bytes().to_vec());
    assert_eq!(w.key().commit(), commit);
    let mut committed = w.body().clone();
    committed.outcome = bodies::MarkerOutcome::Committed as i32;
    let c = MarkerPut::object_of(bucket, key, commit, committed);
    assert_eq!(
        check_withdrawal(&c).unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
    let s = MarkerPut::standalone(w.body().clone()).unwrap();
    assert_eq!(
        check_withdrawal(&s).unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// S6.25 (F) D3: the grant purposes through the TEST-ONLY double's transaction (its gate is the one CP-019 asks)
// ---------------------------------------------------------------------------------------------------------------------

const S625F_OWN: &str = "dev-gate/object.committed";

/// A forged OutboxEvent row whose key names any namespace (the shape of [`RogueHead`]).
#[derive(Debug)]
struct RogueOutbox(outbox::OutboxEvent);

impl Record for RogueOutbox {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_OUTBOX_EVENT;
    const SCHEMA_ID: u16 = <outbox::OutboxEvent as Record>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = <outbox::OutboxEvent as Record>::SCHEMA_VERSION;
    type Key = RogueKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        self.0.encode_body(out)
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        outbox::OutboxEvent::decode_body(body, schema_version).map(RogueOutbox)
    }
}

fn s625f_cursor(acked: u64) -> outbox::OutboxConsumer {
    outbox::OutboxConsumer {
        consumer_id: S625F_OWN.into(),
        mandatory: false,
        class_filter: vec!["object.committed".into()],
        max_evidence_version: 0,
        acked_order: acked,
        consumer_fence: 1,
        updated_ns: 1,
        bytes_acked: None,
    }
}

fn s625f_cursor_key(consumer: &str) -> OutboxConsumerKey {
    OutboxConsumerKey {
        consumer_id: consumer.into(),
        partition: 3,
    }
}

fn s625f_grant_scope(ns: u8, purpose: ScopePurpose) -> MetadataScope {
    let consumer = (purpose == ScopePurpose::FeedDelivery).then_some(S625F_OWN);
    MetadataScope::for_grant_test(
        id(1),
        id(ns),
        purpose,
        consumer,
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

fn s625f_marker() -> MarkerPut {
    MarkerPut::standalone(PublicationMarker {
        commit_id: vec![0x44; 16],
        outcome: 1,
        bucket_id: vec![0x14; 16],
        key: b"feed".to_vec(),
        generation: vec![0x45; 16],
        expires_after_ns: 0,
    })
    .unwrap()
}

/// Namespace 0x2A: one event at partition 3 order 1 (id 0x61) with its partition head, the own cursor at acked 0; 0x2B:
/// its own event at the same position (id 0x71). All written under ObjectIo scopes, as publications write them.
fn s625f_seed(mem: &Mem) {
    for (ns, ev) in [(0x2A, 0x61), (0x2B, 0x71)] {
        let s = scope(ns, ScopePurpose::ObjectIo).unwrap();
        block_on(async {
            let mut t = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            t.emit(draft(ev, 3)).await.unwrap();
            if ns == 0x2A {
                t.put_if_revision(&s625f_cursor_key(S625F_OWN), &s625f_cursor(0), None)
                    .unwrap();
            }
            t.commit(None).await.unwrap();
        });
    }
}

fn s625f_event_key(event: u8) -> OutboxEventKey {
    OutboxEventKey {
        partition: 3,
        commit_order: 1,
        event: id(event),
    }
}

/// ALLOW: a grant's OutboxScan scope reads its own namespace's outbox event and its cursor row through the double.
#[test]
fn s625f_allow_outbox_scan_reads_its_own_outbox_and_cursor() {
    let mem = Mem::default();
    s625f_seed(&mem);
    let s = s625f_grant_scope(0x2A, ScopePurpose::OutboxScan);
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let ev = t
            .get::<outbox::OutboxEvent>(&s625f_event_key(0x61))
            .await
            .unwrap()
            .expect("the namespace's own event");
        assert_eq!(ev.record.commit_order, 1);
        let c = t
            .get::<outbox::OutboxConsumer>(&s625f_cursor_key(S625F_OWN))
            .await
            .unwrap()
            .expect("the namespace's cursor");
        assert_eq!(c.record.acked_order, 0);
        // a read-only transaction commits with no marker
        t.commit(None).await.unwrap();
    });
}

/// DENY (a) through the double: an OutboxScan scope reading a non-outbox family (an ObjectHead, refused before the store
/// is asked; the outbox partition head, which exists) is `MD_SCOPE_VIOLATION`, and so are `resolve` and a read snapshot.
#[test]
fn s625f_a_double_outbox_scan_refuses_every_other_family() {
    let mem = Mem::default();
    s625f_seed(&mem);
    let s = s625f_grant_scope(0x2A, ScopePurpose::OutboxScan);
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let e = t
            .get::<ObjectHead>(&ObjectHeadKey {
                bucket: id(0x14),
                key: okey(b"k"),
            })
            .await
            .unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "ObjectHead");
        let e = t
            .get_for_update::<outbox::OutboxPartitionHead>(&OutboxPartitionHeadKey { partition: 3 })
            .await
            .unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "OutboxPartitionHead");
        t.rollback().await.unwrap();
        let e = mem.resolve(&s, &current(0x14, b"k")).await.unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "resolve");
        let e = mem.read_snapshot(&s, None).await.err().unwrap();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "read snapshot");
    });
}

/// DENY (b) through the double: under OutboxScan every write is `MD_SCOPE_VIOLATION`, the cursor included (a CAS
/// forward of the value just read), an outbox emit, a delete and the commit's marker; nothing changes in the store.
#[test]
fn s625f_b_double_outbox_scan_writes_nothing() {
    let mem = Mem::default();
    s625f_seed(&mem);
    let before = mem.rows.lock().unwrap().clone();
    let s = s625f_grant_scope(0x2A, ScopePurpose::OutboxScan);
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let c = t
            .get::<outbox::OutboxConsumer>(&s625f_cursor_key(S625F_OWN))
            .await
            .unwrap()
            .unwrap();
        let e = t
            .put_if_revision(
                &s625f_cursor_key(S625F_OWN),
                &s625f_cursor(1),
                Some(c.revision),
            )
            .unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "cursor CAS");
        let e = t.emit(draft(0x62, 3)).await.unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "emit");
        let e = t
            .delete::<outbox::OutboxEvent>(&s625f_event_key(0x61))
            .unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "outbox delete");
        let e = t.commit(Some(s625f_marker())).await.unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "marker");
    });
    assert_eq!(*mem.rows.lock().unwrap(), before, "nothing was written");
}

/// DENY (c) through the double: another namespace's outbox is never reached under the grant's scope. A typed key is
/// built under the grant's namespace, so namespace 0x2B's event answers exactly as a row that never existed (`None`
/// both); a forged key naming 0x2B is `MD_SCOPE_VIOLATION`, the same answer whether that row exists or not.
#[test]
fn s625f_c_double_another_namespaces_outbox_is_concealed_as_absent() {
    let mem = Mem::default();
    s625f_seed(&mem);
    // the other namespace's event exists, under its own scope
    let theirs = scope(0x2B, ScopePurpose::ObjectIo).unwrap();
    block_on(async {
        let mut t = mem
            .begin(&theirs, TxnOptions::publication(theirs.deadline()))
            .await
            .unwrap();
        assert!(
            t.get::<outbox::OutboxEvent>(&s625f_event_key(0x71))
                .await
                .unwrap()
                .is_some()
        );
        t.rollback().await.unwrap();
    });
    let s = s625f_grant_scope(0x2A, ScopePurpose::OutboxScan);
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let other = t
            .get::<outbox::OutboxEvent>(&s625f_event_key(0x71))
            .await
            .unwrap();
        let missing = t
            .get::<outbox::OutboxEvent>(&s625f_event_key(0x99))
            .await
            .unwrap();
        assert!(other.is_none() && missing.is_none(), "concealed as absent");
        let exists = t
            .get::<RogueOutbox>(&RogueKey {
                namespace: 0x2B,
                family: FAMILY_OUTBOX_EVENT,
            })
            .await
            .unwrap_err();
        let absent = t
            .get::<RogueOutbox>(&RogueKey {
                namespace: 0x2C,
                family: FAMILY_OUTBOX_EVENT,
            })
            .await
            .unwrap_err();
        assert_eq!(code(&exists), md::MD_SCOPE_VIOLATION);
        assert_eq!(code(&exists), code(&absent), "the same answer, row or not");
        // PRESERVE: its own event
        assert!(
            t.get::<outbox::OutboxEvent>(&s625f_event_key(0x61))
                .await
                .unwrap()
                .is_some()
        );
    });
}

/// DENY (g) and PRESERVE through the double: under FeedDelivery another consumer's cursor write and a backwards cursor
/// write are refused and nothing is written; the own cursor's forward CAS commits with the marker.
#[test]
fn s625f_g_double_feed_delivery_moves_only_its_own_cursor_forward() {
    let mem = Mem::default();
    s625f_seed(&mem);
    let s = s625f_grant_scope(0x2A, ScopePurpose::FeedDelivery);
    let before = mem.rows.lock().unwrap().clone();
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let mut other = s625f_cursor(5);
        other.consumer_id = "audit-sealer".into();
        let e = t
            .put_if_revision(&s625f_cursor_key("audit-sealer"), &other, None)
            .unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "another consumer");
        t.rollback().await.unwrap();
        // backwards: the cursor first moves to 4 (PRESERVE), then a write to 2 is refused
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let c = t
            .get_for_update::<outbox::OutboxConsumer>(&s625f_cursor_key(S625F_OWN))
            .await
            .unwrap()
            .unwrap();
        t.put_if_revision(
            &s625f_cursor_key(S625F_OWN),
            &s625f_cursor(4),
            Some(c.revision),
        )
        .unwrap();
        t.commit(Some(s625f_marker())).await.unwrap();
    });
    assert_ne!(
        *mem.rows.lock().unwrap(),
        before,
        "the forward move committed"
    );
    let moved = mem.rows.lock().unwrap().clone();
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let c = t
            .get_for_update::<outbox::OutboxConsumer>(&s625f_cursor_key(S625F_OWN))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(c.record.acked_order, 4);
        let e = t
            .put_if_revision(
                &s625f_cursor_key(S625F_OWN),
                &s625f_cursor(2),
                Some(c.revision),
            )
            .unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "backwards");
        t.rollback().await.unwrap();
    });
    assert_eq!(
        *mem.rows.lock().unwrap(),
        moved,
        "nothing written by the refusals"
    );
}

// ---- S4.2 task 4 slice 3: the §3.15 reuse-pin transaction (`record_pins::pin_record`) through the double ----

use crate::record_pins::{PinRequest, pin_record};
use crate::records::record_directory::{PinKind, RecordOwner, RecordPin};

const PINNED: u8 = 0x61;

fn pin_req(holder: u8, live_generation: u64, expires_ns: Option<i64>) -> PinRequest {
    PinRequest {
        record: RecordId::from_bytes([PINNED; 16]).unwrap(),
        kind: PinKind::Version,
        holder: [holder; 16],
        live_generation,
        created_ns: 10,
        expires_ns,
    }
}

/// Commits `entry` as record `PINNED`'s directory entry and, with `owner`, its RecordOwner `0x2B` row.
fn seed_pinnable(mem: &Mem, s: &MetadataScope, entry: &RecordDirectoryEntry, owner: bool) {
    block_on(async {
        let mut t = mem
            .begin(s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        t.put(&dir_key(PINNED), entry).unwrap();
        if owner {
            t.put(
                &RecordOwnerKey {
                    record: RecordId::from_bytes([PINNED; 16]).unwrap(),
                },
                &RecordOwner {
                    record_id: vec![PINNED; 16],
                    bucket_id: vec![0x4B; 16],
                    key: b"layout/object".to_vec(),
                    generation: vec![0x47; 16],
                    staging_lease: vec![0x4C; 16],
                },
            )
            .unwrap();
        }
        t.commit(None).await.unwrap();
    });
}

/// One committed transaction: `pin_record(req)` then commit.
fn pin_once(mem: &Mem, s: &MetadataScope, req: &PinRequest) -> Result<(), MdError> {
    block_on(async {
        let mut t = mem.begin(s, TxnOptions::publication(s.deadline())).await?;
        pin_record(&mut t, req).await?;
        t.commit(None).await.map(|_| ())
    })
}

fn read_back<R: Record>(mem: &Mem, s: &MetadataScope, k: &R::Key) -> Option<R> {
    block_on(async {
        let mut t = mem
            .begin(s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        t.get::<R>(k).await.unwrap().map(|v| v.record)
    })
}

fn pin_key(holder: u8) -> RecordPinKey {
    RecordPinKey {
        record: RecordId::from_bytes([PINNED; 16]).unwrap(),
        kind: PinKind::Version,
        holder: [holder; 16],
    }
}

/// ALLOW: a pin at the entry's live generation writes the entry (`pin_count_hint + 1`) and the RecordPin row; the same
/// holder's second pin renews its row without counting twice; another holder counts.
#[test]
fn pin_record_writes_the_entry_and_the_pin_row() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    seed_pinnable(&mem, &s, &directory_entry(PINNED), true);
    pin_once(&mem, &s, &pin_req(0x47, 1, Some(20))).unwrap();
    let entry = read_back::<RecordDirectoryEntry>(&mem, &s, &dir_key(PINNED)).unwrap();
    assert_eq!(entry.pin_count_hint, 1);
    assert_eq!(entry.live_generation, 1, "a pin never moves the generation");
    assert_eq!(
        read_back::<RecordPin>(&mem, &s, &pin_key(0x47)).unwrap(),
        RecordPin {
            live_generation_at_pin: 1,
            created_ns: 10,
            expires_ns: Some(20),
        }
    );
    // the same holder again: renewed, not counted twice
    pin_once(&mem, &s, &pin_req(0x47, 1, Some(30))).unwrap();
    let entry = read_back::<RecordDirectoryEntry>(&mem, &s, &dir_key(PINNED)).unwrap();
    assert_eq!(entry.pin_count_hint, 1);
    assert_eq!(
        read_back::<RecordPin>(&mem, &s, &pin_key(0x47))
            .unwrap()
            .expires_ns,
        Some(30)
    );
    // a second holder
    pin_once(&mem, &s, &pin_req(0x48, 1, None)).unwrap();
    let entry = read_back::<RecordDirectoryEntry>(&mem, &s, &dir_key(PINNED)).unwrap();
    assert_eq!(entry.pin_count_hint, 2);
}

/// DENY: another live generation, a record that is not `Protected`, a record with no owner row and an invalid pin
/// body are refused, and nothing is written.
#[test]
fn pin_record_refuses_a_record_it_cannot_pin() {
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    // another live generation (the record was retired or flipped since the writer read it)
    let mem = Mem::default();
    seed_pinnable(&mem, &s, &directory_entry(PINNED), true);
    let before = mem.rows.lock().unwrap().clone();
    for g in [0, 2] {
        assert_eq!(
            code(&pin_once(&mem, &s, &pin_req(0x47, g, None)).unwrap_err()),
            md::MD_CONFLICT,
            "generation {g}"
        );
    }
    // an invalid body (expiry not after creation) at the right generation
    assert_eq!(
        code(&pin_once(&mem, &s, &pin_req(0x47, 1, Some(10))).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(*mem.rows.lock().unwrap(), before, "nothing written");
    // UnderProtected and Retiring (XO ruling: Protected only)
    for state in [ProtectionState::UnderProtected, ProtectionState::Retiring] {
        let mem = Mem::default();
        let e = RecordDirectoryEntry {
            protection_state: state as i32,
            // a Retiring entry carries the GcSnapshot timestamp it was found unreachable at (§3.15)
            retiring_since_ts: (state == ProtectionState::Retiring).then_some(5),
            ..directory_entry(PINNED)
        };
        seed_pinnable(&mem, &s, &e, true);
        assert_eq!(
            code(&pin_once(&mem, &s, &pin_req(0x47, 1, None)).unwrap_err()),
            md::MD_CONFLICT,
            "{state:?}"
        );
        assert!(read_back::<RecordPin>(&mem, &s, &pin_key(0x47)).is_none());
    }
    // no RecordOwner row: no such record in this namespace
    let mem = Mem::default();
    seed_pinnable(&mem, &s, &directory_entry(PINNED), false);
    assert_eq!(
        code(&pin_once(&mem, &s, &pin_req(0x47, 1, None)).unwrap_err()),
        md::MD_CONFLICT
    );
}

/// SEAM-03 INV-MD-43: a pin and a retire that overlap write the same entry, so the second to commit conflicts, in
/// either order.
#[test]
fn pin_record_and_a_retire_on_the_same_entry_never_both_commit() {
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    for pin_first in [true, false] {
        let mem = Mem::default();
        seed_pinnable(&mem, &s, &directory_entry(PINNED), true);
        block_on(async {
            let mut pin = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            let mut retire = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            pin_record(&mut pin, &pin_req(0x47, 1, None)).await.unwrap();
            let e = retire
                .get_for_update::<RecordDirectoryEntry>(&dir_key(PINNED))
                .await
                .unwrap()
                .unwrap()
                .record;
            retire
                .put(
                    &dir_key(PINNED),
                    &RecordDirectoryEntry {
                        protection_state: ProtectionState::Retiring as i32,
                        live_generation: 2,
                        retiring_since_ts: Some(5),
                        ..e
                    },
                )
                .unwrap();
            let (first, second) = if pin_first {
                (pin.commit(None).await, retire.commit(None).await)
            } else {
                (retire.commit(None).await, pin.commit(None).await)
            };
            assert!(first.is_ok(), "pin_first {pin_first}");
            assert_eq!(code(&second.unwrap_err()), md::MD_CONFLICT);
        });
        let pinned = read_back::<RecordPin>(&mem, &s, &pin_key(0x47)).is_some();
        assert_eq!(pinned, pin_first, "the pin row exists only if the pin won");
    }
}

// ---- S4.9 slice 1: releasing a pin (`record_pins::unpin_record`) and the bounded pin read that proves "no pin" ----

use crate::record_pins::{Unpinned, others_pinned, unpin_record};

/// One committed transaction: lock the entry, `unpin_record(pin)`, write the entry back, commit; answers what
/// `unpin_record` reported and the entry it left.
fn unpin_once(
    mem: &Mem,
    s: &MetadataScope,
    pin: &RecordPinKey,
) -> (Unpinned, RecordDirectoryEntry) {
    block_on(async {
        let mut t = mem
            .begin(s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let mut e = t
            .get_for_update::<RecordDirectoryEntry>(&dir_key(PINNED))
            .await
            .unwrap()
            .unwrap()
            .record;
        let u = unpin_record(&mut t, &mut e, pin).await.unwrap();
        t.put(&dir_key(PINNED), &e).unwrap();
        t.commit(None).await.unwrap();
        (u, e)
    })
}

/// ALLOW: two holders pin; releasing one deletes only its row, decrements the hint once and reports the record still
/// pinned; releasing the other leaves hint 0, no row, and "not pinned"; releasing a pin not held changes nothing.
#[test]
fn unpin_record_releases_one_holder_and_reports_the_rest() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    seed_pinnable(&mem, &s, &directory_entry(PINNED), true);
    pin_once(&mem, &s, &pin_req(0x47, 1, None)).unwrap();
    pin_once(&mem, &s, &pin_req(0x48, 1, None)).unwrap();
    let (u, e) = unpin_once(&mem, &s, &pin_key(0x47));
    assert_eq!(
        u,
        Unpinned {
            released: true,
            pinned: true
        }
    );
    assert_eq!(e.pin_count_hint, 1);
    assert!(read_back::<RecordPin>(&mem, &s, &pin_key(0x47)).is_none());
    assert!(read_back::<RecordPin>(&mem, &s, &pin_key(0x48)).is_some());
    let (u, e) = unpin_once(&mem, &s, &pin_key(0x48));
    assert_eq!(
        u,
        Unpinned {
            released: true,
            pinned: false
        }
    );
    assert_eq!(e.pin_count_hint, 0);
    // a pin this holder never held: nothing released, nothing pinned, the hint never goes below 0
    let (u, e) = unpin_once(&mem, &s, &pin_key(0x49));
    assert_eq!(
        u,
        Unpinned {
            released: false,
            pinned: false
        }
    );
    assert_eq!(e.pin_count_hint, 0);
}

/// DENY (nv-stx2's ruling: the hint is never proof): a RecordPin row written WITHOUT its hint update still keeps the
/// record pinned, from the bounded pin read; PRESERVE: the record with no row and hint 0 reads unpinned.
#[test]
fn a_pin_row_without_its_hint_still_pins_the_record() {
    let mem = Mem::default();
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    seed_pinnable(&mem, &s, &directory_entry(PINNED), true);
    let record = RecordId::from_bytes([PINNED; 16]).unwrap();
    let lone = |mem: &Mem| {
        block_on(async {
            let mut t = mem
                .begin(&s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            let _ = t
                .get_for_update::<RecordDirectoryEntry>(&dir_key(PINNED))
                .await
                .unwrap();
            others_pinned(&mut t, record, &[]).await.unwrap()
        })
    };
    assert!(!lone(&mem), "no row, hint 0: not pinned");
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        t.put(
            &pin_key(0x50),
            &RecordPin {
                live_generation_at_pin: 1,
                created_ns: 10,
                expires_ns: None,
            },
        )
        .unwrap();
        t.commit(None).await.unwrap();
    });
    let entry = read_back::<RecordDirectoryEntry>(&mem, &s, &dir_key(PINNED)).unwrap();
    assert_eq!(entry.pin_count_hint, 0, "harness: the hint was not updated");
    assert!(lone(&mem), "the row alone keeps the record pinned");
    let (u, _) = unpin_once(&mem, &s, &pin_key(0x47));
    assert!(
        u.pinned,
        "releasing another holder never retires past the row"
    );
    // the read is bounded to the record's own prefix: another record's pin never counts
    let other = RecordId::from_bytes([PINNED + 1; 16]).unwrap();
    let theirs = block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        t.record_pins_locked(other, 16).await.unwrap()
    });
    assert!(theirs.is_empty());
    // the limit rule: 0 and above 16 are refused before the store
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        for bad in [0, 17] {
            assert_eq!(
                code(&t.record_pins_locked(record, bad).await.unwrap_err()),
                md::MD_KEY_MALFORMED
            );
        }
    });
}

/// S2.7 (nv-stx3's L1), DENY: an InstallationAdmin scope with no tenant (only a test can build one) gets no gate, so
/// it never takes the system audit header; ALLOW: the same purpose for one tenant gets its gate.
#[test]
fn s27_a_tenantless_installation_admin_scope_gets_no_gate() {
    let commit = CommitId::from_bytes([0xC7; 16]).unwrap();
    let d = Deadline::after(Instant::now(), Duration::from_secs(5));
    let tenantless = MetadataScope::admin_audit(ScopePurpose::InstallationAdmin, None, commit, d);
    let e = crate::scope_gate::ScopeGate::new(&tenantless).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION);
    let tenant = TenantId::from_bytes([0x61; 16]).unwrap();
    let own = MetadataScope::for_test_installation_admin(
        tenant,
        commit,
        d,
        PrincipalId::from_bytes([0x71; 16]).unwrap(),
    );
    assert!(crate::scope_gate::ScopeGate::new(&own).is_ok());
}

/// S2.7 task 3 lend (the tenant installation enable and disable): under `InstallationAdmin` an installation `0x07` row
/// is written only if absent or by a compare-and-set at the revision read. ALLOW: insert-if-absent and a CAS replace.
/// DENY: a plain put of the installation (`MD_SCOPE_VIOLATION`), and the AdminIdempotency `0x0B` record stays
/// insert-only (a CAS overwrite and a plain put are refused).
#[test]
fn s27ti_an_installation_admin_scope_replaces_an_installation_only_by_compare_and_set() {
    use crate::records::idempotency::{IdempotencyRecord, idem_key_of};
    use crate::records::tenant_installation::TenantInstallation;
    let commit = CommitId::from_bytes([0xC7; 16]).unwrap();
    let d = Deadline::after(Instant::now(), Duration::from_secs(5));
    let tenant = TenantId::from_bytes([0x61; 16]).unwrap();
    let actor = PrincipalId::from_bytes([0x71; 16]).unwrap();
    let scope = MetadataScope::for_test_installation_admin(tenant, commit, d, actor);
    let install = TenantInstallation {
        install_id: vec![0x42; 16],
        generation: 2,
        release_digest: vec![0xD1; 32],
        schema_digest: vec![0; 32],
        allowed_hooks: vec![1],
        desired_state: 2,
        effective_state: 6,
        revocation_floor: 0,
    };
    let ik = TenantInstallationKey {
        install: nv_stx_types::id::InstallationId::from_bytes([0x42; 16]).unwrap(),
    }
    .encode(&scope)
    .unwrap();
    let rec = AdminIdempotencyRecord(IdempotencyRecord {
        actor_id: actor.as_bytes().to_vec(),
        key_fingerprint: vec![7; 8],
        binding_digest: vec![0xD7; 32],
        operation: "tenants.plugin_installations.disable".into(),
        status: 200,
        etag_revision: Some(2),
        commit_id: commit.as_bytes().to_vec(),
        audit_event_id: vec![0xAE; 16],
        audit_partition: 0,
        audit_commit_order: 2,
        committed_unix_ms: 1_800_000_000_000,
        resource_id: vec![0x42; 16],
        answer: Vec::new(),
    });
    let rk = AdminIdempotencyKey {
        actor_id: *actor.as_bytes(),
        idem_key: idem_key_of(&[7; 8]),
    }
    .encode(&scope)
    .unwrap();
    let mut gate = crate::scope_gate::ScopeGate::new(&scope).unwrap();
    // ALLOW
    assert!(gate.put(&ik, &install, Some(None)).is_ok());
    assert!(gate.put(&ik, &install, Some(Some(1))).is_ok());
    assert!(gate.put(&rk, &rec, Some(None)).is_ok());
    // DENY
    assert_eq!(
        code(&gate.put(&ik, &install, None).unwrap_err()),
        md::MD_SCOPE_VIOLATION
    );
    for expected in [None, Some(Some(1))] {
        assert_eq!(
            code(&gate.put(&rk, &rec, expected).unwrap_err()),
            md::MD_SCOPE_VIOLATION,
            "{expected:?}"
        );
    }
}

/// S3.6 task 1 (SEAM-03 condition C2), DENY: a tenantless InstallationAdmin scope gets no installation range from the
/// codec (nor a gate, above), and a scanned key under another tenant's installation header does not parse under the
/// scope; ALLOW: the scope's own tenant's range and its own installation key.
#[test]
fn s36_a_tenantless_installation_admin_scope_has_no_installation_range() {
    use crate::records::tenant_installation::TenantInstallation;
    let commit = CommitId::from_bytes([0xC7; 16]).unwrap();
    let d = Deadline::after(Instant::now(), Duration::from_secs(5));
    let tenantless = MetadataScope::admin_audit(ScopePurpose::InstallationAdmin, None, commit, d);
    let e = ScopedRange::<TenantInstallation>::family()
        .bounds(&tenantless)
        .unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION);
    let actor = PrincipalId::from_bytes([0x71; 16]).unwrap();
    let a = MetadataScope::for_test_installation_admin(
        TenantId::from_bytes([0x61; 16]).unwrap(),
        commit,
        d,
        actor,
    );
    let b = MetadataScope::for_test_installation_admin(
        TenantId::from_bytes([0x62; 16]).unwrap(),
        commit,
        d,
        actor,
    );
    let r = ScopedRange::<TenantInstallation>::family()
        .bounds(&a)
        .unwrap();
    let key = TenantInstallationKey {
        install: nv_stx_types::id::InstallationId::from_bytes([0x42; 16]).unwrap(),
    };
    let own = key.encode(&a).unwrap();
    assert!(own.starts_with(&r.start) && own < r.end);
    assert_eq!(TenantInstallationKey::decode_under(&a, &own).unwrap(), key);
    let foreign = key.encode(&b).unwrap();
    assert!(TenantInstallationKey::decode_under(&a, &foreign).is_err());
    assert!(foreign < r.start || foreign >= r.end);
}

// ---- S4.3 PR-B: the SupersedingEnvelope `0x26` codec (SEAM-03 §3.6.3 L817; SEAM-04 OD-PF-18 (b))

use crate::records::record_directory::SupersedingEnvelope;

/// A well-formed row naming key ID `[0x0D; 16]` version `v` (KeyRef v1: key ID at 72..88, version big-endian at 88..96).
fn superseding(v: u64) -> SupersedingEnvelope {
    let mut key_ref = vec![0x11u8; 96];
    key_ref[72..88].copy_from_slice(&[0x0D; 16]);
    key_ref[88..96].copy_from_slice(&v.to_be_bytes());
    SupersedingEnvelope {
        key_context: vec![0x4B; 40],
        wrapped_dek_value: vec![0x77; 72],
        key_ref,
        commit_ts: 9,
        at_ms: 1,
    }
}

fn superseding_key(record: u8, key_id: u8, v: u64) -> SupersedingEnvelopeKey {
    SupersedingEnvelopeKey {
        record: RecordId::from_bytes([record; 16]).unwrap(),
        key_id: [key_id; 16],
        key_version: v,
    }
}

/// ALLOW: a well-formed row round-trips through the body codec. DENY: each malformed body is `MD_VALUE_MALFORMED` on
/// encode and on decode, never a default: KEY_CONTEXT not 40 bytes, an empty or over-512-byte WRAPPED_DEK, a `key_ref`
/// that is not 96 bytes or names a zero key ID or version 0, and `commit_ts` 0; an unknown schema version is refused.
#[test]
fn superseding_envelope_body_refuses_every_malformed_field() {
    let good = superseding(2);
    let mut body = Vec::new();
    good.encode_body(&mut body).unwrap();
    assert_eq!(SupersedingEnvelope::decode_body(&body, 1).unwrap(), good);
    assert!(
        SupersedingEnvelope::decode_body(&body, 2).is_err(),
        "an unknown schema version"
    );
    type Break = fn(&mut SupersedingEnvelope);
    let breaks: [(&str, Break); 7] = [
        ("key_context 39 bytes", |r| {
            r.key_context.pop();
        }),
        ("wrapped_dek_value empty", |r| r.wrapped_dek_value.clear()),
        ("wrapped_dek_value 513 bytes", |r| {
            r.wrapped_dek_value = vec![1; 513];
        }),
        ("key_ref 95 bytes", |r| {
            r.key_ref.pop();
        }),
        ("key_ref zero key id", |r| r.key_ref[72..88].fill(0)),
        ("key_ref version 0", |r| r.key_ref[88..96].fill(0)),
        ("commit_ts 0", |r| r.commit_ts = 0),
    ];
    for (name, brk) in breaks {
        let mut bad = superseding(2);
        brk(&mut bad);
        let mut out = Vec::new();
        assert!(bad.encode_body(&mut out).is_err(), "{name}: encoded");
        let raw = prost::Message::encode_to_vec(&bad);
        let e = SupersedingEnvelope::decode_body(&raw, 1).unwrap_err();
        assert_eq!(code(&e), md::MD_VALUE_MALFORMED, "{name}");
    }
}

/// ALLOW: a record's rows sort by key ID and then newest version first, all inside `ScopedRange::of_record`, and a key
/// decodes back to itself. DENY: another record's row lies outside the range; key version 0 is refused on encode; R9
/// holds only for the key whose key ID and version the row's `key_ref` names.
#[test]
fn superseding_envelope_keys_sort_newest_first_under_their_record_and_obey_r9() {
    let s = scope(0x2A, ScopePurpose::ObjectIo).unwrap();
    let enc = |k: &SupersedingEnvelopeKey| k.encode(&s).unwrap();
    let (v3, v2, other) = (
        enc(&superseding_key(0x31, 0x0D, 3)),
        enc(&superseding_key(0x31, 0x0D, 2)),
        enc(&superseding_key(0x32, 0x0D, 3)),
    );
    assert!(v3 < v2, "the newer version sorts first");
    let range =
        ScopedRange::<SupersedingEnvelope>::of_record(&RecordId::from_bytes([0x31; 16]).unwrap())
            .bounds(&s)
            .unwrap();
    for k in [&v3, &v2] {
        assert!(
            range.start <= *k && *k < range.end,
            "the record's row is in its range"
        );
    }
    assert!(
        !(range.start <= other && other < range.end),
        "another record's row is not"
    );
    assert_eq!(
        SupersedingEnvelopeKey::decode_under(&s, &v2).unwrap(),
        superseding_key(0x31, 0x0D, 2)
    );
    assert!(
        superseding_key(0x31, 0x0D, 0).encode(&s).is_err(),
        "version 0"
    );
    let row = superseding(2);
    assert!(row.owns_key(&v2).unwrap());
    assert!(!row.owns_key(&v3).unwrap(), "another version");
    assert!(
        !row.owns_key(&enc(&superseding_key(0x31, 0x0E, 2))).unwrap(),
        "another key id"
    );
}

/// DENY (S4.3 PR-B, the trait addition's default; nv-stx's SEAM-03 ruling, 15 November 2026): a `ReadSnapshot` that
/// implements no range read refuses `scan` with `ERR_FEATURE_DISABLED`, never an empty answer a GET could read as "no
/// superseding row". The ALLOW half (CP-019's range within one snapshot) is cp-019's
/// `scan_reads_one_records_rows_newest_first_inside_its_namespace`.
#[test]
fn a_snapshot_without_a_range_read_refuses_scan() {
    struct PointOnly(MetadataScope);
    impl ReadSnapshot for PointOnly {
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
            Ok(None)
        }
    }
    let mut snap = PointOnly(scope(0x2A, ScopePurpose::ObjectIo).unwrap());
    let record = RecordId::from_bytes([0x31; 16]).unwrap();
    let e = block_on(snap.scan::<SupersedingEnvelope>(&ScopedRange::of_record(&record), 1))
        .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::err::ERR_FEATURE_DISABLED);
    // (S4.3 PR-C C1) the census reads' defaults refuse too, never an empty page in place of a read (INV-MD-19)
    for part in [CensusPart::Plain, CensusPart::Grouped] {
        let e = block_on(snap.scan_directory_census(part, None, 1)).unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::err::ERR_FEATURE_DISABLED);
    }
    let e = block_on(snap.scan_staging_leases(None, 1)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::err::ERR_FEATURE_DISABLED);
}

/// (S4.32 S6r PR C, nv-stx-6e's L1) The outbox draft of a `top.protection.rows_lost` event in `s`'s namespace by the
/// system actor `storage`, with `action`, as storage's `lost_rows::audit::draft` builds it.
fn rows_lost_draft(s: &MetadataScope, event: u8, action: u32) -> OutboxEventDraft {
    use nv_stx_telemetry::audit::proto::{
        self as tp, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
        mode_stamp::Mode,
    };
    let scope_t = tp::TelemetryScope {
        kind: tp::ScopeKind::Namespace as i32,
        tenant_id: s.tenant_id().unwrap().as_bytes().to_vec(),
        namespace_id: s.namespace_id().unwrap().as_bytes().to_vec(),
        ..Default::default()
    };
    let ev = tp::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: vec![event; 16],
        kind_code: nv_stx_telemetry::audit::kinds::TOP_PROTECTION_ROWS_LOST,
        stream: Some(tp::AuditStreamRef {
            scope: Some(scope_t.clone()),
            stream_kind: tp::StreamKind::T1 as i32,
            partition: vec![0, 0],
        }),
        occurred_unix_ns: 1_800_000_000_000_000_000,
        clock: Some(tp::ClockQualityStamp {
            state: tp::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(tp::AuditSource {
            source: Some(Source::Live(tp::LiveSource {
                node_id: vec![0x6E; 16],
                service: "storage".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(tp::Actor {
            actor: Some(ActorForm::System(tp::SystemActor {
                service: "storage".into(),
            })),
        }),
        target: Some(tp::AuditTarget {
            scope: Some(scope_t),
            ..Default::default()
        }),
        action,
        outcome: Some(tp::AuditOutcome {
            outcome: Some(Outcome::Succeeded(tp::Succeeded {})),
        }),
        mode: Some(tp::ModeStamp {
            mode: Some(Mode::Production(tp::Production {})),
        }),
        ..Default::default()
    };
    OutboxEventDraft {
        event_id: id(event),
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: 7,
        commit_id: None,
        policy_generation: 1,
        trace_id: None,
        data: nv_stx_telemetry::audit::encode(&ev).unwrap(),
    }
}

/// (S4.32 S6r PR C, nv-stx-6e's L1) At commit, through the in-memory double that commits as CP-019 does (the gate's
/// `at_commit` after any marker): ALLOW the `emit` of one rows-lost event (event and head move together), twice, the
/// head advancing by one each time; DENY (`MD_SCOPE_VIOLATION`, nothing stored) the event without its head move, the
/// head move without its event, and an empty commit; DENY an event of action 157 at its write.
#[test]
fn s432_s6r_c_l1_a_protection_audit_commit_lands_its_event_and_head_move_together() {
    let mem = Mem::default();
    let s = MetadataScope::for_test_protection_audit(
        id(1),
        id(0x2A),
        id(0x58),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    );
    let head_key = OutboxPartitionHeadKey { partition: 0 };
    let begin = || block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    let stored_head = || {
        let k = head_key.encode(&s).unwrap();
        mem.rows.lock().unwrap().get(&k).map(|(rev, body)| {
            let h = outbox::OutboxPartitionHead::decode_body(
                body,
                <outbox::OutboxPartitionHead as Record>::SCHEMA_VERSION,
            )
            .unwrap();
            (h.next_order, *rev)
        })
    };
    let rows = || mem.rows.lock().unwrap().len();
    // ALLOW: emit, as storage's lost-rows record does, then the self-marked commit
    for (event, want) in [(0x61, 1), (0x62, 2)] {
        let mut t = begin();
        let pos = block_on(t.emit(rows_lost_draft(&s, event, 155))).unwrap();
        assert_eq!(pos.commit_order, want);
        block_on(t.commit(None)).unwrap();
        assert_eq!(stored_head().unwrap().0, want + 1);
    }
    let before = rows();
    // DENY: the event alone (inserted at the head's next order, read first as emit does; the head never moved)
    let mut t = begin();
    let read = block_on(t.get_for_update::<outbox::OutboxPartitionHead>(&head_key))
        .unwrap()
        .unwrap();
    assert_eq!(read.record.next_order, 3);
    let ev = rows_lost_draft(&s, 0x63, 156);
    let body = outbox::OutboxEvent {
        id: ev.event_id.as_bytes().to_vec(),
        r#type: outbox::event_type(ev.class),
        time_ns: ev.time_ns,
        partition: 0,
        commit_order: 3,
        policy_generation: 1,
        data: ev.data,
        ..outbox::OutboxEvent::default()
    };
    t.put_if_revision(
        &OutboxEventKey {
            partition: 0,
            commit_order: 3,
            event: ev.event_id,
        },
        &body,
        None,
    )
    .unwrap();
    let e = block_on(t.commit(None)).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "an event alone");
    // DENY: the head move alone (read, advanced by one at its revision)
    let mut t = begin();
    let read = block_on(t.get_for_update::<outbox::OutboxPartitionHead>(&head_key))
        .unwrap()
        .unwrap();
    let moved = outbox::OutboxPartitionHead {
        next_order: read.record.next_order + 1,
        ..read.record.clone()
    };
    t.put_if_revision(&head_key, &moved, Some(read.revision))
        .unwrap();
    let e = block_on(t.commit(None)).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "a head move alone");
    // DENY: a commit that wrote nothing
    let e = block_on(begin().commit(None)).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "an empty commit");
    // DENY: action 157 is refused at its write, before any commit
    let mut t = begin();
    let e = block_on(t.emit(rows_lost_draft(&s, 0x64, 157))).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "action 157");
    block_on(t.rollback()).unwrap();
    // nothing refused was stored: the head is where the two ALLOWs left it
    assert_eq!(rows(), before);
    assert_eq!(stored_head().unwrap().0, 3);
}
