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
    ClusterId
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
            principal: principal(),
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
    let m = PublicationMarkerKey { commit: id(0x33) }
        .encode(&s)
        .unwrap();
    assert_eq!(validate_key(&m).unwrap().1.name, "PublicationMarker");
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
}

struct MemTxn<'a> {
    mem: &'a Mem,
    scope: MetadataScope,
    start: u64,
    reads: Vec<(Vec<u8>, Option<u64>)>,
    writes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

impl MetadataAuthority for Mem {
    type Txn<'a> = MemTxn<'a>;
    fn begin(
        &self,
        scope: &MetadataScope,
        opts: TxnOptions,
    ) -> impl Future<Output = Result<MemTxn<'_>, MdError>> + Send {
        let r = opts.check().map(|()| {
            let start = *self.ts.lock().unwrap();
            MemTxn {
                mem: self,
                scope: scope.clone(),
                start,
                reads: vec![],
                writes: vec![],
            }
        });
        async move { r }
    }
    fn resolve(
        &self,
        scope: &MetadataScope,
        sel: &ObjectSelector,
    ) -> impl Future<Output = Result<VersionRecordView, MdError>> + Send {
        let r = (|| {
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
        let rows = self.mem.rows.lock().unwrap();
        let found = rows.get(&key).cloned();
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
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError> {
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        self.writes.push((k.encode(&self.scope)?, Some(body)));
        Ok(())
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.reads.push((key, expected));
        self.put(k, v)
    }
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        self.writes.push((k.encode(&self.scope)?, None));
        Ok(())
    }
    fn guard(&mut self, g: Guard) -> impl Future<Output = Result<(), MdError>> + Send {
        let r = match g {
            Guard::NamespaceEpoch { expected } if expected == self.scope.namespace_epoch() => {
                Ok(())
            }
            Guard::NamespaceEpoch { .. } => Err(conflict()),
            _ => Ok(()),
        };
        async move { r }
    }
    fn commit(
        self,
        marker: Option<PublicationMarker>,
    ) -> impl Future<Output = Result<CommitOutcome, MdError>> + Send {
        let r = (|| {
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
                let commit =
                    CommitId::from_bytes(<[u8; 16]>::try_from(m.commit_id.as_slice()).unwrap())
                        .unwrap();
                let mut body = Vec::new();
                m.encode_body(&mut body)?;
                writes.push((
                    PublicationMarkerKey { commit }.encode(&self.scope)?,
                    Some(body),
                ));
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
        protection: vec![0xA5; 4], // test filler for SEAM-06's bytes (R5), never decoded by MD
    }
}

fn publish(
    mem: &Mem,
    s: &MetadataScope,
    gen_: InternalGenerationId,
    commit: u8,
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
            &version(&gen_, seq),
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
                }),
                head_revision: head.map_or(1, |h| h.revision + 1),
                last_commit_id: vec![commit; 16],
            },
        )?;
        t.commit(Some(PublicationMarker {
            commit_id: vec![commit; 16],
            outcome: 1,
            bucket_id: bucket.as_bytes().to_vec(),
            key: b"k".to_vec(),
            generation: gen_.as_bytes().to_vec(),
            expires_after_ns: 1,
        }))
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
            }),
            head_revision: 2,
            last_commit_id: vec![0x52; 16],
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
