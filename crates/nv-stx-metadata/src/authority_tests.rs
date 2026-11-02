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
//! - T5 (0.11) trace: hand-laid SEAM-18 §3.13 v1 bytes (and non-v1 bytes) are carried verbatim; a trace naming
//!   another namespace never changes the scope's keys.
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

/// SEAM-18 §3.13 `TraceContext` v1, laid out by hand from the table (the oracle is the seam text, not the telemetry
/// codec): version 1, flags (bit0 sampled), scope_kind 3 (namespace), reserved 0, trace_id[16], parent_span_id[8],
/// sample_rate_ppm u32 big-endian.
fn v1_trace(trace_id: [u8; 16], parent_span: [u8; 8], ppm: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = 0x01;
    b[1] = 0x01;
    b[2] = 0x03;
    b[4..20].copy_from_slice(&trace_id);
    b[20..28].copy_from_slice(&parent_span);
    b[28..32].copy_from_slice(&ppm.to_be_bytes());
    b
}

fn scope_traced(ns: u8, purpose: ScopePurpose, trace: [u8; 32]) -> Result<MetadataScope, MdError> {
    MetadataScope::from_parts(
        ScopeParts {
            tenant: id(1),
            namespace: id(ns),
            principal: principal(),
            policy_generation: PolicyGeneration::new(4).unwrap(),
            namespace_epoch: NamespaceEpoch::new(2).unwrap(),
            deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
            trace: TraceContextBytes::from_v1_bytes(trace),
        },
        purpose,
    )
}

fn scope(ns: u8, purpose: ScopePurpose) -> Result<MetadataScope, MdError> {
    scope_traced(ns, purpose, v1_trace([0x77; 16], [0x88; 8], 1_000_000))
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

/// T5 (0.11): the trace is carried verbatim and never scopes anything (§3.7a `TraceContextBytes`; INV-MD-02).
/// - PRESERVE: hand-laid SEAM-18 §3.13 v1 bytes come back byte for byte. Bytes that are not a valid v1 come back too:
///   MD does not decode, so it does not refuse.
/// - DENY: a trace naming namespace B (`scope_kind` 3, `trace_id` = B's ID) on a namespace-A scope still builds A's
///   keys. Two A scopes that differ only in their trace build identical keys.
#[test]
fn t5_trace_is_carried_verbatim_and_never_scopes() {
    let t = v1_trace(
        [0x4B; 16],
        [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80],
        250_000,
    );
    assert_eq!(&t[..4], &[0x01, 0x01, 0x03, 0x00]);
    assert_eq!(&t[28..], &[0x00, 0x03, 0xD0, 0x90]);
    let s = scope_traced(0x2A, ScopePurpose::ObjectIo, t).unwrap();
    assert_eq!(s.trace().as_bytes(), &t);
    assert_eq!(s.trace(), TraceContextBytes::from_v1_bytes(t));
    let mut not_v1 = t;
    not_v1[0] = 0x02;
    not_v1[3] = 0xFF;
    let s2 = scope_traced(0x2A, ScopePurpose::ObjectIo, not_v1).unwrap();
    assert_eq!(s2.trace().as_bytes(), &not_v1);

    let k = ObjectHeadKey {
        bucket: id(0x30),
        key: okey(b"photos/a.jpg"),
    };
    let claims_b = v1_trace([0x2B; 16], [0x2B; 8], 1);
    let a_claims_b = scope_traced(0x2A, ScopePurpose::ObjectIo, claims_b).unwrap();
    let ka = k.encode(&a_claims_b).unwrap();
    assert_eq!(validate_key(&ka).unwrap().0.namespace, Some([0x2A; 16]));
    assert_ne!(
        ka,
        k.encode(&scope(0x2B, ScopePurpose::ObjectIo).unwrap())
            .unwrap()
    );
    assert_eq!(ka, k.encode(&s).unwrap());
    assert_eq!(ka, k.encode(&s2).unwrap());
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
