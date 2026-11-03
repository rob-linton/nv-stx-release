//! X5-b2 publication tests (D36-X5 plan §7). The oracle for every body is the metadata crate's own validation: the
//! in-memory double stores what `Record::encode_body` accepts, so a body SEAM-03 refuses fails the publication.
//! PRESERVE: a first and a second PUT publish the exact record set, with R8 revisions, `version-protection.v1` bytes
//! and the SEAM-05 pipeline digest. DENY: an untiled length, a foreign-namespace receipt, a lost head race and a failed
//! commit publish nothing and return no outcome (SEAM-05 INV-IO-01).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_encoded_store::store::Representation as StoreRepresentation;
use nv_stx_errors::{Deadline, md};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_metadata::authority::{Guard, ObjectSelector, Record, RecordKey, VersionRecordView};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    EndpointBinding, OperationCode, StorageFormatVersion,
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
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::repr::ReprTag as DmReprTag;
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

// ---------------------------------------------------------------- the in-memory MetadataAuthority double

#[derive(Default)]
pub(crate) struct Store {
    rows: BTreeMap<Vec<u8>, (Vec<u8>, u64)>, // key bytes -> (body bytes, revision)
    pub(crate) markers: Vec<PublicationMarker>,
    pub(crate) fail_commit: bool,
}

#[derive(Clone, Default)]
pub(crate) struct Mem(pub(crate) Arc<Mutex<Store>>);

enum Op {
    Put(Vec<u8>, Vec<u8>, Option<Option<u64>>), // key, body, expected revision (None = unconditional)
}

pub(crate) struct MemTxn {
    store: Arc<Mutex<Store>>,
    scope: MetadataScope,
    ops: Vec<Op>,
}

impl MetadataAuthority for Mem {
    type Txn<'a> = MemTxn;
    async fn begin(&self, scope: &MetadataScope, _o: TxnOptions) -> Result<MemTxn, NvStxError> {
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

impl MemTxn {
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
    fn queue<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        exp: Option<Option<u64>>,
    ) -> Result<(), NvStxError> {
        let mut body = Vec::new();
        // the oracle: SEAM-03's own body validation
        v.encode_body(&mut body)?;
        self.ops.push(Op::Put(k.encode(&self.scope)?, body, exp));
        Ok(())
    }
}

impl GuardedTxn for MemTxn {
    fn start_ts(&self) -> u64 {
        1
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, NvStxError> {
        self.read(k)
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, NvStxError> {
        self.read(k)
    }
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), NvStxError> {
        self.queue(k, v, None)
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), NvStxError> {
        self.queue(k, v, Some(expected))
    }
    fn delete<R: Record>(&mut self, _k: &R::Key) -> Result<(), NvStxError> {
        Err(refuse(err::ERR_UNSUPPORTED))
    }
    async fn guard(&mut self, _g: Guard) -> Result<(), NvStxError> {
        Err(refuse(err::ERR_FEATURE_DISABLED))
    }
    async fn commit(self, marker: Option<PublicationMarker>) -> Result<CommitOutcome, NvStxError> {
        let mut s = self.store.lock().unwrap();
        if s.fail_commit {
            // as CP-019 reports it: outcome unknown, reconciled by the CommitId (SEAM-20 INV-ERR-13)
            let m = marker.as_ref().unwrap();
            let commit = CommitId::from_bytes(m.commit_id.as_slice().try_into().unwrap()).unwrap();
            return Err(nv_stx_metadata::authority::ambiguous_commit(&commit));
        }
        // every conditional write is checked first; any miss aborts the whole transaction
        for Op::Put(k, _, exp) in &self.ops {
            if let Some(exp) = exp
                && s.rows.get(k).map(|(_, r)| *r) != *exp
            {
                return Err(refuse(md::MD_CONFLICT));
            }
        }
        if let Some(m) = &marker
            && s.markers.iter().any(|x| x.commit_id == m.commit_id)
        {
            return Err(refuse(md::MD_CONFLICT));
        }
        for Op::Put(k, b, _) in self.ops {
            let rev = s.rows.get(&k).map_or(1, |(_, r)| r + 1);
            s.rows.insert(k, (b, rev));
        }
        if let Some(m) = marker {
            s.markers.push(m);
        }
        Ok(CommitOutcome::Committed { commit_ts: 42 })
    }
    async fn rollback(self) -> Result<(), NvStxError> {
        Ok(())
    }
}

// ---------------------------------------------------------------- a kernel-minted context

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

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
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(4).unwrap(),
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
    let b = bucket_ctx();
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

fn receipt(id: u8, len: u64, namespace: u8) -> DurabilityReceipt {
    DurabilityReceipt {
        receipt_version: 1,
        record_id: RecordId::from_bytes([id; 16]).unwrap(),
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([namespace; 16]).unwrap(),
        security_domain: SecurityDomainId::from_bytes([15; 16]).unwrap(),
        node: NodeId::from_bytes([8; 16]).unwrap(),
        locator: RecordLocatorV1 {
            span_len: 4096,
            offset: u64::from(id) * 4096,
            segment_generation: 1,
            pool_id: [0x31; 16],
            allocation_id: [0x32; 16],
            segment_id: [0x33; 16],
            prefix_crc: 7,
        },
        allocation_generation: 1,
        logical_length: len,
        stored_length: len + 64,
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

fn request<'a>(
    ctx: &'a RequestContext,
    gen_byte: u8,
    receipts: &'a [DurabilityReceipt],
    len: u64,
) -> PublishRequest<'a> {
    PublishRequest {
        ctx,
        key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
        generation: InternalGenerationId::from_bytes([gen_byte; 16]).unwrap(),
        commit_id: CommitId::from_bytes([gen_byte.wrapping_add(0x50); 16]).unwrap(),
        manifest_id: ManifestId::from_bytes([gen_byte.wrapping_add(0x60); 16]).unwrap(),
        receipts,
        logical_length: len,
        etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
        committed_at_ns: 1_762_000_000_000_000_000,
        published_under: None,
    }
}

pub(crate) fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

pub(crate) fn head(md: &Mem, ctx: &RequestContext) -> Versioned<ObjectHead> {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let t = MemTxn {
        store: md.0.clone(),
        scope,
        ops: vec![],
    };
    t.read::<ObjectHead>(&ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
    })
    .unwrap()
    .unwrap()
}

// ---------------------------------------------------------------- tests

/// PRESERVE: a first PUT of two records publishes version 1, head revision 1 (R8), the version-protection.v1
/// no-lock bytes, the SEAM-05 pipeline digest, one directory entry per record and the marker.
#[test]
fn preserve_first_publication_writes_the_record_set() {
    let ctx = context();
    let md = Mem::default();
    let rs = [receipt(1, 4096, 2), receipt(2, 100, 2)];
    let out = block_on(publish(&md, &request(&ctx, 0x11, &rs, 4196))).unwrap();
    assert_eq!(out.version_seq, 1);
    assert_eq!(out.commit_ts, 42);
    let h = head(&md, &ctx);
    assert_eq!((h.revision, h.record.head_revision), (1, 1));
    assert_eq!(h.record.current, vec![0x11; 16]);
    let set = build(&request(&ctx, 0x11, &rs, 4196), None).unwrap();
    assert_eq!(
        set.version.protection,
        VersionProtection::no_lock(None).to_cbe_vec()
    );
    assert_eq!(
        set.version.representation.as_ref().unwrap().pipeline_digest,
        pipeline_digest(&bucket_ctx(), RECORD_FORMAT_VERSION).to_vec()
    );
    assert_eq!(set.directory.len(), 2);
    let s = md.0.lock().unwrap();
    assert_eq!(s.markers.len(), 1);
    // head, version, order, release, page and two directory entries
    assert_eq!(s.rows.len(), 7);
}

/// PRESERVE: a second PUT over the head bumps the sequence and the head revision (R8) and keeps the first version.
#[test]
fn preserve_second_publication_follows_r8() {
    let ctx = context();
    let md = Mem::default();
    let r1 = [receipt(1, 10, 2)];
    block_on(publish(&md, &request(&ctx, 0x11, &r1, 10))).unwrap();
    let r2 = [receipt(2, 20, 2)];
    let out = block_on(publish(&md, &request(&ctx, 0x12, &r2, 20))).unwrap();
    assert_eq!(out.version_seq, 2);
    let h = head(&md, &ctx);
    assert_eq!((h.revision, h.record.head_revision), (2, 2));
    assert_eq!(h.record.current, vec![0x12; 16]);
    assert_eq!(md.0.lock().unwrap().markers.len(), 2);
}

/// PRESERVE: an empty object publishes with no record (SEAM-04: a ROOT leaf with zero entries).
#[test]
fn preserve_empty_object_publishes() {
    let ctx = context();
    let md = Mem::default();
    let out = block_on(publish(&md, &request(&ctx, 0x11, &[], 0))).unwrap();
    assert_eq!(out.version_seq, 1);
}

/// DENY: receipts that do not tile the declared length publish nothing.
#[test]
fn deny_untiled_length_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    let rs = [receipt(1, 10, 2)];
    let e = block_on(publish(&md, &request(&ctx, 0x11, &rs, 11))).unwrap_err();
    assert_eq!(e.code(), err::ERR_MALFORMED_MESSAGE);
    let s = md.0.lock().unwrap();
    assert!(s.rows.is_empty() && s.markers.is_empty());
}

/// DENY: a receipt of another namespace never reaches a publication (INV-IO-14).
#[test]
fn deny_foreign_namespace_receipt_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    let rs = [receipt(1, 10, 9)];
    let e = block_on(publish(&md, &request(&ctx, 0x11, &rs, 10))).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert!(md.0.lock().unwrap().rows.is_empty());
}

/// DENY: a head that moved after the read (a lost race) fails the conditional head write; nothing is published and
/// the conflict is the store's, never a precondition failure (INV-IO-52).
#[test]
fn deny_lost_head_race_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    let r1 = [receipt(1, 10, 2)];
    block_on(publish(&md, &request(&ctx, 0x11, &r1, 10))).unwrap();
    // a set built over a stale (absent) head expects no head, but one exists
    let r2 = [receipt(2, 10, 2)];
    let stale = build(&request(&ctx, 0x12, &r2, 10), None).unwrap();
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let mut t = block_on(md.begin(&scope, TxnOptions::publication(ctx.deadline()))).unwrap();
    t.put_if_revision(&stale.head_key, &stale.head, stale.base_revision)
        .unwrap();
    let e = block_on(t.commit(Some(stale.marker))).unwrap_err();
    assert_eq!(e.code(), md::MD_CONFLICT);
    assert_eq!(md.0.lock().unwrap().markers.len(), 1);
}

/// DENY (M-ack): an undetermined commit returns the store's error and no outcome; nothing is acknowledged.
#[test]
fn deny_failed_commit_returns_no_outcome() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().fail_commit = true;
    let rs = [receipt(1, 10, 2)];
    let e = block_on(publish(&md, &request(&ctx, 0x11, &rs, 10))).unwrap_err();
    assert_eq!(e.code(), md::MD_AMBIGUOUS_COMMIT);
    // the caller reconciles by this publication's CommitId, never by a replay (INV-IO-21)
    let want = u128::from_be_bytes([0x11u8.wrapping_add(0x50); 16]);
    assert_eq!(
        e.reconcile(),
        Some(&nv_stx_errors::ReconcileRef::Commit { commit_id: want })
    );
    let s = md.0.lock().unwrap();
    assert!(s.rows.is_empty() && s.markers.is_empty());
}
