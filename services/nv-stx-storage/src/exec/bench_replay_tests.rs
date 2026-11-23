//! The bench arm (A) crash replay's rule and its R1-R3, R5 tests (`small-put-parity-replay.md` §7), over a metadata
//! double: the heads as the replay port reads them, the publications it records, and the markers they leave.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::Representation;
use nv_stx_errors::{Deadline, NvStxError, io, md};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_format::object_meta::{MetaAudit, ObjectMetaV1};
use nv_stx_identity::decision::signers::AdmissionSigners;
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, DecisionMode, MemberKey,
    NamespaceScope as DecisionNamespaces, Separation, ServiceScope, ServiceTerms, sign_decision,
};
#[cfg(feature = "bed-config-source")]
use nv_stx_identity::revocation::RevocationView;
use nv_stx_kernel::authority::{LiveNamespace, LocalService, mint_recovery_context};
use nv_stx_metadata::authority::OutboxEventDraft;
use nv_stx_types::DomainError;

#[cfg(feature = "bed-config-source")]
use crate::acceptor::{OwnAdmission, bed_system_clock};
use crate::own_admission::{NotAdmitted, OwnInputs};
#[cfg(feature = "bed-config-source")]
use crate::own_admission::{Revocation, admitted_at};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::Cbe;
use nv_stx_types::context::{
    AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary, RequestContext,
    StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, NamespaceEpoch,
    PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{AuditEventKind, BucketId, IdKind, OutboxEventKind, TypedId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::repr::ReprTag;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use nv_stx_object_io::pipeline::publication::ChunkIds;
use nv_stx_object_io::pipeline::reconcile::MarkerState;

use super::bench_ack::Job;
use super::bench_replay::{
    Decision, EventIds, Head, LOCK_SETTLE_PASSES, LOCK_SETTLE_PAUSE, RecoveryLive, ReplayPort,
    Replayed, Settled, decide, replay_namespace, settle_until_clear,
};

// MASTER_PLAN S6.25: exactly one object.committed event and one job per acked one-sync PUT, over the real publication
mod committed_once;
// MASTER_PLAN S6.23: a crashed cluster node's restart replay, over the real publication and the q90 window rows
#[cfg(feature = "bed-config-source")]
pub(super) mod restart_cluster;

pub(crate) fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(n),
    }
}

const NS: u8 = 0xA1;
pub(crate) const BUCKET: u8 = 0x14;
const OTHER_BUCKET: u8 = 0x15;

fn principal() -> PrincipalContext {
    PrincipalContext {
        principal: tid(0x08),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tid(0x01)),
        credential: CredentialRef {
            id: tid(0x07),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(tid(0x12)),
    }
}

fn bucket_ctx(b: u8) -> BucketContext {
    BucketContext {
        bucket: tid(b),
        bucket_generation: BucketGeneration::new(1).unwrap(),
        pipeline_generation: PipelineGeneration::new(1).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    }
}

pub(crate) fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x05),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x0A),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// Namespace NS's live view, owning BUCKET only.
pub(crate) fn live() -> RecoveryLive {
    RecoveryLive {
        local: local(),
        // admitted now (the probe's ALLOW), given explicitly
        admission: Some(local().admission),
        scope: ns(NS),
        namespace: Some(LiveNamespace {
            profile: NamespaceProfileRef {
                profile_id: tid(0x09),
                profile_version: ProfileVersion::new(3).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            policy_generation: PolicyGeneration::new(4).unwrap(),
            storage_format: StorageFormatVersion(1),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        }),
        buckets: HashMap::from([(tid(BUCKET), bucket_ctx(BUCKET))]),
        versioned: Default::default(),
    }
}

/// A 1-sync meta of `key` in `bucket`, generation and commit `g`, answered at `at`, with its carrier's receipt.
pub(crate) fn meta(bucket: u8, key: &[u8], g: u8, at: i64) -> (ObjectMetaV1, DurabilityReceipt) {
    let mut id = [0u8; 16];
    id[15] = g;
    let mut commit = [0xC0u8; 16];
    commit[15] = g;
    let mut b = [0u8; 16];
    b[15] = bucket;
    let m = ObjectMetaV1 {
        bucket: b,
        generation: id,
        commit_id: commit,
        manifest_id: [0x4D; 16],
        policy_generation: 4,
        placement_generation: 1,
        committed_at_ns: at,
        logical_length: 65_536,
        sha256: Some([g; 32]),
        etag: b"\"e\"".to_vec(),
        key: key.to_vec(),
        content_type: b"application/octet-stream".to_vec(),
        principal: principal().to_cbe_vec(),
        user_metadata: Vec::new(),
        tags: Vec::new(),
        records: Vec::new(),
        carrier_is_object: true,
        // E3: v2, the T1 event's request and event IDs (the PUT's own, drawn before its answer)
        audit: Some(MetaAudit {
            request_id: carried_request(g),
            audit_event_id: carried_event(g),
        }),
        part: None,
        complete: None,
        earlier: Vec::new(),
        chain: None,
        condition: None,
        dedup_key_version: None,
    };
    let tag = |code| ReprTag { code, version: 1 };
    let r = DurabilityReceipt {
        receipt_version: 1,
        record_id: tid(0x60 + g),
        tenant: tid(0x01),
        namespace: tid(NS),
        security_domain: tid(0x0F),
        node: tid(0x05),
        locator: RecordLocatorV1 {
            span_len: 73_728,
            offset: 8192 * u64::from(g),
            segment_generation: 1,
            pool_id: [0x31; 16],
            allocation_id: [0x32; 16],
            segment_id: [0x33; 16],
            prefix_crc: 7,
        },
        allocation_generation: 1,
        logical_length: 65_536,
        stored_length: 65_536,
        prefix_crc32c: 7,
        payload_crc32c: 2,
        representation: Representation {
            representation_version: 1,
            chunking: tag(0x0301),
            checksum_code: 1,
            compression: tag(0x0101),
            encryption: tag(0x0201),
        },
        flush_profile: FlushProfile::XfsBufferedFdatasync,
        qualification: Qualification::DevelopmentOnly,
        sync_seq: 0,
        writer_epoch: 1,
        staging_lease_id: tid(0x70),
        provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
        scope_capability: tid(0x71),
    };
    (m, r)
}

/// The request ID a v2 meta of generation `g` carries.
fn carried_request(g: u8) -> [u8; 16] {
    let mut b = [0x52u8; 16];
    b[15] = g;
    b
}

/// The T1 event ID a v2 meta of generation `g` carries.
fn carried_event(g: u8) -> [u8; 16] {
    let mut b = [0xA3u8; 16];
    b[15] = g;
    b
}

/// One recorded publication: key, generation, commit and the first half of the verdict digest.
type Published = (Vec<u8>, [u8; 16], [u8; 16], [u8; 16]);

/// The metadata double: the head of each key, the markers committed, and every publication the replay ran.
#[derive(Default)]
struct Md {
    heads: RefCell<HashMap<(BucketId, Vec<u8>), Head>>,
    markers: RefCell<BTreeSet<[u8; 16]>>,
    /// Commits withdrawn earlier (an `Abandoned` marker).
    abandoned: RefCell<BTreeSet<[u8; 16]>>,
    published: RefCell<Vec<Published>>,
    /// E3: each publication's T1 event inputs, `(event_id, request_id)`, as the publication's event takes them.
    audit: RefCell<Vec<([u8; 16], [u8; 16])>>,
    contexts: RefCell<Vec<(NamespaceScope, BucketId, PrincipalContext)>>,
    /// The batched head read: `None` answers an error (the default, as a port without one), `Some(true)` answers from
    /// `heads`, `Some(false)` answers one entry short.
    batched: Cell<Option<bool>>,
    /// The per-object head reads the replay made.
    head_reads: Cell<u32>,
    /// Every lock settle, batched read and per-object head read, in call order.
    events: RefCell<Vec<&'static str>>,
    /// The lock settle fails.
    settle_fails: Cell<bool>,
    /// Per-object head reads still to fail (a TiKV or PD blip at start).
    head_fails: Cell<u32>,
    /// Publications still to fail with `ERR_INTERNAL` (an RNG failure inside the publication: the node's fault).
    publish_fails: Cell<u32>,
    /// S6.24 slice 3: publications still to be refused by a writer lock (`LK_LOCK_HELD`, nothing written).
    lock_refuses: Cell<u32>,
    /// q87 MP2b: each Complete carrier's payload by record ID, as the store returns it.
    carriers: RefCell<HashMap<[u8; 16], Vec<u8>>>,
    /// q87 MP2b: the root page of each Complete published.
    completes: RefCell<Vec<Vec<u8>>>,
    /// q87 MP2b: the upload of each quarantined Complete held.
    holds: RefCell<Vec<[u8; 16]>>,
    /// S6.23 slice D2-1: the quarantined commits the replay noted for their key's DELETE.
    given_up: super::bench_replay::GivenUp,
    /// Every quarantine audit committed: the lent context's scope and principal, and the draft.
    audits: RefCell<Vec<(NamespaceScope, PrincipalContext, OutboxEventDraft)>>,
    /// Quarantine audit writes still to fail (a TiKV blip).
    audit_fails: Cell<u32>,
    /// q79 slice 4: each v5 carrier's checked earlier receipts, by the carrier's record ID, as `serve` reads them.
    earlier: RefCell<HashMap<[u8; 16], Vec<DurabilityReceipt>>>,
    /// q79 slice 4: every publication's receipts, in object order.
    bodies: RefCell<Vec<Vec<DurabilityReceipt>>>,
    /// q79 (#2186): the v5 carriers whose earlier records the replay asked for.
    earlier_reads: Cell<u32>,
    /// q79 C5: each v6 carrier's walked chain (receipts in object order, chunk IDs), by the carrier's record ID.
    chains: RefCell<HashMap<[u8; 16], ChainWalk>>,
    /// q79 C5: the v6 carriers whose chain the replay asked for.
    chain_reads: Cell<u32>,
    /// q79 C5: every publication's chunk IDs and whether it carried a staged handoff event ID.
    chunk_jobs: RefCell<Vec<(Vec<ChunkIds>, bool)>>,
    /// q79 C5: the quarantined v6 carriers the replay handed over for their DELETE's chunk withdrawal.
    given_up_chains: Cell<u32>,
    /// S6.24 slice 1 (d): the port spy, every `seen` the replay made, `(bucket, key)` in call order.
    seen: RefCell<Vec<(BucketId, Vec<u8>)>>,
    /// S6.24 slice 1 (d): every bucket the replay noted as left unpublished for a later start.
    left: RefCell<Vec<BucketId>>,
    /// S6.21 gap 3e: the publications asked under a carrier's condition (`Job::conditional`).
    conditional_jobs: Cell<u32>,
    /// S6.21 gap 3f(i) A: each record's DEDUP_FINGERPRINT value as its verified header holds it (`None`: no such
    /// TLV), by record ID; a record not in the map does not read back (as `serve`'s reader answers it).
    fingerprints: RefCell<HashMap<[u8; 16], Option<Vec<u8>>>>,
    /// S6.21 gap 3f(i) A: the fingerprint reads the replay made.
    fingerprint_reads: Cell<u32>,
    /// S6.21 gap 3f(i) A: every publication's dedup rows, in order.
    dedups: RefCell<Vec<Option<nv_stx_object_io::pipeline::dedup::DedupRows>>>,
}

/// A v6 carrier's walked chain, as `walk_chain` returns it.
type ChainWalk = (Vec<DurabilityReceipt>, Vec<ChunkIds>);

impl ReplayPort for Md {
    fn seen(&self, _: &RequestContext, bucket: BucketId, key: &ObjectKey) {
        self.seen
            .borrow_mut()
            .push((bucket, key.as_bytes().to_vec()));
    }
    fn left_unpublished(&self, bucket: BucketId) {
        self.left.borrow_mut().push(bucket);
    }
    fn given_up(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
        commit: nv_stx_types::id::CommitId,
        generation: nv_stx_types::id::InternalGenerationId,
        upload: Option<nv_stx_types::id::UploadId>,
    ) {
        self.given_up.note(bucket, key, commit, generation, upload);
    }
    fn settle_locks(&self, scope: &NamespaceScope) -> Result<Settled, NvStxError> {
        assert_eq!(*scope, ns(NS));
        self.events.borrow_mut().push("settle");
        if self.settle_fails.get() {
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        Ok(Settled {
            passes: 1,
            before: 0,
            left: 0,
        })
    }

    fn current_generations(
        &self,
        scope: &NamespaceScope,
        keys: &[(BucketId, ObjectKey)],
    ) -> Result<Vec<Option<[u8; 16]>>, NvStxError> {
        assert_eq!(*scope, ns(NS));
        self.events.borrow_mut().push("batch");
        let mut out: Vec<Option<[u8; 16]>> = keys
            .iter()
            .map(|(b, k)| {
                self.heads
                    .borrow()
                    .get(&(*b, k.as_bytes().to_vec()))
                    .map(|h| h.generation)
            })
            .collect();
        match self.batched.get() {
            None => Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build()),
            Some(true) => Ok(out),
            Some(false) => {
                out.pop();
                Ok(out)
            }
        }
    }

    fn head(
        &self,
        _: &RequestContext,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<Head>, NvStxError> {
        self.head_reads.set(self.head_reads.get() + 1);
        self.events.borrow_mut().push("head");
        if self.head_fails.get() > 0 {
            self.head_fails.set(self.head_fails.get() - 1);
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        Ok(self
            .heads
            .borrow()
            .get(&(bucket, key.as_bytes().to_vec()))
            .copied())
    }

    fn earlier(
        &self,
        _earlier: &[nv_stx_format::object_meta::MetaEarlierRecord],
        carrier: &DurabilityReceipt,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        self.earlier_reads.set(self.earlier_reads.get() + 1);
        self.earlier
            .borrow()
            .get(carrier.record_id.as_bytes())
            .cloned()
            // as `MdReplay` answers a carrier whose records were not all read and checked
            .ok_or_else(|| NvStxError::builder(io::IO_INTEGRITY_FAILURE).build())
    }

    fn chain(
        &self,
        _chain: &nv_stx_format::object_meta::MetaChain,
        _earlier: &[nv_stx_format::object_meta::MetaEarlierRecord],
        carrier: &DurabilityReceipt,
    ) -> Result<ChainWalk, NvStxError> {
        self.chain_reads.set(self.chain_reads.get() + 1);
        self.chains
            .borrow()
            .get(carrier.record_id.as_bytes())
            .cloned()
            // as `MdReplay` answers a carrier whose chain does not check
            .ok_or_else(|| NvStxError::builder(io::IO_INTEGRITY_FAILURE).build())
    }

    fn fingerprint(
        &self,
        record: &DurabilityReceipt,
        _carrier: &DurabilityReceipt,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        self.fingerprint_reads.set(self.fingerprint_reads.get() + 1);
        self.fingerprints
            .borrow()
            .get(record.record_id.as_bytes())
            .cloned()
            .ok_or_else(|| NvStxError::builder(nv_stx_errors::err::ERR_NOT_AVAILABLE).build())
    }

    fn given_up_chain(&self, m: &ObjectMetaV1, _carrier: &DurabilityReceipt) {
        assert!(m.chain.is_some());
        self.given_up_chains.set(self.given_up_chains.get() + 1);
    }

    fn carrier(&self, receipt: &DurabilityReceipt) -> Result<Vec<u8>, NvStxError> {
        self.carriers
            .borrow()
            .get(receipt.record_id.as_bytes())
            .cloned()
            .ok_or_else(|| NvStxError::builder(nv_stx_errors::err::ERR_NOT_AVAILABLE).build())
    }

    fn hold(&self, ctx: &RequestContext, m: &ObjectMetaV1) -> Result<(), NvStxError> {
        assert_eq!(*ctx.scope(), ns(NS));
        self.holds.borrow_mut().push(m.complete.unwrap().upload_id);
        Ok(())
    }

    fn publish(&self, job: &Job) -> Result<crate::exec::bench_ack::Published, NvStxError> {
        if let Some(c) = &job.complete {
            self.completes.borrow_mut().push(c.root_page.clone());
        }
        self.bodies.borrow_mut().push(job.ready.receipts().to_vec());
        self.dedups.borrow_mut().push(job.ready.dedup().cloned());
        self.chunk_jobs
            .borrow_mut()
            .push((job.chunks.clone(), job.staged_event_id.is_some()));
        if self.publish_fails.get() > 0 {
            self.publish_fails.set(self.publish_fails.get() - 1);
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build());
        }
        if self.lock_refuses.get() > 0 {
            self.lock_refuses.set(self.lock_refuses.get() - 1);
            return Err(NvStxError::builder(nv_stx_errors::lk::LK_LOCK_HELD).build());
        }
        // the marker is written expected absent: an existing one refuses the publication
        if self.markers.borrow().contains(job.commit_id.as_bytes()) {
            return Err(NvStxError::builder(io::IO_PUBLISH_CONFLICT).build());
        }
        // S6.21 gap 3e: a conditional job's guard (`IfNoneMatchAnyOlderThan`, object-io's `g3_moved`) over a head of
        // another generation: refused `IO_SELECTION_MOVED`, which `settle_held` answers `ConditionRefused`
        if job.conditional() {
            self.conditional_jobs.set(self.conditional_jobs.get() + 1);
            let moved = self
                .heads
                .borrow()
                .get(&(job.put.bucket, job.put.key.as_bytes().to_vec()))
                .is_some_and(|h| h.generation != *job.put.generation.as_bytes());
            if moved {
                return Ok(crate::exec::bench_ack::Published::ConditionRefused);
            }
        }
        self.markers.borrow_mut().insert(*job.commit_id.as_bytes());
        self.heads.borrow_mut().insert(
            (job.put.bucket, job.put.key.as_bytes().to_vec()),
            Head {
                generation: *job.put.generation.as_bytes(),
                committed_at_ns: Some(job.committed_at_ns),
            },
        );
        self.published.borrow_mut().push((
            job.put.key.as_bytes().to_vec(),
            *job.put.generation.as_bytes(),
            *job.commit_id.as_bytes(),
            *job.verdict
                .digest()
                .expect("digest")
                .first_chunk::<16>()
                .unwrap(),
        ));
        self.audit.borrow_mut().push((
            *job.audit_event_id.as_bytes(),
            *job.ctx.request_id().as_bytes(),
        ));
        self.contexts
            .borrow_mut()
            .push((*job.ctx.scope(), job.put.bucket, *job.ctx.principal()));
        Ok(crate::exec::bench_ack::Published::Committed)
    }

    fn marker(&self, job: &Job) -> Result<MarkerState, NvStxError> {
        let c = job.commit_id.as_bytes();
        Ok(if self.abandoned.borrow().contains(c) {
            MarkerState::Abandoned
        } else if self.markers.borrow().contains(c) {
            MarkerState::Committed
        } else {
            MarkerState::Absent
        })
    }

    fn audit_quarantine(
        &self,
        scope_ctx: &RequestContext,
        draft: OutboxEventDraft,
    ) -> Result<(), NvStxError> {
        if self.audit_fails.get() > 0 {
            self.audit_fails.set(self.audit_fails.get() - 1);
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        self.audits
            .borrow_mut()
            .push((*scope_ctx.scope(), *scope_ctx.principal(), draft));
        Ok(())
    }
}

fn run(md: &Md, metas: Vec<(ObjectMetaV1, DurabilityReceipt)>) -> Result<Replayed, NvStxError> {
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = 0u8;
    let mut ids = || -> Result<EventIds, NvStxError> {
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    replay_namespace(md, &live(), metas, &dl, &mut ids, &mut |_| false)
}

/// [`run`] over `live`.
fn run_on(
    md: &Md,
    live: &RecoveryLive,
    metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
) -> Result<Replayed, NvStxError> {
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = 0u8;
    let mut ids = || -> Result<EventIds, NvStxError> {
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    replay_namespace(md, live, metas, &dl, &mut ids, &mut |_| false)
}

/// S6.24 slice 1 (d): [`live`] with BUCKET's versioning Enabled (any state but Unversioned takes the versioned rule).
pub(crate) fn versioned_live() -> RecoveryLive {
    RecoveryLive {
        versioned: std::collections::HashSet::from([tid(BUCKET)]),
        ..live()
    }
}

fn gen_id(g: u8) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[15] = g;
    id
}

/// The §3 rule: no head or an older one publishes; the meta's own version is current; a head as new or newer, or of
/// unknown age, is never overwritten.
#[test]
fn the_rule_publishes_only_over_no_head_or_an_older_one() {
    let h = |g, at| {
        Some(Head {
            generation: gen_id(g),
            committed_at_ns: at,
        })
    };
    assert_eq!(decide(gen_id(1), 100, None), Decision::Publish);
    assert_eq!(decide(gen_id(1), 100, h(2, Some(99))), Decision::Publish);
    assert_eq!(decide(gen_id(1), 100, h(1, Some(100))), Decision::Current);
    assert_eq!(
        decide(gen_id(1), 100, h(2, Some(100))),
        Decision::Superseded
    );
    assert_eq!(
        decide(gen_id(1), 100, h(2, Some(101))),
        Decision::Superseded
    );
    assert_eq!(decide(gen_id(1), 100, h(2, None)), Decision::Superseded);
}

/// T1 (R1): an answered PUT whose publication never committed is published by the replay, with its own generation,
/// commit and digest, under a context of its namespace, its bucket and the PUT's principal.
#[test]
fn t1_an_unpublished_answered_put_is_published() {
    let md = Md::default();
    let n = run(&md, vec![meta(BUCKET, b"k1", 1, 100)]).unwrap();
    assert_eq!(n.published, 1);
    assert_eq!(
        *md.published.borrow(),
        vec![(
            b"k1".to_vec(),
            gen_id(1),
            meta(BUCKET, b"k1", 1, 100).0.commit_id,
            [1; 16]
        )]
    );
    assert_eq!(
        *md.contexts.borrow(),
        vec![(ns(NS), tid(BUCKET), principal())]
    );
    assert_eq!(
        md.heads.borrow()[&(tid(BUCKET), b"k1".to_vec())].generation,
        gen_id(1)
    );
}

/// The lock a crashed publication left (#1503 crash test, 8 November 2026: TxnNotFound on the ObjectHead primary until
/// it cleared): `step` answers `MD_CONFLICT` for the next `left` calls, then the store answers as `md`.
struct OrphanLock<'a> {
    md: &'a Md,
    step: &'static str,
    left: std::cell::Cell<u32>,
}

impl OrphanLock<'_> {
    fn locked(&self, step: &'static str) -> Result<(), NvStxError> {
        if step == self.step && self.left.get() > 0 {
            self.left.set(self.left.get() - 1);
            return Err(NvStxError::builder(nv_stx_errors::md::MD_CONFLICT).build());
        }
        Ok(())
    }
}

impl ReplayPort for OrphanLock<'_> {
    fn head(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<Head>, NvStxError> {
        self.locked("head")?;
        self.md.head(ctx, bucket, key)
    }
    fn publish(&self, job: &Job) -> Result<crate::exec::bench_ack::Published, NvStxError> {
        self.locked("publish")?;
        self.md.publish(job)
    }
    fn marker(&self, job: &Job) -> Result<MarkerState, NvStxError> {
        self.locked("marker")?;
        self.md.marker(job)
    }
}

fn run_waiting(
    port: &dyn ReplayPort,
    metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    wait: &mut dyn FnMut(u32) -> bool,
) -> Result<Replayed, NvStxError> {
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = 0u8;
    let mut ids = || -> Result<EventIds, NvStxError> {
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    replay_namespace(port, &live(), metas, &dl, &mut ids, wait)
}

/// A crashed publication's orphan lock is waited out, at any step: the replay completes and publishes each answered
/// PUT exactly once, after as many waits as the lock held.
#[test]
fn an_orphan_lock_of_a_crashed_publication_is_waited_out_and_the_replay_completes() {
    for step in ["head", "marker", "publish"] {
        let md = Md::default();
        let lock = OrphanLock {
            md: &md,
            step,
            left: std::cell::Cell::new(3),
        };
        let mut waits = Vec::new();
        let n = run_waiting(
            &lock,
            vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 101)],
            &mut |a| {
                waits.push(a);
                true
            },
        )
        .unwrap();
        assert_eq!(n.published, 2, "{step}");
        assert_eq!(
            waits,
            vec![0, 1, 2],
            "{step}: one wait per conflict, attempts counted"
        );
        assert_eq!(
            md.published.borrow().len(),
            2,
            "{step}: never published twice"
        );
    }
}

/// A lock that never clears fails the start closed once the wait gives up (the next start tries again), and nothing
/// is published past it; an error that is not a conflict is never waited on.
#[test]
fn a_lock_that_never_clears_fails_the_replay_closed_and_other_errors_are_never_waited() {
    let md = Md::default();
    let lock = OrphanLock {
        md: &md,
        step: "head",
        left: std::cell::Cell::new(u32::MAX),
    };
    let mut waits = 0u32;
    let e = run_waiting(&lock, vec![meta(BUCKET, b"k1", 1, 100)], &mut |_| {
        waits += 1;
        waits < 5
    })
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_CONFLICT);
    assert_eq!(waits, 5);
    assert!(md.published.borrow().is_empty());
    // not a conflict: an unpublished 2-sync meta fails closed at once
    let mut two = meta(BUCKET, b"k2", 2, 101);
    two.0.carrier_is_object = false;
    let mut waited = false;
    let e = run_waiting(&md, vec![two], &mut |_| {
        waited = true;
        true
    })
    .unwrap_err();
    assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE);
    assert!(!waited);
    // the budget: a start past it never waits again
    let past = Instant::now()
        .checked_sub(super::bench_replay::CONFLICT_BUDGET)
        .unwrap();
    assert!(!super::bench_replay::conflict_wait(past)(0));
}

/// T2 (R3): a second replay over the same blocks publishes nothing (each version is current), and a meta whose
/// object was published then removed (no head, its marker committed) is settled, never published twice.
#[test]
fn t2_replay_is_idempotent() {
    let md = Md::default();
    let metas = vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 101)];
    assert_eq!(run(&md, metas.clone()).unwrap().published, 2);
    assert_eq!(md.audit.borrow().len(), 2, "one T1 event per publication");
    let again = run(&md, metas.clone()).unwrap();
    assert_eq!((again.published, again.current), (0, 2));
    assert_eq!(md.published.borrow().len(), 2);
    // E3: the publication already landed (Current): no second event
    assert_eq!(md.audit.borrow().len(), 2);
    // k2 deleted since (its head gone, its marker stays, as after io.w6.after_commit_before_reply's lost reply):
    // settled by the marker, no second event
    md.heads.borrow_mut().remove(&(tid(BUCKET), b"k2".to_vec()));
    let third = run(&md, metas).unwrap();
    assert_eq!((third.published, third.current, third.settled), (0, 1, 1));
    assert_eq!(md.published.borrow().len(), 2);
    assert_eq!(md.audit.borrow().len(), 2);
}

/// S6.20 E3 (SEAM-18 INV-TEL-02), the replay half: a v2 meta is published with the T1 event ID and request ID it
/// carries, never the fresh IDs the start drew (`run`'s `ids` answers event IDs 1, 2, ...), and nothing is counted as
/// reminted. Red on the pre-E3 replay (a fresh event ID; the request ID made from the CommitId).
#[test]
fn e3_a_v2_meta_replays_the_event_and_request_it_carries() {
    let md = Md::default();
    let n = run(
        &md,
        vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 101)],
    )
    .unwrap();
    assert_eq!((n.published, n.v1_audit_ids_reminted), (2, 0));
    assert_eq!(
        *md.audit.borrow(),
        vec![
            (carried_event(1), carried_request(1)),
            (carried_event(2), carried_request(2)),
        ]
    );
}

/// A writer for [`logged`]: every line a subscriber writes, kept.
#[cfg(feature = "bed-config-source")]
#[derive(Clone, Default)]
struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(feature = "bed-config-source")]
impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `f`'s result and every line it logged at WARN or above, as plain text (no colour).
#[cfg(feature = "bed-config-source")]
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let out = tracing::subscriber::with_default(sub, f);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// `f`'s result and every line it logged at WARN or above, one event per line, in a build with no fmt subscriber
/// (tracing-subscriber is the bed's): `exec::tests::captured`, filtered to the same levels.
#[cfg(not(feature = "bed-config-source"))]
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let (out, text) = super::tests::captured(f);
    let text = text
        .lines()
        .filter(|l| l.starts_with("WARN ") || l.starts_with("ERROR "))
        .collect::<Vec<_>>()
        .join("\n");
    (out, text)
}

/// S6.20 E3, a v1 meta (written before E3: no audit IDs; owner addendum, ruling A3 replaced): the start does not fail.
/// The meta is published as before, with a fresh event ID (the start's) and the CommitId-derived request ID, and is
/// named: one WARN per such meta (no key, no bucket) and the `v1_audit_ids_reminted` count. SEAM-18's envelope has no
/// replayed-event marker (`source` is live or an SSH/OS/console reconciliation; origin bit1 is the actor's recovery
/// role), so the marker is an owed SEAM-18 row. PRESERVE: a v2 meta in the same replay keeps its own IDs and is not
/// counted; a v1 meta whose publication already landed is not counted again.
#[test]
fn e3_a_v1_meta_is_replayed_with_a_reminted_event_named_and_counted() {
    let md = Md::default();
    let (mut old, r) = meta(BUCKET, b"OLD-KEY", 1, 100);
    old.audit = None;
    let commit = old.commit_id;
    let (n, log) = logged(|| {
        run(
            &md,
            vec![(old.clone(), r.clone()), meta(BUCKET, b"new", 2, 101)],
        )
    });
    let n = n.unwrap();
    assert_eq!((n.published, n.v1_audit_ids_reminted), (2, 1));
    let audit = md.audit.borrow().clone();
    // the v1 meta (first in answer order): the start's first fresh ID, the CommitId as its request ID
    assert_eq!(audit[0], (*tid::<AuditEventKind>(1).as_bytes(), commit));
    // the v2 meta keeps its own
    assert_eq!(audit[1], (carried_event(2), carried_request(2)));
    let warns: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("a v1 OBJECT_META carries no audit IDs"))
        .collect();
    assert_eq!(warns.len(), 1, "{log}");
    assert!(warns[0].contains("WARN"), "{log}");
    assert!(!warns[0].contains("OLD-KEY"), "no key in the line: {log}");
    // the v1 meta's publication landed: a second start counts and warns nothing
    let (again, log) = logged(|| run(&md, vec![(old, r)]));
    assert_eq!(again.unwrap().v1_audit_ids_reminted, 0);
    assert!(!log.contains("a v1 OBJECT_META"), "{log}");
}

/// T3 (R2): an older answered PUT never replaces a newer current version, and two pending PUTs of one key end with
/// the later one current whatever the scan order.
#[test]
fn t3_an_older_put_never_replaces_a_newer_version() {
    let md = Md::default();
    md.heads.borrow_mut().insert(
        (tid(BUCKET), b"k".to_vec()),
        Head {
            generation: gen_id(9),
            committed_at_ns: Some(200),
        },
    );
    let n = run(&md, vec![meta(BUCKET, b"k", 1, 100)]).unwrap();
    assert_eq!((n.published, n.superseded), (0, 1));
    assert_eq!(
        md.heads.borrow()[&(tid(BUCKET), b"k".to_vec())].generation,
        gen_id(9)
    );
    // two unpublished answers of one key, the later one scanned first
    let md = Md::default();
    let n = run(
        &md,
        vec![meta(BUCKET, b"j", 3, 300), meta(BUCKET, b"j", 2, 250)],
    )
    .unwrap();
    assert_eq!(n.published, 2);
    assert_eq!(
        md.heads.borrow()[&(tid(BUCKET), b"j".to_vec())].generation,
        gen_id(3)
    );
}

/// S6.21 gap 3e: `meta` with the condition section `ExpectAbsent` (a conditional PUT's carrier).
fn conditional_meta(bucket: u8, key: &[u8], g: u8, at: i64) -> (ObjectMetaV1, DurabilityReceipt) {
    let (mut m, r) = meta(bucket, key, g, at);
    m.condition = Some(nv_stx_format::object_meta::MetaCondition::ExpectAbsent);
    (m, r)
}

/// S6.21 gap 3e, the SEAM-05 owner's conditions 3 and 4 (the replay guard is a backstop that alarms). ALLOW: a
/// conditional carrier of a key with no head is published under its condition (its job asks `IfNoneMatchAny`, which
/// the publication turns into `IfNoneMatchAnyOlderThan`). DENY: a conditional carrier whose key now holds a current
/// object of another generation (newer than its answer, which alone would call it superseded) is never published:
/// one ERROR naming `IO_INTEGRITY_FAILURE` and the S6.21 3e alarm, counted (`condition_refused`, `refused`), its
/// bucket left unpublished (its segments off the floor), the head untouched. PRESERVE: an unconditional carrier under
/// the same newer head is superseded with no alarm, and a conditional carrier whose own marker is Committed (it was
/// published, then a later PUT replaced it) is settled with no alarm.
#[test]
fn s621_3e_the_replay_guard_refuses_a_conditional_carrier_over_a_moved_head_with_the_alarm() {
    // ALLOW
    let md = Md::default();
    let n = run(&md, vec![conditional_meta(BUCKET, b"k", 1, 100)]).unwrap();
    assert_eq!((n.published, n.condition_refused), (1, 0));
    assert_eq!(
        md.conditional_jobs.get(),
        1,
        "published under its condition"
    );
    // DENY
    let md = Md::default();
    let newer = Head {
        generation: gen_id(9),
        committed_at_ns: Some(200),
    };
    md.heads
        .borrow_mut()
        .insert((tid(BUCKET), b"k".to_vec()), newer);
    let (n, log) = logged(|| run(&md, vec![conditional_meta(BUCKET, b"k", 1, 100)]));
    let n = n.unwrap();
    assert_eq!(
        (n.published, n.superseded, n.condition_refused, n.refused),
        (0, 0, 1, 1)
    );
    assert!(md.published.borrow().is_empty(), "never published");
    assert_eq!(md.heads.borrow()[&(tid(BUCKET), b"k".to_vec())], newer);
    assert_eq!(*md.left.borrow(), vec![tid(BUCKET)], "left unpublished");
    assert!(
        log.contains("ERROR")
            && log.contains("IO_INTEGRITY_FAILURE")
            && log.contains("S6.21 3e INTEGRITY ALARM"),
        "the alarm: {log}"
    );
    // PRESERVE: unconditional, superseded, no alarm
    let md = Md::default();
    md.heads
        .borrow_mut()
        .insert((tid(BUCKET), b"k".to_vec()), newer);
    let (n, log) = logged(|| run(&md, vec![meta(BUCKET, b"k", 1, 100)]));
    let n = n.unwrap();
    assert_eq!((n.superseded, n.condition_refused), (1, 0));
    assert!(!log.contains("INTEGRITY ALARM"), "{log}");
    // PRESERVE: a conditional carrier already published (its marker Committed), then replaced: settled
    let md = Md::default();
    md.heads
        .borrow_mut()
        .insert((tid(BUCKET), b"k".to_vec()), newer);
    let (m, r) = conditional_meta(BUCKET, b"k", 1, 100);
    md.markers.borrow_mut().insert(m.commit_id);
    let (n, log) = logged(|| run(&md, vec![(m, r)]));
    let n = n.unwrap();
    assert_eq!((n.settled, n.condition_refused, n.published), (1, 0, 0));
    assert!(!log.contains("INTEGRITY ALARM"), "{log}");
}

/// S6.21 gap 3e, the SEAM-05 owner's condition 4: a carrier recording a condition this binary has no guard for (an
/// expected ETag, `If-Match`, which no 3e writer records) is refused by the replay, never published without its
/// condition; the start fails closed on it as on any unreplayable meta. PRESERVE: an expect-absent carrier of another
/// key replays.
#[test]
fn s621_3e_a_carrier_recording_an_if_match_condition_is_never_replayed_unguarded() {
    let md = Md::default();
    let (mut m, r) = meta(BUCKET, b"a", 1, 100);
    m.condition = Some(nv_stx_format::object_meta::MetaCondition::ExpectEtag(
        b"\"e\"".to_vec(),
    ));
    assert_eq!(
        run(&md, vec![(m, r)]).unwrap_err().code(),
        io::IO_INTEGRITY_FAILURE
    );
    assert!(md.published.borrow().is_empty());
    let n = run(&md, vec![conditional_meta(BUCKET, b"b", 2, 100)]).unwrap();
    assert_eq!(n.published, 1);
}

/// T5 (R5): DENY, a meta naming a bucket its namespace does not own is refused by the kernel and never published;
/// ALLOW, the namespace's own bucket in the same replay is published.
#[test]
fn t5_a_meta_of_another_namespaces_bucket_is_never_published() {
    let md = Md::default();
    let n = run(
        &md,
        vec![meta(OTHER_BUCKET, b"x", 1, 100), meta(BUCKET, b"y", 2, 101)],
    )
    .unwrap();
    assert_eq!((n.refused, n.published), (1, 1));
    assert_eq!(
        *md.contexts.borrow(),
        vec![(ns(NS), tid(BUCKET), principal())]
    );
    assert!(
        !md.heads
            .borrow()
            .contains_key(&(tid(OTHER_BUCKET), b"x".to_vec()))
    );
}

/// SEAM-13 INV-ID-09: DENY, a view built while storage's own admission does not verify now (`AdmittedNow` answered
/// `None`: expired, revoked or a stale feed) mints no recovery context, so the answered PUT is refused, never published,
/// and no context reaches the store; ALLOW, the same meta under the same view with the admission verified is published.
#[test]
fn a_view_without_a_current_admission_publishes_nothing() {
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut ids = || -> Result<EventIds, NvStxError> {
        Ok((
            tid::<AuditEventKind>(1),
            tid::<OutboxEventKind>(1),
            tid::<OutboxEventKind>(101),
        ))
    };
    let md = Md::default();
    let unadmitted = RecoveryLive {
        admission: None,
        ..live()
    };
    let n = replay_namespace(
        &md,
        &unadmitted,
        vec![meta(BUCKET, b"k1", 1, 100)],
        &dl,
        &mut ids,
        &mut |_| false,
    )
    .unwrap();
    assert_eq!((n.refused, n.published), (1, 0));
    assert!(md.published.borrow().is_empty());
    assert!(md.contexts.borrow().is_empty());
    // the kernel's own refusal, concealed
    assert_eq!(mint_under(None), Err(DomainError::ScopeMismatch));
    // ALLOW: the same meta, the admission verified
    let n = run(&md, vec![meta(BUCKET, b"k1", 1, 100)]).unwrap();
    assert_eq!((n.refused, n.published), (0, 1));
}

/// S1.23 P3b-2 S5, SEAM-13 INV-ID-09 (#1745 M4) in a product start: the crash replay's views take their admission
/// from the probe `serve::product_prestart` hands `ExecHost::product` (`Identity::own_admission` of the product
/// identity, on its synchronised clock, re-verified per view). DENY: with that decision expired (the same identity two
/// days on), the view has no admission, the kernel mints no recovery context, and the answered PUT is refused, never
/// published, with no context reaching the store. ALLOW pair: the same meta under the same product identity at the
/// injected time is published, under the product service's own admission.
#[test]
fn product_replay_mints_nothing_while_own_admission_is_expired() {
    use super::bench_replay::AdmittedNow;
    let (local, current, expired) =
        crate::acceptor::product_tests::product_replay_admission("s5-replay");
    let view = |probe: &dyn AdmittedNow| RecoveryLive {
        local,
        admission: probe.admitted_now().ok(),
        ..live()
    };
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut ids = || -> Result<EventIds, NvStxError> {
        Ok((
            tid::<AuditEventKind>(1),
            tid::<OutboxEventKind>(1),
            tid::<OutboxEventKind>(101),
        ))
    };
    // DENY
    let md = Md::default();
    let unadmitted = view(&expired);
    assert_eq!(
        unadmitted.admission, None,
        "the expired decision answers none"
    );
    let n = replay_namespace(
        &md,
        &unadmitted,
        vec![meta(BUCKET, b"k1", 1, 100)],
        &dl,
        &mut ids,
        &mut |_| false,
    )
    .unwrap();
    assert_eq!((n.refused, n.published), (1, 0));
    assert!(md.published.borrow().is_empty());
    assert!(md.contexts.borrow().is_empty());
    // ALLOW: the same meta, the product admission verified now
    let admitted = view(&current);
    assert_eq!(admitted.admission, Some(local.admission));
    let n = replay_namespace(
        &md,
        &admitted,
        vec![meta(BUCKET, b"k1", 1, 100)],
        &dl,
        &mut ids,
        &mut |_| false,
    )
    .unwrap();
    assert_eq!((n.refused, n.published), (0, 1));
    assert_eq!(md.published.borrow().len(), 1);
}

/// The marks of the fast-classification tests: k1 is current (its head is its own g1), k2's head is an older g9, k3 has
/// no head.
fn fast_case() -> (Md, Vec<(ObjectMetaV1, DurabilityReceipt)>) {
    let md = Md::default();
    for (k, g, at) in [(&b"k1"[..], 1, 100), (&b"k2"[..], 9, 50)] {
        md.heads.borrow_mut().insert(
            (tid(BUCKET), k.to_vec()),
            Head {
                generation: gen_id(g),
                committed_at_ns: Some(at),
            },
        );
    }
    md.markers
        .borrow_mut()
        .insert(meta(BUCKET, b"k1", 1, 100).0.commit_id);
    let metas = vec![
        meta(BUCKET, b"k1", 1, 100),
        meta(BUCKET, b"k2", 2, 100),
        meta(BUCKET, b"k3", 3, 100),
    ];
    (md, metas)
}

/// (A) fast classification (XO, 9 November 2026): a mark whose head, in the one batched read, is its own generation is
/// Current with no per-object step; a head of another generation and no head go to the per-object step, which
/// publishes them.
#[test]
fn a_mark_whose_batched_head_is_its_own_generation_is_current_without_a_per_object_step() {
    let (md, metas) = fast_case();
    md.batched.set(Some(true));
    let n = run(&md, metas).unwrap();
    assert_eq!((n.current, n.fast, n.published), (1, 1, 2));
    // k2 and k3 only: k1 was never read on its own
    assert_eq!(md.head_reads.get(), 2);
    let keys: Vec<Vec<u8>> = md.published.borrow().iter().map(|p| p.0.clone()).collect();
    assert_eq!(keys, vec![b"k2".to_vec(), b"k3".to_vec()]);
}

/// Fail closed to the slow path: a failed batched read, or one that answers the wrong count, classifies nothing; every
/// mark takes the per-object step and the outcome is the same as with no batched read at all.
#[test]
fn a_failed_or_short_batched_read_sends_every_mark_to_the_per_object_step() {
    for batched in [None, Some(false)] {
        let (md, metas) = fast_case();
        md.batched.set(batched);
        let n = run(&md, metas).unwrap();
        assert_eq!((n.current, n.fast, n.published), (1, 0, 2), "{batched:?}");
        assert_eq!(md.head_reads.get(), 3, "{batched:?}");
    }
}

/// Never Current on a doubt: a mark of a bucket the namespace does not own is not classified even when a head of its
/// own generation answers; the per-object step refuses it (concealed), never counts it current.
#[test]
fn a_mark_of_a_bucket_the_namespace_does_not_own_is_never_fast_current() {
    let md = Md::default();
    md.heads.borrow_mut().insert(
        (tid(OTHER_BUCKET), b"x".to_vec()),
        Head {
            generation: gen_id(1),
            committed_at_ns: Some(100),
        },
    );
    md.batched.set(Some(true));
    let n = run(&md, vec![meta(OTHER_BUCKET, b"x", 1, 100)]).unwrap();
    assert_eq!((n.refused, n.current, n.fast), (1, 0, 0));
}

/// Fail closed: an unpublished 2-sync meta (not replayed by the arm) and a meta whose principal does not decode stop
/// the replay; nothing after them is published.
#[test]
fn an_unreplayable_meta_fails_the_replay_closed() {
    let md = Md::default();
    let (mut two, r) = meta(BUCKET, b"a", 1, 100);
    two.carrier_is_object = false;
    two.records = vec![nv_stx_format::object_meta::MetaRecordRef {
        record_id: [0x61; 16],
        locator: r.locator,
    }];
    let e = run(&md, vec![(two, r)]).unwrap_err();
    assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE);
    let (mut bad, r) = meta(BUCKET, b"b", 2, 100);
    bad.principal = vec![0xFF; 8];
    assert_eq!(
        run(&md, vec![(bad, r)]).unwrap_err().code(),
        io::IO_INTEGRITY_FAILURE
    );
    assert!(md.published.borrow().is_empty());
}

/// HIGH 2 of the #replay review: a commit withdrawn earlier (its marker `Abandoned`) is reported as a named loss and
/// the replay goes on (no start that fails forever); nothing is published for it, and the marker is only read. The
/// key next to it is published.
#[test]
fn a_withdrawn_commit_is_a_named_loss_never_a_boot_loop() {
    let md = Md::default();
    let (gone, r) = meta(BUCKET, b"gone", 1, 100);
    md.abandoned.borrow_mut().insert(gone.commit_id);
    let n = run(&md, vec![(gone, r), meta(BUCKET, b"kept", 2, 101)]).unwrap();
    assert_eq!((n.withdrawn, n.published), (1, 1));
    assert_eq!(md.published.borrow().len(), 1);
    assert!(
        !md.markers
            .borrow()
            .contains(&meta(BUCKET, b"gone", 1, 100).0.commit_id)
    );
}

/// DENY (the XO, #1722 M1: a DELETE answered 204 is never undone at restart): a PUT refused after its mark became
/// durable, whose commit exec put withdrew before the answer (its marker `Abandoned`,
/// `put_tests::one_sync_a_refusal_after_the_mark_withdraws_its_commit_before_the_answer`); then a DELETE of the key
/// removed its head; then the crash. The replay never publishes the mark: the key stays deleted. ALLOW: the same mark
/// whose withdrawal could not settle (marker absent, answered outcome-unknown) and no DELETE is published once.
#[test]
fn a_put_refused_after_its_mark_stays_deleted_after_a_delete_and_a_crash() {
    let md = Md::default();
    let (refused, r) = meta(BUCKET, b"k", 2, 200);
    md.abandoned.borrow_mut().insert(refused.commit_id);
    let n = run(&md, vec![(refused, r)]).unwrap();
    assert_eq!((n.published, n.withdrawn), (0, 1));
    assert!(
        md.published.borrow().is_empty(),
        "never published: the key stays deleted"
    );
    assert!(md.heads.borrow().is_empty(), "no head comes back");

    let md = Md::default();
    let n = run(&md, vec![meta(BUCKET, b"k", 2, 200)]).unwrap();
    assert_eq!((n.published, n.withdrawn), (1, 0));
    assert_eq!(md.published.borrow().len(), 1, "published once");
}

/// The background publications' head-age guard (XO, 8 Nov: last writer wins). Two answered PUTs of one key whose
/// publications complete in reverse order: the newer publishes first, then the older one is published through
/// `publish_settled`, whose `HeadOlderThan` guard (G3 on the locked head, modelled here as the publication does) refuses
/// it: the newer stays current, the older is `Ok` (superseded, nothing written). In answer order both publish.
#[test]
fn a_late_older_publication_never_replaces_a_newer_version() {
    use super::bench_ack::publish_settled;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let older = job_of(meta(BUCKET, b"k", 1, 100));
    let newer = job_of(meta(BUCKET, b"k", 2, 200));
    let md = Guarded::default();
    publish_settled(&md, rt.handle(), &newer).unwrap();
    publish_settled(&md, rt.handle(), &older).unwrap();
    assert_eq!(*md.head.lock().unwrap(), Some((gen_id(2), 200)));
    assert_eq!(
        md.commits.lock().unwrap().len(),
        1,
        "the older one wrote nothing"
    );
    // PRESERVE: in answer order the later one replaces the earlier
    let md = Guarded::default();
    publish_settled(&md, rt.handle(), &older).unwrap();
    publish_settled(&md, rt.handle(), &newer).unwrap();
    assert_eq!(*md.head.lock().unwrap(), Some((gen_id(2), 200)));
    assert_eq!(md.commits.lock().unwrap().len(), 2);
}

/// The [`Job`] replay would build for `m` (one key's head, as the publication sees it).
pub(crate) fn job_of(m: (ObjectMetaV1, DurabilityReceipt)) -> Job {
    job_within(m, Duration::from_secs(5))
}

/// [`job_of`] with its context's deadline `budget` from now.
pub(crate) fn job_within(m: (ObjectMetaV1, DurabilityReceipt), budget: Duration) -> Job {
    job_with_earlier(m, budget, Vec::new())
}

/// S6.21 gap 3d': the [`Job`] replay would build for a v5 carrier `m` whose earlier records read back as `earlier`
/// (their checked receipts, in object order), with every receipt of the body.
fn job_of_carrier(m: (ObjectMetaV1, DurabilityReceipt), earlier: Vec<DurabilityReceipt>) -> Job {
    job_with_earlier(m, Duration::from_secs(5), earlier)
}

/// [`job_within`], its port answering a v5 carrier's earlier records with `earlier`.
fn job_with_earlier(
    m: (ObjectMetaV1, DurabilityReceipt),
    budget: Duration,
    earlier: Vec<DurabilityReceipt>,
) -> Job {
    use std::cell::Cell;
    let captured: Cell<Option<Job>> = Cell::new(None);
    struct Capture<'a>(&'a Cell<Option<Job>>, Vec<DurabilityReceipt>);
    impl ReplayPort for Capture<'_> {
        fn earlier(
            &self,
            _: &[MetaEarlierRecord],
            _: &DurabilityReceipt,
        ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
            if self.1.is_empty() {
                return Err(NvStxError::builder(nv_stx_errors::err::ERR_NOT_AVAILABLE).build());
            }
            Ok(self.1.clone())
        }
        fn head(
            &self,
            _: &RequestContext,
            _: BucketId,
            _: &ObjectKey,
        ) -> Result<Option<Head>, NvStxError> {
            Ok(None)
        }
        fn publish(&self, job: &Job) -> Result<crate::exec::bench_ack::Published, NvStxError> {
            self.0.set(Some(Job {
                tso_ordered: false,
                ctx: job.ctx.clone(),
                put: job.put.clone(),
                verdict: job.verdict,
                // every receipt of the body (one, but for a v5 carrier's earlier records and the carrier)
                ready: nv_stx_object_io::pipeline::put::PutReady::recovered_records(
                    job.commit_id,
                    job.ready.logical_length(),
                    job.ready.sha256().copied(),
                    job.ready.receipts().to_vec(),
                )
                .unwrap()
                .0,
                commit_id: job.commit_id,
                manifest_id: job.manifest_id,
                etag: job.etag.clone(),
                committed_at_ns: job.committed_at_ns,
                placement_generation: job.placement_generation,
                quota: job.quota,
                hold: None,
                audit_event_id: job.audit_event_id,
                outbox_event_id: job.outbox_event_id,
                handoff_event_id: job.handoff_event_id,
                chunks: job.chunks.clone(),
                staged_event_id: job.staged_event_id,
                part: job.part.clone(),
                complete: job.complete.clone(),
                disposition: job.disposition,
            }));
            Ok(crate::exec::bench_ack::Published::Committed)
        }
        fn marker(&self, _: &Job) -> Result<MarkerState, NvStxError> {
            Ok(MarkerState::Absent)
        }
    }
    let dl = || Deadline::after(Instant::now(), budget);
    let mut ids = || -> Result<EventIds, NvStxError> {
        Ok((
            tid::<AuditEventKind>(1),
            tid::<OutboxEventKind>(1),
            tid::<OutboxEventKind>(2),
        ))
    };
    replay_namespace(
        &Capture(&captured, earlier),
        &live(),
        vec![m],
        &dl,
        &mut ids,
        &mut |_| false,
    )
    .unwrap();
    captured.take().unwrap()
}

/// A publication port over one key's head that evaluates the arm's head-age guard as G3 does on the locked head.
#[derive(Default)]
struct Guarded {
    head: std::sync::Mutex<Option<([u8; 16], i64)>>,
    commits: std::sync::Mutex<Vec<[u8; 16]>>,
    /// Transient failures still to answer: each publication fails (and takes one), and the marker read fails while
    /// any is left (a TiKV leader election).
    flaky: std::sync::atomic::AtomicU32,
    /// Every publication fails with a failure retrying cannot fix (`IO_GENERATION_EXISTS`, retry class `no`).
    fatal: std::sync::atomic::AtomicBool,
    /// Publications still to refuse with `MD_LEASE_FENCED` (the broker's lapsed MVCC lease after a long quorum loss,
    /// until its renewal re-registers it).
    fenced: std::sync::atomic::AtomicU32,
    /// The store refuses a transaction whose deadline has passed with `MD_DEADLINE`, as CP-019's `begin` does
    /// (`TikvAuthority::begin`: `scope.deadline().expired(now)`), once it answers again.
    deadline_bound: std::sync::atomic::AtomicBool,
    /// (S4.3 C2) Each publication's `(answered, lease-guarded)`, as object-io's guard reads them.
    seen: std::sync::Mutex<Vec<(bool, bool)>>,
    /// S6.21 gap 3f(i) A: each `index_fresh` call's records, with the commits made before it.
    indexed: std::sync::Mutex<Vec<(Vec<nv_stx_types::id::RecordId>, usize)>>,
}

impl Guarded {
    /// One publication, as the store sees it within `deadline`.
    fn publish_at(
        &self,
        req: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>,
        deadline: Deadline,
    ) -> Result<nv_stx_object_io::pipeline::publication::PublishOutcome, NvStxError> {
        use nv_stx_object_io::pipeline::engine::PutCondition;
        use std::sync::atomic::Ordering;
        self.seen
            .lock()
            .unwrap()
            .push((req.answered, req.lease_guard.is_some()));
        if self.fatal.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(io::IO_GENERATION_EXISTS).build());
        }
        if self
            .fenced
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(NvStxError::builder(md::MD_LEASE_FENCED).build());
        }
        if self
            .flaky
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        self.begin(deadline)?;
        let mut head = self.head.lock().unwrap();
        let PutCondition::HeadOlderThan(at) = req.put.conditional else {
            panic!("the arm publishes under the head-age guard");
        };
        if head.is_some_and(|(_, h)| h >= at) {
            return Err(NvStxError::builder(io::IO_PRECONDITION_FAILED).build());
        }
        *head = Some((*req.put.generation.as_bytes(), req.committed_at_ns));
        self.commits.lock().unwrap().push(*req.commit_id.as_bytes());
        Ok(nv_stx_object_io::pipeline::publication::PublishOutcome {
            generation: req.put.generation,
            version_seq: 1,
            commit_id: req.commit_id,
            commit_ts: 1,
            superseded: None,
            audit: None,
            outbox_events: 1,
            versioned: false,
            unversioned: false,
        })
    }

    /// One marker read, as the store sees it within `deadline`.
    fn marker_at(&self, deadline: Deadline) -> Result<MarkerState, NvStxError> {
        if self.flaky.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        self.begin(deadline)?;
        Ok(MarkerState::Absent)
    }

    /// `MD_DEADLINE` when [`Guarded::deadline_bound`] and `d` has passed.
    fn begin(&self, d: Deadline) -> Result<(), NvStxError> {
        if self
            .deadline_bound
            .load(std::sync::atomic::Ordering::SeqCst)
            && d.expired(Instant::now())
        {
            return Err(NvStxError::builder(md::MD_DEADLINE).build());
        }
        Ok(())
    }
}

impl super::put::Publish for Guarded {
    async fn publish(
        &self,
        req: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>,
    ) -> Result<nv_stx_object_io::pipeline::publication::PublishOutcome, NvStxError> {
        self.publish_at(req, req.ctx.deadline())
    }

    async fn publish_until(
        &self,
        req: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>,
        deadline: Deadline,
    ) -> Result<nv_stx_object_io::pipeline::publication::PublishOutcome, NvStxError> {
        self.publish_at(req, deadline)
    }

    async fn marker_until(
        &self,
        _: &RequestContext,
        _: &nv_stx_object_io::pipeline::engine::PutRequest,
        _: nv_stx_types::id::CommitId,
        deadline: Deadline,
    ) -> Result<MarkerState, NvStxError> {
        self.marker_at(deadline)
    }

    async fn reconcile(
        &self,
        _: &RequestContext,
        _: &nv_stx_object_io::pipeline::engine::PutRequest,
        _: nv_stx_types::id::CommitId,
    ) -> Result<super::put::Reconciled, NvStxError> {
        panic!("the arm never reconciles (an absent marker would be withdrawn)");
    }

    async fn marker(
        &self,
        ctx: &RequestContext,
        _: &nv_stx_object_io::pipeline::engine::PutRequest,
        _: nv_stx_types::id::CommitId,
    ) -> Result<MarkerState, NvStxError> {
        self.marker_at(ctx.deadline())
    }

    async fn index_fresh(
        &self,
        _: &RequestContext,
        fresh: &[(
            nv_stx_types::id::RecordId,
            nv_stx_object_io::pipeline::dedup::Fingerprint,
        )],
    ) -> usize {
        let commits = self.commits.lock().unwrap().len();
        self.indexed
            .lock()
            .unwrap()
            .push((fresh.iter().map(|(r, _)| *r).collect(), commits));
        fresh.len()
    }
}

/// Review H1 (promotion): an answered PUT's publication outlasts a few seconds of a metadata store that fails every
/// publication and marker read (past the old three tries) and then commits; it is never given up early.
#[test]
fn an_answered_puts_publication_outlasts_a_short_metadata_outage() {
    use super::bench_ack::publish_settled;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    let md = Guarded::default();
    md.flaky.store(5, std::sync::atomic::Ordering::SeqCst);
    publish_settled(&md, rt.handle(), &job).unwrap();
    assert_eq!(*md.head.lock().unwrap(), Some((gen_id(1), 100)));
    assert_eq!(md.commits.lock().unwrap().len(), 1);
}

/// S6.22 (XO ruling under q79/q82): a metadata outage far longer than the settle budget never ends an answered PUT's
/// publication (the process would have exited before): it is retried until the store is back, then commits exactly
/// once. DENY (the old exit): with a 5 ms budget and 400 failed rounds, `publish_settled_with` still answers `Ok` with
/// one commit. PRESERVE: a failure that retrying cannot fix still ends it once the budget has passed (the caller then
/// stops the process for the replay, as before), and the classifier tells the two apart.
#[test]
fn a_long_quorum_loss_stalls_the_publication_and_never_ends_it() {
    use super::bench_ack::{publish_settled_with, transient};
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    let md = Guarded::default();
    md.flaky.store(400, Ordering::SeqCst);
    let started = std::time::Instant::now();
    publish_settled_with(&md, rt.handle(), &job, Duration::from_millis(5), |_| {
        Duration::from_micros(50)
    })
    .expect("a transient outage is waited out, never given up");
    assert!(
        started.elapsed() > Duration::from_millis(5),
        "outlasted the budget"
    );
    assert_eq!(
        md.flaky.load(Ordering::SeqCst),
        0,
        "every failure was retried"
    );
    assert_eq!(*md.head.lock().unwrap(), Some((gen_id(1), 100)));
    assert_eq!(md.commits.lock().unwrap().len(), 1, "exactly once");
    // PRESERVE: a failure retrying cannot fix ends the publication after the budget
    let md = Guarded::default();
    md.fatal.store(true, Ordering::SeqCst);
    let e = publish_settled_with(&md, rt.handle(), &job, Duration::from_millis(5), |_| {
        Duration::from_micros(50)
    })
    .unwrap_err();
    assert_eq!(e.code(), io::IO_GENERATION_EXISTS);
    assert!(md.commits.lock().unwrap().is_empty());
    assert!(transient(
        &NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build()
    ));
    assert!(!transient(
        &NvStxError::builder(io::IO_GENERATION_EXISTS).build()
    ));
}

/// S6.22 follow-up (XO, 10 November 2026): a quorum loss that outlasts the answered PUT's own deadline still ends
/// in the publication once the store answers again. The store refuses a transaction whose deadline has passed
/// (`MD_DEADLINE`, retry class backoff, so `transient`): run under the PUT's spent deadline, every later attempt would
/// be refused and the publication would never land. DENY: the job's deadline (1 ms) has passed before the store is
/// back; PRESERVE: it commits exactly once.
#[test]
fn a_quorum_loss_past_the_puts_deadline_still_ends_in_the_publication() {
    use super::bench_ack::publish_settled_with;
    use std::sync::atomic::Ordering;
    let job = job_within(meta(BUCKET, b"k", 1, 100), Duration::from_millis(1));
    std::thread::sleep(Duration::from_millis(5));
    assert!(
        job.ctx.deadline().expired(Instant::now()),
        "the PUT's own deadline is spent"
    );
    let md = std::sync::Arc::new(Guarded::default());
    md.deadline_bound.store(true, Ordering::SeqCst);
    md.flaky.store(3, Ordering::SeqCst);
    let (tx, rx) = std::sync::mpsc::channel();
    let bg = std::sync::Arc::clone(&md);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let r = publish_settled_with(&*bg, rt.handle(), &job, Duration::from_millis(5), |_| {
            Duration::from_micros(50)
        });
        let _ = tx.send(r);
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the publication settles once the store answers, whatever the PUT's deadline")
        .expect("and commits");
    assert_eq!(
        md.flaky.load(Ordering::SeqCst),
        0,
        "the outage was waited out"
    );
    assert_eq!(*md.head.lock().unwrap(), Some((gen_id(1), 100)));
    assert_eq!(md.commits.lock().unwrap().len(), 1, "exactly once");
}

/// Promotion review H1: after a quorum loss long enough to lapse the broker's MVCC lease, the coordinator fences it
/// and publications answer `MD_LEASE_FENCED` (retry class `after_change`) until the broker's renewal re-registers it.
/// That window, reached well past the settle budget, never ends the publication (the process would have aborted):
/// 400 fenced rounds over a 5 ms budget still commit exactly once.
#[test]
fn a_fenced_broker_lease_after_the_budget_never_ends_the_publication() {
    use super::bench_ack::{publish_settled_with, transient};
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    let md = Guarded::default();
    md.fenced.store(400, Ordering::SeqCst);
    let started = std::time::Instant::now();
    publish_settled_with(&md, rt.handle(), &job, Duration::from_millis(5), |_| {
        Duration::from_micros(50)
    })
    .expect("a fenced lease is waited out, never given up");
    assert!(
        started.elapsed() > Duration::from_millis(5),
        "outlasted the budget"
    );
    assert_eq!(md.fenced.load(Ordering::SeqCst), 0, "every refusal retried");
    assert_eq!(*md.head.lock().unwrap(), Some((gen_id(1), 100)));
    assert_eq!(md.commits.lock().unwrap().len(), 1, "exactly once");
    for code in [md::MD_LEASE_FENCED, md::MD_SNAPSHOT_TOO_OLD] {
        assert!(transient(&NvStxError::builder(code).build()));
    }
}

/// #94 lockwait run (XO, 9 November 2026): the crashed process's locks are settled once, before anything is read or
/// classified; a failed settle changes nothing else (the replay goes on, fail closed as before).
#[test]
fn the_locks_are_settled_once_before_the_first_read_and_a_failed_settle_changes_no_outcome() {
    let (md, metas) = fast_case();
    md.batched.set(Some(true));
    let n = run(&md, metas).unwrap();
    let events = md.events.borrow().clone();
    assert_eq!(events.first(), Some(&"settle"));
    assert_eq!(events.iter().filter(|e| **e == "settle").count(), 1);
    assert!(events.len() > 1, "{events:?}");

    let (failing, metas) = fast_case();
    failing.batched.set(Some(true));
    failing.settle_fails.set(true);
    assert_eq!(run(&failing, metas).unwrap(), n);
    assert_eq!(failing.events.borrow().first(), Some(&"settle"));
}

/// The settle loop sweeps until no lock is left, pausing between two sweeps, and reports the first sweep's count.
#[test]
fn the_settle_loop_sweeps_until_no_lock_is_left() {
    let mut answers = vec![(3usize, 3usize), (3, 1), (1, 0)].into_iter();
    let mut paused = Vec::new();
    let s =
        settle_until_clear(&mut || Ok(answers.next().unwrap()), &mut |d| paused.push(d)).unwrap();
    assert_eq!(
        s,
        Settled {
            passes: 3,
            before: 3,
            left: 0
        }
    );
    assert_eq!(paused, vec![LOCK_SETTLE_PAUSE; 2]);
}

/// A lock that never goes (a live transaction's) ends the loop at its bound, past the longest lock TTL; a failed sweep
/// ends it with that sweep's error.
#[test]
fn the_settle_loop_is_bounded_and_a_failed_sweep_ends_it() {
    let mut pauses = 0u32;
    let s = settle_until_clear(&mut || Ok((1, 1)), &mut |_| pauses += 1).unwrap();
    assert_eq!((s.passes, s.left), (LOCK_SETTLE_PASSES, 1));
    assert_eq!(pauses, LOCK_SETTLE_PASSES - 1);
    assert!(
        LOCK_SETTLE_PAUSE * LOCK_SETTLE_PASSES > Duration::from_secs(20),
        "the bound must outlast TiKV's longest lock TTL"
    );

    let mut calls = 0u32;
    let e = settle_until_clear(
        &mut || {
            calls += 1;
            if calls == 2 {
                Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())
            } else {
                Ok((2, 2))
            }
        },
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(calls, 2);
}

/// [`run`] under the live view `live` (a bucket a DeleteBucket removed is absent from it).
fn run_in(
    md: &Md,
    live: &RecoveryLive,
    metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
) -> Result<Replayed, NvStxError> {
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = 0u8;
    let mut ids = || -> Result<EventIds, NvStxError> {
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    replay_namespace(md, live, metas, &dl, &mut ids, &mut |_| false)
}

/// E1 (XO HIGH, promotion): a PUT answered, then an immediate DeleteBucket of its bucket. DENY: while the answered
/// PUT's publication is pending the DeleteBucket is refused `MD_BUCKET_NOT_EMPTY` before CP-019 is asked (whose
/// emptiness probe reads only published heads and would call the bucket empty), so the bucket stays `Active` and a
/// crash before the publication still leaves the replay a live bucket: the answered PUT is published, never refused.
/// PRESERVE: once the publication finished, the DeleteBucket goes on to CP-019 (whose probe then sees the object);
/// with no background publication at all (switch off) only the replay gate applies; before the start's replay
/// finished every DeleteBucket is refused as unavailable (retryable).
#[test]
fn e1_a_delete_bucket_right_after_an_answered_put_never_loses_it() {
    use super::bench_ack::{BenchAck, delete_bucket_gate};
    let bucket: BucketId = tid(BUCKET);
    let ack = std::sync::Arc::new(BenchAck::default());
    // the PUT is answered: its place is taken before the answer, its publication still pending
    let ticket = ack.admit(bucket, b"k").expect("an early place");
    let mut live = live();
    // the DeleteBucket right after the answer: a pass hands it to CP-019, whose probe sees no head and commits
    let gate = delete_bucket_gate(Some(&ack), true, bucket);
    let refused = match gate {
        Ok(fence) => {
            live.buckets.remove(&bucket);
            drop(fence);
            None
        }
        Err(e) => Some(e.code()),
    };
    // a crash before the publication: the next start's replay
    let md = Md::default();
    let n = run_in(&md, &live, vec![meta(BUCKET, b"k", 1, 100)]).unwrap();
    assert_eq!(
        (n.published, n.refused),
        (1, 0),
        "the answered PUT must be published by the replay, never dropped with its deleted bucket"
    );
    assert_eq!(
        md.heads.borrow()[&(bucket, b"k".to_vec())].generation,
        gen_id(1)
    );
    assert_eq!(refused, Some(md::MD_BUCKET_NOT_EMPTY));
    // PRESERVE: the publication finished (committed live): the DeleteBucket goes on to CP-019
    ack.finish(&ticket);
    assert!(
        delete_bucket_gate(Some(&ack), true, bucket)
            .unwrap()
            .is_some()
    );
    assert!(delete_bucket_gate(None, true, bucket).unwrap().is_none());
    // the start's replay has not finished: refused as unavailable, with or without the switch
    for a in [Some(&ack), None] {
        assert_eq!(
            delete_bucket_gate(a, false, bucket).unwrap_err().code(),
            md::MD_AUTHORITY_UNAVAILABLE
        );
    }
}

/// E3 (XO HIGH, promotion): the wall clock steps back between two answered PUTs of one key (an NTP step). The later
/// answered PUT wins, live (the background publications in answer order, each under the head-age guard) and after a
/// crash before either publication (the replay orders by the commit time the records carry). After a restart the
/// scan's newest commit time seeds the clock, so a clock still behind it issues later times.
#[test]
fn e3_a_backward_clock_step_never_drops_the_later_answered_put() {
    use super::bench_ack::publish_settled;
    use super::route_put::CommitClock;
    const WALL: i64 = 1_762_646_400_000_000_000;
    let clock = CommitClock::new();
    let first = clock.issue(WALL + 200_000_000);
    // the clock steps back 100 ms before the second PUT of the key is answered
    let second = clock.issue(WALL + 100_000_000);
    // live: publications in answer order
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let md = Guarded::default();
    publish_settled(&md, rt.handle(), &job_of(meta(BUCKET, b"k", 1, first))).unwrap();
    publish_settled(&md, rt.handle(), &job_of(meta(BUCKET, b"k", 2, second))).unwrap();
    assert_eq!(
        md.head.lock().unwrap().map(|(g, _)| g),
        Some(gen_id(2)),
        "live: the later answered PUT must be current"
    );
    // a crash before either publication: the replay, whatever the scan order
    for metas in [
        vec![meta(BUCKET, b"k", 1, first), meta(BUCKET, b"k", 2, second)],
        vec![meta(BUCKET, b"k", 2, second), meta(BUCKET, b"k", 1, first)],
    ] {
        let md = Md::default();
        run(&md, metas).unwrap();
        assert_eq!(
            md.heads.borrow()[&(tid(BUCKET), b"k".to_vec())].generation,
            gen_id(2),
            "replay: the later answered PUT must be current"
        );
    }
    assert!(second > first && first >= WALL + 200_000_000);
    // a restart with the clock still behind the pool's newest mark
    let restarted = CommitClock::new();
    restarted.observe(second);
    assert!(restarted.issue(WALL) > second);
    // wall time is kept whenever the clock is ahead of everything issued (Last-Modified stays the wall clock)
    assert_eq!(restarted.issue(WALL + 1_000_000_000), WALL + 1_000_000_000);
}

/// Residual (b) (XO HIGH, promotion): a write that an exec session serves while the start's crash replay still runs
/// would read heads the replay has not published yet, and take a commit time the replay's scan has not seeded: a
/// multipart Complete of a key whose answered 1-sync PUT is still unpublished, with the clock stepped back, would be
/// replaced by the replay's publication of that older PUT, and a DELETE would be undone by it. DENY: until the replay
/// ends, every write kind (PUT, UploadPart, Complete, Create/Abort upload, DELETE, bucket ops, CreatePrincipal) is
/// refused with the retryable `MD_AUTHORITY_UNAVAILABLE`. PRESERVE: a GET is not held here (it has no data path
/// before the replay); after the replay every kind passes, and the Complete sent again then, under the clock the scan
/// seeded, is current: nothing is lost.
#[test]
fn b_writes_sent_while_the_replay_runs_are_refused_and_nothing_is_lost_after_it() {
    use super::bench_ack::replay_write_gate;
    use super::route_put::CommitClock;
    use nv_stx_rpc::proto::exec as px;
    use px::target_identity::Kind;
    const WALL: i64 = 1_762_646_400_000_000_000;
    let writes = [
        Kind::Put(px::PutTarget::default()),
        Kind::Part(px::PartTarget::default()),
        Kind::Complete(px::CompleteTarget::default()),
        Kind::Upload(px::UploadTarget::default()),
        Kind::Delete(px::DeleteTarget::default()),
        Kind::Bucket(px::BucketTarget::default()),
        Kind::Principal(px::PrincipalTarget::default()),
    ];
    // the replay is running: the crashed process's answered 1-sync PUT of k (at WALL + 5 s) is not yet published
    for w in &writes {
        let e = replay_write_gate(Some(w), false).expect_err("held until the replay ends");
        assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE, "{w:?}");
    }
    assert!(replay_write_gate(Some(&Kind::Read(px::ReadTarget::default())), false).is_ok());
    // the replay: its scan seeds the clock, then it publishes the answered PUT
    let clock = CommitClock::new();
    let md = Md::default();
    let pending = meta(BUCKET, b"k", 1, WALL + 5_000_000_000);
    clock.observe(pending.0.committed_at_ns);
    assert_eq!(run(&md, vec![pending]).unwrap().published, 1);
    // after it every write passes; the Complete sent again (the wall clock still 5 s behind) is current
    for w in &writes {
        assert!(replay_write_gate(Some(w), true).is_ok(), "{w:?}");
    }
    let complete_at = clock.issue(WALL);
    md.heads.borrow_mut().insert(
        (tid(BUCKET), b"k".to_vec()),
        Head {
            generation: gen_id(2),
            committed_at_ns: Some(complete_at),
        },
    );
    // a later start's replay over the same pool keeps the Complete current (the older PUT is never republished)
    let n = run(&md, vec![meta(BUCKET, b"k", 1, WALL + 5_000_000_000)]).unwrap();
    assert_eq!((n.superseded, n.published), (1, 0));
    assert_eq!(
        md.heads.borrow()[&(tid(BUCKET), b"k".to_vec())].generation,
        gen_id(2)
    );
}

/// Residual (a) (XO HIGH, promotion): the host clock steps back across a restart by more than the downtime, and the
/// key's current head was written on the NORMAL path (an inline PUT: no OBJECT_META, so the pool scan never sees its
/// time) at its TiKV commit TSO. PD's TSO never goes back, and since A2 an order stamp is the raw TSO (no seed, no
/// lift), so a later write's stamp is past that head whatever the host clock did: the later answered 1-sync overwrite
/// wins, live (the head-age guard) and after a crash before its publication (the replay). A head stamped from a wall
/// clock (no TSO) never meets this guard: its next PUT takes two-sync (the permit view's `head_order`).
#[test]
fn a_a_backward_step_across_a_restart_never_loses_to_an_older_normal_path_head() {
    use super::bench_ack::publish_settled;
    use super::route_put::tso_ns;
    const WALL: i64 = 1_762_646_400_000_000_000;
    // the previous process: an inline PUT of k committed at WALL + 10 s (its TiKV commit TSO then)
    let head_at = WALL + 10_000_000_000;
    let head_ms = u64::try_from(head_at / 1_000_000).unwrap();
    // restarted 1 s later with the host clock stepped back 11 s: wall = WALL; the TSO is past the head's commit
    let tso = ((head_ms + 1_000) << 18) | 7;
    // the answered overwrite's order stamp: the raw TSO, never the stepped-back host clock
    let at = tso_ns(tso);
    assert!(at > head_at);
    // live: the answered overwrite's background publication under the head-age guard
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let md = Guarded::default();
    *md.head.lock().unwrap() = Some((gen_id(9), head_at));
    publish_settled(&md, rt.handle(), &job_of(meta(BUCKET, b"k", 1, at))).unwrap();
    assert_eq!(
        md.head.lock().unwrap().map(|(g, _)| g),
        Some(gen_id(1)),
        "live: the later answered 1-sync overwrite must win over the older normal-path head"
    );
    // a crash before it published: the replay
    let md = Md::default();
    md.heads.borrow_mut().insert(
        (tid(BUCKET), b"k".to_vec()),
        Head {
            generation: gen_id(9),
            committed_at_ns: Some(head_at),
        },
    );
    let n = run(&md, vec![meta(BUCKET, b"k", 1, at)]).unwrap();
    assert_eq!(
        (n.published, n.superseded),
        (1, 0),
        "replay: the later answered 1-sync overwrite must win"
    );
    assert_eq!(
        md.heads.borrow()[&(tid(BUCKET), b"k".to_vec())].generation,
        gen_id(1)
    );
}

/// Promotion review M2 (raised to HIGH by the XO): an answered PUT the start refused (the namespace's stand-in missing
/// for that one start) keeps its segment off the replay floor. DENY: start 1 refuses it, and the floor stays empty.
/// ALLOW: start 2, with the stand-in back, reads the segment again and publishes the PUT (its head is the answered
/// generation), and only then does the segment join the floor.
#[test]
fn a_meta_refused_at_one_start_stays_off_the_floor_and_the_next_start_publishes_it() {
    use super::bench_replay::floor_may_advance;
    const SEGMENT: u8 = 7;
    let pool = [(SEGMENT, meta(BUCKET, b"k", 1, 100))];
    let md = Md::default();
    // the floor holds the segments a start skips; a start replays every other segment's metas
    let mut floor: BTreeSet<u8> = BTreeSet::new();
    let start = |live: &RecoveryLive, floor: &mut BTreeSet<u8>| -> Replayed {
        let metas = pool
            .iter()
            .filter(|(s, _)| !floor.contains(s))
            .map(|(_, m)| m.clone())
            .collect();
        let n = run_in(&md, live, metas).unwrap();
        if floor_may_advance(&n) {
            floor.extend(pool.iter().map(|(s, _)| *s));
        }
        n
    };
    let mut no_stand_in = live();
    no_stand_in.namespace = None;
    let n1 = start(&no_stand_in, &mut floor);
    assert_eq!((n1.refused, n1.published), (1, 0));
    assert!(
        floor.is_empty(),
        "a refused answered PUT never joins the floor"
    );
    let n2 = start(&live(), &mut floor);
    assert_eq!((n2.refused, n2.published), (0, 1));
    assert_eq!(
        md.heads.borrow()[&(tid(BUCKET), b"k".to_vec())].generation,
        gen_id(1)
    );
    assert!(floor.contains(&SEGMENT), "settled once published");
}

/// Promotion review M3 (raised to HIGH by the XO): a start replay that fails (a metadata blip on its first head read)
/// is retried, never given up, and the second attempt publishes every answered PUT. Writes stay refused with the
/// retryable `MD_AUTHORITY_UNAVAILABLE` while any attempt is outstanding, and pass only once it succeeded (the gate's
/// flag is the one `hosted` sets after `replay_until_done` answers).
#[test]
fn a_failed_start_replay_is_retried_and_writes_open_only_after_it_publishes_everything() {
    use super::bench_ack::{replay_until_done, replay_write_gate, start_replay_pause};
    use nv_stx_rpc::proto::exec as px;
    use px::target_identity::Kind;
    let put = Kind::Put(px::PutTarget::default());
    let md = Md::default();
    md.head_fails.set(1);
    let mut attempts = 0u32;
    let n = replay_until_done(
        |_| {
            attempts += 1;
            let e = replay_write_gate(Some(&put), false).expect_err("no write while replaying");
            assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
            run(
                &md,
                vec![meta(BUCKET, b"a", 1, 100), meta(BUCKET, b"b", 2, 101)],
            )
            .map_err(Into::into)
        },
        |_| Duration::from_micros(50),
    );
    assert_eq!(attempts, 2, "the failed attempt was retried once");
    assert_eq!(n.published, 2);
    assert_eq!(md.published.borrow().len(), 2);
    assert!(replay_write_gate(Some(&put), true).is_ok());
    // the start's backoff: 1 s doubling, capped at 30 s
    assert_eq!(start_replay_pause(1), Duration::from_secs(1));
    assert_eq!(start_replay_pause(3), Duration::from_secs(4));
    assert_eq!(start_replay_pause(40), Duration::from_secs(30));
}

fn run_quarantining(
    md: &Md,
    metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    quarantine: &super::bench_replay::Quarantine,
) -> Result<Replayed, super::bench_replay::ReplayFailure> {
    run_quarantining_ids(md, metas, quarantine, &Cell::new(0))
}

/// [`run_quarantining`] whose ID draws fail with `ERR_INTERNAL` (an RNG failure) while `rng_fails` is above 0.
fn run_quarantining_ids(
    md: &Md,
    metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    quarantine: &super::bench_replay::Quarantine,
    rng_fails: &Cell<u32>,
) -> Result<Replayed, super::bench_replay::ReplayFailure> {
    run_quarantining_scan(md, metas, quarantine, rng_fails, &[])
}

/// [`run_quarantining_ids`] with the scan's own quarantines.
fn run_quarantining_scan(
    md: &Md,
    metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    quarantine: &super::bench_replay::Quarantine,
    rng_fails: &Cell<u32>,
    scan: &[super::bench_replay::QuarantineAudit],
) -> Result<Replayed, super::bench_replay::ReplayFailure> {
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = 0u8;
    let mut ids = || -> Result<EventIds, NvStxError> {
        if rng_fails.get() > 0 {
            rng_fails.set(rng_fails.get() - 1);
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build());
        }
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    super::bench_replay::replay_namespace_quarantining(
        md,
        &live(),
        metas,
        &dl,
        &mut ids,
        &mut |_| false,
        quarantine,
        scan,
    )
}

/// The decoded audit event of a recorded quarantine draft.
fn audit_event(d: &OutboxEventDraft) -> nv_stx_telemetry::audit::proto::AuditEvent {
    nv_stx_telemetry::audit::decode(&d.data)
        .expect("the draft carries a valid SEAM-18 event")
        .event()
        .clone()
}

/// The quarantine event's details.
fn quarantined_details(
    ev: &nv_stx_telemetry::audit::proto::AuditEvent,
) -> nv_stx_telemetry::audit::proto::IoReplayRecordQuarantined {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::IoReplayRecordQuarantined(q)) => q.clone(),
        other => panic!("not a quarantine event: {other:?}"),
    }
}

/// The storage replay's system actor (XO condition on the audit slice).
fn replay_actor() -> nv_stx_telemetry::audit::proto::Actor {
    use nv_stx_telemetry::audit::proto::{Actor, SystemActor, actor::Actor as Form};
    Actor {
        actor: Some(Form::System(SystemActor {
            service: "storage".into(),
        })),
    }
}

/// XO follow-up to the promotion's review M3: one record the replay can never accept (its principal does not decode,
/// `IO_INTEGRITY_FAILURE`, retry class `after_change`) fails three start attempts in a row, is then quarantined, and
/// the fourth attempt publishes every other answered PUT and ends: writes open. Its segment stays off the replay floor
/// (so every later start reports it again), and nothing of it is published.
#[test]
fn a_poison_record_is_quarantined_after_three_attempts_and_everything_else_publishes() {
    use super::bench_ack::{POISON_ATTEMPTS, replay_until_done, replay_write_gate};
    use super::bench_replay::floor_may_advance;
    use nv_stx_rpc::proto::exec as px;
    use px::target_identity::Kind;
    let put = Kind::Put(px::PutTarget::default());
    let md = Md::default();
    let (mut poison, poison_receipt) = meta(BUCKET, b"b", 2, 101);
    poison.principal = vec![0xFF; 8];
    let poison_at = (
        poison_receipt.locator.segment_id,
        poison_receipt.locator.offset,
    );
    let metas = vec![
        meta(BUCKET, b"a", 1, 100),
        (poison, poison_receipt),
        meta(BUCKET, b"c", 3, 102),
    ];
    let mut attempts = 0u32;
    let mut seen: Vec<usize> = Vec::new();
    let n = replay_until_done(
        |q| {
            attempts += 1;
            seen.push(q.len());
            assert!(replay_write_gate(Some(&put), false).is_err());
            let r = run_quarantining(&md, metas.clone(), q);
            if let Err(f) = &r {
                assert_eq!(f.error.code(), io::IO_INTEGRITY_FAILURE);
                assert_eq!(f.record, Some(poison_at), "the failure names its record");
            }
            r
        },
        |_| Duration::from_micros(50),
    );
    assert_eq!(attempts, POISON_ATTEMPTS + 1);
    assert_eq!(
        seen,
        vec![0, 0, 0, 1],
        "quarantined after three refusals in a row"
    );
    assert_eq!((n.quarantined, n.published, n.current), (1, 1, 1));
    let keys: Vec<Vec<u8>> = md.published.borrow().iter().map(|p| p.0.clone()).collect();
    assert_eq!(
        keys,
        vec![b"a".to_vec(), b"c".to_vec()],
        "the poison is never published"
    );
    assert!(!floor_may_advance(&n), "its segment stays off the floor");
    assert!(replay_write_gate(Some(&put), true).is_ok(), "writes open");
    // the quarantine is audited once, by the attempt that ended the replay: the replay is the actor, and with its
    // principal undecodable the record names no bucket, so the target is the namespace
    let audits = md.audits.borrow();
    assert_eq!(audits.len(), 1);
    let (scope, _, draft) = &audits[0];
    assert_eq!(*scope, ns(NS));
    assert_eq!(draft.partition, 0);
    let ev = audit_event(draft);
    assert_eq!(ev.actor, Some(replay_actor()));
    let target = ev.target.clone().unwrap();
    assert!(target.resource_kind.is_empty() && target.resource_id.is_empty());
    let d = quarantined_details(&ev);
    assert_eq!(
        (d.segment_id.as_slice(), d.offset),
        (&poison_at.0[..], poison_at.1)
    );
    assert_eq!(d.reason_code, io::IO_INTEGRITY_FAILURE.get());
    assert!(d.commit_id.is_empty() && d.internal_generation.is_empty());
}

/// XO condition on the audit slice: a scan-level quarantine (a region the scan reached only by resync, no meta of it
/// decodes) is audited under the scope a decodable meta of its namespace lends, and the event's actor is the storage
/// replay, never that meta's principal; the target is the namespace. A record quarantined at the replay whose meta
/// decodes targets its bucket and names its CommitId and generation.
#[test]
fn a_scan_level_quarantine_is_audited_with_the_replay_as_actor_and_the_namespace_as_target() {
    use super::bench_replay::{Quarantine, QuarantineAudit};
    use nv_stx_errors::pf;
    let md = Md::default();
    let lender = meta(BUCKET, b"a", 1, 100);
    let refused = meta(BUCKET, b"b", 2, 101);
    let refused_at = (refused.1.locator.segment_id, refused.1.locator.offset);
    let mut q = Quarantine::new();
    q.insert(refused_at, pf::PF_FORMAT_UNSUPPORTED);
    let region = QuarantineAudit {
        at: ([0x5A; 16], 8192),
        len: 4096,
        reason: pf::PF_CHECKSUM_MISMATCH,
        named: None,
    };
    let n = run_quarantining_scan(
        &md,
        vec![lender.clone(), refused.clone()],
        &q,
        &Cell::new(0),
        std::slice::from_ref(&region),
    )
    .unwrap();
    assert_eq!((n.published, n.quarantined), (1, 1));
    let audits = md.audits.borrow();
    assert_eq!(audits.len(), 2, "one event per quarantine");
    let lent = PrincipalContext::from_cbe_slice(&lender.0.principal).unwrap();
    for (scope, principal, draft) in audits.iter() {
        assert_eq!(*scope, ns(NS));
        assert_eq!(
            *principal, lent,
            "the context is the decodable meta's, for scope only"
        );
        let ev = audit_event(draft);
        assert_eq!(ev.actor, Some(replay_actor()), "never the lent principal");
        assert!(ev.request_id.is_empty() && ev.trace_id.is_empty());
        assert_eq!(draft.partition, 0);
        assert_eq!(draft.commit_id, None);
    }
    // the scan's region: the namespace is the target
    let scan_ev = audit_event(&audits[0].2);
    let target = scan_ev.target.clone().unwrap();
    assert!(target.resource_kind.is_empty() && target.resource_id.is_empty());
    assert_eq!(
        target.scope.unwrap().namespace_id,
        ns(NS).namespace.as_bytes().to_vec()
    );
    let d = quarantined_details(&scan_ev);
    assert_eq!(
        (d.segment_id, d.offset, d.len),
        (vec![0x5A; 16], 8192, 4096)
    );
    assert_eq!(d.reason_code, pf::PF_CHECKSUM_MISMATCH.get());
    assert!(d.commit_id.is_empty());
    // the replay's: its meta decodes, so the bucket and its IDs
    let rec_ev = audit_event(&audits[1].2);
    let target = rec_ev.target.clone().unwrap();
    assert_eq!(
        (target.resource_kind.as_str(), target.resource_id),
        ("bucket", refused.0.bucket.to_vec())
    );
    let d = quarantined_details(&rec_ev);
    assert_eq!(
        (d.segment_id.as_slice(), d.offset),
        (&refused_at.0[..], refused_at.1)
    );
    assert_eq!(d.reason_code, pf::PF_FORMAT_UNSUPPORTED.get());
    assert_eq!(
        (d.commit_id, d.internal_generation),
        (refused.0.commit_id.to_vec(), refused.0.generation.to_vec())
    );
}

/// XO: a failed audit write keeps the start attempt failed (fail closed, writes at 503), naming no record, so it
/// never counts toward a quarantine; the next attempt writes it and the replay ends.
#[test]
fn a_failed_quarantine_audit_write_fails_the_attempt_and_is_retried() {
    use super::bench_ack::{replay_until_done, replay_write_gate};
    use super::bench_replay::Quarantine;
    use nv_stx_rpc::proto::exec as px;
    use px::target_identity::Kind;
    let put = Kind::Put(px::PutTarget::default());
    let md = Md::default();
    md.audit_fails.set(4);
    let refused = meta(BUCKET, b"b", 2, 101);
    let mut q = Quarantine::new();
    q.insert(
        (refused.1.locator.segment_id, refused.1.locator.offset),
        io::IO_INTEGRITY_FAILURE,
    );
    let metas = vec![meta(BUCKET, b"a", 1, 100), refused];
    let mut attempts = 0u32;
    let n = replay_until_done(
        |_| {
            attempts += 1;
            assert!(replay_write_gate(Some(&put), false).is_err());
            let r = run_quarantining(&md, metas.clone(), &q);
            if let Err(f) = &r {
                assert_eq!(f.error.code(), md::MD_AUTHORITY_UNAVAILABLE);
                assert_eq!(f.record, None, "never the record's own failure");
            }
            r
        },
        |_| Duration::from_micros(50),
    );
    assert_eq!(attempts, 5, "four failed writes, then the one that lands");
    assert_eq!(n.quarantined, 1);
    assert_eq!(md.audits.borrow().len(), 1);
}

/// S6.23 slice D2-1 (Z′): a quarantined record whose IDs decode (refused for its own content: an unpublished 2-sync
/// carrier) is noted for its key, once however many attempts report it, so a DELETE of that key withdraws it; the
/// records the replay published are never noted. A committed DELETE's list is forgotten, and a commit noted since
/// stays.
#[test]
fn a_quarantined_record_is_given_up_for_its_keys_delete() {
    use super::bench_ack::replay_until_done;
    use nv_stx_types::id::{CommitId, InternalGenerationId};
    let md = Md::default();
    let (mut poison, poison_receipt) = meta(BUCKET, b"b", 2, 101);
    poison.carrier_is_object = false;
    let (commit, generation) = (
        CommitId::from_bytes(poison.commit_id).unwrap(),
        InternalGenerationId::from_bytes(poison.generation).unwrap(),
    );
    let metas = vec![meta(BUCKET, b"a", 1, 100), (poison, poison_receipt)];
    let n = replay_until_done(
        |q| {
            // a later attempt reports it again: still one entry
            let _ = run_quarantining(&md, metas.clone(), q);
            run_quarantining(&md, metas.clone(), q)
        },
        |_| Duration::from_micros(50),
    );
    // the doubled run publishes `a` first, so the counted run finds it current
    assert_eq!((n.quarantined, n.published + n.current), (1, 1));
    let b: BucketId = tid(BUCKET);
    let key = ObjectKey::from_wire_bytes(b"b").unwrap();
    assert_eq!(md.given_up.of(b, &key), vec![(commit, generation)]);
    assert!(
        md.given_up
            .of(b, &ObjectKey::from_wire_bytes(b"a").unwrap())
            .is_empty(),
        "a published record is never given up"
    );
    let later = (CommitId::from_bytes([0xC9; 16]).unwrap(), generation);
    // q79 C8c: a given-up Complete keeps its upload for the DELETE's wake; a PUT's has none
    let upload = nv_stx_types::id::UploadId::from_bytes([0x5E; 16]).unwrap();
    md.given_up.note(b, &key, later.0, later.1, Some(upload));
    assert_eq!(
        md.given_up.uploads_of(b, &key, &md.given_up.of(b, &key)),
        vec![None, Some(upload)]
    );
    md.given_up.withdrawn(b, &key, &[(commit, generation)]);
    assert_eq!(md.given_up.of(b, &key), vec![later]);
    md.given_up.withdrawn(b, &key, &[later]);
    assert!(md.given_up.of(b, &key).is_empty());
}

/// The S6.23 gate in a product build (the XO's HIGH of 12 November 2026; runs in every build, DEFAULT features
/// included). (1) A one-sync PUT the start replay gave up on is on the DELETE's withdraw list, read through
/// `serve::withdraw_list`, which both DELETE arms call: the value a build without `bed-config-source` used to zero.
/// (2) Once that DELETE's withdrawal committed (the record's marker `Abandoned`: object-io's `delete_current` /
/// `withdraw_given_up_only` with that list, #1983), a later start's replay of the same record never publishes it and no
/// head comes back: the deleted key stays deleted.
#[test]
fn s623_a_product_delete_withdraws_a_given_up_put_and_the_key_stays_deleted() {
    use super::bench_ack::replay_until_done;
    use nv_stx_types::id::{CommitId, InternalGenerationId};
    let md = Md::default();
    let (mut poison, receipt) = meta(BUCKET, b"b", 2, 101);
    poison.carrier_is_object = false;
    let (commit, generation) = (
        CommitId::from_bytes(poison.commit_id).unwrap(),
        InternalGenerationId::from_bytes(poison.generation).unwrap(),
    );
    let metas = vec![(poison, receipt)];
    let n = replay_until_done(
        |q| run_quarantining(&md, metas.clone(), q),
        |_| Duration::from_micros(50),
    );
    assert_eq!(n.quarantined, 1, "harness: the replay gave the PUT up");
    let b: BucketId = tid(BUCKET);
    let key = ObjectKey::from_wire_bytes(b"b").unwrap();
    // (1) the DELETE's list names the given-up PUT
    assert_eq!(
        crate::exec::serve::withdraw_list(&md.given_up, b, &key),
        vec![(commit, generation)],
        "a DELETE of the key would withdraw nothing: the given-up PUT can come back"
    );
    // (2) withdrawn by that DELETE, the same record replayed at a later start (now publishable) stays unpublished
    let after = Md::default();
    let (record, r) = meta(BUCKET, b"b", 2, 101);
    after.abandoned.borrow_mut().insert(record.commit_id);
    let n = run(&after, vec![(record, r)]).unwrap();
    assert_eq!((n.published, n.withdrawn), (0, 1));
    assert!(after.published.borrow().is_empty(), "never published");
    assert!(
        after.heads.borrow().is_empty(),
        "the deleted key stays deleted"
    );
}

/// The other half: a record whose step fails only transiently (a metadata blip on its head read, five attempts in a
/// row) is retried with the backoff and never quarantined; it publishes once the store answers.
#[test]
fn a_transient_fault_on_a_record_never_quarantines_it() {
    use super::bench_ack::replay_until_done;
    let md = Md::default();
    md.head_fails.set(5);
    let mut seen: Vec<usize> = Vec::new();
    let n = replay_until_done(
        |q| {
            seen.push(q.len());
            let r = run_quarantining(&md, vec![meta(BUCKET, b"k", 1, 100)], q);
            if let Err(f) = &r {
                assert_eq!(f.record, None, "a transient failure names no record");
            }
            r
        },
        |_| Duration::from_micros(50),
    );
    assert_eq!(seen, vec![0; 6], "retried five times, nothing quarantined");
    assert_eq!((n.quarantined, n.published), (0, 1));
}

/// Review H2 on 78bda90b7: a segment the start's replay holds (a quarantined, refused or damaged answered PUT, whose
/// records have no metadata row) is kept by the reclaimer, which would otherwise take its row-less records as orphans
/// and unlink it once every other record retired. DENY: a held segment is kept. ALLOW: any other segment is not held.
#[test]
fn a_segment_the_replay_holds_is_never_reclaimed() {
    let reclaim = super::reclaim::Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY);
    let (_, poison) = meta(BUCKET, b"b", 2, 101);
    let held = poison.locator.segment_id;
    reclaim.hold([held]);
    assert!(reclaim.is_held(&held));
    assert!(!reclaim.is_held(&[0x34; 16]));
}

/// XO HIGH (M1 on 35393c40c): a fault of the node, not of the record (an RNG failure drawing the replay's event IDs,
/// then one inside the publication), hits the first record on six attempts in a row. Only record-intrinsic refusals
/// count toward the quarantine, so nothing is quarantined: writes stay at 503 and the replay retries with the backoff,
/// and once the fault clears every answered PUT publishes.
#[test]
fn a_node_fault_on_a_record_never_quarantines_it_and_writes_wait_for_it() {
    use super::bench_ack::{replay_until_done, replay_write_gate};
    use nv_stx_rpc::proto::exec as px;
    use px::target_identity::Kind;
    let put = Kind::Put(px::PutTarget::default());
    let md = Md::default();
    md.publish_fails.set(3);
    let rng_fails = Cell::new(3);
    let metas = vec![meta(BUCKET, b"a", 1, 100), meta(BUCKET, b"b", 2, 101)];
    let mut seen: Vec<usize> = Vec::new();
    let n = replay_until_done(
        |q| {
            seen.push(q.len());
            assert!(replay_write_gate(Some(&put), false).is_err(), "writes wait");
            let r = run_quarantining_ids(&md, metas.clone(), q, &rng_fails);
            if let Err(f) = &r {
                assert_eq!(f.error.code(), nv_stx_errors::err::ERR_INTERNAL);
                assert_eq!(f.record, None, "a node fault names no record");
            }
            r
        },
        |_| Duration::from_micros(50),
    );
    assert_eq!(seen, vec![0; 7], "six failed attempts, nothing quarantined");
    assert_eq!((n.quarantined, n.published), (0, 2));
    assert!(replay_write_gate(Some(&put), true).is_ok());
}

/// XO check on #1651 (014f65d3e): the ordinary crash after a publication and before the floor advanced. The restart's
/// replay finds the record's own commit already landed and takes it as done: its head is its own generation
/// (`current`), or, once a DELETE removed that head, its PublicationMarker under its commit ID is `Committed`
/// (`settled`); both are read before any publication, so `IO_GENERATION_EXISTS` is never reached for its own commit.
/// No strike, nothing quarantined, and the floor advances.
#[test]
fn published_then_crash_before_the_floor_advance_restarts_with_no_quarantine_and_the_floor_advances()
 {
    use super::bench_ack::replay_until_done;
    use super::bench_replay::floor_may_advance;
    let md = Md::default();
    let metas = vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 101)];
    let start = |md: &Md| {
        let mut attempts = 0u32;
        let n = replay_until_done(
            |q| {
                attempts += 1;
                assert!(q.is_empty(), "never a strike");
                run_quarantining(md, metas.clone(), q)
            },
            |_| Duration::from_micros(50),
        );
        (n, attempts)
    };
    // the crashed process's first start publishes both; the crash comes before its floor advance
    let (first, _) = start(&md);
    assert_eq!(first.published, 2);
    // restart: both commits landed, the heads are their own generations
    let (again, attempts) = start(&md);
    assert_eq!(attempts, 1);
    assert_eq!(
        (again.published, again.current, again.quarantined),
        (0, 2, 0)
    );
    assert!(floor_may_advance(&again));
    // k2 deleted since: its marker says its own commit landed
    md.heads.borrow_mut().remove(&(tid(BUCKET), b"k2".to_vec()));
    let (third, attempts) = start(&md);
    assert_eq!(attempts, 1);
    assert_eq!(
        (
            third.published,
            third.current,
            third.settled,
            third.quarantined
        ),
        (0, 1, 1, 0)
    );
    assert!(floor_may_advance(&third));
    assert_eq!(md.published.borrow().len(), 2, "never published twice");
}

/// Slice A review MED-1: with the skew guard retired, a start whose TSO read fails is a failed attempt naming no
/// record, retried with writes at 503, never served with an unseeded commit clock. DENY: the first attempt has no TSO,
/// so nothing is replayed and no write passes. ALLOW: the second reads one, seeds the clock past it (+ the margin) and
/// the replay runs.
#[test]
fn a_start_with_no_tso_is_retried_and_never_served_unseeded() {
    use super::bench_ack::{replay_until_done, replay_write_gate, seed_commit_clock};
    use super::route_put::{COMMIT_CLOCK, tso_ns};
    use nv_stx_rpc::proto::exec as px;
    use px::target_identity::Kind;
    let put = Kind::Put(px::PutTarget::default());
    let md = Md::default();
    let ts: u64 = (1_794_182_400_000 << 18) + 7;
    let mut reads = 0u32;
    let mut replays = 0u32;
    let n = replay_until_done(
        |q| {
            reads += 1;
            assert!(replay_write_gate(Some(&put), false).is_err(), "writes wait");
            let read = if reads == 1 {
                Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())
            } else {
                Ok(ts)
            };
            let seeded = seed_commit_clock(read).inspect_err(|f| {
                assert_eq!(f.record, None, "no TSO names no record");
            })?;
            assert_eq!(seeded, ts);
            assert!(
                COMMIT_CLOCK.latest() >= tso_ns(ts),
                "seeded before the replay"
            );
            replays += 1;
            run_quarantining(&md, vec![meta(BUCKET, b"k", 1, 100)], q)
        },
        |_| Duration::from_micros(50),
    );
    assert_eq!((reads, replays), (2, 1));
    assert_eq!(n.published, 1);
}

// S6.25 item 1(b): the metering evidence of the two-sync, one-sync and replayed publications, over these fixtures; they
// run in the bed's builds, as before (S4.19 opened `[billing]` to every `data-path` build; the host-wiring guard here
// reads both starts)
#[cfg(feature = "bed-config-source")]
mod metering;

// S4.20 P1b-3c2 (XO): a product PUT's metering.evidence through CP-023's intake tick and its usage route, over storage's
// own provider operations and the product start's registration (the product feature set: `provider-cp-019`)
#[cfg(feature = "provider-cp-019")]
mod intake_e2e;

// SEAM-13 INV-ID-09: storage's own admission "now" (`own_admission::admitted_at`, the bed's `OwnAdmission`), the answer
// a recovery view's `admission` takes (INV-ID-10 feed, INV-ID-56 no feed). Each DENY is paired with an ALLOW.

const OWN_TD: &str = "dev-bed";
const OWN_CLUSTER: [u8; 16] = [0xC1; 16];
/// The SPKI digest storage's own decision binds and its leaf presents.
const OWN_SPKI: [u8; 32] = [0x5A; 32];
const HOUR_MS: u64 = 3_600_000;

/// One admission-signer member and the signers file naming it.
struct OwnSigner {
    key: EcdsaKeyPair,
    member_id: [u8; 16],
    signers: AdmissionSigners,
}

fn own_signer() -> OwnSigner {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).unwrap();
    let mut point = [0u8; 65];
    point.copy_from_slice(key.public_key().as_ref());
    let member_id = [0x3E; 16];
    let signers = AdmissionSigners::new(OWN_TD, OWN_CLUSTER, vec![(member_id, point)]).unwrap();
    OwnSigner {
        key,
        member_id,
        signers,
    }
}

/// Storage's own signed Storage decision naming `local()`'s admission (ID, generation, node), bound to [`OWN_SPKI`],
/// valid from `issued_at_ms` until `not_after_ms`.
fn own_decision(s: &OwnSigner, issued_at_ms: u64, not_after_ms: u64) -> Vec<u8> {
    let a = local().admission;
    let d = AdmissionDecision {
        common: DecisionCommon {
            admission_id: *a.admission.as_bytes(),
            generation: a.generation.get(),
            trust_domain: OWN_TD.to_owned(),
            cluster_id: OWN_CLUSTER,
            node_id: *a.service.node.as_bytes(),
            key_epoch: 1,
            hardware_class: "dev-bed".to_owned(),
            evidence_digest: [0; 32],
            challenge_id: [0x21; 16],
            claims: Vec::new(),
            policy: ([0x22; 16], 1),
            reference_set: ([0x23; 16], 1),
            collateral_generation: 1,
            verifier: (s.member_id, "bed-fixture".to_owned()),
            issued_at_ms,
            not_after_ms,
            audience: vec!["peers".to_owned()],
            mode: DecisionMode::Development,
            extensions: Vec::new(),
            separation: Separation::Host,
            trust_root: None,
        },
        service: Some(ServiceTerms {
            device_decision: ([0x24; 16], 1),
            role: u64::from(ServiceRole::Storage.code()),
            qualifier: None,
            service_key_spki_sha256: OWN_SPKI,
            cert_serial: Vec::new(),
            software: Vec::new(),
            scope: ServiceScope {
                pools: Vec::new(),
                namespaces: DecisionNamespaces::Pool,
                scope_generation: 1,
            },
            config_generation: 1,
            development_epoch: 1,
            instance_id: None,
        }),
    };
    let rng = SystemRandom::new();
    sign_decision(&d, |tbs| {
        s.key.sign(&rng, tbs).ok().map(|x| x.as_ref().to_vec())
    })
    .unwrap()
}

fn own_inputs<'a>(s: &'a OwnSigner, keys: &'a [MemberKey<'a>]) -> OwnInputs<'a> {
    OwnInputs {
        trust_domain: s.signers.trust_domain(),
        cluster_id: *s.signers.cluster_id(),
        member_keys: keys,
        presented_spki_sha256: Some(OWN_SPKI),
        require_production: false,
    }
}

/// The kernel's recovery mint for k1 in BUCKET under `live()` with `admission` as the view's answer.
fn mint_under(admission: Option<AdmissionRef>) -> Result<(), DomainError> {
    let view = RecoveryLive {
        admission,
        ..live()
    };
    mint_recovery_context(
        &view,
        &view.local,
        view.scope,
        tid(BUCKET),
        ObjectKey::from_wire_bytes(b"k1").unwrap(),
        principal(),
        tid(0x44),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
    .map(|_| ())
}

/// ALLOW: a valid, unrevoked decision is admitted now (the pure check at a time, and the bed wrapper on the bed
/// clock), its answer is exactly the instance's admission, and the recovery mint succeeds under it.
#[cfg(feature = "bed-config-source")]
#[test]
fn own_admission_a_valid_decision_is_admitted_now_and_the_mint_succeeds() {
    let s = own_signer();
    let (now, _) = bed_system_clock();
    let bytes = own_decision(&s, now - 60_000, now + HOUR_MS);
    let keys = s.signers.member_keys();
    let pure = admitted_at(
        &bytes,
        &own_inputs(&s, &keys),
        now,
        Revocation::NotConfigured,
    );
    assert_eq!(pure, Ok(local().admission));
    let probe = OwnAdmission::unit_probe(bytes, s.signers.clone(), OWN_SPKI, 2);
    let a = probe.admitted_now();
    assert_eq!(a, Ok(local().admission));
    assert_eq!(mint_under(a.ok()), Ok(()));
}

/// DENY: an expired decision is not admitted (at its `not_after_ms`, and a decision whose `not_after_ms` has passed on
/// the bed clock), the refusal is logged with the generation and the reason, and the mint refuses (concealed). ALLOW
/// pair: the same bytes before expiry, asked after the refusals, are admitted (every call re-verifies; nothing cached).
#[cfg(feature = "bed-config-source")]
#[test]
fn own_admission_an_expired_decision_is_refused_and_mints_nothing() {
    let s = own_signer();
    let (now, _) = bed_system_clock();
    let keys = s.signers.member_keys();
    let inputs = own_inputs(&s, &keys);
    let bytes = own_decision(&s, now - 60_000, now + HOUR_MS);
    for t in [now + HOUR_MS, now + 2 * HOUR_MS] {
        assert_eq!(
            admitted_at(&bytes, &inputs, t, Revocation::NotConfigured),
            Err(NotAdmitted::Expired)
        );
    }
    assert_eq!(
        admitted_at(&bytes, &inputs, now, Revocation::NotConfigured),
        Ok(local().admission)
    );
    // a decision already past its not_after on the bed clock, through the wrapper the replay calls
    let past = OwnAdmission::unit_probe(
        own_decision(&s, now - 2 * HOUR_MS, now - 1_000),
        s.signers.clone(),
        OWN_SPKI,
        2,
    );
    let (a, log) = logged(|| past.admitted_now());
    assert_eq!(a, Err(NotAdmitted::Expired));
    assert!(log.contains("expired"), "{log}");
    assert!(log.contains("generation=2"), "{log}");
    assert_eq!(mint_under(a.ok()), Err(DomainError::ScopeMismatch));
}

/// DENY: an admission the revocation source names is refused and mints nothing. ALLOW pair: an entry for another
/// admission refuses nothing, and the same check answers anew on each call (revoked after an admitted answer).
#[cfg(feature = "bed-config-source")]
#[test]
fn own_admission_a_revoked_admission_is_refused_and_mints_nothing() {
    let s = own_signer();
    let (now, _) = bed_system_clock();
    let keys = s.signers.member_keys();
    let inputs = own_inputs(&s, &keys);
    let bytes = own_decision(&s, now - 60_000, now + HOUR_MS);
    let own = *local().admission.admission.as_bytes();
    let revoked = Cell::new(None::<[u8; 16]>);
    let check = |id: &[u8; 16], generation: u64| revoked.get() == Some(*id) && generation == 2;
    // ALLOW: nothing revoked, then another admission revoked
    assert_eq!(
        admitted_at(&bytes, &inputs, now, Revocation::ById(&check)),
        Ok(local().admission)
    );
    revoked.set(Some([0x77; 16]));
    let a = admitted_at(&bytes, &inputs, now, Revocation::ById(&check)).ok();
    assert_eq!(a, Some(local().admission));
    assert_eq!(mint_under(a), Ok(()));
    // DENY: this instance's own admission revoked, on the next call
    revoked.set(Some(own));
    let r = admitted_at(&bytes, &inputs, now, Revocation::ById(&check));
    assert_eq!(r, Err(NotAdmitted::Revoked));
    assert_eq!(mint_under(r.ok()), Err(DomainError::ScopeMismatch));
}

/// WP-D3-17 L2b, a ruled behaviour change (operator ruling q122; SEAM-13 INV-ID-10 as the XO approved it): this test
/// asserted that a configured feed that has not installed a snapshot refuses storage's own valid decision. It now holds
/// the ruled rule, keeping the fail-closed half for what is revoked:
/// - ALLOW: a feed not read yet (stale, an alert) admits the unexpired, unrevoked decision, and the mint succeeds, as
///   with no feed configured;
/// - DENY: an entry naming storage's own node, enforced from a restart-read answer before any snapshot installed (the
///   view still stale), refuses it (`Revoked`), and the mint refuses;
/// - DENY: an expired decision is refused on the same stale feed.
#[cfg(feature = "bed-config-source")]
#[test]
fn own_admission_a_feed_not_installed_admits_and_still_refuses_what_it_revoked() {
    use nv_stx_identity::revocation::{RevocationEntry, Subject};
    let s = own_signer();
    let (now, _) = bed_system_clock();
    let keys = s.signers.member_keys();
    let inputs = own_inputs(&s, &keys);
    let bytes = own_decision(&s, now - 60_000, now + HOUR_MS);
    let view = RevocationView::new(OWN_TD, OWN_CLUSTER);
    assert!(!view.is_fresh(now, 120_000), "never installed: stale");
    let r = admitted_at(&bytes, &inputs, now, Revocation::Feed { view: &view });
    assert_eq!(r, Ok(local().admission));
    assert_eq!(mint_under(r.ok()), Ok(()));
    let a = admitted_at(&bytes, &inputs, now, Revocation::NotConfigured).ok();
    assert_eq!(a, Some(local().admission));
    // DENY: the own node revoked, still stale
    let mut revoked = RevocationView::new(OWN_TD, OWN_CLUSTER);
    revoked
        .enforce(&[RevocationEntry {
            id: [0xE1; 16],
            subject: Subject::Node {
                node_id: *local().admission.service.node.as_bytes(),
                below_key_epoch: None,
            },
            reason: 1,
            effective_generation: 1,
            effective_from_ms: now - 1_000,
            issued_by: [0x3E; 16],
        }])
        .unwrap();
    assert!(!revoked.is_fresh(now, 120_000), "still stale");
    let r = admitted_at(&bytes, &inputs, now, Revocation::Feed { view: &revoked });
    assert_eq!(r, Err(NotAdmitted::Revoked));
    assert_eq!(mint_under(r.ok()), Err(DomainError::ScopeMismatch));
    // DENY: expired, on the stale feed
    let old = own_decision(&s, now - HOUR_MS, now - 1);
    let r = admitted_at(&old, &inputs, now, Revocation::Feed { view: &view });
    assert_eq!(r, Err(NotAdmitted::Expired));
}

/// A test double for storage's own admission probe (storage cannot sign a real feed): it answers its one value.
struct Probe(std::sync::Mutex<Result<AdmissionRef, NotAdmitted>>);

impl Probe {
    fn new(answer: Result<AdmissionRef, NotAdmitted>) -> Self {
        Self(std::sync::Mutex::new(answer))
    }
}

impl super::bench_replay::AdmittedNow for Probe {
    fn admitted_now(&self) -> Result<AdmissionRef, NotAdmitted> {
        *self.0.lock().unwrap()
    }
}

/// One start attempt as `ExecHost::bench_replay` runs it: the view's admission from ONE probe answer
/// (`recovery_admission`, as `recovery_live` asks it), then the namespace's replay under that view.
fn attempt_under(
    md: &Md,
    probe: &Probe,
    metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    quarantine: &super::bench_replay::Quarantine,
) -> Result<Replayed, super::bench_replay::ReplayFailure> {
    let admission = super::bench_replay::recovery_admission(probe)?;
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = 0u8;
    let mut ids = || -> Result<EventIds, NvStxError> {
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    super::bench_replay::replay_namespace_quarantining(
        md,
        &RecoveryLive {
            admission,
            ..live()
        },
        metas,
        &dl,
        &mut ids,
        &mut |_| false,
        quarantine,
        &[],
    )
}

/// #1754 review MED, as changed by WP-D3-17 L2b (a ruled behaviour change, operator ruling q122): the start replay runs
/// before the revocation feed's first snapshot installs. The MED's concern stays held: the data path never opens with
/// an acked PUT refused (a 200 then a 404 on the writing node). Before L2b that was a retried attempt; now a feed not
/// read yet is an alert, so storage's own unexpired, unrevoked admission answers admitted at once (the probe answers
/// what `admitted_at` answers on an unread feed, `own_admission_a_feed_not_installed_admits_...`), and the FIRST
/// attempt publishes the acked PUT exactly once, never retried, and its head is readable. No double publish: a
/// further replay publishes nothing. The deny half (expired or revoked: refused, never published) is the next test.
#[test]
fn a_start_replay_before_the_feed_installs_publishes_the_acked_put_once() {
    use super::bench_ack::replay_until_done;
    let md = Md::default();
    let probe = Probe::new(Ok(local().admission));
    let mut outcomes = Vec::new();
    let (n, log) = logged(|| {
        replay_until_done(
            |q| {
                let r = attempt_under(&md, &probe, vec![meta(BUCKET, b"k1", 1, 100)], q);
                outcomes.push(
                    r.as_ref()
                        .map(|_| (md.published.borrow().len(), md.contexts.borrow().len()))
                        .map_err(|f| (f.error.code(), f.record)),
                );
                r
            },
            |_| panic!("an unread feed must not fail the attempt"),
        )
    });
    assert_eq!(outcomes, vec![Ok((1, 1))], "published once, first attempt");
    assert_eq!((n.published, n.refused), (1, 0));
    assert!(super::bench_replay::floor_may_advance(&n));
    assert!(!log.contains("revocation feed not yet installed"), "{log}");
    // readable: the key's head is the acked PUT's generation
    assert_eq!(
        md.heads
            .borrow()
            .get(&(tid(BUCKET), b"k1".to_vec()))
            .map(|h| h.generation),
        Some(gen_id(1))
    );
    // no double publish: a further replay of the same mark (the next start) publishes nothing
    let again = attempt_under(
        &md,
        &probe,
        vec![meta(BUCKET, b"k1", 1, 100)],
        &super::bench_replay::Quarantine::new(),
    )
    .unwrap();
    assert_eq!((again.published, again.refused), (0, 0));
    assert_eq!(md.published.borrow().len(), 1);
}

/// PRESERVE (#1754 follow-up; since WP-D3-17 L2b no answer fails the attempt). An expired or revoked admission keeps its
/// behaviour, stale feed or not:
/// the attempt succeeds at once (never retried, so the data path opens), the acked PUT is refused and not published,
/// and its segment stays off the replay floor; no feed-retry warning is logged.
#[test]
fn an_expired_or_revoked_admission_still_opens_the_data_path_without_retrying() {
    use super::bench_ack::replay_until_done;
    for why in [NotAdmitted::Expired, NotAdmitted::Revoked] {
        let md = Md::default();
        let probe = Probe::new(Err(why));
        let mut attempts = 0u32;
        let (n, log) = logged(|| {
            replay_until_done(
                |q| {
                    attempts += 1;
                    attempt_under(&md, &probe, vec![meta(BUCKET, b"k1", 1, 100)], q)
                },
                |_| panic!("{why:?}: the attempt must not be retried"),
            )
        });
        assert_eq!(attempts, 1, "{why:?}");
        assert_eq!((n.refused, n.published), (1, 0), "{why:?}");
        assert!(!super::bench_replay::floor_may_advance(&n), "{why:?}");
        assert!(md.published.borrow().is_empty(), "{why:?}");
        assert!(
            !log.contains("revocation feed not yet installed"),
            "{why:?}: {log}"
        );
    }
}

/// A publication port over every key's head: a one-sync publication (`publish_settled`) carries the head-age guard and
/// replaces only an older stamp, as G3 on the locked head; an unconditional one (the two-sync path) replaces any head.
/// A key's head in [`Heads`]: its generation, stamp and `tso_ordered`.
type HeadRow = ([u8; 16], i64, bool);

#[derive(Default)]
struct Heads {
    heads: std::sync::Mutex<HashMap<Vec<u8>, HeadRow>>,
}

impl super::put::Publish for Heads {
    async fn publish(
        &self,
        req: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>,
    ) -> Result<nv_stx_object_io::pipeline::publication::PublishOutcome, NvStxError> {
        use nv_stx_object_io::pipeline::engine::PutCondition;
        let mut heads = self.heads.lock().unwrap();
        let key = req.put.key.as_bytes().to_vec();
        match req.put.conditional {
            PutCondition::HeadOlderThan(at) => {
                if heads.get(&key).is_some_and(|h| h.1 >= at) {
                    return Err(NvStxError::builder(io::IO_PRECONDITION_FAILED).build());
                }
            }
            PutCondition::None => {}
            _ => panic!("no conditional PUT here"),
        }
        heads.insert(
            key,
            (
                *req.put.generation.as_bytes(),
                req.committed_at_ns,
                req.tso_ordered,
            ),
        );
        Ok(nv_stx_object_io::pipeline::publication::PublishOutcome {
            generation: req.put.generation,
            version_seq: 1,
            commit_id: req.commit_id,
            commit_ts: 1,
            superseded: None,
            audit: None,
            outbox_events: 1,
            versioned: false,
            unversioned: false,
        })
    }

    async fn reconcile(
        &self,
        _: &RequestContext,
        _: &nv_stx_object_io::pipeline::engine::PutRequest,
        _: nv_stx_types::id::CommitId,
    ) -> Result<super::put::Reconciled, NvStxError> {
        panic!("the arm never reconciles");
    }

    async fn marker(
        &self,
        _: &RequestContext,
        _: &nv_stx_object_io::pipeline::engine::PutRequest,
        _: nv_stx_types::id::CommitId,
    ) -> Result<MarkerState, NvStxError> {
        Ok(MarkerState::Absent)
    }
}

/// S6.22 slice A2 (XO required test 2): 64 one-sync PUTs run in parallel, half of them on one key and half on keys
/// of their own, each in the route's order (its key's place first, `BenchPut::start`, then its order stamp from a TSO
/// taken after it, `ordered_at_ns`), published by the background threads under the head-age guard. Every PUT gets
/// a stamp of its own (raw TSOs, no process lift); each own-key PUT is its key's head; the shared key's head is its
/// newest stamp; and a PUT of the shared key answered after all of them (the last acked) is then the head.
#[test]
fn a2_parallel_one_sync_puts_get_distinct_stamps_and_the_last_acked_is_the_head() {
    use super::bench_ack::{BenchPut, BgPublish, READ_BARRIER, object_meta_gate};
    use super::route_put::ordered_at_ns;
    use nv_stx_cp_019_tikv_metadata::test_doubles::mem_tso;
    use std::sync::Arc;
    const N: u8 = 64;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap();
    let ack = object_meta_gate(None, true).unwrap();
    let heads = Arc::new(Heads::default());
    let bench = BenchPut {
        ack: Arc::clone(&ack),
        publisher: Arc::clone(&heads) as Arc<dyn BgPublish>,
        live: None,
        rt: rt.handle().clone(),
        #[cfg(feature = "dev-failpoints")]
        failpoints: Arc::default(),
    };
    let b: BucketId = tid(BUCKET);
    let lease = tid(0x5E);
    let shared = b"shared".to_vec();
    let key_of = |g: u8| {
        if g.is_multiple_of(2) {
            shared.clone()
        } else {
            format!("own-{g}").into_bytes()
        }
    };
    let put = |g: u8, key: &[u8]| -> i64 {
        let slot = bench.start(&ns(1), b, key, lease).expect("an early place");
        let at = ordered_at_ns(mem_tso());
        let mut job = job_of(meta(BUCKET, key, g, at));
        job.committed_at_ns = at;
        job.tso_ordered = true;
        slot.send(Box::new(job)).unwrap();
        at
    };
    let stamps: Vec<(u8, i64)> = std::thread::scope(|s| {
        let threads: Vec<_> = (1..=N)
            .map(|g| {
                let (put, key) = (&put, key_of(g));
                s.spawn(move || (g, put(g, &key)))
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert!(ack.wait_bucket(b, READ_BARRIER));
    let distinct: BTreeSet<i64> = stamps.iter().map(|(_, at)| *at).collect();
    assert_eq!(
        distinct.len(),
        usize::from(N),
        "every PUT has its own stamp"
    );
    {
        let now = heads.heads.lock().unwrap();
        for (g, at) in stamps.iter().filter(|(g, _)| !g.is_multiple_of(2)) {
            assert_eq!(now[&key_of(*g)], (gen_id(*g), *at, true), "own key {g}");
        }
        let (newest, at) = stamps
            .iter()
            .filter(|(g, _)| g.is_multiple_of(2))
            .max_by_key(|(_, at)| *at)
            .unwrap();
        assert_eq!(
            now[&shared],
            (gen_id(*newest), *at, true),
            "the newest stamp is current"
        );
    }
    let last = N + 1;
    let at = put(last, &shared);
    assert!(at > *distinct.last().unwrap(), "a later TSO, a later stamp");
    assert!(ack.wait_bucket(b, READ_BARRIER));
    assert_eq!(
        heads.heads.lock().unwrap()[&shared],
        (gen_id(last), at, true),
        "the last acked PUT is the head"
    );
}

/// q87 MP1: the publication port of a replayed part: `publish` is never a part's step; each part commit is recorded
/// and answered `fate`.
struct PartsMd {
    fate: nv_stx_object_io::pipeline::multipart::PartFate,
    /// (part number, checksum, unguarded) of each part commit.
    seen: std::sync::Mutex<Vec<SeenPart>>,
    /// (leaf commits, chunks named, answered) of each part commit.
    leaves: std::sync::Mutex<Vec<(Vec<nv_stx_types::id::CommitId>, usize, bool)>>,
}

type SeenPart = (u16, Option<Vec<u8>>, bool);

impl super::put::Publish for PartsMd {
    async fn publish(
        &self,
        _: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>,
    ) -> Result<nv_stx_object_io::pipeline::publication::PublishOutcome, NvStxError> {
        panic!("a part is never published as a version")
    }

    async fn commit_part_ordered(
        &self,
        req: &nv_stx_object_io::pipeline::multipart::PartCommitRequest<'_>,
    ) -> Result<
        (
            nv_stx_object_io::pipeline::multipart::PartOutcome,
            nv_stx_object_io::pipeline::multipart::PartFate,
        ),
        NvStxError,
    > {
        use nv_stx_object_io::pipeline::engine::PutCondition;
        self.seen.lock().unwrap().push((
            req.part_number,
            req.checksum.map(<[u8]>::to_vec),
            matches!(req.staged.put.conditional, PutCondition::None),
        ));
        self.leaves.lock().unwrap().push((
            req.leaves.to_vec(),
            req.staged.chunks.len(),
            req.staged.answered,
        ));
        Ok((
            nv_stx_object_io::pipeline::multipart::PartOutcome {
                part_generation: u64::try_from(req.staged.committed_at_ns).unwrap(),
                commit_ts: 1,
            },
            self.fate,
        ))
    }

    async fn reconcile(
        &self,
        _: &RequestContext,
        _: &nv_stx_object_io::pipeline::engine::PutRequest,
        _: nv_stx_types::id::CommitId,
    ) -> Result<super::put::Reconciled, NvStxError> {
        panic!("never reconciled")
    }

    async fn marker(
        &self,
        _: &RequestContext,
        _: &nv_stx_object_io::pipeline::engine::PutRequest,
        _: nv_stx_types::id::CommitId,
    ) -> Result<MarkerState, NvStxError> {
        Ok(MarkerState::Absent)
    }
}

/// q87 MP1: an UploadPart's meta (v3) replays as its part, never as a version of its key: the job names its upload,
/// number and checksum, and its publication is the order-ruled part commit, unguarded (no head-age guard). DENY (a part
/// published after its upload's Abort): the commit's `Orphaned` fate settles it and is counted, never retried and never
/// an error. ALLOW: `Stored` settles it uncounted.
#[test]
fn mp1_a_replayed_part_commits_as_its_part_and_an_orphan_is_counted() {
    use super::bench_ack::{ORPHANED_PARTS, publish_settled};
    use nv_stx_format::object_meta::MetaPart;
    use nv_stx_object_io::pipeline::multipart::PartFate;
    use std::sync::atomic::Ordering;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (mut m, r) = meta(BUCKET, b"k", 1, 100);
    m.part = Some(MetaPart {
        upload_id: [0x55; 16],
        part_number: 3,
        checksum_alg: 2,
        checksum: vec![0xC5; 4],
    });
    let job = job_of((m, r));
    let part = job
        .part
        .as_ref()
        .expect("a part's meta replays as its part");
    assert_eq!(part.upload_id.as_bytes(), &[0x55; 16]);
    assert_eq!((part.part_number, part.checksum_alg), (3, 2));
    assert_eq!(part.checksum.as_deref(), Some(&[0xC5; 4][..]));
    let orphan = PartsMd {
        fate: PartFate::Orphaned,
        seen: std::sync::Mutex::default(),
        leaves: std::sync::Mutex::default(),
    };
    let before = ORPHANED_PARTS.load(Ordering::Relaxed);
    publish_settled(&orphan, rt.handle(), &job).expect("an orphan settles");
    assert!(ORPHANED_PARTS.load(Ordering::Relaxed) > before, "counted");
    assert_eq!(
        *orphan.seen.lock().unwrap(),
        vec![(3, Some(vec![0xC5; 4]), true)],
        "one unguarded part commit"
    );
    let stored = PartsMd {
        fate: PartFate::Stored,
        seen: std::sync::Mutex::default(),
        leaves: std::sync::Mutex::default(),
    };
    publish_settled(&stored, rt.handle(), &job).expect("a stored part settles");
    assert_eq!(stored.seen.lock().unwrap().len(), 1);
}

/// q87 MP2b: an answered Complete's v4 meta of key `m`, generation `g`, whose carrier (its pinned root page `page`) the
/// store holds as `stored`.
fn complete_meta(md: &Md, g: u8, page: &[u8], stored: &[u8]) -> (ObjectMetaV1, DurabilityReceipt) {
    use nv_stx_format::object_meta::MetaComplete;
    let (mut m, mut r) = meta(BUCKET, b"m", g, 200);
    m.complete = Some(MetaComplete {
        upload_id: [0x55; 16],
    });
    m.sha256 = Some(nv_stx_object_io::pipeline::multipart::page_sha256(page));
    m.logical_length = 10 << 20;
    r.logical_length = u64::try_from(page.len()).unwrap();
    r.stored_length = r.logical_length;
    md.carriers
        .borrow_mut()
        .insert(*r.record_id.as_bytes(), stored.to_vec());
    (m, r)
}

/// q87 MP2b: an answered Complete the crash left unpublished is published at start from its carrier, its pinned root
/// page read back and checked against the meta's digest; no head decides it (the ordered publication's fates do).
#[test]
fn mp2b_an_answered_complete_is_published_from_its_carriers_root_page() {
    let md = Md::default();
    let page = b"the pinned ASSEMBLY root page";
    let n = run(&md, vec![complete_meta(&md, 7, page, page)]).unwrap();
    assert_eq!(n.published, 1);
    assert_eq!(*md.completes.borrow(), vec![page.to_vec()]);
    assert!(md.holds.borrow().is_empty());
}

/// q87 MP2b: DENY: a carrier whose payload does not hash to its meta's digest is the record's own fault, never
/// published; once quarantined, its upload is held (design v2 H3), so an Abort cannot reclaim the parts it names.
/// ALLOW: the intact Complete beside it publishes.
#[test]
fn mp2b_a_corrupt_complete_carrier_is_never_published_and_its_quarantine_holds_the_upload() {
    let md = Md::default();
    let page = b"the pinned ASSEMBLY root page";
    let bad = complete_meta(&md, 7, page, b"the pinned ASSEMBLY root pagE");
    let at = (bad.1.locator.segment_id, bad.1.locator.offset);
    let e = run(&md, vec![bad.clone()]).unwrap_err();
    assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE);
    assert!(md.completes.borrow().is_empty() && md.published.borrow().is_empty());
    let good = {
        let (mut m, r) = complete_meta(&md, 8, page, page);
        m.key = b"n".to_vec();
        (m, r)
    };
    let n = run_quarantining(
        &md,
        vec![bad, good],
        &super::bench_replay::Quarantine::from([(at, io::IO_INTEGRITY_FAILURE)]),
    )
    .unwrap();
    assert_eq!((n.quarantined, n.published), (1, 1));
    assert_eq!(*md.holds.borrow(), vec![[0x55; 16]]);
    assert_eq!(*md.completes.borrow(), vec![page.to_vec()]);
}

/// S6.27 (review H1 of lane nv-stx on cd3564762): a carrier on pool A whose data records sit in a segment of pool B.
/// The segments a start holds for its unpublished carriers name both, so the orphan sweep of pool B never takes the
/// answered PUT's bytes. Receipt-only (the pre-fix rule) leaves `[0x44; 16]` out and fails here.
#[test]
fn a_striped_carrier_holds_the_segments_of_its_records_on_every_pool() {
    let (mut m, r) = meta(1, b"striped", 1, 100);
    let mut on_b = r.locator;
    on_b.pool_id = [0x41; 16];
    on_b.segment_id = [0x44; 16];
    m.records.push(nv_stx_format::object_meta::MetaRecordRef {
        record_id: [0x45; 16],
        locator: on_b,
    });
    let held = super::bench_replay::carrier_segments(&[(m, r)]);
    assert!(held.contains(&[0x33; 16]), "the carrier's own segment");
    assert!(held.contains(&[0x44; 16]), "its record's segment on pool B");
    assert_eq!(held.len(), 2);
}

/// q79 slice 2 (#2172 review MED): a v5 carrier (the body's last record) whose earlier records sit in two segments on
/// other pools. The start holds every one of them with the carrier's own, so the orphan sweep never takes an earlier
/// record of an answered PUT before a later start publishes it. Without the `earlier` chain only `[0x33; 16]` is held.
#[test]
fn a_v5_carrier_holds_the_segments_of_its_earlier_records() {
    let (mut m, r) = meta(1, b"multi", 1, 100);
    for (pool, seg) in [(0x41, 0x46), (0x42, 0x47)] {
        let mut loc = r.locator;
        loc.pool_id = [pool; 16];
        loc.segment_id = [seg; 16];
        m.earlier
            .push(nv_stx_format::object_meta::MetaEarlierRecord {
                record_id: [seg; 16],
                locator: loc,
                check: nv_stx_format::object_meta::EntryCheck::Crc {
                    logical_length: 65_536,
                    payload_crc32c: 0x5A5A_5A5A,
                },
            });
    }
    let held = super::bench_replay::carrier_segments(&[(m, r)]);
    assert_eq!(
        held,
        [[0x33; 16], [0x46; 16], [0x47; 16]].into_iter().collect(),
        "the carrier's segment and both earlier records' segments"
    );
}

// ---------------------------------------------------------------- S6.28 L1: the group publication's leader and followers

/// A publication port that records each group it is asked to publish (its member count) and answers `answers` in turn
/// (then commits every member).
#[derive(Default)]
struct Groups {
    sizes: std::sync::Mutex<Vec<usize>>,
    answers: std::sync::Mutex<std::collections::VecDeque<GroupAnswer>>,
}

#[derive(Clone, Copy)]
enum GroupAnswer {
    Member(usize),
    Failed,
}

impl super::put::Publish for Groups {
    async fn publish(
        &self,
        _: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>,
    ) -> Result<nv_stx_object_io::pipeline::publication::PublishOutcome, NvStxError> {
        Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build())
    }

    async fn reconcile(
        &self,
        _: &RequestContext,
        _: &nv_stx_object_io::pipeline::engine::PutRequest,
        _: nv_stx_types::id::CommitId,
    ) -> Result<super::put::Reconciled, NvStxError> {
        Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build())
    }

    async fn publish_group_until(
        &self,
        reqs: &[nv_stx_object_io::pipeline::publication::PublishRequest<'_>],
        _: Deadline,
    ) -> nv_stx_object_io::pipeline::publication::GroupOutcome {
        use nv_stx_object_io::pipeline::publication::{GroupOutcome, PublishOutcome};
        self.sizes.lock().unwrap().push(reqs.len());
        match self.answers.lock().unwrap().pop_front() {
            Some(GroupAnswer::Member(k)) => {
                GroupOutcome::Member(k, NvStxError::builder(io::IO_PRECONDITION_FAILED).build())
            }
            Some(GroupAnswer::Failed) => {
                GroupOutcome::Failed(NvStxError::builder(io::IO_PUBLISH_CONFLICT).build())
            }
            None => GroupOutcome::Committed(
                reqs.iter()
                    .map(|r| PublishOutcome {
                        generation: r.put.generation,
                        version_seq: 1,
                        commit_id: r.commit_id,
                        commit_ts: 7,
                        superseded: None,
                        audit: None,
                        outbox_events: 1,
                        versioned: false,
                        unversioned: true,
                    })
                    .collect(),
            ),
        }
    }
}

/// `n` jobs of distinct keys that may share one group (distinct outbox partitions, one scope).
fn group_jobs(n: usize) -> Vec<std::sync::Arc<Job>> {
    let mut out: Vec<std::sync::Arc<Job>> = Vec::new();
    let mut i = 0u8;
    while out.len() < n {
        let g = u8::try_from(out.len()).unwrap() + 1;
        let j = std::sync::Arc::new(job_of(meta(
            BUCKET,
            format!("g{i}").as_bytes(),
            g,
            100 + i64::from(g),
        )));
        i += 1;
        if out
            .iter()
            .all(|o| super::bench_ack::Grouper::compatible(o, &j))
        {
            out.push(j);
        }
    }
    out
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

/// ALLOW: jobs queued while no group is in flight are published by the next lead in ONE group: the leading thread's
/// own job and the three waiting jobs, one group call of four, each decided `true` (its own commit).
#[test]
fn queued_publications_share_one_group_transaction() {
    let g = super::bench_ack::Grouper::default();
    let port = Groups::default();
    let rt = rt();
    let jobs = group_jobs(4);
    let waiting: Vec<u64> = jobs[..3]
        .iter()
        .map(|j| g.queue_for_test(j.clone()))
        .collect();
    assert!(
        g.publish(&port, rt.handle(), &jobs[3]),
        "the leader's own job committed"
    );
    assert_eq!(*port.sizes.lock().unwrap(), vec![4], "one group of four");
    for id in waiting {
        assert_eq!(g.decided(id), Some(true));
    }
    assert_eq!(g.queued(), 0);
    assert_eq!(g.grouped.load(std::sync::atomic::Ordering::Relaxed), 4);
}

/// A group of one makes no group call and is given back (`false`): the single path, unchanged, at low concurrency.
#[test]
fn a_lone_publication_takes_the_single_path() {
    let g = super::bench_ack::Grouper::default();
    let port = Groups::default();
    let rt = rt();
    let jobs = group_jobs(1);
    assert!(!g.publish(&port, rt.handle(), &jobs[0]));
    assert!(port.sizes.lock().unwrap().is_empty());
}

/// DENY: a member refused on its own is given back (`false`, it publishes alone) and the rest are grouped again and
/// commit; a group that did not commit gives every member back.
#[test]
fn a_refused_member_is_given_back_and_a_failed_group_gives_all_back() {
    let rt = rt();
    let g = super::bench_ack::Grouper::default();
    let port = Groups::default();
    port.answers
        .lock()
        .unwrap()
        .push_back(GroupAnswer::Member(1));
    let jobs = group_jobs(3);
    let waiting: Vec<u64> = jobs[..2]
        .iter()
        .map(|j| g.queue_for_test(j.clone()))
        .collect();
    assert!(g.publish(&port, rt.handle(), &jobs[2]));
    assert_eq!(
        *port.sizes.lock().unwrap(),
        vec![3, 2],
        "regrouped without the refused one"
    );
    assert_eq!(g.decided(waiting[0]), Some(true));
    assert_eq!(
        g.decided(waiting[1]),
        Some(false),
        "member 1 publishes alone"
    );

    let g = super::bench_ack::Grouper::default();
    let port = Groups::default();
    port.answers.lock().unwrap().push_back(GroupAnswer::Failed);
    let jobs = group_jobs(3);
    let waiting: Vec<u64> = jobs[..2]
        .iter()
        .map(|j| g.queue_for_test(j.clone()))
        .collect();
    assert!(!g.publish(&port, rt.handle(), &jobs[2]));
    assert_eq!(
        *port.sizes.lock().unwrap(),
        vec![3],
        "never retried as a group"
    );
    for id in waiting {
        assert_eq!(g.decided(id), Some(false));
    }
}

/// Two jobs of one key never share a group: the second stays queued for the next lead.
#[test]
fn jobs_of_one_key_never_share_a_group() {
    let rt = rt();
    let g = super::bench_ack::Grouper::default();
    let port = Groups::default();
    let jobs = group_jobs(2);
    let same_key = std::sync::Arc::new(job_of(meta(BUCKET, b"g0", 9, 300)));
    assert!(!super::bench_ack::Grouper::compatible(&jobs[0], &same_key));
    g.queue_for_test(jobs[0].clone());
    let later = g.queue_for_test(same_key);
    assert!(g.publish(&port, rt.handle(), &jobs[1]));
    assert_eq!(
        port.sizes.lock().unwrap()[0],
        2,
        "the same-key job left out"
    );
    // the leader returns once its own job is decided; the same-key job stays queued, undecided, for the next lead
    assert_eq!(g.decided(later), None);
    assert_eq!(g.queued(), 1);
}

/// DENY (tenancy, INV-MD-04): a job acting as another principal never shares a group with this one's jobs:
/// `compatible` refuses it and a lead leaves it queued for a group of its own. ALLOW: the same principal's jobs group
/// (`queued_publications_share_one_group_transaction`).
#[test]
fn jobs_of_another_principal_never_share_a_group() {
    let jobs = group_jobs(2);
    let mut m = meta(BUCKET, b"other-principal", 7, 400);
    let mut p = principal();
    p.principal = nv_stx_types::id::PrincipalId::from_bytes([0x66; 16]).unwrap();
    m.0.principal = p.to_cbe_vec();
    let other = std::sync::Arc::new(job_of(m));
    assert_ne!(other.ctx.principal(), jobs[0].ctx.principal());
    assert!(!super::bench_ack::Grouper::compatible(&jobs[0], &other));
    assert!(!super::bench_ack::Grouper::compatible(&other, &jobs[0]));
    let rt = rt();
    let g = super::bench_ack::Grouper::default();
    let port = Groups::default();
    g.queue_for_test(jobs[0].clone());
    let o = g.queue_for_test(other);
    assert!(g.publish(&port, rt.handle(), &jobs[1]));
    assert_eq!(
        *port.sizes.lock().unwrap(),
        vec![2],
        "only this principal's two jobs"
    );
    assert_eq!(g.decided(o), None, "left for a group of its own");
}

/// S6.28 L1 (XO, 12 November 2026): group publication is OFF by default: a one-sync `BenchAck` as the start builds it
/// sends no job to the grouper (every PUT takes the single path). Turning the key on makes the same job eligible, and
/// eligible jobs waiting together publish in one group.
#[test]
fn group_publication_is_off_by_default_and_the_key_turns_it_on() {
    let ack = super::bench_ack::object_meta_gate(None, true).expect("one-sync on");
    let jobs = group_jobs(4);
    assert!(
        !super::bench_ack::Grouper::eligible(&ack, &jobs[0]),
        "off by default"
    );
    ack.set_group_publication(true);
    assert!(super::bench_ack::Grouper::eligible(&ack, &jobs[0]));
    let rt = rt();
    let g = super::bench_ack::Grouper::default();
    let port = Groups::default();
    for j in &jobs[..3] {
        g.queue_for_test(j.clone());
    }
    assert!(g.publish(&port, rt.handle(), &jobs[3]));
    assert_eq!(
        *port.sizes.lock().unwrap(),
        vec![4],
        "on: one group of four"
    );
    ack.set_group_publication(false);
    assert!(
        !super::bench_ack::Grouper::eligible(&ack, &jobs[0]),
        "off again"
    );
}

// ---------------------------------------------------------------- q79 slice 4: the replay of an OBJECT_META v5 carrier

/// `hashlib.sha256(bytes([b]) * 65536)` for b = 1, 2: the earlier records' own digests.
const SHA_ONES: &str = "916b144867c340614f515c7b0e5415c74832d899c05264ded2a277a6e81d81ff";
const SHA_TWOS: &str = "da1acff5c9defdd68bfa1435c4b43e8d43ed10fcc7cbcb77a85c4482d5f5bda3";

fn unhex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// An earlier record as a store returns it: its rebuilt receipt and its payload.
type Stored = (DurabilityReceipt, Vec<u8>);

/// q79 slice 3: the entry form a carrier fixture takes: SHA-256 (v5/v6, CHUNK_LINK v1: still on pools, still replayed)
/// or CRC (v7/v8, CHUNK_LINK v2: the only form written).
const FORMS: [bool; 2] = [false, true];

fn form(crc: bool) -> &'static str {
    if crc { "crc (v7/v8)" } else { "sha (v5/v6)" }
}

/// The entry check of a record whose bytes are `payload`, in form `crc`: a CRC entry's length and CRC from the
/// byte-table reference CRC-32C (the oracle; the stored receipts take the hot path's `crc32c`, as CP-014 rebuilds them),
/// or `sha`, a SHA-256 literal or digest.
fn check_of(crc: bool, payload: &[u8], sha: [u8; 32]) -> nv_stx_format::object_meta::EntryCheck {
    if crc {
        nv_stx_format::object_meta::EntryCheck::Crc {
            logical_length: payload.len() as u64,
            payload_crc32c: nv_stx_format::crc32c::crc32c_table(0, payload),
        }
    } else {
        nv_stx_format::object_meta::EntryCheck::Sha256(sha)
    }
}

/// A v5 meta of `key` (generation `g`): its carrier (the third record, 64 KiB) and two earlier 64 KiB records, of bytes
/// 0x01 and 0x02, on another pool's segments; with each earlier record's rebuilt receipt and payload as a store returns
/// them (the receipt's `payload_crc32c` the payload's, as CP-014 rebuilds it). q79 slice 3: v7 with `crc`.
fn carrier_meta(key: &[u8], g: u8, crc: bool) -> ((ObjectMetaV1, DurabilityReceipt), Vec<Stored>) {
    let (mut m, r) = meta(BUCKET, key, g, 100);
    m.carrier_is_object = false;
    m.logical_length = 3 * 65_536;
    let mut stored = Vec::new();
    for (k, (fill, sha)) in [(1u8, SHA_ONES), (2, SHA_TWOS)].into_iter().enumerate() {
        let payload = vec![fill; 65_536];
        let mut e = r.clone();
        e.record_id = tid(0x70 + k as u8);
        e.locator.pool_id = [0x41; 16];
        e.locator.segment_id = [0x46 + k as u8; 16];
        e.payload_crc32c = nv_stx_format::crc32c::crc32c(&payload);
        m.earlier
            .push(nv_stx_format::object_meta::MetaEarlierRecord {
                record_id: *e.record_id.as_bytes(),
                locator: e.locator,
                check: check_of(crc, &payload, unhex32(sha)),
            });
        stored.push((e, payload));
    }
    ((m, r), stored)
}

/// The reader `serve` hands `check_earlier`: entry `k`'s stored record, matched by record ID and locator.
fn reader(
    stored: &[Stored],
) -> impl FnMut(&nv_stx_format::object_meta::MetaEarlierRecord) -> Result<Stored, NvStxError> + '_ {
    |e| {
        stored
            .iter()
            .find(|(r, _)| *r.record_id.as_bytes() == e.record_id && r.locator == e.locator)
            .cloned()
            .ok_or_else(|| NvStxError::builder(nv_stx_errors::err::ERR_NOT_AVAILABLE).build())
    }
}

/// q79 slice 4 ALLOW (SEAM-05 ruling (a) condition 3, lane nv-stx's test (2b)): a clean v5 carrier left unpublished by
/// a crash replays to the whole object: each earlier record read back hashes to its entry (hashlib literals), and the
/// publication carries the earlier records' receipts then the carrier's, in object order. q79 slice 3 (ruling
/// condition 2 ALLOW, condition 3 PRESERVE): the same for a v7 carrier (each record's length and CRC-32C equal to its
/// entry's, from the reference CRC) and still for a v5 one.
#[test]
fn q79_a_clean_v5_carrier_replays_to_the_whole_object() {
    for crc in FORMS {
        let md = Md::default();
        let ((m, r), stored) = carrier_meta(b"multi", 1, crc);
        let checked = super::bench_replay::check_earlier(&m.earlier, reader(&stored)).unwrap();
        assert_eq!(
            checked,
            vec![stored[0].0.clone(), stored[1].0.clone()],
            "{}",
            form(crc)
        );
        md.earlier
            .borrow_mut()
            .insert(*r.record_id.as_bytes(), checked);
        let n = run(&md, vec![(m, r.clone())]).unwrap();
        assert_eq!(n.published, 1, "{}", form(crc));
        let bodies = md.bodies.borrow();
        let ids: Vec<nv_stx_types::id::RecordId> = bodies[0].iter().map(|x| x.record_id).collect();
        assert_eq!(
            ids,
            vec![tid(0x70), tid(0x71), r.record_id],
            "{}: earlier records, then the carrier",
            form(crc)
        );
        assert_eq!(
            bodies[0].iter().map(|x| x.logical_length).sum::<u64>(),
            3 * 65_536
        );
    }
}

/// q79 slice 4 DENY (condition 3, lane nv-stx's test (2a)): an earlier record whose bytes do not hash to its entry (one
/// byte flipped), or that the store cannot return, refuses the body, so the carrier is held: the replay fails as the
/// record's own fault, nothing is published (no short or absent object: the key's earlier version stays its head),
/// and once quarantined the start holds every segment the carrier names, its earlier records' included.
///
/// q79 slice 3 (ruling condition 2 DENY), for v7 and still for v5. The cases: one payload byte flipped under the
/// receipt the record was written with ("flipped"); one payload byte flipped AND the receipt rebuilt over the flipped
/// bytes ("frame-valid"), so the bytes and the receipt agree as they would after a store's own frame checks passed
/// (the closest the unit harness gets to a flip that passes CP-014's frame checks: on a real pool a flip fails the
/// block CRCs pinned by the locator's prefix CRC, see the drive test
/// `q79_s3_a_flipped_earlier_record_byte_on_disk_is_loss`), which only the entry's own check refuses; the record
/// missing ("missing"); and for v7 only, the rebuilt receipt's CRC differing ("receipt crc") and the entry's logical
/// length differing ("entry length").
#[test]
fn q79_a_corrupted_earlier_record_holds_the_carrier_and_never_publishes_a_short_object() {
    let cases = |crc: bool| {
        let mut c = vec!["flipped", "frame-valid", "missing"];
        if crc {
            c.extend(["receipt crc", "entry length"]);
        }
        c
    };
    for (crc, case) in FORMS
        .into_iter()
        .flat_map(|crc| cases(crc).into_iter().map(move |c| (crc, c)))
    {
        let md = Md::default();
        let ((mut m, r), mut stored) = carrier_meta(b"multi", 2, crc);
        match case {
            "flipped" => stored[1].1[100] ^= 1,
            "frame-valid" => {
                stored[1].1[100] ^= 1;
                stored[1].0.payload_crc32c = nv_stx_format::crc32c::crc32c(&stored[1].1);
            }
            "receipt crc" => stored[0].0.payload_crc32c ^= 1,
            "entry length" => {
                if let nv_stx_format::object_meta::EntryCheck::Crc { logical_length, .. } =
                    &mut m.earlier[1].check
                {
                    *logical_length += 1;
                }
            }
            _ => {
                stored.remove(0);
            }
        }
        let case = format!("{} {case}", form(crc));
        let e = super::bench_replay::check_earlier(&m.earlier, reader(&stored)).unwrap_err();
        assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE, "{case}");
        // the earlier version of the key, which the replay must leave as its head
        let b: BucketId = tid(BUCKET);
        let old = Head {
            generation: [0x0E; 16],
            committed_at_ns: Some(50),
        };
        md.heads.borrow_mut().insert((b, b"multi".to_vec()), old);
        // serve leaves a carrier whose records failed out of the port's map
        let e = run(&md, vec![(m.clone(), r.clone())]).unwrap_err();
        assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE, "{case}");
        assert!(
            md.published.borrow().is_empty(),
            "{case}: nothing published"
        );
        assert_eq!(
            md.heads.borrow()[&(b, b"multi".to_vec())],
            old,
            "{case}: the old head stays"
        );
        let at = (r.locator.segment_id, r.locator.offset);
        let n = run_quarantining(
            &md,
            vec![(m.clone(), r.clone())],
            &super::bench_replay::Quarantine::from([(at, io::IO_INTEGRITY_FAILURE)]),
        )
        .unwrap();
        assert_eq!((n.quarantined, n.published), (1, 0), "{case}");
        assert!(
            !super::bench_replay::floor_may_advance(&n),
            "{case}: the floor stays"
        );
        let held = super::bench_replay::carrier_segments(&[(m, r)]);
        assert!(
            held.contains(&[0x46; 16]) && held.contains(&[0x47; 16]),
            "{case}: the earlier records' segments are held with the carrier's"
        );
    }
}

/// q79 (SEAM-05 condition of lane nv-stx on #2186): a start re-reads a v5 carrier's earlier records only for a carrier
/// whose publication is not settled. A carrier its key's head names (Current), one a later version replaced
/// (Superseded) and one whose marker is Committed (published, then deleted) are passed with no read of any earlier
/// record (the port answers none, so a read would also fail the start); only the unsettled one is read, once.
#[test]
fn q79_a_settled_v5_carrier_is_never_re_read_at_start() {
    for crc in FORMS {
        settled_carrier_is_never_re_read_at_start(crc);
    }
}

/// [`q79_a_settled_v5_carrier_is_never_re_read_at_start`] for one entry form (q79 slice 3: v7 and v5).
fn settled_carrier_is_never_re_read_at_start(crc: bool) {
    let b: BucketId = tid(BUCKET);
    for case in ["current", "superseded", "committed"] {
        let md = Md::default();
        let ((m, r), _) = carrier_meta(b"multi", 3, crc);
        match case {
            "current" => {
                md.heads.borrow_mut().insert(
                    (b, b"multi".to_vec()),
                    Head {
                        generation: m.generation,
                        committed_at_ns: Some(m.committed_at_ns),
                    },
                );
            }
            "superseded" => {
                md.heads.borrow_mut().insert(
                    (b, b"multi".to_vec()),
                    Head {
                        generation: [0x0F; 16],
                        committed_at_ns: Some(m.committed_at_ns + 1),
                    },
                );
            }
            _ => {
                md.markers.borrow_mut().insert(m.commit_id);
            }
        }
        let n = run(&md, vec![(m, r)]).unwrap();
        assert_eq!(md.earlier_reads.get(), 0, "{case}: no earlier record read");
        assert_eq!(n.published, 0, "{case}");
        assert_eq!(
            (n.current, n.superseded, n.settled),
            match case {
                "current" => (1, 0, 0),
                "superseded" => (0, 1, 0),
                _ => (0, 0, 1),
            },
            "{case}"
        );
    }
    // CONTRAST: the unsettled carrier (no head, marker absent) is the only one read
    let md = Md::default();
    let ((m, r), stored) = carrier_meta(b"multi", 3, crc);
    let checked = super::bench_replay::check_earlier(&m.earlier, reader(&stored)).unwrap();
    md.earlier
        .borrow_mut()
        .insert(*r.record_id.as_bytes(), checked);
    let n = run(&md, vec![(m, r)]).unwrap();
    assert_eq!((md.earlier_reads.get(), n.published), (1, 1));
}

// ---------------------------------------------------------------- q79 C5: the replay of an OBJECT_META v6 carrier

use nv_stx_format::object_meta::{ChunkLink, MetaChain, MetaEarlierRecord};

/// Record `n` of a chained body as a store returns it (16 bytes of `n`, on segment `seg` of another pool, its receipt's
/// CRC the payload's) and its entry in form `crc` (q79 slice 3).
fn chained_record(r: &DurabilityReceipt, n: u8, seg: u8, crc: bool) -> (MetaEarlierRecord, Stored) {
    let mut e = r.clone();
    let mut id = [0xA0u8; 16];
    id[15] = n;
    e.record_id = nv_stx_types::id::RecordId::from_bytes(id).unwrap();
    e.locator.pool_id = [0x41; 16];
    e.locator.segment_id = [seg; 16];
    e.locator.offset = 8192 + 4096 * u64::from(n);
    e.logical_length = 16;
    // as CP-014 rebuilds a raw record's receipt: its stored length is its payload's, the logical one (S6.21 T1: the
    // replay's entry check reads the stored length, which a compressed record has shorter)
    e.stored_length = 16;
    let payload = vec![n; 16];
    e.payload_crc32c = nv_stx_format::crc32c::crc32c(&payload);
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &payload);
    let entry = MetaEarlierRecord {
        record_id: id,
        locator: e.locator,
        check: check_of(crc, &payload, d.as_ref().try_into().unwrap()),
    };
    (entry, (e, payload))
}

/// A link's value in its entries' form: the codec's v2 for CRC entries; for SHA-256 entries a v1 value built by hand
/// from the CHUNK_LINK table (magic, version 1, count, index, IDs, then `record_id ‖ locator ‖ sha256` for `prev` and
/// each entry), the bytes a pre-q79-slice-3 writer left on pools (the codec writes v2 only).
fn link_value(l: &ChunkLink, crc: bool) -> Vec<u8> {
    if crc {
        return l.encode().unwrap();
    }
    let mut v = b"NVXCLINK".to_vec();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&u16::try_from(l.earlier.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&l.chunk_index.to_le_bytes());
    v.extend_from_slice(&l.commit_id);
    v.extend_from_slice(&l.manifest_id);
    for e in l.prev.iter().chain(&l.earlier) {
        let nv_stx_format::object_meta::EntryCheck::Sha256(d) = e.check else {
            panic!("a v1 link holds SHA-256 entries only");
        };
        v.extend_from_slice(&e.record_id);
        v.extend_from_slice(&nv_stx_format::locator::encode_locator(&e.locator).unwrap());
        v.extend_from_slice(&d);
    }
    v
}

fn chunk_ids(k: u8) -> ChunkIds {
    ChunkIds {
        commit_id: nv_stx_types::id::CommitId::from_bytes([0xD0 + k; 16]).unwrap(),
        manifest_id: nv_stx_types::id::ManifestId::from_bytes([0xE0 + k; 16]).unwrap(),
    }
}

/// A chained body of three chunks as C4 writes it: chunks 0 and 1 are 15 earlier records and a link record each (its
/// CHUNK_LINK naming the chunk's IDs, its 15 earlier records and the previous link), the final chunk two earlier
/// records and the v6 carrier. Every record before the carrier, in object order, with its entry; and each link's
/// CHUNK_LINK value by record ID. q79 slice 3: with `crc`, the v8 carrier and CHUNK_LINK v2 links.
struct Chained {
    m: ObjectMetaV1,
    r: DurabilityReceipt,
    stored: Vec<Stored>,
    links: HashMap<[u8; 16], Vec<u8>>,
    crc: bool,
}

fn v6_meta(key: &[u8], g: u8, crc: bool) -> Chained {
    let (mut m, r) = meta(BUCKET, key, g, 100);
    m.carrier_is_object = false;
    let mut stored = Vec::new();
    let mut links = HashMap::new();
    let mut prev: Option<MetaEarlierRecord> = None;
    let mut n = 0u8;
    for k in 0..2u8 {
        let mut earlier = Vec::new();
        for _ in 0..15 {
            let (e, st) = chained_record(&r, n, 0x50 + k, crc);
            earlier.push(e);
            stored.push(st);
            n += 1;
        }
        let (e, st) = chained_record(&r, n, 0x50 + k, crc);
        n += 1;
        let ids = chunk_ids(k);
        let link = ChunkLink {
            chunk_index: u32::from(k),
            commit_id: *ids.commit_id.as_bytes(),
            manifest_id: *ids.manifest_id.as_bytes(),
            prev: prev.take(),
            earlier,
        };
        links.insert(e.record_id, link_value(&link, crc));
        stored.push(st);
        prev = Some(e);
    }
    for _ in 0..2 {
        let (e, st) = chained_record(&r, n, 0x52, crc);
        m.earlier.push(e);
        stored.push(st);
        n += 1;
    }
    let f = chunk_ids(2);
    m.chain = Some(MetaChain {
        chunks: 3,
        final_commit_id: *f.commit_id.as_bytes(),
        final_manifest_id: *f.manifest_id.as_bytes(),
        prev: prev.unwrap(),
    });
    m.logical_length = 16 * u64::from(n) + r.logical_length;
    Chained {
        m,
        r,
        stored,
        links,
        crc,
    }
}

impl Chained {
    /// The walk over this chain's store: `serve`'s `read_link` and `read_earlier`, matched by record ID and locator.
    fn walk(&self) -> Result<ChainWalk, NvStxError> {
        let chain = self.m.chain.as_ref().unwrap();
        super::bench_replay::walk_chain(
            chain,
            &self.m.earlier,
            |e| {
                let (r, p) = reader(&self.stored)(e)?;
                Ok((r, p, self.links.get(&e.record_id).cloned()))
            },
            |es| super::bench_replay::check_earlier(es, reader(&self.stored)),
        )
    }
}

/// q79 C5 ALLOW (design note 2, E1 "clean chain"): a clean three-chunk chain walks to every record before the carrier,
/// in object order (chunk 0's 16, chunk 1's 16, the final chunk's 2), and to the admit IDs of each chunk, the final
/// chunk's from the v6 value. q79 slice 3: the same for a v8 carrier over CHUNK_LINK v2 links, and still for v6/v1.
#[test]
fn q79_c5_a_clean_chain_walks_to_every_record_and_the_admit_ids() {
    for crc in FORMS {
        let c = v6_meta(b"chained", 1, crc);
        let (receipts, ids) = c.walk().unwrap();
        let want: Vec<DurabilityReceipt> = c.stored.iter().map(|(r, _)| r.clone()).collect();
        assert_eq!(receipts.len(), 34, "{}", form(crc));
        assert_eq!(receipts, want, "{}: object order", form(crc));
        assert_eq!(ids, vec![chunk_ids(0), chunk_ids(1), chunk_ids(2)]);
    }
}

/// q79 C5 DENY (E1 "torn link", "corrupt middle record", "index gap"): every way a chain can fail its check holds the
/// carrier (`IO_INTEGRITY_FAILURE`, the record's own fault), never a short object: an unreadable link record, a link
/// whose bytes do not hash to its entry, a link with no CHUNK_LINK, an earlier record of a middle chunk flipped, a
/// link index that skips one, a link listing fewer than 15 records and a count the chain does not match. q79 slice 3:
/// every case for v8/v2 and still for v6/v1, plus a link record flipped with its receipt rebuilt over the flipped
/// bytes ("frame-valid link", only the entry's check refuses it) and, for v8/v2, the link's rebuilt receipt CRC
/// differing from its entry ("link receipt crc").
#[test]
fn q79_c5_a_chain_that_does_not_check_holds_the_carrier() {
    let link1 = |c: &Chained| c.m.chain.as_ref().unwrap().prev.record_id;
    let relink = |c: &mut Chained, id: [u8; 16], f: &dyn Fn(&mut ChunkLink)| {
        let mut l = ChunkLink::decode(&c.links[&id]).unwrap();
        f(&mut l);
        c.links.insert(id, link_value(&l, c.crc));
    };
    let at_link = |c: &Chained, l1: [u8; 16]| {
        c.stored
            .iter()
            .position(|(r, _)| *r.record_id.as_bytes() == l1)
            .unwrap()
    };
    let cases = |crc: bool| {
        let mut c = vec![
            "torn link",
            "link bytes",
            "frame-valid link",
            "no CHUNK_LINK",
            "middle record",
            "index gap",
            "short chunk",
            "count high",
            "count low",
        ];
        if crc {
            c.push("link receipt crc");
        }
        c
    };
    for (crc, case) in FORMS
        .into_iter()
        .flat_map(|crc| cases(crc).into_iter().map(move |c| (crc, c)))
    {
        let mut c = v6_meta(b"chained", 2, crc);
        let l1 = link1(&c);
        match case {
            "torn link" => c.stored.retain(|(r, _)| *r.record_id.as_bytes() != l1),
            "link bytes" => {
                let at = at_link(&c, l1);
                c.stored[at].1[3] ^= 1;
            }
            "frame-valid link" => {
                let at = at_link(&c, l1);
                c.stored[at].1[3] ^= 1;
                c.stored[at].0.payload_crc32c = nv_stx_format::crc32c::crc32c(&c.stored[at].1);
            }
            "link receipt crc" => {
                let at = at_link(&c, l1);
                c.stored[at].0.payload_crc32c ^= 1;
            }
            "no CHUNK_LINK" => {
                c.links.remove(&l1);
            }
            // chunk 0's 8th record: read only through link 0's list, two steps back from the carrier
            "middle record" => c.stored[7].1[0] ^= 1,
            "index gap" => relink(&mut c, l1, &|l| l.chunk_index = 2),
            "short chunk" => relink(&mut c, l1, &|l| {
                l.earlier.pop();
            }),
            "count high" => c.m.chain.as_mut().unwrap().chunks = 4,
            _ => c.m.chain.as_mut().unwrap().chunks = 2,
        }
        let e = c.walk().unwrap_err();
        assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE, "{} {case}", form(crc));
    }
}

/// q79 C5 ALLOW (E1 "published whole with the admit IDs"; a crash after chunk staging resumes under the same IDs):
/// a v6 carrier a crash left unpublished (no head, marker Absent) is published whole: every record its chain names,
/// then the carrier, with lengths summing to its logical length, chunked under the chain's admit IDs with a staged
/// handoff event ID, so C3's resume skips any chunk an earlier attempt committed instead of re-staging it.
#[test]
fn q79_c5_an_unpublished_v6_carrier_is_published_whole_under_its_admit_ids() {
    for crc in FORMS {
        unpublished_chained_carrier_is_published_whole(crc);
    }
}

/// [`q79_c5_an_unpublished_v6_carrier_is_published_whole_under_its_admit_ids`] for one form (q79 slice 3: v8 and v6).
fn unpublished_chained_carrier_is_published_whole(crc: bool) {
    let md = Md::default();
    let c = v6_meta(b"chained", 3, crc);
    let walked = c.walk().unwrap();
    md.chains
        .borrow_mut()
        .insert(*c.r.record_id.as_bytes(), walked.clone());
    let n = run(&md, vec![(c.m.clone(), c.r.clone())]).unwrap();
    assert_eq!((n.published, md.chain_reads.get()), (1, 1));
    let bodies = md.bodies.borrow();
    let mut want = walked.0.clone();
    want.push(c.r.clone());
    assert_eq!(bodies[0], want, "the chain's records, then the carrier");
    assert_eq!(
        bodies[0].iter().map(|x| x.logical_length).sum::<u64>(),
        c.m.logical_length
    );
    assert_eq!(md.chunk_jobs.borrow()[0], (walked.1, true));
}

/// q79 C5 DENY: a v6 carrier whose chain does not check is never published (the key's old head stays), and once
/// quarantined the start holds its last link record's segment with the carrier's, floors stay, and its chunks are
/// handed over for the key's DELETE; a settled v6 carrier (its marker Committed) is passed with no chain read.
#[test]
fn q79_c5_a_v6_carrier_whose_chain_fails_is_held_and_a_settled_one_is_not_walked() {
    for crc in FORMS {
        chained_carrier_whose_chain_fails_is_held(crc);
    }
}

/// [`q79_c5_a_v6_carrier_whose_chain_fails_is_held_and_a_settled_one_is_not_walked`] for one form (q79 slice 3: v8 and
/// v6).
fn chained_carrier_whose_chain_fails_is_held(crc: bool) {
    let md = Md::default();
    let c = v6_meta(b"chained", 4, crc);
    let b: BucketId = tid(BUCKET);
    let old = Head {
        generation: [0x0E; 16],
        committed_at_ns: Some(50),
    };
    md.heads.borrow_mut().insert((b, b"chained".to_vec()), old);
    let e = run(&md, vec![(c.m.clone(), c.r.clone())]).unwrap_err();
    assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE);
    assert!(md.published.borrow().is_empty());
    assert_eq!(md.heads.borrow()[&(b, b"chained".to_vec())], old);
    let at = (c.r.locator.segment_id, c.r.locator.offset);
    let n = run_quarantining(
        &md,
        vec![(c.m.clone(), c.r.clone())],
        &super::bench_replay::Quarantine::from([(at, io::IO_INTEGRITY_FAILURE)]),
    )
    .unwrap();
    assert_eq!((n.quarantined, n.published), (1, 0));
    assert!(!super::bench_replay::floor_may_advance(&n));
    assert_eq!(md.given_up_chains.get(), 1, "its chunks go to the DELETE");
    let held = super::bench_replay::carrier_segments(&[(c.m.clone(), c.r.clone())]);
    assert!(
        held.contains(&[0x33; 16]) && held.contains(&[0x51; 16]) && held.contains(&[0x52; 16]),
        "the carrier's, the final chunk's and the last link's segments"
    );
    // CONTRAST: settled, never walked
    let md = Md::default();
    let c = v6_meta(b"chained", 5, crc);
    md.markers.borrow_mut().insert(c.m.commit_id);
    let n = run(&md, vec![(c.m, c.r)]).unwrap();
    assert_eq!((md.chain_reads.get(), n.published, n.settled), (0, 0, 1));
}

/// q79 C8b ALLOW (nv-stx ruling: the part's leaves are its chain's chunk commits): a replayed chained part (a v6
/// part carrier, more than 16 records) commits once as its part, its leaves the chain's chunk commit IDs in chunk
/// order, its request naming no chunk (the chunk manifests are unused) and answered (so its staging hands over kind 9);
/// CONTRAST: a one-page part names no leaf.
#[test]
fn c8b_a_replayed_chained_part_commits_its_chains_chunk_commits_as_its_leaves() {
    use super::bench_ack::publish_settled;
    use nv_stx_format::object_meta::MetaPart;
    use nv_stx_object_io::pipeline::multipart::PartFate;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (mut m, r) = meta(BUCKET, b"k", 6, 100);
    m.part = Some(MetaPart {
        upload_id: [0x55; 16],
        part_number: 4,
        checksum_alg: 0,
        checksum: Vec::new(),
    });
    let ids = vec![chunk_ids(0), chunk_ids(1), chunk_ids(2)];
    let one_page = job_of((m.clone(), r.clone()));
    let chained = Job {
        chunks: ids.clone(),
        ..job_of((m, r))
    };
    let md = PartsMd {
        fate: PartFate::Stored,
        seen: std::sync::Mutex::default(),
        leaves: std::sync::Mutex::default(),
    };
    publish_settled(&md, rt.handle(), &chained).expect("a stored part settles");
    publish_settled(&md, rt.handle(), &one_page).expect("a stored part settles");
    let want: Vec<_> = ids.iter().map(|i| i.commit_id).collect();
    assert_eq!(
        *md.leaves.lock().unwrap(),
        vec![(want, 0, true), (Vec::new(), 0, true)],
        "the chain's chunk commits as leaves, no chunk named; a one-page part names none"
    );
}

/// S6.21 gap 3d': a v5 carrier of a multi-record UploadPart (its last record, two earlier 64 KiB records listed, the
/// part section naming part 4 of upload 0x55), with its earlier records' checked receipts.
fn s621_part_carrier(g: u8) -> ((ObjectMetaV1, DurabilityReceipt), Vec<DurabilityReceipt>) {
    use nv_stx_format::object_meta::MetaPart;
    let ((mut m, r), stored) = carrier_meta(b"k", g, true);
    m.part = Some(MetaPart {
        upload_id: [0x55; 16],
        part_number: 4,
        checksum_alg: 2,
        checksum: vec![0xC5; 4],
    });
    let checked = super::bench_replay::check_earlier(&m.earlier, reader(&stored)).unwrap();
    ((m, r), checked)
}

/// S6.21 gap 3d' ALLOW (SEAM-05 owner condition 3 and 6): a multi-record part's v5 carrier left unpublished by a crash
/// is replayed once, as its PART, never as a version of its key: the start reads its earlier records once (its
/// marker absent) and publishes one job whose body is the earlier records then the carrier, naming its upload, number
/// and checksum; its publication is one unguarded, answered, order-ruled part commit with no leaf and no chunk (as the
/// two-sync commit of a part of 2..=16 records: one page, no leaves). The `PartsMd` port panics on a version
/// publication.
#[test]
fn s621_3d_a_replayed_multi_record_part_is_staged_once_as_its_part() {
    use super::bench_ack::publish_settled;
    use nv_stx_object_io::pipeline::multipart::PartFate;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    // the start: the unsettled carrier's earlier records read once, one publication of the whole body
    let md = Md::default();
    let ((m, r), checked) = s621_part_carrier(6);
    md.earlier
        .borrow_mut()
        .insert(*r.record_id.as_bytes(), checked.clone());
    let n = run(&md, vec![(m.clone(), r.clone())]).unwrap();
    assert_eq!((md.earlier_reads.get(), n.published), (1, 1));
    let ids: Vec<nv_stx_types::id::RecordId> =
        md.bodies.borrow()[0].iter().map(|x| x.record_id).collect();
    assert_eq!(ids, vec![tid(0x70), tid(0x71), r.record_id]);
    // the job it publishes: the part, its whole body, no chunk
    let job = job_of_carrier((m, r.clone()), checked);
    let part = job
        .part
        .as_ref()
        .expect("a part's carrier replays as its part");
    assert_eq!(part.upload_id.as_bytes(), &[0x55; 16]);
    assert_eq!((part.part_number, part.checksum_alg), (4, 2));
    assert_eq!(part.checksum.as_deref(), Some(&[0xC5; 4][..]));
    assert_eq!(job.ready.receipts().len(), 3);
    assert_eq!(job.ready.logical_length(), 3 * 65_536);
    assert!(job.chunks.is_empty() && job.staged_event_id.is_none());
    let stored = PartsMd {
        fate: PartFate::Stored,
        seen: std::sync::Mutex::default(),
        leaves: std::sync::Mutex::default(),
    };
    publish_settled(&stored, rt.handle(), &job).expect("a stored part settles");
    assert_eq!(
        *stored.seen.lock().unwrap(),
        vec![(4, Some(vec![0xC5; 4]), true)],
        "one unguarded part commit"
    );
    assert_eq!(
        *stored.leaves.lock().unwrap(),
        vec![(Vec::new(), 0, true)],
        "no leaf, no chunk, answered"
    );
}

/// S6.21 gap 3d' DENY (SEAM-05 owner condition 3): the replayed multi-record part's commit finds its upload aborted or
/// completed (`Orphaned`, object-io `s621_3d_a_multi_record_part_over_an_aborted_or_completed_upload_is_never_staged`:
/// its marker alone), or a newer copy of its number already stored (`Superseded`,
/// `s621_3d_a_replayed_multi_record_part_never_overwrites_a_newer_copy_of_its_number`): either settles it once,
/// never retried and never an error, the orphan counted; nothing is published as a version (`PartsMd` panics on one).
#[test]
fn s621_3d_a_replayed_multi_record_part_of_a_closed_upload_or_an_older_copy_settles_unstaged() {
    use super::bench_ack::{ORPHANED_PARTS, publish_settled};
    use nv_stx_object_io::pipeline::multipart::PartFate;
    use std::sync::atomic::Ordering;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    for fate in [PartFate::Orphaned, PartFate::Superseded] {
        let ((m, r), checked) = s621_part_carrier(7);
        let job = job_of_carrier((m, r), checked);
        let md = PartsMd {
            fate,
            seen: std::sync::Mutex::default(),
            leaves: std::sync::Mutex::default(),
        };
        let before = ORPHANED_PARTS.load(Ordering::Relaxed);
        publish_settled(&md, rt.handle(), &job).expect("settles");
        assert_eq!(
            md.seen.lock().unwrap().len(),
            1,
            "{fate:?}: one commit, no retry"
        );
        if fate == PartFate::Orphaned {
            assert!(ORPHANED_PARTS.load(Ordering::Relaxed) > before, "counted");
        }
    }
}

/// q79 C5 (C3b condition 2): the chunks noted for a given-up chained PUT are what its DELETE's withdrawal hands over,
/// only for the commits it withdraws.
#[test]
fn q79_c5_given_up_chunks_are_returned_only_for_the_withdrawn_commits() {
    let g = super::bench_replay::GivenUp::default();
    let c1 = chunk_ids(0).commit_id;
    let c2 = chunk_ids(1).commit_id;
    let generation: nv_stx_types::id::InternalGenerationId = tid(9);
    g.note_chunks(c1, tid(0x70), vec![chunk_ids(0).manifest_id], None);
    assert_eq!(
        g.chunks_of(&[(c1, generation), (c2, generation)]),
        vec![(c1, tid(0x70), vec![chunk_ids(0).manifest_id], None)]
    );
    assert!(g.chunks_of(&[(c2, generation)]).is_empty());
    // q79 C8b: a given-up chained part keeps its part, so its DELETE emits kind 9 for its one manifest
    let part = nv_stx_object_io::pipeline::gc_handoff::AnsweredPart {
        upload: tid(0x5E),
        part_number: 3,
        leaves: 2,
    };
    g.note_chunks(c2, tid(0x71), vec![chunk_ids(1).manifest_id], Some(part));
    assert_eq!(
        g.chunks_of(&[(c2, generation)]),
        vec![(c2, tid(0x71), vec![chunk_ids(1).manifest_id], Some(part))]
    );
}

/// S4.3 C2 restart (R-S43C1-b, R-S43C1-c): after a restart, an answered one-sync record that is sealed under a key the
/// replay cannot name (its `key_ref` is not recovered) holds the census back while the start's replay is pending
/// (`BenchAck::pending_sealed_under`); the replay then publishes it as an answered publication with no lease guard,
/// so it is never refused for its lease, and once the replay finished nothing holds the census.
#[test]
fn s43c2_a_replayed_answered_record_publishes_unguarded_after_a_restart() {
    use super::bench_ack::{object_meta_gate, publish_settled};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let ack = object_meta_gate(None, true).unwrap();
    let (m, mut r) = meta(BUCKET, b"sealed", 1, 100);
    // aes-256-gcm v1: a sealed carrier whose key the replay does not recover
    r.representation.encryption = ReprTag {
        code: 0x0202,
        version: 1,
    };
    let job = job_of((m, r));
    assert!(job.ready.key_refs().is_empty());
    assert_eq!(job.ready.oldest_lease_deadline_ns(), None);
    let ns = *job.ctx.scope();
    let any_key = [0x11u8; nv_stx_object_io::pipeline::seal::KEY_REF_LEN];
    assert!(
        ack.pending_sealed_under(&any_key, &ns),
        "unknown keys block while the replay is pending"
    );
    let md = Guarded::default();
    publish_settled(&md, rt.handle(), &job).unwrap();
    assert_eq!(md.commits.lock().unwrap().len(), 1, "published");
    assert_eq!(
        *md.seen.lock().unwrap(),
        vec![(true, false)],
        "answered, never lease-guarded"
    );
    ack.mark_replayed();
    assert!(!ack.pending_sealed_under(&any_key, &ns));
}

/// S6.24 slice 1 (d): `md`'s head of `key` in BUCKET is generation `g`, committed at `at`.
fn plant_head(md: &Md, key: &[u8], g: u8, at: i64) {
    md.heads.borrow_mut().insert(
        (tid(BUCKET), key.to_vec()),
        Head {
            generation: gen_id(g),
            committed_at_ns: Some(at),
        },
    );
}

/// S6.24 slice 1 (d), the versioned replay rule, marker Committed: a carrier of a versioned bucket reads its marker
/// before any Superseded verdict. Under a newer head, and with no head at all (that version DELETEd after it
/// published), a Committed marker is settled: never published again, never resurrected. PRESERVE: an unversioned
/// bucket's carrier under the same newer head is Superseded, unchanged.
#[test]
fn s624_d_a_versioned_carrier_whose_marker_is_committed_is_settled_never_republished() {
    for head in [Some(200), None] {
        let md = Md::default();
        if let Some(at) = head {
            plant_head(&md, b"k", 2, at);
        }
        let m = meta(BUCKET, b"k", 1, 100);
        md.markers.borrow_mut().insert(m.0.commit_id);
        let n = run_on(&md, &versioned_live(), vec![m]).unwrap();
        assert_eq!(
            (n.settled, n.published, n.superseded, n.kept_versioned),
            (1, 0, 0, 0),
            "head {head:?}"
        );
        assert!(
            md.published.borrow().is_empty(),
            "head {head:?}: never published again"
        );
    }
    // PRESERVE: unversioned, the old rule
    let md = Md::default();
    plant_head(&md, b"k", 2, 200);
    let m = meta(BUCKET, b"k", 1, 100);
    md.markers.borrow_mut().insert(m.0.commit_id);
    let n = run(&md, vec![m]).unwrap();
    assert_eq!((n.superseded, n.settled, n.published), (1, 0, 0));
}

/// S6.24 slice 1 (d), marker Absent under an older head or none: published, as before (its own generation and commit).
#[test]
fn s624_d_a_versioned_carrier_absent_under_an_older_or_no_head_is_published() {
    for head in [Some(50), None] {
        let md = Md::default();
        if let Some(at) = head {
            plant_head(&md, b"k", 2, at);
        }
        let n = run_on(&md, &versioned_live(), vec![meta(BUCKET, b"k", 1, 100)]).unwrap();
        assert_eq!((n.published, n.kept_versioned), (1, 0), "head {head:?}");
        assert_eq!(md.published.borrow()[0].1, gen_id(1), "head {head:?}");
        assert_eq!(
            md.heads.borrow()[&(tid(BUCKET), b"k".to_vec())].generation,
            gen_id(1)
        );
    }
}

/// S6.24 slice 3 (XO ruling (B)), the start replay over the real `replay_one`: an older answered version of a versioned
/// bucket's key that a writer lock refuses holds the key's newer record behind it in the same pass (both left
/// unpublished, nothing kept, the floor held), and the next start, with the lock gone, publishes both in answer order:
/// the newer ends current and nothing is ever kept. PRESERVE: in an unversioned bucket the newer record publishes at
/// once, as before.
#[test]
fn s624_slice3_a_refused_older_version_holds_its_keys_newer_record_in_the_replay() {
    let md = Md::default();
    md.lock_refuses.set(1);
    let metas = || vec![meta(BUCKET, b"k", 1, 100), meta(BUCKET, b"k", 2, 200)];
    let n = run_on(&md, &versioned_live(), metas()).unwrap();
    assert_eq!(
        (n.refused, n.published, n.kept_versioned),
        (2, 0, 0),
        "the older refused, the newer held behind it, nothing kept"
    );
    assert!(
        md.published.borrow().is_empty(),
        "nothing published over the older version"
    );
    assert!(
        !super::bench_replay::floor_may_advance(&n),
        "both read again by the next start"
    );
    // the next start: the lock is gone
    let n = run_on(&md, &versioned_live(), metas()).unwrap();
    assert_eq!((n.published, n.refused, n.kept_versioned), (2, 0, 0));
    let order: Vec<_> = md.published.borrow().iter().map(|p| p.1).collect();
    assert_eq!(
        order,
        vec![gen_id(1), gen_id(2)],
        "published in answer order"
    );
    assert_eq!(
        md.heads.borrow()[&(tid(BUCKET), b"k".to_vec())].generation,
        gen_id(2),
        "the newer version ends current"
    );
    // PRESERVE: unversioned, the newer record publishes at once
    let md = Md::default();
    md.lock_refuses.set(1);
    let n = run(&md, metas()).unwrap();
    assert_eq!((n.refused, n.published), (1, 1));
}

/// S6.24 slice 1 (d), marker Absent under a NEWER head: fail closed. DENY of a drop: the carrier is kept (counted,
/// never published over the newer version, never called Superseded), its bucket noted as left unpublished and the
/// namespace's floor not advanced (every later start reads it again), with one ERROR alarm naming bucket, key
/// (redacted) and generation. PRESERVE: an unversioned bucket's carrier under the same head is Superseded and the floor
/// advances, no alarm.
#[test]
fn s624_d_a_versioned_carrier_absent_under_a_newer_head_is_kept_with_an_alarm() {
    let md = Md::default();
    plant_head(&md, b"k", 2, 200);
    let (n, log) = crate::exec::tests::captured(|| {
        run_on(&md, &versioned_live(), vec![meta(BUCKET, b"k", 1, 100)]).unwrap()
    });
    assert_eq!(
        (n.kept_versioned, n.superseded, n.published, n.settled),
        (1, 0, 0, 0)
    );
    assert!(
        md.published.borrow().is_empty(),
        "never published over the newer version"
    );
    assert_eq!(*md.left.borrow(), vec![tid(BUCKET)], "left unpublished");
    assert!(
        !super::bench_replay::floor_may_advance(&n),
        "the floor holds"
    );
    assert!(
        log.contains("ERROR")
            && log.contains("S6.24 INTEGRITY ALARM")
            && log.contains("bucket=")
            && log.contains("key=<redacted len=1>")
            && log.contains("generation="),
        "{log}"
    );
    // PRESERVE: unversioned
    let md = Md::default();
    plant_head(&md, b"k", 2, 200);
    let (n, log) =
        crate::exec::tests::captured(|| run(&md, vec![meta(BUCKET, b"k", 1, 100)]).unwrap());
    assert_eq!((n.superseded, n.kept_versioned), (1, 0));
    assert!(md.left.borrow().is_empty());
    assert!(super::bench_replay::floor_may_advance(&n));
    assert!(!log.contains("S6.24"), "{log}");
}

/// S6.24 slice 1 (d), the carrier ruling (nv-stx3): `seen` is reached for every versioned carrier, whatever the
/// decision. A port spy counts one `seen` per carrier, each its own key, over a replay holding one carrier of each
/// outcome: current, settled (marker Committed under a newer head), published (no head) and kept (marker Absent under a
/// newer head).
#[test]
fn s624_d_seen_is_reached_once_for_each_versioned_carrier_in_every_outcome() {
    let md = Md::default();
    // current: the head is the carrier's own version
    plant_head(&md, b"c", 1, 100);
    // settled: a newer head, its marker Committed
    plant_head(&md, b"s", 0x22, 300);
    let settled = meta(BUCKET, b"s", 2, 100);
    md.markers.borrow_mut().insert(settled.0.commit_id);
    // kept: a newer head, its marker absent
    plant_head(&md, b"x", 0x24, 300);
    let metas = vec![
        meta(BUCKET, b"c", 1, 100),
        settled,
        meta(BUCKET, b"p", 3, 100),
        meta(BUCKET, b"x", 4, 100),
    ];
    let n = run_on(&md, &versioned_live(), metas).unwrap();
    assert_eq!(
        (
            n.current,
            n.settled,
            n.published,
            n.kept_versioned,
            n.superseded
        ),
        (1, 1, 1, 1, 0)
    );
    let seen = md.seen.borrow().clone();
    assert!(seen.iter().all(|(b, _)| *b == tid(BUCKET)));
    let mut keys: Vec<Vec<u8>> = seen.into_iter().map(|(_, k)| k).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![b"c".to_vec(), b"p".to_vec(), b"s".to_vec(), b"x".to_vec()],
        "one `seen` per carrier, in every outcome"
    );
}

/// S6.21 gap 3f(i) A: the DEDUP_FINGERPRINT value CP-009 lays for the fingerprint `fp` (alg 0x0601 then the 32 bytes).
#[cfg(feature = "provider-cp-009")]
fn s621_3f_tlv(fp: [u8; 32]) -> Vec<u8> {
    nv_stx_cp_009_dedup::tlv_value(&fp).to_vec()
}

/// S6.21 gap 3f(i) A: an all-miss dedup carrier's meta (`meta`, key version 5) of `key`, generation `g`, as one record
/// (`multi` false) or as the v5 carrier of three ([`carrier_meta`], v7 entries), with every record's DEDUP_FINGERPRINT
/// value (fingerprint bytes `0xA0 + k` for record `k`) in `md`.
#[cfg(feature = "provider-cp-009")]
fn s621_3f_meta(md: &Md, key: &[u8], g: u8, multi: bool) -> (ObjectMetaV1, DurabilityReceipt) {
    let ((mut m, r), earlier) = if multi {
        let ((m, r), stored) = carrier_meta(key, g, true);
        let checked = super::bench_replay::check_earlier(&m.earlier, reader(&stored)).unwrap();
        md.earlier
            .borrow_mut()
            .insert(*r.record_id.as_bytes(), checked.clone());
        ((m, r), checked)
    } else {
        (meta(BUCKET, key, g, 100), Vec::new())
    };
    m.dedup_key_version = Some(5);
    for (k, rec) in earlier.iter().chain([&r]).enumerate() {
        md.fingerprints.borrow_mut().insert(
            *rec.record_id.as_bytes(),
            Some(s621_3f_tlv([0xA0 + k as u8; 32])),
        );
    }
    (m, r)
}

/// S6.21 gap 3f(i) A crash replay ALLOW (SEAM-05 owner conditions 2 and 4): an answered all-miss dedup PUT left
/// unpublished by a crash (its carrier's OBJECT_META with the dedup section, key version 5) is replayed, as one record
/// and as a v5 carrier of three, with its dedup rows: every record of the body fresh, in object order, each with the
/// fingerprint its own verified header's DEDUP_FINGERPRINT holds under the carrier's key version, none reused; so its
/// publication fingerprints and self-pins every record, and `publish_replayed` indexes them after the commit
/// (`s621_3f_a_replayed_dedup_job_indexes_only_after_its_commit`). PRESERVE: a carrier without the dedup section
/// reads no fingerprint and publishes no dedup rows.
#[cfg(feature = "provider-cp-009")]
#[test]
fn s621_3f_a_dedup_carrier_is_replayed_with_every_records_fingerprint() {
    use nv_stx_object_io::pipeline::dedup::Fingerprint;
    for multi in [false, true] {
        let md = Md::default();
        let (m, r) = s621_3f_meta(&md, b"dd", 1, multi);
        let n = run(&md, vec![(m, r.clone())]).unwrap();
        assert_eq!(n.published, 1, "{multi}");
        let body: Vec<nv_stx_types::id::RecordId> =
            md.bodies.borrow()[0].iter().map(|x| x.record_id).collect();
        let rows = md.dedups.borrow()[0].clone().expect("the job's dedup rows");
        assert!(rows.reused.is_empty(), "{multi}: an all-miss body");
        let want: Vec<(nv_stx_types::id::RecordId, Fingerprint)> = body
            .iter()
            .enumerate()
            .map(|(k, id)| (*id, Fingerprint::new([0xA0 + k as u8; 32], 5).unwrap()))
            .collect();
        assert_eq!(
            rows.fresh, want,
            "{multi}: every record, its own fingerprint"
        );
        assert_eq!(
            *body.last().unwrap(),
            r.record_id,
            "{multi}: the carrier last"
        );
        assert_eq!(md.fingerprint_reads.get() as usize, body.len(), "{multi}");
    }
    // PRESERVE: no dedup section, no fingerprint read, no dedup rows
    let md = Md::default();
    run(&md, vec![meta(BUCKET, b"plain", 2, 100)]).unwrap();
    assert_eq!(md.fingerprint_reads.get(), 0);
    assert_eq!(*md.dedups.borrow(), vec![None]);
}

/// S6.21 gap 3f(i) A DENY (SEAM-05 owner condition 2: a mismatched DEDUP_FINGERPRINT is refused at replay and never
/// indexed). An all-miss dedup carrier whose body has a record (the carrier, or an earlier record of a v5 carrier) with
/// no DEDUP_FINGERPRINT, with a value of another algorithm, with a short value, or whose header does not read back
/// is never published (so never self-pinned or indexed): the replay fails as the record's own fault, the key's earlier
/// version stays its head. (A value flipped on disk fails the record's prefix CRC and is never read: CP-014's
/// `s621_3f_a_dedup_carriers_fingerprint_is_read_verified_and_a_flipped_one_is_never_replayed`.)
#[cfg(feature = "provider-cp-009")]
#[test]
fn s621_3f_deny_a_carrier_whose_fingerprint_does_not_check_is_never_replayed() {
    let mut other_alg = s621_3f_tlv([0xA1; 32]);
    other_alg[0] ^= 1;
    let short = s621_3f_tlv([0xA1; 32])[..33].to_vec();
    for multi in [false, true] {
        for (case, value) in [
            ("absent", Some(None)),
            ("another alg", Some(Some(other_alg.clone()))),
            ("short", Some(Some(short.clone()))),
            ("unreadable", None),
        ] {
            let what = format!("{multi} {case}");
            let md = Md::default();
            let (m, r) = s621_3f_meta(&md, b"dd", 3, multi);
            // the carrier's own record, or (v5) the first earlier record
            let target = if multi { tid(0x70) } else { r.record_id };
            match value {
                Some(v) => {
                    md.fingerprints.borrow_mut().insert(*target.as_bytes(), v);
                }
                None => {
                    md.fingerprints.borrow_mut().remove(target.as_bytes());
                }
            }
            let old = Head {
                generation: [0x0E; 16],
                committed_at_ns: Some(50),
            };
            md.heads
                .borrow_mut()
                .insert((tid(BUCKET), b"dd".to_vec()), old);
            assert!(
                run(&md, vec![(m, r)]).is_err(),
                "{what}: the replay fails closed"
            );
            assert!(md.published.borrow().is_empty(), "{what}: never published");
            assert!(
                md.dedups.borrow().is_empty(),
                "{what}: never published, never indexed"
            );
            assert_eq!(
                md.heads.borrow()[&(tid(BUCKET), b"dd".to_vec())].generation,
                [0x0E; 16],
                "{what}: the earlier version stays the head"
            );
        }
    }
}

/// S6.21 gap 3f(i) A DENY (SEAM-05 owner condition 3: pins and index entries at replay are the carrier's namespace's and
/// security domain's). An all-miss dedup carrier whose body names a record of another security domain, another
/// namespace or another tenant than the replay's namespace and the carrier's bucket (the carrier itself, or an earlier
/// record of a v5 carrier) is never published, so nothing is pinned or indexed anywhere: the replay fails as the
/// record's own fault. (A carrier of a bucket another namespace owns is refused before this: `t5`.)
#[cfg(feature = "provider-cp-009")]
#[test]
fn s621_3f_deny_a_carrier_naming_another_domain_or_namespace_is_never_replayed() {
    for multi in [false, true] {
        for case in ["security domain", "namespace", "tenant"] {
            let what = format!("{multi} {case}");
            let md = Md::default();
            let (m, mut r) = s621_3f_meta(&md, b"dd", 4, multi);
            let retarget = |x: &mut DurabilityReceipt| match case {
                "security domain" => x.security_domain = tid(0x2F),
                "namespace" => x.namespace = tid(0xB2),
                _ => x.tenant = tid(0x02),
            };
            if multi {
                let mut e = md.earlier.borrow()[r.record_id.as_bytes()].clone();
                retarget(&mut e[0]);
                md.earlier.borrow_mut().insert(*r.record_id.as_bytes(), e);
            } else {
                retarget(&mut r);
            }
            assert!(
                run(&md, vec![(m, r)]).is_err(),
                "{what}: the replay fails closed"
            );
            assert!(md.published.borrow().is_empty(), "{what}: never published");
            assert!(
                md.dedups.borrow().is_empty(),
                "{what}: nothing pinned or indexed"
            );
        }
    }
}

/// S6.21 gap 3f(i) A (SEAM-05 owner condition 4: the index runs only after the publication commits, in replay too): a
/// replayed all-miss dedup job, published through the replay's own step (`publish_replayed`, as `MdReplay` publishes),
/// indexes its fresh records once, after its commit landed. DENY: the same job that a newer version of its key
/// supersedes (G3 refuses it, nothing written) indexes nothing.
#[test]
fn s621_3f_a_replayed_dedup_job_indexes_only_after_its_commit() {
    use super::bench_ack::publish_replayed;
    use nv_stx_object_io::pipeline::dedup::{DedupRows, Fingerprint};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (m, r) = meta(BUCKET, b"k", 1, 100);
    let rows = DedupRows {
        reused: Vec::new(),
        fresh: vec![(r.record_id, Fingerprint::new([0xAB; 32], 5).unwrap())],
    };
    let dedup_job = || {
        let job = job_of((m.clone(), r.clone()));
        Job {
            ready: job.ready.with_recovered_dedup(rows.clone()).unwrap(),
            ..job
        }
    };
    let md = Guarded::default();
    assert_eq!(
        publish_replayed(&md, rt.handle(), &dedup_job()).unwrap(),
        crate::exec::bench_ack::Published::Committed
    );
    assert_eq!(
        *md.indexed.lock().unwrap(),
        vec![(vec![r.record_id], 1)],
        "indexed once, after its commit"
    );
    // DENY: superseded by a newer version (nothing written), nothing indexed
    let md = Guarded::default();
    *md.head.lock().unwrap() = Some((gen_id(9), 200));
    assert_eq!(
        publish_replayed(&md, rt.handle(), &dedup_job()).unwrap(),
        crate::exec::bench_ack::Published::Superseded
    );
    assert!(md.commits.lock().unwrap().is_empty());
    assert!(md.indexed.lock().unwrap().is_empty(), "never indexed");
}
