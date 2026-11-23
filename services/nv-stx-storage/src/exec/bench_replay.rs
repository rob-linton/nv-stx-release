//! Option (A) (data path, config key `object_meta_one_sync`; `PLANS/architecture/proposals/small-put-parity-replay.md`):
//! the crash replay. An answered 1-sync PUT is durable in its data record (its OBJECT_META rides the record's own
//! `fdatasync`) before its TiKV publication runs in the background (`super::bench_ack`); a crash between the two leaves
//! an acknowledged object with no metadata rows. At start, before the exec data path serves anything
//! (`ExecHost::hosted`), every namespace allocation's metas are scanned (CP-014 `scan_object_meta_bounded`) and each
//! one is settled by the §3 rule:
//! - the current head is the meta's own generation: already published, skipped;
//! - the current head is at least as new (`committed_at_ns`): a later write won, skipped (never resurrected, R2);
//! - otherwise its marker is read, read only (a reconcile would withdraw an absent one and lose the PUT): `Committed`
//!   (published, then deleted since) is settled; `Abandoned` (withdrawn by an older build's background arm, or by exec put
//!   for a PUT refused after its mark was durable: the commit can never land) is logged as an error and counted (a
//!   loss in the first case), never a boot loop; absent, the meta is published with
//!   its own generation and `CommitId` by the same publication the background thread runs
//!   ([`super::bench_ack::publish_settled`]), under a kernel recovery context
//!   (`nv_stx_kernel::authority::mint_recovery_context`, R5).
//!
//! A meta of another namespace's bucket is refused (the kernel's concealed `ScopeMismatch`), logged and never
//! published. Any other failure fails the start of the data path closed (R4): no Dispatch is served. Limits (§6): the
//! removed bench 2-sync form is not replayed (an unpublished one, left by a bench build, fails closed); the scan reads
//! only the segments the allocation's replay floor does not list as settled (S6.20 E5: a missing or unusable floor
//! reads every one), and a torn tail is absent, never a failed start; and the comparison assumes one writer clock (this
//! single node): `super::route_put::COMMIT_CLOCK`, monotonic within a process and seeded at start from the newest
//! `committed_at_ns` the scan found and the floor's bound for the segments it skipped (E3, E5), never raw wall time.

use std::collections::{BTreeMap, HashMap};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, err, io, md};
use nv_stx_format::object_meta::{
    ChunkLink, EntryCheck, MetaChain, MetaEarlierRecord, ObjectMetaV1,
};
use nv_stx_kernel::authority::{LiveAuthority, LiveNamespace, LocalService, mint_recovery_context};
use nv_stx_kernel::resources::admission::QuotaCommit;
use nv_stx_metadata::authority::OutboxEventDraft;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_object_io::pipeline::engine::{PutCondition, PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::publication::ChunkIds;
use nv_stx_object_io::pipeline::put::PutReady;
use nv_stx_object_io::pipeline::reconcile::MarkerState;
use nv_stx_types::Cbe;
use nv_stx_types::context::{AdmissionRef, BucketContext, RequestContext};
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::{
    AuditEventId, BucketId, CommitId, EndpointId, InternalGenerationId, ManifestId, OutboxEventId,
    RequestId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::PrincipalContext;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceInstanceRef;

use super::bench_ack::Job;
use crate::own_admission::NotAdmitted;

/// SEAM-13: this storage instance's own admission as its signed decision verifies NOW (`crate::acceptor::OwnAdmission`:
/// expiry, and the revocation feed when one runs), or why it does not. Never cached: asked each time a
/// [`RecoveryLive`] is built.
pub(crate) trait AdmittedNow: Send + Sync {
    /// The admission, or why not (expired, revoked, a feed not installed or stale, or no longer verifying).
    ///
    /// # Errors
    /// [`NotAdmitted`].
    fn admitted_now(&self) -> Result<AdmissionRef, NotAdmitted>;
}

impl AdmittedNow for crate::acceptor::OwnAdmission {
    fn admitted_now(&self) -> Result<AdmissionRef, NotAdmitted> {
        crate::acceptor::OwnAdmission::admitted_now(self)
    }
}

/// The admission one [`RecoveryLive`] is built with, from ONE answer of `admitted` (the view's own probe): the
/// admission, or `None` when it expired, was revoked or no longer verifies (every entry of the view is then refused and
/// kept off the replay floor, and the data path still opens).
///
/// # Errors
/// None since WP-D3-17 L2b: a revocation feed not installed yet or stale no longer fails the attempt (it was
/// `ERR_DEPENDENCY_UNAVAILABLE`, retried); the `Result` stays the shape `replay_until_done`'s attempts return.
pub(crate) fn recovery_admission(
    admitted: &dyn AdmittedNow,
) -> Result<Option<AdmissionRef>, ReplayFailure> {
    match admitted.admitted_now() {
        // WP-D3-17 L2b (operator ruling q122): a feed not read yet or stale is an alert, never a refusal, so the start
        // replay runs on storage's unexpired, unrevoked admission and publishes the acked PUTs
        Ok(a) => Ok(Some(a)),
        // SEAM-13 INV-ID-09: expired, revoked or invalid refuses every entry of the view; the attempt itself succeeds
        Err(NotAdmitted::Expired | NotAdmitted::Revoked | NotAdmitted::Invalid) => Ok(None),
    }
}

/// The live view a namespace's replay mints under: this storage instance's admission as verified when the view was
/// built ([`AdmittedNow`]), the namespace's current values and the context of each bucket its metas name that the
/// namespace owns (read once, before the replay).
#[derive(Clone, Debug)]
pub(crate) struct RecoveryLive {
    pub(crate) local: LocalService,
    /// SEAM-13 INV-ID-09: the admission [`AdmittedNow`] answered for this view; `None` makes the kernel refuse every
    /// recovery context (concealed `ScopeMismatch`), so nothing is published.
    pub(crate) admission: Option<AdmissionRef>,
    pub(crate) scope: NamespaceScope,
    pub(crate) namespace: Option<LiveNamespace>,
    pub(crate) buckets: HashMap<BucketId, BucketContext>,
    /// S6.24 slice 1: the buckets of [`Self::buckets`] whose stored versioning is not Unversioned, read in the same
    /// snapshots. Their carriers take the versioned replay rule ([`replay_one`]): the marker first, never Superseded.
    pub(crate) versioned: std::collections::HashSet<BucketId>,
}

impl LiveAuthority for RecoveryLive {
    fn admission(&self, service: &ServiceInstanceRef) -> Option<AdmissionRef> {
        // SEAM-13 INV-ID-09: the probe's answer, never the instance's own echoed admission
        if *service != self.local.issuer {
            return None;
        }
        self.admission
    }
    fn namespace(&self, scope: &NamespaceScope) -> Option<LiveNamespace> {
        (*scope == self.scope).then_some(self.namespace).flatten()
    }
    fn endpoint(&self, _: &NamespaceScope, _: EndpointId) -> Option<EndpointGeneration> {
        // a recovery context names no endpoint
        None
    }
    fn bucket(&self, scope: &NamespaceScope, bucket: BucketId) -> Option<BucketContext> {
        if *scope != self.scope {
            return None;
        }
        self.buckets.get(&bucket).cloned()
    }
}

/// The current head of one key: its version's generation and commit time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) generation: [u8; 16],
    pub(crate) committed_at_ns: Option<i64>,
}

/// What replay does with one meta (§3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    /// The head is this meta's version.
    Current,
    /// A later write of the key won (or the head's age is unknown: never overwritten).
    Superseded,
    /// No head, or an older one: publish the meta.
    Publish,
}

/// The §3 rule for a meta of `generation`, answered at `committed_at_ns`, against the key's current `head`.
pub(crate) fn decide(generation: [u8; 16], committed_at_ns: i64, head: Option<Head>) -> Decision {
    match head {
        None => Decision::Publish,
        Some(h) if h.generation == generation => Decision::Current,
        Some(Head {
            committed_at_ns: Some(at),
            ..
        }) if at < committed_at_ns => Decision::Publish,
        Some(_) => Decision::Superseded,
    }
}

/// What a namespace's replay needs from the metadata store.
pub(crate) trait ReplayPort {
    /// The current head of (`bucket`, `key`) under `ctx`; `None` when there is none.
    ///
    /// # Errors
    /// A failed read (never "no head").
    fn head(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<Head>, NvStxError>;
    /// Publishes `job` until its own commit settles, never withdrawing it ([`super::bench_ack::publish_settled`]), and
    /// answers how it settled (S6.23 XO design B: a superseded job is never counted published).
    ///
    /// # Errors
    /// The publication's while its marker stays absent (the next start replays it again).
    fn publish(&self, job: &Job) -> Result<super::bench_ack::Published, NvStxError>;
    /// S6.23 (XO design B, reconcile on return): this start's [`Reconcile`] (a port with no membership answers none).
    fn reconcile(&self) -> Reconcile {
        Reconcile::default()
    }
    /// S6.23 (XO design B): `m` (carried by `receipt`) is held by this replay, its record kept for a later publication
    /// (the membership fence refused it, it could not be ordered, or its superseded withdrawal must be counted again by
    /// a start that crashes before its FINAL): its own segments stay off the replay floor and are kept from the sweep,
    /// and nothing else of the namespace is (per-record, never the whole namespace's floor). A port without it keeps
    /// nothing.
    fn held(&self, _m: &ObjectMetaV1, _receipt: &DurabilityReceipt) {}
    /// S6.23 MAJOR-B: `m` (carried by `receipt`) is a HELD answered PUT whose key a read must not call absent and no
    /// local write may race (the membership fence refused it: `held`; or it could not be ordered: `held_unresolved`),
    /// never a superseded withdrawal ([`super::held_keys::HeldKeys`]). A port without it keeps nothing.
    /// `ctx` is the carrier's kernel-minted context (its namespace scopes the key's HeldKeyMarker write).
    fn held_key(
        &self,
        _ctx: &std::sync::Arc<RequestContext>,
        _m: &ObjectMetaV1,
        _receipt: &DurabilityReceipt,
    ) {
    }
    /// S6.23 MAJOR-B: the carrier of `commit` is resolved by this pass (published, withdrawn, found current, settled or
    /// superseded): its key's held gate opens once no other held carrier names it. A port without it does nothing.
    fn resolved(&self, _commit: &[u8; 16]) {}
    /// `job`'s marker, read only (an absent marker is never withdrawn).
    ///
    /// # Errors
    /// The marker read's.
    fn marker(&self, job: &Job) -> Result<MarkerState, NvStxError>;
    /// The current generation of each (`bucket`, `key`) head of `scope`, all read at ONE snapshot timestamp (`None`:
    /// no head). A port without a batched read answers an error, and every meta then takes the per-object step.
    ///
    /// # Errors
    /// A failed read: the whole call (never "no head").
    fn current_generations(
        &self,
        _scope: &NamespaceScope,
        _keys: &[(BucketId, ObjectKey)],
    ) -> Result<Vec<Option<[u8; 16]>>, NvStxError> {
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }
    /// Settles `scope`'s leftover locks of transactions begun before this start (a crashed process's) BEFORE anything
    /// is classified ([`settle_until_clear`]): the reader resolution only, never a rollback of an unexpired lock. A port
    /// without one answers an error, and the replay goes on as before (the per-object step waits out what it meets).
    ///
    /// # Errors
    /// A failed sweep.
    fn settle_locks(&self, _scope: &NamespaceScope) -> Result<Settled, NvStxError> {
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }
    /// SEAM-21 slice 2 R6: the quota decision `job`'s replayed publication carries (`AdmittedLocal` on a limited
    /// bucket, `None` otherwise). A port without a metadata store limits nothing.
    ///
    /// # Errors
    /// A failed read of the bucket's limit (the start fails closed and the next one retries).
    fn quota(&self, _job: &Job) -> Result<Option<QuotaCommit>, NvStxError> {
        Ok(None)
    }

    /// S6.25 (XO, 9 Nov 2026): the replay minted `ctx` for a carrier of `bucket`/`key` in this namespace. Its
    /// `object.committed` event (or another of the namespace's) may never have been delivered before the crash, and
    /// the feeds learn a namespace only from a commit handed to them. The port hands it to its feeds
    /// ([`queue_settled`]), which read from their own cursors, so nothing already delivered is delivered again, and
    /// (B5-18) to its T1 audit sealer (`AuditSealer::resume`), which seals from its own cursor. A port without a feed
    /// or a sealer does nothing.
    fn seen(&self, _ctx: &RequestContext, _bucket: BucketId, _key: &ObjectKey) {}
    /// q87 MP2b: the payload of a Complete's carrier record (its pinned ASSEMBLY root page), as the store returned it.
    /// A port without one answers an error, which is the record's own (a Complete it cannot read is never published).
    ///
    /// # Errors
    /// No payload for `receipt`'s record.
    fn carrier(&self, receipt: &DurabilityReceipt) -> Result<Vec<u8>, NvStxError> {
        let _ = receipt;
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }

    /// S6.21 gap 3f(i) A (SEAM-05 owner condition 2): the DEDUP_FINGERPRINT value of `record` (a record of the body an
    /// all-miss dedup carrier, named by `carrier`, publishes), read from its verified header: the record's
    /// `prefix_crc32c` covers its whole TLV area (SEAM-04 §3.8), so a value read here is the one written, and a record
    /// whose header fails its CRC is never read. `None` when the header carries none. Asked only for a carrier whose
    /// publication is not settled, as [`Self::earlier`] is. A port without it answers an error: the carrier is held (the
    /// record's own), never published unindexed.
    ///
    /// # Errors
    /// No verified read of `record`.
    fn fingerprint(
        &self,
        record: &DurabilityReceipt,
        carrier: &DurabilityReceipt,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let _ = (record, carrier);
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }

    /// q79 slice 4: the receipts of `earlier`, the earlier records an OBJECT_META v5 carrier (named by its receipt)
    /// lists, in object order, each read back whole and checked against its entry ([`check_earlier`]). The replay asks
    /// only for a carrier whose publication is not settled (its head does not decide it and its marker is absent), so
    /// a start never reads a Current, Superseded or settled carrier's earlier records (SEAM-05 condition of lane nv-stx
    /// on #2186). A port without them answers an error: the carrier is held (the record's own), never published over a
    /// short body.
    ///
    /// # Errors
    /// No checked receipts for `carrier`'s earlier records.
    fn earlier(
        &self,
        earlier: &[MetaEarlierRecord],
        carrier: &DurabilityReceipt,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        let _ = (earlier, carrier);
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }
    /// q79 C5: an OBJECT_META v6 carrier's whole chain ([`walk_chain`]): the receipts of every record before the
    /// carrier, in object order, each read back and checked, and the chunk identities, in chunk order. Asked only for a
    /// carrier whose publication is not settled, as [`Self::earlier`] is. A port without it answers an error: the
    /// carrier is held (the record's own), never published short.
    ///
    /// # Errors
    /// No checked chain for `carrier`.
    fn chain(
        &self,
        chain: &MetaChain,
        earlier: &[MetaEarlierRecord],
        carrier: &DurabilityReceipt,
    ) -> Result<(Vec<DurabilityReceipt>, Vec<ChunkIds>), NvStxError> {
        let _ = (chain, earlier, carrier);
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }
    /// q87 MP2b (design v2 H3): holds the upload of `m`, an answered Complete this start quarantined (never published),
    /// so an Abort answers NoSuchUpload and CP-017 reclaims none of its parts (object-io `hold_upload`).
    ///
    /// # Errors
    /// The hold's; a port without one answers an error.
    fn hold(&self, ctx: &RequestContext, m: &ObjectMetaV1) -> Result<(), NvStxError> {
        let _ = (ctx, m);
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }

    /// S6.23 slice D2-1: a quarantined meta's commit of (`bucket`, `key`), for a later DELETE of the key to withdraw
    /// ([`GivenUp`]). A port without a registry keeps nothing.
    fn given_up(
        &self,
        _bucket: BucketId,
        _key: &ObjectKey,
        _commit: CommitId,
        _generation: InternalGenerationId,
        _upload: Option<nv_stx_types::id::UploadId>,
    ) {
    }
    /// S6.23 restart replay: an answered PUT of `bucket` this replay left unpublished for a later start (its context
    /// refused, a writer lock refused its publication, or it was quarantined), so this node's window rows keep the
    /// bucket listed until a start publishes it ([`LeftUnpublished`]). A port without a window keeps nothing.
    fn left_unpublished(&self, _bucket: BucketId) {}
    /// S6.23 M6a (review HIGH-2): a record of this released node is kept and the start must not rejoin
    /// ([`LeftUnpublished::note_fenced`]). S6.23 (XO design B): only a failed superseded withdrawal sets it now (fail
    /// closed); a held write never does.
    fn left_fenced(&self) {}
    /// S6.23 (XO design B, reconcile on return; was M6b-2's `withdraw_fenced`): withdraws `job`, a released node's
    /// answered PUT that a newer version or a later DELETE's order stamp superseded (decided at this start: the head
    /// read, or G3 in the publication): its `Abandoned` marker and its `io.object.withdrawn` record (the node's system
    /// actor, action 112 `membership.reconcile`) in one transaction, which a fenced node's commit admits through CP-019's
    /// withdraw-only exemption; counted `superseded` in the FINAL record. A port without it answers an error: the record
    /// is kept ([`Self::left_fenced`]: no rejoin, retried at the next start).
    ///
    /// # Errors
    /// The withdrawal's (fail closed: the start keeps the record and does not rejoin).
    fn withdraw_superseded(&self, _job: &Job) -> Result<(), NvStxError> {
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }
    /// S6.23 (review M4): `job`, an answered PUT a writer lock refused at this start's replay (left for a later start),
    /// noted for its key's DELETE on this node to withdraw ([`GivenUp::note_kept`]). A port without a registry keeps
    /// nothing.
    fn kept(&self, _job: &Job) {}
    /// q79 C5 (C3b, lane nv-stx's ruling, condition 2): a quarantined v6 carrier `m` (named by `carrier`): its chunks,
    /// when its chain reads back, are noted with its commit so the DELETE that withdraws it hands them to CP-017
    /// ([`GivenUp::note_chunks`]). A chain that does not read back notes nothing (a leak, never a loss). A port without
    /// a registry keeps nothing.
    fn given_up_chain(&self, _m: &ObjectMetaV1, _carrier: &DurabilityReceipt) {}
    /// Commits `draft` (one `io.replay.record_quarantined` audit event, [`quarantine_draft`]) in a transaction of its
    /// own under the scope of `scope_ctx`, which lends the namespace only, never an actor. A port without one answers
    /// an error, and the start attempt fails (fail closed: a quarantine is never silent).
    ///
    /// # Errors
    /// The transaction's.
    fn audit_quarantine(
        &self,
        _scope_ctx: &RequestContext,
        _draft: OutboxEventDraft,
    ) -> Result<(), NvStxError> {
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }
}

/// S6.25 (P): hands the namespace of `ctx` to the committed feed and the content-type index feed at the partition of
/// `bucket`/`key`, as a live publication does (`MdPublisher`), under the replay's own kernel context. A feed's first
/// sighting of a namespace queues all its partitions, and each feed reads from its consumer cursor, so everything past
/// the cursor is delivered and nothing it has passed is delivered again. Residual for (F), delivery latency only, no
/// loss: a namespace with no replay carrier at this start (an idle namespace whose only undelivered event came from a
/// two-sync PUT whose reply was lost, or whose carriers are all below the E5 replay floor).
pub(crate) fn queue_settled(
    feed: Option<&super::committed_feed::CommittedFeed>,
    index: Option<&super::index_feed::IndexFeed>,
    ctx: &RequestContext,
    bucket: BucketId,
    key: &ObjectKey,
) {
    let partition = nv_stx_object_io::pipeline::committed_event::partition_of(bucket, key);
    if let Some(feed) = feed {
        feed.committed(ctx, bucket, partition);
    }
    if let Some(index) = index {
        index.committed(ctx, bucket, partition);
    }
}

/// The records quarantined in one start, each with the code that refused it on its consecutive attempts
/// ([`super::bench_ack::replay_until_done`]).
pub(crate) type Quarantine = BTreeMap<RecordAt, ErrorCode>;

/// One quarantine's audit facts (SEAM-18 `io.replay.record_quarantined`, 0x00020002).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QuarantineAudit {
    pub(crate) at: RecordAt,
    /// The quarantined span; 0 = to the segment's end.
    pub(crate) len: u64,
    pub(crate) reason: ErrorCode,
    /// The record's bucket, `CommitId` and generation when its OBJECT_META decodes (the event's target is then the
    /// bucket); `None` targets the namespace (a scan-level quarantine).
    pub(crate) named: Option<(BucketId, CommitId, InternalGenerationId)>,
}

/// The storage replay as an audit actor: a system actor, never the principal of a context the replay borrowed.
const REPLAY_SERVICE: &str = "storage";

/// The `audit.required` outbox draft of `q` (outbox partition 0, the namespace level), from `scope_ctx`'s namespace,
/// issuer node, operation and policy generation only (XO ruling on the audit slice: the borrowed context gives scope,
/// never identity). The actor is the storage replay; no key bytes; no request or trace ID.
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault).
pub(crate) fn quarantine_draft(
    scope_ctx: &RequestContext,
    q: &QuarantineAudit,
    ids: (AuditEventId, OutboxEventId),
    now_ns: i64,
) -> Result<OutboxEventDraft, NvStxError> {
    use nv_stx_telemetry::audit::kinds::IO_REPLAY_RECORD_QUARANTINED;
    use nv_stx_telemetry::audit::proto::{
        self, AuditDetails, AuditEvent, TelemetryScope, actor::Actor as ActorForm,
        audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
    };
    let ns = scope_ctx.scope();
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: ns.tenant.as_bytes().to_vec(),
        namespace_id: ns.namespace.as_bytes().to_vec(),
        ..Default::default()
    };
    let (target, commit_id, generation) = match q.named {
        Some((bucket, commit, generation)) => (
            proto::AuditTarget {
                scope: Some(scope.clone()),
                resource_kind: "bucket".into(),
                resource_id: bucket.as_bytes().to_vec(),
            },
            commit.as_bytes().to_vec(),
            generation.as_bytes().to_vec(),
        ),
        None => (
            proto::AuditTarget {
                scope: Some(scope.clone()),
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
        ),
    };
    let ev = AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: ids.0.as_bytes().to_vec(),
        kind_code: IO_REPLAY_RECORD_QUARANTINED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: 0u16.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: now_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: scope_ctx.issuer().node.as_bytes().to_vec(),
                service: REPLAY_SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        // XO condition: the replay itself, never the principal of the context lent for scope
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: REPLAY_SERVICE.into(),
            })),
        }),
        target: Some(target),
        action: u32::from(scope_ctx.operation().0),
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(AuditDetails {
            details: Some(Details::IoReplayRecordQuarantined(
                proto::IoReplayRecordQuarantined {
                    segment_id: q.at.0.to_vec(),
                    offset: q.at.1,
                    len: q.len,
                    reason_code: q.reason.get(),
                    commit_id,
                    internal_generation: generation,
                },
            )),
        }),
        ..Default::default()
    };
    let data = nv_stx_telemetry::audit::encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "BENCH REPLAY: the io.replay.record_quarantined audit event was refused by its codec"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })?;
    Ok(OutboxEventDraft {
        event_id: ids.1,
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: now_ns,
        commit_id: None,
        policy_generation: scope_ctx.policy_generation().get(),
        trace_id: None,
        data,
    })
}

/// Writes one audit event per quarantine of this namespace's start attempt, each in its own transaction, under the
/// scope of `scope_ctx`. With no context to lend (no meta of the namespace mints one), each is logged at ERROR instead
/// (the interim the XO accepted; the node spool, (b), follows when that writer exists).
///
/// # Errors
/// An ID draw's or a write's: the start attempt fails, naming no record (retried with the backoff, writes at 503).
fn audit_quarantines(
    port: &dyn ReplayPort,
    scope: &NamespaceScope,
    scope_ctx: Option<&RequestContext>,
    quarantined: &[QuarantineAudit],
    ids: &mut dyn FnMut() -> Result<EventIds, NvStxError>,
) -> Result<(), NvStxError> {
    for q in quarantined {
        let Some(ctx) = scope_ctx else {
            tracing::error!(
                namespace = %scope.namespace,
                segment = %hex16(&q.at.0),
                offset = q.at.1,
                len = q.len,
                reason = %q.reason,
                "BENCH REPLAY: no audit event for this quarantine: no meta of the namespace lends a scope (interim: \
                 this ERROR is its only report)"
            );
            continue;
        };
        let (audit_id, outbox_id, _) = ids()?;
        // the process's commit clock (seeded from the PD TSO before the replay), never raw wall time; never 0
        let now_ns = super::route_put::COMMIT_CLOCK.latest().max(1);
        let draft = quarantine_draft(ctx, q, (audit_id, outbox_id), now_ns)?;
        port.audit_quarantine(ctx, draft)
            .map_err(|e| step_failed("audit_quarantine", e))?;
    }
    Ok(())
}

/// The context a namespace's quarantine audit borrows for its scope: the first meta's that mints one under `live`.
fn scope_context(
    live: &RecoveryLive,
    metas: &[(ObjectMetaV1, DurabilityReceipt)],
    deadline: &dyn Fn() -> Deadline,
) -> Option<std::sync::Arc<RequestContext>> {
    metas.iter().find_map(|(m, _)| {
        let n = named(m).ok()?;
        mint_recovery_context(
            live,
            &live.local,
            live.scope,
            n.bucket,
            n.key,
            n.principal,
            RequestId::from_bytes(m.commit_id).ok()?,
            deadline(),
        )
        .ok()
    })
}

/// What [`settle_until_clear`] did: its sweeps, the locks the first one found and the locks the last one left.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settled {
    pub(crate) passes: u32,
    pub(crate) before: usize,
    pub(crate) left: usize,
}

/// The pause between two lock sweeps of [`settle_until_clear`].
pub(crate) const LOCK_SETTLE_PAUSE: std::time::Duration = std::time::Duration::from_millis(250);
/// The most sweeps [`settle_until_clear`] runs: 120 x 250 ms = 30 s, past TiKV's longest lock TTL (20 s, the client's
/// `MAX_TTL`), so every lock of a crashed transaction has expired, and been rolled back, before the last one.
pub(crate) const LOCK_SETTLE_PASSES: u32 = 120;

/// Sweeps until no lock is left (`sweep` answers the locks it found and the locks it left) or [`LOCK_SETTLE_PASSES`]
/// sweeps ran, pausing [`LOCK_SETTLE_PAUSE`] between two (#94 lockwait run, 9 November 2026: a publication meeting a
/// crashed transaction's expired pessimistic locks waited TiKV's 1 s lock wait once per key, 9 s per publication).
///
/// # Errors
/// The first failed sweep's.
pub(crate) fn settle_until_clear(
    sweep: &mut dyn FnMut() -> Result<(usize, usize), NvStxError>,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<Settled, NvStxError> {
    let mut out = Settled::default();
    loop {
        let (before, left) = sweep()?;
        if out.passes == 0 {
            out.before = before;
        }
        out.passes = out.passes.saturating_add(1);
        out.left = left;
        if left == 0 || out.passes >= LOCK_SETTLE_PASSES {
            return Ok(out);
        }
        sleep(LOCK_SETTLE_PAUSE);
    }
}

/// One namespace's replay counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Replayed {
    pub(crate) published: u64,
    /// Every meta whose head is its own version (`fast` of them classified by the batched read alone).
    pub(crate) current: u64,
    pub(crate) fast: u64,
    pub(crate) superseded: u64,
    pub(crate) settled: u64,
    pub(crate) refused: u64,
    /// Answered PUTs whose marker was already `Abandoned`: lost, and reported.
    pub(crate) withdrawn: u64,
    /// Answered PUTs whose record was refused permanently on consecutive start attempts: never published, bytes kept,
    /// reported (XO follow-up to review M3).
    pub(crate) quarantined: u64,
    /// S6.24 slice 1 (d): carriers of a versioned bucket under a newer head whose marker is absent: kept unpublished
    /// for a later start (slice 2 publishes them noncurrent), never dropped; each with an ERROR alarm.
    pub(crate) kept_versioned: u64,
    /// E3: published v1 metas (written before E3, no audit IDs), whose T1 event got a fresh ID.
    pub(crate) v1_audit_ids_reminted: u64,
    /// S6.23 (XO design B): answered PUTs the membership fence refused (this node was released), HELD: never withdrawn,
    /// their records kept and their own segments off the floor, for the second pass after the rejoin (the FINAL's
    /// `late_published`).
    pub(crate) held: u64,
    /// S6.23 (XO design B): release-era answered PUTs a newer version or a later DELETE's order stamp superseded, which
    /// this reconciling start withdrew (or found withdrawn as superseded): the FINAL's `superseded`.
    pub(crate) reconciled_superseded: u64,
    /// S6.23 (XO design B): release-era answered PUTs held because their key's head was emptied by a DELETE with no
    /// order stamp (never published over it, never dropped): the FINAL's `held_unresolved`.
    pub(crate) held_unresolved: u64,
    /// S6.21 gap 3e: conditional carriers (`If-None-Match: *`, decided absent at their answer) whose key now holds a
    /// current object version: a fence hole, each with an ERROR alarm (`bench_ack::condition_refused_alarm`); never
    /// published, left unpublished and given up to their key's DELETE (counted `refused` too).
    pub(crate) condition_refused: u64,
}

/// S6.23 (XO design B, reconcile on return): what this start knows of its node's last release, read once per start
/// attempt from the infrastructure stream (CP-019 `last_release_of`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reconcile {
    /// The release transaction's TSO as an order time in ns (`route_put::tso_ns`); 0: never released. A carrier whose
    /// `committed_at_ns` is below it is release-era (answered before the release): published only under
    /// `PutCondition::HeadOrderedBefore`, at this start and every later one, so an emptied head with no DELETE stamp
    /// never lets it publish (M1 of the SEAM-03 owner's yes).
    pub(crate) release_ns: i64,
    /// A release-era carrier that is superseded is withdrawn (`ReplayPort::withdraw_superseded`): the fenced first pass
    /// of a release whose FINAL is not written yet, and the second pass after the rejoin.
    pub(crate) withdraw: bool,
    /// The release's FINAL is not written yet: this start's counts go into it, so a withdrawn superseded carrier stays
    /// off the floor (a crash before the FINAL reads it again and counts it again).
    pub(crate) pending_final: bool,
    /// S6.23 (the SEAM-03 owner's md.cleared_at gate, ruling (c)): the order time above which an ABSENT head lets a
    /// release-era carrier publish (`PutCondition::HeadOrderedBefore`'s `absent_after`): `all_capable_since` plus the
    /// gate's cache bound ([`absent_after_ns`]); `i64::MAX` while the gate is closed or unread (every such carrier on an
    /// absent head is held, counted `held_unresolved`). S6.23 (b2): over the members that always count (the (a)
    /// bound); the members added under the S6.23 floor are in `late`.
    pub(crate) absent_after_ns: i64,
    /// S6.23 MAJOR-B: the second pass runs in the background, after the rejoin wait's cap (the write gate open): it
    /// replays only the held carriers in memory (`super::held_keys::HeldKeys::metas_of`), reads no segment and settles
    /// no floor.
    pub(crate) background: bool,
    /// S6.23 (b2), the SEAM-03 owner's X bound: the members added under the S6.23 floor, each left out of the bound for
    /// an answer older than its add ([`Self::absent_after_at`]).
    pub(crate) late: std::sync::Arc<[LateBound]>,
    /// S6.23 (b2): the UnstampedDeleteMark window in order ns (this node's renewal interval): over a head with no current
    /// version a release-era carrier is also held while its bucket's mark is within it of the answer.
    pub(crate) mark_window_ns: i64,
}

/// S6.23 (b2): one member added under the S6.23 floor, as a release-era carrier's bound counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LateBound {
    /// Its add's order time (`added_tso`): left out for an answer before it.
    pub(crate) added_ns: i64,
    /// Its `capable_since` plus the renewal interval, as an order time; `i64::MAX` when it is not capable.
    pub(crate) after_ns: i64,
}

impl Default for Reconcile {
    /// Never released; the gate unread (closed).
    fn default() -> Self {
        Self {
            release_ns: 0,
            withdraw: false,
            pending_final: false,
            absent_after_ns: i64::MAX,
            background: false,
            late: std::sync::Arc::from(Vec::new()),
            // fail safe: every mark holds
            mark_window_ns: i64::MAX,
        }
    }
}

impl Reconcile {
    /// Whether a carrier answered at `committed_at_ns` predates the release.
    pub(crate) fn release_era(&self, committed_at_ns: i64) -> bool {
        self.release_ns > 0 && committed_at_ns < self.release_ns
    }

    /// S6.23 (b2): the absent-head bound of a carrier answered at `at`: the (a) bound, raised by every member added under
    /// the floor at or before `at` (a member added after the answer is left out: it was not a member when the answer
    /// was given, and every DELETE it made with no order stamp marked its bucket).
    pub(crate) fn absent_after_at(&self, at: i64) -> i64 {
        self.late
            .iter()
            // SEAM-03 INV-MD-38: members present at `at` stay in the (a) bound
            .filter(|m| m.added_ns <= at)
            .fold(self.absent_after_ns, |b, m| b.max(m.after_ns))
    }
}

/// S6.23 (b2): the [`Reconcile`] bound fields of a released node's start over the SEAM-03 owner's X bound `bound`
/// (CP-019 `md_absent_bound`, own node left out) and this node's renewal interval `renew_ms`: the (a) bound
/// ([`absent_after_ns`] over `bound.base`) and one [`LateBound`] per member added under the floor.
pub(crate) fn bound_of(
    bound: &nv_stx_metadata::records::node_md_capabilities::AbsentBound,
    renew_ms: u32,
) -> (i64, std::sync::Arc<[LateBound]>) {
    use nv_stx_object_io::pipeline::publication::tso_order_ns;
    let renew_ns = i64::from(renew_ms).saturating_mul(1_000_000);
    let late: Vec<LateBound> = bound
        .late
        .iter()
        .map(|m| LateBound {
            added_ns: tso_order_ns(m.added_tso),
            after_ns: m
                .capable_since
                .map_or(i64::MAX, |c| tso_order_ns(c).saturating_add(renew_ns)),
        })
        .collect();
    (absent_after_ns(&bound.base, renew_ms), late.into())
}

/// S6.23 (the SEAM-03 owner's md.cleared_at gate, ruling (c)): the order time above which an absent head is trusted
/// as "no DELETE ran": `all_capable_since` (the gate's latest `written_tso`, as an order time,
/// `nv_stx_object_io::pipeline::publication::tso_order_ns`) plus `renew_ms` in the same terms (ms × 10⁶: how stale a
/// member's cached gate may be, so from then on every member stamps an absent-key DELETE). A closed gate is `i64::MAX`
/// (nothing is trusted). Saturating.
pub(crate) fn absent_after_ns(
    gate: &nv_stx_metadata::records::node_md_capabilities::CapabilityGate,
    renew_ms: u32,
) -> i64 {
    if !gate.all_capable {
        return i64::MAX;
    }
    nv_stx_object_io::pipeline::publication::tso_order_ns(gate.since_tso)
        .saturating_add(i64::from(renew_ms).saturating_mul(1_000_000))
}

/// S6.27: the segments a start replay holds for carriers it did not publish: each carrier's own segment and the segment
/// of every record its `records` list names. With more than one pool a carrier's data records sit in segments on other
/// pools, and the reclaimer's hold is keyed by segment ID alone, so naming them all keeps an answered PUT's bytes from
/// the orphan sweep until a later start publishes it (review H1 of lane nv-stx on cd3564762). A v5 carrier (the body's
/// last record, q79) names its earlier records in `earlier`, and their segments are held the same way.
pub(crate) fn carrier_segments(
    metas: &[(ObjectMetaV1, DurabilityReceipt)],
) -> std::collections::HashSet<[u8; 16]> {
    metas
        .iter()
        .flat_map(|(m, r)| {
            core::iter::once(r.locator.segment_id)
                .chain(m.records.iter().map(|x| x.locator.segment_id))
                // q79 slice 2 (#2172 review MED): a v5 carrier's earlier records, which may sit on other pools
                .chain(m.earlier.iter().map(|x| x.locator.segment_id))
                // q79 C5: a v6 carrier's last link record (the rest of its chain is held by the namespace's
                // row-less hold, C0b, while the carrier is unpublished; serve's replay)
                .chain(m.chain.iter().map(|c| c.prev.locator.segment_id))
        })
        .collect()
}

/// S6.20 E5 (XO, review M2 raised to HIGH): whether the segments a start's replay read may join the replay floor.
///
/// A refused meta is an answered PUT the replay did not publish: no live namespace view or stand-in for this start,
/// a bucket that is not Active, another namespace's bucket, or (S6.23) a writer lock that refused its publication. Its
/// segments stay off the floor, so every later start
/// reads them again and publishes it once its stand-in or bucket is live: it is never settled behind the client's
/// back. A meta refused for good (another namespace's bucket) only costs that namespace's scan at each start.
///
/// S6.23 (XO design B): a HELD record (`Replayed::held`, `held_unresolved`, a superseded withdrawal awaiting its
/// FINAL) does not stop the floor: only its own segments stay off it ([`ReplayPort::held`], [`floor_segments`]).
pub(crate) fn floor_may_advance(n: &Replayed) -> bool {
    // S6.24 slice 1 (d): a kept versioned carrier is read again by every later start, as a refused one is
    n.refused == 0 && n.quarantined == 0 && n.kept_versioned == 0
}

/// S6.23 (XO design B, per-record holds): the segments of `scanned` a start settles onto the replay floor when its
/// replay held some records: every one but the held carriers' own (`held`), so a held record never pins the
/// namespace's floor and every later segment still settles and is reclaimed as usual.
pub(crate) fn floor_segments(
    scanned: &[[u8; 16]],
    held: &std::collections::HashSet<[u8; 16]>,
) -> Vec<[u8; 16]> {
    scanned
        .iter()
        .filter(|s| !held.contains(*s))
        .copied()
        .collect()
}

/// A 16-byte ID in lower-case hex, for the log.
fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// The IDs one replayed publication draws (its T1 audit event, outbox event and `gc.handoff` event).
pub(crate) type EventIds = (AuditEventId, OutboxEventId, OutboxEventId);

/// S6.23 restart replay: the buckets of answered PUTs this start's replay left unpublished for a later start (a refused
/// context: no live view or stand-in, a bucket not Active, an expired admission; a writer lock's refusal; or a
/// quarantined record, which a later start may publish). A cluster node's window rows keep each one listed for the life
/// of the process (`NodeWindows::hold_replayed`), so another node never serves a read of the bucket around such a
/// write, nor commits a DELETE, lock change or DeleteBucket there that the later start's publication would undo. Filled by the attempt that succeeded: each attempt starts empty.
///
/// S6.23 M6a (review HIGH-2): the second field says the replay kept a record CP-019's membership fence refused (this
/// node was released). Its bucket is NOT listed: the fence keeps it from ever publishing (until M6b reconciles it), so
/// the hold would protect nothing and only undo the release (another node's reads and DELETEs proceed, as the release
/// allowed); but the process does not rejoin, as a rejoin unfences the lease row and a later start would publish it.
///
/// S6.23 (XO design B, reconcile on return; replaces M6b-2's option R-a): the third field sums the FINAL record's
/// counts over the start's namespaces ([`Self::note_counts`]): the held acks (`late_published`, published by the second
/// pass after the rejoin), the superseded ones withdrawn, the answered PUTs whose marker it found `Abandoned` already
/// (`dropped`, true loss only) and the ones it could not order (`held_unresolved`).
#[derive(Default)]
pub(crate) struct LeftUnpublished(
    std::sync::Mutex<std::collections::BTreeSet<BucketId>>,
    std::sync::atomic::AtomicBool,
    std::sync::Mutex<FinalCounts>,
);

/// S6.23 (XO design B): the FINAL record's four counts (CP-019's, whose doc says how each ack is counted once).
pub(crate) use nv_stx_cp_019_tikv_metadata::membership_audit::FinalCounts;

impl LeftUnpublished {
    fn set(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<BucketId>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Notes `bucket`.
    pub(crate) fn note(&self, bucket: BucketId) {
        self.set().insert(bucket);
    }

    /// S6.23 M6a: notes a record the membership fence refused (kept, its bucket not listed).
    pub(crate) fn note_fenced(&self) {
        self.1.store(true, std::sync::atomic::Ordering::Release);
    }

    /// S6.23 M6a: whether a record the membership fence refused was kept (the start must not rejoin).
    pub(crate) fn fenced(&self) -> bool {
        self.1.load(std::sync::atomic::Ordering::Acquire)
    }

    fn counts_mut(&self) -> std::sync::MutexGuard<'_, FinalCounts> {
        self.2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// S6.23 (XO design B): adds one namespace's replay counts `n` to the FINAL's.
    pub(crate) fn note_counts(&self, n: &Replayed) {
        let mut c = self.counts_mut();
        c.late_published = c.late_published.saturating_add(n.held);
        c.superseded = c.superseded.saturating_add(n.reconciled_superseded);
        c.dropped = c.dropped.saturating_add(n.withdrawn);
        c.held_unresolved = c.held_unresolved.saturating_add(n.held_unresolved);
    }

    /// S6.23 (XO design B): the FINAL record's counts of this start.
    pub(crate) fn counts(&self) -> FinalCounts {
        *self.counts_mut()
    }

    /// Forgets every bucket, the fence mark and the counts (a new start attempt).
    pub(crate) fn clear(&self) {
        self.set().clear();
        self.1.store(false, std::sync::atomic::Ordering::Release);
        *self.counts_mut() = FinalCounts::default();
    }

    /// S6.29-P4a: the buckets noted, leaving them (a product start's lease decides its rejoin from them; its window,
    /// started after it, takes them).
    pub(crate) fn noted(&self) -> std::collections::BTreeSet<BucketId> {
        self.set().clone()
    }

    /// The buckets noted, leaving none.
    pub(crate) fn take(&self) -> std::collections::BTreeSet<BucketId> {
        std::mem::take(&mut *self.set())
    }
}

/// S6.23 slice D2-1 (Z′): the answered PUTs this process's start replay gave up on (quarantined), per key. A DELETE of
/// the key that commits withdraws them in its own transaction (their `Abandoned` markers), so a later start whose
/// replay would now succeed never publishes one over the DELETE. In memory: every start's replay quarantines the
/// same records again (their segments stay off the replay floor), even one a DELETE already withdrew, because the
/// intrinsic checks run before its marker read; the DELETE skips a commit whose marker exists.
///
/// S6.23 (review M4, the resurrection window): also every other answered PUT this process keeps unpublished for a
/// later start, so this node's own DELETE of the key is never undone by that start: one the start's replay left
/// (its context refused, or a writer lock refused its publication) and one a writer lock refused live after its answer
/// (`BenchAck::hold_lock_refused`). Not an UploadPart's (never a version). A DeleteBucket of a bucket holding one is
/// refused ([`Self::holds_bucket`]).
#[derive(Default)]
pub(crate) struct GivenUp(
    std::sync::Mutex<GivenUpMap>,
    std::sync::Mutex<GivenUpChunks>,
);

impl core::fmt::Debug for GivenUp {
    // SEAM-02 INV-DM-34: keys are customer data; only the number of keys noted is rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let keys = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("GivenUp").field("keys", &keys).finish()
    }
}

/// q79 C5: a given-up chained PUT's commit → its staging lease and chunk manifests, in chunk order. q79 C8b: a chained
/// part's → its lease, its one manifest and its part.
type GivenUpChunks = HashMap<
    CommitId,
    (
        nv_stx_types::id::StagingLeaseId,
        Vec<ManifestId>,
        Option<nv_stx_object_io::pipeline::gc_handoff::AnsweredPart>,
    ),
>;

/// (bucket, key bytes) → the key's given-up `(CommitId, generation, upload)`s, in the order noted; `upload` is a
/// given-up Complete's (q79 C8c), whose withdrawal wakes the upload's reclaim gate.
type GivenUpMap = std::collections::BTreeMap<
    ([u8; 16], Vec<u8>),
    Vec<(
        CommitId,
        InternalGenerationId,
        Option<nv_stx_types::id::UploadId>,
    )>,
>;

impl GivenUp {
    /// Notes `commit` (generation `generation`, of `upload` for a Complete) of (`bucket`, `key`) as given up; noting it
    /// again changes nothing.
    pub(crate) fn note(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
        commit: CommitId,
        generation: InternalGenerationId,
        upload: Option<nv_stx_types::id::UploadId>,
    ) {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let v = m
            .entry((*bucket.as_bytes(), key.as_bytes().to_vec()))
            .or_default();
        if !v.iter().any(|(c, _, _)| c == &commit) {
            v.push((commit, generation, upload));
        }
    }

    /// S6.23 (review M4): notes `job`, an answered PUT kept unpublished for a later start (a writer lock refused its
    /// publication, at the start's replay or live after its answer), for its key's DELETE; a chained body with its
    /// chunks (its lease and chunk manifests), so the withdrawal hands them to CP-017. An UploadPart's is not noted (a
    /// part is not a version: a key DELETE never withdraws it).
    pub(crate) fn note_kept(&self, job: &Job) {
        if job.part.is_some() {
            return;
        }
        self.note(
            job.put.bucket,
            &job.put.key,
            job.commit_id,
            job.put.generation,
            job.complete.as_ref().map(|c| c.upload_id),
        );
        if !job.chunks.is_empty()
            && let Some(r) = job.ready.receipts().first()
        {
            self.note_chunks(
                job.commit_id,
                r.staging_lease_id,
                job.chunks.iter().map(|c| c.manifest_id).collect(),
                None,
            );
        }
    }

    /// S4.3 C2 (R-S43C1-b): whether no answered write is noted (kept unpublished for a later start, not withdrawn).
    pub(crate) fn is_empty(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    /// S6.23 (review M4): whether any answered PUT of `bucket` is noted (kept unpublished, not withdrawn): the bucket
    /// holds an acknowledged object its DeleteBucket must not drop.
    pub(crate) fn holds_bucket(&self, bucket: BucketId) -> bool {
        let b = *bucket.as_bytes();
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .range((b, Vec::new())..)
            .next()
            .is_some_and(|((nb, _), _)| *nb == b)
    }

    /// q79 C5: notes the chunks of the given-up chained PUT `commit` (its lease and chunk manifests).
    pub(crate) fn note_chunks(
        &self,
        commit: CommitId,
        lease: nv_stx_types::id::StagingLeaseId,
        chunks: Vec<ManifestId>,
        part: Option<nv_stx_object_io::pipeline::gc_handoff::AnsweredPart>,
    ) {
        self.1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(commit, (lease, chunks, part));
    }

    /// q79 C5: the noted chunks of each of `commits` that has them (the DELETE's `withdraw_chunks`, before its event
    /// IDs are minted).
    pub(crate) fn chunks_of(
        &self,
        commits: &[(CommitId, InternalGenerationId)],
    ) -> Vec<(
        CommitId,
        nv_stx_types::id::StagingLeaseId,
        Vec<ManifestId>,
        Option<nv_stx_object_io::pipeline::gc_handoff::AnsweredPart>,
    )> {
        let m = self
            .1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        commits
            .iter()
            .filter_map(|(c, _)| m.get(c).map(|(l, ch, p)| (*c, *l, ch.clone(), *p)))
            .collect()
    }

    /// The given-up commits of (`bucket`, `key`), in the order noted.
    pub(crate) fn of(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Vec<(CommitId, InternalGenerationId)> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(*bucket.as_bytes(), key.as_bytes().to_vec()))
            .map(|v| v.iter().map(|(c, g, _)| (*c, *g)).collect())
            .unwrap_or_default()
    }

    /// q79 C8c: the upload of each of `list` (given-up commits of (`bucket`, `key`)), in order; `None` for a PUT's.
    pub(crate) fn uploads_of(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
        list: &[(CommitId, InternalGenerationId)],
    ) -> Vec<Option<nv_stx_types::id::UploadId>> {
        let m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let v = m.get(&(*bucket.as_bytes(), key.as_bytes().to_vec()));
        list.iter()
            .map(|(c, _)| {
                v.and_then(|v| v.iter().find(|(n, _, _)| n == c))
                    .and_then(|(_, _, u)| *u)
            })
            .collect()
    }

    /// Forgets `withdrawn` (a committed DELETE's list) of (`bucket`, `key`); a commit noted since stays.
    pub(crate) fn withdrawn(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
        withdrawn: &[(CommitId, InternalGenerationId)],
    ) {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let k = (*bucket.as_bytes(), key.as_bytes().to_vec());
        if let Some(v) = m.get_mut(&k) {
            v.retain(|(c, _, _)| !withdrawn.iter().any(|(w, _)| w == c));
            if v.is_empty() {
                m.remove(&k);
            }
        }
    }
}

/// q79 slice 3 option (a): whether `payload`, read back whole with its rebuilt receipt `r`, is the very record entry `e`
/// names, with the bytes the entry pins (nv-stx's SEAM-05 condition 3): the record ID and locator, the payload (its
/// stored bytes) as long as the receipt's stored length, and then by the entry's form
/// - CRC (OBJECT_META v7/v8, CHUNK_LINK v2): the entry's logical length is the receipt's, and its whole-payload CRC-32C
///   is both the rebuilt receipt's and that of the bytes handed back (so the check never rests on how a store built
///   its receipt). S6.21 T1: a compressed record (a compressed bucket's one-sync body) has fewer stored than logical
///   bytes; its CRC is over the stored bytes, as CP-014's lane issues it, and its logical length is the entry's;
/// - SHA-256 (v5/v6, CHUNK_LINK v1, still on pools; raw records only): the record's stored length is its logical one
///   and the payload's SHA-256 is the entry's, exactly as before.
fn entry_matches(e: &MetaEarlierRecord, r: &DurabilityReceipt, payload: &[u8]) -> bool {
    // SEAM-04 INV-PF-13: the whole stored record the entry names (a raw record's stored length is its logical one)
    let whole = *r.record_id.as_bytes() == e.record_id
        && r.locator == e.locator
        && u64::try_from(payload.len()).ok() == Some(r.stored_length);
    whole
        && match e.check {
            EntryCheck::Crc {
                logical_length,
                payload_crc32c,
            } => {
                r.logical_length == logical_length
                    && r.payload_crc32c == payload_crc32c
                    && nv_stx_format::crc32c::crc32c(payload) == payload_crc32c
            }
            EntryCheck::Sha256(d) => {
                r.stored_length == r.logical_length
                    && aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, payload).as_ref()
                        == d.as_slice()
            }
        }
}

/// q79 slice 4 (SEAM-05 ruling (a) of lane nv-stx on #2169, condition 3): `earlier`, an OBJECT_META v5/v7's earlier
/// records, each read back whole by `read` (its rebuilt receipt and payload) and checked against its entry
/// ([`entry_matches`]: the record and locator the entry names, the receipt's length, and the payload's CRC-32C and length
/// (v7) or SHA-256 (v5) equal to the entry's). The receipts, in object order, for the replay to publish with the
/// carrier's. A record that cannot be read or does not match refuses the whole body (`IO_INTEGRITY_FAILURE`), so a
/// carrier is never published over a short or wrong body.
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` for the first entry that cannot be read or does not match.
pub(crate) fn check_earlier(
    earlier: &[MetaEarlierRecord],
    mut read: impl FnMut(&MetaEarlierRecord) -> Result<(DurabilityReceipt, Vec<u8>), NvStxError>,
) -> Result<Vec<DurabilityReceipt>, NvStxError> {
    let mut out = Vec::with_capacity(earlier.len());
    for (k, e) in earlier.iter().enumerate() {
        let (r, payload) = read(e).map_err(|err| {
            tracing::error!(
                entry = k,
                segment = %hex16(&e.locator.segment_id),
                offset = e.locator.offset,
                code = %err.code(),
                "BENCH REPLAY: an earlier record a v5/v7 carrier lists could not be read; the carrier is held"
            );
            integrity()
        })?;
        // SEAM-04 INV-PF-13: only the very record the entry names, whole, with the bytes its entry pins (nv-stx
        // condition 3)
        if !entry_matches(e, &r, &payload) {
            tracing::error!(
                entry = k,
                segment = %hex16(&e.locator.segment_id),
                offset = e.locator.offset,
                crc_entry = !matches!(e.check, EntryCheck::Sha256(_)),
                "BENCH REPLAY: an earlier record a v5/v7 carrier lists does not match its entry (record, locator, \
                 length, CRC-32C or SHA-256); the carrier is held"
            );
            return Err(integrity());
        }
        out.push(r);
    }
    Ok(out)
}

/// q79 C5 (design note S6.19-q79-design-chunked, "Replay"): an OBJECT_META v6/v8 carrier's chain, walked backwards from
/// the carrier. The final chunk's earlier records (`earlier`, the v6/v8's list) are checked by `check`
/// ([`check_earlier`]); then each link record from `chain.prev` is read by `read_link` (its receipt, payload and
/// CHUNK_LINK value) and must be the very record its entry names ([`entry_matches`]: record, locator, length, and the
/// payload's CRC-32C (v8, link v2) or SHA-256 (v6, link v1)). Its CHUNK_LINK must decode, name
/// chunk index exactly one lower each step (ending at 0, with `prev` absent only there: `ChunkLink::step`), list the 15
/// earlier records of a full chunk (each checked by `check`), and the walk must cover exactly `chain.chunks` chunks.
/// Returns every record's receipt before the carrier, in object order, and the chunk identities in chunk order (the
/// last the v6's final chunk's).
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` for a record that cannot be read or does not match, a missing or malformed link, an index
/// gap, a wrong count, or IDs that do not decode: the carrier is held, never published short.
pub(crate) fn walk_chain(
    chain: &MetaChain,
    earlier: &[MetaEarlierRecord],
    mut read_link: impl FnMut(&MetaEarlierRecord) -> Result<LinkRead, NvStxError>,
    mut check: impl FnMut(&[MetaEarlierRecord]) -> Result<Vec<DurabilityReceipt>, NvStxError>,
) -> Result<(Vec<DurabilityReceipt>, Vec<ChunkIds>), NvStxError> {
    let held = |what: &'static str| {
        tracing::error!(
            what,
            "BENCH REPLAY: a v6 carrier's chain does not check; the carrier is held"
        );
        integrity()
    };
    let ids = |c: &[u8; 16], m: &[u8; 16]| -> Result<ChunkIds, NvStxError> {
        Ok(ChunkIds {
            commit_id: CommitId::from_bytes(*c).map_err(|_| held("chunk commit ID"))?,
            manifest_id: ManifestId::from_bytes(*m).map_err(|_| held("chunk manifest ID"))?,
        })
    };
    let chunks = usize::try_from(chain.chunks).map_err(|_| held("chunk count"))?;
    if chunks < 2 || earlier.len() >= CHUNK_RECORDS {
        return Err(held("chunk count or final chunk"));
    }
    let final_ids = ids(&chain.final_commit_id, &chain.final_manifest_id)?;
    let final_earlier = check(earlier)?;
    // chunk k's receipts (its 15 earlier records, then its link record) and IDs, k from chunks - 2 down to 0
    let mut walked: Vec<(Vec<DurabilityReceipt>, ChunkIds)> = Vec::with_capacity(chunks - 1);
    let mut next = Some(chain.prev.clone());
    for k in (0..chunks - 1).rev() {
        let entry = next.take().ok_or_else(|| held("missing prev"))?;
        let (r, payload, value) = read_link(&entry).map_err(|_| held("link record unreadable"))?;
        // SEAM-04 INV-PF-13: only the very record the entry names, whole, with the bytes its entry pins (nv-stx
        // condition 3)
        if !entry_matches(&entry, &r, &payload) {
            return Err(held("link record does not match its entry"));
        }
        let link = ChunkLink::decode(&value.ok_or_else(|| held("no CHUNK_LINK"))?)
            .map_err(|_| held("CHUNK_LINK malformed"))?;
        let want = u32::try_from(k).map_err(|_| held("chunk index"))?;
        next = link
            .step(want)
            .map_err(|_| held("CHUNK_LINK index gap"))?
            .cloned();
        if link.earlier.len() != CHUNK_RECORDS - 1 {
            return Err(held("a chunk that is not full"));
        }
        let mut receipts = check(&link.earlier)?;
        receipts.push(r);
        walked.push((receipts, ids(&link.commit_id, &link.manifest_id)?));
    }
    if next.is_some() {
        return Err(held("chain longer than its count"));
    }
    let mut receipts = Vec::with_capacity(chunks * CHUNK_RECORDS);
    let mut out_ids = Vec::with_capacity(chunks);
    for (r, i) in walked.into_iter().rev() {
        receipts.extend(r);
        out_ids.push(i);
    }
    receipts.extend(final_earlier);
    out_ids.push(final_ids);
    Ok((receipts, out_ids))
}

/// q79 C5: the records of one chunk (one inline page).
const CHUNK_RECORDS: usize = nv_stx_object_io::pipeline::engine::MAX_INLINE_RECORDS as usize;

/// S6.21 gap 3f(i) A (SEAM-05 owner conditions 2 and 3): the dedup rows of `job`, the replay of an all-miss dedup
/// carrier (`carrier`) whose OBJECT_META records fingerprint key version `kv`: every record of its body (its receipts, in
/// object order, the carrier's last) fresh, each with the fingerprint its own DEDUP_FINGERPRINT holds, read from its
/// verified header ([`ReplayPort::fingerprint`]).
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` (each with one ERROR line) for a record of a tenant, namespace or security domain other than
/// the replay's namespace and the carrier's bucket's (condition 3), a record with no DEDUP_FINGERPRINT or one that does
/// not decode (condition 2), or a build without CP-009; the read's error.
fn recovered_dedup_rows(
    port: &dyn ReplayPort,
    live: &RecoveryLive,
    job: &Job,
    carrier: &DurabilityReceipt,
    kv: u64,
) -> Result<nv_stx_object_io::pipeline::dedup::DedupRows, NvStxError> {
    use nv_stx_object_io::pipeline::dedup::{DedupRows, Fingerprint};
    let refused = |why: &'static str| {
        tracing::error!(
            namespace = %live.scope.namespace,
            commit_id = %hex16(job.commit_id.as_bytes()),
            why,
            "BENCH REPLAY: an all-miss dedup carrier's body cannot be indexed; never published"
        );
        integrity()
    };
    // SEAM-05 INV-IO-14: the carrier's bucket's security domain, as the minted context holds it (another namespace's
    // bucket was refused there)
    let domain = job
        .ctx
        .bucket()
        .map(|b| b.encryption.security_domain)
        .ok_or_else(|| refused("no bucket context"))?;
    let mut fresh = Vec::with_capacity(job.ready.receipts().len());
    for r in job.ready.receipts() {
        // SEAM-05 INV-IO-14: S6.21 gap 3f(i) A condition 3, every record is the replay's namespace's and the bucket's
        // security domain's, so its pins and index entries are written there only
        if r.tenant != live.scope.tenant
            || r.namespace != live.scope.namespace
            || r.security_domain != domain
        {
            return Err(refused("a record of another namespace or security domain"));
        }
        // SEAM-04 INV-PF-04: S6.21 gap 3f(i) A condition 2, the value is read from a header its prefix CRC verified
        let value = port
            .fingerprint(r, carrier)?
            .ok_or_else(|| refused("a record with no DEDUP_FINGERPRINT"))?;
        #[cfg(feature = "provider-cp-009")]
        let bytes = nv_stx_cp_009_dedup::fingerprint_of_tlv_value(&value)
            .ok_or_else(|| refused("a DEDUP_FINGERPRINT that does not decode"))?;
        #[cfg(not(feature = "provider-cp-009"))]
        let bytes: [u8; 32] = {
            let _ = value;
            return Err(refused("no CP-009 in this build"));
        };
        let fp = Fingerprint::new(bytes, kv).map_err(|_| refused("key version 0"))?;
        fresh.push((r.record_id, fp));
    }
    Ok(DedupRows {
        reused: Vec::new(),
        fresh,
    })
}

fn integrity() -> NvStxError {
    NvStxError::builder(io::IO_INTEGRITY_FAILURE).build()
}

/// The decoded identities of one meta.
struct Named {
    bucket: BucketId,
    key: ObjectKey,
    generation: InternalGenerationId,
    commit_id: CommitId,
    manifest_id: ManifestId,
    principal: PrincipalContext,
}

/// The kernel's recovery context for carrier `m` (named `n`) under `live` (SEAM-02 INV-DM-09: from the live view; a
/// bucket the namespace does not own is refused there, concealed). `Err(None)`: the request ID does not decode (the
/// record's own fault); `Err(Some(e))`: the kernel refused the context.
fn carrier_context(
    live: &RecoveryLive,
    m: &ObjectMetaV1,
    n: &Named,
    deadline: &dyn Fn() -> Deadline,
) -> Result<std::sync::Arc<RequestContext>, Option<nv_stx_types::DomainError>> {
    // SEAM-18 INV-TEL-45: a v2 meta carries the PUT's own RequestId; a v1 meta keeps the pre-E3 stand-in
    let request_id =
        RequestId::from_bytes(m.audit.map_or(m.commit_id, |a| a.request_id)).map_err(|_| None)?;
    mint_recovery_context(
        live,
        &live.local,
        live.scope,
        n.bucket,
        n.key.clone(),
        n.principal,
        request_id,
        deadline(),
    )
    .map_err(Some)
}

fn named(m: &ObjectMetaV1) -> Result<Named, NvStxError> {
    let bad = |_| integrity();
    Ok(Named {
        bucket: BucketId::from_bytes(m.bucket).map_err(bad)?,
        key: ObjectKey::from_wire_bytes(&m.key).map_err(bad)?,
        generation: InternalGenerationId::from_bytes(m.generation).map_err(bad)?,
        commit_id: CommitId::from_bytes(m.commit_id).map_err(bad)?,
        manifest_id: ManifestId::from_bytes(m.manifest_id).map_err(bad)?,
        principal: PrincipalContext::from_cbe_slice(&m.principal).map_err(bad)?,
    })
}

/// S6.23 slice D2-1 (and review M4): notes answered PUT `m`, carried by `receipt`, which this start's replay leaves
/// unpublished, for its key's DELETE to withdraw ([`GivenUp`]); a meta whose IDs do not decode names no key and is not
/// noted.
fn give_up_meta(port: &dyn ReplayPort, m: &ObjectMetaV1, receipt: &DurabilityReceipt) {
    let Ok(n) = named(m) else {
        return;
    };
    // q79 C8c: a given-up Complete's upload, so the DELETE's withdrawal wakes its reclaim gate
    let upload = m
        .complete
        .as_ref()
        .and_then(|c| nv_stx_types::id::UploadId::from_bytes(c.upload_id).ok());
    port.given_up(n.bucket, &n.key, n.commit_id, n.generation, upload);
    // q79 C5: a chained PUT's withdrawal hands its chunks to CP-017 (C3b condition 2)
    if m.chain.is_some() {
        port.given_up_chain(m, receipt);
    }
}

/// Replays one namespace's `metas` (each with its carrier's rebuilt receipt) under `live`, oldest answer first per key.
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` for a meta that does not decode, or an unpublished 2-sync meta (not replayed); the
/// metadata store's errors; a refused publication whose marker does not say it committed; a conflict that `wait` stops
/// waiting out.
pub(crate) fn replay_namespace(
    port: &dyn ReplayPort,
    live: &RecoveryLive,
    metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    deadline: &dyn Fn() -> Deadline,
    ids: &mut dyn FnMut() -> Result<EventIds, NvStxError>,
    wait: &mut dyn FnMut(u32) -> bool,
) -> Result<Replayed, NvStxError> {
    replay_namespace_quarantining(
        port,
        live,
        metas,
        deadline,
        ids,
        wait,
        &Quarantine::new(),
        &[],
    )
    .map_err(|f| f.error)
}

/// Whether a scan stop's `code` refuses the record's own bytes (the record-intrinsic allow-list): a field rule the
/// reader cannot accept, a record or header of another owner, an unlocatable length. A scan failure with any other code
/// (an I/O error) names no record.
pub(crate) fn intrinsic_scan_stop(code: nv_stx_errors::ErrorCode) -> bool {
    use nv_stx_errors::pf;
    code == pf::PF_FORMAT_UNSUPPORTED
        || code == pf::PF_OWNERSHIP_MISMATCH
        || code == pf::PF_LENGTH_OVERFLOW
}

/// Where a record sits on its pool: its segment and offset (a [`DurabilityReceipt`] locator's, or a scan stop's).
pub(crate) type RecordAt = ([u8; 16], u64);

/// A failed start replay; `record` names the one record it failed on only when the failure is intrinsic to that record
/// (an allow-list, XO HIGH on 35393c40c): the scan or the codec refused its own bytes ([`intrinsic_scan_stop`]), its
/// OBJECT_META does not decode or validate, or its publication found its generation already committed for its key
/// (`IO_GENERATION_EXISTS`). Every other failure (the metadata store, a guard of the namespace, an ID draw, a deadline)
/// names no record: it keeps the backoff and never quarantines anything.
#[derive(Debug)]
pub(crate) struct ReplayFailure {
    pub(crate) error: NvStxError,
    pub(crate) record: Option<RecordAt>,
}

impl From<NvStxError> for ReplayFailure {
    fn from(error: NvStxError) -> Self {
        Self {
            error,
            record: None,
        }
    }
}

fn record_at(receipt: &DurabilityReceipt) -> RecordAt {
    (receipt.locator.segment_id, receipt.locator.offset)
}

/// [`replay_namespace`], except that a meta whose carrier is in `quarantine` (refused permanently on consecutive start
/// attempts, [`super::bench_ack::replay_until_done`]) is never replayed: it is counted in [`Replayed::quarantined`]
/// and logged at ERROR, its bytes stay on the pool, and the replay goes on with the next meta. Once the metas are
/// settled, every such quarantine and every one of `scan_quarantined` (the scan's) is audited
/// (`io.replay.record_quarantined`, one event each per attempt; readers dedup on segment and offset).
///
/// # Errors
/// As [`replay_namespace`]; [`ReplayFailure::record`] names the meta's carrier when the failure is its own and
/// permanent. A failed audit write fails the attempt, naming no record.
#[allow(
    clippy::too_many_arguments,
    reason = "the replay's inputs, one each, and the two quarantine sets"
)]
pub(crate) fn replay_namespace_quarantining(
    port: &dyn ReplayPort,
    live: &RecoveryLive,
    mut metas: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    deadline: &dyn Fn() -> Deadline,
    ids: &mut dyn FnMut() -> Result<EventIds, NvStxError>,
    wait: &mut dyn FnMut(u32) -> bool,
    quarantine: &Quarantine,
    scan_quarantined: &[QuarantineAudit],
) -> Result<Replayed, ReplayFailure> {
    // R2: per key in answer order, so the newest answered write ends current whatever the scan order
    metas.sort_by(|(a, _), (b, _)| {
        (a.bucket, &a.key, a.committed_at_ns).cmp(&(b.bucket, &b.key, b.committed_at_ns))
    });
    let mut out = Replayed::default();
    let scope_ctx = scope_context(live, &metas, deadline);
    let mut audits: Vec<QuarantineAudit> = scan_quarantined.to_vec();
    // the crashed process's locks are settled first (XO, 9 November 2026, after the #94 lockwait run): a read or a
    // publication that meets one afterwards still waits it out or takes the per-object step (fail closed unchanged)
    let settle_started = std::time::Instant::now();
    match port.settle_locks(&live.scope) {
        Ok(s) => tracing::warn!(
            namespace = %live.scope.namespace,
            passes = s.passes,
            before = s.before,
            left = s.left,
            settle_ms = settle_started.elapsed().as_millis(),
            "BENCH REPLAY: locks settled before the classification"
        ),
        Err(e) => tracing::warn!(
            namespace = %live.scope.namespace,
            code = %e.code(),
            "BENCH REPLAY: no lock settle before the classification"
        ),
    }
    let classify_started = std::time::Instant::now();
    let fast = classify(port, live, &metas);
    let classify_ms = classify_started.elapsed().as_millis();
    let slow_started = std::time::Instant::now();
    let mut slow = 0u64;
    // S6.25 (P): a namespace whose carriers are all current takes no context on the fast path; its feeds learn it
    // once, through the first current carrier's (any context of the namespace queues all its partitions)
    let mut fed = false;
    // S6.24 slice 3 (XO ruling (B)): the keys of versioned buckets whose older record a writer lock refused in this pass;
    // their later records are held behind it (records sort by key, then answer), never published over it
    let mut held_keys: std::collections::HashSet<(BucketId, Vec<u8>)> =
        std::collections::HashSet::new();
    for ((m, receipt), current) in metas.into_iter().zip(fast) {
        if current {
            out.current = out.current.saturating_add(1);
            out.fast = out.fast.saturating_add(1);
            port.resolved(&m.commit_id);
            if !fed && let Ok(n) = named(&m) {
                match carrier_context(live, &m, &n, deadline) {
                    Ok(ctx) => {
                        port.seen(&ctx, n.bucket, &n.key);
                        fed = true;
                    }
                    // the next current carrier tries; a namespace none can serve waits for its next commit (F)
                    Err(_) => tracing::warn!(
                        namespace = %live.scope.namespace,
                        "BENCH REPLAY: no context for a current carrier; its feeds are not told of the namespace by it"
                    ),
                }
            }
            continue;
        }
        slow = slow.saturating_add(1);
        let at = record_at(&receipt);
        if let Some(reason) = quarantine.get(&at) {
            // XO follow-up to review M3: refused permanently on consecutive start attempts; never published, bytes kept
            tracing::error!(
                namespace = %live.scope.namespace,
                segment = %hex16(&at.0),
                offset = at.1,
                bucket = %hex16(&m.bucket),
                generation = %hex16(&m.generation),
                commit_id = %hex16(&m.commit_id),
                "BENCH REPLAY: quarantined: an answered PUT's record was refused permanently on consecutive start \
                 attempts; never published, its bytes kept, the replay goes on (reported at every start)"
            );
            out.quarantined = out.quarantined.saturating_add(1);
            // S6.23 (review MED-2, raised to HIGH: never a loss window): quarantine lives in memory, and a later start
            // may publish the record, so its bucket stays held in this node's window rows like any answered PUT left
            // unpublished: no other node serves an older version or commits a DELETE there that the later
            // publication would undo. Its bucket ID alone, so a meta whose key or principal does not decode holds too
            if let Ok(bucket) = BucketId::from_bytes(m.bucket) {
                port.left_unpublished(bucket);
            }
            if m.complete.is_some() {
                hold_quarantined(port, live, &m, deadline);
            }
            // S6.23 slice D2-1: a later DELETE of its key withdraws it (a meta whose IDs do not decode names no key)
            give_up_meta(port, &m, &receipt);
            audits.push(QuarantineAudit {
                at,
                len: u64::from(receipt.locator.span_len),
                reason: *reason,
                named: named(&m)
                    .ok()
                    .map(|n| (n.bucket, n.commit_id, n.generation)),
            });
            continue;
        }
        // a conflict (the lock of a publication the crash cut short, #1503 crash test of 8 November 2026) is waited
        // out: the object's whole step is taken again (R3: idempotent), never skipped; every other error fails closed
        let mut attempt = 0u32;
        loop {
            let intrinsic = std::cell::Cell::new(false);
            match replay_one(
                port,
                live,
                m.clone(),
                receipt.clone(),
                deadline,
                ids,
                &mut out,
                &intrinsic,
                &mut held_keys,
            ) {
                Ok(()) => break,
                Err(e) if is_conflict(&e) && wait(attempt) => {
                    attempt = attempt.saturating_add(1);
                    tracing::warn!(
                        namespace = %live.scope.namespace,
                        attempt,
                        code = %e.code(),
                        "BENCH REPLAY: a conflict (a crashed publication's lock); the object is taken again"
                    );
                }
                Err(e) => {
                    return Err(ReplayFailure {
                        error: e,
                        record: intrinsic.get().then_some(at),
                    });
                }
            }
        }
    }
    tracing::warn!(
        namespace = %live.scope.namespace,
        classify_ms,
        fast = out.fast,
        slow,
        slow_ms = slow_started.elapsed().as_millis(),
        "BENCH REPLAY: replay timings"
    );
    audit_quarantines(port, &live.scope, scope_ctx.as_deref(), &audits, ids)?;
    Ok(out)
}

/// q87 MP2b (design v2 H3): the upload hold of a quarantined Complete `m`, under the kernel's context from the live view
/// (as [`replay_one`] mints it). Never fails the start: the Complete is not published either way, and a refused hold is
/// logged at ERROR (an Abort may then close the upload, the loss already named by the quarantine line).
fn hold_quarantined(
    port: &dyn ReplayPort,
    live: &RecoveryLive,
    m: &ObjectMetaV1,
    deadline: &dyn Fn() -> Deadline,
) {
    let held = named(m).and_then(|n| {
        let ctx = mint_recovery_context(
            live,
            &live.local,
            live.scope,
            n.bucket,
            n.key,
            n.principal,
            RequestId::from_bytes(m.audit.map_or(m.commit_id, |a| a.request_id))
                .map_err(|_| integrity())?,
            deadline(),
        )
        .map_err(|_| NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build())?;
        port.hold(&ctx, m)
    });
    match held {
        Ok(()) => tracing::error!(
            namespace = %live.scope.namespace,
            bucket = %hex16(&m.bucket),
            commit_id = %hex16(&m.commit_id),
            "BENCH REPLAY: a quarantined answered Complete holds its upload (an Abort answers NoSuchUpload, no part is \
             reclaimed)"
        ),
        Err(e) => tracing::error!(
            namespace = %live.scope.namespace,
            bucket = %hex16(&m.bucket),
            commit_id = %hex16(&m.commit_id),
            code = %e.code(),
            "BENCH REPLAY: a quarantined answered Complete could not hold its upload"
        ),
    }
}

/// The most metas one batched head read classifies (one snapshot timestamp each).
pub(crate) const FAST_CHUNK: usize = 4096;

/// The fast classification (XO, 9 November 2026): `true` for a meta whose head, read in one batch at one snapshot
/// timestamp, is exactly its own generation, of a bucket the namespace owns under a live namespace view; such a meta is
/// Current and needs no context, marker or publication. Anything else (a read error, an answer of the wrong length,
/// no head, another generation, a meta that does not decode, a bucket the namespace does not own) is `false`: the meta
/// takes the per-object step ([`replay_one`]), which decides it in full. Never Current on a doubt.
fn classify(
    port: &dyn ReplayPort,
    live: &RecoveryLive,
    metas: &[(ObjectMetaV1, DurabilityReceipt)],
) -> Vec<bool> {
    let mut out = vec![false; metas.len()];
    if live.namespace.is_none() {
        return out;
    }
    for (c, chunk) in metas.chunks(FAST_CHUNK).enumerate() {
        let mut at = Vec::with_capacity(chunk.len());
        let mut keys = Vec::with_capacity(chunk.len());
        for (i, (m, _)) in chunk.iter().enumerate() {
            let Ok(n) = named(m) else { continue };
            // q87 MP1: a part's meta is settled by its marker, never by a head (the per-object step)
            // q87 MP2b: so is a Complete's (it publishes by order over its pinned root, its marker deciding)
            if m.part.is_some() || m.complete.is_some() || !live.buckets.contains_key(&n.bucket) {
                continue;
            }
            at.push(c * FAST_CHUNK + i);
            keys.push((n.bucket, n.key));
        }
        if keys.is_empty() {
            continue;
        }
        match port.current_generations(&live.scope, &keys) {
            Ok(gens) if gens.len() == keys.len() => {
                for (i, g) in at.into_iter().zip(gens) {
                    out[i] = g == Some(metas[i].0.generation);
                }
            }
            Ok(gens) => tracing::warn!(
                namespace = %live.scope.namespace,
                asked = keys.len(),
                answered = gens.len(),
                "BENCH REPLAY: a batched head read answered the wrong count; its metas take the per-object step"
            ),
            Err(e) => tracing::warn!(
                namespace = %live.scope.namespace,
                code = %e.code(),
                "BENCH REPLAY: a batched head read failed; its metas take the per-object step"
            ),
        }
    }
    out
}

/// One meta's replay step: its context, the head, the marker and (when absent) the publication; counted in `out`.
/// `intrinsic` is set when a failure is the record's own (the quarantine allow-list).
#[allow(
    clippy::too_many_arguments,
    reason = "the step's inputs, one each, and the allow-list flag"
)]
fn replay_one(
    port: &dyn ReplayPort,
    live: &RecoveryLive,
    m: ObjectMetaV1,
    receipt: DurabilityReceipt,
    deadline: &dyn Fn() -> Deadline,
    ids: &mut dyn FnMut() -> Result<EventIds, NvStxError>,
    out: &mut Replayed,
    intrinsic: &std::cell::Cell<bool>,
    held_keys: &mut std::collections::HashSet<(BucketId, Vec<u8>)>,
) -> Result<(), NvStxError> {
    // XO HIGH (M1 on 35393c40c): only a refusal of this record's own content, or a generation conflict proven for its
    // key, marks the failure the record's; every other failure (the store, a guard, an ID draw) is never its own
    let own = |e: NvStxError| {
        intrinsic.set(true);
        e
    };
    let n = named(&m).map_err(own)?;
    // S6.21 gap 3e (SEAM-05 owner condition 4): a conditional carrier is published only under the guard its condition
    // names. This binary writes `ExpectAbsent` only; an `ExpectEtag` carrier has no guard here, so it is the record's
    // own refusal (kept, quarantined on consecutive starts), never published without its condition
    let conditional = match &m.condition {
        None => false,
        Some(nv_stx_format::object_meta::MetaCondition::ExpectAbsent) => true,
        Some(nv_stx_format::object_meta::MetaCondition::ExpectEtag(_)) => {
            tracing::error!(
                namespace = %live.scope.namespace,
                commit_id = %hex16(&m.commit_id),
                "BENCH REPLAY: a carrier records an If-Match condition this binary cannot guard; never published"
            );
            return Err(own(integrity()));
        }
    };
    // SEAM-02 INV-DM-09: the context is the kernel's, from the live view; a bucket the namespace does not own
    // is refused there (concealed) and the meta is never published
    let ctx = match mint_recovery_context(
        live,
        &live.local,
        live.scope,
        n.bucket,
        n.key.clone(),
        n.principal,
        // SEAM-18 INV-TEL-45: a v2 meta carries the PUT's own RequestId; a v1 meta keeps the pre-E3 stand-in
        RequestId::from_bytes(m.audit.map_or(m.commit_id, |a| a.request_id))
            .map_err(|_| own(integrity()))?,
        deadline(),
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(
                namespace = %live.scope.namespace,
                error = ?e,
                "BENCH REPLAY: a meta's context was refused (another namespace's bucket, or no live view); never published"
            );
            out.refused = out.refused.saturating_add(1);
            // S6.23: a later start replays it (its segments stay off the floor); until then its bucket stays held
            port.left_unpublished(n.bucket);
            // SEAM-05 INV-IO-44: S6.23 (review M4), the refusal may clear in this process (a view going live, an
            // admission renewed), so this node's own DELETE of the key withdraws it with the DELETE; a part is never
            // a version, so no key DELETE withdraws it
            if m.part.is_none() {
                give_up_meta(port, &m, &receipt);
            }
            return Ok(());
        }
    };
    // S6.25 (P): the namespace's feeds learn it here, whatever the decision below (current, superseded or settled
    // carriers, and an UploadPart's meta, may all have events the crash left undelivered); the feeds read from their
    // own cursors, so learning it twice delivers nothing twice
    port.seen(&ctx, n.bucket, &n.key);
    // q87 MP1: an UploadPart's meta (v3) is never a version: no head decides it, its marker does (below), and its
    // publication is the order-ruled part commit (a part whose upload closed meanwhile is an orphan, never visible)
    let part = match &m.part {
        None => None,
        Some(p) => Some(super::bench_ack::JobPart {
            upload_id: nv_stx_types::id::UploadId::from_bytes(p.upload_id)
                .map_err(|_| own(integrity()))?,
            part_number: u16::try_from(p.part_number).map_err(|_| own(integrity()))?,
            checksum_alg: p.checksum_alg,
            checksum: (!p.checksum.is_empty()).then(|| p.checksum.clone()),
        }),
    };
    // S6.23 (XO ruling on Q4): whether the key has no current version (absent, or emptied by a DELETE)
    let mut no_current = false;
    let decision = if part.is_some() || m.complete.is_some() {
        Decision::Publish
    } else {
        let head = port
            .head(&ctx, n.bucket, &n.key)
            .map_err(|e| step_failed("head", e))?;
        no_current = head.is_none();
        decide(m.generation, m.committed_at_ns, head)
    };
    // S6.23 (XO design B, reconcile on return): a release-era carrier (answered before this node's release) of a
    // version (never a part or a Complete) is published only under the strict guard, at this start and every later one
    let reconcile = port.reconcile();
    let release_era =
        reconcile.release_era(m.committed_at_ns) && part.is_none() && m.complete.is_none();
    // a release-era carrier the head read calls superseded, in a reconciling pass, takes the publication step: its
    // marker decides whether it was settled, and G3 in the publication (before CP-019's fence) answers Superseded, so
    // it is withdrawn there, not left
    let superseded_by_head = decision == Decision::Superseded;
    let decision = if superseded_by_head && reconcile.withdraw && release_era {
        Decision::Publish
    } else {
        decision
    };
    // SEAM-05 INV-IO-44: S6.24 slice 1 (d), a carrier of a versioned bucket is never called Superseded: under S3
    // versioning a newer head does not end an acked version. Its marker is read first (the Publish arm): Committed is
    // settled (never resurrected, a DELETE of that version included), Absent under a newer head is kept with an alarm
    // (fail closed; slice 2 publishes it noncurrent), Absent under an older or no head is published as before.
    // Unversioned carriers are unchanged
    let newer_head = decision == Decision::Superseded
        && part.is_none()
        && m.complete.is_none()
        && live.versioned.contains(&n.bucket);
    let decision = if newer_head {
        Decision::Publish
    } else {
        decision
    };
    // SEAM-05 INV-IO-07: S6.21 gap 3e, a conditional carrier was decided absent at its answer, so any head that is not
    // its own is decided by its marker, then by its guarded publication (`IfNoneMatchAnyOlderThan`): a current object
    // is the fence-hole alarm, a later DELETE's stamp supersedes it as an unconditional answer's
    let decision = if conditional && decision == Decision::Superseded {
        Decision::Publish
    } else {
        decision
    };
    match decision {
        Decision::Current => {
            out.current = out.current.saturating_add(1);
            port.resolved(&m.commit_id);
        }
        Decision::Superseded => {
            out.superseded = out.superseded.saturating_add(1);
            port.resolved(&m.commit_id);
        }
        Decision::Publish => {
            // S6.23 (XO design B): what a held record keeps (its own segments, its record ID for the WARN)
            let kept = (m.clone(), receipt.clone());
            // q79 slice 4: a v5 carrier (the body's last record) is replayed with the earlier records it lists, each
            // read back and checked against its entry before the replay (`ReplayPort::earlier`); a 2-sync meta never
            // q79 C5: a v6 carrier (a chained body's final record; its final chunk may be the carrier alone, with no
            // earlier record) is replayed with its whole chain, walked only once its marker reads Absent
            let v6 = !m.carrier_is_object && m.chain.is_some();
            let v5 = !m.carrier_is_object && !m.earlier.is_empty() && !v6;
            if !m.carrier_is_object && !v5 && !v6 && !newer_head {
                tracing::error!(
                    namespace = %live.scope.namespace,
                    "BENCH REPLAY: an unpublished 2-sync meta (not replayed by this arm)"
                );
                return Err(own(integrity()));
            }
            // q87 MP2b: a Complete's carrier is its pinned root page (`sha256` is the page's, `logical_length` the
            // assembled object's): the page is read back and must hash to the meta's digest before it is published
            let complete = match &m.complete {
                None => None,
                Some(c) => {
                    let root_page = port.carrier(&receipt).map_err(own)?;
                    // q143 = B: a Complete's carrier always records its page's digest; one without it is refused
                    if m.sha256
                        != Some(nv_stx_object_io::pipeline::multipart::page_sha256(
                            &root_page,
                        ))
                    {
                        return Err(own(integrity()));
                    }
                    Some(super::bench_ack::JobComplete {
                        upload_id: nv_stx_types::id::UploadId::from_bytes(c.upload_id)
                            .map_err(|_| own(integrity()))?,
                        root_page,
                        logical_length: m.logical_length,
                        // a replayed Complete: the replay ends before the reclaimer starts (`serve::hosted`)
                        pending: None,
                    })
                }
            };
            let carried = if complete.is_some() {
                receipt.logical_length
            } else {
                m.logical_length
            };
            // q79 (SEAM-05 condition of lane nv-stx on #2186): a v5 carrier's earlier records are read only once its
            // marker below reads Absent (an unsettled publication), so a start's cost never scales with the data already
            // published; until then its job carries the carrier's receipt alone, which only the marker read sees
            let pending_v5 = v5.then(|| (m.earlier.clone(), receipt.clone()));
            let pending_v6 = m
                .chain
                .clone()
                .filter(|_| v6)
                .map(|c| (c, m.earlier.clone(), receipt.clone()));
            let (ready, verdict) = if v5 || v6 {
                PutReady::recovered_records(
                    n.commit_id,
                    receipt.logical_length,
                    m.sha256,
                    vec![receipt],
                )
            } else {
                PutReady::recovered_records(n.commit_id, carried, m.sha256, vec![receipt])
            }
            .map_err(own)?;
            // SEAM-05 INV-IO-22: the publication's own tag-set rule (on a set it writes: a non-empty one), first,
            // so a carried set it would refuse is the record's own content, never a failure retried without end
            if !m.tags.is_empty() {
                nv_stx_metadata::records::object_tags::tag_set_rule(
                    m.tags.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
                )
                .map_err(|_| own(integrity()))?;
            }
            let (minted, outbox_event_id, handoff_event_id) = ids()?;
            // SEAM-18 INV-TEL-02: a v2 meta replays the T1 event drawn before its answer; only a v1 meta's is reminted
            let v1 = m.audit.is_none();
            // a carried ID that does not decode is the record's own content (the quarantine allow-list)
            let audit_event_id = m
                .audit
                .map_or(Ok(minted), |a| AuditEventId::from_bytes(a.audit_event_id))
                .map_err(|_| own(integrity()))?;
            let job = Job {
                ctx,
                put: PutRequest {
                    bucket: n.bucket,
                    key: n.key,
                    len: m.logical_length,
                    // S6.23 (XO design B, M1): a release-era carrier asks the strict guard (`settle_with` keeps it)
                    // S6.21 gap 3e: a conditional carrier asks its condition (`bench_ack::answered_guard`), first: it
                    // was answered on a single-holder node, never as a released node's held write
                    conditional: if conditional {
                        PutCondition::IfNoneMatchAny
                    } else if release_era {
                        PutCondition::HeadOrderedBefore {
                            at: m.committed_at_ns,
                            // S6.23 (b2): this carrier's own bound (members added under the floor after it left out)
                            absent_after: reconcile.absent_after_at(m.committed_at_ns),
                            mark_window: reconcile.mark_window_ns,
                        }
                    } else {
                        PutCondition::None
                    },
                    generation: n.generation,
                    metadata: PutMetadata {
                        content_type: m.content_type,
                        user_metadata: m.user_metadata,
                        // S4.6 (E3a): the acked tag set the meta carries (empty for v1), published as the live PUT
                        // would have published it
                        tags: m.tags,
                    },
                    expected_head: None,
                },
                verdict,
                ready,
                commit_id: n.commit_id,
                manifest_id: n.manifest_id,
                etag: m.etag,
                committed_at_ns: m.committed_at_ns,
                // S6.23 A2: a carrier's stamp may predate A2 (lifted), so its head is pre-TSO (fail-closed)
                tso_ordered: false,
                placement_generation: m.placement_generation,
                // SEAM-21 INV-ADM-09: (R6) set below, before a publication, from the bucket's limit
                // (`ReplayPort::quota`)
                quota: None,
                hold: None,
                audit_event_id,
                outbox_event_id,
                handoff_event_id,
                chunks: Vec::new(),
                staged_event_id: None,
                part,
                complete,
                // S6.24 slice 1: a carrier holds no disposition (slice 3); the replay decides by its bucket's state
                disposition: None,
            };
            // R3: the marker under this CommitId, read only, before any write
            match port.marker(&job).map_err(|e| step_failed("marker", e))? {
                // published, then removed since (a DELETE waited for it): settled, never published twice
                MarkerState::Committed => {
                    out.settled = out.settled.saturating_add(1);
                    port.resolved(&m.commit_id);
                }
                // S6.23 (XO design B): a release-era carrier a newer version supersedes, withdrawn by an earlier pass
                // of this reconcile (a crash before its FINAL): counted superseded again, never dropped, and kept off
                // the floor until the FINAL is written. (XO ruling on Q4) Likewise one a later DELETE's order stamp
                // superseded (its key has no current version: the head read cannot see the stamp, its withdrawal did)
                MarkerState::Abandoned
                    if (superseded_by_head || no_current) && reconcile.withdraw && release_era =>
                {
                    out.reconciled_superseded = out.reconciled_superseded.saturating_add(1);
                    port.resolved(&m.commit_id);
                    if reconcile.pending_final {
                        port.held(&kept.0, &kept.1);
                    }
                }
                MarkerState::Abandoned => {
                    tracing::error!(
                        namespace = %live.scope.namespace,
                        bucket = ?n.bucket,
                        generation = ?n.generation,
                        commit_id = %hex16(n.commit_id.as_bytes()),
                        // exec put also withdraws the mark of a PUT REFUSED after it was durable (its warn names the
                        // same commit_id): that one is not a loss
                        also = "or a PUT refused after its mark was durable (exec put's withdrawn warn)",
                        "BENCH REPLAY: an answered PUT's commit was withdrawn earlier (its marker is Abandoned: an older \
                         build's background arm, or a later DELETE of its key after the replay gave it up); it can \
                         never be published: a named loss unless that DELETE's WARN names its commit"
                    );
                    out.withdrawn = out.withdrawn.saturating_add(1);
                }
                // S6.24 slice 1 (d): absent under a newer head in a versioned bucket: kept, never dropped and never
                // published over the newer version (slice 2's noncurrent publication), its segments off the replay
                // floor and its bucket held, so every later start reads it again
                MarkerState::Absent if newer_head => {
                    tracing::error!(
                        code = %io::IO_INTEGRITY_FAILURE,
                        namespace = %live.scope.namespace,
                        bucket = ?n.bucket,
                        key = %super::bench_ack::redacted_key(job.put.key.as_bytes()),
                        generation = ?n.generation,
                        commit_id = %hex16(n.commit_id.as_bytes()),
                        committed_at_ns = m.committed_at_ns,
                        "S6.24 INTEGRITY ALARM: an answered PUT of a versioned bucket is unpublished under a newer \
                         version (marker absent); kept for a later start, never dropped, its segments off the replay \
                         floor"
                    );
                    out.kept_versioned = out.kept_versioned.saturating_add(1);
                    port.left_unpublished(n.bucket);
                }
                // a failure here leaves the marker absent: the start fails closed and the next one retries
                MarkerState::Absent => {
                    // q79 C5: a chained body is published with every record its chain names, chunked under the identities
                    // minted at its admit (a chunk already staged by an earlier attempt is resumed, never re-staged)
                    let job = match pending_v6 {
                        None => job,
                        Some((chain, earlier, carrier)) => {
                            let (mut receipts, chunks) =
                                port.chain(&chain, &earlier, &carrier).map_err(own)?;
                            receipts.push(carrier);
                            let (ready, verdict) = PutReady::recovered_records(
                                n.commit_id,
                                carried,
                                m.sha256,
                                receipts,
                            )
                            .map_err(own)?;
                            let (_, staged, _) = ids()?;
                            Job {
                                ready,
                                verdict,
                                chunks,
                                staged_event_id: Some(staged),
                                ..job
                            }
                        }
                    };
                    let job = match pending_v5 {
                        None => job,
                        Some((earlier, carrier)) => {
                            // nv-stx condition 3: a record unread or unmatched holds the carrier (the record's own:
                            // quarantined after consecutive starts, its segments kept), never an absent or short object
                            let mut receipts = port.earlier(&earlier, &carrier).map_err(own)?;
                            receipts.push(carrier);
                            let (ready, verdict) = PutReady::recovered_records(
                                n.commit_id,
                                carried,
                                m.sha256,
                                receipts,
                            )
                            .map_err(own)?;
                            Job {
                                ready,
                                verdict,
                                ..job
                            }
                        }
                    };
                    // SEAM-05 INV-IO-13: S6.21 gap 3f(i) A, an all-miss dedup carrier is published with its body's
                    // fresh rows (each record's fingerprint read from its CRC-verified header under the carrier's key
                    // version), so its directory entries are fingerprinted and self-pinned and its index is written
                    // only after the commit (`bench_ack::settle_held`); a record of another namespace or security
                    // domain, or a fingerprint absent or malformed, holds the carrier (the record's own), never
                    // published or indexed (conditions 2 and 3)
                    let job = match m.dedup_key_version {
                        None => job,
                        Some(kv) => {
                            let rows =
                                recovered_dedup_rows(port, live, &job, &kept.1, kv).map_err(own)?;
                            let ready = job.ready.with_recovered_dedup(rows).map_err(own)?;
                            Job { ready, ..job }
                        }
                    };
                    // SEAM-21 INV-ADM-09: (R6) the answered PUT was admitted in process; its replay commits it as
                    // AdmittedLocal on a limited bucket (never refused), so its bytes count once
                    let job = Job {
                        quota: port.quota(&job).map_err(|e| step_failed("quota", e))?,
                        ..job
                    };
                    // SEAM-05 INV-IO-45: S6.24 slice 3 (XO ruling (B)), a versioned key's older record a writer lock
                    // refused in this pass holds its later ones: left unpublished as it is (marker absent, segments off
                    // the floor), so a later start publishes them in answer order and none overtakes it
                    let key_of = (job.put.bucket, job.put.key.as_bytes().to_vec());
                    if live.versioned.contains(&job.put.bucket) && held_keys.contains(&key_of) {
                        tracing::warn!(
                            namespace = %live.scope.namespace,
                            bucket = ?job.put.bucket,
                            commit_id = %hex16(job.commit_id.as_bytes()),
                            "BENCH REPLAY: an answered PUT of a versioned bucket is held behind an older version of its \
                             key a writer lock refused in this pass; left unpublished (marker absent), a later start \
                             publishes both in answer order"
                        );
                        out.refused = out.refused.saturating_add(1);
                        port.left_unpublished(job.put.bucket);
                        port.kept(&job);
                        return Ok(());
                    }
                    match port.publish(&job) {
                        Ok(super::bench_ack::Published::Committed) => {}
                        // S6.23 (XO design B): G3 found a newer version, or a later DELETE's order stamp, current: a
                        // release-era carrier of a reconciling pass is withdrawn (its marker decides it for good and
                        // an answered chained body's chunks retire), counted superseded in the FINAL; a failed
                        // withdrawal keeps M6a's stop (record kept, no rejoin: fail closed). Any other start writes
                        // nothing, as for the head read's Superseded (and never counts it published)
                        Ok(super::bench_ack::Published::Superseded) => {
                            if reconcile.withdraw && release_era {
                                withdraw_superseded(port, live, &job, &kept, &reconcile, out);
                            } else {
                                out.superseded = out.superseded.saturating_add(1);
                                // SEAM-05 INV-IO-45: S6.23 MAJOR-B (#2997 review M1), a superseded carrier is
                                // resolved here as on the withdrawal's success path, so a carrier held by an earlier
                                // pass opens its key's held gate (never left 503 until a restart)
                                port.resolved(&kept.0.commit_id);
                            }
                            return Ok(());
                        }
                        // S6.23 (XO design B): an emptied head with no DELETE order stamp (an older binary's DELETE):
                        // never published over it, never dropped; its record kept, its own segments off the floor
                        // SEAM-05 INV-IO-07: S6.21 gap 3e (owner condition 3), a conditional carrier whose key holds a
                        // current object version it was not decided against: never published (nothing was written,
                        // the marker stays absent), the fence-hole alarm and its count; left unpublished (its segments
                        // off the floor) and given up to its key's DELETE on this node, as a lock-refused carrier is
                        Ok(super::bench_ack::Published::ConditionRefused) => {
                            super::bench_ack::condition_refused_alarm(&job, "replay");
                            out.condition_refused = out.condition_refused.saturating_add(1);
                            out.refused = out.refused.saturating_add(1);
                            port.left_unpublished(job.put.bucket);
                            port.kept(&job);
                            return Ok(());
                        }
                        Ok(super::bench_ack::Published::Unordered) => {
                            tracing::warn!(
                                namespace = %live.scope.namespace,
                                record_id = %hex16(kept.1.record_id.as_bytes()),
                                "BENCH REPLAY: a released node's answered PUT meets its key emptied by a DELETE with \
                                 no order stamp; held unpublished (record kept, never dropped), counted held_unresolved"
                            );
                            out.held_unresolved = out.held_unresolved.saturating_add(1);
                            port.held(&kept.0, &kept.1);
                            port.held_key(&job.ctx, &kept.0, &kept.1);
                            return Ok(());
                        }
                        // SEAM-05 INV-IO-21: S6.23, a writer lock refused it over an absent marker: nothing was
                        // written and the marker stays absent, so it is left for a later start (counted refused: its
                        // segments stay off the replay floor and held from the sweep), never counted as published
                        // S6.23 (XO design B, replacing M6b-2's option R-a): CP-019's membership fence refused it (this
                        // node was released): HELD, never withdrawn. Nothing was written, its record is kept with only
                        // its own segments off the floor, its bucket NOT listed (the fence keeps it unpublished, and
                        // the release let the others go on), and the start may rejoin: the second pass after the rejoin
                        // publishes it (or the next start, after a crash), counted `late_published` in the FINAL
                        Err(e) if super::bench_ack::member_fenced(&e) => {
                            tracing::info!(
                                namespace = %live.scope.namespace,
                                record_id = %hex16(kept.1.record_id.as_bytes()),
                                "BENCH REPLAY: this node was released; an answered PUT it still holds is held for its \
                                 publication after the rejoin (record kept)"
                            );
                            out.held = out.held.saturating_add(1);
                            port.held(&kept.0, &kept.1);
                            port.held_key(&job.ctx, &kept.0, &kept.1);
                            return Ok(());
                        }
                        Err(e) if super::bench_ack::writer_lock_refusal(&e) => {
                            tracing::error!(
                                namespace = %live.scope.namespace,
                                bucket = ?job.put.bucket,
                                commit_id = %hex16(job.commit_id.as_bytes()),
                                code = %e.code(),
                                "BENCH REPLAY: a writer lock refused an answered PUT's replayed publication; left \
                                 unpublished (marker absent), its segments off the replay floor; a later start replays it"
                            );
                            out.refused = out.refused.saturating_add(1);
                            port.left_unpublished(job.put.bucket);
                            // S6.23 (review M4): the lock holder's DELETE of the key on this node withdraws it with
                            // the DELETE, so a later start never publishes it over that DELETE
                            port.kept(&job);
                            // S6.24 slice 3: its key's later versions in this pass wait behind it
                            if live.versioned.contains(&job.put.bucket) {
                                held_keys.insert(key_of);
                            }
                            return Ok(());
                        }
                        Err(e) => {
                            let e = step_failed("publish", e);
                            // the generation already names a committed version of this key: proven for this record
                            return Err(if e.code() == io::IO_GENERATION_EXISTS {
                                own(e)
                            } else {
                                e
                            });
                        }
                    }
                    out.published = out.published.saturating_add(1);
                    port.resolved(&m.commit_id);
                    if v1 {
                        tracing::warn!(
                            namespace = %live.scope.namespace,
                            "BENCH REPLAY: a v1 OBJECT_META carries no audit IDs; its T1 event was reminted"
                        );
                        out.v1_audit_ids_reminted = out.v1_audit_ids_reminted.saturating_add(1);
                    }
                }
            }
        }
    }
    Ok(())
}

/// S6.23 (XO design B, reconcile on return): `job`, a release-era answered PUT a newer version or a later DELETE's order
/// stamp superseded in a reconciling pass, is withdrawn ([`ReplayPort::withdraw_superseded`]) and counted
/// `reconciled_superseded`. In the fenced first pass (its FINAL not written yet) its own segments stay off the floor
/// ([`ReplayPort::held`]), so a crash before the FINAL reads it again and counts it again as superseded, never as
/// dropped. In the second pass, after the rejoin, it is the in-window race: the FINAL already counted it
/// `late_published` (an OVER-count by this race, never an under-count), and a WARN names its record. A failed
/// withdrawal keeps M6a's stop: the record kept, counted refused, and the start does not rejoin (fail closed).
fn withdraw_superseded(
    port: &dyn ReplayPort,
    live: &RecoveryLive,
    job: &Job,
    kept: &(ObjectMetaV1, DurabilityReceipt),
    reconcile: &Reconcile,
    out: &mut Replayed,
) {
    let record_id = hex16(kept.1.record_id.as_bytes());
    match port.withdraw_superseded(job) {
        Ok(()) => {
            out.reconciled_superseded = out.reconciled_superseded.saturating_add(1);
            port.resolved(&kept.0.commit_id);
            if reconcile.pending_final {
                tracing::info!(
                    namespace = %live.scope.namespace,
                    record_id = %record_id,
                    "BENCH REPLAY: this node was released; an answered PUT it held was superseded (a newer version or a \
                     later DELETE) and is withdrawn (io.object.withdrawn by membership.reconcile), counted superseded"
                );
                port.held(&kept.0, &kept.1);
            } else {
                tracing::warn!(
                    namespace = %live.scope.namespace,
                    record_id = %record_id,
                    "BENCH REPLAY: a held answered PUT was superseded between the rejoin and its second-pass \
                     publication; withdrawn (its FINAL counted it late_published: an over-count by this race)"
                );
            }
        }
        Err(w) => {
            tracing::error!(
                namespace = %live.scope.namespace,
                record_id = %record_id,
                withdraw_code = %w.code(),
                "BENCH REPLAY: a released node's superseded answered PUT could not be withdrawn (marker absent, record \
                 kept off the replay floor, no rejoin; the next start retries)"
            );
            out.refused = out.refused.saturating_add(1);
            port.left_fenced();
        }
    }
}

/// The conflict classes a replay step waits out: the metadata store's (`MD_CONFLICT`) and the publication's own after
/// its bounded retries (`IO_PUBLISH_CONFLICT`).
pub(crate) fn is_conflict(e: &NvStxError) -> bool {
    e.code() == md::MD_CONFLICT || e.code() == io::IO_PUBLISH_CONFLICT
}

/// How long a start waits out conflicts before it fails closed: the crash test saw a crashed publication's lock clear
/// between 56 s and 2 min after the kill (#1503, 8 November 2026); a failed start is retried by the next one.
pub(crate) const CONFLICT_BUDGET: std::time::Duration = std::time::Duration::from_secs(300);

/// The replay's wait after its `attempt`-th conflict (from 0): sleeps 200 ms doubling to 1 s (a crashed publication's
/// lock clears at its TTL; a longer step only overshoots it), and answers `false` (fail closed) once `CONFLICT_BUDGET`
/// has passed since `started`.
pub(crate) fn conflict_wait(started: std::time::Instant) -> impl FnMut(u32) -> bool {
    move |attempt| {
        if started.elapsed() >= CONFLICT_BUDGET {
            return false;
        }
        let ms = 200u64.saturating_mul(1u64 << attempt.min(3)).min(1_000);
        std::thread::sleep(std::time::Duration::from_millis(ms));
        true
    }
}

/// The replay step an error left (instrumentation for the #1503 crash test's MD_CONFLICT, 8 November 2026).
fn step_failed(step: &'static str, e: NvStxError) -> NvStxError {
    tracing::warn!(step, code = %e.code(), "BENCH REPLAY: a replay step failed");
    e
}

/// The deadline of one replayed publication (a PUT's own bound).
pub(crate) fn deadline() -> Deadline {
    Deadline::after(
        std::time::Instant::now(),
        std::time::Duration::from_secs(30),
    )
}

/// S6.23 (XO design B; M6b-2's withdrawal, now of superseded writes only): the withdrawal of `job`
/// ([`ReplayPort::withdraw_superseded`]) over `meta`: object-io's
/// `withdraw_reconciled` (no head, version or versioning read) with the node's own system actor and action 112
/// `membership.reconcile` (never a DELETE's), its IDs kernel-minted here, an answered chained body's chunks handed to
/// CP-017 in the same transaction (a chained part's as its one manifest), a given-up Complete's upload woken; then the
/// T1 reserve step (`serve::withdraw_commit_as`). CP-019 admits the batch through the released node's membership fence
/// (its `fence_exemption`), and nothing else.
///
/// # Errors
/// `ERR_INTERNAL` on an entropy failure (never a substitute ID); the withdrawal's.
pub(crate) fn withdraw_reconciling<Md: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &Md,
    rt: &tokio::runtime::Handle,
    sealer: &super::audit_sealer::AuditSealer,
    job: &Job,
    resolving: bool,
) -> Result<(), NvStxError> {
    use nv_stx_cp_019_tikv_metadata::membership_audit::{
        ACTION_MEMBERSHIP_RECONCILE, RECONCILE_ACTOR,
    };
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_object_io::pipeline::delete::{WithdrawActor, WithdrawRequest};
    use nv_stx_object_io::pipeline::gc_handoff::{AnsweredChunks, AnsweredPart};
    use nv_stx_types::id::OutboxEventKind;
    let internal = || NvStxError::builder(err::ERR_INTERNAL).build();
    let withdraw = [(job.commit_id, job.put.generation)];
    let ids = super::serve::mint_withdrawal_ids(&[job.complete.as_ref().map(|c| c.upload_id)])
        .ok_or_else(internal)?;
    let part = job.part.as_ref().map(|p| {
        Some(AnsweredPart {
            upload: p.upload_id,
            part_number: p.part_number,
            leaves: u16::try_from(job.chunks.len()).ok()?,
        })
    });
    let chunks = match (job.ready.receipts().first(), part) {
        // a chained part whose leaf count does not fit: a leak, never a loss (its first leaf's handoff stays)
        (_, Some(None)) | (None, _) => Vec::new(),
        _ if job.chunks.is_empty() => Vec::new(),
        (Some(r), part) => vec![AnsweredChunks {
            commit: job.commit_id,
            lease: r.staging_lease_id,
            chunks: match part {
                Some(_) => vec![job.manifest_id],
                None => job.chunks.iter().map(|c| c.manifest_id).collect(),
            },
            event_id: ids::mint::<Storage, OutboxEventKind>(&mut super::entropy::OsEntropy::new())
                .map_err(|_| internal())?,
            time_ns: job.committed_at_ns,
            part: part.flatten(),
        }],
    };
    let req = WithdrawRequest {
        ctx: &job.ctx,
        bucket: job.put.bucket,
        key: &job.put.key,
        withdraw: &withdraw,
        withdraw_ids: &ids,
        withdraw_chunks: &chunks,
        now_ns: super::route_put::COMMIT_CLOCK.latest().max(1),
    };
    let actor = WithdrawActor::Reconcile {
        service: RECONCILE_ACTOR,
        action: ACTION_MEMBERSHIP_RECONCILE,
    };
    super::serve::withdraw_commit_resolving(meta, rt, sealer, &req, actor, resolving).map(|_| ())
}

/// [`ReplayPort`] over the bed metadata: the head through `MetadataAuthority::resolve`, the publication and its marker
/// through the background arm's own port (`MdBackground`), each run to its end on `rt`.
pub(crate) struct MdReplay<'a> {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) publisher: super::route_put::MdBackground,
    pub(crate) rt: tokio::runtime::Handle,
    /// The lock sweeps' bound, taken before anything is served (`None`: no settle).
    pub(crate) upto: Option<u64>,
    /// q87 MP2b: the payload of each Complete carrier of this namespace's scan, by record ID, read before the replay
    /// (`serve`'s `read_carriers`); a carrier the store did not return is absent.
    pub(crate) carriers: std::collections::HashMap<[u8; 16], Vec<u8>>,
    /// q79 slice 4: reads back and checks ([`check_earlier`]) a v5 carrier's earlier records from the node's pools
    /// (`serve`'s `read_earlier`), called only for a carrier whose publication is not settled ([`ReplayPort::earlier`]).
    pub(crate) earlier: Box<EarlierReader<'a>>,
    /// q79 C5: reads one link record of a v6 carrier's chain from the node's pools (`serve`'s `read_link`): its
    /// receipt, payload and CHUNK_LINK value, checked by [`walk_chain`].
    pub(crate) link: Box<LinkReader<'a>>,
    /// S6.21 gap 3f(i) A: reads a record's DEDUP_FINGERPRINT value from its verified header (`serve`'s
    /// `read_fingerprint`), called only for an all-miss dedup carrier whose publication is not settled
    /// ([`ReplayPort::fingerprint`]).
    pub(crate) fingerprint: Box<FingerprintReader<'a>>,
    /// S6.23 slice D2-1: where a quarantined meta's commit is noted for its key's DELETE.
    pub(crate) given_up: std::sync::Arc<GivenUp>,
    /// S6.23 restart replay: where an answered PUT left unpublished notes its bucket for the window rows.
    pub(crate) left: std::sync::Arc<LeftUnpublished>,
    /// S6.23 (XO design B): this start's reconcile ([`ReplayPort::reconcile`]).
    pub(crate) reconcile: Reconcile,
    /// S6.23 (XO design B): the records this namespace's replay held ([`ReplayPort::held`]).
    pub(crate) held: HeldRecords,
    /// S6.23 MAJOR-B: the process's held carriers ([`ReplayPort::held_key`], [`ReplayPort::resolved`]) and the
    /// allocation this replay reads (`None`: nothing noted).
    pub(crate) keys: Option<(std::sync::Arc<super::held_keys::HeldKeys>, [u8; 16])>,
}

/// S6.23 (XO design B, per-record holds): the records one namespace's replay held ([`ReplayPort::held`]): their
/// carriers' own segments (kept off the replay floor, [`floor_segments`]) and every segment their records name (kept
/// from the sweep), and whether one is chained (its namespace's row-less records are then held, as C0b holds them).
#[derive(Debug, Default)]
pub(crate) struct HeldRecords(std::sync::Mutex<HeldInner>);

#[derive(Debug, Default)]
struct HeldInner {
    carriers: std::collections::HashSet<[u8; 16]>,
    segments: std::collections::HashSet<[u8; 16]>,
    chained: bool,
}

impl HeldRecords {
    fn inner(&self) -> std::sync::MutexGuard<'_, HeldInner> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Notes `m`, carried by `receipt`.
    pub(crate) fn note(&self, m: &ObjectMetaV1, receipt: &DurabilityReceipt) {
        let mut h = self.inner();
        h.carriers.insert(receipt.locator.segment_id);
        h.segments
            .extend(carrier_segments(&[(m.clone(), receipt.clone())]));
        h.chained |= m.chain.is_some();
    }

    /// Whether nothing was held.
    pub(crate) fn is_empty(&self) -> bool {
        self.inner().carriers.is_empty()
    }

    /// The held carriers' own segments, every segment their records name, and whether one is chained.
    pub(crate) fn take(
        &self,
    ) -> (
        std::collections::HashSet<[u8; 16]>,
        std::collections::HashSet<[u8; 16]>,
        bool,
    ) {
        let h = std::mem::take(&mut *self.inner());
        (h.carriers, h.segments, h.chained)
    }
}

/// [`MdReplay::link`]: one link record (its entry, and the carrier's receipt for its namespace) to its receipt, payload
/// and CHUNK_LINK value.
pub(crate) type LinkReader<'a> =
    dyn Fn(&MetaEarlierRecord, &DurabilityReceipt) -> Result<LinkRead, NvStxError> + 'a;

/// One link record read back: its receipt, payload and CHUNK_LINK value (`None` when its header carries none).
pub(crate) type LinkRead = (DurabilityReceipt, Vec<u8>, Option<Vec<u8>>);

/// S6.21 gap 3f(i) A: [`MdReplay::fingerprint`]: one record's receipt (and the carrier's) to the DEDUP_FINGERPRINT value
/// of its verified header ([`ReplayPort::fingerprint`]).
pub(crate) type FingerprintReader<'a> =
    dyn Fn(&DurabilityReceipt, &DurabilityReceipt) -> Result<Option<Vec<u8>>, NvStxError> + 'a;

/// [`MdReplay::earlier`]: a v5 carrier's earlier records (and the carrier's receipt) to their checked receipts.
pub(crate) type EarlierReader<'a> = dyn Fn(&[MetaEarlierRecord], &DurabilityReceipt) -> Result<Vec<DurabilityReceipt>, NvStxError>
    + 'a;

impl ReplayPort for MdReplay<'_> {
    fn given_up(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
        commit: CommitId,
        generation: InternalGenerationId,
        upload: Option<nv_stx_types::id::UploadId>,
    ) {
        self.given_up.note(bucket, key, commit, generation, upload);
    }
    fn left_unpublished(&self, bucket: BucketId) {
        self.left.note(bucket);
    }
    fn left_fenced(&self) {
        self.left.note_fenced();
    }
    fn withdraw_superseded(&self, job: &Job) -> Result<(), NvStxError> {
        // S6.23 MAJOR-B: once the FINAL is written (the rejoin committed, so no fence refuses a delete), the
        // withdrawal resolves the key and deletes its HeldKeyMarker; under the fence it stays withdraw-only
        withdraw_reconciling(
            self.meta.authority(),
            &self.rt,
            &self.publisher.sealer,
            job,
            !self.reconcile.pending_final,
        )
    }
    fn reconcile(&self) -> Reconcile {
        self.reconcile.clone()
    }
    fn held(&self, m: &ObjectMetaV1, receipt: &DurabilityReceipt) {
        self.held.note(m, receipt);
    }
    fn held_key(
        &self,
        ctx: &std::sync::Arc<RequestContext>,
        m: &ObjectMetaV1,
        receipt: &DurabilityReceipt,
    ) {
        if let Some((keys, allocation)) = &self.keys {
            keys.note(ctx, *allocation, m, receipt);
        }
    }
    fn resolved(&self, commit: &[u8; 16]) {
        if let Some((keys, _)) = &self.keys
            && keys.resolved(commit)
        {
            tracing::info!(
                held = keys.count(),
                "S6.23: a held answered PUT is resolved; its key's write gate opens"
            );
        }
    }
    fn kept(&self, job: &Job) {
        self.given_up.note_kept(job);
    }
    fn settle_locks(&self, scope: &NamespaceScope) -> Result<Settled, NvStxError> {
        let Some(upto) = self.upto else {
            return Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build());
        };
        settle_until_clear(
            &mut || {
                self.rt
                    .block_on(self.meta.authority().sweep_locks(scope, Some(upto)))
                    .map(|s| (s.before.len(), s.left.len()))
            },
            &mut std::thread::sleep,
        )
    }

    fn head(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<Head>, NvStxError> {
        use nv_stx_metadata::authority::{
            MetadataAuthority, MetadataScope, ObjectSelector, ScopePurpose,
        };
        let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
        let sel = ObjectSelector {
            bucket,
            key: key.clone(),
            version: nv_stx_types::version::PublicVersionSelector::Current,
        };
        match self
            .rt
            .block_on(self.meta.authority().resolve(&scope, &sel))
        {
            Ok(v) => Ok(Some(Head {
                generation: v.generation,
                committed_at_ns: v.committed_at_ns,
            })),
            Err(e) if e.code() == err::ERR_CONCEALED_NOT_FOUND => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn publish(&self, job: &Job) -> Result<super::bench_ack::Published, NvStxError> {
        // S6.23: a writer lock's refusal answers its code, so the replay never counts it as published
        super::bench_ack::publish_replayed(&self.publisher, &self.rt, job)
    }

    fn quota(&self, job: &Job) -> Result<Option<QuotaCommit>, NvStxError> {
        self.rt
            .block_on(nv_stx_object_io::pipeline::quota::admitted_local(
                self.meta.authority(),
                &job.ctx,
                job.put.bucket,
            ))
    }

    fn earlier(
        &self,
        earlier: &[MetaEarlierRecord],
        carrier: &DurabilityReceipt,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        (self.earlier)(earlier, carrier)
    }

    fn chain(
        &self,
        chain: &MetaChain,
        earlier: &[MetaEarlierRecord],
        carrier: &DurabilityReceipt,
    ) -> Result<(Vec<DurabilityReceipt>, Vec<ChunkIds>), NvStxError> {
        walk_chain(
            chain,
            earlier,
            |e| (self.link)(e, carrier),
            |es| (self.earlier)(es, carrier),
        )
    }

    fn given_up_chain(&self, m: &ObjectMetaV1, carrier: &DurabilityReceipt) {
        let (Some(chain), Ok(n)) = (m.chain.as_ref(), named(m)) else {
            return;
        };
        match self.chain(chain, &m.earlier, carrier) {
            Ok((receipts, chunks)) => {
                if let Some(r) = receipts.first() {
                    // q79 C8b: a chained part's leaves are pages of its one manifest (the final manifest ID)
                    let part = m.part.as_ref().and_then(|p| {
                        Some(nv_stx_object_io::pipeline::gc_handoff::AnsweredPart {
                            upload: nv_stx_types::id::UploadId::from_bytes(p.upload_id).ok()?,
                            part_number: u16::try_from(p.part_number).ok()?,
                            leaves: u16::try_from(chain.chunks).ok()?,
                        })
                    });
                    let manifests = match part {
                        Some(_) => vec![n.manifest_id],
                        None => chunks.iter().map(|c| c.manifest_id).collect(),
                    };
                    if m.part.is_some() && part.is_none() {
                        // a part section that does not decode: a leak, never a loss (its first leaf's kind 9 stays)
                        return;
                    }
                    self.given_up
                        .note_chunks(n.commit_id, r.staging_lease_id, manifests, part);
                }
            }
            // a leak, never a loss: chunk 0's own kind-6 handoff still names every chunk it staged
            Err(_) => tracing::warn!(
                commit_id = %hex16(n.commit_id.as_bytes()),
                "BENCH REPLAY: a quarantined v6 carrier's chain does not read back; its DELETE hands no chunks over"
            ),
        }
    }

    fn fingerprint(
        &self,
        record: &DurabilityReceipt,
        carrier: &DurabilityReceipt,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        (self.fingerprint)(record, carrier)
    }

    fn carrier(&self, receipt: &DurabilityReceipt) -> Result<Vec<u8>, NvStxError> {
        self.carriers
            .get(receipt.record_id.as_bytes())
            .cloned()
            .ok_or_else(|| NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }

    fn hold(&self, ctx: &RequestContext, m: &ObjectMetaV1) -> Result<(), NvStxError> {
        use nv_stx_kernel::ids::{self, Storage};
        use nv_stx_types::id::{CommitKind, UploadId};
        let c = m.complete.ok_or_else(integrity)?;
        let n = named(m)?;
        // SEAM-02 INV-DM-24: the hold's own marker commit, kernel-issued and random
        let marker_commit = ids::mint::<Storage, CommitKind>(&mut super::entropy::OsEntropy::new())
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        self.rt
            .block_on(nv_stx_object_io::pipeline::multipart::hold_upload(
                self.meta.authority(),
                ctx,
                n.bucket,
                &n.key,
                UploadId::from_bytes(c.upload_id).map_err(|_| integrity())?,
                n.commit_id,
                m.committed_at_ns,
                (marker_commit, n.generation),
            ))
    }

    fn marker(&self, job: &Job) -> Result<MarkerState, NvStxError> {
        use super::bench_ack::BgPublish;
        self.publisher
            .marker_on(&self.rt, &job.ctx, &job.put, job.commit_id)
    }

    fn seen(&self, ctx: &RequestContext, bucket: BucketId, key: &ObjectKey) {
        queue_settled(
            self.publisher.feed.as_deref(),
            self.publisher.index.as_deref(),
            ctx,
            bucket,
            key,
        );
        // SEAM-18 INV-TEL-03: B5-18, the T1 sealer learns the namespace from the same kernel-minted context, so the
        // events the crash left unsealed are sealed on its next tick, not at the namespace's next PUT
        self.publisher.sealer.resume(ctx, bucket);
        // S6.23 MAJOR-B (the sweep): the namespace's HeldKeyMarker rows of this node are swept after the rejoin
        if let Some((keys, _)) = &self.keys {
            keys.note_namespace(ctx);
        }
    }

    fn current_generations(
        &self,
        scope: &NamespaceScope,
        keys: &[(BucketId, ObjectKey)],
    ) -> Result<Vec<Option<[u8; 16]>>, NvStxError> {
        self.rt
            .block_on(self.meta.authority().head_generations(scope, keys))
    }

    fn audit_quarantine(
        &self,
        scope_ctx: &RequestContext,
        draft: OutboxEventDraft,
    ) -> Result<(), NvStxError> {
        self.rt.block_on(commit_quarantine_audit(
            self.meta.authority(),
            &self.publisher.sealer,
            scope_ctx,
            draft,
        ))
    }
}

/// The marker key of a quarantine audit's own transaction (it publishes no object).
const QUARANTINE_MARKER_KEY: &[u8] = b"replay-quarantine-audit";

/// Commits `draft` in a transaction of its own under the maintenance scope of `scope_ctx` (its namespace, never its
/// principal as an actor), with a standalone marker, then queues outbox partition 0 with `sealer` (XO HIGH on #1667:
/// a start replay's quarantine often has no later PUT to queue it, and an unsealed event is invisible to every reader
/// of sealed audit). A commit that may have landed (an error naming a reconcile) queues the namespace too.
///
/// # Errors
/// An ID draw's; the transaction's.
pub(crate) async fn commit_quarantine_audit<M: nv_stx_metadata::authority::MetadataAuthority>(
    md: &M,
    sealer: &super::audit_sealer::AuditSealer,
    scope_ctx: &RequestContext,
    draft: OutboxEventDraft,
) -> Result<(), NvStxError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_metadata::authority::{
        GuardedTxn, MarkerPut, MetadataScope, TxnOptions, commit_placed,
    };
    use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
    use nv_stx_types::id::{CommitKind, InternalGenerationKind};
    let internal = |_| NvStxError::builder(err::ERR_INTERNAL).build();
    let mut entropy = super::entropy::OsEntropy::new();
    let commit = ids::mint::<Storage, CommitKind>(&mut entropy).map_err(internal)?;
    let generation =
        ids::mint::<Storage, InternalGenerationKind>(&mut entropy).map_err(internal)?;
    let bucket = scope_ctx
        .bucket()
        .map(|b| b.bucket)
        .ok_or_else(|| NvStxError::builder(err::ERR_INTERNAL).build())?;
    let partition = draft.partition;
    let scope = MetadataScope::for_maintenance(scope_ctx, deadline());
    let mut t = md
        .begin(&scope, TxnOptions::publication(scope.deadline()))
        .await?;
    if let Err(e) = t.emit(draft).await {
        let _ = t.rollback().await;
        return Err(e);
    }
    // SEAM-20 INV-ERR-13: a writing commit carries its reconcile identity; it publishes no object
    let marker = PublicationMarker {
        commit_id: commit.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: QUARANTINE_MARKER_KEY.to_vec(),
        generation: generation.as_bytes().to_vec(),
        expires_after_ns: 0,
    };
    match commit_placed(t, MarkerPut::standalone, marker).await {
        Ok(_) => {
            sealer.committed(scope_ctx, bucket, partition);
            Ok(())
        }
        Err(e) => {
            sealer.publish_failed(scope_ctx, bucket, &e);
            Err(e)
        }
    }
}

/// How long after the first lock sweep the second one runs: past TiKV's longest lock TTL (20 s, the client's
/// `MAX_TTL`), so a crashed transaction's lock has expired by then and the reader resolution may roll it back.
pub(crate) const SWEEP_SETTLE: std::time::Duration = std::time::Duration::from_secs(21);

/// BED ONLY (XO, 9 November 2026): one lock sweep of `scope` up to `upto` (CP-019 `sweep_locks`, the reader
/// resolution: never a rollback of an unexpired lock), logged as a summary and, for the locks it left, per-lock lines
/// (at most 32), never key bytes. A failed sweep is logged; it never stops the data path (a reader resolves what it
/// meets itself).
pub(crate) fn lock_sweep(
    meta: &crate::meta_serve::SharedAuthority,
    rt: &tokio::runtime::Handle,
    scope: &NamespaceScope,
    upto: u64,
    phase: &'static str,
) {
    let started = std::time::Instant::now();
    match rt.block_on(meta.authority().sweep_locks(scope, Some(upto))) {
        Ok(s) => {
            for l in s.left.iter().take(32) {
                tracing::warn!(
                    namespace = %scope.namespace,
                    census.phase = phase,
                    lock.kind = l.kind,
                    lock.domain = l.domain,
                    lock.family = l.family,
                    lock.primary_family = l.primary_family,
                    lock.in_range = l.in_range,
                    lock.ttl_ms = l.ttl_ms,
                    lock.async_commit = l.async_commit,
                    lock.version = l.version,
                    lock.min_commit_ts = l.min_commit_ts,
                    lock.for_update_ts = l.for_update_ts,
                    lock.secondaries = l.secondaries,
                    "BENCH REPLAY: a lock the sweep left (live, unexpired)"
                );
            }
            let kind = |v: &[nv_stx_cp_019_tikv_metadata::authority::CensusLock], k: i32| {
                v.iter().filter(|l| l.kind == k).count()
            };
            tracing::warn!(
                namespace = %scope.namespace,
                census.phase = phase,
                census.upto = s.upto,
                census.before = s.before.len(),
                census.before_pessimistic = kind(&s.before, 5),
                census.before_put = kind(&s.before, 0),
                census.left = s.left.len(),
                census.left_pessimistic = kind(&s.left, 5),
                sweep_ms = started.elapsed().as_millis(),
                "BENCH REPLAY: lock sweep"
            );
        }
        Err(e) => tracing::warn!(
            namespace = %scope.namespace,
            census.phase = phase,
            code = %e.code(),
            "BENCH REPLAY: lock sweep failed"
        ),
    }
}
