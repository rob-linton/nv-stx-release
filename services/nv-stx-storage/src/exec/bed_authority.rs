//! D9 E3: the bed's CP-019-backed exec authority (X8; plan `plan-d9-e3.md` §2 task 3). [`ExecReads::view`] reads one
//! CP-019 snapshot per `Dispatch` (SEAM-03 §3.16 skeleton item (g), `exec_reads::read_exec_facts`) into an immutable
//! [`ExecView`], which `admit` takes per call as its [`AuthoritySource`](super::AuthoritySource).
//!
//! - The acceptance rule runs first: for a namespace the session peer is not authorized for, nothing is read and the
//!   view answers nothing, so `admit`'s row 1 refuses it concealed exactly as it refuses any foreign scope (SEAM-08
//!   §3.8 row 1). CP-019's exec read takes a plain scope and relies on this order (SEAM-03 OD-MD-30's note).
//! - A failed read is `Err`: the caller passes `None`, and `admit` refuses at row 0 (authority unavailable), never as
//!   "not yours".
//! - The view answers only for its own scope and bucket and the peer's own admission; anything else is `None`.
//! - The SEAM-14 §3.15 step 6 reads fail closed. The guard digest needs the decision's carried guard set, which no
//!   token carries yet; the writer fence needs SEAM-03 §3.7a's `WriterLock`. So step 6 refuses every token here.
//! - The SEAM-05 W1 point read (`version_at`, D9-3a's row w) fails closed too, so every PUT is refused as authority
//!   unavailable until the bed's PUT path brings that read.
//!
//! The stand-ins (namespace values, endpoint rows) come only from the sealed `GuardStandIns` (SEAM-03 OD-MD-29): the
//! bed file's in a `bed-config-source` build, the signed catalog's (`ProductStandIns`) in a product one (P3b-2 S4).

use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{
    ExecFacts, GetHints, HeadOrder, JobFolders, JobProduct, KeyLock, ObjectPrime, PartUploadFacts,
    exec_facts_of, read_exec_facts, read_exec_facts_at, read_exec_facts_held,
    read_job_delete_facts, read_job_facts, read_part_facts_at, read_put_facts_at,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{
    OwnerReadFacts, OwnerSource, read_owner_sources,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore};
use nv_stx_errors::md;
use nv_stx_kernel::authority::{AuthenticatedPeer, LiveAuthority, LiveNamespace};
use nv_stx_metadata::authority as md_error;
use nv_stx_metadata::lb_adapter::ReadAudit;
use nv_stx_types::context::{AdmissionRef, BucketContext, StorageFormatVersion};
use nv_stx_types::generation::{EndpointGeneration, FencingCounter};
use nv_stx_types::id::{BucketId, CommitId, EndpointId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::NamespaceProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceInstanceRef;
use std::sync::Arc;

use nv_stx_object_io::pipeline::publication::GateFacts;

use super::put::{AttemptAuthority, PutRefused};
use super::{AuthoritySource, ExecAuthority, ReadFailed};

/// The exec reads over one CP-019 store and the sealed stand-ins.
pub(crate) struct ExecReads<S, G> {
    store: S,
    stand_ins: G,
    /// S6.11 A: which keys earlier GETs of each object read (keys only, bounded; CP-019 `GetHints`).
    hints: Arc<GetHints>,
}

impl<S: PolicyStateStore, G: GuardStandIns> ExecReads<S, G> {
    pub(crate) fn new(store: S, stand_ins: G) -> Self {
        Self {
            store,
            stand_ins,
            hints: Arc::new(GetHints::default()),
        }
    }

    /// The store, for a test's snapshot count.
    #[cfg(test)]
    pub(crate) fn store(&self) -> &S {
        &self.store
    }

    /// (S4.18 T4-3d) The store and stand-ins a restore part read authorizes over
    /// (`crate::recovery_methods::stage::product`), the ones every GET of this server reads its view from.
    #[cfg(feature = "backup-loopback")]
    pub(crate) fn policy_state(&self) -> (&S, &G) {
        (&self.store, &self.stand_ins)
    }

    /// One `Dispatch`'s view of `scope` and `bucket`, for `peer`, whose admission the session verified at HELLO.
    ///
    /// # Errors
    /// `ReadFailed` when the snapshot or a record read fails (the caller refuses at row 0).
    pub(crate) async fn view(
        &self,
        peer: &AuthenticatedPeer,
        peer_admission: AdmissionRef,
        scope: NamespaceScope,
        bucket: Option<BucketId>,
    ) -> Result<ExecView, ReadFailed> {
        Ok(self.view_at(peer, peer_admission, scope, bucket).await?.0)
    }

    /// [`Self::view`], also returning the fresh TSO its snapshot read at (S6.22 slice A: a one-sync PUT's order stamp;
    /// `None` when nothing was read, a namespace the peer is not authorized for, or a store that takes no TSO).
    ///
    /// # Errors
    /// As [`Self::view`].
    pub(crate) async fn view_at(
        &self,
        peer: &AuthenticatedPeer,
        peer_admission: AdmissionRef,
        scope: NamespaceScope,
        bucket: Option<BucketId>,
    ) -> Result<(ExecView, Option<u64>), ReadFailed> {
        // SEAM-08 INV-RPC-01: nothing about a namespace the peer is not authorized for is read
        if !peer.authorizes(&scope.namespace) {
            return Ok((ExecView::empty(scope, peer, peer_admission), None));
        }
        let (facts, ts) = read_exec_facts_at(&self.store, &self.stand_ins, &scope, bucket)
            .await
            .map_err(|e| read_failed(&e, &scope))?;
        Ok((
            ExecView::from_facts(scope, bucket, peer, peer_admission, facts),
            ts,
        ))
    }

    /// [`Self::view_at`] for a one-sync PUT of `key` (S6.23 A2): also the key's head stamp source and (S6.25 slice 1)
    /// its writer-lock state, both read in the same snapshot at the PUT's `T` (`HeadOrder::PreTso` and
    /// `KeyLock::Refuses` when nothing was read: fail-closed).
    ///
    /// # Errors
    /// As [`Self::view`].
    pub(crate) async fn view_for_put(
        &self,
        peer: &AuthenticatedPeer,
        peer_admission: AdmissionRef,
        scope: NamespaceScope,
        bucket: BucketId,
        key: &nv_stx_types::name::ObjectKey,
    ) -> Result<(ExecView, Option<u64>, HeadOrder, KeyLock), ReadFailed> {
        // SEAM-08 INV-RPC-01: nothing about a namespace the peer is not authorized for is read
        if !peer.authorizes(&scope.namespace) {
            return Ok((
                ExecView::empty(scope, peer, peer_admission),
                None,
                HeadOrder::PreTso,
                KeyLock::Refuses(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
            ));
        }
        let (facts, ts, order, lock) =
            read_put_facts_at(&self.store, &self.stand_ins, &scope, bucket, key)
                .await
                .map_err(|e| read_failed(&e, &scope))?;
        Ok((
            ExecView::from_facts(scope, Some(bucket), peer, peer_admission, facts),
            ts,
            order,
            lock,
        ))
    }

    /// [`Self::view_at`] for a one-sync UploadPart of `upload` under `key` (q87 MP1): also the upload, read in the same
    /// snapshot at the part's `T` (`None` when it is absent, another key's, not `Initiated` or does not read: the part
    /// then takes two-sync, whose commit refuses it as before).
    ///
    /// # Errors
    /// As [`Self::view`].
    pub(crate) async fn view_for_part(
        &self,
        peer: &AuthenticatedPeer,
        peer_admission: AdmissionRef,
        scope: NamespaceScope,
        bucket: BucketId,
        key: &nv_stx_types::name::ObjectKey,
        upload: nv_stx_types::id::UploadId,
    ) -> Result<(ExecView, Option<u64>, Option<PartUploadFacts>), ReadFailed> {
        // SEAM-08 INV-RPC-01: nothing about a namespace the peer is not authorized for is read
        if !peer.authorizes(&scope.namespace) {
            return Ok((ExecView::empty(scope, peer, peer_admission), None, None));
        }
        let (facts, ts, upload) =
            read_part_facts_at(&self.store, &self.stand_ins, &scope, bucket, key, upload)
                .await
                .map_err(|e| read_failed(&e, &scope))?;
        Ok((
            ExecView::from_facts(scope, Some(bucket), peer, peer_admission, facts),
            ts,
            upload,
        ))
    }

    /// S6.22 slice A: one fresh TSO from this store (a snapshot that reads nothing), for a write whose order stamp
    /// has no view of its own to take it from (a two-sync PUT's publication folds its view into the transaction).
    /// `None` when the store takes no TSO.
    ///
    /// # Errors
    /// `ReadFailed` when the snapshot fails (no TSO: the write is refused, retryable; never the wall clock).
    pub(crate) async fn fresh_ts(&self, scope: &NamespaceScope) -> Result<Option<u64>, ReadFailed> {
        use nv_stx_cp_019_tikv_metadata::lb_adapter::PolicySnapshot as _;
        let snap = self
            .store
            .snapshot()
            .await
            .map_err(|e| read_failed(&e, scope))?;
        Ok(snap.read_ts())
    }

    /// BENCH ARM (A) crash replay ONLY: the live view one namespace's replay mints under (`super::bench_replay`): the
    /// namespace's current values and the context of each of `buckets` it owns (absent when not this namespace's or
    /// not `Active`), each read as a `Dispatch`'s view is, with this storage instance's admission as `admitted`
    /// verifies it now (`None` refuses every mint; `super::bench_replay::recovery_admission`).
    ///
    /// # Errors
    /// A failed attempt naming no record when a read fails, or when the revocation feed is not installed yet or stale
    /// (the replay fails closed and is retried).
    pub(crate) async fn recovery_live(
        &self,
        local: nv_stx_kernel::authority::LocalService,
        admitted: &dyn super::bench_replay::AdmittedNow,
        scope: NamespaceScope,
        buckets: &[BucketId],
    ) -> Result<super::bench_replay::RecoveryLive, super::bench_replay::ReplayFailure> {
        let mut live = super::bench_replay::RecoveryLive {
            local,
            // SEAM-13 INV-ID-09: re-verified for every view built, never cached
            admission: super::bench_replay::recovery_admission(admitted)?,
            scope,
            namespace: None,
            buckets: std::collections::HashMap::new(),
            versioned: std::collections::HashSet::new(),
        };
        // a namespace with no bucket named still needs its values (none are asked then)
        for b in buckets
            .iter()
            .map(Some)
            .chain(buckets.is_empty().then_some(None))
        {
            let facts = read_exec_facts(&self.store, &self.stand_ins, &scope, b.copied())
                .await
                .map_err(|e| {
                    read_failed(&e, &scope);
                    nv_stx_errors::NvStxError::builder(
                        nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE,
                    )
                    .build()
                })?;
            live.namespace = live
                .namespace
                .or_else(|| facts.namespace.as_ref().map(live_namespace));
            if let (Some(id), Some(ctx)) = (b, facts.bucket) {
                live.buckets.insert(*id, ctx);
                // S6.24 slice 1 (d): read in the same snapshot as its context; the replay's versioned rule
                if facts.bucket_versioning
                    != nv_stx_metadata::records::policy_state::Versioning::Unversioned as i32
                {
                    live.versioned.insert(*id);
                }
            }
        }
        Ok(live)
    }
}

impl<G: GuardStandIns> ExecReads<crate::meta_serve::SharedAuthority, G> {
    /// [`ExecReads::view`] for a GET, also returning the snapshot it read at, which the GET engine's resolve then reads
    /// at (`GetEngine::get_held`): one TSO for both. `None` when nothing was read (a namespace the peer is not
    /// authorized for). S6.11: `object` is what the GET reads next (its records and carried guards), fetched in the
    /// view's batch rounds. The PUT guard fold: `guards` (a PutObject's carried set, with no `object`) is fetched in
    /// those rounds too, so [`ExecReads::guards_current`] then re-reads it from the snapshot's cache.
    ///
    /// # Errors
    /// As [`ExecReads::view`].
    pub(crate) async fn view_held(
        &self,
        peer: &AuthenticatedPeer,
        peer_admission: AdmissionRef,
        scope: NamespaceScope,
        bucket: Option<BucketId>,
        object: Option<ObjectPrime<'_>>,
        guards: Option<&nv_stx_types::guard::PolicyGuardSet>,
    ) -> Result<(ExecView, Option<crate::meta_serve::HeldView>), ReadFailed> {
        // SEAM-08 INV-RPC-01: nothing about a namespace the peer is not authorized for is read (nor primed)
        if !peer.authorizes(&scope.namespace) {
            return Ok((ExecView::empty(scope, peer, peer_admission), None));
        }
        let object = object.map(|o| ObjectPrime {
            hints: Some(&self.hints),
            // S6 B1: the shared authority's read leases (none when the bed turned them off)
            leases: self.store.authority().read_leases(),
            ..o
        });
        let (facts, held) = read_exec_facts_held(
            self.store.authority(),
            &self.stand_ins,
            &scope,
            bucket,
            object,
            guards,
        )
        .await
        .map_err(|e| read_failed(&e, &scope))?;
        let view = ExecView::from_facts(scope, bucket, peer, peer_admission, facts);
        Ok((view, Some(crate::meta_serve::HeldView(held))))
    }

    /// B3: whether the `Dispatch`'s carried guard set is current in `held`, the snapshot the view was read at, so an
    /// unresolved GET (no lb `ResolveRead`, which made this check before) still reads only under the guards its
    /// decision bound (SEAM-14 INV-AUZ-29).
    ///
    /// # Errors
    /// A failed or malformed read (never "not current").
    pub(crate) async fn guards_current(
        &self,
        held: &mut crate::meta_serve::HeldView,
        scope: &NamespaceScope,
        guards: &nv_stx_types::guard::PolicyGuardSet,
    ) -> Result<bool, ReadFailed> {
        held.0
            .guards_current(&self.stand_ins, scope, guards)
            .await
            .map_err(|e| read_failed(&e, scope))
    }
}

impl<S: PolicyStateStore, G: GuardStandIns> ExecReads<S, G> {
    /// (WP-D2-05 slice 1) A derived publication's fresh read of `scope` and `bucket`: the namespace view and the
    /// bucket's context in one snapshot. No peer is involved: the namespace is the source event's, from a
    /// kernel-minted context, and the job context is built from this read alone (XO ruling, 9 November 2026).
    ///
    /// (S4.7, SEAM-14 §3.16) With `output` (the output's key and its invoking principal), the folder layer's inputs
    /// for creating that key, in the same snapshot (CP-019's `read_job_facts`, which reads them through
    /// `ReadPolicyState`'s own folder read only in a bucket with folders; otherwise exactly the facts' reads), and
    /// (SEAM-14 §3.16) the invoking principal's product decision of `s3:PutObject` on that key, its evaluator resolved
    /// through `providers` (the host's admitted authorization providers; `None` admits none).
    ///
    /// # Errors
    /// `ReadFailed` when the snapshot or a record read fails (the publication is retried later).
    pub(crate) async fn job_facts(
        &self,
        providers: Option<&nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders>,
        scope: &NamespaceScope,
        bucket: BucketId,
        output: Option<(&[u8], Option<nv_stx_types::id::PrincipalId>)>,
    ) -> Result<(ExecFacts, JobFolders, JobProduct), ReadFailed> {
        let output = output.map(|(key, p)| (key, p.map(|p| *p.as_bytes())));
        read_job_facts(
            &self.store,
            &self.stand_ins,
            providers,
            scope,
            bucket,
            output,
        )
        .await
        .map_err(|e| read_failed(&e, scope))
    }

    /// (S4.25 task 2) The facts of `bucket` and its invoking principal's `s3:DeleteObjectVersion` on `key`, in one
    /// snapshot (CP-019 `read_job_delete_facts`), with whether the bucket has folders.
    ///
    /// # Errors
    /// `ReadFailed` when the snapshot or a record read fails (the delete is deferred).
    pub(crate) async fn job_delete_facts(
        &self,
        providers: Option<&nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders>,
        scope: &NamespaceScope,
        bucket: BucketId,
        target: (&[u8], Option<nv_stx_types::id::PrincipalId>),
    ) -> Result<(ExecFacts, bool, JobProduct), ReadFailed> {
        let (key, p) = target;
        read_job_delete_facts(
            &self.store,
            &self.stand_ins,
            providers,
            scope,
            bucket,
            (key, p.map(|p| *p.as_bytes())),
        )
        .await
        .map_err(|e| read_failed(&e, scope))
    }

    /// (S4.18 T2-1c-1) A backup writer's target: the ticket's `policy`, its Destination and that Destination's bucket
    /// (named by `bucket_of`) in `scope`, in one snapshot (CP-019 `read_backup_write_target`); `Ok(None)` is concealed.
    ///
    /// # Errors
    /// `ReadFailed` when the snapshot or a record read fails.
    pub(crate) async fn backup_write_target<F>(
        &self,
        scope: &NamespaceScope,
        policy: nv_stx_types::id::BackupPolicyId,
        bucket_of: F,
    ) -> Result<
        Option<nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::BackupWriteView>,
        ReadFailed,
    >
    where
        F: FnOnce(
            &nv_stx_metadata::records::destination::Destination,
        ) -> Option<nv_stx_types::name::BucketName>,
    {
        nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_backup_write_target(
            &self.store,
            &self.stand_ins,
            scope,
            policy,
            bucket_of,
        )
        .await
        .map_err(|e| read_failed(&e, scope))
    }

    /// (S3.5 slice 4) A derived publication's owner read: `owner`'s policy facts for each of `sources` in `scope`, in
    /// one snapshot (CP-019 `read_owner_sources`). As [`Self::job_facts`], no peer is involved.
    ///
    /// # Errors
    /// The failed read's code (logged with the scope IDs only): the caller retries an outage and refuses stored state
    /// that fails its checks.
    pub(crate) async fn owner_sources(
        &self,
        scope: &NamespaceScope,
        owner: &nv_stx_types::id::PrincipalId,
        sources: &[OwnerSource],
    ) -> Result<OwnerReadFacts, nv_stx_errors::ErrorCode> {
        read_owner_sources(&self.store, &self.stand_ins, scope, owner, sources)
            .await
            .map_err(|e| {
                read_failed(&e, scope);
                e.code()
            })
    }
}

fn read_failed(e: &md_error::MdError, scope: &NamespaceScope) -> ReadFailed {
    // SEAM-18 INV-TEL-10: the code and the scope IDs only, never a bucket name, key or record byte; stored state
    // failing its integrity check is an error, as on the LB adapter's path
    let code = e.code();
    if code == md::MD_OWNERSHIP_MISMATCH || code == md::MD_VALUE_MALFORMED {
        tracing::error!(code = ?code, tenant = ?scope.tenant, namespace = ?scope.namespace, "exec authority: a stored record failed its integrity check; the Dispatch is refused");
    } else {
        tracing::warn!(code = ?code, tenant = ?scope.tenant, namespace = ?scope.namespace, "exec authority read failed; the Dispatch is refused");
    }
    ReadFailed
}

/// One `Dispatch`'s current authority: immutable, for one scope and one bucket.
#[derive(Clone, Debug)]
pub(crate) struct ExecView {
    scope: NamespaceScope,
    peer: ServiceInstanceRef,
    peer_admission: AdmissionRef,
    namespace: Option<LiveNamespace>,
    /// The namespace's read-audit policy (SEAM-18 OD-TEL-05), from the same snapshot; `None` when no namespace answers.
    read_audit: Option<ReadAudit>,
    bucket: Option<(BucketId, BucketContext)>,
    /// The bucket's field 64 ([`ExecView::bucket_lock`]).
    bucket_lock: Vec<u8>,
    /// The bucket's stored versioning ([`ExecView::bucket_versioning`]).
    bucket_versioning: i32,
    endpoints: Vec<(EndpointId, EndpointGeneration)>,
}

impl ExecView {
    /// PILOT: whether a GET may be served without a persisted read-audit record. Only a namespace whose policy says
    /// `NotRequired`; one that requires read audit, or has no policy, is refused until the A2 path exists.
    // SEAM-05 INV-IO-48: missing required audit evidence prevents success (CT-IO-57: no read byte before its AuditRef)
    pub(crate) fn reads_need_no_audit(&self) -> bool {
        self.read_audit == Some(ReadAudit::NotRequired)
    }

    fn empty(
        scope: NamespaceScope,
        peer: &AuthenticatedPeer,
        peer_admission: AdmissionRef,
    ) -> Self {
        Self {
            scope,
            peer: peer.instance(),
            peer_admission,
            namespace: None,
            read_audit: None,
            bucket: None,
            bucket_lock: Vec::new(),
            bucket_versioning: 0,
            endpoints: Vec::new(),
        }
    }

    fn from_facts(
        scope: NamespaceScope,
        bucket: Option<BucketId>,
        peer: &AuthenticatedPeer,
        peer_admission: AdmissionRef,
        facts: ExecFacts,
    ) -> Self {
        let read_audit = facts.namespace.as_ref().map(|v| v.read_audit);
        let namespace = facts.namespace.as_ref().map(live_namespace);
        Self {
            scope,
            peer: peer.instance(),
            peer_admission,
            namespace,
            read_audit,
            // with no bucket asked there is none, and so no field 64
            bucket_lock: if bucket.is_some() && facts.bucket.is_some() {
                facts.bucket_lock
            } else {
                Vec::new()
            },
            bucket_versioning: if bucket.is_some() && facts.bucket.is_some() {
                facts.bucket_versioning
            } else {
                0
            },
            bucket: bucket.zip(facts.bucket),
            endpoints: facts.endpoints,
        }
    }

    /// S4.6 Object Lock slice 2 step 2d: the asked bucket's BucketRecord field 64, read in this view's snapshot (empty:
    /// not lock-enabled, or no bucket). Storage's own read, never the lb's (owner ruling nv-stx-8c condition 3).
    pub(crate) fn bucket_lock(&self) -> &[u8] {
        &self.bucket_lock
    }

    /// S6.24 slice 1: the asked bucket's stored BucketRecord `versioning`, read in this view's snapshot (`0`,
    /// `Unspecified`, when there is no bucket): the state a one-sync PUT's early answer is versioned on, at its `T`.
    pub(crate) fn bucket_versioning(&self) -> i32 {
        self.bucket_versioning
    }
}

/// The kernel's live values of a namespace, from its SEAM-03 authority view.
fn live_namespace(v: &nv_stx_metadata::lb_adapter::NamespaceAuthorityView) -> LiveNamespace {
    LiveNamespace {
        profile: NamespaceProfileRef {
            profile_id: v.profile_id,
            profile_version: v.profile_version,
            trust_class: v.trust_class,
        },
        policy_generation: v.policy_generation,
        storage_format: StorageFormatVersion(v.storage_format_version.get()),
        namespace_epoch: v.namespace_epoch,
    }
}

impl LiveAuthority for ExecView {
    fn admission(&self, service: &ServiceInstanceRef) -> Option<AdmissionRef> {
        // only the session peer's own admission, verified at HELLO (plan M3: no shared map)
        (*service == self.peer && self.peer_admission.service == self.peer)
            .then_some(self.peer_admission)
    }

    fn namespace(&self, scope: &NamespaceScope) -> Option<LiveNamespace> {
        if *scope != self.scope {
            return None;
        }
        self.namespace
    }

    fn endpoint(&self, scope: &NamespaceScope, endpoint: EndpointId) -> Option<EndpointGeneration> {
        if *scope != self.scope {
            return None;
        }
        self.endpoints
            .iter()
            .find_map(|(e, g)| (*e == endpoint).then_some(*g))
    }

    fn bucket(&self, scope: &NamespaceScope, bucket: BucketId) -> Option<BucketContext> {
        if *scope != self.scope {
            return None;
        }
        self.bucket
            .as_ref()
            .and_then(|(id, ctx)| (*id == bucket).then(|| ctx.clone()))
    }
}

impl ExecAuthority for ExecView {
    fn guard_digest(&self, _: &NamespaceScope, _: BucketId) -> Result<[u8; 16], ReadFailed> {
        // D9 E3 owes: step 6's re-read of the token's carried guard keys through the same PolicyStateStore path,
        // digest-equal to token.guard_digest, once SEAM-14 0.26 and SEAM-08's carried-set field land. Until then
        // there is nothing to digest, so step 6 refuses (fail closed, never a guess from (scope, bucket)).
        Err(ReadFailed)
    }

    fn writer_fence(
        &self,
        _: &NamespaceScope,
        _: BucketId,
        _: &ObjectKey,
    ) -> Result<Option<FencingCounter>, ReadFailed> {
        // D9 E3 owes: the WriterLock read, once SEAM-03 §3.7a has it; "no fence held" is never assumed
        Err(ReadFailed)
    }

    fn version_at(
        &self,
        _: &NamespaceScope,
        _: BucketId,
        _: &ObjectKey,
        _: InternalGenerationId,
    ) -> Result<Option<CommitId>, ReadFailed> {
        // D9 E3 owes: the SEAM-05 W1 point read of a PUT's generation through CP-019 (D9-3 plan §6), with the bed's
        // PUT path; "no version yet" is never assumed, so row w refuses every PUT as authority unavailable
        Err(ReadFailed)
    }
}

/// PILOT (D9-4, fleet goal 1; the XO's INTEGRATE FIRST order of 6 November 2026): the one place the bed relaxes
/// [`ExecView`]'s three fail-closed reads, so the first PUT and GET can run. Remove it when the real reads land.
/// - `guard_digest` is the digest of the `PolicyGuardSet` the `Dispatch` carried (SEAM-08 0.14 `policy_guards`; the
///   lb's kernel bound that digest into the token). Missing: refused, as [`ExecView`] refuses. What is relaxed is
///   only the per-pair re-read of each guard's generation from metadata.
/// - `writer_fence` is "no fence held" (the bed has no SEAM-06 writer locks). A token that binds a fence still fails.
/// - `version_at` is "no version at this generation": the lb mints a fresh random `PutTarget.generation` per PUT,
///   and the publication transaction's own guards are left to refuse a reused one.
///
/// Everything else is the wrapped view's.
pub(crate) struct PilotView<'a> {
    view: &'a ExecView,
    carried_guards: Option<[u8; 16]>,
    /// B3: the per-pair re-read of the carried guards in the view's snapshot, made for an unresolved GET and (D37 item
    /// C (b) step 1) a PutObject; `None` for every other `Dispatch`. A resolved GET's pairs are rechecked by its
    /// `ResolveRead`; the other kinds' are rechecked by nothing yet (the publication transaction's PolicyGuards guard,
    /// SEAM-05 G2, is owed).
    live_guards: Option<Result<bool, ReadFailed>>,
}

impl<'a> PilotView<'a> {
    /// `view` with the guard digest of the carried set `carried_guards` (at admission, the `Dispatch`'s carried set
    /// from [`carried_guard_digest`]; at a PUT's permit re-run, the admitted token's own digest).
    pub(crate) fn new(view: &'a ExecView, carried_guards: Option<[u8; 16]>) -> Self {
        Self {
            view,
            carried_guards,
            live_guards: None,
        }
    }

    /// B3: with the re-read verdict of the carried guards, which step 6 then requires to be current.
    pub(crate) fn with_live_guards(mut self, live: Option<Result<bool, ReadFailed>>) -> Self {
        self.live_guards = live;
        self
    }
}

/// The SEAM-14 §3.12 digest of a `Dispatch`'s carried `policy_guards` bytes, or `None` when they are empty or do not
/// decode as one canonical `PolicyGuardSet` (step 6 then refuses).
pub(crate) fn carried_guard_digest(policy_guards: &[u8]) -> Option<[u8; 16]> {
    use nv_stx_types::Cbe;
    if policy_guards.is_empty() {
        return None;
    }
    let set = nv_stx_types::guard::PolicyGuardSet::from_cbe_slice(policy_guards).ok()?;
    Some(nv_stx_auth::capability::guard_digest(&set))
}

impl LiveAuthority for PilotView<'_> {
    fn admission(&self, service: &ServiceInstanceRef) -> Option<AdmissionRef> {
        self.view.admission(service)
    }

    fn namespace(&self, scope: &NamespaceScope) -> Option<LiveNamespace> {
        self.view.namespace(scope)
    }

    fn endpoint(&self, scope: &NamespaceScope, endpoint: EndpointId) -> Option<EndpointGeneration> {
        self.view.endpoint(scope, endpoint)
    }

    fn bucket(&self, scope: &NamespaceScope, bucket: BucketId) -> Option<BucketContext> {
        self.view.bucket(scope, bucket)
    }
}

impl ExecAuthority for PilotView<'_> {
    fn guard_digest(
        &self,
        scope: &NamespaceScope,
        bucket: BucketId,
    ) -> Result<[u8; 16], ReadFailed> {
        // PILOT: the carried set's digest, only for the view's own scope and an answered bucket
        if self.view.bucket(scope, bucket).is_none() {
            return Err(ReadFailed);
        }
        self.carried_guards.ok_or(ReadFailed)
    }

    fn guards_live(&self) -> Result<bool, ReadFailed> {
        // SEAM-14 INV-AUZ-29: (B3) an unresolved GET reads only while every guard its decision bound is current
        self.live_guards.unwrap_or(Ok(true))
    }

    fn writer_fence(
        &self,
        _: &NamespaceScope,
        _: BucketId,
        _: &ObjectKey,
    ) -> Result<Option<FencingCounter>, ReadFailed> {
        // PILOT: the bed holds no writer locks
        Ok(None)
    }

    fn version_at(
        &self,
        _: &NamespaceScope,
        _: BucketId,
        _: &ObjectKey,
        _: InternalGenerationId,
    ) -> Result<Option<CommitId>, ReadFailed> {
        // PILOT: no W1 point read yet; the lb's generation is fresh per PUT
        Ok(None)
    }
}

/// The D36 permit-view fold (SEAM-05 owner ruling (b), SEAM-14 owner ruling (i), 7 November 2026): a PUT's re-run
/// authority, built from what one publication attempt read at its start timestamp (NsPolicy stripe 0 and the
/// BucketRecord, [`GateFacts`]) by exactly [`ExecReads::view`]'s rules (`exec_facts_of`, CP-019's `facts_in` rules), in
/// place of the permit's own snapshot: no TSO and no read of its own. Step 6 is [`PilotView`]'s over the admitted guard
/// digest.
pub(crate) struct FoldedView<'a, S, G> {
    reads: &'a ExecReads<S, G>,
    peer: &'a AuthenticatedPeer,
    peer_admission: AdmissionRef,
    scope: NamespaceScope,
    bucket: BucketId,
    guard_digest: [u8; 16],
}

impl<'a, S, G> FoldedView<'a, S, G> {
    /// The fold's view of `scope` and `bucket` for `peer`, whose admission the session verified at HELLO.
    pub(crate) fn new(
        reads: &'a ExecReads<S, G>,
        peer: &'a AuthenticatedPeer,
        peer_admission: AdmissionRef,
        scope: NamespaceScope,
        bucket: BucketId,
        guard_digest: [u8; 16],
    ) -> Self {
        Self {
            reads,
            peer,
            peer_admission,
            scope,
            bucket,
            guard_digest,
        }
    }
}

impl<S: Sync, G: GuardStandIns + Sync> AttemptAuthority for FoldedView<'_, S, G> {
    fn with(
        &self,
        facts: &GateFacts<'_>,
        f: &mut dyn FnMut(AuthoritySource<'_>) -> Result<(), PutRefused>,
    ) -> Result<(), PutRefused> {
        // SEAM-08 INV-RPC-01: nothing about a namespace the peer is not authorized for is used (the re-run then refuses
        // it concealed, as `ExecReads::view`'s empty view makes it refuse)
        let view = if self.peer.authorizes(&self.scope.namespace) {
            match exec_facts_of(
                &self.reads.stand_ins,
                &self.scope,
                self.bucket,
                facts.policy_stripe0,
                facts.bucket,
            ) {
                Ok(facts) => Some(ExecView::from_facts(
                    self.scope,
                    Some(self.bucket),
                    self.peer,
                    self.peer_admission,
                    facts,
                )),
                // malformed stored state: logged as a failed view read is, and refused 12 (never "not yours")
                Err(e) => {
                    read_failed(&e, &self.scope);
                    None
                }
            }
        } else {
            Some(ExecView::empty(self.scope, self.peer, self.peer_admission))
        };
        // PILOT (D9-4): step 6 over the admitted guard digest, as `permit_over_reads` before the fold
        let pilot = view
            .as_ref()
            .map(|v| PilotView::new(v, Some(self.guard_digest)));
        f(pilot.as_ref().map(|v| v as &dyn ExecAuthority))
    }
}
