//! S4.18 T5-1: the product [`ExportPort`] over the exec server's [`RepositoryWriter`] handles, blocking on its runtime
//! (the session thread is not a runtime thread).
//!
//! - **CP-019 calls** (`export_record`, `export_page`, `close_export`) run under a `BackupTicket` scope of a
//!   kernel-minted grant on a live view of this instance's admission now (`port.rs`'s rule), never a request field.
//! - **Package objects** are published as `port.rs` publishes repository objects (module docs of
//!   `exec::repository_write`, steps 3-6), into the export's destination bucket under its export root, by the export
//!   writer principal ([`export_writer_principal`]: its own hash domain, so it is never a checkpoint attempt's writer).
//!   The publication is admitted on the locked rows of the source checkpoint (`Accepted`, this policy and checkpoint),
//!   the policy and the Destination as the pre-read named them, and no binding set on the bucket; the ExportRecord is
//!   read `Open` (unexpired) before the publication and re-read by the close, which is the export's revocation point.
//! - **Pool payloads** (S4.18 T5-1b) are read through the exec server's GET engine (`DataPath::export_payload`): one
//!   export-read context per object from [`BlockingWriter::export_read_context`] (the kernel's
//!   `mint_export_read_context`, op `EXPORT_READ` `0x7F05`, its only call site), `VersionSelector::Generation` of the
//!   version the page named, in the snapshot held at the export's own `T` (`HeldSnapshot::at_export`, from the live
//!   ExportRecord under the `BackupTicket` scope). A fenced or expired lease is `ERR_SNAPSHOT_EXPIRED`, never an empty
//!   read.

use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_backup::wire::ExportPut;
use nv_stx_cp_019_tikv_metadata::backup_export::{
    ExportClose, ExportOutcome, ExportPageRows, ExportedObject,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::HeldSnapshot;
use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore};
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, bak, err, io, lk, md};
use nv_stx_kernel::authority::{
    BackupTicketAuthority, JobAuthorityRead, OwnedBucket, mint_backup_policy_grant,
    mint_backup_write_context,
};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    BackupPolicyKey, BackupStateKey, CheckpointKey, DestinationKey, GuardedTxn as _,
    MetadataAuthority, MetadataScope, ObjectHeadKey, ObjectVersionKey, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::backup_policy::BackupPolicy;
use nv_stx_metadata::records::backup_state::{CheckpointState, ExportRecord, ExportState};
use nv_stx_metadata::records::destination::Destination;
use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
use nv_stx_object_io::pipeline::engine::{PutCondition, PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::publication::{
    BackupRows, PublishBackup, PublishRequest, RetentionJudgement,
};
use nv_stx_types::DomainError;
use nv_stx_types::context::{RequestContext, StorageFormatVersion};
use nv_stx_types::id::{
    AuditEventKind, BackupPolicyId, BucketId, CheckpointId, CommitKind, ExportId,
    InternalGenerationId, InternalGenerationKind, ManifestKind, OutboxEventKind, PrincipalId,
    RequestKind, StagingLeaseKind,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::profile::NamespaceProfileRef;
use nv_stx_types::scope::{BucketScope, NamespaceScope};

use super::{ExportBinding, ExportPort, is_repository_or_package_key};
use crate::exec::entropy::OsEntropy;
use crate::exec::put::Publish;
use crate::exec::repository_write::{existing_answer, loopback, principal_of, stored_bytes};
use crate::exec::route_put::{MdPublisher, committed_at_ns, ingest_derived, ordered_at_ns};
use crate::recovery_methods::BlockingWriter;

/// How long one export metadata call's grant, or one package publication, lives.
const CALL: Duration = Duration::from_secs(10);
/// How long one pool payload read's export-read context lives (at most the kernel's `EXPORT_READ_MAX_DEADLINE`, 30 s,
/// the SEAM-14 owner's condition C5).
const PAYLOAD_READ: Duration = Duration::from_secs(30);
/// The export writer principal's hash domain (the backup writer's is `nvstx-bak-writer-principal-v1`).
const PRINCIPAL_DOMAIN: &[u8] = b"nvstx-exp-writer-principal-v1";

/// The export writer principal of `export` in `scope`: the first 16 bytes of
/// SHA-256("nvstx-exp-writer-principal-v1" ‖ tenant ‖ namespace ‖ export), every field fixed-width. `None` for an
/// all-zero result.
pub(crate) fn export_writer_principal(
    scope: &NamespaceScope,
    export: &ExportId,
) -> Option<PrincipalId> {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    c.update(PRINCIPAL_DOMAIN);
    c.update(scope.tenant.as_bytes());
    c.update(scope.namespace.as_bytes());
    c.update(export.as_bytes());
    let d = c.finish();
    principal_of(d.as_ref().get(..16)?.try_into().ok()?)
}

/// The rows a package publication is admitted on (module docs).
#[derive(Debug)]
pub(crate) struct ExportRows {
    pub(crate) policy_id: BackupPolicyId,
    pub(crate) checkpoint: CheckpointId,
    pub(crate) seq: u64,
    pub(crate) policy: BackupPolicy,
    pub(crate) destination: Destination,
}

impl ExportRows {
    /// The decision on the locked rows.
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` for a source checkpoint not `Accepted` as named, or a policy or Destination that
    /// changed; `BAK_DESTINATION_NOT_QUALIFIED` for a bucket with a binding set.
    pub(crate) fn decide(&self, rows: &BackupRows<'_>) -> Result<(), ErrorCode> {
        let gone = err::ERR_CONCEALED_NOT_FOUND;
        // SEAM-24 INV-BAK-20: an export is of an accepted checkpoint of this policy only
        let ck = rows.checkpoint.ok_or(gone)?;
        if ck.state != CheckpointState::Accepted as i32
            || ck.checkpoint_id.as_slice() != self.checkpoint.as_bytes()
            || ck.policy_id.as_slice() != self.policy_id.as_bytes()
            || ck.seq != self.seq
        {
            return Err(gone);
        }
        if rows.policy != Some(&self.policy) || rows.destination != Some(&self.destination) {
            return Err(gone);
        }
        // SEAM-05 INV-IO-31: as for every repository object, a bucket with any binding refuses (fail closed)
        if rows.binding_head.is_some() {
            return Err(bak::BAK_DESTINATION_NOT_QUALIFIED);
        }
        Ok(())
    }
}

impl PublishBackup for ExportRows {
    fn state(&self) -> BackupStateKey {
        BackupStateKey {
            policy: self.policy_id,
        }
    }
    fn policy(&self) -> BackupPolicyKey {
        BackupPolicyKey {
            policy: self.policy_id,
        }
    }
    fn destination(&self) -> DestinationKey {
        let mut dest_id = [0u8; 16];
        if let Some(b) = self.destination.dest_id.get(..16) {
            dest_id.copy_from_slice(b);
        }
        DestinationKey { dest_id }
    }
    fn checkpoint(&self) -> Option<CheckpointKey> {
        Some(CheckpointKey {
            checkpoint: self.checkpoint,
        })
    }
    fn admit(&self, rows: &BackupRows<'_>) -> Result<(), NvStxError> {
        self.decide(rows).map_err(|code| {
            tracing::warn!(code = ?code, checkpoint = ?self.checkpoint, "recovery: an export object is refused on its rows");
            NvStxError::builder(code).build()
        })
    }
}

/// A CP-019 export read's refusal as the answer's code.
fn snapshot_code(e: &NvStxError) -> ErrorCode {
    // SEAM-24 INV-BAK-05: a fenced lease fails the read, never a short page or an empty answer
    if e.code() == md::MD_LEASE_FENCED {
        err::ERR_SNAPSHOT_EXPIRED
    } else {
        e.code()
    }
}

/// A context the kernel refused to mint, as the answer's code.
fn mint_refused(e: DomainError) -> ErrorCode {
    match e {
        DomainError::StaleGeneration => lk::LK_NAMESPACE_EPOCH_STALE,
        _ => err::ERR_CONCEALED_NOT_FOUND,
    }
}

/// One package object's write target.
struct Target {
    ctx: Arc<RequestContext>,
    bucket: BucketId,
    key: ObjectKey,
    rows: ExportRows,
    entropy: OsEntropy,
}

/// The current head and version of `key` in `bucket`, read under `ctx` (the head compare).
async fn read_current<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    bucket: BucketId,
    key: &ObjectKey,
) -> Result<(Option<ObjectHead>, Option<ObjectVersion>), NvStxError> {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let read = async {
        let head = txn
            .get::<ObjectHead>(&ObjectHeadKey {
                bucket,
                key: key.clone(),
            })
            .await?
            .map(|v| v.record);
        let version = match head
            .as_ref()
            .and_then(|h| <[u8; 16]>::try_from(h.current.as_slice()).ok())
            .and_then(|g| InternalGenerationId::from_bytes(g).ok())
        {
            Some(generation) => txn
                .get::<ObjectVersion>(&ObjectVersionKey {
                    bucket,
                    key: key.clone(),
                    generation,
                })
                .await?
                .map(|v| v.record),
            None => None,
        };
        Ok::<_, NvStxError>((head, version))
    }
    .await;
    // read only: nothing to commit
    let _ = txn.rollback().await;
    read
}

impl<S, G> BlockingWriter<S, G>
where
    S: PolicyStateStore + Send + Sync,
    G: GuardStandIns + Send + Sync,
{
    /// A `BackupTicket` scope of `ns` and the namespace's live profile (module docs).
    async fn export_scope(
        &self,
        ns: NamespaceScope,
    ) -> Result<(MetadataScope, NamespaceProfileRef), ErrorCode> {
        let w = &self.writer;
        let live = w
            .reads
            .recovery_live(w.service, &*w.admitted, ns, &[])
            .await
            .map_err(|f| f.error.code())?;
        let profile = live
            .namespace
            .as_ref()
            .map(|n| n.profile)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // SEAM-03 INV-MD-02: the scope comes only from the kernel's grant on the live view
        let grant =
            mint_backup_policy_grant(&live, &w.service, ns, Deadline::after(Instant::now(), CALL))
                .map_err(|_| err::ERR_CONCEALED_NOT_FOUND)?;
        let commit = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
            .map_err(|e| NvStxError::from(e).code())?;
        Ok((
            MetadataScope::for_backup_ticket(grant, commit, None),
            profile,
        ))
    }

    /// The write target of bucket key `key` of export `export` (module docs).
    async fn target(
        &self,
        b: &ExportBinding,
        export: ExportId,
        key: &str,
    ) -> Result<Target, ErrorCode> {
        let w = &self.writer;
        let scope = b.scope;
        let want = b.bucket().to_owned();
        let named = std::cell::Cell::new(true);
        let view = w
            .reads
            .backup_write_target(&scope, b.policy, |d| {
                let p = loopback(d, w.development.on()).ok()?;
                // SEAM-24 INV-BAK-27: the export root's bucket is the policy's Destination's, as the open named it
                named.set(p.bucket.as_str() == want);
                Some(p.bucket)
            })
            .await
            .map_err(|_| md::MD_AUTHORITY_UNAVAILABLE)?
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        if !named.get() {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        }
        let key =
            ObjectKey::from_wire_bytes(key.as_bytes()).map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
        let (Some(ns), Some(context)) = (view.facts.namespace.clone(), view.facts.bucket.clone())
        else {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        let bucket = context.bucket;
        let fresh = JobAuthorityRead {
            profile: NamespaceProfileRef {
                profile_id: ns.profile_id,
                profile_version: ns.profile_version,
                trust_class: ns.trust_class,
            },
            policy_generation: ns.policy_generation,
            storage_format: StorageFormatVersion(ns.storage_format_version.get()),
            namespace_epoch: ns.namespace_epoch,
            bucket: OwnedBucket {
                scope: BucketScope { ns: scope, bucket },
                context,
            },
        };
        let principal = export_writer_principal(&scope, &export).ok_or(err::ERR_INTERNAL)?;
        let cluster = w.cluster.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let mut entropy = OsEntropy::new();
        let request_id = ids::mint::<Storage, RequestKind>(&mut entropy)
            .map_err(|e| NvStxError::from(e).code())?;
        let ctx = mint_backup_write_context(
            &w.service,
            BackupTicketAuthority {
                scope,
                namespace_epoch: b.epoch,
                authority: AuthorityScope::Cluster(cluster),
                principal,
            },
            fresh,
            request_id,
            Deadline::after(Instant::now(), CALL),
        )
        .map_err(mint_refused)?;
        Ok(Target {
            ctx,
            bucket,
            key,
            rows: ExportRows {
                policy_id: b.policy,
                checkpoint: b.checkpoint,
                seq: b.seq,
                policy: view.policy,
                destination: view.destination,
            },
            entropy,
        })
    }

    /// The ExportRecord now, required `Open` and unexpired (the pre-read before a package publication).
    async fn open_record(
        &self,
        b: &ExportBinding,
        export: ExportId,
    ) -> Result<ExportRecord, ErrorCode> {
        let (s, _) = self.export_scope(b.scope).await?;
        let r = self
            .writer
            .meta
            .authority()
            .export_record(&s, export)
            .await
            .map_err(|e| e.code())?
            .filter(|r| r.state == ExportState::Open as i32)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let now = self
            .writer
            .reads
            .fresh_ts(&b.scope)
            .await
            .ok()
            .flatten()
            .map(nv_stx_cp_019_tikv_metadata::gc_safepoint::physical_ms)
            .ok_or(md::MD_AUTHORITY_UNAVAILABLE)?;
        // SEAM-24 INV-BAK-05: an expired export's snapshot is fenced; PD TSO physical time, never a wall clock
        if now >= r.expires_at_tso_ms {
            return Err(err::ERR_SNAPSHOT_EXPIRED);
        }
        Ok(r)
    }

    /// (S4.18 T5-1b) The export-read context of one pool payload read of bucket `bucket` in the export's namespace
    /// `scope`, valid until `deadline` (at most 30 s away): the kernel's `mint_export_read_context` on a live view of
    /// this instance's admission now (storage admitted, `scope` the live namespace, `bucket` owned by it, access Read,
    /// no grant or capability). The ONE place the export mints it.
    ///
    /// # Errors
    /// The registered code to answer; until part A lands, `ERR_FEATURE_PLANNED` (no pool payload is read).
    #[allow(
        clippy::unused_async,
        reason = "T5-1b part A: the mint reads the live view asynchronously"
    )]
    async fn export_read_context(
        &self,
        scope: NamespaceScope,
        bucket: BucketId,
        deadline: Deadline,
    ) -> Result<Arc<RequestContext>, ErrorCode> {
        use nv_stx_types::id::IdEntropy as _;
        let w = &self.writer;
        // SEAM-14 INV-AUZ-13: (nv-stx7's C5) the instance's own admitted cluster; none refuses the read
        let cluster = w.cluster.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let live = w
            .reads
            .recovery_live(w.service, &*w.admitted, scope, &[bucket])
            .await
            .map_err(|f| f.error.code())?;
        let mut request = [0u8; 16];
        OsEntropy::new()
            .fill(&mut request)
            .map_err(|_| err::ERR_INTERNAL)?;
        let request =
            nv_stx_types::id::RequestId::from_bytes(request).map_err(|_| err::ERR_INTERNAL)?;
        // SEAM-14 INV-AUZ-13: (nv-stx7's C1-C7) the one call site of the export-read mint (check-layers pins it here)
        nv_stx_kernel::authority::mint_export_read_context(
            &live, &w.service, scope, cluster, bucket, request, deadline,
        )
        .map_err(|e| {
            tracing::warn!(
                namespace = %scope.namespace,
                request_id = ?request,
                error = ?e,
                "export: the export-read mint was refused"
            );
            match e {
                DomainError::StaleGeneration => nv_stx_errors::auz::AUZ_POLICY_CHANGED,
                _ => err::ERR_CONCEALED_NOT_FOUND,
            }
        })
    }

    /// (S4.18 T5-1b) The decoded payload of pool object `o` of `export` (module docs "Pool payloads").
    async fn pool_payload(
        &self,
        b: &ExportBinding,
        export: ExportId,
        o: &ExportedObject,
        max: u64,
    ) -> Result<Vec<u8>, ErrorCode> {
        let w = &self.writer;
        let deadline = Deadline::after(Instant::now(), PAYLOAD_READ);
        let ctx = self
            .export_read_context(b.scope, o.bucket, deadline)
            .await
            .inspect_err(|code| {
                // (nv-stx7's SEAM-14 condition C7) a refused mint is audited by namespace and export, never by key
                tracing::warn!(
                    export = %export.to_text(),
                    tenant = %b.scope.tenant.to_text(),
                    namespace = %b.scope.namespace.to_text(),
                    code = ?code,
                    "recovery: an export-read context was refused"
                );
            })?;
        let Some(data) = w.data.get() else {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let key = ObjectKey::from_wire_bytes(&o.key).map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
        let (s, _) = self.export_scope(b.scope).await?;
        // SEAM-24 INV-BAK-20: (design (a)/(b)) the snapshot is the export's own T, from its live owner-checked record
        let held = HeldSnapshot::at_export(w.meta.authority(), &s, export)
            .await
            .map_err(|e| snapshot_code(&e))?;
        data.export_payload(
            ctx,
            o.bucket,
            key,
            o.generation,
            &w.executions,
            crate::meta_serve::HeldView(held),
            max,
        )
        .await
    }

    async fn put_object(
        &self,
        b: &ExportBinding,
        export: ExportId,
        key: &str,
        bytes: &[u8],
        sha256: &[u8; 32],
    ) -> Result<ExportPut, ErrorCode> {
        let w = &self.writer;
        self.open_record(b, export).await?;
        let Target {
            ctx,
            bucket,
            key: okey,
            rows,
            mut entropy,
        } = self.target(b, export, key).await?;
        // SEAM-15 INV-KEY-01: a selected encryption with no key consumer refuses, never plaintext
        let encrypted = ctx.bucket().is_some_and(|c| {
            !matches!(
                c.encryption.mode,
                nv_stx_types::context::EncryptionSummary::None
            )
        });
        if w.keys.admit(encrypted).is_err() {
            return Err(err::ERR_FEATURE_NOT_INSTALLED);
        }
        // SEAM-21 INV-ADM-02: the bucket-limits decision before any write; a failed read fails closed
        let quota = nv_stx_object_io::pipeline::quota::derived(w.meta.authority(), &ctx, bucket)
            .await
            .map_err(|e| e.code())?;
        let Some(data) = w.data.get() else {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let cap = *export.as_bytes();
        let store_scope = data.write_scope(&ctx, cap).map_err(|r| r.code())?;
        // SEAM-05 INV-IO-45: (S6.21 gap 3e fence audit, HIGH) an export package object is a key writer: fenced as a
        // client PUT on the normal path is, before its commit time, and held until its publication ended, so it never
        // publishes over (or ahead of) an answered, unpublished one-sync PUT of its key, and no PUT of the key is
        // answered early meanwhile. A fence that does not clear within the bound refuses retryably (nothing written)
        let _fence = crate::exec::bench_ack::fence_key_writer(
            w.bench.as_ref(),
            bucket,
            okey.as_bytes(),
            ctx.deadline(),
        )
        .map_err(|e| e.code())?;
        let ordered = w.bench.as_ref().is_some_and(|x| x.object_meta());
        let committed = if ordered {
            match w.reads.fresh_ts(&b.scope).await {
                Ok(Some(ts)) => ordered_at_ns(ts),
                _ => return Err(md::MD_AUTHORITY_UNAVAILABLE),
            }
        } else {
            committed_at_ns(
                w.stamp
                    .unix_ns()
                    .ok_or(nv_stx_errors::auz::AUZ_TIME_UNTRUSTED)?,
            )
        };
        let publisher = MdPublisher(
            w.meta.authority(),
            Some((&*w.reclaim, cap)),
            None,
            Some(&*w.sealer),
            None,
            w.index.as_deref(),
            w.metering,
        );
        let mint = |e: DomainError| NvStxError::from(e).code();
        let len = u64::try_from(bytes.len()).map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
        let generation =
            ids::mint::<Storage, InternalGenerationKind>(&mut entropy).map_err(mint)?;
        let commit_id = ids::mint::<Storage, CommitKind>(&mut entropy).map_err(mint)?;
        let manifest_id = ids::mint::<Storage, ManifestKind>(&mut entropy).map_err(mint)?;
        let lease = ids::mint::<Storage, StagingLeaseKind>(&mut entropy).map_err(mint)?;
        let put = PutRequest {
            bucket,
            key: okey.clone(),
            len,
            // SEAM-24 INV-BAK-22: write-once; an existing object is compared, never replaced
            conditional: PutCondition::IfNoneMatchAny,
            generation,
            metadata: PutMetadata::default(),
            expected_head: None,
        };
        // SEAM-05 INV-IO-04: the derived-output ingest is inline only; a body past B4 writes no record
        let ready = Box::pin(ingest_derived(
            &ctx,
            &*data.drives,
            store_scope,
            &put,
            &w.limits,
            lease,
            bytes,
            &mut entropy,
        ))
        .await
        .map_err(|e| e.code())?;
        let (Some(inline), Some(etag)) = (ready.inline(), ready.inline_etag()) else {
            return Err(err::ERR_LIMIT_EXCEEDED);
        };
        // SEAM-05 INV-IO-19: the kernel's own digest of the stored bytes is the one carried
        if ready.sha256() != Some(sha256) {
            return Err(bak::BAK_REPOSITORY_INTEGRITY);
        }
        let verdict = ready.kernel_verdict(commit_id);
        let (Ok(audit_event_id), Ok(outbox_event_id), Ok(handoff_event_id)) = (
            ids::mint::<Storage, AuditEventKind>(&mut entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut entropy),
        ) else {
            return Err(err::ERR_INTERNAL);
        };
        let req = PublishRequest {
            ctx: &ctx,
            put: &put,
            // SEAM-06 INV-LK-22: G11 in the transaction with no qualified time, as a repository object's
            retention: RetentionJudgement::InTransaction(None),
            verdict: &verdict,
            commit_id,
            manifest_id,
            receipts: &[],
            key_refs: ready.key_refs(),
            lease_guard: None,
            inline: Some(inline),
            etag: etag.clone(),
            committed_at_ns: committed,
            tso_ordered: ordered,
            placement_generation: nv_stx_types::generation::PlacementGeneration::FIRST.get(),
            chunks: &[],
            // SEAM-05 INV-IO-48: E11, the publication's io.object.published row, actor = the export writer
            audit_event_id,
            outbox_event_id,
            handoff_event_id,
            staged_event_id: None,
            answered: false,
            committed_event_id: None,
            metering_event_id: None,
            quota,
            gate: None,
            job: None,
            backup: Some(&rows),
            versioning: None,
            writer: None,
            ec: None,
            copies: None,
            release: None,
            held_marker: false,
            coverage: None,
            dedup: None,
        };
        let answered = match Box::pin(publisher.publish(&req)).await {
            Ok(out) if out.generation == generation => etag,
            Ok(_) => return Err(err::ERR_INTERNAL),
            Err(e) if e.code() == io::IO_PRECONDITION_FAILED => {
                let (head, version) = read_current(w.meta.authority(), &ctx, bucket, &okey)
                    .await
                    .map_err(|e| e.code())?;
                existing_answer(head.as_ref(), version.as_ref(), len, sha256)?.etag
            }
            Err(e) => return Err(e.code()),
        };
        tracing::info!(export = %export.to_text(), key, "recovery: an export object is stored");
        Ok(ExportPut {
            path: key.to_owned(),
            size: len,
            sha256: sha256.to_vec(),
            etag: String::from_utf8_lossy(&answered).into_owned(),
        })
    }

    async fn stored(
        &self,
        b: &ExportBinding,
        export: ExportId,
        key: &str,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        let t = self.target(b, export, key).await?;
        let (head, version) = read_current(self.writer.meta.authority(), &t.ctx, t.bucket, &t.key)
            .await
            .map_err(|e| e.code())?;
        Ok(stored_bytes(head.as_ref(), version))
    }
}

impl<S, G> ExportPort for BlockingWriter<S, G>
where
    S: PolicyStateStore + Send + Sync,
    G: GuardStandIns + Send + Sync,
{
    fn node(&self) -> [u8; 16] {
        self.writer.node
    }
    fn record(
        &self,
        b: &ExportBinding,
        export: ExportId,
    ) -> Result<(Option<ExportRecord>, NamespaceProfileRef), ErrorCode> {
        self.rt.block_on(async {
            let (s, profile) = self.export_scope(b.scope).await?;
            let r = self
                .writer
                .meta
                .authority()
                .export_record(&s, export)
                .await
                .map_err(|e| e.code())?;
            Ok((r, profile))
        })
    }
    fn page(
        &self,
        b: &ExportBinding,
        export: ExportId,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<ExportPageRows, ErrorCode> {
        self.rt.block_on(async {
            let (s, _) = self.export_scope(b.scope).await?;
            self.writer
                .meta
                .authority()
                .export_page(&s, export, after, limit, max_bytes)
                .await
                .map_err(|e| snapshot_code(&e))
        })
    }
    fn object_max(&self) -> u32 {
        // SEAM-24 INV-BAK-20: (the owner's ruling (a)) the OpenCheckpoint answer's own derivation, no second min()
        crate::exec::repository_write::ticket_object_max(
            crate::recovery_methods::RepositoryPut::inline_max(self),
        )
    }
    fn oversize(&self, b: &ExportBinding, export: ExportId, limit: u64) -> Result<u64, ErrorCode> {
        self.rt.block_on(async {
            let (s, _) = self.export_scope(b.scope).await?;
            let destination = b.bucket().as_bytes();
            self.writer
                .meta
                .authority()
                .export_oversize(&s, export, limit, |bucket: &[u8], key: &[u8]| {
                    bucket == destination && is_repository_or_package_key(key)
                })
                .await
                .map_err(|e| snapshot_code(&e))
        })
    }
    fn payload(
        &self,
        b: &ExportBinding,
        export: ExportId,
        o: &ExportedObject,
        max: u64,
    ) -> Result<Vec<u8>, ErrorCode> {
        self.rt
            .block_on(Box::pin(self.pool_payload(b, export, o, max)))
    }
    fn leased(&self, b: &ExportBinding, export: ExportId) -> Result<(), ErrorCode> {
        self.rt.block_on(async {
            let (s, _) = self.export_scope(b.scope).await?;
            self.writer
                .meta
                .authority()
                .export_leased(&s, export)
                .await
                .map(|_| ())
                .map_err(|e| snapshot_code(&e))
        })
    }
    fn put(
        &self,
        b: &ExportBinding,
        export: ExportId,
        key: &str,
        bytes: &[u8],
        sha256: &[u8; 32],
    ) -> Result<ExportPut, ErrorCode> {
        self.rt
            .block_on(Box::pin(self.put_object(b, export, key, bytes, sha256)))
    }
    fn read_stored(
        &self,
        b: &ExportBinding,
        export: ExportId,
        key: &str,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        self.rt.block_on(self.stored(b, export, key))
    }
    fn close(
        &self,
        b: &ExportBinding,
        export: ExportId,
        outcome: ExportOutcome,
    ) -> Result<ExportClose, ErrorCode> {
        self.rt.block_on(async {
            let (s, _) = self.export_scope(b.scope).await?;
            self.writer
                .meta
                .authority()
                .close_export(&s, export, outcome)
                .await
                .map_err(|e| e.code())
        })
    }
}
