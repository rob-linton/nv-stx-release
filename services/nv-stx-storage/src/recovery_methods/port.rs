//! S4.18 T2-1c-2: the product [`CheckpointPort`] over the exec server's [`RepositoryWriter`], blocking on its runtime
//! (the session thread is not a runtime thread).
//!
//! Every CP-019 checkpoint call runs under a `BackupTicket` scope built from a kernel-minted grant
//! (`mint_backup_policy_grant` on a live view of this instance's admission now, the namespace `Active`;
//! `MetadataScope::for_backup_ticket`, SEAM-03 owner ruling of 17 November 2026), self-marked with a fresh `CommitId`,
//! never from a request field. The `bak.checkpoint.accepted`/`.rejected`/`.abandoned` rows are T1 `audit.required`
//! events of the namespace (partition 0), actor `nv-stx-storage` (the kernel decides, SEAM-24 INV-BAK-01).

use std::time::{Duration, Instant};

use nv_stx_backup::proposal::{CheckpointProposal, CheckpointTicket};
use nv_stx_cp_019_tikv_metadata::backup_accept::{AcceptRequest, CheckpointAccept, Verdict};
use nv_stx_cp_019_tikv_metadata::backup_ticket::{AbandonCause, ClosedFacts, TicketClose};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore};
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, err};
use nv_stx_format::record::RecordHeaderV1;
use nv_stx_kernel::authority::mint_backup_policy_grant;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{MdError, MetadataScope, OutboxEventDraft};
use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
use nv_stx_types::id::{AuditEventKind, ClusterId, CommitKind, OutboxEventKind, RequestKind};
use nv_stx_types::scope::NamespaceScope;

use super::{BlockingWriter, CheckpointPort, KernelAcceptance, RepositoryPut, SnapshotRows};
use crate::exec::entropy::OsEntropy;
use crate::exec::repository_write::{AttemptBinding, PutInput, RepositoryWriter};

/// How long one checkpoint metadata call's grant lives.
const TICKET_CALL: Duration = Duration::from_secs(10);

/// A ticket scope's namespace facts for its audit rows.
struct Scoped {
    scope: MetadataScope,
    commit: nv_stx_types::id::CommitId,
    policy_generation: u64,
}

fn code(e: &NvStxError) -> ErrorCode {
    e.code()
}

/// The kernel's backup-policy grant of `ns` on `live` for this instance, living [`TICKET_CALL`] at most: the grant every
/// `BackupTicket` and (S4.18 T4-3d) `RestoreStage` scope is built from. Any refusal (an instance not admitted now, a
/// namespace unknown, of another tenant or not `Active`) is the one concealed answer.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND`.
pub(crate) fn policy_grant(
    live: &dyn nv_stx_kernel::authority::LiveAuthority,
    service: &nv_stx_kernel::authority::LocalService,
    ns: NamespaceScope,
) -> Result<nv_stx_types::context::BackupPolicyGrant, ErrorCode> {
    // SEAM-03 INV-MD-02: the scope comes only from the kernel's grant on the live view
    mint_backup_policy_grant(
        live,
        service,
        ns,
        Deadline::after(Instant::now(), TICKET_CALL),
    )
    .map_err(|_| err::ERR_CONCEALED_NOT_FOUND)
}

impl<S, G> RepositoryWriter<S, G>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    /// A `BackupTicket` scope of `ns` (module docs).
    async fn ticket_scope(&self, ns: NamespaceScope) -> Result<Scoped, ErrorCode> {
        let (grant, commit, policy_generation) = self.live_grant(ns).await?;
        Ok(Scoped {
            scope: MetadataScope::for_backup_ticket(grant, commit, None),
            commit,
            policy_generation,
        })
    }

    /// The kernel's backup-policy grant of `ns` on the live view, a fresh self-marking CommitId and the namespace's
    /// policy generation.
    async fn live_grant(
        &self,
        ns: NamespaceScope,
    ) -> Result<
        (
            nv_stx_types::context::BackupPolicyGrant,
            nv_stx_types::id::CommitId,
            u64,
        ),
        ErrorCode,
    > {
        let live = self
            .reads
            .recovery_live(self.service, &*self.admitted, ns, &[])
            .await
            .map_err(|f| f.error.code())?;
        let policy_generation = live
            .namespace
            .as_ref()
            .map(|n| n.policy_generation.get())
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let grant = policy_grant(&live, &self.service, ns)?;
        let commit = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
            .map_err(|e| NvStxError::from(e).code())?;
        Ok((grant, commit, policy_generation))
    }

    /// (S4.18 T4-3f-2b commit C) A `RestoreAdmin` scope of `ns` with no actor (`MetadataScope::for_restore_admin`), from
    /// the kernel's grant on the live view: storage's own maintenance read of the namespace's open restore after a
    /// restart, never the resume context.
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` (no grant now), the live view's own code.
    pub(crate) async fn restore_admin_scope(
        &self,
        ns: NamespaceScope,
    ) -> Result<MetadataScope, ErrorCode> {
        let (grant, commit, _) = self.live_grant(ns).await?;
        // SEAM-03 INV-MD-02: from the kernel's grant on the live view only; no actor: storage's own maintenance
        Ok(MetadataScope::for_restore_admin(grant, commit, None))
    }

    /// (S4.18 T4-3d) A `RestoreStage` scope of `restore` in `ns` (`MetadataScope::for_restore_stage`), from the kernel's
    /// grant on the live view as [`Self::ticket_scope`], and where its audit rows are written.
    pub(crate) async fn restore_stage_scope(
        &self,
        ns: NamespaceScope,
        restore: nv_stx_types::id::RestoreId,
    ) -> Result<(MetadataScope, AuditAt), ErrorCode> {
        let (grant, commit, policy_generation) = self.live_grant(ns).await?;
        let now_ns = self.stamp.unix_ns().ok_or(err::ERR_INTERNAL)?;
        // SEAM-03 INV-MD-02: the staging scope of this one restore, from the kernel's grant on the live view only
        Ok((
            MetadataScope::for_restore_stage(grant, restore, commit),
            AuditAt {
                node: self.node,
                boot_epoch: self.boot_epoch,
                now_ns,
                commit,
                policy_generation,
            },
        ))
    }

    /// The `audit.required` draft of `details` (kind `kind_code`) about `checkpoint` in `ns`.
    fn audit(
        &self,
        ns: NamespaceScope,
        s: &Scoped,
        kind_code: u32,
        checkpoint: &[u8; 16],
        details: Details,
    ) -> Result<OutboxEventDraft, MdError> {
        let now = self
            .stamp
            .unix_ns()
            .ok_or_else(|| NvStxError::builder(err::ERR_INTERNAL).build())?;
        let at = AuditAt {
            node: self.node,
            boot_epoch: self.boot_epoch,
            now_ns: now,
            commit: s.commit,
            policy_generation: s.policy_generation,
        };
        checkpoint_audit(&at, ns, kind_code, checkpoint, details)
    }

    async fn open_ticket(
        &self,
        ns: NamespaceScope,
        policy: nv_stx_types::id::BackupPolicyId,
    ) -> Result<Option<CheckpointTicket>, ErrorCode> {
        let s = self.ticket_scope(ns).await?;
        self.meta
            .authority()
            .backup_open_ticket(&s.scope, policy)
            .await
            .map_err(|e| code(&e))
    }

    async fn snapshot_page(
        &self,
        b: &AttemptBinding,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<SnapshotRows, ErrorCode> {
        let s = self.ticket_scope(b.ticket.scope).await?;
        let page = self
            .meta
            .authority()
            .backup_snapshot_page(&s.scope, b.policy, b.checkpoint, after, limit, max_bytes)
            .await
            .map_err(|e| {
                // SEAM-24 INV-BAK-05: a fenced lease fails the attempt's read, never a short page
                if e.code() == nv_stx_errors::md::MD_LEASE_FENCED {
                    err::ERR_SNAPSHOT_EXPIRED
                } else {
                    e.code()
                }
            })?;
        Ok(SnapshotRows {
            rows: page.rows,
            next: page.next,
            records: page.records,
        })
    }

    /// (S4.18 T2-1e) CP-019's `backup_record_at` under a `BackupTicket` scope of `b`'s namespace.
    async fn record_at(
        &self,
        b: &AttemptBinding,
        key: &[u8],
    ) -> Result<Option<RecordDirectoryEntry>, ErrorCode> {
        let s = self.ticket_scope(b.ticket.scope).await?;
        self.meta
            .authority()
            .backup_record_at(&s.scope, b.policy, b.checkpoint, key)
            .await
            .map_err(|e| {
                // SEAM-24 INV-BAK-05: a fenced lease fails the attempt's read, never an answer from another snapshot
                if e.code() == nv_stx_errors::md::MD_LEASE_FENCED {
                    err::ERR_SNAPSHOT_EXPIRED
                } else {
                    e.code()
                }
            })
    }

    /// (S4.18 T2-1e) `e`'s record read whole from this node's pools under the namespace's READ scopes, the attempt
    /// being the scopes' capability (as its puts' WRITE scope).
    async fn read_record(
        &self,
        b: &AttemptBinding,
        e: &RecordDirectoryEntry,
    ) -> Result<(RecordHeaderV1, Vec<u8>), ErrorCode> {
        let Some(data) = self.data.get() else {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let scopes = data.backup_read_scopes(&b.ticket.scope, *b.attempt.as_bytes());
        super::fetch::read_whole(&*data.drives, &scopes, e).await
    }

    async fn accept(
        &self,
        b: &AttemptBinding,
        p: &CheckpointProposal,
        k: &KernelAcceptance<'_>,
    ) -> Result<CheckpointAccept, ErrorCode> {
        use nv_stx_telemetry::audit::kinds::{BAK_CHECKPOINT_ACCEPTED, BAK_CHECKPOINT_REJECTED};
        let ns = b.ticket.scope;
        let s = self.ticket_scope(ns).await?;
        let ck = *b.checkpoint.as_bytes();
        let audit = |v: &Verdict| match v {
            Verdict::Accepted(f) => self.audit(
                ns,
                &s,
                BAK_CHECKPOINT_ACCEPTED,
                &ck,
                Details::BakCheckpointAccepted(proto::BakCheckpointAccepted {
                    checkpoint_id: f.checkpoint.as_bytes().to_vec(),
                    policy_id: f.policy.as_bytes().to_vec(),
                    seq: f.seq,
                    kind: f.kind,
                    barrier_ts: f.barrier_ts,
                    vector_digest: f.vector_digest.to_vec(),
                    manifest_digest: f.manifest_digest.to_vec(),
                    bytes: f.bytes,
                    lag_ms: f.lag_ms,
                }),
            ),
            Verdict::Rejected(f) => self.audit(
                ns,
                &s,
                BAK_CHECKPOINT_REJECTED,
                &ck,
                Details::BakCheckpointRejected(closed(f)),
            ),
        };
        self.meta
            .authority()
            .accept_backup_checkpoint(
                &s.scope,
                // SEAM-24 INV-BAK-28: (S4.18 T2-1e-2b) each 0x0B row records its own key version's provider, from
                // the served header (F2); no row without a key version (a plaintext checkpoint)
                AcceptRequest { proposal: p },
                k,
                audit,
            )
            .await
            .map_err(|e| code(&e))
    }

    async fn abandon(&self, b: &AttemptBinding, why: &str) -> Result<TicketClose, ErrorCode> {
        use nv_stx_telemetry::audit::kinds::BAK_CHECKPOINT_ABANDONED;
        let ns = b.ticket.scope;
        let s = self.ticket_scope(ns).await?;
        let ck = *b.checkpoint.as_bytes();
        self.meta
            .authority()
            .abandon_backup_ticket(
                &s.scope,
                b.policy,
                b.checkpoint,
                AbandonCause::Requested { code: why.into() },
                |f: &ClosedFacts| {
                    self.audit(ns, &s, BAK_CHECKPOINT_ABANDONED, &ck, abandoned_details(f))
                },
            )
            .await
            .map_err(|e| code(&e))
    }
}

/// Where and when a `bak.checkpoint.*` audit row is written: this node, its boot, the time and the commit it rides.
pub(crate) struct AuditAt {
    pub(crate) node: [u8; 16],
    pub(crate) boot_epoch: u32,
    pub(crate) now_ns: i64,
    pub(crate) commit: nv_stx_types::id::CommitId,
    pub(crate) policy_generation: u64,
}

/// The T1 `audit.required` draft (partition 0) of `details` (kind `kind_code`) about `checkpoint` in `ns`, actor
/// `nv-stx-storage`: the kernel's own checkpoint rows (the recovery port's and the open's stranded-ticket abandon).
///
/// # Errors
/// `ERR_INTERNAL` when an ID cannot be drawn or the codec refuses the event: nothing commits.
pub(crate) fn checkpoint_audit(
    at: &AuditAt,
    ns: NamespaceScope,
    kind_code: u32,
    checkpoint: &[u8; 16],
    details: Details,
) -> Result<OutboxEventDraft, MdError> {
    kernel_audit(
        at,
        ns,
        kind_code,
        ("checkpoint", checkpoint),
        0,
        proto::audit_outcome::Outcome::Succeeded(proto::Succeeded {}),
        details,
    )
}

/// The T1 `audit.required` draft (partition 0) of `details` (kind `kind_code`, `action`, `outcome`) about the resource
/// `(kind, id)` in `ns`, actor `nv-stx-storage`: [`checkpoint_audit`]'s rows and (S4.18 T4-3d) the kernel's restore
/// staging rows.
///
/// # Errors
/// `ERR_INTERNAL` when an ID cannot be drawn or the codec refuses the event: nothing commits.
pub(crate) fn kernel_audit(
    at: &AuditAt,
    ns: NamespaceScope,
    kind_code: u32,
    resource: (&str, &[u8; 16]),
    action: u32,
    outcome: proto::audit_outcome::Outcome,
    details: Details,
) -> Result<OutboxEventDraft, MdError> {
    audit_by(at, ns, kind_code, resource, action, outcome, details, None)
}

/// (S4.18 T4-3f-2b commit C) [`kernel_audit`] whose actor is `principal` when given (a restart re-drive acts as the
/// restore's requester, nv-stx3's SEAM-18 ruling), the storage kernel otherwise.
///
/// # Errors
/// As [`kernel_audit`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_by(
    at: &AuditAt,
    ns: NamespaceScope,
    kind_code: u32,
    resource: (&str, &[u8; 16]),
    action: u32,
    outcome: proto::audit_outcome::Outcome,
    details: Details,
    principal: Option<nv_stx_types::id::PrincipalId>,
) -> Result<OutboxEventDraft, MdError> {
    use proto::{actor::Actor as ActorForm, audit_source::Source};
    let internal = || NvStxError::builder(err::ERR_INTERNAL).build();
    let mut e = OsEntropy::new();
    let event_id = ids::mint::<Storage, AuditEventKind>(&mut e).map_err(|_| internal())?;
    let outbox = ids::mint::<Storage, OutboxEventKind>(&mut e).map_err(|_| internal())?;
    let request = ids::mint::<Storage, RequestKind>(&mut e).map_err(|_| internal())?;
    let now = at.now_ns;
    let tscope = proto::TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: ns.tenant.as_bytes().to_vec(),
        namespace_id: ns.namespace.as_bytes().to_vec(),
        ..Default::default()
    };
    let event = proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.as_bytes().to_vec(),
        kind_code,
        stream: Some(proto::AuditStreamRef {
            scope: Some(tscope.clone()),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: 0u16.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: now,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: at.node.to_vec(),
                service: "storage".into(),
                boot_epoch: u64::from(at.boot_epoch),
                console_id: Vec::new(),
            })),
        }),
        // SEAM-24 INV-BAK-01: the kernel decides a checkpoint's verdict, never CP-005
        // SEAM-14 INV-AUZ-62: (commit C) a restart re-drive is its requester's act, never storage's
        actor: Some(proto::Actor {
            actor: Some(principal.map_or_else(
                || {
                    ActorForm::System(proto::SystemActor {
                        service: "nv-stx-storage".into(),
                    })
                },
                |p| {
                    ActorForm::Principal(proto::PrincipalActor {
                        principal_id: p.as_bytes().to_vec(),
                        ..Default::default()
                    })
                },
            )),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(tscope),
            resource_kind: resource.0.into(),
            resource_id: resource.1.to_vec(),
        }),
        action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        request_id: request.as_bytes().to_vec(),
        mode: Some(proto::ModeStamp {
            mode: Some(proto::mode_stamp::Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        ..Default::default()
    };
    let data = nv_stx_telemetry::audit::encode(&event).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "recovery: a bak.checkpoint audit event was refused by its codec; nothing commits"
        );
        internal()
    })?;
    Ok(OutboxEventDraft {
        event_id: outbox,
        class: nv_stx_metadata::outbox::EventClass::AuditRequired,
        partition: 0,
        time_ns: now,
        commit_id: Some(at.commit),
        policy_generation: at.policy_generation,
        trace_id: None,
        data,
    })
}

/// The `bak.checkpoint.abandoned` details of a closed checkpoint (the same R35 fields as a rejected one).
pub(crate) fn abandoned_details(f: &ClosedFacts) -> Details {
    let d = closed(f);
    Details::BakCheckpointAbandoned(proto::BakCheckpointAbandoned {
        checkpoint_id: d.checkpoint_id,
        policy_id: d.policy_id,
        seq: d.seq,
        attempt: d.attempt,
        code: d.code,
    })
}

/// The R35 fields of a closed checkpoint.
fn closed(f: &ClosedFacts) -> proto::BakCheckpointRejected {
    proto::BakCheckpointRejected {
        checkpoint_id: f.checkpoint.as_bytes().to_vec(),
        policy_id: f.policy.as_bytes().to_vec(),
        seq: f.seq,
        attempt: f.attempt,
        code: f.code.clone(),
    }
}

impl<S, G> RepositoryPut for BlockingWriter<S, G>
where
    S: PolicyStateStore + Send + Sync,
    G: GuardStandIns + Send + Sync,
{
    fn inline_max(&self) -> u64 {
        self.writer.limits.inline_max
    }
    fn put_stored(
        &self,
        binding: &AttemptBinding,
        input: &PutInput,
    ) -> Result<(nv_stx_backup::wire::Receipt, bool), ErrorCode> {
        self.rt.block_on(self.writer.put(binding, input))
    }
}

impl<S, G> CheckpointPort for BlockingWriter<S, G>
where
    S: PolicyStateStore + Send + Sync,
    G: GuardStandIns + Send + Sync,
{
    fn cluster(&self) -> Option<ClusterId> {
        self.writer.cluster
    }
    fn open_ticket(
        &self,
        scope: &NamespaceScope,
        policy: nv_stx_types::id::BackupPolicyId,
    ) -> Result<Option<CheckpointTicket>, ErrorCode> {
        self.rt.block_on(self.writer.open_ticket(*scope, policy))
    }
    fn snapshot_page(
        &self,
        b: &AttemptBinding,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<SnapshotRows, ErrorCode> {
        self.rt
            .block_on(self.writer.snapshot_page(b, after, limit, max_bytes))
    }
    fn read_stored(&self, b: &AttemptBinding, key: &str) -> Result<Option<Vec<u8>>, ErrorCode> {
        self.rt.block_on(self.writer.read_stored(b, key))
    }
    fn destination(
        &self,
        b: &AttemptBinding,
    ) -> Result<nv_stx_metadata::records::destination::Destination, ErrorCode> {
        self.rt.block_on(self.writer.destination(b))
    }
    fn accept(
        &self,
        b: &AttemptBinding,
        p: &CheckpointProposal,
        k: &KernelAcceptance<'_>,
    ) -> Result<CheckpointAccept, ErrorCode> {
        self.rt.block_on(Box::pin(self.writer.accept(b, p, k)))
    }
    fn abandon(&self, b: &AttemptBinding, code: &str) -> Result<TicketClose, ErrorCode> {
        self.rt.block_on(self.writer.abandon(b, code))
    }
    fn development(&self) -> bool {
        // S4.18 F1: the switch is read afresh at each call (the FetchRecords and rec/ paths too), never cached
        self.writer.development.on()
    }
    fn record_at(
        &self,
        b: &AttemptBinding,
        key: &[u8],
    ) -> Result<Option<RecordDirectoryEntry>, ErrorCode> {
        self.rt.block_on(self.writer.record_at(b, key))
    }
    fn read_record(
        &self,
        b: &AttemptBinding,
        e: &RecordDirectoryEntry,
    ) -> Result<(RecordHeaderV1, Vec<u8>), ErrorCode> {
        self.rt.block_on(self.writer.read_record(b, e))
    }
}
