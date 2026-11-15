//! S3.6 R1 and R2: storage's binding reconcile sweep, the system path that moves a bucket plugin binding's
//! `effective_state` with no operator step (SEAM-16 §3.7.3; SEAM-03 `ScopePurpose::BindingReconcile` (31), nv-stx5's
//! ruling of 15 November 2026; the grant is SEAM-14 owner nv-stx7's of the same day).
//!
//! Exactly two edges, nothing else (the scope gate refuses every other write, `nv_stx_metadata::scope_gate`):
//! - R1 `Pending -> Active` (desired `Enabled`): once the binding's pinned release is staged on this node
//!   ([`ReleaseReady`]) and its tenant installation is usable ([`InstallationUsable`]), with its
//!   `ext.binding.activated` audit event (0x00080010, A1, T1, outbox partition 0) in the same transaction;
//! - R2 `Draining -> Disabled` (desired `Disabled`, mode `drain`): once nothing of the binding is in flight
//!   ([`InFlight`]). Neither the release nor the installation nor the settings are read for it, so a crashed worker, a
//!   missing release or settings a plugin cannot decode never hold a disable back.
//!
//! A `Cancelling`, `Suspended`, `Active` or `Disabled` row is never moved, and a desired state, the settings and the
//! subscriptions are never written (each edge copies the row it read and changes only `effective_state` and the
//! generation). Each edge is one transaction: the bucket's head row read, its bindings read after it (one page), the
//! moving row read again by key with a lock, the next generation inserted (expected absent), the BindingSetHead
//! advanced by one at the revision read, and the `binding.changed` (and, for R1, the audit) event emitted. A concurrent
//! writer of the bucket makes the commit conflict: the lost race writes nothing and the next sweep reads again.
//!
//! When: once after the start replay (a release that landed while storage was down activates then), then every
//! [`SWEEP_TICK`]. Each namespace this node serves gets a grant minted by the kernel from a fresh live view
//! (`mint_binding_reconcile_grant`), revalidated against a new view before every transaction. Bounded: at most
//! [`MAX_NAMESPACES_PER_SWEEP`] namespaces, [`MAX_BUCKETS_PER_SWEEP`] bucket records per namespace (a cursor carries
//! the rest to the next sweep), one page of [`MAX_SCAN_READ`] bindings per bucket and [`MAX_EDGES_PER_NAMESPACE`]
//! edges per namespace. Logs carry counts and IDs only, never settings bytes.
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError, err, md};
use nv_stx_kernel::authority::{
    BindingReconcileGrant, BindingReconcilePass, LiveAuthority, LocalService,
    mint_binding_reconcile_grant, revalidate_binding_reconcile,
};
use nv_stx_metadata::authority::{
    BucketRecordKey, GuardedTxn, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope,
    OutboxEventDraft, PluginBindingKey, ScopedRange, TxnOptions,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::plugin_binding::{
    BindingChanged, BindingSetHead, DesiredState, DisableMode, EffectiveState, PluginBinding,
};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_types::id::{AuditEventId, BindingId, BucketId, CommitId};
use nv_stx_types::scope::NamespaceScope;

use super::entropy::OsEntropy;
use super::outbox_scan::LiveFuture;

/// The sweep's period after the start sweep.
pub(crate) const SWEEP_TICK: Duration = Duration::from_secs(30);
/// Namespaces one sweep visits (in the assignment's order); the rest are logged as skipped.
pub(crate) const MAX_NAMESPACES_PER_SWEEP: usize = 256;
/// BucketRecord `0x03` rows one sweep reads per namespace; a full page leaves a cursor for the next sweep.
pub(crate) const MAX_BUCKETS_PER_SWEEP: u32 = 256;
/// Edges one sweep writes per namespace (each its own transaction).
pub(crate) const MAX_EDGES_PER_NAMESPACE: usize = 64;
/// The grant's requested lifetime (the kernel cuts it to `BINDING_RECONCILE_GRANT_MAX`).
const GRANT_TTL: Duration = Duration::from_secs(30);
/// The sweep as an audit actor and source: this storage instance, never a principal.
const SERVICE: &str = "storage";
/// The `action` of `ext.binding.activated` (`namespaces.buckets.plugin_bindings.create`, the audit-kinds row).
const ACTION_BINDINGS: u32 = 107;
/// The audit target kind of a binding.
const TARGET_KIND: &str = "plugin_binding";

const _: () = assert!(MAX_BUCKETS_PER_SWEEP <= MAX_SCAN_READ);

/// Whether a pinned release is staged on this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Readiness {
    Ready,
    NotReady,
}

/// The one question R1 asks of the release store (INTERIM: nv-stx6's pin and staging function replaces
/// [`StagedReleases`] behind this trait, owner ruling 4 of 15 November 2026).
pub(crate) trait ReleaseReady: Send + Sync {
    /// Whether the release `pin` names is staged here.
    fn ready(&self, pin: &[u8; 32]) -> Readiness;
}

/// INTERIM (until nv-stx6's staging function): a release is staged when `<root>/<64 lowercase hex>/` is a directory,
/// not a symlink, and not group- or other-writable (`InstallRelease` writes it only after the SEAM-19 verification).
pub(crate) struct StagedReleases {
    pub(crate) root: PathBuf,
}

impl StagedReleases {
    /// The node's releases directory (`nv_stx_config::bootstrap::INTERIM_RELEASES_DIR`).
    pub(crate) fn node() -> Self {
        Self {
            root: PathBuf::from(nv_stx_config::bootstrap::INTERIM_RELEASES_DIR),
        }
    }
}

impl ReleaseReady for StagedReleases {
    fn ready(&self, pin: &[u8; 32]) -> Readiness {
        use std::fmt::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        if pin.iter().all(|b| *b == 0) {
            return Readiness::NotReady;
        }
        let mut hex = String::with_capacity(64);
        for b in pin {
            let _ = write!(hex, "{b:02x}");
        }
        // SEAM-16 INV-EXT-39: never followed through a link; an unreadable entry is not staged
        match std::fs::symlink_metadata(self.root.join(hex)) {
            Ok(m) if m.is_dir() && m.permissions().mode() & 0o022 == 0 => Readiness::Ready,
            _ => Readiness::NotReady,
        }
    }
}

/// Whether a binding's tenant installation is usable now. The read is in the edge's own transaction, so the
/// replacement reads the TenantInstallation `0x07` row of the binding's own tenant with a lock (the gate already admits
/// exactly that read).
pub(crate) trait InstallationUsable: Send + Sync {
    /// Whether `binding`'s installation (`installation_id` at `installation_generation`) is usable.
    fn usable<T: GuardedTxn + Send>(
        &self,
        t: &mut T,
        binding: &PluginBinding,
    ) -> impl Future<Output = Result<bool, MdError>> + Send;
}

/// INTERIM (until nv-stx6's TenantInstallation `0x07` record, PR/s27-binding-create, lands on main): no installation
/// record exists to read, so no installation is usable and R1 activates nothing (fail closed).
pub(crate) struct NoInstallationRecord;

impl InstallationUsable for NoInstallationRecord {
    async fn usable<T: GuardedTxn + Send>(
        &self,
        _t: &mut T,
        _binding: &PluginBinding,
    ) -> Result<bool, MdError> {
        Ok(false)
    }
}

/// Whether nothing of a binding generation is in flight (R2's one condition).
pub(crate) trait InFlight: Send + Sync {
    fn idle(&self, bucket: BucketId, binding: BindingId, generation: u64) -> bool;
}

/// INTERIM: storage attaches no worker to a binding generation it tracks (a draining binding takes no new dispatch,
/// `binding_gate`), so nothing is counted in flight; a worker registry replaces it.
pub(crate) struct NoWorkerAttached;

impl InFlight for NoWorkerAttached {
    fn idle(&self, _bucket: BucketId, _binding: BindingId, _generation: u64) -> bool {
        true
    }
}

/// The live views the sweep mints and revalidates against.
pub(crate) trait ReconcileLive: Send + Sync {
    /// This storage instance (the grant's minter).
    fn local(&self) -> LocalService;
    /// The namespaces this node is assigned now.
    fn served(&self) -> Vec<NamespaceScope>;
    /// A fresh live view of `scope`, whose `serves` reads the assignment now.
    fn live(&self, scope: NamespaceScope) -> LiveFuture<'_>;
}

/// A live view with the node's assignment added (`LiveAuthority::serves`); the rest is the inner view's.
pub(crate) struct ServedLive<L> {
    pub(crate) inner: L,
    pub(crate) served: Vec<NamespaceScope>,
}

impl<L: LiveAuthority> LiveAuthority for ServedLive<L> {
    fn admission(
        &self,
        service: &nv_stx_types::topology::ServiceInstanceRef,
    ) -> Option<nv_stx_types::context::AdmissionRef> {
        self.inner.admission(service)
    }
    fn namespace(&self, scope: &NamespaceScope) -> Option<nv_stx_kernel::authority::LiveNamespace> {
        self.inner.namespace(scope)
    }
    fn endpoint(
        &self,
        scope: &NamespaceScope,
        endpoint: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        self.inner.endpoint(scope, endpoint)
    }
    fn bucket(
        &self,
        scope: &NamespaceScope,
        bucket: BucketId,
    ) -> Option<nv_stx_types::context::BucketContext> {
        self.inner.bucket(scope, bucket)
    }
    fn serves(&self, scope: &NamespaceScope) -> bool {
        self.served.contains(scope)
    }
}

/// The edge one transaction wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Edge {
    /// R1: `Pending -> Active`, at the new generation.
    Activated(BindingId, u64),
    /// R2: `Draining -> Disabled`, at the new generation.
    Disabled(BindingId, u64),
}

/// One sweep's counts (logged; tests read them).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Swept {
    pub(crate) namespaces: usize,
    pub(crate) buckets: usize,
    pub(crate) activated: usize,
    pub(crate) disabled: usize,
    /// Commits that lost to a concurrent writer of the bucket (nothing written).
    pub(crate) lost: usize,
    /// Namespaces with no grant (no live view, or the mint or a revalidation refused).
    pub(crate) refused: usize,
    /// Reads or commits that failed (retried on the next sweep).
    pub(crate) failed: usize,
}

/// Why one edge's transaction wrote nothing.
enum Stop {
    /// The grant was refused at revalidation: the namespace stops for this sweep.
    Refused(NvStxError),
    /// The commit conflicted: a concurrent writer moved the bucket first.
    Lost,
    Failed(NvStxError),
}

/// The sweep, with its per-namespace bucket cursors.
pub(crate) struct Reconciler<U> {
    pub(crate) ready: Box<dyn ReleaseReady>,
    pub(crate) usable: U,
    pub(crate) in_flight: Box<dyn InFlight>,
    /// The audit `boot_epoch` of this process (the S1 spool's; 0 when it did not open).
    pub(crate) boot_epoch: u32,
    cursors: Mutex<HashMap<NamespaceScope, BucketId>>,
}

impl<U: InstallationUsable> Reconciler<U> {
    pub(crate) fn new(
        ready: Box<dyn ReleaseReady>,
        usable: U,
        in_flight: Box<dyn InFlight>,
        boot_epoch: u32,
    ) -> Self {
        Self {
            ready,
            usable,
            in_flight,
            boot_epoch,
            cursors: Mutex::new(HashMap::new()),
        }
    }

    /// One sweep over every namespace `port` says this node serves (module doc).
    pub(crate) async fn sweep<M: MetadataAuthority>(
        &self,
        md: &M,
        port: &dyn ReconcileLive,
        why: &'static str,
    ) -> Swept {
        let served = port.served();
        let mut swept = Swept::default();
        if served.len() > MAX_NAMESPACES_PER_SWEEP {
            tracing::warn!(
                served = served.len(),
                visited = MAX_NAMESPACES_PER_SWEEP,
                "binding reconcile: more served namespaces than one sweep visits"
            );
        }
        for scope in served.into_iter().take(MAX_NAMESPACES_PER_SWEEP) {
            self.sweep_namespace(md, port, scope, &mut swept).await;
            swept.namespaces = swept.namespaces.saturating_add(1);
        }
        tracing::info!(
            sweep = why,
            namespaces = swept.namespaces,
            buckets = swept.buckets,
            activated = swept.activated,
            disabled = swept.disabled,
            lost = swept.lost,
            refused = swept.refused,
            failed = swept.failed,
            "binding reconcile: sweep done"
        );
        swept
    }

    async fn sweep_namespace<M: MetadataAuthority>(
        &self,
        md: &M,
        port: &dyn ReconcileLive,
        scope: NamespaceScope,
        swept: &mut Swept,
    ) {
        let local = port.local();
        let live = match port.live(scope).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(namespace = %scope.namespace, code = %e.code(),
                    "binding reconcile: the namespace's live view was not read");
                swept.refused = swept.refused.saturating_add(1);
                return;
            }
        };
        // SEAM-14 INV-AUZ-30: the kernel mints from the live view only (admitted, Active, served by this node)
        let grant = match mint_binding_reconcile_grant(
            &*live,
            &local,
            scope,
            Deadline::after(Instant::now(), GRANT_TTL),
        ) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(namespace = %scope.namespace, code = %NvStxError::from(e).code(),
                    "binding reconcile: no grant for the namespace");
                swept.refused = swept.refused.saturating_add(1);
                return;
            }
        };
        let buckets = match self.bucket_page(md, port, &grant).await {
            Ok(b) => b,
            Err(Stop::Refused(e)) => {
                refused(&grant, &e);
                swept.refused = swept.refused.saturating_add(1);
                return;
            }
            Err(Stop::Lost | Stop::Failed(_)) => {
                swept.failed = swept.failed.saturating_add(1);
                return;
            }
        };
        let mut edges = 0usize;
        for bucket in buckets {
            swept.buckets = swept.buckets.saturating_add(1);
            while edges < MAX_EDGES_PER_NAMESPACE {
                match self.one_edge(md, port, &grant, bucket).await {
                    Ok(None) => break,
                    Ok(Some(edge)) => {
                        edges = edges.saturating_add(1);
                        match edge {
                            Edge::Activated(b, g) => {
                                swept.activated = swept.activated.saturating_add(1);
                                tracing::info!(namespace = %scope.namespace, bucket = %bucket, binding = %b,
                                    generation = g, "binding reconcile: Pending -> Active");
                            }
                            Edge::Disabled(b, g) => {
                                swept.disabled = swept.disabled.saturating_add(1);
                                tracing::info!(namespace = %scope.namespace, bucket = %bucket, binding = %b,
                                    generation = g, "binding reconcile: Draining -> Disabled");
                            }
                        }
                    }
                    Err(Stop::Lost) => {
                        swept.lost = swept.lost.saturating_add(1);
                        break;
                    }
                    Err(Stop::Failed(e)) => {
                        tracing::warn!(namespace = %scope.namespace, bucket = %bucket, code = %e.code(),
                            "binding reconcile: the bucket's transaction failed; the next sweep reads it again");
                        swept.failed = swept.failed.saturating_add(1);
                        break;
                    }
                    Err(Stop::Refused(e)) => {
                        refused(&grant, &e);
                        swept.refused = swept.refused.saturating_add(1);
                        return;
                    }
                }
            }
        }
    }

    /// The grant revalidated against a fresh view, then the scope of one transaction under it.
    async fn batch_scope(
        &self,
        port: &dyn ReconcileLive,
        grant: &BindingReconcileGrant,
    ) -> Result<(MetadataScope, CommitId), Stop> {
        let live = port.live(grant.scope()).await.map_err(Stop::Failed)?;
        // SEAM-14 INV-AUZ-30: revalidated before every batch (admission, Active, served, epoch, policy, deadline)
        let pass: BindingReconcilePass<'_> =
            revalidate_binding_reconcile(&*live, &port.local(), grant)
                .map_err(|e| Stop::Refused(e.into()))?;
        let commit = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::CommitKind,
        >(&mut OsEntropy::new())
        .map_err(|e| Stop::Failed(e.into()))?;
        Ok((MetadataScope::for_binding_reconcile(pass, commit), commit))
    }

    /// The namespace's next page of bucket IDs after its cursor (read only, rolled back).
    async fn bucket_page<M: MetadataAuthority>(
        &self,
        md: &M,
        port: &dyn ReconcileLive,
        grant: &BindingReconcileGrant,
    ) -> Result<Vec<BucketId>, Stop> {
        let (scope, _) = self.batch_scope(port, grant).await?;
        let mut t = md
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .map_err(Stop::Failed)?;
        let after = self
            .cursors
            .lock()
            .ok()
            .and_then(|c| c.get(&grant.scope()).copied());
        let range = ScopedRange::<BucketRecord>::family();
        let range = match after {
            Some(b) => range.after(BucketRecordKey { bucket: b }),
            None => range,
        };
        let rows = t.scan(&range, MAX_BUCKETS_PER_SWEEP).await;
        let _ = t.rollback().await;
        let rows = rows.map_err(Stop::Failed)?;
        let full = rows.len() >= usize::try_from(MAX_BUCKETS_PER_SWEEP).unwrap_or(usize::MAX);
        let buckets: Vec<BucketId> = rows.into_iter().map(|(k, _)| k.bucket).collect();
        if let Ok(mut c) = self.cursors.lock() {
            match buckets.last() {
                Some(last) if full => {
                    c.insert(grant.scope(), *last);
                }
                _ => {
                    c.remove(&grant.scope());
                }
            }
        }
        Ok(buckets)
    }

    /// At most one edge of `bucket`, in its own transaction (module doc).
    async fn one_edge<M: MetadataAuthority>(
        &self,
        md: &M,
        port: &dyn ReconcileLive,
        grant: &BindingReconcileGrant,
        bucket: BucketId,
    ) -> Result<Option<Edge>, Stop> {
        let (scope, commit) = self.batch_scope(port, grant).await?;
        let mut t = md
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .map_err(Stop::Failed)?;
        let staged = self
            .stage_edge(&mut t, grant, port.local(), bucket, commit)
            .await;
        match staged {
            Ok(Some(edge)) => match t.commit(None).await {
                Ok(_) => Ok(Some(edge)),
                // SEAM-03 INV-MD-16: a concurrent writer of the bucket won; this one wrote nothing
                Err(e) if e.code() == md::MD_CONFLICT => Err(Stop::Lost),
                Err(e) => Err(Stop::Failed(e)),
            },
            Ok(None) => {
                let _ = t.rollback().await;
                Ok(None)
            }
            Err(e) => {
                let _ = t.rollback().await;
                Err(Stop::Failed(e))
            }
        }
    }

    /// Stages in `t` the first edge `bucket`'s latest binding rows allow, if any: the next generation, the head's
    /// compare-and-set and the events. Answers the edge staged (the caller commits it).
    ///
    /// # Errors
    /// A read's, a write's or an encoding's.
    pub(crate) async fn stage_edge<T: GuardedTxn + Send>(
        &self,
        t: &mut T,
        grant: &BindingReconcileGrant,
        local: LocalService,
        bucket: BucketId,
        commit: CommitId,
    ) -> Result<Option<Edge>, MdError> {
        let head_key = PluginBindingKey::head(bucket);
        let Some(head) = t.get::<BindingSetHead>(&head_key).await? else {
            // R23: no head row, no binding (a stray one is the reader's MD_VALUE_MALFORMED, never moved here)
            return Ok(None);
        };
        let rows = t
            .scan(
                &ScopedRange::<PluginBinding>::lead(&bucket).after(head_key),
                MAX_SCAN_READ,
            )
            .await?;
        // the latest generation of each binding (keys sort by inverse generation; the max is kept either way)
        let mut latest: BTreeMap<[u8; 16], (BindingId, u64, PluginBinding)> = BTreeMap::new();
        for (k, v) in rows {
            let Some(id) = k.binding_id() else { continue };
            let g = k.generation();
            match latest.get(id.as_bytes()) {
                Some((_, have, _)) if *have >= g => {}
                _ => {
                    latest.insert(*id.as_bytes(), (id, g, v.record));
                }
            }
        }
        for (id, generation, b) in latest.into_values() {
            let edge = match (b.desired(), b.effective()) {
                (Ok(DesiredState::Enabled), Ok(EffectiveState::Pending)) => {
                    let Ok(release) = b.release() else { continue };
                    if self.ready.ready(&release) != Readiness::Ready
                        || !self.usable.usable(t, &b).await?
                    {
                        continue;
                    }
                    EffectiveState::Active
                }
                // R2: never the release, the installation or the settings
                (Ok(DesiredState::Disabled), Ok(EffectiveState::Draining))
                    if b.disable_mode == DisableMode::Drain as i32
                        && self.in_flight.idle(bucket, id, generation) =>
                {
                    EffectiveState::Disabled
                }
                _ => continue,
            };
            // the row read again by key, locked: the base of the next generation (the gate compares against it)
            let key = PluginBindingKey::binding(bucket, id, generation)?;
            let Some(old) = t.get_for_update::<PluginBinding>(&key).await? else {
                continue;
            };
            let next = generation
                .checked_add(1)
                .ok_or_else(|| NvStxError::builder(md::MD_VALUE_MALFORMED).build())?;
            let set_generation = head
                .record
                .binding_set_generation
                .checked_add(1)
                .ok_or_else(|| NvStxError::builder(md::MD_VALUE_MALFORMED).build())?;
            let mut new = old.record.clone();
            new.generation = next;
            new.effective_state = edge as i32;
            new.reason = 0;
            t.put_if_revision(&PluginBindingKey::binding(bucket, id, next)?, &new, None)?;
            t.put_if_revision(
                &head_key,
                &BindingSetHead {
                    binding_set_generation: set_generation,
                },
                Some(head.revision),
            )?;
            let now_ns = now_ns();
            let policy_generation = grant.policy_generation().get();
            let mut entropy = OsEntropy::new();
            let mut outbox_id = || {
                nv_stx_kernel::ids::mint::<
                    nv_stx_kernel::ids::Storage,
                    nv_stx_types::id::OutboxEventKind,
                >(&mut entropy)
            };
            let changed = BindingChanged {
                bucket,
                binding: id,
                binding_generation: next,
                binding_set_generation: set_generation,
                desired: if edge == EffectiveState::Active {
                    DesiredState::Enabled
                } else {
                    DesiredState::Disabled
                },
                disable_mode: if edge == EffectiveState::Active {
                    DisableMode::Unspecified
                } else {
                    DisableMode::Drain
                },
            };
            let mut events = vec![OutboxEventDraft {
                event_id: outbox_id().map_err(NvStxError::from)?,
                class: EventClass::BindingChanged,
                partition: 0,
                time_ns: now_ns,
                commit_id: Some(commit),
                policy_generation,
                trace_id: None,
                data: changed.encode()?.to_vec(),
            }];
            if edge == EffectiveState::Active {
                let audit_id = nv_stx_kernel::ids::mint::<
                    nv_stx_kernel::ids::Storage,
                    nv_stx_types::id::AuditEventKind,
                >(&mut OsEntropy::new())
                .map_err(NvStxError::from)?;
                let data = activated_event(grant, local, self.boot_epoch, id, audit_id, now_ns)?;
                events.push(OutboxEventDraft {
                    event_id: outbox_id().map_err(NvStxError::from)?,
                    class: EventClass::AuditRequired,
                    partition: 0,
                    time_ns: now_ns,
                    commit_id: Some(commit),
                    policy_generation,
                    trace_id: None,
                    data,
                });
            }
            // SEAM-18 INV-TEL-54: the audit event is in the transaction of the write it records (T1, partition 0)
            t.emit_all(events).await?;
            return Ok(Some(if edge == EffectiveState::Active {
                Edge::Activated(id, next)
            } else {
                Edge::Disabled(id, next)
            }));
        }
        Ok(None)
    }
}

/// Logs a grant refused at revalidation: the namespace and its epoch, and the actor (this storage instance).
fn refused(grant: &BindingReconcileGrant, e: &NvStxError) {
    tracing::warn!(
        namespace = %grant.namespace(),
        namespace_epoch = grant.namespace_epoch().get(),
        actor = ?grant.minted_by(),
        code = %e.code(),
        "binding reconcile: the grant was refused at revalidation; the namespace waits for the next sweep"
    );
}

/// The events' `time_ns` and the audit `occurred_unix_ns`: the host's wall clock, labelled `ClockState::Unqualified`
/// (advisory; no decision reads it), as the S1 records'.
fn now_ns() -> i64 {
    super::audit_s1::wall_ns()
}

/// The `ext.binding.activated` (0x00080010) event of `binding` in `grant`'s namespace: the system actor (this storage
/// instance), stream T1 partition 0, target the binding, no details (IDs only, never settings).
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault).
pub(crate) fn activated_event(
    grant: &BindingReconcileGrant,
    local: LocalService,
    boot_epoch: u32,
    binding: BindingId,
    event_id: AuditEventId,
    now_ns: i64,
) -> Result<Vec<u8>, NvStxError> {
    use nv_stx_telemetry::audit::kinds::EXT_BINDING_ACTIVATED;
    use nv_stx_telemetry::audit::proto::{
        self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: grant.tenant().as_bytes().to_vec(),
        namespace_id: grant.namespace().as_bytes().to_vec(),
        ..Default::default()
    };
    let ev = AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.as_bytes().to_vec(),
        kind_code: EXT_BINDING_ACTIVATED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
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
                node_id: local.issuer.node.as_bytes().to_vec(),
                service: SERVICE.into(),
                boot_epoch: u64::from(boot_epoch),
                console_id: Vec::new(),
            })),
        }),
        // the sweep itself, never a principal (no route caused it)
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: SERVICE.into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: TARGET_KIND.into(),
            resource_id: binding.as_bytes().to_vec(),
        }),
        action: ACTION_BINDINGS,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: None,
        ..Default::default()
    };
    nv_stx_telemetry::audit::encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "binding reconcile: the ext.binding.activated audit event was refused by its codec"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

#[cfg(test)]
mod tests;
