//! S2.7 task 3 slice 3e: the shipped binding resolver (SEAM-16 §3.7.3, §3.21, §12.2; WP-D1-07 task 3). It replaces the
//! zero-plugin host in every build that can create a binding (INV-EXT-79): a product start installs it
//! ([`super::serve::ExecHost::with_resolver`]).
//!
//! A bucket's Active binding resolves to one supervised worker: the binding's release, read from the node's release
//! store ([`crate::releases`]), runs as `nvstx-worker@<slot>` under a storage slot uid from
//! `nv_stx_config::worker_slots`, launched by the systemd unit launcher with the binding's settings. Rules:
//! - **One worker per key** (INV-EXT-29, INV-EXT-59): each entry serves one `WorkerKey` (binding, generation, release)
//!   with that binding's settings; a new generation or release ends the old worker before its slot is reused. Two
//!   bindings never share a worker, so a binding of one tenant never runs under another's release or settings.
//! - **Bounded slots**: at most [`MAX_WORKERS`] at once. A binding with no entry takes a free slot, else the least
//!   recently used idle entry's (its worker is ended first). With every slot busy the request is refused
//!   `EXT_PROVIDER_UNAVAILABLE`, never served by another binding's worker.
//! - **Fail closed** (INV-EXT-18, INV-EXT-39): a release not on this node is `EXT_PROVIDER_MISSING`; a tree that fails
//!   a rule, a launch that fails, or a worker that crashes or misses its deadline refuses with the supervisor's code.
//! - **Unbound buckets** take the empty plan before anything here is asked: no lookup, launch or worker RPC
//!   (INV-EXT-38; the callers in `put_admit`).
//! - **Grant** (S3.8, INV-EXT-14): a worker's host grant is the capabilities its release requests that the operator's
//!   `[plugins] capabilities` also names, and the worker unit implements (`HostGrant::of`). No input adds one: an
//!   unrequested or ungranted capability is never granted, and with none every host call is denied.
//! - **Binding state** (S85, SEAM-16 §3.12.4): a worker granted `state.private` gets its own binding's product state
//!   store ([`super::binding_state_store`]) in its grant, scoped to the tenant, namespace and bucket the request scope
//!   read the binding under and to the binding itself; a launch for any other key gets none. Without a source (no
//!   metadata authority) or without those names, the store is absent and a binding-private state call answers
//!   `EXT_UNSUPPORTED`, as before.
//!
//! The resolver never reads metadata: the bucket's records decide which binding runs (`binding_gate`), and this module
//! only turns that binding into its worker. Ending a replaced or evicted worker runs systemd's kill and stop while the
//! resolver's lock is held (bounded by systemctl's own deadline).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_extension::broker::meters::PluginMeters;
use nv_stx_extension::sandbox::unit_launch::PinnedExecutable;
use nv_stx_extension::supervisor::{
    BindingConfigOffer, LiveWorker, WorkerKey, WorkerLauncher, WorkerSupervisor,
};
use nv_stx_extension_api::dispatch::{
    BindingRef, CandidateView, HookDispatcher, MetadataView, PrePublishOutcome, WindowView,
};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::plan::{PlanOperation, PlanRef};
use nv_stx_types::context::RequestContext;

use super::binding_gate::Bound;
use super::binding_state_store::{StateBinding, StateSource};
use crate::releases::ReleaseStore;

/// The most workers storage runs at once: the 7-worker ceiling of packaging/README.md (storage's pool with lb gates
/// on), until a preset field carries it.
pub(crate) const MAX_WORKERS: usize = 7;

/// Makes the launcher of one slot for one release's executable.
pub(crate) trait SlotLaunch: Send + Sync {
    /// The launcher of slot `slot` serving `exe`, its workers granted `granted` (the release's requests the operator
    /// grants; module doc) and (S85) `state`, their binding's private state when `state.private` is granted.
    ///
    /// # Errors
    /// Why no launcher exists for the slot (a uid outside the pool).
    fn launcher(
        &self,
        slot: u32,
        exe: PinnedExecutable,
        granted: Vec<String>,
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError>;
}

/// The production slots: storage's `nvstx-worker@<uid>` units through systemd and polkit ([`crate::workers::POOL`]).
pub(crate) struct SystemdSlots;

impl SlotLaunch for SystemdSlots {
    fn launcher(
        &self,
        slot: u32,
        exe: PinnedExecutable,
        granted: Vec<String>,
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError> {
        use nv_stx_extension::sandbox::unit_launch::systemd::{SystemdLauncher, WorkerUnits};
        SystemdLauncher::for_release(WorkerUnits::system(crate::workers::POOL), slot, exe)
            .map(|l| match grant_of(granted, state) {
                Some(g) => l.with_grants(g),
                None => l,
            })
            .map(|l| Box::new(l) as Box<dyn WorkerLauncher>)
            .map_err(|e| {
                tracing::error!(slot, error = ?e, "resolver: no launcher for a storage slot");
                ExtError::ProviderUnavailable
            })
    }
}

/// (S85) A worker's binding state: the binding the store serves and the source that opens it at each launch.
#[derive(Clone)]
pub(crate) struct StateGrant {
    at: StateBinding,
    source: Arc<dyn StateSource>,
}

impl StateGrant {
    /// The store of `key`'s worker: this grant's binding's own, only for a key of that binding in that namespace.
    fn for_key(
        &self,
        key: &WorkerKey,
    ) -> Option<Box<dyn nv_stx_extension::broker::state::StateStore>> {
        // SEAM-16 INV-EXT-29: a worker serves one binding; another key never gets this binding's state
        (key.binding == *self.at.binding.as_bytes()
            && key.namespace == Some(*self.at.namespace.as_bytes()))
        .then(|| self.source.open(self.at))
    }
}

/// (S3.8) The unit's host grant of `granted` (the release's requests the operator grants): `None` when nothing is
/// granted, so no grant is installed and every host call is denied, as before S3.8. (S85) With `state`, a launch of
/// that binding's key also gets its state store (installed only if `state.private` is granted, `HostGrant::with_state`).
pub(crate) fn grant_of(
    granted: Vec<String>,
    state: Option<StateGrant>,
) -> Option<nv_stx_extension::sandbox::unit_launch::systemd::GrantResolver> {
    use nv_stx_extension::sandbox::unit_launch::HostGrant;
    if granted.is_empty() {
        return None;
    }
    // SEAM-16 INV-EXT-15: no egress on this route (no destinations are configured for it)
    Some(Arc::new(move |key| {
        let g = HostGrant::of(&granted, None);
        Some(match state.as_ref().and_then(|s| s.for_key(key)) {
            Some(store) => g.with_state(store),
            None => g,
        })
    }))
}

/// A boxed launcher as the supervisor's launcher type.
pub(crate) struct DynLauncher(Box<dyn WorkerLauncher>);

impl WorkerLauncher for DynLauncher {
    fn launch(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        self.0.launch(key, config)
    }
}

struct Entry {
    key: WorkerKey,
    slot: u32,
    supervisor: Arc<WorkerSupervisor<DynLauncher>>,
    used: u64,
}

struct State {
    entries: Vec<Entry>,
    free: Vec<u32>,
    tick: u64,
    /// S3.4: set by [`Resolver::stop_all`]; no worker is started after it.
    stopped: bool,
}

/// The binding resolver (module doc).
pub(crate) struct Resolver {
    store: Arc<dyn ReleaseStore>,
    slots: Arc<dyn SlotLaunch>,
    /// The operator's grant (`[plugins] capabilities`; module doc).
    operator: Vec<String>,
    state: Mutex<State>,
    /// S3.3 (WP-D2-03 task 1): the node bound gates mint receipts on ([`Self::with_node`]); `None` mints none.
    node: Option<nv_stx_types::id::NodeId>,
    /// S3.4 (XO MAJOR, 19 November 2026): the broker's plugin-work counters, attached to every binding supervisor
    /// this resolver creates; `None` counts nothing (no assigned producer, SEAM-25 owner ruling B2 as amended).
    meters: Option<Arc<PluginMeters>>,
    /// S3.4 T5: each bound bucket's `plugin_jobs` held by PUTs in flight ([`super::put_admit::ProcessingSlots`]).
    jobs: super::put_admit::ProcessingSlots,
    /// (S85) Opens a binding's product state store; `None` opens none (module doc).
    states: Option<Arc<dyn StateSource>>,
}

impl Resolver {
    /// A resolver over `store`, launching through `slots` on the slot uids `uids` (at most [`MAX_WORKERS`] of them).
    pub(crate) fn new(
        store: Arc<dyn ReleaseStore>,
        slots: Arc<dyn SlotLaunch>,
        uids: impl IntoIterator<Item = u32>,
    ) -> Self {
        let mut free: Vec<u32> = uids.into_iter().take(MAX_WORKERS).collect();
        // popped from the end: the lowest uid first
        free.reverse();
        Resolver {
            store,
            slots,
            operator: Vec::new(),
            state: Mutex::new(State {
                entries: Vec::new(),
                free,
                tick: 0,
                stopped: false,
            }),
            node: None,
            meters: None,
            jobs: super::put_admit::ProcessingSlots::default(),
            states: None,
        }
    }

    /// (S85) Opens each `state.private` worker's binding state through `states` (module doc).
    #[must_use]
    pub(crate) fn with_state_source(mut self, states: Option<Arc<dyn StateSource>>) -> Self {
        self.states = states;
        self
    }

    /// (S85) The state grant of binding `b` granted `granted`: `Some` only with a source, `state.private` granted and
    /// the tenant, namespace and bucket its request scope read it under (never defaulted).
    fn state_grant(&self, b: &Bound, granted: &[String]) -> Option<StateGrant> {
        use nv_stx_types::id::{BindingId, BucketId, NamespaceId, TenantId};
        let source = self.states.as_ref()?;
        if !granted.iter().any(|c| c == "state.private") {
            return None;
        }
        let at = (|| {
            Some(StateBinding {
                tenant: TenantId::from_bytes(b.tenant?).ok()?,
                namespace: NamespaceId::from_bytes(b.namespace?).ok()?,
                bucket: BucketId::from_bytes(b.bucket?).ok()?,
                binding: BindingId::from_bytes(b.binding).ok()?,
            })
        })();
        let Some(at) = at else {
            tracing::warn!(
                "resolver: a binding granted state.private names no tenant or bucket; its worker gets no state store"
            );
            return None;
        };
        Some(StateGrant {
            at,
            source: Arc::clone(source),
        })
    }

    /// S3.3 (WP-D2-03 task 1): bound `object.pre-publish` gates mint their receipts on `node` (this process's node).
    #[must_use]
    pub(crate) fn with_node(mut self, node: nv_stx_types::id::NodeId) -> Self {
        self.node = Some(node);
        self
    }

    /// The node bound gates mint receipts on; `None` mints none.
    pub(crate) fn node(&self) -> Option<nv_stx_types::id::NodeId> {
        self.node
    }

    /// Counts every binding worker's calls in `meters` (S3.4; each call charged by [`BoundWorker`] from the kernel's
    /// context, SEAM-16 INV-EXT-61).
    #[must_use]
    pub(crate) fn with_meters(mut self, meters: Option<Arc<PluginMeters>>) -> Self {
        self.meters = meters;
        self
    }

    /// S3.4 T5: the `plugin_jobs` slots this process's PUTs hold.
    pub(crate) fn jobs(&self) -> &super::put_admit::ProcessingSlots {
        &self.jobs
    }

    /// This resolver with the operator's grant `capabilities` (`[plugins] capabilities`; module doc).
    #[must_use]
    pub(crate) fn with_operator_grant(mut self, capabilities: Vec<String>) -> Self {
        self.operator = capabilities;
        self
    }

    /// The product resolver: `store`'s releases on storage's first [`MAX_WORKERS`] slots, through systemd, under the
    /// operator's grant `capabilities`.
    pub(crate) fn product(store: Arc<dyn ReleaseStore>, capabilities: Vec<String>) -> Self {
        Self::new(
            store,
            Arc::new(SystemdSlots),
            nv_stx_config::worker_slots::SlotUid::all()
                .map(nv_stx_config::worker_slots::SlotUid::get),
        )
        .with_operator_grant(capabilities)
    }

    /// The worker of the binding `b` (module rules): its entry, or a new one on a free or evicted slot.
    ///
    /// # Errors
    /// `ProviderMissing` when the release is not on this node; `ProviderUnavailable` when the binding names no
    /// namespace, its tree fails a rule, the slot has no launcher, the binding's previous worker is still serving, or
    /// every slot is busy.
    pub(crate) fn bound(&self, b: &Bound) -> Result<BoundWorker, ExtError> {
        // SEAM-16 INV-EXT-15: a worker's egress is scoped to the verified request's namespace; without one nothing is
        // looked up or launched (never a default, never a worker keyed to another namespace)
        let Some(namespace) = b.namespace else {
            return Err(ExtError::ProviderUnavailable);
        };
        let key = WorkerKey {
            binding: b.binding,
            generation: b.generation,
            digest: b.release,
            namespace: Some(namespace),
        };
        let config = b
            .settings
            .as_ref()
            .map_or_else(BindingConfigOffer::default, |s| BindingConfigOffer {
                settings_json: s.clone(),
            });
        if let Some(w) = self.running(&key, &config)? {
            return Ok(w);
        }
        // the release's tree is read with the lock released (SEAM-16 INV-EXT-39: missing is never a pass)
        let release = self.store.plugin(&b.release).map_err(|c| {
            if c == nv_stx_errors::ext::EXT_PROVIDER_MISSING {
                ExtError::ProviderMissing
            } else {
                ExtError::ProviderUnavailable
            }
        })?;
        let mut s = self
            .state
            .lock()
            .map_err(|_| ExtError::ProviderUnavailable)?;
        // S3.4 (SEAM-25 owner condition (b)): after the stop no supervisor is created, so none counts after the final
        // seal
        if s.stopped {
            return Err(ExtError::ProviderUnavailable);
        }
        s.tick = s.tick.wrapping_add(1);
        let tick = s.tick;
        // another request may have started it meanwhile
        if let Some(e) = s.entries.iter_mut().find(|e| e.key == key) {
            e.used = tick;
            return Ok(BoundWorker {
                supervisor: Arc::clone(&e.supervisor),
                key,
                config,
            });
        }
        // SEAM-16 INV-EXT-29: another generation or release of this binding ends its worker before its slot serves
        // the new key; one still serving refuses this request (transient, fail closed)
        let slot = match s.entries.iter().position(|e| e.key.binding == key.binding) {
            Some(i) if Arc::strong_count(&s.entries[i].supervisor) > 1 => {
                return Err(ExtError::ProviderUnavailable);
            }
            Some(i) => s.entries.swap_remove(i).slot,
            None => match s.free.pop() {
                Some(slot) => slot,
                None => {
                    let idle = s
                        .entries
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| Arc::strong_count(&e.supervisor) == 1)
                        .min_by_key(|(_, e)| e.used)
                        .map(|(i, _)| i);
                    let Some(i) = idle else {
                        tracing::warn!(
                            max = MAX_WORKERS,
                            "resolver: every worker slot is serving; the request is refused"
                        );
                        return Err(ExtError::ProviderUnavailable);
                    };
                    // dropping the entry's supervisor ends its worker's unit
                    s.entries.swap_remove(i).slot
                }
            },
        };
        // SEAM-16 INV-EXT-14: the release's requests the operator grants, never more
        let granted: Vec<String> = release
            .capabilities
            .into_iter()
            .filter(|c| self.operator.contains(c))
            .collect();
        // (S85) its binding's state store when state.private is granted
        let state = self.state_grant(b, &granted);
        let launcher = match self.slots.launcher(slot, release.exe, granted, state) {
            Ok(l) => l,
            Err(e) => {
                s.free.push(slot);
                return Err(e);
            }
        };
        let supervisor = WorkerSupervisor::new(DynLauncher(launcher));
        // S3.4: the one producer storage built, on every binding supervisor (counted only with a charge)
        let supervisor = Arc::new(match &self.meters {
            Some(m) => supervisor.with_meters(Arc::clone(m)),
            None => supervisor,
        });
        s.entries.push(Entry {
            key,
            slot,
            supervisor: Arc::clone(&supervisor),
            used: tick,
        });
        Ok(BoundWorker {
            supervisor,
            key,
            config,
        })
    }

    /// The running entry of `key`, marked used; `None` when there is none.
    fn running(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Option<BoundWorker>, ExtError> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| ExtError::ProviderUnavailable)?;
        s.tick = s.tick.wrapping_add(1);
        let tick = s.tick;
        Ok(s.entries.iter_mut().find(|e| e.key == *key).map(|e| {
            e.used = tick;
            BoundWorker {
                supervisor: Arc::clone(&e.supervisor),
                key: *key,
                config: config.clone(),
            }
        }))
    }

    /// S3.4 (SEAM-25 owner condition (b), 19 November 2026): the graceful stop, before the plugin-work producer's final
    /// seal. No worker is started after it ([`Self::bound`] refuses `ProviderUnavailable`); each running entry is
    /// taken out, its in-flight calls (a [`BoundWorker`] still held) are waited for up to `join` in all, and its worker
    /// is ended. A call still running past `join` is logged here once; if it ends after the final seal, the producer
    /// refuses its count (SEAM-25 INV-BIL-04, the broker's WARN): it is never counted outside a checkpoint. Returns the
    /// number of workers ended.
    pub(crate) fn stop_all(&self, join: Duration) -> usize {
        let entries = {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.stopped = true;
            let entries = std::mem::take(&mut s.entries);
            s.free.extend(entries.iter().map(|e| e.slot));
            entries
        };
        let until = Instant::now() + join;
        let mut busy: usize = 0;
        let ended = entries.len();
        for e in entries {
            while Arc::strong_count(&e.supervisor) > 1 && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            if Arc::strong_count(&e.supervisor) > 1 {
                busy = busy.saturating_add(1);
            }
            e.supervisor.stop();
        }
        if busy > 0 {
            tracing::warn!(
                busy,
                join_ms = u64::try_from(join.as_millis()).unwrap_or(u64::MAX),
                "resolver: binding calls outlived the stop; a count after the final seal is refused, never added"
            );
        }
        ended
    }

    /// The slots in use, by binding (tests and diagnostics).
    #[cfg(test)]
    pub(crate) fn slots_in_use(&self) -> Vec<([u8; 16], u32)> {
        self.state.lock().map_or_else(
            |_| Vec::new(),
            |s| s.entries.iter().map(|e| (e.key.binding, e.slot)).collect(),
        )
    }
}

/// One binding's worker, as the gate a request runs (put.admit, put.inspect, get.admit, object.pre-publish). The worker
/// key and settings travel with it, so a call never runs under another binding's key or settings.
pub(crate) struct BoundWorker {
    supervisor: Arc<WorkerSupervisor<DynLauncher>>,
    key: WorkerKey,
    config: BindingConfigOffer,
}

impl BoundWorker {
    /// The release digest the worker pins (the `ext.hook` span's package).
    pub(crate) fn release(&self) -> [u8; 32] {
        self.key.digest
    }
}

impl HookDispatcher for BoundWorker {
    fn plan(&self, _ctx: &RequestContext, _op: PlanOperation) -> Result<PlanRef, ExtError> {
        // a metadata gate the caller runs before Accepted, not a pipeline step
        Ok(PlanRef::Empty)
    }

    // S3.8 correlated state: the request's hooks share its context (SEAM-16 §3.11), on this binding's supervisor
    fn metadata_gate(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        self.supervisor
            .gate_request(&self.key, &self.config, ctx, hook, input, deadline)
    }

    fn metadata_gate_bound(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
        binding: BindingRef<'_>,
    ) -> Result<GateOutcome, ExtError> {
        // SEAM-16 INV-EXT-29: this worker serves its own binding only
        if binding.binding != self.key.binding || binding.generation != self.key.generation {
            return Err(ExtError::ProviderUnavailable);
        }
        self.metadata_gate(ctx, hook, input, deadline)
    }

    fn pre_publish(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        self.supervisor
            .pre_publish_request(&self.key, &self.config, ctx, hook, input, deadline)
    }

    // S3.8: put.inspect under this binding's own key and settings, in the request's context
    fn inspect_window(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: WindowView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        self.supervisor
            .inspect_request(&self.key, &self.config, ctx, hook, input, deadline)
    }
}

#[cfg(test)]
pub(crate) mod tests;
