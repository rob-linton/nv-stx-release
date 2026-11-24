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
//! - **Withdrawn releases** (the SEAM-19 ruling of 20 November 2026, nv-stx3, (ii)): every dispatch first checks that
//!   its binding's release is not withdrawn (`ReleaseStore::refuse_withdrawn`: one `fstatat` beneath a held
//!   directory), before a warm worker is reused or a new one launched; a withdrawn release is refused
//!   `EXT_PROVIDER_UNAVAILABLE` and its workers are retired ([`Resolver::retire`]): calls in flight finish, then the
//!   workers end and are never reused.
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
    /// The launcher of slot `slot` serving `exe`, whose worker's host grant holds at most `capabilities` (S4.23 task 5):
    /// the release's requests the operator grants (S3.8; module doc), and (S85) `state`, their binding's private state
    /// when `state.private` is granted.
    ///
    /// # Errors
    /// Why no launcher exists for the slot (a uid outside the pool).
    fn launcher(
        &self,
        slot: u32,
        exe: PinnedExecutable,
        capabilities: &[String],
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError>;
}

/// (S4.23 task 5) The operator's webhook destinations and the TLS trust they are reached under (the product
/// `[webhook_egress]` table, read once at start): the most any worker's egress reaches.
pub(crate) type WebhookReach = (
    Arc<nv_stx_extension::broker::egress::WebhookDestinations>,
    nv_stx_extension::broker::egress::EgressNet,
);

/// (S4.23 task 5) The reach of the validated table `table` (`[webhook_egress]`, or `[dev_worker]`'s destinations): each
/// destination's key and the trust anchors read once, at start, by the broker's reader. `Err` (a file that cannot be
/// read, a destination the broker refuses) stops the start, so no worker runs without the reach it was configured
/// with; the message names the rule and the destination, never the key or the URL.
pub(crate) fn webhook_reach(
    table: &str,
    h: &crate::config::DevWebhooks,
) -> std::io::Result<WebhookReach> {
    use nv_stx_extension::broker::egress::{
        EgressNet, WebhookDestination, WebhookDestinations, webhook_files,
    };
    use nv_stx_types::generation::ConfigGeneration;
    use nv_stx_types::id::NamespaceId;
    let invalid = |what: &str, why: &dyn std::fmt::Display| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("[{table}] {what}: {why}"),
        )
    };
    let mut items = Vec::with_capacity(h.destinations.len());
    for d in &h.destinations {
        let what = format!("webhook_destination {:?}", d.name);
        let key = webhook_files::read_key_file(&d.key_file).map_err(|e| invalid(&what, &e))?;
        let ns = NamespaceId::from_bytes(d.namespace)
            .map_err(|_| invalid(&what, &"namespace is not an ns_ ID"))?;
        items.push(
            WebhookDestination::new(&d.name, ns, &d.url, key).map_err(|e| invalid(&what, &e))?,
        );
    }
    // one configuration generation for the process's lifetime: read once, before any launch
    let generation = ConfigGeneration::new(1)
        .ok_or_else(|| invalid("webhook_destination", &"configuration generation 1"))?;
    let set = WebhookDestinations::new(generation, items)
        .map_err(|e| invalid("webhook_destination", &e))?;
    let pem = webhook_files::read_bounded_file(&h.trust_anchors, webhook_files::MAX_ANCHOR_FILE)
        .map_err(|e| invalid("webhook_trust_anchors", &e))?;
    let net =
        EgressNet::production_from_pem(&pem).map_err(|e| invalid("webhook_trust_anchors", &e))?;
    Ok((Arc::new(set), net))
}

/// The production slots: storage's `nvstx-worker@<uid>` units through systemd and storage's `nv-stx-worker-ctl` helper
/// ([`crate::workers::POOL`]).
/// (S4.23 task 5) Each launch's host grant is its release's declared capabilities narrowed to the unit's set
/// (`HostGrant::of`, SEAM-16 INV-EXT-14), with an egress only when the release declares `egress:https-webhook-v1`, to
/// the destinations of the worker key's own namespace only (INV-EXT-15, INV-EXT-60); a key with no namespace, or a
/// node with no `[webhook_egress]`, gets none.
#[derive(Default)]
pub(crate) struct SystemdSlots {
    reach: Option<WebhookReach>,
}

impl SystemdSlots {
    /// The slots, reaching `reach`'s webhook destinations (`None`: no worker has egress).
    pub(crate) fn new(reach: Option<WebhookReach>) -> Self {
        Self { reach }
    }
}

/// (S4.23 task 5) The host grant of a worker of a release declaring `capabilities`, with `reach` (module rules on
/// [`SystemdSlots`]).
pub(crate) fn grant_resolver(
    capabilities: &[String],
    reach: Option<WebhookReach>,
) -> nv_stx_extension::sandbox::unit_launch::systemd::GrantResolver {
    use nv_stx_extension::broker::egress::{Egress, WebhookEgress};
    use nv_stx_extension::sandbox::unit_launch::HostGrant;
    use nv_stx_types::id::{BindingId, NamespaceId};
    let capabilities = capabilities.to_vec();
    let egress_declared = capabilities.iter().any(|c| c == EGRESS_CAPABILITY);
    Arc::new(move |key: &WorkerKey| {
        // SEAM-16 INV-EXT-15: the egress is scoped to the namespace the worker key names, never another
        let egress = match (&reach, key.namespace) {
            (Some((set, net)), Some(ns)) if egress_declared => NamespaceId::from_bytes(ns)
                .ok()
                .zip(BindingId::from_bytes(key.binding).ok())
                .map(|(ns, binding)| {
                    Box::new(WebhookEgress::new(
                        Arc::clone(set),
                        binding,
                        ns,
                        net.clone(),
                    )) as Box<dyn Egress>
                }),
            _ => None,
        };
        Some(HostGrant::of(&capabilities, egress))
    })
}

/// The capability a worker's webhook egress needs (SEAM-16 hosting row `egress:https-webhook-v1`).
pub(crate) const EGRESS_CAPABILITY: &str = "egress:https-webhook-v1";

impl SlotLaunch for SystemdSlots {
    fn launcher(
        &self,
        slot: u32,
        exe: PinnedExecutable,
        capabilities: &[String],
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError> {
        use nv_stx_extension::sandbox::unit_launch::systemd::{SystemdLauncher, WorkerUnits};
        SystemdLauncher::for_release(WorkerUnits::system(crate::workers::POOL), slot, exe)
            .map(
                |l| match grant_of(capabilities, self.reach.clone(), state) {
                    Some(g) => l.with_grants(g),
                    None => l,
                },
            )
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

/// (S3.8) The unit's host grant of `granted` (the release's requests the operator grants), with `reach` as
/// [`grant_resolver`] takes it: `None` when nothing is granted, so no grant is installed and every host call is denied,
/// as before S3.8. (S85) With `state`, a launch of that binding's key also gets its state store (installed only if
/// `state.private` is granted, `HostGrant::with_state`).
pub(crate) fn grant_of(
    granted: &[String],
    reach: Option<WebhookReach>,
    state: Option<StateGrant>,
) -> Option<nv_stx_extension::sandbox::unit_launch::systemd::GrantResolver> {
    if granted.is_empty() {
        return None;
    }
    let inner = grant_resolver(granted, reach);
    Some(Arc::new(move |key| {
        let g = inner(key)?;
        Some(match state.as_ref().and_then(|s| s.for_key(key)) {
            Some(store) => g.with_state(store),
            None => g,
        })
    }))
}

/// (S4.23 task 5; nv-stx2's SEAM-19 answer 10) Stops each of `slots`' worker units before storage serves, so a unit a
/// crashed storage left running is never adopted; each `stop` is one the `nv-stx-worker-ctl` helper allows. A failed stop is
/// logged and the start goes on: the resolver never reuses a slot's running unit (each launch starts it afresh).
pub(crate) fn stop_slots(slots: impl IntoIterator<Item = u32>) {
    use nv_stx_extension::sandbox::unit_launch::systemd::WorkerUnits;
    let units = WorkerUnits::system(crate::workers::POOL);
    for slot in slots {
        if let Err(e) = units.stop(slot) {
            tracing::warn!(slot, error = ?e, "resolver: a worker slot's unit did not stop at start");
        }
    }
}

/// The slot uids a product resolver uses: storage's first [`MAX_WORKERS`].
pub(crate) fn product_slots() -> impl Iterator<Item = u32> {
    nv_stx_config::worker_slots::SlotUid::all()
        .map(nv_stx_config::worker_slots::SlotUid::get)
        .take(MAX_WORKERS)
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
    /// Its release was withdrawn ([`Resolver::retire`]): never handed out again; it leaves, freeing its slot, once no
    /// call holds it.
    retired: bool,
}

struct State {
    entries: Vec<Entry>,
    free: Vec<u32>,
    tick: u64,
    /// S3.4: set by [`Resolver::stop_all`]; no worker is started after it.
    stopped: bool,
}

impl State {
    /// Takes out every retired entry no call holds any more, freeing its slot; dropping its supervisor ends its
    /// worker, if one is still up.
    fn reap(&mut self) {
        let mut i = 0;
        while let Some(e) = self.entries.get(i) {
            if e.retired && Arc::strong_count(&e.supervisor) == 1 {
                let gone = self.entries.swap_remove(i);
                gone.supervisor.stop();
                self.free.push(gone.slot);
            } else {
                i += 1;
            }
        }
    }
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
    /// (S3.9 P3, `dev-failpoints` only) The SCC-armed failpoint registry every binding supervisor consults for
    /// `ext.worker.kill` (module doc, "Failpoints"): the process's, or a test's own.
    #[cfg(feature = "dev-failpoints")]
    dev_faults: Arc<super::failpoint::DevFaults>,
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
            #[cfg(feature = "dev-failpoints")]
            dev_faults: super::failpoint::DevFaults::process(),
        }
    }

    /// (S3.9 P3) Binding supervisors consult `dev` instead of the process's registry (tests).
    #[cfg(all(test, feature = "dev-failpoints"))]
    #[must_use]
    pub(crate) fn with_dev_faults(mut self, dev: Arc<super::failpoint::DevFaults>) -> Self {
        self.dev_faults = dev;
        self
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

    /// The product resolver: `store`'s releases on storage's first [`MAX_WORKERS`] slots, through `slots`, under the
    /// operator's grant `capabilities`.
    pub(crate) fn product(
        store: Arc<dyn ReleaseStore>,
        slots: SystemdSlots,
        capabilities: Vec<String>,
    ) -> Self {
        Self::new(store, Arc::new(slots), product_slots()).with_operator_grant(capabilities)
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
        // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, (ii)): every dispatch checks its release is not withdrawn
        // (one fstatat beneath a held directory) before any worker, warm or new, is handed out; a withdrawn release
        // retires its workers
        if self.store.refuse_withdrawn(&b.release).is_err() {
            self.retire(&b.release);
            return Err(ExtError::ProviderUnavailable);
        }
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
        // another request may have started it meanwhile (never a retired one)
        if let Some(e) = s.entries.iter_mut().find(|e| e.key == key && !e.retired) {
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
        let launcher = match self.slots.launcher(slot, release.exe, &granted, state) {
            Ok(l) => l,
            Err(e) => {
                s.free.push(slot);
                return Err(e);
            }
        };
        let supervisor = WorkerSupervisor::new(DynLauncher(launcher));
        // S3.9 P3 (dev-failpoints only): the SCC-armed `ext.worker.kill` entries for this binding's namespace and bucket
        // act at its supervisor's call site; a binding read under no bucket (a preview worker) gets none
        #[cfg(feature = "dev-failpoints")]
        let supervisor = match b.bucket {
            Some(bucket) => {
                supervisor.with_fault_source(Arc::new(super::failpoint::BindingFaults::new(
                    Arc::clone(&self.dev_faults),
                    namespace,
                    bucket,
                )))
            }
            None => supervisor,
        };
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
            retired: false,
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
        s.reap();
        s.tick = s.tick.wrapping_add(1);
        let tick = s.tick;
        Ok(s.entries
            .iter_mut()
            .find(|e| e.key == *key && !e.retired)
            .map(|e| {
                e.used = tick;
                BoundWorker {
                    supervisor: Arc::clone(&e.supervisor),
                    key: *key,
                    config: config.clone(),
                }
            }))
    }

    /// Retires every worker of the withdrawn release `release` (the SEAM-19 ruling of 20 November 2026, nv-stx3, (ii)),
    /// so removing its last installation stops the plugin node-wide within one request:
    /// - a worker's call already in flight finishes with its own answer; then the worker is retired: ended, and never
    ///   reused (`WorkerSupervisor::retire_release`), idle or busy;
    /// - every entry of the release is marked retired at once, so no dispatch is handed it again (a warm worker is
    ///   never reused); an idle one leaves now, freeing its slot, and a busy one when its last call ends (`reap`);
    /// - a later dispatch of the release is refused before anything is looked up or launched, for as long as its
    ///   marker stands; once a reinstall removes the marker, a dispatch launches a fresh worker under a fresh supervisor.
    ///
    /// Never waits for a worker: retiring only marks, and ends a worker only when no call holds it.
    fn retire(&self, release: &[u8; 32]) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut retired = 0usize;
        for e in s
            .entries
            .iter_mut()
            .filter(|e| e.key.digest == *release && !e.retired)
        {
            e.retired = true;
            e.supervisor.retire_release(release);
            retired = retired.saturating_add(1);
        }
        s.reap();
        if retired > 0 {
            tracing::info!(
                f.release = %crate::releases::hex(release),
                f.workers = retired,
                "resolver: the withdrawn release's workers are retired after their calls in flight"
            );
        }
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

    /// (S4.23 task 5) Delivers one `object.committed` event to this binding's worker, under its own key and settings
    /// (SEAM-16 INV-EXT-29), as a job under `lease` when one is given.
    ///
    /// # Errors
    /// The supervisor's: a launch, crash, deadline or session failure, or the observer's own refusal.
    pub(crate) fn observe(
        &self,
        hook: HookId,
        object: nv_stx_extension::supervisor::ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn nv_stx_extension::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        self.supervisor
            .observe_configured(&self.key, &self.config, hook, object, deadline, lease)
    }

    /// (S2.8) Runs the release's `config.validate` callback on `query` on this worker, within the callback wall time.
    ///
    /// # Errors
    /// The supervisor's: a launch, crash, deadline or session failure, or a verdict the session refused.
    pub(crate) fn validate(
        &self,
        query: &nv_stx_extension::rpc::callback::ValidateQuery,
    ) -> Result<nv_stx_extension::rpc::callback::ValidateVerdict, ExtError> {
        self.supervisor.validate_configured(
            &self.key,
            &self.config,
            query,
            nv_stx_extension::rpc::callback::CALLBACK_WALL_TIME,
        )
    }

    /// (S2.9 G3) Runs the release's `config.options` callback on `query` on this worker, within the callback wall time.
    ///
    /// # Errors
    /// The supervisor's: a launch, crash, deadline or session failure, or a page the session refused.
    pub(crate) fn options(
        &self,
        query: &nv_stx_extension::rpc::callback::OptionsQuery,
    ) -> Result<nv_stx_extension::rpc::callback::OptionsPage, ExtError> {
        self.supervisor.options_configured(
            &self.key,
            &self.config,
            query,
            nv_stx_extension::rpc::callback::CALLBACK_WALL_TIME,
        )
    }
}

/// (S2.8) A release's `config.validate` callback runs on a preview worker of that release: keyed to no binding (the
/// all-zero binding ID, generation 0) in the create's namespace, launched with no settings. It is never the worker of a
/// binding, so a candidate never reaches a binding's worker as its configuration, and the key names no `BindingId`, so
/// the host grant holds no egress (SEAM-17 §3.16.7: no network; [`grant_resolver`]). (S2.9 G3) Its `config.options`
/// callback runs there too.
impl crate::scc_metadata::descriptor::SettingsCallback for Resolver {
    fn validate(
        &self,
        release: [u8; 32],
        namespace: [u8; 16],
        query: &nv_stx_extension::rpc::callback::ValidateQuery,
    ) -> Result<nv_stx_extension::rpc::callback::ValidateVerdict, ExtError> {
        self.bound(&preview_of(release, namespace))?.validate(query)
    }

    // S2.9 G3: the options callback runs on the same preview worker, never on a binding's worker
    fn options(
        &self,
        release: [u8; 32],
        namespace: [u8; 16],
        query: &nv_stx_extension::rpc::callback::OptionsQuery,
    ) -> Result<nv_stx_extension::rpc::callback::OptionsPage, ExtError> {
        self.bound(&preview_of(release, namespace))?.options(query)
    }
}

/// The preview worker's key of `release` in `namespace` (the `SettingsCallback` impl above).
fn preview_of(release: [u8; 32], namespace: [u8; 16]) -> Bound {
    Bound {
        binding: [0; 16],
        generation: 0,
        release,
        settings: None,
        namespace: Some(namespace),
        // no derived-output grant: a preview worker publishes nothing
        output: None,
        tenant: None,
        bucket: None,
        // no stored read names a preview: it writes no gate receipt and no release row
        set_generation: 0,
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

// s39cp8: the bed resolver and its local slot launcher, in a bed build with dev-failpoints and dev-worker only (the
// storage main.rs test holds this gate line and this one declaration)
#[cfg(all(
    feature = "dev-failpoints",
    feature = "dev-worker",
    feature = "dev-gate",
    feature = "bed-config-source"
))]
pub(crate) mod bed;

#[cfg(test)]
pub(crate) mod tests;
