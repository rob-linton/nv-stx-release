//! The agent's store of the lb's per-namespace S3 request metrics (S4.22 task 2 slice 1b, owner ruling R10 of
//! 16 November 2026; SEAM-18 §3.11 plane P3, scope `Namespace`), fetched over the lb's supervisor channel
//! (SEAM-17 §3.21.1 tags 12/13, ruling R9).
//!
//! - **Client.** [`SupervisorLbScc`] dials `<runtime>/supervisor/lb/supervisor.sock` (SEAM-12 0x0005) and keeps one
//!   session, opened with `Hello` and the lb's `HelloAck` checked against the instance token of the lb launch it holds
//!   ([`SupervisorLbScc::hold`]); without one it dials nothing ("not sent", as storage's handle). It queries only an lb
//!   that offered `ns-metrics.v1` (`nv_stx_mgmt_api::scc::SccSession::namespace_metrics`). On an lb card the agent's
//!   lb launcher (`super::lb_launch`; S4.22, the lb an activated role) launches or adopts the lb and holds its token
//!   here; until it holds one (no lb card, no activated lb release, a launch that did not run) the store stays empty.
//! - **Store.** [`NamespaceMetricStore`] holds the last fetched snapshot (per namespace its families, the fetch time
//!   and the lb recorder's epoch) and refreshes it through the client when it is older than [`CACHE_FOR`]. A refresh
//!   replaces the whole snapshot, never adds to it; a failed refresh (no launch, the lb unreachable, no capability, a
//!   refused report) drops it. [`NamespaceMetricStore::exposition`] renders one namespace with
//!   `nv_stx_telemetry::export::prometheus::render` under `ExportScope::Namespace` only: no snapshot, or no series of
//!   that namespace in a snapshot whose recorder held both its limits (nothing dropped at its total series cap and
//!   nothing unrecorded at its namespace limit), is `None` (absent, never 0; SEAM-18 INV-TEL-15). No series of that
//!   namespace in a snapshot whose recorder dropped points at its total series cap (`series_dropped`) or could not
//!   record requests at its namespace limit (`unrecorded`) is [`NsExposition::NotRecorded`], shown as
//!   [`NOT_RECORDED`]: the namespace may be one the recorder could not admit, so it is never shown as having no data
//!   (XO rulings on #2692 review L4 and M2, 16 November 2026).
//! - **Isolation.** Namespace samples never enter `SystemMetricSource` or `system_exposition` (SEAM-18 INV-TEL-09,
//!   INV-TEL-10); this module is their only holder. Its one reader is the cluster-authority route
//!   `GET /v1/namespaces/{namespace_id}/observability/metrics` (S4.22 task 2 slices 2-3, [`super::ns_metrics_route`]),
//!   through [`NamespaceMetricStore::read`] for the namespace storage's evaluate allowed, and only after that allow.
//!
//! Blocking: a refresh does socket I/O (each send and receive bounded by [`SCC_TIMEOUT`]); an async caller runs it on a
//! blocking thread.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SecureRandom as _;
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::scc::{NsMetricsSnapshot, Role, SccSession, SccTransport};
use nv_stx_telemetry::export::prometheus::{ExportScope, Family, render};
use nv_stx_types::id::NamespaceId;

/// How long a fetched snapshot is served before the next request refreshes it.
pub(crate) const CACHE_FOR: Duration = Duration::from_secs(5);
/// The bound on each SCC send and receive, on the monotonic clock.
const SCC_TIMEOUT: Duration = Duration::from_secs(4);

/// Dials the lb's supervisor socket.
type Dial = dyn Fn() -> std::io::Result<Box<dyn SccTransport + Send>> + Send + Sync;
/// The one open session and the launch it was checked against.
type Shared = Option<(Arc<InstanceToken>, SccSession<Box<dyn SccTransport + Send>>)>;

/// Where the store's snapshots come from: the lb's SCC in service, a double in tests.
pub(crate) trait NsMetricsSource: Send + Sync {
    /// One whole snapshot, or `None` (not sent, unavailable, not offered or refused; logged by the source).
    fn fetch(&self) -> Option<NsMetricsSnapshot>;
}

/// The lb role's supervisor socket and the instance token of its current launch (module docs "Client").
pub(crate) struct SupervisorLbScc {
    dial: Box<Dial>,
    launch: Mutex<Option<Arc<InstanceToken>>>,
    shared: Mutex<Shared>,
}

impl std::fmt::Debug for SupervisorLbScc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-17 INV-MGT-13: the launch token is never printed
        f.debug_struct("SupervisorLbScc").finish_non_exhaustive()
    }
}

impl SupervisorLbScc {
    pub(crate) fn new(socket: PathBuf) -> Self {
        Self::with_dial(Box::new(move || {
            nv_stx_net::bind::connect_unix_seqpacket(&socket, SCC_TIMEOUT)
                .map(|c| Box::new(super::kms_relay::Dialled(c)) as Box<dyn SccTransport + Send>)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))
        }))
    }

    fn with_dial(dial: Box<Dial>) -> Self {
        Self {
            dial,
            launch: Mutex::new(None),
            shared: Mutex::new(None),
        }
    }

    /// A test's handle: the lb behind `dial`.
    #[cfg(test)]
    pub(crate) fn dialling(
        dial: impl Fn() -> std::io::Result<Box<dyn SccTransport + Send>> + Send + Sync + 'static,
    ) -> Self {
        Self::with_dial(Box::new(dial))
    }

    /// Holds `token` as the current lb launch's: only an lb whose `HelloAck` returns it is queried from now on, and a
    /// session opened under an earlier launch is dropped by the next fetch. Called only after the helper's result says
    /// the launch carrying it ran, or after the running lb proved it ([`SupervisorLbScc::proves`],
    /// `super::lb_launch`).
    pub(crate) fn hold(&self, token: InstanceToken) {
        *self.launch.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(token));
    }

    /// Holds no launch: every fetch is "not sent", without a dial, until the next [`SupervisorLbScc::hold`].
    pub(crate) fn release(&self) {
        *self.launch.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Whether the lb behind the socket is the launch carrying `token`: one fresh SCC session's `Hello`, its `HelloAck`
    /// checked against `token` as the lb role (`check_hello_ack`, constant-time token match), then closed. The agent's
    /// start adopts a running lb only on `Ok` (`super::lb_launch`); nothing else is sent.
    ///
    /// # Errors
    /// The dial failed, the lb did not answer, or its `HelloAck` was refused (the text names why, never a token).
    pub(crate) fn proves(&self, token: &InstanceToken) -> Result<(), String> {
        let t = (self.dial)().map_err(|e| format!("the supervisor socket was not reached: {e}"))?;
        SccSession::open(t, token, Role::Lb)
            .map(drop)
            .map_err(|e| e.to_string())
    }

    /// Whether a launch is held: the lb relaunch ticker's stop condition (`super::lb_launch`: it never restarts an lb
    /// whose token is held), and the tests' view of the launch state.
    pub(crate) fn holds_launch(&self) -> bool {
        self.launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
}

/// A fresh fetch request ID from the OS CSPRNG; `None` when it is unavailable or drew zeros.
fn request_id() -> Option<[u8; 16]> {
    let mut id = [0u8; 16];
    aws_lc_rs::rand::SystemRandom::new().fill(&mut id).ok()?;
    (id != [0u8; 16]).then_some(id)
}

impl NsMetricsSource for SupervisorLbScc {
    fn fetch(&self) -> Option<NsMetricsSnapshot> {
        // no launch this agent supervises: there is no token to hold the lb to, so nothing is dialled
        let token = self
            .launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()?;
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let usable = shared
            .as_ref()
            .is_some_and(|(t, s)| Arc::ptr_eq(t, &token) && !s.broken());
        if !usable {
            *shared = None;
            let t = (self.dial)()
                .map_err(|e| tracing::warn!(error = %e, "lb SCC: the dial failed"))
                .ok()?;
            // the lb is managed only when its HelloAck returns this launch's token (SEAM-17 §3.21.1)
            let s = SccSession::open(t, &token, Role::Lb)
                .map_err(|e| tracing::warn!(error = %e, "lb SCC: the session did not open"))
                .ok()?;
            *shared = Some((Arc::clone(&token), s));
        }
        let (_, s) = shared.as_mut()?;
        let Some(id) = request_id() else {
            tracing::warn!("lb SCC: no entropy for the request ID; nothing sent");
            return None;
        };
        match s.namespace_metrics(id) {
            Ok(snapshot) => Some(snapshot),
            Err(e) => {
                tracing::warn!(error = %e, "lb SCC: no namespace metrics");
                if s.broken() {
                    *shared = None;
                }
                None
            }
        }
    }
}

/// What the store shows for one namespace ([`NamespaceMetricStore::exposition`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NsExposition {
    /// The namespace's exposition, rendered under `ExportScope::Namespace` only.
    Rendered(String),
    /// The snapshot holds no series of the namespace and the lb recorder dropped points at its total series cap or
    /// could not record requests at its namespace limit: the namespace may not have been recorded (module docs
    /// "Store").
    NotRecorded {
        /// The recorder's dropped points at its total series cap since its start.
        series_dropped: u64,
        /// The recorder's requests not recorded at its namespace limit since its start.
        unrecorded: u64,
    },
}

/// The text a caller shows for [`NsExposition::NotRecorded`], never "no data".
pub(crate) const NOT_RECORDED: &str = "not recorded (recorder cap)";

/// What [`NamespaceMetricStore::read`] found for one namespace: [`NamespaceMetricStore::exposition`]'s `None` split by
/// its cause, so a route can tell "nothing to read from" (no snapshot) from "nothing recorded" (absent) and from a
/// render it refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NsRead {
    /// No snapshot: the lb is not launched under a token this agent holds, unreachable, without the capability, or
    /// its report was refused. Nothing is known about any namespace.
    NoSnapshot,
    /// A snapshot that holds no series of the namespace, from a recorder that held both its limits: absent, never 0
    /// (SEAM-18 INV-TEL-15).
    Absent,
    /// The namespace's families did not render under its own scope (a foreign sample refuses the whole render).
    RenderRefused,
    /// What the namespace shows.
    Shown(NsExposition),
}

/// The last fetched snapshot and when it was fetched.
struct Held {
    at: Instant,
    snapshot: NsMetricsSnapshot,
}

/// The agent's namespace metric store (module docs "Store").
pub(crate) struct NamespaceMetricStore {
    source: Arc<dyn NsMetricsSource>,
    cache_for: Duration,
    held: Mutex<Option<Held>>,
}

impl std::fmt::Debug for NamespaceMetricStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NamespaceMetricStore")
            .field("cache_for", &self.cache_for)
            .finish_non_exhaustive()
    }
}

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the route reads `read`; `fetch`, `render`, `exposition` and `epoch` are the tests' views of it"
    )
)]
impl NamespaceMetricStore {
    /// An empty store over `source`, caching each snapshot [`CACHE_FOR`].
    pub(crate) fn new(source: Arc<dyn NsMetricsSource>) -> Self {
        Self::with_cache(source, CACHE_FOR)
    }

    /// An empty store caching each snapshot `cache_for`.
    pub(crate) fn with_cache(source: Arc<dyn NsMetricsSource>, cache_for: Duration) -> Self {
        Self {
            source,
            cache_for,
            held: Mutex::new(None),
        }
    }

    /// `ns`'s families (if the snapshot holds any) and the snapshot's `series_dropped` and `unrecorded`, from a
    /// snapshot at most `cache_for` old (refreshed first when older); `None` when there is no snapshot.
    fn lookup(&self, ns: &NamespaceId) -> Option<(Option<Vec<Family>>, u64, u64)> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = held
            .as_ref()
            .is_some_and(|h| h.at.elapsed() < self.cache_for);
        if !fresh {
            // a refresh replaces the snapshot whole, or drops it: never served stale, never accumulated
            *held = self.source.fetch().map(|snapshot| Held {
                at: Instant::now(),
                snapshot,
            });
        }
        let snapshot = &held.as_ref()?.snapshot;
        Some((
            snapshot.namespaces.get(ns).cloned(),
            snapshot.series_dropped,
            snapshot.unrecorded,
        ))
    }

    /// `ns`'s families from a snapshot at most `cache_for` old (refreshed first when older); `None` when there is no
    /// snapshot or it holds no series of `ns`.
    pub(crate) fn fetch(&self, ns: &NamespaceId) -> Option<Vec<Family>> {
        self.lookup(ns)?.0
    }

    /// What `ns` shows (module docs "Store"): its exposition, rendered under `ExportScope::Namespace(ns)` only;
    /// [`NsExposition::NotRecorded`] when the snapshot holds no series of `ns` and the recorder dropped points at its
    /// series cap or left requests unrecorded at its namespace limit; `None` when there is no snapshot, the snapshot
    /// holds no series of `ns` and the recorder held both limits (absent, never 0), or the render refuses.
    pub(crate) fn exposition(&self, ns: &NamespaceId) -> Option<NsExposition> {
        match self.read(ns) {
            NsRead::Shown(shown) => Some(shown),
            NsRead::NoSnapshot | NsRead::Absent | NsRead::RenderRefused => None,
        }
    }

    /// [`NamespaceMetricStore::exposition`] with its `None` split by cause ([`NsRead`]). Blocking (a refresh does
    /// socket I/O).
    pub(crate) fn read(&self, ns: &NamespaceId) -> NsRead {
        let Some((families, series_dropped, unrecorded)) = self.lookup(ns) else {
            return NsRead::NoSnapshot;
        };
        let Some(families) = families else {
            // XO rulings on #2692 L4 and M2: past either recorder limit an absent namespace is "not recorded", never
            // "no data"
            return if series_dropped > 0 || unrecorded > 0 {
                NsRead::Shown(NsExposition::NotRecorded {
                    series_dropped,
                    unrecorded,
                })
            } else {
                NsRead::Absent
            };
        };
        // SEAM-18 INV-TEL-09: one namespace's scope; a foreign sample refuses the whole render
        match render(&ExportScope::Namespace(ns.to_text()), &families) {
            Ok(text) => NsRead::Shown(NsExposition::Rendered(text)),
            Err(e) => {
                tracing::warn!(error = ?e, "namespace metrics: the render was refused");
                NsRead::RenderRefused
            }
        }
    }

    /// `ns`'s rendered text only: [`NamespaceMetricStore::exposition`]'s `Rendered`, else `None`. A caller that
    /// shows a namespace uses `exposition`, so that a namespace the recorder could not admit reads [`NOT_RECORDED`].
    pub(crate) fn render(&self, ns: &NamespaceId) -> Option<String> {
        match self.exposition(ns)? {
            NsExposition::Rendered(text) => Some(text),
            NsExposition::NotRecorded { .. } => None,
        }
    }

    /// The held snapshot's lb recorder epoch, if any.
    pub(crate) fn epoch(&self) -> Option<u64> {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|h| h.snapshot.epoch)
    }
}

// the scripted lb is shared with `super::lb_launch`'s token hand-off tests (S4.22)
#[cfg(test)]
pub(crate) mod tests;
