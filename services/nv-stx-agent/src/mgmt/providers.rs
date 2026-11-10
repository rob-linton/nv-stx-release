//! The agent's supervisor of hosted provider processes (S1.18 slice 1; WP-D3-21 slice 3), one small table entry per
//! instance ([`ProviderSpec`], [`HOSTED`]). When node.toml's interim `[providers]` names an instance, a dedicated
//! thread derives the instance's admitted release `<d>` (S1.18 slice 2a, R-D: the name of the `releases/<d>`
//! directory `installations/<instance>/active` resolves to, by the one rule shared with the helper,
//! `bin/nv-stx-helper/release.rs`; the executable is never hashed), connects to the instance's socket (SEAM-19 §3.9),
//! runs the host handshake against that digest, the family and the provider account (SEAM-16 §3.19.5), and keeps the
//! state the services list and health report (SEAM-17 node `/services`). Nothing hosted: no thread, the socket path is
//! never touched, and the state is `not_installed`.
//!
//! - [`CP023`]: the agent is CP-023's host, on `providers/cp-023/nvpv.sock`.
//! - [`CP020`]: nv-stx-lb is CP-020's data host (SEAM-19 §3.2), and the agent is refused on its `nvpv.sock`
//!   (SEAM-16 CT-EXT-80). The agent holds only CP-020's management session, on `provider-mgmt/cp-020/mgmt.sock`
//!   (SEAM-12 0x0063), where the provider's `HELLO` may list only `nv-stx.mgmt-handler.v1`
//!   ([`HostSession::handshake_exclusive`]). "Hosted" in `[providers]` means, for CP-020, that the agent supervises
//!   that session. CP-020 feeds no discovery fact (`session::host_facts` reads only CP-023's status).
//!
//! - [`CP006`] (S4.22 S2a): the agent is CP-006's host, on `providers/cp-006/nvpv.sock`, family
//!   `nv-stx.telemetry-export.v1`. Its state also feeds the observability view's `provider` member
//!   (`GET /v1/system/observability/config`), never a discovery fact.
//!
//! Every instance's admitted release comes from the same rule and the same layout (SEAM-19 §3.9
//! `installations/<installation-id>/active -> ../../releases/<d>`); only the `(instance, entrypoint)` key differs
//! ([`ProviderSpec::release`]). There is no second digest mechanism.
//!
//! The supervisor dispatches nothing yet, and never runs on the async runtime. A CP-006 session with an
//! [`ExportContext`] (S4.22 S2b-2) is served instead of only watched: `CONFIG_APPLY` of the stored configuration and
//! the host method `metrics_snapshot` ([`serve_export`]).

use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use nv_stx_extension_api::provider_channel::host::{
    ChannelError, FamilyRef, HostSession, Incoming, ProviderExpectation, Timeouts,
};
use nv_stx_telemetry::export::channel::{self as export_channel, BodyError};

use super::metrics_read::SystemMetricSource;
use super::observability_store::{ExportReport, ExportStatus, ObservabilityHost};

/// One hosted provider instance: everything the supervisor dials, derives and expects of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ProviderSpec {
    /// The instance name, as `[providers] hosted` names it and the log field carries it.
    pub(crate) instance: &'static str,
    /// Its account (SEAM-19 §3.2: one `nvstx-<instance without dashes>` account per provider).
    pub(crate) account: &'static str,
    /// The one family the agent expects of it: `(id, major)`.
    pub(crate) family: (&'static str, u32),
    /// The `(instance, entrypoint)` key of the admitted-release rule (`crate::release`): the release is the
    /// `releases/<d>` directory `installations/<instance>/active` resolves to, with `bin/<entrypoint>` a regular file
    /// in it. Interim: the instance stands in for the installation ID until installation records exist.
    pub(crate) release: (&'static str, &'static str),
    /// The socket the agent connects to, below the runtime directory (`/run/nv-stx`, or `<bed state>/run`).
    pub(crate) socket: &'static str,
    /// Whether the provider's `HELLO` may list only [`ProviderSpec::family`]: true on a data-service-hosted
    /// provider's `mgmt.sock` (SEAM-16 §3.19.5), where any other family is a `protocol_violation`.
    pub(crate) exclusive: bool,
    /// The supervisor thread's name.
    pub(crate) thread: &'static str,
}

/// CP-023, hosted by the agent itself on its `nvpv/1` socket (S1.18 slice 1; nv-stx6's ruling 1 for the family).
pub(crate) const CP023: ProviderSpec = ProviderSpec {
    instance: "cp-023",
    account: "nvstx-cp023",
    family: ("nv-stx.mgmt-handler.v1", 1),
    release: crate::release::CP023,
    socket: "providers/cp-023/nvpv.sock",
    exclusive: false,
    thread: "nvstx-cp023-supervisor",
};

/// CP-020's management session (WP-D3-21 slice 3): nv-stx-lb is its data host; the agent connects only to
/// `provider-mgmt/cp-020/mgmt.sock` (SEAM-12 0x0063, SEAM-19 §3.9) and never to `providers/cp-020/nvpv.sock`. Its
/// admitted release follows CP-023's rule: `installations/cp-020/active -> ../../releases/<d>`, with
/// `bin/nv-stx-cp-020-rack-telemetry` in it (SEAM-19 §3.9's generic `installations/<installation-id>/active`; the
/// entrypoint comes from `nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS`, the table the helper's
/// `ActivateGeneration` reads).
// SEAM-19 INV-DEP-06: the agent derives the release and handshakes only; no cp-020 code runs in it
pub(crate) const CP020: ProviderSpec = ProviderSpec {
    instance: "cp-020",
    account: "nvstx-cp020",
    family: ("nv-stx.mgmt-handler.v1", 1),
    release: nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS[1],
    socket: "provider-mgmt/cp-020/mgmt.sock",
    exclusive: true,
    thread: "nvstx-cp020-supervisor",
};

/// CP-006, the telemetry export provider (S4.22 S2a), hosted by the agent itself on its `nvpv/1` socket
/// `providers/cp-006/nvpv.sock` (SEAM-12 0x0062; the SEAM-18 owner's ruling Q11 and nv-stx6's C1: no
/// management-handler socket), as CP-023 is, so its `HELLO` is not held to one family (`exclusive` is CP-020's
/// `mgmt.sock` rule only). Its family is `nv-stx.telemetry-export.v1` (ruling Q1). Its admitted release follows the
/// same rule: `installations/cp-006/active -> ../../releases/<d>`, with `bin/nv-stx-cp-006-telemetry-export` in it.
// SEAM-19 INV-DEP-06: the agent derives the release and handshakes only; no cp-006 code runs in it
pub(crate) const CP006: ProviderSpec = ProviderSpec {
    instance: "cp-006",
    account: "nvstx-cp006",
    family: ("nv-stx.telemetry-export.v1", 1),
    release: nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS[2],
    socket: "providers/cp-006/nvpv.sock",
    exclusive: false,
    thread: "nvstx-cp006-supervisor",
};

/// Every instance the agent can supervise, in `[providers]`'s closed-list order (SEAM-19 `HOSTABLE_PROVIDERS`).
pub(crate) const HOSTED: [&ProviderSpec; 3] = [&CP023, &CP020, &CP006];

/// CP-023's family (the slice 1 name, kept for its tests).
#[cfg(test)]
pub(crate) const FAMILY: (&str, u32) = CP023.family;

/// CP-023's `nvpv/1` socket below the runtime directory (the slice 1 name, kept for its tests).
#[cfg(test)]
pub(crate) const SOCKET: &str = CP023.socket;

/// The root a card's admitted-release walk starts at (`release.rs`; its state directory is `var/lib/nv-stx`).
pub(crate) const PRODUCTION_ROOT: &str = "/";

/// Where the provider account is looked up in production.
pub(crate) const PASSWD: &str = "/etc/passwd";

/// The largest `/etc/passwd` read.
const MAX_PASSWD_BYTES: u64 = 4 << 20;

/// The provider process's state, as the services list reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProviderState {
    /// node.toml does not host this instance.
    NotInstalled,
    /// Hosted, with no `nvpv/1` session (including before the first connect).
    Unavailable,
    /// Hosted, with a session up.
    Running,
}

impl ProviderState {
    /// The services list's word.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::Unavailable => "unavailable",
            Self::Running => "running",
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::NotInstalled => 0,
            Self::Unavailable => 1,
            Self::Running => 2,
        }
    }

    const fn from_code(c: u8) -> Self {
        match c {
            2 => Self::Running,
            1 => Self::Unavailable,
            _ => Self::NotInstalled,
        }
    }
}

/// The shared, lock-free view of the supervisor's state that the routes read.
#[derive(Clone, Debug)]
pub(crate) struct ProviderStatus(Arc<AtomicU8>);

impl ProviderStatus {
    /// Nothing hosted.
    pub(crate) fn not_installed() -> Self {
        Self(Arc::new(AtomicU8::new(ProviderState::NotInstalled.code())))
    }

    /// A fixed state, for route tests.
    #[cfg(test)]
    pub(crate) fn fixed(state: ProviderState) -> Self {
        Self(Arc::new(AtomicU8::new(state.code())))
    }

    /// The current state.
    pub(crate) fn get(&self) -> ProviderState {
        ProviderState::from_code(self.0.load(Ordering::SeqCst))
    }

    fn set(&self, state: ProviderState) {
        self.0.store(state.code(), Ordering::SeqCst);
    }
}

/// Where the provider account's uid comes from.
#[derive(Clone, Debug)]
pub(crate) enum ProviderUid {
    /// The instance's [`ProviderSpec::account`] in this passwd file (production: [`PASSWD`]).
    Account(PathBuf),
    /// A bed's injected value (the test-only `bed-probe-root` build and unit tests; never a production source).
    #[cfg(any(test, feature = "bed-probe-root"))]
    Fixed(u32),
}

/// The reconnect delays: `initial`, doubling to `cap`, back to `initial` after a session came up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Backoff {
    pub(crate) initial: Duration,
    pub(crate) cap: Duration,
}

impl Backoff {
    /// 1 s doubling to 30 s (R3).
    pub(crate) const PRODUCTION: Self = Self {
        initial: Duration::from_secs(1),
        cap: Duration::from_secs(30),
    };

    fn next(self, d: Duration) -> Duration {
        d.saturating_mul(2).min(self.cap)
    }
}

/// What the supervisor dials, derives and expects.
#[derive(Clone, Debug)]
pub(crate) struct SupervisorConfig {
    pub(crate) spec: &'static ProviderSpec,
    pub(crate) socket: PathBuf,
    /// Where the admitted-release walk starts: `/` on a card, the state root on a bed.
    pub(crate) release_root: PathBuf,
    /// The directories from `release_root` to the state directory: `var/lib/nv-stx` on a card, none on a bed.
    pub(crate) release_state: &'static [&'static str],
    /// The owner every component of the release layout must have: 0 on a card; only a bed injects another.
    pub(crate) release_owner: u32,
    pub(crate) uid: ProviderUid,
    pub(crate) backoff: Backoff,
    /// What a CP-006 session serves (S4.22 S2b-2): `None` keeps the session idle, watched for its end only.
    pub(crate) export: Option<Arc<ExportContext>>,
}

/// What the agent serves the export provider over its session (S4.22 S2b-2; SEAM-18 §3.29, ruling Q1): the stored
/// configuration as `CONFIG_APPLY`, and the host method `metrics_snapshot` of `nv-stx.telemetry-export.v1`, which
/// answers this agent's system-scope series and records the provider's sink status for `GET`.
pub(crate) struct ExportContext {
    pub(crate) observability: Arc<ObservabilityHost>,
    pub(crate) metrics: Arc<dyn SystemMetricSource>,
    pub(crate) status: ExportStatus,
    /// The OTLP producer's instance: drawn once per agent process, so a restart re-anchors the provider's epoch.
    pub(crate) producer_instance: u64,
    /// `service.instance.id`: the node ID's text form.
    pub(crate) service_instance_id: String,
}

impl std::fmt::Debug for ExportContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportContext")
            .field("service_instance_id", &self.service_instance_id)
            .finish_non_exhaustive()
    }
}

/// `service.name` of the agent's exported series.
pub(crate) const EXPORT_SERVICE_NAME: &str = "nv-stx-agent";
/// How long one wait for the provider's next request lasts before the stored configuration is looked at again.
const EXPORT_WAIT: Duration = Duration::from_secs(1);
/// How long a started frame may take to arrive whole.
const EXPORT_FRAME: Duration = Duration::from_secs(5);

impl SupervisorConfig {
    /// This configuration, serving `export` when it is CP-006's (every other instance ignores it).
    #[must_use]
    pub(crate) fn with_export(mut self, export: Option<Arc<ExportContext>>) -> Self {
        if *self.spec == CP006 {
            self.export = export;
        }
        self
    }

    /// A card: the instance's socket below `/run/nv-stx` (CP-023 `providers/cp-023/nvpv.sock`, CP-020
    /// `provider-mgmt/cp-020/mgmt.sock`), the release layout below `/var/lib/nv-stx` owned by root, and the
    /// instance's account from `/etc/passwd`.
    pub(crate) fn production(runtime_dir: &Path, spec: &'static ProviderSpec) -> Self {
        Self {
            spec,
            socket: runtime_dir.join(spec.socket),
            release_root: PathBuf::from(PRODUCTION_ROOT),
            release_state: &crate::release::CARD_STATE,
            release_owner: 0,
            uid: ProviderUid::Account(PathBuf::from(PASSWD)),
            backoff: Backoff::PRODUCTION,
            export: None,
        }
    }

    /// A bed: the instance's socket below `<state>/run`, `<state>/installations/…` and `<state>/releases/…` owned by
    /// `uid` (the bed's owner), and `uid` as the provider account.
    #[cfg(any(test, feature = "bed-probe-root"))]
    pub(crate) fn bed(state_root: &Path, uid: u32, spec: &'static ProviderSpec) -> Self {
        Self {
            spec,
            socket: state_root.join("run").join(spec.socket),
            release_root: state_root.to_path_buf(),
            release_state: &[],
            release_owner: uid,
            uid: ProviderUid::Fixed(uid),
            backoff: Backoff::PRODUCTION,
            export: None,
        }
    }
}

/// The stop flag, its wake-up, and a clone of the live session's stream so a stop can end the liveness read.
#[derive(Default)]
struct Control {
    stopped: Mutex<bool>,
    wake: Condvar,
    live: Mutex<Option<UnixStream>>,
}

impl Control {
    fn stopped(&self) -> bool {
        *self.stopped.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits `d` or until stopped; true when stopped.
    fn wait(&self, d: Duration) -> bool {
        let g = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        let (g, _) = self
            .wake
            .wait_timeout_while(g, d, |stopped| !*stopped)
            .unwrap_or_else(PoisonError::into_inner);
        *g
    }

    fn signal(&self) {
        *self.stopped.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.wake.notify_all();
        if let Some(s) = self
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            // ends the liveness read; the session's write half stays open for SHUTDOWN
            let _ = s.shutdown(Shutdown::Read);
        }
    }

    fn set_live(&self, s: Option<UnixStream>) {
        *self.live.lock().unwrap_or_else(PoisonError::into_inner) = s;
    }
}

/// The running supervisor of one hosted provider instance.
pub(crate) struct Supervisor {
    control: Arc<Control>,
    thread: Option<JoinHandle<()>>,
}

impl Supervisor {
    /// The state for `hosted`, and the supervisor when hosted. Nothing hosted starts no thread and never touches the
    /// socket path. A thread that cannot be spawned leaves the provider `unavailable`. Each hosted instance has its
    /// own supervisor, thread and status, so one provider down never changes another's state.
    pub(crate) fn start(hosted: bool, cfg: SupervisorConfig) -> (ProviderStatus, Option<Self>) {
        // SEAM-19 INV-DEP-07: nothing hosted starts no thread and dials nothing
        if !hosted {
            return (ProviderStatus::not_installed(), None);
        }
        let status = ProviderStatus::not_installed();
        status.set(ProviderState::Unavailable);
        let control = Arc::new(Control::default());
        let (s, c) = (status.clone(), Arc::clone(&control));
        let instance = cfg.spec.instance;
        match std::thread::Builder::new()
            .name(cfg.spec.thread.to_owned())
            .spawn(move || run(&cfg, &s, &c))
        {
            Ok(thread) => (
                status,
                Some(Self {
                    control,
                    thread: Some(thread),
                }),
            ),
            Err(e) => {
                tracing::warn!(provider = instance, error = %e, "provider supervisor: the thread did not start");
                (status, None)
            }
        }
    }

    /// Ends supervision: an open session gets `SHUTDOWN`, then the thread is joined. Blocking; call it off the
    /// async runtime.
    pub(crate) fn stop(mut self) {
        self.control.signal();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Starts one [`Supervisor`] per entry of [`HOSTED`] that `hosts` names, each with the configuration `cfg` gives
/// for its spec. Returns every instance's status, in [`HOSTED`] order (CP-023, CP-020, CP-006), and the running
/// supervisors.
pub(crate) fn start_hosted(
    hosts: impl Fn(&str) -> bool,
    cfg: impl Fn(&'static ProviderSpec) -> SupervisorConfig,
) -> ([ProviderStatus; 3], Vec<Supervisor>) {
    let started = HOSTED.map(|spec| Supervisor::start(hosts(spec.instance), cfg(spec)));
    let mut supervisors = Vec::new();
    let statuses = started.map(|(status, sup)| {
        supervisors.extend(sup);
        status
    });
    (statuses, supervisors)
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // a supervisor dropped without stop() still ends its thread (unjoined)
        self.control.signal();
    }
}

/// The supervision loop (R3).
fn run(cfg: &SupervisorConfig, status: &ProviderStatus, control: &Control) {
    let instance = cfg.spec.instance;
    let mut delay = cfg.backoff.initial;
    while !control.stopped() {
        match open(cfg) {
            Ok((mut session, watch, digest)) => {
                control.set_live(watch.try_clone().ok());
                if control.stopped() {
                    let _ = session.shutdown(Duration::from_secs(1));
                    break;
                }
                status.set(ProviderState::Running);
                delay = cfg.backoff.initial;
                tracing::info!(provider = instance, admitted_digest = %hex(&digest), "nvpv/1 session up");
                let why = match cfg.export.as_deref() {
                    Some(ctx) => {
                        drop(watch);
                        serve_export(&mut session, ctx, control)
                    }
                    None => liveness(watch),
                };
                status.set(ProviderState::Unavailable);
                control.set_live(None);
                if control.stopped() {
                    // agent shutdown: the provider is told, then the session closes
                    let _ = session.shutdown(Duration::from_secs(1));
                    break;
                }
                tracing::warn!(provider = instance, reason = %why, "nvpv/1 session lost; reconnecting");
            }
            Err(why) => {
                status.set(ProviderState::Unavailable);
                tracing::warn!(provider = instance, reason = %why, "provider unavailable");
            }
        }
        if control.wait(delay) {
            break;
        }
        delay = cfg.backoff.next(delay);
    }
}

/// Derive the admitted release, resolve the account, connect and run the handshake. Nothing is dialled unless the
/// release is admitted and the account resolves.
fn open(cfg: &SupervisorConfig) -> Result<(HostSession, UnixStream, [u8; 32]), String> {
    let spec = cfg.spec;
    let digest = admitted(cfg)?;
    let uid = provider_uid(&cfg.uid, spec.account)?;
    // SEAM-16 INV-EXT-80: dialled with SO_PASSCRED, so the handshake reads the account from the HELLO's credentials
    let stream = HostSession::dial(&cfg.socket).map_err(|e| format!("{e:?}"))?;
    let watch = stream
        .try_clone_stream()
        .map_err(|e| format!("socket clone failed: {}", e.kind()))?;
    // SEAM-16 INV-EXT-42: the session is admitted only for the admitted release, the expected family and account
    let expect = ProviderExpectation {
        admitted_digest: digest,
        families: vec![FamilyRef {
            id: spec.family.0.to_owned(),
            major: spec.family.1,
        }],
        peer_uid: Some(uid),
    };
    // SEAM-16 INV-EXT-80: on a mgmt.sock session the HELLO may list only the mgmt family (SEAM-16 §3.19.5)
    let handshake = if spec.exclusive {
        HostSession::handshake_exclusive_dialled
    } else {
        HostSession::handshake_dialled
    };
    let session = handshake(stream, &expect, Timeouts::default()).map_err(|e| {
        format!(
            "handshake refused ({e:?}); admitted digest {}",
            hex(&digest)
        )
    })?;
    // the handshake's deadline left a receive timeout on the socket; the liveness read waits without one
    watch
        .set_read_timeout(None)
        .map_err(|e| format!("socket timeout reset failed: {}", e.kind()))?;
    Ok((session, watch, digest))
}

/// Blocks until the provider ends the session. In `nvpv/1` an idle provider sends nothing unsolicited, so end of file
/// or any byte (a protocol violation) means the session is gone. Valid only while the agent never dispatches: slice 3
/// (dispatch) replaces this with a session-owned liveness.
fn liveness(mut watch: UnixStream) -> String {
    let mut b = [0u8; 1];
    match watch.read(&mut b) {
        Ok(0) => "the provider closed the session".to_owned(),
        Ok(_) => "the provider sent an unsolicited byte (protocol violation)".to_owned(),
        Err(e) => format!("session read failed: {}", e.kind()),
    }
}

/// Serves the export provider's session until it ends or the supervisor stops (S4.22 S2b-2): the stored configuration
/// goes out as `CONFIG_APPLY` whenever its generation differs from the one this session last carried, and each
/// `metrics_snapshot` request is answered with this agent's system-scope series. Any other request is answered
/// `ERR_UNSUPPORTED` by the session; anything but a request ends it. Returns why the session ended.
fn serve_export(session: &mut HostSession, ctx: &ExportContext, control: &Control) -> String {
    let Some(family) =
        session.family_index(export_channel::FAMILY_ID, export_channel::FAMILY_MAJOR)
    else {
        return "the session did not negotiate nv-stx.telemetry-export.v1".to_owned();
    };
    let methods = [(family, export_channel::METHOD_METRICS_SNAPSHOT)];
    let mut carried = 0u64;
    while !control.stopped() {
        if let Some((generation, body)) = ctx.observability.export_config()
            && generation != carried
        {
            // the provider is configured only by the stored generation, pinned in the frame (SEAM-16 §3.19.5)
            match session.config_apply(family, generation, &body) {
                Ok(()) => tracing::info!(
                    provider = CP006.instance,
                    generation,
                    "export configuration sent"
                ),
                Err(ChannelError::TooLarge(_)) => {
                    // fail closed (XO ruling on S2b-2 review MED-3): the generation that does not fit may remove a
                    // sink, so the provider gets an empty set pinned to it, which revokes every earlier grant
                    tracing::warn!(
                        provider = CP006.instance,
                        generation,
                        "export configuration over max_body; an empty sink set is sent in its place"
                    );
                    if let Err(e) =
                        session.config_apply(family, generation, &export_channel::empty_config())
                    {
                        return format!("CONFIG_APPLY failed: {e:?}");
                    }
                }
                Err(e) => return format!("CONFIG_APPLY failed: {e:?}"),
            }
            carried = generation;
        }
        match session.next_request(EXPORT_WAIT, EXPORT_FRAME, &methods) {
            Ok(Incoming::Idle) => {}
            Ok(Incoming::Request(req)) => {
                let answer = snapshot_answer(ctx, &req.body);
                if let Err(e) = session.respond(req, answer) {
                    return format!("RESPONSE failed: {e:?}");
                }
            }
            Ok(Incoming::Unsupported { family, method }) => {
                tracing::warn!(
                    provider = CP006.instance,
                    family,
                    method,
                    "undeclared host method refused"
                );
            }
            Err(e) => return format!("{e:?}"),
        }
    }
    "the supervisor stopped".to_owned()
}

/// The answer to one `metrics_snapshot` request: the provider's sink status is recorded for `GET` (display only),
/// then this agent's system-scope series are encoded.
fn snapshot_answer(ctx: &ExportContext, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let req = export_channel::decode_request(body).map_err(|e| match e {
        BodyError::TooMany => "ERR_LIMIT_EXCEEDED",
        _ => "ERR_MALFORMED_MESSAGE",
    })?;
    // SEAM-18 INV-TEL-36: the report is display data; it never reaches the configuration or a mutation's answer
    ctx.status.set(ExportReport {
        generation: req.generation,
        sinks: req.sinks,
    });
    // SEAM-18 INV-TEL-09: only system-scope series of system-exported families cross to the exporter
    Ok(export_channel::encode_snapshot(
        ctx.producer_instance,
        EXPORT_SERVICE_NAME,
        &ctx.service_instance_id,
        &ctx.metrics.families(),
    ))
}

/// The admitted release digest `<d>` of the instance `cfg.spec` names (R-D): the one rule shared with the helper's
/// `UnitControl` (`crate::release`, walked from `release_root` with `O_NOFOLLOW` at every step), keyed by
/// [`ProviderSpec::release`]. The executable is never hashed.
pub(crate) fn admitted(cfg: &SupervisorConfig) -> Result<[u8; 32], String> {
    let root = rustix::fs::open(
        cfg.release_root.as_path(),
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("{}: {e}", cfg.release_root.display()))?;
    // SEAM-16 INV-EXT-42: every hosted instance's session belongs to its own admitted release, by the one rule
    crate::release::admitted_release(
        &crate::release::ReleaseRoot {
            root: &root,
            root_path: &cfg.release_root,
            state: cfg.release_state,
            owner_uid: cfg.release_owner,
        },
        cfg.spec.release,
    )
    .map(|d| d.0)
    .map_err(|e| format!("{} has no admitted release: {e}", cfg.spec.instance))
}

/// The uid of the provider account `account` (the instance's [`ProviderSpec::account`]).
pub(crate) fn provider_uid(src: &ProviderUid, account: &str) -> Result<u32, String> {
    match src {
        #[cfg(any(test, feature = "bed-probe-root"))]
        ProviderUid::Fixed(uid) => Ok(*uid),
        ProviderUid::Account(passwd) => {
            let mut text = String::new();
            File::open(passwd)
                .and_then(|f| f.take(MAX_PASSWD_BYTES).read_to_string(&mut text))
                .map_err(|e| format!("{}: {}", passwd.display(), e.kind()))?;
            let entries = crate::accounts::parse_passwd(&text)
                .map_err(|e| format!("{}: {}", passwd.display(), e.rule))?;
            entries
                .iter()
                .find(|e| e.name == account)
                .map(|e| e.uid)
                .ok_or_else(|| format!("account {account} is not in {}", passwd.display()))
        }
    }
}

/// Lowercase hex of a digest, for logs.
fn hex(d: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests;
