//! The agent's service main (WP-D0-04 tasks 1 and 2; SEAM-19 §3.5, §3.12 "Agent argv and the preflight's place",
//! §3.27; plan Decision 1).
//!
//! Sequence, each step's failure an exit status from `nv_stx_runtime::exit` (SEAM-19 §3.5):
//! 1. argv is exactly `--config <path>`, `--version` or `--probe-facts`, else 64 (`--probe-facts` is the read-only
//!    fact report, [`probe_facts`], and runs none of the steps below: one probe snapshot to stdout, exit 0 or 78);
//! 2. the panic policy (`Policy::Service`, SEAM-01 §3.12);
//! 3. the runtime: 2 workers (interim; a preset CPU share later, §3.8) and a small blocking pool, because the unit
//!    sets `TasksMax=64`; a failure is 70;
//! 4. inside it, the stop signals and the notifier (`NOTIFY_SOCKET`); a failure is 70;
//! 5. `node.toml` (§3.12 step 2): 78;
//! 6. the selected preset's BOM (`preset.rs`): absent or invalid is 78;
//! 7. one probe snapshot (`probe.rs`): an unknowable required fact is 78, all of them named;
//! 8. the preflight (`facts::admit`): a mismatch is 69 (`DEP_PLATFORM_UNSUPPORTED`), every field named;
//! 9. (the watchdog moved after `READY=1`, step 12);
//! 10. the node identity (WP-D0-05 PR-1, `mgmt::identity`): the key store, the host journal and the identity floors
//!     under the state root, activating the node at first enable; damage or rollback is 69 (never restarted), I/O 70;
//!     then each `[management] bind` address is bound for `agent.mgmt` (`mgmt::listener`; a failure is 78 with its
//!     `NET_BIND_*` code, never another address);
//! 11. a stop signal that arrived during steps 5-10 is honoured here, before `READY=1`;
//! 12. `READY=1` (local startup and the bound `agent.mgmt`; journal replay, roles and artifact verification are later
//!     slices, so no DCR row may score CT-DEP-05 from it), then `STATUS=`, then the watchdog (OD-DEP-21), only when
//!     `WATCHDOG_USEC` is set (its liveness is a round trip through the runtime, so the ping is the only idle wakeup,
//!     §3.23, and a stalled runtime stops the pings; never before `READY=1`), then `agent.mgmt` serves;
//! 12. signals: a stop sends `STOPPING=1` and exits 0; a reload is logged and ignored; the end of the signal stream
//!     is 70.
//!
//! There is no periodic task other than the watchdog thread. Logging: one `tracing` event per terminal outcome plus
//! one stderr line; the SEAM-18 subscriber (installed by `nv-stx-runtime`) is owed to a later slice, so until then the
//! stderr line is what the launcher sees.

use std::ffi::OsString;
use std::fmt::{Display, Write as _};
use std::future::Future;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use nv_stx_config::readiness::{NodeReadiness, RunningState};
use nv_stx_platform::ownership::{OwnershipGuard as _, Registry, RegistryGuard};
use nv_stx_runtime::exit;
use nv_stx_runtime::notify::{MAX_STATUS_BYTES, Notifier, spawn_watchdog, watchdog_interval};
use nv_stx_runtime::service::{
    RuntimeSpec, ShutdownSignals, SignalEvent, StopSignal, build_runtime,
};
use nv_stx_runtime::{Policy, install_panic_policy};

use super::{StartupError, bootstrap, facts, preset, probe};
use crate::mgmt;

/// The test-only probe-root flag (sealed feature `bed-probe-root`, SEAM-01 §3.5, SEAM-19 §3.12).
#[cfg(feature = "bed-probe-root")]
pub(crate) const PROBE_ROOT_FLAG: &str = "--probe-root";
/// The test-only preset-directory flag (sealed feature `bed-probe-root`).
#[cfg(feature = "bed-probe-root")]
pub(crate) const PRESET_DIR_FLAG: &str = "--preset-dir";

/// Worker threads (interim; SEAM-19 §3.8 makes this a preset CPU share).
const WORKER_THREADS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1);
/// Blocking threads: main + 2 workers + the watchdog + these stay far under the unit's `TasksMax=64`.
const MAX_BLOCKING_THREADS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(3);

/// The `STATUS=` text after `READY=1`. Its claim is checked against the documented routes, not this literal
/// (`mgmt::session::tests::status_started_says_what_agent_mgmt_serves`): a malformed or oversized request is refused
/// before authentication (400, 413 or a close), hence "well-formed".
pub(crate) const STATUS_STARTED: &str = "agent.mgmt serving (local password login at POST /v1/auth/sessions; \
     provider-mechanism login at POST /v1/auth/challenges when authn-reference is hosted; any other well-formed \
     request without a valid session bearer is 401)";
/// The test-only state-root flag (sealed feature `bed-probe-root`): the node identity's directory instead of
/// `/var/lib/nv-stx/agent`.
#[cfg(feature = "bed-probe-root")]
pub(crate) const STATE_ROOT_FLAG: &str = "--state-root";
/// The test-only bed storage-token flag (sealed feature `bed-probe-root`): a bench host has no helper or systemd to
/// launch storage with a fresh instance token, so the bed launcher hands the agent the token it started storage with.
#[cfg(feature = "bed-probe-root")]
pub(crate) const BED_STORAGE_TOKEN_FLAG: &str = "--bed-storage-token-file";
/// The largest bed storage-token file read: 64 hex characters plus a newline, with room to spare.
#[cfg(any(test, feature = "bed-probe-root"))]
pub(crate) const BED_STORAGE_TOKEN_MAX_BYTES: u64 = 128;

/// What argv asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `--version`.
    Version,
    /// `--config <path>` (plus the test-only flags in a `bed-probe-root` build).
    Serve(ServeArgs),
    /// `--probe-facts` (plus `--probe-root <dir>` in a `bed-probe-root` build): the read-only fact report.
    ProbeFacts(ProbeFactsArgs),
}

/// The read-only fact report's inputs from argv.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProbeFactsArgs {
    /// The probed root (test-only): `/` unless given.
    #[cfg(feature = "bed-probe-root")]
    pub(crate) probe_root: Option<PathBuf>,
}

/// The read-only fact report's flag.
pub(crate) const PROBE_FACTS_FLAG: &str = "--probe-facts";

/// The service's inputs from argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServeArgs {
    /// The bootstrap file (`/etc/nv-stx/node.toml` in the unit).
    pub(crate) config: PathBuf,
    /// The probed root (test-only): `/` unless given.
    #[cfg(feature = "bed-probe-root")]
    pub(crate) probe_root: Option<PathBuf>,
    /// The directory of `presets/` and `bom/` (test-only): [`preset::PRODUCTION_SHARE_DIR`] unless given.
    #[cfg(feature = "bed-probe-root")]
    pub(crate) preset_dir: Option<PathBuf>,
    /// The node identity's state root (test-only): [`crate::mgmt::identity::PRODUCTION_STATE_ROOT`] unless given.
    #[cfg(feature = "bed-probe-root")]
    pub(crate) state_root: Option<PathBuf>,
    /// The bed's storage launch-token file (test-only): the token held on the storage SCC handle at start.
    #[cfg(feature = "bed-probe-root")]
    pub(crate) bed_storage_token_file: Option<PathBuf>,
}

/// A usage error (exit 64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Usage(pub(crate) String);

impl Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "usage: nv-stx-agent --config <path> | --version | --probe-facts ({})",
            self.0
        )
    }
}

/// Parses argv (without the program name).
///
/// # Errors
/// [`Usage`] for anything but `--version` alone or `--config <path>` once (plus, only in a `bed-probe-root` build,
/// each test-only flag at most once).
pub(crate) fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, Usage> {
    let args: Vec<OsString> = args.into_iter().collect();
    if args.len() == 1 && args.first().is_some_and(|a| a == "--version") {
        return Ok(Command::Version);
    }
    if args.iter().any(|a| a == PROBE_FACTS_FLAG) {
        return parse_probe_facts(&args);
    }
    let mut config = None;
    #[cfg(feature = "bed-probe-root")]
    let (mut probe_root, mut preset_dir, mut state_root, mut bed_storage_token_file) =
        (None, None, None, None);
    let mut it = args.into_iter();
    while let Some(flag) = it.next() {
        let slot: &mut Option<PathBuf> = match flag.to_str() {
            Some("--config") => &mut config,
            #[cfg(feature = "bed-probe-root")]
            Some(PROBE_ROOT_FLAG) => &mut probe_root,
            #[cfg(feature = "bed-probe-root")]
            Some(PRESET_DIR_FLAG) => &mut preset_dir,
            #[cfg(feature = "bed-probe-root")]
            Some(STATE_ROOT_FLAG) => &mut state_root,
            #[cfg(feature = "bed-probe-root")]
            Some(BED_STORAGE_TOKEN_FLAG) => &mut bed_storage_token_file,
            _ => return Err(Usage(format!("unexpected argument {flag:?}"))),
        };
        let value = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Usage(format!("{flag:?} needs a non-empty value")))?;
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(Usage(format!("{flag:?} given twice")));
        }
    }
    let config = config.ok_or_else(|| Usage("`--config <path>` is required".to_owned()))?;
    Ok(Command::Serve(ServeArgs {
        config,
        #[cfg(feature = "bed-probe-root")]
        probe_root,
        #[cfg(feature = "bed-probe-root")]
        preset_dir,
        #[cfg(feature = "bed-probe-root")]
        state_root,
        #[cfg(feature = "bed-probe-root")]
        bed_storage_token_file,
    }))
}

/// `--probe-facts` exactly once and nothing else, except `--probe-root <dir>` once in a `bed-probe-root` build.
fn parse_probe_facts(args: &[OsString]) -> Result<Command, Usage> {
    let mut seen = false;
    #[cfg(feature = "bed-probe-root")]
    let mut probe_root: Option<PathBuf> = None;
    let mut at = 0;
    while let Some(flag) = args.get(at) {
        at += 1;
        match flag.to_str() {
            Some(PROBE_FACTS_FLAG) if !seen => seen = true,
            #[cfg(feature = "bed-probe-root")]
            Some(PROBE_ROOT_FLAG) => {
                let value = args
                    .get(at)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| Usage(format!("{flag:?} needs a non-empty value")))?;
                at += 1;
                if probe_root.replace(PathBuf::from(value)).is_some() {
                    return Err(Usage(format!("{flag:?} given twice")));
                }
            }
            _ => {
                return Err(Usage(format!(
                    "unexpected argument {flag:?} with {PROBE_FACTS_FLAG}"
                )));
            }
        }
    }
    Ok(Command::ProbeFacts(ProbeFactsArgs {
        #[cfg(feature = "bed-probe-root")]
        probe_root,
    }))
}

/// `--probe-facts`: one probe snapshot, reported on stdout, read-only. No `node.toml`, preset, BOM, socket, journal,
/// watchdog or file write: the same probes the preflight runs (`probe::report`, one read per source), then exit 0 when
/// every required fact has a value, else 78 with the one stderr line the service main gives for missing facts.
fn probe_facts(a: &ProbeFactsArgs) -> u8 {
    crate::log_sink::install();
    if let Err(e) = install_panic_policy(Policy::Service) {
        return terminal(None, exit::INTERNAL, None, &e);
    }
    #[cfg(feature = "bed-probe-root")]
    let prober = match &a.probe_root {
        // the production card sources below a fixture root, never the bed's card-facts file: this report exists for
        // the card dry read, whose question is what those sources give
        Some(root) => probe::PlatformProber::uninjected_for_test(root),
        None => probe::PlatformProber::production(),
    };
    #[cfg(not(feature = "bed-probe-root"))]
    let prober = {
        let _ = a;
        probe::PlatformProber::production()
    };
    let (lines, snapshot) = probe::report(&prober);
    let mut unprintable = false;
    let mut out = String::new();
    for (name, value) in &lines {
        // writing into a String cannot fail
        let _ = match value {
            // every value is already bounded printable ASCII; checked again so that one fact is one line, always
            Ok(v) if v.bytes().all(|c| (b' '..=b'~').contains(&c)) => writeln!(out, "{name}={v}"),
            Ok(_) => {
                unprintable = true;
                writeln!(out, "{name} unreadable")
            }
            Err(why) => writeln!(out, "{name} {why}"),
        };
    }
    print_report(&out);
    match snapshot {
        Ok(_) if !unprintable => {
            tracing::info!(
                out = "ok",
                f.exit_status = exit::OK,
                f.facts = lines.len(),
                "probe-facts: every required fact has a value"
            );
            exit::OK
        }
        Ok(_) => terminal(
            None,
            exit::CONFIG,
            None,
            &"probe-facts: a fact value is not printable ASCII",
        ),
        Err(m) => {
            let e = StartupError::Facts(m);
            terminal(None, e.exit_code(), e.code(), &e)
        }
    }
}

#[allow(
    clippy::print_stdout,
    reason = "the --probe-facts contract is a stdout report"
)]
fn print_report(out: &str) {
    print!("{out}");
}

/// The service main: argv in, process exit status out.
pub(crate) fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let a = match parse_args(args) {
        Ok(Command::Version) => {
            print_version();
            return exit::OK;
        }
        Ok(Command::ProbeFacts(p)) => return probe_facts(&p),
        Ok(Command::Serve(a)) => a,
        // SEAM-19 INV-DEP-30: a usage error exits 64, which the unit never restarts
        Err(e) => return terminal(None, exit::USAGE, None, &e),
    };
    // WP-D0-11 task 1: every event below is one nvstx.log.v1 line (stderr until the log directory is attached)
    crate::log_sink::install();
    if let Err(e) = install_panic_policy(Policy::Service) {
        return terminal(None, exit::INTERNAL, None, &e);
    }
    let spec = RuntimeSpec::new("nv-stx-agent")
        .with_worker_threads(WORKER_THREADS)
        .with_max_blocking_threads(MAX_BLOCKING_THREADS);
    let rt = match build_runtime(&spec) {
        Ok(rt) => rt,
        Err(e) => return terminal(None, exit::INTERNAL, None, &e),
    };
    // the watchdog's liveness probe spawns onto the runtime through this, without the agent naming a tokio type
    let handle = rt.handle().clone();
    let spawn = move |task: Box<dyn FnOnce() + Send>| {
        drop(handle.spawn(async move { task() }));
    };
    let status = rt.block_on(service(a, spawn));
    // nothing outlives the stop: no blocking task is ever left running, so this bound is never reached in practice
    rt.shutdown_timeout(Duration::from_secs(1));
    status
}

/// Steps 4-12, inside the runtime.
async fn service(a: ServeArgs, spawn: impl Fn(Box<dyn FnOnce() + Send>) + Send + 'static) -> u8 {
    let mut signals = match ShutdownSignals::install() {
        Ok(s) => s,
        Err(e) => return terminal(None, exit::INTERNAL, None, &e),
    };
    // NOTIFY_SOCKET and WATCHDOG_USEC are the only environment variables read (SEAM-19 §3.10)
    let notifier = match Notifier::from_env() {
        Ok(n) => n,
        Err(e) => return terminal(None, exit::INTERNAL, None, &e),
    };
    // the preflight runs before READY and before any role starts (SEAM-19 §3.27)
    let (
        Binds {
            node: binds,
            cluster: cluster_binds,
            dedicated_card,
            instance_label,
            topology_tags,
            resources,
            providers,
            inventory,
            preset_dropins,
            identity,
            platform_baseline,
            card_facts,
            frontend,
        },
        platform,
    ) = match preflight(&a) {
        Ok(b) => b,
        Err(e) => return terminal(Some(&notifier), e.exit_code(), e.code(), &e),
    };
    // step 10: the node identity, then agent.mgmt bound on every configured address before READY
    #[cfg(feature = "bed-probe-root")]
    let root = a
        .state_root
        .clone()
        .unwrap_or_else(|| PathBuf::from(mgmt::identity::PRODUCTION_STATE_ROOT));
    #[cfg(not(feature = "bed-probe-root"))]
    let root = PathBuf::from(mgmt::identity::PRODUCTION_STATE_ROOT);
    // WP-D0-11 task 1: the log moves to its bounded file in the agent's state area; instrumentation never stops startup
    if let Err(e) = crate::log_sink::LOG.attach(&root) {
        tracing::warn!(error = %e, "agent: the log directory cannot be opened; log lines stay on stderr");
    }
    // the leaf's validity starts from the system clock: the agent has no trusted time source yet (SEAM-06; a residual
    // of WP-D0-05 PR-1). A wrong clock can only make clients refuse the leaf, never accept a wrong one
    #[allow(
        clippy::disallowed_methods,
        reason = "WP-D0-05 PR-1: the mgmt leaf's notBefore; no SEAM-06 trusted time in the agent yet"
    )]
    let wall = std::time::SystemTime::now();
    let Some(now) = wall
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
    else {
        let e = mgmt::identity::IdentityError::Clock;
        return terminal(Some(&notifier), e.exit_code(), None, &e);
    };
    // the interim server certificate of agent.mgmt.cluster is the node's own chain, so it names those addresses too
    // (SEAM-13 OD-ID-23's svc leaf for mgmt.{cluster_zone} is owed with the cluster association)
    let all_binds = [binds.as_slice(), cluster_binds.as_slice()].concat();
    let node = match mgmt::identity::start(&root, &mgmt::identity::sans(&all_binds), now) {
        Ok(n) => n,
        Err(e) => return terminal(Some(&notifier), e.exit_code(), None, &e),
    };
    // XO MAJOR 18 Nov 2026: the leaf above came from an unqualified clock; this thread re-mints it whenever it stops
    // fitting the clock (a step, RN-7's renewal point), so a card started on a wrong clock recovers with no restart
    let renewer = mgmt::leaf_renew::Renewer::new(&node, mgmt::identity::sans(&all_binds));
    // R40 (SEAM-17, 18 Nov 2026): the renewer also feeds readiness `management.clock`, the agent's own view of its wall
    // clock against the high-water mark it keeps in its state directory (advisory; never `ready`)
    let clock = mgmt::clock_watch::ClockWatch::open(
        &root,
        now.saturating_mul(1_000),
        renewer.not_after_s(),
    );
    if let Err(e) = mgmt::leaf_renew::spawn(renewer.with_clock(std::sync::Arc::clone(&clock))) {
        tracing::error!(error = %e, "agent.mgmt: the management leaf renewal thread could not start");
    }
    let tls = match mgmt::listener::tls_config(std::sync::Arc::clone(&node.leaf)) {
        Ok(c) => c,
        Err(e) => return terminal(Some(&notifier), exit::INTERNAL, None, &e),
    };
    let mut listeners = Vec::with_capacity(binds.len());
    for addr in &binds {
        match mgmt::listener::bind(*addr) {
            Ok(l) => listeners.push(l),
            // SEAM-12 INV-NET-01: never another address or port
            Err(e) => {
                let code = mgmt::listener::bind_code(&e);
                return terminal(
                    Some(&notifier),
                    exit::CONFIG,
                    code,
                    &format!("agent.mgmt cannot bind {addr}: {e}"),
                );
            }
        }
    }
    // agent.mgmt.cluster (SEAM-12 0x0007; SEAM-17 §3.1 rule 1, OD-MGT-01 (a)): only when node.toml names it; the
    // listener, never the request, fixes the cluster authority
    let mut cluster_listeners = Vec::with_capacity(cluster_binds.len());
    for addr in &cluster_binds {
        match mgmt::listener::bind(*addr) {
            Ok(l) => cluster_listeners.push(l),
            // SEAM-12 INV-NET-01: never another address or port
            Err(e) => {
                let code = mgmt::listener::bind_code(&e);
                return terminal(
                    Some(&notifier),
                    exit::CONFIG,
                    code,
                    &format!("agent.mgmt.cluster cannot bind {addr}: {e}"),
                );
            }
        }
    }
    // agent.mgmt.local (SEAM-12 0x0002; SEAM-17 §3.10.4, §3.10.5): the node realm's claim over the host journal and the
    // uid-0 socket, bound before READY
    let journal: std::sync::Arc<std::sync::Mutex<dyn crate::bootstrap_store::Journal>> =
        node.journal.clone();
    let (claim_host, claim_created) =
        match mgmt::local::ClaimHost::open(journal, node.node_id, now.saturating_mul(1000)) {
            Ok(h) => h,
            Err(e) => return terminal(Some(&notifier), exit::INTERNAL, None, &e),
        };
    // the development-mode state machine (S1.8 tasks 2-3) over the same journal and floors: the mode the package
    // verification policy reads, the status view and the agent.admin.local transitions. The identity start read the
    // same 0x8050 history first, so a refusal here is unexpected; without it the node verifies under the production
    // policy and its mode cannot change (fail closed)
    // the development root's store (SEAM-13 OD-ID-17): /var/lib/nv-stx/agent/dev-identity on a card (the agent's own
    // StateDirectory), <state root>/dev-identity in a bed-probe-root build that names one
    #[cfg(feature = "bed-probe-root")]
    let dev_identity = a.state_root.as_ref().map_or_else(
        || PathBuf::from(crate::devmode::DEV_IDENTITY_DIR),
        |r| r.join("dev-identity"),
    );
    #[cfg(not(feature = "bed-probe-root"))]
    let dev_identity = PathBuf::from(crate::devmode::DEV_IDENTITY_DIR);
    let devmode = match crate::devmode::DevMode::open(
        node.floors.clone(),
        node.journal.clone(),
        *node.node_id.as_bytes(),
        dedicated_card,
        now.saturating_mul(1000),
        dev_identity,
    ) {
        Ok(d) => Some(std::sync::Arc::new(d)),
        Err(e) => {
            tracing::warn!(error = %e, "development mode: the mode state is unavailable; production policy only");
            None
        }
    };
    // Per SEAM-17 §3.18.6 (S2.13): a dev-failpoints build's host journal consults the development-mode state's armed
    // failpoints at its two mgt.journal.* points; a build without the feature has no such points at all
    #[cfg(feature = "dev-failpoints")]
    if let Some(dm) = devmode.as_ref() {
        match node.journal.lock() {
            Ok(mut j) => j.set_failpoints(dm.faults_handle()),
            Err(_) => {
                tracing::warn!(
                    "development mode: the journal lock is poisoned; no journal failpoint is wired"
                );
            }
        }
    }
    // the packages store behind the upload routes (S1.7 PR-1)
    #[cfg(feature = "bed-probe-root")]
    let bed_state = a.state_root.as_deref();
    #[cfg(not(feature = "bed-probe-root"))]
    let bed_state = None;
    // EX-D0-11: the footprint report's baseline, taken before READY so a report covers this run of the agent
    // (off the runtime: the sample runs one `systemctl show` child); a failed task leaves the route's 503
    let footprint_facts = platform.clone();
    let footprint = tokio::task::spawn_blocking(move || {
        crate::footprint::FootprintHost::start(
            std::sync::Arc::new(crate::footprint::HostSources),
            footprint_facts,
        )
    })
    .await
    .ok()
    .map(std::sync::Arc::new);
    #[cfg(feature = "bed-probe-root")]
    let share = a
        .preset_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(preset::PRODUCTION_SHARE_DIR));
    #[cfg(not(feature = "bed-probe-root"))]
    let share = PathBuf::from(preset::PRODUCTION_SHARE_DIR);
    // WP-D0-04 task 8: the ownership registry host with zero adapters, loaded with the M0 platform baseline (the
    // platform's clock servo). Its guard is what the helper's ProvisionPool/MountPool will be checked against; the
    // claim host serves its snapshot at GET /v1/system/nodes/{node_id}/resource-ownership (SEAM-26 §3.26).
    // S4.13 task 5: a node in development mode at start also holds SEAM-26 §3.28's RDMA records of its functions
    // (platform-owned, Use delegated to nv-stx, no Allocate); a production node none until an administrator assigns
    let rdma_development = devmode
        .as_deref()
        .is_some_and(|d| d.state().mode == nv_stx_config::devmode::NodeMode::Development);
    #[cfg(feature = "bed-probe-root")]
    let sys_root = a.probe_root.clone().unwrap_or_else(|| PathBuf::from("/"));
    #[cfg(not(feature = "bed-probe-root"))]
    let sys_root = PathBuf::from("/");
    let ownership = std::sync::Arc::new(RegistryGuard::new(Registry::with_records(
        crate::rdma_ownership::initial_records(&sys_root, rdma_development),
    )));
    // node.toml's label and [topology] tags (SEAM-11 §3.6), served as declared at
    // GET /v1/system/nodes/{node_id}/topology, with the admitted facts' deployment profile
    let topology = mgmt::local::NodeTopologySource {
        instance_label,
        deployment_profile: platform.deployment_profile,
        tags: topology_tags,
    };
    // the same [resources] the resource-policy view reports: the packages store enforces its effective staging budget
    let staging_budget = resources.staging_budget_bytes;
    // S1.6 part 3: the preset each role's effective configuration names (node.toml `[resources] preset`)
    let preset_id = resources.preset.to_string();
    // Per SEAM-20 §3.16 (XO ruling, 10 November 2026), the management idempotency records expire on the boot clock of
    // this node; the boot ID is read once, here, at start
    let retention = mgmt::idempotency::Retention::new(
        std::sync::Arc::new(mgmt::idempotency::SystemBoot::read()),
        *node.node_id.as_bytes(),
    );
    // the packages store serves the upload routes, over HTTP and (WP-D1-02 E1) over the console channel
    let packages = mgmt::package::open_for_node(
        bed_state,
        platform,
        now.saturating_mul(1000),
        node.journal.clone(),
        devmode.clone(),
        &share,
        staging_budget,
        retention.clone(),
    );
    if let Some(p) = &packages {
        // WP-D1-03 T6a: the channel's GET /v1/system/config reads what agent.mgmt's does
        p.set_channel_config(mgmt::package::ChannelConfig {
            node: node.node_id,
            footprint: footprint.clone(),
            desired: claim_host.desired.clone(),
        });
        // the core-upgrade records an earlier process left, reconciled by the loaded digest at start (SEAM-19 §3.18.2)
        p.reconcile_upgrades(true);
        // S2.2 task 7b: a native-dependency service upgrade left installing asks the helper's InstallRelease again,
        // which verifies an installed tree and never overwrites it (a reconciliation, SEAM-20 INV-ERR-13)
        mgmt::package::service_upgrades::resume(p);
        // EX-D0-04 F2: an installation an earlier process left activating is decided from the journal and the disk
        // (SEAM-19 §3.17 "Crash recovery"): active if ActivateGeneration's effect is there, else failed; never activated
        mgmt::installations::reconcile_at_start(p);
    }
    // owner ruling G2-R3: report_seq is the host journal's committed head after startup recovery (the frame sequence
    // the audit list's positions are, read by the one `journal_head` GET /v1/events starts from), fixed for this
    // process; the journal only grows, so it never decreases across boots. An unreadable or empty journal has no
    // position, and then no report is held (503)
    let report_seq = claim_host.store.journal_head().ok().flatten();
    let inventory_facts = match (inventory, report_seq, startup_observation(now)) {
        (Some(i), Some(seq), Some(at)) => Some(
            mgmt::inventory::InventoryFacts::from_startup(
                &i.snapshot,
                i.memory_bytes,
                i.nic_names,
                seq,
                at,
            )
            // S2.11 task 1: the debug qualification, read once here, read-only, from /proc and /sys
            .with_debug(mgmt::inventory::debug_qualification(std::path::Path::new(
                "/",
            ))),
        ),
        _ => None,
    };
    // WP-D1-04 task 3: the one data-stack state (the role units up) that the console channel's HELLO reports and its
    // session watches and `GET /v1/readiness` `data` reads; its sampler re-reads the units every SAMPLE_EVERY on the
    // agent's runtime, for the agent's life
    let data_stack = mgmt::data_stack::DataStack::host();
    drop(tokio::spawn(
        std::sync::Arc::clone(&data_stack).sample_every(mgmt::data_stack::SAMPLE_EVERY),
    ));
    let claim_host = claim_host
        .with_data_stack(Some(std::sync::Arc::clone(&data_stack)))
        // G2-R3: the startup inventory facts, served at GET /v1/system/nodes/{node_id}/inventory
        .with_inventory(inventory_facts)
        .with_ownership(Some(std::sync::Arc::clone(&ownership)))
        // S1.6 task 5: the admitted preset's platform baseline (SEAM-26 §3.10), served at
        // GET /v1/system/nodes/{node_id}/platform-baseline
        .with_platform_baseline(platform_baseline)
        .with_topology(Some(topology))
        // node.toml's [resources] with its defaults applied (SEAM-19 §3.10), the preset and budgets this agent
        // applies, served at GET /v1/system/nodes/{node_id}/resource-policy
        .with_resource_policy(Some(resources))
        // the log directory the sink writes (attached above), served read-only at GET /v1/system/logs
        .with_log_dir(Some(root.join(crate::log_sink::LOG_SUBDIR)))
        // CP-001 / S4.23 T2 (b) P1: PUT /v1/system/config/webhook-files/{name}, staged in the agent's state area
        // (STAGED_DIR on a card) and written by the helper's install_webhook_file; without the packages store (no
        // helper queue) the route answers ERR_DEPENDENCY_UNAVAILABLE and journals nothing
        .with_webhook_files(packages.as_ref().map(|p| {
            std::sync::Arc::new(mgmt::webhook_files::WebhookFiles::new(
                node.journal.clone(),
                root.join(nv_stx_config::webhook_file::STAGED_LEAF),
                PathBuf::from(nv_stx_config::webhook_file::WEBHOOK_DIR),
                std::sync::Arc::new(mgmt::webhook_files::HelperInstall::new(
                    std::sync::Arc::clone(p),
                )),
                now.saturating_mul(1000),
            ))
        }))
        .with_packages(packages.clone())
        .with_footprint(footprint)
        // S4.22 step 2: the agent's own rss/pss, read at request time, served at GET /v1/system/metrics
        .with_metrics(Some(std::sync::Arc::new(
            mgmt::metrics_read::HostMetrics::new(crate::footprint::HostSources),
        )))
        // S4.22 S1: the stored export-sink configuration, folded from its 0x80B0 records; a damaged history leaves it
        // unopened and GET/PUT /v1/system/observability/config answer ERR_DEPENDENCY_UNAVAILABLE
        .with_observability(
            mgmt::observability_store::ObservabilityHost::open(
                node.journal.clone(),
                now.saturating_mul(1000),
            )
            .map_err(|e| tracing::error!(error = e, "observability config: the store did not open"))
            .ok()
            .map(std::sync::Arc::new),
        )
        .with_devmode(devmode.clone())
        // MASTER_PLAN §9.4.19 task 1: the console-binding store folds its floor from the journal; an undecodable
        // 0x8021 frame leaves it unopened and the route answers ERR_DEPENDENCY_UNAVAILABLE. Slice 2a: it signs the
        // enrollment CSR and seals the console's secrets with the MK, and reads the key epoch from the floors
        .with_console(
            mgmt::console::ConsoleHost::open(
                node.journal.clone(),
                node.keys.clone(),
                std::sync::Arc::new(node.floors.clone()),
                now.saturating_mul(1000),
                // slice 3b: the redeem poller runs on the agent's runtime, never a request's
                tokio::runtime::Handle::current(),
                mgmt::console_poll::PollTiming::PRODUCTION,
            )
            .map_err(|e| tracing::error!(error = ?e, "console bindings: the store did not open"))
            .ok()
            // T6a: the channel's HELLO reports the node's mode and development epoch
            .map(|h| {
                std::sync::Arc::new(
                    h.with_devmode(devmode.clone())
                        .with_packages(packages.clone())
                        .with_retention(retention.clone())
                        .with_data_stack(std::sync::Arc::clone(&data_stack)),
                )
            }),
        )
        .with_mgmt_spki_sha256(node.mk_spki_sha256())
        .with_clock(Some(clock));
    #[cfg(feature = "bed-probe-root")]
    let runtime_dir = a.state_root.as_ref().map_or_else(
        || PathBuf::from(mgmt::local::PRODUCTION_RUNTIME_DIR),
        |s| s.join("run"),
    );
    #[cfg(not(feature = "bed-probe-root"))]
    let runtime_dir = PathBuf::from(mgmt::local::PRODUCTION_RUNTIME_DIR);
    // S1.18 slice 1, WP-D3-21 slice 3: one provider supervisor per hosted instance (CP-023 on its nvpv.sock, CP-020's
    // management session on its mgmt.sock), each on its own thread, only when node.toml's interim [providers] names
    // it; nothing hosted never touches the instance's socket path. A bed's provider account is the owner of its state
    // root (the test-only bed-probe-root build)
    #[cfg(feature = "bed-probe-root")]
    let provider_cfg: mgmt::providers::ConfigFor = {
        let (state_root, runtime_dir) = (a.state_root.clone(), runtime_dir.clone());
        Box::new(move |spec: &'static mgmt::providers::ProviderSpec| {
            state_root.as_ref().map_or_else(
                || mgmt::providers::SupervisorConfig::production(&runtime_dir, spec),
                |s| {
                    let uid = std::fs::metadata(s)
                        .map_or(u32::MAX, |m| std::os::unix::fs::MetadataExt::uid(&m));
                    mgmt::providers::SupervisorConfig::bed(s, uid, spec)
                },
            )
        })
    };
    #[cfg(not(feature = "bed-probe-root"))]
    let provider_cfg: mgmt::providers::ConfigFor = {
        let runtime_dir = runtime_dir.clone();
        Box::new(move |spec: &'static mgmt::providers::ProviderSpec| {
            mgmt::providers::SupervisorConfig::production(&runtime_dir, spec)
        })
    };
    // S4.22 S2b-2: the CP-006 session is served from the stored configuration and the agent's own series, and the
    // provider's sink status comes back for GET /v1/system/observability/config; without a store or a metrics source
    // the session stays watched only
    let cp006_export = mgmt::observability_store::ExportStatus::default();
    // S4.22 S4: R2 audit delivery over the same session: J1 batches from the host journal's audit records, the R2
    // cursors folded from their 0x80B1 records; a damaged cursor history leaves it unopened (no R2 method declared)
    let audit_export = claim_host.observability.clone().and_then(|observability| {
        let wall_origin_ms = now.saturating_mul(1000);
        let origin = std::time::Instant::now();
        let now_ms: std::sync::Arc<dyn Fn() -> u64 + Send + Sync> =
            std::sync::Arc::new(move || {
                wall_origin_ms
                    .saturating_add(u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX))
            });
        mgmt::audit_export::AuditExportHost::open(
            node.journal.clone(),
            std::sync::Arc::new(claim_host.store.clone()),
            observability,
            *node.node_id.as_bytes(),
            now_ms,
        )
        .map_err(|e| tracing::error!(error = e, "audit export: the R2 cursor store did not open"))
        .ok()
        .map(std::sync::Arc::new)
    });
    let export_ctx = match (claim_host.observability.clone(), claim_host.metrics.clone()) {
        (Some(observability), Some(metrics)) => {
            let mut producer = [0u8; 8];
            // a fresh producer instance per agent process (OTLP profile v1 §4: the exporter re-anchors on a change)
            match aws_lc_rs::rand::SecureRandom::fill(
                &aws_lc_rs::rand::SystemRandom::new(),
                &mut producer,
            ) {
                Ok(()) => Some(std::sync::Arc::new(mgmt::providers::ExportContext {
                    observability,
                    metrics,
                    status: cp006_export.clone(),
                    producer_instance: u64::from_be_bytes(producer),
                    service_instance_id: node.node_id.to_text(),
                    audit: audit_export.clone(),
                })),
                Err(_) => {
                    tracing::error!(
                        "cp-006 export: no entropy for the producer instance; not served"
                    );
                    None
                }
            }
        }
        _ => None,
    };
    // S4.28 slice 1: the DTS adapter's last report, kept for node /capabilities (read there without any call); S4.28
    // R2: the BMC adapter's in its own context, so neither can stand in the other's entry
    let nvi06_ctx = std::sync::Arc::new(mgmt::providers::IntegrationContext::default());
    let nvi11_ctx = std::sync::Arc::new(mgmt::providers::IntegrationContext::default());
    let provider_cfg: mgmt::providers::ConfigFor = {
        let inner = provider_cfg;
        let (nvi06_ctx, nvi11_ctx) = (
            std::sync::Arc::clone(&nvi06_ctx),
            std::sync::Arc::clone(&nvi11_ctx),
        );
        Box::new(move |spec: &'static mgmt::providers::ProviderSpec| {
            let ctx = if *spec == mgmt::providers::NVI11BMC {
                &nvi11_ctx
            } else {
                &nvi06_ctx
            };
            inner(spec)
                .with_export(export_ctx.clone())
                .with_integration(Some(std::sync::Arc::clone(ctx)))
        })
    };
    // WP-D3-07 slice 4d: the helper UnitControl requests of this start for each row of the compiled provider-unit
    // table (Start when [providers] hosts it, Stop when not hosted but installed), planned before the provider set
    // takes the configuration; run below, only for the instances the host journal has never recorded
    let unit_plan =
        mgmt::unit_requests::plan(&|instance: &str| providers.hosts(instance), &*provider_cfg);
    // S2.2 task 5d-b-1: the run set (journal first, node.toml's hosted only for an instance with no 0x8032 record;
    // nothing new on an unreadable journal, A1) at start, and after every 0x8032 append through the packages store.
    // S2.2 task 5d-a (condition 2): the journal decides through the instance's current installation, so an instance
    // whose current installation is removed or revoked is not supervised even when [providers] hosts it (its kept
    // release link would otherwise be dialled), and removing a failed or replaced installation leaves the current one
    // running. The packages store also reads which provider runs from which release through the set (the removals'
    // checks)
    let provider_set = std::sync::Arc::new(mgmt::providers::ProviderSet::new(
        providers.clone(),
        provider_cfg,
    ));
    let provider_journal: std::sync::Arc<std::sync::Mutex<dyn crate::bootstrap_store::Journal>> =
        node.journal.clone();
    provider_set.reconcile(&provider_journal);
    if let Some(p) = &packages {
        // S1.4 (a): an installation's provider Start sends the service's preset drop-in first
        p.set_preset_dropins(std::sync::Arc::clone(&preset_dropins));
        // S2.13 PR-4: dev.bundles.capture reports the admitted facts and their BOM
        if let Some(c) = &card_facts {
            p.set_card_facts(std::sync::Arc::clone(c));
        }
        p.set_providers(std::sync::Arc::clone(&provider_set));
        // OQ-D0-17 (B) slice 1: a third-party-runtime member roll's quorum gate reads PD's view from the CP-019 broker
        // in storage (storage.broker.local, the search's client); the agent holds no meta-plane credential
        p.set_broker(std::sync::Arc::new(mgmt::search::UnixBrokerClient::under(
            &runtime_dir,
        )));
        // OQ-D0-17 (B) slice 3: a metadata member roll left unsettled resumes once its broker client is attached; it
        // waits, bounded, for the broker to answer (storage may still be starting)
        mgmt::package::service_upgrades::resume_meta_rolls(p);
        // and a store a failed roll left under PD's evict-leader scheduler is resumed by itself (#3375 review M1)
        mgmt::package::meta_roll::spawn_reconcile(p);
        // S2.2 task 5d-b: a disabled, failed, removed or revoked installation's provider whose socket still listens is
        // stopped
        // (the ticker's first look, a tick after start, covers an instance that left the run set across a restart)
        provider_set.set_stopper(mgmt::installations::stopper(p));
        // a journal-started instance whose socket is missing gets its Start re-issued: a tick after start, then at
        // most once per RESTART_INTERVAL (fsp01, 10 November 2026: a refused Start was never re-issued)
        provider_set.start_restarts(
            std::sync::Arc::clone(&provider_journal),
            mgmt::installations::starter(p),
        );
    }
    // S4.22 S2a: CP-006 on its nvpv.sock, like CP-023; its state feeds /services and the observability view
    // S4.18 B4: CP-005's management session is supervised for the backup routes; /services does not list it yet
    // S4.28 slice 1: the DTS adapter's state and last report feed node /capabilities integrations[]; R2 the BMC one's
    let [
        cp023_status,
        cp020_status,
        cp006_status,
        _cp005_status,
        nvi06_status,
        nvi11_status,
    ] = provider_set.statuses();
    // WP-D3-07 slice 4d (SEAM-19 §3.6): the helper's UnitControl requests of this start, one at a time on their own
    // thread: Start for each hosted provider whose admitted release resolves, Stop for each one not hosted that is
    // installed. Under the persisted development epoch; nothing without the mode state (fail closed). The merged rule
    // (#1931 with #1808, `unit_requests::route`): node.toml decides only an instance with no 0x8032 record ever; a
    // journal-decided instance the provider set supervises (cp-023, cp-020) is the provider set's; any other
    // journal-decided instance (authn-reference) gets one request bound to its deciding record here (Start when it
    // runs, else Stop). No instance gets two Starts, or a Start and a Stop, from the two producers
    let unit_control = mgmt::unit_requests::start(
        mgmt::unit_requests::Producer::below(&runtime_dir, node.node_id)
            .with_dropins(std::sync::Arc::clone(&preset_dropins)),
        unit_plan,
        &*node.journal,
        devmode.as_deref(),
    );
    // WP-D3-07 slice 4b: the node realm's provider-mechanism login, only when node.toml's interim [providers] names
    // authn-reference; the broker dials the provider on the first request, never at start
    #[cfg(feature = "bed-probe-root")]
    let authn = a.state_root.as_ref().map_or_else(
        || mgmt::authn::AuthnBroker::production(&runtime_dir),
        |s| {
            let uid =
                std::fs::metadata(s).map_or(u32::MAX, |m| std::os::unix::fs::MetadataExt::uid(&m));
            mgmt::authn::AuthnBroker::bed(s, uid)
        },
    );
    #[cfg(not(feature = "bed-probe-root"))]
    let authn = mgmt::authn::AuthnBroker::production(&runtime_dir);
    let authn = providers
        .hosts(mgmt::providers::AUTHN_REF.instance)
        .then(|| std::sync::Arc::new(authn));
    let claim_host = claim_host
        .with_provider(cp023_status)
        .with_cp020_provider(cp020_status)
        .with_cp006_provider(cp006_status)
        .with_cp006_export(cp006_export)
        .with_nvi06(nvi06_status, nvi06_ctx)
        .with_nvi11(nvi11_status, nvi11_ctx)
        .with_audit_export(audit_export)
        .with_authn(authn);
    let (local, local_path) = match mgmt::local::bind(&runtime_dir) {
        Ok(l) => l,
        Err(e) => {
            return terminal(
                Some(&notifier),
                exit::INTERNAL,
                None,
                &format!("agent.mgmt.local cannot bind: {e}"),
            );
        }
    };
    note(&format!(
        "agent.mgmt.local: {}{}",
        local_path.display(),
        if claim_created {
            " (activation claim created)"
        } else {
            ""
        }
    ));
    tracing::info!(
        listener = "agent.mgmt",
        node_id = %node.node_id.to_text(),
        fingerprint = %node.fingerprint.display(),
        ca_file = %node.ca_file.display(),
        first_enable = node.first_enable,
        "node identity ready"
    );
    note(&format!(
        "agent.mgmt: node {} fingerprint {} (MK certificate {}){}",
        node.node_id.to_text(),
        node.fingerprint.display(),
        node.ca_file.display(),
        if node.first_enable {
            ", activated now"
        } else {
            ""
        }
    ));
    // a stop that arrived during startup is honoured before READY (plan-check item 9): never READY, then stop
    let mut pending = poll_once(signals.next());
    while let Some(Some(SignalEvent::Reload)) = pending {
        note_reload();
        pending = poll_once(signals.next());
    }
    if let Some(event) = pending {
        return stop(event, &notifier, None);
    }
    // S2.12 N1, per SEAM-19 §3.22: the previous run's marker decides whether this start follows a recovery; if so its
    // mgt.recovery.reconciled record is appended through the journal now, before READY (a failure is logged, never
    // fatal), and the new marker is written only at READY
    let mut run_marker = {
        use mgmt::idempotency::BootSource as _;
        crate::recovery::reconciled::at_start(
            &claim_host.store,
            node.node_id,
            &root,
            mgmt::idempotency::SystemBoot::read().boot_id(),
        )
    };
    // READY=1 means local startup is done and agent.mgmt is bound (SEAM-19 §3.5, §3.12)
    if let Err(e) = notifier.ready() {
        return terminal(Some(&notifier), exit::INTERNAL, None, &e);
    }
    if let Some(r) = run_marker.as_mut() {
        r.ready(crate::recovery::reconciled::unix_ms(&claim_host.store));
    }
    // S2.12, per SEAM-19 §3.22: the supervision state file in the agent's state directory, at READY and then after every
    // durable mode transition, so SSH/OS recovery can prove the card even after this process has crashed. Without the
    // mode state (fail closed above) a file left by an earlier run is removed, never left to name a stale state
    let publisher = crate::supervision_state::Publisher::new(
        root.clone(),
        node.node_id.to_text(),
        node.fingerprint.display(),
    );
    match devmode.as_ref() {
        Some(dm) => dm.publish_supervision_state(publisher, "ready"),
        None => publisher.withdraw_logged("ready without the mode state"),
    }
    // WP-D0-04 task 7: management and data readiness, kept apart per role (INV-DEP-31). No role runs under the agent
    // yet (the supervisor, task 6, is the operator's 7b.3 shortcut), so this is the empty host: management ready, data
    // unconfigured. STATUS= is display only (SEAM-19 L547)
    let readiness = NodeReadiness::empty_host(true, RunningState::EnabledEmpty);
    let records = ownership.read(Registry::len);
    let status = format!(
        "{STATUS_STARTED}; {}; ownership: {records} record{} (0 adapters)",
        readiness.summary(),
        if records == 1 { "" } else { "s" }
    );
    if let Err(e) = notifier.status(&status) {
        return terminal(Some(&notifier), exit::INTERNAL, None, &e);
    }
    tracing::info!(
        f.status = status.as_str(),
        management_ready = readiness.management_ready,
        data = readiness.data_name(),
        roles = readiness.roles.len(),
        ownership_records = records,
        ownership_generation = ownership.registry_generation(),
        "ready (local startup)"
    );
    // SEAM-19 OD-DEP-21: the watchdog ping is the only idle wakeup; absent WATCHDOG_USEC means no watchdog. It starts
    // after READY=1: systemd arms the watchdog only once startup is complete, and a ping before READY raced step 10's
    // identity and binds (train-20261106T115650Z: WATCHDOG=1 before READY=1 at 248 ms under load)
    let watchdog = match watchdog_interval(|k| std::env::var(k).ok()) {
        Some(interval) => {
            match spawn_watchdog(notifier.clone(), interval, watchdog_alive(spawn, interval)) {
                Ok(w) => Some(w),
                Err(e) => return terminal(Some(&notifier), exit::INTERNAL, None, &e),
            }
        }
        None => None,
    };
    // the listener runs until the service returns; the runtime's shutdown drops it and every connection
    // one host for both sockets: the claim's account and sessions are the ones login, me and logout see
    // S4.2 c: POST /v1/search reaches the CP-019 broker at <runtime_dir>/mdbroker/broker.sock (SEAM-12 0x0026); a
    // storage that does not serve it answers 503 per request, never at start
    // WP-M0-20 task 4c slice 2d (SEAM-17 §3.21.3): on a KMS card (the KMS unit's account installed, as for
    // agent.svcadmit.local) agent.mgmt serves the KmsAdmin relay. S4.17: its anchors come from node.toml's
    // [identity.store] (the signed bundle at or above the 0x8013 floor, read only) and its revocation knowledge from
    // [identity.feed]; either missing or refused only closes the relay, never the start (kms_relay::source). The launch
    // token is the one the agent's KMS launch below holds on the shared SCC; none before that launch ran (503)
    let kms_scc = crate::service_admission::UnitSource::Passwd(PathBuf::from(
        crate::service_admission::PASSWD,
    ))
    .role_installed(nv_stx_types::ServiceRole::Kms)
    .then(|| {
        std::sync::Arc::new(mgmt::kms_relay::SupervisorScc::new(
            runtime_dir.join("supervisor/kms/supervisor.sock"),
        ))
    });
    let kms_relay = kms_scc.as_ref().map(|scc| {
        let floors = node.floors.clone();
        let relay = mgmt::kms_relay::source::open(
            mgmt::kms_relay::source::Inputs {
                identity: &identity,
                floor: std::sync::Arc::new(move || {
                    use nv_stx_identity::floors::FloorStore as _;
                    floors
                        .load()
                        .ok()
                        .map(|f| f.trust_bundle_generation.map_or(0, |g| g.get()))
                }),
                keys: std::sync::Arc::clone(&node.keys),
                mk_cert: node.certified.cert.get(1).map(|c| c.as_ref().to_vec()),
            },
            std::sync::Arc::clone(scc) as std::sync::Arc<dyn mgmt::kms_relay::KmsScc>,
        );
        tracing::info!(
            route = mgmt::kms_relay::ADMIN_REQUESTS_PATH,
            closed = relay
                .closed_reason(devmode.as_deref().is_some_and(|d| {
                    d.state().mode == nv_stx_config::devmode::NodeMode::Development
                }))
                .unwrap_or("no"),
            "KMS card: the KmsAdmin relay is served"
        );
        std::sync::Arc::new(relay)
    });
    // WP-D3-14 task 5: the officer unseal-share end writes a share only to a peer running as the KMS unit account
    // (SEAM-22 INV-KMS-13), its uid resolved here from /etc/passwd; unresolved, every submission answers 503
    let kms_unseal = kms_scc.as_ref().map(|scc| {
        let account = crate::service_admission::SUPERVISED_UNITS
            .iter()
            .find(|u| u.role == nv_stx_types::ServiceRole::Kms)
            .map(|u| u.account);
        let kms_uid = account.and_then(|a| match nv_stx_net::proc_ids::read_account_uid(a) {
            Ok(uid) => Some(uid),
            Err(e) => {
                tracing::warn!(
                    account = a,
                    refusal = %e,
                    "KMS card: the KMS unit account's uid is unresolved; the unseal-share route answers 503"
                );
                None
            }
        });
        std::sync::Arc::new(mgmt::kms_unseal::SupervisorUnseal::new(
            std::sync::Arc::clone(scc),
            kms_uid,
        )) as std::sync::Arc<dyn mgmt::kms_unseal::KmsUnseal>
    });
    // #2250 review M1: one storage SCC session, shared by the cluster session check and the relayed profile write.
    // Also the one storage launch-token handle (nv-stx3's condition): the storage launch below holds its token here,
    // and any later storage SCC user (a storage-faults relay) takes this same Arc
    let storage_scc = std::sync::Arc::new(mgmt::cluster_session::SupervisorStorageScc::new(
        runtime_dir.join("supervisor/storage/supervisor.sock"),
    ));
    // S2.13 PR-3 (dev-failpoints only): storage failpoints are relayed over storage's supervisor socket on this same
    // handle, so the token the storage launch below holds is the one each relay checks storage's HelloAck against;
    // with no launch held nothing is dialled and a storage arm answers ERR_DEPENDENCY_UNAVAILABLE
    #[cfg(feature = "dev-failpoints")]
    if let Some(dm) = devmode.as_ref() {
        dm.attach_storage_faults(std::sync::Arc::clone(&storage_scc)
            as std::sync::Arc<dyn mgmt::console::faults::StorageFaults>);
    }
    // S4.20 P1b-2b: the host-driven provider ticks (a provider whose running release declares tick_s), their nested
    // 0x0101 calls relayed over this same storage SCC under the per-installation tick grant
    provider_set.start_ticks(
        std::sync::Arc::clone(&storage_scc)
            as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>,
        node.node_id,
    );
    // S4.22 task 2 slice 1b (ruling R10): the lb's SCC handle behind the namespace metric store. On an lb card the lb
    // launcher below (S4.22, the lb an activated role) holds each launch's token here; until then it holds none, dials
    // nothing and the store stays empty
    let lb_scc = std::sync::Arc::new(mgmt::ns_metrics::SupervisorLbScc::new(
        runtime_dir.join("supervisor/lb/supervisor.sock"),
    ));
    // KMS launch token slice (b) (SEAM-19 §3.6, §3.7): on a KMS card the agent reconciles the kms role's activation
    // records with roles/kms and launches the standing release itself, holding that launch's instance token for the
    // relay. Off the runtime, after this start's provider UnitControl requests (they queue without the queue's lock).
    // Ruling R14 (SEAM-19 §3.11 step 8): each launch leaves the agent's copy of its token in the state directory
    // (<state>/launch, which survives the agent's restart; /run/nv-stx/agent does not), so the next start adopts a
    // running role that proves it, instead of restarting it
    let launch_copies = std::sync::Arc::new(mgmt::launch_copy::LaunchCopies::production(&root));
    // S1.6 part 3 (SEAM-19 §3.5, §3.10): before a role's launch the agent writes the role's effective configuration
    // from the applied desired document into <state>/services/<role> (/var/lib/nv-stx/services on a card, beside the
    // agent's own /var/lib/nv-stx/agent); the directories are packaging's
    let role_config = mgmt::desired_config::RoleConfig {
        desired: claim_host.desired.clone(),
        services_root: root
            .parent()
            .map_or_else(|| root.join("services"), |p| p.join("services")),
        preset: preset_id,
    };
    let kms_launcher = kms_scc.as_ref().map(|scc| {
        let mode = devmode.clone();
        mgmt::kms_launch::KmsLauncher {
            scc: std::sync::Arc::clone(scc),
            journal: node.journal.clone(),
            helper: std::sync::Arc::new(mgmt::kms_launch::QueuePort::below(&runtime_dir)),
            disk: std::sync::Arc::new(mgmt::kms_launch::CardRoles::production(
                mgmt::kms_launch::KMS_ROLE,
            )),
            units: std::sync::Arc::new(mgmt::kms_launch::Systemd),
            copies: std::sync::Arc::clone(&launch_copies),
            node: node.node_id,
            epoch: std::sync::Arc::new(move || mode.as_ref().map(|d| d.state().epoch)),
            config: Some(role_config.clone()),
            // S4.27 PR-2: kms's preset row's drop-in before each launch
            dropins: Some(std::sync::Arc::clone(&preset_dropins)),
        }
    });
    // Storage launch token (SEAM-19 §3.6, §3.7; storage an activated role since PR1 of the XO's q134): on a storage
    // card (the storage unit's account installed, the helper's role_eligible signal) the agent reconciles storage's
    // activation records with roles/storage (journalling a pre-existing verified link's active record when it has
    // none), adopts the nv-stx-storage its earlier run launched, or restarts it with a fresh instance token bound to
    // the standing active record, and holds the token on the one storage SCC handle above, shared with the cluster
    // verifier and dispatch; no record and no admitted release launches nothing and the SCC stays 503. In the same
    // thread, after the KMS launch. Storage admission PR2: the launcher is kept (an Arc) and attached to the packages
    // store, so a data-service service upgrade activates and launches storage in this process, without an agent
    // restart; after its start the role-launch thread runs its relaunch ticker and settles the data-service upgrades an
    // earlier process left unsettled
    let storage_launcher = crate::service_admission::UnitSource::Passwd(PathBuf::from(
        crate::service_admission::PASSWD,
    ))
    .installed_in(
        &crate::service_admission::ADMISSION_UNITS,
        nv_stx_types::ServiceRole::Storage,
    )
    .then(|| {
        let mode = devmode.clone();
        std::sync::Arc::new(mgmt::storage_launch::StorageLauncher {
            scc: std::sync::Arc::clone(&storage_scc),
            journal: node.journal.clone(),
            helper: std::sync::Arc::new(mgmt::kms_launch::QueuePort::below(&runtime_dir)),
            release: std::sync::Arc::new(mgmt::storage_launch::CardStorage::production()),
            disk: std::sync::Arc::new(mgmt::kms_launch::CardRoles::production(
                mgmt::storage_launch::STORAGE_ROLE.0,
            )),
            units: std::sync::Arc::new(mgmt::kms_launch::Systemd),
            copies: std::sync::Arc::clone(&launch_copies),
            node: node.node_id,
            epoch: std::sync::Arc::new(move || mode.as_ref().map(|d| d.state().epoch)),
            config: Some(role_config.clone()),
            // S4.13 slice 2 (R34 (2)): the admitted-native document beside storage's configuration, derived from the
            // journal and the native-dependency store the helper installs into (<state>/releases/native-deps, beside
            // <state>/services)
            native: Some(mgmt::admitted_native::NativeAdmission {
                packages: packages.clone(),
                services_root: role_config.services_root.clone(),
                native_deps_root: root.parent().map_or_else(
                    || root.join("releases/native-deps"),
                    |p| p.join("releases/native-deps"),
                ),
                // S4.13 task 5: the RDMA functions nv-stx may Use, from the node's ownership registry
                rdma: Some(crate::rdma_ownership::ClaimSource {
                    guard: std::sync::Arc::clone(&ownership),
                    node: node.node_id,
                }),
            }),
            // CP-001 P2 (S4.27 PR-2's step for storage): storage's preset row's drop-in before each launch, then the
            // release's worker plumbing units
            dropins: Some(std::sync::Arc::clone(&preset_dropins)),
            worker_units: &nv_stx_config::helper::STORAGE_WORKER_UNITS,
            relaunch: mgmt::storage_launch::Relaunch::default(),
        })
    });
    // the launcher is attached to the packages store only after its start returned, in the role-launch thread below
    // (StorageLauncher::run_at_start; review L1): before then a data-service admission is refused
    if storage_launcher.is_none() {
        tracing::info!(
            unit = mgmt::storage_launch::STORAGE_UNIT,
            "storage launch: the storage account is not installed; storage is not launched here"
        );
        // no launcher will reconcile a storage activation: an unsettled storage data-service upgrade settles now
        if let Some(p) = &packages {
            mgmt::package::service_upgrades::resume_activations(
                p,
                nv_stx_types::ServiceRole::Storage,
            );
        }
    }
    // S4.22 (the XO's option (b); SEAM-19 co-owner conditions (a)-(c), 17 November 2026): on an lb card (the lb unit's
    // account installed, the helper's role_eligible signal) the agent reconciles the lb's activation records with
    // roles/lb (journalling a pre-existing link's active record only when the packages store admitted that release
    // under the trust policy), adopts the nv-stx-lb its earlier run launched, or restarts it with a fresh instance
    // token bound to the standing active record, holding the token on the lb SCC handle above. No record and no
    // adoptable release launches and stops nothing. In the role-launch thread, after storage's start (the lb's session
    // needs storage); then it is attached to the packages store, so a data-service upgrade of an lb release activates
    // and launches the lb without an agent restart
    let lb_launcher = crate::service_admission::UnitSource::Passwd(PathBuf::from(
        crate::service_admission::PASSWD,
    ))
    .installed_in(
        &crate::service_admission::ADMISSION_UNITS,
        nv_stx_types::ServiceRole::Lb,
    )
    .then(|| {
        let mode = devmode.clone();
        let trust: std::sync::Arc<dyn mgmt::lb_launch::LbTrust> = match &packages {
            Some(p) => p.clone(),
            None => std::sync::Arc::new(mgmt::lb_launch::NoPackages),
        };
        std::sync::Arc::new(mgmt::lb_launch::LbLauncher {
            scc: std::sync::Arc::clone(&lb_scc),
            journal: node.journal.clone(),
            helper: std::sync::Arc::new(mgmt::kms_launch::QueuePort::below(&runtime_dir)),
            release: std::sync::Arc::new(mgmt::lb_launch::CardLb::production()),
            trust,
            disk: std::sync::Arc::new(mgmt::kms_launch::CardRoles::production(
                mgmt::lb_launch::LB_ROLE.0,
            )),
            units: std::sync::Arc::new(mgmt::kms_launch::Systemd),
            copies: std::sync::Arc::clone(&launch_copies),
            node: node.node_id,
            epoch: std::sync::Arc::new(move || mode.as_ref().map(|d| d.state().epoch)),
            config: Some(role_config.clone()),
            // S4.27 PR-2: the lb's preset row's drop-in before each launch
            dropins: Some(std::sync::Arc::clone(&preset_dropins)),
            relaunch: mgmt::storage_launch::Relaunch::default(),
        })
    });
    if lb_launcher.is_none() {
        tracing::info!(
            unit = mgmt::lb_launch::LB_UNIT,
            "lb launch: the lb account is not installed; the lb is not launched here"
        );
        // no launcher will reconcile an lb activation: an unsettled lb data-service upgrade settles now
        if let Some(p) = &packages {
            mgmt::package::service_upgrades::resume_activations(p, nv_stx_types::ServiceRole::Lb);
        }
    }
    // bed only (sealed feature `bed-probe-root`): a bench host has no helper or systemd, so the bed launcher starts
    // storage with a token and hands the agent the same token in a 0600 file; never both that and a real launch
    #[cfg(feature = "bed-probe-root")]
    if let Some(path) = a.bed_storage_token_file.as_deref() {
        if storage_launcher.is_some() {
            return terminal(
                Some(&notifier),
                exit::CONFIG,
                None,
                &format!(
                    "{BED_STORAGE_TOKEN_FLAG} {}: the storage account is installed, so the agent launches storage \
                     itself; a bed token file and a real storage launch are never both used",
                    path.display()
                ),
            );
        }
        match bed_storage_token(path) {
            Ok(token) => {
                storage_scc.hold(token);
                tracing::info!(
                    path = %path.display(),
                    "bed: storage launch token held from file (bed-probe-root)"
                );
            }
            Err(e) => return terminal(Some(&notifier), exit::CONFIG, None, &e),
        }
    }
    // test clock (a2): this node's storage role for the fifth re-entry requirement: the storage launcher (the storage
    // account installed). A bed build ALWAYS counts as the role (pilot review HIGH): its storage is started by the bed
    // launcher outside the helper, so no RoleActivation record ever proves "no launch", and the token-file argument is
    // as editable as node.toml; the bed, the only build whose CP-019 accepts a test-clock frontier, always asks storage
    #[cfg(feature = "bed-probe-root")]
    let bed_storage = true;
    #[cfg(not(feature = "bed-probe-root"))]
    let bed_storage = false;
    let storage_role = storage_launcher.is_some() || bed_storage;
    if kms_launcher.is_some() || storage_launcher.is_some() || lb_launcher.is_some() {
        let storage_packages = packages.clone();
        let lb_packages = packages.clone();
        let storage_here = storage_launcher.is_some();
        let lb_here = lb_launcher.is_some();
        let spawned = std::thread::Builder::new()
            .name("role-launch".into())
            .spawn(move || {
                run_role_launches(
                    unit_control,
                    kms_launcher.map(|l| move || drop(l.start())),
                    storage_launcher.map(|l| {
                        move || {
                            // storage admission PR2: the start, then the launcher attached (review L1), the
                            // relaunch ticker, and the data-service upgrades an earlier process left unsettled
                            drop(l.run_at_start(
                                storage_packages.as_ref(),
                                mgmt::storage_launch::RELAUNCH_TICK,
                            ));
                        }
                    }),
                    lb_launcher.map(|l| {
                        move || {
                            // S4.22: as storage's, after storage's start returned
                            drop(l.run_at_start(
                                lb_packages.as_ref(),
                                mgmt::lb_launch::RELAUNCH_TICK,
                            ));
                        }
                    }),
                );
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "role launch: the launch thread did not start; nothing launched");
            // no launcher is attached, so an unsettled data-service upgrade of its role settles now (failed with the
            // prerequisite error unless the journal already shows its activation's outcome)
            for (here, role) in [
                (storage_here, nv_stx_types::ServiceRole::Storage),
                (lb_here, nv_stx_types::ServiceRole::Lb),
            ] {
                if here && let Some(p) = &packages {
                    tracing::error!(role = ?role,
                        "role launch: no launcher of the role is attached; its data-service upgrades are refused until the next agent start"
                    );
                    mgmt::package::service_upgrades::resume_activations(p, role);
                }
            }
        }
    } else {
        drop(unit_control);
    }
    // WP-D3-17 L1: on every card with an [identity] table, the device attestation loop dials the [identity.feed]
    // members with MK and holds the card's device decision for L2. Like the relay it never fails the start: an unusable
    // input closes it with a WARN and a readiness reason (crate::attest)
    let attester = {
        let floors = node.floors.clone();
        let epochs = node.floors.clone();
        let dev = devmode.clone();
        crate::attest::open(crate::attest::Inputs {
            identity: &identity,
            floor: std::sync::Arc::new(move || {
                use nv_stx_identity::floors::FloorStore as _;
                floors
                    .load()
                    .ok()
                    .map(|f| f.trust_bundle_generation.map_or(0, |g| g.get()))
            }),
            key_epoch: std::sync::Arc::new(move || {
                use nv_stx_identity::floors::FloorStore as _;
                epochs.load().ok().map(|f| f.key_epoch.get())
            }),
            keys: std::sync::Arc::clone(&node.keys),
            mk_cert: node.certified.cert.get(1).map(|c| c.as_ref().to_vec()),
            node: node.node_id,
            development: std::sync::Arc::new(move || {
                dev.as_deref().is_some_and(|d| {
                    d.state().mode == nv_stx_config::devmode::NodeMode::Development
                })
            }),
            timing: crate::attest::Timing::PRODUCTION,
        })
        .map(std::sync::Arc::new)
    };
    // S5.5 (WP-D4-05): a requalification reads the package host's signature facts and the attester's verified device
    // decision, live; without them every fact is unknown and the node stays production_ineligible
    if let Some(dev) = devmode.as_deref() {
        dev.set_requalification_facts(std::sync::Arc::new(crate::devmode::LiveFacts {
            packages: claim_host.packages.clone(),
            attester: attester.clone(),
        }));
        // test clock (a): the fifth re-entry requirement reads and discards the test-clock frontier through storage
        dev.set_test_clock_frontiers(std::sync::Arc::new(
            crate::devmode::test_clock::SccFrontiers::new(std::sync::Arc::clone(&storage_scc)
                as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>),
        ));
        // test clock (c): a development session's test-clock script, and its clear at production re-entry, through
        // storage
        dev.set_test_clock_scripts(std::sync::Arc::new(
            crate::devmode::test_clock::SccScripts::new(std::sync::Arc::clone(&storage_scc)
                as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>),
        ));
        // test clock (a2): with no storage role and no storage launch record, the requirement needs no storage call
        dev.set_storage_role(storage_role);
    }
    // WP-D3-17 L2a: the hosted roles' service decisions, requested with that device decision under the agent's `agent`
    // identity (Development only) and served over agent.svcadmit.local; never fails the start (crate::attest::service)
    let service_decisions = attester.as_ref().and_then(|a| {
        use nv_stx_identity::floors::FloorStore as _;
        let a = std::sync::Arc::clone(a);
        let floors = node.floors.clone();
        let epochs = node.floors.clone();
        let dev = devmode.clone();
        crate::attest::service::open(
            &identity,
            std::sync::Arc::new(move || {
                floors
                    .load()
                    .ok()
                    .map(|f| f.trust_bundle_generation.map_or(0, |g| g.get()))
            }),
            node.node_id,
            std::sync::Arc::new(move || a.device_decision()),
            std::sync::Arc::new(move || epochs.load().ok().map(|f| f.key_epoch.get())),
            std::sync::Arc::new(move || {
                let id = dev.as_deref()?.agent_identity().ok()?;
                crate::attest::service::agent_certified(&id)
            }),
        )
        .map(std::sync::Arc::new)
    });
    // S5.8 slice 9 (SEAM-12 §3.10.4 Managed; OD-NET-01 interim delivery (a)): with node.toml's [frontend], the
    // frontend-reconcile thread keeps nv-stx-frontend on the bound group's rendering, fetched through CP-023's closed
    // internal op on the agent's own supervised session (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9,
    // option b)); without it nothing runs. Off the runtime, like upgrade-reconcile
    if let Some(f) = frontend {
        let journal = node.journal.clone();
        let mode = devmode.clone();
        let stamp = devmode.clone();
        crate::frontend::production::spawn(crate::frontend::production::Wiring {
            frontend: f,
            cluster: crate::attest::agent_cluster(&identity, {
                use nv_stx_identity::floors::FloorStore as _;
                node.floors
                    .load()
                    .ok()
                    .map(|f| f.trust_bundle_generation.map_or(0, |g| g.get()))
            }),
            route: std::sync::Arc::clone(&provider_set)
                as std::sync::Arc<dyn crate::frontend::InternalRoute>,
            storage: std::sync::Arc::clone(&storage_scc)
                as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>,
            services_root: root
                .parent()
                .map_or_else(|| root.join("services"), |p| p.join("services")),
            runtime_dir: runtime_dir.clone(),
            node: node.node_id,
            inputs: std::sync::Arc::new(move || {
                mgmt::unit_requests::inputs(&*journal, mode.as_deref())
            }),
            journal: node.journal.clone(),
            // SEAM-18 INV-TEL-44: the change records carry the development epoch while the node is in Development
            development: std::sync::Arc::new(move || {
                let s = stamp.as_deref()?.state();
                (s.mode == nv_stx_config::devmode::NodeMode::Development).then_some(s.epoch)
            }),
        });
    }
    // S1.18 wiring: agent.mgmt.cluster's product login, attached once storage confirms the product realm from its own
    // bootstrap statement (mgmt::realm_confirm, retried until it does; 503 until then), for the trust bundle's cluster
    let product_login = mgmt::realm_confirm::start(
        !cluster_listeners.is_empty(),
        crate::attest::agent_cluster(&identity, {
            use nv_stx_identity::floors::FloorStore as _;
            let f = node.floors.load().ok();
            f.map(|f| f.trust_bundle_generation.map_or(0, |g| g.get()))
        }),
        std::sync::Arc::clone(&storage_scc)
            as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>,
        *claim_host.password_policy(),
    );
    // S4.19 T1 slice 5: a system-role caller's tenant reads are recorded through this node's J1 audit-only door
    let system_read_audit =
        mgmt::system_read_audit::journal_sink(claim_host.store.clone(), claim_host.node);
    let claim_host = std::sync::Arc::new(
        claim_host
            .with_broker(Some(std::sync::Arc::new(
                mgmt::search::UnixBrokerClient::under(&runtime_dir),
            )))
            .with_kms_relay(kms_relay)
            // WP-D3-14 task 5: on a KMS card, the officer unseal-share route reaches the KMS on the same supervisor
            // socket and under the same launch rule (nothing dialled without a launch the helper ran)
            .with_kms_unseal(kms_unseal)
            // S4.22 slice 1b: the lb's namespace metrics over its SCC, kept apart from the system-scope source above
            .with_ns_metrics(Some(std::sync::Arc::new(
                mgmt::ns_metrics::NamespaceMetricStore::new(lb_scc),
            )))
            // S1.18: agent.mgmt.cluster's cluster session check, asking storage's Authorization role over the SCC,
            // whose answer carries storage's qualified time (XO ruling TT-A1). Fail closed: until the storage launch
            // above holds a launch the helper ran, every cluster request answers 503 (mgmt::cluster_session module docs)
            .with_cluster_verifier(Some(std::sync::Arc::new(
                mgmt::cluster_session::ClusterVerifier::new(std::sync::Arc::clone(&storage_scc)
                    as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>),
            )))
            // S1.18 issuer: the product realm's login (mgmt::cluster_login::ProductLogin over this storage SCC), late-bound
            .with_product_login_slot(product_login)
            // S1.6 task 5: node /storage-discoveries asks storage's read-only discovery over the same storage SCC
            // (503 until the storage launch above holds a launch the helper ran)
            .with_storage_scc(Some(std::sync::Arc::clone(&storage_scc)
                as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>))
            // q192 G5 PR2: node /storage-pools/adopt journals its intent on this node's journal, then asks storage
            // over the same storage SCC (503 until the storage launch above holds a launch the helper ran)
            .with_storage_pools(Some(std::sync::Arc::new(
                mgmt::storage_pools::StoragePools::new(
                    node.journal.clone(),
                    std::sync::Arc::clone(&storage_scc)
                        as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>,
                    retention.clone(),
                    now.saturating_mul(1000),
                ),
            )))
            // KMS 2e (ii-a2): the verified session's ProductDispatch routes, to CP-023's supervised session, its
            // nested metadata.dispatch relayed over the same storage SCC
            // S4.18 B4 step 7: field 13 states this node's development epoch from its own mode state (0 in production)
            .with_cluster_dispatch(Some(std::sync::Arc::new({
                let mode = devmode.clone();
                mgmt::cluster_dispatch::ClusterDispatch::new(
                    std::sync::Arc::clone(&provider_set)
                        as std::sync::Arc<dyn mgmt::cluster_dispatch::RouteHandler>,
                    std::sync::Arc::clone(&storage_scc)
                        as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>,
                )
                .with_development(std::sync::Arc::new(move || {
                    let s = mode.as_deref()?.state();
                    (s.mode == nv_stx_config::devmode::NodeMode::Development).then_some(s.epoch)
                }))
                // S4.19 T1 slice 5: the allowed record is durable before the 200, or the read is refused
                .with_system_read_audit(system_read_audit)
            })))
            // S4.14: the key routes: storage's internal.auz.evaluate with kms_op over the same SCC first (its ALLOW
            // carries the KmsAdminAssertion), then CP-023's supervised session with the KMS hop
            .with_keys_dispatch(Some(std::sync::Arc::new(
                mgmt::keys_dispatch::KeysDispatch::new(
                    std::sync::Arc::clone(&provider_set)
                        as std::sync::Arc<dyn mgmt::cluster_dispatch::RouteHandler>,
                    std::sync::Arc::clone(&storage_scc)
                        as std::sync::Arc<dyn mgmt::cluster_session::StorageScc>,
                ),
            )))
            // S4.21: the racks routes: storage's internal.auz.evaluate over the same SCC first, then CP-020's
            // supervised management session, only on its explicit ALLOW
            // S4.13 slice 1: GET .../accelerators asks the storage launch this handle holds (503 until it holds one)
            .with_accelerators(Some(std::sync::Arc::clone(&storage_scc)
                as std::sync::Arc<dyn mgmt::accelerators::StorageCapability>))
            .with_racks_dispatch(Some(std::sync::Arc::new(
                mgmt::racks_dispatch::RacksDispatch::new(
                    std::sync::Arc::new(mgmt::providers::RackTelemetryRoute(
                        std::sync::Arc::clone(&provider_set),
                    )),
                    storage_scc,
                ),
            )))
            .with_attester(attester)
            .with_service_decisions(service_decisions.clone()),
    );
    // agent.mgmt asks for an optional client certificate only where the relay can judge one (SEAM-13 §3.13.1)
    let node_tls = match claim_host
        .kms_relay
        .as_ref()
        .and_then(|r| r.client_verifier())
    {
        Some(v) => {
            match mgmt::listener::tls_config_with_clients(std::sync::Arc::clone(&node.leaf), v) {
                Ok(c) => c,
                Err(e) => return terminal(Some(&notifier), exit::INTERNAL, None, &e),
            }
        }
        None => std::sync::Arc::clone(&tls),
    };
    let _server = tokio::spawn(mgmt::listener::serve(
        listeners,
        node_tls,
        std::sync::Arc::clone(&claim_host),
        mgmt::session::Authority::Node,
    ));
    let _cluster = (!cluster_listeners.is_empty()).then(|| {
        tokio::spawn(mgmt::listener::serve(
            cluster_listeners,
            tls,
            std::sync::Arc::clone(&claim_host),
            mgmt::session::Authority::Cluster,
        ))
    });
    // management is ready (READY=1 sent, agent.mgmt serving): a committing core upgrade this process entered
    // completes within its gate (SEAM-19 §3.18.2 R6)
    if let Some(p) = &claim_host.packages {
        p.set_management_ready();
        // S2.3 G1: then keep passing (every 2 s, at most 180 s: past the 120 s committing gate) while an upgrade is
        // mid-way, so it completes with no one looking; off the runtime (the passes take the journal's lock)
        let p = std::sync::Arc::clone(p);
        let spawned = std::thread::Builder::new()
            .name("upgrade-reconcile".to_owned())
            .spawn(move || {
                let ran = p.drive_upgrade_reconcile(90, &|| {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                });
                tracing::info!(
                    f.passes = ran,
                    "core upgrade: readiness reconcile driver done"
                );
            });
        if let Err(e) = spawned {
            tracing::warn!(f.error = %e, "core upgrade: the readiness reconcile driver did not start; views still reconcile");
        }
    }
    let at_stop = std::sync::Arc::clone(&claim_host);
    // slice 3b §6: after the listeners, resume the one eligible enrollment claim (never before READY, never delaying it)
    if let Some(console) = claim_host.console.clone() {
        tokio::spawn(async move { console.resume() });
    }
    // S1.6 S6-R27: agent.admin.local's trust reprovision replaces the same store's policy
    let admin_packages = claim_host.packages.clone();
    let _local = tokio::spawn(mgmt::local::serve(local, claim_host));
    // WP-D3-17 B3 (operator ruling q74 (c)): agent.svcadmit.local, a supervised unit's development leaf issued here from
    // the held root (refused outside Development). Bound only with the state machine open and a supervised unit's
    // account installed; a missing group or a refused bind leaves it absent, the safe side
    let svcadmit_path = devmode.clone().and_then(|dev| {
        crate::service_admission::start(&runtime_dir, dev, node.node_id, service_decisions)
    });
    // agent.admin.local (SEAM-12 0x0006; SEAM-17 §3.18.2; SEAM-19 OD-DEP-13): the root-only development verbs, on their
    // own thread (one connection at a time). A refused bind leaves the node serving without it: the mode then cannot
    // change, which is the safe side (the socket's directory must be closed to group writes; a bed's umask may not be)
    let admin_path = devmode.and_then(|dev| match mgmt::admin::bind(&runtime_dir) {
        Ok(l) => {
            let path = l.path().to_path_buf();
            let spawned = std::thread::Builder::new()
                .name("nvstx-admin-local".to_owned())
                .spawn(move || mgmt::admin::serve(&l, &dev, admin_packages.as_ref()));
            match spawned {
                Ok(_) => Some(path),
                Err(e) => {
                    tracing::warn!(error = %e, "agent.admin.local: the serving thread did not start");
                    let _ = std::fs::remove_file(&path);
                    None
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = ?e, "agent.admin.local cannot bind; development mode cannot change");
            None
        }
    });
    // agent.recovery.local (SEAM-12 0x0003; SEAM-17 §3.19; WP-D1-18 slice 1b): the recovery login and status, its own
    // accept thread, its connections on this runtime. A missing nvstx-recovery group or a refused bind leaves the node
    // serving without it (no recovery login then)
    let recovery_path = crate::recovery::socket::start(
        &runtime_dir,
        std::sync::Arc::clone(&at_stop),
        tokio::runtime::Handle::current(),
    );
    let _node = node;
    let _ownership = ownership;
    loop {
        match signals.next().await {
            Some(SignalEvent::Reload) => note_reload(),
            event => {
                // only this process's own socket is removed (SEAM-19 §3.9)
                let _ = std::fs::remove_file(&local_path);
                if let Some(p) = &admin_path {
                    let _ = std::fs::remove_file(p);
                }
                if let Some(p) = &recovery_path {
                    let _ = std::fs::remove_file(p);
                }
                if let Some(p) = &svcadmit_path {
                    let _ = std::fs::remove_file(p);
                }
                // a clean stop writes the refusal fold's outstanding counts (SEAM-18 §3.7)
                if matches!(event, Some(SignalEvent::Stop(_))) {
                    let host = std::sync::Arc::clone(&at_stop);
                    let n = tokio::task::spawn_blocking(move || host.flush_refusals())
                        .await
                        .unwrap_or(0);
                    if n > 0 {
                        tracing::info!(
                            f.records = n,
                            "local-only refusals: outstanding counts written at stop"
                        );
                    }
                }
                // S1.18 slice 1: the provider supervisors end off the runtime, sending SHUTDOWN on an open session
                let set = std::sync::Arc::clone(&provider_set);
                let _ = tokio::task::spawn_blocking(move || set.stop_all()).await;
                // S2.12 N1: a clean stop's run marker (the end of the signal stream leaves it saying running)
                if matches!(event, Some(SignalEvent::Stop(_)))
                    && let Some(r) = run_marker.as_ref()
                {
                    r.stopped(crate::recovery::reconciled::unix_ms(&at_stop.store));
                }
                return stop(event, &notifier, watchdog);
            }
        }
    }
}

/// A stop event (or the end of the signal stream) ends the service.
fn stop(
    event: Option<SignalEvent>,
    notifier: &Notifier,
    watchdog: Option<nv_stx_runtime::notify::WatchdogHandle>,
) -> u8 {
    let name = match event {
        Some(SignalEvent::Stop(StopSignal::Terminate)) => "SIGTERM",
        Some(SignalEvent::Stop(StopSignal::Interrupt)) => "SIGINT",
        Some(SignalEvent::Reload) | None => {
            drop(watchdog);
            return terminal(
                Some(notifier),
                exit::INTERNAL,
                None,
                &"the signal stream ended",
            );
        }
    };
    let sent = notifier.stopping();
    drop(watchdog);
    match sent {
        Ok(_) => terminal(None, exit::OK, None, &format!("stopped on {name}")),
        Err(e) => terminal(
            None,
            exit::INTERNAL,
            None,
            &format!("stop on {name}: STOPPING=1 not sent: {e}"),
        ),
    }
}

/// Polls `fut` once, without waiting: `Some(output)` if it is ready now. The signal future is cancel-safe
/// (`poll_recv`), so dropping it unready loses no signal.
pub(crate) fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Steps 5-8: `node.toml`, the preset and its BOM, the probe snapshot, the preflight and the preset fit check
/// (SEAM-19 §3.8, §3.12). Returns `node.toml`'s
/// `[management] bind` and `cluster_bind` addresses and the admitted platform facts.
pub(crate) fn preflight(
    a: &ServeArgs,
) -> Result<(Binds, nv_stx_package::verify::PlatformFacts), StartupError> {
    let loaded = bootstrap::load(&a.config)?;
    #[cfg(feature = "bed-probe-root")]
    let share = a
        .preset_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(preset::PRODUCTION_SHARE_DIR));
    #[cfg(not(feature = "bed-probe-root"))]
    let share = PathBuf::from(preset::PRODUCTION_SHARE_DIR);
    let resolved =
        preset::resolve(&share, &loaded.config.resources.preset).map_err(StartupError::Preset)?;
    #[cfg(feature = "bed-probe-root")]
    let prober = match &a.probe_root {
        // SEAM-01 INV-WS-40: (0.62 §8.8) the sealed constructor is named by a root-anchored path, which never resolves
        // through a generic parameter or `Self`
        Some(root) => super::probe::PlatformProber::bed_probe_root(root),
        None => probe::PlatformProber::production(),
    };
    #[cfg(not(feature = "bed-probe-root"))]
    let prober = probe::PlatformProber::production();
    let snapshot = probe::snapshot(&prober).map_err(StartupError::Facts)?;
    // the admitted platform facts are the ones artifact verification checks (S1.7 PR-1); the node facts and the BOM
    // that admitted them are dev.bundles.capture's (S2.13 PR-4)
    let (node_facts, platform) = facts::admit(&resolved.bom, &snapshot)?;
    let card_facts = mgmt::dev_bundles::CardFacts::new(
        node_facts,
        resolved.bom.card_slug.clone(),
        &resolved.preset.bom,
    )
    .map(std::sync::Arc::new);
    if card_facts.is_none() {
        tracing::warn!(
            preset = %resolved.preset.id,
            "agent: the preset's bom is not 64 lowercase hex digits; dev.bundles.capture answers unsupported"
        );
    }
    // §3.12: the preset fit check after the BOM preflight; DEP_PRESET_UNFIT stops the start here, before READY
    preset::fit(&resolved.preset, &prober, &loaded.config.providers.hosted)?;
    // S1.4 (a), SEAM-19 §3.8 "Render outputs" (1): only a preset the fit check admitted renders its units' drop-ins
    let preset_dropins = std::sync::Arc::new(resolved.preset.dropins());
    // S1.6 task 5 (SEAM-26 §3.10): the admitted preset's baseline, taken once here and never re-read per request; a
    // preset without a budget has none, and GET .../platform-baseline answers 503 (it gates nothing at start)
    let platform_baseline =
        nv_stx_mgmt_api::platform_baseline::AdmittedPresetBaseline::from_preset(&resolved.preset);
    match &platform_baseline {
        Some(b) => tracing::info!(
            preset = %b.preset_id,
            "agent: the admitted preset's platform baseline is held for GET .../platform-baseline"
        ),
        None => tracing::warn!(
            preset = %resolved.preset.id,
            "agent: the admitted preset has no budget.platform_baseline; GET .../platform-baseline answers 503"
        ),
    }
    // owner ruling G2-R3: the inventory's two extra facts, read once here beside the snapshot by the same prober and
    // held; a missing one leaves the inventory route at 503 and never stops the start (it gates nothing)
    // SEAM-11 INV-TOP-43: nothing is probed at request time
    let inventory = match (prober.mem_total_bytes(), prober.nic_names()) {
        (Ok(memory), Ok(nics)) => Some(StartupInventory {
            snapshot,
            memory_bytes: memory,
            nic_names: nics,
        }),
        (memory, nics) => {
            tracing::warn!(
                memory = ?memory.err(),
                nics = ?nics.err(),
                "agent: the inventory facts are incomplete; GET .../inventory answers 503"
            );
            None
        }
    };
    let dedicated_card = loaded.config.development.dedicated_card;
    let m = loaded.config.management;
    Ok((
        Binds {
            node: m.bind,
            cluster: m.cluster_bind,
            dedicated_card,
            instance_label: loaded.config.instance_id,
            topology_tags: loaded.config.topology,
            resources: loaded.config.resources,
            providers: loaded.config.providers,
            inventory,
            preset_dropins,
            identity: loaded.config.identity,
            platform_baseline,
            card_facts,
            frontend: loaded.config.frontend,
        },
        platform,
    ))
}

/// When the startup facts were observed: a per-process random boot identity (the host's `boot_id` would be a third
/// probe, which G2-R3 does not admit), monotonic 0 (the observation is this process's origin) and the advisory wall
/// clock of the start, `now` seconds, in milliseconds. `None` when the entropy source fails (then no report is held,
/// never an invented identity).
fn startup_observation(now: u64) -> Option<nv_stx_topology::report::ObservedAt> {
    use aws_lc_rs::rand::SecureRandom as _;
    let mut boot_id = [0u8; 16];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut boot_id)
        .map_err(|_| tracing::warn!("agent: no entropy for the inventory's boot identity"))
        .ok()?;
    Some(nv_stx_topology::report::ObservedAt {
        boot_id,
        monotonic_ns: 0,
        wall_clock_advisory: Some(now.saturating_mul(1000)),
    })
}

/// The startup facts the inventory report is built from (owner ruling G2-R3): the one probe snapshot and the
/// MemTotal and interface names read beside it.
pub(crate) struct StartupInventory {
    /// The snapshot the preflight admitted.
    pub(crate) snapshot: facts::ProbeSnapshot,
    /// `MemTotal` in bytes.
    pub(crate) memory_bytes: u64,
    /// The interface names, sorted.
    pub(crate) nic_names: Vec<String>,
}

/// The management listeners' configured addresses.
pub(crate) struct Binds {
    /// `agent.mgmt` (SEAM-12 0x0001).
    pub(crate) node: Vec<std::net::SocketAddr>,
    /// `agent.mgmt.cluster` (SEAM-12 0x0007); empty binds no cluster listener.
    pub(crate) cluster: Vec<std::net::SocketAddr>,
    /// `[development] dedicated_card`: the one development-mode precondition with a live source in this build.
    pub(crate) dedicated_card: bool,
    /// node.toml's `instance_id`, the card's label (SEAM-11 §3.6; not a SEAM-02 `InstanceId`).
    pub(crate) instance_label: String,
    /// node.toml's `[topology]` tags, absent ones `None`.
    pub(crate) topology_tags: nv_stx_config::bootstrap::Topology,
    /// node.toml's `[resources]`, its absent keys at the parser's L0 defaults (SEAM-19 §3.10).
    pub(crate) resources: nv_stx_config::bootstrap::Resources,
    /// node.toml's interim `[providers]` (S1.18 slice 1): which provider processes the agent supervises.
    pub(crate) providers: nv_stx_config::bootstrap::Providers,
    /// The inventory's startup facts; `None` when MemTotal or the interface names could not be read.
    pub(crate) inventory: Option<StartupInventory>,
    /// S1.4 (a): the `50-nv-stx-preset.conf` drop-in of each `.service` unit the admitted preset budgets (empty for an
    /// unbudgeted preset), sent to the helper before the agent starts that unit.
    pub(crate) preset_dropins: crate::mgmt::unit_requests::PresetDropins,
    /// node.toml's `[identity]` (S4.17): the KMS relay's trust inputs, each absent, set or refused (never fatal).
    pub(crate) identity: nv_stx_config::bootstrap::Identity,
    /// S1.6 task 5: the admitted preset's ID and `budget.platform_baseline`, served at
    /// `GET /v1/system/nodes/{node_id}/platform-baseline`; `None` when the preset has no budget (the route's 503).
    pub(crate) platform_baseline:
        Option<nv_stx_mgmt_api::platform_baseline::AdmittedPresetBaseline>,
    /// S2.13 PR-4: the admitted node facts and the BOM that admitted them, `dev.bundles.capture`'s platform facts;
    /// `None` only when the preset's `bom` is not a digest (it always is, once the preset parsed).
    pub(crate) card_facts: Option<std::sync::Arc<crate::mgmt::dev_bundles::CardFacts>>,
    /// S5.8 slice 9 (interim (D3)): node.toml's `[frontend]` binding, checked at load; `None` runs no frontend
    /// reconciler.
    pub(crate) frontend: Option<nv_stx_config::bootstrap::Frontend>,
}

/// The watchdog's liveness probe: a no-op task spawned onto the runtime must report back within a quarter of the
/// interval. Workers that are all stuck never run it, so the ping stops and systemd restarts the unit (a blind pinger
/// would hide the hang). It runs only at the watchdog's cadence, so it adds no wakeup of its own.
pub(crate) fn watchdog_alive(
    spawn: impl Fn(Box<dyn FnOnce() + Send>) + Send + 'static,
    interval: Duration,
) -> impl Fn() -> bool + Send + 'static {
    let bound = (interval / 4).max(Duration::from_millis(1));
    move || {
        let (tx, rx) = mpsc::sync_channel::<()>(1);
        spawn(Box::new(move || {
            let _ = tx.send(());
        }));
        rx.recv_timeout(bound).is_ok()
    }
}

/// The role launches of one agent start (KMS launch token slice (b); storage launch token, nv-stx3's option (B)): both
/// wait for this start's provider `UnitControl` requests (`unit_control`, joined once), then the KMS launch runs on its
/// own `kms-launch` thread and the storage launch on this one, so a slow or refused KMS launch (each helper request
/// waits at most `kms_launch::RESULT_WAIT`, 60 s) never holds the storage launch back. A KMS thread that cannot be
/// spawned launches no KMS (logged at error); the storage launch still runs. S4.22: the lb launch runs on this thread
/// after the storage launch returned (the lb's session needs storage), and on an lb-only card on its own.
pub(crate) fn run_role_launches<K, S, L>(
    unit_control: Option<std::thread::JoinHandle<()>>,
    kms: Option<K>,
    storage: Option<S>,
    lb: Option<L>,
) where
    K: FnOnce() + Send + 'static,
    S: FnOnce(),
    L: FnOnce(),
{
    if let Some(t) = unit_control {
        let _ = t.join();
    }
    if let Some(k) = kms
        && let Err(e) = std::thread::Builder::new()
            .name("kms-launch".into())
            .spawn(k)
    {
        tracing::error!(error = %e, "kms launch: the launch thread did not start; nothing launched");
    }
    if let Some(s) = storage {
        s();
    }
    if let Some(l) = lb {
        l();
    }
}

fn note_reload() {
    tracing::info!("SIGHUP: reload is not supported yet; still running");
    note("SIGHUP: reload is not supported yet; still running");
}

/// The bed storage launch token from `path` (test-only, `--bed-storage-token-file`): a regular file, never a symlink,
/// owned by this process's effective uid, with no group or other permission bits, at most
/// [`BED_STORAGE_TOKEN_MAX_BYTES`], holding 64 lowercase hex characters and an optional trailing newline.
///
/// # Errors
/// One line naming the path and the reason, never a byte of the file.
#[cfg(any(test, feature = "bed-probe-root"))]
pub(crate) fn bed_storage_token(
    path: &std::path::Path,
) -> Result<nv_stx_config::instance_token::InstanceToken, String> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let refuse = |why: &dyn Display| format!("bed storage token file {}: {why}", path.display());
    let lstat = std::fs::symlink_metadata(path).map_err(|e| refuse(&e.kind()))?;
    if lstat.file_type().is_symlink() {
        return Err(refuse(&"is a symlink"));
    }
    // O_NOFOLLOW and O_NONBLOCK: a path swapped for a symlink or a FIFO after the lstat neither follows nor blocks
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)
        .map_err(|e| refuse(&e.kind()))?;
    let meta = file.metadata().map_err(|e| refuse(&e.kind()))?;
    if !meta.file_type().is_file() {
        return Err(refuse(&"is not a regular file"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(refuse(&format_args!(
            "mode {:o} has group or other bits (0600 or tighter only)",
            meta.mode() & 0o7777
        )));
    }
    let ids = nv_stx_net::proc_ids::current().map_err(|e| refuse(&e))?;
    nv_stx_net::proc_ids::owner_rule(meta.uid(), ids).map_err(|e| refuse(&e))?;
    if meta.len() > BED_STORAGE_TOKEN_MAX_BYTES {
        return Err(refuse(&format_args!(
            "{} bytes, more than {BED_STORAGE_TOKEN_MAX_BYTES}",
            meta.len()
        )));
    }
    let mut raw = Vec::new();
    file.take(BED_STORAGE_TOKEN_MAX_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| refuse(&e.kind()))?;
    if !u64::try_from(raw.len()).is_ok_and(|n| n <= BED_STORAGE_TOKEN_MAX_BYTES) {
        return Err(refuse(&format_args!(
            "more than {BED_STORAGE_TOKEN_MAX_BYTES} bytes"
        )));
    }
    let text = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let text = std::str::from_utf8(text).map_err(|_| refuse(&"is not UTF-8"))?;
    nv_stx_config::instance_token::InstanceToken::from_env_value(text).map_err(|e| refuse(&e))
}

/// One `tracing` event and one stderr line per terminal outcome (and, for a refusal under systemd, `STATUS=`);
/// returns `status`.
fn terminal(
    notifier: Option<&Notifier>,
    status: u8,
    code: Option<nv_stx_errors::ErrorCode>,
    what: &dyn Display,
) -> u8 {
    let line = match code {
        Some(c) => format!("exit {status} ({c}): {what}"),
        None => format!("exit {status}: {what}"),
    };
    // the field names of SEAM-18 §3.4 (A6): `out`, `err.code` (only when a registered code exists; the subscriber, owed,
    // adds the registry's `kind`, `retry` and `effect`), and the rest under `f`
    match (status == exit::OK, code) {
        (true, _) => {
            tracing::info!(out = "ok", f.exit_status = status, f.detail = %what, "stopped")
        }
        (false, Some(c)) => tracing::error!(
            out = "failed",
            err.code = %c,
            f.exit_status = status,
            f.detail = %what,
            "startup or service refused"
        ),
        (false, None) => tracing::error!(
            out = "failed",
            f.exit_status = status,
            f.detail = %what,
            "startup or service refused"
        ),
    }
    if let Some(n) = notifier {
        // best effort: the exit status is the outcome; the status text only explains it in `systemctl status`
        let _ = n.status(&one_line(&line));
    }
    note(&line);
    status
}

/// `text` as one status line of at most [`MAX_STATUS_BYTES`] (cut at a character boundary).
fn one_line(text: &str) -> String {
    let mut s: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut end = s.len().min(MAX_STATUS_BYTES);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

#[allow(
    clippy::print_stderr,
    reason = "the launcher's outcome line; no SEAM-18 subscriber is installed yet (owed)"
)]
fn note(line: &str) {
    // a refusal can quote a value read from a file; control characters are escaped, so one note is one journal line
    // and never forges another (/check-security L2)
    let safe: String = line
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect();
    eprintln!("nv-stx-agent: {safe}");
}

#[allow(
    clippy::print_stdout,
    reason = "the --version contract is a stdout report"
)]
fn print_version() {
    use crate::build_info as b;
    println!("nv-stx-agent {}", env!("CARGO_PKG_VERSION"));
    println!("source_revision={}", b::SOURCE_REVISION);
    println!("build_profile={}", b::BUILD_PROFILE);
    println!("lock_sha256={}", b::LOCK_SHA256);
    println!("toolchain={}", b::TOOLCHAIN);
}
