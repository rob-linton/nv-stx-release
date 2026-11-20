//! The agent's supervisor of hosted provider processes (S1.18 slice 1; WP-D3-21 slice 3), one small table entry per
//! instance ([`ProviderSpec`], [`HOSTED`]). Which instances are supervised is the run set ([`run_set`], [`ProviderSet`];
//! S2.2 task 5d-b-1): an instance whose deciding `0x8032` installation record (its current installation's latest:
//! `nv_stx_config::provider_run::Fold::deciding`; a replaced installation's newer disable or removal never decides) is
//! active and enabled, or, with no record ever, one node.toml's interim `[providers]` names; an unreadable journal
//! starts nothing new (A1). An instance whose current installation's latest record is desired disabled, failed, removed
//! or revoked (`nv_stx_config::provider_run::stops`; activating excepted) (or
//! whose installations, none ever active, are all removed) leaves supervision and, while its socket unit still listens,
//! gets the helper's `UnitControl Stop` bound to that record (S2.2 task 5d-b; [`ProviderSet::stop_unwanted`]); an
//! unreadable journal stops nothing, and an instance with no record is never stopped by this path. A revoked deciding
//! record is stopped by the revoke's `mode` (S2.2 M3, [`ProviderSet::note_revoke`]): `drain` sends `SHUTDOWN` on the
//! live session and waits up to [`REVOKE_DRAIN_GRACE`] for it to close before the Stop; `cancel`, or no mode in this
//! process (a restart, a revoke older than this code), stops at once (fail closed). A removed deciding record is
//! stopped the same way by the removal's `teardown` (S2.2 task 5d-b-3, its own entry [`ProviderSet::note_removal`]),
//! whose drain also tells the removal's operation whether the stop was forced (plan A4). For each run-set
//! instance, a dedicated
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
//! - [`CP006`] (S4.22 S2a): the agent is CP-006's host, on `providers/cp-006/nvpv.sock`, family
//!   `nv-stx.telemetry-export.v1`. Its state also feeds the observability view's `provider` member
//!   (`GET /v1/system/observability/config`), never a discovery fact.
//! - [`CP005`] (S4.18 B4): CP-020's shape. nv-stx-storage is CP-005's data host; the agent holds only its management
//!   session on `provider-mgmt/cp-005/mgmt.sock` (`exclusive`), and the cluster `ProductDispatch` rows of role
//!   `backup` are dispatched on it ([`super::cluster_dispatch`]).
//! - [`NVI06DTS`] (S4.28 slice 1): the agent is the read-only DTS adapter's host, on `providers/nvi-06-dts/nvpv.sock`,
//!   family `nv-stx.telemetry.v1` only (`exclusive`). With an [`IntegrationContext`] its session is served
//!   ([`serve_integration`]): the one host method `integration_status`, whose report the context keeps for node
//!   `/capabilities`. The agent links no adapter code; it knows only `nv_stx_platform::status`'s generic report.
//! - [`NVI11BMC`] (S4.28 R2, operator q147 option A): the read-only BMC inventory adapter, the DTS
//!   adapter's shape on `providers/nvi-11-bmc/nvpv.sock`, with its own [`IntegrationContext`]; its reports may carry
//!   an inventory summary. Each of the two adapters reports only its own entry ([`integration_answer`]).
//!
//! Every instance's admitted releases come from the same rule and the same layout (SEAM-19 §3.9
//! `installations/<installation-id>/active -> ../../releases/<d>`); only the `(instance, entrypoint)` key differs
//! ([`ProviderSpec::release`]). There is no second digest mechanism.
//!
//! The supervisor dispatches nothing yet, and never runs on the async runtime. A CP-006 session with an
//! [`ExportContext`] (S4.22 S2b-2) is served instead of only watched: `CONFIG_APPLY` of the stored configuration and
//! the host method `metrics_snapshot` ([`serve_export`]).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_config::bootstrap::Providers;
use nv_stx_config::dev_dump::DumpPolicy;
use nv_stx_config::helper::HostedInstance;
use nv_stx_config::installation_record::Teardown;
use nv_stx_config::provider_run::{self, RunSource};
use nv_stx_extension_api::provider_channel::host::{
    ChannelError, FamilyRef, HostSession, Incoming, ProviderExpectation, Timeouts,
};
use nv_stx_platform::status::{METHOD_INTEGRATION_STATUS, ObservationReport, TELEMETRY_FAMILY};
use nv_stx_telemetry::export::channel::{self as export_channel, BodyError};
use nv_stx_telemetry::export::r2;
use nv_stx_types::id::NodeId;

use super::cluster_session::StorageScc;
use super::metrics_read::SystemMetricSource;
use super::observability_store::{ExportReport, ExportStatus, ObservabilityHost};

use crate::bootstrap_store::Journal;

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
    /// The instance's own socket unit's listening path below the runtime directory, `providers/<instance>/nvpv.sock`
    /// (`nv-stx-provider@.socket`'s `ListenStream=`): the agent only looks at it, to tell whether a Stop is owed
    /// ([`ProviderSet::stop_unwanted`]); for CP-020 it is never dialled (SEAM-16 CT-EXT-80).
    pub(crate) unit_socket: &'static str,
    /// Whether the provider's `HELLO` may list only [`ProviderSpec::family`]: true on a data-service-hosted
    /// provider's `mgmt.sock` (SEAM-16 §3.19.5), where any other family is a `protocol_violation`, and on an NVIDIA
    /// adapter's `nvpv.sock` (S4.28: it offers only its descriptor's family).
    pub(crate) exclusive: bool,
    /// The supervisor thread's name.
    pub(crate) thread: &'static str,
    /// Whether a development dump (`dev.dumps.capture`, S2.11 slice 2) may target this provider's process: the
    /// positive marker of the XO's ruling of 18 November 2026 (a provider can hold key material itself). No default:
    /// every spec states it, with its reason on the spec. The helper, which does not link these specs, checks the same
    /// set through `nv_stx_config::dev_dump::NO_KEY_MATERIAL_PROVIDERS`; a test pins the two together.
    pub(crate) dump: DumpPolicy,
}

/// CP-023, hosted by the agent itself on its `nvpv/1` socket (S1.18 slice 1; nv-stx6's ruling 1 for the family).
pub(crate) const CP023: ProviderSpec = ProviderSpec {
    instance: "cp-023",
    account: "nvstx-cp023",
    family: ("nv-stx.mgmt-handler.v1", 1),
    release: crate::release::CP023,
    socket: "providers/cp-023/nvpv.sock",
    unit_socket: "providers/cp-023/nvpv.sock",
    exclusive: false,
    thread: "nvstx-cp023-supervisor",
    // dumpable: admin, billing, limits and role bindings; its source handles no secret, credential or key (its
    // `token` is the SEAM-12 grammar token)
    dump: DumpPolicy::NoKeyMaterial,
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
    unit_socket: "providers/cp-020/nvpv.sock",
    exclusive: true,
    thread: "nvstx-cp020-supervisor",
    // never dumped: its data host is nv-stx-lb, a key-holding unit
    dump: DumpPolicy::Refused,
};

/// The reference `AuthenticationProvider` (WP-D3-07 slice 4b), dialled by the node realm's login broker
/// ([`super::authn`]) on `providers/authn-reference/nvpv.sock`, never by a [`Supervisor`]: it is not in [`HOSTED`].
/// Its `HELLO` may list only `nv-stx.authn.v1` (nv-stx3's condition 2). Its admitted release follows CP-023's rule:
/// `installations/authn-reference/active -> ../../releases/<d>`, with `bin/nv-stx-authn-reference` in it.
// interim until S1.18 slice 3: session-owned liveness
pub(crate) const AUTHN_REF: ProviderSpec = ProviderSpec {
    instance: "authn-reference",
    account: "nvstx-authnreference",
    family: ("nv-stx.authn.v1", 1),
    release: ("authn-reference", "nv-stx-authn-reference"),
    socket: "providers/authn-reference/nvpv.sock",
    unit_socket: "providers/authn-reference/nvpv.sock",
    exclusive: true,
    thread: "nvstx-authnref-broker",
    // never dumped: an authentication provider (and not in HOSTED)
    dump: DumpPolicy::Refused,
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
    unit_socket: "providers/cp-006/nvpv.sock",
    exclusive: false,
    thread: "nvstx-cp006-supervisor",
    // never dumped: telemetry export may hold export endpoint credentials
    dump: DumpPolicy::Refused,
};

/// CP-005's management session (S4.18 B4), CP-020's shape: nv-stx-storage is its data host (its `nvpv/1` session); the
/// agent connects only to `provider-mgmt/cp-005/mgmt.sock`, where the provider's `HELLO` may list only
/// `nv-stx.mgmt-handler.v1`, and routes the cluster `ProductDispatch` rows of role `backup` to it
/// ([`super::cluster_dispatch`]). Its admitted release follows CP-023's rule: `installations/cp-005/active ->
/// ../../releases/<d>`, with `bin/nv-stx-cp-005-backup` in it.
// SEAM-19 INV-DEP-06: the agent derives the release and handshakes only; no cp-005 code runs in it
pub(crate) const CP005: ProviderSpec = ProviderSpec {
    instance: "cp-005",
    account: "nvstx-cp005",
    family: ("nv-stx.mgmt-handler.v1", 1),
    release: nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS[3],
    socket: "provider-mgmt/cp-005/mgmt.sock",
    unit_socket: "providers/cp-005/nvpv.sock",
    exclusive: true,
    thread: "nvstx-cp005-supervisor",
    // never dumped: backup may hold repository credentials and keys
    dump: DumpPolicy::Refused,
};

/// The read-only NVIDIA DTS adapter (S4.28 slice 1; SEAM-26 §3.14 `nv-stx-provider@nvi-06-dts`), hosted by the agent
/// itself on its `nvpv/1` socket `providers/nvi-06-dts/nvpv.sock` (SEAM-12 0x0062), as CP-006 is. Its `HELLO` may list
/// only its descriptor's family `nv-stx.telemetry.v1` (`exclusive`). Its admitted release follows the same rule:
/// `installations/nvi-06-dts/active -> ../../releases/<d>`, with `bin/nv-stx-nvi-06-dts` in it.
// SEAM-26 INV-NVP-40: an optional adapter; supervised only from its installation record, never by installation alone
pub(crate) const NVI06DTS: ProviderSpec = ProviderSpec {
    instance: "nvi-06-dts",
    account: "nvstx-nvi06dts",
    family: TELEMETRY_FAMILY,
    release: nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS[4],
    socket: "providers/nvi-06-dts/nvpv.sock",
    unit_socket: "providers/nvi-06-dts/nvpv.sock",
    exclusive: true,
    thread: "nvstx-nvi06-supervisor",
    // dumpable: the read-only DTS telemetry adapter, no secret, credential or key
    dump: DumpPolicy::NoKeyMaterial,
};

/// The read-only NVIDIA BMC inventory adapter (S4.28 R2, operator q147 option A; SEAM-26 §3.16
/// `inventory.read`, `nv-stx-provider@nvi-11-bmc`), hosted by the agent itself on its `nvpv/1` socket
/// `providers/nvi-11-bmc/nvpv.sock` (SEAM-12 0x0062), as the DTS adapter is. Its `HELLO` may list only the
/// observe-only family `nv-stx.telemetry.v1` (`exclusive`), whose one host method is `integration_status`. Its admitted
/// release follows the same rule: `installations/nvi-11-bmc/active -> ../../releases/<d>`, with
/// `bin/nv-stx-nvi-11-bmc` in it. The agent never talks to the BMC: only the adapter dials it, under its E-16 grant.
// SEAM-26 INV-NVP-40: an optional adapter; supervised only from its installation record, never by installation alone
pub(crate) const NVI11BMC: ProviderSpec = ProviderSpec {
    instance: nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS[5].0,
    account: nv_stx_config::bootstrap::INTERIM_NVI11_ACCOUNT,
    family: TELEMETRY_FAMILY,
    release: nv_stx_config::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS[5],
    socket: nv_stx_config::bootstrap::INTERIM_NVI11_SOCKET,
    unit_socket: nv_stx_config::bootstrap::INTERIM_NVI11_SOCKET,
    exclusive: true,
    thread: "nvstx-nvi11-supervisor",
    // never dumped: the adapter holds the BMC credential it dials with
    dump: DumpPolicy::Refused,
};

/// The NVIDIA integration adapters whose sessions carry the host method `integration_status` (S4.28): each reports
/// only its own entry ([`integration_answer`]).
pub(crate) const INTEGRATION_ADAPTERS: [&ProviderSpec; 2] = [&NVI06DTS, &NVI11BMC];

/// Whether `spec` is one of the [`INTEGRATION_ADAPTERS`].
pub(crate) fn is_integration_adapter(spec: &ProviderSpec) -> bool {
    INTEGRATION_ADAPTERS.contains(&spec)
}

/// How many instances the agent supervises ([`HOSTED`]).
pub(crate) const HOSTED_N: usize = 6;

/// Every instance the agent supervises, in `[providers]`'s closed-list order (SEAM-19 `HOSTABLE_PROVIDERS`, which
/// also names [`AUTHN_REF`], dialled by the login broker instead).
pub(crate) const HOSTED: [&ProviderSpec; HOSTED_N] =
    [&CP023, &CP020, &CP006, &CP005, &NVI06DTS, &NVI11BMC];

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

/// The shared view of the supervisor's state that the routes read: the state (lock-free), and while a session is up
/// the admitted release digest its handshake was checked against (S2.2 task 5d-a: the one source the agent has for a
/// provider process running from a release) and when that session came up (S2.11, `dev.processes.list`).
#[derive(Clone, Debug)]
pub(crate) struct ProviderStatus(Arc<AtomicU8>, Arc<Mutex<Option<UpSession>>>);

/// A session that is up: the admitted release digest its handshake was checked against, and when it came up.
type UpSession = ([u8; 32], Instant);

impl ProviderStatus {
    /// Nothing hosted.
    pub(crate) fn not_installed() -> Self {
        Self(
            Arc::new(AtomicU8::new(ProviderState::NotInstalled.code())),
            Arc::new(Mutex::new(None)),
        )
    }

    /// A fixed state, for route tests.
    #[cfg(test)]
    pub(crate) fn fixed(state: ProviderState) -> Self {
        Self(
            Arc::new(AtomicU8::new(state.code())),
            Arc::new(Mutex::new(None)),
        )
    }

    /// A running session from release `digest`, for route tests.
    #[cfg(test)]
    pub(crate) fn running_from(digest: [u8; 32]) -> Self {
        Self::running_since(digest, Instant::now())
    }

    /// A running session from release `digest` that came up at `at`, for route tests.
    #[cfg(test)]
    pub(crate) fn running_since(digest: [u8; 32], at: Instant) -> Self {
        let s = Self::fixed(ProviderState::Running);
        *s.1.lock().unwrap_or_else(PoisonError::into_inner) = Some((digest, at));
        s
    }

    /// The current state.
    pub(crate) fn get(&self) -> ProviderState {
        ProviderState::from_code(self.0.load(Ordering::SeqCst))
    }

    /// The admitted release digest of the session up now; `None` without one.
    pub(crate) fn running_release(&self) -> Option<[u8; 32]> {
        self.session().map(|(d, _)| d)
    }

    /// When the session up now came up; `None` without one.
    pub(crate) fn up_since(&self) -> Option<Instant> {
        self.session().map(|(_, at)| at)
    }

    /// The session up now: its admitted release digest and when it came up.
    fn session(&self) -> Option<UpSession> {
        if self.get() != ProviderState::Running {
            return None;
        }
        *self.1.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, state: ProviderState) {
        self.0.store(state.code(), Ordering::SeqCst);
    }

    /// A session came up from release `digest` now (the digest first, so a reader that sees `Running` sees it).
    fn set_running(&self, digest: [u8; 32]) {
        *self.1.lock().unwrap_or_else(PoisonError::into_inner) = Some((digest, Instant::now()));
        self.set(ProviderState::Running);
    }

    /// The session is gone.
    fn set_down(&self) {
        self.set(ProviderState::Unavailable);
        *self.1.lock().unwrap_or_else(PoisonError::into_inner) = None;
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
    /// The instance's socket unit's listening path ([`ProviderSpec::unit_socket`] below the runtime directory).
    pub(crate) unit_socket: PathBuf,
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
    /// What an integration adapter's session serves (S4.28 slice 1; R2 for the BMC adapter): `None` keeps the
    /// session idle, watched for its end only.
    pub(crate) integration: Option<Arc<IntegrationContext>>,
}

/// One `integration_status` report as the agent received it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReceivedReport {
    /// When it arrived (this process's monotonic clock).
    pub(crate) at: Instant,
    /// The report.
    pub(crate) report: ObservationReport,
}

/// What the agent keeps of the DTS adapter (S4.28 slice 1; SEAM-26 §3.12): the last report it sent and when its
/// session came up. Reading it makes no call: node `/capabilities` reads only this (SEAM-26 §3.12, reading status
/// never triggers discovery).
#[derive(Debug, Default)]
pub(crate) struct IntegrationContext {
    last: Mutex<Option<ReceivedReport>>,
    up_since: Mutex<Option<Instant>>,
}

impl IntegrationContext {
    /// The last report, if any arrived in this agent process.
    pub(crate) fn last(&self) -> Option<ReceivedReport> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// When the current session came up; `None` without one.
    pub(crate) fn up_since(&self) -> Option<Instant> {
        *self.up_since.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records when the current session came up (`None`: it ended).
    pub(crate) fn set_up(&self, at: Option<Instant>) {
        *self.up_since.lock().unwrap_or_else(PoisonError::into_inner) = at;
    }

    /// Keeps `report`, received now.
    pub(crate) fn keep(&self, report: ObservationReport) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(ReceivedReport {
            at: Instant::now(),
            report,
        });
    }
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
    /// S4.22 S4: R2 audit delivery (`audit_batches`, `audit_ack`); `None` leaves both methods undeclared.
    pub(crate) audit: Option<Arc<super::audit_export::AuditExportHost>>,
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

    /// This configuration, serving `integration` when it is one of the [`INTEGRATION_ADAPTERS`]' (every other instance
    /// ignores it). The caller hands each adapter its own context.
    #[must_use]
    pub(crate) fn with_integration(mut self, integration: Option<Arc<IntegrationContext>>) -> Self {
        // SEAM-26 INV-NVP-35: only a hosted adapter's own session carries its host method
        if is_integration_adapter(self.spec) {
            self.integration = integration;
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
            unit_socket: runtime_dir.join(spec.unit_socket),
            release_root: PathBuf::from(PRODUCTION_ROOT),
            release_state: &crate::release::CARD_STATE,
            release_owner: 0,
            uid: ProviderUid::Account(PathBuf::from(PASSWD)),
            backoff: Backoff::PRODUCTION,
            export: None,
            integration: None,
        }
    }

    /// A bed: the instance's socket below `<state>/run`, `<state>/installations/…` and `<state>/releases/…` owned by
    /// `uid` (the bed's owner), and `uid` as the provider account.
    #[cfg(any(test, feature = "bed-probe-root"))]
    pub(crate) fn bed(state_root: &Path, uid: u32, spec: &'static ProviderSpec) -> Self {
        Self {
            spec,
            socket: state_root.join("run").join(spec.socket),
            unit_socket: state_root.join("run").join(spec.unit_socket),
            release_root: state_root.to_path_buf(),
            release_state: &[],
            release_owner: uid,
            uid: ProviderUid::Fixed(uid),
            backoff: Backoff::PRODUCTION,
            export: None,
            integration: None,
        }
    }
}

/// The stop flag, its wake-up, a clone of the live session's stream so a stop can end the liveness read, and the live
/// session itself, so a revoke's drain or cancel can take it from the supervisor thread (S2.2 M3).
#[derive(Default)]
struct Control {
    stopped: Mutex<bool>,
    wake: Condvar,
    live: Mutex<Option<UnixStream>>,
    session: Mutex<Option<HostSession>>,
    /// Set by [`Self::quiesce`]: the supervisor no longer owns the instance's status (a newer supervisor may).
    detached: AtomicBool,
    /// A test's hold points ([`QuiesceRace`]); unset, they do nothing.
    #[cfg(test)]
    race: OnceLock<Arc<QuiesceRace>>,
}

/// A test's hold points forcing the losing order of S2b-2 merge review HIGH-1, a revoke's [`Control::quiesce`] against
/// the supervisor thread after the CP-006 export loop: quiesce sets its flags, then waits; the supervisor, held just
/// after the loop returned until those flags are set, runs its stopped branch first; only then does quiesce take the
/// session. Each wait is bounded ([`Self::BOUND`]) as a safety net, and an expired bound is recorded.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct QuiesceRace {
    state: Mutex<RaceState>,
    moved: Condvar,
}

/// Which hold points of a [`QuiesceRace`] were reached, and whether a bound expired.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RaceState {
    /// `quiesce` set `detached` and `stopped` and is about to take the session.
    pub(crate) flags_set: bool,
    /// The supervisor thread ran its stopped branch after the export loop.
    pub(crate) supervisor_ran: bool,
    /// A wait ended on its bound, not on the other side.
    pub(crate) expired: bool,
}

#[cfg(test)]
impl QuiesceRace {
    const BOUND: Duration = Duration::from_secs(10);

    pub(crate) fn state(&self) -> RaceState {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn mark_and_wait(&self, mark: impl FnOnce(&mut RaceState), until: impl Fn(&RaceState) -> bool) {
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        mark(&mut g);
        self.moved.notify_all();
        let (mut g, t) = self
            .moved
            .wait_timeout_while(g, Self::BOUND, |s| !until(s))
            .unwrap_or_else(PoisonError::into_inner);
        if t.timed_out() {
            g.expired = true;
        }
    }
}

impl Control {
    /// [`QuiesceRace`]: `quiesce` has set its flags; it waits for the supervisor's stopped branch.
    #[cfg(test)]
    fn race_flags_set(&self) {
        if let Some(r) = self.race.get() {
            r.mark_and_wait(|s| s.flags_set = true, |s| s.supervisor_ran);
        }
    }

    /// [`QuiesceRace`]: the export loop returned; the supervisor waits for `quiesce`'s flags.
    #[cfg(test)]
    fn race_supervisor_returned(&self) {
        if let Some(r) = self.race.get() {
            r.mark_and_wait(|_| {}, |s| s.flags_set);
        }
    }

    /// [`QuiesceRace`]: the supervisor ran its stopped branch; `quiesce` may take the session now.
    #[cfg(test)]
    fn race_supervisor_ran(&self) {
        if let Some(r) = self.race.get() {
            r.mark_and_wait(|s| s.supervisor_ran = true, |_| true);
        }
    }

    fn detached(&self) -> bool {
        self.detached.load(Ordering::SeqCst)
    }

    fn set_session(&self, s: Option<HostSession>) {
        *self.session.lock().unwrap_or_else(PoisonError::into_inner) = s;
    }

    /// A clone of the live session's stream, if one is up.
    fn live_clone(&self) -> Option<UnixStream> {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|s| s.try_clone().ok())
    }

    fn take_session(&self) -> Option<HostSession> {
        self.session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Ends supervision without ending the liveness read (so the session stays readable for a drain's `SHUTDOWN`), and
    /// takes the live session, if any: the supervisor thread then neither reconnects nor sends `SHUTDOWN` itself.
    fn quiesce(&self) -> Option<HostSession> {
        self.detached.store(true, Ordering::SeqCst);
        *self.stopped.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.wake.notify_all();
        #[cfg(test)]
        self.race_flags_set();
        self.take_session()
    }

    /// Sends `SHUTDOWN` on the session still held (agent stop, or supervision ending), waiting at most a second.
    fn shutdown_held(&self) {
        if let Some(s) = self.take_session() {
            let _ = s.shutdown(Duration::from_secs(1));
        }
    }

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
    /// Set while the last dial found no socket at the instance's path (`EXT_PROVIDER_MISSING`), or a socket file
    /// nobody listens on ([`dial_missing`]): the unit is not listening, so a `UnitControl Start` may be owed
    /// ([`ProviderSet::restart_missing`]).
    missing: Arc<AtomicBool>,
}

impl Supervisor {
    /// The state for `hosted`, and the supervisor when hosted. Nothing hosted starts no thread and never touches the
    /// socket path. A thread that cannot be spawned leaves the provider `unavailable`. Each hosted instance has its
    /// own supervisor, thread and status, so one provider down never changes another's state.
    #[cfg(test)]
    pub(crate) fn start(hosted: bool, cfg: SupervisorConfig) -> (ProviderStatus, Option<Self>) {
        // SEAM-19 INV-DEP-07: nothing hosted starts no thread and dials nothing
        if !hosted {
            return (ProviderStatus::not_installed(), None);
        }
        let status = ProviderStatus::not_installed();
        let sup = Self::spawn(&status, cfg);
        (status, sup)
    }

    /// Supervises `cfg`'s instance, reporting into `status` (set `unavailable` now). A thread that cannot be spawned
    /// leaves it `unavailable` and returns `None`.
    fn spawn(status: &ProviderStatus, cfg: SupervisorConfig) -> Option<Self> {
        status.set(ProviderState::Unavailable);
        let control = Arc::new(Control::default());
        let missing = Arc::new(AtomicBool::new(false));
        let (s, c, m) = (status.clone(), Arc::clone(&control), Arc::clone(&missing));
        let instance = cfg.spec.instance;
        match std::thread::Builder::new()
            .name(cfg.spec.thread.to_owned())
            .spawn(move || run(&cfg, &s, &c, &m))
        {
            Ok(thread) => Some(Self {
                control,
                thread: Some(thread),
                missing,
            }),
            Err(e) => {
                tracing::warn!(provider = instance, error = %e, "provider supervisor: the thread did not start");
                None
            }
        }
    }

    /// Whether the last dial found no socket at the instance's path.
    fn socket_missing(&self) -> bool {
        self.missing.load(Ordering::SeqCst)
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

/// The instances that run, each with why (S2.2 task 5d-b-1; `nv_stx_config::provider_run`).
pub(crate) type RunSet = BTreeMap<&'static str, RunSource>;

/// The run set of the agent's host journal and node.toml's interim `hosted` (plan decision 1): an instance runs iff its
/// deciding `0x8032` record (`Fold::deciding`) is active and enabled; one with no record ever falls back to `hosted`.
///
/// # Errors
/// A1: a journal that is read-only (damaged at open, or after an I/O failure) or holds a `0x8032` frame that does not
/// decode yields no run set, never the node.toml fallback; the text names why.
#[cfg(test)]
pub(crate) fn run_set(journal: &dyn Journal, hosted: &Providers) -> Result<RunSet, String> {
    desired(journal, hosted).map(|(run, _)| run)
}

/// The instances the agent stops, each with its deciding `0x8032` record's seq (S2.2 task 5d-b;
/// `nv_stx_config::provider_run::Fold::stop_set`).
pub(crate) type StopSet = BTreeMap<&'static str, u64>;

/// The run set and the stop set of one fold of `journal` (S2.2 task 5d-b).
///
/// # Errors
/// As [`run_set`] (A1): no run set and no stop set, so nothing new starts and nothing is stopped.
pub(crate) fn desired(
    journal: &dyn Journal,
    hosted: &Providers,
) -> Result<(RunSet, StopSet), String> {
    // SEAM-17 INV-MGT-32: only a cleanly replayed journal yields a run set
    if journal.read_only() {
        return Err(
            "the host journal is read-only (damaged at open, or after an I/O failure)".to_owned(),
        );
    }
    provider_run::fold(journal.frames().iter().map(|f| {
        (
            f.seq,
            f.record_type,
            f.payload_version,
            f.payload.as_slice(),
        )
    }))
    .map(|f| (f.run_set(hosted), f.stop_set()))
    .map_err(|e| e.to_string())
}

/// How a [`ProviderSet`] builds an instance's supervisor configuration.
pub(crate) type ConfigFor = Box<dyn Fn(&'static ProviderSpec) -> SupervisorConfig + Send + Sync>;

/// Queues the helper's `UnitControl Start` of `instance`'s socket bound to the `0x8032` record at `seq`, and waits for
/// its result (through `helper::submit`, one request in the helper queue at a time); true when the helper executed it.
/// Blocking: [`ProviderSet`] runs it on its own short-lived thread.
pub(crate) type Starter = Arc<dyn Fn(HostedInstance, u64) -> bool + Send + Sync>;

/// The least time between two `UnitControl Start` requests the agent re-issues for one instance
/// ([`ProviderSet::restart_missing`]), so that a persistent refusal cannot spin the helper queue.
pub(crate) const RESTART_INTERVAL: Duration = Duration::from_secs(60);

/// How often the restart ticker ([`ProviderSet::start_restarts`]) looks for a journal-started instance whose socket
/// is missing. Its first look, a tick after agent start, is the "once at agent start" re-issue.
pub(crate) const RESTART_TICK: Duration = Duration::from_secs(5);

/// One instance's re-issued Start: whether one is in flight, and when the last one was queued.
#[derive(Default)]
struct Restart {
    in_flight: Arc<AtomicBool>,
    last: Option<Instant>,
}

/// Queues the helper's `UnitControl Stop` of `instance`'s socket (then its service, the helper's order) bound to the
/// `0x8032` record at `seq`, and waits for its result; true when the helper executed it. Blocking: [`ProviderSet`]
/// runs it on its own short-lived thread (S2.2 task 5d-b).
pub(crate) type Stopper = Arc<dyn Fn(HostedInstance, u64) -> bool + Send + Sync>;

/// The least time between two `UnitControl Stop` requests for one instance bound to the same record
/// ([`ProviderSet::stop_unwanted`]), so that a persistent refusal cannot spin the helper queue. A newer record's Stop is
/// never held back by an older record's (43r5 EX17-CANCEL).
pub(crate) const STOP_INTERVAL: Duration = Duration::from_secs(60);

/// One instance's owed Stop: whether one is in flight, when the last one was queued and the seq it was bound to, and
/// the seq of the record a Stop was executed for. An executed Stop is not asked again for the same record, even if a
/// socket path outlives it (the template's `RemoveOnStop=yes` removes it, but a file left by an older template stays);
/// a newer record clears it.
#[derive(Default)]
struct Stopping {
    in_flight: Arc<AtomicBool>,
    last: Option<(Instant, u64)>,
    done: Arc<Mutex<Option<u64>>>,
    /// The teardown mode of a revoke or a removal this process journalled for the instance, keyed by that record's seq
    /// (S2.2 M3 [`ProviderSet::note_revoke`]; S2.2 task 5d-b-3 [`ProviderSet::note_removal`]): read only while that
    /// record is the instance's deciding record, and dropped once its Stop is taken or the deciding seq moves, so at
    /// most one per instance. None: cancel.
    held: Option<Held>,
    /// The drain running for the instance, if any (S2.2 M3; [`ProviderSet::preempt_drain`] ends its grace early).
    drain: Option<Arc<DrainCtl>>,
}

/// Which journalled record a held teardown mode came from (S2.2 M3: a revoke; S2.2 task 5d-b-3: a removal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cause {
    Revoke,
    Removal,
}

impl Cause {
    const fn name(self) -> &'static str {
        match self {
            Cause::Revoke => "revoke",
            Cause::Removal => "removal",
        }
    }
}

/// How a held teardown ended (S2.2 task 5d-b-3, plan A4), told to its [`OnTeardownEnd`]: the provider was stopped (the
/// helper executed the Stop bound to the record), `forced` when a drain's provider did not close its session within the
/// grace after `SHUTDOWN` (or the drain was cut short by a re-install); or the Stop is not known to have executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TeardownEnd {
    Stopped { forced: bool },
    NotStopped,
}

/// Told once how a removal's teardown ended (S2.2 task 5d-b-3; the removal's operation takes its terminal state from
/// it). Never called while the provider set holds a lock: it takes the store's and the journal's hold.
pub(crate) type OnTeardownEnd = Box<dyn FnOnce(TeardownEnd) + Send>;

/// One held teardown mode ([`Stopping::held`]).
struct Held {
    /// The seq of the `revoked` or `removed` record the mode binds to.
    seq: u64,
    mode: Teardown,
    cause: Cause,
    /// A removal's operation (S2.2 task 5d-b-3); a revoke has none (its operation is terminal in its batch).
    on_end: Option<OnTeardownEnd>,
}

/// The ends of held teardowns dropped under the set's locks, told once they are released ([`tell`]).
type Ends = Vec<(OnTeardownEnd, TeardownEnd)>;

/// Drops `held`; its end, if any, is queued in `ends` with `how`.
fn drop_held(held: &mut Option<Held>, how: TeardownEnd, ends: &mut Ends) {
    if let Some(f) = held.take().and_then(|h| h.on_end) {
        ends.push((f, how));
    }
}

/// Tells each queued end how its teardown ended (call with no provider-set lock held).
fn tell(ends: Ends) {
    for (f, how) in ends {
        f(how);
    }
}

/// How long a `drain` revoke or removal waits for the provider to close its session after `SHUTDOWN` before the Stop is
/// queued (S2.2 M3; S2.2 task 5d-b-3).
pub(crate) const REVOKE_DRAIN_GRACE: Duration = Duration::from_secs(10);

/// How long [`ProviderSet::preempt_drain`] waits for the preempted drain's Stop to be taken and executed.
pub(crate) const PREEMPT_WAIT: Duration = Duration::from_secs(5);

/// One drain's shared state (S2.2 M3): whether it was preempted, a clone of the session's stream (shutting its read
/// half ends the grace at once), and the Stop's outcome once the stopper returned.
struct DrainCtl {
    preempted: AtomicBool,
    wake: Mutex<Option<UnixStream>>,
    outcome: Mutex<Option<bool>>,
    finished: Condvar,
}

impl DrainCtl {
    fn new(preempted: bool) -> Self {
        Self {
            preempted: AtomicBool::new(preempted),
            wake: Mutex::new(None),
            outcome: Mutex::new(None),
            finished: Condvar::new(),
        }
    }

    fn preempted(&self) -> bool {
        self.preempted.load(Ordering::SeqCst)
    }

    /// Whether the Stop has returned.
    fn ended(&self) -> bool {
        self.outcome
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Ends the grace now: the flag first, then the session's read half (whichever the drain thread sees first).
    fn preempt(&self) {
        self.preempted.store(true, Ordering::SeqCst);
        if let Some(w) = self
            .wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = w.shutdown(Shutdown::Read);
        }
    }

    fn set_wake(&self, w: Option<UnixStream>) {
        *self.wake.lock().unwrap_or_else(PoisonError::into_inner) = w;
    }

    fn finish(&self, executed: bool) {
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = Some(executed);
        self.finished.notify_all();
    }

    /// The Stop's outcome, waiting at most `d`; `None` on time-out.
    fn wait(&self, d: Duration) -> Option<bool> {
        let g = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        let (g, _) = self
            .finished
            .wait_timeout_while(g, d, |o| o.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        *g
    }
}

/// One `drain` revoke's or removal's stop, run on its own thread ([`ProviderSet::stop_held`]; S2.2 M3, S2.2 task
/// 5d-b-3).
struct Drain {
    /// The instance's supervisor, taken out of the set (none: no session to tell).
    sup: Option<Supervisor>,
    instance: HostedInstance,
    /// The `revoked` or `removed` record's seq: the Stop's `journal_seq`, never re-bound.
    seq: u64,
    cause: Cause,
    grace: Duration,
    stop_fn: Stopper,
    in_flight: Arc<AtomicBool>,
    done: Arc<Mutex<Option<u64>>>,
    ctl: Arc<DrainCtl>,
    /// A removal's operation, told how the drain ended once the Stop returned (S2.2 task 5d-b-3).
    on_end: Option<OnTeardownEnd>,
}

impl Drain {
    /// `SHUTDOWN` on the live session, if any, and up to the grace for it to close (ended at once by a preempt); then
    /// the Stop bound to the record's seq. The supervisor is joined last, so a supervisor still dialling never delays
    /// the Stop. The stop is forced (plan A4) when a live session did not close within the grace after `SHUTDOWN`, the
    /// send failed, or a preempt cut the drain short; never when there was no session to drain.
    fn run(self) {
        let instance = self.instance.as_str();
        let cause = self.cause.name();
        // the wake stream is set before the flag is read, so a preempt either sees it or is seen (both SeqCst)
        self.ctl
            .set_wake(self.sup.as_ref().and_then(|s| s.control.live_clone()));
        let session = self.sup.as_ref().and_then(|s| s.control.quiesce());
        let forced = match session {
            Some(s) if self.ctl.preempted() => {
                drop(s);
                tracing::warn!(
                    provider = instance,
                    cause,
                    f.journal_seq = self.seq,
                    "providers: drain preempted by a new installation of the instance; stopping it at once (forced)"
                );
                true
            }
            Some(s) => {
                let started = Instant::now();
                // SEAM-16 INV-EXT-12: the drain waits on the provider for at most the grace; the Stop never depends on it
                let shut = s.shutdown(self.grace);
                let waited_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                match shut {
                    // a preempt ends the grace by shutting the session's read half, which reads as a close: the drain
                    // was cut short, so the stop is forced
                    Ok(()) if self.ctl.preempted() => {
                        tracing::warn!(
                            provider = instance,
                            cause,
                            f.journal_seq = self.seq,
                            waited_ms,
                            "providers: drain preempted by a new installation of the instance during its grace; stopping it (forced)"
                        );
                        true
                    }
                    Ok(()) => {
                        tracing::info!(
                            provider = instance,
                            cause,
                            f.journal_seq = self.seq,
                            waited_ms,
                            "providers: drain, the provider closed its session after SHUTDOWN; stopping it"
                        );
                        false
                    }
                    Err(e) => {
                        tracing::warn!(
                            provider = instance,
                            cause,
                            f.journal_seq = self.seq,
                            waited_ms,
                            error = ?e,
                            "providers: drain, no close after SHUTDOWN (or the send failed); stopping it (forced)"
                        );
                        true
                    }
                }
            }
            None => {
                tracing::info!(
                    provider = instance,
                    cause,
                    f.journal_seq = self.seq,
                    "providers: drain, no live session; stopping it at once"
                );
                false
            }
        };
        if let Some(sup) = &self.sup {
            // ends the liveness read, should the provider have kept the session open
            sup.control.signal();
        }
        let executed = (self.stop_fn)(self.instance, self.seq);
        self.ctl.set_wake(None);
        self.ctl.finish(executed);
        if executed {
            *self.done.lock().unwrap_or_else(PoisonError::into_inner) = Some(self.seq);
        }
        self.in_flight.store(false, Ordering::SeqCst);
        if let Some(sup) = self.sup {
            sup.stop();
        }
        if let Some(f) = self.on_end {
            f(if executed {
                TeardownEnd::Stopped { forced }
            } else {
                TeardownEnd::NotStopped
            });
        }
    }
}

/// The kernel's table of unix sockets in the agent's network namespace. It is the host's: the agent's unit sets no
/// `PrivateNetwork=` or `ProcSubset=`, and the fsp01 card run of 11 November 2026 showed the agent's network namespace
/// is the host's (`net:[4026531840]` for both), so systemd's provider listeners are in it.
const PROC_NET_UNIX: &str = "/proc/net/unix";

/// Whether the kernel's unix table ([`PROC_NET_UNIX`]) holds a listening stream socket bound to `path`
/// ([`listening_in`]); `None` when the table cannot be read.
fn listener_bound(path: &Path) -> Option<bool> {
    match std::fs::read_to_string(PROC_NET_UNIX) {
        Ok(table) => Some(listening_in(&table, path)),
        Err(e) => {
            tracing::debug!(error = %e, "providers: the unix socket table is unreadable");
            None
        }
    }
}

/// Whether the provider socket unit listens at `path` (S2.2 task 5d-b): the path is a socket file, and a listener is
/// bound to it ([`listener_bound`]). A socket file alone is not enough: a stale path refuses a connect
/// (`ECONNREFUSED`); `nv-stx-provider@.socket` now sets `RemoveOnStop=yes`, which the fsp01 card run of 11 November
/// 2026 showed removes the file on stop, but a file left by an older template or a crash stays. The agent never
/// connects to find out, since a connect to a live listener would socket-activate the provider it means to stop.
/// When the table cannot be read, the socket file alone decides (a Stop of a stopped unit is harmless, rate-limited
/// and remembered per record).
fn socket_live(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
        && listener_bound(path).unwrap_or(true)
}

/// Whether `table` (the text of `/proc/net/unix`: `Num RefCount Protocol Flags Type St Inode Path`, the numbers in
/// hex) holds a listening stream socket bound to `path`: flags with `__SO_ACCEPTCON` (`0x10000`), type
/// `SOCK_STREAM` (`1`), state `SS_UNCONNECTED` (`1`, a listener's), and the path exactly. A path with whitespace in it
/// never matches (the provider socket paths have none).
fn listening_in(table: &str, path: &Path) -> bool {
    const SO_ACCEPTCON: u32 = 0x0001_0000;
    let Some(want) = path.to_str() else {
        return false;
    };
    table.lines().skip(1).any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let hex = |i: usize| f.get(i).and_then(|v| u32::from_str_radix(v, 16).ok());
        f.len() == 8
            && f.get(7) == Some(&want)
            && hex(3).is_some_and(|flags| flags & SO_ACCEPTCON != 0)
            && hex(4) == Some(1)
            && hex(5) == Some(1)
    })
}

/// The agent's provider supervisors, matched to the run set (S2.2 task 5d-b-1, plan decision 1): one fixed status per
/// [`HOSTED`] instance, shared with the routes, and a running [`Supervisor`] for each instance in the run set. The run
/// set is computed at start and after every `0x8032` append ([`ProviderSet::reconcile`]); supervisors are added and
/// removed to match it. A journal-started instance whose socket is missing gets its `UnitControl Start` re-issued
/// ([`ProviderSet::restart_missing`]). An instance whose current installation's latest `0x8032` record is failed,
/// removed or revoked, and whose socket unit still listens, gets a `UnitControl Stop` ([`ProviderSet::stop_unwanted`];
/// S2.2 task 5d-b).
pub(crate) struct ProviderSet {
    hosted: Providers,
    statuses: [ProviderStatus; HOSTED_N],
    cfg: ConfigFor,
    running: Mutex<[Option<Supervisor>; HOSTED_N]>,
    starter: OnceLock<Starter>,
    restarts: Mutex<[Restart; HOSTED_N]>,
    restart_interval: Duration,
    restart_tick: Duration,
    ticker: Mutex<Option<(Arc<Control>, JoinHandle<()>)>>,
    stopper: OnceLock<Stopper>,
    stops: Mutex<[Stopping; HOSTED_N]>,
    stop_interval: Duration,
    /// A `drain` revoke's wait for the session to close ([`REVOKE_DRAIN_GRACE`]; a test's shorter one).
    drain_grace: Duration,
    /// When an unreadable journal last kept the ticker from stopping anything (logged at most once per interval).
    stop_blocked_logged: Mutex<Option<Instant>>,
    /// A route's `0x8032` append asked for a reconcile the ticker runs at its next tick ([`Self::request_reconcile`]).
    reconcile_owed: AtomicBool,
    /// (S4.20 P1b-2b) The host-driven tick schedulers ([`Self::start_ticks`]), one per tick-ceiling instance.
    tickers: Mutex<Vec<(Arc<super::provider_tick::TickStop>, JoinHandle<()>)>>,
}

impl ProviderSet {
    /// Nothing supervised yet; every status `not_installed`.
    pub(crate) fn new(hosted: Providers, cfg: ConfigFor) -> Self {
        Self {
            hosted,
            statuses: std::array::from_fn(|_| ProviderStatus::not_installed()),
            cfg,
            running: Mutex::new(std::array::from_fn(|_| None)),
            starter: OnceLock::new(),
            restarts: Mutex::new(std::array::from_fn(|_| Restart::default())),
            restart_interval: RESTART_INTERVAL,
            restart_tick: RESTART_TICK,
            ticker: Mutex::new(None),
            stopper: OnceLock::new(),
            stops: Mutex::new(std::array::from_fn(|_| Stopping::default())),
            stop_interval: STOP_INTERVAL,
            drain_grace: REVOKE_DRAIN_GRACE,
            stop_blocked_logged: Mutex::new(None),
            reconcile_owed: AtomicBool::new(false),
            tickers: Mutex::new(Vec::new()),
        }
    }

    /// (S4.20 P1b-2b) Starts one host-driven tick scheduler per [`super::provider_tick::TICK_CEILING`] instance this
    /// node hosts, each on its own thread holding the set weakly, until [`Self::stop_all`]. A scheduler ticks its
    /// provider only while the provider is eligible and its running release declares a tick
    /// ([`super::provider_tick`]); its nested `0x0101` calls go to `storage`. Once only.
    pub(crate) fn start_ticks(self: &Arc<Self>, storage: Arc<dyn StorageScc>, node: NodeId) {
        use super::provider_tick::{
            TICK_CEILING, TickCounters, TickSchedule, TickStop, os_draw, os_lend,
        };
        let mut tickers = self.tickers.lock().unwrap_or_else(PoisonError::into_inner);
        if !tickers.is_empty() {
            return;
        }
        for row in TICK_CEILING {
            let Some(spec) = HOSTED.iter().copied().find(|s| s.instance == row.instance) else {
                continue;
            };
            if !self.hosted.hosts(spec.instance) {
                continue;
            }
            let stop = Arc::new(TickStop::default());
            let schedule = TickSchedule {
                instance: spec.instance,
                unit: Duration::from_secs(1),
                poll: Duration::from_secs(1),
                storage: Arc::clone(&storage),
                node,
                counters: Arc::new(TickCounters::default()),
                draw: os_draw(),
                mint: Box::new(super::listener::mint_request_id),
                lend_draw: Box::new(os_lend),
            };
            let (weak, s) = (Arc::downgrade(self), Arc::clone(&stop));
            match std::thread::Builder::new()
                .name(format!("nvstx-tick-{}", spec.instance))
                .spawn(move || schedule.run(&weak, &s))
            {
                Ok(t) => tickers.push((stop, t)),
                Err(e) => {
                    tracing::warn!(provider = spec.instance, error = %e, "providers: the tick scheduler did not start; the provider is not ticked");
                }
            }
        }
    }

    /// Asks the restart ticker ([`Self::start_restarts`]) to run [`Self::reconcile`] over its journal at its next tick
    /// (S2.2 task 5d-b): for a `0x8032` append made on the async runtime (a desired-state change, a removal), where a
    /// reconcile, which may join a supervisor, must not run. Non-blocking. Without a ticker, the next reconcile (the
    /// next install's append, or agent start) covers it.
    pub(crate) fn request_reconcile(&self) {
        self.reconcile_owed.store(true, Ordering::SeqCst);
    }

    /// Whether a reconcile is owed to the ticker (a test with no ticker reads what a route asked for).
    #[cfg(test)]
    pub(crate) fn reconcile_is_owed(&self) -> bool {
        self.reconcile_owed.load(Ordering::SeqCst)
    }

    /// The same set with a test's restart interval (the Stop interval too) and tick.
    #[cfg(test)]
    pub(crate) fn with_restart_timing(mut self, interval: Duration, tick: Duration) -> Self {
        self.restart_interval = interval;
        self.stop_interval = interval;
        self.restart_tick = tick;
        self
    }

    /// The same set with a test's drain grace (S2.2 M3).
    #[cfg(test)]
    pub(crate) fn with_drain_grace(mut self, grace: Duration) -> Self {
        self.drain_grace = grace;
        self
    }

    /// Arms `race`'s hold points on `instance`'s running supervisor ([`QuiesceRace`]); false when none runs or one was
    /// armed already.
    #[cfg(test)]
    pub(crate) fn arm_quiesce_race(&self, instance: &str, race: &Arc<QuiesceRace>) -> bool {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        HOSTED
            .iter()
            .zip(running.iter())
            .find(|(s, _)| s.instance == instance)
            .and_then(|(_, slot)| slot.as_ref())
            .is_some_and(|sup| sup.control.race.set(Arc::clone(race)).is_ok())
    }

    /// The revoke mode held for `instance`, with its record's seq (S2.2 M3; a test's view of the bounded map).
    #[cfg(test)]
    pub(crate) fn pending_revoke(&self, instance: &str) -> Option<(u64, Teardown)> {
        let stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
        HOSTED
            .iter()
            .zip(stops.iter())
            .find(|(s, _)| s.instance == instance)
            .and_then(|(_, st)| st.held.as_ref())
            .filter(|h| h.cause == Cause::Revoke)
            .map(|h| (h.seq, h.mode))
    }

    /// The removal teardown mode held for `instance`, with its record's seq (S2.2 task 5d-b-3; a test's view).
    #[cfg(test)]
    pub(crate) fn pending_removal(&self, instance: &str) -> Option<(u64, Teardown)> {
        let stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
        HOSTED
            .iter()
            .zip(stops.iter())
            .find(|(s, _)| s.instance == instance)
            .and_then(|(_, st)| st.held.as_ref())
            .filter(|h| h.cause == Cause::Removal)
            .map(|h| (h.seq, h.mode))
    }

    /// Holds `held` for `instance`, replacing (and ending, as not stopped) any mode held before; an instance that is not
    /// hosted ends `held` at once, the same way. Non-blocking apart from a replaced end.
    fn hold(&self, instance: &str, held: Held) {
        let mut ends = Ends::new();
        {
            let mut stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
            match HOSTED
                .iter()
                .zip(stops.iter_mut())
                .find(|(s, _)| s.instance == instance)
            {
                Some((_, st)) => {
                    drop_held(&mut st.held, TeardownEnd::NotStopped, &mut ends);
                    st.held = Some(held);
                }
                None => drop_held(&mut Some(held), TeardownEnd::NotStopped, &mut ends),
            }
        }
        tell(ends);
    }

    /// Hands the set the `mode` of a revoke whose journal batch has committed (S2.2 M3): `instance`'s `revoked` record
    /// is at `seq`. The mode is used only while that record is the instance's deciding record (a revoked replaced
    /// installation never decides), when the reconcile that follows stops the provider ([`Self::reconcile`]); it never
    /// reaches the journal or the record. A later revoke or removal of the instance replaces it. Non-blocking.
    pub(crate) fn note_revoke(&self, instance: &str, seq: u64, mode: Teardown) {
        self.hold(
            instance,
            Held {
                seq,
                mode,
                cause: Cause::Revoke,
                on_end: None,
            },
        );
    }

    /// Hands the set the `teardown` of a removal whose journal batch has committed (S2.2 task 5d-b-3, plan A4):
    /// `instance`'s `removed` record is at `seq`. The same rules as [`Self::note_revoke`]'s mode (used only while that
    /// record decides for the instance, by the reconcile that follows; `drain` sends `SHUTDOWN` and waits up to the
    /// drain grace before the Stop, `cancel` stops at once), plus `on_end`, the removal's operation, told once how the
    /// teardown ended: stopped (forced or not), or not known to be stopped (the mode dropped unused because another
    /// record decides, a Stop in flight or refused, no stopper). A later revoke or removal of the instance replaces it.
    pub(crate) fn note_removal(
        &self,
        instance: &str,
        seq: u64,
        mode: Teardown,
        on_end: Option<OnTeardownEnd>,
    ) {
        self.hold(
            instance,
            Held {
                seq,
                mode,
                cause: Cause::Removal,
                on_end,
            },
        );
    }

    /// Called by a new installation of `instance` before it journals anything (S2.2 M3, the XO's fail-closed ruling;
    /// S2.2 task 5d-b-3 for a removal's drain too): a pending revoke or removal drain of the instance (running, or
    /// handed over and not started yet) skips the rest of its grace and queues its Stop, bound to its record's seq, at
    /// once, while that record still decides for the instance (a newer record would make the helper refuse the Stop as
    /// superseded and leave the old binary running). Waits at most [`PREEMPT_WAIT`] for the Stop to be executed. True:
    /// nothing is pending (a no-op), or the Stop executed. False: the Stop was refused or did not finish in time; the
    /// caller refuses the installation. Blocking: call it off the async runtime.
    pub(crate) fn preempt_drain(&self, instance: &str, journal: &Mutex<dyn Journal>) -> bool {
        let pending = {
            let stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
            HOSTED
                .iter()
                .zip(stops.iter())
                .find(|(s, _)| s.instance == instance)
                .is_some_and(|(_, st)| {
                    st.held.as_ref().is_some_and(|h| h.mode == Teardown::Drain)
                        || st.drain.as_ref().is_some_and(|c| !c.ended())
                })
        };
        if !pending {
            return true;
        }
        // a drain handed over but not started yet starts now, already preempted, while its record decides
        let (_, stop) = self.read_desired(journal);
        self.stop_held(&stop, Some(instance));
        let ctl = {
            let stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
            HOSTED
                .iter()
                .zip(stops.iter())
                .find(|(s, _)| s.instance == instance)
                .and_then(|(_, st)| st.drain.clone())
                .filter(|c| !c.ended())
        };
        // the mode was dropped unused (its record no longer decides, or no stopper is set): nothing to preempt
        let Some(ctl) = ctl else {
            return true;
        };
        ctl.preempt();
        let outcome = ctl.wait(PREEMPT_WAIT);
        if outcome != Some(true) {
            tracing::error!(
                provider = instance,
                outcome = ?outcome,
                "providers: a preempted drain's Stop did not execute; the new installation is refused"
            );
        }
        outcome == Some(true)
    }

    /// Sets how an owed Stop is queued (once; S2.2 task 5d-b). Set it before [`Self::start_restarts`], whose ticker
    /// also looks for owed Stops; without it nothing is ever stopped.
    pub(crate) fn set_stopper(&self, stopper: Stopper) {
        let _ = self.stopper.set(stopper);
    }

    /// Sets how a missing socket's Start is re-issued (once), then starts the restart ticker: every
    /// [`RESTART_TICK`] it re-runs [`Self::restart_missing`] over `journal`'s run set, and [`Self::stop_unwanted`]
    /// over its stop set once a stopper is set ([`Self::set_stopper`]), on its own thread, until [`Self::stop_all`].
    /// The ticker holds the set weakly.
    pub(crate) fn start_restarts(
        self: &Arc<Self>,
        journal: Arc<Mutex<dyn Journal>>,
        starter: Starter,
    ) {
        if self.starter.set(starter).is_err() {
            return;
        }
        let control = Arc::new(Control::default());
        let (weak, c) = (Arc::downgrade(self), Arc::clone(&control));
        let tick = self.restart_tick;
        match std::thread::Builder::new()
            .name("nvstx-provider-restart".to_owned())
            .spawn(move || restart_ticker(&weak, &journal, &c, tick))
        {
            Ok(t) => {
                *self.ticker.lock().unwrap_or_else(PoisonError::into_inner) = Some((control, t));
            }
            Err(e) => {
                tracing::warn!(error = %e, "providers: the restart ticker did not start; a refused provider start is re-issued only at the next 0x8032 append");
            }
        }
    }

    /// Every instance's status, in [`HOSTED`] order (CP-023, CP-020, CP-006, CP-005, NVI-06, NVI-11): the same views
    /// the routes read.
    pub(crate) fn statuses(&self) -> [ProviderStatus; HOSTED_N] {
        self.statuses.clone()
    }

    /// The effective state of `instance`: its supervisor's, from the verified `nvpv/1` HELLO (plan decision 3).
    #[cfg(test)]
    pub(crate) fn state(&self, instance: &str) -> ProviderState {
        HOSTED
            .iter()
            .zip(&self.statuses)
            .find(|(s, _)| s.instance == instance)
            .map_or(ProviderState::NotInstalled, |(_, st)| st.get())
    }

    /// The run set and stop set of `journal` (read under its lock, released before any supervisor changes); the run
    /// set applied, then any owed Start re-issued ([`Self::restart_missing`]) and any owed Stop queued
    /// ([`Self::stop_unwanted`]: after `apply` has ended the instance's supervision).
    pub(crate) fn reconcile(&self, journal: &Mutex<dyn Journal>) {
        let (run, stop) = self.read_desired(journal);
        self.stop_held(&stop, None);
        self.apply(&run);
        self.restart_missing(&run);
        self.stop_unwanted(&stop);
    }

    /// S2.2 M3 and S2.2 task 5d-b-3: the teardown modes held for instances in `stop` whose deciding record is the
    /// revoke's `revoked` or the removal's `removed` record the mode was given for (the held seq is the stop seq),
    /// before [`Self::apply`] ends their supervision. `cancel`: the supervision ends with no `SHUTDOWN`, and
    /// [`Self::stop_unwanted`] queues the Stop at once, as for any record that does not run. `drain`: the supervisor and
    /// its live session move to a thread of their own, which sends `SHUTDOWN`, waits up to the drain grace for the
    /// session to close, then queues the Stop bound to the record's seq; no session, or a send error, queues it at
    /// once. Never blocks on the provider. A mode whose seq is not the instance's stop seq (the deciding seq moved, or a
    /// replaced installation was revoked or removed) is dropped unused; so is one whose Stop was taken. A drain started
    /// for `preempted` (an instance [`Self::preempt_drain`] names) skips its grace. A dropped removal mode's operation
    /// is told how it ended once the locks are released.
    fn stop_held(&self, stop: &Result<StopSet, String>, preempted: Option<&str>) {
        let Ok(stop) = stop else {
            return;
        };
        let mut drains = Vec::new();
        let mut cancels = Vec::new();
        let mut ends = Ends::new();
        {
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            let mut stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
            for (((spec, status), slot), st) in HOSTED
                .iter()
                .zip(&self.statuses)
                .zip(running.iter_mut())
                .zip(stops.iter_mut())
            {
                let Some((seq, mode, cause)) = st.held.as_ref().map(|h| (h.seq, h.mode, h.cause))
                else {
                    continue;
                };
                // SEAM-16 INV-EXT-13: the mode binds only the record it was given for, never a newer one
                let done = *st.done.lock().unwrap_or_else(PoisonError::into_inner);
                if done == Some(seq) {
                    drop_held(
                        &mut st.held,
                        TeardownEnd::Stopped { forced: false },
                        &mut ends,
                    );
                    continue;
                }
                if stop.get(spec.instance) != Some(&seq) || st.in_flight.load(Ordering::SeqCst) {
                    drop_held(&mut st.held, TeardownEnd::NotStopped, &mut ends);
                    continue;
                }
                match mode {
                    Teardown::Cancel => {
                        // a removal's cancel carries no operation (only a drain does)
                        drop_held(&mut st.held, TeardownEnd::NotStopped, &mut ends);
                        if let Some(sup) = slot.take() {
                            status.set(ProviderState::NotInstalled);
                            cancels.push(sup);
                        }
                    }
                    Teardown::Drain => {
                        let (Some(stopper), Ok(instance)) =
                            (self.stopper.get(), spec.instance.parse::<HostedInstance>())
                        else {
                            drop_held(&mut st.held, TeardownEnd::NotStopped, &mut ends);
                            continue;
                        };
                        if slot.is_none() && !socket_live(&(self.cfg)(spec).unit_socket) {
                            // nothing to tell and nothing to stop: the cancel path's rules decide
                            drop_held(
                                &mut st.held,
                                TeardownEnd::Stopped { forced: false },
                                &mut ends,
                            );
                            continue;
                        }
                        // the Stop is taken now, bound to the record's seq
                        let on_end = st.held.take().and_then(|h| h.on_end);
                        st.in_flight.store(true, Ordering::SeqCst);
                        st.last = Some((Instant::now(), seq));
                        let sup = slot.take();
                        status.set(ProviderState::NotInstalled);
                        let ctl = Arc::new(DrainCtl::new(preempted == Some(spec.instance)));
                        st.drain = Some(Arc::clone(&ctl));
                        drains.push(Drain {
                            sup,
                            instance,
                            seq,
                            cause,
                            grace: self.drain_grace,
                            stop_fn: Arc::clone(stopper),
                            in_flight: Arc::clone(&st.in_flight),
                            done: Arc::clone(&st.done),
                            ctl,
                            on_end,
                        });
                    }
                }
            }
        }
        tell(ends);
        for sup in cancels {
            // cancel: the session closes with no SHUTDOWN; the Stop follows at once (stop_unwanted)
            drop(sup.control.quiesce());
            sup.stop();
        }
        for d in drains {
            let (instance, flag) = (d.instance, Arc::clone(&d.in_flight));
            let spawned = std::thread::Builder::new()
                .name("nvstx-provider-drain".to_owned())
                .spawn(move || d.run());
            if let Err(e) = spawned {
                flag.store(false, Ordering::SeqCst);
                tracing::warn!(provider = instance.as_str(), error = %e, "providers: the drain thread did not start; the Stop follows at the next reconcile");
            }
        }
    }

    /// One fold of `journal`, as the run set and the stop set; on an error both carry it (A1).
    #[allow(clippy::type_complexity)] // two results of one fold
    fn read_desired(
        &self,
        journal: &Mutex<dyn Journal>,
    ) -> (Result<RunSet, String>, Result<StopSet, String>) {
        let d = match journal.lock() {
            Ok(j) => desired(&*j, &self.hosted),
            Err(_) => Err("the host journal's lock is poisoned".to_owned()),
        };
        match d {
            Ok((run, stop)) => (Ok(run), Ok(stop)),
            Err(e) => (Err(e.clone()), Err(e)),
        }
    }

    /// Whether a Stop may be owed, without reading the journal (the ticker reads it only then): a stopper is set, and
    /// some instance has no supervisor, a live socket unit path, and no executed Stop on record.
    fn any_stop_owed(&self) -> bool {
        if self.stopper.get().is_none() {
            return false;
        }
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
        HOSTED
            .iter()
            .zip(running.iter())
            .zip(stops.iter())
            .any(|((spec, slot), st)| {
                slot.is_none()
                    && st
                        .done
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_none()
                    && socket_live(&(self.cfg)(spec).unit_socket)
            })
    }

    /// Queues the `UnitControl Stop` of every instance in `stop` (its current installation's latest `0x8032` record is
    /// desired disabled, failed, removed or revoked: `Fold::stop_set`) whose socket unit is live, bound to that record's
    /// seq, unless one is in
    /// flight for it, the last for that same record was queued less than the Stop interval ago (none yet, or the last
    /// was for another record: at once), or one was already
    /// executed for that same record. Cancel semantics: the Stop is queued at once, with no drain. Each runs the
    /// [`Stopper`] on its own thread, so this never blocks. Never for an instance with no `0x8032` record (node.toml's
    /// fallback is not in `stop`), and nothing on `Err` (A1 mirror: an unreadable journal stops nothing).
    pub(crate) fn stop_unwanted(&self, stop: &Result<StopSet, String>) {
        let Some(stopper) = self.stopper.get() else {
            return;
        };
        let stop = match stop {
            Ok(s) => s,
            Err(why) => {
                self.log_stop_blocked(why);
                return;
            }
        };
        let mut ends = Ends::new();
        let mut stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
        for (spec, st) in HOSTED.iter().zip(stops.iter_mut()) {
            let mut done = st.done.lock().unwrap_or_else(PoisonError::into_inner);
            // SEAM-19 INV-DEP-07: only a 0x8032 record stops a provider; node.toml's hosted never does
            let Some(&seq) = stop.get(spec.instance) else {
                *done = None;
                drop_held(&mut st.held, TeardownEnd::NotStopped, &mut ends);
                continue;
            };
            // S2.2 M3: a mode held for another record is never used for this one
            if st.held.as_ref().is_some_and(|h| h.seq != seq) {
                drop_held(&mut st.held, TeardownEnd::NotStopped, &mut ends);
            }
            if *done == Some(seq) {
                drop_held(
                    &mut st.held,
                    TeardownEnd::Stopped { forced: false },
                    &mut ends,
                );
                continue;
            }
            *done = None;
            drop(done);
            // SEAM-16 INV-EXT-13: the interval holds back only a repeat for this record; a newer one is stopped at once
            if st.in_flight.load(Ordering::SeqCst)
                || st
                    .last
                    .is_some_and(|(t, q)| q == seq && t.elapsed() < self.stop_interval)
                || !socket_live(&(self.cfg)(spec).unit_socket)
            {
                continue;
            }
            let Ok(instance) = spec.instance.parse::<HostedInstance>() else {
                continue;
            };
            st.in_flight.store(true, Ordering::SeqCst);
            st.last = Some((Instant::now(), seq));
            // S2.2 M3: the Stop is taken; a mode held for it is spent (here, cancel: no session is held), and a
            // removal's operation is told by this Stop (S2.2 task 5d-b-3)
            let on_end = st.held.take().and_then(|h| h.on_end);
            // SEAM-16 INV-EXT-13: the provider of a disabled, revoked, removed or failed installation is fenced (cancel: at
            // once)
            tracing::warn!(
                provider = spec.instance,
                f.journal_seq = seq,
                "providers: the latest installation record does not run and the provider socket is live; stopping it"
            );
            let (stop_fn, flag, done) = (
                Arc::clone(stopper),
                Arc::clone(&st.in_flight),
                Arc::clone(&st.done),
            );
            let spawned = std::thread::Builder::new()
                .name("nvstx-provider-stop".to_owned())
                .spawn(move || {
                    let executed = stop_fn(instance, seq);
                    if executed {
                        *done.lock().unwrap_or_else(PoisonError::into_inner) = Some(seq);
                    }
                    flag.store(false, Ordering::SeqCst);
                    if let Some(f) = on_end {
                        f(if executed {
                            TeardownEnd::Stopped { forced: false }
                        } else {
                            TeardownEnd::NotStopped
                        });
                    }
                    executed
                });
            if let Err(e) = spawned {
                st.in_flight.store(false, Ordering::SeqCst);
                tracing::warn!(provider = spec.instance, error = %e, "providers: the stop thread did not start");
            }
        }
        drop(stops);
        tell(ends);
    }

    /// A1 mirror: an unreadable journal stops nothing; said at most once per Stop interval.
    fn log_stop_blocked(&self, why: &str) {
        let mut last = self
            .stop_blocked_logged
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|t| t.elapsed() < self.stop_interval) {
            return;
        }
        *last = Some(Instant::now());
        tracing::error!(error = %why, "providers: no stop set (the host journal is not cleanly readable); nothing is stopped");
    }

    /// Whether any supervised instance's socket is missing (the ticker reads the journal only then).
    fn any_missing(&self) -> bool {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .flatten()
            .any(Supervisor::socket_missing)
    }

    /// Re-issues the `UnitControl Start` of every instance that is in `run` from the journal
    /// (`RunSource::Journal { seq }`: its deciding `0x8032` record is active and enabled) and whose supervisor reports
    /// its socket missing, bound to that record's seq, unless one is in flight for it or the last was queued less than
    /// the restart interval ago (none yet: at once). Each runs the [`Starter`] on its own thread, so this never blocks.
    /// Never for a node.toml-fallback instance (no `0x8032` record: the helper would refuse it), and nothing on `Err`
    /// (A1: an unreadable journal starts nothing).
    pub(crate) fn restart_missing(&self, run: &Result<RunSet, String>) {
        let (Ok(run), Some(starter)) = (run, self.starter.get()) else {
            return;
        };
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let mut restarts = self.restarts.lock().unwrap_or_else(PoisonError::into_inner);
        for ((spec, slot), restart) in HOSTED.iter().zip(running.iter()).zip(restarts.iter_mut()) {
            // SEAM-19 INV-DEP-34: only the journal starts a provider unit; a node.toml-hosted instance is never started
            let Some(RunSource::Journal { seq }) = run.get(spec.instance) else {
                continue;
            };
            if !slot.as_ref().is_some_and(Supervisor::socket_missing)
                || restart.in_flight.load(Ordering::SeqCst)
                || restart
                    .last
                    .is_some_and(|t| t.elapsed() < self.restart_interval)
            {
                continue;
            }
            let Ok(instance) = spec.instance.parse::<HostedInstance>() else {
                continue;
            };
            let seq = *seq;
            restart.in_flight.store(true, Ordering::SeqCst);
            restart.last = Some(Instant::now());
            tracing::warn!(
                provider = spec.instance,
                f.journal_seq = seq,
                "providers: the provider socket is missing; re-issuing its start"
            );
            let (start, flag) = (Arc::clone(starter), Arc::clone(&restart.in_flight));
            let spawned = std::thread::Builder::new()
                .name("nvstx-provider-start".to_owned())
                .spawn(move || {
                    let executed = start(instance, seq);
                    flag.store(false, Ordering::SeqCst);
                    executed
                });
            if let Err(e) = spawned {
                restart.in_flight.store(false, Ordering::SeqCst);
                tracing::warn!(provider = spec.instance, error = %e, "providers: the start thread did not start");
            }
        }
    }

    /// Matches the supervisors to `run`. A1: on `Err`, nothing new starts, running supervisors stay as they are and
    /// the error is surfaced (logged). Blocking when a supervisor stops; call it off the async runtime.
    pub(crate) fn apply(&self, run: &Result<RunSet, String>) {
        let run = match run {
            Ok(r) => r,
            Err(why) => {
                // A1: never the node.toml fallback; what runs keeps running, nothing new starts
                tracing::error!(error = %why, "providers: no run set (the host journal is not cleanly readable); nothing new starts");
                return;
            }
        };
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        for ((spec, status), slot) in HOSTED.iter().zip(&self.statuses).zip(running.iter_mut()) {
            let want = run.get(spec.instance);
            match (want, slot.is_some()) {
                (Some(source), false) => {
                    tracing::info!(provider = spec.instance, source = ?source, "providers: in the run set; supervising");
                    *slot = Supervisor::spawn(status, (self.cfg)(spec));
                }
                (None, true) => {
                    tracing::info!(
                        provider = spec.instance,
                        "providers: left the run set; supervision ends"
                    );
                    if let Some(sup) = slot.take() {
                        sup.stop();
                    }
                    status.set(ProviderState::NotInstalled);
                }
                _ => {}
            }
        }
    }

    /// Ends the restart ticker and every supervisor (agent stop). Blocking; call it off the async runtime. A Start
    /// already handed to the helper is not withdrawn; its thread ends with its result or the helper wait.
    pub(crate) fn stop_all(&self) {
        // S4.20 P1b-2b: the tick schedulers first, so no tick starts on a session being shut down
        let tickers =
            std::mem::take(&mut *self.tickers.lock().unwrap_or_else(PoisonError::into_inner));
        for (stop, t) in tickers {
            stop.signal();
            let _ = t.join();
        }
        let ticker = self
            .ticker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some((control, t)) = ticker {
            control.signal();
            let _ = t.join();
        }
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        for slot in running.iter_mut() {
            if let Some(sup) = slot.take() {
                sup.stop();
            }
        }
    }

    /// The admitted release digest of `instance`'s provider session up now, if any (S2.2 task 5d-a).
    pub(crate) fn running_release(&self, instance: &str) -> Option<[u8; 32]> {
        HOSTED
            .iter()
            .zip(&self.statuses)
            .find(|(s, _)| s.instance == instance)
            .and_then(|(_, st)| st.running_release())
    }

    /// Whether any instance has a provider session up from release `digest` (S2.2 task 5c-1, "mapped").
    pub(crate) fn release_running(&self, digest: &[u8; 32]) -> bool {
        self.statuses
            .iter()
            .any(|st| st.running_release().as_ref() == Some(digest))
    }

    /// The same set with a route test's fixed statuses, in [`HOSTED`] order (no supervisor writes them until a run set
    /// names the instance).
    #[cfg(test)]
    pub(crate) fn with_statuses(mut self, statuses: [ProviderStatus; HOSTED_N]) -> Self {
        self.statuses = statuses;
        self
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // a supervisor dropped without stop() still ends its thread (unjoined)
        self.control.signal();
    }
}

/// The restart ticker ([`ProviderSet::start_restarts`]): every `tick`, while the set lives and is not stopped, the
/// owed Starts of the journal's run set and the owed Stops of its stop set (S2.2 task 5d-b). The journal is read only
/// when some socket is missing, or some unsupervised instance's socket unit path is live with no Stop executed.
fn restart_ticker(
    set: &Weak<ProviderSet>,
    journal: &Mutex<dyn Journal>,
    control: &Control,
    tick: Duration,
) {
    while !control.wait(tick) {
        let Some(set) = set.upgrade() else {
            return;
        };
        // a route's append asked for a whole reconcile (ProviderSet::request_reconcile): run set, Starts and Stops
        if set.reconcile_owed.swap(false, Ordering::SeqCst) {
            set.reconcile(journal);
            continue;
        }
        let (missing, stop_owed) = (set.any_missing(), set.any_stop_owed());
        if missing || stop_owed {
            let (run, stop) = set.read_desired(journal);
            if missing {
                set.restart_missing(&run);
            }
            if stop_owed {
                set.stop_unwanted(&stop);
            }
        }
    }
}

/// The supervision loop (R3).
fn run(cfg: &SupervisorConfig, status: &ProviderStatus, control: &Control, missing: &AtomicBool) {
    let instance = cfg.spec.instance;
    let mut delay = cfg.backoff.initial;
    while !control.stopped() {
        let opened = open(cfg);
        missing.store(
            matches!(&opened, Err(e) if e.socket_missing),
            Ordering::SeqCst,
        );
        match opened {
            Ok((session, watch, digest)) => {
                control.set_live(watch.try_clone().ok());
                // held in the control, so a revoke's drain or cancel can take it (S2.2 M3)
                control.set_session(Some(session));
                if control.stopped() {
                    control.shutdown_held();
                    break;
                }
                status.set_running(digest);
                delay = cfg.backoff.initial;
                tracing::info!(provider = instance, admitted_digest = %hex(&digest), "nvpv/1 session up");
                // S4.22 S2b-2: CP-006 with an export context is served through the session the control holds
                // S4.28 slice 1: the DTS adapter with an integration context likewise
                let why = match (cfg.export.as_deref(), cfg.integration.as_deref()) {
                    (Some(ctx), _) => {
                        drop(watch);
                        serve_export(ctx, control)
                    }
                    (None, Some(ctx)) => {
                        drop(watch);
                        ctx.set_up(Some(Instant::now()));
                        let why = serve_integration(cfg.spec, ctx, control);
                        ctx.set_up(None);
                        why
                    }
                    // KMS 2e (ii-a2): CP-023's session carries routed dispatches, so it is never read behind their
                    // back; it is watched under its lock instead
                    // S4.21: CP-020's management session carries the racks route's dispatches the same way
                    (None, None)
                        if cfg.spec.instance == CP023.instance
                            || cfg.spec.instance == CP020.instance =>
                    {
                        drop(watch);
                        watch_routes(control)
                    }
                    (None, None) => liveness(watch),
                };
                #[cfg(test)]
                control.race_supervisor_returned();
                // S2.2 M3: a revoke's drain or cancel set the status already, and a newer supervisor may own it now
                if !control.detached() {
                    status.set_down();
                }
                control.set_live(None);
                if control.stopped() {
                    // agent shutdown: the provider is told, then the session closes. A revoke's drain or cancel
                    // (detached) is waiting in `quiesce` to take the session itself, and the export loop held it until
                    // now: it is left there, never shut down here with the drain's grace lost (S2b-2 merge review HIGH-1)
                    if !control.detached() {
                        control.shutdown_held();
                    }
                    #[cfg(test)]
                    control.race_supervisor_ran();
                    break;
                }
                drop(control.take_session());
                tracing::warn!(provider = instance, reason = %why, "nvpv/1 session lost; reconnecting");
            }
            Err(e) => {
                if !control.detached() {
                    status.set_down();
                }
                tracing::warn!(provider = instance, reason = %e.why, "provider unavailable");
            }
        }
        if control.wait(delay) {
            break;
        }
        delay = cfg.backoff.next(delay);
    }
}

/// Why [`open`] did not bring a session up. Its `Display` is the reason text alone (the login broker logs it).
pub(crate) struct OpenError {
    why: String,
    /// The unit is not listening ([`dial_missing`]): the dial found no socket at the path (`ChannelError::Missing`), or
    /// was refused (`ECONNREFUSED`, [`refused`]) while no listener is bound at the path (`/proc/net/unix`).
    socket_missing: bool,
}

impl From<String> for OpenError {
    fn from(why: String) -> Self {
        Self {
            why,
            socket_missing: false,
        }
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

/// Derive the admitted release, resolve the account, connect and run the handshake. Nothing is dialled unless the
/// release is admitted and the account resolves. The login broker runs it on every dial (nv-stx3's condition 2).
pub(crate) fn open(
    cfg: &SupervisorConfig,
) -> Result<(HostSession, UnixStream, [u8; 32]), OpenError> {
    let spec = cfg.spec;
    let digest = admitted(cfg)?;
    let uid = provider_uid(&cfg.uid, spec.account)?;
    // SEAM-16 INV-EXT-80: dialled with SO_PASSCRED, so the handshake reads the account from the HELLO's credentials
    let stream = HostSession::dial(&cfg.socket).map_err(|e| OpenError {
        socket_missing: dial_missing(&e, &cfg.socket),
        why: format!("{e:?}"),
    })?;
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

/// Whether a dial was refused with `ECONNREFUSED`: the socket file is there but nothing listens on it, so its socket
/// unit is not active (a file a stopped unit left in `/run`; S2.2 5d-b-1, fsp01 11 November 2026). For the re-issue
/// trigger that is a missing socket; the log keeps the `Unavailable` reason. Only the connect's `ECONNREFUSED` counts:
/// `HostSession::dial` reports it as `Unavailable("<path>: connect failed: <io error>")`, and the expected text is
/// rendered here from the errno, never typed. Any other error (EACCES, a timeout, a HELLO failure) is not missing.
fn refused(e: &ChannelError) -> bool {
    let ChannelError::Unavailable(detail) = e else {
        return false;
    };
    let refused = std::io::Error::from_raw_os_error(rustix::io::Errno::CONNREFUSED.raw_os_error());
    detail.ends_with(&format!(": connect failed: {refused}"))
}

/// The one trigger that a failed dial of `path` leaves the socket unit not listening, so a `UnitControl Start` may be
/// owed (S2.2 task 5d-b-1 fix 2 and 5d-b, folded): the error is `ChannelError::Missing` (no socket file), or the
/// connect was refused ([`refused`], `ECONNREFUSED`) and no listener is bound at `path` ([`listener_bound`]; when
/// `/proc/net/unix` cannot be read, the refusal alone counts). EACCES, timeouts and HELLO failures are never missing.
/// The restart interval and the one-in-flight guard ([`ProviderSet::restart_missing`]) apply as for any missing
/// socket.
fn dial_missing(e: &ChannelError, path: &Path) -> bool {
    matches!(e, ChannelError::Missing(_)) || (refused(e) && listener_bound(path) != Some(true))
}

/// Blocks until the provider ends the session. In `nvpv/1` an idle provider sends nothing unsolicited, so end of file
/// or any byte (a protocol violation) means the session is gone. Valid only while the agent never dispatches: slice 3
/// (dispatch) replaces this with a session-owned liveness.
/// How often the supervisor looks at CP-023's idle session ([`watch_routes`]).
const ROUTE_WATCH: Duration = Duration::from_secs(1);

/// Watches CP-023's session while routed dispatches use it (KMS 2e (ii-a2)): every [`ROUTE_WATCH`], under the session's
/// lock (so never during a dispatch, which holds it), [`HostSession::idle_check`] peeks for end of file or a frame
/// nobody asked for, without reading. Returns why the session ended.
fn watch_routes(control: &Control) -> String {
    while !control.wait(ROUTE_WATCH) {
        let mut held = control
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(session) = held.as_mut() else {
            return "the session was taken by a drain or cancel".to_owned();
        };
        if let Err(e) = session.idle_check() {
            return format!("{e:?}");
        }
    }
    "the supervisor stopped".to_owned()
}

impl super::cluster_dispatch::RouteHandler for ProviderSet {
    /// One routed request on the supervised session of the provider serving `role` (CP-023 or CP-005), held for the
    /// whole dispatch (nested requests included).
    fn dispatch(
        &self,
        role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
        relay: &mut dyn FnMut(
            &[u8; 32],
            nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
        )
            -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
    ) -> Result<nv_stx_mgmt_api::dispatch::DispatchResponse, super::cluster_dispatch::RouteFailure>
    {
        let instance = super::cluster_dispatch::instance_of(role)
            .ok_or(super::cluster_dispatch::RouteFailure::NotSent)?;
        self.route_to(instance, role, request, relay)
    }
}

/// (S5.8 slice 9) The agent's frontend reconciler's one internal request, on CP-023's supervised session: the closed
/// `ingress_group.frontend_config.internal` op on its own method (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8
/// slice 9, option b)). The session is the one the supervisor dialled as the agent's account, which CP-023 checks by
/// `SO_PEERCRED` before `HELLO`; the request carries no principal.
impl crate::frontend::InternalRoute for ProviderSet {
    fn internal(
        &self,
        request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
        relay: &mut dyn FnMut(
            &[u8; 32],
            nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
        )
            -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
    ) -> Result<nv_stx_mgmt_api::dispatch::DispatchResponse, super::cluster_dispatch::RouteFailure>
    {
        self.route_method_to(
            CP023.instance,
            nv_stx_mgmt_api::discovery::ProviderRole::ProductAdmin,
            nv_stx_mgmt_api::dispatch::METHOD_FRONTEND_CONFIG_INTERNAL,
            request,
            relay,
        )
    }
}

impl ProviderSet {
    /// One routed request on `instance`'s supervised session (CP-023, CP-005 or CP-020's management session), held for
    /// the whole dispatch (nested requests included); [`RouteFailure::NotSent`] when the instance is not hosted or not running.
    fn route_to(
        &self,
        instance: &'static str,
        role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
        relay: &mut dyn FnMut(
            &[u8; 32],
            nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
        )
            -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
    ) -> Result<nv_stx_mgmt_api::dispatch::DispatchResponse, super::cluster_dispatch::RouteFailure>
    {
        self.route_method_to(
            instance,
            role,
            nv_stx_mgmt_api::dispatch::METHOD_ROUTE,
            request,
            relay,
        )
    }

    /// [`Self::route_to`] on `method` of the family.
    fn route_method_to(
        &self,
        instance: &'static str,
        role: nv_stx_mgmt_api::discovery::ProviderRole,
        method: u16,
        request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
        relay: &mut dyn FnMut(
            &[u8; 32],
            nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
        )
            -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
    ) -> Result<nv_stx_mgmt_api::dispatch::DispatchResponse, super::cluster_dispatch::RouteFailure>
    {
        use super::cluster_dispatch::RouteFailure;
        let slot = HOSTED
            .iter()
            .position(|s| s.instance == instance)
            .ok_or(RouteFailure::NotSent)?;
        let control = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(slot)
            .and_then(Option::as_ref)
            .map(|s| Arc::clone(&s.control))
            .ok_or(RouteFailure::NotSent)?;
        route_on_method(
            instance,
            &control,
            CP023_SESSION_WAIT,
            || self.running_release(instance),
            role,
            method,
            request,
            relay,
        )
    }
}

impl super::provider_tick::TickHost for ProviderSet {
    fn eligible(&self, instance: &str) -> Option<[u8; 32]> {
        let slot = HOSTED.iter().position(|s| s.instance == instance)?;
        // nv-stx6's (1)d: none while a revoke or removal teardown is held or a drain runs
        let stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
        let st = stops.get(slot)?;
        if st.held.is_some() || st.drain.is_some() {
            return None;
        }
        drop(stops);
        // never before the provider is Ready: a session up from its verified HELLO
        self.statuses.get(slot)?.running_release()
    }

    fn plan(
        &self,
        instance: &'static str,
        digest: &[u8; 32],
    ) -> Result<Option<super::provider_tick::TickPlan>, String> {
        let spec = HOSTED
            .iter()
            .copied()
            .find(|s| s.instance == instance)
            .ok_or("not a hosted instance")?;
        let cfg = (self.cfg)(spec);
        let mut path = cfg.release_root.clone();
        path.extend(cfg.release_state);
        path.push("releases");
        path.push(hex(digest));
        path.push("manifest.json");
        let bytes = read_manifest(&path)?;
        super::provider_tick::plan_from_manifest(
            instance,
            &bytes,
            digest,
            &super::provider_tick::TICK_CEILING,
        )
    }

    fn send(
        &self,
        instance: &'static str,
        request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
        deadline: Duration,
        relay: &mut dyn FnMut(
            &[u8; 32],
            nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
        )
            -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
    ) -> super::provider_tick::TickOutcome {
        use super::provider_tick::TickOutcome;
        let Some(slot) = HOSTED.iter().position(|s| s.instance == instance) else {
            return TickOutcome::NotSent;
        };
        let Some(control) = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(slot)
            .and_then(Option::as_ref)
            .map(|s| Arc::clone(&s.control))
        else {
            return TickOutcome::NotSent;
        };
        // the wait for the session counts against the tick's deadline; a routed dispatch holding it is never queued behind
        let started = Instant::now();
        let Some(mut held) =
            super::cluster_session::lock_within(&control.session, CP023_SESSION_WAIT.min(deadline))
        else {
            return TickOutcome::NotSent;
        };
        let Some(remaining) = deadline
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
        else {
            return TickOutcome::NotSent;
        };
        let Some(digest) = self.running_release(instance) else {
            return TickOutcome::NotSent;
        };
        let Some(session) = held.as_mut() else {
            return TickOutcome::NotSent;
        };
        super::provider_tick::send_on(session, &digest, request, remaining, relay)
    }
}

/// A release's `manifest.json`, opened without following a symlink and read up to a bound.
fn read_manifest(path: &Path) -> Result<Vec<u8>, String> {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    File::from(fd)
        .take(MAX_MANIFEST_READ + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_MANIFEST_READ {
        return Err(format!(
            "{}: over {MAX_MANIFEST_READ} bytes",
            path.display()
        ));
    }
    Ok(bytes)
}

/// The largest release `manifest.json` the tick plan reads.
const MAX_MANIFEST_READ: u64 = 4 << 20;

/// S4.21: the racks routes' handler, CP-020's supervised management session (`provider-mgmt/cp-020/mgmt.sock`).
pub(crate) struct RackTelemetryRoute(pub(crate) Arc<ProviderSet>);

impl super::cluster_dispatch::RouteHandler for RackTelemetryRoute {
    fn dispatch(
        &self,
        role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
        relay: &mut dyn FnMut(
            &[u8; 32],
            nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
        )
            -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
    ) -> Result<nv_stx_mgmt_api::dispatch::DispatchResponse, super::cluster_dispatch::RouteFailure>
    {
        self.0.route_to(CP020.instance, role, request, relay)
    }
}

/// The bound on a routed request's wait for CP-023's session, on the monotonic clock. The route runs inside the
/// listener's 10 s request deadline (`listener::HEAD_TIMEOUT`, which covers the whole request and its handler) after the
/// cluster session check, whose SCC exchange is bounded by 4 s per packet (`cluster_session`'s `SCC_TIMEOUT`); 4 s here
/// keeps the two waits inside that deadline. The idle watcher holds the session only for a peek once a second
/// ([`ROUTE_WATCH`]), so a wait past 4 s means another routed dispatch holds it (up to `ROUTE_DEADLINE`, 30 s): the
/// request is answered 503 rather than queued behind it, and the blocking threads stay bounded.
const CP023_SESSION_WAIT: Duration = Duration::from_secs(4);

/// One routed request on `control`'s session, after a wait for it of at most `wait` ([`CP023_SESSION_WAIT`] in
/// production): past it, [`RouteFailure::NotSent`] (503 `EXT_PROVIDER_UNAVAILABLE`), with nothing sent and neither
/// `digest` nor `relay` called. `digest` gives the admitted release of the session held (its supervisor set it before
/// storing the session).
#[cfg_attr(not(test), allow(dead_code))]
fn route_on(
    instance: &'static str,
    control: &Control,
    wait: Duration,
    digest: impl FnOnce() -> Option<[u8; 32]>,
    role: nv_stx_mgmt_api::discovery::ProviderRole,
    request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
    relay: &mut dyn FnMut(
        &[u8; 32],
        nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
    ) -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
) -> Result<nv_stx_mgmt_api::dispatch::DispatchResponse, super::cluster_dispatch::RouteFailure> {
    route_on_method(
        instance,
        control,
        wait,
        digest,
        role,
        nv_stx_mgmt_api::dispatch::METHOD_ROUTE,
        request,
        relay,
    )
}

/// [`route_on`] on `method` of the family (S5.8 slice 9: the frontend reconciler's internal method).
#[allow(clippy::too_many_arguments)] // route_on's inputs and the method
fn route_on_method(
    instance: &'static str,
    control: &Control,
    wait: Duration,
    digest: impl FnOnce() -> Option<[u8; 32]>,
    role: nv_stx_mgmt_api::discovery::ProviderRole,
    method: u16,
    request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
    relay: &mut dyn FnMut(
        &[u8; 32],
        nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
    ) -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
) -> Result<nv_stx_mgmt_api::dispatch::DispatchResponse, super::cluster_dispatch::RouteFailure> {
    use super::cluster_dispatch::RouteFailure;
    // bounded on the monotonic clock: never an unbounded wait behind another routed dispatch
    let Some(mut held) = super::cluster_session::lock_within(&control.session, wait) else {
        tracing::warn!(
            provider = instance,
            wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            "cluster dispatch: the provider's session stayed busy past the wait; answered 503 with nothing sent"
        );
        return Err(RouteFailure::NotSent);
    };
    let digest = digest().ok_or(RouteFailure::NotSent)?;
    let session = held.as_mut().ok_or(RouteFailure::NotSent)?;
    super::cluster_dispatch::dispatch_on_method(session, &digest, role, method, request, relay)
}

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
fn serve_export(ctx: &ExportContext, control: &Control) -> String {
    // the session stays in the control (S2.2 M3: a revoke's drain or cancel takes it from there); each round holds it
    // for at most EXPORT_WAIT plus a frame, and a taken session ends this loop
    let lock = || {
        control
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    };
    let family = lock()
        .as_ref()
        .map(|s| s.family_index(export_channel::FAMILY_ID, export_channel::FAMILY_MAJOR));
    let Some(Some(family)) = family else {
        return "the session did not negotiate nv-stx.telemetry-export.v1".to_owned();
    };
    // S4.22 S4: the R2 methods are declared only when the host serves audit delivery
    let mut methods = vec![(family, export_channel::METHOD_METRICS_SNAPSHOT)];
    if ctx.audit.is_some() {
        methods.push((family, r2::METHOD_AUDIT_BATCHES));
        methods.push((family, r2::METHOD_AUDIT_ACK));
    }
    let mut carried = 0u64;
    while !control.stopped() {
        let mut held = lock();
        let Some(session) = held.as_mut() else {
            return "the session was taken by a drain or cancel".to_owned();
        };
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
                let answer = match (req.method, ctx.audit.as_deref()) {
                    // SEAM-18 INV-TEL-06: R2 delivery only through the audit host, never the metrics answer
                    (r2::METHOD_AUDIT_BATCHES, Some(a)) => {
                        super::audit_export::batches_answer(a, &req.body)
                    }
                    (r2::METHOD_AUDIT_ACK, Some(a)) => {
                        super::audit_export::ack_answer(a, &req.body)
                    }
                    _ => snapshot_answer(ctx, &req.body),
                };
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

/// How long one wait for an integration adapter's next request lasts before the stop flag is looked at again.
const INTEGRATION_WAIT: Duration = Duration::from_secs(1);

/// Serves an integration adapter's session until it ends or the supervisor stops (S4.28 slice 1, R2): each `integration_status`
/// request is answered by [`integration_answer`]; any other request is answered `ERR_UNSUPPORTED` by the session, and
/// anything but a request ends it. Nothing is ever dispatched to the adapter. Returns why the session ended.
fn serve_integration(spec: &ProviderSpec, ctx: &IntegrationContext, control: &Control) -> String {
    let lock = || {
        control
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    };
    let family = lock()
        .as_ref()
        .map(|s| s.family_index(TELEMETRY_FAMILY.0, TELEMETRY_FAMILY.1));
    let Some(Some(family)) = family else {
        return "the session did not negotiate nv-stx.telemetry.v1".to_owned();
    };
    // SEAM-26 INV-NVP-35: the one host method; there is no route by which the agent forwards a vendor command
    let methods = [(family, METHOD_INTEGRATION_STATUS)];
    while !control.stopped() {
        let mut held = lock();
        let Some(session) = held.as_mut() else {
            return "the session was taken by a drain or cancel".to_owned();
        };
        match session.next_request(INTEGRATION_WAIT, EXPORT_FRAME, &methods) {
            Ok(Incoming::Idle) => {}
            Ok(Incoming::Request(req)) => {
                let answer = integration_answer(spec, ctx, &req.body);
                if let Err(e) = session.respond(req, answer) {
                    return format!("RESPONSE failed: {e:?}");
                }
            }
            Ok(Incoming::Unsupported { family, method }) => {
                tracing::warn!(
                    provider = spec.instance,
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

/// The answer to one `integration_status` request: refused unless `spec` is one of the hosted
/// [`INTEGRATION_ADAPTERS`] and the body is a bounded [`ObservationReport`] of that same integration (an inventory
/// summary only from the BMC adapter); otherwise the report is kept for node `/capabilities` and the answer is an
/// empty body.
///
/// # Errors
/// `ERR_UNSUPPORTED` for any other provider (the method is not one of its host methods); `ERR_MALFORMED_MESSAGE` or
/// `ERR_LIMIT_EXCEEDED` for a bad body.
pub(crate) fn integration_answer(
    spec: &ProviderSpec,
    ctx: &IntegrationContext,
    body: &[u8],
) -> Result<Vec<u8>, &'static str> {
    // SEAM-26 INV-NVP-12: only a hosted adapter's own session reports its status; another provider never feeds it
    if !is_integration_adapter(spec) {
        return Err("ERR_UNSUPPORTED");
    }
    let report = ObservationReport::decode(body).map_err(|e| match e {
        nv_stx_platform::status::ReportError::TooLarge => "ERR_LIMIT_EXCEEDED",
        _ => "ERR_MALFORMED_MESSAGE",
    })?;
    // each adapter reports only its own entry, and only the inventory adapter an inventory
    if report.integration != spec.instance || (report.inventory.is_some() && *spec != NVI11BMC) {
        return Err("ERR_MALFORMED_MESSAGE");
    }
    ctx.keep(report);
    Ok(Vec::new())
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
