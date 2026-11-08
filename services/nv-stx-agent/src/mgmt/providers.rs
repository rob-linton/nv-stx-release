//! The agent's supervisor of hosted provider processes (S1.18 slice 1; WP-D3-21 slice 3), one small table entry per
//! instance ([`ProviderSpec`], [`HOSTED`]). When node.toml's interim `[providers]` names an instance, a dedicated
//! thread measures the provider's executable, connects to the instance's socket (SEAM-19 §3.9), runs the host
//! handshake against that digest, the family and the provider account (SEAM-16 §3.19.5), and keeps the state the
//! services list and health report (SEAM-17 node `/services`). Nothing hosted: no thread, the socket path is never
//! touched, and the state is `not_installed`.
//!
//! - [`CP023`]: the agent is CP-023's host, on `providers/cp-023/nvpv.sock`.
//! - [`CP020`]: nv-stx-lb is CP-020's data host (SEAM-19 §3.2), and the agent is refused on its `nvpv.sock`
//!   (SEAM-16 CT-EXT-80). The agent holds only CP-020's management session, on `provider-mgmt/cp-020/mgmt.sock`
//!   (SEAM-12 0x0063), where the provider's `HELLO` may list only `nv-stx.mgmt-handler.v1`
//!   ([`HostSession::handshake_exclusive`]). "Hosted" in `[providers]` means, for CP-020, that the agent supervises
//!   that session. CP-020 feeds no discovery fact (`session::host_facts` reads only CP-023's status).
//!
//! The supervisor dispatches nothing yet, and never runs on the async runtime.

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
    FamilyRef, HostSession, ProviderExpectation, Timeouts,
};

/// One hosted provider instance: everything the supervisor dials, measures and expects of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ProviderSpec {
    /// The instance name, as `[providers] hosted` names it and the log field carries it.
    pub(crate) instance: &'static str,
    /// Its account (SEAM-19 §3.2: one `nvstx-<instance without dashes>` account per provider).
    pub(crate) account: &'static str,
    /// The one family the agent expects of it: `(id, major)`.
    pub(crate) family: (&'static str, u32),
    /// The provider's executable below the state root (`/var/lib/nv-stx`, or a bed's state root). Interim: the
    /// instance stands in for the installation ID until installation records exist; the path is still owed by the
    /// SEAM-19 owner (nv-stx-59's ruling). It is measured through the resolved target of `active`, never the link.
    pub(crate) executable: &'static str,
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
    executable: "installations/cp-023/active/bin/nv-stx-cp-023-admin",
    socket: "providers/cp-023/nvpv.sock",
    exclusive: false,
    thread: "nvstx-cp023-supervisor",
};

/// CP-020's management session (WP-D3-21 slice 3): nv-stx-lb is its data host; the agent connects only to
/// `provider-mgmt/cp-020/mgmt.sock` (SEAM-12 0x0063, SEAM-19 §3.9) and never to `providers/cp-020/nvpv.sock`.
// SEAM-19 INV-DEP-06: the agent measures and handshakes only; no cp-020 code runs in it
pub(crate) const CP020: ProviderSpec = ProviderSpec {
    instance: "cp-020",
    account: "nvstx-cp020",
    family: ("nv-stx.mgmt-handler.v1", 1),
    executable: "installations/cp-020/active/bin/nv-stx-cp-020-rack-telemetry",
    socket: "provider-mgmt/cp-020/mgmt.sock",
    exclusive: true,
    thread: "nvstx-cp020-supervisor",
};

/// Every instance the agent can supervise, in `[providers]`'s closed-list order (SEAM-19 `HOSTABLE_PROVIDERS`).
pub(crate) const HOSTED: [&ProviderSpec; 2] = [&CP023, &CP020];

/// CP-023's family (the slice 1 name, kept for its tests).
#[cfg(test)]
pub(crate) const FAMILY: (&str, u32) = CP023.family;

/// CP-023's executable below the state root (the slice 1 name, kept for its tests).
#[cfg(test)]
pub(crate) const CP023_EXECUTABLE: &str = CP023.executable;

/// The production state root.
pub(crate) const PRODUCTION_STATE_ROOT: &str = "/var/lib/nv-stx";

/// CP-023's `nvpv/1` socket below the runtime directory (the slice 1 name, kept for its tests).
#[cfg(test)]
pub(crate) const SOCKET: &str = CP023.socket;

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

/// What the supervisor dials, measures and expects.
#[derive(Clone, Debug)]
pub(crate) struct SupervisorConfig {
    pub(crate) spec: &'static ProviderSpec,
    pub(crate) socket: PathBuf,
    pub(crate) executable: PathBuf,
    pub(crate) uid: ProviderUid,
    pub(crate) backoff: Backoff,
}

impl SupervisorConfig {
    /// A card: the instance's socket below `/run/nv-stx` (CP-023 `providers/cp-023/nvpv.sock`, CP-020
    /// `provider-mgmt/cp-020/mgmt.sock`), the executable below `/var/lib/nv-stx`, and the instance's account from
    /// `/etc/passwd`.
    pub(crate) fn production(runtime_dir: &Path, spec: &'static ProviderSpec) -> Self {
        Self {
            spec,
            socket: runtime_dir.join(spec.socket),
            executable: Path::new(PRODUCTION_STATE_ROOT).join(spec.executable),
            uid: ProviderUid::Account(PathBuf::from(PASSWD)),
            backoff: Backoff::PRODUCTION,
        }
    }

    /// A bed: the instance's socket below `<state>/run`, `<state>/installations/…`, and an injected uid.
    #[cfg(any(test, feature = "bed-probe-root"))]
    pub(crate) fn bed(state_root: &Path, uid: u32, spec: &'static ProviderSpec) -> Self {
        Self {
            spec,
            socket: state_root.join("run").join(spec.socket),
            executable: state_root.join(spec.executable),
            uid: ProviderUid::Fixed(uid),
            backoff: Backoff::PRODUCTION,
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
/// for its spec. Returns every instance's status, in [`HOSTED`] order (CP-023, CP-020), and the running supervisors.
pub(crate) fn start_hosted(
    hosts: impl Fn(&str) -> bool,
    cfg: impl Fn(&'static ProviderSpec) -> SupervisorConfig,
) -> ([ProviderStatus; 2], Vec<Supervisor>) {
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
            Ok((session, watch, digest)) => {
                control.set_live(watch.try_clone().ok());
                if control.stopped() {
                    let _ = session.shutdown(Duration::from_secs(1));
                    break;
                }
                status.set(ProviderState::Running);
                delay = cfg.backoff.initial;
                tracing::info!(provider = instance, admitted_digest = %hex(&digest), "nvpv/1 session up");
                let why = liveness(watch);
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

/// Measure, resolve the account, connect and run the handshake. Nothing is dialled unless the executable measures
/// and the account resolves.
fn open(cfg: &SupervisorConfig) -> Result<(HostSession, UnixStream, [u8; 32]), String> {
    let spec = cfg.spec;
    let digest = measure(&cfg.executable)?;
    let uid = provider_uid(&cfg.uid, spec.account)?;
    // SEAM-16 INV-EXT-80: dialled with SO_PASSCRED, so the handshake reads the account from the HELLO's credentials
    let stream = HostSession::dial(&cfg.socket).map_err(|e| format!("{e:?}"))?;
    let watch = stream
        .try_clone_stream()
        .map_err(|e| format!("socket clone failed: {}", e.kind()))?;
    // SEAM-16 INV-EXT-42: the session is admitted only for the measured release, the expected family and account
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

/// SHA-256 of the regular file `executable` resolves to. The `active` link is resolved first, then the resolved
/// path is opened without following a link and checked to be a regular file: the link alone is never trusted.
pub(crate) fn measure(executable: &Path) -> Result<[u8; 32], String> {
    let what = |e: std::io::Error| {
        format!(
            "executable {} unavailable: {}",
            executable.display(),
            e.kind()
        )
    };
    let real = std::fs::canonicalize(executable).map_err(what)?;
    let fd = rustix::fs::open(
        real.as_path(),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| what(e.into()))?;
    let mut f = File::from(fd);
    if !f.metadata().map_err(what)?.is_file() {
        return Err(format!(
            "executable {} is not a regular file",
            real.display()
        ));
    }
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(what)?;
        if n == 0 {
            break;
        }
        ctx.update(buf.get(..n).unwrap_or_default());
    }
    let digest: [u8; 32] = ctx
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| "the executable's digest is not 32 bytes".to_owned())?;
    // SEAM-16 INV-EXT-42: a zero digest names no admitted release; impossible from a measurement, refused anyway
    if digest == [0u8; 32] {
        return Err("the executable measured to an all-zero digest".to_owned());
    }
    Ok(digest)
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
