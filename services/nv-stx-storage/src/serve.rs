//! Storage's start, local listeners and stop (D36 D9-1a §9; the operator's directive of 3 November 2026 22:1x, "make
//! the storage binary and lb READY top priority", and the XO's rulings D1-D3).
//!
//! `READY=1` means local startup only (SEAM-19 §3.5 L547; INV-DEP-31 keeps management and data readiness apart): the
//! configuration is valid, every configured mount is a real directory (an existing `nv-stx/` pool root too), and both
//! local listeners are bound and listening. Storage start writes nothing to a pool (SEAM-19 §3.12, 0.39): a pool root
//! is created only by adoption. No metadata connection is made, except (Q8) in a `bed-config-source` build whose config
//! names `[metadata] bed_source`: there [`crate::meta_host::build`] connects CP-019 to PD before READY, so storage can
//! answer C2 META, and after READY (D9 E2b) the pools are opened through SEAM-04 `PoolLifecycle::open` on a read
//! runtime and the GET engine is hosted over the one open pool (`crate::pools`; [`serve_until_stop`]).
//!
//! `rpc.sock` (SEAM-12 0x0021) is opened through the shared SEQPACKET helper (`nv_stx_transport::local_ipc::seqpacket`,
//! D9-1b). In a `bed-file-identity` build its connections go to the nvrpc/1 acceptor ([`crate::acceptor`]), after storage
//! verified its own bed identity before READY. S1.23 P3b: a product build with `[identity.store]` runs the same acceptor
//! on its product identity after [`product_prestart`] (identity, lb account, META host) passed; a product build
//! without one has no identity, so an accepted connection is closed at once with no bytes: fail closed, never a fake
//! `HELLO_ACK` (XO D2).
//!
//! D9 EXEC E2a: before the runtime is built, [`run`] installs `nv_stx_runtime::Policy::Service`, so a panic inside a
//! fail-stop scope (an engine's publish, [`crate::engines::fail_stop_opener`]) aborts the process and any other panic
//! is contained. The role's data readiness (SEAM-19 §3.11 `DataReady`, kept apart from `READY=1`) comes from
//! [`crate::engines::spawn_readiness_bridge`]; until the supervisor channel exists (WP-M0-08 task 5) it stays in this
//! process: a log line on each change and the `STATUS=` text, display only.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use nv_stx_runtime::notify::{Notifier, spawn_watchdog, watchdog_interval};
use nv_stx_runtime::service::{ShutdownSignals, SignalEvent};
use nv_stx_transport::local_ipc::seqpacket::SeqpacketListener;
use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use crate::config::{
    LocalKind, POOL_SUBTREE, STORAGE_PAYLOAD_KIND, STORAGE_RPC_KIND, StorageConfig,
};
use crate::engines::{self, OpenDriver};
use nv_stx_config::readiness::DataReady;

/// Why the start fails, and the SEAM-19 L553 exit code it maps to.
#[derive(Debug)]
pub(crate) enum StartError {
    /// The environment the configuration names is wrong (a pool root missing or a symlink): exit 78, never restarted.
    Config(String),
    /// A start step failed and a restart would not fix it (a live socket at the path, a bind failure): exit 70.
    Internal(String),
    /// A condition a restart can clear (the kernel clock not yet synchronised at a product start): exit 75.
    Temporary(String),
    /// WP-D3-17 L2: a non-`dev-*` domain and no agent-served decision (the provisioned file is never a production
    /// source): exit 75, the readiness reason [`ADMISSION_MISSING_REASON`] in `STATUS=`; a restart may find the agent.
    AdmissionMissing(String),
}

/// WP-D3-17 L2: the readiness reason a start refused for want of an agent-served decision names.
pub(crate) const ADMISSION_MISSING_REASON: &str = "service_admission_storage_missing";

impl StartError {
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            StartError::Config(_) => 78,
            StartError::Internal(_) => 70,
            StartError::Temporary(_) | StartError::AdmissionMissing(_) => {
                nv_stx_runtime::exit::TEMPORARY
            }
        }
    }
}

impl core::fmt::Display for StartError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StartError::Config(s)
            | StartError::Internal(s)
            | StartError::Temporary(s)
            | StartError::AdmissionMissing(s) => f.write_str(s),
        }
    }
}

/// S4.2 (h) review M1 option (b): the start-time pass over the switched-off built-in index definitions is refused
/// (the node does not start) past this long; so is the bed's metering consumer registration.
#[cfg(feature = "bed-config-source")]
const INDEX_START_TIMEOUT: Duration = Duration::from_secs(30);

/// WP-D3-02 task 2 (the BED start only): CP-023's mandatory `cp023.metering` consumer (metering.evidence only) in every
/// partition of `namespaces`, before anything is served, so their evidence is retained for CP-023; a stored
/// registration is kept. A failure or a timeout refuses the start (fail closed). A product start registers through
/// [`register_assigned_at_start`] instead (the scoped purpose-49 grant; SEAM-03 owner nv-stx5's ruling on #3148).
#[cfg(feature = "bed-config-source")]
pub(crate) async fn register_metering_consumer_at_start<
    S: crate::exec::metering_consumer::StartRegister,
>(
    store: &S,
    namespaces: &[nv_stx_types::NamespaceScope],
) -> Result<(), StartError> {
    let updated_ns = nv_stx_kernel_clock::read()
        .ok()
        .and_then(|r| i64::try_from(r.realtime_ns).ok())
        .unwrap_or(0);
    let pass = crate::exec::metering_consumer::register_at_start(store, namespaces, updated_ns);
    match tokio::time::timeout(INDEX_START_TIMEOUT, pass).await {
        Ok(Ok(registered)) => {
            tracing::info!(
                registered,
                namespaces = namespaces.len(),
                consumer = crate::exec::metering_consumer::CONSUMER,
                "storage: the metering outbox consumer is registered"
            );
            Ok(())
        }
        Ok(Err(e)) => {
            tracing::error!(
                code = %e.code(),
                consumer = crate::exec::metering_consumer::CONSUMER,
                "storage: the metering outbox consumer could not be registered; not starting"
            );
            Err(StartError::Internal(format!(
                "metering consumer: not registered ({})",
                e.code()
            )))
        }
        Err(_) => {
            tracing::error!(
                timeout_s = INDEX_START_TIMEOUT.as_secs(),
                consumer = crate::exec::metering_consumer::CONSUMER,
                "storage: the metering outbox consumer was not registered in time; not starting"
            );
            Err(StartError::Internal(format!(
                "metering consumer: not registered within {} s",
                INDEX_START_TIMEOUT.as_secs()
            )))
        }
    }
}

fn internal(what: &str, e: impl core::fmt::Display) -> StartError {
    StartError::Internal(format!("{what}: {e}"))
}

/// The SEAM-12 §3.2 profile `storage.rpc` is planned under: the bed's development profile, `Production` in a product
/// build (as nv-stx-lb plans `lb.s3`).
#[cfg(feature = "bed-file-identity")]
const NET_PROFILE: nv_stx_net::plane::NetProfile =
    nv_stx_net::plane::NetProfile::SingleNodeDevelopment;
#[cfg(not(feature = "bed-file-identity"))]
const NET_PROFILE: nv_stx_net::plane::NetProfile = nv_stx_net::plane::NetProfile::Production;

/// The nvrpc/1 acceptor on `rpc.sock` and (S5.6-3a, when `[net]` configures it) the TCP `storage.rpc` listener beside
/// it, sharing `ctx` and its session slots. `tcp`: the listener and whether the compat profile is declared.
fn spawn_acceptors(
    listener: Arc<SeqpacketListener>,
    ctx: Arc<crate::acceptor::ProcessCtx>,
    tcp: Option<(&crate::config::RpcTcp, bool)>,
) -> Result<Box<dyn std::any::Any + Send>, StartError> {
    let tcp = match tcp {
        None => None,
        Some((rpc, declared)) => Some(
            crate::acceptor::tcp::start(rpc, declared, NET_PROFILE, &ctx)
                .map_err(|e| StartError::Config(format!("storage.rpc: {e}")))?,
        ),
    };
    let unix = crate::acceptor::Acceptor::spawn(listener, ctx)
        .map_err(|e| internal("nvrpc/1 acceptor", e))?;
    Ok(Box::new((unix, tcp)) as Box<dyn std::any::Any + Send>)
}

/// Step 5: every configured mount exists as a real directory, and an existing `nv-stx/` pool root is a real directory.
/// Nothing is written (SEAM-19 §3.12, 0.39): a pool root is created only by adoption (SEAM-04 OD-PF-06; on the bed,
/// its init tool), and a missing one is not a start refusal, only a pool that does not open (`PoolsNotOpen`).
pub(crate) fn prepare_pools(cfg: &StorageConfig) -> Result<(), StartError> {
    for pool in &cfg.pools {
        // SEAM-04 INV-PF-10: writes resolve beneath a verified pool root; a missing or symlinked root refuses the start
        let md = std::fs::symlink_metadata(pool).map_err(|e| {
            StartError::Config(format!("pool {} cannot be read: {e}", pool.display()))
        })?;
        if !md.file_type().is_dir() {
            return Err(StartError::Config(format!(
                "pool {} is not a directory (a symlink is refused)",
                pool.display()
            )));
        }
        let sub = pool.join(POOL_SUBTREE);
        match std::fs::symlink_metadata(&sub) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                return Err(StartError::Config(format!(
                    "{} is not a directory (a symlink is refused)",
                    sub.display()
                )));
            }
            // SEAM-04 INV-PF-10: nothing is written before a pool's §3.4 verification; on a missing device this
            // directory would land on the parent filesystem, so storage start never creates it
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                tracing::info!(
                    pool = ?sub,
                    "storage: the pool root does not exist and is not created at start; that pool does not open"
                );
            }
            Err(e) => {
                return Err(StartError::Config(format!(
                    "{} cannot be read: {e}",
                    sub.display()
                )));
            }
        }
    }
    Ok(())
}

/// The identity of a bound socket file (so the stop unlinks only its own file).
pub(crate) struct SocketFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

/// A bound local stream listener (`payload.sock`) and its socket file.
pub(crate) struct LocalListener {
    fd: Arc<OwnedFd>,
    file: SocketFile,
}

/// One accept thread per listener that closes what it accepts. tokio's `AsyncFd::new` is deprecated as unsound and its
/// replacement is `unsafe`, which this crate forbids; a thread that polls with a 200 ms timeout and checks `stop` is
/// safe and bounded.
struct CloseAcceptor {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CloseAcceptor {
    fn spawn<F: AsFd + Send + Sync + 'static>(
        which: &'static str,
        fd: Arc<F>,
    ) -> Result<Self, StartError> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name(format!("storage-{which}-accept"))
            .spawn(move || accept_loop(which, &*fd, &flag))
            .map_err(|e| internal("accept thread", e))?;
        Ok(CloseAcceptor {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for CloseAcceptor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Accepts each connection and closes it at once with no bytes (XO D2: never a fake `HELLO_ACK`, never a frame read).
fn accept_loop<F: AsFd>(which: &str, fd: &F, stop: &AtomicBool) {
    use rustix::event::{PollFd, PollFlags, Timespec};
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 200_000_000,
    };
    while !stop.load(Ordering::Relaxed) {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        match rustix::event::poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(socket = which, error = %e, "poll failed");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        }
        match rustix::net::accept_with(fd, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK) {
            Ok(conn) => {
                drop(conn);
                tracing::debug!(
                    socket = which,
                    "connection closed: no acceptor in this build (D9-1a)"
                );
            }
            Err(Errno::AGAIN | Errno::INTR | Errno::CONNABORTED) => {}
            Err(e) => {
                // back off rather than spin on a persistent accept error (EMFILE)
                tracing::warn!(socket = which, error = %e, "accept failed");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

impl SocketFile {
    fn of(path: &Path) -> Result<Self, StartError> {
        let md = std::fs::symlink_metadata(path).map_err(|e| internal("socket file", e))?;
        Ok(SocketFile {
            path: path.to_path_buf(),
            dev: md.dev(),
            ino: md.ino(),
        })
    }

    /// Removes the socket file, but only if it is still the one this listener bound.
    fn unlink(&self) {
        if let Ok(md) = std::fs::symlink_metadata(&self.path)
            && md.dev() == self.dev
            && md.ino() == self.ino
            && let Err(e) = std::fs::remove_file(&self.path)
        {
            tracing::warn!(path = %self.path.display(), error = %e, "socket file not removed at stop");
        }
    }
}

fn socket_type(kind: LocalKind) -> SocketType {
    match kind {
        LocalKind::Seqpacket => SocketType::SEQPACKET,
        LocalKind::Stream => SocketType::STREAM,
    }
}

/// Whether something accepts on `path` with this socket type: `Ok(false)` only for `ECONNREFUSED` (a stale file).
fn live(path: &Path, kind: LocalKind) -> Result<bool, StartError> {
    let probe = rustix::net::socket_with(
        AddressFamily::UNIX,
        socket_type(kind),
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| internal("probe socket", e))?;
    let addr = SocketAddrUnix::new(path).map_err(|e| internal("probe path", e))?;
    match rustix::net::connect(&probe, &addr) {
        Ok(()) => Ok(true),
        Err(Errno::CONNREFUSED) => Ok(false),
        Err(e) => Err(internal(
            &format!("{} is in use or unreachable", path.display()),
            e,
        )),
    }
}

/// Step 6, one listener: `AF_UNIX` of `kind` at `path`, mode 0660, `CLOEXEC`, listening.
///
/// SEAM-12 INV-NET-05: a listening socket is a §3.3 registry row (0x0021/0x0022, held to the seam document by the
/// config tests). Interim per the XO's ruling D3 (3 November 2026): it is created here because the P4b `Binder` does
/// not exist yet; it moves into the `Binder` when P4b lands.
pub(crate) fn bind_local(path: &Path, kind: LocalKind) -> Result<LocalListener, StartError> {
    // SEAM-12 INV-NET-05: the 0x0021/0x0022 rows only; interim service-local bind until P4b's Binder (XO D3)
    clear_stale(path, kind)?;
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        socket_type(kind),
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|e| internal("socket", e))?;
    let addr = SocketAddrUnix::new(path).map_err(|e| internal("socket path", e))?;
    rustix::net::bind(&fd, &addr).map_err(|e| internal(&format!("bind {}", path.display()), e))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| internal("socket mode", e))?;
    rustix::net::listen(&fd, 128).map_err(|e| internal("listen", e))?;
    Ok(LocalListener {
        fd: Arc::new(fd),
        file: SocketFile::of(path)?,
    })
}

/// Step 6, `rpc.sock` (0x0021): the shared SEQPACKET helper (#569) binds it, mode 0660, `CLOEXEC`, listening, after
/// D9-1a's stale-socket judgement (the helper refuses an existing path and never removes one). Non-blocking, so its
/// accept thread can watch the stop flag.
pub(crate) fn bind_rpc(path: &Path) -> Result<(Arc<SeqpacketListener>, SocketFile), StartError> {
    // SEAM-12 INV-NET-05: the 0x0021 row only; interim service-local bind until P4b's Binder (XO D3)
    clear_stale(path, STORAGE_RPC_KIND)?;
    let l = SeqpacketListener::bind(path, 0o660)
        .map_err(|e| internal(&format!("bind {}", path.display()), e))?;
    rustix::io::ioctl_fionbio(l.as_fd(), true).map_err(|e| internal("rpc.sock non-blocking", e))?;
    Ok((Arc::new(l), SocketFile::of(path)?))
}

/// D9-1a's stale-socket judgement: an absent path is fine; a socket nothing accepts on is removed; a live socket or a
/// non-socket refuses the start (never stolen).
fn clear_stale(path: &Path, kind: LocalKind) -> Result<(), StartError> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Ok(md) if md.file_type().is_socket() => {
            // a stale socket is removed only when nothing accepts on it; a live one is never stolen
            if live(path, kind)? {
                return Err(StartError::Internal(format!(
                    "{} is bound by another live process",
                    path.display()
                )));
            }
            std::fs::remove_file(path).map_err(|e| internal("stale socket", e))?;
        }
        Ok(_) => {
            return Err(StartError::Internal(format!(
                "{} exists and is not a socket",
                path.display()
            )));
        }
        Err(e) => return Err(internal(&format!("{}", path.display()), e)),
    }
    Ok(())
}

/// `<runtime_dir>/storage/`: created 0750 only when absent (the bed); an existing one is never chmodded or chowned,
/// and a symlink is refused. Then an exclusive `flock` on `.lock` inside it, held for the life of the process, so two
/// starts cannot race between the liveness probe, the unlink and the bind.
fn storage_runtime_dir(cfg: &StorageConfig) -> Result<OwnedFd, StartError> {
    let dir = cfg
        .rpc_socket()
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| StartError::Internal("socket path has no directory".into()))?;
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            return Err(StartError::Internal(format!(
                "{} is not a directory (a symlink is refused)",
                dir.display()
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(&dir)
                .map_err(|e| internal(&format!("create {}", dir.display()), e))?;
        }
        Err(e) => return Err(internal(&format!("{}", dir.display()), e)),
    }
    let lock = rustix::fs::open(
        dir.join(".lock"),
        OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| internal("runtime lock", e))?;
    rustix::fs::flock(lock.as_fd(), FlockOperation::NonBlockingLockExclusive).map_err(|_| {
        StartError::Internal(format!(
            "another nv-stx-storage holds {}",
            dir.join(".lock").display()
        ))
    })?;
    Ok(lock)
}

/// The most worker threads of the main runtime: 8, the lab BlueField-3's core count under its `nr_cpus=8` limit (a
/// B3220 has 16). Interim, until a ResourcePreset carries storage's CPU share (SEAM-19 §3.8), as the agent's interim
/// worker count is.
const MAX_RT_WORKERS: std::num::NonZeroUsize = std::num::NonZeroUsize::MIN.saturating_add(7);

/// The main runtime's worker threads for a host with `cores` (none when unknown): one per core, at most
/// [`MAX_RT_WORKERS`]. D37 MinIO follow-up item 7: on a 64-core host tokio's default of one worker per core ran 111
/// storage threads for the work 8 workers carry (b1 A/B: throughput and CPU per GET within noise, 55 threads).
fn rt_workers(cores: Option<std::num::NonZeroUsize>) -> std::num::NonZeroUsize {
    cores.map_or(MAX_RT_WORKERS, |c| c.min(MAX_RT_WORKERS))
}

/// Runs storage after its configuration is valid: steps 4-9 of plan §9 D1. Returns the exit code.
pub(crate) fn run(cfg: &StorageConfig) -> u8 {
    // SEAM-01 OD-WS-07: (§3.12) the service policy, before any thread: a panic inside a fail-stop scope (a publication,
    // a stage holding registered memory; `crate::engines`) aborts the process, any other panic is contained
    if let Err(e) = nv_stx_runtime::install_panic_policy(nv_stx_runtime::Policy::Service) {
        tracing::error!(err.code = "ERR_INTERNAL", error = %e, "panic policy");
        return 70;
    }
    let workers = rt_workers(std::thread::available_parallelism().ok());
    let rt = match nv_stx_runtime::service::build_runtime(
        &nv_stx_runtime::service::RuntimeSpec::new("storage").with_worker_threads(workers),
    ) {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "runtime");
            return 70;
        }
    };
    // D9 E2b: the runtime reserved for the read path (object-io's `GetEngine::start` precondition), built only where a
    // GET engine can be hosted: a bed-config-source build whose config names `bed_source`, or (P3b-2 S5) a product
    // start whose `identity.store` names a meta-plane credential (its exec server's GETs)
    #[cfg(feature = "data-path")]
    let read_rt = if read_runtime_wanted(cfg) {
        match nv_stx_runtime::service::build_runtime(
            &nv_stx_runtime::service::RuntimeSpec::new("storage-read")
                .with_worker_threads(crate::pools::READ_WORKERS),
        ) {
            Ok(rt) => Some(rt),
            Err(e) => {
                tracing::error!(error = %e, "read runtime");
                return 70;
            }
        }
    } else {
        None
    };
    #[cfg(feature = "data-path")]
    let read = read_rt.as_ref().map(|r| r.handle().clone());
    #[cfg(not(feature = "data-path"))]
    let read: Option<tokio::runtime::Handle> = None;
    let code = rt.block_on(async {
        // boxed: clippy::large_futures measured this future at 16 KiB on the S4.21 branch, and first_tenant's realm
        // start grows it further (train-20261114T234830Z); the start future holds every scope the metadata paths build
        match Box::pin(start_and_serve(cfg, read)).await {
            Ok(()) => 0,
            Err(e) => {
                // SEAM-19 INV-DEP-30: a refused start never sent READY=1; 78 is never restarted (70 follows the unit)
                tracing::error!(error = %e, "start refused");
                eprintln_reason(&e);
                e.exit_code()
            }
        }
    });
    // outside any async context (a runtime dropped inside one panics); an open pass still blocked in I/O is not waited
    // for past the bound, and the process exit closes what it holds
    #[cfg(feature = "data-path")]
    if let Some(r) = read_rt {
        r.shutdown_timeout(Duration::from_secs(1));
    }
    code
}

/// Whether this start hosts a GET engine, so needs the read runtime: a bed source (bed) or a product META credential
/// (P3b-2 S5: the product exec server is built only beside the product META host).
#[cfg(feature = "data-path")]
fn read_runtime_wanted(cfg: &StorageConfig) -> bool {
    #[cfg(feature = "bed-config-source")]
    if cfg.bed_source.is_some() {
        return true;
    }
    cfg.identity_store
        .as_ref()
        .is_some_and(|s| s.meta.is_some())
}

/// The launcher prints the stderr tail on a refused start (nv-stx2's T1 contract): the reason is written there as one
/// plain line, beside the `nvstx.log.v1` record of the refusal event that every build's subscriber (`crate::log`)
/// writes.
#[allow(
    clippy::print_stderr,
    reason = "the one plain start-refusal line the launcher reads (its contract), beside the nvstx.log.v1 record"
)]
fn eprintln_reason(e: &StartError) {
    eprintln!("nv-stx-storage: start refused: {e}");
}

/// The product start's first-tenant step (S1.23 P6): `crate::first_tenant::start` on `authority`, the product META
/// host's one shared store, as the instance the own-admission probe `own` answers for at the claim. An admission no
/// longer held at the claim and a latch of another statement (or an expired statement no latch records) are 78; PD
/// unreached or any other store failure is 70.
#[cfg(feature = "first-tenant")]
async fn first_tenant_step<A: nv_stx_metadata::authority::MetadataAuthority>(
    authority: &A,
    own: &crate::acceptor::OwnAdmission,
    checked: &crate::product_start::Checked,
) -> Result<(), StartError> {
    // SEAM-13 INV-ID-01: the probe re-verifies the start's decision at the identity's clock immediately before the claim
    crate::first_tenant::start(authority, &|| own.admitted_now().ok(), checked)
        .await
        .map(|_| ())
        .map_err(|e| {
            tracing::error!(reason = %e, "storage: the first-tenant step refused the start");
            match e {
                // SEAM-19 INV-DEP-30: a decision a restart cannot change is 78, never restarted
                crate::first_tenant::StartRefused::Config(s) => StartError::Config(s),
                crate::first_tenant::StartRefused::Internal(s) => StartError::Internal(s),
            }
        })
}

/// S1.23 P3b: what a product start verified and built before anything is written, in [`product_prestart`]'s order.
#[cfg_attr(
    feature = "bed-file-identity",
    allow(
        dead_code,
        reason = "a bed build refuses identity.store, so it never starts a product acceptor"
    )
)]
pub(crate) struct ProductReady {
    /// Steps 1-6 (`product_start::check`).
    pub(crate) start: crate::product_start::ProductStart,
    /// The `nvstx-lb` account's uid, the one peer uid the acceptor admits.
    pub(crate) lb_uid: u32,
    /// The HELLO_ACK topology labels.
    topology: crate::config::TopologyValues,
    /// The product META host (`None` without a meta-plane credential: META is refused, 8, and bit 15 never offered).
    meta: Option<Arc<dyn crate::acceptor::MetaServe>>,
    /// S4.2 (XO MAJOR, 17 November 2026): the same product META host as `storage.broker.local`'s server (one broker
    /// instance, SEAM-03 INV-MD-21); `None` without one, so no socket is bound and the agent's routes stay 503.
    #[cfg(feature = "provider-cp-019")]
    broker: Option<Arc<dyn crate::broker::BrokerServe>>,
    /// P3b-2 S5: the product exec server, built beside the META host only (`None` without one: EXEC is refused, 8).
    #[cfg(feature = "data-path")]
    exec: Option<ProductExec>,
}

/// P3b-2 S5: a product start's exec server and what its acceptor and pool opening take from it.
#[cfg(feature = "data-path")]
pub(crate) struct ProductExec {
    /// The exec server (the acceptor's EXEC arm, and the pool opening's data sink, whose crash replay it runs).
    host: Arc<crate::exec::serve::ExecHost<crate::exec::source::ProductSource>>,
    /// The one `TikvAuthority` the META host's adapter and the exec server share, which the GET engine reads.
    meta: crate::meta_serve::SharedAuthority,
    /// This storage's instance from the catalog's `holders[]` row for its node (ResolveRead's candidate).
    instance: nv_stx_types::topology::InstanceRef,
    /// (S4.18 T2-1d-3b) The one set of open attempts CP-005's session serves and `POST N/backups` records into, and the
    /// session that handler starts builds on (attached once the session starts).
    #[cfg_attr(feature = "bed-file-identity", allow(dead_code))]
    backups: Arc<crate::recovery_host::runs::BackupRuns>,
    /// S3.4: the binding resolver the exec server consults, kept so step 9 stops its supervisors before the final seal.
    resolver: Arc<crate::exec::resolver::Resolver>,
    /// S3.4 (A): the resolver's plugin-work producer (`None`: nothing is counted), drained at step 9 after the resolver
    /// stops.
    plugin_meters: Option<Arc<nv_stx_extension::broker::meters::PluginMeters>>,
}

/// The product acceptor's context: storage's product `identity` on `path` with `topology`, the META host `meta`,
/// admitting only the lb account's uid `lb_uid`, and (P3b-2 S5) the exec server `exec` as the catalog's holder
/// `instance` (`None`: EXEC is refused, 8).
///
/// # Errors
/// The acceptor's own refusal (instance ID or uid view), 70.
pub(crate) fn product_process_ctx(
    identity: crate::acceptor::Identity,
    path: &Path,
    topology: crate::config::TopologyValues,
    meta: Option<Arc<dyn crate::acceptor::MetaServe>>,
    lb_uid: u32,
    #[cfg(feature = "data-path")] exec: Option<(
        Arc<dyn crate::acceptor::ExecServe>,
        nv_stx_types::topology::InstanceRef,
    )>,
) -> Result<crate::acceptor::ProcessCtx, StartError> {
    let ctx = crate::acceptor::ProcessCtx::new(
        identity,
        path,
        topology,
        meta,
        crate::acceptor::PeerRule::Account { lb: lb_uid },
    )
    .map_err(|e| internal("nvrpc/1 acceptor", e))?;
    // SEAM-08 INV-RPC-24: (D9-4) the exec server answers as the instance the catalog's holders[] row names, so a
    // Dispatch routed to ResolveRead's candidate passes exec check (a)
    #[cfg(feature = "data-path")]
    let ctx = match exec {
        Some((e, instance)) => ctx.with_instance(instance).with_exec(e),
        None => ctx,
    };
    Ok(ctx)
}

#[cfg_attr(
    feature = "bed-file-identity",
    allow(
        dead_code,
        reason = "a bed build refuses identity.store, so it never starts a product acceptor"
    )
)]
impl ProductReady {
    /// Whether the acceptor serves C2 META.
    pub(crate) fn serves_meta(&self) -> bool {
        self.meta.is_some()
    }

    /// Whether the acceptor serves EXEC (P3b-2 S5).
    pub(crate) fn serves_exec(&self) -> bool {
        #[cfg(feature = "data-path")]
        return self.exec.is_some();
        #[cfg(not(feature = "data-path"))]
        false
    }

    /// The SEAM-18 §3.7 "Failure" row: the exec server's S1 audit spool did not open (it has no boot epoch); `false`
    /// without an exec server.
    #[cfg(feature = "data-path")]
    pub(crate) fn audit_spool_unavailable(&self) -> bool {
        self.exec
            .as_ref()
            .is_some_and(|e| e.host.s1_boot().is_none())
    }

    /// S4.32 S6r: the exec server's lost-rows flag (the `protection_rows_lost` advisory); `None` without an exec
    /// server.
    #[cfg(feature = "data-path")]
    pub(crate) fn protection_rows_lost(&self) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        self.exec.as_ref().map(|e| e.host.protection_rows_lost())
    }

    /// The pool opening's host inputs (P3b-2 S5): the shared authority the GET engine reads and the exec server as its
    /// data sink; `None` without an exec server.
    #[cfg(feature = "data-path")]
    pub(crate) fn data_sink(
        &self,
    ) -> Option<(
        crate::meta_serve::SharedAuthority,
        Arc<dyn crate::exec::serve::DataSink>,
    )> {
        self.exec.as_ref().map(|e| {
            (
                e.meta.clone(),
                Arc::clone(&e.host) as Arc<dyn crate::exec::serve::DataSink>,
            )
        })
    }

    /// S3.4: the binding resolver and its plugin-work producer, for step 9's stop and final seal; `None` without an
    /// exec server.
    #[cfg(feature = "data-path")]
    pub(crate) fn plugin_work(
        &self,
    ) -> Option<(
        Arc<crate::exec::resolver::Resolver>,
        Option<Arc<nv_stx_extension::broker::meters::PluginMeters>>,
    )> {
        self.exec
            .as_ref()
            .map(|e| (Arc::clone(&e.resolver), e.plugin_meters.clone()))
    }

    /// The nvrpc/1 acceptor on `listener` (bound at `path`) over the product identity, admitting only the lb account.
    fn into_acceptor(
        self,
        path: &Path,
        listener: Arc<SeqpacketListener>,
        agent: std::path::PathBuf,
        tcp: Option<(&crate::config::RpcTcp, bool)>,
    ) -> Result<Box<dyn std::any::Any + Send>, StartError> {
        let ctx = product_process_ctx(
            self.start.identity,
            path,
            self.topology,
            self.meta,
            self.lb_uid,
            #[cfg(feature = "data-path")]
            self.exec
                .map(|e| (e.host as Arc<dyn crate::acceptor::ExecServe>, e.instance)),
        )?
        // WP-D3-17 L2: the decision refresh polls the agent
        .with_agent(agent);
        spawn_acceptors(listener, Arc::new(ctx), tcp)
    }
}

/// WP-D3-17 L2b (the XO's HIGH 2): a product start's revocation feed over `[identity.feed]` (nv-stx-config's one parser,
/// in the product configuration too), on the product identity: its voters' keys are the verified bundle's feed-sign
/// members, its client leaf storage's product `svc` leaf and key-store key, its time `now_ms` (the synchronised kernel
/// clock's upper bound). Absent, the SEAM-19 key owner's condition (b): 78 outside a `dev-*` trust domain, the advisory
/// `revocation_feed_unconfigured` inside one; the domain is the verified bundle's, never a configuration value.
///
/// # Errors
/// 78 for every refusal ([`product_refused`]).
pub(crate) fn product_feed(
    identity: &mut crate::acceptor::Identity,
    cfg: &StorageConfig,
    now_ms: fn() -> u64,
) -> Result<(), StartError> {
    identity
        .configure_feed(cfg.identity_feed.as_ref(), now_ms)
        .map_err(|e| product_refused(format!("product identity refused: {e}")))
}

/// The 78 of a product start (SEAM-19 INV-DEP-30: never restarted, never READY), logged once.
fn product_refused(e: String) -> StartError {
    tracing::error!(
        rule = "DEP_CONFIG_INVALID",
        reason = %e,
        "the product start was refused; storage is not started"
    );
    StartError::Config(e)
}

/// WP-D3-17 L2: storage's decision at a product start (the XO's condition: a provisioned `admission_result` bypasses
/// the agent's revocation-checked renewal, so it is never a production source). The agent on `agent` is asked first
/// (`agent.svcadmit.local`, with storage's key store); its decision, unverified here, is checked in full by the identity
/// load with the TTL cap. Without one, the provisioned file is used only when the signed bundle's trust domain is
/// `dev-*`; in any other domain the start is refused ([`StartError::AdmissionMissing`], 75, WARN naming
/// [`ADMISSION_MISSING_REASON`]). An unreadable bundle gives `None`, and the identity check refuses it (78).
pub(crate) fn product_served(
    store: &crate::config::IdentityStore,
    agent: Option<&Path>,
) -> Result<Option<Vec<u8>>, StartError> {
    use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore as _};
    let key = crate::acceptor::KEY_NAME;
    let served = agent.and_then(|socket| {
        let keys = FileKeyStore::open(&store.key_store).ok()?;
        let spki = keys.public_key_spki(key).ok()?;
        crate::svcadmit_client::Fetcher::new(socket.to_path_buf(), &spki)?.fetch_at_start(
            &|m| keys.sign(key, m).ok(),
            crate::svcadmit_client::START_WAIT,
        )
    });
    if served.is_some() {
        return Ok(served);
    }
    match bundle_domain(store) {
        // SEAM-13 INV-ID-17: outside a dev-* domain the role's decision comes from the agent only
        Some(td) if !nv_stx_identity::names::is_dev_trust_domain(&td) => {
            tracing::warn!(
                readiness_reason = ADMISSION_MISSING_REASON,
                trust_domain = %td,
                "identity.store: no agent-served decision, and the provisioned admission_result is accepted only in a \
                 dev-* domain; storage is not started (75, restarted)"
            );
            Err(StartError::AdmissionMissing(format!(
                "{ADMISSION_MISSING_REASON}: identity.store.admission_result: no agent-served decision in trust domain \
                 {td} (the provisioned file is accepted only in a dev-* domain)"
            )))
        }
        _ => Ok(None),
    }
}

/// The trust domain of `store`'s signed bundle under its pinned root, or `None` when it does not verify (the identity
/// check then refuses it, 78).
fn bundle_domain(store: &crate::config::IdentityStore) -> Option<String> {
    std::fs::read(&store.trust_bundle).ok().and_then(|b| {
        nv_stx_identity::trust::verify_trust_bundle(&b, &store.root_spki_sha256)
            .ok()
            .map(|v| v.trust_domain().to_owned())
    })
}

/// A product start's refusal (`product_start::check_with`) as its exit: no synchronised clock is 75, a configuration
/// refusal 78 (SEAM-19 INV-DEP-30: never restarted and never looks ready), and a refused agent-served decision that
/// reaches here (the provisioned-file fallback's own check never has one) 75 with the readiness reason.
fn start_refused(e: crate::product_start::Refused) -> StartError {
    match e {
        crate::product_start::Refused::Unsynced(e) => {
            tracing::error!(
                od = "OD-LK-25",
                reason = %e,
                "identity.store: no synchronised clock yet; storage is not started (75, restarted)"
            );
            StartError::Temporary(e)
        }
        crate::product_start::Refused::Config(e) => product_refused(e),
        crate::product_start::Refused::Served(e) => served_missing(None, &e),
    }
}

/// WP-D3-17 L2a review M3: the agent served a decision that product start refused (`Refused::Served`; every other
/// identity input loaded). In a `dev-*` domain the provisioned file is the fallback, as the bed path and the lb take it
/// (its own refusals map as any start's); in any other domain the start is refused 75 (restarted: the agent may serve a
/// usable decision later) with a WARN and the readiness reason [`ADMISSION_MISSING_REASON`], never 78.
fn served_refused(
    store: &crate::config::IdentityStore,
    catalog: Option<&crate::config::CatalogConfig>,
    clock: crate::acceptor::Clock,
    why: &str,
) -> Result<crate::product_start::ProductStart, StartError> {
    match bundle_domain(store) {
        // SEAM-13 INV-ID-56: the provisioned file bypasses the agent's revocation-checked renewal, a dev-* source only
        Some(td) if nv_stx_identity::names::is_dev_trust_domain(&td) => {
            tracing::warn!(
                reason = %why,
                trust_domain = %td,
                "the agent's service decision is refused; the provisioned file is the fallback (dev-* only)"
            );
            crate::product_start::check_with(store, catalog, clock, None).map_err(start_refused)
        }
        td => Err(served_missing(td.as_deref(), why)),
    }
}

/// The 75 of a refused agent-served decision outside a `dev-*` domain: one WARN naming [`ADMISSION_MISSING_REASON`]
/// (the caller sends it in `STATUS=` for [`StartError::AdmissionMissing`]).
fn served_missing(trust_domain: Option<&str>, why: &str) -> StartError {
    tracing::warn!(
        readiness_reason = ADMISSION_MISSING_REASON,
        trust_domain = trust_domain.unwrap_or("unverified"),
        reason = %why,
        "identity.store: the agent's service decision is refused, and the provisioned admission_result is accepted \
         only in a dev-* domain; storage is not started (75, restarted)"
    );
    StartError::AdmissionMissing(format!(
        "{ADMISSION_MISSING_REASON}: the agent-served decision is refused ({why})"
    ))
}

/// S1.23 P3b, a product start's steps before anything is written, in order; each refusal returns before the next step,
/// so a refused start never binds, writes a socket file or reports READY:
/// 1. `product_start::check` at `clock` (an unsynchronised clock is 75; a refused agent-served decision falls back to
///    the provisioned file in a `dev-*` domain and is otherwise 75 ([`served_refused`]); every other refusal 78);
/// 2. `[topology]` present (78): the acceptor's HELLO_ACK carries it;
/// 3. the `nvstx-lb` account's uid through `lb_account` (`/etc/passwd`; a missing, malformed or ambiguous account, or
///    one whose uid is storage's own, is 78);
/// 4. with a meta-plane credential, the product META host (`product_meta::build`: an identity refusal is 78, PD
///    unreachable or of another layout 70), served over the process runtime with its lease keeper; and (P3b-2 S5, a
///    `data-path` build) the product exec server over the same authority and rings, as the instance the catalog's
///    `holders[]` row names for this node (no row is 78, checked before the dial), with option (A) one-sync on unless
///    `object_meta_one_sync = false` (P3b-2 S6), its two-sync fallbacks read from the catalog and the authority;
/// 5. (S1.23 P6, `first-tenant`) between the META build and the exec server, a configured bootstrap statement claims or
///    resumes the first-tenant latch on the META host's one shared store ([`first_tenant_step`]: 78 for a decision a
///    restart cannot change, 70 otherwise); a statement without a meta-plane credential is 78.
pub(crate) async fn product_prestart(
    cfg: &StorageConfig,
    store: &crate::config::IdentityStore,
    clock: crate::acceptor::Clock,
    lb_account: fn(&str) -> Result<u32, nv_stx_net::proc_ids::AccountRefusal>,
    time_status: &Arc<crate::time_status::TimeStatus>,
    agent: Option<&Path>,
    plugin_meters: Option<Arc<nv_stx_extension::broker::meters::PluginMeters>>,
) -> Result<ProductReady, StartError> {
    // S3.4: only the binding resolver counts on it, and only a data-path build has one
    #[cfg(not(feature = "data-path"))]
    let _ = plugin_meters;
    // WP-D3-17 L2 (step 0): storage's decision from the agent, or the provisioned file in a dev-* domain only
    let served = product_served(store, agent)?;
    let start = match crate::product_start::check_with(
        store,
        cfg.catalog.as_ref(),
        clock,
        served.as_deref(),
    ) {
        // L2a review M3: a refused agent-served decision is never 78
        Err(crate::product_start::Refused::Served(why)) => {
            served_refused(store, cfg.catalog.as_ref(), clock, &why)?
        }
        r => r.map_err(start_refused)?,
    };
    tracing::info!(
        rings = start.rings.len(),
        bootstrap = start.bootstrap.is_some(),
        clock = "kernel-synced",
        "storage: product identity, secret rings and bootstrap statement verified at start (P9)"
    );
    #[cfg(feature = "bed-file-identity")]
    let topology = cfg.topology.clone();
    #[cfg(not(feature = "bed-file-identity"))]
    let Some(topology) = cfg.topology.clone() else {
        return Err(product_refused(
            "topology: required with identity.store (the nvrpc/1 HELLO_ACK carries it)".into(),
        ));
    };
    // SEAM-09 OD-TR-05: distinct service uids; the lb account is read once, fail closed, and is never storage's own
    let own = nv_stx_net::proc_ids::current().map_err(|_| {
        product_refused("uid view: /proc/self/status or overflowuid unreadable".into())
    })?;
    let lb_uid = lb_account(crate::acceptor::LB_ACCOUNT)
        .map_err(|e| product_refused(format!("account {}: {e}", crate::acceptor::LB_ACCOUNT)))?;
    if lb_uid == own.euid {
        return Err(product_refused(format!(
            "account {}: its uid is storage's own (lb and storage run as distinct accounts)",
            crate::acceptor::LB_ACCOUNT
        )));
    }
    // WP-D3-17 L2b (the XO's HIGH 2; the SEAM-19 key owner's condition (b)): the revocation feed starts before the own
    // admission probe, the META host and the acceptor, so each reads it; no `[identity.feed]` is 78 outside a dev-*
    // trust domain (the verified bundle's), and the advisory revocation_feed_unconfigured inside one
    let mut start = start;
    product_feed(&mut start.identity, cfg, crate::product_start::synced_ms)?;
    #[cfg(feature = "data-path")]
    let mut exec = None;
    #[cfg(feature = "provider-cp-019")]
    let mut broker: Option<Arc<dyn crate::broker::BrokerServe>> = None;
    #[cfg(feature = "provider-cp-019")]
    let meta = match &start.meta {
        None => {
            // S1.23 P6: a configured statement is claimed through the META host's store, so it needs one (78)
            #[cfg(feature = "first-tenant")]
            if start.bootstrap.is_some() {
                return Err(product_refused(
                    "identity.store.bootstrap_statement: the first-tenant latch is written through the product META \
                     host, and identity.store names no meta-plane credential"
                        .into(),
                ));
            }
            tracing::warn!(
                "identity.store names no meta-plane credential: no product META host (C2 META is refused) and no exec \
                 server (EXEC is refused)"
            );
            None
        }
        Some(id) => {
            // P3b-2 S3/S5: the rings P9 installed move into one shared delivery, the META host's ports and the exec
            // server's source (held once); a ring the ports refuse is 78, before the dial
            let rings = Arc::new(
                crate::product_rings::ProductRings::from_installed(std::mem::take(
                    &mut start.rings,
                ))
                .map_err(|e| product_refused(format!("META host refused: {e}")))?,
            );
            // P3b-2 S5: the exec server's instance and service, both 78 before the dial
            #[cfg(feature = "data-path")]
            let (instance, service, digest) = product_exec_inputs(&start)?;
            // WP-M0-20 task 4c: with `[kms]`, storage's key provider over the colocated data-KMS (78 only for its own
            // inputs, never the KMS's state). No namespace list is read here, so no start probe: the first namespace
            // used opens its session
            #[cfg(feature = "data-path")]
            let keys = match &cfg.kms {
                None => nv_stx_kms_client::KeyProviderHandle::Absent,
                Some(k) => crate::kms::at_start(k, &start.identity, instance, None)
                    .await
                    .map_err(product_refused)?,
            };
            // S4.15 MV-c (SEAM-03 §3.22): the same key provider is CP-019's metadata-value working-key source; with no
            // `[kms]` none is wired, so an unselected namespace is unchanged and a sealed one is refused
            #[cfg(feature = "data-path")]
            let value_keys: Option<crate::product_meta::ValueKeys> = match &keys {
                nv_stx_kms_client::KeyProviderHandle::Absent => None,
                k => Some((
                    Arc::new(k.clone()),
                    Arc::new(crate::time_sampler::BoottimeClock),
                )),
            };
            #[cfg(not(feature = "data-path"))]
            let value_keys = None;
            let adapter = crate::product_meta::build(
                cfg,
                id,
                start.catalog.clone(),
                Arc::clone(&rings),
                value_keys,
            )
            .await
            .map_err(|e| match e {
                crate::product_meta::ProductRefused::Config(s) => {
                    product_refused(format!("META host refused: {s}"))
                }
                crate::product_meta::ProductRefused::Internal(s) => {
                    tracing::error!(reason = %s, "product META host: no metadata connection");
                    StartError::Internal(format!("META host: {s}"))
                }
            })?;
            // one own-admission probe for the first-tenant claim and the exec server's crash replay
            #[cfg(any(feature = "first-tenant", feature = "data-path"))]
            let own = Arc::new(start.identity.own_admission());
            // S1.23 P6: a configured statement claims or resumes the first tenant on this host's one shared store,
            // after the META build and the holders-row check, before the exec server, the acceptor and READY; a
            // refusal never reports READY
            #[cfg(feature = "first-tenant")]
            if let Some(checked) = &start.bootstrap {
                first_tenant_step(adapter.ports().store.authority(), &own, checked).await?;
            }
            // SEAM-03 INV-MD-21: (§3.14) one TikvAuthority, so one broker instance and one MVCC lease, kept by the
            // META host's keeper alone (`product_meta::serve`), which also runs the GC coordinator (S6.29-P2); the
            // exec server starts neither
            #[cfg(feature = "data-path")]
            let authority = adapter.ports().store.clone();
            // S4.20 P1b-2a (the XO's ruling; SEAM-03 owner nv-stx5's R1-R2; SEAM-19 owner nv-stx's conditions (1)-(5)):
            // CP-023's pinned outbox consumer in every namespace the signed catalog assigns this node, under one
            // deadline, before the META host or the supervisor endpoint serves anything and before READY; a refusal
            // refuses the start, no assignment registers nothing. The namespaces registered are the 0x0101 operations'
            // served set. S4.19: only with `[billing] metering_enabled` on (absent: on since S4.20's intake); off, no
            // consumer is registered and none is served. This is the product start's only registration: the raw
            // CP-019 pass over every catalog namespace is bed-only again (SEAM-03 owner nv-stx5's ruling on #3148)
            #[cfg(feature = "data-path")]
            let served = if cfg.metering_enabled {
                product_register_consumer(&authority, &start, &own, service).await?
            } else {
                crate::scc_metadata::consumer_register::ServedSet::none(
                    crate::exec::metering_consumer::CONSUMER,
                )
            };
            let host = crate::product_meta::serve(adapter, cfg, tokio::runtime::Handle::current());
            #[cfg(feature = "data-path")]
            {
                // KMS 2e (ii-a1): the SCC metadata endpoint starts once the exec server has opened the S1 spool,
                // whose boot its T1 events name (ii-a2)
                let scc_own = Arc::clone(&own);
                // S3.6 slice 2: the SCC tenant user create seals with the same delivery, and only while it holds an
                // Active member (none: every create is refused before anything is minted)
                let scc_sealer: Option<Arc<dyn nv_stx_auth::s3cred::SecretSealer>> =
                    rings.seal.has_active().then(|| {
                        Arc::new(crate::product_rings::SharedRings(Arc::clone(&rings)))
                            as Arc<dyn nv_stx_auth::s3cred::SecretSealer>
                    });
                let e = crate::exec::serve::ExecHost::product(
                    authority.clone(),
                    crate::exec::source::ProductSource::new(start.catalog.clone(), rings),
                    service,
                    // SEAM-13 INV-ID-09: (#1745 M4) the crash replay mints only while storage's own decision verifies
                    // now, on the synchronised kernel clock, re-verified on every call
                    own,
                    digest,
                    tokio::runtime::Handle::current(),
                    start.identity.audit_seal_key(),
                    nv_stx_kernel_clock::read,
                )
                .with_cluster(start.identity.cluster())
                .with_keys(keys.clone())
                // S6.29 q121 (#2545 finding): the PUT size gate `data_direct_min_object_bytes` (absent: the per-arch
                // engine default), through the one helper the bed start calls too; one INFO line names the effective
                // limits
                .with_config_limits(cfg)
                // S6.29 P5 (q150): the writer-lock acquire switch, as on the bed (`namespace_profiles.writer_lock_acquire`,
                // off by default); an acquire also needs the trusted time given below (`with_trusted_time`)
                .with_writer_lock_acquire(cfg.writer_lock_acquire)
                // S6.27: the per-drive writer path and striping, as on the bed (`drive_writers`, on by default)
                .with_drive_writers(cfg.drive_writers)
                // S6.27: the PUT copy-cut, off unless `put_zero_copy = true`
                .with_put_zero_copy(cfg.put_zero_copy)
                // q193 (b): group DELETE transactions, off unless `object_meta_group_delete = true`
                .with_delete_group(cfg.object_meta_group_delete)
                // S6.27 (q116, q118): one malloc_trim(0) per idle period, after 60 s by default; 0 is off
                .with_idle_trim(cfg.idle_trim_after_s)
                // S4.4 slice 2: the scrub at `[scrub] bytes_per_s` (absent or 0: off)
                .with_scrub(cfg.scrub_bytes_per_s)
                // S4.4 task 5b: the rebalance's bytes per reclaimer pass (`[rebalance] bytes_per_pass`; 0: off)
                .with_rebalance(cfg.rebalance_bytes_per_pass)
                // S6.23 L1: T of the release observer (`membership.release_after_ms`, default 10 min), as on the bed
                .with_release_after(cfg.membership_release_after_ms)
                // q163 = B: the unblock timeout (`membership.unblock_after_ms`, default 24 h), as on the bed
                .with_unblock_after(cfg.membership_unblock_after_ms)
                // S4.19: `[billing] metering_enabled` (absent: on), one WARN when on, as on the bed
                .with_metering(crate::exec::route_put::metering_at_start(
                    cfg.metering_enabled,
                ))
                // S4.12: `ec_layout` with the CP-012 coder `[ec_provider]` names, loaded through the provider C ABI
                // only when the key is set; set with no provider, or one the loader refuses, the start is refused
                .with_ec(
                    crate::ec::at_start(cfg.ec_layout, cfg.ec_provider.as_ref())
                        .map_err(StartError::Config)?,
                )
                // S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): `[ec_provider]` without `ec_layout` loads the decoder
                // read/repair-only (writes stay copies); one the loader refuses refuses the start
                .with_ec_read(
                    crate::ec::read_coder_at_start(cfg.ec_layout, cfg.ec_provider.as_ref())
                        .map_err(StartError::Config)?,
                )
                // S4.32 S4e: CP-012 for the cluster layout when it is EC (the gate open and an EC value of
                // protection.default_layout, which the catalog does not carry yet: its default); no start is refused for
                // a missing [ec_provider] while the gate is closed. S4e-3 (SEAM-04 OD-PF-14 (b)): and whenever the node
                // holds EC members ([ec_provider]), reusing the decoder loaded above
                .with_cluster_ec(
                    crate::ec::cluster_layout_is_ec(
                        nv_stx_topology::layout::DefaultLayout::default(),
                        crate::ec::EC_GATE_OPEN,
                    ),
                    cfg.ec_provider.as_ref(),
                )
                .map_err(StartError::Config)?;
                // P3b-2 S6: option (A) one-sync (`object_meta_one_sync`, q76 default ON, as on the bed), crash-safe only
                // with the start-time crash replay above. Its fallbacks come from the signed catalog before anything is
                // served: a bucket versioning that cannot be read sends every PUT to two-sync, and each versioned
                // bucket's PUTs take two-sync (never a refused start). q150 P3-2: the catalog's `holders[]` count no
                // longer does; the ClusterMembership record's ack-capable members decide (the lease thread's join and
                // demotion, `exec::membership::windowless_pass`). No writer-lock fallback: S6.29 P5's acquire (switch on,
                // trusted time) changes a lock only while this node's membership gate is Clear
                // (`exec::serve::writer_lock_peer_gate`), so it never overtakes another member's windowless acks
                let bench =
                    crate::exec::bench_ack::object_meta_gate(None, cfg.object_meta_one_sync);
                // SKEW-STALE-READ (pilot review HIGH-2): one-sync off still joins the membership and gates its reads
                let bench = crate::exec::bench_ack::product_reader_only(bench);
                if let Some(ack) = &bench {
                    // S6.28 L1: group publication, off unless the product key turns it on
                    ack.set_group_publication(cfg.object_meta_group_publication);
                    // q79 slice 3: multi-record one-sync, off unless the product key turns it on
                    ack.set_multi_record(cfg.object_meta_one_sync_multi_record);
                    // q79 C4: chained one-sync, off unless the key turns it on (no v6 replay before C5)
                    ack.set_chained(cfg.object_meta_one_sync_chained);
                    // S6.21 gap 3d': multi-record one-sync for an UploadPart, off unless the key turns it on
                    ack.set_multipart_parts(cfg.object_meta_one_sync_multipart_parts);
                    // S6.21 gap 3e: conditional one-sync, off unless the key turns it on
                    ack.set_conditional(cfg.object_meta_one_sync_conditional);
                }
                // S6.29-P4d (XO ruling 19 Nov): the reader-only BenchAck above is unconditional on product, the
                // superset of P4d's gated one; behind `bench_ack::product_read_gate` the exec start also requires a
                // window (`BenchAck::require_window`), so a multi-holder node's reads wait on the other nodes' rows too
                if let Some(ack) = &bench {
                    crate::exec::bench_ack::catalog_fallback(
                        cfg.object_meta_one_sync,
                        &start.catalog,
                        crate::product_meta::PD_CONNECT_TIMEOUT,
                        |ns| {
                            let a = &authority;
                            async move { a.authority().bucket_versioning(&ns).await }
                        },
                    )
                    .await
                    .apply(ack);
                    // S4.32 S9: the cluster's protection.ack_mode, from the signed catalog (no catalog: two-sync, and
                    // every PUT is two-sync anyway, `catalog_fallback`)
                    if let nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns::Catalog(c) =
                        &start.catalog
                    {
                        ack.set_ack_mode(c.ack_mode());
                    }
                    // SKEW-STALE-READ: a product start keeps no NodeWindow rows: its META reads wait on its membership
                    // gate (Unread until the first record read), set before the META host serves anything
                    let weak = Arc::downgrade(ack);
                    ack.set_windowless(Arc::new(crate::exec::membership::Windowless {
                        gate: crate::exec::membership::PeerGate::unread(),
                        flaggable: cfg.object_meta_one_sync,
                        settled: Arc::new(move || {
                            weak.upgrade().is_some_and(|a| a.windowless_settled())
                        }),
                        // q162 C2: the start's lease setup sets its port (`start_lease`)
                        list: crate::exec::membership::PendingList::default(),
                    }));
                    // the META host's ResolveRead and listing wait for this process's background publications
                    host.set_bench(Arc::clone(ack));
                }
                // SKEW-STALE-READ (P3 slice 1): membership runs on every one-sync product node (it seeds the record or
                // adds itself); only a Removed entry (or a read error retrying cannot change) leaves it off, and then
                // every PUT takes two-sync and the read gate stays shut. S6.23 L1: a transient read failure is retried
                // with backoff until the record answers
                let declared = bench.is_some()
                    && crate::exec::membership::product_membership_on_retrying(
                        || authority.authority().cluster_membership(),
                        service.issuer.node,
                        crate::product_meta::PD_CONNECT_TIMEOUT,
                    )
                    .await;
                if !declared && let Some(ack) = &bench {
                    ack.two_sync_process("the ClusterMembership record names this node Removed");
                }
                let holders = match &start.catalog {
                    nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns::Catalog(c) => {
                        c.holder_nodes()
                    }
                    nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns::None => Vec::new(),
                };
                let e = e
                    .with_bench(bench)
                    .with_product_membership(declared)
                    .with_product_holders(holders);
                // S2.7 3e: the plugin releases installed on this node (the helper's `releases/<hex>/` trees), read by
                // the binding create routes and the binding resolver, which replaces the zero-plugin host here
                // (SEAM-16 INV-EXT-79: a binding is creatable in this build)
                let releases: Arc<dyn crate::releases::ReleaseStore> =
                    Arc::new(crate::releases::ReleaseTree::system());
                // S4.23 task 5 slice 1c: the workers' webhook reach (`[webhook_egress]`, its key and anchor files read
                // now: one that cannot be read stops the start), the slots' units of an earlier run stopped before any
                // launch, and the committed feed delivering each `object.committed` event to its own binding's worker
                let reach = match &cfg.webhook_egress {
                    None => None,
                    Some(h) => Some(
                        crate::exec::resolver::webhook_reach(crate::config::WEBHOOK_EGRESS_KEY, h)
                            .map_err(|e| product_refused(e.to_string()))?,
                    ),
                };
                crate::exec::resolver::stop_slots(crate::exec::resolver::product_slots());
                // S3.4 (XO MAJOR (A); SEAM-25 owner ruling B2 as amended, 19 November 2026): the ONE plugin-work
                // producer of this process counts every binding supervisor's calls: the bed's when it built one,
                // otherwise this node's ExtensionHost producer from the cluster's TelemetryAssignment records, for the
                // verified product identity's node (fail closed: none, nothing counted). Its supervisors are stopped
                // and joined before its final seal (step 9)
                let plugin_meters = match plugin_meters {
                    Some(m) => Some(m),
                    None => match nv_stx_types::id::NodeId::from_bytes(start.identity.node_id()) {
                        Ok(node) => {
                            crate::plugin_metering::product(
                                authority.authority(),
                                &node,
                                Path::new(crate::plugin_metering::PRODUCT_STATE_DIR),
                            )
                            .await
                        }
                        Err(_) => {
                            tracing::warn!(
                                scope = "node",
                                "plugin metering: the product identity names no node; plugin calls are not counted"
                            );
                            None
                        }
                    },
                };
                let resolver = crate::exec::resolver::Resolver::product(
                    Arc::clone(&releases),
                    crate::exec::resolver::SystemdSlots::new(reach),
                    // S3.8: under the operator's grant (`[plugins] capabilities`)
                    cfg.plugin_capabilities.clone(),
                )
                .with_meters(plugin_meters.clone())
                // S85: a state.private worker's binding state, on the one authority, from a helper thread
                .with_state_source(Some(Arc::new(
                    crate::exec::binding_state_store::BindingStates::new(
                        Arc::clone(&authority.0),
                        tokio::runtime::Handle::current(),
                    ),
                )));
                // S3.3 (WP-D2-03 task 1): bound pre-publish gates mint their receipts on this node
                let resolver =
                    match nv_stx_types::id::NodeId::from_bytes(*service.issuer.node.as_bytes()) {
                        Ok(node) => resolver.with_node(node),
                        Err(_) => resolver,
                    };
                let resolver = Arc::new(resolver);
                let time = crate::time_sampler::spawn_product(&authority, &service, time_status);
                // S6.29 P5 (q150): the exec host's writer-lock ops read this node's SEAM-06 trusted time, the same
                // handle the SCC endpoints read (never the host's clock: INV-LK-31)
                let e = e.with_trusted_time(time.clone());
                // S4.14: internal.auz.evaluate mints the cluster key routes' KmsAdminAssertion with storage's own svc
                // leaf, its audience learned from this data-KMS client (none without `[kms]`: no assertion, 503)
                let kms_minter = start
                    .identity
                    .kms_assertion_minter(keys)
                    .map(std::sync::Arc::new);
                // S4.23 t5 slice 2 (S3.5, S3.2 output methods): each job's worker may stage one derived output under its
                // own binding's field 17 `output.destination_grant`, bounded by the sink's inline bound and checked on
                // the host's grant clock; the feed publishes it through the derived sink, which keys the job principal
                // and the grant's release on that binding (`derived::job_extension`)
                let committed =
                    crate::exec::committed_feed::ResolverDeliver::new(Arc::clone(&resolver))
                        .ok_or_else(|| {
                            product_refused("object.committed: not in the hook catalogue".into())
                        })?
                        .with_output(e.inline_max(), e.grant_clock());
                let folder_time = time.clone();
                // SEAM-14 INV-AUZ-62: the invoking principal's product decision resolves only through the admitted
                // cp-018 release, as the bed's sink
                #[cfg(feature = "provider-cp-018")]
                let authz = cfg.cp018_provider.map(crate::meta_serve::cp018_providers);
                #[cfg(not(feature = "provider-cp-018"))]
                let authz = None;
                // a product host has no extension of its own: uid 0 with no binding, which `derived::job_extension`
                // refuses, so only a bound job (its binding's own extension) ever publishes or reads
                let no_host_ext = crate::exec::derived::ExtensionRef {
                    release_digest: [0u8; 32],
                    provider_uid: 0,
                    binding: [0u8; 16],
                };
                let sink: Arc<dyn nv_stx_extension_api::publication::PublicationSink> = e
                    .derived_sink(
                        // a product host names no grant of its own: a job under no binding record publishes nothing
                        None,
                        no_host_ext,
                        // no lineage on a product start until the S3.5 key is on
                        None,
                        // (S4.7) a folder bucket's output is decided at this node's qualified time; none, unqualified
                        Arc::new(move || {
                            let (q, _) = folder_time.now().ok()?;
                            Some(crate::exec::derived::window_of(&q))
                        }),
                        authz,
                    );
                // (S3.9 product) a job's read_range reads the committed generation its event names, as its own
                // binding's job principal (resolved per event, as the sink resolves it); the broker serves it only to
                // a worker whose grant holds `source.read`
                let source = e.source_reader(no_host_ext);
                // (S3.4) the exec server and step 9 share the one resolver: step 9 stops its supervisors before the
                // final seal
                let e = e.with_resolver(Arc::clone(&resolver)).with_committed(
                    Box::new(committed),
                    Some(sink),
                    Some(source),
                );
                // S2.7 task 3 slice 1 (DEV-1 reconciler, S3.6 replaces it): the one release staged on this node
                #[cfg(feature = "dev-gate")]
                let staged = cfg.dev_gate.as_ref().map(|g| g.release_digest);
                #[cfg(not(feature = "dev-gate"))]
                let staged = None;
                // S2.7 task 3 slice 2: its descriptor, admitted now; a refused one stops the start (never configless)
                #[cfg(feature = "dev-gate")]
                let staged_descriptor = match &cfg.dev_gate_descriptor {
                    None => None,
                    Some(path) => {
                        let bytes = std::fs::read(path).map_err(|e| {
                            product_refused(format!("{}: {e}", crate::config::DESCRIPTOR_KEY))
                        })?;
                        let d = crate::scc_metadata::descriptor::StagedDescriptor::admit(&bytes)
                            .map_err(|e| {
                                product_refused(format!("{}: {e}", crate::config::DESCRIPTOR_KEY))
                            })?;
                        Some(Arc::new(d))
                    }
                };
                #[cfg(not(feature = "dev-gate"))]
                let staged_descriptor = None;
                // S4.18 T2-1d-3b: the attempts the recovery session serves are the ones `POST N/backups` records into
                let backups = Arc::new(crate::recovery_host::runs::BackupRuns::default());
                let starter: Arc<dyn crate::recovery_host::runs::CheckpointStarter> =
                    Arc::clone(&backups) as _;
                // S4.13 slice 1 (R32a rule 1): the accelerator capability answer, decided once here, before the
                // supervisor channel is served; a CapabilityQuery is answered from it and never re-runs discovery
                let capability = crate::capability::at_activation(
                    service.issuer.node,
                    crate::node_mode::at_start().mode,
                    cfg,
                );
                crate::scc_metadata::start(
                    &authority,
                    &start.catalog,
                    &scc_own,
                    service,
                    e.s1_boot(),
                    time,
                    crate::scc_metadata::Staged {
                        release: staged,
                        descriptor: staged_descriptor,
                        releases: Some(releases),
                        // S2.8: a release's declared validate callback runs on the binding resolver's workers
                        callback: Some(Arc::clone(&resolver)
                            as Arc<dyn crate::scc_metadata::descriptor::SettingsCallback>),
                    },
                    // S4.18 F1: storage's current own decision, read on every create and repository read (a refresh
                    // the agent serves swaps it in place, so a refresh into production turns it off)
                    crate::scc_metadata::backup_policy::backup_development(cfg, &start.identity),
                    // S1.18 wiring: the realm confirm's realm ID derives only from this verified statement
                    start
                        .bootstrap
                        .as_ref()
                        .map(crate::product_start::Checked::digest),
                    capability,
                    // (S4.18 B3a, F1) a `backup-loopback` build serves CP-005's repository read through this exec
                    // server, deciding with the configured CP-018 release only (none admitted: a namespace selecting
                    // it is refused); each read is refused before the mint unless the current decision is development
                    |h| {
                        // S4.20 P1b-2a: the one served set the 0x0101 operations answer from (SEAM-19 condition (5))
                        let h = h.with_served(served);
                        // S4.19 T3 (nv-stx8): the ownership transfer reads this exec host's EFFECTIVE metering switch,
                        // the value its PUT publishers pass to `capture_put`
                        let h = h.with_metering(e.metering());
                        let h = h.with_kms_minter(kms_minter);
                        let h = h.with_sealer(scc_sealer);
                        let h = h.with_backups(starter);
                        #[cfg(all(feature = "backup-loopback", feature = "provider-cp-018"))]
                        let h = h.with_repository_reader(
                            e.repository_reader(),
                            cfg.cp018_provider.map(crate::meta_serve::cp018_providers),
                        );
                        #[cfg(all(feature = "backup-loopback", not(feature = "provider-cp-018")))]
                        let h = h.with_repository_reader(e.repository_reader(), None);
                        // (S3.9 slice 5) the job request: the switch, and the release and output grant of the worker
                        // whose requested feed runs the job (none: every request is 403)
                        #[cfg(all(feature = "dev-gate", feature = "data-path"))]
                        let h = h.with_jobs(crate::scc_metadata::job_request::JobsPort {
                            requested_events: cfg.requested_events,
                            #[cfg(feature = "dev-worker")]
                            package: cfg
                                .dev_worker
                                .as_ref()
                                .filter(|w| w.committed)
                                .map(|w| w.release_digest),
                            #[cfg(not(feature = "dev-worker"))]
                            package: None,
                            #[cfg(feature = "dev-worker")]
                            grant: cfg.dev_worker.as_ref().and_then(|w| w.output_grant),
                            #[cfg(not(feature = "dev-worker"))]
                            grant: None,
                        });
                        // (S4.3 slices (a)+(b)) the key-rewrap step, through this exec server's data path and keys
                        #[cfg(feature = "provider-cp-011")]
                        let h = h.with_key_rewrap(e.key_rewrap());
                        h
                    },
                );
                // option (A): the META host's object reads wait for this server's start-time crash replay
                host.set_replay_gate(e.replay_gate());
                tracing::info!(
                    instance = %instance.id,
                    "storage: product exec server built over the META host's authority and rings (writes held until \
                     the crash replay ends; the META host runs the MVCC GC coordinator)"
                );
                exec = Some(ProductExec {
                    host: Arc::new(e),
                    meta: authority,
                    instance,
                    backups,
                    resolver,
                    plugin_meters,
                });
            }
            // S4.2: storage.broker.local is served by this META host (the agent's version counts, search and
            // metadata indexes), bound by the start before READY
            broker = Some(Arc::clone(&host) as Arc<dyn crate::broker::BrokerServe>);
            Some(host as Arc<dyn crate::acceptor::MetaServe>)
        }
    };
    #[cfg(not(feature = "provider-cp-019"))]
    let meta: Option<Arc<dyn crate::acceptor::MetaServe>> = None;
    Ok(ProductReady {
        start,
        lb_uid,
        topology,
        meta,
        #[cfg(feature = "provider-cp-019")]
        broker,
        #[cfg(feature = "data-path")]
        exec,
    })
}

/// S4.20 P1b-2a: the product start's registration of CP-023's pinned outbox consumer over the namespaces the verified
/// catalog assigns this node (`scc_metadata::consumer_register`), under ONE deadline,
/// [`REGISTER_START_TIMEOUT`](crate::scc_metadata::consumer_register::REGISTER_START_TIMEOUT), well inside the unit's
/// start timeout (SEAM-19 owner nv-stx's condition (1)). Answers the served set the supervisor endpoint's `0x0101`
/// operations answer from.
///
/// # Errors
/// [`StartError::Internal`] (the same path and exit as the bed's registration refusal) after one ERROR naming the
/// namespace and the code: a permanent refusal, a transient error past its retries, or the deadline spent.
#[cfg(feature = "data-path")]
async fn product_register_consumer(
    authority: &crate::meta_serve::SharedAuthority,
    start: &crate::product_start::ProductStart,
    own: &crate::acceptor::OwnAdmission,
    service: nv_stx_kernel::authority::LocalService,
) -> Result<crate::scc_metadata::consumer_register::ServedSet, StartError> {
    let deps = crate::scc_metadata::consumer_register::ProductRegister {
        authority,
        stand_ins: &start.catalog,
        own,
        local: service,
    };
    let assigned = start.catalog.assigned_namespaces(&service.issuer.node);
    register_assigned_at_start(&deps, &assigned).await
}

/// S4.20 P1b-2a: [`product_register_consumer`]'s registration over any [`RegisterDeps`] (the product's
/// `ProductRegister`; the tests' in-memory store): `cp023.metering` through the scoped purpose-49 grant in each of
/// `assigned`, under the one [`REGISTER_START_TIMEOUT`] (fail closed).
///
/// [`RegisterDeps`]: crate::scc_metadata::consumer_register::RegisterDeps
/// [`REGISTER_START_TIMEOUT`]: crate::scc_metadata::consumer_register::REGISTER_START_TIMEOUT
///
/// # Errors
/// [`StartError::Internal`] (exit 70) after one ERROR naming the namespace and the code: a permanent refusal, a
/// transient error past its retries, or the deadline spent.
#[cfg(feature = "data-path")]
pub(crate) async fn register_assigned_at_start<
    D: crate::scc_metadata::consumer_register::RegisterDeps,
>(
    deps: &D,
    assigned: &[nv_stx_types::NamespaceScope],
) -> Result<crate::scc_metadata::consumer_register::ServedSet, StartError> {
    use crate::scc_metadata::consumer_register::{
        REGISTER_START_TIMEOUT, register_at_product_start,
    };
    let updated_ns = nv_stx_kernel_clock::read()
        .ok()
        .and_then(|r| i64::try_from(r.realtime_ns).ok())
        .unwrap_or(0);
    let end = std::time::Instant::now() + REGISTER_START_TIMEOUT;
    let pass = register_at_product_start(deps, assigned, end, updated_ns);
    match tokio::time::timeout(REGISTER_START_TIMEOUT, pass).await {
        Ok(Ok(served)) => Ok(served),
        // register_at_product_start logged the one ERROR naming the namespace and the code
        Ok(Err(r)) => Err(StartError::Internal(format!(
            "metering consumer: not registered ({r:?})"
        ))),
        Err(_) => {
            tracing::error!(
                code = %nv_stx_errors::md::MD_DEADLINE,
                timeout_s = REGISTER_START_TIMEOUT.as_secs(),
                consumer = crate::exec::metering_consumer::CONSUMER,
                "storage: the metering outbox consumer was not registered in time; not starting"
            );
            Err(StartError::Internal(format!(
                "metering consumer: not registered within {} s",
                REGISTER_START_TIMEOUT.as_secs()
            )))
        }
    }
}

/// P3b-2 S5: what the product exec server needs from the verified start, before the META host is dialled: this
/// storage's instance from the catalog's `holders[]` row for its own verified node (as the bed's `holders[]` row, D9-4:
/// a Dispatch routed to ResolveRead's candidate must reach this process), and its exec service and holder digest.
///
/// # Errors
/// 78 when the catalog (or no catalog) names no `holders[]` row for this node, or the decision names an all-zero ID.
#[cfg(feature = "data-path")]
fn product_exec_inputs(
    start: &crate::product_start::ProductStart,
) -> Result<
    (
        nv_stx_types::topology::InstanceRef,
        nv_stx_kernel::authority::LocalService,
        [u8; 16],
    ),
    StartError,
> {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::HolderDirectory;
    // SEAM-03 OD-MD-29: the holder map is the signed catalog's (no catalog: no row), never a HELLO field
    let instance = nv_stx_types::id::NodeId::from_bytes(start.identity.node_id())
        .ok()
        .and_then(|n| start.catalog.instance_of(&n))
        .ok_or_else(|| {
            product_refused(
                "metadata.catalog: no holders[] row names this storage node (the exec server's instance)".into(),
            )
        })?;
    let (service, digest) = start.identity.exec_service().ok_or_else(|| {
        product_refused(
            "identity.store.admission_result: storage's verified decision names an all-zero ID (no exec server)"
                .into(),
        )
    })?;
    Ok((instance, service, digest))
}

/// The exec server, storage's seal signer, (S4.18 T2-1d-3b) the process's one set of open attempts and (F1) storage's
/// backup development switch, read on every write.
#[cfg(any(
    feature = "bed-config-source",
    all(feature = "data-path", not(feature = "bed-file-identity"))
))]
type RecoveryInputs<S> = (
    Arc<crate::exec::serve::ExecHost<S>>,
    Option<crate::recovery_methods::seal::BackupSealer>,
    Arc<crate::exec::repository_write::OpenAttempts>,
    crate::scc_metadata::backup_policy::BackupDevelopment,
    // S4.18 T4-3d: the restore-handle clock (SEAM-06 OD-LK-25 widened to restore-handle issuance and expiry only)
    Option<Arc<dyn crate::recovery_methods::stage::StageClock>>,
);

/// S4.18 T2-1c-2: the recovery host methods with `[recovery_provider]` and an exec server (`exec`, with storage's seal
/// signer); `None` (every method planned) otherwise.
#[cfg(any(
    feature = "bed-config-source",
    all(feature = "data-path", not(feature = "bed-file-identity"))
))]
fn recovery_methods<S: crate::exec::source::ExecSource>(
    cfg: &StorageConfig,
    exec: Option<RecoveryInputs<S>>,
) -> Option<Arc<dyn crate::recovery_host::RecoveryMethods>> {
    let rp = cfg.recovery_provider.as_ref()?;
    let (host, sealer, attempts, development, clock) = exec?;
    // (S4.18 T4-3d) the restore read path decides with the configured CP-018 release only, as repository.get
    #[cfg(all(feature = "backup-loopback", feature = "provider-cp-018"))]
    let authz = cfg.cp018_provider.map(crate::meta_serve::cp018_providers);
    #[cfg(all(feature = "backup-loopback", not(feature = "provider-cp-018")))]
    let authz = None;
    Some(host.recovery_methods(
        development,
        rp.release_digest,
        sealer,
        attempts,
        clock,
        #[cfg(feature = "backup-loopback")]
        authz,
    ))
}

/// See the exec-server form: a start that builds no exec server serves no recovery host method.
#[cfg(not(any(
    feature = "bed-config-source",
    all(feature = "data-path", not(feature = "bed-file-identity"))
)))]
fn recovery_methods(_: &StorageConfig) -> Option<Arc<dyn crate::recovery_host::RecoveryMethods>> {
    None
}

async fn start_and_serve(
    cfg: &StorageConfig,
    read: Option<tokio::runtime::Handle>,
) -> Result<(), StartError> {
    // step 4: the stop path exists before any long step
    let mut signals = ShutdownSignals::install().map_err(|e| internal("signals", e))?;
    // BENCH CEILING ONLY, NOT CRASH-SAFE: the config key takes effect only with the environment marker; without it the
    // start is refused here (78), before any identity, pool or socket file; with it, one WARN line
    #[cfg(feature = "bench-ack-before-publish")]
    let bench = crate::exec::bench_ack::gate(
        cfg.bench_ack_before_publish,
        std::env::var(crate::exec::bench_ack::MARKER_ENV)
            .ok()
            .as_deref(),
    )
    .map_err(StartError::Config)?;
    #[cfg(all(
        feature = "bed-config-source",
        not(feature = "bench-ack-before-publish")
    ))]
    let bench: Option<Arc<crate::exec::bench_ack::BenchAck>> = None;
    // option (A) 1-sync (data path): the OBJECT_META in the data record before the early answer; its single-node rule
    // is checked where the bed source is loaded (`meta_host::build`)
    #[cfg(feature = "bed-config-source")]
    let bench = crate::exec::bench_ack::object_meta_gate(bench, cfg.object_meta_one_sync);
    // S6.28 L1: group publication, off unless the key turns it on (the same product key on the bed)
    #[cfg(feature = "bed-config-source")]
    if let Some(ack) = &bench {
        ack.set_group_publication(cfg.object_meta_group_publication);
        // E5b tail run: the bed's publication hold file, absent unless the bed sets it
        ack.set_publication_hold(cfg.bench_publication_hold_file.clone());
        ack.set_multi_record(cfg.object_meta_one_sync_multi_record);
        ack.set_chained(cfg.object_meta_one_sync_chained);
        ack.set_multipart_parts(cfg.object_meta_one_sync_multipart_parts);
        ack.set_conditional(cfg.object_meta_one_sync_conditional);
    }
    // a malformed NOTIFY_SOCKET refuses the start here, before any pool or socket file is written (step 7 uses it)
    let notifier = Notifier::from_env().map_err(|e| internal("NOTIFY_SOCKET", e))?;
    // pilot shortcut 7b.3 (1), overriding SEAM-19 INV-DEP-14 for the pilot: the node mode is a constant, known at once;
    // nothing here waits for a supervisor channel
    let node = crate::node_mode::at_start();
    tracing::info!(
        node.mode = node.mode.as_str(),
        node.development_epoch = node.epoch.get(),
        "storage: node mode from the pilot constant (no supervisor channel)"
    );
    // SEAM-06 OD-LK-08: storage hosts the node's time evaluator, in reporting mode (WP-D0-13 5/5a). No TimePolicy
    // record or route exists yet, so no source is configured and it reports Unqualified; it gates nothing, since no
    // time-dependent feature exists on the raw path
    let time = nv_stx_locks::Evaluator::new(None, node.development_epoch_active());
    tracing::info!(
        time = %time.status_text(),
        "storage: trusted-time evaluator (reporting mode; gates nothing yet)"
    );
    // TrustedTime T2b-3: the STATUS `time=` part; the bed build's sampler (`time_sampler`) replaces it as it qualifies
    let time_status = Arc::new(crate::time_status::TimeStatus::new(time.status_text()));
    // S1.23 P9/P3b: a product identity (`[identity.store]`) is checked at the synchronised kernel clock (SEAM-06
    // OD-LK-25 widened to storage's start-up identity checks), its rings installed, its bootstrap statement and catalog
    // verified and its META identity half checked; then the lb account is read and the product META host built, all
    // before anything is written ([`product_prestart`]); never on the system clock and never READY on a refusal
    // WP-D3-17 L2: the agent's service-admission socket under the node runtime directory
    let agent = crate::svcadmit_client::agent_socket(&cfg.runtime_dir);
    // S3.4 T7 follow-up M1, and S3.4 (XO MAJOR; SEAM-25 owner YES (a)-(e), 19 November 2026): the ONE plugin-work
    // producer of this process, built only from the bed's `[metering]` (B2) and only when a supervisor counts on it (the
    // dev worker's, or the product binding resolver's); the same `Arc` for both, held for its final drain at step 9
    #[cfg(feature = "dev-worker")]
    let plugin_meters: Option<Arc<nv_stx_extension::broker::meters::PluginMeters>> =
        if cfg.dev_worker.is_some() || cfg.identity_store.is_some() {
            cfg.metering
                .as_ref()
                .and_then(|m| crate::plugin_metering::start(m, &cfg.runtime_dir))
        } else {
            None
        };
    #[cfg(feature = "dev-worker")]
    let resolver_meters = plugin_meters.clone();
    #[cfg(not(feature = "dev-worker"))]
    let resolver_meters = None;
    let product = match &cfg.identity_store {
        None => None,
        Some(store) => Some(
            match Box::pin(product_prestart(
                cfg,
                store,
                crate::product_start::synced_clock,
                nv_stx_net::proc_ids::read_account_uid,
                &time_status,
                Some(&agent),
                resolver_meters,
            ))
            .await
            {
                Ok(p) => p,
                Err(e) => {
                    // WP-D3-17 L2: the readiness reason reaches the supervisor before the refused start exits
                    if matches!(e, StartError::AdmissionMissing(_))
                        && let Err(n) =
                            notifier.status(&format!("not ready: {ADMISSION_MISSING_REASON}"))
                    {
                        tracing::warn!(error = %n, "STATUS= cannot be sent");
                    }
                    return Err(e);
                }
            },
        ),
    };
    // a bed build's config parse refuses `[identity.store]` beside `identity.files`, so this never holds there
    #[cfg(feature = "bed-file-identity")]
    if product.is_some() {
        return Err(StartError::Config(
            "identity.store: a bed build runs on identity.files only".into(),
        ));
    }
    // D9-1b plan §2 (bed build): storage's own identity is loaded and verified before any pool or socket file is
    // written, so a refusal (exit 78) leaves nothing behind and never reports READY
    #[cfg(feature = "bed-file-identity")]
    let mut ident = crate::acceptor::Identity::load_with_agent(&cfg.identity, Some(&agent))
        .map_err(|e| StartError::Config(format!("bed identity refused: {e}")))?;
    // S4.17 (a1): with `[identity.feed]`, the HELLO gate reads the verifier's revocation feed; WP-D3-17 L2b (the SEAM-19
    // key owner's condition (b)): without it, the bed's dev-* domain starts with the advisory revocation_feed_unconfigured
    #[cfg(feature = "bed-file-identity")]
    ident
        .configure_feed(cfg.identity_feed.as_ref(), crate::acceptor::bed_feed_clock)
        .map_err(|e| StartError::Config(format!("bed identity refused: {e}")))?;
    // Q8 (bed-config-source build): the C2 META host is built before any pool or socket file is written: its C2
    // trust-domain gate and the bed source refuse with 78, an unreachable PD with 70, and neither reports READY
    #[cfg(feature = "bed-config-source")]
    let bed = crate::meta_host::build(cfg, &ident)
        .await
        .map_err(|e| match e {
            crate::meta_host::HostRefused::Config(s) => {
                StartError::Config(format!("META host refused: {s}"))
            }
            crate::meta_host::HostRefused::Internal(s) => {
                StartError::Internal(format!("META host: {s}"))
            }
        })?;
    // TrustedTime T2b-3: the time sampler beside the MVCC threads, certifying frontiers as this node's verified identity
    // (S4.7) its handle is the qualified time a derived output's folder decision reads
    #[cfg(feature = "bed-config-source")]
    #[cfg_attr(
        not(feature = "dev-gate"),
        allow(unused_variables, reason = "read only by the dev-gate derived sink")
    )]
    let bed_time =
        bed.as_ref()
            .and_then(|b| match nv_stx_types::id::NodeId::from_bytes(b.own_node) {
                Ok(n) => Some(crate::time_sampler::spawn(
                    b.meta.clone(),
                    tokio::runtime::Handle::current(),
                    n,
                    node.development_epoch_active(),
                    Arc::clone(&time_status),
                )),
                Err(_) => {
                    tracing::error!(
                        "storage: no node identity for the time sampler; time stays unqualified"
                    );
                    None
                }
            });
    // q90 (pilot review HIGH): with one-sync off on a bed (S6.23 M1: any number of nodes), a reader-only BenchAck, so
    // this node's reads and DeleteBucket still wait on the other nodes' windows (`exec::bench_ack::reader_only`)
    #[cfg(feature = "bed-config-source")]
    let bench = crate::exec::bench_ack::reader_only(bench, bed.is_some());
    // BENCH CEILING ONLY: the META host's ResolveRead and listing calls wait on the bench read barrier
    #[cfg(feature = "bed-config-source")]
    if let (Some(b), Some(ack)) = (&bed, &bench) {
        b.host.set_bench(Arc::clone(ack));
        // S6.19: where one-sync cannot serve safely yet its PUTs take two-sync (automatic, never a refused start)
        b.one_sync_fallback.apply(ack);
        // S6.23 slice G (H5): the bed config may open the S6.26 cross-server gate for this process, before the ack mode
        if cfg.one_sync_cross_server_gate_open {
            ack.open_cross_server_gate_on_bed();
        }
        // S4.32 S9: the cluster's protection.ack_mode, from the bed source next to its holders[]
        ack.set_ack_mode(b.source.source().catalog().ack_mode());
    }
    #[cfg(feature = "bed-config-source")]
    let meta: Option<Arc<dyn crate::acceptor::MetaServe>> = bed
        .as_ref()
        .map(|b| Arc::clone(&b.host) as Arc<dyn crate::acceptor::MetaServe>);
    // every other bed build has no META host: META is refused (8) and bit 15 is never offered
    #[cfg(all(feature = "bed-file-identity", not(feature = "bed-config-source")))]
    let meta: Option<Arc<dyn crate::acceptor::MetaServe>> = None;
    #[cfg(feature = "bed-file-identity")]
    let serves_meta = meta.is_some();
    // D9-4 (bed-config-source): storage is the instance the bed's holders[] row names for its node, so ResolveRead's
    // candidate is this process; a bed without that row refuses before anything is written (78)
    #[cfg(feature = "bed-config-source")]
    let bed_instance = match &bed {
        Some(b) => {
            use nv_stx_cp_019_tikv_metadata::lb_adapter::HolderDirectory;
            let row = nv_stx_types::id::NodeId::from_bytes(b.own_node)
                .ok()
                .and_then(|n| b.source.source().instance_of(&n));
            match row {
                Some(i) => Some(i),
                None => {
                    return Err(StartError::Config(
                        "bed source: no holders[] row names this storage node".into(),
                    ));
                }
            }
        }
        None => None,
    };
    // WP-M0-20 task 4c: with `[kms]` (and the exec server it serves), storage's key provider over the colocated
    // data-KMS, built before any pool or socket file is written and probed once for one namespace this node is assigned
    // (else the first the bed source lists); its HELLO's node mode is storage's verified decision's, not the pilot
    // constant above; an unreachable or refusing KMS never refuses the start (SEAM-15 §3.17)
    #[cfg(feature = "bed-config-source")]
    let bed_keys = match (&cfg.kms, &bed, bed_instance) {
        (Some(k), Some(b), Some(instance)) => {
            let source = b.source.source();
            let probe = nv_stx_types::id::NodeId::from_bytes(b.own_node)
                .ok()
                .and_then(|n| source.assigned_namespaces(&n).into_iter().next())
                .or_else(|| source.namespaces().into_iter().next());
            crate::kms::at_start(k, &ident, instance, probe)
                .await
                .map_err(StartError::Config)?
        }
        (Some(_), _, _) => {
            tracing::warn!(
                "storage: [kms] is configured, but this start builds no exec server (no bed metadata source); no key \
                 provider is used"
            );
            nv_stx_kms_client::KeyProviderHandle::Absent
        }
        (None, _, _) => nv_stx_kms_client::KeyProviderHandle::Absent,
    };
    // S4.2 (h) review M1 option (b) (XO GO, 9 November 2026): the built-in index consumers' start. With a field's
    // switch off, this node publishes without that field's events, so its definitions in every bucket of the
    // namespaces this node serves go back to Building once, before anything is served; a failure, a timeout or more
    // definitions than the bound refuses the start before any pool or socket file is written (fail closed)
    #[cfg(feature = "bed-config-source")]
    if let Some(b) = &bed {
        let fields = crate::exec::index_feed::IndexFields {
            content_type: cfg.content_type_index,
            size: cfg.size_index,
        };
        let source = b.source.source();
        // every namespace the bed source lists, not the pool node's assignment rows: a bed's rows may name only the
        // lb's node, and an empty list here demoted nothing (bed run hbed, 9 November 2026: `namespaces: 0`, and a
        // search answered `exact` without an object published while the switches were off)
        let namespaces = source.namespaces();
        let pass = crate::exec::index_feed::demote_switched_off_at_start(
            b.meta.authority(),
            &namespaces,
            fields,
        );
        match tokio::time::timeout(INDEX_START_TIMEOUT, pass).await {
            Ok(Ok(rewritten)) => tracing::info!(
                rewritten,
                namespaces = namespaces.len(),
                content_type = fields.content_type,
                size = fields.size,
                "storage: built-in index definitions of switched-off fields moved back to Building"
            ),
            Ok(Err(e)) => {
                tracing::error!(
                    code = %e.code(),
                    "storage: the switched-off built-in index definitions could not be moved back to Building; not starting"
                );
                return Err(StartError::Internal(format!(
                    "built-in indexes: the switched-off fields' definitions were not moved back ({})",
                    e.code()
                )));
            }
            Err(_) => {
                tracing::error!(
                    timeout_s = INDEX_START_TIMEOUT.as_secs(),
                    "storage: the switched-off built-in index definitions were not moved back in time; not starting"
                );
                return Err(StartError::Internal(format!(
                    "built-in indexes: the switched-off fields' definitions were not moved back within {} s",
                    INDEX_START_TIMEOUT.as_secs()
                )));
            }
        }
        // WP-D3-02 task 2: CP-023's mandatory `cp023.metering` consumer (metering.evidence only) in every partition of
        // the same namespaces, before anything is served, so their evidence is retained for CP-023; a stored
        // registration is kept. A failure or a timeout refuses the start (fail closed)
        register_metering_consumer_at_start(b.meta.authority(), &namespaces).await?;
    }
    // step 5
    prepare_pools(cfg)?;
    // step 6
    let _lock = storage_runtime_dir(cfg)?;
    let (rpc_listener, rpc) = bind_rpc(&cfg.rpc_socket())?;
    let payload = match bind_local(&cfg.payload_socket(), STORAGE_PAYLOAD_KIND) {
        Ok(l) => l,
        Err(e) => {
            rpc.unlink();
            return Err(e);
        }
    };
    // s39cp8: the bed resolver, held for its stop at step 9 (`[dev_resolver]`; none without it)
    #[cfg(all(
        feature = "dev-failpoints",
        feature = "dev-worker",
        feature = "dev-gate",
        feature = "bed-config-source"
    ))]
    let mut bed_resolver: Option<Arc<crate::exec::resolver::Resolver>> = None;
    // D9-4 PILOT: the exec server over the bed metadata, when this process has it (the pool open pass gives it the
    // GET engine and the store once the pool is open)
    #[cfg(feature = "bed-config-source")]
    let exec_host: Option<
        Arc<crate::exec::serve::ExecHost<nv_stx_cp_019_tikv_metadata::bed_source::SharedBedSource>>,
    > = match (&bed, ident.exec_service()) {
        (Some(b), Some((service, digest))) => {
            let host = crate::exec::serve::ExecHost::new(
                b.meta.clone(),
                b.source.clone(),
                service,
                // SEAM-13 INV-ID-09: the crash replay mints only while storage's own decision verifies now
                Arc::new(ident.own_admission()),
                digest,
                tokio::runtime::Handle::current(),
                ident.audit_seal_key(),
            )
            .with_whole_digest_on(cfg.get_whole_digest_on.clone())
            // S6.29 q121: the PUT size gate (absent: the engine default) and B4's inline threshold, through the one
            // helper the product start calls too
            .with_config_limits(cfg)
            // S6.27: the drive write variant, the bed's record-vs-batch A/B (absent: batch, the product default)
            .with_stripe(cfg.bed_stripe)
            // S5.13 spans v2 follow-up: the span file's rotation size (absent: 2 MiB)
            .with_span_cap(cfg.bed_span_file_cap)
            // S6.27: the per-drive writer path and striping, off unless `drive_writers = true`
            .with_drive_writers(cfg.drive_writers)
            // S6.27: the PUT copy-cut, off unless `put_zero_copy = true`
            .with_put_zero_copy(cfg.put_zero_copy)
            // S6.27 (q116, q118): one malloc_trim(0) per idle period, after 60 s by default; 0 is off
            .with_idle_trim(cfg.idle_trim_after_s)
            // S4.4 slice 2: the scrub at `[scrub] bytes_per_s` (absent or 0: off)
            .with_scrub(cfg.scrub_bytes_per_s)
            // S4.4 task 5b: the rebalance's bytes per reclaimer pass (`[rebalance] bytes_per_pass`; 0: off)
            .with_rebalance(cfg.rebalance_bytes_per_pass)
            // S4.12: `ec_layout` with the CP-012 coder `[ec_provider]` names, loaded through the provider C ABI only
            // when the key is set; set with no provider, or one the loader refuses, the start is refused
            .with_ec(
                crate::ec::at_start(cfg.ec_layout, cfg.ec_provider.as_ref())
                    .map_err(StartError::Config)?,
            )
            // S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): `[ec_provider]` without `ec_layout` loads the decoder read/repair-only
            // (writes stay copies); one the loader refuses refuses the start
            .with_ec_read(
                crate::ec::read_coder_at_start(cfg.ec_layout, cfg.ec_provider.as_ref())
                    .map_err(StartError::Config)?,
            )
            // S4.32 S4e: CP-012 for the cluster layout when it is EC or the node holds EC members (as the product start
            // above)
            .with_cluster_ec(
                crate::ec::cluster_layout_is_ec(
                    nv_stx_topology::layout::DefaultLayout::default(),
                    crate::ec::EC_GATE_OPEN,
                ),
                cfg.ec_provider.as_ref(),
            )
            .map_err(StartError::Config)?
            .with_cluster(ident.cluster())
            .with_writer_lock_acquire(cfg.writer_lock_acquire)
            .with_builtin_indexes(crate::exec::index_feed::IndexFields {
                content_type: cfg.content_type_index,
                size: cfg.size_index,
            })
            .with_audit_reserve_budget(cfg.one_sync_audit_reserve_events)
            // S6.23 C1: the writer lease, as the instance the bed's holders[] row names (`bed_instance`, required
            // above), with `[membership]`'s timing
            .with_member_lease(
                bed_instance.map(|i| *i.id.as_bytes()),
                cfg.membership_lease_ttl_ms,
                cfg.membership_lease_renew_ms,
            )
            // S6.23 M6a: T of the release observer
            .with_release_after(cfg.membership_release_after_ms)
            // q163 = B: the unblock timeout
            .with_unblock_after(cfg.membership_unblock_after_ms)
            // S6.25 item 1(b): `[billing] metering_enabled`, one WARN when on (development-only evidence)
            .with_metering(crate::exec::route_put::metering_at_start(
                cfg.metering_enabled,
            ))
            // WP-M0-20 task 4c: `[kms]`'s provider (Absent without it), before the derived sink copies it
            .with_keys(bed_keys);
            // BENCH CEILING ONLY: eligible PUTs answered before their publication, behind the gate above
            #[cfg(feature = "bed-config-source")]
            let host = host.with_bench(bench.clone());
            // option (A): the META host's object reads wait for this host's start-time crash replay (every start)
            b.host.set_replay_gate(host.replay_gate());
            // WP-D1-07 slice 2 (bed `dev-gate` builds): put.admit through `nv-stx-plugin dev --serve`, and (task 5
            // slice 2) object.committed from the outbox, at least once. Two DevGates, so two sessions, each served on
            // its own worker: a slow or wedged observer never holds the gate's session (the XO's condition)
            #[cfg(feature = "dev-gate")]
            let host = match &cfg.dev_gate {
                Some(g) => {
                    let host = host.with_gate(
                        Arc::new(nv_stx_dev_gate::DevGate::new(g.clone())),
                        g.release_digest,
                        cfg.dev_gate_buckets.clone(),
                    );
                    // WP-D2-02 slice 2: object.pre-publish at W5 too, on its own session, when the bed asks for it
                    let host = if cfg.dev_gate_pre_publish {
                        host.with_pre_publish(
                            Arc::new(nv_stx_dev_gate::DevGate::new(g.clone())),
                            g.release_digest,
                        )
                    } else {
                        host
                    };
                    // WP-D2-03 task 8: get.admit on every GET, on its own session, when the bed asks for it
                    let host = if cfg.dev_gate_get_admit {
                        host.with_get_admit(
                            Arc::new(nv_stx_dev_gate::DevGate::new(g.clone())),
                            g.release_digest,
                        )
                    } else {
                        host
                    };
                    // WP-D2-03 task 3: put.inspect on a whole PUT's first window, on its own session, when asked
                    let host = if cfg.dev_gate_put_inspect {
                        host.with_put_inspect(
                            Arc::new(nv_stx_dev_gate::DevGate::new(g.clone())),
                            g.release_digest,
                        )
                    } else {
                        host
                    };
                    // WP-D2-03 task 3: multipart.part-ready on every UploadPart, on its own session, when asked
                    let host = if cfg.dev_gate_part_ready {
                        host.with_part_ready(
                            Arc::new(nv_stx_dev_gate::DevGate::new(g.clone())),
                            g.release_digest,
                        )
                    } else {
                        host
                    };
                    // WP-D2-03 task 5: the gates the bed declares optional take skip-on-timeout
                    let host = host
                        .with_optional(&cfg.dev_gate_optional)
                        .with_binding_generation(cfg.dev_gate_binding_generation);
                    // WP-D2-03 task 1: pre-publish answers mint receipts on this node (reuse only when the bed asks)
                    let host = match bed
                        .as_ref()
                        .and_then(|b| nv_stx_types::id::NodeId::from_bytes(b.own_node).ok())
                    {
                        Some(node) => host.with_receipts(node, cfg.dev_gate_receipt_reuse_ms),
                        // fail closed (task 2): a pre-publish gate always mints the receipts its release needs
                        None if cfg.dev_gate_pre_publish => {
                            return Err(StartError::Config(
                                "dev_gate: pre_publish needs the bed's own node to mint receipts"
                                    .into(),
                            ));
                        }
                        None => host,
                    };
                    // WP-D2-05 slice 1: the feed publishes the observer's derived outputs, under the DestinationGrant
                    // `[dev_gate] output_grant` names (slice D)
                    // (S4.7) a folder bucket's output is decided at the sampler's qualified time; none, unqualified
                    let time = bed_time.clone();
                    // SEAM-14 INV-AUZ-62: (§3.16) the invoking principal's product decision resolves the evaluator through
                    // the release this storage admits for its broker search (`authz.cp018_provider`), and nothing else
                    #[cfg(feature = "provider-cp-018")]
                    let authz = cfg.cp018_provider.map(crate::meta_serve::cp018_providers);
                    #[cfg(not(feature = "provider-cp-018"))]
                    let authz = None;
                    let sink = host.derived_sink(
                        cfg.dev_gate_output_grant,
                        crate::exec::derived::ExtensionRef {
                            release_digest: g.release_digest,
                            provider_uid: g.provider_uid,
                            binding: [0u8; 16],
                        },
                        // S3.5 slice 3b-ii: lineage only with `[dev_gate] lineage = true` (absent: none written),
                        // naming the gate's binding as its receipts do; (slice 4) owned by `[dev_gate]
                        // owner_principal`, which the config requires with the key
                        cfg.dev_gate_lineage.map(|owner| {
                            crate::exec::derived::LineageBinding::dev_gate(
                                g.release_digest,
                                cfg.dev_gate_binding_generation,
                                owner,
                            )
                        }),
                        Arc::new(move || {
                            let (q, _) = time.as_ref()?.now().ok()?;
                            Some(crate::exec::derived::window_of(&q))
                        }),
                        // S3.5 slice 4 and SEAM-14 §3.16: the owner-read check and the invoking principal's product
                        // decision both resolve through the admitted providers of the broker's search
                        authz,
                    );
                    // (S3.9 slice 3) the gate's deliveries are not jobs, so its observer reads no source bytes
                    match crate::exec::committed_feed::GateDeliver::new(g.clone()) {
                        Some(d) => host.with_committed(Box::new(d), Some(sink), None),
                        None => host,
                    }
                }
                None => host,
            };
            // WP-D1-07 task 2 t2b (bed `dev-worker` builds): put.admit on a plugin worker this process starts and
            // replaces itself (the worker supervisor; SEAM-16 §3.21). The config refuses it beside `[dev_gate]`
            #[cfg(feature = "dev-worker")]
            let host = match &cfg.dev_worker {
                // S3.4 T7 follow-up M1: the broker's plugin-work counters on this supervisor, the one storage builds,
                // when the bed assigned a producer; sealed and discarded, never appended (owner ruling B1)
                Some(w) => match crate::exec::put_admit::supervised(w, plugin_meters.clone()) {
                    Ok(s) => {
                        let host = host.with_gate(s.gate.clone(), w.release_digest, None);
                        // S3.8 slice 4 (`[dev_worker] get_admit`): the same supervised worker answers get.admit on
                        // every GET's resolved version, a required gate before any byte (INV-EXT-23)
                        let host = if w.get_admit {
                            host.with_get_admit(s.gate.clone(), w.release_digest)
                        } else {
                            host
                        };
                        // S3.8 slice 8 (`[dev_worker] put_inspect`): the same supervised worker answers put.inspect on a
                        // whole PutObject's first window, a required gate at W2 before it is staged
                        let host = if w.put_inspect {
                            host.with_put_inspect(s.gate.clone(), w.release_digest)
                        } else {
                            host
                        };
                        // S3.8 slice 3 (`[dev_worker] pre_publish`): the same supervised worker answers
                        // object.pre-publish at W5; its answers mint receipts on this node, so no node refuses the start
                        let host = if w.pre_publish {
                            let host = host.with_pre_publish(s.gate, w.release_digest);
                            match bed
                                .as_ref()
                                .and_then(|b| nv_stx_types::id::NodeId::from_bytes(b.own_node).ok())
                            {
                                Some(node) => host.with_receipts(node, None),
                                None => {
                                    rpc.unlink();
                                    payload.file.unlink();
                                    return Err(StartError::Config(
                                        "dev_worker: pre_publish needs the bed's own node to mint receipts"
                                            .into(),
                                    ));
                                }
                            }
                        } else {
                            host
                        };
                        // S3.4 (`[dev_worker] committed`): the same worker observes object.committed, each event a job
                        // whose lease it heartbeats and checkpoints. S3.2 output methods: with `[dev_worker]
                        // output_grant`, the job's one staged derived output is published through a sink built exactly
                        // as the dev-gate host's (the grant rechecked in each publication); without it, no sink and no
                        // output, as before
                        let ext = crate::exec::derived::ExtensionRef {
                            release_digest: w.release_digest,
                            // the account the worker runs as: its slot's uid under the systemd unit route (`User=<slot
                            // uid>`), else the local-development launch's, which is this process's real uid (the broker
                            // requires that peer uid of the worker)
                            provider_uid: w.slot.map_or_else(
                                || rustix::process::getuid().as_raw(),
                                nv_stx_config::worker_slots::SlotUid::get,
                            ),
                            binding: [0u8; 16],
                        };
                        let sink = w.output_grant.map(|grant| {
                            // SEAM-14 INV-AUZ-62: as the dev-gate host's sink (above), the evaluator only from the
                            // admitted cp-018 release, and the folder window from the bed's qualified time
                            let time = bed_time.clone();
                            #[cfg(feature = "provider-cp-018")]
                            let authz = cfg.cp018_provider.map(crate::meta_serve::cp018_providers);
                            #[cfg(not(feature = "provider-cp-018"))]
                            let authz = None;
                            let sink: Arc<dyn nv_stx_extension_api::publication::PublicationSink> =
                                host.derived_sink(
                                    Some(grant),
                                    ext,
                                    // no lineage: `[dev_gate] lineage` has no `[dev_worker]` counterpart yet
                                    None,
                                    Arc::new(move || {
                                        let (q, _) = time.as_ref()?.now().ok()?;
                                        Some(crate::exec::derived::window_of(&q))
                                    }),
                                    authz,
                                );
                            sink
                        });
                        // S3.2 output methods (SEAM-16 ruling Q4): the worker's outputs are bounded by the very
                        // inline bound the sink publishes under
                        let output = w.output_grant.map(|grant| {
                            crate::exec::committed_feed::OutputPort::new(
                                grant,
                                host.inline_max(),
                                // a bed worker's port: the bed's clock, as its sink's
                                crate::exec::derived::bed_now_ms,
                            )
                        });
                        // (S3.9 slice 5a) the same worker also takes job.requested jobs, through a second feed
                        // with its own cursor and the same grant, sink and source reader; (S3.9 slice 5b, review M2
                        // of #3006) only with `[jobs] requested_events` on: off, no feed, no idle re-read loop and no
                        // trim holder
                        let requested = cfg
                            .requested_events
                            .then(|| {
                                crate::exec::committed_feed::WorkerDeliver::new(
                                    s.observe.clone(),
                                    w.release_digest,
                                )
                            })
                            .flatten()
                            .and_then(|d| {
                                d.for_kind(crate::exec::committed_feed::FeedKind::REQUESTED)
                            });
                        match crate::exec::committed_feed::WorkerDeliver::new(
                            s.observe,
                            w.release_digest,
                        ) {
                            Some(d) if w.committed => {
                                // (S3.9 slice 3) a job's read_range reads the committed generation its event names,
                                // as the job's own kernel-minted context; the broker serves it only to a worker whose
                                // grant holds `source.read`
                                let source = host.source_reader(ext);
                                let host = host.with_committed(
                                    Box::new(d.with_output(output)),
                                    sink.clone(),
                                    Some(source.clone()),
                                );
                                match requested {
                                    Some(r) => {
                                        // (S4.24 slice 1) a job's catalog_snapshot reads its own bucket, as the
                                        // job's own kernel-minted context; the broker serves it only to a worker
                                        // whose grant holds `catalog.snapshot`
                                        let catalog = host.catalog_reader(ext);
                                        host.with_requested(
                                            Box::new(r.with_output(output)),
                                            sink,
                                            Some(source),
                                            Some(catalog),
                                        )
                                    }
                                    None => host,
                                }
                            }
                            _ => host,
                        }
                    }
                    Err(e) => {
                        rpc.unlink();
                        payload.file.unlink();
                        return Err(internal("dev_worker launcher thread", e));
                    }
                },
                None => {
                    // S3.7: ext.* bed failpoints with no supervisor to arm are logged as dropped
                    crate::exec::failpoint::ExtArms::warn_unused();
                    host
                }
            };
            // s39cp8 (bed only): bound buckets resolve to their release's worker, a local child under this process's
            // uid (local launch, not isolation evidence); the config refuses `[dev_resolver]` beside `[dev_gate]` and
            // `[dev_worker]`. Jobs publish only under their own binding's grant, as on a product start
            #[cfg(all(
                feature = "dev-failpoints",
                feature = "dev-worker",
                feature = "dev-gate",
                feature = "bed-config-source"
            ))]
            let host = match &cfg.dev_resolver {
                Some(rc) => {
                    let node = nv_stx_types::id::NodeId::from_bytes(b.own_node).ok();
                    let resolver =
                        Arc::new(crate::exec::resolver::bed::bed_resolver(rc, None, node));
                    bed_resolver = Some(Arc::clone(&resolver));
                    let Some(committed) =
                        crate::exec::committed_feed::ResolverDeliver::new(Arc::clone(&resolver))
                    else {
                        rpc.unlink();
                        payload.file.unlink();
                        return Err(StartError::Internal(
                            "object.committed: not in the hook catalogue".into(),
                        ));
                    };
                    let committed = committed.with_output(host.inline_max(), host.grant_clock());
                    let time = bed_time.clone();
                    #[cfg(feature = "provider-cp-018")]
                    let authz = cfg.cp018_provider.map(crate::meta_serve::cp018_providers);
                    #[cfg(not(feature = "provider-cp-018"))]
                    let authz = None;
                    let none = crate::exec::derived::ExtensionRef {
                        release_digest: [0u8; 32],
                        provider_uid: 0,
                        binding: [0u8; 16],
                    };
                    // no host grant and a uid 0 extension: only a bound job (its binding's own grant) publishes
                    let sink: Arc<dyn nv_stx_extension_api::publication::PublicationSink> = host
                        .derived_sink(
                            None,
                            none,
                            None,
                            Arc::new(move || {
                                let (q, _) = time.as_ref()?.now().ok()?;
                                Some(crate::exec::derived::window_of(&q))
                            }),
                            authz,
                        );
                    // CP-008 hashes its source through the job's lease: the job's read context, as the dev worker's
                    let source = host.source_reader(crate::exec::derived::ExtensionRef {
                        provider_uid: rustix::process::getuid().as_raw(),
                        ..none
                    });
                    host.with_resolver(resolver).with_committed(
                        Box::new(committed),
                        Some(sink),
                        Some(source),
                    )
                }
                None => host,
            };
            let host = Arc::new(host);
            // E4c: a node with no pool row of its own serves META reads once its own window rows list nothing
            host.start_without_pool();
            Some(host)
        }
        (Some(_), None) => {
            tracing::error!(
                err.code = "ERR_INTERNAL",
                "exec: storage's verified decision names an all-zero ID; no exec server"
            );
            None
        }
        (None, _) => None,
    };
    // S3.4 T7 follow-up M1: an assignment with no supervisor to count on (no `[dev_worker]`, no exec server, or a build
    // without `dev-worker`) is inert, never a refusal: nothing is counted (SEAM-25 owner ruling B2)
    #[cfg(feature = "dev-worker")]
    let metered = plugin_meters.is_some();
    #[cfg(all(feature = "bed-config-source", not(feature = "dev-worker")))]
    let metered = false;
    #[cfg(feature = "bed-config-source")]
    if cfg.metering.is_some() && !metered {
        tracing::warn!(
            key = crate::config::METERING_KEY,
            "plugin metering: [metering] is set but no plugin worker supervisor counts on it; it is inert (nothing is counted)"
        );
    }
    // the pools' rows and node, taken before the product identity moves into the acceptor (P7/P7b)
    #[cfg(all(
        not(feature = "bed-config-source"),
        feature = "provider-cp-014",
        feature = "provider-cp-019"
    ))]
    let product_rows = product
        .as_ref()
        .map_or(crate::pools::CatalogPoolRows::NONE, |p| {
            crate::pools::CatalogPoolRows::of(&p.start.catalog)
        });
    #[cfg(all(not(feature = "bed-config-source"), feature = "provider-cp-014"))]
    let product_node = product.as_ref().map(|p| p.start.identity.node_id());
    // P3b-2 S5: the product exec server is the pool opening's data sink (the GET engine over the shared authority)
    #[cfg(all(not(feature = "bed-config-source"), feature = "data-path"))]
    let product_sink = product.as_ref().and_then(ProductReady::data_sink);
    // The SEAM-18 §3.7 "Failure" row: an exec server whose S1 audit spool did not open (no boot epoch) refuses audited
    // work, and storage's readiness reports it as the advisory `audit_spool_unavailable` in its STATUS line (the agent
    // reads it back into `GET /v1/readiness` `data.advisories`). The spool is opened once, so this holds for the
    // process's life; a process with no exec server has no spool to report.
    #[cfg(feature = "bed-config-source")]
    let audit_spool_unavailable = exec_host.as_ref().is_some_and(|e| e.s1_boot().is_none());
    #[cfg(all(not(feature = "bed-config-source"), feature = "data-path"))]
    let audit_spool_unavailable = product
        .as_ref()
        .is_some_and(ProductReady::audit_spool_unavailable);
    #[cfg(all(not(feature = "bed-config-source"), not(feature = "data-path")))]
    let audit_spool_unavailable = false;
    // S4.32 S6r: the lost-rows census's flag (`exec::lost_rows`), read on every beat: the `protection_rows_lost`
    // advisory while some namespace has a row no live node can serve. A process with no exec server runs no census
    #[cfg(feature = "bed-config-source")]
    let rows_lost = exec_host.as_ref().map(|e| e.protection_rows_lost());
    #[cfg(all(not(feature = "bed-config-source"), feature = "data-path"))]
    let rows_lost = product
        .as_ref()
        .and_then(ProductReady::protection_rows_lost);
    #[cfg(all(not(feature = "bed-config-source"), not(feature = "data-path")))]
    let rows_lost: Option<Arc<std::sync::atomic::AtomicBool>> = None;
    // S3.4: the product binding resolver and its producer, held for step 9's stop and final seal
    #[cfg(feature = "data-path")]
    let product_plugin_work = product.as_ref().and_then(ProductReady::plugin_work);
    // a READY storage that serves nothing must say so (plan §9.1 M9)
    #[cfg(not(feature = "bed-file-identity"))]
    let base = match &product {
        Some(p) if p.serves_exec() => {
            "product nvrpc/1 acceptor; C2 META and EXEC served from the signed catalog (writes refused until the \
             start's crash replay ends, once the pool is open); MVCC GC coordinator on"
        }
        Some(p) if p.serves_meta() => {
            "product nvrpc/1 acceptor; C2 META served from the signed catalog; no exec server in this build"
        }
        Some(_) => {
            "product nvrpc/1 acceptor (no META host: no meta-plane credential); no exec server"
        }
        None => "local startup only: no identity.store, so no nvrpc/1 acceptor (D9-1a)",
    };
    // WP-D3-17 L2b: the revocation feed's advisories go to STATUS, in a bed and a product build alike (the XO's HIGH 2);
    // a product start without an identity has no feed and no peer
    #[cfg(feature = "bed-file-identity")]
    let feed = ident.feed_state();
    #[cfg(not(feature = "bed-file-identity"))]
    let feed = product
        .as_ref()
        .map(|p| p.start.identity.feed_state())
        .unwrap_or_default();
    // S4.18 T2-1c-2: CP-005's host methods over this start's exec server and storage's own svc leaf (taken before the
    // identity moves into the acceptor); a start without an exec server keeps every method planned
    // S4.18 T2-1d-3b: a product start shares its open attempts with `POST N/backups` (the bed serves no such route)
    #[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
    let backup_runs = product
        .as_ref()
        .and_then(|p| p.exec.as_ref().map(|e| Arc::clone(&e.backups)));
    let recovery_methods = recovery_methods(
        cfg,
        #[cfg(feature = "bed-config-source")]
        exec_host.as_ref().map(|h| {
            (
                Arc::clone(h),
                ident.backup_seal_key(),
                Arc::new(crate::exec::repository_write::OpenAttempts::default()),
                crate::scc_metadata::backup_policy::backup_development(cfg, &ident),
                // SEAM-06 OD-LK-25: a bed has no synced kernel clock wired; every restore stage method is refused
                None,
            )
        }),
        #[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
        product.as_ref().and_then(|p| {
            p.exec.as_ref().map(|e| {
                (
                    Arc::clone(&e.host),
                    p.start.identity.backup_seal_key(),
                    e.backups.attempts(),
                    crate::scc_metadata::backup_policy::backup_development(cfg, &p.start.identity),
                    // SEAM-06 OD-LK-25: restore-handle issuance and expiry only, on the start's own synced kernel clock
                    nv_stx_types::id::NodeId::from_bytes(p.start.identity.node_id())
                        .ok()
                        .map(|node| {
                            Arc::new(crate::product_start::RestoreHandleClock::with_source(
                                node,
                                nv_stx_kernel_clock::read,
                            ))
                                as Arc<dyn crate::recovery_methods::stage::StageClock>
                        }),
                )
            })
        }),
    );
    // S4.32 S5: `[[storage_peers]]` (bed builds only) opens this node's inbound C4 target to the configured peers,
    // each admitted only while the 0x22 record the writer lease reads shows it Active (instance generation >= 1);
    // empty or absent, nothing opens and the start is main's
    // S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
    #[cfg(feature = "bed-config-source")]
    let c4_peers = c4_storage_peers(
        cfg,
        bed.as_ref().map(|b| b.own_node),
        bed_instance,
        &ident,
        exec_host.as_ref(),
    );
    // the accept threads run before READY, so a peer that connects at READY is served
    #[cfg(feature = "bed-file-identity")]
    #[cfg_attr(not(feature = "bed-config-source"), allow(clippy::map_identity))]
    let rpc_acceptor = crate::acceptor::ProcessCtx::new(
        ident,
        &cfg.rpc_socket(),
        cfg.topology.clone(),
        meta,
        crate::acceptor::PeerRule::SameUid,
    )
    .map_err(|e| internal("nvrpc/1 acceptor", e))
    .map(|ctx| {
        #[cfg(feature = "bed-config-source")]
        let ctx = match bed_instance {
            Some(i) => ctx.with_instance(i),
            None => ctx,
        };
        #[cfg(feature = "bed-config-source")]
        let ctx = match &exec_host {
            Some(h) => ctx.with_exec(Arc::clone(h) as Arc<dyn crate::acceptor::ExecServe>),
            None => ctx,
        };
        #[cfg(feature = "bed-config-source")]
        let ctx = match &c4_peers {
            Some((p, _)) => ctx.with_storage_peers(Arc::clone(p)),
            None => ctx,
        };
        // WP-D3-17 L2: the decision refresh polls the agent
        ctx.with_agent(agent.clone())
    })
    .and_then(|ctx| {
        let ctx = Arc::new(ctx);
        // S4.32 S5 part 3: a bed whose config binds servers writes its bound copies through the copier, which dials its
        // peers as this acceptor's identity
        #[cfg(feature = "bed-config-source")]
        wire_copier(
            cfg,
            bed.as_ref().map(|b| b.own_node),
            bed_instance,
            &ctx,
            exec_host.as_ref(),
            c4_peers.as_ref().map(|(_, set)| set),
        )?;
        spawn_acceptors(
            rpc_listener,
            ctx,
            cfg.rpc_tcp.as_ref().map(|t| (t, cfg.compat_profile)),
        )
    });
    // S4.2: the product META host's broker server, taken before the acceptor consumes the product start
    #[cfg(feature = "provider-cp-019")]
    let product_broker = product.as_ref().and_then(|p| p.broker.clone());
    // S1.23 P3b: a product build with `[identity.store]` runs the nvrpc/1 acceptor on its product identity, admitting
    // only the nvstx-lb account's uid; without one it has no identity, so it accepts and closes (XO D2, fail closed)
    #[cfg(not(feature = "bed-file-identity"))]
    let rpc_acceptor: Result<Box<dyn std::any::Any + Send>, StartError> = match product {
        Some(p) => p.into_acceptor(
            &cfg.rpc_socket(),
            rpc_listener,
            agent.clone(),
            cfg.rpc_tcp.as_ref().map(|t| (t, cfg.compat_profile)),
        ),
        // S5.6-3a: storage.rpc admits peers by storage's own identity; without one there is nothing to serve it with
        None if cfg.rpc_tcp.is_some() => Err(StartError::Config(
            "storage.rpc ([net]) needs [identity.store]".to_owned(),
        )),
        None => CloseAcceptor::spawn("rpc", rpc_listener)
            .map(|a| Box::new(a) as Box<dyn std::any::Any + Send>),
    };
    let acceptors = match (
        rpc_acceptor,
        CloseAcceptor::spawn("payload", Arc::clone(&payload.fd)),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            rpc.unlink();
            payload.file.unlink();
            return Err(e);
        }
    };
    // S4.2 c: storage.broker.local (SEAM-12 0x0026) beside the META host, bound before READY; a refusal stops the
    // start like the other listeners'. The bed's META host on the bed path; (XO MAJOR, 17 November 2026) the product
    // META host in a default or generic build, so the agent's broker routes answer in every shipped build. No META
    // host, no socket: the agent's routes stay 503 (fail closed)
    #[cfg(feature = "provider-cp-019")]
    let broker = {
        #[cfg(feature = "bed-config-source")]
        let bed_broker = bed
            .as_ref()
            .map(|b| Arc::clone(&b.host) as Arc<dyn crate::broker::BrokerServe>);
        #[cfg(not(feature = "bed-config-source"))]
        let bed_broker: Option<Arc<dyn crate::broker::BrokerServe>> = None;
        match bed_broker.or(product_broker) {
            Some(serve) => match crate::broker::BrokerListener::start(&cfg.runtime_dir, serve) {
                Ok(l) => Some(l),
                Err(e) => {
                    drop(acceptors);
                    rpc.unlink();
                    payload.file.unlink();
                    return Err(StartError::Internal(format!("broker socket: {e}")));
                }
            },
            None => None,
        }
    };
    // S4.18 T2-0 (SEAM-24 §3.6): CP-005's nvpv/1 session, dialled and held on its own thread in every build (bed and
    // product start alike); without `[recovery_provider]` nothing is dialled and no thread runs, and a refused dial or
    // HELLO is logged, never a refused start. Held until this function returns, when its thread sends SHUTDOWN
    let _recovery = crate::recovery_host::RecoveryHost::start_serving(
        cfg.recovery_provider.as_ref(),
        recovery_methods,
    );
    // S4.18 T2-1d-3b: `POST N/backups` starts its builds on this session (weakly held: this handle still ends it)
    #[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
    if let (Some(runs), Some(session)) = (&backup_runs, &_recovery) {
        runs.attach(session);
    }
    // step 7: READY only now, with both listeners bound (SEAM-19 §3.5 L547)
    let heartbeat = Arc::new(AtomicU64::new(0));
    let _watchdog = match watchdog_interval(|k| std::env::var(k).ok()) {
        Some(interval) => {
            let seen = Arc::clone(&heartbeat);
            let last = AtomicU64::new(u64::MAX);
            // alive only while the serve loop's tick advances between two pings
            Some(
                spawn_watchdog(notifier.clone(), interval, move || {
                    let now = seen.load(Ordering::Relaxed);
                    now != last.swap(now, Ordering::Relaxed)
                })
                .map_err(|e| internal("watchdog", e))?,
            )
        }
        None => None,
    };
    if let Err(e) = notifier.ready() {
        drop(acceptors);
        rpc.unlink();
        payload.file.unlink();
        return Err(internal("READY=1", e));
    }
    // a READY storage that serves nothing must say so (plan §9.1 M9)
    #[cfg(feature = "bed-file-identity")]
    let base = if serves_meta {
        "bed nvrpc/1 acceptor; C2 META served from the bed metadata source (bed only)"
    } else {
        "bed nvrpc/1 acceptor (no method served before D9-1)"
    };
    // the node mode storage runs under is visible in STATUS (pilot shortcut 7b.3 (1))
    let base = format!("{base}; {}", node.status_text());
    tracing::info!(rpc = %rpc.path.display(), payload = %payload.file.path.display(), "ready (local startup)");
    // S5.10 task 3 (SEAM-09 §3.17): the payload pool bytes gauge, one log line per change, from READY on
    crate::registered_bytes::spawn();
    // D9 E2b: the open pass starts only now, after READY=1, on the read runtime; the step-8 loop never waits for it
    #[cfg(feature = "bed-config-source")]
    let mut open = match (&bed, read) {
        (Some(b), Some(h)) => Some(crate::pools::bed_opening(
            &cfg.pools,
            cfg.bed_plain_pools,
            cfg.small_record_lanes,
            cfg.large_record_lanes,
            cfg.data_io,
            cfg.drive_writers,
            cfg.drive_threads,
            b,
            h,
            exec_host
                .clone()
                .map(|e| e as Arc<dyn crate::exec::serve::DataSink>),
        )),
        _ => None,
    };
    // P7/P7b: a product build opens its configured pools on the main runtime against the rows of the catalog the
    // start accepted, each checked against the product identity's own node; without a catalog every mount is refused
    // before the host is read
    #[cfg(all(not(feature = "bed-config-source"), feature = "provider-cp-014"))]
    let mut open = {
        #[cfg(feature = "provider-cp-019")]
        let rows = product_rows;
        #[cfg(not(feature = "provider-cp-019"))]
        let rows = crate::pools::CatalogPoolRows::NONE;
        // q192 G5 PR3: with an exec server (the only opening that hosts a pool), the infrastructure Pool 0x08 records
        // are read once, here, over the shared authority, and registered beside the catalog's rows (a disagreement
        // refuses that pool; an unreadable record set refuses every pool). Without one the pools stay unhosted, and the
        // catalog's rows alone are checked
        #[cfg(feature = "data-path")]
        let rows = match &product_sink {
            Some((meta, _)) => {
                rows.with_records(crate::pools::read_pool_records(meta.authority()).await)
            }
            None => rows,
        };
        // P3b-2 S5: with an exec server, the GET engine on the read runtime over the shared authority, handed to the
        // exec server (`DataSink::hosted`: its crash replay, then the data path); without one the pools stay unhosted
        #[cfg(feature = "data-path")]
        let host: crate::pools::ProductHost = match (product_sink, read) {
            (Some((meta, sink)), Some(read)) => Box::new(
                crate::pools::GetHost::new(meta, read)
                    .with_drive_writers(cfg.drive_writers)
                    // S6.27: the writer threads per drive (`drive_threads`, absent: 4)
                    .with_drive_threads(cfg.drive_threads)
                    .with_sink(Some(sink)),
            ),
            (sink, read) => {
                if sink.is_some() {
                    tracing::error!(
                        err.code = "ERR_INTERNAL",
                        "storage: no read runtime for the product exec server; its pool stays unhosted"
                    );
                }
                drop(read);
                Box::new(crate::pools::Unhosted)
            }
        };
        #[cfg(not(feature = "data-path"))]
        let host: crate::pools::ProductHost = {
            drop(read);
            Box::new(crate::pools::Unhosted)
        };
        // S6.29: the data I/O keys are data-path keys; a build without a data path keeps CP-014's default
        #[cfg(feature = "data-path")]
        let data_io = cfg.data_io;
        #[cfg(not(feature = "data-path"))]
        let data_io = nv_stx_cp_014_xfs_store::data_io::DataIo::default();
        Some(crate::pools::product_opening(
            &cfg.pools,
            tokio::runtime::Handle::current(),
            rows,
            product_node,
            cfg.small_record_lanes,
            cfg.large_record_lanes,
            data_io,
            host,
        ))
    };
    #[cfg(all(not(feature = "bed-config-source"), not(feature = "provider-cp-014")))]
    let mut open: Option<engines::NoOpen> = {
        drop(read);
        None
    };
    if open.is_none() {
        tracing::info!(
            "storage: no pool registration source in this build or configuration; no pool is opened (the role reads pools_not_open)"
        );
    }
    // step 8
    // the STATUS line is sent on each readiness change, and again on the next beat after the time part, (WP-D3-17
    // L2b) the revocation feed's advisories, (S6.24 V3 (c)) the kept-version part or (S4.32 S5m) the cross-server PUT
    // counters change
    let last_ready = std::sync::Mutex::new(None::<DataReady>);
    let feed_part = || {
        crate::acceptor::advisory_status(
            &feed,
            audit_spool_unavailable,
            rows_lost
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Relaxed)),
        )
    };
    let last_feed = std::sync::Mutex::new(feed_part());
    let feed_changed = || {
        let now = feed_part();
        let mut last = last_feed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = *last != now;
        *last = now;
        changed
    };
    // S6.24 V3 (c): a replay floor held by a kept versioned PUT, counts only (empty while none is kept)
    #[cfg(feature = "data-path")]
    let kept_part = crate::exec::bench_ack::kept_floor_status;
    #[cfg(not(feature = "data-path"))]
    let kept_part = String::new;
    let last_kept = std::sync::Mutex::new(kept_part());
    let kept_changed = || {
        let now = kept_part();
        let mut last = last_kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = *last != now;
        *last = now;
        changed
    };
    // S4.32 S5m: the cross-server PUT counters (`exec::protection_metrics`), resent on the next beat after any changes
    #[cfg(feature = "data-path")]
    let counters_now = crate::exec::protection_metrics::snapshot;
    #[cfg(feature = "data-path")]
    let last_counters = std::sync::Mutex::new(counters_now());
    #[cfg(feature = "data-path")]
    let counters_changed = || {
        let now = counters_now();
        let mut last = last_counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = *last != now;
        *last = now;
        changed
    };
    #[cfg(not(feature = "data-path"))]
    let counters_changed = || false;
    let send_status = |now: &DataReady| {
        let head = format!(
            "{base}; {}{}{}",
            time_status.text(),
            feed_part(),
            kept_part()
        );
        // the counters part takes what the notifier's limit leaves after the rest of the line (folded or left out
        // when short, never a refused STATUS)
        #[cfg(feature = "data-path")]
        let head = {
            let rest = engines::status_text(&head, now).len();
            let budget = nv_stx_runtime::notify::MAX_STATUS_BYTES.saturating_sub(rest);
            let part = counters_now().status_part(budget);
            format!("{head}{part}")
        };
        let line = engines::status_text(&head, now);
        let _ = notifier.status(&line);
    };
    let _hosted = serve_until_stop(
        &mut signals,
        &mut open,
        cfg.pools.len(),
        &mut |now| {
            let _ = time_status.take_changed();
            send_status(now);
            *last_ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(now.clone());
        },
        &|| {
            heartbeat.fetch_add(1, Ordering::Relaxed);
            // both are read every beat, so neither change is lost behind the other
            let (time_moved, feed_moved, kept_moved, counters_moved) = (
                time_status.take_changed(),
                feed_changed(),
                kept_changed(),
                counters_changed(),
            );
            if time_moved || feed_moved || kept_moved || counters_moved {
                let last = last_ready
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                if let Some(now) = last {
                    send_status(&now);
                }
            }
        },
    )
    .await;
    // step 9: STOPPING=1, stop accepting (a Ready nvrpc/1 session gets its GOAWAY within one poll slice, plan §3
    // step 8), then remove only our own socket files
    let _ = notifier.stopping();
    drop(acceptors);
    // S6.23 planned leave (S6.22 design §5.2): the listeners are closed, so this node's pending one-sync publications
    // get a bounded time to land and its window rows stop holding buckets on the other nodes (before the broker stops:
    // the rows are written through it). A process that keeps no rows does nothing (S6.29-P4a: a multi-holder product
    // start keeps them too; a single-holder one keeps none)
    #[cfg(feature = "data-path")]
    let _ = tokio::task::spawn_blocking(crate::exec::node_window::leave_at_stop).await;
    // S3.4 (SEAM-25 owner condition (b)): the product binding resolver's supervisors are stopped and joined before the
    // final seal, so no binding call counts after it
    #[cfg(feature = "data-path")]
    let final_meters = match product_plugin_work {
        Some((resolver, meters)) => {
            let _ =
                tokio::task::spawn_blocking(move || resolver.stop_all(RESOLVER_STOP_JOIN)).await;
            meters
        }
        None => None,
    };
    // s39cp8: the bed resolver's workers are stopped and joined too
    #[cfg(all(
        feature = "dev-failpoints",
        feature = "dev-worker",
        feature = "dev-gate",
        feature = "bed-config-source"
    ))]
    if let Some(resolver) = bed_resolver {
        let _ = tokio::task::spawn_blocking(move || resolver.stop_all(RESOLVER_STOP_JOIN)).await;
    }
    // the process has ONE producer (owner condition (a)): the product resolver's, else the dev worker's
    #[cfg(feature = "dev-worker")]
    let final_meters = final_meters.or_else(|| plugin_meters.clone());
    // S3.4 T7 follow-up M1: the plugin-work producer's `final` checkpoints, once the listeners are closed (SEAM-25 §3.9
    // rule 3); sealed, logged and discarded unappended (owner ruling B1)
    #[cfg(feature = "data-path")]
    if let Some(m) = &final_meters {
        crate::plugin_metering::drain(m);
    }
    #[cfg(feature = "provider-cp-019")]
    if let Some(b) = broker {
        b.stop();
    }
    rpc.unlink();
    payload.file.unlink();
    Ok(())
}

/// S3.4: the longest step 9 waits for in-flight binding calls before the plugin-work producer's final seal.
#[cfg(feature = "data-path")]
const RESOLVER_STOP_JOIN: Duration = Duration::from_secs(2);

/// Where step 8 hears a stop: the service's signals (a channel in tests).
pub(crate) trait StopSource {
    /// The next stop or reload; `None` when the source is gone.
    fn next_stop(&mut self) -> impl std::future::Future<Output = Option<SignalEvent>>;
}

impl StopSource for ShutdownSignals {
    fn next_stop(&mut self) -> impl std::future::Future<Output = Option<SignalEvent>> {
        self.next()
    }
}

/// Step 8: serve until a stop. The role's data readiness (SEAM-19 INV-DEP-31: its own signal, never READY=1) comes from
/// the bridge, and each change goes to `status` (STATUS text only, held in this process until the supervisor channel,
/// WP-M0-08 task 5). The open pass (`open`) is one arm of the loop, never awaited before it (D9 E2b, §7 M1): when every
/// pool is open and hosted, the bridge is respawned with `pools_open` and the engine's health (the old bridge ends
/// when its receiver is dropped). A stop aborts a pass in flight. Returns what the hosting keeps alive.
pub(crate) async fn serve_until_stop<S: StopSource, O: OpenDriver>(
    stop: &mut S,
    open: &mut O,
    configured_pools: usize,
    status: &mut dyn FnMut(&DataReady),
    beat: &dyn Fn(),
) -> Option<Box<dyn std::any::Any + Send>> {
    let role = |pools_open| engines::RoleFacts {
        configured_pools,
        pools_open,
    };
    let (mut data_ready, mut bridge) =
        engines::spawn_readiness_bridge(role(false), engines::Sources::none());
    status(&data_ready.borrow_and_update());
    let mut hosted = None;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    // The bridge holds its sender while this receiver lives, so `changed` errs only if the bridge task died; the arm is
    // then switched off (a dropped sender makes `changed` ready at once, which would spin this loop)
    let mut readiness_live = true;
    loop {
        tokio::select! {
            changed = data_ready.changed(), if readiness_live => match changed {
                Ok(()) => status(&data_ready.borrow_and_update()),
                Err(_) => {
                    readiness_live = false;
                    tracing::error!(err.code = "ERR_INTERNAL", "data readiness bridge ended; STATUS keeps its last text");
                }
            },
            h = open.next() => {
                let engines::Hosted { sources, keep } = h;
                (data_ready, bridge) = engines::spawn_readiness_bridge(role(true), sources);
                hosted = Some(keep);
                readiness_live = true;
                status(&data_ready.borrow_and_update());
            },
            ev = stop.next_stop() => match ev {
                Some(SignalEvent::Stop(sig)) => {
                    tracing::info!(?sig, "stop requested");
                    break;
                }
                Some(SignalEvent::Reload) => tracing::info!("SIGHUP ignored: storage has no reload"),
                None => break,
            },
            _ = tick.tick() => beat(),
        }
    }
    open.abort();
    drop(bridge);
    hosted
}

/// (S4.32 S5) The C4 storage peers of `cfg`'s `[[storage_peers]]`: `None` (nothing opens) when the list is empty or
/// the start has no exec host, node, instance or exec identity; otherwise this node's inbound C4 target over its exec
/// host's data path, admitting a configured peer only while the admitted set fed from the writer lease's `0x22` reads
/// shows it Active (empty until the first read: fail closed).
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
fn c4_storage_peers(
    cfg: &StorageConfig,
    own_node: Option<[u8; 16]>,
    instance: Option<nv_stx_types::topology::InstanceRef>,
    ident: &crate::acceptor::Identity,
    exec_host: Option<
        &Arc<
            crate::exec::serve::ExecHost<nv_stx_cp_019_tikv_metadata::bed_source::SharedBedSource>,
        >,
    >,
) -> Option<(
    Arc<crate::acceptor::storage_peer::StoragePeers>,
    Arc<crate::acceptor::peer_admitted::PeerAdmittedSet>,
)> {
    if cfg.storage_peers.is_empty() {
        return None;
    }
    let opened = (|| {
        let host = exec_host?;
        let own = nv_stx_types::id::NodeId::from_bytes(own_node?).ok()?;
        let (service, digest) = ident.exec_service()?;
        Some((host, own, instance?, service, digest))
    })();
    let Some((host, own, instance, service, digest)) = opened else {
        tracing::error!(
            key = crate::config::STORAGE_PEERS_KEY,
            "S4.32 S5: storage_peers is set but this start has no exec host, node, instance or exec identity; no C4 \
             peer is served"
        );
        return None;
    };
    let configured: Vec<nv_stx_types::id::NodeId> =
        cfg.storage_peers.iter().map(|p| p.node).collect();
    let set = Arc::new(crate::acceptor::peer_admitted::PeerAdmittedSet::default());
    {
        let (set, configured) = (Arc::clone(&set), configured.clone());
        host.set_peer_feed(Box::new(move |rec| {
            set.refresh_configured(rec, &own, &configured);
        }));
    }
    let target = crate::exec::peer_stage::PeerTarget::new(
        own,
        instance,
        digest,
        service.admission,
        host.c4_stage_host(),
    )
    // S4.32 S6r M1: each stage pins its records against this node's reclaimer until abandoned or its time ends
    .with_pins(host.stage_pins());
    tracing::warn!(
        peers = configured.len(),
        "S4.32 S5 (INTERIM, bed): storage_peers opens this node's C4 target to its configured peers, each admitted only \
         while 0x22 shows it Active"
    );
    let peers = Arc::new(crate::acceptor::storage_peer::StoragePeers::new(
        configured,
        Arc::clone(&set),
        Arc::new(crate::acceptor::storage_peer::BlockingTarget {
            target,
            rt: tokio::runtime::Handle::current(),
        }),
    ));
    Some((peers, set))
}

/// (S4.32 S5 part 3) Each copied PUT's C4 budget (every stage, re-place and abandon of it), and one dial's bound.
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
const COPIER_PUT_BUDGET_MS: u64 = 30_000;
#[cfg(feature = "bed-config-source")]
const COPIER_CONNECT_MS: u64 = 5_000;

/// (S4.32 S5 part 3) Wires the bed's cross-server copies: with `[[storage_peers]]` (C4 opened, `admitted` its 0x22-fed
/// set) AND `server` labels on this node and every peer, the exec host's W1 pin reads [`BedServers`] (the labelled
/// binding), and bound copies placements (C3, D2) are written through a [`Copier`] whose lanes dial each peer under its
/// E-08 grant (the egress funnel, `ProductionPolicy`) as this acceptor's identity (`ctx`), with the target-chosen
/// allocation marker. Without labels nothing is wired (every PUT keeps case U).
///
/// MED-C (XO, S5 part 3 review): with labels, a start that cannot wire the copier (no exec host, node, instance or C4
/// target, no dial identity, no peer) REFUSES with a config error naming the cause, never running case U under a
/// config that binds servers (an S6.26 OUTCOME must never count single-copy writes as copies).
///
/// [`BedServers`]: crate::exec::bed_servers::BedServers
/// [`Copier`]: crate::exec::copier::Copier
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
pub(crate) fn wire_copier(
    cfg: &StorageConfig,
    own_node: Option<[u8; 16]>,
    instance: Option<nv_stx_types::topology::InstanceRef>,
    ctx: &Arc<crate::acceptor::ProcessCtx>,
    exec_host: Option<
        &Arc<
            crate::exec::serve::ExecHost<nv_stx_cp_019_tikv_metadata::bed_source::SharedBedSource>,
        >,
    >,
    admitted: Option<&Arc<crate::acceptor::peer_admitted::PeerAdmittedSet>>,
) -> Result<(), StartError> {
    let Some(bed) = copier_binding(
        cfg,
        own_node,
        instance,
        ctx,
        admitted,
        Arc::new(nv_stx_net::egress::ProductionPolicy),
    )?
    else {
        return Ok(());
    };
    let host = exec_host.ok_or_else(|| copier_refused("this start serves no exec data path"))?;
    host.set_cross_server(bed);
    tracing::warn!(
        peers = cfg.storage_peers.len(),
        "S4.32 S5 (INTERIM, bed): server labels bind this node and its storage_peers; bound copies (C3, D2) are written \
         through the cross-server copier and acknowledged two-sync"
    );
    Ok(())
}

/// MED-C: the start refusal of a config that binds servers when the copier cannot be wired, naming `cause`.
#[cfg(feature = "bed-config-source")]
fn copier_refused(cause: &str) -> StartError {
    StartError::Config(format!(
        "S4.32 S5: server labels bind this node's copies, but {cause}; refusing to start (a labelled bed never runs \
         single-copy case U)"
    ))
}

/// [`wire_copier`]'s binding, under the egress `policy` its lanes dial through (the start's is `ProductionPolicy`):
/// `Ok(None)` without labels (case U); with them the [`BedServers`] whose copier is set, or the refusal naming why it
/// cannot be built.
///
/// [`BedServers`]: crate::exec::bed_servers::BedServers
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
pub(crate) fn copier_binding(
    cfg: &StorageConfig,
    own_node: Option<[u8; 16]>,
    instance: Option<nv_stx_types::topology::InstanceRef>,
    ctx: &Arc<crate::acceptor::ProcessCtx>,
    admitted: Option<&Arc<crate::acceptor::peer_admitted::PeerAdmittedSet>>,
    policy: Arc<dyn nv_stx_net::egress::EgressPolicy + Send + Sync>,
) -> Result<Option<Arc<crate::exec::bed_servers::BedServers>>, StartError> {
    use crate::acceptor::peer_dial::{DialConnector, PeerDirectory};
    use crate::exec::copier::{Copier, TargetChosenAllocations, default_tuning};
    // the config refuses a half-labelled peer list at load, so the node's own label decides
    if cfg.server.is_none() {
        tracing::info!("S4.32 S5: no server labels; no server binding, every PUT takes case U");
        return Ok(None);
    }
    if cfg.storage_peers.is_empty() {
        return Err(copier_refused(
            "no storage_peers entry names a peer to copy to",
        ));
    }
    let own = own_node
        .and_then(|n| nv_stx_types::id::NodeId::from_bytes(n).ok())
        .ok_or_else(|| copier_refused("this start has no own node"))?;
    let instance = instance.ok_or_else(|| copier_refused("this start has no bed instance"))?;
    let admitted = admitted
        .ok_or_else(|| copier_refused("this node's C4 target (storage_peers) did not open"))?;
    let bed = crate::exec::bed_servers::BedServers::from_config(own, cfg, Arc::clone(admitted))
        .ok_or_else(|| copier_refused("the server binding did not build"))?;
    let me = ctx
        .dial_identity(Arc::clone(admitted))
        .map_err(|e| copier_refused(&e))?;
    let directory = PeerDirectory::new(
        cfg.storage_peers.iter().map(|p| (p.node, p.addr)).collect(),
        nv_stx_types::generation::ConfigGeneration::FIRST,
    );
    let copier = Copier::new(
        own,
        instance,
        Box::new(move |_peer| {
            Box::new(DialConnector::new(
                me.clone(),
                directory.clone(),
                Arc::clone(&policy),
                COPIER_CONNECT_MS,
            )) as Box<dyn crate::exec::peer_client::PeerConnector + Send>
        }),
        default_tuning(),
        Arc::new(TargetChosenAllocations),
        COPIER_PUT_BUDGET_MS,
    );
    bed.set_copier(Arc::new(copier));
    Ok(Some(Arc::new(bed)))
}

#[cfg(test)]
mod rt_workers_tests {
    use std::num::NonZeroUsize;

    use super::{MAX_RT_WORKERS, rt_workers};

    /// D37 MinIO follow-up item 7: the main runtime takes one worker per core up to 8, and 8 when the core count is
    /// unknown; a host with fewer cores keeps one per core.
    #[test]
    fn the_main_runtime_takes_one_worker_per_core_up_to_eight() {
        let n = |x: usize| NonZeroUsize::new(x).unwrap();
        assert_eq!(rt_workers(Some(n(64))), n(8), "a 64-core builder");
        assert_eq!(rt_workers(Some(n(8))), n(8), "the lab card");
        assert_eq!(
            rt_workers(Some(n(4))),
            n(4),
            "a smaller host keeps one per core"
        );
        assert_eq!(rt_workers(None), n(8), "unknown");
        assert_eq!(MAX_RT_WORKERS, n(8));
    }
}
