//! S4.18 T2: nv-stx-storage's `nvpv/1` session to CP-005, the host side of `nv-stx.recovery.v1` (SEAM-24 §3.6;
//! SEAM-16 §3.19.2, §3.19.5; OD-BAK-20 = OD-EXT-29 (a)).
//!
//! With `[recovery_provider]` configured, the start spawns one thread, which dials CP-005's socket (SEAM-12 0x0062,
//! `providers/cp-005/nvpv.sock`) with `SO_PASSCRED`, runs the `HELLO` through `provider_channel::host` against the
//! admitted release digest, the family `nv-stx.recovery.v1` 1.x and CP-005's account (proved from the `HELLO`'s own
//! `SCM_CREDENTIALS`, as nv-stx-agent proves its providers), and then owns the [`HostSession`]:
//! - it answers CP-005's `REQUEST`s. A method in the family's `host_methods[]`
//!   ([`nv_stx_backup::recovery_family::HOST_METHODS`]) goes to the [`RecoveryMethods`] the start was given
//!   (T2-1c-2: storage's `crate::recovery_methods` over its exec server; [`PlannedMethods`], every one
//!   `ERR_FEATURE_PLANNED`, in a start that builds no exec server); any other method is answered
//!   `ERR_UNSUPPORTED` by `HostSession::next_request` and logged. SEAM-16 §3.19.5 names that status `EXT_UNSUPPORTED`,
//!   which `ext.v1.toml` does not register, so the registered `ERR_UNSUPPORTED` stays and the gap stays open;
//! - it sends the kernel's `BuildCheckpoint` `DISPATCH`es, which a [`RecoveryHost`] handle queues (bounded), and
//!   serves the provider's nested `REQUEST`s while one is open, the same way.
//!
//! Event-driven (T2-1a): the idle thread blocks in one `poll` with no timeout on a clone of the session's stream and
//! on a wake pair. A queued dispatch and the last handle's drop write one byte to the wake pair; a provider frame or
//! hang-up makes the session descriptor readable. An idle session costs no wakeup.
//!
//! When the session ends (provider gone, protocol error) or the dial or `HELLO` is refused (logged, never the
//! digest), the thread redials after a jittered backoff from 1 s doubling to 30 s ([`RECONNECT`]), one timed wait on
//! the wake pair, so the last handle's drop ends it at once. Storage's start never fails because of it. Absent
//! config: nothing is dialled and no thread is spawned.
//!
//! The family declares `session_secret = true` (SEAM-16 §3.19.2,
//! [`nv_stx_backup::recovery_family::SESSION_SECRET_DECLARED`]), but `nvpv/1` does not carry one yet (`HELLO_ACK`
//! field 5 is reserved): the kernel issues the receipts' `binding_mac` itself in T2-1 (ruling R4), so no secret
//! crosses this session.
#![allow(
    clippy::result_large_err,
    reason = "the errors are provider_channel's own ChannelError, returned as host.rs returns it; one per backup \
              dispatch, never on a data path"
)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_backup::recovery_family::{
    BUILD_CHECKPOINT, EXPORT, FAMILY_ID, FAMILY_MAJOR, HOST_METHODS, STAGE_RESTORE,
};
use nv_stx_errors::backoff::{BackoffPolicy, Jitter};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_extension_api::provider_channel::host::{
    ChannelError, Dialled, DispatchIds, DispatchReply, FamilyRef, HostMethods, HostSession,
    Incoming, NestedAnswer, NestedRequest, ProviderExpectation, Timeouts,
};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;

use crate::config::RecoveryProviderConfig;

/// The status of every declared host method until T2-1c serves it (SEAM-20 `ERR_FEATURE_PLANNED`).
pub(crate) const PLANNED: &str = "ERR_FEATURE_PLANNED";

/// How many kernel dispatches may wait for the session thread; one more is refused, never blocked on.
pub(crate) const QUEUE: usize = 8;

/// How long `next_request` may wait for a frame's first byte once `poll` said the session is readable (it is there).
const FRAME_READY: Duration = Duration::from_millis(100);

/// The bound on reading one provider frame once its first byte arrived.
const FRAME_WITHIN: Duration = Duration::from_secs(5);

/// How long CP-005 may take to close after `SHUTDOWN`, when the last handle is dropped.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// The redial backoff after a refused dial or `HELLO` or an ended session: 1 s doubling to 30 s, ±20 %, unbounded
/// attempts (the bound is the rate). SEAM-20 §3.12 has no named profile for a provider session's redial; this is
/// `con.channel_reconnect`'s shape with `tel.reconnect`'s 30 s cap, and the gap is reported, not settled here.
pub(crate) const RECONNECT: BackoffPolicy = BackoffPolicy {
    initial: Duration::from_secs(1),
    multiplier: 2,
    cap: Duration::from_secs(30),
    max_attempts: u32::MAX,
    jitter: Jitter::Proportional { pct: 20 },
};

/// Where the session is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionState {
    /// The thread is dialling or in the `HELLO`.
    Dialling,
    /// The `HELLO` passed and `nv-stx.recovery.v1` is negotiated.
    Open,
    /// The dial or `HELLO` failed, or the session ended; the thread waits out its backoff before it redials.
    Absent,
}

const DIALLING: u8 = 0;
const OPEN: u8 = 1;
const ABSENT: u8 = 2;

/// The kernel's side of the family's host methods (SEAM-24 §3.6 `RecoveryHost`), called on the session thread for
/// each provider `REQUEST` of a declared method, outside or inside an open `DISPATCH`.
pub(crate) trait RecoveryMethods: Send + Sync {
    /// Answers `method` (one of [`HOST_METHODS`]) with its family body, or a registered code.
    ///
    /// # Errors
    /// The registered code the `RESPONSE` carries.
    fn handle(&self, method: u16, body: &[u8]) -> Result<Vec<u8>, ErrorCode>;

    /// (S4.18 T4-3d) Answers `method` for the admitted session `admission`: the session thread calls this for every
    /// `REQUEST`. Only the restore stage methods read the admission; every other method is [`Self::handle`].
    ///
    /// # Errors
    /// The registered code the `RESPONSE` carries.
    fn handle_admitted(
        &self,
        admission: &SessionAdmission,
        method: u16,
        body: &[u8],
    ) -> Result<Vec<u8>, ErrorCode> {
        let _ = admission;
        self.handle(method, body)
    }
}

/// (S4.18 T4-3d; the SEAM-13 owner's ruling 2) What the open session proved about CP-005 in its `HELLO`: the admitted
/// release digest and the account from the `HELLO`'s own `SCM_CREDENTIALS`, with the peer's pid, under a session epoch
/// that is new for every session this process opens. Built only by [`open`], after `handshake_dialled` passed and the
/// session's credentials were checked; no other code can make one, so a restore stage method reached any other way
/// has no admission to present.
// SEAM-16 INV-EXT-80: SEAM-13 interim: provider admission = nvpv/1 release digest + SCM_CREDENTIALS uid until SEAM-13 :126 provider identity
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionAdmission {
    epoch: u64,
    release_digest: [u8; 32],
    uid: u32,
    pid: u32,
}

/// The next session epoch (process-wide: the stage leases are process-wide too).
static SESSION_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl SessionAdmission {
    /// The admission of a session whose `HELLO` passed with `release_digest` and `uid` proved, from peer `pid`.
    fn admitted(release_digest: [u8; 32], uid: u32, pid: u32) -> Self {
        Self {
            epoch: SESSION_EPOCH.fetch_add(1, Ordering::Relaxed),
            release_digest,
            uid,
            pid,
        }
    }

    /// The session's epoch: a stage lease adopted under it is this session's only.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The admitted release digest the session's `HELLO` proved.
    pub(crate) fn release_digest(&self) -> [u8; 32] {
        self.release_digest
    }

    /// The account the session's `HELLO` credentials proved.
    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }

    /// The peer's pid at the `HELLO`.
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// A test session's admission (stage method tests drive the methods without a socket).
    #[cfg(test)]
    pub(crate) fn for_test(release_digest: [u8; 32], uid: u32) -> Self {
        Self::admitted(release_digest, uid, std::process::id())
    }
}

/// Every host method answered `ERR_FEATURE_PLANNED` (T2-1c serves them).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PlannedMethods;

impl RecoveryMethods for PlannedMethods {
    fn handle(&self, _method: u16, _body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        Err(err::ERR_FEATURE_PLANNED)
    }
}

/// One kernel dispatch for the session thread, with where its answer goes.
enum Command {
    /// `BuildCheckpoint` ([`BUILD_CHECKPOINT`]), (S4.18 T5-1) `Export` ([`EXPORT`]) or (S4.18 T4-3d) `StageRestore`
    /// ([`STAGE_RESTORE`]), `method`, with its family body.
    BuildCheckpoint {
        method: u16,
        body: Vec<u8>,
        ids: DispatchIds,
        deadline: Duration,
        reply: SyncSender<Result<DispatchReply, ChannelError>>,
    },
}

/// What the handles and the thread share.
#[derive(Debug, Default)]
struct Shared {
    state: AtomicU8,
    /// Set by the last handle's drop: the thread sends `SHUTDOWN` (or leaves its backoff) and ends.
    stop: AtomicBool,
    /// How many times the open session's `poll` returned (the zero-wakeup idle oracle).
    #[cfg(test)]
    wakes: std::sync::atomic::AtomicU64,
}

/// The handle's state; the last clone's drop stops and joins the thread.
#[derive(Debug)]
struct Inner {
    tx: SyncSender<Command>,
    /// The write end of the wake pair (non-blocking).
    wake: UnixStream,
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        poke(&self.wake);
        let thread = self.thread.lock().ok().and_then(|mut t| t.take());
        if let Some(t) = thread {
            let _ = t.join();
        }
    }
}

/// The kernel side's handle on the CP-005 session: cloneable, and alive as long as one clone is. When the last clone is
/// dropped the session thread sends `SHUTDOWN` and ends, and the drop joins it.
#[derive(Clone, Debug)]
pub(crate) struct RecoveryHost {
    inner: Arc<Inner>,
}

/// (S4.18 T2-1d-3b) A handle that does not keep the session alive: the `POST N/backups` handler holds one, so the
/// start's own [`RecoveryHost`] still decides when the session ends.
#[derive(Clone, Debug, Default)]
pub(crate) struct RecoveryHostRef(std::sync::Weak<Inner>);

impl RecoveryHostRef {
    /// The session's handle while one clone of it is alive.
    pub(crate) fn upgrade(&self) -> Option<RecoveryHost> {
        self.0.upgrade().map(|inner| RecoveryHost { inner })
    }
}

impl RecoveryHost {
    /// A [`RecoveryHostRef`] of this session.
    pub(crate) fn downgrade(&self) -> RecoveryHostRef {
        RecoveryHostRef(Arc::downgrade(&self.inner))
    }
}

/// Writes one wake byte; a full pair already holds a pending wake, so `WouldBlock` is success.
fn poke(wake: &UnixStream) {
    let _ = (&*wake).write(&[1]);
}

/// Reads every pending wake byte.
fn drain(wake: &UnixStream) {
    let mut b = [0u8; 64];
    while matches!((&*wake).read(&mut b), Ok(n) if n > 0) {}
}

impl RecoveryHost {
    /// Starts the session thread for `cfg` with [`PlannedMethods`] (tests).
    #[cfg(test)]
    pub(crate) fn start(cfg: Option<&RecoveryProviderConfig>) -> Option<Self> {
        Self::start_serving(cfg, None)
    }

    /// Starts the session thread for `cfg` serving `methods` (S4.18 T2-1c-2: storage's own, over its exec server;
    /// [`PlannedMethods`] in a start without one); `None` (and nothing dialled, no thread) when `cfg` is `None` or the
    /// thread cannot be spawned (logged).
    pub(crate) fn start_serving(
        cfg: Option<&RecoveryProviderConfig>,
        methods: Option<Arc<dyn RecoveryMethods>>,
    ) -> Option<Self> {
        let methods = methods.unwrap_or_else(|| Arc::new(PlannedMethods));
        Self::start_with(cfg, HostSession::dial, methods)
    }

    /// [`RecoveryHost::start`] with the dial and the host methods injected (the real dial is `HostSession::dial`, the
    /// only constructor of a stream the provider's credentials can be read from). The dial runs once per (re)connect.
    pub(crate) fn start_with(
        cfg: Option<&RecoveryProviderConfig>,
        dial: impl FnMut(&Path) -> Result<Dialled, ChannelError> + Send + 'static,
        methods: Arc<dyn RecoveryMethods>,
    ) -> Option<Self> {
        let cfg = cfg?.clone();
        let pair = UnixStream::pair().and_then(|(w, r)| {
            w.set_nonblocking(true)?;
            r.set_nonblocking(true)?;
            Ok((w, r))
        });
        let (wake, wake_rx) = match pair {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(provider = "cp-005", error = %e, "recovery: no wake pair; no backup session");
                return None;
            }
        };
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let shared = Arc::new(Shared::default());
        let thread_shared = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("recovery-host".into())
            .spawn(move || run(&cfg, dial, &rx, &wake_rx, &thread_shared, &*methods));
        let thread = match spawned {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(
                    provider = "cp-005",
                    error = %e,
                    "recovery: the CP-005 session thread did not start; no backup session"
                );
                return None;
            }
        };
        Some(Self {
            inner: Arc::new(Inner {
                tx,
                wake,
                shared,
                thread: Mutex::new(Some(thread)),
            }),
        })
    }

    /// Where the session is now.
    pub(crate) fn state(&self) -> SessionState {
        match self.inner.shared.state.load(Ordering::Acquire) {
            DIALLING => SessionState::Dialling,
            OPEN => SessionState::Open,
            _ => SessionState::Absent,
        }
    }

    /// How many times the open session's `poll` has returned.
    #[cfg(test)]
    fn wakes(&self) -> u64 {
        self.inner.shared.wakes.load(Ordering::SeqCst)
    }

    /// Sends `BuildCheckpoint` with `body` and waits for CP-005's answer within `deadline` (blocking: an async caller
    /// runs it on a blocking task). `ids` is built from the request's `ReconcileRef` (`Operation`, the on-demand
    /// backup's operation).
    ///
    /// # Errors
    /// [`ChannelError::Unavailable`] when there is no open session or the queue is full (nothing sent), and every
    /// failure of `HostSession::dispatch`; a failure after the `DISPATCH` was written carries `ids` (effect unknown).
    pub(crate) fn build_checkpoint(
        &self,
        body: &[u8],
        ids: DispatchIds,
        deadline: Duration,
    ) -> Result<DispatchReply, ChannelError> {
        self.send(BUILD_CHECKPOINT, body, ids, deadline)
    }

    /// (S4.18 T5-1) Sends `Export` ([`EXPORT`]) with `body` (a `wire::ExportRequest`) and waits for CP-005's answer
    /// within `deadline`, as [`Self::build_checkpoint`] does.
    ///
    /// # Errors
    /// As [`Self::build_checkpoint`].
    pub(crate) fn export(
        &self,
        body: &[u8],
        ids: DispatchIds,
        deadline: Duration,
    ) -> Result<DispatchReply, ChannelError> {
        self.send(EXPORT, body, ids, deadline)
    }

    /// (S4.18 T4-3d) Sends `StageRestore` ([`STAGE_RESTORE`]) with `body` (a `wire::StageRestoreRequest`) and waits for
    /// CP-005's answer within `deadline`, as [`Self::build_checkpoint`] does; CP-005's stager calls the stage host
    /// methods nested in it.
    ///
    /// # Errors
    /// As [`Self::build_checkpoint`].
    pub(crate) fn stage_restore(
        &self,
        body: &[u8],
        ids: DispatchIds,
        deadline: Duration,
    ) -> Result<DispatchReply, ChannelError> {
        self.send(STAGE_RESTORE, body, ids, deadline)
    }

    /// Queues the kernel dispatch `method` and waits for its answer (the three dispatches above).
    fn send(
        &self,
        method: u16,
        body: &[u8],
        ids: DispatchIds,
        deadline: Duration,
    ) -> Result<DispatchReply, ChannelError> {
        // SEAM-16 INV-EXT-39: no session is an explicit refusal, never a silent drop, a wait for a redial or a fallback
        if self.state() != SessionState::Open {
            return Err(ChannelError::Unavailable("no CP-005 session".into()));
        }
        let (reply, answer) = mpsc::sync_channel(1);
        let cmd = Command::BuildCheckpoint {
            method,
            body: body.to_vec(),
            ids,
            deadline,
            reply,
        };
        match self.inner.tx.try_send(cmd) {
            Ok(()) => poke(&self.inner.wake),
            Err(TrySendError::Full(_)) => {
                return Err(ChannelError::Unavailable(
                    "the CP-005 session's dispatch queue is full".into(),
                ));
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err(ChannelError::Unavailable("no CP-005 session".into()));
            }
        }
        // the session thread answers every command it takes: with the dispatch's result, or Unavailable when the
        // session ended before the DISPATCH was written
        answer.recv().unwrap_or_else(|_| {
            Err(ChannelError::Unavailable(
                "the CP-005 session ended before the dispatch was sent".into(),
            ))
        })
    }
}

/// What storage requires of CP-005's `HELLO`.
fn expectation(cfg: &RecoveryProviderConfig) -> ProviderExpectation {
    ProviderExpectation {
        admitted_digest: cfg.release_digest,
        families: vec![FamilyRef {
            id: FAMILY_ID.to_owned(),
            major: FAMILY_MAJOR,
        }],
        // SEAM-16 INV-EXT-80: CP-005's account, from the kernel-checked credentials of its own HELLO
        peer_uid: Some(cfg.provider_uid),
    }
}

/// The registered name `code` is answered with (an unregistered code is a kernel bug, answered `ERR_INTERNAL`).
fn code_name(code: ErrorCode) -> &'static str {
    code.name().unwrap_or("ERR_INTERNAL")
}

fn ended(state: &AtomicU8, why: &str, e: &ChannelError) {
    state.store(ABSENT, Ordering::Release);
    tracing::warn!(
        provider = "cp-005",
        err.code = e.code_name(),
        error = ?e,
        "recovery: {why}; no backup session until the redial"
    );
}

/// Answers every queued command `Unavailable` (nothing was sent): the session is not open.
fn refuse_queued(rx: &Receiver<Command>) {
    while let Ok(Command::BuildCheckpoint { reply, .. }) = rx.try_recv() {
        let _ = reply.send(Err(ChannelError::Unavailable(
            "the CP-005 session ended before the dispatch was sent".into(),
        )));
    }
}

/// One uniform draw for the backoff jitter, from the OS CSPRNG; the lowest delay when it fails (only the spread is
/// lost, never the wait).
fn jitter_draw() -> u64 {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 8];
    if SystemRandom::new().fill(&mut b).is_err() {
        return 0;
    }
    u64::from_le_bytes(b)
}

/// Waits `delay` on the wake pair alone; `false` when the last handle was dropped (the thread then ends). A wake byte
/// without the stop (a dispatch that raced the session's end) is drained, its command refused, and the wait goes on.
fn backoff(wake: &UnixStream, rx: &Receiver<Command>, delay: Duration, shared: &Shared) -> bool {
    let until = Instant::now() + delay;
    while !shared.stop.load(Ordering::Acquire) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        let t = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut fds = [PollFd::new(wake, PollFlags::IN)];
        match rustix::event::poll(&mut fds, Some(&t)) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => {
                drain(wake);
                refuse_queued(rx);
            }
            Err(e) => {
                // never seen on a socket pair; the wait is kept, only its interruption is lost
                tracing::warn!(provider = "cp-005", error = %e, "recovery: backoff poll failed");
                std::thread::sleep(left);
            }
        }
    }
    false
}

/// The session thread: dial and `HELLO`, serve until the session ends, then redial after the backoff, until the last
/// handle is dropped.
fn run(
    cfg: &RecoveryProviderConfig,
    mut dial: impl FnMut(&Path) -> Result<Dialled, ChannelError>,
    rx: &Receiver<Command>,
    wake: &UnixStream,
    shared: &Shared,
    methods: &dyn RecoveryMethods,
) {
    let mut failures: u32 = 0;
    while !shared.stop.load(Ordering::Acquire) {
        shared.state.store(DIALLING, Ordering::Release);
        match open(cfg, &mut dial) {
            Ok((session, watch, family, admission)) => {
                failures = 0;
                shared.state.store(OPEN, Ordering::Release);
                tracing::info!(
                    provider = "cp-005",
                    family = FAMILY_ID,
                    "recovery: CP-005 session open"
                );
                match serve(
                    session, &watch, family, &admission, rx, wake, shared, methods,
                ) {
                    Ok(()) => break,
                    Err(e) => ended(&shared.state, "the CP-005 session ended", &e),
                }
            }
            Err(e) => ended(&shared.state, "the CP-005 dial or HELLO was refused", &e),
        }
        refuse_queued(rx);
        failures = failures.saturating_add(1);
        if !backoff(wake, rx, RECONNECT.delay(failures, jitter_draw()), shared) {
            break;
        }
    }
    shared.state.store(ABSENT, Ordering::Release);
    refuse_queued(rx);
}

/// Dials, keeps a clone of the stream for `poll`, runs the `HELLO`, and (S4.18 T4-3d) records what it proved as the
/// session's [`SessionAdmission`].
fn open(
    cfg: &RecoveryProviderConfig,
    dial: &mut impl FnMut(&Path) -> Result<Dialled, ChannelError>,
) -> Result<(HostSession, UnixStream, u16, SessionAdmission), ChannelError> {
    let dialled = dial(&cfg.socket)?;
    let watch = dialled
        .try_clone_stream()
        .map_err(|e| ChannelError::Unavailable(format!("session stream clone: {e}")))?;
    // SEAM-16 INV-EXT-80: no DISPATCH and no RESPONSE until every HELLO check passed (digest, family, account)
    let session = HostSession::handshake_dialled(dialled, &expectation(cfg), Timeouts::default())?;
    let Some(family) = session.family_index(FAMILY_ID, FAMILY_MAJOR) else {
        // unreachable after a passed HELLO, which accepts only the expected family; refused all the same
        let _ = session.shutdown(SHUTDOWN_GRACE);
        return Err(ChannelError::Unavailable("family not negotiated".into()));
    };
    // SEAM-16 INV-EXT-80: SEAM-13 interim: provider admission = nvpv/1 release digest + SCM_CREDENTIALS uid until SEAM-13 :126 provider identity
    let Some(pid) = session.peer_pid() else {
        // the dialled HELLO checks the account whenever one is expected, so this is unreachable; refused all the same
        let _ = session.shutdown(SHUTDOWN_GRACE);
        return Err(ChannelError::Unavailable(
            "the provider's credentials were not checked".into(),
        ));
    };
    let admission = SessionAdmission::admitted(cfg.release_digest, cfg.provider_uid, pid);
    Ok((session, watch, family, admission))
}

/// Serves one open session: queued dispatches, and provider `REQUEST`s when `watch` is readable. `Ok` when the last
/// handle was dropped (`SHUTDOWN` sent), the error when the session ended.
#[allow(
    clippy::too_many_arguments,
    reason = "the open session's own parts and the thread's shared handles"
)]
fn serve(
    mut session: HostSession,
    watch: &UnixStream,
    family: u16,
    admission: &SessionAdmission,
    rx: &Receiver<Command>,
    wake: &UnixStream,
    shared: &Shared,
    methods: &dyn RecoveryMethods,
) -> Result<(), ChannelError> {
    // SEAM-16 INV-EXT-80 OD-EXT-29: CP-005 may call only the family's declared host methods, on this session
    let declared: Vec<(u16, u16)> = HOST_METHODS.iter().map(|m| (family, *m)).collect();
    loop {
        loop {
            match rx.try_recv() {
                Ok(cmd) => dispatch(&mut session, family, &declared, admission, cmd, methods),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    let _ = session.shutdown(SHUTDOWN_GRACE);
                    return Ok(());
                }
            }
        }
        if shared.stop.load(Ordering::Acquire) {
            // every handle is gone: the process is stopping
            let _ = session.shutdown(SHUTDOWN_GRACE);
            return Ok(());
        }
        // idle: block with no timeout until a provider frame (or hang-up) or a wake byte
        let mut fds = [
            PollFd::new(watch, PollFlags::IN),
            PollFd::new(wake, PollFlags::IN),
        ];
        match rustix::event::poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(e) => return Err(ChannelError::Unavailable(format!("session poll: {e}"))),
        }
        #[cfg(test)]
        shared.wakes.fetch_add(1, Ordering::SeqCst);
        let readable = !fds[0].revents().is_empty();
        if !fds[1].revents().is_empty() {
            drain(wake);
        }
        if readable {
            request(&mut session, &declared, admission, methods)?;
        }
    }
}

/// Sends one queued command and answers its caller.
fn dispatch(
    session: &mut HostSession,
    family: u16,
    declared: &[(u16, u16)],
    admission: &SessionAdmission,
    cmd: Command,
    methods: &dyn RecoveryMethods,
) {
    let Command::BuildCheckpoint {
        method,
        body,
        ids,
        deadline,
        reply,
    } = cmd;
    let mut serve = |req: NestedRequest<'_>| {
        NestedAnswer::Respond(
            methods
                .handle_admitted(admission, req.method, req.body)
                .map_err(code_name),
        )
    };
    let r = session.dispatch_serving(
        family,
        method,
        &body,
        deadline,
        &ids,
        HostMethods {
            methods: declared,
            serve: &mut serve,
        },
    );
    if let Err(e) = &r {
        tracing::warn!(
            provider = "cp-005",
            err.code = e.code_name(),
            error = ?e,
            method,
            "recovery: kernel dispatch failed"
        );
    }
    // the caller may have gone; the answer is then dropped
    let _ = reply.send(r);
}

/// Reads and answers the provider's frame that made the session readable.
fn request(
    session: &mut HostSession,
    declared: &[(u16, u16)],
    admission: &SessionAdmission,
    methods: &dyn RecoveryMethods,
) -> Result<(), ChannelError> {
    match session.next_request(FRAME_READY, FRAME_WITHIN, declared)? {
        Incoming::Idle => {}
        Incoming::Request(req) => {
            let method = req.method;
            let answer = methods.handle_admitted(admission, method, &req.body);
            if let Err(code) = &answer {
                tracing::info!(
                    provider = "cp-005",
                    method,
                    err.code = code_name(*code),
                    "recovery: host method refused"
                );
            }
            session.respond(req, answer.map_err(code_name))?;
        }
        Incoming::Unsupported { family, method } => {
            // SEAM-16 INV-EXT-80: answered ERR_UNSUPPORTED by the session and never served; logged, not audited
            tracing::warn!(
                provider = "cp-005",
                family,
                method,
                "recovery: REQUEST for an undeclared host method refused (ERR_UNSUPPORTED)"
            );
        }
    }
    Ok(())
}

// S4.18 T2-1d-3b: what `POST N/backups` hands an opened ticket to (the session's attempts and its BuildCheckpoint)
#[cfg(feature = "data-path")]
pub(crate) mod runs;

#[cfg(test)]
mod tests;

// S4.18 T2-1d-3b (M3): the create handler, storage's real recovery methods and writer path, and CP-005's real builder
// over a socket
#[cfg(all(test, feature = "provider-cp-019", feature = "data-path"))]
mod e2e_tests;
// S4.18 T5-1: the export open, storage's real export methods and CP-005's real export builder over a socket
#[cfg(all(test, feature = "provider-cp-019", feature = "data-path"))]
mod export_e2e_tests;
