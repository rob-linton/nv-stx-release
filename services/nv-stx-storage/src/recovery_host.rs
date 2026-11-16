//! S4.18 T2-0: nv-stx-storage's `nvpv/1` session to CP-005, the host side of `nv-stx.recovery.v1` (SEAM-24 §3.6;
//! SEAM-16 §3.19.2, §3.19.5; OD-BAK-20 = OD-EXT-29 (a)).
//!
//! With `[recovery_provider]` configured, the start spawns one thread, which dials CP-005's socket (SEAM-12 0x0062,
//! `providers/cp-005/nvpv.sock`) with `SO_PASSCRED`, runs the `HELLO` through `provider_channel::host` against the
//! admitted release digest, the family `nv-stx.recovery.v1` 1.x and CP-005's account (proved from the `HELLO`'s own
//! `SCM_CREDENTIALS`, as nv-stx-agent proves its providers), and then owns the [`HostSession`]:
//! - it answers CP-005's `REQUEST`s. A method in the family's `host_methods[]`
//!   ([`nv_stx_backup::recovery_family::HOST_METHODS`]) is answered [`PLANNED`] until T2-1 serves it; any other method
//!   is answered `ERR_UNSUPPORTED` by `HostSession::next_request` and logged. SEAM-16 §3.19.5 names that status
//!   `EXT_UNSUPPORTED`, which `ext.v1.toml` does not register; T2-0 changes no error code, so it keeps host.rs's
//!   registered `ERR_UNSUPPORTED` (`provider_channel::host::STATUS_UNSUPPORTED`) and the gap stays open;
//! - it sends the kernel's `BuildCheckpoint` `DISPATCH`es, which a [`RecoveryHost`] handle queues (bounded), and
//!   serves the provider's nested `REQUEST`s while one is open, the same way.
//!
//! A failed dial or `HELLO` is logged (`tracing::warn!`, with the reason, never the digest) and the session stays
//! absent; storage's start never fails because of it. There is no reconnect yet (T2-1). Absent config: nothing is
//! dialled and no thread is spawned.
//!
//! The family declares `session_secret = true` (SEAM-16 §3.19.2,
//! [`nv_stx_backup::recovery_family::SESSION_SECRET_DECLARED`]), but `nvpv/1` does not carry one yet (`HELLO_ACK`
//! field 5 is reserved): this session runs without a secret, as main's host does, until T2-1, where `binding_mac`
//! (SEAM-24 §3.9.3) first needs it.
#![allow(
    clippy::result_large_err,
    reason = "the errors are provider_channel's own ChannelError, returned as host.rs returns it; one per backup \
              dispatch, never on a data path"
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::time::Duration;

use nv_stx_backup::recovery_family::{BUILD_CHECKPOINT, FAMILY_ID, FAMILY_MAJOR, HOST_METHODS};
use nv_stx_extension_api::provider_channel::host::{
    ChannelError, Dialled, DispatchIds, DispatchReply, FamilyRef, HostMethods, HostSession,
    Incoming, NestedAnswer, NestedRequest, ProviderExpectation, Timeouts,
};

use crate::config::RecoveryProviderConfig;

/// The status of every declared host method in T2-0 (SEAM-20 `ERR_FEATURE_PLANNED`); T2-1 serves them.
pub(crate) const PLANNED: &str = "ERR_FEATURE_PLANNED";

/// How many kernel dispatches may wait for the session thread; one more is refused, never blocked on.
pub(crate) const QUEUE: usize = 8;

/// How long the idle session thread waits for a provider `REQUEST` before it looks at the kernel's queue again: the
/// longest a queued dispatch waits on an idle session, and five wakeups a second on an idle node.
const POLL: Duration = Duration::from_millis(200);

/// The bound on reading one provider frame once its first byte arrived.
const FRAME_WITHIN: Duration = Duration::from_secs(5);

/// How long CP-005 may take to close after `SHUTDOWN`, when the last handle is dropped.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// Where the session is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionState {
    /// The thread is dialling or in the `HELLO`.
    Dialling,
    /// The `HELLO` passed and `nv-stx.recovery.v1` is negotiated.
    Open,
    /// The dial or `HELLO` failed, or the session ended; there is no reconnect yet (T2-1).
    Absent,
}

const DIALLING: u8 = 0;
const OPEN: u8 = 1;
const ABSENT: u8 = 2;

/// One kernel dispatch for the session thread, with where its answer goes.
enum Command {
    /// `BuildCheckpoint` ([`BUILD_CHECKPOINT`]) with its family body.
    BuildCheckpoint {
        body: Vec<u8>,
        ids: DispatchIds,
        deadline: Duration,
        reply: SyncSender<Result<DispatchReply, ChannelError>>,
    },
}

/// The kernel side's handle on the CP-005 session: cloneable, and alive as long as one clone is. When the last clone is
/// dropped the session thread sends `SHUTDOWN` and ends.
#[derive(Clone, Debug)]
pub(crate) struct RecoveryHost {
    tx: SyncSender<Command>,
    state: Arc<AtomicU8>,
}

impl RecoveryHost {
    /// Starts the session thread for `cfg`; `None` (and nothing dialled, no thread) when `cfg` is `None` or the thread
    /// cannot be spawned (logged).
    pub(crate) fn start(cfg: Option<&RecoveryProviderConfig>) -> Option<Self> {
        Self::start_with(cfg, HostSession::dial)
    }

    /// [`RecoveryHost::start`] with the dial injected (the real one is `HostSession::dial`, the only constructor of a
    /// stream the provider's credentials can be read from).
    pub(crate) fn start_with(
        cfg: Option<&RecoveryProviderConfig>,
        dial: impl FnOnce(&Path) -> Result<Dialled, ChannelError> + Send + 'static,
    ) -> Option<Self> {
        let cfg = cfg?.clone();
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let state = Arc::new(AtomicU8::new(DIALLING));
        let thread_state = Arc::clone(&state);
        let spawned = std::thread::Builder::new()
            .name("recovery-host".into())
            .spawn(move || run(&cfg, dial, &rx, &thread_state));
        if let Err(e) = spawned {
            tracing::warn!(
                provider = "cp-005",
                error = %e,
                "recovery: the CP-005 session thread did not start; no backup session"
            );
            return None;
        }
        Some(Self { tx, state })
    }

    /// Where the session is now.
    pub(crate) fn state(&self) -> SessionState {
        match self.state.load(Ordering::Acquire) {
            DIALLING => SessionState::Dialling,
            OPEN => SessionState::Open,
            _ => SessionState::Absent,
        }
    }

    /// Sends `BuildCheckpoint` with `body` and waits for CP-005's answer within `deadline` (blocking: an async caller
    /// runs it on a blocking task). `ids` is built from the request's `ReconcileRef` (`Operation`, the on-demand
    /// backup's operation).
    ///
    /// # Errors
    /// [`ChannelError::Unavailable`] when there is no session or the queue is full (nothing sent), and every failure of
    /// `HostSession::dispatch`; a failure after the `DISPATCH` was written carries `ids` (effect unknown).
    pub(crate) fn build_checkpoint(
        &self,
        body: &[u8],
        ids: DispatchIds,
        deadline: Duration,
    ) -> Result<DispatchReply, ChannelError> {
        let (reply, answer) = mpsc::sync_channel(1);
        let cmd = Command::BuildCheckpoint {
            body: body.to_vec(),
            ids,
            deadline,
            reply,
        };
        // SEAM-16 INV-EXT-39: no session is an explicit refusal, never a silent drop or a fallback
        match self.tx.try_send(cmd) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return Err(ChannelError::Unavailable(
                    "the CP-005 session's dispatch queue is full".into(),
                ));
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err(ChannelError::Unavailable("no CP-005 session".into()));
            }
        }
        // the session thread answers every command it takes, or drops it unanswered when the session is gone before
        // the DISPATCH was written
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

/// Answers one declared host method `REQUEST` made inside an open `DISPATCH` (T2-0: every one is planned).
fn planned_nested(req: NestedRequest<'_>) -> NestedAnswer {
    tracing::info!(
        provider = "cp-005",
        method = req.method,
        "recovery: host method answered ERR_FEATURE_PLANNED (T2-1)"
    );
    NestedAnswer::Respond(Err(PLANNED))
}

fn ended(state: &AtomicU8, why: &str, e: &ChannelError) {
    state.store(ABSENT, Ordering::Release);
    tracing::warn!(
        provider = "cp-005",
        err.code = e.code_name(),
        error = ?e,
        "recovery: {why}; no backup session"
    );
}

/// The session thread: dial and `HELLO`, then serve until the session fails or every handle is dropped.
fn run(
    cfg: &RecoveryProviderConfig,
    dial: impl FnOnce(&Path) -> Result<Dialled, ChannelError>,
    rx: &Receiver<Command>,
    state: &AtomicU8,
) {
    // SEAM-16 INV-EXT-80: no DISPATCH and no RESPONSE until every HELLO check passed (digest, family, account)
    let mut session = match dial(&cfg.socket)
        .and_then(|d| HostSession::handshake_dialled(d, &expectation(cfg), Timeouts::default()))
    {
        Ok(s) => s,
        Err(e) => return ended(state, "the CP-005 dial or HELLO was refused", &e),
    };
    let Some(family) = session.family_index(FAMILY_ID, FAMILY_MAJOR) else {
        // unreachable after a passed HELLO, which accepts only the expected family; refused all the same
        let _ = session.shutdown(SHUTDOWN_GRACE);
        return ended(
            state,
            "the CP-005 HELLO did not negotiate nv-stx.recovery.v1",
            &ChannelError::Unavailable("family not negotiated".into()),
        );
    };
    state.store(OPEN, Ordering::Release);
    tracing::info!(
        provider = "cp-005",
        family = FAMILY_ID,
        "recovery: CP-005 session open"
    );
    // SEAM-16 INV-EXT-80 OD-EXT-29: CP-005 may call only the family's declared host methods, on this session
    let methods: Vec<(u16, u16)> = HOST_METHODS.iter().map(|m| (family, *m)).collect();
    loop {
        match rx.try_recv() {
            Ok(Command::BuildCheckpoint {
                body,
                ids,
                deadline,
                reply,
            }) => {
                let mut serve = planned_nested;
                let r = session.dispatch_serving(
                    family,
                    BUILD_CHECKPOINT,
                    &body,
                    deadline,
                    &ids,
                    HostMethods {
                        methods: &methods,
                        serve: &mut serve,
                    },
                );
                if let Err(e) = &r {
                    tracing::warn!(
                        provider = "cp-005",
                        err.code = e.code_name(),
                        error = ?e,
                        "recovery: BuildCheckpoint dispatch failed"
                    );
                }
                // the caller may have gone; the answer is then dropped
                let _ = reply.send(r);
                continue;
            }
            Err(TryRecvError::Disconnected) => {
                // every handle is gone: the process is stopping
                let _ = session.shutdown(SHUTDOWN_GRACE);
                state.store(ABSENT, Ordering::Release);
                return;
            }
            Err(TryRecvError::Empty) => {}
        }
        match session.next_request(POLL, FRAME_WITHIN, &methods) {
            Ok(Incoming::Idle) => {}
            Ok(Incoming::Request(req)) => {
                let method = req.method;
                if let Err(e) = session.respond(req, Err(PLANNED)) {
                    return ended(state, "the CP-005 session failed answering a REQUEST", &e);
                }
                tracing::info!(
                    provider = "cp-005",
                    method,
                    "recovery: host method answered ERR_FEATURE_PLANNED (T2-1)"
                );
            }
            Ok(Incoming::Unsupported { family, method }) => {
                // SEAM-16 INV-EXT-80: answered ERR_UNSUPPORTED by the session and never served; logged, not audited
                tracing::warn!(
                    provider = "cp-005",
                    family,
                    method,
                    "recovery: REQUEST for an undeclared host method refused (ERR_UNSUPPORTED)"
                );
            }
            Err(e) => return ended(state, "the CP-005 session ended", &e),
        }
    }
}

#[cfg(test)]
mod tests;
