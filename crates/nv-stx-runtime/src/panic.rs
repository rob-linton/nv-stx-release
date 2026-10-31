//! Panic policy shared by every service and provider binary (SEAM-01 §3.12, CT-WS-22).
//!
//! One build profile (`panic = "unwind"`) serves every artifact. [`install_panic_policy`] is the only panic hook
//! installer in service and provider binaries:
//!
//! * [`Policy::Service`]: a panic in a request task is contained by [`contain_request`] and becomes
//!   [`RequestPanicked`], which the caller maps to the SEAM-20 internal error and never to a success. A panic
//!   while a [`fail_stop_scope`] is active on the panicking thread aborts the process from the hook, before any
//!   unwinding.
//! * [`Policy::Worker`]: every panic aborts; the supervisor restarts the process and the broker keeps
//!   outstanding grants and DMA fenced (MKT §5 L188).

use std::cell::Cell;
use std::marker::PhantomData;
use std::panic::{self, AssertUnwindSafe, UnwindSafe};
use std::sync::OnceLock;

/// Which panic behaviour a process installs (SEAM-01 §3.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Data services and the agent: contain request panics, abort inside fail-stop scopes.
    Service,
    /// Provider worker processes: abort on every panic.
    Worker,
}

/// [`install_panic_policy`] was called a second time; the first policy stays in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicPolicyError {
    /// The policy already installed.
    pub installed: Policy,
}

impl std::fmt::Display for PanicPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a panic policy is already installed ({:?})",
            self.installed
        )
    }
}

impl std::error::Error for PanicPolicyError {}

impl std::fmt::Display for RequestPanicked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request task panicked (SEAM-20 internal error)")
    }
}

impl std::error::Error for RequestPanicked {}

/// A request task panicked and was contained; the response is a SEAM-20 internal error, never a success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestPanicked {
    /// The panic payload when it was a string, for the error detail (never echoed to an untrusted client).
    pub message: Option<String>,
}

static INSTALLED: OnceLock<Policy> = OnceLock::new();

thread_local! {
    static FAIL_STOP_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// Installs the process-wide panic hook for `policy`. It can be installed once per process.
///
/// # Errors
/// Returns [`PanicPolicyError`] when a policy is already installed.
pub fn install_panic_policy(policy: Policy) -> Result<(), PanicPolicyError> {
    if let Err(installed) = INSTALLED.set(policy) {
        return Err(PanicPolicyError {
            installed: *INSTALLED.get().unwrap_or(&installed),
        });
    }
    let previous = panic::take_hook();
    // SEAM-01 OD-WS-07: unwind with fail-stop scopes and aborting workers (default (a), §3.12)
    panic::set_hook(Box::new(move |info| {
        let in_fail_stop = FAIL_STOP_DEPTH.with(|d| d.get() > 0);
        if policy == Policy::Worker || in_fail_stop {
            // Abort before any unwinding: no unwind may leave fail-stop state (publication decisions, buffer and
            // DMA bookkeeping, FFI trampolines) half-updated (MVP §4 L292). The previous hook only reports the
            // message; it does not unwind.
            previous(info);
            std::process::abort();
        }
        previous(info);
    }));
    Ok(())
}

/// Marks the current thread as fail-stop until the returned guard drops. Scopes nest.
#[must_use = "the fail-stop scope ends when the guard is dropped"]
pub fn fail_stop_scope(reason: &'static str) -> FailStopGuard {
    FAIL_STOP_DEPTH.with(|d| d.set(d.get().saturating_add(1)));
    FailStopGuard {
        reason,
        _not_send: PhantomData,
    }
}

/// Guard of a fail-stop scope; it is bound to the thread that opened it.
#[derive(Debug)]
pub struct FailStopGuard {
    reason: &'static str,
    _not_send: PhantomData<*const ()>,
}

impl FailStopGuard {
    /// Why the scope is fail-stop (for diagnostics).
    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl Drop for FailStopGuard {
    fn drop(&mut self) {
        FAIL_STOP_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Runs one request task and contains a panic as [`RequestPanicked`] (Policy::Service). Inside a fail-stop
/// scope, or under Policy::Worker, the installed hook aborts the process before this function can return.
///
/// # Errors
/// Returns [`RequestPanicked`] when `task` panicked; the caller answers with the SEAM-20 internal error.
pub fn contain_request<T>(task: impl FnOnce() -> T + UnwindSafe) -> Result<T, RequestPanicked> {
    panic::catch_unwind(AssertUnwindSafe(task)).map_err(|payload| RequestPanicked {
        message: payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned()),
    })
}
