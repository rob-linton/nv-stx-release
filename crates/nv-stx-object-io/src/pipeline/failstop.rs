//! Fail-stop engine work (M3, the D9 engine wiring; SEAM-01 §3.12, MVP §4 L292).
//!
//! A worker panic is contained and the worker replaced (`stage`, `Respawn`): that is the engine's policy for work
//! whose only state is heap memory. Two kinds of work must instead abort the process before any unwind:
//! - a publication, which is the commit decision: a panic mid-commit leaves its `CommitId` to reconcile, never a
//!   replayed or half-observed decision;
//! - a stage whose items hold registered (DMA) memory, which hardware may still be writing.
//!
//! nv-stx-runtime's `fail_stop_scope` marks a thread fail-stop until its guard drops, and its panic policy aborts a
//! panic raised inside one. object-io cannot name that crate (both are L4 in `schemas/workspace/layers.toml`, and the
//! edge is not in `[same-layer]`), so the caller supplies the opener as [`FailStopOpener`], storage passing
//! `|r| FailStopToken::new(nv_stx_runtime::fail_stop_scope(r))` (lane nv-stx's Q5 ruling (b)).
//!
//! The guard is `!Send` and bound to its thread, so it is never held across an `.await`: [`fail_stop`] opens a scope
//! around the call that builds the future and around each `poll` of it, and drops the token before the poll returns.
//! The wrapped future stays `Send`. The scope covers only the thread polling the wrapped future: a task that future
//! spawns itself (inside a metadata client, say) is not fail-stop.
//!
//! Cost: a token boxes its guard, so a real opener allocates once for the call and once per poll of the wrapped work.
//! One object's publication may be polled several times, but never once per byte (lane nv-stx's ruling accepts this).
//! A zero-sized guard, as in the tests' openers, allocates nothing. If the work is dropped unfinished (cancelled), its
//! `Drop` runs outside the scope.

use std::any::Any;
use std::future::Future;
use std::pin::pin;

/// An open fail-stop scope, opaque to object-io: dropping it ends the scope. It holds whatever guard the caller's
/// [`FailStopOpener`] made (nv-stx-runtime's `FailStopGuard` in storage), with no `Send` bound, as that guard is bound
/// to its thread.
pub struct FailStopToken {
    /// Held only to be dropped: dropping it ends the scope.
    _guard: Box<dyn Any>,
}

impl FailStopToken {
    /// A token holding `guard`; the scope ends when the token, and so the guard, drops.
    pub fn new<G: 'static>(guard: G) -> Self {
        Self {
            _guard: Box::new(guard),
        }
    }
}

impl std::fmt::Debug for FailStopToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailStopToken").finish_non_exhaustive()
    }
}

/// Opens a fail-stop scope named `reason` on the current thread and returns its token. It must not panic.
pub type FailStopOpener = fn(&'static str) -> FailStopToken;

/// The scope names the write path opens (the guard's `reason`, which the abort message reports).
pub const PUBLISH: &str = "io.write.publish";
/// See [`PUBLISH`].
pub const STAGE: &str = "io.write.stage";
/// See [`PUBLISH`].
pub const FLUSH: &str = "io.write.flush";

/// Opens a scope from `open` when there is one (`None`: the work is contained, not fail-stop, and nothing is opened).
/// Hold the token across the synchronous call that builds the work's future, then hand the future to [`fail_stop`].
pub(crate) fn scope(open: Option<FailStopOpener>, reason: &'static str) -> Option<FailStopToken> {
    open.map(|o| o(reason))
}

/// Runs every poll of `fut` inside a scope from `open`, when there is one. The token never outlives a poll, so it never
/// crosses an await. The call that built `fut` runs under [`scope`] at the call site: taking a builder closure here
/// would make the returned future capture the closure's borrow of the caller's stage function.
pub(crate) async fn fail_stop<F: Future>(
    open: Option<FailStopOpener>,
    reason: &'static str,
    fut: F,
) -> F::Output {
    let mut fut = pin!(fut);
    std::future::poll_fn(move |cx| {
        // SEAM-01 OD-WS-07: (§3.12) the poll runs inside the scope, which closes before the poll returns
        let _scope = scope(open, reason);
        fut.as_mut().poll(cx)
    })
    .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static DEPTH: Cell<u32> = const { Cell::new(0) };
    }

    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            DEPTH.with(|d| d.set(d.get() - 1));
        }
    }

    fn open(_: &'static str) -> FailStopToken {
        DEPTH.with(|d| d.set(d.get() + 1));
        FailStopToken::new(Guard)
    }

    fn depth() -> u32 {
        DEPTH.with(Cell::get)
    }

    /// The scope is open while the future is built and while each poll runs, and closed between polls (so no token
    /// crosses an await); `None` opens nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn the_scope_covers_the_call_and_every_poll_only() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = std::sync::Arc::clone(&seen);
        let built = {
            let _scope = scope(Some(open), PUBLISH);
            s.lock().unwrap().push(depth());
            async move {
                s.lock().unwrap().push(depth());
                tokio::task::yield_now().await;
                s.lock().unwrap().push(depth());
                5
            }
        };
        let fut = fail_stop(Some(open), PUBLISH, built);
        assert_eq!(depth(), 0, "closed between the call and the first poll");
        assert_eq!(fut.await, 5);
        assert_eq!(depth(), 0, "closed after the last poll");
        assert_eq!(*seen.lock().unwrap(), [1, 1, 1]);

        assert!(scope(None, PUBLISH).is_none());
        let fut = fail_stop(None, PUBLISH, async { depth() });
        assert_eq!(fut.await, 0, "no opener, no scope");
    }

    /// The wrapped future stays `Send` (the `!Send` guard never lives across an await), so the write path can spawn it.
    #[test]
    fn the_wrapped_future_is_send() {
        fn send<T: Send>(_: &T) {}
        let fut = fail_stop(Some(open), PUBLISH, async { 1 });
        send(&fut);
    }
}
