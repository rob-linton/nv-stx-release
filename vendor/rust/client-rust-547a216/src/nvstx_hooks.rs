// nv-stx patch 0006: test hooks for async commit's crash cases.
//
// They exist only with the feature `nvstx-test-hooks`, which only nv-stx's CP-019 `test-doubles` feature enables
// (sealed to dev-dependencies; never in a product artifact). Without it every check below is a constant `false` and
// every counter a no-op, so a product build has no switch to flip.

/// The switches and counters (feature `nvstx-test-hooks` only).
#[cfg(feature = "nvstx-test-hooks")]
pub mod switches {
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicU64;

    /// After its prewrite, a commit sends no commit RPC and no rollback and returns, as if the client died there.
    pub static STOP_AFTER_PREWRITE: AtomicBool = AtomicBool::new(false);
    /// After a successful async-commit prewrite, the commit reports an undetermined outcome and sends no commit RPC,
    /// as if the prewrite's answer was lost.
    pub static UNDETERMINED_AFTER_PREWRITE: AtomicBool = AtomicBool::new(false);
    /// An async-commit prewrite carries `max_commit_ts` = start_ts, below every min_commit_ts (at least start_ts + 1),
    /// so every region must fall back to 2PC.
    pub static FORCE_FALLBACK: AtomicBool = AtomicBool::new(false);
    /// An async-commit prewrite carries only the primary's mutation (still listing every secondary), so the
    /// secondaries are never prewritten: a client that died between its regions' prewrites.
    pub static PREWRITE_PRIMARY_ONLY: AtomicBool = AtomicBool::new(false);
    /// Every prewrite shard without the primary carries `max_commit_ts` = start_ts, so those regions fall back while
    /// the primary's accepts async commit (a mixed transaction).
    pub static MIXED_FALLBACK: AtomicBool = AtomicBool::new(false);
    /// The read path keeps an expired async-commit lock as live, as upstream's resolver does (the deny arm).
    pub static UPSTREAM_RESOLVER: AtomicBool = AtomicBool::new(false);
    /// How many times the read path met an async-commit lock its primary reported as still locked.
    pub static ASYNC_LOCKS_MET: AtomicU64 = AtomicU64::new(0);
    /// How many of those it resolved through the secondaries.
    pub static ASYNC_LOCKS_RESOLVED: AtomicU64 = AtomicU64::new(0);
}

#[cfg(feature = "nvstx-test-hooks")]
fn on(s: &std::sync::atomic::AtomicBool) -> bool {
    s.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn stop_after_prewrite() -> bool {
    #[cfg(feature = "nvstx-test-hooks")]
    return on(&switches::STOP_AFTER_PREWRITE);
    #[cfg(not(feature = "nvstx-test-hooks"))]
    false
}

pub(crate) fn undetermined_after_prewrite() -> bool {
    #[cfg(feature = "nvstx-test-hooks")]
    return on(&switches::UNDETERMINED_AFTER_PREWRITE);
    #[cfg(not(feature = "nvstx-test-hooks"))]
    false
}

pub(crate) fn force_fallback() -> bool {
    #[cfg(feature = "nvstx-test-hooks")]
    return on(&switches::FORCE_FALLBACK);
    #[cfg(not(feature = "nvstx-test-hooks"))]
    false
}

pub(crate) fn prewrite_primary_only() -> bool {
    #[cfg(feature = "nvstx-test-hooks")]
    return on(&switches::PREWRITE_PRIMARY_ONLY);
    #[cfg(not(feature = "nvstx-test-hooks"))]
    false
}

pub(crate) fn mixed_fallback() -> bool {
    #[cfg(feature = "nvstx-test-hooks")]
    return on(&switches::MIXED_FALLBACK);
    #[cfg(not(feature = "nvstx-test-hooks"))]
    false
}

pub(crate) fn upstream_resolver() -> bool {
    #[cfg(feature = "nvstx-test-hooks")]
    return on(&switches::UPSTREAM_RESOLVER);
    #[cfg(not(feature = "nvstx-test-hooks"))]
    false
}

pub(crate) fn count_async_lock_met() {
    #[cfg(feature = "nvstx-test-hooks")]
    switches::ASYNC_LOCKS_MET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn count_async_lock_resolved() {
    #[cfg(feature = "nvstx-test-hooks")]
    switches::ASYNC_LOCKS_RESOLVED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}
