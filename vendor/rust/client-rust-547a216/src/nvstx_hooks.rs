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
    /// #1521 kind-2 repro: when set, a pessimistic lock request names this key as its primary (and the transaction
    /// takes it as its primary) without locking it, as if the client died before the primary's shard landed.
    pub static PRIMARY_OVERRIDE: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);
    /// #1521 kind-2 repro: one line per CheckTxnStatus / ResolveLock the client sent, with TiKV's answer.
    pub static RESOLVE_LOG: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    /// Patch 0007 review M1 repro: when not empty, a 2PC prewrite lands one listed key per wave, in this order
    /// (mutations not listed ride with the last wave), as if each key's region answered late; wave `i` is sent once
    /// `PREWRITE_GATE` reaches `i`, and `PREWRITE_WAVES_SENT` counts the waves TiKV accepted.
    pub static PREWRITE_WAVES: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());
    /// The highest prewrite wave that may be sent.
    pub static PREWRITE_GATE: AtomicU64 = AtomicU64::new(0);
    /// How many prewrite waves TiKV accepted.
    pub static PREWRITE_WAVES_SENT: AtomicU64 = AtomicU64::new(0);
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

/// #1521 kind-2 repro: the primary a pessimistic lock request names instead of its first key (test hooks only).
pub(crate) fn primary_override() -> Option<Vec<u8>> {
    #[cfg(feature = "nvstx-test-hooks")]
    return switches::PRIMARY_OVERRIDE
        .lock()
        .ok()
        .and_then(|g| g.clone());
    #[cfg(not(feature = "nvstx-test-hooks"))]
    None
}

/// Patch 0007 review M1 repro: the keys a 2PC prewrite lands one per wave (empty: one prewrite, as upstream).
pub(crate) fn prewrite_waves() -> Vec<Vec<u8>> {
    #[cfg(feature = "nvstx-test-hooks")]
    return switches::PREWRITE_WAVES
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    #[cfg(not(feature = "nvstx-test-hooks"))]
    Vec::new()
}

/// Waits (bounded, 5 min) until prewrite wave `i` may be sent; false when the gate never opened.
#[allow(unused_variables)]
pub(crate) async fn prewrite_wave_gate(i: u64) -> bool {
    #[cfg(feature = "nvstx-test-hooks")]
    for _ in 0..6000 {
        if switches::PREWRITE_GATE.load(std::sync::atomic::Ordering::Relaxed) >= i {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    #[cfg(feature = "nvstx-test-hooks")]
    return false;
    #[cfg(not(feature = "nvstx-test-hooks"))]
    true
}

/// Counts one prewrite wave TiKV accepted.
pub(crate) fn prewrite_wave_sent() {
    #[cfg(feature = "nvstx-test-hooks")]
    switches::PREWRITE_WAVES_SENT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// The shape of a client error for the resolve log: variants and which key-error fields are set, never key bytes.
pub(crate) fn error_label(e: &crate::Error) -> String {
    use crate::Error as E;
    match e {
        E::KeyError(k) => {
            let mut f = Vec::new();
            if k.locked.is_some() {
                f.push("locked");
            }
            if k.conflict.is_some() {
                f.push("conflict");
            }
            if k.txn_not_found.is_some() {
                f.push("txn_not_found");
            }
            if !k.retryable.is_empty() {
                f.push("retryable");
            }
            if !k.abort.is_empty() {
                f.push("abort");
            }
            if k.already_exist.is_some() {
                f.push("already_exist");
            }
            if k.deadlock.is_some() {
                f.push("deadlock");
            }
            if k.commit_ts_expired.is_some() {
                f.push("commit_ts_expired");
            }
            if k.txn_lock_not_found.is_some() {
                f.push("txn_lock_not_found");
            }
            if k.primary_mismatch.is_some() {
                f.push("primary_mismatch");
            }
            if k.assertion_failed.is_some() {
                f.push("assertion_failed");
            }
            format!("KeyError{f:?}")
        }
        E::PessimisticLockError {
            inner,
            success_keys,
        } => format!(
            "PessimisticLockError(success_keys={}, {})",
            success_keys.len(),
            error_label(inner)
        ),
        E::MultipleKeyErrors(v) => format!(
            "MultipleKeyErrors[{}]",
            v.iter().map(error_label).collect::<Vec<_>>().join(", ")
        ),
        E::ExtractedErrors(v) => format!(
            "ExtractedErrors[{}]",
            v.iter().map(error_label).collect::<Vec<_>>().join(", ")
        ),
        E::ResolveLockError(v) => format!("ResolveLockError({} live)", v.len()),
        E::TxnNotFound(_) => "TxnNotFound".to_owned(),
        other => format!("{other:?}")
            .split(['(', ' ', '{'])
            .next()
            .unwrap_or("?")
            .to_owned(),
    }
}

/// #1521 kind-2 repro: records one resolution step (test hooks only).
#[allow(unused_variables)]
pub(crate) fn resolve_log(line: impl FnOnce() -> String) {
    #[cfg(feature = "nvstx-test-hooks")]
    if let Ok(mut g) = switches::RESOLVE_LOG.lock() {
        g.push(line());
    }
}

// nv-stx patch 0008 (lane nv-stx5, XO order of 11 Nov 2026: where a c32 PUT waits): a lock-wait observer. Unlike the
// switches above it is in every build: the embedding process registers one plain function, once, and each time a
// request met locks (the resolve-lock plan) the function gets each lock's key and primary and the time from meeting
// them to the request's retry, with `live` set when the locks were still live and the client backed off. With no
// observer registered nothing is collected. The observer must not log key bytes (they carry object keys).

/// `(key, primary)` of a lock a request met.
pub type LockWaitKey = (Vec<u8>, Vec<u8>);

/// The observer: the locks one request met (at most four), the time waited, and whether they were live.
pub type LockWaitObserver = fn(&[LockWaitKey], std::time::Duration, bool);

static LOCK_WAIT: std::sync::OnceLock<LockWaitObserver> = std::sync::OnceLock::new();

/// Registers the process's lock-wait observer; false when one is already registered (the first stays).
pub fn set_lock_wait_observer(f: LockWaitObserver) -> bool {
    LOCK_WAIT.set(f).is_ok()
}

/// The keys to report for `locks` (none without an observer, so a process without one copies nothing).
pub(crate) fn lock_wait_keys(locks: &[crate::proto::kvrpcpb::LockInfo]) -> Vec<LockWaitKey> {
    if LOCK_WAIT.get().is_none() {
        return Vec::new();
    }
    locks
        .iter()
        .take(4)
        .map(|l| (l.key.clone(), l.primary_lock.clone()))
        .collect()
}

pub(crate) fn lock_wait(met: &[LockWaitKey], waited: std::time::Duration, live: bool) {
    if let (Some(f), false) = (LOCK_WAIT.get(), met.is_empty()) {
        f(met, waited, live);
    }
}
