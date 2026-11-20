//! The pure registered-memory lifecycle (WP-M0-09 task 1 part B3b, plan R2): completion classification, the
//! per-engine in-flight table, per-region pin counts and the context quarantine. No FFI and no `unsafe`, so the same
//! code runs under Miri and, through [`SyncFamily`], under `loom` (the model tests supply loom's primitives; this
//! crate uses [`StdSync`]).
//!
//! SEAM-10 INV-FFI-07: success is status 0 and `QUIESCED` and `bytes_out` equal to the expected length.
//! SEAM-10 INV-FFI-06/-09: references are released only when a `QUIESCED` completion is reaped; anything else
//! (withheld `QUIESCED`, an unproven fence, cancel/timeout without proof) moves the memory to the quarantine, which
//! never frees it.
//! SEAM-10 INV-FFI-10: exactly one completion per accepted submit; an unknown or repeated completion is a protocol
//! violation reported as an error, never a panic and never a release.

use std::collections::HashMap;

/// The synchronisation primitives the shared parts use: a counter and a lock. Generic so `loom` can model them.
pub trait SyncFamily: 'static {
    type Counter: Send + Sync;
    type Lock<T: Send + 'static>: Send + Sync;
    fn counter(v: u32) -> Self::Counter;
    /// Adds and returns the previous value.
    fn add(c: &Self::Counter, v: u32) -> u32;
    /// Compare-and-swap decrement: `None` if the counter is zero (nothing is changed), else the previous value.
    fn dec_if_positive(c: &Self::Counter) -> Option<u32>;
    fn get(c: &Self::Counter) -> u32;
    fn lock<T: Send + 'static>(t: T) -> Self::Lock<T>;
    fn with<T: Send + 'static, R>(l: &Self::Lock<T>, f: impl FnOnce(&mut T) -> R) -> R;
}

/// The std primitives (this crate's runtime choice).
pub struct StdSync;

impl SyncFamily for StdSync {
    type Counter = std::sync::atomic::AtomicU32;
    type Lock<T: Send + 'static> = std::sync::Mutex<T>;
    fn counter(v: u32) -> Self::Counter {
        std::sync::atomic::AtomicU32::new(v)
    }
    fn add(c: &Self::Counter, v: u32) -> u32 {
        c.fetch_add(v, std::sync::atomic::Ordering::AcqRel)
    }
    fn dec_if_positive(c: &Self::Counter) -> Option<u32> {
        // `try_update` (stable 1.95), not `fetch_update`: deprecated since 1.99, so the pinned fuzz nightly warns.
        c.try_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |v| v.checked_sub(1),
        )
        .ok()
    }
    fn get(c: &Self::Counter) -> u32 {
        c.load(std::sync::atomic::Ordering::Acquire)
    }
    fn lock<T: Send + 'static>(t: T) -> Self::Lock<T> {
        std::sync::Mutex::new(t)
    }
    fn with<T: Send + 'static, R>(l: &Self::Lock<T>, f: impl FnOnce(&mut T) -> R) -> R {
        // A poisoned lock still holds consistent data here (every critical section is a push or a sum).
        let mut g = l.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g)
    }
}

/// A lifecycle rule was broken by the other side of the ABI (or by a caller); never a panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    /// A completion for a task the in-flight table does not hold (unknown, or a second completion: INV-FFI-10).
    UnknownTask(u64),
    /// A task handle accepted twice.
    DuplicateTask(u64),
    /// A pin count would go below zero.
    PinUnderflow,
}

/// How a completion record classifies (SEAM-10 INV-FFI-07).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Status 0, `QUIESCED`, and exactly the expected bytes.
    Success { bytes_out: u64 },
    /// Anything else. `quiesced` says whether the device can still touch the memory (false: quarantine).
    Failed { status: i32, quiesced: bool },
}

pub const CF_QUIESCED: u32 = 0x1;
/// The shim's "data integrity" status, used when a status-0 completion reports the wrong byte count.
pub const STATUS_DATA_INTEGRITY: i32 = -41;

pub fn classify(status: i32, flags: u32, bytes_out: u64, expected: u64) -> Outcome {
    let quiesced = flags & CF_QUIESCED != 0;
    if status == 0 && quiesced && bytes_out == expected {
        Outcome::Success { bytes_out }
    } else if status == 0 && quiesced {
        // Status 0 with a wrong byte count is not success (INV-FFI-07); the device is done with the memory.
        Outcome::Failed {
            status: STATUS_DATA_INTEGRITY,
            quiesced: true,
        }
    } else {
        Outcome::Failed { status, quiesced }
    }
}

/// What a reap does with the task's memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReapAction {
    /// Unpin and drop the references.
    Release,
    /// Keep every reference forever (the context quarantine owns them).
    Quarantine,
}

pub fn reap_action(o: Outcome) -> ReapAction {
    match o {
        Outcome::Success { .. } | Outcome::Failed { quiesced: true, .. } => ReapAction::Release,
        Outcome::Failed {
            quiesced: false, ..
        } => ReapAction::Quarantine,
    }
}

/// Tasks that may still access a region (accepted and not yet released by a QUIESCED reap).
pub struct Pins<S: SyncFamily> {
    n: S::Counter,
}

impl<S: SyncFamily> Default for Pins<S> {
    fn default() -> Self {
        Self { n: S::counter(0) }
    }
}

impl<S: SyncFamily> Pins<S> {
    pub fn pin(&self) {
        S::add(&self.n, 1);
    }
    pub fn unpin(&self) -> Result<(), LifecycleError> {
        S::dec_if_positive(&self.n)
            .map(|_| ())
            .ok_or(LifecycleError::PinUnderflow)
    }
    pub fn count(&self) -> u32 {
        S::get(&self.n)
    }
}

/// What the last owner of a region does when it goes away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropAction {
    /// No task can touch the memory: deregister it (and quarantine it if the shim refuses).
    Deregister,
    /// A task still pins it: never deregister or free; quarantine.
    Quarantine,
}

pub fn drop_action<S: SyncFamily>(pins: &Pins<S>) -> DropAction {
    if pins.count() == 0 {
        DropAction::Deregister
    } else {
        DropAction::Quarantine
    }
}

/// Memory (or whole task reference sets) that must never be freed: kept until the process exits.
pub struct Quarantine<S: SyncFamily, T: Send + 'static> {
    items: S::Lock<Vec<(T, u64)>>,
}

impl<S: SyncFamily, T: Send + 'static> Default for Quarantine<S, T> {
    fn default() -> Self {
        Self {
            items: S::lock(Vec::new()),
        }
    }
}

impl<S: SyncFamily, T: Send + 'static> Quarantine<S, T> {
    pub fn hold(&self, item: T, bytes: u64) {
        S::with(&self.items, |v| v.push((item, bytes)));
    }
    pub fn bytes(&self) -> u64 {
        S::with(&self.items, |v| v.iter().map(|(_, b)| *b).sum())
    }
    pub fn len(&self) -> usize {
        S::with(&self.items, |v| v.len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The context's fail-stop latch, which is its provider's readiness (S0.9 task 5, CT-FFI-10). It trips when memory
/// goes to the quarantine without proof of quiescence (a completion without `QUIESCED`, an unproven fence, an engine
/// dropped with tasks outstanding) and never resets: the memory stays quarantined until the process restarts.
#[derive(Debug, Default)]
pub struct FailStop {
    tripped: std::sync::atomic::AtomicBool,
}

impl FailStop {
    /// Trips the latch for the rest of the process; true only for the call that tripped it.
    pub fn trip(&self) -> bool {
        !self.tripped.swap(true, std::sync::atomic::Ordering::AcqRel)
    }

    /// Nothing has fail-stopped.
    pub fn ready(&self) -> bool {
        !self.tripped.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether an engine may accept new work.
    // SEAM-10 INV-FFI-08: refused once that engine or its context has fail-stopped (fail closed until restart).
    pub fn admits(&self, engine_failed: bool) -> bool {
        !engine_failed && self.ready()
    }
}

/// Whether reaping a completion with `action` fail-stops its engine.
// SEAM-10 INV-FFI-08: memory quarantined without quiescence proof fail-stops the engine and closes readiness.
pub fn fail_stops(action: ReapAction) -> bool {
    action == ReapAction::Quarantine
}

/// The process exit status of a fail-stop under [`FailStopPolicy::ExitProcess`] (S0.9 task 5, CT-FFI-10), the one
/// definition. One dedicated status, so the journal and the supervisor tell a native fail-stop from every other exit:
/// 150 opens the LSB range reserved for application use (150-199). It is outside sysexits (64-78, the service statuses
/// of `nv_stx_runtime::exit`, whose 64, 69 and 78 are never restarted) and below systemd's own 200-243, and no other
/// nv-stx process exits with it. It is a plain exit, never a signal: systemd logs `code=exited, status=150`.
pub const FAIL_STOP_EXIT_STATUS: u8 = 150;

/// What a context does when its fail-stop latch trips (S0.9 task 5, CT-FFI-10).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FailStopPolicy {
    /// Close readiness and refuse new work for the rest of the process, which carries on. For harnesses and tests
    /// that observe the latched state (card-ffi, doca-kat, the live tests); chosen explicitly, never the default.
    Latch,
    /// Close readiness, write the one audit line, then end the process at once with this status so that its
    /// supervisor restarts it. The product policy and the default. Such a context runs no data path yet
    /// ([`FailStopPolicy::admits_data_path`]).
    ExitProcess(u8),
}

impl Default for FailStopPolicy {
    /// The product choice: a context nobody configured fails closed (no data path) and never needs an operator to
    /// recover from a fail-stop.
    fn default() -> Self {
        Self::ExitProcess(FAIL_STOP_EXIT_STATUS)
    }
}

impl FailStopPolicy {
    /// Whether an engine of a context with this policy may submit work: only under [`FailStopPolicy::Latch`].
    // SEAM-10 INV-FFI-08: an exiting context refuses every submit until the quarantine-budget path exists, so nothing
    // a client controls (rkey, offset, length) can end the process; the first PR that wires a product data path
    // through Engine must bring that budget path with it (client-attributable errors fail one request only).
    pub fn admits_data_path(self) -> bool {
        matches!(self, Self::Latch)
    }
}

/// One accepted task: what it pins and what a successful completion must report.
pub struct InFlight<H> {
    pub holders: H,
    pub expected: u64,
    pub correlation: u64,
}

/// The per-engine table of accepted, unreaped tasks (owned by one engine: `&mut` access only).
pub struct InFlightTable<H> {
    tasks: HashMap<u64, InFlight<H>>,
}

impl<H> Default for InFlightTable<H> {
    fn default() -> Self {
        Self {
            tasks: HashMap::new(),
        }
    }
}

impl<H> InFlightTable<H> {
    pub fn insert(&mut self, task: u64, f: InFlight<H>) -> Result<(), LifecycleError> {
        if self.tasks.contains_key(&task) {
            return Err(LifecycleError::DuplicateTask(task));
        }
        self.tasks.insert(task, f);
        Ok(())
    }

    /// Removes the task for its one completion and classifies it.
    pub fn complete(
        &mut self,
        task: u64,
        status: i32,
        flags: u32,
        bytes_out: u64,
    ) -> Result<(InFlight<H>, Outcome), LifecycleError> {
        let f = self
            .tasks
            .remove(&task)
            .ok_or(LifecycleError::UnknownTask(task))?;
        let o = classify(status, flags, bytes_out, f.expected);
        Ok((f, o))
    }

    /// Everything still outstanding (fence without proof, engine teardown): the caller quarantines it.
    pub fn drain(&mut self) -> Vec<InFlight<H>> {
        self.tasks.drain().map(|(_, f)| f).collect()
    }

    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    //! Pure tests (also run under Miri, plan R10). Each negative is paired with the positive on the same inputs.
    use super::*;

    #[test]
    fn ct_ffi_07_success_needs_status_quiesced_and_bytes() {
        assert_eq!(
            classify(0, CF_QUIESCED, 64, 64),
            Outcome::Success { bytes_out: 64 }
        );
        // Each one condition missing is not success.
        assert_eq!(
            classify(0, CF_QUIESCED, 63, 64),
            Outcome::Failed {
                status: STATUS_DATA_INTEGRITY,
                quiesced: true
            }
        );
        assert_eq!(
            classify(0, 0, 64, 64),
            Outcome::Failed {
                status: 0,
                quiesced: false
            }
        );
        assert_eq!(
            classify(-41, CF_QUIESCED, 64, 64),
            Outcome::Failed {
                status: -41,
                quiesced: true
            }
        );
    }

    #[test]
    fn ct_ffi_09_only_quiesced_releases() {
        assert_eq!(
            reap_action(classify(0, CF_QUIESCED, 8, 8)),
            ReapAction::Release
        );
        assert_eq!(
            reap_action(classify(-41, CF_QUIESCED, 0, 8)),
            ReapAction::Release
        );
        // Not QUIESCED (withheld, synthesized by an unproven fence): never released.
        assert_eq!(reap_action(classify(0, 0, 8, 8)), ReapAction::Quarantine);
        assert_eq!(reap_action(classify(-9, 0x8, 0, 8)), ReapAction::Quarantine);
    }

    #[test]
    fn ct_ffi_10_one_completion_per_task() {
        let mut t: InFlightTable<u8> = InFlightTable::default();
        t.insert(
            5,
            InFlight {
                holders: 1,
                expected: 4,
                correlation: 9,
            },
        )
        .expect("insert");
        assert_eq!(
            t.insert(
                5,
                InFlight {
                    holders: 2,
                    expected: 4,
                    correlation: 9
                }
            )
            .err(),
            Some(LifecycleError::DuplicateTask(5))
        );
        let (f, o) = t.complete(5, 0, CF_QUIESCED, 4).expect("first completion");
        assert_eq!(
            (f.holders, f.correlation, o),
            (1, 9, Outcome::Success { bytes_out: 4 })
        );
        // A second completion for the same task, or one for a task never accepted, is a protocol violation.
        assert_eq!(
            t.complete(5, 0, CF_QUIESCED, 4).err(),
            Some(LifecycleError::UnknownTask(5))
        );
        assert_eq!(
            t.complete(77, 0, CF_QUIESCED, 4).err(),
            Some(LifecycleError::UnknownTask(77))
        );
        assert!(t.is_empty());
    }

    #[test]
    fn pins_never_underflow_and_drop_waits_for_them() {
        let p: Pins<StdSync> = Pins::default();
        assert_eq!(drop_action(&p), DropAction::Deregister);
        p.pin();
        p.pin();
        assert_eq!(drop_action(&p), DropAction::Quarantine);
        assert!(p.unpin().is_ok() && p.unpin().is_ok());
        assert_eq!(p.unpin(), Err(LifecycleError::PinUnderflow));
        assert_eq!((p.count(), drop_action(&p)), (0, DropAction::Deregister));
    }

    #[test]
    fn quarantine_keeps_items_and_counts_bytes() {
        let q: Quarantine<StdSync, Vec<u8>> = Quarantine::default();
        assert!(q.is_empty() && q.bytes() == 0);
        q.hold(vec![1, 2, 3], 4096);
        q.hold(vec![], 64);
        assert_eq!((q.len(), q.bytes()), (2, 4160));
    }

    /// CT-FFI-10 (unit half): a completion without `QUIESCED` (the injected fatal vendor error with no fence proof)
    /// fail-stops; DENY: the latch refuses new work on every engine for good; ALLOW: before it trips, and for a
    /// QUIESCED failure (which releases its memory), work is admitted.
    #[test]
    fn ct_ffi_10_unproven_completion_fail_stops_and_refuses_work() {
        let f = FailStop::default();
        // ALLOW: a fresh context is ready and admits work; a QUIESCED device error does not fail-stop.
        assert!(f.ready() && f.admits(false));
        let quiesced_error = reap_action(classify(-40, CF_QUIESCED, 0, 8));
        assert!(!fail_stops(quiesced_error));
        assert!(!fail_stops(reap_action(classify(0, CF_QUIESCED, 8, 8))));
        // A failed engine is refused even while the context is still ready.
        assert!(!f.admits(true));
        // DENY: a device error without QUIESCED trips the latch once; nothing is admitted afterwards.
        let unproven = reap_action(classify(-40, 0, 0, 8));
        assert!(fail_stops(unproven));
        assert!(f.trip());
        assert!(!f.trip(), "the latch trips once");
        assert!(!f.ready() && !f.admits(false) && !f.admits(true));
    }

    /// S0.9 task 5: the product policy is the default and exits with the dedicated status; DENY: it admits no data
    /// path (no quarantine budget yet); ALLOW: the harness's Latch does.
    #[test]
    fn ct_ffi_10_product_policy_is_the_default_and_admits_no_data_path() {
        assert_eq!(
            FailStopPolicy::default(),
            FailStopPolicy::ExitProcess(FAIL_STOP_EXIT_STATUS)
        );
        assert!(![0, 64, 69, 78].contains(&FAIL_STOP_EXIT_STATUS));
        assert!(!FailStopPolicy::default().admits_data_path());
        assert!(!FailStopPolicy::ExitProcess(1).admits_data_path());
        assert!(FailStopPolicy::Latch.admits_data_path());
    }

    #[test]
    fn drain_returns_everything_outstanding() {
        let mut t: InFlightTable<u8> = InFlightTable::default();
        for i in 0..3 {
            t.insert(
                i,
                InFlight {
                    holders: i as u8,
                    expected: 1,
                    correlation: i,
                },
            )
            .expect("insert");
        }
        assert_eq!(t.drain().len(), 3);
        assert!(t.is_empty());
    }
}
