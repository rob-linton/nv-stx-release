//! `BindingResolver` plan cache (SEAM-16 0.14 §3.10.1; INV-EXT-38, INV-EXT-77).
//!
//! Every request resolves its bucket's pipeline plan, and on a zero-plugin cluster every request resolves to the empty
//! plan. So the hit path must stay flat under concurrency: it takes no exclusive lock and writes no memory shared
//! between request threads (INV-EXT-77, measured by `hook_overhead m3c`, design note OP-5).
//! - **Per-thread LRU:** each request thread keeps its own bounded LRU of the plans it used (`capacity` entries per
//!   thread, 4 096 by default). A hit borrows the thread's own map and reads one shared epoch.
//! - **`PlanRef`:** the empty case is a value with no plan and no `Arc`, so no shared refcount is touched. A bound
//!   bucket's plan is an `Arc`, and its refcount is shared only by requests to that bucket.
//! - **Invalidation:** `invalidate` bumps the cache's epoch (one shared write, on a binding change). Every thread drops
//!   its whole map at its next lookup. That is coarse but simple, and binding changes are rare. A plan read just before
//!   an invalidation can still be used once; guard G5's re-check at W6 stops it (INV-EXT-19, SEAM-05).
//!
//! The cache key is generic: the real key is `(namespace, bucket, BindingSetGeneration, PipelineGeneration,
//! PlanOperation)` (SEAM-16 §3.10.1). Binding identifiers are generic for the same reason.

use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use nv_stx_extension_api::hooks::{DispatchMode, FailurePolicy, HookId};

/// One step of a pipeline plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep<B> {
    /// The binding that subscribed.
    pub binding: B,
    /// The hook.
    pub hook: HookId,
    /// Whether the gate is required.
    pub required: bool,
    /// What happens on timeout, error or crash.
    pub failure: FailurePolicy,
}

/// The resolved pipeline plan of one bucket and operation.
#[derive(Debug, PartialEq, Eq)]
pub struct PipelinePlan<B> {
    steps: Vec<PlanStep<B>>,
}

impl<B> Default for PipelinePlan<B> {
    fn default() -> Self {
        PipelinePlan { steps: Vec::new() }
    }
}

impl<B> PipelinePlan<B> {
    /// Whether no binding applies.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The steps in owner order, then hook order.
    pub fn steps(&self) -> &[PlanStep<B>] {
        &self.steps
    }
}

/// A resolved plan as `plan()` returns it (SEAM-16 0.14 §3.20.2).
#[derive(Debug, PartialEq, Eq)]
pub enum PlanRef<B> {
    /// No enabled binding: the empty plan, as a value. It shares no counter with any other request (INV-EXT-77).
    Empty,
    /// A bound bucket's plan.
    Bound(Arc<PipelinePlan<B>>),
}

// by hand: cloning a `PlanRef` clones at most an `Arc`, so it needs no `B: Clone`
impl<B> Clone for PlanRef<B> {
    fn clone(&self) -> Self {
        match self {
            PlanRef::Empty => PlanRef::Empty,
            PlanRef::Bound(p) => PlanRef::Bound(Arc::clone(p)),
        }
    }
}

impl<B> PlanRef<B> {
    /// Whether no binding applies (the empty-plan fast path).
    pub fn is_empty(&self) -> bool {
        matches!(self, PlanRef::Empty)
    }

    /// The steps in owner order, then hook order; none for the empty plan.
    pub fn steps(&self) -> &[PlanStep<B>] {
        match self {
            PlanRef::Empty => &[],
            PlanRef::Bound(p) => p.steps(),
        }
    }
}

/// Why a plan could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// A required gate uses a failure policy that could fail open (INV-EXT-18).
    RequiredGateFailsOpen,
    /// A step subscribes a hook packages cannot subscribe (`object.commit-check`).
    NotSubscribable,
    /// A required gate on an asynchronous hook, which can never veto an acknowledged operation (INV-EXT-24).
    AsyncHookCannotBeRequired,
}

/// Default capacity of the plan cache, per request thread (SEAM-16 §3.10.1, §3.30).
pub const DEFAULT_CAPACITY: usize = 4096;

/// Source of cache instance ids (one per `PlanCache`, never reused).
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// One thread's view of one cache.
struct Local<K, B> {
    epoch: u64,
    tick: u64,
    entries: HashMap<K, (PlanRef<B>, u64)>,
}

/// One thread's map for one cache instance; `alive` lets a dropped cache's slot be pruned.
struct Slot {
    id: u64,
    alive: Weak<()>,
    local: Box<dyn Any>,
}

thread_local! {
    static SLOTS: RefCell<Vec<Slot>> = const { RefCell::new(Vec::new()) };
}

/// Bounded plan cache with a per-thread LRU (SEAM-16 0.14 §3.10.1).
pub struct PlanCache<K, B> {
    id: u64,
    capacity: usize,
    epoch: AtomicU64,
    alive: Arc<()>,
    _types: PhantomData<fn() -> (K, B)>,
}

impl<K: Hash + Eq + Clone + 'static, B: 'static> PlanCache<K, B> {
    /// A cache holding at most `capacity` plans per request thread (minimum 1).
    pub fn new(capacity: usize) -> PlanCache<K, B> {
        PlanCache {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            capacity: capacity.max(1),
            epoch: AtomicU64::new(0),
            alive: Arc::new(()),
            _types: PhantomData,
        }
    }

    /// Runs `f` on the calling thread's map for this cache, after dropping it if an invalidation happened since its
    /// last use. This takes no lock and writes nothing shared: the epoch is only read.
    fn with_local<R>(&self, f: impl FnOnce(&mut Local<K, B>) -> R) -> R {
        // SEAM-16 INV-EXT-77: the hit path reads the epoch; only `invalidate` writes it
        let epoch = self.epoch.load(Ordering::Acquire);
        SLOTS.with(|slots| {
            let mut slots = slots.borrow_mut();
            let i = match slots.iter().position(|s| s.id == self.id) {
                Some(i) => i,
                None => {
                    // a new cache on this thread: prune the slots of dropped caches first
                    slots.retain(|s| s.alive.strong_count() > 0);
                    slots.push(Slot {
                        id: self.id,
                        alive: Arc::downgrade(&self.alive),
                        local: Box::new(Local::<K, B> {
                            epoch,
                            tick: 0,
                            entries: HashMap::new(),
                        }),
                    });
                    slots.len() - 1
                }
            };
            let fresh = || -> Box<dyn Any> {
                Box::new(Local::<K, B> {
                    epoch,
                    tick: 0,
                    entries: HashMap::new(),
                })
            };
            let Some(slot) = slots.get_mut(i) else {
                // unreachable: `i` was just found or pushed; run on a throwaway map rather than panic
                let mut l = Local::<K, B> {
                    epoch,
                    tick: 0,
                    entries: HashMap::new(),
                };
                return f(&mut l);
            };
            if !slot.local.is::<Local<K, B>>() {
                // ids are never reused, so a type mismatch cannot happen; start this thread's map over if it does
                slot.local = fresh();
            }
            let mut throwaway = Local::<K, B> {
                epoch,
                tick: 0,
                entries: HashMap::new(),
            };
            let local = slot
                .local
                .downcast_mut::<Local<K, B>>()
                .unwrap_or(&mut throwaway);
            if local.epoch != epoch {
                local.entries.clear();
                local.epoch = epoch;
            }
            f(local)
        })
    }

    /// Returns the cached plan for `key`, or builds it with `build` (the binding steps for the key) and caches it in
    /// the calling thread's LRU. A key with no steps resolves to `PlanRef::Empty`: no plan is built and no worker is
    /// reached (INV-EXT-38). A hit allocates nothing, takes no exclusive lock and writes no shared memory
    /// (INV-EXT-77); a bound plan's `Arc` refcount is the one shared write, and only for that bucket's requests.
    pub fn get_or_build(
        &self,
        key: &K,
        build: impl FnOnce() -> Vec<PlanStep<B>>,
    ) -> Result<PlanRef<B>, PlanError> {
        let hit = self.with_local(|l| {
            l.tick = l.tick.wrapping_add(1);
            let tick = l.tick;
            l.entries.get_mut(key).map(|(plan, used)| {
                *used = tick;
                plan.clone()
            })
        });
        if let Some(plan) = hit {
            return Ok(plan);
        }
        // the epoch the build starts from: a plan built across an invalidation may be stale, so it is not cached
        let built_at = self.epoch.load(Ordering::Acquire);
        // the miss: build outside the thread-local borrow, so a builder that consults the cache cannot re-enter it
        let steps = build();
        for s in &steps {
            // SEAM-16 INV-EXT-24: an asynchronous hook never vetoes or reverses an acknowledged operation, so it can
            // never be a required gate. A `Declared` hook subscribed in its asynchronous form needs the same refusal
            // once the manifest declaration reaches the plan (dispatcher, WP-D1-07).
            if s.required && s.hook.descriptor().mode == DispatchMode::Async {
                return Err(PlanError::AsyncHookCannotBeRequired);
            }
            // SEAM-16 INV-EXT-18: a required gate never fails open, so a plan that would let it is refused.
            if s.required && !s.failure.permitted_for_required_gate() {
                return Err(PlanError::RequiredGateFailsOpen);
            }
            if !s.hook.descriptor().subscribable {
                return Err(PlanError::NotSubscribable);
            }
        }
        // SEAM-16 INV-EXT-38: with no enabled binding the request takes the empty plan, a value
        let plan = if steps.is_empty() {
            PlanRef::Empty
        } else {
            PlanRef::Bound(Arc::new(PipelinePlan { steps }))
        };
        let capacity = self.capacity;
        self.with_local(|l| {
            if l.epoch != built_at {
                // an invalidation landed during the build: this request uses the plan once (guard G5 re-checks it at
                // W6), and the next lookup builds from the new bindings
                return;
            }
            if l.entries.len() >= capacity && !l.entries.contains_key(key) {
                evict_oldest(&mut l.entries);
            }
            l.entries.insert(key.clone(), (plan.clone(), l.tick));
        });
        Ok(plan)
    }

    /// Drops every thread's cached plans (on `binding.changed` or a generation mismatch observed at a guard). The key is
    /// not used: invalidation is coarse by design (SEAM-16 0.14 §3.10.1).
    pub fn invalidate(&self, _key: &K) {
        self.invalidate_all();
    }

    /// Drops every thread's cached plans: each thread clears its map at its next lookup.
    pub fn invalidate_all(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Number of plans the calling thread has cached (after any pending invalidation).
    pub fn len(&self) -> usize {
        self.with_local(|l| l.entries.len())
    }

    /// Whether the calling thread has cached no plan.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn evict_oldest<K: Hash + Eq + Clone, V>(entries: &mut HashMap<K, (V, u64)>) {
    let oldest = entries
        .iter()
        .min_by_key(|(_, (_, used))| *used)
        .map(|(k, _)| k.clone());
    if let Some(k) = oldest {
        entries.remove(&k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hook(name: &str) -> HookId {
        HookId::from_name(name).unwrap()
    }

    fn step(required: bool, failure: FailurePolicy) -> PlanStep<u32> {
        PlanStep {
            binding: 1,
            hook: hook("put.admit"),
            required,
            failure,
        }
    }

    #[test]
    fn ct_ext_43_unbound_buckets_take_the_empty_plan_value() {
        let c: PlanCache<&str, u32> = PlanCache::new(DEFAULT_CAPACITY);
        let a = c.get_or_build(&"bucket-a", Vec::new).unwrap();
        let b = c.get_or_build(&"bucket-b", Vec::new).unwrap();
        assert_eq!(a, PlanRef::Empty, "an unbound bucket takes the empty plan");
        assert_eq!(b, PlanRef::Empty, "no per-bucket plan is built");
        assert!(a.steps().is_empty());
        // positive pair: a bound bucket gets its own non-empty plan
        let bound = c
            .get_or_build(&"bucket-c", || vec![step(true, FailurePolicy::Deny)])
            .unwrap();
        assert!(!bound.is_empty());
        assert_eq!(bound.steps().len(), 1);
        // cached: the builder is not called again, and the same plan comes back
        let again = c
            .get_or_build(&"bucket-c", || panic!("rebuilt a cached plan"))
            .unwrap();
        match (&bound, &again) {
            (PlanRef::Bound(x), PlanRef::Bound(y)) => assert!(Arc::ptr_eq(x, y)),
            _ => panic!("bound plans expected"),
        }
    }

    #[test]
    fn required_gate_that_fails_open_is_refused() {
        let c: PlanCache<u8, u32> = PlanCache::new(8);
        assert_eq!(
            c.get_or_build(&1, || vec![step(true, FailurePolicy::SkipOnTimeout)]),
            Err(PlanError::RequiredGateFailsOpen)
        );
        assert!(c.is_empty(), "a refused plan is not cached");
        assert!(
            c.get_or_build(&1, || vec![step(false, FailurePolicy::SkipOnTimeout)])
                .is_ok()
        );
        let cc = PlanStep {
            binding: 1,
            hook: hook("object.commit-check"),
            required: false,
            failure: FailurePolicy::Deny,
        };
        assert_eq!(
            c.get_or_build(&2, || vec![cc]),
            Err(PlanError::NotSubscribable)
        );
    }

    #[test]
    fn async_hook_cannot_be_required() {
        use nv_stx_extension_api::hooks::CATALOGUE;
        let asyncs: Vec<HookId> = CATALOGUE
            .iter()
            .filter(|d| d.mode == DispatchMode::Async)
            .map(|d| d.id)
            .collect();
        assert_eq!(asyncs.len(), 12, "SEAM-16 §3.9 lists 12 async hooks");
        let c: PlanCache<u16, u32> = PlanCache::new(64);
        for h in asyncs {
            let required = PlanStep {
                binding: 1,
                hook: h,
                required: true,
                failure: FailurePolicy::Deny,
            };
            assert_eq!(
                c.get_or_build(&h.code(), || vec![required]),
                Err(PlanError::AsyncHookCannotBeRequired),
                "{} accepted as a required gate",
                h.name()
            );
            assert!(c.is_empty(), "a refused plan is not cached");
            // positive pair: the same hook as an optional subscription builds
            let optional = PlanStep {
                binding: 1,
                hook: h,
                required: false,
                failure: FailurePolicy::RetryThenDeadLetter,
            };
            let plan = c.get_or_build(&h.code(), || vec![optional]).unwrap();
            assert_eq!(plan.steps().len(), 1);
            c.invalidate(&h.code());
        }
        // a synchronous gate may still be required
        assert!(
            c.get_or_build(&0, || vec![step(true, FailurePolicy::Deny)])
                .is_ok()
        );
    }

    #[test]
    fn bounded_lru_and_invalidate() {
        let c: PlanCache<u32, u32> = PlanCache::new(3);
        for k in 0..3 {
            c.get_or_build(&k, Vec::new).unwrap();
        }
        c.get_or_build(&0, || panic!("cached")).unwrap(); // touch 0; 1 is now the oldest
        c.get_or_build(&3, Vec::new).unwrap();
        assert_eq!(c.len(), 3);
        let mut rebuilt = false;
        c.get_or_build(&1, || {
            rebuilt = true;
            Vec::new()
        })
        .unwrap();
        assert!(rebuilt, "the least recently used entry was evicted");
        c.invalidate(&0);
        let mut rebuilt = false;
        c.get_or_build(&0, || {
            rebuilt = true;
            Vec::new()
        })
        .unwrap();
        assert!(rebuilt, "invalidate drops the entry");
    }

    #[test]
    fn each_thread_keeps_its_own_lru_and_every_thread_sees_an_invalidation() {
        let c: Arc<PlanCache<u32, u32>> = Arc::new(PlanCache::new(8));
        c.get_or_build(&7, Vec::new).unwrap();
        // another thread has its own map: it builds key 7 itself, then caches it
        let c2 = Arc::clone(&c);
        std::thread::spawn(move || {
            let mut built = 0;
            c2.get_or_build(&7, || {
                built += 1;
                Vec::new()
            })
            .unwrap();
            c2.get_or_build(&7, || panic!("cached on this thread"))
                .unwrap();
            assert_eq!(built, 1, "the other thread built its own entry once");
        })
        .join()
        .unwrap();
        // still cached here
        c.get_or_build(&7, || panic!("cached on the main thread"))
            .unwrap();
        // an invalidation from another thread reaches this thread's map
        let c3 = Arc::clone(&c);
        std::thread::spawn(move || c3.invalidate(&7))
            .join()
            .unwrap();
        let mut rebuilt = false;
        c.get_or_build(&7, || {
            rebuilt = true;
            vec![step(true, FailurePolicy::Deny)]
        })
        .unwrap();
        assert!(
            rebuilt,
            "an invalidation on any thread drops this thread's plans"
        );
    }

    #[test]
    fn a_plan_built_across_an_invalidation_is_not_cached() {
        let c: PlanCache<u32, u32> = PlanCache::new(8);
        // a binding change lands while the plan is built: the old (empty) plan is used once, not cached
        let stale = c
            .get_or_build(&5, || {
                c.invalidate(&5);
                Vec::new()
            })
            .unwrap();
        assert!(stale.is_empty());
        assert!(
            c.is_empty(),
            "a plan built across an invalidation is not cached"
        );
        let mut rebuilt = false;
        let fresh = c
            .get_or_build(&5, || {
                rebuilt = true;
                vec![step(true, FailurePolicy::Deny)]
            })
            .unwrap();
        assert!(rebuilt, "the next lookup builds from the new bindings");
        assert_eq!(
            fresh.steps().len(),
            1,
            "the new required gate is in the plan"
        );
        // positive pair: with no invalidation during the build, the plan is cached
        c.get_or_build(&5, || {
            panic!("a plan built without an invalidation is cached")
        })
        .unwrap();
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn a_dropped_cache_leaves_no_thread_local_slot_behind() {
        let count = || SLOTS.with(|s| s.borrow().len());
        let first: PlanCache<u8, u32> = PlanCache::new(4);
        first.get_or_build(&1, Vec::new).unwrap();
        let before = count();
        drop(first);
        // the next new cache on this thread prunes the dropped one's slot
        let second: PlanCache<u8, u32> = PlanCache::new(4);
        second.get_or_build(&1, Vec::new).unwrap();
        assert_eq!(
            count(),
            before,
            "the dropped cache's slot was replaced, not added"
        );
    }
}
