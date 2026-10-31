//! `BindingResolver` plan cache with the shared empty plan (SEAM-16 §3.10.1; INV-EXT-38).
//!
//! The cache key is generic: the real key is `(namespace, bucket, BindingSetGeneration, PipelineGeneration,
//! PlanOperation)` (SEAM-16 0.2 §3.10.1), whose identity and generation types are SEAM-02's and arrive with that
//! crate. Binding identifiers are generic for the same reason.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;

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

impl<B> PipelinePlan<B> {
    /// Whether no binding applies (the empty-plan fast path).
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The steps in owner order, then hook order.
    pub fn steps(&self) -> &[PlanStep<B>] {
        &self.steps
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

/// Bounded plan cache (SEAM-16 §3.10.1: 4 096 entries per service instance).
pub struct PlanCache<K, B> {
    capacity: usize,
    tick: u64,
    entries: HashMap<K, (Arc<PipelinePlan<B>>, u64)>,
    empty: Arc<PipelinePlan<B>>,
}

/// Default capacity of the plan cache (SEAM-16 §3.30).
pub const DEFAULT_CAPACITY: usize = 4096;

impl<K: Hash + Eq + Clone, B: Clone> PlanCache<K, B> {
    /// A cache holding at most `capacity` plans (minimum 1).
    pub fn new(capacity: usize) -> PlanCache<K, B> {
        PlanCache {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::new(),
            empty: Arc::new(PipelinePlan { steps: Vec::new() }),
        }
    }

    /// The shared empty plan.
    pub fn empty_plan(&self) -> Arc<PipelinePlan<B>> {
        Arc::clone(&self.empty)
    }

    /// Returns the cached plan for `key`, or builds it with `build` (the binding steps for the key) and caches it.
    /// A key with no steps maps to the one shared empty plan: no plan is built per bucket and no worker is reached
    /// (INV-EXT-38).
    pub fn get_or_build(
        &mut self,
        key: &K,
        build: impl FnOnce() -> Vec<PlanStep<B>>,
    ) -> Result<Arc<PipelinePlan<B>>, PlanError> {
        self.tick = self.tick.wrapping_add(1);
        if let Some((plan, used)) = self.entries.get_mut(key) {
            *used = self.tick;
            return Ok(Arc::clone(plan));
        }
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
        // SEAM-16 INV-EXT-38: with no enabled binding the request takes the cached empty plan.
        let plan = if steps.is_empty() {
            Arc::clone(&self.empty)
        } else {
            Arc::new(PipelinePlan { steps })
        };
        if self.entries.len() >= self.capacity {
            self.evict_one();
        }
        self.entries
            .insert(key.clone(), (Arc::clone(&plan), self.tick));
        Ok(plan)
    }

    /// Drops the entry for `key` (on `binding.changed` or a generation mismatch observed at a guard).
    pub fn invalidate(&mut self, key: &K) {
        self.entries.remove(key);
    }

    /// Number of cached entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn evict_one(&mut self) {
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, (_, used))| *used)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            self.entries.remove(&k);
        }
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
    fn ct_ext_43_empty_plan_shared() {
        let mut c: PlanCache<&str, u32> = PlanCache::new(DEFAULT_CAPACITY);
        let a = c.get_or_build(&"bucket-a", Vec::new).unwrap();
        let b = c.get_or_build(&"bucket-b", Vec::new).unwrap();
        assert!(a.is_empty());
        assert!(
            Arc::ptr_eq(&a, &c.empty_plan()),
            "unbound bucket shares the empty plan"
        );
        assert!(Arc::ptr_eq(&a, &b), "no per-bucket empty plan is built");
        // positive pair: a bound bucket gets its own non-empty plan
        let bound = c
            .get_or_build(&"bucket-c", || vec![step(true, FailurePolicy::Deny)])
            .unwrap();
        assert!(!bound.is_empty());
        assert!(!Arc::ptr_eq(&bound, &c.empty_plan()));
        // cached: the builder is not called again
        let again = c
            .get_or_build(&"bucket-c", || panic!("rebuilt a cached plan"))
            .unwrap();
        assert!(Arc::ptr_eq(&bound, &again));
    }

    #[test]
    fn required_gate_that_fails_open_is_refused() {
        let mut c: PlanCache<u8, u32> = PlanCache::new(8);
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
        let mut c: PlanCache<u16, u32> = PlanCache::new(64);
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
        let mut c: PlanCache<u32, u32> = PlanCache::new(3);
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
}
