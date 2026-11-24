//! q193 (b) (operator ruling, option (b)): key DELETEs of one bucket that arrive while another DELETE of that bucket is
//! in flight are deleted together, several in ONE metadata transaction (object-io `delete::delete_group_ordered`), so
//! the bucket's PolicyStripe and usage-shard locks are taken once per group instead of once per key. Behind the product
//! key `object_meta_group_delete` (`crate::config::OBJECT_META_GROUP_DELETE_KEY`), off by default.
//!
//! Leader and followers, as the S6.28 L1 group publication (`bench_ack::Grouper`), with no thread of its own and no
//! gather window: each DELETE queues itself. While no DELETE of its bucket leads, it leads: it takes its own DELETE and,
//! in queue order, every queued DELETE that may share its transaction (`delete::may_group_delete`, at most
//! `delete::MAX_DELETE_GROUP`), deletes them, and hands the lead on. A lone DELETE leads at once and runs the per-key
//! path inside its lead, never waiting for anyone, so the DELETEs of its bucket that arrive meanwhile queue and form the
//! next group. A member the group does not decide (`GroupDeleted::PerKey`) runs the per-key path on its own thread,
//! under its own CommitId, exactly as with the key off.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use nv_stx_errors::NvStxError;
use nv_stx_metadata::authority::MetadataAuthority;
use nv_stx_object_io::pipeline::delete::{
    DeleteOutcome, DeleteRequest, GroupDeleted, MAX_DELETE_GROUP, OrderStamp,
    delete_current_ordered, delete_group_ordered, may_group_delete,
};
use nv_stx_object_io::pipeline::versioning::VersionPolicy;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, OutboxEventId};
use nv_stx_types::name::ObjectKey;

/// The grouper of this process's key DELETEs ([`DeleteGrouper::delete`]); takes no DELETE while it is off.
#[derive(Debug, Default)]
pub(crate) struct DeleteGrouper {
    /// `object_meta_group_delete`, read at start; off by default.
    on: AtomicBool,
    state: Mutex<State>,
    changed: Condvar,
    /// DELETEs committed in a group transaction, and the group transactions that committed.
    pub(crate) grouped: AtomicU64,
    pub(crate) groups: AtomicU64,
}

#[derive(Debug, Default)]
struct State {
    next: u64,
    queue: VecDeque<(u64, Arc<Job>)>,
    /// Each decided DELETE's answer.
    done: HashMap<u64, GroupDeleted>,
    /// The buckets one of whose DELETEs leads now.
    leading: HashSet<BucketId>,
}

/// One queued DELETE: an owned copy of its request, so the lead can delete it on its own thread while the DELETE's
/// thread waits for its answer.
#[derive(Debug)]
struct Job {
    ctx: RequestContext,
    bucket: BucketId,
    key: ObjectKey,
    generation: InternalGenerationId,
    commit_id: CommitId,
    handoff_event_id: OutboxEventId,
    removed_event_id: Option<OutboxEventId>,
    now_ns: i64,
    versioning: Option<&'static dyn VersionPolicy>,
    marker_generation: Option<InternalGenerationId>,
    bypass_governance: bool,
    metered: bool,
    metering_event_id: Option<OutboxEventId>,
    stamp: OrderStamp,
}

impl Job {
    /// The job of `req` under `stamp`, or `None` when it never groups: it withdraws given-up PUTs, or its versioning
    /// provider is not this thread's bound one (`exec::versioning::object_policy`, the one the DELETE arm passes).
    fn of(req: &DeleteRequest<'_>, stamp: OrderStamp) -> Option<Self> {
        if !req.withdraw.is_empty() || !req.withdraw_chunks.is_empty() {
            return None;
        }
        let versioning = super::versioning::object_policy();
        let same = match (req.versioning, versioning) {
            (None, None) => true,
            (Some(a), Some(b)) => std::ptr::addr_eq(a, b),
            _ => false,
        };
        same.then(|| Self {
            ctx: req.ctx.clone(),
            bucket: req.bucket,
            key: req.key.clone(),
            generation: req.generation,
            commit_id: req.commit_id,
            handoff_event_id: req.handoff_event_id,
            removed_event_id: req.removed_event_id,
            now_ns: req.now_ns,
            versioning,
            marker_generation: req.marker_generation,
            bypass_governance: req.bypass_governance,
            metered: req.metered,
            metering_event_id: req.metering_event_id,
            stamp,
        })
    }

    /// The request this job deletes, as its DELETE arm built it.
    fn request(&self) -> DeleteRequest<'_> {
        DeleteRequest {
            ctx: &self.ctx,
            bucket: self.bucket,
            key: &self.key,
            generation: self.generation,
            commit_id: self.commit_id,
            handoff_event_id: self.handoff_event_id,
            removed_event_id: self.removed_event_id,
            now_ns: self.now_ns,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: self.versioning,
            marker_generation: self.marker_generation,
            bypass_governance: self.bypass_governance,
            metered: self.metered,
            metering_event_id: self.metering_event_id,
        }
    }

    /// Whether `self` and `other` may share a group transaction: one order stamp decision and
    /// `delete::may_group_delete` (one bucket and scope, distinct keys).
    fn compatible(&self, other: &Self) -> bool {
        self.stamp == other.stamp && may_group_delete(&self.request(), &other.request())
    }
}

/// Removes a DELETE's own job from the queue (and any answer for it) when its call ends, however it ends.
struct Own<'a> {
    grouper: &'a DeleteGrouper,
    id: u64,
}

impl Drop for Own<'_> {
    fn drop(&mut self) {
        let mut s = self.grouper.lock();
        s.queue.retain(|(i, _)| *i != self.id);
        s.done.remove(&self.id);
    }
}

/// Ends a lead, panicking or not: every member still undecided goes per key, and the bucket's lead is handed on.
struct Lead<'a> {
    grouper: &'a DeleteGrouper,
    bucket: BucketId,
    ids: Vec<u64>,
    results: Vec<GroupDeleted>,
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        let mut results = std::mem::take(&mut self.results).into_iter();
        let mut s = self.grouper.lock();
        for id in &self.ids {
            s.done
                .insert(*id, results.next().unwrap_or(GroupDeleted::PerKey));
        }
        s.leading.remove(&self.bucket);
        drop(s);
        self.grouper.changed.notify_all();
    }
}

impl DeleteGrouper {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Turns grouping on or off (`object_meta_group_delete`, read at start); one WARN when on.
    pub(crate) fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::Relaxed);
        if on {
            tracing::warn!(
                key = crate::config::OBJECT_META_GROUP_DELETE_KEY,
                max = MAX_DELETE_GROUP,
                "q193: key DELETEs of one bucket that arrive while another of its DELETEs is in flight are deleted \
                 several per metadata transaction (the bucket's locks taken once per group); off by default"
            );
        }
    }

    /// Whether grouping is on.
    pub(crate) fn is_on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// Deletes `req` under `stamp`: in a group transaction when grouping is on and `req` may group (its answer is the
    /// group's for it), else, or when the group gives it back, on the per-key path (`delete::delete_current_ordered`),
    /// exactly as with grouping off.
    ///
    /// # Errors
    /// As `delete::delete_current_ordered`; an undetermined group commit answers `MD_AMBIGUOUS_COMMIT` under `req`'s
    /// own CommitId, which the caller reconciles as it reconciles an undetermined per-key DELETE.
    pub(crate) async fn delete<M: MetadataAuthority>(
        &self,
        meta: &M,
        req: &DeleteRequest<'_>,
        stamp: OrderStamp,
    ) -> Result<DeleteOutcome, NvStxError> {
        let job = match self.is_on().then(|| Job::of(req, stamp)).flatten() {
            Some(j) => Arc::new(j),
            None => return delete_current_ordered(meta, req, stamp).await,
        };
        match self.decide(meta, &job).await {
            GroupDeleted::Decided(r) => r,
            GroupDeleted::PerKey => delete_current_ordered(meta, req, stamp).await,
        }
    }

    /// Queues `job` and waits for its answer, leading its bucket's next group when no DELETE of the bucket leads.
    async fn decide<M: MetadataAuthority>(&self, meta: &M, job: &Arc<Job>) -> GroupDeleted {
        let id = {
            let mut s = self.lock();
            let id = s.next;
            s.next = s.next.wrapping_add(1);
            s.queue.push_back((id, Arc::clone(job)));
            id
        };
        // however this call ends, its job leaves the queue with it: no later lead deletes a job whose thread is gone
        let _own = Own { grouper: self, id };
        loop {
            let group = {
                let mut s = self.lock();
                loop {
                    if let Some(d) = s.done.remove(&id) {
                        return d;
                    }
                    if !s.leading.contains(&job.bucket) {
                        break;
                    }
                    s = self.changed.wait(s).unwrap_or_else(PoisonError::into_inner);
                }
                s.leading.insert(job.bucket);
                Self::take(&mut s.queue, id)
            };
            let mut lead = Lead {
                grouper: self,
                bucket: job.bucket,
                ids: group.iter().map(|g| g.0).collect(),
                results: Vec::new(),
            };
            lead.results = self.run(meta, &group).await;
            drop(lead);
        }
    }

    /// The group a lead deletes: its own job `own` first, then, in queue order, every queued job compatible with all
    /// taken so far, at most `MAX_DELETE_GROUP`. The others stay queued, in order.
    fn take(queue: &mut VecDeque<(u64, Arc<Job>)>, own: u64) -> Vec<(u64, Arc<Job>)> {
        let mut taken: Vec<(u64, Arc<Job>)> = Vec::new();
        if let Some(at) = queue.iter().position(|(i, _)| *i == own)
            && let Some(e) = queue.remove(at)
        {
            taken.push(e);
        }
        let mut left = VecDeque::with_capacity(queue.len());
        while let Some(e) = queue.pop_front() {
            if !taken.is_empty()
                && taken.len() < MAX_DELETE_GROUP
                && taken.iter().all(|t| t.1.compatible(&e.1))
            {
                taken.push(e);
            } else {
                left.push_back(e);
            }
        }
        *queue = left;
        taken
    }

    /// One lead's deletion of `group`: each member's answer, in order. A group of one (the lead's own DELETE) takes the
    /// per-key path in the lead.
    async fn run<M: MetadataAuthority>(
        &self,
        meta: &M,
        group: &[(u64, Arc<Job>)],
    ) -> Vec<GroupDeleted> {
        let Some((_, first)) = group.first() else {
            return Vec::new();
        };
        if group.len() == 1 {
            let r = delete_current_ordered(meta, &first.request(), first.stamp).await;
            return vec![GroupDeleted::Decided(r)];
        }
        let reqs: Vec<DeleteRequest<'_>> = group.iter().map(|(_, j)| j.request()).collect();
        let out = delete_group_ordered(meta, &reqs, first.stamp).await;
        let committed = out
            .iter()
            .filter(|d| matches!(d, GroupDeleted::Decided(Ok(_))))
            .count();
        if committed > 0 {
            self.grouped.fetch_add(
                u64::try_from(committed).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            self.groups.fetch_add(1, Ordering::Relaxed);
        }
        tracing::debug!(
            members = group.len(),
            committed,
            "q193: a DELETE group ran; members it did not decide delete per key"
        );
        out
    }

    /// Tests: the jobs queued now.
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.lock().queue.len()
    }

    /// Tests: queues `req` as a DELETE waiting for its group would (its ID); `None` when it never groups.
    #[cfg(test)]
    pub(crate) fn queue_for_test(&self, req: &DeleteRequest<'_>, stamp: OrderStamp) -> Option<u64> {
        let job = Arc::new(Job::of(req, stamp)?);
        let mut s = self.lock();
        let id = s.next;
        s.next = s.next.wrapping_add(1);
        s.queue.push_back((id, job));
        Some(id)
    }

    /// Tests: the group a lead whose own job is `own` would take now (their IDs, `own` first); the rest stay queued.
    #[cfg(test)]
    pub(crate) fn take_for_test(&self, own: u64) -> Vec<u64> {
        Self::take(&mut self.lock().queue, own)
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    /// Tests: whether queued DELETE `id` was decided by a group (`Some(true)`) or given back per key (`Some(false)`).
    #[cfg(test)]
    pub(crate) fn decided(&self, id: u64) -> Option<bool> {
        self.lock()
            .done
            .get(&id)
            .map(|d| matches!(d, GroupDeleted::Decided(_)))
    }
}
