//! S4.23 task 5 slice 1c: the committed feed's delivery port on a product start. Each `object.committed` event is
//! delivered, as a job under its lease, to the supervised worker of the event's own binding: the binding the bucket's
//! records name ([`super::super::binding_gate::committed_plan_resolved_in`], keyed to the namespace whose outbox the
//! event came from), resolved to its release's `nvstx-worker@<slot>` unit by the binding resolver
//! ([`crate::exec::resolver::Resolver::bound`]). Rules:
//! - **Only under its own binding** (SEAM-16 INV-EXT-29): an event is never delivered under another binding's key,
//!   settings or release, and never under a port-wide default; an event without its binding is held, never guessed.
//! - **Fail closed** (INV-EXT-18, INV-EXT-39): a release not on this node, a launch that fails, a worker that crashes,
//!   misses its deadline or breaks its session answers the supervisor's code, and the event is delivered again later
//!   (the PUT stands, INV-EXT-24); a provider's refusal for good dead-letters it.
//! - **Unbound buckets** take the empty plan before this port is called (INV-EXT-38): nothing is resolved or launched.

use std::sync::Arc;
use std::time::Duration;

use nv_stx_extension::broker::job::JobLease;
use nv_stx_extension::supervisor::ObservedObject;
use nv_stx_extension_api::hooks::HookId;

use super::{
    CommittedEvent, Deliver, Delivery, DerivedOutput, FeedLease, JOB_PAGE_EXTRA, OutputGrant,
    OutputLease, OutputPort, delivered, output_grant,
};
use crate::exec::binding_gate::Bound;
use crate::exec::resolver::Resolver;

/// The product port (module doc).
pub(crate) struct ResolverDeliver {
    resolver: Arc<Resolver>,
    hook: HookId,
    /// (S4.23 t5 slice 2) The output terms every job's port is built on: the sink's inline bound and the grant check's
    /// clock (the host's stamp clock, as the sink's). `None`: no output, every output call `EXT_UNSUPPORTED`.
    output: Option<(u64, fn() -> u64)>,
}

// a job delivery ends within its page's extra budget (as the bed worker port's, S3.4 review H1)
const _: () = assert!(ResolverDeliver::DEADLINE.as_secs() < JOB_PAGE_EXTRA.as_secs());

impl ResolverDeliver {
    /// How long one delivery may take: the worker heartbeats through it (the bed worker port's value).
    pub(crate) const DEADLINE: Duration = Duration::from_secs(30);

    /// A port over `resolver`; `None` if the catalogue lacks the hook.
    pub(crate) fn new(resolver: Arc<Resolver>) -> Option<Self> {
        Some(Self {
            resolver,
            hook: HookId::from_name("object.committed")?,
            output: None,
        })
    }

    /// (S4.23 t5 slice 2) This port with derived outputs: each job's worker may stage one output under its own
    /// binding's field 17 `output.destination_grant` (none: no output), bounded by `inline_max` (the sink's), with the
    /// grant checked on `now_ms` at begin and finish; the feed then publishes it through its sink.
    pub(crate) fn with_output(mut self, inline_max: u64, now_ms: fn() -> u64) -> Self {
        self.output = Some((inline_max, now_ms));
        self
    }

    fn observe(
        &self,
        ev: &CommittedEvent,
        lease: Option<&dyn FeedLease>,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        // SEAM-16 INV-EXT-29: a delivered event always carries the binding its bucket's records name (a `Run` plan, or
        // a recorded job's draining binding); without one it is held, never delivered under another key
        let Some(binding) = ev.binding.as_deref() else {
            tracing::warn!(
                "object.committed feed: an event reached the resolving port without its binding; held"
            );
            return (Delivery::Retry, "EXT_PROVIDER_UNAVAILABLE", None);
        };
        // SEAM-16 INV-EXT-15: the worker is keyed to the namespace whose outbox the event came from (its egress scope),
        // as the bed worker port keys it
        // (S3.9 P3) and to the event's bucket, the one whose records named the binding, when the read left it unnamed:
        // what the binding's SCC-armed failpoints are selected by (`failpoint::BindingFaults`)
        let binding = Bound {
            namespace: Some(ev.namespace),
            bucket: binding.bucket.or(Some(*ev.bucket_id.as_bytes())),
            ..binding.clone()
        };
        let worker = match self.resolver.bound(&binding) {
            Ok(w) => w,
            Err(e) => return delivered(Err(e)),
        };
        let md: Vec<(&[u8], &[u8])> = ev
            .user_metadata
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect();
        let object = ObservedObject {
            bucket: &ev.bucket,
            key: &ev.key,
            size: ev.size,
            content_type: &ev.content_type,
            user_metadata: &md,
            version_seq: ev.version_seq,
            version_kind: ev.version_kind,
        };
        // S4.23 t5 slice 2 (S3.2 output methods, S3.5 part (c)): the job's port answers its own binding's grant only,
        // and its lease pins the release the worker was resolved for (nv-stx6's SEAM-16 condition 1)
        let port = match output_grant(Some(&binding)) {
            OutputGrant::Binding { grant, .. } => self
                .output
                .zip(grant)
                .map(|((inline_max, now_ms), grant)| OutputPort::new(grant, inline_max, now_ms)),
            OutputGrant::Host => None,
        };
        let staging = lease.map(|l| OutputLease::new(l, port, ev, binding.release));
        let lease = staging.as_ref().map(|l| l as &dyn JobLease);
        // only an acknowledged job answers its staged output (SEAM-16 INV-EXT-26: staging is a proposal; the sink
        // rechecks the grant and the job fence)
        delivered(
            worker
                .observe(self.hook, object, Self::DEADLINE, lease)
                .map(|()| staging.and_then(OutputLease::take)),
        )
    }
}

impl Deliver for ResolverDeliver {
    fn deliver(&self, ev: &CommittedEvent) -> (Delivery, &'static str) {
        let (d, o, _) = self.observe(ev, None);
        (d, o)
    }

    fn package_of(&self, ev: &CommittedEvent) -> Option<[u8; 32]> {
        ev.binding.as_deref().map(|b| b.release)
    }

    fn resolves(&self) -> bool {
        true
    }

    fn takes_job(&self) -> bool {
        true
    }

    fn deliver_job(
        &self,
        ev: &CommittedEvent,
        lease: &dyn FeedLease,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        self.observe(ev, Some(lease))
    }
}

#[cfg(test)]
mod tests;
