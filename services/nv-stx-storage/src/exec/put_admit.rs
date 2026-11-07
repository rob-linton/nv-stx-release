//! `put.admit` on a PutObject, after admission and before `Accepted` (WP-D1-07 slice 2; SEAM-16 §3.9, §3.20.2).
//!
//! The gate is the process's `HookDispatcher`: the zero-plugin host in every build (no binding can exist, so nothing
//! vetoes, INV-EXT-79), and on a bed built with the `dev-gate` feature and a `[dev_gate]` table, the development gate
//! provider, which asks `nv-stx-plugin dev --serve` over `nvpv/1`. It sees the PUT's `Content-Type` and
//! `x-amz-meta-*` (SEAM-08 PutTarget fields 5 and 6) and nothing else: no body (INV-EXT-32). Storage enforces it
//! (INV-EXT-22): a veto, a missing or failed provider, or an outcome this PUT cannot apply refuses the PUT before any
//! byte is staged, and none of them is ever a pass (INV-EXT-18).

use std::sync::Arc;
use std::time::Duration;

use nv_stx_errors::{ErrorCode, ext};
use nv_stx_extension_api::dispatch::{HookDispatcher, MetadataView};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::RequestContext;

/// How long one `put.admit` may take before the gate fails (closed).
pub(crate) const PUT_ADMIT_DEADLINE: Duration = Duration::from_secs(2);

/// The gate every build starts with: the zero-plugin host (INV-EXT-79).
pub(crate) fn zero_plugin_gate() -> Arc<dyn HookDispatcher> {
    Arc::new(nv_stx_extension::zero_plugin::ZeroPluginHost)
}

/// Runs `put.admit` for the PutObject `t` under `ctx`; `Err` is the refusal's status and registered code.
pub(crate) fn run(
    gate: &dyn HookDispatcher,
    ctx: &RequestContext,
    t: &px::PutTarget,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let Some(hook) = HookId::from_name("put.admit") else {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    };
    // no allocation for a PUT without x-amz-meta-* (the common case)
    let md: Vec<(&[u8], &[u8])> = t
        .user_metadata
        .iter()
        .map(|e| (e.name.as_slice(), e.value.as_slice()))
        .collect();
    let view = MetadataView {
        content_type: &t.content_type,
        user_metadata: &md,
    };
    match gate.metadata_gate(ctx, hook, view, PUT_ADMIT_DEADLINE) {
        Ok(GateOutcome::Continue) => Ok(()),
        // SEAM-16 INV-EXT-18: a veto refuses; so does an outcome a PUT cannot apply yet (a restriction or a required
        // profile has no enforcement point here), never a pass
        Ok(_) => Err((RpcStatus::Failed, ext::EXT_HOOK_DENIED)),
        // SEAM-16 INV-EXT-39: a missing or failed provider is an explicit error, never a fallback to no gate
        Err(ExtError::ProviderMissing) => Err((RpcStatus::Failed, ext::EXT_PROVIDER_MISSING)),
        Err(_) => Err((RpcStatus::Failed, ext::EXT_PROVIDER_UNAVAILABLE)),
    }
}

/// How long one `object.committed` delivery may take.
#[cfg(feature = "dev-gate")]
pub(crate) const COMMITTED_DEADLINE: Duration = Duration::from_secs(2);

/// Events waiting for the delivery thread; a full queue drops the event (at-least-once is the outbox consumer's,
/// WP-D1-07 task 5 slice 2).
#[cfg(feature = "dev-gate")]
const COMMITTED_QUEUE: usize = 64;

/// One `object.committed` event of a PutObject, copied from its target before the PUT runs (WP-D1-07 task 5 slice 1,
/// bed `dev-gate` builds only).
#[cfg(feature = "dev-gate")]
#[derive(Debug)]
pub(crate) struct CommittedEvent {
    operation_id: u128,
    bucket: Vec<u8>,
    key: Vec<u8>,
    size: u64,
    content_type: Vec<u8>,
    user_metadata: Vec<(Vec<u8>, Vec<u8>)>,
}

#[cfg(feature = "dev-gate")]
impl CommittedEvent {
    /// The event of the PutObject `t` under `ctx`, keyed by the request's own operation ID.
    pub(crate) fn of(ctx: &RequestContext, t: &px::PutTarget) -> CommittedEvent {
        CommittedEvent {
            operation_id: u128::from_be_bytes(*ctx.request_id().as_bytes()),
            bucket: t.bucket.clone(),
            key: t.key.clone(),
            // Put0 (SEAM-08 §3.28): a PUT without declared_len was refused before it got here
            size: t.declared_len.unwrap_or(0),
            content_type: t.content_type.clone(),
            user_metadata: t
                .user_metadata
                .iter()
                .map(|e| (e.name.clone(), e.value.clone()))
                .collect(),
        }
    }
}

/// The `object.committed` deliverer: one thread per storage, fed by a bounded queue, sending each event to the
/// development gate's `dev --serve` after its PUT is acknowledged. SEAM-16 INV-EXT-24: the PUT's response is built
/// before the event is queued, and nothing the delivery returns reaches it; a failure is only logged.
#[cfg(feature = "dev-gate")]
#[derive(Debug)]
pub(crate) struct Committer {
    tx: std::sync::mpsc::SyncSender<CommittedEvent>,
}

#[cfg(feature = "dev-gate")]
impl Committer {
    /// Starts the delivery thread over `gate`; `None` (logged) when the thread cannot start, so no event is queued.
    pub(crate) fn start(gate: Arc<nv_stx_dev_gate::DevGate>) -> Option<Committer> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<CommittedEvent>(COMMITTED_QUEUE);
        let spawned = std::thread::Builder::new()
            .name("ext-committed".to_owned())
            .spawn(move || {
                let Some(hook) = HookId::from_name("object.committed") else {
                    return;
                };
                while let Ok(ev) = rx.recv() {
                    deliver(&gate, hook, &ev);
                }
            });
        match spawned {
            Ok(_) => Some(Committer { tx }),
            Err(e) => {
                tracing::warn!(error = %e, "exec: the object.committed thread did not start; no event is delivered");
                None
            }
        }
    }

    /// Queues `ev` when `resp` is the PUT's success; a full queue drops the event (logged), never waits.
    pub(crate) fn after(&self, resp: &nv_stx_rpc::proto::ResponseEnvelope, ev: CommittedEvent) {
        let completed = matches!(
            resp.body,
            Some(nv_stx_rpc::proto::response_envelope::Body::Completed(_))
        );
        if resp.status != RpcStatus::Ok.to_wire() || !completed {
            return;
        }
        if let Err(e) = self.tx.try_send(ev) {
            tracing::warn!(reason = %e, "exec: object.committed event dropped (the PUT stands)");
        }
    }
}

#[cfg(all(test, feature = "dev-gate"))]
mod committed_tests {
    use super::*;
    use nv_stx_rpc::proto::{ResponseEnvelope, response_envelope::Body};

    fn ev(key: &[u8]) -> CommittedEvent {
        CommittedEvent {
            operation_id: 1,
            bucket: b"b1".to_vec(),
            key: key.to_vec(),
            size: 5,
            content_type: Vec::new(),
            user_metadata: Vec::new(),
        }
    }

    fn resp(status: RpcStatus, completed: bool) -> ResponseEnvelope {
        ResponseEnvelope {
            status: status.to_wire(),
            error: None,
            required: None,
            body: completed.then(|| Body::Completed(px::Completed::default())),
        }
    }

    #[test]
    fn only_an_acknowledged_put_queues_its_event_and_a_full_queue_never_waits() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let c = Committer { tx };
        // DENY: a refused PUT, or an OK without its Completed body, queues nothing
        c.after(&resp(RpcStatus::Failed, true), ev(b"refused"));
        c.after(&resp(RpcStatus::Ok, false), ev(b"no-body"));
        assert!(rx.try_recv().is_err());
        // ALLOW: the acknowledged PUT's event is queued
        c.after(&resp(RpcStatus::Ok, true), ev(b"k1"));
        // a full queue drops the next event at once, never blocks the PUT's thread
        c.after(&resp(RpcStatus::Ok, true), ev(b"k2"));
        assert_eq!(rx.try_recv().map(|e| e.key), Ok(b"k1".to_vec()));
        assert!(rx.try_recv().is_err());
    }
}

#[cfg(feature = "dev-gate")]
fn deliver(gate: &nv_stx_dev_gate::DevGate, hook: HookId, ev: &CommittedEvent) {
    let md: Vec<(&[u8], &[u8])> = ev
        .user_metadata
        .iter()
        .map(|(n, v)| (n.as_slice(), v.as_slice()))
        .collect();
    let view = nv_stx_extension_api::provider_channel::dev_gate::CommittedView {
        bucket: &ev.bucket,
        key: &ev.key,
        size: ev.size,
        content_type: &ev.content_type,
        user_metadata: &md,
    };
    match gate.committed(ev.operation_id, hook, view, COMMITTED_DEADLINE) {
        Ok(()) => tracing::debug!("exec: object.committed acknowledged"),
        Err(e) => tracing::warn!(
            error = ?e,
            "exec: object.committed delivery failed (the PUT stands, SEAM-16 INV-EXT-24)"
        ),
    }
}
