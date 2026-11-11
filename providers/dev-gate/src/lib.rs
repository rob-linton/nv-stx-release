//! `nv-stx-dev-gate`: the development gate provider (WP-D1-07 slice 2; bed only).
//!
//! A [`HookDispatcher`] whose `metadata_gate` sends each gate, as one `nvpv/1` `DISPATCH` of the family
//! `nv-stx.dev-gate.v1`, to the socket `nv-stx-plugin dev --serve` listens on; that tool runs the author's worker under
//! the local development launch ("local development, never isolation evidence") and answers with the worker's
//! outcome. nv-stx-storage links this crate only under its bed feature `dev-gate`, which check-layers keeps out of the
//! default, generic and every release graph; a default storage build keeps the zero-plugin host.
//!
//! WP-D1-07 task 5 slice 1: [`DevGate::committed`] delivers `object.committed` the same way (family minor 1), which
//! storage calls only after the PUT is acknowledged, off the request thread (INV-EXT-24).
//!
//! Fail closed (SEAM-16 INV-EXT-18, INV-EXT-39): an absent socket is `ProviderMissing`; a refused connection, a
//! `HELLO` that does not pin the configured release digest or account, a timeout, a broken session, a provider
//! status or a reply this release does not know is `ProviderUnavailable`. None of them ever lets a PUT through, and a
//! failed session is dropped and never reused (INV-EXT-80); the next gate connects again.
//!
//! One gate at a time: the session is held under a mutex, which serialises a bed's PUTs through the one author
//! worker. Development throughput only; nothing here is a performance or isolation figure.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use nv_stx_errors::ReconcileRef;
use nv_stx_extension_api::dispatch::{
    CandidateView, HookDispatcher, MetadataView, PartView, PrePublishOutcome, WindowView,
};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::plan::{PlanOperation, PlanRef};
use nv_stx_extension_api::provider_channel::dev_gate;
use nv_stx_extension_api::provider_channel::host::{
    ChannelError, DispatchIds, FamilyRef, HostSession, ProviderExpectation, Timeouts,
};
use nv_stx_extension_api::publication::DerivedOutput;
use nv_stx_types::context::RequestContext;

/// Where the gate is served and what its `HELLO` must pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevGateConfig {
    /// The socket `nv-stx-plugin dev --serve` listens on.
    pub socket: PathBuf,
    /// The release digest `dev --serve` printed: the SHA-256 of the worker executable it runs.
    pub release_digest: [u8; 32],
    /// The account `dev --serve` runs as (`SO_PEERCRED`).
    pub provider_uid: u32,
}

/// The development gate: put.admit (and any other metadata hook) answered by `nv-stx-plugin dev --serve`.
#[derive(Debug)]
pub struct DevGate {
    socket: PathBuf,
    expect: ProviderExpectation,
    session: Mutex<Option<HostSession>>,
}

impl DevGate {
    /// A gate for `cfg`. Nothing is connected until the first gate.
    pub fn new(cfg: DevGateConfig) -> DevGate {
        DevGate {
            socket: cfg.socket,
            expect: ProviderExpectation {
                admitted_digest: cfg.release_digest,
                families: vec![FamilyRef {
                    id: dev_gate::FAMILY.to_owned(),
                    major: dev_gate::MAJOR,
                }],
                peer_uid: Some(cfg.provider_uid),
            },
            session: Mutex::new(None),
        }
    }
}

/// The gate failure a provider's status is: a served worker's missed deadline or crash keeps its registered cause, and
/// (WP-D2-04 slice 5) a refusal keeps its own: a denial, a suspended or revoked binding, a call outside the capability
/// set. Every other status (a refused relaunch, an unregistered name) is unavailable. Never a pass.
fn status_error(status: Option<nv_stx_errors::ErrorCode>) -> ExtError {
    use nv_stx_errors::ext;
    match status {
        Some(c) if c == ext::EXT_HOOK_TIMEOUT => ExtError::HookTimeout,
        Some(c) if c == ext::EXT_WORKER_CRASHED => ExtError::WorkerCrashed,
        Some(c) if c == ext::EXT_HOOK_DENIED => ExtError::HookDenied,
        Some(c) if c == ext::EXT_BINDING_SUSPENDED => ExtError::BindingSuspended,
        Some(c) if c == ext::EXT_BINDING_REVOKED => ExtError::BindingRevoked,
        Some(c) if c == ext::EXT_CAPABILITY_DENIED => ExtError::CapabilityDenied,
        _ => ExtError::ProviderUnavailable,
    }
}

/// The gate failure a channel error is: an absent socket is a missing provider, everything else unavailable.
fn gate_error(e: &ChannelError) -> ExtError {
    match e {
        ChannelError::Missing(_) => ExtError::ProviderMissing,
        _ => ExtError::ProviderUnavailable,
    }
}

impl HookDispatcher for DevGate {
    fn plan(&self, _ctx: &RequestContext, _op: PlanOperation) -> Result<PlanRef, ExtError> {
        // the development gate is a metadata gate the caller runs before Accepted, not a pipeline step: no step, no
        // receipt, so G5 sees the empty plan
        Ok(PlanRef::Empty)
    }

    fn metadata_gate(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        // Rule (SEAM-16 0.23 §3.19.5): the correlation is the request's own identity, never a made-up one
        self.gate(
            u128::from_be_bytes(*ctx.request_id().as_bytes()),
            hook,
            input,
            deadline,
        )
    }

    fn pre_publish(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        self.candidate(
            u128::from_be_bytes(*ctx.request_id().as_bytes()),
            hook,
            input,
            deadline,
        )
    }

    fn inspect_window(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: WindowView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        self.inspect(
            u128::from_be_bytes(*ctx.request_id().as_bytes()),
            hook,
            input,
            deadline,
        )
    }

    fn part_gate(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: PartView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        self.part(
            u128::from_be_bytes(*ctx.request_id().as_bytes()),
            hook,
            input,
            deadline,
        )
    }
}

impl DevGate {
    /// The gate itself, keyed by the request's operation ID (its `RequestId`; [`HookDispatcher::metadata_gate`]
    /// passes it). Public for a caller with no kernel-minted `RequestContext`: a test or a bed tool.
    pub fn gate(
        &self,
        operation_id: u128,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let (reply, _) = self.call(
            operation_id,
            hook,
            |_| dev_gate::encode_request(input),
            deadline,
        )?;
        dev_gate::decode_reply(&reply)
    }

    /// Delivers one `object.committed` event (family minor 1), keyed by the PUT's operation ID. The caller sends it
    /// after the PUT is acknowledged (SEAM-16 INV-EXT-24), so every outcome is only reported: `Ok(None)` is the
    /// worker's ack, `HookError` its typed author error, and a missing or failed provider is as for [`DevGate::gate`].
    ///
    /// WP-D2-05 slice 1 (minor 5): `Ok(Some(output))` is an ack carrying one checked derived output, which the caller
    /// publishes through its `PublicationSink`. The request allows one only when the provider offered minor 5 or above
    /// (nv-stx6's condition 1: an older provider is never asked, and an output it sends anyway is a broken provider).
    pub fn committed(
        &self,
        operation_id: u128,
        hook: HookId,
        input: dev_gate::CommittedView<'_>,
        deadline: Duration,
    ) -> Result<Option<DerivedOutput>, ExtError> {
        let allowed = |minor: u32| minor.min(dev_gate::MINOR) >= dev_gate::MINOR_OUTPUT;
        let (reply, minor) = self.call(
            operation_id,
            hook,
            |minor| dev_gate::encode_committed(input, allowed(minor)),
            deadline,
        )?;
        dev_gate::decode_committed_reply(&reply, allowed(minor), input.key)
    }

    /// Runs one `object.pre-publish` gate (family minor 2) on the candidate, keyed by the request's operation ID
    /// ([`HookDispatcher::pre_publish`] passes it). `Ok` is the worker's answer, its proposal still unchecked: the
    /// caller rechecks it (SEAM-16 INV-EXT-26). Its typed author error is `HookError`, and a missing or failed provider
    /// is as for [`DevGate::gate`]. Public for a caller with no kernel-minted `RequestContext`: a test or a bed tool.
    pub fn candidate(
        &self,
        operation_id: u128,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        let (reply, _) = self.call(
            operation_id,
            hook,
            |_| dev_gate::encode_candidate(input),
            deadline,
        )?;
        dev_gate::decode_prepublish_reply(&reply)
    }

    /// Runs one `put.inspect` gate (family minor 3) on one window, keyed by the request's operation ID
    /// ([`HookDispatcher::inspect_window`] passes it). The window is SEAM-16 §3.19.5's one named exception to "no
    /// object bytes in `nvpv/1` bodies": this family only, one window of at most `dev_gate::INSPECT_WINDOW_MAX`
    /// bytes with its SHA-256; a longer window is refused here (`HookError`), never truncated. The answer is a
    /// metadata gate's. Public for a caller with no kernel-minted `RequestContext`: a test or a bed tool.
    pub fn inspect(
        &self,
        operation_id: u128,
        hook: HookId,
        input: WindowView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let body = dev_gate::encode_inspect(input)?;
        let (reply, _) = self.call(operation_id, hook, |_| body, deadline)?;
        dev_gate::decode_reply(&reply)
    }

    /// Runs one `multipart.part-ready` gate (family minor 4) on one UploadPart, keyed by the request's operation ID
    /// ([`HookDispatcher::part_gate`] passes it). No part bytes are sent. The answer is a metadata gate's. Public for a
    /// caller with no kernel-minted `RequestContext`: a test or a bed tool.
    pub fn part(
        &self,
        operation_id: u128,
        hook: HookId,
        input: PartView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let (reply, _) = self.call(
            operation_id,
            hook,
            |_| dev_gate::encode_part(input),
            deadline,
        )?;
        dev_gate::decode_reply(&reply)
    }

    /// One `DISPATCH` of `hook` with the body `body` builds for the provider's offered family minor; the reply body
    /// when the provider answered without a status, and that minor.
    fn call(
        &self,
        operation_id: u128,
        hook: HookId,
        body: impl FnOnce(u32) -> Vec<u8>,
        deadline: Duration,
    ) -> Result<(Vec<u8>, u32), ExtError> {
        let ids = DispatchIds::new(ReconcileRef::Operation { operation_id }, [0; 32])
            .map_err(|e| gate_error(&e))?;
        let mut held = self
            .session
            .lock()
            .map_err(|_| ExtError::ProviderUnavailable)?;
        if held.is_none() {
            let s = HostSession::connect(&self.socket, &self.expect, Timeouts::default())
                .map_err(|e| gate_error(&e))?;
            *held = Some(s);
        }
        let Some(session) = held.as_mut() else {
            return Err(ExtError::ProviderUnavailable);
        };
        // the provider offers exactly one family, so the negotiated family is index 0
        let minor = session.offered_minor(0).unwrap_or(0);
        let body = body(minor);
        match session.dispatch(0, hook.code(), &body, deadline, &ids) {
            Ok(reply) if reply.status_code().is_none() => Ok((reply.body, minor)),
            // SEAM-16 INV-EXT-18: a provider status is a gate failure, typed when it names how the worker failed
            // (WP-D1-07 task 7); the session stays usable, since the provider answered
            Ok(reply) => Err(status_error(reply.status_code())),
            Err(e) => {
                // SEAM-16 INV-EXT-80: a failed or timed-out session is never reused
                *held = None;
                Err(gate_error(&e))
            }
        }
    }
}

#[cfg(test)]
mod tests;
