//! `HookDispatcher` (SEAM-16 §3.20.2): the object engine's only way into the extension host (OD-EXT-01).
//!
//! Implemented by `nv-stx-extension` (the zero-plugin host) and, on a bed only, by the development gate provider
//! (`providers/dev-gate`); called by `nv-stx-object-io` (W1), nv-stx-storage and nv-stx-lb, which hold it as
//! `Arc<dyn HookDispatcher>`. Staging: `plan()`, since WP-D1-07 slice 2 `metadata_gate()`, and since WP-D2-02
//! slice 2 `pre_publish()` (without receipts). The other three §3.20.2 methods (`open_stream`, `validate_candidate`,
//! `verify_admission`) arrive with their types and the receipts.

use std::time::Duration;

use nv_stx_types::context::RequestContext;

use crate::errors::ExtError;
use crate::hooks::{BoundedReason, GateOutcome, HookId};
use crate::plan::{PlanOperation, PlanRef};

/// (S4.23 slice 1c) The bucket's own binding a metadata gate runs under: its ID, its generation and its stored
/// settings (canonical JSON; `None` for a configless binding). `Debug` shows the settings' length only (tenant data).
#[derive(Clone, Copy)]
pub struct BindingRef<'a> {
    /// The `BindingId`'s 16 bytes.
    pub binding: [u8; 16],
    /// The binding's generation (≥ 1).
    pub generation: u64,
    /// The binding's stored settings, or `None` for a configless binding (the worker then gets `{}`).
    pub settings_json: Option<&'a [u8]>,
}

impl std::fmt::Debug for BindingRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindingRef")
            .field("binding", &self.binding)
            .field("generation", &self.generation)
            .field("settings_len", &self.settings_json.map(<[u8]>::len))
            .finish()
    }
}

/// The read-only request metadata a metadata gate sees: no body handle (INV-EXT-32).
#[derive(Clone, Copy, Debug)]
pub struct MetadataView<'a> {
    /// The client's `Content-Type`; empty when none was sent.
    pub content_type: &'a [u8],
    /// `x-amz-meta-*` (name without the prefix, value), ascending by name.
    pub user_metadata: &'a [(&'a [u8], &'a [u8])],
}

/// What an `object.pre-publish` gate sees of the exact candidate at W5 (SEAM-16 §3.9 0x0006): no body handle
/// (INV-EXT-32), no receipts yet (WP-D2-03 adds them).
#[derive(Clone, Copy, Debug)]
pub struct CandidateView<'a> {
    /// The bucket: its canonical ID text until the bucket name is carried to W5.
    pub bucket: &'a [u8],
    /// The object key.
    pub key: &'a [u8],
    /// The candidate's length in bytes.
    pub size: u64,
    /// The client's `Content-Type`; empty when none was sent.
    pub content_type: &'a [u8],
    /// `x-amz-meta-*` (name without the prefix, value), ascending by name.
    pub user_metadata: &'a [(&'a [u8], &'a [u8])],
}

/// An `object.pre-publish` gate's answer. `Publish` carries the plugin's proposal exactly as it answered: a proposal,
/// never a grant (SEAM-16 INV-EXT-26), which the caller rechecks and prefixes before anything is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrePublishOutcome {
    /// No veto: publish, adding these proposed custom metadata entries (author suffixes, in order; possibly none).
    Publish {
        /// `(name, value)` as proposed, unchecked.
        metadata: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// Veto.
    Deny {
        /// The plugin's reason.
        reason: BoundedReason,
    },
    /// The plugin cannot decide; a required gate fails closed on it (INV-EXT-18).
    Indeterminate {
        /// The plugin's reason.
        reason: BoundedReason,
    },
}

/// The extension host as the object engine sees it.
pub trait HookDispatcher: Send + Sync {
    /// The plan of hooks this request runs for its bucket and operation. `PlanRef::Empty` means no hook runs and the
    /// request takes the empty-plan path: no worker RPC, no body copy, no lookup beyond the plan (INV-EXT-38).
    fn plan(&self, ctx: &RequestContext, op: PlanOperation) -> Result<PlanRef, ExtError>;

    /// Runs the metadata gate `hook` (for example `put.admit`) for this request on `input`, within `deadline`.
    /// `Continue` is "no additional veto", never a grant (INV-EXT-16). Every `Err` is a gate failure the caller refuses
    /// the request on, never a pass (INV-EXT-18): a missing or failed provider is `ProviderMissing` or
    /// `ProviderUnavailable` (INV-EXT-39). Synchronous: the caller runs it before `Accepted`, on the request's own
    /// thread, with no transaction open (INV-EXT-17).
    fn metadata_gate(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError>;

    /// (S4.23 slice 1c) As [`Self::metadata_gate`], for the bucket's own binding `binding`: a host that runs one worker
    /// per binding answers on the worker of `binding`, launched with its settings. A host with no per-binding worker
    /// (the zero-plugin host, the development gate provider) answers as [`Self::metadata_gate`], the default.
    fn metadata_gate_bound(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
        binding: BindingRef<'_>,
    ) -> Result<GateOutcome, ExtError> {
        let _ = binding;
        self.metadata_gate(ctx, hook, input, deadline)
    }

    /// Runs the `object.pre-publish` gate `hook` on the exact candidate `input`, within `deadline` (WP-D2-02 slice 2,
    /// §3.20.2 `pre_publish`, without receipts yet). The caller runs it at W5, on the request's own thread, before the
    /// commit transaction opens (INV-EXT-17). `Deny` and `Indeterminate` are answers; every `Err` is a gate failure
    /// the caller refuses the publication on, never a pass (INV-EXT-18): `HookError` is the plugin's typed author
    /// error or an answer of the wrong kind, and a missing or failed provider is `ProviderMissing` or
    /// `ProviderUnavailable` (INV-EXT-39).
    fn pre_publish(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError>;

    /// Runs the `put.inspect` gate `hook` on one window of the PUT's body (WP-D2-03 task 3, M1 bounded inspection:
    /// the first granted window, at W2 before it is staged), within `deadline`. `Continue` is no veto over the bytes
    /// shown, never a verdict over bytes the gate was not shown (§3.9 0x0002) and never a grant (INV-EXT-16); every
    /// `Err` is a gate failure the caller refuses the PUT on (INV-EXT-18). The default carries no bytes anywhere and
    /// fails closed: only a dispatcher that implements it can be bound to `put.inspect`.
    fn inspect_window(
        &self,
        _ctx: &RequestContext,
        _hook: HookId,
        _input: WindowView<'_>,
        _deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        Err(ExtError::ProviderUnavailable)
    }

    /// Runs the `multipart.part-ready` gate `hook` on one UploadPart (WP-D2-03 task 3; M1: a sync gate shown no part
    /// bytes), after the part's records are durable and before its part commit, within `deadline`. `Continue` covers
    /// this part only, never the assembled object (SEAM-05 INV-IO-24), and is never a grant (INV-EXT-16); every `Err`
    /// is a gate failure the caller refuses the part on (INV-EXT-18). The default fails closed: only a dispatcher that
    /// implements it can be bound to `multipart.part-ready`.
    fn part_gate(
        &self,
        _ctx: &RequestContext,
        _hook: HookId,
        _input: PartView<'_>,
        _deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        Err(ExtError::ProviderUnavailable)
    }
}

/// What a `multipart.part-ready` gate is shown (SEAM-16 §3.9 0x0004): the upload's identity and one part's number and
/// length.
#[derive(Clone, Copy, Debug)]
pub struct PartView<'a> {
    /// The bucket: its canonical ID text until the bucket name is carried to the part path.
    pub bucket: &'a [u8],
    /// The object key the upload targets.
    pub key: &'a [u8],
    /// The upload's canonical ID text.
    pub upload_id: &'a [u8],
    /// The part number, 1..=10000.
    pub part_number: u16,
    /// The part's length in bytes.
    pub size: u64,
}

/// What a `put.inspect` gate is shown (SEAM-16 §3.9 0x0002, §3.11 stream envelope): the PUT's identity, declared
/// length and request metadata, and one window of its body with its place, length and SHA-256.
#[derive(Clone, Copy, Debug)]
pub struct WindowView<'a> {
    /// The bucket: its canonical ID text until the bucket name is carried to W2.
    pub bucket: &'a [u8],
    /// The object key.
    pub key: &'a [u8],
    /// The object's declared length in bytes.
    pub size: u64,
    /// The client's `Content-Type`; empty when none was sent.
    pub content_type: &'a [u8],
    /// `x-amz-meta-*` (name without the prefix, value), ascending by name.
    pub user_metadata: &'a [(&'a [u8], &'a [u8])],
    /// The window's logical byte offset.
    pub offset: u64,
    /// Whether the window ends the object.
    pub eos: bool,
    /// The window's bytes.
    pub bytes: &'a [u8],
    /// SHA-256 of `bytes`, checked by the receiver before the gate sees them.
    pub sha256: [u8; 32],
}
