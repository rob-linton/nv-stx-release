//! `HookDispatcher` (SEAM-16 §3.20.2): the object engine's only way into the extension host (OD-EXT-01).
//!
//! Implemented by `nv-stx-extension` (the zero-plugin host) and, on a bed only, by the development gate provider
//! (`providers/dev-gate`); called by `nv-stx-object-io` (W1), nv-stx-storage and nv-stx-lb, which hold it as
//! `Arc<dyn HookDispatcher>`. Staging: `plan()` and, since WP-D1-07 slice 2, `metadata_gate()`. The other four
//! §3.20.2 methods (`open_stream`, `validate_candidate`, `pre_publish`, `verify_admission`) arrive with their types
//! and the receipts.

use std::time::Duration;

use nv_stx_types::context::RequestContext;

use crate::errors::ExtError;
use crate::hooks::{GateOutcome, HookId};
use crate::plan::{PlanOperation, PlanRef};

/// The read-only request metadata a metadata gate sees: no body handle (INV-EXT-32).
#[derive(Clone, Copy, Debug)]
pub struct MetadataView<'a> {
    /// The client's `Content-Type`; empty when none was sent.
    pub content_type: &'a [u8],
    /// `x-amz-meta-*` (name without the prefix, value), ascending by name.
    pub user_metadata: &'a [(&'a [u8], &'a [u8])],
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
}
