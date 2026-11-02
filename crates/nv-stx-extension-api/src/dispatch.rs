//! `HookDispatcher` (SEAM-16 §3.20.2): the object engine's only way into the extension host (OD-EXT-01).
//!
//! Implemented by `nv-stx-extension`; called by `nv-stx-object-io` (W1) and nv-stx-lb, which hold it as
//! `Arc<dyn HookDispatcher>`. Staging (SEAM-16 0.15): `plan()` only. The other five §3.20.2 methods (`metadata_gate`,
//! `open_stream`, `validate_candidate`, `pre_publish`, `verify_admission`) arrive with their types and the receipts
//! (WP-D1-07); they return boxed futures, so the trait stays dyn-compatible.

use nv_stx_types::context::RequestContext;

use crate::errors::ExtError;
use crate::plan::{PlanOperation, PlanRef};

/// The extension host as the object engine sees it.
pub trait HookDispatcher: Send + Sync {
    /// The plan of hooks this request runs for its bucket and operation. `PlanRef::Empty` means no hook runs and the
    /// request takes the empty-plan path: no worker RPC, no body copy, no lookup beyond the plan (INV-EXT-38).
    fn plan(&self, ctx: &RequestContext, op: PlanOperation) -> Result<PlanRef, ExtError>;
}
