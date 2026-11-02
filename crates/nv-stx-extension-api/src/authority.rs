//! `ProcessingAuthority` (SEAM-16 §3.15.1): the question-answering surface the kernel publication guards call.
//!
//! Implemented by `nv-stx-extension`; called by `nv-stx-kernel` guard G5 at W6 (SEAM-05 §3.14). It decides nothing a
//! plugin asked for; it only validates current state.
//!
//! Staging (SEAM-16 0.15): `check_pipeline` (G5) only. `check_required_receipts` (G6) arrives with the receipts
//! (WP-D1-07), `check_lineage` with derived output (DEV-2), `check_provider` with provider admission (§3.19.1) and
//! `check_protected_admission` in the confidential phase. Until G6 exists, an implementation refuses every non-empty
//! plan at G5 (INV-EXT-78).

use nv_stx_types::context::RequestContext;

use crate::errors::ExtError;
use crate::plan::PlanRef;

/// The kernel guards' view of extension state.
pub trait ProcessingAuthority: Send + Sync {
    /// Guard G5: the binding, installation and provider-profile generations the plan names are still current, admitted
    /// and above every revocation floor. Called on every write at W6, the empty plan included (it is a value, 0.14).
    fn check_pipeline(&self, ctx: &RequestContext, plan: &PlanRef) -> Result<(), ExtError>;
}
