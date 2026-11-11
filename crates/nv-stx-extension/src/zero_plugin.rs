//! The zero-plugin extension host: `HookDispatcher` and `ProcessingAuthority` for a node with no installation
//! (SEAM-16 0.15 §3.15.1, §3.20.2; INV-EXT-78, INV-EXT-79; CT-EXT-85).
//!
//! The D36 write engine calls `plan()` at W1 and guard G5 at W6 on every PUT, so the call sites exist before any
//! plugin can. Here every bucket takes the empty plan, and G5 passes only the empty plan:
//! - **INV-EXT-79:** `plan()` returns `PlanRef::Empty` for every bucket without a lookup. That is sound only while no
//!   installation or binding can exist on the node; today no binding lifecycle exists (DEV-0). A service wires this host
//!   only in that state, and the change that makes a binding creatable replaces it with the resolver-backed dispatcher
//!   in the same change. Once OD-EXT-35's `BindingSetPin` is in the context, `plan()` refuses a bucket whose pin is not
//!   empty.
//! - **INV-EXT-78:** until guard G6 (`check_required_receipts`) exists, `check_pipeline` refuses every non-empty plan
//!   with `EXT_UNSUPPORTED`, so a plan that needs receipts can never publish without the receipt check.
//!
//! The logic is in two plain functions, so it is tested without a `RequestContext`, which only the kernel may mint
//! (SEAM-02 INV-DM-32). The trait methods only delegate.

use nv_stx_extension_api::authority::ProcessingAuthority;
use std::time::Duration;

use nv_stx_extension_api::dispatch::{
    CandidateView, HookDispatcher, MetadataView, PrePublishOutcome,
};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::plan::{PlanOperation, PlanRef};
use nv_stx_types::context::RequestContext;

/// The extension host of a node with no installation and no binding (INV-EXT-79).
#[derive(Clone, Copy, Debug, Default)]
pub struct ZeroPluginHost;

/// The zero-plugin plan: the empty plan for every operation, as a value (INV-EXT-38, INV-EXT-77).
pub fn zero_plugin_plan(_op: PlanOperation) -> PlanRef {
    // SEAM-16 INV-EXT-79: valid only while no binding can exist on this node
    PlanRef::Empty
}

/// Guard G5 under the zero-plugin host: the empty plan passes with no lookup; any other plan is refused.
pub fn zero_plugin_check_pipeline<B>(plan: &PlanRef<B>) -> Result<(), ExtError> {
    match plan {
        PlanRef::Empty => Ok(()),
        // SEAM-16 INV-EXT-78: no G6 receipt check exists yet, so a non-empty plan is refused (fail closed)
        PlanRef::Bound(_) => Err(ExtError::Unsupported),
    }
}

/// A metadata gate under the zero-plugin host: no binding exists, so no gate runs and nothing vetoes.
pub fn zero_plugin_metadata_gate(_hook: HookId) -> GateOutcome {
    // SEAM-16 INV-EXT-79: valid only while no binding can exist on this node
    GateOutcome::Continue
}

impl HookDispatcher for ZeroPluginHost {
    fn plan(&self, _ctx: &RequestContext, op: PlanOperation) -> Result<PlanRef, ExtError> {
        Ok(zero_plugin_plan(op))
    }

    fn metadata_gate(
        &self,
        _ctx: &RequestContext,
        hook: HookId,
        _input: MetadataView<'_>,
        _deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        Ok(zero_plugin_metadata_gate(hook))
    }

    fn pre_publish(
        &self,
        _ctx: &RequestContext,
        _hook: HookId,
        _input: CandidateView<'_>,
        _deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        // SEAM-16 INV-EXT-79: no binding can exist, so no gate runs, nothing vetoes and nothing is proposed
        Ok(PrePublishOutcome::Publish {
            metadata: Vec::new(),
        })
    }
}

impl ProcessingAuthority for ZeroPluginHost {
    fn check_pipeline(&self, _ctx: &RequestContext, plan: &PlanRef) -> Result<(), ExtError> {
        zero_plugin_check_pipeline(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_extension_api::hooks::{FailurePolicy, HookId};
    use nv_stx_extension_api::plan::{PipelinePlan, PlanStep};
    use std::sync::Arc;

    fn bound(required: bool) -> PlanRef<u32> {
        PlanRef::Bound(Arc::new(PipelinePlan::new(vec![PlanStep {
            binding: 1,
            hook: HookId::from_name("put.admit").unwrap(),
            required,
            failure: FailurePolicy::Deny,
        }])))
    }

    #[test]
    fn ct_ext_85_zero_plugin_plan_is_empty_for_every_operation() {
        for op in PlanOperation::ALL {
            let plan = zero_plugin_plan(op);
            assert!(
                plan.is_empty(),
                "{op:?}: the zero-plugin host plans no hook"
            );
            assert!(plan.steps().is_empty(), "{op:?}");
        }
    }

    #[test]
    fn ct_ext_85_zero_plugin_runs_no_metadata_gate() {
        // no binding can exist, so put.admit vetoes nothing (INV-EXT-79); a binding-capable host replaces this one
        for name in ["put.admit", "get.admit", "head.admit"] {
            if let Some(h) = HookId::from_name(name) {
                assert_eq!(
                    zero_plugin_metadata_gate(h),
                    GateOutcome::Continue,
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn ct_ext_85_g5_passes_the_empty_plan() {
        // PRESERVE: every write on a zero-plugin node passes G5
        for op in PlanOperation::ALL {
            assert_eq!(
                zero_plugin_check_pipeline(&zero_plugin_plan(op)),
                Ok(()),
                "{op:?}"
            );
        }
    }

    #[test]
    fn ct_ext_85_g5_refuses_a_bound_plan_until_g6_exists() {
        // DENY: a plan with a required gate cannot pass G5 while no receipt check exists
        assert_eq!(
            zero_plugin_check_pipeline(&bound(true)),
            Err(ExtError::Unsupported)
        );
        // an optional step needs no receipt, but the plan is still not one this host can vouch for
        assert_eq!(
            zero_plugin_check_pipeline(&bound(false)),
            Err(ExtError::Unsupported)
        );
        // paired positive in the same test: the empty plan of the same type passes
        assert_eq!(zero_plugin_check_pipeline::<u32>(&PlanRef::Empty), Ok(()));
    }

    #[test]
    fn the_zero_plugin_host_is_usable_through_both_traits() {
        // the engine holds both as trait objects; this fails to compile if either stops being dyn-compatible
        let host = Arc::new(ZeroPluginHost);
        let dispatcher: Arc<dyn HookDispatcher> = host.clone();
        let authority: Arc<dyn ProcessingAuthority> = host;
        drop((dispatcher, authority));
    }
}
