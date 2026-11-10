//! `put.admit` on a PutObject, after admission and before `Accepted` (WP-D1-07 slice 2; SEAM-16 §3.9, §3.20.2).
//!
//! The gate is the process's `HookDispatcher`: the zero-plugin host in every build (no binding can exist, so nothing
//! vetoes, INV-EXT-79), and on a bed built with the `dev-gate` feature and a `[dev_gate]` table, the development gate
//! provider, which asks `nv-stx-plugin dev --serve` over `nvpv/1`. It sees the PUT's `Content-Type` and
//! `x-amz-meta-*` (SEAM-08 PutTarget fields 5 and 6) and nothing else: no body (INV-EXT-32). Storage enforces it
//! (INV-EXT-22): a veto, a missing or failed provider, or an outcome this PUT cannot apply refuses the PUT before any
//! byte is staged, and none of them is ever a pass (INV-EXT-18).
//!
//! On a bed built with `dev-worker` and a `[dev_worker]` table (WP-D1-07 task 2 t2b), the gate is instead the worker
//! supervisor's (`nv_stx_extension::supervisor`): storage starts the plugin worker itself on first use, pinned to the
//! release digest, and replaces it when it crashes, misses its deadline or breaks its session (SEAM-16 §3.21, §6.2).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_errors::{ErrorCode, ext};
use nv_stx_extension_api::dispatch::{HookDispatcher, MetadataView};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope, ScopePurpose};
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::RequestContext;

use super::binding_gate::Plan;
use super::gate_buckets::GateBuckets;

/// How long one `put.admit` may take before the gate fails (closed).
pub(crate) const PUT_ADMIT_DEADLINE: Duration = Duration::from_secs(2);

/// The gate every build starts with: the zero-plugin host (INV-EXT-79).
pub(crate) fn zero_plugin_gate() -> Arc<dyn HookDispatcher> {
    Arc::new(nv_stx_extension::zero_plugin::ZeroPluginHost)
}

/// The PutObject arm's gate step (WP-D1-07 task 3). The bucket's stored `PluginBinding` records decide first
/// ([`super::binding_gate`], step (2b)): the gate runs, the PUT takes the empty plan (SEAM-16 INV-EXT-38), or it is
/// refused with the plan's code. A bucket with no records keeps the interim rule: with the bed's `list`, `put.admit`
/// runs when the bucket is listed, its name read from its stored `BucketRecord` ([`GateBuckets::bound`]); with no
/// list, it always runs. A records read that fails refuses the PUT with its code; a context with no bucket, or a scope
/// that cannot be built, gates the PUT (fail closed, INV-EXT-18).
pub(crate) async fn admit<M: MetadataAuthority>(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    list: Option<&GateBuckets>,
    md: &M,
    ctx: &RequestContext,
    t: &px::PutTarget,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let (Some(b), Ok(scope)) = (
        ctx.bucket(),
        MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo),
    ) else {
        return run(gate, package, ctx, t);
    };
    let bound = match super::binding_gate::put_admit_plan(md, &scope, b.bucket, package).await {
        Ok(Plan::NoRecords) => match list {
            Some(list) => list.bound(md, &scope, b.bucket).await,
            None => true,
        },
        Ok(Plan::Empty) => false,
        Ok(Plan::Run) => true,
        Ok(Plan::Refuse(c)) => return Err((RpcStatus::Failed, c)),
        Err(e) => return Err((RpcStatus::Failed, e.code())),
    };
    if bound {
        run(gate, package, ctx, t)
    } else {
        Ok(())
    }
}

/// The binding a `[dev_worker]` worker serves: the bed has no PluginBinding record for it in this slice, so the key is
/// this fixed binding at generation 1 and the configured release digest (SEAM-16 §3.21: one process per key).
#[cfg(feature = "dev-worker")]
pub(crate) const DEV_WORKER_BINDING: [u8; 16] = [0; 16];

/// WP-D1-07 task 2 t2b: the supervised gate over the `[dev_worker]` executable, launched locally (development, never
/// isolation evidence). The worker starts on the first PUT, not here.
///
/// # Errors
/// The launcher's thread could not be started.
#[cfg(feature = "dev-worker")]
pub(crate) fn supervised_gate(
    w: &crate::config::DevWorkerConfig,
) -> std::io::Result<Arc<dyn HookDispatcher>> {
    use nv_stx_extension::supervisor::{LocalDevLauncher, SupervisedGate, WorkerKey};
    let key = WorkerKey {
        binding: DEV_WORKER_BINDING,
        generation: 1,
        digest: w.release_digest,
    };
    // WP-D1-07 t2b-2: with a slot, the worker is a systemd unit (SEAM-16 §12.2), otherwise the local-development launch
    if let Some(slot) = w.slot {
        use nv_stx_extension::sandbox::unit_launch::systemd::{SystemdLauncher, WorkerUnits};
        let launcher = SystemdLauncher::new(
            WorkerUnits::system(crate::workers::POOL),
            slot.get(),
            w.exe.clone(),
        )
        .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        return Ok(Arc::new(SupervisedGate::new(launcher, key)));
    }
    let launcher = LocalDevLauncher::new(w.exe.clone(), w.scratch.clone())?;
    Ok(Arc::new(SupervisedGate::new(launcher, key)))
}

/// Runs `put.admit` for the PutObject `t` under `ctx`; `Err` is the refusal's status and registered code. With
/// `package` (a provider answers the gate), the call is recorded as the Dispatch's `ext.hook` span (WP-D1-07 task 6,
/// span table of SEAM-18 §3.14): hook, package digest, binding generation, mode and outcome. Without one (the
/// zero-plugin host) no hook runs and nothing is recorded (SEAM-16 INV-EXT-38).
pub(crate) fn run(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    ctx: &RequestContext,
    t: &px::PutTarget,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let Some(package) = package else {
        return gate_answer(gate, ctx, t);
    };
    let timer = super::spans::Timer::start();
    let answer = gate_answer(gate, ctx, t);
    let outcome = match &answer {
        Ok(()) => "continue",
        Err((_, c)) => nv_stx_errors::registry::lookup(*c).map_or("ERR_INTERNAL", |e| e.name()),
    };
    timer.end_hook(super::spans::HookSpan {
        hook: "put.admit",
        package,
        mode: "sync",
        outcome,
    });
    answer
}

/// The gate's answer for `t`, as [`run`] returns it.
fn gate_answer(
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
        Err(e) => Err((RpcStatus::Failed, gate_failure(e))),
    }
}

/// A gate step's answer: `Err` is the refusal's status and registered code.
pub(crate) type GateAnswer = Result<(), (RpcStatus, ErrorCode)>;

/// `put.admit`, then the PUT arm `put`, which is the first to read the Dispatch stream (D36 (c): its early windows
/// included). A Deny or a failed gate answers without calling `put`, so no held window ever reaches a hook, worker or
/// transform before Continue (nv-stx6's SEAM-16 condition); the refused stream's held windows are wiped when it drops.
///
/// The gate step (WP-D1-07 task 3 (2b)): with `bound` (a gate provider is configured), [`admit`] over `md` (the
/// bucket's stored binding records decide, else the bed's list, else the gate runs), driven to completion by
/// `block_on`; without it, [`run`] (the zero-plugin host, no metadata read). Either way `put` runs only after the step
/// answered `Ok`.
pub(crate) fn then_put<M: MetadataAuthority, R>(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    bound: Option<(Option<&GateBuckets>, &M)>,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = GateAnswer>>) -> GateAnswer,
    ctx: &RequestContext,
    t: &px::PutTarget,
    put: impl FnOnce() -> R,
) -> Result<R, (RpcStatus, ErrorCode)> {
    match bound {
        None => run(gate, package, ctx, t)?,
        Some((list, md)) => block_on(std::pin::pin!(admit(gate, package, list, md, ctx, t)))?,
    }
    Ok(put())
}

/// The registered code a failed gate refuses with: a missing provider, a worker that missed its deadline or crashed
/// (WP-D1-07 task 7, both `gate_indeterminate`), and every other failure as unavailable. All of them refuse.
pub(crate) fn gate_failure(e: ExtError) -> ErrorCode {
    match e {
        ExtError::ProviderMissing => ext::EXT_PROVIDER_MISSING,
        ExtError::HookTimeout => ext::EXT_HOOK_TIMEOUT,
        ExtError::WorkerCrashed => ext::EXT_WORKER_CRASHED,
        // WP-D2-04 slice 5: a provider's binding or capability refusal keeps its own code (a failed gate still never
        // reports the veto's EXT_HOOK_DENIED)
        ExtError::BindingSuspended => ext::EXT_BINDING_SUSPENDED,
        ExtError::BindingRevoked => ext::EXT_BINDING_REVOKED,
        ExtError::CapabilityDenied => ext::EXT_CAPABILITY_DENIED,
        _ => ext::EXT_PROVIDER_UNAVAILABLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_gate_keeps_its_cause_and_never_passes() {
        assert_eq!(gate_failure(ExtError::HookTimeout), ext::EXT_HOOK_TIMEOUT);
        assert_eq!(
            gate_failure(ExtError::WorkerCrashed),
            ext::EXT_WORKER_CRASHED
        );
        assert_eq!(
            gate_failure(ExtError::ProviderMissing),
            ext::EXT_PROVIDER_MISSING
        );
        assert_eq!(
            gate_failure(ExtError::HookError),
            ext::EXT_PROVIDER_UNAVAILABLE
        );
        assert_eq!(
            gate_failure(ExtError::ProviderUnavailable),
            ext::EXT_PROVIDER_UNAVAILABLE
        );
        // WP-D2-04 slice 5: the binding and capability refusals keep their own codes
        assert_eq!(
            gate_failure(ExtError::BindingRevoked),
            ext::EXT_BINDING_REVOKED
        );
        assert_eq!(
            gate_failure(ExtError::BindingSuspended),
            ext::EXT_BINDING_SUSPENDED
        );
        assert_eq!(
            gate_failure(ExtError::CapabilityDenied),
            ext::EXT_CAPABILITY_DENIED
        );
        // every failure maps to a registered EXT code that is not the veto's: a failed gate is never a Deny
        for e in ExtError::ALL {
            let c = gate_failure(e);
            assert_ne!(c, ext::EXT_HOOK_DENIED, "{e:?}");
            assert!(nv_stx_errors::registry::lookup(c).is_some(), "{e:?}");
        }
    }
}
