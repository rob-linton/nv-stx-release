//! `put.admit` at nv-stx-lb (S2.7, WP-D1-07 task 2 on the lb host; SEAM-16 §3.9, OD-EXT-04 (a)).
//!
//! The lb runs a PutObject's metadata gate before the PUT's Dispatch, its `100 Continue` and its first body byte, so a
//! vetoed PUT costs no storage work and streams no content [ARCH] (MVP §9 L592). The gate sees the PUT's
//! `Content-Type` and `x-amz-meta-*` only, never the body (INV-EXT-32). A veto, a missing or failed provider, or an
//! outcome this PUT cannot apply refuses the PUT, and none of them is ever a pass (INV-EXT-18, INV-EXT-39).
//!
//! No gate (`None`) is the zero-plugin host: no binding can exist on this lb, so no hook runs (INV-EXT-38, INV-EXT-79)
//! and a PUT costs nothing here. On a bed built with `dev-worker` and a `[dev_worker]` table, the gate is the worker
//! supervisor's (`nv_stx_extension::supervisor`): the lb starts the plugin worker itself on first use, pinned to the
//! release digest, and replaces it when it crashes, misses its deadline or breaks its session (SEAM-16 §3.21, §6.2),
//! under the local-development launch (never isolation evidence). Storage still enforces its own gate (INV-EXT-22);
//! the lb's does not replace it.

use std::sync::Arc;
use std::time::Duration;

use nv_stx_errors::{ErrorCode, ext};
use nv_stx_extension_api::dispatch::{HookDispatcher, MetadataView};
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::context::RequestContext;

use super::exec::PutMetadata;

/// How long one `put.admit` may take before the gate fails (closed); storage's deadline.
pub(crate) const PUT_ADMIT_DEADLINE: Duration = Duration::from_secs(2);

/// The binding a `[dev_worker]` worker serves: the bed has no PluginBinding record for it, so the key is this fixed
/// binding at generation 1 and the configured release digest (SEAM-16 §3.21: one process per key).
#[cfg(feature = "dev-worker")]
pub(crate) const DEV_WORKER_BINDING: [u8; 16] = [0; 16];

/// The directory of the lb's per-slot broker sockets. The lb's unit template binds `<dir>/<uid>.sock` at the
/// launcher's fixed path `/run/nv-stx/workers/<uid>.sock` inside the unit, so the launcher binary is storage's.
#[cfg(feature = "dev-worker")]
pub(crate) const LB_WORKER_SOCKET_DIR: &str = "/run/nv-stx/lbworkers";

/// The lb's slot unit: `nvstx-lbworker@<uid>.service` for an lb slot, nothing for any other uid (a storage slot
/// included).
#[cfg(feature = "dev-worker")]
fn lb_unit(uid: u32) -> Option<String> {
    nv_stx_config::worker_slots::LbSlotUid::new(uid)
        .map(nv_stx_config::worker_slots::LbSlotUid::unit_name)
}

/// The lb's pool of worker slots (OD-EXT-04 (a)), its units controlled through the lb's root helper
/// `nv-stx-worker-ctl` on `/run/nv-stx/worker-ctl/lb.sock` (S4.23 task 5), whose own slot check
/// (`src/bin/nv-stx-lb-worker-ctl.rs`) is the second one.
#[cfg(feature = "dev-worker")]
pub(crate) const LB_POOL: nv_stx_extension::sandbox::unit_launch::systemd::SlotPool =
    nv_stx_extension::sandbox::unit_launch::systemd::SlotPool::new(
        lb_unit,
        LB_WORKER_SOCKET_DIR,
        nv_stx_extension::sandbox::unit_launch::worker_ctl::LB_SOCKET,
    );

/// The supervised gate over the `[dev_worker]` executable: an lb slot's systemd unit when the table names a slot,
/// otherwise the local-development launch (never isolation evidence). The worker starts on the first PUT, not here.
///
/// # Errors
/// The launcher's thread could not be started, or the slot is not in the lb's pool.
#[cfg(feature = "dev-worker")]
pub(crate) fn supervised_gate(
    w: &crate::config::DevWorkerConfig,
) -> std::io::Result<Arc<dyn HookDispatcher>> {
    use nv_stx_extension::supervisor::{LocalDevLauncher, SupervisedGate, WorkerKey};
    let key = WorkerKey {
        binding: DEV_WORKER_BINDING,
        generation: 1,
        digest: w.release_digest,
        namespace: None,
    };
    // with an lb slot, the worker is an nvstx-lbworker@ unit (SEAM-16 §12.2, OD-EXT-04 (a)), otherwise the
    // local-development launch
    if let Some(slot) = w.slot {
        use nv_stx_extension::sandbox::unit_launch::systemd::{SystemdLauncher, WorkerUnits};
        let launcher =
            SystemdLauncher::new(WorkerUnits::system(LB_POOL), slot.get(), w.exe.clone())
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        return Ok(Arc::new(SupervisedGate::new(launcher, key)));
    }
    let launcher = LocalDevLauncher::new(w.exe.clone(), w.scratch.clone())?;
    Ok(Arc::new(SupervisedGate::new(launcher, key)))
}

/// `put.admit` for a PutObject with metadata `m` under `ctx`: `Ok` continues the PUT, `Err` is the registered code
/// that refuses it. With no gate nothing runs. A gate answers synchronously (SEAM-16 §3.9) and may wait up to
/// [`PUT_ADMIT_DEADLINE`] on its worker, so in a bed build it runs on tokio's blocking pool, never on the lb's
/// (current-thread) runtime; a gate task that does not complete refuses the PUT, never passes it.
pub(crate) async fn admit(
    gate: Option<&Arc<dyn HookDispatcher>>,
    ctx: &RequestContext,
    m: &PutMetadata,
) -> Result<(), ErrorCode> {
    let Some(gate) = gate else { return Ok(()) };
    let (content_type, entries) = m.gate_view();
    #[cfg(feature = "bed-file-identity")]
    {
        let (g, c) = (Arc::clone(gate), ctx.clone());
        let (t, e) = (content_type.to_vec(), entries.to_vec());
        tokio::task::spawn_blocking(move || run(&*g, &c, &t, &e))
            .await
            .unwrap_or(Err(nv_stx_errors::err::ERR_INTERNAL))
    }
    #[cfg(not(feature = "bed-file-identity"))]
    {
        run(&**gate, ctx, content_type, entries)
    }
}

/// The gate's answer for a PUT with `content_type` and the `x-amz-meta-*` `entries` (sorted by name).
pub(crate) fn run(
    gate: &dyn HookDispatcher,
    ctx: &RequestContext,
    content_type: &[u8],
    entries: &[px::UserMetadataEntry],
) -> Result<(), ErrorCode> {
    let Some(hook) = HookId::from_name("put.admit") else {
        return Err(nv_stx_errors::err::ERR_INTERNAL);
    };
    let md: Vec<(&[u8], &[u8])> = entries
        .iter()
        .map(|e| (e.name.as_slice(), e.value.as_slice()))
        .collect();
    let view = MetadataView {
        content_type,
        user_metadata: &md,
    };
    match gate.metadata_gate(ctx, hook, view, PUT_ADMIT_DEADLINE) {
        Ok(GateOutcome::Continue) => Ok(()),
        // SEAM-16 INV-EXT-18: a veto refuses; so does an outcome a PUT cannot apply at the lb (a restriction or a
        // required profile has no enforcement point here), never a pass
        Ok(_) => Err(ext::EXT_HOOK_DENIED),
        // SEAM-16 INV-EXT-39: a missing or failed provider is an explicit error, never a fallback to no gate
        Err(e) => Err(e.gate_refusal()),
    }
}
