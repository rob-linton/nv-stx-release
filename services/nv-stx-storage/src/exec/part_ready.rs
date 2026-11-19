//! `multipart.part-ready` after a part is staged (WP-D2-03 task 3; SEAM-16 §3.9 0x0004, SEAM-05 §3.13), M1 scope.
//!
//! On a bed built with `dev-gate` whose `[dev_gate]` sets `part_ready = true`, every UploadPart, once its records are
//! durable and its permit is checked and before its part commit opens, goes to the gate: the upload's bucket, key and
//! ID, the part number and its length. A sync gate under the `deny` policy (§3.10.4): a veto, or a failed or missing
//! provider, refuses the part with nothing committed (INV-EXT-18), and no plugin call runs inside the part commit
//! (INV-EXT-17). M1 declares no byte access, so the gate is shown no part bytes; a `continue` covers this part only,
//! never the assembled object (SEAM-05 INV-IO-24), and no receipt is minted (WP-D2-03 task 1). Local development, never
//! isolation evidence.

use nv_stx_errors::ErrorCode;
use nv_stx_extension_api::dispatch::PartView;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_object_io::pipeline::engine::PutRequest;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::UploadId;

use super::pre_publish::PrePublishGate;

/// How long one part's gate may take before it fails (closed): the development gate's process hops get the same 2 s as
/// put.admit (SEAM-16 §3.9 budgets 30 s for 0x0004; the bed's tighter bound is never a pass).
pub(crate) const PART_READY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// Runs `multipart.part-ready` on part `part_number` of upload `upload` (the UploadPart `req`) under `ctx`. `Err` is the
/// refusal's status and registered code. The call is the Dispatch's own `ext.hook` line (mode `sync`).
pub(crate) fn run(
    g: &PrePublishGate,
    ctx: &RequestContext,
    req: &PutRequest,
    upload: UploadId,
    part_number: u16,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let timer = super::spans::Timer::start();
    let out = answer(g, ctx, req, upload, part_number);
    let skipped = super::put_admit::skips(g.optional, &out);
    let outcome = match &out {
        _ if skipped => "skipped",
        Ok(()) => "continue",
        Err((_, c)) => nv_stx_errors::registry::lookup(*c).map_or("ERR_INTERNAL", |e| e.name()),
    };
    timer.end_hook(
        super::spans::HookSpan {
            hook: "multipart.part-ready",
            package: g.package,
            mode: "sync",
            outcome,
            binding_generation: None,
            receipt: None,
            release: None,
        },
        out.is_ok(),
    );
    if skipped {
        super::put_admit::skipped_warn("multipart.part-ready", &out);
        return Ok(());
    }
    out
}

fn answer(
    g: &PrePublishGate,
    ctx: &RequestContext,
    req: &PutRequest,
    upload: UploadId,
    part_number: u16,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let Some(hook) = HookId::from_name("multipart.part-ready") else {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    };
    let bucket = req.bucket.to_text();
    let upload_id = upload.to_text();
    let view = PartView {
        bucket: bucket.as_bytes(),
        key: req.key.as_bytes(),
        upload_id: upload_id.as_bytes(),
        part_number,
        size: req.len,
    };
    match g.gate.part_gate(ctx, hook, view, PART_READY_DEADLINE) {
        Ok(GateOutcome::Continue) => Ok(()),
        // SEAM-16 INV-EXT-18: a veto refuses, and so does an outcome a part cannot apply (a restriction or a required
        // profile), never a pass
        Ok(_) => Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED)),
        Err(e) => Err((RpcStatus::Failed, super::put_admit::gate_failure(e))),
    }
}
