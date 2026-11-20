//! `put.inspect` at W2 (WP-D2-03 task 3; SEAM-16 §3.9 0x0002, §3.11 stream envelope), M1 bounded inspection.
//!
//! On a bed built with `dev-gate` whose `[dev_gate]` sets `put_inspect = true`, every whole PutObject's first window
//! (logical offset 0) goes to the gate before it is staged: its bytes, length and SHA-256, its place in the object and
//! the PUT's metadata. A required gate under the `deny` policy (§3.10.4): a veto, a failed or missing provider, or a
//! window above the family's bound abandons the PUT with nothing staged from that window and nothing published
//! (INV-EXT-18). A `continue` is no verdict over the bytes the gate was not shown (§3.9 "no final clean verdict without
//! coverage"), and no receipt is minted (WP-D2-03 task 1). The window crosses `nvpv/1` only as the dev-gate family's one
//! named exception (SEAM-16 §3.19.5, minor 3); local development, never isolation or performance evidence.

use nv_stx_errors::ErrorCode;
use nv_stx_extension_api::dispatch::WindowView;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::RequestContext;

use super::pre_publish::PrePublishGate;
use nv_stx_object_io::pipeline::engine::PutRequest;

/// How long one window's gate may take before it fails (closed): SEAM-16 §3.9 0x0002 budgets 100 ms per 1 MiB window;
/// the development gate's process hops get the same 2 s as put.admit.
pub(crate) const PUT_INSPECT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// Runs `put.inspect` on the first window `bytes` of the PUT `req` under `ctx`; `eos` says whether the window ends the
/// object. `Err` is the refusal's status and registered code. The call is the Dispatch's own `ext.hook` line (mode
/// `streaming`).
pub(crate) fn run(
    g: &PrePublishGate,
    ctx: &RequestContext,
    req: &PutRequest,
    bytes: &[u8],
    eos: bool,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let timer = super::spans::Timer::start();
    let out = answer(g, ctx, req, bytes, eos);
    let skipped = super::put_admit::skips(g.optional, &out);
    let outcome = match &out {
        _ if skipped => "skipped",
        Ok(()) => "continue",
        Err((_, c)) => nv_stx_errors::registry::lookup(*c).map_or("ERR_INTERNAL", |e| e.name()),
    };
    timer.end_hook(
        super::spans::HookSpan {
            hook: "put.inspect",
            package: g.package,
            mode: "streaming",
            outcome,
            binding_generation: None,
            receipt: None,
            release: None,
        },
        out.is_ok(),
    );
    if skipped {
        super::put_admit::skipped_warn("put.inspect", &out);
        return Ok(());
    }
    out
}

fn answer(
    g: &PrePublishGate,
    ctx: &RequestContext,
    req: &PutRequest,
    bytes: &[u8],
    eos: bool,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let refuse = |c: ErrorCode| Err((RpcStatus::Failed, c));
    let Some(hook) = HookId::from_name("put.inspect") else {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    };
    let bucket = req.bucket.to_text();
    let md: Vec<(&[u8], &[u8])> = req
        .metadata
        .user_metadata
        .iter()
        .map(|(n, v)| (n.as_slice(), v.as_slice()))
        .collect();
    let view = WindowView {
        bucket: bucket.as_bytes(),
        key: req.key.as_bytes(),
        size: req.len,
        content_type: &req.metadata.content_type,
        user_metadata: &md,
        offset: 0,
        eos,
        bytes,
        sha256: sha256(bytes),
    };
    match g.gate.inspect_window(ctx, hook, view, PUT_INSPECT_DEADLINE) {
        Ok(GateOutcome::Continue) => Ok(()),
        // SEAM-16 INV-EXT-18: a veto refuses, and so does an outcome a PUT cannot apply here (a restriction or a
        // required profile), never a pass
        Ok(_) => refuse(nv_stx_errors::ext::EXT_HOOK_DENIED),
        Err(e) => refuse(super::put_admit::gate_failure(e)),
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}
