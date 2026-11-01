//! A bucket plugin worker from the `rust-multi-hook` template (SEAM-16 §3.13).
//!
//! Each `#[hook("…")]` function handles one catalogued metadata gate and returns a `Decision`. `Continue` means "no
//! additional veto"; it never grants anything. The worker sees request metadata only, never object bytes.
//! `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// Admits a PUT only when it carries `dataset-id` user metadata.
#[hook("put.admit")]
fn require_dataset_id(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata("dataset-id") {
        Some(id) if !id.is_empty() => Decision::Continue,
        _ => Decision::deny("dataset-id metadata is required"),
    }
}

/// Admits every HEAD: an example of a second hook in the same worker.
#[hook("head.admit")]
fn allow_head(_ctx: &MetadataContext) -> Decision {
    Decision::Continue
}

nv_stx_plugin_sdk::plugin!("rust-multi-hook", require_dataset_id, allow_head);
