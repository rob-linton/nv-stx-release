//! Development fixture for the sandbox tests (SEAM-16 0.3 §3.21, design note §3.5 step 3): the `rust-multi-hook`
//! template's two hooks on the real SDK worker loop (`nv_stx_plugin_sdk::run`, what `plugin!` generates), so the
//! production seccomp allowlist is derived from, and tested against, the real runtime. It is an example target: built
//! by `cargo test`, never packaged or shipped.
//!
//! `argv[0]` selects the mode:
//! - `forbidden`: one syscall outside the allowlist (`socket`, through `UdpSocket::bind`) before serving;
//! - `panic`: `put.admit` panics (the SDK's abort hook ends the process);
//! - anything else: the normal worker.
#![forbid(unsafe_code)]
#![allow(clippy::panic)] // the `panic` mode is the fixture's purpose; SEAM-01 §3.11 allows panics in test code

use std::process::ExitCode;

use nv_stx_plugin_sdk::prelude::*;

fn mode() -> Option<std::ffi::OsString> {
    std::env::args_os().next()
}

#[hook("put.admit")]
fn require_dataset_id(ctx: &MetadataContext) -> Decision {
    if mode().as_deref() == Some("panic".as_ref()) {
        panic!("seccomp_worker fixture: panic mode");
    }
    match ctx.user_metadata("dataset-id") {
        Some(id) if !id.is_empty() => Decision::Continue,
        _ => Decision::deny("dataset-id metadata is required"),
    }
}

#[hook("head.admit")]
fn allow_head(_ctx: &MetadataContext) -> Decision {
    Decision::Continue
}

fn main() -> ExitCode {
    if mode().as_deref() == Some("forbidden".as_ref()) {
        // the result does not matter: under the production allowlist the process never returns from `socket`
        let _ = std::net::UdpSocket::bind("127.0.0.1:0");
    }
    nv_stx_plugin_sdk::run(
        "seccomp-worker",
        &[require_dataset_id::ENTRY, allow_head::ENTRY],
    )
}
