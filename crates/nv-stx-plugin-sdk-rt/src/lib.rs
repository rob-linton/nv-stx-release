//! `nv-stx-plugin-sdk-rt`: the plugin worker's `nvwk/1` shims, the separately reviewed boundary (SEAM-16 0.3
//! §3.1: "nvwk/1 client, worker main, abort-on-panic hook").
//!
//! Skeleton created by WP-M0-02; WP-M0-15 slice 2 adds the worker side of the worker RPC: the frame header, the
//! protobuf bodies, the session loop, the panic policy and the adoption of fd 3; WP-D2-02 slice 3 adds `host`, the
//! synchronous host-call link of a running handler (`HOST_CALL`/`HOST_RESULT`, method `log`), slice 4 `config`,
//! the binding's settings from `HELLO_ACK`, which that link exposes to the handler, and slice 5 the binding state
//! methods and the invocation's correlation on the same link. It works on wire types
//! only. The
//! author-facing contexts and `Decision` live in `nv-stx-plugin-sdk`, whose `#[hook]` expansion adapts them. It
//! depends on no first-party crate (`layers.toml` L5p). Interim prototype until the Gate B2 freeze (SEAM-16 §9 M0).
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
pub const SEAM_VERSION: &str = "1.0";

/// The `nvwk` RPC version this runtime speaks.
pub const RPC_VERSION: u16 = 1;

pub mod config;
pub mod frame;
pub mod host;
pub mod panic;
pub mod proto;
pub mod session;

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
pub mod generated;

use std::process::ExitCode;

/// A metadata gate on the wire: request metadata in, a `Decision` or a typed error out (WP-D2-02 slice 6: a decision
/// code outside the SDK's syntax is an author error, never a `Decision` without its code). `#[hook]` generates one per
/// handler.
pub type WireHookFn = fn(&proto::MetadataInput) -> proto::hook_result::Result;

/// An `object.committed` observer on the wire: the committed object in, `Ok` (an `Ack`) or a typed error out.
pub type WireEventFn = fn(&proto::CommittedInput) -> Result<(), proto::WorkerError>;

/// An `object.pre-publish` gate on the wire: the candidate in, a `PrePublish`, a `Decision` (deny or indeterminate)
/// or a typed error out. The author's bounds are checked by the generated adapter before this returns.
pub type WireCandidateFn = fn(&proto::CandidateInput) -> proto::hook_result::Result;

/// A `put.inspect` gate on the wire: the PUT's metadata, the window's place and its bytes in, a decision out
/// (WP-D2-03 task 3, M1 bounded inspection).
pub type WireInspectFn = fn(&proto::InspectInput, &proto::StreamWindow, &[u8]) -> proto::Decision;

/// A `config.options` callback on the wire (WP-D2-02 task 3): the broker's query in, a checked
/// `ConfigCallbackResponse` page or a typed error out. The query carries no host handle, so the callback has no way to
/// cause an effect (SEAM-16 INV-EXT-47).
pub type WireOptionsFn = fn(&proto::ConfigCallbackRequest) -> proto::hook_result::Result;

/// A `config.validate` callback on the wire (WP-D2-02 task 3): the broker's query in, a checked
/// `ConfigCallbackResponse` verdict or a typed error out. No host handle, as for [`WireOptionsFn`] (INV-EXT-47).
pub type WireValidateFn = fn(&proto::ConfigCallbackRequest) -> proto::hook_result::Result;

/// The generated adapter around the author's handler, by hook kind.
#[derive(Clone, Copy, Debug)]
pub enum Handler {
    /// A synchronous metadata gate (`put.admit`, …).
    Gate(WireHookFn),
    /// An asynchronous observer (`object.committed`).
    Event(WireEventFn),
    /// A synchronous candidate gate (`object.pre-publish`, WP-D2-02 slice 1).
    Candidate(WireCandidateFn),
    /// A streaming window gate (`put.inspect`, WP-D2-03 task 3), served one window per invocation.
    Inspect(WireInspectFn),
    /// A synchronous part gate (`multipart.part-ready`, WP-D2-03 task 3), one UploadPart per invocation.
    Part(WirePartFn),
    /// A `config.options` configuration callback (`#[callback("config.options")]`, WP-D2-02 task 3).
    Options(WireOptionsFn),
    /// A `config.validate` configuration callback (`#[callback("config.validate")]`, WP-D2-02 task 3).
    Validate(WireValidateFn),
}

/// A `multipart.part-ready` gate on the wire: one UploadPart in, a decision out (WP-D2-03 task 3; M1: no part bytes).
pub type WirePartFn = fn(&proto::PartInput) -> proto::Decision;

/// One registered hook or configuration callback, emitted by `#[hook("…")]` or `#[callback("…")]`.
#[derive(Clone, Copy, Debug)]
pub struct HookEntry {
    /// Catalogued hook name, or the callback name (`config.validate`, `config.options`).
    pub hook: &'static str,
    /// Catalogued hook code (SEAM-16 §3.9), or the callback code (0x0100-0x01FF).
    pub code: u16,
    /// The generated adapter around the author's handler.
    pub handler: Handler,
}

/// Runs the worker: installs the aborting panic hook, adopts fd 3 and serves one session. A clean end (`GOAWAY`, or
/// the broker closing) exits 0; anything else exits 1, and the supervisor replaces the worker.
pub fn main_with(hooks: &[HookEntry], entry: &str) -> ExitCode {
    panic::install_abort_hook();
    let Ok(sock) = generated::adopt_worker_socket() else {
        return ExitCode::FAILURE;
    };
    let cfg = session::WorkerConfig {
        sdk_version: env!("CARGO_PKG_VERSION").to_owned(),
        entry: entry.to_owned(),
        features: 0,
        features_required: 0,
    };
    match session::run(sock, hooks, &cfg) {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
