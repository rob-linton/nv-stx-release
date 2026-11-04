//! `nv-stx-plugin-sdk`: author-facing safe plugin SDK (SEAM-16 0.3 §3.1, §3.13): contexts, `Decision`, `#[hook]`
//! and `plugin!`. The wire shims, the worker main and the abort-on-panic hook are in `nv-stx-plugin-sdk-rt`.
//!
//! A plugin worker is a binary crate with `#![forbid(unsafe_code)]`:
//!
//! ```text
//! use nv_stx_plugin_sdk::prelude::*;
//!
//! #[hook("put.admit")]
//! fn require_dataset(ctx: &MetadataContext) -> Decision {
//!     match ctx.user_metadata("dataset-id") {
//!         Some(_) => Decision::Continue,
//!         None => Decision::deny("dataset-id metadata is required"),
//!     }
//! }
//!
//! nv_stx_plugin_sdk::plugin!("dataset-validator", require_dataset);
//! ```
//!
//! [DESIGN] interim (WP-M0-15 slice 2, metadata gates only): handlers take `&MetadataContext` and return `Decision`
//! with constructors (`Decision::deny`) where the SEAM-16 §3.13 sketch shows `MetadataContext<Settings>` by value
//! and `Decision::Deny("…")`; the Gate B2 SDK freeze settles the final shape.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
pub const SEAM_VERSION: &str = "0.21";

pub mod context;
pub mod decision;

pub use context::MetadataContext;
pub use nv_stx_plugin_sdk_macros::hook;
pub use nv_stx_plugin_sdk_rt::HookEntry;

use decision::Decision;

/// The signature of a metadata gate.
pub type HookFn = fn(&MetadataContext) -> Decision;

/// Runs a worker with the given hooks; `plugin!` calls it from `main`.
pub fn run(entry: &str, hooks: &[HookEntry]) -> std::process::ExitCode {
    nv_stx_plugin_sdk_rt::main_with(hooks, entry)
}

/// Generates `fn main()` for a worker serving the listed `#[hook]` functions:
/// `plugin!("entry-name", handler_a, handler_b);`.
#[macro_export]
macro_rules! plugin {
    ($entry:literal, $($handler:ident),+ $(,)?) => {
        fn main() -> ::std::process::ExitCode {
            $crate::run($entry, &[$($handler::ENTRY),+])
        }
    };
}

/// Used by the code `#[hook]` generates; not part of the author API.
#[doc(hidden)]
pub mod __private {
    use crate::{HookFn, MetadataContext};
    pub use nv_stx_plugin_sdk_rt::proto::{Decision as WireDecision, MetadataInput};

    /// Runs the typed handler `f` of `hook` on a wire input and returns the wire decision. The parameter type
    /// pins the handler signature: a `#[hook]` function with another signature does not compile.
    pub fn dispatch(hook: &str, input: &MetadataInput, f: HookFn) -> WireDecision {
        f(&MetadataContext::from_input(hook, input)).to_proto()
    }
}

/// What plugin authors import.
pub mod prelude {
    pub use crate::decision::{Decision, Reason};
    pub use crate::hook;
    pub use crate::{HookEntry, MetadataContext};
}
