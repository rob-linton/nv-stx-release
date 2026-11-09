//! `KmsAdmin` handlers and approvals (SEAM-22 §3.19; §1 `admin/{handlers,approvals}`; WP-D3-14 task 6 slice 2): op
//! `0x0225` `RequestKeyDestruction` / `CancelKeyDestruction` with its approvals, through
//! [`handle_destroy`](handlers::handle_destroy).
//!
//! The handler takes an already-authenticated caller ([`AdminContext`](handlers::AdminContext)), resolves the key
//! version only under the caller's namespace scope, checks the `namespace.key-admin` role, builds the §3.20
//! [`DestroyFacts`](crate::destroy::DestroyFacts) from the store and the caller, runs
//! [`destroy::evaluate`](crate::destroy::evaluate) for the phase, and only then writes, all inside one store
//! transaction ([`Store::destroy_step`](crate::state::Store::destroy_step)).
//!
//! Not in this slice:
//! - verification of the SEAM-14 `KmsAdminAssertion` (OD-KMS-15, closed in draft at (a); it ships with CT-ID-52): the
//!   context is the result of that verification, owed;
//! - the SCC transport, the `admin.proto` wire and the `op_body` bytes, and any `nv-stx-kms` wiring (the binary's
//!   `serve` does not link this module yet);
//! - the general approvals engine (`ApprovalRecord`, family 0x40): the approvals of op 0x0225 live on its
//!   `DestroyIntent`;
//! - provider-held material (`ProviderOperation::Destroy`, CP-022): completion is the software custody path only.
//!
//! The request and outcome types are plain Rust here, not in `nv-stx-kms-proto::admin`: the agent relays `op_body` as
//! opaque bytes (§3.19 envelope), so it needs no op type until the wire lands, and keeping them in kms-core adds no
//! dependency to the relay.
//!
//! [`handle_destroy`] is the only public path to a destruction write. The store's step API, which re-checks state and
//! stage but not the guards, is crate-private. From outside the crate the public items of `state::store` are reachable:
//!
//! ```
//! use nv_stx_kms_core::admin::{AdminContext, AdminRefusal, DestroyOp, DestroyOutcome, handle_destroy};
//! use nv_stx_kms_core::state::Store;
//! use nv_stx_kms_core::state::store::EntryContext;
//!
//! let _public: fn(&mut Store, &AdminContext, &DestroyOp) -> Result<DestroyOutcome, AdminRefusal> =
//!     handle_destroy;
//! let _method = Store::authority;
//! let _entry: Option<EntryContext> = None;
//! ```
//!
//! but the step type and the step reader are private there (E0603)...
//!
//! ```compile_fail,E0603
//! use nv_stx_kms_core::state::store::DestroyStep;
//! ```
//!
//! ```compile_fail,E0603
//! use nv_stx_kms_core::state::store::DestroyRead;
//! ```
//!
//! ...and so is the store method that applies a step (E0624):
//!
//! ```compile_fail,E0624
//! let _step = nv_stx_kms_core::state::Store::destroy_step;
//! ```

pub mod approvals;
pub mod handlers;

pub use handlers::{
    AdminContext, AdminRefusal, AdminRole, DestroyOp, DestroyOutcome, ErasureState,
    KeyVersionTarget, OP_KEY_DESTRUCTION, handle_destroy,
};

#[cfg(test)]
mod tests;
