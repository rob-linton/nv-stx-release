//! `KmsAdmin` handlers and approvals (SEAM-22 §3.19; §1 `admin/{handlers,approvals}`; WP-D3-14 task 6 slice 2): op
//! `0x0225` `RequestKeyDestruction` / `CancelKeyDestruction` with its approvals, through
//! [`handle_destroy`](handlers::handle_destroy).
//!
//! The handler takes an already-authenticated caller ([`AdminContext`](handlers::AdminContext), inside a
//! [`VerifiedAdminRequest`](handlers::VerifiedAdminRequest) with its op), resolves the key
//! version only under the caller's namespace scope, checks the `namespace.key-admin` role, builds the §3.20
//! [`DestroyFacts`](crate::destroy::DestroyFacts) from the store and the caller, runs
//! [`destroy::evaluate`](crate::destroy::evaluate) for the phase, and only then writes, all inside one store
//! transaction ([`Store::destroy_step`](crate::state::Store::destroy_step)).
//!
//! Slice 3a adds [`verify_admin_request`](verify::verify_admin_request): the strict `KmsAdminRequest` decode
//! (`schemas/rpc/kms/v1/admin.proto`), the SEAM-13 §3.19.1 signer check (CT-ID-52), the SEAM-14 §3.20.1 payload checks
//! and the op `0x0225` body, producing one sealed [`VerifiedAdminRequest`] (the [`AdminContext`], the [`DestroyOp`] its
//! assertion bound, and its expiry). It has no public constructor and is not `Clone`, so outside this crate
//! `verify_admin_request` is the only way to one; [`handle_destroy`] consumes it by value and refuses it once expired.
//! The SCC listener (slice 3b) must call `verify_admin_request` on every request before [`handle_destroy`].
//!
//! Not in this slice:
//! - the SCC transport and any `nv-stx-kms` wiring (slice 3b: the binary's `serve` does not link this module yet);
//! - the general approvals engine (`ApprovalRecord`, family 0x40): the approvals of op 0x0225 live on its
//!   `DestroyIntent`;
//! - provider-held material (`ProviderOperation::Destroy`, CP-022): completion is the software custody path only.
//!
//! The request and outcome types are plain Rust here; the wire messages are `nv-stx-kms-proto::admin`'s (the agent
//! relays `op_body` as opaque bytes, §3.19 envelope), and `verify_admin_request` maps one to the other.
//!
//! [`handle_destroy`] is the only public path to a destruction write. The store's step API, which re-checks state and
//! stage but not the guards, is crate-private. From outside the crate the public items of `state::store` are reachable:
//!
//! ```
//! use nv_stx_kms_core::admin::{AdminRefusal, DestroyOutcome, VerifiedAdminRequest, handle_destroy};
//! use nv_stx_kms_core::state::Store;
//! use nv_stx_kms_core::state::store::EntryContext;
//!
//! let _public: fn(&mut Store, VerifiedAdminRequest) -> Result<DestroyOutcome, AdminRefusal> =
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
pub mod verify;

pub use handlers::{
    AdminContext, AdminRefusal, AdminRole, DestroyOp, DestroyOutcome, ErasureState,
    KeyVersionTarget, OP_KEY_DESTRUCTION, VerifiedAdminRequest, handle_destroy,
};
pub use verify::{DestroyStandIns, KEY_ADMIN_ROLE, VerifyEnv, verify_admin_request};

#[cfg(test)]
mod tests;
