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
//! The SCC listener (slice 3b, `nv-stx-kms serve`) calls `verify_admin_request` on every request before
//! [`handle_destroy`], with the replay cache [`open_admin_replay`] seeded from the store.
//!
//! Slice 3b adds the persisted nonce set (state family 0x41; SEAM-14 owner decision, 9 Nov 2026, amended): every
//! nonce that passed verification is written before the answer, in the admitted op's transaction or one separate write
//! the same for every refusal ([`handlers`] "The admitted nonce"), and key 13 `member` binds an assertion to one member.
//!
//! WP-M0-20 task 4c slice 2c adds op `0x0201` `EnsureKeyDomain` / `RegisterSecurityDomain`
//! ([`handle_register_security_domain`]): authorized for the CP-023 service principal under a namespace key-policy
//! grant ([`KEY_DOMAIN_REGISTRAR_ROLE`], OD-KMS-24 interim (a)) or a key admin, it registers a security domain of the
//! namespace with its default suite (state family 0x11) and optionally one BEP, in one transaction; a security domain
//! new to the namespace gets its key policy and first key lineage in that transaction ([`handle_admin_with`]'s
//! `first_key` rule makes version 1). The BEP of each later bucket is created at its first pool lease
//! (`state::store::FirstUseBep`), only at that default.
//!
//! Not in this slice:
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

pub use crate::state::store::{FirstKeyMaterial, Registered, SecurityDomainRegistration};
pub use handlers::{
    AdminAction, AdminContext, AdminOutcome, AdminRefusal, AdminRole, CLOCK_RATE_SLACK_MS,
    CompleteCensus, DestroyOp, DestroyOutcome, ErasureState, GET_KEY_MAX_VERSIONS, GetKeyOp,
    KeyList, KeySummaryView, KeyVersionTarget, KeyView, LIST_KEYS_MAX, ListKeysOp, OP_GET_KEY,
    OP_KEY_DESTRUCTION, OP_REGISTER_SECURITY_DOMAIN, OP_RETIRE_KEY, OP_REVOKE_KEY, OP_ROTATE_KEY,
    RETIRE_DRIFT_MARGIN_MS, RETIRE_QUIET_AFTER_MS, RETIRE_SNAPSHOT_HOLD_MS, RetireOp, RevokeOp,
    RotateOp, RotationMaterial, TSO_TRUSTED_SKEW_MS, VerifiedAdminRequest, handle_admin,
    handle_admin_with, handle_destroy, handle_get_key, handle_list_keys,
    handle_register_security_domain, handle_retire, handle_revoke, handle_rotate, issuance_stopped,
};
pub use nv_stx_auth::assertion::ReplayCache;
pub use verify::{
    DestroyStandIns, KEY_ADMIN_ROLE, KEY_DOMAIN_REGISTRAR_ROLE, VerifyEnv, verify_admin_request,
};

use crate::state::Store;

/// Live admitted nonces one KMS member holds at once, in memory and in state family 0x41 ([PROPOSED], WP-D3-14
/// task 6 slice 3b). An assertion lives at most 60 s (SEAM-14 §3.20.1), so this is 1024 admin requests a minute; past
/// it a new request is refused `AUZ_DEPENDENCY_UNAVAILABLE` rather than a live nonce forgotten.
pub const ADMIN_REPLAY_CAPACITY: usize = 1024;

/// The replay cache a KMS member passes to every [`verify_admin_request`], seeded from its store (SEAM-14 owner
/// decision, 9 Nov 2026): every persisted nonce still live at the persisted high-water time, and that high-water time,
/// so neither a restart nor a clock that is behind after one reopens a window. Call it once after the store opens.
///
/// # Errors
/// [`AdminRefusal::NonceUnavailable`] when the persisted set cannot be read or holds more live nonces than
/// [`ADMIN_REPLAY_CAPACITY`]: the caller then refuses every `KmsAdmin` (fail closed), never starting from an empty set.
pub fn open_admin_replay(store: &Store) -> Result<ReplayCache, AdminRefusal> {
    let (high_water_ms, live) = store
        .admin_replay_state()
        .map_err(|_| AdminRefusal::NonceUnavailable)?;
    ReplayCache::restore(ADMIN_REPLAY_CAPACITY, high_water_ms, live)
        .map_err(|_| AdminRefusal::NonceUnavailable)
}

#[cfg(test)]
mod tests;
