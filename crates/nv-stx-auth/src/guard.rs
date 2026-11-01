//! Policy guards (SEAM-14 §3.12). The guard kinds, their semantics, the stripe function and the digest are this
//! seam's; the two value types are declared in `nv-stx-types` with their DM-CBE form (SEAM-02 §3.13b) and re-exported
//! here, so the evaluator, the kernel's publication guard, `nv-stx-metadata` and nv-stx-lb share one declaration
//! (SEAM-03 OD-MD-25 (a)). The stripe function and the digest (first 16 bytes of SHA-256 over
//! [`PolicyGuardSet`]'s DM-CBE bytes) land with the first evaluator slice, which adds the hash dependency under
//! SEAM-01 review.

pub use nv_stx_types::guard::{MAX_POLICY_GUARDS, PolicyGuardKey, PolicyGuardSet};
