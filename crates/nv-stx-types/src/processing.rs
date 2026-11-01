//! Processing types shared by the metadata store, the object engine and the extension host (SEAM-02 §3.18
//! `processing`). DM hosts them so that `nv-stx-metadata` (L2) and `nv-stx-object-io` (L4) need no edge to
//! `nv-stx-extension-api`; SEAM-16 owns their meaning. So far: `ReleaseState`.

// SEAM-16 OD-EXT-02: recommended default (a), the shared processing enums live in nv-stx-types; the decision stays open
/// The version-level access and release decision (SEAM-16 §3.16.3), kept separate from per-gate evidence. The six
/// values and their order are SEAM-05's. It has no DM-CBE form: SEAM-03 §3.6.7 encodes it in the `0x81` release row
/// as a proto3 enum (1..6 in this order, 0 refused), in `nv-stx-metadata`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseState {
    /// Every required gate is clean for the exact version; ordinary reads may proceed.
    Released,
    /// A required gate has not yet reported clean; reads stay blocked.
    Pending,
    /// A required gate reported malicious and the owner's policy denies the version.
    Denied,
    /// A gate was indeterminate under its declared failure policy.
    Indeterminate,
    /// A gate failed under its declared failure policy.
    Error,
    /// A receipt expired under a `revalidate-on-expiry` binding.
    Expired,
}
