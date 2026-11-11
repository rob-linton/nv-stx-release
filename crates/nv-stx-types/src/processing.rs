//! Processing types shared by the metadata store, the object engine and the extension host (SEAM-02 §3.18
//! `processing`). DM hosts them so that `nv-stx-metadata` (L2) and `nv-stx-object-io` (L4) need no edge to
//! `nv-stx-extension-api`; SEAM-16 owns their meaning. So far: `ReleaseState` and `EvidenceState`.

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

// SEAM-16 OD-EXT-02: recommended default (a), beside ReleaseState; OD-EXT-09: the MKT wire names are kept
/// One gate's evidence for one candidate (SEAM-16 §3.16.2), kept separate from the version's [`ReleaseState`]. `Clean`
/// is the generic success and `Malicious` the generic reject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceState {
    /// The plan requires the gate and no receipt has answered yet.
    Pending,
    /// A receipt allowed the candidate with the required coverage.
    Clean,
    /// A receipt denied the candidate.
    Malicious,
    /// A receipt could not decide.
    Indeterminate,
    /// The gate failed: an error verdict, a timeout or a lost worker.
    Error,
    /// A clean receipt's expiry passed.
    Expired,
}
