//! `nv-stx-types`: identities, RequestContext, profiles, generations and representation tags (SEAM-02).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-02-domain-model.md`.
//! Bodies arrive with the work packages that own this crate; so far `artifact` (§3.7b), `canon` (DM-CBE/1,
//! §3.16-§3.16a), `claims` (§3.7, `ClaimClass`), `id` (§3.2, the kinds declared so far), `scope` (§3.1), `topology`
//! (§3.7), `generation` (§3.8), `profile` (§3.12, and the §3.10 selections), `name` (§3.3, partial), `version`
//! (§3.4), `handle` (§3.5, `ByteRange`), `principal` (§3.6, `CredentialRef`), `guard` (§3.13b, `PolicyGuardKey`,
//! `PolicyGuardSet`), `processing` (SEAM-16's shared `ReleaseState`, OD-EXT-02), `action` (§3.13c, `ActionId`),
//! `repr` (§3.11, `ReprTag`), `context` (§3.13, `BucketContext`), `platform` (§3.7a, the SEAM-26 resource-ownership
//! types, partial) and `DomainError` (§6).
//!
//! The mint seal (§3.13, 0.27; CT-DM-12): this crate re-exports only the type [`MintToken`], which names the token the
//! kernel-only constructors take. Nothing here builds one:
//!
//! ```compile_fail
//! let forged = nv_stx_types::MintToken { _private: () };
//! ```
//!
//! ```compile_fail
//! let forged: nv_stx_types::MintToken = Default::default();
//! ```
//!
//! ```compile_fail
//! let forged = nv_stx_types::token(); // the constructor is never re-exported
//! ```
//!
//! ```
//! fn takes_a_seal(_seal: &nv_stx_types::MintToken) {}
//! let _ = takes_a_seal;
//! ```
#![forbid(unsafe_code)]

pub mod action;
pub mod artifact;
pub mod attachment;
pub mod canon;
pub mod claims;
pub mod context;
pub mod error;
pub mod generation;
pub mod guard;
pub mod handle;
pub mod id;
pub mod io_capability;
pub mod lifecycle;
pub mod name;
pub mod platform;
pub mod principal;
pub mod processing;
pub mod profile;
pub mod repr;
pub mod scope;
pub mod token;
pub mod topology;
pub mod version;

pub use action::ActionId;
pub use artifact::{ArtifactDigest, ArtifactKind};
pub use attachment::ProviderAttachment;
pub use canon::{Cbe, StructCode};
pub use claims::ClaimClass;
pub use context::{
    BucketContext, BucketEncryptionSummary, ContextClaim, EncryptionSummary, ObjectTargetClaim,
    PayloadSuite, ResolvedVersionClaim,
};
pub use error::DomainError;
pub use generation::{GenKind, Generation, LockTokenKeyGeneration};
pub use guard::{PolicyGuardKey, PolicyGuardSet};
pub use handle::ByteRange;
pub use id::{Id128, IdEntropy, IdKind, TypedId};
pub use name::{FolderPrefix, NameKind};
pub use principal::CredentialRef;
pub use profile::{
    CodecSelection, DedupSelection, HardwareClass, ProfileId, ProfileRef, ProviderRef, Selection,
};
pub use repr::ReprTag;
// SEAM-02 INV-DM-32: the seal of the kernel-only constructors; only the type is re-exported, never `token()`
pub use nv_stx_mint_seal::MintToken;
pub use scope::{BucketScope, NamespaceScope, TenantScope};
pub use topology::{DeploymentRole, HostClass, InstanceRef, ServiceInstanceRef, ServiceRole};
pub use version::{PublicVersionId, PublicVersionSelector, VersionKind, VersionSeq, VersionToken};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-02-domain-model.md`).
pub const SEAM_VERSION: &str = "1.0";
