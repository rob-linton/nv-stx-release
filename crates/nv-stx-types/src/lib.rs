//! `nv-stx-types`: identities, RequestContext, profiles, generations and representation tags (SEAM-02).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-02-domain-model.md`.
//! Bodies arrive with the work packages that own this crate; so far `artifact` (§3.7b), `canon` (DM-CBE/1,
//! §3.16-§3.16a), `claims` (§3.7, `ClaimClass`), `id` (§3.2, the kinds declared so far), `scope` (§3.1), `topology`
//! (§3.7), `generation` (§3.8), `profile` (§3.12), `name` (§3.3, partial) and `DomainError` (§6).
#![forbid(unsafe_code)]

pub mod artifact;
pub mod canon;
pub mod claims;
pub mod error;
pub mod generation;
pub mod id;
pub mod name;
pub mod profile;
pub mod scope;
pub mod topology;

pub use artifact::ArtifactDigest;
pub use canon::{Cbe, StructCode};
pub use claims::ClaimClass;
pub use error::DomainError;
pub use generation::{GenKind, Generation, LockTokenKeyGeneration};
pub use id::{Id128, IdEntropy, IdKind, TypedId};
pub use name::NameKind;
pub use profile::{HardwareClass, ProfileId, ProfileRef};
pub use scope::{BucketScope, NamespaceScope, TenantScope};
pub use topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-02-domain-model.md`).
pub const SEAM_VERSION: &str = "0.4";
