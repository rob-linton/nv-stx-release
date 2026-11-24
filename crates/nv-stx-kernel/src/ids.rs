//! Kernel ID minting (SEAM-02 §3.2, 0.29; SEAM-01 0.53 §3.5, the kernel ID-minting split).
//!
//! The kernel holds the all-kinds `mint-ids` grant (SEAM-01 `layers.toml [mint]`), and every crate without one gets
//! its IDs from the kernel (OD-DM-17 (c), INV-DM-32). [`mint`] issues an ID of a kind whose SEAM-02 §3.2 "Issued by"
//! cell names the kernel, and only of such a kind: [`KernelIssued`] is sealed and implemented for exactly that list,
//! and a test parses the §3.2 table and requires equality. A kind with another issuer (`NodeId`, `PrincipalId`,
//! `ConsoleId`, `AdmissionId`, …) cannot be minted here, with one pilot exception: the storage marker also draws
//! `PrincipalId` and `CredentialId` for CreateTenantPrincipal ([`STORAGE_PILOT_ISSUED`], S1.14 task 3; the SEAM-02
//! §3.2 rows are owed in lane nv-stx's docs PR).
//!
//! **The split (SEAM-01 0.53).** This module is always compiled, so every kernel-linked service can draw the kinds
//! its §3.2 cell gives it, and only those. [`mint`] takes an issuer marker `I` and a kind `K: IssuedBy<I>`:
//! - [`Lb`], [`Agent`] and [`Kms`] are always compiled, each with exactly the kernel-issued single-kind §3.2 rows
//!   whose cell names that service or says "kernel-linked services" ([`ISSUED_BY`]; a test parses §3.2);
//! - `Storage` admits every [`KernelIssued`] kind and exists only under the kernel feature `object`, so a lone lb,
//!   agent or kms build (`xtask dist` builds one `-p` at a time, SEAM-01 INV-WS-09) cannot name it.
//!
//! Every marker and every `IssuedBy` impl is sealed. The type ties a kind to an issuer, not an issuer to the package
//! naming it, and Cargo unifies `object` into workspace builds, so SEAM-01 `check-layers` ties the two: a package
//! outside the kernel may spell only `ids::mint::<its own marker, a kind in its [mint.kernel-kinds] row>`.
//!
//! The randomness is the caller's [`IdEntropy`]. In production it is the OS CSPRNG (`aws_lc_rs::rand::SystemRandom`),
//! implemented in each drawing service, so the kernel gains no crypto edge. A deterministic source exists only in
//! tests. An entropy error is returned, never replaced, and a source that keeps returning zeros ends in `InvalidId`
//! (SEAM-02 INV-DM-24, in `TypedId::generate`).
//!
//! The nv-stx-lb kernel mints when it authorizes: the `ScopedCapabilityId` (SEAM-02 0.23) and, for a PUT, the
//! `InternalGenerationId` (SEAM-02 0.28; SEAM-14 0.16 INV-AUZ-64), as `ids::mint::<Lb, …>` with the lb's own
//! `IdEntropy`.
//!
//! # CT-WS-65: the lb is refused a kind outside its set, by the type
//!
//! `CommitId` (0x0006) is the storage kernel's; the lb marker does not admit it:
//!
//! ```compile_fail,E0277
//! use nv_stx_kernel::ids::{self, Lb};
//! use nv_stx_types::DomainError;
//! use nv_stx_types::id::{CommitKind, IdEntropy};
//! struct E;
//! impl IdEntropy for E {
//!     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
//! }
//! let _ = ids::mint::<Lb, CommitKind>(&mut E);
//! ```
//!
//! The twin that differs only in the kind compiles: the lb draws a `ScopedCapabilityId` (0x00D6, SEAM-14 §3.15):
//!
//! ```
//! use nv_stx_kernel::ids::{self, Lb};
//! use nv_stx_types::DomainError;
//! use nv_stx_types::id::{IdEntropy, ScopedCapabilityKind};
//! struct E;
//! impl IdEntropy for E {
//!     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
//! }
//! let _ = ids::mint::<Lb, ScopedCapabilityKind>(&mut E);
//! ```
//!
//! The agent marker does not admit the lb's 0x00D6:
//!
//! ```compile_fail,E0277
//! use nv_stx_kernel::ids::{self, Agent};
//! use nv_stx_types::DomainError;
//! use nv_stx_types::id::{IdEntropy, ScopedCapabilityKind};
//! struct E;
//! impl IdEntropy for E {
//!     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
//! }
//! let _ = ids::mint::<Agent, ScopedCapabilityKind>(&mut E);
//! ```
//!
//! Its twin, the agent's `RequestId` (0x0016), compiles:
//!
//! ```
//! use nv_stx_kernel::ids::{self, Agent};
//! use nv_stx_types::DomainError;
//! use nv_stx_types::id::{IdEntropy, RequestKind};
//! struct E;
//! impl IdEntropy for E {
//!     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
//! }
//! let _ = ids::mint::<Agent, RequestKind>(&mut E);
//! ```
//!
//! No other crate can widen an issuer's set, because the trait is sealed:
//!
//! ```compile_fail,E0277
//! use nv_stx_kernel::ids::{IssuedBy, Lb};
//! struct X;
//! impl IssuedBy<Lb> for X {}
//! ```
//!
//! # CT-WS-65: a PUT's generation (0x0004) is the lb's, never the agent's or the kms's (SEAM-02 0.28, X7)
//!
//! The lb kernel draws a PUT's `InternalGenerationId` when it authorizes the PUT:
//!
//! ```
//! use nv_stx_kernel::ids::{self, Lb};
//! use nv_stx_types::DomainError;
//! use nv_stx_types::id::{IdEntropy, InternalGenerationKind};
//! struct E;
//! impl IdEntropy for E {
//!     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
//! }
//! let _ = ids::mint::<Lb, InternalGenerationKind>(&mut E);
//! ```
//!
//! The agent marker does not admit it:
//!
//! ```compile_fail,E0277
//! use nv_stx_kernel::ids::{self, Agent};
//! use nv_stx_types::DomainError;
//! use nv_stx_types::id::{IdEntropy, InternalGenerationKind};
//! struct E;
//! impl IdEntropy for E {
//!     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
//! }
//! let _ = ids::mint::<Agent, InternalGenerationKind>(&mut E);
//! ```
//!
//! Nor does the kms marker:
//!
//! ```compile_fail,E0277
//! use nv_stx_kernel::ids::{self, Kms};
//! use nv_stx_types::DomainError;
//! use nv_stx_types::id::{IdEntropy, InternalGenerationKind};
//! struct E;
//! impl IdEntropy for E {
//!     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
//! }
//! let _ = ids::mint::<Kms, InternalGenerationKind>(&mut E);
//! ```
//!
//! An `AuditEventId` is the storage kernel's alone (SEAM-02 0.36); the lb marker does not admit it:
//!
//! ```compile_fail,E0277
//! use nv_stx_kernel::ids::{self, Lb};
//! use nv_stx_types::DomainError;
//! use nv_stx_types::id::{AuditEventKind, IdEntropy};
//! struct E;
//! impl IdEntropy for E {
//!     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
//! }
//! let _ = ids::mint::<Lb, AuditEventKind>(&mut E);
//! ```
//!
//! The set itself is usable as a bound: the lb's `RequestKind` satisfies `IssuedBy<Lb>`:
//!
//! ```
//! use nv_stx_kernel::ids::{IssuedBy, Lb};
//! use nv_stx_types::id::RequestKind;
//! fn bound<K: IssuedBy<Lb>>() {}
//! bound::<RequestKind>();
//! ```

use nv_stx_types::DomainError;
use nv_stx_types::id::{
    AllocationKind, AuditEventKind, BucketEncryptionProfileKind, BucketKind, CommitKind, IdEntropy,
    IdKind, InternalGenerationKind, LockSessionKind, ManifestKind, MetadataDeploymentKind,
    MvccLeaseKind, NamespaceProfileKind, OutboxEventKind, PinKind, ProposalKind,
    ProtectionReceiptKind, RecordKind, RequestKind, ScopedCapabilityKind, SecurityDomainKind,
    SegmentKind, StagingLeaseKind, TypedId, UploadKind,
};

mod sealed {
    /// Implemented only here, so no other crate can widen [`super::KernelIssued`].
    pub trait Sealed {}
    /// Implemented only here, so no other crate can add an [`super::Issuer`].
    pub trait Issuer {}
    /// Implemented only here, so no other crate can widen an issuer's [`super::IssuedBy`] set.
    pub trait IssuedBy<I> {}
}

/// An ID kind the kernel issues (SEAM-02 §3.2 "Issued by" names the kernel). Sealed: the list below is the whole set.
pub trait KernelIssued: IdKind + sealed::Sealed {}

macro_rules! kernel_issued {
    ($($k:ty),* $(,)?) => {
        $(
            impl sealed::Sealed for $k {}
            impl KernelIssued for $k {}
        )*
        /// The `KIND_CODE` of every [`KernelIssued`] kind, in §3.2 order (the test oracle's other side).
        pub const KERNEL_ISSUED: &[u16] = &[$(<$k as IdKind>::KIND_CODE),*];
    };
}

kernel_issued!(
    BucketKind,                  // 0x0003 kernel in namespace domain (MD)
    InternalGenerationKind,      // 0x0004 lb kernel for a PUT, else storage kernel (SEAM-02 0.28)
    UploadKind,     // 0x0005 lb kernel for a CreateMultipartUpload, else storage kernel
    CommitKind,     // 0x0006 storage kernel
    ManifestKind,   // 0x0007 storage kernel
    RecordKind,     // 0x0008 CP-014 via kernel allocation
    SegmentKind,    // 0x0009 CP-014, drawn through the storage kernel (0.20)
    AllocationKind, // 0x000A kernel / CP-013
    SecurityDomainKind, // 0x000C kernel at namespace or bucket creation
    NamespaceProfileKind, // 0x000D kernel at namespace creation
    BucketEncryptionProfileKind, // 0x000E kernel at bucket creation
    RequestKind,    // 0x0016 receiving service, kernel-linked
    StagingLeaseKind, // 0x0020 storage kernel
    MvccLeaseKind,  // 0x0021 kernel, inserted by CP-019
    OutboxEventKind, // 0x0022 kernel, inserted by CP-019
    LockSessionKind, // 0x0023 nv-stx-storage kernel (LK)
    ProtectionReceiptKind, // 0x0024 storage kernel
    PinKind,        // 0x0025 storage kernel
    ProposalKind,   // 0x0026 storage kernel
    MetadataDeploymentKind, // 0x002C kernel at metadata-deployment bootstrap
    AuditEventKind, // 0x00A3 storage kernel's audit admission (SEAM-02 0.36)
    ScopedCapabilityKind, // 0x00D6 lb kernel at authorization, storage kernel per PEER hop (SEAM-02 0.23)
);

/// A kernel-linked service that draws kernel-issued IDs (SEAM-01 0.53). Sealed: the markers below are the whole set.
pub trait Issuer: sealed::Issuer {
    /// The package whose `[mint.kernel-kinds]` row (SEAM-01 `layers.toml`) this marker answers to.
    const PACKAGE: &'static str;
}

/// The nv-stx-lb kernel: 0x0004 `InternalGenerationId` (a PUT's, when it authorizes it; SEAM-02 0.28), 0x0005
/// `UploadId` (a CreateMultipartUpload's, pilot multipart), 0x0016 `RequestId` and 0x00D6 `ScopedCapabilityId`
/// (SEAM-14 §3.15).
pub enum Lb {}
/// The nv-stx-agent kernel: 0x0016 `RequestId`, for the management requests it receives.
pub enum Agent {}
/// The nv-stx-kms kernel: 0x0016 `RequestId`.
pub enum Kms {}
/// The nv-stx-storage kernel: every [`KernelIssued`] kind. Only under the kernel feature `object`, so a lone lb, agent
/// or kms build cannot name it (SEAM-01 INV-WS-09).
///
/// (S1.14 task 3, pilot allocation, XO ruling of 7 November 2026) Beyond [`KernelIssued`], exactly the two
/// [`STORAGE_PILOT_ISSUED`] kinds, and nothing else. These examples sit on this `object`-only item, so they run only
/// where `Storage` exists and a refusal cannot come from a missing marker.
///
/// DENY: a non-kernel kind outside the pilot pair is refused by the type, here the tenant's 0x0001 and the namespace's
/// 0x0002 (in every build without the kernel feature `bootstrap-mint`, which admits exactly that pair for the
/// first-tenant funnel [`crate::bootstrap`]; P9 9b-2, nv-stx's SEAM-02 ruling). (S3.6 slice 1a, nv-stx's Q1 ruling) The
/// tenant's 0x0001 is also admitted under the kernel feature `tenant-create-mint`, for the tenant-create funnel
/// [`crate::tenant_create`] alone; (S3.6 slice 1b, nv-stx's Q1 YES) and so is the namespace's 0x0002, for that funnel's
/// namespace-create draw alone (never the tenant draw's, never the bootstrap funnel's):
///
#[cfg_attr(
    not(any(feature = "bootstrap-mint", feature = "tenant-create-mint")),
    doc = "```compile_fail,E0277
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, TenantKind};
struct E;
impl IdEntropy for E {
    fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
}
let _ = ids::mint::<Storage, TenantKind>(&mut E);
```
"
)]
///
/// ALLOW, the twin that differs only in the feature: under `tenant-create-mint` the tenant's 0x0001 mints (S3.6 slice
/// 1a; check-layers still lets only [`crate::tenant_create`] draw it):
///
#[cfg_attr(
    feature = "tenant-create-mint",
    doc = "```
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, TenantKind};
struct E;
impl IdEntropy for E {
    fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
}
assert!(ids::mint::<Storage, TenantKind>(&mut E).is_ok());
```
"
)]
///
#[cfg_attr(
    not(any(feature = "bootstrap-mint", feature = "tenant-create-mint")),
    doc = "```compile_fail,E0277
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, NamespaceKind};
struct E;
impl IdEntropy for E {
    fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
}
let _ = ids::mint::<Storage, NamespaceKind>(&mut E);
```
"
)]
///
/// ALLOW, the twin that differs only in the feature: under `tenant-create-mint` the namespace's 0x0002 mints (S3.6
/// slice 1b; check-layers still lets only [`crate::tenant_create`]'s namespace draw take it):
///
#[cfg_attr(
    feature = "tenant-create-mint",
    doc = "```
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, NamespaceKind};
struct E;
impl IdEntropy for E {
    fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
}
assert!(ids::mint::<Storage, NamespaceKind>(&mut E).is_ok());
```
"
)]
///
/// and, in every build, the agent's `NodeId` 0x0010 (the kind beside the pilot's 0x000F):
///
/// ```compile_fail,E0277
/// use nv_stx_kernel::ids::{self, Storage};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{IdEntropy, NodeKind};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// let _ = ids::mint::<Storage, NodeKind>(&mut E);
/// ```
///
/// ALLOW, the twin that differs only in the kind: the pilot pair compiles and mints:
///
/// ```
/// use nv_stx_kernel::ids::{self, Storage};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{CredentialKind, IdEntropy, PrincipalKind};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// assert!(ids::mint::<Storage, PrincipalKind>(&mut E).is_ok());
/// assert!(ids::mint::<Storage, CredentialKind>(&mut E).is_ok());
/// ```
///
/// No always-compiled marker gains the pilot pair: the lb is refused a `PrincipalId`:
///
/// ```compile_fail,E0277
/// use nv_stx_kernel::ids::{self, Lb};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{IdEntropy, PrincipalKind};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// let _ = ids::mint::<Lb, PrincipalKind>(&mut E);
/// ```
///
/// (S4.19 T3) DENY: nor a BudgetGrant's `GrantId` 0x00B1, which only this marker draws (the lb and the agent are
/// refused):
///
/// ```compile_fail,E0277
/// use nv_stx_kernel::ids::{self, Lb};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{GrantKind, IdEntropy};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// let _ = ids::mint::<Lb, GrantKind>(&mut E);
/// ```
///
/// ```compile_fail,E0277
/// use nv_stx_kernel::ids::{self, Agent};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{GrantKind, IdEntropy};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// let _ = ids::mint::<Agent, GrantKind>(&mut E);
/// ```
///
/// ALLOW, the twin: this marker draws it.
///
/// ```
/// use nv_stx_kernel::ids::{self, Storage};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{GrantKind, IdEntropy};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// assert!(ids::mint::<Storage, GrantKind>(&mut E).is_ok());
/// ```
///
/// (S4.21 5b-2, XO ruling (b) of 17 November 2026) ALLOW: the storage marker mints an lb's SEAM-18 `ProducerId`
/// (0x00A0) and its TelemetryAssignment record's `ShardId` (0x00A2) for C2 `OwnMeterProducer`:
///
/// ```
/// use nv_stx_kernel::ids::{self, Storage};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{IdEntropy, ProducerKind, ShardKind};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// assert!(ids::mint::<Storage, ProducerKind>(&mut E).is_ok());
/// assert!(ids::mint::<Storage, ShardKind>(&mut E).is_ok());
/// ```
///
/// DENY, the twin that differs only in the kind: the TEL kind between them, `PublisherId` (0x00A1), stays outside the
/// storage set:
///
/// ```compile_fail,E0277
/// use nv_stx_kernel::ids::{self, Storage};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{IdEntropy, PublisherKind};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// let _ = ids::mint::<Storage, PublisherKind>(&mut E);
/// ```
///
/// and no other issuer gains them: the lb is refused a `ProducerId` (it learns its own from storage, never mints it):
///
/// ```compile_fail,E0277
/// use nv_stx_kernel::ids::{self, Lb};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{IdEntropy, ProducerKind};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// let _ = ids::mint::<Lb, ProducerKind>(&mut E);
/// ```
#[cfg(feature = "object")]
pub enum Storage {}

macro_rules! issuer {
    ($($m:ty => $pkg:literal),* $(,)?) => {
        $(
            impl sealed::Issuer for $m {}
            impl Issuer for $m {
                const PACKAGE: &'static str = $pkg;
            }
        )*
    };
}

issuer!(Lb => "nv-stx-lb", Agent => "nv-stx-agent", Kms => "nv-stx-kms");
#[cfg(feature = "object")]
issuer!(Storage => "nv-stx-storage");

/// A kind that issuer `I` may draw (SEAM-02 §3.2 "Issued by"): a kernel-issued kind, or one of the storage marker's
/// [`STORAGE_PILOT_ISSUED`] kinds. Sealed.
pub trait IssuedBy<I: Issuer>: IdKind + sealed::IssuedBy<I> {}

/// Well-formed only for a [`KernelIssued`] kind: the always-compiled issuers' sets stay kernel-issued (a type, not a
/// function: this funnel file declares exactly one function, `mint`, SEAM-01 INV-WS-40).
struct KernelOnly<K: KernelIssued>(core::marker::PhantomData<K>);

macro_rules! issued_by {
    ($($m:ty => [$($k:ty),* $(,)?]),* $(,)?) => {
        $($(
            impl sealed::IssuedBy<$m> for $k {}
            impl IssuedBy<$m> for $k {}
            const _: KernelOnly<$k> = KernelOnly(core::marker::PhantomData);
        )*)*
        /// `(package, kind codes)` of every always-compiled issuer, the test oracle's other side (SEAM-01 0.53).
        pub const ISSUED_BY: &[(&str, &[u16])] =
            &[$((<$m as Issuer>::PACKAGE, &[$(<$k as IdKind>::KIND_CODE),*])),*];
    };
}

// SEAM-02 INV-DM-32: each kernel-linked service draws exactly the kinds its §3.2 cell names (SEAM-01 0.53)
issued_by!(
    // 0x0004 since SEAM-02 0.28 (X7): a PUT's generation, drawn when the lb kernel authorizes it (SEAM-14 §3.15)
    // 0x0005 (pilot multipart, XO ruling of 6 November 2026): a CreateMultipartUpload's UploadId
    Lb => [InternalGenerationKind, UploadKind, RequestKind, ScopedCapabilityKind],
    Agent => [RequestKind],
    Kms => [RequestKind],
);

#[cfg(feature = "object")]
impl<K: KernelIssued> sealed::IssuedBy<Storage> for K {}
#[cfg(feature = "object")]
impl<K: KernelIssued> IssuedBy<Storage> for K {}

/// (S1.14 task 3, pilot allocation; L4) The kinds the storage marker draws beyond [`KERNEL_ISSUED`]: 0x000F
/// `PrincipalId` and 0x0018 `CredentialId`, which nv-stx-storage mints for a CreateTenantPrincipal (never taken from
/// the request). Their SEAM-02 §3.2 "Issued by" cells (today CP-023 / the built-in host, and the agent's management
/// host) and the SEAM-01 `[mint.kernel-kinds]` note are owed in lane nv-stx's docs PR; the test
/// `storage_pilot_kinds_are_not_yet_kernel_issued_in_seam_02` fails once those rows name the kernel, so this list
/// then moves into `kernel_issued!`.
///
/// (WP-D2-04 task 2, pilot allocation) And 0x0045 `JobId`, which the job coordinator inside nv-stx-storage mints for
/// each job it enqueues (SEAM-16 §3.18.2, "any eligible storage instance"); its §3.2 cell says "Extension host", and the
/// row naming storage's host is owed in the same docs PR.
///
/// (WP-D2-05 task 2 PR-2, pilot allocation) And 0x00D8 `DestinationGrantId`, which nv-stx-storage mints for a
/// CreateDestinationGrant (never taken from the request); its §3.2 cell names no kernel, and the row naming storage is
/// owed in the same docs PR.
///
/// (SEAM-21 slice 2, pilot allocation) And 0x00B0 `ReservationId`, which nv-stx-storage mints for a PUT's W1 quota
/// reservation (SEAM-05 W1, SEAM-21 QuotaReservation `0x60`); its §3.2 cell says "Admission", and the row naming the
/// storage kernel is owed in the same docs PR.
///
/// (WP-D2-03 task 1, pilot allocation, XO ruling of 9 November 2026) And 0x0046 `ReceiptId`, which the extension host
/// inside nv-stx-storage mints for each gate answer (SEAM-16 §3.16.1, "minted by the broker"); its §3.2 cell says
/// "Extension host", and the row naming storage's host is owed in the same docs PR.
///
/// (S4.12 slice 1, pilot allocation, XO approval of 12 November 2026) And 0x000B `EcGroupId`, the `stripe_id` of an
/// erasure-coded PUT's stripe (SEAM-04 §3.12, INV-PF-34: a random ID from the OS CSPRNG), which nv-stx-storage mints
/// when it writes the stripe; its §3.2 cell names CP-012, which the zero-plugin core does not link (XO standing order),
/// and the row naming storage is owed in the same docs PR.
///
/// (S4.7, WP-D3-07, pilot allocation, the XO's format ruling of 13 November 2026) And 0x00D7 `DescriptorId`, the
/// SecurityDescriptor `0x41` record's key, which nv-stx-storage mints for a PutFolderSecurity that creates a folder
/// record (never taken from the request); its §3.2 cell names SEAM-14 without a kernel, and the row naming storage is
/// owed in the same docs PR.
///
/// (S3.5 slice 3b-ii, pilot allocation) And 0x0047 `DerivedArtifactId`, the DerivedArtifact `0x17` record's key, which
/// the derived-output publication inside nv-stx-storage mints when it writes lineage (SEAM-16 §3.17, behind the
/// `[dev_gate] lineage` key; never taken from the worker); its §3.2 cell says "Extension host", and the row naming
/// storage's host is owed in the same docs PR.
///
/// (S4.18 B4, pilot allocation, XO brief of 14 November 2026: "ids from the kernel, never the provider") And 0x0080
/// `BackupPolicyId`, 0x0081 `RepositoryId` and 0x0049 `EgressGrantId`, which nv-stx-storage mints for a backup-policy
/// create (the policy, its one repository and the E-11 grant its Destination `0x0E` row names; never taken from the
/// relayed request). §3.2's BAK range row says "Management host / kernel" and 0x0049's "Extension host"; the rows
/// naming storage's kernel are owed in the same docs PR.
///
/// (S4.19, WP-D3-19 task 3, pilot allocation) And 0x00B1 `GrantId`, which nv-stx-storage mints for a BudgetGrant
/// issue (SEAM-21 §3.8.2; never taken from the request, and the grant's fence never goes in the ID); its §3.2 cell
/// says "Admission", and the row naming the storage kernel is owed in the same docs PR.
///
/// (S2.7 task 3 slice 1, pilot allocation) And 0x0043 `BindingId`, which nv-stx-storage mints for a plugin-binding
/// create, inside the CP-019 transaction that writes the `0x80` binding (never taken from the request; a replay answers
/// the stored ID); its §3.2 cell says EXT, and the row naming the storage kernel is owed in the same docs PR.
///
/// (S2.7 task 3 slice 1, nv-stx amended ruling of 14 November 2026) And 0x0042 `InstallationId` for a TENANT installation
/// (MD `0x07`), which nv-stx-storage alone mints for a tenant plugin-installation create, inside the CP-019 transaction
/// that writes it (never taken from the request; a replay answers the stored ID). A SYSTEM installation's (host journal
/// `0x8032`) is nv-stx-agent's alone, through `[mint.kinds]`; nothing infers the class from the ID. The §3.2 row is
/// owed in the same docs PR.
///
/// (S4.21 5b-2, pilot allocation, XO ruling (b) of 17 November 2026) And 0x00A0 `ProducerId` and 0x00A2 `ShardId`,
/// which nv-stx-storage mints for C2 `OwnMeterProducer`: an lb's SEAM-18 `LbRelay` producer the first time it asks, and
/// the cluster TelemetryAssignment `0x11` record's shard when that record is created (CP-019 records them and mints
/// nothing). §3.2's TEL range row names the management authority; the SEAM-01/02 rows naming storage's kernel are owed
/// in the same docs PR.
/// (S4.18 T2-1b, pilot allocation, nv-stx's SEAM-02 ruling of 16 November 2026) And 0x0082 `CheckpointId` and 0x0086
/// `BackupAttemptId`, a checkpoint ticket's `ck` and `bt`, which the storage kernel alone issues
/// ([`crate::protection::recovery::mint_ticket_ids`]); CP-005 only echoes them. The BAK range row's cell says
/// "Management host / kernel"; the row naming storage's kernel is owed in the same docs PR.
/// (S4.18 T4-1b, pilot allocation, nv-stx's SEAM-02 ruling R5a of 21 November 2026) And 0x0083 `RestoreId`, a restore's
/// `rd`, which the storage kernel alone issues ([`crate::protection::recovery::mint_restore_id`]) before the restore's
/// one planning transaction; never taken from the request (a replay answers the stored ID). The BAK range row naming
/// storage's kernel is owed in the daily docs PR.
/// (S4.18 T5-1, pilot allocation) And 0x0084 `ExportId`, which the storage kernel issues at export creation (SEAM-24
/// §3.3: "Kernel at export creation"; `POST N/backups/{ck}/export`); CP-005 only echoes it. Same BAK range row.
pub const STORAGE_PILOT_ISSUED: &[u16] = &[
    <nv_stx_types::id::PrincipalKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::CredentialKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::JobKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::DestinationGrantKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::ReservationKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::GrantKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::ReceiptKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::EcGroupKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::DescriptorKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::DerivedArtifactKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::BackupPolicyKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::RepositoryKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::EgressGrantKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::BindingKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::InstallationKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::ProducerKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::ShardKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::CheckpointKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::BackupAttemptKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::RestoreKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::ExportKind as IdKind>::KIND_CODE,
    // S4.18 T5-2: an import's im, minted by the destination's storage kernel before its admission
    <nv_stx_types::id::ImportKind as IdKind>::KIND_CODE,
];

#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::PrincipalKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::PrincipalKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::CredentialKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::CredentialKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::JobKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::JobKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::DestinationGrantKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::DestinationGrantKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::ReservationKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::ReservationKind {}
// SEAM-02 INV-DM-32: (S4.19 T3, pilot) a BudgetGrant's GrantId 0x00B1, the storage marker only
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::GrantKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::GrantKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::ReceiptKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::ReceiptKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::EcGroupKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::EcGroupKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::DescriptorKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::DescriptorKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::DerivedArtifactKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::DerivedArtifactKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::BackupPolicyKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::BackupPolicyKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::RepositoryKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::RepositoryKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::EgressGrantKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::EgressGrantKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::BindingKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::BindingKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::InstallationKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::InstallationKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::ProducerKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::ProducerKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::ShardKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::ShardKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::CheckpointKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::CheckpointKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::BackupAttemptKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::BackupAttemptKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::RestoreKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::RestoreKind {}
// SEAM-02 INV-DM-32: (S4.18 T5-1, pilot) an export's ExportId 0x0084, the storage marker only
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::ExportKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::ExportKind {}
#[cfg(feature = "object")]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::ImportKind {}
#[cfg(feature = "object")]
impl IssuedBy<Storage> for nv_stx_types::id::ImportKind {}

/// (S4.20 P1b-3b2, pilot allocation; SEAM-02 owner nv-stx's YES and SEAM-01 owner nv-stx's YES of 19 November 2026) The
/// kinds the agent marker draws beyond its [`ISSUED_BY`] row: 0x009B `GapRecordId` and (S4.20 P2-5; nv-stx's SEAM-01/02
/// YES of 19 November 2026, Q8b) 0x009C `UsageCorrectionId` only, which the agent's kernel draws for a provider tick
/// and lends to it in the tick body (bounded by the agent's static tick ceiling row, 16 of each per tick; never used by
/// the agent itself, never re-lent). SEAM-02 §3.2's BIL range row says "Kernel allocation on behalf of CP-023"; the
/// single-kind rows naming the agent's kernel are owed in the docs PR. 0x009B and 0x009C only; no other BIL kind
/// (0x0090-0x009F). (S4.20 P3 prerequisite; XO ruling of 23 November 2026) And 0x0095 `InvoiceId`, which the agent's
/// kernel is to draw for a CP-023 management ROUTE that creates a draft invoice and lend to it (the route-side lend,
/// with its static ceiling and relay check, is not built yet: no route draws it today). (S4.20 P4a; XO ruling of 24
/// November 2026, mint 0x0097/0x0098: the 0x0095 ruling's shape and guards, BIL CP-023 documents only) And 0x0097
/// `CreditNoteId` and 0x0098 `PaymentRecordId`, which the agent's kernel draws for a CP-023 credit-note create ROUTE
/// dispatch (three, one per retry attempt) or a payment-record create (one) and lends to it (the agent's static
/// `ROUTE_LEND` rows, relay-checked: each used once, at most one per commit). (S4.20 P4b2; XO ruling 24 Nov (mint
/// 0x0096/0x009A/0x009C route)) And 0x0096 `AdjustmentId` and 0x009A `ReconciliationId`, one per CP-023 adjustment or
/// reconciliation create dispatch, lent the same way (0x009C `UsageCorrectionId` is also lent to the reconciliation
/// accept route, at most 16 per accept, from this same list). (S4.20 P5a c3; XO ruling 24 Nov (0x009A tick lend, ≤4))
/// 0x009A `ReconciliationId` is also lent to the CP-023 provider tick, at most 4 per tick (the agent's static tick
/// ceiling row, relay-checked like 0x009B and 0x009C), one per intake-made reconciliation; the list itself is unchanged.
///
/// DENY: the agent marker still refuses another BIL kind, here 0x0090 `BillingAccountId`:
///
/// ```compile_fail,E0277
/// use nv_stx_kernel::ids::{self, Agent};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{BillingAccountKind, IdEntropy};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// let _ = ids::mint::<Agent, BillingAccountKind>(&mut E);
/// ```
///
/// ALLOW, the twin that differs only in the kind:
///
/// ```
/// use nv_stx_kernel::ids::{self, Agent};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{GapRecordKind, IdEntropy};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// assert!(ids::mint::<Agent, GapRecordKind>(&mut E).is_ok());
/// ```
///
/// ALLOW (S4.20 P2-5, Q8b (3)), the twin for the correction kind:
///
/// ```
/// use nv_stx_kernel::ids::{self, Agent};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{IdEntropy, UsageCorrectionKind};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// assert!(ids::mint::<Agent, UsageCorrectionKind>(&mut E).is_ok());
/// ```
///
/// ALLOW (S4.20 P3 prerequisite, XO ruling of 23 November 2026), the twin for the invoice kind:
///
/// ```
/// use nv_stx_kernel::ids::{self, Agent};
/// use nv_stx_types::DomainError;
/// use nv_stx_types::id::{IdEntropy, InvoiceKind};
/// struct E;
/// impl IdEntropy for E {
///     fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> { *o = [7; 16]; Ok(()) }
/// }
/// assert!(ids::mint::<Agent, InvoiceKind>(&mut E).is_ok());
/// ```
pub const AGENT_PILOT_ISSUED: &[u16] = &[
    <nv_stx_types::id::GapRecordKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::UsageCorrectionKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::InvoiceKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::CreditNoteKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::PaymentRecordKind as IdKind>::KIND_CODE,
    // (S4.20 P4b2; XO ruling 24 Nov (mint 0x0096/0x009A/0x009C route)) the AdjustmentIds and ReconciliationIds the
    // agent lends to the CP-023 adjustment and reconciliation create routes (static ROUTE_LEND rows, relay-checked)
    <nv_stx_types::id::AdjustmentKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::ReconciliationKind as IdKind>::KIND_CODE,
];

impl sealed::IssuedBy<Agent> for nv_stx_types::id::AdjustmentKind {}
impl IssuedBy<Agent> for nv_stx_types::id::AdjustmentKind {}
impl sealed::IssuedBy<Agent> for nv_stx_types::id::ReconciliationKind {}
impl IssuedBy<Agent> for nv_stx_types::id::ReconciliationKind {}
impl sealed::IssuedBy<Agent> for nv_stx_types::id::CreditNoteKind {}
impl IssuedBy<Agent> for nv_stx_types::id::CreditNoteKind {}
impl sealed::IssuedBy<Agent> for nv_stx_types::id::PaymentRecordKind {}
impl IssuedBy<Agent> for nv_stx_types::id::PaymentRecordKind {}
impl sealed::IssuedBy<Agent> for nv_stx_types::id::GapRecordKind {}
impl IssuedBy<Agent> for nv_stx_types::id::GapRecordKind {}
impl sealed::IssuedBy<Agent> for nv_stx_types::id::UsageCorrectionKind {}
impl IssuedBy<Agent> for nv_stx_types::id::UsageCorrectionKind {}
impl sealed::IssuedBy<Agent> for nv_stx_types::id::InvoiceKind {}
impl IssuedBy<Agent> for nv_stx_types::id::InvoiceKind {}

/// (P9 9b-2; nv-stx's SEAM-02 ruling on Q3 (a), 9 November 2026) The kinds the storage marker draws only under the
/// kernel feature `bootstrap-mint`: the cluster's first TenantId 0x0001 and NamespaceId 0x0002, drawn once by the
/// first-tenant funnel [`crate::bootstrap`] before its first write. SEAM-02 §3.2 names CP-023 as their issuer; this
/// first pair is the narrow exception (no tenant exists yet for CP-023 to act under), and its "Issued by" note is owed
/// in lane nv-stx's docs PR. check-layers refuses any other enabler of the feature and any other draw site of the pair.
pub const STORAGE_BOOTSTRAP_ISSUED: &[u16] = &[
    <nv_stx_types::id::TenantKind as IdKind>::KIND_CODE,
    <nv_stx_types::id::NamespaceKind as IdKind>::KIND_CODE,
];

// (S3.6 slice 1a, nv-stx's Q1 ruling) and under `tenant-create-mint`, for the tenant-create funnel's draw alone
#[cfg(any(feature = "bootstrap-mint", feature = "tenant-create-mint"))]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::TenantKind {}
#[cfg(any(feature = "bootstrap-mint", feature = "tenant-create-mint"))]
impl IssuedBy<Storage> for nv_stx_types::id::TenantKind {}
// (S3.6 slice 1b, nv-stx's Q1 YES) and under `tenant-create-mint`, for the funnel's namespace-create draw alone
#[cfg(any(feature = "bootstrap-mint", feature = "tenant-create-mint"))]
impl sealed::IssuedBy<Storage> for nv_stx_types::id::NamespaceKind {}
#[cfg(any(feature = "bootstrap-mint", feature = "tenant-create-mint"))]
impl IssuedBy<Storage> for nv_stx_types::id::NamespaceKind {}

/// A fresh ID of kind `K`, drawn from `entropy` for issuer `I`, which must be allowed to issue `K`.
///
/// # Errors
/// The entropy source's error, unchanged; `InvalidId` if the source returned only zeros (SEAM-02 INV-DM-24).
pub fn mint<I: Issuer, K: IssuedBy<I>>(
    entropy: &mut impl IdEntropy,
) -> Result<TypedId<K>, DomainError> {
    // SEAM-02 INV-DM-24: 16 bytes from the caller's CSPRNG, never derived and never all-zero
    TypedId::generate(entropy)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// A deterministic source for tests only: a counter spread over the 16 bytes.
    struct Counter(u64);
    impl IdEntropy for Counter {
        fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
            self.0 += 1;
            out[..8].copy_from_slice(&self.0.to_be_bytes());
            out[8..].copy_from_slice(&(!self.0).to_be_bytes());
            Ok(())
        }
    }

    struct Zeros;
    impl IdEntropy for Zeros {
        fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
            *out = [0; 16];
            Ok(())
        }
    }

    struct Broken;
    impl IdEntropy for Broken {
        fn fill(&mut self, _: &mut [u8; 16]) -> Result<(), DomainError> {
            Err(DomainError::MalformedEncoding)
        }
    }

    /// The single-kind SEAM-02 §3.2 rows whose "Issued by" cell names the kernel, as (code, cell), parsed from the
    /// seam document (the oracle).
    fn seam_kernel_rows() -> Vec<(u16, String)> {
        let doc = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");
        let s32 = doc
            .split("\n### 3.2 ")
            .nth(1)
            .and_then(|s| s.split("\n### 3.3 ").next())
            .expect("SEAM-02 has a §3.2 section");
        let mut out = Vec::new();
        for line in s32.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            // | code | prefix | Rust type | identifies | issued by | semantics |
            // one kind per row: `0x` and four hex digits (range rows such as `0x0040-0x005F` name a block, not a kind)
            if cells.len() < 7 || cells[1].len() != 6 || !cells[1].starts_with("0x") {
                continue;
            }
            if cells[5].to_ascii_lowercase().contains("kernel") {
                let code = u16::from_str_radix(&cells[1][2..], 16).expect("hex code");
                out.push((code, cells[5].to_owned()));
            }
        }
        out
    }

    fn seam_kernel_issued() -> BTreeSet<u16> {
        seam_kernel_rows().into_iter().map(|(c, _)| c).collect()
    }

    /// The oracle: the sealed set equals the §3.2 kernel-issued rows exactly, in both directions.
    #[test]
    fn the_sealed_set_is_exactly_the_kernel_issued_rows_of_seam_02() {
        let doc = seam_kernel_issued();
        let code: BTreeSet<u16> = KERNEL_ISSUED.iter().copied().collect();
        assert_eq!(code.len(), KERNEL_ISSUED.len(), "a kind listed twice");
        assert!(
            doc.len() >= 20,
            "the §3.2 parse found only {} rows (harness)",
            doc.len()
        );
        assert_eq!(
            code, doc,
            "KERNEL_ISSUED vs SEAM-02 §3.2 \"Issued by\" names the kernel"
        );
        assert!(
            !code.contains(&0x0010),
            "NodeId's issuer is the agent, never the kernel minter"
        );
        // since SEAM-02 0.23, the lb kernel draws a ScopedCapabilityId when it authorizes before a Dispatch (SEAM-14 §3.15)
        assert!(
            code.contains(&0x00D6) && doc.contains(&0x00D6),
            "ScopedCapabilityId is kernel-issued in both the minter and SEAM-02 §3.2"
        );
        // since SEAM-02 0.28 the lb kernel draws a PUT's InternalGenerationId when it authorizes (SEAM-14 0.16 §3.15);
        // every other publication's is the storage kernel's: either way the issuer is the kernel minter
        assert!(
            code.contains(&0x0004) && doc.contains(&0x0004),
            "InternalGenerationId is kernel-issued in both the minter and SEAM-02 §3.2"
        );
        // since SEAM-02 0.36 (X10a) the storage kernel's audit admission draws each event's AuditEventId (SEAM-18 §3.7)
        assert!(
            code.contains(&0x00A3) && doc.contains(&0x00A3),
            "AuditEventId is kernel-issued in both the minter and SEAM-02 §3.2"
        );
    }

    /// CT-WS-65 oracle (SEAM-01 0.53, SEAM-02 0.29): each always-compiled issuer's set equals the kernel-issued
    /// single-kind §3.2 rows whose "Issued by" cell names its package or says "kernel-linked services". The document
    /// is read with `include_str!`, never the table it checks.
    #[test]
    fn each_issuer_set_is_exactly_its_seam_02_rows() {
        let rows = seam_kernel_rows();
        let doc = |pkg: &str| -> BTreeSet<u16> {
            rows.iter()
                .filter(|(_, cell)| cell.contains(pkg) || cell.contains("kernel-linked services"))
                .map(|(c, _)| *c)
                .collect()
        };
        let code: BTreeMap<&str, BTreeSet<u16>> = ISSUED_BY
            .iter()
            .map(|(p, k)| (*p, k.iter().copied().collect()))
            .collect();
        assert_eq!(code.len(), ISSUED_BY.len(), "an issuer listed twice");
        let want: BTreeSet<&str> = [Lb::PACKAGE, Agent::PACKAGE, Kms::PACKAGE].into();
        assert_eq!(
            code.keys().copied().collect::<BTreeSet<_>>(),
            want,
            "ISSUED_BY names exactly the always-compiled markers"
        );
        for (pkg, kinds) in &code {
            assert_eq!(
                kinds,
                &doc(pkg),
                "{pkg}: ISSUED_BY vs SEAM-02 §3.2 \"Issued by\""
            );
            // every issuer's kind is kernel-issued (the KernelIssued supertrait, checked by value too)
            assert!(kinds.iter().all(|k| KERNEL_ISSUED.contains(k)), "{pkg}");
        }
        // guard against a vacuous parse: the lb set is non-empty and holds the scoped capability
        let lb = code.get("nv-stx-lb").expect("the lb row");
        assert!(lb.contains(&0x00D6) && lb.contains(&0x0016), "{lb:?}");
        assert!(!code["nv-stx-agent"].contains(&0x00D6));
        assert!(!code["nv-stx-kms"].contains(&0x00D6));
        // X7 (SEAM-02 0.28): a PUT's generation is the lb's when it authorizes; never the agent's or the kms's
        assert!(lb.contains(&0x0004), "{lb:?}");
        assert!(!code["nv-stx-agent"].contains(&0x0004));
        assert!(!code["nv-stx-kms"].contains(&0x0004));
        // X10a (SEAM-02 0.36): an AuditEventId is the storage kernel's; the lb, the agent's kernel and the kms draw none
        // (the agent's J1 writer mints its own through `[mint.kinds]`, not through this minter)
        for pkg in ["nv-stx-lb", "nv-stx-agent", "nv-stx-kms"] {
            assert!(!code[pkg].contains(&0x00A3), "{pkg}");
        }
    }

    /// CT-WS-65 PRESERVE (SEAM-01 0.53; no cfg: it runs in the lb's own feature set `keys,buffers`): the lb kernel
    /// draws a `ScopedCapabilityId`, a `RequestId` and (SEAM-02 0.28, X7) a PUT's `InternalGenerationId`, non-zero,
    /// with their text prefixes, and two draws differ.
    #[test]
    fn the_lb_kernel_draws_a_scoped_capability_id_and_a_request_id() {
        let mut e = Counter(0);
        let a = mint::<Lb, ScopedCapabilityKind>(&mut e).unwrap();
        let b = mint::<Lb, ScopedCapabilityKind>(&mut e).unwrap();
        assert_ne!(a.as_bytes(), &[0u8; 16]);
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert!(a.to_text().starts_with("sk_"), "{}", a.to_text());
        let r = mint::<Lb, RequestKind>(&mut e).unwrap();
        assert_ne!(r.as_bytes(), &[0u8; 16]);
        assert!(r.to_text().starts_with("rq_"), "{}", r.to_text());
        // X7 (SEAM-02 0.28): a PUT's InternalGenerationId, drawn when the lb kernel authorizes the PUT
        let g = mint::<Lb, InternalGenerationKind>(&mut e).unwrap();
        let g2 = mint::<Lb, InternalGenerationKind>(&mut e).unwrap();
        assert_ne!(g.as_bytes(), &[0u8; 16]);
        assert_ne!(g.as_bytes(), g2.as_bytes());
        assert!(g.to_text().starts_with("gn_"), "{}", g.to_text());
        // the agent and kms kernels draw their RequestId the same way
        assert!(mint::<Agent, RequestKind>(&mut e).is_ok());
        assert!(mint::<Kms, RequestKind>(&mut e).is_ok());
        // DENY: the broken and zero sources fail for the lb too
        assert_eq!(
            mint::<Lb, ScopedCapabilityKind>(&mut Broken).unwrap_err(),
            DomainError::MalformedEncoding
        );
        assert_eq!(
            mint::<Lb, RequestKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
    }

    /// S4.20 P1b-3b2 (pilot): the agent kernel draws the GapRecordIds it lends to a tick, non-zero, `bg`, distinct;
    /// its pilot list is exactly 0x009B, outside its §3.2 row and outside the kernel-issued set.
    #[test]
    fn the_agent_kernel_draws_lent_gap_record_ids() {
        let mut e = Counter(0);
        let a = mint::<Agent, nv_stx_types::id::GapRecordKind>(&mut e).unwrap();
        let b = mint::<Agent, nv_stx_types::id::GapRecordKind>(&mut e).unwrap();
        assert_ne!(a.as_bytes(), &[0u8; 16]);
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert!(a.to_text().starts_with("bg_"), "{}", a.to_text());
        // (S4.20 P2-5) and the UsageCorrectionIds: `uc`, distinct
        let c = mint::<Agent, nv_stx_types::id::UsageCorrectionKind>(&mut e).unwrap();
        let d = mint::<Agent, nv_stx_types::id::UsageCorrectionKind>(&mut e).unwrap();
        assert_ne!(c.as_bytes(), d.as_bytes());
        assert!(c.to_text().starts_with("uc_"), "{}", c.to_text());
        // (S4.20 P3 prerequisite) and the InvoiceIds: `ix`, distinct
        let e1 = mint::<Agent, nv_stx_types::id::InvoiceKind>(&mut e).unwrap();
        let e2 = mint::<Agent, nv_stx_types::id::InvoiceKind>(&mut e).unwrap();
        assert_ne!(e1.as_bytes(), e2.as_bytes());
        assert!(e1.to_text().starts_with("ix_"), "{}", e1.to_text());
        assert_eq!(
            mint::<Agent, nv_stx_types::id::InvoiceKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
        // (S4.20 P4a) and the CreditNoteIds (`cd`) and PaymentRecordIds (`py`), distinct
        let c1 = mint::<Agent, nv_stx_types::id::CreditNoteKind>(&mut e).unwrap();
        let c2 = mint::<Agent, nv_stx_types::id::CreditNoteKind>(&mut e).unwrap();
        assert_ne!(c1.as_bytes(), c2.as_bytes());
        assert!(c1.to_text().starts_with("cd_"), "{}", c1.to_text());
        let p1 = mint::<Agent, nv_stx_types::id::PaymentRecordKind>(&mut e).unwrap();
        assert!(p1.to_text().starts_with("py_"), "{}", p1.to_text());
        assert_eq!(
            mint::<Agent, nv_stx_types::id::PaymentRecordKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
        // (S4.20 P4b2) and the AdjustmentIds (`aj`) and ReconciliationIds (`rn`)
        let a1 = mint::<Agent, nv_stx_types::id::AdjustmentKind>(&mut e).unwrap();
        assert!(a1.to_text().starts_with("aj_"), "{}", a1.to_text());
        let r1 = mint::<Agent, nv_stx_types::id::ReconciliationKind>(&mut e).unwrap();
        assert!(r1.to_text().starts_with("rn_"), "{}", r1.to_text());
        assert_eq!(
            mint::<Agent, nv_stx_types::id::ReconciliationKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
        assert_eq!(
            AGENT_PILOT_ISSUED,
            &[0x009B, 0x009C, 0x0095, 0x0097, 0x0098, 0x0096, 0x009A]
        );
        let agent = ISSUED_BY
            .iter()
            .find(|(p, _)| *p == "nv-stx-agent")
            .unwrap();
        for k in [0x009B, 0x009C, 0x0095, 0x0097, 0x0098, 0x0096, 0x009A] {
            assert!(!KERNEL_ISSUED.contains(&k));
            assert!(!agent.1.contains(&k));
        }
        assert_eq!(
            mint::<Agent, nv_stx_types::id::GapRecordKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
        assert_eq!(
            mint::<Agent, nv_stx_types::id::UsageCorrectionKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
    }

    /// PRESERVE (SEAM-02 0.23): a scoped-capability ID mints, non-zero, with the `sk` text prefix.
    #[cfg(feature = "object")]
    #[test]
    fn a_scoped_capability_id_mints() {
        let mut e = Counter(0);
        let id = mint::<Storage, ScopedCapabilityKind>(&mut e).unwrap();
        assert_ne!(id.as_bytes(), &[0u8; 16]);
        assert!(id.to_text().starts_with("sk_"), "{}", id.to_text());
    }

    /// PRESERVE: a kernel-issued kind mints a non-zero ID, and two draws differ.
    #[cfg(feature = "object")]
    #[test]
    fn a_kernel_issued_kind_mints_distinct_nonzero_ids() {
        let mut e = Counter(0);
        let a = mint::<Storage, InternalGenerationKind>(&mut e).unwrap();
        let b = mint::<Storage, InternalGenerationKind>(&mut e).unwrap();
        assert_ne!(a.as_bytes(), &[0u8; 16]);
        assert_ne!(a.as_bytes(), b.as_bytes());
        let s = mint::<Storage, SegmentKind>(&mut e).unwrap();
        assert!(s.to_text().starts_with("sg_"), "{}", s.to_text());
        let c = mint::<Storage, CommitKind>(&mut e).unwrap();
        assert!(c.to_text().starts_with("cm_"), "{}", c.to_text());
        // the storage kernel's audit admission draws each event's AuditEventId (SEAM-02 0.36)
        let a = mint::<Storage, AuditEventKind>(&mut e).unwrap();
        assert!(a.to_text().starts_with("au_"), "{}", a.to_text());
    }

    /// The storage marker admits every kernel-issued kind (SEAM-01 0.53): its set is `KERNEL_ISSUED`.
    #[cfg(feature = "object")]
    #[test]
    fn the_storage_marker_admits_every_kernel_issued_kind() {
        fn admits<K: IssuedBy<Storage>>() -> u16 {
            K::KIND_CODE
        }
        let got: BTreeSet<u16> = [
            admits::<BucketKind>(),
            admits::<InternalGenerationKind>(),
            admits::<UploadKind>(),
            admits::<CommitKind>(),
            admits::<ManifestKind>(),
            admits::<RecordKind>(),
            admits::<SegmentKind>(),
            admits::<AllocationKind>(),
            admits::<SecurityDomainKind>(),
            admits::<NamespaceProfileKind>(),
            admits::<BucketEncryptionProfileKind>(),
            admits::<RequestKind>(),
            admits::<StagingLeaseKind>(),
            admits::<MvccLeaseKind>(),
            admits::<OutboxEventKind>(),
            admits::<LockSessionKind>(),
            admits::<ProtectionReceiptKind>(),
            admits::<PinKind>(),
            admits::<ProposalKind>(),
            admits::<MetadataDeploymentKind>(),
            admits::<AuditEventKind>(),
            admits::<ScopedCapabilityKind>(),
        ]
        .into();
        assert_eq!(got, KERNEL_ISSUED.iter().copied().collect());
        assert_eq!(Storage::PACKAGE, "nv-stx-storage");
        // (S1.14 task 3, WP-D2-04 task 2, WP-D2-05 task 2, SEAM-21 slice 2, WP-D2-03 task 1, S4.12 slice 1 and S4.7,
        // pilot, S3.5 slice 3b-ii; S2.7 task 3), S4.18 B4, S4.18 T2-1b, S4.19 T3, S4.21 5b-2 and S4.18 T4-1b: exactly the
        // twenty pilot kinds beyond them
        let pilot: BTreeSet<u16> = [
            admits::<nv_stx_types::id::PrincipalKind>(),
            admits::<nv_stx_types::id::CredentialKind>(),
            admits::<nv_stx_types::id::JobKind>(),
            admits::<nv_stx_types::id::DestinationGrantKind>(),
            admits::<nv_stx_types::id::ReservationKind>(),
            admits::<nv_stx_types::id::GrantKind>(),
            admits::<nv_stx_types::id::ReceiptKind>(),
            admits::<nv_stx_types::id::EcGroupKind>(),
            admits::<nv_stx_types::id::DescriptorKind>(),
            admits::<nv_stx_types::id::DerivedArtifactKind>(),
            admits::<nv_stx_types::id::BackupPolicyKind>(),
            admits::<nv_stx_types::id::RepositoryKind>(),
            admits::<nv_stx_types::id::EgressGrantKind>(),
            admits::<nv_stx_types::id::BindingKind>(),
            admits::<nv_stx_types::id::InstallationKind>(),
            admits::<nv_stx_types::id::ProducerKind>(),
            admits::<nv_stx_types::id::ShardKind>(),
            admits::<nv_stx_types::id::CheckpointKind>(),
            admits::<nv_stx_types::id::BackupAttemptKind>(),
            admits::<nv_stx_types::id::RestoreKind>(),
            admits::<nv_stx_types::id::ExportKind>(),
            admits::<nv_stx_types::id::ImportKind>(),
        ]
        .into();
        assert_eq!(pilot, STORAGE_PILOT_ISSUED.iter().copied().collect());
        assert_eq!(
            pilot,
            [
                0x000F, 0x0018, 0x0045, 0x00B0, 0x00B1, 0x00D8, 0x0046, 0x000B, 0x00D7, 0x0047,
                0x0080, 0x0081, 0x0049, 0x0043, 0x0042, 0x00A0, 0x00A2, 0x0082, 0x0086, 0x0083,
                0x0084, 0x0085,
            ]
            .into()
        );
    }

    /// (S1.14 task 3, pilot) The storage pilot kinds are outside the kernel-issued set on both sides: not in
    /// `KERNEL_ISSUED`, and not (yet) kernel-issued in SEAM-02 §3.2. When nv-stx's docs PR makes the §3.2 cells name the
    /// kernel, this fails and the kinds move into `kernel_issued!` (and this list is removed).
    #[test]
    fn storage_pilot_kinds_are_not_yet_kernel_issued_in_seam_02() {
        let doc = seam_kernel_issued();
        for c in STORAGE_PILOT_ISSUED {
            assert!(!KERNEL_ISSUED.contains(c), "0x{c:04X} is in KERNEL_ISSUED");
            assert!(
                !doc.contains(c),
                "0x{c:04X} is kernel-issued in SEAM-02 §3.2 now: move it into kernel_issued!"
            );
        }
        // the always-compiled issuers never gain a pilot kind
        for (pkg, kinds) in ISSUED_BY {
            for c in STORAGE_PILOT_ISSUED {
                assert!(!kinds.contains(c), "{pkg} admits pilot kind 0x{c:04X}");
            }
        }
        // (P9 9b-2) nor the bootstrap pair, which is no kernel-issued kind either
        assert_eq!(STORAGE_BOOTSTRAP_ISSUED, &[0x0001, 0x0002]);
        for c in STORAGE_BOOTSTRAP_ISSUED {
            assert!(!KERNEL_ISSUED.contains(c) && !doc.contains(c), "0x{c:04X}");
            for (pkg, kinds) in ISSUED_BY {
                assert!(!kinds.contains(c), "{pkg} admits bootstrap kind 0x{c:04X}");
            }
        }
    }

    /// ALLOW (S1.14 task 3, pilot; XO ruling of 7 November 2026): the storage marker mints the pilot pair, a
    /// `PrincipalId` and a `CredentialId`, non-zero, with their `pr`/`cr` prefixes, and two draws differ; a zero
    /// source still ends in `InvalidId`. The DENY half (any other non-kernel kind) is the `compile_fail` examples on
    /// [`Storage`].
    #[cfg(feature = "object")]
    #[test]
    fn the_storage_marker_mints_exactly_the_pilot_pair() {
        use nv_stx_types::id::{CredentialKind, PrincipalKind};
        let mut e = Counter(0);
        let p = mint::<Storage, PrincipalKind>(&mut e).unwrap();
        let p2 = mint::<Storage, PrincipalKind>(&mut e).unwrap();
        assert_ne!(p.as_bytes(), &[0u8; 16]);
        assert_ne!(p.as_bytes(), p2.as_bytes());
        assert!(p.to_text().starts_with("pr_"), "{}", p.to_text());
        let c = mint::<Storage, CredentialKind>(&mut e).unwrap();
        assert_ne!(c.as_bytes(), &[0u8; 16]);
        assert!(c.to_text().starts_with("cr_"), "{}", c.to_text());
        let j = mint::<Storage, nv_stx_types::id::JobKind>(&mut e).unwrap();
        assert!(j.to_text().starts_with("jb_"), "{}", j.to_text());
        // WP-D2-05 task 2 PR-2: a CreateDestinationGrant's grant ID
        let g = mint::<Storage, nv_stx_types::id::DestinationGrantKind>(&mut e).unwrap();
        assert_ne!(g.as_bytes(), &[0u8; 16]);
        assert!(g.to_text().starts_with("gt_"), "{}", g.to_text());
        // SEAM-02 INV-DM-32: a PUT's W1 quota reservation ID (SEAM-21 slice 2, pilot)
        let q = mint::<Storage, nv_stx_types::id::ReservationKind>(&mut e).unwrap();
        assert_ne!(q.as_bytes(), &[0u8; 16]);
        assert!(q.to_text().starts_with("qr_"), "{}", q.to_text());
        let r = mint::<Storage, nv_stx_types::id::ReceiptKind>(&mut e).unwrap();
        assert!(r.to_text().starts_with("rp_"), "{}", r.to_text());
        // S4.12 slice 1: an erasure-coded stripe's EcGroupId
        let ec = mint::<Storage, nv_stx_types::id::EcGroupKind>(&mut e).unwrap();
        assert!(ec.to_text().starts_with("ec_"), "{}", ec.to_text());
        assert_eq!(
            mint::<Storage, PrincipalKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
        // S4.7 (WP-D3-07): a created folder's SecurityDescriptor ID
        let sx = mint::<Storage, nv_stx_types::id::DescriptorKind>(&mut e).unwrap();
        assert_ne!(sx.as_bytes(), &[0u8; 16]);
        assert!(sx.to_text().starts_with("sx_"), "{}", sx.to_text());
        // S3.5 slice 3b-ii: a derived output's DerivedArtifactId (the 0x17 lineage row's key)
        let da = mint::<Storage, nv_stx_types::id::DerivedArtifactKind>(&mut e).unwrap();
        assert_ne!(da.as_bytes(), &[0u8; 16]);
        assert!(da.to_text().starts_with("da_"), "{}", da.to_text());
        // S4.18 B4: a backup-policy create's policy, repository and E-11 egress grant
        let bp = mint::<Storage, nv_stx_types::id::BackupPolicyKind>(&mut e).unwrap();
        assert!(bp.to_text().starts_with("bp_"), "{}", bp.to_text());
        let br = mint::<Storage, nv_stx_types::id::RepositoryKind>(&mut e).unwrap();
        assert!(br.to_text().starts_with("br_"), "{}", br.to_text());
        let xg = mint::<Storage, nv_stx_types::id::EgressGrantKind>(&mut e).unwrap();
        assert_ne!(xg.as_bytes(), &[0u8; 16]);
        assert!(xg.to_text().starts_with("xg_"), "{}", xg.to_text());
        // S2.7 task 3: a plugin-binding create's BindingId
        let bd = mint::<Storage, nv_stx_types::id::BindingKind>(&mut e).unwrap();
        assert_ne!(bd.as_bytes(), &[0u8; 16]);
        assert!(bd.to_text().starts_with("bd_"), "{}", bd.to_text());
        // S2.7 task 3: a tenant plugin-installation create's InstallationId (nv-stx amended ruling, 14 November 2026)
        let inst = mint::<Storage, nv_stx_types::id::InstallationKind>(&mut e).unwrap();
        assert_ne!(inst.as_bytes(), &[0u8; 16]);
        assert!(inst.to_text().starts_with("in_"), "{}", inst.to_text());
        // S4.21 5b-2: an lb's ProducerId and the cluster TelemetryAssignment record's ShardId, and two draws differ
        let tp = mint::<Storage, nv_stx_types::id::ProducerKind>(&mut e).unwrap();
        let tp2 = mint::<Storage, nv_stx_types::id::ProducerKind>(&mut e).unwrap();
        assert_ne!(tp.as_bytes(), &[0u8; 16]);
        assert_ne!(tp.as_bytes(), tp2.as_bytes());
        assert!(tp.to_text().starts_with("tp_"), "{}", tp.to_text());
        let hd = mint::<Storage, nv_stx_types::id::ShardKind>(&mut e).unwrap();
        assert_ne!(hd.as_bytes(), &[0u8; 16]);
        assert!(hd.to_text().starts_with("hd_"), "{}", hd.to_text());
        assert_eq!(
            mint::<Storage, nv_stx_types::id::ProducerKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
        // S4.18 T2-1b: a checkpoint ticket's ck and bt
        let ck = mint::<Storage, nv_stx_types::id::CheckpointKind>(&mut e).unwrap();
        assert!(ck.to_text().starts_with("ck_"), "{}", ck.to_text());
        let bt = mint::<Storage, nv_stx_types::id::BackupAttemptKind>(&mut e).unwrap();
        assert!(bt.to_text().starts_with("bt_"), "{}", bt.to_text());
        // S4.18 T4-1b: a restore's rd
        let rd = mint::<Storage, nv_stx_types::id::RestoreKind>(&mut e).unwrap();
        assert!(rd.to_text().starts_with("rd_"), "{}", rd.to_text());
        // S4.18 T5-1: an export's xp
        let xp = mint::<Storage, nv_stx_types::id::ExportKind>(&mut e).unwrap();
        assert!(xp.to_text().starts_with("xp_"), "{}", xp.to_text());
        // S4.18 T5-2: an import's im
        let im = mint::<Storage, nv_stx_types::id::ImportKind>(&mut e).unwrap();
        assert!(im.to_text().starts_with("im_"), "{}", im.to_text());
        assert_eq!(
            STORAGE_PILOT_ISSUED,
            &[
                0x000F, 0x0018, 0x0045, 0x00D8, 0x00B0, 0x00B1, 0x0046, 0x000B, 0x00D7, 0x0047,
                0x0080, 0x0081, 0x0049, 0x0043, 0x0042, 0x00A0, 0x00A2, 0x0082, 0x0086, 0x0083,
                0x0084, 0x0085,
            ]
        );
    }

    /// ALLOW (S4.19 T3, pilot): the storage marker mints a BudgetGrant's `GrantId`, kind 0x00B1, text `qg_...`,
    /// non-zero, and two draws differ (the grant's fence is a body field, never part of the ID).
    #[cfg(feature = "object")]
    #[test]
    fn the_storage_marker_mints_a_grant_id_of_kind_0x00b1() {
        use nv_stx_types::id::{GrantId, GrantKind};
        let mut e = Counter(0);
        let g: GrantId = mint::<Storage, GrantKind>(&mut e).unwrap();
        let g2: GrantId = mint::<Storage, GrantKind>(&mut e).unwrap();
        assert_eq!(<GrantKind as IdKind>::KIND_CODE, 0x00B1);
        assert_ne!(g.as_bytes(), &[0u8; 16]);
        assert_ne!(g.as_bytes(), g2.as_bytes());
        assert!(g.to_text().starts_with("qg_"), "{}", g.to_text());
        assert!(STORAGE_PILOT_ISSUED.contains(&0x00B1));
    }

    /// DENY (S4.19 T3): 0x00B1 is not kernel-issued and no always-compiled issuer (lb, agent, kms) admits it; the
    /// type-level half is the `compile_fail` example on [`Storage`] (`mint::<Lb, GrantKind>`).
    #[test]
    fn no_kernel_issued_path_or_other_issuer_mints_a_grant_id() {
        let code = <nv_stx_types::id::GrantKind as IdKind>::KIND_CODE;
        assert!(!KERNEL_ISSUED.contains(&code), "0x00B1 is in KERNEL_ISSUED");
        assert!(!seam_kernel_issued().contains(&code));
        for (pkg, kinds) in ISSUED_BY {
            assert!(!kinds.contains(&code), "{pkg} admits GrantId 0x00B1");
        }
    }

    /// DENY: the entropy's error comes back unchanged; a source of zeros ends in `InvalidId`, never an all-zero ID.
    #[cfg(feature = "object")]
    #[test]
    fn a_broken_or_zero_source_is_an_error_never_an_id() {
        assert_eq!(
            mint::<Storage, RecordKind>(&mut Broken).unwrap_err(),
            DomainError::MalformedEncoding
        );
        assert_eq!(
            mint::<Storage, RecordKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
    }
}
