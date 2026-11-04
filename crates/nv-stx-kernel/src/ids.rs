//! Kernel ID minting (SEAM-02 §3.2, 0.20; WP-D0-13 S2b-2 prep B2).
//!
//! The kernel holds the all-kinds `mint-ids` grant (SEAM-01 `layers.toml [mint]`), and every crate without one gets
//! its IDs from the kernel (OD-DM-17 (c), INV-DM-32). [`mint`] issues an ID of a kind whose SEAM-02 §3.2 "Issued by"
//! cell names the kernel, and only of such a kind: [`KernelIssued`] is sealed and implemented for exactly that list,
//! and a test parses the §3.2 table and requires equality. A kind with another issuer (`NodeId`, `PrincipalId`,
//! `ConsoleId`, `AdmissionId`, …) cannot be minted here: `mint` is bounded by `KernelIssued`, whose supertrait
//! `Sealed` lives in a private module, so no other crate can add an impl.
//!
//! The randomness is the caller's [`IdEntropy`]. In production it is the OS CSPRNG (`aws_lc_rs::rand::SystemRandom`),
//! implemented today in nv-stx-storage, so the kernel gains no crypto edge. A deterministic source exists only in
//! tests. An entropy error is returned, never replaced, and a source that keeps returning zeros ends in `InvalidId`
//! (SEAM-02 INV-DM-24, in `TypedId::generate`).
//!
//! The nv-stx-lb kernel also mints when it authorizes: the `ScopedCapabilityId` (SEAM-02 0.23) and, for a PUT, the
//! `InternalGenerationId` (SEAM-02 0.28; SEAM-14 0.15 INV-AUZ-64). It cannot yet: this module compiles only under
//! feature `object`, which nv-stx-lb does not enable, and the lb has no `IdEntropy`. The later SEAM-01 kernel-feature
//! split adds both.

use nv_stx_types::DomainError;
use nv_stx_types::id::{
    AllocationKind, BucketEncryptionProfileKind, BucketKind, CommitKind, IdEntropy, IdKind,
    InternalGenerationKind, LockSessionKind, ManifestKind, MetadataDeploymentKind, MvccLeaseKind,
    NamespaceProfileKind, OutboxEventKind, PinKind, ProposalKind, ProtectionReceiptKind,
    RecordKind, RequestKind, ScopedCapabilityKind, SecurityDomainKind, SegmentKind,
    StagingLeaseKind, TypedId, UploadKind,
};

mod sealed {
    /// Implemented only here, so no other crate can widen [`super::KernelIssued`].
    pub trait Sealed {}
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
    UploadKind,                  // 0x0005 storage kernel
    CommitKind,                  // 0x0006 storage kernel
    ManifestKind,                // 0x0007 storage kernel
    RecordKind,                  // 0x0008 CP-014 via kernel allocation
    SegmentKind,                 // 0x0009 CP-014, drawn through the storage kernel (0.20)
    AllocationKind,              // 0x000A kernel / CP-013
    SecurityDomainKind,          // 0x000C kernel at namespace or bucket creation
    NamespaceProfileKind,        // 0x000D kernel at namespace creation
    BucketEncryptionProfileKind, // 0x000E kernel at bucket creation
    RequestKind,                 // 0x0016 receiving service, kernel-linked
    StagingLeaseKind,            // 0x0020 storage kernel
    MvccLeaseKind,               // 0x0021 kernel, inserted by CP-019
    OutboxEventKind,             // 0x0022 kernel, inserted by CP-019
    LockSessionKind,             // 0x0023 nv-stx-storage kernel (LK)
    ProtectionReceiptKind,       // 0x0024 storage kernel
    PinKind,                     // 0x0025 storage kernel
    ProposalKind,                // 0x0026 storage kernel
    MetadataDeploymentKind,      // 0x002C kernel at metadata-deployment bootstrap
    ScopedCapabilityKind, // 0x00D6 lb kernel at authorization, storage kernel per PEER hop (SEAM-02 0.23)
);

/// A fresh ID of the kernel-issued kind `K`, drawn from `entropy`.
///
/// # Errors
/// The entropy source's error, unchanged; `InvalidId` if the source returned only zeros (SEAM-02 INV-DM-24).
pub fn mint<K: KernelIssued>(entropy: &mut impl IdEntropy) -> Result<TypedId<K>, DomainError> {
    // SEAM-02 INV-DM-24: 16 bytes from the caller's CSPRNG, never derived and never all-zero
    TypedId::generate(entropy)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::collections::BTreeSet;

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

    /// The SEAM-02 §3.2 rows whose "Issued by" cell names the kernel, parsed from the seam document (the oracle).
    fn seam_kernel_issued() -> BTreeSet<u16> {
        let doc = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");
        let s32 = doc
            .split("\n### 3.2 ")
            .nth(1)
            .and_then(|s| s.split("\n### 3.3 ").next())
            .expect("SEAM-02 has a §3.2 section");
        let mut out = BTreeSet::new();
        for line in s32.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            // | code | prefix | Rust type | identifies | issued by | semantics |
            // one kind per row: `0x` and four hex digits (range rows such as `0x0040-0x005F` name a block, not a kind)
            if cells.len() < 7 || cells[1].len() != 6 || !cells[1].starts_with("0x") {
                continue;
            }
            if cells[5].to_ascii_lowercase().contains("kernel") {
                out.insert(u16::from_str_radix(&cells[1][2..], 16).expect("hex code"));
            }
        }
        out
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
        // since SEAM-02 0.28 the lb kernel draws a PUT's InternalGenerationId when it authorizes (SEAM-14 0.15 §3.15);
        // every other publication's is the storage kernel's: either way the issuer is the kernel minter
        assert!(
            code.contains(&0x0004) && doc.contains(&0x0004),
            "InternalGenerationId is kernel-issued in both the minter and SEAM-02 §3.2"
        );
    }

    /// PRESERVE (SEAM-02 0.23): a scoped-capability ID mints, non-zero, with the `sk` text prefix.
    #[test]
    fn a_scoped_capability_id_mints() {
        let mut e = Counter(0);
        let id = mint::<ScopedCapabilityKind>(&mut e).unwrap();
        assert_ne!(id.as_bytes(), &[0u8; 16]);
        assert!(id.to_text().starts_with("sk_"), "{}", id.to_text());
    }

    /// PRESERVE: a kernel-issued kind mints a non-zero ID, and two draws differ.
    #[test]
    fn a_kernel_issued_kind_mints_distinct_nonzero_ids() {
        let mut e = Counter(0);
        let a = mint::<InternalGenerationKind>(&mut e).unwrap();
        let b = mint::<InternalGenerationKind>(&mut e).unwrap();
        assert_ne!(a.as_bytes(), &[0u8; 16]);
        assert_ne!(a.as_bytes(), b.as_bytes());
        let s = mint::<SegmentKind>(&mut e).unwrap();
        assert!(s.to_text().starts_with("sg_"), "{}", s.to_text());
        let c = mint::<CommitKind>(&mut e).unwrap();
        assert!(c.to_text().starts_with("cm_"), "{}", c.to_text());
    }

    /// DENY: the entropy's error comes back unchanged; a source of zeros ends in `InvalidId`, never an all-zero ID.
    #[test]
    fn a_broken_or_zero_source_is_an_error_never_an_id() {
        assert_eq!(
            mint::<RecordKind>(&mut Broken).unwrap_err(),
            DomainError::MalformedEncoding
        );
        assert_eq!(
            mint::<RecordKind>(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
    }
}
