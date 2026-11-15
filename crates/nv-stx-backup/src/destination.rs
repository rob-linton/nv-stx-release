//! Backup destinations (SEAM-24 §3.9.1) and the pinned nv-stx reference profile (CPD §3 L121: "Use another nv-stx
//! cluster as the initial reference target; pin the precise transfer, authentication, retention and repository profile
//! during M0").
//!
//! The reference profile, `nvstx-reference-v1` ([`DestinationProfile::nvstx_reference_v1`]):
//! - **transfer**: S3 over HTTPS to the destination cluster's namespace endpoint, reached only through the E-11
//!   `EgressGrant` the profile names (SEAM-24 §3.6 L193, §3.9.2); path-style addressing, because nv-stx answers
//!   virtual-hosted requests 501 until SEAM-07 §3.5's interim ends; single PUT up to [`MULTIPART_THRESHOLD`], multipart
//!   above it in [`PART_SIZE`] parts;
//! - **authentication**: SigV4 with an S3 credential scoped at the destination to this repository's prefix, held as a
//!   namespace `SecretRef` and injected by the broker (SEAM-16 §3.24 `Injected`; SEAM-24 §3.9.2);
//! - **retention**: the destination bucket has Object Lock enabled (Compliance by default; Governance allowed), objects
//!   are created with `If-None-Match: *` and carry `x-amz-checksum-sha256` (INV-BAK-22);
//! - **repository**: `<bucket>/<prefix>/nvstx-bak/v1/<repository_id>/` ([`repository_root`], §3.10.1);
//! - **durability**: `DestinationCommitted`, the destination's S3 success, which nv-stx returns only after `Committed`
//!   (§3.9.1, §3.9.3).
//!
//! fsp01 has one card, so the pin is a paper decision until DEV-4 hardware (SEAM-24 §9 M0 row). The SEAM-13 trust
//! reference, the credential `SecretRef` and the qualification reference of §3.9.1's struct arrive with their owners'
//! types.

use nv_stx_types::id::{EgressGrantId, RepositoryId};
use nv_stx_types::name::BucketName;

/// Multipart threshold of the reference profile: 64 MiB (§3.9.1 default).
pub const MULTIPART_THRESHOLD: u64 = 64 * 1024 * 1024;
/// Part size of the reference profile: 16 MiB (§3.9.1 default).
pub const PART_SIZE: u64 = 16 * 1024 * 1024;
/// SEAM-07 §3.15: a non-final part is 5 MiB..=5 GiB, at most 10,000 parts; §3.24 single PUT ≤ 5 GiB (OD-S3-01).
pub const S3_PART_MIN: u64 = 5 * 1024 * 1024;
/// See [`S3_PART_MIN`].
pub const S3_PART_MAX: u64 = 5 * 1024 * 1024 * 1024;
/// See [`S3_PART_MIN`].
pub const S3_MAX_PARTS: u64 = 10_000;
/// See [`S3_PART_MIN`].
pub const S3_SINGLE_PUT_MAX: u64 = 5 * 1024 * 1024 * 1024;
/// Longest repository prefix accepted (the key budget under SEAM-07's 1,024-byte key limit).
pub const PREFIX_MAX: usize = 512;

/// A destination kind (§3.9.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationKind {
    /// Another nv-stx cluster, admitted by the operator; the reference target.
    NvStxCluster,
    /// A third-party S3 service with a qualification record for its exact endpoint and service profile.
    QualifiedS3 {
        /// The qualification record (SEAM-17 `S/qualification-manifests`).
        qualification_id: [u8; 16],
    },
    /// Development mode only; the same failure domain, never reported as independent.
    DevelopmentLoopback,
}

/// Bucket addressing at the destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addressing {
    /// `https://<bucket>.<host>/<key>`.
    VirtualHost,
    /// `https://<host>/<bucket>/<key>`.
    Path,
}

/// The destination bucket's Object Lock mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectLockMode {
    /// Retention no principal can shorten.
    Compliance,
    /// Retention a principal with the bypass permission can shorten.
    Governance,
}

/// The per-object checksum sent and verified; SHA-256 is required in v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChecksumAlg {
    /// `x-amz-checksum-sha256`.
    Sha256,
}

/// The durability class a destination receipt may carry (§3.9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurabilityClass {
    /// nv-stx destinations: the destination's S3 success after its `Committed`.
    DestinationCommitted,
    /// A qualified S3 service, as its qualification record states.
    QualifiedS3Durable {
        /// Must equal the kind's qualification.
        qualification_id: [u8; 16],
    },
}

/// A backup destination profile (§3.9.1; trust, credential and qualification references pending their owners' types).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestinationProfile {
    /// What the destination is.
    pub kind: DestinationKind,
    /// The SEAM-12 §3.5 E-11 grant; its `destination` is the repository endpoint (never an `EndpointRef`).
    pub egress_grant: EgressGrantId,
    /// Bucket addressing.
    pub addressing: Addressing,
    /// Destination bucket (SEAM-02 §3.3 `BucketName`, so valid by construction).
    pub bucket: BucketName,
    /// Prefix under the bucket; empty, or `/`-separated segments without `.`/`..` and without the repository segments
    /// [`RESERVED_SEGMENTS`].
    pub prefix: String,
    /// The destination bucket's Object Lock mode.
    pub object_lock: ObjectLockMode,
    /// Objects are created with `If-None-Match: *`.
    pub conditional_create: bool,
    /// Per-object checksum.
    pub checksum: ChecksumAlg,
    /// Objects above this many bytes are uploaded in parts.
    pub multipart_threshold: u64,
    /// Part size in bytes.
    pub part_size: u64,
    /// Largest object this profile writes.
    pub max_object: u64,
    /// The receipts' durability class.
    pub durability: DurabilityClass,
}

/// Why a profile is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationError {
    /// A `DevelopmentLoopback` outside development mode, or a `QualifiedS3` whose durability names another
    /// qualification: `BAK_DESTINATION_NOT_QUALIFIED` (§6).
    NotQualified,
    /// The named field breaks a §3.9.1 rule or the reference pin: a field-level `validation_failed` on the management
    /// route (`MGT_FIELD_INVALID`, SEAM-17).
    Field(&'static str),
}

impl DestinationError {
    /// The code a management route raises for this refusal.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotQualified => "BAK_DESTINATION_NOT_QUALIFIED",
            Self::Field(_) => "MGT_FIELD_INVALID",
        }
    }
}

impl DestinationProfile {
    /// The pinned `nvstx-reference-v1` profile (module docs) for `bucket`/`prefix` behind `egress_grant`.
    pub fn nvstx_reference_v1(
        egress_grant: EgressGrantId,
        bucket: BucketName,
        prefix: &str,
    ) -> Self {
        Self {
            kind: DestinationKind::NvStxCluster,
            egress_grant,
            addressing: Addressing::Path,
            bucket,
            prefix: prefix.to_owned(),
            object_lock: ObjectLockMode::Compliance,
            conditional_create: true,
            checksum: ChecksumAlg::Sha256,
            multipart_threshold: MULTIPART_THRESHOLD,
            part_size: PART_SIZE,
            max_object: PART_SIZE * S3_MAX_PARTS,
            durability: DurabilityClass::DestinationCommitted,
        }
    }

    /// (S4.18 B4) The reference profile's transfer, retention and repository rules on the card's own S3 endpoint
    /// (§3.9.1 `DevelopmentLoopback`: development mode only, the same failure domain, never reported independent).
    pub fn development_loopback_v1(
        egress_grant: EgressGrantId,
        bucket: BucketName,
        prefix: &str,
    ) -> Self {
        Self {
            kind: DestinationKind::DevelopmentLoopback,
            ..Self::nvstx_reference_v1(egress_grant, bucket, prefix)
        }
    }

    /// Check the profile before a policy uses it (the backup-policy create route's destination-profile validation,
    /// SEAM-24 §3.18). `development` is the card's local development mode (SEAM-19), never a request field.
    ///
    /// # Errors
    /// The first rule broken, in field order.
    pub fn check(&self, development: bool) -> Result<(), DestinationError> {
        // Per SEAM-24 §3.9.1, the durability class follows the kind and a loopback is development-only
        match (self.kind, self.durability) {
            (DestinationKind::NvStxCluster, DurabilityClass::DestinationCommitted) => {}
            (DestinationKind::DevelopmentLoopback, DurabilityClass::DestinationCommitted) => {
                if !development {
                    return Err(DestinationError::NotQualified);
                }
            }
            (
                DestinationKind::QualifiedS3 {
                    qualification_id: k,
                },
                DurabilityClass::QualifiedS3Durable {
                    qualification_id: d,
                },
            ) => {
                if k != d {
                    return Err(DestinationError::NotQualified);
                }
            }
            _ => return Err(DestinationError::Field("durability")),
        }
        let nvstx = matches!(
            self.kind,
            DestinationKind::NvStxCluster | DestinationKind::DevelopmentLoopback
        );
        // nv-stx answers virtual-hosted requests 501 (SEAM-07 §3.5 interim)
        if nvstx && self.addressing != Addressing::Path {
            return Err(DestinationError::Field("addressing"));
        }
        if !prefix_ok(&self.prefix) {
            return Err(DestinationError::Field("prefix"));
        }
        // SEAM-24 INV-BAK-22: write-once objects; nv-stx serves `If-None-Match: *` on PUT and Complete (SEAM-07 §3.11)
        if nvstx && !self.conditional_create {
            return Err(DestinationError::Field("conditional_create"));
        }
        if !(S3_PART_MIN..=S3_PART_MAX).contains(&self.part_size) {
            return Err(DestinationError::Field("part_size"));
        }
        if self.multipart_threshold < self.part_size || self.multipart_threshold > S3_SINGLE_PUT_MAX
        {
            return Err(DestinationError::Field("multipart_threshold"));
        }
        let reachable = self.part_size.saturating_mul(S3_MAX_PARTS);
        if self.max_object == 0 || self.max_object > reachable {
            return Err(DestinationError::Field("max_object"));
        }
        Ok(())
    }
}

/// Path segments a prefix may not contain: the repository (§3.10.1) and export roots. With them one policy's prefix
/// could place its repository root inside another repository's root, under that root's `ConnectorEgressPolicy`
/// `path_prefix` (XO ruling on #1006, 7 November 2026).
pub const RESERVED_SEGMENTS: [&str; 2] = ["nvstx-bak", "nvstx-exp"];

/// Empty, or `/`-separated non-empty segments of `[A-Za-z0-9._-]`, none `.`, `..` or a [`RESERVED_SEGMENTS`] entry, at
/// most [`PREFIX_MAX`] bytes.
fn prefix_ok(p: &str) -> bool {
    p.is_empty()
        || (p.len() <= PREFIX_MAX
            && p.split('/').all(|s| {
                !s.is_empty()
                    && s != "."
                    && s != ".."
                    // SEAM-24 INV-BAK-07: repository roots never nest, so no root lies under another's path prefix
                    && !RESERVED_SEGMENTS.contains(&s)
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            }))
}

/// The repository root key prefix `<prefix>/nvstx-bak/v1/<repository_id>/` inside the profile's bucket (§3.10.1);
/// one repository per policy and one namespace per repository (INV-BAK-07).
pub fn repository_root(profile: &DestinationProfile, repository: RepositoryId) -> String {
    if profile.prefix.is_empty() {
        format!("nvstx-bak/v1/{repository}/")
    } else {
        format!("{}/nvstx-bak/v1/{repository}/", profile.prefix)
    }
}
