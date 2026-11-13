//! Request classes (SEAM-25 §3.7, §3.27): the `requests.*` meter each SEAM-07 `S3OperationId` code counts under
//! (`schemas/records/bil/request-classes.v1.toml`, mirrored by [`REQUEST_CLASSES_V1`]). Keyed by the code, not the
//! enum, so this L1 crate needs no edge to nv-stx-s3; CT-BIL-05 (in nv-stx-lb, which sees both) checks that every
//! operation has exactly one class.

use crate::meter::MeterOrdinal;

/// `requests.read`.
pub const READ: MeterOrdinal = MeterOrdinal(0x0010);
/// `requests.write`.
pub const WRITE: MeterOrdinal = MeterOrdinal(0x0011);
/// `requests.list`.
pub const LIST: MeterOrdinal = MeterOrdinal(0x0012);
/// `requests.delete` (`DeleteObjects` is one request per call, not per key).
pub const DELETE: MeterOrdinal = MeterOrdinal(0x0013);
/// `requests.other`.
pub const OTHER: MeterOrdinal = MeterOrdinal(0x0014);

/// `(S3OperationId code, class meter)`, in code order; append-only.
///
/// The bucket-policy operations 8, 9 and 13 (`PutBucketPolicy`, `GetBucketPolicy`, `DeleteBucketPolicy`, added to
/// SEAM-07 by WP-D0-17) are `requests.other`, like the other bucket-configuration operations; SEAM-25 §3.7's table
/// lists the earlier 37 and gains them in the daily docs PR.
pub const REQUEST_CLASSES_V1: &[(u16, MeterOrdinal)] = &[
    (1, LIST),
    (2, OTHER),
    (3, OTHER),
    (4, OTHER),
    (5, OTHER),
    (6, OTHER),
    (7, OTHER),
    (8, OTHER),
    (9, OTHER),
    (10, LIST),
    (11, LIST),
    (12, LIST),
    (13, OTHER),
    (20, WRITE),
    (21, READ),
    (22, READ),
    (23, DELETE),
    (24, DELETE),
    (25, WRITE),
    (26, READ),
    (27, WRITE),
    (28, WRITE),
    (30, WRITE),
    (31, WRITE),
    (32, WRITE),
    (33, WRITE),
    (34, DELETE),
    (35, LIST),
    (36, LIST),
    (40, OTHER),
    (41, OTHER),
    (42, WRITE),
    (43, READ),
    (44, WRITE),
    (45, READ),
    (50, OTHER),
    (51, OTHER),
    (52, OTHER),
    (53, OTHER),
    (54, OTHER),
    // SEAM-25 INV-BIL-24: CreateTenantPrincipal (S1.14 task 3, pilot) is an admin request, `requests.other` like
    // CreateBucket; the SEAM-25 §3.7 row is owed in nv-stx's docs PR
    (55, OTHER),
    // SEAM-25 INV-BIL-24: CreateDestinationGrant and RevokeDestinationGrant (WP-D2-05 task 2 PR-2, pilot) are admin
    // requests, `requests.other` like CreateTenantPrincipal; their SEAM-25 §3.7 rows are owed in nv-stx's docs PR
    (56, OTHER),
    (57, OTHER),
    // SEAM-25 INV-BIL-24: the S4.6 writer-lock operations (pilot) WriterLockAcquire 58, WriterLockHeartbeat 59 and
    // WriterLockRelease 60 are lock-record requests, `requests.other`; the SEAM-25 §3.7 rows are owed in the docs PR
    (58, OTHER),
    (59, OTHER),
    (60, OTHER),
    // SEAM-25 INV-BIL-24: the S4.6 slice 3 lock operations WriterLockReconcile 61 and WriterLockBreak 62 (pilot) are
    // lock-record requests too, `requests.other`; the SEAM-25 §3.7 rows are owed in the docs PR
    (61, OTHER),
    (62, OTHER),
    // SEAM-25 INV-BIL-24: GetBucketLimits and PutBucketLimits (SEAM-21 slice 1, pilot) are admin requests,
    // `requests.other` like GetBucketPolicy and PutBucketPolicy; their SEAM-25 §3.7 rows are owed in nv-stx's docs PR
    (63, OTHER),
    (64, OTHER),
    // SEAM-25 INV-BIL-24: the S4.7 identity-mapping operations (pilot) PutIdentityMapping 65, GetIdentityMapping 66,
    // DeleteIdentityMapping 67 and ListIdentityMappings 68 are namespace admin requests, `requests.other` like
    // CreateTenantPrincipal; the SEAM-25 §3.7 rows are owed in the docs PR
    (65, OTHER),
    (66, OTHER),
    (67, OTHER),
    (68, OTHER),
    // SEAM-25 INV-BIL-24: the S4.7 folder-security operations (WP-D3-07) PutFolderSecurity 69, GetFolderSecurity 70
    // and DeleteFolderSecurity 71 are namespace admin requests, `requests.other` like the identity mappings; the
    // the SEAM-25 §3.7 rows are owed in the docs PR
    (69, OTHER),
    (70, OTHER),
    (71, OTHER),
];

/// The class meter of the operation with SEAM-07 code `code`; `None` for a code with no class, which is a CT-BIL-05
/// failure for any code SEAM-07 assigns (never a default class).
#[must_use]
pub fn class_of(code: u16) -> Option<MeterOrdinal> {
    REQUEST_CLASSES_V1
        .binary_search_by_key(&code, |&(c, _)| c)
        .ok()
        .and_then(|i| REQUEST_CLASSES_V1.get(i))
        .map(|&(_, m)| m)
}
