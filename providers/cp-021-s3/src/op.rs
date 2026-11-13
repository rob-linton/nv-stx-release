//! DEV-0 operation classification, path-style (SEAM-07 §3.8; the §9 DEV-0 row, plus same-namespace CopyObject per
//! DEV-0 OQ-D0-14).
//!
//! Anything outside the subset is [`Classified::NotImplemented`], answered `501`. That covers another operation, any
//! query parameter the operation does not take, another method, and DEV-1 features such as versions and response
//! overrides. Nothing outside the manifest succeeds silently or becomes a no-op
//! (INV-S3-22).
//!
//! **The path is classified after its single decoding** ([`crate::http::pct::decode_once`], SEAM-07 §3.6.2). SigV4
//! decodes once and re-encodes with `/` kept, so `/b%2Fk` and `/b/k` verify under one signature. Splitting the raw path
//! would let a request signed as `PUT /b/k` (PutObject) classify as a bucket operation on `b%2Fk`. Classifying the
//! decoded path gives both encodings one answer. The bucket and key returned are slices of that decoded path.
//!
//! Query names are matched as received. That is safe because it fails closed: each operation that takes parameters
//! has an exact allow-list and every other operation takes none, so an encoded name such as `upload%49d` is
//! [`Classified::NotImplemented`], never another operation.
//!
//! Virtual-hosted-style addressing needs the endpoint binding (SEAM-07 §3.5) and comes with it (P5).

/// The DEV-0 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    ListBuckets,
    CreateBucket,
    DeleteBucket,
    HeadBucket,
    GetBucketLocation,
    /// (WP-D3-02) `GET /{b}?versioning` (SEAM-07 §3.8 row 6): the bucket's versioning state.
    GetBucketVersioning,
    /// (S4.6 slice 1) `PUT /{b}?versioning` (SEAM-07 §3.8 row 7): decided by the version-lifecycle provider.
    PutBucketVersioning,
    /// (S4.6 Object Lock slice 2) `PUT /{b}?object-lock` (SEAM-07 §3.8 row 40): the bucket's Object Lock
    /// configuration, from the `ObjectLockConfiguration` document in the body.
    PutObjectLockConfiguration,
    /// (S4.6 Object Lock slice 2) `GET /{b}?object-lock` (SEAM-07 §3.8 row 41).
    GetObjectLockConfiguration,
    PutBucketPolicy,
    GetBucketPolicy,
    DeleteBucketPolicy,
    ListObjectsV2,
    /// (WP-D3-02) `GET /{b}` with v1's parameters only (SEAM-07 §3.8 row 11).
    ListObjects,
    /// (WP-D3-02 task 7) `GET /{b}?versions` (SEAM-07 §3.8 row 12).
    ListObjectVersions,
    DeleteObjects,
    PutObject,
    CopyObject,
    GetObject,
    HeadObject,
    /// (S4.6, pilot) `GET /{bucket}/{key}?tagging`: the current version's tag set. A `versionId` with it is not served.
    GetObjectTagging,
    /// (S4.6 tagging slice 2) `PUT /{bucket}/{key}?tagging`: replace the current version's tag set from the `Tagging`
    /// document in the body. A `versionId` with it is not served.
    PutObjectTagging,
    /// (S4.6 tagging slice 2) `DELETE /{bucket}/{key}?tagging`: remove the current version's tag set.
    DeleteObjectTagging,
    /// (S4.6 Object Lock slice 1) `PUT /{bucket}/{key}?legal-hold[&versionId=]`: set the named or current version's
    /// legal hold from the `LegalHold` document in the body (`S3OperationId::PutObjectLegalHold`, 44).
    PutObjectLegalHold,
    /// (S4.6 Object Lock slice 1) `GET /{bucket}/{key}?legal-hold[&versionId=]`: that version's legal hold (45).
    GetObjectLegalHold,
    /// (S4.6 Object Lock slice 2) `PUT /{bucket}/{key}?retention[&versionId=]`: set or change the named or current
    /// version's retention from the `Retention` document in the body (`S3OperationId::PutObjectRetention`, 42).
    PutObjectRetention,
    /// (S4.6 Object Lock slice 2) `GET /{bucket}/{key}?retention[&versionId=]`: that version's retention (43).
    GetObjectRetention,
    DeleteObject,
    CreateMultipartUpload,
    UploadPart,
    /// (S4.6, pilot) `PUT /{bucket}/{key}?partNumber&uploadId` with `x-amz-copy-source`: a part copied from an object.
    UploadPartCopy,
    CompleteMultipartUpload,
    AbortMultipartUpload,
    ListMultipartUploads,
    ListParts,
    /// (S1.14 task 3, pilot) `POST /?x-nv-stx-principals`: the namespace owner creates a tenant principal with one
    /// S3 credential. An nv-stx extension of the S3 surface (`S3OperationId::CreateTenantPrincipal`, 55); its
    /// SEAM-07 §3.8 row is owed in lane nv-stx's docs PR.
    CreateTenantPrincipal,
    /// (WP-D2-05 task 2 PR-2, pilot) `POST /{b}?x-nv-stx-destination-grants=<release digest>`: the bucket's owner grants
    /// one extension release the right to write derived output into the bucket (`S3OperationId::CreateDestinationGrant`,
    /// 56); its SEAM-07 §3.8 row is owed in lane nv-stx's docs PR.
    CreateDestinationGrant,
    /// (WP-D2-05 task 2 PR-2, pilot) `DELETE /{b}?x-nv-stx-destination-grant=<grant ID>`: its revoke
    /// (`S3OperationId::RevokeDestinationGrant`, 57).
    RevokeDestinationGrant,
    /// (S4.6 writer locks, pilot) `POST /{bucket}/{key}?x-nv-stx-lock-acquire`: acquire the key's writer lock (SEAM-06
    /// §3.7; `S3OperationId::WriterLockAcquire`, 58). An nv-stx extension of the S3 surface; its SEAM-07 §3.8 row and
    /// the SEAM-06 §3.13 note (the management route form) are owed in the docs PR.
    WriterLockAcquire,
    /// (S4.6 writer locks, pilot) `POST /{bucket}/{key}?x-nv-stx-lock-heartbeat` with a signed `x-nv-stx-lock-token`.
    WriterLockHeartbeat,
    /// (S4.6 writer locks, pilot) `POST /{bucket}/{key}?x-nv-stx-lock-release` with a signed `x-nv-stx-lock-token`.
    WriterLockRelease,
    /// (S4.6 writer locks slice 3, pilot) `POST /{bucket}/{key}?x-nv-stx-lock-reconcile` with the old lock token in a
    /// signed `x-nv-stx-lock-token` (`S3OperationId::WriterLockReconcile`, 61).
    WriterLockReconcile,
    /// (S4.6 writer locks slice 3, pilot) `POST /{bucket}/{key}?x-nv-stx-lock-break` with a signed
    /// `x-nv-stx-lock-expected-counter` and `x-nv-stx-lock-reason` (`S3OperationId::WriterLockBreak`, 62).
    WriterLockBreak,
    /// (SEAM-21 slice 1, pilot) `GET /{b}?x-nv-stx-limits`: the bucket's owner reads its SEAM-21 limits
    /// (`S3OperationId::GetBucketLimits`, 63); its SEAM-07 §3.8 row is owed in lane nv-stx's docs PR.
    GetBucketLimits,
    /// (SEAM-21 slice 1, pilot) `PUT /{b}?x-nv-stx-limits`: its conditional change (`S3OperationId::PutBucketLimits`,
    /// 64).
    PutBucketLimits,
    /// (S4.7, pilot) `PUT /?x-nv-stx-identity-mapping=<subject>&x-nv-stx-sid=<S-1-...>`: the namespace owner maps one
    /// subject to a SID (`S3OperationId::PutIdentityMapping`, 65). An nv-stx extension of the S3 surface; its SEAM-07
    /// §3.8 row is owed in the docs PR. The two values are checked by `identity::identity_mapping_args` (400, never 501).
    PutIdentityMapping,
    /// (S4.7, pilot) `GET /?x-nv-stx-identity-mapping=<subject>` (66).
    GetIdentityMapping,
    /// (S4.7, pilot) `DELETE /?x-nv-stx-identity-mapping=<subject>` (67).
    DeleteIdentityMapping,
    /// (S4.7, pilot) `GET /?x-nv-stx-identity-mappings[&max-keys=N][&start-after=<subject>]` (68).
    ListIdentityMappings,
    /// (S4.7, WP-D3-07, pilot) `PUT /{b}?x-nv-stx-folder-security=<exact prefix>` with the canonical self-relative
    /// descriptor as the body: the namespace owner creates or replaces one exact prefix's folder security
    /// (`S3OperationId::PutFolderSecurity`, 69). An nv-stx extension of the S3 surface; its SEAM-07 §3.8 row is owed in
    /// the docs PR. The prefix and the body's head are checked by `folder::folder_security_args` (400, never 501).
    PutFolderSecurity,
    /// (S4.7, pilot) `GET /{b}?x-nv-stx-folder-security=<exact prefix>` (70).
    GetFolderSecurity,
    /// (S4.7, pilot) `DELETE /{b}?x-nv-stx-folder-security=<exact prefix>` (71).
    DeleteFolderSecurity,
}

/// (S4.7) The parameters ListIdentityMappings accepts besides its flag.
const LIST_MAPPINGS_PARAMS: &[&[u8]] =
    &[b"x-nv-stx-identity-mappings", b"max-keys", b"start-after"];

/// (S4.7) Exactly one parameter, `name`, whatever its value (the args check reads the value).
fn only_param(ps: &[(&[u8], Option<&[u8]>)], name: &[u8]) -> bool {
    matches!(ps, [(n, _)] if *n == name)
}

/// (S4.7) PutIdentityMapping's two parameters, each exactly once, and nothing else.
fn mapping_put_params(ps: &[(&[u8], Option<&[u8]>)]) -> bool {
    ps.len() == 2
        && has(ps, b"x-nv-stx-identity-mapping")
        && has(ps, b"x-nv-stx-sid")
        && names_within(ps, &[b"x-nv-stx-identity-mapping", b"x-nv-stx-sid"])
}

/// (S4.7) ListIdentityMappings: its flag once with no value (or an empty one), and each other parameter at most once.
fn mapping_list_params(ps: &[(&[u8], Option<&[u8]>)]) -> bool {
    let count = |name: &[u8]| ps.iter().filter(|(n, _)| *n == name).count();
    names_within(ps, LIST_MAPPINGS_PARAMS)
        && count(b"x-nv-stx-identity-mappings") == 1
        && count(b"max-keys") <= 1
        && count(b"start-after") <= 1
        && ps
            .iter()
            .all(|(n, v)| *n != b"x-nv-stx-identity-mappings" || v.is_none_or(<[u8]>::is_empty))
}

/// The query parameters ListMultipartUploads accepts besides `uploads` (`mpl_list::uploads_args` refuses the ones the
/// pilot does not serve with an explicit 501).
const LIST_UPLOADS_PARAMS: &[&[u8]] = &[
    b"uploads",
    b"prefix",
    b"max-uploads",
    b"delimiter",
    b"key-marker",
    b"upload-id-marker",
    b"encoding-type",
];

/// The query parameters ListParts accepts.
const LIST_PARTS_PARAMS: &[&[u8]] = &[b"uploadId", b"max-parts", b"part-number-marker"];
/// (S4.6 slice 3a) GetObject's and HeadObject's one query parameter: the version they read.
const VERSION_PARAMS: &[&[u8]] = &[b"versionId"];

/// The classification of one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classified<'a> {
    Op {
        op: Op,
        /// The bucket: the decoded path's first segment.
        bucket: Option<&'a [u8]>,
        /// The key: everything after the bucket's `/` in the decoded path.
        key: Option<&'a [u8]>,
    },
    /// Outside the DEV-0 subset: `501 NotImplemented`.
    NotImplemented,
}

/// The query parameters ListObjectsV2 accepts besides `list-type=2`.
const LIST_V2_PARAMS: &[&[u8]] = &[
    b"continuation-token",
    b"delimiter",
    b"encoding-type",
    b"fetch-owner",
    b"max-keys",
    b"prefix",
    b"start-after",
];

/// The query parameters ListObjects v1 accepts (`list_v1::list_v1_args` refuses a bad value); none at all is v1 too.
const LIST_V1_PARAMS: &[&[u8]] = &[
    b"delimiter",
    b"encoding-type",
    b"marker",
    b"max-keys",
    b"prefix",
];

/// The query parameters ListObjectVersions accepts besides `versions` (`versions::versions_args` refuses a bad value).
const LIST_VERSIONS_PARAMS: &[&[u8]] = &[
    b"versions",
    b"delimiter",
    b"encoding-type",
    b"key-marker",
    b"max-keys",
    b"prefix",
    b"version-id-marker",
];

/// Query parameter names and values, raw. `x-id` (an SDK routing hint, never authority) is dropped.
fn params(query: Option<&[u8]>) -> Vec<(&[u8], Option<&[u8]>)> {
    query
        .unwrap_or_default()
        .split(|b| *b == b'&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.iter().position(|b| *b == b'=') {
            Some(eq) => (
                p.get(..eq).unwrap_or_default(),
                p.get(eq.saturating_add(1)..),
            ),
            None => (p, None),
        })
        .filter(|(n, _)| *n != b"x-id")
        .collect()
}

fn names_within(ps: &[(&[u8], Option<&[u8]>)], allowed: &[&[u8]]) -> bool {
    ps.iter().all(|(n, _)| allowed.contains(n))
}

fn has(ps: &[(&[u8], Option<&[u8]>)], name: &[u8]) -> bool {
    ps.iter().any(|(n, _)| *n == name)
}

/// S4.6 Object Lock slice 1: `legal-hold` once with no value (or an empty one), and nothing else but one `versionId`.
fn legal_hold(ps: &[(&[u8], Option<&[u8]>)]) -> bool {
    lock_flag(ps, b"legal-hold")
}

/// S4.6 Object Lock slice 2: `retention`, as [`legal_hold`].
fn retention(ps: &[(&[u8], Option<&[u8]>)]) -> bool {
    lock_flag(ps, b"retention")
}

/// `flag` once with no value (or an empty one), and nothing else but one `versionId`.
fn lock_flag(ps: &[(&[u8], Option<&[u8]>)], flag: &[u8]) -> bool {
    let flags = ps.iter().filter(|(n, _)| *n == flag).count();
    let versions = ps.iter().filter(|(n, _)| *n == b"versionId").count();
    flags == 1
        && versions <= 1
        && ps
            .iter()
            .all(|(n, v)| (*n == flag && v.is_none_or(<[u8]>::is_empty)) || *n == b"versionId")
}

/// Exactly one parameter, `name`, with no value or an empty one.
fn only_flag(ps: &[(&[u8], Option<&[u8]>)], name: &[u8]) -> bool {
    matches!(ps, [(n, v)] if *n == name && v.is_none_or(<[u8]>::is_empty))
}

/// Exactly one parameter, `versionId`, whose value is the literal `null` as received (case-sensitive, never decoded):
/// the null version (SEAM-07 §3.12; the warp-mixed fix, XO and the SEAM-07 owner, 10 November 2026). `Null`, `NULL`,
/// an empty value, an encoded `%6Eull` or any other version ID is not it, and keeps the not-served answer.
fn only_null_version(ps: &[(&[u8], Option<&[u8]>)]) -> bool {
    matches!(ps, [(n, Some(v))] if *n == b"versionId" && *v == b"null")
}

/// Whether a GetObject's or HeadObject's raw query names the null version ([`classify`] admits no other `versionId`).
pub fn null_version_selected(query: &[u8]) -> bool {
    only_null_version(&params(Some(query)))
}

/// Classify a request from its method, its **once-decoded** path, its raw query and whether `x-amz-copy-source` is
/// present.
pub fn classify<'a>(
    method: &[u8],
    decoded_path: &'a [u8],
    query: Option<&[u8]>,
    copy_source: bool,
) -> Classified<'a> {
    let ps = params(query);
    let Some(rest) = decoded_path.strip_prefix(b"/") else {
        return Classified::NotImplemented;
    };
    let (bucket, key) = match rest.iter().position(|b| *b == b'/') {
        Some(slash) => (
            rest.get(..slash).unwrap_or_default(),
            rest.get(slash.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (rest, &b""[..]),
    };
    let op = match (bucket.is_empty(), key.is_empty()) {
        // The service.
        (true, true) => match method {
            b"GET" if ps.is_empty() => Op::ListBuckets,
            b"POST" if only_flag(&ps, b"x-nv-stx-principals") => Op::CreateTenantPrincipal,
            // S4.7: exactly the nv-stx parameters (names are case-sensitive); their values are checked by
            // `identity::identity_mapping_args` (400, never 501)
            b"PUT" if mapping_put_params(&ps) => Op::PutIdentityMapping,
            b"GET" if only_param(&ps, b"x-nv-stx-identity-mapping") => Op::GetIdentityMapping,
            b"DELETE" if only_param(&ps, b"x-nv-stx-identity-mapping") => Op::DeleteIdentityMapping,
            b"GET" if mapping_list_params(&ps) => Op::ListIdentityMappings,
            _ => return Classified::NotImplemented,
        },
        (true, false) => return Classified::NotImplemented,
        // A bucket.
        (false, true) => match method {
            b"PUT" if ps.is_empty() => Op::CreateBucket,
            b"DELETE" if ps.is_empty() => Op::DeleteBucket,
            b"HEAD" if ps.is_empty() => Op::HeadBucket,
            // WP-D0-17 PR-2: exactly `policy`, with no value or an empty one (botocore sends `?policy`)
            b"PUT" | b"GET" | b"DELETE" if only_flag(&ps, b"policy") => match method {
                b"PUT" => Op::PutBucketPolicy,
                b"GET" => Op::GetBucketPolicy,
                _ => Op::DeleteBucketPolicy,
            },
            // exactly `location`, with no value or an empty one (mc and the SDKs send `?location` or `?location=`)
            b"GET"
                if matches!(ps.as_slice(), [(n, v)]
                    if *n == b"location" && v.is_none_or(<[u8]>::is_empty)) =>
            {
                Op::GetBucketLocation
            }
            // exactly `versioning`, with no value or an empty one
            b"GET" if only_flag(&ps, b"versioning") => Op::GetBucketVersioning,
            // S4.6 slice 1: the write reaches storage, whose version-lifecycle provider decides (none installed: 501)
            b"PUT" if only_flag(&ps, b"versioning") => Op::PutBucketVersioning,
            // Slice 1 of SEAM-21: exactly `x-nv-stx-limits` with no value or an empty one (names are case-sensitive)
            b"GET" if only_flag(&ps, b"x-nv-stx-limits") => Op::GetBucketLimits,
            b"PUT" if only_flag(&ps, b"x-nv-stx-limits") => Op::PutBucketLimits,
            // S4.7 (WP-D3-07): exactly the one nv-stx parameter (names are case-sensitive), whatever its value, which
            // `folder::folder_security_args` checks (400, never 501)
            b"PUT" if only_param(&ps, b"x-nv-stx-folder-security") => Op::PutFolderSecurity,
            b"GET" if only_param(&ps, b"x-nv-stx-folder-security") => Op::GetFolderSecurity,
            b"DELETE" if only_param(&ps, b"x-nv-stx-folder-security") => Op::DeleteFolderSecurity,
            // S4.6 Object Lock slice 2: exactly `object-lock`, with no value or an empty one
            b"GET" if only_flag(&ps, b"object-lock") => Op::GetObjectLockConfiguration,
            b"PUT" if only_flag(&ps, b"object-lock") => Op::PutObjectLockConfiguration,
            b"GET"
                if ps
                    .iter()
                    .any(|(n, v)| *n == b"list-type" && *v == Some(&b"2"[..]))
                    && ps
                        .iter()
                        .filter(|(n, _)| *n != b"list-type")
                        .all(|(n, _)| LIST_V2_PARAMS.contains(n)) =>
            {
                Op::ListObjectsV2
            }
            // WP-D2-05 task 2 PR-2: exactly the one nv-stx parameter (names are case-sensitive); its value is checked by
            // `bucket::create_destination_grant_args` / `revoke_destination_grant_args` (400, never 501)
            b"POST" if matches!(ps.as_slice(), [(n, _)] if *n == b"x-nv-stx-destination-grants") => {
                Op::CreateDestinationGrant
            }
            b"DELETE" if matches!(ps.as_slice(), [(n, _)] if *n == b"x-nv-stx-destination-grant") => {
                Op::RevokeDestinationGrant
            }
            // `?delete` and nothing else, no value (botocore sends `delete`; `delete=` is the same empty value)
            b"POST" if matches!(ps.as_slice(), [(n, v)] if *n == b"delete" && v.is_none_or(<[u8]>::is_empty)) => {
                Op::DeleteObjects
            }
            b"GET" if has(&ps, b"uploads") && names_within(&ps, LIST_UPLOADS_PARAMS) => {
                Op::ListMultipartUploads
            }
            b"GET" if has(&ps, b"versions") && names_within(&ps, LIST_VERSIONS_PARAMS) => {
                Op::ListObjectVersions
            }
            // v1: no parameter, or v1's only (a subresource or a v2 parameter is never v1)
            b"GET" if names_within(&ps, LIST_V1_PARAMS) => Op::ListObjects,
            _ => return Classified::NotImplemented,
        },
        // An object.
        (false, false) => match method {
            // S4.6 slice 2: exactly `tagging`, as GetObjectTagging; with a copy source it is no operation
            b"PUT" if only_flag(&ps, b"tagging") && !copy_source => Op::PutObjectTagging,
            // S4.6 Object Lock slice 1: `legal-hold` (no value), optionally with `versionId` (its text is checked by
            // `adapter::version_selector`); with a copy source it is no operation
            b"PUT" if legal_hold(&ps) && !copy_source => Op::PutObjectLegalHold,
            // S4.6 Object Lock slice 2: `retention` likewise
            b"PUT" if retention(&ps) && !copy_source => Op::PutObjectRetention,
            b"PUT" if names_within(&ps, &[b"partNumber", b"uploadId"]) => {
                match (has(&ps, b"partNumber"), has(&ps, b"uploadId"), copy_source) {
                    (false, false, false) => Op::PutObject,
                    (false, false, true) => Op::CopyObject,
                    (true, true, false) => Op::UploadPart,
                    // S4.6: UploadPartCopy (pilot); half a multipart pair is not an operation.
                    (true, true, true) => Op::UploadPartCopy,
                    _ => return Classified::NotImplemented,
                }
            }
            // S4.6 slice 3a: `versionId` names one version (its text is checked by `adapter::version_selector`)
            b"GET" if names_within(&ps, VERSION_PARAMS) => Op::GetObject,
            // S4.6: exactly `tagging`, with no value or an empty one (botocore sends `?tagging`); with `versionId` it is
            // not served, never answered for the current version instead
            b"GET" if only_flag(&ps, b"tagging") => Op::GetObjectTagging,
            b"GET" if legal_hold(&ps) => Op::GetObjectLegalHold,
            b"GET" if retention(&ps) => Op::GetObjectRetention,
            b"GET" if has(&ps, b"uploadId") && names_within(&ps, LIST_PARTS_PARAMS) => {
                Op::ListParts
            }
            b"HEAD" if names_within(&ps, VERSION_PARAMS) => Op::HeadObject,
            // S4.6 slice 3c: `versionId` names the one version a DELETE removes
            b"DELETE" if names_within(&ps, VERSION_PARAMS) => Op::DeleteObject,
            b"DELETE" if only_flag(&ps, b"tagging") => Op::DeleteObjectTagging,
            b"DELETE" if names_within(&ps, &[b"uploadId"]) && has(&ps, b"uploadId") => {
                Op::AbortMultipartUpload
            }
            b"POST" if names_within(&ps, &[b"uploads"]) && has(&ps, b"uploads") => {
                Op::CreateMultipartUpload
            }
            b"POST" if names_within(&ps, &[b"uploadId"]) && has(&ps, b"uploadId") => {
                Op::CompleteMultipartUpload
            }
            // S4.6 writer locks: exactly one of the five flags, no value; with a copy source it is no operation
            b"POST" if only_flag(&ps, b"x-nv-stx-lock-acquire") && !copy_source => {
                Op::WriterLockAcquire
            }
            b"POST" if only_flag(&ps, b"x-nv-stx-lock-heartbeat") && !copy_source => {
                Op::WriterLockHeartbeat
            }
            b"POST" if only_flag(&ps, b"x-nv-stx-lock-release") && !copy_source => {
                Op::WriterLockRelease
            }
            b"POST" if only_flag(&ps, b"x-nv-stx-lock-reconcile") && !copy_source => {
                Op::WriterLockReconcile
            }
            b"POST" if only_flag(&ps, b"x-nv-stx-lock-break") && !copy_source => {
                Op::WriterLockBreak
            }
            _ => return Classified::NotImplemented,
        },
    };
    Classified::Op {
        op,
        bucket: (!bucket.is_empty()).then_some(bucket),
        key: (!key.is_empty()).then_some(key),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(m: &str, p: &str, q: Option<&str>, copy: bool) -> Option<Op> {
        match classify(m.as_bytes(), p.as_bytes(), q.map(str::as_bytes), copy) {
            Classified::Op { op, .. } => Some(op),
            Classified::NotImplemented => None,
        }
    }

    #[test]
    fn each_dev0_operation_classifies() {
        for (m, p, q, copy, want) in [
            ("GET", "/", None, false, Op::ListBuckets),
            ("PUT", "/b", None, false, Op::CreateBucket),
            ("DELETE", "/b/", None, false, Op::DeleteBucket),
            ("HEAD", "/b", None, false, Op::HeadBucket),
            ("GET", "/b", Some("location"), false, Op::GetBucketLocation),
            ("GET", "/b", Some("location="), false, Op::GetBucketLocation),
            (
                "GET",
                "/b",
                Some("versioning"),
                false,
                Op::GetBucketVersioning,
            ),
            (
                "GET",
                "/b",
                Some("versioning="),
                false,
                Op::GetBucketVersioning,
            ),
            ("GET", "/b", None, false, Op::ListObjects),
            (
                "GET",
                "/b/",
                Some("x-id=ListObjects"),
                false,
                Op::ListObjects,
            ),
            (
                "GET",
                "/b",
                Some("prefix=a&delimiter=%2F&marker=a%2Fb&max-keys=5&encoding-type=url"),
                false,
                Op::ListObjects,
            ),
            (
                "PUT",
                "/b",
                Some("versioning"),
                false,
                Op::PutBucketVersioning,
            ),
            (
                "PUT",
                "/b",
                Some("object-lock"),
                false,
                Op::PutObjectLockConfiguration,
            ),
            (
                "GET",
                "/b",
                Some("object-lock="),
                false,
                Op::GetObjectLockConfiguration,
            ),
            ("PUT", "/b", Some("policy"), false, Op::PutBucketPolicy),
            ("GET", "/b", Some("policy="), false, Op::GetBucketPolicy),
            (
                "DELETE",
                "/b/",
                Some("policy"),
                false,
                Op::DeleteBucketPolicy,
            ),
            ("POST", "/b", Some("delete"), false, Op::DeleteObjects),
            ("POST", "/b/", Some("delete="), false, Op::DeleteObjects),
            ("GET", "/b/k", Some("tagging"), false, Op::GetObjectTagging),
            ("PUT", "/b/k", Some("tagging"), false, Op::PutObjectTagging),
            // S4.6 Object Lock slice 1: `legal-hold`, alone or with one `versionId`
            (
                "PUT",
                "/b/k",
                Some("legal-hold"),
                false,
                Op::PutObjectLegalHold,
            ),
            (
                "PUT",
                "/b/k",
                Some("legal-hold&versionId=null"),
                false,
                Op::PutObjectLegalHold,
            ),
            (
                "GET",
                "/b/k",
                Some("legal-hold="),
                false,
                Op::GetObjectLegalHold,
            ),
            (
                "GET",
                "/b/k",
                Some("versionId=1abc&legal-hold"),
                false,
                Op::GetObjectLegalHold,
            ),
            // S4.6 Object Lock slice 2: `retention`, alone or with one `versionId`
            (
                "PUT",
                "/b/k",
                Some("retention"),
                false,
                Op::PutObjectRetention,
            ),
            (
                "PUT",
                "/b/k",
                Some("retention&versionId=null"),
                false,
                Op::PutObjectRetention,
            ),
            (
                "GET",
                "/b/k",
                Some("retention="),
                false,
                Op::GetObjectRetention,
            ),
            (
                "DELETE",
                "/b/k",
                Some("tagging="),
                false,
                Op::DeleteObjectTagging,
            ),
            (
                "GET",
                "/b/k/x",
                Some("tagging=&x-id=GetObjectTagging"),
                false,
                Op::GetObjectTagging,
            ),
            (
                "GET",
                "/b",
                Some("list-type=2&prefix=a&max-keys=10"),
                false,
                Op::ListObjectsV2,
            ),
            (
                "PUT",
                "/b/k/x",
                Some("x-id=PutObject"),
                false,
                Op::PutObject,
            ),
            ("PUT", "/b/k", None, true, Op::CopyObject),
            ("GET", "/b/k", None, false, Op::GetObject),
            ("HEAD", "/b/k", None, false, Op::HeadObject),
            // S4.6 slice 3a: one version (any value here; `adapter::version_selector` checks the text)
            ("GET", "/b/k", Some("versionId=null"), false, Op::GetObject),
            (
                "HEAD",
                "/b/k",
                Some("versionId=1abc"),
                false,
                Op::HeadObject,
            ),
            ("DELETE", "/b/k", None, false, Op::DeleteObject),
            // S4.6 slice 3c: a DELETE of one version (`adapter::version_selector` checks the text)
            (
                "DELETE",
                "/b/k",
                Some("versionId=null"),
                false,
                Op::DeleteObject,
            ),
            (
                "POST",
                "/b/k",
                Some("uploads"),
                false,
                Op::CreateMultipartUpload,
            ),
            (
                "PUT",
                "/b/k",
                Some("partNumber=1&uploadId=u"),
                false,
                Op::UploadPart,
            ),
            (
                "PUT",
                "/b/k",
                Some("partNumber=1&uploadId=u"),
                true,
                Op::UploadPartCopy,
            ),
            (
                "POST",
                "/b/k",
                Some("uploadId=u"),
                false,
                Op::CompleteMultipartUpload,
            ),
            (
                "DELETE",
                "/b/k",
                Some("uploadId=u"),
                false,
                Op::AbortMultipartUpload,
            ),
            (
                "GET",
                "/b",
                Some("uploads&prefix=a&max-uploads=3"),
                false,
                Op::ListMultipartUploads,
            ),
            (
                "GET",
                "/b",
                Some("versions&prefix=a&key-marker=k&version-id-marker=null&max-keys=2"),
                false,
                Op::ListObjectVersions,
            ),
            (
                "GET",
                "/b/k",
                Some("uploadId=u&max-parts=2&part-number-marker=1"),
                false,
                Op::ListParts,
            ),
        ] {
            assert_eq!(op(m, p, q, copy), Some(want), "{m} {p} {q:?}");
        }
        // The key keeps every byte after the bucket's `/`, repeated slashes included: nothing is normalised.
        assert_eq!(
            classify(b"GET", b"/b/a/b//c", None, false),
            Classified::Op {
                op: Op::GetObject,
                bucket: Some(b"b"),
                key: Some(b"a/b//c")
            }
        );
    }

    /// The warp-mixed fix, carried over S4.6 slices 3a and 3c (#1620 supersedes #1705's interim 501s; XO ruling, 10
    /// November 2026). ALLOW: `versionId=null` on a GET or HEAD is that operation (`x-id` dropped as ever) and selects
    /// `Null`. Any other `versionId` on a GET, HEAD or (slice 3c) DELETE classifies as that operation too, and the
    /// adapter judges its text. DENY: the spellings S3 refuses (capitalised `null`, empty, no value, trailing bytes,
    /// not canonical, repeated) are 400 `DM_INVALID_ID` from `adapter::version_selector`, never read as the current
    /// version. `versionId` beside another parameter, or on a PUT or a copy, keeps the 501.
    #[test]
    fn a_version_id_classifies_a_get_head_or_delete_and_bad_text_is_refused() {
        use crate::adapter::version_selector;
        use nv_stx_types::PublicVersionSelector;
        for (m, q, want) in [
            ("GET", "versionId=null", Op::GetObject),
            ("HEAD", "versionId=null", Op::HeadObject),
            ("GET", "versionId=null&x-id=GetObject", Op::GetObject),
            ("DELETE", "versionId=null", Op::DeleteObject),
        ] {
            assert_eq!(op(m, "/b/k", Some(q), false), Some(want), "{m} {q}");
            assert!(null_version_selected(q.as_bytes()), "{q}");
            assert_eq!(
                version_selector(q.as_bytes()).ok(),
                Some(PublicVersionSelector::Null),
                "{q}"
            );
        }
        // percent-encoding is decoded once, as SigV4 does: `%6Eull` is `null`
        assert_eq!(
            version_selector(b"versionId=%6Eull").ok(),
            Some(PublicVersionSelector::Null)
        );
        for (m, q, want) in [
            ("GET", "versionId=Null", Op::GetObject),
            ("GET", "versionId=NULL", Op::GetObject),
            ("HEAD", "versionId=Null", Op::HeadObject),
            ("HEAD", "versionId=NULL", Op::HeadObject),
            ("GET", "versionId=", Op::GetObject),
            ("GET", "versionId", Op::GetObject),
            ("HEAD", "versionId=", Op::HeadObject),
            ("GET", "versionId=null%20", Op::GetObject),
            ("GET", "versionId=1abc", Op::GetObject),
            ("GET", "versionId=null&versionId=null", Op::GetObject),
            ("DELETE", "versionId=NULL", Op::DeleteObject),
        ] {
            assert_eq!(op(m, "/b/k", Some(q), false), Some(want), "{m} {q}");
            let refused = version_selector(q.as_bytes()).expect_err(q);
            assert_eq!(
                refused.error().code(),
                nv_stx_errors::dm::DM_INVALID_ID,
                "{m} {q}"
            );
        }
        for (m, q) in [
            ("GET", "versionId=null&tagging"),
            ("GET", "versionId=null&response-content-type=x"),
            ("PUT", "versionId=null"),
        ] {
            assert_eq!(op(m, "/b/k", Some(q), false), None, "{m} {q}");
        }
        assert!(!null_version_selected(b""));
        assert!(!null_version_selected(b"versionId=NULL"));
        // a copy source with the null version is no operation either (COPY of a version stays 501)
        assert_eq!(op("PUT", "/b/k", Some("versionId=null"), true), None);
        // a bucket's GET with versionId=null is not an object read
        assert_ne!(
            op("GET", "/b", Some("versionId=null"), false),
            Some(Op::GetObject)
        );
    }

    #[test]
    fn the_encodings_sigv4_treats_as_one_classify_as_one() {
        use crate::http::pct::decode_once;
        // SigV4 accepts one signature for both; classification of the decoded path must agree, so a request signed
        // as PutObject cannot become a bucket operation by encoding its slash.
        for (a, b) in [(&b"/b%2Fk"[..], &b"/b/k"[..]), (b"/b/a%2fb", b"/b/a/b")] {
            let (da, db) = (decode_once(a).unwrap(), decode_once(b).unwrap());
            assert_eq!(
                classify(b"PUT", &da, None, false),
                classify(b"PUT", &db, None, false),
                "{a:?}"
            );
            assert!(matches!(
                classify(b"PUT", &da, None, false),
                Classified::Op {
                    op: Op::PutObject,
                    ..
                }
            ));
        }
        // An encoded query name fails closed: never another operation.
        for q in ["upload%49d=u", "partNumber=1&upload%49d=u", "list-typ%65=2"] {
            let path = if q.starts_with("list") { "/b" } else { "/b/k" };
            for m in ["GET", "PUT", "POST", "DELETE"] {
                assert_eq!(op(m, path, Some(q), false), None, "{m} {path}?{q}");
            }
        }
        // The paired positive: the plain names classify.
        assert_eq!(
            op("DELETE", "/b/k", Some("uploadId=u"), false),
            Some(Op::AbortMultipartUpload)
        );
    }

    /// S4.6 writer locks: an object POST with exactly one of the five lock flags (no value) is that operation, on
    /// the object's bucket and key; a bucket or service path, another method, a value, an extra parameter, two flags
    /// or a copy source is not.
    #[test]
    fn writer_lock_ops_classify_only_as_the_object_post_flag() {
        for (q, want) in [
            ("x-nv-stx-lock-acquire", Op::WriterLockAcquire),
            ("x-nv-stx-lock-acquire=", Op::WriterLockAcquire),
            ("x-nv-stx-lock-heartbeat", Op::WriterLockHeartbeat),
            ("x-nv-stx-lock-release", Op::WriterLockRelease),
            ("x-nv-stx-lock-reconcile", Op::WriterLockReconcile),
            ("x-nv-stx-lock-break", Op::WriterLockBreak),
        ] {
            assert_eq!(
                classify(b"POST", b"/b/k/x", Some(q.as_bytes()), false),
                Classified::Op {
                    op: want,
                    bucket: Some(&b"b"[..]),
                    key: Some(&b"k/x"[..])
                },
                "{q}"
            );
        }
        for (m, p, q, copy) in [
            ("PUT", "/b/k", "x-nv-stx-lock-acquire", false), // another method
            ("GET", "/b/k", "x-nv-stx-lock-heartbeat", false),
            ("DELETE", "/b/k", "x-nv-stx-lock-release", false),
            ("POST", "/b", "x-nv-stx-lock-acquire", false), // a bucket path
            ("POST", "/", "x-nv-stx-lock-acquire", false),  // the service
            ("POST", "/b/k", "x-nv-stx-lock-acquire=1", false), // a value
            ("POST", "/b/k", "x-nv-stx-lock-acquire&acl", false), // an extra parameter
            (
                "POST",
                "/b/k",
                "x-nv-stx-lock-acquire&x-nv-stx-lock-release",
                false,
            ),
            ("POST", "/b/k", "x-nv-stx-lock", false), // another name
            ("POST", "/b/k", "X-NV-STX-LOCK-ACQUIRE", false), // names are case-sensitive
            ("POST", "/b/k", "x-nv-stx-lock-acquire", true), // a copy source
            // slice 3: reconcile and break follow the same rules
            ("PUT", "/b/k", "x-nv-stx-lock-reconcile", false),
            ("GET", "/b/k", "x-nv-stx-lock-break", false),
            ("POST", "/b", "x-nv-stx-lock-break", false),
            ("POST", "/b/k", "x-nv-stx-lock-break=1", false),
            (
                "POST",
                "/b/k",
                "x-nv-stx-lock-break&x-nv-stx-lock-reconcile",
                false,
            ),
            ("POST", "/b/k", "x-nv-stx-lock-reconcile", true),
        ] {
            assert_eq!(
                classify(m.as_bytes(), p.as_bytes(), Some(q.as_bytes()), copy),
                Classified::NotImplemented,
                "{m} {p}?{q} copy={copy}"
            );
        }
        for (op, code) in [
            (Op::WriterLockAcquire, 58),
            (Op::WriterLockHeartbeat, 59),
            (Op::WriterLockRelease, 60),
            (Op::WriterLockReconcile, 61),
            (Op::WriterLockBreak, 62),
        ] {
            assert_eq!(crate::adapter::operation_id(op).code(), code);
        }
    }

    /// S4.7: the four identity-mapping operations classify only on the service path with exactly their parameters,
    /// whatever the values (the args check reads them). PRESERVE each form; DENY another method, a bucket or object
    /// path, an extra or repeated parameter, a missing SID on a put and a valued list flag.
    #[test]
    fn identity_mapping_operations_classify_only_as_their_service_forms() {
        for (m, q, op) in [
            (
                "PUT",
                "x-nv-stx-identity-mapping=principal:x&x-nv-stx-sid=S-1-5-1",
                Op::PutIdentityMapping,
            ),
            (
                "PUT",
                "x-nv-stx-sid=S-1-5-1&x-nv-stx-identity-mapping=group:x",
                Op::PutIdentityMapping,
            ),
            (
                "GET",
                "x-nv-stx-identity-mapping=group:x",
                Op::GetIdentityMapping,
            ),
            ("GET", "x-nv-stx-identity-mapping", Op::GetIdentityMapping),
            (
                "DELETE",
                "x-nv-stx-identity-mapping=principal:x",
                Op::DeleteIdentityMapping,
            ),
            (
                "GET",
                "x-nv-stx-identity-mappings",
                Op::ListIdentityMappings,
            ),
            (
                "GET",
                "x-nv-stx-identity-mappings=",
                Op::ListIdentityMappings,
            ),
            (
                "GET",
                "x-nv-stx-identity-mappings&max-keys=5&start-after=group:x",
                Op::ListIdentityMappings,
            ),
        ] {
            assert_eq!(
                classify(m.as_bytes(), b"/", Some(q.as_bytes()), false),
                Classified::Op {
                    op,
                    bucket: None,
                    key: None
                },
                "{m} /?{q}"
            );
        }
        for (m, p, q) in [
            ("POST", "/", "x-nv-stx-identity-mapping=principal:x"), // another method
            ("PUT", "/", "x-nv-stx-identity-mapping=principal:x"),  // a put without its SID
            (
                "GET",
                "/",
                "x-nv-stx-identity-mapping=a&x-nv-stx-sid=S-1-5-1",
            ), // a SID on a read
            ("DELETE", "/", "x-nv-stx-identity-mappings"), // the listing's flag on a DELETE
            (
                "PUT",
                "/b",
                "x-nv-stx-identity-mapping=a&x-nv-stx-sid=S-1-5-1",
            ), // a bucket path
            ("GET", "/b/k", "x-nv-stx-identity-mapping=a"), // an object path
            (
                "PUT",
                "/",
                "x-nv-stx-identity-mapping=a&x-nv-stx-identity-mapping=b&x-nv-stx-sid=S-1-5-1",
            ), // a repeated subject
            ("GET", "/", "x-nv-stx-identity-mapping=a&acl"), // an extra parameter
            ("GET", "/", "x-nv-stx-identity-mappings=1"),  // a valued list flag
            (
                "GET",
                "/",
                "x-nv-stx-identity-mappings&max-keys=1&max-keys=2",
            ), // a repeated max-keys
            ("GET", "/", "x-nv-stx-identity-mappings&prefix=a"), // a parameter the listing does not take
            ("GET", "/", "max-keys=1"),                          // no list flag
        ] {
            assert_eq!(
                classify(m.as_bytes(), p.as_bytes(), Some(q.as_bytes()), false),
                Classified::NotImplemented,
                "{m} {p}?{q}"
            );
        }
        for (op, code) in [
            (Op::PutIdentityMapping, 65),
            (Op::GetIdentityMapping, 66),
            (Op::DeleteIdentityMapping, 67),
            (Op::ListIdentityMappings, 68),
        ] {
            assert_eq!(crate::adapter::operation_id(op).code(), code);
        }
    }

    /// S4.7 (WP-D3-07): the three folder-security operations classify only on a bucket path with exactly their one
    /// parameter, whatever its value (the args check reads it). PRESERVE each form; DENY another method, the service and
    /// object paths, an extra or repeated parameter, another spelling of the name.
    #[test]
    fn folder_security_operations_classify_only_as_their_bucket_forms() {
        for (m, q, op) in [
            (
                "PUT",
                "x-nv-stx-folder-security=a%2Fb",
                Op::PutFolderSecurity,
            ),
            ("GET", "x-nv-stx-folder-security=a", Op::GetFolderSecurity),
            ("GET", "x-nv-stx-folder-security", Op::GetFolderSecurity),
            (
                "DELETE",
                "x-nv-stx-folder-security=a%2F",
                Op::DeleteFolderSecurity,
            ),
        ] {
            assert_eq!(
                classify(m.as_bytes(), b"/b1", Some(q.as_bytes()), false),
                Classified::Op {
                    op,
                    bucket: Some(&b"b1"[..]),
                    key: None
                },
                "{m} /b1?{q}"
            );
        }
        for (m, p, q) in [
            ("POST", "/b1", "x-nv-stx-folder-security=a"), // another method
            ("PUT", "/", "x-nv-stx-folder-security=a"),    // the service path
            ("GET", "/b1/k", "x-nv-stx-folder-security=a"), // an object path
            (
                "PUT",
                "/b1",
                "x-nv-stx-folder-security=a&x-nv-stx-folder-security=b",
            ), // a repeated prefix
            ("GET", "/b1", "x-nv-stx-folder-security=a&acl"), // an extra parameter
            ("GET", "/b1", "X-Nv-Stx-Folder-Security=a"),  // names are case-sensitive
        ] {
            assert!(
                !matches!(
                    classify(m.as_bytes(), p.as_bytes(), Some(q.as_bytes()), false),
                    Classified::Op {
                        op: Op::PutFolderSecurity
                            | Op::GetFolderSecurity
                            | Op::DeleteFolderSecurity,
                        ..
                    }
                ),
                "{m} {p}?{q}"
            );
        }
        for (op, code) in [
            (Op::PutFolderSecurity, 69),
            (Op::GetFolderSecurity, 70),
            (Op::DeleteFolderSecurity, 71),
        ] {
            assert_eq!(crate::adapter::operation_id(op).code(), code);
        }
    }

    /// S1.14 task 3: the service-root POST with exactly the `x-nv-stx-principals` flag is CreateTenantPrincipal, with
    /// no bucket and no key; any other method, a bucket or object path, a value or an extra parameter is not.
    #[test]
    fn create_tenant_principal_classifies_only_as_the_service_root_post_flag() {
        for q in ["x-nv-stx-principals", "x-nv-stx-principals="] {
            assert_eq!(
                classify(b"POST", b"/", Some(q.as_bytes()), false),
                Classified::Op {
                    op: Op::CreateTenantPrincipal,
                    bucket: None,
                    key: None
                },
                "{q}"
            );
        }
        for (m, p, q, copy) in [
            ("GET", "/", Some("x-nv-stx-principals"), false), // another method
            ("PUT", "/", Some("x-nv-stx-principals"), false),
            ("DELETE", "/", Some("x-nv-stx-principals"), false),
            ("POST", "/b", Some("x-nv-stx-principals"), false), // a bucket path
            ("POST", "/b/k", Some("x-nv-stx-principals"), false), // an object path
            ("POST", "/", Some("x-nv-stx-principals&acl"), false), // an extra parameter
            (
                "POST",
                "/",
                Some("x-nv-stx-principals&x-nv-stx-principals"),
                false,
            ),
            ("POST", "/", Some("x-nv-stx-principals=1"), false), // a value
            ("POST", "/", Some("x-nv-stx-principal"), false),    // another name
            ("POST", "/", Some("X-NV-STX-PRINCIPALS"), false),   // names are case-sensitive
            ("POST", "/", None, false),                          // a bare service POST
        ] {
            assert_eq!(op(m, p, q, copy), None, "{m} {p} {q:?}");
        }
    }

    /// WP-D2-05 task 2 PR-2: a bucket POST with exactly `x-nv-stx-destination-grants` is CreateDestinationGrant and a
    /// bucket DELETE with exactly `x-nv-stx-destination-grant` is RevokeDestinationGrant, whatever the value (the args
    /// check refuses a bad one with 400); another method, the service or an object path, an extra parameter or another
    /// spelling is not.
    #[test]
    fn destination_grant_writes_classify_only_as_their_bucket_parameter() {
        for (m, q, want) in [
            (
                "POST",
                "x-nv-stx-destination-grants=00ff",
                Op::CreateDestinationGrant,
            ),
            (
                "POST",
                "x-nv-stx-destination-grants",
                Op::CreateDestinationGrant,
            ),
            (
                "DELETE",
                "x-nv-stx-destination-grant=gt_x",
                Op::RevokeDestinationGrant,
            ),
            (
                "DELETE",
                "x-nv-stx-destination-grant=",
                Op::RevokeDestinationGrant,
            ),
        ] {
            assert_eq!(
                classify(m.as_bytes(), b"/b", Some(q.as_bytes()), false),
                Classified::Op {
                    op: want,
                    bucket: Some(&b"b"[..]),
                    key: None
                },
                "{m} {q}"
            );
        }
        for (m, p, q) in [
            ("GET", "/b", "x-nv-stx-destination-grants=00"), // another method
            ("PUT", "/b", "x-nv-stx-destination-grants=00"),
            ("DELETE", "/b", "x-nv-stx-destination-grants=00"), // the create's name on a DELETE
            ("POST", "/b", "x-nv-stx-destination-grant=gt_x"),  // the revoke's name on a POST
            ("POST", "/", "x-nv-stx-destination-grants=00"),    // the service path
            ("POST", "/b/k", "x-nv-stx-destination-grants=00"), // an object path
            ("DELETE", "/b/k", "x-nv-stx-destination-grant=gt_x"),
            ("POST", "/b", "x-nv-stx-destination-grants=00&acl"), // an extra parameter
            (
                "DELETE",
                "/b",
                "x-nv-stx-destination-grant=a&x-nv-stx-destination-grant=b",
            ),
            ("POST", "/b", "X-NV-STX-DESTINATION-GRANTS=00"), // names are case-sensitive
        ] {
            assert_eq!(op(m, p, Some(q), false), None, "{m} {p} {q}");
        }
    }

    /// SEAM-21 slice 1: a bucket GET or PUT with exactly `x-nv-stx-limits` (no value or an empty one) is
    /// GetBucketLimits / PutBucketLimits. DENY: another method, the service or an object path, a value, an extra
    /// parameter, another spelling.
    #[test]
    fn bucket_limits_classify_only_as_their_bucket_flag() {
        for (m, q, want) in [
            ("GET", "x-nv-stx-limits", Op::GetBucketLimits),
            ("GET", "x-nv-stx-limits=", Op::GetBucketLimits),
            ("PUT", "x-nv-stx-limits", Op::PutBucketLimits),
            ("PUT", "x-nv-stx-limits=", Op::PutBucketLimits),
        ] {
            assert_eq!(
                classify(m.as_bytes(), b"/b", Some(q.as_bytes()), false),
                Classified::Op {
                    op: want,
                    bucket: Some(&b"b"[..]),
                    key: None
                },
                "{m} {q}"
            );
        }
        for (m, p, q) in [
            ("POST", "/b", "x-nv-stx-limits"), // another method
            ("DELETE", "/b", "x-nv-stx-limits"),
            ("HEAD", "/b", "x-nv-stx-limits"),
            ("GET", "/", "x-nv-stx-limits"),    // the service path
            ("GET", "/b/k", "x-nv-stx-limits"), // an object path
            ("PUT", "/b/k", "x-nv-stx-limits"),
            ("GET", "/b", "x-nv-stx-limits=1"),      // a value
            ("PUT", "/b", "x-nv-stx-limits&policy"), // an extra parameter
            ("GET", "/b", "x-nv-stx-limit"),         // another spelling
            ("GET", "/b", "X-NV-STX-LIMITS"),        // names are case-sensitive
        ] {
            assert_eq!(op(m, p, Some(q), false), None, "{m} {p} {q}");
        }
    }

    #[test]
    fn everything_outside_the_subset_is_not_implemented() {
        for (m, p, q, copy) in [
            ("GET", "/b", Some("start-after=a"), false), // a v2 parameter without list-type=2 is not v1
            ("GET", "/b", Some("list-type=1"), false),   // nor is a list-type other than 2
            ("GET", "/b", Some("marker=a&acl"), false),  // nor a subresource beside v1's parameters
            ("GET", "/b", Some("list-type=2&versions"), false), // a parameter ListObjectsV2 does not take
            ("POST", "/b", Some("delete=x"), false),            // DeleteObjects takes no value
            ("POST", "/b", Some("delete&prefix=a"), false),     // nor another parameter
            ("POST", "/b/k", Some("delete"), false),            // nor a key
            ("POST", "/b", None, false),                        // a bucket POST is not an operation
            ("GET", "/b", Some("acl"), false),                  // bucket subresources
            ("GET", "/b", Some("location=x"), false),           // GetBucketLocation takes no value
            ("GET", "/b", Some("location&acl"), false),         // nor a second parameter
            ("PUT", "/b", Some("policy=x"), false),             // a bucket policy takes no value
            ("GET", "/b", Some("policy&acl"), false),           // nor a second parameter
            ("POST", "/b", Some("policy"), false),              // nor another method
            ("GET", "/b/k", Some("policy"), false),             // nor a key
            ("GET", "/b", Some("policyStatus"), false),         // policy status is not served
            ("HEAD", "/b", Some("location"), false),
            ("GET", "/b/k", Some("location"), false),
            ("PUT", "/b", Some("versioning=x"), false), // PutBucketVersioning takes no value
            ("PUT", "/b/k", Some("versioning"), false), // nor a key
            ("GET", "/b", Some("versioning=x"), false), // GetBucketVersioning takes no value
            ("GET", "/b", Some("versioning&acl"), false), // nor a second parameter
            ("GET", "/b/k", Some("versioning"), false), // nor a key
            ("PUT", "/b", Some("object-lock=x"), false), // PutObjectLockConfiguration takes no value
            ("GET", "/b", Some("object-lock&acl"), false), // nor a second parameter
            ("PUT", "/b/k", Some("object-lock"), false), // nor a key
            ("GET", "/b/k", Some("object-lock"), false),
            ("DELETE", "/b", Some("object-lock"), false), // there is no DeleteObjectLockConfiguration
            ("GET", "/b/k", Some("tagging=x"), false),    // GetObjectTagging takes no value
            ("GET", "/b/k", Some("tagging&versionId=1abc"), false), // nor a version (not served yet)
            ("GET", "/b", Some("tagging"), false), // nor a bucket (GetBucketTagging)
            ("PUT", "/b/k", Some("tagging&versionId=1abc"), false), // a version's PutObjectTagging
            ("PUT", "/b/k", Some("tagging"), true), // a copy source on PutObjectTagging
            ("PUT", "/b", Some("tagging"), false), // PutBucketTagging
            ("PUT", "/b/k", Some("legal-hold=x"), false), // PutObjectLegalHold takes no value
            ("PUT", "/b/k", Some("legal-hold"), true), // nor a copy source
            ("GET", "/b", Some("legal-hold"), false), // nor a bucket
            ("GET", "/b/k", Some("legal-hold&acl"), false), // nor another parameter
            ("GET", "/b/k", Some("legal-hold&legal-hold"), false), // nor the flag twice
            (
                "PUT",
                "/b/k",
                Some("legal-hold&versionId=a&versionId=b"),
                false,
            ), // nor two versions
            ("PUT", "/b/k", Some("retention=x"), false), // PutObjectRetention takes no value
            ("PUT", "/b/k", Some("retention"), true), // nor a copy source
            ("GET", "/b", Some("retention"), false), // nor a bucket
            ("PUT", "/b/k", Some("retention&legal-hold"), false), // nor both lock settings
            ("DELETE", "/b/k", Some("retention"), false), // nor a DELETE
            ("DELETE", "/b/k", Some("tagging&versionId=1abc"), false), // a version's DeleteObjectTagging
            ("DELETE", "/b/k", Some("tagging=x"), false), // DeleteObjectTagging takes no value
            ("GET", "/b/k", Some("versionId=null&acl"), false), // a version and anything else
            ("HEAD", "/b/k", Some("versionId=null&partNumber=1"), false),
            ("DELETE", "/b/k", Some("versionId=null&uploadId=u"), false), // a version and anything else
            ("GET", "/b/k", Some("response-content-type=x"), false),      // response overrides
            ("PUT", "/b/k", Some("partNumber=1"), true),                  // half a part copy's pair
            ("PUT", "/b/k", Some("partNumber=1"), false),                 // half a multipart pair
            ("PATCH", "/b/k", None, false),
            ("GET", "//k", None, false),
            ("GET", "/", Some("max-buckets=5"), false),
        ] {
            assert_eq!(op(m, p, q, copy), None, "{m} {p} {q:?}");
        }
    }
}
