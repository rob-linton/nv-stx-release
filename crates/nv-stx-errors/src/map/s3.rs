//! The S3 mapping of the error model (SEAM-20 §3.20): which SEAM-07 §3.23 S3 code and HTTP status an [`NvStxError`]
//! renders as.
//!
//! - A code whose fragment carries `s3 = "…"` renders that override. The generator accepts an override only if it is a
//!   §3.23 catalogue code of status 400 or above, §3.23 lists the code's kind for it, it differs from the kind
//!   default, and the code is not a concealed one (CT-ERR-01).
//! - Every other code renders its kind's default from `schemas/errors/s3-mapping.v1.toml`.
//! - `not_found` maps by the resource the request names ([`S3Resource`]).
//! - A code this build does not know renders as its kind, `internal` (`InternalError` 500), like [`NvStxError::kind`].
//!
//! The function takes an [`S3Resource`], not the S3 operation that §3.20's wording names. This crate is L0 and cannot
//! name `nv-stx-s3`'s operation type, so the protocol adapter maps its operation to the resource (SEAM-20 0.24). This
//! module renders no body and no header. The XML document, `Retry-After` and the request ID are the adapter's
//! (SEAM-07 §3.22).

use crate::NvStxError;
use crate::generated::kinds::ErrorKind;
use crate::generated::s3_mapping;
use crate::registry::CodeEntry;

/// The resource a `not_found` error is about (SEAM-20 §3.20 "by resource").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum S3Resource {
    /// An object key: `NoSuchKey`.
    Object,
    /// A bucket: `NoSuchBucket`.
    Bucket,
    /// A multipart upload: `NoSuchUpload`.
    Upload,
    /// An object version: `NoSuchVersion`.
    Version,
    /// A bucket's Object Lock configuration: `ObjectLockConfigurationNotFoundError`.
    ObjectLockConfiguration,
    /// An object's retention or legal hold: `NoSuchObjectLockConfiguration`.
    ObjectLockSetting,
    /// A request that names no S3 resource, such as ListBuckets. A `not_found` there is a defect and renders
    /// `InternalError` 500, never a success. The renderer adds nothing but the request ID and logs the code at
    /// `error!` (SEAM-20 0.24).
    Service,
}

impl S3Resource {
    /// Every resource, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::Object,
        Self::Bucket,
        Self::Upload,
        Self::Version,
        Self::ObjectLockConfiguration,
        Self::ObjectLockSetting,
        Self::Service,
    ];
}

/// When an S3 error response carries `Retry-After` (SEAM-20 §3.20 "Retry header" column; values per §3.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryAfterRule {
    /// Never.
    Never,
    /// Always.
    Always,
    /// Only when the error carries a known hint.
    WhenHintKnown,
}

/// The S3 rendering of one error: the SEAM-07 §3.23 code, its HTTP status and the `Retry-After` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct S3Mapping {
    /// The S3 error code, as in `<Code>`.
    pub code: &'static str,
    /// The HTTP status, 400-599.
    pub http: u16,
    /// When `Retry-After` is sent.
    pub retry_after: RetryAfterRule,
}

/// The S3 rendering of `err` for a request about `resource` (SEAM-20 §3.20).
pub fn to_s3(err: &NvStxError, resource: S3Resource) -> S3Mapping {
    match err.entry() {
        Some(entry) => to_s3_entry(entry, resource),
        // SEAM-20 INV-ERR-01: an unknown code renders as its kind, internal; never a success.
        None => of_kind(ErrorKind::Internal, resource),
    }
}

/// [`to_s3`] for a registry entry: its `s3` override, else its kind's default.
pub fn to_s3_entry(entry: &CodeEntry, resource: S3Resource) -> S3Mapping {
    let kind = of_kind(entry.kind(), resource);
    match entry.s3_override() {
        Some((code, http)) => S3Mapping {
            code,
            http,
            retry_after: kind.retry_after,
        },
        None => kind,
    }
}

/// A kind's default rendering (SEAM-20 §3.20); `not_found` by resource.
pub fn of_kind(kind: ErrorKind, resource: S3Resource) -> S3Mapping {
    match s3_mapping::kind_default(kind) {
        Some((code, http, retry_after)) => S3Mapping {
            code,
            http,
            retry_after,
        },
        None => {
            let (code, http) = s3_mapping::not_found(resource);
            S3Mapping {
                code,
                http,
                retry_after: RetryAfterRule::Never,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{entries, lookup_name};

    fn named(name: &str) -> S3Mapping {
        to_s3_entry(lookup_name(name).unwrap(), S3Resource::Object)
    }

    /// CT-ERR-04, the overrides: each documented code renders its §3.23 code and status, not its kind default.
    #[test]
    fn ct_err_04_overrides_render() {
        let m = named("S3_SIGNATURE_MISMATCH");
        assert_eq!((m.code, m.http), ("SignatureDoesNotMatch", 403));
        assert_eq!(
            named("S3_CHUNK_SIGNATURE_MISMATCH").code,
            "SignatureDoesNotMatch"
        );
        let m = named("S3_REQUEST_TIME_SKEWED");
        assert_eq!((m.code, m.http), ("RequestTimeTooSkewed", 403));
        let m = named("AUZ_CREDENTIAL_UNKNOWN");
        assert_eq!((m.code, m.http), ("InvalidAccessKeyId", 403));
        // concealment: an unknown and a revoked access key render identically
        assert_eq!(m, named("AUZ_CREDENTIAL_REVOKED"));
        let m = named("S3_MISSING_CONTENT_LENGTH");
        assert_eq!((m.code, m.http), ("MissingContentLength", 411));
        let m = named("S3_BODY_PROGRESS_TIMEOUT");
        assert_eq!((m.code, m.http), ("RequestTimeout", 400));
        // a code without an override keeps its kind default
        let m = named("S3_ANONYMOUS_REJECTED");
        assert_eq!((m.code, m.http), ("AccessDenied", 403));
    }

    /// CT-ERR-04, kind defaults: misdirection, and overload with `Retry-After`.
    #[test]
    fn ct_err_04_kind_defaults_render() {
        let m = named("NET_MISDIRECTED");
        assert_eq!((m.code, m.http), ("MisdirectedRequest", 421));
        let overloaded = entries()
            .find(|e| e.kind() == ErrorKind::Overloaded && e.s3_override().is_none())
            .unwrap();
        let m = to_s3_entry(overloaded, S3Resource::Object);
        assert_eq!(
            (m.code, m.http, m.retry_after),
            ("SlowDown", 503, RetryAfterRule::Always)
        );
    }

    /// CT-ERR-04, `not_found` by resource. PRESERVE: each resource renders its own code. DENY: no resource renders
    /// another's code, and `Service` renders `InternalError` 500, never 404 or a success (SEAM-20 0.24).
    #[test]
    fn ct_err_04_not_found_by_resource() {
        let want = [
            (S3Resource::Object, "NoSuchKey", 404),
            (S3Resource::Bucket, "NoSuchBucket", 404),
            (S3Resource::Upload, "NoSuchUpload", 404),
            (S3Resource::Version, "NoSuchVersion", 404),
            (
                S3Resource::ObjectLockConfiguration,
                "ObjectLockConfigurationNotFoundError",
                404,
            ),
            (
                S3Resource::ObjectLockSetting,
                "NoSuchObjectLockConfiguration",
                404,
            ),
            (S3Resource::Service, "InternalError", 500),
        ];
        assert_eq!(want.len(), S3Resource::ALL.len());
        for (r, code, http) in want {
            let m = of_kind(ErrorKind::NotFound, r);
            assert_eq!((m.code, m.http), (code, http), "{r:?}");
            for (other, other_code, _) in want {
                if other != r {
                    assert_ne!(m.code, other_code, "{r:?} renders {other:?}'s code");
                }
            }
        }
    }

    /// CT-ERR-04 with INV-ERR-06: a concealed refusal renders byte-identically to the own-scope one, for every
    /// resource.
    #[test]
    fn ct_err_04_concealed_codes_render_like_own_scope() {
        let concealed = lookup_name("ERR_CONCEALED_NOT_FOUND").unwrap();
        let denied = lookup_name("ERR_CONCEALED_DENIED").unwrap();
        assert!(concealed.s3_override().is_none() && denied.s3_override().is_none());
        for r in S3Resource::ALL {
            assert_eq!(to_s3_entry(concealed, r), of_kind(ErrorKind::NotFound, r));
            assert_eq!(
                to_s3_entry(denied, r),
                of_kind(ErrorKind::PermissionDenied, r)
            );
        }
    }

    /// INV-ERR-01: no code, override or resource renders a status below 400.
    #[test]
    fn ct_err_04_never_success() {
        for e in entries() {
            for r in S3Resource::ALL {
                assert!(to_s3_entry(e, r).http >= 400, "{}", e.name());
            }
        }
    }

    /// A code this build does not know renders as `internal`.
    #[test]
    fn unknown_code_is_internal_error() {
        let err = NvStxError::builder(crate::ErrorCode::registered(0x07, 0x7FFF)).build();
        assert!(err.entry().is_none());
        let m = to_s3(&err, S3Resource::Bucket);
        assert_eq!((m.code, m.http), ("InternalError", 500));
    }
}
