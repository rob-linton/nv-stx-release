//! q143 PR 3: a PutObject's permit digest under its bucket's "requires whole SHA-256" setting (SEAM-03 BucketRecord
//! field 12, answered as `PolicyStateAnswer` field 16 and carried in [`super::authz::Decided`]).
//!
//! The integrity choice stays nv-stx-lb's alone (SEAM-08 §3.14 rule 14, bit 18): storage stores the flag and does not
//! enforce it. In a bucket that requires the whole SHA-256 every PUT gets a SHA-256 permit, also for an
//! UNSIGNED-PAYLOAD client on a session that negotiated `permit.crc32c`, so storage computes and stores the whole-body
//! SHA-256 (the permit form signals it, q143 PR 1). A dispatch about to leave with any other digest is refused, never
//! downgraded to CRC-32C (nv-stx5's condition 5).

use nv_stx_errors::{ErrorCode, err};
use nv_stx_rpc::exec::{DIGEST_CRC32C, DIGEST_SHA256};

/// The permit digest of a PutObject: CRC-32C only on a session that negotiated bit 18 (`session_crc32c`), for evidence
/// the worker accepts (`crc32c_eligible`, `nv_stx_rpc::exec::crc32c_digest_eligible`), into a bucket that does not
/// require the whole SHA-256; SHA-256 otherwise.
pub(crate) fn put_permit_digest(
    session_crc32c: bool,
    crc32c_eligible: bool,
    requires_whole_sha256: bool,
) -> u32 {
    if session_crc32c && crc32c_eligible && !requires_whole_sha256 {
        DIGEST_CRC32C
    } else {
        DIGEST_SHA256
    }
}

/// The last check before a PutObject's `Dispatch`: in a bucket that requires the whole SHA-256 the permit digest is
/// SHA-256.
///
/// # Errors
/// `ERR_INTERNAL` (logged) when it is not: the PUT is refused before anything is sent, never stored with a CRC-32C
/// permit instead.
pub(crate) fn whole_sha256_held(
    requires_whole_sha256: bool,
    digest_alg: u32,
) -> Result<(), ErrorCode> {
    if requires_whole_sha256 && digest_alg != DIGEST_SHA256 {
        tracing::error!(
            digest_alg,
            "put: the bucket requires the whole SHA-256 and the permit is not SHA-256; refused, never downgraded"
        );
        return Err(err::ERR_INTERNAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ALLOW (unflagged, PRESERVE): an eligible UNSIGNED-PAYLOAD PUT on a bit-18 session keeps CRC-32C; anything less
    /// is SHA-256. Flagged: every combination is SHA-256, the eligible bit-18 one included.
    #[test]
    fn q143_a_flagged_buckets_put_always_gets_a_sha256_permit() {
        assert_eq!(put_permit_digest(true, true, false), DIGEST_CRC32C);
        for (session, eligible) in [(true, false), (false, true), (false, false)] {
            assert_eq!(put_permit_digest(session, eligible, false), DIGEST_SHA256);
        }
        for (session, eligible) in [(true, true), (true, false), (false, true), (false, false)] {
            assert_eq!(
                put_permit_digest(session, eligible, true),
                DIGEST_SHA256,
                "{session} {eligible}"
            );
        }
    }

    /// DENY (fail closed): a flagged bucket's PUT about to leave with a CRC-32C (or unknown) permit is refused, never
    /// downgraded. ALLOW: the flagged SHA-256 permit, and an unflagged bucket's CRC-32C one.
    #[test]
    fn q143_a_flagged_bucket_refuses_a_permit_that_is_not_sha256() {
        assert_eq!(
            whole_sha256_held(true, DIGEST_CRC32C),
            Err(err::ERR_INTERNAL)
        );
        assert_eq!(whole_sha256_held(true, 0), Err(err::ERR_INTERNAL));
        assert_eq!(whole_sha256_held(true, DIGEST_SHA256), Ok(()));
        assert_eq!(whole_sha256_held(false, DIGEST_CRC32C), Ok(()));
        assert_eq!(whole_sha256_held(false, DIGEST_SHA256), Ok(()));
    }
}
