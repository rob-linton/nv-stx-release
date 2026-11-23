//! WP-D2-05 task 2 PR-2: the two destination-grant writes (SEAM-14 §3.16; an owner-only bucket-admin op on the kernel
//! `BucketAdmin` path, XO ruling (A)): what a `Bucket` target's `CREATE_GRANT` / `REVOKE_GRANT` carries, in CP-019's
//! terms, and the `Completed` storage answers once CP-019 committed.
//!
//! A create's grant ID is minted here in storage (`ids::mint::<Storage, DestinationGrantKind>`, the
//! `STORAGE_PILOT_ISSUED` kind 0x00D8), never taken from the request; its bucket is the verified token's target (the
//! context's bucket) and its grantor the context's principal (CP-019 takes it from the scope).

use nv_stx_rpc::proto::exec as px;
use nv_stx_types::id::{BucketId, CommitId, DestinationGrantId, PrincipalId};

/// `CREATE_GRANT`'s release digest (`validate_target` admitted exactly 32 bytes); `None` for anything else.
pub(crate) fn release_digest(t: &px::BucketTarget) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(t.release_digest.as_slice()).ok()
}

/// (S3.9 1b) `CREATE_GRANT`'s source bucket and grantee (SEAM-08 `BucketTarget` tags 10 and 11): each `Ok(None)`
/// when empty, `Ok(Some(_))` for a 16-byte ID; `Err(())` for anything else (`validate_target` admitted only those, so
/// it is a structure fault, never read as none).
#[allow(clippy::result_unit_err)]
pub(crate) fn source_and_grantee(
    t: &px::BucketTarget,
) -> Result<(Option<BucketId>, Option<PrincipalId>), ()> {
    fn opt<T>(b: &[u8], from: impl Fn([u8; 16]) -> Option<T>) -> Result<Option<T>, ()> {
        if b.is_empty() {
            return Ok(None);
        }
        <[u8; 16]>::try_from(b)
            .ok()
            .and_then(from)
            .map(Some)
            .ok_or(())
    }
    Ok((
        opt(&t.grant_source_bucket, |b| BucketId::from_bytes(b).ok())?,
        opt(&t.grant_grantee, |b| PrincipalId::from_bytes(b).ok())?,
    ))
}

/// `REVOKE_GRANT`'s grant (`validate_target` admitted a 16-byte non-zero ID); `None` for anything else.
pub(crate) fn grant_of(t: &px::BucketTarget) -> Option<DestinationGrantId> {
    <[u8; 16]>::try_from(t.grant_id.as_slice())
        .ok()
        .and_then(|b| DestinationGrantId::from_bytes(b).ok())
}

/// The `Completed` of a committed grant write: the bucket, storage's commit and, for a create only, the minted grant
/// (SEAM-08 `BucketDone.grant_id`, present exactly for `CREATE_GRANT`).
pub(crate) fn completed(
    bucket: BucketId,
    commit_id: CommitId,
    created: Option<DestinationGrantId>,
) -> px::Completed {
    px::Completed {
        outcome: Some(px::Outcome {
            kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                bucket: bucket.as_bytes().to_vec(),
                commit_id: commit_id.as_bytes().to_vec(),
                grant_id: created.map(|g| g.as_bytes().to_vec()).unwrap_or_default(),
                document: Vec::new(),
                limits_generation: 0,
                object_lock: Vec::new(),
            })),
        }),
        audit: Some(px::AuditEvidence {
            required: false,
            persisted: Vec::new(),
        }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn target(digest: Vec<u8>, grant: Vec<u8>) -> px::BucketTarget {
        px::BucketTarget {
            op: px::BUCKET_OP_CREATE_GRANT,
            name: Vec::new(),
            bucket: vec![0x66; 16],
            document: Vec::new(),
            release_digest: digest,
            grant_id: grant,
            expected_generation: 0,
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }
    }

    /// S3.9 1b. PRESERVE: empty tags 10 and 11 read as none, and 16-byte IDs as themselves. DENY: any other length,
    /// and an all-zero ID, are a structure fault (never read as none).
    #[test]
    fn the_source_bucket_and_grantee_read_exactly() {
        let with = |s: Vec<u8>, g: Vec<u8>| px::BucketTarget {
            grant_source_bucket: s,
            grant_grantee: g,
            ..target(vec![0xD1; 32], vec![])
        };
        assert_eq!(source_and_grantee(&with(vec![], vec![])), Ok((None, None)));
        let (s, g) = source_and_grantee(&with(vec![0x41; 16], vec![0x50; 16])).unwrap();
        assert_eq!(s.map(|b| *b.as_bytes()), Some([0x41; 16]));
        assert_eq!(g.map(|p| *p.as_bytes()), Some([0x50; 16]));
        for bad in [vec![0x41; 15], vec![0x41; 17], vec![0; 16]] {
            assert!(source_and_grantee(&with(bad.clone(), vec![])).is_err());
            assert!(source_and_grantee(&with(vec![], bad)).is_err());
        }
    }

    /// PRESERVE: a 32-byte digest and a 16-byte grant read back as themselves. DENY: any other length, and an all-zero
    /// grant, read as nothing (a structure fault, never a default).
    #[test]
    fn the_target_arguments_read_exactly() {
        assert_eq!(
            release_digest(&target(vec![0xD1; 32], vec![])),
            Some([0xD1; 32])
        );
        for d in [vec![], vec![0xD1; 31], vec![0xD1; 33]] {
            assert_eq!(release_digest(&target(d, vec![])), None);
        }
        assert_eq!(
            grant_of(&target(vec![], vec![0xD8; 16])).map(|g| *g.as_bytes()),
            Some([0xD8; 16])
        );
        for g in [vec![], vec![0; 16], vec![0xD8; 15]] {
            assert!(grant_of(&target(vec![], g)).is_none());
        }
    }

    /// The minted grant is in `BucketDone` for a create only, and the answer passes the lb's structural check.
    #[test]
    fn a_create_answers_its_grant_and_a_revoke_none() {
        let b = BucketId::from_bytes([0x66; 16]).unwrap();
        let c = CommitId::from_bytes([0x77; 16]).unwrap();
        let g = DestinationGrantId::from_bytes([0xD8; 16]).unwrap();
        for (created, want) in [(Some(g), vec![0xD8; 16]), (None, vec![])] {
            let done = completed(b, c, created);
            let Some(px::outcome::Kind::Bucket(d)) =
                done.outcome.as_ref().and_then(|o| o.kind.as_ref())
            else {
                panic!("a Bucket outcome");
            };
            assert_eq!(d.grant_id, want);
            assert!(
                nv_stx_rpc::exec::validate_completed(
                    &done,
                    nv_stx_rpc::exec::TargetKind::Bucket,
                    &[]
                )
                .is_ok()
            );
        }
    }
}
