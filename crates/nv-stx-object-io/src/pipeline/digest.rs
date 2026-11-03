//! The pipeline digest of SEAM-05 §3.12 (0.3): `ObjectVersion.representation.pipeline_digest` (SEAM-03 §3.6.2,
//! alg 1 SHA-256, 32 bytes) over the bucket's pinned transform selection at publication.

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_types::canon::{Cbe, Writer};
use nv_stx_types::context::BucketContext;

/// SEAM-03's `pipeline_digest_alg` for SHA-256.
pub const PIPELINE_DIGEST_ALG: u32 = 1;

/// The domain label, NUL included (19 bytes).
const LABEL: &[u8] = b"nv-stx/pipeline/v1\0";

/// The exact bytes the digest covers: the label, `pipeline_generation` u64, the DM-CBE of `deduplication`,
/// `compression` and `encryption`, then `record_format_version` u16. The bucket ID and the bucket generation are not
/// inputs: two versions share a digest exactly when they were published under the same pinned pipeline.
pub fn pipeline_digest_input(bucket: &BucketContext, record_format_version: u16) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(LABEL);
    bucket.pipeline_generation.encode(&mut w);
    bucket.deduplication.encode(&mut w);
    bucket.compression.encode(&mut w);
    bucket.encryption.encode(&mut w);
    w.u16(record_format_version);
    w.into_bytes()
}

/// SHA-256 of [`pipeline_digest_input`].
// SEAM-05 INV-IO-53: the one producer of a version's pipeline digest; never a constant or a placeholder
pub fn pipeline_digest(bucket: &BucketContext, record_format_version: u16) -> [u8; 32] {
    let mut c = Context::new(&SHA256);
    c.update(&pipeline_digest_input(bucket, record_format_version));
    let d = c.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
    use nv_stx_types::id::{BucketEncryptionProfileId, BucketId, SecurityDomainId};
    use nv_stx_types::profile::Selection;

    fn ctx(
        bucket: u8,
        bucket_gen: u64,
        pipeline_gen: u64,
        profile: u8,
        domain: u8,
    ) -> BucketContext {
        BucketContext {
            bucket: BucketId::from_bytes([bucket; 16]).unwrap(),
            bucket_generation: BucketGeneration::new(bucket_gen).unwrap(),
            pipeline_generation: PipelineGeneration::new(pipeline_gen).unwrap(),
            deduplication: Selection::None,
            compression: Selection::None,
            encryption: BucketEncryptionSummary {
                id: BucketEncryptionProfileId::from_bytes([profile; 16]).unwrap(),
                mode: EncryptionSummary::None,
                security_domain: SecurityDomainId::from_bytes([domain; 16]).unwrap(),
            },
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// CT-IO-58 golden: the §3.12 example, independently computed from the text with Python `hashlib` over a
    /// hand-built 67-byte string (label, u64 1, 0x0001, 0x0001, [0x0E; 16], 0x0001, [0x0F; 16], u16 1).
    #[test]
    fn ct_io_58_golden_example() {
        let c = ctx(3, 1, 1, 0x0E, 0x0F);
        let input = pipeline_digest_input(&c, 1);
        assert_eq!(input.len(), 67);
        assert_eq!(
            hex(&input),
            "6e762d7374782f706970656c696e652f7631000000000000000001000100010e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e00010f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0001"
        );
        assert_eq!(
            hex(&pipeline_digest(&c, 1)),
            "358fa5741531a7db3104902914feadf56a0f9a8eecf8b6679e500228f9f48a14"
        );
        // a second independent point: pipeline generation 7
        assert_eq!(
            hex(&pipeline_digest(&ctx(3, 1, 7, 0x0E, 0x0F), 1)),
            "4491c439ea90fef71038c50777d3a6987a64343e1eed1c89f8b195ef24bda160"
        );
    }

    /// PRESERVE: bucket ID and bucket generation are not inputs.
    #[test]
    fn ct_io_58_same_pipeline_same_digest() {
        assert_eq!(
            pipeline_digest(&ctx(3, 1, 2, 0x0E, 0x0F), 1),
            pipeline_digest(&ctx(9, 5, 2, 0x0E, 0x0F), 1)
        );
    }

    /// DENY: every input changes the digest.
    #[test]
    fn ct_io_58_every_input_matters() {
        let base = pipeline_digest(&ctx(3, 1, 2, 0x0E, 0x0F), 1);
        assert_ne!(
            base,
            pipeline_digest(&ctx(3, 1, 3, 0x0E, 0x0F), 1),
            "pipeline generation"
        );
        assert_ne!(
            base,
            pipeline_digest(&ctx(3, 1, 2, 0x1E, 0x0F), 1),
            "encryption profile"
        );
        assert_ne!(
            base,
            pipeline_digest(&ctx(3, 1, 2, 0x0E, 0x1F), 1),
            "security domain"
        );
        assert_ne!(
            base,
            pipeline_digest(&ctx(3, 1, 2, 0x0E, 0x0F), 2),
            "record format version"
        );
        // a selected compression codec (lz4 block, SEAM-02 §3.11) changes it too
        use nv_stx_types::ArtifactDigest;
        use nv_stx_types::id::{PackageId, ReleaseId};
        use nv_stx_types::profile::{CodecSelection, ProviderRef};
        use nv_stx_types::repr::{COMPRESSION_LZ4, LZ4_BLOCK, ReprTag};
        let mut c = ctx(3, 1, 2, 0x0E, 0x0F);
        c.compression = Selection::Selected(
            CodecSelection::new(
                ProviderRef {
                    package: PackageId::from_bytes([0x21; 16]).unwrap(),
                    release: ReleaseId::from_bytes([0x22; 16]).unwrap(),
                    release_digest: ArtifactDigest::from_cbe([0x23; 32]),
                },
                ReprTag {
                    code: COMPRESSION_LZ4,
                    version: LZ4_BLOCK,
                },
            )
            .unwrap(),
        );
        assert_ne!(base, pipeline_digest(&c, 1), "compression selection");
    }
}
