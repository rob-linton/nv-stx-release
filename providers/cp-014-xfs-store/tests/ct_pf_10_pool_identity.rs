//! INV-PF-10 / INV-PF-42 unit half (SEAM-04 0.4 §3.4 pre-write row): the checks CP-014 runs before the first write
//! after a start or remount. Each refusal is paired with the accepted positive control on the same descriptor.
//! The descriptor is a real `POOL.desc` image: the golden fixture `pool-desc/v1/dev-pool.hex`, re-encoded with the
//! superblock fixture's fs UUID.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use nv_stx_cp_014_xfs_store::pool_identity::{
    IdentityMismatch, ObservedPool, PoolRegistration, XFS_SUPER_MAGIC, verify_pool_identity,
};
use nv_stx_encoded_store::pool::{Attachment, FabricTransport, Qualification};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::desc::{
    FlushProfile, PoolDescriptorV1, decode_pool_descriptor, encode_pool_descriptor,
};
use nv_stx_format::record::DecodeOptions;

/// fs UUID of the superblock fixture (fixtures/xfs-sb/README.md).
const FS_UUID: [u8; 16] = [
    0x3f, 0x1c, 0x2d, 0x4e, 0x5a, 0x6b, 0x4c, 0x7d, 0x8e, 0x9f, 0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5,
];
/// `statfs.f_type` of ext4, the boot filesystem a missing mount would expose.
const EXT4_SUPER_MAGIC: u64 = 0xEF53;

fn golden_pool() -> PoolDescriptorV1 {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/pf/pool-desc/v1/dev-pool.hex");
    let text = std::fs::read_to_string(&p).expect("golden POOL.desc fixture present");
    let bytes: Vec<u8> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split('#').next().unwrap().split_whitespace())
        .map(|t| u8::from_str_radix(t, 16).unwrap())
        .collect();
    let mut d = decode_pool_descriptor(&bytes, DecodeOptions::default()).expect("golden decodes");
    d.fs_uuid = FS_UUID;
    d
}

fn registration(d: &PoolDescriptorV1) -> PoolRegistration {
    PoolRegistration {
        cluster_id: d.cluster_id,
        node_id: d.node_id,
        pool_id: d.pool_id,
        fs_uuid: FS_UUID,
        attachment: Attachment::HostExported {
            transport: FabricTransport::Rdma,
        },
        pool_generation: None,
    }
}

fn observed(desc: Option<&[u8]>) -> ObservedPool<'_> {
    ObservedPool {
        statfs_type: XFS_SUPER_MAGIC,
        pool_root_mount_id: 101,
        mount_ref_mount_id: 101,
        fs_uuid: FS_UUID,
        descriptor: desc,
    }
}

fn reason(e: &NvStxError) -> IdentityMismatch {
    assert_eq!(e.code().name(), Some("PF_POOL_UNAVAILABLE"));
    *std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<IdentityMismatch>())
        .expect("typed source")
}

/// Positive control: the matching development-only pool is accepted and its descriptor returned.
#[test]
fn ct_pf_10_unit_matching_pool_is_accepted() {
    let d = golden_pool();
    assert_eq!(d.qualification, Qualification::DevelopmentOnly);
    let img = encode_pool_descriptor(&d).unwrap();
    let got = verify_pool_identity(&registration(&d), &observed(Some(&img))).unwrap();
    assert_eq!(got, d);
}

/// Each one-field mismatch refuses the pool with `PF_POOL_UNAVAILABLE` and the right reason, never a write.
#[test]
fn ct_pf_10_unit_pre_write_identity_refusals() {
    let d = golden_pool();
    let reg = registration(&d);
    let img = encode_pool_descriptor(&d).unwrap();
    let ok = observed(Some(&img));
    assert!(verify_pool_identity(&reg, &ok).is_ok(), "paired positive");

    // observed-side mismatches
    let cases: Vec<(ObservedPool<'_>, IdentityMismatch)> = vec![
        (
            ObservedPool {
                statfs_type: EXT4_SUPER_MAGIC,
                ..ok
            },
            IdentityMismatch::NotXfs,
        ),
        // missing mount: the pool root resolves on the parent filesystem
        (
            ObservedPool {
                mount_ref_mount_id: 25,
                ..ok
            },
            IdentityMismatch::MountMismatch,
        ),
        (
            ObservedPool {
                fs_uuid: [0x11; 16],
                ..ok
            },
            IdentityMismatch::FsUuid,
        ),
        (
            ObservedPool {
                descriptor: None,
                ..ok
            },
            IdentityMismatch::DescriptorAbsent,
        ),
    ];
    for (obs, want) in cases {
        assert_eq!(reason(&verify_pool_identity(&reg, &obs).unwrap_err()), want);
    }

    // a torn or corrupt descriptor
    let mut bad = img.clone();
    bad[100] ^= 0xFF;
    let e = verify_pool_identity(&reg, &observed(Some(&bad))).unwrap_err();
    assert_eq!(reason(&e), IdentityMismatch::DescriptorInvalid);
    let e = verify_pool_identity(&reg, &observed(Some(&img[..4095]))).unwrap_err();
    assert_eq!(reason(&e), IdentityMismatch::DescriptorInvalid);

    // descriptor-side mismatches (each a valid, re-encoded image)
    type Mutation = (fn(&mut PoolDescriptorV1), IdentityMismatch);
    let muts: [Mutation; 4] = [
        (|d| d.cluster_id[0] ^= 1, IdentityMismatch::Cluster),
        (|d| d.node_id[0] ^= 1, IdentityMismatch::Node),
        (|d| d.pool_id[0] ^= 1, IdentityMismatch::Pool),
        (|d| d.fs_uuid[0] ^= 1, IdentityMismatch::DescriptorFsUuid),
    ];
    for (m, want) in muts {
        let mut x = d.clone();
        m(&mut x);
        let img = encode_pool_descriptor(&x).unwrap();
        let e = verify_pool_identity(&reg, &observed(Some(&img))).unwrap_err();
        assert_eq!(reason(&e), want);
        // the reason is never rendered: the text equals that of a bare PF_POOL_UNAVAILABLE (SEAM-20 INV-ERR-05)
        assert_eq!(
            e.to_string(),
            NvStxError::builder(pf::PF_POOL_UNAVAILABLE)
                .build()
                .to_string()
        );
    }
}

/// INV-PF-42: a host-exported registration whose descriptor claims production is refused; the same production
/// descriptor on a DPU PCIe registration passes this check (paired positive), so the refusal is the attachment's.
#[test]
fn ct_pf_10_unit_host_exported_production_descriptor_refused() {
    let mut d = golden_pool();
    d.qualification = Qualification::Production;
    assert_ne!(d.flush_profile, FlushProfile::DevelopmentUnqualified);
    let img = encode_pool_descriptor(&d).unwrap();
    let reg = registration(&d);
    let e = verify_pool_identity(&reg, &observed(Some(&img))).unwrap_err();
    assert_eq!(reason(&e), IdentityMismatch::HostExportedProduction);

    let dpu = PoolRegistration {
        attachment: Attachment::DpuPcie,
        ..reg
    };
    let got = verify_pool_identity(&dpu, &observed(Some(&img))).unwrap();
    assert_eq!(got.qualification, Qualification::Production);
}

/// q192 G5: a registration from a Pool 0x08 record names `POOL.desc`'s generation. DENY: a record at another generation
/// (one below, one above) is refused `PoolGeneration`, the reason never rendered. ALLOW: the record at the descriptor's
/// generation is accepted, and a registration that names none (the catalog row) checks no generation.
#[test]
fn q192_ct_pf_10_unit_record_generation_mismatch_refused() {
    let d = golden_pool();
    let img = encode_pool_descriptor(&d).unwrap();
    let catalog = registration(&d);
    assert!(verify_pool_identity(&catalog, &observed(Some(&img))).is_ok());
    let record = PoolRegistration {
        pool_generation: Some(d.pool_generation),
        ..catalog
    };
    assert_eq!(
        verify_pool_identity(&record, &observed(Some(&img))).unwrap(),
        d
    );
    for g in [
        d.pool_generation.wrapping_sub(1),
        d.pool_generation.wrapping_add(1),
    ] {
        let other = PoolRegistration {
            pool_generation: Some(g),
            ..catalog
        };
        let e = verify_pool_identity(&other, &observed(Some(&img))).unwrap_err();
        assert_eq!(
            reason(&e),
            IdentityMismatch::PoolGeneration,
            "generation {g}"
        );
        assert_eq!(
            e.to_string(),
            NvStxError::builder(pf::PF_POOL_UNAVAILABLE)
                .build()
                .to_string()
        );
    }
}
