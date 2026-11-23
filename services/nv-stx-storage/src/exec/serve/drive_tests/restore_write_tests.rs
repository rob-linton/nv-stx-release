//! S4.18 T4-3f-2a item 4 (the SEAM-24 owner's rulings Q-S04-1 and Q-S04-2; nv-stx's Q-S05-2): the store half of a
//! restore's record staging on a real CP-014 pool. A record written by [`write_restored_on`] under its source RecordId
//! keeps that RecordId, and its read-back SEAM-04 `record_image_v1` is the source's own image byte for byte (the image
//! SHA-256 a signed inventory names), so the kernel's read-back oracle passes; its placement is PUT's rule over its
//! receipt. DENY: a source image of another check-block size reads back as another image (the oracle refuses it:
//! T4-3f-2e decides between a verbatim write and a physical check).

use super::*;

use nv_stx_encoded_store::store::{RecordWrite, Representation};
use nv_stx_format::record::{
    RecordHeaderV1, RecordKind, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv, record_image_v1,
};
use nv_stx_types::id::SecurityDomainId;

use crate::exec::serve::restore_write::write_restored_on;

fn source_header(scope: &StoreScope, rid: [u8; 16], stored: u64, block: u32) -> RecordHeaderV1 {
    RecordHeaderV1 {
        required_features: 0,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: 1,
        chunking_code: 0x0301,
        chunking_version: 1,
        checksum_code: 1,
        compression_code: 0x0101,
        compression_version: 1,
        encryption_code: 0x0201,
        encryption_version: 1,
        tenant: *scope.tenant.as_bytes(),
        namespace: *scope.namespace.as_bytes(),
        security_domain: [0x5D; 16],
        record_id: rid,
        allocation_id: [0; 16],
        allocation_generation: 0,
        segment_generation: 0,
        logical_length: stored,
        stored_length: stored,
        check_block_size: block,
        record_sequence: 0,
        staging_lease_id: [0; 16],
        tlvs: vec![Tlv {
            typ: TLV_PROFILE_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: [0x50u8; 16]
                .into_iter()
                .chain(1u64.to_le_bytes())
                .chain(1u16.to_le_bytes())
                .chain([0u8; 14])
                .collect(),
        }],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ct_bak_20_t43f2_a_restored_record_reads_back_with_its_source_image_on_a_real_pool() {
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (p0, a0) = ([0x92; 16], [0xA2; 16]);
    let (_root, s0) = real_pool("rst", p0, a0, &ids);
    let set = Arc::new(DriveSet::new(vec![s0], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: p0,
        allocations: vec![allocation(a0)],
        placement: None,
    }];
    set.bind_allocation(a0, p0).unwrap();
    let ctx = ctx();
    let scope = write_scopes(&pools, &ctx, CAP).unwrap().remove(0).1;
    let lease = StagingLeaseId::from_bytes([0x4C; 16]).unwrap();
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
    for (rid, block, same) in [([0x7A; 16], 4096, true), ([0x7B; 16], 65536, false)] {
        let h = source_header(&scope, rid, payload.len() as u64, block);
        let source = record_image_v1(&h, &payload).unwrap();
        let w = RecordWrite {
            record_id: RecordId::from_bytes(rid).unwrap(),
            kind: h.kind,
            security_domain: SecurityDomainId::from_bytes(h.security_domain).unwrap(),
            representation: Representation::of(&h),
            logical_length: h.logical_length,
            payload: &payload,
            tlvs: &h.tlvs,
            staging_lease: lease,
        };
        let out = write_restored_on(&*set, &scope, lease, &[w]).await.unwrap();
        assert_eq!(out.len(), 1);
        // SEAM-04 INV-PF-34: the source RecordId, never a new one
        assert_eq!(*out[0].receipt.record_id.as_bytes(), rid);
        assert_eq!(out[0].receipt.staging_lease_id, lease);
        // Q-S04-2: the read-back image is the source's when the pool's check-block size is the source's, else not
        assert_eq!(out[0].image == source, same, "block {block}");
        // SEAM-05 INV-IO-16: (Q-S05-2) PUT's placement rule over the copy's receipt
        let p = nv_stx_object_io::pipeline::publication::placement(&out[0].receipt, 1).unwrap();
        assert_eq!(p.pool_id, p0.to_vec());
        assert_eq!(
            p.allocation_generation,
            out[0].receipt.allocation_generation
        );
    }
}

/// (S4.18 T4-3f-2b item 2) The verify re-read's product read on a real CP-014 pool. ALLOW: a staged record's row (its
/// placement from the write's receipt) reads back with the image the write's own read-back returned. DENY: a row naming
/// another RecordId at that locator, a row with no placement, and a row of another namespace (no allocation of it on
/// the pool) read nothing: each is one of the codes the re-read counts as missing or changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ct_bak_20_t43f2b_the_verify_re_read_reads_a_staged_copy_back_on_a_real_pool() {
    use crate::exec::serve::restore_write::read_restored_on;
    use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (p0, a0) = ([0x93; 16], [0xA3; 16]);
    let (_root, s0) = real_pool("rrd", p0, a0, &ids);
    let set = Arc::new(DriveSet::new(vec![s0], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: p0,
        allocations: vec![allocation(a0)],
        placement: None,
    }];
    set.bind_allocation(a0, p0).unwrap();
    let ctx = ctx();
    let scope = write_scopes(&pools, &ctx, CAP).unwrap().remove(0).1;
    let lease = StagingLeaseId::from_bytes([0x4D; 16]).unwrap();
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let rid = [0x7C; 16];
    let h = source_header(&scope, rid, payload.len() as u64, 4096);
    let w = RecordWrite {
        record_id: RecordId::from_bytes(rid).unwrap(),
        kind: h.kind,
        security_domain: SecurityDomainId::from_bytes(h.security_domain).unwrap(),
        representation: Representation::of(&h),
        logical_length: h.logical_length,
        payload: &payload,
        tlvs: &h.tlvs,
        staging_lease: lease,
    };
    let out = write_restored_on(&*set, &scope, lease, &[w]).await.unwrap();
    let placement = nv_stx_object_io::pipeline::publication::placement(&out[0].receipt, 1).unwrap();
    let row = RecordDirectoryEntry {
        record_id: rid.to_vec(),
        security_domain: h.security_domain.to_vec(),
        stored_length: out[0].receipt.stored_length,
        placements: vec![placement],
        ..RecordDirectoryEntry::default()
    };
    let ns = *ctx.scope();
    let image = read_restored_on(&*set, &pools, &ns, &row).await.unwrap();
    assert_eq!(
        image, out[0].image,
        "ALLOW: the copy reads back with its image"
    );
    let gone = [
        nv_stx_errors::pf::PF_OWNERSHIP_MISMATCH,
        nv_stx_errors::pf::PF_CHECKSUM_MISMATCH,
        nv_stx_errors::pf::PF_TORN_RECORD,
    ];
    let other_rid = RecordDirectoryEntry {
        record_id: vec![0x7D; 16],
        ..row.clone()
    };
    let e = read_restored_on(&*set, &pools, &ns, &other_rid)
        .await
        .unwrap_err();
    assert!(gone.contains(&e), "another RecordId: {e}");
    let no_placement = RecordDirectoryEntry {
        placements: Vec::new(),
        ..row.clone()
    };
    assert_eq!(
        read_restored_on(&*set, &pools, &ns, &no_placement).await,
        Err(nv_stx_errors::pf::PF_OWNERSHIP_MISMATCH)
    );
    let other_ns = nv_stx_types::scope::NamespaceScope {
        tenant: ns.tenant,
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x0C; 16]).unwrap(),
    };
    assert_eq!(
        read_restored_on(&*set, &pools, &other_ns, &row).await,
        Err(nv_stx_errors::pf::PF_OWNERSHIP_MISMATCH),
        "DENY: no READ scope of another namespace"
    );
}
