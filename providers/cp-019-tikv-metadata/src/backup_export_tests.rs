//! S4.18 T5-1: the export open, page and close over the in-memory double (a submodule of the ticket tests, whose double,
//! scopes and planting it reuses).
//!
//! - open ALLOW: the ExportRecord `Open` (the checkpoint's provenance, `T`, the lease, the requester), one audit row and
//!   the `0x0B` record (202, naming the export) commit together and the `Export` lease stays; a replay answers the first
//!   export, writes nothing and releases its lease.
//! - open DENY, each with nothing written and the lease released: a missing checkpoint or another namespace's
//!   (`ERR_CONCEALED_NOT_FOUND`), another policy's (concealed), a checkpoint not Accepted (`ERR_FAILED_PREREQUISITE`),
//!   XO R6 (`ERR_FEATURE_PLANNED`), another digest under the key, a scope of another actor.
//! - page: the namespace's current objects with their bucket names and inline versions, never another namespace's;
//!   a foreign resume point is refused; a closed export's page is `MD_LEASE_FENCED`.
//! - close: `Completed` records the digest and counts and releases the lease; a second close is `NotOpen`.

use super::*;
use crate::backup_export::{
    ExportClose, ExportFacts, ExportLeases, ExportOutcome, ExportRequest, close_export,
    export_page, open_export,
};
use nv_stx_metadata::authority::{
    BucketRecordKey, ExportRecordKey, ObjectHeadKey, ObjectVersionKey,
};
use nv_stx_metadata::records::backup_state::{BarrierBody, ExportRecord, ExportState, KIND_FULL};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ObjectHead, ObjectVersion, PublicVersionKind,
};
use nv_stx_types::id::{BucketId, ExportId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

impl ExportLeases for Mem {
    async fn register_export(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        _deadline: nv_stx_errors::Deadline,
    ) -> Result<NamespaceLease, MdError> {
        let ts = mem_tso();
        let mut id = [0xE7; 16];
        id[8..].copy_from_slice(&ts.to_be_bytes());
        let holder = InstanceRef {
            instance_id: vec![7; 16],
            generation: 1,
        };
        let row = namespace_lease(
            id,
            t.as_bytes(),
            n.as_bytes(),
            LeaseKind::Export,
            ts,
            0,
            300_000,
            holder,
        )?;
        let key = dg::lease_key(&id)?;
        self.insert_value(key.clone(), dg::encode_record(&key, &row, 1)?);
        Ok(NamespaceLease {
            lease_id: id,
            protected_ts: ts,
        })
    }
}

fn xp(x: u8) -> ExportId {
    ExportId::from_bytes([x; 16]).unwrap()
}

fn checkpoint_of(p: u8, c: u8, state: CheckpointState) -> Checkpoint {
    let accepted = state == CheckpointState::Accepted;
    Checkpoint {
        checkpoint_id: vec![c; 16],
        attempt: vec![c ^ 0xFF; 16],
        policy_id: vec![p; 16],
        seq: 1,
        kind: KIND_FULL,
        base_seq: 1,
        barrier: Some(BarrierBody {
            barrier_ts: 1_000,
            partitions: 1,
            last_order: vec![0],
        }),
        manifest_digest: accepted.then(|| vec![0xD9; 32]),
        state: state as i32,
        code: String::new(),
        bytes: accepted.then_some(10),
        accepted_commit_ts: accepted.then_some(1_500),
    }
}

/// Namespace `ns` with policy `p` and its checkpoint `c` in `state`.
fn with_checkpoint(ns: u8, p: u8, c: u8, state: CheckpointState) -> Mem {
    let mem = seeded(ns, p);
    let s = tscope(ns);
    plant(
        &mem,
        &s,
        CheckpointKey { checkpoint: ck(c) }.encode(&s).unwrap(),
        &checkpoint_of(p, c, state),
    );
    mem
}

fn ereq<'a>(p: u8, c: u8, x: u8, idem: &'a ProfileIdempotency) -> ExportRequest<'a> {
    ExportRequest {
        export: xp(x),
        checkpoint: ck(c),
        policy: pid(p),
        export_root: "pre/nvstx-exp/v1/xp/",
        idem,
    }
}

fn exported(
    mem: &Mem,
    s: &MetadataScope,
    p: u8,
    c: u8,
    x: u8,
    fp: u64,
) -> Result<crate::backup_export::OpenedExport, MdError> {
    let i = idem(fp, 0x11);
    block_on(open_export(mem, s, ereq(p, c, x, &i), |f: &ExportFacts| {
        assert_eq!((f.export, f.checkpoint, f.seq), (xp(x), ck(c), 1));
        Ok((draft(x), [x; 16]))
    }))
}

fn export_row(mem: &Mem, s: &MetadataScope, x: u8) -> Option<ExportRecord> {
    mem.get::<ExportRecord>(s, &ExportRecordKey { export: xp(x) })
        .map(|v| v.record)
}

#[test]
fn t51_open_writes_the_record_audit_and_idempotency_and_keeps_its_lease() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    let o = exported(&mem, &s, 1, 0xC1, 0x84, 9).unwrap();
    assert!(!o.replayed);
    assert_eq!(
        (o.export, o.checkpoint, o.seq, o.barrier_ts),
        (xp(0x84), ck(0xC1), 1, 1_000)
    );
    let e = export_row(&mem, &s, 0x84).unwrap();
    assert_eq!(e.state, ExportState::Open as i32);
    assert_eq!(
        (e.snapshot_ts, e.seq, e.barrier_ts),
        (o.snapshot_ts, 1, 1_000)
    );
    assert_eq!(e.requested_by, actor().as_bytes().to_vec());
    assert_eq!(e.export_root, "pre/nvstx-exp/v1/xp/");
    let i = idem(9, 0x11);
    let rec = mem
        .get::<IdempotencyRecord>(
            &s,
            &IdempotencyRecordKey {
                actor_id: *i.actor.as_bytes(),
                idem_key: idem_key_of(&i.key_fingerprint),
            },
        )
        .unwrap()
        .record;
    assert_eq!((rec.status, rec.resource_id), (202, vec![0x84; 16]));
    assert_eq!(leases(&mem), 1);
    // a replay answers the first export and releases its own lease
    let r = exported(&mem, &s, 1, 0xC1, 0x85, 9).unwrap();
    assert!(r.replayed);
    assert_eq!(r.export, xp(0x84));
    assert!(export_row(&mem, &s, 0x85).is_none());
    assert_eq!(leases(&mem), 1);
}

#[test]
fn t51_deny_open_writes_nothing_and_releases_the_lease() {
    let s = tscope(A);
    let code_of = |r: Result<crate::backup_export::OpenedExport, MdError>| r.unwrap_err().code();
    // a missing checkpoint
    let mem = seeded(A, 1);
    assert_eq!(
        code_of(exported(&mem, &s, 1, 0xC1, 0x84, 1)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert!(export_row(&mem, &s, 0x84).is_none());
    assert_eq!(leases(&mem), 0);
    // another policy's checkpoint
    let mem = with_checkpoint(A, 2, 0xC1, CheckpointState::Accepted);
    assert_eq!(
        code_of(exported(&mem, &s, 1, 0xC1, 0x84, 1)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // a checkpoint not accepted
    for state in [CheckpointState::Open, CheckpointState::Abandoned] {
        let mut c = checkpoint_of(1, 0xC1, state);
        if state == CheckpointState::Abandoned {
            c.code = "ERR_CANCELLED".into();
        }
        let mem = seeded(A, 1);
        plant(
            &mem,
            &s,
            CheckpointKey {
                checkpoint: ck(0xC1),
            }
            .encode(&s)
            .unwrap(),
            &c,
        );
        assert_eq!(
            code_of(exported(&mem, &s, 1, 0xC1, 0x84, 1)),
            err::ERR_FAILED_PREREQUISITE
        );
        assert!(export_row(&mem, &s, 0x84).is_none());
        assert_eq!(leases(&mem), 0);
    }
    // SEAM-24 INV-BAK-20: another namespace's checkpoint is not under this scope's key: concealed
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let other = tscope(B);
    plant(
        &mem,
        &other,
        BackupPolicyKey { policy: pid(1) }.encode(&other).unwrap(),
        &policy_row(1, STATE_ACTIVE),
    );
    assert_eq!(
        code_of(exported(&mem, &other, 1, 0xC1, 0x84, 1)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert!(export_row(&mem, &other, 0x84).is_none());
    assert_eq!(leases(&mem), 0);
    // another digest under the key
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    exported(&mem, &s, 1, 0xC1, 0x84, 3).unwrap();
    let i = idem(3, 0x12);
    let r = block_on(open_export(&mem, &s, ereq(1, 0xC1, 0x86, &i), |_| {
        Ok((draft(1), [1; 16]))
    }));
    assert_eq!(r.unwrap_err().code(), err::ERR_IDEMPOTENCY_KEY_REUSED);
    assert_eq!(leases(&mem), 1);
    // a scope of another actor
    let stranger = tscope_as(A, Some(PrincipalId::from_bytes([0x5B; 16]).unwrap()));
    assert_eq!(
        code_of(exported(&mem, &stranger, 1, 0xC1, 0x87, 4)),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
}

#[test]
fn t51_deny_open_of_a_namespace_with_records() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    let tag = |code| Some(ReprTag { code, version: 1 });
    let row = RecordDirectoryEntry {
        record_id: vec![0x22; 16],
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 5,
        stored_length: 4096,
        placements: vec![Placement {
            node_id: vec![0x4E; 16],
            pool_id: vec![0x50; 16],
            locator: vec![0xAA; 80],
            placement_generation: 1,
            allocation_generation: 1,
            flush_profile: 1,
            qualification: 2,
            writer_epoch: 1,
        }],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        ..Default::default()
    };
    let key = RecordDirectoryKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: RecordId::from_bytes([0x22; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    plant(&mem, &s, key, &row);
    let r = exported(&mem, &s, 1, 0xC1, 0x84, 1);
    assert_eq!(r.unwrap_err().code(), err::ERR_FEATURE_PLANNED);
    assert!(export_row(&mem, &s, 0x84).is_none());
    assert_eq!(leases(&mem), 0);
}

fn sha(b: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .to_vec()
}

/// Plants bucket `b` named `name` and its object `key` holding `payload` inline in `s`'s namespace.
fn plant_object(mem: &Mem, s: &MetadataScope, b: u8, name: &str, key: &str, payload: &[u8]) {
    use nv_stx_metadata::records::policy_state::{BucketState, Versioning};
    use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
    use nv_stx_types::id::{BucketEncryptionProfileId, SecurityDomainId};
    use nv_stx_types::profile::Selection;
    use nv_stx_types::{BucketContext, BucketEncryptionSummary, Cbe as _, EncryptionSummary};
    let bucket = BucketId::from_bytes([b; 16]).unwrap();
    let context = BucketContext {
        bucket,
        bucket_generation: BucketGeneration::new(5).unwrap(),
        pipeline_generation: PipelineGeneration::new(2).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes([0x0E; 16]).unwrap(),
            mode: EncryptionSummary::None,
            security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
        },
    };
    plant(
        mem,
        s,
        BucketRecordKey { bucket }.encode(s).unwrap(),
        &BucketRecord {
            bucket_id: vec![b; 16],
            name: name.as_bytes().to_vec(),
            owner_principal: vec![6; 16],
            created_at_ns: 1,
            versioning: Versioning::Unversioned as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 9,
            state: BucketState::Active as i32,
            context: context.to_cbe_vec(),
            ..BucketRecord::default()
        },
    );
    let k = ObjectKey::from_wire_bytes(key.as_bytes()).unwrap();
    let g = InternalGenerationId::from_bytes([key.len() as u8 | 0x40; 16]).unwrap();
    let len = u64::try_from(payload.len()).unwrap();
    let head_key = ObjectHeadKey {
        bucket,
        key: k.clone(),
    }
    .encode(s)
    .unwrap();
    plant(
        mem,
        s,
        head_key.clone(),
        &ObjectHead {
            current: g.as_bytes().to_vec(),
            current_kind: EntryKind::Object as i32,
            last_version_seq: 1,
            summary: Some(HeadSummary {
                logical_length: len,
                etag: vec![],
                last_modified_ns: 1,
                storage_class: 0,
                tso_ordered: false,
            }),
            head_revision: 1,
            last_commit_id: vec![0x99; 16],
            payload_inline: true,
            ..ObjectHead::default()
        },
    );
    // the head moves where the head-grouped placement stores it (its object's group), its value unchanged
    let stored = mem.snapshot().get(&head_key).cloned().unwrap();
    mem.remove_value(&head_key);
    mem.insert_value(
        crate::head_place::Placement::HEADS_GROUPED.store_key(head_key),
        stored,
    );
    plant(
        mem,
        s,
        ObjectVersionKey {
            bucket,
            key: k,
            generation: g,
        }
        .encode(s)
        .unwrap(),
        &ObjectVersion {
            generation: g.as_bytes().to_vec(),
            version_seq: 1,
            public_version: PublicVersionKind::Null as i32,
            kind: EntryKind::Object as i32,
            commit_id: vec![0x98; 16],
            committed_at_ns: 1_762_000_000_000_000_000,
            logical_length: len,
            etag: b"\"e\"".to_vec(),
            content_type: b"text/plain".to_vec(),
            policy_generation: 1,
            placement_generation: 1,
            owner_principal: vec![6; 16],
            representation: Some(nv_stx_metadata::records::publication::Representation {
                encryption_profile: vec![0x0E; 16],
                pipeline_digest_alg: 1,
                pipeline_digest: vec![0x37; 32],
                record_format_version: 1,
            }),
            payload_sha256: sha(payload),
            inline_payload: payload.to_vec(),
            ..ObjectVersion::default()
        },
    );
}

#[test]
fn t51_page_reads_the_namespaces_current_objects_only_and_close_ends_it() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    plant_object(&mem, &s, 0x0B, "photos", "a.txt", b"hello");
    plant_object(&mem, &s, 0x0B, "photos", "bb.txt", b"world!");
    // a neighbour's object, never read
    plant_object(&mem, &tscope(B), 0x0C, "theirs", "c.txt", b"secret");
    exported(&mem, &s, 1, 0xC1, 0x84, 1).unwrap();
    let p = block_on(export_page(&mem, &s, xp(0x84), None, 1, 1 << 20)).unwrap();
    assert_eq!(p.objects.len(), 1);
    assert_eq!(p.objects[0].bucket_name, b"photos".to_vec());
    assert_eq!(p.objects[0].key, b"a.txt".to_vec());
    assert_eq!(p.objects[0].version.inline_payload, b"hello".to_vec());
    let next = p.next.clone().unwrap();
    let p2 = block_on(export_page(&mem, &s, xp(0x84), Some(&next), 10, 1 << 20)).unwrap();
    assert_eq!(p2.objects.len(), 1);
    assert_eq!(p2.objects[0].key, b"bb.txt".to_vec());
    assert!(p2.next.is_none());
    // SEAM-03 INV-MD-07: a resume point of another namespace is refused
    let foreign = ObjectHeadKey {
        bucket: BucketId::from_bytes([0x0C; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"c.txt").unwrap(),
    }
    .encode(&tscope(B))
    .unwrap();
    assert_eq!(
        block_on(export_page(&mem, &s, xp(0x84), Some(&foreign), 10, 1 << 20))
            .unwrap_err()
            .code(),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
    // close: Completed, the lease released; a second close is NotOpen; the page is fenced
    let done = ExportOutcome::Completed {
        manifest_digest: [0xAB; 32],
        objects: 2,
        bytes: 11,
    };
    assert_eq!(
        block_on(close_export(&mem, &s, xp(0x84), done.clone())).unwrap(),
        ExportClose::Closed
    );
    let e = export_row(&mem, &s, 0x84).unwrap();
    assert_eq!(e.state, ExportState::Completed as i32);
    assert_eq!((e.objects, e.bytes), (Some(2), Some(11)));
    assert_eq!(leases(&mem), 0);
    assert_eq!(
        block_on(close_export(&mem, &s, xp(0x84), done)).unwrap(),
        ExportClose::NotOpen
    );
    assert_eq!(
        block_on(export_page(&mem, &s, xp(0x84), None, 10, 1 << 20))
            .unwrap_err()
            .code(),
        nv_stx_errors::md::MD_LEASE_FENCED
    );
}
