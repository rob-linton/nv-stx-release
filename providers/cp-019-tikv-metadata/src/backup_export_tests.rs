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
//! - S4.18 T5-1b: an unencrypted pool-record namespace opens, an encrypted one does not; a versioned bucket exports its
//!   current versions only, delete markers counted once across pages and never exported; the size pass counts objects
//!   over the limit at `T` (exactly at it is not over); a lease fenced between pages, another namespace's export record
//!   and a snapshot below the lease floor are `MD_LEASE_FENCED` (or a scope violation) before any pinned read; a
//!   version published after the open is not seen at `T`.

use super::*;
use crate::backup_export::{
    ExportClose, ExportFacts, ExportLeases, ExportOutcome, ExportRequest, close_export,
    export_leased, export_oversize, export_page, export_snapshot, open_export,
};
use nv_stx_metadata::authority::NamespaceKey as _;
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
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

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

/// S4.18 T5-1b (XO R6 narrowed for the export: unencrypted pool records are read through the GET engine). ALLOW: a
/// namespace with a live unencrypted (`none`, unkeyed) record opens its export. DENY at open, each with nothing written
/// and the lease released (until T5-1c): a live record encrypted with a non-`none` code, one with `none` but a key
/// reference, and any SupersedingEnvelope `0x26` row.
#[test]
fn t51b_open_refuses_encrypted_records_and_allows_unencrypted_pool_records() {
    let s = tscope(A);
    // ALLOW: an unencrypted replica record (r6_entry: encryption 0x0201 none, no key_ref)
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    plant(&mem, &s, r6_key(&s), &r6_entry());
    let o = exported(&mem, &s, 1, 0xC1, 0x84, 1).unwrap();
    assert!(!o.replayed);
    assert_eq!(
        export_row(&mem, &s, 0x84).unwrap().state,
        ExportState::Open as i32
    );
    assert_eq!(leases(&mem), 1);
    // DENY: encrypted, keyed (a row naming no encryption does not even encode: the 0x22 codec refuses it, so the export's
    // fail-closed reading of one is not reachable from a planted row)
    let mut encrypted = r6_entry();
    encrypted
        .representation
        .as_mut()
        .unwrap()
        .encryption
        .as_mut()
        .unwrap()
        .code = 0x0203;
    let keyed = RecordDirectoryEntry {
        key_ref: vec![0x4B; 96],
        ..r6_entry()
    };
    for (why, row) in [("encrypted", encrypted), ("keyed", keyed)] {
        let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
        plant(&mem, &s, r6_key(&s), &row);
        let r = exported(&mem, &s, 1, 0xC1, 0x84, 1);
        assert_eq!(r.unwrap_err().code(), err::ERR_FEATURE_PLANNED, "{why}");
        assert!(export_row(&mem, &s, 0x84).is_none(), "{why}");
        assert_eq!(leases(&mem), 0, "{why}");
    }
    // DENY: a SupersedingEnvelope 0x26 row (record_id ‖ key_id ‖ inverted version) beside an unencrypted record
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    plant(&mem, &s, r6_key(&s), &r6_entry());
    let mut k = ScopeHeader::namespace(&[1; 16], &[A; 16])
        .unwrap()
        .family(FAMILY_SUPERSEDING_ENVELOPE);
    k.extend([0x26; 16]);
    k.extend([0x27; 16]);
    k.extend((!3u64).to_be_bytes());
    mem.insert_value(k, vec![0; 8]);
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

// ---- S4.18 T5-1b ----

const FENCED: nv_stx_errors::ErrorCode = nv_stx_errors::md::MD_LEASE_FENCED;

fn gen_of(n: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([n; 16]).unwrap()
}

/// What a planted version carries.
#[derive(Clone, Copy)]
enum Body<'a> {
    /// Inline bytes.
    Inline(&'a [u8]),
    /// Pool records of this logical length (a manifest root, no inline bytes).
    Pool(u64),
    /// A delete marker.
    Marker,
}

fn manifest_root() -> nv_stx_metadata::records::publication::ManifestRootRef {
    nv_stx_metadata::records::publication::ManifestRootRef {
        manifest_id: vec![0x3F; 16],
        page_count: 1,
        root_digest: vec![0x3E; 32],
        page_format_version: 1,
    }
}

/// Plants bucket `b` named `name` in `s`'s namespace, versioned or not.
fn plant_bucket(mem: &Mem, s: &MetadataScope, b: u8, name: &str, versioned: bool) {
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
            versioning: if versioned {
                Versioning::Enabled as i32
            } else {
                Versioning::Unversioned as i32
            },
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 9,
            state: BucketState::Active as i32,
            context: context.to_cbe_vec(),
            ..BucketRecord::default()
        },
    );
}

/// Plants version `g` of `key` in bucket `b` carrying `body`, of public kind `public`.
fn plant_version(
    mem: &Mem,
    s: &MetadataScope,
    b: u8,
    key: &str,
    g: InternalGenerationId,
    public: PublicVersionKind,
    body: Body<'_>,
) {
    let (kind, len, inline, root, digest) = match body {
        Body::Inline(p) => (EntryKind::Object, p.len() as u64, p.to_vec(), None, sha(p)),
        Body::Pool(len) => (
            EntryKind::Object,
            len,
            Vec::new(),
            Some(manifest_root()),
            vec![0x5A; 32],
        ),
        Body::Marker => (EntryKind::DeleteMarker, 0, Vec::new(), None, Vec::new()),
    };
    plant(
        mem,
        s,
        ObjectVersionKey {
            bucket: BucketId::from_bytes([b; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(key.as_bytes()).unwrap(),
            generation: g,
        }
        .encode(s)
        .unwrap(),
        &ObjectVersion {
            generation: g.as_bytes().to_vec(),
            version_seq: 1,
            public_version: public as i32,
            kind: kind as i32,
            commit_id: vec![0x98; 16],
            committed_at_ns: 1_762_000_000_000_000_000,
            logical_length: len,
            policy_generation: 1,
            placement_generation: 1,
            owner_principal: vec![6; 16],
            representation: Some(nv_stx_metadata::records::publication::Representation {
                encryption_profile: vec![0x0E; 16],
                pipeline_digest_alg: 1,
                pipeline_digest: vec![0x37; 32],
                record_format_version: 1,
            }),
            payload_sha256: digest,
            inline_payload: inline,
            manifest_root: root,
            ..ObjectVersion::default()
        },
    );
}

/// Plants the head of `key` in bucket `b` naming `g` (carrying `body`) as current, where the head-grouped placement
/// stores it.
fn plant_head(
    mem: &Mem,
    s: &MetadataScope,
    b: u8,
    key: &str,
    g: InternalGenerationId,
    body: Body<'_>,
) {
    let (kind, len, inline, root) = match body {
        Body::Inline(p) => (EntryKind::Object, p.len() as u64, true, None),
        Body::Pool(len) => (EntryKind::Object, len, false, Some(manifest_root())),
        Body::Marker => (EntryKind::DeleteMarker, 0, false, None),
    };
    let head_key = ObjectHeadKey {
        bucket: BucketId::from_bytes([b; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(key.as_bytes()).unwrap(),
    }
    .encode(s)
    .unwrap();
    plant(
        mem,
        s,
        head_key.clone(),
        &ObjectHead {
            current: g.as_bytes().to_vec(),
            current_kind: kind as i32,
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
            payload_inline: inline,
            manifest_root: root,
            ..ObjectHead::default()
        },
    );
    let stored = mem.snapshot().get(&head_key).cloned().unwrap();
    mem.remove_value(&head_key);
    mem.insert_value(
        crate::head_place::Placement::HEADS_GROUPED.store_key(head_key),
        stored,
    );
}

/// Plants `key`'s current version `g` and its head.
fn plant_current(
    mem: &Mem,
    s: &MetadataScope,
    b: u8,
    key: &str,
    g: InternalGenerationId,
    public: PublicVersionKind,
    body: Body<'_>,
) {
    plant_version(mem, s, b, key, g, public, body);
    plant_head(mem, s, b, key, g, body);
}

/// The double seen at the export's `T`: a pinned read at `at` answers the rows as they stood when [`AtT::freeze`] ran
/// (TiKV's MVCC at `T`), a fresh read the rows now; pinned reads are counted.
struct AtT<'a> {
    mem: &'a Mem,
    at: u64,
    frozen: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    pinned: AtomicUsize,
}

impl<'a> AtT<'a> {
    fn freeze(mem: &'a Mem, at: u64) -> Self {
        Self {
            mem,
            at,
            frozen: mem.snapshot(),
            pinned: AtomicUsize::new(0),
        }
    }
    fn pinned(&self) -> usize {
        self.pinned.load(AtomicOrdering::SeqCst)
    }
}

impl SnapshotSource for AtT<'_> {
    type Raw = MapSnap;
    async fn raw_snapshot(&self, at: Option<u64>) -> Result<(u64, MapSnap), MdError> {
        match at {
            Some(ts) => {
                self.pinned.fetch_add(1, AtomicOrdering::SeqCst);
                let rows = if ts == self.at {
                    self.frozen.clone()
                } else {
                    self.mem.snapshot()
                };
                Ok((ts, MapSnap(rows)))
            }
            None => Ok((mem_tso(), MapSnap(self.mem.snapshot()))),
        }
    }
}

/// The open export `x` of namespace `A` (policy 1, checkpoint 0xC1) over `mem`, and its `T`.
fn open_a(mem: &Mem, x: u8) -> u64 {
    exported(mem, &tscope(A), 1, 0xC1, x, u64::from(x))
        .unwrap()
        .snapshot_ts
}

/// Releases export `x`'s lease row (a GC coordinator fencing it).
fn fence(mem: &Mem, s: &MetadataScope, x: u8) {
    let e = export_row(mem, s, x).unwrap();
    let id: [u8; 16] = e.snapshot_lease.as_slice().try_into().unwrap();
    mem.remove_value(&dg::lease_key(&id).unwrap());
}

/// SEAM-24 Q2 (nv-stx5's test): a versioned bucket with two versions of `v` and a key `d` whose current entry is a delete
/// marker exports exactly `v`'s current version (by its generation) and the null-version object `n`; the marker is
/// counted, not exported. Paged one object at a time, and with a page that stops before an object that does not fit, the
/// marker is counted exactly once across the pages.
#[test]
fn t51b_versioned_bucket_exports_only_current_versions_and_counts_delete_markers() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    plant_bucket(&mem, &s, 0x0B, "vers", true);
    plant_version(
        &mem,
        &s,
        0x0B,
        "v",
        gen_of(0x61),
        PublicVersionKind::Versioned,
        Body::Inline(b"old"),
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "v",
        gen_of(0x62),
        PublicVersionKind::Versioned,
        Body::Pool(5_000),
    );
    plant_version(
        &mem,
        &s,
        0x0B,
        "d",
        gen_of(0x63),
        PublicVersionKind::Versioned,
        Body::Inline(b"gone"),
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "d",
        gen_of(0x64),
        PublicVersionKind::Versioned,
        Body::Marker,
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "n",
        gen_of(0x65),
        PublicVersionKind::Null,
        Body::Inline(b"x"),
    );
    open_a(&mem, 0x84);
    let p = block_on(export_page(&mem, &s, xp(0x84), None, 10, 1 << 20)).unwrap();
    let keys: Vec<&[u8]> = p.objects.iter().map(|o| o.key.as_slice()).collect();
    assert_eq!(keys, [b"n".as_slice(), b"v".as_slice()]);
    assert_eq!(p.skipped_delete_markers, 1);
    assert!(p.next.is_none());
    let v = &p.objects[1];
    assert_eq!(v.generation, gen_of(0x62));
    assert_eq!(v.bucket, BucketId::from_bytes([0x0B; 16]).unwrap());
    assert_eq!(
        v.version.public_version,
        PublicVersionKind::Versioned as i32
    );
    assert!(v.version.manifest_root.is_some() && v.version.inline_payload.is_empty());
    assert_eq!(v.version.logical_length, 5_000);
    assert_eq!(
        p.objects[0].version.public_version,
        PublicVersionKind::Null as i32
    );
    // one object a page: the marker (before `n`) is counted on the first page only
    let p1 = block_on(export_page(&mem, &s, xp(0x84), None, 1, 1 << 20)).unwrap();
    let p2 = block_on(export_page(
        &mem,
        &s,
        xp(0x84),
        p1.next.as_deref(),
        1,
        1 << 20,
    ))
    .unwrap();
    // the page that took the last object at the limit names it as the resume point; the next page is empty and last
    let p3 = block_on(export_page(
        &mem,
        &s,
        xp(0x84),
        p2.next.as_deref(),
        1,
        1 << 20,
    ))
    .unwrap();
    assert_eq!(
        (p1.objects.len(), p2.objects.len(), p3.objects.len()),
        (1, 1, 0)
    );
    assert_eq!(
        (
            p1.skipped_delete_markers,
            p2.skipped_delete_markers,
            p3.skipped_delete_markers
        ),
        (1, 0, 0)
    );
    assert!(p3.next.is_none());

    // a page that stops before an object that does not fit: the marker between is counted by the next page only
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    plant_bucket(&mem, &s, 0x0B, "vers", true);
    plant_current(
        &mem,
        &s,
        0x0B,
        "a",
        gen_of(0x71),
        PublicVersionKind::Versioned,
        Body::Pool(1_000),
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "b",
        gen_of(0x72),
        PublicVersionKind::Versioned,
        Body::Marker,
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "c",
        gen_of(0x73),
        PublicVersionKind::Versioned,
        Body::Pool(1_000),
    );
    open_a(&mem, 0x85);
    let p1 = block_on(export_page(&mem, &s, xp(0x85), None, 10, 1_500)).unwrap();
    assert_eq!(p1.objects.len(), 1);
    assert_eq!(p1.skipped_delete_markers, 0);
    let p2 = block_on(export_page(
        &mem,
        &s,
        xp(0x85),
        p1.next.as_deref(),
        10,
        1_500,
    ))
    .unwrap();
    assert_eq!(p2.objects.len(), 1);
    assert_eq!(p2.objects[0].key, b"c".to_vec());
    assert_eq!(p2.skipped_delete_markers, 1);
    assert!(p2.next.is_none());
}

/// nv-stx5 Q1 (a) / follow-up (1): the size pass at the export's `T`. DENY: an object one byte over the limit counts;
/// ALLOW: exactly at the limit does not; delete markers and objects the caller skips are not counted; a closed export's
/// pass is fenced.
#[test]
fn t51b_size_pass_counts_objects_over_the_limit_at_the_export_snapshot() {
    const LIMIT: u64 = 900_000;
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    plant_bucket(&mem, &s, 0x0B, "data", false);
    plant_current(
        &mem,
        &s,
        0x0B,
        "at",
        gen_of(0x41),
        PublicVersionKind::Null,
        Body::Pool(LIMIT),
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "over",
        gen_of(0x42),
        PublicVersionKind::Null,
        Body::Pool(LIMIT + 1),
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "small",
        gen_of(0x43),
        PublicVersionKind::Null,
        Body::Inline(b"s"),
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "gone",
        gen_of(0x44),
        PublicVersionKind::Null,
        Body::Marker,
    );
    open_a(&mem, 0x84);
    let none = |_: &[u8], _: &[u8]| false;
    // DENY: one byte over
    assert_eq!(
        block_on(export_oversize(&mem, &s, xp(0x84), LIMIT, none)).unwrap(),
        1
    );
    // ALLOW: exactly at the limit is not over
    assert_eq!(
        block_on(export_oversize(&mem, &s, xp(0x84), LIMIT + 1, none)).unwrap(),
        0
    );
    // an object the caller skips (storage's destination repository keys) is not counted
    let skip_over = |b: &[u8], k: &[u8]| b == b"data" && k == b"over";
    assert_eq!(
        block_on(export_oversize(&mem, &s, xp(0x84), LIMIT, skip_over)).unwrap(),
        0
    );
    // closed: fenced
    block_on(close_export(
        &mem,
        &s,
        xp(0x84),
        ExportOutcome::Failed {
            code: "ERR_LIMIT_EXCEEDED".into(),
        },
    ))
    .unwrap();
    assert_eq!(
        block_on(export_oversize(&mem, &s, xp(0x84), LIMIT, none))
            .unwrap_err()
            .code(),
        FENCED
    );
}

/// S4.18 T5-1b (nv-stx5's SEAM-24 ruling, 22 November 2026: both size refusals the same): the close storage makes for
/// a refused export (the over-4 MiB size pass and the manifest-capacity precheck alike) moves the record `Failed` with
/// `ERR_LIMIT_EXCEEDED` and releases its `Export` lease, so the safe-point pin is gone (the lease row removed, none
/// left); nothing else is written; and an immediate second export of the namespace opens (its own lease) and reads.
#[test]
fn t51b_a_size_refusal_closes_failed_releases_the_lease_and_a_new_export_is_admitted() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    plant_bucket(&mem, &s, 0x0B, "data", false);
    plant_current(
        &mem,
        &s,
        0x0B,
        "small",
        gen_of(0x43),
        PublicVersionKind::Null,
        Body::Inline(b"s"),
    );
    open_a(&mem, 0x84);
    assert_eq!(leases(&mem), 1);
    let first = export_row(&mem, &s, 0x84).unwrap();
    let lease: [u8; 16] = first.snapshot_lease.as_slice().try_into().unwrap();
    let before = mem.snapshot().len();
    assert_eq!(
        block_on(close_export(
            &mem,
            &s,
            xp(0x84),
            ExportOutcome::Failed {
                code: "ERR_LIMIT_EXCEEDED".into(),
            },
        ))
        .unwrap(),
        ExportClose::Closed
    );
    let failed = export_row(&mem, &s, 0x84).unwrap();
    assert_eq!(failed.state, ExportState::Failed as i32);
    assert_eq!(failed.code, "ERR_LIMIT_EXCEEDED");
    assert_eq!(failed.manifest_digest, None);
    // the lease row is gone (no pin holds the safe point), and nothing else was written: the record moved in place
    assert!(!mem.snapshot().contains_key(&dg::lease_key(&lease).unwrap()));
    assert_eq!(leases(&mem), 0);
    assert_eq!(mem.snapshot().len(), before - 1);
    // the refused export reads nothing more
    let none = |_: &[u8], _: &[u8]| false;
    assert_eq!(
        block_on(export_oversize(&mem, &s, xp(0x84), 1, none))
            .unwrap_err()
            .code(),
        FENCED
    );
    // ALLOW: a second export of the namespace opens at once, holds its own lease and reads
    open_a(&mem, 0x85);
    assert_eq!(leases(&mem), 1);
    assert_eq!(
        export_row(&mem, &s, 0x85).unwrap().state,
        ExportState::Open as i32
    );
    assert_eq!(
        block_on(export_oversize(&mem, &s, xp(0x85), 1, none)).unwrap(),
        0
    );
}

/// nv-stx5 design (d): a lease fenced between pages. The first page reads; once the lease row is gone, the next page,
/// the snapshot the GET engine would read in, the size pass and the lease re-check are each `MD_LEASE_FENCED`, never a
/// short or empty answer, and no pinned read is made for them.
#[test]
fn t51b_deny_a_lease_fenced_between_pages() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    plant_bucket(&mem, &s, 0x0B, "data", false);
    plant_current(
        &mem,
        &s,
        0x0B,
        "a",
        gen_of(0x41),
        PublicVersionKind::Null,
        Body::Pool(10),
    );
    plant_current(
        &mem,
        &s,
        0x0B,
        "b",
        gen_of(0x42),
        PublicVersionKind::Null,
        Body::Pool(10),
    );
    let at = open_a(&mem, 0x84);
    let p1 = block_on(export_page(&mem, &s, xp(0x84), None, 1, 1 << 20)).unwrap();
    assert_eq!(p1.objects.len(), 1);
    assert_eq!(block_on(export_leased(&mem, &s, xp(0x84))).unwrap(), at);
    fence(&mem, &s, 0x84);
    let src = AtT::freeze(&mem, at);
    let after = p1.next.clone();
    assert_eq!(
        block_on(export_page(
            &src,
            &s,
            xp(0x84),
            after.as_deref(),
            1,
            1 << 20
        ))
        .unwrap_err()
        .code(),
        FENCED
    );
    assert_eq!(
        block_on(export_snapshot(&src, &s, xp(0x84)))
            .err()
            .unwrap()
            .code(),
        FENCED
    );
    assert_eq!(
        block_on(export_oversize(
            &src,
            &s,
            xp(0x84),
            1,
            |_: &[u8], _: &[u8]| false
        ))
        .unwrap_err()
        .code(),
        FENCED
    );
    assert_eq!(
        block_on(export_leased(&src, &s, xp(0x84)))
            .unwrap_err()
            .code(),
        FENCED
    );
    assert_eq!(src.pinned(), 0, "a fenced export read at T");
}

/// nv-stx5 design (b)/(d): another namespace's ExportRecord is refused before any read at `T`. Namespace B naming A's
/// export finds nothing under its own key (fenced); B planting a copy of A's record under its key is refused on the
/// lease's owner (A's lease is not B's); neither makes a pinned read.
#[test]
fn t51b_deny_another_namespaces_export_record_before_any_read() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    plant_bucket(&mem, &s, 0x0B, "data", false);
    plant_current(
        &mem,
        &s,
        0x0B,
        "a",
        gen_of(0x41),
        PublicVersionKind::Null,
        Body::Pool(10),
    );
    let at = open_a(&mem, 0x84);
    let b = tscope(B);
    let src = AtT::freeze(&mem, at);
    assert_eq!(
        block_on(export_snapshot(&src, &b, xp(0x84)))
            .err()
            .unwrap()
            .code(),
        FENCED
    );
    assert_eq!(
        block_on(export_page(&src, &b, xp(0x84), None, 10, 1 << 20))
            .unwrap_err()
            .code(),
        FENCED
    );
    assert_eq!(
        block_on(export_oversize(
            &src,
            &b,
            xp(0x84),
            1,
            |_: &[u8], _: &[u8]| false
        ))
        .unwrap_err()
        .code(),
        FENCED
    );
    // a copy of A's record under B's key names A's lease: refused on its owner
    let copy = export_row(&mem, &s, 0x84).unwrap();
    plant(
        &mem,
        &b,
        ExportRecordKey { export: xp(0x84) }.encode(&b).unwrap(),
        &copy,
    );
    let src = AtT::freeze(&mem, at);
    assert_eq!(
        block_on(export_snapshot(&src, &b, xp(0x84)))
            .err()
            .unwrap()
            .code(),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
    assert_eq!(src.pinned(), 0, "another namespace's export read at T");
}

/// nv-stx (SEAM-03) C5: a snapshot at a timestamp below the lease floor is refused. A SafePoint at or above the lease's
/// protected `T` (TiKV answers EMPTY there) fences the export, and an ExportRecord whose `T` is below the timestamp its
/// lease protects is fenced; neither makes a pinned read. ALLOW: the record's own `T` under its live lease opens at `T`.
#[test]
fn t51b_deny_a_snapshot_below_the_lease_floor() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    plant_bucket(&mem, &s, 0x0B, "data", false);
    plant_current(
        &mem,
        &s,
        0x0B,
        "a",
        gen_of(0x41),
        PublicVersionKind::Null,
        Body::Pool(10),
    );
    let at = open_a(&mem, 0x84);
    // ALLOW: at T
    let src = AtT::freeze(&mem, at);
    let (ts, _) = block_on(export_snapshot(&src, &s, xp(0x84))).unwrap();
    assert_eq!((ts, src.pinned()), (at, 1));
    // DENY: the record's T below the timestamp its lease protects
    let mut low = export_row(&mem, &s, 0x84).unwrap();
    let original = low.clone();
    low.snapshot_ts = at - 1;
    let key = ExportRecordKey { export: xp(0x84) }.encode(&s).unwrap();
    plant(&mem, &s, key.clone(), &low);
    let src = AtT::freeze(&mem, at - 1);
    assert_eq!(
        block_on(export_snapshot(&src, &s, xp(0x84)))
            .err()
            .unwrap()
            .code(),
        FENCED
    );
    assert_eq!(
        block_on(export_page(&src, &s, xp(0x84), None, 10, 1 << 20))
            .unwrap_err()
            .code(),
        FENCED
    );
    assert_eq!(src.pinned(), 0);
    plant(&mem, &s, key, &original);
    // DENY: the GC safe point reached the lease's T
    let sp = dg::safe_point_key().unwrap();
    let body = nv_stx_metadata::records::deployment_gc::SafePoint {
        safe_point_ts: at,
        coordinator_epoch: 1,
        last_gc_call_outcome: nv_stx_metadata::records::deployment_gc::GcCallOutcome::NoneYet
            as i32,
        ..Default::default()
    };
    mem.insert_value(sp.clone(), dg::encode_record(&sp, &body, 1).unwrap());
    let src = AtT::freeze(&mem, at);
    assert_eq!(
        block_on(export_snapshot(&src, &s, xp(0x84)))
            .err()
            .unwrap()
            .code(),
        FENCED
    );
    assert_eq!(
        block_on(export_oversize(
            &src,
            &s,
            xp(0x84),
            1,
            |_: &[u8], _: &[u8]| false
        ))
        .unwrap_err()
        .code(),
        FENCED
    );
    assert_eq!(src.pinned(), 0);
}

/// nv-stx5 design (d), CP-019 half: a version published after the export opened is not seen at `T`. The page names the
/// version current at `T` (its generation, which the GET engine reads by `VersionSelector::Generation`), and the
/// snapshot the engine reads in holds that head and not the newer version's row. Control: the rows as they stand now do
/// show the newer version, so the test can tell the two apart.
#[test]
fn t51b_a_version_published_after_the_export_opened_is_not_seen() {
    let mem = with_checkpoint(A, 1, 0xC1, CheckpointState::Accepted);
    let s = tscope(A);
    plant_bucket(&mem, &s, 0x0B, "vers", true);
    plant_current(
        &mem,
        &s,
        0x0B,
        "k",
        gen_of(0x51),
        PublicVersionKind::Versioned,
        Body::Pool(4_000),
    );
    let at = open_a(&mem, 0x84);
    let src = AtT::freeze(&mem, at);
    // after the open: a newer version of `k` is published
    plant_current(
        &mem,
        &s,
        0x0B,
        "k",
        gen_of(0x52),
        PublicVersionKind::Versioned,
        Body::Pool(7_000),
    );
    let p = block_on(export_page(&src, &s, xp(0x84), None, 10, 1 << 20)).unwrap();
    assert_eq!(p.objects.len(), 1);
    assert_eq!(p.objects[0].generation, gen_of(0x51));
    assert_eq!(p.objects[0].version.logical_length, 4_000);
    let (ts, mut snap) = block_on(export_snapshot(&src, &s, xp(0x84))).unwrap();
    assert_eq!(ts, at);
    let ns = nv_stx_types::NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([A; 16]).unwrap(),
    };
    let newer = ObjectVersionKey {
        bucket: BucketId::from_bytes([0x0B; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        generation: gen_of(0x52),
    }
    .encode_in(&ns)
    .unwrap();
    assert!(
        block_on(PolicySnapshot::get(&mut snap, newer.clone()))
            .unwrap()
            .is_none()
    );
    // the size pass reads the same T: the newer, longer version is not counted
    assert_eq!(
        block_on(export_oversize(
            &src,
            &s,
            xp(0x84),
            5_000,
            |_: &[u8], _: &[u8]| false
        ))
        .unwrap(),
        0
    );
    // control: now, the newer version is current
    let now = block_on(export_page(&mem, &s, xp(0x84), None, 10, 1 << 20)).unwrap();
    assert_eq!(now.objects[0].generation, gen_of(0x52));
    assert!(mem.snapshot().contains_key(&newer));
}
