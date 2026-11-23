//! S4.18 T2-1b: the checkpoint ticket over the in-memory double (a snapshot source and reader leases added here; the
//! double has one timestamp, so `T` reads the rows as they stand).
//!
//! - open ALLOW: BackupState with the open ticket (seq 1, the barrier, the lease), Checkpoint `Open`, one audit row and
//!   the `0x0B` record (202, naming the checkpoint) commit together and the lease stays; the next ticket's barrier
//!   counts the events committed before it. A replay answers the first ticket, writes nothing and releases its lease.
//! - open DENY, each with nothing written and the lease released: XO R6 as narrowed by T2-1e-1 (a live encrypted,
//!   keyed or striped `0x22` row; a non-`none` `0xC0`; a `0xC1` row) `ERR_FEATURE_PLANNED`; a second open while one is open (`Busy`); another digest under the key; a
//!   missing policy or another namespace's (`ERR_CONCEALED_NOT_FOUND`); a scope of another purpose or actor.
//! - abandon: `Expired` while the lease protects T is `StillLeased`; once the lease is gone the ticket is `Abandoned`
//!   (`BAK_SNAPSHOT_FENCED`, audit row, lease released); a closed or stale checkpoint is `NotOpen`.
//! - snapshot and recount: the page carries the policy row verbatim and never the ticket rows; pages chain; a closed
//!   ticket, another namespace's scope and a foreign resume point are refused.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

// S4.18 T2-1b-3: the ACCEPT transaction, over this double and its open tickets
#[path = "backup_accept_tests.rs"]
mod accept;

// S4.18 T5-1: the export open, page and close, over this double and its planted checkpoints
#[path = "backup_export_tests.rs"]
mod export;

use super::namespace_profile::{actor, idem, selected};
use super::*;
use crate::backup_snapshot::{
    FAMILY_BUCKET_ENCRYPTION_PROFILE, FAMILY_SUPERSEDING_ENVELOPE, backup_record_at,
    backup_recount, backup_snapshot_page,
};
use crate::backup_ticket::{
    AbandonCause, ClosedFacts, OpenFacts, TicketClose, TicketOpen, TicketRequest, abandon, open,
};
use crate::gc_safepoint::{NamespaceLease, namespace_lease};
use crate::namespace_profile::ProfileIdempotency;
use crate::read_snapshot::SnapshotSource;
use crate::test_doubles::mem_tso;
use nv_stx_errors::err;
use nv_stx_metadata::authority::{
    BackupPolicyKey, BackupStateKey, CheckpointKey, IdempotencyRecordKey,
    NamespaceSecurityProfileKey, OutboxEventDraft, RecordDirectoryKey,
};
use nv_stx_metadata::key::ScopeHeader;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::backup_policy::{BackupPolicy, ENCRYPTION_NONE, STATE_ACTIVE};
use nv_stx_metadata::records::backup_state::{BackupState, Checkpoint, CheckpointState};
use nv_stx_metadata::records::deployment_gc::{self as dg, InstanceRef, LeaseKind};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::namespace_security_profile::{
    NamespaceDefaults, NamespaceSecurityProfile,
};
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionState, RecordDirectoryEntry, RecordRepresentation, ReprTag,
};
use nv_stx_types::id::{BackupAttemptId, BackupPolicyId, CheckpointId, OutboxEventId, RecordId};

/// A raw snapshot of the double: its rows as they stand.
pub(crate) struct MapSnap(BTreeMap<Vec<u8>, Vec<u8>>);

impl PolicySnapshot for MapSnap {
    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        Ok(self.0.get(&key).cloned())
    }
    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<ScanPairs, MdError> {
        Ok(crate::test_doubles::mem_scan(&self.0, start, end, limit))
    }
}

impl SnapshotSource for Mem {
    type Raw = MapSnap;
    async fn raw_snapshot(&self, at: Option<u64>) -> Result<(u64, MapSnap), MdError> {
        Ok((at.unwrap_or_else(mem_tso), MapSnap(self.snapshot())))
    }
}

impl crate::backup_ticket::ReaderLeases for Mem {
    async fn register_reader(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        _deadline: nv_stx_errors::Deadline,
    ) -> Result<NamespaceLease, MdError> {
        let ts = mem_tso();
        let mut id = [0x1E; 16];
        id[8..].copy_from_slice(&ts.to_be_bytes());
        let holder = InstanceRef {
            instance_id: vec![7; 16],
            generation: 1,
        };
        let row = namespace_lease(
            id,
            t.as_bytes(),
            n.as_bytes(),
            LeaseKind::BackupReader,
            ts,
            0,
            60_000,
            holder,
        )?;
        let key = dg::lease_key(&id)?;
        self.insert_value(key.clone(), dg::encode_record(&key, &row, 1)?);
        Ok(NamespaceLease {
            lease_id: id,
            protected_ts: ts,
        })
    }
    async fn release_reader(
        &self,
        _t: &TenantId,
        _n: &NamespaceId,
        l: &NamespaceLease,
    ) -> Result<(), MdError> {
        self.rows
            .lock()
            .unwrap()
            .remove(&dg::lease_key(&l.lease_id)?);
        Ok(())
    }
}

const A: u8 = 0xA1;
const B: u8 = 0xB2;

fn tscope_as(ns: u8, who: Option<PrincipalId>) -> MetadataScope {
    MetadataScope::for_test_backup_ticket(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x7C),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        who,
    )
}

fn tscope(ns: u8) -> MetadataScope {
    tscope_as(ns, Some(actor()))
}

fn pid(p: u8) -> BackupPolicyId {
    BackupPolicyId::from_bytes([p; 16]).unwrap()
}

fn ck(c: u8) -> CheckpointId {
    CheckpointId::from_bytes([c; 16]).unwrap()
}

/// Stores `record` at `key` as CP-019 stores a namespace row (owner stamp of `scope`), bypassing every gate.
fn plant<R: Record>(mem: &Mem, scope: &MetadataScope, key: Vec<u8>, record: &R) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *scope.tenant_id().unwrap().as_bytes(),
        owner_namespace: *scope.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &body).unwrap());
}

fn policy_row(p: u8, state: u32) -> BackupPolicy {
    BackupPolicy {
        policy_id: vec![p; 16],
        generation: 1,
        dest_id: vec![0x0D; 16],
        egress_grant: vec![0x49; 16],
        repository_id: vec![0xB2; 16],
        interval_s: 3600,
        verify_every_s: 86_400,
        state,
        required: false,
        backup_encryption: ENCRYPTION_NONE,
    }
}

/// Namespace `ns` with policy `p` (Active).
fn seeded(ns: u8, p: u8) -> Mem {
    let mem = Mem::default();
    let s = tscope(ns);
    plant(
        &mem,
        &s,
        BackupPolicyKey { policy: pid(p) }.encode(&s).unwrap(),
        &policy_row(p, STATE_ACTIVE),
    );
    mem
}

fn draft(e: u8) -> OutboxEventDraft {
    OutboxEventDraft {
        event_id: OutboxEventId::from_bytes([e; 16]).unwrap(),
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: 1,
        commit_id: Some(commit(0x7C)),
        policy_generation: 1,
        trace_id: None,
        data: vec![e],
    }
}

fn req(p: u8, c: u8, idem: &ProfileIdempotency) -> TicketRequest<'_> {
    TicketRequest {
        policy: pid(p),
        checkpoint: ck(c),
        attempt: BackupAttemptId::from_bytes([c ^ 0xFF; 16]).unwrap(),
        idem,
    }
}

fn opened(mem: &Mem, s: &MetadataScope, p: u8, c: u8, fp: u64) -> Result<TicketOpen, MdError> {
    let i = idem(fp, 0x11);
    block_on(open(mem, s, req(p, c, &i), |f: &OpenFacts| {
        assert_eq!(f.checkpoint, ck(c));
        Ok((draft(c), [c; 16]))
    }))
}

fn abandoned(
    mem: &Mem,
    s: &MetadataScope,
    p: u8,
    c: u8,
    cause: AbandonCause,
) -> Result<TicketClose, MdError> {
    block_on(abandon(mem, s, pid(p), ck(c), cause, |f: &ClosedFacts| {
        assert_eq!((f.checkpoint, f.attempt), (ck(c), 1));
        Ok(draft(c.wrapping_add(0x40)))
    }))
}

fn leases(mem: &Mem) -> usize {
    let lo = dg::lease_key(&[1; 16]).unwrap();
    let prefix = &lo[..lo.len() - 16];
    mem.snapshot()
        .keys()
        .filter(|k| k.starts_with(prefix))
        .count()
}

fn state(mem: &Mem, s: &MetadataScope, p: u8) -> BackupState {
    mem.get::<BackupState>(s, &BackupStateKey { policy: pid(p) })
        .unwrap()
        .record
}

fn checkpoint_row(mem: &Mem, s: &MetadataScope, c: u8) -> Checkpoint {
    mem.get::<Checkpoint>(s, &CheckpointKey { checkpoint: ck(c) })
        .unwrap()
        .record
}

#[test]
fn t21b_open_writes_the_ticket_checkpoint_audit_and_idempotency_and_keeps_its_lease() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    let TicketOpen::Opened(o) = opened(&mem, &s, 1, 0xC1, 7).unwrap() else {
        panic!("not opened");
    };
    assert!(!o.replayed);
    assert_eq!((o.checkpoint, o.seq, o.audit.partition), (ck(0xC1), 1, 0));
    let st = state(&mem, &s, 1);
    let t = st.open.as_ref().unwrap();
    assert_eq!((t.seq, t.base_seq, t.kind, t.builder_fence), (1, 1, 1, 0));
    assert_eq!(t.checkpoint_id, vec![0xC1; 16]);
    assert!(t.prev.is_none() && st.accepted.is_none());
    let b = t.barrier.as_ref().unwrap();
    assert_eq!(
        (b.barrier_ts, b.partitions, b.last_order.len()),
        (o.barrier_ts, 256, 256)
    );
    assert!(
        b.last_order.iter().all(|x| *x == 0),
        "nothing was emitted before T"
    );
    let c = checkpoint_row(&mem, &s, 0xC1);
    assert_eq!(
        (c.state, c.seq, c.code.as_str()),
        (CheckpointState::Open as i32, 1, "")
    );
    let i = idem(7, 0x11);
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
    assert_eq!((rec.status, rec.resource_id), (202, vec![0xC1; 16]));
    assert_eq!(rec.audit_event_id, vec![0xC1; 16]);
    // the ticket's lease is kept: it is the ticket's snapshot
    assert_eq!(leases(&mem), 1);
    assert_eq!(t.snapshot_lease.len(), 16);

    // the replay answers the first ticket, writes nothing and releases the lease it registered
    let before = mem.snapshot();
    let TicketOpen::Opened(r) = opened(&mem, &s, 1, 0xC9, 7).unwrap() else {
        panic!("not a replay");
    };
    assert!(r.replayed);
    assert_eq!(
        (r.checkpoint, r.seq, r.barrier_ts),
        (o.checkpoint, 1, o.barrier_ts)
    );
    assert_eq!(mem.snapshot(), before);
    // another digest under the same key is refused, nothing written
    let other = idem(7, 0x22);
    let e = block_on(open(&mem, &s, req(1, 0xCA, &other), |_: &OpenFacts| {
        Ok((draft(9), [9; 16]))
    }))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_IDEMPOTENCY_KEY_REUSED);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn t21b_a_second_open_while_one_is_open_is_busy_and_writes_nothing() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    let before = mem.snapshot();
    assert_eq!(
        opened(&mem, &s, 1, 0xC2, 2).unwrap(),
        TicketOpen::Busy { open: ck(0xC1) }
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(leases(&mem), 1);
}

/// The RecordDirectory row of record `[0x22; 16]` with no payload CRC (its last encoded field is then `stripe`, tag 13).
fn r6_entry() -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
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
    }
}

fn r6_key(s: &MetadataScope) -> Vec<u8> {
    RecordDirectoryKey {
        bucket: bucket(3),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: RecordId::from_bytes([0x22; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

/// Stores `body` verbatim as a RecordDirectory row at `key` (owner stamp of `scope`), as [`plant`] does.
fn plant_record_body(mem: &Mem, scope: &MetadataScope, key: Vec<u8>, body: &[u8]) {
    type R = RecordDirectoryEntry;
    let header = ValueHeader {
        domain: <R as Record>::DOMAIN,
        family: <R as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <R as Record>::SCHEMA_ID,
        schema_version: <R as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *scope.tenant_id().unwrap().as_bytes(),
        owner_namespace: *scope.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, body).unwrap());
}

/// The open of namespace `A` with `row` planted is refused with nothing written and the lease released; its code.
fn r6_refused(row: impl FnOnce(&Mem, &MetadataScope)) -> nv_stx_errors::ErrorCode {
    let mem = seeded(A, 1);
    let s = tscope(A);
    row(&mem, &s);
    let before = mem.snapshot();
    let code = opened(&mem, &s, 1, 0xC1, 1).unwrap_err().code();
    // nothing written: no ticket, no checkpoint, no audit, no idempotency record, and the lease released
    assert_eq!(mem.snapshot(), before);
    assert_eq!(leases(&mem), 0);
    code
}

/// S4.18 T2-1e-2b (R6 narrowed again, the SEAM-24 and SEAM-03 owner's rulings of 17 November 2026). DENY at open, each
/// with nothing written and the lease released: a striped `0x22` row, and any SupersedingEnvelope `0x26` row. ALLOW: a
/// plain, an encrypted and a keyed `0x22` row each open (encrypted records are backed up as ciphertext).
#[test]
fn t21e2b_xo_r6_narrowed_a_striped_record_or_a_0x26_row_is_planned_an_encrypted_or_keyed_one_opens()
{
    let planned = err::ERR_FEATURE_PLANNED;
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
        ..encrypted.clone()
    };
    // DENY: a SupersedingEnvelope 0x26 row (record_id ‖ key_id ‖ inverted version), beside an otherwise servable row
    let e = encrypted.clone();
    let code = r6_refused(|m, s| {
        plant(m, s, r6_key(s), &e);
        let mut k = ScopeHeader::namespace(&[1; 16], &[A; 16])
            .unwrap()
            .family(FAMILY_SUPERSEDING_ENVELOPE);
        k.extend([0x26; 16]);
        k.extend([0x27; 16]);
        k.extend((!3u64).to_be_bytes());
        m.insert_value(k, vec![0; 8]);
    });
    assert_eq!(code, planned);
    // ALLOW: an encrypted (a non-none 0x02xx code) and a keyed row each open, and the ticket is written
    for row in [encrypted.clone(), keyed] {
        let mem = seeded(A, 1);
        let s = tscope(A);
        plant(&mem, &s, r6_key(&s), &row);
        assert!(matches!(
            opened(&mem, &s, 1, 0xC1, 1).unwrap(),
            TicketOpen::Opened(_)
        ));
        assert!(state(&mem, &s, 1).open.is_some());
    }
    // DENY: striped. The body is the plain row's canonical bytes with field 13 (StripeRef {stripe_id, member_index 1})
    // appended, its last field; a build without `ec-provisional` cannot even decode it, which refuses the open too
    let mut striped = Vec::new();
    r6_entry().encode_body(&mut striped).unwrap();
    striped.extend([0x6A, 20, 0x0A, 16]);
    striped.extend([0x5D; 16]);
    striped.extend([0x10, 0x01]);
    let code = r6_refused(|m, s| plant_record_body(m, s, r6_key(s), &striped));
    assert!(
        [planned, nv_stx_errors::md::MD_VALUE_MALFORMED].contains(&code),
        "{code:?}"
    );
    // ALLOW: a plain record row opens, and the ticket is written
    let mem = seeded(A, 1);
    let s = tscope(A);
    plant(&mem, &s, r6_key(&s), &r6_entry());
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    assert!(state(&mem, &s, 1).open.is_some());
}

/// S4.18 T2-1e-2b (R6 narrowed): a non-`none` NamespaceSecurityProfile `0xC0` version and a BucketEncryptionProfile
/// `0xC1` row no longer refuse the open (the snapshot carries them verbatim); the ticket records the highest `0xC0`
/// version (A3), a non-`none` one included.
#[test]
fn t21e2b_an_encrypted_profile_and_a_bucket_profile_row_open_and_the_ticket_records_the_version() {
    let s = tscope(A);
    let mem = seeded(A, 1);
    let profile = |version, encryption| NamespaceSecurityProfile {
        profile_version: version,
        defaults: Some(NamespaceDefaults {
            encryption,
            compression: None,
            dedup: None,
        }),
        metadata_value_protection: None,
    };
    for (v, enc) in [(1, None), (2, Some(selected()))] {
        let pk = NamespaceSecurityProfileKey { profile_version: v }
            .encode(&s)
            .unwrap();
        plant(&mem, &s, pk, &profile(v, enc));
    }
    let mut k = ScopeHeader::namespace(&[1; 16], &[A; 16])
        .unwrap()
        .family(FAMILY_BUCKET_ENCRYPTION_PROFILE);
    k.extend([0x0E; 16]);
    mem.insert_value(k, vec![0; 8]);
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    assert_eq!(state(&mem, &s, 1).open.unwrap().profile_version, 2);
}

#[test]
fn t21b_open_refuses_a_foreign_or_missing_policy_and_another_scope_writing_nothing() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    let before = mem.snapshot();
    assert_eq!(
        opened(&mem, &s, 2, 0xC1, 1).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // namespace B never reaches A's policy: concealed
    assert_eq!(
        opened(&mem, &tscope(B), 1, 0xC1, 1).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // another actor than the request's, and a scope of another purpose: refused before any lease
    let other = tscope_as(A, Some(PrincipalId::from_bytes([0x77; 16]).unwrap()));
    assert_eq!(
        opened(&mem, &other, 1, 0xC1, 1).unwrap_err().code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        opened(&mem, &scope(A, 1, None), 1, 0xC1, 1)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(leases(&mem), 0);
}

#[test]
fn t21b_abandon_waits_for_the_lease_then_records_abandoned_and_the_next_barrier_counts_the_emits() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    let before = mem.snapshot();
    // the lease still protects T
    assert_eq!(
        abandoned(&mem, &s, 1, 0xC1, AbandonCause::Expired).unwrap(),
        TicketClose::StillLeased
    );
    // a stale checkpoint is not the open one
    assert_eq!(
        abandoned(&mem, &s, 1, 0xC7, AbandonCause::Expired).unwrap(),
        TicketClose::NotOpen
    );
    assert_eq!(mem.snapshot(), before);
    // the lease is fenced and swept: the ticket is abandoned
    let lease: [u8; 16] = state(&mem, &s, 1)
        .open
        .unwrap()
        .snapshot_lease
        .try_into()
        .unwrap();
    mem.rows
        .lock()
        .unwrap()
        .remove(&dg::lease_key(&lease).unwrap());
    let TicketClose::Abandoned { audit } =
        abandoned(&mem, &s, 1, 0xC1, AbandonCause::Expired).unwrap()
    else {
        panic!("not abandoned");
    };
    assert_eq!((audit.partition, audit.commit_order), (0, 2));
    assert!(state(&mem, &s, 1).open.is_none());
    let c = checkpoint_row(&mem, &s, 0xC1);
    assert_eq!(
        (c.state, c.code.as_str()),
        (CheckpointState::Abandoned as i32, "BAK_SNAPSHOT_FENCED")
    );
    // closed: a second abandon finds nothing open
    assert_eq!(
        abandoned(&mem, &s, 1, 0xC1, AbandonCause::Expired).unwrap(),
        TicketClose::NotOpen
    );
    // the next ticket's barrier counts the two events committed before its T (the open and the abandon)
    assert!(matches!(
        opened(&mem, &s, 1, 0xC2, 2).unwrap(),
        TicketOpen::Opened(_)
    ));
    let t = state(&mem, &s, 1).open.unwrap();
    assert_eq!(t.barrier.unwrap().last_order[0], 2);
    // an explicit abandon releases the lease at once
    assert_eq!(leases(&mem), 1);
    let code = AbandonCause::Requested {
        code: "BAK_PROPOSAL_FENCED".into(),
    };
    assert!(matches!(
        abandoned(&mem, &s, 1, 0xC2, code).unwrap(),
        TicketClose::Abandoned { .. }
    ));
    assert_eq!(leases(&mem), 0);
    // DENY: a code of the wrong shape is refused by the Checkpoint record, nothing written
    assert!(matches!(
        opened(&mem, &s, 1, 0xC3, 3).unwrap(),
        TicketOpen::Opened(_)
    ));
    let before = mem.snapshot();
    let bad = AbandonCause::Requested {
        code: "lower".into(),
    };
    assert!(abandoned(&mem, &s, 1, 0xC3, bad).is_err());
    assert_eq!(mem.snapshot(), before);
}

/// S4.18 T2-1e-2b: a namespace with a non-`none` NamespaceSecurityProfile `0xC0` and a BucketEncryptionProfile `0xC1`
/// row opens, and its snapshot page carries both rows byte-identical to the stored MD values (key and value). (F6) A
/// carried row whose value header requires a capability this build knows (here the `0xC1` row requires
/// `LINEAGE_CAP`) is decoded with `KNOWN_CAPS`, as every other read: carried, never refused; one requiring an unknown
/// capability fails the page.
#[test]
fn t21e2b_the_snapshot_carries_0xc0_and_0xc1_rows_verbatim_and_reads_known_capabilities() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    let header = |family, schema_id, caps: Vec<u16>| ValueHeader {
        domain: nv_stx_metadata::key::DomainClass::Namespace,
        family,
        protection: ValueProtection::None,
        schema_id,
        schema_version: 1,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [A; 16],
        record_revision: 1,
        required_caps: caps,
        ext: Vec::new(),
    };
    let profile = NamespaceSecurityProfile {
        profile_version: 1,
        defaults: Some(NamespaceDefaults {
            encryption: Some(selected()),
            compression: None,
            dedup: None,
        }),
        metadata_value_protection: None,
    };
    let pk = NamespaceSecurityProfileKey { profile_version: 1 }
        .encode(&s)
        .unwrap();
    plant(&mem, &s, pk.clone(), &profile);
    let mut bk = ScopeHeader::namespace(&[1; 16], &[A; 16])
        .unwrap()
        .family(FAMILY_BUCKET_ENCRYPTION_PROFILE);
    bk.extend([0x0E; 16]);
    let (kh, _) = validate_key(&bk).unwrap();
    let c1 = |caps| {
        encode_value(
            &kh,
            &header(FAMILY_BUCKET_ENCRYPTION_PROFILE, 0x0C10, caps),
            &[0xB1; 12],
        )
        .unwrap()
    };
    mem.insert_value(
        bk.clone(),
        c1(vec![
            nv_stx_metadata::records::binding_settings::LINEAGE_CAP,
        ]),
    );
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    let page = || {
        block_on(backup_snapshot_page(
            &mem,
            &s,
            pid(1),
            ck(0xC1),
            None,
            1_000,
            1 << 20,
        ))
    };
    let all = page().unwrap();
    let stored = mem.snapshot();
    for k in [&pk, &bk] {
        assert!(
            all.rows.contains(&(k.clone(), stored[k].clone())),
            "carried byte-identical"
        );
    }
    // DENY: an unknown required capability fails the page, never a short or stripped one
    mem.insert_value(bk.clone(), c1(vec![0x7FFF]));
    assert!(page().is_err());
}

#[test]
fn t21b_the_snapshot_page_carries_the_policy_row_verbatim_and_refuses_a_closed_or_foreign_ticket() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    plant(
        &mem,
        &s,
        BackupPolicyKey { policy: pid(2) }.encode(&s).unwrap(),
        &policy_row(2, STATE_ACTIVE),
    );
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    let page = |s: &MetadataScope, after: Option<&[u8]>, limit| {
        block_on(backup_snapshot_page(
            &mem,
            s,
            pid(1),
            ck(0xC1),
            after,
            limit,
            1 << 20,
        ))
    };
    let all = page(&s, None, 1_000).unwrap();
    assert!(all.next.is_none());
    let p1 = BackupPolicyKey { policy: pid(1) }.encode(&s).unwrap();
    let p2 = BackupPolicyKey { policy: pid(2) }.encode(&s).unwrap();
    let rows = mem.snapshot();
    assert!(all.rows.contains(&(p1.clone(), rows[&p1].clone())));
    assert!(all.rows.contains(&(p2.clone(), rows[&p2].clone())));
    // never the ticket's own BackupState 0x03 or Checkpoint 0x04 rows
    let sk = BackupStateKey { policy: pid(1) }.encode(&s).unwrap();
    let ckk = CheckpointKey {
        checkpoint: ck(0xC1),
    }
    .encode(&s)
    .unwrap();
    assert!(all.rows.iter().all(|(k, _)| *k != sk && *k != ckk));
    // pages chain: one row at a time gives the same rows
    let (mut got, mut after) = (Vec::new(), None::<Vec<u8>>);
    loop {
        let p = page(&s, after.as_deref(), 1).unwrap();
        got.extend(p.rows);
        match p.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    assert_eq!(got, all.rows);
    let r = block_on(backup_recount(&mem, &s, pid(1), ck(0xC1))).unwrap();
    assert_eq!((r.records, r.stored_bytes), (0, 0));
    // another namespace has no such ticket; A's resume point is outside B
    let b = tscope(B);
    assert_eq!(page(&b, None, 10).unwrap_err().code(), md::MD_LEASE_FENCED);
    assert_eq!(
        page(&b, Some(&p1), 10).unwrap_err().code(),
        md::MD_SCOPE_VIOLATION
    );
    // a stale checkpoint, and the ticket once closed
    let stale = block_on(backup_snapshot_page(
        &mem,
        &s,
        pid(1),
        ck(0xC7),
        None,
        10,
        1 << 20,
    ));
    assert_eq!(stale.unwrap_err().code(), md::MD_LEASE_FENCED);
    let code = AbandonCause::Requested {
        code: "BAK_PROPOSAL_FENCED".into(),
    };
    assert!(matches!(
        abandoned(&mem, &s, 1, 0xC1, code).unwrap(),
        TicketClose::Abandoned { .. }
    ));
    assert_eq!(page(&s, None, 10).unwrap_err().code(), md::MD_LEASE_FENCED);
    let closed = block_on(backup_recount(&mem, &s, pid(1), ck(0xC1)));
    assert_eq!(closed.unwrap_err().code(), md::MD_LEASE_FENCED);
}

/// S4.18 T2-1d L3: `max_bytes` is a hard bound. DENY: a row that alone passes it is `ERR_LIMIT_EXCEEDED`, never a page.
/// ALLOW: a row that would push a page past it starts the next page instead, and the pages chain to the same rows.
#[test]
fn t21d_a_page_never_passes_max_bytes_and_a_row_past_it_is_refused() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    plant(
        &mem,
        &s,
        BackupPolicyKey { policy: pid(2) }.encode(&s).unwrap(),
        &policy_row(2, STATE_ACTIVE),
    );
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    let page = |after: Option<&[u8]>, max: usize| {
        block_on(backup_snapshot_page(
            &mem,
            &s,
            pid(1),
            ck(0xC1),
            after,
            1_000,
            max,
        ))
    };
    let all = page(None, 1 << 20).unwrap();
    assert!(all.rows.len() >= 2, "{}", all.rows.len());
    let size = |r: &(Vec<u8>, Vec<u8>)| r.0.len() + r.1.len();
    let (first, second) = (size(&all.rows[0]), size(&all.rows[1]));
    // DENY: the first row alone passes the bound
    assert_eq!(
        page(None, first - 1).unwrap_err().code(),
        nv_stx_errors::err::ERR_LIMIT_EXCEEDED
    );
    // ALLOW: the first row fits, the second would pass the bound: it is not sent, and it opens the next page
    let max = first + second - 1;
    let p1 = page(None, max).unwrap();
    assert_eq!(p1.rows, all.rows[..1].to_vec());
    // the pages chain to the same rows, each within its bound (the largest row's size: one row a page at least)
    let big = all.rows.iter().map(size).max().unwrap();
    let mut got = p1.rows.clone();
    let mut after = p1.next;
    while let Some(a) = after {
        let p = page(Some(&a), big).unwrap();
        // (the last page may carry nothing: only uncarried rows were left after the resume point)
        assert!(p.rows.iter().map(size).sum::<usize>() <= big);
        assert!(
            p.next.is_none() || !p.rows.is_empty(),
            "never an empty page that continues"
        );
        got.extend(p.rows);
        after = p.next;
    }
    assert_eq!(got, all.rows);
}

#[test]
fn t21b_a_lease_fenced_under_an_open_ticket_fails_the_page() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    let lease: [u8; 16] = state(&mem, &s, 1)
        .open
        .unwrap()
        .snapshot_lease
        .try_into()
        .unwrap();
    mem.rows
        .lock()
        .unwrap()
        .remove(&dg::lease_key(&lease).unwrap());
    let r = block_on(backup_snapshot_page(
        &mem,
        &s,
        pid(1),
        ck(0xC1),
        None,
        10,
        1 << 20,
    ));
    assert_eq!(r.unwrap_err().code(), md::MD_LEASE_FENCED);
}

/// S4.18 T2-1c-2: the adopt read of `OpenCheckpoint`. ALLOW: the policy's open ticket, as the kernel's view. DENY:
/// before any open and after the abandon (`None`), under another namespace's scope (its own absent row, never A's) and
/// under a scope of another purpose (`MD_SCOPE_VIOLATION`); the read writes nothing.
#[test]
fn t21c2_the_open_ticket_read_answers_the_policys_open_ticket_only_in_its_namespace() {
    let mem = seeded(A, 1);
    let s = tscope_as(A, None);
    let read =
        |s: &MetadataScope| block_on(crate::backup_snapshot::policy_open_ticket(&mem, s, pid(1)));
    assert_eq!(read(&s).unwrap(), None);
    assert!(matches!(
        opened(&mem, &tscope(A), 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    let before = mem.snapshot();
    let t = read(&s).unwrap().unwrap();
    assert_eq!(t.checkpoint_id, ck(0xC1));
    assert_eq!(
        t.attempt,
        BackupAttemptId::from_bytes([0xC1 ^ 0xFF; 16]).unwrap()
    );
    assert_eq!(t.namespace, NamespaceId::from_bytes([A; 16]).unwrap());
    assert_eq!(t.seq, 1);
    assert_eq!(read(&tscope_as(B, None)).unwrap(), None);
    assert_eq!(
        read(&scope(A, 1, None)).unwrap_err().code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.snapshot(), before);
    let lease: [u8; 16] = state(&mem, &s, 1)
        .open
        .unwrap()
        .snapshot_lease
        .try_into()
        .unwrap();
    mem.rows
        .lock()
        .unwrap()
        .remove(&dg::lease_key(&lease).unwrap());
    assert!(matches!(
        abandoned(&mem, &s, 1, 0xC1, AbandonCause::Expired).unwrap(),
        TicketClose::Abandoned { .. }
    ));
    assert_eq!(read(&s).unwrap(), None);
}

/// A live (or, with `retired`, a Retired) RecordDirectory row of record `[rid; 16]`, stored on one placement.
fn record_row(rid: u8, retired: bool) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: vec![rid; 16],
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 4096,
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
        protection_state: if retired {
            ProtectionState::Retired as i32
        } else {
            ProtectionState::Protected as i32
        },
        retiring_since_ts: retired.then_some(1),
        live_generation: 1,
        payload_crc32c: 0x1234_5678,
        ..Default::default()
    }
}

/// The stored key of record `[rid; 16]`'s row under object `k` of bucket 3 (grouped: physical family `0xE7`).
fn record_key(s: &MetadataScope, rid: u8) -> Vec<u8> {
    RecordDirectoryKey {
        bucket: bucket(3),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: RecordId::from_bytes([rid; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

/// S4.18 T2-1e (R-e6), with grouped rows (XO: the product's `0x22` rows live in their object group, `0xE7`). ALLOW:
/// the page carries each live record row under its own value header with the snapshot body (no placements, no
/// stripe) and names it in `records`; the record read at `T` answers the whole stored row, placements included. DENY:
/// a Retired row is neither carried nor named; a carried value is never a storable row (R11).
#[test]
fn t21e_the_page_names_live_record_rows_without_placements_and_the_read_at_t_has_them() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    // the rows land under the open ticket (the double has one timestamp)
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    for (rid, retired) in [(0x21, false), (0x22, false), (0x23, true)] {
        plant(&mem, &s, record_key(&s, rid), &record_row(rid, retired));
    }
    let header = ScopeHeader::namespace(&[1; 16], &[A; 16]).unwrap();
    assert_eq!(
        record_key(&s, 0x21)[header.as_bytes().len()],
        nv_stx_metadata::key::FAMILY_OBJECT_GROUP
    );
    let page = block_on(backup_snapshot_page(
        &mem,
        &s,
        pid(1),
        ck(0xC1),
        None,
        1_000,
        1 << 20,
    ))
    .unwrap();
    let named: Vec<_> = page
        .records
        .iter()
        .map(|r| (r.record_id, r.stored_length, r.key.clone()))
        .collect();
    assert_eq!(
        named,
        vec![
            ([0x21; 16], 4096, record_key(&s, 0x21)),
            ([0x22; 16], 4096, record_key(&s, 0x22)),
        ]
    );
    let stored = mem.snapshot();
    for rid in [0x21, 0x22] {
        let k = record_key(&s, rid);
        let (_, v) = page.rows.iter().find(|(rk, _)| *rk == k).unwrap();
        let (kh, _) = validate_key(&k).unwrap();
        let carried = decode_value(&kh, v, &[]).unwrap();
        let original = decode_value(&kh, &stored[&k], &[]).unwrap();
        assert_eq!(carried.header, original.header);
        assert_eq!(carried.body, record_row(rid, false).snapshot_body());
        assert_ne!(carried.body, original.body);
        // R11: a carried row has no placement, so it can never be stored back as is
        assert!(crate::authority::decode_record::<RecordDirectoryEntry>(&k, v).is_err());
        // the record read at T answers the stored row whole
        let at = block_on(backup_record_at(&mem, &s, pid(1), ck(0xC1), &k)).unwrap();
        assert_eq!(at, Some(record_row(rid, false)));
    }
    let retired = record_key(&s, 0x23);
    assert!(page.rows.iter().all(|(k, _)| *k != retired));
    // the record read answers what is stored: the Retired row as Retired (storage refuses it), a key with no row None
    let r = block_on(backup_record_at(&mem, &s, pid(1), ck(0xC1), &retired)).unwrap();
    assert_eq!(r.unwrap().state().unwrap(), ProtectionState::Retired);
    let absent = record_key(&s, 0x29);
    assert_eq!(
        block_on(backup_record_at(&mem, &s, pid(1), ck(0xC1), &absent)).unwrap(),
        None
    );
    let n = block_on(backup_recount(&mem, &s, pid(1), ck(0xC1))).unwrap();
    assert_eq!((n.records, n.stored_bytes), (2, 8192));
}

/// A source whose raw snapshot at `T` first removes `lease`: the lease is fenced between the read's two checks.
struct FenceAtRead<'a> {
    mem: &'a Mem,
    lease: Vec<u8>,
}

impl SnapshotSource for FenceAtRead<'_> {
    type Raw = MapSnap;
    async fn raw_snapshot(&self, at: Option<u64>) -> Result<(u64, MapSnap), MdError> {
        if at.is_some() {
            self.mem.rows.lock().unwrap().remove(&self.lease);
        }
        self.mem.raw_snapshot(at).await
    }
}

/// S4.18 T2-1e: the record read at `T`. DENY: another namespace's scope (its own ticket absent; A's key outside it), a
/// key of another family, a stale checkpoint, and a lease fenced between the two checks; nothing is answered.
#[test]
fn t21e_the_record_read_at_t_refuses_another_scope_family_checkpoint_or_a_fence() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    plant(&mem, &s, record_key(&s, 0x21), &record_row(0x21, false));
    let k = record_key(&s, 0x21);
    let at = |src_scope: &MetadataScope, c: u8, key: &[u8]| {
        block_on(backup_record_at(&mem, src_scope, pid(1), ck(c), key))
    };
    assert!(at(&s, 0xC1, &k).unwrap().is_some());
    let b = tscope(B);
    assert_eq!(at(&b, 0xC1, &k).unwrap_err().code(), md::MD_SCOPE_VIOLATION);
    assert_eq!(
        at(&b, 0xC1, &record_key(&b, 0x21)).unwrap_err().code(),
        md::MD_LEASE_FENCED
    );
    let policy_key = BackupPolicyKey { policy: pid(1) }.encode(&s).unwrap();
    assert_eq!(
        at(&s, 0xC1, &policy_key).unwrap_err().code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(at(&s, 0xC7, &k).unwrap_err().code(), md::MD_LEASE_FENCED);
    // the lease protects T at the first check and is gone at the second
    let lease: [u8; 16] = state(&mem, &s, 1)
        .open
        .unwrap()
        .snapshot_lease
        .try_into()
        .unwrap();
    let fence = FenceAtRead {
        mem: &mem,
        lease: dg::lease_key(&lease).unwrap(),
    };
    let r = block_on(backup_record_at(&fence, &s, pid(1), ck(0xC1), &k));
    assert_eq!(r.unwrap_err().code(), md::MD_LEASE_FENCED);
}
