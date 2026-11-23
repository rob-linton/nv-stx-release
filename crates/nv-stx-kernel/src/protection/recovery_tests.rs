//! S4.18 T2-1b: the kernel's checkpoint half. IDs: ck and bt are drawn under the storage marker, distinct, with their
//! prefixes; a zero source is refused. ALLOW: the all-good T2-1 `Full` is accepted and answers the manifest commitment,
//! independent of the advisory `created_tso`. DENY: a closed ticket, another attempt (a stale ck/bt), a lost lease and a
//! recount gap are refused with their codes, and the session's facts are not taken from the proposal.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_backup::barrier::BarrierVector;
use nv_stx_backup::destination::{DurabilityClass, ObjectLockMode};
use nv_stx_backup::manifest;
use nv_stx_backup::proposal::{
    AcceptedRef, BackupEncryption, BackupState, BakCode, Check, CheckpointKind as Kind,
    CheckpointProposal, CheckpointTicket, InventoryCommitment, KeyDependency, ManifestRead,
    ManifestReadback, MdReads, PolicyView, ProtectionCommitment, ReceiptCommitment, Recount,
    SyncScope, key_dependencies_digest,
};
use nv_stx_backup::receipt::{ObjectReceipt, ReceiptMac, ReceiptScope, mac_input};
use nv_stx_types::DomainError;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{IdEntropy, IdKind, TypedId};

use super::*;

fn sha(b: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}

struct KeyedMac;

impl ReceiptMac for KeyedMac {
    fn mac(&self, input: &[u8]) -> [u8; 32] {
        sha(&[[0x4B; 32].as_slice(), input].concat())
    }
}

fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    TypedId::from_bytes([n; 16]).unwrap()
}

fn barrier(ts: u64, orders: &[u64]) -> BarrierVector {
    BarrierVector {
        barrier_ts: ts,
        partitions: u16::try_from(orders.len()).unwrap(),
        last_order: orders.to_vec(),
    }
}

fn receipt(key: &str, fill: u8) -> ObjectReceipt {
    ObjectReceipt {
        key: key.to_owned(),
        size: 100 + u64::from(fill),
        sha256: [fill; 32],
        dest_version_id: Some(format!("v{fill}")),
        etag: format!("\"e{fill}\""),
        retain_until_ms: None,
        lock_mode: Some(ObjectLockMode::Compliance),
        durability: DurabilityClass::DestinationCommitted,
        binding_mac: [0; 32],
    }
}

const KEY: KeyDependency = KeyDependency {
    security_domain: [7; 16],
    bep: [0xBE; 16],
    purpose: 1,
    key_id: [8; 16],
    key_version: 3,
    provider: [0xA0; 16],
    wrap_alg: 1,
};

/// The all-good T2-1 `Full` seq 2 over an accepted seq 1, sealed, and the kernel's readback of its manifest (stored
/// with `created_tso`).
fn fx(created_tso: u64) -> (CheckpointProposal, MdReads, ManifestRead) {
    let prev = AcceptedRef {
        seq: 1,
        barrier: barrier(1_000, &[3, 0, 9]),
        manifest_digest: [0xAA; 32],
    };
    let t = CheckpointTicket {
        attempt: tid(10),
        checkpoint_id: tid(11),
        tenant: tid(1),
        namespace: tid(2),
        policy: tid(3),
        policy_generation: 6,
        repository: tid(4),
        seq: 2,
        kind: Kind::Full,
        base_seq: 2,
        barrier: barrier(2_000, &[5, 0, 9]),
        prev: Some(prev.clone()),
        snapshot_lease: tid(12),
        builder_fence: 7,
        encryption: BackupEncryption::None,
        expires_at_tso_ms: 60_000,
        profile_version: 4,
        provider_profile_generation: 5,
    };
    let mut p = CheckpointProposal {
        attempt: t.attempt,
        checkpoint_id: t.checkpoint_id,
        namespace: t.namespace,
        policy: t.policy,
        policy_generation: 6,
        repository: t.repository,
        builder_fence: 7,
        provider_release: ArtifactDigest([0xCC; 32]),
        seq: 2,
        kind: Kind::Full,
        base_seq: 2,
        barrier_digest: t.barrier.digest(&sha),
        prev_manifest_digest: Some(prev.manifest_digest),
        manifest: receipt("ckpt/0000000000000002.mf", 1),
        manifest_readback: ManifestReadback {
            key: "ckpt/0000000000000002.mf".into(),
            sha256: [1; 32],
            size: 101,
            dest_version_id: Some("v1".into()),
            read_after_receipt_index: 1,
            binding_mac: [0; 32],
        },
        segments: vec![],
        snapshot_parts: vec![receipt("snap/0000000000000002/00000000.sp", 2)],
        inventory: InventoryCommitment {
            merkle_root: [3; 32],
            records: 40,
            stored_bytes: 4_096,
            added: 0,
            removed: 0,
            parts: vec![receipt("inv/0000000000000002/00000000.iv", 3)],
        },
        data: ReceiptCommitment {
            merkle_root: [4; 32],
            objects: 0,
            bytes: 0,
        },
        protection: ProtectionCommitment {
            generation_watermark: 0,
            state_digest: [5; 32],
            ledger_frontier: None,
        },
        key_dependencies_digest: key_dependencies_digest(&[KEY], &sha).unwrap(),
        key_dependencies: vec![KEY],
        extension_state_digest: [6; 32],
        encryption: BackupEncryption::None,
        envelopes: nv_stx_backup::envelope::EnvelopeCommitment::empty(&sha),
    };
    let scope = ReceiptScope {
        namespace: p.namespace,
        repository: p.repository,
        attempt: p.attempt,
        seq: p.seq,
    };
    let fix = |r: &mut ObjectReceipt| r.binding_mac = KeyedMac.mac(&r.mac_input(&scope));
    fix(&mut p.manifest);
    p.snapshot_parts.iter_mut().for_each(fix);
    p.inventory.parts.iter_mut().for_each(fix);
    let rb = &mut p.manifest_readback;
    rb.binding_mac = KeyedMac.mac(&mac_input(
        &scope,
        &rb.key,
        rb.size,
        &rb.sha256,
        rb.dest_version_id.as_deref(),
    ));
    let read = ManifestRead {
        sha256: p.manifest.sha256,
        body: manifest::body(&t, &p, created_tso),
    };
    let md = MdReads {
        state: BackupState {
            builder_fence: 7,
            accepted: Some(prev),
            open: Some(t),
        },
        policy: PolicyView {
            policy: tid(3),
            generation: 6,
            repository: tid(4),
            repository_namespace: tid(2),
            active: true,
            sync_scope: SyncScope::None,
            encryption: BackupEncryption::None,
            durability: DurabilityClass::DestinationCommitted,
        },
        profile_version: 4,
        provider_profile_generation: 5,
        lease_active: true,
        recount: Recount {
            records: 40,
            stored_bytes: 4_096,
        },
        needed_keys: vec![KEY],
        key_refs: Vec::new(),
    };
    (p, md, read)
}

fn session(read: Option<&ManifestRead>) -> SessionFacts<'_> {
    SessionFacts {
        admitted_session: true,
        admitted_release: ArtifactDigest([0xCC; 32]),
        tenant: tid(1),
        namespace: tid(2),
        manifest: read,
        served: None,
        mac: &KeyedMac,
        sha256: &sha,
        key_ref: &|_| None,
    }
}

struct Counter(u8);

impl IdEntropy for Counter {
    fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> {
        self.0 = self.0.wrapping_add(1);
        *o = [self.0; 16];
        Ok(())
    }
}

struct Zeros;

impl IdEntropy for Zeros {
    fn fill(&mut self, o: &mut [u8; 16]) -> Result<(), DomainError> {
        *o = [0; 16];
        Ok(())
    }
}

#[test]
fn t21b_ticket_ids_are_storage_minted_ck_and_bt() {
    let (ck, bt) = mint_ticket_ids(&mut Counter(0)).unwrap();
    assert!(ck.to_text().starts_with("ck_"), "{}", ck.to_text());
    assert!(bt.to_text().starts_with("bt_"), "{}", bt.to_text());
    assert_ne!(ck.as_bytes(), bt.as_bytes());
    // DENY: a source of zeros never yields an all-zero ID
    assert_eq!(
        mint_ticket_ids(&mut Zeros).unwrap_err(),
        DomainError::InvalidId
    );
}

/// S4.18 T4-1b (nv-stx's ruling R5a): a restore's rd is drawn under the storage marker, `rd_`, two draws differ, and a
/// source of zeros never yields an all-zero ID.
#[test]
fn s418_t41_restore_ids_are_kernel_minted() {
    let mut e = Counter(0);
    let a = mint_restore_id(&mut e).unwrap();
    let b = mint_restore_id(&mut e).unwrap();
    assert!(a.to_text().starts_with("rd_"), "{}", a.to_text());
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_ne!(a.as_bytes(), &[0u8; 16]);
    assert!(crate::ids::STORAGE_PILOT_ISSUED.contains(&0x0083));
    assert_eq!(
        mint_restore_id(&mut Zeros).unwrap_err(),
        DomainError::InvalidId
    );
}

/// S4.18 T4-1b (nv-stx's SEAM-20 ruling R6): each plan refusal maps to the registered code of the same name, with the
/// §6.1 kind and retry `no` (the registry is the independent source; `PlanCode::as_str` is the backup crate's).
#[test]
fn s418_t41_plan_codes_are_the_registered_bak_codes() {
    use nv_stx_errors::{ErrorKind, RetryClass, registry};
    for (code, ordinal, kind) in [
        (PlanCode::ScopeMismatch, 6, ErrorKind::PermissionDenied),
        (
            PlanCode::RepositoryIntegrity,
            17,
            ErrorKind::IntegrityFailure,
        ),
        (
            PlanCode::SchemaUnsupported,
            18,
            ErrorKind::UnsupportedFeature,
        ),
    ] {
        let c = plan_error_code(code);
        let e = registry::lookup(c).expect("registered");
        assert_eq!(e.name(), code.as_str());
        assert_eq!((c.domain(), c.ordinal()), (0x18, ordinal));
        assert_eq!(
            (e.kind(), e.retry()),
            (kind, RetryClass::No),
            "{}",
            e.name()
        );
    }
    let conflict = registry::lookup(nv_stx_errors::bak::BAK_RESTORE_STATE_CONFLICT).unwrap();
    assert_eq!(
        (conflict.name(), conflict.kind(), conflict.code().ordinal()),
        ("BAK_RESTORE_STATE_CONFLICT", ErrorKind::StateConflict, 24)
    );
}

/// S4.18 T4-2: each validation refusal maps to the registered code of the same name with the §6.1 kind and retry (the
/// registry is the independent source); V6 is retry `after_change`, nothing else is retryable.
#[test]
fn s418_t42_validation_codes_are_the_registered_bak_codes() {
    use nv_stx_errors::{ErrorKind, RetryClass, registry};
    for (code, ordinal, kind, retry) in [
        (
            ValidationCode::TrustClassMismatch,
            19,
            ErrorKind::UnsupportedFeature,
            RetryClass::No,
        ),
        (
            ValidationCode::TargetNotAdmitted,
            21,
            ErrorKind::PermissionDenied,
            RetryClass::AfterChange,
        ),
        (
            ValidationCode::SchemaUnsupported,
            18,
            ErrorKind::UnsupportedFeature,
            RetryClass::No,
        ),
    ] {
        let c = validation_error_code(code);
        let e = registry::lookup(c).expect("registered");
        assert_eq!(e.name(), code.as_str());
        assert_eq!((c.domain(), c.ordinal()), (0x18, ordinal));
        assert_eq!((e.kind(), e.retry()), (kind, retry), "{}", e.name());
    }
}

/// S4.18 T4-3a: each staging refusal maps to the registered code of the same name (the registry is the independent
/// source), none of them retryable.
#[test]
fn s418_t43a_stage_codes_are_the_registered_bak_codes() {
    use nv_stx_backup::restore_stage::StageCode;
    use nv_stx_errors::{ErrorKind, RetryClass, registry};
    for (code, ordinal, kind) in [
        (StageCode::ScopeMismatch, 6, ErrorKind::PermissionDenied),
        (StageCode::Integrity, 17, ErrorKind::IntegrityFailure),
        (
            StageCode::SchemaUnsupported,
            18,
            ErrorKind::UnsupportedFeature,
        ),
    ] {
        let c = stage_error_code(code);
        let e = registry::lookup(c).expect("registered");
        assert_eq!(e.name(), code.as_str());
        assert_eq!((c.domain(), c.ordinal()), (0x18, ordinal));
        assert_eq!(
            (e.kind(), e.retry()),
            (kind, RetryClass::No),
            "{}",
            e.name()
        );
    }
}

#[test]
fn t21b_allow_the_all_good_full_is_accepted_and_answers_the_commitment() {
    let (p, md, read) = fx(0x5EED);
    let digest = accept_checkpoint(&p, &session(Some(&read)), &md).unwrap();
    // the body with created_tso cleared, rebuilt from the ticket and the proposal (not from the read)
    let rebuilt = manifest::body(md.state.open.as_ref().unwrap(), &p, 0);
    assert_eq!(digest, manifest::commitment(&rebuilt, &sha));
    assert_ne!(digest, read.sha256);
    // a resend's idempotence key is the same commitment, taken from the kernel's read alone
    assert_eq!(readback_commitment(&session(Some(&read))), Some(digest));
    assert_eq!(readback_commitment(&session(None)), None);
    // the advisory created_tso is not committed to
    let (p2, md2, read2) = fx(0x7777);
    assert_eq!(
        accept_checkpoint(&p2, &session(Some(&read2)), &md2).unwrap(),
        digest
    );
}

#[test]
fn t21b_deny_a_closed_or_stale_ticket_a_lost_lease_or_a_gap() {
    let (p, md, read) = fx(1);
    let code = |p: &CheckpointProposal, md: &MdReads, read: Option<&ManifestRead>| {
        let r = accept_checkpoint(p, &session(read), md).expect_err("refused");
        (r.check, r.code)
    };
    // the ticket was closed (accepted, rejected or abandoned): nothing open to accept
    let mut closed = md.clone();
    closed.state.open = None;
    assert_eq!(
        code(&p, &closed, Some(&read)),
        (Check::A4, BakCode::ProposalStale)
    );
    // a stale ck: the proposal names a checkpoint the open ticket does not
    let mut stale = p.clone();
    stale.checkpoint_id = tid(21);
    assert_eq!(code(&stale, &md, Some(&read)).0, Check::A4);
    let mut lease = md.clone();
    lease.lease_active = false;
    assert_eq!(
        code(&p, &lease, Some(&read)),
        (Check::A4, BakCode::SnapshotFenced)
    );
    let mut gap = md.clone();
    gap.recount.records = 41;
    assert_eq!(
        code(&p, &gap, Some(&read)),
        (Check::A13, BakCode::ProposalGap)
    );
    // nothing read back: never accepted
    assert_eq!(code(&p, &md, None).0, Check::A9);
    // the session's namespace, not the proposal's, is A2's scope
    let mut other = session(Some(&read));
    other.namespace = tid(9);
    assert_eq!(
        accept_checkpoint(&p, &other, &md).unwrap_err().check,
        Check::A2
    );
}

/// S4.18 T2-1e: the session's served set reaches A13. ALLOW: a proposal whose inventory and data are the served set's
/// (one record served whole in one chunk, its part put). DENY: the same proposal against an empty served set, and the
/// fixture's proposal (records the kernel never served), each `BAK_PROPOSAL_GAP`.
#[test]
fn t21e_the_served_set_is_a13s_inventory_and_data() {
    use nv_stx_backup::inventory::{
        Entry, OP_PRESENT, ServedRecord, ServedSet, data_commitment, merkle_root,
    };
    let entry = Entry {
        record_id: [0x22; 16],
        stored_len: 4_096,
        sha256: [0x1A; 32],
        representation: 0x0201,
        security_domain: [0x5D; 16],
        op: OP_PRESENT,
    };
    let records = [ServedRecord {
        entry,
        parts: 1,
        complete: true,
        key: None,
        envelope: None,
    }];
    let rec = [(
        nv_stx_backup::verify::data_record_key(&entry.record_id, 0),
        [0x2B; 32],
        4_300,
    )];
    let set = ServedSet {
        records: &records,
        rec: &rec,
        env: &[],
    };
    let (mut p, mut md, _) = fx(1);
    p.inventory.merkle_root = merkle_root(&[entry], &sha).unwrap();
    p.inventory.records = 1;
    p.data = data_commitment(&rec, &sha).unwrap();
    md.recount.records = 1;
    let read = ManifestRead {
        sha256: p.manifest.sha256,
        body: manifest::body(md.state.open.as_ref().unwrap(), &p, 1),
    };
    let mut s = session(Some(&read));
    s.served = Some(&set);
    assert!(accept_checkpoint(&p, &s, &md).is_ok());
    let empty = ServedSet {
        records: &[],
        rec: &[],
        env: &[],
    };
    s.served = Some(&empty);
    let gap = accept_checkpoint(&p, &s, &md).unwrap_err();
    assert_eq!((gap.check, gap.code), (Check::A13, BakCode::ProposalGap));
    let (p0, md0, read0) = fx(1);
    let mut s0 = session(Some(&read0));
    s0.served = Some(&empty);
    let gap = accept_checkpoint(&p0, &s0, &md0).unwrap_err();
    assert_eq!((gap.check, gap.code), (Check::A13, BakCode::ProposalGap));
}

/// S4.18 T2-1e-2: the kernel's needed keys are the snapshot's (`md.needed_keys`) and every served record's own, and A13
/// holds the proposal to exactly that union. ALLOW: a sealed record served under `KEY2`, its envelope in one `env/`
/// part, and a proposal listing `KEY` (the snapshot's) and `KEY2`. DENY (`BAK_PROPOSAL_GAP`): the same proposal
/// without `KEY2` (a served record's key missing), or without `KEY` (the snapshot's).
#[test]
fn t21e2_needed_keys_are_the_snapshots_and_the_served_records() {
    use nv_stx_backup::envelope::{EnvelopeCommitment, EnvelopeEntry, merkle_root as env_root};
    use nv_stx_backup::inventory::{
        Entry, EnvObject, OP_PRESENT, ServedRecord, ServedSet, data_commitment, merkle_root,
    };
    let key2 = KeyDependency {
        key_id: [9; 16],
        ..KEY
    };
    let entry = Entry {
        record_id: [0x22; 16],
        stored_len: 4_096,
        sha256: [0x1A; 32],
        representation: 0x0203,
        security_domain: [7; 16],
        op: OP_PRESENT,
    };
    let env = EnvelopeEntry {
        record_id: entry.record_id,
        envelope: vec![0xD2; 72],
    };
    let records = [ServedRecord {
        entry,
        parts: 1,
        complete: true,
        key: Some(key2),
        envelope: env.leaf_hash(&sha),
    }];
    let rec = [(
        nv_stx_backup::verify::data_record_key(&entry.record_id, 0),
        [0x2B; 32],
        4_300,
    )];
    let (p0, md, _) = fx(1);
    let part = receipt(
        &nv_stx_backup::verify::envelope_part_key(p0.seq, &p0.checkpoint_id, 0),
        4,
    );
    let env_objects = [EnvObject {
        key: part.key.clone(),
        sha256: part.sha256,
        size: part.size,
        records: vec![entry.record_id],
    }];
    let set = ServedSet {
        records: &records,
        rec: &rec,
        env: &env_objects,
    };
    let build = |keys: Vec<KeyDependency>| {
        let mut p = p0.clone();
        p.inventory.merkle_root = merkle_root(&[entry], &sha).unwrap();
        p.inventory.records = 1;
        p.data = data_commitment(&rec, &sha).unwrap();
        p.envelopes = EnvelopeCommitment {
            merkle_root: env_root(std::slice::from_ref(&env), &sha).unwrap(),
            records: 1,
            parts: vec![part.clone()],
        };
        p.key_dependencies_digest = key_dependencies_digest(&keys, &sha).unwrap();
        p.key_dependencies = keys;
        p.manifest_readback.read_after_receipt_index = 2;
        let scope = ReceiptScope {
            namespace: p.namespace,
            repository: p.repository,
            attempt: p.attempt,
            seq: p.seq,
        };
        let fix = |r: &mut ObjectReceipt| r.binding_mac = KeyedMac.mac(&r.mac_input(&scope));
        p.envelopes.parts.iter_mut().for_each(fix);
        let rb = &mut p.manifest_readback;
        rb.binding_mac = KeyedMac.mac(&mac_input(
            &scope,
            &rb.key,
            rb.size,
            &rb.sha256,
            rb.dest_version_id.as_deref(),
        ));
        let read = ManifestRead {
            sha256: p.manifest.sha256,
            body: manifest::body(md.state.open.as_ref().unwrap(), &p, 1),
        };
        (p, read)
    };
    let mut md1 = md.clone();
    md1.recount.records = 1;
    // md.needed_keys is [KEY] (the snapshot's); the served record adds KEY2
    let (p, read) = build(vec![KEY, key2]);
    let mut s = session(Some(&read));
    s.served = Some(&set);
    assert!(accept_checkpoint(&p, &s, &md1).is_ok());
    for keys in [vec![KEY], vec![key2]] {
        let (p, read) = build(keys);
        let mut s = session(Some(&read));
        s.served = Some(&set);
        let gap = accept_checkpoint(&p, &s, &md1).unwrap_err();
        assert_eq!((gap.check, gap.code), (Check::A13, BakCode::ProposalGap));
    }
}

/// S4.18 T2-1e-2b: every live row's `key_ref` (`md.key_refs`) is parsed by the session's strict parser and must name a
/// key version the proposal lists, agreeing on the security domain (none for a namespace-wide purpose), purpose, key,
/// version and provider, in the session's tenant and namespace. ALLOW: an agreeing key_ref, and one with no security
/// domain. DENY (A13 `BAK_PROPOSAL_GAP`): a key_ref the parser refuses, one naming another version, another provider or
/// another namespace.
#[test]
fn t21e2b_each_key_ref_is_parsed_and_must_name_a_listed_key_version() {
    use nv_stx_backup::proposal::NeededKey;
    let (p, md, read) = fx(1);
    let agreeing = NeededKey {
        tenant: tid(1),
        namespace: tid(2),
        security_domain: Some(KEY.security_domain),
        purpose: KEY.purpose,
        key_id: KEY.key_id,
        key_version: KEY.key_version,
        provider: KEY.provider,
    };
    let run = |parsed: Option<NeededKey>| {
        let mut md = md.clone();
        md.key_refs = vec![vec![0x4B; 96]];
        let parse = move |raw: &[u8]| {
            assert_eq!(raw, [0x4B; 96].as_slice(), "the stored bytes, verbatim");
            parsed
        };
        let mut s = session(Some(&read));
        s.key_ref = &parse;
        accept_checkpoint(&p, &s, &md)
    };
    assert!(run(Some(agreeing)).is_ok());
    assert!(
        run(Some(NeededKey {
            security_domain: None,
            ..agreeing
        }))
        .is_ok()
    );
    let gap = |r: Result<[u8; 32], BakRefusal>| {
        let e = r.unwrap_err();
        assert_eq!((e.check, e.code), (Check::A13, BakCode::ProposalGap));
    };
    gap(run(None));
    gap(run(Some(NeededKey {
        key_version: 4,
        ..agreeing
    })));
    gap(run(Some(NeededKey {
        provider: [0xB0; 16],
        ..agreeing
    })));
    gap(run(Some(NeededKey {
        namespace: tid(9),
        ..agreeing
    })));
}
