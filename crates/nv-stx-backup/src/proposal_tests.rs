//! SEAM-24 §3.8 A1..A13 (CT-BAK-05..09 unit halves). ALLOW: the all-good T2-1 `Full` (with and without a predecessor)
//! is accepted. DENY: for each check, one crafted input is refused by exactly that check with exactly its code; the
//! T2-1 scope refusals (incremental, segments, encryption) are `ERR_FEATURE_PLANNED` at their checks.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_types::id::TypedId;

use super::*;
use crate::destination::ObjectLockMode;
use crate::envelope::{EnvelopeCommitment, EnvelopeEntry};
use crate::inventory::{EnvObject, RecObject, ServedRecord, ServedSet};

fn sha(b: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}

/// The kernel's MAC in these tests: SHA-256 over a fixed key and the input (the real one is HMAC under the kernel's
/// own key; only equality matters here).
struct KeyedMac([u8; 32]);

impl ReceiptMac for KeyedMac {
    fn mac(&self, input: &[u8]) -> [u8; 32] {
        sha(&[self.0.as_slice(), input].concat())
    }
}

const MAC: KeyedMac = KeyedMac([0x4B; 32]);

fn tid<K: nv_stx_types::id::IdKind>(n: u8) -> TypedId<K> {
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

/// Everything one acceptance call reads.
struct Fx {
    state: BackupState,
    policy: PolicyView,
    p: CheckpointProposal,
    read: Option<ManifestRead>,
    admitted_session: bool,
    lease_active: bool,
    protection_generation: Option<u64>,
    recount: Recount,
    needed: Vec<KeyDependency>,
    /// (S4.18 T2-1e) The kernel's served set (`None`: a caller without one): records, `rec/` and `env/` parts.
    served: Option<(Vec<ServedRecord>, Vec<RecObject>, Vec<EnvObject>)>,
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

impl Fx {
    fn scope(&self) -> ReceiptScope {
        ReceiptScope {
            namespace: self.p.namespace,
            repository: self.p.repository,
            attempt: self.p.attempt,
            seq: self.p.seq,
        }
    }

    /// Re-issues every MAC for the proposal's scope, and rebuilds the stored manifest the kernel reads back from the
    /// proposal: what an honest CP-005 and the kernel's loopback put would hold after the edit.
    fn reseal(&mut self) {
        let scope = self.scope();
        let fix = |r: &mut ObjectReceipt| r.binding_mac = MAC.mac(&r.mac_input(&scope));
        fix(&mut self.p.manifest);
        self.p.snapshot_parts.iter_mut().for_each(fix);
        self.p.inventory.parts.iter_mut().for_each(fix);
        self.p.envelopes.parts.iter_mut().for_each(fix);
        let rb = &mut self.p.manifest_readback;
        rb.binding_mac = MAC.mac(&mac_input(
            &scope,
            &rb.key,
            rb.size,
            &rb.sha256,
            rb.dest_version_id.as_deref(),
        ));
        let t = self.state.open.as_ref().unwrap();
        self.read = Some(ManifestRead {
            sha256: self.p.manifest.sha256,
            body: manifest::body(t, &self.p, 0x5EED),
        });
    }

    fn run(&self) -> Result<(), BakRefusal> {
        let release = ArtifactDigest([0xCC; 32]);
        let set = self
            .served
            .as_ref()
            .map(|(records, rec, env)| ServedSet { records, rec, env });
        let i = AcceptanceInputs {
            admitted_session: self.admitted_session,
            admitted_release: release,
            tenant: tid(1),
            namespace: tid(2),
            state: &self.state,
            policy: &self.policy,
            profile_version: 4,
            provider_profile_generation: 5,
            lease_active: self.lease_active,
            protection_generation_at_barrier: self.protection_generation,
            manifest: self.read.as_ref(),
            recount: self.recount,
            needed_keys: &self.needed,
            served: set.as_ref(),
            mac: &MAC,
            sha256: &sha,
        };
        validate(&self.p, &i)
    }
}

/// The all-good T2-1 `Full` seq 2 over an accepted seq 1.
fn fx() -> Fx {
    let prev = AcceptedRef {
        seq: 1,
        barrier: barrier(1_000, &[3, 0, 9]),
        manifest_digest: [0xAA; 32],
    };
    let ticket = CheckpointTicket {
        attempt: tid(10),
        checkpoint_id: tid(11),
        tenant: tid(1),
        namespace: tid(2),
        policy: tid(3),
        policy_generation: 6,
        repository: tid(4),
        seq: 2,
        kind: CheckpointKind::Full,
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
    let keys = vec![KEY];
    let p = CheckpointProposal {
        attempt: ticket.attempt,
        checkpoint_id: ticket.checkpoint_id,
        namespace: ticket.namespace,
        policy: ticket.policy,
        policy_generation: 6,
        repository: ticket.repository,
        builder_fence: 7,
        provider_release: ArtifactDigest([0xCC; 32]),
        seq: 2,
        kind: CheckpointKind::Full,
        base_seq: 2,
        barrier_digest: ticket.barrier.digest(&sha),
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
        key_dependencies_digest: key_dependencies_digest(&keys, &sha).unwrap(),
        key_dependencies: keys,
        extension_state_digest: [6; 32],
        encryption: BackupEncryption::None,
        envelopes: EnvelopeCommitment::empty(&sha),
    };
    let mut f = Fx {
        state: BackupState {
            builder_fence: 7,
            accepted: Some(prev),
            open: Some(ticket),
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
        p,
        read: None,
        admitted_session: true,
        lease_active: true,
        protection_generation: None,
        recount: Recount {
            records: 40,
            stored_bytes: 4_096,
        },
        needed: vec![KEY],
        served: None,
    };
    f.reseal();
    f
}

fn refused(f: &Fx) -> (Check, BakCode) {
    let r = f.run().expect_err("refused");
    (r.check, r.code)
}

#[test]
fn allow_the_all_good_full_is_accepted_with_and_without_a_predecessor() {
    assert_eq!(fx().run(), Ok(()));
    // the first checkpoint of a repository: seq 1, no predecessor, no previous barrier
    let mut f = fx();
    f.state.accepted = None;
    let t = f.state.open.as_mut().unwrap();
    t.seq = 1;
    t.base_seq = 1;
    t.prev = None;
    f.p.seq = 1;
    f.p.base_seq = 1;
    f.p.prev_manifest_digest = None;
    f.reseal();
    assert_eq!(f.run(), Ok(()));
}

#[test]
fn deny_a1_another_session_fence_or_release_is_fenced() {
    let mut f = fx();
    f.admitted_session = false;
    assert_eq!(refused(&f), (Check::A1, BakCode::ProposalFenced));
    let mut f = fx();
    f.p.builder_fence = 6;
    assert_eq!(refused(&f), (Check::A1, BakCode::ProposalFenced));
    let mut f = fx();
    f.p.provider_release = ArtifactDigest([0xCD; 32]);
    assert_eq!(refused(&f), (Check::A1, BakCode::ProposalFenced));
}

#[test]
fn deny_a2_another_namespace_policy_or_repository_is_a_scope_mismatch() {
    let mut f = fx();
    f.p.namespace = tid(9);
    assert_eq!(refused(&f), (Check::A2, BakCode::ScopeMismatch));
    let mut f = fx();
    f.p.repository = tid(9);
    assert_eq!(refused(&f), (Check::A2, BakCode::ScopeMismatch));
    // a repository descriptor that binds another namespace
    let mut f = fx();
    f.policy.repository_namespace = tid(9);
    assert_eq!(refused(&f), (Check::A2, BakCode::ScopeMismatch));
}

#[test]
fn deny_a3_a_moved_policy_or_profile_generation_is_stale() {
    let mut f = fx();
    f.policy.generation = 7;
    assert_eq!(refused(&f), (Check::A3, BakCode::ProposalStale));
    let mut f = fx();
    f.state.open.as_mut().unwrap().profile_version = 3;
    assert_eq!(refused(&f), (Check::A3, BakCode::ProposalStale));
}

#[test]
fn deny_a4_another_ticket_a_lost_lease_or_an_incremental() {
    // CP-005 names a barrier the kernel did not issue
    let mut f = fx();
    f.p.barrier_digest = barrier(2_001, &[5, 0, 9]).digest(&sha);
    assert_eq!(refused(&f), (Check::A4, BakCode::ProposalStale));
    let mut f = fx();
    f.p.attempt = tid(20);
    f.reseal();
    assert_eq!(refused(&f), (Check::A4, BakCode::ProposalStale));
    let mut f = fx();
    f.state.open = None;
    assert_eq!(refused(&f), (Check::A4, BakCode::ProposalStale));
    let mut f = fx();
    f.lease_active = false;
    assert_eq!(refused(&f), (Check::A4, BakCode::SnapshotFenced));
    let mut f = fx();
    f.state.open.as_mut().unwrap().kind = CheckpointKind::Incremental;
    f.p.kind = CheckpointKind::Incremental;
    f.reseal();
    assert_eq!(refused(&f), (Check::A4, BakCode::FeaturePlanned));
}

#[test]
fn deny_a5_a_barrier_that_does_not_dominate_the_accepted_one() {
    // equal timestamp: not dominating
    let mut f = fx();
    f.state.accepted.as_mut().unwrap().barrier = barrier(2_000, &[5, 0, 9]);
    assert_eq!(refused(&f), (Check::A5, BakCode::BarrierInvalid));
    // a partition behind the accepted barrier
    let mut f = fx();
    f.state.accepted.as_mut().unwrap().barrier = barrier(1_000, &[6, 0, 9]);
    assert_eq!(refused(&f), (Check::A5, BakCode::BarrierInvalid));
}

#[test]
fn deny_a6_segments_in_a_t2_1_full_are_planned() {
    let mut f = fx();
    f.p.segments = vec![SegmentReceipt {
        partition: 0,
        from_exclusive: 3,
        to_inclusive: 5,
        events: 2,
        object: receipt("seg/0000/0000000000000003-0000000000000005.sg", 9),
    }];
    assert_eq!(refused(&f), (Check::A6, BakCode::FeaturePlanned));
}

#[test]
fn deny_a7_a_broken_hash_chain_or_a_full_off_its_base() {
    let mut f = fx();
    f.p.prev_manifest_digest = Some([0xAB; 32]);
    f.reseal();
    assert_eq!(refused(&f), (Check::A7, BakCode::ChainBroken));
    let mut f = fx();
    f.p.prev_manifest_digest = None;
    f.reseal();
    assert_eq!(refused(&f), (Check::A7, BakCode::ChainBroken));
    let mut f = fx();
    f.state.open.as_mut().unwrap().base_seq = 1;
    f.p.base_seq = 1;
    f.reseal();
    assert_eq!(refused(&f), (Check::A7, BakCode::ChainBroken));
}

#[test]
fn deny_a8_a_forged_moved_or_undurable_receipt() {
    // a MAC that is not the kernel's
    let mut f = fx();
    f.p.snapshot_parts[0].binding_mac[0] ^= 1;
    assert_eq!(refused(&f), (Check::A8, BakCode::ReceiptInvalid));
    // a receipt MAC'd for another checkpoint (seq 1) cannot move to this one
    let mut f = fx();
    let moved = ReceiptScope {
        seq: 1,
        ..f.scope()
    };
    let r = &mut f.p.inventory.parts[0];
    r.binding_mac = MAC.mac(&r.mac_input(&moved));
    assert_eq!(refused(&f), (Check::A8, BakCode::ReceiptInvalid));
    // another durability class than the destination's
    let mut f = fx();
    f.p.manifest.durability = DurabilityClass::QualifiedS3Durable {
        qualification_id: [1; 16],
    };
    assert_eq!(refused(&f), (Check::A8, BakCode::ReceiptInvalid));
    // the readback's own MAC
    let mut f = fx();
    f.p.manifest_readback.binding_mac[31] ^= 1;
    assert_eq!(refused(&f), (Check::A8, BakCode::ReceiptInvalid));
}

#[test]
fn deny_a9_no_readback_another_body_or_a_readback_before_the_last_receipt() {
    let mut f = fx();
    f.read = None;
    assert_eq!(refused(&f), (Check::A9, BakCode::CheckpointNotDurable));
    // the stored manifest commits to another inventory than the proposal
    let mut f = fx();
    f.read
        .as_mut()
        .unwrap()
        .body
        .inventory
        .as_mut()
        .unwrap()
        .records = 41;
    assert_eq!(refused(&f), (Check::A9, BakCode::CheckpointNotDurable));
    // the kernel read other bytes than the receipt names
    let mut f = fx();
    f.read.as_mut().unwrap().sha256 = [0xEE; 32];
    assert_eq!(refused(&f), (Check::A9, BakCode::CheckpointNotDurable));
    let mut f = fx();
    f.p.manifest_readback.read_after_receipt_index = 0;
    f.reseal();
    assert_eq!(refused(&f), (Check::A9, BakCode::CheckpointNotDurable));
}

#[test]
fn deny_a10_a_sync_scope_or_a_protection_generation_beyond_the_watermark() {
    let mut f = fx();
    f.policy.sync_scope = SyncScope::ProtectionOnly;
    assert_eq!(refused(&f), (Check::A10, BakCode::ProtectionIncomplete));
    let mut f = fx();
    f.protection_generation = Some(1);
    assert_eq!(refused(&f), (Check::A10, BakCode::ProtectionIncomplete));
}

#[test]
fn deny_a11_an_encrypted_policy_is_planned_and_another_encryption_is_stale() {
    let mut f = fx();
    f.policy.encryption = BackupEncryption::Encrypted {
        code: 0x0203,
        key_version: 2,
    };
    assert_eq!(refused(&f), (Check::A11, BakCode::FeaturePlanned));
    let mut f = fx();
    f.p.encryption = BackupEncryption::Encrypted {
        code: 0x0203,
        key_version: 2,
    };
    f.reseal();
    assert_eq!(refused(&f), (Check::A11, BakCode::ProposalStale));
}

#[test]
fn deny_a12_a_paused_policy_never_accepts() {
    let mut f = fx();
    f.policy.active = false;
    assert_eq!(refused(&f), (Check::A12, BakCode::PolicyPaused));
}

#[test]
fn deny_a13_a_recount_mismatch_or_a_missing_key_version() {
    let mut f = fx();
    f.recount.records = 41;
    assert_eq!(refused(&f), (Check::A13, BakCode::ProposalGap));
    // a key version a counted record needs is not listed
    let mut f = fx();
    f.needed.push(KeyDependency {
        key_version: 4,
        ..KEY
    });
    assert_eq!(refused(&f), (Check::A13, BakCode::ProposalGap));
    // the digest does not cover the list
    let mut f = fx();
    f.p.key_dependencies_digest = [0; 32];
    f.reseal();
    assert_eq!(refused(&f), (Check::A13, BakCode::ProposalGap));
    // an increment count in a Full
    let mut f = fx();
    f.p.inventory.added = 1;
    f.reseal();
    assert_eq!(refused(&f), (Check::A13, BakCode::ProposalGap));
}

/// The kernel's served set of two records (record 1 in two chunks, record 2 in one), every part put; and `fx()` with a
/// proposal whose inventory and data commit to exactly that set.
fn served_fx() -> Fx {
    use crate::inventory::{Entry, OP_PRESENT, data_commitment, merkle_root};
    use crate::verify::data_record_key;
    let entry = |rid: u8, len: u64| Entry {
        record_id: [rid; 16],
        stored_len: len,
        sha256: [rid ^ 0x40; 32],
        representation: 0x0201,
        security_domain: [0x5D; 16],
        op: OP_PRESENT,
    };
    let records = vec![
        ServedRecord {
            entry: entry(1, 3_000),
            parts: 2,
            complete: true,
            key: None,
            envelope: None,
        },
        ServedRecord {
            entry: entry(2, 1_096),
            parts: 1,
            complete: true,
            key: None,
            envelope: None,
        },
    ];
    let mut rec: Vec<RecObject> = vec![
        (data_record_key(&[1; 16], 0), [0x10; 32], 2_000),
        (data_record_key(&[1; 16], 1), [0x11; 32], 1_200),
        (data_record_key(&[2; 16], 0), [0x20; 32], 1_300),
    ];
    rec.sort();
    let mut f = fx();
    let entries: Vec<Entry> = records.iter().map(|r| r.entry).collect();
    f.p.inventory.merkle_root = merkle_root(&entries, &sha).unwrap();
    f.p.inventory.records = 2;
    f.p.inventory.stored_bytes = 4_096;
    f.recount = Recount {
        records: 2,
        stored_bytes: 4_096,
    };
    f.p.data = data_commitment(&rec, &sha).unwrap();
    f.served = Some((records, rec, Vec::new()));
    f.reseal();
    f
}

/// S4.18 T2-1e (R-e5): A13 holds the inventory and data to the kernel's served set. ALLOW the equal proposal; DENY,
/// each `BAK_PROPOSAL_GAP`, an inventory or data commitment that differs from the kernel's, a record not served whole,
/// a part never put, and records proposed that were never served.
#[test]
fn a13_the_inventory_and_data_are_the_kernels_served_set() {
    assert_eq!(served_fx().run(), Ok(()));
    // the empty set takes the empty roots (CP-005's builder for an inline namespace)
    let mut f = fx();
    let empty = sha(b"NXBK-empty");
    f.p.inventory.merkle_root = empty;
    (f.p.inventory.records, f.p.inventory.stored_bytes) = (0, 0);
    f.recount = Recount {
        records: 0,
        stored_bytes: 0,
    };
    f.p.data = ReceiptCommitment {
        merkle_root: empty,
        objects: 0,
        bytes: 0,
    };
    f.served = Some((Vec::new(), Vec::new(), Vec::new()));
    f.reseal();
    assert_eq!(f.run(), Ok(()));
    let gap = (Check::A13, BakCode::ProposalGap);
    // another image digest than the one the kernel computed
    let mut f = served_fx();
    f.served.as_mut().unwrap().0[1].entry.sha256[0] ^= 1;
    assert_eq!(refused(&f), gap);
    // a rec/ part whose stored digest is not the one the proposal's data commits to
    let mut f = served_fx();
    f.served.as_mut().unwrap().1[0].1[0] ^= 1;
    assert_eq!(refused(&f), gap);
    // a record not served whole
    let mut f = served_fx();
    f.served.as_mut().unwrap().0[0].complete = false;
    assert_eq!(refused(&f), gap);
    // a part never put (the kernel's data and the proposal's both without it)
    let mut f = served_fx();
    f.served.as_mut().unwrap().1.remove(1);
    f.p.data = crate::inventory::data_commitment(&f.served.as_ref().unwrap().1, &sha).unwrap();
    f.reseal();
    assert_eq!(refused(&f), gap);
    // the proposal names records the kernel never served (its recount agrees, its served set is empty)
    let mut f = served_fx();
    f.served = Some((Vec::new(), Vec::new(), Vec::new()));
    assert_eq!(refused(&f), gap);
}

/// The envelope of served record 1 in [`sealed_fx`].
fn envelope_1() -> EnvelopeEntry {
    EnvelopeEntry {
        record_id: [1; 16],
        envelope: vec![0xD1; 72],
    }
}

/// S4.18 T2-1e-2: [`served_fx`] with record 1 sealed under [`KEY`]: its envelope stored in one `env/` part, the
/// proposal's key list exactly [`KEY`] and its envelope commitment exactly the kernel's.
fn sealed_fx() -> Fx {
    let mut f = served_fx();
    let (records, _, env) = f.served.as_mut().unwrap();
    records[0].key = Some(KEY);
    records[0].envelope = envelope_1().leaf_hash(&sha);
    let part = receipt(&crate::verify::envelope_part_key(2, &tid(11), 0), 0xE0);
    env.push(EnvObject {
        key: part.key.clone(),
        sha256: part.sha256,
        size: part.size,
        records: vec![[1; 16]],
    });
    f.needed = Vec::new();
    f.p.envelopes = EnvelopeCommitment {
        merkle_root: crate::envelope::merkle_root(&[envelope_1()], &sha).unwrap(),
        records: 1,
        parts: vec![part],
    };
    // the readback follows every other object, the env/ part included
    f.p.manifest_readback.read_after_receipt_index = 2;
    f.reseal();
    f
}

/// S4.18 T2-1e-2 (the SEAM-24 owner's ruling, A13 EXACT): ALLOW the proposal whose keys are exactly the served union
/// and whose envelopes are exactly the served ones. DENY, each `BAK_PROPOSAL_GAP`: a key missing, an extra key, a
/// forged key (one field changed), a bad digest, a tampered envelope, a short envelope commitment (count or a part not
/// put), a part the kernel never stored, an envelope held by no part or by two, a keyed record without an envelope.
#[test]
fn a13_the_keys_and_envelopes_are_exactly_the_kernels_served_ones() {
    let gap = (Check::A13, BakCode::ProposalGap);
    // the sealed record's key was never listed: missing
    let mut f = sealed_fx();
    f.p.key_dependencies = Vec::new();
    f.p.key_dependencies_digest = key_dependencies_digest(&[], &sha).unwrap();
    f.reseal();
    assert_eq!(refused(&f), gap);
    let with_keys = |keys: Vec<KeyDependency>| {
        let mut f = sealed_fx();
        f.p.key_dependencies_digest = key_dependencies_digest(&keys, &sha).unwrap();
        f.p.key_dependencies = keys;
        f.reseal();
        f
    };
    // ALLOW: exactly the served key
    assert_eq!(with_keys(vec![KEY]).run(), Ok(()));
    // an extra key version nothing served or needs
    let extra = KeyDependency {
        key_version: 4,
        ..KEY
    };
    assert_eq!(refused(&with_keys(vec![KEY, extra])), gap);
    // forged: the served key version under another provider, bep or wrap algorithm
    for forged in [
        KeyDependency {
            provider: [0xA1; 16],
            ..KEY
        },
        KeyDependency {
            bep: [0xBF; 16],
            ..KEY
        },
        KeyDependency { wrap_alg: 2, ..KEY },
    ] {
        assert_eq!(refused(&with_keys(vec![forged])), gap);
    }
    // a digest that does not cover the list
    let mut f = with_keys(vec![KEY]);
    f.p.key_dependencies_digest[0] ^= 1;
    f.reseal();
    assert_eq!(refused(&f), gap);
    // a tampered envelope: the proposal's root is not the kernel's
    let mut f = with_keys(vec![KEY]);
    let mut tampered = envelope_1();
    tampered.envelope[0] ^= 1;
    f.p.envelopes.merkle_root = crate::envelope::merkle_root(&[tampered], &sha).unwrap();
    f.reseal();
    assert_eq!(refused(&f), gap);
    // short: the count, or the part list without the stored part
    let mut f = with_keys(vec![KEY]);
    f.p.envelopes.records = 0;
    f.reseal();
    assert_eq!(refused(&f), gap);
    let mut f = with_keys(vec![KEY]);
    f.p.envelopes.parts.clear();
    f.reseal();
    assert_eq!(refused(&f), gap);
    // a plaintext commitment for a checkpoint holding a sealed record
    let mut f = with_keys(vec![KEY]);
    f.p.envelopes = EnvelopeCommitment::empty(&sha);
    f.reseal();
    assert_eq!(refused(&f), gap);
    // the kernel stored no env/ part, or one holding no envelope, or the envelope twice
    let mut f = with_keys(vec![KEY]);
    f.served.as_mut().unwrap().2.clear();
    assert_eq!(refused(&f), gap);
    let mut f = with_keys(vec![KEY]);
    f.served.as_mut().unwrap().2[0].records.clear();
    assert_eq!(refused(&f), gap);
    let mut f = with_keys(vec![KEY]);
    let mut twice = f.served.as_ref().unwrap().2[0].clone();
    twice.key = crate::verify::envelope_part_key(2, &tid(11), 1);
    f.served.as_mut().unwrap().2.push(twice);
    assert_eq!(refused(&f), gap);
    // a record served with a key but no envelope
    let mut f = with_keys(vec![KEY]);
    f.served.as_mut().unwrap().0[0].envelope = None;
    assert_eq!(refused(&f), gap);
    // a second sealed record under another key: the proposal listing only KEY misses it
    let mut f = with_keys(vec![KEY]);
    f.served.as_mut().unwrap().0[1].key = Some(extra);
    assert_eq!(refused(&f), gap);
}

/// S4.18 T2-1e-2: A8 covers the `env/` parts' receipts and A9 the envelope commitment the signed manifest binds.
#[test]
fn a8_a9_cover_the_envelope_parts_and_commitment() {
    assert_eq!(sealed_fx().run(), Ok(()));
    let mut f = sealed_fx();
    f.p.envelopes.parts[0].binding_mac[0] ^= 1;
    assert_eq!(refused(&f), (Check::A8, BakCode::ReceiptInvalid));
    // the stored manifest binds another envelope root than the proposal's (nv-stx7's I3)
    let mut f = sealed_fx();
    let t = f.state.open.clone().unwrap();
    let mut other = f.p.clone();
    other.envelopes.merkle_root[0] ^= 1;
    f.read = Some(ManifestRead {
        sha256: f.p.manifest.sha256,
        body: manifest::body(&t, &other, 0x5EED),
    });
    assert_eq!(refused(&f), (Check::A9, BakCode::CheckpointNotDurable));
}

#[test]
fn the_first_failure_in_table_order_wins() {
    // A2 and A12 both fail: A2 is reported
    let mut f = fx();
    f.p.namespace = tid(9);
    f.policy.active = false;
    assert_eq!(refused(&f), (Check::A2, BakCode::ScopeMismatch));
}

#[test]
fn the_codes_are_the_seam_names() {
    assert_eq!(BakCode::ProposalGap.name(), "BAK_PROPOSAL_GAP");
    assert_eq!(
        BakCode::CheckpointNotDurable.name(),
        "BAK_CHECKPOINT_NOT_DURABLE"
    );
    assert_eq!(BakCode::FeaturePlanned.name(), "ERR_FEATURE_PLANNED");
}

#[test]
fn a_proposal_round_trips_through_its_recovery_v1_bytes() {
    use prost::Message;
    let p = sealed_fx().p;
    let bytes = wire::Proposal::from(&p).encode_to_vec();
    let back =
        CheckpointProposal::try_from(&wire::Proposal::decode(bytes.as_slice()).unwrap()).unwrap();
    assert_eq!(back, p);
    // a missing readback is refused, never defaulted
    let mut w = wire::Proposal::from(&p);
    w.manifest_readback = None;
    assert_eq!(
        CheckpointProposal::try_from(&w).unwrap_err(),
        wire::WireError("manifest_readback")
    );
    // (T2-1e-2) a missing envelope commitment, or a key dependency missing a field, is refused too
    let mut w = wire::Proposal::from(&p);
    w.envelopes = None;
    assert_eq!(
        CheckpointProposal::try_from(&w).unwrap_err(),
        wire::WireError("envelopes")
    );
    let mut w = wire::Proposal::from(&fx().p);
    w.key_dependencies[0].provider.clear();
    assert!(CheckpointProposal::try_from(&w).is_err());
    let mut w = wire::Proposal::from(&fx().p);
    w.key_dependencies[0].wrap_alg = 0;
    assert!(CheckpointProposal::try_from(&w).is_err());
}
