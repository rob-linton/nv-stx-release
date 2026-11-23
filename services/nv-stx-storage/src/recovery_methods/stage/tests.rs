//! S4.18 T4-3d d1: the restore stage host methods against a scripted port (CP-019, the restore read path and the ring
//! scripted; the handle codec, the plan check, the part check and the batch plan real). CT-BAK-20 (staging), CT-BAK-28
//! (the plan re-verified), CT-LK-26 (no qualified time refuses).
//!
//! - ALLOW: an admitted session's `BeginStage` → `StageMetadata` × n → `CompleteStage` stages every batch of every
//!   listed part in order, reading only the seal, manifest, descriptor and listed parts (each part once) and reaches
//!   `Staged`, then (d2) `Verified` in a separate verify; a replay of the last batch writes nothing; a handle sealed
//!   before a ring rotation still opens.
//! - d2 (rulings M2, L1, Q-4): a `CompleteStage` replayed after `Verified` answers `Verified` and writes nothing; a
//!   verify that does not complete leaves `Staged` committed and the lease kept, and a replayed `CompleteStage`
//!   verifies; a verification refusal fails the restore (step 3); a re-adopting `BeginStage` (a fresh handle, or a new
//!   start's generation) keeps the batch bases, reads no part again for them, and the completion check still refuses
//!   until every part is staged; bases are never kept over other verified parts.
//! - DENY, each staging nothing: a stage method without a session admission; a lease of another session epoch; no
//!   clock or an unsynced one (`LK_TIME_UNQUALIFIED`); an expired handle (upper bound at its expiry); a tampered handle,
//!   another namespace's, another restore's; a ring member past its `not_after_ms` (no handle) or retired; a record
//!   moved to another generation (before any CP-019 call) and a genuine handle of a stale generation
//!   (`BAK_RESTORE_STATE_CONFLICT`); a part past the manifest or not holding the batch; a part whose SHA-256 is not the
//!   manifest's and a tampered manifest (the staging fails, step 1); a completion whose report is not the cursor (step
//!   2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::sync::Mutex;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::container::{
    self, Container, ContainerHeader, ENCRYPTION_NONE, FLAG_SIGNED_TRAILER, ObjectKind,
    SIG_ALG_ECDSA_P256_SHA256, SignedTrailer,
};
use nv_stx_backup::restore_stage::{Admit, batch_digest};
use nv_stx_backup::verify::{self, P256_SPKI_PREFIX};
use nv_stx_backup::{families, snapshot, wire};
use nv_stx_cp_019_tikv_metadata::token_seal::RingKey;
use nv_stx_errors::{ErrorCode, md};
use nv_stx_locks::time::TimeEvidenceId;
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::{CheckpointId, NamespaceId, NodeId, TenantId};
use zeroize::Zeroizing;

use super::*;
use crate::recovery_host::PlannedMethods;

const TENANT: [u8; 16] = [0x11; 16];
const NS: [u8; 16] = [0x22; 16];
/// The tenant, namespace and repository are CP-019's backup-read world's (`test_doubles::backup_read`: `TENANT`,
/// `ns_a`, `REPOSITORY`), so the product read path's tests (`product`) read this repository.
const REPO: [u8; 16] = [0xB2; 16];
const CK: [u8; 16] = [0xC9; 16];
const RD: [u8; 16] = [0xD1; 16];
const SEQ: u64 = 9;
const PLAN: [u8; 32] = [0x9D; 32];
const CLUSTER: [u8; 16] = [0xC1; 16];
const DIGEST: [u8; 32] = [0x5A; 32];
/// The clock's lower bound in the tests, Unix milliseconds.
const LOWER: i64 = 1_800_000_000_000;
/// The clock's uncertainty: upper - lower > 0, so an issuance on the upper bound would differ.
const WIDTH: i64 = 4_000;

fn sha(b: &[u8]) -> [u8; 32] {
    crate::recovery_methods::sha256(b)
}

fn home() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
    }
}

fn rd() -> RestoreId {
    RestoreId::from_bytes(RD).unwrap()
}

/// The restore start's verified caller `who` (a local user of the home tenant, cluster authority) at state generation
/// `generation`.
fn requester_of(who: u8, generation: u64) -> StageRequester {
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::id::{CredentialId, PrincipalId};
    use nv_stx_types::principal::{
        AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
    };
    StageRequester {
        principal: PrincipalContext {
            principal: PrincipalId::from_bytes([who; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap()),
            credential: CredentialRef {
                id: CredentialId::from_bytes([0x6C; 16]).unwrap(),
                generation: CredentialGeneration::new(3).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes(CLUSTER).unwrap()),
        },
        state_generation: generation,
        resumed: None,
    }
}

/// The scripted port's requester (the scripted read path does not authorize).
fn requester() -> StageRequester {
    requester_of(0x50, 7)
}

fn ck() -> CheckpointId {
    CheckpointId::from_bytes(CK).unwrap()
}

fn sign(kp: &EcdsaKeyPair, msg: &[u8]) -> Vec<u8> {
    kp.sign(&aws_lc_rs::rand::SystemRandom::new(), msg)
        .unwrap()
        .as_ref()
        .to_vec()
}

fn header(kind: ObjectKind, flags: u16, seq: u64) -> ContainerHeader {
    ContainerHeader {
        kind,
        flags,
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
        subject: Id128::from_bytes(REPO).unwrap(),
        checkpoint_seq: seq,
        encryption_code: ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    }
}

/// An MD value of family `0x03` owned by the home namespace.
fn value() -> Vec<u8> {
    let mut v = b"MD\x01".to_vec();
    v.extend_from_slice(&[0x30, 0x03, 0x01, 0x03, 0x01, 0, 1, 0, 0]);
    v.extend_from_slice(&TENANT);
    v.extend_from_slice(&NS);
    v.extend_from_slice(&[0; 8]);
    v.extend_from_slice(b"body");
    v
}

/// Part `p`'s frames: `rows` rows of family `0x03`.
fn frames(p: usize, rows: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..rows {
        snapshot::push_row(&mut out, 0x03, format!("p{p}k{i:06}").as_bytes(), &value()).unwrap();
    }
    out
}

/// The stored kind-4 part with `frames` as its body.
fn part(frames: &[u8]) -> Vec<u8> {
    container::encode(
        &Container {
            header: header(ObjectKind::SnapshotPart, 0, SEQ),
            body: frames.to_vec(),
            trailer: None,
        },
        &sha,
    )
    .unwrap()
}

/// The home repository's sealed `Full` at [`SEQ`] listing one snapshot part per entry of `rows`, signed by `op`: its
/// objects by key, and the manifest digest the seal accepts.
fn repository(op: &EcdsaKeyPair, rows: &[usize]) -> (HashMap<String, Vec<u8>>, [u8; 32]) {
    let parts: Vec<Vec<u8>> = rows
        .iter()
        .enumerate()
        .map(|(p, n)| frames(p, *n))
        .collect();
    repository_of(op, &parts, HashMap::new(), None)
}

/// (T4-3f-2a) [`repository`] with each snapshot part's frames `parts`, the extra objects `extra` (inventory and `rec/`
/// parts) and the manifest's `inventory`.
fn repository_of(
    op: &EcdsaKeyPair,
    parts: &[Vec<u8>],
    extra: HashMap<String, Vec<u8>>,
    inventory: Option<wire::Inventory>,
) -> (HashMap<String, Vec<u8>>, [u8; 32]) {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(op.public_key().as_ref());
    let mut objects = extra;
    let mut receipts = Vec::new();
    for (p, f) in parts.iter().enumerate() {
        let bytes = part(f);
        let key = verify::snapshot_part_key(SEQ, &ck(), u32::try_from(p).unwrap());
        receipts.push(wire::Receipt {
            key: key.clone(),
            size: bytes.len() as u64,
            sha256: sha(&bytes).to_vec(),
            ..wire::Receipt::default()
        });
        objects.insert(key, bytes);
    }
    let m = wire::Manifest {
        repository: REPO.to_vec(),
        checkpoint_id: CK.to_vec(),
        seq: SEQ,
        kind: 1,
        base_seq: SEQ,
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        profile_version: 4,
        encryption: Some(wire::Encryption {
            code: u32::from(ENCRYPTION_NONE),
            key_version: 0,
        }),
        families: families::snapshot_families()
            .into_iter()
            .map(u32::from)
            .collect(),
        snapshot_parts: receipts,
        inventory,
        ..wire::Manifest::default()
    };
    let mh = header(ObjectKind::Manifest, FLAG_SIGNED_TRAILER, SEQ);
    let body = m.encode_to_vec();
    let input = container::signing_input(&mh, &body, &sha).unwrap();
    let manifest = container::encode(
        &Container {
            header: mh,
            body,
            trailer: Some(SignedTrailer {
                alg: SIG_ALG_ECDSA_P256_SHA256,
                signer_spki_sha256: sha(&der),
                signature: sign(op, &input),
            }),
        },
        &sha,
    )
    .unwrap();
    let digest = nv_stx_backup::manifest::commitment(&nv_stx_backup::manifest::strip(&m), &sha);
    let mut a = wire::Acceptance {
        checkpoint_id: CK.to_vec(),
        seq: SEQ,
        barrier_ts: 7,
        manifest_digest: digest.to_vec(),
        accepted_commit_ts: 9,
        signer_spki_sha256: sha(&der).to_vec(),
        ..wire::Acceptance::default()
    };
    a.signature = sign(op, &nv_stx_backup::manifest::seal_signing_input(&a));
    let seal = container::encode(
        &Container {
            header: header(ObjectKind::Seal, FLAG_SIGNED_TRAILER, SEQ),
            body: a.encode_to_vec(),
            trailer: Some(SignedTrailer {
                alg: SIG_ALG_ECDSA_P256_SHA256,
                signer_spki_sha256: sha(&der),
                signature: a.signature.clone(),
            }),
        },
        &sha,
    )
    .unwrap();
    let descriptor = container::encode(
        &Container {
            header: header(ObjectKind::Repository, 0, 0),
            body: b"repository descriptor".to_vec(),
            trailer: None,
        },
        &sha,
    )
    .unwrap();
    objects.insert(verify::seal_key(SEQ), seal);
    objects.insert(verify::manifest_key(SEQ, &ck()), manifest);
    objects.insert(verify::DESCRIPTOR_KEY.to_owned(), descriptor);
    (objects, digest)
}

/// One ring member: `(key_id, secret, state, not_after_ms)`.
type Member = (u32, &'static Zeroizing<[u8; 32]>, RingKeyState, u64);

/// A `cp019-token-root` ring of [`Member`]s.
struct TestRing {
    members: Mutex<Vec<Member>>,
    active: Mutex<Option<u32>>,
}

fn secret(b: u8) -> &'static Zeroizing<[u8; 32]> {
    Box::leak(Box::new(Zeroizing::new([b; 32])))
}

impl TokenRootRing for TestRing {
    fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
        let m = self.members.lock().unwrap();
        m.iter()
            .find(|(id, ..)| *id == key_id)
            .map(|(_, s, state, not_after_ms)| RingKey {
                secret: s,
                state: *state,
                not_after_ms: *not_after_ms,
            })
    }
    fn active(&self) -> Option<u32> {
        *self.active.lock().unwrap()
    }
}

/// The scripted CP-019, repository and ring.
struct Script {
    ring: TestRing,
    record: Mutex<RestoreRecord>,
    objects: Mutex<HashMap<String, Vec<u8>>>,
    reads: Mutex<Vec<String>>,
    staged: Mutex<Vec<u32>>,
    fails: Mutex<Vec<(ErrorCode, FailStep)>>,
    /// (d2) The verify's scripted answers, consumed in order (empty: `Verified`).
    verify_script: Mutex<Vec<Result<Option<ErrorCode>, ErrorCode>>>,
    /// (d2) The order the CP-019 completion and verify calls came in.
    calls: Mutex<Vec<&'static str>>,
    /// (d2) A transient refusal of the batch at this index, once (nothing written).
    stage_fault: Mutex<Option<(u32, ErrorCode)>>,
    /// (T4-3f-2a item 4) The scripted record store and live `0x22` rows.
    rec: RecordScript,
}

/// (T4-3f-2a item 4) The scripted record half: live `0x22` rows by RecordId, each write call's RecordIds, the record
/// lease renewals, the fills each staged batch carried, and faults.
#[derive(Default)]
pub(super) struct RecordScript {
    pub(super) live: Mutex<HashMap<[u8; 16], RecordDirectoryEntry>>,
    pub(super) live_reads: Mutex<Vec<Vec<RecordDirectoryKey>>>,
    pub(super) writes: Mutex<Vec<Vec<[u8; 16]>>>,
    pub(super) renewals: Mutex<Vec<StagingLeaseId>>,
    pub(super) fills: Mutex<Vec<(u32, Vec<RecordFill>)>>,
    /// Flip one byte of every read-back image (a copy that differs from the source).
    pub(super) flip_copy: Mutex<bool>,
    /// The requester re-check's refusal from now on (a revocation between batches).
    pub(super) requester_fault: Mutex<Option<ErrorCode>>,
    /// (T4-3f-2b item 2) Each written copy's image by RecordId, as the store holds it.
    pub(super) copies: Mutex<HashMap<[u8; 16], Vec<u8>>>,
    /// (T4-3f-2b item 2) The re-read's refusal of the next read, once (a read that does not complete).
    pub(super) read_fault: Mutex<Option<ErrorCode>>,
    /// (T4-3f-2b item 2) The RecordIds whose staged rows the verify re-read read back.
    pub(super) rereads: Mutex<Vec<[u8; 16]>>,
    /// (T4-3f-2b) The namespace whose restore record does not read (a store error).
    pub(super) record_fault: Mutex<Option<NamespaceScope>>,
    /// (T4-3f-2b commit C) Whether the restart pass sees the home namespace (off: the earlier tests' world).
    pub(super) restart_on: Mutex<bool>,
    /// (commit C) Each resume's guard and mint (`resume` calls), and its scripted refusal.
    pub(super) resumes: Mutex<u32>,
    pub(super) resume_fault: Mutex<Option<ErrorCode>>,
    /// (commit C) Each restart failure, as CP-019 wrote it.
    pub(super) restart_fails: Mutex<Vec<RestartFail>>,
    /// (commit C) The state of each `bak.restore.resumed` cause-1 row a resumed step carried (the product's
    /// `owed_resumed`), in order.
    pub(super) resumed_rows: Mutex<Vec<u32>>,
    /// (S4.18 T4-3f-2b) This storage's admitted node when not [`NODE_A`] (a second node over the same CP-019 world).
    pub(super) node: Mutex<Option<[u8; 16]>>,
}

/// (S4.18 T4-3f-2b) The node `env`'s restore was started on (its `driver_node`) and the scripted port's own by default.
pub(super) const NODE_A: [u8; 16] = [0xA1; 16];
/// (S4.18 T4-3f-2b) A second storage node of the same cluster.
pub(super) const NODE_B: [u8; 16] = [0xB2; 16];

impl RecordScript {
    /// (commit C) The product's rule, scripted: a step that writes carries the resume's owed row, once.
    fn carry(&self, lease: &StageLease) {
        if let Some(r) = lease.requester.resumed.as_ref()
            && r.pending.swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            self.resumed_rows.lock().unwrap().push(r.state);
        }
    }
}

fn written(r: &RestoreRecord, replayed: bool) -> StageWritten {
    StageWritten {
        restore: rd(),
        state: r.state(),
        stage_generation: r.stage_generation,
        cursor: cursor_of(r).unwrap(),
        discard_pending: false,
        audit: None,
        replayed,
    }
}

impl StagePort for Arc<Script> {
    fn cluster(&self) -> Option<ClusterId> {
        Some(ClusterId::from_bytes(CLUSTER).unwrap())
    }
    fn ring(&self) -> &dyn TokenRootRing {
        &self.ring
    }
    fn record(&self, lease: &StageLease) -> Result<Option<RestoreRecord>, ErrorCode> {
        if *self.rec.record_fault.lock().unwrap() == Some(lease.scope) {
            return Err(md::MD_QUORUM_UNAVAILABLE);
        }
        Ok(Some(self.record.lock().unwrap().clone()))
    }
    fn read_object(
        &self,
        _: &StageLease,
        _: &RestoreRecord,
        key: &str,
        max: usize,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        assert_eq!(max, PART_READ_MAX);
        self.reads.lock().unwrap().push(key.to_owned());
        Ok(self.objects.lock().unwrap().get(key).cloned())
    }
    fn requester_current(&self, _: &StageLease, _: &RestoreRecord) -> Result<(), ErrorCode> {
        // the scripted read path authorizes nothing; the product's re-check is `product`'s
        self.rec.requester_fault.lock().unwrap().map_or(Ok(()), Err)
    }
    fn stage(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
        fills: &[RecordFill],
    ) -> Result<StageWritten, ErrorCode> {
        if !fills.is_empty() {
            self.rec.fills.lock().unwrap().push((index, fills.to_vec()));
        }
        let mut r = self.record.lock().unwrap();
        if !fenced(&r, fence, RestoreRecordState::Staging) {
            return Err(bak::BAK_RESTORE_STATE_CONFLICT);
        }
        {
            let mut f = self.stage_fault.lock().unwrap();
            if let Some((at, code)) = *f
                && at == index
            {
                *f = None;
                return Err(code);
            }
        }
        let c = cursor_of(&r).unwrap();
        let digest = batch_digest(frames);
        self.staged.lock().unwrap().push(index);
        match c.admit(index, &digest) {
            Admit::Apply => {
                let rows = u32::try_from(snapshot::rows(frames).unwrap().len()).unwrap();
                let n = c.advance(rows, digest).unwrap();
                r.staged_batches = n.batches;
                r.staged_rows = n.rows;
                r.stage_chain = n.chain.to_vec();
                r.last_batch_digest = n.last_digest.to_vec();
                self.rec.carry(lease);
                Ok(written(&r, false))
            }
            Admit::Replay => Ok(written(&r, true)),
            Admit::Conflict => Err(bak::BAK_RESTORE_STATE_CONFLICT),
        }
    }
    fn live_records(
        &self,
        _: &StageLease,
        keys: &[RecordDirectoryKey],
    ) -> Result<Vec<Option<RecordDirectoryEntry>>, ErrorCode> {
        self.rec.live_reads.lock().unwrap().push(keys.to_vec());
        let live = self.rec.live.lock().unwrap();
        Ok(keys
            .iter()
            .map(|k| live.get(k.record.as_bytes()).cloned())
            .collect())
    }
    fn renew_record_lease(&self, record_lease: StagingLeaseId) {
        self.rec.renewals.lock().unwrap().push(record_lease);
    }
    fn restore_records(
        &self,
        _: &StageLease,
        record_lease: StagingLeaseId,
        records: &[RestoredRecord<'_>],
    ) -> Result<Vec<RestoredCopy>, ErrorCode> {
        self.rec
            .writes
            .lock()
            .unwrap()
            .push(records.iter().map(|r| r.header.record_id).collect());
        let flip = *self.rec.flip_copy.lock().unwrap();
        Ok(records
            .iter()
            .map(|r| {
                // the store's copy: the source header with this pool's physical fields and the restore's lease
                let mut h = r.header.clone();
                h.allocation_id = [0xA7; 16];
                h.allocation_generation = 3;
                h.segment_generation = 5;
                h.staging_lease_id = *record_lease.as_bytes();
                let mut image = nv_stx_format::record::record_image_v1(&h, r.payload).unwrap();
                if flip {
                    *image.last_mut().unwrap() ^= 0x01;
                }
                self.rec
                    .copies
                    .lock()
                    .unwrap()
                    .insert(h.record_id, image.clone());
                RestoredCopy {
                    record_id: h.record_id,
                    image,
                    placements: vec![records::copy_placement(h.record_id)],
                }
            })
            .collect())
    }
    fn complete(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        report: &CompleteReport,
    ) -> Result<StageWritten, ErrorCode> {
        self.calls.lock().unwrap().push("complete");
        let mut r = self.record.lock().unwrap();
        let matches = report.matches(&cursor_of(&r).unwrap());
        // ruling M2: CP-019's replay answers on Staged and on Verified alike
        if (fenced(&r, fence, RestoreRecordState::Staged)
            || fenced(&r, fence, RestoreRecordState::Verified))
            && matches
        {
            return Ok(written(&r, true));
        }
        if !fenced(&r, fence, RestoreRecordState::Staging) || !matches {
            return Err(bak::BAK_RESTORE_STATE_CONFLICT);
        }
        r.state = RestoreRecordState::Staged as i32;
        self.rec.carry(lease);
        Ok(written(&r, false))
    }
    fn verify(&self, lease: &StageLease, fence: &StageFence) -> Result<Verification, ErrorCode> {
        self.calls.lock().unwrap().push("verify");
        let mut r = self.record.lock().unwrap();
        if fenced(&r, fence, RestoreRecordState::Verified) {
            return Ok(Verification {
                state: RestoreRecordState::Verified,
                refused: None,
            });
        }
        if !fenced(&r, fence, RestoreRecordState::Staged) {
            return Err(bak::BAK_RESTORE_STATE_CONFLICT);
        }
        let next = {
            let mut s = self.verify_script.lock().unwrap();
            if s.is_empty() { Ok(None) } else { s.remove(0) }
        };
        match next? {
            None => {
                r.state = RestoreRecordState::Verified as i32;
                self.rec.carry(lease);
                Ok(Verification {
                    state: RestoreRecordState::Verified,
                    refused: None,
                })
            }
            Some(code) => {
                r.state = RestoreRecordState::Failed as i32;
                r.failure_code = code.name().unwrap().to_owned();
                self.rec.carry(lease);
                self.fails.lock().unwrap().push((code, FailStep::Verify));
                Ok(Verification {
                    state: RestoreRecordState::Failed,
                    refused: Some(code),
                })
            }
        }
    }
    fn fail(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        code: ErrorCode,
        step: FailStep,
    ) -> Result<(), ErrorCode> {
        self.rec.carry(lease);
        let mut r = self.record.lock().unwrap();
        // (T4-3f-2b item 2) CP-019 fails a Staging restore, or a Staged one at the fence (the verify re-read)
        assert!(
            fenced(&r, fence, RestoreRecordState::Staging)
                || fenced(&r, fence, RestoreRecordState::Staged)
        );
        r.state = RestoreRecordState::Failed as i32;
        r.failure_code = code.name().unwrap().to_owned();
        self.fails.lock().unwrap().push((code, step));
        Ok(())
    }
    fn staged_records(&self, lease: &StageLease) -> Result<Vec<RecordDirectoryEntry>, ErrorCode> {
        Script::staged_records(self, lease)
    }
    fn read_restored(
        &self,
        lease: &StageLease,
        row: &RecordDirectoryEntry,
    ) -> Result<Vec<u8>, ErrorCode> {
        Script::read_restored(self, lease, row)
    }
    fn node(&self) -> Option<[u8; 16]> {
        Some(self.rec.node.lock().unwrap().unwrap_or(NODE_A))
    }
    fn restart_namespaces(&self) -> Vec<NamespaceScope> {
        if *self.rec.restart_on.lock().unwrap() {
            vec![home()]
        } else {
            Vec::new()
        }
    }
    fn open_staging(&self, scope: NamespaceScope) -> Result<Option<RestoreRecord>, ErrorCode> {
        if *self.rec.record_fault.lock().unwrap() == Some(scope) {
            return Err(md::MD_QUORUM_UNAVAILABLE);
        }
        let r = self.record.lock().unwrap().clone();
        Ok(matches!(
            r.state(),
            RestoreRecordState::Staging | RestoreRecordState::Staged
        )
        .then_some(r))
    }
    fn resume(
        &self,
        _: NamespaceScope,
        restore: RestoreId,
        record: &RestoreRecord,
        pending: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<StageRequester, ErrorCode> {
        assert_eq!(restore, rd());
        *self.rec.resumes.lock().unwrap() += 1;
        if let Some(c) = *self.rec.resume_fault.lock().unwrap() {
            return Err(c);
        }
        let mut r = requester();
        r.resumed = Some(Arc::new(Resumed::scripted(
            u32::try_from(record.state).unwrap(),
            pending,
        )));
        Ok(r)
    }
    fn fail_at_restart(
        &self,
        _: NamespaceScope,
        fence: &StageFence,
        why: RestartFail,
    ) -> Result<(), ErrorCode> {
        let mut r = self.record.lock().unwrap();
        assert!(
            fenced(&r, fence, RestoreRecordState::Staging)
                || fenced(&r, fence, RestoreRecordState::Staged)
        );
        // (S4.18 T4-3f-2b) CP-019's driver fence, scripted: only the restore's driver fails it
        if !r.driven_by(&StagePort::node(self).unwrap()) {
            return Err(bak::BAK_RESTORE_STATE_CONFLICT);
        }
        r.state = RestoreRecordState::Failed as i32;
        r.failure_code = match why {
            RestartFail::PastTtl(_) => "BAK_RESTORE_STATE_CONFLICT".to_owned(),
            RestartFail::Refused(c) => c.name().unwrap().to_owned(),
        };
        self.rec.restart_fails.lock().unwrap().push(why);
        Ok(())
    }
}

impl Script {
    /// (T4-3f-2b item 2) The staged `0x22` rows: one per fill of a staged batch, its placements the fill's.
    fn staged_records(&self, _: &StageLease) -> Result<Vec<RecordDirectoryEntry>, ErrorCode> {
        Ok(self
            .rec
            .fills
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(_, f)| f.iter())
            .map(|f| RecordDirectoryEntry {
                record_id: f.record_id.to_vec(),
                placements: f.placements.clone(),
                ..RecordDirectoryEntry::default()
            })
            .collect())
    }
    /// (T4-3f-2b item 2) The copy's image as the store holds it; a deleted copy is `PF_OWNERSHIP_MISMATCH` (its
    /// segment is not there).
    fn read_restored(
        &self,
        _: &StageLease,
        row: &RecordDirectoryEntry,
    ) -> Result<Vec<u8>, ErrorCode> {
        if let Some(c) = self.rec.read_fault.lock().unwrap().take() {
            return Err(c);
        }
        let rid = <[u8; 16]>::try_from(row.record_id.as_slice()).unwrap();
        self.rec.rereads.lock().unwrap().push(rid);
        self.rec
            .copies
            .lock()
            .unwrap()
            .get(&rid)
            .cloned()
            .ok_or(nv_stx_errors::pf::PF_OWNERSHIP_MISMATCH)
    }
}

/// A clock whose interval the test sets (`None`: unsynchronised).
struct TestClock(Mutex<Option<(i64, i64)>>);

impl StageClock for TestClock {
    fn now(&self) -> Option<QualifiedNow> {
        let (lower, upper) = (*self.0.lock().unwrap())?;
        QualifiedNow::new(
            UnixMillis::from_millis(lower),
            UnixMillis::from_millis(upper),
            TimePolicyGeneration::new(1).unwrap(),
            TimeEvidenceId::new(1).unwrap(),
            NodeId::from_bytes([0x4E; 16]).unwrap(),
        )
        .ok()
    }
}

struct Env {
    script: Arc<Script>,
    clock: Arc<TestClock>,
    methods: StageMethods<Arc<Script>>,
    adm: SessionAdmission,
}

/// A restore `Staging` at generation 1 of a repository listing parts of `rows` rows, started by the kernel (its lease
/// recorded), with a synced clock and a ring whose key 1 is `Active`.
fn env(rows: &[usize]) -> Env {
    let op = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let repo = repository(&op, rows);
    env_of(&op, repo)
}

/// [`env`] over the repository `objects` signed by `op` whose sealed manifest digest is `digest`.
fn env_of(op: &EcdsaKeyPair, (objects, digest): (HashMap<String, Vec<u8>>, [u8; 32])) -> Env {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(op.public_key().as_ref());
    let record = RestoreRecord {
        restore_id: RD.to_vec(),
        policy_id: vec![0x62; 16],
        repository_id: REPO.to_vec(),
        resolved_seq: SEQ,
        trust_anchor_spki: der,
        checkpoint_id: CK.to_vec(),
        manifest_digest: digest.to_vec(),
        plan_digest: PLAN.to_vec(),
        stage_generation: 1,
        state: RestoreRecordState::Staging as i32,
        // (S4.18 T4-3f-2b) started by this node
        driver_node: NODE_A.to_vec(),
        ..RestoreRecord::default()
    };
    let script = Arc::new(Script {
        ring: TestRing {
            members: Mutex::new(vec![(
                1,
                secret(0xA1),
                RingKeyState::Active,
                4_000_000_000_000,
            )]),
            active: Mutex::new(Some(1)),
        },
        record: Mutex::new(record),
        objects: Mutex::new(objects),
        reads: Mutex::new(Vec::new()),
        staged: Mutex::new(Vec::new()),
        fails: Mutex::new(Vec::new()),
        verify_script: Mutex::new(Vec::new()),
        calls: Mutex::new(Vec::new()),
        stage_fault: Mutex::new(None),
        rec: RecordScript::default(),
    });
    let clock = Arc::new(TestClock(Mutex::new(Some((LOWER, LOWER + WIDTH)))));
    let stages = Arc::new(OpenStages::default());
    stages.kernel_started(home(), rd(), NonZeroU64::new(1).unwrap(), requester());
    Env {
        methods: StageMethods {
            port: Arc::clone(&script),
            clock: Some(Arc::clone(&clock) as Arc<dyn StageClock>),
            stages,
            redrive: Mutex::default(),
            restart: Mutex::default(),
            foreign: Mutex::default(),
        },
        script,
        clock,
        adm: SessionAdmission::for_test(DIGEST, 4242),
    }
}

fn call(e: &Env, adm: &SessionAdmission, method: u16, body: Vec<u8>) -> Result<Vec<u8>, ErrorCode> {
    e.methods
        .handle(adm, method, &body)
        .expect("a stage method")
}

fn begin_g(e: &Env, adm: &SessionAdmission, g: u64) -> Result<StageTicket, ErrorCode> {
    let body = BeginStageRequest {
        restore_id: RD.to_vec(),
        stage_generation: g,
    }
    .encode_to_vec();
    call(e, adm, BEGIN_STAGE, body).map(|b| StageTicket::decode(b.as_slice()).unwrap())
}

fn begin(e: &Env) -> StageTicket {
    begin_g(e, &e.adm, 1).expect("BeginStage")
}

fn stage_with(
    e: &Env,
    adm: &SessionAdmission,
    handle: &[u8],
    restore: [u8; 16],
    batch: u32,
    part: u32,
) -> Result<StageAck, ErrorCode> {
    let body = StageMetadataRequest {
        restore_id: restore.to_vec(),
        handle: handle.to_vec(),
        batch_index: batch,
        part,
    }
    .encode_to_vec();
    call(e, adm, STAGE_METADATA, body).map(|b| StageAck::decode(b.as_slice()).unwrap())
}

fn stage(e: &Env, t: &StageTicket, batch: u32, part: u32) -> Result<StageAck, ErrorCode> {
    stage_with(e, &e.adm, &t.handle, RD, batch, part)
}

fn complete(e: &Env, t: &StageTicket, report: StageProgress) -> Result<StageCompleted, ErrorCode> {
    let body = CompleteStageRequest {
        restore_id: RD.to_vec(),
        handle: t.handle.clone(),
        report: Some(report),
    }
    .encode_to_vec();
    call(e, &e.adm, COMPLETE_STAGE, body).map(|b| StageCompleted::decode(b.as_slice()).unwrap())
}

fn cursor(e: &Env) -> StageProgress {
    progress(&cursor_of(&e.script.record.lock().unwrap()).unwrap())
}

fn staged(e: &Env) -> Vec<u32> {
    e.script.staged.lock().unwrap().clone()
}

/// CT-BAK-20 ALLOW: the admitted session stages every batch of every listed part in order (300 rows: batches 0-1 of
/// part 0; 10 rows: batch 2 of part 1) and completes; only the seal, manifest, descriptor and the two listed parts are
/// read, each part once.
#[test]
fn ct_bak_20_t43d_allow_begin_stage_complete_reaches_staged() {
    let e = env(&[300, 10]);
    let t = begin(&e);
    assert_eq!(t.handle.len(), restore_handle::RESTORE_HANDLE_LEN);
    assert_eq!(
        (
            t.restore_id.as_slice(),
            t.stage_generation,
            t.seq,
            t.resume_part
        ),
        (RD.as_slice(), 1, SEQ, 0)
    );
    assert_eq!(t.tenant, TENANT.to_vec());
    assert_eq!(t.namespace, NS.to_vec());
    assert_eq!(t.checkpoint_id, CK.to_vec());
    assert_eq!(t.plan_digest, PLAN.to_vec());
    assert_eq!(t.parts.len(), 2);
    assert_eq!(t.cursor.as_ref().unwrap().batches, 0);
    let a0 = stage(&e, &t, 0, 0).unwrap();
    assert_eq!(
        (a0.rows, a0.next_part, a0.next_batch_index, a0.done),
        (255, 0, 1, false)
    );
    let a1 = stage(&e, &t, 1, 0).unwrap();
    assert_eq!((a1.rows, a1.next_part, a1.done), (45, 1, false));
    let a2 = stage(&e, &t, 2, 1).unwrap();
    assert_eq!((a2.rows, a2.next_part, a2.done), (10, 2, true));
    assert_eq!(staged(&e), vec![0, 1, 2]);
    let c = complete(&e, &t, cursor(&e)).unwrap();
    // d2 (ruling L1): Staged commits first, then the verify in its own call moves it to Verified
    assert_eq!(c.state, RestoreRecordState::Verified as u32);
    assert_eq!(c.stage_generation, 1);
    assert_eq!(*e.script.calls.lock().unwrap(), vec!["complete", "verify"]);
    let reads = e.script.reads.lock().unwrap().clone();
    assert_eq!(
        reads,
        vec![
            verify::seal_key(SEQ),
            verify::manifest_key(SEQ, &ck()),
            verify::DESCRIPTOR_KEY.to_owned(),
            verify::snapshot_part_key(SEQ, &ck(), 0),
            verify::snapshot_part_key(SEQ, &ck(), 1),
        ]
    );
    assert!(e.script.fails.lock().unwrap().is_empty());
    // the completion forgot the lease: the handle stages nothing more
    assert_eq!(stage(&e, &t, 2, 1), Err(err::ERR_CONCEALED_NOT_FOUND));
}

/// CT-BAK-20 ALLOW: the last batch staged again with the same content answers it and writes nothing; DENY: a batch
/// out of turn (600 rows: batches 0-2, batch 2 before batch 1) is CP-019's state conflict and moves nothing.
#[test]
fn ct_bak_20_t43d_allow_a_replay_of_the_last_batch_writes_nothing() {
    let e = env(&[600]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    let before = cursor(&e);
    let again = stage(&e, &t, 0, 0).unwrap();
    assert!(again.replayed);
    assert_eq!(cursor(&e), before);
    assert_eq!(stage(&e, &t, 2, 0), Err(bak::BAK_RESTORE_STATE_CONFLICT));
    assert_eq!(cursor(&e), before);
    assert!(e.script.fails.lock().unwrap().is_empty());
}

/// SEAM-16 INV-EXT-80 / the SEAM-13 owner's ruling 2: a stage method that reaches the plain `handle` (no admission)
/// is refused before anything is read; through `handle_admitted` the same body is served, and any other method goes
/// to the base.
#[test]
fn t43d_deny_a_stage_method_without_a_session_admission() {
    let e = env(&[10]);
    let with = WithStages {
        base: PlannedMethods,
        stages: Arc::new(e.methods),
    };
    let body = BeginStageRequest {
        restore_id: RD.to_vec(),
        stage_generation: 1,
    }
    .encode_to_vec();
    for m in [BEGIN_STAGE, STAGE_METADATA, COMPLETE_STAGE] {
        assert_eq!(with.handle(m, &body), Err(err::ERR_UNSUPPORTED));
    }
    assert!(e.script.reads.lock().unwrap().is_empty());
    assert!(with.handle_admitted(&e.adm, BEGIN_STAGE, &body).is_ok());
    assert_eq!(
        with.handle_admitted(&e.adm, nv_stx_backup::recovery_family::OPEN_CHECKPOINT, b""),
        Err(err::ERR_FEATURE_PLANNED)
    );
}

/// The lease is the adopting session's only: another session epoch (a redial) is concealed until it adopts the lease
/// itself, after which the first session's handle is concealed.
#[test]
fn t43d_deny_a_lease_used_from_another_session_epoch() {
    let e = env(&[300]);
    let t = begin(&e);
    let redial = SessionAdmission::for_test(DIGEST, 4242);
    assert_ne!(redial.epoch(), e.adm.epoch());
    assert_eq!(
        stage_with(&e, &redial, &t.handle, RD, 0, 0),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert!(staged(&e).is_empty());
    let t2 = begin_g(&e, &redial, 1).unwrap();
    assert_eq!(stage(&e, &t, 0, 0), Err(err::ERR_CONCEALED_NOT_FOUND));
    assert!(staged(&e).is_empty());
    assert!(stage_with(&e, &redial, &t2.handle, RD, 0, 0).is_ok());
}

/// CT-LK-26 (the XO's OD-LK-25 ruling (g), (h)): no clock wired, or an unsynced one, issues no handle and reads
/// nothing (`LK_TIME_UNQUALIFIED`); a clock lost after issue stages nothing.
#[test]
fn ct_lk_26_t43d_deny_no_or_unsynced_clock_is_lk_time_unqualified() {
    let mut e = env(&[10]);
    *e.clock.0.lock().unwrap() = None;
    assert_eq!(begin_g(&e, &e.adm, 1), Err(lk::LK_TIME_UNQUALIFIED));
    assert!(e.script.reads.lock().unwrap().is_empty());
    e.methods.clock = None;
    assert_eq!(begin_g(&e, &e.adm, 1), Err(lk::LK_TIME_UNQUALIFIED));
    assert!(e.script.reads.lock().unwrap().is_empty());
    // synced: a handle; then the clock is lost and nothing is staged
    e.methods.clock = Some(Arc::clone(&e.clock) as Arc<dyn StageClock>);
    *e.clock.0.lock().unwrap() = Some((LOWER, LOWER + WIDTH));
    let t = begin(&e);
    *e.clock.0.lock().unwrap() = None;
    assert_eq!(stage(&e, &t, 0, 0), Err(lk::LK_TIME_UNQUALIFIED));
    assert_eq!(complete(&e, &t, cursor(&e)), Err(lk::LK_TIME_UNQUALIFIED));
    assert!(staged(&e).is_empty());
}

/// The XO's OD-LK-25 ruling (d), (h), mutant guards: the expiry is exactly the lower bound plus the TTL, never the upper
/// bound's (upper - lower = 4 s here); a handle stages while the upper bound is before it and is refused once the upper
/// bound reaches it.
#[test]
fn t43d_handle_expiry_is_lower_plus_ttl_and_refused_at_upper() {
    let e = env(&[300, 10]);
    let t = begin(&e);
    let lower_plus_ttl = u64::try_from(LOWER).unwrap() + HANDLE_TTL_MS;
    assert_eq!(t.expires_at_ms, lower_plus_ttl);
    assert_ne!(
        t.expires_at_ms,
        u64::try_from(LOWER + WIDTH).unwrap() + HANDLE_TTL_MS
    );
    let expiry = i64::try_from(t.expires_at_ms).unwrap();
    // the upper bound one millisecond before the expiry: stages
    *e.clock.0.lock().unwrap() = Some((expiry - 1 - WIDTH, expiry - 1));
    assert!(stage(&e, &t, 0, 0).is_ok());
    // the upper bound at the expiry: the uniform handle refusal, nothing staged
    *e.clock.0.lock().unwrap() = Some((expiry - WIDTH, expiry));
    assert_eq!(stage(&e, &t, 1, 0), Err(bak::BAK_RESTORE_HANDLE_INVALID));
    assert_eq!(staged(&e), vec![0]);
    // never renewed: a new BeginStage gives a new handle with a new expiry, which stages
    let t2 = begin(&e);
    assert_eq!(
        t2.expires_at_ms,
        u64::try_from(expiry - WIDTH).unwrap() + HANDLE_TTL_MS
    );
    assert_eq!(t2.resume_part, 0);
    assert!(stage(&e, &t2, 1, 0).is_ok());
}

/// LOW-2 (SEAM-13 §3.19): the Active member past its `not_after_ms`, or inside the clock's uncertainty around it, seals
/// no handle (`ERR_INTERNAL`) and adopts nothing; a VerifyOnly member still opens a handle sealed before a rotation; a
/// Retired one opens nothing.
#[test]
fn t43d_ring_member_lifetime_and_state() {
    let e = env(&[300]);
    // not_after inside [lower, upper]: possibly reached, refused
    e.script.ring.members.lock().unwrap()[0].3 = u64::try_from(LOWER + 1).unwrap();
    assert_eq!(begin_g(&e, &e.adm, 1), Err(err::ERR_INTERNAL));
    e.script.ring.members.lock().unwrap()[0].3 = u64::try_from(LOWER - 1).unwrap();
    assert_eq!(begin_g(&e, &e.adm, 1), Err(err::ERR_INTERNAL));
    // nothing adopted: the session has no lease
    assert_eq!(
        stage_with(&e, &e.adm, &[0; 177], RD, 0, 0),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    // ALLOW: within its lifetime it seals
    e.script.ring.members.lock().unwrap()[0].3 = 4_000_000_000_000;
    let t = begin(&e);
    // rotation: key 1 VerifyOnly, key 2 Active; the old handle still opens
    {
        let mut m = e.script.ring.members.lock().unwrap();
        m[0].2 = RingKeyState::VerifyOnly;
        m.push((2, secret(0xA2), RingKeyState::Active, 4_000_000_000_000));
    }
    *e.script.ring.active.lock().unwrap() = Some(2);
    assert!(stage(&e, &t, 0, 0).is_ok());
    // key 1 retired: its handle opens nothing
    e.script.ring.members.lock().unwrap()[0].2 = RingKeyState::Retired;
    assert_eq!(stage(&e, &t, 1, 0), Err(bak::BAK_RESTORE_HANDLE_INVALID));
    assert_eq!(staged(&e), vec![0]);
}

/// A tampered handle, a handle of another namespace and a handle of another restore presented under this restore are
/// the one uniform refusal; nothing is staged.
#[test]
fn t43d_deny_tampered_foreign_and_other_restore_handles() {
    let e = env(&[300]);
    let t = begin(&e);
    let mut tampered = t.handle.clone();
    tampered[120] ^= 1;
    assert_eq!(
        stage_with(&e, &e.adm, &tampered, RD, 0, 0),
        Err(bak::BAK_RESTORE_HANDLE_INVALID)
    );
    let now = e.clock.now().unwrap();
    let ring = StageHandleRing {
        ring: &e.script.ring,
        now: &now,
    };
    let fence = StageFence {
        restore: rd(),
        plan_digest: PLAN,
        generation: NonZeroU64::new(1).unwrap(),
    };
    let expires = NonZeroU64::new(t.expires_at_ms).unwrap();
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap();
    let foreign_ns = NamespaceScope {
        tenant: home().tenant,
        namespace: NamespaceId::from_bytes([0x98; 16]).unwrap(),
    };
    let foreign = restore_handle::seal(
        &ring,
        &HandleScope {
            cluster,
            scope: foreign_ns,
        },
        &fence,
        expires,
    )
    .unwrap();
    assert_eq!(
        stage_with(&e, &e.adm, &foreign, RD, 0, 0),
        Err(bak::BAK_RESTORE_HANDLE_INVALID)
    );
    let other = restore_handle::seal(
        &ring,
        &HandleScope {
            cluster,
            scope: home(),
        },
        &StageFence {
            restore: RestoreId::from_bytes([0xD2; 16]).unwrap(),
            ..fence
        },
        expires,
    )
    .unwrap();
    assert_eq!(
        stage_with(&e, &e.adm, &other, RD, 0, 0),
        Err(bak::BAK_RESTORE_HANDLE_INVALID)
    );
    assert!(staged(&e).is_empty());
    // the genuine handle still stages
    assert!(stage(&e, &t, 0, 0).is_ok());
}

/// LOW-3 and ruling Q-3: a record moved to generation 2 refuses the generation-1 handle before any CP-019 staging call
/// (`BAK_RESTORE_STATE_CONFLICT`) and forgets the lease; once the kernel's start records generation 2 and the session
/// adopts it, the genuine generation-1 handle is a state conflict too, and generation 2 continues at the cursor.
#[test]
fn ct_bak_20_t43d_deny_a_stale_generation_before_cp019_and_allow_g2_at_the_cursor() {
    let e = env(&[300, 10]);
    let t1 = begin(&e);
    stage(&e, &t1, 0, 0).unwrap();
    e.script.record.lock().unwrap().stage_generation = 2;
    assert_eq!(stage(&e, &t1, 1, 0), Err(bak::BAK_RESTORE_STATE_CONFLICT));
    assert_eq!(
        complete(&e, &t1, cursor(&e)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(
        staged(&e),
        vec![0],
        "no CP-019 staging call after the fence moved"
    );
    e.methods
        .stages
        .kernel_started(home(), rd(), NonZeroU64::new(2).unwrap(), requester());
    // BeginStage of generation 1 is a conflict with the generation-2 lease
    assert_eq!(begin_g(&e, &e.adm, 1), Err(bak::BAK_RESTORE_STATE_CONFLICT));
    let t2 = begin_g(&e, &e.adm, 2).unwrap();
    assert_eq!(t2.cursor.as_ref().unwrap().batches, 1);
    assert_eq!(t2.resume_part, 0);
    assert_eq!(stage(&e, &t1, 1, 0), Err(bak::BAK_RESTORE_STATE_CONFLICT));
    assert_eq!(staged(&e), vec![0]);
    // the generation-2 handle continues at batch 1
    assert_eq!(stage(&e, &t2, 1, 0).map(|a| a.next_part), Ok(1));
    assert_eq!(stage(&e, &t2, 2, 1).map(|a| a.done), Ok(true));
    assert_eq!(
        complete(&e, &t2, cursor(&e)).map(|c| c.stage_generation),
        Ok(2)
    );
}

/// nv-stx7's Q-6 content half: a part past the manifest, or a part that does not hold the batch, is refused and staged
/// nothing; a part whose SHA-256 is not the manifest's fails the staging (step 1), stages nothing, and the lease ends.
#[test]
fn ct_bak_20_t43d_deny_unlisted_part_wrong_part_and_sha_mismatch() {
    let e = env(&[300, 10]);
    let t = begin(&e);
    assert_eq!(stage(&e, &t, 0, 2), Err(err::ERR_MALFORMED_MESSAGE));
    assert_eq!(stage(&e, &t, 0, 1), Err(err::ERR_MALFORMED_MESSAGE));
    assert!(staged(&e).is_empty());
    assert!(e.script.fails.lock().unwrap().is_empty());
    stage(&e, &t, 0, 0).unwrap();
    stage(&e, &t, 1, 0).unwrap();
    // part 1's stored bytes change after the manifest listed them
    let key = verify::snapshot_part_key(SEQ, &ck(), 1);
    e.script
        .objects
        .lock()
        .unwrap()
        .insert(key, part(&frames(9, 10)));
    assert_eq!(stage(&e, &t, 2, 1), Err(bak::BAK_REPOSITORY_INTEGRITY));
    assert_eq!(staged(&e), vec![0, 1]);
    assert_eq!(
        *e.script.fails.lock().unwrap(),
        vec![(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage)]
    );
    assert_eq!(
        e.script.record.lock().unwrap().state(),
        RestoreRecordState::Failed
    );
    assert_eq!(stage(&e, &t, 2, 1), Err(err::ERR_CONCEALED_NOT_FOUND));
}

/// CT-BAK-28: a manifest that no longer verifies under the record's anchor fails the staging at BeginStage (step 1) and
/// issues no handle.
#[test]
fn ct_bak_28_t43d_deny_a_tampered_manifest_fails_the_staging_and_issues_no_handle() {
    let e = env(&[10]);
    let key = verify::manifest_key(SEQ, &ck());
    let mut m = e.script.objects.lock().unwrap().get(&key).unwrap().clone();
    let at = m.len() - 50;
    m[at] ^= 1;
    e.script.objects.lock().unwrap().insert(key, m);
    assert_eq!(begin_g(&e, &e.adm, 1), Err(bak::BAK_REPOSITORY_INTEGRITY));
    assert_eq!(
        *e.script.fails.lock().unwrap(),
        vec![(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage)]
    );
    assert!(staged(&e).is_empty());
}

/// CT-BAK-20: a completion whose report is not the record's cursor fails the staging (step 2) and never reaches Staged.
#[test]
fn ct_bak_20_t43d_deny_a_completion_before_every_part_is_staged() {
    // 300 rows: batches 0-1 of part 0; 10 rows: batch 2 of part 1
    let e = env(&[300, 10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    stage(&e, &t, 1, 0).unwrap();
    // the report equals the cursor, but part 1 is not staged: refused, nothing written, the restore still staging
    assert_eq!(
        complete(&e, &t, cursor(&e)),
        Err(bak::BAK_RESTORE_STATE_CONFLICT)
    );
    assert_eq!(
        e.script.record.lock().unwrap().state(),
        RestoreRecordState::Staging
    );
    assert!(e.script.fails.lock().unwrap().is_empty());
    // the lease is kept: staging goes on and then completes
    let a2 = stage(&e, &t, 2, 1).unwrap();
    assert!(a2.done);
    let c = complete(&e, &t, cursor(&e)).unwrap();
    assert_eq!(c.state, RestoreRecordState::Verified as u32);
}

#[test]
fn ct_bak_20_t43d_deny_a_report_other_than_the_cursor_fails_the_staging() {
    let e = env(&[10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    let mut report = cursor(&e);
    report.rows += 1;
    assert_eq!(complete(&e, &t, report), Err(bak::BAK_REPOSITORY_INTEGRITY));
    assert_eq!(
        *e.script.fails.lock().unwrap(),
        vec![(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Complete)]
    );
    assert_eq!(
        e.script.record.lock().unwrap().state(),
        RestoreRecordState::Failed
    );
}

/// Stages every batch of `e`'s restore at `t` (parts of `rows` rows: batches in order).
fn stage_through(e: &Env, t: &StageTicket, batches: &[(u32, u32)]) {
    for (b, p) in batches {
        stage(e, t, *b, *p).unwrap();
    }
}

fn reads_since(e: &Env, from: usize) -> Vec<String> {
    e.script.reads.lock().unwrap()[from..].to_vec()
}

fn state(e: &Env) -> RestoreRecordState {
    e.script.record.lock().unwrap().state()
}

/// d2 ruling M2 ALLOW: Staged committed and its verify did not answer; the verify then lands (Verified) without the
/// kernel's answer reaching the session; the replayed `CompleteStage` answers `Verified` through CP-019's replay and
/// writes nothing (no verify again, no failure); the lease is then forgotten.
#[test]
fn ct_bak_20_t43d2_allow_complete_replayed_after_verified_answers_verified() {
    let e = env(&[300, 10]);
    let t = begin(&e);
    stage_through(&e, &t, &[(0, 0), (1, 0), (2, 1)]);
    e.script
        .verify_script
        .lock()
        .unwrap()
        .push(Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(complete(&e, &t, cursor(&e)), Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(state(&e), RestoreRecordState::Staged);
    // the verify's transaction lands after all (its answer lost)
    e.script.record.lock().unwrap().state = RestoreRecordState::Verified as i32;
    let before = cursor(&e);
    let c = complete(&e, &t, cursor(&e)).unwrap();
    assert_eq!(
        (c.state, c.stage_generation),
        (RestoreRecordState::Verified as u32, 1)
    );
    assert_eq!(
        *e.script.calls.lock().unwrap(),
        vec!["complete", "verify", "complete"],
        "a Verified replay runs no verify again"
    );
    assert_eq!(cursor(&e), before);
    assert!(e.script.fails.lock().unwrap().is_empty());
    assert_eq!(
        complete(&e, &t, cursor(&e)),
        Err(err::ERR_CONCEALED_NOT_FOUND),
        "the completion forgot the lease"
    );
}

/// d2 ruling L1: the completion commits Staged before the verify, in separate calls; a verify that does not complete
/// never loses Staged and keeps the lease (DENY: no Verified, no failure); the replayed `CompleteStage` replays the
/// completion and verifies (ALLOW).
#[test]
fn ct_bak_20_t43d2_l1_a_verify_that_does_not_complete_keeps_staged_and_a_replay_verifies() {
    let e = env(&[10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    e.script
        .verify_script
        .lock()
        .unwrap()
        .push(Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(complete(&e, &t, cursor(&e)), Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(state(&e), RestoreRecordState::Staged);
    assert!(e.script.fails.lock().unwrap().is_empty());
    let c = complete(&e, &t, cursor(&e)).unwrap();
    assert_eq!(c.state, RestoreRecordState::Verified as u32);
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert_eq!(
        *e.script.calls.lock().unwrap(),
        vec!["complete", "verify", "complete", "verify"]
    );
}

/// d2 CT-BAK-28 DENY: a verification refusal is CP-019's Failed{code} with `bak.restore.stage_failed` step 3; the
/// completion answers that code and forgets the lease, so nothing more is staged.
#[test]
fn ct_bak_28_t43d2_deny_a_verification_refusal_fails_the_restore_at_step_3() {
    let e = env(&[10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    e.script
        .verify_script
        .lock()
        .unwrap()
        .push(Ok(Some(bak::BAK_SCHEMA_UNSUPPORTED)));
    assert_eq!(
        complete(&e, &t, cursor(&e)),
        Err(bak::BAK_SCHEMA_UNSUPPORTED)
    );
    assert_eq!(state(&e), RestoreRecordState::Failed);
    assert_eq!(
        *e.script.fails.lock().unwrap(),
        vec![(bak::BAK_SCHEMA_UNSUPPORTED, FailStep::Verify)]
    );
    assert_eq!(stage(&e, &t, 0, 0), Err(err::ERR_CONCEALED_NOT_FOUND));
}

/// d2 (rulings Q-4, Q-9; d1's HIGH fix): a re-adopting `BeginStage` keeps the batch bases: a fresh handle at the same
/// generation (as CP-005's stager asks for one before `CompleteStage`), and a new start's generation 2 resuming at the
/// cursor. Neither reads part 0 again for its bases (ALLOW), and the completion check still refuses until the last
/// part's batch is staged (DENY), then completes.
#[test]
fn ct_bak_20_t43d2_re_adoption_keeps_the_bases_and_the_completion_check() {
    // 300 rows: batches 0-1 of part 0; 10 rows: batch 2 of part 1
    let part = |i| verify::snapshot_part_key(SEQ, &ck(), i);
    let e = env(&[300, 10]);
    let t1 = begin(&e);
    stage_through(&e, &t1, &[(0, 0), (1, 0)]);
    // a fresh handle, same generation: the bases [0, 2] are kept; only part 1 is read, to place cursor 2
    let n = e.script.reads.lock().unwrap().len();
    let t2 = begin(&e);
    assert_eq!(t2.resume_part, 1);
    let read = reads_since(&e, n);
    assert!(!read.contains(&part(0)), "part 0 read again: {read:?}");
    assert_eq!(read.last(), Some(&part(1)));
    assert_eq!(
        complete(&e, &t2, cursor(&e)),
        Err(bak::BAK_RESTORE_STATE_CONFLICT),
        "part 1 is not staged"
    );
    assert_eq!(state(&e), RestoreRecordState::Staging);
    stage(&e, &t2, 2, 1).unwrap();
    // the stager's last BeginStage: every base known, no part read
    let n = e.script.reads.lock().unwrap().len();
    let t3 = begin(&e);
    assert_eq!(t3.resume_part, 2);
    assert!(
        reads_since(&e, n)
            .iter()
            .all(|k| *k != part(0) && *k != part(1)),
        "a completed plan reads no part"
    );
    let c = complete(&e, &t3, cursor(&e)).unwrap();
    assert_eq!(c.state, RestoreRecordState::Verified as u32);

    // a new start's generation 2 carries the bases of generation 1's lease
    let e = env(&[300, 10]);
    let t1 = begin(&e);
    stage_through(&e, &t1, &[(0, 0), (1, 0)]);
    e.script.record.lock().unwrap().stage_generation = 2;
    assert!(e.methods.stages.kernel_started(
        home(),
        rd(),
        NonZeroU64::new(2).unwrap(),
        requester()
    ));
    // an older generation's start never replaces the newer lease
    assert!(!e.methods.stages.kernel_started(
        home(),
        rd(),
        NonZeroU64::new(1).unwrap(),
        requester()
    ));
    let n = e.script.reads.lock().unwrap().len();
    let t2 = begin_g(&e, &e.adm, 2).unwrap();
    assert_eq!(
        (t2.resume_part, t2.cursor.as_ref().unwrap().batches),
        (1, 2)
    );
    assert!(!reads_since(&e, n).contains(&part(0)));
    assert_eq!(
        complete(&e, &t2, cursor(&e)),
        Err(bak::BAK_RESTORE_STATE_CONFLICT)
    );
    stage(&e, &t2, 2, 1).unwrap();
    let c = complete(&e, &t2, cursor(&e)).unwrap();
    assert_eq!(
        (c.state, c.stage_generation),
        (RestoreRecordState::Verified as u32, 2)
    );
}

/// d2 DENY: bases are never kept over other verified parts: a restore whose verified manifest now lists other parts
/// (here, a re-signed repository under the same restore) recomputes them from part 0, and its cursor places by the new
/// parts.
#[test]
fn ct_bak_20_t43d2_deny_bases_are_not_kept_over_other_parts() {
    let part = |i| verify::snapshot_part_key(SEQ, &ck(), i);
    let e = env(&[300, 10]);
    let t1 = begin(&e);
    stage_through(&e, &t1, &[(0, 0), (1, 0)]);
    // other parts: three parts of 100 rows (one batch each), under a new signer the record now names
    let other = env(&[100, 100, 100]);
    {
        let o = other.script.record.lock().unwrap();
        let mut r = e.script.record.lock().unwrap();
        r.trust_anchor_spki.clone_from(&o.trust_anchor_spki);
        r.manifest_digest.clone_from(&o.manifest_digest);
    }
    let objects = other.script.objects.lock().unwrap().clone();
    *e.script.objects.lock().unwrap() = objects;
    let n = e.script.reads.lock().unwrap().len();
    let t2 = begin(&e);
    // cursor 2 is part 2's batch under the new parts; parts 0 and 1 were read again to place it
    assert_eq!(t2.resume_part, 2);
    let read = reads_since(&e, n);
    assert!(
        read.contains(&part(0)) && read.contains(&part(1)),
        "{read:?}"
    );
}

// S4.18 T4-3d d2: the restore start through CP-005's real stager over a real session socket
mod e2e;

// S4.18 T4-3f-2a item 4: StageMetadata stages a batch's data records
mod records;

// S4.18 T4-3f-2b commit C: the restart re-drive under the kernel's resume context
mod restart;

// S4.18 T4-3d d1b: the product restore read path (the backup read mint is a backup-loopback build's only)
#[cfg(feature = "backup-loopback")]
mod product;

/// (S4.18 T4-3f-2b) A `CheckpointStarter` recording each `StageRestore` it is handed (the session runs it; `ended` is
/// never run, so the dispatch stays live).
#[derive(Default)]
struct Starts(Mutex<Vec<Vec<u8>>>);

impl crate::recovery_host::runs::CheckpointStarter for Starts {
    fn opened(
        &self,
        _: nv_stx_types::id::BackupPolicyId,
        _: NamespaceScope,
        _: nv_stx_types::generation::NamespaceEpoch,
    ) {
    }
    fn start(
        &self,
        _: Vec<u8>,
        _: nv_stx_extension_api::provider_channel::host::DispatchIds,
    ) -> bool {
        false
    }
    fn start_restore_stage(
        &self,
        body: Vec<u8>,
        _: nv_stx_extension_api::provider_channel::host::DispatchIds,
        _: Box<dyn FnOnce() + Send>,
    ) -> bool {
        self.0.lock().unwrap().push(body);
        true
    }
}

fn dispatched(s: &Starts) -> Vec<(Vec<u8>, u64)> {
    s.0.lock()
        .unwrap()
        .iter()
        .map(|b| {
            let r = nv_stx_backup::wire::StageRestoreRequest::decode(b.as_slice()).unwrap();
            (r.restore_id, r.stage_generation)
        })
        .collect()
}

/// (S4.18 T4-3f-2b; the XO's required test, operator q134) A transient verify failure (MD_QUORUM_UNAVAILABLE) after
/// the completion leaves the restore Staged with its lease kept; the automatic re-drive verifies it again: Verified,
/// with no abort, no failure and no operator step. A second transient failure backs the restore off (not driven again
/// until the backoff passes). Nothing is left to drive after.
#[test]
fn ct_bak_20_t43f2b_a_transient_verify_failure_re_drives_to_verified_with_no_operator_step() {
    let e = env(&[10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    {
        let mut v = e.script.verify_script.lock().unwrap();
        v.push(Err(md::MD_QUORUM_UNAVAILABLE));
        v.push(Err(md::MD_QUORUM_UNAVAILABLE));
    }
    assert_eq!(complete(&e, &t, cursor(&e)), Err(md::MD_QUORUM_UNAVAILABLE));
    assert_eq!(state(&e), RestoreRecordState::Staged);
    // the second transient failure: retried, backed off
    let run = e.methods.redrive_pass(None);
    assert_eq!((run.retried, run.verified), (1, 0));
    assert_eq!(state(&e), RestoreRecordState::Staged);
    assert_eq!(
        e.methods.redrive_pass(None),
        RedriveRun::default(),
        "backed off: not driven again before its backoff passes"
    );
    // the backoff passed
    e.methods.redrive.lock().unwrap().clear();
    let run = e.methods.redrive_pass(None);
    assert_eq!((run.verified, run.failed), (1, 0));
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert!(
        e.script.fails.lock().unwrap().is_empty(),
        "no abort, no failure"
    );
    assert_eq!(
        *e.script.calls.lock().unwrap(),
        vec!["complete", "verify", "verify", "verify"]
    );
    assert!(
        e.methods.stages.lease(&rd()).is_none(),
        "the lease is settled"
    );
    assert_eq!(e.methods.redrive_pass(None), RedriveRun::default());
}

/// (S4.18 T4-3f-2b) A Staging restore whose session died mid-staging (batch 0 of part 0 staged, no dispatch running):
/// the re-drive dispatches its `StageRestore` again at the same generation (ruling Q-9), and the session's fresh
/// `BeginStage` resumes at the record's cursor: batch 0 is never staged again, the rest stages and the restore
/// completes. While that dispatch runs the restore is not dispatched again; with no session to send on, nothing is sent
/// and the restore is backed off.
#[test]
fn ct_bak_20_t43f2b_a_staging_restore_whose_session_died_resumes_at_its_cursor() {
    let e = env(&[300, 10]);
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    // no session: nothing sent, backed off
    let run = e.methods.redrive_pass(None);
    assert_eq!((run.redispatched, run.retried), (0, 1));
    e.methods.redrive.lock().unwrap().clear();
    let starts = Starts::default();
    let run = e.methods.redrive_pass(Some(&starts));
    assert_eq!(run.redispatched, 1);
    assert_eq!(dispatched(&starts), vec![(RD.to_vec(), 1)]);
    assert!(e.methods.stages.live(&rd(), NonZeroU64::new(1).unwrap()));
    // a running dispatch is never doubled
    assert_eq!(e.methods.redrive_pass(Some(&starts)), RedriveRun::default());
    assert_eq!(dispatched(&starts).len(), 1);
    // the session's resume: a fresh handle at the same generation, at the cursor
    let t2 = begin(&e);
    stage(&e, &t2, 1, 0).unwrap();
    stage(&e, &t2, 2, 1).unwrap();
    assert_eq!(staged(&e), vec![0, 1, 2], "batch 0 is not staged again");
    complete(&e, &t2, cursor(&e)).unwrap();
    assert_eq!(state(&e), RestoreRecordState::Verified);
}

/// (S4.18 T4-3f-2b) DENY: a restore that is over (Failed, Aborted) or completed (Verified: the reclaimer holds it by
/// state) is never re-driven: nothing is dispatched or verified, and its lease is forgotten.
#[test]
fn ct_bak_20_t43f2b_failed_aborted_and_verified_restores_are_never_re_driven() {
    for s in [
        RestoreRecordState::Failed,
        RestoreRecordState::Aborted,
        RestoreRecordState::Verified,
    ] {
        let e = env(&[10]);
        e.script.record.lock().unwrap().state = s as i32;
        let starts = Starts::default();
        let run = e.methods.redrive_pass(Some(&starts));
        assert_eq!(run, RedriveRun::default(), "{s:?}");
        assert!(dispatched(&starts).is_empty(), "{s:?}");
        assert!(e.script.calls.lock().unwrap().is_empty(), "{s:?}");
        assert!(e.methods.stages.lease(&rd()).is_none(), "{s:?}: forgotten");
    }
}

/// (S4.18 T4-3f-2b) Fail closed per namespace: namespace A's restore record does not read, so A's restore is not
/// driven this pass (counted); namespace B's Staging restore, in the same pass, is dispatched again.
#[test]
fn ct_bak_20_t43f2b_a_read_error_in_namespace_a_still_re_drives_namespace_b() {
    let e = env(&[10]);
    let ns_b = NamespaceScope {
        tenant: home().tenant,
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x0B; 16]).unwrap(),
    };
    let rd_b = RestoreId::from_bytes([0xDB; 16]).unwrap();
    assert!(
        e.methods
            .stages
            .kernel_started(ns_b, rd_b, NonZeroU64::new(1).unwrap(), requester())
    );
    *e.script.rec.record_fault.lock().unwrap() = Some(home());
    let starts = Starts::default();
    let run = e.methods.redrive_pass(Some(&starts));
    assert_eq!((run.read_errors, run.redispatched), (1, 1));
    assert_eq!(dispatched(&starts), vec![(vec![0xDB; 16], 1)]);
    assert!(e.methods.stages.lease(&rd()).is_some(), "A's lease is kept");
}
