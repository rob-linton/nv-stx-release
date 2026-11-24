//! S4.18 T4-1c: storage's restore create, get and abort over a scripted CP-019 and repository read ([`Fake`]), with
//! real `NXBK` objects signed by a fresh P-256 key and the kernel's real plan check.
//!
//! - ALLOW (the SEAM-14 condition (3)): the owner's create reads exactly the seal, the manifest and the repository
//!   descriptor of the policy's own repository, plans, and writes one `Planned` record with its `bak.restore.created`
//!   row (the audit of the reads: restore ID, namespace, 3 objects); the get shows it with the anchor's fingerprint
//!   only.
//! - DENY (the SEAM-14 condition (3), nv-stx3's condition (c)): a non-owner, a foreign tenant's principal, a stale
//!   session, another namespace's policy, a node-authority principal and `latest` with nothing accepted are the one
//!   concealed 404 with **no repository object read and nothing written**.
//! - nv-stx3's condition (b): a key replay with another body is 409 and writes nothing; the same body replays.
//! - A refused plan is recorded `Failed` with its registered code only (nv-stx's ruling R6); a read that could not
//!   complete writes nothing (503); a second restore while one is open and an abort of a terminal restore are 409.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Mutex;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::container::{
    self, Container, ContainerHeader, ENCRYPTION_NONE, FLAG_SIGNED_TRAILER, ObjectKind,
    SIG_ALG_ECDSA_P256_SHA256, SignedTrailer,
};
use nv_stx_backup::verify::P256_SPKI_PREFIX;
use nv_stx_backup::{families, wire};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::PolicyView;
use nv_stx_metadata::authority::OutboxPosition;
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{Id128, NamespaceId, PrincipalId, TenantId};

use super::*;

pub(crate) const NOW_MS: i128 = 1_800_000_000_000;
pub(crate) const RID: [u8; 16] = [0x52; 16];
pub(crate) const TENANT: [u8; 16] = [0x11; 16];
pub(crate) const NS: [u8; 16] = [0x22; 16];
pub(crate) const REPO: [u8; 16] = [0x33; 16];
pub(crate) const DEST: [u8; 16] = [0x44; 16];
pub(crate) const POLICY: [u8; 16] = [0xB1; 16];
pub(crate) const OWNER: [u8; 16] = [0x5A; 16];
pub(crate) const PSG: u64 = 7;
pub(crate) const SEQ: u64 = 3;
pub(crate) const CK: [u8; 16] = [0xC9; 16];
pub(crate) const FP: [u8; 8] = [0xA1, 0xB2, 0xC3, 0xD4, 0x01, 0x02, 0x03, 0x04];
/// (S4.18 T4-2) The namespace profile version the manifest names and the live view answers (V3).
pub(crate) const PROFILE_VERSION: u64 = 4;

pub(crate) fn clock() -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: NOW_MS * 1_000_000,
        state: 0,
        status: 0,
        max_error_us: 0,
        est_error_us: 0,
    })
}

pub(crate) fn home() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    crate::recovery_methods::sha256(b)
}

/// A fresh operator key (no key text is committed).
pub(crate) fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

pub(crate) fn spki(kp: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

fn sign(kp: &EcdsaKeyPair, msg: &[u8]) -> Vec<u8> {
    kp.sign(&aws_lc_rs::rand::SystemRandom::new(), msg)
        .unwrap()
        .as_ref()
        .to_vec()
}

fn header(kind: ObjectKind, flags: u16, tenant: [u8; 16], seq: u64) -> ContainerHeader {
    ContainerHeader {
        kind,
        flags,
        tenant: TenantId::from_bytes(tenant).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
        subject: Id128::from_bytes(REPO).unwrap(),
        checkpoint_seq: seq,
        encryption_code: ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    }
}

/// The three objects of the home repository's sealed `Full` at [`SEQ`], signed by `op`; the descriptor names `desc`'s
/// tenant (another tenant's descriptor is a V2 refusal).
pub(crate) fn repository(op: &EcdsaKeyPair, desc: [u8; 16]) -> HashMap<String, Vec<u8>> {
    let der = spki(op);
    let m = wire::Manifest {
        repository: REPO.to_vec(),
        checkpoint_id: CK.to_vec(),
        seq: SEQ,
        kind: 1,
        base_seq: SEQ,
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        profile_version: PROFILE_VERSION,
        encryption: Some(wire::Encryption {
            code: u32::from(ENCRYPTION_NONE),
            key_version: 0,
        }),
        families: families::snapshot_families()
            .into_iter()
            .map(u32::from)
            .collect(),
        ..wire::Manifest::default()
    };
    let mh = header(ObjectKind::Manifest, FLAG_SIGNED_TRAILER, TENANT, SEQ);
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
            header: header(ObjectKind::Seal, FLAG_SIGNED_TRAILER, TENANT, SEQ),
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
            header: header(ObjectKind::Repository, 0, desc, 0),
            body: b"repository descriptor".to_vec(),
            trailer: None,
        },
        &sha,
    )
    .unwrap();
    let ck = CheckpointId::from_bytes(CK).unwrap();
    HashMap::from([
        (verify::seal_key(SEQ), seal),
        (verify::manifest_key(SEQ, &ck), manifest),
        ("repository".to_owned(), descriptor),
    ])
}

/// The three keys a plan of [`SEQ`] reads, in order.
pub(crate) fn plan_keys() -> Vec<String> {
    vec![
        verify::seal_key(SEQ),
        verify::manifest_key(SEQ, &CheckpointId::from_bytes(CK).unwrap()),
        "repository".to_owned(),
    ]
}

/// A 0x0B key of the scripted CP-019: the key fingerprint and the operation.
type IdemKey = ([u8; 8], String);
/// Each 0x0B key's binding digest and the restore it names.
type IdemTable = HashMap<IdemKey, ([u8; 32], [u8; 16])>;

/// A scripted CP-019 (its owner check, its create and abort transactions with their idempotency and head rules) and
/// repository read; every read, write and audit row is recorded.
pub(crate) struct Fake {
    pub(crate) objects: HashMap<String, Vec<u8>>,
    pub(crate) read_fail: Cell<Option<ErrorCode>>,
    pub(crate) accepted: Option<u64>,
    pub(crate) reads: RefCell<Vec<String>>,
    pub(crate) sources: Cell<usize>,
    pub(crate) records: RefCell<HashMap<[u8; 16], RestoreRecord>>,
    pub(crate) head: RefCell<Option<[u8; 16]>>,
    idem: RefCell<IdemTable>,
    pub(crate) writes: Cell<usize>,
    pub(crate) audits: RefCell<Vec<nv_stx_telemetry::audit::proto::AuditEvent>>,
    /// (S4.18 T4-2) Whether this instance's admission verifies now (V6).
    pub(crate) admitted: Cell<bool>,
    /// (S4.18 T4-2) The live view's profile version and trust class of the home namespace (V3).
    pub(crate) profile: Cell<(u64, TrustClass)>,
    /// (S4.18 T4-2) How many replay probes ran.
    pub(crate) replays: Cell<usize>,
    /// (S4.18 T4-3a) Each restore's `0x31` rows still stored (CP-019's staged rows, scripted).
    pub(crate) staged: RefCell<HashMap<[u8; 16], u32>>,
    /// (S4.18 T4-3a) The discard steps run, each its restore and CommitId.
    pub(crate) discards: RefCell<Vec<([u8; 16], CommitId)>>,
    /// (S4.18 T4-3a) When set, the next discard step fails with this code and deletes nothing.
    pub(crate) discard_fail: Cell<Option<ErrorCode>>,
}

impl Fake {
    pub(crate) fn new(objects: HashMap<String, Vec<u8>>) -> Self {
        Self {
            objects,
            read_fail: Cell::new(None),
            accepted: Some(SEQ),
            reads: RefCell::new(Vec::new()),
            sources: Cell::new(0),
            records: RefCell::new(HashMap::new()),
            head: RefCell::new(None),
            idem: RefCell::new(HashMap::new()),
            writes: Cell::new(0),
            audits: RefCell::new(Vec::new()),
            admitted: Cell::new(true),
            profile: Cell::new((PROFILE_VERSION, TrustClass::TrustedInfrastructure)),
            replays: Cell::new(0),
            staged: RefCell::new(HashMap::new()),
            discards: RefCell::new(Vec::new()),
            discard_fail: Cell::new(None),
        }
    }

    /// (S4.18 T4-3a) CP-019's staging of `rows` rows of `restore` in `batches` batches at its current generation, as
    /// `stage_batch` leaves the record (the stage route is T4-3d's).
    pub(crate) fn stage(&self, restore: [u8; 16], batches: u32, rows: u32) {
        let mut records = self.records.borrow_mut();
        let r = records.get_mut(&restore).unwrap();
        assert_eq!(r.state(), RestoreRecordState::Staging);
        r.staged_batches += batches;
        r.staged_rows += u64::from(rows);
        r.stage_chain = vec![0xC5; 32];
        r.last_batch_digest = vec![0xC6; 32];
        *self.staged.borrow_mut().entry(restore).or_default() += rows;
    }

    /// CP-019's owner check: the tenant's root at its session's generation, in the home namespace.
    fn owner(&self, scope: &NamespaceScope, principal: PrincipalId, psg: u64) -> bool {
        *scope == home() && *principal.as_bytes() == OWNER && psg == PSG
    }

    fn written(&self, w: &RestoreWritten) {
        assert!(!w.replayed);
        self.writes.set(self.writes.get() + 1);
    }

    fn audit(&self, (draft, id): (OutboxEventDraft, [u8; 16])) -> [u8; 16] {
        // the codec's own decode: the registered kind and its details' rules
        let ev = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
        assert_eq!(draft.partition, 0);
        self.audits.borrow_mut().push(ev.event().clone());
        id
    }

    /// The idempotency replay of CP-019: `Some(Ok)` replays, `Some(Err)` is another body under the key.
    fn replay(&self, idem: &ProfileIdempotency) -> Option<Result<[u8; 16], MdError>> {
        let k = (idem.key_fingerprint, idem.operation.clone());
        let (digest, restore) = *self.idem.borrow().get(&k)?;
        Some(if digest == idem.binding_digest {
            Ok(restore)
        } else {
            Err(nv_stx_errors::NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build())
        })
    }

    fn state_of(&self, restore: [u8; 16]) -> RestoreRecordState {
        RestoreRecordState::try_from(self.records.borrow()[&restore].state).unwrap()
    }
}

fn conflict() -> MdError {
    nv_stx_errors::NvStxError::builder(nv_stx_errors::bak::BAK_RESTORE_STATE_CONFLICT).build()
}

impl RestoreOps for Fake {
    fn admitted(&self) -> bool {
        self.admitted.get()
    }
    fn boot_epoch(&self) -> Option<u32> {
        Some(2)
    }
    fn node(&self) -> [u8; 16] {
        [0x4E; 16]
    }
    fn source(&self, ask: &PolicyAsk) -> Result<Option<RestoreSourceView>, ErrorCode> {
        self.sources.set(self.sources.get() + 1);
        if !self.owner(&ask.scope, ask.principal, ask.principal_state_generation)
            || *ask.policy.as_bytes() != POLICY
        {
            return Ok(None);
        }
        Ok(Some(RestoreSourceView {
            policy: PolicyView {
                dest_id: DEST,
                repository: RepositoryId::from_bytes(REPO).unwrap(),
                destination: nv_stx_metadata::records::destination::Destination::default(),
                generation: 1,
            },
            accepted_seq: self.accepted,
        }))
    }
    fn read_object(&self, ask: &ObjectAsk<'_>) -> Result<Option<Vec<u8>>, ErrorCode> {
        // the SEAM-14 condition (1): the policy's repository and destination, never the request's
        assert_eq!(
            (ask.dest_id, *ask.repository.as_bytes(), ask.scope),
            (DEST, REPO, home())
        );
        assert_eq!(*ask.request_id.as_bytes(), RID);
        self.reads.borrow_mut().push(ask.key.to_owned());
        if let Some(c) = self.read_fail.get() {
            return Err(c);
        }
        Ok(self.objects.get(ask.key).cloned())
    }
    fn create(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: Deadline,
        record: RestoreRecord,
        idem: &ProfileIdempotency,
        audit: &CreateEvent,
    ) -> Result<RestoreWritten, MdError> {
        assert_eq!(scope, home());
        let pos = OutboxPosition {
            partition: 0,
            commit_order: 1,
        };
        if let Some(r) = self.replay(idem) {
            let restore = r?;
            return Ok(RestoreWritten {
                restore: RestoreId::from_bytes(restore).unwrap(),
                state: self.state_of(restore),
                stage_generation: self.records.borrow()[&restore].stage_generation,
                audit: pos,
                audit_event_id: [0xAE; 16],
                replayed: true,
            });
        }
        let id: [u8; 16] = record.restore_id.as_slice().try_into().unwrap();
        // SEAM-24 INV-BAK-12: one open restore per namespace; (T4-3a) one still owed a discard holds the slot too
        if let Some(open) = *self.head.borrow()
            && (!self.state_of(open).is_terminal() || self.records.borrow()[&open].discard_pending)
        {
            return Err(conflict());
        }
        let state = RestoreRecordState::try_from(record.state).unwrap();
        let facts = CreatedFacts {
            restore: RestoreId::from_bytes(id).unwrap(),
            state,
            policy: BackupPolicyId::from_bytes(POLICY).unwrap(),
            resolved_seq: record.resolved_seq,
            failure_code: record.failure_code.clone(),
        };
        let audit_event_id = self.audit(audit.draft(&facts, 4)?);
        if state == RestoreRecordState::Planned {
            *self.head.borrow_mut() = Some(id);
        }
        self.records.borrow_mut().insert(id, record);
        self.idem.borrow_mut().insert(
            (idem.key_fingerprint, idem.operation.clone()),
            (idem.binding_digest, id),
        );
        let w = RestoreWritten {
            restore: facts.restore,
            state,
            stage_generation: 0,
            audit: pos,
            audit_event_id,
            replayed: false,
        };
        self.written(&w);
        Ok(w)
    }
    fn abort(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: Deadline,
        restore: RestoreId,
        idem: &ProfileIdempotency,
        audit: &RestoreEvent,
    ) -> Result<RestoreWritten, MdError> {
        assert_eq!(scope, home());
        let pos = OutboxPosition {
            partition: 0,
            commit_order: 2,
        };
        if let Some(r) = self.replay(idem) {
            let restore = r?;
            return Ok(RestoreWritten {
                restore: RestoreId::from_bytes(restore).unwrap(),
                state: self.state_of(restore),
                stage_generation: self.records.borrow()[&restore].stage_generation,
                audit: pos,
                audit_event_id: [0xAF; 16],
                replayed: true,
            });
        }
        let id = *restore.as_bytes();
        let from = self.state_of(id);
        if !from.can_abort_stand_in() {
            return Err(conflict());
        }
        let audit_event_id = self.audit(audit.abort_draft(
            &AbortedFacts {
                restore,
                policy: BackupPolicyId::from_bytes(POLICY).unwrap(),
                from,
            },
            4,
        )?);
        let pending = {
            let mut records = self.records.borrow_mut();
            let r = records.get_mut(&id).unwrap();
            r.state = RestoreRecordState::Aborted as i32;
            // (T4-3a, ruling Q5) staged rows are owed a discard; the head stays until it completes
            r.discard_pending = r.staged_batches > 0;
            r.discard_pending
        };
        if !pending && *self.head.borrow() == Some(id) {
            *self.head.borrow_mut() = None;
        }
        self.idem.borrow_mut().insert(
            (idem.key_fingerprint, idem.operation.clone()),
            (idem.binding_digest, id),
        );
        let w = RestoreWritten {
            restore,
            state: RestoreRecordState::Aborted,
            stage_generation: self.records.borrow()[&id].stage_generation,
            audit: pos,
            audit_event_id,
            replayed: false,
        };
        self.written(&w);
        Ok(w)
    }
    fn restore(&self, ask: &RestoreAsk) -> Result<Option<RestoreRecord>, ErrorCode> {
        if !self.owner(&ask.scope, ask.principal, ask.principal_state_generation) {
            return Ok(None);
        }
        Ok(self.records.borrow().get(ask.restore.as_bytes()).cloned())
    }
    fn target(&self, scope: NamespaceScope) -> Result<(NamespaceProfileRef, bool), ErrorCode> {
        assert_eq!(scope, home());
        let (version, trust_class) = self.profile.get();
        Ok((
            NamespaceProfileRef {
                profile_id: nv_stx_types::id::NamespaceProfileId::from_bytes([0x9F; 16]).unwrap(),
                profile_version: nv_stx_types::generation::ProfileVersion::new(version).unwrap(),
                trust_class,
            },
            self.admitted.get(),
        ))
    }
    fn replay(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: Deadline,
        idem: &ProfileIdempotency,
    ) -> Result<Option<RestoreWritten>, MdError> {
        assert_eq!(scope, home());
        self.replays.set(self.replays.get() + 1);
        let Some(r) = self.replay(idem) else {
            return Ok(None);
        };
        let restore = r?;
        Ok(Some(RestoreWritten {
            restore: RestoreId::from_bytes(restore).unwrap(),
            state: self.state_of(restore),
            stage_generation: self.records.borrow()[&restore].stage_generation,
            audit: OutboxPosition {
                partition: 0,
                commit_order: 3,
            },
            audit_event_id: [0xB0; 16],
            replayed: true,
        }))
    }
    fn validate(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: Deadline,
        ask: ValidateAsk,
        idem: &ProfileIdempotency,
        audit: &ValidateEvent,
    ) -> Result<RestoreWritten, MdError> {
        assert_eq!(scope, home());
        let pos = OutboxPosition {
            partition: 0,
            commit_order: 3,
        };
        if let Some(r) = self.replay(idem) {
            let restore = r?;
            return Ok(RestoreWritten {
                restore: RestoreId::from_bytes(restore).unwrap(),
                state: self.state_of(restore),
                stage_generation: 0,
                audit: pos,
                audit_event_id: [0xB0; 16],
                replayed: true,
            });
        }
        let id = *ask.restore.as_bytes();
        let held = self.records.borrow()[&id].clone();
        if held.state != RestoreRecordState::Planned as i32 || held.plan_digest != ask.plan_digest {
            return Err(conflict());
        }
        let (state, code, unsupported) = match ask.outcome {
            ValidateOutcome::Validated => {
                (RestoreRecordState::Validated, String::new(), Vec::new())
            }
            ValidateOutcome::Failed { code, unsupported } => {
                (RestoreRecordState::Failed, code, unsupported)
            }
        };
        let facts = ValidatedFacts {
            restore: ask.restore,
            state,
            policy: BackupPolicyId::from_bytes(POLICY).unwrap(),
            resolved_seq: held.resolved_seq,
            failure_code: code.clone(),
        };
        let audit_event_id = self.audit(audit.draft(&facts, 4)?);
        {
            let mut records = self.records.borrow_mut();
            let r = records.get_mut(&id).unwrap();
            r.state = state as i32;
            r.failure_code = code;
            if !unsupported.is_empty() {
                r.dependencies.as_mut().unwrap().unsupported_schemas = unsupported;
            }
        }
        if state == RestoreRecordState::Failed && *self.head.borrow() == Some(id) {
            *self.head.borrow_mut() = None;
        }
        self.idem.borrow_mut().insert(
            (idem.key_fingerprint, idem.operation.clone()),
            (idem.binding_digest, id),
        );
        let w = RestoreWritten {
            restore: ask.restore,
            state,
            stage_generation: 0,
            audit: pos,
            audit_event_id,
            replayed: false,
        };
        self.written(&w);
        Ok(w)
    }
    fn start(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: Deadline,
        restore: RestoreId,
        _: &RestoreReserve,
        idem: &ProfileIdempotency,
        audit: &RestoreEvent,
    ) -> Result<RestoreWritten, MdError> {
        assert_eq!(scope, home());
        let pos = OutboxPosition {
            partition: 0,
            commit_order: 4,
        };
        if let Some(r) = self.replay(idem) {
            let restore = r?;
            return Ok(RestoreWritten {
                restore: RestoreId::from_bytes(restore).unwrap(),
                state: self.state_of(restore),
                stage_generation: self.records.borrow()[&restore].stage_generation,
                audit: pos,
                audit_event_id: [0xB1; 16],
                replayed: true,
            });
        }
        let id = *restore.as_bytes();
        let from = self.state_of(id);
        if !matches!(
            from,
            RestoreRecordState::Validated | RestoreRecordState::Staging
        ) {
            return Err(conflict());
        }
        let held = self.records.borrow()[&id].clone();
        let generation = plan::next_stage_generation(held.stage_generation).unwrap();
        let audit_event_id = self.audit(audit.start_draft(
            &StartedFacts {
                restore,
                policy: BackupPolicyId::from_bytes(POLICY).unwrap(),
                from,
                stage_generation: generation,
                plan_digest: held.plan_digest.as_slice().try_into().unwrap(),
            },
            4,
        )?);
        {
            let mut records = self.records.borrow_mut();
            let r = records.get_mut(&id).unwrap();
            r.state = RestoreRecordState::Staging as i32;
            r.stage_generation = generation.get();
        }
        self.idem.borrow_mut().insert(
            (idem.key_fingerprint, idem.operation.clone()),
            (idem.binding_digest, id),
        );
        let w = RestoreWritten {
            restore,
            state: RestoreRecordState::Staging,
            stage_generation: generation.get(),
            audit: pos,
            audit_event_id,
            replayed: false,
        };
        self.written(&w);
        Ok(w)
    }
    fn discard_step(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        _: Deadline,
        restore: RestoreId,
    ) -> Result<DiscardStep, MdError> {
        assert_eq!(scope, home());
        let id = *restore.as_bytes();
        // each step is its own transaction with its own CommitId
        assert!(self.discards.borrow().iter().all(|(_, c)| *c != commit));
        self.discards.borrow_mut().push((id, commit));
        if let Some(c) = self.discard_fail.take() {
            return Err(nv_stx_errors::NvStxError::builder(c).build());
        }
        let mut records = self.records.borrow_mut();
        let r = records.get_mut(&id).ok_or_else(conflict)?;
        let over = matches!(
            r.state(),
            RestoreRecordState::Aborted | RestoreRecordState::Failed
        );
        if !(over && r.discard_pending) {
            return Ok(DiscardStep {
                deleted: 0,
                done: !r.discard_pending,
            });
        }
        let page = nv_stx_cp_019_tikv_metadata::restore_stage::DISCARD_PAGE;
        let mut staged = self.staged.borrow_mut();
        let left = staged.entry(id).or_default();
        let deleted = (*left).min(page);
        *left -= deleted;
        let done = deleted < page;
        if done {
            r.discard_pending = false;
            if *self.head.borrow() == Some(id) {
                *self.head.borrow_mut() = None;
            }
        }
        Ok(DiscardStep { deleted, done })
    }
    fn pending_discard(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: Deadline,
        _: PrincipalId,
    ) -> Result<Option<RestoreId>, MdError> {
        assert_eq!(scope, home());
        let Some(open) = *self.head.borrow() else {
            return Ok(None);
        };
        Ok(self.records.borrow()[&open]
            .discard_pending
            .then(|| RestoreId::from_bytes(open).unwrap()))
    }
}

/// The v1 abort edges: `Planned`, `Validated` and `Staging` are stored non-terminal (S4.18 T4-2), and (T4-3a) `Staged`.
trait CanAbort {
    fn can_abort_stand_in(self) -> bool;
}

impl CanAbort for RestoreRecordState {
    fn can_abort_stand_in(self) -> bool {
        matches!(
            self,
            RestoreRecordState::Planned
                | RestoreRecordState::Validated
                | RestoreRecordState::Staging
                | RestoreRecordState::Staged
        )
    }
}

fn chain(s: NamespaceScope) -> Vec<ScopeRef> {
    vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: s.tenant.as_bytes().to_vec(),
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: s.namespace.as_bytes().to_vec(),
        },
    ]
}

/// A dispatch of `op` as CP-005 forwards it: the owner at cluster authority, key `FP` over `digest`.
pub(crate) fn request(op: &str, body: String, digest: u8) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: op.into(),
        target_chain: chain(home()),
        body: body.into_bytes(),
        deadline_unix_ms: u64::try_from(NOW_MS).unwrap() + 5_000,
        principal: Some(dispatch::PrincipalContext {
            principal_id: OWNER.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: TENANT.to_vec(),
            credential_id: vec![0x6C; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0C; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![digest; 32],
            actor_key_digest: vec![0xA7; 32],
        }),
        principal_state_generation: PSG,
        ..Default::default()
    }
}

pub(crate) fn create_body(anchor: &[u8], selector: &str) -> String {
    format!(
        r#"{{"policy_id":"{}","selector":{selector},"target_mode":"replace","trust_anchor_der":"{}"}}"#,
        BackupPolicyId::from_bytes(POLICY).unwrap().to_text(),
        hex(anchor)
    )
}

pub(crate) fn run_create(f: &Fake, r: &DispatchRequest) -> DispatchResponse {
    create(
        f,
        &RID,
        r,
        clock(),
        &mut crate::exec::entropy::OsEntropy::new(),
        1_800_000_000_000_000_000,
    )
}

pub(crate) fn run_abort(f: &Fake, rd: &str, digest: u8) -> DispatchResponse {
    let r = request(
        dispatch::OPERATION_RESTORE_ABORT,
        format!(r#"{{"restore_id":"{rd}"}}"#),
        digest,
    );
    abort(
        f,
        &RID,
        &r,
        clock(),
        &mut crate::exec::entropy::OsEntropy::new(),
        1_800_000_000_000_000_000,
    )
}

pub(crate) fn run_get(f: &Fake, rd: &str) -> DispatchResponse {
    let mut r = request(
        dispatch::OPERATION_RESTORE_GET,
        format!(r#"{{"restore_id":"{rd}"}}"#),
        0,
    );
    r.idempotency = None;
    get(f, &RID, &r, clock())
}

pub(crate) fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

pub(crate) fn code_of(r: &DispatchResponse) -> String {
    let p = json(r);
    p["detail_code"]
        .as_str()
        .or_else(|| p["code"].as_str())
        .unwrap()
        .to_owned()
}

/// ALLOW (the SEAM-14 condition (3)): the owner's create reads exactly the three objects of its policy's repository,
/// in order, writes one `Planned` record (the sealed checkpoint, its digest, the plan digest of the kernel's formula)
/// with one `bak.restore.created` row naming the restore, its namespace and the three objects read, and answers 202;
/// the get shows the restore with the anchor's fingerprint and never its bytes.
#[test]
fn s418_t41_allow_the_owners_create_plans_reading_exactly_the_three_objects() {
    let op = key();
    let der = spki(&op);
    let f = Fake::new(repository(&op, TENANT));
    let r = run_create(
        &f,
        &request(
            dispatch::OPERATION_RESTORE_CREATE,
            create_body(&der, r#"{"latest":{}}"#),
            0xD1,
        ),
    );
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    assert_eq!(v["state"], "planned");
    let rd = RestoreId::parse_text(v["restore_id"].as_str().unwrap()).unwrap();
    assert_eq!(*f.reads.borrow(), plan_keys());
    assert_eq!(f.writes.get(), 1);
    assert!(!r.audit_ref.is_empty());
    let rec = f.records.borrow()[rd.as_bytes()].clone();
    assert_eq!(rec.state, RestoreRecordState::Planned as i32);
    assert_eq!(
        (rec.checkpoint_id.as_slice(), rec.resolved_seq, rec.base_seq),
        (CK.as_slice(), SEQ, SEQ)
    );
    assert_eq!(rec.repository_id, REPO.to_vec());
    assert_eq!(rec.dest_id, DEST.to_vec());
    assert_eq!(rec.requested_by, OWNER.to_vec());
    let anchor_sha = sha(&der);
    let p = Plan {
        seq: SEQ,
        checkpoint_id: CheckpointId::from_bytes(CK).unwrap(),
        manifest_digest: rec.manifest_digest.as_slice().try_into().unwrap(),
        base_seq: SEQ,
        profile_version: PROFILE_VERSION,
        key_dependencies: 0,
        stored_bytes: 0,
    };
    let want = plan::plan_digest(&rd, &p, TargetMode::Replace, &anchor_sha, &sha);
    assert_eq!(rec.plan_digest, want.to_vec());
    // (S4.18 T4-3f) the plan's estimate is recorded explicitly, 0 for this manifest with no inventory records
    assert_eq!(rec.reserve_estimate, Some(0));
    assert_eq!(*f.head.borrow(), Some(*rd.as_bytes()));
    // the T1 row: the restore's, in its namespace, the three reads
    let audits = f.audits.borrow();
    let [ev] = audits.as_slice() else {
        panic!("{}", audits.len())
    };
    assert_eq!(
        ev.kind_code,
        nv_stx_telemetry::audit::kinds::BAK_RESTORE_CREATED
    );
    assert_eq!(ev.action, 149);
    let t = ev.target.as_ref().unwrap();
    assert_eq!(
        (t.resource_kind.as_str(), t.resource_id.as_slice()),
        ("restore", rd.as_bytes().as_slice())
    );
    let Some(Details::BakRestoreCreated(d)) = ev.details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("not a bak.restore.created");
    };
    assert_eq!((d.objects_read, d.seq, d.target_mode), (3, SEQ, 1));
    assert_eq!(d.anchor_fingerprint, anchor_sha.to_vec());
    assert_eq!(d.plan_digest, want.to_vec());
    assert_eq!(d.key_fingerprint, FP.to_vec());
    drop(audits);
    // the get: planned, the fingerprint only (nv-stx3's condition (d))
    let g = run_get(&f, &rd.to_text());
    assert_eq!(g.status, 200);
    let gv = json(&g);
    assert_eq!(gv["state"], "planned");
    assert_eq!(gv["source"]["seq"], SEQ.to_string().as_str());
    assert_eq!(
        gv["source"]["checkpoint_id"],
        CheckpointId::from_bytes(CK).unwrap().to_text().as_str()
    );
    assert_eq!(gv["plan_digest"], hex(&want).as_str());
    assert_eq!(gv["trust_anchor_fingerprint"], hex(&anchor_sha).as_str());
    assert!(gv.get("failure").is_none());
    assert!(!String::from_utf8_lossy(&g.body).contains(&hex(&der)));
    // a selector of the same seq plans the same checkpoint; the get is not audited
    assert!(g.audit_ref.is_empty());
}

/// DENY (the SEAM-14 condition (3), nv-stx3's condition (c)): a non-owner, a foreign tenant's principal, a stale
/// session, another namespace's path, another namespace's policy, a node-authority principal and `latest` with nothing
/// accepted are the one concealed 404; the repository reader is never called and nothing is written or audited.
#[test]
fn s418_t41_deny_non_owner_foreign_tenant_other_policy_concealed_reads_nothing() {
    let op = key();
    let der = spki(&op);
    let body = create_body(&der, r#"{"latest":{}}"#);
    let base = || request(dispatch::OPERATION_RESTORE_CREATE, body.clone(), 0xD1);
    let mut non_owner = base();
    non_owner.principal.as_mut().unwrap().principal_id = vec![0x5B; 16];
    let mut foreign = base();
    let p = foreign.principal.as_mut().unwrap();
    p.principal_id = vec![0x5C; 16];
    p.home_tenant_id = vec![0x12; 16];
    let mut stale = base();
    stale.principal_state_generation = PSG + 1;
    let mut other_ns = base();
    other_ns.target_chain[1].id = vec![0x23; 16];
    let mut other_policy = base();
    other_policy.body = create_body(&der, r#"{"latest":{}}"#)
        .replace(
            &BackupPolicyId::from_bytes(POLICY).unwrap().to_text(),
            &BackupPolicyId::from_bytes([0xB3; 16]).unwrap().to_text(),
        )
        .into_bytes();
    let mut node = base();
    node.principal.as_mut().unwrap().authority = Some(dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Node as i32,
        id: vec![0x0D; 16],
    });
    for (why, req) in [
        ("non-owner", non_owner),
        ("foreign tenant", foreign),
        ("stale session", stale),
        ("other namespace", other_ns),
        ("other namespace's policy", other_policy),
        ("node authority", node),
    ] {
        let f = Fake::new(repository(&op, TENANT));
        let r = run_create(&f, &req);
        assert_eq!(r.status, 404, "{why}");
        assert_eq!(code_of(&r), "not_found", "{why}");
        assert!(f.reads.borrow().is_empty(), "{why}: the reader was called");
        assert_eq!(f.writes.get(), 0, "{why}");
        assert!(f.audits.borrow().is_empty(), "{why}");
        assert!(f.records.borrow().is_empty(), "{why}");
    }
    // the nv-stx5 ruling R8: latest with nothing accepted is the same answer, nothing read
    let mut f = Fake::new(repository(&op, TENANT));
    f.accepted = None;
    let r = run_create(&f, &base());
    assert_eq!(code_of(&r), "not_found");
    assert!(f.reads.borrow().is_empty());
    assert_eq!(f.writes.get(), 0);
    // ALLOW, the same body: the owner plans
    let f = Fake::new(repository(&op, TENANT));
    assert_eq!(run_create(&f, &base()).status, 202);
    assert_eq!(f.reads.borrow().len(), 3);
}

/// nv-stx3's condition (b): a replay of the Idempotency-Key with another body (another binding digest) is 409
/// `ERR_IDEMPOTENCY_KEY_REUSED` and writes nothing; the same body replays the first 202.
#[test]
fn s418_t41_a_key_replay_with_another_body_is_409_and_writes_nothing() {
    let op = key();
    let der = spki(&op);
    let f = Fake::new(repository(&op, TENANT));
    let first = run_create(
        &f,
        &request(
            dispatch::OPERATION_RESTORE_CREATE,
            create_body(&der, r#"{"latest":{}}"#),
            0xD1,
        ),
    );
    assert_eq!(first.status, 202);
    let other = run_create(
        &f,
        &request(
            dispatch::OPERATION_RESTORE_CREATE,
            create_body(&der, r#"{"seq":"3"}"#),
            0xD2,
        ),
    );
    assert_eq!(other.status, 409);
    assert_eq!(code_of(&other), "ERR_IDEMPOTENCY_KEY_REUSED");
    assert_eq!(f.writes.get(), 1);
    assert_eq!(f.records.borrow().len(), 1);
    assert_eq!(f.audits.borrow().len(), 1);
    let same = run_create(
        &f,
        &request(
            dispatch::OPERATION_RESTORE_CREATE,
            create_body(&der, r#"{"latest":{}}"#),
            0xD1,
        ),
    );
    assert_eq!((same.status, json(&same)), (202, json(&first)));
    assert_eq!(f.writes.get(), 1);
}

/// A refused plan is recorded `Failed` with its registered code only (nv-stx's ruling R6), its `bak.restore.failed`
/// row and no head: a seal under another key reads one object (V1); another tenant's descriptor is the uniform
/// `BAK_SCOPE_MISMATCH` (V2) after three. The view names the code and nothing about which part differed.
#[test]
fn s418_t41_a_refused_plan_is_recorded_failed_with_its_code_only() {
    let op = key();
    let other_key = key();
    for (objects, want, reads) in [
        (
            repository(&other_key, TENANT),
            "BAK_REPOSITORY_INTEGRITY",
            1,
        ),
        (repository(&op, [0x12; 16]), "BAK_SCOPE_MISMATCH", 3),
    ] {
        let f = Fake::new(objects);
        let r = run_create(
            &f,
            &request(
                dispatch::OPERATION_RESTORE_CREATE,
                create_body(&spki(&op), r#"{"seq":"3"}"#),
                0xD1,
            ),
        );
        assert_eq!(r.status, 202, "{want}");
        let v = json(&r);
        assert_eq!(v["state"], "failed");
        assert_eq!(f.reads.borrow().len(), reads, "{want}");
        assert_eq!(
            *f.head.borrow(),
            None,
            "{want}: a failed restore holds no slot"
        );
        let ev = f.audits.borrow()[0].clone();
        assert_eq!(
            ev.kind_code,
            nv_stx_telemetry::audit::kinds::BAK_RESTORE_FAILED
        );
        let Some(Details::BakRestoreFailed(d)) =
            ev.details.as_ref().and_then(|d| d.details.clone())
        else {
            panic!("not a bak.restore.failed");
        };
        assert_eq!((d.code.as_str(), d.objects_read), (want, reads as u32));
        let g = json(&run_get(&f, v["restore_id"].as_str().unwrap()));
        assert_eq!(g["state"], "failed");
        assert_eq!(g["failure"], serde_json::json!({ "code": want }));
        assert!(g.get("plan_digest").is_none());
        let text = g.to_string();
        assert!(
            !text.contains("tenant") && !text.contains("namespace\""),
            "{text}"
        );
    }
}

/// A read the repository could not answer writes nothing (`ERR_DEPENDENCY_UNAVAILABLE`, 503, retry); a refusal of
/// the read itself (no data path in this build) is its own code, nothing written.
#[test]
fn s418_t41_a_read_that_did_not_complete_writes_nothing() {
    let op = key();
    for (fail, want) in [
        (
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
            "ERR_DEPENDENCY_UNAVAILABLE",
        ),
        (io::IO_NOT_RELEASED, "ERR_DEPENDENCY_UNAVAILABLE"),
        (md::MD_QUORUM_UNAVAILABLE, "MD_QUORUM_UNAVAILABLE"),
        (err::ERR_FEATURE_PLANNED, "ERR_FEATURE_PLANNED"),
    ] {
        let f = Fake::new(repository(&op, TENANT));
        f.read_fail.set(Some(fail));
        let r = run_create(
            &f,
            &request(
                dispatch::OPERATION_RESTORE_CREATE,
                create_body(&spki(&op), r#"{"latest":{}}"#),
                0xD1,
            ),
        );
        assert_eq!(code_of(&r), want);
        assert_eq!(f.writes.get(), 0);
        assert!(f.audits.borrow().is_empty());
    }
}

/// Abort: the owner's `Planned` restore moves to `Aborted` (200, its view, a `bak.restore.aborted` row from state 2)
/// and frees the namespace's slot; an abort of the now terminal restore is 409 `BAK_RESTORE_STATE_CONFLICT`, as is
/// one of a failed restore; a second create while one is planned is 409; a non-owner's abort is the concealed 404.
/// None of the refusals writes.
#[test]
fn s418_t41_abort_planned_then_terminal_is_409() {
    let op = key();
    let der = spki(&op);
    let f = Fake::new(repository(&op, TENANT));
    let c = run_create(
        &f,
        &request(
            dispatch::OPERATION_RESTORE_CREATE,
            create_body(&der, r#"{"latest":{}}"#),
            0xD1,
        ),
    );
    let rd = json(&c)["restore_id"].as_str().unwrap().to_owned();
    // SEAM-24 INV-BAK-12: one open restore per namespace
    let mut second = request(
        dispatch::OPERATION_RESTORE_CREATE,
        create_body(&der, r#"{"seq":"3"}"#),
        0xD3,
    );
    second.idempotency.as_mut().unwrap().key_fingerprint = vec![0x09; 8];
    let r = run_create(&f, &second);
    assert_eq!(
        (r.status, code_of(&r).as_str()),
        (409, "BAK_RESTORE_STATE_CONFLICT")
    );
    assert_eq!(f.writes.get(), 1);
    // a non-owner's abort: concealed, nothing written
    let mut stranger = request(
        dispatch::OPERATION_RESTORE_ABORT,
        format!(r#"{{"restore_id":"{rd}"}}"#),
        0xE1,
    );
    stranger.principal.as_mut().unwrap().principal_id = vec![0x5B; 16];
    let r = abort(
        &f,
        &RID,
        &stranger,
        clock(),
        &mut crate::exec::entropy::OsEntropy::new(),
        1,
    );
    assert_eq!(r.status, 404);
    assert_eq!(f.writes.get(), 1);
    // the owner's abort
    let a = run_abort(&f, &rd, 0xE1);
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert_eq!(json(&a)["state"], "aborted");
    assert!(!a.audit_ref.is_empty());
    assert_eq!(*f.head.borrow(), None);
    let ev = f.audits.borrow().last().unwrap().clone();
    assert_eq!(
        ev.kind_code,
        nv_stx_telemetry::audit::kinds::BAK_RESTORE_ABORTED
    );
    assert_eq!(ev.action, 150);
    let Some(Details::BakRestoreAborted(d)) = ev.details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("not a bak.restore.aborted");
    };
    assert_eq!(d.from_state, 2);
    assert_eq!(json(&run_get(&f, &rd))["state"], "aborted");
    // terminal: 409, nothing written; the same key replays the 200
    let writes = f.writes.get();
    let again = {
        let mut r = request(
            dispatch::OPERATION_RESTORE_ABORT,
            format!(r#"{{"restore_id":"{rd}"}}"#),
            0xE2,
        );
        r.idempotency.as_mut().unwrap().key_fingerprint = vec![0x0A; 8];
        abort(
            &f,
            &RID,
            &r,
            clock(),
            &mut crate::exec::entropy::OsEntropy::new(),
            1,
        )
    };
    assert_eq!(
        (again.status, code_of(&again).as_str()),
        (409, "BAK_RESTORE_STATE_CONFLICT")
    );
    assert_eq!(f.writes.get(), writes);
    assert_eq!(run_abort(&f, &rd, 0xE1).status, 200);
    assert_eq!(f.writes.get(), writes);
    // a failed restore is terminal too
    let g = Fake::new(repository(&key(), TENANT));
    let c = run_create(
        &g,
        &request(
            dispatch::OPERATION_RESTORE_CREATE,
            create_body(&der, r#"{"latest":{}}"#),
            0xD1,
        ),
    );
    assert_eq!(json(&c)["state"], "failed");
    let rd = json(&c)["restore_id"].as_str().unwrap().to_owned();
    let r = run_abort(&g, &rd, 0xE1);
    assert_eq!(
        (r.status, code_of(&r).as_str()),
        (409, "BAK_RESTORE_STATE_CONFLICT")
    );
}

/// DENY: a body that is not the inner form (an unknown member, an anchor that is not P-256 DER hex, a seq of 0, an
/// unserved selector), a missing key or a malformed chain is `ERR_MALFORMED_MESSAGE` before anything is read.
#[test]
fn s418_t41_a_malformed_create_reads_nothing() {
    let op = key();
    let der = spki(&op);
    let good = create_body(&der, r#"{"latest":{}}"#);
    let bodies = [
        good.replace(r#""target_mode""#, r#""extra":1,"target_mode""#),
        create_body(&der[..der.len() - 1], r#"{"latest":{}}"#),
        create_body(&der, r#"{"seq":"0"}"#),
        create_body(&der, r#"{"at_or_before":"x"}"#),
        good.replace("replace", "merge"),
        format!(
            "{good}{}",
            " ".repeat(dispatch::RESTORE_CREATE_MAX_BODY_BYTES)
        ),
    ];
    for b in bodies {
        let f = Fake::new(repository(&op, TENANT));
        let r = run_create(
            &f,
            &request(dispatch::OPERATION_RESTORE_CREATE, b.clone(), 1),
        );
        assert_eq!(code_of(&r), "ERR_MALFORMED_MESSAGE", "{b}");
        assert_eq!(f.sources.get(), 0);
        assert!(f.reads.borrow().is_empty());
    }
    let f = Fake::new(repository(&op, TENANT));
    let mut keyless = request(dispatch::OPERATION_RESTORE_CREATE, good.clone(), 1);
    keyless.idempotency = None;
    assert_eq!(code_of(&run_create(&f, &keyless)), "ERR_MALFORMED_MESSAGE");
    let mut short = request(dispatch::OPERATION_RESTORE_CREATE, good, 1);
    short.target_chain.pop();
    assert_eq!(code_of(&run_create(&f, &short)), "ERR_MALFORMED_MESSAGE");
    assert_eq!(f.sources.get(), 0);
}

// ------------------------------------------------------------------------------------------------ S4.18 T4-2

/// A keyed dispatch of `op` on restore `rd` under key fingerprint `fp`.
pub(crate) fn keyed_request(op: &str, rd: &str, fp: u8) -> DispatchRequest {
    let mut r = request(op, format!(r#"{{"restore_id":"{rd}"}}"#), 0xE5);
    r.idempotency.as_mut().unwrap().key_fingerprint = vec![fp; 8];
    r
}

pub(crate) fn run_validate(f: &Fake, rd: &str, fp: u8) -> DispatchResponse {
    validate(
        f,
        &RID,
        &keyed_request(dispatch::OPERATION_RESTORE_VALIDATE, rd, fp),
        clock(),
        &mut crate::exec::entropy::OsEntropy::new(),
        1_800_000_000_000_000_000,
    )
}

pub(crate) fn run_start(f: &Fake, rd: &str, fp: u8) -> DispatchResponse {
    run_start_with(f, &Arc::default(), None, rd, fp)
}

/// [`run_start`] with the kernel's stage leases `stages` and the session's `starter` (T4-3d d2).
pub(crate) fn run_start_with(
    f: &Fake,
    stages: &Arc<OpenStages>,
    starter: Option<&dyn CheckpointStarter>,
    rd: &str,
    fp: u8,
) -> DispatchResponse {
    start(
        f,
        stages,
        starter,
        &RID,
        &keyed_request(dispatch::OPERATION_RESTORE_START, rd, fp),
        clock(),
        &mut crate::exec::entropy::OsEntropy::new(),
        1_800_000_000_000_000_000,
    )
}

/// The owner's planned restore over `f`'s repository; the create's reads are forgotten.
fn planned_restore(f: &Fake, anchor: &[u8]) -> String {
    let c = run_create(
        f,
        &request(
            dispatch::OPERATION_RESTORE_CREATE,
            create_body(anchor, r#"{"latest":{}}"#),
            0xD1,
        ),
    );
    assert_eq!(
        json(&c)["state"],
        "planned",
        "{}",
        String::from_utf8_lossy(&c.body)
    );
    f.reads.borrow_mut().clear();
    json(&c)["restore_id"].as_str().unwrap().to_owned()
}

fn last_audit(f: &Fake) -> nv_stx_telemetry::audit::proto::AuditEvent {
    f.audits.borrow().last().unwrap().clone()
}

/// ALLOW (the SEAM-14 condition (3)): the owner's validate reads exactly the same three objects of the record's own
/// repository, passes V1-V6, writes `Validated` with one `bak.restore.validated` row (action 158, 3 objects read, the
/// profile version V3 matched) and answers 200 with the view, `stage_generation` "0"; the head stays taken.
#[test]
fn s418_t42_allow_the_owners_validate_reads_exactly_the_three_objects() {
    let op = key();
    let f = Fake::new(repository(&op, TENANT));
    let rd = planned_restore(&f, &spki(&op));
    let writes = f.writes.get();
    let r = run_validate(&f, &rd, 0x21);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    assert_eq!(
        (v["state"].as_str(), v["stage_generation"].as_str()),
        (Some("validated"), Some("0"))
    );
    assert!(!r.audit_ref.is_empty());
    assert_eq!(*f.reads.borrow(), plan_keys());
    assert_eq!(f.writes.get(), writes + 1);
    let id = *RestoreId::parse_text(&rd).unwrap().as_bytes();
    assert_eq!(f.state_of(id), RestoreRecordState::Validated);
    assert_eq!(*f.head.borrow(), Some(id));
    let ev = last_audit(&f);
    assert_eq!(
        (ev.kind_code, ev.action),
        (nv_stx_telemetry::audit::kinds::BAK_RESTORE_VALIDATED, 158)
    );
    let Some(Details::BakRestoreValidated(d)) = ev.details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("not a bak.restore.validated");
    };
    assert_eq!(
        (d.objects_read, d.seq, d.profile_version),
        (3, SEQ, PROFILE_VERSION)
    );
    assert_eq!(d.restore_id, id.to_vec());
    assert_eq!(d.key_fingerprint, vec![0x21; 8]);
    // the get shows it validated at generation 0
    let g = json(&run_get(&f, &rd));
    assert_eq!(
        (g["state"].as_str(), g["stage_generation"].as_str()),
        (Some("validated"), Some("0"))
    );
    // a retried validate under the same key answers the first before any repository object is read (T4-1 review M1)
    f.reads.borrow_mut().clear();
    let again = run_validate(&f, &rd, 0x21);
    assert_eq!(again.status, 200);
    assert_eq!(json(&again)["state"], "validated");
    assert!(f.reads.borrow().is_empty(), "a replay reads nothing");
    assert_eq!(f.writes.get(), writes + 1);
}

/// DENY (the SEAM-14 condition (3)): a non-owner, a foreign tenant's principal, a stale session, another namespace's
/// path and a node-authority principal are the one concealed 404 on validate and on start; the repository reader is
/// never called and nothing is written or audited. ALLOW: the owner's start of the validated restore is 202.
#[test]
fn s418_t42_deny_non_owner_foreign_tenant_validate_and_start_concealed_reads_nothing() {
    let op = key();
    let f = Fake::new(repository(&op, TENANT));
    let rd = planned_restore(&f, &spki(&op));
    let (writes, audits) = (f.writes.get(), f.audits.borrow().len());
    for op_name in [
        dispatch::OPERATION_RESTORE_VALIDATE,
        dispatch::OPERATION_RESTORE_START,
    ] {
        let run = |req: &DispatchRequest| {
            let mut entropy = crate::exec::entropy::OsEntropy::new();
            if op_name == dispatch::OPERATION_RESTORE_VALIDATE {
                validate(&f, &RID, req, clock(), &mut entropy, 1)
            } else {
                start(
                    &f,
                    &Arc::default(),
                    None,
                    &RID,
                    req,
                    clock(),
                    &mut entropy,
                    1,
                )
            }
        };
        let base = || keyed_request(op_name, &rd, 0x31);
        let mut non_owner = base();
        non_owner.principal.as_mut().unwrap().principal_id = vec![0x5B; 16];
        let mut foreign = base();
        let p = foreign.principal.as_mut().unwrap();
        p.principal_id = vec![0x5C; 16];
        p.home_tenant_id = vec![0x12; 16];
        let mut stale = base();
        stale.principal_state_generation = PSG + 1;
        let mut other_ns = base();
        other_ns.target_chain[1].id = vec![0x23; 16];
        let mut node = base();
        node.principal.as_mut().unwrap().authority = Some(dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Node as i32,
            id: vec![0x0D; 16],
        });
        for (why, req) in [
            ("non-owner", non_owner),
            ("foreign tenant", foreign),
            ("stale session", stale),
            ("other namespace", other_ns),
            ("node authority", node),
        ] {
            let r = run(&req);
            assert_eq!(r.status, 404, "{op_name} {why}");
            assert_eq!(code_of(&r), "not_found", "{op_name} {why}");
            assert!(
                f.reads.borrow().is_empty(),
                "{op_name} {why}: the reader was called"
            );
            assert_eq!(f.replays.get(), 0, "{op_name} {why}");
            assert_eq!(f.writes.get(), writes, "{op_name} {why}");
            assert_eq!(f.audits.borrow().len(), audits, "{op_name} {why}");
        }
    }
    let id = *RestoreId::parse_text(&rd).unwrap().as_bytes();
    assert_eq!(f.state_of(id), RestoreRecordState::Planned);
    // ALLOW: the owner validates (3 reads) and starts
    assert_eq!(run_validate(&f, &rd, 0x32).status, 200);
    assert_eq!(f.reads.borrow().len(), 3);
    assert_eq!(run_start(&f, &rd, 0x33).status, 202);
}

/// V3 (ruling R-b): a backup of another profile version, or a target whose trust class is not TrustedInfrastructure,
/// is recorded `Failed{BAK_TRUST_CLASS_MISMATCH}` with its `bak.restore.failed` row (action 158, the validate's
/// operation) and frees the namespace's slot.
#[test]
fn s418_t42_v3_mismatch_is_recorded_failed_trust_class_mismatch() {
    let op = key();
    for profile in [
        (PROFILE_VERSION + 1, TrustClass::TrustedInfrastructure),
        (PROFILE_VERSION, TrustClass::ConfidentialNamespace),
    ] {
        let f = Fake::new(repository(&op, TENANT));
        let rd = planned_restore(&f, &spki(&op));
        f.profile.set(profile);
        let r = run_validate(&f, &rd, 0x21);
        assert_eq!(r.status, 200, "{profile:?}");
        let v = json(&r);
        assert_eq!(v["state"], "failed");
        assert_eq!(
            v["failure"],
            serde_json::json!({ "code": "BAK_TRUST_CLASS_MISMATCH" })
        );
        assert_eq!(f.reads.borrow().len(), 3);
        assert_eq!(*f.head.borrow(), None, "a failed restore frees the slot");
        let ev = last_audit(&f);
        assert_eq!(
            (ev.kind_code, ev.action),
            (nv_stx_telemetry::audit::kinds::BAK_RESTORE_FAILED, 158)
        );
        let Some(Details::BakRestoreFailed(d)) =
            ev.details.as_ref().and_then(|d| d.details.clone())
        else {
            panic!("not a bak.restore.failed");
        };
        assert_eq!(
            (d.code.as_str(), d.objects_read),
            ("BAK_TRUST_CLASS_MISMATCH", 3)
        );
        assert_eq!(
            d.common.unwrap().operation_name,
            dispatch::OPERATION_RESTORES_VALIDATE
        );
        assert_eq!(json(&run_get(&f, &rd))["state"], "failed");
    }
}

/// V1 again: a repository whose seal no longer verifies under the recorded anchor (re-signed by another key) is
/// recorded `Failed{BAK_REPOSITORY_INTEGRITY}` after one read.
#[test]
fn s418_t42_a_tampered_object_is_recorded_failed_repository_integrity() {
    let op = key();
    let mut f = Fake::new(repository(&op, TENANT));
    let rd = planned_restore(&f, &spki(&op));
    f.objects = repository(&key(), TENANT);
    let r = run_validate(&f, &rd, 0x21);
    assert_eq!(r.status, 200);
    let v = json(&r);
    assert_eq!(v["state"], "failed");
    assert_eq!(v["failure"]["code"], "BAK_REPOSITORY_INTEGRITY");
    assert_eq!(f.reads.borrow().len(), 1);
    assert_eq!(*f.head.borrow(), None);
}

/// V6 (ruling R-d): storage without current admission is 403 `BAK_TARGET_NOT_ADMITTED`, nothing read or written, the
/// restore stays `Planned`; once admitted again the same restore validates.
#[test]
fn s418_t42_not_admitted_is_403_and_writes_nothing() {
    let op = key();
    let f = Fake::new(repository(&op, TENANT));
    let rd = planned_restore(&f, &spki(&op));
    let writes = f.writes.get();
    f.admitted.set(false);
    let r = run_validate(&f, &rd, 0x21);
    assert_eq!(
        (r.status, code_of(&r).as_str()),
        (403, "BAK_TARGET_NOT_ADMITTED")
    );
    assert!(f.reads.borrow().is_empty());
    assert_eq!(f.writes.get(), writes);
    let id = *RestoreId::parse_text(&rd).unwrap().as_bytes();
    assert_eq!(f.state_of(id), RestoreRecordState::Planned);
    f.admitted.set(true);
    assert_eq!(json(&run_validate(&f, &rd, 0x22))["state"], "validated");
}

/// Wrong state: a second validate (another key) of a validated restore and a start of a planned one are 409
/// `BAK_RESTORE_STATE_CONFLICT`, nothing read or written.
#[test]
fn s418_t42_wrong_state_is_409_and_writes_nothing() {
    let op = key();
    let f = Fake::new(repository(&op, TENANT));
    let rd = planned_restore(&f, &spki(&op));
    let writes = f.writes.get();
    let r = run_start(&f, &rd, 0x41);
    assert_eq!(
        (r.status, code_of(&r).as_str()),
        (409, "BAK_RESTORE_STATE_CONFLICT")
    );
    assert_eq!(f.writes.get(), writes);
    assert_eq!(run_validate(&f, &rd, 0x42).status, 200);
    f.reads.borrow_mut().clear();
    let writes = f.writes.get();
    let r = run_validate(&f, &rd, 0x43);
    assert_eq!(
        (r.status, code_of(&r).as_str()),
        (409, "BAK_RESTORE_STATE_CONFLICT")
    );
    assert!(f.reads.borrow().is_empty());
    assert_eq!(f.writes.get(), writes);
}

/// Start (ruling R-a, R-h): validated → 202 staging at generation "1" with a `bak.restore.started` row (action 159,
/// from state 3); the same key replays generation 1 and writes nothing; a new key resumes at "2" (from state 4); an
/// abort of the staging restore frees the slot.
#[test]
fn s418_t42_start_stages_at_one_and_a_resume_moves_to_two() {
    let op = key();
    let f = Fake::new(repository(&op, TENANT));
    let rd = planned_restore(&f, &spki(&op));
    assert_eq!(run_validate(&f, &rd, 0x21).status, 200);
    let s1 = run_start(&f, &rd, 0x51);
    assert_eq!(s1.status, 202, "{}", String::from_utf8_lossy(&s1.body));
    let v = json(&s1);
    assert_eq!(
        (v["state"].as_str(), v["stage_generation"].as_str()),
        (Some("staging"), Some("1"))
    );
    assert!(v.get("operation_id").is_none());
    assert!(!s1.audit_ref.is_empty());
    let ev = last_audit(&f);
    assert_eq!(
        (ev.kind_code, ev.action),
        (nv_stx_telemetry::audit::kinds::BAK_RESTORE_STARTED, 159)
    );
    let Some(Details::BakRestoreStarted(d)) = ev.details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("not a bak.restore.started");
    };
    assert_eq!((d.from_state, d.stage_generation), (3, 1));
    let writes = f.writes.get();
    let again = run_start(&f, &rd, 0x51);
    assert_eq!(again.status, 202);
    assert_eq!(json(&again)["stage_generation"], "1");
    assert_eq!(
        f.writes.get(),
        writes,
        "a replay never bumps the generation"
    );
    let s2 = run_start(&f, &rd, 0x52);
    assert_eq!(json(&s2)["stage_generation"], "2");
    let Some(Details::BakRestoreStarted(d)) = last_audit(&f)
        .details
        .as_ref()
        .and_then(|d| d.details.clone())
    else {
        panic!("not a bak.restore.started");
    };
    assert_eq!((d.from_state, d.stage_generation), (4, 2));
    let g = json(&run_get(&f, &rd));
    assert_eq!(
        (g["state"].as_str(), g["stage_generation"].as_str()),
        (Some("staging"), Some("2"))
    );
    // abort from Staging frees the slot
    let a = run_abort(&f, &rd, 0xE1);
    assert_eq!(a.status, 200);
    assert_eq!(json(&a)["state"], "aborted");
    assert_eq!(*f.head.borrow(), None);
    let Some(Details::BakRestoreAborted(d)) = last_audit(&f)
        .details
        .as_ref()
        .and_then(|d| d.details.clone())
    else {
        panic!("not a bak.restore.aborted");
    };
    assert_eq!(d.from_state, 4);
}

// ------------------------------------------------------------------------------------------------ S4.18 T4-3a

/// A started restore of `f` with `rows` rows staged in `batches` batches; its ID text and bytes.
fn staged_restore(f: &Fake, anchor: &[u8], batches: u32, rows: u32) -> (String, [u8; 16]) {
    let rd = planned_restore(f, anchor);
    assert_eq!(run_validate(f, &rd, 0x21).status, 200);
    assert_eq!(run_start(f, &rd, 0x51).status, 202);
    let id = f.head.borrow().unwrap();
    f.stage(id, batches, rows);
    (rd, id)
}

/// A create of `f` under key fingerprint `fp`.
fn create_keyed(f: &Fake, anchor: &[u8], fp: u8) -> DispatchResponse {
    let mut r = request(
        dispatch::OPERATION_RESTORE_CREATE,
        create_body(anchor, r#"{"latest":{}}"#),
        0xD4,
    );
    r.idempotency.as_mut().unwrap().key_fingerprint = vec![fp; 8];
    run_create(f, &r)
}

/// ALLOW (ruling Q5): the owner's abort of a restore that staged 600 rows commits Aborted, then discards them in three
/// bounded steps (each its own CommitId), the last freeing the head; the answer is 200 aborted with `discard_pending`
/// false, and the namespace's next create plans.
#[test]
fn s418_t43a_abort_runs_the_discard_and_frees_the_slot() {
    let op = key();
    let der = spki(&op);
    let f = Fake::new(repository(&op, TENANT));
    let (rd, id) = staged_restore(&f, &der, 3, 600);
    let a = run_abort(&f, &rd, 0xE1);
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let v = json(&a);
    assert_eq!(
        (v["state"].as_str(), v["discard_pending"].as_bool()),
        (Some("aborted"), Some(false))
    );
    assert_eq!(f.discards.borrow().len(), 3);
    assert!(f.discards.borrow().iter().all(|(r, _)| *r == id));
    assert_eq!(f.staged.borrow()[&id], 0);
    assert_eq!(*f.head.borrow(), None);
    let g = json(&run_get(&f, &rd));
    assert_eq!(
        (g["state"].as_str(), g["discard_pending"].as_bool()),
        (Some("aborted"), Some(false))
    );
    let c = create_keyed(&f, &der, 0x0A);
    assert_eq!(c.status, 202, "{}", String::from_utf8_lossy(&c.body));
    assert_eq!(json(&c)["state"], "planned");
}

/// DENY (SEAM-14 INV-AUZ-62): a non-owner's and another tenant's abort of a staged restore are concealed (404) and run
/// no discard step; the rows, the record and the head are unchanged.
#[test]
fn s418_t43a_deny_non_owner_and_foreign_abort_runs_no_discard_step() {
    let op = key();
    let der = spki(&op);
    let f = Fake::new(repository(&op, TENANT));
    let (rd, id) = staged_restore(&f, &der, 3, 600);
    let before = f.records.borrow()[&id].clone();
    for who in ["stranger", "foreign"] {
        let mut r = request(
            dispatch::OPERATION_RESTORE_ABORT,
            format!(r#"{{"restore_id":"{rd}"}}"#),
            0xE2,
        );
        let p = r.principal.as_mut().unwrap();
        if who == "stranger" {
            p.principal_id = vec![0x5B; 16];
        } else {
            p.principal_id = vec![0x5C; 16];
            p.home_tenant_id = vec![0x12; 16];
        }
        let a = abort(
            &f,
            &RID,
            &r,
            clock(),
            &mut crate::exec::entropy::OsEntropy::new(),
            1,
        );
        assert_eq!(a.status, 404, "{who}");
        assert!(f.discards.borrow().is_empty(), "{who}");
        assert_eq!(f.records.borrow()[&id], before, "{who}");
        assert_eq!(f.staged.borrow()[&id], 600, "{who}");
        assert_eq!(*f.head.borrow(), Some(id), "{who}");
    }
}

/// A discard larger than one request's [`DISCARD_STEPS`] stays owed: the abort answers aborted with `discard_pending`
/// true and keeps the head; a create drains it first and, still owed, is 409 with nothing planned; the next create
/// finishes the drain and plans. A failed step leaves the rest owed and the answer still aborted.
#[test]
fn s418_t43a_create_drains_an_owed_discard_first() {
    let op = key();
    let der = spki(&op);
    let f = Fake::new(repository(&op, TENANT));
    let page = nv_stx_cp_019_tikv_metadata::restore_stage::DISCARD_PAGE;
    let steps = usize::try_from(DISCARD_STEPS).unwrap();
    let (rd, id) = staged_restore(&f, &der, 40, 40 * page);
    let a = run_abort(&f, &rd, 0xE1);
    assert_eq!(a.status, 200);
    assert_eq!(json(&a)["discard_pending"], true);
    assert_eq!(f.discards.borrow().len(), steps);
    assert_eq!(*f.head.borrow(), Some(id));
    let writes = f.writes.get();
    // the validate's three reads are not this create's
    f.reads.borrow_mut().clear();
    let c = create_keyed(&f, &der, 0x0A);
    assert_eq!(
        (c.status, code_of(&c).as_str()),
        (409, "BAK_RESTORE_STATE_CONFLICT")
    );
    assert_eq!(f.discards.borrow().len(), 2 * steps);
    assert_eq!(f.writes.get(), writes, "nothing planned");
    assert!(f.reads.borrow().is_empty(), "no repository object read");
    // the rest: 8 pages and one short step
    let c = create_keyed(&f, &der, 0x0B);
    assert_eq!(c.status, 202, "{}", String::from_utf8_lossy(&c.body));
    assert_eq!(json(&c)["state"], "planned");
    assert_eq!(f.discards.borrow().len(), 2 * steps + 9);
    assert_eq!(f.staged.borrow()[&id], 0);
    assert!(!f.records.borrow()[&id].discard_pending);

    // a failed step: the abort still answers aborted, the rows stay owed
    let f = Fake::new(repository(&op, TENANT));
    let (rd, id) = staged_restore(&f, &der, 1, 3);
    f.discard_fail.set(Some(md::MD_QUORUM_UNAVAILABLE));
    let a = run_abort(&f, &rd, 0xE1);
    assert_eq!(a.status, 200);
    assert_eq!(
        (
            json(&a)["state"].as_str(),
            json(&a)["discard_pending"].as_bool()
        ),
        (Some("aborted"), Some(true))
    );
    assert_eq!(f.staged.borrow()[&id], 3);
    assert_eq!(*f.head.borrow(), Some(id));
    let c = create_keyed(&f, &der, 0x0A);
    assert_eq!(c.status, 202, "{}", String::from_utf8_lossy(&c.body));
    assert_eq!(f.staged.borrow()[&id], 0);
}

/// (S4.18 T4-3d d2) The recovery session's starter: the `StageRestore` bodies it was handed; `session: false` stands for
/// no CP-005 session (nothing sent). A sent dispatch is still running until the test calls its `ended`.
struct StageStarter {
    session: bool,
    sent: Mutex<Vec<wire::StageRestoreRequest>>,
    ended: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl StageStarter {
    fn new(session: bool) -> Self {
        Self {
            session,
            sent: Mutex::default(),
            ended: Mutex::default(),
        }
    }
    fn sent(&self) -> Vec<(Vec<u8>, u64)> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|r| (r.restore_id.clone(), r.stage_generation))
            .collect()
    }
    /// The oldest running dispatch ends.
    fn end_one(&self) {
        let f = self.ended.lock().unwrap().remove(0);
        f();
    }
}

impl CheckpointStarter for StageStarter {
    fn opened(
        &self,
        _: BackupPolicyId,
        _: NamespaceScope,
        _: nv_stx_types::generation::NamespaceEpoch,
    ) {
        panic!("a restore start records no checkpoint ticket");
    }
    fn start(
        &self,
        _: Vec<u8>,
        _: nv_stx_extension_api::provider_channel::host::DispatchIds,
    ) -> bool {
        panic!("a restore start starts no checkpoint build");
    }
    fn start_restore_stage(
        &self,
        body: Vec<u8>,
        _: nv_stx_extension_api::provider_channel::host::DispatchIds,
        ended: Box<dyn FnOnce() + Send>,
    ) -> bool {
        if !self.session {
            return false;
        }
        self.sent
            .lock()
            .unwrap()
            .push(wire::StageRestoreRequest::decode(body.as_slice()).unwrap());
        self.ended.lock().unwrap().push(ended);
        true
    }
}

/// A validated restore over a fresh [`Fake`]: the fake, its restore ID text and its restore ID.
fn validated() -> (Fake, String, RestoreId) {
    let op = key();
    let f = Fake::new(repository(&op, TENANT));
    let rd = planned_restore(&f, &spki(&op));
    assert_eq!(run_validate(&f, &rd, 0x21).status, 200);
    let id = RestoreId::parse_text(&rd).unwrap();
    (f, rd, id)
}

/// S4.18 T4-3d d2 ALLOW: a start that leaves the restore `Staging(1)` records the kernel's lease of `(restore, 1)` for
/// the start's verified caller (its principal and state generation, the restore read path's requester) and hands one
/// `StageRestore` naming the restore and generation 1 to the session; the lease is live while it runs. A new start's
/// generation 2 dispatches again, for generation 2, whatever runs for 1.
#[test]
fn ct_bak_20_t43d2_start_records_the_lease_and_dispatches_once() {
    let (f, rd, id) = validated();
    let stages = Arc::new(OpenStages::default());
    let starter = StageStarter::new(true);
    let r = run_start_with(&f, &stages, Some(&starter), &rd, 0x51);
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(starter.sent(), vec![(id.as_bytes().to_vec(), 1)]);
    let g1 = NonZeroU64::new(1).unwrap();
    assert!(stages.live(&id, g1));
    let lease = stages.lease(&id).unwrap();
    assert_eq!((lease.generation, lease.scope), (g1, home()));
    let caller = keyed_request(dispatch::OPERATION_RESTORE_START, &rd, 0x51);
    assert_eq!(
        lease.requester.principal.principal.as_bytes().as_slice(),
        caller.principal.as_ref().unwrap().principal_id.as_slice()
    );
    assert_eq!(
        lease.requester.state_generation,
        caller.principal_state_generation
    );
    // generation 2 (a new key) dispatches for 2 while 1's dispatch still runs
    let r = run_start_with(&f, &stages, Some(&starter), &rd, 0x52);
    assert_eq!(json(&r)["stage_generation"], "2");
    assert_eq!(
        starter.sent(),
        vec![(id.as_bytes().to_vec(), 1), (id.as_bytes().to_vec(), 2)]
    );
    assert!(stages.live(&id, NonZeroU64::new(2).unwrap()));
    assert!(!stages.live(&id, g1), "generation 2's lease replaced 1's");
}

/// S4.18 T4-3d d2, ruling Q-9: DENY a replayed start (the same key) while the live lease of `(restore, 1)` holds sends
/// nothing again; ALLOW once that dispatch ended, the same replay dispatches generation 1 again (the restore is still
/// `Staging(1)`), and writes nothing.
#[test]
fn ct_bak_20_t43d2_a_replayed_start_dispatches_only_without_a_live_lease() {
    let (f, rd, id) = validated();
    let stages = Arc::new(OpenStages::default());
    let starter = StageStarter::new(true);
    assert_eq!(
        run_start_with(&f, &stages, Some(&starter), &rd, 0x51).status,
        202
    );
    let writes = f.writes.get();
    let again = run_start_with(&f, &stages, Some(&starter), &rd, 0x51);
    assert_eq!(again.status, 202);
    assert_eq!(json(&again)["stage_generation"], "1");
    assert_eq!(starter.sent().len(), 1, "a live lease: no second dispatch");
    starter.end_one();
    assert!(!stages.live(&id, NonZeroU64::new(1).unwrap()));
    let again = run_start_with(&f, &stages, Some(&starter), &rd, 0x51);
    assert_eq!(again.status, 202);
    assert_eq!(
        starter.sent(),
        vec![(id.as_bytes().to_vec(), 1), (id.as_bytes().to_vec(), 1)]
    );
    assert_eq!(f.writes.get(), writes, "a replay writes nothing");
}

/// S4.18 T4-3d d2: no CP-005 session (the starter sends nothing) or none wired: the start still answers 202, the
/// restore stays `Staging(1)`, the lease is recorded but not live, so the next replay dispatches.
#[test]
fn ct_bak_20_t43d2_no_session_logs_and_the_restore_stays_staging() {
    let (f, rd, id) = validated();
    let stages = Arc::new(OpenStages::default());
    let none = StageStarter::new(false);
    let r = run_start_with(&f, &stages, Some(&none), &rd, 0x51);
    assert_eq!(r.status, 202);
    assert!(none.sent().is_empty());
    let g = json(&run_get(&f, &rd));
    assert_eq!(
        (g["state"].as_str(), g["stage_generation"].as_str()),
        (Some("staging"), Some("1"))
    );
    assert!(stages.lease(&id).is_some());
    assert!(!stages.live(&id, NonZeroU64::new(1).unwrap()));
    // no starter wired at all: the same
    assert_eq!(run_start_with(&f, &stages, None, &rd, 0x51).status, 202);
    assert!(!stages.live(&id, NonZeroU64::new(1).unwrap()));
    // the session is back: the replay dispatches
    let back = StageStarter::new(true);
    assert_eq!(
        run_start_with(&f, &stages, Some(&back), &rd, 0x51).status,
        202
    );
    assert_eq!(back.sent(), vec![(id.as_bytes().to_vec(), 1)]);
}
