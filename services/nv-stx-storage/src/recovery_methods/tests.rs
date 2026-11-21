//! S4.18 T2-1c: the host methods over a scripted port whose acceptance runs the kernel's real `accept_checkpoint`
//! (A1..A13) and whose puts answer the real receipt under the attempt's MAC. One DENY and one ALLOW per method:
//! - Open: ALLOW adopts the kernel's ticket (an identical resend, the same answer and key); DENY a policy the kernel
//!   opened nothing for, a ticket of another namespace, a closed ticket, a stale fence: concealed or a conflict, and
//!   nothing held or written.
//! - ReadSnapshot: ALLOW pages to `done` with SnapshotPart frames; DENY an attempt not opened, another attempt's or a
//!   forged cursor.
//! - Put (0x0219): T2-1c-1's dispatch rules.
//! - Propose: ALLOW Accepted with a seal that verifies against the leaf, chain `[leaf, CA]`; an identical resend gets the
//!   same bytes and no second acceptance. DENY A8 (a receipt MAC not the attempt's: Rejected), A9 (stored bytes other
//!   than the commitment, a non-canonical body: nothing accepted), no signing key (refused before acceptance), a
//!   tampered commitment and a manifest-as-seal swap (neither verifies).
//! - Abandon: ALLOW closes the ticket; DENY another attempt (concealed, nothing written).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_backup::barrier::BarrierVector;
use nv_stx_backup::container::{
    Container, ContainerHeader, FLAG_SIGNED_TRAILER, SIG_ALG_ECDSA_P256_SHA256, SignedTrailer,
};
use nv_stx_backup::destination::DurabilityClass;
use nv_stx_backup::manifest::{self, MANIFEST_PREFIX};
use nv_stx_backup::proposal::{
    BackupEncryption, BackupState, CheckpointKind, ManifestReadback, PolicyView, Recount, SyncScope,
};
use nv_stx_backup::receipt::{ObjectReceipt, ReceiptScope, mac_input};
use nv_stx_backup::recovery_family::{
    FETCH_RECORDS, HOST_METHODS, READ_EVENTS, READ_KEYS_AT_BARRIER, RENEW,
};
use nv_stx_backup::verify::{
    ObjectRefused, RepositoryReport, RepositoryScope, TrailerCrypto, TrustAnchor, descriptor_body,
    seal_key, verify_repository_object, verify_seal,
};
use nv_stx_backup::wire::{PutRepositoryObjectRequest, SignManifestAnswer};
use nv_stx_cp_019_tikv_metadata::backup_accept::STALE;
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_accept::{RELEASE, proposal};
use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage};
use nv_stx_identity::keystore::{Pkcs8KeyStore, ServiceKeyStore as _};
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_metadata::authority::OutboxPosition;
use nv_stx_metadata::key::ScopeHeader;
use nv_stx_types::Id128;
use nv_stx_types::id::{CheckpointId, MvccLeaseId, RepositoryId};

use super::seal::{AttemptMac, BackupSealer};
use super::*;
use crate::exec::repository_write::{Stored, receipt};

pub(crate) const ATTEMPT: [u8; 16] = [0xBA; 16];
pub(crate) const CK: [u8; 16] = [0xC4; 16];
pub(crate) const POLICY: [u8; 16] = [0xB1; 16];
pub(crate) const REPO: [u8; 16] = [0xB2; 16];
const NODE: [u8; 16] = [0x0E; 16];
/// The scripted Destination's `dest_id`.
const DEST: [u8; 16] = [0xD5; 16];
/// (S4.18) The repository descriptor, which only the kernel writes, at activation.
pub(crate) const DESCRIPTOR: &str = "repository";
pub(crate) const MF: &str = "ckpt/0000000000000001-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4.mf";
pub(crate) const SNAP: &str = "snap/0000000000000001-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.sp";
pub(crate) const INV: &str = "inv/0000000000000001-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.iv";
/// The seal of seq 1, which only the kernel writes (S4.18 T2-1d M2).
pub(crate) const SEAL: &str = "ckpt/0000000000000001.seal";
/// The A-commit's start TSO the scripted CP-019 answers (above the ticket's barrier ts 7).
pub(crate) const COMMIT_TS: u64 = (1_794_182_400_000 << 18) | 5;

pub(crate) fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

pub(crate) fn policy() -> BackupPolicyId {
    BackupPolicyId::from_bytes(POLICY).unwrap()
}

pub(crate) fn attempt() -> BackupAttemptId {
    BackupAttemptId::from_bytes(ATTEMPT).unwrap()
}

pub(crate) fn ticket(s: NamespaceScope) -> CheckpointTicket {
    CheckpointTicket {
        attempt: attempt(),
        checkpoint_id: CheckpointId::from_bytes(CK).unwrap(),
        tenant: s.tenant,
        namespace: s.namespace,
        policy: policy(),
        policy_generation: 1,
        repository: RepositoryId::from_bytes(REPO).unwrap(),
        seq: 1,
        kind: CheckpointKind::Full,
        base_seq: 1,
        barrier: BarrierVector {
            barrier_ts: 7,
            partitions: 2,
            last_order: vec![3, 0],
        },
        prev: None,
        snapshot_lease: MvccLeaseId::from_bytes([0x1E; 16]).unwrap(),
        builder_fence: 0,
        encryption: BackupEncryption::None,
        expires_at_tso_ms: u64::MAX,
        profile_version: 0,
        provider_profile_generation: 0,
    }
}

/// Open tickets by (namespace, policy).
type Tickets = HashMap<([u8; 16], [u8; 16]), CheckpointTicket>;

/// The scripted port: tickets by (namespace, policy), stored objects by key, snapshot rows, and every write.
///
/// (S4.18 T6-1, CT-BAK-06) Knobs a fault test turns mid-attempt: a ticket set or closed, a snapshot lease fenced (its
/// snapshot reads `ERR_SNAPSHOT_EXPIRED` and the acceptance sees the lease gone), the policy's builder fence bumped and
/// the policy paused (both as CP-019's `BackupState` and `PolicyView` would answer them to the kernel's acceptance).
#[derive(Default)]
pub(crate) struct Fake {
    tickets: Mutex<Tickets>,
    /// Fenced snapshot leases.
    fenced_leases: Mutex<HashSet<[u8; 16]>>,
    /// The policy's builder fence as `BackupState` answers it.
    fence: AtomicU64,
    /// The policy paused (`PolicyView.active` false).
    paused: AtomicBool,
    pub(crate) stored: Mutex<HashMap<String, Vec<u8>>>,
    pub(crate) rows: Vec<(Vec<u8>, Vec<u8>)>,
    accepted: Mutex<Option<[u8; 32]>>,
    writes: Mutex<Vec<String>>,
    /// A key whose put fails (`ERR_NOT_AVAILABLE`), nothing stored.
    fail_key: Mutex<Option<String>>,
    /// (S4.18 T2-1e) The live records the snapshot names (by the stored keys of `rows`).
    pub(crate) page_records: Vec<nv_stx_cp_019_tikv_metadata::backup_snapshot::SnapshotRecord>,
    /// (T2-1e) CP-019's rows at `T`, by stored key (placements included).
    pub(crate) at_t:
        HashMap<Vec<u8>, nv_stx_metadata::records::record_directory::RecordDirectoryEntry>,
    /// (T2-1e) The pools' records, by ID: header and payload.
    pub(crate) records: HashMap<[u8; 16], (nv_stx_format::record::RecordHeaderV1, Vec<u8>)>,
    /// (T2-1e) The development switch is off.
    pub(crate) no_development: bool,
    /// (T2-1e) The lease is fenced: every read at `T` is `ERR_SNAPSHOT_EXPIRED`.
    pub(crate) fenced: Mutex<bool>,
    /// (T2-1e) Record reads that reached the pools.
    pub(crate) reads: Mutex<usize>,
    /// (T2-1e) CP-019's A13 recount at `T`: records and stored bytes.
    pub(crate) recount: (u64, u64),
}

impl Fake {
    pub(crate) fn with_ticket(s: NamespaceScope) -> Self {
        let f = Self::default();
        f.set_ticket(ticket(s));
        f
    }
    pub(crate) fn writes(&self) -> Vec<String> {
        self.writes.lock().unwrap().clone()
    }
    /// `t` becomes the open ticket of its namespace and policy.
    pub(crate) fn set_ticket(&self, t: CheckpointTicket) {
        self.tickets
            .lock()
            .unwrap()
            .insert((*t.namespace.as_bytes(), *t.policy.as_bytes()), t);
    }
    /// Namespace `s`'s ticket of [`POLICY`] is closed.
    pub(crate) fn close_ticket(&self, s: NamespaceScope) {
        self.tickets
            .lock()
            .unwrap()
            .remove(&(*s.namespace.as_bytes(), POLICY));
    }
    /// The snapshot lease `lease` is fenced (CP-019 found it expired).
    pub(crate) fn fence_lease(&self, lease: MvccLeaseId) {
        self.fenced_leases.lock().unwrap().insert(*lease.as_bytes());
    }
    /// The policy's builder fence becomes `fence`.
    pub(crate) fn set_fence(&self, fence: u64) {
        self.fence.store(fence, Ordering::SeqCst);
    }
    /// The policy is paused (`true`) or active.
    pub(crate) fn pause(&self, paused: bool) {
        self.paused.store(paused, Ordering::SeqCst);
    }
    /// The digest the scripted A-commit accepted, if any.
    pub(crate) fn accepted(&self) -> Option<[u8; 32]> {
        *self.accepted.lock().unwrap()
    }
    fn is_fenced(&self, lease: &MvccLeaseId) -> bool {
        self.fenced_leases
            .lock()
            .unwrap()
            .contains(lease.as_bytes())
    }
}

impl RepositoryPut for Fake {
    fn inline_max(&self) -> u64 {
        1 << 20
    }
    fn put_stored(
        &self,
        binding: &AttemptBinding,
        input: &PutInput,
    ) -> Result<(Receipt, bool), ErrorCode> {
        if self.fail_key.lock().unwrap().as_deref() == Some(input.key.as_str()) {
            return Err(err::ERR_NOT_AVAILABLE);
        }
        let mut s = self.stored.lock().unwrap();
        let replayed = match s.get(&input.key) {
            Some(b) if *b == input.bytes => true,
            Some(_) => return Err(nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY),
            None => false,
        };
        if !replayed {
            s.insert(input.key.clone(), input.bytes.clone());
            self.writes
                .lock()
                .unwrap()
                .push(format!("put {}", input.key));
        }
        let stored = Stored {
            generation: vec![0x61; 16],
            etag: b"\"e\"".to_vec(),
            replayed,
        };
        Ok((
            receipt(
                binding,
                RepositoryId::from_bytes(REPO).unwrap(),
                input,
                &stored,
            ),
            replayed,
        ))
    }
}

impl CheckpointPort for Fake {
    fn cluster(&self) -> Option<ClusterId> {
        ClusterId::from_bytes([0xC1; 16]).ok()
    }
    fn open_ticket(
        &self,
        scope: &NamespaceScope,
        policy: BackupPolicyId,
    ) -> Result<Option<CheckpointTicket>, ErrorCode> {
        Ok(self
            .tickets
            .lock()
            .unwrap()
            .get(&(*scope.namespace.as_bytes(), *policy.as_bytes()))
            .cloned())
    }
    fn snapshot_page(
        &self,
        b: &AttemptBinding,
        after: Option<&[u8]>,
        limit: u32,
        _max_bytes: usize,
    ) -> Result<SnapshotRows, ErrorCode> {
        // (T6-1) CP-019's snapshot read of a fenced lease
        if b.view
            .as_ref()
            .is_some_and(|t| self.is_fenced(&t.snapshot_lease))
        {
            return Err(err::ERR_SNAPSHOT_EXPIRED);
        }
        let rest: Vec<_> = self
            .rows
            .iter()
            .filter(|(k, _)| after.is_none_or(|a| k.as_slice() > a))
            .cloned()
            .collect();
        let n = usize::try_from(limit).unwrap();
        let page: Vec<_> = rest.iter().take(n).cloned().collect();
        let next = (rest.len() > n).then(|| page.last().unwrap().0.clone());
        let records = self
            .page_records
            .iter()
            .filter(|r| page.iter().any(|(k, _)| *k == r.key))
            .cloned()
            .collect();
        Ok(SnapshotRows {
            rows: page,
            next,
            records,
        })
    }
    fn read_stored(&self, _b: &AttemptBinding, key: &str) -> Result<Option<Vec<u8>>, ErrorCode> {
        Ok(self.stored.lock().unwrap().get(key).cloned())
    }
    fn destination(
        &self,
        _b: &AttemptBinding,
    ) -> Result<nv_stx_metadata::records::destination::Destination, ErrorCode> {
        Ok(nv_stx_metadata::records::destination::Destination {
            dest_id: DEST.to_vec(),
            backup_profile: b"loopback profile".to_vec(),
            ..Default::default()
        })
    }
    fn accept(
        &self,
        b: &AttemptBinding,
        _p: &CheckpointProposal,
        k: &KernelAcceptance<'_>,
    ) -> Result<CheckpointAccept, ErrorCode> {
        let audit = OutboxPosition {
            partition: 0,
            commit_order: 1,
        };
        if let Some(d) = *self.accepted.lock().unwrap() {
            return Ok(if Some(d) == k.readback_commitment() {
                // CP-019 answers the stored Checkpoint's ts
                CheckpointAccept::Replayed {
                    manifest_digest: d,
                    accepted_commit_ts: COMMIT_TS,
                }
            } else {
                CheckpointAccept::Refused(STALE)
            });
        }
        let s = b.ticket.scope;
        let open = self
            .tickets
            .lock()
            .unwrap()
            .get(&(*s.namespace.as_bytes(), POLICY))
            .cloned();
        // (T6-1) the lease CP-019 checks is the open ticket's, else the binding's
        let lease = open
            .as_ref()
            .or(b.view.as_deref())
            .map(|t| t.snapshot_lease);
        let lease_active = !lease.is_some_and(|l| self.is_fenced(&l));
        let md = MdReads {
            state: BackupState {
                builder_fence: self.fence.load(Ordering::SeqCst),
                accepted: None,
                open,
            },
            policy: PolicyView {
                policy: policy(),
                generation: 1,
                repository: RepositoryId::from_bytes(REPO).unwrap(),
                repository_namespace: s.namespace,
                active: !self.paused.load(Ordering::SeqCst),
                sync_scope: SyncScope::None,
                encryption: BackupEncryption::None,
                durability: DurabilityClass::DestinationCommitted,
            },
            profile_version: 0,
            provider_profile_generation: 0,
            lease_active,
            recount: Recount {
                records: self.recount.0,
                stored_bytes: self.recount.1,
            },
            needed_keys: Vec::new(),
            key_refs: Vec::new(),
        };
        Ok(match k.accept(&md) {
            Ok(d) => {
                *self.accepted.lock().unwrap() = Some(d);
                self.writes.lock().unwrap().push("accept".into());
                CheckpointAccept::Accepted {
                    manifest_digest: d,
                    audit,
                    accepted_commit_ts: COMMIT_TS,
                }
            }
            Err(refusal) if ends_attempt(refusal.code) => {
                self.writes.lock().unwrap().push("reject".into());
                CheckpointAccept::Rejected { refusal, audit }
            }
            Err(refusal) => CheckpointAccept::Refused(refusal),
        })
    }
    fn abandon(&self, _b: &AttemptBinding, code: &str) -> Result<TicketClose, ErrorCode> {
        self.writes.lock().unwrap().push(format!("abandon {code}"));
        Ok(TicketClose::Abandoned {
            audit: OutboxPosition {
                partition: 0,
                commit_order: 2,
            },
        })
    }
    fn development(&self) -> bool {
        !self.no_development
    }
    fn record_at(
        &self,
        _b: &AttemptBinding,
        key: &[u8],
    ) -> Result<Option<nv_stx_metadata::records::record_directory::RecordDirectoryEntry>, ErrorCode>
    {
        if *self.fenced.lock().unwrap() {
            return Err(err::ERR_SNAPSHOT_EXPIRED);
        }
        Ok(self.at_t.get(key).cloned())
    }
    fn read_record(
        &self,
        _b: &AttemptBinding,
        e: &nv_stx_metadata::records::record_directory::RecordDirectoryEntry,
    ) -> Result<(nv_stx_format::record::RecordHeaderV1, Vec<u8>), ErrorCode> {
        *self.reads.lock().unwrap() += 1;
        let rid: [u8; 16] = e.record_id.as_slice().try_into().unwrap();
        self.records
            .get(&rid)
            .cloned()
            .ok_or(err::ERR_NOT_AVAILABLE)
    }
}

/// The storage leaf (DER), its issuing CA (DER) and a sealer over its key.
pub(crate) fn leaf() -> (Vec<u8>, Vec<u8>, BackupSealer, Arc<Pkcs8KeyStore>) {
    let now = 1_793_980_000;
    let ca = BedCa::new("svc-ca", now - 3600, now + 86_400).unwrap();
    let l = ca
        .issue_leaf("storage", LeafUsage::Both, now - 60, now + 86_400)
        .unwrap();
    let store = Arc::new(Pkcs8KeyStore::new("k", l.key_pkcs8_der).unwrap());
    let spki = leaf_spki_sha256(&l.cert_der).unwrap();
    let chain = vec![l.cert_der.clone(), ca.cert_der().to_vec()];
    let sealer = BackupSealer::new(store.clone(), "k", &chain, NODE, spki).unwrap();
    (l.cert_der, ca.cert_der().to_vec(), sealer, store)
}

pub(crate) fn methods(f: Fake, sealer: Option<BackupSealer>) -> StorageRecoveryMethods<Fake> {
    let attempts = Arc::new(OpenAttempts::default());
    attempts.kernel_opened(policy(), ns(2), NamespaceEpoch::new(1).unwrap());
    StorageRecoveryMethods::new(attempts, f, RELEASE, sealer.map(Arc::new))
}

pub(crate) fn open_body(fence: u64) -> Vec<u8> {
    OpenCheckpointRequest {
        policy: POLICY.to_vec(),
        policy_generation: 1,
        builder_fence: fence,
    }
    .encode_to_vec()
}

pub(crate) fn put_body(key: &str, bytes: &[u8]) -> Vec<u8> {
    PutRepositoryObjectRequest {
        attempt: ATTEMPT.to_vec(),
        key: key.into(),
        bytes: bytes.to_vec(),
        sha256: sha256(bytes).to_vec(),
    }
    .encode_to_vec()
}

pub(crate) fn put<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    key: &str,
    bytes: &[u8],
) -> ObjectReceipt {
    let r = Receipt::decode(
        &*m.handle(PUT_REPOSITORY_OBJECT, &put_body(key, bytes))
            .unwrap(),
    )
    .unwrap();
    ObjectReceipt::try_from(&r).unwrap()
}

/// The stored manifest object of `body` (an `NXBK` kind 2 with a trailer of its shape).
fn manifest_object(t: &CheckpointTicket, body: Vec<u8>) -> Vec<u8> {
    container::encode(
        &Container {
            header: ContainerHeader {
                kind: ObjectKind::Manifest,
                flags: FLAG_SIGNED_TRAILER,
                tenant: t.tenant,
                namespace: t.namespace,
                subject: Id128::from_bytes(REPO).unwrap(),
                checkpoint_seq: t.seq,
                encryption_code: container::ENCRYPTION_NONE,
                required_caps: Vec::new(),
                ext: Vec::new(),
            },
            body,
            trailer: Some(SignedTrailer {
                alg: SIG_ALG_ECDSA_P256_SHA256,
                signer_spki_sha256: [0x5B; 32],
                signature: vec![0x30; 70],
            }),
        },
        &sha256,
    )
    .unwrap()
}

/// Open, the snapshot and inventory parts and the manifest (`edit` changes the stored body), then the proposal of
/// what CP-005 wrote, its readback MAC'd under the attempt's key.
fn build(m: &StorageRecoveryMethods<Fake>, edit: impl FnOnce(&mut Vec<u8>)) -> CheckpointProposal {
    build_in(m, ns(2), edit)
}

/// [`build`] for the ticket of namespace `s` over any port.
pub(crate) fn build_in<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    s: NamespaceScope,
    edit: impl FnOnce(&mut Vec<u8>),
) -> CheckpointProposal {
    build_with(m, s, |_| {}, edit)
}

/// [`build_in`] with `adjust` applied to the proposal (S4.18 T2-1e: its inventory and data) before its manifest is
/// built and stored.
pub(crate) fn build_with<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    s: NamespaceScope,
    adjust: impl FnOnce(&mut CheckpointProposal),
    edit: impl FnOnce(&mut Vec<u8>),
) -> CheckpointProposal {
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    let t = ticket(s);
    let mut p = proposal(&t, 0, Vec::new());
    // (S4.18 T2-1e) nothing served: the inventory and data are the empty ones A13 holds them to
    let empty = sha256(b"NXBK-empty");
    p.inventory.merkle_root = empty;
    p.data = nv_stx_backup::proposal::ReceiptCommitment {
        merkle_root: empty,
        objects: 0,
        bytes: 0,
    };
    adjust(&mut p);
    p.snapshot_parts = vec![put(m, SNAP, b"snapshot frames")];
    p.inventory.parts = vec![put(m, INV, b"inventory entries")];
    let mut body = manifest::body(&t, &p, 0x5EED).encode_to_vec();
    edit(&mut body);
    p.manifest = put(m, MF, &manifest_object(&t, body));
    let mac = m.attempts.get(&attempt()).unwrap().mac;
    let scope = ReceiptScope {
        namespace: p.namespace,
        repository: p.repository,
        attempt: p.attempt,
        seq: p.seq,
    };
    let rb_mac = mac.mac(&mac_input(
        &scope,
        MF,
        p.manifest.size,
        &p.manifest.sha256,
        None,
    ));
    p.manifest_readback = ManifestReadback {
        key: MF.into(),
        sha256: p.manifest.sha256,
        size: p.manifest.size,
        dest_version_id: None,
        read_after_receipt_index: 1,
        binding_mac: rb_mac,
    };
    p
}

pub(crate) fn propose<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    p: &CheckpointProposal,
) -> Result<Vec<u8>, ErrorCode> {
    m.handle(PROPOSE_CHECKPOINT, &Proposal::from(p).encode_to_vec())
}

pub(crate) fn verifies(leaf: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let spki = leaf_spki(leaf).unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[spki.len() - 65..])
        .verify(input, sig)
        .is_ok()
}

/// The verifier's crypto (CP-005's and nv-stxctl's is the same aws-lc-rs).
pub(crate) struct Crypto;

impl TrailerCrypto for Crypto {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        sha256(b)
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
    }
}

/// (S4.18 T2-1d-3a) The stored seal of seq 1 as the verify reads it: an `NXBK` kind-8 container whose trailer verifies
/// under `leaf` as the trust anchor; its body (the answered acceptance bytes) and the checkpoint it names.
pub(crate) fn sealed_body(leaf: &[u8], stored: &[u8]) -> (Vec<u8>, Option<CheckpointId>) {
    let c = container::decode(stored, &sha256).unwrap();
    assert_eq!(c.header.kind, ObjectKind::Seal);
    let anchor = TrustAnchor::from_spki_der(&leaf_spki(leaf).unwrap()).unwrap();
    let mut r = RepositoryReport::default();
    let ck = verify_seal(&mut r, &seal_key(1), stored, &anchor, &Crypto);
    (c.body, ck.map(|s| s.checkpoint))
}

/// (S4.18) `stored` verifies as `b`'s repository descriptor with `leaf` as the operator's trust anchor (the verify job's
/// own reader): signed, counted as the descriptor, `NXBK` kind 1 at checkpoint_seq 0, its body naming the leaf as the
/// writer. DENY: read as another namespace's or another repository's repository, it is `ForeignScope`.
pub(crate) fn verified_descriptor(leaf: &[u8], stored: &[u8], b: &AttemptBinding) {
    let anchor = TrustAnchor::from_spki_der(&leaf_spki(leaf).unwrap()).unwrap();
    let repository = Id128::from_bytes(*b.view.as_ref().unwrap().repository.as_bytes()).unwrap();
    let scope = RepositoryScope {
        tenant: b.ticket.scope.tenant,
        namespace: b.ticket.scope.namespace,
        repository,
    };
    let mut r = RepositoryReport::default();
    verify_repository_object(&mut r, DESCRIPTOR, stored, &scope, &anchor, &Crypto);
    assert!(r.descriptor_present && r.refused.is_empty(), "{r:?}");
    assert_eq!((r.objects, r.verified, r.signed), (1, 1, 1));
    let c = container::decode(stored, &sha256).unwrap();
    assert_eq!(
        (c.header.kind, c.header.checkpoint_seq),
        (ObjectKind::Repository, 0)
    );
    let d = descriptor_body(&c.header, &c.body).unwrap();
    assert_eq!(
        d.writer_spki_sha256,
        leaf_spki_sha256(leaf).unwrap().to_vec()
    );
    let mut ns = *scope.namespace.as_bytes();
    ns[0] ^= 0xFF;
    let mut repo = *repository.as_bytes();
    repo[0] ^= 0xFF;
    for foreign in [
        RepositoryScope {
            namespace: NamespaceId::from_bytes(ns).unwrap(),
            ..scope
        },
        RepositoryScope {
            repository: Id128::from_bytes(repo).unwrap(),
            ..scope
        },
    ] {
        let mut r = RepositoryReport::default();
        verify_repository_object(&mut r, DESCRIPTOR, stored, &foreign, &anchor, &Crypto);
        assert_eq!(
            r.refused,
            vec![(DESCRIPTOR.to_owned(), ObjectRefused::ForeignScope)]
        );
        assert!(!r.descriptor_present);
    }
}

// ---- OpenCheckpoint ------------------------------------------------------------------------------------------------

#[test]
fn open_adopts_the_kernels_ticket_and_a_resend_answers_the_same_under_the_same_key() {
    let m = methods(Fake::with_ticket(ns(2)), None);
    let a = m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    // (T2-1e-1b) the kernel's ticket, with the object bound the host's puts take: min(960 KiB, B4 = 1 MiB here)
    assert_eq!(
        Ticket::decode(&*a).unwrap(),
        Ticket {
            object_max: 960 * 1024,
            ..Ticket::from(&ticket(ns(2)))
        }
    );
    let b = m.attempts.get(&attempt()).unwrap();
    assert_eq!((b.seq, b.ticket.scope), (1, ns(2)));
    assert_eq!(b.view.as_deref(), Some(&ticket(ns(2))));
    assert_eq!(m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap(), a);
    assert!(Arc::ptr_eq(
        &m.attempts.get(&attempt()).unwrap().mac,
        &b.mac
    ));
    assert!(m.writer.writes().is_empty(), "an adopt writes nothing");
}

#[test]
fn open_refuses_an_unopened_policy_another_namespaces_or_a_closed_ticket_and_a_stale_fence() {
    // the kernel opened nothing for the policy
    let f = Fake::with_ticket(ns(2));
    let m = StorageRecoveryMethods::new(Arc::new(OpenAttempts::default()), f, RELEASE, None);
    assert_eq!(
        m.handle(OPEN_CHECKPOINT, &open_body(0)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    // the policy's ticket lives in another namespace than the one the kernel opened it in
    let m = methods(Fake::with_ticket(ns(3)), None);
    assert_eq!(
        m.handle(OPEN_CHECKPOINT, &open_body(0)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    // closed: no open ticket
    let m = methods(Fake::default(), None);
    assert_eq!(
        m.handle(OPEN_CHECKPOINT, &open_body(0)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    // a builder fence or policy generation other than the ticket's
    let m = methods(Fake::with_ticket(ns(2)), None);
    assert_eq!(
        m.handle(OPEN_CHECKPOINT, &open_body(1)),
        Err(err::ERR_REVISION_CONFLICT)
    );
    assert!(m.attempts.get(&attempt()).is_none());
    assert!(m.writer.writes().is_empty());
}

// ---- ReadSnapshot --------------------------------------------------------------------------------------------------

fn snapshot_rows(s: NamespaceScope) -> Vec<(Vec<u8>, Vec<u8>)> {
    let h = ScopeHeader::namespace(s.tenant.as_bytes(), s.namespace.as_bytes()).unwrap();
    (0u8..3)
        .map(|i| {
            let mut k = h.family(0xB0);
            k.extend_from_slice(&[0x01, i]);
            (k, vec![0xA0 + i; 5])
        })
        .collect()
}

fn read_body(attempt: [u8; 16], cursor: Vec<u8>, limit: u32) -> Vec<u8> {
    ReadSnapshotRequest {
        attempt: attempt.to_vec(),
        cursor,
        limit,
    }
    .encode_to_vec()
}

#[test]
fn read_snapshot_pages_to_done_with_snapshot_part_frames() {
    let mut f = Fake::with_ticket(ns(2));
    f.rows = snapshot_rows(ns(2));
    let m = methods(f, None);
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    let p1 = SnapshotPage::decode(
        &*m.handle(READ_SNAPSHOT, &read_body(ATTEMPT, Vec::new(), 2))
            .unwrap(),
    )
    .unwrap();
    assert!(!p1.done);
    let rows = nv_stx_backup::snapshot::rows(&p1.frames).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0].0, rows[0].1, rows[0].2),
        (0xB0, &[0x01, 0][..], &[0xA0; 5][..])
    );
    let p2 = SnapshotPage::decode(
        &*m.handle(READ_SNAPSHOT, &read_body(ATTEMPT, p1.next_cursor, 2))
            .unwrap(),
    )
    .unwrap();
    assert!(p2.done && p2.next_cursor.is_empty());
    assert_eq!(
        nv_stx_backup::snapshot::rows(&p2.frames).unwrap()[0].1,
        &[0x01, 2][..]
    );
}

#[test]
fn read_snapshot_refuses_an_unopened_attempt_and_another_attempts_or_a_forged_cursor() {
    let mut f = Fake::with_ticket(ns(2));
    f.rows = snapshot_rows(ns(2));
    let m = methods(f, None);
    assert_eq!(
        m.handle(READ_SNAPSHOT, &read_body(ATTEMPT, Vec::new(), 2)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    // a cursor another attempt's key tagged
    let other = AttemptMac::fresh().unwrap();
    let foreign = seal::cursor(&other, &snapshot_rows(ns(2))[1].0);
    assert_eq!(
        m.handle(READ_SNAPSHOT, &read_body(ATTEMPT, foreign, 2)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    // the attempt's own cursor with its key edited
    let p1 = SnapshotPage::decode(
        &*m.handle(READ_SNAPSHOT, &read_body(ATTEMPT, Vec::new(), 1))
            .unwrap(),
    )
    .unwrap();
    let mut forged = p1.next_cursor.clone();
    forged[0] ^= 1;
    assert_eq!(
        m.handle(READ_SNAPSHOT, &read_body(ATTEMPT, forged, 2)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(
        m.handle(READ_SNAPSHOT, &read_body([0xBB; 16], Vec::new(), 2)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
}

// ---- PutRepositoryObject (T2-1c-1) ---------------------------------------------------------------------------------

#[test]
fn put_reaches_the_writer_only_for_the_open_attempts_own_prefix() {
    let m = methods(Fake::with_ticket(ns(2)), None);
    assert_eq!(
        m.handle(PUT_REPOSITORY_OBJECT, &put_body(SNAP, b"part")),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    for key in [
        "snap/0000000000000002-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4/00000000.sp",
        "ckpt/0000000000000003-c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4.mf",
        // S4.18 T2-1d M1 DENY: another attempt's CheckpointId at this attempt's own sequence
        "snap/0000000000000001-c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5/00000000.sp",
        "ckpt/0000000000000001-c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5.mf",
    ] {
        assert_eq!(
            m.handle(PUT_REPOSITORY_OBJECT, &put_body(key, b"part")),
            Err(err::ERR_CONCEALED_NOT_FOUND),
            "{key}"
        );
    }
    // M2 DENY: the provider never puts a seal, not even its own attempt's sequence's
    assert_eq!(
        m.handle(PUT_REPOSITORY_OBJECT, &put_body(SEAL, b"seal")),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    assert_eq!(
        m.handle(
            PUT_REPOSITORY_OBJECT,
            &put_body(SNAP, &vec![0u8; 960 * 1024 + 1])
        ),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    assert!(m.writer.writes().is_empty());
    let r = put(&m, SNAP, b"part");
    assert_eq!((r.key.as_str(), r.size), (SNAP, 4));
    assert_eq!(put(&m, SNAP, b"part"), r, "an identical retry replays");
    assert_eq!(m.writer.writes(), vec![format!("put {SNAP}")]);
}

// ---- SignManifest (0x021A) -----------------------------------------------------------------------------------------

/// A manifest body naming the ticket of `ns(2)` (sequence 1, checkpoint `CK`, repository `REPO`).
fn mf_body() -> nv_stx_backup::wire::Manifest {
    let t = ticket(ns(2));
    manifest::body(&t, &proposal(&t, 0, Vec::new()), 0)
}

fn sign_body(attempt: [u8; 16], body: &[u8]) -> Vec<u8> {
    SignManifestRequest {
        attempt: attempt.to_vec(),
        manifest_body: body.to_vec(),
    }
    .encode_to_vec()
}

/// The commitment storage signs for `m` (the manifest digest an acceptance carries).
fn commitment_of(m: &nv_stx_backup::wire::Manifest) -> [u8; 32] {
    manifest::commitment(&manifest::strip(m), &sha256)
}

/// nv-stx6's SEAM-16 conditions 7a-7d. ALLOW: the held attempt's manifest is signed by the storage leaf over
/// `"nv-stx backup-manifest v1"` ‖ its commitment, with the chain `[leaf, CA]`; (7a) an identical retry answers the
/// byte-identical trailer. DENY: (7b) a second, different manifest for the attempt is `BAK_PROPOSAL_STALE`
/// (`ERR_REVISION_CONFLICT`); (7c) the signature verifies only under the domain tag (the bare commitment and the seal
/// tag fail); (7d) a non-canonical body is refused and records nothing.
#[test]
fn sign_manifest_signs_the_held_attempts_manifest_once_under_the_domain_tag() {
    let (leaf, ca, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    let body = mf_body().encode_to_vec();
    // (7d) DENY first: a field the decode drops, then a repeated field out of order; nothing is recorded by them
    let mut trailing = body.clone();
    trailing.extend_from_slice(&[0xF8, 0x07, 0x01]);
    assert_eq!(
        m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &trailing)),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    let mut reordered = mf_body();
    reordered.seq = 0;
    let reordered = [reordered.encode_to_vec(), vec![0x18, 0x01]].concat();
    assert_eq!(
        m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &reordered)),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    // ALLOW
    let out = m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &body)).unwrap();
    let a = SignManifestAnswer::decode(&*out).unwrap();
    assert_eq!(a.alg, u32::from(SIG_ALG_ECDSA_P256_SHA256));
    assert_eq!(
        a.signer_spki_sha256,
        leaf_spki_sha256(&leaf).unwrap().to_vec()
    );
    assert_eq!(a.chain, vec![leaf.clone(), ca]);
    let digest = commitment_of(&mf_body());
    assert!(verifies(
        &leaf,
        &manifest::manifest_signing_input(&digest),
        &a.signature
    ));
    // (7c) only under the domain tag
    assert!(!verifies(&leaf, &digest, &a.signature));
    assert!(!verifies(
        &leaf,
        &[b"nv-stx backup-seal v1".as_slice(), digest.as_slice()].concat(),
        &a.signature
    ));
    // (7a) an identical retry: the byte-identical answer, no second signature (ECDSA would differ)
    assert_eq!(
        m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &body)).unwrap(),
        out
    );
    // (7b) another manifest for the same attempt (another advisory created_tso, even) is stale
    let mut other = mf_body();
    other.created_tso = 9;
    assert_eq!(
        m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &other.encode_to_vec())),
        Err(err::ERR_REVISION_CONFLICT)
    );
    assert_eq!(
        m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &body)).unwrap(),
        out,
        "the recorded answer stays"
    );
    assert!(m.writer.writes().is_empty(), "signing writes nothing");
}

/// DENY (the brief's allow/deny pair): an attempt not held, another attempt's manifest, a manifest naming another
/// sequence, CheckpointId, tenant, namespace or repository than the held ticket, an oversized body and a storage
/// without its leaf key are each refused, and none signs; PRESERVE: the held attempt's own manifest then signs.
#[test]
fn sign_manifest_refuses_anything_but_the_held_attempts_own_manifest() {
    let (leaf, _, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let body = mf_body().encode_to_vec();
    // not held yet (no OpenCheckpoint): concealed
    assert_eq!(
        m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &body)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    // another attempt: concealed
    assert_eq!(
        m.handle(SIGN_MANIFEST, &sign_body([0xBB; 16], &body)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    // a manifest naming another ticket than the held one: concealed
    let edits: [fn(&mut nv_stx_backup::wire::Manifest); 5] = [
        |b| b.seq = 2,
        |b| b.checkpoint_id = vec![0xC5; 16],
        |b| b.tenant = vec![9; 16],
        |b| b.namespace = vec![3; 16],
        |b| b.repository = vec![0xB3; 16],
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut b = mf_body();
        edit(&mut b);
        assert_eq!(
            m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &b.encode_to_vec())),
            Err(err::ERR_CONCEALED_NOT_FOUND),
            "edit {i}"
        );
    }
    // over the object bound (min(960 KiB, B4)): refused before any decode
    assert_eq!(
        m.handle(
            SIGN_MANIFEST,
            &sign_body(ATTEMPT, &vec![0u8; 960 * 1024 + 1])
        ),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    // nothing was recorded by a refusal: the held attempt's own manifest signs
    let a =
        SignManifestAnswer::decode(&*m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &body)).unwrap())
            .unwrap();
    assert!(verifies(
        &leaf,
        &manifest::manifest_signing_input(&commitment_of(&mf_body())),
        &a.signature
    ));
    // no key: refused, never unsigned
    let m = methods(Fake::with_ticket(ns(2)), None);
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    assert_eq!(
        m.handle(SIGN_MANIFEST, &sign_body(ATTEMPT, &body)),
        Err(err::ERR_FEATURE_NOT_INSTALLED)
    );
}

// ---- ProposeCheckpoint ---------------------------------------------------------------------------------------------

#[test]
fn propose_accepts_and_seals_with_the_storage_leaf_and_a_resend_replays_the_same_bytes() {
    let (leaf, ca, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let p = build(&m, |_| {});
    let held = m.attempts.get(&attempt()).unwrap();
    let out = propose(&m, &p).unwrap();
    let a = Acceptance::decode(&*out).unwrap();
    assert_eq!(a.checkpoint_id, CK.to_vec());
    assert_eq!((a.seq, a.barrier_ts), (1, 7));
    // SEAM-24 INV-BAK-04: the seal signs the ts CP-019's A-commit answered (its start TSO), never 0
    assert_eq!(a.accepted_commit_ts, COMMIT_TS);
    let read = manifest_read(&m.writer.stored.lock().unwrap()[MF]).unwrap();
    assert_eq!(
        a.manifest_digest,
        manifest::commitment(&manifest::strip(&read.body), &sha256).to_vec()
    );
    assert_eq!(a.signer_node, NODE.to_vec());
    assert_eq!(
        a.signer_role,
        u32::from(nv_stx_types::topology::ServiceRole::Storage.code())
    );
    assert_eq!(
        a.signer_spki_sha256,
        leaf_spki_sha256(&leaf).unwrap().to_vec()
    );
    assert_eq!(a.chain, vec![leaf.clone(), ca]);
    assert!(verifies(
        &leaf,
        &manifest::seal_signing_input(&a),
        &a.signature
    ));
    assert!(
        m.attempts.get(&attempt()).is_none(),
        "accepted: the attempt ends"
    );
    // S4.18 T2-1d M2 ALLOW: the kernel stored the seal before answering; it names this attempt's checkpoint and
    // sequence. (T2-1d-3a) It is an NXBK kind-8 container whose body is the answered acceptance and whose trailer
    // verifies under the leaf (verify_seal, the verify job's own reader)
    let stored = m.writer.stored.lock().unwrap()[SEAL].clone();
    let (body, ck) = sealed_body(&leaf, &stored);
    assert_eq!(body, out);
    assert_eq!(ck, Some(CheckpointId::from_bytes(CK).unwrap()));
    // PRESERVE of the oracle: another key as the anchor refuses the same seal
    let (other, ..) = self::leaf();
    assert_eq!(sealed_body(&other, &stored).1, None);
    let sealed = Acceptance::decode(&*body).unwrap();
    assert_eq!((sealed.checkpoint_id.as_slice(), sealed.seq), (&CK[..], 1));
    assert_eq!(
        m.writer.writes().last().map(String::as_str),
        Some(format!("put {SEAL}").as_str())
    );
    // SEAM-24 INV-BAK-04: the identical resend after a lost answer gets the same bytes, and nothing is accepted twice
    assert_eq!(propose(&m, &p).unwrap(), out);
    assert_eq!(
        m.writer.writes().iter().filter(|w| *w == "accept").count(),
        1
    );
    // the resend that reaches CP-019 (its kept answer gone, the attempt still held: a seal that failed after the
    // commit) gets `Replayed`, and its seal signs the same ts
    m.answered.lock().unwrap().clear();
    m.attempts.insert(held);
    // (M2) the reseal's put meets the stored seal of the same acceptance: answered as stored, nothing put again
    let again_bytes = propose(&m, &p).unwrap();
    assert_eq!(again_bytes, out);
    assert_eq!(
        m.writer
            .writes()
            .iter()
            .filter(|w| **w == format!("put {SEAL}"))
            .count(),
        1
    );
    let again = Acceptance::decode(&*again_bytes).unwrap();
    assert_eq!(
        (again.accepted_commit_ts, &again.manifest_digest),
        (COMMIT_TS, &a.manifest_digest)
    );
    assert!(verifies(
        &leaf,
        &manifest::seal_signing_input(&again),
        &again.signature
    ));
    assert_eq!(
        m.writer.writes().iter().filter(|w| *w == "accept").count(),
        1,
        "nothing accepted twice"
    );
}

/// S4.18 ALLOW (SEAM-24 INV-BAK-22, INV-BAK-07): the repository's first accepted checkpoint activates it: after the
/// A-commit the kernel stores `repository` before the seal, signed by the storage leaf and binding the ticket's scope,
/// the Destination and the leaf; it verifies with the leaf as the anchor. A later acceptance (the resend that reaches
/// CP-019's `Replayed`, and the next checkpoint's) finds it present: nothing is put and it stays byte-identical.
#[test]
fn s418_the_first_acceptance_writes_the_repository_descriptor_once() {
    let (leaf, _, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let p = build(&m, |_| {});
    let held = m.attempts.get(&attempt()).unwrap();
    assert!(!m.writer.stored.lock().unwrap().contains_key(DESCRIPTOR));
    propose(&m, &p).unwrap();
    let w = m.writer.writes();
    assert_eq!(
        w[w.len() - 3..],
        [
            "accept".to_string(),
            format!("put {DESCRIPTOR}"),
            format!("put {SEAL}")
        ]
    );
    let stored = m.writer.stored.lock().unwrap()[DESCRIPTOR].clone();
    verified_descriptor(&leaf, &stored, &held);
    let c = container::decode(&stored, &sha256).unwrap();
    let d = descriptor_body(&c.header, &c.body).unwrap();
    assert_eq!(
        (d.destination, d.destination_profile_sha256),
        (DEST.to_vec(), sha256(b"loopback profile").to_vec())
    );
    // the resend that reaches CP-019 (`Replayed`): the descriptor is present, nothing is put
    m.answered.lock().unwrap().clear();
    m.attempts.insert(held.clone());
    propose(&m, &p).unwrap();
    // the next checkpoint's acceptance (another attempt at seq 2 of the same repository): present, nothing put
    let mut next = held;
    next.attempt = BackupAttemptId::from_bytes([0xBB; 16]).unwrap();
    next.checkpoint = CheckpointId::from_bytes([0xC5; 16]).unwrap();
    next.seq = 2;
    m.store_descriptor(&next, m.sealer.as_deref().unwrap())
        .unwrap();
    let puts = m.writer.writes();
    assert_eq!(
        puts.iter()
            .filter(|x| **x == format!("put {DESCRIPTOR}"))
            .count(),
        1
    );
    assert_eq!(m.writer.stored.lock().unwrap()[DESCRIPTOR], stored);
}

/// S4.18 DENY (SEAM-24 INV-BAK-22): an object at `repository` that is not this repository's descriptor (opaque bytes,
/// or a descriptor the same leaf signed for another namespace's repository) is `BAK_REPOSITORY_INTEGRITY`: never
/// overwritten, nothing sealed, the attempt kept.
#[test]
fn s418_another_object_at_the_descriptor_key_is_integrity_and_never_overwritten() {
    for opaque in [true, false] {
        let (_, _, sealer, _) = leaf();
        let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
        let p = build(&m, |_| {});
        let held = m.attempts.get(&attempt()).unwrap();
        let foreign = if opaque {
            b"not a descriptor".to_vec()
        } else {
            let mut other = held.clone();
            other.ticket.scope = ns(3);
            let dest = m.writer.destination(&held).unwrap();
            descriptor_object(&other, m.sealer.as_deref().unwrap(), &dest).unwrap()
        };
        m.writer
            .stored
            .lock()
            .unwrap()
            .insert(DESCRIPTOR.into(), foreign.clone());
        assert_eq!(
            propose(&m, &p),
            Err(nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY)
        );
        let stored = m.writer.stored.lock().unwrap().clone();
        assert_eq!(stored[DESCRIPTOR], foreign, "never overwritten");
        assert!(!stored.contains_key(SEAL), "nothing sealed");
        assert!(m.attempts.get(&attempt()).is_some(), "the attempt stays");
        assert!(m.answered.lock().unwrap().is_empty());
    }
}

#[test]
fn propose_rejects_a_receipt_not_macd_under_the_attempts_key() {
    let (_, _, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let mut p = build(&m, |_| {});
    p.snapshot_parts[0].binding_mac[0] ^= 1;
    assert_eq!(propose(&m, &p), Err(err::ERR_FAILED_PREREQUISITE));
    assert!(m.writer.writes().contains(&"reject".to_string()));
    assert!(!m.writer.writes().contains(&"accept".to_string()));
    assert!(
        m.attempts.get(&attempt()).is_none(),
        "rejected: the attempt ends"
    );
}

/// S4.18 T2-1d M2 DENY: a seal put that fails answers its code, answers nothing signed and keeps the attempt; the
/// resend (CP-019's `Replayed`) stores the seal and answers it, with one acceptance.
#[test]
fn a_failed_seal_put_answers_its_code_and_keeps_the_attempt_for_the_resend() {
    let (_, _, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let p = build(&m, |_| {});
    *m.writer.fail_key.lock().unwrap() = Some(SEAL.into());
    assert_eq!(propose(&m, &p), Err(err::ERR_NOT_AVAILABLE));
    assert!(m.attempts.get(&attempt()).is_some(), "the attempt stays");
    assert!(m.answered.lock().unwrap().is_empty(), "nothing answered");
    assert!(!m.writer.stored.lock().unwrap().contains_key(SEAL));
    *m.writer.fail_key.lock().unwrap() = None;
    let out = propose(&m, &p).unwrap();
    let stored = m.writer.stored.lock().unwrap()[SEAL].clone();
    assert_eq!(container::decode(&stored, &sha256).unwrap().body, out);
    assert!(m.attempts.get(&attempt()).is_none());
    assert_eq!(
        m.writer.writes().iter().filter(|w| *w == "accept").count(),
        1
    );
}

/// S4.18 T2-1d M1 ALLOW: after a Rejected attempt at seq 1, the policy's next attempt (another CheckpointId, the same
/// seq) writes its own keys, other bytes included, and the rejected attempt's objects stay as they were.
#[test]
fn after_a_rejected_attempt_the_next_attempt_writes_its_own_keys_at_the_same_seq() {
    let (_, _, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let mut p = build(&m, |_| {});
    p.snapshot_parts[0].binding_mac[0] ^= 1;
    assert_eq!(propose(&m, &p), Err(err::ERR_FAILED_PREREQUISITE));
    let first = m.writer.stored.lock().unwrap().clone();
    let next = CheckpointTicket {
        attempt: BackupAttemptId::from_bytes([0xBB; 16]).unwrap(),
        checkpoint_id: CheckpointId::from_bytes([0xC5; 16]).unwrap(),
        ..ticket(ns(2))
    };
    m.writer.set_ticket(next);
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    let key = "snap/0000000000000001-c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5/00000000.sp";
    let body = PutRepositoryObjectRequest {
        attempt: vec![0xBB; 16],
        key: key.into(),
        bytes: b"the next attempt's frames".to_vec(),
        sha256: sha256(b"the next attempt's frames").to_vec(),
    }
    .encode_to_vec();
    let r = Receipt::decode(&*m.handle(PUT_REPOSITORY_OBJECT, &body).unwrap()).unwrap();
    assert_eq!(r.key, key);
    let stored = m.writer.stored.lock().unwrap().clone();
    assert_eq!(stored[key], b"the next attempt's frames");
    for (k, v) in &first {
        assert_eq!(
            &stored[k], v,
            "{k}: the rejected attempt's object is untouched"
        );
    }
    // the rejected attempt's own keys are not the new attempt's
    let mut again = PutRepositoryObjectRequest::decode(&*body).unwrap();
    again.key = SNAP.into();
    assert_eq!(
        m.handle(PUT_REPOSITORY_OBJECT, &again.encode_to_vec()),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
}

#[test]
fn propose_refuses_stored_manifest_bytes_other_than_the_commitment_or_not_canonical() {
    let (_, _, sealer, _) = leaf();
    // the stored body commits to another proposal (its extension state digest differs)
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let p = build(&m, |b| {
        let mut body = nv_stx_backup::wire::Manifest::decode(b.as_slice()).unwrap();
        body.extension_state_digest = vec![0xEE; 32];
        *b = body.encode_to_vec();
    });
    assert_eq!(propose(&m, &p), Err(err::ERR_NOT_AVAILABLE));
    assert!(m.writer.writes().iter().all(|w| w.starts_with("put ")));
    assert!(
        m.attempts.get(&attempt()).is_some(),
        "refused: the attempt stays"
    );
    // a body with a field the decode drops: the stored bytes are not what the commitment covers
    let (_, _, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let p = build(&m, |b| b.extend_from_slice(&[0xF8, 0x07, 0x01]));
    assert!(manifest_read(&m.writer.stored.lock().unwrap()[MF]).is_none());
    assert_eq!(propose(&m, &p), Err(err::ERR_NOT_AVAILABLE));
    assert!(!m.writer.writes().contains(&"accept".to_string()));
}

#[test]
fn propose_without_a_signing_key_is_refused_before_any_acceptance() {
    let m = methods(Fake::with_ticket(ns(2)), None);
    let p = build(&m, |_| {});
    assert_eq!(propose(&m, &p), Err(err::ERR_FEATURE_NOT_INSTALLED));
    assert!(m.writer.writes().iter().all(|w| w.starts_with("put ")));
    assert!(m.writer.accepted.lock().unwrap().is_none());
    // and a sealer needs both certificates: no fallback key
    let (leaf, _, _, store) = leaf();
    assert!(BackupSealer::new(store, "k", &[leaf], NODE, [0; 32]).is_none());
}

#[test]
fn a_tampered_commitment_or_a_manifest_signature_as_a_seal_never_verifies() {
    let (leaf, _, sealer, store) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let p = build(&m, |_| {});
    let a = Acceptance::decode(&*propose(&m, &p).unwrap()).unwrap();
    let mut tampered = a.clone();
    tampered.manifest_digest[0] ^= 1;
    assert!(!verifies(
        &leaf,
        &manifest::seal_signing_input(&tampered),
        &a.signature
    ));
    // the same key's manifest signature over the same commitment is not a seal, nor the reverse
    let digest: [u8; 32] = a.manifest_digest.clone().try_into().unwrap();
    let mf_sig = store
        .sign("k", &manifest::manifest_signing_input(&digest))
        .unwrap();
    assert!(verifies(
        &leaf,
        &manifest::manifest_signing_input(&digest),
        &mf_sig
    ));
    assert!(!verifies(&leaf, &manifest::seal_signing_input(&a), &mf_sig));
    assert!(!verifies(
        &leaf,
        &[MANIFEST_PREFIX, digest.as_slice()].concat(),
        &a.signature
    ));
}

// ---- AbandonCheckpoint ---------------------------------------------------------------------------------------------

fn abandon_body(attempt: [u8; 16]) -> Vec<u8> {
    AbandonCheckpointRequest {
        attempt: attempt.to_vec(),
        reason: 1,
    }
    .encode_to_vec()
}

#[test]
fn abandon_closes_the_ticket_and_another_attempt_is_concealed() {
    let m = methods(Fake::with_ticket(ns(2)), None);
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    assert_eq!(
        m.handle(ABANDON_CHECKPOINT, &abandon_body([0xBB; 16])),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert!(m.writer.writes().is_empty());
    assert_eq!(
        m.handle(ABANDON_CHECKPOINT, &abandon_body(ATTEMPT)),
        Ok(Vec::new())
    );
    assert_eq!(m.writer.writes(), vec!["abandon ERR_CANCELLED".to_string()]);
    assert!(m.attempts.get(&attempt()).is_none());
    assert_eq!(
        m.handle(PUT_REPOSITORY_OBJECT, &put_body(SNAP, b"part")),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
}

#[test]
fn the_slice_e_methods_are_planned() {
    let m = methods(Fake::with_ticket(ns(2)), None);
    // S4.18 T2-1e: FetchRecords is served (an empty body names no attempt)
    assert!(HOST_METHODS.contains(&FETCH_RECORDS));
    assert_eq!(
        m.handle(FETCH_RECORDS, &[]),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    for method in [RENEW, READ_EVENTS, READ_KEYS_AT_BARRIER] {
        assert!(HOST_METHODS.contains(&method));
        assert_eq!(
            m.handle(method, &[]),
            Err(err::ERR_FEATURE_PLANNED),
            "{method:#06x}"
        );
    }
}

#[test]
fn every_refusal_answers_a_registered_code() {
    use nv_stx_backup::proposal::Check;
    for code in [
        BakCode::ProposalFenced,
        BakCode::ScopeMismatch,
        BakCode::ProposalStale,
        BakCode::SnapshotFenced,
        BakCode::BarrierInvalid,
        BakCode::ProposalGap,
        BakCode::ChainBroken,
        BakCode::ReceiptInvalid,
        BakCode::CheckpointNotDurable,
        BakCode::ProtectionIncomplete,
        BakCode::PolicyPaused,
        BakCode::FeaturePlanned,
    ] {
        let c = refusal_code(BakRefusal {
            check: Check::A1,
            code,
        });
        assert!(c.name().is_some(), "{code:?}");
        assert_eq!(
            ends_attempt(code),
            c == err::ERR_FAILED_PREREQUISITE,
            "{code:?}"
        );
    }
    // (S4.18 T6-1b) BAK_SNAPSHOT_FENCED answers itself, registered under the kernel's own name for it, as SEAM-24 §6.1
    // row 5 has it: domain 0x18 ordinal 5, kind fenced, retry refresh
    let e = nv_stx_errors::registry::lookup_name(BakCode::SnapshotFenced.name()).unwrap();
    assert_eq!(
        refusal_code(BakRefusal {
            check: nv_stx_backup::proposal::Check::A4,
            code: BakCode::SnapshotFenced,
        }),
        e.code()
    );
    assert_eq!(e.code(), nv_stx_errors::bak::BAK_SNAPSHOT_FENCED);
    assert_eq!(
        (e.code().domain(), e.code().ordinal()),
        (0x18, 5),
        "§6.1 ordinal 5"
    );
    assert_eq!(e.kind(), nv_stx_errors::ErrorKind::Fenced);
    assert_eq!(e.retry(), nv_stx_errors::RetryClass::Refresh);
    assert_eq!(e.retry_allowed(), [nv_stx_errors::RetryClass::Refresh]);
}

// ---- S4.18 T6-1: the fault knobs -----------------------------------------------------------------------------------

/// CT-BAK-06 (SEAM-24 INV-BAK-02, INV-BAK-05): the double's fault knobs reach the kernel's real acceptance as CP-019's
/// reads would. DENY: a paused policy (`ERR_FEATURE_DISABLED`), a builder fence bumped past the ticket's
/// (`ERR_REVISION_CONFLICT`) and a fenced snapshot lease (`BAK_SNAPSHOT_FENCED`, registered in S4.18 T6-1b; its
/// snapshot read too, and the kernel abandons that attempt itself, D-3a) accept nothing; a closed ticket opens nothing.
/// ALLOW: the same proposal with every knob back is accepted.
#[test]
fn ct_bak_06_the_fakes_knobs_refuse_a_paused_policy_a_bumped_fence_and_a_fenced_lease() {
    assert_eq!(BakCode::SnapshotFenced.name(), "BAK_SNAPSHOT_FENCED");
    for (knob, code) in [
        ("paused", err::ERR_FEATURE_DISABLED),
        ("fence", err::ERR_REVISION_CONFLICT),
        ("lease", nv_stx_errors::bak::BAK_SNAPSHOT_FENCED),
    ] {
        let (_, _, sealer, _) = leaf();
        let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
        let p = build(&m, |_| {});
        match knob {
            "paused" => m.writer.pause(true),
            "fence" => m.writer.set_fence(1),
            _ => m.writer.fence_lease(ticket(ns(2)).snapshot_lease),
        }
        assert_eq!(propose(&m, &p), Err(code), "{knob}");
        assert_eq!(m.writer.accepted(), None, "{knob}");
        assert!(!m.writer.writes().iter().any(|w| w == "accept"), "{knob}");
        // (T6-1b D-3a) the kernel abandons only the attempt of a fenced lease, with its code
        let abandoned: Vec<String> = m
            .writer
            .writes()
            .into_iter()
            .filter(|w| w.starts_with("abandon"))
            .collect();
        if knob == "lease" {
            assert_eq!(abandoned, ["abandon BAK_SNAPSHOT_FENCED"], "{knob}");
            // the fenced proposal ends the attempt; and a fenced lease's snapshot read too (never a newer snapshot)
            assert!(m.attempts.get(&attempt()).is_none());
            let m = methods(Fake::with_ticket(ns(2)), None);
            m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
            m.writer.fence_lease(ticket(ns(2)).snapshot_lease);
            assert_eq!(
                m.handle(READ_SNAPSHOT, &read_body(ATTEMPT, Vec::new(), 0)),
                Err(nv_stx_errors::bak::BAK_SNAPSHOT_FENCED)
            );
            assert!(m.attempts.get(&attempt()).is_none());
            assert_eq!(m.writer.writes(), ["abandon BAK_SNAPSHOT_FENCED"]);
        } else {
            assert!(abandoned.is_empty(), "{knob}: {abandoned:?}");
        }
    }
    // a closed ticket: nothing to open
    let m = methods(Fake::with_ticket(ns(2)), None);
    m.writer.close_ticket(ns(2));
    assert_eq!(
        m.handle(OPEN_CHECKPOINT, &open_body(0)),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    // ALLOW: knobs turned and turned back, the proposal is accepted once
    let (_, _, sealer, _) = leaf();
    let m = methods(Fake::with_ticket(ns(2)), Some(sealer));
    let p = build(&m, |_| {});
    m.writer.pause(true);
    m.writer.set_fence(1);
    m.writer.pause(false);
    m.writer.set_fence(0);
    assert!(propose(&m, &p).is_ok());
    assert!(m.writer.accepted().is_some());
    assert_eq!(
        m.writer.writes().iter().filter(|w| *w == "accept").count(),
        1
    );
}
