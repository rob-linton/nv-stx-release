//! S4.18 T2-1d-3b M3: the agent-free `POST N/backups` end to end, in process. Storage's create handler
//! (`scc_metadata::backups::open`) opens the ticket and hands it to the product's [`BackupRuns`]; the recovery session
//! ([`RecoveryHost`], a real unix socket) carries the kernel's `BuildCheckpoint` to CP-005's REAL provider code
//! (`provider::serve_one`, whose checkpoint builder answers it), and the builder's nested host methods run on storage's
//! REAL [`StorageRecoveryMethods`] over the real-writer port of `exec::repository_write::tests::e2e` ([`Real`]: every
//! repository object through the real publication into the in-memory `MetadataAuthority`, the readback the real
//! `read_current`). The session's attempts are the ones the create handler recorded into (the start's wiring).
//!
//! Scripted, as in that e2e: CP-019's ticket transaction and acceptance (`port.rs` is TiKV-only; its in-memory peers
//! are `recovery_methods::tests::Fake`, which runs the kernel's real `accept_checkpoint`), so the ticket the create
//! answers is that port's ticket and its `Open` Checkpoint row is written here as CP-019's open writes it. The GET reads
//! the Checkpoint row from the same in-memory store the A-commit's rows land in.
//!
//! Flow: create → 202 `open` (the ticket recorded for the session; the build held by the test's starter) → GET `open`
//! → the build released on the session → CP-005's builder: OpenCheckpoint, ReadSnapshot, the snapshot, inventory and
//! manifest puts, ProposeCheckpoint → Accepted, sealed → GET `accepted` with the A-commit's digest and TSO → the seal
//! `ckpt/<seq>.seal` reads back as the acceptance → the manifest `ckpt/<seq>-<ck>.mf` reads back as CP-005 sent it →
//! (S4.18) the repository descriptor `repository` stored at activation, and the verify of the accepted seq (seal,
//! sealed manifest, descriptor) under storage's leaf as the anchor passes with all three signed.
//!
//! S4.18 T2-1e-1b, the same flow over REAL CP-014 pools (`Pooled`): objects written through the PUT path onto six
//! temp pools, their RecordDirectory rows (grouped, family `0xE7`) named by the snapshot, each record's image fetched
//! (`FetchRecords`, the product's `read_whole` on the pools) and put as its `rec/` parts by CP-005's real builder; the
//! kernel's A13 holds the inventory and data to what it served. Checked against independent reads: each record read
//! from the pools again and imaged with SEAM-04 `record_image_v1` (its payload the PUT's body), the inventory part and
//! every `rec/` part read back from the repository, and the verify route's checks (`verify_seal`,
//! `verify_sealed_manifest`, `verify_repository_object`) over the seal, manifest, inventory and `rec/` objects.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_backup::container::{self, ObjectKind};
use nv_stx_backup::inventory::{self, Entry};
use nv_stx_backup::proposal::CheckpointTicket;
use nv_stx_backup::verify::{
    DESCRIPTOR_KEY, RepositoryReport, RepositoryScope, TrailerCrypto, TrustAnchor, data_record_key,
    inventory_part_key, manifest_key, seal_key, verify_repository_object, verify_seal,
    verify_sealed_manifest,
};
use nv_stx_cp_005_backup::failpoints::{self as fp, Action, Failpoint};
use nv_stx_cp_005_backup::provider::{ProviderConfig, serve_one};
use nv_stx_cp_019_tikv_metadata::backup_ticket::{
    OpenFacts, OpenedTicket, TicketClose, TicketOpen, TicketRequest,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{CheckpointAsk, PolicyAsk};
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_accept::RELEASE;
use nv_stx_encoded_store::store::EncodedStore;
use nv_stx_errors::ErrorCode;
use nv_stx_extension_api::provider_channel::host::{ChannelError, DispatchReply, ReconcileRef};
use nv_stx_metadata::authority::{
    CheckpointKey, MdError, MetadataScope, OutboxPosition, Record, RecordKey, ScopePurpose,
};
use nv_stx_metadata::records::backup_state::{BarrierBody, Checkpoint, CheckpointState, KIND_FULL};
use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, ScopeKind, ScopeRef};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{BackupAttemptId, BackupPolicyId, CheckpointId, CommitId, MvccLeaseId};

use super::runs::{BackupRuns, CheckpointStarter};
use super::*;
use crate::exec::audit_sealer::run_tests::ctx as home_ctx;
use crate::exec::repository_write::tests::e2e::{Pooled, Real, Refuse};
use crate::recovery_methods::tests as rm;
use crate::recovery_methods::{CheckpointPort as _, StorageRecoveryMethods};
use crate::scc_metadata::backups::{self, BackupOps, OpenEvent, Stranded};

type Methods<S = Refuse> = StorageRecoveryMethods<Real<S>>;

const NOW_MS: i128 = 1_800_000_000_000;
const RID: [u8; 16] = [0x52; 16];
const WITHIN: Duration = Duration::from_secs(20);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rhe-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn own_uid(d: &Path) -> u32 {
    std::fs::metadata(d).unwrap().uid()
}

fn clock() -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: NOW_MS * 1_000_000,
        state: 0,
        status: 0,
        max_error_us: 0,
        est_error_us: 0,
    })
}

/// The scope the in-memory store keys the ticket's rows under (the home context's namespace).
fn md_scope() -> MetadataScope {
    MetadataScope::from_verified(&home_ctx(), ScopePurpose::ObjectIo).unwrap()
}

/// Scripted CP-019 over the session's own in-memory store: the open answers `rm::ticket`'s ticket and writes its
/// `Open` Checkpoint row, the read is the stored row.
struct Ops<S = Refuse> {
    methods: Arc<Methods<S>>,
}

impl<S: EncodedStore> BackupOps for Ops<S> {
    fn admitted(&self) -> bool {
        true
    }
    fn boot_epoch(&self) -> Option<u32> {
        Some(2)
    }
    fn node(&self) -> [u8; 16] {
        [0x4e; 16]
    }
    fn owned_policy(&self, ask: &PolicyAsk) -> Result<Option<u64>, ErrorCode> {
        // the scripted ticket's policy at its generation
        Ok((ask.policy == rm::policy()).then_some(1))
    }
    fn open_ticket(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: nv_stx_errors::Deadline,
        req: TicketRequest<'_>,
        audit: &OpenEvent,
    ) -> Result<(TicketOpen, NamespaceEpoch), MdError> {
        assert_eq!(req.policy, rm::policy());
        let t = rm::ticket(scope);
        let facts = OpenFacts {
            checkpoint: t.checkpoint_id,
            seq: t.seq,
            barrier_ts: t.barrier.barrier_ts,
        };
        let (_, audit_event_id) = audit.draft(&facts, 4)?;
        let row = Checkpoint {
            checkpoint_id: t.checkpoint_id.as_bytes().to_vec(),
            attempt: t.attempt.as_bytes().to_vec(),
            policy_id: t.policy.as_bytes().to_vec(),
            seq: t.seq,
            kind: KIND_FULL,
            base_seq: t.base_seq,
            barrier: Some(BarrierBody {
                barrier_ts: t.barrier.barrier_ts,
                partitions: u32::from(t.barrier.partitions),
                last_order: t.barrier.last_order.clone(),
            }),
            state: CheckpointState::Open as i32,
            ..Checkpoint::default()
        };
        let mut body = Vec::new();
        row.encode_body(&mut body).unwrap();
        let key = CheckpointKey {
            checkpoint: t.checkpoint_id,
        }
        .encode(&md_scope())
        .unwrap();
        self.methods
            .writer
            .md
            .rows
            .lock()
            .unwrap()
            .insert(key, (1, body));
        Ok((
            TicketOpen::Opened(OpenedTicket {
                checkpoint: t.checkpoint_id,
                attempt: t.attempt,
                seq: t.seq,
                barrier_ts: t.barrier.barrier_ts,
                audit: OutboxPosition {
                    partition: 0,
                    commit_order: 1,
                },
                audit_event_id,
                replayed: false,
            }),
            NamespaceEpoch::new(1).unwrap(),
        ))
    }
    fn checkpoint(&self, ask: &CheckpointAsk) -> Result<Option<Checkpoint>, ErrorCode> {
        let key = CheckpointKey {
            checkpoint: ask.checkpoint,
        }
        .encode(&md_scope())
        .unwrap();
        let rows = self.methods.writer.md.rows.lock().unwrap();
        Ok(rows.get(&key).map(|(_, body)| {
            <Checkpoint as Record>::decode_body(body, <Checkpoint as Record>::SCHEMA_VERSION)
                .unwrap()
        }))
    }
    // this open always answers Opened (one ticket per run), so the stranded-ticket abandon is never asked
    fn abandon_expired(&self, _: &Stranded) -> Result<TicketClose, MdError> {
        Ok(TicketClose::StillLeased)
    }
}

/// The product's [`BackupRuns`], with the build held until the test releases it (so the GET before it is
/// deterministic); the ticket is recorded at once, as the product's.
struct Held {
    runs: Arc<BackupRuns>,
    build: Mutex<Option<(Vec<u8>, DispatchIds)>>,
}

impl CheckpointStarter for Held {
    fn opened(&self, policy: BackupPolicyId, scope: NamespaceScope, epoch: NamespaceEpoch) {
        self.runs.opened(policy, scope, epoch);
    }
    fn start(&self, body: Vec<u8>, ids: DispatchIds) -> bool {
        *self.build.lock().unwrap() = Some((body, ids));
        true
    }
}

fn request(op: &str, s: NamespaceScope, body: String) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: op.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: s.tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: s.namespace.as_bytes().to_vec(),
            },
        ],
        body: body.into_bytes(),
        deadline_unix_ms: u64::try_from(NOW_MS).unwrap() + 5_000,
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: s.tenant.as_bytes().to_vec(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 7,
        ..Default::default()
    }
}

fn get_view<S: EncodedStore>(ops: &Ops<S>, s: NamespaceScope, ck: &str) -> serde_json::Value {
    let mut r = request(
        dispatch::OPERATION_BACKUP_GET,
        s,
        format!(r#"{{"checkpoint_id":"{ck}"}}"#),
    );
    r.idempotency = None;
    let a = backups::get(ops, &RID, &r, clock());
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    serde_json::from_slice(&a.body).unwrap()
}

#[test]
fn s418_t21d3b_m3_the_owners_create_opens_dispatches_builds_and_the_get_shows_it_accepted() {
    let (methods, leaf) = create_build_get("m3", Real::in_memory("t21d3b-m3"));
    let s = *home_ctx().scope();
    let ck = nv_stx_types::id::CheckpointId::from_bytes(rm::CK).unwrap();
    let w = &methods.writer;
    let binding = w.binding.lock().unwrap().clone().expect("a put");

    // 5. the seal the kernel stored after acceptance reads back as the acceptance of this checkpoint
    let seal = w
        .read_stored(&binding, rm::SEAL)
        .unwrap()
        .expect("the seal");
    // (T2-1d-3a) the seal is an NXBK kind-8 container whose body is the acceptance
    let c = nv_stx_backup::container::decode(&seal, &crate::recovery_methods::sha256).unwrap();
    assert_eq!(c.header.kind, nv_stx_backup::container::ObjectKind::Seal);
    let acc =
        <nv_stx_backup::wire::Acceptance as prost::Message>::decode(c.body.as_slice()).unwrap();
    assert_eq!(
        (acc.checkpoint_id.as_slice(), acc.seq),
        (rm::CK.as_slice(), 1)
    );

    // 6. the manifest reads back exactly as CP-005's builder sent it
    let sent = w
        .sent
        .lock()
        .unwrap()
        .get(rm::MF)
        .cloned()
        .expect("a manifest put");
    assert_eq!(w.read_stored(&binding, rm::MF).unwrap(), Some(sent));
    assert!(
        w.answers
            .lock()
            .unwrap()
            .iter()
            .any(|(k, replayed)| k == rm::MF && !replayed)
    );

    // 7. (S4.18) the repository's activation: the kernel stored the descriptor with the first acceptance; the verify
    // of the accepted seq (the seal, the manifest it seals, the descriptor), with storage's leaf as the operator's
    // anchor, reads all three objects ok, each signed
    let descriptor = w
        .read_stored(&binding, rm::DESCRIPTOR)
        .unwrap()
        .expect("the descriptor");
    rm::verified_descriptor(&leaf, &descriptor, &binding);
    let anchor =
        TrustAnchor::from_spki_der(&nv_stx_identity::peer_binding::leaf_spki(&leaf).unwrap())
            .unwrap();
    let scope = RepositoryScope {
        tenant: s.tenant,
        namespace: s.namespace,
        repository: nv_stx_types::Id128::from_bytes(rm::REPO).unwrap(),
    };
    let mut report = RepositoryReport::default();
    let sealed =
        verify_seal(&mut report, rm::SEAL, &seal, &anchor, &rm::Crypto).expect("the seal verifies");
    assert_eq!(sealed.checkpoint, ck);
    let mf_key = manifest_key(1, &sealed.checkpoint);
    let mf = w
        .read_stored(&binding, &mf_key)
        .unwrap()
        .expect("the manifest");
    verify_sealed_manifest(
        &mut report,
        &mf_key,
        &mf,
        &scope,
        &sealed,
        &anchor,
        &rm::Crypto,
    );
    verify_repository_object(
        &mut report,
        DESCRIPTOR_KEY,
        &descriptor,
        &scope,
        &anchor,
        &rm::Crypto,
    );
    assert!(report.passed(), "{report:?}");
    assert_eq!((report.objects, report.verified, report.signed), (3, 3, 3));
}

/// The M3 flow over `port` (steps 1-4 of the module docs): storage's real host methods over it, CP-005's real provider
/// on a temp socket (`tag`), the owner's create (202 `open`), the GET before the build (`open`), the build released on
/// the session, and the GET after it, which must be `accepted` with the A-commit's digest and TSO. The methods (the
/// session is closed and the provider joined) and the storage leaf's DER (the verify's trust anchor).
fn create_build_get<S: EncodedStore + Send + Sync + 'static>(
    tag: &str,
    port: Real<S>,
) -> (Arc<Methods<S>>, Vec<u8>) {
    // storage's real host methods over the real-writer port, the attempts shared with the create handler's runs
    let s = *home_ctx().scope();
    let runs = Arc::new(BackupRuns::default());
    let (leaf_der, _, sealer, _) = rm::leaf();
    let methods = Arc::new(StorageRecoveryMethods::new(
        runs.attempts(),
        port,
        RELEASE,
        Some(Arc::new(sealer)),
    ));

    // CP-005's real provider on a temp socket; storage's session to it, attached to the runs as the start does
    let d = tmp(tag);
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let provider = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        serve_one(
            &mut c,
            &ProviderConfig {
                release_digest: RELEASE.0,
                host_uid: uid,
                agent_uid: uid.wrapping_add(1),
            },
        );
    });
    let cfg = RecoveryProviderConfig {
        socket: sock.clone(),
        release_digest: RELEASE.0,
        provider_uid: uid,
    };
    let host = RecoveryHost::start_serving(
        Some(&cfg),
        Some(Arc::clone(&methods) as Arc<dyn RecoveryMethods>),
    )
    .expect("a session thread");
    let until = Instant::now() + WITHIN;
    while host.state() != SessionState::Open {
        assert!(Instant::now() < until, "the session never opened");
        std::thread::sleep(Duration::from_millis(10));
    }
    runs.attach(&host);

    // 1. the create: 202 open, the ticket recorded for the session, one build handed over
    let ops = Ops {
        methods: Arc::clone(&methods),
    };
    let held = Held {
        runs: Arc::clone(&runs),
        build: Mutex::new(None),
    };
    let create = request(
        dispatch::OPERATION_BACKUP_OPEN,
        s,
        format!(r#"{{"policy_id":"{}"}}"#, rm::policy().to_text()),
    );
    let a = backups::open(
        &ops,
        Some(&held),
        &RID,
        &create,
        clock(),
        &mut crate::exec::entropy::OsEntropy::new(),
        1_800_000_000_000_000_000,
    );
    assert_eq!(a.status, 202, "{}", String::from_utf8_lossy(&a.body));
    let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap();
    let ck = nv_stx_types::id::CheckpointId::from_bytes(rm::CK).unwrap();
    assert_eq!(v["checkpoint_id"], ck.to_text().as_str());
    assert_eq!((&v["seq"], &v["state"]), (&"1".into(), &"open".into()));
    assert_eq!(
        runs.attempts().opened(&rm::policy()),
        Some((s, NamespaceEpoch::new(1).unwrap()))
    );

    // 2. the GET before the build: open
    assert_eq!(get_view(&ops, s, &ck.to_text())["state"], "open");

    // 3. the build released on the session (the product's start path): CP-005's builder runs on storage's methods
    let (body, ids) = held.build.lock().unwrap().take().expect("one build");
    assert!(runs.start(body, ids), "the session took the build");
    let until = Instant::now() + WITHIN;
    let view = loop {
        let v = get_view(&ops, s, &ck.to_text());
        if v["state"] != "open" {
            break v;
        }
        assert!(
            Instant::now() < until,
            "the build never closed the checkpoint"
        );
        std::thread::sleep(Duration::from_millis(20));
    };

    // 4. the GET: accepted, with the A-commit's digest and TSO
    assert_eq!(view["state"], "accepted", "{view}");
    assert_eq!(view["manifest_digest"], "4d".repeat(32).as_str());
    assert_eq!(
        view["accepted_commit_ts"],
        rm::COMMIT_TS.to_string().as_str()
    );

    drop(host);
    provider.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
    (methods, leaf_der)
}

/// A deterministic pseudo-random body of `len` bytes (xorshift64 from `seed`), so no record repeats another.
fn body_of(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// The verifier's crypto (CP-005's and nv-stxctl's is the same aws-lc-rs).
struct Crypto;

impl TrailerCrypto for Crypto {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        crate::recovery_methods::sha256(b)
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
    }
}

/// After [`create_build_get`] over `methods` (accepted): every published row's record, read from the pools again and
/// imaged, is the inventory's entry (SHA-256 of the image, `stored_length`, explicit none, its domain) and its `rec/`
/// parts read back and concatenate to the image, whose payload is the PUT's body (`bodies`, in row order); the seal,
/// manifest, inventory and every `rec/` part verify under the storage leaf `leaf` as the verify route checks them.
/// Answers the `rec/` part count of each record, in row order.
fn backed_up_whole(
    methods: &StorageRecoveryMethods<Pooled>,
    leaf: &[u8],
    rows: &[(Vec<u8>, RecordDirectoryEntry)],
    bodies: &[&[u8]],
) -> Vec<u32> {
    let sha = crate::recovery_methods::sha256;
    let w = &methods.writer;
    let b = w.binding.lock().unwrap().clone().expect("a put");
    let ck = nv_stx_types::id::CheckpointId::from_bytes(rm::CK).unwrap();
    let get = |key: &str| {
        w.read_stored(&b, key)
            .unwrap()
            .unwrap_or_else(|| panic!("{key} stored"))
    };
    // the inventory: one part, its entries the records', ascending by record ID
    let inv_key = inventory_part_key(1, &ck, 0);
    let inv = container::decode(&get(&inv_key), &sha).unwrap();
    assert_eq!(inv.header.kind, ObjectKind::InventoryPart);
    let entries = inventory::decode_part(&inv.body).expect("an inventory part");
    assert_eq!(entries.len(), rows.len(), "every record in the inventory");
    let anchor =
        TrustAnchor::from_spki_der(&nv_stx_identity::peer_binding::leaf_spki(leaf).unwrap())
            .unwrap();
    let scope = RepositoryScope {
        tenant: b.ticket.scope.tenant,
        namespace: b.ticket.scope.namespace,
        repository: nv_stx_types::Id128::from_bytes(rm::REPO).unwrap(),
    };
    let mut report = RepositoryReport::default();
    let mut parts_of = Vec::new();
    for ((_, row), body) in rows.iter().zip(bodies) {
        // an independent read of the record from the pools, imaged by SEAM-04's record_image_v1
        let (h, payload) = w.read_record(&b, row).unwrap();
        assert_eq!(payload.as_slice(), *body, "the record is the PUT's body");
        let image = nv_stx_format::record::record_image_v1(&h, &payload).unwrap();
        let rid: [u8; 16] = row.record_id.as_slice().try_into().unwrap();
        let entry = entries
            .iter()
            .find(|e| e.record_id == rid)
            .expect("the record's entry");
        assert_eq!(
            *entry,
            Entry {
                record_id: rid,
                stored_len: row.stored_length,
                sha256: sha(&image),
                representation: 0x0201,
                security_domain: row.security_domain.as_slice().try_into().unwrap(),
                op: inventory::OP_PRESENT,
            }
        );
        // the rec/ parts, in order, concatenate to the image; the next part index is absent
        let mut joined = Vec::new();
        let mut n = 0u32;
        while let Some(o) = w.read_stored(&b, &data_record_key(&rid, n)).unwrap() {
            let c = container::decode(&o, &sha).unwrap();
            assert_eq!(
                (c.header.kind, c.header.checkpoint_seq),
                (ObjectKind::DataRecord, 0)
            );
            joined.extend_from_slice(&c.body);
            verify_repository_object(
                &mut report,
                &data_record_key(&rid, n),
                &o,
                &scope,
                &anchor,
                &Crypto,
            );
            n += 1;
        }
        assert_eq!(joined, image, "the rec/ parts are the record's image");
        parts_of.push(n);
    }
    // the verify route's checks: the seal, the manifest it seals, and the inventory part
    let sealed = verify_seal(
        &mut report,
        &seal_key(1),
        &get(&seal_key(1)),
        &anchor,
        &Crypto,
    )
    .expect("the seal verifies");
    let mf = manifest_key(1, &ck);
    verify_sealed_manifest(
        &mut report,
        &mf,
        &get(&mf),
        &scope,
        &sealed,
        &anchor,
        &Crypto,
    );
    verify_repository_object(
        &mut report,
        &inv_key,
        &get(&inv_key),
        &scope,
        &anchor,
        &Crypto,
    );
    assert!(report.refused.is_empty(), "{:?}", report.refused);
    assert_eq!(report.verified, report.objects);
    parts_of
}

/// S4.18 T2-1e-1b e2e: a pool-stored object (about 300 KiB, one record, written through the PUT path onto real CP-014
/// pools) is backed up whole: the owner's create, then the GET shows the checkpoint accepted; the inventory has the
/// one entry, whose SHA-256 is the record image's; the image went out in several `FetchRecords` chunks, one `rec/` part
/// each, which read back and concatenate to the image; the checkpoint verifies.
#[test]
fn s418_t21e1b_e2e_a_300_kib_pool_stored_object_is_backed_up_whole_and_verifies() {
    let body = body_of(300 * 1024, 0x9E37_79B9_7F4A_7C15);
    let (port, rows) = Pooled::with_objects("t21e1b-300k", &[(b"big", &body)], 0xF0);
    assert_eq!(rows.len(), 1, "one record");
    assert!(
        rows[0].1.stored_length > 128 * 1024,
        "pool-stored, never inline"
    );
    let (methods, leaf) = create_build_get("e1b-300k", port);
    let parts = backed_up_whole(&methods, &leaf, &rows, &[&body]);
    assert!(parts[0] >= 2, "a multi-chunk image: {parts:?}");
}

/// S4.18 T2-1e-1b e2e (the XO's grouped case): a namespace whose RecordDirectory rows are grouped (physical family
/// `0xE7`, as the product stores them; T2-1d's builder refused the frame by its physical family) backs up whole: two
/// pool-stored objects, every record in the inventory and every image in its `rec/` parts.
#[test]
fn s418_t21e1b_e2e_grouped_record_rows_back_up_whole_every_record_in_the_inventory() {
    let a = body_of(200 * 1024, 0x0123_4567_89AB_CDEF);
    let b = body_of(150 * 1024, 0x0F1E_2D3C_4B5A_6978);
    let (port, rows) = Pooled::with_objects("t21e1b-grouped", &[(b"a", &a), (b"b", &b)], 0xD0);
    assert_eq!(rows.len(), 2, "one record per object");
    for (k, _) in &rows {
        let (h, _) = nv_stx_metadata::key::read_header(k).unwrap();
        assert_eq!(
            (h.family, h.record_family),
            (
                nv_stx_metadata::key::FAMILY_OBJECT_GROUP,
                nv_stx_metadata::authority::FAMILY_RECORD_DIRECTORY
            ),
            "a grouped row"
        );
    }
    let (methods, leaf) = create_build_get("e1b-grouped", port);
    let parts = backed_up_whole(&methods, &leaf, &rows, &[&a, &b]);
    assert!(parts.iter().all(|n| *n >= 2), "{parts:?}");
}

/// Whether `needle` occurs in `hay`.
fn holds(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// The value of `h`'s one TLV `typ`.
fn tlv_of(h: &nv_stx_format::record::RecordHeaderV1, typ: u16) -> Vec<u8> {
    let mut it = h.tlvs.iter().filter(|t| t.typ == typ);
    let v = it.next().expect("the TLV").value.clone();
    assert!(it.next().is_none(), "one {typ:#06x} TLV");
    v
}

/// A namespace security row of the home namespace, as CP-019 stores one: `family`'s row at key tuple `tail`, the value
/// header naming the scope's tenant and namespace over `body`.
fn security_row(family: u8, schema_id: u16, tail: &[u8], body: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
    let s = *home_ctx().scope();
    let mut k =
        nv_stx_metadata::key::ScopeHeader::namespace(s.tenant.as_bytes(), s.namespace.as_bytes())
            .unwrap()
            .family(family);
    k.extend_from_slice(tail);
    let (kh, _) = nv_stx_metadata::families::validate_key(&k).unwrap();
    let h = ValueHeader {
        domain: nv_stx_metadata::key::DomainClass::Namespace,
        family,
        protection: ValueProtection::None,
        schema_id,
        schema_version: if family == 0xC0 {
            <nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile as Record>::SCHEMA_VERSION
        } else {
            1
        },
        flags: 0,
        owner_tenant: *s.tenant.as_bytes(),
        owner_namespace: *s.namespace.as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &h, body).unwrap();
    (k, v)
}

/// S4.18 T2-1e-2b e2e ALLOW: a namespace with a non-`none` NamespaceSecurityProfile `0xC0` version and a
/// BucketEncryptionProfile `0xC1` row, holding an object written by a SEALED PUT (the CP-011 path: AES-256-GCM v1, its
/// DEKs from the real `nv-stx-kms serve` bed, three records on a real CP-014 pool), is backed up as a Full that the
/// kernel accepts. Checked against independent reads (each record read from the pool again):
/// - each record's `rec/` image is SEAM-04 `record_image_v1` of the stored record: it keeps KEY_CONTEXT and
///   AEAD_PARAMS, holds no WRAPPED_DEK byte and no plaintext window;
/// - the kind-13 `env/` part's entry of each record is its stored WRAPPED_DEK, verbatim;
/// - `record_from_image_v1(image, envelope)` gives back a header with the stored record's AAD and the payload;
/// - the snapshot parts carry the `0xC0` and `0xC1` rows byte-identical to MD;
/// - the signed manifest lists exactly one key version (one KMS key, three DEKs: one dependency per (key_id, version),
///   SEAM-15 P6) whose provider, purpose and BEP are KEY_CONTEXT's and key and version WRAPPED_DEK's, and binds the
///   envelope root of the three entries (nv-stx7's I3); the checkpoint verifies.
///
/// The `0x0B` row and guard 3's `backup_dependency_in` answer `Found` are CP-019's (scripted here, as in e-1), proven
/// over its real accept by `backup_accept_tests::t21e2b_allow_two_key_versions_two_providers_two_rows_one_coverage_write`.
/// No key provider reaches the recovery methods at all (`StorageRecoveryMethods::new` takes none), so the backup makes
/// zero KMS calls by construction; the bed's KMS serves only the PUT's sealer.
#[cfg(feature = "provider-cp-011")]
#[test]
fn s418_t21e2b_e2e_a_sealed_object_is_backed_up_as_ciphertext_with_its_envelopes_and_key_version() {
    use nv_stx_backup::envelope;
    use nv_stx_backup::verify::{envelope_part_key, snapshot_part_key};
    use nv_stx_format::record::{
        TLV_AEAD_PARAMS, TLV_KEY_CONTEXT, TLV_WRAPPED_DEK, record_aad_into, record_from_image_v1,
        record_image_v1,
    };
    use nv_stx_kms_proto::envelope::{KeyContext, WrappedDek};
    const RECORD: u64 = 64 << 10;
    let body = body_of(3 * 64 * 1024 - 1000, 0x5EA1_ED00_1234_5678);
    // a non-none NamespaceSecurityProfile 0xC0 version (an AES-256-GCM default), stored as CP-019 stores it
    let c0 = {
        use nv_stx_metadata::records::namespace_security_profile as nsp;
        let pr = |id: &str| {
            Some(nsp::ProfileRefBody {
                id: id.to_string(),
                version: 1,
            })
        };
        let profile = nsp::NamespaceSecurityProfile {
            profile_version: 1,
            defaults: Some(nsp::NamespaceDefaults {
                encryption: Some(nsp::EncryptionDefaultBody {
                    kind: nsp::ENCRYPTION_KIND_SELECTED,
                    provider: Some(nsp::ProviderRefBody {
                        package: vec![0x40; 16],
                        release: vec![0x41; 16],
                        release_digest: vec![0xD7; 32],
                    }),
                    suite_code: 0x0202,
                    suite_version: 1,
                    settings: vec![0xA0],
                    settings_digest: vec![0x5E; 32],
                    key_authority: Some(nsp::KeyAuthorityRefBody {
                        authority: vec![0x62; 16],
                        custody: pr("kms-custody-dedicated-dpu"),
                        transport: pr("hybrid-kms-tls"),
                    }),
                    security_domain_id: vec![0x0C; 16],
                }),
                compression: None,
                dedup: None,
            }),
            metadata_value_protection: None,
        };
        let mut body = Vec::new();
        profile.encode_body(&mut body).unwrap();
        let k = nv_stx_metadata::authority::NamespaceSecurityProfileKey { profile_version: 1 }
            .encode(&md_scope())
            .unwrap();
        let row = security_row(
            0xC0,
            <nsp::NamespaceSecurityProfile as Record>::SCHEMA_ID,
            &k[k.len() - 8..],
            &body,
        );
        assert_eq!(row.0, k, "the 0xC0 key as CP-019 encodes it");
        row
    };
    let c1 = security_row(0xC1, 0x0C10, &[0x0E; 16], &[0xC1; 12]);
    let (port, rows) =
        Pooled::with_sealed_objects(&[(b"sealed", &body)], RECORD, &[c0.clone(), c1.clone()]);
    assert_eq!(rows.len(), 3, "three sealed records");
    let (methods, leaf) = create_build_get("e2b-sealed", port);
    let sha = crate::recovery_methods::sha256;
    let w = &methods.writer;
    let b = w.binding.lock().unwrap().clone().expect("a put");
    let ck = nv_stx_types::id::CheckpointId::from_bytes(rm::CK).unwrap();
    let get = |key: &str| {
        w.read_stored(&b, key)
            .unwrap()
            .unwrap_or_else(|| panic!("{key} stored"))
    };
    // the env/ part: one kind-13 object of this checkpoint's sequence
    let env_key = envelope_part_key(1, &ck, 0);
    let env_obj = get(&env_key);
    let env = container::decode(&env_obj, &sha).unwrap();
    assert_eq!(
        (env.header.kind, env.header.checkpoint_seq),
        (ObjectKind::EnvelopePart, 1)
    );
    let entries = envelope::decode_part(&env.body).expect("an envelope part");
    assert_eq!(entries.len(), 3, "one envelope per sealed record");
    assert!(
        w.read_stored(&b, &envelope_part_key(1, &ck, 1))
            .unwrap()
            .is_none()
    );
    let inv = container::decode(&get(&inventory_part_key(1, &ck, 0)), &sha).unwrap();
    let inv = inventory::decode_part(&inv.body).unwrap();
    let mut key = None;
    for (_, row) in &rows {
        // an independent read of the record from the pool
        let (h, payload) = w.read_record(&b, row).unwrap();
        let rid: [u8; 16] = row.record_id.as_slice().try_into().unwrap();
        let (kc, aead, wd) = (
            tlv_of(&h, TLV_KEY_CONTEXT),
            tlv_of(&h, TLV_AEAD_PARAMS),
            tlv_of(&h, TLV_WRAPPED_DEK),
        );
        // the rec/ parts concatenate to record_image_v1 of the stored record
        let mut image = Vec::new();
        let mut n = 0u32;
        while let Some(o) = w.read_stored(&b, &data_record_key(&rid, n)).unwrap() {
            image.extend_from_slice(&container::decode(&o, &sha).unwrap().body);
            n += 1;
        }
        assert_eq!(image, record_image_v1(&h, &payload).unwrap());
        assert!(
            holds(&image, &kc) && holds(&image, &aead),
            "KEY_CONTEXT and AEAD kept"
        );
        assert!(!holds(&image, &wd), "no WRAPPED_DEK byte in the image");
        for at in [0usize, 4096, 70_000, 150_000] {
            assert!(
                !holds(&image, &body[at..at + 64]),
                "plaintext at {at} in the image"
            );
        }
        // the env/ entry is the stored WRAPPED_DEK, verbatim
        let e = entries
            .iter()
            .find(|e| e.record_id == rid)
            .expect("its envelope");
        assert_eq!(e.envelope, wd);
        // rebuilt from image + envelope: the stored record's AAD and payload
        let (rebuilt, pl) = record_from_image_v1(&image, Some(&e.envelope)).unwrap();
        let (mut want, mut got) = (Vec::new(), Vec::new());
        record_aad_into(&h, &mut want).unwrap();
        record_aad_into(&rebuilt, &mut got).unwrap();
        assert_eq!(got, want, "the original AAD");
        assert_eq!(pl, payload.as_slice());
        assert_eq!(tlv_of(&rebuilt, TLV_WRAPPED_DEK), wd);
        // the inventory entry: the image's digest and the record's own encryption code
        let entry = inv.iter().find(|x| x.record_id == rid).unwrap();
        assert_eq!(
            (entry.sha256, entry.representation),
            (sha(&image), crate::cp011::SUITE.code)
        );
        let (kc, wd) = (
            KeyContext::from_bytes(&kc).unwrap(),
            WrappedDek::from_bytes(&wd).unwrap(),
        );
        let this = (
            *kc.key_provider.as_bytes(),
            kc.purpose.code(),
            *kc.bep.as_bytes(),
            *wd.key_id.as_bytes(),
            wd.key_version.get(),
            wd.wrap_alg.code(),
            h.security_domain,
        );
        assert!(
            key.is_none_or(|k| k == this),
            "one KMS key version for the object"
        );
        key = Some(this);
    }
    // the snapshot parts carry the 0xC0 and 0xC1 rows byte-identical to MD
    let header_len = nv_stx_metadata::key::ScopeHeader::namespace(
        b.ticket.scope.tenant.as_bytes(),
        b.ticket.scope.namespace.as_bytes(),
    )
    .unwrap()
    .as_bytes()
    .len();
    let mut frames = Vec::new();
    let mut i = 0u32;
    while let Some(o) = w.read_stored(&b, &snapshot_part_key(1, &ck, i)).unwrap() {
        frames.extend_from_slice(&container::decode(&o, &sha).unwrap().body);
        i += 1;
    }
    let carried = nv_stx_backup::snapshot::rows(&frames).expect("whole frames");
    for (k, v) in [&c0, &c1] {
        assert!(
            carried.iter().any(|(f, t, val)| *f == k[header_len]
                && *t == &k[header_len + 1..]
                && *val == v.as_slice()),
            "the {:#04x} row is carried verbatim",
            k[header_len]
        );
    }
    // the signed manifest: exactly the one key version, and the envelope root of the three entries
    let mf = container::decode(&get(rm::MF), &sha).unwrap();
    let m = <nv_stx_backup::wire::Manifest as prost::Message>::decode(mf.body.as_slice()).unwrap();
    let (provider, purpose, bep, key_id, version, wrap_alg, domain) = key.unwrap();
    let [k] = m.key_dependencies.as_slice() else {
        panic!(
            "one dependency per (key_id, version): {:?}",
            m.key_dependencies.len()
        );
    };
    assert_eq!(
        (
            k.provider.as_slice(),
            k.purpose,
            k.bep.as_slice(),
            k.key_id.as_slice(),
            k.key_version,
            k.wrap_alg,
            k.security_domain.as_slice()
        ),
        (
            &provider[..],
            u32::from(purpose),
            &bep[..],
            &key_id[..],
            version,
            u32::from(wrap_alg),
            &domain[..]
        )
    );
    let mut sorted = entries.clone();
    sorted.sort();
    let envs = m.envelopes.expect("the envelope commitment");
    assert_eq!(
        (envs.merkle_root, envs.records, envs.parts.len()),
        (envelope::merkle_root(&sorted, &sha).unwrap().to_vec(), 3, 1)
    );
    // the checkpoint verifies: the seal, the manifest it seals, and the env/ part
    let anchor =
        TrustAnchor::from_spki_der(&nv_stx_identity::peer_binding::leaf_spki(&leaf).unwrap())
            .unwrap();
    let scope = RepositoryScope {
        tenant: b.ticket.scope.tenant,
        namespace: b.ticket.scope.namespace,
        repository: nv_stx_types::Id128::from_bytes(rm::REPO).unwrap(),
    };
    let mut report = RepositoryReport::default();
    let sealed = verify_seal(
        &mut report,
        &seal_key(1),
        &get(&seal_key(1)),
        &anchor,
        &Crypto,
    )
    .expect("the seal verifies");
    let mfk = manifest_key(1, &ck);
    verify_sealed_manifest(
        &mut report,
        &mfk,
        &get(&mfk),
        &scope,
        &sealed,
        &anchor,
        &Crypto,
    );
    verify_repository_object(&mut report, &env_key, &env_obj, &scope, &anchor, &Crypto);
    assert!(report.refused.is_empty(), "{:?}", report.refused);
    assert_eq!(report.verified, report.objects);
}

/// S4.18 T4-1c M3: the agent-free restore routes end to end, in process: CP-005's REAL route handlers
/// (`nv_stx_cp_005_backup::restores`) judge each request and forward their one inner operation through a relay that
/// applies the agent's binding (`dispatch::inner_operation_allowed`) to storage's REAL handlers
/// (`scc_metadata::restores`), which run the kernel's real plan check over real `NXBK` objects. CP-019's transactions
/// and the repository read are scripted (`restores::tests::Fake`, as the backup e2e above scripts the ticket open).
///
/// Flow: create (latest, anchor as base64) → 202 planned with its T1 AuditRef, exactly the three objects read → GET
/// planned with the anchor's fingerprint → abort → 200 aborted, the slot freed → GET aborted → abort again → 409
/// `BAK_RESTORE_STATE_CONFLICT`; and the deny half: another tenant's principal is refused by CP-005 with nothing
/// forwarded and nothing read.
#[test]
fn s418_t41_m3_create_get_abort_through_cp005_and_storage() {
    use crate::scc_metadata::restores::{self, tests as rt};
    use nv_stx_cp_005_backup::restores as cp005;
    use nv_stx_cp_005_backup::route::{Forwarded, MetadataForward};
    use std::cell::RefCell;

    /// The agent's relay of one route's dispatch: only its own inner operation reaches storage.
    struct Relay<'a> {
        outer: &'static str,
        fake: &'a rt::Fake,
        seen: RefCell<Vec<String>>,
    }
    impl MetadataForward for Relay<'_> {
        fn forward(&self, inner: &DispatchRequest) -> Forwarded {
            self.seen.borrow_mut().push(inner.operation.clone());
            if !dispatch::inner_operation_allowed(self.outer, &inner.operation) {
                return Forwarded::NotSent;
            }
            let id = <[u8; 16]>::try_from(inner.request_id.as_slice()).unwrap();
            let mut e = crate::exec::entropy::OsEntropy::new();
            let now = 1_800_000_000_000_000_000;
            Forwarded::Answered(match inner.operation.as_str() {
                dispatch::OPERATION_RESTORE_CREATE => {
                    restores::create(self.fake, &id, inner, rt::clock(), &mut e, now)
                }
                dispatch::OPERATION_RESTORE_GET => {
                    restores::get(self.fake, &id, inner, rt::clock())
                }
                dispatch::OPERATION_RESTORE_ABORT => {
                    restores::abort(self.fake, &id, inner, rt::clock(), &mut e, now)
                }
                _ => return Forwarded::NotSent,
            })
        }
    }

    let op = rt::key();
    let der = rt::spki(&op);
    let fake = rt::Fake::new(rt::repository(&op, rt::TENANT));
    let relay = |outer| Relay {
        outer,
        fake: &fake,
        seen: RefCell::new(Vec::new()),
    };
    // the outer dispatch as the agent sends it: field 3 at cluster authority, the route's operation
    let outer = |operation: &str, body: String, params: Vec<(&str, String)>, keyed: bool| {
        let mut r = rt::request(operation, body, 0xD1);
        r.authority = Some(dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Cluster as i32,
            id: vec![0x0C; 16],
        });
        r.path_params = params
            .into_iter()
            .map(|(name, value)| dispatch::PathParam {
                name: name.into(),
                value,
            })
            .collect();
        if !keyed {
            r.idempotency = None;
        }
        r
    };
    let body = format!(
        r#"{{"policy_id":"{}","selector":{{"latest":{{}}}},"target_mode":"replace","scope":"namespace","trust_anchor":"{}"}}"#,
        BackupPolicyId::from_bytes(rt::POLICY).unwrap().to_text(),
        nv_stx_cp_005_backup::trust_anchor::encode(&der),
    );

    // DENY: another tenant's principal; CP-005 refuses, nothing forwarded, nothing read or written
    let r = relay(dispatch::OPERATION_RESTORES_CREATE);
    let mut foreign = outer(
        dispatch::OPERATION_RESTORES_CREATE,
        body.clone(),
        vec![],
        true,
    );
    foreign.principal.as_mut().unwrap().home_tenant_id = vec![0x12; 16];
    assert_eq!(cp005::create(&foreign, &r).status, 404);
    assert!(r.seen.borrow().is_empty());
    assert!(fake.reads.borrow().is_empty());

    // 1. create: 202 planned, the three objects read, one write, the T1 AuditRef
    let r = relay(dispatch::OPERATION_RESTORES_CREATE);
    let created = cp005::create(
        &outer(dispatch::OPERATION_RESTORES_CREATE, body, vec![], true),
        &r,
    );
    assert_eq!(
        created.status,
        202,
        "{}",
        String::from_utf8_lossy(&created.body)
    );
    assert_eq!(*r.seen.borrow(), vec![dispatch::OPERATION_RESTORE_CREATE]);
    assert!(!created.audit_ref.is_empty());
    let v: serde_json::Value = serde_json::from_slice(&created.body).unwrap();
    assert_eq!(v["state"], "planned");
    let rd = v["restore_id"].as_str().unwrap().to_owned();
    assert_eq!(*fake.reads.borrow(), rt::plan_keys());
    assert_eq!(fake.writes.get(), 1);

    // 2. get: planned, the anchor's fingerprint only
    let r = relay(dispatch::OPERATION_RESTORES_GET);
    let g = cp005::get(
        &outer(
            dispatch::OPERATION_RESTORES_GET,
            String::new(),
            vec![("restore_id", rd.clone())],
            false,
        ),
        &r,
    );
    assert_eq!(g.status, 200);
    let gv: serde_json::Value = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(gv["state"], "planned");
    let fp: String = crate::recovery_methods::sha256(&der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(gv["trust_anchor_fingerprint"], fp.as_str());

    // 3. abort: 200 aborted with its T1 AuditRef, the namespace's slot freed
    let abort_req = |digest: u8| {
        let mut a = outer(
            dispatch::OPERATION_RESTORES_ABORT,
            String::new(),
            vec![("restore_id", rd.clone())],
            true,
        );
        let b = a.idempotency.as_mut().unwrap();
        b.binding_digest = vec![digest; 32];
        b.key_fingerprint = vec![digest; 8];
        a
    };
    let r = relay(dispatch::OPERATION_RESTORES_ABORT);
    let a = cp005::abort(&abort_req(0xE1), &r);
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert!(!a.audit_ref.is_empty());
    assert_eq!(*fake.head.borrow(), None);

    // 4. get: aborted
    let r = relay(dispatch::OPERATION_RESTORES_GET);
    let g = cp005::get(
        &outer(
            dispatch::OPERATION_RESTORES_GET,
            String::new(),
            vec![("restore_id", rd.clone())],
            false,
        ),
        &r,
    );
    let gv: serde_json::Value = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(gv["state"], "aborted");

    // 5. a second abort under a new key: terminal, 409, nothing written
    let writes = fake.writes.get();
    let r = relay(dispatch::OPERATION_RESTORES_ABORT);
    let again = cp005::abort(&abort_req(0xE2), &r);
    assert_eq!(again.status, 409);
    assert_eq!(rt::code_of(&again), "BAK_RESTORE_STATE_CONFLICT");
    assert_eq!(fake.writes.get(), writes);
    assert_eq!(fake.audits.borrow().len(), 2);
}

/// S4.18 T4-2 M3: validate, start and the widened abort end to end, in process, over the same rig as the T4-1c test
/// above: CP-005's REAL route handlers forward their one inner operation through the agent's binding to storage's REAL
/// handlers, which re-read the three `NXBK` objects and run the kernel's real V1-V6 check; CP-019 is scripted.
///
/// Flow: create → validate (200 validated, the three objects re-read, `bak.restore.validated`) → start (202 staging at
/// generation "1") → start under a new key (a resume: "2") → GET staging at "2" → (S4.18 T4-3a) 600 rows staged →
/// abort (200 aborted, the rows discarded in three steps, `discard_pending` false, the slot freed) → a second create
/// plans again; and the deny half: another tenant's validate and start are refused by CP-005 with
/// nothing forwarded and nothing read, and a start relayed inside the validate route is never sent.
#[test]
fn s418_t42_m3_validate_start_abort_through_cp005_and_storage() {
    use crate::scc_metadata::restores::{self, tests as rt};
    use nv_stx_cp_005_backup::restores as cp005;
    use nv_stx_cp_005_backup::route::{Forwarded, MetadataForward};
    use std::cell::RefCell;

    /// The agent's relay of one route's dispatch: only its own inner operation reaches storage.
    struct Relay<'a> {
        outer: &'static str,
        fake: &'a rt::Fake,
        seen: RefCell<Vec<String>>,
    }
    impl MetadataForward for Relay<'_> {
        fn forward(&self, inner: &DispatchRequest) -> Forwarded {
            self.seen.borrow_mut().push(inner.operation.clone());
            if !dispatch::inner_operation_allowed(self.outer, &inner.operation) {
                return Forwarded::NotSent;
            }
            let id = <[u8; 16]>::try_from(inner.request_id.as_slice()).unwrap();
            let mut e = crate::exec::entropy::OsEntropy::new();
            let now = 1_800_000_000_000_000_000;
            let f = self.fake;
            Forwarded::Answered(match inner.operation.as_str() {
                dispatch::OPERATION_RESTORE_CREATE => {
                    restores::create(f, &id, inner, rt::clock(), &mut e, now)
                }
                dispatch::OPERATION_RESTORE_GET => restores::get(f, &id, inner, rt::clock()),
                dispatch::OPERATION_RESTORE_ABORT => {
                    restores::abort(f, &id, inner, rt::clock(), &mut e, now)
                }
                dispatch::OPERATION_RESTORE_VALIDATE => {
                    restores::validate(f, &id, inner, rt::clock(), &mut e, now)
                }
                dispatch::OPERATION_RESTORE_START => {
                    // no recovery session here: the start's stage dispatch is d2's e2e (`stage::tests::e2e`)
                    restores::start(
                        f,
                        &std::sync::Arc::default(),
                        None,
                        &id,
                        inner,
                        rt::clock(),
                        &mut e,
                        now,
                    )
                }
                _ => return Forwarded::NotSent,
            })
        }
    }

    let op = rt::key();
    let der = rt::spki(&op);
    let fake = rt::Fake::new(rt::repository(&op, rt::TENANT));
    let relay = |outer| Relay {
        outer,
        fake: &fake,
        seen: RefCell::new(Vec::new()),
    };
    // the outer dispatch as the agent sends it, under its own key `k` when keyed
    let outer = |operation: &str, body: String, params: Vec<(&str, String)>, k: Option<u8>| {
        let mut r = rt::request(operation, body, 0xD1);
        r.authority = Some(dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Cluster as i32,
            id: vec![0x0C; 16],
        });
        r.path_params = params
            .into_iter()
            .map(|(name, value)| dispatch::PathParam {
                name: name.into(),
                value,
            })
            .collect();
        match k {
            // the real CP-019 keys a record by actor and key fingerprint, whatever the operation
            Some(k) => {
                let b = r.idempotency.as_mut().unwrap();
                b.binding_digest = vec![k; 32];
                b.key_fingerprint = vec![k; 8];
            }
            None => r.idempotency = None,
        }
        r
    };
    let body = format!(
        r#"{{"policy_id":"{}","selector":{{"latest":{{}}}},"target_mode":"replace","scope":"namespace","trust_anchor":"{}"}}"#,
        BackupPolicyId::from_bytes(rt::POLICY).unwrap().to_text(),
        nv_stx_cp_005_backup::trust_anchor::encode(&der),
    );
    let on = |operation: &'static str, rd: &str, k: u8| {
        outer(
            operation,
            String::new(),
            vec![("restore_id", rd.to_owned())],
            Some(k),
        )
    };
    let json = |r: &dispatch::DispatchResponse| -> serde_json::Value {
        serde_json::from_slice(&r.body).unwrap()
    };

    // 1. create: 202 planned
    let r = relay(dispatch::OPERATION_RESTORES_CREATE);
    let created = cp005::create(
        &outer(
            dispatch::OPERATION_RESTORES_CREATE,
            body.clone(),
            vec![],
            Some(0xC1),
        ),
        &r,
    );
    assert_eq!(
        created.status,
        202,
        "{}",
        String::from_utf8_lossy(&created.body)
    );
    let rd = json(&created)["restore_id"].as_str().unwrap().to_owned();
    fake.reads.borrow_mut().clear();

    // DENY: another tenant's validate and start; CP-005 refuses, nothing forwarded, nothing read or written
    let writes = fake.writes.get();
    for (route, f) in [
        (
            dispatch::OPERATION_RESTORES_VALIDATE,
            cp005::validate
                as fn(&DispatchRequest, &dyn MetadataForward) -> dispatch::DispatchResponse,
        ),
        (dispatch::OPERATION_RESTORES_START, cp005::start),
    ] {
        let r = relay(route);
        let mut foreign = on(route, &rd, 0x31);
        foreign.principal.as_mut().unwrap().home_tenant_id = vec![0x12; 16];
        assert_eq!(f(&foreign, &r).status, 404);
        assert!(r.seen.borrow().is_empty());
    }
    // DENY: a start relayed inside the validate route never reaches storage
    let r = relay(dispatch::OPERATION_RESTORES_VALIDATE);
    assert_ne!(
        cp005::start(&on(dispatch::OPERATION_RESTORES_START, &rd, 0x32), &r).status,
        202
    );
    assert_eq!(*r.seen.borrow(), vec![dispatch::OPERATION_RESTORE_START]);
    assert!(fake.reads.borrow().is_empty());
    assert_eq!(fake.writes.get(), writes);

    // 2. validate: 200 validated with its T1 AuditRef, exactly the three objects re-read
    let r = relay(dispatch::OPERATION_RESTORES_VALIDATE);
    let v = cp005::validate(&on(dispatch::OPERATION_RESTORES_VALIDATE, &rd, 0x21), &r);
    assert_eq!(v.status, 200, "{}", String::from_utf8_lossy(&v.body));
    assert_eq!(*r.seen.borrow(), vec![dispatch::OPERATION_RESTORE_VALIDATE]);
    assert!(!v.audit_ref.is_empty());
    assert_eq!(json(&v)["state"], "validated");
    assert_eq!(json(&v)["stage_generation"], "0");
    assert_eq!(*fake.reads.borrow(), rt::plan_keys());

    // 3. start: 202 staging at "1"; 4. a new key resumes at "2"
    let r = relay(dispatch::OPERATION_RESTORES_START);
    let s1 = cp005::start(&on(dispatch::OPERATION_RESTORES_START, &rd, 0x51), &r);
    assert_eq!(s1.status, 202, "{}", String::from_utf8_lossy(&s1.body));
    assert!(!s1.audit_ref.is_empty());
    assert_eq!(
        (
            json(&s1)["state"].as_str(),
            json(&s1)["stage_generation"].as_str()
        ),
        (Some("staging"), Some("1"))
    );
    let r = relay(dispatch::OPERATION_RESTORES_START);
    let s2 = cp005::start(&on(dispatch::OPERATION_RESTORES_START, &rd, 0x52), &r);
    assert_eq!(s2.status, 202);
    assert_eq!(json(&s2)["stage_generation"], "2");

    // 5. get: staging at "2"
    let r = relay(dispatch::OPERATION_RESTORES_GET);
    let g = cp005::get(
        &outer(
            dispatch::OPERATION_RESTORES_GET,
            String::new(),
            vec![("restore_id", rd.clone())],
            None,
        ),
        &r,
    );
    assert_eq!(g.status, 200);
    assert_eq!(
        (
            json(&g)["state"].as_str(),
            json(&g)["stage_generation"].as_str()
        ),
        (Some("staging"), Some("2"))
    );

    // (S4.18 T4-3a) generation 2 staged 600 rows in three batches (CP-019's stage_batch, scripted: the stage route is
    // T4-3d's)
    let id = fake.head.borrow().unwrap();
    fake.stage(id, 3, 600);

    // 6. abort from Staging: 200 aborted; (T4-3a, ruling Q5) the staged rows are discarded in three bounded steps after
    // the abort committed, the last one freeing the namespace's slot
    let r = relay(dispatch::OPERATION_RESTORES_ABORT);
    let a = cp005::abort(&on(dispatch::OPERATION_RESTORES_ABORT, &rd, 0xE1), &r);
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert_eq!(json(&a)["state"], "aborted");
    assert_eq!(json(&a)["discard_pending"], false);
    assert_eq!(fake.discards.borrow().len(), 3);
    assert_eq!(fake.staged.borrow()[&id], 0);
    assert_eq!(*fake.head.borrow(), None);
    let r = relay(dispatch::OPERATION_RESTORES_GET);
    let g = cp005::get(
        &outer(
            dispatch::OPERATION_RESTORES_GET,
            String::new(),
            vec![("restore_id", rd.clone())],
            None,
        ),
        &r,
    );
    assert_eq!(
        (
            json(&g)["state"].as_str(),
            json(&g)["discard_pending"].as_bool()
        ),
        (Some("aborted"), Some(false))
    );

    // 7. the freed slot takes a second create
    let r = relay(dispatch::OPERATION_RESTORES_CREATE);
    let again = cp005::create(
        &outer(
            dispatch::OPERATION_RESTORES_CREATE,
            body,
            vec![],
            Some(0xC2),
        ),
        &r,
    );
    assert_eq!(
        again.status,
        202,
        "{}",
        String::from_utf8_lossy(&again.body)
    );
    assert_eq!(json(&again)["state"], "planned");
    assert_ne!(json(&again)["restore_id"].as_str(), Some(rd.as_str()));
    // create, validate, two starts, abort and the second create: one T1 row each
    assert_eq!(fake.audits.borrow().len(), 6);
}

// ---- S4.18 T6-1a (WP-D3-18 task 6): CT-BAK-06, CP-005 killed at three points -------------------------------------
//
// Each test runs CP-005's REAL provider with the builder's `bak.builder.*` fault points (the `failpoints` feature of the
// dev edge) on a session to storage's REAL host methods over the real-writer port, as M3. A `Stop` hook shuts the
// provider's connection from inside the builder (a kill: nothing more is sent, nothing abandoned); a second provider
// instance on the same socket, after the session's own redial, is the resumed CP-005. Every test arms its own attempt
// (the points are process-global and keyed by attempt), so a parallel builder test never sees one fire.

/// The resume label (D-1, the SEAM-24 owner's ruling, 21 November 2026): `BuildCheckpoint` carries no builder fence and
/// CP-005 opens at fence 0 (`providers/cp-005-backup/src/builder.rs` `build`), so a resume runs at the ticket's fence.
const RESUME: &str = "same-fence resume; fence+1 needs the CP-019 builder-lease take (owed)";

/// The fault-point rigs run one at a time (each holds a real session and a provider thread).
static RIGS: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    RIGS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Disarms the attempt's builder points when the test ends, pass or fail.
struct Disarm([u8; 16]);

impl Drop for Disarm {
    fn drop(&mut self) {
        fp::disarm(self.0);
    }
}

/// CP-005's real `serve_one` on one accepted connection of `l`, its connection kept in `conn` (the kill shuts it).
fn serve_killable(
    l: UnixListener,
    uid: u32,
    conn: Arc<Mutex<Option<UnixStream>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        *conn.lock().unwrap() = Some(c.try_clone().unwrap());
        serve_one(
            &mut c,
            &ProviderConfig {
                release_digest: RELEASE.0,
                host_uid: uid,
                agent_uid: uid.wrapping_add(1),
            },
        );
    })
}

/// (S4.18 T6-1b) Every host method CP-005 called on the session, in order: its body and its answer's code (`None` for
/// an answer). The wire-side record of what CP-005 sent (no proposal made, how many puts), independent of the port.
struct Logged {
    inner: Arc<Methods>,
    log: Mutex<Vec<HostCall>>,
}

/// One host call: (method, body, answer code; `None` for an answer).
type HostCall = (u16, Vec<u8>, Option<ErrorCode>);

impl RecoveryMethods for Logged {
    fn handle(&self, method: u16, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let r = self.inner.handle(method, body);
        self.log
            .lock()
            .unwrap()
            .push((method, body.to_vec(), r.as_ref().err().copied()));
        r
    }
}

/// One session, one provider instance at a time, and the kernel's ticket `t` opened on the policy.
struct Rig {
    methods: Arc<Methods>,
    logged: Arc<Logged>,
    host: Option<RecoveryHost>,
    provider: Option<std::thread::JoinHandle<()>>,
    conn: Arc<Mutex<Option<UnixStream>>>,
    dir: PathBuf,
    sock: PathBuf,
    uid: u32,
    leaf: Vec<u8>,
    t: CheckpointTicket,
    ops: std::sync::atomic::AtomicU64,
}

impl Rig {
    fn new(tag: &str, attempt: [u8; 16]) -> Self {
        let s = *home_ctx().scope();
        let runs = BackupRuns::default();
        let (leaf, _, sealer, _) = rm::leaf();
        let real = Real::in_memory(&format!("t61-{tag}"));
        let t = CheckpointTicket {
            attempt: BackupAttemptId::from_bytes(attempt).unwrap(),
            ..rm::ticket(s)
        };
        real.reopen(&t);
        runs.opened(rm::policy(), s, NamespaceEpoch::new(1).unwrap());
        let methods = Arc::new(StorageRecoveryMethods::new(
            runs.attempts(),
            real,
            RELEASE,
            Some(Arc::new(sealer)),
        ));
        let dir = tmp(&format!("t61{tag}"));
        let uid = own_uid(&dir);
        let sock = dir.join("nvpv.sock");
        let conn = Arc::new(Mutex::new(None));
        let provider = serve_killable(UnixListener::bind(&sock).unwrap(), uid, Arc::clone(&conn));
        let cfg = RecoveryProviderConfig {
            socket: sock.clone(),
            release_digest: RELEASE.0,
            provider_uid: uid,
        };
        let logged = Arc::new(Logged {
            inner: Arc::clone(&methods),
            log: Mutex::new(Vec::new()),
        });
        let host = RecoveryHost::start_serving(
            Some(&cfg),
            Some(Arc::clone(&logged) as Arc<dyn RecoveryMethods>),
        )
        .expect("a session thread");
        let rig = Self {
            methods,
            logged,
            host: Some(host),
            provider: Some(provider),
            conn,
            dir,
            sock,
            uid,
            leaf,
            t,
            ops: std::sync::atomic::AtomicU64::new(0),
        };
        rig.until(|s| s == SessionState::Open, "the session never opened");
        rig
    }

    fn host(&self) -> &RecoveryHost {
        self.host.as_ref().unwrap()
    }

    fn w(&self) -> &Real<Refuse> {
        &self.methods.writer
    }

    fn until(&self, want: impl Fn(SessionState) -> bool, what: &str) {
        let until = Instant::now() + WITHIN;
        while !want(self.host().state()) {
            assert!(Instant::now() < until, "{what}: {:?}", self.host().state());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The kernel's `BuildCheckpoint` on the session, as the create's start sends it.
    fn build(&self) -> Result<DispatchReply, ChannelError> {
        let n = self.ops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = nv_stx_backup::wire::BuildCheckpointRequest {
            policy: rm::POLICY.to_vec(),
            policy_generation: 1,
            force_full: false,
            operation_id: vec![0x0B; 16],
        };
        let ids = DispatchIds::new(
            ReconcileRef::Operation {
                operation_id: 0x7610 + u128::from(n),
            },
            [0; 32],
        )
        .unwrap();
        self.host()
            .build_checkpoint(&prost::Message::encode_to_vec(&body), ids, WITHIN)
    }

    /// The kill: the provider's connection shut from inside its builder.
    fn kill(&self) -> fp::Hook {
        let conn = Arc::clone(&self.conn);
        Arc::new(move || {
            if let Some(c) = conn.lock().unwrap().as_ref() {
                let _ = c.shutdown(std::net::Shutdown::Both);
            }
        })
    }

    /// A new provider instance on the same socket; the session's own redial reaches it.
    fn restart(&mut self) {
        self.provider.take().unwrap().join().unwrap();
        self.until(
            |s| s != SessionState::Open,
            "the session never saw the kill",
        );
        let _ = std::fs::remove_file(&self.sock);
        let l = UnixListener::bind(&self.sock).unwrap();
        self.provider = Some(serve_killable(l, self.uid, Arc::clone(&self.conn)));
        self.until(|s| s == SessionState::Open, "the session never reopened");
    }

    /// (S4.18 T6-1b) The calls of `method` CP-005 made, in order: (body, answer code).
    fn calls(&self, method: u16) -> Vec<(Vec<u8>, Option<ErrorCode>)> {
        self.logged
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _, _)| *m == method)
            .map(|(_, b, c)| (b.clone(), *c))
            .collect()
    }

    /// (S4.18 T6-1b) The kernel's next ticket after this one ended: a new attempt, checkpoint and lease, `ts` past the
    /// first barrier, opened as CP-019's open writes it (none may be open).
    fn next_ticket(&self, tag: u8, ts: u64) -> CheckpointTicket {
        let t = CheckpointTicket {
            attempt: BackupAttemptId::from_bytes([tag; 16]).unwrap(),
            checkpoint_id: CheckpointId::from_bytes([tag ^ 0x5A; 16]).unwrap(),
            snapshot_lease: MvccLeaseId::from_bytes([tag ^ 0x0F; 16]).unwrap(),
            barrier: nv_stx_backup::barrier::BarrierVector {
                barrier_ts: self.t.barrier.barrier_ts + ts,
                ..self.t.barrier.clone()
            },
            ..self.t.clone()
        };
        self.w().open_next(&t);
        t
    }

    /// (S4.18 T6-1b) Checkpoint `ck`'s manifest (seq 1) as the kernel reads it back is the one CP-005 sent.
    fn manifest_reads_back(&self, ck: CheckpointId) {
        let w = self.w();
        let key = manifest_key(1, &ck);
        let binding = w.binding.lock().unwrap().clone().unwrap();
        let sent = w
            .sent
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .expect("the manifest");
        assert_eq!(w.read_stored(&binding, &key).unwrap(), Some(sent));
    }

    /// (S4.18 T6-1b) The abandons the port recorded (the kernel's and CP-005's that reached CP-019).
    fn abandons(&self) -> Vec<String> {
        self.w()
            .fake()
            .writes()
            .into_iter()
            .filter(|w| w.starts_with("abandon"))
            .collect()
    }

    fn accepts(&self) -> usize {
        self.w()
            .fake()
            .writes()
            .iter()
            .filter(|w| *w == "accept")
            .count()
    }

    fn nothing_accepted(&self, what: &str) {
        let writes = self.w().fake().writes();
        assert!(!writes.iter().any(|w| w == "accept"), "{what}: {writes:?}");
        assert_eq!(self.w().fake().accepted(), None, "{what}");
        let state = self.w().backup_state().expect("the BackupState row");
        assert!(state.accepted.is_none(), "{what}: accepted moved");
    }

    /// The seal the kernel stored reads back as the acceptance of checkpoint `ck` at seq 1, signed by the storage
    /// leaf.
    fn sealed(&self, ck: CheckpointId) {
        let w = self.w();
        let binding = w.binding.lock().unwrap().clone().expect("a put");
        let seal = w
            .read_stored(&binding, rm::SEAL)
            .unwrap()
            .expect("the seal");
        let c = nv_stx_backup::container::decode(&seal, &crate::recovery_methods::sha256).unwrap();
        assert_eq!(c.header.kind, nv_stx_backup::container::ObjectKind::Seal);
        let acc =
            <nv_stx_backup::wire::Acceptance as prost::Message>::decode(c.body.as_slice()).unwrap();
        assert_eq!(
            (acc.checkpoint_id.as_slice(), acc.seq),
            (ck.as_bytes().as_slice(), 1)
        );
        assert!(rm::verifies(
            &self.leaf,
            &nv_stx_backup::manifest::seal_signing_input(&acc),
            &acc.signature
        ));
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        drop(self.host.take());
        if let Some(p) = self.provider.take() {
            let _ = p.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn answered(r: &Result<DispatchReply, ChannelError>) -> bool {
    matches!(r, Ok(x) if x.status.is_empty())
}

/// Rows 1a and 1b: killed at `point`, then resumed by a new instance at the same fence.
fn killed_then_resumed(point: Failpoint, tag: &str, attempt: [u8; 16]) {
    let _s = serial();
    let mut rig = Rig::new(tag, attempt);
    let _g = Disarm(attempt);
    fp::arm(attempt, point, Action::Stop(rig.kill()), 1);

    // DENY: the build dies at the point; nothing is accepted and nothing abandoned (a killed CP-005 leaves `accepted`
    // as it was, SEAM-24 INV-BAK-02); the ticket stays open for the resume
    let r = rig.build();
    assert!(!answered(&r), "{r:?}");
    assert_eq!(fp::remaining(attempt, point), 0, "the point fired");
    rig.nothing_accepted(point.name());
    let writes = rig.w().fake().writes();
    assert!(
        !writes.iter().any(|w| w.starts_with("abandon")),
        "{writes:?}"
    );
    let state = rig.w().backup_state().unwrap();
    assert!(state.open.is_some(), "the ticket stays open");
    let first: Vec<String> = rig
        .w()
        .answers
        .lock()
        .unwrap()
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(
        first.iter().any(|k| k == rm::MF),
        point == Failpoint::AfterManifest,
        "{first:?}"
    );

    // ALLOW (same-fence resume; fence+1 needs the CP-019 builder-lease take (owed)): a new CP-005 instance re-runs the
    // kernel's build on the same open ticket; every object the killed instance put is replayed byte for byte, and the
    // kernel accepts exactly once
    rig.restart();
    let r = rig.build().expect("dispatched on the new session");
    assert_eq!(r.status, "", "{RESUME}");
    assert_eq!(rig.accepts(), 1, "{RESUME}");
    assert!(rig.w().fake().accepted().is_some(), "{RESUME}");
    let answers = rig.w().answers.lock().unwrap().clone();
    let resumed = &answers[first.len()..];
    for k in &first {
        assert!(
            resumed.iter().any(|(a, replayed)| a == k && *replayed),
            "{k} replayed: {resumed:?}"
        );
    }
    rig.sealed(rig.t.checkpoint_id);
    let w = rig.w();
    let binding = w.binding.lock().unwrap().clone().unwrap();
    let sent = w
        .sent
        .lock()
        .unwrap()
        .get(rm::MF)
        .cloned()
        .expect("the manifest");
    assert_eq!(w.read_stored(&binding, rm::MF).unwrap(), Some(sent));
}

/// CT-BAK-06 row 1a (SEAM-24 INV-BAK-02): CP-005 killed after the data puts (`bak.builder.after_data`). DENY: nothing is
/// accepted or abandoned. ALLOW (same-fence resume; fence+1 needs the CP-019 builder-lease take (owed)): a new instance
/// resumes to one acceptance, the parts replayed, the seal verifying and the manifest reading back as sent.
#[test]
fn ct_bak_06_1a_killed_after_data_accepts_nothing_and_a_new_instance_resumes_to_one_acceptance() {
    killed_then_resumed(Failpoint::AfterData, "1a", [0x1A; 16]);
}

/// CT-BAK-06 row 1b (SEAM-24 INV-BAK-02): killed after the signed manifest is put (`bak.builder.after_manifest`). DENY:
/// nothing is accepted or abandoned. ALLOW (same-fence resume; fence+1 needs the CP-019 builder-lease take (owed)): the
/// parts and the manifest replay (the attempt's `SignManifest` answers the same trailer) and the kernel accepts once.
#[test]
fn ct_bak_06_1b_killed_after_the_manifest_accepts_nothing_and_a_new_instance_resumes_to_one_acceptance()
 {
    killed_then_resumed(Failpoint::AfterManifest, "1b", [0x1B; 16]);
}

/// CT-BAK-06 row 1c (SEAM-24 INV-BAK-01, INV-BAK-04): killed after the proposal is sent (`bak.builder.after_propose`).
/// ALLOW: the kernel's one acceptance stands (sealed, `accepted` at the sequence). DENY: the resumed instance gets no
/// second acceptance: the A-commit closed the ticket, so its open is concealed.
#[test]
fn ct_bak_06_1c_killed_after_the_proposal_the_acceptance_stands_once_and_a_resume_finds_it_closed()
{
    let _s = serial();
    let attempt = [0x1C; 16];
    let mut rig = Rig::new("1c", attempt);
    let _g = Disarm(attempt);
    fp::arm(
        attempt,
        Failpoint::AfterPropose,
        Action::Stop(rig.kill()),
        1,
    );
    let r = rig.build();
    assert!(!answered(&r), "the killed instance answered nothing: {r:?}");
    assert_eq!(fp::remaining(attempt, Failpoint::AfterPropose), 0);
    // ALLOW: accepted once, by the kernel, before the kill
    assert_eq!(rig.accepts(), 1);
    let state = rig.w().backup_state().unwrap();
    assert_eq!(state.accepted.map(|a| a.seq), Some(1));
    assert!(state.open.is_none(), "the A-commit closed the ticket");
    rig.sealed(rig.t.checkpoint_id);
    // DENY: the resume opens nothing and accepts nothing more
    rig.restart();
    let r = rig.build().expect("dispatched on the new session");
    assert_eq!(r.status, "ERR_CONCEALED_NOT_FOUND");
    assert_eq!(rig.accepts(), 1, "no second acceptance");
}

/// CT-BAK-06 row 1d (SEAM-24 INV-BAK-05): killed after the data, and the snapshot lease is fenced before the resume.
/// DENY: the resumed build's snapshot read is `BAK_SNAPSHOT_FENCED` (registered, S4.18 T6-1b) and nothing is accepted:
/// an expired lease is never continued. (T6-1b, ruling D-3a) The kernel abandons that attempt itself (its Checkpoint row
/// `Abandoned` with the code, the ticket closed), so the next ticket opens with none open, as CP-019's open requires.
/// ALLOW: the kernel's new attempt on a new lease (a new checkpoint at the same sequence) is built and accepted once.
#[test]
fn ct_bak_06_1d_a_fenced_lease_is_never_continued_and_a_new_attempt_on_a_new_lease_is_accepted() {
    let _s = serial();
    let attempt = [0x1D; 16];
    let mut rig = Rig::new("1d", attempt);
    let _g = Disarm(attempt);
    fp::arm(attempt, Failpoint::AfterData, Action::Stop(rig.kill()), 1);
    assert!(!answered(&rig.build()));
    rig.nothing_accepted("killed");
    rig.w().fake().fence_lease(rig.t.snapshot_lease);
    rig.restart();
    // DENY
    let r = rig.build().expect("dispatched on the new session");
    assert_eq!(
        nv_stx_backup::proposal::BakCode::SnapshotFenced.name(),
        "BAK_SNAPSHOT_FENCED"
    );
    assert_eq!(r.status, "BAK_SNAPSHOT_FENCED");
    rig.nothing_accepted("fenced lease");
    // (T6-1b D-3a) the kernel's own abandon, in place of a hand reopen over the open ticket
    assert_eq!(rig.abandons(), ["abandon BAK_SNAPSHOT_FENCED"]);
    let row = rig.w().checkpoint(rig.t.checkpoint_id).unwrap();
    assert_eq!(
        (row.state, row.code.as_str()),
        (CheckpointState::Abandoned as i32, "BAK_SNAPSHOT_FENCED")
    );
    assert!(rig.w().backup_state().unwrap().open.is_none());
    // ALLOW: the kernel's next ticket: a new attempt, checkpoint and lease (open_next: none is open)
    let t2 = CheckpointTicket {
        attempt: BackupAttemptId::from_bytes([0x2D; 16]).unwrap(),
        checkpoint_id: CheckpointId::from_bytes([0xC6; 16]).unwrap(),
        snapshot_lease: MvccLeaseId::from_bytes([0x2E; 16]).unwrap(),
        ..rig.t.clone()
    };
    rig.w().open_next(&t2);
    let r = rig.build().expect("dispatched");
    assert_eq!(r.status, "");
    assert_eq!(rig.accepts(), 1);
    rig.sealed(t2.checkpoint_id);
}

/// CT-BAK-06 row 1e (SEAM-24 INV-BAK-02): the builder fence moves mid-attempt. DENY: the proposal of the stale fence is
/// refused (`ERR_REVISION_CONFLICT`) and nothing is accepted; a ticket at fence 1 is not opened by CP-005's fence-0
/// open. ALLOW: none on main (D-1): `BuildCheckpoint` carries no builder fence and CP-005 opens at fence 0, so a builder
/// at fence 1 has no path (it needs the CP-019 builder-lease take, owed).
#[test]
fn ct_bak_06_1e_a_stale_builder_fence_is_refused_and_accepts_nothing() {
    let _s = serial();
    let attempt = [0x1E; 16];
    let rig = Rig::new("1e", attempt);
    let _g = Disarm(attempt);
    let m = Arc::clone(&rig.methods);
    fp::arm(
        attempt,
        Failpoint::AfterData,
        Action::Continue(Arc::new(move || m.writer.fake().set_fence(1))),
        1,
    );
    let r = rig.build().expect("dispatched");
    assert_eq!(fp::remaining(attempt, Failpoint::AfterData), 0);
    assert_eq!(r.status, "ERR_REVISION_CONFLICT");
    rig.nothing_accepted("stale fence");
    // the kernel's next ticket at fence 1: CP-005's open names fence 0 and adopts nothing
    let t1 = CheckpointTicket {
        attempt: BackupAttemptId::from_bytes([0x3E; 16]).unwrap(),
        checkpoint_id: CheckpointId::from_bytes([0xC7; 16]).unwrap(),
        builder_fence: 1,
        ..rig.t.clone()
    };
    rig.w().reopen(&t1);
    let r = rig.build().expect("dispatched");
    assert_eq!(r.status, "ERR_REVISION_CONFLICT");
    rig.nothing_accepted("fence-0 open of a fence-1 ticket");
    // D-1 (residual, no ALLOW on main): a builder at fence 1 needs the CP-019 builder-lease take (owed)
}

// ---- S4.18 T6-1b (WP-D3-18 task 6): destination outage, fenced snapshot lease, ambiguous acceptance ---------------
//
// The same rig as T6-1a: CP-005's REAL provider and builder on a session to storage's REAL host methods over the
// real-writer port. The destination fault is storage's `bak.destination.put` (cfg(test), at the 0x0219 call site
// after the binding check, before the writer), keyed by attempt like the builder's points. Every host call CP-005 makes
// is recorded on the session side ([`Logged`]), which is how "no proposal was made" is read.

/// Disarms the attempt's `bak.destination.put` when the test ends, pass or fail.
struct DisarmPut([u8; 16]);

impl Drop for DisarmPut {
    fn drop(&mut self) {
        crate::recovery_methods::failpoints::disarm(self.0);
    }
}

/// T6-1 row 2 (SEAM-24 §6.2 "destination down or slow", INV-BAK-01; CT-BAK-18 part; the owner's ruling D-2). DENY: the
/// destination refuses every put (`ERR_DEPENDENCY_UNAVAILABLE`, class `backoff`, through `bak.destination.put`): CP-005
/// retries the same put with backoff, exactly `1 + PUT_RETRIES` times, inside the ticket's deadline and the dispatch
/// budget; then it abandons, and no manifest is signed or put and no proposal is made; `accepted` does not move (the
/// lag grows) and nothing reached the repository. ALLOW: after the outage, the kernel's next ticket is built, accepted
/// once, sealed, and its manifest reads back as sent.
#[test]
fn t6_2_a_destination_outage_retries_inside_the_deadline_proposes_nothing_and_the_next_ticket_completes()
 {
    use crate::recovery_methods::failpoints::{self as dfp, DestPut};
    use nv_stx_backup::recovery_family::{
        PROPOSE_CHECKPOINT, PUT_REPOSITORY_OBJECT, SIGN_MANIFEST,
    };
    use nv_stx_cp_005_backup::builder::{PUT_RETRIES, retry_wait};
    let _s = serial();
    let attempt = [0x2A; 16];
    let rig = Rig::new("2a", attempt);
    let _g = DisarmPut(attempt);
    let unavailable = nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE;
    let tries = 1 + PUT_RETRIES;
    // the outage outlasts the budget by one put: the hit left over shows the count is bounded
    dfp::arm(attempt, DestPut::Error(unavailable), tries + 1);
    let before = rig.w().backup_state().unwrap().accepted;
    let started = Instant::now();
    let r = rig.build().expect("dispatched");
    let took = started.elapsed();

    // DENY
    assert_eq!(r.status, "ERR_DEPENDENCY_UNAVAILABLE");
    assert_eq!(dfp::remaining(attempt), 1, "exactly {tries} puts");
    let puts = rig.calls(PUT_REPOSITORY_OBJECT);
    assert_eq!(puts.len(), tries as usize);
    assert!(
        puts.iter()
            .all(|(b, code)| *b == puts[0].0 && *code == Some(unavailable)),
        "the same put each time, each refused"
    );
    let waited: Duration = (0..PUT_RETRIES).map(retry_wait).sum();
    assert!(took >= waited, "backoff between retries: {took:?}");
    assert!(
        took < nv_stx_cp_019_tikv_metadata::backup_ticket::TICKET_LEASE_TTL && took < WITHIN,
        "inside the ticket's deadline and the dispatch budget: {took:?}"
    );
    assert!(rig.calls(SIGN_MANIFEST).is_empty(), "no manifest");
    assert!(rig.calls(PROPOSE_CHECKPOINT).is_empty(), "no proposal");
    rig.nothing_accepted("outage");
    assert_eq!(
        rig.w().backup_state().unwrap().accepted,
        before,
        "lag grows"
    );
    assert!(rig.w().sent.lock().unwrap().is_empty(), "nothing stored");
    // CP-005 abandoned its attempt (AbandonCheckpoint, ERR_CANCELLED): the row Abandoned and the ticket closed
    let row = rig.w().checkpoint(rig.t.checkpoint_id).unwrap();
    assert_eq!(
        (row.state, row.code.as_str()),
        (CheckpointState::Abandoned as i32, "ERR_CANCELLED")
    );
    assert!(rig.w().backup_state().unwrap().open.is_none());

    // ALLOW: the destination is back; the kernel's next ticket completes
    let t2 = rig.next_ticket(0x2B, 1);
    let r = rig.build().expect("dispatched");
    assert_eq!(r.status, "", "after the outage");
    assert_eq!(rig.accepts(), 1);
    rig.sealed(t2.checkpoint_id);
    rig.manifest_reads_back(t2.checkpoint_id);
}

/// T6-1 row 2, the ruling's own pair (D-2; SEAM-24 §6.2, INV-BAK-01). ALLOW: one transient destination refusal of the
/// first put, and CP-005 retries the identical put in the same dispatch: the checkpoint is accepted once and sealed,
/// nothing abandoned. DENY (paired, the kernel side): the refused put stored nothing, and the proposal names only
/// objects the kernel stored (A9 reads the manifest back; A8 and A13 hold every receipt to what was put).
#[test]
fn t6_2_b_one_transient_put_refusal_is_retried_in_the_same_dispatch_and_accepted_once() {
    use crate::recovery_methods::failpoints::{self as dfp, DestPut};
    use nv_stx_backup::recovery_family::{ABANDON_CHECKPOINT, PUT_REPOSITORY_OBJECT};
    let _s = serial();
    let attempt = [0x2D; 16];
    let rig = Rig::new("2b", attempt);
    let _g = DisarmPut(attempt);
    let unavailable = nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE;
    dfp::arm(attempt, DestPut::Error(unavailable), 1);
    let r = rig.build().expect("dispatched");
    assert_eq!(r.status, "");
    assert_eq!(dfp::remaining(attempt), 0);
    let puts = rig.calls(PUT_REPOSITORY_OBJECT);
    assert_eq!(puts[0].1, Some(unavailable), "the first put refused");
    assert_eq!(
        (&puts[1].0, puts[1].1),
        (&puts[0].0, None),
        "then the same put stored"
    );
    assert!(rig.calls(ABANDON_CHECKPOINT).is_empty());
    assert_eq!(rig.accepts(), 1);
    rig.sealed(rig.t.checkpoint_id);
    rig.manifest_reads_back(rig.t.checkpoint_id);
    // every key the kernel answered a receipt for is stored, and was stored once (the refusal wrote nothing)
    let answers = rig.w().answers.lock().unwrap().clone();
    let first = &answers[0];
    assert!(
        !first.1,
        "the retried put is the first write of its key: {answers:?}"
    );
    let sent = rig.w().sent.lock().unwrap().clone();
    assert!(answers.iter().all(|(k, _)| sent.contains_key(k)));
}

/// T6-1 row 3 (SEAM-24 §6.2 "snapshot lease fenced", INV-BAK-05; CT-BAK-06; the owner's ruling D-3a and the
/// `BAK_SNAPSHOT_FENCED` registration). The lease is fenced mid-attempt, after the data and before the manifest. DENY:
/// the proposal is refused `BAK_SNAPSHOT_FENCED` (A4) and nothing is accepted; the kernel abandons the attempt itself
/// with that code (its Checkpoint row `Abandoned`, the ticket closed) before forgetting it, so CP-005's own abandon
/// finds nothing; a new build of the policy is never continued from a newer snapshot: it opens nothing and reads no
/// snapshot. ALLOW: the kernel's next ticket, at a new barrier on a new lease, is built and accepted once.
#[test]
fn t6_3_a_lease_fenced_mid_attempt_is_abandoned_by_the_kernel_and_never_continued() {
    use nv_stx_backup::recovery_family::{ABANDON_CHECKPOINT, PROPOSE_CHECKPOINT, READ_SNAPSHOT};
    let _s = serial();
    let attempt = [0x3A; 16];
    let rig = Rig::new("3a", attempt);
    let _g = Disarm(attempt);
    let m = Arc::clone(&rig.methods);
    let lease = rig.t.snapshot_lease;
    fp::arm(
        attempt,
        Failpoint::AfterData,
        Action::Continue(Arc::new(move || m.writer.fake().fence_lease(lease))),
        1,
    );
    let r = rig.build().expect("dispatched");
    assert_eq!(fp::remaining(attempt, Failpoint::AfterData), 0);

    // DENY
    let fenced = nv_stx_errors::bak::BAK_SNAPSHOT_FENCED;
    assert_eq!(r.status, "BAK_SNAPSHOT_FENCED");
    assert_eq!(fenced.name(), Some("BAK_SNAPSHOT_FENCED"));
    rig.nothing_accepted("fenced lease");
    let proposals = rig.calls(PROPOSE_CHECKPOINT);
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].1, Some(fenced));
    // D-3a: the kernel's abandon, with the code; CP-005's AbandonCheckpoint after it finds the attempt gone
    assert_eq!(rig.abandons(), ["abandon BAK_SNAPSHOT_FENCED"]);
    let row = rig.w().checkpoint(rig.t.checkpoint_id).unwrap();
    assert_eq!(
        (row.state, row.code.as_str()),
        (CheckpointState::Abandoned as i32, "BAK_SNAPSHOT_FENCED")
    );
    assert!(rig.w().backup_state().unwrap().open.is_none());
    let cp005 = rig.calls(ABANDON_CHECKPOINT);
    assert_eq!(cp005.len(), 1);
    assert_eq!(
        cp005[0].1,
        Some(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND)
    );
    // never continued: the policy's next build opens nothing and reads no snapshot
    let reads = rig.calls(READ_SNAPSHOT).len();
    let r = rig.build().expect("dispatched");
    assert_eq!(r.status, "ERR_CONCEALED_NOT_FOUND");
    assert_eq!(rig.calls(READ_SNAPSHOT).len(), reads);
    rig.nothing_accepted("after the fenced attempt");

    // ALLOW: a new ticket at a new barrier on a new lease
    let t2 = rig.next_ticket(0x3B, 1);
    assert_ne!(t2.snapshot_lease, rig.t.snapshot_lease);
    assert!(t2.barrier.barrier_ts > rig.t.barrier.barrier_ts);
    let r = rig.build().expect("dispatched");
    assert_eq!(r.status, "");
    assert_eq!(rig.accepts(), 1);
    rig.sealed(t2.checkpoint_id);
}

/// T6-1 row 4 (SEAM-24 §6.2 "ambiguous acceptance", INV-BAK-04; the owner's ruling D-2 for CP-005's retry). The
/// kernel commits the acceptance and its answer is dropped (`bak.builder.after_propose`, `DropReply`). ALLOW: CP-005
/// resends the identical proposal and the kernel answers it from its committed state: the build answers the
/// acceptance of this checkpoint, whose manifest digest is the one `BackupState.accepted` holds (read as CP-005 would).
/// DENY: one acceptance and one seal only; nothing abandoned.
#[test]
fn t6_4_a_a_dropped_acceptance_answer_is_resolved_by_an_identical_resend_and_accepted_once() {
    use nv_stx_backup::recovery_family::{ABANDON_CHECKPOINT, PROPOSE_CHECKPOINT};
    let _s = serial();
    let attempt = [0x4A; 16];
    let rig = Rig::new("4a", attempt);
    let _g = Disarm(attempt);
    fp::arm(attempt, Failpoint::AfterPropose, Action::DropReply, 1);
    let r = rig.build().expect("dispatched");
    assert_eq!(fp::remaining(attempt, Failpoint::AfterPropose), 0);

    // ALLOW
    assert_eq!(r.status, "");
    let acc =
        <nv_stx_backup::wire::Acceptance as prost::Message>::decode(r.body.as_slice()).unwrap();
    assert_eq!(
        (acc.checkpoint_id.as_slice(), acc.seq),
        (rig.t.checkpoint_id.as_bytes().as_slice(), 1)
    );
    let state = rig.w().backup_state().unwrap();
    assert_eq!(state.accepted.as_ref().map(|a| a.seq), Some(1));
    assert!(state.open.is_none());
    assert_eq!(
        Some(acc.manifest_digest.as_slice()),
        rig.w().fake().accepted().as_ref().map(<[u8; 32]>::as_slice),
        "the A-commit's manifest digest"
    );
    let proposals = rig.calls(PROPOSE_CHECKPOINT);
    assert_eq!(proposals.len(), 2, "the proposal and one resend");
    assert_eq!(proposals[0].0, proposals[1].0, "the resend is identical");
    assert!(proposals.iter().all(|(_, code)| code.is_none()));
    assert_eq!(fp::take_dropped(attempt), Some(proposals[0].0.clone()));

    // DENY
    assert_eq!(rig.accepts(), 1, "accepted once");
    let seals = rig
        .w()
        .answers
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| k == rm::SEAL)
        .count();
    assert_eq!(seals, 1, "sealed once");
    assert!(rig.calls(ABANDON_CHECKPOINT).is_empty());
    assert!(rig.abandons().is_empty());
    rig.sealed(rig.t.checkpoint_id);
}

/// T6-1 row 4, the exhausted case (INV-BAK-04, D-5). Every answer of the proposal and its resends is dropped. DENY: the
/// build is `ERR_OUTCOME_UNKNOWN`, nothing is abandoned (the kernel committed once), and a proposal of the same
/// checkpoint with another manifest digest is no replay: it is refused and accepts nothing. ALLOW: CP-005's later replay
/// of the kept proposal is answered with the kernel's committed acceptance (the stored seal's), accepting nothing more:
/// acceptance is idempotent by (checkpoint_id, manifest_digest).
#[test]
fn t6_4_b_with_every_acceptance_answer_dropped_nothing_is_abandoned_and_a_replay_accepts_nothing_more()
 {
    use nv_stx_backup::recovery_family::{ABANDON_CHECKPOINT, PROPOSE_CHECKPOINT};
    use nv_stx_cp_005_backup::builder::PROPOSE_RESENDS;
    let _s = serial();
    let attempt = [0x4B; 16];
    let rig = Rig::new("4b", attempt);
    let _g = Disarm(attempt);
    fp::arm(
        attempt,
        Failpoint::AfterPropose,
        Action::DropReply,
        1 + PROPOSE_RESENDS,
    );
    let r = rig.build().expect("dispatched");

    // DENY
    assert_eq!(r.status, "ERR_OUTCOME_UNKNOWN");
    assert_eq!(rig.accepts(), 1, "committed once");
    assert_eq!(
        rig.w().backup_state().unwrap().accepted.map(|a| a.seq),
        Some(1)
    );
    let proposals = rig.calls(PROPOSE_CHECKPOINT);
    assert_eq!(proposals.len(), 1 + PROPOSE_RESENDS as usize);
    assert!(
        proposals
            .iter()
            .all(|(b, c)| *b == proposals[0].0 && c.is_none())
    );
    assert!(
        rig.calls(ABANDON_CHECKPOINT).is_empty(),
        "nothing abandoned"
    );
    assert!(rig.abandons().is_empty());
    let kept = fp::take_dropped(attempt).expect("the kept proposal");
    assert_eq!(kept, proposals[0].0);
    let mut other =
        <nv_stx_backup::wire::Proposal as prost::Message>::decode(kept.as_slice()).unwrap();
    other.manifest.as_mut().unwrap().sha256[0] ^= 1;
    assert_eq!(
        rig.methods
            .handle(PROPOSE_CHECKPOINT, &prost::Message::encode_to_vec(&other)),
        Err(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(rig.accepts(), 1);

    // ALLOW: the replay answers the committed acceptance, the stored seal's body
    let again = rig.methods.handle(PROPOSE_CHECKPOINT, &kept).unwrap();
    let w = rig.w();
    let binding = w.binding.lock().unwrap().clone().unwrap();
    let seal = w
        .read_stored(&binding, rm::SEAL)
        .unwrap()
        .expect("the seal");
    let c = nv_stx_backup::container::decode(&seal, &crate::recovery_methods::sha256).unwrap();
    assert_eq!(again, c.body);
    assert_eq!(rig.accepts(), 1, "the replay accepts nothing more");
    rig.sealed(rig.t.checkpoint_id);
}
