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
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nv_stx_backup::verify::{
    DESCRIPTOR_KEY, RepositoryReport, RepositoryScope, TrustAnchor, manifest_key,
    verify_repository_object, verify_seal, verify_sealed_manifest,
};
use nv_stx_cp_005_backup::provider::{ProviderConfig, serve_one};
use nv_stx_cp_019_tikv_metadata::backup_ticket::{
    OpenFacts, OpenedTicket, TicketOpen, TicketRequest,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{CheckpointAsk, PolicyAsk};
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_accept::RELEASE;
use nv_stx_errors::ErrorCode;
use nv_stx_metadata::authority::{
    CheckpointKey, MdError, MetadataScope, OutboxPosition, Record, RecordKey, ScopePurpose,
};
use nv_stx_metadata::records::backup_state::{BarrierBody, Checkpoint, CheckpointState, KIND_FULL};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, ScopeKind, ScopeRef};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{BackupPolicyId, CommitId};

use super::runs::{BackupRuns, CheckpointStarter};
use super::*;
use crate::exec::audit_sealer::run_tests::ctx as home_ctx;
use crate::exec::repository_write::tests::e2e::{Real, Refuse};
use crate::recovery_methods::tests as rm;
use crate::recovery_methods::{CheckpointPort as _, StorageRecoveryMethods};
use crate::scc_metadata::backups::{self, BackupOps, OpenEvent};

type Methods = StorageRecoveryMethods<Real<Refuse>>;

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
struct Ops {
    methods: Arc<Methods>,
}

impl BackupOps for Ops {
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

fn get_view(ops: &Ops, s: NamespaceScope, ck: &str) -> serde_json::Value {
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
    // storage's real host methods over the real-writer port, the attempts shared with the create handler's runs
    let s = *home_ctx().scope();
    let runs = Arc::new(BackupRuns::default());
    let (leaf, _, sealer, _) = rm::leaf();
    let methods = Arc::new(StorageRecoveryMethods::new(
        runs.attempts(),
        Real::in_memory("t21d3b-m3"),
        RELEASE,
        Some(Arc::new(sealer)),
    ));

    // CP-005's real provider on a temp socket; storage's session to it, attached to the runs as the start does
    let d = tmp("m3");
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

    // 5. the seal the kernel stored after acceptance reads back as the acceptance of this checkpoint
    let w = &methods.writer;
    let binding = w.binding.lock().unwrap().clone().expect("a put");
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

    drop(host);
    provider.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}
