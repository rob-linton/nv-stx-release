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
//! `ckpt/<seq>.seal` reads back as the acceptance → the manifest `ckpt/<seq>-<ck>.mf` reads back as CP-005 sent it.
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
    let (_, _, sealer, _) = rm::leaf();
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

    drop(host);
    provider.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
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
