//! S4.18 T5-1: storage's `metadata.backup.export` and `metadata.backup.export_get` over scripted CP-019 operations (the
//! owner check and the export transaction themselves are CP-019's, tested there: `backup_export_tests`). ALLOW: the
//! owner's export of an accepted checkpoint answers 202, records the export for the session in its namespace and starts
//! one `Export`; its replay answers the same 202 and starts nothing; the get answers the record's state. DENY: a
//! non-owner, another tenant's namespace and a foreign checkpoint ID are the one concealed 404 with nothing opened; a
//! checkpoint not accepted is `ERR_FAILED_PREREQUISITE`; the get of a foreign export ID, of an export under another
//! checkpoint, by a non-owner or a node-authority principal is the concealed 404.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Mutex;

use nv_stx_extension_api::provider_channel::host::DispatchIds;
use nv_stx_metadata::authority::OutboxPosition;
use nv_stx_metadata::records::backup_state::BarrierBody;
use nv_stx_types::id::PrincipalId;

use super::*;
use crate::scc_metadata::tests::{FP, PRINCIPAL, PSG, RID, clock, grant_scope, profile_request};

const NOW: i128 = 1_800_000_000_000;
const POLICY: [u8; 16] = [0xB7; 16];
const CK: [u8; 16] = [0xC9; 16];
const SEQ: u64 = 3;
const BARRIER_TS: u64 = 0x0663_2B1C_0004_0002;
const SNAPSHOT_TS: u64 = 0x0663_2B1C_0007_0001;
const ROOT: &str = "loop/nvstx-exp/v1/";

fn checkpoint() -> CheckpointId {
    CheckpointId::from_bytes(CK).unwrap()
}

fn foreign() -> NamespaceScope {
    NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x62; 16]).unwrap(),
        namespace: grant_scope().namespace,
    }
}

/// The scripted CP-019: one accepted checkpoint of one policy, owned by [`PRINCIPAL`] at [`PSG`] in [`grant_scope`].
struct Fake {
    state: Cell<CheckpointState>,
    replay: Cell<bool>,
    first: Cell<Option<ExportId>>,
    opens: Cell<u32>,
    drafts: RefCell<Vec<(OutboxEventDraft, [u8; 16])>>,
    records: RefCell<HashMap<[u8; 16], ExportRecord>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            state: Cell::new(CheckpointState::Accepted),
            replay: Cell::new(false),
            first: Cell::new(None),
            opens: Cell::new(0),
            drafts: RefCell::new(Vec::new()),
            records: RefCell::new(HashMap::new()),
        }
    }

    fn owner(scope: NamespaceScope, principal: PrincipalId, psg: u64) -> bool {
        scope == grant_scope() && *principal.as_bytes() == PRINCIPAL && psg == PSG
    }
}

impl ExportOps for Fake {
    fn admitted(&self) -> bool {
        true
    }
    fn boot_epoch(&self) -> Option<u32> {
        Some(2)
    }
    fn node(&self) -> [u8; 16] {
        [0x4e; 16]
    }
    fn checkpoint(&self, ask: &CheckpointAsk) -> Result<Option<Checkpoint>, ErrorCode> {
        if !Self::owner(ask.scope, ask.principal, ask.principal_state_generation)
            || ask.checkpoint != checkpoint()
        {
            return Ok(None);
        }
        Ok(Some(Checkpoint {
            checkpoint_id: CK.to_vec(),
            attempt: vec![0xA7; 16],
            policy_id: POLICY.to_vec(),
            seq: SEQ,
            kind: nv_stx_metadata::records::backup_state::KIND_FULL,
            base_seq: SEQ,
            barrier: Some(BarrierBody {
                barrier_ts: BARRIER_TS,
                partitions: 1,
                last_order: vec![0],
            }),
            state: self.state.get() as i32,
            ..Checkpoint::default()
        }))
    }
    fn export_root(&self, ask: &PolicyAsk, export: ExportId) -> Result<Option<String>, ErrorCode> {
        let ok = Self::owner(ask.scope, ask.principal, ask.principal_state_generation)
            && *ask.policy.as_bytes() == POLICY;
        Ok(ok.then(|| format!("{ROOT}{export}/")))
    }
    fn open_export(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: nv_stx_errors::Deadline,
        req: ExportRequest<'_>,
        audit: &ExportEvent,
    ) -> Result<(OpenedExport, NamespaceEpoch), MdError> {
        self.opens.set(self.opens.get() + 1);
        assert_eq!(scope, grant_scope());
        assert_eq!(*req.policy.as_bytes(), POLICY);
        assert_eq!(req.checkpoint, checkpoint());
        assert_eq!(req.idem.operation, dispatch::OPERATION_BACKUPS_EXPORT);
        assert_eq!(req.idem.key_fingerprint, FP);
        assert_eq!(req.export_root, format!("{ROOT}{}/", req.export));
        let export = if self.replay.get() {
            self.first.get().unwrap()
        } else {
            self.first.set(Some(req.export));
            req.export
        };
        let event_id = if self.replay.get() {
            self.drafts.borrow()[0].1
        } else {
            let facts = ExportFacts {
                export,
                checkpoint: req.checkpoint,
                seq: SEQ,
                snapshot_ts: SNAPSHOT_TS,
            };
            let d = audit.draft(
                &facts,
                nv_stx_backup::export::TRUST_CLASS_TRUSTED_INFRASTRUCTURE,
                9,
            )?;
            let id = d.1;
            self.drafts.borrow_mut().push(d);
            id
        };
        Ok((
            OpenedExport {
                export,
                checkpoint: req.checkpoint,
                seq: SEQ,
                barrier_ts: BARRIER_TS,
                snapshot_ts: SNAPSHOT_TS,
                audit: OutboxPosition {
                    partition: 0,
                    commit_order: 43,
                },
                audit_event_id: event_id,
                replayed: self.replay.get(),
            },
            NamespaceEpoch::new(5).unwrap(),
        ))
    }
    fn export_record(
        &self,
        scope: NamespaceScope,
        export: ExportId,
    ) -> Result<Option<ExportRecord>, ErrorCode> {
        if scope != grant_scope() {
            return Ok(None);
        }
        Ok(self.records.borrow().get(export.as_bytes()).cloned())
    }
}

#[derive(Default)]
struct Starter {
    started: Mutex<Vec<Vec<u8>>>,
}

impl CheckpointStarter for Starter {
    fn opened(&self, _: BackupPolicyId, _: NamespaceScope, _: NamespaceEpoch) {
        panic!("an export records no checkpoint ticket");
    }
    fn start(&self, _: Vec<u8>, _: DispatchIds) -> bool {
        panic!("an export starts no checkpoint build");
    }
    fn start_export(&self, body: Vec<u8>, _: DispatchIds) -> bool {
        self.started.lock().unwrap().push(body);
        true
    }
}

fn export_request(checkpoint_text: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = dispatch::OPERATION_BACKUP_EXPORT.into();
    r.if_match = None;
    r.body = format!(r#"{{"checkpoint_id":"{checkpoint_text}"}}"#).into_bytes();
    r.deadline_unix_ms = u64::try_from(NOW).unwrap() + 2_000;
    r
}

fn get_request(checkpoint_text: &str, export_text: &str) -> DispatchRequest {
    let mut r = export_request("");
    r.operation = dispatch::OPERATION_BACKUP_EXPORT_GET.into();
    r.idempotency = None;
    r.body = format!(r#"{{"checkpoint_id":"{checkpoint_text}","export_id":"{export_text}"}}"#)
        .into_bytes();
    r
}

fn run_open(f: &Fake, x: &OpenExports, s: &Starter, r: &DispatchRequest) -> DispatchResponse {
    let mut e = crate::exec::entropy::OsEntropy::new();
    open(
        f,
        x,
        Some(s),
        &RID,
        r,
        clock(NOW, 0),
        &mut e,
        1_800_000_000_000_000_000,
    )
}

fn run_get(f: &Fake, r: &DispatchRequest) -> DispatchResponse {
    get(f, &RID, r, clock(NOW, 0))
}

fn concealed() -> Vec<u8> {
    dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID)
        .unwrap()
        .body
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn detail(r: &DispatchResponse) -> String {
    json(r)["detail_code"].as_str().unwrap_or("").to_owned()
}

fn record(export: ExportId, ck: [u8; 16], state: ExportState) -> ExportRecord {
    ExportRecord {
        export_id: export.as_bytes().to_vec(),
        checkpoint_id: ck.to_vec(),
        policy_id: POLICY.to_vec(),
        seq: SEQ,
        barrier_ts: BARRIER_TS,
        snapshot_ts: SNAPSHOT_TS,
        state: state as i32,
        export_root: format!("{ROOT}{export}/"),
        ..ExportRecord::default()
    }
}

/// ALLOW, then the replay and the get. The owner's export of the accepted checkpoint answers 202 `{export_id,
/// checkpoint_id, snapshot_ts, state: open}` with the T1 row's AuditRef; the export is held for the session in the
/// grant's namespace and epoch, and one `Export` dispatch names it. The audit row is a `bak.export.started` the codec
/// accepts (export, checkpoint, scope digest, trust class, snapshot, key fingerprint, action 151). The replay answers
/// the same 202 and starts nothing. The get answers `open`, then `completed` with the digest and counts.
#[test]
fn s418_t51_the_owner_exports_an_accepted_checkpoint_and_reads_its_state() {
    let f = Fake::new();
    let x = OpenExports::default();
    let s = Starter::default();
    let req = export_request(&checkpoint().to_text());
    let r = run_open(&f, &x, &s, &req);
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    let export = f.first.get().unwrap();
    let v = json(&r);
    assert_eq!(v["export_id"], export.to_text().as_str());
    assert!(v["export_id"].as_str().unwrap().starts_with("xp_"));
    assert_eq!(v["checkpoint_id"], checkpoint().to_text().as_str());
    assert_eq!(v["snapshot_ts"], SNAPSHOT_TS.to_string().as_str());
    assert_eq!(v["state"], "open");
    let aref = nv_stx_telemetry::audit::decode_audit_ref(&r.audit_ref).unwrap();
    assert_eq!(aref.event_id, f.drafts.borrow()[0].1.to_vec());
    // held for the session in the grant's namespace and epoch, with the open's facts
    let b = x.get(&export).unwrap();
    assert_eq!(
        (b.scope, b.epoch),
        (grant_scope(), NamespaceEpoch::new(5).unwrap())
    );
    assert_eq!(
        (b.checkpoint, b.seq, b.barrier_ts, b.snapshot_ts),
        (checkpoint(), SEQ, BARRIER_TS, SNAPSHOT_TS)
    );
    assert_eq!(b.bucket(), "loop");
    assert_eq!(
        b.bucket_key("manifest"),
        format!("nvstx-exp/v1/{export}/manifest")
    );
    let started = s.started.lock().unwrap().clone();
    assert_eq!(started.len(), 1);
    let body =
        <nv_stx_backup::wire::ExportRequest as prost::Message>::decode(started[0].as_slice())
            .unwrap();
    assert_eq!(
        (body.export_id, body.operation_id),
        (export.as_bytes().to_vec(), RID.to_vec())
    );
    // the T1 row: the codec's own decode, the registered kind, the export's facts
    let (draft, _) = f.drafts.borrow()[0].clone();
    let ev = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    assert_eq!(
        ev.event().kind_code,
        nv_stx_telemetry::audit::kinds::BAK_EXPORT_STARTED
    );
    assert_eq!(ev.event().action, ACTION_BACKUPS_EXPORT);
    let Some(nv_stx_telemetry::audit::proto::audit_details::Details::BakExportStarted(d)) =
        ev.event().details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("not a bak.export.started");
    };
    assert_eq!(d.export_id, export.as_bytes().to_vec());
    assert_eq!(d.checkpoint_id, CK.to_vec());
    assert_eq!(d.scope_digest, scope_digest().to_vec());
    assert_eq!(
        (d.buckets, d.trust_class, d.snapshot_ts),
        (0, 1, SNAPSHOT_TS)
    );
    assert_eq!(d.key_fingerprint, FP.to_vec());

    // the replay: the same 202 and AuditRef, nothing started again
    f.replay.set(true);
    let again = run_open(&f, &x, &s, &req);
    assert_eq!(
        (again.status, &again.body, &again.audit_ref),
        (202, &r.body, &r.audit_ref)
    );
    assert_eq!(s.started.lock().unwrap().len(), 1);

    // the get: open, then completed with its digest and counts
    f.records
        .borrow_mut()
        .insert(*export.as_bytes(), record(export, CK, ExportState::Open));
    let g = run_get(&f, &get_request(&checkpoint().to_text(), &export.to_text()));
    assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
    assert!(g.audit_ref.is_empty());
    let v = json(&g);
    assert_eq!(
        (&v["state"], &v["export_id"]),
        (&"open".into(), &export.to_text().into())
    );
    assert_eq!(v["export_root"], format!("{ROOT}{export}/").as_str());
    assert!(v.get("manifest_digest").is_none());
    let mut done = record(export, CK, ExportState::Completed);
    done.manifest_digest = Some(vec![0xD5; 32]);
    done.objects = Some(2);
    done.bytes = Some(65_559);
    f.records.borrow_mut().insert(*export.as_bytes(), done);
    let v = json(&run_get(
        &f,
        &get_request(&checkpoint().to_text(), &export.to_text()),
    ));
    assert_eq!(v["state"], "completed");
    assert_eq!(v["manifest_digest"], "d5".repeat(32).as_str());
    assert_eq!((&v["objects"], &v["bytes"]), (&"2".into(), &"65559".into()));
}

/// DENY: a non-owner, a stale session, another tenant's namespace and a foreign checkpoint ID are the one concealed
/// 404, byte for byte; nothing is opened, held or started. A checkpoint that is not accepted is
/// `ERR_FAILED_PREREQUISITE` with nothing opened; a request that is not the form is malformed.
#[test]
fn s418_t51_only_the_owner_exports_and_a_foreign_checkpoint_is_not_found() {
    let f = Fake::new();
    let x = OpenExports::default();
    let s = Starter::default();
    let mut non_owner = export_request(&checkpoint().to_text());
    non_owner.principal.as_mut().unwrap().principal_id = vec![0x5b; 16];
    let mut stale = export_request(&checkpoint().to_text());
    stale.principal_state_generation = PSG + 1;
    let mut foreign_tenant = export_request(&checkpoint().to_text());
    foreign_tenant.target_chain[0].id = foreign().tenant.as_bytes().to_vec();
    let foreign_ck = export_request(&CheckpointId::from_bytes([0xCA; 16]).unwrap().to_text());
    for r in [non_owner, stale, foreign_tenant, foreign_ck] {
        let a = run_open(&f, &x, &s, &r);
        assert_eq!(a.status, 404, "{}", String::from_utf8_lossy(&a.body));
        assert_eq!(a.body, concealed());
        assert!(a.audit_ref.is_empty());
    }
    assert_eq!(f.opens.get(), 0);
    assert!(s.started.lock().unwrap().is_empty());
    f.state.set(CheckpointState::Open);
    let open = run_open(&f, &x, &s, &export_request(&checkpoint().to_text()));
    assert_eq!(detail(&open), "ERR_FAILED_PREREQUISITE");
    assert_eq!(f.opens.get(), 0);
    for body in ["", r#"{"checkpoint_id":"ck_x"}"#] {
        let mut r = export_request("");
        r.body = body.as_bytes().to_vec();
        assert_eq!(detail(&run_open(&f, &x, &s, &r)), "ERR_MALFORMED_MESSAGE");
    }
    let mut extra = export_request(&checkpoint().to_text());
    extra.body = format!(
        r#"{{"checkpoint_id":"{}","buckets":[]}}"#,
        checkpoint().to_text()
    )
    .into_bytes();
    assert_eq!(
        detail(&run_open(&f, &x, &s, &extra)),
        "ERR_MALFORMED_MESSAGE"
    );
    assert_eq!(f.opens.get(), 0);
    assert!(s.started.lock().unwrap().is_empty());
}

/// DENY on the get: a foreign export ID, an export held under another checkpoint (its path names this one), a
/// non-owner, another tenant's namespace and a node-authority principal are the one concealed 404. ALLOW: the owner's
/// own export under its own checkpoint answers 200.
#[test]
fn s418_t51_the_get_of_a_foreign_export_is_not_found() {
    let f = Fake::new();
    let mine = ExportId::from_bytes([0x84; 16]).unwrap();
    let under_other = ExportId::from_bytes([0x85; 16]).unwrap();
    f.records
        .borrow_mut()
        .insert(*mine.as_bytes(), record(mine, CK, ExportState::Open));
    f.records.borrow_mut().insert(
        *under_other.as_bytes(),
        record(under_other, [0xCB; 16], ExportState::Open),
    );
    let ck = checkpoint().to_text();
    let foreign_xp = run_get(
        &f,
        &get_request(&ck, &ExportId::from_bytes([0x86; 16]).unwrap().to_text()),
    );
    assert_eq!(foreign_xp.status, 404);
    assert_eq!(foreign_xp.body, concealed());
    assert_eq!(
        run_get(&f, &get_request(&ck, &under_other.to_text())).body,
        concealed()
    );
    let mut other = get_request(&ck, &mine.to_text());
    other.principal.as_mut().unwrap().principal_id = vec![0x5b; 16];
    assert_eq!(run_get(&f, &other).body, concealed());
    let mut foreign_tenant = get_request(&ck, &mine.to_text());
    foreign_tenant.target_chain[0].id = foreign().tenant.as_bytes().to_vec();
    assert_eq!(run_get(&f, &foreign_tenant).body, concealed());
    let mut node = get_request(&ck, &mine.to_text());
    node.principal.as_mut().unwrap().authority = Some(dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Node as i32,
        id: vec![0x0c; 16],
    });
    assert_eq!(run_get(&f, &node).body, concealed());
    assert_eq!(
        detail(&run_get(&f, &get_request(&ck, "xp_x"))),
        "ERR_MALFORMED_MESSAGE"
    );
    // ALLOW: the owner's own export
    assert_eq!(run_get(&f, &get_request(&ck, &mine.to_text())).status, 200);
}

/// The view refuses a row that breaks its record rules (completed without its digest) as `ERR_INTERNAL`, and shows a
/// failed export's code.
#[test]
fn s418_t51_a_completed_row_without_its_digest_is_internal() {
    let export = ExportId::from_bytes([0x84; 16]).unwrap();
    assert_eq!(
        view(&record(export, CK, ExportState::Completed)).err(),
        Some(err::ERR_INTERNAL)
    );
    let mut failed = record(export, CK, ExportState::Failed);
    failed.code = "BAK_REPOSITORY_INTEGRITY".into();
    let v = view(&failed).unwrap();
    assert_eq!(
        (&v["state"], &v["code"]),
        (&"failed".into(), &"BAK_REPOSITORY_INTEGRITY".into())
    );
}
