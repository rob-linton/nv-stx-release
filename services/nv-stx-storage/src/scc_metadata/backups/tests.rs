//! S4.18 T2-1d-3b: storage's `metadata.backup.open` and `metadata.backup.get` over scripted CP-019 operations (the
//! owner check and the ticket transaction themselves are CP-019's, tested there: `lb_adapter_backup_read_tests`,
//! `backup_ticket` tests). ALLOW: the owner's open answers 202 with the ticket, records it for the session and starts
//! one build; its replay answers the same 202 and starts nothing; the get answers `open`, then `accepted` with the
//! manifest digest. DENY: a non-owner, another tenant's namespace and an unknown policy are the one concealed 404 with
//! nothing opened; a busy policy is `ERR_REVISION_CONFLICT` with nothing started; XO R6 is `ERR_FEATURE_PLANNED`; an
//! unknown checkpoint and a node-authority principal are the concealed 404.
//!
//! S4.18 stranded ticket (module docs step 8), over a modelled policy ticket (CP-019's `Expired` abandon itself is
//! tested in `backup_ticket_tests`): ALLOW an open ticket whose lease is over is abandoned and the open retried once
//! (202, one build); DENY a ticket still leased keeps the 412 with nothing started; RACE two nodes reclaiming the same
//! stranded ticket get exactly one 202.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Mutex;

use nv_stx_cp_019_tikv_metadata::backup_ticket::OpenedTicket;
use nv_stx_extension_api::provider_channel::host::DispatchIds;
use nv_stx_metadata::authority::OutboxPosition;
use nv_stx_metadata::records::backup_state::BarrierBody;
use nv_stx_types::id::{BackupAttemptId, PrincipalId};

use super::*;
use crate::scc_metadata::tests::{FP, PRINCIPAL, PSG, RID, clock, grant_scope, profile_request};

const NOW: i128 = 1_800_000_000_000;
const POLICY: [u8; 16] = [0xB7; 16];
const SEQ: u64 = 3;
const BARRIER_TS: u64 = 0x0663_2B1C_0004_0002;

fn policy() -> BackupPolicyId {
    BackupPolicyId::from_bytes(POLICY).unwrap()
}

fn foreign() -> NamespaceScope {
    NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x62; 16]).unwrap(),
        namespace: grant_scope().namespace,
    }
}

/// What the scripted CP-019 answers to the next open.
#[derive(Clone, Copy)]
enum Next {
    /// A new ticket (`false`) or the first one's replay (`true`).
    Opened(bool),
    Busy,
    Refused(ErrorCode),
}

/// The modelled policy ticket (module docs step 8): the open one, and whether its snapshot lease still protects it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Model {
    open: Option<(CheckpointId, bool)>,
}

/// Another node's whole open, run once just before this fake's next abandon applies (the two-node race).
type Race = Box<dyn FnOnce(&Fake)>;

/// The scripted CP-019: one policy, owned by [`PRINCIPAL`] at [`PSG`] in [`grant_scope`].
struct Fake {
    next: Cell<Next>,
    /// `Some`: opens and abandons follow the modelled ticket; `None`: opens follow `next`, an abandon is `StillLeased`.
    model: Cell<Option<Model>>,
    abandons: RefCell<Vec<CheckpointId>>,
    race: RefCell<Option<Race>>,
    /// The ticket every open answers (the first open's IDs: a replay answers the first ticket).
    first: Cell<Option<(CheckpointId, BackupAttemptId)>>,
    opens: Cell<u32>,
    drafts: RefCell<Vec<(OutboxEventDraft, [u8; 16])>>,
    rows: RefCell<HashMap<[u8; 16], Checkpoint>>,
}

impl Fake {
    fn new(next: Next) -> Self {
        Self {
            next: Cell::new(next),
            model: Cell::new(None),
            abandons: RefCell::new(Vec::new()),
            race: RefCell::new(None),
            first: Cell::new(None),
            opens: Cell::new(0),
            drafts: RefCell::new(Vec::new()),
            rows: RefCell::new(HashMap::new()),
        }
    }

    fn owner(scope: NamespaceScope, principal: PrincipalId, psg: u64) -> bool {
        scope == grant_scope() && *principal.as_bytes() == PRINCIPAL && psg == PSG
    }
}

impl BackupOps for Fake {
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
        let ok = Self::owner(ask.scope, ask.principal, ask.principal_state_generation)
            && ask.policy == policy();
        Ok(ok.then_some(4))
    }
    fn open_ticket(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: nv_stx_errors::Deadline,
        req: TicketRequest<'_>,
        audit: &OpenEvent,
    ) -> Result<(TicketOpen, NamespaceEpoch), MdError> {
        self.opens.set(self.opens.get() + 1);
        assert_eq!(scope, grant_scope());
        assert_eq!(req.policy, policy());
        assert_eq!(req.idem.operation, dispatch::OPERATION_BACKUPS_CREATE);
        assert_eq!(req.idem.key_fingerprint, FP);
        let epoch = NamespaceEpoch::new(5).unwrap();
        if let Some(mut m) = self.model.get() {
            if let Some((open, _)) = m.open {
                return Ok((TicketOpen::Busy { open }, epoch));
            }
            m.open = Some((req.checkpoint, true));
            self.model.set(Some(m));
        }
        let (checkpoint, attempt) = match self.next.get() {
            Next::Refused(c) => return Err(nv_stx_errors::NvStxError::builder(c).build()),
            Next::Busy => {
                let (open, _) = self.first.get().unwrap();
                return Ok((TicketOpen::Busy { open }, epoch));
            }
            Next::Opened(true) => self.first.get().unwrap(),
            Next::Opened(false) => {
                self.first.set(Some((req.checkpoint, req.attempt)));
                (req.checkpoint, req.attempt)
            }
        };
        let replayed = matches!(self.next.get(), Next::Opened(true));
        // a replay answers the first commit's row; a new open drafts its own (CP-019 calls the closure once)
        let event_id = if replayed {
            self.drafts.borrow()[0].1
        } else {
            let facts = OpenFacts {
                checkpoint,
                seq: SEQ,
                barrier_ts: BARRIER_TS,
            };
            let d = audit.draft(&facts, 9)?;
            let id = d.1;
            self.drafts.borrow_mut().push(d);
            id
        };
        Ok((
            TicketOpen::Opened(OpenedTicket {
                checkpoint,
                attempt,
                seq: SEQ,
                barrier_ts: BARRIER_TS,
                audit: OutboxPosition {
                    partition: 0,
                    commit_order: 41,
                },
                audit_event_id: event_id,
                replayed,
            }),
            epoch,
        ))
    }
    fn checkpoint(&self, ask: &CheckpointAsk) -> Result<Option<Checkpoint>, ErrorCode> {
        if !Self::owner(ask.scope, ask.principal, ask.principal_state_generation) {
            return Ok(None);
        }
        Ok(self.rows.borrow().get(ask.checkpoint.as_bytes()).cloned())
    }
    fn abandon_expired(&self, ask: &Stranded) -> Result<TicketClose, MdError> {
        assert_eq!(ask.scope, grant_scope());
        assert_eq!(ask.policy, policy());
        assert_eq!(ask.boot_epoch, 2);
        let race = self.race.borrow_mut().take();
        if let Some(other) = race {
            other(self);
        }
        self.abandons.borrow_mut().push(ask.checkpoint);
        let Some(mut m) = self.model.get() else {
            return Ok(TicketClose::StillLeased);
        };
        Ok(match m.open {
            Some((open, true)) if open == ask.checkpoint => TicketClose::StillLeased,
            Some((open, false)) if open == ask.checkpoint => {
                m.open = None;
                self.model.set(Some(m));
                TicketClose::Abandoned {
                    audit: OutboxPosition {
                        partition: 0,
                        commit_order: 40,
                    },
                }
            }
            _ => TicketClose::NotOpen,
        })
    }
}

/// The session's side: what was recorded and started.
#[derive(Default)]
struct Starter {
    opened: Mutex<Vec<(BackupPolicyId, NamespaceScope, NamespaceEpoch)>>,
    started: Mutex<Vec<Vec<u8>>>,
}

impl CheckpointStarter for Starter {
    fn opened(&self, policy: BackupPolicyId, scope: NamespaceScope, epoch: NamespaceEpoch) {
        self.opened.lock().unwrap().push((policy, scope, epoch));
    }
    fn start(&self, body: Vec<u8>, _: DispatchIds) -> bool {
        self.started.lock().unwrap().push(body);
        true
    }
}

fn open_request(policy_text: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = dispatch::OPERATION_BACKUP_OPEN.into();
    r.if_match = None;
    r.body = format!(r#"{{"policy_id":"{policy_text}"}}"#).into_bytes();
    r.deadline_unix_ms = u64::try_from(NOW).unwrap() + 2_000;
    r
}

fn get_request(checkpoint: &str) -> DispatchRequest {
    let mut r = open_request("");
    r.operation = dispatch::OPERATION_BACKUP_GET.into();
    r.idempotency = None;
    r.body = format!(r#"{{"checkpoint_id":"{checkpoint}"}}"#).into_bytes();
    r
}

fn run_open(f: &Fake, s: &Starter, r: &DispatchRequest) -> DispatchResponse {
    let mut e = crate::exec::entropy::OsEntropy::new();
    open(
        f,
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

fn detail(r: &DispatchResponse) -> String {
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    v["detail_code"].as_str().unwrap_or("").to_owned()
}

/// The concealed not-found as the renderer writes it for this request (a missing record's answer, SEAM-20 INV-ERR-06).
fn concealed() -> Vec<u8> {
    dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID)
        .unwrap()
        .body
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

/// ALLOW, then the replay. The owner's open answers 202 `{checkpoint_id, seq, kind, barrier_ts, state: open}` (u64s as
/// decimal strings) with the T1 row's AuditRef; the ticket is recorded for the session in the namespace and epoch it
/// was opened at and one `BuildCheckpoint` is started with the policy at the owner's generation. The audit row is a
/// `bak.checkpoint.opened` the codec accepts, naming the ticket. The same request again answers the same 202 and
/// starts nothing. Then the get answers `open`, and once the row is accepted, `accepted` with the digest and TSO.
#[test]
fn s418_t21d3b_the_owner_opens_a_checkpoint_and_reads_its_state() {
    let f = Fake::new(Next::Opened(false));
    let s = Starter::default();
    let req = open_request(&policy().to_text());
    let r = run_open(&f, &s, &req);
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    let (ck, attempt) = f.first.get().unwrap();
    assert_eq!(v["checkpoint_id"], ck.to_text().as_str());
    assert!(v["checkpoint_id"].as_str().unwrap().starts_with("ck_"));
    assert_eq!(v["seq"], "3");
    assert_eq!(v["kind"], "full");
    assert_eq!(v["barrier_ts"], BARRIER_TS.to_string().as_str());
    assert_eq!(v["state"], "open");
    assert_ne!(*attempt.as_bytes(), [0; 16]);
    let aref = nv_stx_telemetry::audit::decode_audit_ref(&r.audit_ref).unwrap();
    assert_eq!(aref.event_id, f.drafts.borrow()[0].1.to_vec());
    // the session may adopt exactly this policy's ticket, in this namespace at the grant's epoch
    assert_eq!(
        *s.opened.lock().unwrap(),
        [(policy(), grant_scope(), NamespaceEpoch::new(5).unwrap())]
    );
    let started = s.started.lock().unwrap().clone();
    assert_eq!(started.len(), 1);
    let body = <nv_stx_backup::wire::BuildCheckpointRequest as prost::Message>::decode(
        started[0].as_slice(),
    )
    .unwrap();
    assert_eq!(
        (body.policy, body.policy_generation, body.force_full),
        (POLICY.to_vec(), 4, false)
    );
    assert_eq!(body.operation_id, RID.to_vec());
    // the T1 row: the codec's own decode, the registered kind, the ticket's facts
    let (draft, _) = f.drafts.borrow()[0].clone();
    let ev = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    assert_eq!(
        ev.event().kind_code,
        nv_stx_telemetry::audit::kinds::BAK_CHECKPOINT_OPENED
    );
    assert_eq!(ev.event().action, 118);
    let Some(nv_stx_telemetry::audit::proto::audit_details::Details::BakCheckpointOpened(d)) =
        ev.event().details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("not a bak.checkpoint.opened");
    };
    assert_eq!(d.checkpoint_id, ck.as_bytes().to_vec());
    assert_eq!(d.policy_id, POLICY.to_vec());
    assert_eq!((d.seq, d.kind, d.barrier_ts), (SEQ, 1, BARRIER_TS));
    assert_eq!(d.key_fingerprint, FP.to_vec());
    assert_eq!(draft.policy_generation, 9);

    // the replay: the same 202, the same AuditRef, nothing started again
    f.next.set(Next::Opened(true));
    let again = run_open(&f, &s, &req);
    assert_eq!((again.status, &again.body), (202, &r.body));
    assert_eq!(again.audit_ref, r.audit_ref);
    assert_eq!(s.started.lock().unwrap().len(), 1);

    // the get: open, then accepted with its digest and commit TSO
    let mut row = Checkpoint {
        checkpoint_id: ck.as_bytes().to_vec(),
        attempt: attempt.as_bytes().to_vec(),
        policy_id: POLICY.to_vec(),
        seq: SEQ,
        kind: KIND_FULL,
        base_seq: SEQ,
        barrier: Some(BarrierBody {
            barrier_ts: BARRIER_TS,
            partitions: 1,
            last_order: vec![0],
        }),
        state: CheckpointState::Open as i32,
        ..Checkpoint::default()
    };
    f.rows.borrow_mut().insert(*ck.as_bytes(), row.clone());
    let g = run_get(&f, &get_request(&ck.to_text()));
    assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
    assert!(g.audit_ref.is_empty());
    let v = json(&g);
    assert_eq!(
        (&v["state"], &v["seq"], &v["kind"]),
        (&"open".into(), &"3".into(), &"full".into())
    );
    assert!(v.get("manifest_digest").is_none());
    row.state = CheckpointState::Accepted as i32;
    row.manifest_digest = Some(vec![0xD5; 32]);
    row.accepted_commit_ts = Some(0x0663_2B1C_0009_0001);
    f.rows.borrow_mut().insert(*ck.as_bytes(), row);
    let v = json(&run_get(&f, &get_request(&ck.to_text())));
    assert_eq!(v["state"], "accepted");
    assert_eq!(v["manifest_digest"], "d5".repeat(32).as_str());
    assert_eq!(
        v["accepted_commit_ts"],
        0x0663_2B1C_0009_0001u64.to_string().as_str()
    );
    assert_eq!(v["checkpoint_id"], ck.to_text().as_str());
}

/// DENY: a non-owner, a stale session, another tenant's namespace and a policy the owner does not hold are the one
/// concealed 404, byte for byte, and nothing is opened, recorded or started.
#[test]
fn s418_t21d3b_only_the_owner_opens_and_nothing_else_is_opened() {
    let f = Fake::new(Next::Opened(false));
    let s = Starter::default();
    let mut non_owner = open_request(&policy().to_text());
    non_owner.principal.as_mut().unwrap().principal_id = vec![0x5b; 16];
    let mut stale = open_request(&policy().to_text());
    stale.principal_state_generation = PSG + 1;
    let mut foreign_tenant = open_request(&policy().to_text());
    foreign_tenant.target_chain[0].id = foreign().tenant.as_bytes().to_vec();
    let unknown = open_request(&BackupPolicyId::from_bytes([0xB8; 16]).unwrap().to_text());
    let bodies: Vec<Vec<u8>> = [non_owner, stale, foreign_tenant, unknown]
        .iter()
        .map(|r| {
            let a = run_open(&f, &s, r);
            assert_eq!(a.status, 404, "{}", String::from_utf8_lossy(&a.body));
            assert_eq!(a.body, concealed());
            a.body
        })
        .collect();
    assert!(bodies.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(f.opens.get(), 0);
    assert!(s.opened.lock().unwrap().is_empty());
    assert!(s.started.lock().unwrap().is_empty());
    // a request that is not the form opens nothing either
    for body in ["", r#"{"policy_id":"bp_x"}"#] {
        let mut r = open_request("");
        r.body = body.as_bytes().to_vec();
        assert_eq!(detail(&run_open(&f, &s, &r)), "ERR_MALFORMED_MESSAGE");
    }
    let mut extra = open_request(&policy().to_text());
    extra.body = format!(
        r#"{{"policy_id":"{}","force_full":true}}"#,
        policy().to_text()
    )
    .into_bytes();
    assert_eq!(detail(&run_open(&f, &s, &extra)), "ERR_MALFORMED_MESSAGE");
    assert_eq!(f.opens.get(), 0);
}

/// DENY: with another ticket of the policy open, the open is `ERR_REVISION_CONFLICT` (412: `BAK_CHECKPOINT_OPEN` is
/// not registered) and nothing is recorded or started; XO R6 is `ERR_FEATURE_PLANNED` with nothing recorded or started.
#[test]
fn s418_t21d3b_a_busy_or_planned_namespace_starts_nothing() {
    let f = Fake::new(Next::Opened(false));
    let s = Starter::default();
    let req = open_request(&policy().to_text());
    assert_eq!(run_open(&f, &s, &req).status, 202);
    let s2 = Starter::default();
    f.next.set(Next::Busy);
    let busy = run_open(&f, &s2, &req);
    assert_eq!(busy.status, 412, "{}", String::from_utf8_lossy(&busy.body));
    assert_eq!(detail(&busy), "ERR_REVISION_CONFLICT");
    assert!(busy.audit_ref.is_empty());
    f.next.set(Next::Refused(err::ERR_FEATURE_PLANNED));
    let planned = run_open(&f, &s2, &req);
    assert_eq!(detail(&planned), "ERR_FEATURE_PLANNED");
    assert!(planned.status >= 400);
    assert!(s2.opened.lock().unwrap().is_empty());
    assert!(s2.started.lock().unwrap().is_empty());
}

/// DENY: an unknown checkpoint, another owner's read and a node-authority principal are the one concealed 404; a
/// checkpoint text that is not one is malformed.
#[test]
fn s418_t21d3b_an_unknown_or_foreign_checkpoint_is_not_found() {
    let f = Fake::new(Next::Opened(false));
    let ck = CheckpointId::from_bytes([0xC1; 16]).unwrap();
    let unknown = run_get(&f, &get_request(&ck.to_text()));
    assert_eq!(unknown.status, 404);
    assert_eq!(unknown.body, concealed());
    let mut other = get_request(&ck.to_text());
    other.principal.as_mut().unwrap().principal_id = vec![0x5b; 16];
    assert_eq!(run_get(&f, &other).body, unknown.body);
    let mut node = get_request(&ck.to_text());
    node.principal.as_mut().unwrap().authority = Some(dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Node as i32,
        id: vec![0x0c; 16],
    });
    assert_eq!(run_get(&f, &node).body, unknown.body);
    assert_eq!(
        detail(&run_get(&f, &get_request("ck_x"))),
        "ERR_MALFORMED_MESSAGE"
    );
}

/// The view refuses a row that breaks its record rules (an accepted row without its digest) as `ERR_INTERNAL`.
#[test]
fn s418_t21d3b_an_accepted_row_without_its_digest_is_internal() {
    let row = Checkpoint {
        checkpoint_id: vec![0xC1; 16],
        seq: 1,
        kind: KIND_FULL,
        barrier: Some(BarrierBody {
            barrier_ts: 5,
            partitions: 1,
            last_order: vec![0],
        }),
        state: CheckpointState::Accepted as i32,
        ..Checkpoint::default()
    };
    assert_eq!(view(&row).err(), Some(err::ERR_INTERNAL));
    let rejected = Checkpoint {
        state: CheckpointState::Rejected as i32,
        code: "BAK_MANIFEST_INVALID".into(),
        ..row
    };
    let v = view(&rejected).unwrap();
    assert_eq!(
        (&v["state"], &v["code"]),
        (&"rejected".into(), &"BAK_MANIFEST_INVALID".into())
    );
}

/// The ticket a lost node left open.
fn stranded() -> CheckpointId {
    CheckpointId::from_bytes([0x5A; 16]).unwrap()
}

/// ALLOW (S4.18 stranded ticket): the policy's open ticket has no lease left (its node was lost mid-build), so the open
/// abandons it for expiry and is retried once: 202 at a new checkpoint, recorded and started once.
#[test]
fn s418_a_stranded_ticket_is_abandoned_and_the_open_retried_once() {
    let f = Fake::new(Next::Opened(false));
    f.model.set(Some(Model {
        open: Some((stranded(), false)),
    }));
    let s = Starter::default();
    let r = run_open(&f, &s, &open_request(&policy().to_text()));
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(*f.abandons.borrow(), vec![stranded()]);
    assert_eq!(f.opens.get(), 2, "one busy open and one retry");
    let (new, _) = f.first.get().unwrap();
    assert_ne!(new, stranded());
    assert_eq!(f.model.get().unwrap().open, Some((new, true)));
    assert_eq!(json(&r)["checkpoint_id"], new.to_text());
    assert_eq!(s.opened.lock().unwrap().len(), 1);
    assert_eq!(s.started.lock().unwrap().len(), 1);
}

/// DENY (S4.18 stranded ticket): an open ticket whose lease still protects it (a build in flight) is never abandoned:
/// 412, one open, nothing recorded or started, the ticket unchanged.
#[test]
fn s418_a_ticket_still_leased_keeps_the_412() {
    let f = Fake::new(Next::Opened(false));
    let held = Model {
        open: Some((stranded(), true)),
    };
    f.model.set(Some(held));
    let s = Starter::default();
    let r = run_open(&f, &s, &open_request(&policy().to_text()));
    assert_eq!(r.status, 412, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(detail(&r), "ERR_REVISION_CONFLICT");
    assert_eq!(*f.abandons.borrow(), vec![stranded()]);
    assert_eq!(f.opens.get(), 1);
    assert_eq!(f.model.get(), Some(held));
    assert!(s.opened.lock().unwrap().is_empty());
    assert!(s.started.lock().unwrap().is_empty());
}

/// RACE (S4.18 stranded ticket): two nodes find the same stranded ticket; the other node abandons it and reopens
/// between this node's busy open and its abandon. This node's abandon is `NotOpen`, its one retry finds the other's
/// new ticket: exactly one 202 (the other's), one build, and this node answers 412 with nothing started.
#[test]
fn s418_two_nodes_reclaiming_a_stranded_ticket_get_one_202() {
    use std::rc::Rc;
    let f = Fake::new(Next::Opened(false));
    f.model.set(Some(Model {
        open: Some((stranded(), false)),
    }));
    let other: Rc<RefCell<Option<(u32, usize)>>> = Rc::new(RefCell::new(None));
    let seen = Rc::clone(&other);
    *f.race.borrow_mut() = Some(Box::new(move |f: &Fake| {
        let s2 = Starter::default();
        let r = run_open(f, &s2, &open_request(&policy().to_text()));
        *seen.borrow_mut() = Some((r.status, s2.started.lock().unwrap().len()));
    }));
    let s = Starter::default();
    let mine = run_open(&f, &s, &open_request(&policy().to_text()));
    assert_eq!(
        *other.borrow(),
        Some((202, 1)),
        "the other node opens and starts its build"
    );
    assert_eq!(mine.status, 412, "{}", String::from_utf8_lossy(&mine.body));
    assert!(s.started.lock().unwrap().is_empty());
    // the other node's abandon took it; this node's found it closed (NotOpen) and retried once
    assert_eq!(*f.abandons.borrow(), vec![stranded(), stranded()]);
    assert_eq!(f.opens.get(), 4, "two opens per node");
    let (new, _) = f.first.get().unwrap();
    assert_eq!(f.model.get().unwrap().open, Some((new, true)));
}
