//! `POST /v1/recovery/journal/rebuild` (WP-D1-18 S2.18, SEAM-17 §3.19 Journal rebuild row), end to end through
//! `recovery::socket::respond` on the slice 1b test bed ([`super::login_tests`]). The journal goes read-only the way
//! the agent sees it: an append under an injected I/O fault (thread-local failpoints; the test socket runs on this
//! thread). Oracles: the frames the host journal acknowledged before the fault, the journal directory's bytes before and
//! after, the registry row's `audit_code`, and a later mutation through the owner that latched. Each DENY is paired with
//! the ALLOW on the same fixture.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use nv_stx_auth::local::StoreError;
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, MemSessionStore, NodeLifetimes, PrincipalStanding, Restriction, Sessions,
};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::recovery::{
    JOURNAL_REBUILD_REMEDY, JournalRebuildOutcome, JournalRebuildReason,
    RECOVERY_JOURNAL_REBUILD_PATH, RECOVERY_PATH, RecoveryJournalRebuildReport,
};
use nv_stx_telemetry::audit::kinds::MGT_RECOVERY_JOURNAL_REBUILT;
use nv_stx_telemetry::audit::proto::{
    AuditEvent, MgtOrigin, actor::Actor, audit_details::Details, audit_outcome::Outcome,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NodeId, PrincipalId, RealmId, RequestId};

use super::evidence_tests::{assert_refused, card_host, claimed_token};
use super::journal_rebuild::ACTION_RECOVERY_JOURNAL_REBUILD;
use super::login_tests::{Kp, NODE_BYTES, get, host, json, mgmt, rec, set_policy, tmp, token};
use crate::journal::store::AUDIT_RECORD;
use crate::journal::store::failpoint::{self, Fault};
use crate::mgmt::local::{ClaimHost, Factor};

/// `POST /v1/recovery/journal/rebuild` with `bearer` when given, and `body`.
fn rebuild_req(bearer: Option<&str>, body: &str) -> Vec<u8> {
    let auth = bearer.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "POST {RECOVERY_JOURNAL_REBUILD_PATH} HTTP/1.1\r\nhost: localhost\r\n{auth}content-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The request body.
fn body(apply: bool) -> String {
    format!(r#"{{"apply":{apply}}}"#)
}

/// The host journal's frames now.
fn frames(h: &Arc<ClaimHost>) -> Vec<Frame> {
    h.recovery.journal().lock().unwrap().frames().to_vec()
}

/// Whether the host journal refuses appends.
fn read_only(h: &Arc<ClaimHost>) -> bool {
    h.recovery.journal().lock().unwrap().read_only()
}

/// Every file of the journal directory `dir` with its bytes, the lock file aside.
fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap() != "journal.lock")
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(&p).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

/// The identity, floors, claim and mode frames (this test's own filter, not the rebuild's).
fn identity(f: &[Frame]) -> Vec<Frame> {
    f.iter()
        .filter(|x| matches!(x.record_type, 0x8012 | 0x8013 | 0x8023 | 0x8050))
        .cloned()
        .collect()
}

/// The decoded audit events of `f`.
fn audits(f: &[Frame]) -> Vec<AuditEvent> {
    f.iter()
        .filter(|x| x.record_type == AUDIT_RECORD)
        .map(|x| {
            nv_stx_telemetry::audit::decode(&x.payload)
                .unwrap()
                .event()
                .clone()
        })
        .collect()
}

/// A 200 decoded strictly.
fn reported(case: &str, (s, head, body): &(u16, String, String)) -> RecoveryJournalRebuildReport {
    assert_eq!(*s, 200, "{case}: {body}");
    assert!(
        head.contains("content-type: application/json"),
        "{case}: {head}"
    );
    let r: RecoveryJournalRebuildReport = serde_json::from_str(body).unwrap();
    assert_eq!(r.remedy, JOURNAL_REBUILD_REMEDY, "{case}");
    r
}

/// The registry row's `audit_code` (the oracle for [`ACTION_RECOVERY_JOURNAL_REBUILD`]).
fn registry_audit_code() -> Option<u16> {
    nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.path_template == RECOVERY_JOURNAL_REBUILD_PATH)
        .and_then(|r| r.audit_code)
}

/// The bootstrap store writes an audit-only event for `node` under a torn write: the store latches its unknown outcome
/// and the host journal is read-only after the I/O error, the batch never acknowledged.
fn latch_torn(h: &Arc<ClaimHost>, node: [u8; 16]) {
    let ev = super::journal_rebuild::event(
        [0x5A; 16],
        node,
        1_793_000_000_000_000_000,
        [0x70; 16],
        [0x73; 16],
        &format!("sha256:{}", "c4".repeat(32)),
        (0, 0),
        &RequestId::from_bytes([0x72; 16]).unwrap(),
    );
    let bytes = nv_stx_telemetry::audit::encode(&ev).unwrap();
    failpoint::inject(Some(Fault::AppendTorn));
    let r = h.store.append_audit_bytes(&bytes);
    failpoint::inject(None);
    assert_eq!(r, Err(StoreError::OutcomeUnknown));
    assert!(read_only(h), "the journal is still writable");
}

/// The gate (CT-MGT-33 unit part). DENY, each with its registered status and a non-empty problem, and no frame written:
/// no token from uid 0 (node-root alone) and from uid 1000, a node `nvx1a_` session and another node's `nvx1v_`
/// recovery session, 401 `AUZ_TOKEN_INVALID` on the recovery socket; the recovery token on `agent.mgmt`, 401; a node
/// session asking on `agent.mgmt`, 421 `MGT_AUTHORITY_MISMATCH`; a body that is not the strict request, 400; a body
/// over the row's 1 KiB, 413; a session whose key the policy no longer holds, 403 `AUZ_PRINCIPAL_INACTIVE`. ALLOW: this
/// node's recovery session, 200 `not_needed` on a writable journal for the dry run and for the apply alike: nothing cut,
/// nothing written, the journal writable.
#[test]
fn recovery_journal_rebuild_needs_this_nodes_recovery_session() {
    let d = tmp("jrebuild-gate");
    let h = host(&d.0);
    let (a, b) = (Kp::new(), Kp::new());
    set_policy(&h, &[a.pk(), b.pk()], None);
    let tok = token(&h, 1000, &a);
    let principal = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    let node_token = h
        .issue_session(
            &principal,
            &nv_stx_auth::local::LoginName::new("admin").unwrap(),
            CredentialGeneration::FIRST,
            Restriction::None,
            Factor::Password,
        )
        .unwrap()
        .access_token
        .expose()
        .to_owned();
    let other = NodeId::from_bytes([0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77]).unwrap();
    let elsewhere = Sessions::new(
        MemSessionStore::default(),
        other,
        [1; 16],
        NodeLifetimes::DEFAULT,
    )
    .issue(
        CredentialId::from_bytes([0x11; 16]).unwrap(),
        principal,
        RealmId::from_bytes([0x22; 16]).unwrap(),
        Audience::Recovery(other),
        Assurance::new(1, 1 << 1).unwrap(),
        PrincipalStanding {
            credential_generation: CredentialGeneration::FIRST,
            policy_generation: 1,
        },
        0,
    )
    .unwrap()
    .access
    .text()
    .to_owned();
    assert!(elsewhere.starts_with("nvx1v_"));
    let admin = claimed_token(&h);
    let before = frames(&h);
    let on_disk = files(&d.0);
    let nothing = |case: &str| {
        assert_eq!(frames(&h), before, "{case}: a frame was written");
        assert_eq!(files(&d.0), on_disk, "{case}: the journal's files changed");
        assert!(!read_only(&h), "{case}: the journal went read-only");
    };
    let apply = body(true);
    for (case, uid, bearer) in [
        ("no token (node-root alone)", 0, None),
        ("no token (uid 1000)", 1000, None),
        ("a node nvx1a_ session", 1000, Some(node_token.as_str())),
        ("the claim's nvx1a_ session", 0, Some(admin.as_str())),
        (
            "another node's recovery session",
            1000,
            Some(elsewhere.as_str()),
        ),
    ] {
        let r = rec(&h, uid, &rebuild_req(bearer, &apply));
        assert_refused(case, &r, "AUZ_TOKEN_INVALID");
        assert!(r.1.contains("www-authenticate: Bearer"), "{case}");
        nothing(case);
    }
    let r = mgmt(&h, &rebuild_req(Some(&tok), &apply));
    assert_refused("the recovery token on agent.mgmt", &r, "AUZ_TOKEN_INVALID");
    nothing("the recovery token on agent.mgmt");
    let r = mgmt(&h, &rebuild_req(Some(&admin), &apply));
    assert_refused("a node session on agent.mgmt", &r, "MGT_AUTHORITY_MISMATCH");
    nothing("a node session on agent.mgmt");
    for bad in [
        "",
        "[]",
        "{}",
        r#"{"apply":1}"#,
        r#"{"apply":"true"}"#,
        r#"{"apply":true,"force":true}"#,
    ] {
        let r = rec(&h, 1000, &rebuild_req(Some(&tok), bad));
        assert_refused(&format!("body {bad:?}"), &r, "ERR_MALFORMED_MESSAGE");
        nothing("a malformed body");
    }
    let big = format!(r#"{{"apply":true{}}}"#, " ".repeat(1024));
    let r = rec(&h, 1000, &rebuild_req(Some(&tok), &big));
    assert_eq!(r.0, 413, "{}", r.2);
    nothing("a body over the row's max_bytes");
    // ALLOW: a writable journal needs nothing, dry run or apply
    for apply in [false, true] {
        let case = format!("a writable journal, apply {apply}");
        let v = reported(
            &case,
            &rec(&h, 1000, &rebuild_req(Some(&tok), &body(apply))),
        );
        assert_eq!(v.outcome, JournalRebuildOutcome::NotNeeded, "{case}");
        assert_eq!(
            v.reason,
            Some(JournalRebuildReason::JournalWritable),
            "{case}"
        );
        assert!(!v.applied, "{case}");
        assert!(v.journal.writable, "{case}");
        assert_eq!(v.dropped.truncated_bytes, "0", "{case}");
        assert_eq!(v.node_id, NodeId::from_bytes(NODE_BYTES).unwrap().to_text());
        nothing(&case);
    }
    // DENY: the session's key is no longer in the policy
    set_policy(&h, &[b.pk()], Some(1));
    let n = frames(&h).len();
    let r = rec(&h, 1000, &rebuild_req(Some(&tok), &apply));
    assert_refused("a key the policy removed", &r, "AUZ_PRINCIPAL_INACTIVE");
    assert_eq!(frames(&h).len(), n, "a removed key wrote a frame");
}

/// ALLOW (owner test 3, end to end): the bootstrap store's audit write is torn by an injected I/O error, so the store
/// latches its unknown outcome and the journal is read-only after the error. The dry run (Phase A) is 200 `rebuildable`
/// naming the torn bytes, and writes nothing. The apply is 200 `rebuilt`: the torn bytes are cut, exactly one frame is
/// appended, the `mgt.recovery.journal_rebuilt` record (action 88, the registry row's audit_code; origin recovery,
/// `origin_flags` bit 1; the recovery principal and its session as actor, the session key's `key_id`; the cut it
/// made), as the next seq after the acknowledged frames; every acknowledged frame is unchanged and the journal writable.
/// The latched owner refolded: the node's claim, a mutation through the bootstrap store, commits (201). `GET
/// /v1/recovery` lists the route possible. A second apply finds the journal writable: `not_needed`, nothing written.
#[test]
fn recovery_journal_rebuild_cuts_a_torn_tail_audits_first_and_the_next_mutation_commits() {
    let d = tmp("jrebuild-allow");
    let h = host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let (s, _, b) = super::login_tests::login(&h, 1000, &a);
    assert_eq!(s, 201, "{b}");
    let login = json(&b);
    let tok = login["recovery_token"].as_str().unwrap().to_owned();
    let principal = login["session"]["principal"]["principal_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let acked = frames(&h);
    let acked_disk = files(&d.0);
    latch_torn(&h, NODE_BYTES);
    assert_eq!(frames(&h), acked, "a failed batch was acknowledged");
    let torn_disk = files(&d.0);
    assert_ne!(torn_disk, acked_disk, "the fault left no torn tail");
    // the dry run: Phase A only
    let p = reported(
        "the dry run",
        &rec(&h, 1000, &rebuild_req(Some(&tok), &body(false))),
    );
    assert_eq!(p.outcome, JournalRebuildOutcome::Rebuildable);
    assert_eq!(p.reason, None);
    assert!(!p.applied);
    assert!(!p.journal.writable);
    assert_eq!(
        p.journal.read_only_reason.as_deref(),
        Some("after_io_error")
    );
    assert_ne!(p.dropped.truncated_bytes, "0", "{p:?}");
    assert_eq!(p.dropped.unacknowledged_frames, "0", "{p:?}");
    assert_eq!(files(&d.0), torn_disk, "the dry run wrote");
    assert_eq!(frames(&h), acked, "the dry run appended");
    assert!(read_only(&h));
    // the apply
    let v = reported(
        "the apply",
        &rec(&h, 1000, &rebuild_req(Some(&tok), &body(true))),
    );
    assert_eq!(v.outcome, JournalRebuildOutcome::Rebuilt);
    assert_eq!(v.reason, None);
    assert!(v.applied);
    assert!(v.journal.writable);
    assert_eq!(v.journal.read_only_reason, None);
    assert_eq!(
        v.dropped, p.dropped,
        "the apply cut other bytes than the plan named"
    );
    assert!(!read_only(&h), "the journal is still read-only");
    let now = frames(&h);
    assert_eq!(
        now.len(),
        acked.len() + 1,
        "{} frames written",
        now.len() - acked.len()
    );
    assert_eq!(
        &now[..acked.len()],
        &acked[..],
        "an acknowledged frame changed"
    );
    let rec_frame = &now[acked.len()];
    assert_eq!(rec_frame.record_type, AUDIT_RECORD);
    assert_eq!(rec_frame.seq, acked.last().unwrap().seq + 1);
    assert_eq!(v.journal.last_seq, rec_frame.seq.to_string());
    let ev = audits(std::slice::from_ref(rec_frame)).remove(0);
    assert_eq!(ev.kind_code, MGT_RECOVERY_JOURNAL_REBUILT);
    assert_eq!(registry_audit_code(), Some(88));
    assert_eq!(Some(ev.action), registry_audit_code().map(u32::from));
    assert_eq!(ev.action, ACTION_RECOVERY_JOURNAL_REBUILD);
    assert_eq!(ev.origin_flags, 1 << 1);
    assert!(matches!(
        ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()),
        Some(Outcome::Succeeded(_))
    ));
    let Some(Actor::Principal(pa)) = ev.actor.as_ref().and_then(|x| x.actor.as_ref()) else {
        panic!("no principal actor");
    };
    assert_eq!(
        PrincipalId::from_bytes(<[u8; 16]>::try_from(pa.principal_id.as_slice()).unwrap())
            .unwrap()
            .to_text(),
        principal
    );
    assert_eq!(pa.session_id.len(), 16);
    assert_eq!(ev.target.as_ref().unwrap().resource_kind, "node");
    assert_eq!(ev.request_id.len(), 16);
    let Some(Details::MgtRecoveryJournalRebuilt(det)) =
        ev.details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("no journal-rebuilt details");
    };
    assert_eq!(
        det.common.as_ref().unwrap().origin,
        MgtOrigin::Recovery as i32
    );
    assert_eq!(
        det.common.as_ref().unwrap().operation_name,
        "recovery.journal.rebuild"
    );
    assert_eq!(det.key_id, a.key_id());
    assert_eq!(det.truncated_bytes.to_string(), v.dropped.truncated_bytes);
    // the record holds no recovery token
    assert!(
        !String::from_utf8_lossy(&rec_frame.payload).contains(&tok),
        "the token reached the journal"
    );
    // the next mutation, through the owner that latched, commits
    let _admin = claimed_token(&h);
    assert!(frames(&h).len() > now.len(), "the claim wrote nothing");
    // the status lists the route possible
    let (s, _, st) = rec(&h, 1000, &get(RECOVERY_PATH, Some(&tok)));
    assert_eq!(s, 200, "{st}");
    let ops = json(&st)["operations"].as_array().unwrap().clone();
    let row = ops
        .iter()
        .find(|o| o["operation"] == "recovery.journal.rebuild")
        .unwrap();
    assert_eq!(row["possible"], true, "{row}");
    // a repeat finds the journal writable
    let n = frames(&h);
    let again = reported(
        "a repeat",
        &rec(&h, 1000, &rebuild_req(Some(&tok), &body(true))),
    );
    assert_eq!(again.outcome, JournalRebuildOutcome::NotNeeded);
    assert_eq!(frames(&h), n, "a repeat wrote");
}

/// DENY (owner test 1, end to end): an append's batch lands whole and its `fdatasync` fails, so a complete batch the
/// journal never acknowledged is durable on disk (restart replay decides it, SEAM-20 INV-ERR-13). The dry run is 200
/// `not_rebuildable` `unacknowledged_frames_durable`; the apply is 503 `MGT_LOCAL_PERSIST_FAILED` with a problem;
/// neither writes a byte or a frame, and the journal stays read-only. ALLOW on the same bed before the fault: the dry run
/// answers `not_needed`.
#[test]
fn recovery_journal_rebuild_refuses_a_complete_unacknowledged_batch() {
    let d = tmp("jrebuild-unacked");
    let h = host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let ok = reported(
        "before the fault",
        &rec(&h, 1000, &rebuild_req(Some(&tok), &body(false))),
    );
    assert_eq!(ok.outcome, JournalRebuildOutcome::NotNeeded);
    let acked = frames(&h);
    failpoint::inject(Some(Fault::AppendSyncFails));
    let r = h
        .recovery
        .journal()
        .lock()
        .unwrap()
        .append_batch(&[(0x0040, 1, vec![9; 3])]);
    failpoint::inject(None);
    assert!(r.is_err(), "{r:?}");
    assert!(read_only(&h));
    let on_disk = files(&d.0);
    let p = reported(
        "the dry run",
        &rec(&h, 1000, &rebuild_req(Some(&tok), &body(false))),
    );
    assert_eq!(p.outcome, JournalRebuildOutcome::NotRebuildable);
    assert_eq!(
        p.reason,
        Some(JournalRebuildReason::UnacknowledgedFramesDurable)
    );
    // `dropped` is what the rebuild would cut: a refused plan cuts nothing, and never names the durable batch as dropped
    assert_eq!(p.dropped.truncated_bytes, "0", "{p:?}");
    assert_eq!(p.dropped.unacknowledged_frames, "0", "{p:?}");
    assert_eq!(p.journal.records, acked.len().to_string(), "{p:?}");
    let r = rec(&h, 1000, &rebuild_req(Some(&tok), &body(true)));
    assert_refused(
        "a complete unacknowledged batch",
        &r,
        "MGT_LOCAL_PERSIST_FAILED",
    );
    assert_eq!(r.0, 503, "{}", r.2);
    assert_eq!(files(&d.0), on_disk, "a byte was written or cut");
    assert_eq!(frames(&h), acked, "a frame was appended");
    assert!(read_only(&h), "the journal went writable");
}

/// ALLOW (owner test 3 on an activated development card): after a torn write the rebuild keeps every identity, floors,
/// recovery-policy and mode frame byte for byte, names the floors' seq and the recovery policy's generation as
/// preserved, and a later recovery login (a mutation: its audit record) commits.
#[test]
fn recovery_journal_rebuild_keeps_identity_and_floors_on_an_activated_card() {
    let d = tmp("jrebuild-card");
    let (h, c) = card_host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let acked = c.frames();
    let kept = identity(&acked);
    assert!(
        kept.iter().any(|f| f.record_type == 0x8013),
        "no floors on the card"
    );
    let floors_seq = kept
        .iter()
        .filter(|f| f.record_type == 0x8013)
        .map(|f| f.seq)
        .max()
        .unwrap();
    failpoint::inject(Some(Fault::AppendTorn));
    let r = c
        .journal
        .lock()
        .unwrap()
        .store
        .append_batch(&[(0x0040, 1, vec![9; 3]), (0x8013, 1, vec![9; 200])]);
    failpoint::inject(None);
    assert!(r.is_err(), "{r:?}");
    assert!(read_only(&h));
    let v = reported(
        "the apply",
        &rec(&h, 1000, &rebuild_req(Some(&tok), &body(true))),
    );
    assert_eq!(v.outcome, JournalRebuildOutcome::Rebuilt);
    assert_eq!(v.preserved.floors_seq, Some(floors_seq.to_string()));
    assert_eq!(v.preserved.recovery_policy_generation.as_deref(), Some("1"));
    assert_eq!(
        v.node_id,
        NodeId::from_bytes(crate::devmode::tests::NODE)
            .unwrap()
            .to_text()
    );
    let now = c.frames();
    assert_eq!(identity(&now), kept, "identity or floors changed");
    assert_eq!(now.len(), acked.len() + 1);
    // the next mutation commits
    let _again = token(&h, 1000, &a);
    assert!(c.frames().len() > now.len(), "the login wrote nothing");
    assert_eq!(identity(&c.frames()), kept);
}
