//! S4.3 slices (a)+(b): the key-rewrap step's decision, admit and finish (`crate::key_rewrap`) over the in-memory
//! double, on the profile update's fixtures (the same owner check, `owner_check_for` with the rewrap action).
//!
//! ALLOW: the tenant's Active root and an Active member holding `namespace.key-admin` on THIS namespace: the admit
//! commits one `0x0B` record in progress and one T1 audit row; the finish stores the answer; a replay under the same
//! key and digest answers the stored answer with no second audit row; after a crash between admit and finish a NEW key
//! proceeds. DENY, nothing written: `namespace.admin` without the action, a key-admin of namespace A calling namespace
//! B, another digest under the same key (`ERR_IDEMPOTENCY_KEY_REUSED`), the same key while in progress (`MD_CONFLICT`),
//! and a scope of another purpose.

use super::*;
use crate::key_rewrap::{
    RewrapAdmission, admit_rewrap_step, decide_rewrap_step, finish_rewrap_step,
};
use nv_stx_errors::{auz, err, md};
use nv_stx_metadata::records::idempotency::STATUS_ADMITTED;

const OUTBOX_EVENT: u8 = 0x70;
const IDEMPOTENCY: u8 = 0x0B;

fn kr_scope(ns: u8) -> MetadataScope {
    MetadataScope::for_test_key_rewrap_admin(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
    )
}

fn kr_idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: "namespaces.keys.rewrap".into(),
        ..idem(fp, d)
    }
}

fn draft() -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
    Ok((
        OutboxEventDraft {
            event_id: OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit(0x77)),
            policy_generation: 1,
            trace_id: None,
            data: b"key rewrap step".to_vec(),
        },
        [0xAF; 16],
    ))
}

fn admit(mem: &Mem, ns: u8, i: &ProfileIdempotency) -> Result<RewrapAdmission, MdError> {
    block_on(admit_rewrap_step(mem, &kr_scope(ns), i, draft))
}

fn record(mem: &Mem, ns: u8, i: &ProfileIdempotency) -> Option<IdempotencyRecord> {
    mem.get::<IdempotencyRecord>(
        &kr_scope(ns),
        &nv_stx_metadata::authority::IdempotencyRecordKey {
            actor_id: *actor().as_bytes(),
            idem_key: nv_stx_metadata::records::idempotency::idem_key_of(&i.key_fingerprint),
        },
    )
    .map(|r| r.record)
}

/// The member fixture holding `namespace.key-admin` (or `role`) on namespace `on`, stored in namespace `on`.
fn member_with(role: [u8; 16], on: u8) -> Mem {
    use nv_stx_metadata::records::role_binding::binding_subject::Subject;
    let mem = member();
    let b = binding(
        0xB1,
        Subject::PrincipalId(actor().as_bytes().to_vec()),
        role,
        on,
    );
    plant_binding(&mem, on, &b);
    mem
}

fn assert_nothing_written(mem: &Mem, case: &str) {
    assert_eq!(rows_of(mem, IDEMPOTENCY), 0, "{case}: a 0x0B row");
    assert_eq!(rows_of(mem, OUTBOX_EVENT), 0, "{case}: an audit row");
}

/// ALLOW (nv-stx7's condition 1; condition 7): the tenant root and a key-admin of this namespace are admitted; the
/// admit writes exactly one record in progress and one audit row; the finish stores the answer; a replay returns it
/// with no second audit row and no second step (the admit answers Replay, which runs nothing).
#[test]
fn s43_allow_the_tenant_root_and_a_key_admin_of_this_namespace() {
    use nv_stx_auth::catalogue::ROLE_NAMESPACE_KEY_ADMIN;
    for (mem, who) in [
        (owned(), "the tenant root"),
        (member_with(ROLE_NAMESPACE_KEY_ADMIN, A), "a key-admin of A"),
    ] {
        let i = kr_idem(0x5101, 0xD5);
        assert_eq!(
            block_on(decide_rewrap_step(&mem, &kr_scope(A), &i)).unwrap(),
            RewrapAdmission::Fresh(None),
            "{who}"
        );
        assert_nothing_written(&mem, who);
        let RewrapAdmission::Fresh(Some(audit)) = admit(&mem, A, &i).unwrap() else {
            panic!("{who}: not admitted");
        };
        assert_eq!(audit.event_id, [0xAF; 16]);
        assert_eq!(rows_of(&mem, IDEMPOTENCY), 1, "{who}");
        assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1, "{who}");
        let r = record(&mem, A, &i).unwrap();
        assert_eq!((r.status, r.answer.as_slice()), (STATUS_ADMITTED, &[][..]));
        assert_eq!(r.operation, "namespaces.keys.rewrap");
        let answer = br#"{"rewrapped":2}"#;
        block_on(finish_rewrap_step(&mem, &kr_scope(A), &i, answer)).unwrap();
        let r = record(&mem, A, &i).unwrap();
        assert_eq!((r.status, r.answer.as_slice()), (200, &answer[..]));
        // a repeated finish of the same answer is a no-op; another answer is never written over it
        block_on(finish_rewrap_step(&mem, &kr_scope(A), &i, answer)).unwrap();
        assert!(block_on(finish_rewrap_step(&mem, &kr_scope(A), &i, b"{}")).is_err());
        // the replay: the stored answer, the admit's audit row, nothing new
        let want = RewrapAdmission::Replay {
            answer: answer.to_vec(),
            audit,
        };
        assert_eq!(
            block_on(decide_rewrap_step(&mem, &kr_scope(A), &i)).unwrap(),
            want
        );
        assert_eq!(admit(&mem, A, &i).unwrap(), want, "{who}");
        assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1, "{who}: one audit row");
        assert_eq!(rows_of(&mem, IDEMPOTENCY), 1, "{who}: one record");
    }
}

/// DENY (nv-stx7's condition 1): an Active member holding only `namespace.admin` is refused `AUZ_DENIED` by the decision
/// and the admit, with no record and no audit row.
#[test]
fn s43_deny_a_principal_without_the_rewrap_action() {
    use nv_stx_auth::catalogue::ROLE_NAMESPACE_ADMIN;
    let mem = member_with(ROLE_NAMESPACE_ADMIN, A);
    let i = kr_idem(0x5102, 0xD5);
    assert_eq!(
        block_on(decide_rewrap_step(&mem, &kr_scope(A), &i))
            .unwrap_err()
            .code(),
        auz::AUZ_DENIED
    );
    assert_eq!(admit(&mem, A, &i).unwrap_err().code(), auz::AUZ_DENIED);
    assert_nothing_written(&mem, "namespace.admin");
    // non-vacuity: no binding at all is refused the same way
    let mem = member();
    assert_eq!(admit(&mem, A, &i).unwrap_err().code(), auz::AUZ_DENIED);
}

/// DENY (conditions 2 and 3): a key-admin bound on namespace A calling the step in namespace B (the namespace is the
/// scope's, from the route path) is `AUZ_DENIED`, nothing written; PRESERVE: the same member in A is admitted.
#[test]
fn s43_deny_a_key_admin_of_namespace_a_calling_namespace_b() {
    use nv_stx_auth::catalogue::ROLE_NAMESPACE_KEY_ADMIN;
    let mem = member_with(ROLE_NAMESPACE_KEY_ADMIN, A);
    let i = kr_idem(0x5103, 0xD5);
    assert_eq!(admit(&mem, B, &i).unwrap_err().code(), auz::AUZ_DENIED);
    assert_nothing_written(&mem, "A's key-admin in B");
    assert!(matches!(
        admit(&mem, A, &i).unwrap(),
        RewrapAdmission::Fresh(Some(_))
    ));
}

/// Condition 7 and the SEAM-17/18 owner's addendum (b): DENY another digest under a used key
/// (`ERR_IDEMPOTENCY_KEY_REUSED`) and the same key while in progress (`MD_CONFLICT`), nothing written; ALLOW, after a
/// crash between admit and finish (the finish never ran), a NEW key proceeds and finishes, the old key staying in
/// progress.
#[test]
fn s43_a_step_in_progress_wedges_only_its_own_key() {
    let mem = owned();
    let crashed = kr_idem(0x5104, 0xD5);
    assert!(matches!(
        admit(&mem, A, &crashed).unwrap(),
        RewrapAdmission::Fresh(Some(_))
    ));
    // the finish never runs (the step crashed)
    let before = mem.snapshot();
    assert_eq!(
        admit(&mem, A, &crashed).unwrap_err().code(),
        md::MD_CONFLICT
    );
    assert_eq!(
        block_on(decide_rewrap_step(&mem, &kr_scope(A), &crashed))
            .unwrap_err()
            .code(),
        md::MD_CONFLICT
    );
    assert_eq!(
        admit(&mem, A, &kr_idem(0x5104, 0xD6)).unwrap_err().code(),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before, "nothing written by the refusals");
    let fresh = kr_idem(0x5105, 0xD5);
    assert!(matches!(
        admit(&mem, A, &fresh).unwrap(),
        RewrapAdmission::Fresh(Some(_))
    ));
    block_on(finish_rewrap_step(&mem, &kr_scope(A), &fresh, b"{}")).unwrap();
    assert_eq!(record(&mem, A, &fresh).unwrap().status, 200);
    assert_eq!(record(&mem, A, &crashed).unwrap().status, STATUS_ADMITTED);
}

/// DENY (SEAM-03 INV-MD-02): a scope of another purpose (the profile update's), and one acting as another actor, are
/// `MD_SCOPE_VIOLATION` before anything is read.
#[test]
fn s43_deny_any_scope_but_the_key_rewrap_admin_one() {
    let mem = owned();
    let i = kr_idem(0x5106, 0xD5);
    let reads = mem.reads();
    assert_eq!(
        block_on(admit_rewrap_step(&mem, &grant_scope(A), &i, draft))
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    let other = ProfileIdempotency {
        actor: PrincipalId::from_bytes(OTHER).unwrap(),
        ..i
    };
    assert_eq!(
        block_on(decide_rewrap_step(&mem, &kr_scope(A), &other))
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.reads(), reads);
}
