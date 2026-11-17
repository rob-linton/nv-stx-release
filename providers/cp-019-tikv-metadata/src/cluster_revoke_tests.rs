//! S4.21 cluster logout, the CP-019 half: `session_revoke` over the in-memory store of `cluster_issue_tests` (the real
//! `ScopeGate` before every read and write, which sees every point read's answer as `TikvTxn`'s does; a commit applied
//! only if every compare-and-set still holds). Sessions are written by the real `session_issue` first. TEST-ONLY
//! (never integration evidence, INV-MD-46).
//!
//! - ALLOW: an Active row is revoked Active -> Revoked (Logout) in one commit, every other field unchanged (field 24
//!   stays the issue's CommitId), the `0x29` row kept, and the verifier's `resolve` then reads it as revoked (Logout);
//!   a resend is `AlreadyRevoked` with nothing written; a second session of the same principal stays Active.
//! - DENY: an unknown hash, an index naming another session than the caller's, a row Revoked for another reason, an
//!   Expired row and an Active row past a deadline are each the one `Refused`, with no commit and nothing written; a
//!   concurrent logout committing first makes this one `AlreadyRevoked` with one write in all; an ambiguous commit is
//!   settled by re-reading the row (`RevokedUnconfirmed`), never by a commit identity; another scope reads nothing.

use super::*;
use crate::cluster_session::{resolve, to_cluster_view};
use nv_stx_auth::session::{RevokeReason, SessionState};
use nv_stx_metadata::records::cluster_session::{STATE_EXPIRED, STATE_REVOKED};

const SID2: [u8; 16] = [0x2A; 16];
const HASH2: [u8; 32] = [0x5C; 32];

fn revoke_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_session_revoke(deadline(), commit(0x41))
}

fn ask(hash: [u8; 32], sid: [u8; 16], now_ms: u64) -> RevokeRequest {
    RevokeRequest {
        token_hash: hash,
        session_id: CredentialId::from_bytes(sid).unwrap(),
        now_ms,
    }
}

fn revoke(store: &Store, req: &RevokeRequest) -> Result<Revoke, MdError> {
    block_on(session_revoke(store, &revoke_scope(), req))
}

/// A store holding the account and one issued session (`SID`, `HASH`).
fn issued() -> Store {
    let store = Store::account(Some(TENANT));
    assert!(matches!(
        issue(&store, &request(Some(TENANT))).unwrap(),
        Issue::Issued(_)
    ));
    store
}

/// The stored `0x28` row of `sid` and its revision.
fn stored(store: &Store, sid: [u8; 16]) -> (ClusterSessionRecord, u64) {
    let key = session_key(sid);
    let bytes = store.rows.lock().unwrap().get(&key).cloned().unwrap();
    let v = crate::authority::decode_record::<ClusterSessionRecord>(&key, &bytes).unwrap();
    (v.record, v.revision)
}

/// Rewrites the stored `0x28` row of `sid` as `r` at `revision` (a writer this test stands in for).
fn rewrite(store: &Store, sid: [u8; 16], r: &ClusterSessionRecord, revision: u64) {
    let key = session_key(sid);
    let mut body = Vec::new();
    r.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: <ClusterSessionRecord as Record>::DOMAIN,
        family: <ClusterSessionRecord as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <ClusterSessionRecord as Record>::SCHEMA_ID,
        schema_version: <ClusterSessionRecord as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    store.put_raw(key, encode_value(&kh, &header, &body).unwrap());
}

/// ALLOW: one commit moves the row Active -> Revoked (Logout) at the next revision, nothing else changed: field 24 is
/// still the issue's CommitId (nv-stx5's condition 1), the `0x29` row is kept (condition 3), and the verifier's resolve
/// reads the session as revoked (Logout), never as unknown, so `verify_cluster_access` answers AUZ_SESSION_REVOKED.
/// ALLOW: a resend is `AlreadyRevoked` and writes nothing.
#[test]
fn s421_revoke_moves_an_active_row_to_revoked_logout_and_keeps_the_index() {
    let store = issued();
    let (before, rev) = stored(&store, SID);
    let index_before = store.rows.lock().unwrap().get(&index_key(HASH)).cloned();
    let commits = store.n(&store.commits);
    assert_eq!(
        revoke(&store, &ask(HASH, SID, T0 + 1)).unwrap(),
        Revoke::Revoked
    );
    assert_eq!(store.n(&store.commits), commits + 1);
    let (after, rev_after) = stored(&store, SID);
    assert_eq!(rev_after, rev + 1);
    assert_eq!(
        after,
        ClusterSessionRecord {
            state: STATE_REVOKED,
            revoke_reason: 1,
            ..before.clone()
        }
    );
    assert!(
        after.records_commit(&commit(0x31)),
        "field 24 stays the issue's"
    );
    assert!(!after.records_commit(&commit(0x41)));
    assert_eq!(
        store.rows.lock().unwrap().get(&index_key(HASH)).cloned(),
        index_before,
        "the 0x29 row is kept"
    );
    let found = block_on(resolve(&store, &read_scope(), Some(cluster()), &HASH))
        .unwrap()
        .expect("the revoked session still resolves");
    let (view, _) = to_cluster_view(&found).unwrap();
    assert_eq!(
        view.record.state,
        SessionState::Revoked {
            reason: RevokeReason::Logout
        }
    );

    // a resend: AlreadyRevoked, nothing written, no commit
    let rows = store.rows.lock().unwrap().clone();
    let commits = store.n(&store.commits);
    assert_eq!(
        revoke(&store, &ask(HASH, SID, T0 + 2)).unwrap(),
        Revoke::AlreadyRevoked
    );
    assert_eq!(*store.rows.lock().unwrap(), rows);
    assert_eq!(store.n(&store.commits), commits);
}

/// ALLOW: a second session of the same principal (its own hash and ID) stays Active when the first is revoked; DENY,
/// paired: the first token's hash with the second session's ID (an index naming another session) is refused and
/// leaves both rows as they were.
#[test]
fn s421_revoke_is_keyed_by_the_presented_hash_only() {
    let store = issued();
    let second = IssueRequest {
        token_hash: HASH2,
        session_id: CredentialId::from_bytes(SID2).unwrap(),
        ..request(Some(TENANT))
    };
    assert!(matches!(issue(&store, &second).unwrap(), Issue::Issued(_)));
    let rows = store.rows.lock().unwrap().clone();
    assert_eq!(
        revoke(&store, &ask(HASH, SID2, T0 + 1)).unwrap(),
        Revoke::Refused
    );
    assert_eq!(*store.rows.lock().unwrap(), rows, "nothing written");
    let (s2, rev2) = stored(&store, SID2);
    assert_eq!(
        revoke(&store, &ask(HASH, SID, T0 + 1)).unwrap(),
        Revoke::Revoked
    );
    assert_eq!(stored(&store, SID2), (s2.clone(), rev2), "B untouched");
    assert_eq!(s2.state, STATE_ACTIVE);
    assert_eq!(stored(&store, SID).0.state, STATE_REVOKED);
}

/// DENY: one identical `Refused`, no commit, nothing written, for each of: an unknown hash, an index naming another
/// session than the caller's, a row Revoked for another reason (Administrative, RefreshReuse: never overwritten, its
/// reason never replaced), an Expired row, an Active row at or past its access, idle or absolute deadline, a row whose
/// value does not decode, and an index row that does not decode.
#[test]
fn s421_every_revoke_refusal_is_one_answer_and_writes_nothing() {
    let mut cases: Vec<(&str, Store, RevokeRequest)> = Vec::new();
    cases.push(("an unknown hash", issued(), ask([0x77; 32], SID, T0 + 1)));
    cases.push((
        "an index naming another session",
        issued(),
        ask(HASH, SID2, T0 + 1),
    ));
    for (what, state, reason) in [
        ("revoked Administrative", STATE_REVOKED, 2),
        ("revoked RefreshReuse", STATE_REVOKED, 3),
        ("expired", STATE_EXPIRED, 0),
    ] {
        let st = issued();
        let (s, rev) = stored(&st, SID);
        rewrite(
            &st,
            SID,
            &ClusterSessionRecord {
                state,
                revoke_reason: reason,
                ..s
            },
            rev + 1,
        );
        cases.push((what, st, ask(HASH, SID, T0 + 1)));
    }
    let (s, _) = stored(&issued(), SID);
    cases.push((
        "at the access deadline",
        issued(),
        ask(HASH, SID, s.access_expires_at_ms),
    ));
    let st = issued();
    let (s, rev) = stored(&st, SID);
    let idle = T0 + 10;
    rewrite(
        &st,
        SID,
        &ClusterSessionRecord {
            idle_expires_at_ms: idle,
            ..s
        },
        rev + 1,
    );
    cases.push(("past the idle deadline", st, ask(HASH, SID, idle + 1)));
    cases.push((
        "past the absolute deadline",
        issued(),
        ask(HASH, SID, s.absolute_expires_at_ms + 1),
    ));
    let st = issued();
    st.put_raw(session_key(SID), vec![0xFF; 40]);
    cases.push((
        "a session value that does not decode",
        st,
        ask(HASH, SID, T0 + 1),
    ));
    let st = issued();
    st.put_raw(index_key(HASH), vec![0xFF; 40]);
    cases.push((
        "an index value that does not decode",
        st,
        ask(HASH, SID, T0 + 1),
    ));
    for (what, st, req) in cases {
        let rows = st.rows.lock().unwrap().clone();
        let commits = st.n(&st.commits);
        assert_eq!(revoke(&st, &req).unwrap(), Revoke::Refused, "{what}");
        assert_eq!(st.n(&st.commits), commits, "{what}: no commit");
        assert_eq!(*st.rows.lock().unwrap(), rows, "{what}: nothing written");
    }
}

/// DENY (the race, nv-stx7's condition 2): another logout of the same session commits between this one's reads and its
/// commit. This one's compare-and-set fails, the re-read finds Revoked (Logout), and it answers `AlreadyRevoked`: one
/// winner, one write, never a second. PRESERVE, paired: a concurrent writer that leaves the row Active (another field
/// moved) makes this revoke the store's conflict, not a revocation it did not make.
#[test]
fn s421_a_concurrent_logout_has_one_winner() {
    let store = issued();
    let (s, rev) = stored(&store, SID);
    let winner = ClusterSessionRecord {
        state: STATE_REVOKED,
        revoke_reason: 1,
        ..s.clone()
    };
    let w = winner.clone();
    *store.before_commit.lock().unwrap() = Some(Box::new(move |st: &Store| {
        rewrite(st, SID, &w, rev + 1);
    }));
    assert_eq!(
        revoke(&store, &ask(HASH, SID, T0 + 1)).unwrap(),
        Revoke::AlreadyRevoked
    );
    assert_eq!(
        stored(&store, SID),
        (winner, rev + 1),
        "the winner's write alone"
    );

    let store = issued();
    let (s, rev) = stored(&store, SID);
    let moved = ClusterSessionRecord {
        idle_expires_at_ms: s.idle_expires_at_ms - 1,
        ..s
    };
    let m = moved.clone();
    *store.before_commit.lock().unwrap() = Some(Box::new(move |st: &Store| {
        rewrite(st, SID, &m, rev + 1);
    }));
    assert_eq!(
        revoke(&store, &ask(HASH, SID, T0 + 1)).unwrap_err().code(),
        md::MD_CONFLICT
    );
    assert_eq!(
        stored(&store, SID),
        (moved, rev + 1),
        "no revocation landed"
    );
}

/// DENY: an ambiguous commit is never an error the caller must reconcile by a commit identity (none is written): the
/// row is read again, and a row now Revoked (Logout) is `RevokedUnconfirmed` (answered as already revoked, never
/// audited, so no double audit and no acknowledgement without one).
#[test]
fn s421_an_ambiguous_revoke_is_settled_by_the_row_state() {
    let store = issued();
    store.ambiguous.store(true, Ordering::SeqCst);
    assert_eq!(
        revoke(&store, &ask(HASH, SID, T0 + 1)).unwrap(),
        Revoke::RevokedUnconfirmed
    );
    let (s, _) = stored(&store, SID);
    assert_eq!((s.state, s.revoke_reason), (STATE_REVOKED, 1));
    assert!(s.records_commit(&commit(0x31)), "field 24 untouched");
}

/// DENY: a store failure is the store's error (never a refusal) and writes nothing; a scope that is not the self-marked
/// revoke scope (the issue scope, the session-read scope, the lookup scope) reads nothing.
#[test]
fn s421_revoke_store_failure_and_other_scopes() {
    let st = issued();
    st.unreachable.store(true, Ordering::SeqCst);
    let rows = st.rows.lock().unwrap().clone();
    assert_eq!(
        revoke(&st, &ask(HASH, SID, T0 + 1)).unwrap_err().code(),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(*st.rows.lock().unwrap(), rows);
    for scope in [issue_scope(), read_scope(), lookup_scope()] {
        let st = issued();
        let begins = st.n(&st.begins);
        let e = block_on(session_revoke(&st, &scope, &ask(HASH, SID, T0 + 1))).unwrap_err();
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
        assert_eq!(st.n(&st.begins), begins);
    }
}

/// SEAM-14 INV-AUZ-42: the request's Debug prints neither the hash nor the session ID.
#[test]
fn s421_no_revoke_debug_prints_the_hash_or_the_session_id() {
    let text = format!("{:?}", ask(HASH, SID, T0));
    assert_eq!(text, "RevokeRequest { .. }");
}
