//! S4.21 cluster logout: `internal.auz.session_revoke` through the SCC session (`Session::on_packet`), over the issuer
//! tests' in-memory store (the real `ScopeGate`, which sees every read's answer) with real kernel-minted grants. The
//! session is first written by a real `internal.auz.session_issue`.
//!
//! - ALLOW: the host's revoke of an issued session answers `REVOKED` and leaves the `0x28` row Revoked (Logout), field
//!   24 the issue's CommitId, the `0x29` row kept; the verifier's resolve then answers `FOUND` with the session revoked;
//!   a second revoke answers `ALREADY_REVOKED` and writes nothing.
//! - DENY: a provider origin is `AUZ_DENIED` with no admission view, grant or read; a body carrying a token, an unknown
//!   field or no session is `ERR_MALFORMED_MESSAGE` before anything else; no qualified time is 503
//!   `AUZ_TIME_UNTRUSTED` with nothing read; an unknown hash and another session's ID are `REFUSED` with nothing
//!   written; a store failure is 503; an ambiguous commit that landed answers `ALREADY_REVOKED` (never `REVOKED`, so the
//!   agent never audits it twice or acknowledges it unaudited) and logs the session ID only; no log line carries the
//!   token hash.

use nv_stx_auth::cluster_session::issue_wire::{
    Revoked, SessionRevokeRequest, decode_revoke_result, encode_revoke_request,
};

use super::*;

/// A store holding the account and one issued session (`SID`, `hash()`), over a fresh session.
fn issued(l: &SccLaunch, d: &Deps) {
    d.seed_account(Some(TENANT));
    let mut s = opened(l, d);
    let r = send(
        &mut s,
        &host(),
        OP_SESSION_ISSUE,
        encode_issue_request(&input(2)),
    );
    assert!(decode_issue(&r.body).unwrap().is_some(), "issued");
}

fn revoke_body(hash: [u8; 32], sid: [u8; 16]) -> Vec<u8> {
    encode_revoke_request(&hash, &sid)
}

fn outcome(r: &DispatchResponse) -> Revoked {
    assert_eq!(r.status, 200, "{:?}", String::from_utf8_lossy(&r.body));
    decode_revoke_result(&r.body).unwrap()
}

/// ALLOW: revoke, then the resolve reads the session as revoked (Logout), never as unknown; a second revoke is
/// `ALREADY_REVOKED` with no commit and nothing written.
#[test]
fn s421_a_host_revoke_of_an_issued_session_answers_revoked() {
    let (l, d) = (launch(), Deps::new());
    issued(&l, &d);
    let mut s = opened(&l, &d);
    let before = d.stored_session();
    let (lives, _, _, commits, mints) = d.counts();
    let r = send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID));
    assert_eq!(outcome(&r), Revoked::Revoked);
    let after = d.stored_session();
    assert_eq!(
        after,
        ClusterSessionRecord {
            state: 2,
            revoke_reason: 1,
            ..before
        }
    );
    assert!(after.records_commit(&CommitId::from_bytes(ISSUE_COMMIT).unwrap()));
    let (lives2, _, _, commits2, mints2) = d.counts();
    assert_eq!(
        (lives2, commits2, mints2),
        (lives + 1, commits + 1, mints + 1)
    );

    // the verifier's resolve: FOUND, revoked (Logout); the 0x29 row is kept
    let r = send(&mut s, &host(), OP_SESSION_RESOLVE, hash().to_vec());
    let found = wire::decode(&r.body).unwrap().found.expect("still found");
    assert_eq!(
        found.0.record.state,
        nv_stx_auth::session::SessionState::Revoked {
            reason: nv_stx_auth::session::RevokeReason::Logout
        }
    );

    // a second revoke: ALREADY_REVOKED, nothing written, no commit
    let rows = d.store.rows.lock().unwrap().clone();
    let commits = d.store.commits.load(Ordering::SeqCst);
    let r = send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID));
    assert_eq!(outcome(&r), Revoked::AlreadyRevoked);
    assert_eq!(*d.store.rows.lock().unwrap(), rows);
    assert_eq!(d.store.commits.load(Ordering::SeqCst), commits);
}

/// DENY: an unknown hash and another session's ID under the issued hash are each `REFUSED`, the same bytes, no commit,
/// nothing written; PRESERVE on the same fixture: the right pair revokes.
#[test]
fn s421_a_revoke_of_an_unknown_hash_or_another_session_is_refused() {
    let (l, d) = (launch(), Deps::new());
    issued(&l, &d);
    let mut s = opened(&l, &d);
    let rows = d.store.rows.lock().unwrap().clone();
    let commits = d.store.commits.load(Ordering::SeqCst);
    let mut other = SID;
    other[0] ^= 0xFF;
    let a = send(
        &mut s,
        &host(),
        OP_SESSION_REVOKE,
        revoke_body([0x77; 32], SID),
    );
    let b = send(
        &mut s,
        &host(),
        OP_SESSION_REVOKE,
        revoke_body(hash(), other),
    );
    assert_eq!(outcome(&a), Revoked::Refused);
    assert_eq!(a.body, b.body, "one answer");
    assert_eq!(*d.store.rows.lock().unwrap(), rows);
    assert_eq!(d.store.commits.load(Ordering::SeqCst), commits);
    let r = send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID));
    assert_eq!(outcome(&r), Revoked::Revoked);
}

/// DENY: a provider origin is `AUZ_DENIED` (no admission view, grant, read or mint); a body carrying the token, any
/// unknown field, no session or an empty body is `ERR_MALFORMED_MESSAGE` before the time read; no qualified time is
/// 503 `AUZ_TIME_UNTRUSTED` with nothing read.
#[test]
fn s421_revoke_refuses_the_wrong_origin_a_malformed_body_and_no_time() {
    let (l, mut d) = (launch(), Deps::new());
    issued(&l, &d);
    let rows = d.store.rows.lock().unwrap().clone();
    let counts = d.counts();
    {
        let mut s = opened(&l, &d);
        for origin in [
            provider(
                nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
                "cp-023",
            ),
            provider(7, "cp-005"),
        ] {
            let r = send(&mut s, &origin, OP_SESSION_REVOKE, revoke_body(hash(), SID));
            assert_eq!(detail_code(&r), "AUZ_DENIED");
        }
        let mut with_token = revoke_body(hash(), SID);
        let token = b"nvx1a_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        with_token.push(0x1A);
        with_token.push(u8::try_from(token.len()).unwrap());
        with_token.extend_from_slice(token);
        let mut unknown = revoke_body(hash(), SID);
        unknown.extend_from_slice(&[0x20, 0x01]);
        let no_session = SessionRevokeRequest {
            token_hash: hash().to_vec(),
            session_id: Vec::new(),
        }
        .encode_to_vec();
        for (what, body) in [
            ("a token field", with_token),
            ("an unknown field", unknown),
            ("no session", no_session),
            ("empty", Vec::new()),
            ("the hash alone (the resolve's body)", hash().to_vec()),
        ] {
            let r = send(&mut s, &host(), OP_SESSION_REVOKE, body);
            assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{what}");
        }
    }
    assert_eq!(d.counts(), counts, "no admission view, grant, read or mint");
    d.time = None;
    let mut s = opened(&l, &d);
    let r = send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID));
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (503, "AUZ_TIME_UNTRUSTED")
    );
    assert_eq!(d.counts(), counts, "nothing read");
    assert_eq!(*d.store.rows.lock().unwrap(), rows);
}

/// DENY: a store failure is 503 `AUZ_DEPENDENCY_UNAVAILABLE` (never `REFUSED`); an ambiguous commit that landed is
/// `ALREADY_REVOKED` (settled by the row's state, never `REVOKED`) and logs the session ID only, never the hash.
#[test]
fn s421_revoke_store_failure_is_503_and_an_ambiguous_commit_is_already_revoked() {
    let (l, d) = (launch(), Deps::new());
    issued(&l, &d);
    d.store.unreachable.store(true, Ordering::SeqCst);
    let mut s = opened(&l, &d);
    let r = send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID));
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE")
    );
    assert_eq!(d.stored_session().state, 1, "still Active");
    d.store.unreachable.store(false, Ordering::SeqCst);
    d.store.ambiguous.store(true, Ordering::SeqCst);
    let (r, text) = crate::exec::tests::captured(|| {
        let mut s = opened(&l, &d);
        send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID))
    });
    assert_eq!(outcome(&r), Revoked::AlreadyRevoked);
    assert_eq!(
        (d.stored_session().state, d.stored_session().revoke_reason),
        (2, 1)
    );
    let sid_text = CredentialId::from_bytes(SID).unwrap().to_text();
    assert!(text.contains("may be unaudited"), "{text}");
    assert!(text.contains(&sid_text), "the session ID: {text}");
    let hex: String = hash().iter().map(|x| format!("{x:02x}")).collect();
    assert!(!text.contains(&hex) && !text.contains(&hex[..16]), "{text}");
}

/// No log line on the revoke's paths (a revoke, a resend, a refusal, a provider denial, a malformed body, a store
/// failure) carries the token hash. Harness: the capture saw the admission and refusal lines.
#[test]
fn s421_no_revoke_log_carries_the_hash() {
    let ((), text) = crate::exec::tests::captured(|| {
        let (l, d) = (launch(), Deps::new());
        issued(&l, &d);
        let mut s = opened(&l, &d);
        send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID));
        send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID));
        send(
            &mut s,
            &host(),
            OP_SESSION_REVOKE,
            revoke_body([0x77; 32], SID),
        );
        send(
            &mut s,
            &provider(7, "cp-005"),
            OP_SESSION_REVOKE,
            revoke_body(hash(), SID),
        );
        send(&mut s, &host(), OP_SESSION_REVOKE, hash().to_vec());
        d.store.unreachable.store(true, Ordering::SeqCst);
        send(&mut s, &host(), OP_SESSION_REVOKE, revoke_body(hash(), SID));
    });
    assert!(text.contains("SCC dispatch admitted"), "harness: {text}");
    assert!(
        text.contains("SCC cluster issuer refused"),
        "harness: {text}"
    );
    let h = hash();
    let hex: String = h.iter().map(|x| format!("{x:02x}")).collect();
    for n in [
        hex.clone(),
        hex.to_uppercase(),
        hex[..16].to_owned(),
        format!("{:?}", &h[..4]).trim_end_matches(']').to_owned(),
    ] {
        assert!(!text.contains(n.as_str()), "the log carries {n}: {text}");
    }
}
