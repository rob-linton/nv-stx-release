//! S4.21: the cluster logout (`DELETE /v1/auth/sessions/current` on `agent.mgmt.cluster`) and the cluster login's
//! `mgt.session.created` record, end to end through the real listener against the parent module's stand-in storage
//! (its revoke is CP-019's compare-and-set: Active to Revoked (Logout), `ALREADY_REVOKED`, or `REFUSED` with nothing
//! written), over a journal that can refuse an audit record ([`AuditFault`]). The storage and CP-019 halves are proved in
//! nv-stx-storage `scc_issue::tests::revoke` and CP-019 `cluster_revoke_tests`.
//!
//! - ALLOW: a logout is `204` after exactly one `mgt.session.revoked` record (`action` 9, target the cluster session,
//!   actor its principal), and the same token is then `401 AUZ_SESSION_REVOKED`; a second session of the same user
//!   still works; each login writes exactly one `mgt.session.created` (`action` 8) before its `201`.
//! - DENY: logout with token A leaves session B Active; a node token is refused at the cluster logout (and a cluster
//!   token at the node one); a revoked or unknown token gets the verify's answer with no revoke call, no write and no
//!   audit; a logout whose audit fails is `503` with the session revoked, and the same token is refused afterwards; a
//!   login whose audit fails is `503` with no token and its session revoked (Logout); the loser of a concurrent logout
//!   gets `AUZ_SESSION_REVOKED` with no second write and no audit (one winner, one record); no log line or audit record
//!   carries the token or its hash.

use std::sync::atomic::AtomicBool;

use nv_stx_auth::cluster_session::issue_wire;
use nv_stx_auth::session::RevokeReason;
use nv_stx_telemetry::audit::kinds::{MGT_SESSION_CREATED, MGT_SESSION_REVOKED};

use super::*;
use crate::bootstrap_store::Journal;
use crate::journal::store::PersistError;
use nv_stx_journal::frame::Frame;

/// The host journal, whose audit-only door refuses while `fail` is set (a full audit share: nothing is written and the
/// journal stays writable); every other door is the store's own.
struct AuditFault {
    store: Store,
    fail: Arc<AtomicBool>,
}

impl Journal for AuditFault {
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        Journal::append_batch(&mut self.store, records)
    }
    fn append_local_only(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        Journal::append_local_only(&mut self.store, records)
    }
    fn append_teardown(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        Journal::append_teardown(&mut self.store, records)
    }
    fn append_audit_event(
        &mut self,
        ev: &nv_stx_telemetry::audit::DecodedAuditEvent,
    ) -> Result<u64, PersistError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(PersistError::AuditReserveFull);
        }
        Journal::append_audit_event(&mut self.store, ev)
    }
    fn frames(&self) -> &[Frame] {
        Journal::frames(&self.store)
    }
    fn read_only(&self) -> bool {
        Journal::read_only(&self.store)
    }
    fn node_id(&self) -> Option<[u8; 16]> {
        Journal::node_id(&self.store)
    }
    fn audit_tier(&self) -> Option<nv_stx_telemetry::audit::proto::ReserveTier> {
        Journal::audit_tier(&self.store)
    }
}

/// One `mgt.session.*` J1 record of a session: what the logout and login tests read back.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionAudit {
    kind: u32,
    action: u32,
    target: String,
    session: Vec<u8>,
    principal: Vec<u8>,
    actor_session: Vec<u8>,
}

/// A fresh journal behind [`AuditFault`] and the issuer host over it, with the tenant root in storage.
struct Logout {
    _dir: TmpDir,
    journal: Arc<Mutex<AuditFault>>,
    fail: Arc<AtomicBool>,
    h: Arc<ClaimHost>,
    seen: Arc<Seen>,
    stand: Arc<Stand>,
}

fn logout_fixture(tag: &str, last: u8) -> Logout {
    let dir = tmp(tag);
    let fail = Arc::new(AtomicBool::new(false));
    let journal = Arc::new(Mutex::new(AuditFault {
        store: Store::open_settled(&dir.0, *node(last).as_bytes()).unwrap(),
        fail: Arc::clone(&fail),
    }));
    let stand = Stand::new(root(&phc()));
    let (h, seen, _) = issuer_host_on(
        Arc::clone(&journal) as Arc<Mutex<dyn Journal>>,
        last,
        &stand,
    );
    Logout {
        _dir: dir,
        journal,
        fail,
        h,
        seen,
        stand,
    }
}

/// The ID of the `n`th session the stand issues (from 1).
fn sid(n: u8) -> Vec<u8> {
    vec![0x50 + n; 16]
}

impl Logout {
    fn login(&self) -> (u16, String, String) {
        ask_on(
            &self.h,
            Authority::Cluster,
            &login_request("local", USER, PW),
        )
    }

    fn token(&self) -> String {
        let (status, _, body) = self.login();
        assert_eq!(status, 201, "{body}");
        json(&body)["access_token"].as_str().unwrap().to_owned()
    }

    /// `DELETE /v1/auth/sessions/current` on the cluster listener with `token` as the bearer.
    fn logout(&self, token: &str) -> (u16, String, String) {
        ask_on(
            &self.h,
            Authority::Cluster,
            &with_auth(
                "DELETE",
                CURRENT_SESSION_PATH,
                Some(&format!("Bearer {token}")),
            ),
        )
    }

    /// A cluster route other than the logout, with `token`: the security-profile `PATCH` (`200` once per fixture).
    fn patch(&self, token: &str) -> (u16, String, String) {
        patch_with(&self.h, &format!("Bearer {token}"), "\"r1\"")
    }

    /// The journal's `mgt.session.created` and `mgt.session.revoked` records, in order.
    fn session_audits(&self) -> Vec<SessionAudit> {
        use nv_stx_telemetry::audit::proto::actor::Actor as A;
        let j = self.journal.lock().unwrap();
        Journal::frames(&*j)
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .map(|f| {
                nv_stx_telemetry::audit::decode(&f.payload)
                    .unwrap()
                    .event()
                    .clone()
            })
            .filter(|ev| [MGT_SESSION_CREATED, MGT_SESSION_REVOKED].contains(&ev.kind_code))
            .map(|ev| {
                let target = ev.target.clone().expect("a target");
                let Some(A::Principal(p)) = ev.actor.clone().and_then(|a| a.actor) else {
                    panic!("a session record's actor is its principal");
                };
                SessionAudit {
                    kind: ev.kind_code,
                    action: ev.action,
                    target: target.resource_kind,
                    session: target.resource_id,
                    principal: p.principal_id,
                    actor_session: p.session_id,
                }
            })
            .collect()
    }

    /// The journal's audit record payloads, whole.
    fn audit_payloads(&self) -> Vec<Vec<u8>> {
        let j = self.journal.lock().unwrap();
        Journal::frames(&*j)
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .map(|f| f.payload.clone())
            .collect()
    }

    fn revokes(&self) -> (usize, usize) {
        (
            self.stand.revokes.load(Ordering::SeqCst),
            self.stand.revoke_writes.load(Ordering::SeqCst),
        )
    }
}

fn created(n: u8) -> SessionAudit {
    SessionAudit {
        kind: MGT_SESSION_CREATED,
        action: 8,
        target: "cluster_session".into(),
        session: sid(n),
        principal: PRINCIPAL.to_vec(),
        actor_session: sid(n),
    }
}

fn revoked(n: u8) -> SessionAudit {
    SessionAudit {
        kind: MGT_SESSION_REVOKED,
        action: 9,
        ..created(n)
    }
}

/// ALLOW: two logins write one `mgt.session.created` each (before their `201`s); the logout of the first is `204`
/// after one `mgt.session.revoked` for exactly that session, sent to storage as the hash of the presented token and the
/// verify's session ID (never the token text), and the same token is then `401 AUZ_SESSION_REVOKED` on every route.
/// DENY + PRESERVE: the second session stays Active and still reaches a route; a second logout of the revoked token is
/// the verify's `AUZ_SESSION_REVOKED`, with no revoke call, no write and no record.
#[test]
fn s421_a_cluster_logout_revokes_the_presented_session_and_audits_it_before_the_204() {
    let f = logout_fixture("cluster-logout", 70);
    let one = f.token();
    assert_eq!(f.session_audits(), [created(1)], "one record per login");
    let two = f.token();
    assert_eq!(f.session_audits(), [created(1), created(2)]);

    let (status, _, body) = f.logout(&one);
    assert_eq!(status, 204, "{body}");
    assert!(body.is_empty());
    assert_eq!(
        f.session_audits(),
        [created(1), created(2), revoked(1)],
        "one revoked record, for the presented session"
    );
    assert_eq!(f.revokes(), (1, 1));
    {
        let d = f.seen.dispatches.lock().unwrap();
        let (role, origin, rq) = d.last().unwrap();
        assert_eq!(rq.operation, OP_SESSION_REVOKE);
        assert_eq!(role, HandlerRole::Authorization.wire());
        assert_eq!(*origin, Origin::Host);
        let ask = issue_wire::decode_revoke_request(&rq.body).unwrap();
        assert_eq!(ask.token_hash, *TokenHash::of(&one).as_bytes());
        assert_eq!(ask.session_id.to_vec(), sid(1));
        assert!(
            !rq.body.windows(one.len()).any(|w| w == one.as_bytes()),
            "the token text never leaves the agent"
        );
    }
    assert_eq!(
        f.stand.state_of(0),
        SessionState::Revoked {
            reason: RevokeReason::Logout
        }
    );
    assert_eq!(f.stand.state_of(1), SessionState::Active, "B stays Active");

    // DENY: the same token, on another route and on the logout again
    let (status, _, body) = f.patch(&one);
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_SESSION_REVOKED")
    );
    let (status, _, body) = f.logout(&one);
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_SESSION_REVOKED")
    );
    assert_eq!(f.revokes(), (1, 1), "no revoke call, no write");
    assert_eq!(f.session_audits().len(), 3, "no record");

    // ALLOW: the second session still works
    let (status, _, body) = f.patch(&two);
    assert_eq!(status, 200, "{body}");
}

/// DENY: a token storage never issued is the verify's `401 AUZ_TOKEN_INVALID` at the cluster logout, with no revoke
/// call and no record; a node session's token is refused at the cluster logout the same way and a cluster token at the
/// node logout, each session staying usable on its own listener (PRESERVE).
#[test]
fn s421_an_unknown_or_node_token_is_refused_at_the_cluster_logout() {
    let f = logout_fixture("cluster-logout-deny", 71);
    let cluster_token = f.token();
    claim(&f.h, "admin");
    let node_token = login(&f.h, "admin");
    let unknown = token::issue(TokenKind::Access).unwrap();
    let audits = f.session_audits();
    for bearer in [unknown.text(), node_token.as_str()] {
        let (status, _, body) = f.logout(bearer);
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{body}"
        );
    }
    let (status, _, body) = ask(
        &f.h,
        &with_auth(
            "DELETE",
            CURRENT_SESSION_PATH,
            Some(&format!("Bearer {cluster_token}")),
        ),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_TOKEN_INVALID"),
        "a cluster token at the node logout: {body}"
    );
    assert_eq!(f.revokes(), (0, 0), "no revoke call");
    assert_eq!(f.session_audits(), audits, "no record");
    assert_eq!(f.stand.state_of(0), SessionState::Active);
    // PRESERVE: each token on its own listener
    let (status, _, body) = ask(
        &f.h,
        &with_auth("GET", ME_PATH, Some(&format!("Bearer {node_token}"))),
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = f.logout(&cluster_token);
    assert_eq!(status, 204, "{body}");
}

/// The XO's required test (DENY): a logout whose `mgt.session.revoked` record is not written is `503
/// AUZ_DEPENDENCY_UNAVAILABLE` (SEAM-14 §3.21: it stays revoked), and the same token is refused afterwards with
/// `AUZ_SESSION_REVOKED`, on the logout and on another route; no record was written. PRESERVE: with the journal back,
/// a new session's logout is `204` with its record.
#[test]
fn s421_a_logout_whose_audit_fails_is_503_and_the_token_stays_refused() {
    let f = logout_fixture("cluster-logout-audit", 72);
    let one = f.token();
    f.fail.store(true, Ordering::SeqCst);
    let (status, _, body) = f.logout(&one);
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
        "{body}"
    );
    assert_eq!(
        f.stand.state_of(0),
        SessionState::Revoked {
            reason: RevokeReason::Logout
        }
    );
    assert_eq!(f.revokes(), (1, 1));
    f.fail.store(false, Ordering::SeqCst);
    let (status, _, body) = f.logout(&one);
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_SESSION_REVOKED")
    );
    let (status, _, body) = f.patch(&one);
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_SESSION_REVOKED")
    );
    assert_eq!(f.revokes(), (1, 1), "the retry made no revoke call");
    assert_eq!(f.session_audits(), [created(1)], "no revoked record");
    // PRESERVE
    let two = f.token();
    let (status, _, body) = f.logout(&two);
    assert_eq!(status, 204, "{body}");
    assert_eq!(f.session_audits(), [created(1), created(2), revoked(2)]);
}

/// DENY (nv-stx7's condition 5): a login whose `mgt.session.created` record is not written is `503` with no token in
/// the answer, and its session is revoked (Logout) once through storage, by the hash of the token never returned and
/// the session's ID; no record was written. When that revoke fails too, the answer is the same `503`, and one warning
/// names the session ID only. PRESERVE: with the journal back, a login is `201` with its one record.
#[test]
fn s421_a_login_whose_audit_fails_is_503_with_no_token_and_the_session_revoked() {
    let f = logout_fixture("cluster-login-audit", 73);
    f.fail.store(true, Ordering::SeqCst);
    let (status, _, body) = f.login();
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
        "{body}"
    );
    assert!(
        !body.contains("nvx1a_") && !body.contains("access_token"),
        "no token: {body}"
    );
    assert_eq!(f.stand.rows(), 1);
    assert_eq!(
        f.stand.state_of(0),
        SessionState::Revoked {
            reason: RevokeReason::Logout
        },
        "the session is not Active"
    );
    assert_eq!(f.revokes(), (1, 1), "one revoke, no retry");
    {
        let d = f.seen.dispatches.lock().unwrap();
        let rq = &d.last().unwrap().2;
        assert_eq!(rq.operation, OP_SESSION_REVOKE);
        let ask = issue_wire::decode_revoke_request(&rq.body).unwrap();
        let stored = f.stand.sessions.lock().unwrap()[0].access_hash;
        assert_eq!(ask.token_hash, *stored.as_bytes());
        assert_eq!(ask.session_id.to_vec(), sid(1));
    }
    assert!(f.session_audits().is_empty(), "no record");

    // the revoke fails too: the same 503, the session ID alone in the warning
    f.stand.revoke_down.store(true, Ordering::SeqCst);
    let log = Arc::new(Mutex::new(String::new()));
    let (status, _, body) =
        tracing::subscriber::with_default(Capture::on(Arc::clone(&log)), || f.login());
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE")
    );
    assert!(!body.contains("nvx1a_"), "no token: {body}");
    assert_eq!(f.revokes(), (2, 1), "one more revoke, no retry");
    assert_eq!(f.stand.state_of(1), SessionState::Active);
    let text = log.lock().unwrap().clone();
    let sid2 = CredentialId::from_bytes([0x52; 16]).unwrap().to_text();
    assert!(
        text.contains("revoke did not land") && text.contains(&sid2),
        "the warning names the session: {text}"
    );
    let stored = f.stand.sessions.lock().unwrap()[1].access_hash;
    let hex: String = stored
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!text.contains(&hex) && !text.contains(&hex[..16]), "{text}");
    assert!(!text.contains("nvx1a_"), "{text}");

    // PRESERVE
    f.fail.store(false, Ordering::SeqCst);
    f.stand.revoke_down.store(false, Ordering::SeqCst);
    let (status, _, body) = f.login();
    assert_eq!(status, 201, "{body}");
    assert_eq!(f.session_audits(), [created(3)]);
}

/// DENY (nv-stx7's condition 2, the race loser): a session another logout revoked between this request's verify and
/// its revoke gets `401 AUZ_SESSION_REVOKED` with no write and no record; a session revoked for another reason in the
/// same window is storage's refusal, `401 AUZ_TOKEN_INVALID`, and its row is left as it was (never overwritten to
/// Logout). Storage unavailable at the revoke is `503` with the session still Active and no record.
#[test]
fn s421_a_logout_that_loses_the_compare_and_set_writes_and_audits_nothing() {
    let f = logout_fixture("cluster-logout-cas", 74);
    let one = f.token();
    let two = f.token();
    let three = f.token();
    let audits = f.session_audits();
    // the concurrent winner's commit, after this request's verify
    *f.stand.before_revoke.lock().unwrap() = Some(Box::new(|st: &Stand| {
        st.sessions.lock().unwrap()[0].state = SessionState::Revoked {
            reason: RevokeReason::Logout,
        };
    }));
    let (status, _, body) = f.logout(&one);
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_SESSION_REVOKED"),
        "{body}"
    );
    *f.stand.before_revoke.lock().unwrap() = Some(Box::new(|st: &Stand| {
        st.sessions.lock().unwrap()[1].state = SessionState::Revoked {
            reason: RevokeReason::Administrative,
        };
    }));
    let (status, _, body) = f.logout(&two);
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_TOKEN_INVALID"),
        "{body}"
    );
    assert_eq!(
        f.stand.state_of(1),
        SessionState::Revoked {
            reason: RevokeReason::Administrative
        },
        "another reason is never overwritten"
    );
    f.stand.revoke_down.store(true, Ordering::SeqCst);
    let (status, _, body) = f.logout(&three);
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
        "{body}"
    );
    assert_eq!(f.stand.state_of(2), SessionState::Active);
    assert_eq!(f.revokes(), (3, 0), "three revoke calls, no write");
    assert_eq!(f.session_audits(), audits, "no record");
}

/// DENY (nv-stx7's condition 2): two logouts of one token at once have exactly one winner: one `204`, one `401
/// AUZ_SESSION_REVOKED` (the verify's, or storage's `ALREADY_REVOKED` when both verified first), one write and one
/// `mgt.session.revoked` record, whatever the interleaving. Eight rounds, each on a fresh session.
#[test]
fn s421_a_concurrent_logout_has_one_winner_and_one_record() {
    let f = logout_fixture("cluster-logout-race", 75);
    for round in 1..=8u8 {
        let t = f.token();
        let answers: Vec<(u16, String, String)> = std::thread::scope(|s| {
            let joins: Vec<_> = (0..2).map(|_| s.spawn(|| f.logout(&t))).collect();
            joins.into_iter().map(|j| j.join().unwrap()).collect()
        });
        let mut statuses: Vec<(u16, String)> = answers
            .iter()
            .map(|(s, _, b)| {
                (
                    *s,
                    if b.is_empty() {
                        String::new()
                    } else {
                        detail(b)
                    },
                )
            })
            .collect();
        statuses.sort();
        assert_eq!(
            statuses,
            [
                (204, String::new()),
                (401, "AUZ_SESSION_REVOKED".to_owned())
            ],
            "round {round}"
        );
        let revoked_records = f
            .session_audits()
            .iter()
            .filter(|a| a.kind == MGT_SESSION_REVOKED && a.session == sid(round))
            .count();
        assert_eq!(revoked_records, 1, "round {round}");
        assert_eq!(
            f.stand.revoke_writes.load(Ordering::SeqCst),
            usize::from(round)
        );
    }
}

/// No log line and no audit record on the logout's and the login's paths (a logout, a refused logout, a logout whose
/// record failed, a login whose record failed) carries the token text, its body or its hash. Harness: the capture saw
/// the logout's own lines.
#[test]
fn s421_no_log_or_audit_record_carries_the_token_or_its_hash() {
    let f = logout_fixture("cluster-logout-logs", 76);
    let log = Arc::new(Mutex::new(String::new()));
    let tokens: Vec<String> =
        tracing::subscriber::with_default(Capture::on(Arc::clone(&log)), || {
            let one = f.token();
            let two = f.token();
            assert_eq!(f.logout(&one).0, 204);
            assert_eq!(f.logout(&one).0, 401);
            f.fail.store(true, Ordering::SeqCst);
            assert_eq!(f.logout(&two).0, 503);
            assert_eq!(f.login().0, 503);
            f.fail.store(false, Ordering::SeqCst);
            vec![one, two]
        });
    let text = log.lock().unwrap().clone();
    assert!(
        text.contains("cluster logout on agent.mgmt.cluster")
            && text.contains("its audit record was not written"),
        "harness: {text}"
    );
    let payloads = f.audit_payloads();
    assert!(!payloads.is_empty(), "harness: records were written");
    let stored: Vec<TokenHash> = f
        .stand
        .sessions
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.access_hash)
        .collect();
    assert_eq!(stored.len(), 3);
    for t in &tokens {
        assert!(
            !text.contains(t.as_str()) && !text.contains(&t[6..]),
            "token in a log line"
        );
        for p in &payloads {
            assert!(
                !p.windows(t.len()).any(|w| w == t.as_bytes()),
                "token in a record"
            );
        }
    }
    for h in &stored {
        let hex: String = h.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            !text.contains(&hex) && !text.contains(&hex[..16]),
            "hash in a log line"
        );
        assert!(!text.contains(&hex.to_uppercase()), "hash in a log line");
        for p in &payloads {
            assert!(
                !p.windows(32).any(|w| w == h.as_bytes()),
                "hash in a record"
            );
        }
    }
}
