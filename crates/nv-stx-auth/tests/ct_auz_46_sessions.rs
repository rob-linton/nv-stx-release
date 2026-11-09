//! CT-AUZ-46 unit part (SEAM-14 §3.7; WP-D0-05 S3c): node-scope sessions and their opaque tokens are bound to one
//! audience, one host boot and the principal's current standing. Every refusal is paired with the use it must not
//! break, on the same fixture. Covered here: node token at another node, at a cluster and at a console audience; a
//! recovery token at a `NodeMgmt` endpoint and a `NodeMgmt` token at a recovery endpoint. Since WP-D0-10 slice 1, the
//! console half (SEAM-23 CT-CON-36 unit part): a console's `Sessions` issues and verifies only its own `ConsoleMgmt`
//! sessions, a node token is refused at the console and a console token at the node, even over one shared store.
//! Cluster-to-console arrives with the cluster session slice (listed as not covered in the evidence).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use nv_stx_auth::AuthError;
use nv_stx_auth::local::StoreError;
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, EvictReason, MAX_NODE_SESSIONS, MAX_SESSIONS_PER_PRINCIPAL, MemSessionStore,
    NodeLifetimes, PrincipalStanding, RECOVERY_MS, Restriction, RevokeReason, SessionEvent,
    SessionOwner, SessionRecord, SessionState, SessionStore, Sessions,
};
use nv_stx_auth::token::TokenHash;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ClusterId, ConsoleId, CredentialId, NodeId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;

const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;
const BOOT: [u8; 16] = [7; 16];

fn id16(n: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[12..].copy_from_slice(&n.to_be_bytes());
    b
}
fn node(n: u32) -> NodeId {
    NodeId::from_bytes(id16(n)).unwrap()
}
fn principal(n: u32) -> PrincipalId {
    PrincipalId::from_bytes(id16(1000 + n)).unwrap()
}
fn sid(n: u32) -> CredentialId {
    CredentialId::from_bytes(id16(100_000 + n)).unwrap()
}
fn realm() -> RealmId {
    RealmId::from_bytes(id16(1)).unwrap()
}
fn aal1() -> Assurance {
    Assurance::new(1, 0).unwrap()
}
fn standing(c: u64, p: u64) -> PrincipalStanding {
    PrincipalStanding {
        credential_generation: CredentialGeneration::new(c).unwrap(),
        policy_generation: p,
    }
}
fn me() -> Audience {
    Audience::NodeMgmt(node(1))
}

/// The principal directory a broker would read (current standing per principal), failing on demand.
#[derive(Default)]
struct Directory {
    map: Mutex<HashMap<PrincipalId, PrincipalStanding>>,
    fail: AtomicBool,
}

impl Directory {
    fn with(ps: &[u32]) -> Self {
        let d = Self::default();
        for p in ps {
            d.set(principal(*p), standing(1, 1));
        }
        d
    }
    fn set(&self, p: PrincipalId, s: PrincipalStanding) {
        self.map.lock().unwrap().insert(p, s);
    }
    fn read(&self, p: PrincipalId) -> Result<Option<PrincipalStanding>, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        Ok(self.map.lock().unwrap().get(&p).copied())
    }
}

/// One store shared by several `Sessions` (two boots of one node, as the S4 journal outlives a reboot), failing on
/// demand (a read-only journal).
#[derive(Clone, Default)]
struct Shared {
    inner: Arc<Mutex<MemSessionStore>>,
    fail: Arc<AtomicBool>,
}

impl Shared {
    fn ok(&self) -> Result<std::sync::MutexGuard<'_, MemSessionStore>, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        Ok(self.inner.lock().unwrap())
    }
    fn record(&self, id: CredentialId) -> SessionRecord {
        self.inner.lock().unwrap().get(id).unwrap().unwrap()
    }
}

impl SessionStore for Shared {
    fn insert(&mut self, rec: SessionRecord) -> Result<(), StoreError> {
        self.ok()?.insert(rec)
    }
    fn by_access(&self, h: &TokenHash) -> Result<Option<SessionRecord>, StoreError> {
        self.ok()?.by_access(h)
    }
    fn by_refresh(&self, h: &TokenHash) -> Result<Option<SessionRecord>, StoreError> {
        self.ok()?.by_refresh(h)
    }
    fn get(&self, id: CredentialId) -> Result<Option<SessionRecord>, StoreError> {
        self.ok()?.get(id)
    }
    fn put(&mut self, rec: SessionRecord, rev: u64) -> Result<bool, StoreError> {
        self.ok()?.put(rec, rev)
    }
    fn remove(&mut self, id: CredentialId) -> Result<(), StoreError> {
        self.ok()?.remove(id)
    }
    fn sessions_of(&self, p: PrincipalId) -> Result<Vec<SessionRecord>, StoreError> {
        self.ok()?.sessions_of(p)
    }
    fn all(&self) -> Result<Vec<SessionRecord>, StoreError> {
        self.ok()?.all()
    }
    fn count(&self) -> Result<usize, StoreError> {
        self.ok()?.count()
    }
}

fn boot(store: &Shared, b: [u8; 16]) -> Sessions<Shared> {
    Sessions::new(store.clone(), node(1), b, NodeLifetimes::DEFAULT)
}

#[test]
fn ct_auz_46_an_issued_session_verifies_at_its_own_node_and_refreshes() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    assert!(matches!(iss.events[0], SessionEvent::Created { .. }));
    let v = s
        .verify_access(iss.access.text(), &me(), &cur, MIN)
        .unwrap();
    assert_eq!(
        (v.session_id, v.principal_id, v.audience),
        (sid(1), principal(1), me())
    );
    // PRESERVE: refresh rotates both tokens; the new access verifies, the previous access stops
    let r = s
        .refresh(iss.refresh.as_ref().unwrap().text(), &me(), &cur, 2 * MIN)
        .unwrap();
    assert!(matches!(r.events[0], SessionEvent::Refreshed { .. }));
    assert!(
        s.verify_access(r.access.text(), &me(), &cur, 3 * MIN)
            .is_ok()
    );
    assert_eq!(
        s.verify_access(iss.access.text(), &me(), &cur, 3 * MIN),
        Err(AuthError::TokenInvalid)
    );
    // the store holds only hashes: no token text in the record
    let rec = st.record(sid(1));
    assert!(!format!("{rec:?}").contains(&r.access.text()[6..]));
}

#[test]
fn ct_auz_46_a_token_is_refused_at_every_other_audience() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1, 2]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let rec = s
        .issue(
            sid(2),
            principal(2),
            realm(),
            Audience::Recovery(node(1)),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    assert!(
        rec.refresh.is_none(),
        "a recovery session has no refresh token"
    );
    // DENY: node token at another node, at a cluster and at a console audience
    for other in [
        Audience::NodeMgmt(node(2)),
        Audience::ClusterMgmt(ClusterId::from_bytes(id16(9)).unwrap()),
        Audience::ConsoleMgmt(ConsoleId::from_bytes(id16(9)).unwrap()),
    ] {
        assert_eq!(
            s.verify_access(iss.access.text(), &other, &cur, MIN),
            Err(AuthError::TokenInvalid),
            "{other}"
        );
    }
    // DENY: recovery token at the NodeMgmt endpoint; NodeMgmt token at the recovery endpoint
    assert_eq!(
        s.verify_access(rec.access.text(), &me(), &cur, MIN),
        Err(AuthError::TokenInvalid)
    );
    assert_eq!(
        s.verify_access(iss.access.text(), &Audience::Recovery(node(1)), &cur, MIN),
        Err(AuthError::TokenInvalid)
    );
    // DENY: a refresh token as access, a garbled token, a well-formed unknown token
    assert_eq!(
        s.verify_access(iss.refresh.as_ref().unwrap().text(), &me(), &cur, MIN),
        Err(AuthError::TokenInvalid)
    );
    let garbled = format!("{}A", iss.access.text());
    assert_eq!(
        s.verify_access(&garbled, &me(), &cur, MIN),
        Err(AuthError::TokenInvalid)
    );
    let unknown = format!("nvx1a_{}", "A".repeat(43));
    assert_eq!(
        s.verify_access(&unknown, &me(), &cur, MIN),
        Err(AuthError::TokenInvalid)
    );
    // PRESERVE: both verify at their own endpoints
    assert!(s.verify_access(iss.access.text(), &me(), &cur, MIN).is_ok());
    assert!(
        s.verify_access(rec.access.text(), &Audience::Recovery(node(1)), &cur, MIN)
            .is_ok()
    );
    // the recovery endpoint takes no refresh token, and a recovery session expires at 10 min
    assert_eq!(
        s.refresh(
            iss.refresh.as_ref().unwrap().text(),
            &Audience::Recovery(node(1)),
            &cur,
            MIN
        )
        .err()
        .map(|e| e.error),
        Some(AuthError::TokenInvalid)
    );
    assert_eq!(
        s.verify_access(
            rec.access.text(),
            &Audience::Recovery(node(1)),
            &cur,
            RECOVERY_MS
        ),
        Err(AuthError::TokenExpired)
    );
}

#[test]
fn ct_auz_46_issue_refuses_any_audience_but_this_nodes() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    for a in [
        Audience::NodeMgmt(node(2)),
        Audience::Recovery(node(2)),
        Audience::ClusterMgmt(ClusterId::from_bytes(id16(9)).unwrap()),
        Audience::ConsoleMgmt(ConsoleId::from_bytes(id16(9)).unwrap()),
    ] {
        assert_eq!(
            s.issue(sid(1), principal(1), realm(), a, aal1(), standing(1, 1), 0)
                .err(),
            Some(AuthError::InvalidInput),
            "{a}"
        );
    }
    assert_eq!(s.count().unwrap(), 0, "nothing was stored");
    // PRESERVE: its own NodeMgmt and Recovery; a reused session id is refused
    assert!(
        s.issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0
        )
        .is_ok()
    );
    assert_eq!(
        s.issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0
        )
        .err(),
        Some(AuthError::InvalidInput)
    );
}

#[test]
fn ct_auz_46_lifetimes_expire_and_never_pass_the_absolute_deadline() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1, 2]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    // access 15 min
    assert!(
        s.verify_access(iss.access.text(), &me(), &cur, 14 * MIN)
            .is_ok()
    );
    assert_eq!(
        s.verify_access(iss.access.text(), &me(), &cur, 15 * MIN),
        Err(AuthError::TokenExpired)
    );
    // refreshing within idle (30 min after the last use) keeps it alive, never past the absolute 8 h
    let mut refresh = iss.refresh.as_ref().unwrap().text().to_owned();
    let mut t = 14 * MIN;
    while t + 25 * MIN < 8 * HOUR {
        t += 25 * MIN;
        let r = s.refresh(&refresh, &me(), &cur, t).unwrap();
        assert!(r.session.access_expires_at_ms <= 8 * HOUR);
        refresh = r.refresh.text().to_owned();
    }
    assert_eq!(
        s.refresh(&refresh, &me(), &cur, 8 * HOUR)
            .err()
            .map(|e| e.error),
        Some(AuthError::TokenExpired),
        "absolute 8 h"
    );
    // idle 30 min without use
    let i2 = s
        .issue(
            sid(2),
            principal(2),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    assert_eq!(
        s.refresh(i2.refresh.as_ref().unwrap().text(), &me(), &cur, 30 * MIN)
            .err()
            .map(|e| e.error),
        Some(AuthError::TokenExpired)
    );
}

/// The stored idle deadline never passes the absolute one (the record invariant the table sweep and S4's journal
/// read), however late in the session a use or refresh comes.
#[test]
fn ct_auz_46_the_stored_idle_deadline_never_passes_the_absolute_one() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let mut refresh = iss.refresh.as_ref().unwrap().text().to_owned();
    let mut access = String::new();
    let mut t = 0;
    while t + 25 * MIN < 8 * HOUR {
        t += 25 * MIN;
        let r = s.refresh(&refresh, &me(), &cur, t).unwrap();
        refresh = r.refresh.text().to_owned();
        access = r.access.text().to_owned();
    }
    // a use 1 min before the absolute deadline: idle would be 29 min past it if it were not capped
    s.verify_access(&access, &me(), &cur, 8 * HOUR - MIN)
        .unwrap();
    let rec = st.record(sid(1));
    assert_eq!(rec.absolute_expires_at_ms, 8 * HOUR);
    assert!(
        rec.idle_expires_at_ms <= rec.absolute_expires_at_ms,
        "{} > {}",
        rec.idle_expires_at_ms,
        rec.absolute_expires_at_ms
    );
}

#[test]
fn ct_auz_46_a_session_of_another_boot_is_expired() {
    let st = Shared::default();
    let b1 = boot(&st, BOOT);
    let b2 = boot(&st, [8; 16]);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let iss = b1
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    // DENY (OD-AUZ-05: no trusted time on the card): the next boot refuses it within its deadlines, refresh too
    assert_eq!(
        b2.verify_access(iss.access.text(), &me(), &cur, MIN),
        Err(AuthError::TokenExpired)
    );
    assert_eq!(
        b2.refresh(iss.refresh.as_ref().unwrap().text(), &me(), &cur, MIN)
            .err()
            .map(|e| e.error),
        Some(AuthError::TokenExpired)
    );
    // PRESERVE: the issuing boot accepts it
    assert!(
        b1.verify_access(iss.access.text(), &me(), &cur, MIN)
            .is_ok()
    );
}

#[test]
fn ct_auz_46_a_reused_refresh_token_revokes_the_session() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let first = iss.refresh.as_ref().unwrap().text().to_owned();
    let r = s.refresh(&first, &me(), &cur, MIN).unwrap();
    // DENY: the rotated refresh token comes back; the refusal that revokes carries the one audit event, found from the
    // presented token alone (no session id from the fixture)
    let refused = s.refresh(&first, &me(), &cur, 2 * MIN).unwrap_err();
    assert_eq!(refused.error, AuthError::SessionRevoked);
    assert!(
        matches!(
            refused.event,
            Some(SessionEvent::RefreshReuse { principal_id, .. }) if principal_id == principal(1)
        ),
        "{refused:?}"
    );
    // the newest tokens die with the session, and a later attempt carries no second event
    assert_eq!(
        s.verify_access(r.access.text(), &me(), &cur, 2 * MIN),
        Err(AuthError::SessionRevoked)
    );
    let again = s
        .refresh(r.refresh.text(), &me(), &cur, 2 * MIN)
        .unwrap_err();
    assert_eq!(
        (again.error, again.event),
        (AuthError::SessionRevoked, None)
    );
    let replay = s.refresh(&first, &me(), &cur, 2 * MIN).unwrap_err();
    assert_eq!(
        (replay.error, replay.event),
        (AuthError::SessionRevoked, None)
    );
}

#[test]
fn ct_auz_46_revocation_and_principal_standing_are_checked_at_use_and_refresh() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1, 2]);
    let cur = |p| d.read(p);
    let a = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let b = s
        .issue(
            sid(2),
            principal(2),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    // DENY: a role change (policy generation) at use and at refresh; PRESERVE: the unchanged principal
    d.set(principal(1), standing(1, 2));
    assert_eq!(
        s.verify_access(a.access.text(), &me(), &cur, MIN),
        Err(AuthError::SessionRevoked)
    );
    assert_eq!(
        s.refresh(a.refresh.as_ref().unwrap().text(), &me(), &cur, MIN)
            .err()
            .map(|e| e.error),
        Some(AuthError::SessionRevoked)
    );
    assert!(s.verify_access(b.access.text(), &me(), &cur, MIN).is_ok());
    // a lower generation is refused too (equality, never ordering)
    d.set(principal(1), standing(1, 0));
    assert_eq!(
        s.verify_access(a.access.text(), &me(), &cur, MIN),
        Err(AuthError::SessionRevoked)
    );
    // DENY: a credential reset (credential generation)
    d.set(principal(2), standing(2, 1));
    assert_eq!(
        s.verify_access(b.access.text(), &me(), &cur, MIN),
        Err(AuthError::SessionRevoked)
    );
    // DENY: the principal is gone
    d.map.lock().unwrap().remove(&principal(2));
    assert_eq!(
        s.verify_access(b.access.text(), &me(), &cur, MIN),
        Err(AuthError::PrincipalInactive)
    );
    // DENY: an explicit revoke
    d.set(principal(1), standing(1, 1));
    assert!(s.verify_access(a.access.text(), &me(), &cur, MIN).is_ok());
    assert!(matches!(
        s.revoke(sid(1), RevokeReason::Logout).unwrap(),
        Some(SessionEvent::Revoked { .. })
    ));
    assert_eq!(
        s.verify_access(a.access.text(), &me(), &cur, MIN),
        Err(AuthError::SessionRevoked)
    );
    // check order: a revoked session presented at another audience learns only TokenInvalid
    assert_eq!(
        s.verify_access(a.access.text(), &Audience::NodeMgmt(node(2)), &cur, MIN),
        Err(AuthError::TokenInvalid)
    );
    assert_eq!(
        s.refresh(
            a.refresh.as_ref().unwrap().text(),
            &Audience::NodeMgmt(node(2)),
            &cur,
            MIN
        )
        .err()
        .map(|e| e.error),
        Some(AuthError::TokenInvalid)
    );
}

#[test]
fn ct_auz_46_a_failing_store_or_directory_refuses_never_allows() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    st.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        s.verify_access(iss.access.text(), &me(), &cur, MIN),
        Err(AuthError::DependencyUnavailable)
    );
    assert_eq!(
        s.issue(
            sid(2),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0
        )
        .err(),
        Some(AuthError::DependencyUnavailable)
    );
    st.fail.store(false, Ordering::SeqCst);
    d.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        s.verify_access(iss.access.text(), &me(), &cur, MIN),
        Err(AuthError::DependencyUnavailable)
    );
    // PRESERVE: back up, it verifies
    d.fail.store(false, Ordering::SeqCst);
    assert!(s.verify_access(iss.access.text(), &me(), &cur, MIN).is_ok());
}

#[test]
fn ct_auz_46_a_revoke_racing_uses_is_never_undone() {
    let st = Shared::default();
    let s = Arc::new(boot(&st, BOOT));
    let d = Arc::new(Directory::with(&[1]));
    for round in 0..50u32 {
        let iss = s
            .issue(
                sid(round),
                principal(1),
                realm(),
                me(),
                aal1(),
                standing(1, 1),
                0,
            )
            .unwrap();
        let token = iss.access.text().to_owned();
        let go = Arc::new(Barrier::new(3));
        let users: Vec<_> = (0..2)
            .map(|_| {
                let (s, d, go, token) = (
                    Arc::clone(&s),
                    Arc::clone(&d),
                    Arc::clone(&go),
                    token.clone(),
                );
                std::thread::spawn(move || {
                    go.wait();
                    for _ in 0..20 {
                        let _ = s.verify_access(&token, &me(), &|p| d.read(p), MIN);
                    }
                })
            })
            .collect();
        go.wait();
        s.revoke(sid(round), RevokeReason::Administrative).unwrap();
        for u in users {
            u.join().unwrap();
        }
        // the revocation survives every concurrent idle update
        assert!(
            matches!(st.record(sid(round)).state, SessionState::Revoked { .. }),
            "round {round}"
        );
        assert_eq!(
            s.verify_access(&token, &me(), &|p| d.read(p), MIN),
            Err(AuthError::SessionRevoked)
        );
    }
    // a stale-revision write is refused by the store itself
    let mut m = MemSessionStore::default();
    // (the last round's session; each earlier round's session is revoked, so none counts toward the principal bound)
    let rec = st.record(sid(49));
    m.insert(rec.clone()).unwrap();
    let mut stale = rec.clone();
    stale.state = SessionState::Active;
    assert!(!m.put(stale, rec.rev + 1).unwrap());
}

#[test]
fn ct_auz_46_the_bounds_evict_with_audit() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    // 32 per principal: the 33rd evicts the oldest
    let mut first_token = String::new();
    for i in 0..MAX_SESSIONS_PER_PRINCIPAL as u32 {
        let iss = s
            .issue(
                sid(i),
                principal(1),
                realm(),
                me(),
                aal1(),
                standing(1, 1),
                u64::from(i),
            )
            .unwrap();
        assert_eq!(iss.events.len(), 1, "no eviction below the bound");
        if i == 0 {
            first_token = iss.access.text().to_owned();
        }
    }
    let iss = s
        .issue(
            sid(999),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            100,
        )
        .unwrap();
    assert_eq!(
        iss.events[1],
        SessionEvent::Evicted {
            session_id: sid(0),
            principal_id: principal(1),
            reason: EvictReason::PerPrincipalLimit
        }
    );
    assert_eq!(
        s.verify_access(&first_token, &me(), &cur, 200),
        Err(AuthError::TokenInvalid)
    );
    assert_eq!(s.count().unwrap(), MAX_SESSIONS_PER_PRINCIPAL);

    // the node table: fill it with distinct principals, one revoked; the sweep removes the revoked one first
    let st2 = Shared::default();
    let s2 = boot(&st2, BOOT);
    for i in 0..MAX_NODE_SESSIONS as u32 {
        s2.issue(
            sid(i),
            principal(10 + i),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            u64::from(i),
        )
        .unwrap();
    }
    s2.revoke(sid(5), RevokeReason::Logout).unwrap();
    let iss = s2
        .issue(
            sid(900_000),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            5_000,
        )
        .unwrap();
    assert_eq!(
        iss.events.len(),
        1,
        "the revoked record made room: no live eviction"
    );
    assert_eq!(s2.count().unwrap(), MAX_NODE_SESSIONS);
    // full again with live sessions only: the least recently used live session is evicted and reported
    let iss = s2
        .issue(
            sid(900_001),
            principal(2),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            5_001,
        )
        .unwrap();
    assert_eq!(
        iss.events[1],
        SessionEvent::Evicted {
            session_id: sid(0),
            principal_id: principal(10),
            reason: EvictReason::TableFull
        }
    );
}

/// §3.7 bounds *active* sessions per principal: revoked and lapsed records never push out a session still in use.
#[test]
fn ct_auz_46_the_principal_bound_counts_only_live_sessions() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let issue = |n: u32, t: u64| {
        s.issue(
            sid(n),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            t,
        )
        .unwrap()
    };
    // the long-lived session in use, then 40 logins that logged out (their revoked records stay in the store)
    let a = issue(0, 0);
    for i in 1..=40u32 {
        issue(i, u64::from(i));
        s.revoke(sid(i), RevokeReason::Logout).unwrap();
    }
    // PRESERVE: one live session and 40 dead records: a new login evicts nothing and the session in use verifies
    let b = issue(100, 50);
    assert_eq!(b.events.len(), 1, "{:?}", b.events);
    assert!(s.verify_access(a.access.text(), &me(), &cur, 60).is_ok());
    // DENY: the bound still holds for live sessions: at 32 live the next login evicts the oldest live one, never a
    // revoked record
    for i in 0..30u32 {
        issue(200 + i, 100 + u64::from(i));
    }
    let c = issue(300, 200);
    assert_eq!(
        c.events[1..],
        [SessionEvent::Evicted {
            session_id: sid(0),
            principal_id: principal(1),
            reason: EvictReason::PerPrincipalLimit
        }]
    );
    assert_eq!(
        s.verify_access(a.access.text(), &me(), &cur, 210),
        Err(AuthError::TokenInvalid)
    );
}

/// A store shared with another writer (a second `Sessions` over the same journal) that updates the record just
/// before the next `put`, so that `put` loses its compare-and-set once: an idle update (`race_next_put`) or an
/// administrative revoke (`revoke_next_put`); or that revokes the record right after an access lookup returned its
/// snapshot (`revoke_after_lookup`), the window between a use's read and its write; or the same right after a
/// refresh-token lookup (`revoke_after_refresh_lookup`), the window between a refresh's read and its rotation.
#[derive(Clone, Default)]
struct Racy {
    inner: Shared,
    race_next_put: Arc<AtomicBool>,
    revoke_next_put: Arc<AtomicBool>,
    revoke_after_lookup: Arc<AtomicBool>,
    revoke_after_refresh_lookup: Arc<AtomicBool>,
}

impl Racy {
    /// The other writer revokes `rec` (the snapshot just returned to this writer) with the next revision.
    fn revoke_behind(&self, rec: &SessionRecord) -> Result<(), StoreError> {
        let mut revoked = rec.clone();
        revoked.state = SessionState::Revoked {
            reason: RevokeReason::Administrative,
        };
        revoked.rev += 1;
        assert!(self.inner.clone().put(revoked, rec.rev)?);
        Ok(())
    }
}

impl SessionStore for Racy {
    fn insert(&mut self, rec: SessionRecord) -> Result<(), StoreError> {
        self.inner.insert(rec)
    }
    fn by_access(&self, h: &TokenHash) -> Result<Option<SessionRecord>, StoreError> {
        let found = self.inner.by_access(h)?;
        if let Some(rec) = &found
            && self.revoke_after_lookup.swap(false, Ordering::SeqCst)
        {
            // the other writer revokes after this writer read its snapshot and before it writes anything
            self.revoke_behind(rec)?;
        }
        Ok(found)
    }
    fn by_refresh(&self, h: &TokenHash) -> Result<Option<SessionRecord>, StoreError> {
        let found = self.inner.by_refresh(h)?;
        if let Some(rec) = &found
            && self
                .revoke_after_refresh_lookup
                .swap(false, Ordering::SeqCst)
        {
            // the other writer revokes after this refresh read its snapshot and before it rotates
            self.revoke_behind(rec)?;
        }
        Ok(found)
    }
    fn get(&self, id: CredentialId) -> Result<Option<SessionRecord>, StoreError> {
        self.inner.get(id)
    }
    fn put(&mut self, rec: SessionRecord, rev: u64) -> Result<bool, StoreError> {
        if self.race_next_put.swap(false, Ordering::SeqCst) {
            // the other writer: a concurrent use moved the record on (idle update, new revision)
            let theirs = self.inner.get(rec.session_id)?.unwrap();
            let mut moved = theirs.clone();
            moved.last_used_ms += 1;
            moved.rev += 1;
            assert!(self.inner.put(moved, theirs.rev)?);
        }
        if self.revoke_next_put.swap(false, Ordering::SeqCst) {
            // the other writer revokes the session between this writer's read and its write
            let theirs = self.inner.get(rec.session_id)?.unwrap();
            let mut revoked = theirs.clone();
            revoked.state = SessionState::Revoked {
                reason: RevokeReason::Administrative,
            };
            revoked.rev += 1;
            assert!(self.inner.put(revoked, theirs.rev)?);
        }
        self.inner.put(rec, rev)
    }
    fn remove(&mut self, id: CredentialId) -> Result<(), StoreError> {
        self.inner.remove(id)
    }
    fn sessions_of(&self, p: PrincipalId) -> Result<Vec<SessionRecord>, StoreError> {
        self.inner.sessions_of(p)
    }
    fn all(&self) -> Result<Vec<SessionRecord>, StoreError> {
        self.inner.all()
    }
    fn count(&self) -> Result<usize, StoreError> {
        self.inner.count()
    }
}

#[test]
fn ct_auz_46_a_refresh_reuse_revocation_survives_a_lost_compare_and_set() {
    let st = Racy::default();
    let s = Sessions::new(st.clone(), node(1), BOOT, NodeLifetimes::DEFAULT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let first = iss.refresh.as_ref().unwrap().text().to_owned();
    let r = s.refresh(&first, &me(), &cur, MIN).unwrap();
    // PRESERVE: the rotated tokens work
    assert!(s.verify_access(r.access.text(), &me(), &cur, MIN).is_ok());
    // DENY: the rotated refresh token comes back while another writer moves the record on: the revocation still lands
    st.race_next_put.store(true, Ordering::SeqCst);
    let refused = s.refresh(&first, &me(), &cur, 2 * MIN).unwrap_err();
    assert_eq!(refused.error, AuthError::SessionRevoked);
    assert_eq!(
        refused.event,
        Some(SessionEvent::RefreshReuse {
            session_id: sid(1),
            principal_id: principal(1)
        })
    );
    assert!(
        !st.race_next_put.load(Ordering::SeqCst),
        "NO DATA: the race never fired"
    );
    assert_eq!(
        st.inner.record(sid(1)).state,
        SessionState::Revoked {
            reason: RevokeReason::RefreshReuse
        }
    );
    assert_eq!(
        s.verify_access(r.access.text(), &me(), &cur, 2 * MIN),
        Err(AuthError::SessionRevoked)
    );
}

/// A revoke written by another writer of a shared store between a use's lookup and its idle write is never
/// overwritten: the use refuses and the record stays revoked (the idle write is a compare-and-set, not a plain write).
#[test]
fn ct_auz_46_a_concurrent_revoke_survives_the_idle_write() {
    let st = Racy::default();
    let s = Sessions::new(st.clone(), node(1), BOOT, NodeLifetimes::DEFAULT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    // PRESERVE: a lost race against a benign idle update still verifies (decided on the current record)
    st.race_next_put.store(true, Ordering::SeqCst);
    assert!(s.verify_access(iss.access.text(), &me(), &cur, MIN).is_ok());
    assert!(
        !st.race_next_put.load(Ordering::SeqCst),
        "NO DATA: the race never fired"
    );
    // DENY: the other writer revokes between the read and the write
    st.revoke_next_put.store(true, Ordering::SeqCst);
    assert_eq!(
        s.verify_access(iss.access.text(), &me(), &cur, 2 * MIN),
        Err(AuthError::SessionRevoked)
    );
    assert!(
        !st.revoke_next_put.load(Ordering::SeqCst),
        "NO DATA: the race never fired"
    );
    assert_eq!(
        st.inner.record(sid(1)).state,
        SessionState::Revoked {
            reason: RevokeReason::Administrative
        },
        "the revocation was overwritten"
    );
    assert_eq!(
        s.verify_access(iss.access.text(), &me(), &cur, 3 * MIN),
        Err(AuthError::SessionRevoked)
    );
}

/// The idle write is a compare-and-set against the revision the use checked, not an overwrite of whatever is stored:
/// a revoke written after the use's lookup and before its write makes the write lose, and the use refuses.
#[test]
fn ct_auz_46_a_revoke_after_the_lookup_is_never_overwritten() {
    let st = Racy::default();
    let s = Sessions::new(st.clone(), node(1), BOOT, NodeLifetimes::DEFAULT);
    let d = Directory::with(&[1, 2]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let other = s
        .issue(
            sid(2),
            principal(2),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    st.revoke_after_lookup.store(true, Ordering::SeqCst);
    // DENY: the use read an Active snapshot, the revoke landed after it; the use refuses and the revoke stands
    assert_eq!(
        s.verify_access(iss.access.text(), &me(), &cur, MIN),
        Err(AuthError::SessionRevoked)
    );
    assert!(
        !st.revoke_after_lookup.load(Ordering::SeqCst),
        "NO DATA: the race never fired"
    );
    assert!(
        matches!(st.inner.record(sid(1)).state, SessionState::Revoked { .. }),
        "the revocation was overwritten"
    );
    // PRESERVE: an untouched session on the same store still verifies
    assert!(
        s.verify_access(other.access.text(), &me(), &cur, MIN)
            .is_ok()
    );
}

/// Refresh rotation is a compare-and-set against the revision the refresh checked: a revoke written after the
/// refresh-token lookup is never overwritten by the rotation (no fresh tokens for a revoked session), and a lost
/// rotation against a session that is still alive refuses as retryable and leaves the refresh token usable.
#[test]
fn ct_auz_46_a_refresh_rotation_never_overwrites_a_concurrent_change() {
    let st = Racy::default();
    let s = Sessions::new(st.clone(), node(1), BOOT, NodeLifetimes::DEFAULT);
    let d = Directory::with(&[1, 2]);
    let cur = |p| d.read(p);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let other = s
        .issue(
            sid(2),
            principal(2),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    // DENY: the refresh read an Active snapshot, the revoke landed after it; the rotation loses and refuses
    st.revoke_after_refresh_lookup.store(true, Ordering::SeqCst);
    let refused = s
        .refresh(iss.refresh.as_ref().unwrap().text(), &me(), &cur, MIN)
        .unwrap_err();
    assert!(
        !st.revoke_after_refresh_lookup.load(Ordering::SeqCst),
        "NO DATA: the race never fired"
    );
    assert_eq!(refused.error, AuthError::SessionRevoked);
    assert_eq!(refused.event, None);
    assert_eq!(
        st.inner.record(sid(1)).state,
        SessionState::Revoked {
            reason: RevokeReason::Administrative
        },
        "the revocation was overwritten"
    );
    assert_eq!(
        s.verify_access(iss.access.text(), &me(), &cur, MIN),
        Err(AuthError::SessionRevoked)
    );
    // a lost rotation against a live session (a concurrent idle update): retryable, nothing rotated
    let refresh2 = other.refresh.as_ref().unwrap().text().to_owned();
    st.race_next_put.store(true, Ordering::SeqCst);
    let lost = s.refresh(&refresh2, &me(), &cur, MIN).unwrap_err();
    assert!(
        !st.race_next_put.load(Ordering::SeqCst),
        "NO DATA: the race never fired"
    );
    assert_eq!(lost.error, AuthError::DependencyUnavailable);
    assert_eq!(st.inner.record(sid(2)).state, SessionState::Active);
    // PRESERVE: the same refresh token then rotates, and the rotated access token verifies
    let r = s.refresh(&refresh2, &me(), &cur, 2 * MIN).unwrap();
    assert!(
        s.verify_access(r.access.text(), &me(), &cur, 2 * MIN)
            .is_ok()
    );
}

/// `revoke_principal` (a disable or credential reset) kills every active session of that principal and only those.
#[test]
fn ct_auz_46_revoke_principal_revokes_exactly_that_principals_active_sessions() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1, 2]);
    let cur = |p| d.read(p);
    let a1 = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let a2 = s
        .issue(
            sid(2),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let a3 = s
        .issue(
            sid(3),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let b = s
        .issue(
            sid(4),
            principal(2),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    s.revoke(sid(3), RevokeReason::Logout).unwrap();
    let events = s
        .revoke_principal(principal(1), RevokeReason::Administrative)
        .unwrap();
    // events only for the two sessions that were active
    let mut ids: Vec<CredentialId> = events
        .iter()
        .map(|e| match e {
            SessionEvent::Revoked {
                session_id,
                principal_id,
                reason: RevokeReason::Administrative,
            } if *principal_id == principal(1) => *session_id,
            other => panic!("{other:?}"),
        })
        .collect();
    ids.sort_by_key(|i| *i.as_bytes());
    assert_eq!(ids, [sid(1), sid(2)]);
    // DENY: every session of principal 1 refuses, access and refresh
    for t in [&a1, &a2, &a3] {
        assert_eq!(
            s.verify_access(t.access.text(), &me(), &cur, MIN),
            Err(AuthError::SessionRevoked)
        );
        assert_eq!(
            s.refresh(t.refresh.as_ref().unwrap().text(), &me(), &cur, MIN)
                .err()
                .map(|e| e.error),
            Some(AuthError::SessionRevoked)
        );
    }
    // PRESERVE: principal 2 still verifies, with its own principal
    assert_eq!(
        s.verify_access(b.access.text(), &me(), &cur, MIN)
            .unwrap()
            .principal_id,
        principal(2)
    );
    // a second call revokes nothing more and reports nothing
    assert!(
        s.revoke_principal(principal(1), RevokeReason::Administrative)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn ct_auz_46_nothing_prints_a_token_and_lifetimes_stay_in_bounds() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let body = &iss.access.text()[6..];
    // neither the token's text nor the full hex of its stored hash (nor of the refresh hash) appears in any Debug
    let hex =
        |h: TokenHash| -> String { h.as_bytes().iter().map(|b| format!("{b:02x}")).collect() };
    let access_hex = hex(iss.access.hash());
    let refresh_hex = hex(iss.refresh.as_ref().unwrap().hash());
    // the hash in every rendering a Debug impl could use: contiguous hex, a hex byte list, a decimal byte list (a
    // prefix of 8 bytes is enough to identify it; two may correlate a log line)
    let renderings = |h: TokenHash| -> Vec<String> {
        let b = h.as_bytes();
        vec![
            hex(h)[..16].to_owned(),
            format!("{:02x?}", &b[..8]).trim_end_matches(']').to_owned(),
            format!("{:?}", &b[..8]).trim_end_matches(']').to_owned(),
        ]
    };
    for shown in [
        format!("{iss:?}"),
        format!("{:?}", st.record(sid(1))),
        format!("{s:?}"),
    ] {
        assert!(!shown.contains(body), "{shown}");
        assert!(!shown.contains(&access_hex), "{shown}");
        assert!(!shown.contains(&refresh_hex), "{shown}");
        for r in renderings(iss.access.hash())
            .into_iter()
            .chain(renderings(iss.refresh.as_ref().unwrap().hash()))
        {
            assert!(!shown.contains(&r), "{r} in {shown}");
        }
    }
    // §3.7 bounds: access 5-60 min, absolute at most 12 h; the defaults are valid
    assert!(NodeLifetimes::new(4 * MIN, 30 * MIN, 8 * HOUR).is_err());
    assert!(NodeLifetimes::new(61 * MIN, 30 * MIN, 8 * HOUR).is_err());
    assert!(NodeLifetimes::new(15 * MIN, 30 * MIN, 13 * HOUR).is_err());
    assert!(NodeLifetimes::new(15 * MIN, 9 * HOUR, 8 * HOUR).is_err());
    assert_eq!(
        NodeLifetimes::new(15 * MIN, 30 * MIN, 8 * HOUR).unwrap(),
        NodeLifetimes::DEFAULT
    );
    assert!(Assurance::new(0, 0).is_err() && Assurance::new(4, 0).is_err());
}

/// SEAM-14 §3.7 `restriction` (the carry half of CT-AUZ-67; the action-set half is the `NodeAdminEvaluator`'s,
/// OD-AUZ-35): a `HostMaintenance` session reports it at every use, keeps it across refresh, and an ordinary issue on
/// the same fixture is unrestricted. A restricted recovery session is refused.
#[test]
fn ct_auz_46_a_host_maintenance_restriction_is_carried_and_never_dropped() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1, 2]);
    let cur = |p| d.read(p);
    let restricted = s
        .issue_restricted(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
            Restriction::HostMaintenance,
        )
        .unwrap();
    let v = s
        .verify_access(restricted.access.text(), &me(), &cur, MIN)
        .unwrap();
    assert_eq!(v.restriction, Restriction::HostMaintenance);
    let r = s
        .refresh(
            restricted.refresh.as_ref().unwrap().text(),
            &me(),
            &cur,
            2 * MIN,
        )
        .unwrap();
    let v = s
        .verify_access(r.access.text(), &me(), &cur, 3 * MIN)
        .unwrap();
    assert_eq!(
        v.restriction,
        Restriction::HostMaintenance,
        "refresh never widens"
    );
    // PRESERVE: an ordinary issue is unrestricted
    let plain = s
        .issue(
            sid(2),
            principal(2),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    assert_eq!(
        s.verify_access(plain.access.text(), &me(), &cur, MIN)
            .unwrap()
            .restriction,
        Restriction::None
    );
    // DENY: the restriction belongs to NodeMgmt only
    assert_eq!(
        s.issue_restricted(
            sid(3),
            principal(1),
            realm(),
            Audience::Recovery(node(1)),
            aal1(),
            standing(1, 1),
            0,
            Restriction::HostMaintenance,
        )
        .err(),
        Some(AuthError::InvalidInput)
    );
}

fn console(n: u32) -> ConsoleId {
    ConsoleId::from_bytes(id16(50_000 + n)).unwrap()
}

fn console_sessions(store: &Shared, c: ConsoleId) -> Sessions<Shared> {
    Sessions::for_console(store.clone(), c, BOOT, NodeLifetimes::DEFAULT)
}

/// CT-AUZ-46 / SEAM-23 CT-CON-36 (unit part, WP-D0-10 slice 1). ALLOW: a console's `Sessions` issues a
/// `ConsoleMgmt(<itself>)` session at console authority, which verifies and refreshes at its own endpoint. DENY: it
/// refuses to issue any node, recovery, cluster or other console audience, and a restricted console session, storing
/// nothing; its token is refused at a node, another console and a cluster endpoint.
#[test]
fn ct_auz_46_a_console_issues_and_verifies_only_its_own_console_sessions() {
    let st = Shared::default();
    let s = console_sessions(&st, console(1));
    assert_eq!(s.owner(), SessionOwner::Console(console(1)));
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let own = Audience::ConsoleMgmt(console(1));
    // DENY at issue: every audience but its own, and a restriction (HostMaintenance is NodeMgmt's only)
    for a in [
        Audience::NodeMgmt(node(1)),
        Audience::Recovery(node(1)),
        Audience::ClusterMgmt(ClusterId::from_bytes(id16(9)).unwrap()),
        Audience::ConsoleMgmt(console(2)),
    ] {
        assert_eq!(
            s.issue(sid(1), principal(1), realm(), a, aal1(), standing(1, 1), 0)
                .err(),
            Some(AuthError::InvalidInput),
            "{a}"
        );
    }
    assert_eq!(
        s.issue_restricted(
            sid(1),
            principal(1),
            realm(),
            own,
            aal1(),
            standing(1, 1),
            0,
            Restriction::HostMaintenance,
        )
        .err(),
        Some(AuthError::InvalidInput)
    );
    assert_eq!(s.count().unwrap(), 0, "nothing was stored");
    // ALLOW: its own ConsoleMgmt session, recorded at console authority
    let iss = s
        .issue(
            sid(1),
            principal(1),
            realm(),
            own,
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let rec = st.record(sid(1));
    assert_eq!(rec.authority, AuthorityScope::Console(console(1)));
    assert_eq!(rec.audience, own);
    let v = s.verify_access(iss.access.text(), &own, &cur, MIN).unwrap();
    assert_eq!(
        (v.session_id, v.principal_id, v.audience),
        (sid(1), principal(1), own)
    );
    let r = s
        .refresh(iss.refresh.as_ref().unwrap().text(), &own, &cur, 2 * MIN)
        .unwrap();
    assert!(
        s.verify_access(r.access.text(), &own, &cur, 3 * MIN)
            .is_ok()
    );
    // DENY at use: the console token at a node, a recovery, another console and a cluster endpoint
    for other in [
        Audience::NodeMgmt(node(1)),
        Audience::Recovery(node(1)),
        Audience::ConsoleMgmt(console(2)),
        Audience::ClusterMgmt(ClusterId::from_bytes(id16(9)).unwrap()),
    ] {
        assert_eq!(
            s.verify_access(r.access.text(), &other, &cur, 3 * MIN),
            Err(AuthError::TokenInvalid),
            "{other}"
        );
    }
}

/// CT-AUZ-46 / SEAM-23 CT-CON-36 (unit part): node and console tokens are refused by each other's `Sessions`, also when
/// both write one shared store (so the refusal is the owner's, not a missing record). DENY: a node token at the console
/// (as `ConsoleMgmt` and as the node's own `NodeMgmt`, which the console does not serve) and a console token at the node
/// (as `NodeMgmt` and as the console's `ConsoleMgmt`). PRESERVE: each verifies at its own owner and audience.
#[test]
fn ct_auz_46_node_and_console_tokens_are_refused_by_each_others_sessions() {
    let st = Shared::default();
    let n = boot(&st, BOOT);
    let c = console_sessions(&st, console(1));
    let d = Directory::with(&[1, 2]);
    let cur = |p| d.read(p);
    let con = Audience::ConsoleMgmt(console(1));
    let node_tok = n
        .issue(
            sid(1),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    let con_tok = c
        .issue(
            sid(2),
            principal(2),
            realm(),
            con,
            aal1(),
            standing(1, 1),
            0,
        )
        .unwrap();
    // DENY: node token at the console
    for at in [con, me()] {
        assert_eq!(
            c.verify_access(node_tok.access.text(), &at, &cur, MIN),
            Err(AuthError::TokenInvalid),
            "{at}"
        );
        assert_eq!(
            c.refresh(node_tok.refresh.as_ref().unwrap().text(), &at, &cur, MIN)
                .err()
                .map(|e| e.error),
            Some(AuthError::TokenInvalid),
            "{at}"
        );
    }
    // DENY: console token at the node
    for at in [me(), con] {
        assert_eq!(
            n.verify_access(con_tok.access.text(), &at, &cur, MIN),
            Err(AuthError::TokenInvalid),
            "{at}"
        );
        assert_eq!(
            n.refresh(con_tok.refresh.as_ref().unwrap().text(), &at, &cur, MIN)
                .err()
                .map(|e| e.error),
            Some(AuthError::TokenInvalid),
            "{at}"
        );
    }
    // PRESERVE: each at its own owner and audience, after the refusals (nothing was revoked by them)
    assert!(
        n.verify_access(node_tok.access.text(), &me(), &cur, 2 * MIN)
            .is_ok()
    );
    assert!(
        c.verify_access(con_tok.access.text(), &con, &cur, 2 * MIN)
            .is_ok()
    );
    assert_eq!(n.owner().authority(), AuthorityScope::Node(node(1)));
    assert!(SessionOwner::Console(console(1)).serves(&con));
    assert!(!SessionOwner::Console(console(1)).serves(&me()));
    assert!(!SessionOwner::Node(node(1)).serves(&con));
}

/// SEAM-18 `mgt.session.expired` (WP-D1-01 C1b; nv-stx3's ruling Q4 of 8 November 2026): `expire_due` reports a session
/// whose idle deadline passed exactly once, and only marks it once its record was written. DENY: a failed record marks
/// nothing; the expired session's token is refused. PRESERVE: a session whose access token alone lapsed is not due, a
/// live session still verifies, and a second boot's call expires the first boot's live session once.
#[test]
fn expire_due_reports_each_lapsed_session_once_and_only_after_its_record() {
    let st = Shared::default();
    let s = boot(&st, BOOT);
    let d = Directory::with(&[1]);
    let cur = |p| d.read(p);
    let issue = |s: &Sessions<Shared>, n: u32, at: u64| {
        s.issue(
            sid(n),
            principal(1),
            realm(),
            me(),
            aal1(),
            standing(1, 1),
            at,
        )
        .unwrap()
    };
    let a = issue(&s, 1, 0);
    let b = issue(&s, 2, 20 * MIN);
    let expired = |n: u32| SessionEvent::Expired {
        session_id: sid(n),
        principal_id: principal(1),
    };
    // at 20 min a's access token has lapsed (15 min) but its session is live (idle 30 min): nothing is due
    assert_eq!(
        s.expire_due(20 * MIN, |_| panic!("nothing is due"))
            .unwrap(),
        0
    );
    // DENY: at 31 min a is due; a record that was not written marks nothing
    let r = s.expire_due(31 * MIN, |e| {
        assert_eq!(e, [expired(1)]);
        false
    });
    assert_eq!(r, Err(AuthError::DependencyUnavailable));
    assert_eq!(st.record(sid(1)).state, SessionState::Active);
    // ... so the next call reports it again, and marks it
    let mut seen = Vec::new();
    let n = s
        .expire_due(31 * MIN, |e| {
            seen.extend_from_slice(e);
            true
        })
        .unwrap();
    assert_eq!((n, seen.as_slice()), (1, &[expired(1)][..]));
    assert_eq!(st.record(sid(1)).state, SessionState::Expired);
    // exactly once
    assert_eq!(
        s.expire_due(31 * MIN, |_| panic!("reported twice"))
            .unwrap(),
        0
    );
    assert_eq!(
        s.verify_access(a.access.text(), &me(), &cur, 31 * MIN),
        Err(AuthError::TokenExpired)
    );
    // PRESERVE: b is live
    assert!(
        s.verify_access(b.access.text(), &me(), &cur, 31 * MIN)
            .is_ok()
    );
    // a second boot over the same store: b (live under the first boot) is of another boot, so due once
    let s2 = boot(&st, [8; 16]);
    let mut seen = Vec::new();
    assert_eq!(
        s2.expire_due(32 * MIN, |e| {
            seen.extend_from_slice(e);
            true
        })
        .unwrap(),
        1
    );
    assert_eq!(seen, [expired(2)]);
    assert_eq!(
        s2.expire_due(32 * MIN, |_| panic!("reported twice"))
            .unwrap(),
        0
    );
}
