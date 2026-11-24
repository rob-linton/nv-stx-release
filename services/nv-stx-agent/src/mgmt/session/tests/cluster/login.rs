//! S1.18 issuer (P4): the cluster realm's password login on `agent.mgmt.cluster`, end to end through the real listener
//! (`respond` on a duplex, [`Authority::Cluster`]) with the product realm's own `ProductLogin` attached, against a
//! stand-in storage role on the agent's own `SupervisorStorageScc` (the parent module's `FakeStorage`, the real SCC
//! codec). The stand-in answers `internal.auz.account_lookup`, `internal.auz.session_issue` (a probe refused without
//! writing; a real issue re-reading the credential and principal, as CP-019's issue transaction does),
//! `internal.auz.session_resolve` over the sessions it issued, and the security-profile write. Every DENY is paired with
//! the ALLOW on the same fixture (SCOPE §4 deny 1-20 and allow; the storage- and gate-side items are proved in
//! nv-stx-storage `scc_issue` and the CP-019 / scope-gate tests, named per test below).

use std::sync::Condvar;
use std::sync::atomic::AtomicBool;

use nv_stx_auth::cluster_session::issue_wire::{self, FoundAccount, IssueAsk, IssuedSession};
use nv_stx_auth::local::{PasswordPolicy, argon2_computations_on_this_thread};
use nv_stx_auth::token::TokenHash;
use nv_stx_types::id::RealmId;

use super::*;
use crate::mgmt::cluster_login::{
    ClusterRefusal, LOGIN_QUEUE, OP_ACCOUNT_LOOKUP, OP_SESSION_ISSUE, OP_SESSION_REVOKE,
    ProductLogin,
};
use crate::mgmt::realm_confirm::{self, OP_REALM_CONFIRM, Refusal};

/// The cluster's product realm.
const REALM: [u8; 16] = [0x7e; 16];
/// Another realm.
const OTHER_REALM: [u8; 16] = [0x7f; 16];
/// The tenant root's login: distinctive, so the captured-log test can look for it.
const USER: &str = "tenant-root-zq7";
const PRINCIPAL: [u8; 16] = [0xa1; 16];
const CREDENTIAL: [u8; 16] = [0xc1; 16];
const SESSION_MS: u64 = 60 * MINUTE_MS;

/// One product-realm account as storage's lookup reads it (`0x05`, `0x25`, `0x04`).
#[derive(Clone)]
struct Account {
    login: String,
    phc: String,
    realm: [u8; 16],
    generation: u64,
    /// 1 Active, 2 Disabled, 3 Revoked.
    state: u32,
    /// 1 Active, 2 Suspended, 3 Deleted.
    principal_state: u32,
    state_generation: u64,
}

fn root(phc: &str) -> Account {
    Account {
        login: USER.to_owned(),
        phc: phc.to_owned(),
        realm: REALM,
        generation: 1,
        state: 1,
        principal_state: 1,
        state_generation: 3,
    }
}

/// [`PW`]'s verifier under the floor policy (the login verifies under the same).
fn phc() -> String {
    PasswordPolicy::FLOOR
        .hash(&SecretBytes::submitted(PW.as_bytes()))
        .unwrap()
        .as_str()
        .to_owned()
}

type Hook = Box<dyn FnOnce(&mut Account, &Stand) + Send>;
/// (S4.21) A change applied by the stand before it answers a revoke (a concurrent logout committing first).
type RevokeHook = Box<dyn FnOnce(&Stand) + Send>;

/// The stand-in storage role's state.
struct Stand {
    account: Mutex<Account>,
    /// Storage has qualified time; without it every operation is 503 `AUZ_TIME_UNTRUSTED`.
    trusted: AtomicBool,
    /// The real issue's commit is ambiguous (500 `ERR_OUTCOME_UNKNOWN`, reconcile kind commit).
    ambiguous: AtomicBool,
    /// The cluster storage serves: the issue names it and the resolve answers for it.
    serves: Mutex<u8>,
    /// Applied once, right after a lookup is answered (a change racing the login's hash).
    after_lookup: Mutex<Option<Hook>>,
    /// While set, a lookup waits (the queue test).
    hold: Mutex<bool>,
    released: Condvar,
    /// The issued sessions (the `0x28` rows, keyed by their `0x29` hash).
    sessions: Mutex<Vec<ClusterSessionView>>,
    lookups: AtomicUsize,
    /// The login of every lookup, recorded before the hold: the queue test's oracle (a count read while the queued
    /// logins still race to their held lookup is not one; 21 of 50 runs read it early on 15 Nov 2026)
    looked_up: Mutex<Vec<String>>,
    issues: AtomicUsize,
    probes: AtomicUsize,
    /// (S1.18 wiring) The answer to `internal.auz.realm_confirm`: `None` is storage's refusal (no realm row yet, 503
    /// `AUZ_DEPENDENCY_UNAVAILABLE`), `Some(body)` a 200 with that body.
    realm_answer: Mutex<Option<Vec<u8>>>,
    confirms: AtomicUsize,
    /// (S4.21) Revoke calls, and those that wrote (Active to Revoked (Logout)).
    revokes: AtomicUsize,
    revoke_writes: AtomicUsize,
    /// (S4.21) Storage cannot revoke: 503 `AUZ_DEPENDENCY_UNAVAILABLE`, as an unreachable store answers.
    revoke_down: AtomicBool,
    /// (S4.21) Applied once at the start of the next revoke.
    before_revoke: Mutex<Option<RevokeHook>>,
    /// (S4.10 P2 (c)) The outstanding resets storage holds: the token's locator, its hash and whether it still
    /// redeems (an expired, used or superseded reset does not).
    resets: Mutex<Vec<(nv_stx_auth::token::ResetLocator, TokenHash, bool)>>,
    /// (S4.10 P2 (c)) Redeem calls.
    redeems: AtomicUsize,
}

impl Stand {
    fn new(account: Account) -> Arc<Self> {
        Arc::new(Self {
            account: Mutex::new(account),
            trusted: AtomicBool::new(true),
            ambiguous: AtomicBool::new(false),
            serves: Mutex::new(9),
            after_lookup: Mutex::new(None),
            hold: Mutex::new(false),
            released: Condvar::new(),
            sessions: Mutex::new(Vec::new()),
            lookups: AtomicUsize::new(0),
            looked_up: Mutex::new(Vec::new()),
            issues: AtomicUsize::new(0),
            probes: AtomicUsize::new(0),
            realm_answer: Mutex::new(Some(issue_wire::encode_realm_confirmed(
                &REALM,
                cluster(9).as_bytes(),
            ))),
            confirms: AtomicUsize::new(0),
            revokes: AtomicUsize::new(0),
            revoke_writes: AtomicUsize::new(0),
            revoke_down: AtomicBool::new(false),
            before_revoke: Mutex::new(None),
            resets: Mutex::new(Vec::new()),
            redeems: AtomicUsize::new(0),
        })
    }

    /// (S4.21) Storage's revoke as CP-019's transaction does it: the row whose hash the request names, and only when it
    /// is the request's session; Active and within its bounds becomes Revoked (Logout) (`REVOKED`); a row already
    /// Revoked (Logout) is `ALREADY_REVOKED`; anything else is `REFUSED`; the last two write nothing.
    fn revoke(&self, req: &DispatchRequest) -> DispatchResponse {
        self.revokes.fetch_add(1, Ordering::SeqCst);
        if let Some(hook) = self.before_revoke.lock().unwrap().take() {
            hook(self);
        }
        if !self.trusted.load(Ordering::SeqCst) {
            return Self::untrusted(req);
        }
        if self.revoke_down.load(Ordering::SeqCst) {
            return nv_stx_mgmt_api::dispatch::problem_response(
                auz::AUZ_DEPENDENCY_UNAVAILABLE,
                &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
            )
            .unwrap();
        }
        let ask =
            issue_wire::decode_revoke_request(&req.body).expect("the hash and the session only");
        let mut sessions = self.sessions.lock().unwrap();
        let outcome = match sessions
            .iter_mut()
            .find(|r| *r.access_hash.as_bytes() == ask.token_hash)
        {
            Some(r) if *r.session_id.as_bytes() == ask.session_id => match r.state {
                SessionState::Active
                    if NOW < r.access_expires_at_ms
                        && NOW < r.idle_expires_at_ms
                        && NOW < r.absolute_expires_at_ms =>
                {
                    r.state = SessionState::Revoked {
                        reason: RevokeReason::Logout,
                    };
                    self.revoke_writes.fetch_add(1, Ordering::SeqCst);
                    issue_wire::Revoked::Revoked
                }
                SessionState::Revoked {
                    reason: RevokeReason::Logout,
                } => issue_wire::Revoked::AlreadyRevoked,
                _ => issue_wire::Revoked::Refused,
            },
            _ => issue_wire::Revoked::Refused,
        };
        ok(issue_wire::encode_revoke_result(outcome))
    }

    /// (S4.21) The state of the `n`th session issued (from 0).
    fn state_of(&self, n: usize) -> SessionState {
        self.sessions.lock().unwrap()[n].state
    }

    /// Storage's realm confirm: the request names nothing; the answer is [`Stand::realm_answer`].
    fn realm_confirm(&self, req: &DispatchRequest) -> DispatchResponse {
        self.confirms.fetch_add(1, Ordering::SeqCst);
        assert!(req.body.is_empty(), "the agent never names a realm");
        match self.realm_answer.lock().unwrap().clone() {
            Some(body) => ok(body),
            None => nv_stx_mgmt_api::dispatch::problem_response(
                auz::AUZ_DEPENDENCY_UNAVAILABLE,
                &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
            )
            .unwrap(),
        }
    }

    fn counts(&self) -> (usize, usize, usize) {
        (
            self.lookups.load(Ordering::SeqCst),
            self.issues.load(Ordering::SeqCst),
            self.probes.load(Ordering::SeqCst),
        )
    }

    fn rows(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    fn release(&self) {
        *self.hold.lock().unwrap() = false;
        self.released.notify_all();
    }

    fn untrusted(req: &DispatchRequest) -> DispatchResponse {
        nv_stx_mgmt_api::dispatch::problem_response(
            auz::AUZ_TIME_UNTRUSTED,
            &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
        )
        .unwrap()
    }

    fn lookup(&self, req: &DispatchRequest) -> DispatchResponse {
        let (_realm, login) = issue_wire::decode_lookup_request(&req.body).unwrap();
        self.looked_up.lock().unwrap().push(login.clone());
        self.lookups.fetch_add(1, Ordering::SeqCst);
        {
            let mut held = self.hold.lock().unwrap();
            while *held {
                held = self.released.wait(held).unwrap();
            }
        }
        if !self.trusted.load(Ordering::SeqCst) {
            return Self::untrusted(req);
        }
        let mut a = self.account.lock().unwrap();
        // a faulty storage that ignores the realm: the agent's own realm check is what refuses (deny 12)
        let body = if a.login == login {
            issue_wire::encode_lookup_found(&FoundAccount {
                credential_id: CREDENTIAL,
                principal_id: PRINCIPAL,
                realm_id: a.realm,
                verifier: a.phc.clone().into(),
                generation: a.generation,
                must_change: false,
                state: a.state,
                principal_kind: 1,
                home: Some(HOME_TENANT),
                principal_state: a.principal_state,
                principal_state_generation: a.state_generation,
            })
        } else {
            issue_wire::encode_lookup_not_found()
        };
        if let Some(hook) = self.after_lookup.lock().unwrap().take() {
            hook(&mut a, self);
        }
        ok(body)
    }

    fn issue(&self, req: &DispatchRequest) -> DispatchResponse {
        if !self.trusted.load(Ordering::SeqCst) {
            return Self::untrusted(req);
        }
        let i = match issue_wire::decode_issue_request(&req.body).unwrap() {
            IssueAsk::Probe => {
                self.probes.fetch_add(1, Ordering::SeqCst);
                return ok(issue_wire::encode_issue_refused());
            }
            IssueAsk::Issue(i) => i,
        };
        self.issues.fetch_add(1, Ordering::SeqCst);
        let a = self.account.lock().unwrap().clone();
        // CP-019's issue transaction re-reads 0x25 and 0x04 (nv-stx7's ruling Q2, the TOCTOU check)
        let current = i.credential_id == CREDENTIAL
            && i.principal_id == PRINCIPAL
            && i.realm_id == REALM
            && a.realm == REALM
            && i.credential_generation == a.generation
            && a.state == 1
            && a.principal_state == 1
            && i.home == Some(HOME_TENANT);
        if !current {
            return ok(issue_wire::encode_issue_refused());
        }
        if self.ambiguous.load(Ordering::SeqCst) {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: "cm_2tb9d5mpjtb9d5mpjtb9d5mpjt".to_owned(),
            };
            return nv_stx_mgmt_api::dispatch::problem_response_reconciled(
                nv_stx_errors::err::ERR_OUTCOME_UNKNOWN,
                &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
                Some(reconcile),
            )
            .unwrap();
        }
        let serves = *self.serves.lock().unwrap();
        let mut sessions = self.sessions.lock().unwrap();
        let n = u8::try_from(sessions.len()).unwrap() + 1;
        let s = IssuedSession {
            session_id: [0x50 + n; 16],
            principal_state_generation: a.state_generation,
            auth_time_ms: NOW,
            access_expires_at_ms: NOW + SESSION_MS,
            idle_expires_at_ms: NOW + SESSION_MS,
            absolute_expires_at_ms: NOW + SESSION_MS,
            cluster_id: [serves; 16],
            replayed: false,
        };
        sessions.push(ClusterSessionView {
            session_id: CredentialId::from_bytes(s.session_id).unwrap(),
            principal_id: PrincipalId::from_bytes(PRINCIPAL).unwrap(),
            authority: AuthorityScope::Cluster(cluster(serves)),
            audience: Audience::ClusterMgmt(cluster(serves)),
            assurance: Assurance::new(1, 0).unwrap(),
            auth_time_ms: NOW,
            principal_state_generation: PrincipalStateGeneration::new(a.state_generation).unwrap(),
            access_hash: TokenHash::from_bytes(i.token_hash),
            access_expires_at_ms: s.access_expires_at_ms,
            idle_expires_at_ms: s.idle_expires_at_ms,
            absolute_expires_at_ms: s.absolute_expires_at_ms,
            state: SessionState::Active,
            restriction: Restriction::None,
        });
        ok(issue_wire::encode_issued(&s))
    }

    fn resolve(&self, req: &DispatchRequest) -> DispatchResponse {
        if !self.trusted.load(Ordering::SeqCst) {
            return Self::untrusted(req);
        }
        let a = self.account.lock().unwrap().clone();
        let serves = cluster(*self.serves.lock().unwrap());
        let found = self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.access_hash.as_bytes().as_slice() == req.body.as_slice())
            .cloned();
        let body = match found {
            Some(record) => wire::encode_found(
                &ResolvedSession {
                    record,
                    standing: (a.principal_state == 1).then(|| ClusterStanding {
                        state_generation: PrincipalStateGeneration::new(a.state_generation)
                            .unwrap(),
                        kind: nv_stx_types::principal::PrincipalKind::LocalUser,
                        home: nv_stx_types::principal::PrincipalHome::Tenant(
                            nv_stx_types::id::TenantId::from_bytes(HOME_TENANT).unwrap(),
                        ),
                    }),
                },
                serves,
                &served(),
            ),
            None => wire::encode_not_found(&served()),
        };
        ok(body)
    }
}

/// A host of node `last` (journal `store`) whose cluster listener logs in through the product realm's own
/// [`ProductLogin`] (realm [`REALM`], cluster 9, the floor policy), verifies with [`ClusterVerifier`] and dispatches
/// the security-profile route to a real CP-023, all over one stand-in storage SCC answering from `stand`.
fn issuer_host(
    store: &Arc<Mutex<Store>>,
    last: u8,
    stand: &Arc<Stand>,
) -> (Arc<ClaimHost>, Arc<Seen>, Arc<ProductLogin>) {
    issuer_host_on(Arc::clone(store) as Arc<Mutex<dyn Journal>>, last, stand)
}

/// [`issuer_host`] over any journal `j` (S4.21: one that can refuse an audit record).
fn issuer_host_on(
    j: Arc<Mutex<dyn Journal>>,
    last: u8,
    stand: &Arc<Stand>,
) -> (Arc<ClaimHost>, Arc<Seen>, Arc<ProductLogin>) {
    let (scc, seen) = stand_scc(stand);
    let shared = Arc::clone(&scc) as Arc<dyn crate::mgmt::cluster_session::StorageScc>;
    let product = Arc::new(
        ProductLogin::new(
            Arc::clone(&shared),
            RealmId::from_bytes(REALM).unwrap(),
            cluster(9),
            PasswordPolicy::FLOOR,
        )
        .unwrap(),
    );
    let h =
        host_on(j, last, scc).with_product_login(Some(Arc::clone(&product) as Arc<dyn LocalLogin>));
    (Arc::new(h), seen, product)
}

/// The stand-in storage role answering from `stand` on the agent's own `SupervisorStorageScc` (the real SCC codec).
fn stand_scc(stand: &Arc<Stand>) -> (Arc<SupervisorStorageScc>, Arc<Seen>) {
    let profile = profile_storage();
    let st = Arc::clone(stand);
    let answer: Answer = Arc::new(move |req: &DispatchRequest| match req.operation.as_str() {
        OP_ACCOUNT_LOOKUP => st.lookup(req),
        OP_SESSION_ISSUE => st.issue(req),
        OP_SESSION_RESOLVE => st.resolve(req),
        OP_REALM_CONFIRM => st.realm_confirm(req),
        OP_SESSION_REVOKE => st.revoke(req),
        crate::mgmt::cluster_login::OP_CREDENTIAL_RESET_REDEEM => st.redeem(req),
        _ => profile(req),
    });
    let seen = Arc::new(Seen::default());
    let s2 = Arc::clone(&seen);
    let scc = Arc::new(SupervisorStorageScc::launched(
        InstanceToken::from_wire(&[LAUNCH; 32]).unwrap(),
        move || {
            s2.dials.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(FakeStorage {
                ack_token: LAUNCH,
                answer: Arc::clone(&answer),
                seen: Arc::clone(&s2),
                out: VecDeque::new(),
                parts: DispatchAssembler::new(nv_stx_mgmt_api::dispatch::MAX_REQUEST_ENCODED_BYTES),
            }) as Box<dyn SccTransport + Send>)
        },
    ));
    (scc, seen)
}

/// A host of node `last` (journal `store`) whose cluster listener verifies with [`ClusterVerifier`] and dispatches the
/// security-profile route to a real CP-023 over `scc`, with no product login attached.
fn host_over(store: &Arc<Mutex<Store>>, last: u8, scc: Arc<SupervisorStorageScc>) -> ClaimHost {
    host_on(Arc::clone(store) as Arc<Mutex<dyn Journal>>, last, scc)
}

/// [`host_over`] over any journal `j`.
fn host_on(j: Arc<Mutex<dyn Journal>>, last: u8, scc: Arc<SupervisorStorageScc>) -> ClaimHost {
    let shared = Arc::clone(&scc) as Arc<dyn crate::mgmt::cluster_session::StorageScc>;
    let verifier = ClusterVerifier::with_monotonic(shared, Arc::new(Mono::default()));
    let dispatch = crate::mgmt::cluster_dispatch::ClusterDispatch::new(
        Arc::new(Cp023(Mutex::new(cp023()))),
        scc,
    );
    ClaimHost::open(j, node(last), 1_762_400_000_000)
        .unwrap()
        .0
        .with_cluster_verifier(Some(Arc::new(verifier)))
        .with_cluster_dispatch(Some(Arc::new(dispatch)))
}

/// A fresh journal and the [`issuer_host`] over it, with `account` in storage.
struct Fixture {
    _dir: TmpDir,
    store: Arc<Mutex<Store>>,
    h: Arc<ClaimHost>,
    seen: Arc<Seen>,
    product: Arc<ProductLogin>,
    stand: Arc<Stand>,
}

fn fixture(tag: &str, last: u8, account: Account) -> Fixture {
    let dir = tmp(tag);
    let store = Arc::new(Mutex::new(
        Store::open_settled(&dir.0, *node(last).as_bytes()).unwrap(),
    ));
    let stand = Stand::new(account);
    let (h, seen, product) = issuer_host(&store, last, &stand);
    Fixture {
        _dir: dir,
        store,
        h,
        seen,
        product,
        stand,
    }
}

impl Fixture {
    fn login(&self, user: &str, password: &str) -> (u16, String, String) {
        ask_on(
            &self.h,
            Authority::Cluster,
            &login_request("local", user, password),
        )
    }

    /// The access token of a successful login.
    fn token(&self) -> String {
        let (status, _, body) = self.login(USER, PW);
        assert_eq!(status, 201, "{body}");
        json(&body)["access_token"].as_str().unwrap().to_owned()
    }

    fn frames(&self) -> usize {
        self.store.lock().unwrap().frames().len()
    }

    /// The J1 refused-login records: (kind code, denial reason, `authority` detail, `origin`).
    fn refusals(&self) -> Vec<(u32, String, Option<String>, i32)> {
        use nv_stx_telemetry::audit::proto::audit_details::Details as D;
        use nv_stx_telemetry::audit::proto::audit_outcome::Outcome as O;
        let s = self.store.lock().unwrap();
        s.frames()
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .map(|f| {
                nv_stx_telemetry::audit::decode(&f.payload)
                    .unwrap()
                    .event()
                    .clone()
            })
            .filter_map(|ev| {
                let m = match ev.details.as_ref()?.details.clone()? {
                    D::MgtSessionLoginFailed(m) | D::MgtSessionLoginThrottled(m) => m,
                    _ => return None,
                };
                let Some(O::Denied(d)) = ev.outcome.as_ref()?.outcome.clone() else {
                    return None;
                };
                assert_eq!(ev.action, 8, "auth.sessions.create's audit code");
                Some((
                    ev.kind_code,
                    d.reason,
                    m.authority,
                    m.common.map_or(0, |c| c.origin),
                ))
            })
            .collect()
    }
}

fn wrong() -> &'static str {
    "not the password at all"
}

/// ALLOW (SCOPE §4 allow; must-have): the tenant root's login is `201` with an `nvx1a_` access token, once, no refresh
/// token, audience `nv-stx-mgmt:cluster:<cluster 9>`, issuer `nv-stx-cluster:<cluster 9>`, the principal and login, and
/// storage's deadlines (60 minutes, idle = absolute, Q6). The agent sent exactly one lookup (the realm and the login)
/// and one real issue carrying the SHA-256 of the returned token, never its text, both to storage's Authorization role
/// under the host's own origin; storage wrote one session row. The token passes `verify_cluster_access` (one resolve)
/// and reaches the security-profile route: `200` through CP-023 and storage. One Argon2id was computed.
#[test]
fn s118_the_tenant_root_logs_in_and_patches_the_security_profile() {
    let f = fixture("issuer-allow", 60, root(&phc()));
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(status, 201, "{body}");
    assert_eq!(f.product.computed(), 1);
    let v = json(&body);
    let token = v["access_token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("nvx1a_"), "{body}");
    assert!(v.get("refresh_token").is_none(), "access only: {body}");
    let s = &v["session"];
    assert_eq!(
        s["audience"],
        format!("nv-stx-mgmt:cluster:{}", cluster(9).to_text())
    );
    assert_eq!(
        s["issuer"],
        format!("nv-stx-cluster:{}", cluster(9).to_text())
    );
    assert_eq!(
        s["principal"]["principal_id"],
        PrincipalId::from_bytes(PRINCIPAL).unwrap().to_text()
    );
    assert_eq!(s["principal"]["login"], USER);
    assert_eq!(s["mechanism"], "local");
    assert_eq!(s["assurance"], serde_json::json!(["password"]));
    assert_eq!(s["restricted_host_maintenance"], false);
    assert_eq!(
        s["created_at"],
        serde_json::to_value(nv_stx_mgmt_api::meta::Rfc3339Millis::from_unix_millis(NOW).unwrap())
            .unwrap()
    );
    assert_eq!(s["access_expires_at"], s["refresh_expires_at"]);
    assert!(!body.contains(PW), "the password is never echoed");
    assert_eq!(f.stand.counts(), (1, 1, 0), "one lookup, one real issue");
    assert_eq!(f.stand.rows(), 1);
    {
        let d = f.seen.dispatches.lock().unwrap();
        assert_eq!(d.len(), 2);
        for (role, origin, _) in d.iter() {
            assert_eq!(role, HandlerRole::Authorization.wire());
            assert_eq!(*origin, Origin::Host);
        }
        assert_eq!(d[0].2.operation, OP_ACCOUNT_LOOKUP);
        assert_eq!(
            issue_wire::decode_lookup_request(&d[0].2.body).unwrap(),
            (REALM, USER.to_owned())
        );
        assert_eq!(d[1].2.operation, OP_SESSION_ISSUE);
        let IssueAsk::Issue(i) = issue_wire::decode_issue_request(&d[1].2.body).unwrap() else {
            panic!("a probe after a match");
        };
        assert_eq!(i.token_hash, *TokenHash::of(&token).as_bytes());
        assert_eq!((i.credential_id, i.credential_generation), (CREDENTIAL, 1));
        assert!(
            !d[1]
                .2
                .body
                .windows(token.len())
                .any(|w| w == token.as_bytes()),
            "the token text never leaves the agent"
        );
    }
    let (status, head, body) = patch_with(&f.h, &format!("Bearer {token}"), "\"r1\"");
    assert_eq!(status, 200, "{body}");
    assert!(head.to_ascii_lowercase().contains("etag: \"r2\""), "{head}");
}

/// DENY (SCOPE §4 1-3; must-have, nv-stx7's ruling Q4 (a)): a wrong password, an unknown user and a malformed name are
/// one `401` `AUZ_LOGIN_FAILED`, byte for byte apart from the request ID. The wrong password and the unknown user each
/// cost exactly one Argon2id (the authenticator's count over the listener, and the independent per-thread count on a
/// direct sign-in) and exactly one issue call, a probe storage refuses without writing; nothing is issued. The
/// malformed name is refused before any lookup. ALLOW: the right password after them.
#[test]
fn s118_unknown_user_and_wrong_password_are_one_answer_after_one_hash_and_one_issue_call() {
    let f = fixture("issuer-ct38", 61, root(&phc()));
    let (s1, _, wrong_pw) = f.login(USER, wrong());
    assert_eq!(f.product.computed(), 1);
    assert_eq!(f.stand.counts(), (1, 0, 1));
    let (s2, _, unknown) = f.login("nobody-at-all", PW);
    assert_eq!(f.product.computed(), 2);
    assert_eq!(f.stand.counts(), (2, 0, 2));
    let (s3, _, malformed) = f.login("Tenant-Root", PW);
    assert_eq!(
        f.stand.counts(),
        (2, 0, 2),
        "a malformed name reads nothing"
    );
    assert_eq!((s1, s2, s3), (401, 401, 401));
    assert_eq!(detail(&wrong_pw), "AUZ_LOGIN_FAILED");
    assert_eq!(without_request_id(&wrong_pw), without_request_id(&unknown));
    assert_eq!(
        without_request_id(&wrong_pw),
        without_request_id(&malformed)
    );
    assert_eq!(f.stand.rows(), 0);

    // the independent oracle: Argon2id runs counted where they run, on this thread
    let secret = SecretBytes::submitted(PW.as_bytes());
    for (user, pw) in [(USER, wrong()), ("nobody-at-all", PW)] {
        let before = argon2_computations_on_this_thread();
        let calls = f.stand.counts();
        let r = f.product.sign_in(
            &LoginName::new(user).unwrap(),
            &SecretBytes::submitted(pw.as_bytes()),
            &[4, 198, 51, 100, 9],
        );
        assert_eq!(r.unwrap_err(), ClusterRefusal::Code(auz::AUZ_LOGIN_FAILED));
        assert_eq!(argon2_computations_on_this_thread() - before, 1, "{user}");
        assert_eq!(
            f.stand.counts(),
            (calls.0 + 1, calls.1, calls.2 + 1),
            "{user}: one lookup, one probe"
        );
    }
    // ALLOW: the right password, the same cost, a real issue in place of the probe
    let before = argon2_computations_on_this_thread();
    let ok = f.product.sign_in(
        &LoginName::new(USER).unwrap(),
        &secret,
        &[4, 198, 51, 100, 9],
    );
    assert!(ok.is_ok(), "{ok:?}");
    assert_eq!(argon2_computations_on_this_thread() - before, 1);
    assert_eq!(f.stand.rows(), 1);
}

/// DENY (SCOPE §4 4-7, 12; nv-stx7's rulings Q1, Q4 (a)): with the right password, a disabled or revoked credential, a
/// suspended or deleted principal, and a credential of another realm (from a storage that answered it anyway) are each
/// the wrong password's `401`, byte for byte, after one hash and one probe, with no real issue and no session. ALLOW:
/// the Active account in this realm.
#[test]
fn s118_disabled_revoked_suspended_deleted_and_other_realm_are_the_wrong_passwords_answer() {
    let pw = phc();
    let base = fixture("issuer-states-base", 62, root(&pw));
    let (_, _, reference) = base.login(USER, wrong());
    type Change = fn(&mut Account);
    let cases: [(&str, Change); 5] = [
        ("disabled", |a| a.state = 2),
        ("revoked", |a| a.state = 3),
        ("suspended", |a| a.principal_state = 2),
        ("deleted", |a| a.principal_state = 3),
        ("other-realm", |a| a.realm = OTHER_REALM),
    ];
    for (tag, change) in cases {
        let mut a = root(&pw);
        change(&mut a);
        let f = fixture(tag, 63, a);
        let (status, _, body) = f.login(USER, PW);
        assert_eq!(status, 401, "{tag}: {body}");
        assert_eq!(
            without_request_id(&body),
            without_request_id(&reference),
            "{tag}"
        );
        assert_eq!(f.product.computed(), 1, "{tag}: one hash");
        assert_eq!(f.stand.counts(), (1, 0, 1), "{tag}: one lookup, one probe");
        assert_eq!(f.stand.rows(), 0, "{tag}");
    }
    let (status, _, body) = base.login(USER, PW);
    assert_eq!(status, 201, "{body}");
}

/// DENY (SCOPE §4 8-9; nv-stx7's ruling Q2, the TOCTOU check): a password reset (credential generation moved) or a
/// suspension (principal state and its generation moved) landing between the lookup and the issue makes storage's
/// issue transaction refuse: the wrong password's `401`, no session, after one hash and one real issue call. The
/// refusal counts in the throttle like a wrong password. ALLOW: the same login once nothing moves.
#[test]
fn s118_a_credential_or_principal_that_moved_since_the_lookup_is_refused() {
    let pw = phc();
    let reference = {
        let f = fixture("issuer-moved-ref", 64, root(&pw));
        f.login(USER, wrong()).2
    };
    let moves: [(&str, Hook); 2] = [
        (
            "credential-generation",
            Box::new(|a: &mut Account, _: &Stand| a.generation += 1),
        ),
        (
            "principal-suspended",
            Box::new(|a: &mut Account, _: &Stand| {
                a.principal_state = 2;
                a.state_generation += 1;
            }),
        ),
    ];
    for (tag, hook) in moves {
        let f = fixture(tag, 65, root(&pw));
        *f.stand.after_lookup.lock().unwrap() = Some(hook);
        let (status, _, body) = f.login(USER, PW);
        assert_eq!(status, 401, "{tag}: {body}");
        assert_eq!(
            without_request_id(&body),
            without_request_id(&reference),
            "{tag}"
        );
        assert_eq!(f.product.computed(), 1, "{tag}");
        assert_eq!(f.stand.counts(), (1, 1, 0), "{tag}: one real issue");
        assert_eq!(f.stand.rows(), 0, "{tag}: no session");
        // counted: with PAIR_FREE - 1 more failures the pair window enters its backoff
        for _ in 1..nv_stx_auth::local::limiter::PAIR_FREE {
            let (status, _, _) = f.login(USER, wrong());
            assert_eq!(status, 401, "{tag}");
        }
        let (status, _, body) = f.login(USER, wrong());
        assert_eq!(
            (status, detail(&body).as_str()),
            (429, "AUZ_RATE_LIMITED"),
            "{tag}"
        );
    }
    let f = fixture("issuer-moved-ok", 66, root(&pw));
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(status, 201, "{body}");
}

/// DENY (SCOPE §4 10; must-have; SEAM-14 OD-AUZ-05): storage without qualified time answers the lookup 503
/// `AUZ_TIME_UNTRUSTED`: the login is 503 `AUZ_TIME_UNTRUSTED`, nothing hashed, no issue sent, no session row; and time
/// lost between the lookup and the issue is the same 503 with no row and no token. ALLOW: with time back, `201`.
#[test]
fn s118_no_trusted_time_is_503_and_no_session() {
    let f = fixture("issuer-time", 67, root(&phc()));
    f.stand.trusted.store(false, Ordering::SeqCst);
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "AUZ_TIME_UNTRUSTED"),
        "{body}"
    );
    assert!(!body.contains("access_token"));
    assert_eq!(f.product.computed(), 0, "no hash without a lookup");
    assert_eq!(f.stand.counts(), (1, 0, 0), "no issue sent");
    assert_eq!(f.stand.rows(), 0);

    f.stand.trusted.store(true, Ordering::SeqCst);
    *f.stand.after_lookup.lock().unwrap() = Some(Box::new(|_: &mut Account, s: &Stand| {
        s.trusted.store(false, Ordering::SeqCst);
    }));
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "AUZ_TIME_UNTRUSTED"),
        "{body}"
    );
    assert!(!body.contains("access_token"));
    assert_eq!(f.stand.rows(), 0);

    f.stand.trusted.store(true, Ordering::SeqCst);
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(status, 201, "{body}");
    assert_eq!(f.stand.rows(), 1);
}

/// DENY (SCOPE §4 11): a token storage issued for cluster 9 is refused once storage serves cluster 8 (the row's
/// audience is not this cluster's): `401 AUZ_TOKEN_INVALID`. And an issue answer naming another cluster than the
/// login's is 503 with no token returned. ALLOW: the token while storage serves cluster 9.
#[test]
fn s118_a_session_of_another_cluster_is_refused() {
    let f = fixture("issuer-cluster", 68, root(&phc()));
    let token = f.token();
    let bearer = format!("Bearer {token}");
    let (status, _, body) = patch_with(&f.h, &bearer, "\"r1\"");
    assert_eq!(status, 200, "{body}");
    *f.stand.serves.lock().unwrap() = 8;
    let (status, _, body) = patch_with(&f.h, &bearer, "\"r2\"");
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_TOKEN_INVALID"),
        "{body}"
    );
    // the issue for cluster 8 (written: the stand-in's row) is never handed out by a login of cluster 9
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
        "{body}"
    );
    assert!(!body.contains("access_token"));
}

/// DENY (SCOPE §4 13; must-have; SEAM-14 §3.5.1): five wrong passwords from one source are five `401`s; the sixth
/// attempt, with the right password, is `429 AUZ_RATE_LIMITED` with `Retry-After`, with no hash, no lookup and no issue
/// call. The refusals are audited through the 60 s fold with the accepting listener's authority: one `login_failed`
/// and one `login_throttled` record, each `authority = cluster`, origin `HttpCluster`, and never one record per attempt.
/// ALLOW: the same account from another source still logs in.
#[test]
fn s118_the_throttle_answers_429_before_any_hash_and_audits_with_the_cluster_authority() {
    use nv_stx_telemetry::audit::kinds::{MGT_SESSION_LOGIN_FAILED, MGT_SESSION_LOGIN_THROTTLED};
    let f = fixture("issuer-throttle", 69, root(&phc()));
    for _ in 0..nv_stx_auth::local::limiter::PAIR_FREE {
        let (status, _, body) = f.login(USER, wrong());
        assert_eq!((status, detail(&body).as_str()), (401, "AUZ_LOGIN_FAILED"));
    }
    let hashes = f.product.computed();
    let calls = f.stand.counts();
    let (status, head, body) = f.login(USER, PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (429, "AUZ_RATE_LIMITED"),
        "{body}"
    );
    assert!(
        head.to_ascii_lowercase().contains("retry-after: "),
        "{head}"
    );
    assert_eq!(f.product.computed(), hashes, "no hash");
    assert_eq!(f.stand.counts(), calls, "no lookup, no issue");
    let cluster_origin = nv_stx_telemetry::audit::proto::MgtOrigin::HttpCluster as i32;
    assert_eq!(
        f.refusals(),
        [
            (
                MGT_SESSION_LOGIN_FAILED,
                "AUZ_LOGIN_FAILED".to_owned(),
                Some("cluster".to_owned()),
                cluster_origin
            ),
            (
                MGT_SESSION_LOGIN_THROTTLED,
                "AUZ_RATE_LIMITED".to_owned(),
                Some("cluster".to_owned()),
                cluster_origin
            ),
        ]
    );
    // ALLOW: another source is not throttled for this account
    let r = f.product.sign_in(
        &LoginName::new(USER).unwrap(),
        &SecretBytes::submitted(PW.as_bytes()),
        &[4, 203, 0, 113, 5],
    );
    assert!(r.is_ok(), "{r:?}");
}

/// DENY (SCOPE §4 14; must-have): with [`LOGIN_QUEUE`] logins in flight (the first's lookup held at storage, the rest
/// waiting for a hash permit or the SCC), one more is `429 ADM_PREAUTH_BUDGET` before any store read: no lookup is sent
/// for it, and nothing is hashed. ALLOW: once storage answers, every queued login completes (`401` for unknown names)
/// and the next login is `201`.
#[test]
fn s118_a_full_login_queue_is_preauth_budget_before_any_lookup() {
    use std::time::{Duration, Instant};
    let f = Arc::new(fixture("issuer-queue", 70, root(&phc())));
    *f.stand.hold.lock().unwrap() = true;
    // harness: the queued logins run on DETACHED threads that report over a channel, so a login that never answers
    // fails this test with the queue's state instead of hanging the test binary (the scoped join hung 2 of 4 combined
    // runs on 14 Nov 2026; cause not yet known, so the failure message carries the state that would show it)
    let state = |f: &Fixture| {
        format!(
            "queued={} stand (lookups, issues, probes)={:?} hashes={}",
            f.product.queued(),
            f.stand.counts(),
            f.product.computed()
        )
    };
    let (tx, rx) = std::sync::mpsc::channel::<(usize, u16)>();
    for i in 0..LOGIN_QUEUE {
        let (f, tx) = (Arc::clone(&f), tx.clone());
        drop(std::thread::spawn(move || {
            let status = f.login(&format!("queued-{i}"), PW).0;
            let _ = tx.send((i, status));
        }));
    }
    drop(tx);
    let start = Instant::now();
    while f.product.queued() < LOGIN_QUEUE {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "harness: queue never filled; {}",
            state(&f)
        );
        std::thread::yield_now();
    }
    let hashes = f.product.computed();
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (429, "ADM_PREAUTH_BUDGET"),
        "{body}"
    );
    // the oracle is the stand's record of names: the queued logins' held lookups may still land after the queue
    // fills, so a lookup count read here is not one
    assert!(
        !f.stand.looked_up.lock().unwrap().iter().any(|l| l == USER),
        "no lookup for the refused login; {}",
        state(&f)
    );
    assert_eq!(f.product.computed(), hashes, "no hash");
    f.stand.release();
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut answers = vec![0u16; LOGIN_QUEUE];
    for got in 0..LOGIN_QUEUE {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok((i, status)) => answers[i] = status,
            Err(e) => panic!(
                "harness: {got}/{LOGIN_QUEUE} queued logins answered within 120 s of the release ({e}); {}; \
                 answers so far {answers:?}",
                state(&f)
            ),
        }
    }
    assert_eq!(answers, vec![401; LOGIN_QUEUE]);
    assert_eq!(f.product.queued(), 0);
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(status, 201, "{body}");
}

/// DENY (SCOPE §4 15; nv-stx7's ruling Q5): another mechanism is `422` on `mechanism`, and a body naming a realm is
/// malformed (`deny_unknown_fields`), each before any lookup. ALLOW: the plain local login.
#[test]
fn s118_another_mechanism_or_a_named_realm_is_refused_before_any_lookup() {
    let f = fixture("issuer-mechanism", 71, root(&phc()));
    let (status, _, body) = ask_on(&f.h, Authority::Cluster, &login_request("oidc", USER, PW));
    assert_eq!(status, 422, "{body}");
    assert_eq!(
        json(&body)["field_errors"][0]["field_id"],
        "mechanism",
        "{body}"
    );
    let named = format!(
        r#"{{"mechanism":"local","username":"{USER}","password":"{PW}","realm":"rm_0123"}}"#
    );
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{named}",
        named.len()
    );
    let (status, _, body) = ask_on(&f.h, Authority::Cluster, req.as_bytes());
    assert_eq!(
        (status, detail(&body).as_str()),
        (400, "ERR_MALFORMED_MESSAGE"),
        "{body}"
    );
    assert_eq!(f.stand.counts(), (0, 0, 0));
    assert_eq!(f.product.computed(), 0);
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(status, 201, "{body}");
}

/// DENY (SCOPE §4 16): a node login on `agent.mgmt` never reads CP-019 (no SCC dispatch) and never computes in the
/// product realm; a cluster login never reads or writes the host journal's node accounts (no node hash; its success
/// adds exactly one frame to the journal, its J1 `mgt.session.created` record of the cluster session (S4.21, SEAM-18
/// owner ruling R36), and no account record). ALLOW: both logins succeed on their own listener.
#[test]
fn s118_node_and_cluster_logins_never_cross_stores() {
    let f = fixture("issuer-stores", 72, root(&phc()));
    claim(&f.h, "admin");
    let (frames, node_hashes) = (f.frames(), f.h.node_login.computed());
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(status, 201, "{body}");
    assert_eq!(f.h.node_login.computed(), node_hashes, "no node hash");
    {
        let s = f.store.lock().unwrap();
        let added = &s.frames()[frames..];
        assert_eq!(added.len(), 1, "one frame: the login's audit record");
        assert_eq!(added[0].record_type, crate::journal::store::AUDIT_RECORD);
        let ev = nv_stx_telemetry::audit::decode(&added[0].payload)
            .unwrap()
            .event()
            .clone();
        assert_eq!(
            ev.kind_code,
            nv_stx_telemetry::audit::kinds::MGT_SESSION_CREATED
        );
        assert_eq!(ev.target.unwrap().resource_kind, "cluster_session");
    }
    let dispatches = f.seen.dispatches.lock().unwrap().len();
    let product_hashes = f.product.computed();
    let token = login(&f.h, "admin");
    assert!(token.starts_with("nvx1a_"));
    assert_eq!(
        f.seen.dispatches.lock().unwrap().len(),
        dispatches,
        "no SCC dispatch"
    );
    assert_eq!(f.product.computed(), product_hashes, "no product hash");
    // the node login's name is unknown to the product realm: one probe, never a node account
    let (status, _, _) = f.login("admin", PW);
    assert_eq!(status, 401);
}

/// Must-have (nv-stx's ruling Q1): the authority comes from the accepting listener only. DENY: a cluster token on
/// `agent.mgmt` is `401 AUZ_TOKEN_INVALID` (wrong audience: unknown to the node's sessions); a node token on
/// `agent.mgmt.cluster` is the same `401` (unknown to the cluster index); a cluster token on a node-only route of the
/// cluster listener is `421 MGT_AUTHORITY_MISMATCH`; a node token on the cluster-only security-profile route of
/// `agent.mgmt` is `421`. ALLOW per listener: the node token reads `GET /v1/me` on `agent.mgmt`, the cluster token
/// patches the security profile on `agent.mgmt.cluster`.
#[test]
fn s118_each_listener_takes_only_its_own_authoritys_tokens() {
    let f = fixture("issuer-listeners", 73, root(&phc()));
    claim(&f.h, "admin");
    let node_bearer = format!("Bearer {}", login(&f.h, "admin"));
    let cluster_bearer = format!("Bearer {}", f.token());

    let (status, _, body) = ask(&f.h, &with_auth("GET", ME_PATH, Some(&cluster_bearer)));
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_TOKEN_INVALID"),
        "{body}"
    );
    let (status, _, body) = patch_with(&f.h, &node_bearer, "\"r1\"");
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_TOKEN_INVALID"),
        "{body}"
    );
    let (status, _, body) = ask_on(
        &f.h,
        Authority::Cluster,
        &with_auth("GET", ME_PATH, Some(&cluster_bearer)),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{body}"
    );
    let (status, _, body) = ask(
        &f.h,
        &security_profile_patch(SECURITY_PROFILE, Some(&node_bearer)),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{body}"
    );

    let (status, _, body) = ask(&f.h, &with_auth("GET", ME_PATH, Some(&node_bearer)));
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = patch_with(&f.h, &cluster_bearer, "\"r1\"");
    assert_eq!(status, 200, "{body}");
}

/// DENY (SCOPE §4 20; SEAM-20 INV-ERR-13): an ambiguous issue commit (storage's 500 `ERR_OUTCOME_UNKNOWN`) is 503
/// `AUZ_DEPENDENCY_UNAVAILABLE` and returns no token, so whatever storage may have written is unreachable. ALLOW: the
/// same login once the commit is clean.
#[test]
fn s118_an_ambiguous_commit_is_503_and_no_token() {
    let f = fixture("issuer-ambiguous", 74, root(&phc()));
    f.stand.ambiguous.store(true, Ordering::SeqCst);
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
        "{body}"
    );
    assert!(!body.contains("access_token") && !body.contains("nvx1a_"));
    assert_eq!(f.stand.counts(), (1, 1, 0));
    f.stand.ambiguous.store(false, Ordering::SeqCst);
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(status, 201, "{body}");
}

/// DENY (SCOPE §4 17; must-have; SEAM-14 INV-AUZ-42, nv-stx7's ruling Q1): across a success, a wrong password, an
/// unknown user, a throttled attempt, an untrusted clock and an ambiguous commit, no log line of the request (all
/// levels, the blocking pool's included) holds the password, the stored PHC verifier or its hash part, the token
/// text or body, the token's hash in hex, the session ID or the login name. The oracle is this test's own subscriber,
/// which must have captured the refusals' warnings and the success, so an empty capture cannot pass.
#[test]
fn s118_no_secret_or_login_name_reaches_a_log() {
    let pw = phc();
    let log = Arc::new(Mutex::new(String::new()));
    let captured = |f: &Fixture, user: &str, password: &str| {
        tracing::subscriber::with_default(Capture::on(Arc::clone(&log)), || f.login(user, password))
    };
    let f = fixture("issuer-logs", 75, root(&pw));
    let (status, _, body) = captured(&f, USER, PW);
    assert_eq!(status, 201, "{body}");
    let token = json(&body)["access_token"].as_str().unwrap().to_owned();
    let session_id = json(&body)["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for _ in 0..nv_stx_auth::local::limiter::PAIR_FREE {
        assert_eq!(captured(&f, USER, wrong()).0, 401);
    }
    assert_eq!(captured(&f, USER, PW).0, 429);
    assert_eq!(captured(&f, "nobody-at-all", PW).0, 401);
    let g = fixture("issuer-logs-2", 76, root(&pw));
    g.stand.trusted.store(false, Ordering::SeqCst);
    assert_eq!(captured(&g, USER, PW).0, 503);
    g.stand.trusted.store(true, Ordering::SeqCst);
    g.stand.ambiguous.store(true, Ordering::SeqCst);
    assert_eq!(captured(&g, USER, PW).0, 503);

    let text = log.lock().unwrap().clone();
    assert!(
        text.contains("cluster login on agent.mgmt.cluster")
            && text.contains("throttle entered backoff")
            && text.contains("no qualified time")
            && text.contains("did not issue the session"),
        "the capture saw the success and the refusals: {text}"
    );
    let hex: String = TokenHash::of(&token)
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let phc_hash = pw.rsplit('$').next().unwrap();
    for (what, needle) in [
        ("password", PW),
        ("verifier", pw.as_str()),
        ("verifier hash", phc_hash),
        ("token", token.as_str()),
        ("token body", &token[6..]),
        ("token hash", hex.as_str()),
        ("token hash (upper)", &hex.to_uppercase()),
        ("session id", session_id.as_str()),
        ("login name", USER),
        ("unknown login name", "nobody-at-all"),
    ] {
        assert!(!text.contains(needle), "{what} in a log line");
    }
}

/// The owed nv-stx7 item: a login name's `Debug` is its length only (`LoginName(len=N)`), so a `?login` field can
/// never print it. PRESERVE: the name is still readable where it is needed.
#[test]
fn s118_a_login_names_debug_never_prints_it() {
    let n = LoginName::new(USER).unwrap();
    let shown = format!("{n:?}");
    assert!(!shown.contains(USER), "{shown}");
    assert_eq!(shown, format!("LoginName(len={})", USER.len()));
    assert_eq!(n.as_str(), USER);
}

// ---- S1.18 wiring: the start-time realm confirm attaches the product login (serve.rs's path) ------------------------

/// A host as serve.rs builds it: its cluster login is an unset [`ProductLoginSlot`] that only the realm confirm over the
/// same stand-in storage SCC fills.
struct Unwired {
    _dir: TmpDir,
    h: Arc<ClaimHost>,
    seen: Arc<Seen>,
    stand: Arc<Stand>,
    scc: Arc<dyn crate::mgmt::cluster_session::StorageScc>,
    slot: ProductLoginSlot,
}

fn unwired(tag: &str, last: u8, account: Account) -> Unwired {
    let dir = tmp(tag);
    let store = Arc::new(Mutex::new(
        Store::open_settled(&dir.0, *node(last).as_bytes()).unwrap(),
    ));
    let stand = Stand::new(account);
    let (scc, seen) = stand_scc(&stand);
    let shared = Arc::clone(&scc) as Arc<dyn crate::mgmt::cluster_session::StorageScc>;
    let slot = ProductLoginSlot::default();
    let h = Arc::new(host_over(&store, last, scc).with_product_login_slot(slot.clone()));
    Unwired {
        _dir: dir,
        h,
        seen,
        stand,
        scc: shared,
        slot,
    }
}

impl Unwired {
    fn login(&self) -> (u16, String, String) {
        ask_on(
            &self.h,
            Authority::Cluster,
            &login_request("local", USER, PW),
        )
    }

    /// The operations storage was asked, in order.
    fn operations(&self) -> Vec<String> {
        self.seen
            .dispatches
            .lock()
            .unwrap()
            .iter()
            .map(|d| d.2.operation.clone())
            .collect()
    }

    /// One confirm attempt of the production loop's (`realm_confirm::attach`) for cluster 9.
    fn attach_once(&self) -> Result<RealmId, (Refusal, Option<String>)> {
        realm_confirm::attach(&self.slot, &self.scc, cluster(9), PasswordPolicy::FLOOR)
    }
}

/// DENY then ALLOW (S1.18 wiring; must-have). Before the realm confirm, a cluster login on the real route is 503
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no hash computed (the node realm's counter does not move and no product login
/// exists) and no SCC call at all. The production loop (`realm_confirm::run`) then sends exactly one
/// `internal.auz.realm_confirm` to storage's Authorization role under the host's own origin with an empty body (the
/// agent names no realm), and attaches. The same login is then `201` with an `nvx1a_` access token for the tenant root
/// (a principal homed `Tenant(HOME_TENANT)`, as #2332's T1 writes the root; the issue carries that home), and the token
/// passes `verify_cluster_access` on the security-profile PATCH (`200`). A second run attaches nothing more.
#[test]
fn s118_wiring_a_cluster_login_is_503_until_the_realm_confirm_and_201_after() {
    let u = unwired("wiring-allow", 80, root(&phc()));
    let node_hashes = u.h.node_login.computed();
    let (status, _, body) = u.login();
    assert_eq!(status, 503, "{body}");
    assert_eq!(detail(&body), "AUZ_DEPENDENCY_UNAVAILABLE");
    assert_eq!(u.h.node_login.computed(), node_hashes, "no hash computed");
    assert!(u.operations().is_empty(), "no SCC call before the confirm");
    assert!(!u.slot.is_attached());

    let attached = rt().block_on(realm_confirm::run(
        u.slot.clone(),
        Arc::clone(&u.scc),
        cluster(9),
        PasswordPolicy::FLOOR,
        |_| async {},
    ));
    assert_eq!(attached, Some(RealmId::from_bytes(REALM).unwrap()));
    assert!(u.slot.is_attached());
    {
        let d = u.seen.dispatches.lock().unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].0, HandlerRole::Authorization.wire());
        assert_eq!(d[0].1, Origin::Host);
        assert_eq!(d[0].2.operation, OP_REALM_CONFIRM);
        assert!(d[0].2.body.is_empty(), "the agent names no realm");
    }

    let (status, _, body) = u.login();
    assert_eq!(status, 201, "{body}");
    let token = json(&body)["access_token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("nvx1a_"), "{body}");
    assert_eq!(
        json(&body)["session"]["audience"],
        format!("nv-stx-mgmt:cluster:{}", cluster(9).to_text())
    );
    assert_eq!(
        u.h.node_login.computed(),
        node_hashes,
        "never the node realm"
    );
    {
        let d = u.seen.dispatches.lock().unwrap();
        let ops: Vec<&str> = d.iter().map(|x| x.2.operation.as_str()).collect();
        assert_eq!(ops, [OP_REALM_CONFIRM, OP_ACCOUNT_LOOKUP, OP_SESSION_ISSUE]);
        assert_eq!(
            issue_wire::decode_lookup_request(&d[1].2.body).unwrap(),
            (REALM, USER.to_owned()),
            "the lookup names the confirmed realm"
        );
        let IssueAsk::Issue(i) = issue_wire::decode_issue_request(&d[2].2.body).unwrap() else {
            panic!("a probe after a match");
        };
        assert_eq!(i.home, Some(HOME_TENANT), "the tenant root's home");
        assert_eq!(i.realm_id, REALM);
    }
    let (status, _, body) = patch_with(&u.h, &format!("Bearer {token}"), "\"r1\"");
    assert_eq!(status, 200, "{body}");

    let again = rt().block_on(realm_confirm::run(
        u.slot.clone(),
        Arc::clone(&u.scc),
        cluster(9),
        PasswordPolicy::FLOOR,
        |_| async {},
    ));
    assert_eq!(again, None);
    assert_eq!(
        u.stand.confirms.load(Ordering::SeqCst),
        1,
        "no second confirm"
    );
}

/// DENY then ALLOW (S1.18 wiring): storage starts after the agent. While storage refuses the confirm (no realm row
/// yet), the slot stays unset and the loop waits 1, 2, 4 s (the bounded backoff) between attempts; once storage
/// confirms, it attaches. The refusal is logged once at WARN (the same refusal again only at DEBUG) and the attach
/// once at INFO, naming the realm and the cluster.
#[test]
fn s118_wiring_the_confirm_retries_with_backoff_until_storage_confirms() {
    let u = unwired("wiring-retry", 81, root(&phc()));
    *u.stand.realm_answer.lock().unwrap() = None;
    let waits = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::new(Mutex::new(String::new()));
    let attached = tracing::subscriber::with_default(Capture::on(Arc::clone(&log)), || {
        let (w, st, slot) = (Arc::clone(&waits), Arc::clone(&u.stand), u.slot.clone());
        rt().block_on(realm_confirm::run(
            u.slot.clone(),
            Arc::clone(&u.scc),
            cluster(9),
            PasswordPolicy::FLOOR,
            move |d| {
                assert!(!slot.is_attached(), "attached before storage confirmed");
                let mut w = w.lock().unwrap();
                w.push(d);
                if w.len() == 3 {
                    *st.realm_answer.lock().unwrap() = Some(issue_wire::encode_realm_confirmed(
                        &REALM,
                        cluster(9).as_bytes(),
                    ));
                }
                async {}
            },
        ))
    });
    assert_eq!(attached, Some(RealmId::from_bytes(REALM).unwrap()));
    assert_eq!(
        *waits.lock().unwrap(),
        [1, 2, 4].map(std::time::Duration::from_secs).to_vec()
    );
    assert_eq!(u.stand.confirms.load(Ordering::SeqCst), 4);
    assert_eq!(
        u.stand.counts(),
        (0, 0, 0),
        "no account read by the confirm"
    );
    let text = log.lock().unwrap().clone();
    let lines = |level: &str, msg: &str| {
        text.lines()
            .filter(|l| l.starts_with(level) && l.contains(msg))
            .count()
    };
    assert_eq!(
        lines("WARN", "the product realm is not confirmed"),
        1,
        "{text}"
    );
    assert_eq!(
        lines("DEBUG", "cluster login not attached yet"),
        2,
        "{text}"
    );
    assert_eq!(lines("INFO", "cluster login attached"), 1, "{text}");
    assert!(text.contains(&RealmId::from_bytes(REALM).unwrap().to_text()));
    assert!(text.contains("AUZ_DEPENDENCY_UNAVAILABLE"), "{text}");
    assert!(!text.contains(PW) && !text.contains(USER), "{text}");
}

/// DENY (S1.18 wiring): a realm answer for another cluster, a malformed body (garbage, a zero realm, an unknown field)
/// and storage's refusal each leave the slot unset, and a cluster login stays 503 with no account read. ALLOW on the
/// same fixture: the answer for this cluster attaches, and the login is `201`. A start that serves no cluster listener,
/// or whose cluster is unknown, leaves the slot unset and asks storage nothing.
#[test]
fn s118_wiring_another_clusters_realm_or_a_malformed_answer_attaches_nothing() {
    let u = unwired("wiring-deny", 82, root(&phc()));
    let mut unknown = issue_wire::encode_realm_confirmed(&REALM, cluster(9).as_bytes());
    unknown.extend_from_slice(&[0x18, 0x01]);
    for (what, answer, want) in [
        (
            "another cluster's realm",
            Some(issue_wire::encode_realm_confirmed(
                &REALM,
                cluster(8).as_bytes(),
            )),
            Refusal::OtherCluster,
        ),
        ("garbage", Some(vec![0xFF; 9]), Refusal::Malformed),
        (
            "a zero realm",
            Some(issue_wire::encode_realm_confirmed(
                &[0; 16],
                cluster(9).as_bytes(),
            )),
            Refusal::Malformed,
        ),
        ("an unknown field", Some(unknown), Refusal::Malformed),
        ("storage's refusal", None, Refusal::Refused(503)),
    ] {
        *u.stand.realm_answer.lock().unwrap() = answer;
        let got = u.attach_once().unwrap_err();
        assert_eq!(got.0, want, "{what}");
        assert!(!u.slot.is_attached(), "{what}");
        let (status, _, body) = u.login();
        assert_eq!(status, 503, "{what}: {body}");
        assert_eq!(u.stand.counts(), (0, 0, 0), "{what}: no account read");
    }
    *u.stand.realm_answer.lock().unwrap() = Some(issue_wire::encode_realm_confirmed(
        &REALM,
        cluster(9).as_bytes(),
    ));
    assert_eq!(
        u.attach_once().unwrap(),
        RealmId::from_bytes(REALM).unwrap()
    );
    let (status, _, body) = u.login();
    assert_eq!(status, 201, "{body}");

    let before = u.operations().len();
    for (serves, known) in [(false, Ok(cluster(9))), (true, Err("no bundle".to_owned()))] {
        let slot = realm_confirm::start(serves, known, Arc::clone(&u.scc), PasswordPolicy::FLOOR);
        assert!(!slot.is_attached());
    }
    assert_eq!(u.operations().len(), before, "nothing asked of storage");
}

/// ALLOW then DENY (S1.18; the SEAM-13 owner's ruling of 16 November 2026). The cluster the realm confirm checks is
/// the one the verified `[identity.store]` bundle names, in a development trust domain as in production: a `dev-t1`
/// bundle naming cluster 9 gives cluster 9 (never the node's derived development cluster, which device decisions keep),
/// and storage's answer for cluster 9 attaches. DENY on the same fixture: a bundle naming cluster 8 while storage
/// confirms its catalog cluster 9 is still `OtherCluster`, and the slot stays unset.
#[test]
fn s118_the_login_cluster_is_the_verified_bundles_in_every_trust_domain() {
    use nv_stx_config::bootstrap::{Identity, IdentityInput, IdentityStore};
    use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage, sign_bundle};
    use nv_stx_identity::cert::dev_root::dev_cluster;
    use nv_stx_identity::trust::{
        BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256,
    };

    let now = rustls::pki_types::UnixTime::now().as_secs();
    let ca = BedCa::new("svc issuing CA", now - 300, now + 86_400).unwrap();
    let dir = tmp("s118-login-cluster");
    std::fs::create_dir_all(&dir.0).unwrap();
    let identity_of = |domain: &str, named: ClusterId| {
        let member = ca
            .issue_leaf("verifier member", LeafUsage::Both, now - 300, now + 3600)
            .unwrap()
            .cert_der;
        let ca_der = ca.cert_der().to_vec();
        let (bytes, pin) = sign_bundle(&TrustBundleContent {
            trust_domain: domain.to_owned(),
            cluster_id: *named.as_bytes(),
            generation: 1,
            issued_at_ms: 1_800_000_000_000,
            retired: Vec::new(),
            planes: vec![(Plane::Svc, vec![ca_der])],
            feed_signers: vec![cert_spki_sha256(&member).unwrap()],
            members: vec![BundleMember {
                id: [0x4d; 16],
                node: [0x11; 16],
                cert: member,
                capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
            }],
            min_peer_bundle: 1,
            nvidia_roots: Vec::new(),
        })
        .unwrap();
        let path = dir.0.join(format!("{domain}-{}.cbor", named.as_bytes()[0]));
        std::fs::write(&path, bytes).unwrap();
        Identity {
            store: IdentityInput::Set(IdentityStore {
                root_spki_sha256: pin,
                trust_bundle: path,
            }),
            feed: IdentityInput::Absent,
        }
    };

    // ALLOW: the bundle's cluster in both trust domains; the development rule would have named another one
    assert_ne!(
        dev_cluster(&node(82)).unwrap(),
        cluster(9),
        "the fixture tells the two rules apart"
    );
    for domain in ["dev-t1", "prod"] {
        assert_eq!(
            crate::attest::agent_cluster(&identity_of(domain, cluster(9)), Some(0)),
            Ok(cluster(9)),
            "{domain}"
        );
    }
    let u = unwired("s118-login-cluster-wire", 82, root(&phc()));
    *u.stand.realm_answer.lock().unwrap() = Some(issue_wire::encode_realm_confirmed(
        &REALM,
        cluster(9).as_bytes(),
    ));
    let mine = crate::attest::agent_cluster(&identity_of("dev-t1", cluster(9)), Some(0)).unwrap();
    assert_eq!(
        realm_confirm::attach(&u.slot, &u.scc, mine, PasswordPolicy::FLOOR).unwrap(),
        RealmId::from_bytes(REALM).unwrap()
    );
    assert!(u.slot.is_attached());

    // DENY: a bundle naming another cluster than storage's catalog is still refused
    let v = unwired("s118-login-cluster-deny", 83, root(&phc()));
    *v.stand.realm_answer.lock().unwrap() = Some(issue_wire::encode_realm_confirmed(
        &REALM,
        cluster(9).as_bytes(),
    ));
    let other = crate::attest::agent_cluster(&identity_of("dev-t1", cluster(8)), Some(0)).unwrap();
    assert_eq!(other, cluster(8));
    assert_eq!(
        realm_confirm::attach(&v.slot, &v.scc, other, PasswordPolicy::FLOOR)
            .unwrap_err()
            .0,
        Refusal::OtherCluster
    );
    assert!(!v.slot.is_attached());
    let (status, _, body) = v.login();
    assert_eq!(status, 503, "{body}");
}

// S4.21: the cluster logout and the cluster login's audit, over this module's stand-in storage
#[path = "logout.rs"]
mod logout;

// S4.10 P2 (c): the pre-auth credential-reset redeem on the same listener and stand
mod redeem;
