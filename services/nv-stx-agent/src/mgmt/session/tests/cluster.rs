//! S1.18 step 6: the cluster session check of `agent.mgmt.cluster`, through the real listener (`respond` on a duplex,
//! [`Authority::Cluster`]), against a stand-in storage role on the SCC: a fake transport that answers `Hello` with a
//! `HelloAck` and each `internal.auz.session_resolve` dispatch with a `cluster_session::wire` body, through the agent's
//! own `SupervisorStorageScc` and `nv_stx_mgmt_api::scc::product_dispatch`. Storage's answers carry its qualified time
//! (XO ruling TT-A1); the agent's monotonic clock is a fake the stand-in storage advances while it answers. Every DENY
//! is paired with the ALLOW on the same fixture.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize};

use nv_stx_auth::cluster_session::{ClusterSessionView, ClusterStanding, ResolvedSession, wire};
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{Assurance, Restriction, SessionState};
use nv_stx_auth::token::{self, IssuedToken, TokenKind};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::{
    self, DispatchAssembler, HandlerRole, HelloAck, Origin, Role, ScBody, SccTransport,
};
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId};
use nv_stx_types::principal::AuthorityScope;
use prost::Message as _;

use super::*;
use crate::mgmt::cluster_session::{
    ClusterVerifier, Monotonic, OP_SESSION_RESOLVE, SupervisorStorageScc,
};

const MINUTE_MS: u64 = 60_000;
/// The session's authentication time, Unix ms.
const T0: u64 = 1_800_000_000_000;
/// Storage's reading: 10 minutes after T0, `[NOW, NOW + 1]`, so with no elapsed time the session is judged at
/// `NOW + 1`.
const NOW: u64 = T0 + 10 * MINUTE_MS;
/// The storage launch's instance token byte.
const LAUNCH: u8 = 0x5a;
/// The session principal's home tenant, as its `0x04` row holds it (KMS 2e (ii-a2)).
const HOME_TENANT: [u8; 16] = [0x61; 16];

fn cluster(b: u8) -> ClusterId {
    ClusterId::from_bytes([b; 16]).unwrap()
}

/// Storage's qualified reading `[NOW, NOW + 1]`.
fn served() -> wire::ServedTime {
    wire::ServedTime {
        lower_ms: NOW,
        upper_ms: NOW + 1,
        quality: wire::QUALITY_QUALIFIED,
    }
}

/// The agent's monotonic clock in the tests: moved only by the stand-in storage while it answers.
#[derive(Default)]
struct Mono(AtomicU64);
impl Monotonic for Mono {
    fn now_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// What the stand-in storage saw: dials, packets the agent sent, and each reassembled dispatch with its role and origin.
#[derive(Default)]
struct Seen {
    dials: AtomicUsize,
    packets: AtomicUsize,
    dispatches: Mutex<Vec<(String, Origin, DispatchRequest)>>,
}

impl Seen {
    fn dials(&self) -> usize {
        self.dials.load(Ordering::Relaxed)
    }
    fn packets(&self) -> usize {
        self.packets.load(Ordering::Relaxed)
    }
}

type Answer = Arc<dyn Fn(&DispatchRequest) -> DispatchResponse + Send + Sync>;

/// One SCC session to the stand-in storage role: role Storage, its launch token `ack_token`, offering
/// `mgmt-handler.v1:authorization`.
struct FakeStorage {
    ack_token: u8,
    answer: Answer,
    seen: Arc<Seen>,
    out: VecDeque<Vec<u8>>,
    parts: DispatchAssembler,
}

impl SccTransport for FakeStorage {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        self.seen.packets.fetch_add(1, Ordering::Relaxed);
        match scc::decode_packet(packet).unwrap() {
            ScBody::Hello(_) => {
                let ack = HelloAck {
                    protocol_major: 1,
                    protocol_minor: 0,
                    role: Role::Storage as i32,
                    pid: 4242,
                    instance_token: vec![self.ack_token; 32],
                    loaded_artifact_digest: vec![1; 32],
                    release_version: "1.0.0-test".to_owned(),
                    capabilities: vec![HandlerRole::Authorization.capability()],
                };
                self.out
                    .push_back(scc::encode_packet(ScBody::HelloAck(ack)).unwrap());
            }
            ScBody::ProductDispatch(d) => {
                let done = self
                    .parts
                    .push(&d.request_id, &[], d.part, d.last, &d.fragment)
                    .unwrap();
                if let Some(a) = done {
                    let req = nv_stx_mgmt_api::dispatch::decode_request(&a.encoded).unwrap();
                    let origin = scc::check_origin(d.origin.as_ref()).unwrap();
                    let resp = (self.answer)(&req);
                    self.seen
                        .dispatches
                        .lock()
                        .unwrap()
                        .push((d.role.clone(), origin, req));
                    for b in scc::split_dispatch_result(&a.request_id, &resp.encode_to_vec()) {
                        self.out.push_back(scc::encode_packet(b).unwrap());
                    }
                }
            }
            _ => panic!("the agent sent a message storage does not take"),
        }
        Ok(())
    }

    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.out.pop_front())
    }
}

/// A host for node `last` whose cluster listener asks the stand-in storage (launched with [`LAUNCH`], answering its
/// `HelloAck` with `ack_token`), which takes `elapsed_ms` of the agent's monotonic time to answer each dispatch.
fn cluster_host(
    d: &Path,
    last: u8,
    elapsed_ms: u64,
    ack_token: u8,
    answer: Answer,
) -> (Arc<ClaimHost>, Arc<Seen>) {
    let mono = Arc::new(Mono::default());
    let m2 = Arc::clone(&mono);
    let slow: Answer = Arc::new(move |req: &DispatchRequest| {
        m2.0.fetch_add(elapsed_ms * 1_000_000, Ordering::SeqCst);
        answer(req)
    });
    cluster_host_on(d, last, mono, ack_token, slow)
}

/// [`cluster_host`] timing its lookups on `mono`, with `answer` as it is.
fn cluster_host_on(
    d: &Path,
    last: u8,
    mono: Arc<dyn Monotonic>,
    ack_token: u8,
    answer: Answer,
) -> (Arc<ClaimHost>, Arc<Seen>) {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(last).as_bytes()).unwrap(),
    ));
    let seen = Arc::new(Seen::default());
    let s2 = Arc::clone(&seen);
    let scc = SupervisorStorageScc::launched(
        InstanceToken::from_wire(&[LAUNCH; 32]).unwrap(),
        move || {
            s2.dials.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(FakeStorage {
                ack_token,
                answer: Arc::clone(&answer),
                seen: Arc::clone(&s2),
                out: VecDeque::new(),
                parts: DispatchAssembler::new(nv_stx_mgmt_api::dispatch::MAX_REQUEST_ENCODED_BYTES),
            }) as Box<dyn SccTransport + Send>)
        },
    );
    let verifier = ClusterVerifier::with_monotonic(Arc::new(scc), mono);
    let h = ClaimHost::open(j, node(last), 1_762_400_000_000)
        .unwrap()
        .0
        .with_cluster_verifier(Some(Arc::new(verifier)));
    (Arc::new(h), seen)
}

/// An active cluster-9 session for `tok`, issued at T0 (access 15 min, idle 60 min, absolute 12 h), its principal at
/// state generation 3 when issued; row cluster `row`.
fn record(tok: &IssuedToken, row: u8) -> ClusterSessionView {
    ClusterSessionView {
        session_id: CredentialId::from_bytes([0x51; 16]).unwrap(),
        principal_id: PrincipalId::from_bytes([0xa1; 16]).unwrap(),
        authority: AuthorityScope::Cluster(cluster(row)),
        audience: Audience::ClusterMgmt(cluster(row)),
        assurance: Assurance::new(1, 0).unwrap(),
        auth_time_ms: T0,
        principal_state_generation: PrincipalStateGeneration::new(3).unwrap(),
        access_hash: tok.hash(),
        access_expires_at_ms: T0 + 15 * MINUTE_MS,
        idle_expires_at_ms: T0 + 60 * MINUTE_MS,
        absolute_expires_at_ms: T0 + 12 * 60 * MINUTE_MS,
        state: SessionState::Active,
        restriction: Restriction::None,
    }
}

fn ok(body: Vec<u8>) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body,
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// Storage (serving cluster 9) answering `FOUND` with `rec` and its principal's standing `standing` (0: absent or not
/// Active) for `tok`'s hash, and `NOT_FOUND` for every other hash, both at its reading [`served`].
fn storage_with(tok: &IssuedToken, rec: ClusterSessionView, standing: u64) -> Answer {
    storage_at(tok, rec, standing, Some(served()))
}

/// [`storage_with`] at the reading `time` (`None`: an older storage, whose answers carry no time).
fn storage_at(
    tok: &IssuedToken,
    rec: ClusterSessionView,
    standing: u64,
    time: Option<wire::ServedTime>,
) -> Answer {
    let hash = tok.hash();
    let found = ResolvedSession {
        record: rec,
        standing: PrincipalStateGeneration::new(standing).map(|state_generation| ClusterStanding {
            state_generation,
            kind: nv_stx_types::principal::PrincipalKind::LocalUser,
            home: nv_stx_types::principal::PrincipalHome::Tenant(
                nv_stx_types::id::TenantId::from_bytes(HOME_TENANT).unwrap(),
            ),
        }),
    };
    // the wire form at a reading, with the time stripped for an older storage
    let at = move |body: Vec<u8>| match time {
        Some(_) => body,
        None => {
            let mut r = wire::SessionResolveResult::decode(body.as_slice()).unwrap();
            r.time = None;
            r.encode_to_vec()
        }
    };
    let t = time.unwrap_or_else(served);
    let found_body = at(wire::encode_found(&found, cluster(9), &t));
    let miss_body = at(wire::encode_not_found(&t));
    Arc::new(move |req: &DispatchRequest| {
        if req.body.as_slice() == hash.as_bytes() {
            ok(found_body.clone())
        } else {
            ok(miss_body.clone())
        }
    })
}

fn access() -> IssuedToken {
    token::issue(TokenKind::Access).unwrap()
}

fn patch_as(h: &Arc<ClaimHost>, bearer: Option<&str>) -> (u16, String, String) {
    ask_on(
        h,
        Authority::Cluster,
        &security_profile_patch(SECURITY_PROFILE, bearer),
    )
}

/// ALLOW: a valid `ClusterMgmt(this cluster)` access token passes the check and reaches the security-profile route,
/// whose answer is its planned 501 (the agent's dispatch to CP-023 is a later piece), after exactly one resolve: role
/// `authorization`, the host's origin, the 32-byte hash of the presented token as the body (never its text) and the
/// no-wall-clock deadline sentinel (storage clamps it). PRESERVE: with the same token a node-only route is misdirected
/// (421) and a path no row names is the concealed 404, each after its own resolve.
#[test]
fn a_valid_cluster_token_reaches_the_security_profile_route() {
    let d = tmp("cluster-allow");
    let tok = access();
    let (h, seen) = cluster_host(&d.0, 40, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_eq!(
        (status, detail(&body).as_str()),
        (501, "ERR_FEATURE_PLANNED"),
        "{body}"
    );
    {
        let d = seen.dispatches.lock().unwrap();
        assert_eq!(d.len(), 1);
        let (role, origin, req) = &d[0];
        assert_eq!(role, HandlerRole::Authorization.wire());
        assert_eq!(*origin, Origin::Host);
        assert_eq!(req.operation, OP_SESSION_RESOLVE);
        assert_eq!(req.body.as_slice(), tok.hash().as_bytes());
        assert_eq!(req.body.len(), 32);
        assert_eq!(
            req.deadline_unix_ms,
            nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK
        );
        assert!(req.principal.is_none() && req.authority.is_none());
    }
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &with_auth("GET", ME_PATH, Some(&bearer)),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{body}"
    );
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &with_auth("GET", "/v1/no-such-route", Some(&bearer)),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (404, "not_found"),
        "{body}"
    );
    assert_eq!(seen.dispatches.lock().unwrap().len(), 3);
}

/// DENY: no token, a SigV4 `Authorization`, a refresh token and a claim secret (another token domain) are each the
/// 401 `AUZ_TOKEN_INVALID` before any SCC session is opened. ALLOW on the same fixture: the valid token.
#[test]
fn no_token_or_another_kind_of_token_is_refused_before_any_lookup() {
    let d = tmp("cluster-notoken");
    let tok = access();
    let (h, seen) = cluster_host(&d.0, 41, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let refresh = token::issue(TokenKind::Refresh).unwrap();
    let claim_secret = token::issue_claim_secret().unwrap();
    for auth in [
        None,
        Some("AWS4-HMAC-SHA256 Credential=NX/20261114/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00".to_owned()),
        Some(format!("Bearer {}", refresh.text())),
        Some(format!("Bearer {}", claim_secret.text())),
        Some("Bearer".to_owned()),
    ] {
        let (status, head, body) = patch_as(&h, auth.as_deref());
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{auth:?}: {body}"
        );
        assert!(head.contains("www-authenticate: Bearer"), "{head}");
    }
    assert_eq!(
        (seen.dials(), seen.packets()),
        (0, 0),
        "no SCC session for a token that does not parse"
    );
    let (status, _, body) = patch_as(&h, Some(&format!("Bearer {}", tok.text())));
    assert_eq!(status, 501, "{body}");
}

/// DENY: a node session's access token (audience `NodeMgmt(this node)`, a real login on this host) is unknown to the
/// cluster index, so it is the 401 `AUZ_TOKEN_INVALID` after one lookup; a token whose session row names another
/// cluster than the one storage serves (`ClusterMgmt(8)` on cluster 9) is the same 401. ALLOW: the valid token.
#[test]
fn a_node_token_or_another_clusters_session_is_refused() {
    let d = tmp("cluster-audience");
    let tok = access();
    let other = access();
    let both: Answer = {
        let mine = storage_with(&tok, record(&tok, 9), 3);
        let theirs = storage_with(&other, record(&other, 8), 3);
        let h2 = other.hash();
        Arc::new(move |req: &DispatchRequest| {
            if req.body.as_slice() == h2.as_bytes() {
                theirs(req)
            } else {
                mine(req)
            }
        })
    };
    let (h, seen) = cluster_host(&d.0, 42, 0, LAUNCH, both);
    claim(&h, "admin");
    let node_token = login(&h, "admin");
    for bearer in [node_token.as_str(), other.text()] {
        let (status, _, body) = patch_as(&h, Some(&format!("Bearer {bearer}")));
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{body}"
        );
    }
    assert_eq!(seen.dispatches.lock().unwrap().len(), 2);
    let (status, _, body) = patch_as(&h, Some(&format!("Bearer {}", tok.text())));
    assert_eq!(status, 501, "{body}");
}

/// TT-A1. DENY: a stale session (access expired a minute before storage's reading) and one expiring exactly at the
/// reading's upper bound are 401 `AUZ_TOKEN_EXPIRED`. ALLOW: the same session one millisecond past the upper bound
/// passes, judged at the given `upper_ms` (no elapsed time).
#[test]
fn an_expired_cluster_token_is_refused() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    for (n, expires) in [NOW - MINUTE_MS, NOW + 1].into_iter().enumerate() {
        let d = tmp("cluster-expired");
        let mut expired = record(&tok, 9);
        expired.access_expires_at_ms = expires;
        let (h, seen) = cluster_host(&d.0, 43, 0, LAUNCH, storage_with(&tok, expired, 3));
        let (status, _, body) = patch_as(&h, Some(&bearer));
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_EXPIRED"),
            "case {n}: {body}"
        );
        assert_eq!(seen.dials(), 1, "case {n}: one lookup");
    }
    let d2 = tmp("cluster-inside");
    let mut inside = record(&tok, 9);
    inside.access_expires_at_ms = NOW + 2;
    let (h2, _) = cluster_host(&d2.0, 44, 0, LAUNCH, storage_with(&tok, inside, 3));
    let (status, _, body) = patch_as(&h2, Some(&bearer));
    assert_eq!(status, 501, "{body}");
}

/// TT-A1 (nv-stx7's condition: elapsed from the send). The stand-in storage takes 2 s of the agent's monotonic time to
/// answer, so the session is judged at `upper_ms + 2,000`. DENY: a session expiring between `upper_ms` and
/// `upper_ms + elapsed` (at `upper_ms + 1,000`, and at exactly `upper_ms + 2,000`) is 401 `AUZ_TOKEN_EXPIRED`, though
/// storage's own reading alone would pass it. ALLOW: one millisecond past `upper_ms + elapsed` passes.
#[test]
fn the_elapsed_time_since_the_send_is_added_to_storages_reading() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    let upper = served().upper_ms;
    for (n, expires) in [upper + 1_000, upper + 2_000].into_iter().enumerate() {
        let d = tmp("cluster-elapsed");
        let mut rec = record(&tok, 9);
        rec.access_expires_at_ms = expires;
        let (h, _) = cluster_host(&d.0, 45, 2_000, LAUNCH, storage_with(&tok, rec, 3));
        let (status, _, body) = patch_as(&h, Some(&bearer));
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_EXPIRED"),
            "case {n}: {body}"
        );
    }
    let d = tmp("cluster-elapsed-ok");
    let mut rec = record(&tok, 9);
    rec.access_expires_at_ms = upper + 2_001;
    let (h, _) = cluster_host(&d.0, 45, 2_000, LAUNCH, storage_with(&tok, rec, 3));
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_eq!(status, 501, "{body}");
}

/// TT-A1 (nv-stx's conditions; SEAM-14 OD-AUZ-05). DENY: storage's own 503 `AUZ_TIME_UNTRUSTED` (no TimePolicy row),
/// an answer carrying no time (an older storage: `FOUND` with a valid session, and `NOT_FOUND` alike), a reading of
/// quality `TestClock`, and a reading wider than 2 x 5 s are each 503 `AUZ_TIME_UNTRUSTED` (never a 401, never a
/// wall-clock fallback) after the one lookup, with nothing further asked. ALLOW: a reading exactly 2 x 5 s wide passes.
#[test]
fn an_answer_without_trusted_time_is_503_time_untrusted() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    let untrusted: Answer = Arc::new(|req: &DispatchRequest| {
        nv_stx_mgmt_api::dispatch::problem_response(
            auz::AUZ_TIME_UNTRUSTED,
            &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
        )
        .unwrap()
    });
    let wide = wire::ServedTime {
        lower_ms: NOW - 5_000,
        upper_ms: NOW + 5_001,
        quality: wire::QUALITY_QUALIFIED,
    };
    let test_clock = wire::ServedTime {
        quality: wire::QUALITY_TEST_CLOCK,
        ..served()
    };
    let cases: Vec<(&str, Answer)> = vec![
        ("storage 503", untrusted),
        ("no time, found", storage_at(&tok, record(&tok, 9), 3, None)),
        (
            "no time, not found",
            storage_at(&access(), record(&access(), 9), 3, None),
        ),
        (
            "test clock",
            storage_at(&tok, record(&tok, 9), 3, Some(test_clock)),
        ),
        (
            "over the bound",
            storage_at(&tok, record(&tok, 9), 3, Some(wide)),
        ),
    ];
    for (what, answer) in cases {
        let d = tmp("cluster-untrusted");
        let (h, seen) = cluster_host(&d.0, 46, 0, LAUNCH, answer);
        let (status, head, body) = patch_as(&h, Some(&bearer));
        assert_eq!(
            (status, detail(&body).as_str()),
            (503, "AUZ_TIME_UNTRUSTED"),
            "{what}: {body}"
        );
        assert!(!head.contains("www-authenticate"), "{what}: {head}");
        assert_eq!(seen.dials(), 1, "{what}: the one lookup, nothing further");
        assert_eq!(seen.dispatches.lock().unwrap().len(), 1, "{what}");
    }
    let d = tmp("cluster-at-bound");
    let at_bound = wire::ServedTime {
        lower_ms: NOW - 9_999,
        upper_ms: NOW + 1,
        quality: wire::QUALITY_QUALIFIED,
    };
    let (h, _) = cluster_host(
        &d.0,
        46,
        0,
        LAUNCH,
        storage_at(&tok, record(&tok, 9), 3, Some(at_bound)),
    );
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_eq!(status, 501, "{body}");
}

/// SEAM-18 (WARN is never written at request rate), kept under TT-A1. On one verifier, the stand-in storage switched
/// between answers: three of storage's own 503 `AUZ_TIME_UNTRUSTED` warn once, naming the cause
/// (`storage_untrusted`) and that cluster sessions stay 503 until a trusted reading exists, and log the other two at
/// debug; two answers without time warn again, carrying the two suppressed repeats; two qualified answers log one info
/// and pass (501); a later test-clock reading warns again. Every untrusted request is the 503 `AUZ_TIME_UNTRUSTED`. The
/// oracle is this test's own subscriber.
#[test]
fn untrusted_time_warns_once_per_state_and_names_the_cause() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    // 0: storage's 503; 1: no time; 2: qualified; 3: test clock
    let mode = Arc::new(AtomicUsize::new(0));
    let m2 = Arc::clone(&mode);
    let answers = [
        Arc::new(|req: &DispatchRequest| {
            nv_stx_mgmt_api::dispatch::problem_response(
                auz::AUZ_TIME_UNTRUSTED,
                &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
            )
            .unwrap()
        }) as Answer,
        storage_at(&tok, record(&tok, 9), 3, None),
        storage_with(&tok, record(&tok, 9), 3),
        storage_at(
            &tok,
            record(&tok, 9),
            3,
            Some(wire::ServedTime {
                quality: wire::QUALITY_TEST_CLOCK,
                ..served()
            }),
        ),
    ];
    let switched: Answer =
        Arc::new(move |req: &DispatchRequest| answers[m2.load(Ordering::SeqCst)](req));
    let d = tmp("cluster-clock-log");
    let (h, _) = cluster_host(&d.0, 48, 0, LAUNCH, switched);
    let log = Arc::new(Mutex::new(String::new()));
    let ask = |want: u16, n: usize| {
        for _ in 0..n {
            let (status, _, body) =
                tracing::subscriber::with_default(Capture(Arc::clone(&log)), || {
                    patch_as(&h, Some(&bearer))
                });
            assert_eq!(status, want, "{body}");
            if want == 503 {
                assert_eq!(detail(&body), "AUZ_TIME_UNTRUSTED", "{body}");
            }
        }
    };
    ask(503, 3);
    mode.store(1, Ordering::SeqCst);
    ask(503, 2);
    mode.store(2, Ordering::SeqCst);
    ask(501, 2);
    mode.store(3, Ordering::SeqCst);
    ask(503, 1);

    let text = log.lock().unwrap().clone();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("clock_state="))
        .collect();
    let at = |level: &str, state: &str| -> Vec<&str> {
        lines
            .iter()
            .copied()
            .filter(|l| {
                l.starts_with(level) && l.split(' ').any(|w| w == format!("clock_state={state}"))
            })
            .collect()
    };
    let first = at("WARN", "storage_untrusted");
    assert_eq!(first.len(), 1, "{text}");
    assert!(
        first[0].contains("storage has no qualified time")
            && first[0].contains("AUZ_TIME_UNTRUSTED")
            && first[0].contains("cluster sessions stay 503 until a trusted reading exists")
            && first[0].contains("suppressed=0"),
        "{}",
        first[0]
    );
    assert_eq!(at("DEBUG", "storage_untrusted").len(), 2, "{text}");
    let changed = at("WARN", "absent");
    assert_eq!(changed.len(), 1, "{text}");
    assert!(changed[0].contains("suppressed=2"), "{}", changed[0]);
    assert_eq!(at("DEBUG", "absent").len(), 1, "{text}");
    assert_eq!(at("INFO", "trusted").len(), 1, "{text}");
    assert_eq!(at("WARN", "not_qualified").len(), 1, "{text}");
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("WARN")).count(),
        3,
        "{text}"
    );
}

/// DENY: storage's own 503 (`AUZ_DEPENDENCY_UNAVAILABLE`), a `HelloAck` carrying another launch's token (no dispatch
/// sent), and a 200 whose body does not decode are each 503 `AUZ_DEPENDENCY_UNAVAILABLE`, never a 401. ALLOW: the
/// valid token against a storage that answers.
#[test]
fn storage_unavailable_is_a_503_never_a_401() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    let refused: Answer = Arc::new(|req: &DispatchRequest| {
        nv_stx_mgmt_api::dispatch::problem_response(
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
            &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
        )
        .unwrap()
    });
    let garbage: Answer = Arc::new(|_: &DispatchRequest| ok(vec![0x08, 0x01, 0x12, 0x01, 0xff]));
    for (n, (ack, answer, dispatched)) in [
        (LAUNCH, refused, 1),
        (LAUNCH ^ 1, storage_with(&tok, record(&tok, 9), 3), 0),
        (LAUNCH, garbage, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let d = tmp("cluster-storage");
        let (h, seen) = cluster_host(&d.0, 47, 0, ack, answer);
        let (status, head, body) = patch_as(&h, Some(&bearer));
        assert_eq!(
            (status, detail(&body).as_str()),
            (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
            "case {n}: {body}"
        );
        assert!(!head.contains("www-authenticate"), "{head}");
        assert_eq!(
            seen.dispatches.lock().unwrap().len(),
            dispatched,
            "case {n}"
        );
    }
    let d = tmp("cluster-storage-ok");
    let (h, _) = cluster_host(&d.0, 48, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_eq!(status, 501, "{body}");
}

/// DENY (SEAM-14 INV-AUZ-41; nv-stx7's and nv-stx5's rulings): a session whose principal is suspended (storage reports
/// no Active standing) and one whose principal generation moved since issue (suspend then reactivate: 4, issued at 3)
/// are answered byte for byte like an unknown token: status, head and body apart from the request ID. ALLOW: the
/// unchanged Active principal at generation 3 passes.
#[test]
fn a_suspended_principal_and_a_moved_generation_answer_like_an_unknown_token() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    let unknown = access();
    let mut answers = Vec::new();
    for (n, standing) in [0u64, 4].into_iter().enumerate() {
        let d = tmp("cluster-conceal");
        let (h, _) = cluster_host(
            &d.0,
            49,
            0,
            LAUNCH,
            storage_with(&tok, record(&tok, 9), standing),
        );
        let (status, head, body) = patch_as(&h, Some(&bearer));
        let (u_status, u_head, u_body) = patch_as(&h, Some(&format!("Bearer {}", unknown.text())));
        assert_eq!(u_status, 401, "{u_body}");
        assert_eq!(
            (status, head.as_str(), without_request_id(&body)),
            (u_status, u_head.as_str(), without_request_id(&u_body)),
            "case {n}"
        );
        answers.push((status, head, without_request_id(&body)));
    }
    assert_eq!(answers[0], answers[1]);
    let d = tmp("cluster-conceal-ok");
    let (h, _) = cluster_host(&d.0, 50, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_eq!(status, 501, "{body}");
}

/// Every event's level, target, message and fields as text (all levels).
struct Capture(Arc<Mutex<String>>);

struct Fields<'a>(&'a mut String);
impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={value}", field.name());
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut line = format!("SPAN {}", span.metadata().name());
        span.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push_str(&line);
        self.0.lock().unwrap().push('\n');
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let mut line = String::from("RECORD");
        values.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push_str(&line);
        self.0.lock().unwrap().push('\n');
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let m = event.metadata();
        let mut line = format!("{} {}", m.level(), m.target());
        event.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push_str(&line);
        self.0.lock().unwrap().push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// DENY (SEAM-14 INV-AUZ-42; nv-stx3's review): across an allow, an unknown token, a suspended principal, storage's
/// 503, a malformed answer and an untrusted clock, every log line of the request (all levels, the blocking pool's
/// included) holds neither the token text nor its hash in hex, lower or upper case. The oracle is a subscriber of this
/// test's own, and it must have captured the refusals' warnings, so an empty capture cannot pass.
#[test]
fn the_token_and_its_hash_never_reach_a_log() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    let hex: String = tok
        .hash()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let refused: Answer = Arc::new(|req: &DispatchRequest| {
        nv_stx_mgmt_api::dispatch::problem_response(
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
            &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
        )
        .unwrap()
    });
    let garbage: Answer = Arc::new(|_: &DispatchRequest| ok(vec![0xff, 0xff]));
    let log = Arc::new(Mutex::new(String::new()));
    let cases: Vec<(Answer, u16)> = vec![
        (storage_with(&tok, record(&tok, 9), 3), 501),
        (storage_with(&access(), record(&access(), 9), 3), 401),
        (storage_with(&tok, record(&tok, 9), 0), 401),
        (refused, 503),
        (garbage, 503),
        // TT-A1: an older storage's answer, without time
        (storage_at(&tok, record(&tok, 9), 3, None), 503),
    ];
    for (n, (answer, want)) in cases.into_iter().enumerate() {
        let d = tmp("cluster-logs");
        let (h, _) = cluster_host(&d.0, 51, 0, LAUNCH, answer);
        let (status, _, body) =
            tracing::subscriber::with_default(Capture(Arc::clone(&log)), || {
                patch_as(&h, Some(&bearer))
            });
        assert_eq!(status, want, "case {n}: {body}");
    }
    let text = log.lock().unwrap().clone();
    assert!(
        text.contains("storage refused the resolve")
            && text.contains("malformed")
            && text.contains("clock_state=absent"),
        "the capture saw the refusals: {text}"
    );
    assert!(!text.contains(tok.text()), "token text in a log line");
    assert!(!text.contains(&hex), "hash hex in a log line");
    assert!(
        !text.contains(&hex.to_uppercase()),
        "hash hex (upper) in a log line"
    );
    // the token's random part alone, without its prefix
    assert!(!text.contains(&tok.text()[6..]), "token body in a log line");
}
