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
use nv_stx_extension_api::provider_channel::host::{
    FamilyRef, HostSession, ProviderExpectation, Timeouts,
};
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

// S1.18 issuer (P4): the cluster realm's login, end to end on this module's stand-in storage
mod login;
// S4.2 (XO ruling A, 17 November 2026): the CP-019 broker rows on agent.mgmt.cluster
mod broker;
// S1.19 B5-09: metadata quorum loss at the cluster session resolve (SEAM-20 OD-ERR-18 interim (b); SEAM-14 §6)
mod quorum;
// S4.3 slices (a)+(b): the key rewrap step through the real listener, CP-023 and the stand-in storage
mod keys_rewrap;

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
    /// Each reassembled dispatch's bytes as storage received them (KMS 2e (ii-a2): the relay is byte for byte).
    encoded: Mutex<Vec<Vec<u8>>>,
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
                    capabilities: vec![
                        HandlerRole::Authorization.capability(),
                        HandlerRole::Metadata.capability(),
                    ],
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
                    self.seen.encoded.lock().unwrap().push(a.encoded.clone());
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

/// The check passed and the request reached the security-profile route, on a host with no product handler session
/// attached: 503 `EXT_PROVIDER_UNAVAILABLE` (KMS 2e (ii-a2); the route's 501 is gone). Never one of the check's own
/// 503s (`AUZ_TIME_UNTRUSTED`, `AUZ_DEPENDENCY_UNAVAILABLE`), which the detail code tells apart.
fn assert_reached_route(status: u16, body: &str) {
    assert_eq!(
        (status, detail(body).as_str()),
        (503, "EXT_PROVIDER_UNAVAILABLE"),
        "{body}"
    );
}

/// KMS 2e (ii-a2): the admitted release digest of the test's CP-023.
const CP023_DIGEST: [u8; 32] = [0xD7; 32];
/// The client's `Idempotency-Key` (`session/tests.rs` `security_profile_patch`).
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRV";

/// The test's CP-023 session: the agent's end of a socket pair whose other end runs CP-023's own `serve_one` (its
/// real `serve_session`, `RouteSession` and security-profile handler) on a thread.
struct Cp023(Mutex<HostSession>);

impl crate::mgmt::cluster_dispatch::RouteHandler for Cp023 {
    fn dispatch(
        &self,
        role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(
            &[u8; 32],
            nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
        )
            -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
    ) -> Result<DispatchResponse, crate::mgmt::cluster_dispatch::RouteFailure> {
        let mut s = self.0.lock().unwrap();
        crate::mgmt::cluster_dispatch::dispatch_on(&mut s, &CP023_DIGEST, role, request, relay)
    }
}

/// CP-023 serving one session on a socket pair; the agent's handshaken end.
fn cp023() -> HostSession {
    use std::os::unix::fs::MetadataExt as _;
    let (host_end, mut prov) = std::os::unix::net::UnixStream::pair().unwrap();
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    std::thread::spawn(move || {
        let cfg = nv_stx_cp_023_admin::provider::ProviderConfig {
            release_digest: CP023_DIGEST,
            host_uid: uid,
            frontend: None,
        };
        nv_stx_cp_023_admin::provider::serve_one(&mut prov, &cfg);
    });
    HostSession::handshake(
        host_end,
        &ProviderExpectation {
            admitted_digest: CP023_DIGEST,
            families: vec![FamilyRef {
                id: nv_stx_mgmt_api::dispatch::FAMILY_ID.to_owned(),
                major: nv_stx_mgmt_api::dispatch::FAMILY_MAJOR,
            }],
            peer_uid: None,
        },
        Timeouts::default(),
    )
    .unwrap()
}

/// A SEAM-18 T1 `AuditRef` in namespace `(tenant, ns)`, as CP-019's commit names it.
fn t1_audit_ref(tenant: &[u8], ns: &[u8]) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, OutboxPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::Namespace as i32,
                node_id: Vec::new(),
                tenant_id: tenant.to_vec(),
                namespace_id: ns.to_vec(),
            }),
            stream_kind: StreamKind::T1 as i32,
            partition: vec![0, 0],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Outbox(OutboxPosition {
            partition: 0,
            commit_order: 9,
        })),
    }
    .encode_to_vec()
}

/// Storage's Metadata role for the profile update, as `scc_metadata` answers CP-023's relayed request: a 200 with the
/// new version, its ETag revision and this namespace's T1 audit reference; a second request under the same key
/// fingerprint replays the first answer when its binding digest is the same, and is the 409 `ERR_IDEMPOTENCY_KEY_REUSED`
/// when it differs (the record itself is CP-019's, proved there).
fn profile_storage() -> impl Fn(&DispatchRequest) -> DispatchResponse + Send + Sync {
    // (key fingerprint, binding digest, the stored answer)
    type Stored = (Vec<u8>, Vec<u8>, DispatchResponse);
    let records: Mutex<Vec<Stored>> = Mutex::new(Vec::new());
    move |req: &DispatchRequest| {
        let b = req.idempotency.clone().unwrap();
        let mut records = records.lock().unwrap();
        if let Some((_, digest, answer)) =
            records.iter().find(|(fp, _, _)| *fp == b.key_fingerprint)
        {
            if *digest == b.binding_digest {
                return answer.clone();
            }
            return nv_stx_mgmt_api::dispatch::problem_response(
                nv_stx_errors::err::ERR_IDEMPOTENCY_KEY_REUSED,
                &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
            )
            .unwrap();
        }
        let version = req.if_match.unwrap() + 1;
        let answer = DispatchResponse {
            status: 200,
            body: format!("{{\"profile_version\":\"{version}\"}}").into_bytes(),
            etag_revision: Some(version),
            audit_ref: t1_audit_ref(&req.target_chain[0].id, &req.target_chain[1].id),
        };
        records.push((b.key_fingerprint, b.binding_digest, answer.clone()));
        answer
    }
}

/// A cluster host whose verifier and security-profile route share one stand-in storage SCC (resolve for `tok`'s
/// session with standing `standing`, and [`profile_storage`]), the route dispatching to a real CP-023 session.
fn routed_host(
    d: &Path,
    last: u8,
    tok: &IssuedToken,
    standing: u64,
) -> (Arc<ClaimHost>, Arc<Seen>) {
    routed_host_with(d, last, storage_with(tok, record(tok, 9), standing))
}

/// [`routed_host`] whose storage answers the resolve with `resolve`.
fn routed_host_with(d: &Path, last: u8, resolve: Answer) -> (Arc<ClaimHost>, Arc<Seen>) {
    routed_host_on(d, last, resolve, Arc::new(profile_storage()))
}

/// [`routed_host_with`] whose storage answers every relayed (non-resolve) request with `relayed`.
fn routed_host_on(
    d: &Path,
    last: u8,
    resolve: Answer,
    relayed: Answer,
) -> (Arc<ClaimHost>, Arc<Seen>) {
    let answer: Answer = Arc::new(move |req: &DispatchRequest| {
        if req.operation == OP_SESSION_RESOLVE {
            resolve(req)
        } else {
            relayed(req)
        }
    });
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(last).as_bytes()).unwrap(),
    ));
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
    let verifier = ClusterVerifier::with_monotonic(
        Arc::clone(&scc) as Arc<dyn crate::mgmt::cluster_session::StorageScc>,
        Arc::new(Mono::default()),
    );
    let dispatch = crate::mgmt::cluster_dispatch::ClusterDispatch::new(
        Arc::new(Cp023(Mutex::new(cp023()))),
        scc,
    );
    let h = ClaimHost::open(j, node(last), 1_762_400_000_000)
        .unwrap()
        .0
        .with_cluster_verifier(Some(Arc::new(verifier)))
        .with_cluster_dispatch(Some(Arc::new(dispatch)));
    (Arc::new(h), seen)
}

/// A PATCH of the security profile with `if_match` and the bearer `bearer`.
fn patch_with(h: &Arc<ClaimHost>, bearer: &str, if_match: &str) -> (u16, String, String) {
    let body = r#"{"encryption_default":{"kind":"none"}}"#;
    let req = format!(
        "PATCH {SECURITY_PROFILE} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\nif-match: {if_match}\r\n\
         idempotency-key: {KEY}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    ask_on(h, Authority::Cluster, req.as_bytes())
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
/// after exactly one resolve: role `authorization`, the host's origin, the 32-byte hash of the presented token as the
/// body (never its text) and the no-wall-clock deadline sentinel (storage clamps it). (KMS 2e (ii-a2)) The route is no
/// longer planned: on a host with no product handler session attached it is 503 `EXT_PROVIDER_UNAVAILABLE`, never the
/// old 501 (the served answer is `kms2e_ii_a2_the_tenant_root_patches_through_cp023_and_storage`). PRESERVE: with the
/// same token a node-only route is misdirected (421) and a path no row names is the concealed 404, each after its own
/// resolve.
#[test]
fn a_valid_cluster_token_reaches_the_security_profile_route() {
    let d = tmp("cluster-allow");
    let tok = access();
    let (h, seen) = cluster_host(&d.0, 40, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "EXT_PROVIDER_UNAVAILABLE"),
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

/// q192 G5 PR2. DENY: the node-only pool adopt asked on `agent.mgmt.cluster` with a valid cluster token is misdirected,
/// 421 `MGT_AUTHORITY_MISMATCH`, after the token's one resolve and before any handler (no adopt is ever relayed: the
/// stand-in panics on any message but the resolve). ALLOW on the same fixture: a cluster route still reaches its route.
#[test]
fn q192_the_pool_adopt_is_misdirected_on_the_cluster_listener() {
    let d = tmp("cluster-adopt");
    let tok = access();
    let (h, seen) = cluster_host(&d.0, 48, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let bearer = format!("Bearer {}", tok.text());
    let path = nv_stx_mgmt_api::storage_pools::adopt_path(&node(48).to_text());
    let body = br#"{"mount":"/mnt/kingston1tb","fs_uuid":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"}"#;
    let mut rq = format!(
        "POST {path} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\nidempotency-key: ik-adopt-cluster-0001\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    rq.extend_from_slice(body);
    let (status, _, b) = ask_on(&h, Authority::Cluster, &rq);
    assert_eq!(
        (status, detail(&b).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{b}"
    );
    assert_eq!(
        seen.dispatches.lock().unwrap().len(),
        1,
        "the token's resolve only"
    );
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_reached_route(status, &body);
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
    assert_reached_route(status, &body);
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
    assert_reached_route(status, &body);
}

/// The binding read route's path (S2.7 binding read; ADMIN §5 L167).
fn binding_get_path() -> String {
    let bd = nv_stx_types::id::BindingId::from_bytes([0xBD; 16])
        .unwrap()
        .to_text();
    format!(
        "/v1/namespaces/ns_01h00000000000000000000035/buckets/bk_01h00000000000000000000035/plugin-bindings/{bd}"
    )
}

/// S2.7 binding read. DENY (unauthenticated): on `agent.mgmt.cluster` no token, a malformed bearer, a refresh token
/// and a node session's token are each the 401 `AUZ_TOKEN_INVALID`, the first three before any SCC session is opened;
/// on `agent.mgmt` (node authority) the row is misdirected, 421 `MGT_AUTHORITY_MISMATCH`, before any lookup. ALLOW: the
/// cluster session's token passes the check and reaches the route after one resolve (with no CP-023 session attached,
/// 503 `EXT_PROVIDER_UNAVAILABLE`).
#[test]
fn s27g_the_binding_read_needs_a_cluster_token_and_is_cluster_only() {
    let d = tmp("cluster-bget");
    let tok = access();
    let (h, seen) = cluster_host(&d.0, 48, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let path = binding_get_path();
    let refresh = token::issue(TokenKind::Refresh).unwrap();
    for auth in [
        None,
        Some("Bearer".to_owned()),
        Some(format!("Bearer {}", refresh.text())),
    ] {
        let (status, head, body) = ask_on(
            &h,
            Authority::Cluster,
            &with_auth("GET", &path, auth.as_deref()),
        );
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
    claim(&h, "admin");
    let node_token = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask_on(
        &h,
        Authority::Node,
        &with_auth("GET", &path, Some(&node_token)),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{body}"
    );
    assert_eq!(
        seen.dispatches.lock().unwrap().len(),
        0,
        "421 before any lookup"
    );
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &with_auth("GET", &path, Some(&node_token)),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_TOKEN_INVALID"),
        "{body}"
    );
    // ALLOW: the cluster session's token
    let before = seen.dispatches.lock().unwrap().len();
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &with_auth("GET", &path, Some(&format!("Bearer {}", tok.text()))),
    );
    assert_reached_route(status, &body);
    assert_eq!(
        seen.dispatches.lock().unwrap().len(),
        before + 1,
        "one resolve"
    );
}

/// The interim verify route's `POST` (S4.18 B3a) with `authorization`, no Idempotency-Key and no If-Match.
fn verify_post(authorization: Option<&str>) -> Vec<u8> {
    let policy = nv_stx_types::id::BackupPolicyId::from_bytes([0xB1; 16])
        .unwrap()
        .to_text();
    let body = r#"{"seq":"1","trust_anchor":"AA=="}"#;
    let auth = authorization.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
    format!(
        "POST /v1/namespaces/ns_01h00000000000000000000035/backup-policies/{policy}/verify HTTP/1.1\r\n\
         host: node\r\n{auth}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// S4.18 B3a (the verify route ruled 15 November 2026, condition 6). DENY: on `agent.mgmt` (node authority) the verify
/// row is misdirected, 421 `MGT_AUTHORITY_MISMATCH`, before any lookup or handler; on `agent.mgmt.cluster` a node
/// session's token is the 401 `AUZ_TOKEN_INVALID`. ALLOW: the cluster session's token passes the check and reaches the
/// route without an Idempotency-Key (non-mutating); with no CP-005 session attached that is 503
/// `EXT_PROVIDER_UNAVAILABLE`, and the answer carries `cache-control: no-store`.
#[test]
fn s418_b3a_the_verify_route_is_cluster_only_and_needs_a_cluster_token() {
    let d = tmp("cluster-verify");
    let tok = access();
    let (h, seen) = cluster_host(&d.0, 47, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    claim(&h, "admin");
    let node_token = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask_on(&h, Authority::Node, &verify_post(Some(&node_token)));
    assert_eq!(
        (status, detail(&body).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{body}"
    );
    assert_eq!(
        seen.dispatches.lock().unwrap().len(),
        0,
        "421 before any lookup"
    );
    let (status, _, body) = ask_on(&h, Authority::Cluster, &verify_post(Some(&node_token)));
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_TOKEN_INVALID"),
        "{body}"
    );
    let (status, head, body) = ask_on(
        &h,
        Authority::Cluster,
        &verify_post(Some(&format!("Bearer {}", tok.text()))),
    );
    assert_reached_route(status, &body);
    assert!(head.contains("cache-control: no-store"), "{head}");
    // (SEAM-17 owner nv-stx's ruling (a), 16 November 2026, condition 4) an Idempotency-Key is ignored, never recorded:
    // the same call carrying one reaches the route alike and leaves every file of the node's state byte-identical
    let files = |root: &std::path::Path| {
        let mut out = std::collections::BTreeMap::new();
        let mut dirs = vec![root.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else if let Ok(bytes) = std::fs::read(&p) {
                    out.insert(p, bytes);
                }
            }
        }
        out
    };
    let before = files(d.0.as_path());
    assert!(!before.is_empty());
    let keyed = String::from_utf8(verify_post(Some(&format!("Bearer {}", tok.text()))))
        .unwrap()
        .replacen(
            "content-type:",
            &format!("idempotency-key: {KEY}\r\ncontent-type:"),
            1,
        );
    let (status, head, body) = ask_on(&h, Authority::Cluster, keyed.as_bytes());
    assert_reached_route(status, &body);
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert_eq!(
        files(d.0.as_path()),
        before,
        "the node's state is byte-identical"
    );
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
    assert_reached_route(status, &body);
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
    assert_reached_route(status, &body);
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
    assert_reached_route(status, &body);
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
                tracing::subscriber::with_default(Capture::on(Arc::clone(&log)), || {
                    patch_as(&h, Some(&bearer))
                });
            assert_eq!(status, want, "{body}");
            if want == 503 {
                assert_eq!(detail(&body), "AUZ_TIME_UNTRUSTED", "{body}");
            } else {
                assert_reached_route(status, &body);
            }
        }
    };
    ask(503, 3);
    mode.store(1, Ordering::SeqCst);
    ask(503, 2);
    mode.store(2, Ordering::SeqCst);
    // the check passes and the route answers (KMS 2e (ii-a2): no handler attached here, its 503)
    let passed = |n: usize| {
        for _ in 0..n {
            let (status, _, body) =
                tracing::subscriber::with_default(Capture::on(Arc::clone(&log)), || {
                    patch_as(&h, Some(&bearer))
                });
            assert_reached_route(status, &body);
        }
    };
    passed(2);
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
    assert_reached_route(status, &body);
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
    assert_reached_route(status, &body);
}

/// Every event's level, target, message and fields as text (all levels).
struct Capture(Arc<Mutex<String>>);

impl Capture {
    /// A capture into `log`, with [`interest_everywhere`] in force.
    fn on(log: Arc<Mutex<String>>) -> Self {
        interest_everywhere();
        Self(log)
    }
}

/// Harness: tracing caches each callsite's interest process-wide, computed for the dispatchers live when a thread
/// first reaches it. A parallel test that reaches a callsite with no subscriber can cache it as never, so a scoped
/// [`Capture`] later misses its event (seen once on the builder: the success `info!` absent from the log test's capture
/// in a parallel run, present when the test ran alone; nv-stx-storage `exec::tests::Capture` records the same race).
/// A process-wide default that keeps every callsite's interest on, and discards what no scoped subscriber takes, closes
/// it; the scoped capture still sees exactly its own threads' events (the blocking pool inherits it per request).
fn interest_everywhere() {
    static INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(Discard);
    });
    // a callsite cached before the default existed is recomputed with it
    tracing::callsite::rebuild_interest_cache();
}

/// The process-wide default of [`interest_everywhere`]: interested in everything, keeps nothing.
struct Discard;

impl tracing::Subscriber for Discard {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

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
    // B5-09: storage's 503 for metadata quorum loss, whose new log line names the cause class only
    let quorum: Answer = Arc::new(|req: &DispatchRequest| {
        nv_stx_mgmt_api::dispatch::problem_response(
            nv_stx_errors::md::MD_QUORUM_UNAVAILABLE,
            &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
        )
        .unwrap()
    });
    let log = Arc::new(Mutex::new(String::new()));
    let cases: Vec<(Answer, u16)> = vec![
        // the check passes: the route's own answer with no handler attached (asserted by detail below)
        (storage_with(&tok, record(&tok, 9), 3), 0),
        (storage_with(&access(), record(&access(), 9), 3), 401),
        (storage_with(&tok, record(&tok, 9), 0), 401),
        (refused, 503),
        (quorum, 503),
        (garbage, 503),
        // TT-A1: an older storage's answer, without time
        (storage_at(&tok, record(&tok, 9), 3, None), 503),
    ];
    for (n, (answer, want)) in cases.into_iter().enumerate() {
        let d = tmp("cluster-logs");
        let (h, _) = cluster_host(&d.0, 51, 0, LAUNCH, answer);
        let (status, _, body) =
            tracing::subscriber::with_default(Capture::on(Arc::clone(&log)), || {
                patch_as(&h, Some(&bearer))
            });
        if want == 0 {
            assert_reached_route(status, &body);
        } else {
            assert_eq!(status, want, "case {n}: {body}");
        }
    }
    let text = log.lock().unwrap().clone();
    assert!(
        text.contains("storage refused the resolve")
            && text.contains("malformed")
            && text.contains("clock_state=absent"),
        "the capture saw the refusals: {text}"
    );
    // B5-09 (the SEAM-14 owner's requirement 4): the cause class, never anything token-derived
    assert!(
        text.contains("cause=quorum_unavailable") && text.contains("cause=dependency_unavailable"),
        "the capture saw both cause classes: {text}"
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

/// KMS 2e (ii-a2) pieces 4 and 5, end to end through the real cluster listener: the tenant root's PATCH is verified
/// (one resolve), dispatched to CP-023's own serve_session and handler, whose nested `metadata.dispatch` the agent
/// checks and relays over the one real SCC session to storage's Metadata role. ALLOW: 200 (never 500) with the new
/// revision and its `"r2"` ETag; storage received the inner request under origin `(0x0101, "cp-023", the admitted
/// digest)` carrying the agent's caller: field 4 the session's principal (kind and home from its `0x04` row, the session
/// as the credential at generation 1), field 9 with `actor_key_digest` = SHA-256(principal ID ‖ key) (the L421 form,
/// computed outside Rust), field 14 the session's generation; and the 200 carried this namespace's T1 audit reference
/// (CP-023 and the agent both refuse a 2xx without one). One SCC dial served both the resolve and the write (M1).
#[test]
fn kms2e_ii_a2_the_tenant_root_patches_through_cp023_and_storage() {
    let d = tmp("cluster-e2e");
    let tok = access();
    let (h, seen) = routed_host(&d.0, 50, &tok, 3);
    let bearer = format!("Bearer {}", tok.text());
    let (status, head, body) = patch_with(&h, &bearer, "\"r1\"");
    assert_eq!(status, 200, "{body}");
    assert!(head.to_ascii_lowercase().contains("etag: \"r2\""), "{head}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["revision"], "2");
    assert_eq!(v["encryption_default"]["kind"], "none");
    let d = seen.dispatches.lock().unwrap();
    assert_eq!(d.len(), 2, "one resolve, one relayed write");
    // one SCC session refuses a request ID it saw: the check takes its own, derived ID
    assert_eq!(
        d[0].2.request_id,
        crate::mgmt::cluster_session::resolve_id(
            &nv_stx_types::id::RequestId::from_bytes(
                <[u8; 16]>::try_from(d[1].2.request_id.as_slice()).unwrap()
            )
            .unwrap()
        )
        .to_vec()
    );
    let (role, origin, req) = &d[1];
    assert_eq!(role, HandlerRole::Metadata.wire());
    assert_eq!(
        *origin,
        Origin::Provider {
            code: 0x0101,
            provider: "cp-023".to_owned(),
            release_digest: CP023_DIGEST,
        }
    );
    assert_eq!(req.operation, "metadata.namespace_security_profile.update");
    assert!(req.authority.is_none(), "the provider adds no authority");
    let p = req.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.principal, record(&tok, 9).principal_id);
    assert_eq!(p.kind, nv_stx_types::principal::PrincipalKind::LocalUser);
    assert_eq!(
        p.home,
        nv_stx_types::principal::PrincipalHome::Tenant(
            nv_stx_types::id::TenantId::from_bytes(HOME_TENANT).unwrap()
        )
    );
    assert_eq!(p.credential.id, record(&tok, 9).session_id);
    assert_eq!(p.credential.generation.get(), 1);
    assert_eq!(req.principal_state_generation, 3);
    assert_eq!(req.target_chain[0].id, HOME_TENANT.to_vec());
    let b = req.idempotency.as_ref().unwrap();
    // SHA-256([0xa1; 16] || "ik_0123456789ABCDEFGHJKMNPQRV"), Python hashlib
    let want = "be98bbfdc5edeefcc1e38bb4990c89b08a32dbd945c3dcb9ba215577e3fb74c8";
    let got: String = b
        .actor_key_digest
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    assert_eq!(got, want);
    // the relay is byte for byte: what storage got re-encodes to itself and carries the outer dispatch's caller bytes
    let raw = seen.encoded.lock().unwrap()[1].clone();
    assert_eq!(req.encode_to_vec(), raw);
    assert_eq!(seen.dials(), 1, "one shared SCC session (M1)");
}

/// The agent passes storage's idempotent answers through unchanged. ALLOW: the same PATCH again under the same key is
/// the stored answer, byte for byte (status, ETag, body). DENY: the same key with another binding (here another
/// If-Match) is the 409 `ERR_IDEMPOTENCY_KEY_REUSED`, never a second write. (The record itself is CP-019's, proved
/// in its own tests.)
#[test]
fn kms2e_ii_a2_a_replay_is_the_stored_answer_and_another_binding_is_409() {
    let d = tmp("cluster-replay");
    let tok = access();
    let (h, _) = routed_host(&d.0, 51, &tok, 3);
    let bearer = format!("Bearer {}", tok.text());
    let first = patch_with(&h, &bearer, "\"r1\"");
    assert_eq!(first.0, 200, "{}", first.2);
    let again = patch_with(&h, &bearer, "\"r1\"");
    assert_eq!((again.0, &again.2), (first.0, &first.2));
    assert!(again.1.to_ascii_lowercase().contains("etag: \"r2\""));
    let (status, _, body) = patch_with(&h, &bearer, "\"r2\"");
    assert_eq!(
        (status, detail(&body).as_str()),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED"),
        "{body}"
    );
}

/// DENY: a verified session whose principal is no tenant's (its `0x04` row homed in the system) has no tenant to act
/// in: 403 `AUZ_DENIED` with nothing dispatched to CP-023 or relayed to storage (only the resolve). Never inferred
/// from the target.
#[test]
fn kms2e_ii_a2_a_system_principal_is_denied_before_any_dispatch() {
    let d = tmp("cluster-system");
    let tok = access();
    // the session's 0x04 row homed in the system
    let rec = record(&tok, 9);
    let resolve: Answer = Arc::new(move |_req: &DispatchRequest| {
        let found = ResolvedSession {
            record: rec.clone(),
            standing: Some(ClusterStanding {
                state_generation: PrincipalStateGeneration::new(3).unwrap(),
                kind: nv_stx_types::principal::PrincipalKind::ServiceAccount,
                home: nv_stx_types::principal::PrincipalHome::System,
            }),
        };
        ok(wire::encode_found(&found, cluster(9), &served()))
    });
    let (h, seen) = routed_host_with(&d.0, 52, resolve);
    let (status, _, body) = patch_with(&h, &format!("Bearer {}", tok.text()), "\"r1\"");
    assert_eq!(
        (status, detail(&body).as_str()),
        (403, "AUZ_DENIED"),
        "{body}"
    );
    let d = seen.dispatches.lock().unwrap();
    assert_eq!(d.len(), 1, "only the resolve");
    assert_eq!(d[0].2.operation, OP_SESSION_RESOLVE);
}

/// #2250 review M1 through the real listener: N = 6 concurrent valid PATCHes (more than storage's two agent
/// connections) each get an answer that is a 200, a replay of it or a bounded 503, never a hang or a 500; the profile
/// write reached storage, and the agent opened one SCC session for all of them.
#[test]
fn kms2e_ii_a2_concurrent_requests_share_one_scc_session() {
    let d = tmp("cluster-m1");
    let tok = access();
    let (h, seen) = routed_host(&d.0, 53, &tok, 3);
    let bearer = format!("Bearer {}", tok.text());
    let answers: Vec<(u16, String, String)> = std::thread::scope(|s| {
        let joins: Vec<_> = (0..6)
            .map(|_| s.spawn(|| patch_with(&h, &bearer, "\"r1\"")))
            .collect();
        joins.into_iter().map(|j| j.join().unwrap()).collect()
    });
    for (status, _, body) in &answers {
        assert!(
            *status == 200 || (*status == 503 && body.contains("unavailable")),
            "{status} {body}"
        );
    }
    assert!(answers.iter().any(|a| a.0 == 200));
    assert!(
        seen.dispatches
            .lock()
            .unwrap()
            .iter()
            .any(|(_, _, r)| r.operation == "metadata.namespace_security_profile.update"),
        "the profile write got through"
    );
    assert_eq!(seen.dials(), 1);
}

/// #2250 review M1 at the queue: twelve dispatches at once against a storage that takes 300 ms each. At most
/// `MAX_SCC_QUEUE` are admitted, the rest are `Busy` (503) with nothing sent, every one answers, and one session served
/// them all.
#[test]
fn kms2e_ii_a2_the_scc_queue_is_bounded() {
    use crate::mgmt::cluster_session::{MAX_SCC_QUEUE, SccFailure, StorageScc as _};
    let seen = Arc::new(Seen::default());
    let s2 = Arc::clone(&seen);
    let slow: Answer = Arc::new(|_req: &DispatchRequest| {
        std::thread::sleep(std::time::Duration::from_millis(300));
        ok(Vec::new())
    });
    let scc = SupervisorStorageScc::launched(
        InstanceToken::from_wire(&[LAUNCH; 32]).unwrap(),
        move || {
            s2.dials.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(FakeStorage {
                ack_token: LAUNCH,
                answer: Arc::clone(&slow),
                seen: Arc::clone(&s2),
                out: VecDeque::new(),
                parts: DispatchAssembler::new(nv_stx_mgmt_api::dispatch::MAX_REQUEST_ENCODED_BYTES),
            }) as Box<dyn SccTransport + Send>)
        },
    );
    let barrier = std::sync::Barrier::new(12);
    let results: Vec<_> = std::thread::scope(|s| {
        let joins: Vec<_> = (0..12u8)
            .map(|i| {
                let (scc, barrier) = (&scc, &barrier);
                s.spawn(move || {
                    let rq = DispatchRequest {
                        request_id: vec![i + 1; 16],
                        operation: OP_SESSION_RESOLVE.to_owned(),
                        body: vec![0; 32],
                        deadline_unix_ms: nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK,
                        ..DispatchRequest::default()
                    };
                    barrier.wait();
                    scc.dispatch(HandlerRole::Authorization, &rq)
                })
            })
            .collect();
        joins.into_iter().map(|j| j.join().unwrap()).collect()
    });
    let busy = results
        .iter()
        .filter(|r| matches!(r, Err(SccFailure::Busy)))
        .count();
    let done = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(busy + done, 12, "{results:?}");
    assert!((1..=MAX_SCC_QUEUE).contains(&done), "{done}");
    assert!(busy >= 12 - MAX_SCC_QUEUE, "{busy}");
    assert_eq!(seen.dials(), 1);
    assert_eq!(
        seen.dispatches.lock().unwrap().len(),
        done,
        "a Busy one sent nothing"
    );
}

/// `POST /v1/tenants` (S3.6 slice 1a) with `bearer` and the body `{"name":"acme"}`.
fn tenant_post(bearer: Option<&str>) -> Vec<u8> {
    let body = r#"{"name":"acme"}"#;
    let auth = bearer.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
    format!(
        "POST /v1/tenants HTTP/1.1\r\nhost: node\r\n{auth}idempotency-key: {KEY}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A resolve answering `tok`'s session with its principal homed at `home`, standing at generation 3.
fn resolve_homed(tok: &IssuedToken, home: nv_stx_types::principal::PrincipalHome) -> Answer {
    let rec = record(tok, 9);
    Arc::new(move |_req: &DispatchRequest| {
        let found = ResolvedSession {
            record: rec.clone(),
            standing: Some(ClusterStanding {
                state_generation: PrincipalStateGeneration::new(3).unwrap(),
                kind: nv_stx_types::principal::PrincipalKind::LocalUser,
                home,
            }),
        };
        ok(wire::encode_found(&found, cluster(9), &served()))
    })
}

/// Storage's Metadata role for the tenant create, as `scc_metadata::tenant_create` answers: 201, the new TenantRecord
/// (tenant `0x61..`, root `0x62..`, the name sent), revision 1 and the System stream's T2 audit reference.
fn tenant_storage() -> Answer {
    Arc::new(|req: &DispatchRequest| {
        use nv_stx_telemetry::audit::proto::{
            AuditRef, AuditStreamRef, HeadPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
            audit_ref::Position,
        };
        let sent =
            nv_stx_metadata::records::tenant_record::TenantRecord::decode(req.body.as_slice())
                .unwrap();
        let body = nv_stx_metadata::records::tenant_record::TenantRecord {
            tenant_id: vec![0x61; 16],
            root_principal: vec![0x62; 16],
            state: 1,
            state_generation: 1,
            name: sent.name,
        };
        DispatchResponse {
            status: 201,
            body: body.encode_to_vec(),
            etag_revision: Some(1),
            audit_ref: AuditRef {
                stream: Some(AuditStreamRef {
                    scope: Some(TelemetryScope {
                        kind: Tel::System as i32,
                        ..TelemetryScope::default()
                    }),
                    stream_kind: StreamKind::T2 as i32,
                    partition: vec![0, 0],
                }),
                event_id: vec![0xae; 16],
                position: Some(Position::Head(HeadPosition { seq: 1 })),
            }
            .encode_to_vec(),
        }
    })
}

/// S3.6 slice 1a: `POST /v1/tenants` through the real listener and a real CP-023 session. DENY (unauthenticated): no
/// token, a malformed bearer and a refresh token are each the 401 `AUZ_TOKEN_INVALID` before any SCC session is opened.
/// DENY: a valid cluster session of a tenant-home principal (a tenant's root) is 403 `AUZ_DENIED` with only the resolve
/// dispatched. ALLOW: a system principal's session reaches CP-023, which relays `metadata.tenant.create` carrying the
/// name only, and storage's 201 becomes `{tenant_id, name, root_principal_id}`.
#[test]
fn s36_the_tenant_create_needs_a_cluster_token_and_a_system_principal() {
    use nv_stx_types::principal::PrincipalHome;
    let tok = access();
    // DENY: unauthenticated
    let d = tmp("cluster-tenant-unauth");
    let (h, seen) = routed_host_on(
        &d.0,
        53,
        resolve_homed(&tok, PrincipalHome::System),
        tenant_storage(),
    );
    let refresh = token::issue(TokenKind::Refresh).unwrap();
    for auth in [
        None,
        Some("Bearer".to_owned()),
        Some(format!("Bearer {}", refresh.text())),
    ] {
        let (status, head, body) = ask_on(&h, Authority::Cluster, &tenant_post(auth.as_deref()));
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{auth:?}: {body}"
        );
        assert!(head.contains("www-authenticate: Bearer"), "{head}");
    }
    assert_eq!((seen.dials(), seen.packets()), (0, 0));
    // DENY: a tenant-home principal
    let d = tmp("cluster-tenant-home");
    let home = nv_stx_types::id::TenantId::from_bytes(HOME_TENANT).unwrap();
    let (h, seen) = routed_host_on(
        &d.0,
        54,
        resolve_homed(&tok, PrincipalHome::Tenant(home)),
        tenant_storage(),
    );
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = ask_on(&h, Authority::Cluster, &tenant_post(Some(&bearer)));
    assert_eq!(
        (status, detail(&body).as_str()),
        (403, "AUZ_DENIED"),
        "{body}"
    );
    {
        let d = seen.dispatches.lock().unwrap();
        assert_eq!(d.len(), 1, "only the resolve");
        assert_eq!(d[0].2.operation, OP_SESSION_RESOLVE);
    }
    // ALLOW: a system principal
    let d = tmp("cluster-tenant-system");
    let (h, seen) = routed_host_on(
        &d.0,
        55,
        resolve_homed(&tok, PrincipalHome::System),
        tenant_storage(),
    );
    let (status, _, body) = ask_on(&h, Authority::Cluster, &tenant_post(Some(&bearer)));
    assert_eq!(status, 201, "{body}");
    let v = json(&body);
    assert_eq!(
        v["tenant_id"],
        nv_stx_types::id::TenantId::from_bytes([0x61; 16])
            .unwrap()
            .to_string()
    );
    assert_eq!(v["name"], "acme");
    assert_eq!(
        v["root_principal_id"],
        nv_stx_types::id::PrincipalId::from_bytes([0x62; 16])
            .unwrap()
            .to_string()
    );
    let d = seen.dispatches.lock().unwrap();
    let inner = d
        .iter()
        .find(|(_, _, r)| r.operation == "metadata.tenant.create")
        .expect("the inner create reached storage");
    let sent =
        nv_stx_metadata::records::tenant_record::TenantRecord::decode(inner.2.body.as_slice())
            .unwrap();
    assert_eq!(
        sent,
        nv_stx_metadata::records::tenant_record::TenantRecord {
            name: "acme".into(),
            ..Default::default()
        }
    );
}

/// `POST /v1/tenants/{tenant}/namespaces` (S3.6 slice 1b) with `bearer` and the body `{"name":"photos"}`.
fn namespace_post(tenant: [u8; 16], bearer: Option<&str>) -> Vec<u8> {
    let body = r#"{"name":"photos"}"#;
    let tenant = nv_stx_types::id::TenantId::from_bytes(tenant)
        .unwrap()
        .to_text();
    let auth = bearer.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
    format!(
        "POST /v1/tenants/{tenant}/namespaces HTTP/1.1\r\nhost: node\r\n{auth}idempotency-key: {KEY}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Storage's Metadata role for the namespace create: 201, the new NamespaceOwnership (namespace `0x52..`, the chain's
/// tenant), revision 1 and the System stream's T2 audit reference.
fn namespace_storage() -> Answer {
    Arc::new(|req: &DispatchRequest| {
        use nv_stx_metadata::records::namespace_create::{
            NAMESPACE_OWNERSHIP_ACTIVE, NamespaceOwnership,
        };
        use nv_stx_telemetry::audit::proto::{
            AuditRef, AuditStreamRef, HeadPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
            audit_ref::Position,
        };
        let body = NamespaceOwnership {
            namespace_id: vec![0x52; 16],
            tenant_id: req
                .target_chain
                .first()
                .map(|s| s.id.clone())
                .unwrap_or_default(),
            created_unix_ms: 1_800_000_000_000,
            state: NAMESPACE_OWNERSHIP_ACTIVE,
        };
        DispatchResponse {
            status: 201,
            body: body.encode_to_vec(),
            etag_revision: Some(1),
            audit_ref: AuditRef {
                stream: Some(AuditStreamRef {
                    scope: Some(TelemetryScope {
                        kind: Tel::System as i32,
                        ..TelemetryScope::default()
                    }),
                    stream_kind: StreamKind::T2 as i32,
                    partition: vec![0, 0],
                }),
                event_id: vec![0xae; 16],
                position: Some(Position::Head(HeadPosition { seq: 1 })),
            }
            .encode_to_vec(),
        }
    })
}

/// S3.6 slice 1b: `POST /v1/tenants/{tenant_id}/namespaces` through the real listener and a real CP-023 session. DENY
/// (unauthenticated): no token and a refresh token are each the 401 `AUZ_TOKEN_INVALID` before any SCC session is
/// opened. DENY: a valid cluster session of a tenant-home principal naming its own tenant is 403 `AUZ_DENIED` with only
/// the resolve dispatched. ALLOW: a system principal's session reaches CP-023, which relays
/// `metadata.tenant.namespace.create` on the chain `[Tenant(the path's tenant)]` carrying the name only, and storage's
/// 201 becomes `{namespace_id, tenant_id, name}`.
#[test]
fn s36b_the_namespace_create_needs_a_cluster_token_and_a_system_principal() {
    use nv_stx_types::principal::PrincipalHome;
    const PATH_TENANT: [u8; 16] = [0x63; 16];
    let tok = access();
    // DENY: unauthenticated
    let d = tmp("cluster-ns-unauth");
    let (h, seen) = routed_host_on(
        &d.0,
        56,
        resolve_homed(&tok, PrincipalHome::System),
        namespace_storage(),
    );
    let refresh = token::issue(TokenKind::Refresh).unwrap();
    for auth in [None, Some(format!("Bearer {}", refresh.text()))] {
        let (status, _, body) = ask_on(
            &h,
            Authority::Cluster,
            &namespace_post(PATH_TENANT, auth.as_deref()),
        );
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{auth:?}: {body}"
        );
    }
    assert_eq!((seen.dials(), seen.packets()), (0, 0));
    // DENY: a tenant-home principal, on its own tenant
    let d = tmp("cluster-ns-home");
    let home = nv_stx_types::id::TenantId::from_bytes(HOME_TENANT).unwrap();
    let (h, seen) = routed_host_on(
        &d.0,
        57,
        resolve_homed(&tok, PrincipalHome::Tenant(home)),
        namespace_storage(),
    );
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &namespace_post(HOME_TENANT, Some(&bearer)),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (403, "AUZ_DENIED"),
        "{body}"
    );
    {
        let d = seen.dispatches.lock().unwrap();
        assert_eq!(d.len(), 1, "only the resolve");
        assert_eq!(d[0].2.operation, OP_SESSION_RESOLVE);
    }
    // ALLOW: a system principal
    let d = tmp("cluster-ns-system");
    let (h, seen) = routed_host_on(
        &d.0,
        58,
        resolve_homed(&tok, PrincipalHome::System),
        namespace_storage(),
    );
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &namespace_post(PATH_TENANT, Some(&bearer)),
    );
    assert_eq!(status, 201, "{body}");
    let v = json(&body);
    assert_eq!(
        v["namespace_id"],
        nv_stx_types::id::NamespaceId::from_bytes([0x52; 16])
            .unwrap()
            .to_string()
    );
    assert_eq!(
        v["tenant_id"],
        nv_stx_types::id::TenantId::from_bytes(PATH_TENANT)
            .unwrap()
            .to_string()
    );
    assert_eq!(v["name"], "photos");
    let d = seen.dispatches.lock().unwrap();
    let inner = d
        .iter()
        .find(|(_, _, r)| r.operation == "metadata.tenant.namespace.create")
        .expect("the inner create reached storage");
    assert_eq!(inner.2.target_chain.len(), 1);
    assert_eq!(inner.2.target_chain[0].id, PATH_TENANT.to_vec());
    let sent = nv_stx_metadata::records::namespace_create::NamespaceCreateRequest::decode(
        inner.2.body.as_slice(),
    )
    .unwrap();
    assert_eq!(sent.name, "photos");
}

// S4.21: the racks snapshot route through the real listeners
#[path = "racks.rs"]
mod racks;
// S4.21: the racks SSE stream route through the real listeners (beside racks.rs, reusing its doubles)
#[path = "racks_stream.rs"]
mod racks_stream;
// S4.22 task 2 slices 2-3: the namespace metrics route through the real listeners (beside racks.rs, reusing its
// namespaces and evaluate reader)
#[path = "ns_metrics.rs"]
mod ns_metrics;
