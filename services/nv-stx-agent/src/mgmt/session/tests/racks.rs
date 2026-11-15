//! S4.21: `GET /v1/namespaces/{namespace_id}/observability/racks/snapshot` through the real listeners: the cluster
//! session check and `internal.auz.evaluate` against the stand-in storage on the one SCC session (this file's parent,
//! `cluster.rs`), and CP-020's own management session function (`serve_mgmt_one_with`) on a socket pair as the
//! RackTelemetry handler, counted. Every DENY is paired with the ALLOW on the same fixture.

use std::sync::atomic::AtomicUsize;

use nv_stx_auth::authz_evaluate::{self, Answer as Decision};
use nv_stx_cp_020_rack_telemetry::baseline::{Baseline, BaselineConfig};
use nv_stx_cp_020_rack_telemetry::provider as cp020;
use nv_stx_types::id::{NamespaceId, TenantId};

use super::*;
use crate::mgmt::cluster_dispatch::{RouteFailure, RouteHandler};
use crate::mgmt::cluster_session::OP_SESSION_RESOLVE;
use crate::mgmt::racks_dispatch::RacksDispatch;

/// The caller's namespace (storage allows it).
pub(super) const NS_A: &str = "ns_01h00000000000000000000035";
/// A namespace storage conceals from this caller (another tenant's, another namespace without a binding, or none).
pub(super) const NS_B: &str = "ns_01h00000000000000000000036";
/// CP-020's admitted digest in these tests.
pub(super) const CP020_DIGEST: [u8; 32] = [0xC2; 32];

fn racks(ns: &str) -> String {
    format!("/v1/namespaces/{ns}/observability/racks/snapshot")
}

fn get(target: &str, bearer: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\r\n").into_bytes()
}

/// CP-020's management session over a socket pair (its real `serve_mgmt_one_with` over a fresh baseline), counted.
struct Cp020 {
    session: Option<Mutex<HostSession>>,
    dispatched: AtomicUsize,
}

impl Cp020 {
    fn up() -> Self {
        use std::os::unix::fs::MetadataExt as _;
        let (host_end, mut prov) = std::os::unix::net::UnixStream::pair().unwrap();
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        std::thread::spawn(move || {
            let cfg = cp020::ProviderConfig {
                release_digest: CP020_DIGEST,
                host_uid: uid.wrapping_add(1),
                agent_uid: uid,
            };
            let state: cp020::SharedState = Arc::new(Mutex::new(
                cp020::ProviderState::with_baseline(Baseline::new(
                    &[0x42; 32],
                    0x0102_0304_0506_0708,
                    BaselineConfig::default(),
                )),
            ));
            cp020::serve_mgmt_one_with(&mut prov, &cfg, &state);
        });
        let s = HostSession::handshake_exclusive(
            host_end,
            &ProviderExpectation {
                admitted_digest: CP020_DIGEST,
                families: vec![FamilyRef {
                    id: nv_stx_mgmt_api::dispatch::FAMILY_ID.to_owned(),
                    major: nv_stx_mgmt_api::dispatch::FAMILY_MAJOR,
                }],
                peer_uid: None,
            },
            Timeouts::default(),
        )
        .unwrap();
        Self {
            session: Some(Mutex::new(s)),
            dispatched: AtomicUsize::new(0),
        }
    }

    /// No session: the supervisor holds none (CP-020 down).
    fn down() -> Self {
        Self {
            session: None,
            dispatched: AtomicUsize::new(0),
        }
    }
}

impl RouteHandler for Cp020 {
    fn dispatch(
        &self,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(
            &[u8; 32],
            nv_stx_extension_api::provider_channel::host::NestedRequest<'_>,
        )
            -> nv_stx_extension_api::provider_channel::host::NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        self.dispatched.fetch_add(1, Ordering::SeqCst);
        let Some(s) = &self.session else {
            return Err(RouteFailure::NotSent);
        };
        let mut s = s.lock().unwrap();
        crate::mgmt::cluster_dispatch::dispatch_on(&mut s, &CP020_DIGEST, request, relay)
    }
}

/// Storage: the resolve for `tok`'s session (standing 3), and each evaluate answered ALLOW (policy 9) for the caller's
/// home tenant and [`NS_A`], CONCEALED for anything else, echoing the request.
pub(super) fn racks_storage(tok: &IssuedToken) -> Answer {
    let resolve = storage_with(tok, record(tok, 9), 3);
    let ns_a = NamespaceId::parse_text(NS_A).unwrap();
    let home = TenantId::from_bytes(HOME_TENANT).unwrap();
    Arc::new(move |req: &DispatchRequest| {
        if req.operation == OP_SESSION_RESOLVE {
            return resolve(req);
        }
        assert_eq!(req.operation, authz_evaluate::OP_EVALUATE);
        let rq = authz_evaluate::decode_request(&req.body).unwrap();
        let answer = if rq.tenant == home && rq.namespace == ns_a {
            Decision::Allow {
                policy_generation: 9,
            }
        } else {
            Decision::Concealed
        };
        ok(authz_evaluate::encode_result(&rq, answer))
    })
}

/// A cluster host whose verifier and racks route share one stand-in storage SCC ([`racks_storage`]) and whose racks
/// handler is `cp020`.
fn racks_host(d: &Path, tok: &IssuedToken, cp020: Arc<Cp020>) -> (Arc<ClaimHost>, Arc<Seen>) {
    let answer = racks_storage(tok);
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(60).as_bytes()).unwrap(),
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
    let racks = RacksDispatch::new(cp020 as Arc<dyn RouteHandler>, scc);
    let h = ClaimHost::open(j, node(60), 1_762_400_000_000)
        .unwrap()
        .0
        .with_cluster_verifier(Some(Arc::new(verifier)))
        .with_racks_dispatch(Some(Arc::new(racks)));
    (Arc::new(h), seen)
}

/// The evaluate requests storage received, decoded.
pub(super) fn evaluated(seen: &Seen) -> Vec<authz_evaluate::EvaluateRequest> {
    seen.dispatches
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, _, r)| r.operation == authz_evaluate::OP_EVALUATE)
        .map(|(_, _, r)| authz_evaluate::decode_request(&r.body).unwrap())
        .collect()
}

/// S4.21 ALLOW: namespace.admin on the caller's namespace (storage's ALLOW) gets 200 and CP-020's snapshot of
/// [home tenant, path namespace]; one evaluate naming the session's principal and generation, one dispatch.
#[test]
fn s421_racks_allow_namespace_admin_gets_the_snapshot() {
    let d = tmp("racks-allow");
    let tok = access();
    let cp = Arc::new(Cp020::up());
    let (h, seen) = racks_host(&d.0, &tok, Arc::clone(&cp));
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&racks(NS_A), &bearer));
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["schema"], "nvstx.racks.snapshot.v1");
    assert_eq!(v["scope"]["namespace_id"], NS_A);
    assert_eq!(
        v["scope"]["tenant_id"],
        TenantId::from_bytes(HOME_TENANT).unwrap().to_text()
    );
    assert_eq!(v["view"], serde_json::Value::Null, "an empty ring: no view");
    assert_eq!(cp.dispatched.load(Ordering::SeqCst), 1);
    let e = evaluated(&seen);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].principal, PrincipalId::from_bytes([0xa1; 16]).unwrap());
    assert_eq!(e[0].principal_state_generation.get(), 3);
    assert_eq!(
        e[0].action.as_str(),
        "mgmt:namespaces.observability.racks.read"
    );
    assert_eq!(e[0].namespace, NamespaceId::parse_text(NS_A).unwrap());
}

/// S4.21 DENY: a namespace storage conceals (another tenant's, another namespace with no binding: the agent cannot
/// tell them apart, and neither can the caller) is the 404 of an unknown route, identical but for the per-request ID,
/// and nothing reaches CP-020. A namespace or tenant smuggled in the query or a body is never read: the evaluate names
/// the path's. PRESERVE: the caller's own namespace still answers 200 on the same host.
#[test]
fn s421_racks_deny_is_concealed_like_an_unknown_namespace_and_dispatches_nothing() {
    let d = tmp("racks-deny");
    let tok = access();
    let cp = Arc::new(Cp020::up());
    let (h, seen) = racks_host(&d.0, &tok, Arc::clone(&cp));
    let bearer = format!("Bearer {}", tok.text());
    let strip = |body: &str| {
        let mut v = json(body);
        v.as_object_mut().unwrap().remove("request_id");
        v
    };
    let (status, _, concealed) = ask_on(&h, Authority::Cluster, &get(&racks(NS_B), &bearer));
    assert_eq!(status, 404, "{concealed}");
    // an unknown resource on the same listener: the concealed not-found of an unrouted path
    let (status, _, unknown) = ask_on(
        &h,
        Authority::Cluster,
        &get(
            &format!("/v1/namespaces/{NS_B}/observability/racks/nothing"),
            &bearer,
        ),
    );
    assert_eq!(status, 404, "{unknown}");
    assert_eq!(
        strip(&concealed),
        strip(&unknown),
        "byte for byte but the request ID"
    );
    // smuggled: the query and a body name the allowed namespace; the path's (concealed) one is what storage judged
    let sent =
        format!("{{\"namespace_id\":\"{NS_A}\",\"tenant_id\":\"tn_01h00000000000000000000001\"}}");
    let smuggled = format!(
        "GET {}?namespace_id={NS_A}&tenant_id=tn_01h00000000000000000000001 HTTP/1.1\r\nhost: node\r\n\
         authorization: {bearer}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{sent}",
        racks(NS_B),
        sent.len()
    );
    let (status, _, body) = ask_on(&h, Authority::Cluster, smuggled.as_bytes());
    // ignored in favour of the path (the concealed 404), or refused for its body; never the allowed namespace's 200
    assert!(matches!(status, 404 | 400 | 413 | 422), "{status} {body}");
    let e = evaluated(&seen);
    assert!(!e.is_empty());
    assert!(
        e.iter()
            .all(|r| r.namespace == NamespaceId::parse_text(NS_B).unwrap()),
        "only the path's namespace was ever asked"
    );
    assert_eq!(
        cp.dispatched.load(Ordering::SeqCst),
        0,
        "nothing reached CP-020"
    );
    // PRESERVE
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&racks(NS_A), &bearer));
    assert_eq!(status, 200, "{body}");
    assert_eq!(cp.dispatched.load(Ordering::SeqCst), 1);
}

/// S4.21 DENY (SEAM-17 INV-MGT-03): the racks row on `agent.mgmt` is misdirected, 421 `MGT_AUTHORITY_MISMATCH`, before
/// any handler: nothing is evaluated and nothing dispatched. PRESERVE: the same request on the cluster listener is 200.
#[test]
fn s421_racks_on_the_node_listener_is_misdirected() {
    let d = tmp("racks-node");
    let tok = access();
    let cp = Arc::new(Cp020::up());
    let (h, seen) = racks_host(&d.0, &tok, Arc::clone(&cp));
    claim(&h, "admin");
    let admin = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask_on(&h, Authority::Node, &get(&racks(NS_A), &admin));
    assert_eq!(
        (status, detail(&body).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{body}"
    );
    assert!(evaluated(&seen).is_empty());
    assert_eq!(cp.dispatched.load(Ordering::SeqCst), 0);
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&racks(NS_A), &bearer));
    assert_eq!(status, 200, "{body}");
}

/// S4.21: with CP-020 down (no management session) an allowed request is 503 `EXT_PROVIDER_UNAVAILABLE` after its
/// evaluate; a concealed one is still the 404, so the provider's state tells nothing about a namespace.
#[test]
fn s421_racks_with_cp020_down_is_503() {
    let d = tmp("racks-down");
    let tok = access();
    let cp = Arc::new(Cp020::down());
    let (h, seen) = racks_host(&d.0, &tok, Arc::clone(&cp));
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&racks(NS_A), &bearer));
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "EXT_PROVIDER_UNAVAILABLE"),
        "{body}"
    );
    assert_eq!(evaluated(&seen).len(), 1);
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&racks(NS_B), &bearer));
    assert_eq!(status, 404, "{body}");
    assert_eq!(
        cp.dispatched.load(Ordering::SeqCst),
        1,
        "only the allowed request was dispatched"
    );
}
