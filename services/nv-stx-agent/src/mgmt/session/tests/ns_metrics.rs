//! S4.22 task 2 slices 2-3: `GET /v1/namespaces/{namespace_id}/observability/metrics` through the real listeners
//! (`respond` on a duplex, as `racks.rs`): the cluster session check and `internal.auz.evaluate` against the stand-in
//! storage on the one SCC session (this file's parent, `cluster.rs`), then the agent's own `NamespaceMetricStore` over a
//! counted snapshot source standing in for the lb's SCC. Tenancy, so every DENY is paired with the ALLOW on the same
//! host:
//! - ALLOW: a member of namespace A (storage's ALLOW for that principal on A) gets A's exposition.
//! - DENY: the member of A asking B's route is the concealed 404 with none of B's bytes; a cluster caller of the same
//!   home tenant with no membership in A is the same 404; the node listener (`agent.mgmt`) answers 421 before any
//!   handler; A's families carrying one of B's samples are refused whole (500, no exposition). Nothing of the store is
//!   read before storage's ALLOW.
//! - The `NotRecorded` path shows only the `not recorded (recorder cap)` line (no count); an absent namespace is the
//!   concealed 404 (never an empty 200); no snapshot is 503; a query is 422 after the ALLOW.
//! - `/v1/system/metrics` on the same host is unchanged, and carries none of the namespace samples (SEAM-18 INV-TEL-09,
//!   INV-TEL-10).

use std::collections::BTreeMap;

use nv_stx_auth::authz_evaluate::{self, Answer as Decision};
use nv_stx_mgmt_api::scc::NsMetricsSnapshot;
use nv_stx_telemetry::export::prometheus::{ExportScope, Family, Sample, Value};
use nv_stx_telemetry::metric::metrics;
use nv_stx_types::id::{NamespaceId, TenantId};

use super::racks::{NS_A, NS_B, evaluated};
use super::*;
use crate::mgmt::ns_metrics::{NamespaceMetricStore, NsMetricsSource};

/// The member of [`NS_A`] (the stand-in storage allows only this principal there).
const MEMBER: [u8; 16] = [0xa1; 16];
/// A principal of the same home tenant with no membership in any namespace.
const OUTSIDER: [u8; 16] = [0xa2; 16];
/// The `not recorded` answer's media type, written out (not the mgmt-api const the agent uses).
const TEXT_PLAIN: &str = "content-type: text/plain; charset=utf-8";

fn ns_metrics(ns: &str) -> String {
    format!("/v1/namespaces/{ns}/observability/metrics")
}

fn get(target: &str, bearer: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n\r\n").into_bytes()
}

/// One `op`/`outcome` histogram sample of the request-duration family, scoped to `scope`, with `count` requests.
fn sample(scope: &str, op: &str, outcome: &str, count: u64) -> Sample {
    let mut buckets = vec![0; metrics::S3_REQUEST_DURATION_SECONDS.buckets.len()];
    buckets[4] = count;
    Sample {
        scope: ExportScope::Namespace(scope.to_owned()),
        labels: vec![("op", op.to_owned()), ("outcome", outcome.to_owned())],
        value: Value::Histogram {
            buckets,
            sum: 0.002 * count as f64,
        },
    }
}

fn family(samples: Vec<Sample>) -> Vec<Family> {
    vec![Family {
        desc: &metrics::S3_REQUEST_DURATION_SECONDS,
        samples,
    }]
}

/// A snapshot holding `namespaces` from a recorder with `series_dropped` and `unrecorded`.
fn snapshot(
    namespaces: Vec<(&str, Vec<Family>)>,
    series_dropped: u64,
    unrecorded: u64,
) -> NsMetricsSnapshot {
    NsMetricsSnapshot {
        snapshot_id: 1,
        epoch: 1,
        series_dropped,
        unrecorded,
        namespaces: namespaces
            .into_iter()
            .map(|(ns, f)| (NamespaceId::parse_text(ns).unwrap(), f))
            .collect::<BTreeMap<_, _>>(),
    }
}

/// A: three GETs served and one PUT denied; B: one HEAD served (B's op and outcome appear nowhere in A's).
fn a_and_b() -> NsMetricsSnapshot {
    snapshot(
        vec![
            (
                NS_A,
                family(vec![
                    sample(NS_A, "GetObject", "ok", 3),
                    sample(NS_A, "PutObject", "denied", 1),
                ]),
            ),
            (NS_B, family(vec![sample(NS_B, "HeadBucket", "ok", 1)])),
        ],
        0,
        0,
    )
}

/// The lb's SCC stand-in: answers `held` (cloned) to every fetch and counts the fetches.
struct Source {
    held: Mutex<Option<NsMetricsSnapshot>>,
    fetches: AtomicUsize,
}

impl Source {
    fn new(held: Option<NsMetricsSnapshot>) -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::new(held),
            fetches: AtomicUsize::new(0),
        })
    }
    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

impl NsMetricsSource for Source {
    fn fetch(&self) -> Option<NsMetricsSnapshot> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        self.held.lock().unwrap().clone()
    }
}

/// The two callers' tokens: [`MEMBER`]'s and [`OUTSIDER`]'s.
struct Callers {
    member: IssuedToken,
    outsider: IssuedToken,
}

impl Callers {
    fn new() -> Self {
        Self {
            member: access(),
            outsider: access(),
        }
    }
    fn bearer(t: &IssuedToken) -> String {
        format!("Bearer {}", t.text())
    }
}

/// Storage: the resolve of each caller's session (both of [`HOME_TENANT`], standing 3; the outsider's its own session
/// and principal), and each evaluate answered ALLOW (policy 9) only for [`MEMBER`] on [home tenant, [`NS_A`]],
/// CONCEALED for anything else, echoing the request.
fn storage(c: &Callers) -> Answer {
    let member = storage_with(&c.member, record(&c.member, 9), 3);
    let outsider_rec = ClusterSessionView {
        session_id: CredentialId::from_bytes([0x52; 16]).unwrap(),
        principal_id: PrincipalId::from_bytes(OUTSIDER).unwrap(),
        ..record(&c.outsider, 9)
    };
    let outsider = storage_with(&c.outsider, outsider_rec, 3);
    let member_hash = *c.member.hash().as_bytes();
    let ns_a = NamespaceId::parse_text(NS_A).unwrap();
    let home = TenantId::from_bytes(HOME_TENANT).unwrap();
    Arc::new(move |req: &DispatchRequest| {
        if req.operation == OP_SESSION_RESOLVE {
            return if req.body.as_slice() == member_hash {
                member(req)
            } else {
                outsider(req)
            };
        }
        assert_eq!(req.operation, authz_evaluate::OP_EVALUATE);
        let rq = authz_evaluate::decode_request(&req.body).unwrap();
        let answer = if rq.principal == PrincipalId::from_bytes(MEMBER).unwrap()
            && rq.tenant == home
            && rq.namespace == ns_a
        {
            Decision::Allow {
                policy_generation: 9,
            }
        } else {
            Decision::Concealed
        };
        ok(authz_evaluate::encode_result(&rq, answer))
    })
}

/// A cluster host whose verifier and namespace metrics route share one stand-in storage SCC ([`storage`]), whose
/// namespace metric store reads `source` (no cache: every read fetches), and whose node listener measures the agent's
/// memory for `/v1/system/metrics`.
fn host(d: &Path, c: &Callers, source: &Arc<Source>) -> (Arc<ClaimHost>, Arc<Seen>) {
    let answer = storage(c);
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
    let store = NamespaceMetricStore::with_cache(
        Arc::clone(source) as Arc<dyn NsMetricsSource>,
        std::time::Duration::ZERO,
    );
    let h = ClaimHost::open(j, node(60), 1_762_400_000_000)
        .unwrap()
        .0
        .with_cluster_verifier(Some(Arc::new(verifier)))
        .with_storage_scc(Some(
            scc as Arc<dyn crate::mgmt::cluster_session::StorageScc>,
        ))
        .with_ns_metrics(Some(Arc::new(store)))
        .with_metrics(Some(agent_metrics(SMAPS_BOTH)));
    (Arc::new(h), seen)
}

/// The problem body without its per-request ID.
fn stripped(body: &str) -> serde_json::Value {
    let mut v = json(body);
    v.as_object_mut().unwrap().remove("request_id");
    v
}

/// No byte of B's series or of an exposition: B's op, B's ID, and any metric line.
fn no_series_of_b(body: &str) {
    assert!(
        !body.contains("HeadBucket") && !body.contains(NS_B) && !body.contains("nvstx_"),
        "no series bytes: {body}"
    );
}

/// ALLOW: the member of A gets 200 `text/plain; version=0.0.4` with A's series exactly (both of its ops), rendered
/// under A's scope, none of B's; one evaluate naming the member, the path's namespace and the row's own action.
#[test]
fn s422_ns_metrics_allow_a_member_gets_its_namespace_exposition() {
    let d = tmp("ns-metrics-allow");
    let c = Callers::new();
    let source = Source::new(Some(a_and_b()));
    let (h, seen) = host(&d.0, &c, &source);
    let (status, head, body) = ask_on(
        &h,
        Authority::Cluster,
        &get(&ns_metrics(NS_A), &Callers::bearer(&c.member)),
    );
    assert_eq!(status, 200, "{body}");
    assert!(head.contains(TEXT_0_0_4), "{head}");
    assert!(
        body.starts_with("# HELP nvstx_s3_request_duration_seconds "),
        "{body}"
    );
    assert!(
        body.contains("# TYPE nvstx_s3_request_duration_seconds histogram\n"),
        "{body}"
    );
    assert!(
        body.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 3\n"
        ),
        "{body}"
    );
    assert!(
        body.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"PutObject\",outcome=\"denied\"} 1\n"
        ),
        "{body}"
    );
    assert!(
        !body.contains("HeadBucket") && !body.contains(NS_B),
        "none of B's series: {body}"
    );
    let e = evaluated(&seen);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].principal, PrincipalId::from_bytes(MEMBER).unwrap());
    assert_eq!(e[0].principal_state_generation.get(), 3);
    assert_eq!(
        e[0].action.as_str(),
        "mgmt:namespaces.observability.metrics.get"
    );
    assert_eq!(e[0].namespace, NamespaceId::parse_text(NS_A).unwrap());
    assert_eq!(e[0].tenant, TenantId::from_bytes(HOME_TENANT).unwrap());
    assert_eq!(source.fetches(), 1);
}

/// DENY (tenancy): the member of A asking B's route, and a cluster caller of the same home tenant with no membership
/// asking A's, are each the concealed 404, byte for byte the not-found of an unknown route but for the request ID, with
/// none of B's (or A's) series bytes; the evaluate named the path's namespace and the asker; the store was never read.
/// A namespace smuggled in the query is never what storage judged. PRESERVE: the member's own A is 200 on the same host.
#[test]
fn s422_ns_metrics_deny_another_namespace_and_a_non_member_are_concealed_with_no_bytes() {
    let d = tmp("ns-metrics-deny");
    let c = Callers::new();
    let source = Source::new(Some(a_and_b()));
    let (h, seen) = host(&d.0, &c, &source);
    let member = Callers::bearer(&c.member);
    let outsider = Callers::bearer(&c.outsider);
    let (status, _, unknown) = ask_on(
        &h,
        Authority::Cluster,
        &get(
            &format!("/v1/namespaces/{NS_B}/observability/nothing"),
            &member,
        ),
    );
    assert_eq!(status, 404, "{unknown}");
    // the member of A asks for B
    let (status, head, b_body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_B), &member));
    assert_eq!(status, 404, "{b_body}");
    assert!(!head.contains("text/plain"), "{head}");
    assert_eq!(
        stripped(&b_body),
        stripped(&unknown),
        "byte for byte but the request ID"
    );
    no_series_of_b(&b_body);
    // a caller with no membership in A asks for A
    let (status, _, outsider_body) =
        ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_A), &outsider));
    assert_eq!(status, 404, "{outsider_body}");
    assert_eq!(stripped(&outsider_body), stripped(&unknown));
    assert!(
        !outsider_body.contains("GetObject") && !outsider_body.contains("nvstx_"),
        "{outsider_body}"
    );
    // B's route with A smuggled in the query: the path's namespace is the one judged, still the 404
    let smuggled = get(
        &format!("{}?namespace_id={NS_A}", ns_metrics(NS_B)),
        &member,
    );
    let (status, _, body) = ask_on(&h, Authority::Cluster, &smuggled);
    assert_eq!(status, 404, "{body}");
    no_series_of_b(&body);
    let e = evaluated(&seen);
    assert_eq!(e.len(), 3);
    assert_eq!(
        e.iter()
            .map(|r| (r.principal.as_bytes()[0], r.namespace))
            .collect::<Vec<_>>(),
        vec![
            (0xa1, NamespaceId::parse_text(NS_B).unwrap()),
            (0xa2, NamespaceId::parse_text(NS_A).unwrap()),
            (0xa1, NamespaceId::parse_text(NS_B).unwrap()),
        ]
    );
    assert_eq!(source.fetches(), 0, "nothing of the store before an ALLOW");
    // PRESERVE
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_A), &member));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("op=\"GetObject\""), "{body}");
    assert_eq!(source.fetches(), 1);
}

/// DENY (SEAM-17 INV-MGT-03): node authority never serves the route: on `agent.mgmt` a node.admin session gets 421
/// `MGT_AUTHORITY_MISMATCH` before any handler, with nothing evaluated and the store unread. PRESERVE: the member on the
/// cluster listener is 200.
#[test]
fn s422_ns_metrics_on_the_node_listener_is_misdirected() {
    let d = tmp("ns-metrics-node");
    let c = Callers::new();
    let source = Source::new(Some(a_and_b()));
    let (h, seen) = host(&d.0, &c, &source);
    claim(&h, "admin");
    let admin = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask_on(&h, Authority::Node, &get(&ns_metrics(NS_A), &admin));
    assert_eq!(
        (status, detail(&body).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{body}"
    );
    no_series_of_b(&body);
    assert!(!body.contains("GetObject"), "{body}");
    assert!(evaluated(&seen).is_empty());
    assert_eq!(source.fetches(), 0);
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &get(&ns_metrics(NS_A), &Callers::bearer(&c.member)),
    );
    assert_eq!(status, 200, "{body}");
}

/// DENY (SEAM-18 INV-TEL-09): A's families in the snapshot carrying one sample of B (an lb that mixed them) are refused
/// whole, 500 `ERR_INTERNAL`, never a partial body and never B's series. PRESERVE: the same host serves a clean A.
#[test]
fn s422_ns_metrics_a_foreign_sample_in_a_refuses_the_whole_answer() {
    let d = tmp("ns-metrics-foreign");
    let c = Callers::new();
    let mixed = snapshot(
        vec![(
            NS_A,
            family(vec![
                sample(NS_A, "GetObject", "ok", 3),
                sample(NS_B, "HeadBucket", "ok", 1),
            ]),
        )],
        0,
        0,
    );
    let source = Source::new(Some(mixed));
    let (h, _) = host(&d.0, &c, &source);
    let member = Callers::bearer(&c.member);
    let (status, head, body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_A), &member));
    assert_eq!(
        (status, detail(&body).as_str()),
        (500, "ERR_INTERNAL"),
        "{body}"
    );
    assert!(!head.contains("text/plain"), "{head}");
    no_series_of_b(&body);
    assert!(!body.contains("GetObject"), "{body}");
    *source.held.lock().unwrap() = Some(a_and_b());
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_A), &member));
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("HeadBucket"), "{body}");
}

/// `NotRecorded`: the recorder dropped points at its series cap and left requests unrecorded, and holds no series of A:
/// the member gets 200 with exactly the one line `not recorded (recorder cap)` in `text/plain; charset=utf-8` (never
/// an exposition, never either count). A recorder that only dropped points, or only left requests unrecorded, answers
/// the same. DENY alongside: the non-member asking A on the same host is the 404, never the not-recorded line.
#[test]
fn s422_ns_metrics_not_recorded_shows_only_the_text() {
    let d = tmp("ns-metrics-not-recorded");
    let c = Callers::new();
    let source = Source::new(Some(snapshot(
        vec![(NS_B, family(vec![sample(NS_B, "HeadBucket", "ok", 1)]))],
        7_777,
        4_242,
    )));
    let (h, _) = host(&d.0, &c, &source);
    let member = Callers::bearer(&c.member);
    for (dropped, unrecorded) in [(7_777, 4_242), (7_777, 0), (0, 4_242)] {
        *source.held.lock().unwrap() = Some(snapshot(
            vec![(NS_B, family(vec![sample(NS_B, "HeadBucket", "ok", 1)]))],
            dropped,
            unrecorded,
        ));
        let (status, head, body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_A), &member));
        assert_eq!(status, 200, "{body}");
        assert!(head.contains(TEXT_PLAIN), "{head}");
        assert!(!head.contains("version=0.0.4"), "not an exposition: {head}");
        assert_eq!(body, "not recorded (recorder cap)\n");
        assert!(!body.contains("7777") && !body.contains("4242"), "{body}");
    }
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &get(&ns_metrics(NS_A), &Callers::bearer(&c.outsider)),
    );
    assert_eq!(status, 404, "{body}");
    assert!(!body.contains("not recorded"), "{body}");
}

/// Absent: a snapshot with no series of A from a recorder that held both its limits is the concealed 404, byte for
/// byte a denied namespace's (never an empty 200 that reads as zero). No snapshot at all (the lb not launched under a
/// held token, unreachable or refusing) is 503 `ERR_DEPENDENCY_UNAVAILABLE` for the member, while a denied namespace is
/// still the 404 with the store unread, so the store's state tells a refused caller nothing. A query is 422
/// `MGT_FIELD_INVALID` after the ALLOW and the 404 before it.
#[test]
fn s422_ns_metrics_absent_is_404_no_snapshot_is_503_and_a_query_is_422() {
    let d = tmp("ns-metrics-absent");
    let c = Callers::new();
    let source = Source::new(Some(snapshot(
        vec![(NS_B, family(vec![sample(NS_B, "HeadBucket", "ok", 1)]))],
        0,
        0,
    )));
    let (h, _) = host(&d.0, &c, &source);
    let member = Callers::bearer(&c.member);
    let (status, head, absent) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_A), &member));
    assert_eq!(status, 404, "{absent}");
    assert!(!head.contains("text/plain"), "{head}");
    let (status, _, denied) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_B), &member));
    assert_eq!(status, 404, "{denied}");
    assert_eq!(stripped(&absent), stripped(&denied));
    no_series_of_b(&absent);
    // no snapshot
    *source.held.lock().unwrap() = None;
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_A), &member));
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE"),
        "{body}"
    );
    let before = source.fetches();
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_B), &member));
    assert_eq!(status, 404, "{body}");
    assert_eq!(source.fetches(), before, "a denied request reads nothing");
    // a query: refused after the ALLOW, the deny's 404 before it
    *source.held.lock().unwrap() = Some(a_and_b());
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &get(&format!("{}?name=x", ns_metrics(NS_A)), &member),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (422, "MGT_FIELD_INVALID"),
        "{body}"
    );
    assert!(!body.contains("GetObject"), "{body}");
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &get(&format!("{}?name=x", ns_metrics(NS_B)), &member),
    );
    assert_eq!(status, 404, "{body}");
}

/// The request ID the pinned evaluate goldens carry (the agent draws a fresh one per dispatch).
const PINNED_RID: [u8; 16] = [0x01; 16];
/// The pinned `internal.auz.evaluate` body for [`MEMBER`] asking [`NS_A`]'s route (hex, request ID [`PINNED_RID`]).
/// nv-stx-storage's `s422_the_agents_pinned_evaluate_request_is_decided_by_the_real_evaluator` reads the same files.
const GOLDEN_A: &str = include_str!("fixtures/s422-ns-metrics-evaluate-a.hex");
/// The same for [`MEMBER`] asking [`NS_B`]'s route.
const GOLDEN_B: &str = include_str!("fixtures/s422-ns-metrics-evaluate-b.hex");

/// The raw `internal.auz.evaluate` bodies the stand-in storage received, in order.
fn evaluate_bodies(seen: &Seen) -> Vec<Vec<u8>> {
    seen.dispatches
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, _, r)| r.operation == authz_evaluate::OP_EVALUATE)
        .map(|(_, _, r)| r.body.clone())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// S4.22 (XO tenancy MAJOR on #2921 M1): the contract between this route and storage's evaluator. The agent tests
/// answer the evaluate with a stand-in and storage tests its evaluator from its own requests, so neither would see a
/// miswire between them (a wrong action, or the namespace taken from anywhere but the path's `namespace_id`). This pins
/// the bytes the agent actually dispatches through the real cluster listener, for the member asking A (allowed) and B
/// (concealed), request ID normalised, against two checked-in goldens (written from a hand protobuf encoding, not from
/// a run); nv-stx-storage feeds exactly these bytes to its real evaluator (ALLOW with namespace.admin on A, CONCEALED
/// with it on the other namespace only).
// SEAM-14 INV-AUZ-15: the evaluated target is the path's namespace, never a route default or a query field
#[test]
fn s422_ns_metrics_the_evaluate_the_agent_sends_is_the_pinned_wire_request() {
    let d = tmp("ns-metrics-pinned");
    let c = Callers::new();
    let source = Source::new(Some(a_and_b()));
    let (h, seen) = host(&d.0, &c, &source);
    let member = Callers::bearer(&c.member);
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_A), &member));
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = ask_on(&h, Authority::Cluster, &get(&ns_metrics(NS_B), &member));
    assert_eq!(status, 404, "{body}");
    let sent = evaluate_bodies(&seen);
    assert_eq!(sent.len(), 2, "one evaluate per request");
    for (raw, ns, golden) in [(&sent[0], NS_A, GOLDEN_A), (&sent[1], NS_B, GOLDEN_B)] {
        let mut rq = authz_evaluate::decode_request(raw).unwrap();
        // the agent's bytes are exactly the encoding of what they decode to (nothing the decoder drops or reorders)
        assert_eq!(&authz_evaluate::encode_request(&rq), raw, "{ns}");
        assert_ne!(rq.request_id, [0; 16]);
        // the contract, readable: the route's own action, the path's namespace, the session's principal and generation
        assert_eq!(
            rq.action.as_str(),
            "mgmt:namespaces.observability.metrics.get"
        );
        assert_eq!(rq.namespace, NamespaceId::parse_text(ns).unwrap());
        assert_eq!(rq.tenant, TenantId::from_bytes(HOME_TENANT).unwrap());
        assert_eq!(rq.principal, PrincipalId::from_bytes(MEMBER).unwrap());
        assert_eq!(rq.principal_state_generation.get(), 3);
        rq.request_id = PINNED_RID;
        assert_eq!(
            hex(&authz_evaluate::encode_request(&rq)),
            golden.trim(),
            "{ns}: the evaluate the agent sends moved from the pinned golden; storage's \
             s422_the_agents_pinned_evaluate_request_is_decided_by_the_real_evaluator decides the golden"
        );
    }
}

/// SEAM-18 INV-TEL-09, INV-TEL-10: on a host holding A's and B's series, `GET /v1/system/metrics` (node.admin on
/// `agent.mgmt`) is exactly the agent's memory exposition (the golden), with no namespace family, op, ID or sample;
/// and the namespace route never carries a system series.
#[test]
fn s422_ns_metrics_system_metrics_are_unchanged_and_carry_no_namespace_sample() {
    let d = tmp("ns-metrics-system");
    let c = Callers::new();
    let source = Source::new(Some(a_and_b()));
    let (h, _) = host(&d.0, &c, &source);
    // the store holds a fresh snapshot of A and B when the system route is read
    let (status, _, ns_body) = ask_on(
        &h,
        Authority::Cluster,
        &get(&ns_metrics(NS_A), &Callers::bearer(&c.member)),
    );
    assert_eq!(status, 200, "{ns_body}");
    assert!(!ns_body.contains("nvstx_core_memory_bytes"), "{ns_body}");
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let (status, head, body) = metrics_get(&h, "", Some(admin.as_str()));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains(TEXT_0_0_4), "{head}");
    assert_eq!(body, AGENT_MEMORY_GOLDEN);
    for leaked in [
        "nvstx_s3_request_duration_seconds",
        "GetObject",
        "HeadBucket",
        NS_A,
        NS_B,
    ] {
        assert!(!body.contains(leaked), "{leaked} in {body}");
    }
    assert_eq!(system_exposition_lines(&body).len(), 2);
    assert_eq!(
        source.fetches(),
        1,
        "the system route never reads the namespace store"
    );
}
