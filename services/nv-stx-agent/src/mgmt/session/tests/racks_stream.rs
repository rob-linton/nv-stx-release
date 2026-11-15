//! S4.21: `GET /v1/namespaces/{namespace_id}/observability/racks/stream` through the real listeners, beside
//! `racks.rs` and with its stand-in storage ([`racks_storage`]: ALLOW for the caller's home tenant and [`NS_A`],
//! CONCEALED otherwise). CP-020 is its own management session function (`serve_mgmt_one_with`) on a socket pair over
//! a baseline these tests feed with NVTC checkpoints, so the stream's ids can be checked against the baseline's own
//! cursors (the independent oracle). Every DENY is paired with the ALLOW on the same fixture.

use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use nv_stx_cp_020_rack_telemetry::baseline::{Baseline, BaselineConfig, Scope};
use nv_stx_cp_020_rack_telemetry::provider as cp020;
use nv_stx_mgmt_api::events::{SseEvent, SseParser};
use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NVTC_FLAG_LAST_SUBSET, NvtcFrame, ProducerBlock,
    Section, Unit,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};
use nv_stx_types::id::{NamespaceId, TenantId};

use super::racks::{CP020_DIGEST, NS_A, NS_B, evaluated, racks_storage};
use super::*;
use crate::mgmt::cluster_dispatch::{RouteFailure, RouteHandler};
use crate::mgmt::racks_dispatch::RacksDispatch;
use crate::mgmt::racks_stream::RacksTiming;

const EPOCH: u64 = 0x0102_0304_0506_0708;

fn stream_path(ns: &str) -> String {
    format!("/v1/namespaces/{ns}/observability/racks/stream")
}

fn stream_req(ns: &str, bearer: &str, last: Option<&str>) -> Vec<u8> {
    let last = last.map_or_else(String::new, |l| format!("last-event-id: {l}\r\n"));
    format!(
        "GET {} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n{last}\r\n",
        stream_path(ns)
    )
    .into_bytes()
}

/// Fast clocks: a tick every 40 ms, `: ka` after 150 ms idle, closed after 700 ms.
fn fast() -> RacksTiming {
    RacksTiming {
        tick: Duration::from_millis(40),
        keepalive: Duration::from_millis(150),
        max: Duration::from_millis(700),
    }
}

/// The scope storage allows: the caller's home tenant and [`NS_A`].
fn scope_a() -> Scope {
    Scope {
        tenant: HOME_TENANT,
        namespace: *NamespaceId::parse_text(NS_A).unwrap().as_bytes(),
    }
}

/// One NVTC checkpoint of interval `k` for `scope` (the shape of CP-020's own provider tests).
fn checkpoint(k: u64, scope: &Scope) -> Vec<u8> {
    let block = ProducerBlock {
        producer_id: [0x7e; 16],
        boot_seq: 1,
        boot_nonce: 0x5eed,
        sample_seq: k,
        interval_start_wall_ns: 0,
        interval_end_wall_ns: 1_000_000_000,
        interval_len_us: 1_000_000,
        clock_uncert_us: 0,
        coverage: Coverage::Complete,
        clock_state: ClockState::Unqualified,
        flags: 0,
        missed_ticks: 0,
        entries: vec![Entry {
            key: CounterKey {
                src_ix: 0,
                dst_ix: 1,
                class: TrafficClass::EncodedChunkFetch,
                purpose: TransferPurpose::Foreground,
                transport: 0,
                basis: ByteBasis::Payload,
                level: KeyLevel::NodeEdge,
            },
            kind: EntryKind::CounterPair,
            unit: Unit::Bytes,
            aux: 0,
            v1: (k + 1) * 1_000,
            v2: k * 1_000,
        }],
    };
    NvtcFrame {
        flags: NVTC_FLAG_LAST_SUBSET,
        collector_id: [0xc1; 16],
        boot_seq: 1,
        boot_nonce: 0x0c01,
        checkpoint_seq: k,
        topology_revision: 1,
        interval_start_wall_ns: 0,
        interval_end_wall_ns: 1_000_000_000,
        interval_len_us: 1_000_000,
        clock_uncert_us: 0,
        tick_wall_ns: 1_000_000_000,
        subset_index: 0,
        subset_count: 1,
        sections: vec![Section {
            tenant_id: scope.tenant,
            namespace_id: scope.namespace,
            blocks: vec![block],
        }],
    }
    .encode()
    .unwrap()
}

/// CP-020's management session over a socket pair, over a baseline the test holds and feeds, counted.
struct FedCp020 {
    state: cp020::SharedState,
    session: Option<Mutex<HostSession>>,
    dispatched: AtomicUsize,
}

impl FedCp020 {
    /// Up, with intervals 1 and 2 of [`scope_a`] fed 5 s in the past, so the first dispatch's clock closes them. The
    /// baseline goes on closing one interval per second after them (the collector listed `missing`), so a stream also
    /// sees intervals 3, 4, ... arrive.
    fn up() -> Self {
        use std::os::unix::fs::MetadataExt as _;
        let state: cp020::SharedState = Arc::new(Mutex::new(cp020::ProviderState::with_baseline(
            Baseline::new(&[0x42; 32], EPOCH, BaselineConfig::default()),
        )));
        let t0 = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        for k in 1..=2u64 {
            let at = t0 + Duration::from_secs(k - 1);
            let r = state.lock().unwrap().handle(
                0,
                cp020::METHOD_CHECKPOINT,
                &checkpoint(k, &scope_a()),
                at,
            );
            assert_eq!(r, Ok(Vec::new()), "checkpoint {k}");
        }
        let (host_end, mut prov) = std::os::unix::net::UnixStream::pair().unwrap();
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        let st = Arc::clone(&state);
        std::thread::spawn(move || {
            let cfg = cp020::ProviderConfig {
                release_digest: CP020_DIGEST,
                host_uid: uid.wrapping_add(1),
                agent_uid: uid,
            };
            cp020::serve_mgmt_one_with(&mut prov, &cfg, &st);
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
            state,
            session: Some(Mutex::new(s)),
            dispatched: AtomicUsize::new(0),
        }
    }

    /// No session: CP-020 down.
    fn down() -> Self {
        Self {
            state: Arc::new(Mutex::new(cp020::ProviderState::with_baseline(
                Baseline::new(&[0x42; 32], EPOCH, BaselineConfig::default()),
            ))),
            session: None,
            dispatched: AtomicUsize::new(0),
        }
    }

    /// The baseline's own cursor naming `seq` of `scope` as the first entry not received.
    fn cursor(&self, scope: &Scope, seq: u64) -> String {
        self.state.lock().unwrap().baseline().cursor(scope, seq)
    }
}

impl RouteHandler for FedCp020 {
    fn dispatch(
        &self,
        role: nv_stx_mgmt_api::discovery::ProviderRole,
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
        crate::mgmt::cluster_dispatch::dispatch_on(&mut s, &CP020_DIGEST, role, request, relay)
    }
}

/// A cluster host whose verifier and racks routes share racks.rs's stand-in storage, with `cp020` as the racks
/// handler and the stream on [`fast`] clocks (racks.rs's `racks_host`, with the timing).
fn stream_host(d: &Path, tok: &IssuedToken, cp020: Arc<FedCp020>) -> (Arc<ClaimHost>, Arc<Seen>) {
    let answer = racks_storage(tok);
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(61).as_bytes()).unwrap(),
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
    let racks = RacksDispatch::new(cp020 as Arc<dyn RouteHandler>, scc).with_timing(fast());
    let h = ClaimHost::open(j, node(61), 1_762_400_000_000)
        .unwrap()
        .0
        .with_cluster_verifier(Some(Arc::new(verifier)))
        .with_racks_dispatch(Some(Arc::new(racks)));
    (Arc::new(h), seen)
}

fn events_of(body: &str) -> Vec<SseEvent> {
    SseParser::default().push(body.as_bytes())
}

fn baselines(events: &[SseEvent]) -> Vec<(String, serde_json::Value)> {
    events
        .iter()
        .filter(|e| e.event == "baseline")
        .map(|e| (e.id.clone().unwrap(), json(&e.data)))
        .collect()
}

fn open_streams(h: &ClaimHost) -> usize {
    h.racks_dispatch.as_ref().unwrap().streams.active()
}

/// S4.21 ALLOW: the caller's namespace (storage's ALLOW) gets a 200 `text/event-stream` with the flush headers;
/// `hello` first, naming the schema, the scope, the baseline epoch, the retained range and the 1 s period; then the
/// retained ring from its start as `baseline` events whose ids are the baseline's own cursors resuming after each (the
/// oracle), then `: ka` while idle until the bound closes it. One evaluate for the connection however many ticks.
/// A reconnect with `Last-Event-ID` = the first event's id resumes with exactly the second.
#[test]
fn s421_racks_stream_allow_hello_baselines_and_last_event_id_resumes() {
    let d = tmp("racks-stream-allow");
    let tok = access();
    let cp = Arc::new(FedCp020::up());
    let (h, seen) = stream_host(&d.0, &tok, Arc::clone(&cp));
    let bearer = format!("Bearer {}", tok.text());
    let (status, head, body) = ask_on(&h, Authority::Cluster, &stream_req(NS_A, &bearer, None));
    assert_eq!(status, 200, "{body}");
    for want in [
        "content-type: text/event-stream",
        "cache-control: no-store",
        "x-accel-buffering: no",
    ] {
        assert!(head.contains(want), "{want}: {head}");
    }
    assert!(
        !head.contains("content-length") && !head.contains("content-encoding"),
        "{head}"
    );
    let events = events_of(&body);
    assert_eq!(events[0].event, "hello", "{body}");
    assert_eq!(events[0].id, None);
    let hello = json(&events[0].data);
    assert_eq!(hello["schema"], "nvstx.racks.stream.v1");
    assert_eq!(hello["period_ms"], 1000);
    assert_eq!(hello["baseline_epoch"], format!("{EPOCH:016x}"));
    assert_eq!(hello["scope"]["namespace_id"], NS_A);
    assert_eq!(
        hello["scope"]["tenant_id"],
        TenantId::from_bytes(HOME_TENANT).unwrap().to_text()
    );
    assert_eq!(hello["retained"]["from_seq"], "1", "{hello}");
    let b = baselines(&events);
    assert!(b.len() >= 2, "{body}");
    // the catch-up from the ring's start, then every interval in order, none twice or skipped
    for (i, (_, view)) in b.iter().enumerate() {
        assert_eq!(view["seq"], (i + 1).to_string(), "{body}");
    }
    assert_eq!(
        (b[0].1["reporting"].clone(), b[1].1["reporting"].clone()),
        (serde_json::json!(1), serde_json::json!(1)),
        "the fed intervals"
    );
    // the oracle: each id is the baseline's own cursor naming the next interval as the first not received
    for (i, (id, _)) in b.iter().enumerate().take(b.len() - 1) {
        assert_eq!(
            *id,
            cp.cursor(&scope_a(), u64::try_from(i).unwrap() + 2),
            "event {i}"
        );
    }
    let ids: std::collections::BTreeSet<&String> = b.iter().map(|(id, _)| id).collect();
    assert_eq!(ids.len(), b.len(), "distinct ids");
    assert!(
        body.contains("\n: ka\n\n"),
        "an idle stream keeps alive: {body}"
    );
    assert!(
        cp.dispatched.load(Ordering::SeqCst) >= 3,
        "the connect and at least two ticks"
    );
    assert_eq!(evaluated(&seen).len(), 1, "one evaluate per connection");
    assert_eq!(open_streams(&h), 0, "the ended stream gave its place back");
    // resume after the first event
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &stream_req(NS_A, &bearer, Some(&b[0].0)),
    );
    assert_eq!(status, 200, "{body}");
    let events = events_of(&body);
    assert_eq!(events[0].event, "hello");
    let again = baselines(&events);
    assert!(again.len() >= b.len() - 1, "{body}");
    assert_eq!(again[0], b[1], "the second event first, id and view");
    for (i, (_, view)) in again.iter().enumerate() {
        assert_eq!(
            view["seq"],
            (i + 2).to_string(),
            "from interval 2 on: {body}"
        );
    }
    assert!(!events.iter().any(|e| e.event == "reset"));
    assert_eq!(
        evaluated(&seen).len(),
        2,
        "the reconnect is authorized again"
    );
}

/// S4.21: a cursor that is garbled, or a genuine cursor of another scope (a cursor is never authorization), gets
/// `hello` and one `reset` {reason, new_baseline_epoch, snapshot_required: true}, and the stream ends there: no
/// baseline event and no keepalive. PRESERVE: the scope's own genuine cursor resumes.
#[test]
fn s421_racks_stream_reset_ends_the_stream() {
    let d = tmp("racks-stream-reset");
    let tok = access();
    let cp = Arc::new(FedCp020::up());
    let (h, _) = stream_host(&d.0, &tok, Arc::clone(&cp));
    let bearer = format!("Bearer {}", tok.text());
    let foreign = cp.cursor(
        &Scope {
            tenant: HOME_TENANT,
            namespace: *NamespaceId::parse_text(NS_B).unwrap().as_bytes(),
        },
        1,
    );
    for last in ["garbage", foreign.as_str()] {
        let (status, _, body) = ask_on(
            &h,
            Authority::Cluster,
            &stream_req(NS_A, &bearer, Some(last)),
        );
        assert_eq!(status, 200, "{body}");
        let events = events_of(&body);
        let names: Vec<&str> = events.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(names, ["hello", "reset"], "{last}: {body}");
        assert_eq!(
            json(&events[1].data),
            serde_json::json!({"reason": "snapshot_required", "new_baseline_epoch": format!("{EPOCH:016x}"),
                               "snapshot_required": true})
        );
        assert!(
            !body.contains(": ka"),
            "the stream ended at the reset: {body}"
        );
    }
    assert_eq!(open_streams(&h), 0);
    // PRESERVE
    let own = cp.cursor(&scope_a(), 2);
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &stream_req(NS_A, &bearer, Some(&own)),
    );
    assert_eq!(status, 200, "{body}");
    let b = baselines(&events_of(&body));
    assert!(!b.is_empty(), "{body}");
    assert_eq!(b[0].1["seq"], "2", "{body}");
}

/// S4.21 DENY: a namespace storage conceals is the 404 of an unknown route, with no stream opened and nothing
/// dispatched to CP-020, and a `Last-Event-ID` (even the allowed namespace's genuine cursor) changes nothing; on
/// `agent.mgmt` the row is misdirected (421) before anything is evaluated. PRESERVE: the caller's namespace streams.
#[test]
fn s421_racks_stream_deny_concealed_or_misdirected_opens_nothing() {
    let d = tmp("racks-stream-deny");
    let tok = access();
    let cp = Arc::new(FedCp020::up());
    let (h, seen) = stream_host(&d.0, &tok, Arc::clone(&cp));
    let bearer = format!("Bearer {}", tok.text());
    let a_cursor = cp.cursor(&scope_a(), 1);
    for last in [None, Some(a_cursor.as_str())] {
        let (status, head, body) = ask_on(&h, Authority::Cluster, &stream_req(NS_B, &bearer, last));
        assert_eq!(status, 404, "{body}");
        assert!(!head.contains("text/event-stream"), "{head}");
        assert!(!body.contains("event:"), "{body}");
    }
    assert!(
        evaluated(&seen)
            .iter()
            .all(|r| r.namespace == NamespaceId::parse_text(NS_B).unwrap())
    );
    claim(&h, "admin");
    let admin = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask_on(&h, Authority::Node, &stream_req(NS_A, &admin, None));
    assert_eq!(
        (status, detail(&body).as_str()),
        (421, "MGT_AUTHORITY_MISMATCH"),
        "{body}"
    );
    assert_eq!(
        evaluated(&seen).len(),
        2,
        "the misdirected request evaluated nothing"
    );
    assert_eq!(
        cp.dispatched.load(Ordering::SeqCst),
        0,
        "nothing reached CP-020"
    );
    assert_eq!(open_streams(&h), 0);
    // PRESERVE
    let (status, _, body) = ask_on(&h, Authority::Cluster, &stream_req(NS_A, &bearer, None));
    assert_eq!(status, 200, "{body}");
    assert!(baselines(&events_of(&body)).len() >= 2, "{body}");
}

/// S4.21: with CP-020 down an allowed stream is 503 `EXT_PROVIDER_UNAVAILABLE` before any head, after its evaluate,
/// and holds no stream place; a concealed one is still the 404.
#[test]
fn s421_racks_stream_with_cp020_down_is_503() {
    let d = tmp("racks-stream-down");
    let tok = access();
    let cp = Arc::new(FedCp020::down());
    let (h, seen) = stream_host(&d.0, &tok, Arc::clone(&cp));
    let bearer = format!("Bearer {}", tok.text());
    let (status, head, body) = ask_on(&h, Authority::Cluster, &stream_req(NS_A, &bearer, None));
    assert_eq!(
        (status, detail(&body).as_str()),
        (503, "EXT_PROVIDER_UNAVAILABLE"),
        "{body}"
    );
    assert!(!head.contains("text/event-stream"), "{head}");
    assert_eq!(evaluated(&seen).len(), 1);
    assert_eq!(open_streams(&h), 0);
    let (status, _, body) = ask_on(&h, Authority::Cluster, &stream_req(NS_B, &bearer, None));
    assert_eq!(status, 404, "{body}");
    assert_eq!(
        cp.dispatched.load(Ordering::SeqCst),
        1,
        "only the allowed request was dispatched"
    );
}
