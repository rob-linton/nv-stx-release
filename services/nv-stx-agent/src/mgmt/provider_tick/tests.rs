//! S4.20 P1b-2b: the host-driven provider tick's grant, relay, dispatch and scheduler.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, NestedAnswer, NestedRequest, ProviderExpectation, Timeouts,
};
use nv_stx_mgmt_api::dispatch::{
    self, DispatchRequest, DispatchResponse, IdempotencyBinding, ScopeKind, ScopeRef,
};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, HandlerRole, ProviderOrigin};
use nv_stx_package::extension::manifest::TICK_CAPABILITIES;
use nv_stx_provider_sdk::nvpv::{
    self, HandlerResult, ProviderHello, Requester, Session, TickContext,
};
use nv_stx_types::id::{NodeId, RequestId};
use serde_json::json;

use super::*;
use crate::mgmt::cluster_session::{SccFailure, StorageScc};

const DIGEST: [u8; 32] = [0x5A; 32];
const CP023: &str = "cp-023";

fn node() -> NodeId {
    NodeId::from_bytes([3; 16]).unwrap()
}

fn rid() -> RequestId {
    crate::mgmt::listener::mint_request_id().unwrap()
}

/// One recorded forward: the role, the request ID, the bytes and the origin.
type Forward = (HandlerRole, [u8; 16], Vec<u8>, ProviderOrigin);

/// Storage's stand-in: records each forward and answers 200.
#[derive(Default)]
struct Storage {
    forwards: Mutex<Vec<Forward>>,
}

impl StorageScc for Storage {
    fn dispatch(
        &self,
        _handler: HandlerRole,
        _request: &DispatchRequest,
    ) -> Result<DispatchResponse, SccFailure> {
        panic!("a tick never dispatches under the host's origin")
    }
    fn forward(
        &self,
        handler: HandlerRole,
        id: &[u8; 16],
        encoded: &[u8],
        origin: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure> {
        self.forwards
            .lock()
            .unwrap()
            .push((handler, *id, encoded.to_vec(), origin));
        Ok(DispatchResponse {
            status: 200,
            body: b"{\"pages\":[]}".to_vec(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }
}

fn chain() -> Vec<ScopeRef> {
    vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: vec![0x11; 16],
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: vec![0x22; 16],
        },
    ]
}

/// The provider's nested request inside `tick`, as P1b-3's CP-023 will build it: the tick's request ID, principal and
/// deadline, no field 3, 9 or 14, a `[Tenant, Namespace]` chain.
fn nested_of(tick: &DispatchRequest, operation: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: tick.request_id.clone(),
        operation: operation.into(),
        principal: tick.principal.clone(),
        target_chain: chain(),
        body: b"{}".to_vec(),
        deadline_unix_ms: tick.deadline_unix_ms,
        ..DispatchRequest::default()
    }
}

fn tick() -> DispatchRequest {
    tick_request(&rid(), tick_principal(CP023, &DIGEST, node()), &Lent::new())
}

/// Runs `nested` through the relay of `tick` under `grant`.
fn relay_one(
    storage: &Storage,
    grant: &BTreeSet<String>,
    tick: &DispatchRequest,
    nested: &[u8],
    method: u16,
) -> NestedAnswer {
    let own = OwnTick::of(tick);
    let mut relay = tick_relay(storage, CP023, grant, &own);
    let ids = DispatchIds::new(
        nv_stx_errors::ReconcileRef::Operation { operation_id: 7 },
        [0; 32],
    )
    .unwrap();
    relay(
        &DIGEST,
        NestedRequest {
            family: 0,
            method,
            body: nested,
            deadline: Duration::from_secs(4),
            ids,
        },
    )
}

fn granted(ops: &[&str]) -> BTreeSet<String> {
    ops.iter().map(|s| (*s).to_owned()).collect()
}

#[track_caller]
fn denied(a: &NestedAnswer) {
    assert!(
        matches!(a, NestedAnswer::Respond(Err(c)) if *c == CAPABILITY_DENIED),
        "{a:?}"
    );
}

#[test]
fn s420_p1b2b_capability_denied_is_the_registered_ext_code() {
    assert_eq!(
        nv_stx_errors::ext::EXT_CAPABILITY_DENIED.name(),
        Some(CAPABILITY_DENIED)
    );
    // nv-stx6's (1)c: a tick lists 0x0101 alone
    assert_eq!(TICK_HOST_METHODS, [dispatch::METHOD_METADATA_DISPATCH]);
}

/// ALLOW (nv-stx6's (B), condition 1): a tick's nested `outbox.consumer_read` under the tick's own principal and request
/// ID is relayed byte for byte to storage's Metadata role, origin `(0x0101, cp-023, the release digest)`.
#[test]
fn s420_p1b2b_relay_allows_a_ticks_granted_consumer_read() {
    let storage = Storage::default();
    let t = tick();
    let body = nested_of(&t, "outbox.consumer_read").encode_to_vec();
    let a = relay_one(
        &storage,
        &granted(&TICK_CAPABILITIES),
        &t,
        &body,
        METHOD_METADATA_DISPATCH,
    );
    assert!(matches!(a, NestedAnswer::Respond(Ok(_))), "{a:?}");
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 1);
    let (role, id, bytes, origin) = &f[0];
    assert_eq!(*role, HandlerRole::Metadata);
    assert_eq!(id.as_slice(), t.request_id.as_slice());
    assert_eq!(bytes, &body);
    assert_eq!(
        *origin,
        ProviderOrigin {
            provider_code: HOST_METHOD_METADATA_DISPATCH,
            provider: CP023.into(),
            release_digest: DIGEST.to_vec(),
            route_operation: String::new(),
        }
    );
}

/// ALLOW (S4.20 P1b-3b): cp-023's ceiling row grants `records.read` when declared, and the relay forwards it; an
/// installation that does not declare it is refused it, with nothing forwarded.
#[test]
fn s420_p1b3b_the_ceiling_grants_a_declared_records_read() {
    assert!(TICK_CAPABILITIES.contains(&"records.read"));
    let declared: BTreeSet<&str> = ["records.read"].into_iter().collect();
    let g = grant(CP023, &declared, &TICK_CEILING);
    assert_eq!(g, granted(&["records.read"]));
    let t = tick();
    let body = nested_of(&t, "records.read").encode_to_vec();
    let storage = Storage::default();
    assert!(matches!(
        relay_one(&storage, &g, &t, &body, METHOD_METADATA_DISPATCH),
        NestedAnswer::Respond(Ok(_))
    ));
    assert_eq!(storage.forwards.lock().unwrap().len(), 1);
    let without = grant(
        CP023,
        &["records.commit"].into_iter().collect(),
        &TICK_CEILING,
    );
    let storage = Storage::default();
    denied(&relay_one(
        &storage,
        &without,
        &t,
        &body,
        METHOD_METADATA_DISPATCH,
    ));
    assert!(storage.forwards.lock().unwrap().is_empty());
}

/// DENY (nv-stx6's (1)c): an operation the manifest did not declare is refused `EXT_CAPABILITY_DENIED` and nothing is
/// forwarded; the declared one next to it still passes.
#[test]
fn s420_p1b2b_relay_denies_a_ticks_undeclared_op() {
    let storage = Storage::default();
    let declared: BTreeSet<&str> = ["outbox.consumer_read"].into_iter().collect();
    let g = grant(CP023, &declared, &TICK_CEILING);
    assert_eq!(g, granted(&["outbox.consumer_read"]));
    let t = tick();
    for op in ["records.commit", "outbox.consumer_ack"] {
        let body = nested_of(&t, op).encode_to_vec();
        denied(&relay_one(
            &storage,
            &g,
            &t,
            &body,
            METHOD_METADATA_DISPATCH,
        ));
    }
    assert!(storage.forwards.lock().unwrap().is_empty());
    let body = nested_of(&t, "outbox.consumer_read").encode_to_vec();
    assert!(matches!(
        relay_one(&storage, &g, &t, &body, METHOD_METADATA_DISPATCH),
        NestedAnswer::Respond(Ok(_))
    ));
}

/// DENY (nv-stx6's (B)): a capability the manifest declares but the installation's ceiling does not grant is refused;
/// an instance with no ceiling row is granted nothing whatever it declares.
#[test]
fn s420_p1b2b_relay_denies_a_declared_but_ungranted_capability() {
    let storage = Storage::default();
    let declared: BTreeSet<&str> = ["outbox.consumer_read", "outbox.consumer_ack"]
        .into_iter()
        .collect();
    let narrow = [CeilingRow {
        instance: CP023,
        capabilities: &["outbox.consumer_read"],
        lend: &[],
    }];
    let g = grant(CP023, &declared, &narrow);
    assert_eq!(g, granted(&["outbox.consumer_read"]));
    let t = tick();
    let body = nested_of(&t, "outbox.consumer_ack").encode_to_vec();
    denied(&relay_one(
        &storage,
        &g,
        &t,
        &body,
        METHOD_METADATA_DISPATCH,
    ));
    assert!(storage.forwards.lock().unwrap().is_empty());
    let all: BTreeSet<&str> = TICK_CAPABILITIES.into_iter().collect();
    assert!(grant("cp-005", &all, &TICK_CEILING).is_empty());
    assert_eq!(
        grant(CP023, &all, &TICK_CEILING),
        granted(&TICK_CAPABILITIES)
    );
}

/// DENY (condition 1): a tick's nested call to a tenant-scoped operation outside the set (another family's write, a
/// tenant read) is refused `EXT_CAPABILITY_DENIED`; a nested request that acts as anyone but the tick's own principal
/// (a tenant-home principal, an idempotency binding, an authority, another request ID) is a protocol violation; and a
/// nested request on another host method is one too. Nothing is forwarded.
#[test]
fn s420_p1b2b_relay_denies_tenant_scoped_ops_and_other_callers() {
    let storage = Storage::default();
    let g = granted(&TICK_CAPABILITIES);
    let t = tick();
    for op in [
        "metadata.namespace_security_profile.update",
        "tenants.limits.update",
        "tenants.limits.get",
        "metadata.backup_policy.get",
    ] {
        let body = nested_of(&t, op).encode_to_vec();
        denied(&relay_one(
            &storage,
            &g,
            &t,
            &body,
            METHOD_METADATA_DISPATCH,
        ));
    }
    let mut tenant_home = nested_of(&t, "outbox.consumer_read");
    tenant_home.principal.as_mut().unwrap().home_tenant_id = vec![0x11; 16];
    let mut keyed = nested_of(&t, "records.commit");
    keyed.idempotency = Some(IdempotencyBinding {
        key_fingerprint: vec![1; 8],
        binding_digest: vec![2; 32],
        ..IdempotencyBinding::default()
    });
    let mut authority = nested_of(&t, "records.commit");
    authority.authority = t.principal.as_ref().unwrap().authority.clone();
    let mut other_id = nested_of(&t, "records.commit");
    other_id.request_id = rid().as_bytes().to_vec();
    let mut generation = nested_of(&t, "records.commit");
    generation.principal_state_generation = 3;
    for n in [tenant_home, keyed, authority, other_id, generation] {
        let a = relay_one(
            &storage,
            &g,
            &t,
            &n.encode_to_vec(),
            METHOD_METADATA_DISPATCH,
        );
        assert!(matches!(a, NestedAnswer::Violation(_)), "{a:?}");
    }
    let body = nested_of(&t, "outbox.consumer_read").encode_to_vec();
    let a = relay_one(&storage, &g, &t, &body, dispatch::METHOD_REPOSITORY_GET);
    assert!(matches!(a, NestedAnswer::Violation(_)), "{a:?}");
    assert!(storage.forwards.lock().unwrap().is_empty());
}

/// The tick's body (nv-stx6's (1)b, condition 1): a `provider.tick` request whose principal is the instance's own
/// service identity with no tenant home, at node authority, with no chain and no idempotency binding; it passes the
/// dispatch checks; the principal is stable per instance and differs between instances.
#[test]
fn s420_p1b2b_the_tick_principal_is_the_instances_own_service_identity() {
    let t = tick();
    dispatch::check_request(&t).unwrap();
    assert_eq!(t.operation, dispatch::OPERATION_PROVIDER_TICK);
    assert!(t.target_chain.is_empty() && t.idempotency.is_none() && t.authority.is_none());
    let p = t.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(
        p.kind,
        nv_stx_types::principal::PrincipalKind::ServiceIdentity
    );
    assert_eq!(p.home, nv_stx_types::principal::PrincipalHome::System);
    assert_eq!(
        p.authority,
        nv_stx_types::principal::AuthorityScope::Node(node())
    );
    let again = tick_principal(CP023, &DIGEST, node());
    assert_eq!(
        again.principal_id,
        t.principal.as_ref().unwrap().principal_id
    );
    assert_ne!(
        tick_principal("cp-005", &DIGEST, node()).principal_id,
        again.principal_id
    );
}

fn manifest(ext_tick: Option<(u32, &[&str])>) -> Vec<u8> {
    let mut ext = json!({"class": "product-service"});
    if let Some((t, caps)) = ext_tick {
        ext = serde_json::from_slice(
            &std::fs::read(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
                    "../../schemas/records/fixtures/ext/package-manifest/valid/product-service-provider-process.json",
                ),
            )
            .unwrap(),
        )
        .map(|v: serde_json::Value| v["extension"].clone())
        .unwrap();
        ext["tick_s"] = json!(t);
        ext["tick_capabilities"] = json!(
            caps.iter()
                .map(|n| json!({"name": n, "version": "1", "reason": "r"}))
                .collect::<Vec<_>>()
        );
    }
    let v = if ext_tick.is_some() {
        json!({"artifact_kind": "provider", "extension": ext})
    } else {
        json!({"artifact_kind": "provider"})
    };
    nv_stx_package::json::jcs(&v).unwrap()
}

/// The plan source: a release manifest declaring `tick_s` 60 and the four capabilities gives CP-023 all four; a manifest
/// that is not the running release's is refused; one with no tick or no grant gives no plan.
#[test]
fn s420_p1b2b_the_plan_is_the_running_releases_tick_and_its_grant() {
    let bytes = manifest(Some((60, &TICK_CAPABILITIES)));
    let digest = *nv_stx_package::artifact_digest(&bytes).as_bytes();
    let plan = plan_from_manifest(CP023, &bytes, &digest, &TICK_CEILING)
        .unwrap()
        .unwrap();
    assert_eq!(plan.tick_s, 60);
    assert_eq!(plan.grant, granted(&TICK_CAPABILITIES));
    assert!(plan_from_manifest(CP023, &bytes, &DIGEST, &TICK_CEILING).is_err());
    assert_eq!(
        plan_from_manifest("cp-005", &bytes, &digest, &TICK_CEILING),
        Ok(None)
    );
    let none = manifest(None);
    let d = *nv_stx_package::artifact_digest(&none).as_bytes();
    assert_eq!(
        plan_from_manifest(CP023, &none, &d, &TICK_CEILING),
        Ok(None)
    );
}

/// ±10% jitter (condition 4) and a deadline below every jittered period, at most 30 units.
#[test]
fn s420_p1b2b_jitter_stays_within_ten_percent_and_the_deadline_below_the_period() {
    let unit = Duration::from_secs(1);
    for tick_s in [5, 6, 37, 60, 300, 3600] {
        let base = unit * tick_s;
        let lo = jittered(unit, tick_s, 0);
        let hi = jittered(unit, tick_s, u32::MAX);
        assert_eq!(lo, base * 9 / 10, "{tick_s}");
        assert_eq!(hi, base * 11 / 10, "{tick_s}");
        let mut draw = os_draw();
        for _ in 0..200 {
            let j = jittered(unit, tick_s, draw());
            assert!(j >= lo && j <= hi, "{tick_s}: {j:?}");
        }
        let d = deadline_for(unit, tick_s);
        assert!(d < lo, "{tick_s}: deadline {d:?} not below {lo:?}");
        assert!(d <= Duration::from_secs(30));
        assert_eq!(d, (base * 8 / 10).min(Duration::from_secs(30)));
    }
}

// ---- the scheduler, over a fake host and a short time unit

/// The supervised providers' stand-in: eligibility and plan as set, each tick recorded and held for `hold`.
struct FakeHost {
    eligible: Mutex<Option<[u8; 32]>>,
    plan: Option<TickPlan>,
    hold: Duration,
    outcome: TickOutcome,
    in_flight: AtomicBool,
    overlapped: AtomicBool,
    sent: Mutex<Vec<(Instant, DispatchRequest, Duration)>>,
}

impl FakeHost {
    fn new(hold: Duration, outcome: TickOutcome) -> Arc<Self> {
        Arc::new(Self {
            eligible: Mutex::new(Some(DIGEST)),
            plan: Some(TickPlan {
                tick_s: 5,
                grant: granted(&TICK_CAPABILITIES),
                lend: lend_of(CP023, &TICK_CEILING),
            }),
            hold,
            outcome,
            in_flight: AtomicBool::new(false),
            overlapped: AtomicBool::new(false),
            sent: Mutex::new(Vec::new()),
        })
    }
}

impl TickHost for FakeHost {
    fn eligible(&self, _instance: &str) -> Option<[u8; 32]> {
        *self.eligible.lock().unwrap()
    }
    fn plan(
        &self,
        _instance: &'static str,
        _digest: &[u8; 32],
    ) -> Result<Option<TickPlan>, String> {
        Ok(self.plan.clone())
    }
    fn send(
        &self,
        _instance: &'static str,
        request: &DispatchRequest,
        deadline: Duration,
        _relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> TickOutcome {
        if self.in_flight.swap(true, Ordering::SeqCst) {
            self.overlapped.store(true, Ordering::SeqCst);
        }
        self.sent
            .lock()
            .unwrap()
            .push((Instant::now(), request.clone(), deadline));
        thread::sleep(self.hold);
        self.in_flight.store(false, Ordering::SeqCst);
        self.outcome
    }
}

const UNIT: Duration = Duration::from_millis(10);

/// Runs a schedule over `host` (unit 10 ms, so `tick_s` 5 is a 45-55 ms period) for `for_` and returns its counters.
fn run_for(host: &Arc<FakeHost>, for_: Duration) -> Arc<TickCounters> {
    let counters = Arc::new(TickCounters::default());
    let schedule = TickSchedule {
        instance: CP023,
        unit: UNIT,
        poll: Duration::from_millis(5),
        storage: Arc::new(Storage::default()),
        node: node(),
        counters: Arc::clone(&counters),
        draw: os_draw(),
        mint: Box::new(crate::mgmt::listener::mint_request_id),
        lend_draw: Box::new(os_lend),
    };
    let stop = Arc::new(TickStop::default());
    let weak = Arc::downgrade(host);
    let s = Arc::clone(&stop);
    let t = thread::spawn(move || schedule.run(&weak, &s));
    thread::sleep(for_);
    stop.signal();
    t.join().unwrap();
    counters
}

/// Condition 4, nv-stx6's (1)d: ticks never overlap; a tick slower than the period skips the next slot(s), counted.
#[test]
fn s420_p1b2b_scheduler_never_overlaps_and_counts_a_skip() {
    let host = FakeHost::new(Duration::from_millis(130), TickOutcome::Done);
    let counters = run_for(&host, Duration::from_millis(700));
    assert!(!host.overlapped.load(Ordering::SeqCst));
    let sent = host.sent.lock().unwrap();
    assert!(sent.len() >= 2, "{}", sent.len());
    assert!(counters.skipped.load(Ordering::SeqCst) >= 1);
    for w in sent.windows(2) {
        assert!(w[1].0 - w[0].0 >= Duration::from_millis(130));
    }
}

/// Condition 4: a tick cancelled at its deadline is counted; the deadline it is sent with is `0.8·tick_s`.
#[test]
fn s420_p1b2b_scheduler_counts_a_deadline_cancel() {
    let host = FakeHost::new(Duration::ZERO, TickOutcome::Cancelled);
    let counters = run_for(&host, Duration::from_millis(300));
    let sent = host.sent.lock().unwrap();
    assert!(!sent.is_empty());
    assert_eq!(counters.cancelled.load(Ordering::SeqCst), sent.len() as u64);
    assert!(sent.iter().all(|(_, _, d)| *d == UNIT * 4));
}

/// nv-stx6's (1)d, condition 4: no tick while the provider is not running (or draining, or held); none queued while it
/// was down, and the first after it comes up is a jittered period later (no catch-up burst).
#[test]
fn s420_p1b2b_scheduler_skips_a_provider_that_is_not_running() {
    let host = FakeHost::new(Duration::ZERO, TickOutcome::Done);
    *host.eligible.lock().unwrap() = None;
    let counters = Arc::new(TickCounters::default());
    let schedule = TickSchedule {
        instance: CP023,
        unit: UNIT,
        poll: Duration::from_millis(5),
        storage: Arc::new(Storage::default()),
        node: node(),
        counters: Arc::clone(&counters),
        draw: os_draw(),
        mint: Box::new(crate::mgmt::listener::mint_request_id),
        lend_draw: Box::new(os_lend),
    };
    let stop = Arc::new(TickStop::default());
    let (weak, s) = (Arc::downgrade(&host), Arc::clone(&stop));
    let t = thread::spawn(move || schedule.run(&weak, &s));
    thread::sleep(Duration::from_millis(300));
    assert!(host.sent.lock().unwrap().is_empty());
    let up = Instant::now();
    *host.eligible.lock().unwrap() = Some(DIGEST);
    thread::sleep(Duration::from_millis(200));
    stop.signal();
    t.join().unwrap();
    let sent = host.sent.lock().unwrap();
    assert!(!sent.is_empty());
    assert!(sent[0].0 - up >= UNIT * 5 * 9 / 10, "{:?}", sent[0].0 - up);
    assert!(sent.len() <= 5, "a burst: {}", sent.len());
}

/// Condition 5: every tick has a fresh request ID; each tick request carries the instance's principal.
#[test]
fn s420_p1b2b_scheduler_mints_a_fresh_request_id_per_tick() {
    let host = FakeHost::new(Duration::ZERO, TickOutcome::Done);
    run_for(&host, Duration::from_millis(400));
    let sent = host.sent.lock().unwrap();
    assert!(sent.len() >= 3, "{}", sent.len());
    let ids: BTreeSet<Vec<u8>> = sent.iter().map(|(_, r, _)| r.request_id.clone()).collect();
    assert_eq!(ids.len(), sent.len());
    let p = tick_principal(CP023, &DIGEST, node());
    assert!(sent.iter().all(|(_, r, _)| r.principal.as_ref() == Some(&p)
        && r.operation == dispatch::OPERATION_PROVIDER_TICK));
}

// ---- the tick on a real nvpv/1 session, the provider played by the SDK's serve loop

/// A provider whose tick holds for `hold`, then makes one nested `0x0101` of `op` as the tick's caller.
struct Provider {
    hold: Duration,
    op: &'static str,
}

impl Session for Provider {
    fn dispatch(&mut self, _f: u16, _m: u16, _b: &[u8]) -> HandlerResult {
        Err("ERR_UNSUPPORTED")
    }
    fn config_apply(&mut self, _family: u16, _generation: u64, _body: &[u8]) {}
    fn tick(&mut self, ctx: &TickContext<'_>, requester: &Requester) -> HandlerResult {
        let tick = DispatchRequest::decode(ctx.body).map_err(|_| "ERR_MALFORMED_MESSAGE")?;
        thread::sleep(self.hold);
        let nested = nested_of(&tick, self.op).encode_to_vec();
        match requester.request(ctx.family, 0x0101, &nested, Duration::from_secs(5)) {
            Ok(r) if r.status.is_empty() => Ok(r.body),
            Ok(r) if r.status == CAPABILITY_DENIED => Err(CAPABILITY_DENIED),
            _ => Err("ERR_INTERNAL"),
        }
    }
}

/// A host session to a provider served on a thread.
fn session_with(p: Provider) -> (HostSession, thread::JoinHandle<()>) {
    let (mut a, b) = UnixStream::pair().unwrap();
    let provider = thread::spawn(move || {
        let hello = ProviderHello {
            release_digest: DIGEST,
            families: vec![(dispatch::FAMILY_ID.into(), dispatch::FAMILY_MAJOR, 0)],
            service_identity_ref: "svc:cp-023".into(),
        };
        let requester = Requester::new();
        let mut p = p;
        let _ = nvpv::serve_session(&mut a, &hello, None, &mut p, &requester);
    });
    let expect = ProviderExpectation {
        admitted_digest: DIGEST,
        families: vec![FamilyRef {
            id: dispatch::FAMILY_ID.into(),
            major: dispatch::FAMILY_MAJOR,
        }],
        peer_uid: None,
    };
    (
        HostSession::handshake(b, &expect, Timeouts::default()).unwrap(),
        provider,
    )
}

/// ALLOW, both ends real: the tick goes out as `METHOD_TICK`, the provider's nested `outbox.consumer_read` inside it is
/// relayed to storage, and the tick completes. DENY on the same path: a nested `tenants.limits.update` is answered
/// `EXT_CAPABILITY_DENIED` and nothing reaches storage.
#[test]
fn s420_p1b2b_a_tick_on_a_real_session_relays_its_granted_nested_read() {
    let storage = Storage::default();
    let g = granted(&TICK_CAPABILITIES);
    let (mut s, provider) = session_with(Provider {
        hold: Duration::ZERO,
        op: "outbox.consumer_read",
    });
    let t = tick();
    let own = OwnTick::of(&t);
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    assert_eq!(
        send_on(&mut s, &DIGEST, &t, Duration::from_secs(4), &mut relay),
        TickOutcome::Done
    );
    assert_eq!(storage.forwards.lock().unwrap().len(), 1);
    let _ = s.shutdown(Duration::from_secs(5));
    provider.join().unwrap();

    let storage = Storage::default();
    let (mut s, provider) = session_with(Provider {
        hold: Duration::ZERO,
        op: "tenants.limits.update",
    });
    let t = tick();
    let own = OwnTick::of(&t);
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    assert_eq!(
        send_on(&mut s, &DIGEST, &t, Duration::from_secs(4), &mut relay),
        TickOutcome::Refused(nv_stx_errors::ext::EXT_CAPABILITY_DENIED)
    );
    assert!(storage.forwards.lock().unwrap().is_empty());
    let _ = s.shutdown(Duration::from_secs(5));
    provider.join().unwrap();
}

/// Condition 4, both ends real: a tick still running at its deadline is cancelled (the host stops waiting at the
/// deadline, not when the provider finishes), the session is closed, and the next tick on it sends nothing.
#[test]
fn s420_p1b2b_a_tick_past_its_deadline_is_cancelled_and_the_session_closed() {
    let storage = Storage::default();
    let g = granted(&TICK_CAPABILITIES);
    let (mut s, provider) = session_with(Provider {
        hold: Duration::from_millis(800),
        op: "outbox.consumer_read",
    });
    let t = tick();
    let own = OwnTick::of(&t);
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let started = Instant::now();
    assert_eq!(
        send_on(&mut s, &DIGEST, &t, Duration::from_millis(150), &mut relay),
        TickOutcome::Cancelled
    );
    assert!(
        started.elapsed() < Duration::from_millis(700),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        send_on(&mut s, &DIGEST, &tick(), Duration::from_secs(1), &mut relay),
        TickOutcome::NotSent
    );
    drop(s);
    provider.join().unwrap();
    assert!(storage.forwards.lock().unwrap().is_empty());
}

// ---- S4.20 P1b-3b2: the lent GapRecordIds

/// The lent IDs of `request`'s body, per kind.
fn lent_of(request: &DispatchRequest) -> Vec<(u16, Vec<[u8; 16]>)> {
    let b: TickBody = serde_json::from_slice(&request.body).unwrap();
    b.lent_ids
        .into_iter()
        .map(|l| {
            let ids = l
                .ids
                .iter()
                .map(|h| <[u8; 16]>::try_from(unhex(h).unwrap()).unwrap())
                .collect();
            (l.kind, ids)
        })
        .collect()
}

/// A nested `records.commit` inside `tick` whose one write is a family-0x1A row keyed by `gap_id`.
fn gap_commit(tick: &DispatchRequest, gap_id: [u8; 16]) -> Vec<u8> {
    gap_commit_in(tick, [0x22; 16], gap_id)
}

/// [`gap_commit`] for namespace `ns`.
fn gap_commit_in(tick: &DispatchRequest, ns: [u8; 16], gap_id: [u8; 16]) -> Vec<u8> {
    let mut k = nv_stx_metadata::key::KeyBuf::administrative(
        nv_stx_metadata::key::AdminScope::Tenant([0x11; 16]),
        0x1A,
    )
    .unwrap();
    k.id(&ns).unwrap().id(&gap_id).unwrap();
    let body = json!({"writes": [{"family": 0x1A, "key": hex(&k.finish().unwrap()), "value": "00", "kind": "insert"}]});
    let mut n = nested_of(tick, "records.commit");
    n.body = serde_json::to_vec(&body).unwrap();
    n.encode_to_vec()
}

/// One tick of cp-023's ceiling row, drawn by the production lend draw.
fn lending_tick() -> (DispatchRequest, Lent) {
    let lent = draw_lent(lend_of(CP023, &TICK_CEILING), &mut os_lend).unwrap();
    let t = tick_request(&rid(), tick_principal(CP023, &DIGEST, node()), &lent);
    (t, lent)
}

/// nv-stx's SEAM-02/01 YES: cp-023's static row lends exactly 16 IDs of kind 0x009B (GapRecordId) and (S4.20 P2-5,
/// nv-stx6's Q8 (1), nv-stx's Q8b) 16 of kind 0x009C (UsageCorrectionId) per tick, drawn by the agent's kernel; each
/// tick the scheduler sends carries 16 fresh, distinct, non-zero ones of each kind in its body, and two ticks carry
/// disjoint batches (never re-lent).
#[test]
fn s420_p1b3b2_a_tick_carries_sixteen_fresh_lent_gap_ids_and_two_ticks_disjoint_ones() {
    assert_eq!(
        lend_of(CP023, &TICK_CEILING),
        &[
            Lend {
                kind: 0x009B,
                count: 16,
                family: 0x1A,
                component: "gap_id",
            },
            Lend {
                kind: 0x009C,
                count: 16,
                family: 0x1B,
                component: "correction_id",
            },
            // (S4.20 P5a c3; XO ruling 24 Nov (0x009A tick lend, ≤4))
            Lend {
                kind: 0x009A,
                count: 4,
                family: 0x1E,
                component: "doc_id",
            }
        ]
    );
    let host = FakeHost::new(Duration::ZERO, TickOutcome::Done);
    run_for(&host, Duration::from_millis(400));
    let sent = host.sent.lock().unwrap();
    assert!(sent.len() >= 2, "{}", sent.len());
    let mut seen: BTreeSet<[u8; 16]> = BTreeSet::new();
    for (_, r, _) in sent.iter() {
        let lent = lent_of(r);
        assert_eq!(
            lent.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            [0x009B, 0x009C, 0x009A]
        );
        for (kind, ids) in &lent {
            assert_eq!(ids.len(), if *kind == 0x009A { 4 } else { 16 });
            for id in ids {
                assert_ne!(id, &[0u8; 16]);
                assert!(seen.insert(*id), "an ID lent twice");
            }
        }
    }
    assert_eq!(seen.len(), (2 * 16 + 4) * sent.len());
}

/// A provider without a lend row (no ceiling row, or a row with an empty lend set) is lent nothing: its tick body
/// carries no IDs.
#[test]
fn s420_p1b3b2_a_provider_without_a_lend_row_gets_none() {
    assert!(lend_of("cp-005", &TICK_CEILING).is_empty());
    let lent = draw_lent(lend_of("cp-005", &TICK_CEILING), &mut os_lend).unwrap();
    assert!(lent.is_empty());
    let t = tick_request(&rid(), tick_principal("cp-005", &DIGEST, node()), &lent);
    assert!(t.body.is_empty());
    let narrow = [CeilingRow {
        instance: CP023,
        capabilities: &TICK_CAPABILITIES,
        lend: &[],
    }];
    let bytes = manifest(Some((60, &TICK_CAPABILITIES)));
    let digest = *nv_stx_package::artifact_digest(&bytes).as_bytes();
    let plan = plan_from_manifest(CP023, &bytes, &digest, &narrow)
        .unwrap()
        .unwrap();
    assert!(plan.lend.is_empty());
    let full = plan_from_manifest(CP023, &bytes, &digest, &TICK_CEILING)
        .unwrap()
        .unwrap();
    assert_eq!(full.lend, lend_of(CP023, &TICK_CEILING));
    // a kind outside the agent marker's set is never drawn
    assert_eq!(os_lend(0x0090), None);
    assert_eq!(os_lend(0x009D), None);
    assert!(os_lend(0x009B).is_some());
    assert!(os_lend(0x009C).is_some());
}

/// DENY (nv-stx6's lent_ids (1)): a nested commit whose 0x1A write carries a gap ID this tick did not lend (a
/// fabricated one, or one the previous tick lent) is refused `EXT_CAPABILITY_DENIED` and nothing is forwarded. ALLOW: a
/// commit with an ID lent in this tick is relayed.
#[test]
fn s420_p1b3b2_the_relay_refuses_a_foreign_or_stale_gap_id_and_passes_a_lent_one() {
    let g = granted(&TICK_CAPABILITIES);
    let (_, previous_lent) = lending_tick();
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    fn nested(body: &[u8]) -> NestedRequest<'_> {
        NestedRequest {
            family: 0,
            method: METHOD_METADATA_DISPATCH,
            body,
            deadline: Duration::from_secs(4),
            ids: DispatchIds::new(
                nv_stx_errors::ReconcileRef::Operation { operation_id: 7 },
                [0; 32],
            )
            .unwrap(),
        }
    }
    let stale = previous_lent[0].1[0];
    assert!(!lent[0].1.contains(&stale));
    let storage = Storage::default();
    {
        let mut relay = tick_relay(&storage, CP023, &g, &own);
        for id in [[0x77; 16], stale] {
            denied(&relay(&DIGEST, nested(&gap_commit(&t, id))));
        }
    }
    assert!(storage.forwards.lock().unwrap().is_empty());
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let ok = gap_commit(&t, lent[0].1[5]);
    assert!(matches!(
        relay(&DIGEST, nested(&ok)),
        NestedAnswer::Respond(Ok(_))
    ));
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].2, ok);
}

// ---- S4.20 P2-5: the lent UsageCorrectionIds (SEAM-16 owner nv-stx6's Q8, nv-stx's Q8b)

/// A nested `records.commit` inside `tick` writing ADMINISTRATIVE family-0x1B rows keyed by each of `ids`.
fn correction_commit(tick: &DispatchRequest, ids: &[[u8; 16]]) -> Vec<u8> {
    correction_commit_at(tick, 3_600_000, ids)
}

/// [`correction_commit`] under interval `interval_start_ms`.
fn correction_commit_at(
    tick: &DispatchRequest,
    interval_start_ms: u64,
    ids: &[[u8; 16]],
) -> Vec<u8> {
    let writes: Vec<serde_json::Value> = ids
        .iter()
        .map(|id| {
            let mut k = nv_stx_metadata::key::KeyBuf::administrative(
                nv_stx_metadata::key::AdminScope::Tenant([0x11; 16]),
                0x1B,
            )
            .unwrap();
            k.id(&[0x22; 16]).unwrap().u64(interval_start_ms);
            k.id(id).unwrap();
            json!({"family": 0x1B, "key": hex(&k.finish().unwrap()), "value": "00", "kind": "insert"})
        })
        .collect();
    let mut n = nested_of(tick, "records.commit");
    n.body = serde_json::to_vec(&json!({ "writes": writes })).unwrap();
    n.encode_to_vec()
}

fn relay_nested(body: &[u8]) -> NestedRequest<'_> {
    NestedRequest {
        family: 0,
        method: METHOD_METADATA_DISPATCH,
        body,
        deadline: Duration::from_secs(4),
        ids: DispatchIds::new(
            nv_stx_errors::ReconcileRef::Operation { operation_id: 7 },
            [0; 32],
        )
        .unwrap(),
    }
}

/// The IDs `lent` holds of `kind`.
fn of_kind(lent: &Lent, kind: u16) -> Vec<[u8; 16]> {
    lent.iter()
        .find(|(row, _)| row.kind == kind)
        .map(|(_, ids)| ids.clone())
        .unwrap()
}

/// DENY (nv-stx6's Q8 (3), (5)): a nested commit whose 0x1B write carries a correction ID this tick did not lend (a
/// fabricated one, the previous tick's), an ID of the other lent kind (a 0x009B on 0x1B), or a lent 0x009C written twice
/// in one commit; and a 0x1A write carrying a lent 0x009C. Each is refused `EXT_CAPABILITY_DENIED` and nothing is
/// forwarded. ALLOW: lent 0x009C IDs on 0x1B (several in one commit) are relayed byte for byte.
#[test]
fn s420_p2_5_the_relay_admits_only_this_ticks_lent_correction_ids() {
    let g = granted(&TICK_CAPABILITIES);
    let (_, previous) = lending_tick();
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    let corr = of_kind(&lent, 0x009C);
    let gaps = of_kind(&lent, 0x009B);
    let stale = of_kind(&previous, 0x009C)[0];
    assert!(!corr.contains(&stale));
    let storage = Storage::default();
    {
        let mut relay = tick_relay(&storage, CP023, &g, &own);
        for body in [
            correction_commit(&t, &[[0x77; 16]]),
            correction_commit(&t, &[stale]),
            correction_commit(&t, &[gaps[0]]),
            correction_commit(&t, &[corr[0], corr[0]]),
            correction_commit(&t, &[corr[1], [0x77; 16]]),
            gap_commit(&t, corr[2]),
        ] {
            denied(&relay(&DIGEST, relay_nested(&body)));
        }
    }
    assert!(storage.forwards.lock().unwrap().is_empty());
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let ok = correction_commit(&t, &[corr[3], corr[4]]);
    assert!(matches!(
        relay(&DIGEST, relay_nested(&ok)),
        NestedAnswer::Respond(Ok(_))
    ));
    // the gap kind still passes on its own family
    let ok_gap = gap_commit(&t, gaps[1]);
    assert!(matches!(
        relay(&DIGEST, relay_nested(&ok_gap)),
        NestedAnswer::Respond(Ok(_))
    ));
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!((&f[0].2, &f[1].2), (&ok, &ok_gap));
}

/// The answer to `body` on `relay` is a relayed one.
fn relayed(relay: &mut impl FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer, body: &[u8]) {
    assert!(matches!(
        relay(&DIGEST, relay_nested(body)),
        NestedAnswer::Respond(Ok(_))
    ));
}

/// DENY (nv-stx6's Q8 (4)/(5)): a lent 0x009C ID relayed in a commit under interval A is refused in a later commit of
/// the same tick under interval B (a different 0x1B key, which the store's insert-only rows would accept), and nothing
/// of the second commit is forwarded.
#[test]
fn s420_p2_5_a_lent_correction_id_is_refused_in_a_second_commit_of_the_tick() {
    let g = granted(&TICK_CAPABILITIES);
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    let corr = of_kind(&lent, 0x009C);
    let storage = Storage::default();
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let first = correction_commit_at(&t, 3_600_000, &[corr[0]]);
    relayed(&mut relay, &first);
    let second = correction_commit_at(&t, 7_200_000, &[corr[0]]);
    assert_ne!(first, second);
    denied(&relay(&DIGEST, relay_nested(&second)));
    // nor alongside a fresh one
    denied(&relay(
        &DIGEST,
        relay_nested(&correction_commit_at(&t, 7_200_000, &[corr[1], corr[0]])),
    ));
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].2, first);
}

/// DENY (nv-stx6's Q8 (4)/(5), the same rule on every lend row): a lent 0x009B ID relayed in a 0x1A commit is refused in
/// a later commit of the same tick under another key (another namespace), and nothing of it is forwarded.
#[test]
fn s420_p2_5_a_lent_gap_id_is_refused_in_a_second_commit_of_the_tick() {
    let g = granted(&TICK_CAPABILITIES);
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    let gaps = of_kind(&lent, 0x009B);
    let storage = Storage::default();
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let first = gap_commit_in(&t, [0x22; 16], gaps[0]);
    relayed(&mut relay, &first);
    let second = gap_commit_in(&t, [0x33; 16], gaps[0]);
    assert_ne!(first, second);
    denied(&relay(&DIGEST, relay_nested(&second)));
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].2, first);
}

/// ALLOW: two commits of one tick with different lent IDs (of each kind) are both relayed.
#[test]
fn s420_p2_5_two_commits_with_different_lent_ids_are_both_relayed() {
    let g = granted(&TICK_CAPABILITIES);
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    let (corr, gaps) = (of_kind(&lent, 0x009C), of_kind(&lent, 0x009B));
    let storage = Storage::default();
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let bodies = [
        correction_commit_at(&t, 3_600_000, &[corr[0]]),
        correction_commit_at(&t, 7_200_000, &[corr[1]]),
        gap_commit(&t, gaps[0]),
        gap_commit(&t, gaps[1]),
    ];
    for b in &bodies {
        relayed(&mut relay, b);
    }
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), bodies.len());
    for (sent, b) in f.iter().zip(&bodies) {
        assert_eq!(&sent.2, b);
    }
}

/// ALLOW: a commit the relay refuses (one un-lent ID beside a lent one) consumes nothing: its lent ID is relayed in a
/// later commit of the same tick.
#[test]
fn s420_p2_5_a_refused_commit_consumes_no_lent_id() {
    let g = granted(&TICK_CAPABILITIES);
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    let (corr, gaps) = (of_kind(&lent, 0x009C), of_kind(&lent, 0x009B));
    let storage = Storage::default();
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    denied(&relay(
        &DIGEST,
        relay_nested(&correction_commit_at(&t, 3_600_000, &[corr[0], [0x77; 16]])),
    ));
    denied(&relay(
        &DIGEST,
        relay_nested(&correction_commit_at(&t, 3_600_000, &[corr[1], corr[1]])),
    ));
    assert!(storage.forwards.lock().unwrap().is_empty());
    let ok = correction_commit_at(&t, 7_200_000, &[corr[0], corr[1]]);
    relayed(&mut relay, &ok);
    let ok_gap = gap_commit(&t, gaps[0]);
    relayed(&mut relay, &ok_gap);
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!((&f[0].2, &f[1].2), (&ok, &ok_gap));
}

/// A tick's 16 correction IDs are fresh: two production draws of cp-023's lend set share no 0x009C ID, and no 0x009C ID
/// equals a 0x009B one.
#[test]
fn s420_p2_5_two_ticks_lend_disjoint_correction_ids() {
    let (_, a) = lending_tick();
    let (_, b) = lending_tick();
    let (ca, cb) = (of_kind(&a, 0x009C), of_kind(&b, 0x009C));
    assert_eq!((ca.len(), cb.len()), (16, 16));
    let all: BTreeSet<[u8; 16]> = ca
        .iter()
        .chain(&cb)
        .chain(&of_kind(&a, 0x009B))
        .copied()
        .collect();
    assert_eq!(all.len(), 48);
    assert!(!all.contains(&[0u8; 16]));
}

// ---- S4.20 P4a: nv-stx6's SEAM-16 L2 on #4059

/// SEAM-16 INV-EXT-14 DENY/ALLOW: only the agent lends: a granted nested read carrying field 16 (`lent_ids`, here a
/// copy of one the tick itself was lent) is a protocol violation with nothing forwarded; the same read without it is
/// relayed, its origin naming no route operation (a tick is no route).
#[test]
fn s420p4a_the_tick_relay_refuses_a_nested_request_carrying_lent_ids() {
    let g = granted(&TICK_CAPABILITIES);
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    let storage = Storage::default();
    let mut carrying = nested_of(&t, "outbox.consumer_read");
    carrying.lent_ids = vec![dispatch::LentIds {
        kind: u32::from(lent[0].0.kind),
        ids: vec![lent[0].1[0].to_vec()],
    }];
    let carrying = carrying.encode_to_vec();
    let plain = nested_of(&t, "outbox.consumer_read").encode_to_vec();
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let a = relay(&DIGEST, relay_nested(&carrying));
    assert!(matches!(a, NestedAnswer::Violation(_)), "{a:?}");
    assert!(storage.forwards.lock().unwrap().is_empty());
    relayed(&mut relay, &plain);
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].2, plain);
    assert!(f[0].3.route_operation.is_empty());
}

// ---- S4.20 P5a c3: the lent ReconciliationIds (XO ruling 24 Nov (0x009A tick lend, ≤4))

/// A nested `records.commit` inside `tick` inserting BillingDocument 0x1E doc_kind 4 rows `4 ‖ namespace ‖ id` for each
/// of `ids` (the relay reads the `doc_id` component).
fn reconciliation_commit(tick: &DispatchRequest, ids: &[[u8; 16]]) -> Vec<u8> {
    let writes: Vec<serde_json::Value> = ids
        .iter()
        .map(|id| {
            let mut k = nv_stx_metadata::key::KeyBuf::administrative(
                nv_stx_metadata::key::AdminScope::Tenant([0x11; 16]),
                0x1E,
            )
            .unwrap();
            k.u8(4).id(&[0x22; 16]).unwrap().id(id).unwrap();
            json!({"family": 0x1E, "key": hex(&k.finish().unwrap()), "value": "00", "kind": "insert"})
        })
        .collect();
    let mut n = nested_of(tick, "records.commit");
    n.body = serde_json::to_vec(&json!({ "writes": writes })).unwrap();
    n.encode_to_vec()
}

/// The relay's key reading: the `doc_id` of a 0x1E key is the third component (`doc_kind ‖ namespace ‖ doc_id`).
#[test]
fn s420p5a_c3_the_relay_reads_a_reconciliations_doc_id() {
    let mut k = nv_stx_metadata::key::KeyBuf::administrative(
        nv_stx_metadata::key::AdminScope::Tenant([0x11; 16]),
        0x1E,
    )
    .unwrap();
    k.u8(4).id(&[0x22; 16]).unwrap().id(&[0x9A; 16]).unwrap();
    assert_eq!(
        nv_stx_metadata::families::tuple_id(&k.finish().unwrap(), "doc_id").unwrap(),
        Some([0x9A; 16])
    );
}

/// DENY (XO ruling 24 Nov (0x009A tick lend, ≤4)): a tick is lent exactly 4 ReconciliationIds; a commit carrying a 5th
/// beside the 4 is refused, and so is a 5th in a later commit of the same tick (the 4 consumed), nothing forwarded.
/// ALLOW: the 4 lent ones in one commit are relayed byte for byte.
#[test]
fn s420p5a_c3_a_fifth_reconciliation_id_in_one_tick_is_refused() {
    let g = granted(&TICK_CAPABILITIES);
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    let rec = of_kind(&lent, 0x009A);
    assert_eq!(rec.len(), 4);
    let fifth = os_lend(0x009A).unwrap();
    assert!(!rec.contains(&fifth));
    let storage = Storage::default();
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let five = [rec[0], rec[1], rec[2], rec[3], fifth];
    denied(&relay(
        &DIGEST,
        relay_nested(&reconciliation_commit(&t, &five)),
    ));
    assert!(storage.forwards.lock().unwrap().is_empty());
    let four = reconciliation_commit(&t, &rec);
    relayed(&mut relay, &four);
    denied(&relay(
        &DIGEST,
        relay_nested(&reconciliation_commit(&t, &[fifth])),
    ));
    denied(&relay(
        &DIGEST,
        relay_nested(&reconciliation_commit(&t, &[rec[0]])),
    ));
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].2, four);
}

/// DENY: a 0x1E doc_kind 4 insert whose doc_id this tick did not lend (a fabricated one, the previous tick's, one drawn
/// for a route dispatch and not this tick, a GapRecordId of this tick), a lent ReconciliationId written twice in one
/// commit or on the gap family 0x1A; each refused `EXT_CAPABILITY_DENIED`, nothing forwarded. ALLOW: a lent one.
#[test]
fn s420p5a_c3_the_relay_refuses_a_reconciliation_id_this_tick_did_not_lend() {
    let g = granted(&TICK_CAPABILITIES);
    let (_, previous) = lending_tick();
    let (t, lent) = lending_tick();
    let own = OwnTick::lending(&t, &lent);
    let rec = of_kind(&lent, 0x009A);
    let gaps = of_kind(&lent, 0x009B);
    let stale = of_kind(&previous, 0x009A)[0];
    // what the agent's kernel draws for a reconciliation create ROUTE dispatch (`cluster_dispatch::ROUTE_LEND`)
    let a_routes = os_lend(0x009A).unwrap();
    assert!(!rec.contains(&stale) && !rec.contains(&a_routes));
    let storage = Storage::default();
    {
        let mut relay = tick_relay(&storage, CP023, &g, &own);
        for body in [
            reconciliation_commit(&t, &[[0x77; 16]]),
            reconciliation_commit(&t, &[stale]),
            reconciliation_commit(&t, &[a_routes]),
            reconciliation_commit(&t, &[gaps[0]]),
            reconciliation_commit(&t, &[rec[0], rec[0]]),
            gap_commit(&t, rec[1]),
        ] {
            denied(&relay(&DIGEST, relay_nested(&body)));
        }
    }
    assert!(storage.forwards.lock().unwrap().is_empty());
    let mut relay = tick_relay(&storage, CP023, &g, &own);
    let ok = reconciliation_commit(&t, &[rec[2]]);
    relayed(&mut relay, &ok);
    let f = storage.forwards.lock().unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].2, ok);
}

/// DENY (outside cp-023's tick, or by another provider): a provider whose ceiling row lends nothing (no row, or a row
/// with an empty lend set) is lent no ReconciliationId, and its tick's 0x1E insert, also under an ID cp-023's tick was
/// lent, is refused at the relay (a lent family written in a tick that lent none of it), as are its 0x1A and 0x1B
/// writes; nothing forwarded. ALLOW: the same tick's other commit (no lent family) is relayed.
#[test]
fn s420p5a_c3_a_reconciliation_id_outside_cp023s_tick_is_refused() {
    let (_, cp023_lent) = lending_tick();
    let theirs = of_kind(&cp023_lent, 0x009A)[0];
    let lent = draw_lent(lend_of("cp-005", &TICK_CEILING), &mut os_lend).unwrap();
    assert!(lent.is_empty());
    let t = tick_request(&rid(), tick_principal("cp-005", &DIGEST, node()), &lent);
    let own = OwnTick::lending(&t, &lent);
    let g = granted(&TICK_CAPABILITIES);
    let storage = Storage::default();
    let mut relay = tick_relay(&storage, "cp-005", &g, &own);
    for body in [
        reconciliation_commit(&t, &[theirs]),
        reconciliation_commit(&t, &[[0x77; 16]]),
        gap_commit(&t, [0x78; 16]),
        correction_commit(&t, &[[0x79; 16]]),
    ] {
        denied(&relay(&DIGEST, relay_nested(&body)));
    }
    assert!(storage.forwards.lock().unwrap().is_empty());
    // cp-023 itself, in a tick whose plan lent nothing (a ceiling row with an empty lend set), is refused alike
    let (t2, _) = lending_tick();
    let own2 = OwnTick::lending(&t2, &Lent::new());
    let mut relay2 = tick_relay(&storage, CP023, &g, &own2);
    denied(&relay2(
        &DIGEST,
        relay_nested(&reconciliation_commit(&t2, &[theirs])),
    ));
    assert!(storage.forwards.lock().unwrap().is_empty());
    // a commit naming no lent family still passes (storage judges it)
    let mut plain = nested_of(&t, "records.commit");
    plain.body = serde_json::to_vec(&json!({"writes": []})).unwrap();
    let plain = plain.encode_to_vec();
    relayed(&mut relay, &plain);
    assert_eq!(storage.forwards.lock().unwrap().len(), 1);
}
