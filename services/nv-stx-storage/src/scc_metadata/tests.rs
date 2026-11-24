//! The SCC metadata session, packet by packet (module docs "Session", "Before any handler"): each refusal is a deny test
//! paired with the allowed case, and the handler is shown never to run for a refused dispatch.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Mutex;

use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef, decode_response};
use nv_stx_mgmt_api::scc::{
    DispatchOrigin, Hello, HostOrigin, OriginFrom, ProductDispatch, ProviderOrigin,
    check_hello_ack, encode_packet, may_product_dispatch, split_dispatch,
};

use super::*;

pub(super) const RID: [u8; 16] = [0x41; 16];

fn sref(kind: ScopeKind, b: u8) -> ScopeRef {
    ScopeRef {
        kind: kind as i32,
        id: vec![b; 16],
    }
}

/// The product handler's scope: exactly `[tenant, namespace]` (ALLOW); any other chain is refused (DENY).
#[test]
fn chain_scope_takes_exactly_tenant_then_namespace() {
    let s = chain_scope(&[sref(ScopeKind::Tenant, 1), sref(ScopeKind::Namespace, 2)]).unwrap();
    assert_eq!(s.tenant.as_bytes(), &[1; 16]);
    assert_eq!(s.namespace.as_bytes(), &[2; 16]);
    for bad in [
        vec![],
        vec![sref(ScopeKind::Tenant, 1)],
        vec![sref(ScopeKind::Namespace, 2), sref(ScopeKind::Tenant, 1)],
        vec![sref(ScopeKind::Tenant, 1), sref(ScopeKind::Tenant, 2)],
        vec![
            sref(ScopeKind::Tenant, 1),
            sref(ScopeKind::Namespace, 2),
            sref(ScopeKind::Namespace, 3),
        ],
        vec![sref(ScopeKind::Tenant, 1), sref(ScopeKind::Namespace, 0)],
    ] {
        assert!(chain_scope(&bad).is_none(), "{bad:?}");
    }
}

pub(super) fn clock(
    realtime_ms: i128,
    status: i32,
) -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: realtime_ms * 1_000_000,
        state: 0,
        status,
        max_error_us: 0,
        est_error_us: 0,
    })
}

/// The grant's deadline: the dispatch's own, at most `MAX_UPDATE` away, judged only on a synchronised kernel clock.
#[test]
fn deadline_is_the_dispatchs_bounded_and_needs_a_synchronised_clock() {
    let now = 1_800_000_000_000i128;
    // ALLOW: 2 s left, and a far deadline capped at MAX_UPDATE
    assert!(deadline_of(1_800_000_002_000, clock(now, 0)).is_ok());
    let far = deadline_of(1_900_000_000_000, clock(now, 0)).unwrap();
    assert!(!far.expired(std::time::Instant::now() + MAX_UPDATE - Duration::from_millis(100)));
    assert!(far.expired(std::time::Instant::now() + MAX_UPDATE + Duration::from_millis(100)));
    // DENY: passed or exactly now; an unsynchronised or unreadable clock
    assert_eq!(
        deadline_of(1_799_999_999_000, clock(now, 0)).unwrap_err(),
        err::ERR_DEADLINE_EXCEEDED
    );
    assert_eq!(
        deadline_of(1_800_000_000_000, clock(now, 0)).unwrap_err(),
        err::ERR_DEADLINE_EXCEEDED
    );
    assert_eq!(
        deadline_of(
            1_800_000_002_000,
            clock(now, nv_stx_kernel_clock::STA_UNSYNC)
        )
        .unwrap_err(),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
    assert_eq!(
        deadline_of(1_800_000_002_000, Err(std::io::Error::other("no adjtimex"))).unwrap_err(),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
}

/// A request ID not used before in this test binary (a completed or refused ID stays closed on its session).
fn fresh() -> [u8; 16] {
    static NEXT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0x50);
    [NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed); 16]
}

/// [`send`] under a fresh request ID, the same in the parts and the request.
fn send_new(
    s: &mut Session<'_, Recorder>,
    role: HandlerRole,
    origin: &DispatchOrigin,
    op: &str,
) -> DispatchResponse {
    let id = fresh();
    send(s, id, role, origin, &request(op, id))
}

fn token() -> InstanceToken {
    InstanceToken::from_wire(&(1u8..=32).collect::<Vec<_>>()).unwrap()
}

fn launch() -> SccLaunch {
    SccLaunch::new(token(), [0xd1; 32])
}

/// Records each call it answers.
#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<(Origin, String)>>,
}

impl MetadataHandler for Recorder {
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse {
        self.calls
            .lock()
            .unwrap()
            .push((origin.clone(), request.operation.clone()));
        DispatchResponse {
            status: 200,
            body: b"{\"ok\":true}".to_vec(),
            etag_revision: Some(2),
            audit_ref: Vec::new(),
        }
    }
}

impl Recorder {
    fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

fn provider(code: u32, name: &str) -> DispatchOrigin {
    DispatchOrigin {
        from: Some(OriginFrom::Provider(ProviderOrigin {
            provider_code: code,
            provider: name.into(),
            release_digest: vec![0xc2; 32],
            route_operation: String::new(),
        })),
    }
}

fn cp023() -> DispatchOrigin {
    provider(HOST_METHOD_METADATA_DISPATCH, "cp-023")
}

fn host() -> DispatchOrigin {
    DispatchOrigin {
        from: Some(OriginFrom::Host(HostOrigin {})),
    }
}

fn request(op: &str, rid: [u8; 16]) -> DispatchRequest {
    DispatchRequest {
        request_id: rid.to_vec(),
        operation: op.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: vec![0x61; 16],
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: vec![0x81; 16],
            },
        ],
        if_match: Some(1),
        body: b"{}".to_vec(),
        deadline_unix_ms: 1,
        ..Default::default()
    }
}

fn packet(b: ScBody) -> Vec<u8> {
    encode_packet(b).unwrap()
}

fn opened<'a>(l: &'a SccLaunch, h: &'a Recorder) -> Session<'a, Recorder> {
    let mut s = Session::new(l, h);
    match s.on_packet(&packet(ScBody::Hello(Hello::current()))) {
        Next::Answer(a) => assert!(matches!(a.as_slice(), [ScBody::HelloAck(_)])),
        other => panic!("{other:?}"),
    }
    s
}

/// Feeds a whole dispatch and returns the decoded answer (all result parts reassembled).
fn send(
    s: &mut Session<'_, Recorder>,
    rid: [u8; 16],
    role: HandlerRole,
    origin: &DispatchOrigin,
    req: &DispatchRequest,
) -> DispatchResponse {
    let mut out = Vec::new();
    for p in split_dispatch(&rid, role, origin, &req.encode_to_vec()) {
        match s.on_packet(&packet(p)) {
            Next::Answer(a) => out.extend(a),
            other => panic!("{other:?}"),
        }
    }
    answer(&out)
}

fn answer(out: &[ScBody]) -> DispatchResponse {
    let mut enc = Vec::new();
    for (i, b) in out.iter().enumerate() {
        let ScBody::ProductDispatchResult(r) = b else {
            panic!("not a result: {b:?}")
        };
        assert_eq!(r.part as usize, i);
        assert_eq!(r.last, i + 1 == out.len());
        enc.extend_from_slice(&r.fragment);
    }
    decode_response(&enc).unwrap()
}

fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

#[test]
fn hello_ack_offers_the_metadata_handler() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = Session::new(&l, &h);
    let Next::Answer(a) = s.on_packet(&packet(ScBody::Hello(Hello::current()))) else {
        panic!("closed")
    };
    let [ScBody::HelloAck(ack)] = a.as_slice() else {
        panic!("{a:?}")
    };
    // The agent's own checks accept it as the storage role it launched, offering exactly the metadata handler and (S1.18
    // step 4) the authorization handler, which serves `internal.auz.session_resolve` alone (`scc_session` tests).
    let checked = check_hello_ack(&token(), Role::Storage, ack).unwrap();
    assert!(may_product_dispatch(&checked, HandlerRole::Metadata));
    assert!(may_product_dispatch(&checked, HandlerRole::Authorization));
    assert!(!may_product_dispatch(&checked, HandlerRole::S3Adapter));
    // Deny: an agent that launched another role, or holds another launch's token, refuses this ack.
    assert!(check_hello_ack(&token(), Role::Kms, ack).is_err());
    assert!(check_hello_ack(&InstanceToken::generate().unwrap(), Role::Storage, ack).is_err());
}

#[test]
fn session_order_is_enforced() {
    let (l, h) = (launch(), Recorder::default());
    // Deny: a dispatch before Hello closes the session unanswered, and nothing runs.
    let mut s = Session::new(&l, &h);
    let first = split_dispatch(
        &RID,
        HandlerRole::Metadata,
        &cp023(),
        &request(OP_PROFILE_UPDATE, RID).encode_to_vec(),
    );
    assert!(matches!(
        s.on_packet(&packet(first[0].clone())),
        Next::Close(_)
    ));
    // Deny: a second Hello, a role-to-agent message and an undecodable packet close it.
    let mut s = opened(&l, &h);
    assert!(matches!(
        s.on_packet(&packet(ScBody::Hello(Hello::current()))),
        Next::Close(_)
    ));
    let mut s = opened(&l, &h);
    assert!(matches!(
        s.on_packet(&packet(ScBody::HelloAck(l.hello_ack()))),
        Next::Close(_)
    ));
    let mut s = opened(&l, &h);
    assert!(matches!(s.on_packet(&[0xff, 0xff]), Next::Close(_)));
    // Deny: a Hello of another protocol major.
    let mut s = Session::new(&l, &h);
    let major_two = Hello {
        protocol_major: 2,
        protocol_minor: 0,
    };
    assert!(matches!(
        s.on_packet(&packet(ScBody::Hello(major_two))),
        Next::Close(_)
    ));
    assert_eq!(h.count(), 0);
}

#[test]
fn allow_cp023_profile_update_reaches_the_handler() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    let r = send(
        &mut s,
        RID,
        HandlerRole::Metadata,
        &cp023(),
        &request(OP_PROFILE_UPDATE, RID),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.etag_revision, Some(2));
    let calls = h.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(
        matches!(&calls[0].0, Origin::Provider { code: 0x0101, provider, .. } if provider == "cp-023")
    );
    assert_eq!(calls[0].1, OP_PROFILE_UPDATE);
}

#[test]
fn deny_cp023_naming_another_operation() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    for op in [
        "metadata.namespace.delete",
        "metadata.bucket.create",
        "metadata.namespace_security_profile.read",
    ] {
        let r = send_new(&mut s, HandlerRole::Metadata, &cp023(), op);
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (403, "AUZ_DENIED"),
            "{op}"
        );
    }
    assert_eq!(h.count(), 0);
    // Allow: the same session still serves the allowlisted operation.
    let r = send_new(&mut s, HandlerRole::Metadata, &cp023(), OP_PROFILE_UPDATE);
    assert_eq!(r.status, 200);
    assert_eq!(h.count(), 1);
}

#[test]
fn deny_other_origins_for_the_profile_update() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    // Another provider, cp-023 under another host method, and the agent's own dispatch: none is on the allowlist.
    for o in [
        provider(0x0101, "cp-020"),
        provider(0x0102, "cp-023"),
        host(),
    ] {
        let r = send_new(&mut s, HandlerRole::Metadata, &o, OP_PROFILE_UPDATE);
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (403, "AUZ_DENIED"),
            "{o:?}"
        );
    }
    assert_eq!(h.count(), 0);
    // The digest is never the key: cp-023 with another release digest is still cp-023.
    let mut other = cp023();
    if let Some(OriginFrom::Provider(p)) = &mut other.from {
        p.release_digest = vec![0x07; 32];
    }
    assert_eq!(
        send_new(&mut s, HandlerRole::Metadata, &other, OP_PROFILE_UPDATE).status,
        200
    );
}

#[test]
fn deny_absent_or_unset_origin_before_any_handler() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    for origin in [None, Some(DispatchOrigin { from: None })] {
        let id = fresh();
        let enc = request(OP_PROFILE_UPDATE, id).encode_to_vec();
        let p = ScBody::ProductDispatch(ProductDispatch {
            request_id: id.to_vec(),
            role: "metadata".into(),
            part: 0,
            last: true,
            fragment: enc.clone(),
            origin,
        });
        let Next::Answer(out) = s.on_packet(&packet(p)) else {
            panic!("closed")
        };
        let r = answer(&out);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    }
    assert_eq!(h.count(), 0);
}

#[test]
fn deny_a_request_id_other_than_the_parts() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    let r = send(
        &mut s,
        RID,
        HandlerRole::Metadata,
        &cp023(),
        &request(OP_PROFILE_UPDATE, [0x42; 16]),
    );
    assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    assert_eq!(h.count(), 0);
}

#[test]
fn deny_roles_storage_does_not_answer_here() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    let r = send_new(
        &mut s,
        HandlerRole::Authorization,
        &cp023(),
        OP_PROFILE_UPDATE,
    );
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (501, "ERR_UNSUPPORTED")
    );
    let r = send_new(&mut s, HandlerRole::S3Adapter, &cp023(), OP_PROFILE_UPDATE);
    assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    assert_eq!(h.count(), 0);
}

#[test]
fn deny_a_malformed_body() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    let mut req = request(OP_PROFILE_UPDATE, RID);
    req.deadline_unix_ms = 0;
    let r = send(&mut s, RID, HandlerRole::Metadata, &cp023(), &req);
    assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    assert_eq!(h.count(), 0);
}

/// nv-stx3's SEAM-17 ruling of 16 November 2026 (at this inner hop a Param breach is an agent defect). DENY: a dispatch
/// whose `path_params` or `query` breaks its bounds is refused `ERR_MALFORMED_MESSAGE` like any malformed body, never a
/// 422, before any handler, with one WARN naming the field and the bound and never the value. PRESERVE: the same
/// request within bounds reaches the handler.
#[test]
fn deny_parameters_out_of_bounds_as_malformed() {
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl crate::log::LineSink for Buf {
        fn write_line(&self, line: &[u8]) {
            if let Ok(mut b) = self.0.lock() {
                b.extend_from_slice(line);
            }
        }
    }
    // harness (the lb's R-FLAKE-1): a second dispatcher registered, so the scoped one is asked about each callsite
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    let secret = "SECRETVALUE";
    for (field, bound, path_params, query) in [
        (
            "path_params",
            "value_charset",
            vec![path_param("a", &format!("{secret}/x"))],
            vec![],
        ),
        (
            "query",
            "value_length",
            vec![],
            vec![path_param("q", &secret.repeat(94))],
        ),
    ] {
        let id = fresh();
        let mut req = request(OP_PROFILE_UPDATE, id);
        req.path_params = path_params;
        req.query = query;
        let buf = Buf::default();
        let sub = crate::log::subscriber(buf.clone(), tracing_subscriber::EnvFilter::new("warn"));
        let r = tracing::subscriber::with_default(sub, || {
            tracing::callsite::rebuild_interest_cache();
            send(&mut s, id, HandlerRole::Metadata, &cp023(), &req)
        });
        assert_ne!(r.status, 422);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
        assert!(!String::from_utf8_lossy(&r.body).contains(secret));
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!text.contains(secret), "{text}");
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .filter(|r: &serde_json::Value| !r["f"]["bound"].is_null())
            .collect();
        assert_eq!(lines.len(), 1, "one breach warn: {text}");
        assert_eq!(lines[0]["sev"], "WARN", "{text}");
        assert_eq!(lines[0]["f"]["field"], field, "{text}");
        assert_eq!(lines[0]["f"]["bound"], bound, "{text}");
    }
    assert_eq!(h.count(), 0);
    let id = fresh();
    let mut ok = request(OP_PROFILE_UPDATE, id);
    ok.query = vec![path_param("q", "v")];
    let r = send(&mut s, id, HandlerRole::Metadata, &cp023(), &ok);
    assert_eq!(r.status, 200);
    assert_eq!(h.count(), 1);
}

#[test]
fn a_refused_part_fails_only_its_dispatch() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    // A big request in two parts, its second part repeated as a third: the repeat fails that request alone.
    let mut big = request(OP_PROFILE_UPDATE, RID);
    big.body = vec![b' '; scc::MAX_FRAGMENT_BYTES + 10];
    let parts = split_dispatch(&RID, HandlerRole::Metadata, &cp023(), &big.encode_to_vec());
    assert_eq!(parts.len(), 2);
    assert_eq!(
        s.on_packet(&packet(parts[0].clone())),
        Next::Answer(Vec::new())
    );
    let ScBody::ProductDispatch(mut wrong) = parts[1].clone() else {
        panic!()
    };
    wrong.part = 5;
    let Next::Answer(out) = s.on_packet(&packet(ScBody::ProductDispatch(wrong))) else {
        panic!("closed")
    };
    assert_eq!(detail_code(&answer(&out)), "ERR_MALFORMED_MESSAGE");
    // A header that changes between parts is refused too.
    let rid2 = [0x43; 16];
    let mut big2 = big.clone();
    big2.request_id = rid2.to_vec();
    let parts = split_dispatch(
        &rid2,
        HandlerRole::Metadata,
        &cp023(),
        &big2.encode_to_vec(),
    );
    assert_eq!(
        s.on_packet(&packet(parts[0].clone())),
        Next::Answer(Vec::new())
    );
    let ScBody::ProductDispatch(mut changed) = parts[1].clone() else {
        panic!()
    };
    changed.origin = Some(host());
    let Next::Answer(out) = s.on_packet(&packet(ScBody::ProductDispatch(changed))) else {
        panic!("closed")
    };
    assert_eq!(detail_code(&answer(&out)), "ERR_MALFORMED_MESSAGE");
    assert_eq!(h.count(), 0);
    // Allow: the session continues, and the same large request under a fresh ID reassembles and is answered.
    let rid3 = [0x44; 16];
    big.request_id = rid3.to_vec();
    let r = send(&mut s, rid3, HandlerRole::Metadata, &cp023(), &big);
    assert_eq!(r.status, 200);
    assert_eq!(h.count(), 1);
}

#[test]
fn allowlist_is_deny_by_default() {
    let cp = Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    assert!(allowed(&cp, OP_PROFILE_UPDATE));
    assert!(!allowed(&cp, ""));
    assert!(!allowed(
        &cp,
        "metadata.namespace_security_profile.update.x"
    ));
    assert!(!allowed(&Origin::Host, OP_PROFILE_UPDATE));
}

/// S4.18 B4 (allowlist row): ALLOW cp-005 naming `metadata.backup_policy.create` reaches the handler, under any release
/// digest. DENY cp-023 naming it, cp-005 under another host method, another provider and the host, each `AUZ_DENIED`
/// before any handler; cp-005 naming the profile update is refused too.
#[test]
fn s418_b4_only_cp005_names_the_backup_policy_create() {
    use backup_policy::OP_BACKUP_POLICY_CREATE as OP;
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    for o in [
        cp023(),
        provider(0x0102, "cp-005"),
        provider(HOST_METHOD_METADATA_DISPATCH, "cp-006"),
        host(),
    ] {
        let r = send_new(&mut s, HandlerRole::Metadata, &o, OP);
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (403, "AUZ_DENIED"),
            "{o:?}"
        );
    }
    let cp005 = provider(HOST_METHOD_METADATA_DISPATCH, "cp-005");
    let r = send_new(&mut s, HandlerRole::Metadata, &cp005, OP_PROFILE_UPDATE);
    assert_eq!((r.status, detail_code(&r).as_str()), (403, "AUZ_DENIED"));
    assert_eq!(h.count(), 0);
    let r = send_new(&mut s, HandlerRole::Metadata, &cp005, OP);
    assert_eq!(r.status, 200);
    let calls = h.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(
        matches!(&calls[0].0, Origin::Provider { code: 0x0101, provider, .. } if provider == "cp-005")
    );
    assert_eq!(calls[0].1, OP);
}

/// The structural oracle of `engines::tests::the_data_readiness_never_leaves_the_process_yet`'s one exemption (XO
/// ruling, 13 November 2026): this channel is `ProductDispatch(Metadata)` only, so every packet the session ever
/// sends, on every path (open, allow, each deny, a refused part, a dropped part, a close), is a `HelloAck` or a
/// `ProductDispatchResult`. Nothing it sends can carry the data readiness.
#[test]
fn the_scc_session_sends_only_hello_ack_and_dispatch_results() {
    let (l, h) = (launch(), Recorder::default());
    let mut sent: Vec<ScBody> = Vec::new();
    let mut feed = |s: &mut Session<'_, Recorder>, p: Vec<u8>| {
        if let Next::Answer(a) = s.on_packet(&p) {
            sent.extend(a);
        }
    };
    let dispatch_of = |rid: [u8; 16], role: HandlerRole, origin: &DispatchOrigin, op: &str| {
        split_dispatch(&rid, role, origin, &request(op, rid).encode_to_vec())
    };
    let mut s = Session::new(&l, &h);
    feed(&mut s, packet(ScBody::Hello(Hello::current())));
    // allow
    for p in dispatch_of(fresh(), HandlerRole::Metadata, &cp023(), OP_PROFILE_UPDATE) {
        feed(&mut s, packet(p));
    }
    // deny: another operation, a host origin, another role
    for p in dispatch_of(fresh(), HandlerRole::Metadata, &cp023(), "metadata.other") {
        feed(&mut s, packet(p));
    }
    for p in dispatch_of(fresh(), HandlerRole::Metadata, &host(), OP_PROFILE_UPDATE) {
        feed(&mut s, packet(p));
    }
    for p in dispatch_of(
        fresh(),
        HandlerRole::Authorization,
        &cp023(),
        OP_PROFILE_UPDATE,
    ) {
        feed(&mut s, packet(p));
    }
    // a refused part (a repeat) and a part with a malformed request ID (dropped, nothing to answer)
    let rid = fresh();
    let mut big = request(OP_PROFILE_UPDATE, rid);
    big.body = vec![b' '; scc::MAX_FRAGMENT_BYTES + 10];
    let parts = split_dispatch(&rid, HandlerRole::Metadata, &cp023(), &big.encode_to_vec());
    feed(&mut s, packet(parts[0].clone()));
    feed(&mut s, packet(parts[0].clone()));
    let ScBody::ProductDispatch(mut short) = parts[0].clone() else {
        panic!()
    };
    short.request_id = vec![1, 2, 3];
    feed(&mut s, packet(ScBody::ProductDispatch(short)));
    // a close: a message the role does not accept
    feed(&mut s, packet(ScBody::HelloAck(l.hello_ack())));
    // harness: the oracle saw both kinds it allows, or it proves nothing
    assert!(sent.iter().any(|b| matches!(b, ScBody::HelloAck(_))));
    assert!(
        sent.iter()
            .filter(|b| matches!(b, ScBody::ProductDispatchResult(_)))
            .count()
            >= 5,
        "{sent:?}"
    );
    for b in &sent {
        assert!(
            matches!(b, ScBody::HelloAck(_) | ScBody::ProductDispatchResult(_)),
            "the metadata channel sent {b:?}"
        );
    }
}

pub(super) fn grant_local() -> nv_stx_kernel::authority::LocalService {
    use nv_stx_types::context::AdmissionRef;
    use nv_stx_types::generation::AdmissionGeneration;
    use nv_stx_types::id::{AdmissionId, NodeId};
    use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([0x1E; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    nv_stx_kernel::authority::LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([0x1F; 16]).unwrap(),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

pub(super) fn grant_scope() -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
    }
}

/// The live view of an admitted instance and an Active namespace (`grant_scope`).
pub(super) fn admitted_live(scope: nv_stx_types::NamespaceScope) -> ProfileLive {
    use nv_stx_types::context::StorageFormatVersion;
    use nv_stx_types::generation::{NamespaceEpoch, PolicyGeneration, ProfileVersion};
    use nv_stx_types::id::NamespaceProfileId;
    use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
    let local = grant_local();
    ProfileLive {
        local,
        admission: Some(local.admission),
        scope: grant_scope(),
        namespace: (scope == grant_scope()).then(|| nv_stx_kernel::authority::LiveNamespace {
            profile: NamespaceProfileRef {
                profile_id: NamespaceProfileId::from_bytes([0x09; 16]).unwrap(),
                profile_version: ProfileVersion::new(3).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            policy_generation: PolicyGeneration::new(5).unwrap(),
            storage_format: StorageFormatVersion(1),
            namespace_epoch: NamespaceEpoch::new(4).unwrap(),
        }),
    }
}

/// KMS 2e (ii-a1), nv-stx5's ask (b), at the mint storage runs (`grant_for`). DENY: an unsynchronised or unreadable
/// kernel clock and a passed deadline are refused before the live view is read (no CP-019 read happens), and a
/// deadline a minute away mints a grant spent after the 10 s cap. ALLOW: a synchronised clock and a near deadline mint
/// a grant for the namespace; an unknown namespace is concealed.
#[test]
fn the_grant_needs_a_synchronised_clock_and_lives_at_most_the_cap() {
    let now = 1_800_000_000_000i128;
    let reads = std::cell::Cell::new(0u32);
    let live = |s: nv_stx_types::NamespaceScope| -> Result<ProfileLive, ErrorCode> {
        reads.set(reads.get() + 1);
        Ok(admitted_live(s))
    };
    let local = grant_local();
    // DENY: the clock, before any read
    for clock_now in [
        clock(now, nv_stx_kernel_clock::STA_UNSYNC),
        Err(std::io::Error::other("no adjtimex")),
    ] {
        assert_eq!(
            grant_for(grant_scope(), 1_800_000_002_000, clock_now, live, &local).unwrap_err(),
            err::ERR_DEPENDENCY_UNAVAILABLE
        );
    }
    assert_eq!(
        grant_for(
            grant_scope(),
            1_799_999_999_000,
            clock(now, 0),
            live,
            &local
        )
        .unwrap_err(),
        err::ERR_DEADLINE_EXCEEDED
    );
    assert_eq!(
        reads.get(),
        0,
        "a refused clock or deadline read the live view"
    );
    // DENY: the cap; a minute's budget is spent after 10 s
    let g = grant_for(
        grant_scope(),
        1_800_000_060_000,
        clock(now, 0),
        live,
        &local,
    )
    .unwrap();
    assert!(g.deadline().expired(
        std::time::Instant::now() + nv_stx_kernel::authority::NAMESPACE_PROFILE_GRANT_MAX
    ));
    // ALLOW: 2 s, for the namespace asked; an unknown namespace is concealed
    let g = grant_for(
        grant_scope(),
        1_800_000_002_000,
        clock(now, 0),
        live,
        &local,
    )
    .unwrap();
    assert_eq!(g.scope(), grant_scope());
    assert!(!g.deadline().expired(std::time::Instant::now()));
    let other = nv_stx_types::NamespaceScope {
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x82; 16]).unwrap(),
        ..grant_scope()
    };
    assert_eq!(
        grant_for(other, 1_800_000_002_000, clock(now, 0), live, &local).unwrap_err(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(reads.get(), 3);
}

/// WP-D3-17 L2b coverage (operator ruling q122) at the mint `ProductHandler::live` feeds: `live` now passes storage's
/// own-admission answer as `admitted_now().ok()` (before L2b a stale feed answered `ERR_DEPENDENCY_UNAVAILABLE` there).
/// The answer itself on a stale feed (admitted; `Expired`/`Revoked` refused) is
/// `acceptor::product_tests::l2b_stale_feed_never_extends_an_expired_decision_and_the_own_admission_follows_its_entries`;
/// `live` reads the namespace through a TiKV-backed authority, so this test drives the mint with the view `live`
/// builds from each answer.
/// - DENY: no admission (`None`: expired, revoked or invalid) mints no grant, concealed (`ERR_CONCEALED_NOT_FOUND`),
///   never `ERR_DEPENDENCY_UNAVAILABLE`, though the namespace is present and the clock and deadline are good.
/// - ALLOW pair: the same view with the admission mints the grant for the namespace.
#[test]
fn l2b_a_refused_own_admission_mints_no_grant_concealed_and_an_admitted_one_mints() {
    use crate::own_admission::NotAdmitted;
    let now = 1_800_000_000_000i128;
    let local = grant_local();
    for why in [
        NotAdmitted::Expired,
        NotAdmitted::Revoked,
        NotAdmitted::Invalid,
    ] {
        // what `live` makes of the probe's refusal
        let answer: Result<nv_stx_types::context::AdmissionRef, NotAdmitted> = Err(why);
        let admission = answer.ok();
        let live = |s| -> Result<ProfileLive, ErrorCode> {
            Ok(ProfileLive {
                admission,
                ..admitted_live(s)
            })
        };
        assert_eq!(
            grant_for(
                grant_scope(),
                1_800_000_002_000,
                clock(now, 0),
                live,
                &local
            )
            .unwrap_err(),
            err::ERR_CONCEALED_NOT_FOUND,
            "{why:?}"
        );
    }
    // ALLOW pair
    let answer: Result<nv_stx_types::context::AdmissionRef, NotAdmitted> = Ok(local.admission);
    let admission = answer.ok();
    let live = |s| -> Result<ProfileLive, ErrorCode> {
        Ok(ProfileLive {
            admission,
            ..admitted_live(s)
        })
    };
    let g = grant_for(
        grant_scope(),
        1_800_000_002_000,
        clock(now, 0),
        live,
        &local,
    )
    .unwrap();
    assert_eq!(g.scope(), grant_scope());
}

// KMS 2e (ii-a2) piece 2b: the dispatch's principal (field 4) and idempotency binding (field 9), the T1 audit event
// CP-019 commits in the version's transaction, and the AuditRef the 2xx carries.

pub(super) const PRINCIPAL: [u8; 16] = [0x5a; 16];
pub(super) const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

/// A profile update as CP-023 sends it: `[tenant, namespace]`, If-Match 1, explicit none, fields 4 and 9 filled.
pub(super) fn profile_request() -> DispatchRequest {
    use nv_stx_metadata::records::namespace_security_profile::{
        ENCRYPTION_KIND_NONE, EncryptionDefaultBody,
    };
    let mut r = request(OP_PROFILE_UPDATE, RID);
    r.body = EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_NONE,
        ..Default::default()
    }
    .encode_to_vec();
    r.principal = Some(dispatch::PrincipalContext {
        principal_id: PRINCIPAL.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: vec![0x61; 16],
        credential_id: vec![0x6c; 16],
        credential_generation: 3,
        authority: Some(dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Cluster as i32,
            id: vec![0x0c; 16],
        }),
    });
    r.idempotency = Some(dispatch::IdempotencyBinding {
        key_fingerprint: FP.to_vec(),
        binding_digest: vec![0xd1; 32],
        actor_key_digest: vec![0xa7; 32],
    });
    r.principal_state_generation = PSG;
    r
}

/// The Principal `0x04` state generation the agent verified the session at (field 14).
pub(super) const PSG: u64 = 7;

/// ALLOW: a request with both fields is admitted with the principal and binding as sent. DENY: field 4 or 9 absent,
/// a principal that is not a SEAM-02 `PrincipalContext`, a 7-byte fingerprint, a short or all-zero digest are each
/// `ERR_MALFORMED_MESSAGE` before any grant, read or write (`update_input` runs ahead of `grant_for`).
#[test]
fn kms2e_ii_a2_a_profile_update_needs_its_principal_and_idempotency_binding() {
    let i = update_input(&profile_request()).unwrap();
    assert_eq!(i.scope, grant_scope());
    assert_eq!(i.if_match, 1);
    assert_eq!(
        i.caller,
        Caller {
            principal: nv_stx_types::id::PrincipalId::from_bytes(PRINCIPAL).unwrap(),
            fingerprint: FP,
            digest: [0xd1; 32],
            actor_key_digest: Some([0xa7; 32]),
            principal_state_generation: PSG,
        }
    );
    // ALLOW: actor_key_digest is optional (absent: the event's idempotency_digest stays unset)
    let mut r = profile_request();
    r.idempotency.as_mut().unwrap().actor_key_digest = vec![];
    assert_eq!(update_input(&r).unwrap().caller.actor_key_digest, None);
    let deny: [(&str, Mutation); 10] = [
        // (ruling D) field 14 absent: CP-019's owner check has no generation to compare
        ("principal_state_generation 0", |r| {
            r.principal_state_generation = 0
        }),
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("principal kind unset", |r| {
            r.principal.as_mut().unwrap().kind = dispatch::PrincipalKind::Unspecified as i32;
        }),
        ("principal id short", |r| {
            r.principal.as_mut().unwrap().principal_id = vec![0x5a; 15];
        }),
        ("fingerprint 7 bytes", |r| {
            r.idempotency.as_mut().unwrap().key_fingerprint = FP[..7].to_vec();
        }),
        ("digest 31 bytes", |r| {
            r.idempotency.as_mut().unwrap().binding_digest = vec![0xd1; 31];
        }),
        ("digest all zero", |r| {
            r.idempotency.as_mut().unwrap().binding_digest = vec![0; 32];
        }),
        ("actor_key_digest 31 bytes", |r| {
            r.idempotency.as_mut().unwrap().actor_key_digest = vec![0xa7; 31];
        }),
        ("actor_key_digest 33 bytes", |r| {
            r.idempotency.as_mut().unwrap().actor_key_digest = vec![0xa7; 33];
        }),
    ];
    for (why, f) in deny {
        let mut r = profile_request();
        f(&mut r);
        assert_eq!(
            update_input(&r).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    // the other refusals keep their codes
    let mut r = profile_request();
    r.if_match = None;
    assert_eq!(update_input(&r).err(), Some(err::ERR_PRECONDITION_REQUIRED));
    let mut r = profile_request();
    r.body = b"{}".to_vec();
    assert_eq!(update_input(&r).err(), Some(err::ERR_MALFORMED_MESSAGE));
}

/// One change to a request.
type Mutation = fn(&mut DispatchRequest);

/// The forwarded update body CP-023 sends for the built-in compression default (laid by the independent encoder,
/// `tools/fixture-ref/md_nsp_body.py`).
fn update_compression_fixture() -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1/update-compression-builtin.hex",
    );
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// S4.8 task 3 slice B (owner rulings R1, 19 November 2026). ALLOW: a linked build admits the built-in default;
/// an update naming no compression, or `none`, is admitted whether CP-010 is linked or not. DENY, before the grant
/// (nothing read or written): a selected default in a build without CP-010 and another provider release
/// (`EXT_PROVIDER_MISSING`), another codec of the built-in release (`ERR_UNSUPPORTED`).
#[test]
fn s48_a_compression_default_is_admitted_only_when_linked_and_built_in() {
    use nv_stx_metadata::records::namespace_security_profile::{
        COMPRESSION_KIND_NONE, CompressionDefaultBody, DefaultsUpdate, decode_defaults_update,
    };
    let builtin = decode_defaults_update(&update_compression_fixture()).unwrap();
    assert!(builtin.compression.is_some());
    assert_eq!(admit_compression(&builtin, true), Ok(()));
    assert_eq!(
        admit_compression(&builtin, false),
        Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
    );
    let mut other_release = builtin.clone();
    other_release
        .compression
        .as_mut()
        .unwrap()
        .provider
        .as_mut()
        .unwrap()
        .release = vec![0x41; 16];
    assert_eq!(
        admit_compression(&other_release, true),
        Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
    );
    let mut block = builtin.clone();
    block.compression.as_mut().unwrap().codec_version = 1;
    assert_eq!(admit_compression(&block, true), Err(err::ERR_UNSUPPORTED));
    let unnamed = DefaultsUpdate {
        compression: None,
        ..builtin.clone()
    };
    let off = DefaultsUpdate {
        compression: Some(CompressionDefaultBody {
            kind: COMPRESSION_KIND_NONE,
            ..CompressionDefaultBody::default()
        }),
        ..builtin
    };
    for linked in [true, false] {
        assert_eq!(admit_compression(&unnamed, linked), Ok(()));
        assert_eq!(admit_compression(&off, linked), Ok(()));
    }
}

/// S4.8 task 3 slice B: the forwarded built-in body through `update_input` in this build: admitted where CP-010 is
/// linked (`default`, `generic`), `EXT_PROVIDER_MISSING` before the grant in a build without it.
#[test]
fn s48_update_input_admits_the_builtin_default_only_in_a_cp010_build() {
    let mut r = profile_request();
    r.body = update_compression_fixture();
    let got = update_input(&r);
    if cfg!(feature = "provider-cp-010") {
        let c = got.unwrap().body.compression.unwrap();
        assert_eq!(
            c.selection().unwrap(),
            nv_stx_types::profile::Selection::Selected(
                nv_stx_types::profile::CodecSelection::new(
                    nv_stx_types::profile::BUILTIN_CP010_PROVIDER,
                    nv_stx_types::profile::BUILTIN_CP010_CODEC,
                )
                .unwrap()
            )
        );
    } else {
        assert_eq!(got.err(), Some(nv_stx_errors::ext::EXT_PROVIDER_MISSING));
    }
}

/// S4.9 slice 1: the forwarded body the independent encoder lays for the built-in dedup default.
fn update_dedup_fixture() -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1/update-dedup-builtin.hex",
    );
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// The forwarded update body CP-023 sends for the built-in CP-011 encryption default (laid by the independent encoder,
/// `tools/fixture-ref/md_nsp_body.py`).
fn update_encryption_fixture() -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1/update-encryption-builtin-cp011.hex",
    );
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// S4.9 slice 1 (mirrors the S4.8 pair). ALLOW: a linked build admits the built-in dedup default; an update naming no
/// dedup, or `none`, is admitted whether CP-009 is linked or not. DENY, before the grant (nothing read or written): a
/// selected default in a build without CP-009 and another provider release (`EXT_PROVIDER_MISSING`), another chunking
/// version of the built-in release (`ERR_UNSUPPORTED`).
#[test]
fn s49_a_dedup_default_is_admitted_only_when_linked_and_built_in() {
    use nv_stx_metadata::records::namespace_security_profile::{
        DEDUP_KIND_NONE, DedupDefaultBody, DefaultsUpdate, decode_defaults_update,
    };
    let builtin = decode_defaults_update(&update_dedup_fixture()).unwrap();
    assert!(builtin.dedup.is_some() && builtin.compression.is_none());
    assert_eq!(admit_dedup(&builtin, true), Ok(()));
    assert_eq!(
        admit_dedup(&builtin, false),
        Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
    );
    let mut other_release = builtin.clone();
    other_release
        .dedup
        .as_mut()
        .unwrap()
        .provider
        .as_mut()
        .unwrap()
        .release = vec![0x41; 16];
    assert_eq!(
        admit_dedup(&other_release, true),
        Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
    );
    // a chunking version the record refuses is malformed before any admission
    let mut v2 = builtin.clone();
    v2.dedup.as_mut().unwrap().chunking_version = 2;
    assert_eq!(admit_dedup(&v2, true), Err(err::ERR_MALFORMED_MESSAGE));
    let unnamed = DefaultsUpdate {
        dedup: None,
        ..builtin.clone()
    };
    let off = DefaultsUpdate {
        dedup: Some(DedupDefaultBody {
            kind: DEDUP_KIND_NONE,
            ..DedupDefaultBody::default()
        }),
        ..builtin
    };
    for linked in [true, false] {
        assert_eq!(admit_dedup(&unnamed, linked), Ok(()));
        assert_eq!(admit_dedup(&off, linked), Ok(()));
    }
}

/// S4.9 slice 1 DENY: in a build without CP-009, the forwarded built-in dedup body is refused by `update_input` with
/// `EXT_PROVIDER_MISSING`, before the grant (nothing read or written).
#[cfg(not(feature = "provider-cp-009"))]
#[test]
fn deny_dedup_default_without_cp009() {
    let mut r = profile_request();
    r.body = update_dedup_fixture();
    assert_eq!(
        update_input(&r).err(),
        Some(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
    );
}

/// S4.9 slice 1 ALLOW (the twin of `deny_dedup_default_without_cp009`): in a build linking CP-009 (`default`,
/// `generic`), `update_input` admits the forwarded built-in dedup body and keeps its selection.
#[cfg(feature = "provider-cp-009")]
#[test]
fn allow_dedup_default_with_cp009() {
    let mut r = profile_request();
    r.body = update_dedup_fixture();
    let d = update_input(&r).unwrap().body.dedup.unwrap();
    assert_eq!(
        d.selection().unwrap(),
        nv_stx_types::profile::Selection::Selected(
            nv_stx_types::profile::DedupSelection::new(
                nv_stx_types::profile::BUILTIN_CP009_PROVIDER,
                nv_stx_types::profile::BUILTIN_CP009_CHUNKING,
            )
            .unwrap()
        )
    );
}

/// S4.10b. ALLOW: a linked build admits the built-in CP-011 default; an explicit none is admitted whether CP-011 is
/// linked or not. DENY, before the grant (nothing read or written): a selected default in a build without CP-011 and
/// another provider release (`EXT_PROVIDER_MISSING`), settings on the built-in release (`ERR_UNSUPPORTED`).
#[test]
fn s410b_an_encryption_default_is_admitted_only_when_linked_and_built_in() {
    use nv_stx_metadata::records::namespace_security_profile::{
        DefaultsUpdate, ENCRYPTION_KIND_NONE, EncryptionDefaultBody, decode_defaults_update,
    };
    let builtin = decode_defaults_update(&update_encryption_fixture()).unwrap();
    assert_eq!(admit_encryption(&builtin, true), Ok(()));
    assert_eq!(
        admit_encryption(&builtin, false),
        Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
    );
    let mut other_release = builtin.clone();
    other_release.encryption.provider.as_mut().unwrap().release = vec![0x41; 16];
    assert_eq!(
        admit_encryption(&other_release, true),
        Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
    );
    let mut settings = builtin.clone();
    settings.encryption.settings = vec![0xA0];
    assert_eq!(admit_encryption(&settings, true), Err(err::ERR_UNSUPPORTED));
    let off = DefaultsUpdate::from(EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_NONE,
        ..EncryptionDefaultBody::default()
    });
    for linked in [true, false] {
        assert_eq!(admit_encryption(&off, linked), Ok(()));
    }
}

/// S4.10b: the forwarded built-in body through `update_input` in this build: admitted where CP-011 is linked
/// (`default`, `generic`), `EXT_PROVIDER_MISSING` before the grant in a build without it.
#[test]
fn s410b_update_input_admits_the_builtin_encryption_default_only_in_a_cp011_build() {
    let mut r = profile_request();
    r.body = update_encryption_fixture();
    let got = update_input(&r);
    if cfg!(feature = "provider-cp-011") {
        let (d, sd) = got.unwrap().body.encryption.selection().unwrap();
        let nv_stx_types::profile::EncryptionDefault::Selected(p) = d else {
            panic!("the forwarded default is selected")
        };
        assert_eq!(p.provider, nv_stx_types::profile::BUILTIN_CP011_PROVIDER);
        assert_eq!(sd.unwrap().as_bytes(), &[0x0C; 16]);
    } else {
        assert_eq!(got.err(), Some(nv_stx_errors::ext::EXT_PROVIDER_MISSING));
    }
}

fn profile_event() -> ProfileEvent {
    ProfileEvent {
        event_id: [0xae; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xe1; 16]).unwrap(),
        commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
        policy_generation: 5,
        node: [0x1e; 16],
        boot_epoch: 2,
        scope: grant_scope(),
        actor: PRINCIPAL,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        encryption_kind: 1,
        key_fingerprint: FP,
        idempotency_digest: Some([0xa7; 32]),
    }
}

/// The T1 row CP-019 commits: an `audit.required` draft in partition 0, under the scope's CommitId, carrying a
/// `mgt.namespace.security_profile_updated` event the SEAM-18 codec accepts, in this namespace's T1 stream, the
/// dispatch's principal as actor and the key's fingerprint (never the key) in its details. DENY: a skipped version is
/// refused by the codec, so the closure fails and nothing commits (CP-019's `a_refused_audit_commits_nothing`).
#[test]
fn kms2e_ii_a2_the_audit_draft_carries_this_namespaces_t1_event() {
    use nv_stx_telemetry::audit::proto::{
        actor::Actor, audit_details::Details, audit_source::Source,
    };
    let (draft, event_id) = profile_event().draft(1, 2).unwrap();
    assert_eq!(event_id, [0xae; 16]);
    assert_eq!(
        draft.class,
        nv_stx_metadata::outbox::EventClass::AuditRequired
    );
    assert_eq!(draft.partition, 0);
    assert_eq!(draft.policy_generation, 5);
    // no TraceContext reaches this path: neither the draft nor the event carries a trace ID (nv-stx3's ruling (b))
    assert_eq!(draft.trace_id, None);
    assert_eq!(draft.commit_id.map(|c| *c.as_bytes()), Some([0x77; 16]));
    assert_eq!(*draft.event_id.as_bytes(), [0xe1; 16]);
    let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    assert_eq!(
        d.kind().to_string(),
        "mgt.namespace.security_profile_updated"
    );
    let ev = d.event();
    assert_eq!(ev.event_id, [0xae; 16]);
    assert_eq!(ev.action, 93);
    assert_eq!(ev.request_id, RID);
    assert!(ev.trace_id.is_empty());
    // field 15: the dispatch's actor_key_digest verbatim (rulings (c), (d))
    assert_eq!(ev.idempotency_digest, [0xa7; 32]);
    let stream = ev.stream.as_ref().unwrap();
    assert_eq!(stream.partition, [0, 0]);
    let scope = stream.scope.as_ref().unwrap();
    assert_eq!(
        (scope.tenant_id.as_slice(), scope.namespace_id.as_slice()),
        (&[0x61; 16][..], &[0x81; 16][..])
    );
    let Some(Actor::Principal(p)) = ev.actor.as_ref().and_then(|a| a.actor.as_ref()) else {
        panic!("actor {:?}", ev.actor)
    };
    assert_eq!(p.principal_id, PRINCIPAL);
    let Some(Source::Live(s)) = ev.source.as_ref().and_then(|s| s.source.as_ref()) else {
        panic!("source")
    };
    assert_eq!(
        (s.node_id.as_slice(), s.service.as_str()),
        (&[0x1e; 16][..], "storage")
    );
    // the S1 spool's boot, never 0 (ruling (a))
    assert_eq!(s.boot_epoch, 2);
    let Some(Details::MgtNamespaceSecurityProfileUpdated(m)) =
        ev.details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("details")
    };
    assert_eq!((m.from_version, m.to_version, m.encryption_kind), (1, 2, 1));
    assert_eq!(m.key_fingerprint, FP);
    // the first version of a namespace without one: 0 -> 1
    assert!(profile_event().draft(0, 1).is_ok());
    // no actor_key_digest: field 15 unset
    let (d0, _) = ProfileEvent {
        idempotency_digest: None,
        ..profile_event()
    }
    .draft(1, 2)
    .unwrap();
    let d0 = nv_stx_telemetry::audit::decode(&d0.data).unwrap();
    assert!(d0.event().idempotency_digest.is_empty());
    // DENY: the codec refuses a skipped version; the closure's refusal commits nothing
    assert_eq!(
        profile_event().draft(1, 3).unwrap_err().code(),
        err::ERR_INTERNAL
    );
}

/// The XO's required check at the storage end: the 2xx a commit (or its replay) answers carries an AuditRef CP-023's
/// `check_route_audit` accepts for this namespace, and refuses for another namespace or tenant.
#[test]
fn kms2e_ii_a2_the_2xx_audit_ref_passes_cp023s_check_for_this_namespace_only() {
    let u = nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileUpdated {
        version: 2,
        audit: nv_stx_metadata::authority::OutboxPosition {
            partition: 0,
            commit_order: 9,
        },
        audit_event_id: [0xae; 16],
        replayed: false,
    };
    let r = DispatchResponse {
        status: 200,
        body: Vec::new(),
        etag_revision: Some(2),
        audit_ref: profile_audit_ref(grant_scope(), &u),
    };
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x61; 16], &[0x81; 16]),
        Ok(())
    );
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x61; 16], &[0x82; 16]),
        Err(dispatch::AuditRefusal::Scope)
    );
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x62; 16], &[0x81; 16]),
        Err(dispatch::AuditRefusal::Scope)
    );
    // a replay answers the same reference
    let replay = profile_audit_ref(grant_scope(), &{
        let mut v = u;
        v.replayed = true;
        v
    });
    assert_eq!(replay, r.audit_ref);
}

/// The route's constants are the registry's (SEAM-17 generated route table), not storage's own copy.
#[test]
fn kms2e_ii_a2_profile_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == PROFILE_OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(PROFILE_ACTION));
}

/// XO condition 1 (ruling (a), DENY): with no S1 spool (`None`) or a boot of 0, `admit_update` (the step
/// `ProductHandler::update` runs before it mints an ID or touches CP-019) refuses `ERR_DEPENDENCY_UNAVAILABLE`, which
/// `update` renders as a 503 problem; the kernel clock, the live view (CP-019's namespace read) and so the grant and
/// any transaction are never reached: zero reads of each. ALLOW (non-vacuity): the same request with boot 3 reads the
/// clock once and the live view once and is granted, naming boot 3.
#[test]
fn kms2e_ii_a2_no_spool_or_boot_0_refuses_the_update_503_before_any_read() {
    let now = 1_800_000_000_000i128;
    let mut req = profile_request();
    req.deadline_unix_ms = 1_800_000_002_000;
    let clocks = std::cell::Cell::new(0u32);
    let reads = std::cell::Cell::new(0u32);
    let read_clock = || {
        clocks.set(clocks.get() + 1);
        clock(now, 0)
    };
    let live = |s: nv_stx_types::NamespaceScope| -> Result<ProfileLive, ErrorCode> {
        reads.set(reads.get() + 1);
        Ok(admitted_live(s))
    };
    let local = grant_local();
    for boot in [None, Some(0)] {
        let refused = admit_update(&req, boot, read_clock, live, &local)
            .err()
            .unwrap_or_else(|| panic!("boot {boot:?} was admitted"));
        assert_eq!(refused, err::ERR_DEPENDENCY_UNAVAILABLE, "boot {boot:?}");
        let r = dispatch::problem_response(refused, &RID).unwrap();
        assert_eq!(r.status, 503, "boot {boot:?}");
        assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
        assert!(r.audit_ref.is_empty() && r.etag_revision.is_none());
    }
    assert_eq!((clocks.get(), reads.get()), (0, 0));
    // ALLOW: a real boot reaches the clock and the live view once each and is granted
    let a = admit_update(&req, Some(3), read_clock, live, &local).unwrap();
    assert_eq!(a.boot_epoch, 3);
    assert_eq!(a.grant.scope(), grant_scope());
    assert_eq!((clocks.get(), reads.get()), (1, 1));
}

/// XO condition 2 (ruling (a), ALLOW): a real boot (3) lands in the T1 row. The admitted update's event is built by
/// `ProfileEvent::of` exactly as `update` builds it, its outbox draft's data decodes with the SEAM-18 codec, and
/// `source.live` names boot epoch 3, this node and service `storage`; field 13 (trace_id) is empty, field 12 is the
/// dispatch's request ID, and the draft carries no trace ID.
#[test]
fn kms2e_ii_a2_a_real_boot_lands_in_the_t1_row() {
    use nv_stx_telemetry::audit::proto::audit_source::Source;
    let mut req = profile_request();
    req.deadline_unix_ms = 1_800_000_002_000;
    let local = grant_local();
    let a = admit_update(
        &req,
        Some(3),
        || clock(1_800_000_000_000, 0),
        |s| Ok(admitted_live(s)),
        &local,
    )
    .unwrap();
    let event = ProfileEvent::of(
        &a.input,
        a.boot_epoch,
        &local,
        5,
        (
            nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
            [0xae; 16],
            nv_stx_types::id::OutboxEventId::from_bytes([0xe1; 16]).unwrap(),
        ),
        RID,
        1_800_000_000_000_000_000,
    );
    let (draft, _) = event.draft(1, 2).unwrap();
    assert_eq!(draft.trace_id, None);
    let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    let ev = d.event();
    let Some(Source::Live(s)) = ev.source.as_ref().and_then(|s| s.source.as_ref()) else {
        panic!("source {:?}", ev.source)
    };
    assert_eq!(s.boot_epoch, 3);
    assert_eq!(s.node_id, local.issuer.node.as_bytes().to_vec());
    assert_eq!(s.service, "storage");
    assert!(ev.trace_id.is_empty());
    assert_eq!(ev.request_id, RID);
}

fn updated(replayed: bool) -> nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileUpdated {
    nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileUpdated {
        version: 2,
        audit: nv_stx_metadata::authority::OutboxPosition {
            partition: 0,
            commit_order: 9,
        },
        audit_event_id: [0xae; 16],
        replayed,
    }
}

fn problem(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

/// nv-stx5's riders (g) and (h) at storage's answer. A replay's answer is byte-identical to the first one's (status,
/// body, ETag and the rebuilt AuditRef). DENY: the concurrent loser's `MD_CONFLICT` (two first requests under one key,
/// the second losing the 0x0B insert) is answered as the registry renders it, retryable (`overloaded`, retry class
/// `backoff`, effect `none`): never a 2xx and never `ERR_IDEMPOTENCY_KEY_REUSED`; CP-023 passes any non-200 through.
#[test]
fn kms2e_ii_a2_a_replay_answers_byte_identically_and_a_concurrent_loser_may_retry() {
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let first = profile_answer(Ok(updated(false)), grant_scope(), &RID, commit);
    let replay = profile_answer(Ok(updated(true)), grant_scope(), &RID, commit);
    assert_eq!(first.status, 200);
    assert_eq!(replay, first);
    assert_eq!(
        dispatch::check_route_audit(&replay, &[0x61; 16], &[0x81; 16]),
        Ok(())
    );
    let lost = profile_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::md::MD_CONFLICT).build()),
        grant_scope(),
        &RID,
        commit,
    );
    assert!(!(200..300).contains(&lost.status), "{}", lost.status);
    assert!(lost.audit_ref.is_empty());
    let p = problem(&lost);
    assert_eq!(p["detail_code"], "MD_CONFLICT");
    assert_eq!(p["code"], "overloaded");
    assert_eq!(p["retry"]["class"], "backoff");
    assert_eq!(p["effect"], "none");
    let entry = nv_stx_errors::registry::lookup(nv_stx_errors::md::MD_CONFLICT).unwrap();
    assert_eq!(
        lost.status,
        u32::from(nv_stx_errors::map::problem::http_status_for(entry))
    );
    // PRESERVE: a changed request under the same key is the 409
    let reused = profile_answer(
        Err(nv_stx_errors::NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build()),
        grant_scope(),
        &RID,
        commit,
    );
    assert_eq!(reused.status, 409);
    assert_eq!(
        problem(&reused)["detail_code"],
        "ERR_IDEMPOTENCY_KEY_REUSED"
    );
}

// =====================================================================================================================
// S2.13 PR-3: storage failpoints over the SCC (the SEAM-17/19 owner's ruling of 13 November 2026)
// =====================================================================================================================

/// A hand-laid `FaultArm` (tag 7) holding only a 20-byte id, so a build without the decoder can be fed one.
fn raw_fault_arm() -> Vec<u8> {
    let mut p = vec![0x3a, 0x16, 0x0a, 0x14];
    p.extend([0x5a; 20]);
    p
}

/// The one `FaultResult` of an answer.
fn fault_result(n: Next) -> scc::FaultResult {
    match n {
        Next::Answer(a) => match a.as_slice() {
            [ScBody::FaultResult(r)] => r.clone(),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// Condition 2: the capability is offered only by a dev-failpoints build (ALLOW there, DENY in a release build).
#[test]
fn hello_ack_offers_dev_faults_only_in_a_dev_failpoints_build() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = Session::new(&l, &h);
    let Next::Answer(a) = s.on_packet(&packet(ScBody::Hello(Hello::current()))) else {
        panic!("closed")
    };
    let [ScBody::HelloAck(ack)] = a.as_slice() else {
        panic!("{a:?}")
    };
    let checked = check_hello_ack(&token(), Role::Storage, ack).unwrap();
    assert_eq!(
        scc::may_relay_dev_faults(&checked),
        cfg!(feature = "dev-failpoints")
    );
}

/// Condition 2 (the ruling's TEST on a release build): an unknown body on an open session, here a `FaultArm` that a
/// build without dev-failpoints has no decoder for, is answered with a typed refusal (REFUSED, ERR_UNSUPPORTED, empty
/// id), changes nothing, and the session continues; never a silent no-op, never a close. Both builds refuse a truly
/// unknown tag the same way.
#[test]
fn an_unknown_body_gets_a_typed_refusal_and_the_session_continues() {
    let (l, h) = (launch(), Recorder::default());
    let mut s = opened(&l, &h);
    // tag 16, length-delimited: past every tag this version knows (15 is CapabilityQuery)
    let mut unknown = vec![vec![0x82, 0x01, 0x02, 0x08, 0x01]];
    if cfg!(not(feature = "dev-failpoints")) {
        unknown.push(raw_fault_arm());
        // a FaultDisarm with `all` set
        unknown.push(vec![0x42, 0x02, 0x10, 0x01]);
    }
    for p in unknown {
        let r = fault_result(s.on_packet(&p));
        assert_eq!(r.state, scc::FaultState::Refused as i32, "{p:02x?}");
        assert_eq!(r.error_code, "ERR_UNSUPPORTED");
        assert!(r.id.is_empty() && r.hits == 0 && r.cleared == 0);
    }
    // the session is still open and still serves (PRESERVE)
    let r = send(
        &mut s,
        RID,
        HandlerRole::Metadata,
        &cp023(),
        &request(OP_PROFILE_UPDATE, RID),
    );
    assert_eq!(r.status, 200);
    // before Hello an unknown body still closes the session unanswered
    let mut fresh = Session::new(&l, &h);
    assert!(matches!(fresh.on_packet(&raw_fault_arm()), Next::Close(_)));
}

/// A dev-failpoints build: the session arms, reports and disarms through the registry it holds.
#[cfg(feature = "dev-failpoints")]
mod dev_faults {
    use super::*;
    use crate::exec::failpoint::DevFaults;
    use nv_stx_mgmt_api::scc::{FaultArm, FaultDisarm, FaultSelector, FaultState, fault_id};

    fn arm(point: &str) -> FaultArm {
        FaultArm {
            id: fault_id([0x5A; 16], 9).to_vec(),
            failpoint: point.to_owned(),
            selector: Some(FaultSelector {
                namespace_id: vec![0x4E; 16],
                bucket_id: vec![0x42; 16],
                key_prefix: b"fp-".to_vec(),
            }),
            max_hits: 5,
            expires_ms: 60_000,
            request_id: vec![0x61; 16],
        }
    }

    fn disarm(id: Vec<u8>) -> FaultDisarm {
        FaultDisarm {
            id,
            all: false,
            request_id: vec![0x62; 16],
        }
    }

    #[test]
    fn a_fault_arm_arms_and_a_disarm_removes_it() {
        let (l, h) = (launch(), Recorder::default());
        let reg = Arc::new(DevFaults::default());
        let mut s = opened(&l, &h).with_faults(Arc::clone(&reg));
        let a = arm("io.w6.before_commit");
        let r = fault_result(s.on_packet(&packet(ScBody::FaultArm(a.clone()))));
        assert_eq!(
            (r.state, r.id.clone()),
            (FaultState::Armed as i32, a.id.clone())
        );
        assert_eq!(reg.live(std::time::Instant::now()), 1);
        let r = fault_result(s.on_packet(&packet(ScBody::FaultDisarm(disarm(a.id.clone())))));
        assert_eq!(r.state, FaultState::Disarmed as i32);
        assert_eq!(reg.live(std::time::Instant::now()), 0);
        assert_eq!(h.count(), 0, "no handler ran");
    }

    /// Condition 3: storage refuses a point it does not compile, whatever the agent sent; nothing is armed.
    #[test]
    fn a_fault_arm_for_a_point_storage_does_not_compile_is_refused() {
        let (l, h) = (launch(), Recorder::default());
        let reg = Arc::new(DevFaults::default());
        let mut s = opened(&l, &h).with_faults(Arc::clone(&reg));
        let r = fault_result(s.on_packet(&packet(ScBody::FaultArm(arm(
            "mgt.journal.after_append_before_fsync",
        )))));
        assert_eq!(r.state, FaultState::Refused as i32);
        assert_eq!(r.error_code, "ERR_UNSUPPORTED");
        assert_eq!(reg.live(std::time::Instant::now()), 0);
    }

    /// The ruling's extra TEST: a disarm after a storage restart (a fresh process registry) is a no-op answering "not
    /// armed".
    #[test]
    fn a_disarm_after_a_restart_answers_not_armed() {
        let (l, h) = (launch(), Recorder::default());
        let a = arm("io.w7.after_ack");
        let before = Arc::new(DevFaults::default());
        let mut s = opened(&l, &h).with_faults(Arc::clone(&before));
        fault_result(s.on_packet(&packet(ScBody::FaultArm(a.clone()))));
        // the restart: a new process, a new registry, a new session
        let after = Arc::new(DevFaults::default());
        let mut s = opened(&l, &h).with_faults(Arc::clone(&after));
        let r = fault_result(s.on_packet(&packet(ScBody::FaultDisarm(disarm(a.id.clone())))));
        assert_eq!(
            (r.state, r.hits, r.id),
            (FaultState::NotArmed as i32, 0, a.id)
        );
        assert_eq!(after.live(std::time::Instant::now()), 0);
    }
}

/// (ruling C) CP-019's owner check refuses with one `AUZ_DENIED` whatever failed (not the root, a moved generation, a
/// tenant or principal not Active, a row absent or undecodable): storage answers it as the concealed 403, never a 5xx,
/// with no AuditRef; the success beside it still carries one.
#[test]
fn kms2e_ii_a2_the_owner_checks_refusal_is_a_concealed_403_without_audit_ref() {
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let denied = profile_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::auz::AUZ_DENIED).build()),
        grant_scope(),
        &RID,
        commit,
    );
    assert_eq!(
        (denied.status, detail_code(&denied).as_str()),
        (403, "AUZ_DENIED")
    );
    assert!(denied.audit_ref.is_empty());
    assert_eq!(denied.etag_revision, None);
    // PRESERVE
    let ok = profile_answer(Ok(updated(false)), grant_scope(), &RID, commit);
    assert_eq!(ok.status, 200);
    assert!(!ok.audit_ref.is_empty());
}

/// S4.10b2-2 (nv-stx3's SEAM-17 ruling Q5 (a), (c)): CP-019's binding refusals reach the caller as registered problems.
/// A key authority or suite other than the registration's is 422 `MGT_FIELD_INVALID` whose `params.field` names the
/// body field (never its value), with no AuditRef; no registration is `ERR_FAILED_PREREQUISITE` with no params; and a
/// `MGT_FIELD_INVALID` that names no field (any other source) carries no params.
#[test]
fn s410b22_a_binding_refusal_names_the_field_and_no_registration_is_a_failed_prerequisite() {
    use nv_stx_cp_019_tikv_metadata::namespace_profile::{
        FIELD_KEY_AUTHORITY, FIELD_SUITE, FieldInvalid,
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let answer = |e: nv_stx_errors::NvStxError| {
        let r = profile_answer(Err(e), grant_scope(), &RID, commit);
        let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        (r, p)
    };
    for field in [FIELD_KEY_AUTHORITY, FIELD_SUITE] {
        let (r, p) = answer(
            nv_stx_errors::NvStxError::builder(nv_stx_errors::mgt::MGT_FIELD_INVALID)
                .source(FieldInvalid(field))
                .build(),
        );
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (422, "MGT_FIELD_INVALID")
        );
        assert_eq!(p["params"]["field"], field, "{p}");
        assert!(r.audit_ref.is_empty());
        assert_eq!(r.etag_revision, None);
    }
    let (r, p) = answer(
        nv_stx_errors::NvStxError::builder(nv_stx_errors::err::ERR_FAILED_PREREQUISITE).build(),
    );
    assert_eq!(detail_code(&r), "ERR_FAILED_PREREQUISITE");
    assert!(p.get("params").is_none(), "{p}");
    assert!(r.audit_ref.is_empty());
    let (r, p) =
        answer(nv_stx_errors::NvStxError::builder(nv_stx_errors::mgt::MGT_FIELD_INVALID).build());
    assert_eq!(detail_code(&r), "MGT_FIELD_INVALID");
    assert!(p.get("params").is_none(), "{p}");
}

/// S4.10b2-2: storage's re-check admits the forward without a key authority (CP-019 binds it to the registration in
/// the write's transaction) in a CP-011 build, and still refuses it without CP-011 and with a present malformed one.
#[test]
fn s410b22_update_input_admits_a_forward_without_a_key_authority() {
    use nv_stx_metadata::records::namespace_security_profile::{
        DefaultsUpdate, decode_defaults_update,
    };
    let mut d = decode_defaults_update(&update_encryption_fixture()).unwrap();
    d.encryption.key_authority = None;
    let mut r = profile_request();
    r.body = d.encode();
    let got = update_input(&r);
    if cfg!(feature = "provider-cp-011") {
        let body = got.unwrap().body;
        assert_eq!(body.encryption.key_authority, None);
        assert_eq!(
            body.encryption
                .requested()
                .unwrap()
                .unwrap()
                .security_domain
                .as_bytes(),
            &[0x0C; 16]
        );
    } else {
        assert_eq!(got.err(), Some(nv_stx_errors::ext::EXT_PROVIDER_MISSING));
    }
    // DENY: a present key authority with no custody is malformed on the forward too
    let mut bad: DefaultsUpdate = decode_defaults_update(&update_encryption_fixture()).unwrap();
    bad.encryption.key_authority.as_mut().unwrap().custody = None;
    assert_eq!(
        admit_encryption(&bad, true),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
}

/// A binding create as CP-023 forwards it: `[tenant, namespace, bucket]`, no If-Match, fields 4, 9 and 14 filled,
/// `body` verbatim.
pub(super) fn binding_request(body: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = plugin_binding::OP_BINDING_CREATE.into();
    r.target_chain.push(ScopeRef {
        kind: ScopeKind::Bucket as i32,
        id: vec![0x91; 16],
    });
    r.if_match = None;
    r.body = body.as_bytes().to_vec();
    r
}

pub(super) fn binding_body(subs: &str) -> String {
    let install = nv_stx_types::id::InstallationId::from_bytes([0x17; 16])
        .unwrap()
        .to_text();
    format!(
        r#"{{"installation_id":"{install}","release_digest":"sha256:{}","subscriptions":{subs}}}"#,
        "ab".repeat(32)
    )
}

/// S2.7 task 3 slice 1, ALLOW: CP-023's binding create is on the allowlist (and nobody else's); a well-formed body is
/// admitted with the chain's bucket, the installation and digest as sent, and the subscriptions sorted by hook code.
#[test]
fn s27_a_binding_create_is_admitted_and_its_subscriptions_sorted() {
    assert!(allowed(
        &Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: [0xc2; 32],
        },
        plugin_binding::OP_BINDING_CREATE
    ));
    assert!(!allowed(&Origin::Host, plugin_binding::OP_BINDING_CREATE));
    let subs = r#"[{"hook":"object.committed","mode":"async"},{"hook":"put.admit","mode":"sync","required":true,"deadline_ms":500}]"#;
    let i = plugin_binding::create_input(&binding_request(&binding_body(subs))).unwrap();
    assert_eq!(i.bucket.as_bytes(), &[0x91; 16]);
    assert_eq!(i.installation.as_bytes(), &[0x17; 16]);
    assert_eq!(i.release_digest, [0xab; 32]);
    let hooks: Vec<u32> = i.subscriptions.iter().map(|s| s.hook).collect();
    assert_eq!(hooks, [1, 8]);
    assert!(i.subscriptions[0].required && i.subscriptions[0].deadline_ms == 500);
    assert_eq!(i.settings, None);
    // (slice 2) settings are carried as sent, checked later against the staged descriptor
    let with = binding_body(subs).replace(
        r#""subscriptions""#,
        r#""settings":{"mode":"observe"},"subscriptions""#,
    );
    let i = plugin_binding::create_input(&binding_request(&with)).unwrap();
    assert_eq!(i.settings, Some(serde_json::json!({"mode": "observe"})));
    assert_eq!(i.output, None);
    // (S3.5 (b)) an output grant is carried as the 16 bytes its 32 hex digits name, read later by CP-019
    let with = binding_body(subs).replace(
        r#""subscriptions""#,
        &format!(
            r#""output":{{"destination_grant":"{}"}},"subscriptions""#,
            "6d".repeat(16)
        ),
    );
    let i = plugin_binding::create_input(&binding_request(&with)).unwrap();
    assert_eq!(i.output.map(|g| *g.as_bytes()), Some([0x6d; 16]));
}

/// S3.3: the create's 201 body says whether the binding is Active or Pending, as `effective_state` in lowercase, beside
/// the ID and the generation string (`PluginBindingCreated`); every other state is its lowercase name.
#[test]
fn s33_the_binding_create_body_carries_the_effective_state() {
    use nv_stx_metadata::records::plugin_binding::EffectiveState as E;
    let id = nv_stx_types::id::BindingId::from_bytes([0x42; 16]).unwrap();
    let body = |e| {
        serde_json::from_slice::<serde_json::Value>(&plugin_binding::created_body(id, 1, e))
            .unwrap()
    };
    let active = body(E::Active);
    assert_eq!(
        active,
        serde_json::json!({"binding_id": id.to_text(), "generation": "1", "effective_state": "active"})
    );
    assert_eq!(body(E::Pending)["effective_state"], "pending");
    for (e, s) in [
        (E::Draining, "draining"),
        (E::Cancelling, "cancelling"),
        (E::Suspended, "suspended"),
        (E::Disabled, "disabled"),
    ] {
        assert_eq!(body(e)["effective_state"], s);
    }
}

/// S2.7 task 3 slice 1, DENY: a two-entry chain and a missing field 4 are malformed; an If-Match is 412; each body
/// fault (unknown member, unknown hook, unknown mode, a hook twice, a mode the hook does not offer, a timed mode with
/// no deadline, no subscriptions, a digest that is not sha256 hex, config) is `MGT_FIELD_INVALID`, before any grant.
#[test]
fn s27_a_malformed_binding_create_is_refused_before_any_grant() {
    let ok = binding_body(r#"[{"hook":"put.admit","mode":"sync","deadline_ms":5}]"#);
    let mut short = binding_request(&ok);
    short.target_chain.pop();
    assert_eq!(
        plugin_binding::create_input(&short).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    let mut anon = binding_request(&ok);
    anon.principal = None;
    assert_eq!(
        plugin_binding::create_input(&anon).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    let mut matched = binding_request(&ok);
    matched.if_match = Some(1);
    assert_eq!(
        plugin_binding::create_input(&matched).unwrap_err(),
        err::ERR_REVISION_CONFLICT
    );
    let install = nv_stx_types::id::InstallationId::from_bytes([0x17; 16])
        .unwrap()
        .to_text();
    let bad = [
        ok.replace(r#""subscriptions""#, r#""config":{},"subscriptions""#),
        binding_body(r#"[{"hook":"no.such-hook","mode":"sync","deadline_ms":5}]"#),
        binding_body(r#"[{"hook":"put.admit","mode":"later","deadline_ms":5}]"#),
        binding_body(
            r#"[{"hook":"put.admit","mode":"sync","deadline_ms":5},{"hook":"put.admit","mode":"sync","deadline_ms":6}]"#,
        ),
        binding_body(r#"[{"hook":"object.committed","mode":"sync","deadline_ms":5}]"#),
        binding_body(r#"[{"hook":"put.admit","mode":"sync"}]"#),
        binding_body("[]"),
        format!(
            r#"{{"installation_id":"{install}","release_digest":"sha256:AB","subscriptions":[{{"hook":"put.admit","mode":"sync","deadline_ms":5}}]}}"#
        ),
        // (S3.5 (b)) an output grant that is not 32 lower-case hex digits, all zero, missing, or with the unbuilt prefix
        ok.replace(
            r#""subscriptions""#,
            &format!(
                r#""output":{{"destination_grant":"{}"}},"subscriptions""#,
                "6D".repeat(16)
            ),
        ),
        ok.replace(
            r#""subscriptions""#,
            &format!(
                r#""output":{{"destination_grant":"{}"}},"subscriptions""#,
                "6d".repeat(15)
            ),
        ),
        ok.replace(
            r#""subscriptions""#,
            &format!(
                r#""output":{{"destination_grant":"{}"}},"subscriptions""#,
                "00".repeat(16)
            ),
        ),
        ok.replace(r#""subscriptions""#, r#""output":{},"subscriptions""#),
        ok.replace(
            r#""subscriptions""#,
            &format!(
                r#""output":{{"destination_grant":"{}","prefix":"out/"}},"subscriptions""#,
                "6d".repeat(16)
            ),
        ),
    ];
    for (i, body) in bad.iter().enumerate() {
        assert_eq!(
            plugin_binding::create_input(&binding_request(body)).unwrap_err(),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            "case {i}: {body}"
        );
    }
}

/// A binding create body naming `grant` as its `output.destination_grant`.
fn binding_body_with_grant(grant: &str) -> String {
    binding_body(r#"[{"hook":"put.admit","mode":"sync","deadline_ms":5}]"#).replace(
        r#""subscriptions""#,
        &format!(r#""output":{{"destination_grant":"{grant}"}},"subscriptions""#),
    )
}

/// S3.9 follow-up, ALLOW: `output.destination_grant` takes the canonical `gt_…` text `nv-stxctl grant create` prints,
/// decoded to the same 16 bytes its 32 hex digits name; the hex form still works.
#[test]
fn s39_a_binding_create_accepts_the_printed_gt_grant_id_and_hex() {
    for bytes in [[0x6d; 16], [0x01; 16], {
        let mut b = [0u8; 16];
        b[15] = 1;
        b
    }] {
        let id = nv_stx_types::id::DestinationGrantId::from_bytes(bytes).unwrap();
        let text = id.to_text();
        assert!(text.starts_with("gt_"), "{text}");
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let by_text =
            plugin_binding::create_input(&binding_request(&binding_body_with_grant(&text)))
                .unwrap()
                .output;
        let by_hex = plugin_binding::create_input(&binding_request(&binding_body_with_grant(&hex)))
            .unwrap()
            .output;
        assert_eq!(by_text, Some(id), "{text}");
        assert_eq!(by_hex, Some(id), "{hex}");
        assert_eq!(by_text.map(|g| *g.as_bytes()), Some(bytes));
    }
}

/// S3.9 follow-up, DENY: a malformed `gt_` (short, long, uppercase, a first digit above 7, a letter outside the
/// alphabet, all zeros, hex behind the prefix), another kind's text form (`bk_…`, `in_…`), uppercase hex and all-zero
/// hex are each `MGT_FIELD_INVALID`, as before.
#[test]
fn s39_a_malformed_or_foreign_grant_id_is_refused() {
    let text = nv_stx_types::id::DestinationGrantId::from_bytes([0x6d; 16])
        .unwrap()
        .to_text();
    let digits = text.strip_prefix("gt_").unwrap();
    let bad = [
        text[..text.len() - 1].to_owned(),
        format!("{text}0"),
        text.to_uppercase(),
        format!("GT_{digits}"),
        format!("gt_8{}", &digits[1..]),
        format!("gt_{}u", &digits[..25]),
        format!("gt_{}", "0".repeat(26)),
        format!("gt_{}", "6d".repeat(16)),
        format!("gt-{digits}"),
        nv_stx_types::id::BucketId::from_bytes([0x6d; 16])
            .unwrap()
            .to_text(),
        nv_stx_types::id::InstallationId::from_bytes([0x6d; 16])
            .unwrap()
            .to_text(),
        "6D".repeat(16),
        "00".repeat(16),
        String::new(),
    ];
    for (i, grant) in bad.iter().enumerate() {
        assert_eq!(
            plugin_binding::create_input(&binding_request(&binding_body_with_grant(grant)))
                .unwrap_err(),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            "case {i}: {grant}"
        );
    }
}

/// A tenant installation create as CP-023 forwards it: `[tenant]`, no If-Match, fields 4, 9 and 14 filled.
fn installation_request(body: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = tenant_installation::OP_INSTALLATION_CREATE.into();
    r.target_chain.truncate(1);
    r.if_match = None;
    r.body = body.as_bytes().to_vec();
    r
}

fn installation_body(hooks: &str) -> String {
    format!(
        r#"{{"release_digest":"sha256:{}","allowed_hooks":{hooks}}}"#,
        "ab".repeat(32)
    )
}

/// S2.7 task 3 slice 1, ALLOW: CP-023's installation create is on the allowlist (and not the host's); a well-formed body
/// is admitted with the chain's tenant, the digest, and the hooks as sorted codes; `automatic_bucket_activation: false`
/// is accepted.
#[test]
fn s27_an_installation_create_is_admitted_with_its_hooks_sorted() {
    assert!(allowed(
        &Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: [0xc2; 32],
        },
        tenant_installation::OP_INSTALLATION_CREATE
    ));
    assert!(!allowed(
        &Origin::Host,
        tenant_installation::OP_INSTALLATION_CREATE
    ));
    let i = tenant_installation::create_input(&installation_request(&installation_body(
        r#"["object.committed","put.admit"]"#,
    )))
    .unwrap();
    assert_eq!(i.tenant.as_bytes(), &[0x61; 16]);
    assert_eq!(i.release_digest, [0xab; 32]);
    assert_eq!(i.allowed_hooks, [1, 8]);
    let off = installation_body(r#"["put.admit"]"#).replace(
        r#""allowed_hooks""#,
        r#""automatic_bucket_activation":false,"allowed_hooks""#,
    );
    assert!(tenant_installation::create_input(&installation_request(&off)).is_ok());
}

/// S2.7 task 3 slice 1, DENY: a `[tenant, namespace]` chain and a missing field 4 are malformed; an If-Match is 412;
/// each body fault (automatic activation, config, an unknown or unsubscribable hook, a hook twice, no hooks, a digest
/// that is not sha256 hex) is `MGT_FIELD_INVALID`, before any grant.
#[test]
fn s27_a_malformed_installation_create_is_refused_before_any_grant() {
    let ok = installation_body(r#"["put.admit"]"#);
    let mut long = installation_request(&ok);
    long.target_chain = profile_request().target_chain;
    assert_eq!(
        tenant_installation::create_input(&long).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    let mut anon = installation_request(&ok);
    anon.principal = None;
    assert_eq!(
        tenant_installation::create_input(&anon).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    let mut matched = installation_request(&ok);
    matched.if_match = Some(1);
    assert_eq!(
        tenant_installation::create_input(&matched).unwrap_err(),
        err::ERR_REVISION_CONFLICT
    );
    let bad = [
        ok.replace(
            r#""allowed_hooks""#,
            r#""automatic_bucket_activation":true,"allowed_hooks""#,
        ),
        ok.replace(r#""allowed_hooks""#, r#""config":{},"allowed_hooks""#),
        installation_body(r#"["no.such-hook"]"#),
        installation_body(r#"["object.commit-check"]"#),
        installation_body(r#"["put.admit","put.admit"]"#),
        installation_body("[]"),
        r#"{"release_digest":"sha256:AB","allowed_hooks":["put.admit"]}"#.to_owned(),
    ];
    for (i, body) in bad.iter().enumerate() {
        assert_eq!(
            tenant_installation::create_input(&installation_request(body)).unwrap_err(),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            "case {i}: {body}"
        );
    }
}

/// S3.6 task 1: an installation read as CP-023 forwards it: `[tenant]`, field 4 and 14, no key, body or If-Match;
/// the get's one path parameter when `id` is given.
fn installation_read(op: &str, id: Option<&str>) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = op.into();
    r.target_chain.truncate(1);
    r.if_match = None;
    r.idempotency = None;
    r.body = Vec::new();
    r.path_params = id
        .map(|v| nv_stx_mgmt_api::dispatch::PathParam {
            name: "installation_id".into(),
            value: v.into(),
        })
        .into_iter()
        .collect();
    r
}

/// S3.6 task 1, ALLOW: both reads are on CP-023's allowlist (never the host's); a get naming a canonical installation
/// ID and a bare list are admitted for the chain's tenant and the dispatch's principal at its generation.
#[test]
fn s36_installation_reads_are_admitted_for_cp_023() {
    for op in [
        tenant_installation::OP_INSTALLATION_GET,
        tenant_installation::OP_INSTALLATION_LIST,
    ] {
        assert!(allowed(
            &Origin::Provider {
                code: HOST_METHOD_METADATA_DISPATCH,
                provider: "cp-023".into(),
                release_digest: [0xc2; 32],
            },
            op
        ));
        assert!(!allowed(&Origin::Host, op));
    }
    let install = nv_stx_types::id::InstallationId::from_bytes([0x42; 16]).unwrap();
    let i = tenant_installation::read_input(
        &installation_read(
            tenant_installation::OP_INSTALLATION_GET,
            Some(&install.to_text()),
        ),
        true,
    )
    .unwrap();
    assert_eq!(i.tenant.as_bytes(), &[0x61; 16]);
    assert_eq!(i.install, Some(install));
    assert_eq!(i.principal_state_generation, PSG);
    let l = tenant_installation::read_input(
        &installation_read(tenant_installation::OP_INSTALLATION_LIST, None),
        false,
    )
    .unwrap();
    assert_eq!(l.install, None);
}

/// S3.6 task 1, DENY (nv-stx6's tenancy condition): a malformed installation ID (not an ID, another kind's text, the
/// right ID in upper case) is the concealed not-found, the code an unknown or another tenant's installation gets, and
/// its rendered answer is byte for byte that one's; a list with a path parameter, a get without one, a body, a query,
/// an If-Match, no field 4 and field 14 of 0 are malformed.
#[test]
fn s36_a_malformed_installation_id_is_the_concealed_not_found() {
    let install = nv_stx_types::id::InstallationId::from_bytes([0x42; 16]).unwrap();
    let get = |v: &str| {
        tenant_installation::read_input(
            &installation_read(tenant_installation::OP_INSTALLATION_GET, Some(v)),
            true,
        )
    };
    for bad in [
        "in_zzzz".to_owned(),
        "not-an-id".to_owned(),
        nv_stx_types::id::TenantId::from_bytes([0x42; 16])
            .unwrap()
            .to_text(),
        install.to_text().to_uppercase(),
    ] {
        assert_eq!(
            get(&bad).unwrap_err(),
            err::ERR_CONCEALED_NOT_FOUND,
            "{bad}"
        );
    }
    let concealed = |code| {
        let r = plugin_binding::refuse(code, &RID);
        (r.status, r.body)
    };
    assert_eq!(
        concealed(get("in_zzzz").unwrap_err()),
        concealed(err::ERR_CONCEALED_NOT_FOUND)
    );
    let malformed = [
        installation_read(
            tenant_installation::OP_INSTALLATION_LIST,
            Some(&install.to_text()),
        ),
        {
            let mut r = installation_read(tenant_installation::OP_INSTALLATION_LIST, None);
            r.body = b"{}".to_vec();
            r
        },
        {
            let mut r = installation_read(tenant_installation::OP_INSTALLATION_LIST, None);
            r.query = vec![nv_stx_mgmt_api::dispatch::PathParam {
                name: "page_size".into(),
                value: "1".into(),
            }];
            r
        },
        {
            let mut r = installation_read(tenant_installation::OP_INSTALLATION_LIST, None);
            r.if_match = Some(1);
            r
        },
        {
            let mut r = installation_read(tenant_installation::OP_INSTALLATION_LIST, None);
            r.principal = None;
            r
        },
        {
            let mut r = installation_read(tenant_installation::OP_INSTALLATION_LIST, None);
            r.principal_state_generation = 0;
            r
        },
    ];
    for (i, r) in malformed.iter().enumerate() {
        assert_eq!(
            tenant_installation::read_input(r, false).unwrap_err(),
            err::ERR_MALFORMED_MESSAGE,
            "case {i}"
        );
    }
    assert_eq!(
        tenant_installation::read_input(
            &installation_read(tenant_installation::OP_INSTALLATION_GET, None),
            true
        )
        .unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
}

fn stored_installation() -> nv_stx_metadata::records::tenant_installation::TenantInstallation {
    nv_stx_metadata::records::tenant_installation::TenantInstallation {
        install_id: vec![0x42; 16],
        generation: 3,
        release_digest: vec![0xab; 32],
        schema_digest: vec![0; 32],
        // put.admit (1), object.committed (8): stored in code order
        allowed_hooks: vec![1, 8],
        desired_state: 1,
        effective_state: 1,
        revocation_floor: 12,
    }
}

/// S3.6 task 1, ALLOW (nv-stx6's conditions (a)-(e)): the view carries the create's two fields, the digests in the
/// create's `sha256:` form (a configless release's all-zero schema digest absent, a configured one present), the hook
/// names in stored code order, the state names, the floor as a decimal string, `automatic_bucket_activation: false`,
/// and nothing else.
#[test]
fn s36_the_installation_view_mirrors_the_create_and_never_activates_a_bucket() {
    let install = nv_stx_types::id::InstallationId::from_bytes([0x42; 16]).unwrap();
    let v = tenant_installation::view_of(&stored_installation()).unwrap();
    let want = serde_json::json!({
        "installation_id": install.to_text(),
        "generation": "3",
        "release_digest": format!("sha256:{}", "ab".repeat(32)),
        "allowed_hooks": ["put.admit", "object.committed"],
        "desired_state": "enabled",
        "effective_state": "pending",
        "revocation_floor": "12",
        "automatic_bucket_activation": false,
    });
    assert_eq!(v, want);
    assert_eq!(
        v["automatic_bucket_activation"],
        serde_json::Value::Bool(false)
    );
    let configured = nv_stx_metadata::records::tenant_installation::TenantInstallation {
        schema_digest: vec![0x5d; 32],
        effective_state: 6,
        desired_state: 2,
        ..stored_installation()
    };
    let v = tenant_installation::view_of(&configured).unwrap();
    assert_eq!(v["schema_digest"], format!("sha256:{}", "5d".repeat(32)));
    assert_eq!(
        (v["desired_state"].as_str(), v["effective_state"].as_str()),
        (Some("disabled"), Some("disabled"))
    );
}

/// S3.6 task 1, DENY (nv-stx6's conditions (a) and (c)): a hook code the catalogue does not name, and an effective
/// state outside the cluster summary's three (a binding's `draining`, an unknown code), have no view: the read is
/// `ERR_INTERNAL`, never a skipped hook or a mapped state.
#[test]
fn s36_an_unknown_hook_or_state_has_no_view() {
    for bad in [
        nv_stx_metadata::records::tenant_installation::TenantInstallation {
            allowed_hooks: vec![1, 250],
            ..stored_installation()
        },
        nv_stx_metadata::records::tenant_installation::TenantInstallation {
            effective_state: 3,
            ..stored_installation()
        },
        nv_stx_metadata::records::tenant_installation::TenantInstallation {
            effective_state: 99,
            ..stored_installation()
        },
        nv_stx_metadata::records::tenant_installation::TenantInstallation {
            desired_state: 0,
            ..stored_installation()
        },
    ] {
        assert!(tenant_installation::view_of(&bad).is_none(), "{bad:?}");
    }
}

/// S2.7 task 3 slice 1: both create events, as the handlers build them, pass SEAM-18's own codec (encode, then
/// decode with every field rule) under their registered kinds; the installation's hooks travel packed.
#[test]
fn s27_both_create_events_pass_the_audit_codec() {
    use nv_stx_metadata::records::plugin_binding::PluginBinding;
    use nv_stx_metadata::records::tenant_installation::TenantInstallation;
    let tenant = nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap();
    let scope = nv_stx_types::NamespaceScope {
        tenant,
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
    };
    let i = tenant_installation::InstallationEvent {
        event_id: [0xAE; 16],
        node: [0x0D; 16],
        boot_epoch: 2,
        tenant,
        actor: PRINCIPAL,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xA7; 32]),
    };
    let install = TenantInstallation {
        install_id: vec![0x42; 16],
        generation: 1,
        release_digest: vec![0xD1; 32],
        schema_digest: vec![0; 32],
        allowed_hooks: vec![1, 8],
        desired_state: 1,
        effective_state: 1,
        revocation_floor: 0,
    };
    let bytes = nv_stx_telemetry::audit::encode(&i.event(&install)).unwrap();
    let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    assert_eq!(
        d.event().kind_code,
        nv_stx_telemetry::audit::kinds::EXT_TENANT_INSTALLATION_CREATED
    );
    let b = plugin_binding::BindingEvent {
        event_id: [0xAF; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xC1; 16]).unwrap(),
        commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
        policy_generation: 4,
        node: [0x0D; 16],
        boot_epoch: 2,
        scope,
        bucket: nv_stx_types::id::BucketId::from_bytes([0x91; 16]).unwrap(),
        actor: PRINCIPAL,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: None,
    };
    let binding = PluginBinding {
        binding_id: vec![0xBD; 16],
        installation_id: vec![0x42; 16],
        release_digest: vec![0xD1; 32],
        effective_state: 2,
        ..Default::default()
    };
    let bytes = nv_stx_telemetry::audit::encode(&b.event(&binding)).unwrap();
    let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    assert_eq!(
        d.event().kind_code,
        nv_stx_telemetry::audit::kinds::EXT_BINDING_CREATED
    );
    // (CT-AUZ-34 1a) the claim record CP-019 appends when the bind transaction claims a second bucket's grant: its own
    // event and outbox IDs, the create's action, the grant as the target, and the IDs the claim wrote
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let grant = nv_stx_types::id::DestinationGrantId::from_bytes([0x6A; 16]).unwrap();
    let claimer = nv_stx_types::id::BindingId::from_bytes([0xBD; 16]).unwrap();
    let outbox = nv_stx_types::id::OutboxEventId::from_bytes([0xC4; 16]).unwrap();
    let draft = b.claim_draft(grant, claimer, [0xA9; 16], outbox).unwrap();
    assert_eq!(draft.event_id, outbox);
    assert_eq!(
        draft.class,
        nv_stx_metadata::outbox::EventClass::AuditRequired
    );
    let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    let ev = d.event();
    assert_eq!(
        ev.kind_code,
        nv_stx_telemetry::audit::kinds::AUZ_DESTINATION_GRANT_CLAIMED
    );
    assert_eq!(ev.event_id, vec![0xA9; 16], "its own event ID");
    assert_eq!(
        ev.action, 107,
        "the plugin-binding create route's audit_code"
    );
    let target = ev.target.as_ref().unwrap();
    assert_eq!(
        (target.resource_kind.as_str(), target.resource_id.as_slice()),
        ("destination_grant", &[0x6A; 16][..])
    );
    let Some(Details::AuzDestinationGrantClaimed(m)) =
        ev.details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("the claim details");
    };
    assert_eq!(m.grant_id, vec![0x6A; 16]);
    assert_eq!(m.binding_id, vec![0xBD; 16]);
    assert_eq!(m.bucket_id, vec![0x91; 16]);
    assert_eq!(m.binding_generation, 1);
    assert_eq!(m.actor_principal_id, PRINCIPAL.to_vec());
}

/// The text of the installation the change requests name.
fn in_text() -> String {
    nv_stx_types::id::InstallationId::from_bytes([0x42; 16])
        .unwrap()
        .to_text()
}

/// An installation enable or disable as CP-023 forwards it: `[tenant]`, the installation as field 6 `installation_id`,
/// no If-Match, fields 4, 9 and 14 filled, no body.
fn installation_change_request(op: &str) -> DispatchRequest {
    let mut r = installation_request("");
    r.operation = op.into();
    r.path_params = vec![nv_stx_mgmt_api::dispatch::PathParam {
        name: tenant_installation::INSTALLATION_ID.into(),
        value: in_text(),
    }];
    r
}

/// S2.7 task 3 lend, ALLOW: CP-023's installation enable and disable are on the allowlist (and not the host's); a
/// request with no body is admitted, naming the chain's tenant, field 6's installation and the caller of fields 4 and 9.
#[test]
fn s27ti_an_installation_change_is_admitted() {
    use tenant_installation::{OP_INSTALLATION_DISABLE, OP_INSTALLATION_ENABLE, change_input};
    for op in [OP_INSTALLATION_ENABLE, OP_INSTALLATION_DISABLE] {
        let cp023 = Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: [0xc2; 32],
        };
        assert!(allowed(&cp023, op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
        let i = change_input(&installation_change_request(op)).unwrap();
        assert_eq!(i.tenant.as_bytes(), &[0x61; 16]);
        assert_eq!(i.install.as_bytes(), &[0x42; 16]);
        assert_eq!(i.caller.principal.as_bytes(), &PRINCIPAL);
    }
}

/// S2.7 task 3 lend, DENY: before any grant, a `[tenant, namespace]` chain and a missing field 4 are malformed; a field 6
/// that names no well-formed installation (missing, another name, another kind's ID, a non-canonical or unparseable
/// text, two entries) is the concealed not-found; an If-Match is 412; any body is `MGT_FIELD_INVALID`.
#[test]
fn s27ti_a_malformed_installation_change_is_refused_before_any_grant() {
    use nv_stx_mgmt_api::dispatch::PathParam;
    use tenant_installation::{OP_INSTALLATION_ENABLE, change_input};
    let ok = || installation_change_request(OP_INSTALLATION_ENABLE);
    let mut long = ok();
    long.target_chain = profile_request().target_chain;
    assert_eq!(change_input(&long).unwrap_err(), err::ERR_MALFORMED_MESSAGE);
    let mut anon = ok();
    anon.principal = None;
    assert_eq!(change_input(&anon).unwrap_err(), err::ERR_MALFORMED_MESSAGE);
    let p = |n: &str, v: &str| PathParam {
        name: n.into(),
        value: v.into(),
    };
    let upper = in_text().to_uppercase().replacen("IN_", "in_", 1);
    assert_ne!(upper, in_text(), "the non-canonical case must differ");
    for params in [
        vec![],
        vec![p("plugin_binding_id", &in_text())],
        vec![p("installation_id", &in_text().replacen("in_", "bd_", 1))],
        vec![p("installation_id", "in_zzzzzzzzzzzzzzzzzzzzzzzzzz")],
        vec![p("installation_id", &upper)],
        vec![
            p("installation_id", &in_text()),
            p("installation_id", &in_text()),
        ],
    ] {
        let mut r = ok();
        r.path_params = params;
        assert_eq!(
            change_input(&r).unwrap_err(),
            err::ERR_CONCEALED_NOT_FOUND,
            "{:?}",
            r.path_params
        );
    }
    let mut matched = ok();
    matched.if_match = Some(1);
    assert_eq!(
        change_input(&matched).unwrap_err(),
        err::ERR_REVISION_CONFLICT
    );
    for body in [&b"{}"[..], b"{\"teardown\":\"drain\"}", b" "] {
        let mut r = ok();
        r.body = body.to_vec();
        assert_eq!(
            change_input(&r).unwrap_err(),
            nv_stx_errors::mgt::MGT_FIELD_INVALID
        );
    }
}

/// S2.7 task 3 lend: both change events, as the handler builds them, pass SEAM-18's own codec under their registered
/// kinds and actions (137, 138), with the tenant, the states and the generation in their details; DENY: a state after
/// that is not the kind's own is refused by the codec, so nothing could commit with it.
#[test]
fn s27ti_both_installation_change_events_pass_the_audit_codec() {
    use nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationChangeAudit;
    use nv_stx_metadata::records::plugin_binding::DesiredState;
    use nv_stx_metadata::records::tenant_installation::TenantInstallation;
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    use tenant_installation::Verb;
    let tenant = nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap();
    let event = || tenant_installation::InstallationEvent {
        event_id: [0xAE; 16],
        node: [0x0D; 16],
        boot_epoch: 2,
        tenant,
        actor: PRINCIPAL,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xA7; 32]),
    };
    let install = |desired: u32, effective: u32, generation: u64| TenantInstallation {
        install_id: vec![0x42; 16],
        generation,
        release_digest: vec![0xD1; 32],
        schema_digest: vec![0; 32],
        allowed_hooks: vec![1, 8],
        desired_state: desired,
        effective_state: effective,
        revocation_floor: 0,
    };
    for (verb, after, old, kind, action, wrong) in [
        (
            Verb::Disable,
            install(2, 6, 2),
            DesiredState::Enabled,
            nv_stx_telemetry::audit::kinds::EXT_TENANT_INSTALLATION_DISABLED,
            138,
            install(1, 2, 2),
        ),
        (
            Verb::Enable,
            install(1, 2, 3),
            DesiredState::Disabled,
            nv_stx_telemetry::audit::kinds::EXT_TENANT_INSTALLATION_ENABLED,
            137,
            install(2, 6, 3),
        ),
    ] {
        let a = InstallationChangeAudit {
            installation: &after,
            old_desired: old,
        };
        let bytes = nv_stx_telemetry::audit::encode(&event().change_event(verb, &a)).unwrap();
        let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
        let ev = d.event();
        assert_eq!((ev.kind_code, ev.action), (kind, action), "{verb:?}");
        let details = ev.details.as_ref().and_then(|x| x.details.as_ref());
        let (t, o, n, g) = match details {
            Some(Details::ExtTenantInstallationEnabled(x)) => (
                x.tenant_id.clone(),
                x.old_desired_state,
                x.new_desired_state,
                x.generation,
            ),
            Some(Details::ExtTenantInstallationDisabled(x)) => (
                x.tenant_id.clone(),
                x.old_desired_state,
                x.new_desired_state,
                x.generation,
            ),
            other => panic!("{verb:?}: {other:?}"),
        };
        assert_eq!(
            (t.as_slice(), o, n, g),
            (
                &[0x61u8; 16][..],
                old as u32,
                after.desired_state,
                after.generation
            )
        );
        let wrong = InstallationChangeAudit {
            installation: &wrong,
            old_desired: old,
        };
        assert!(nv_stx_telemetry::audit::encode(&event().change_event(verb, &wrong)).is_err());
    }
}

/// S4.7 slice 5, nv-stx5's condition (3): a kernel grant carries the operation it was minted for, and each metadata
/// scope takes only its own. DENY: a security-profile grant never builds a role-binding scope, and a role-binding grant
/// never builds a profile scope (`MD_SCOPE_VIOLATION`). ALLOW: each grant builds its own operation's scope.
#[test]
fn s47_5_a_grant_builds_only_its_own_operations_scope() {
    use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
    use nv_stx_types::context::NamespaceAdminOp;
    let now = 1_800_000_000_000i128;
    let local = grant_local();
    let mint = |op| {
        grant_for_op(
            op,
            grant_scope(),
            1_800_000_002_000,
            clock(now, 0),
            |s| Ok(admitted_live(s)),
            &local,
        )
        .unwrap()
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let actor = nv_stx_types::id::PrincipalId::from_bytes(PRINCIPAL).unwrap();
    // DENY both ways
    let profile = mint(NamespaceAdminOp::SecurityProfileUpdate);
    assert_eq!(profile.op(), NamespaceAdminOp::SecurityProfileUpdate);
    assert_eq!(
        MetadataScope::for_role_binding_admin(profile, commit, actor, None)
            .unwrap_err()
            .code(),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        MetadataScope::for_namespace_profile(
            mint(NamespaceAdminOp::RoleBindingWrite),
            commit,
            actor
        )
        .unwrap_err()
        .code(),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
    // ALLOW each its own
    let p = MetadataScope::for_namespace_profile(
        mint(NamespaceAdminOp::SecurityProfileUpdate),
        commit,
        actor,
    )
    .unwrap();
    assert_eq!(p.purpose(), ScopePurpose::NamespaceProfileAdmin);
    let r = MetadataScope::for_role_binding_admin(
        mint(NamespaceAdminOp::RoleBindingWrite),
        commit,
        actor,
        Some(actor),
    )
    .unwrap();
    assert_eq!(r.purpose(), ScopePurpose::RoleBindingAdmin);
    assert_eq!(r.binding_subject(), Some(&actor));
}

/// The text of the binding the change requests name.
fn bd_text() -> String {
    nv_stx_types::id::BindingId::from_bytes([0xBD; 16])
        .unwrap()
        .to_text()
}

fn path_param(name: &str, value: &str) -> nv_stx_mgmt_api::dispatch::PathParam {
    nv_stx_mgmt_api::dispatch::PathParam {
        name: name.into(),
        value: value.into(),
    }
}

/// A binding enable or disable as CP-023 forwards it: `[tenant, namespace, bucket]`, the binding as field 6
/// `plugin_binding_id`, no If-Match, fields 4, 9 and 14 filled, `body` verbatim.
fn change_request(op: &str, body: &[u8]) -> DispatchRequest {
    let mut r = binding_request("");
    r.operation = op.into();
    r.path_params = vec![path_param(plugin_binding::PLUGIN_BINDING_ID, &bd_text())];
    r.body = body.to_vec();
    r
}

/// S2.7 task 3 slice 3, ALLOW: CP-023's binding enable and disable are on the allowlist (and nobody else's); an enable
/// with no body and a disable with `{"teardown":"drain"}` are admitted, naming the chain's bucket, field 6's binding
/// and the caller of fields 4 and 9.
#[test]
fn s27c_a_binding_change_is_admitted() {
    use plugin_binding::{Change, OP_BINDING_DISABLE, OP_BINDING_ENABLE, change_input};
    for op in [OP_BINDING_ENABLE, OP_BINDING_DISABLE] {
        let cp023 = Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: [0xc2; 32],
        };
        assert!(allowed(&cp023, op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
    }
    let e = change_input(&change_request(OP_BINDING_ENABLE, b""), Change::Enable).unwrap();
    let d = change_input(
        &change_request(OP_BINDING_DISABLE, br#"{"teardown":"drain"}"#),
        Change::Disable,
    )
    .unwrap();
    for i in [e, d] {
        assert_eq!(i.bucket.as_bytes(), &[0x91; 16]);
        assert_eq!(i.binding.as_bytes(), &[0xBD; 16]);
        assert_eq!(i.caller.principal.as_bytes(), &PRINCIPAL);
    }
}

/// S2.7 task 3 slice 3, DENY: a chain other than `[tenant, namespace, bucket]` (shorter, or with a fourth scope of the
/// kind 4, System under nv-stx3's R21), a request without its caller, an If-Match, an enable with a body, and a disable whose body is
/// absent, unknown or names another teardown are refused before any grant; a field 6 that names no well-formed binding
/// (missing, another name, another kind's ID, unparseable or non-canonical text, two entries) is the concealed
/// not-found (nv-stx3's SEAM-17 ruling: storage re-parses it). (S3.9: a `cancel` teardown is admitted, see
/// `s39_a_cancel_disable_is_admitted_and_answered_200`.)
#[test]
fn s27c_a_malformed_binding_change_is_refused_before_any_grant() {
    use plugin_binding::{
        Change, OP_BINDING_DISABLE, OP_BINDING_ENABLE, PLUGIN_BINDING_ID, change_input,
    };
    let drain = &br#"{"teardown":"drain"}"#[..];
    let upper = bd_text().to_uppercase().replacen("BD_", "bd_", 1);
    assert_ne!(upper, bd_text());
    for (op, change, body) in [
        (OP_BINDING_ENABLE, Change::Enable, &b""[..]),
        (OP_BINDING_DISABLE, Change::Disable, drain),
    ] {
        let mut short = change_request(op, body);
        short.target_chain.pop();
        assert_eq!(
            change_input(&short, change).unwrap_err(),
            err::ERR_MALFORMED_MESSAGE
        );
        let mut deep = change_request(op, body);
        deep.target_chain.push(ScopeRef {
            kind: 4,
            id: vec![0xBD; 16],
        });
        assert_eq!(
            change_input(&deep, change).unwrap_err(),
            err::ERR_MALFORMED_MESSAGE
        );
        for params in [
            vec![],
            vec![path_param("binding_id", &bd_text())],
            vec![path_param(
                PLUGIN_BINDING_ID,
                &bd_text().replacen("bd_", "cb_", 1),
            )],
            vec![path_param(
                PLUGIN_BINDING_ID,
                "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz",
            )],
            vec![path_param(PLUGIN_BINDING_ID, &upper)],
            vec![
                path_param(PLUGIN_BINDING_ID, &bd_text()),
                path_param(PLUGIN_BINDING_ID, &bd_text()),
            ],
        ] {
            let mut r = change_request(op, body);
            r.path_params = params;
            assert_eq!(
                change_input(&r, change).unwrap_err(),
                err::ERR_CONCEALED_NOT_FOUND,
                "{:?}",
                r.path_params
            );
        }
        let mut anon = change_request(op, body);
        anon.principal = None;
        assert_eq!(
            change_input(&anon, change).unwrap_err(),
            err::ERR_MALFORMED_MESSAGE
        );
        let mut matched = change_request(op, body);
        matched.if_match = Some(1);
        assert_eq!(
            change_input(&matched, change).unwrap_err(),
            err::ERR_REVISION_CONFLICT
        );
    }
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    assert_eq!(
        change_input(&change_request(OP_BINDING_ENABLE, b"{}"), Change::Enable).unwrap_err(),
        invalid
    );
    for body in [
        &b""[..],
        b"{}",
        br#"{"teardown":"now"}"#,
        br#"{"teardown":"drain","force":true}"#,
    ] {
        assert_eq!(
            change_input(&change_request(OP_BINDING_DISABLE, body), Change::Disable).unwrap_err(),
            invalid,
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

/// S3.9 (CT-EXT-38): a disable with `{"teardown":"cancel"}` is admitted (no longer 501 `ERR_FEATURE_PLANNED`) and names
/// CP-019's cancel, never a silent drain; a drain and an enable name what they named before; and a committed cancel is
/// answered 200 with the binding's new generation as its ETag.
#[test]
fn s39_a_cancel_disable_is_admitted_and_answered_200() {
    use nv_stx_cp_019_tikv_metadata::plugin_binding::{BindingChangeDone, Change as Md};
    use plugin_binding::{Change, OP_BINDING_DISABLE, OP_BINDING_ENABLE, change_input};
    let cancel = change_input(
        &change_request(OP_BINDING_DISABLE, br#"{"teardown":"cancel"}"#),
        Change::Disable,
    )
    .unwrap();
    assert!(cancel.cancel);
    assert_eq!(cancel.md(Change::Disable), Md::Cancel);
    let drain = change_input(
        &change_request(OP_BINDING_DISABLE, br#"{"teardown":"drain"}"#),
        Change::Disable,
    )
    .unwrap();
    assert!(!drain.cancel);
    assert_eq!(drain.md(Change::Disable), Md::Disable);
    let enable = change_input(&change_request(OP_BINDING_ENABLE, b""), Change::Enable).unwrap();
    assert_eq!(enable.md(Change::Enable), Md::Enable);
    let done = BindingChangeDone {
        binding: cancel.binding,
        generation: 2,
        binding_set_generation: 2,
        states: None,
        changed: true,
        audit: nv_stx_metadata::authority::OutboxPosition {
            partition: 0,
            commit_order: 7,
        },
        audit_event_id: [0xAE; 16],
        replayed: false,
    };
    let answer = plugin_binding::change_answer(
        Ok(done),
        cancel.scope,
        &RID,
        nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
    );
    assert_eq!(answer.status, 200);
    assert_eq!(answer.etag_revision, Some(2));
}

/// A binding read as CP-023 forwards it: `[tenant, namespace, bucket]`, the binding as field 6 `plugin_binding_id`,
/// field 4 and 14 filled, no idempotency binding (a read is never keyed), no If-Match and no body.
fn read_request() -> DispatchRequest {
    let mut r = change_request(plugin_binding::OP_BINDING_GET, b"");
    r.idempotency = None;
    r
}

/// S2.7 binding read, ALLOW: CP-023's `metadata.plugin_bindings.get` is on the allowlist (and nobody else's: not the
/// host, not CP-005); a read with no idempotency binding, If-Match or body is admitted, naming the chain's scope and
/// bucket, field 6's binding and field 4's principal as the reader.
#[test]
fn s27g_a_binding_read_is_admitted_for_cp023_only() {
    use plugin_binding::{OP_BINDING_GET, read_input};
    let provider = |name: &str| Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: name.into(),
        release_digest: [0xc2; 32],
    };
    assert!(allowed(&provider("cp-023"), OP_BINDING_GET));
    assert!(!allowed(&provider("cp-005"), OP_BINDING_GET));
    assert!(!allowed(&Origin::Host, OP_BINDING_GET));
    let i = read_input(&read_request()).unwrap();
    assert_eq!(i.scope.tenant.as_bytes(), &[0x61; 16]);
    assert_eq!(i.bucket.as_bytes(), &[0x91; 16]);
    assert_eq!(i.binding.as_bytes(), &[0xBD; 16]);
    assert_eq!(i.reader.as_bytes(), &PRINCIPAL);
    // a stray idempotency binding is neither required nor read
    let mut keyed = read_request();
    keyed.idempotency = binding_request("").idempotency;
    assert_eq!(read_input(&keyed).unwrap(), i);
}

/// S2.7 binding read, DENY: a chain other than `[tenant, namespace, bucket]`, no principal (field 4) and no principal
/// state generation (field 14) are malformed; a field 6 that names no well-formed binding (missing, another name,
/// another kind's ID, unparseable or non-canonical text, two entries) is the concealed not-found; an If-Match is 412 and
/// a body 422; each before any grant or read.
#[test]
fn s27g_a_malformed_binding_read_is_refused_before_any_grant() {
    use plugin_binding::{PLUGIN_BINDING_ID, read_input};
    let mut short = read_request();
    short.target_chain.pop();
    let mut deep = read_request();
    deep.target_chain.push(ScopeRef {
        kind: 4,
        id: vec![0xBD; 16],
    });
    let mut anon = read_request();
    anon.principal = None;
    let mut unverified = read_request();
    unverified.principal_state_generation = 0;
    for r in [short, deep, anon, unverified] {
        assert_eq!(read_input(&r).unwrap_err(), err::ERR_MALFORMED_MESSAGE);
    }
    let upper = bd_text().to_uppercase().replacen("BD_", "bd_", 1);
    for params in [
        vec![],
        vec![path_param("binding_id", &bd_text())],
        vec![path_param(
            PLUGIN_BINDING_ID,
            &bd_text().replacen("bd_", "cb_", 1),
        )],
        vec![path_param(
            PLUGIN_BINDING_ID,
            "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz",
        )],
        vec![path_param(PLUGIN_BINDING_ID, &upper)],
        vec![
            path_param(PLUGIN_BINDING_ID, &bd_text()),
            path_param(PLUGIN_BINDING_ID, &bd_text()),
        ],
    ] {
        let mut r = read_request();
        r.path_params = params;
        assert_eq!(
            read_input(&r).unwrap_err(),
            err::ERR_CONCEALED_NOT_FOUND,
            "{:?}",
            r.path_params
        );
    }
    let mut matched = read_request();
    matched.if_match = Some(1);
    assert_eq!(
        read_input(&matched).unwrap_err(),
        err::ERR_REVISION_CONFLICT
    );
    let mut bodied = read_request();
    bodied.body = b"{}".to_vec();
    assert_eq!(
        read_input(&bodied).unwrap_err(),
        nv_stx_errors::mgt::MGT_FIELD_INVALID
    );
}

/// A stored binding as CP-019's read answers it: a sync `put.admit` subscription with a deadline and an async
/// `object.committed` one without.
fn stored_binding() -> nv_stx_metadata::records::plugin_binding::PluginBinding {
    use nv_stx_metadata::records::plugin_binding::{
        DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
    };
    PluginBinding {
        binding_id: vec![0xBD; 16],
        generation: 2,
        bucket_id: vec![0x91; 16],
        installation_id: vec![0x42; 16],
        installation_generation: 1,
        release_digest: vec![0xD1; 32],
        schema_digest: vec![0; 32],
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: EffectiveState::Active as i32,
        reason: 0,
        subscriptions: vec![
            Subscription {
                hook: 1,
                mode: HookMode::Sync as i32,
                required: true,
                deadline_ms: 5000,
            },
            Subscription {
                hook: 8,
                mode: HookMode::Async as i32,
                required: false,
                deadline_ms: 0,
            },
        ],
        order: 1,
        settings: None,
        output: None,
        created_by: None,
    }
}

/// S2.7 binding read, ALLOW: the owner's read answers 200 with the generation as the ETag, no `AuditRef` (a read), and
/// the `PluginBindingView` whose members are exactly the component's (read from `components.v1.json`, an independent
/// oracle: every required member present, no member the component does not declare, the subscription items likewise),
/// with the stored values; a disabled one reads `disabled`/`disabled`. DENY: every concealed cause (CP-019's for a
/// non-owner, another namespace or bucket, an unknown binding; storage's own for a malformed field 6) is the same 404
/// body byte for byte, with no detail code, no ETag and no view; a stored code this build cannot name is 500, never a
/// partial view.
#[test]
fn s27g_the_owners_read_renders_the_view_and_every_concealed_cause_one_body() {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode, EffectiveState};
    use plugin_binding::{read_answer, read_input};
    let components: serde_json::Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/openapi/components.v1.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let schema = &components["components"]["schemas"]["PluginBindingView"];
    assert_eq!(schema["additionalProperties"], false);
    let item = &schema["properties"]["subscriptions"]["items"];
    assert_eq!(item["additionalProperties"], false);
    let fits = |v: &serde_json::Value, s: &serde_json::Value| {
        let o = v.as_object().unwrap();
        let declared = s["properties"].as_object().unwrap();
        o.keys().all(|k| declared.contains_key(k))
            && s["required"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| o.contains_key(r.as_str().unwrap()))
    };
    let ok = read_answer(Ok(stored_binding()), &RID);
    assert_eq!(ok.status, 200);
    assert_eq!(ok.etag_revision, Some(2));
    assert!(ok.audit_ref.is_empty());
    let v: serde_json::Value = serde_json::from_slice(&ok.body).unwrap();
    assert!(fits(&v, schema), "{v}");
    for s in v["subscriptions"].as_array().unwrap() {
        assert!(fits(s, item), "{s}");
    }
    assert_eq!(v["binding_id"], bd_text());
    assert_eq!(v["generation"], "2");
    assert_eq!(v["desired_state"], "enabled");
    assert_eq!(v["effective_state"], "active");
    assert_eq!(v["release_digest"], format!("sha256:{}", "d1".repeat(32)));
    assert_eq!(
        v["subscriptions"],
        serde_json::json!([
            {"hook": "put.admit", "mode": "sync", "required": true, "deadline_ms": 5000},
            {"hook": "object.committed", "mode": "async", "required": false},
        ])
    );
    let off = nv_stx_metadata::records::plugin_binding::PluginBinding {
        generation: 3,
        desired_state: DesiredState::Disabled as i32,
        disable_mode: DisableMode::Drain as i32,
        effective_state: EffectiveState::Disabled as i32,
        ..stored_binding()
    };
    let d = read_answer(Ok(off), &RID);
    let v: serde_json::Value = serde_json::from_slice(&d.body).unwrap();
    assert_eq!(
        (d.etag_revision, &v["desired_state"], &v["effective_state"]),
        (
            Some(3),
            &serde_json::json!("disabled"),
            &serde_json::json!("disabled")
        )
    );
    // DENY: one body for every concealed cause
    let concealed = read_answer(
        Err(nv_stx_errors::NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()),
        &RID,
    );
    let mut malformed = read_request();
    malformed.path_params = vec![path_param(
        plugin_binding::PLUGIN_BINDING_ID,
        "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz",
    )];
    let early = plugin_binding::refuse(read_input(&malformed).unwrap_err(), &RID);
    assert_eq!(concealed.status, 404);
    assert_eq!(concealed.body, early.body);
    assert_eq!(detail_code(&concealed), "");
    assert!(concealed.etag_revision.is_none() && concealed.audit_ref.is_empty());
    assert!(!String::from_utf8_lossy(&concealed.body).contains("bd_"));
    // a stored mode this build cannot name: 500, no view
    let mut odd = stored_binding();
    odd.subscriptions[1].mode = 99;
    let bad = read_answer(Ok(odd), &RID);
    assert_eq!(bad.status, 500);
    assert!(bad.etag_revision.is_none());
}

/// S2.7 task 3 slice 3: the enable and disable events pass the SEAM-18 codec (encode, then decode with every field
/// rule) under their registered kinds, with their route's action and the states and generations as given. (#2685 L1,
/// review HIGH) A disable of a suspended binding, which stays Suspended, passes too, so its route is served.
#[test]
fn s27c_both_change_events_pass_the_audit_codec() {
    use nv_stx_cp_019_tikv_metadata::plugin_binding::ChangeAudit;
    use nv_stx_metadata::records::plugin_binding::{EffectiveState, PluginBinding};
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
    };
    let common = || plugin_binding::BindingEvent {
        event_id: [0xAF; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xC1; 16]).unwrap(),
        commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
        policy_generation: 4,
        node: [0x0D; 16],
        boot_epoch: 2,
        scope,
        bucket: nv_stx_types::id::BucketId::from_bytes([0x91; 16]).unwrap(),
        actor: PRINCIPAL,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xA7; 32]),
    };
    let binding = PluginBinding {
        binding_id: vec![0xBD; 16],
        generation: 3,
        installation_id: vec![0x42; 16],
        release_digest: vec![0xD1; 32],
        ..Default::default()
    };
    for (change, from, to, wrong_to, kind, action) in [
        (
            plugin_binding::Change::Enable,
            EffectiveState::Disabled,
            EffectiveState::Active,
            EffectiveState::Disabled,
            nv_stx_telemetry::audit::kinds::EXT_BINDING_ENABLED,
            108,
        ),
        (
            plugin_binding::Change::Disable,
            EffectiveState::Active,
            EffectiveState::Disabled,
            EffectiveState::Active,
            nv_stx_telemetry::audit::kinds::EXT_BINDING_DISABLED,
            109,
        ),
        (
            plugin_binding::Change::Disable,
            EffectiveState::Suspended,
            EffectiveState::Suspended,
            EffectiveState::Active,
            nv_stx_telemetry::audit::kinds::EXT_BINDING_DISABLED,
            109,
        ),
    ] {
        let e = plugin_binding::ChangeEvent {
            change,
            common: common(),
        };
        let a = ChangeAudit {
            binding: &binding,
            from,
            to,
            binding_set_generation: 5,
        };
        let bytes = nv_stx_telemetry::audit::encode(&e.event(&a)).unwrap();
        let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
        let ev = d.event();
        assert_eq!((ev.kind_code, ev.action), (kind, action));
        let got = match ev.details.as_ref().and_then(|x| x.details.as_ref()) {
            Some(Details::ExtBindingEnabled(x)) => (
                x.from_state,
                x.to_state,
                x.binding_generation,
                x.binding_set_generation,
            ),
            Some(Details::ExtBindingDisabled(x)) => (
                x.from_state,
                x.to_state,
                x.binding_generation,
                x.binding_set_generation,
            ),
            other => panic!("{other:?}"),
        };
        assert_eq!(got, (from as u32, to as u32, 3, 5));
        // DENY: the other kind's state after is refused by the codec (an enable never lands Disabled, a disable never
        // lands Active)
        let wrong = ChangeAudit { to: wrong_to, ..a };
        assert!(nv_stx_telemetry::audit::encode(&e.event(&wrong)).is_err());
    }
}

/// S2.7 task 3 slice 3: a disable makes the bucket's `put.admit` plan empty again, and a re-enable runs the gate again,
/// read through the plan reader (`exec::binding_gate`) from the binding generation CP-019's change writes
/// (`next_binding`).
#[test]
fn s27c_a_disable_empties_the_buckets_plan_and_a_re_enable_restores_it() {
    use crate::exec::binding_gate::{Plan, plan_from};
    use nv_stx_cp_019_tikv_metadata::plugin_binding::{Target, next_binding};
    use nv_stx_metadata::records::plugin_binding::{
        DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
    };
    let release = [0xD1; 32];
    let active = PluginBinding {
        binding_id: vec![0xBD; 16],
        generation: 1,
        bucket_id: vec![0x91; 16],
        installation_id: vec![0x42; 16],
        installation_generation: 1,
        release_digest: release.to_vec(),
        schema_digest: vec![0; 32],
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: EffectiveState::Active as i32,
        reason: 0,
        subscriptions: vec![Subscription {
            hook: 1,
            mode: HookMode::Sync as i32,
            required: true,
            deadline_ms: 50,
        }],
        order: 1,
        settings: None,
        output: None,
        created_by: None,
    };
    assert_eq!(
        plan_from(std::slice::from_ref(&active), Some(release)),
        Plan::Run
    );
    let off = next_binding(&active, Target::Disabled).unwrap().unwrap();
    assert_eq!(
        plan_from(std::slice::from_ref(&off), Some(release)),
        Plan::Empty
    );
    let on = next_binding(
        &off,
        Target::Enabled {
            effective: EffectiveState::Active,
            installation_generation: 1,
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(on.generation, 3);
    assert_eq!(plan_from(&[on], Some(release)), Plan::Run);
    // a re-enable whose release is not staged here is Pending: its required gate refuses, never runs or passes
    let pending = next_binding(
        &off,
        Target::Enabled {
            effective: EffectiveState::Pending,
            installation_generation: 1,
        },
    )
    .unwrap()
    .unwrap();
    assert!(matches!(
        plan_from(&[pending], Some(release)),
        Plan::Refuse(_)
    ));
}

/// S4.3 slices (a)+(b), nv-stx7's condition 9 (SEAM-02 `NamespaceAdminOp::KeyRewrap`): DENY a key-rewrap grant
/// building the profile update's or the role-binding write's scope, and a profile-update grant building the rewrap
/// scope (`MD_SCOPE_VIOLATION`); ALLOW the key-rewrap grant building its own `KeyRewrapAdmin` scope (purpose 48).
#[test]
fn s43_a_key_rewrap_grant_builds_only_the_rewrap_scope() {
    use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
    use nv_stx_types::context::NamespaceAdminOp;
    let now = 1_800_000_000_000i128;
    let local = grant_local();
    let mint = |op| {
        grant_for_op(
            op,
            grant_scope(),
            1_800_000_002_000,
            clock(now, 0),
            |s| Ok(admitted_live(s)),
            &local,
        )
        .unwrap()
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let actor = nv_stx_types::id::PrincipalId::from_bytes(PRINCIPAL).unwrap();
    let violation = nv_stx_errors::md::MD_SCOPE_VIOLATION;
    let rewrap = mint(NamespaceAdminOp::KeyRewrap);
    assert_eq!(rewrap.op(), NamespaceAdminOp::KeyRewrap);
    assert_eq!(
        MetadataScope::for_namespace_profile(rewrap, commit, actor)
            .unwrap_err()
            .code(),
        violation
    );
    assert_eq!(
        MetadataScope::for_role_binding_admin(
            mint(NamespaceAdminOp::KeyRewrap),
            commit,
            actor,
            Some(actor)
        )
        .unwrap_err()
        .code(),
        violation
    );
    assert_eq!(
        MetadataScope::for_key_rewrap_admin(
            mint(NamespaceAdminOp::SecurityProfileUpdate),
            commit,
            actor
        )
        .unwrap_err()
        .code(),
        violation
    );
    assert_eq!(
        MetadataScope::for_key_rewrap_admin(
            mint(NamespaceAdminOp::RoleBindingWrite),
            commit,
            actor
        )
        .unwrap_err()
        .code(),
        violation
    );
    // ALLOW: its own scope
    let k = MetadataScope::for_key_rewrap_admin(mint(NamespaceAdminOp::KeyRewrap), commit, actor)
        .unwrap();
    assert_eq!(k.purpose(), ScopePurpose::KeyRewrapAdmin);
    assert_eq!(k.purpose() as u8, 48);
}

/// A config PATCH body naming `digest` (64 hex) with `changes` (JSON text).
fn config_patch_body(digest: &str, changes: &str) -> Vec<u8> {
    format!(r#"{{"schema_digest":"sha256:{digest}","changes":{changes}}}"#).into_bytes()
}

/// S2.7 task 3 slice 4, ALLOW: CP-023's config read and change are on the allowlist (and nobody else's); a read with
/// fields 4 and 14, field 6 and no key, If-Match or body is admitted, and a PATCH with its If-Match and a well-formed
/// body is admitted with the digest and the changes as sent, in order.
#[test]
fn s27g_the_config_routes_are_admitted() {
    use nv_stx_mgmt_api::pcfg::settings::Change as PcfgChange;
    use plugin_binding::{
        OP_BINDING_CONFIG_GET, OP_BINDING_CONFIG_UPDATE, config_get_input, config_update_input,
    };
    for op in [OP_BINDING_CONFIG_GET, OP_BINDING_CONFIG_UPDATE] {
        let cp023 = Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: [0xc2; 32],
        };
        assert!(allowed(&cp023, op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
        let cp005 = Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-005".into(),
            release_digest: [0xc5; 32],
        };
        assert!(!allowed(&cp005, op), "{op}");
    }
    let mut get = change_request(OP_BINDING_CONFIG_GET, b"");
    get.idempotency = None;
    let g = config_get_input(&get).unwrap();
    assert_eq!(g.bucket.as_bytes(), &[0x91; 16]);
    assert_eq!(g.binding.as_bytes(), &[0xBD; 16]);
    assert_eq!(g.actor.as_bytes(), &PRINCIPAL);
    let mut patch = change_request(
        OP_BINDING_CONFIG_UPDATE,
        &config_patch_body(
            &"5c".repeat(32),
            r#"[{"op":"set","path":"/mode","value":"observe"},{"op":"unset","path":"/max_id_len"}]"#,
        ),
    );
    patch.if_match = Some(4);
    let u = config_update_input(&patch).unwrap();
    assert_eq!((u.if_match, u.schema_digest), (4, [0x5c; 32]));
    assert_eq!(u.binding.as_bytes(), &[0xBD; 16]);
    assert_eq!(
        u.changes,
        vec![
            PcfgChange::Set {
                path: "/mode".into(),
                value: serde_json::json!("observe"),
            },
            PcfgChange::Unset {
                path: "/max_id_len".into(),
            },
        ]
    );
}

/// S2.7 task 3 slice 4, DENY: a read with an If-Match (412), a body or no field 14 (malformed), or a field 6 naming no
/// well-formed binding (concealed); a PATCH without If-Match (428), without its caller (malformed), with a field 6
/// naming no binding (concealed), or with a body that is not `{"schema_digest","changes"}` of well-formed changes (an
/// unknown member, a bad digest text, an unknown op, a set without a value, an unset with one, a change with another
/// member, a path that is no string): each refused before any grant.
#[test]
fn s27g_a_malformed_config_request_is_refused_before_any_grant() {
    use plugin_binding::{
        OP_BINDING_CONFIG_GET, OP_BINDING_CONFIG_UPDATE, PLUGIN_BINDING_ID, config_get_input,
        config_update_input,
    };
    let get = || {
        let mut r = change_request(OP_BINDING_CONFIG_GET, b"");
        r.idempotency = None;
        r
    };
    let mut r = get();
    r.if_match = Some(1);
    assert_eq!(
        config_get_input(&r).unwrap_err(),
        err::ERR_REVISION_CONFLICT
    );
    let mut r = get();
    r.body = b"{}".to_vec();
    assert_eq!(
        config_get_input(&r).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    let mut r = get();
    r.principal_state_generation = 0;
    assert_eq!(
        config_get_input(&r).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    let mut r = get();
    r.path_params = vec![path_param(
        PLUGIN_BINDING_ID,
        "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz",
    )];
    assert_eq!(
        config_get_input(&r).unwrap_err(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    let good = config_patch_body(&"5c".repeat(32), "[]");
    let patch = |body: &[u8]| {
        let mut r = change_request(OP_BINDING_CONFIG_UPDATE, body);
        r.if_match = Some(1);
        r
    };
    config_update_input(&patch(&good)).unwrap();
    let mut blind = patch(&good);
    blind.if_match = None;
    assert_eq!(
        config_update_input(&blind).unwrap_err(),
        err::ERR_PRECONDITION_REQUIRED
    );
    let mut anon = patch(&good);
    anon.idempotency = None;
    assert_eq!(
        config_update_input(&anon).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    let mut nobody = patch(&good);
    nobody.path_params = vec![];
    assert_eq!(
        config_update_input(&nobody).unwrap_err(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    let d = "5c".repeat(32);
    for body in [
        format!(r#"{{"schema_digest":"sha256:{d}","changes":[],"schema_version":"1"}}"#)
            .into_bytes(),
        br#"{"schema_digest":"sha256:5c","changes":[]}"#.to_vec(),
        format!(r#"{{"schema_digest":"{d}","changes":[]}}"#).into_bytes(),
        format!(r#"{{"schema_digest":"sha256:{d}"}}"#).into_bytes(),
        config_patch_body(&d, r#"[{"op":"replace","path":"/mode","value":"x"}]"#),
        config_patch_body(&d, r#"[{"op":"set","path":"/mode"}]"#),
        config_patch_body(&d, r#"[{"op":"unset","path":"/mode","value":"x"}]"#),
        config_patch_body(&d, r#"[{"op":"unset","path":"/mode","from":"/x"}]"#),
        config_patch_body(&d, r#"[{"op":"unset","path":7}]"#),
        b"not json".to_vec(),
    ] {
        assert_eq!(
            config_update_input(&patch(&body)).unwrap_err(),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
}

/// S2.7 task 3 slice 4 (SEAM-17 §3.16.6 step 2): the apply step refuses a `schema_digest` other than the one the
/// binding pins with `MGT_FIELD_INVALID`, before any value is looked at; the pinned digest is admitted (a configless
/// binding's empty change list changes nothing).
#[test]
fn s27g_apply_refuses_another_schema_digest() {
    use nv_stx_metadata::records::plugin_binding::PluginBinding;
    let row = PluginBinding {
        schema_digest: vec![0; 32],
        ..Default::default()
    };
    assert_eq!(
        plugin_binding::apply_patch(None, &[0x5c; 32], &[], &row, &no_runner()).err(),
        Some(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    let next = plugin_binding::apply_patch(None, &[0; 32], &[], &row, &no_runner()).unwrap();
    assert_eq!((next.settings, next.changed_count), (None, 0));
}

/// A configuration change's callback site with no runner.
fn no_runner() -> descriptor::CallbackSite<'static> {
    descriptor::CallbackSite {
        runner: None,
        release: [0xab; 32],
        scope: nv_stx_types::NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
        },
        bucket: [0x91; 16],
        policy_generation: 7,
    }
}

/// S2.9 G1 (integrate first; a build with no `[dev_gate]` release, as default and generic are): a PATCH of a binding
/// whose pinned release is installed on this node merges and validates under that release's descriptor, and the GET
/// body of the stored result shows the new values (ALLOW). DENY: with the release not installed here (no store, or
/// another release's tree only), the same PATCH is `EXT_PROVIDER_MISSING`, and a refused value is still refused under
/// the installed descriptor; a staged descriptor of another schema is never used for it.
#[test]
fn s29_g1_a_patch_uses_the_installed_release_and_the_get_shows_it() {
    use crate::releases::tests::{Plugin, WORKER, me, scratch};
    use nv_stx_metadata::records::plugin_binding::PluginBinding;
    use nv_stx_mgmt_api::pcfg::settings::Change;
    let root = scratch("scc-g1");
    let release = Plugin::new(WORKER).install(&root);
    let store = crate::releases::ReleaseTree::at(&root, me());
    let digest = installed_release(Some(&store), &release)
        .unwrap()
        .schema_digest();
    let row = PluginBinding {
        schema_digest: digest.to_vec(),
        release_digest: release.to_vec(),
        settings: Some(br#"{"mode":"observe"}"#.to_vec()),
        generation: 3,
        ..Default::default()
    };
    let change = |path: &str, value: serde_json::Value| Change::Set {
        path: path.into(),
        value,
    };
    let patch = |store: Option<&dyn crate::releases::ReleaseStore>, changes: &[Change]| {
        let d = plugin_binding::pinned_descriptor(None, store, &row);
        plugin_binding::apply_patch(d.as_deref(), &digest, changes, &row, &no_runner())
    };
    // ALLOW: PATCH, then the GET body of what CP-019 stores
    let next = patch(
        Some(&store),
        &[change("/max_id_len", serde_json::json!(16))],
    )
    .unwrap();
    assert_eq!(next.changed_count, 1);
    let values = descriptor::config_values(next.settings.as_deref()).unwrap();
    assert_eq!(
        values,
        serde_json::json!({"max_id_len": 16, "mode": "observe"})
    );
    let body: serde_json::Value = serde_json::from_slice(
        &plugin_binding::config_body(Some(values), row.generation + 1, &digest).unwrap(),
    )
    .unwrap();
    assert_eq!(
        body["values"],
        serde_json::json!({"max_id_len": 16, "mode": "observe"})
    );
    assert_eq!(body["revision"], serde_json::json!("4"));
    // DENY: a value the installed descriptor refuses
    assert_eq!(
        patch(Some(&store), &[change("/mode", serde_json::json!("off"))]).err(),
        Some(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    // DENY: the pinned release is not installed on this node
    let empty_root = scratch("scc-g1-empty");
    let empty = crate::releases::ReleaseTree::at(&empty_root, me());
    for store in [None, Some(&empty as &dyn crate::releases::ReleaseStore)] {
        assert_eq!(
            patch(store, &[change("/mode", serde_json::json!("enforce"))]).err(),
            Some(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
        );
    }
    // PRESERVE: a staged ([dev_gate]) descriptor of the pinned schema is still used, with no store; it is never used
    // for a binding pinning another schema
    let staged = std::sync::Arc::new(
        descriptor::StagedDescriptor::admit(&crate::releases::tests::descriptor()).unwrap(),
    );
    assert!(plugin_binding::pinned_descriptor(Some(&staged), None, &row).is_some());
    let other = PluginBinding {
        schema_digest: vec![0xcd; 32],
        ..row.clone()
    };
    assert!(plugin_binding::pinned_descriptor(Some(&staged), None, &other).is_none());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&empty_root);
}

/// (S2.9 G3) An options request as CP-023 forwards it: the binding then `field` as field 6, no key, `body` verbatim.
fn options_request(field: &str, body: &[u8]) -> DispatchRequest {
    let mut r = change_request(plugin_binding::OP_BINDING_CONFIG_OPTIONS, body);
    r.idempotency = None;
    r.path_params
        .push(path_param(plugin_binding::FIELD_ID, field));
    r
}

/// S2.9 G3, ALLOW: CP-023's options query is on the allowlist (and nobody else's); a read naming the binding and the
/// field, with fields 4 and 14 and no key or If-Match, is admitted with the field and the body's page size, search and
/// cursor as sent (an empty body is the default page of 100), and a draft within the dependency bounds is accepted.
#[test]
fn s29_g3_the_options_route_is_admitted() {
    use nv_stx_extension::rpc::callback::OptionsQuery;
    use plugin_binding::{OP_BINDING_CONFIG_OPTIONS, config_options_input};
    let cp023 = Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    assert!(allowed(&cp023, OP_BINDING_CONFIG_OPTIONS));
    assert!(!allowed(&Origin::Host, OP_BINDING_CONFIG_OPTIONS));
    let cp005 = Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-005".into(),
        release_digest: [0xc5; 32],
    };
    assert!(!allowed(&cp005, OP_BINDING_CONFIG_OPTIONS));
    let i = config_options_input(&options_request(
        "mode",
        br#"{"draft":{"max_id_len":8},"search":"obs","cursor":"p2","page_size":20}"#,
    ))
    .unwrap();
    assert_eq!(i.bucket.as_bytes(), &[0x91; 16]);
    assert_eq!(i.binding.as_bytes(), &[0xBD; 16]);
    assert_eq!(i.actor.as_bytes(), &PRINCIPAL);
    let sent = OptionsQuery::new("mode", 20)
        .unwrap()
        .search("obs")
        .unwrap()
        .cursor("p2")
        .unwrap();
    // the draft names no declared dependency (the admitted profile declares none), so the query carries none
    assert_eq!(i.query, sent);
    for body in [&b""[..], b"{}"] {
        let i = config_options_input(&options_request("mode", body)).unwrap();
        assert_eq!(i.query, OptionsQuery::new("mode", 100).unwrap());
    }
}

/// S2.9 G3, DENY: an If-Match (412), no field 14 (malformed), a field 6 naming no well-formed binding or no field
/// (concealed), and a body outside the route's shape or the callback's bounds (an unknown member, a page size of 0 or
/// 201, a search of 129 characters, an empty or non-ASCII cursor, a draft over 16 KiB or with an invalid field ID,
/// a field ID of 129 bytes): each refused before any grant.
#[test]
fn s29_g3_a_malformed_options_request_is_refused_before_any_grant() {
    use plugin_binding::{FIELD_ID, PLUGIN_BINDING_ID, config_options_input};
    let refused = |r: &DispatchRequest| config_options_input(r).unwrap_err();
    let mut r = options_request("mode", b"");
    r.if_match = Some(1);
    assert_eq!(refused(&r), err::ERR_REVISION_CONFLICT);
    let mut r = options_request("mode", b"");
    r.principal_state_generation = 0;
    assert_eq!(refused(&r), err::ERR_MALFORMED_MESSAGE);
    let concealed = err::ERR_CONCEALED_NOT_FOUND;
    for params in [
        vec![path_param(PLUGIN_BINDING_ID, &bd_text())],
        vec![
            path_param(PLUGIN_BINDING_ID, "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz"),
            path_param(FIELD_ID, "mode"),
        ],
        vec![
            path_param(FIELD_ID, "mode"),
            path_param(PLUGIN_BINDING_ID, &bd_text()),
        ],
        vec![
            path_param(PLUGIN_BINDING_ID, &bd_text()),
            path_param("field", "mode"),
        ],
    ] {
        let mut r = options_request("mode", b"");
        r.path_params = params;
        assert_eq!(refused(&r), concealed, "{:?}", r.path_params);
    }
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let big = format!(r#"{{"draft":{{"a":"{}"}}}}"#, "x".repeat(16 * 1024));
    for body in [
        r#"{"limit":5}"#.to_owned(),
        r#"{"page_size":0}"#.to_owned(),
        r#"{"page_size":201}"#.to_owned(),
        r#"{"page_size":"20"}"#.to_owned(),
        format!(r#"{{"search":"{}"}}"#, "s".repeat(129)),
        r#"{"cursor":""}"#.to_owned(),
        r#"{"cursor":"é"}"#.to_owned(),
        big,
        r#"{"draft":{"":1}}"#.to_owned(),
        r#"{"draft":[]}"#.to_owned(),
        "[]".to_owned(),
    ] {
        assert_eq!(
            refused(&options_request("mode", body.as_bytes())),
            invalid,
            "{body}"
        );
    }
    assert_eq!(refused(&options_request(&"f".repeat(129), b"")), invalid);
}

/// (S2.9 G3) One options question: the release, the namespace and the field.
type OptionsAsked = ([u8; 32], [u8; 16], String);

/// (S2.9 G3) A runner answering `page` to every options query and recording what it was asked; it answers no
/// validate query.
struct OptionsStub {
    page: Result<
        nv_stx_extension::rpc::callback::OptionsPage,
        nv_stx_extension_api::errors::ExtError,
    >,
    asked: Mutex<Vec<OptionsAsked>>,
}

impl descriptor::SettingsCallback for OptionsStub {
    fn validate(
        &self,
        _: [u8; 32],
        _: [u8; 16],
        _: &nv_stx_extension::rpc::callback::ValidateQuery,
    ) -> Result<
        nv_stx_extension::rpc::callback::ValidateVerdict,
        nv_stx_extension_api::errors::ExtError,
    > {
        Err(nv_stx_extension_api::errors::ExtError::ProviderUnavailable)
    }

    fn options(
        &self,
        release: [u8; 32],
        namespace: [u8; 16],
        query: &nv_stx_extension::rpc::callback::OptionsQuery,
    ) -> Result<nv_stx_extension::rpc::callback::OptionsPage, nv_stx_extension_api::errors::ExtError>
    {
        self.asked
            .lock()
            .unwrap()
            .push((release, namespace, query.field_id().to_owned()));
        self.page.clone()
    }
}

/// S2.9 G3 (a build with no `[dev_gate]` release, as default and generic are): an options query of a binding whose
/// pinned release is installed on this node, and whose descriptor declares an options callback for the binding scope,
/// runs it on that release in the binding's namespace and answers its page (ALLOW: two choices, the body as the route
/// renders it). DENY: a field the descriptor does not declare (`MGT_FIELD_INVALID`), no runner and a failed runner
/// (`MGT_VALIDATION_UNAVAILABLE`), and the release not installed here (`EXT_PROVIDER_MISSING`).
#[test]
fn s29_g3_an_options_query_runs_the_installed_releases_callback() {
    use crate::releases::tests::{Plugin, WORKER, me, scratch};
    use nv_stx_extension::rpc::callback::{Choice, OptionsPage, OptionsQuery};
    use nv_stx_metadata::records::plugin_binding::PluginBinding;
    // the fixture release, its descriptor declaring an options callback for the binding scope (the schema digest is
    // its scopes', unchanged)
    let mut plugin = Plugin::new(WORKER);
    let mut d: serde_json::Value =
        serde_json::from_slice(&crate::releases::tests::descriptor()).unwrap();
    d["callbacks"] = serde_json::json!([{"name": "mode_choices", "kind": "options",
        "scope": "bucket_binding", "input_schema_digest": format!("sha256:{}", "ab".repeat(32)),
        "output_schema_digest": format!("sha256:{}", "cd".repeat(32)), "dependencies": []}]);
    let bytes = serde_json::to_vec(&d).unwrap();
    let sha: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    plugin.manifest["files"][1]["size"] = bytes.len().into();
    plugin.manifest["files"][1]["sha256"] = sha.into();
    plugin.files[1].1 = bytes;
    let root = scratch("scc-g3");
    let release = plugin.install(&root);
    let store = crate::releases::ReleaseTree::at(&root, me());
    let digest = installed_release(Some(&store), &release)
        .unwrap()
        .schema_digest();
    let row = PluginBinding {
        schema_digest: digest.to_vec(),
        release_digest: release.to_vec(),
        settings: Some(br#"{"mode":"observe"}"#.to_vec()),
        generation: 3,
        ..Default::default()
    };
    let page = || OptionsPage {
        options: vec![
            Choice {
                value: "enforce".into(),
                label: "Enforce".into(),
                available: true,
                reason: String::new(),
            },
            Choice {
                value: "observe".into(),
                label: "Observe only".into(),
                available: false,
                reason: "not on this bucket".into(),
            },
        ],
        next_cursor: None,
        options_revision: Some(2),
    };
    let stub = |answer| OptionsStub {
        page: answer,
        asked: Mutex::new(Vec::new()),
    };
    let query = |field: &str| OptionsQuery::new(field, 50).unwrap();
    let ask = |store: Option<&dyn crate::releases::ReleaseStore>,
               runner: Option<&dyn descriptor::SettingsCallback>,
               field: &str| {
        let d = plugin_binding::pinned_descriptor(None, store, &row);
        let site = descriptor::CallbackSite {
            runner,
            release,
            ..no_runner()
        };
        descriptor::binding_options(d.as_deref(), &row.schema_digest, query(field), &site)
    };
    // ALLOW: the installed release's callback answers two choices; the runner saw the pinned release, the grant's
    // namespace and the field
    let ok = stub(Ok(page()));
    let answered = ask(Some(&store), Some(&ok), "mode").unwrap();
    assert_eq!(answered, page());
    assert_eq!(
        *ok.asked.lock().unwrap(),
        vec![(release, [0x22; 16], "mode".to_owned())]
    );
    let body: serde_json::Value =
        serde_json::from_slice(&plugin_binding::options_body(&answered).unwrap()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "options": [
                {"value": "enforce", "label": "Enforce", "available": true},
                {"value": "observe", "label": "Observe only", "available": false,
                 "reason": "not on this bucket"}
            ],
            "next_cursor": null,
            "options_revision": "2"
        })
    );
    // DENY: a field the descriptor does not declare never reaches the runner
    let unasked = stub(Ok(page()));
    assert_eq!(
        ask(Some(&store), Some(&unasked), "level").err(),
        Some(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    assert!(unasked.asked.lock().unwrap().is_empty());
    // DENY: no runner, a runner that fails
    assert_eq!(
        ask(Some(&store), None, "mode").err(),
        Some(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
    let failed = stub(Err(nv_stx_extension_api::errors::ExtError::HookTimeout));
    assert_eq!(
        ask(Some(&store), Some(&failed), "mode").err(),
        Some(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
    // DENY: the pinned release is not installed on this node
    let empty_root = scratch("scc-g3-empty");
    let empty = crate::releases::ReleaseTree::at(&empty_root, me());
    for store in [None, Some(&empty as &dyn crate::releases::ReleaseStore)] {
        assert_eq!(
            ask(store, Some(&unasked), "mode").err(),
            Some(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
        );
    }
    assert!(unasked.asked.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&empty_root);
}

/// S2.9b (N5): the checked-in `plugins/pdk-probe`'s configuration callbacks decide a binding config PATCH and answer an
/// options query through the real binding resolver. Only the slot launcher is a harness stand-in ([`LocalSlots`]): it
/// starts the release's pinned entry with the local-development launch (SEAM-16 §3.21, never isolation evidence)
/// instead of a systemd unit. Everything else is product code: the release tree reader, the resolver's preview worker,
/// the supervisor, the real worker process over `nvwk/1`, and the PATCH and options paths of `plugin_binding`.
#[cfg(feature = "dev-worker")]
mod s29b_real_probe {
    use super::*;
    use crate::exec::resolver::{Resolver, SlotLaunch};
    use nv_stx_extension::sandbox::unit_launch::PinnedExecutable;
    use nv_stx_extension::supervisor::{
        BindingConfigOffer, LiveWorker, LocalDevLauncher, WorkerKey, WorkerLauncher,
    };
    use nv_stx_extension_api::dispatch::MetadataView;
    use nv_stx_extension_api::errors::ExtError;
    use nv_stx_extension_api::hooks::{GateOutcome, HookId};
    use nv_stx_metadata::records::plugin_binding::PluginBinding;
    use nv_stx_mgmt_api::pcfg::settings::Change;
    use std::time::Duration;

    /// The test slots: each launcher runs the release's pinned entry with the local-development launch, in `scratch`.
    struct LocalSlots {
        scratch: std::path::PathBuf,
    }

    impl SlotLaunch for LocalSlots {
        fn launcher(
            &self,
            _slot: u32,
            exe: PinnedExecutable,
            _capabilities: &[String],
            _state: Option<crate::exec::resolver::StateGrant>,
        ) -> Result<Box<dyn WorkerLauncher>, ExtError> {
            let inner = LocalDevLauncher::new(exe.path.clone(), self.scratch.clone())
                .map_err(|_| ExtError::ProviderUnavailable)?;
            Ok(Box::new(ReleaseLauncher { inner, exe }))
        }
    }

    /// The local launcher of one release's entry: as the unit launcher, a key of another release starts nothing; the
    /// local launch pins the entry's own bytes (the file digest the manifest lists), and the worker answers as the
    /// release the supervisor keyed it to.
    struct ReleaseLauncher {
        inner: LocalDevLauncher,
        exe: PinnedExecutable,
    }

    impl WorkerLauncher for ReleaseLauncher {
        fn launch(
            &self,
            key: &WorkerKey,
            config: &BindingConfigOffer,
        ) -> Result<Box<dyn LiveWorker>, ExtError> {
            if key.digest != self.exe.release {
                return Err(ExtError::ProviderUnavailable);
            }
            let entry = WorkerKey {
                digest: self.exe.file_digest,
                ..*key
            };
            Ok(Box::new(OfRelease {
                inner: self.inner.launch(&entry, config)?,
                release: self.exe.release,
            }))
        }
    }

    /// A local worker of the release `release`.
    struct OfRelease {
        inner: Box<dyn LiveWorker>,
        release: [u8; 32],
    }

    impl LiveWorker for OfRelease {
        fn digest(&self) -> [u8; 32] {
            self.release
        }
        fn pid(&self) -> i32 {
            self.inner.pid()
        }
        fn gate(
            &mut self,
            hook: HookId,
            input: MetadataView<'_>,
            deadline: Duration,
        ) -> Result<GateOutcome, ExtError> {
            self.inner.gate(hook, input, deadline)
        }
        fn config_validate(
            &mut self,
            query: &nv_stx_extension::rpc::callback::ValidateQuery,
            deadline: Duration,
        ) -> Result<nv_stx_extension::rpc::callback::ValidateVerdict, ExtError> {
            self.inner.config_validate(query, deadline)
        }
        fn config_options(
            &mut self,
            query: &nv_stx_extension::rpc::callback::OptionsQuery,
            deadline: Duration,
        ) -> Result<nv_stx_extension::rpc::callback::OptionsPage, ExtError> {
            self.inner.config_options(query, deadline)
        }
        fn kill(&mut self) {
            self.inner.kill();
        }
    }

    /// A binding config PATCH of `row` (`plugin_binding::apply_patch`, the S2.9 G1/G2 path) under the descriptor of
    /// its release installed in `store`, its declared callback run by `runner`: the settings it would store.
    fn patch(
        store: &crate::releases::ReleaseTree,
        row: &PluginBinding,
        runner: Option<&dyn descriptor::SettingsCallback>,
        changes: &[Change],
    ) -> Result<Option<Vec<u8>>, nv_stx_errors::ErrorCode> {
        let d = plugin_binding::pinned_descriptor(None, Some(store), row);
        let site = descriptor::CallbackSite {
            runner,
            release: <[u8; 32]>::try_from(row.release_digest.as_slice()).unwrap(),
            ..no_runner()
        };
        let digest = <[u8; 32]>::try_from(row.schema_digest.as_slice()).unwrap();
        plugin_binding::apply_patch(d.as_deref(), &digest, changes, row, &site).map(|n| n.settings)
    }

    /// An options query of `row`'s `field` (`descriptor::binding_options`, the S2.9 G3 path), run by `runner`.
    fn options(
        store: &crate::releases::ReleaseTree,
        row: &PluginBinding,
        runner: &dyn descriptor::SettingsCallback,
        field: &str,
    ) -> Result<nv_stx_extension::rpc::callback::OptionsPage, nv_stx_errors::ErrorCode> {
        let d = plugin_binding::pinned_descriptor(None, Some(store), row);
        let site = descriptor::CallbackSite {
            runner: Some(runner),
            release: <[u8; 32]>::try_from(row.release_digest.as_slice()).unwrap(),
            ..no_runner()
        };
        let query = nv_stx_extension::rpc::callback::OptionsQuery::new(field, 50).unwrap();
        descriptor::binding_options(d.as_deref(), &row.schema_digest, query, &site)
    }

    /// S2.9b (N5), binding config PATCH through the real probe. The release is the built probe, its descriptor
    /// declaring the probe's `probe_validate` and `probe_options` callbacks for the binding scope; the binding is stored
    /// `{"max_id_len":16,"mode":"observe"}`.
    /// - DENY: `{"mode":"enforce","max_id_len":4}` passes the schema but the probe's verdict is invalid, so the PATCH
    ///   is `MGT_FIELD_INVALID`; with no runner the same PATCH is `MGT_VALIDATION_UNAVAILABLE` (the callback is
    ///   declared, so the refusal is the probe's, not the schema's).
    /// - ALLOW: `{"mode":"enforce","max_id_len":16}`, and `max_id_len` 4 in `observe` mode, are valid and stored.
    /// - Options: `mode` answers the probe's two choices; `max_id_len`, which the probe refuses, is an unavailable
    ///   resolver (`MGT_VALIDATION_UNAVAILABLE`), never an empty page.
    ///
    /// One preview worker of the release serves every query.
    #[test]
    fn s29b_a_patch_and_an_options_query_run_the_real_probes_callbacks() {
        use crate::releases::tests::{Plugin, me, scratch};
        use serde_json::json;
        let (exe, _) = crate::exec::tests::put_admit_gate::built_pdk_probe();
        let mut plugin = Plugin::new(&std::fs::read(&exe).unwrap());
        let mut d: serde_json::Value =
            serde_json::from_slice(&crate::releases::tests::descriptor()).unwrap();
        let callback = |name: &str, kind: &str| {
            json!({"name": name, "kind": kind, "scope": "bucket_binding",
                   "input_schema_digest": format!("sha256:{}", "ab".repeat(32)),
                   "output_schema_digest": format!("sha256:{}", "cd".repeat(32)), "dependencies": []})
        };
        d["callbacks"] = json!([
            callback("probe_options", "options"),
            callback("probe_validate", "validate")
        ]);
        let bytes = serde_json::to_vec(&d).unwrap();
        let sha: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        plugin.manifest["files"][1]["size"] = bytes.len().into();
        plugin.manifest["files"][1]["sha256"] = sha.into();
        plugin.files[1].1 = bytes;
        let root = scratch("scc-s29b");
        let work = scratch("scc-s29b-work");
        let release = plugin.install(&root);
        let store = crate::releases::ReleaseTree::at(&root, me());
        let digest = installed_release(Some(&store), &release)
            .unwrap()
            .schema_digest();
        let row = PluginBinding {
            schema_digest: digest.to_vec(),
            release_digest: release.to_vec(),
            settings: Some(br#"{"max_id_len":16,"mode":"observe"}"#.to_vec()),
            generation: 3,
            ..Default::default()
        };
        let resolver = Resolver::new(
            Arc::new(crate::releases::ReleaseTree::at(&root, me())),
            Arc::new(LocalSlots {
                scratch: work.clone(),
            }),
            1_000_000..1_000_002,
        );
        let set = |path: &str, value: serde_json::Value| Change::Set {
            path: path.into(),
            value,
        };
        let enforce = |len: u32| {
            [
                set("/mode", json!("enforce")),
                set("/max_id_len", json!(len)),
            ]
        };
        // DENY: the probe's verdict
        assert_eq!(
            patch(&store, &row, Some(&resolver), &enforce(4)),
            Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
        );
        // the callback is declared: without a runner the same PATCH is unavailable, never stored
        assert_eq!(
            patch(&store, &row, None, &enforce(4)),
            Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
        );
        // ALLOW
        assert_eq!(
            patch(&store, &row, Some(&resolver), &enforce(16)),
            Ok(Some(br#"{"max_id_len":16,"mode":"enforce"}"#.to_vec()))
        );
        assert_eq!(
            patch(
                &store,
                &row,
                Some(&resolver),
                &[set("/max_id_len", json!(4))]
            ),
            Ok(Some(br#"{"max_id_len":4,"mode":"observe"}"#.to_vec()))
        );
        // options: the probe's page for mode
        let page = options(&store, &row, &resolver, "mode").unwrap();
        let values: Vec<(&str, bool)> = page
            .options
            .iter()
            .map(|c| (c.value.as_str(), c.available))
            .collect();
        assert_eq!(values, [("enforce", true), ("observe", true)]);
        assert_eq!(page.next_cursor, None);
        // DENY: a declared field the probe gives no choices for
        assert_eq!(
            options(&store, &row, &resolver, "max_id_len").err(),
            Some(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
        );
        assert_eq!(resolver.slots_in_use().len(), 1, "one preview worker");
        resolver.stop_all(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&work);
    }
}

/// S2.7 task 3 slice 4: the GET and PATCH body is `{"values","revision","schema_digest"}` (the revision a decimal
/// string, the digest `sha256:` and lowercase hex), and a superseded replay's omits `values`.
#[test]
fn s27g_the_config_body_names_values_revision_and_digest() {
    let body =
        plugin_binding::config_body(Some(serde_json::json!({"mode": "observe"})), 3, &[0xab; 32])
            .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "values": {"mode": "observe"},
            "revision": "3",
            "schema_digest": format!("sha256:{}", "ab".repeat(32)),
        })
    );
    let bare: serde_json::Value =
        serde_json::from_slice(&plugin_binding::config_body(None, 2, &[0; 32]).unwrap()).unwrap();
    assert!(bare.get("values").is_none());
    assert_eq!(bare["revision"], "2");
}

/// S2.7 task 3 slice 4: the config event passes the SEAM-18 codec under its registered kind with the PATCH row's
/// action (held to the registry), the generations and the changed count, and carries no value; a count above 256
/// is refused by the codec.
#[test]
fn s27g_the_config_event_passes_the_audit_codec_with_the_registrys_action() {
    use nv_stx_cp_019_tikv_metadata::plugin_binding::ConfigAudit;
    use nv_stx_metadata::records::plugin_binding::PluginBinding;
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == plugin_binding::CONFIG_UPDATE_OPERATION)
        .unwrap();
    assert_eq!(
        row.audit_code.map(u32::from),
        Some(plugin_binding::CONFIG_UPDATE_ACTION)
    );
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
    };
    let e = plugin_binding::ConfigEvent {
        common: plugin_binding::BindingEvent {
            event_id: [0xAF; 16],
            outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xC1; 16]).unwrap(),
            commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
            policy_generation: 4,
            node: [0x0D; 16],
            boot_epoch: 2,
            scope,
            bucket: nv_stx_types::id::BucketId::from_bytes([0x91; 16]).unwrap(),
            actor: PRINCIPAL,
            request_id: RID,
            occurred_unix_ns: 1_800_000_000_000_000_000,
            idempotency_digest: Some([0xA7; 32]),
        },
    };
    let binding = PluginBinding {
        binding_id: vec![0xBD; 16],
        generation: 4,
        installation_id: vec![0x42; 16],
        release_digest: vec![0xD1; 32],
        settings: Some(br#"{"mode":"SECRETVALUE"}"#.to_vec()),
        ..Default::default()
    };
    let a = ConfigAudit {
        binding: &binding,
        binding_set_generation: 5,
        changed_count: 2,
    };
    let bytes = nv_stx_telemetry::audit::encode(&e.event(&a)).unwrap();
    assert!(
        !bytes.windows(11).any(|w| w == b"SECRETVALUE"),
        "no value in the event"
    );
    let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    let ev = d.event();
    assert_eq!(
        (ev.kind_code, ev.action),
        (
            nv_stx_telemetry::audit::kinds::EXT_BINDING_CONFIG_UPDATED,
            117
        )
    );
    match ev.details.as_ref().and_then(|x| x.details.as_ref()) {
        Some(Details::ExtBindingConfigUpdated(x)) => assert_eq!(
            (
                x.binding_generation,
                x.binding_set_generation,
                x.changed_count
            ),
            (4, 5, 2)
        ),
        other => panic!("{other:?}"),
    }
    let too_many = ConfigAudit {
        changed_count: 257,
        ..a
    };
    assert!(nv_stx_telemetry::audit::encode(&e.event(&too_many)).is_err());
}

/// S2.7 3e, the create routes' staging step with no `[dev_gate]` release: an installed plugin tree stages its release
/// with its admitted descriptor, whose schema digest an installation pins (ALLOW); no store, a release not on this
/// node, or a tree whose manifest is not the pin is refused (`EXT_PROVIDER_MISSING`, `EXT_PROVIDER_UNAVAILABLE`).
#[test]
fn s27_3e_a_create_stages_only_a_release_installed_on_this_node() {
    use crate::releases::tests::{Plugin, SCOPES_DIGEST, WORKER, me, scratch};
    let root = scratch("scc-staged");
    let p = Plugin::new(WORKER);
    let release = p.install(&root);
    let store = crate::releases::ReleaseTree::at(&root, me());
    let d = installed_release(Some(&store), &release).unwrap();
    assert_eq!(crate::releases::hex(&d.schema_digest()), SCOPES_DIGEST);
    assert_eq!(
        installed_release(None, &release).unwrap_err(),
        nv_stx_errors::ext::EXT_PROVIDER_MISSING
    );
    assert_eq!(
        installed_release(Some(&store), &[0x42; 32]).unwrap_err(),
        nv_stx_errors::ext::EXT_PROVIDER_MISSING
    );
    // a manifest whose config.schema_sha256 is not the descriptor's: refused, never a configless fallback
    let mut q = Plugin::new(b"\x7fELF other worker");
    q.manifest["config"]["schema_sha256"] = serde_json::json!("ab".repeat(32));
    let other = q.install(&root);
    assert_eq!(
        installed_release(Some(&store), &other).unwrap_err(),
        nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S2.6 run 15 F1 (XO: MAJOR): under C4 (no `[dev_gate]` release) an enable after a product install stages the binding's
/// own pinned release, so CP-019's gate makes it `Active` (ALLOW); with no release installed, another release
/// installed, no release store or a malformed stored pin it is refused and nothing is staged (DENY).
#[test]
fn s26_f1_a_c4_enable_stages_the_installed_pin_and_refuses_without_it() {
    use super::plugin_binding::enable_staged_release;
    use crate::releases::tests::{Plugin, WORKER, me, scratch};
    use nv_stx_cp_019_tikv_metadata::plugin_binding::{ReleaseStaging, StagedRelease};
    use nv_stx_errors::ext::EXT_PROVIDER_MISSING;
    let root = scratch("scc-enable");
    let release = Plugin::new(WORKER).install(&root);
    let store = crate::releases::ReleaseTree::at(&root, me());
    // ALLOW: the product install's tree stages exactly the pinned release
    let staged = enable_staged_release(Some(&store), &release).unwrap();
    assert_eq!(staged, release);
    assert!(StagedRelease(staged).staged_here(&release));
    // DENY: nothing installed on this node, the pin not installed here, no store, a pin that is not 32 bytes
    let empty_root = scratch("scc-enable-empty");
    let empty = crate::releases::ReleaseTree::at(&empty_root, me());
    assert_eq!(
        enable_staged_release(Some(&empty), &release).unwrap_err(),
        EXT_PROVIDER_MISSING
    );
    assert_eq!(
        enable_staged_release(Some(&store), &[0x42; 32]).unwrap_err(),
        EXT_PROVIDER_MISSING
    );
    assert_eq!(
        enable_staged_release(None, &release).unwrap_err(),
        EXT_PROVIDER_MISSING
    );
    assert_eq!(
        enable_staged_release(Some(&store), &release[..31]).unwrap_err(),
        nv_stx_errors::md::MD_VALUE_MALFORMED
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&empty_root);
}

/// S2.7 3e: with no `[dev_gate]` release, a binding create may subscribe only to the hooks the binding resolver runs
/// (put.admit, (S3.8) put.inspect, object.pre-publish, get.admit); any other (object.committed, head.admit) is named
/// and refused.
#[test]
fn s27_3e_a_binding_subscribes_only_to_hooks_the_resolver_runs() {
    use nv_stx_metadata::records::plugin_binding::{HookMode, Subscription};
    let sub = |hook: u32| Subscription {
        hook,
        mode: HookMode::Sync as i32,
        required: true,
        deadline_ms: 1_000,
    };
    // (S4.23 task 5 slice 1c) object.committed (8) is delivered to the binding's own worker by the committed feed
    assert_eq!(
        plugin_binding::unresolved_hook(&[sub(1), sub(6), sub(8), sub(9)]),
        None
    );
    // S3.8: put.inspect is the product route's W2 gate, so a binding may subscribe to it
    assert_eq!(
        plugin_binding::unresolved_hook(&[sub(1), sub(2), sub(6), sub(9)]),
        None
    );
    assert_eq!(
        plugin_binding::unresolved_hook(&[sub(2), sub(0x18)]),
        Some(0x18)
    );
    assert_eq!(plugin_binding::unresolved_hook(&[sub(1), sub(3)]), Some(3));
}

/// (S1.6 task 5) A fake read-only discovery: the records it was built with, or a failed pass; counts its passes.
struct FakeDiscover {
    pass: Option<Vec<nv_stx_encoded_store::pool::StorageDiscovery>>,
    passes: std::sync::atomic::AtomicUsize,
}

impl crate::pools::Discover for FakeDiscover {
    fn discover(
        &self,
    ) -> Result<Vec<nv_stx_encoded_store::pool::StorageDiscovery>, nv_stx_errors::NvStxError> {
        self.passes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.pass
            .clone()
            .ok_or_else(|| nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build())
    }
}

fn fake_discovery(mount: &str) -> nv_stx_encoded_store::pool::StorageDiscovery {
    use nv_stx_encoded_store::pool::{
        Attachment, DescriptorPresence, DeviceIdKind, DeviceIdentity, MediaClass, StorageDiscovery,
    };
    StorageDiscovery {
        mount_ref: mount.to_owned(),
        fs_uuid: None,
        device: DeviceIdentity {
            kind: DeviceIdKind::None,
            id: Vec::new(),
            serial: String::new(),
        },
        attachment: Attachment::Unknown,
        size_bytes: 10,
        free_bytes: 5,
        media_class: MediaClass::Nvme,
        descriptor: DescriptorPresence::None,
        occupied: false,
        qualification: Attachment::Unknown.discovery_qualification(),
        excluded: None,
    }
}

/// (S1.6 task 5) ALLOW: after Hello, a StorageDiscoveryQuery runs one read-only discovery pass and is answered by one
/// report carrying its request_id and the pass's records, sorted; no dispatch handler runs. DENY: a query before
/// Hello or with request_id 0 closes the session unanswered with no pass; a failed pass, or no discovery source, is an
/// error report, never an empty list.
#[test]
fn the_discovery_query_is_answered_by_one_report() {
    use nv_stx_mgmt_api::scc::StorageDiscoveryQuery;
    let (l, h) = (launch(), Recorder::default());
    let d = FakeDiscover {
        pass: Some(vec![fake_discovery("/mnt/b"), fake_discovery("/mnt/a")]),
        passes: std::sync::atomic::AtomicUsize::new(0),
    };
    let query = |id| {
        packet(ScBody::StorageDiscoveryQuery(StorageDiscoveryQuery {
            request_id: id,
        }))
    };
    let mut s = opened(&l, &h).with_discovery(Some(&d as &dyn crate::pools::Discover));
    let Next::Answer(a) = s.on_packet(&query(7)) else {
        panic!("closed")
    };
    let [ScBody::StorageDiscoveryReport(r)] = a.as_slice() else {
        panic!("{a:?}")
    };
    assert_eq!(
        (r.request_id, r.error.as_str(), r.truncated),
        (7, "", false)
    );
    assert_eq!(
        r.discoveries
            .iter()
            .map(|e| e.mount_ref.as_str())
            .collect::<Vec<_>>(),
        ["/mnt/a", "/mnt/b"]
    );
    assert_eq!(r.discoveries[0].attachment, "unknown");
    assert_eq!(d.passes.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(h.count(), 0);

    // Deny: before Hello, or with request_id 0, the session closes and no pass runs
    let mut s = Session::new(&l, &h).with_discovery(Some(&d as &dyn crate::pools::Discover));
    assert!(matches!(s.on_packet(&query(7)), Next::Close(_)));
    let mut s = opened(&l, &h).with_discovery(Some(&d as &dyn crate::pools::Discover));
    assert!(matches!(s.on_packet(&query(0)), Next::Close(_)));
    assert_eq!(d.passes.load(std::sync::atomic::Ordering::SeqCst), 1);

    // a failed pass and a missing source answer error reports
    let failing = FakeDiscover {
        pass: None,
        passes: std::sync::atomic::AtomicUsize::new(0),
    };
    for mut s in [
        opened(&l, &h).with_discovery(Some(&failing as &dyn crate::pools::Discover)),
        opened(&l, &h),
    ] {
        let Next::Answer(a) = s.on_packet(&query(8)) else {
            panic!("closed")
        };
        let [ScBody::StorageDiscoveryReport(r)] = a.as_slice() else {
            panic!("{a:?}")
        };
        assert_eq!(r.request_id, 8);
        assert!(!r.error.is_empty() && r.discoveries.is_empty());
    }
    assert_eq!(failing.passes.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// DENY: tenant-installation and binding create (one staging step) refuse a withdrawn release; ALLOW: unmarked.
#[test]
fn s16_withdraw_tenant_installation_and_binding_create_refuse_a_withdrawn_release() {
    use crate::releases::tests::{
        Plugin, WITHDRAWN_LINE, WORKER, logged, me, state_scratch, withdraw,
    };
    let state = state_scratch("scc-withdrawn");
    let release = Plugin::new(WORKER).install(&state.join(crate::releases::RELEASES));
    let store = crate::releases::ReleaseTree::at_state(&state, me());
    // ALLOW: an installed, unmarked release stages (both routes call `installed_release`: tenant_installation.rs
    // `TenantInstallation` create and plugin_binding.rs binding create, through `ProductHandler::installed`)
    assert!(installed_release(Some(&store), &release).is_ok());
    withdraw(&state, &release);
    let (r, text) = logged(|| installed_release(Some(&store), &release).map(|_| ()));
    assert_eq!(r, Err(nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE));
    assert_eq!(text.matches(WITHDRAWN_LINE).count(), 1, "{text}");
    let _ = std::fs::remove_dir_all(&state);
}
