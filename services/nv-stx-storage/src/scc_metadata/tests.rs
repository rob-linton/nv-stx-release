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

const RID: [u8; 16] = [0x41; 16];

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

fn clock(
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
    // The agent's own checks accept it as the storage role it launched, offering exactly the metadata handler.
    let checked = check_hello_ack(&token(), Role::Storage, ack).unwrap();
    assert!(may_product_dispatch(&checked, HandlerRole::Metadata));
    assert!(!may_product_dispatch(&checked, HandlerRole::Authorization));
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

fn grant_local() -> nv_stx_kernel::authority::LocalService {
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

fn grant_scope() -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
    }
}

/// The live view of an admitted instance and an Active namespace (`grant_scope`).
fn admitted_live(scope: nv_stx_types::NamespaceScope) -> ProfileLive {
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
    let mut unknown = vec![vec![0x7a, 0x02, 0x08, 0x01]];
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
