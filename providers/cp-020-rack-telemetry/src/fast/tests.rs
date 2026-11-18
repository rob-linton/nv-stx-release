//! S4.21 tasks 3-4: the publisher's ticket check, issuer key slot and certificate rotation, without a network. Every
//! DENY is paired with the ALLOW on the same fixture.

use super::*;

use aws_lc_rs::signature::Ed25519KeyPair;

const TENANT: &str = "tn_01h00000000000000000000031";
const NS: &str = "ns_01h00000000000000000000035";
const PRINCIPAL: &str = "pr_01h00000000000000000000041";
const DAY_NS: u64 = 86_400 * 1_000_000_000;

fn issuer() -> Ed25519KeyPair {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

fn public(k: &Ed25519KeyPair) -> [u8; 32] {
    k.public_key().as_ref().try_into().unwrap()
}

fn hub() -> (Arc<FastHub>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::default());
    clock.wall.store(1_794_735_000, Ordering::SeqCst);
    clock.mono.store(5_000_000_000, Ordering::SeqCst);
    let hub = FastHub::start(
        "https://127.0.0.1:7480/v1/telemetry/racks/fast".to_owned(),
        Arc::clone(&clock) as Arc<dyn FastClock>,
        Arc::new(NoFastSource),
    )
    .unwrap();
    (Arc::new(hub), clock)
}

/// The payload the agent would sign for `hub` now.
fn payload(hub: &FastHub, k: &Ed25519KeyPair) -> TicketPayload {
    TicketPayload {
        ticket_id: [7; 16],
        key_id: key_id(&public(k)),
        principal: PrincipalId::parse_text(PRINCIPAL).unwrap(),
        tenant: TenantId::parse_text(TENANT).unwrap(),
        namespace: NamespaceId::parse_text(NS).unwrap(),
        publisher_id: hub.publisher_id(),
        publisher_boot: hub.boot(),
        endpoint_digest: hub.endpoint_digest(),
        not_before: hub.now_ns(),
        expires: hub.now_ns() + TICKET_LIFETIME_NS,
    }
}

fn sign_bytes(k: &Ed25519KeyPair, bytes: &[u8]) -> String {
    encode_ticket(bytes, k.sign(&signing_input(bytes)).as_ref())
}

fn ticket(k: &Ed25519KeyPair, p: &TicketPayload) -> String {
    sign_bytes(k, &p.to_bytes())
}

/// The payload as JSON, edited by `f`, then signed: a ticket the issuer really signed with other contents.
fn edited(k: &Ed25519KeyPair, p: &TicketPayload, f: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_slice(&p.to_bytes()).unwrap();
    f(&mut v);
    sign_bytes(k, v.to_string().as_bytes())
}

#[test]
fn allow_a_ticket_of_the_current_issuer_admits_its_one_scope() {
    let (hub, _) = hub();
    let k = issuer();
    hub.register_issuer(public(&k));
    let p = payload(&hub, &k);
    let a = hub.verify(&ticket(&k, &p)).unwrap();
    assert_eq!(a.scope.namespace, *p.namespace.as_bytes());
    assert_eq!(a.scope.tenant, *p.tenant.as_bytes());
    assert_eq!(a.expires, p.expires);
}

#[test]
fn deny_a_bad_signature_or_a_mangled_ticket_is_ticket_invalid() {
    let (hub, _) = hub();
    let k = issuer();
    hub.register_issuer(public(&k));
    let good = ticket(&k, &payload(&hub, &k));
    // ALLOW first, on the same fixture
    assert!(hub.verify(&good).is_ok());
    // another key's signature over the same payload
    let other = issuer();
    let forged = ticket(&other, &payload(&hub, &k));
    assert_eq!(hub.verify(&forged), Err(close::TICKET_INVALID));
    // one payload byte changed after signing
    let (p, s) = good
        .trim_start_matches(TICKET_PREFIX)
        .split_once('.')
        .unwrap();
    let mut bytes = unhex(p).unwrap();
    bytes[10] ^= 1;
    let tampered = encode_ticket(&bytes, &unhex(s).unwrap());
    assert_eq!(hub.verify(&tampered), Err(close::TICKET_INVALID));
    for junk in ["", "rst1.", "rst1.zz.zz", "rst2.00.00", &good[1..]] {
        assert_eq!(hub.verify(junk), Err(close::TICKET_INVALID), "{junk:?}");
    }
    // an unknown key in a signed payload
    let extra = edited(&k, &payload(&hub, &k), |v| {
        v["extra"] = json!(1);
    });
    assert_eq!(hub.verify(&extra), Err(close::TICKET_INVALID));
}

#[test]
fn deny_expired_and_not_yet_valid_tickets() {
    let (hub, clock) = hub();
    let k = issuer();
    hub.register_issuer(public(&k));
    let p = payload(&hub, &k);
    let t = ticket(&k, &p);
    assert!(hub.verify(&t).is_ok());
    clock.mono.store(p.expires - 1, Ordering::SeqCst);
    assert!(hub.verify(&t).is_ok(), "valid until its last nanosecond");
    clock.mono.store(p.expires, Ordering::SeqCst);
    assert_eq!(hub.verify(&t), Err(close::EXPIRED));
    // a ticket longer than 300 s, or starting in the future, is not one the agent issues
    clock.mono.store(p.not_before, Ordering::SeqCst);
    let long = edited(&k, &p, |v| {
        v["expires"] = json!((p.not_before + TICKET_LIFETIME_NS + 1).to_string());
    });
    assert_eq!(hub.verify(&long), Err(close::TICKET_INVALID));
    let future = edited(&k, &p, |v| {
        v["not_before"] = json!((p.not_before + 1).to_string());
    });
    assert_eq!(hub.verify(&future), Err(close::TICKET_INVALID));
}

#[test]
fn deny_a_foreign_scope_is_scope_denied() {
    let (hub, _) = hub();
    let k = issuer();
    hub.register_issuer(public(&k));
    let p = payload(&hub, &k);
    assert!(hub.verify(&ticket(&k, &p)).is_ok());
    let other_publisher = TicketPayload {
        publisher_id: [0xEE; 16],
        ..p.clone()
    };
    assert_eq!(
        hub.verify(&ticket(&k, &other_publisher)),
        Err(close::SCOPE_DENIED)
    );
    let drilldown = edited(&k, &p, |v| v["view"] = json!("node_drilldown"));
    assert_eq!(hub.verify(&drilldown), Err(close::SCOPE_DENIED));
    let shards = edited(&k, &p, |v| {
        v["shards"] = json!(["hd_01h00000000000000000000051"])
    });
    assert_eq!(hub.verify(&shards), Err(close::SCOPE_DENIED));
}

#[test]
fn deny_a_browser_ticket_or_hello_is_origin_rejected() {
    let (hub, _) = hub();
    let k = issuer();
    hub.register_issuer(public(&k));
    let p = payload(&hub, &k);
    let browser = edited(&k, &p, |v| v["client_kind"] = json!("browser"));
    assert_eq!(hub.verify(&browser), Err(close::ORIGIN_REJECTED));
    let with_origin = edited(&k, &p, |v| v["origin"] = json!("https://console.example"));
    assert_eq!(hub.verify(&with_origin), Err(close::ORIGIN_REJECTED));
    // the hello: ALLOW native (or no kind), DENY browser, an unknown schema and a non-hello
    let t = ticket(&k, &p);
    let hello = |extra: Value| {
        let mut v = json!({"type": "hello", "ticket": t, "schemas": ["nvtf.1"], "require_unreliable": true});
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        v.to_string().into_bytes()
    };
    assert_eq!(parse_hello(&hello(json!({}))).as_deref(), Ok(t.as_str()));
    assert_eq!(
        parse_hello(&hello(json!({"client_kind": "native"}))).as_deref(),
        Ok(t.as_str())
    );
    assert_eq!(
        parse_hello(&hello(json!({"client_kind": "browser"}))),
        Err(close::ORIGIN_REJECTED)
    );
    assert_eq!(
        parse_hello(&hello(json!({"schemas": ["nvtf.2"]}))),
        Err(close::SCHEMA_UNSUPPORTED)
    );
    assert_eq!(
        parse_hello(&hello(json!({"type": "refresh"}))),
        Err(close::TICKET_INVALID)
    );
    assert_eq!(parse_hello(b"not json"), Err(close::TICKET_INVALID));
}

/// XO ruling 1: a restart of the agent (a new per-start key) invalidates every ticket issued before it, and so does the
/// end of the management session that installed the key.
#[test]
fn restart_a_new_issuer_key_or_the_session_end_invalidates_earlier_tickets() {
    let (hub, _) = hub();
    let before = issuer();
    hub.register_issuer(public(&before));
    let old = ticket(&before, &payload(&hub, &before));
    assert!(hub.verify(&old).is_ok());
    // the agent restarts: a new key arrives with its first ticket request
    let after = issuer();
    hub.register_issuer(public(&after));
    assert_eq!(hub.verify(&old), Err(close::TICKET_INVALID));
    let new = ticket(&after, &payload(&hub, &after));
    assert!(hub.verify(&new).is_ok());
    // the management session ends (the agent went away): nothing verifies until a key is registered again
    hub.clear_issuer();
    assert_eq!(hub.verify(&new), Err(close::TICKET_INVALID));
    hub.register_issuer(public(&after));
    assert!(hub.verify(&new).is_ok());
}

/// A publisher restart (a new start nonce) invalidates every earlier ticket: its clock values are another start's.
#[test]
fn restart_of_the_publisher_invalidates_earlier_tickets() {
    let (a, _) = hub();
    let (b, _) = hub();
    let k = issuer();
    a.register_issuer(public(&k));
    b.register_issuer(public(&k));
    let t = ticket(&k, &payload(&a, &k));
    assert!(a.verify(&t).is_ok());
    // b is "a after a restart": another publisher_boot (and here also another ID and certificate)
    assert_ne!(a.boot(), b.boot());
    let rebound = TicketPayload {
        publisher_id: b.publisher_id(),
        endpoint_digest: b.endpoint_digest(),
        ..payload(&a, &k)
    };
    assert_eq!(b.verify(&ticket(&k, &rebound)), Err(close::TICKET_INVALID));
}

/// XO ruling 2: the certificate is replaced 2 days before it expires, with no restart, on the fake clock; a ticket
/// bound to the earlier digest is refused afterwards.
#[test]
fn rotation_with_a_fake_clock_replaces_the_certificate_and_stales_old_tickets() {
    let (hub, clock) = hub();
    let k = issuer();
    hub.register_issuer(public(&k));
    let first = hub.cert();
    let (nb, na) = first.validity;
    assert!(na - nb <= 14 * 86_400, "validity {} s", na - nb);
    assert_eq!(na - nb, CERT_VALIDITY_S);
    assert!(nb <= clock.wall_unix_s() && clock.wall_unix_s() < na);
    // rotation is due 2 days before notAfter
    // created an hour after notBefore; replaced CERT_ROTATE_AFTER_S later, which is 2 days before notAfter
    assert_eq!(nb + 3_600 + CERT_ROTATE_AFTER_S + 2 * 86_400, na);
    let start = clock.mono_ns();
    clock.mono.store(start + 11 * DAY_NS - 1, Ordering::SeqCst);
    assert_eq!(hub.rotate_if_due(), Ok(false));
    assert_eq!(hub.endpoint_digest(), first.digest);
    // a ticket issued just before rotation, still within its 300 s
    let before = ticket(&k, &payload(&hub, &k));
    assert!(hub.verify(&before).is_ok());
    clock.mono.store(start + 11 * DAY_NS, Ordering::SeqCst);
    clock
        .wall
        .store(clock.wall_unix_s() + 11 * 86_400, Ordering::SeqCst);
    assert_eq!(hub.rotate_if_due(), Ok(true));
    let second = hub.cert();
    assert_ne!(second.digest, first.digest);
    assert_eq!(hub.endpoint_digest(), second.digest);
    // DENY: the stale digest; ALLOW: a ticket bound to the new one
    assert_eq!(hub.verify(&before), Err(close::TICKET_INVALID));
    assert!(hub.verify(&ticket(&k, &payload(&hub, &k))).is_ok());
    // the next rotation is again 11 days after this one, not before
    assert_eq!(hub.rotate_if_due(), Ok(false));
    clock.mono.store(start + 22 * DAY_NS, Ordering::SeqCst);
    assert_eq!(hub.rotate_if_due(), Ok(true));
}

#[test]
fn the_certificate_is_a_p256_self_signed_x509_with_its_digest() {
    let (hub, _) = hub();
    let c = hub.cert();
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &c.der);
    assert_eq!(d.as_ref(), c.digest);
    // an outer SEQUENCE spanning the whole DER, holding the ecdsa-with-SHA256 OID and the SAN name
    assert_eq!(c.der[0], 0x30);
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    assert!(c.der.windows(oid.len()).any(|w| w == oid));
    assert!(
        c.der
            .windows(CERT_DNS_NAME.len())
            .any(|w| w == CERT_DNS_NAME.as_bytes())
    );
    assert!(
        !format!("{c:?}").contains(&hex(c.pkcs8())),
        "the key is never shown"
    );
}

#[test]
fn the_sessions_answer_installs_the_key_and_describes_the_endpoint() {
    let (hub, _) = hub();
    let k = issuer();
    let body = json!({"issuer_key": hex(&public(&k))}).to_string();
    let d = sessions_answer(&hub, body.as_bytes()).unwrap();
    assert_eq!(d["endpoint_digest"], hex(&hub.endpoint_digest()));
    assert_eq!(d["publisher_id"], hex(&hub.publisher_id()));
    assert_eq!(d["publisher_boot"], hex(&hub.boot()));
    assert_eq!(d["fast_source"], "none");
    assert_eq!(d["now_ns"], hub.now_ns().to_string());
    assert!(hub.verify(&ticket(&k, &payload(&hub, &k))).is_ok());
    for bad in [
        json!({}),
        json!({"issuer_key": "00"}),
        json!({"issuer_key": hex(&public(&k)), "x": 1}),
        json!([]),
    ] {
        assert!(
            sessions_answer(&hub, bad.to_string().as_bytes()).is_none(),
            "{bad}"
        );
    }
}

#[test]
fn the_session_ceiling_holds_and_frees() {
    let (hub, _) = hub();
    let hub = Arc::new(Arc::into_inner(hub).unwrap().with_max_sessions(2));
    let a = hub.try_session().unwrap();
    let _b = hub.try_session().unwrap();
    assert!(hub.try_session().is_none());
    drop(a);
    assert!(hub.try_session().is_some());
}

/// #2566 review MED: the pre-authentication cap holds and frees on its own counter; a full pre-authentication set
/// takes no session slot, and a full session set takes no pre-authentication slot.
#[test]
fn the_preauth_cap_holds_and_frees_apart_from_the_sessions() {
    let (hub, _) = hub();
    let hub = Arc::new(
        Arc::into_inner(hub)
            .unwrap()
            .with_max_sessions(1)
            .with_max_preauth(2),
    );
    let a = hub.try_preauth().unwrap();
    let _b = hub.try_preauth().unwrap();
    assert!(hub.try_preauth().is_none());
    assert_eq!((hub.preauth_in_use(), hub.sessions_in_use()), (2, 0));
    let s = hub.try_session().unwrap();
    assert!(hub.try_session().is_none());
    assert_eq!(hub.preauth_in_use(), 2);
    drop(a);
    assert!(hub.try_preauth().is_some());
    drop(s);
    assert_eq!(hub.sessions_in_use(), 0);
}

#[test]
fn debug_shows_no_ticket_material() {
    let (hub, _) = hub();
    let k = issuer();
    let p = payload(&hub, &k);
    let s = format!("{p:?}");
    assert!(!s.contains(&hex(&p.ticket_id)) && !s.contains(&hex(&p.endpoint_digest)));
}
