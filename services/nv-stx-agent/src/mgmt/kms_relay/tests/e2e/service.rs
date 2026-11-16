//! WP-D3-17 L2a end to end: the agent's per-role service-decision loop, built by its production constructor
//! (`crate::attest::service::open_with`: `[identity.store]` and `[identity.feed]`, the bundle's admission members, the
//! dial to the member that signed the device decision), on L1's real attester, against a REAL `nv-stx-verifier serve`
//! (the S4.17 harness of the parent module). The agent's `agent` identity is `DevRoot::issue_agent_identity` of the
//! verifier's development root, the function the agent's `DevMode` calls at mode entry. `--service-ttl-ms` shortens
//! the service decisions so renewal shows; the device decision keeps its 72 h default.
//!
//! The role side is driven as storage's svcadmit client drives it: `params`, then one `ServicePop` signed over
//! `svc_pop_message` by a key only the "role" holds (signed once and offered at every poll, as the client's `PopCache`
//! does), then the served bytes. Oracles independent of the loop: each served decision is verified again with
//! `verify_decision` under the member key the verifier PUBLISHED in its run file, bound to the SPKI of the role's own
//! key, and readiness is read through the real `readiness_body` builder.
//!
//! - ALLOW `l2a_e2e_a_role_fetches_its_decision_and_each_refresh_without_a_restart` (three refreshes).
//! - DENY `l2a_e2e_no_device_decision_no_service_decision`, `l2a_e2e_a_refused_request_is_never_served` (a proof over
//!   another configuration generation: the verifier's `ID_KEY_POSSESSION_FAILED`). A wrong role, node, SPKI, lineage or
//!   `not_after` cannot be made by the real verifier: unit-only (`crate::attest::service::tests`).
//! - OUTAGE `l2a_e2e_an_outage_shorter_than_the_ttl_keeps_the_role_served_and_renewal_resumes`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_config::bootstrap::{Identity, IdentityInput};
use nv_stx_identity::cert::dev_root::{dev_cluster, svc_pop_message};
use nv_stx_identity::cert::{IssueTime, P256_SPKI_PREFIX};
use nv_stx_identity::decision::{
    DecisionCommon, DecisionKind, MemberKey, VerifyContext, verify_decision,
};
use nv_stx_identity::floors::FloorStore as _;
use nv_stx_identity::svcadmit::{RefusalCode, ServicePop};
use nv_stx_types::ServiceRole;

use super::super::{Bed, bed, now_s};
use super::attest::{attest_now, attester, until};
use super::{OPEN_WITHIN, Run, Verifier, feed_of, signed_store};
use crate::attest::Timing;
use crate::attest::service::{
    self, AgentKey, DeviceRead, ServiceDecisions, agent_certified, reason,
};
use crate::mgmt::local::ClaimHost;

/// Production's renewal point, a short backoff so a restart's renewal is about a second away.
const T: Timing = Timing {
    backoff_min: Duration::from_millis(200),
    backoff_max: Duration::from_secs(1),
    burst: 100,
    ..Timing::PRODUCTION
};
const STORAGE: ServiceRole = ServiceRole::Storage;

/// A hosted role's key, held by the "role" only (the agent sees the point and the proof).
struct RoleKey(EcdsaKeyPair);

impl RoleKey {
    fn new() -> RoleKey {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        RoleKey(EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap())
    }

    fn point(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }

    fn spki_sha256(&self) -> [u8; 32] {
        let mut spki = P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&self.point());
        digest(&SHA256, &spki).as_ref().try_into().unwrap()
    }

    /// The role's offer: its key and a proof over the agent's parameters and `signed_cfg`, sent as `sent_cfg`.
    fn pop(&self, d: &ServiceDecisions, signed_cfg: u64, sent_cfg: u64) -> ServicePop {
        let g = d.params().unwrap().grant().unwrap();
        let msg = svc_pop_message(
            &g.trust_domain,
            &g.node,
            STORAGE,
            &g.device_admission,
            signed_cfg,
        );
        ServicePop {
            public_key: self.point(),
            pop: self
                .0
                .sign(&SystemRandom::new(), &msg)
                .unwrap()
                .as_ref()
                .to_vec(),
            role: 0,
            config_generation: sent_cfg,
        }
    }
}

/// The agent's `agent` identity as `DevMode` issues it at mode entry, from the verifier's development root.
fn agent_key(v: &Verifier, b: &Bed) -> AgentKey {
    let id = v
        .root
        .issue_agent_identity(&b.id.node_id, IssueTime(now_s()))
        .unwrap();
    let k = agent_certified(&id).unwrap();
    Arc::new(move || Some(Arc::clone(&k)))
}

/// The loop of `b` against `v` at `run`, as `lifecycle::serve` builds it, on `device`.
fn services(v: &Verifier, run: &Run, b: &Bed, device: DeviceRead) -> Arc<ServiceDecisions> {
    let identity = Identity {
        store: IdentityInput::Set(signed_store(v, run, b)),
        feed: IdentityInput::Set(feed_of(v, run)),
    };
    let floors = b.id.floors.clone();
    Arc::new(
        service::open_with(
            &identity,
            Arc::new(|| Some(0)),
            b.id.node_id,
            device,
            Arc::new(move || floors.load().ok().map(|f| f.key_epoch.get())),
            agent_key(v, b),
            T,
        )
        .expect("harness: [identity] is configured"),
    )
}

/// A served decision verified again under the published member key, bound to `role`'s key, for `b`'s node.
fn verify_published(bytes: &[u8], run: &Run, b: &Bed, role: &RoleKey) -> DecisionCommon {
    let members = [MemberKey {
        member_id: run.member_id,
        public_key: &run.member_public,
    }];
    let ctx = VerifyContext {
        trust_domain: &run.trust_domain,
        cluster_id: *dev_cluster(&b.id.node_id).unwrap().as_bytes(),
        audience: "peers",
        expected_kind: DecisionKind::Service,
        now_ms: attest_now(),
        member_keys: &members,
        require_production: false,
        is_revoked: &|_, _| false,
        presented_spki_sha256: Some(role.spki_sha256()),
    };
    let v = verify_decision(bytes, &ctx).unwrap();
    assert_eq!(v.signer, run.member_id);
    assert_eq!(v.decision.common.node_id, *b.id.node_id.as_bytes());
    assert_eq!(
        v.decision.service.as_ref().unwrap().role,
        u64::from(STORAGE.code())
    );
    v.decision.common
}

/// `b`'s readiness reasons of the service loop (the real builder).
fn readiness(b: &Bed, d: &Arc<ServiceDecisions>) -> Vec<String> {
    let j: Arc<std::sync::Mutex<dyn crate::bootstrap_store::Journal>> = b.id.journal.clone();
    let host = ClaimHost::open(j, b.id.node_id, 1_762_400_000_000)
        .unwrap()
        .0
        .with_service_decisions(Some(Arc::clone(d)));
    crate::mgmt::session::readiness_body(&host)
        .unwrap()
        .data
        .reasons
        .into_iter()
        .filter(|r| r.starts_with("service_admission_"))
        .collect()
}

#[test]
fn l2a_e2e_a_role_fetches_its_decision_and_each_refresh_without_a_restart() {
    let b = bed("l2a-allow");
    let v = Verifier::new("l2a-allow-verifier", &b);
    let (mut p, run) = v.spawn_with("127.0.0.1:0", &["--service-ttl-ms", "3000"]);
    let a = attester(&v, &run, &b);
    until(OPEN_WITHIN, "the device decision", &v, Some(&mut p), || {
        a.device_decision().is_some()
    });
    let d = services(&v, &run, &b, Arc::new(move || a.device_decision()));
    let role = RoleKey::new();
    let pop = role.pop(&d, 1, 1);
    until(OPEN_WITHIN, "the first decision", &v, Some(&mut p), || {
        d.offer(STORAGE, &pop).is_ok()
    });
    let c1 = verify_published(&d.offer(STORAGE, &pop).unwrap(), &run, &b, &role);
    assert_eq!(c1.not_after_ms - c1.issued_at_ms, 3_000, "the service TTL");
    assert!(readiness(&b, &d).is_empty(), "no reason while held");
    let mut served = vec![c1];
    // three refreshes, each fetched by the same role with the same offer and no restart; every poll in between is
    // answered with a current decision (no gap at a refresh)
    for n in 0..3 {
        let prev = served.last().unwrap().generation;
        until(
            Duration::from_secs(6),
            &format!("refresh {n}"),
            &v,
            Some(&mut p),
            || {
                let bytes = d
                    .offer(STORAGE, &pop)
                    .expect("served continuously across the refresh");
                verify_published(&bytes, &run, &b, &role).generation != prev
            },
        );
        let c = verify_published(&d.offer(STORAGE, &pop).unwrap(), &run, &b, &role);
        let before = served.last().unwrap();
        assert!(
            c.issued_at_ms < before.not_after_ms,
            "renewed before the previous expired"
        );
        served.push(c);
    }
    assert!(
        served.windows(2).all(|w| w[1].generation > w[0].generation),
        "{:?}",
        served.iter().map(|c| c.generation).collect::<Vec<_>>()
    );
    assert!(readiness(&b, &d).is_empty());
}

#[test]
fn l2a_e2e_no_device_decision_no_service_decision() {
    let b = bed("l2a-nodevice");
    let v = Verifier::new("l2a-nodevice-verifier", &b);
    let (mut p, run) = v.spawn("127.0.0.1:0");
    // DENY: no device decision held (L1 not running here): no parameters to sign, no offer taken, nothing served
    let d = services(&v, &run, &b, Arc::new(|| None));
    let role = RoleKey::new();
    let blind = ServicePop {
        public_key: role.point(),
        pop: vec![0x30; 64],
        role: 0,
        config_generation: 1,
    };
    for _ in 0..10 {
        assert!(p.alive(), "harness: the verifier exited (NO DATA)");
        assert_eq!(d.params().err(), Some(RefusalCode::AdmissionMissing));
        assert_eq!(d.offer(STORAGE, &blind), Err(RefusalCode::AdmissionMissing));
        assert!(d.held(STORAGE).is_none());
        std::thread::sleep(Duration::from_millis(200));
    }
    // PRESERVE: the same verifier serves the card's role once L1 holds its device decision
    let a = attester(&v, &run, &b);
    until(OPEN_WITHIN, "the device decision", &v, Some(&mut p), || {
        a.device_decision().is_some()
    });
    let d = services(&v, &run, &b, Arc::new(move || a.device_decision()));
    let pop = role.pop(&d, 1, 1);
    until(OPEN_WITHIN, "the decision", &v, Some(&mut p), || {
        d.offer(STORAGE, &pop).is_ok()
    });
    verify_published(&d.offer(STORAGE, &pop).unwrap(), &run, &b, &role);
}

#[test]
fn l2a_e2e_a_refused_request_is_never_served() {
    let b = bed("l2a-refused");
    let v = Verifier::new("l2a-refused-verifier", &b);
    let (mut p, run) = v.spawn("127.0.0.1:0");
    let a = attester(&v, &run, &b);
    until(OPEN_WITHIN, "the device decision", &v, Some(&mut p), || {
        a.device_decision().is_some()
    });
    let d = services(&v, &run, &b, Arc::new(move || a.device_decision()));
    let role = RoleKey::new();
    // DENY: the proof signs configuration generation 2, the request carries 1: the verifier refuses the key's
    // possession, the agent serves nothing and readiness says refused (the retries with backoff are refused too)
    let bad = role.pop(&d, 2, 1);
    until(OPEN_WITHIN, "the refusal", &v, Some(&mut p), || {
        let _ = d.offer(STORAGE, &bad);
        readiness(&b, &d) == vec![reason::STORAGE_REFUSED.to_owned()]
    });
    for _ in 0..10 {
        assert_eq!(d.offer(STORAGE, &bad), Err(RefusalCode::AdmissionMissing));
        assert!(d.held(STORAGE).is_none());
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(readiness(&b, &d), vec![reason::STORAGE_REFUSED.to_owned()]);
    // PRESERVE: the same role's correct proof (a new offer) is served
    let good = role.pop(&d, 1, 1);
    until(
        OPEN_WITHIN,
        "the correct proof's decision",
        &v,
        Some(&mut p),
        || d.offer(STORAGE, &good).is_ok(),
    );
    verify_published(&d.offer(STORAGE, &good).unwrap(), &run, &b, &role);
    assert!(readiness(&b, &d).is_empty());
}

#[test]
fn l2a_e2e_an_outage_shorter_than_the_ttl_keeps_the_role_served_and_renewal_resumes() {
    let b = bed("l2a-outage");
    let v = Verifier::new("l2a-outage-verifier", &b);
    // TTL 30 s: renewal at 20 s (less up to 2.5 s of jitter), one TTL/3 window is 10 s
    let ttl = ["--service-ttl-ms", "30000"];
    let (mut p, run) = v.spawn_with("127.0.0.1:0", &ttl);
    let a = attester(&v, &run, &b);
    until(OPEN_WITHIN, "the device decision", &v, Some(&mut p), || {
        a.device_decision().is_some()
    });
    let d = services(&v, &run, &b, Arc::new(move || a.device_decision()));
    let role = RoleKey::new();
    let pop = role.pop(&d, 1, 1);
    until(OPEN_WITHIN, "the first decision", &v, Some(&mut p), || {
        d.offer(STORAGE, &pop).is_ok()
    });
    let first = d.offer(STORAGE, &pop).unwrap();
    let c1 = verify_published(&first, &run, &b, &role);
    // the verifier goes away for 25 s: two and a half TTL/3 windows, every renewal attempt from 2/3 on with its backoff
    // retries, and less than the TTL
    drop(p);
    let down = Instant::now();
    let mut failing_seen = false;
    while down.elapsed() < Duration::from_secs(25) {
        assert_eq!(
            d.offer(STORAGE, &pop),
            Ok(first.clone()),
            "still served on its current decision after {:?}",
            down.elapsed()
        );
        let r = readiness(&b, &d);
        if r == vec![reason::STORAGE_RENEWAL_FAILING.to_owned()] {
            failing_seen = true;
        } else {
            assert!(
                r.is_empty() && !failing_seen,
                "readiness {r:?} after {:?}",
                down.elapsed()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(failing_seen, "readiness showed the renewal failing");
    assert!(
        attest_now() + 2_000 < c1.not_after_ms,
        "harness: the first decision still has time"
    );
    // the same verifier comes back (same address, same member key): the renewal resumes with no operator step
    let (mut p, run2) = v.spawn_with(&run.addr.to_string(), &ttl);
    assert_eq!(run2.member_id, run.member_id);
    until(
        Duration::from_secs(4),
        "the resumed renewal",
        &v,
        Some(&mut p),
        || d.offer(STORAGE, &pop).expect("never a gap") != first,
    );
    let c2 = verify_published(&d.offer(STORAGE, &pop).unwrap(), &run, &b, &role);
    assert!(c2.generation > c1.generation);
    assert!(
        c2.issued_at_ms < c1.not_after_ms,
        "renewed before the first expired"
    );
    assert!(readiness(&b, &d).is_empty());
}

/// Train 032314Z / 050803Z (harness): a verifier whose address is already held stops with its reason on stderr
/// (exit 78, `serve stopped: bind …`), never silently, so the harness's NO DATA names the cause instead of an empty log.
#[test]
fn harness_a_held_address_stops_the_verifier_with_its_reason_on_stderr() {
    let b = bed("held-addr");
    let v = Verifier::new("held-addr-verifier", &b);
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = held.local_addr().unwrap().to_string();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v.spawn(&addr)));
    let msg = match r {
        Ok(_) => panic!("the verifier bound an address another socket holds"),
        Err(e) => e.downcast_ref::<String>().cloned().unwrap_or_default(),
    };
    assert!(msg.contains("exited before binding"), "{msg}");
    assert!(msg.contains("78"), "{msg}");
    assert!(msg.contains("serve stopped: bind"), "{msg}");
    drop(held);
}
