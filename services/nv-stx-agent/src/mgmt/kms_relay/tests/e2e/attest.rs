//! WP-D3-17 L1 end to end: the agent's device attestation loop, built by its production constructor
//! (`crate::attest::open`: `[identity.store]` and `[identity.feed]`, the `DevelopmentNone` collector, the feed's own
//! `MK` dial), against a REAL `nv-stx-verifier serve`. It shares the S4.17 harness of its parent module: the nested
//! `dev-host-verifier` build, the signed bundle naming the verifier's development root and member key, and the member
//! key kept across restarts by `--member-key`. `--device-ttl-ms` shortens the verifier's decisions so renewal shows.
//!
//! Oracles independent of the loop: each held decision is verified again here with `verify_decision` under the member
//! key the verifier PUBLISHED in its run file (not the bundle the loop read), and readiness is read through the real
//! `readiness_body` builder.
//!
//! - ALLOW `l1_e2e_an_associated_card_holds_a_device_decision_and_renews_it`.
//! - DENY `l1_e2e_a_non_associated_card_gets_no_decision` (the verifier refuses its `MK` at the handshake; PRESERVE:
//!   the associated card on the same verifier holds one), `l1_e2e_a_refused_renewal_clears_the_decision_and_retries`
//!   (the verifier restarted with another `MK` key epoch for the card refuses with `ID_KEY_POSSESSION_FAILED`).
//! - RESTART `l1_e2e_a_verifier_restart_re_attests_within_the_backoff_bound`.
//!
//! A revoked node or lineage is unit-only (`crate::attest::tests`, no verifier route revokes yet).

use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_config::bootstrap::{Identity, IdentityInput};
use nv_stx_identity::cert::dev_root::dev_cluster;
use nv_stx_identity::decision::{DecisionKind, MemberKey, VerifyContext, verify_decision};
use nv_stx_identity::floors::FloorStore as _;

use super::super::{Bed, bed};
use super::{OPEN_WITHIN, Proc, Run, Verifier, feed_of, signed_store};
use crate::attest::{self, Attester, DeviceDecision, Timing, reason};
use crate::mgmt::local::ClaimHost;

/// The loop's schedule here: production's renewal point, a short backoff so the restart bound is seconds. The
/// verifier is fresh at each restart, so its 6-per-60 s budget is never reached; the loop's own burst rule is the unit
/// test `l1_attest_never_exceeds_the_challenge_burst`.
const T: Timing = Timing {
    backoff_min: Duration::from_millis(200),
    backoff_max: Duration::from_secs(1),
    burst: 100,
    ..Timing::PRODUCTION
};
/// One attempt against the real verifier (TLS, the worker child, the decision) fits well inside this.
const ATTEMPT: Duration = Duration::from_secs(4);

/// The attester of `b` against `v` at `run`, as `lifecycle::serve` builds it (development: the domain is `dev-*`).
pub(super) fn attester(v: &Verifier, run: &Run, b: &Bed) -> Arc<Attester> {
    let identity = Identity {
        store: IdentityInput::Set(signed_store(v, run, b)),
        feed: IdentityInput::Set(feed_of(v, run)),
    };
    let floors = b.id.floors.clone();
    let a = attest::open(attest::Inputs {
        identity: &identity,
        floor: Arc::new(|| Some(0)),
        key_epoch: Arc::new(move || floors.load().ok().map(|f| f.key_epoch.get())),
        keys: Arc::clone(&b.id.keys),
        mk_cert: Some(b.id.certified.cert[1].as_ref().to_vec()),
        node: b.id.node_id,
        development: Arc::new(|| true),
        timing: T,
    })
    .expect("harness: [identity] is configured");
    Arc::new(a)
}

/// The decision verified again under the member key the verifier published, for `b`'s node.
fn verify_published(d: &DeviceDecision, run: &Run, b: &Bed) {
    let members = [MemberKey {
        member_id: run.member_id,
        public_key: &run.member_public,
    }];
    let ctx = VerifyContext {
        trust_domain: &run.trust_domain,
        cluster_id: *dev_cluster(&b.id.node_id).unwrap().as_bytes(),
        audience: "svc-issuer",
        expected_kind: DecisionKind::Device,
        now_ms: attest_now(),
        member_keys: &members,
        require_production: false,
        is_revoked: &|_, _| false,
        presented_spki_sha256: None,
    };
    let v = verify_decision(&d.bytes, &ctx).unwrap();
    assert_eq!(v.signer, run.member_id);
    assert_eq!(v.decision.common.node_id, *b.id.node_id.as_bytes());
}

pub(super) fn attest_now() -> u64 {
    crate::mgmt::kms_relay::source::wall_ms()
}

/// `b`'s readiness reasons of the attester (the real builder).
fn readiness(b: &Bed, a: &Arc<Attester>) -> Vec<String> {
    let j: Arc<std::sync::Mutex<dyn crate::bootstrap_store::Journal>> = b.id.journal.clone();
    let host = ClaimHost::open(j, b.id.node_id, 1_762_400_000_000)
        .unwrap()
        .0
        .with_attester(Some(Arc::clone(a)));
    crate::mgmt::session::readiness_body(&host)
        .unwrap()
        .data
        .reasons
        .into_iter()
        .filter(|r| r.starts_with("device_attestation_"))
        .collect()
}

/// Polls `f` every 20 ms until it holds, at most `within`; the verifier (when running) must stay alive.
pub(super) fn until(
    within: Duration,
    what: &str,
    v: &Verifier,
    mut p: Option<&mut Proc>,
    mut f: impl FnMut() -> bool,
) -> Duration {
    let start = Instant::now();
    while !f() {
        if let Some(p) = p.as_deref_mut() {
            assert!(
                p.alive(),
                "harness: the verifier exited (NO DATA):\n{}",
                v.log_text()
            );
        }
        assert!(
            start.elapsed() < within,
            "{what} not within {within:?}\n{}",
            v.log_text()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    start.elapsed()
}

#[test]
fn l1_e2e_an_associated_card_holds_a_device_decision_and_renews_it() {
    let b = bed("l1-allow");
    let v = Verifier::new("l1-allow-verifier", &b);
    let (mut p, run) = v.spawn_with("127.0.0.1:0", &["--device-ttl-ms", "6000"]);
    let a = attester(&v, &run, &b);
    until(OPEN_WITHIN, "the first decision", &v, Some(&mut p), || {
        a.device_decision().is_some()
    });
    let d1 = a.device_decision().unwrap();
    verify_published(&d1, &run, &b);
    assert_eq!(d1.not_after_ms - d1.issued_at_ms, 6_000);
    assert_eq!(a.closed_reason(), None);
    assert!(readiness(&b, &a).is_empty(), "no reason while held");
    // renewal at 2/3 (4 s): a new decision before the first expires, the first held until then
    until(
        Duration::from_secs(8),
        "the renewal",
        &v,
        Some(&mut p),
        || {
            assert!(
                a.device_decision().is_some(),
                "held continuously across the renewal"
            );
            a.device_decision().unwrap().generation != d1.generation
        },
    );
    let d2 = a.device_decision().unwrap();
    verify_published(&d2, &run, &b);
    assert!(d2.issued_at_ms >= d1.issued_at_ms + 4_000 && d2.issued_at_ms < d1.not_after_ms);
    assert_eq!(
        d2.admission_id, d1.admission_id,
        "one device lineage across renewals"
    );
}

#[test]
fn l1_e2e_a_non_associated_card_gets_no_decision() {
    let b = bed("l1-assoc");
    let stranger = bed("l1-stranger");
    let v = Verifier::new("l1-assoc-verifier", &b);
    let (mut p, run) = v.spawn("127.0.0.1:0");
    let card = attester(&v, &run, &b);
    let other = attester(&v, &run, &stranger);
    // PRESERVE: the associated card holds a decision from the same verifier
    until(
        OPEN_WITHIN,
        "the associated card's decision",
        &v,
        Some(&mut p),
        || card.device_decision().is_some(),
    );
    // DENY: the stranger's MK is refused at the handshake; it never holds a decision, and readiness says so
    until(
        Duration::from_secs(10),
        "the stranger's refusal",
        &v,
        Some(&mut p),
        || other.closed_reason() == Some(reason::VERIFIER_UNREACHABLE),
    );
    std::thread::sleep(Duration::from_secs(2));
    assert!(other.device_decision().is_none());
    assert_eq!(
        readiness(&stranger, &other),
        vec![reason::VERIFIER_UNREACHABLE.to_owned()]
    );
}

#[test]
fn l1_e2e_a_refused_renewal_clears_the_decision_and_retries() {
    let b = bed("l1-refused");
    let v = Verifier::new("l1-refused-verifier", &b);
    let ttl = ["--device-ttl-ms", "9000"];
    let (mut p, run) = v.spawn_with("127.0.0.1:0", &ttl);
    let a = attester(&v, &run, &b);
    until(OPEN_WITHIN, "the first decision", &v, Some(&mut p), || {
        a.device_decision().is_some()
    });
    let d1 = a.device_decision().unwrap();
    // the verifier comes back on the same address and member key with the card at MK key epoch 2: the renewal at 6 s
    // carries epoch 1 and is refused (worker check 9, ID_KEY_POSSESSION_FAILED)
    drop(p);
    let assoc = v.dir.0.join("associations");
    let epoch1 = std::fs::read_to_string(&assoc).unwrap();
    std::fs::write(&assoc, epoch1.replace(" 1\n", " 2\n")).unwrap();
    let (mut p, run2) = v.spawn_with(&run.addr.to_string(), &ttl);
    assert_eq!(run2.member_id, run.member_id);
    until(
        Duration::from_secs(12),
        "the refusal",
        &v,
        Some(&mut p),
        || a.closed_reason() == Some(reason::REFUSED),
    );
    assert!(
        attest_now() < d1.not_after_ms,
        "cleared by the refusal, before the decision's own expiry"
    );
    assert!(a.device_decision().is_none());
    assert_eq!(readiness(&b, &a), vec![reason::REFUSED.to_owned()]);
    // the association is restored: the retries with backoff reach it and the card holds a decision again
    drop(p);
    std::fs::write(&assoc, epoch1).unwrap();
    let (mut p, _) = v.spawn_with(&run.addr.to_string(), &ttl);
    until(
        T.backoff_max + ATTEMPT,
        "the re-attestation",
        &v,
        Some(&mut p),
        || a.device_decision().is_some(),
    );
    verify_published(&a.device_decision().unwrap(), &run, &b);
}

#[test]
fn l1_e2e_a_verifier_restart_re_attests_within_the_backoff_bound() {
    let b = bed("l1-restart");
    let v = Verifier::new("l1-restart-verifier", &b);
    let ttl = ["--device-ttl-ms", "4000"];
    let (mut p, run) = v.spawn_with("127.0.0.1:0", &ttl);
    let a = attester(&v, &run, &b);
    until(OPEN_WITHIN, "the first decision", &v, Some(&mut p), || {
        a.device_decision().is_some()
    });
    let d1 = a.device_decision().unwrap();
    // the verifier goes away: renewal finds no member, the decision is kept to its own expiry, then gone
    drop(p);
    until(Duration::from_secs(8), "the expiry", &v, None, || {
        a.device_decision().is_none()
    });
    assert!(attest_now() >= d1.not_after_ms, "expired, not refused");
    assert_eq!(a.closed_reason(), Some(reason::VERIFIER_UNREACHABLE));
    assert_eq!(
        readiness(&b, &a),
        vec![reason::VERIFIER_UNREACHABLE.to_owned()]
    );
    // the same verifier restarts with the same member key: the loop re-attests within its backoff bound
    let (mut p, run2) = v.spawn_with(&run.addr.to_string(), &ttl);
    assert_eq!(
        (run2.member_id, &run2.member_public),
        (run.member_id, &run.member_public)
    );
    let took = until(
        T.backoff_max + ATTEMPT,
        "the re-attestation",
        &v,
        Some(&mut p),
        || a.device_decision().is_some(),
    );
    verify_published(&a.device_decision().unwrap(), &run, &b);
    assert!(readiness(&b, &a).is_empty(), "held again after {took:?}");
}
