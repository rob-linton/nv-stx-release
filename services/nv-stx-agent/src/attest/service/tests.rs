//! WP-D3-17 L2a unit tests: the per-role service-decision loop against a scripted verifier double ([`Fake`]). The double
//! issues each leaf with a real development root (`DevRoot::issue_admitted`, which checks the role's proof itself) and
//! signs each decision with the codec's own `sign_decision` under a test member key; the agent identity is that root's
//! `issue_agent_identity`.
//!
//! Oracles independent of the loop: the served bytes are compared with the bytes the double signed; the double records
//! every request (role, key, device decision, configuration generation, the member dialled and the time) and renewal
//! timings are read from that log. The real-verifier halves are `mgmt::kms_relay::tests::e2e::service`.
//!
//! - ALLOW `l2a_service_allow_a_checked_decision_is_served_and_renewed_at_two_thirds`,
//!   `l2a_service_a_first_offer_and_each_renewal_never_wait_for_the_gate_poll`.
//! - DENY `l2a_service_deny_no_device_decision_no_request_and_nothing_served`,
//!   `l2a_service_deny_a_refusal_stops_delivery_at_once_and_retries`,
//!   `l2a_service_deny_revoked_stops_retries_until_the_key_epoch_changes` (unit-only: the verifier revokes only through
//!   its feed, `feed::test_revoke_node` is that crate's),
//!   `l2a_service_deny_a_decision_failing_any_check_is_never_served` (wrong role, node, lineage, SPKI binding, leaf key,
//!   signer, audience, expiry and a `not_after` past TTL_MAX + 5 s: unit-only, the real verifier cannot make them;
//!   PRESERVE: the good one passes), `l2a_service_deny_a_bad_decision_from_the_loop_is_never_served`.
//! - OUTAGE `l2a_service_an_outage_keeps_the_decision_and_renewal_resumes`, `l2a_service_an_outage_past_expiry_says_expired`.
//! - OFFER `l2a_service_offer_rules` (kms and a named other role refused, malformed, a key change never serves the old
//!   decision, reasons only for roles that offered).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster, svc_pop_message};
use nv_stx_identity::decision::ttl::{SERVICE_TTL_MAX_MS, SERVICE_TTL_SKEW_SLACK_MS};
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, DecisionMode, NamespaceScope, Separation, ServiceScope,
    ServiceTerms, sign_decision,
};

use super::*;

const NODE: [u8; 16] = [0x21; 16];
const MEMBER: [u8; 16] = [0x4d; 16];
const LINEAGE: [u8; 16] = [0xad; 16];
const STORAGE: ServiceRole = ServiceRole::Storage;

static N: AtomicU32 = AtomicU32::new(0);

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-svcdec-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    TmpDir(d)
}

fn node() -> NodeId {
    NodeId::from_bytes(NODE).unwrap()
}

fn now() -> u64 {
    source::wall_ms()
}

/// How the double's decision differs from a good one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bad {
    None,
    StrangerKey,
    OtherRole,
    OtherNode,
    OtherLineage,
    /// Key 33 binds another key than the returned leaf's.
    OtherSpki,
    /// The leaf certifies another key than the role's (and key 33 binds that leaf).
    LeafOtherKey,
    Audience,
    Expired,
    /// `not_after` past TTL_MAX + 5 s ahead (the XO's skew ruling).
    TooFarAhead,
}

/// One scripted session.
#[derive(Clone, Copy, Debug)]
enum Step {
    Unreachable,
    Refuse(&'static str),
    Decide { ttl_ms: u64, bad: Bad },
}

fn decide(ttl_ms: u64) -> Step {
    Step::Decide {
        ttl_ms,
        bad: Bad::None,
    }
}

/// What the double saw of one request (`role` `None`: the member was unreachable).
#[derive(Clone, Debug)]
struct Seen {
    member: [u8; 16],
    role: Option<u64>,
    service_key: Vec<u8>,
    device_decision: Vec<u8>,
    config_generation: u64,
    at_ms: u64,
}

struct Inner {
    root: DevRoot,
    _dir: TmpDir,
    steps: Mutex<VecDeque<Step>>,
    default: Mutex<Step>,
    member: EcdsaKeyPair,
    stranger: EcdsaKeyPair,
    seen: Mutex<Vec<Seen>>,
    signed: Mutex<Vec<Vec<u8>>>,
    generation: AtomicU64,
}

/// The scripted verifier: each session takes the next step, or the default when none is queued.
#[derive(Clone)]
pub(crate) struct Fake(Arc<Inner>);

/// For `service_admission`'s tests (L2a review M4, the svcadmit peer path end to end): a loop on a double that decides
/// every request with a `ttl_ms` lifetime, over a held device decision; the double's [`Fake::signed`] is the oracle.
pub(crate) fn deciding_loop(ttl_ms: u64) -> (Fake, ServiceDecisions) {
    let fake = Fake::new(decide(ttl_ms));
    let d = spawn(&fake, held_device(), epoch1());
    (fake, d)
}

impl Fake {
    fn new(default: Step) -> Fake {
        let dir = tmp("root");
        let root = DevRoot::create(&dir.0.join("dev-root"), IssueTime(now() / 1000)).unwrap();
        Fake(Arc::new(Inner {
            root,
            _dir: dir,
            steps: Mutex::new(VecDeque::new()),
            default: Mutex::new(default),
            member: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            stranger: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            seen: Mutex::new(Vec::new()),
            signed: Mutex::new(Vec::new()),
            generation: AtomicU64::new(1),
        }))
    }

    fn td(&self) -> &str {
        self.0.root.trust_domain()
    }

    fn trust(&self) -> DecisionTrust {
        DecisionTrust::new(
            self.td(),
            *dev_cluster(&node()).unwrap().as_bytes(),
            vec![(MEMBER, self.0.member.public_key().as_ref().to_vec())],
        )
    }

    fn agent(&self) -> AgentKey {
        let a = self
            .0
            .root
            .issue_agent_identity(&node(), IssueTime(now() / 1000))
            .unwrap();
        let k = agent_certified(&a).unwrap();
        Arc::new(move || Some(Arc::clone(&k)))
    }

    fn seen(&self) -> Vec<Seen> {
        self.0.seen.lock().unwrap().clone()
    }

    /// Every request that reached the double, as `(role code, service key)`.
    pub(crate) fn requested(&self) -> Vec<(u64, Vec<u8>)> {
        self.requests()
            .into_iter()
            .filter_map(|s| Some((s.role?, s.service_key)))
            .collect()
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| s.role.is_some())
            .collect()
    }

    pub(crate) fn signed(&self) -> Vec<Vec<u8>> {
        self.0.signed.lock().unwrap().clone()
    }

    fn set_default(&self, s: Step) {
        *self.0.default.lock().unwrap() = s;
    }

    /// The double's answer to `r` at `now` for `bad`, as `ServiceAdmissionResponse`.
    fn respond(&self, r: &ServiceAdmissionRequest, now: u64, ttl_ms: u64, bad: Bad) -> Message {
        let role = ServiceRole::from_code(u16::try_from(r.role).unwrap()).unwrap();
        // the leaf: the role's key, or (LeafOtherKey) a key the double draws and proves itself
        let (key, pop) = if bad == Bad::LeafOtherKey {
            let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
            let msg = svc_pop_message(self.td(), &node(), role, &LINEAGE, r.config_generation);
            let pop = other.sign(&SystemRandom::new(), &msg).unwrap();
            (other.public_key().as_ref().to_vec(), pop.as_ref().to_vec())
        } else {
            (r.service_key.clone(), r.pop.clone())
        };
        let leaf = match self.0.root.issue_admitted(
            &key,
            &pop,
            &node(),
            role,
            &LINEAGE,
            r.config_generation,
            IssueTime(now / 1000),
        ) {
            Ok(l) => l,
            Err(_) => return Message::refusal(IdCode::KeyPossessionFailed.as_str()),
        };
        let spki = leaf_spki(leaf.cert_der.as_ref()).unwrap();
        let mut spki_sha256: [u8; 32] = digest(&SHA256, &spki).as_ref().try_into().unwrap();
        if bad == Bad::OtherSpki {
            spki_sha256[0] ^= 1;
        }
        let d = AdmissionDecision {
            common: DecisionCommon {
                admission_id: [0x5e; 16],
                generation: self.0.generation.fetch_add(1, Ordering::Relaxed),
                trust_domain: self.td().to_owned(),
                cluster_id: *dev_cluster(&node()).unwrap().as_bytes(),
                node_id: if bad == Bad::OtherNode {
                    [0x31; 16]
                } else {
                    NODE
                },
                key_epoch: 1,
                hardware_class: "development".into(),
                evidence_digest: [0; 32],
                challenge_id: [0x07; 16],
                claims: Vec::new(),
                policy: ([0; 16], 1),
                reference_set: ([0; 16], 1),
                collateral_generation: 0,
                verifier: (MEMBER, "test".into()),
                issued_at_ms: if bad == Bad::Expired {
                    now - 10_000
                } else {
                    now
                },
                not_after_ms: match bad {
                    Bad::Expired => now - 1,
                    Bad::TooFarAhead => {
                        now + SERVICE_TTL_MAX_MS + SERVICE_TTL_SKEW_SLACK_MS + 60_000
                    }
                    _ => now + ttl_ms,
                },
                audience: vec![if bad == Bad::Audience {
                    "svc-issuer".into()
                } else {
                    PEER_AUDIENCE.into()
                }],
                mode: DecisionMode::Development,
                extensions: Vec::new(),
                separation: Separation::Dpu,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: (
                    if bad == Bad::OtherLineage {
                        [0xae; 16]
                    } else {
                        LINEAGE
                    },
                    1,
                ),
                role: if bad == Bad::OtherRole {
                    u64::from(ServiceRole::Lb.code())
                } else {
                    r.role
                },
                qualifier: None,
                service_key_spki_sha256: spki_sha256,
                cert_serial: leaf.serial.clone(),
                software: Vec::new(),
                scope: ServiceScope {
                    pools: Vec::new(),
                    namespaces: NamespaceScope::Explicit(Vec::new()),
                    scope_generation: 1,
                },
                config_generation: r.config_generation,
                development_epoch: 1,
                instance_id: None,
            }),
        };
        let key = if bad == Bad::StrangerKey {
            &self.0.stranger
        } else {
            &self.0.member
        };
        let bytes = sign_decision(&d, |tbs| {
            key.sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap();
        self.0.signed.lock().unwrap().push(bytes.clone());
        Message::ServiceDecision(ServiceAdmissionResponse {
            decision: bytes,
            chain: vec![leaf.cert_der.to_vec()],
        })
    }
}

impl MemberDial for Fake {
    fn open(
        &self,
        member: &[u8; 16],
        _agent: Arc<CertifiedKey>,
    ) -> Result<Box<dyn Exchange>, &'static str> {
        let step = self
            .0
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| *self.0.default.lock().unwrap());
        if matches!(step, Step::Unreachable) {
            self.0.seen.lock().unwrap().push(Seen {
                member: *member,
                role: None,
                service_key: Vec::new(),
                device_decision: Vec::new(),
                config_generation: 0,
                at_ms: now(),
            });
            return Err("connect");
        }
        Ok(Box::new(FakeSession {
            fake: self.clone(),
            member: *member,
            step,
        }))
    }
}

struct FakeSession {
    fake: Fake,
    member: [u8; 16],
    step: Step,
}

impl Exchange for FakeSession {
    fn call(&mut self, m: &Message) -> Result<Message, &'static str> {
        let Message::ServiceAdmission(r) = m else {
            return Err("unexpected message");
        };
        let at = now();
        self.fake.0.seen.lock().unwrap().push(Seen {
            member: self.member,
            role: Some(r.role),
            service_key: r.service_key.clone(),
            device_decision: r.device_decision.clone(),
            config_generation: r.config_generation,
            at_ms: at,
        });
        match self.step {
            Step::Refuse(code) => Ok(Message::refusal(code)),
            Step::Decide { ttl_ms, bad } => Ok(self.fake.respond(r, at, ttl_ms, bad)),
            Step::Unreachable => Err("script"),
        }
    }
}

/// The card's held device decision (the double never verifies its bytes; the loop only carries them).
fn device() -> Arc<DeviceDecision> {
    Arc::new(DeviceDecision {
        bytes: b"device-decision".to_vec(),
        admission_id: LINEAGE,
        generation: 1,
        issued_at_ms: now(),
        not_after_ms: now() + 3_600_000,
        signer: MEMBER,
        key_epoch: 1,
        production: true,
    })
}

const FAST: Timing = Timing {
    backoff_min: Duration::from_millis(20),
    backoff_max: Duration::from_millis(200),
    renew_num: 2,
    renew_den: 3,
    burst: 1_000,
    window: Duration::from_secs(60),
    gate_poll: Duration::from_millis(50),
};

/// The loop on `fake`, the device decision `dev` (switchable) and the key epoch `epoch`.
fn spawn(
    fake: &Fake,
    dev: Arc<Mutex<Option<Arc<DeviceDecision>>>>,
    epoch: Arc<AtomicU64>,
) -> ServiceDecisions {
    spawn_on(fake, dev, epoch, FAST)
}

/// The feed's alert threshold for these tests: below every test decision's lifetime (hundreds of milliseconds), so the
/// lifetime check (WP-D3-17 L2b) raises no reason unless a test asks for it ([`spawn_with`]).
const STALENESS_MS: u64 = 1;

/// [`spawn`] on schedule `timing`.
fn spawn_on(
    fake: &Fake,
    dev: Arc<Mutex<Option<Arc<DeviceDecision>>>>,
    epoch: Arc<AtomicU64>,
    timing: Timing,
) -> ServiceDecisions {
    spawn_with(fake, dev, epoch, timing, STALENESS_MS)
}

/// [`spawn_on`] with the feed's alert threshold `max_staleness_ms`.
fn spawn_with(
    fake: &Fake,
    dev: Arc<Mutex<Option<Arc<DeviceDecision>>>>,
    epoch: Arc<AtomicU64>,
    timing: Timing,
    max_staleness_ms: u64,
) -> ServiceDecisions {
    ServiceDecisions::spawn(ServiceLoop {
        node: node(),
        device: Arc::new(move || dev.lock().unwrap().clone()),
        key_epoch: Arc::new(move || Some(epoch.load(Ordering::Relaxed))),
        agent: fake.agent(),
        dial: Box::new(fake.clone()),
        trust: fake.trust(),
        timing,
        now_ms: source::wall_ms,
        max_staleness_ms,
    })
}

fn held_device() -> Arc<Mutex<Option<Arc<DeviceDecision>>>> {
    Arc::new(Mutex::new(Some(device())))
}

fn epoch1() -> Arc<AtomicU64> {
    Arc::new(AtomicU64::new(1))
}

/// A hosted role's key (the agent sees its point and proof only).
struct RoleKey(EcdsaKeyPair);

impl RoleKey {
    fn new() -> RoleKey {
        RoleKey(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap())
    }

    fn pop(&self, d: &ServiceDecisions, role: ServiceRole, cfg: u64) -> ServicePop {
        let g = d.params().unwrap().grant().unwrap();
        let msg = svc_pop_message(&g.trust_domain, &g.node, role, &g.device_admission, cfg);
        ServicePop {
            public_key: self.0.public_key().as_ref().to_vec(),
            pop: self
                .0
                .sign(&SystemRandom::new(), &msg)
                .unwrap()
                .as_ref()
                .to_vec(),
            role: 0,
            config_generation: cfg,
        }
    }
}

/// Polls `f` every 5 ms until it holds, at most `within`.
fn until(within: Duration, what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < within, "{what} not within {within:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

const WITHIN: Duration = Duration::from_secs(5);

/// WP-D3-17 L2b, the SEAM-19 key owner's condition 3 at run time: a held decision whose issued lifetime is not above the
/// feed's alert threshold raises the readiness advisory (with a WARN; condition (a): an advisory, never a reason, so the
/// reasons stay empty) and is still served (an alert, never a refusal). PRESERVE: the same decision under a threshold
/// below its lifetime raises nothing.
#[test]
fn l2b_service_a_lifetime_not_above_the_threshold_raises_the_advisory_and_still_serves() {
    let fake = Fake::new(decide(900));
    let d = spawn_with(&fake, held_device(), epoch1(), FAST, 120_000);
    let role = RoleKey::new();
    let pop = role.pop(&d, STORAGE, 7);
    until(WITHIN, "the first decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    assert_eq!(
        d.advisories(),
        vec![nv_stx_identity::revocation::watch::STALENESS_NOT_BELOW_LIFETIME_ADVISORY]
    );
    assert!(d.reasons().is_empty(), "{:?}", d.reasons());
    assert!(d.offer(STORAGE, &pop).is_ok(), "still served");
    // PRESERVE
    let fake = Fake::new(decide(900));
    let d = spawn_with(&fake, held_device(), epoch1(), FAST, 100);
    let pop = role.pop(&d, STORAGE, 7);
    until(WITHIN, "the first decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    assert!(d.reasons().is_empty());
    assert!(d.advisories().is_empty());
}

#[test]
fn l2a_service_allow_a_checked_decision_is_served_and_renewed_at_two_thirds() {
    let fake = Fake::new(decide(900));
    let d = spawn(&fake, held_device(), epoch1());
    let role = RoleKey::new();
    let pop = role.pop(&d, STORAGE, 7);
    until(WITHIN, "the first decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    let first = d.offer(STORAGE, &pop).unwrap();
    assert_eq!(
        first,
        fake.signed()[0],
        "the bytes the verifier signed, unchanged"
    );
    let r = &fake.requests()[0];
    assert_eq!(
        r.member, MEMBER,
        "sent to the member that signed the device decision"
    );
    assert_eq!(r.role, Some(u64::from(STORAGE.code())));
    assert_eq!(r.service_key, pop.public_key);
    assert_eq!(r.device_decision, device().bytes);
    assert_eq!(r.config_generation, 7);
    assert!(d.reasons().is_empty());
    let h1 = d.held(STORAGE).unwrap();
    // renewal at 2/3 less a jitter of a twelfth to a twenty-fourth of the lifetime: [7/12, 2/3) of 900 ms
    until(Duration::from_secs(2), "the renewal", || {
        assert!(d.offer(STORAGE, &pop).is_ok(), "served continuously");
        fake.requests().len() >= 2
    });
    let at = fake.requests()[1].at_ms - h1.issued_at_ms;
    assert!(
        (525..900).contains(&at),
        "renewed {at} ms into a 900 ms lifetime"
    );
    // the double records a request before it signs, so the second signature may not exist yet when the wait starts
    // (a run-time index panic, not a product fault); wait for it instead of indexing
    until(WITHIN, "the renewed decision served", || {
        fake.signed()
            .get(1)
            .is_some_and(|s| d.offer(STORAGE, &pop).unwrap() == *s)
    });
    assert!(d.held(STORAGE).unwrap().generation > h1.generation);
}

/// Production's gate poll (60 s) never delays a first offer or a renewal: the loop wakes for a new offer even when it
/// lands while a pass runs, and sleeps no further than the held decision's renewal point.
#[test]
fn l2a_service_a_first_offer_and_each_renewal_never_wait_for_the_gate_poll() {
    let fake = Fake::new(decide(900));
    let slow_gate = Timing {
        gate_poll: Duration::from_secs(60),
        ..FAST
    };
    for _ in 0..20 {
        // an offer at once after the spawn (the loop's first pass may be running)
        let d = spawn_on(&fake, held_device(), epoch1(), slow_gate);
        let pop = RoleKey::new().pop(&d, STORAGE, 1);
        until(Duration::from_secs(2), "the first decision", || {
            d.offer(STORAGE, &pop).is_ok()
        });
    }
    let d = spawn_on(&fake, held_device(), epoch1(), slow_gate);
    let pop = RoleKey::new().pop(&d, STORAGE, 1);
    until(WITHIN, "the first decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    let n = fake.requests().len();
    for k in 1..=3 {
        until(Duration::from_secs(2), &format!("renewal {k}"), || {
            assert!(d.offer(STORAGE, &pop).is_ok(), "served continuously");
            fake.requests().len() >= n + k
        });
    }
}

#[test]
fn l2a_service_deny_no_device_decision_no_request_and_nothing_served() {
    let fake = Fake::new(decide(60_000));
    let dev = Arc::new(Mutex::new(None));
    let d = spawn(&fake, Arc::clone(&dev), epoch1());
    let role = RoleKey::new();
    let blind = ServicePop {
        public_key: role.0.public_key().as_ref().to_vec(),
        pop: vec![0x30; 64],
        role: 0,
        config_generation: 1,
    };
    assert_eq!(d.params().err(), Some(RefusalCode::AdmissionMissing));
    assert_eq!(d.offer(STORAGE, &blind), Err(RefusalCode::AdmissionMissing));
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        fake.seen().is_empty(),
        "no request without a device decision"
    );
    assert!(d.held(STORAGE).is_none());
    // PRESERVE: once L1 holds one, the same loop serves the role
    *dev.lock().unwrap() = Some(device());
    let pop = role.pop(&d, STORAGE, 1);
    until(WITHIN, "the decision", || d.offer(STORAGE, &pop).is_ok());
    // and a device decision gone again serves nothing more
    *dev.lock().unwrap() = None;
    assert_eq!(d.offer(STORAGE, &pop), Err(RefusalCode::AdmissionMissing));
    assert_eq!(d.params().err(), Some(RefusalCode::AdmissionMissing));
}

#[test]
fn l2a_service_deny_a_refusal_stops_delivery_at_once_and_retries() {
    let fake = Fake::new(decide(3_000));
    let d = spawn(&fake, held_device(), epoch1());
    let role = RoleKey::new();
    let pop = role.pop(&d, STORAGE, 1);
    until(WITHIN, "the first decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    let not_after = d.held(STORAGE).unwrap().not_after_ms;
    // the verifier refuses the renewal (at about 2 s of the 3 s lifetime)
    fake.set_default(Step::Refuse("ID_KEY_POSSESSION_FAILED"));
    until(WITHIN, "the refusal", || {
        d.reasons() == vec![reason::STORAGE_REFUSED]
    });
    assert!(
        now() < not_after,
        "cleared by the refusal, before the old decision's expiry"
    );
    assert_eq!(d.offer(STORAGE, &pop), Err(RefusalCode::AdmissionMissing));
    assert!(d.held(STORAGE).is_none());
    // the refusal is retried with backoff (bounded: from 20 ms, doubling to 200 ms)
    let n = fake.requests().len();
    until(WITHIN, "a retry", || fake.requests().len() > n);
    assert_eq!(d.offer(STORAGE, &pop), Err(RefusalCode::AdmissionMissing));
    // PRESERVE: when the verifier answers again, the same offer is served
    fake.set_default(decide(60_000));
    until(WITHIN, "the decision again", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    assert_eq!(
        d.offer(STORAGE, &pop).unwrap(),
        *fake.signed().last().unwrap()
    );
    assert!(d.reasons().is_empty());
}

#[test]
fn l2a_service_deny_revoked_stops_retries_until_the_key_epoch_changes() {
    let fake = Fake::new(decide(1_200));
    let epoch = epoch1();
    let d = spawn(&fake, held_device(), Arc::clone(&epoch));
    let role = RoleKey::new();
    let pop = role.pop(&d, STORAGE, 1);
    until(WITHIN, "the first decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    // the renewal is answered ID_ADMISSION_REVOKED
    fake.set_default(Step::Refuse(IdCode::AdmissionRevoked.as_str()));
    until(WITHIN, "the revocation", || {
        d.offer(STORAGE, &pop) == Err(RefusalCode::AdmissionRevoked)
    });
    assert_eq!(d.reasons(), vec![reason::STORAGE_REVOKED]);
    assert!(d.held(STORAGE).is_none());
    // no retry at this key epoch, even for a new offer
    let n = fake.requests().len();
    let pop3 = role.pop(&d, STORAGE, 3);
    assert_eq!(d.offer(STORAGE, &pop3), Err(RefusalCode::AdmissionRevoked));
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(
        fake.requests().len(),
        n,
        "no request while revoked at this key epoch"
    );
    // PRESERVE: the MK key epoch changes; the loop asks again and the role is served
    fake.set_default(decide(60_000));
    epoch.store(2, Ordering::Relaxed);
    until(WITHIN, "the decision at the new epoch", || {
        d.offer(STORAGE, &pop3).is_ok()
    });
    assert!(fake.requests().len() > n);
    assert!(d.reasons().is_empty());
}

/// A real request and the agent's offer for it, as the loop would have sent them.
fn offer_and_request(fake: &Fake, role: &RoleKey, cfg: u64) -> (Offer, ServiceAdmissionRequest) {
    let msg = svc_pop_message(fake.td(), &node(), STORAGE, &LINEAGE, cfg);
    let public_key = role.0.public_key().as_ref().to_vec();
    let pop = role
        .0
        .sign(&SystemRandom::new(), &msg)
        .unwrap()
        .as_ref()
        .to_vec();
    (
        Offer {
            public_key: public_key.clone(),
            pop: pop.clone(),
            config_generation: cfg,
            lineage: LINEAGE,
        },
        ServiceAdmissionRequest {
            service_key: public_key,
            pop,
            role: u64::from(STORAGE.code()),
            qualifier: String::new(),
            device_decision: device().bytes.clone(),
            config_generation: cfg,
        },
    )
}

#[test]
fn l2a_service_deny_a_decision_failing_any_check_is_never_served() {
    let fake = Fake::new(decide(60_000));
    let role = RoleKey::new();
    let (offer, req) = offer_and_request(&fake, &role, 1);
    let dev = device();
    let check_one = |bad: Bad| {
        let t = now();
        let Message::ServiceDecision(r) = fake.respond(&req, t, 60_000, bad) else {
            panic!("harness: the double refused {bad:?}");
        };
        check(&fake.trust(), &node(), STORAGE, &offer, &dev, &r, t)
    };
    // PRESERVE: the good decision passes, bound to the role's key, renewal point filled in later by the loop
    let good = check_one(Bad::None).unwrap();
    assert_eq!(good.bytes, *fake.signed().last().unwrap());
    assert_eq!(Some(good.spki_sha256), point_spki_sha256(&offer.public_key));
    for bad in [
        Bad::StrangerKey,
        Bad::OtherRole,
        Bad::OtherNode,
        Bad::OtherLineage,
        Bad::OtherSpki,
        Bad::LeafOtherKey,
        Bad::Audience,
        Bad::Expired,
        Bad::TooFarAhead,
    ] {
        let r = check_one(bad);
        assert!(r.is_err(), "{bad:?} passed the check");
    }
    // the role check is the agent's, not the decision's: a good storage decision is not lb's
    let t = now();
    let Message::ServiceDecision(r) = fake.respond(&req, t, 60_000, Bad::None) else {
        panic!()
    };
    assert!(check(&fake.trust(), &node(), ServiceRole::Lb, &offer, &dev, &r, t).is_err());
    // another trust domain's trust never takes it
    let prod = DecisionTrust::new(
        "dev-ffffffffffffffff",
        *dev_cluster(&node()).unwrap().as_bytes(),
        vec![(MEMBER, fake.0.member.public_key().as_ref().to_vec())],
    );
    assert!(check(&prod, &node(), STORAGE, &offer, &dev, &r, t).is_err());
}

#[test]
fn l2a_service_deny_a_bad_decision_from_the_loop_is_never_served() {
    let fake = Fake::new(Step::Decide {
        ttl_ms: 60_000,
        bad: Bad::OtherNode,
    });
    let d = spawn(&fake, held_device(), epoch1());
    let role = RoleKey::new();
    let pop = role.pop(&d, STORAGE, 1);
    until(WITHIN, "two refused decisions", || {
        assert_eq!(d.offer(STORAGE, &pop), Err(RefusalCode::AdmissionMissing));
        fake.signed().len() >= 2
    });
    assert_eq!(d.offer(STORAGE, &pop), Err(RefusalCode::AdmissionMissing));
    assert!(d.held(STORAGE).is_none());
    assert_eq!(d.reasons(), vec![reason::STORAGE_REFUSED]);
    // PRESERVE: a good decision from the same verifier is served
    fake.set_default(decide(60_000));
    until(WITHIN, "the good decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    assert_eq!(
        d.offer(STORAGE, &pop).unwrap(),
        *fake.signed().last().unwrap()
    );
}

#[test]
fn l2a_service_an_outage_keeps_the_decision_and_renewal_resumes() {
    let fake = Fake::new(decide(3_000));
    let d = spawn(&fake, held_device(), epoch1());
    let role = RoleKey::new();
    let pop = role.pop(&d, STORAGE, 1);
    until(WITHIN, "the first decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    let first = d.offer(STORAGE, &pop).unwrap();
    let h1 = d.held(STORAGE).unwrap();
    fake.set_default(Step::Unreachable);
    // from the renewal point (about 2 s) on every attempt fails: the role keeps being served its current decision
    until(Duration::from_secs(3), "the failing renewal", || {
        assert_eq!(
            d.offer(STORAGE, &pop),
            Ok(first.clone()),
            "served through the outage"
        );
        d.reasons() == vec![reason::STORAGE_RENEWAL_FAILING]
    });
    let tries = fake.seen().len();
    std::thread::sleep(Duration::from_millis(250));
    assert!(fake.seen().len() > tries, "retried with backoff");
    assert!(
        now() < h1.not_after_ms,
        "harness: still inside the lifetime"
    );
    assert_eq!(d.offer(STORAGE, &pop), Ok(first.clone()));
    // the verifier answers again: renewal resumes by itself, before the first expires
    fake.set_default(decide(3_000));
    until(Duration::from_millis(700), "the resumed renewal", || {
        d.offer(STORAGE, &pop).unwrap() != first
    });
    assert!(d.held(STORAGE).unwrap().issued_at_ms < h1.not_after_ms);
    assert!(d.reasons().is_empty());
}

#[test]
fn l2a_service_an_outage_past_expiry_says_expired() {
    let fake = Fake::new(decide(600));
    let d = spawn(&fake, held_device(), epoch1());
    let role = RoleKey::new();
    let pop = role.pop(&d, STORAGE, 1);
    until(WITHIN, "the first decision", || {
        d.offer(STORAGE, &pop).is_ok()
    });
    let h1 = d.held(STORAGE).unwrap();
    fake.set_default(Step::Unreachable);
    until(Duration::from_secs(2), "the expiry", || {
        d.reasons() == vec![reason::STORAGE_EXPIRED]
    });
    assert!(now() >= h1.not_after_ms);
    assert_eq!(d.offer(STORAGE, &pop), Err(RefusalCode::AdmissionMissing));
    assert!(d.held(STORAGE).is_none());
    // PRESERVE: the verifier answers again and the role is served
    fake.set_default(decide(60_000));
    until(WITHIN, "a decision again", || {
        d.offer(STORAGE, &pop).is_ok()
    });
}

#[test]
fn l2a_service_offer_rules() {
    let fake = Fake::new(decide(60_000));
    let d = spawn(&fake, held_device(), epoch1());
    let role = RoleKey::new();
    let pop = role.pop(&d, STORAGE, 1);
    // kms is not a hosted role yet; a request naming another role than the unit's is refused, never overridden
    assert_eq!(
        d.offer(ServiceRole::Kms, &pop),
        Err(RefusalCode::RoleMismatch)
    );
    let lb_named = ServicePop {
        role: u32::from(ServiceRole::Lb.code()),
        ..pop.clone()
    };
    assert_eq!(d.offer(STORAGE, &lb_named), Err(RefusalCode::RoleMismatch));
    let short_key = ServicePop {
        public_key: pop.public_key[..64].to_vec(),
        ..pop.clone()
    };
    assert_eq!(d.offer(STORAGE, &short_key), Err(RefusalCode::Malformed));
    let no_cfg = ServicePop {
        config_generation: 0,
        ..pop.clone()
    };
    assert_eq!(d.offer(STORAGE, &no_cfg), Err(RefusalCode::Malformed));
    assert!(d.reasons().is_empty(), "no reason for a refused offer");
    assert!(fake.seen().is_empty());
    // the role's own field may name it (PRESERVE)
    let named = ServicePop {
        role: u32::from(STORAGE.code()),
        ..pop.clone()
    };
    until(WITHIN, "the decision", || d.offer(STORAGE, &named).is_ok());
    let first = d.offer(STORAGE, &named).unwrap();
    // reasons only for roles that offered: storage held, lb never offered
    assert!(d.reasons().is_empty());
    // a key change: the old key's decision is never served for the new key, and the new key gets its own
    let other = RoleKey::new();
    let pop2 = other.pop(&d, STORAGE, 1);
    let r = d.offer(STORAGE, &pop2);
    assert!(
        r.is_err() || r.as_ref().unwrap() != &first,
        "the old key's decision served for a new key"
    );
    until(WITHIN, "the new key's decision", || {
        d.offer(STORAGE, &pop2).is_ok()
    });
    let second = d.offer(STORAGE, &pop2).unwrap();
    assert_ne!(second, first);
    assert_eq!(
        d.held(STORAGE).unwrap().spki_sha256,
        point_spki_sha256(&pop2.public_key).unwrap()
    );
    assert_eq!(fake.requests().last().unwrap().service_key, pop2.public_key);
    // the lb offering with no decision yet shows only its own reason
    fake.set_default(Step::Unreachable);
    let lb = RoleKey::new();
    let lb_pop = lb.pop(&d, ServiceRole::Lb, 1);
    assert_eq!(
        d.offer(ServiceRole::Lb, &lb_pop),
        Err(RefusalCode::AdmissionMissing)
    );
    until(WITHIN, "the lb reason", || {
        d.reasons() == vec![reason::LB_MISSING]
    });
}
