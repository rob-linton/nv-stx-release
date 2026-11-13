//! WP-D3-17 L1 unit tests: the attestation loop against a scripted verifier double ([`Fake`]), with a real file-backed
//! `MK` and decisions signed by the codec's own `sign_decision` under a test member key.
//!
//! Oracles independent of the loop: the double opens every submitted bundle with `open_bundle` and checks the forwarder
//! signature with aws-lc-rs under the `MK` public key; the held decision is compared with the bytes the double signed;
//! timings are read from the double's own log. The real-verifier halves are `mgmt::kms_relay::tests::e2e::attest`.
//!
//! - ALLOW `l1_attest_allow_a_verified_decision_is_held_and_renewed_at_two_thirds`.
//! - DENY `l1_attest_deny_a_refusal_clears_the_held_decision_at_once_and_retries`,
//!   `l1_attest_deny_a_decision_that_fails_the_check_is_never_held` (PRESERVE: the good one is held),
//!   `l1_attest_deny_revoked_stops_retries_until_the_key_epoch_changes` (unit-only: no verifier route revokes),
//!   `l1_attest_deny_a_dev_bundle_on_a_production_node_attests_nothing`.
//! - `l1_attest_unreachable_or_busy_keeps_the_decision_until_its_expiry`, `l1_attest_never_exceeds_the_challenge_burst`,
//!   `l1_attest_an_unreachable_member_passes_the_attempt_to_the_next`, `l1_attest_jitter_stays_in_half_to_full`,
//!   `l1_attest_der_signatures_become_fixed`, `l1_attest_open_is_never_fatal`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use nv_stx_config::bootstrap::{BootstrapError, Identity, IdentityInput};
use nv_stx_identity::cert::dev_root::dev_cluster;
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, DecisionMode, Separation, sign_decision,
};
use nv_stx_identity::evidence::bundle::{BundleWire, forwarder_message, open_bundle};
use nv_stx_identity::evidence::wire::{ChallengeWire, encode_challenge};
use nv_stx_identity::evidence::{ChallengePurpose, EvidenceFormat, EvidenceRequest};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::verifier_rpc::{Message, OpenChallengeResponse, SubmitEvidenceResponse};
use nv_stx_types::id::NodeId;

use super::*;

const TD: &str = "dev-0123456789abcdef";
const NODE: [u8; 16] = [0x21; 16];
const MEMBER: [u8; 16] = [0x4d; 16];

static N: AtomicU32 = AtomicU32::new(0);

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-attest-{}-{tag}-{}",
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

/// How the double's decision differs from a good one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bad {
    None,
    StrangerKey,
    OtherNode,
    OtherEpoch,
    OtherDomain,
    /// Another node's development cluster (a production decision in a `dev-*` domain cannot even be signed: the codec
    /// refuses it).
    OtherCluster,
    Audience,
    Expired,
}

/// One scripted session.
#[derive(Clone, Debug)]
enum Step {
    Unreachable,
    RefuseOpen(&'static str),
    RefuseSubmit(&'static str),
    Decide { ttl_ms: u64, bad: Bad },
}

fn decide(ttl_ms: u64) -> Step {
    Step::Decide {
        ttl_ms,
        bad: Bad::None,
    }
}

/// What the double saw of one `OpenChallenge` (`purpose` `None`: the member was unreachable).
#[derive(Clone, Debug)]
struct Opened {
    member: usize,
    purpose: Option<u64>,
    at_ms: u64,
}

/// What the double saw of one `SubmitEvidence`.
#[derive(Clone, Debug)]
struct Submitted {
    key_epoch: u64,
    node: [u8; 16],
    challenge_id: [u8; 16],
    forwarder_ok: bool,
}

struct Inner {
    steps: Mutex<VecDeque<Step>>,
    default: Mutex<Step>,
    members: usize,
    member: EcdsaKeyPair,
    stranger: EcdsaKeyPair,
    mk_point: Vec<u8>,
    opened: Mutex<Vec<Opened>>,
    submitted: Mutex<Vec<Submitted>>,
    signed: Mutex<Vec<Vec<u8>>>,
    generation: AtomicU64,
}

/// The scripted verifier: each session takes the next step, or the default when none is queued.
#[derive(Clone)]
struct Fake(Arc<Inner>);

impl Fake {
    fn new(steps: Vec<Step>, default: Step, members: usize, mk_point: Vec<u8>) -> Fake {
        Fake(Arc::new(Inner {
            steps: Mutex::new(steps.into()),
            default: Mutex::new(default),
            members,
            member: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            stranger: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            mk_point,
            opened: Mutex::new(Vec::new()),
            submitted: Mutex::new(Vec::new()),
            signed: Mutex::new(Vec::new()),
            generation: AtomicU64::new(1),
        }))
    }

    fn trust(&self) -> DecisionTrust {
        DecisionTrust::new(
            TD,
            *dev_cluster(&node()).unwrap().as_bytes(),
            vec![(MEMBER, self.0.member.public_key().as_ref().to_vec())],
        )
    }

    fn opened(&self) -> Vec<Opened> {
        self.0.opened.lock().unwrap().clone()
    }

    fn challenges(&self) -> Vec<Opened> {
        self.opened()
            .into_iter()
            .filter(|o| o.purpose.is_some())
            .collect()
    }

    fn submitted(&self) -> Vec<Submitted> {
        self.0.submitted.lock().unwrap().clone()
    }

    fn last_signed(&self) -> Vec<u8> {
        self.0.signed.lock().unwrap().last().unwrap().clone()
    }

    fn set_default(&self, s: Step) {
        *self.0.default.lock().unwrap() = s;
    }
}

impl Dial for Fake {
    fn members(&self) -> usize {
        self.0.members
    }

    fn open(&self, i: usize) -> Result<Box<dyn Exchange>, &'static str> {
        let step = self
            .0
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| self.0.default.lock().unwrap().clone());
        if matches!(step, Step::Unreachable) {
            self.0.opened.lock().unwrap().push(Opened {
                member: i,
                purpose: None,
                at_ms: source::wall_ms(),
            });
            return Err("connect");
        }
        Ok(Box::new(FakeSession {
            inner: Arc::clone(&self.0),
            member: i,
            step,
        }))
    }
}

struct FakeSession {
    inner: Arc<Inner>,
    member: usize,
    step: Step,
}

impl Exchange for FakeSession {
    fn call(&mut self, m: &Message) -> Result<Message, &'static str> {
        let now = source::wall_ms();
        match m {
            Message::OpenChallenge(r) => {
                self.inner.opened.lock().unwrap().push(Opened {
                    member: self.member,
                    purpose: Some(r.purpose),
                    at_ms: now,
                });
                if let Step::RefuseOpen(code) = self.step {
                    return Ok(Message::refusal(code));
                }
                let w = ChallengeWire {
                    challenge_id: [0x07; 16],
                    nonce: [0x09; 32],
                    node_id: r.node_id.as_slice().try_into().unwrap(),
                    purpose: ChallengePurpose::from_code(r.purpose).unwrap(),
                    format: EvidenceFormat::DevelopmentNone,
                    request: EvidenceRequest::None,
                    issued_at_ms: now,
                    expires_at_ms: now + 120_000,
                    verifier: MEMBER,
                    policy_generation: 1,
                    extensions: Vec::new(),
                };
                Ok(Message::Challenge(OpenChallengeResponse {
                    challenge: encode_challenge(&w).unwrap(),
                }))
            }
            Message::SubmitEvidence(r) => {
                let wire = BundleWire::from(r.clone());
                let o = open_bundle(&wire).unwrap();
                let forwarder_ok =
                    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.inner.mk_point)
                        .verify(&forwarder_message(&o.digest), &wire.forwarder_sig)
                        .is_ok();
                self.inner.submitted.lock().unwrap().push(Submitted {
                    key_epoch: o.manifest.key_epoch,
                    node: o.manifest.node_id,
                    challenge_id: o.manifest.challenge_id,
                    forwarder_ok,
                });
                match self.step {
                    Step::RefuseSubmit(code) => Ok(Message::refusal(code)),
                    Step::Decide { ttl_ms, bad } => {
                        let bytes = self.mint(&o.manifest, o.digest, now, ttl_ms, bad);
                        self.inner.signed.lock().unwrap().push(bytes.clone());
                        Ok(Message::Decision(SubmitEvidenceResponse {
                            decision: bytes,
                        }))
                    }
                    _ => Err("script"),
                }
            }
            _ => Err("unexpected message"),
        }
    }
}

impl FakeSession {
    fn mint(
        &self,
        m: &nv_stx_identity::evidence::bundle::BundleManifest,
        digest: [u8; 32],
        now: u64,
        ttl_ms: u64,
        bad: Bad,
    ) -> Vec<u8> {
        let mut node = m.node_id;
        if bad == Bad::OtherNode {
            node = [0x31; 16];
        }
        let cluster_of = if bad == Bad::OtherCluster {
            [0x31; 16]
        } else {
            node
        };
        let cluster = *dev_cluster(&NodeId::from_bytes(cluster_of).unwrap())
            .unwrap()
            .as_bytes();
        let d = AdmissionDecision {
            common: DecisionCommon {
                admission_id: [0xad; 16],
                generation: self.inner.generation.fetch_add(1, Ordering::Relaxed),
                trust_domain: if bad == Bad::OtherDomain {
                    "dev-ffffffffffffffff".into()
                } else {
                    TD.into()
                },
                cluster_id: cluster,
                node_id: node,
                key_epoch: m.key_epoch + u64::from(bad == Bad::OtherEpoch),
                hardware_class: "development".into(),
                evidence_digest: digest,
                challenge_id: m.challenge_id,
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
                not_after_ms: if bad == Bad::Expired {
                    now - 1
                } else {
                    now + ttl_ms
                },
                audience: vec![if bad == Bad::Audience {
                    "peers".into()
                } else {
                    "svc-issuer".into()
                }],
                mode: DecisionMode::Development,
                extensions: Vec::new(),
                separation: Separation::Dpu,
                trust_root: None,
            },
            service: None,
        };
        let key = if bad == Bad::StrangerKey {
            &self.inner.stranger
        } else {
            &self.inner.member
        };
        sign_decision(&d, |tbs| {
            key.sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap()
    }
}

/// A card: its file-backed `MK` and the point the double verifies forwarder signatures with.
struct Card {
    _dir: TmpDir,
    keys: Keys,
    point: Vec<u8>,
}

fn card(tag: &str) -> Card {
    let dir = tmp(tag);
    let store = FileKeyStore::create(dir.0.join("keys")).unwrap();
    store.generate(MK_KEY_NAME).unwrap();
    let spki = store.public_key_spki(MK_KEY_NAME).unwrap();
    let point = spki[spki.len() - 65..].to_vec();
    Card {
        _dir: dir,
        keys: Arc::new(store),
        point,
    }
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

fn spawn(c: &Card, fake: &Fake, timing: Timing, epoch: Arc<AtomicU64>, dev: bool) -> Attester {
    Attester::spawn(Loop {
        node: node(),
        key_epoch: Arc::new(move || Some(epoch.load(Ordering::Relaxed))),
        keys: Arc::clone(&c.keys),
        dial: Box::new(fake.clone()),
        evidence: Box::new(DevelopmentNone),
        trust: fake.trust(),
        development: Arc::new(move || dev),
        timing,
        now_ms: source::wall_ms,
    })
}

fn epoch1() -> Arc<AtomicU64> {
    Arc::new(AtomicU64::new(1))
}

/// Polls `f` every 5 ms until it holds, at most `within`.
fn until(within: Duration, what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < within, "{what} not within {within:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn l1_attest_allow_a_verified_decision_is_held_and_renewed_at_two_thirds() {
    let c = card("allow");
    let fake = Fake::new(
        vec![decide(900), decide(900)],
        Step::Unreachable,
        1,
        c.point.clone(),
    );
    let a = spawn(&c, &fake, FAST, epoch1(), true);
    until(Duration::from_secs(2), "the first decision", || {
        a.device_decision().is_some()
    });
    let d1 = a.device_decision().unwrap();
    // the held bytes are the ones the verifier signed, the bundle was this card's under its MK
    assert_eq!(d1.bytes, fake.last_signed());
    assert_eq!(d1.signer, MEMBER);
    assert_eq!(a.closed_reason(), None);
    let s = fake.submitted();
    assert_eq!(s.len(), 1);
    assert!(s[0].forwarder_ok, "MK's forwarder signature verifies");
    assert_eq!(
        (s[0].node, s[0].key_epoch, s[0].challenge_id),
        (NODE, 1, [0x07; 16])
    );
    // renewal: a new decision before the first expires, the old one held all the while
    until(Duration::from_secs(2), "the renewal", || {
        assert!(
            a.device_decision().is_some(),
            "held continuously across the renewal"
        );
        a.device_decision().unwrap().generation != d1.generation
    });
    let o = fake.challenges();
    assert_eq!(o.len(), 2);
    assert_eq!(o[0].purpose, Some(ChallengePurpose::Boot.code()));
    assert_eq!(o[1].purpose, Some(ChallengePurpose::Refresh.code()));
    let renew_at = d1.issued_at_ms + 600;
    assert!(
        o[1].at_ms >= renew_at && o[1].at_ms < d1.not_after_ms,
        "renewed at {} for issued {} not_after {}",
        o[1].at_ms,
        d1.issued_at_ms,
        d1.not_after_ms
    );
}

#[test]
fn l1_attest_deny_a_refusal_clears_the_held_decision_at_once_and_retries() {
    let c = card("refused");
    let fake = Fake::new(
        vec![decide(3_000)],
        Step::RefuseSubmit("ID_KEY_POSSESSION_FAILED"),
        1,
        c.point.clone(),
    );
    let a = spawn(&c, &fake, FAST, epoch1(), true);
    until(Duration::from_secs(2), "the first decision", || {
        a.device_decision().is_some()
    });
    let d1 = a.device_decision().unwrap();
    // the renewal at 2/3 is refused: the decision is gone at once, well before its own expiry
    until(Duration::from_secs(4), "the refusal", || {
        a.closed_reason() == Some(reason::REFUSED)
    });
    assert!(
        source::wall_ms() < d1.not_after_ms,
        "cleared by the refusal, not by expiry"
    );
    assert!(a.device_decision().is_none());
    // and retried with the backoff
    let n = fake.challenges().len();
    until(Duration::from_secs(2), "a retry", || {
        fake.challenges().len() > n
    });
    // PRESERVE: once the verifier admits again, a decision is held
    fake.set_default(decide(3_000));
    until(Duration::from_secs(2), "the re-attestation", || {
        a.device_decision().is_some()
    });
    assert_eq!(a.closed_reason(), None);
}

#[test]
fn l1_attest_deny_a_decision_that_fails_the_check_is_never_held() {
    for bad in [
        Bad::StrangerKey,
        Bad::OtherNode,
        Bad::OtherEpoch,
        Bad::OtherDomain,
        Bad::OtherCluster,
        Bad::Audience,
        Bad::Expired,
        Bad::None,
    ] {
        let c = card("check");
        let fake = Fake::new(
            Vec::new(),
            Step::Decide {
                ttl_ms: 60_000,
                bad,
            },
            1,
            c.point.clone(),
        );
        let a = spawn(&c, &fake, FAST, epoch1(), true);
        until(Duration::from_secs(2), "a submitted bundle", || {
            !fake.submitted().is_empty() && a.closed_reason() != Some(reason::NO_DECISION)
        });
        if bad == Bad::None {
            // PRESERVE: the good decision is held
            until(Duration::from_secs(2), "the good decision", || {
                a.device_decision().is_some()
            });
        } else {
            assert!(a.device_decision().is_none(), "{bad:?} held");
            assert_eq!(a.closed_reason(), Some(reason::REFUSED), "{bad:?}");
        }
    }
}

/// Unit-only: no verifier route revokes a node or a lineage yet.
#[test]
fn l1_attest_deny_revoked_stops_retries_until_the_key_epoch_changes() {
    let c = card("revoked");
    let epoch = epoch1();
    let fake = Fake::new(
        vec![decide(1_500), Step::RefuseSubmit("ID_ADMISSION_REVOKED")],
        decide(1_500),
        1,
        c.point.clone(),
    );
    let a = spawn(&c, &fake, FAST, Arc::clone(&epoch), true);
    until(Duration::from_secs(2), "the first decision", || {
        a.device_decision().is_some()
    });
    until(Duration::from_secs(3), "the revocation", || {
        a.closed_reason() == Some(reason::REVOKED)
    });
    assert!(a.device_decision().is_none(), "cleared");
    let n = fake.challenges().len();
    // several backoff_max and gate polls pass: nothing is retried at the same key epoch
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(fake.challenges().len(), n, "no retry while revoked");
    assert_eq!(a.closed_reason(), Some(reason::REVOKED));
    // a new MK key epoch opens a new lineage: attesting again, at that epoch
    epoch.store(2, Ordering::Relaxed);
    until(Duration::from_secs(2), "the re-attestation", || {
        a.device_decision().is_some()
    });
    assert_eq!(fake.submitted().last().unwrap().key_epoch, 2);
}

#[test]
fn l1_attest_deny_a_dev_bundle_on_a_production_node_attests_nothing() {
    let c = card("prod");
    let fake = Fake::new(Vec::new(), decide(60_000), 1, c.point.clone());
    let a = spawn(&c, &fake, FAST, epoch1(), false);
    until(Duration::from_secs(1), "the gate", || {
        a.closed_reason() == Some(reason::DEV_BUNDLE_ON_PRODUCTION)
    });
    std::thread::sleep(Duration::from_millis(200));
    assert!(fake.opened().is_empty(), "nothing dialled");
    assert!(a.device_decision().is_none());
}

#[test]
fn l1_attest_unreachable_or_busy_keeps_the_decision_until_its_expiry() {
    for later in [
        Step::Unreachable,
        Step::RefuseOpen("ID_VERIFIER_OVERLOADED"),
        Step::RefuseOpen("ID_TIME_UNTRUSTED"),
    ] {
        let c = card("unreachable");
        let fake = Fake::new(vec![decide(1_200)], later.clone(), 1, c.point.clone());
        let a = spawn(&c, &fake, FAST, epoch1(), true);
        until(Duration::from_secs(2), "the first decision", || {
            a.device_decision().is_some()
        });
        let d1 = a.device_decision().unwrap();
        // renewal fails from 800 ms on; the decision is still held until 1200 ms
        until(Duration::from_secs(2), "a failed renewal", || {
            fake.opened().len() > 1
        });
        let now = source::wall_ms();
        assert!(now < d1.not_after_ms, "{later:?}: checked before expiry");
        assert!(
            a.device_decision().is_some(),
            "{later:?}: kept until expiry"
        );
        until(Duration::from_secs(2), "the expiry", || {
            a.device_decision().is_none()
        });
        assert!(source::wall_ms() >= d1.not_after_ms, "{later:?}");
        assert_eq!(
            a.closed_reason(),
            Some(reason::VERIFIER_UNREACHABLE),
            "{later:?}"
        );
    }
}

#[test]
fn l1_attest_never_exceeds_the_challenge_burst() {
    let c = card("burst");
    let fake = Fake::new(
        Vec::new(),
        Step::RefuseSubmit("ID_EVIDENCE_STALE"),
        1,
        c.point.clone(),
    );
    let t = Timing {
        backoff_min: Duration::from_millis(5),
        backoff_max: Duration::from_millis(10),
        burst: 3,
        window: Duration::from_millis(1_000),
        ..FAST
    };
    let a = spawn(&c, &fake, t, epoch1(), true);
    std::thread::sleep(Duration::from_millis(2_500));
    drop(a);
    let at: Vec<u64> = fake.challenges().iter().map(|o| o.at_ms).collect();
    assert!(
        at.len() >= 6,
        "the window frees and the loop goes on: {at:?}"
    );
    // the double stamps a challenge on arrival, a moment after the loop counted it: 50 ms of slack for that gap only
    // (a preempted thread on a loaded builder; review L5). An unlimited loop sends 4 within ~30 ms, so it still fails.
    for w in at.windows(4) {
        assert!(w[3] - w[0] >= 950, "4 challenges inside one window: {at:?}");
    }
}

#[test]
fn l1_attest_an_unreachable_member_passes_the_attempt_to_the_next() {
    let c = card("members");
    let fake = Fake::new(
        vec![Step::Unreachable, decide(60_000)],
        Step::Unreachable,
        2,
        c.point.clone(),
    );
    let t = Timing {
        backoff_min: Duration::from_secs(5),
        ..FAST
    };
    let a = spawn(&c, &fake, t, epoch1(), true);
    // held well inside the backoff: the second member was tried in the same pass
    until(Duration::from_secs(2), "the decision", || {
        a.device_decision().is_some()
    });
    let members: Vec<usize> = fake.opened().iter().map(|o| o.member).collect();
    assert_eq!(members, vec![0, 1]);
}

#[test]
fn l1_attest_jitter_stays_in_half_to_full() {
    let rng = SystemRandom::new();
    for d in [0u64, 1, 2, 999, 60_000] {
        for _ in 0..200 {
            let j = ms(jitter(Duration::from_millis(d), &rng));
            assert!(j >= d / 2 && j <= d, "{j} for {d}");
        }
    }
}

#[test]
fn l1_attest_der_signatures_become_fixed() {
    let c = card("der");
    for i in 0..32u8 {
        let msg = [i; 40];
        let der = c.keys.sign(MK_KEY_NAME, &msg).unwrap();
        let fixed = der_to_fixed(&der).unwrap();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &c.point)
            .verify(&msg, &fixed)
            .unwrap();
    }
    let der = c.keys.sign(MK_KEY_NAME, b"m").unwrap();
    assert!(der_to_fixed(&der[..der.len() - 1]).is_none(), "truncated");
    assert!(der_to_fixed(&[]).is_none());
    let mut long = der.clone();
    long.push(0);
    assert!(der_to_fixed(&long).is_none(), "trailing bytes");
}

#[test]
fn l1_attest_open_is_never_fatal() {
    fn inputs<'a>(identity: &'a Identity, keys: &Keys) -> Inputs<'a> {
        Inputs {
            identity,
            floor: Arc::new(|| Some(0)),
            key_epoch: Arc::new(|| Some(1)),
            keys: Arc::clone(keys),
            mk_cert: None,
            node: node(),
            development: Arc::new(|| true),
            timing: FAST,
        }
    }
    let c = card("open");
    let none = Identity {
        store: IdentityInput::Absent,
        feed: IdentityInput::Absent,
    };
    assert!(
        open(inputs(&none, &c.keys)).is_none(),
        "no [identity]: not attested, nothing attached"
    );
    let refused = Identity {
        store: IdentityInput::Refused(BootstrapError::Invalid {
            path: "identity.store.root_spki_sha256".to_owned(),
            reason: "must be 64 hex digits",
        }),
        feed: IdentityInput::Absent,
    };
    let a = open(inputs(&refused, &c.keys)).unwrap();
    assert_eq!(a.closed_reason(), Some(reason::IDENTITY_UNAVAILABLE));
    assert!(a.device_decision().is_none());
}
