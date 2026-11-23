//! CT-AUZ-04 unit part (SEAM-14 0.11 §3.4; INV-AUZ-41, INV-AUZ-44): Argon2id verifiers, the floor, rehash, and the
//! `LocalAccountAuthenticator` verify path. Each refusal is paired with the success it must not break. The A78AE
//! timing stays real-card (OD-AUZ-03).
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, AssociatedData, Params, ParamsBuilder, PasswordHasher, Version};
use nv_stx_auth::AuthError;
use nv_stx_auth::local::{
    AccountKey, Attempt, AttemptLimiter, CredentialState, HashPermitPool,
    LocalAccountAuthenticator, LocalCredentialRecord, LocalCredentialStore, LoginChannel,
    LoginName, MECHANISM_LOCAL, PERMIT_DEADLINE_MARGIN, PasswordPolicy, PhcString, PolicyError,
    Recorded, SecretBytes, StoreError, Verified, argon2_computations_on_this_thread,
    permit_deadline,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;

/// RFC 9106 §5.3, the Argon2id test vector (the RFC text is the oracle, independent of this crate's wrapper):
/// m = 32 KiB, t = 3, p = 4, a 32-byte tag, password 32 × 0x01, salt 16 × 0x02, secret 8 × 0x03, AD 12 × 0x04.
const RFC9106_ARGON2ID_TAG: [u8; 32] = [
    0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9,
    0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59,
];

#[test]
fn ct_auz_04_the_pinned_argon2_computes_rfc9106_argon2id() {
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .build()
        .unwrap();
    let secret = [0x03u8; 8];
    let a = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    a.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
        .unwrap();
    assert_eq!(out, RFC9106_ARGON2ID_TAG);
}

fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

/// The floor policy: the cheapest policy the contract allows, so the tests stay fast without going below it.
fn floor() -> PasswordPolicy {
    PasswordPolicy::new(19_456, 2, 1).unwrap()
}

/// Both computation counts: the authenticator's own `HashStats::computed`, and the count taken on this thread where
/// Argon2id actually runs (`PasswordPolicy::hash` and `verify`). The second is the independent oracle: an uncounted
/// computation added to the login path shows in it even when `HashStats` misses it (nv-stx7's review MED-2 of #613).
fn counts<S: LocalCredentialStore>(auth: &LocalAccountAuthenticator<S>) -> (u64, u64) {
    (
        auth.hash_stats().computed,
        argon2_computations_on_this_thread(),
    )
}

/// The two counts' increase since `before` (from [`counts`]), as (`HashStats`, computation site).
fn spent<S: LocalCredentialStore>(
    auth: &LocalAccountAuthenticator<S>,
    before: (u64, u64),
) -> (u64, u64) {
    let now = counts(auth);
    (now.0 - before.0, now.1 - before.1)
}

/// The computation-site counter counts what it claims: one per `hash`, one per computed `verify` (match or mismatch),
/// none for a `Malformed` verifier (never computed), and only the calling thread's work.
#[test]
fn ct_auz_04_the_computation_counter_counts_at_the_computation_site() {
    let pol = floor();
    let pw = SecretBytes::new_password(b"correct horse battery staple").unwrap();
    let at = argon2_computations_on_this_thread;
    let before = at();
    let phc = pol.hash(&pw).unwrap();
    assert_eq!(at() - before, 1, "hash");
    let before = at();
    assert_eq!(
        pol.verify(&phc, &pw),
        Verified::Match {
            needs_rehash: false
        }
    );
    assert_eq!(at() - before, 1, "verify, match");
    let before = at();
    assert_eq!(
        pol.verify(&phc, &SecretBytes::submitted(b"wrong")),
        Verified::Mismatch
    );
    assert_eq!(at() - before, 1, "verify, mismatch");
    // DENY: a refused verifier is never computed, so it is never counted
    let before = at();
    let refused = phc.as_str().replacen("$argon2id$", "$argon2i$", 1);
    assert_eq!(
        pol.verify(&PhcString::from_stored(refused), &pw),
        Verified::Malformed
    );
    assert_eq!(at() - before, 0, "verify, malformed");
    // another thread's computation is counted on that thread, never on this one
    let before = at();
    let other = std::thread::spawn(move || {
        let start = argon2_computations_on_this_thread();
        let _ = floor().hash(&SecretBytes::submitted(b"elsewhere")).unwrap();
        argon2_computations_on_this_thread() - start
    })
    .join()
    .unwrap();
    assert_eq!((other, at() - before), (1, 0));
}

#[test]
fn ct_auz_04_policy_floor_and_phc_round_trip() {
    // DENY: nothing below the floor, in any parameter (INV-AUZ-44)
    for (m, t, p) in [(19_455, 2, 1), (19_456, 1, 1), (19_456, 2, 0), (8, 1, 1)] {
        assert_eq!(
            PasswordPolicy::new(m, t, p),
            Err(PolicyError::BelowFloor),
            "m={m} t={t} p={p}"
        );
    }
    // PRESERVE: the floor itself and the default are valid; the default is m=65536, t=3, p=1
    assert_eq!(PasswordPolicy::new(19_456, 2, 1), Ok(PasswordPolicy::FLOOR));
    let d = PasswordPolicy::DEFAULT;
    assert_eq!((d.m_kib(), d.t(), d.p()), (65_536, 3, 1));
    // PRESERVE: hash then verify; the PHC string is Argon2id v=19 with the policy's parameters
    let pol = floor();
    let pw = SecretBytes::new_password(b"correct horse battery staple").unwrap();
    let phc = pol.hash(&pw).unwrap();
    assert!(
        phc.as_str().starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "{}",
        phc.as_str()
    );
    assert_eq!(
        pol.verify(&phc, &pw),
        Verified::Match {
            needs_rehash: false
        }
    );
    // DENY: a wrong secret never matches; a salt is fresh per hash
    assert_eq!(
        pol.verify(
            &phc,
            &SecretBytes::submitted(b"correct horse battery stapl")
        ),
        Verified::Mismatch
    );
    assert_ne!(pol.hash(&pw).unwrap(), phc, "a fresh salt per verifier");
    // DENY: a non-Argon2id or truncated verifier is malformed, never a match
    let argon2i = phc.as_str().replacen("$argon2id$", "$argon2i$", 1);
    assert_eq!(
        pol.verify(&PhcString::from_stored(argon2i), &pw),
        Verified::Malformed
    );
    assert_eq!(
        pol.verify(
            &PhcString::from_stored("$argon2id$v=19$m=19456".into()),
            &pw
        ),
        Verified::Malformed
    );
    // the PHC Debug shows the parameters, never the salt or hash
    let shown = format!("{phc:?}");
    let hash_part = phc.as_str().rsplit('$').next().unwrap();
    assert!(
        shown.contains("m=19456") && !shown.contains(hash_part),
        "{shown}"
    );
}

#[test]
fn ct_auz_04_a_verifier_below_the_policy_verifies_and_is_rehashed() {
    // PRESERVE: a verifier made at the floor verifies under a stronger policy, and asks for a rehash
    let pw = SecretBytes::new_password(b"another long passphrase").unwrap();
    let old = floor().hash(&pw).unwrap();
    let stronger = PasswordPolicy::new(19_456, 3, 1).unwrap();
    assert_eq!(
        stronger.verify(&old, &pw),
        Verified::Match { needs_rehash: true }
    );
    // DENY: the same check without the right password asks for nothing
    assert_eq!(
        stronger.verify(&old, &SecretBytes::submitted(b"x")),
        Verified::Mismatch
    );
    // and a verifier at the policy's own parameters needs none
    let current = stronger.hash(&pw).unwrap();
    assert_eq!(
        stronger.verify(&current, &pw),
        Verified::Match {
            needs_rehash: false
        }
    );
}

#[test]
fn ct_auz_04_login_names_and_new_passwords() {
    for ok in ["a", "admin", "node-root", "ops.team_1", "0day"] {
        assert!(LoginName::new(ok).is_ok(), "{ok}");
    }
    for bad in ["", "Admin", "-lead", ".x", "a b", "ä", &"a".repeat(65)] {
        assert_eq!(LoginName::new(bad), Err(AuthError::InvalidInput), "{bad:?}");
    }
    assert!(LoginName::new(&"a".repeat(64)).is_ok());
    // a new password is 15-256 bytes of UTF-8
    assert_eq!(
        SecretBytes::new_password(&[b'x'; 14]).err(),
        Some(AuthError::InvalidInput)
    );
    assert_eq!(
        SecretBytes::new_password(&[b'x'; 257]).err(),
        Some(AuthError::InvalidInput)
    );
    assert_eq!(
        SecretBytes::new_password(&[0xff; 20]).err(),
        Some(AuthError::InvalidInput)
    );
    assert!(
        SecretBytes::new_password(&[b'x'; 15]).is_ok()
            && SecretBytes::new_password(&[b'x'; 256]).is_ok()
    );
    // INV-AUZ-42: the secret is never printed
    assert_eq!(
        format!("{:?}", SecretBytes::submitted(b"hunter2hunter2hunter2")),
        "SecretBytes(<redacted>)"
    );
}

/// A genuine Argon2id verifier of `pw` with sub-floor costs (m = 8 KiB, t = 1), made directly with the crate, as a
/// tampered or legacy record would hold.
fn sub_floor(pw: &[u8]) -> PhcString {
    let a = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8, 1, 1, Some(32)).unwrap(),
    );
    PhcString::from_stored(
        a.hash_password_with_salt(pw, &[7u8; 16])
            .unwrap()
            .to_string(),
    )
}

/// CT-AUZ-04 with nv-stx7's review F1, A1 and A2 of #457: stored costs outside the floor and the ceiling never
/// authenticate and are never computed; the work stays one computation; a post-match store failure confirms nothing.
#[test]
fn ct_auz_04_stored_costs_outside_floor_and_ceiling_never_authenticate() {
    let pw = SecretBytes::new_password(b"correct horse battery staple").unwrap();
    // DENY (F1): a genuine sub-floor verifier of the right password is Malformed, not a rehashable match
    assert_eq!(
        floor().verify(&sub_floor(pw_bytes(&pw)), &pw),
        Verified::Malformed
    );
    // DENY (F1): costs above the ceiling are refused without being computed (4,000,000 KiB would take ~4 GiB)
    let at_floor = floor().hash(&pw).unwrap();
    let huge = at_floor.as_str().replacen("m=19456", "m=4000000", 1);
    let started = Instant::now();
    assert_eq!(
        floor().verify(&PhcString::from_stored(huge), &pw),
        Verified::Malformed
    );
    assert!(
        started.elapsed().as_secs_f64() < 1.0,
        "refused before any computation"
    );
    let many_lanes = at_floor.as_str().replacen("p=1", "p=64", 1);
    assert_eq!(
        floor().verify(&PhcString::from_stored(many_lanes), &pw),
        Verified::Malformed
    );
    // DENY: no policy above the ceiling
    for (m, t, p) in [(262_145, 3, 1), (65_536, 11, 1), (65_536, 3, 5)] {
        assert_eq!(
            PasswordPolicy::new(m, t, p),
            Err(PolicyError::AboveCeiling),
            "m={m} t={t} p={p}"
        );
    }
    // PRESERVE: the ceiling and the floor are themselves valid, and a verifier at the floor still verifies
    assert_eq!(
        PasswordPolicy::new(262_144, 10, 4),
        Ok(PasswordPolicy::CEILING)
    );
    assert_eq!(
        floor().verify(&at_floor, &pw),
        Verified::Match {
            needs_rehash: false
        }
    );
    // DENY (§3.4 16-byte salt): a genuine floor-cost verifier of the right password with an 8- or 32-byte salt is
    // Malformed; PRESERVE: the same with a 16-byte salt matches
    let with_salt = |salt: &[u8]| {
        let a = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(19_456, 2, 1, Some(32)).unwrap(),
        );
        PhcString::from_stored(
            a.hash_password_with_salt(pw_bytes(&pw), salt)
                .unwrap()
                .to_string(),
        )
    };
    for len in [8, 15, 17, 32] {
        assert_eq!(
            floor().verify(&with_salt(&vec![7u8; len]), &pw),
            Verified::Malformed,
            "salt {len}"
        );
    }
    assert_eq!(
        floor().verify(&with_salt(&[7u8; 16]), &pw),
        Verified::Match {
            needs_rehash: false
        }
    );
    // DENY (§3.4, 0.15: the parameter list is exactly m, t and p): a genuine floor verifier of the right password with
    // a `keyid` or `data` parameter added is Malformed; PRESERVE: the same verifier with m, t and p only matches
    let genuine = with_salt(&[7u8; 16]);
    for extra in ["keyid=AAAAAA", "data=AAAAAA"] {
        let tampered = genuine
            .as_str()
            .replacen("p=1$", &format!("p=1,{extra}$"), 1);
        assert_ne!(
            tampered,
            genuine.as_str(),
            "{extra}: the parameter was added"
        );
        assert_eq!(
            floor().verify(&PhcString::from_stored(tampered), &pw),
            Verified::Malformed,
            "{extra}"
        );
    }
    assert!(genuine.as_str().contains("$m=19456,t=2,p=1$"));
    // DENY (nv-stx7's MED-1 of #613: exactly m, t and p, in that order): the same genuine floor verifier of the right
    // password with a parameter missing, all of them missing, one repeated or the list reordered is Malformed and is
    // never computed. argon2 0.6.0 would fill a missing one with its default (19456/2/1, the floor) and match.
    for (what, list) in mtp_variants() {
        let tampered = genuine.as_str().replacen("$m=19456,t=2,p=1$", list, 1);
        assert_ne!(tampered, genuine.as_str(), "{what}: the list was changed");
        let before = argon2_computations_on_this_thread();
        assert_eq!(
            floor().verify(&PhcString::from_stored(tampered), &pw),
            Verified::Malformed,
            "{what}"
        );
        assert_eq!(
            argon2_computations_on_this_thread() - before,
            0,
            "{what}: never computed"
        );
    }
    // PRESERVE: the genuine m, t, p form matches, after one computation
    let before = argon2_computations_on_this_thread();
    assert_eq!(
        floor().verify(&genuine, &pw),
        Verified::Match {
            needs_rehash: false
        }
    );
    assert_eq!(argon2_computations_on_this_thread() - before, 1);

    let (auth, realm, pw) = fixture();
    let name = |s: &str| LoginName::new(s).unwrap();
    // DENY (F1 + A1): frank's sub-floor record with the right password fails after exactly one computation, by both
    // counts (the authenticator's and the computation site's)
    let before = counts(&auth);
    assert_eq!(
        auth.verify(realm, &name("frank"), &pw),
        Err(AuthError::LoginFailed)
    );
    assert_eq!(spent(&auth, before), (1, 1));
    assert!(
        auth.store().verified.lock().unwrap().is_empty(),
        "nothing recorded for frank"
    );
    // A1: frank's refused verifier costs a real computation (the dummy), like alice with a wrong password
    let wrong_a = SecretBytes::submitted(b"not the password at all");
    let timed = |who: &str, s: &SecretBytes| {
        let st = Instant::now();
        let _ = auth.verify(realm, &name(who), s);
        st.elapsed().as_secs_f64()
    };
    // the samples interleaved (frank, alice in turn, the pair's order alternating), so builder load that shifts
    // during the run reaches both sides alike; the median of each side's 7
    let (mut frank, mut alice) = (Vec::with_capacity(7), Vec::with_capacity(7));
    for i in 0..7 {
        if i % 2 == 0 {
            frank.push(timed("frank", &pw));
            alice.push(timed("alice", &wrong_a));
        } else {
            alice.push(timed("alice", &wrong_a));
            frank.push(timed("frank", &pw));
        }
    }
    let median = |mut t: Vec<f64>| {
        t.sort_by(f64::total_cmp);
        t[t.len() / 2]
    };
    let ratio = median(frank) / median(alice);
    assert!(
        (0.5..=2.0).contains(&ratio),
        "malformed-verifier work ratio {ratio:.3}"
    );
    // DENY (A2): with the store failing after the match, the right password answers exactly like a wrong one
    auth.store().fail_record.store(true, Ordering::Relaxed);
    let wrong = SecretBytes::submitted(b"not the password at all");
    assert_eq!(
        auth.verify(realm, &name("alice"), &pw),
        Err(AuthError::LoginFailed)
    );
    assert_eq!(
        auth.verify(realm, &name("alice"), &wrong),
        Err(AuthError::LoginFailed)
    );
    // PRESERVE: the store back, alice verifies again
    auth.store().fail_record.store(false, Ordering::Relaxed);
    assert!(auth.verify(realm, &name("alice"), &pw).is_ok());
}

/// Parameter lists that are not exactly `m`, `t`, `p` (SEAM-14 §3.4 step 2), each replacing the `$m=19456,t=2,p=1$`
/// field of a genuine floor verifier: (login-safe label, replacement). Every one of them names only floor values, so
/// argon2's own parsing would accept it and match.
fn mtp_variants() -> [(&'static str, &'static str); 5] {
    [
        ("only-m", "$m=19456$"),
        ("no-params", "$"),
        ("m-t-only", "$m=19456,t=2$"),
        ("m-repeated", "$m=19456,t=2,p=1,m=19456$"),
        ("reordered", "$t=2,m=19456,p=1$"),
    ]
}

/// An in-memory store: a list of login → record, and a log of `record_verified` calls.
struct MemStore {
    records: Vec<(LoginName, LocalCredentialRecord)>,
    verified: Mutex<Vec<(CredentialId, CredentialGeneration, Option<PhcString>)>>,
    /// When set, `record_verified` fails (a read-only journal or an unreachable CP-019).
    fail_record: AtomicBool,
    /// When set, the credential moved on while the hash ran (a reset, disable or revoke): `record_verified` writes
    /// nothing and answers `Stale`.
    reset_during_hash: AtomicBool,
    /// When set, only a call carrying a rehash fails (the check passes, the rehash write does not).
    fail_rehash_write: AtomicBool,
    /// When set, only a call carrying a rehash answers `Stale` (a reset landed between the check and the write).
    reset_after_check: AtomicBool,
    /// When set, only the check (a call without a rehash) fails with `OutcomeUnknown`.
    check_outcome_unknown: AtomicBool,
    /// When set, only a call carrying a rehash fails with `Unavailable`.
    rehash_write_unavailable: AtomicBool,
}

impl LocalCredentialStore for MemStore {
    fn store_scope(&self) -> AuthorityScope {
        AuthorityScope::Cluster(ClusterId::from_bytes(id16(9)).unwrap())
    }
    fn lookup(
        &self,
        realm: RealmId,
        login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError> {
        // a deliberately leaky store that ignores the realm: the authenticator must refuse a foreign record itself
        let _ = realm;
        Ok(self
            .records
            .iter()
            .find(|(l, _)| l == login)
            .map(|(_, r)| r.clone()))
    }
    fn record_verified(
        &self,
        credential: CredentialId,
        generation: CredentialGeneration,
        rehash: Option<PhcString>,
    ) -> Result<Recorded, StoreError> {
        if self.fail_record.load(Ordering::Relaxed) {
            return Err(StoreError::Unavailable);
        }
        if self.reset_during_hash.load(Ordering::Relaxed) {
            return Ok(Recorded::Stale);
        }
        if rehash.is_none() && self.check_outcome_unknown.load(Ordering::Relaxed) {
            return Err(StoreError::OutcomeUnknown);
        }
        if rehash.is_some() && self.fail_rehash_write.load(Ordering::Relaxed) {
            return Err(StoreError::OutcomeUnknown);
        }
        if rehash.is_some() && self.rehash_write_unavailable.load(Ordering::Relaxed) {
            return Err(StoreError::Unavailable);
        }
        if rehash.is_some() && self.reset_after_check.load(Ordering::Relaxed) {
            return Ok(Recorded::Stale);
        }
        self.verified
            .lock()
            .unwrap()
            .push((credential, generation, rehash));
        Ok(Recorded::Current)
    }
}

/// A [`MemStore`] over `records` with every failure switch off.
fn mem_store(records: Vec<(LoginName, LocalCredentialRecord)>) -> MemStore {
    MemStore {
        records,
        verified: Mutex::new(Vec::new()),
        fail_record: AtomicBool::new(false),
        reset_during_hash: AtomicBool::new(false),
        fail_rehash_write: AtomicBool::new(false),
        reset_after_check: AtomicBool::new(false),
        check_outcome_unknown: AtomicBool::new(false),
        rehash_write_unavailable: AtomicBool::new(false),
    }
}

fn record(
    n: u8,
    realm: RealmId,
    verifier: PhcString,
    state: CredentialState,
) -> LocalCredentialRecord {
    LocalCredentialRecord {
        credential_id: CredentialId::from_bytes(id16(n)).unwrap(),
        principal_id: PrincipalId::from_bytes(id16(100 + n)).unwrap(),
        realm,
        verifier,
        // a distinct generation per credential (alice 11, erin 15), so a test can tell which one reached the store
        generation: CredentialGeneration::new(u64::from(n) + 10).unwrap(),
        must_change: false,
        state,
    }
}

fn fixture() -> (LocalAccountAuthenticator<MemStore>, RealmId, SecretBytes) {
    let realm = RealmId::from_bytes(id16(1)).unwrap();
    let other = RealmId::from_bytes(id16(2)).unwrap();
    let pw = SecretBytes::new_password(b"correct horse battery staple").unwrap();
    // every verifier is made at the authenticator's policy (t = 3), except erin's, made at the floor (t = 2: stale)
    let pol = PasswordPolicy::new(19_456, 3, 1).unwrap();
    let stale = floor().hash(&pw).unwrap();
    let records = vec![
        (
            LoginName::new("alice").unwrap(),
            record(1, realm, pol.hash(&pw).unwrap(), CredentialState::Active),
        ),
        (
            LoginName::new("bob").unwrap(),
            record(2, realm, pol.hash(&pw).unwrap(), CredentialState::Disabled),
        ),
        (
            LoginName::new("carol").unwrap(),
            record(3, other, pol.hash(&pw).unwrap(), CredentialState::Active),
        ),
        (
            LoginName::new("dave").unwrap(),
            record(4, realm, pol.hash(&pw).unwrap(), CredentialState::Revoked),
        ),
        (
            LoginName::new("erin").unwrap(),
            record(5, realm, stale, CredentialState::Active),
        ),
        (
            LoginName::new("frank").unwrap(),
            record(6, realm, sub_floor(pw_bytes(&pw)), CredentialState::Active),
        ),
    ];
    let store = MemStore {
        records,
        verified: Mutex::new(Vec::new()),
        fail_record: AtomicBool::new(false),
        reset_during_hash: AtomicBool::new(false),
        fail_rehash_write: AtomicBool::new(false),
        reset_after_check: AtomicBool::new(false),
        check_outcome_unknown: AtomicBool::new(false),
        rehash_write_unavailable: AtomicBool::new(false),
    };
    // the authenticator's policy is one step above the floor in t, so erin's floor verifier is stale.
    // Its hash permits come from a pool of its own (`HashPermitPool::new()`, the same HASH_PERMITS rule as the
    // process's pool), not from `HashPermitPool::process()`, which every `LocalAccountAuthenticator::new` in this test
    // binary shares. The timing tests (the malformed-verifier ratio, the unknown-login ratio and its not-blind check)
    // time whole `verify` calls, permit wait included; on the shared pool other tests verifying concurrently put their
    // own hashes into that wait (a red 0.424 on aarch64; with three threads looping verify on the shared pool the
    // ratio swung 0.78-1.89, and 0.993-1.003 on an own pool), while the product's work ratio measured 0.995-1.009
    // (frank's dummy and alice's wrong password both ~37.6 ms on aarch64). With its own pool each fixture's timed span is its own verify only, and
    // `ct_auz_04_at_most_two_hashes_in_flight` counts its own four threads' peak. The process pool's sharing is
    // CT-AUZ-59's to prove (`ct_auz_59_login_throttle.rs`), and the malformed-stored-verifier test below still
    // builds with `LocalAccountAuthenticator::new`.
    let auth = LocalAccountAuthenticator::with_hash_pool(
        store,
        PasswordPolicy::new(19_456, 3, 1).unwrap(),
        Arc::new(HashPermitPool::new()),
    )
    .unwrap();
    (auth, realm, pw)
}

#[test]
fn ct_auz_04_every_failure_is_login_failed_after_one_computation() {
    let (auth, realm, pw) = fixture();
    let wrong = SecretBytes::submitted(b"not the password at all");
    let name = |s: &str| LoginName::new(s).unwrap();
    let mut computed = counts(&auth);
    let mut once = |auth: &LocalAccountAuthenticator<MemStore>, what: &str| {
        assert_eq!(
            spent(auth, computed),
            (1, 1),
            "{what}: exactly one Argon2id computation, by HashStats and at the computation site"
        );
        computed = counts(auth);
    };
    // PRESERVE: alice with the right password is verified, and the store records it without a rehash
    let ok = auth.verify(realm, &name("alice"), &pw).unwrap();
    once(&auth, "alice ok");
    assert_eq!(ok.credential_id, CredentialId::from_bytes(id16(1)).unwrap());
    assert_eq!(ok.principal_id, PrincipalId::from_bytes(id16(101)).unwrap());
    // DENY: each failure is the same answer after the same work, and nothing is recorded
    for (who, secret, what) in [
        ("alice", &wrong, "wrong password"),
        ("zed", &pw, "unknown login (dummy verifier)"),
        ("bob", &pw, "disabled credential, right password"),
        ("dave", &pw, "revoked credential, right password"),
        ("carol", &pw, "another realm's credential, right password"),
    ] {
        assert_eq!(
            auth.verify(realm, &name(who), secret),
            Err(AuthError::LoginFailed),
            "{what}"
        );
        once(&auth, what);
    }
    let log = auth.store().verified.lock().unwrap().clone();
    assert_eq!(log.len(), 1, "record_verified only on success: {log:?}");
    assert!(log[0].2.is_none(), "alice's verifier is at the policy");
    // PRESERVE: erin's stale verifier verifies; the store is checked first (no rehash), then receives a rehash at the
    // current policy
    auth.verify(realm, &name("erin"), &pw).unwrap();
    let log = auth.store().verified.lock().unwrap().clone();
    assert!(
        log[1].2.is_none(),
        "the check comes first, without a rehash"
    );
    let rehash = log[2].2.clone().expect("a rehash for the stale verifier");
    assert!(
        rehash
            .as_str()
            .starts_with("$argon2id$v=19$m=19456,t=3,p=1$"),
        "{rehash:?}"
    );
    assert_eq!(
        PasswordPolicy::new(19_456, 3, 1)
            .unwrap()
            .verify(&rehash, &pw),
        Verified::Match {
            needs_rehash: false
        }
    );
}

/// SEAM-14 §3.4 (0.15, nv-stx7's rule "a rehash carries the verified generation, and a stale one is refused"): the
/// authenticator hands `record_verified` the generation of the record it verified, so the store can refuse a rehash
/// that a password change overtook. Each credential has its own generation, so a constant (such as
/// `CredentialGeneration::FIRST`) or another record's generation would fail here.
#[test]
fn ct_auz_04_record_verified_receives_the_verified_generation() {
    let (auth, realm, pw) = fixture();
    let name = |s: &str| LoginName::new(s).unwrap();
    let gen_of = |n: u64| CredentialGeneration::new(n).unwrap();
    // PRESERVE: alice (generation 11, no rehash) and erin (generation 15, rehash) verify
    let alice = auth.verify(realm, &name("alice"), &pw).unwrap();
    let erin = auth.verify(realm, &name("erin"), &pw).unwrap();
    assert_eq!(
        (alice.generation, erin.generation),
        (gen_of(11), gen_of(15))
    );
    let log = auth.store().verified.lock().unwrap().clone();
    assert_eq!(log.len(), 3, "{log:?}");
    assert_eq!(
        (log[0].0, log[0].1, log[0].2.is_some()),
        (alice.credential_id, gen_of(11), false),
        "alice"
    );
    assert_eq!(
        (log[1].0, log[1].1, log[1].2.is_some()),
        (erin.credential_id, gen_of(15), false),
        "erin's check carries erin's generation"
    );
    assert_eq!(
        (log[2].0, log[2].1, log[2].2.is_some()),
        (erin.credential_id, gen_of(15), true),
        "erin's rehash carries erin's generation"
    );
    // DENY: a failed login records nothing, so no generation reaches the store
    let wrong = SecretBytes::submitted(b"not the password at all");
    assert_eq!(
        auth.verify(realm, &name("erin"), &wrong),
        Err(AuthError::LoginFailed)
    );
    assert_eq!(auth.store().verified.lock().unwrap().len(), 3);
}

/// SEAM-14 §3.4 (0.15, nv-stx7's /check-security HIGH on the stale-rehash rule): a password reset, disable or revoke
/// that lands while the hash runs makes `record_verified` answer `Stale`, and the login is refused with
/// `AUZ_LOGIN_FAILED` (the answer a disabled credential gets at lookup, so no oracle), returning no `LocalVerified`,
/// so no session can be issued from the old password.
#[test]
fn ct_auz_04_a_reset_during_the_hash_refuses_the_login() {
    let (auth, realm, pw) = fixture();
    let name = |s: &str| LoginName::new(s).unwrap();
    // DENY: the credential moved on during the hash, with no rehash (alice) and with one (erin)
    auth.store()
        .reset_during_hash
        .store(true, Ordering::Relaxed);
    for who in ["alice", "erin"] {
        assert_eq!(
            auth.verify(realm, &name(who), &pw),
            Err(AuthError::LoginFailed),
            "{who}: a stale verification never yields a session"
        );
    }
    assert!(
        auth.store().verified.lock().unwrap().is_empty(),
        "nothing recorded"
    );
    // PRESERVE: the same logins succeed once the credential is current
    auth.store()
        .reset_during_hash
        .store(false, Ordering::Relaxed);
    for who in ["alice", "erin"] {
        assert!(auth.verify(realm, &name(who), &pw).is_ok(), "{who}");
    }
    // alice's check, then erin's check and rehash
    assert_eq!(auth.store().verified.lock().unwrap().len(), 3);
}

/// SEAM-14 0.15 §3.4 step 2 (nv-stx7's #607 owed clause, at login level): a stored verifier with a 15- or 17-byte
/// salt, with a `keyid` or `data` parameter, or with a parameter list that is not exactly `m`, `t`, `p` (one missing,
/// none, one repeated, reordered; nv-stx7's MED-1 of #613), is never computed. The login answers `AUZ_LOGIN_FAILED`
/// after exactly the one dummy computation a wrong password costs, by both counts, and records nothing. The
/// well-formed m/t/p verifier of the same password still logs in.
#[test]
fn ct_auz_04_a_malformed_stored_verifier_costs_one_dummy_computation() {
    let pw = SecretBytes::new_password(b"correct horse battery staple").unwrap();
    let realm = RealmId::from_bytes(id16(1)).unwrap();
    let with_salt = |salt: &[u8]| {
        let a = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(19_456, 2, 1, Some(32)).unwrap(),
        );
        PhcString::from_stored(
            a.hash_password_with_salt(pw_bytes(&pw), salt)
                .unwrap()
                .to_string(),
        )
    };
    let genuine = with_salt(&[7u8; 16]);
    let with_param = |extra: &str| {
        PhcString::from_stored(
            genuine
                .as_str()
                .replacen("p=1$", &format!("p=1,{extra}$"), 1),
        )
    };
    let mut cases = vec![
        ("salt15", with_salt(&[7u8; 15])),
        ("salt17", with_salt(&[7u8; 17])),
        ("keyid", with_param("keyid=AAAAAA")),
        ("data", with_param("data=AAAAAA")),
    ];
    for (login, list) in mtp_variants() {
        let tampered = genuine.as_str().replacen("$m=19456,t=2,p=1$", list, 1);
        assert_ne!(tampered, genuine.as_str(), "{login}");
        cases.push((login, PhcString::from_stored(tampered)));
    }
    let malformed: Vec<&str> = cases.iter().map(|(login, _)| *login).collect();
    cases.push(("good", genuine.clone()));
    let records = cases
        .iter()
        .enumerate()
        .map(|(i, (login, v))| {
            let n = u8::try_from(i + 1).unwrap();
            (
                LoginName::new(login).unwrap(),
                record(n, realm, v.clone(), CredentialState::Active),
            )
        })
        .collect();
    let store = MemStore {
        records,
        verified: Mutex::new(Vec::new()),
        fail_record: AtomicBool::new(false),
        reset_during_hash: AtomicBool::new(false),
        fail_rehash_write: AtomicBool::new(false),
        reset_after_check: AtomicBool::new(false),
        check_outcome_unknown: AtomicBool::new(false),
        rehash_write_unavailable: AtomicBool::new(false),
    };
    let auth = LocalAccountAuthenticator::new(store, floor()).unwrap();
    let cost = |login: &str| {
        let before = counts(&auth);
        let r = auth.verify(realm, &LoginName::new(login).unwrap(), &pw);
        (r.is_ok(), spent(&auth, before))
    };
    // DENY: each malformed form fails after exactly one (dummy) computation, by both counts, and nothing is recorded
    assert_eq!(malformed.len(), 9, "{malformed:?}");
    for login in malformed {
        assert_eq!(cost(login), (false, (1, 1)), "{login}");
    }
    assert!(auth.store().verified.lock().unwrap().is_empty());
    // PRESERVE: the well-formed m/t/p verifier at the policy logs in after one computation and is recorded
    assert_eq!(cost("good"), (true, (1, 1)));
    assert_eq!(auth.store().verified.lock().unwrap().len(), 1);
}

/// SEAM-14 §3.4 (0.15) and INV-AUZ-41, nv-stx7's /check-security L4: when a rehash is due, a credential found Stale
/// or a failing store at the check costs the one Argon2id computation a wrong password costs, because the rehash is
/// computed only after the check answers Current. A failed rehash write leaves the stored verifier, which still
/// verifies, so the login stands; a reset landing between the check and the write refuses it.
#[test]
fn ct_auz_04_a_refused_match_costs_what_a_wrong_password_costs() {
    let (auth, realm, pw) = fixture();
    let name = |s: &str| LoginName::new(s).unwrap();
    let wrong = SecretBytes::submitted(b"not the password at all");
    // (the result, and the computations by HashStats and at the computation site, which must agree)
    let cost = |secret: &SecretBytes| {
        let before = counts(&auth);
        let r = auth.verify(realm, &name("erin"), secret);
        (r.map(|v| v.credential_id), spent(&auth, before))
    };
    // the baseline: a wrong password for erin (whose verifier needs a rehash) is one computation
    assert_eq!(cost(&wrong), (Err(AuthError::LoginFailed), (1, 1)));
    // DENY: the right password, a Stale credential at the check: the same answer after the same work
    auth.store()
        .reset_during_hash
        .store(true, Ordering::Relaxed);
    assert_eq!(cost(&pw), (Err(AuthError::LoginFailed), (1, 1)), "stale");
    auth.store()
        .reset_during_hash
        .store(false, Ordering::Relaxed);
    // DENY: the right password, a failing store at the check: the same answer after the same work
    auth.store().fail_record.store(true, Ordering::Relaxed);
    assert_eq!(
        cost(&pw),
        (Err(AuthError::LoginFailed), (1, 1)),
        "store failure"
    );
    auth.store().fail_record.store(false, Ordering::Relaxed);
    // DENY: the same with an unknown outcome at the check (OutcomeUnknown is never shown after a match)
    auth.store()
        .check_outcome_unknown
        .store(true, Ordering::Relaxed);
    assert_eq!(
        cost(&pw),
        (Err(AuthError::LoginFailed), (1, 1)),
        "unknown outcome at the check"
    );
    auth.store()
        .check_outcome_unknown
        .store(false, Ordering::Relaxed);
    assert!(auth.store().verified.lock().unwrap().is_empty());
    // DENY: a reset between the check and the rehash write still refuses (two computations: the window is the
    // write's own, after a check that answered Current)
    auth.store()
        .reset_after_check
        .store(true, Ordering::Relaxed);
    assert_eq!(
        cost(&pw),
        (Err(AuthError::LoginFailed), (2, 2)),
        "reset after check"
    );
    auth.store()
        .reset_after_check
        .store(false, Ordering::Relaxed);
    // PRESERVE: a failed rehash write (OutcomeUnknown) leaves the old verifier, and the login stands
    auth.store()
        .fail_rehash_write
        .store(true, Ordering::Relaxed);
    let (r, n) = cost(&pw);
    assert_eq!(n, (2, 2), "check, then the rehash");
    let got = r.expect("the login stands when only the rehash write fails");
    auth.store()
        .fail_rehash_write
        .store(false, Ordering::Relaxed);
    // PRESERVE: the same with the rehash write refused before it was written (Unavailable)
    auth.store()
        .rehash_write_unavailable
        .store(true, Ordering::Relaxed);
    assert_eq!(cost(&pw), (Ok(got), (2, 2)), "rehash write Unavailable");
    auth.store()
        .rehash_write_unavailable
        .store(false, Ordering::Relaxed);
    // PRESERVE: the current credential verifies with the check and the rehash recorded
    let (r2, n2) = cost(&pw);
    assert_eq!((r2, n2), (Ok(got), (2, 2)));
    let log = auth.store().verified.lock().unwrap().clone();
    assert!(
        log.iter().all(|e| e.0 == got),
        "only erin was recorded: {log:?}"
    );
}

/// The SEAM-14 INV-AUZ-41 noise bound on unknown-login / known-wrong-password time.
const TIMING_BOUND: std::ops::RangeInclusive<f64> = 0.5..=2.0;

/// Pairs measured by [`timing_ratio`].
const TIMING_PAIRS: usize = 21;

/// The median, over [`TIMING_PAIRS`] interleaved pairs, of `unknown`'s time over `known`'s. Each pair runs the two
/// back to back, in alternating order, so load on a shared builder lands on both halves of a pair alike (5 unknown
/// samples followed by 5 known ones once read 2.04 under load); the median of the per-pair ratios ignores the pairs a
/// burst still skews.
fn timing_ratio(mut unknown: impl FnMut(), mut known: impl FnMut()) -> f64 {
    fn time(f: &mut dyn FnMut()) -> f64 {
        let s = Instant::now();
        f();
        s.elapsed().as_secs_f64()
    }
    // one warm-up of each, unmeasured
    unknown();
    known();
    let mut ratios: Vec<f64> = (0..TIMING_PAIRS)
        .map(|i| {
            let (u, k) = if i % 2 == 0 {
                let u = time(&mut unknown);
                (u, time(&mut known))
            } else {
                let k = time(&mut known);
                (time(&mut unknown), k)
            };
            u / k
        })
        .collect();
    ratios.sort_by(f64::total_cmp);
    ratios[TIMING_PAIRS / 2]
}

#[test]
fn ct_auz_04_unknown_login_timing_matches_a_known_wrong_password() {
    let (auth, realm, _) = fixture();
    let wrong = SecretBytes::submitted(b"not the password at all");
    let (nobody, alice) = (
        LoginName::new("nobody-here").unwrap(),
        LoginName::new("alice").unwrap(),
    );
    let ratio = timing_ratio(
        || {
            let _ = auth.verify(realm, &nobody, &wrong);
        },
        || {
            let _ = auth.verify(realm, &alice, &wrong);
        },
    );
    // SEAM-14 INV-AUZ-41: within the noise bound; the counted single computation above is the exact proof
    assert!(
        TIMING_BOUND.contains(&ratio),
        "median unknown/known ratio {ratio:.3} over {TIMING_PAIRS} interleaved pairs"
    );
}

/// The timing oracle is not blind (DENY both ways): an unknown-login path that answers without the hash (the leak
/// INV-AUZ-41 forbids), and one that takes the hash plus a delay of two more, each fall outside the bound, measured
/// exactly as the real comparison is.
#[test]
fn ct_auz_04_the_timing_check_refuses_an_unknown_login_path_that_differs() {
    let (auth, realm, _) = fixture();
    let wrong = SecretBytes::submitted(b"not the password at all");
    let (nobody, alice) = (
        LoginName::new("nobody-here").unwrap(),
        LoginName::new("alice").unwrap(),
    );
    // DENY: no hash on the unknown path (a lookup miss answered at once)
    let fast = timing_ratio(
        || {
            let _ = LoginName::new("nobody-here");
        },
        || {
            let _ = auth.verify(realm, &alice, &wrong);
        },
    );
    assert!(
        !TIMING_BOUND.contains(&fast),
        "an unknown path without the hash passed: ratio {fast:.3}"
    );
    // DENY: the real unknown path plus a deliberate delay of twice its own measured time, so the added delay grows
    // with the builder's load exactly as the hash does and the ratio stays near 3 at any load (review M1)
    let slow = timing_ratio(
        || {
            let s = Instant::now();
            let _ = auth.verify(realm, &nobody, &wrong);
            std::thread::sleep(s.elapsed() * 2);
        },
        || {
            let _ = auth.verify(realm, &alice, &wrong);
        },
    );
    assert!(
        !TIMING_BOUND.contains(&slow),
        "an unknown path with an added delay passed: ratio {slow:.3}"
    );
}

#[test]
fn ct_auz_04_at_most_two_hashes_in_flight() {
    let (auth, realm, pw) = fixture();
    let auth = Arc::new(auth);
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let a = Arc::clone(&auth);
            let pw = SecretBytes::submitted(pw_bytes(&pw));
            std::thread::spawn(move || {
                a.verify(realm, &LoginName::new("alice").unwrap(), &pw)
                    .is_ok()
            })
        })
        .collect();
    assert!(
        threads.into_iter().all(|t| t.join().unwrap()),
        "every concurrent login succeeds"
    );
    let stats = auth.hash_stats();
    assert_eq!(stats.computed, 4);
    // never a third computation in flight (the scheduler decides whether both permits were ever used at once)
    assert!((1..=2).contains(&stats.peak_in_flight), "{stats:?}");
}

/// The most verify callers the production configuration lets into one `nv-stx-agent` process's hash-permit pool at
/// once. Every product caller of the agent's authenticators (the node realm's `NodeLogin::login`,
/// `services/nv-stx-agent/src/mgmt/session.rs:175`, and the cluster realm's `ProductLogin`,
/// `services/nv-stx-agent/src/mgmt/cluster_login.rs:427`) runs inside the login route's `tokio::task::spawn_blocking`
/// (`session.rs:2745`), and the agent's runtime caps the blocking pool at `MAX_BLOCKING_THREADS` = 4
/// (`services/nv-stx-agent/src/lifecycle/serve.rs:64`, applied at `:312` through
/// `crates/nv-stx-runtime/src/service.rs:72`). No tighter gate exists: SEAM-12's `PreAuthGate` is not built
/// (`services/nv-stx-lb/src/serve/gate.rs:2`) and the agent's SEAM-21 budget is owed (`mgmt/listener.rs:19`); the
/// interim connection caps admit more (`agent.mgmt` and `agent.mgmt.cluster` 32 each, `mgmt/listener.rs:42`;
/// `agent.mgmt.local` 16, `mgmt/local.rs:74`; cluster logins 8, `mgmt/cluster_login.rs:80`), and a connection dropped
/// at its 10 s deadline does not cancel the blocking task, so under a flood all 4 blocking threads stay in `verify`,
/// each taking the next queued login as soon as it answers one.
const AGENT_VERIFY_CALLERS: usize = 4;

/// The login request's deadline: `agent.mgmt`'s request deadline covers the whole request and its answer
/// (`HEAD_TIMEOUT` = 10 s, `services/nv-stx-agent/src/mgmt/listener.rs:47`; the SEAM-12 §3.7 `mgmt` class row's 10 s,
/// and SEAM-17 §3.10.5 / INV-MGT-57's 10 s for `agent.mgmt.local`). A login not answered within it is never answered.
const LOGIN_REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// How long the callers loop.
const STARVATION_RUN: Duration = Duration::from_secs(30);

/// SEAM-14 §3.4 step 4 and §3.5.1 "Hash permits": the permit wait has no deadline of its own because the pre-auth
/// budget "bounds the queue and the wait". The queue is bounded at [`AGENT_VERIFY_CALLERS`]; this checks the wait.
/// That many threads loop `verify` (a wrong password for a known account, at `PasswordPolicy::DEFAULT`, the agent's
/// policy, `mgmt/local.rs:377`) for [`STARVATION_RUN`] on a fresh `HashPermitPool::new()` (production size and rule,
/// no other test's permits), timing every answer. An answer's time is its permit wait plus its one Argon2id
/// computation, so it bounds the wait from above; the bound is [`LOGIN_REQUEST_DEADLINE`], a contract number, never the
/// measurement. SEAM-14 §8's "≤ 1 s p99 at 2 concurrent" is the hash budget at the permit count, not a per-caller wait
/// bound at 4 callers, so it is not the bound here. `verify` takes its permit exactly as `login` does for a remote
/// attempt (`LoginChannel::Remote`); the throttle `login` checks first keys on the submitted name, so a flood over
/// distinct names never reaches it.
#[test]
#[allow(clippy::print_stderr)] // reports each run's longest answer and per-caller counts in the run log
fn ct_auz_04_no_permit_wait_outlasts_the_login_deadline_at_the_agents_concurrency() {
    let realm = RealmId::from_bytes(id16(1)).unwrap();
    let pw = SecretBytes::new_password(b"correct horse battery staple").unwrap();
    let policy = PasswordPolicy::DEFAULT;
    let store = mem_store(vec![(
        LoginName::new("alice").unwrap(),
        record(1, realm, policy.hash(&pw).unwrap(), CredentialState::Active),
    )]);
    let auth = Arc::new(
        LocalAccountAuthenticator::with_hash_pool(store, policy, Arc::new(HashPermitPool::new()))
            .unwrap(),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let go = Arc::new(std::sync::Barrier::new(AGENT_VERIFY_CALLERS + 1));
    let callers: Vec<_> = (0..AGENT_VERIFY_CALLERS)
        .map(|_| {
            let (auth, stop, go) = (Arc::clone(&auth), Arc::clone(&stop), Arc::clone(&go));
            std::thread::spawn(move || {
                let alice = LoginName::new("alice").unwrap();
                let wrong = SecretBytes::submitted(b"not the password at all");
                let mut answers = Vec::new();
                go.wait();
                while !stop.load(Ordering::Relaxed) {
                    let asked = Instant::now();
                    let r = auth.verify(realm, &alice, &wrong);
                    answers.push(asked.elapsed());
                    assert_eq!(r, Err(AuthError::LoginFailed));
                }
                answers
            })
        })
        .collect();
    go.wait();
    std::thread::sleep(STARVATION_RUN);
    stop.store(true, Ordering::Relaxed);
    let per_caller: Vec<Vec<Duration>> = callers.into_iter().map(|c| c.join().unwrap()).collect();
    // one uncontended answer, so the log can show the wait estimate (longest answer minus one computation)
    let asked = Instant::now();
    let _ = auth.verify(
        realm,
        &LoginName::new("alice").unwrap(),
        &SecretBytes::submitted(b"x"),
    );
    let one = asked.elapsed();
    let longest = per_caller
        .iter()
        .flatten()
        .max()
        .copied()
        .unwrap_or_default();
    let summary: Vec<String> = per_caller
        .iter()
        .map(|a| {
            format!(
                "{} answers, longest {:.3} s",
                a.len(),
                a.iter().max().copied().unwrap_or_default().as_secs_f64()
            )
        })
        .collect();
    eprintln!(
        "CT-AUZ-04 permit starvation: {AGENT_VERIFY_CALLERS} callers for {} s; longest answer {:.3} s (wait ~{:.3} s), \
         one uncontended answer {:.3} s; per caller: {summary:?}",
        STARVATION_RUN.as_secs(),
        longest.as_secs_f64(),
        longest.saturating_sub(one).as_secs_f64(),
        one.as_secs_f64()
    );
    // PRESERVE: every caller was answered, every answer the one failure
    assert!(per_caller.iter().all(|a| !a.is_empty()), "{summary:?}");
    // DENY: no caller waits past the login deadline
    assert!(
        longest <= LOGIN_REQUEST_DEADLINE,
        "a verify caller waited {:.3} s for its answer, past the {} s login deadline, with {AGENT_VERIFY_CALLERS} \
         callers on 2 permits; per caller: {summary:?}",
        longest.as_secs_f64(),
        LOGIN_REQUEST_DEADLINE.as_secs()
    );
}

/// The most verify callers the production configuration lets into one `nv-stx-console` process's hash-permit pool at
/// once. The console's one authenticator takes the process pool (`LocalAccountAuthenticator::new`,
/// `services/nv-stx-console/src/api.rs:240`), and both its verify callers run on the blocking pool: sign-in in
/// `tokio::task::spawn_blocking` (`api.rs:1419`, `login` at `:1420`) and the own password change in
/// `audit::blocking`, itself `spawn_blocking` (`api.rs:1529`, `login` at `:1535`; `api/audit.rs:174-178`). The console
/// builds its runtime with `RuntimeSpec::new("nv-stx-console")` and no blocking cap of its own
/// (`services/nv-stx-console/src/main.rs:829`), so it gets `DEFAULT_MAX_BLOCKING_THREADS` = 64
/// (`crates/nv-stx-runtime/src/service.rs:34`, applied at `:72`). No console gate caps it lower: it serves
/// `MAX_CONNECTIONS` = 128 connections at once (`api.rs:93`), and the throttle keys on the submitted name, so a flood
/// over distinct names never reaches it.
const CONSOLE_VERIFY_CALLERS: usize = 64;

/// The console's request deadline: one connection's handshake, request and answer (`REQUEST_DEADLINE` = 10 s,
/// `services/nv-stx-console/src/api.rs:91`). A login not answered within it is never answered.
const CONSOLE_REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// How long the console-scale callers loop.
const CONSOLE_STARVATION_RUN: Duration = Duration::from_secs(20);

/// SEAM-14 §3.4 step 4 and §3.5.1 "Hash permits" at the console's concurrency: [`CONSOLE_VERIFY_CALLERS`] threads loop
/// `verify_by` (a wrong password for a known account, at `PasswordPolicy::DEFAULT`, the console's policy,
/// `services/nv-stx-console/src/main.rs:822`) for [`CONSOLE_STARVATION_RUN`] on a fresh `HashPermitPool::new()`
/// (production size and rule, no other test's permits), timing every answer.
///
/// What the product promises, and what this measures: every attempt is ANSWERED within [`CONSOLE_REQUEST_DEADLINE`] of
/// its start, either with its verify result or with the deadline refusal. Each attempt's permit deadline is the
/// console's, `permit_deadline(start + CONSOLE_REQUEST_DEADLINE)` (`PERMIT_DEADLINE_MARGIN` before it, the console's
/// `login`/`change_password` at `services/nv-stx-console/src/api.rs`). With first-come-first-served permits a caller
/// waits behind at most the other callers' one computation each on 2 permits, about (N/2) × one computation, which on a
/// contended builder outgrew 10 s (a hash at ~0.35 s: 11.276 s in the merge queue, u2570); a wait that would outlast
/// the permit deadline now ends there with the refusal, so the bound holds whatever the load. The bound is a contract
/// number, never the measurement; the refusals are exactly the deadline refusal and nothing else.
#[test]
#[allow(clippy::print_stderr)] // reports the run's longest answer and per-caller counts in the run log
fn ct_auz_04_no_permit_wait_outlasts_the_request_deadline_at_the_consoles_concurrency() {
    let realm = RealmId::from_bytes(id16(1)).unwrap();
    let pw = SecretBytes::new_password(b"correct horse battery staple").unwrap();
    let policy = PasswordPolicy::DEFAULT;
    let store = mem_store(vec![(
        LoginName::new("alice").unwrap(),
        record(1, realm, policy.hash(&pw).unwrap(), CredentialState::Active),
    )]);
    let auth = Arc::new(
        LocalAccountAuthenticator::with_hash_pool(store, policy, Arc::new(HashPermitPool::new()))
            .unwrap(),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let go = Arc::new(std::sync::Barrier::new(CONSOLE_VERIFY_CALLERS + 1));
    let callers: Vec<_> = (0..CONSOLE_VERIFY_CALLERS)
        .map(|_| {
            let (auth, stop, go) = (Arc::clone(&auth), Arc::clone(&stop), Arc::clone(&go));
            std::thread::spawn(move || {
                let alice = LoginName::new("alice").unwrap();
                let wrong = SecretBytes::submitted(b"not the password at all");
                // (time to answer, verified rather than refused at the permit deadline)
                let mut answers = Vec::new();
                go.wait();
                while !stop.load(Ordering::Relaxed) {
                    let asked = Instant::now();
                    let by = permit_deadline(asked + CONSOLE_REQUEST_DEADLINE);
                    let r = auth.verify_by(realm, &alice, &wrong, by);
                    answers.push((
                        asked.elapsed(),
                        r.is_ok() || r == Err(AuthError::LoginFailed),
                    ));
                    // a verify result is the one failure; the only other answer is the deadline refusal
                    assert!(
                        r == Err(AuthError::LoginFailed)
                            || r == Err(LocalAccountAuthenticator::<MemStore>::deadline_refusal()),
                        "{r:?}"
                    );
                }
                answers
            })
        })
        .collect();
    go.wait();
    std::thread::sleep(CONSOLE_STARVATION_RUN);
    stop.store(true, Ordering::Relaxed);
    let per_caller: Vec<Vec<(Duration, bool)>> =
        callers.into_iter().map(|c| c.join().unwrap()).collect();
    let asked = Instant::now();
    let _ = auth.verify(
        realm,
        &LoginName::new("alice").unwrap(),
        &SecretBytes::submitted(b"x"),
    );
    let one = asked.elapsed();
    let longest = per_caller
        .iter()
        .flatten()
        .map(|(d, _)| *d)
        .max()
        .unwrap_or_default();
    let verified = per_caller.iter().flatten().filter(|(_, v)| *v).count();
    let refused = per_caller.iter().flatten().filter(|(_, v)| !*v).count();
    let counts: Vec<usize> = per_caller.iter().map(Vec::len).collect();
    let longest_ms: Vec<u128> = per_caller
        .iter()
        .map(|a| {
            a.iter()
                .map(|(d, _)| *d)
                .max()
                .unwrap_or_default()
                .as_millis()
        })
        .collect();
    let stats = auth.hash_pool().stats();
    eprintln!(
        "CT-AUZ-04 console-scale permits: {CONSOLE_VERIFY_CALLERS} callers for {} s; longest answer {:.3} s, one \
         uncontended answer {:.3} s; {verified} verify results, {refused} deadline refusals (permit deadline {} s \
         before the {} s request deadline); pool {stats:?}; answers per caller {counts:?}; longest answer per caller \
         (ms) {longest_ms:?}",
        CONSOLE_STARVATION_RUN.as_secs(),
        longest.as_secs_f64(),
        one.as_secs_f64(),
        PERMIT_DEADLINE_MARGIN.as_secs(),
        CONSOLE_REQUEST_DEADLINE.as_secs()
    );
    // PRESERVE: every caller was answered, and the queue kept serving (verify results, not only refusals)
    assert!(per_caller.iter().all(|a| !a.is_empty()), "{counts:?}");
    assert!(verified > 0, "no verify result at all: {refused} refusals");
    // every permit taken was an attempt served (its verify result) plus the one uncontended verify: a refused attempt
    // took none, and the pool ends with both permits free
    assert_eq!(stats.taken, verified as u64 + 1, "{stats:?}");
    assert_eq!((stats.in_flight, stats.waiting), (0, 0), "{stats:?}");
    // DENY: no attempt goes unanswered past the console's request deadline
    assert!(
        longest <= CONSOLE_REQUEST_DEADLINE,
        "a verify caller waited {:.3} s for its answer, past the {} s console request deadline, with \
         {CONSOLE_VERIFY_CALLERS} callers on 2 permits; {verified} verify results, {refused} refusals; answers per \
         caller {counts:?}",
        longest.as_secs_f64(),
        CONSOLE_REQUEST_DEADLINE.as_secs()
    );
}

/// The throttle key of `login` in [`fixture`]'s store and realm.
fn fixture_key(realm: RealmId, login: &str) -> AccountKey<'_> {
    AccountKey {
        authority: AuthorityScope::Cluster(ClusterId::from_bytes(id16(9)).unwrap()),
        realm,
        mechanism: MECHANISM_LOCAL,
        login,
    }
}

/// CT-AUZ-04 deadline follow-up (XO; nv-stx7 items 2 and 3, DENY). A login or verify whose permit deadline has passed
/// is ONE refusal, whatever the account and password: the right password, a wrong one, an unknown login, a disabled,
/// a revoked and an other-realm credential, and a name the throttle has in backoff (the "locked" case: there is no
/// hard lockout, §3.5.1) all get the same `deadline_refusal()` value, and with it no Argon2id computation (the
/// computation-site count and `HashStats` both unchanged), no `record_verified`, no throttle event, and nothing counted
/// or reset in the throttle: after 4 failures and the refusals, the 5th failure still verifies and only the 6th is
/// throttled (a refusal counted as a failure would throttle the 5th; one counted as a success would reset the pair
/// window and let the 6th through). A malformed login never reaches the authenticator (`LoginName` cannot hold one);
/// its refusal at the console is rendered in the console's own test.
#[test]
fn ct_auz_04_a_login_past_its_permit_deadline_is_one_refusal_for_every_account() {
    let (auth, realm, pw) = fixture();
    let lim = AttemptLimiter::new().unwrap();
    let t = Instant::now();
    let now = || t;
    let src: &[u8] = b"src-S";
    let wrong = SecretBytes::submitted(b"not the password at all");
    let right = SecretBytes::submitted(pw_bytes(&pw));
    // "locked": zed's pair window is in backoff
    for _ in 0..5 {
        let a = Attempt::account(fixture_key(realm, "zed"), src, LoginChannel::Remote).unwrap();
        let _ = lim.record_failure(&a, t);
    }
    // 4 failures for alice from src-S, one short of the pair window's 5
    for _ in 0..4 {
        let a = Attempt::account(fixture_key(realm, "alice"), src, LoginChannel::Remote).unwrap();
        let o = auth.login(
            &lim,
            &a,
            realm,
            &LoginName::new("alice").unwrap(),
            &wrong,
            &now,
        );
        assert_eq!(o.result, Err(AuthError::LoginFailed));
    }
    let past = Instant::now();
    let refusal = LocalAccountAuthenticator::<MemStore>::deadline_refusal();
    let before = counts(&auth);
    let recorded = auth.store().verified.lock().unwrap().len();
    let cases: [(&str, &SecretBytes); 8] = [
        ("alice", &right),
        ("alice", &wrong),
        ("nobody", &right),
        ("bob", &right),
        ("dave", &right),
        ("carol", &right),
        ("zed", &right),
        ("zed", &wrong),
    ];
    for (login, secret) in cases {
        let name = LoginName::new(login).unwrap();
        let a = Attempt::account(fixture_key(realm, login), src, LoginChannel::Remote).unwrap();
        let o = auth.login_by(&lim, &a, realm, &name, secret, &now, past);
        assert_eq!(o.result.as_ref().err(), Some(&refusal), "login_by {login}");
        assert!(o.audit.is_empty(), "login_by {login}");
        let v = auth.verify_by(realm, &name, secret, past);
        assert_eq!(v.err(), Some(refusal), "verify_by {login}");
    }
    assert_eq!(spent(&auth, before), (0, 0), "a refused attempt computed");
    assert_eq!(auth.store().verified.lock().unwrap().len(), recorded);
    assert_eq!(
        auth.hash_pool().stats().taken,
        4,
        "only the 4 failures took a permit"
    );
    // the throttle saw nothing: the 5th failure verifies, the 6th is the first throttled
    let a = Attempt::account(fixture_key(realm, "alice"), src, LoginChannel::Remote).unwrap();
    let alice = LoginName::new("alice").unwrap();
    let o = auth.login(&lim, &a, realm, &alice, &wrong, &now);
    assert_eq!(o.result, Err(AuthError::LoginFailed), "the 5th failure");
    let o = auth.login(&lim, &a, realm, &alice, &right, &now);
    assert_eq!(
        o.result,
        Err(AuthError::RateLimited { retry_after_s: 1 }),
        "the 6th attempt"
    );
    // the refusal is the retryable 503 of SEAM-14 §6, not the throttle's 429 nor a login failure
    assert_eq!(refusal.code(), Some("AUZ_DEPENDENCY_UNAVAILABLE"));
}

/// CT-AUZ-04 deadline follow-up (nv-stx7 item 3, ALLOW). Within its permit deadline an attempt gets the normal verify
/// result, exactly as with no deadline: an uncontended `login_by` and `verify_by` with the console's permit deadline
/// succeed with alice's credential after one computation each, a wrong password is still `AUZ_LOGIN_FAILED` and
/// counted in the throttle, and the margin is the documented 2 s.
#[test]
fn ct_auz_04_a_login_within_its_permit_deadline_verifies_as_before() {
    let (auth, realm, pw) = fixture();
    let lim = AttemptLimiter::new().unwrap();
    let t = Instant::now();
    let now = || t;
    let alice = LoginName::new("alice").unwrap();
    let a = Attempt::account(fixture_key(realm, "alice"), b"src-S", LoginChannel::Remote).unwrap();
    let by = permit_deadline(Instant::now() + CONSOLE_REQUEST_DEADLINE);
    let before = counts(&auth);
    let o = auth.login_by(&lim, &a, realm, &alice, &pw, &now, by);
    let v = o.result.unwrap();
    assert_eq!(v.credential_id, CredentialId::from_bytes(id16(1)).unwrap());
    assert_eq!(spent(&auth, before), (1, 1));
    let before = counts(&auth);
    assert_eq!(
        auth.verify_by(realm, &alice, &pw, by).unwrap().principal_id,
        v.principal_id
    );
    assert_eq!(spent(&auth, before), (1, 1));
    // a wrong password within the deadline is the one failure, and it counts: 5 of them back the pair off
    for _ in 0..5 {
        let o = auth.login_by(
            &lim,
            &a,
            realm,
            &alice,
            &SecretBytes::submitted(b"not the password at all"),
            &now,
            by,
        );
        assert_eq!(o.result, Err(AuthError::LoginFailed));
    }
    let o = auth.login_by(&lim, &a, realm, &alice, &pw, &now, by);
    assert_eq!(o.result, Err(AuthError::RateLimited { retry_after_s: 1 }));
    assert_eq!(PERMIT_DEADLINE_MARGIN, Duration::from_secs(2));
}

fn pw_bytes(_: &SecretBytes) -> &'static [u8] {
    b"correct horse battery staple"
}
