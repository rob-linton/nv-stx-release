//! CT-AUZ-61 (SEAM-14 0.8 §3.8; INV-AUZ-18, INV-AUZ-19; OD-AUZ-01, OD-AUZ-05): the `CredentialAuthority` derive at
//! unit level. The SigV4 key, the secret's text form and the scope-date start are checked against
//! `tests/vectors/sigv4-signing-key-v1.txt`, written by the independent oracle `tools/fixture-ref/sigv4_key_ref.py`
//! (Python stdlib over OpenSSL, self-checked against the published AWS SigV4 example). Every refusal is paired with
//! the legitimate request it differs from by one field. The real-card rows CT-AUZ-16 and CT-AUZ-17 stay owed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, SEAL_AAD_LEN, seal_aad, seal_secret};
use nv_stx_auth::s3cred::{
    Clock, CredentialAuthority, CredentialKind, CredentialRestriction, CredentialState,
    RESTRICTION_MAX, RecordCredentialAuthority, RecordLookup, S3CredentialRecord, SCOPE_GRACE_MS,
    SECRET_LEN, SealedSecret, SecretOpener, date_start_ms, is_record_access_key_id, secret_text,
    sigv4_signing_key, sigv4_signing_key_for,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{BucketId, CredentialId, NamespaceId, NodeId, PrincipalId, TenantId};
use nv_stx_types::{NamespaceScope, ServiceInstanceRef, ServiceRole};
use zeroize::Zeroizing;

const VECTORS: &str = include_str!("vectors/sigv4-signing-key-v1.txt");
const DAY_MS: u64 = 86_400_000;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn id<T>(f: fn([u8; 16]) -> Result<T, nv_stx_types::DomainError>, n: u8) -> T {
    let mut b = [0u8; 16];
    b[15] = n;
    f(b).unwrap()
}

fn scope(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: id(TenantId::from_bytes, t),
        namespace: id(NamespaceId::from_bytes, n),
    }
}

fn caller(role: ServiceRole) -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: id(NodeId::from_bytes, 9),
        role,
    }
}

/// One oracle `key` line: (secret, text, date, region, k_signing).
type KeyVector = ([u8; SECRET_LEN], String, [u8; 8], String, Vec<u8>);
/// A named mutation of a record.
type Mutation = (&'static str, Box<dyn Fn(&mut S3CredentialRecord)>);

/// The oracle's `key` lines.
fn key_vectors() -> Vec<KeyVector> {
    VECTORS
        .lines()
        .filter_map(|l| l.strip_prefix("key "))
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let secret: [u8; SECRET_LEN] = hex(f[0]).try_into().unwrap();
            let date: [u8; 8] = f[2].as_bytes().try_into().unwrap();
            (secret, f[1].to_owned(), date, f[3].to_owned(), hex(f[4]))
        })
        .collect()
}

const AKID: &str = "NXABCDEFGHIJKLMNOPQR";

fn record(s: NamespaceScope, akid: &str) -> S3CredentialRecord {
    S3CredentialRecord {
        credential_id: id(CredentialId::from_bytes, 1),
        access_key_id: akid.to_owned(),
        scope: s,
        principal_id: id(PrincipalId::from_bytes, 2),
        kind: CredentialKind::Permanent,
        restriction: None,
        sealed_secret: SealedSecret {
            key_id: 7,
            nonce: [1; 12],
            ct: [2; SECRET_LEN],
            tag: [3; 16],
        },
        state: CredentialState::Active,
        credential_generation: CredentialGeneration::new(4).unwrap(),
        created_at_ms: 0,
        expires_at_ms: None,
    }
}

#[derive(Default)]
struct Store {
    records: HashMap<(NamespaceScope, String), S3CredentialRecord>,
    lookups: AtomicUsize,
}

impl RecordLookup for &Store {
    fn lookup(&self, scope: NamespaceScope, akid: &str) -> Option<S3CredentialRecord> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.records.get(&(scope, akid.to_owned())).cloned()
    }
}

struct Opener {
    secret: Option<[u8; SECRET_LEN]>,
    opened: Mutex<Vec<NamespaceScope>>,
    /// (0.28) Whether the `s3-credential-seal` ring is held (step 3a).
    held: bool,
}

impl SecretOpener for &Opener {
    fn holds_ring(&self, _: NamespaceScope) -> bool {
        self.held
    }

    fn open(
        &self,
        scope: NamespaceScope,
        _: CredentialId,
        _: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.opened.lock().unwrap().push(scope);
        self.secret
            .map(Zeroizing::new)
            .ok_or(AuthError::DependencyUnavailable)
    }
}

struct At(Option<u64>);
impl Clock for At {
    fn now_ms(&self) -> Option<u64> {
        self.0
    }
}

fn opener(secret: [u8; SECRET_LEN]) -> Opener {
    Opener {
        secret: Some(secret),
        opened: Mutex::new(Vec::new()),
        held: true,
    }
}

/// (0.28) A held ring whose member does not open the record (the AEAD branch of step 7).
struct Corrupt;

impl SecretOpener for Corrupt {
    fn holds_ring(&self, _: NamespaceScope) -> bool {
        true
    }

    fn open(
        &self,
        _: NamespaceScope,
        _: CredentialId,
        _: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        Err(AuthError::SealIntegrity)
    }
}

#[test]
fn ct_auz_61_oracle_vectors() {
    // the published AWS example (service iam), through the generic derivation
    let aws: Vec<&str> = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix("aws "))
        .unwrap()
        .split(' ')
        .collect();
    let k = sigv4_signing_key_for(aws[0].as_bytes(), aws[1].as_bytes(), aws[2], aws[3]);
    assert_eq!(&k[..], &hex(aws[4])[..], "published AWS SigV4 example");
    // raw 30-byte secrets, service s3
    let keys = key_vectors();
    assert!(keys.len() >= 5);
    for (secret, text, date, region, want) in &keys {
        assert_eq!(&secret_text(secret)[..], text.as_bytes());
        assert_eq!(
            &sigv4_signing_key(secret, *date, region)[..],
            &want[..],
            "{region}"
        );
    }
    // scope-date start against Python datetime
    let mut dates = 0;
    for l in VECTORS.lines().filter_map(|l| l.strip_prefix("date ")) {
        let (d, ms) = l.split_once(' ').unwrap();
        assert_eq!(
            date_start_ms(d.as_bytes().try_into().unwrap()),
            Ok(ms.parse::<u64>().unwrap()),
            "{d}"
        );
        dates += 1;
    }
    assert!(dates >= 8);
}

#[test]
fn ct_auz_61_preserve_derives_the_oracle_key_with_its_binding() {
    let (secret, _, date, region, want) = key_vectors().remove(1);
    let ns = scope(1, 1);
    let mut store = Store::default();
    store.records.insert((ns, AKID.into()), record(ns, AKID));
    let op = opener(secret);
    let start = date_start_ms(date).unwrap();
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(start + 3_600_000)));
    let k = auth
        .derive(ns, AKID.as_bytes(), date, &region, &caller(ServiceRole::Lb))
        .unwrap();
    assert_eq!(&k.k_signing[..], &want[..]);
    assert_eq!(k.namespace_id, ns.namespace);
    assert_eq!(k.credential.id, id(CredentialId::from_bytes, 1));
    assert_eq!(
        k.credential.generation,
        CredentialGeneration::new(4).unwrap()
    );
    assert_eq!(k.principal, id(PrincipalId::from_bytes, 2));
    assert_eq!(k.not_after_ms, start + DAY_MS + SCOPE_GRACE_MS);
    assert_eq!(SCOPE_GRACE_MS, (7 * 24 * 60 + 15) * 60_000);
    assert_eq!(
        *op.opened.lock().unwrap(),
        vec![ns],
        "opened under the endpoint's namespace"
    );
    // the credential expiry bounds the grant when it comes first
    let mut rec = record(ns, AKID);
    rec.expires_at_ms = Some(start + 2 * 3_600_000);
    store.records.insert((ns, AKID.into()), rec);
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(start + 3_600_000)));
    let k = auth
        .derive(ns, AKID.as_bytes(), date, &region, &caller(ServiceRole::Lb))
        .unwrap();
    assert_eq!(k.not_after_ms, start + 2 * 3_600_000);
}

#[test]
fn ct_auz_61_cross_namespace_is_unknown_like_nowhere() {
    let (secret, _, date, region, _) = key_vectors().remove(0);
    let (a, b, other_tenant) = (scope(1, 1), scope(1, 2), scope(2, 1));
    let mut store = Store::default();
    store.records.insert((a, AKID.into()), record(a, AKID));
    let op = opener(secret);
    let now = At(Some(date_start_ms(date).unwrap() + 1));
    let auth = RecordCredentialAuthority::new(&store, &op, now);
    let lb = caller(ServiceRole::Lb);
    // PRESERVE: the key's own namespace
    assert!(auth.derive(a, AKID.as_bytes(), date, &region, &lb).is_ok());
    op.opened.lock().unwrap().clear();
    // DENY: the same key under another namespace or tenant answers exactly like a key that exists nowhere
    let elsewhere_ns = auth
        .derive(b, AKID.as_bytes(), date, &region, &lb)
        .unwrap_err();
    let elsewhere_tenant = auth
        .derive(other_tenant, AKID.as_bytes(), date, &region, &lb)
        .unwrap_err();
    let nowhere = auth
        .derive(a, b"NXZZZZZZZZZZZZZZZZZZ", date, &region, &lb)
        .unwrap_err();
    assert_eq!(elsewhere_ns, AuthError::CredentialUnknown);
    assert_eq!(elsewhere_tenant, nowhere);
    assert_eq!(elsewhere_ns, nowhere);
    // a lookup that ignores its scope (a broken store) is still refused by the record's own binding
    struct Leaky(S3CredentialRecord);
    impl RecordLookup for Leaky {
        fn lookup(&self, _: NamespaceScope, _: &str) -> Option<S3CredentialRecord> {
            Some(self.0.clone())
        }
    }
    let leaky = RecordCredentialAuthority::new(
        Leaky(record(a, AKID)),
        &op,
        At(Some(date_start_ms(date).unwrap())),
    );
    assert_eq!(
        leaky
            .derive(b, AKID.as_bytes(), date, &region, &lb)
            .unwrap_err(),
        AuthError::CredentialUnknown
    );
    assert!(
        op.opened.lock().unwrap().is_empty(),
        "no secret opened for a refused namespace"
    );
}

#[test]
fn ct_auz_61_only_lb_receives_a_signing_key() {
    let (secret, _, date, region, _) = key_vectors().remove(0);
    let ns = scope(1, 1);
    let mut store = Store::default();
    store.records.insert((ns, AKID.into()), record(ns, AKID));
    let op = opener(secret);
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(date_start_ms(date).unwrap())));
    for role in [
        ServiceRole::Storage,
        ServiceRole::PluginWorker,
        ServiceRole::Agent,
        ServiceRole::Kms,
    ] {
        let e = auth
            .derive(ns, AKID.as_bytes(), date, &region, &caller(role))
            .unwrap_err();
        assert_eq!(e, AuthError::ServiceNotAssigned, "{role:?}");
        // the refused caller learns nothing either way: an unknown key gives the same answer
        let e2 = auth
            .derive(ns, b"NXZZZZZZZZZZZZZZZZZZ", date, &region, &caller(role))
            .unwrap_err();
        assert_eq!(e, e2);
    }
    assert_eq!(
        store.lookups.load(Ordering::SeqCst),
        0,
        "refused before the lookup"
    );
    assert!(op.opened.lock().unwrap().is_empty());
    assert!(
        auth.derive(ns, AKID.as_bytes(), date, &region, &caller(ServiceRole::Lb))
            .is_ok()
    );
}

#[test]
fn ct_auz_61_inactive_credentials_are_revoked() {
    let (secret, _, date, region, _) = key_vectors().remove(0);
    let ns = scope(1, 1);
    let start = date_start_ms(date).unwrap();
    let lb = caller(ServiceRole::Lb);
    let variants: Vec<Mutation> = vec![
        (
            "disabled",
            Box::new(|r| r.state = CredentialState::Disabled),
        ),
        ("revoked", Box::new(|r| r.state = CredentialState::Revoked)),
        (
            "expired state",
            Box::new(|r| r.state = CredentialState::Expired),
        ),
        (
            "expires_at reached",
            Box::new(move |r| r.expires_at_ms = Some(start + 10)),
        ),
        (
            "temporary (reserved, FF-001)",
            Box::new(|r| {
                r.kind = CredentialKind::Temporary {
                    parent_session: id(CredentialId::from_bytes, 5),
                }
            }),
        ),
    ];
    for (name, mutate) in variants {
        let mut store = Store::default();
        let mut rec = record(ns, AKID);
        mutate(&mut rec);
        store.records.insert((ns, AKID.into()), rec);
        let op = opener(secret);
        let auth = RecordCredentialAuthority::new(&store, &op, At(Some(start + 10)));
        assert_eq!(
            auth.derive(ns, AKID.as_bytes(), date, &region, &lb)
                .unwrap_err(),
            AuthError::CredentialRevoked,
            "{name}"
        );
        assert!(
            op.opened.lock().unwrap().is_empty(),
            "{name}: no secret opened"
        );
    }
    // PRESERVE: expiry one millisecond after now still derives
    let mut store = Store::default();
    let mut rec = record(ns, AKID);
    rec.expires_at_ms = Some(start + 11);
    store.records.insert((ns, AKID.into()), rec);
    let op = opener(secret);
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(start + 10)));
    assert_eq!(
        auth.derive(ns, AKID.as_bytes(), date, &region, &lb)
            .unwrap()
            .not_after_ms,
        start + 11
    );
}

/// CT-AUZ-61 (SEAM-14 0.21 §6): a revoked, disabled or expired key renders byte-identically to an unknown one on S3.
/// `<Message>` is the code's registry template (SEAM-20 §3.20), so the two codes the derive path raises must share
/// the template and every other rendered registry field. Their names and `message_id`s stay distinct, so audit and
/// telemetry still tell them apart.
#[test]
fn ct_auz_61_a_revoked_key_renders_as_an_unknown_one() {
    let unknown_name = AuthError::CredentialUnknown
        .code()
        .expect("CredentialUnknown has an AUZ code");
    let revoked_name = AuthError::CredentialRevoked
        .code()
        .expect("CredentialRevoked has an AUZ code");
    let unknown = nv_stx_errors::registry::lookup_name(unknown_name)
        .expect("AUZ_CREDENTIAL_UNKNOWN is registered");
    let revoked = nv_stx_errors::registry::lookup_name(revoked_name)
        .expect("AUZ_CREDENTIAL_REVOKED is registered");

    // PRESERVE: two codes, so the DENY half below never compares a code with itself, and internal diagnosis keeps
    // the distinction (the code name and the stable message_id are never rendered on S3)
    assert_ne!(unknown.name(), revoked.name(), "two distinct codes");
    assert_ne!(
        unknown.message_id(),
        revoked.message_id(),
        "the message_ids stay distinct"
    );

    // DENY: the shared template names no credential state, so equalising onto a revealing text is refused too
    let lowered = revoked.message().to_ascii_lowercase();
    for word in ["active", "revok", "disabl", "expir", "inactive"] {
        assert!(
            !lowered.contains(word),
            "the template {:?} names a credential state ({word})",
            revoked.message()
        );
    }
    // DENY: one rendering, field by field
    assert_eq!(
        revoked.message(),
        unknown.message(),
        "one message template (S3 <Message>)"
    );
    assert_eq!(revoked.kind(), unknown.kind(), "one kind");
    assert_eq!(revoked.retry(), unknown.retry(), "one retry class");
    assert_eq!(revoked.effect(), unknown.effect(), "one effect");
    // the S3 status follows the kind (SEAM-20 §3.20), compared above; `http_override` is the §3.21 management one
    assert_eq!(
        revoked.http_override(),
        unknown.http_override(),
        "one management HTTP status override"
    );
    // DENY: one per-code S3 override (SEAM-14 §6 0.21: on both codes or on neither; SEAM-20 0.24 §3.20 renders it), so
    // the S3 `<Code>` and status cannot tell the two apart either
    assert_eq!(
        revoked.s3_override(),
        unknown.s3_override(),
        "one S3 override (both or neither)"
    );
    assert_eq!(
        unknown.s3_override(),
        Some(("InvalidAccessKeyId", 403)),
        "the §6 rendering this table promises"
    );
    // PRESERVE: the shared template is the unknown key's existing answer, which the cross-namespace refusal already
    // gives (ct_auz_61_cross_namespace_is_unknown_like_nowhere), so that answer does not change
    assert_eq!(
        unknown.message(),
        "The access key is not valid for this endpoint."
    );
}

#[test]
fn ct_auz_61_time_seal_ring_and_scope_window() {
    let (secret, _, date, region, _) = key_vectors().remove(0);
    let ns = scope(1, 1);
    let mut store = Store::default();
    store.records.insert((ns, AKID.into()), record(ns, AKID));
    let lb = caller(ServiceRole::Lb);
    let start = date_start_ms(date).unwrap();
    let op = opener(secret);
    // no trusted time: refuse, never fall back to a local clock
    let auth = RecordCredentialAuthority::new(&store, &op, At(None));
    assert_eq!(
        auth.derive(ns, AKID.as_bytes(), date, &region, &lb)
            .unwrap_err(),
        AuthError::TimeUntrusted
    );
    // ... with the same answer for an unknown key, and before any lookup (no existence oracle during an outage)
    let lookups = store.lookups.load(Ordering::SeqCst);
    assert_eq!(
        auth.derive(ns, b"NXZZZZZZZZZZZZZZZZZZ", date, &region, &lb)
            .unwrap_err(),
        AuthError::TimeUntrusted
    );
    assert_eq!(
        store.lookups.load(Ordering::SeqCst),
        lookups,
        "time checked before the lookup"
    );
    // the seal ring is held but lacks the member the record names (step 7's missing-member branch, the generation-skew
    // residual): 503. `held: true` keeps this case at step 7, never at step 3a
    let broken = Opener {
        secret: None,
        opened: Mutex::new(Vec::new()),
        held: true,
    };
    let auth = RecordCredentialAuthority::new(&store, &broken, At(Some(start)));
    assert_eq!(
        auth.derive(ns, AKID.as_bytes(), date, &region, &lb)
            .unwrap_err(),
        AuthError::DependencyUnavailable
    );
    assert_eq!(
        broken.opened.lock().unwrap().len(),
        1,
        "step 7 was reached, not step 3a"
    );
    // (0.28) the ring is held and the AEAD fails (the AEAD branch): `SealIntegrity`, passed through unchanged for the
    // host's alarm, with exactly the unknown key's code
    let auth = RecordCredentialAuthority::new(&store, Corrupt, At(Some(start)));
    let corrupt = auth
        .derive(ns, AKID.as_bytes(), date, &region, &lb)
        .unwrap_err();
    assert_eq!(corrupt, AuthError::SealIntegrity);
    let unknown = auth
        .derive(ns, b"NXZZZZZZZZZZZZZZZZZZ", date, &region, &lb)
        .unwrap_err();
    assert_eq!(unknown, AuthError::CredentialUnknown);
    assert_eq!(
        corrupt.code(),
        unknown.code(),
        "one code: AUZ_CREDENTIAL_UNKNOWN"
    );
    assert_eq!(corrupt.to_string(), unknown.to_string());
    // scope window: the last valid millisecond derives, its end does not
    let end = start + DAY_MS + SCOPE_GRACE_MS;
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(end - 1)));
    assert!(auth.derive(ns, AKID.as_bytes(), date, &region, &lb).is_ok());
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(end)));
    assert_eq!(
        auth.derive(ns, AKID.as_bytes(), date, &region, &lb)
            .unwrap_err(),
        AuthError::InvalidInput
    );
}

/// (0.28, §3.8 step 3a; OD-AUZ-29 (r2); INV-AUZ-41) While no `s3-credential-seal` ring is held for the endpoint's scope,
/// every key gets the same outage answer before it is validated or looked up, so a ring outage is no existence oracle.
#[test]
fn ct_auz_61_no_ring_answers_every_key_alike_before_lookup() {
    let (secret, _, date, region, want) = key_vectors().remove(1);
    let (ns, other_ns) = (scope(1, 1), scope(1, 2));
    let revoked_akid = "NXRRRRRRRRRRRRRRRRRR";
    let foreign_akid = "NXFFFFFFFFFFFFFFFFFF";
    let mut store = Store::default();
    store.records.insert((ns, AKID.into()), record(ns, AKID));
    let mut revoked = record(ns, revoked_akid);
    revoked.state = CredentialState::Revoked;
    store.records.insert((ns, revoked_akid.into()), revoked);
    store.records.insert(
        (other_ns, foreign_akid.into()),
        record(other_ns, foreign_akid),
    );
    let lb = caller(ServiceRole::Lb);
    let start = date_start_ms(date).unwrap();
    let keys: [&[u8]; 6] = [
        AKID.as_bytes(),         // an Active key of this namespace
        revoked_akid.as_bytes(), // a revoked key of this namespace
        b"NXZZZZZZZZZZZZZZZZZZ", // a key that exists nowhere
        foreign_akid.as_bytes(), // a key of another namespace
        b"",                     // malformed: empty
        b"NX ABC",               // malformed: not printable
    ];

    // DENY: no ring held, one answer for every key, and nothing is looked up or opened
    let no_ring = Opener {
        secret: Some(secret),
        opened: Mutex::new(Vec::new()),
        held: false,
    };
    let auth = RecordCredentialAuthority::new(&store, &no_ring, At(Some(start + 3_600_000)));
    for k in keys {
        assert_eq!(
            auth.derive(ns, k, date, &region, &lb).unwrap_err(),
            AuthError::DependencyUnavailable,
            "{:?}",
            String::from_utf8_lossy(k)
        );
    }
    assert_eq!(
        store.lookups.load(Ordering::SeqCst),
        0,
        "step 3a precedes the lookup"
    );
    assert!(no_ring.opened.lock().unwrap().is_empty(), "nothing opened");

    // step 3 precedes step 3a: no ring and no trusted time answers TimeUntrusted, for every key
    let auth = RecordCredentialAuthority::new(&store, &no_ring, At(None));
    for k in keys {
        assert_eq!(
            auth.derive(ns, k, date, &region, &lb).unwrap_err(),
            AuthError::TimeUntrusted
        );
    }
    assert_eq!(store.lookups.load(Ordering::SeqCst), 0);

    // PRESERVE: the same fixture with the ring held keeps each key's own answer
    let op = opener(secret);
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(start + 3_600_000)));
    let k = auth
        .derive(ns, AKID.as_bytes(), date, &region, &lb)
        .unwrap();
    assert_eq!(&k.k_signing[..], &want[..], "the oracle kSigning");
    assert_eq!(
        auth.derive(ns, revoked_akid.as_bytes(), date, &region, &lb)
            .unwrap_err(),
        AuthError::CredentialRevoked
    );
    for unknown in [
        &b"NXZZZZZZZZZZZZZZZZZZ"[..],
        foreign_akid.as_bytes(),
        b"",
        b"NX ABC",
    ] {
        assert_eq!(
            auth.derive(ns, unknown, date, &region, &lb).unwrap_err(),
            AuthError::CredentialUnknown,
            "{:?}",
            String::from_utf8_lossy(unknown)
        );
    }
}

#[test]
fn ct_auz_61_input_bounds() {
    let (secret, _, date, region, _) = key_vectors().remove(0);
    let ns = scope(1, 1);
    let mut store = Store::default();
    store.records.insert((ns, AKID.into()), record(ns, AKID));
    let op = opener(secret);
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(date_start_ms(date).unwrap())));
    let lb = caller(ServiceRole::Lb);
    for bad in [
        *b"20230229",
        *b"20231301",
        *b"20230100",
        *b"2023-1-1",
        *b"19691231",
        *b"2023013 ",
    ] {
        assert_eq!(
            auth.derive(ns, AKID.as_bytes(), bad, &region, &lb)
                .unwrap_err(),
            AuthError::InvalidInput
        );
    }
    let long = "a".repeat(33);
    // PRESERVE: any printable ASCII region within SEAM-07's 32-byte bound
    for ok in ["US-EAST-1", "us_east_1", "eu.west~2"] {
        assert!(
            auth.derive(ns, AKID.as_bytes(), date, ok, &lb).is_ok(),
            "{ok:?}"
        );
    }
    // DENY: empty, too long, a scope separator, a space, a control byte, non-ASCII
    for bad in [
        "",
        "us east",
        "us/east",
        "us\teast",
        "r\u{e9}gion",
        long.as_str(),
    ] {
        assert_eq!(
            auth.derive(ns, AKID.as_bytes(), date, bad, &lb)
                .unwrap_err(),
            AuthError::InvalidInput,
            "{bad:?}"
        );
    }
    assert!(
        auth.derive(ns, AKID.as_bytes(), date, &"a".repeat(32), &lb)
            .is_ok()
    );
    // a malformed access key ID cannot name a record: the unknown-key answer, no separate oracle
    let too_long = vec![b'N'; 129];
    for bad in [&b""[..], &too_long, b"NX ABC", "NXÄ".as_bytes(), b"NX\x00"] {
        assert_eq!(
            auth.derive(ns, bad, date, &region, &lb).unwrap_err(),
            AuthError::CredentialUnknown
        );
    }
}

#[test]
fn ct_auz_61_secrets_never_in_debug_and_record_shapes() {
    let (secret, _, date, region, want) = key_vectors().remove(0);
    let ns = scope(1, 1);
    let mut store = Store::default();
    store.records.insert((ns, AKID.into()), record(ns, AKID));
    let op = opener(secret);
    let auth = RecordCredentialAuthority::new(&store, &op, At(Some(date_start_ms(date).unwrap())));
    let k = auth
        .derive(ns, AKID.as_bytes(), date, &region, &caller(ServiceRole::Lb))
        .unwrap();
    let dbg = format!("{k:?}");
    let key_hex: String = want.iter().map(|b| format!("{b:02x}")).collect();
    assert!(
        dbg.contains("<redacted>")
            && !dbg.contains(&key_hex)
            && !dbg.contains(&format!("{:?}", &want[..4]))
    );
    let sealed = format!("{:?}", record(ns, AKID).sealed_secret);
    assert!(sealed.contains("key_id: 7") && !sealed.contains("ct") && !sealed.contains("2, 2"));
    // access key ID shape: NX + 18 RFC 4648 base32
    assert!(is_record_access_key_id(AKID) && is_record_access_key_id("NX234567ABCDEFGHIJKL"));
    for bad in [
        "NXABCDEFGHIJKLMNOPQ",
        "NXABCDEFGHIJKLMNOPQRS",
        "AKABCDEFGHIJKLMNOPQR",
        "NXabcdefghijklmnopqr",
        "NX01ABCDEFGHIJKLMNOP",
    ] {
        assert!(!is_record_access_key_id(bad), "{bad}");
    }
    // restriction bound
    let b = id(BucketId::from_bytes, 3);
    assert!(CredentialRestriction::new(vec![b; RESTRICTION_MAX], vec![]).is_ok());
    assert_eq!(
        CredentialRestriction::new(vec![b; RESTRICTION_MAX + 1], vec![]),
        Err(AuthError::InvalidInput)
    );
}

/// The published AWS S3 chunked-upload seed signature: the key chain with service `s3` and the per-request HMAC
/// (what CP-021 pays per request with a cached key) agree with AWS.
#[test]
fn ct_auz_61_s3_seed_signature_anchor() {
    let f: Vec<&str> = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix("seed "))
        .unwrap()
        .split(' ')
        .collect();
    let k = sigv4_signing_key_for(f[0].as_bytes(), f[1].as_bytes(), f[2], "s3");
    let sts = hex(f[3]);
    let sig = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &k[..]), &sts);
    assert_eq!(sig.as_ref(), &hex(f[4])[..]);
    assert!(f[4].starts_with("4f232c43") && f[4].ends_with("a0a9"));
}

/// OD-AUZ-02 (a) sealing, dev-only test credentials: a secret sealed for one record opens for that record only.
#[test]
fn ct_auz_61_sealed_secret_binds_its_record() {
    let rng = SystemRandom::new();
    let key = Zeroizing::new([7u8; 32]);
    let other_key = Zeroizing::new([8u8; 32]);
    let (a, b, other_tenant) = (scope(1, 1), scope(1, 2), scope(2, 1));
    let cred = id(CredentialId::from_bytes, 1);
    let other_cred = id(CredentialId::from_bytes, 6);
    let (secret, _, date, region, want) = key_vectors().remove(2);
    let sealed = seal_secret(&key, 3, a, cred, &secret, &rng).unwrap();
    assert_ne!(sealed.ct, secret, "ciphertext is not the secret");
    let opener = RingSecretOpener::new([(3, key.clone()), (4, other_key.clone())]).unwrap();
    // PRESERVE: the record it was sealed for, end to end through derive
    assert_eq!(*opener.open(a, cred, &sealed).unwrap(), secret);
    let mut store = Store::default();
    let mut rec = record(a, AKID);
    rec.sealed_secret = sealed.clone();
    store.records.insert((a, AKID.into()), rec);
    let auth =
        RecordCredentialAuthority::new(&store, opener, At(Some(date_start_ms(date).unwrap())));
    let k = auth
        .derive(a, AKID.as_bytes(), date, &region, &caller(ServiceRole::Lb))
        .unwrap();
    assert_eq!(&k.k_signing[..], &want[..]);
    // DENY: another namespace, tenant or credential, an unknown key ID, the wrong ring member, a flipped tag.
    // (0.28, nv-stx's option (i), T7) A held member whose AEAD fails is `SealIntegrity` (the unknown-key answer plus the
    // host's alarm); only a key ID the ring lacks stays `DependencyUnavailable` (the generation-skew residual).
    let opener = RingSecretOpener::new([(3, key.clone()), (4, other_key)]).unwrap();
    for (s, c) in [(b, cred), (other_tenant, cred), (a, other_cred)] {
        assert_eq!(
            opener.open(s, c, &sealed).unwrap_err(),
            AuthError::SealIntegrity
        );
    }
    let mut wrong_id = sealed.clone();
    wrong_id.key_id = 9;
    assert_eq!(
        opener.open(a, cred, &wrong_id).unwrap_err(),
        AuthError::DependencyUnavailable,
        "a key ID the held ring lacks"
    );
    let mut wrong_member = sealed.clone();
    wrong_member.key_id = 4;
    let mut flipped = sealed.clone();
    flipped.tag[0] ^= 1;
    for s in [wrong_member, flipped] {
        assert_eq!(
            opener.open(a, cred, &s).unwrap_err(),
            AuthError::SealIntegrity
        );
    }
    // two seals of one secret use fresh nonces
    let again = seal_secret(&key, 3, a, cred, &secret, &rng).unwrap();
    assert_ne!(again.nonce, sealed.nonce);
    // the AAD layout: label, tenant, namespace, credential, key ID
    let aad = seal_aad(a, cred, 3);
    assert_eq!(aad.len(), SEAL_AAD_LEN);
    assert_eq!(&aad[..20], b"nvstx-s3cred-seal-v1");
    assert_eq!(&aad[20..36], a.tenant.as_bytes());
    assert_eq!(&aad[36..52], a.namespace.as_bytes());
    assert_eq!(&aad[52..68], cred.as_bytes());
    assert_eq!(&aad[68..], &3u32.to_be_bytes());
}
