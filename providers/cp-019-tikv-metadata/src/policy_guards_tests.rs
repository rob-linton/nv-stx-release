//! (S3.5 key-on item 7) `check_policy_guards`, the commit's `Guard::PolicyGuards` re-check, over an in-memory snapshot
//! of real encoded records. For each accepted kind (NsPolicy, BucketPolicy, PrincipalMirror): ALLOW at the bound
//! generation, DENY when it moved or its record is absent. Also: a key of another namespace reads nothing and refuses
//! as a moved guard (`AUZ_POLICY_CHANGED`), a set holding a Folder, Credential or TenantMirror key is
//! `ERR_FEATURE_DISABLED` before any read, and a digest that is not the pairs' is `ERR_INTERNAL`. The digest oracle is SEAM-14 §3.12's text (SHA-256 over the set's DM-CBE bytes,
//! first 16 bytes), computed here with aws-lc-rs directly, not with the function the check calls.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::num::NonZeroU64;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_metadata::authority::{
    FAMILY_POLICY_STRIPE, MdError, NamespaceKey, PolicyStripeKey, PrincipalMirrorKey, ScopePurpose,
    StripeScope,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::scope_gate::{FamilyOp, family_admitted};
use nv_stx_types::id::{BucketId, CredentialId, NamespaceId, PrincipalId, TenantId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::{Cbe as _, FolderPrefix, NamespaceScope, PolicyGuardKey, PolicyGuardSet};

use super::{Deferred, check_policy_guards};
use crate::lb_adapter::PolicySnapshot;
use crate::record_value::encode_owned;

/// The futures here never wait (the store is in memory), so one poll completes them.
fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

const NS_A: u8 = 0x22;
const NS_B: u8 = 0x23;
const PHOTOS: u8 = 0x30;
const OTHER: u8 = 0x31;
const OWNER: u8 = 0x0F;
const STRANGER: u8 = 0x0E;

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

fn principal(p: u8) -> PrincipalId {
    PrincipalId::from_bytes([p; 16]).unwrap()
}

fn g(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

/// An in-memory snapshot of encoded values; counts its reads (a refusal before any read makes none).
struct Mem {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    reads: Arc<AtomicUsize>,
}

impl PolicySnapshot for Mem {
    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.map.get(&key).cloned())
    }

    async fn scan(
        &mut self,
        _: Vec<u8>,
        _: Vec<u8>,
        _: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        panic!("the guard check never reads a range")
    }
}

impl Mem {
    fn stripes(&mut self, at: NamespaceScope, scope: StripeScope, generation: u64) {
        for stripe in 0..16 {
            let k = PolicyStripeKey { scope, stripe }.encode_in(&at).unwrap();
            let v = encode_owned(
                &at,
                &k,
                &PolicyStripe {
                    policy_generation: generation,
                },
            )
            .unwrap();
            self.map.insert(k, v);
        }
    }

    fn mirror(&mut self, at: NamespaceScope, p: u8, generation: u64) {
        let k = PrincipalMirrorKey {
            principal: principal(p),
        }
        .encode_in(&at)
        .unwrap();
        let row = PrincipalMirror::new(
            &principal(p),
            generation,
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(at.tenant),
            true,
        );
        let v = encode_owned(&at, &k, &row).unwrap();
        self.map.insert(k, v);
    }
}

/// Namespace A: its stripes at 4, `photos` at 7, the owner's mirror at 9. Namespace B: its stripes at 6, `other` at 3,
/// a stranger's mirror at 2.
fn seeded() -> Mem {
    let mut m = Mem {
        map: BTreeMap::new(),
        reads: Arc::new(AtomicUsize::new(0)),
    };
    m.stripes(ns(NS_A), StripeScope::Namespace, 4);
    m.stripes(ns(NS_A), StripeScope::Bucket(bucket(PHOTOS)), 7);
    m.mirror(ns(NS_A), OWNER, 9);
    m.stripes(ns(NS_B), StripeScope::Namespace, 6);
    m.stripes(ns(NS_B), StripeScope::Bucket(bucket(OTHER)), 3);
    m.mirror(ns(NS_B), STRANGER, 2);
    m
}

/// The guard digest of SEAM-14 §3.12, from its text: SHA-256 over the set's DM-CBE bytes, the first 16 bytes.
fn oracle_digest(set: &PolicyGuardSet) -> [u8; 16] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &set.to_cbe_vec());
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_ref()[..16]);
    out
}

fn set(pairs: Vec<(PolicyGuardKey, u64)>) -> PolicyGuardSet {
    PolicyGuardSet::new(pairs.into_iter().map(|(k, n)| (k, g(n))).collect()).unwrap()
}

/// The check of `pairs` under `at` with the oracle digest; the code of a refusal.
fn check(m: &mut Mem, at: u8, pairs: Vec<(PolicyGuardKey, u64)>) -> Result<(), ErrorCode> {
    let s = set(pairs);
    let d = oracle_digest(&s);
    run(check_policy_guards(m, &ns(at), &s, d)).map_err(|e| e.code())
}

fn ns0(n: u64) -> (PolicyGuardKey, u64) {
    (PolicyGuardKey::NsPolicy { stripe: 0 }, n)
}

fn photos(n: u64) -> (PolicyGuardKey, u64) {
    (
        PolicyGuardKey::BucketPolicy {
            bucket: bucket(PHOTOS),
        },
        n,
    )
}

fn owner(n: u64) -> (PolicyGuardKey, u64) {
    (
        PolicyGuardKey::PrincipalMirror {
            principal: principal(OWNER),
        },
        n,
    )
}

/// ALLOW: the derived writer's owner-read set (NsPolicy stripe 0, the source bucket, the owner's mirror) at the stored
/// generations commits; so does each kind alone, and another NsPolicy stripe at the namespace's generation.
#[test]
fn the_owner_read_guards_at_their_generations_admit_the_commit() {
    let mut m = seeded();
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), photos(7), owner(9)]),
        Ok(())
    );
    assert_eq!(check(&mut m, NS_A, vec![ns0(4)]), Ok(()));
    assert_eq!(check(&mut m, NS_A, vec![photos(7)]), Ok(()));
    assert_eq!(check(&mut m, NS_A, vec![owner(9)]), Ok(()));
    assert_eq!(
        check(
            &mut m,
            NS_A,
            vec![(PolicyGuardKey::NsPolicy { stripe: 5 }, 4)]
        ),
        Ok(())
    );
}

/// DENY per kind: a generation that moved since the decision refuses with the lb re-check's code.
#[test]
fn a_moved_generation_of_each_kind_refuses_policy_changed() {
    let mut m = seeded();
    let moved = Err(auz::AUZ_POLICY_CHANGED);
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(3), photos(7), owner(9)]),
        moved,
        "ns"
    );
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), photos(6), owner(9)]),
        moved,
        "bucket"
    );
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), photos(7), owner(8)]),
        moved,
        "mirror"
    );
    // a revoke between the decision and the commit: the store moves, the bound set does not
    m.stripes(ns(NS_A), StripeScope::Bucket(bucket(PHOTOS)), 8);
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), photos(7), owner(9)]),
        moved,
        "bumped bucket"
    );
    let mut m = seeded();
    m.mirror(ns(NS_A), OWNER, 10);
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), photos(7), owner(9)]),
        moved,
        "bumped mirror"
    );
    let mut m = seeded();
    m.stripes(ns(NS_A), StripeScope::Namespace, 5);
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), photos(7), owner(9)]),
        moved,
        "bumped ns"
    );
}

/// DENY per kind: an absent record refuses. A caller-named bucket or principal with no record in the namespace is a
/// moved guard (`AUZ_POLICY_CHANGED`, as the lb answers it, OD-MD-32; #2342 M1); an absent NsPolicy stripe is
/// malformed state, as the lb answers it.
#[test]
fn an_absent_record_of_each_kind_refuses() {
    let mut m = seeded();
    let unknown_bucket = (
        PolicyGuardKey::BucketPolicy {
            bucket: bucket(0x77),
        },
        1,
    );
    let unknown_principal = (
        PolicyGuardKey::PrincipalMirror {
            principal: principal(0x55),
        },
        1,
    );
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), unknown_bucket]),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), unknown_principal]),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    let stripe3 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 3,
    }
    .encode_in(&ns(NS_A))
    .unwrap();
    m.map.remove(&stripe3);
    assert_eq!(
        check(
            &mut m,
            NS_A,
            vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]
        ),
        Err(md::MD_VALUE_MALFORMED)
    );
    let mut m = seeded();
    let ns0_key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(&ns(NS_A))
    .unwrap();
    m.map.remove(&ns0_key);
    assert_eq!(
        check(&mut m, NS_A, vec![photos(7)]),
        Err(md::MD_VALUE_MALFORMED),
        "no NsPolicy stripe 0"
    );
}

/// INV-MD-02: keys are built under the commit's own namespace, so a set naming another namespace's bucket or mirror
/// (B's records under A, A's under B) reaches nothing outside the scope, reads no record and refuses as a moved guard
/// (`AUZ_POLICY_CHANGED`, #2342 M1); the same set under its own namespace commits.
#[test]
fn a_key_of_another_namespace_reads_nothing_and_refuses() {
    let mut m = seeded();
    let other = |n| {
        (
            PolicyGuardKey::BucketPolicy {
                bucket: bucket(OTHER),
            },
            n,
        )
    };
    let stranger = |n| {
        (
            PolicyGuardKey::PrincipalMirror {
                principal: principal(STRANGER),
            },
            n,
        )
    };
    assert_eq!(
        check(&mut m, NS_B, vec![ns0(6), other(3), stranger(2)]),
        Ok(())
    );
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), other(3)]),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    assert_eq!(
        check(&mut m, NS_A, vec![ns0(4), stranger(2)]),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    assert_eq!(
        check(&mut m, NS_B, vec![ns0(6), photos(7)]),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    assert_eq!(
        check(&mut m, NS_B, vec![ns0(6), owner(9)]),
        Err(auz::AUZ_POLICY_CHANGED)
    );
}

/// Fail closed: a set holding any Folder, Credential or TenantMirror key is refused whole, before any read, even
/// beside pairs that would pass.
#[test]
fn a_set_with_a_folder_credential_or_tenant_key_is_refused_before_any_read() {
    let folder = (
        PolicyGuardKey::Folder {
            bucket: bucket(PHOTOS),
            prefix: FolderPrefix::new(b"a/").unwrap(),
        },
        1,
    );
    let credential = (
        PolicyGuardKey::Credential {
            credential: CredentialId::from_bytes([0x43; 16]).unwrap(),
        },
        1,
    );
    for (what, extra) in [
        ("folder", folder),
        ("credential", credential),
        ("tenant", (PolicyGuardKey::TenantMirror, 2)),
    ] {
        let mut m = seeded();
        assert_eq!(
            check(&mut m, NS_A, vec![ns0(4), photos(7), owner(9), extra]),
            Err(err::ERR_FEATURE_DISABLED),
            "{what}"
        );
        assert_eq!(m.reads.load(Ordering::SeqCst), 0, "{what}: no read");
    }
}

/// `expected_digest` is recomputed over the pairs as read: the oracle's digest of the set passes (above); the digest
/// of another set, and a zero digest, refuse. An empty set refuses.
#[test]
fn a_digest_that_is_not_the_pairs_as_read_refuses() {
    let mut m = seeded();
    let s = set(vec![ns0(4), photos(7), owner(9)]);
    let other = oracle_digest(&set(vec![ns0(4), photos(7)]));
    assert_eq!(
        run(check_policy_guards(&mut m, &ns(NS_A), &s, other)).map_err(|e| e.code()),
        Err(err::ERR_INTERNAL)
    );
    assert_eq!(
        run(check_policy_guards(&mut m, &ns(NS_A), &s, [0u8; 16])).map_err(|e| e.code()),
        Err(err::ERR_INTERNAL)
    );
    assert_eq!(
        run(check_policy_guards(
            &mut m,
            &ns(NS_A),
            &s,
            oracle_digest(&s)
        ))
        .map_err(|e| e.code()),
        Ok(())
    );
    let empty = PolicyGuardSet::new(Vec::new()).unwrap();
    assert_eq!(
        run(check_policy_guards(
            &mut m,
            &ns(NS_A),
            &empty,
            oracle_digest(&empty)
        ))
        .map_err(|e| e.code()),
        Err(err::ERR_INTERNAL)
    );
}

/// Condition 1's oracle: the three accepted kinds' records are all PolicyStripe `0x05` keys of the asked namespace (the
/// family CP-019's locked guard reads admit, and nothing else), and the publication's `ObjectIo` scope gate admits a
/// point get of that family.
#[test]
fn the_accepted_kinds_are_policy_stripe_point_gets_the_object_io_gate_admits() {
    let s = ns(NS_A);
    for key in [
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(&s)
        .unwrap(),
        PolicyStripeKey {
            scope: StripeScope::Bucket(bucket(PHOTOS)),
            stripe: 0,
        }
        .encode_in(&s)
        .unwrap(),
        PrincipalMirrorKey {
            principal: principal(OWNER),
        }
        .encode_in(&s)
        .unwrap(),
    ] {
        let (kh, _) = validate_key(&key).unwrap();
        assert_eq!(kh.family, FAMILY_POLICY_STRIPE);
        assert_eq!(kh.domain, DomainClass::Namespace);
    }
    // (SEAM-03 §3.4) PolicyStripe is registered as family 0x05: an independent spelling of the constant
    assert_eq!(FAMILY_POLICY_STRIPE, 0x05);
    assert!(family_admitted(
        ScopePurpose::ObjectIo,
        DomainClass::Namespace,
        FAMILY_POLICY_STRIPE,
        FamilyOp::Get
    ));
}

/// (key-on M2) The transaction's held-key cache after its lock request: exactly the keys [`Deferred`] joined to it,
/// with the values the store held when that request ran (`None`: absent), as CP-019's `read_raw` answers a held key.
/// A read of any other key would be a request of its own after the outbox head: it panics.
struct Held(std::collections::HashMap<Vec<u8>, Option<Vec<u8>>>);

impl PolicySnapshot for Held {
    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        match self.0.get(&key) {
            Some(v) => Ok(v.clone()),
            None => panic!("a guard read outside the lock request: {key:?}"),
        }
    }

    async fn scan(
        &mut self,
        _: Vec<u8>,
        _: Vec<u8>,
        _: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        panic!("the guard check never reads a range")
    }
}

/// `pairs` declared on a fresh [`Deferred`] before the lock request, the request run on `store`, then `apply`'s check
/// of every declared set from the values it locked; the code of a refusal.
fn declared_then_checked(store: &Mem, pairs: Vec<(PolicyGuardKey, u64)>) -> Result<(), ErrorCode> {
    let mut d = Deferred::default();
    let s = set(pairs);
    let digest = oracle_digest(&s);
    assert!(d.declare(&ns(NS_A), s, digest).unwrap().is_none());
    let mut held = Held(
        d.keys()
            .iter()
            .map(|k| (k.clone(), store.map.get(k).cloned()))
            .collect(),
    );
    for (s, digest) in d.take_sets() {
        run(check_policy_guards(&mut held, &ns(NS_A), &s, digest)).map_err(|e| e.code())?;
    }
    Ok(())
}

/// (key-on M2) Declared before the lock request, the owner-read set is checked from the values that request locked,
/// with no read of its own: ALLOW at the stored generations, DENY (`AUZ_POLICY_CHANGED`) when the batch-locked value of
/// each kind moved since the decision (a revoke committed before the lock request).
#[test]
fn a_guard_declared_before_the_lock_request_is_checked_from_the_batch_locked_values() {
    let all = || vec![ns0(4), photos(7), owner(9)];
    assert_eq!(declared_then_checked(&seeded(), all()), Ok(()));
    let moved = Err(auz::AUZ_POLICY_CHANGED);
    let mut m = seeded();
    m.stripes(ns(NS_A), StripeScope::Bucket(bucket(PHOTOS)), 8);
    assert_eq!(declared_then_checked(&m, all()), moved, "bucket");
    let mut m = seeded();
    m.mirror(ns(NS_A), OWNER, 10);
    assert_eq!(declared_then_checked(&m, all()), moved, "mirror");
    let mut m = seeded();
    m.stripes(ns(NS_A), StripeScope::Namespace, 5);
    assert_eq!(declared_then_checked(&m, all()), moved, "ns");
    // a bucket of no record in the namespace: its key was locked (absent) and the check reads it from there
    let unknown = (
        PolicyGuardKey::BucketPolicy {
            bucket: bucket(0x77),
        },
        1,
    );
    assert_eq!(
        declared_then_checked(&seeded(), vec![ns0(4), unknown]),
        moved
    );
}

/// (key-on M2) A Folder set is refused whole when declared, before any key of it joins the lock request; a guard
/// declared after the lock request is handed back to be checked at once (today's path).
#[test]
fn declaring_refuses_an_unchecked_kind_before_any_key_and_defers_only_before_the_request() {
    let mut d = Deferred::default();
    let folder = set(vec![
        ns0(4),
        (
            PolicyGuardKey::Folder {
                bucket: bucket(PHOTOS),
                prefix: FolderPrefix::new(b"a/").unwrap(),
            },
            1,
        ),
    ]);
    let refused = d.declare(&ns(NS_A), folder, [0; 16]).unwrap_err();
    assert_eq!(refused.code(), err::ERR_FEATURE_DISABLED);
    assert!(d.keys().is_empty() && d.take_sets().is_empty());
    d.mark_taken();
    let s = set(vec![ns0(4), photos(7), owner(9)]);
    let digest = oracle_digest(&s);
    let now = d.declare(&ns(NS_A), s, digest).unwrap();
    assert!(
        d.keys().is_empty(),
        "declared after: no key joins a request"
    );
    let (s, digest) = now.expect("declared after the request: checked at once");
    let mut m = seeded();
    assert_eq!(
        run(check_policy_guards(&mut m, &ns(NS_A), &s, digest)).map_err(|e| e.code()),
        Ok(())
    );
    m.stripes(ns(NS_A), StripeScope::Bucket(bucket(PHOTOS)), 8);
    assert_eq!(
        run(check_policy_guards(&mut m, &ns(NS_A), &s, digest)).map_err(|e| e.code()),
        Err(auz::AUZ_POLICY_CHANGED)
    );
}
