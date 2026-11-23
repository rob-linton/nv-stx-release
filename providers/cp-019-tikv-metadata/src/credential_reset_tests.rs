//! S4.10 P2 (a): `issue` and `redeem` over the gated in-memory store (`Mem::gated`: the real `ScopeGate` before every
//! read, range read and write, insert-if-absent and compare-and-set checked at commit). TEST-ONLY (never integration
//! evidence, INV-MD-46).
//!
//! - ALLOW: a first credential (issue with a login -> redeem: `0x25` at generation 1, `0x05` naming it, `0x27`
//!   Consumed with the redeem's CommitId), which the cluster login's own account lookup then resolves; a reset of an
//!   existing credential (issue without a login -> redeem: the new verifier at the next generation, no row added).
//! - DENY (issue, nothing written): a login for a target that has a credential; no login for a target without one; a
//!   taken login; an absent or foreign-homed target; a lifetime of 0 or over 24 h; another purpose's scope.
//! - DENY (redeem, one `Refused`, nothing written): a second redeem; an unknown, a wrong and an expired token alike; a
//!   reset of principal A presented for principal B or under another tenant; a login taken after the issue.
//! - Race (nv-stx7's condition (a1)): two redeems of two first-credential resets naming one login, both having read the
//!   name free: exactly one commits, the other is `Conflict` with nothing of it committed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{Record, Versioned};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use std::time::{Duration, Instant};

const TA: [u8; 16] = [0x0E; 16];
const TB: [u8; 16] = [0x0F; 16];
const A: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0xB1; 16];
const ADMIN: [u8; 16] = [0x5A; 16];
const REALM: [u8; 16] = [0x71; 16];
const OLD: [u8; 16] = [0x24; 16];
const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA";

fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}
fn pid(p: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(p).unwrap()
}
fn cid(c: [u8; 16]) -> CredentialId {
    CredentialId::from_bytes(c).unwrap()
}
fn realm() -> RealmId {
    RealmId::from_bytes(REALM).unwrap()
}
fn hash(b: u8) -> TokenHash {
    TokenHash::from_bytes([b; 32])
}
fn scope(t: [u8; 16], p: [u8; 16], c: u8) -> MetadataScope {
    MetadataScope::for_test_credential_reset(
        Some(tid(t)),
        pid(p),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        CommitId::from_bytes([c; 16]).unwrap(),
    )
}
fn login(s: &str) -> LoginName {
    LoginName::new(s).unwrap()
}
fn login_key(s: &str) -> LoginNameKey {
    LoginNameKey {
        realm_id: REALM,
        login: s.as_bytes().to_vec(),
    }
}
fn cred_key(t: [u8; 16], p: [u8; 16], c: [u8; 16]) -> LocalCredentialKey {
    LocalCredentialKey {
        home: Some(tid(t)),
        principal: pid(p),
        credential: cid(c),
    }
}

/// Stores `v` at `key` as CP-019 writes it, owner-stamped `owner` (all-zero for a System row).
fn plant<R: Record>(mem: &Mem, key: Vec<u8>, v: &R, owner: [u8; 16]) {
    let mut body = Vec::new();
    v.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: owner,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key.clone(), encode_value(&kh, &header, &body).unwrap());
}

/// A store holding Active local users A and B homed in tenant A (and, with `old`, A's Active credential `OLD`).
fn store(old: bool) -> Mem {
    let mem = Mem::gated();
    for p in [A, B] {
        let row = PrincipalRecord {
            principal_id: p.to_vec(),
            kind: ROOT_KIND_LOCAL_USER,
            home_tenant_id: TA.to_vec(),
            state: PRINCIPAL_ACTIVE,
            state_generation: 1,
        };
        let key = PrincipalKey {
            home: Some(tid(TA)),
            principal: pid(p),
        };
        plant(&mem, key.key_bytes().unwrap(), &row, TA);
    }
    if old {
        plant(
            &mem,
            cred_key(TA, A, OLD).key_bytes().unwrap(),
            &credential(OLD, 4),
            TA,
        );
    }
    mem
}
fn credential(c: [u8; 16], generation: u64) -> LocalCredentialBody {
    LocalCredentialBody {
        credential_id: c.to_vec(),
        principal_id: A.to_vec(),
        realm_id: REALM.to_vec(),
        verifier: "$argon2id$v=19$m=65536,t=3,p=1$b2xkc2FsdA$b2xkaGFzaG9sZGhhc2g".into(),
        generation,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    }
}
fn ask<'a>(name: Option<&'a LoginName>, fresh: u8, h: u8, ttl_ms: u64) -> IssueRequest<'a> {
    IssueRequest {
        realm: realm(),
        issued_by: pid(ADMIN),
        fresh_credential: cid([fresh; 16]),
        login: name,
        token_hash: hash(h),
        now_ms: T0,
        ttl_ms,
    }
}
fn issued(mem: &Mem, s: &MetadataScope, req: &IssueRequest<'_>) -> CredentialId {
    match block_on(issue(mem, s, req)).unwrap() {
        Issue::Issued {
            credential,
            expires_at_ms,
        } => {
            assert_eq!(expires_at_ms, T0 + req.ttl_ms);
            credential
        }
        other => panic!("{other:?}"),
    }
}
fn present(mem: &Mem, s: &MetadataScope, c: CredentialId, h: u8, now_ms: u64) -> Redeem {
    let verifier = PhcString::from_stored(PHC.into());
    let req = RedeemRequest {
        credential: c,
        token_hash: hash(h),
        verifier: &verifier,
        now_ms,
    };
    block_on(redeem(mem, s, &req)).unwrap()
}
fn reset_row(mem: &Mem, s: &MetadataScope, c: CredentialId) -> Versioned<CredentialReset> {
    let key = CredentialResetKey {
        home: s.tenant_id().unwrap(),
        credential: c,
    };
    mem.get::<CredentialReset>(s, &key).unwrap()
}

#[test]
fn a_first_credential_is_issued_then_redeemed_into_0x25_generation_1_and_0x05() {
    let mem = store(false);
    let s = scope(TA, A, 0xC1);
    let name = login("acme.root");
    let c = issued(&mem, &s, &ask(Some(&name), 0x25, 0x77, HOUR));
    assert_eq!(c, cid([0x25; 16]));
    let row = reset_row(&mem, &s, c).record;
    assert_eq!(
        (
            row.state,
            row.secret_hash.as_slice(),
            row.issued_by.as_slice()
        ),
        (RESET_OUTSTANDING, [0x77u8; 32].as_slice(), ADMIN.as_slice())
    );
    assert_eq!(row.commit_id, vec![0xC1; 16]);
    let r = scope(TA, A, 0xC2);
    assert_eq!(
        present(&mem, &r, c, 0x77, T0 + 1),
        Redeem::Redeemed {
            credential: c,
            generation: 1
        }
    );
    let cred = mem
        .get::<LocalCredentialBody>(&r, &cred_key(TA, A, [0x25; 16]))
        .unwrap()
        .record;
    assert_eq!(
        (cred.generation, cred.state, cred.verifier.as_str()),
        (1, CREDENTIAL_ACTIVE, PHC)
    );
    let entry = mem
        .get::<LoginNameEntry>(&r, &login_key("acme.root"))
        .unwrap()
        .record;
    assert_eq!(
        (
            entry.principal_id,
            entry.credential_id,
            entry.home_tenant_id
        ),
        (A.to_vec(), vec![0x25; 16], TA.to_vec())
    );
    let row = reset_row(&mem, &r, c).record;
    assert_eq!(
        (row.state, row.consumed_commit_id),
        (RESET_CONSUMED, vec![0xC2; 16])
    );
    // the independent reader: the cluster login's own account lookup finds the new account under tenant A
    let realm_row = nv_stx_metadata::records::local_account::ProductRealmBody {
        realm_id: REALM.to_vec(),
        state: nv_stx_metadata::records::local_account::REALM_ACTIVE,
    };
    let realm_key = nv_stx_metadata::authority::ProductRealmKey { realm_id: REALM };
    plant(&mem, realm_key.key_bytes().unwrap(), &realm_row, [0; 16]);
    let lookup = MetadataScope::for_test_cluster_account_lookup(Deadline::after(
        Instant::now(),
        Duration::from_secs(5),
    ));
    let found = block_on(crate::cluster_issue::account_lookup(
        &mem,
        &lookup,
        REALM,
        b"acme.root",
    ))
    .unwrap()
    .expect("the login resolves");
    assert_eq!(
        (
            found.home,
            found.credential.generation,
            found.credential.verifier.as_str()
        ),
        (Some(tid(TA)), 1, PHC)
    );
    assert_eq!(found.principal.principal_id, A.to_vec());
}

#[test]
fn a_reset_of_an_existing_credential_bumps_its_generation_and_writes_no_login() {
    let mem = store(true);
    let s = scope(TA, A, 0xC1);
    // the fresh ID is ignored: the reset names A's one credential
    let c = issued(&mem, &s, &ask(None, 0x25, 0x77, HOUR));
    assert_eq!(c, cid(OLD));
    let before = mem.snapshot().len();
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC2), c, 0x77, T0 + 1),
        Redeem::Redeemed {
            credential: c,
            generation: 5
        }
    );
    let cred = mem
        .get::<LocalCredentialBody>(&s, &cred_key(TA, A, OLD))
        .unwrap()
        .record;
    assert_eq!((cred.generation, cred.verifier.as_str()), (5, PHC));
    assert_eq!(mem.snapshot().len(), before, "no row added");
}

#[test]
fn an_issue_is_refused_with_nothing_written() {
    let taken = login("taken");
    let name = login("free");
    // a login for a target that has a credential, and a lifetime of 0 or over 24 h
    let mem = store(true);
    let before = mem.snapshot();
    let s = scope(TA, A, 0xC1);
    for (req, why) in [
        (ask(Some(&name), 0x25, 1, HOUR), IssueRefusal::HasCredential),
        (ask(None, 0x25, 1, 0), IssueRefusal::Lifetime),
        (ask(None, 0x25, 1, 24 * HOUR + 1), IssueRefusal::Lifetime),
    ] {
        assert_eq!(
            block_on(issue(&mem, &s, &req)).unwrap(),
            Issue::Refused(why)
        );
    }
    // no login for a target without a credential
    assert_eq!(
        block_on(issue(&mem, &scope(TA, B, 0xC1), &ask(None, 0x25, 1, HOUR))).unwrap(),
        Issue::Refused(IssueRefusal::NoCredential)
    );
    // a taken login; an absent target; the target under another tenant (its home is TA)
    let entry = LoginNameEntry {
        principal_id: A.to_vec(),
        credential_id: OLD.to_vec(),
        home_tenant_id: TA.to_vec(),
    };
    plant(
        &mem,
        login_key("taken").key_bytes().unwrap(),
        &entry,
        [0; 16],
    );
    let before_taken = mem.snapshot();
    assert_eq!(
        block_on(issue(
            &mem,
            &scope(TA, B, 0xC1),
            &ask(Some(&taken), 0x26, 1, HOUR)
        ))
        .unwrap(),
        Issue::Refused(IssueRefusal::LoginTaken)
    );
    for s in [scope(TA, [0xEE; 16], 0xC1), scope(TB, B, 0xC1)] {
        assert_eq!(
            block_on(issue(&mem, &s, &ask(Some(&name), 0x26, 1, HOUR))).unwrap(),
            Issue::Refused(IssueRefusal::Principal)
        );
    }
    assert_eq!(mem.snapshot(), before_taken);
    assert_eq!(before.len() + 1, before_taken.len());
    // another purpose's scope reads nothing
    let other = MetadataScope::for_test_cluster_account_lookup(Deadline::after(
        Instant::now(),
        Duration::from_secs(5),
    ));
    assert_eq!(
        code(block_on(issue(&mem, &other, &ask(None, 0x25, 1, HOUR)))),
        md::MD_SCOPE_VIOLATION
    );
}

#[test]
fn a_second_redeem_and_an_unknown_wrong_or_expired_token_answer_alike_and_write_nothing() {
    let mem = store(false);
    let name = login("acme.root");
    let c = issued(
        &mem,
        &scope(TA, A, 0xC1),
        &ask(Some(&name), 0x25, 0x77, HOUR),
    );
    let r = scope(TA, A, 0xC2);
    let before = mem.snapshot();
    // unknown (no reset of that credential), wrong token, expired (at and after expiry)
    assert_eq!(
        present(&mem, &r, cid([0x99; 16]), 0x77, T0 + 1),
        Redeem::Refused
    );
    assert_eq!(present(&mem, &r, c, 0x78, T0 + 1), Redeem::Refused);
    assert_eq!(present(&mem, &r, c, 0x77, T0 + HOUR), Redeem::Refused);
    assert_eq!(present(&mem, &r, c, 0x77, T0 + 2 * HOUR), Redeem::Refused);
    assert_eq!(mem.snapshot(), before);
    // the first good redeem lands; a second of the same token is refused and changes nothing
    assert!(matches!(
        present(&mem, &r, c, 0x77, T0 + 1),
        Redeem::Redeemed { .. }
    ));
    let after = mem.snapshot();
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC3), c, 0x77, T0 + 2),
        Redeem::Refused
    );
    assert_eq!(mem.snapshot(), after);
}

#[test]
fn a_reset_of_principal_a_never_sets_bs_password_nor_one_under_another_tenant() {
    let mem = store(false);
    let name = login("acme.root");
    let c = issued(
        &mem,
        &scope(TA, A, 0xC1),
        &ask(Some(&name), 0x25, 0x77, HOUR),
    );
    let before = mem.snapshot();
    // B presents A's token (B's scope: the 0x27 row's target is A)
    assert_eq!(
        present(&mem, &scope(TA, B, 0xC2), c, 0x77, T0 + 1),
        Redeem::Refused
    );
    // the same principal ID under another tenant: no reset row there
    assert_eq!(
        present(&mem, &scope(TB, A, 0xC2), c, 0x77, T0 + 1),
        Redeem::Refused
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        reset_row(&mem, &scope(TA, A, 0xC1), c).record.state,
        RESET_OUTSTANDING
    );
}

#[test]
fn a_login_taken_after_the_issue_refuses_the_redeem() {
    let mem = store(false);
    let name = login("acme.root");
    let c = issued(
        &mem,
        &scope(TA, A, 0xC1),
        &ask(Some(&name), 0x25, 0x77, HOUR),
    );
    let entry = LoginNameEntry {
        principal_id: B.to_vec(),
        credential_id: [0x26; 16].to_vec(),
        home_tenant_id: TA.to_vec(),
    };
    plant(
        &mem,
        login_key("acme.root").key_bytes().unwrap(),
        &entry,
        [0; 16],
    );
    let before = mem.snapshot();
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC2), c, 0x77, T0 + 1),
        Redeem::Refused
    );
    assert_eq!(mem.snapshot(), before);
}

/// (review HIGH) One principal, two first-credential resets under different names, both redeems started before either
/// commits: the second's "no credential" check reads at its 0x04 lock and sees the first's credential, so exactly one
/// commits; the principal keeps one 0x25 and one 0x05, and a later reset of that credential works.
#[test]
fn two_first_credential_redeems_of_one_principal_under_different_names_commit_exactly_once() {
    let mem = store(false);
    let (alice, bob) = (login("alice"), login("bob"));
    let s = scope(TA, A, 0xC1);
    let c1 = issued(&mem, &s, &ask(Some(&alice), 0x25, 0x77, HOUR));
    let c2 = issued(&mem, &s, &ask(Some(&bob), 0x26, 0x78, HOUR));
    // both redeems start before either commits: their unlocked reads see no credential and both names free
    mem.freeze();
    let first = present(&mem, &scope(TA, A, 0xC2), c1, 0x77, T0 + 1);
    let second = present(&mem, &scope(TA, A, 0xC3), c2, 0x78, T0 + 1);
    mem.thaw();
    assert!(matches!(first, Redeem::Redeemed { .. }), "{first:?}");
    assert!(
        matches!(second, Redeem::Refused | Redeem::Conflict),
        "{second:?}"
    );
    // A's 0x25 prefix: a credential key less its 16-byte credential ID
    let k = cred_key(TA, A, [0x25; 16]).key_bytes().unwrap();
    let prefix = &k[..k.len() - 16];
    let creds = mem
        .snapshot()
        .keys()
        .filter(|k| k.starts_with(prefix))
        .count();
    assert_eq!(creds, 1, "exactly one 0x25 of A");
    assert!(mem.get::<LoginNameEntry>(&s, &login_key("alice")).is_some());
    assert!(mem.get::<LoginNameEntry>(&s, &login_key("bob")).is_none());
    assert_eq!(reset_row(&mem, &s, c2).record.state, RESET_OUTSTANDING);
    // a later reset of A's one credential still issues and redeems
    let again = issued(&mem, &scope(TA, A, 0xC4), &ask(None, 0x27, 0x79, HOUR));
    assert_eq!(again, c1);
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC5), again, 0x79, T0 + 2),
        Redeem::Redeemed {
            credential: c1,
            generation: 2
        }
    );
}

#[test]
fn two_redeems_racing_for_one_login_name_commit_exactly_once() {
    let mem = store(false);
    let name = login("acme.root");
    let ca = issued(
        &mem,
        &scope(TA, A, 0xC1),
        &ask(Some(&name), 0x25, 0x77, HOUR),
    );
    let cb = issued(
        &mem,
        &scope(TA, B, 0xC3),
        &ask(Some(&name), 0x26, 0x78, HOUR),
    );
    // both redeems start before either commits: their unlocked reads see the name free
    mem.freeze();
    let first = present(&mem, &scope(TA, B, 0xC4), cb, 0x78, T0 + 1);
    let second = present(&mem, &scope(TA, A, 0xC2), ca, 0x77, T0 + 1);
    mem.thaw();
    assert!(matches!(first, Redeem::Redeemed { .. }), "{first:?}");
    assert_eq!(second, Redeem::Conflict);
    let s = scope(TA, A, 0xC2);
    let entry = mem
        .get::<LoginNameEntry>(&s, &login_key("acme.root"))
        .unwrap()
        .record;
    assert_eq!(entry.principal_id, B.to_vec());
    assert!(
        mem.get::<LocalCredentialBody>(&s, &cred_key(TA, A, [0x25; 16]))
            .is_none()
    );
    assert_eq!(reset_row(&mem, &s, ca).record.state, RESET_OUTSTANDING);
}
