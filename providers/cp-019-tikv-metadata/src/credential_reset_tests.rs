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
use nv_stx_metadata::records::role_binding::{
    BindingScope, BindingScopeKind, RoleBinding, RoleBindingState, binding_subject::Subject,
};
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
    // (P2 (b)) the super administrator ADMIN: its system-home 0x04 and an Active System super-admin binding
    plant_system_holder(&mem, ADMIN, 0xB1);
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
/// `who`'s system-home Principal `0x04`, Active at generation 1, and one Active System `system.super-admin` binding
/// `[b; 16]` (role ID as the catalogue spells it, byte for byte).
fn plant_system_holder(mem: &Mem, who: [u8; 16], b: u8) {
    let row = PrincipalRecord {
        principal_id: who.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 1,
    };
    let key = PrincipalKey {
        home: None,
        principal: pid(who),
    };
    plant(mem, key.key_bytes().unwrap(), &row, [0; 16]);
    let binding = RoleBinding {
        binding_id: vec![b; 16],
        subject: Some(Subject::PrincipalId(who.to_vec())),
        role_id: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01],
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            ..BindingScope::default()
        }),
        granted_by: vec![0x52; 16],
        generation: 1,
        state: RoleBindingState::Active as i32,
        ..RoleBinding::default()
    };
    let mut k = nv_stx_metadata::key::KeyBuf::administrative(
        nv_stx_metadata::key::AdminScope::System,
        0x06,
    )
    .unwrap();
    k.id(&[b; 16]).unwrap();
    plant(mem, k.finish().unwrap(), &binding, [0; 16]);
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
        fresh_credential: cid([fresh; 16]),
        login: name,
        token_hash: hash(h),
        now_ms: T0,
        ttl_ms,
    }
}
/// (P2 (b)) The issue scope (purpose 62) of the super administrator `ADMIN` for the redeem scope `s`'s tenant, target
/// and CommitId.
fn as_issue(s: &MetadataScope, actor: [u8; 16]) -> MetadataScope {
    MetadataScope::for_test_credential_reset_issue(
        s.tenant_id().unwrap(),
        s.target_user().unwrap(),
        pid(actor),
        *s.self_marked_commit().unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}
/// `actor`'s request key for a token hashed `[h; 32]`: one key per token.
fn idem(actor: [u8; 16], h: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: pid(actor),
        key_fingerprint: [h; 8],
        binding_digest: [h; 32],
        operation: "tenants.users.credential_resets.create".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: 1,
    }
}
fn audit(a: &IssueAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
    Ok((
        AdminAuditDraft::new(format!("reset {:?}", a.credential.as_bytes()).into_bytes()),
        [0xAE; 16],
    ))
}
/// `actor` issues `req` under `s`'s issue scope with `key`, the decision allowing (the store re-checks the grounds).
fn issue_as(
    mem: &Mem,
    s: &MetadataScope,
    actor: [u8; 16],
    key: &ProfileIdempotency,
    req: &IssueRequest<'_>,
) -> Result<Issue, MdError> {
    block_on(issue(mem, &as_issue(s, actor), req, key, |_| Ok(()), audit))
}
fn try_issue(mem: &Mem, s: &MetadataScope, req: &IssueRequest<'_>) -> Result<Issue, MdError> {
    issue_as(
        mem,
        s,
        ADMIN,
        &idem(ADMIN, req.token_hash.as_bytes()[0]),
        req,
    )
}
fn issued(mem: &Mem, s: &MetadataScope, req: &IssueRequest<'_>) -> CredentialId {
    match try_issue(mem, s, req).unwrap() {
        Issue::Issued {
            credential,
            expires_at_ms,
            ..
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
    block_on(redeem(mem, s, &req, redeem_audit)).unwrap()
}
/// (P2 (c)) The redeem's T2 draft: the IDs and the generation only.
fn redeem_audit(a: &RedeemAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
    Ok((
        AdminAuditDraft::new(format!("redeem {:?} {}", a.credential, a.generation).into_bytes()),
        [0xAF; 16],
    ))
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
    let creds = |mem: &Mem| mem.count_rows(nv_stx_metadata::key::DomainClass::Administrative, 0x25);
    let logins =
        |mem: &Mem| mem.count_rows(nv_stx_metadata::key::DomainClass::Administrative, 0x05);
    let before = (creds(&mem), logins(&mem));
    let events = mem.count_rows(nv_stx_metadata::key::DomainClass::Administrative, 0x20);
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
    assert_eq!(
        (creds(&mem), logins(&mem)),
        before,
        "no credential or login added"
    );
    // (P2 (c)) the redeem's one T2 event committed with it, and (nv-stx7's M1) A's state generation advanced, so every
    // session issued at generation 1 is refused at its next use
    assert_eq!(
        mem.count_rows(nv_stx_metadata::key::DomainClass::Administrative, 0x20),
        events + 1
    );
    let pkey = PrincipalKey {
        home: Some(tid(TA)),
        principal: pid(A),
    };
    let p = mem.get::<PrincipalRecord>(&s, &pkey).unwrap().record;
    assert_eq!((p.state, p.state_generation), (PRINCIPAL_ACTIVE, 2));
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
        assert_eq!(try_issue(&mem, &s, &req).unwrap(), Issue::Refused(why));
    }
    // no login for a target without a credential
    assert_eq!(
        try_issue(&mem, &scope(TA, B, 0xC1), &ask(None, 0x25, 1, HOUR)).unwrap(),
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
        try_issue(&mem, &scope(TA, B, 0xC1), &ask(Some(&taken), 0x26, 1, HOUR)).unwrap(),
        Issue::Refused(IssueRefusal::LoginTaken)
    );
    for s in [scope(TA, [0xEE; 16], 0xC1), scope(TB, B, 0xC1)] {
        assert_eq!(
            try_issue(&mem, &s, &ask(Some(&name), 0x26, 1, HOUR)).unwrap(),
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
        code(block_on(issue(
            &mem,
            &other,
            &ask(None, 0x25, 1, HOUR),
            &idem(ADMIN, 1),
            |_| Ok(()),
            audit
        ))),
        md::MD_SCOPE_VIOLATION
    );
}

/// (P2 (b), nv-stx7's condition M2) DENY: an issue under the REDEEM scope (purpose 61) and a redeem under the ISSUE
/// scope (purpose 62) are refused before anything is read, nothing written; ALLOW: each under its own scope works.
#[test]
fn an_issue_under_the_redeem_scope_and_a_redeem_under_the_issue_scope_are_refused() {
    let mem = store(false);
    let name = login("acme.root");
    let redeem_scope = scope(TA, A, 0xC1);
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(issue(
            &mem,
            &redeem_scope,
            &ask(Some(&name), 0x25, 0x77, HOUR),
            &idem(ADMIN, 0x77),
            |_| Ok(()),
            audit
        ))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.snapshot(), before);
    let c = issued(&mem, &redeem_scope, &ask(Some(&name), 0x25, 0x77, HOUR));
    let after = mem.snapshot();
    let verifier = PhcString::from_stored(PHC.into());
    let req = RedeemRequest {
        credential: c,
        token_hash: hash(0x77),
        verifier: &verifier,
        now_ms: T0 + 1,
    };
    let issue_scope = as_issue(&scope(TA, A, 0xC2), ADMIN);
    assert_eq!(
        code(block_on(redeem(&mem, &issue_scope, &req, redeem_audit))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.snapshot(), after);
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC2), c, 0x77, T0 + 1),
        Redeem::Redeemed {
            credential: c,
            generation: 1
        }
    );
}

/// (P2 (b)) The issue's own authority. DENY: a principal with no super-admin binding (the store re-checks the locked
/// rows, whatever `decide` says), a decision that refuses, an issue scope of another actor than the key's, a replay key
/// under another digest; nothing written. ALLOW: the super administrator's issue writes the reset, ONE T2 event and the
/// `0x0B` record naming the credential; a replay answers it with no token and writes nothing.
#[test]
fn only_the_super_admin_issues_and_a_replay_writes_nothing() {
    let mem = store(true);
    let s = scope(TA, A, 0xC1);
    let req = ask(None, 0x25, 0x77, HOUR);
    // a system-home principal with no binding
    let nobody = [0x5D; 16];
    let system_row = |p: [u8; 16], state: u32| PrincipalRecord {
        principal_id: p.to_vec(),
        kind: 1,
        state,
        state_generation: 1,
        ..PrincipalRecord::default()
    };
    let system_key = |p: [u8; 16]| {
        PrincipalKey {
            home: None,
            principal: pid(p),
        }
        .key_bytes()
        .unwrap()
    };
    plant(
        &mem,
        system_key(nobody),
        &system_row(nobody, PRINCIPAL_ACTIVE),
        [0; 16],
    );
    let before = mem.snapshot();
    assert_eq!(
        code(issue_as(&mem, &s, nobody, &idem(nobody, 0x77), &req)),
        auz::AUZ_DENIED
    );
    // the decision's own refusal is answered
    assert_eq!(
        code(block_on(issue(
            &mem,
            &as_issue(&s, ADMIN),
            &req,
            &idem(ADMIN, 0x77),
            |_| Err(auz::AUZ_POLICY_CHANGED),
            audit
        ))),
        auz::AUZ_POLICY_CHANGED
    );
    // the scope's actor must be the key's
    assert_eq!(
        code(issue_as(&mem, &s, ADMIN, &idem(nobody, 0x77), &req)),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.snapshot(), before);
    // ALLOW, then a replay, then the key under another digest
    let first = try_issue(&mem, &s, &req).unwrap();
    let Issue::Issued {
        credential,
        audit_seq,
        audit_event_id,
        ..
    } = first
    else {
        panic!("{first:?}");
    };
    assert_eq!(
        (credential, audit_seq, audit_event_id),
        (cid(OLD), 1, [0xAE; 16])
    );
    let written = mem.snapshot();
    // the reset, its 0x0B record, the T2 event and the T2 head
    assert_eq!(written.len(), before.len() + 4);
    assert_eq!(
        try_issue(&mem, &s, &req).unwrap(),
        Issue::Replayed {
            credential,
            audit_seq: 1,
            audit_event_id
        }
    );
    let mut changed = idem(ADMIN, 0x77);
    changed.binding_digest = [0x01; 32];
    assert_eq!(
        code(issue_as(&mem, &s, ADMIN, &changed, &req)),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), written);
    // the super administrator disabled since (its locked 0x04 no longer Active): refused, whatever `decide` says
    plant(&mem, system_key(ADMIN), &system_row(ADMIN, 2), [0; 16]);
    assert_eq!(
        code(try_issue(&mem, &s, &ask(None, 0x25, 0x78, HOUR))),
        auz::AUZ_DENIED
    );
}

/// (P2 (b)) ALLOW, end to end: the token exactly as storage's issue answer builds it (`ResetSecret::draw`, 32 CSPRNG
/// bytes; `token` over the issued credential's locator) parses with the redeem's own parser to a locator whose scope
/// (purpose 61) and hash redeem the reset once; the clear token is stored nowhere. DENY: the system-home super
/// administrator named as the route's user (a system-tenant user) is refused as an absent one, nothing written.
#[test]
fn p2b_the_routes_token_redeems_once_and_a_system_home_user_is_refused() {
    use nv_stx_auth::token::{ResetLocator, ResetSecret, parse_reset};
    let mem = store(false);
    let name = login("acme.root");
    let secret = ResetSecret::draw().unwrap();
    let req = IssueRequest {
        token_hash: secret.hash(),
        ..ask(Some(&name), 0x25, 0, HOUR)
    };
    let key = idem(ADMIN, 0x91);
    // DENY: the system-home ADMIN as the user under tenant A
    let before = mem.snapshot();
    assert_eq!(
        issue_as(&mem, &scope(TA, ADMIN, 0xC1), ADMIN, &key, &req).unwrap(),
        Issue::Refused(IssueRefusal::Principal)
    );
    assert_eq!(mem.snapshot(), before);
    // ALLOW: the issue, then the route's token
    let Issue::Issued { credential, .. } =
        issue_as(&mem, &scope(TA, A, 0xC1), ADMIN, &key, &req).unwrap()
    else {
        panic!("not issued");
    };
    let token = secret.token(&ResetLocator {
        tenant: TA,
        principal: A,
        credential: *credential.as_bytes(),
    });
    let (at, presented) = parse_reset(&token).unwrap();
    let redeem_scope = scope(at.tenant, at.principal, 0xC2);
    let verifier = PhcString::from_stored(PHC.into());
    let redeem_req = RedeemRequest {
        credential: cid(at.credential),
        token_hash: presented,
        verifier: &verifier,
        now_ms: T0 + 1,
    };
    assert_eq!(
        block_on(redeem(&mem, &redeem_scope, &redeem_req, redeem_audit)).unwrap(),
        Redeem::Redeemed {
            credential,
            generation: 1
        }
    );
    assert_eq!(
        block_on(redeem(&mem, &redeem_scope, &redeem_req, redeem_audit)).unwrap(),
        Redeem::Refused
    );
    // SEAM-14 INV-AUZ-42: neither the token nor its secret half is in any stored row
    let tail = &token.as_bytes()[token.len() - 43..];
    assert!(
        mem.snapshot()
            .values()
            .all(|v| !v.windows(tail.len()).any(|w| w == tail))
    );
}

/// (P2 (b), the XO's MED2 fix) DENY: after a re-issue for the same target, the earlier (leaked) first-credential token,
/// keyed by its own fresh credential, is refused at redeem like a consumed one, writing nothing; its row is Superseded
/// naming the re-issue's commit. ALLOW: the new token redeems; another target's Outstanding reset is untouched and
/// still redeems. The existing-credential path keeps its behaviour: a re-issue replaces the one row in place, the
/// earlier token refused, the newer redeeming.
#[test]
fn p2b_a_reissue_supersedes_the_earlier_token_of_the_same_target_only() {
    let mem = store(false);
    let name = login("acme.root");
    let other = login("b.root");
    let first = issued(
        &mem,
        &scope(TA, A, 0xC1),
        &ask(Some(&name), 0x31, 0x31, HOUR),
    );
    let b = issued(
        &mem,
        &scope(TA, B, 0xC2),
        &ask(Some(&other), 0x33, 0x33, HOUR),
    );
    let second = issued(
        &mem,
        &scope(TA, A, 0xC3),
        &ask(Some(&name), 0x32, 0x32, HOUR),
    );
    assert_ne!(first, second);
    let old = reset_row(&mem, &scope(TA, A, 0xC4), first).record;
    assert_eq!(
        (old.state, old.consumed_commit_id),
        (RESET_SUPERSEDED, vec![0xC3; 16])
    );
    assert_eq!(
        reset_row(&mem, &scope(TA, B, 0xC4), b).record.state,
        RESET_OUTSTANDING
    );
    // DENY: the leaked earlier token
    let before = mem.snapshot();
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC4), first, 0x31, T0 + 1),
        Redeem::Refused
    );
    assert_eq!(mem.snapshot(), before);
    // ALLOW: the new token, and the other target's own
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC5), second, 0x32, T0 + 1),
        Redeem::Redeemed {
            credential: second,
            generation: 1
        }
    );
    assert_eq!(
        present(&mem, &scope(TA, B, 0xC6), b, 0x33, T0 + 1),
        Redeem::Redeemed {
            credential: b,
            generation: 1
        }
    );
    // the existing-credential path: one row, replaced in place
    let mem = store(true);
    let s = scope(TA, A, 0xC1);
    assert_eq!(issued(&mem, &s, &ask(None, 0x25, 0x41, HOUR)), cid(OLD));
    assert_eq!(
        issued(&mem, &scope(TA, A, 0xC2), &ask(None, 0x25, 0x42, HOUR)),
        cid(OLD)
    );
    assert_eq!(
        reset_row(&mem, &s, cid(OLD)).record.state,
        RESET_OUTSTANDING
    );
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC3), cid(OLD), 0x41, T0 + 1),
        Redeem::Refused
    );
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC4), cid(OLD), 0x42, T0 + 1),
        Redeem::Redeemed {
            credential: cid(OLD),
            generation: 5
        }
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
/// commits; the principal keeps one 0x25 and one 0x05, and a later reset of that credential works. (P2 (b)) Since an
/// issue supersedes its target's earlier reset, two live first-credential resets of one principal no longer come from
/// two issues; the second is planted as such a row (a pre-fix store), so the redeem's own serialisation stays held.
#[test]
fn two_first_credential_redeems_of_one_principal_under_different_names_commit_exactly_once() {
    let mem = store(false);
    let alice = login("alice");
    let s = scope(TA, A, 0xC1);
    let c1 = issued(&mem, &s, &ask(Some(&alice), 0x25, 0x77, HOUR));
    let c2 = cid([0x26; 16]);
    let planted = CredentialReset {
        credential_id: c2.as_bytes().to_vec(),
        target_principal_id: A.to_vec(),
        home_tenant_id: TA.to_vec(),
        issued_by: ADMIN.to_vec(),
        issued_at_ms: T0,
        expires_at_ms: T0 + HOUR,
        secret_hash: vec![0x78; 32],
        single_use: true,
        realm_id: REALM.to_vec(),
        login_name: "bob".into(),
        state: RESET_OUTSTANDING,
        commit_id: vec![0xC0; 16],
        consumed_commit_id: Vec::new(),
    };
    let planted_key = CredentialResetKey {
        home: tid(TA),
        credential: c2,
    };
    plant(&mem, planted_key.key_bytes().unwrap(), &planted, TA);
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

/// (P2 (c), nv-stx7's M1 of #4117; the XO's MAJOR) Two FIRST-credential issues for one target race: the second began
/// before the first committed, so every unlocked read it makes sees a START-TIMESTAMP view without the first's reset
/// (the store after the first commit less that one `0x27` row, as TiKV's start-ts snapshot shows it; its locked reads
/// see the latest rows). Exactly one reset stays Outstanding, and the first's token is refused at redeem. Red with
/// `supersede_earlier` reading the `0x27` prefix at the start timestamp (both stay Outstanding).
#[test]
fn p2c_two_racing_first_credential_issues_leave_exactly_one_outstanding() {
    let mem = store(false);
    let s = scope(TA, A, 0xC1);
    let alice = login("alice");
    let first = issued(&mem, &s, &ask(Some(&alice), 0x25, 0x77, HOUR));
    let first_key = CredentialResetKey {
        home: tid(TA),
        credential: first,
    }
    .key_bytes()
    .unwrap();
    let mut start_ts_view = mem.snapshot();
    assert!(start_ts_view.remove(&first_key).is_some());
    mem.freeze_with(start_ts_view);
    let bob = login("bob");
    let second = issued(
        &mem,
        &scope(TA, A, 0xC2),
        &ask(Some(&bob), 0x26, 0x78, HOUR),
    );
    mem.thaw();
    assert_ne!(first, second);
    let states = [first, second].map(|c| reset_row(&mem, &s, c).record.state);
    assert_eq!(
        states,
        [RESET_SUPERSEDED, RESET_OUTSTANDING],
        "exactly one Outstanding"
    );
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC3), first, 0x77, T0 + 1),
        Redeem::Refused
    );
    assert_eq!(
        present(&mem, &scope(TA, A, 0xC4), second, 0x78, T0 + 1),
        Redeem::Redeemed {
            credential: second,
            generation: 1
        }
    );
}

/// The cluster sign-in of A as the agent's login drives it: CP-019's account lookup of `name`, then the session issue
/// at the found credential's generation. The session's principal state generation.
fn sign_in(mem: &Mem, name: &[u8], c: u8) -> u64 {
    let d = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let found = block_on(crate::cluster_issue::account_lookup(
        mem,
        &MetadataScope::for_test_cluster_account_lookup(d()),
        REALM,
        name,
    ))
    .unwrap()
    .expect("the login resolves");
    let req = crate::cluster_issue::IssueRequest {
        realm: REALM,
        principal: pid(A),
        credential: CredentialId::from_bytes(
            <[u8; 16]>::try_from(found.credential.credential_id.as_slice()).unwrap(),
        )
        .unwrap(),
        credential_generation: found.credential.generation,
        home: Some(tid(TA)),
        token_hash: [c; 32],
        session_id: cid([c; 16]),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0xC7; 16]).unwrap(),
        now_ms: T0 + 2,
    };
    let s =
        MetadataScope::for_test_cluster_session_issue(d(), CommitId::from_bytes([c; 16]).unwrap());
    match block_on(crate::cluster_issue::session_issue(mem, &s, &req)).unwrap() {
        crate::cluster_issue::Issue::Issued(session) => session.principal_state_generation,
        other => panic!("{other:?}"),
    }
}

/// The owner-only namespace-profile PATCH of tenant A's namespace by A, its session verified at `generation`, with
/// `If-Match` the version the store holds (the number of PATCHes so far).
fn patch(mem: &Mem, generation: u64, fp: u8) -> Result<u64, MdError> {
    let if_match = mem
        .count_rows(nv_stx_metadata::key::DomainClass::Namespace, 0xC0)
        .try_into()
        .unwrap();
    use crate::bucket_admin::tests::namespace_profile::audit_of;
    use nv_stx_metadata::records::namespace_security_profile::{
        ENCRYPTION_KIND_NONE, EncryptionDefaultBody,
    };
    // an explicit none: no security-domain registration to bind, so the PATCH turns on the owner rule alone
    let none = EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_NONE,
        ..EncryptionDefaultBody::default()
    };
    let s = MetadataScope::for_test_namespace_profile_as(
        tid(TA),
        nv_stx_types::id::NamespaceId::from_bytes([0x2A; 16]).unwrap(),
        CommitId::from_bytes([fp; 16]).unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        pid(A),
    );
    let id = ProfileIdempotency {
        actor: pid(A),
        key_fingerprint: [fp; 8],
        binding_digest: [fp; 32],
        operation: "metadata.namespace_security_profile.update".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: generation,
    };
    block_on(crate::namespace_profile::update_namespace_profile(
        mem,
        &s,
        if_match,
        none,
        crate::namespace_profile::ProtectionRequest::Keep,
        &id,
        audit_of,
    ))
    .map(|u| u.version)
}

/// (P2 (c)) ALLOW, end to end through CP-019's real transactions over the gated store (TEST-ONLY harness, INV-MD-46; the
/// route halves are the agent's `p2c_*` and storage's `p2c_*` tests): the super administrator issues tenant A's root its
/// first credential, the root redeems it, the cluster login's account lookup and session issue sign it in, and the
/// root PATCHes its namespace profile (owner-only) at that session's generation. Then (nv-stx7's M1) a reset of the
/// root's credential is issued and redeemed: the PATCH under the old session's generation is refused, and a new
/// sign-in's passes.
#[test]
fn p2c_e2e_issue_redeem_login_then_the_owner_only_profile_patch() {
    let mem = store(false);
    let tenant_row = nv_stx_metadata::records::tenant_record::TenantRecord {
        tenant_id: TA.to_vec(),
        root_principal: A.to_vec(),
        state: nv_stx_metadata::records::tenant_record::TENANT_ACTIVE,
        state_generation: 4,
        name: "acme".into(),
    };
    let tkey = nv_stx_metadata::authority::TenantRecordKey { tenant: tid(TA) };
    plant(&mem, tkey.key_bytes().unwrap(), &tenant_row, TA);
    let realm_row = nv_stx_metadata::records::local_account::ProductRealmBody {
        realm_id: REALM.to_vec(),
        state: nv_stx_metadata::records::local_account::REALM_ACTIVE,
    };
    let realm_key = nv_stx_metadata::authority::ProductRealmKey { realm_id: REALM };
    plant(&mem, realm_key.key_bytes().unwrap(), &realm_row, [0; 16]);
    // DENY first: with no credential, the root cannot sign in at all
    let none = block_on(crate::cluster_issue::account_lookup(
        &mem,
        &MetadataScope::for_test_cluster_account_lookup(Deadline::after(
            Instant::now(),
            Duration::from_secs(5),
        )),
        REALM,
        b"acme.root",
    ))
    .unwrap();
    assert!(none.is_none());
    let name = login("acme.root");
    let c = issued(
        &mem,
        &scope(TA, A, 0xC1),
        &ask(Some(&name), 0x25, 0x77, HOUR),
    );
    assert!(matches!(
        present(&mem, &scope(TA, A, 0xC2), c, 0x77, T0 + 1),
        Redeem::Redeemed { generation: 1, .. }
    ));
    let first_session = sign_in(&mem, b"acme.root", 0xD1);
    assert_eq!(first_session, 1);
    assert_eq!(patch(&mem, first_session, 0xE1).unwrap(), 1);
    // M1: a reset of the root's existing credential, redeemed, ends every session issued before it
    let again = issued(&mem, &scope(TA, A, 0xC3), &ask(None, 0x26, 0x79, HOUR));
    assert_eq!(again, c);
    assert!(matches!(
        present(&mem, &scope(TA, A, 0xC4), c, 0x79, T0 + 3),
        Redeem::Redeemed { generation: 2, .. }
    ));
    assert_eq!(code(patch(&mem, first_session, 0xE2)), auz::AUZ_DENIED);
    let second_session = sign_in(&mem, b"acme.root", 0xD2);
    assert_eq!(second_session, 2);
    assert_eq!(patch(&mem, second_session, 0xE3).unwrap(), 2);
}
