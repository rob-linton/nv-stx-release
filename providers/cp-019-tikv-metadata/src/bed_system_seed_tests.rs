//! S5.8 slice 1 part J: the bed's system seeds over the TEST-ONLY in-memory store of `bucket_admin::tests` (never
//! integration evidence, INV-MD-46), read back through the product readers (`ingress_groups::read_ingress_group`,
//! `system_authz::read_system_authz`) under their own read scopes, never the seed's encoder.
//!
//! - ALLOW: a seeded group reads back field for field at `record_revision` 1; a seeded binding reads back as the one
//!   Active System binding of its principal to `system.infrastructure-admin`, with the principal's system-home `0x04`.
//! - Twice: the same input again is `Unchanged`, nothing written (as the TimePolicy seed); a different body under the
//!   same key is `Differs`, nothing written.
//! - DENY: a body MD's encoder refuses writes nothing; an existing `0x04` of the principal that is not Active, or not at
//!   the system home, refuses the binding seed with nothing written.
//! - The login rows (nv-stx5's SEAM-03 ruling and nv-stx7's SEAM-14 conditions of 15 November 2026), read back through
//!   CP-019's own `cluster_issue::account_lookup` under its lookup scope:
//!   - ALLOW: the seed writes the `0x05` and the system-home `0x25` beside the binding rows; the lookup finds the
//!     account at the system home, and its verifier is a product Argon2id PHC that the password matches (another
//!     password does not). Twice with the same password: `Unchanged`, nothing written.
//!   - DENY (each writes nothing, the binding rows included): the login name held by the #2402 tenant root (its T1 rows)
//!     or by another system principal; a re-seed with another password over the stored `0x25`; a `0x25` already at the
//!     fresh credential ID; an `0x05` of this principal with no `0x25`; no Active `0x03` realm row; a principal ID that
//!     is a tenant principal's; a login outside the grammar or a password under the product's 15 bytes.
//! - A second tenant's root (S2.9), beside the #2402 tenant root:
//!   - ALLOW: the seed writes the five rows; its three tenant rows are byte for byte those the product's own
//!     `tenant_create::insert_tenant` writes under the tenant-rows bootstrap scope (the oracle), and CP-019's account
//!     lookup finds the root at the tenant home with a credential the password matches. Twice: `Unchanged`.
//!   - DENY (each writes nothing): the login held by the first tenant's root, the tenant name held by another tenant,
//!     the first tenant's root ID as the root.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, commit};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{GuardedTxn, MetadataAuthority, MetadataScope, TxnOptions};
use nv_stx_metadata::records::ingress_group::{
    EndpointRoutes, FrontendMode, FrontendSpec, MemberDesired, MemberNet, ProxyProtocol,
    RouteAlias, WeightMode,
};
use nv_stx_types::id::IngressGroupId;

const G: [u8; 16] = [0x1B; 16];
const P: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0x11; 16];
const GRANTOR: [u8; 16] = [0x6B; 16];

/// The in-memory store as one seed transaction: reads see the rows as stored, an insert of an existing key fails.
struct MemSeed<'a>(&'a Mem);

impl SeedTxn for MemSeed<'_> {
    async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        Ok(self.0.snapshot().get(key).cloned())
    }
    async fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        if self.0.snapshot().contains_key(&key) {
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        self.0.insert_value(key, value);
        Ok(())
    }
}

impl SeedScan for MemSeed<'_> {
    async fn keys_in(
        &mut self,
        start: &[u8],
        end: &[u8],
        limit: u32,
    ) -> Result<Vec<Vec<u8>>, MdError> {
        Ok(self
            .0
            .snapshot()
            .range(start.to_vec()..end.to_vec())
            .take(usize::try_from(limit).unwrap())
            .map(|(k, _)| k.clone())
            .collect())
    }
}

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}

fn group(revision: u64, weight: u32) -> IngressGroup {
    IngressGroup {
        schema_version: 1,
        group_id: G.to_vec(),
        revision,
        endpoints: vec![EndpointRoutes {
            endpoint_id: vec![0xE1; 16],
            aliases: vec![RouteAlias {
                name: "s3.example.com".into(),
                virtual_hosted: true,
            }],
        }],
        members: vec![MemberNet {
            name: "m_a1".into(),
            node_id: vec![0xA1; 16],
            s3: "198.51.100.11:9000".into(),
            s3_proxied: String::new(),
            readiness_port: 7444,
            weight,
            desired: MemberDesired::Serve as u32,
        }],
        weights: WeightMode::Equal as u32,
        slow_start_s: 60,
        proxy_protocol: ProxyProtocol::Off as u32,
        frontends: vec![FrontendSpec {
            frontend_id: "fe-public".into(),
            mode: FrontendMode::CustomerManaged as u32,
            vips: vec!["203.0.113.10:443".into()],
        }],
        drain_bound_s: 120,
    }
}

fn seed_group(mem: &Mem, g: &IngressGroup) -> Result<SystemSeedOutcome, MdError> {
    block_on(seed_ingress_group_in(&mut MemSeed(mem), g))
}

fn binding_seed(principal: [u8; 16]) -> SystemBindingSeed {
    SystemBindingSeed {
        binding: RoleBindingId::from_bytes(B).unwrap(),
        principal: PrincipalId::from_bytes(principal).unwrap(),
        granted_by: PrincipalId::from_bytes(GRANTOR).unwrap(),
    }
}

fn seed_binding(mem: &Mem, s: &SystemBindingSeed) -> Result<SystemSeedOutcome, MdError> {
    block_on(seed_system_binding_in(&mut MemSeed(mem), s))
}

fn read_group(mem: &Mem) -> Option<(IngressGroup, u64)> {
    block_on(crate::ingress_groups::read_ingress_group(
        mem,
        &MetadataScope::for_test_ingress_groups(deadline()),
        IngressGroupId::from_bytes(G).unwrap(),
    ))
    .unwrap()
}

/// ALLOW: the seed writes one row, which `read_ingress_group` reads back field for field at revision 1. Twice: the
/// same group again is `Unchanged` and writes nothing.
#[test]
fn s58_j_a_seeded_group_reads_back_at_revision_1_and_a_second_seed_is_unchanged() {
    let mem = Mem::default();
    assert_eq!(
        seed_group(&mem, &group(1, 100)).unwrap(),
        SystemSeedOutcome::Written
    );
    assert_eq!(mem.snapshot().len(), 1, "one row");
    assert_eq!(read_group(&mem), Some((group(1, 100), 1)));
    let before = mem.snapshot();
    assert_eq!(
        seed_group(&mem, &group(1, 100)).unwrap(),
        SystemSeedOutcome::Unchanged
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
}

/// Twice, with another body under the same group: `Differs`, nothing written, the first body still reads at revision
/// 1. DENY: a body MD's encoder refuses (an IngressRevision of 0, a short group ID) writes nothing.
#[test]
fn s58_j_another_body_is_never_replaced_and_a_bad_body_writes_nothing() {
    let mem = Mem::default();
    seed_group(&mem, &group(1, 100)).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        seed_group(&mem, &group(2, 50)).unwrap(),
        SystemSeedOutcome::Differs
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(read_group(&mem), Some((group(1, 100), 1)));
    let empty = Mem::default();
    assert!(seed_group(&empty, &group(0, 100)).is_err());
    let mut short = group(1, 100);
    short.group_id = vec![0x1B; 15];
    assert!(seed_group(&empty, &short).is_err());
    assert_eq!(empty.snapshot(), BTreeMap::new(), "nothing written");
}

/// ALLOW: the binding seed writes the System `0x06` and the principal's system-home `0x04`; `read_system_authz` under the
/// principal's `RoleBindingRead` scope reads them back: the principal Active at the system home, and exactly one
/// System binding, Active, of that principal to `system.infrastructure-admin`, at revision 1. Twice: `Unchanged`.
#[test]
fn s58_j_a_seeded_binding_is_read_back_by_read_system_authz_as_active() {
    let mem = Mem::default();
    let s = binding_seed(P);
    assert_eq!(seed_binding(&mem, &s).unwrap(), SystemSeedOutcome::Written);
    assert_eq!(mem.snapshot().len(), 2, "the 0x06 and the 0x04");
    let facts = block_on(crate::system_authz::read_system_authz(
        &mem,
        &MetadataScope::for_test_role_binding_read(s.principal, deadline()),
        s.principal,
    ))
    .unwrap();
    let p = facts.principal.as_ref().unwrap();
    assert_eq!(p.record.principal_id, P.to_vec());
    assert!(p.record.home_tenant_id.is_empty(), "the system home");
    assert_eq!(p.record.state, PRINCIPAL_ACTIVE);
    let [b] = facts.bindings.as_slice() else {
        panic!("{}", facts.bindings.len())
    };
    assert_eq!(b.revision, 1);
    assert_eq!(b.record.state, RoleBindingState::Active as i32);
    assert_eq!(admin_scope_of(&b.record).unwrap(), AdminScope::System);
    assert_eq!(b.record.subject, Some(Subject::PrincipalId(P.to_vec())));
    assert_eq!(
        b.record.role_id,
        nv_stx_auth::catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN.to_vec()
    );
    assert_eq!(b.record.role_id[14..], [0x01, 0x03]);
    assert_eq!(b.record.binding_id, B.to_vec());
    let before = mem.snapshot();
    assert_eq!(
        seed_binding(&mem, &s).unwrap(),
        SystemSeedOutcome::Unchanged
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
}

/// Twice, with another principal under the same binding ID: `Differs`, nothing written. An existing system-home
/// `0x04` of the principal that is Active (another kind and generation) is kept and only the `0x06` is written. DENY:
/// one that is not Active refuses the seed with nothing written.
#[test]
fn s58_j_the_binding_seed_never_replaces_a_row_and_needs_an_active_principal() {
    let mem = Mem::default();
    seed_binding(&mem, &binding_seed(P)).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        seed_binding(&mem, &binding_seed([0xA2; 16])).unwrap(),
        SystemSeedOutcome::Differs
    );
    assert_eq!(mem.snapshot(), before);
    // an existing Active principal row is kept as stored
    let kept = Mem::default();
    let [_, (kp, _)] = system_binding_rows(&binding_seed(P)).unwrap();
    let own = PrincipalRecord {
        kind: 2,
        state_generation: 7,
        ..system_principal(PrincipalId::from_bytes(P).unwrap())
    };
    let stored = encode_system(&kp, &own).unwrap();
    kept.insert_value(kp.clone(), stored.clone());
    assert_eq!(
        seed_binding(&kept, &binding_seed(P)).unwrap(),
        SystemSeedOutcome::Written
    );
    assert_eq!(
        kept.snapshot().get(&kp),
        Some(&stored),
        "the 0x04 as stored"
    );
    assert_eq!(kept.snapshot().len(), 2);
    // DENY: a suspended principal
    let suspended = Mem::default();
    let off = PrincipalRecord {
        state: nv_stx_metadata::records::cluster_session::PRINCIPAL_SUSPENDED,
        ..system_principal(PrincipalId::from_bytes(P).unwrap())
    };
    suspended.insert_value(kp.clone(), encode_system(&kp, &off).unwrap());
    let before = suspended.snapshot();
    assert_eq!(
        seed_binding(&suspended, &binding_seed(P)).unwrap(),
        SystemSeedOutcome::Differs
    );
    assert_eq!(suspended.snapshot(), before, "nothing written");
}

// ---- the login rows -----------------------------------------------------------------------------------------------

/// The realm cluster login resolves (one per cluster).
const REALM: [u8; 16] = [0x71; 16];
const LOGIN: &str = "infra-admin";
/// The fresh credential ID a first seed writes.
const CRED: [u8; 16] = [0x25; 16];
/// The #2402 tenant root, its tenant and its credential.
const ROOT: [u8; 16] = [0xC1; 16];
const TENANT: [u8; 16] = [0x0E; 16];
const ROOT_CRED: [u8; 16] = [0xC5; 16];
/// Fixed test passwords (never logged, never printed by a passing test).
const PASSWORD: &[u8] = b"bed-seed-test-passphrase-one";
const OTHER_PASSWORD: &[u8] = b"bed-seed-test-passphrase-two";

fn realm_id() -> RealmId {
    RealmId::from_bytes(REALM).unwrap()
}

fn login_seed(password: &[u8]) -> SystemLoginSeed {
    SystemLoginSeed::new(
        realm_id(),
        LOGIN,
        CredentialId::from_bytes(CRED).unwrap(),
        password,
    )
    .unwrap()
}

fn seed_login(mem: &Mem, s: &SystemBindingSeed, l: &SystemLoginSeed) -> SystemSeedOutcome {
    block_on(seed_system_principal_in(&mut MemSeed(mem), s, Some(l))).unwrap()
}

/// The realm's `0x03` row in `state`, as T1 writes it (System, owner stamp zero).
fn plant_realm(mem: &Mem, state: u32) {
    let k = ProductRealmKey { realm_id: REALM }.key_bytes().unwrap();
    let v = encode_system(
        &k,
        &ProductRealmBody {
            realm_id: REALM.to_vec(),
            state,
        },
    )
    .unwrap();
    mem.insert_value(k, v);
}

/// The stored value of a tenant administrative `body` at `key`, owner-stamped with `tenant` (CP-019's `header_of`).
fn encode_tenant<R: Record>(key: &[u8], body: &R, tenant: [u8; 16]) -> Vec<u8> {
    let (kh, _) = validate_key(key).unwrap();
    let mut b = Vec::new();
    body.encode_body(&mut b).unwrap();
    let h = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: tenant,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: body.required_caps(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &h, &b).unwrap();
    crate::authority::decode_record::<R>(key, &v).unwrap();
    v
}

/// A tenant-home Principal `0x04` of `who` under [`TENANT`].
fn plant_tenant_principal(mem: &Mem, who: [u8; 16]) {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(TENANT), FAMILY_PRINCIPAL).unwrap();
    k.id(&who).unwrap();
    let k = k.finish().unwrap();
    let p = PrincipalRecord {
        principal_id: who.to_vec(),
        kind: 1,
        home_tenant_id: TENANT.to_vec(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 1,
    };
    mem.insert_value(k.clone(), encode_tenant(&k, &p, TENANT));
}

/// The #2402 tenant root's account the way T1 lays it out (`first_tenant::root_account_rows`): `0x05` at System naming
/// the root, its credential and its tenant home; the root's `0x04` and `0x25` under `Tenant(t)`.
fn plant_tenant_root(mem: &Mem, login: &str) {
    plant_tenant_principal(mem, ROOT);
    let kn = LoginNameKey {
        realm_id: REALM,
        login: login.as_bytes().to_vec(),
    }
    .key_bytes()
    .unwrap();
    let entry = LoginNameEntry {
        principal_id: ROOT.to_vec(),
        credential_id: ROOT_CRED.to_vec(),
        home_tenant_id: TENANT.to_vec(),
    };
    mem.insert_value(kn.clone(), encode_system(&kn, &entry).unwrap());
    let kc = LocalCredentialKey {
        home: Some(nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap()),
        principal: PrincipalId::from_bytes(ROOT).unwrap(),
        credential: CredentialId::from_bytes(ROOT_CRED).unwrap(),
    }
    .key_bytes()
    .unwrap();
    let body = LocalCredentialBody {
        credential_id: ROOT_CRED.to_vec(),
        principal_id: ROOT.to_vec(),
        realm_id: REALM.to_vec(),
        verifier: PasswordPolicy::DEFAULT
            .hash(&SecretBytes::new_password(OTHER_PASSWORD).unwrap())
            .unwrap()
            .as_str()
            .to_owned(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    };
    mem.insert_value(kc.clone(), encode_tenant(&kc, &body, TENANT));
}

/// CP-019's own account lookup (the cluster login's first read), under its lookup scope.
fn lookup(mem: &Mem, login: &str) -> Option<crate::cluster_issue::AccountFound> {
    block_on(crate::cluster_issue::account_lookup(
        mem,
        &MetadataScope::for_test_cluster_account_lookup(deadline()),
        REALM,
        login.as_bytes(),
    ))
    .unwrap()
}

fn verifies(found: &crate::cluster_issue::AccountFound, password: &[u8]) -> Verified {
    PasswordPolicy::DEFAULT.verify(
        &PhcString::from_stored(found.credential.verifier.clone()),
        &SecretBytes::submitted(password),
    )
}

/// ALLOW: with an Active realm, the seed writes the binding, the system-home `0x04`, the `0x05` and the `0x25` in one
/// transaction; CP-019's account lookup finds the account at the system home, its credential is Active at generation
/// 1 in the realm, and its verifier is the product's Argon2id PHC, which the password matches and another password
/// does not. The binding still reads back as the principal's one Active System binding. Twice with the same password:
/// `Unchanged`, nothing written.
#[test]
fn s58_j_login_the_seeded_account_is_found_by_the_cluster_lookup_and_verifies() {
    let mem = Mem::default();
    plant_realm(&mem, REALM_ACTIVE);
    let s = binding_seed(P);
    assert_eq!(
        seed_login(&mem, &s, &login_seed(PASSWORD)),
        SystemSeedOutcome::Written
    );
    assert_eq!(mem.snapshot().len(), 5, "0x03 + 0x06, 0x04, 0x05, 0x25");
    let found = lookup(&mem, LOGIN).expect("the account is found");
    assert_eq!(found.home, None, "the system home");
    assert_eq!(found.principal.principal_id, P.to_vec());
    assert!(found.principal.home_tenant_id.is_empty());
    assert_eq!(found.principal.state, PRINCIPAL_ACTIVE);
    assert_eq!(found.credential.credential_id, CRED.to_vec());
    assert_eq!(found.credential.realm_id, REALM.to_vec());
    assert_eq!(found.credential.generation, 1);
    assert_eq!(found.credential.state, CREDENTIAL_ACTIVE);
    assert!(!found.credential.must_change);
    // SEAM-14 INV-AUZ-44: the product's parameters (T1's root verifier and the login's policy), checked by text
    assert!(
        found
            .credential
            .verifier
            .starts_with("$argon2id$v=19$m=65536,t=3,p=1$"),
        "not the product's Argon2id parameters"
    );
    assert!(PhcString::from_stored(found.credential.verifier.clone()).is_policy_verifier());
    assert!(matches!(
        verifies(&found, PASSWORD),
        Verified::Match {
            needs_rehash: false
        }
    ));
    assert_eq!(verifies(&found, OTHER_PASSWORD), Verified::Mismatch);
    let facts = block_on(crate::system_authz::read_system_authz(
        &mem,
        &MetadataScope::for_test_role_binding_read(s.principal, deadline()),
        s.principal,
    ))
    .unwrap();
    let [b] = facts.bindings.as_slice() else {
        panic!("{}", facts.bindings.len())
    };
    assert_eq!(b.record.state, RoleBindingState::Active as i32);
    assert_eq!(b.record.subject, Some(Subject::PrincipalId(P.to_vec())));
    // twice, the same password: nothing written
    let before = mem.snapshot();
    assert_eq!(
        seed_login(&mem, &s, &login_seed(PASSWORD)),
        SystemSeedOutcome::Unchanged
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
}

/// DENY: the login name held by the #2402 tenant root (T1's rows, tenant home) is refused with nothing written, the
/// binding and principal rows included; so is a name an `0x05` gives another system principal. The tenant root's
/// account is untouched and still found at its tenant home. PRESERVE: another login name for the same seed is written.
#[test]
fn s58_j_login_a_name_held_by_another_principal_is_refused_and_nothing_is_written() {
    let mem = Mem::default();
    plant_realm(&mem, REALM_ACTIVE);
    plant_tenant_root(&mem, LOGIN);
    let before = mem.snapshot();
    assert_eq!(
        seed_login(&mem, &binding_seed(P), &login_seed(PASSWORD)),
        SystemSeedOutcome::Refused(SeedRefusal::LoginTaken)
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
    let root = lookup(&mem, LOGIN).expect("the tenant root's account stands");
    assert_eq!(root.principal.principal_id, ROOT.to_vec());
    assert!(root.home.is_some());
    // another system principal's 0x05 under the name
    let other = Mem::default();
    plant_realm(&other, REALM_ACTIVE);
    let rows = system_login_rows(
        PrincipalId::from_bytes([0xA2; 16]).unwrap(),
        &login_seed(PASSWORD),
        CredentialId::from_bytes([0x26; 16]).unwrap(),
        &PhcString::from_stored(
            "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
                .into(),
        ),
    )
    .unwrap();
    let [(kn, vn), _] = rows;
    other.insert_value(kn, vn);
    let before = other.snapshot();
    assert_eq!(
        seed_login(&other, &binding_seed(P), &login_seed(PASSWORD)),
        SystemSeedOutcome::Refused(SeedRefusal::LoginTaken)
    );
    assert_eq!(other.snapshot(), before, "nothing written");
    // PRESERVE: a name nobody holds, beside the tenant root's
    let free = SystemLoginSeed::new(
        realm_id(),
        "infra-admin-2",
        CredentialId::from_bytes(CRED).unwrap(),
        PASSWORD,
    )
    .unwrap();
    assert_eq!(
        seed_login(&mem, &binding_seed(P), &free),
        SystemSeedOutcome::Written
    );
    assert_eq!(lookup(&mem, "infra-admin-2").unwrap().home, None);
}

/// DENY: a re-seed with another password over the stored `0x25` is refused, nothing written, and the stored verifier
/// still matches the first password only; a `0x25` already at the fresh credential ID (no `0x05`) is refused; an `0x05`
/// of this principal whose `0x25` is gone is refused. PRESERVE: the same password again is `Unchanged`.
#[test]
fn s58_j_login_an_existing_credential_is_never_replaced() {
    let mem = Mem::default();
    plant_realm(&mem, REALM_ACTIVE);
    let s = binding_seed(P);
    assert_eq!(
        seed_login(&mem, &s, &login_seed(PASSWORD)),
        SystemSeedOutcome::Written
    );
    let before = mem.snapshot();
    assert_eq!(
        seed_login(&mem, &s, &login_seed(OTHER_PASSWORD)),
        SystemSeedOutcome::Refused(SeedRefusal::CredentialStands)
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
    let found = lookup(&mem, LOGIN).unwrap();
    assert!(matches!(verifies(&found, PASSWORD), Verified::Match { .. }));
    assert_eq!(verifies(&found, OTHER_PASSWORD), Verified::Mismatch);
    assert_eq!(
        seed_login(&mem, &s, &login_seed(PASSWORD)),
        SystemSeedOutcome::Unchanged
    );
    // a 0x25 at the fresh credential ID with no 0x05 naming it
    let stray = Mem::default();
    plant_realm(&stray, REALM_ACTIVE);
    let rows = system_login_rows(
        s.principal,
        &login_seed(PASSWORD),
        CredentialId::from_bytes(CRED).unwrap(),
        &PasswordPolicy::DEFAULT
            .hash(&SecretBytes::new_password(OTHER_PASSWORD).unwrap())
            .unwrap(),
    )
    .unwrap();
    let [_, (kc, vc)] = rows;
    stray.insert_value(kc.clone(), vc);
    let before = stray.snapshot();
    assert_eq!(
        seed_login(&stray, &s, &login_seed(PASSWORD)),
        SystemSeedOutcome::Refused(SeedRefusal::CredentialStands)
    );
    assert_eq!(stray.snapshot(), before, "nothing written");
    // an 0x05 of this principal with its 0x25 removed: every row of a full seed but the 0x25
    let full = Mem::default();
    plant_realm(&full, REALM_ACTIVE);
    assert_eq!(
        seed_login(&full, &s, &login_seed(PASSWORD)),
        SystemSeedOutcome::Written
    );
    let gone = Mem::default();
    for (k, v) in full.snapshot() {
        if k != kc {
            gone.insert_value(k, v);
        }
    }
    assert_eq!(
        gone.snapshot().len(),
        4,
        "harness: the 0x25 is the one row left out"
    );
    let before = gone.snapshot();
    assert_eq!(
        seed_login(&gone, &s, &login_seed(PASSWORD)),
        SystemSeedOutcome::Refused(SeedRefusal::AccountIncomplete)
    );
    assert_eq!(gone.snapshot(), before, "nothing written");
}

/// DENY: with no `0x03` row for the realm, or a Disabled one, the seed is refused and writes nothing (it never writes a
/// `0x03`).
#[test]
fn s58_j_login_no_active_realm_is_refused() {
    for state in [
        None,
        Some(nv_stx_metadata::records::local_account::REALM_DISABLED),
    ] {
        let mem = Mem::default();
        if let Some(st) = state {
            plant_realm(&mem, st);
        }
        let before = mem.snapshot();
        assert_eq!(
            seed_login(&mem, &binding_seed(P), &login_seed(PASSWORD)),
            SystemSeedOutcome::Refused(SeedRefusal::RealmNotActive),
            "{state:?}"
        );
        assert_eq!(mem.snapshot(), before, "nothing written");
    }
}

/// DENY (nv-stx7's condition 3): a principal ID that is a tenant-home principal's (the #2402 tenant root's) is refused,
/// with or without the login rows, nothing written. PRESERVE: a tenant principal of another ID does not block the seed.
#[test]
fn s58_j_a_tenant_principals_id_is_refused() {
    let mem = Mem::default();
    plant_realm(&mem, REALM_ACTIVE);
    plant_tenant_root(&mem, "t1-admin");
    let before = mem.snapshot();
    assert_eq!(
        seed_binding(&mem, &binding_seed(ROOT)).unwrap(),
        SystemSeedOutcome::Refused(SeedRefusal::PrincipalNotFresh)
    );
    assert_eq!(
        seed_login(&mem, &binding_seed(ROOT), &login_seed(PASSWORD)),
        SystemSeedOutcome::Refused(SeedRefusal::PrincipalNotFresh)
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
    assert_eq!(
        seed_login(&mem, &binding_seed(P), &login_seed(PASSWORD)),
        SystemSeedOutcome::Written
    );
}

/// DENY before any store: a login outside SEAM-14's grammar (upper case, never folded), a password under the product's
/// 15 bytes or not UTF-8. The seed's `Debug` shows neither the password nor the login name.
#[test]
fn s58_j_login_seed_input_rules() {
    let cred = CredentialId::from_bytes(CRED).unwrap();
    assert_eq!(
        SystemLoginSeed::new(realm_id(), "Infra-Admin", cred, PASSWORD).unwrap_err(),
        LoginSeedError::Login
    );
    assert_eq!(
        SystemLoginSeed::new(realm_id(), LOGIN, cred, b"fourteen-bytes").unwrap_err(),
        LoginSeedError::Password
    );
    assert_eq!(
        SystemLoginSeed::new(realm_id(), LOGIN, cred, &[0xFF; 20]).unwrap_err(),
        LoginSeedError::Password
    );
    assert!(SystemLoginSeed::new(realm_id(), LOGIN, cred, b"fifteen-bytes-x").is_ok());
    let shown = format!("{:?}", login_seed(PASSWORD));
    assert!(!shown.contains(LOGIN), "{shown}");
    assert!(
        !shown.contains(core::str::from_utf8(PASSWORD).unwrap()),
        "the password is shown"
    );
}

// ---- a second tenant's root (S2.9) --------------------------------------------------------------------------------

/// The second tenant, its name, its root and the root's login.
const T2: [u8; 16] = [0x2E; 16];
const T2_NAME: &str = "tenant-two";
const ROOT2: [u8; 16] = [0xD1; 16];
const T2_LOGIN: &str = "t2-root";

fn tenant_seed(tenant: [u8; 16], name: &str, root: [u8; 16]) -> TenantRootSeed {
    TenantRootSeed {
        tenant: TenantId::from_bytes(tenant).unwrap(),
        name: TenantName::parse(name).unwrap(),
        root: PrincipalId::from_bytes(root).unwrap(),
    }
}

fn root_login(login: &str) -> SystemLoginSeed {
    SystemLoginSeed::new(
        realm_id(),
        login,
        CredentialId::from_bytes(CRED).unwrap(),
        PASSWORD,
    )
    .unwrap()
}

fn seed_tenant(mem: &Mem, s: &TenantRootSeed, l: &SystemLoginSeed) -> SystemSeedOutcome {
    block_on(seed_tenant_root_in(&mut MemSeed(mem), s, l)).unwrap()
}

/// The oracle: the rows the product's own tenant create (`tenant_create::insert_tenant`, T1's write) puts for `s` into a
/// fresh store under the tenant-rows bootstrap scope after the latch, without the latch row.
fn product_tenant_rows(s: &TenantRootSeed) -> BTreeMap<Vec<u8>, Vec<u8>> {
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::id::{ClusterId, NamespaceId};
    use nv_stx_types::principal::{
        AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
    };
    let who = || PrincipalContext {
        principal: s.root,
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(s.tenant),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    };
    let mem = Mem::default();
    let latch = crate::first_tenant::BootstrapLatch {
        statement_digest: [0xD5; 32],
        tenant: s.tenant,
        namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
    };
    let boot = MetadataScope::for_test_cluster_bootstrap(who(), deadline(), commit(1));
    block_on(crate::first_tenant::claim_latch(&mem, &boot, &latch)).unwrap();
    let latched = mem.snapshot();
    let scope =
        MetadataScope::for_test_cluster_bootstrap_tenant(who(), deadline(), commit(1), s.tenant);
    let rows = tenant_create_rows(&TenantCreate {
        tenant: s.tenant,
        name: s.name.clone(),
        root: s.root,
    });
    block_on(async {
        let mut txn = mem
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .unwrap();
        let done = crate::tenant_create::insert_tenant(&mut txn, &scope, &rows)
            .await
            .unwrap();
        assert_eq!(done, crate::tenant_create::TenantInsert::Inserted);
        txn.commit(None).await.unwrap();
    });
    mem.snapshot()
        .into_iter()
        .filter(|(k, _)| !latched.contains_key(k))
        .collect()
}

/// ALLOW: beside the #2402 tenant root, the seed writes the second tenant's five rows in one transaction. Its three
/// tenant rows are byte for byte the product tenant create's (keys, owner stamps, bodies, `record_revision` 1); CP-019's
/// account lookup finds the root's account at the tenant home (the `0x05` names the root, its credential and home `t`;
/// the `0x25` stands under `Tenant(t)`), Active at generation 1 in the realm, and the password matches its verifier.
/// Twice: `Unchanged`, nothing written.
#[test]
fn s29_tenant_root_seed_writes_the_five_rows_and_the_root_is_found_at_its_tenant() {
    let mem = Mem::default();
    plant_realm(&mem, REALM_ACTIVE);
    plant_tenant_root(&mem, LOGIN);
    let before = mem.snapshot();
    let s = tenant_seed(T2, T2_NAME, ROOT2);
    assert_eq!(
        seed_tenant(&mem, &s, &root_login(T2_LOGIN)),
        SystemSeedOutcome::Written
    );
    let after = mem.snapshot();
    assert_eq!(
        after.len(),
        before.len() + 5,
        "0x01, 0x02, 0x04, 0x05, 0x25"
    );
    let oracle = product_tenant_rows(&s);
    assert_eq!(oracle.len(), 3, "insert_tenant writes three rows");
    for (k, v) in &oracle {
        assert_eq!(after.get(k), Some(v), "a tenant row is not insert_tenant's");
    }
    let found = lookup(&mem, T2_LOGIN).expect("the second root's account is found");
    assert_eq!(found.home, Some(TenantId::from_bytes(T2).unwrap()));
    assert_eq!(found.principal.principal_id, ROOT2.to_vec());
    assert_eq!(found.principal.home_tenant_id, T2.to_vec());
    assert_eq!(found.credential.credential_id, CRED.to_vec());
    assert_eq!(found.credential.realm_id, REALM.to_vec());
    assert_eq!(found.credential.generation, 1);
    assert_eq!(found.credential.state, CREDENTIAL_ACTIVE);
    let kc = LocalCredentialKey {
        home: Some(TenantId::from_bytes(T2).unwrap()),
        principal: PrincipalId::from_bytes(ROOT2).unwrap(),
        credential: CredentialId::from_bytes(CRED).unwrap(),
    }
    .key_bytes()
    .unwrap();
    assert!(after.contains_key(&kc), "the 0x25 is under the tenant home");
    assert!(matches!(verifies(&found, PASSWORD), Verified::Match { .. }));
    assert_eq!(verifies(&found, OTHER_PASSWORD), Verified::Mismatch);
    // the first tenant's root is untouched
    assert_eq!(
        lookup(&mem, LOGIN).unwrap().principal.principal_id,
        ROOT.to_vec()
    );
    // twice: a fresh credential ID in the seed, yet the stored 0x05's is reused and nothing is written
    let again = SystemLoginSeed::new(
        realm_id(),
        T2_LOGIN,
        CredentialId::from_bytes([0x27; 16]).unwrap(),
        PASSWORD,
    )
    .unwrap();
    assert_eq!(seed_tenant(&mem, &s, &again), SystemSeedOutcome::Unchanged);
    assert_eq!(mem.snapshot(), after, "nothing written");
}

/// DENY (each writes nothing at all): the root's login name held by the first tenant's root; the tenant name held by
/// another tenant (its `0x02` names the first tenant); the first tenant's root ID as the second tenant's root.
#[test]
fn s29_tenant_root_seed_refuses_a_taken_login_name_or_root() {
    let mem = Mem::default();
    plant_realm(&mem, REALM_ACTIVE);
    plant_tenant_root(&mem, LOGIN);
    let [_, (kn, vn), _] = tenant_rows(&tenant_seed(TENANT, "tenant-one", ROOT)).unwrap();
    mem.insert_value(kn, vn);
    let before = mem.snapshot();
    for (why, s, login, refusal) in [
        (
            "the first root's login",
            tenant_seed(T2, T2_NAME, ROOT2),
            LOGIN,
            SeedRefusal::LoginTaken,
        ),
        (
            "the first tenant's name",
            tenant_seed(T2, "tenant-one", ROOT2),
            T2_LOGIN,
            SeedRefusal::TenantNameTaken,
        ),
        (
            "the first tenant's root",
            tenant_seed(T2, T2_NAME, ROOT),
            T2_LOGIN,
            SeedRefusal::PrincipalNotFresh,
        ),
    ] {
        assert_eq!(
            seed_tenant(&mem, &s, &root_login(login)),
            SystemSeedOutcome::Refused(refusal),
            "{why}"
        );
        assert_eq!(mem.snapshot(), before, "{why}: nothing written");
    }
}
