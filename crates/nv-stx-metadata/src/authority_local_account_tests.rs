//! S1.18 issuer codecs: the local account keys and `Record` impls (PrincipalByLoginName `0x05`, LocalCredential `0x25`,
//! ProductRealm `0x03`).
//!
//! - The key bytes are pinned by hand (the independent oracle) and accepted by the generated family registry
//!   (`families::validate_key`, from the seam document's §3.4.6 rows); the login-name key round-trips, keeps the raw
//!   order and never lets one login be a prefix of another.
//! - The scope gate, both halves (INV-MD-02): only the tenant-rows `ClusterBootstrap` scope builds these keys, and the
//!   credential key only under its own latched tenant; every other scope is `MD_SCOPE_VIOLATION`.
//! - The key checks on decode, both halves (R9, INV-MD-05/-38): a realm body under another realm's key, a credential
//!   body under another principal's or credential's key, and a login-name body under a key of another form are refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::time::{Duration, Instant};

use nv_stx_errors::ErrorCode;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::ClusterId;
use nv_stx_types::principal::{AuthorityScope, CredentialRef, PrincipalHome, PrincipalKind};

use super::*;
use crate::families::validate_key;
use crate::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, ProductRealmBody, REALM_ACTIVE,
};

const REALM: [u8; 16] = [0x71; 16];
const TENANT: [u8; 16] = [0x61; 16];

/// The pinned PrincipalByLoginName key of realm `71…71`, login `root`: `01 20 00 05 ‖ realm ‖ 72 6f 6f 74 ‖ 00 01`.
const ROOT_KEY: [u8; 26] = [
    0x01, 0x20, 0x00, 0x05, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71,
    0x71, 0x71, 0x71, 0x71, 0x72, 0x6f, 0x6f, 0x74, 0x00, 0x01,
];

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}

fn tenant() -> TenantId {
    TenantId::from_bytes(TENANT).unwrap()
}

fn principal_id() -> PrincipalId {
    PrincipalId::from_bytes([0xA1; 16]).unwrap()
}

fn credential_id() -> CredentialId {
    CredentialId::from_bytes([0xC1; 16]).unwrap()
}

fn bootstrap() -> MetadataScope {
    let principal = PrincipalContext {
        principal: PrincipalId::from_bytes([6; 16]).unwrap(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tenant()),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    };
    MetadataScope::for_test_cluster_bootstrap(
        principal,
        deadline(),
        CommitId::from_bytes([0xB1; 16]).unwrap(),
    )
}

/// P9 9b-3's tenant-rows scope: the bootstrap scope carrying its latched tenant (built here as 9b-3's grant builds it).
fn tenant_rows(t: TenantId) -> MetadataScope {
    MetadataScope {
        tenant: Some(t),
        ..bootstrap()
    }
}

fn login_key(login: &[u8]) -> LoginNameKey {
    LoginNameKey {
        realm_id: REALM,
        login: login.to_vec(),
    }
}

fn credential_key(home: Option<TenantId>) -> LocalCredentialKey {
    LocalCredentialKey {
        home,
        principal: principal_id(),
        credential: credential_id(),
    }
}

fn code(e: &MdError) -> ErrorCode {
    e.code()
}

/// The key bytes are pinned by hand and accepted by the generated registry for each family.
#[test]
fn s118_local_account_key_bytes_are_pinned() {
    let k = login_key(b"root").key_bytes().unwrap();
    assert_eq!(k, ROOT_KEY);
    let (h, f) = validate_key(&k).unwrap();
    assert_eq!((h.family, f.name), (0x05, "PrincipalByLoginName"));

    let k = ProductRealmKey { realm_id: REALM }.key_bytes().unwrap();
    let mut want = vec![0x01, 0x20, 0x00, 0x03];
    want.extend(REALM);
    assert_eq!(k, want);
    assert_eq!(validate_key(&k).unwrap().1.name, "ProductRealm");

    let k = credential_key(Some(tenant())).key_bytes().unwrap();
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend(TENANT);
    want.push(0x25);
    want.extend([0xA1; 16]);
    want.extend([0xC1; 16]);
    assert_eq!(k, want);
    assert_eq!(validate_key(&k).unwrap().1.name, "LocalCredential");
    let k = credential_key(None).key_bytes().unwrap();
    assert_eq!(&k[..4], &[0x01, 0x20, 0x00, 0x25]);
    assert_eq!(validate_key(&k).unwrap().1.name, "LocalCredential");
}

/// PRESERVE: the login-name key round-trips (a 0x00 byte included, escaped by the codec), sorts as its raw logins
/// sort, shares its realm's prefix, and no login's key is a prefix of a longer login's. DENY: an empty login or an
/// all-zero realm never forms a key, and `decode` refuses another family, a tenant-scope key, trailing bytes, an
/// unterminated login and an empty login. The `Debug` form shows no login byte.
#[test]
fn s118_login_name_key_round_trips_and_keeps_order() {
    let logins: [&[u8]; 6] = [b"a", b"r", b"root", b"root.2", b"root2", b"ro\x00ot"];
    let mut keys = Vec::new();
    for l in logins {
        let k = login_key(l).key_bytes().unwrap();
        assert_eq!(LoginNameKey::decode(&k).unwrap(), login_key(l));
        assert!(k.starts_with(&ROOT_KEY[..20]), "realm prefix");
        keys.push((l.to_vec(), k));
    }
    for (a, ka) in &keys {
        for (b, kb) in &keys {
            assert_eq!(a.cmp(b), ka.cmp(kb), "order");
            if a != b {
                assert!(
                    !kb.starts_with(ka),
                    "one login's key is a prefix of another's"
                );
            }
        }
    }
    let other = LoginNameKey {
        realm_id: [0x72; 16],
        login: b"root".to_vec(),
    };
    assert!(!other.key_bytes().unwrap().starts_with(&ROOT_KEY[..20]));

    for bad in [
        login_key(b""),
        LoginNameKey {
            realm_id: [0; 16],
            login: b"root".to_vec(),
        },
    ] {
        assert_eq!(code(&bad.key_bytes().unwrap_err()), md::MD_KEY_MALFORMED);
    }
    let mut family = ROOT_KEY.to_vec();
    family[3] = 0x03;
    let mut tenant_scope = vec![0x01, 0x20, 0x01];
    tenant_scope.extend(TENANT);
    tenant_scope.extend(&ROOT_KEY[3..]);
    let mut trailing = ROOT_KEY.to_vec();
    trailing.push(0x00);
    let unterminated = ROOT_KEY[..24].to_vec();
    let mut empty = ROOT_KEY[..20].to_vec();
    empty.extend([0x00, 0x01]);
    for bad in [family, tenant_scope, trailing, unterminated, empty] {
        assert_eq!(
            code(&LoginNameKey::decode(&bad).unwrap_err()),
            md::MD_KEY_MALFORMED,
            "{bad:02x?}"
        );
    }
    let shown = format!("{:?}", login_key(b"secretlogin"));
    assert!(!shown.contains("secretlogin") && shown.contains("login_len: 11"));
}

/// ALLOW: the tenant-rows bootstrap scope builds each key, exactly its key bytes, and the credential key under its
/// own latched tenant. (S4.2-D) The bootstrap scope with no latched tenant (the system-root step's) builds the realm
/// and login keys and the credential key at the System home only. DENY: the cluster session read scope and a
/// namespace profile scope build none; the credential key is refused under another tenant or the System home for the
/// tenant-rows scope, and under any tenant for the system-root step's scope.
#[test]
fn s118_only_the_tenant_rows_scope_builds_a_local_account_key() {
    let rows = tenant_rows(tenant());
    let realm = ProductRealmKey { realm_id: REALM };
    let login = login_key(b"root");
    let cred = credential_key(Some(tenant()));
    assert_eq!(realm.encode(&rows).unwrap(), realm.key_bytes().unwrap());
    assert_eq!(login.encode(&rows).unwrap(), ROOT_KEY);
    assert_eq!(cred.encode(&rows).unwrap(), cred.key_bytes().unwrap());

    // (S4.2-D) the system-root step: the realm, the login and the System-home credential, never a tenant's
    let root_step = bootstrap();
    assert_eq!(
        realm.encode(&root_step).unwrap(),
        realm.key_bytes().unwrap()
    );
    assert_eq!(login.encode(&root_step).unwrap(), ROOT_KEY);
    let system_cred = credential_key(None);
    assert_eq!(
        system_cred.encode(&root_step).unwrap(),
        system_cred.key_bytes().unwrap()
    );
    for t in [tenant(), TenantId::from_bytes([0x62; 16]).unwrap()] {
        assert_eq!(
            code(&credential_key(Some(t)).encode(&root_step).unwrap_err()),
            md::MD_SCOPE_VIOLATION
        );
    }

    let others = [
        MetadataScope::for_test_cluster_session_read(deadline()),
        MetadataScope::for_test_namespace_profile(
            tenant(),
            NamespaceId::from_bytes([0x0B; 16]).unwrap(),
            CommitId::from_bytes([0xB1; 16]).unwrap(),
            deadline(),
        ),
    ];
    for s in &others {
        for e in [
            realm.encode(s).unwrap_err(),
            login.encode(s).unwrap_err(),
            cred.encode(s).unwrap_err(),
        ] {
            assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "{:?}", s.purpose());
        }
    }
    let foreign = TenantId::from_bytes([0x62; 16]).unwrap();
    for k in [credential_key(Some(foreign)), credential_key(None)] {
        assert_eq!(code(&k.encode(&rows).unwrap_err()), md::MD_SCOPE_VIOLATION);
    }
    assert_eq!(
        code(&cred.encode(&tenant_rows(foreign)).unwrap_err()),
        md::MD_SCOPE_VIOLATION
    );
}

/// The `Record` impls: domain, family and schema id; a body round-trips through the trait and a newer schema version
/// is `MD_SCHEMA_TOO_NEW`. R9 both halves: each body owns its own key and refuses another's.
#[test]
fn s118_local_account_records_are_key_checked() {
    let rows = tenant_rows(tenant());
    let realm = ProductRealmBody {
        realm_id: REALM.to_vec(),
        state: REALM_ACTIVE,
    };
    let entry = LoginNameEntry {
        principal_id: vec![0xA1; 16],
        credential_id: vec![0xC1; 16],
        home_tenant_id: TENANT.to_vec(),
    };
    let cred = LocalCredentialBody {
        credential_id: vec![0xC1; 16],
        principal_id: vec![0xA1; 16],
        realm_id: REALM.to_vec(),
        verifier: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA".to_owned(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    };
    assert_eq!(
        (
            <ProductRealmBody as Record>::DOMAIN,
            <ProductRealmBody as Record>::FAMILY,
            <ProductRealmBody as Record>::SCHEMA_ID
        ),
        (DomainClass::Administrative, 0x03, 0x0338)
    );
    assert_eq!(
        (
            <LoginNameEntry as Record>::DOMAIN,
            <LoginNameEntry as Record>::FAMILY,
            <LoginNameEntry as Record>::SCHEMA_ID
        ),
        (DomainClass::Administrative, 0x05, 0x0336)
    );
    assert_eq!(
        (
            <LocalCredentialBody as Record>::DOMAIN,
            <LocalCredentialBody as Record>::FAMILY,
            <LocalCredentialBody as Record>::SCHEMA_ID
        ),
        (DomainClass::Administrative, 0x25, 0x0337)
    );

    let mut b = Vec::new();
    Record::encode_body(&cred, &mut b).unwrap();
    assert_eq!(
        <LocalCredentialBody as Record>::decode_body(&b, 1).unwrap(),
        cred
    );
    assert_eq!(
        code(&<LocalCredentialBody as Record>::decode_body(&b, 2).unwrap_err()),
        md::MD_SCHEMA_TOO_NEW
    );
    let mut b = Vec::new();
    Record::encode_body(&entry, &mut b).unwrap();
    assert_eq!(
        <LoginNameEntry as Record>::decode_body(&b, 1).unwrap(),
        entry
    );
    let mut b = Vec::new();
    Record::encode_body(&realm, &mut b).unwrap();
    assert_eq!(
        <ProductRealmBody as Record>::decode_body(&b, 1).unwrap(),
        realm
    );

    // ProductRealm: self_key is its own key; another realm's body under this key is not
    let key = ProductRealmKey { realm_id: REALM }.encode(&rows).unwrap();
    assert_eq!(
        realm.self_key().unwrap().unwrap().encode(&rows).unwrap(),
        key
    );
    let other = ProductRealmBody {
        realm_id: vec![0x72; 16],
        ..realm.clone()
    };
    assert_ne!(
        other.self_key().unwrap().unwrap().encode(&rows).unwrap(),
        key
    );

    // LocalCredential: owns its (principal, credential) key under any home; not another principal's or credential's,
    // and not a key of another family
    let own = credential_key(Some(tenant())).key_bytes().unwrap();
    assert!(cred.owns_key(&own).unwrap());
    assert!(
        cred.owns_key(&credential_key(None).key_bytes().unwrap())
            .unwrap()
    );
    let mut other_principal = credential_key(Some(tenant()));
    other_principal.principal = PrincipalId::from_bytes([0xA2; 16]).unwrap();
    let mut other_credential = credential_key(Some(tenant()));
    other_credential.credential = CredentialId::from_bytes([0xC2; 16]).unwrap();
    for k in [other_principal, other_credential] {
        assert!(!cred.owns_key(&k.key_bytes().unwrap()).unwrap());
    }
    let principal_row = PrincipalKey {
        home: Some(tenant()),
        principal: principal_id(),
    }
    .encode(&MetadataScope::for_test_cluster_session_read(deadline()))
    .unwrap();
    assert!(!cred.owns_key(&principal_row).unwrap());
    assert!(cred.self_key().unwrap().is_none());

    // LoginNameEntry: owns a System 0x05 key; not a tenant-scope one or one of another family
    assert!(entry.owns_key(&ROOT_KEY).unwrap());
    let mut tenant_scope = vec![0x01, 0x20, 0x01];
    tenant_scope.extend(TENANT);
    tenant_scope.extend(&ROOT_KEY[3..]);
    assert!(!entry.owns_key(&tenant_scope).unwrap());
    assert!(!entry.owns_key(&key).unwrap());
    assert!(entry.self_key().unwrap().is_none());
}
