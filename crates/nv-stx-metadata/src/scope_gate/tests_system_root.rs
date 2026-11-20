//! (S4.2-D; the SEAM-03 owner's widening for the XO's and nv-stx7's rulings of 18 November 2026) The `ClusterBootstrap`
//! scope with no latched tenant (the latch's own scope, which the system-root step T1s runs under) against the
//! tenant-rows scope (a latched tenant). Every ALLOW is paired with the DENY a forged header, an overwrite, a delete,
//! a write of the realm, or the other bootstrap scope gets. Keys are written out from their layout where a forgery is
//! the point (never derived from the gate).

use super::*;
use crate::authority::{
    FAMILY_SYSTEM_ROOT, LocalCredentialKey, LoginNameKey, PrincipalKey, ProductRealmKey,
    SystemRootKey,
};
use crate::key::{AdminScope, KeyBuf};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, ProductRealmBody, REALM_ACTIVE,
};
use crate::records::system_root::SystemRoot;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ClusterId, CommitId, CredentialId, PrincipalId, TenantId};
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};

const ROOT: [u8; 16] = [0x5E; 16];
const CRED: [u8; 16] = [0x5F; 16];
const REALM: [u8; 16] = [0xB4; 16];
const T: [u8; 16] = [0x0A; 16];

fn ctx() -> PrincipalContext {
    PrincipalContext {
        principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(TenantId::from_bytes(T).unwrap()),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    }
}
/// The latch scope, with no tenant: the system-root step's.
fn root_step() -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap(
        ctx(),
        deadline(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
    )
}
/// The tenant-rows scope, latched tenant `T`.
fn tenant_rows() -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap_tenant(
        ctx(),
        deadline(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
        TenantId::from_bytes(T).unwrap(),
    )
}
fn admin_key(admin: AdminScope, family: u8, tail: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(admin, family)
        .unwrap()
        .finish()
        .unwrap();
    k.extend_from_slice(tail);
    k
}
fn principal_row(home: &[u8]) -> PrincipalRecord {
    PrincipalRecord {
        principal_id: ROOT.to_vec(),
        kind: 1,
        home_tenant_id: home.to_vec(),
        state: 1,
        state_generation: 1,
    }
}
fn credential_row() -> LocalCredentialBody {
    LocalCredentialBody {
        credential_id: CRED.to_vec(),
        principal_id: ROOT.to_vec(),
        realm_id: REALM.to_vec(),
        verifier: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA".into(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    }
}
fn login_row() -> LoginNameEntry {
    LoginNameEntry {
        principal_id: ROOT.to_vec(),
        credential_id: CRED.to_vec(),
        home_tenant_id: Vec::new(),
    }
}
fn root_row() -> SystemRoot {
    SystemRoot {
        principal_id: ROOT.to_vec(),
        credential_id: CRED.to_vec(),
        statement_digest: vec![0xD5; 32],
        commit_id: vec![0xC1; 16],
    }
}

/// ALLOW (the system-root step): get and insert-if-absent of the root's system-home `0x04` (`01 20 00 04 ‖ root`), its
/// system-home `0x25`, its `0x05` and the SystemRoot `0x2D` (exactly `01 20 00 2D`); a get of the realm `0x03`.
/// DENY on the same gate: an overwrite or compare-and-set of each, a delete of each, any write of the realm, a scan.
#[test]
fn s42d_the_root_step_inserts_the_system_roots_rows_under_the_system_header() {
    let s = root_step();
    let mut g = ScopeGate::new(&s).unwrap();
    let pid = PrincipalId::from_bytes(ROOT).unwrap();
    let k04 = PrincipalKey {
        home: None,
        principal: pid,
    }
    .encode(&s)
    .unwrap();
    assert_eq!(k04, admin_key(AdminScope::System, 0x04, &ROOT));
    let k25 = LocalCredentialKey {
        home: None,
        principal: pid,
        credential: CredentialId::from_bytes(CRED).unwrap(),
    }
    .encode(&s)
    .unwrap();
    let mut tail = ROOT.to_vec();
    tail.extend(CRED);
    assert_eq!(k25, admin_key(AdminScope::System, 0x25, &tail));
    let k05 = LoginNameKey {
        realm_id: REALM,
        login: b"acme-admin.system".to_vec(),
    }
    .encode(&s)
    .unwrap();
    assert!(k05.starts_with(&[0x01, 0x20, 0x00, 0x05]));
    let k2d = SystemRootKey.encode(&s).unwrap();
    assert_eq!(k2d, vec![0x01, 0x20, 0x00, FAMILY_SYSTEM_ROOT]);
    let k03 = ProductRealmKey { realm_id: REALM }.encode(&s).unwrap();

    g.get::<PrincipalRecord>(&k04).unwrap();
    g.get::<LocalCredentialBody>(&k25).unwrap();
    g.get::<LoginNameEntry>(&k05).unwrap();
    g.get::<SystemRoot>(&k2d).unwrap();
    g.get::<ProductRealmBody>(&k03).unwrap();
    g.put(&k04, &principal_row(&[]), Some(None)).unwrap();
    g.put(&k25, &credential_row(), Some(None)).unwrap();
    g.put(&k05, &login_row(), Some(None)).unwrap();
    g.put(&k2d, &root_row(), Some(None)).unwrap();

    for exp in [None, Some(Some(1))] {
        scope_violation(g.put(&k04, &principal_row(&[]), exp), "a 0x04 overwrite");
        scope_violation(g.put(&k25, &credential_row(), exp), "a 0x25 overwrite");
        scope_violation(g.put(&k05, &login_row(), exp), "a 0x05 overwrite");
        scope_violation(g.put(&k2d, &root_row(), exp), "a 0x2D overwrite");
    }
    scope_violation(g.delete::<PrincipalRecord>(&k04), "a 0x04 delete");
    scope_violation(g.delete::<LocalCredentialBody>(&k25), "a 0x25 delete");
    scope_violation(g.delete::<LoginNameEntry>(&k05), "a 0x05 delete");
    scope_violation(g.delete::<SystemRoot>(&k2d), "a 0x2D delete");
    let realm = ProductRealmBody {
        realm_id: REALM.to_vec(),
        state: REALM_ACTIVE,
    };
    for exp in [Some(None), None, Some(Some(1))] {
        scope_violation(g.put(&k03, &realm, exp), "a 0x03 write by the root step");
    }
    scope_violation(g.scan(FAMILY_SYSTEM_ROOT), "a 0x2D scan");
    scope_violation(g.scan(0x04), "a 0x04 scan");
}

/// DENY (the latch-only scope cannot write a TENANT `0x04`): under the system-root step's scope a Principal, a
/// credential or a TenantRecord under a tenant header (the latched tenant's or another's) is refused, as is a `0x2D`
/// forged under a tenant header; the key encoders refuse a tenant-home `0x04`/`0x25`. ALLOW on the same gate: the
/// system-home `0x04` insert.
#[test]
fn s42d_the_root_step_cannot_write_a_tenant_principal() {
    let s = root_step();
    let mut g = ScopeGate::new(&s).unwrap();
    let pid = PrincipalId::from_bytes(ROOT).unwrap();
    for t in [T, [0x0C; 16]] {
        let k04t = admin_key(AdminScope::Tenant(t), 0x04, &ROOT);
        scope_violation(g.get::<PrincipalRecord>(&k04t), "a tenant 0x04 read");
        scope_violation(
            g.put(&k04t, &principal_row(&t), Some(None)),
            "a tenant 0x04 insert",
        );
        let mut tail = ROOT.to_vec();
        tail.extend(CRED);
        let k25t = admin_key(AdminScope::Tenant(t), 0x25, &tail);
        scope_violation(
            g.put(&k25t, &credential_row(), Some(None)),
            "a tenant 0x25 insert",
        );
        let k01t = admin_key(AdminScope::Tenant(t), 0x01, &[]);
        scope_violation(g.get::<TenantRecord>(&k01t), "a tenant 0x01 read");
        let k2dt = admin_key(AdminScope::Tenant(t), FAMILY_SYSTEM_ROOT, &[]);
        scope_violation(g.get::<SystemRoot>(&k2dt), "a 0x2D under a tenant header");
        let tenant = TenantId::from_bytes(t).unwrap();
        scope_violation(
            PrincipalKey {
                home: Some(tenant),
                principal: pid,
            }
            .encode(&s)
            .map(|_| ()),
            "a tenant-home 0x04 key",
        );
        scope_violation(
            LocalCredentialKey {
                home: Some(tenant),
                principal: pid,
                credential: CredentialId::from_bytes(CRED).unwrap(),
            }
            .encode(&s)
            .map(|_| ()),
            "a tenant-home 0x25 key",
        );
    }
    // the TenantNameIndex 0x02 stays the tenant-rows scope's
    let mut k02 = KeyBuf::administrative(AdminScope::System, 0x02).unwrap();
    k02.esc(b"acme");
    let k02 = k02.finish().unwrap();
    scope_violation(
        g.get::<crate::records::tenant_name_index::TenantNameIndex>(&k02),
        "a 0x02 read by the root step",
    );
    // PRESERVE
    let k04 = admin_key(AdminScope::System, 0x04, &ROOT);
    g.put(&k04, &principal_row(&[]), Some(None)).unwrap();
}

/// DENY (the tenant scope cannot write a system `0x04`): under the tenant-rows scope a system-home `0x04` or `0x25`
/// (key encoders and forged keys alike) and the SystemRoot `0x2D` (its encoder and a forged `01 20 00 2D`) are
/// refused. ALLOW on the same gate: the latched tenant's root `0x04` insert.
#[test]
fn s42d_the_tenant_rows_scope_cannot_write_a_system_principal_or_the_root_record() {
    let s = tenant_rows();
    let mut g = ScopeGate::new(&s).unwrap();
    let pid = PrincipalId::from_bytes(ROOT).unwrap();
    scope_violation(
        PrincipalKey {
            home: None,
            principal: pid,
        }
        .encode(&s)
        .map(|_| ()),
        "a system-home 0x04 key",
    );
    scope_violation(
        LocalCredentialKey {
            home: None,
            principal: pid,
            credential: CredentialId::from_bytes(CRED).unwrap(),
        }
        .encode(&s)
        .map(|_| ()),
        "a system-home 0x25 key",
    );
    scope_violation(SystemRootKey.encode(&s).map(|_| ()), "the 0x2D key");
    let k04s = admin_key(AdminScope::System, 0x04, &ROOT);
    scope_violation(g.get::<PrincipalRecord>(&k04s), "a system 0x04 read");
    scope_violation(
        g.put(&k04s, &principal_row(&[]), Some(None)),
        "a system 0x04 insert",
    );
    let mut tail = ROOT.to_vec();
    tail.extend(CRED);
    let k25s = admin_key(AdminScope::System, 0x25, &tail);
    scope_violation(
        g.put(&k25s, &credential_row(), Some(None)),
        "a system 0x25 insert",
    );
    let k2d = admin_key(AdminScope::System, FAMILY_SYSTEM_ROOT, &[]);
    scope_violation(g.get::<SystemRoot>(&k2d), "a 0x2D read");
    scope_violation(g.put(&k2d, &root_row(), Some(None)), "a 0x2D insert");
    // PRESERVE
    let k04t = admin_key(AdminScope::Tenant(T), 0x04, &ROOT);
    g.put(&k04t, &principal_row(&T), Some(None)).unwrap();
}

/// DENY: no other purpose builds the `0x2D` key or reaches `01 20 00 2D` through a restricted gate (the System grant,
/// the role-binding read, the account lookup, the session read). ALLOW: the system-root step's scope.
#[test]
fn s42d_only_the_root_step_reaches_the_root_record() {
    let pid = PrincipalId::from_bytes(ROOT).unwrap();
    let others = [
        MetadataScope::for_test_system_role_binding_admin(
            pid,
            PrincipalId::from_bytes([0x52; 16]).unwrap(),
            CommitId::from_bytes([0xC2; 16]).unwrap(),
            deadline(),
        ),
        MetadataScope::for_test_role_binding_read(pid, deadline()),
        MetadataScope::for_test_cluster_account_lookup(deadline()),
        MetadataScope::for_test_cluster_session_read(deadline()),
        scope(ScopePurpose::ObjectIo, 2),
    ];
    let k2d = admin_key(AdminScope::System, FAMILY_SYSTEM_ROOT, &[]);
    for s in &others {
        let what = format!("{:?}", s.purpose());
        scope_violation(SystemRootKey.encode(s).map(|_| ()), &what);
        let g = ScopeGate::new(s).unwrap();
        if g.restricted() {
            scope_violation(g.get::<SystemRoot>(&k2d), &what);
        }
    }
    assert_eq!(SystemRootKey.encode(&root_step()).unwrap(), k2d);
}
