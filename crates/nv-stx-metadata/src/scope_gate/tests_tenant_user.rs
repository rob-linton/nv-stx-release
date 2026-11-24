//! (S3.6 slice 2; SEAM-03 owner nv-stx's ruling Q3 of 20 November 2026) The one `PrincipalAdmin` arm: the grant-built
//! scope of `POST /v1/tenants/{tenant_id}/users` reaches its own namespace's NamespaceFence `0x0F` by one exact point
//! get and nothing else of the family, and the S3 CreatePrincipal context (the same purpose) still passes every row it
//! writes. Keys are written out from their layout where a forgery is the point (never derived from the gate).

use super::*;
use crate::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, IngressWriteFacts, NamespaceFenceKey,
    OP_CREATE_PRINCIPAL, PrincipalMirrorKey, RoleBindingKey, S3CredentialByIdKey, S3CredentialKey,
    ScopedRange,
};
use crate::key::{AdminScope, KeyBuf, ScopeHeader};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::credential::S3CredentialBody;
use crate::records::namespace_fence::NamespaceFence;
use crate::records::policy_state::S3CredentialById;
use crate::records::principal_mirror::PrincipalMirror;
use crate::records::role_binding::RoleBinding;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{CommitId, PrincipalId, RoleBindingId};

const ACTOR: [u8; 16] = [0xA1; 16];
/// Not the slice-1 read tests' 0xB6 nor the ingress write's 0xB8.
const BINDING: [u8; 16] = [0xB9; 16];

/// The System allow the grant was minted from: the actor, its state generation, the deciding binding and its revision.
fn allow() -> IngressWriteFacts {
    IngressWriteFacts {
        principal: PrincipalId::from_bytes(ACTOR).unwrap(),
        principal_state_generation: 3,
        binding: RoleBindingId::from_bytes(BINDING).unwrap(),
        binding_revision: 2,
    }
}

/// (S3.6 MAJOR) The principal a create-user grant names: the one whose tenant-home `0x04` its scope may insert.
const NEW_USER: [u8; 16] = [0x62; 16];

fn user_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_tenant_user_create(
        NamespaceScope {
            tenant: tenant(),
            namespace: ns(n),
        },
        allow(),
        PrincipalId::from_bytes(NEW_USER).unwrap(),
        CommitId::from_bytes([0xC3; 16]).unwrap(),
        deadline(),
    )
}

/// A Principal `0x04` key written out from its layout: `home` `None` is the system home.
fn principal_at(home: Option<[u8; 16]>, principal: [u8; 16]) -> Vec<u8> {
    let scope = match home {
        None => AdminScope::System,
        Some(t) => AdminScope::Tenant(t),
    };
    let mut k = KeyBuf::administrative(scope, 0x04).unwrap();
    k.id(&principal).unwrap();
    k.finish().unwrap()
}

/// A RoleBinding `0x06` key written out from its layout.
fn binding_at(scope: AdminScope, binding: [u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x06).unwrap();
    k.id(&binding).unwrap();
    k.finish().unwrap()
}

/// The S3 CreatePrincipal scope's shape (a `PrincipalAdmin` scope carrying `OP_CREATE_PRINCIPAL`), as CP-019's tests
/// forge it.
fn op55_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_operation(
        ScopePurpose::PrincipalAdmin,
        Some(OP_CREATE_PRINCIPAL),
        tenant(),
        ns(n),
        deadline(),
    )
}

/// The `0x0F` key of namespace `n` of [`tenant`], written out: the namespace header and the family byte.
fn fence_key(n: u8) -> Vec<u8> {
    let mut k = ScopeHeader::namespace(tenant().as_bytes(), ns(n).as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();
    k.push(FAMILY_NAMESPACE_FENCE);
    k
}

/// ALLOW: the grant-built scope's point get of its own namespace's `0x0F` (built by the codec and written out, the same
/// bytes), and its CreatePrincipal rows (mirror, `0x08`, `0x45`, each insert-if-absent). DENY: the `0x0F` key with a
/// trailing byte, another namespace's `0x0F`, a `0x0F` range read, insert, overwrite and delete. PRESERVE: the S3
/// CreatePrincipal context passes the same arm and every row it writes, and reaches no other `0x0F` operation either.
#[test]
fn s36u_the_principal_admin_arm_reads_only_the_grants_own_namespace_record() {
    let s = user_scope(2);
    assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
    assert_eq!(s.operation(), Some(OP_CREATE_PRINCIPAL));
    let own = NamespaceFenceKey.encode(&s).unwrap();
    assert_eq!(own, fence_key(2));
    for scope in [user_scope(2), op55_scope(2)] {
        let mut g = ScopeGate::new(&scope).unwrap();
        g.get::<NamespaceFence>(&own).unwrap();
        // DENY: a forged key with a trailing byte, another namespace's record
        let mut longer = own.clone();
        longer.push(0);
        scope_violation(g.get::<NamespaceFence>(&longer), "0x0F with a tail");
        scope_violation(
            g.get::<NamespaceFence>(&fence_key(3)),
            "another namespace's 0x0F",
        );
        // DENY: no range read, write or delete of the family
        scope_violation(g.scan_of::<NamespaceFence>(), "0x0F scan");
        scope_violation(
            g.scan_range::<NamespaceFence>(&crate::key::KeyRange {
                start: own.clone(),
                end: crate::key::strinc(&own).unwrap(),
            }),
            "0x0F range",
        );
        let f = NamespaceFence::active(1);
        scope_violation(g.put(&own, &f, Some(None)), "0x0F insert");
        scope_violation(g.put(&own, &f, None), "0x0F put");
        scope_violation(g.delete::<NamespaceFence>(&own), "0x0F delete");
        // PRESERVE: the CreatePrincipal rows stay admitted, insert-if-absent
        let p = PrincipalId::from_bytes([0x61; 16]).unwrap();
        let mirror = PrincipalMirrorKey { principal: p }.encode(&scope).unwrap();
        g.put(&mirror, &PrincipalMirror::default(), Some(None))
            .unwrap();
        let akid = S3CredentialKey {
            access_key_id: b"NXPPPPPPPPPPPPPPPPPP".to_vec(),
        }
        .encode(&scope)
        .unwrap();
        g.put(&akid, &S3CredentialBody::default(), Some(None))
            .unwrap();
        let by_id = S3CredentialByIdKey {
            credential: nv_stx_types::id::CredentialId::from_bytes([0x71; 16]).unwrap(),
        }
        .encode(&scope)
        .unwrap();
        g.put(&by_id, &S3CredentialById::default(), Some(None))
            .unwrap();
    }
    // PRESERVE: another purpose's 0x0F reach is unchanged (an ObjectIo scope still reads and writes it)
    let o = scope(ScopePurpose::ObjectIo, 2);
    let mut g = ScopeGate::new(&o).unwrap();
    g.get::<NamespaceFence>(&own).unwrap();
    g.scan_of::<NamespaceFence>().unwrap();
    g.put(&own, &NamespaceFence::active(1), None).unwrap();
}

/// The grant-built scope's other fields: self-marked with the grant's CommitId, the grant's actor its one `0x0B`
/// actor, no principal context, the tenant and namespace of the grant.
#[test]
fn s36u_the_grant_built_scope_carries_the_grants_tenant_namespace_actor_and_commit() {
    let s = user_scope(4);
    assert_eq!(s.tenant_id(), Some(tenant()));
    assert_eq!(s.namespace_id(), Some(ns(4)));
    assert_eq!(
        s.profile_actor(),
        Some(&PrincipalId::from_bytes([0xA1; 16]).unwrap())
    );
    assert_eq!(
        s.self_marked_commit(),
        Some(&CommitId::from_bytes([0xC3; 16]).unwrap())
    );
    assert!(s.principal().is_none());
    // the S3 context's scope names no actor and no commit of its own
    let o = op55_scope(4);
    assert!(o.profile_actor().is_none() && o.self_marked_commit().is_none());
    // (the M2 re-check) the grant's allow rides on its scope; the S3 context's carries none
    assert_eq!(s.tenant_user_allow(), Some(&allow()));
    assert!(o.tenant_user_allow().is_none());
}

/// (S3.6 slice 2, the M2 re-check; SEAM-03 owner nv-stx's ruling (2) and test (5d)) The two allow arms. ALLOW: the
/// grant-built scope point-gets exactly its allow's actor's system-home `0x04` and the deciding System `0x06` (the codec
/// builds exactly the written-out keys). DENY under this purpose: another principal's `0x04` (by gate and by codec), the
/// actor under a tenant home, another System binding (by gate and by codec), the binding under a tenant's header, a
/// range read of either family, and any write or delete of either row. The S3 CreatePrincipal scope (op 55) reaches
/// neither row (no allow, no exact key; its codec refuses to build them), and PRESERVE: it still writes its
/// CreatePrincipal rows on the same gate after every refusal.
#[test]
fn s36u_the_allow_arms_admit_only_the_grants_actor_and_binding() {
    let s = user_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = principal_at(None, ACTOR);
    let bind = binding_at(AdminScope::System, BINDING);
    // the codec builds exactly those keys under the scope
    let actor_key = PrincipalKey {
        home: None,
        principal: allow().principal,
    };
    assert_eq!(actor_key.encode(&s).unwrap(), own);
    let bind_key = RoleBindingKey {
        binding: allow().binding,
    };
    assert_eq!(bind_key.encode(&s).unwrap(), bind);
    // ALLOW
    g.get::<PrincipalRecord>(&own).unwrap();
    g.get::<RoleBinding>(&bind).unwrap();
    // DENY: another principal's 0x04, by key bytes and by the codec
    scope_violation(
        g.get::<PrincipalRecord>(&principal_at(None, [0xA2; 16])),
        "another principal's 0x04",
    );
    scope_violation(
        PrincipalKey {
            home: None,
            principal: PrincipalId::from_bytes([0xA2; 16]).unwrap(),
        }
        .encode(&s)
        .map(|_| ()),
        "another principal's 0x04 key",
    );
    scope_violation(
        g.get::<PrincipalRecord>(&principal_at(Some(*tenant().as_bytes()), ACTOR)),
        "the actor under its scope's tenant home",
    );
    scope_violation(
        PrincipalKey {
            home: Some(tenant()),
            principal: allow().principal,
        }
        .encode(&s)
        .map(|_| ()),
        "the actor's tenant-home 0x04 key",
    );
    // DENY: another binding, by key bytes and by the codec; the binding under a tenant's header
    scope_violation(
        g.get::<RoleBinding>(&binding_at(AdminScope::System, [0xB6; 16])),
        "another System binding",
    );
    scope_violation(
        RoleBindingKey {
            binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
        }
        .encode(&s)
        .map(|_| ()),
        "another binding's key",
    );
    scope_violation(
        g.get::<RoleBinding>(&binding_at(
            AdminScope::Tenant(*tenant().as_bytes()),
            BINDING,
        )),
        "a tenant's 0x06",
    );
    // DENY: no range read of either family
    scope_violation(g.scan_of::<RoleBinding>(), "a 0x06 range read");
    scope_violation(g.scan_of::<PrincipalRecord>(), "a 0x04 range read");
    scope_violation(
        ScopedRange::<RoleBinding>::family().bounds(&s).map(|_| ()),
        "the 0x06 range bounds",
    );
    // DENY: no write or delete of either row, in any form
    for expected in [None, Some(None), Some(Some(2))] {
        scope_violation(
            g.put(&own, &PrincipalRecord::default(), expected),
            "a 0x04 write",
        );
        scope_violation(
            g.put(&bind, &RoleBinding::default(), expected),
            "a 0x06 write",
        );
    }
    scope_violation(g.delete::<PrincipalRecord>(&own), "a 0x04 delete");
    scope_violation(g.delete::<RoleBinding>(&bind), "a 0x06 delete");
    // PRESERVE on the same gate after every refusal
    g.get::<PrincipalRecord>(&own).unwrap();
    g.get::<RoleBinding>(&bind).unwrap();

    // the S3 CreatePrincipal scope (op 55): neither row, by gate or by codec
    let o = op55_scope(2);
    let mut og = ScopeGate::new(&o).unwrap();
    scope_violation(og.get::<PrincipalRecord>(&own), "op 55: the actor's 0x04");
    scope_violation(og.get::<RoleBinding>(&bind), "op 55: the binding's 0x06");
    scope_violation(actor_key.encode(&o).map(|_| ()), "op 55: the 0x04 key");
    scope_violation(bind_key.encode(&o).map(|_| ()), "op 55: the 0x06 key");
    // PRESERVE: its CreatePrincipal rows, insert-if-absent, and its fence read, unchanged
    let p = PrincipalId::from_bytes([0x61; 16]).unwrap();
    let mirror = PrincipalMirrorKey { principal: p }.encode(&o).unwrap();
    og.put(&mirror, &PrincipalMirror::default(), Some(None))
        .unwrap();
    let akid = S3CredentialKey {
        access_key_id: b"NXPPPPPPPPPPPPPPPPPP".to_vec(),
    }
    .encode(&o)
    .unwrap();
    og.put(&akid, &S3CredentialBody::default(), Some(None))
        .unwrap();
    let by_id = S3CredentialByIdKey {
        credential: nv_stx_types::id::CredentialId::from_bytes([0x71; 16]).unwrap(),
    }
    .encode(&o)
    .unwrap();
    og.put(&by_id, &S3CredentialById::default(), Some(None))
        .unwrap();
    og.get::<NamespaceFence>(&fence_key(2)).unwrap();

    // (nv-stx's M1 ruling) neither does the op-55 scope reach an administrative 0x0B: its codec builds none, and the
    // tenant user scope's own key is refused on its gate
    let idem = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: "k".repeat(16),
    };
    scope_violation(idem.encode(&o).map(|_| ()), "op 55: the 0x0B key");
    scope_violation(
        og.get::<AdminIdempotencyRecord>(&idem.encode(&s).unwrap()),
        "op 55: the tenant user scope's 0x0B",
    );

    // another purpose's reach of 0x04/0x06 is unchanged: the ingress write still reads its own two rows
    let w = scope(ScopePurpose::IngressGroupsWrite, 2);
    let wg = ScopeGate::new(&w).unwrap();
    let wf = *w.ingress_write().unwrap();
    wg.get::<PrincipalRecord>(&principal_at(None, *wf.principal.as_bytes()))
        .unwrap();
    wg.get::<RoleBinding>(&binding_at(AdminScope::System, *wf.binding.as_bytes()))
        .unwrap();
}

/// (S8.5 merge, XO 21 Nov 2026) Both purposes keep their System allow in the one `PurposeFacts::IngressWrite` slot,
/// so each accessor answers for its own purpose only. DENY: a `PrincipalAdmin` (tenant-user) scope's facts never
/// satisfy `ingress_write()`, and an `IngressGroupsWrite` scope's never satisfy `tenant_user_allow()`. ALLOW: each
/// scope's own accessor returns its facts.
#[test]
fn s85_purpose_facts_never_answer_across_purposes() {
    let user = user_scope(4);
    assert_eq!(user.tenant_user_allow(), Some(&allow()), "ALLOW: its own");
    assert!(
        user.ingress_write().is_none(),
        "DENY: tenant-user facts are not an ingress-group write's"
    );
    let write = scope(ScopePurpose::IngressGroupsWrite, 2);
    assert!(write.ingress_write().is_some(), "ALLOW: its own");
    assert!(
        write.tenant_user_allow().is_none(),
        "DENY: ingress-group write facts are not a tenant-user allow"
    );
}

/// An AdminIdempotency `0x0B` key written out from its layout: `scope`'s administrative header, the family byte, the
/// actor, then `tail` (the escaped `idem_key`).
fn idem_at(scope: AdminScope, actor: [u8; 16], tail: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, FAMILY_ADMIN_IDEMPOTENCY).unwrap();
    k.id(&actor).unwrap();
    let mut k = k.finish().unwrap();
    k.extend_from_slice(tail);
    k
}

/// (Pilot review M1 of #3342; SEAM-03 owner nv-stx's M1 ruling (iii) and test (4)) The fourth `PrincipalAdmin` arm.
/// ALLOW: the grant-built scope point-gets and inserts (expected absent) its own actor's AdminIdempotency `0x0B` under
/// its own tenant's administrative header (the codec builds exactly the written-out key, the same for any namespace of
/// the tenant). DENY: another tenant's `0x0B`, another actor's, the System header's, the bare prefix; a range read, an
/// overwrite (plain or compare-and-set) and a delete of its own; and any other administrative family under its tenant's
/// header (TenantRecord `0x01`, LimitsConfig `0x09`, AdminAuditEvent `0x20`). PRESERVE: its own `0x0B` and its
/// CreatePrincipal rows on the same gate after every refusal.
#[test]
fn s36u_the_idempotency_arm_admits_only_the_grants_own_tenant_and_actor() {
    use crate::records::admin_audit::AdminAuditEvent;
    use crate::records::idempotency::IdempotencyRecord;
    use crate::records::limits_config::LimitsConfigDocument;
    use crate::records::tenant_record::TenantRecord;
    let s = user_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let t = *tenant().as_bytes();
    let key = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: "k".repeat(16),
    };
    let own = key.encode(&s).unwrap();
    assert_eq!(
        own,
        key.encode(&user_scope(3)).unwrap(),
        "one key per tenant"
    );
    let prefix = idem_at(AdminScope::Tenant(t), ACTOR, &[]);
    assert!(own.len() > prefix.len() && own.starts_with(&prefix));
    let tail = own[prefix.len()..].to_vec();
    let rec = AdminIdempotencyRecord(IdempotencyRecord::default());
    // ALLOW
    g.get::<AdminIdempotencyRecord>(&own).unwrap();
    g.put(&own, &rec, Some(None)).unwrap();
    // DENY: another tenant's, another actor's, the System header's, the bare prefix
    for (k, what) in [
        (
            idem_at(AdminScope::Tenant([0x7E; 16]), ACTOR, &tail),
            "another tenant's 0x0B",
        ),
        (
            idem_at(AdminScope::Tenant(t), [0xA2; 16], &tail),
            "another actor's 0x0B",
        ),
        (idem_at(AdminScope::System, ACTOR, &tail), "the System 0x0B"),
        (prefix.clone(), "the bare prefix"),
    ] {
        scope_violation(g.get::<AdminIdempotencyRecord>(&k), what);
        scope_violation(g.put(&k, &rec, Some(None)), what);
    }
    // DENY: no range read, overwrite or delete of its own
    scope_violation(g.scan_of::<AdminIdempotencyRecord>(), "a 0x0B range read");
    scope_violation(
        g.scan_range::<AdminIdempotencyRecord>(&crate::key::KeyRange {
            start: prefix.clone(),
            end: crate::key::strinc(&prefix).unwrap(),
        }),
        "a 0x0B range",
    );
    scope_violation(g.put(&own, &rec, None), "a 0x0B plain put");
    scope_violation(g.put(&own, &rec, Some(Some(1))), "a 0x0B overwrite");
    scope_violation(g.delete::<AdminIdempotencyRecord>(&own), "a 0x0B delete");
    // DENY: any other administrative family under the tenant's header
    let at = |family: u8| {
        let mut k = KeyBuf::administrative(AdminScope::Tenant(t), family).unwrap();
        k.id(&[0x44; 16]).unwrap();
        k.finish().unwrap()
    };
    scope_violation(g.get::<TenantRecord>(&at(0x01)), "a 0x01 read");
    scope_violation(g.get::<LimitsConfigDocument>(&at(0x09)), "a 0x09 read");
    scope_violation(
        g.put(&at(0x09), &LimitsConfigDocument::default(), Some(None)),
        "a 0x09 insert",
    );
    scope_violation(
        g.put(
            &at(0x20),
            &AdminAuditEvent::new(vec![0x5E; 32]).unwrap(),
            Some(None),
        ),
        "a 0x20 insert",
    );
    // PRESERVE on the same gate
    g.get::<AdminIdempotencyRecord>(&own).unwrap();
    g.put(&own, &rec, Some(None)).unwrap();
    let mirror = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.put(&mirror, &PrincipalMirror::default(), Some(None))
        .unwrap();
    // the namespace's own fence read is unchanged
    g.get::<NamespaceFence>(&fence_key(2)).unwrap();
}

/// (S3.6 MAJOR, tenancy; SEAM-03 INV-MD-02 / INV-MD-16) The create-user scope's one Principal `0x04` write, keys written
/// out from their layout ([`principal_at`]) and the body checked field by field (never derived from the gate).
/// - ALLOW: ONE insert-if-absent of its grant's new principal's `0x04`, homed in its own tenant, with exactly the new
///   local user's row (`LocalUser`, `Active`, `state_generation` 1); the codec builds exactly that key.
/// - DENY (each on a fresh gate, so the one insert is never spent first): another tenant's home (with either body), the
///   system home, another principal ID (by gate and by codec), a plain put, a compare-and-set (a replace of an existing
///   row), any other body (Suspended, generation 2, another kind, another home, another principal), a delete, a range
///   read, and a second insert on the gate that made the first.
/// - DENY: no other scope gains the write: the add-credential, revoke and S3 CreatePrincipal scopes of the same purpose
///   (none names a created principal) and other restricted purposes.
#[test]
fn s36p_the_create_user_scope_inserts_only_its_new_users_tenant_home_principal_once() {
    use crate::records::tenant_create::local_user_principal;
    let s = user_scope(2);
    let t = *tenant().as_bytes();
    let user = PrincipalId::from_bytes(NEW_USER).unwrap();
    assert_eq!(s.tenant_user_created_principal(), Some(user));
    let own = principal_at(Some(t), NEW_USER);
    let row = local_user_principal(tenant(), user);
    // independent oracle on the body: the field values SEAM-14 §3.3 gives a new local user
    assert_eq!(
        (
            row.principal_id.as_slice(),
            row.kind,
            row.home_tenant_id.as_slice(),
            row.state,
            row.state_generation
        ),
        (NEW_USER.as_slice(), 1, t.as_slice(), 1, 1)
    );
    // the codec builds exactly the written-out key under the scope
    assert_eq!(
        PrincipalKey {
            home: Some(tenant()),
            principal: user,
        }
        .encode(&s)
        .unwrap(),
        own
    );
    let deny = |key: &[u8], v: &PrincipalRecord, expected: Option<Option<u64>>, what: &str| {
        let mut g = ScopeGate::new(&s).unwrap();
        scope_violation(g.put(key, v, expected), what);
    };
    // DENY: another tenant's home, the system home
    let other_t = [0x7E; 16];
    let foreign = local_user_principal(TenantId::from_bytes(other_t).unwrap(), user);
    deny(
        &principal_at(Some(other_t), NEW_USER),
        &foreign,
        Some(None),
        "another tenant's home",
    );
    deny(
        &principal_at(Some(other_t), NEW_USER),
        &row,
        Some(None),
        "another tenant's home, own body",
    );
    deny(
        &principal_at(None, NEW_USER),
        &row,
        Some(None),
        "the system home",
    );
    scope_violation(
        PrincipalKey {
            home: Some(TenantId::from_bytes(other_t).unwrap()),
            principal: user,
        }
        .encode(&s)
        .map(|_| ()),
        "another tenant's home, by the codec",
    );
    // DENY: another principal ID, by gate and by codec
    let other_p = [0x63; 16];
    let other_row = local_user_principal(tenant(), PrincipalId::from_bytes(other_p).unwrap());
    deny(
        &principal_at(Some(t), other_p),
        &other_row,
        Some(None),
        "another principal",
    );
    scope_violation(
        PrincipalKey {
            home: Some(tenant()),
            principal: PrincipalId::from_bytes(other_p).unwrap(),
        }
        .encode(&s)
        .map(|_| ()),
        "another principal, by the codec",
    );
    // DENY: a plain put, a replace or compare-and-set of an existing row
    deny(&own, &row, None, "a plain put");
    deny(&own, &row, Some(Some(1)), "a compare-and-set");
    deny(&own, &row, Some(Some(7)), "a replace at another revision");
    // DENY: any other body at the right key
    let with = |f: &dyn Fn(&mut PrincipalRecord)| {
        let mut r = row.clone();
        f(&mut r);
        r
    };
    for (what, bad) in [
        ("Suspended", with(&|r| r.state = 2)),
        ("generation 2", with(&|r| r.state_generation = 2)),
        ("another kind", with(&|r| r.kind = 2)),
        (
            "the system home in the body",
            with(&|r| r.home_tenant_id = Vec::new()),
        ),
        (
            "another tenant in the body",
            with(&|r| r.home_tenant_id = other_t.to_vec()),
        ),
        (
            "another principal in the body",
            with(&|r| r.principal_id = other_p.to_vec()),
        ),
    ] {
        deny(&own, &bad, Some(None), what);
    }
    // DENY: a delete, a range read
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(g.delete::<PrincipalRecord>(&own), "a 0x04 delete");
    scope_violation(g.scan_of::<PrincipalRecord>(), "a 0x04 range read");
    // ALLOW: the one insert; then DENY a second on the same gate
    let mut g = ScopeGate::new(&s).unwrap();
    g.put(&own, &row, Some(None)).unwrap();
    scope_violation(g.put(&own, &row, Some(None)), "a second insert");
    // the insert gained no read: the new user's row is never point-read under this scope
    scope_violation(
        g.get::<PrincipalRecord>(&own),
        "a read of the new user's 0x04",
    );
    // PRESERVE on the same gate: the actor's allow read and the CreatePrincipal rows
    g.get::<PrincipalRecord>(&principal_at(None, ACTOR))
        .unwrap();
    let mirror = PrincipalMirrorKey { principal: user }.encode(&s).unwrap();
    g.put(&mirror, &PrincipalMirror::default(), Some(None))
        .unwrap();

    // DENY: no other scope of the purpose names a created principal, and none may insert the row
    let ns2 = NamespaceScope {
        tenant: tenant(),
        namespace: ns(2),
    };
    let add = MetadataScope::for_test_tenant_user_s3_credential_create(
        ns2,
        allow(),
        user,
        CommitId::from_bytes([0xC3; 16]).unwrap(),
        deadline(),
    );
    let revoke = MetadataScope::for_test_tenant_user_s3_credential_revoke(
        ns2,
        allow(),
        user,
        nv_stx_types::id::CredentialId::from_bytes([0x72; 16]).unwrap(),
        CommitId::from_bytes([0xC3; 16]).unwrap(),
        deadline(),
    );
    for (what, other) in [
        ("add-credential", add),
        ("revoke", revoke),
        ("op 55", op55_scope(2)),
    ] {
        assert!(other.tenant_user_created_principal().is_none(), "{what}");
        let mut g = ScopeGate::new(&other).unwrap();
        scope_violation(g.put(&own, &row, Some(None)), what);
        scope_violation(
            PrincipalKey {
                home: Some(tenant()),
                principal: user,
            }
            .encode(&other)
            .map(|_| ()),
            what,
        );
    }
    // DENY: other restricted purposes are unchanged (no gate admits the insert)
    for p in [
        ScopePurpose::RoleBindingAdmin,
        ScopePurpose::TenantInventoryRead,
        ScopePurpose::NamespaceProfileAdmin,
        ScopePurpose::IngressGroupsWrite,
    ] {
        let sc = scope(p, 2);
        assert!(sc.tenant_user_created_principal().is_none(), "{p:?}");
        if let Ok(mut g) = ScopeGate::new(&sc) {
            scope_violation(g.put(&own, &row, Some(None)), &format!("{p:?}"));
        }
    }
}
