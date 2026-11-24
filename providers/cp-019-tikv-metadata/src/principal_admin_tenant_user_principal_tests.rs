//! S3.6 MAJOR (tenancy): `tenants.users.create` writes the new user's Principal `0x04`, so `namespaces.role_bindings.create`
//! can name it. Over the slice-2 tests' TEST-ONLY in-memory `MetadataAuthority` (never integration evidence, INV-MD-46),
//! through the real `ScopeGate` ([`Mem::gated`]); a child of the slice-2 tests, so it shares their fixture (the creating
//! super administrator standing as decided, the fences, the sealer).
//!
//! - CP-019 unit half: the create writes the user's `0x04` with the exact fields, under the tenant's administrative
//!   header, stamped `(tenant, 0)` by CP-019's own `header_of`; a replay writes nothing; a principal ID already holding a
//!   `0x04` in the tenant is `MD_CONFLICT` with nothing written; a scope whose grant names another principal is
//!   `MD_SCOPE_VIOLATION` with nothing begun. No PrincipalByLoginName `0x05` is written (the route carries no login
//!   name).
//! - End to end over one store (the closest harness that joins both routes: no test builds storage's `ProductHandler`,
//!   and `role_binding_admin` needs CP-019's sealed `BucketAdminTxn`, which storage's in-memory store does not
//!   implement): the tenant and its root written by the product's tenant writer (`claim_latch` then `insert_tenant`,
//!   nothing planted), the user created by `create_tenant_user`, then `create_role_binding` of `namespace.admin`.
//!   - ALLOW: the user, whose `0x04` nobody planted, is bound (the defect answered 404 `AUZ_NOT_FOUND` here).
//!   - DENY (404 `AUZ_NOT_FOUND`, nothing written): a user created in ANOTHER tenant; the same user once its own row is
//!     Suspended (no product disable route exists yet, so the row the create wrote is changed in place, never a fresh
//!     row planted).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::first_tenant::{BootstrapLatch, claim_latch};
use crate::role_binding_admin::{BindingWritten, create_role_binding};
use crate::tenant_create::insert_tenant;
use nv_stx_metadata::authority::NamespaceRoleBindingKey;
use nv_stx_metadata::records::role_binding::NamespaceRoleBinding;
use nv_stx_metadata::records::tenant_create::{TenantCreate, tenant_create_rows};
use nv_stx_types::id::RoleId;
use nv_stx_types::name::TenantName;

/// Tenant [`T_A`]'s root: the role binding's actor.
const ROOT: [u8; 16] = [0x5A; 16];
/// A second user, created in tenant [`T_B`].
const OTHER_USER: [u8; 16] = [0x65; 16];

fn tid(t: u8) -> TenantId {
    TenantId::from_bytes([t; 16]).unwrap()
}

fn root() -> PrincipalId {
    PrincipalId::from_bytes(ROOT).unwrap()
}

/// The user's Principal `0x04` key, homed in tenant `t` (the codec's, under the create scope that names `who`).
fn user_key(t: u8, who: PrincipalId) -> PrincipalKey {
    PrincipalKey {
        home: Some(tid(t)),
        principal: who,
    }
}

/// The stored Principal `0x04` of `who` homed in tenant `t`, read back through CP-019's own decoder.
fn stored_user(mem: &Mem, t: u8, who: PrincipalId) -> Option<PrincipalRecord> {
    mem.get::<PrincipalRecord>(&user_scope_for(t, NS, 1, who), &user_key(t, who))
        .map(|v| v.record)
}

/// How many PrincipalByLoginName `0x05` rows the store holds.
fn login_rows(mem: &Mem) -> usize {
    mem.count_rows(nv_stx_metadata::key::DomainClass::Administrative, 0x05)
}

/// A create of `who` with its own credential and access key ID, in tenant `t`'s namespace `n`.
fn create_user(
    mem: &Mem,
    t: u8,
    n: u8,
    who: PrincipalId,
    c: u8,
    fp: u64,
    akid: &str,
) -> Result<TenantUserCreated, MdError> {
    let s = user_scope_for(t, n, c, who);
    let r = CreatePrincipalRequest {
        scope: &s,
        principal: who,
        credential: CredentialId::from_bytes([c; 16]).unwrap(),
        access_key_id: akid,
        secret: &SECRET,
        created_at_ms: 1_800_000_000_000,
        commit_id: commit(c),
    };
    block_on(create_tenant_user(
        mem,
        &sealer(),
        &r,
        &idem(fp, 0xD7),
        audit,
    ))
}

/// ALLOW (CP-019 unit half): the create writes the user's Principal `0x04`, homed `Tenant(t)`, `LocalUser`, `Active`,
/// `state_generation` 1 (the field values, written out), in the same commit as the mirror and the credential rows;
/// CP-019's `header_of` stamps it `(tenant, 0)`, which CP-019's reader accepts under the tenant header and refuses as
/// `(tenant, namespace)`; no `0x05` login row is written; a replay under the same key writes nothing more.
#[test]
fn s36p_the_user_create_writes_the_users_tenant_home_principal_with_its_mirror() {
    use crate::authority::{decode_record, header_of};
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    assert!(
        stored_user(&mem, T_A, principal()).is_none(),
        "nothing planted"
    );
    let s = user_scope(T_A, NS, 0x91);
    let before = mem.snapshot().len();
    let out = create(&mem, &s, 0x91, &idem(41, 0xD1)).unwrap();
    assert!(!out.replayed);
    let p = stored_user(&mem, T_A, principal()).unwrap();
    assert_eq!(
        (
            p.principal_id.as_slice(),
            p.kind,
            p.home_tenant_id.as_slice(),
            p.state,
            p.state_generation
        ),
        (
            principal().as_bytes().as_slice(),
            1,
            [T_A; 16].as_slice(),
            PRINCIPAL_ACTIVE,
            1
        )
    );
    // the same bytes the tenant root's row is built from (one builder, no second definition)
    assert_eq!(
        p,
        nv_stx_metadata::records::tenant_create::local_user_principal(tid(T_A), principal())
    );
    // the mirror, 0x04, 0x08, 0x45, the outbox event and head, the 0x0B record and the marker, together
    assert_eq!(mem.snapshot().len(), before + 8);
    assert_eq!(
        login_rows(&mem),
        0,
        "no login index: the route names no login"
    );
    // CP-019's own stamp for the row under this scope, and its reader's verdict on each stamp
    let h = header_of::<PrincipalRecord>(&s).unwrap();
    assert_eq!((h.owner_tenant, h.owner_namespace), ([T_A; 16], [0; 16]));
    let key = user_key(T_A, principal()).encode(&s).unwrap();
    let (kh, _) = validate_key(&key).unwrap();
    let mut body = Vec::new();
    p.encode_body(&mut body).unwrap();
    let stored = |owner_namespace: [u8; 16]| {
        let mut h = header_of::<PrincipalRecord>(&s).unwrap();
        h.record_revision = 1;
        h.owner_namespace = owner_namespace;
        encode_value(&kh, &h, &body)
            .ok()
            .and_then(|b| decode_record::<PrincipalRecord>(&key, &b).ok())
    };
    assert_eq!(stored([0; 16]).unwrap().record, p);
    assert!(stored([NS; 16]).is_none());
    // ALLOW (replay): the same key and digest answers the first IDs and writes nothing
    let after = mem.snapshot();
    let again = create(&mem, &s, 0x91, &idem(41, 0xD1)).unwrap();
    assert!(again.replayed);
    assert_eq!(mem.snapshot(), after, "a replay wrote nothing");
}

/// DENY (SEAM-03 INV-MD-16): a principal ID that already holds a `0x04` in the tenant (the user created in namespace
/// NS) is `MD_CONFLICT` when created again in namespace NS2 of the same tenant, with a fresh key, credential and access
/// key ID: only the tenant-wide `0x04` collides (NS2 holds no mirror of it), nothing is written and nothing is
/// overwritten. ALLOW beside it: a fresh principal creates in NS2.
#[test]
fn s36p_a_principal_id_already_in_the_tenant_conflicts_and_writes_nothing() {
    const NS2: u8 = 0x3D;
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    plant_fence(&mem, T_A, NS2, &NamespaceFence::active(3));
    create(&mem, &user_scope(T_A, NS, 0x91), 0x91, &idem(42, 0xD1)).unwrap();
    let first = stored_user(&mem, T_A, principal()).unwrap();
    let before = mem.snapshot();
    let again = create_user(
        &mem,
        T_A,
        NS2,
        principal(),
        0x93,
        43,
        "NXWWWWWWWWWWWWWWWWWW",
    );
    assert_eq!(code(again), md::MD_CONFLICT);
    assert_eq!(mem.snapshot(), before, "nothing written");
    assert_eq!(stored_user(&mem, T_A, principal()).unwrap(), first);
    // ALLOW: another principal in NS2
    let fresh = PrincipalId::from_bytes([0x66; 16]).unwrap();
    create_user(&mem, T_A, NS2, fresh, 0x94, 44, "NXWWWWWWWWWWWWWWWWWW").unwrap();
    assert!(stored_user(&mem, T_A, fresh).is_some());
}

/// DENY (SEAM-03 INV-MD-02): a create whose scope's grant names another principal than the request's is
/// `MD_SCOPE_VIOLATION` before any transaction begins (the principal created is the kernel grant's, never the
/// request's alone). ALLOW: the matching scope creates.
#[test]
fn s36p_a_scope_naming_another_principal_creates_nothing() {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    let other = PrincipalId::from_bytes([0x67; 16]).unwrap();
    let wrong = user_scope_for(T_A, NS, 0x91, other);
    let (before, begins) = (mem.snapshot(), mem.begins());
    let refused = block_on(create_tenant_user(
        &mem,
        &sealer(),
        &req(&wrong, 0x91),
        &idem(45, 0xD1),
        audit,
    ));
    assert_eq!(code(refused), md::MD_SCOPE_VIOLATION);
    assert_eq!(
        (mem.snapshot(), mem.begins()),
        (before, begins),
        "nothing begun"
    );
    // ALLOW
    create(&mem, &user_scope(T_A, NS, 0x91), 0x91, &idem(45, 0xD1)).unwrap();
    assert!(stored_user(&mem, T_A, principal()).is_some());
}

// ---- end to end: users.create, then namespaces.role_bindings.create over the same store ----------------------------

/// Tenant `t` with its root [`ROOT`], written by the product's tenant writer (the bootstrap latch, then
/// `insert_tenant` in the tenant-rows scope's transaction): its TenantRecord `0x01`, name index and the root's
/// Principal `0x04`, nothing planted.
fn tenant_by_product_writer(mem: &Mem, t: u8, name: &str) {
    let ctx = PrincipalContext {
        principal: root(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tid(t)),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    };
    let deadline = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let boot = MetadataScope::for_test_cluster_bootstrap(ctx.clone(), deadline(), commit(0x31));
    let latch = BootstrapLatch {
        statement_digest: [0xD5; 32],
        tenant: tid(t),
        namespace: NamespaceId::from_bytes([NS; 16]).unwrap(),
    };
    block_on(claim_latch(mem, &boot, &latch)).unwrap();
    let rows_scope =
        MetadataScope::for_test_cluster_bootstrap_tenant(ctx, deadline(), commit(0x32), tid(t));
    let rows = tenant_create_rows(&TenantCreate {
        tenant: tid(t),
        name: TenantName::parse(name).unwrap(),
        root: root(),
    });
    block_on(async {
        let mut txn = mem
            .begin(&rows_scope, TxnOptions::publication(rows_scope.deadline()))
            .await
            .unwrap();
        insert_tenant(&mut txn, &rows_scope, &rows).await.unwrap();
        txn.commit(None).await.unwrap();
    });
}

/// The root's `namespace.admin` binding of `subject` in tenant [`T_A`]'s namespace [`NS`], under the purpose-26 scope
/// (CommitId `commit(c)`), the root's session verified at its row's generation 1.
fn bind(mem: &Mem, subject: PrincipalId, c: u8, fp: u64) -> Result<BindingWritten, MdError> {
    let scope = MetadataScope::for_test_role_binding_admin(
        tid(T_A),
        NamespaceId::from_bytes([NS; 16]).unwrap(),
        commit(c),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        root(),
        Some(subject),
    );
    let id = ProfileIdempotency {
        actor: root(),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [0xE1; 32],
        operation: "namespaces.role_bindings.create".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: 1,
    };
    let audit = |_: u64, _: u64| {
        Ok((
            OutboxEventDraft {
                event_id: OutboxEventId::from_bytes([0xE9; 16]).unwrap(),
                class: EventClass::AuditRequired,
                partition: 0,
                time_ns: 1,
                commit_id: Some(commit(c)),
                policy_generation: 1,
                trace_id: None,
                data: b"role binding created".to_vec(),
            },
            [0xAB; 16],
        ))
    };
    block_on(create_role_binding(
        mem,
        &scope,
        RoleId::from_bytes(nv_stx_auth::catalogue::ROLE_NAMESPACE_ADMIN).unwrap(),
        &id,
        audit,
    ))
}

/// A store where tenant [`T_A`] (root [`ROOT`]) exists by the product writer, its namespace [`NS`] is Active, and the
/// super administrator stands as decided.
fn product_tenant() -> Mem {
    let mem = standing();
    tenant_by_product_writer(&mem, T_A, "acme");
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    mem
}

/// SEAM-14 INV-AUZ-62 ALLOW, end to end: a user created by `tenants.users.create` (no `0x04` planted for it) is bound
/// `namespace.admin` in its namespace by the tenant root: one Active `0x43` row naming it. Before this fix the same call
/// answered 404 `AUZ_NOT_FOUND` (nv-stx4's cds r14 capture).
#[test]
fn s36p_a_user_created_by_the_api_can_be_bound_a_namespace_role() {
    let mem = product_tenant();
    assert!(
        stored_user(&mem, T_A, principal()).is_none(),
        "nothing planted"
    );
    create(&mem, &user_scope(T_A, NS, 0x91), 0x91, &idem(51, 0xD1)).unwrap();
    let w = bind(&mem, principal(), 0x77, 61).unwrap();
    assert!(!w.replayed);
    assert_eq!(w.generation, 1);
    let rb_scope = MetadataScope::for_test_role_binding_admin(
        tid(T_A),
        NamespaceId::from_bytes([NS; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        root(),
        None,
    );
    let row = mem
        .get::<NamespaceRoleBinding>(&rb_scope, &NamespaceRoleBindingKey { binding: w.binding })
        .unwrap()
        .record;
    assert_eq!(
        row.subject,
        Some(Subject::PrincipalId(principal().as_bytes().to_vec()))
    );
    assert_eq!(row.state, RoleBindingState::Active as i32);
}

/// SEAM-14 INV-AUZ-16 DENY, end to end: a user created by the API in ANOTHER tenant ([`T_B`]) is 404 `AUZ_NOT_FOUND`
/// when tenant [`T_A`]'s root binds it in A's namespace, nothing written. ALLOW on the same store: A's own API-created
/// user is bound.
#[test]
fn s36p_a_user_of_another_tenant_is_never_bound() {
    let mem = product_tenant();
    plant_fence(&mem, T_B, NS, &NamespaceFence::active(3));
    let other = PrincipalId::from_bytes(OTHER_USER).unwrap();
    create_user(&mem, T_B, NS, other, 0x95, 52, AKID).unwrap();
    assert!(
        stored_user(&mem, T_B, other).is_some(),
        "B's user exists, in B"
    );
    let before = mem.snapshot();
    assert_eq!(code(bind(&mem, other, 0x78, 62)), auz::AUZ_NOT_FOUND);
    assert_eq!(mem.snapshot(), before, "nothing written");
    // ALLOW: tenant A's own user
    create(&mem, &user_scope(T_A, NS, 0x91), 0x91, &idem(53, 0xD1)).unwrap();
    assert!(bind(&mem, principal(), 0x79, 63).is_ok());
}

/// SEAM-14 INV-AUZ-62 DENY, end to end: the API-created user, once its own `0x04` is Suspended, is 404 `AUZ_NOT_FOUND`,
/// nothing written. No product route disables a tenant user yet (no `tenants.users.disable`), so the row the create
/// wrote is changed in place (its state and generation, its revision advanced), never a fresh row planted. ALLOW on the
/// same store first: while Active it binds.
#[test]
fn s36p_a_suspended_user_is_never_bound() {
    let mem = product_tenant();
    let s = user_scope(T_A, NS, 0x91);
    create(&mem, &s, 0x91, &idem(54, 0xD1)).unwrap();
    // ALLOW on the same store: another API-created user, Active, binds
    let fresh = PrincipalId::from_bytes([0x68; 16]).unwrap();
    create_user(&mem, T_A, NS, fresh, 0x96, 55, "NXXXXXXXXXXXXXXXXXXX").unwrap();
    assert!(bind(&mem, fresh, 0x7A, 64).is_ok());
    // the create's own row, Suspended in place
    let key = user_key(T_A, principal()).encode(&s).unwrap();
    let bytes = mem.snapshot().get(&key).cloned().unwrap();
    let (kh, _) = validate_key(&key).unwrap();
    let v = decode_value(&kh, &bytes, crate::authority::KNOWN_CAPS).unwrap();
    let mut rec = PrincipalRecord::decode_body(&v.body, v.header.schema_version).unwrap();
    rec.state = PRINCIPAL_SUSPENDED;
    rec.state_generation += 1;
    let mut header = v.header;
    header.record_revision += 1;
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &body).unwrap());
    let before = mem.snapshot();
    assert_eq!(code(bind(&mem, principal(), 0x7B, 65)), auz::AUZ_NOT_FOUND);
    assert_eq!(mem.snapshot(), before, "nothing written");
}
