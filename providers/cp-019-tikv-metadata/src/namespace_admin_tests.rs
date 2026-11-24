//! S3.6 slice 1b unit half: `create_namespace` and `namespace_owner` over the TEST-ONLY in-memory `MetadataAuthority`
//! of `bucket_admin::tests` (never integration evidence, INV-MD-46), on a `Mem::gated` store whose every transaction
//! asks the real `ScopeGate` before each read and write. Security-relevant (SEAM-14 INV-AUZ-17): every DENY is paired
//! with the ALLOW on the same fixture, and every DENY writes nothing (store byte-identical). The decision is a test
//! oracle in place of storage's `decide_timed`: the actor Active at its session's generation, else
//! `AUZ_POLICY_CHANGED`; an Active System super-admin binding of its own, allowed; anyone else `AUZ_DENIED`. Tenants are
//! created through slice 1a's `create_tenant`, as the product creates them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::cell::Cell;
use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, commit};
use crate::tenant_admin::{TenantCreateAudit, create_tenant};
use nv_stx_errors::Deadline;
use nv_stx_metadata::admin_audit::AdminAuditEventKey;
use nv_stx_metadata::authority::{PrincipalKey, Record, RecordKey as _, RoleBindingKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::admin_audit::AdminAuditEvent;
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::RoleBindingId;
use nv_stx_types::name::TenantName;

/// A super administrator.
const P: [u8; 16] = [0x5C; 16];
/// A system-home principal holding `system.infrastructure-admin` only.
const I: [u8; 16] = [0x5E; 16];
/// A system-home principal holding the read-only System role only.
const R: [u8; 16] = [0x5F; 16];
const GEN: u64 = 3;
const SUPER_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01];
const READ_ONLY: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02];
const INFRA_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03];
/// Tenant A (root `[0x42; 16]`) and tenant B (root `[0x52; 16]`).
const A: u8 = 0x41;
const B: u8 = 0x51;

fn pid(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn tid(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}
fn nid(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}
fn pair(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tid(t),
        namespace: nid(n),
    }
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
/// The scope storage's kernel grant yields: tenant `[t; 16]`, drawn namespace `[n; 16]`, actor `actor`, commit `n`.
fn create_scope(t: u8, n: u8, actor: [u8; 16]) -> MetadataScope {
    MetadataScope::for_test_namespace_create(pair(t, n), pid(actor), commit(n), deadline())
}
/// The read-only namespace authorization scope of `(t, n)`.
fn read_scope(t: u8, n: u8) -> MetadataScope {
    MetadataScope::for_test_namespace_authz_read(tid(t), nid(n), pid(P), deadline())
}
/// A TenantCreate scope, also the reader of the System rows.
fn tenant_scope(t: u8) -> MetadataScope {
    MetadataScope::for_test_tenant_create(tid(t), pid([t + 1; 16]), pid(P), commit(t), deadline())
}
fn ns_name(n: &str) -> NamespaceName {
    NamespaceName::parse(n).unwrap()
}
fn idem(who: [u8; 16], fp: u64, d: u8) -> ProfileIdempotency {
    idem_at(who, fp, d, GEN)
}
fn idem_at(who: [u8; 16], fp: u64, d: u8, psg: u64) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: pid(who),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "tenants.namespaces.create".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: psg,
    }
}

/// Stores `record` at `key` system-owned (all-zero owner), read back through CP-019's own decoder.
fn plant_system<Rec: Record>(mem: &Mem, key: Vec<u8>, record: &Rec) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: Rec::DOMAIN,
        family: Rec::FAMILY,
        protection: ValueProtection::None,
        schema_id: Rec::SCHEMA_ID,
        schema_version: Rec::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<Rec>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}
/// `who`'s system-home Principal `0x04`, Active at [`GEN`], and one Active System binding of `role` (binding `[b; 16]`).
fn plant_system_holder(mem: &Mem, who: [u8; 16], role: [u8; 16], b: u8) {
    // a TenantCreate scope of `who` encodes `who`'s own system-home row only
    let s = MetadataScope::for_test_tenant_create(
        tid(0x01),
        pid([0x02; 16]),
        pid(who),
        commit(0x01),
        deadline(),
    );
    let key = PrincipalKey {
        home: None,
        principal: pid(who),
    }
    .encode(&s)
    .unwrap();
    let record = PrincipalRecord {
        principal_id: who.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state: PRINCIPAL_ACTIVE,
        state_generation: GEN,
    };
    plant_system(mem, key, &record);
    let binding = RoleBindingId::from_bytes([b; 16]).unwrap();
    let row = RoleBinding {
        binding_id: binding.as_bytes().to_vec(),
        subject: Some(Subject::PrincipalId(who.to_vec())),
        role_id: role.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            tenant_id: Vec::new(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: [0x52; 16].to_vec(),
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    };
    plant_system(mem, RoleBindingKey { binding }.encode(&s).unwrap(), &row);
}
/// A gated store with `P`, `I` and `R`, and tenants A and B created by `P` through slice 1a's `create_tenant`.
fn store() -> Mem {
    let mem = Mem::gated();
    plant_system_holder(&mem, P, SUPER_ADMIN, 0xB1);
    plant_system_holder(&mem, I, INFRA_ADMIN, 0xB2);
    plant_system_holder(&mem, R, READ_ONLY, 0xB3);
    for (t, n) in [(A, "tenant-a"), (B, "tenant-b")] {
        let key = ProfileIdempotency {
            operation: "tenants.create".into(),
            ..idem(P, 0x1000 + u64::from(t), t)
        };
        block_on(create_tenant(
            &mem,
            &tenant_scope(t),
            &TenantName::parse(n).unwrap(),
            &key,
            |_: &SystemAuthzFacts| Ok(()),
            |_: &TenantCreateAudit| Ok((AdminAuditDraft::new(b"tenant".to_vec()), [0xAD; 16])),
        ))
        .unwrap();
    }
    mem
}

/// The test's decision (module docs); counts its calls in `asked`.
fn oracle(asked: &Cell<u32>) -> impl FnOnce(&SystemAuthzFacts) -> Result<(), ErrorCode> + '_ {
    move |f| {
        asked.set(asked.get() + 1);
        let p = f.principal.as_ref().ok_or(auz::AUZ_DENIED)?;
        if p.record.state != PRINCIPAL_ACTIVE || p.record.state_generation != GEN {
            return Err(auz::AUZ_POLICY_CHANGED);
        }
        let held = f.bindings.iter().any(|b| {
            b.record.state == RoleBindingState::Active as i32
                && b.record.role_id.as_slice() == SUPER_ADMIN
                && matches!(&b.record.subject, Some(Subject::PrincipalId(s)) if s.as_slice() == p.record.principal_id.as_slice())
        });
        if held { Ok(()) } else { Err(auz::AUZ_DENIED) }
    }
}
fn audit(a: &NamespaceCreateAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
    Ok((
        AdminAuditDraft::new(format!("namespace {:?}", a.namespace.as_bytes()).into_bytes()),
        [0xAE; 16],
    ))
}
/// `actor` creates namespace `[n; 16]` named `name` in tenant `[t; 16]` under `key`, decided by [`oracle`].
fn create_with(
    mem: &Mem,
    actor: [u8; 16],
    t: u8,
    n: u8,
    name: &str,
    key: &ProfileIdempotency,
    asked: &Cell<u32>,
) -> Result<NamespaceWritten, MdError> {
    block_on(create_namespace(
        mem,
        &create_scope(t, n, actor),
        &ns_name(name),
        key,
        oracle(asked),
        audit,
    ))
}
fn create(
    mem: &Mem,
    actor: [u8; 16],
    t: u8,
    n: u8,
    name: &str,
    fp: u64,
) -> Result<NamespaceWritten, MdError> {
    create_with(
        mem,
        actor,
        t,
        n,
        name,
        &idem(actor, fp, 0xD0 + fp as u8),
        &Cell::new(0),
    )
}
fn owner_row(mem: &Mem, t: u8, n: u8) -> Option<NamespaceOwnership> {
    mem.get::<NamespaceOwnership>(
        &create_scope(t, n, P),
        &NamespaceOwnershipKey { scope: pair(t, n) },
    )
    .map(|v| v.record)
}
/// Tenant `t`'s name row for `name`.
fn name_row(mem: &Mem, t: u8, name: &str) -> Option<NamespaceNameIndex> {
    mem.get::<NamespaceNameIndex>(
        &create_scope(t, 0x01, P),
        &NamespaceNameIndexKey {
            name: ns_name(name),
        },
    )
    .map(|v| v.record)
}
/// Tenant `t`'s root (`[t + 1; 16]`, as [`tenant_scope`] creates it).
fn root_of(t: u8) -> [u8; 16] {
    [t + 1; 16]
}
/// `who`'s principal mirror in `(t, n)`, if stored.
fn mirror_of(mem: &Mem, t: u8, n: u8, who: [u8; 16]) -> Option<PrincipalMirror> {
    mem.get::<PrincipalMirror>(
        &create_scope(t, n, P),
        &PrincipalMirrorKey {
            principal: pid(who),
        },
    )
    .map(|v| v.record)
}
/// Whether `(t, n)` has any of its namespace-domain rows: fence, profile v1, a stripe or (S2.x-M) the root's mirror.
fn has_namespace_rows(mem: &Mem, t: u8, n: u8) -> bool {
    let s = create_scope(t, n, P);
    mirror_of(mem, t, n, root_of(t)).is_some()
        || mem.get::<NamespaceFence>(&s, &NamespaceFenceKey).is_some()
        || mem
            .get::<NamespaceSecurityProfile>(
                &s,
                &NamespaceSecurityProfileKey { profile_version: 1 },
            )
            .is_some()
        || (0..STRIPES).any(|stripe| {
            mem.get::<PolicyStripe>(
                &s,
                &PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe,
                },
            )
            .is_some()
        })
}
fn t2_events(mem: &Mem) -> usize {
    let s = tenant_scope(0x01);
    (1..=16)
        .filter(|seq| {
            mem.get::<AdminAuditEvent>(
                &s,
                &AdminAuditEventKey {
                    partition: 0,
                    seq: *seq,
                },
            )
            .is_some()
        })
        .count()
}
fn owner(mem: &Mem, t: u8, n: u8) -> Result<Option<TenantId>, MdError> {
    block_on(namespace_owner(mem, &read_scope(t, n)))
}

/// ALLOW: a super administrator creates namespace `analytics` in tenant A: the Active NamespaceOwnership row naming A,
/// A's name row, the fence at epoch 1, profile version 1 explicit `none`, the `STRIPES` stripes at generation 1, one T2
/// event and one AdminIdempotency record (201, the namespace as its resource). The namespace-authority read then finds
/// A as its owner, and B's scope for the same namespace ID finds nothing (concealed). A replay answers the same
/// namespace and writes nothing; the same key under another digest is refused, nothing written.
#[test]
fn s36b_a_super_admin_creates_a_namespace_with_its_rows_t2_event_and_record() {
    let mem = store();
    let events = t2_events(&mem);
    let w = create(&mem, P, A, 0x71, "analytics", 1).unwrap();
    assert!(!w.replayed);
    assert_eq!(w.namespace, nid(0x71));
    assert_eq!(w.created_unix_ms, 1_800_000_000_000);
    assert_eq!(w.audit_event_id, [0xAE; 16]);
    let o = owner_row(&mem, A, 0x71).unwrap();
    assert_eq!(
        (o.namespace_id, o.tenant_id, o.state),
        (vec![0x71; 16], vec![A; 16], NAMESPACE_OWNERSHIP_ACTIVE)
    );
    assert_eq!(
        name_row(&mem, A, "analytics").unwrap().namespace_id,
        vec![0x71; 16]
    );
    assert!(name_row(&mem, B, "analytics").is_none());
    let s = create_scope(A, 0x71, P);
    assert_eq!(
        mem.get::<NamespaceFence>(&s, &NamespaceFenceKey)
            .unwrap()
            .record,
        NamespaceFence::active(NEW_NAMESPACE_EPOCH)
    );
    assert!(
        mem.get::<NamespaceSecurityProfile>(
            &s,
            &NamespaceSecurityProfileKey { profile_version: 1 }
        )
        .unwrap()
        .record
            == NamespaceSecurityProfile::initial_none()
    );
    for stripe in 0..STRIPES {
        let row = mem
            .get::<PolicyStripe>(
                &s,
                &PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe,
                },
            )
            .unwrap();
        assert_eq!(row.record.policy_generation, 1);
    }
    // (S2.x-M) tenant A's root is an Active LocalUser member homed in A at generation 1; nobody else's mirror is written
    let m = mirror_of(&mem, A, 0x71, root_of(A)).expect("the root's mirror");
    assert_eq!(
        m,
        PrincipalMirror::new(
            &pid(root_of(A)),
            1,
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(tid(A)),
            true
        )
    );
    assert!(mirror_of(&mem, A, 0x71, root_of(B)).is_none());
    assert!(mirror_of(&mem, A, 0x71, P).is_none());
    assert_eq!(t2_events(&mem), events + 1);
    let rec = mem
        .get::<AdminIdempotencyRecord>(
            &tenant_scope(0x01),
            &AdminIdempotencyKey {
                actor_id: P,
                idem_key: idem_key_of(&1u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record
        .0;
    assert_eq!(
        (rec.status, rec.resource_id.as_slice()),
        (201, &[0x71; 16][..])
    );
    assert_eq!(rec.audit_commit_order, w.audit_seq);
    // the namespace-authority read: A owns it; B's scope of the same ID is concealed, and so is an unknown namespace
    assert_eq!(owner(&mem, A, 0x71).unwrap(), Some(tid(A)));
    assert_eq!(owner(&mem, B, 0x71).unwrap(), None);
    assert_eq!(owner(&mem, A, 0x72).unwrap(), None);
    // the retry draws another namespace under the same key and digest: the first one answered, nothing written
    let before = mem.snapshot();
    let replay = create(&mem, P, A, 0x73, "analytics", 1).unwrap();
    assert!(replay.replayed);
    assert_eq!(
        (replay.namespace, replay.audit_seq),
        (nid(0x71), w.audit_seq)
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        code(create_with(
            &mem,
            P,
            A,
            0x74,
            "analytics",
            &idem(P, 1, 0xEE),
            &Cell::new(0)
        )),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY: tenant A's root, a tenant-home principal with no system-home `0x04`, never creates a namespace, not even in
/// its own tenant: `AUZ_DENIED` before the decision is asked, nothing written. PRESERVE: the super administrator then
/// creates it.
#[test]
fn s36b_a_tenant_root_never_creates_a_namespace_even_in_its_own_tenant() {
    let mem = store();
    let root_of_a = [A + 1; 16];
    let before = mem.snapshot();
    let asked = Cell::new(0);
    let r = create_with(
        &mem,
        root_of_a,
        A,
        0x71,
        "analytics",
        &idem(root_of_a, 2, 0xD2),
        &asked,
    );
    assert_eq!(code(r), auz::AUZ_DENIED);
    assert_eq!(
        asked.get(),
        0,
        "no decision is asked for a tenant-home actor"
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE
    create(&mem, P, A, 0x71, "analytics", 3).unwrap();
    assert!(owner_row(&mem, A, 0x71).is_some());
}

/// DENY: a System principal holding `system.infrastructure-admin` or the read-only System role only is refused by the
/// decision, and by CP-019's own check when a decision wrongly allows it; a super administrator at a stale session
/// generation is refused too. Nothing written each time. PRESERVE: the super administrator creates it afterwards.
#[test]
fn s36b_infra_admin_and_read_only_system_principals_never_create_a_namespace() {
    let mem = store();
    let before = mem.snapshot();
    for who in [I, R] {
        assert_eq!(
            code(create(&mem, who, A, 0x71, "analytics", 1)),
            auz::AUZ_DENIED
        );
        assert_eq!(mem.snapshot(), before);
        let r = block_on(create_namespace(
            &mem,
            &create_scope(A, 0x71, who),
            &ns_name("analytics"),
            &idem(who, 2, 0xD2),
            |_: &SystemAuthzFacts| Ok(()),
            audit,
        ));
        assert_eq!(code(r), auz::AUZ_DENIED);
        assert_eq!(mem.snapshot(), before);
    }
    let r = block_on(create_namespace(
        &mem,
        &create_scope(A, 0x71, P),
        &ns_name("analytics"),
        &idem_at(P, 3, 0xD3, GEN + 1),
        |_: &SystemAuthzFacts| Ok(()),
        audit,
    ));
    assert_eq!(code(r), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), before);
    // PRESERVE
    create(&mem, P, A, 0x71, "analytics", 4).unwrap();
    assert!(owner_row(&mem, A, 0x71).is_some());
}

/// DENY: a tenant with no TenantRecord is the concealed not-found (404), after the decision, nothing written.
/// PRESERVE: the same create in an existing tenant commits.
#[test]
fn s36b_an_unknown_tenant_is_concealed_and_writes_nothing() {
    let mem = store();
    let before = mem.snapshot();
    assert_eq!(
        code(create(&mem, P, 0x61, 0x71, "analytics", 1)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
    assert!(owner_row(&mem, 0x61, 0x71).is_none() && !has_namespace_rows(&mem, 0x61, 0x71));
    // PRESERVE
    create(&mem, P, A, 0x71, "analytics", 2).unwrap();
}

/// DENY: a name tenant A already holds is `MD_NAMESPACE_NAME_TAKEN` (409), naming no namespace ID, and writes nothing.
/// ALLOW: the same name in tenant B is no conflict.
#[test]
fn s36b_a_taken_name_is_refused_in_its_tenant_and_free_in_another() {
    let mem = store();
    create(&mem, P, A, 0x71, "analytics", 1).unwrap();
    let before = mem.snapshot();
    let refused = create(&mem, P, A, 0x72, "analytics", 2).unwrap_err();
    assert_eq!(refused.code(), md::MD_NAMESPACE_NAME_TAKEN);
    // the refusal echoes no ID, neither the holder's nor the drawn one
    let shown = format!("{refused:?} {refused}");
    for id in [[0x71u8; 16], [0x72u8; 16]] {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.contains(&hex), "{shown}");
    }
    assert_eq!(mem.snapshot(), before);
    assert!(owner_row(&mem, A, 0x72).is_none() && !has_namespace_rows(&mem, A, 0x72));
    // ALLOW: tenant B's own index does not hold it
    create(&mem, P, B, 0x72, "analytics", 3).unwrap();
    assert_eq!(
        name_row(&mem, B, "analytics").unwrap().namespace_id,
        vec![0x72; 16]
    );
    assert_eq!(owner(&mem, B, 0x72).unwrap(), Some(tid(B)));
    assert_eq!(owner(&mem, A, 0x72).unwrap(), None);
}

/// DENY: a drawn namespace that already has rows is `MD_CONFLICT` (never an overwrite), nothing written. PRESERVE:
/// another draw commits.
#[test]
fn s36b_a_drawn_namespace_with_rows_is_a_conflict() {
    let mem = store();
    create(&mem, P, A, 0x71, "analytics", 1).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(create(&mem, P, A, 0x71, "billing", 2)),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    assert!(name_row(&mem, A, "billing").is_none());
    // PRESERVE
    create(&mem, P, A, 0x72, "billing", 3).unwrap();
}

/// DENY: a create that fails after its rows were staged leaves no namespace row behind: (a) the audit closure refuses;
/// (b) the commit itself conflicts (a concurrent request under the same key committed its 0x0B record first).
/// PRESERVE: the same create then commits.
#[test]
fn s36b_a_failed_create_leaves_no_namespace_rows_behind() {
    let mem = store();
    let before = mem.snapshot();
    let r = block_on(create_namespace(
        &mem,
        &create_scope(A, 0x71, P),
        &ns_name("analytics"),
        &idem(P, 1, 0xD1),
        oracle(&Cell::new(0)),
        |_: &NamespaceCreateAudit| Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build()),
    ));
    assert_eq!(code(r), md::MD_VALUE_MALFORMED);
    assert_eq!(mem.snapshot(), before);
    let idem_row = AdminIdempotencyKey {
        actor_id: P,
        idem_key: idem_key_of(&2u64.to_be_bytes()),
    }
    .encode(&tenant_scope(0x01))
    .unwrap();
    let concurrent = AdminIdempotencyRecord(IdempotencyRecord {
        actor_id: P.to_vec(),
        key_fingerprint: 2u64.to_be_bytes().to_vec(),
        binding_digest: vec![0xD2; 32],
        operation: "tenants.namespaces.create".into(),
        status: 201,
        etag_revision: Some(1),
        commit_id: vec![0x77; 16],
        audit_event_id: vec![0xAF; 16],
        audit_partition: 0,
        audit_commit_order: 9,
        committed_unix_ms: 1_800_000_000_000,
        resource_id: vec![0x77; 16],
        answer: Vec::new(),
    });
    let events = t2_events(&mem);
    let r = block_on(create_namespace(
        &mem,
        &create_scope(A, 0x71, P),
        &ns_name("analytics"),
        &idem(P, 2, 0xD2),
        oracle(&Cell::new(0)),
        |a: &NamespaceCreateAudit| {
            plant_system(&mem, idem_row.clone(), &concurrent);
            audit(a)
        },
    ));
    assert_eq!(code(r), md::MD_CONFLICT, "the commit conflicts");
    assert!(owner_row(&mem, A, 0x71).is_none(), "no ownership row");
    assert!(name_row(&mem, A, "analytics").is_none(), "no name row");
    assert!(
        !has_namespace_rows(&mem, A, 0x71),
        "no fence, profile or stripe"
    );
    // (S2.x-M) the root's mirror is staged in the same transaction: the refused commit leaves none
    assert!(
        mirror_of(&mem, A, 0x71, root_of(A)).is_none(),
        "no root mirror"
    );
    assert_eq!(t2_events(&mem), events, "no T2 event");
    // PRESERVE
    create(&mem, P, A, 0x71, "analytics", 3).unwrap();
    assert!(owner_row(&mem, A, 0x71).is_some() && has_namespace_rows(&mem, A, 0x71));
}

/// DENY: only the exact self-marked NamespaceCreate scope of the dispatch's actor is served (another actor's key, a
/// TenantCreate scope, a session generation of 0 are refused before anything is read), and the namespace-authority
/// read takes only a NamespaceAuthzRead scope. PRESERVE: the matching calls are served.
#[test]
fn s36b_only_the_exact_scopes_are_served() {
    let mem = store();
    let before = (mem.snapshot(), mem.begins());
    let asked = Cell::new(0);
    let r = block_on(create_namespace(
        &mem,
        &create_scope(A, 0x71, P),
        &ns_name("analytics"),
        &idem(I, 1, 0xD1),
        oracle(&asked),
        audit,
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    let r = block_on(create_namespace(
        &mem,
        &tenant_scope(A),
        &ns_name("analytics"),
        &idem(P, 1, 0xD1),
        oracle(&asked),
        audit,
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    let r = create_with(
        &mem,
        P,
        A,
        0x71,
        "analytics",
        &idem_at(P, 1, 0xD1, 0),
        &asked,
    );
    assert_eq!(code(r), err::ERR_MALFORMED_MESSAGE);
    assert_eq!(
        code(block_on(namespace_owner(&mem, &create_scope(A, 0x71, P)))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(asked.get(), 0);
    assert_eq!((mem.snapshot(), mem.begins()), before);
    // PRESERVE
    create(&mem, P, A, 0x71, "analytics", 1).unwrap();
    assert_eq!(owner(&mem, A, 0x71).unwrap(), Some(tid(A)));
}

/// (S2.x-M) The ring key the test sealer seals the added credential's secret with.
const RING_KEY: [u8; 32] = [0x6c; 32];
/// The added credential's secret.
const SECRET: [u8; nv_stx_auth::s3cred::SECRET_LEN] = [0x5d; nv_stx_auth::s3cred::SECRET_LEN];

/// `who` (a tenant root) adds its own S3 credential `akid` in `(t, n)` through `add_tenant_user_credential`, the product
/// path of `POST /v1/tenants/{t}/users/{who}/s3-credentials`, granted on super administrator `P`'s System allow (its
/// binding `[0xB1; 16]`, planted at record revision 1), self-marked with `commit(c)`.
fn root_adds_own_key(
    mem: &Mem,
    t: u8,
    n: u8,
    who: [u8; 16],
    c: u8,
    akid: &str,
) -> Result<crate::principal_admin::TenantUserCreated, MdError> {
    use crate::principal_admin::{CreatePrincipalRequest, CreatedIds, add_tenant_user_credential};
    use nv_stx_metadata::authority::{IngressWriteFacts, OutboxEventDraft};
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_types::id::{CredentialId, OutboxEventId};
    let allow = IngressWriteFacts {
        principal: pid(P),
        principal_state_generation: GEN,
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
        binding_revision: 1,
    };
    let s = MetadataScope::for_test_tenant_user_s3_credential_create(
        pair(t, n),
        allow,
        pid(who),
        commit(c),
        deadline(),
    );
    let req = CreatePrincipalRequest {
        scope: &s,
        principal: pid(who),
        credential: CredentialId::from_bytes([c; 16]).unwrap(),
        access_key_id: akid,
        secret: &SECRET,
        created_at_ms: 1_800_000_000_000,
        commit_id: commit(c),
    };
    let key = ProfileIdempotency {
        operation: "tenants.users.s3_credentials.create".into(),
        ..idem(P, 0x2000 + u64::from(c), c)
    };
    let sealer = nv_stx_auth::s3cred::seal::RingSecretSealer::new(Some((
        1,
        zeroize::Zeroizing::new(RING_KEY),
    )))
    .unwrap();
    block_on(add_tenant_user_credential(
        mem,
        &sealer,
        &req,
        &key,
        |ids: &CreatedIds<'_>| {
            Ok((
                OutboxEventDraft {
                    event_id: OutboxEventId::from_bytes([0xE7; 16]).unwrap(),
                    class: EventClass::AuditRequired,
                    partition: 0,
                    time_ns: 1,
                    commit_id: Some(commit(c)),
                    policy_generation: 1,
                    trace_id: None,
                    data: [
                        ids.principal.as_bytes().as_slice(),
                        ids.credential.as_bytes(),
                    ]
                    .concat(),
                },
                [0xAF; 16],
            ))
        },
    ))
}

/// (S2.x-M, XO GO of 22 November 2026; SEAM-14 INV-AUZ-62 and §3.8 check 4) ALLOW: after a namespace create, tenant A's
/// root mints its own S3 key there through the product add-credential path (before the create its request is the
/// concealed not-found, nothing written). DENY on the same fixture: tenant B's root (homed in B, a member of B's new
/// namespace only) gets the concealed `ERR_CONCEALED_NOT_FOUND` for A's namespace, and A's root for B's, each with the
/// store byte-identical; neither root gains a mirror in the other tenant's namespace. PRESERVE: B's root mints its own
/// key in B's namespace.
#[test]
fn s2xm_a_new_namespace_lets_its_tenant_root_mint_its_own_s3_key_and_no_other_root() {
    const AKID_A: &str = "NXWWWWWWWWWWWWWWWWWW";
    const AKID_B: &str = "NXYYYYYYYYYYYYYYYYYY";
    let mem = store();
    let before = mem.snapshot();
    assert_eq!(
        code(root_adds_own_key(&mem, A, 0x71, root_of(A), 0xC1, AKID_A)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
    create(&mem, P, A, 0x71, "analytics", 1).unwrap();
    create(&mem, P, B, 0x72, "analytics", 2).unwrap();
    // DENY: another tenant's root, in either direction: concealed, nothing written
    let before = mem.snapshot();
    for (t, n, who, c, akid) in [
        (A, 0x71, root_of(B), 0xC2, AKID_B),
        (B, 0x72, root_of(A), 0xC3, AKID_A),
    ] {
        assert_eq!(
            code(root_adds_own_key(&mem, t, n, who, c, akid)),
            err::ERR_CONCEALED_NOT_FOUND
        );
        assert_eq!(mem.snapshot(), before, "nothing written");
        assert!(mirror_of(&mem, t, n, who).is_none());
    }
    // ALLOW: A's root mints its own key in A's new namespace
    let out = root_adds_own_key(&mem, A, 0x71, root_of(A), 0xC4, AKID_A).unwrap();
    assert_eq!(
        (out.principal, out.access_key_id.as_str(), out.replayed),
        (pid(root_of(A)), AKID_A, false)
    );
    assert_ne!(mem.snapshot(), before);
    // PRESERVE: B's root in B's namespace
    root_adds_own_key(&mem, B, 0x72, root_of(B), 0xC5, AKID_B).unwrap();
}

/// (S2.x-M2) The stored key of `who`'s mirror in `(t, n)`.
fn mirror_key(t: u8, n: u8, who: [u8; 16]) -> Vec<u8> {
    PrincipalMirrorKey {
        principal: pid(who),
    }
    .encode(&create_scope(t, n, P))
    .unwrap()
}

/// (S2.x-M2) `(t, n)` created as a namespace create wrote it before S2.x-M: every row of the create but its root's
/// mirror (removed after the create, so the rest is byte for byte the product's).
fn pre_fix_namespace(mem: &Mem, t: u8, n: u8, name: &str, fp: u64) {
    create(mem, P, t, n, name, fp).unwrap();
    mem.remove_value(&mirror_key(t, n, root_of(t)));
    assert!(mirror_of(mem, t, n, root_of(t)).is_none());
}

/// The number of principal mirror rows (PolicyStripe `0x05`, `scope_kind` `0x03`) stored under `(t, n)`.
fn mirror_rows(mem: &Mem, t: u8, n: u8) -> usize {
    let key = mirror_key(t, n, root_of(t));
    // the namespace header, the family byte and `scope_kind`: every mirror of the namespace shares them
    let prefix = key.get(..key.len() - 18).unwrap();
    mem.snapshot()
        .keys()
        .filter(|k| k.starts_with(prefix))
        .count()
}

/// (S2.x-M2, XO order of 22 November 2026; SEAM-14 INV-AUZ-62) ALLOW: in a namespace created before S2.x-M (no root
/// mirror), the tenant root's first add-credential backfills its mirror exactly once, the row a create writes since
/// S2.x-M, and the root mints its own S3 key. A second run is a no-op: the replay writes nothing at all, and a second
/// credential under a new key leaves the mirror's stored bytes unchanged (no rewrite, still one mirror row).
#[test]
fn s2xm2_a_pre_fix_namespace_backfills_its_root_mirror_once_and_the_root_mints_its_key() {
    const AKID_1: &str = "NXKKKKKKKKKKKKKKKKKK";
    const AKID_2: &str = "NXLLLLLLLLLLLLLLLLLL";
    let mem = store();
    pre_fix_namespace(&mem, A, 0x71, "analytics", 1);
    assert_eq!(mirror_rows(&mem, A, 0x71), 0);
    // ALLOW: the root mints its own key; its mirror is backfilled with the add
    let out = root_adds_own_key(&mem, A, 0x71, root_of(A), 0xC1, AKID_1).unwrap();
    assert_eq!(
        (out.principal, out.access_key_id.as_str(), out.replayed),
        (pid(root_of(A)), AKID_1, false)
    );
    assert_eq!(
        mirror_of(&mem, A, 0x71, root_of(A)),
        Some(PrincipalMirror::new(
            &pid(root_of(A)),
            1,
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(tid(A)),
            true
        ))
    );
    assert_eq!(mirror_rows(&mem, A, 0x71), 1, "exactly the root's row");
    // a second run: the replay is a no-op, store byte-identical
    let before = mem.snapshot();
    let again = root_adds_own_key(&mem, A, 0x71, root_of(A), 0xC1, AKID_1).unwrap();
    assert!(again.replayed);
    assert_eq!(mem.snapshot(), before, "a replay writes nothing");
    // and a second credential under a new key never rewrites the mirror
    let stored = before.get(&mirror_key(A, 0x71, root_of(A))).cloned();
    root_adds_own_key(&mem, A, 0x71, root_of(A), 0xC2, AKID_2).unwrap();
    assert_eq!(
        mem.snapshot()
            .get(&mirror_key(A, 0x71, root_of(A)))
            .cloned(),
        stored,
        "the mirror's bytes are unchanged"
    );
    assert_eq!(mirror_rows(&mem, A, 0x71), 1);
}

/// (S2.x-M2) Never an overwrite: an existing root mirror in another state is untouched. An Inactive one answers the
/// concealed `ERR_CONCEALED_NOT_FOUND` with the store byte-identical (no resurrection); an Active one at another
/// generation lets the add proceed and keeps its stored bytes (never rewritten to generation 1).
#[test]
fn s2xm2_an_existing_root_mirror_in_any_state_is_never_rewritten() {
    const AKID_1: &str = "NXMMMMMMMMMMMMMMMMMM";
    let mem = store();
    pre_fix_namespace(&mem, A, 0x71, "analytics", 1);
    let key = mirror_key(A, 0x71, root_of(A));
    let plant = |generation: u64, active: bool| {
        let m = PrincipalMirror::new(
            &pid(root_of(A)),
            generation,
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(tid(A)),
            active,
        );
        mem.insert_value(
            key.clone(),
            crate::record_value::encode_owned(&pair(A, 0x71), &key, &m).unwrap(),
        );
    };
    // DENY: an Inactive membership stays Inactive and concealed, nothing written
    plant(4, false);
    let before = mem.snapshot();
    assert_eq!(
        code(root_adds_own_key(&mem, A, 0x71, root_of(A), 0xC1, AKID_1)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(
        mem.snapshot(),
        before,
        "nothing written, the mirror untouched"
    );
    // PRESERVE: an Active mirror at generation 5 admits the add and is not rewritten
    plant(5, true);
    let stored = mem.snapshot().get(&key).cloned();
    root_adds_own_key(&mem, A, 0x71, root_of(A), 0xC2, AKID_1).unwrap();
    assert_eq!(mem.snapshot().get(&key).cloned(), stored);
    assert_eq!(mirror_of(&mem, A, 0x71, root_of(A)).unwrap().generation, 5);
}

/// (S2.x-M2; SEAM-14 INV-AUZ-15) DENY: in tenant A's pre-fix namespace, tenant B's root (a root, but of another
/// tenant) and a principal that is no root at all each get the concealed `ERR_CONCEALED_NOT_FOUND`, the store
/// byte-identical and no mirror of theirs added. PRESERVE on the same fixture: A's own root is backfilled and mints its
/// key, and B's root still mints its own in B's pre-fix namespace, each adding only its own mirror.
#[test]
fn s2xm2_the_backfill_never_adds_another_tenants_root_or_a_non_root() {
    const AKID_A: &str = "NXNNNNNNNNNNNNNNNNNN";
    const AKID_B: &str = "NXPPPPPPPPPPPPPPPPPP";
    const NOBODY: [u8; 16] = [0x77; 16];
    let mem = store();
    pre_fix_namespace(&mem, A, 0x71, "analytics", 1);
    pre_fix_namespace(&mem, B, 0x72, "analytics", 2);
    let before = mem.snapshot();
    for (who, c, what) in [
        (root_of(B), 0xC1, "another tenant's root"),
        (NOBODY, 0xC2, "no root"),
    ] {
        assert_eq!(
            code(root_adds_own_key(&mem, A, 0x71, who, c, AKID_B)),
            err::ERR_CONCEALED_NOT_FOUND,
            "{what}"
        );
        assert_eq!(mem.snapshot(), before, "{what}: nothing written");
        assert!(mirror_of(&mem, A, 0x71, who).is_none(), "{what}");
    }
    // and A's root in B's namespace
    assert_eq!(
        code(root_adds_own_key(&mem, B, 0x72, root_of(A), 0xC3, AKID_A)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: each root in its own tenant's namespace, one mirror each
    root_adds_own_key(&mem, A, 0x71, root_of(A), 0xC4, AKID_A).unwrap();
    root_adds_own_key(&mem, B, 0x72, root_of(B), 0xC5, AKID_B).unwrap();
    assert_eq!(mirror_rows(&mem, A, 0x71), 1);
    assert_eq!(mirror_rows(&mem, B, 0x72), 1);
    assert!(mirror_of(&mem, A, 0x71, root_of(B)).is_none());
    assert!(mirror_of(&mem, B, 0x72, root_of(A)).is_none());
}

// --- q192 (i): ReadPolicyState's namespace_owner from the rows these writers store ---------------------------------

/// The `namespace_owner` the LB adapter answers for `(t, n)` over every row `mem` holds (the product path: no
/// stand-ins), read through one policy snapshot as `ReadPolicyState` reads it.
fn answered_owner(mem: &Mem, t: u8, n: u8) -> Result<Option<PrincipalId>, MdError> {
    use crate::lb_adapter::PolicyStateStore as _;
    let mut rows = crate::test_doubles::MemPolicyStore::default();
    for (k, v) in mem.snapshot() {
        rows.insert(k, v);
    }
    block_on(async {
        let mut snap = rows.snapshot().await?;
        crate::lb_adapter::ns_owner::namespace_owner(
            &mut snap,
            &pair(t, n),
            &crate::lb_adapter::NoStandIns,
        )
        .await
    })
}

/// The owner-only decision (no provider selected) of `who` asking `action` on the namespace target of `(t, n)`, with
/// `owner` as the snapshot's namespace owner. The guards are the ones an lb reads for `who` (present); the owner is the
/// value under test.
fn namespace_decision(
    t: u8,
    n: u8,
    owner: Option<PrincipalId>,
    who: [u8; 16],
    action: &str,
) -> nv_stx_auth::decision::DecisionEffect {
    use nv_stx_auth::decision::{
        AuthorizationEvaluator as _, AuthzRequest, AuthzTarget, OwnerOnlyEvaluator,
        PolicySnapshot as AuthzSnapshot,
    };
    use nv_stx_types::{PolicyGuardKey, PolicyGuardSet};
    let g = |v| core::num::NonZeroU64::new(v).unwrap();
    let snap = AuthzSnapshot {
        role_grants: None,
        scope: pair(t, n),
        bucket: None,
        policy_generation: nv_stx_types::generation::PolicyGeneration::new(1).unwrap(),
        bucket_owner: None,
        namespace_owner: owner,
        bucket_policy: None,
        namespace_member: Some(pid(who)),
        guards: PolicyGuardSet::new(vec![
            (PolicyGuardKey::NsPolicy { stripe: 0 }, g(1)),
            (
                PolicyGuardKey::PrincipalMirror {
                    principal: pid(who),
                },
                g(1),
            ),
            (PolicyGuardKey::TenantMirror, g(1)),
        ])
        .unwrap(),
    };
    let req = AuthzRequest {
        scope: pair(t, n),
        principal: pid(who),
        action: action.parse().unwrap(),
        target: AuthzTarget::Namespace,
    };
    OwnerOnlyEvaluator.evaluate(&req, &snap).unwrap().effect
}

/// q192 (i), ALLOW: a namespace created through the API (`create_tenant`, then `create_namespace`: the rows the product
/// writes, nothing planted) answers its tenant's root as `namespace_owner` on the product path, which holds no stand-in
/// and no catalog row, and the owner-only decision lets that root create a bucket in it. DENY on the same rows: a
/// non-root principal of the tenant is not the owner (`NotOwner`); tenant B's scope of A's namespace ID, A's tenant with
/// a namespace it never created and tenant B (rows, but no namespace) answer no owner, which the decision denies
/// (`OwnerUnknown`).
#[test]
fn ct_md_65_q192_an_api_created_namespace_answers_its_tenant_root_and_the_root_creates_a_bucket() {
    use nv_stx_auth::decision::{DecisionEffect, DenyReason};
    let mem = store();
    create(&mem, P, A, 0x71, "analytics", 1).unwrap();
    let root = pid(root_of(A));
    // ALLOW: the stored rows name A's root, and the root creates a bucket
    let owner = answered_owner(&mem, A, 0x71).unwrap();
    assert_eq!(owner, Some(root));
    assert_eq!(
        namespace_decision(A, 0x71, owner, root_of(A), "s3:CreateBucket"),
        DecisionEffect::Allow
    );
    // DENY: a non-root principal of tenant A is not the namespace owner
    assert_eq!(
        namespace_decision(A, 0x71, owner, [0x77; 16], "s3:CreateBucket"),
        DecisionEffect::Deny(DenyReason::NotOwner)
    );
    // DENY: B's root is not A's namespace owner either
    assert_eq!(
        namespace_decision(A, 0x71, owner, root_of(B), "s3:CreateBucket"),
        DecisionEffect::Deny(DenyReason::NotOwner)
    );
    // DENY tenancy and unlisted: tenant B's scope of A's namespace ID, a namespace A never created, and tenant B (its
    // tenant record stored, no namespace) all answer no owner, and the decision then denies even the tenant's root
    for (t, n) in [(B, 0x71), (A, 0x72), (B, 0x72)] {
        assert_eq!(
            answered_owner(&mem, t, n).unwrap(),
            None,
            "({t:#x}, {n:#x})"
        );
        assert_eq!(
            namespace_decision(t, n, None, root_of(t), "s3:CreateBucket"),
            DecisionEffect::Deny(DenyReason::OwnerUnknown),
            "({t:#x}, {n:#x})"
        );
    }
    // PRESERVE after B creates its own namespace: each root owns its own, never the other's
    create(&mem, P, B, 0x72, "analytics", 2).unwrap();
    assert_eq!(
        answered_owner(&mem, B, 0x72).unwrap(),
        Some(pid(root_of(B)))
    );
    assert_eq!(answered_owner(&mem, A, 0x71).unwrap(), Some(root));
    assert_eq!(answered_owner(&mem, B, 0x71).unwrap(), None);
}
