//! (S4.19 T3 user grant; SEAM-21 PrincipalNamespaceGrant 0x02 under PrincipalEnvelope 0x04) The gate pins of the three
//! user-grant scopes: purpose 41's admitted set as a pure function of the scope's (kind, namespace, user), with the
//! kind-0x01 set enumerated as a regression; the LimitsAdmin TenantUser writer; and a namespace's install of a user's
//! grant. Every ALLOW is paired with the DENY another user's, another tenant's or the other kind's key gets. Forged keys
//! are written out from their layout (never derived from the gate).

use super::*;
use crate::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey};
use crate::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, BudgetGrantKey, GrantInstanceKey, LimitsConfigKey,
    OutboxEventKey, PrincipalKey, RoleBindingKey, TenantRecordKey, UsageCounterShardKey,
};
use crate::key::{AdminScope, KeyBuf};
use crate::outbox::EventClass;
use crate::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use crate::records::budget_grant::{BudgetGrant, GrantAmount, GrantInstance};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::limits_changed::LimitsChanged;
use crate::records::limits_config::LimitsConfigDocument;
use crate::records::outbox::{OutboxEvent, event_type};
use crate::records::quota::UsageCounterShard;
use crate::records::role_binding::RoleBinding;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::{CommitId, GrantId, OutboxEventId, PrincipalId, RoleBindingId, TenantId};

const ACTOR: [u8; 16] = [0x5A; 16];
const USER: [u8; 16] = [0x77; 16];
const OTHER_USER: [u8; 16] = [0x78; 16];
const FP: &str = "a1b2c3d401020304";

fn p(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn commit() -> CommitId {
    CommitId::from_bytes([0xC5; 16]).unwrap()
}
fn kind1() -> MetadataScope {
    MetadataScope::for_test_budget_grant_admin(
        tenant(),
        ns(2),
        0x01,
        p(ACTOR),
        commit(),
        deadline(),
    )
}
fn kind2() -> MetadataScope {
    MetadataScope::for_test_principal_budget_grant_admin(
        tenant(),
        ns(2),
        p(USER),
        p(ACTOR),
        commit(),
        deadline(),
    )
}
fn tenant_user() -> MetadataScope {
    MetadataScope::for_test_user_limits_admin(
        tenant(),
        None,
        p(USER),
        commit(),
        deadline(),
        Some(p(ACTOR)),
    )
}
fn user_install() -> MetadataScope {
    MetadataScope::for_test_user_limits_admin(
        tenant(),
        Some(ns(2)),
        p(USER),
        commit(),
        deadline(),
        Some(p(ACTOR)),
    )
}
/// A `0x0A` key from its layout: `01 10 0A ‖ tenant ‖ kind ‖ namespace|zero ‖ user|zero`.
fn grant_bytes(t: [u8; 16], kind: u8, n: Option<[u8; 16]>, u: Option<[u8; 16]>) -> Vec<u8> {
    let mut k = KeyBuf::infrastructure(0x0A);
    k.id(&t)
        .unwrap()
        .u8(kind)
        .id_or_zero(n.as_ref())
        .unwrap()
        .id_or_zero(u.as_ref())
        .unwrap();
    k.finish().unwrap()
}
/// An administrative key of `family` under `admin`, with `tail` appended.
fn admin_key(admin: AdminScope, family: u8, tail: impl FnOnce(&mut KeyBuf)) -> Vec<u8> {
    let mut k = KeyBuf::administrative(admin, family).unwrap();
    tail(&mut k);
    k.finish().unwrap()
}
fn own_tenant() -> AdminScope {
    AdminScope::Tenant(*tenant().as_bytes())
}

/// Every point key the two kinds could name, by name: the universe the admitted sets are drawn from.
fn universe() -> Vec<(&'static str, u8, Vec<u8>)> {
    let t = *tenant().as_bytes();
    let principal = |home: AdminScope, who: [u8; 16]| {
        admin_key(home, 0x04, |k| {
            k.id(&who).unwrap();
        })
    };
    vec![
        ("k1 grant", 0x0A, grant_bytes(t, 0x01, Some([2; 16]), None)),
        ("0x03 envelope", 0x0A, grant_bytes(t, 0x03, None, None)),
        (
            "k2 grant",
            0x0A,
            grant_bytes(t, 0x02, Some([2; 16]), Some(USER)),
        ),
        (
            "0x04 envelope",
            0x0A,
            grant_bytes(t, 0x04, None, Some(USER)),
        ),
        (
            "k2 grant of another user",
            0x0A,
            grant_bytes(t, 0x02, Some([2; 16]), Some(OTHER_USER)),
        ),
        (
            "k2 grant in another namespace",
            0x0A,
            grant_bytes(t, 0x02, Some([3; 16]), Some(USER)),
        ),
        (
            "0x04 envelope of another user",
            0x0A,
            grant_bytes(t, 0x04, None, Some(OTHER_USER)),
        ),
        (
            "0x04 envelope of the actor",
            0x0A,
            grant_bytes(t, 0x04, None, Some(ACTOR)),
        ),
        (
            "k2 grant of another tenant",
            0x0A,
            grant_bytes([9; 16], 0x02, Some([2; 16]), Some(USER)),
        ),
        (
            "0x04 envelope of another tenant",
            0x0A,
            grant_bytes([9; 16], 0x04, None, Some(USER)),
        ),
        (
            "tenant doc",
            0x09,
            admin_key(own_tenant(), 0x09, |k| {
                k.u8(0x02).id(&t).unwrap();
            }),
        ),
        ("tenant record", 0x01, admin_key(own_tenant(), 0x01, |_| {})),
        ("actor 0x04", 0x04, principal(own_tenant(), ACTOR)),
        ("user 0x04", 0x04, principal(own_tenant(), USER)),
        (
            "another user 0x04",
            0x04,
            principal(own_tenant(), OTHER_USER),
        ),
        (
            "user 0x04 of another tenant",
            0x04,
            principal(AdminScope::Tenant([9; 16]), USER),
        ),
        (
            "system-home user 0x04",
            0x04,
            principal(AdminScope::System, USER),
        ),
    ]
}

fn admitted(g: &ScopeGate) -> Vec<&'static str> {
    universe()
        .into_iter()
        .filter(|(_, family, key)| {
            match family {
                0x0A => g.get::<BudgetGrant>(key),
                0x09 => g.get::<LimitsConfigDocument>(key),
                0x01 => g.get::<TenantRecord>(key),
                _ => g.get::<PrincipalRecord>(key),
            }
            .is_ok()
        })
        .map(|(name, _, _)| name)
        .collect()
}

/// REGRESSION (kind 0x01) and ALLOW (kind 0x02): purpose 41's admitted point keys, enumerated over one universe of
/// candidates. Kind 0x01 admits exactly today's set (its grant, the 0x03 envelope, the tenant document, the tenant record,
/// the actor's row); kind 0x02 exactly its own (ns, user) 0x02 key, that user's 0x04 envelope, the tenant record, the
/// actor's row and the user's row. Cross-kind DENY both ways follows from the two sets (kind 0x01 reaches no user key,
/// kind 0x02 no 0x01 grant, 0x03 envelope or document). A (kind, user) pairing no kernel mints reaches nothing.
#[test]
fn s419_t3_purpose_41_admits_a_pure_function_of_kind_namespace_and_user() {
    let g1 = ScopeGate::new(&kind1()).unwrap();
    assert_eq!(
        admitted(&g1),
        vec![
            "k1 grant",
            "0x03 envelope",
            "tenant doc",
            "tenant record",
            "actor 0x04"
        ]
    );
    let g2 = ScopeGate::new(&kind2()).unwrap();
    assert_eq!(
        admitted(&g2),
        vec![
            "k2 grant",
            "0x04 envelope",
            "tenant record",
            "actor 0x04",
            "user 0x04"
        ]
    );
    // a kind-0x02 scope with no user (no kernel mints one) reaches nothing
    let orphan = MetadataScope::for_test_budget_grant_admin(
        tenant(),
        ns(2),
        0x02,
        p(ACTOR),
        commit(),
        deadline(),
    );
    assert!(admitted(&ScopeGate::new(&orphan).unwrap()).is_empty());
    // the tenant prefix scan is the same for both kinds
    let mut pre = KeyBuf::infrastructure(0x0A);
    pre.id(tenant().as_bytes()).unwrap();
    let start = pre.as_bytes().to_vec();
    let range = KeyRange {
        end: crate::key::strinc(&start).unwrap(),
        start,
    };
    g1.scan_bounded::<BudgetGrant>(&range, 2).unwrap();
    g2.scan_bounded::<BudgetGrant>(&range, 2).unwrap();
}

/// ALLOW kind 0x02: the grant inserted or moved by compare-and-set at its read revision; the user's 0x04 envelope
/// inserted, or rewritten by compare-and-set with exactly the body read (the issuers' serialization point). DENY: the
/// envelope rewritten with other amounts or at another revision, an unconditional put, a delete, and a write of the
/// kind-0x01 grant or the 0x03 envelope.
#[test]
fn s419_t3_kind_0x02_writes_its_grant_and_its_envelope_only() {
    let s = kind2();
    let mut g = ScopeGate::new(&s).unwrap();
    let t = *tenant().as_bytes();
    let grant = BudgetGrantKey::principal_grant(tenant(), ns(2), p(USER))
        .encode(&s)
        .unwrap();
    let env = BudgetGrantKey::principal_envelope(tenant(), p(USER))
        .encode(&s)
        .unwrap();
    assert_eq!(grant, grant_bytes(t, 0x02, Some([2; 16]), Some(USER)));
    assert_eq!(env, grant_bytes(t, 0x04, None, Some(USER)));
    let v = BudgetGrant::default();
    g.read::<BudgetGrant>(&grant, None);
    g.put(&grant, &v, Some(None)).unwrap();
    g.put(&env, &v, Some(None)).unwrap();
    let read_env = BudgetGrant {
        grant_id: vec![0x48; 16],
        grant_kind: 0x04,
        tenant_id: t.to_vec(),
        namespace_id: vec![0; 16],
        user_id: USER.to_vec(),
        amounts: vec![GrantAmount {
            dimension: 0x0004,
            amount: [vec![3], 500u64.to_be_bytes().to_vec()].concat(),
        }],
        grant_generation: 1,
        fence: 1,
        state: 2,
        ..BudgetGrant::default()
    };
    g.read::<BudgetGrant>(
        &env,
        Some(&Versioned {
            record: read_env.clone(),
            revision: 5,
        }),
    );
    let mut raised = read_env.clone();
    raised.amounts[0].amount = [vec![3], 900u64.to_be_bytes().to_vec()].concat();
    scope_violation(
        g.put(&env, &raised, Some(Some(5))),
        "an envelope rewrite with other amounts",
    );
    scope_violation(
        g.put(&env, &read_env, Some(Some(4))),
        "an envelope rewrite at another revision",
    );
    g.put(&env, &read_env, Some(Some(5))).unwrap();
    scope_violation(g.put(&grant, &v, None), "an unconditional grant put");
    scope_violation(g.delete::<BudgetGrant>(&grant), "a grant delete");
    scope_violation(
        g.put(&grant_bytes(t, 0x01, Some([2; 16]), None), &v, Some(None)),
        "the namespace's 0x01 grant",
    );
    scope_violation(
        g.put(&grant_bytes(t, 0x03, None, None), &v, Some(None)),
        "the 0x03 tenant envelope",
    );
    scope_violation(
        g.put(
            &grant_bytes(t, 0x04, None, Some(OTHER_USER)),
            &v,
            Some(None),
        ),
        "another user's envelope",
    );
    // and kind 0x01 writes no user key
    let s1 = kind1();
    let mut g1 = ScopeGate::new(&s1).unwrap();
    scope_violation(
        g1.put(&grant, &v, Some(None)),
        "kind 0x01 writing a 0x02 grant",
    );
    scope_violation(
        g1.put(&env, &v, Some(None)),
        "kind 0x01 writing a 0x04 envelope",
    );
}

/// ALLOW: the TenantUser writer's own actor's AdminIdempotency `0x0B`, the T2 head and an event under its own tenant,
/// its owner rows and its target user's `0x04` homed in its tenant. DENY: any LimitsConfig `0x09` document (the tenant's
/// or a namespace's), a System `0x06` row, its actor's system-home `0x04`, another user's `0x04` (same tenant), the user's
/// row under another tenant, another actor's `0x0B`, and another tenant's T2 head.
#[test]
fn s419_t3_the_tenant_user_writer_reaches_its_own_user_only() {
    let s = tenant_user();
    assert!(crate::admin_audit::is_tenant_user_limits_admin(&s));
    assert!(!crate::admin_audit::is_tenant_limits_admin(&s));
    let mut g = ScopeGate::new(&s).unwrap();
    let idem = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: FP.into(),
    }
    .encode(&s)
    .unwrap();
    g.get::<AdminIdempotencyRecord>(&idem).unwrap();
    g.put(
        &idem,
        &AdminIdempotencyRecord(IdempotencyRecord::default()),
        Some(None),
    )
    .unwrap();
    let head = AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<AdminAuditHead>(&head).unwrap();
    g.put(&head, &AdminAuditHead { next_seq: 2 }, Some(None))
        .unwrap();
    let ev = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&s)
    .unwrap();
    g.put(
        &ev,
        &AdminAuditEvent::new(vec![0x5E; 32]).unwrap(),
        Some(None),
    )
    .unwrap();
    g.get::<TenantRecord>(&TenantRecordKey { tenant: tenant() }.encode(&s).unwrap())
        .unwrap();
    for who in [ACTOR, USER] {
        let k = PrincipalKey {
            home: Some(tenant()),
            principal: p(who),
        }
        .encode(&s)
        .unwrap();
        g.get::<PrincipalRecord>(&k).unwrap();
    }
    // DENY
    let t = *tenant().as_bytes();
    for (what, doc) in [
        (
            "the tenant's 0x09",
            admin_key(own_tenant(), 0x09, |k| {
                k.u8(0x02).id(&t).unwrap();
            }),
        ),
        (
            "a namespace's 0x09",
            admin_key(own_tenant(), 0x09, |k| {
                k.u8(0x03).id(&[2; 16]).unwrap();
            }),
        ),
    ] {
        scope_violation(g.get::<LimitsConfigDocument>(&doc), what);
        scope_violation(
            g.put(&doc, &LimitsConfigDocument::default(), Some(None)),
            what,
        );
    }
    let codec_doc = LimitsConfigKey::tenant(tenant()).encode(&s).unwrap();
    scope_violation(
        g.get::<LimitsConfigDocument>(&codec_doc),
        "the tenant's 0x09 by the codec",
    );
    let rb = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s);
    if let Ok(rb) = rb {
        scope_violation(g.get::<RoleBinding>(&rb), "a System 0x06 row");
    }
    scope_violation(g.scan_of::<RoleBinding>(), "the System 0x06 range");
    for (what, key) in [
        (
            "the actor's system-home 0x04",
            admin_key(AdminScope::System, 0x04, |k| {
                k.id(&ACTOR).unwrap();
            }),
        ),
        (
            "another user's 0x04",
            admin_key(own_tenant(), 0x04, |k| {
                k.id(&OTHER_USER).unwrap();
            }),
        ),
        (
            "the user under another tenant",
            admin_key(AdminScope::Tenant([9; 16]), 0x04, |k| {
                k.id(&USER).unwrap();
            }),
        ),
    ] {
        scope_violation(g.get::<PrincipalRecord>(&key), what);
    }
    let foreign_idem = admin_key(own_tenant(), 0x0B, |k| {
        k.id(&OTHER_USER).unwrap().esc(FP.as_bytes());
    });
    scope_violation(
        g.get::<AdminIdempotencyRecord>(&foreign_idem),
        "another actor's 0x0B",
    );
    let foreign_head = admin_key(AdminScope::Tenant([9; 16]), 0x21, |k| {
        k.u16(0);
    });
    scope_violation(
        g.put(&foreign_head, &AdminAuditHead { next_seq: 2 }, Some(None)),
        "another tenant's T2 head",
    );
    // the codec refuses another tenant's user key outright
    assert!(
        PrincipalKey {
            home: Some(TenantId::from_bytes([9; 16]).unwrap()),
            principal: p(USER),
        }
        .encode(&s)
        .is_err()
    );
}

fn outbox(class: EventClass, data: Vec<u8>) -> OutboxEvent {
    OutboxEvent {
        id: vec![0xE3; 16],
        r#type: event_type(class),
        commit_order: 1,
        policy_generation: 1,
        data,
        ..OutboxEvent::default()
    }
}

/// ALLOW: a namespace's install of its target user's grant: a kind-0x02 GrantInstance, the user's `0x06` shards, and one
/// `limits.changed {0x06, user}` after the instance write. DENY: the namespace's own `0x03` shard and a kind-0x01
/// instance, another user's `0x06` shard, `limits.changed` naming the namespace or another user; and the namespace
/// target (no user) writes no `0x06` shard, no kind-0x02 instance and emits no `{0x06, user}`.
#[test]
fn s419_t3_a_user_install_writes_its_own_users_rows_only() {
    let s = user_install();
    let mut g = ScopeGate::new(&s).unwrap();
    let grant = GrantId::from_bytes([0x49; 16]).unwrap();
    let k2 = GrantInstanceKey {
        grant_kind: 0x02,
        grant,
    }
    .encode(&s)
    .unwrap();
    let k1 = GrantInstanceKey {
        grant_kind: 0x01,
        grant,
    }
    .encode(&s)
    .unwrap();
    let own = UsageCounterShardKey::principal_in_namespace(p(USER), 4, 0)
        .encode(&s)
        .unwrap();
    let other = UsageCounterShardKey::principal_in_namespace(p(OTHER_USER), 4, 0)
        .encode(&s)
        .unwrap();
    let ns_shard = UsageCounterShardKey::namespace(ns(2), 4, 0)
        .encode(&s)
        .unwrap();
    let ev_key = |order: u64| {
        OutboxEventKey {
            partition: 0,
            commit_order: order,
            event: OutboxEventId::from_bytes([0xE3; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap()
    };
    let user_event = || {
        outbox(
            EventClass::LimitsChanged,
            LimitsChanged::principal_in_namespace(USER, 2)
                .encode_data()
                .unwrap(),
        )
    };
    // DENY before the install
    scope_violation(
        g.put(&ev_key(1), &user_event(), Some(None)),
        "limits.changed before the instance write",
    );
    scope_violation(
        g.put(&k1, &GrantInstance::default(), Some(None)),
        "a kind-0x01 instance",
    );
    scope_violation(g.get::<GrantInstance>(&k1), "a kind-0x01 instance read");
    scope_violation(
        g.put(&ns_shard, &UsageCounterShard::default(), Some(None)),
        "the namespace's 0x03 shard",
    );
    scope_violation(
        g.put(&other, &UsageCounterShard::default(), Some(None)),
        "another user's 0x06 shard",
    );
    scope_violation(
        g.get::<UsageCounterShard>(&other),
        "another user's 0x06 shard read",
    );
    // ALLOW
    g.get::<GrantInstance>(&k2).unwrap();
    g.put(&k2, &GrantInstance::default(), Some(None)).unwrap();
    g.get::<UsageCounterShard>(&own).unwrap();
    g.put(&own, &UsageCounterShard::default(), Some(None))
        .unwrap();
    // DENY: the wrong event's scope
    scope_violation(
        g.put(
            &ev_key(1),
            &outbox(
                EventClass::LimitsChanged,
                LimitsChanged::namespace(*ns(2).as_bytes(), 2)
                    .encode_data()
                    .unwrap(),
            ),
            Some(None),
        ),
        "limits.changed naming the namespace from a user install",
    );
    scope_violation(
        g.put(
            &ev_key(1),
            &outbox(
                EventClass::LimitsChanged,
                LimitsChanged::principal_in_namespace(OTHER_USER, 2)
                    .encode_data()
                    .unwrap(),
            ),
            Some(None),
        ),
        "limits.changed naming another user",
    );
    g.put(&ev_key(1), &user_event(), Some(None)).unwrap();
    scope_violation(
        g.put(&ev_key(2), &user_event(), Some(None)),
        "a second limits.changed",
    );
    // the namespace target (no user) cannot reach the user's rows or emit the user's event
    let nt = MetadataScope::for_test_limits_admin(
        tenant(),
        Some(ns(2)),
        commit(),
        deadline(),
        Some(p(ACTOR)),
    );
    let mut ng = ScopeGate::new(&nt).unwrap();
    scope_violation(
        ng.put(&own, &UsageCounterShard::default(), Some(None)),
        "the namespace target writing a 0x06 shard",
    );
    scope_violation(
        ng.put(&k2, &GrantInstance::default(), Some(None)),
        "the namespace target writing a kind-0x02 instance",
    );
    ng.put(&k1, &GrantInstance::default(), Some(None)).unwrap();
    scope_violation(
        ng.put(&ev_key(1), &user_event(), Some(None)),
        "the namespace target emitting {0x06, user}",
    );
    // the TenantUser writer installs nothing
    let mut tg = ScopeGate::new(&tenant_user()).unwrap();
    scope_violation(
        tg.put(&k2, &GrantInstance::default(), Some(None)),
        "the TenantUser writer's instance",
    );
    scope_violation(
        tg.put(&own, &UsageCounterShard::default(), Some(None)),
        "the TenantUser writer's shard",
    );
}

fn batch(namespaces: &[NamespaceId]) -> Result<MetadataScope, MdError> {
    MetadataScope::for_test_principal_budget_grant_issue(
        tenant(),
        namespaces,
        p(USER),
        p(ACTOR),
        commit(),
        deadline(),
    )
}

/// (S4.19 T3 multi-namespace user grant) ALLOW: a kind-0x02 batch issue scope over namespaces 2 and 3 admits exactly
/// both namespaces' (t, 0x02, ns, user) grants beside a kind-0x02 scope's other pins, and inserts either grant; a batch
/// of one admits exactly what the single kind-0x02 scope does. DENY: the batch reaches no other user's grant, no other
/// tenant's, no 0x01 grant and no envelope but its user's; a single kind-0x02 scope of namespace 2 cannot write
/// namespace 3's grant; the constructor refuses no namespace, a duplicate (MD_SCOPE_VIOLATION) and 65 namespaces
/// (MD_BOUND_EXCEEDED: nv-stx5's bound of 64, never truncated), and admits exactly 64; a batch of several answers no
/// single `budget_grant()`, so no single-grant caller mistakes it for one.
#[test]
fn s419_t3_a_batch_issue_scope_pins_exactly_its_namespaces_grants() {
    let s = batch(&[ns(2), ns(3)]).unwrap();
    assert_eq!(s.budget_grant(), None);
    assert_eq!(
        s.budget_grant_namespaces(),
        Some(([ns(2), ns(3)].as_slice(), 0x02))
    );
    let mut g = ScopeGate::new(&s).unwrap();
    assert_eq!(
        admitted(&g),
        vec![
            "k2 grant",
            "0x04 envelope",
            "k2 grant in another namespace",
            "tenant record",
            "actor 0x04",
            "user 0x04"
        ]
    );
    let t = *tenant().as_bytes();
    let v = BudgetGrant::default();
    for n in [2u8, 3] {
        g.put(
            &grant_bytes(t, 0x02, Some([n; 16]), Some(USER)),
            &v,
            Some(None),
        )
        .unwrap();
    }
    scope_violation(
        g.put(
            &grant_bytes(t, 0x02, Some([4; 16]), Some(USER)),
            &v,
            Some(None),
        ),
        "a namespace outside the batch",
    );
    scope_violation(
        g.put(
            &grant_bytes(t, 0x02, Some([3; 16]), Some(OTHER_USER)),
            &v,
            Some(None),
        ),
        "another user's grant in a batch namespace",
    );
    let one = batch(&[ns(2)]).unwrap();
    assert_eq!(one.budget_grant(), Some((ns(2), 0x02)));
    assert_eq!(
        admitted(&ScopeGate::new(&one).unwrap()),
        admitted(&ScopeGate::new(&kind2()).unwrap())
    );
    let mut single = ScopeGate::new(&kind2()).unwrap();
    scope_violation(
        single.put(
            &grant_bytes(t, 0x02, Some([3; 16]), Some(USER)),
            &v,
            Some(None),
        ),
        "a single kind-0x02 scope writing another namespace's grant",
    );
    assert_eq!(
        batch(&[]).unwrap_err().code(),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        batch(&[ns(2), ns(3), ns(2)]).unwrap_err().code(),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
    let many: Vec<NamespaceId> = (0x10..=0x50u8).map(ns).collect();
    assert_eq!(many.len(), 65);
    assert_eq!(
        batch(&many).unwrap_err().code(),
        nv_stx_errors::md::MD_BOUND_EXCEEDED
    );
    let full = batch(&many[..64]).unwrap();
    let fg = ScopeGate::new(&full).unwrap();
    for n in 0x10..=0x4Fu8 {
        fg.get::<BudgetGrant>(&grant_bytes(t, 0x02, Some([n; 16]), Some(USER)))
            .unwrap();
    }
    scope_violation(
        fg.get::<BudgetGrant>(&grant_bytes(t, 0x02, Some([0x50; 16]), Some(USER))),
        "the 65th namespace",
    );
}
