//! S4.19 T3 user grant: `put_user_limits` and the reads through the in-memory double with the REAL `ScopeGate` on every
//! transaction (`Mem::gated`). Every ALLOW is paired with the DENY nv-stx7's rulings name; each DENY asserts nothing was
//! written (no grant, envelope, instance, shard, `limits.changed`, infrastructure or T2 audit row).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::time::{Duration, Instant};

use super::*;
use crate::audit_t2::AdminAuditDraft;
use crate::bucket_admin::tests::{Mem, block_on, code, commit};
use crate::namespace_authz::read_namespace_authz;
use crate::scope_limits::tests::{GEN, actor, events_of, owner_rows};
use nv_stx_admission::{DimensionCode, LimitTerms};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{Record, RecordKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::records::cluster_session::PRINCIPAL_SUSPENDED;
use nv_stx_metadata::records::tenant_record::TENANT_ACTIVE;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::AuditEventId;

const T: [u8; 16] = [1; 16];

fn tenant() -> TenantId {
    TenantId::from_bytes(T).unwrap()
}
fn namespace(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
fn user() -> PrincipalId {
    PrincipalId::from_bytes([0x77; 16]).unwrap()
}
fn member() -> PrincipalId {
    PrincipalId::from_bytes([0x66; 16]).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
/// The TenantUser writer scope of `target`, acting as `who`.
fn writer(who: PrincipalId, target: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_user_limits_admin(
        tenant(),
        None,
        target,
        commit(0x90),
        deadline(),
        Some(who),
    )
}
struct Steps {
    issue: MetadataScope,
    install: MetadataScope,
    accept: MetadataScope,
}
impl Steps {
    fn of(ns: u8, who: PrincipalId, target: PrincipalId) -> Self {
        let budget = |c| {
            MetadataScope::for_test_principal_budget_grant_admin(
                tenant(),
                namespace(ns),
                target,
                who,
                commit(c),
                deadline(),
            )
        };
        Self {
            issue: budget(0xB1),
            install: MetadataScope::for_test_user_limits_admin(
                tenant(),
                Some(namespace(ns)),
                target,
                commit(0xB2),
                deadline(),
                Some(who),
            ),
            accept: budget(0xB3),
        }
    }
    fn enforce(&self) -> EnforceUser<'_> {
        EnforceUser {
            issue_scope: &self.issue,
            install_scope: &self.install,
            accept_scope: &self.accept,
            grant_id: GrantId::from_bytes([0x49; 16]).unwrap(),
            envelope_id: GrantId::from_bytes([0xE8; 16]).unwrap(),
            limits_event_id: OutboxEventId::from_bytes([0xE4; 16]).unwrap(),
            policy_generation: 1,
            audit: IssueAuditContext {
                event_id: AuditEventId::from_bytes([0xA8; 16]).unwrap(),
                occurred_ns: 1_800_000_000_000_000_000,
                node: [0x0D; 16],
                boot_epoch: 1,
                request_id: [0x52; 16],
                idempotency_digest: None,
            },
        }
    }
}
fn ceiling(v: LimitValue) -> LimitsPatch {
    LimitsPatch {
        set: vec![(
            DimensionCode::LOGICAL_TOTAL_BYTES,
            LimitTerms {
                ceiling: v,
                guaranteed: 0,
                burst: BurstPolicy::None,
            },
        )],
        unset: vec![],
    }
}
fn idem(fp: u64, who: PrincipalId, generation: u64) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: who,
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [0xD2; 32],
        operation: "tenants.users.limits.update".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: generation,
    }
}
fn audit_of(c: &UserGrantChange) -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
    Ok((
        AdminAuditDraft::new(
            format!(
                "user {:?} ns {:?} {}->{}",
                c.user, c.namespace, c.old_generation, c.new_generation
            )
            .into_bytes(),
        ),
        [0xAF; 16],
    ))
}
/// Stores `record` at `key` as CP-019 stores it (owner `owner`, at `revision`), read back through CP-019's decoder.
fn plant<R: Record>(mem: &Mem, key: Vec<u8>, record: &R, owner: [u8; 16], revision: u64) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: owner,
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}
fn max(n: u64) -> Vec<GrantAmount> {
    vec![GrantAmount {
        dimension: 4,
        amount: LimitValue::Max(n).to_bytes(),
    }]
}
/// Namespace `ns`'s Accepted NamespaceGrant 0x01 of `logical_total_bytes` `Max(n)`.
fn ns_grant(mem: &Mem, ns: u8, n: u64) {
    let s = Steps::of(ns, actor(), user()).issue;
    let key = BudgetGrantKey::namespace_grant(tenant(), namespace(ns));
    let g = BudgetGrant {
        grant_id: vec![ns; 16],
        grant_kind: u32::from(GRANT_KIND_NAMESPACE),
        tenant_id: T.to_vec(),
        namespace_id: vec![ns; 16],
        user_id: vec![0; 16],
        amounts: max(n),
        grant_generation: 1,
        fence: 1,
        state: GRANT_STATE_ACCEPTED,
        ..BudgetGrant::default()
    };
    plant(mem, key.encode(&s).unwrap(), &g, [0; 16], 1);
}
/// A store whose tenant root is the actor (Active at [`GEN`]), with an Active target user, a non-root member and
/// namespace 2's NamespaceGrant of `Max(1000)`.
fn store() -> Mem {
    let mem = Mem::gated();
    owner_rows(&mem, actor(), TENANT_ACTIVE, actor(), PRINCIPAL_ACTIVE, GEN);
    owner_rows(&mem, actor(), TENANT_ACTIVE, user(), PRINCIPAL_ACTIVE, GEN);
    owner_rows(
        &mem,
        actor(),
        TENANT_ACTIVE,
        member(),
        PRINCIPAL_ACTIVE,
        GEN,
    );
    ns_grant(&mem, 2, 1000);
    mem
}
fn put_as(
    mem: &Mem,
    who: PrincipalId,
    target: PrincipalId,
    generation: u64,
    entries: &[UserGrantEntry<'_>],
    fp: u64,
) -> Result<UserLimitsWritten, MdError> {
    let ns = entries.first().map_or(2, |e| e.namespace.as_bytes()[0]);
    let w = writer(who, target);
    let steps = Steps::of(ns, who, target);
    block_on(put_user_limits(
        mem,
        &PutUserLimitsRequest {
            scope: &w,
            entries,
            registry: &DimensionRegistry::production(),
            idem: &idem(fp, who, generation),
        },
        &steps.enforce(),
        audit_of,
    ))
}
fn put(
    mem: &Mem,
    ns: u8,
    expected: u64,
    v: LimitValue,
    fp: u64,
) -> Result<UserLimitsWritten, MdError> {
    let p = ceiling(v);
    put_as(
        mem,
        actor(),
        user(),
        GEN,
        &[UserGrantEntry {
            namespace: namespace(ns),
            expected_generation: expected,
            patch: &p,
        }],
        fp,
    )
}
fn grant(mem: &Mem, ns: u8, target: PrincipalId) -> Option<BudgetGrant> {
    mem.get::<BudgetGrant>(
        &Steps::of(ns, actor(), target).issue,
        &BudgetGrantKey::principal_grant(tenant(), namespace(ns), target),
    )
    .map(|v| v.record)
}
fn envelope(mem: &Mem, target: PrincipalId) -> Option<BudgetGrant> {
    mem.get::<BudgetGrant>(
        &Steps::of(2, actor(), target).issue,
        &BudgetGrantKey::principal_envelope(tenant(), target),
    )
    .map(|v| v.record)
}
/// (user grants, envelopes) = kind 0x02 and 0x04 BudgetGrant rows; plus instances, shards, infra audit, T2 events.
fn written(mem: &Mem) -> (usize, usize, usize, usize, usize) {
    (
        mem.count_rows(DomainClass::Infrastructure, 0x0A),
        mem.count_rows(DomainClass::Namespace, 0x62),
        mem.count_rows(DomainClass::Namespace, 0x61),
        mem.count_rows(DomainClass::Infrastructure, 0x12),
        mem.count_rows(DomainClass::Administrative, 0x20),
    )
}
/// Nothing beyond the planted namespace grant(s).
fn assert_nothing_written(mem: &Mem, planted: usize) {
    assert_eq!(written(mem), (planted, 0, 0, 0, 0));
    assert_eq!(events_of(mem, EventClass::LimitsChanged), 0);
}

/// ALLOW (root sets): the tenant root's PATCH of a user's grant in namespace 2 issues ONE PrincipalNamespaceGrant
/// (Accepted, generation 1, the exact amount), bootstraps the user's PrincipalEnvelope from the registry's Principal
/// default (`source_generation` 0), installs ONE kind-0x02 instance and ONE `0x06` shard (allowance = amount), emits
/// ONE `limits.changed {0x06, user, 1}`, appends ONE `adm.budget_grant.issued` and ONE T2 event; a replay under the same
/// key answers the first outcome and writes nothing; a raise at `If-Match` 1 moves the grant to generation 2.
#[test]
fn allow_the_root_sets_a_users_grant_with_one_install_one_event_and_one_t2_row() {
    let mem = store();
    let w = put(&mem, 2, 0, LimitValue::Max(400), 1).unwrap();
    assert_eq!(w.generation, 1);
    assert!(!w.replayed);
    assert_eq!(w.audit.map(|(seq, _)| seq), Some(1));
    let g = grant(&mem, 2, user()).unwrap();
    assert_eq!(
        (g.grant_kind, g.state, g.grant_generation, g.amounts.clone()),
        (2, GRANT_STATE_ACCEPTED, 1, max(400))
    );
    assert_eq!(g.user_id, user().as_bytes().to_vec());
    let e = envelope(&mem, user()).unwrap();
    assert_eq!((e.grant_kind, e.source_generation), (4, 0));
    assert_eq!(
        e.amounts,
        vec![GrantAmount {
            dimension: 4,
            amount: LimitValue::UnlimitedWithinParent.to_bytes(),
        }]
    );
    let install = Steps::of(2, actor(), user()).install;
    let inst = mem
        .get::<GrantInstance>(
            &install,
            &GrantInstanceKey {
                grant_kind: 2,
                grant: GrantId::from_bytes([0x49; 16]).unwrap(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        (inst.grant_generation, inst.state),
        (1, INSTANCE_STATE_ACTIVE)
    );
    let shard = mem
        .get::<UsageCounterShard>(
            &install,
            &UsageCounterShardKey::principal_in_namespace(user(), 4, 0),
        )
        .unwrap()
        .record;
    assert_eq!((shard.scope_kind, shard.allowance), (6, 400));
    // 0x01 namespace grant + 0x02 + 0x04; one instance; one shard; one infra audit row; one T2 event
    assert_eq!(written(&mem), (3, 1, 1, 1, 1));
    assert_eq!(events_of(&mem, EventClass::LimitsChanged), 1);
    // replay
    let r = put(&mem, 2, 0, LimitValue::Max(400), 1).unwrap();
    assert!(r.replayed);
    assert_eq!(r.generation, 1);
    assert_eq!(written(&mem), (3, 1, 1, 1, 1));
    // a raise at If-Match 1
    let w2 = put(&mem, 2, 1, LimitValue::Max(600), 2).unwrap();
    assert_eq!(w2.generation, 2);
    assert_eq!(grant(&mem, 2, user()).unwrap().amounts, max(600));
    assert_eq!(written(&mem), (3, 1, 1, 2, 2));
    assert_eq!(events_of(&mem, EventClass::LimitsChanged), 2);
    // a no-op under a new key: nothing issued, installed or emitted, but the request is recorded (its T2 event)
    let same = put(&mem, 2, 2, LimitValue::Max(600), 3).unwrap();
    assert_eq!((same.generation, same.audit.map(|(s, _)| s)), (2, Some(3)));
    assert_eq!(written(&mem), (3, 1, 1, 2, 3));
    assert_eq!(events_of(&mem, EventClass::LimitsChanged), 2);
    // the root reads the grant back
    assert_eq!(
        block_on(authorize_user_limits_read(
            &mem,
            &writer(actor(), user()),
            GEN
        ))
        .unwrap(),
        UserLimitsCaller::Root
    );
    let v = block_on(read_user_grant(&mem, &Steps::of(2, actor(), user()).issue))
        .unwrap()
        .unwrap();
    assert_eq!(
        (v.generation, v.state, v.amounts),
        (2, GRANT_STATE_ACCEPTED, max(600))
    );
}

/// ALLOW: the user reads its own limits. DENY: another same-tenant member reads them (AUZ_DENIED); the user's own PATCH
/// (never self, INV-AUZ-59) and the root's PATCH of itself; nothing written.
#[test]
fn allow_the_users_own_get_deny_its_own_patch_and_any_self_raise() {
    let mem = store();
    assert_eq!(
        block_on(authorize_user_limits_read(
            &mem,
            &writer(user(), user()),
            GEN
        ))
        .unwrap(),
        UserLimitsCaller::OwnUser
    );
    assert_eq!(
        code(block_on(authorize_user_limits_read(
            &mem,
            &writer(member(), user()),
            GEN
        ))),
        auz::AUZ_DENIED
    );
    let p = ceiling(LimitValue::Max(400));
    let entries = [UserGrantEntry {
        namespace: namespace(2),
        expected_generation: 0,
        patch: &p,
    }];
    assert_eq!(
        code(put_as(&mem, user(), user(), GEN, &entries, 3)),
        auz::AUZ_DENIED
    );
    assert_eq!(
        code(put_as(&mem, actor(), actor(), GEN, &entries, 4)),
        auz::AUZ_DENIED
    );
    assert_nothing_written(&mem, 1);
}

/// DENY: a non-root caller (a same-tenant member, as a namespace.admin is: no tenant-scope binding resolves on this
/// base) and a stale session (the root's session generation moved) are AUZ_DENIED; nothing written.
#[test]
fn deny_a_non_root_caller_and_a_stale_session_write_nothing() {
    let mem = store();
    let p = ceiling(LimitValue::Max(400));
    let entries = [UserGrantEntry {
        namespace: namespace(2),
        expected_generation: 0,
        patch: &p,
    }];
    assert_eq!(
        code(put_as(&mem, member(), user(), GEN, &entries, 5)),
        auz::AUZ_DENIED
    );
    assert_eq!(
        code(put_as(&mem, actor(), user(), GEN + 1, &entries, 6)),
        auz::AUZ_DENIED
    );
    assert_nothing_written(&mem, 1);
}

/// DENY: an unknown target, an inactive one and one with no row under this tenant's home (another tenant's principal)
/// answer ONE identical concealed not-found, on the PATCH and the root's GET; nothing written.
#[test]
fn deny_an_unknown_inactive_or_foreign_target_with_one_identical_concealed_answer() {
    let mem = store();
    let inactive = PrincipalId::from_bytes([0x55; 16]).unwrap();
    owner_rows(
        &mem,
        actor(),
        TENANT_ACTIVE,
        inactive,
        PRINCIPAL_SUSPENDED,
        GEN,
    );
    let unknown = PrincipalId::from_bytes([0x44; 16]).unwrap();
    let p = ceiling(LimitValue::Max(400));
    let entries = [UserGrantEntry {
        namespace: namespace(2),
        expected_generation: 0,
        patch: &p,
    }];
    let mut answers = Vec::new();
    for (i, target) in [inactive, unknown].into_iter().enumerate() {
        let e = put_as(&mem, actor(), target, GEN, &entries, 10 + i as u64).unwrap_err();
        answers.push(format!("{} {}", e.code(), e));
        let e = block_on(authorize_user_limits_read(
            &mem,
            &writer(actor(), target),
            GEN,
        ))
        .unwrap_err();
        answers.push(format!("{} {}", e.code(), e));
    }
    assert!(
        answers[0].starts_with(&err::ERR_CONCEALED_NOT_FOUND.to_string()),
        "{answers:?}"
    );
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    assert_nothing_written(&mem, 1);
}

/// DENY (SEAM-21 INV-ADM-04): a grant above its namespace's NamespaceGrant, a grant in a namespace with no grant, and a
/// second namespace's grant that would take Σ 0x02(t, u, *) above the user's envelope are ADM_PARENT_LIMIT, never
/// clamped; a decrease is ERR_FEATURE_PLANNED; a stale If-Match is ERR_REVISION_CONFLICT.
#[test]
fn deny_above_the_namespace_ceiling_or_the_users_envelope_a_decrease_and_a_stale_if_match() {
    let mem = store();
    assert_eq!(
        code(put(&mem, 2, 0, LimitValue::Max(1001), 20)),
        adm::ADM_PARENT_LIMIT
    );
    assert_eq!(
        code(put(&mem, 3, 0, LimitValue::Max(10), 21)),
        adm::ADM_PARENT_LIMIT
    );
    assert_nothing_written(&mem, 1);
    // the user's envelope of Max(500), then 400 in namespace 2 fits and 200 in namespace 3 does not
    ns_grant(&mem, 3, 1000);
    let s = Steps::of(2, actor(), user()).issue;
    let env = BudgetGrant {
        grant_id: vec![0xE9; 16],
        grant_kind: u32::from(GRANT_KIND_PRINCIPAL_ENVELOPE),
        tenant_id: T.to_vec(),
        namespace_id: vec![0; 16],
        user_id: user().as_bytes().to_vec(),
        amounts: max(500),
        grant_generation: 1,
        fence: 1,
        state: GRANT_STATE_ACCEPTED,
        ..BudgetGrant::default()
    };
    plant(
        &mem,
        BudgetGrantKey::principal_envelope(tenant(), user())
            .encode(&s)
            .unwrap(),
        &env,
        [0; 16],
        1,
    );
    put(&mem, 2, 0, LimitValue::Max(400), 22).unwrap();
    assert_eq!(
        code(put(&mem, 3, 0, LimitValue::Max(200), 23)),
        adm::ADM_PARENT_LIMIT
    );
    assert!(grant(&mem, 3, user()).is_none());
    put(&mem, 3, 0, LimitValue::Max(100), 24).unwrap();
    // a decrease, and a raise at a stale If-Match
    assert_eq!(
        code(put(&mem, 2, 1, LimitValue::Max(300), 25)),
        err::ERR_FEATURE_PLANNED
    );
    assert_eq!(
        code(put(&mem, 2, 0, LimitValue::Max(450), 26)),
        err::ERR_REVISION_CONFLICT
    );
    assert_eq!(grant(&mem, 2, user()).unwrap().amounts, max(400));
}

/// DENY (nv-stx7's ruling (a), (b)): a 2-entry body, a 0-entry body and a duplicate namespace are refused before
/// anything is read, whatever the namespaces are; nothing is written and nothing audited as a grant. A guarantee is
/// ERR_FEATURE_PLANNED; a dimension not settable at the Principal scope is ADM_DIMENSION_UNSUPPORTED.
#[test]
fn deny_a_two_entry_or_empty_body_writes_and_audits_nothing() {
    let mem = store();
    let p = ceiling(LimitValue::Max(10));
    let e = |n| UserGrantEntry {
        namespace: namespace(n),
        expected_generation: 0,
        patch: &p,
    };
    for (what, entries) in [
        ("two", vec![e(2), e(3)]),
        ("duplicate", vec![e(2), e(2)]),
        ("zero", vec![]),
    ] {
        assert_eq!(
            code(put_as(&mem, actor(), user(), GEN, &entries, 30)),
            adm::ADM_LIMIT_ENCODING_INVALID,
            "{what}"
        );
    }
    let mut g = ceiling(LimitValue::Max(10));
    if let Some((_, t)) = g.set.first_mut() {
        t.guaranteed = 5;
    }
    let entries = [UserGrantEntry {
        namespace: namespace(2),
        expected_generation: 0,
        patch: &g,
    }];
    assert_eq!(
        code(put_as(&mem, actor(), user(), GEN, &entries, 31)),
        err::ERR_FEATURE_PLANNED
    );
    let mut d = ceiling(LimitValue::Max(10));
    if let Some((c, _)) = d.set.first_mut() {
        *c = DimensionCode::REQUEST_RATE;
    }
    let entries = [UserGrantEntry {
        namespace: namespace(2),
        expected_generation: 0,
        patch: &d,
    }];
    assert_eq!(
        code(put_as(&mem, actor(), user(), GEN, &entries, 32)),
        adm::ADM_DIMENSION_UNSUPPORTED
    );
    assert_nothing_written(&mem, 1);
}

/// (nv-stx7's ruling 4) Limits are not access: after the root grants the user (not a member of namespace 2) a grant
/// there, the namespace's authorization read still finds no binding of the user: the grant confers no membership, data
/// right or S3 credential, so the data path's evaluator has nothing to allow on.
#[test]
fn a_granted_non_member_still_holds_no_binding_in_the_namespace() {
    let mem = store();
    put(&mem, 2, 0, LimitValue::Max(400), 40).unwrap();
    let s =
        MetadataScope::for_test_namespace_authz_read(tenant(), namespace(2), user(), deadline());
    let facts = block_on(read_namespace_authz(&mem, &s)).unwrap();
    assert!(facts.bindings.is_empty());
}
