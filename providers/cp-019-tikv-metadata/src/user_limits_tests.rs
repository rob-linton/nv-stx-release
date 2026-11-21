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
/// The steps' scopes of a change of `target`'s grants in `namespaces` (in order): ONE batch issue scope, and per entry
/// its install and single accept scope, every CommitId distinct.
struct Steps {
    issue: MetadataScope,
    /// Per entry: (install, accept).
    entries: Vec<(MetadataScope, MetadataScope)>,
}
impl Steps {
    fn of(ns: u8, who: PrincipalId, target: PrincipalId) -> Self {
        Self::many(&[ns], who, target)
    }
    fn many(nss: &[u8], who: PrincipalId, target: PrincipalId) -> Self {
        let ids: Vec<NamespaceId> = nss.iter().map(|n| namespace(*n)).collect();
        let entries = nss
            .iter()
            .zip(0u8..)
            .map(|(n, i)| {
                (
                    MetadataScope::for_test_user_limits_admin(
                        tenant(),
                        Some(namespace(*n)),
                        target,
                        commit(0x01 + i),
                        deadline(),
                        Some(who),
                    ),
                    MetadataScope::for_test_principal_budget_grant_admin(
                        tenant(),
                        namespace(*n),
                        target,
                        who,
                        commit(0x41 + i),
                        deadline(),
                    ),
                )
            })
            .collect();
        Self {
            issue: MetadataScope::for_test_principal_budget_grant_issue(
                tenant(),
                &ids,
                target,
                who,
                commit(0xB1),
                deadline(),
            )
            .unwrap(),
            entries,
        }
    }
    /// The first entry's install scope.
    fn install(&self) -> &MetadataScope {
        &self.entries[0].0
    }
    fn enforce_entries(&self) -> Vec<EnforceUserEntry<'_>> {
        self.entries
            .iter()
            .zip(0u8..)
            .map(|((install, accept), i)| EnforceUserEntry {
                install_scope: install,
                accept_scope: accept,
                grant_id: GrantId::from_bytes([0x49 + i; 16]).unwrap(),
                limits_event_id: OutboxEventId::from_bytes([0x10 + i; 16]).unwrap(),
                policy_generation: 1,
                audit: IssueAuditContext {
                    event_id: AuditEventId::from_bytes([0xA8 + i; 16]).unwrap(),
                    occurred_ns: 1_800_000_000_000_000_000,
                    node: [0x0D; 16],
                    boot_epoch: 1,
                    request_id: [0x52; 16],
                    idempotency_digest: None,
                },
            })
            .collect()
    }
}
/// The fresh GrantId of entry `i`'s grant.
fn grant_id(i: u8) -> GrantId {
    GrantId::from_bytes([0x49 + i; 16]).unwrap()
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
fn audit_of(i: usize, c: &UserGrantChange) -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
    Ok((
        AdminAuditDraft::new(
            format!(
                "user {:?} ns {:?} {}->{}",
                c.user, c.namespace, c.old_generation, c.new_generation
            )
            .into_bytes(),
        ),
        [0xAF ^ u8::try_from(i).unwrap(); 16],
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
    // the harness's steps: one per distinct entry namespace, at most the batch bound (a body the request refuses before
    // anything is read still needs a well-formed harness: an empty one gets namespace 2's)
    let mut nss: Vec<u8> = Vec::new();
    for e in entries {
        let n = e.namespace.as_bytes()[0];
        if !nss.contains(&n) && nss.len() < MAX_USER_GRANT_BATCH {
            nss.push(n);
        }
    }
    if nss.is_empty() {
        nss.push(2);
    }
    let w = writer(who, target);
    let steps = Steps::many(&nss, who, target);
    let enforce_entries = steps.enforce_entries();
    block_on(put_user_limits(
        mem,
        &PutUserLimitsRequest {
            scope: &w,
            entries,
            registry: &DimensionRegistry::production(),
            idem: &idem(fp, who, generation),
        },
        &EnforceUser {
            issue_scope: &steps.issue,
            envelope_id: GrantId::from_bytes([0xE8; 16]).unwrap(),
            entries: &enforce_entries,
        },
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
    let steps = Steps::of(2, actor(), user());
    let install = steps.install();
    let inst = mem
        .get::<GrantInstance>(
            install,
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
            install,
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

/// DENY (nv-stx7's ruling (a), (b); bound 64): a 65-entry body (namespaces with and without grants), a duplicate
/// namespace (first and last) and a 0-entry body are refused before anything is read, whatever the namespaces are;
/// nothing is written, read past the PRE or audited as a grant. A guarantee is ERR_FEATURE_PLANNED; a dimension not
/// settable at the Principal scope is ADM_DIMENSION_UNSUPPORTED.
#[test]
fn deny_a_65_entry_duplicate_or_empty_body_writes_and_audits_nothing() {
    let mem = store();
    let p = ceiling(LimitValue::Max(10));
    let e = |n| UserGrantEntry {
        namespace: namespace(n),
        expected_generation: 0,
        patch: &p,
    };
    let sixty_five: Vec<_> = (0x10..=0x50u8).map(e).collect();
    assert_eq!(sixty_five.len(), MAX_USER_LIMITS_ENTRIES + 1);
    let with_known: Vec<_> = [2u8].into_iter().chain(0x10..=0x4Fu8).map(e).collect();
    assert_eq!(with_known.len(), 65);
    for (what, entries) in [
        ("65", sixty_five),
        ("65 with a granted namespace", with_known),
        ("duplicate", vec![e(2), e(2)]),
        ("duplicate last", vec![e(2), e(3), e(4), e(3)]),
        ("zero", vec![]),
    ] {
        let begins = mem.begins();
        assert_eq!(
            code(put_as(&mem, actor(), user(), GEN, &entries, 30)),
            adm::ADM_LIMIT_ENCODING_INVALID,
            "{what}"
        );
        assert_eq!(mem.begins(), begins, "{what}: nothing read");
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

// ---- S4.19 T3 multi-namespace user grant (WP-D3-19 task 3: two-step user grants across namespaces) ----

/// The `limits.changed` events in namespace `ns`'s outbox.
fn limits_changed_in(mem: &Mem, ns: u8) -> usize {
    mem.snapshot()
        .iter()
        .filter(|(k, _)| {
            nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| {
                h.family == 0x70
                    && h.domain == DomainClass::Namespace
                    && h.namespace == Some([ns; 16])
            })
        })
        .filter(|(k, v)| {
            crate::authority::decode_record::<nv_stx_metadata::records::outbox::OutboxEvent>(k, v)
                .unwrap()
                .record
                .r#type
                == nv_stx_metadata::records::outbox::event_type(EventClass::LimitsChanged)
        })
        .count()
}
/// The user's GrantInstance of entry `i`'s fresh grant, read under namespace `ns`'s install scope.
fn instance(mem: &Mem, ns: u8, i: u8) -> Option<GrantInstance> {
    mem.get::<GrantInstance>(
        Steps::of(ns, actor(), user()).install(),
        &GrantInstanceKey {
            grant_kind: 2,
            grant: grant_id(i),
        },
    )
    .map(|v| v.record)
}
/// Root's PATCH of `(namespace, Max(amount))` entries at `If-Match` `expected`.
fn put_many(
    mem: &Mem,
    entries: &[(u8, u64)],
    expected: u64,
    fp: u64,
) -> Result<UserLimitsWritten, MdError> {
    let patches: Vec<LimitsPatch> = entries
        .iter()
        .map(|(_, n)| ceiling(LimitValue::Max(*n)))
        .collect();
    let body: Vec<UserGrantEntry<'_>> = entries
        .iter()
        .zip(&patches)
        .map(|((ns, _), p)| UserGrantEntry {
            namespace: namespace(*ns),
            expected_generation: expected,
            patch: p,
        })
        .collect();
    put_as(mem, actor(), user(), GEN, &body, fp)
}
/// The user's PrincipalEnvelope of logical_total_bytes `Max(n)`.
fn plant_envelope(mem: &Mem, n: u64) {
    let s = Steps::of(2, actor(), user()).issue;
    let env = BudgetGrant {
        grant_id: vec![0xE9; 16],
        grant_kind: u32::from(GRANT_KIND_PRINCIPAL_ENVELOPE),
        tenant_id: T.to_vec(),
        namespace_id: vec![0; 16],
        user_id: user().as_bytes().to_vec(),
        amounts: max(n),
        grant_generation: 1,
        fence: 1,
        state: GRANT_STATE_ACCEPTED,
        ..BudgetGrant::default()
    };
    plant(
        mem,
        BudgetGrantKey::principal_envelope(tenant(), user())
            .encode(&s)
            .unwrap(),
        &env,
        [0; 16],
        1,
    );
}

/// ALLOW (root PATCHes 3 namespaces in one body): ONE issue transaction issues 3 PrincipalNamespaceGrants (generation
/// 1, each its own amount) and bootstraps the envelope once; 3 installs (one instance and one `0x06` shard each), 3
/// `limits.changed` (exactly one per namespace), 3 `adm.budget_grant.issued` (one per grant, in the one issue
/// transaction) and 3 T2 events (one per namespace grant, in the one record transaction); every entry reports
/// installed; the GET shows all 3. A replay under the same key writes nothing and reports the same 3 entries.
#[test]
fn allow_the_root_patches_three_namespaces_in_one_body() {
    let mem = store();
    ns_grant(&mem, 3, 1000);
    ns_grant(&mem, 4, 1000);
    let begins = mem.begins();
    let w = put_many(&mem, &[(2, 100), (3, 200), (4, 300)], 0, 50).unwrap();
    // PRE, ONE issue, 3 x (install, accept), ONE record
    assert_eq!(mem.begins() - begins, 1 + 1 + 3 * 2 + 1);
    assert_eq!((w.generation, w.replayed), (1, false));
    assert_eq!(w.audit.map(|(seq, _)| seq), Some(3));
    assert_eq!(
        w.entries,
        [2u8, 3, 4]
            .iter()
            .map(|n| UserEntryOutcome {
                namespace: namespace(*n),
                generation: 1,
                installed: true,
            })
            .collect::<Vec<_>>()
    );
    for (i, (ns, n)) in [(2u8, 100u64), (3, 200), (4, 300)].into_iter().enumerate() {
        let i = u8::try_from(i).unwrap();
        let g = grant(&mem, ns, user()).unwrap();
        assert_eq!(
            (g.state, g.grant_generation, g.amounts, g.grant_id),
            (
                GRANT_STATE_ACCEPTED,
                1,
                max(n),
                grant_id(i).as_bytes().to_vec()
            )
        );
        let inst = instance(&mem, ns, i).unwrap();
        assert_eq!(
            (inst.grant_generation, inst.state),
            (1, INSTANCE_STATE_ACTIVE)
        );
        assert_eq!(limits_changed_in(&mem, ns), 1, "namespace {ns}");
    }
    // 3 namespace grants + 3 user grants + 1 envelope; 3 instances; 3 shards; 3 infra audit rows; 3 T2 events
    assert_eq!(written(&mem), (7, 3, 3, 3, 3));
    assert_eq!(events_of(&mem, EventClass::LimitsChanged), 3);
    // the GET: the root reads each namespace's grant
    assert_eq!(
        block_on(authorize_user_limits_read(
            &mem,
            &writer(actor(), user()),
            GEN
        ))
        .unwrap(),
        UserLimitsCaller::Root
    );
    for (ns, n) in [(2u8, 100u64), (3, 200), (4, 300)] {
        let v = block_on(read_user_grant(
            &mem,
            &Steps::of(ns, actor(), user()).entries[0].1,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            (v.namespace, v.generation, v.state, v.amounts),
            (namespace(ns), 1, GRANT_STATE_ACCEPTED, max(n))
        );
    }
    // a replay: nothing written, the same entries
    let before = mem.snapshot();
    let r = put_many(&mem, &[(2, 100), (3, 200), (4, 300)], 0, 50).unwrap();
    assert!(r.replayed);
    assert_eq!((r.generation, r.audit, r.entries), (1, w.audit, w.entries));
    assert_eq!(mem.snapshot(), before);
}

/// ALLOW at the bound: exactly 64 namespaces in one body issue 64 grants in one issue transaction (64 infrastructure
/// records, 64 installs, 64 `limits.changed`, 64 T2 events).
#[test]
fn allow_exactly_64_namespaces_in_one_body() {
    let mem = store();
    let nss: Vec<u8> = (0x10..0x50u8).collect();
    assert_eq!(nss.len(), MAX_USER_LIMITS_ENTRIES);
    for ns in &nss {
        ns_grant(&mem, *ns, 1000);
    }
    let entries: Vec<(u8, u64)> = nss.iter().map(|n| (*n, 10)).collect();
    let w = put_many(&mem, &entries, 0, 51).unwrap();
    assert_eq!(w.entries.len(), 64);
    assert!(w.entries.iter().all(|e| e.installed && e.generation == 1));
    // 65 namespace grants (namespace 2's and the 64) + 64 user grants + 1 envelope
    assert_eq!(written(&mem), (65 + 64 + 1, 64, 64, 64, 64));
    assert_eq!(events_of(&mem, EventClass::LimitsChanged), 64);
}

/// DENY all-or-nothing (SEAM-21 INV-ADM-04): a body whose SECOND entry is above its own namespace's NamespaceGrant, and
/// one whose entries each fit their namespace but whose Σ with the user's envelope is over (400 + 100 + 100 > 500), are
/// ADM_PARENT_LIMIT for the whole PATCH, never clamped: no grant key, envelope, instance, shard, `limits.changed`,
/// infrastructure or T2 row appears for ANY entry. ALLOW: the same three entries within Σ (300 + 100 + 100) issue all.
#[test]
fn deny_one_entry_over_its_ceiling_or_the_sum_over_the_envelope_issues_nothing() {
    let mem = store();
    ns_grant(&mem, 3, 1000);
    ns_grant(&mem, 4, 1000);
    assert_eq!(
        code(put_many(&mem, &[(2, 100), (3, 1001), (4, 100)], 0, 60)),
        adm::ADM_PARENT_LIMIT
    );
    assert_nothing_written(&mem, 3);
    // a namespace with no NamespaceGrant last: refused as a whole too
    assert_eq!(
        code(put_many(&mem, &[(2, 100), (3, 100), (5, 1)], 0, 61)),
        adm::ADM_PARENT_LIMIT
    );
    assert_nothing_written(&mem, 3);
    plant_envelope(&mem, 500);
    assert_eq!(
        code(put_many(&mem, &[(2, 400), (3, 100), (4, 100)], 0, 62)),
        adm::ADM_PARENT_LIMIT
    );
    // the 3 namespace grants and the planted envelope only
    assert_eq!(written(&mem), (4, 0, 0, 0, 0));
    assert_eq!(events_of(&mem, EventClass::LimitsChanged), 0);
    for ns in [2u8, 3, 4] {
        assert!(grant(&mem, ns, user()).is_none(), "namespace {ns}");
    }
    let w = put_many(&mem, &[(2, 300), (3, 100), (4, 100)], 0, 63).unwrap();
    assert!(w.entries.iter().all(|e| e.installed));
    assert_eq!(written(&mem), (7, 3, 3, 3, 3));
}

/// DENY (SEAM-21 INV-ADM-05): a decrease in ANY entry is ERR_FEATURE_PLANNED for the whole PATCH before any write, even
/// when an earlier entry is a valid raise or is itself over its ceiling; a stale If-Match on any changing entry is
/// ERR_REVISION_CONFLICT for the whole PATCH. Nothing is written by any of them.
#[test]
fn deny_a_decrease_or_a_stale_if_match_in_any_entry_refuses_the_whole_body() {
    let mem = store();
    ns_grant(&mem, 3, 1000);
    put_many(&mem, &[(2, 300), (3, 300)], 0, 70).unwrap();
    let before = mem.snapshot();
    for (what, entries) in [
        ("raise, then a decrease", vec![(2u8, 400u64), (3, 200)]),
        (
            "over the ceiling, then a decrease",
            vec![(2, 5000), (3, 200)],
        ),
        ("a decrease first", vec![(3, 100), (2, 400)]),
    ] {
        assert_eq!(
            code(put_many(&mem, &entries, 1, 71)),
            err::ERR_FEATURE_PLANNED,
            "{what}"
        );
        assert_eq!(mem.snapshot(), before, "{what}");
    }
    // namespace 3 moved to generation 2 alone; one If-Match 1 for both is stale for namespace 3
    put_many(&mem, &[(3, 350)], 1, 72).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(put_many(&mem, &[(2, 400), (3, 400)], 1, 73)),
        err::ERR_REVISION_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
}

/// PARTIAL INSTALL (the Mem double's `fail_next_commit` at namespace 3's install): the one issue transaction issues all
/// three grants; namespace 3's install fails, so its grant stays Issued (pending: still counted, never rolled back) with
/// no instance and no `limits.changed`, while namespaces 2 and 4 are installed (Active instance, Accepted grant, one
/// `limits.changed` each); the PATCH answers 200 with namespace 3 not installed and records 3 T2 events. A later PATCH
/// of the same amounts (a no-op entry re-runs the install) finishes namespace 3: Accepted, its instance Active, its own
/// `limits.changed`, and nothing more for the others.
#[test]
fn a_failed_install_stays_pending_while_the_others_install() {
    let mem = store();
    ns_grant(&mem, 3, 1000);
    ns_grant(&mem, 4, 1000);
    // begins: 1 PRE, 2 ISSUE, 3/4 install/accept of namespace 2, 5 the install of namespace 3
    let base = mem.begins();
    mem.on_begin(base + 5, |m| {
        m.fail_next_commit(err::ERR_DEPENDENCY_UNAVAILABLE);
    });
    let w = put_many(&mem, &[(2, 100), (3, 200), (4, 300)], 0, 80).unwrap();
    assert_eq!(
        w.entries
            .iter()
            .map(|e| (e.namespace, e.generation, e.installed))
            .collect::<Vec<_>>(),
        vec![
            (namespace(2), 1, true),
            (namespace(3), 1, false),
            (namespace(4), 1, true)
        ]
    );
    let g3 = grant(&mem, 3, user()).unwrap();
    assert_eq!((g3.state, g3.amounts), (GRANT_STATE_ISSUED, max(200)));
    assert!(instance(&mem, 3, 1).is_none());
    assert_eq!(limits_changed_in(&mem, 3), 0);
    for (ns, i) in [(2u8, 0u8), (4, 2)] {
        assert_eq!(grant(&mem, ns, user()).unwrap().state, GRANT_STATE_ACCEPTED);
        assert_eq!(instance(&mem, ns, i).unwrap().state, INSTANCE_STATE_ACTIVE);
        assert_eq!(limits_changed_in(&mem, ns), 1, "namespace {ns}");
    }
    // grants issued for all 3 (+ 3 namespace grants + envelope); 2 instances, 2 shards; 3 infra rows; 3 T2 events
    assert_eq!(written(&mem), (7, 2, 2, 3, 3));
    // a later PATCH of the same amounts finishes namespace 3's install and touches nothing else
    let w2 = put_many(&mem, &[(2, 100), (3, 200), (4, 300)], 1, 81).unwrap();
    assert!(w2.entries.iter().all(|e| e.installed && e.generation == 1));
    assert_eq!(grant(&mem, 3, user()).unwrap().state, GRANT_STATE_ACCEPTED);
    assert_eq!(instance(&mem, 3, 1).unwrap().state, INSTANCE_STATE_ACTIVE);
    for ns in [2u8, 3, 4] {
        assert_eq!(limits_changed_in(&mem, ns), 1, "namespace {ns}");
    }
    assert_eq!(written(&mem), (7, 3, 3, 3, 6));
}

/// A test-only subscriber recording the fields of every WARN event (one `name=value;` line per event).
#[derive(Default)]
struct WarnLog(std::sync::Mutex<Vec<String>>);

struct WarnFields(String);

impl tracing::field::Visit for WarnFields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?};", f.name()));
    }
}

impl tracing::Subscriber for WarnLog {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        *m.level() <= tracing::Level::WARN
    }
    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::WARN)
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        if *e.metadata().level() == tracing::Level::WARN {
            let mut f = WarnFields(String::new());
            e.record(&mut f);
            self.0.lock().unwrap().push(f.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The user's `0x06` shard of logical_total_bytes in namespace `ns`, read under its install scope.
fn shard(mem: &Mem, ns: u8) -> UsageCounterShard {
    mem.get::<UsageCounterShard>(
        Steps::of(ns, actor(), user()).install(),
        &UsageCounterShardKey::principal_in_namespace(user(), 4, 0),
    )
    .unwrap()
    .record
}

/// (nv-stx8's condition on review M2) A failed install keeps the namespace's PREVIOUSLY ENFORCED cap: no widening, no
/// cap silently dropped. The user holds 100 in namespace 2 and in namespace 3, installed (instances generation 1
/// Active, shards allowance 100). A raise to 200 in namespace 2 and 150 in namespace 3, with the store failing namespace
/// 2's install commit (the injection is asserted to have fired, and ONE warn names namespace 2's id, grant id,
/// generation and the code): namespace 2's generation-1 instance stays Active with
/// its 100, its shard keeps allowance 100 at constraint generation 1, no new instance and no `limits.changed` appear for
/// it, and its 0x02 grant is Issued at 200 generation 2 (over-reserving the envelope until installed); the response
/// reports it not installed; namespace 3 installs normally. A fresh-key PATCH of the same amounts then installs
/// namespace 2 (instance generation 2, shard 200, its own `limits.changed`, Accepted) and nothing new for namespace 3.
#[test]
fn failed_install_keeps_the_previously_enforced_cap() {
    let mem = store();
    ns_grant(&mem, 3, 1000);
    put_many(&mem, &[(2, 100), (3, 100)], 0, 100).unwrap();
    for (ns, i) in [(2u8, 0u8), (3, 1)] {
        let inst = instance(&mem, ns, i).unwrap();
        assert_eq!(
            (inst.grant_generation, inst.state, inst.amounts),
            (1, INSTANCE_STATE_ACTIVE, max(100))
        );
        let s = shard(&mem, ns);
        assert_eq!((s.allowance, s.constraint_generation), (100, 1));
        assert_eq!(limits_changed_in(&mem, ns), 1, "namespace {ns}");
    }
    // begins: 1 PRE, 2 ISSUE, 3 the install of namespace 2 (the first entry)
    let base = mem.begins();
    mem.on_begin(base + 3, |m| {
        m.fail_next_commit(err::ERR_DEPENDENCY_UNAVAILABLE);
    });
    let log = std::sync::Arc::new(WarnLog::default());
    let w = tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        put_many(&mem, &[(2, 200), (3, 150)], 1, 101)
    })
    .unwrap();
    // the injection fired: armed at namespace 2's install, consumed by its commit, and that entry did not install
    assert!(mem.begins() >= base + 3);
    assert!(!mem.fail_commit_armed());
    // ONE warn, naming namespace 2, its grant and generation and the injected code (namespace 3 installed: no warn)
    let warns: Vec<String> = log
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.contains("stays Issued (pending)"))
        .cloned()
        .collect();
    assert_eq!(warns.len(), 1, "{warns:?}");
    for needle in [
        format!("namespace_id={};", namespace(2).to_text()),
        format!("grant_id={};", grant_id(0).to_text()),
        "grant_generation=2;".to_owned(),
        format!("code={};", err::ERR_DEPENDENCY_UNAVAILABLE),
    ] {
        assert!(warns[0].contains(&needle), "{needle} in {}", warns[0]);
    }
    assert!(!warns[0].contains(&namespace(3).to_text()));
    assert_eq!(
        w.entries
            .iter()
            .map(|e| (e.namespace, e.generation, e.installed))
            .collect::<Vec<_>>(),
        vec![(namespace(2), 2, false), (namespace(3), 2, true)]
    );
    // namespace 2 still enforces its previous cap: the generation-1 instance Active at 100, the shard at 100
    let inst = instance(&mem, 2, 0).unwrap();
    assert_eq!(
        (inst.grant_generation, inst.state, inst.amounts),
        (1, INSTANCE_STATE_ACTIVE, max(100))
    );
    let s = shard(&mem, 2);
    assert_eq!((s.allowance, s.constraint_generation), (100, 1));
    assert_eq!(limits_changed_in(&mem, 2), 1);
    // its grant is Issued at 200 (pending: it counts against the envelope at 200 until installed)
    let g = grant(&mem, 2, user()).unwrap();
    assert_eq!(
        (g.state, g.grant_generation, g.amounts),
        (GRANT_STATE_ISSUED, 2, max(200))
    );
    // namespace 3 installed its raise
    let inst3 = instance(&mem, 3, 1).unwrap();
    assert_eq!(
        (inst3.grant_generation, inst3.state, inst3.amounts),
        (2, INSTANCE_STATE_ACTIVE, max(150))
    );
    assert_eq!(shard(&mem, 3).allowance, 150);
    assert_eq!(limits_changed_in(&mem, 3), 2);
    // no new instance or shard: still one each per namespace
    assert_eq!(
        (
            mem.count_rows(DomainClass::Namespace, 0x62),
            mem.count_rows(DomainClass::Namespace, 0x61)
        ),
        (2, 2)
    );
    // a fresh-key retry of the same amounts installs namespace 2 and touches nothing new in namespace 3
    let r = put_many(&mem, &[(2, 200), (3, 150)], 2, 102).unwrap();
    assert!(!r.replayed);
    assert!(r.entries.iter().all(|e| e.installed && e.generation == 2));
    let inst = instance(&mem, 2, 0).unwrap();
    assert_eq!(
        (inst.grant_generation, inst.state, inst.amounts),
        (2, INSTANCE_STATE_ACTIVE, max(200))
    );
    let s = shard(&mem, 2);
    assert_eq!((s.allowance, s.constraint_generation), (200, 2));
    assert_eq!(grant(&mem, 2, user()).unwrap().state, GRANT_STATE_ACCEPTED);
    assert_eq!(limits_changed_in(&mem, 2), 2);
    assert_eq!(limits_changed_in(&mem, 3), 2);
}

/// The pending (Issued) grant of a failed install still counts against the user's envelope (Σ over Issued and
/// Accepted): with an envelope of 350 and namespace 3's 200 left pending, a raise of namespace 2 from 100 to 200 is
/// over (200 + 200 > 350) and refused; a raise to 150 (150 + 200 = 350) is allowed.
#[test]
fn a_pending_grant_still_counts_against_the_envelope() {
    let mem = store();
    ns_grant(&mem, 3, 1000);
    plant_envelope(&mem, 350);
    let base = mem.begins();
    // begins: 1 PRE, 2 ISSUE, 3/4 namespace 2, 5 the install of namespace 3
    mem.on_begin(base + 5, |m| {
        m.fail_next_commit(err::ERR_DEPENDENCY_UNAVAILABLE);
    });
    let w = put_many(&mem, &[(2, 100), (3, 200)], 0, 90).unwrap();
    assert!(!w.entries[1].installed);
    assert_eq!(grant(&mem, 3, user()).unwrap().state, GRANT_STATE_ISSUED);
    assert_eq!(
        code(put_many(&mem, &[(2, 200)], 1, 91)),
        adm::ADM_PARENT_LIMIT
    );
    put_many(&mem, &[(2, 150)], 1, 92).unwrap();
}
