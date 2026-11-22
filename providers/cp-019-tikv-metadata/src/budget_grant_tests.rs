//! S4.19 T3 orchestration: a namespace limits PUT applied enforced-first (owner check, issue, install, accept, then
//! the configured document) through the in-memory double `Mem`, whose `BudgetGrantAdmin` transactions pass the real
//! `ScopeGate`. Every DENY asserts that nothing was written: no BudgetGrant `0x0A`, GrantInstance `0x62`, namespace
//! UsageCounterShard `0x61` or infrastructure AuditEvent `0x12` row, and no configured document.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, commit};
use crate::bucket_limits::entries_of;
use crate::namespace_profile::ProfileIdempotency;
use crate::scope_limits::tests::{GEN, actor, owned, owner_rows, scope_as};
use crate::scope_limits::{
    NamespaceLimitsWritten, PutScopeLimitsRequest, put_namespace_limits, read_scope_limits,
};
use nv_stx_admission::BurstPolicy;
use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::scope::ApplyState;
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{OutboxEventDraft, Record, RecordKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::limits_config::LIMITS_SCOPE_TENANT;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::OutboxEventId;

const T: [u8; 16] = [1; 16];

fn tenant() -> TenantId {
    TenantId::from_bytes(T).unwrap()
}
fn namespace(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}

/// The enforced-first steps' scopes and fresh IDs for a doc write under `doc`: the same tenant, namespace and actor,
/// each step with its own CommitId (never the doc write's).
pub(crate) struct Steps {
    issue: MetadataScope,
    accept: MetadataScope,
    grant_id: GrantId,
}

impl Steps {
    pub(crate) fn of(doc: &MetadataScope) -> Self {
        let t = doc.tenant_id().unwrap_or_else(tenant);
        let n = doc.limits_namespace().unwrap_or_else(|| namespace(2));
        let who = doc.profile_actor().copied().unwrap_or_else(actor);
        let budget = |c| {
            MetadataScope::for_test_budget_grant_admin(
                t,
                n,
                GRANT_KIND_NAMESPACE,
                who,
                commit(c),
                deadline(),
            )
        };
        let mut g = [0x47; 16];
        g[0] = n.as_bytes()[0];
        Self {
            issue: budget(0xB1),
            accept: budget(0xB3),
            grant_id: GrantId::from_bytes(g).unwrap(),
        }
    }
    pub(crate) fn enforce(&self) -> EnforceFirst<'_> {
        EnforceFirst {
            issue_scope: &self.issue,
            accept_scope: &self.accept,
            grant_id: self.grant_id,
            envelope_id: GrantId::from_bytes([0xE7; 16]).unwrap(),
            limits_event_id: OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
            policy_generation: 1,
            audit: IssueAuditContext {
                event_id: AuditEventId::from_bytes([0xA7; 16]).unwrap(),
                occurred_ns: 1_800_000_000_000_000_000,
                node: [0x0D; 16],
                boot_epoch: 1,
                request_id: [0x52; 16],
                idempotency_digest: None,
            },
        }
    }
}

fn terms(v: LimitValue) -> LimitsPatch {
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
fn idem(fp: u64) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: actor(),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [0xD1; 32],
        operation: "namespaces.limits.update".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: GEN,
    }
}
fn audit_of(from: u64, to: u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
    Ok((
        OutboxEventDraft {
            event_id: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit(0x77)),
            policy_generation: 1,
            trace_id: None,
            data: format!("limits {from}->{to}").into_bytes(),
        },
        [0xAE; 16],
    ))
}

/// A namespace limits PUT of `v` on namespace `ns` by the actor, under key `fp`, at `If-Match` `expected`.
fn put_v(
    mem: &Mem,
    ns: u8,
    expected: u64,
    v: LimitValue,
    fp: u64,
) -> Result<NamespaceLimitsWritten, MdError> {
    let doc = scope_as(Some(ns), 0x72, actor());
    let steps = Steps::of(&doc);
    block_on(put_namespace_limits(
        mem,
        &PutScopeLimitsRequest {
            scope: &doc,
            expected_generation: expected,
            patch: &terms(v),
            registry: &DimensionRegistry::production(),
            idem: &idem(fp),
        },
        &steps.enforce(),
        audit_of,
    ))
}
fn put(
    mem: &Mem,
    ns: u8,
    expected: u64,
    max: u64,
    fp: u64,
) -> Result<NamespaceLimitsWritten, MdError> {
    put_v(mem, ns, expected, LimitValue::Max(max), fp)
}

/// Stores `record` at `key` with `owner` as its owning tenant (all zero for an infrastructure row) at `revision`, as
/// CP-019 stores it, read back through CP-019's own decoder.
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
/// The tenant's document at generation 1 with a `logical_total_bytes` ceiling of `max`.
fn seed_tenant(mem: &Mem, max: u64) {
    let s = scope_as(None, 0x71, actor());
    let doc = LimitsConfigDocument {
        scope_kind: u32::from(LIMITS_SCOPE_TENANT),
        scope_id: T.to_vec(),
        configured_generation: 1,
        entries: entries_of(&terms(LimitValue::Max(max)).set.into_iter().collect()),
        commit_id: commit(0x71).as_bytes().to_vec(),
    };
    plant(
        mem,
        LimitsConfigKey::tenant(tenant()).encode(&s).unwrap(),
        &doc,
        T,
        1,
    );
}

/// (BudgetGrant 0x0A, GrantInstance 0x62, namespace UsageCounterShard 0x61, infrastructure AuditEvent 0x12) rows.
fn counts(mem: &Mem) -> (usize, usize, usize, usize) {
    (
        mem.count_rows(DomainClass::Infrastructure, 0x0A),
        mem.count_rows(DomainClass::Namespace, 0x62),
        mem.count_rows(DomainClass::Namespace, 0x61),
        mem.count_rows(DomainClass::Infrastructure, 0x12),
    )
}
fn budget_scope() -> MetadataScope {
    Steps::of(&scope_as(Some(2), 0x72, actor())).issue
}
fn grant(mem: &Mem, ns: u8) -> Option<Versioned<BudgetGrant>> {
    mem.get::<BudgetGrant>(
        &budget_scope(),
        &BudgetGrantKey::namespace_grant(tenant(), namespace(ns)),
    )
}
fn envelope(mem: &Mem) -> Option<Versioned<BudgetGrant>> {
    mem.get::<BudgetGrant>(&budget_scope(), &BudgetGrantKey::tenant_envelope(tenant()))
}
fn instance(mem: &Mem, ns: u8, id: GrantId) -> Option<GrantInstance> {
    mem.get::<GrantInstance>(
        &scope_as(Some(ns), 0x70, actor()),
        &GrantInstanceKey {
            grant_kind: GRANT_KIND_NAMESPACE,
            grant: id,
        },
    )
    .map(|v| v.record)
}
fn shard(mem: &Mem, ns: u8) -> Option<UsageCounterShard> {
    mem.get::<UsageCounterShard>(
        &scope_as(Some(ns), 0x70, actor()),
        &UsageCounterShardKey::namespace(namespace(ns), 4, 0),
    )
    .map(|v| v.record)
}
fn doc_generation(mem: &Mem, ns: u8) -> u64 {
    mem.get::<LimitsConfigDocument>(
        &scope_as(Some(ns), 0x70, actor()),
        &LimitsConfigKey::namespace(namespace(ns)),
    )
    .map_or(0, |v| v.record.configured_generation)
}
fn max(n: u64) -> Vec<GrantAmount> {
    vec![GrantAmount {
        dimension: 4,
        amount: LimitValue::Max(n).to_bytes(),
    }]
}
fn grant_id_of(ns: u8) -> GrantId {
    Steps::of(&scope_as(Some(ns), 0x72, actor())).grant_id
}
/// DENY's common assertion: no grant, envelope, instance, shard or infrastructure audit row, and no document.
fn assert_nothing_written(mem: &Mem, ns: u8) {
    assert_eq!(counts(mem), (0, 0, 0, 0));
    assert_eq!(doc_generation(mem, ns), 0);
}

/// ALLOW (nv-stx7's owner ruling): the tenant root's PUT issues exactly ONE grant, Issued then Accepted at generation 1
/// and fence 1 with the PUT's exact amounts and the configured generation as its source, ONE instance at the same
/// generation and fence, ONE namespace shard for the Max dimension (allowance = amount, fence and generation the
/// grant's), the tenant envelope, ONE infrastructure audit row, then the document at generation 1.
#[test]
fn allow_the_roots_put_issues_one_accepted_grant_one_instance_and_one_shard() {
    let mem = owned();
    let w = put(&mem, 2, 0, 4096, 1).unwrap();
    assert_eq!((w.generation, w.replayed), (1, false));
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!(g.state, GRANT_STATE_ACCEPTED);
    assert_eq!((g.grant_generation, g.fence), (1, 1));
    assert_eq!(g.amounts, max(4096));
    assert_eq!(g.source_generation, 1);
    assert_eq!(g.grant_id, grant_id_of(2).as_bytes().to_vec());
    let i = instance(&mem, 2, grant_id_of(2)).unwrap();
    assert_eq!(i.state, INSTANCE_STATE_ACTIVE);
    assert_eq!((i.grant_generation, i.fence), (1, 1));
    assert_eq!(i.amounts, max(4096));
    let s = shard(&mem, 2).unwrap();
    assert_eq!(s.scope_kind, SCOPE_KIND_NAMESPACE);
    assert_eq!(
        (s.allowance, s.fence, s.constraint_generation),
        (4096, 1, 1)
    );
    assert_eq!((s.committed, s.reserved), (0, 0));
    // the envelope (no tenant document: the registry default, UnlimitedWithinParent) and the grant; one audit row
    let e = envelope(&mem).unwrap().record;
    assert_eq!(e.grant_kind, u32::from(GRANT_KIND_TENANT_ENVELOPE));
    assert_eq!(
        e.amounts,
        vec![GrantAmount {
            dimension: 4,
            amount: LimitValue::UnlimitedWithinParent.to_bytes(),
        }]
    );
    assert_eq!(counts(&mem), (2, 1, 1, 1));
    assert_eq!(doc_generation(&mem, 2), 1);
}

/// ALLOW: an `UnlimitedWithinParent` ceiling is granted as such, installed, and sized into no shard (fail closed:
/// there is no amount to size one from).
#[test]
fn allow_an_unlimited_ceiling_is_granted_and_installed_with_no_shard() {
    let mem = owned();
    put_v(&mem, 2, 0, LimitValue::UnlimitedWithinParent, 1).unwrap();
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!(
        g.amounts,
        vec![GrantAmount {
            dimension: 4,
            amount: LimitValue::UnlimitedWithinParent.to_bytes(),
        }]
    );
    assert!(instance(&mem, 2, grant_id_of(2)).is_some());
    assert_eq!(counts(&mem), (2, 1, 0, 1));
}

/// DENY (nv-stx7): a caller who is not the tenant's Active root, and a caller of another tenant, are refused with
/// NO grant, envelope, instance, shard or audit row. ALLOW: the root's PUT on the same store then issues exactly one.
#[test]
fn deny_a_non_root_or_another_tenants_put_issues_nothing() {
    let mem = Mem::default();
    let root = PrincipalId::from_bytes([0x77; 16]).unwrap();
    owner_rows(&mem, root, TENANT_ACTIVE, actor(), PRINCIPAL_ACTIVE, GEN);
    assert_eq!(code(put(&mem, 2, 0, 4096, 1)), auz::AUZ_DENIED);
    assert_nothing_written(&mem, 2);
    // another tenant: the actor has no rows there
    let other = MetadataScope::for_test_limits_admin(
        TenantId::from_bytes([9; 16]).unwrap(),
        Some(namespace(2)),
        commit(0x72),
        deadline(),
        Some(actor()),
    );
    let steps = Steps::of(&other);
    let r = block_on(put_namespace_limits(
        &mem,
        &PutScopeLimitsRequest {
            scope: &other,
            expected_generation: 0,
            patch: &terms(LimitValue::Max(4096)),
            registry: &DimensionRegistry::production(),
            idem: &idem(2),
        },
        &steps.enforce(),
        audit_of,
    ));
    assert_eq!(code(r), auz::AUZ_DENIED);
    assert_nothing_written(&mem, 2);
    // ALLOW: the root
    owner_rows(&mem, actor(), TENANT_ACTIVE, actor(), PRINCIPAL_ACTIVE, GEN);
    put(&mem, 2, 0, 4096, 3).unwrap();
    assert_eq!(counts(&mem), (2, 1, 1, 1));
}

/// The actor's Principal `0x04` rewritten at `revision` with `generation`, or the TenantRecord `0x01` rewritten at
/// `revision` unchanged otherwise.
fn move_principal(mem: &Mem, generation: u64, revision: u64) {
    let s = scope_as(Some(2), 0x70, actor());
    let p = PrincipalRecord {
        principal_id: actor().as_bytes().to_vec(),
        kind: 1,
        home_tenant_id: T.to_vec(),
        state: PRINCIPAL_ACTIVE,
        state_generation: generation,
    };
    let key = PrincipalKey {
        home: Some(tenant()),
        principal: actor(),
    };
    plant(mem, key.encode(&s).unwrap(), &p, T, revision);
}
fn move_tenant(mem: &Mem, revision: u64) {
    let s = scope_as(Some(2), 0x70, actor());
    let t = TenantRecord {
        tenant_id: T.to_vec(),
        root_principal: actor().as_bytes().to_vec(),
        state: TENANT_ACTIVE,
        state_generation: 4,
        name: "acme".into(),
    };
    plant(
        mem,
        TenantRecordKey { tenant: tenant() }.encode(&s).unwrap(),
        &t,
        T,
        revision,
    );
}

/// DENY (no TOCTOU): the owner rows move between the PRE owner check (transaction 1) and the issue (transaction 2):
/// the principal's state generation bumped is `AUZ_DENIED` (no longer the root at its session's generation); the
/// TenantRecord rewritten (a new revision, still the root) is `MD_CONFLICT`. Nothing is written either way.
/// PRESERVE: unmoved rows issue.
#[test]
fn deny_owner_rows_moved_between_the_owner_check_and_the_issue() {
    let mem = owned();
    mem.on_begin(2, |m| move_principal(m, GEN + 1, 2));
    assert_eq!(code(put(&mem, 2, 0, 4096, 1)), auz::AUZ_DENIED);
    assert_nothing_written(&mem, 2);
    let mem = owned();
    mem.on_begin(2, |m| move_tenant(m, 2));
    assert_eq!(code(put(&mem, 2, 0, 4096, 2)), md::MD_CONFLICT);
    assert_nothing_written(&mem, 2);
    // PRESERVE: the same store, rows now stable, issues
    put(&mem, 2, 0, 4096, 3).unwrap();
    assert_eq!(counts(&mem), (2, 1, 1, 1));
}

/// DENY (SEAM-18 INV-TEL-02): the infrastructure audit stream at a reserve floor refuses the issue
/// (`TEL_AUDIT_RESERVE_FULL`) and nothing is written: no grant, envelope, instance, shard, audit row or document.
#[test]
fn deny_an_audit_reserve_floor_refuses_the_issue_and_writes_nothing() {
    let mem = owned();
    let head = InfraAuditHeadKey {
        partition: INFRA_AUDIT_PARTITION,
    };
    plant(
        &mem,
        head.encode(&budget_scope()).unwrap(),
        &InfraAuditHeadRow(AdminAuditHead { next_seq: 1024 }),
        [0; 16],
        1,
    );
    let before = mem.snapshot();
    assert_eq!(code(put(&mem, 2, 0, 4096, 1)), tel::TEL_AUDIT_RESERVE_FULL);
    assert_eq!(mem.snapshot(), before);
    assert_nothing_written(&mem, 2);
}

/// Partition 0's AuditHead at `next_seq` (revision 1), as CP-019 stores it.
fn plant_head(mem: &Mem, next_seq: u64) {
    plant(
        mem,
        InfraAuditHeadKey {
            partition: INFRA_AUDIT_PARTITION,
        }
        .encode(&budget_scope())
        .unwrap(),
        &InfraAuditHeadRow(AdminAuditHead { next_seq }),
        [0; 16],
        1,
    );
}

/// The stored head's `next_seq`.
fn head_next_seq(mem: &Mem) -> u64 {
    let k =
        nv_stx_metadata::records::infra_audit::infra_audit_head_key(INFRA_AUDIT_PARTITION).unwrap();
    let v = mem.snapshot()[&k].clone();
    nv_stx_metadata::records::infra_audit::decode_infra_audit_head(&k, &v)
        .unwrap()
        .0
        .next_seq
}

/// Seals events `1..=n` of partition 0 through the infrastructure sealer's own pure half (`infra_seal_apply`, the
/// seal's genesis): the event rows are stored as the raw appender stores them, then the one AuditBatch `0x14` row the
/// sealer writes. Answers the seal's outcome.
fn seal_events(mem: &Mem, n: u64) -> crate::authority::infra_seal::InfraSealOutcome {
    use crate::authority::infra_seal::{InfraSealer, infra_seal_apply};
    use crate::membership_audit::{ReleaseAuditIds, ReleaseFacts, release_event};
    use nv_stx_metadata::records::infra_audit::{encode_infra_audit_event, infra_audit_event_key};
    let ids = ReleaseAuditIds {
        event_id: AuditEventId::from_bytes([0xA7; 16]).unwrap(),
        occurred_ns: 1_793_000_000_000_000_000,
    };
    let rows: Vec<(Vec<u8>, Vec<u8>)> = (1..=n)
        .map(|seq| {
            let ev = release_event(
                &ReleaseFacts {
                    writer: &[0x58; 16],
                    victim: &[0x59; 16],
                    cluster_epoch: 4,
                    pending_buckets: 1,
                    release_tso: seq,
                },
                &ids,
            )
            .unwrap();
            let k = infra_audit_event_key(INFRA_AUDIT_PARTITION, seq).unwrap();
            let v = encode_infra_audit_event(&k, &AdminAuditEvent::new(ev).unwrap(), 1).unwrap();
            (k, v)
        })
        .collect();
    for (k, v) in &rows {
        mem.insert_value(k.clone(), v.clone());
    }
    let sealer = InfraSealer {
        node: [0x4E; 16],
        sealed_unix_ns: 1_793_000_000_000_000_000,
        sign: None,
    };
    let (out, writes) =
        infra_seal_apply(INFRA_AUDIT_PARTITION, None, &rows, None, &sealer).unwrap();
    for (k, v) in writes {
        mem.insert_value(k, v);
    }
    out
}

/// One typed append of `event` to the infrastructure stream under the issue scope, committed on Ok (rolled back
/// otherwise).
fn append_one(mem: &Mem, event: Vec<u8>) -> Result<InfraAppend, MdError> {
    block_on(async {
        let mut t = mem
            .begin(&budget_scope(), TxnOptions::publication(deadline()))
            .await?;
        match append_infra_audit(&mut t, event).await {
            Ok(a) => {
                t.commit(None).await?;
                Ok(a)
            }
            Err(e) => {
                t.rollback().await?;
                Err(e)
            }
        }
    })
}

/// (OD-TEL-24 follow-up) DENY (SEAM-18 INV-TEL-02): an unsealed backlog past the mutation floor (head `next_seq` 1000,
/// no AuditBatch `0x14`: lag 999 ≥ 922) refuses the grant edit with `TEL_AUDIT_RESERVE_FULL` and writes nothing. ALLOW:
/// once a batch sealing 1..=256 is stored, the SAME edit on the same store commits (lag 999 − 256 = 743): its one event
/// at seq 1000, the head moved to 1001, the grant accepted and the document at generation 1. The batch is read through
/// the double's `last_infra_audit_batch` (the shared range-and-gate helper `TikvTxn` uses) and parsed by the one
/// `sealed_through` parser.
#[test]
fn od_tel_24_a_sealed_batch_lowers_the_lag_and_the_refused_edit_then_commits() {
    let mem = owned();
    plant_head(&mem, 1000);
    // DENY: nothing sealed
    let before = mem.snapshot();
    assert_eq!(code(put(&mem, 2, 0, 4096, 1)), tel::TEL_AUDIT_RESERVE_FULL);
    assert_eq!(mem.snapshot(), before, "nothing written at the floor");
    assert_eq!(doc_generation(&mem, 2), 0);
    assert!(grant(&mem, 2).is_none());
    // the seal
    assert_eq!(
        seal_events(&mem, 256),
        crate::authority::infra_seal::InfraSealOutcome::Sealed {
            batch_seq: 1,
            first_seq: 1,
            last_seq: 256,
        }
    );
    // ALLOW: the same edit, the same head
    let reads_before = mem.infra_batch_reads().len();
    let w = put(&mem, 2, 0, 4096, 2).unwrap();
    assert_eq!((w.generation, w.replayed), (1, false));
    assert!(
        mem.infra_batch_reads().len() > reads_before,
        "the batch was read"
    );
    assert_eq!(head_next_seq(&mem), 1001);
    let ek =
        nv_stx_metadata::records::infra_audit::infra_audit_event_key(INFRA_AUDIT_PARTITION, 1000)
            .unwrap();
    assert!(mem.snapshot().contains_key(&ek), "the event at seq 1000");
    assert_eq!(grant(&mem, 2).unwrap().record.state, GRANT_STATE_ACCEPTED);
    assert_eq!(doc_generation(&mem, 2), 1);
}

/// (OD-TEL-24 follow-up, nv-stx5's condition 4) The typed append's seq, lag and tier against the batch: the head is read
/// locked first, then the batch unlocked; lag 921 (Warn) commits and 922 (the mutation floor) is refused with nothing
/// written; a batch the transaction's start-timestamp snapshot does not see over-reports the lag (fails closed).
#[test]
fn od_tel_24_the_typed_append_counts_from_the_sealed_batch() {
    let head_key =
        nv_stx_metadata::records::infra_audit::infra_audit_head_key(INFRA_AUDIT_PARTITION).unwrap();
    // ALLOW: 256 sealed, head 1000: seq 1000, lag 743, Normal
    let mem = owned();
    plant_head(&mem, 1000);
    seal_events(&mem, 256);
    let log_from = mem.read_log().len();
    let a = append_one(&mem, vec![0xA5; 24]).unwrap();
    assert_eq!((a.seq, a.lag, a.tier), (1000, 743, ReserveTier::Normal));
    // the order: the head locked, then the batch read (no point read between)
    let at = *mem.infra_batch_reads().last().unwrap();
    assert_eq!(at, log_from + 1);
    assert_eq!(mem.read_log()[log_from], (head_key.clone(), true));
    assert_eq!(head_next_seq(&mem), 1001);
    // the boundary: lag 921 is Warn and commits; lag 922 is the mutation floor, refused, nothing written
    let mem = owned();
    plant_head(&mem, 256 + 922);
    seal_events(&mem, 256);
    let a = append_one(&mem, vec![0xA5; 24]).unwrap();
    assert_eq!((a.seq, a.lag, a.tier), (1178, 921, ReserveTier::Warn));
    let before = mem.snapshot();
    assert_eq!(
        code(append_one(&mem, vec![0xA5; 24])),
        tel::TEL_AUDIT_RESERVE_FULL
    );
    assert_eq!(mem.snapshot(), before);
    // a start-timestamp snapshot taken before the batch was stored: no batch seen, lag 999, refused (fails closed);
    // the head is read locked, so it is the latest
    let mem = owned();
    plant_head(&mem, 1000);
    mem.freeze();
    seal_events(&mem, 256);
    let before = mem.snapshot();
    assert_eq!(
        code(append_one(&mem, vec![0xA5; 24])),
        tel::TEL_AUDIT_RESERVE_FULL
    );
    assert_eq!(mem.snapshot(), before);
    mem.thaw();
    assert_eq!(append_one(&mem, vec![0xA5; 24]).unwrap().lag, 743);
}

/// (OD-TEL-24 follow-up, nv-stx5's condition 4) DENY: a batch that seals past the head (256 sealed, head `next_seq` 200)
/// is corruption (`MD_VALUE_MALFORMED`), never a negative lag: the edit is refused and nothing is written. PRESERVE: a
/// batch exactly at the head (lag 0) appends.
#[test]
fn od_tel_24_a_batch_past_the_head_is_corruption_and_writes_nothing() {
    let mem = owned();
    plant_head(&mem, 200);
    seal_events(&mem, 256);
    let before = mem.snapshot();
    assert_eq!(code(put(&mem, 2, 0, 4096, 1)), md::MD_VALUE_MALFORMED);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        code(append_one(&mem, vec![0xA5; 24])),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: head at 257 (everything sealed): lag 0
    let mem = owned();
    plant_head(&mem, 257);
    seal_events(&mem, 256);
    let a = append_one(&mem, vec![0xA5; 24]).unwrap();
    assert_eq!((a.seq, a.lag, a.tier), (257, 0, ReserveTier::Normal));
}

/// The candidate a PRE check over the planted owner rows (revision 1 each) would capture, for `amounts`.
fn candidate(amounts: Vec<GrantAmount>, source_generation: u64) -> Candidate {
    Candidate {
        amounts,
        source_generation,
        tenant_revision: 1,
        principal_revision: 1,
    }
}
/// Runs the issue stage for `c` in its own transaction and commits it.
fn issue_committed(mem: &Mem, c: &Candidate) -> Issued {
    let steps = Steps::of(&scope_as(Some(2), 0x72, actor()));
    let enforce = steps.enforce();
    block_on(async {
        let mut t = mem
            .begin(&steps.issue, TxnOptions::publication(deadline()))
            .await
            .unwrap();
        let (issued, wrote) = stage_issue(&mut t, &issue_input(c, &enforce))
            .await
            .unwrap();
        assert!(wrote);
        t.commit(None).await.unwrap();
        issued.unwrap()
    })
}
fn issue_input<'a>(c: &'a Candidate, e: &'a EnforceFirst<'a>) -> IssueInput<'a> {
    static REGISTRY: DimensionRegistry = DimensionRegistry::production();
    IssueInput {
        tenant: tenant(),
        namespace: namespace(2),
        actor: actor(),
        principal_state_generation: GEN,
        candidate: c,
        registry: &REGISTRY,
        fresh_grant: e.grant_id,
        fresh_envelope: e.envelope_id,
        audit: &e.audit,
    }
}
fn accept(mem: &Mem, issued: &Issued) -> Result<(), MdError> {
    let steps = Steps::of(&scope_as(Some(2), 0x72, actor()));
    block_on(async {
        let mut t = mem
            .begin(&steps.accept, TxnOptions::publication(deadline()))
            .await
            .unwrap();
        let r = stage_accept(&mut t, tenant(), namespace(2), issued).await;
        settle(t, r).await
    })
}

/// Accept race, order (a): a concurrent re-issue (generation + 1) lands before the acceptance of generation 1: the
/// acceptance conflicts (`MD_CONFLICT`) and writes nothing; the re-issued grant stays `Issued` at generation 2.
#[test]
fn deny_an_accept_after_a_concurrent_reissue_conflicts_and_writes_nothing() {
    let mem = owned();
    let first = issue_committed(&mem, &candidate(max(4096), 1));
    let second = issue_committed(&mem, &candidate(max(8192), 2));
    assert_eq!(second.generation, 2);
    let before = mem.snapshot();
    assert_eq!(code(accept(&mem, &first)), md::MD_CONFLICT);
    assert_eq!(mem.snapshot(), before);
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!((g.state, g.grant_generation), (GRANT_STATE_ISSUED, 2));
    // ALLOW: the current generation is accepted
    accept(&mem, &second).unwrap();
    assert_eq!(grant(&mem, 2).unwrap().record.state, GRANT_STATE_ACCEPTED);
}

/// Accept race, order (b): the acceptance lands first, then a re-issue that read the grant before it commits at that
/// stale revision: the re-issue conflicts and writes nothing (no grant change, no second audit row).
#[test]
fn deny_a_reissue_at_a_revision_read_before_an_accept_conflicts() {
    let mem = owned();
    let first = issue_committed(&mem, &candidate(max(4096), 1));
    let steps = Steps::of(&scope_as(Some(2), 0x72, actor()));
    let enforce = steps.enforce();
    let raise = candidate(max(8192), 2);
    block_on(async {
        let mut reissue = mem
            .begin(&steps.issue, TxnOptions::publication(deadline()))
            .await
            .unwrap();
        let (_, wrote) = stage_issue(&mut reissue, &issue_input(&raise, &enforce))
            .await
            .unwrap();
        assert!(wrote);
        // the acceptance commits in between
        accept(&mem, &first).unwrap();
        let before = mem.snapshot();
        assert_eq!(code(reissue.commit(None).await), md::MD_CONFLICT);
        assert_eq!(mem.snapshot(), before);
    });
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!(
        (g.state, g.grant_generation, g.amounts),
        (GRANT_STATE_ACCEPTED, 1, max(4096))
    );
    assert_eq!(mem.count_rows(DomainClass::Infrastructure, 0x12), 1);
}

/// DENY: an acceptance at a stale generation, and at a stale fence, conflicts and writes nothing. ALLOW: the
/// acceptance at the issued generation and fence moves the grant to `Accepted`, and a second one is a no-op.
#[test]
fn deny_an_accept_at_a_stale_generation_or_fence() {
    let mem = owned();
    let issued = issue_committed(&mem, &candidate(max(4096), 1));
    let before = mem.snapshot();
    let stale_g = Issued {
        generation: 2,
        ..issued.clone()
    };
    assert_eq!(code(accept(&mem, &stale_g)), md::MD_CONFLICT);
    let stale_f = Issued {
        fence: 2,
        ..issued.clone()
    };
    assert_eq!(code(accept(&mem, &stale_f)), md::MD_CONFLICT);
    assert_eq!(mem.snapshot(), before);
    accept(&mem, &issued).unwrap();
    assert_eq!(grant(&mem, 2).unwrap().record.state, GRANT_STATE_ACCEPTED);
    let accepted = mem.snapshot();
    accept(&mem, &issued).unwrap();
    assert_eq!(
        mem.snapshot(),
        accepted,
        "a second acceptance writes nothing"
    );
}

/// Replay: the same PUT twice (same key, same digest) issues once: one grant at generation 1, one infrastructure audit
/// row; the second answers the first outcome.
#[test]
fn a_replayed_put_issues_once() {
    let mem = owned();
    let first = put(&mem, 2, 0, 4096, 7).unwrap();
    let after = mem.snapshot();
    let second = put(&mem, 2, 0, 4096, 7).unwrap();
    assert!(second.replayed);
    assert_eq!(second.generation, first.generation);
    assert_eq!(mem.snapshot(), after);
    assert_eq!(grant(&mem, 2).unwrap().record.grant_generation, 1);
    assert_eq!(counts(&mem), (2, 1, 1, 1));
}

/// Retry after a failed doc write: the issue commits (transaction 2), the install-and-document transaction
/// (transaction 3, #3002 M1) fails at commit and leaves neither the instance, the shard nor the document (the grant
/// stays `Issued`, never installed); the retry under the same key finds the grant with equal amounts (no second
/// issue, no second audit row), installs it with the document at generation 1 and accepts it.
#[test]
fn a_retry_after_a_failed_doc_write_issues_once_and_writes_the_document() {
    let mem = owned();
    mem.on_begin(3, |m| m.fail_next_commit(md::MD_AUTHORITY_UNAVAILABLE));
    assert_eq!(code(put(&mem, 2, 0, 4096, 9)), md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(doc_generation(&mem, 2), 0);
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!((g.state, g.grant_generation), (GRANT_STATE_ISSUED, 1));
    assert_eq!(counts(&mem), (2, 0, 0, 1));
    let w = put(&mem, 2, 0, 4096, 9).unwrap();
    assert_eq!((w.generation, w.replayed), (1, false));
    assert_eq!(doc_generation(&mem, 2), 1);
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!((g.state, g.grant_generation), (GRANT_STATE_ACCEPTED, 1));
    assert_eq!(counts(&mem), (2, 1, 1, 1));
}

/// Increase: a second PUT raising the ceiling moves the SAME grant by compare-and-set to generation 2 (same id, same
/// fence), Accepted, and the instance and shard follow. DENY a decrease (`ERR_FEATURE_PLANNED`, fail closed: a reclaim
/// is not offered): nothing written anywhere, the document included.
#[test]
fn an_increase_reissues_at_generation_two_and_a_decrease_is_refused() {
    let mem = owned();
    put(&mem, 2, 0, 4096, 11).unwrap();
    put(&mem, 2, 1, 8192, 12).unwrap();
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!(
        (g.state, g.grant_generation, g.fence),
        (GRANT_STATE_ACCEPTED, 2, 1)
    );
    assert_eq!(g.grant_id, grant_id_of(2).as_bytes().to_vec());
    assert_eq!((g.amounts, g.source_generation), (max(8192), 2));
    let i = instance(&mem, 2, grant_id_of(2)).unwrap();
    assert_eq!((i.grant_generation, i.amounts), (2, max(8192)));
    let s = shard(&mem, 2).unwrap();
    assert_eq!(
        (s.allowance, s.fence, s.constraint_generation),
        (8192, 1, 2)
    );
    assert_eq!(counts(&mem), (2, 1, 1, 2));
    // DENY a decrease
    let before = mem.snapshot();
    assert_eq!(code(put(&mem, 2, 2, 1024, 13)), err::ERR_FEATURE_PLANNED);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(doc_generation(&mem, 2), 2);
}

/// #3002 review M1 (MAJOR, XO 18 Nov; owner yeses nv-stx8, nv-stx7, nv-stx5): two PUTs at the same `If-Match` race.
/// The first PUT takes transactions 1-4 (PRE, ISSUE, INSTALL + DOCUMENT, ACCEPT). B passes its PRE check (transaction
/// 5); A (6000) then commits every step and its document before B's issue (transaction 6); B (8192) issues, and its
/// install-and-document transaction is refused `ERR_REVISION_CONFLICT`.
/// DENY: B installs nothing. Its GrantInstance `0x62` and shard `0x61` are exactly as A left them, the document stays
/// at generation 2 with 6000, and what the namespace enforces equals its configured document (SEAM-21 §3.8.3
/// enforced-first). B's grant stays `Issued` (generation 3, never installed, counted toward Σ: the owed reconciler).
/// ALLOW: B again at the fresh `If-Match` 2 (a new key) carries the issued grant forward, installs 8192 with the
/// document at generation 3 and accepts it.
#[test]
fn deny_a_put_that_loses_the_document_race_leaves_enforcement_at_the_winners_document() {
    use std::sync::{Arc, Mutex};
    let mem = owned();
    put(&mem, 2, 0, 4096, 31).unwrap();
    let after_a = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&after_a);
    mem.on_begin(6, move |m| {
        let a = put(m, 2, 1, 6000, 32).unwrap();
        assert_eq!((a.generation, a.replayed), (2, false));
        *seen.lock().unwrap() = Some((
            instance(m, 2, grant_id_of(2)).unwrap(),
            shard(m, 2).unwrap(),
        ));
    });
    assert_eq!(code(put(&mem, 2, 1, 8192, 33)), err::ERR_REVISION_CONFLICT);
    let (i_a, s_a) = after_a.lock().unwrap().take().expect("A ran inside B");
    let i = instance(&mem, 2, grant_id_of(2)).unwrap();
    let s = shard(&mem, 2).unwrap();
    assert_eq!((&i, &s), (&i_a, &s_a));
    assert_eq!((i.amounts, s.allowance), (max(6000), 6000));
    assert_eq!(doc_generation(&mem, 2), 2);
    assert_eq!(enforced(&mem, 2), Some(2));
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!(
        (g.state, g.grant_generation, g.amounts),
        (GRANT_STATE_ISSUED, 3, max(8192))
    );
    // ALLOW: B at the fresh If-Match
    let w = put(&mem, 2, 2, 8192, 34).unwrap();
    assert_eq!((w.generation, w.replayed), (3, false));
    let i = instance(&mem, 2, grant_id_of(2)).unwrap();
    assert_eq!((i.grant_generation, i.amounts), (3, max(8192)));
    assert_eq!(shard(&mem, 2).unwrap().allowance, 8192);
    let g = grant(&mem, 2).unwrap().record;
    assert_eq!((g.state, g.grant_generation), (GRANT_STATE_ACCEPTED, 3));
}

/// Envelope (SEAM-21 INV-ADM-04): with the tenant's ceiling at 10000, namespace 2's grant of 6000 fits and writes the
/// envelope from the tenant's document; DENY namespace 3's 6000 (Σ 12000 over the envelope, each within the tenant
/// ceiling alone) with `ADM_PARENT_LIMIT` and nothing written; ALLOW namespace 3's 4000, which leaves the envelope's
/// body as written by the first issue (never re-derived) and moves only its revision (the serializing compare-and-set
/// rewrite, SEAM-21 INV-ADM-04).
#[test]
fn the_envelope_bounds_the_sum_of_grants_and_is_written_once() {
    let mem = owned();
    seed_tenant(&mem, 10_000);
    put(&mem, 2, 0, 6000, 21).unwrap();
    let e = envelope(&mem).unwrap();
    assert_eq!(e.record.amounts, max(10_000));
    assert_eq!(e.record.source_generation, 1);
    let before = mem.snapshot();
    assert_eq!(code(put(&mem, 3, 0, 6000, 22)), adm::ADM_PARENT_LIMIT);
    assert_eq!(mem.snapshot(), before);
    assert!(grant(&mem, 3).is_none());
    assert_eq!(doc_generation(&mem, 3), 0);
    put(&mem, 3, 0, 4000, 23).unwrap();
    assert_eq!(grant(&mem, 3).unwrap().record.amounts, max(4000));
    let again = envelope(&mem).unwrap();
    assert_eq!(again.record, e.record);
    assert_eq!(again.revision, e.revision + 1);
    assert_eq!(counts(&mem), (3, 2, 2, 2));
}

/// DENY (pilot review HIGH, SEAM-21 INV-ADM-04): two issuers of one tenant for different namespaces race. With the
/// tenant ceiling at 1000 and namespace 3 holding 100, B's transaction starts (its scan's snapshot), then A issues
/// namespace 1's 600 and commits. B's scan misses A's grant, but B's locked envelope read sees A's rewrite at a newer
/// revision, so B's issue of namespace 2's 600 is refused `MD_CONFLICT` with nothing written (before the fix it fit
/// against the stale scan: Σ 1300 over 1000). The retry scans afresh and is refused `ADM_PARENT_LIMIT`.
#[test]
fn deny_a_concurrent_issuers_grant_missing_from_the_scan_snapshot_conflicts() {
    let mem = owned();
    seed_tenant(&mem, 1000);
    put(&mem, 3, 0, 100, 31).unwrap();
    // B's transaction start view, taken before A commits
    let start_view = mem.snapshot();
    put(&mem, 1, 0, 600, 32).unwrap();
    let after_a = mem.snapshot();
    // B's unlocked reads and its scan see the start view; its locked reads see A's commit (as TiKV's)
    mem.freeze_with(start_view);
    assert_eq!(code(put(&mem, 2, 0, 600, 33)), md::MD_CONFLICT);
    mem.thaw();
    assert_eq!(mem.snapshot(), after_a);
    assert!(grant(&mem, 2).is_none());
    assert_eq!(doc_generation(&mem, 2), 0);
    assert_eq!(code(put(&mem, 2, 0, 600, 34)), adm::ADM_PARENT_LIMIT);
    assert_eq!(mem.snapshot(), after_a);
}

/// A NamespaceGrant row of namespace `[0x80, i, …]` planted in the tenant's prefix.
fn plant_grant(mem: &Mem, i: u16) {
    let mut n = [0x80; 16];
    n[1..3].copy_from_slice(&i.to_be_bytes());
    let ns = NamespaceId::from_bytes(n).unwrap();
    let mut id = [0x33; 16];
    id[1..3].copy_from_slice(&i.to_be_bytes());
    let g = BudgetGrant {
        grant_id: id.to_vec(),
        grant_kind: u32::from(GRANT_KIND_NAMESPACE),
        tenant_id: T.to_vec(),
        namespace_id: n.to_vec(),
        user_id: vec![0; 16],
        amounts: max(1),
        grant_generation: 1,
        fence: 1,
        state: GRANT_STATE_ACCEPTED,
        ..BudgetGrant::default()
    };
    let key = BudgetGrantKey::namespace_grant(tenant(), ns)
        .encode(&budget_scope())
        .unwrap();
    plant(mem, key, &g, [0; 16], 1);
}

/// SEAM-03 INV-MD-08: past the cap (256 rows in the tenant's prefix) the issue is `MD_BOUND_EXCEEDED`, never decided
/// on a truncated sum, and nothing is written. PRESERVE: exactly the cap (255 rows) is read whole and issues.
#[test]
fn deny_a_tenant_prefix_past_the_scan_cap() {
    let mem = owned();
    for i in 0..=MAX_BUDGET_GRANT_SCAN as u16 {
        plant_grant(&mem, i);
    }
    let before = mem.snapshot();
    assert_eq!(code(put(&mem, 2, 0, 4096, 31)), md::MD_BOUND_EXCEEDED);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(counts(&mem), (MAX_BUDGET_GRANT_SCAN as usize + 1, 0, 0, 0));
    let mem = owned();
    for i in 0..MAX_BUDGET_GRANT_SCAN as u16 {
        plant_grant(&mem, i);
    }
    put(&mem, 2, 0, 4096, 32).unwrap();
    assert_eq!(
        mem.count_rows(DomainClass::Infrastructure, 0x0A),
        MAX_BUDGET_GRANT_SCAN as usize + 2
    );
}

/// `/limits` (SEAM-21 §3.8.3): before any PUT no enforced generation; after one, the configured generation and the
/// enforced generation (the instance's grant generation) side by side, `apply_state` pending; after an increase,
/// both at 2.
#[test]
fn the_limits_read_reports_the_enforced_generation_and_pending() {
    let mem = owned();
    let read =
        |m: &Mem| block_on(read_scope_limits(m, &scope_as(Some(2), 0x70, actor()), GEN)).unwrap();
    let l = read(&mem);
    assert_eq!((l.generation, l.enforced_generation), (0, None));
    put(&mem, 2, 0, 4096, 41).unwrap();
    let l = read(&mem);
    assert_eq!((l.generation, l.enforced_generation), (1, Some(1)));
    assert_eq!(l.apply_state, ApplyState::Pending);
    put(&mem, 2, 1, 8192, 42).unwrap();
    let l = read(&mem);
    assert_eq!((l.generation, l.enforced_generation), (2, Some(2)));
    // a tenant read reports no enforced generation (its envelope is not read here)
    let t = block_on(read_scope_limits(&mem, &scope_as(None, 0x70, actor()), GEN)).unwrap();
    assert_eq!(t.enforced_generation, None);
}

/// DENY before any transaction (SEAM-03 INV-MD-02): a step scope reusing the doc write's CommitId, an issue scope of
/// another namespace, an install scope of another namespace, and one GrantId for the grant and the envelope. ALLOW:
/// the well-formed steps pass the check.
#[test]
fn deny_step_scopes_that_are_not_this_changes() {
    let doc = scope_as(Some(2), 0x72, actor());
    let ok = Steps::of(&doc);
    ok.enforce().check(&doc).unwrap();
    let reused = MetadataScope::for_test_budget_grant_admin(
        tenant(),
        namespace(2),
        GRANT_KIND_NAMESPACE,
        actor(),
        commit(0x72),
        deadline(),
    );
    let foreign = Steps::of(&scope_as(Some(3), 0x72, actor()));
    let mut cases: Vec<EnforceFirst<'_>> = Vec::new();
    let mut a = ok.enforce();
    a.issue_scope = &reused;
    cases.push(a);
    let mut b = ok.enforce();
    b.issue_scope = &foreign.issue;
    cases.push(b);
    let mut c = ok.enforce();
    c.accept_scope = &foreign.accept;
    cases.push(c);
    let mut d = ok.enforce();
    d.envelope_id = d.grant_id;
    cases.push(d);
    let mem = owned();
    for e in &cases {
        assert_eq!(code(e.check(&doc)), md::MD_SCOPE_VIOLATION);
        let r = block_on(put_namespace_limits(
            &mem,
            &PutScopeLimitsRequest {
                scope: &doc,
                expected_generation: 0,
                patch: &terms(LimitValue::Max(1)),
                registry: &DimensionRegistry::production(),
                idem: &idem(51),
            },
            e,
            audit_of,
        ));
        assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    }
    assert_eq!(mem.begins(), 0, "every refusal came before a transaction");
    assert_nothing_written(&mem, 2);
}

// ---- S4.19 T3 follow-up: limits.changed (SEAM-21 §3.8.3) in the install transaction ----

/// Namespace `ns`'s partition-0 `limits.changed` events, in commit order (the key's header is the namespace's own:
/// an event filed under any other namespace is not counted here).
fn limits_events(mem: &Mem, ns: u8) -> Vec<nv_stx_metadata::records::outbox::OutboxEvent> {
    use nv_stx_metadata::authority::OutboxPartitionHeadKey;
    let s = scope_as(Some(ns), 0x70, actor());
    // head key = header ‖ 0x71 ‖ partition (2 bytes); an event key = header ‖ 0x70 ‖ partition ‖ order ‖ id
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    let mut prefix = head[..head.len() - 3].to_vec();
    prefix.extend_from_slice(&[0x70, 0, 0]);
    mem.snapshot()
        .into_iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(k, v)| {
            crate::authority::decode_record::<nv_stx_metadata::records::outbox::OutboxEvent>(&k, &v)
                .unwrap()
                .record
        })
        .filter(|e| {
            nv_stx_metadata::records::outbox::class_of(&e.r#type) == Some(EventClass::LimitsChanged)
        })
        .collect()
}
fn enforced(mem: &Mem, ns: u8) -> Option<u64> {
    block_on(read_scope_limits(
        mem,
        &scope_as(Some(ns), 0x70, actor()),
        GEN,
    ))
    .unwrap()
    .enforced_generation
}

/// ALLOW (nv-stx8's conditions 1 and 2, nv-stx5's 1 and 3): the PUT that installs a grant appends exactly ONE
/// `limits.changed` to its own namespace's partition 0, under the install scope's CommitId, whose data decodes to
/// `{ Namespace, namespace_id, limits_generation }` with `limits_generation` = the `/limits` `enforced_generation`;
/// no other namespace's outbox gets one.
#[test]
fn allow_an_install_appends_one_limits_changed_at_the_enforced_generation() {
    let mem = owned();
    put(&mem, 2, 0, 4096, 51).unwrap();
    let ev = limits_events(&mem, 2);
    assert_eq!(ev.len(), 1);
    let e = &ev[0];
    assert_eq!(e.partition, 0);
    assert_eq!(e.id, vec![0xE2; 16]);
    // #3002 M1: the install commits in the doc write's transaction, under its CommitId
    assert_eq!(e.commit_id, commit(0x72).as_bytes().to_vec());
    let d = LimitsChanged::decode_data(&e.data).unwrap();
    assert_eq!(d, LimitsChanged::namespace(*namespace(2).as_bytes(), 1));
    assert_eq!(enforced(&mem, 2), Some(d.limits_generation));
    assert!(limits_events(&mem, 3).is_empty());
}

/// Same transaction (independent oracle: the store's own atomicity): the install's commit fails (transaction 3:
/// PRE, ISSUE, INSTALL + DOCUMENT), and neither the instance nor the event exists; the retry installs and emits
/// exactly one.
#[test]
fn a_failed_install_commit_leaves_neither_the_instance_nor_the_event() {
    let mem = owned();
    mem.on_begin(3, |m| m.fail_next_commit(md::MD_AUTHORITY_UNAVAILABLE));
    assert_eq!(
        code(put(&mem, 2, 0, 4096, 52)),
        md::MD_AUTHORITY_UNAVAILABLE
    );
    assert!(instance(&mem, 2, grant_id_of(2)).is_none());
    assert!(limits_events(&mem, 2).is_empty());
    put(&mem, 2, 0, 4096, 52).unwrap();
    assert!(instance(&mem, 2, grant_id_of(2)).is_some());
    assert_eq!(limits_events(&mem, 2).len(), 1);
}

/// Exactly once (nv-stx8's condition 2, nv-stx5's 4): two identical PUTs (a replay) emit one event; a same-value PUT
/// under a new key (configured generation 2, grant unchanged: the install is a no-op) emits none, and the enforced
/// generation stays 1 while the configured document moves to 2 (never the configured generation).
#[test]
fn a_replay_or_a_no_op_reapply_appends_no_second_event() {
    let mem = owned();
    put(&mem, 2, 0, 4096, 53).unwrap();
    put(&mem, 2, 0, 4096, 53).unwrap();
    assert_eq!(limits_events(&mem, 2).len(), 1);
    let w = put(&mem, 2, 1, 4096, 54).unwrap();
    assert_eq!((w.generation, w.replayed), (2, false));
    assert_eq!(limits_events(&mem, 2).len(), 1);
    assert_eq!(enforced(&mem, 2), Some(1));
}

/// nv-stx5's condition 4: across two installs (an increase) the events' `limits_generation` strictly increases, in
/// commit order, and the newest equals the `/limits` `enforced_generation`.
#[test]
fn two_installs_emit_strictly_increasing_generations() {
    let mem = owned();
    put(&mem, 2, 0, 4096, 55).unwrap();
    put(&mem, 2, 1, 8192, 56).unwrap();
    let ev = limits_events(&mem, 2);
    assert_eq!(ev.len(), 2);
    assert!(ev[0].commit_order < ev[1].commit_order);
    let g: Vec<u64> = ev
        .iter()
        .map(|e| {
            LimitsChanged::decode_data(&e.data)
                .unwrap()
                .limits_generation
        })
        .collect();
    assert_eq!(g, vec![1, 2]);
    assert_eq!(enforced(&mem, 2), Some(2));
}

/// LB compatibility (nv-stx5's condition 5, SEAM-03 INV-MD-34): the stored event, as the LB invalidation stream
/// carries it, passes the consumer's batch check (`outbox::check_batch`, the two-class filter) and its data decodes;
/// PRESERVE: the filter still refuses the partition's `audit.required` neighbour.
#[test]
fn the_installed_event_passes_the_lb_streams_batch_check() {
    use nv_stx_metadata::outbox::{Frontier, InvalidationEvent, MAX_PARTITIONS, check_batch};
    let mem = owned();
    put(&mem, 2, 0, 4096, 57).unwrap();
    let e = limits_events(&mem, 2).remove(0);
    let class = nv_stx_metadata::records::outbox::class_of(&e.r#type).unwrap();
    assert!(class.streams_to_lb());
    let from = Frontier::new(MAX_PARTITIONS).unwrap();
    let mut orders = vec![0; usize::from(MAX_PARTITIONS)];
    orders[0] = e.commit_order;
    let reached = Frontier::from_orders(orders).unwrap();
    let ev = InvalidationEvent {
        partition: u16::try_from(e.partition).unwrap(),
        commit_order: e.commit_order,
        class,
        data: e.data.clone(),
    };
    assert_eq!(
        check_batch(&from, &from, std::slice::from_ref(&ev), &reached),
        Ok(reached.clone())
    );
    assert_eq!(
        LimitsChanged::decode_data(&ev.data)
            .unwrap()
            .limits_generation,
        1
    );
    let audit = InvalidationEvent {
        class: EventClass::AuditRequired,
        ..ev
    };
    assert!(check_batch(&from, &from, &[audit], &reached).is_err());
}
