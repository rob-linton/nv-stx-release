//! S2.7 task 3 slice 1: `create_tenant_installation` over the in-memory double (nv-stx5's SEAM-03 ruling, nv-stx7's
//! tenant-root ruling, nv-stx3's S3.6 and T2 rulings, nv-stx's condition d). ALLOW: the tenant's Active root creates one
//! installation at generation 1 (Enabled, Pending, floor 0, configless) with its T2 event at the head's `next_seq` and one
//! AdminIdempotency `0x0B` record naming it; a replay of the same key and digest answers the same installation and
//! writes nothing. DENY, each with nothing written: a caller who is not the root, a root of another tenant naming this
//! tenant, a suspended tenant, a principal state generation the session did not see (each concealed), a reused key with
//! another digest, a release not staged here, a T2 head at the mutation floor (lag 922), and any scope but the grant's.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::plugin_binding::{NothingStaged, StagedRelease};
use crate::tenant_installation::{
    InstallationCreate, InstallationIdempotency, create_tenant_installation,
};
use nv_stx_metadata::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey};
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, PrincipalKey, TenantInstallationKey,
    TenantRecordKey,
};
use nv_stx_metadata::records::admin_audit::AdminAuditHead;
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::idem_key_of;
use nv_stx_metadata::records::tenant_installation::TenantInstallation;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TENANT_SUSPENDED, TenantRecord};
use nv_stx_types::id::{InstallationId, PrincipalId};

const TA: [u8; 16] = [0x1A; 16];
const TB: [u8; 16] = [0x1B; 16];
const ROOT_A: u8 = 0xA1;
const ROOT_B: u8 = 0xB1;
const USER_A: u8 = 0xA2;
const GEN: u64 = 3;
const RELEASE: [u8; 32] = [0xD1; 32];
const INSTALL: [u8; 16] = [0x42; 16];

fn actor(who: u8) -> PrincipalId {
    PrincipalId::from_bytes([who; 16]).unwrap()
}

fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}

/// The InstallationAdmin grant scope of `tenant`, acting as `who`.
fn iscope(tenant: [u8; 16], who: u8) -> MetadataScope {
    MetadataScope::for_test_installation_admin(
        tid(tenant),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(who),
    )
}

/// Plants `record` at `key` as CP-019 stores an administrative row of `owner`.
fn plant<R: Record>(mem: &Mem, key: Vec<u8>, record: &R, owner: [u8; 16]) {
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
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &body).unwrap());
}

/// `tenant` with root `root` in `state`, and principal `who` homed in `tenant`, Active at [`GEN`].
fn tenant(mem: &Mem, tenant: [u8; 16], root: u8, state: u32, who: u8) {
    let s = iscope(tenant, who);
    let t = TenantRecord {
        tenant_id: tenant.to_vec(),
        root_principal: vec![root; 16],
        state,
        state_generation: 4,
        name: "acme".to_owned(),
    };
    plant(
        mem,
        TenantRecordKey {
            tenant: tid(tenant),
        }
        .encode(&s)
        .unwrap(),
        &t,
        tenant,
    );
    let p = PrincipalRecord {
        principal_id: vec![who; 16],
        kind: 1,
        home_tenant_id: tenant.to_vec(),
        state: PRINCIPAL_ACTIVE,
        state_generation: GEN,
    };
    let k = PrincipalKey {
        home: Some(tid(tenant)),
        principal: actor(who),
    };
    plant(mem, k.encode(&s).unwrap(), &p, tenant);
}

/// Tenant A whose root is [`ROOT_A`], and tenant B whose root is [`ROOT_B`], both Active.
fn store() -> Mem {
    let mem = Mem::default();
    tenant(&mem, TA, ROOT_A, TENANT_ACTIVE, ROOT_A);
    tenant(&mem, TB, ROOT_B, TENANT_ACTIVE, ROOT_B);
    mem
}

fn req(install: [u8; 16]) -> InstallationCreate {
    InstallationCreate {
        install: InstallationId::from_bytes(install).unwrap(),
        release_digest: RELEASE,
        allowed_hooks: vec![1, 8],
        schema_digest: [0; 32],
    }
}

fn idem(who: u8, fp: u64, d: u8) -> InstallationIdempotency {
    InstallationIdempotency {
        actor: actor(who),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "tenants.plugin_installations.create".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: GEN,
    }
}

/// The audit closure: a non-empty stand-in event naming the installation, and its event ID.
fn audit(i: &TenantInstallation) -> Result<(Vec<u8>, [u8; 16]), MdError> {
    let mut e = b"event:".to_vec();
    e.extend_from_slice(&i.install_id);
    Ok((e, [0xAE; 16]))
}

fn run(
    mem: &Mem,
    s: &MetadataScope,
    r: &InstallationCreate,
    i: &InstallationIdempotency,
    staged: bool,
) -> Result<crate::tenant_installation::InstallationCreated, MdError> {
    if staged {
        block_on(create_tenant_installation(
            mem,
            s,
            r,
            i,
            &StagedRelease(RELEASE),
            audit,
        ))
    } else {
        block_on(create_tenant_installation(
            mem,
            s,
            r,
            i,
            &NothingStaged,
            audit,
        ))
    }
}

/// The stored rows of administrative `family`.
fn rows_of(mem: &Mem, family: u8) -> usize {
    mem.snapshot()
        .keys()
        .filter(|k| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == family))
        .count()
}

fn installation(
    mem: &Mem,
    tenant: [u8; 16],
    who: u8,
    install: [u8; 16],
) -> Option<TenantInstallation> {
    mem.get::<TenantInstallation>(
        &iscope(tenant, who),
        &TenantInstallationKey {
            install: InstallationId::from_bytes(install).unwrap(),
        },
    )
    .map(|v| v.record)
}

/// ALLOW (tenancy, nv-stx's condition d's allow half; T2 ruling): tenant A's root creates; the installation is stored
/// under A at generation 1, Enabled, Pending, floor 0, configless, with the hooks as asked; its T2 event is at the
/// head's `next_seq` (1 on a fresh head) and the head moves to 2; one 0x0B record names the installation. A replay of
/// the same key and digest answers the same installation with nothing written.
#[test]
fn s27_a_tenant_root_creates_one_installation_with_its_t2_event_and_record() {
    let mem = store();
    let s = iscope(TA, ROOT_A);
    // (slice 2) a release with a settings schema: the installation pins its descriptor's digest as given
    let r = InstallationCreate {
        schema_digest: [0x5D; 32],
        ..req(INSTALL)
    };
    let c = run(&mem, &s, &r, &idem(ROOT_A, 7, 0xD7), true).unwrap();
    assert!(!c.replayed);
    assert_eq!(c.install.as_bytes(), &INSTALL);
    assert_eq!(
        (c.generation, c.audit_seq, c.audit_event_id),
        (1, 1, [0xAE; 16])
    );
    let i = installation(&mem, TA, ROOT_A, INSTALL).unwrap();
    assert_eq!(
        (
            i.generation,
            i.desired_state,
            i.effective_state,
            i.revocation_floor
        ),
        (1, 1, 1, 0)
    );
    assert_eq!(
        (i.release_digest.as_slice(), i.schema_digest.as_slice()),
        (&RELEASE[..], &[0x5Du8; 32][..])
    );
    assert_eq!(i.allowed_hooks, vec![1, 8]);
    let head = mem
        .get::<AdminAuditHead>(&s, &AdminAuditHeadKey { partition: 0 })
        .unwrap();
    assert_eq!(head.record.next_seq, 2);
    let event_key = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&s)
    .unwrap();
    let stored = mem.snapshot();
    assert!(stored.contains_key(&event_key), "the T2 event is at seq 1");
    assert_eq!((rows_of(&mem, 0x20), rows_of(&mem, 0x07)), (1, 1));
    let rec = mem
        .get::<AdminIdempotencyRecord>(
            &s,
            &AdminIdempotencyKey {
                actor_id: [ROOT_A; 16],
                idem_key: idem_key_of(&7u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record
        .0;
    assert_eq!(
        (rec.status, rec.resource_id.as_slice()),
        (201, &INSTALL[..])
    );
    // a replay: the same installation, nothing written (another fresh ID in the request is ignored)
    let before = mem.snapshot();
    let r = run(&mem, &s, &req([0x43; 16]), &idem(ROOT_A, 7, 0xD7), true).unwrap();
    assert!(r.replayed);
    assert_eq!((r.install.as_bytes(), r.audit_seq), (&INSTALL, 1));
    assert_eq!(mem.snapshot(), before);
}

/// DENY (tenancy, nv-stx's condition d): an installation created under A is not resolvable under B (B's key for the
/// same ID names B's tenant: absent), and A's key and body replayed by B's root under B's scope create nothing of A's:
/// B's own root may create B's own installation, which A cannot see either. B's root naming tenant A (scope of A) is
/// concealed, and so is A's non-root user, a suspended tenant and a stale principal generation; nothing is written.
#[test]
fn s27_another_tenant_or_a_non_root_is_concealed_and_writes_nothing() {
    let mem = store();
    run(
        &mem,
        &iscope(TA, ROOT_A),
        &req(INSTALL),
        &idem(ROOT_A, 7, 0xD7),
        true,
    )
    .unwrap();
    assert!(
        installation(&mem, TB, ROOT_B, INSTALL).is_none(),
        "A's installation is not B's"
    );
    let concealed = nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND;
    let before = mem.snapshot();
    // B's root acting in A's scope: not A's root
    let e = run(
        &mem,
        &iscope(TA, ROOT_B),
        &req([0x44; 16]),
        &idem(ROOT_B, 7, 0xD7),
        true,
    )
    .unwrap_err();
    assert_eq!(e.code(), concealed);
    // A's user who is not the root
    tenant(&mem, TA, ROOT_A, TENANT_ACTIVE, USER_A);
    let before_user = mem.snapshot();
    let e = run(
        &mem,
        &iscope(TA, USER_A),
        &req([0x45; 16]),
        &idem(USER_A, 8, 0xD8),
        true,
    )
    .unwrap_err();
    assert_eq!(e.code(), concealed);
    assert_eq!(mem.snapshot(), before_user);
    // a stale principal generation
    let mut stale = idem(ROOT_A, 9, 0xD9);
    stale.principal_state_generation = GEN + 1;
    let e = run(&mem, &iscope(TA, ROOT_A), &req([0x46; 16]), &stale, true).unwrap_err();
    assert_eq!(e.code(), concealed);
    assert_eq!(mem.snapshot(), before_user);
    let _ = before;
    // a suspended tenant
    let susp = Mem::default();
    tenant(&susp, TA, ROOT_A, TENANT_SUSPENDED, ROOT_A);
    let e = run(
        &susp,
        &iscope(TA, ROOT_A),
        &req(INSTALL),
        &idem(ROOT_A, 7, 0xD7),
        true,
    )
    .unwrap_err();
    assert_eq!(e.code(), concealed);
    assert_eq!(rows_of(&susp, 0x07), 0);
    // ALLOW, the other half: B's root creates B's own, under B only
    let b = run(
        &mem,
        &iscope(TB, ROOT_B),
        &req(INSTALL),
        &idem(ROOT_B, 7, 0xD7),
        true,
    )
    .unwrap();
    assert!(!b.replayed);
    assert!(installation(&mem, TB, ROOT_B, INSTALL).is_some());
    assert_eq!(rows_of(&mem, 0x07), 2);
}

/// DENY (nv-stx5's SEAM-03 condition on the one AdminIdempotency key, 18 November 2026): the install route and a
/// tenant's `/limits` route share the actor's `0x0B` key space. The same actor's Idempotency-Key already committed by
/// `tenants.limits.update`, under its own binding digest (SEAM-20's tuple names the operation and the target), is
/// `ERR_IDEMPOTENCY_KEY_REUSED` on the install route, never a replay of the other route's answer, and nothing is written.
#[test]
fn s27_s42b_a_key_committed_on_the_limits_route_is_reused_on_the_install_route() {
    let mem = store();
    let s = iscope(TA, ROOT_A);
    let fp = 7u64.to_be_bytes();
    let limits_row =
        AdminIdempotencyRecord(nv_stx_metadata::records::idempotency::IdempotencyRecord {
            actor_id: actor(ROOT_A).as_bytes().to_vec(),
            key_fingerprint: fp.to_vec(),
            binding_digest: vec![0x51; 32],
            operation: "tenants.limits.update".into(),
            status: 200,
            etag_revision: Some(4),
            commit_id: vec![0xC1; 16],
            audit_event_id: vec![0xAE; 16],
            audit_partition: 0,
            audit_commit_order: 1,
            committed_unix_ms: 1_800_000_000_000,
            resource_id: Vec::new(),
            answer: Vec::new(),
        });
    let key = AdminIdempotencyKey {
        actor_id: *actor(ROOT_A).as_bytes(),
        idem_key: idem_key_of(&fp),
    }
    .encode(&s)
    .unwrap();
    plant(&mem, key, &limits_row, TA);
    let before = mem.snapshot();
    let e = run(&mem, &s, &req(INSTALL), &idem(ROOT_A, 7, 0xD7), true).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::err::ERR_IDEMPOTENCY_KEY_REUSED);
    assert_eq!(mem.snapshot(), before);
    assert!(installation(&mem, TA, ROOT_A, INSTALL).is_none());
}

/// DENY: the same key with another digest is `ERR_IDEMPOTENCY_KEY_REUSED`; a release not staged here is
/// `EXT_PROVIDER_MISSING`; a T2 head at lag 922 (SEAM-18 §3.9 mutation floor) is `TEL_AUDIT_RESERVE_FULL` and the
/// installation rolls back with it; a scope of another purpose or another actor is `MD_SCOPE_VIOLATION`. Nothing is
/// written in any case.
#[test]
fn s27_a_reused_key_an_unstaged_release_a_full_reserve_or_a_foreign_scope_writes_nothing() {
    let mem = store();
    let s = iscope(TA, ROOT_A);
    run(&mem, &s, &req(INSTALL), &idem(ROOT_A, 7, 0xD7), true).unwrap();
    let before = mem.snapshot();
    let e = run(&mem, &s, &req([0x47; 16]), &idem(ROOT_A, 7, 0xEE), true).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::err::ERR_IDEMPOTENCY_KEY_REUSED);
    let e = run(&mem, &s, &req([0x47; 16]), &idem(ROOT_A, 8, 0xD8), false).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_PROVIDER_MISSING);
    let e = run(
        &mem,
        &iscope(TA, USER_A),
        &req([0x47; 16]),
        &idem(ROOT_A, 8, 0xD8),
        true,
    )
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_SCOPE_VIOLATION);
    assert_eq!(mem.snapshot(), before);
    // the reserve floor: a fresh store whose T2 head says 922 events wait unsealed
    let full = store();
    plant(
        &full,
        AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap(),
        &AdminAuditHead { next_seq: 923 },
        TA,
    );
    let before = full.snapshot();
    let e = run(&full, &s, &req(INSTALL), &idem(ROOT_A, 7, 0xD7), true).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL);
    assert_eq!(full.snapshot(), before);
    assert_eq!(rows_of(&full, 0x07), 0);
}

// ---- S2.7 task 3 lend: `change_tenant_installation` (the tenant root's enable and disable)

use crate::tenant_installation::{
    InstallationChange, InstallationChangeAudit, InstallationChanged, InstallationVerb,
    change_tenant_installation,
};
use std::sync::{Arc, Mutex};

/// What the change's audit closure was given: the desired state before and after, and the generation after.
type Seen = Arc<Mutex<Option<(u32, u32, u64)>>>;

fn change_idem(who: u8, fp: u64, d: u8, verb: InstallationVerb) -> InstallationIdempotency {
    InstallationIdempotency {
        operation: match verb {
            InstallationVerb::Enable => "tenants.plugin_installations.enable".into(),
            InstallationVerb::Disable => "tenants.plugin_installations.disable".into(),
        },
        ..idem(who, fp, d)
    }
}

/// Runs one change of `install` by `who` in tenant `tenant`'s scope, under key `fp` with digest `d`; `staged`: the
/// installation's release is staged here. `seen` records what the audit closure was given.
#[allow(clippy::too_many_arguments)]
fn change(
    mem: &Mem,
    tenant: [u8; 16],
    who: u8,
    install: [u8; 16],
    verb: InstallationVerb,
    (fp, d): (u64, u8),
    staged: bool,
    seen: &Seen,
) -> Result<InstallationChanged, MdError> {
    let s = iscope(tenant, who);
    let req = InstallationChange {
        install: InstallationId::from_bytes(install).unwrap(),
        verb,
    };
    let i = change_idem(who, fp, d, verb);
    let seen = Arc::clone(seen);
    let audit = move |a: &InstallationChangeAudit<'_>| {
        *seen.lock().unwrap() = Some((
            a.old_desired as u32,
            a.installation.desired_state,
            a.installation.generation,
        ));
        let mut e = b"change:".to_vec();
        e.extend_from_slice(&a.installation.install_id);
        Ok((e, [0xAF; 16]))
    };
    if staged {
        block_on(change_tenant_installation(
            mem,
            &s,
            req,
            &i,
            &StagedRelease(RELEASE),
            audit,
        ))
    } else {
        block_on(change_tenant_installation(
            mem,
            &s,
            req,
            &i,
            &NothingStaged,
            audit,
        ))
    }
}

/// The stored `0x80` rows, byte for byte.
fn binding_rows(mem: &Mem) -> Vec<(Vec<u8>, Vec<u8>)> {
    mem.snapshot()
        .into_iter()
        .filter(|(k, _)| {
            nv_stx_metadata::key::read_header(k)
                .is_ok_and(|(h, _)| h.family == nv_stx_metadata::authority::FAMILY_PLUGIN_BINDING)
        })
        .collect()
}

/// Tenant `[1; 16]` (the bucket helpers' tenant) whose root is [`OWNER`], its bucket `0x30` in namespace [`A`], its
/// installation [`INSTALL`] created by the root (Enabled, Pending), and one Active binding of that bucket pinning it.
fn bound_store() -> Mem {
    use crate::plugin_binding::{BindingCreate, CreateEvents, CreateIdempotency, create_binding};
    use nv_stx_metadata::authority::OutboxEventDraft;
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_metadata::records::plugin_binding::{HookMode, Subscription};
    let t1 = [1; 16];
    let mem = Mem::default();
    tenant(&mem, t1, OWNER, TENANT_ACTIVE, OWNER);
    let bs = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&bs, 0x30, b"photos", 0x50))).unwrap();
    run(
        &mem,
        &iscope(t1, OWNER),
        &req(INSTALL),
        &idem(OWNER, 1, 0xC1),
        true,
    )
    .unwrap();
    let bscope = MetadataScope::for_test_binding_admin(
        tid(t1),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        bucket(0x30),
        commit(0x78),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(OWNER),
    );
    let create_req = BindingCreate {
        binding: nv_stx_types::id::BindingId::from_bytes([0xB1; 16]).unwrap(),
        installation: InstallationId::from_bytes(INSTALL).unwrap(),
        release_digest: RELEASE,
        subscriptions: vec![Subscription {
            hook: 1,
            mode: HookMode::Sync as i32,
            required: true,
            deadline_ms: 50,
        }],
        settings: None,
        schema_digest: [0; 32],
        output: None,
    };
    let events = CreateEvents {
        changed_id: nv_stx_types::id::OutboxEventId::from_bytes([0xC1; 16]).unwrap(),
        time_ns: 1,
        policy_generation: 4,
        audit: |_: &nv_stx_metadata::records::plugin_binding::PluginBinding| {
            Ok((
                OutboxEventDraft {
                    event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
                    class: EventClass::AuditRequired,
                    partition: 0,
                    time_ns: 1,
                    commit_id: Some(commit(0x78)),
                    policy_generation: 4,
                    trace_id: None,
                    data: b"binding created".to_vec(),
                },
                [0xAE; 16],
            ))
        },
        claim_audit: None,
    };
    let bidem = CreateIdempotency {
        actor: actor(OWNER),
        key_fingerprint: 2u64.to_be_bytes(),
        binding_digest: [0xC2; 32],
        operation: "namespaces.buckets.plugin_bindings.create".into(),
        committed_unix_ms: 1_800_000_000_000,
    };
    block_on(create_binding(
        &mem,
        &bscope,
        &create_req,
        &bidem,
        &StagedRelease(RELEASE),
        events,
    ))
    .unwrap();
    // the binding's row and the bucket's binding set head row (both family 0x80)
    assert_eq!(
        binding_rows(&mem).len(),
        2,
        "the fixture's one binding and its head"
    );
    mem
}

/// S2.7 task 3 lend, ALLOW (tenancy; SEAM-17 INV-MGT-18): the tenant root disables its installation, then enables it.
/// The disable writes generation 2, desired Disabled, effective Disabled, with one T2 event (desired 1 -> 2) and one
/// AdminIdempotency record (200, ETag 2); the installation's binding is not written (its `0x80` rows are byte-identical).
/// The enable, with the release staged here, writes generation 3, desired Enabled, effective Active, one more T2 event
/// (2 -> 1) and its record (ETag 3).
#[test]
fn s27ti_the_root_disables_then_enables_its_installation() {
    let mem = bound_store();
    let t1 = [1; 16];
    let bindings = binding_rows(&mem);
    let events = rows_of(&mem, 0x20);
    let seen = Seen::default();
    let off = change(
        &mem,
        t1,
        OWNER,
        INSTALL,
        InstallationVerb::Disable,
        (11, 0xE1),
        true,
        &seen,
    )
    .unwrap();
    assert_eq!(
        (
            off.generation,
            off.changed,
            off.replayed,
            off.audit_event_id
        ),
        (2, true, false, [0xAF; 16])
    );
    assert_eq!(*seen.lock().unwrap(), Some((1, 2, 2)));
    let i = installation(&mem, t1, OWNER, INSTALL).unwrap();
    assert_eq!(
        (i.generation, i.desired_state, i.effective_state),
        (2, 2, 6)
    );
    assert_eq!(rows_of(&mem, 0x20), events + 1, "one T2 event");
    assert_eq!(binding_rows(&mem), bindings, "the binding is never written");
    let rec = mem
        .get::<AdminIdempotencyRecord>(
            &iscope(t1, OWNER),
            &AdminIdempotencyKey {
                actor_id: [OWNER; 16],
                idem_key: idem_key_of(&11u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record
        .0;
    assert_eq!(
        (rec.status, rec.etag_revision, rec.resource_id.as_slice()),
        (200, Some(2), &INSTALL[..])
    );
    assert_eq!(rec.audit_commit_order, off.audit_seq);
    let on = change(
        &mem,
        t1,
        OWNER,
        INSTALL,
        InstallationVerb::Enable,
        (12, 0xE2),
        true,
        &seen,
    )
    .unwrap();
    assert_eq!((on.generation, on.changed), (3, true));
    assert_eq!(*seen.lock().unwrap(), Some((2, 1, 3)));
    let i = installation(&mem, t1, OWNER, INSTALL).unwrap();
    assert_eq!(
        (i.generation, i.desired_state, i.effective_state),
        (3, 1, 2)
    );
    assert_eq!(rows_of(&mem, 0x20), events + 2);
    assert_eq!(binding_rows(&mem), bindings);
}

/// S2.7 task 3 lend, ALLOW (SEAM-20 INV-ERR-24): a replay of a committed change under the same key and digest answers
/// the first outcome (generation, T2 position and event) and writes nothing, so there is still one T2 event; the same
/// key with another digest is `ERR_IDEMPOTENCY_KEY_REUSED`, nothing written.
#[test]
fn s27ti_a_replay_answers_the_first_change_with_one_audit_event() {
    let mem = store();
    let seen = Seen::default();
    run(
        &mem,
        &iscope(TA, ROOT_A),
        &req(INSTALL),
        &idem(ROOT_A, 7, 0xD7),
        true,
    )
    .unwrap();
    let first = change(
        &mem,
        TA,
        ROOT_A,
        INSTALL,
        InstallationVerb::Disable,
        (8, 0xD8),
        false,
        &seen,
    )
    .unwrap();
    let events = rows_of(&mem, 0x20);
    let before = mem.snapshot();
    let again = change(
        &mem,
        TA,
        ROOT_A,
        INSTALL,
        InstallationVerb::Disable,
        (8, 0xD8),
        false,
        &seen,
    )
    .unwrap();
    assert!(again.replayed && !first.replayed);
    assert_eq!(
        (
            again.install,
            again.generation,
            again.audit_seq,
            again.audit_event_id
        ),
        (first.install, 2, first.audit_seq, first.audit_event_id)
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(rows_of(&mem, 0x20), events);
    let e = change(
        &mem,
        TA,
        ROOT_A,
        INSTALL,
        InstallationVerb::Disable,
        (8, 0xEE),
        false,
        &seen,
    )
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::err::ERR_IDEMPOTENCY_KEY_REUSED);
    assert_eq!(mem.snapshot(), before);
}

/// S2.7 task 3 lend, DENY (tenancy; SEAM-14 INV-AUZ-62): tenant B's root acting in A's scope, A's principal who is not
/// the root, and A's root naming an installation A does not have (B's, or none at all) are each the concealed
/// not-found, for an enable and a disable alike, with nothing written: the record, its generation and the T2 stream are
/// unchanged. ALLOW, the other half: A's root disables A's own.
#[test]
fn s27ti_another_tenant_or_a_non_root_is_concealed_and_writes_nothing() {
    let mem = store();
    run(
        &mem,
        &iscope(TA, ROOT_A),
        &req(INSTALL),
        &idem(ROOT_A, 7, 0xD7),
        true,
    )
    .unwrap();
    run(
        &mem,
        &iscope(TB, ROOT_B),
        &req([0x4B; 16]),
        &idem(ROOT_B, 7, 0xD7),
        true,
    )
    .unwrap();
    tenant(&mem, TA, ROOT_A, TENANT_ACTIVE, USER_A);
    let concealed = nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND;
    let before = mem.snapshot();
    let seen = Seen::default();
    for verb in [InstallationVerb::Enable, InstallationVerb::Disable] {
        for (t, who, install) in [
            (TA, ROOT_B, INSTALL),
            (TA, USER_A, INSTALL),
            (TA, ROOT_A, [0x4B; 16]),
            (TA, ROOT_A, [0x4F; 16]),
        ] {
            let e = change(&mem, t, who, install, verb, (9, 0xD9), true, &seen).unwrap_err();
            assert_eq!(e.code(), concealed, "{verb:?} {who:#x}");
            assert_eq!(mem.snapshot(), before, "{verb:?} {who:#x}");
        }
    }
    assert!(seen.lock().unwrap().is_none(), "no event was built");
    let i = installation(&mem, TA, ROOT_A, INSTALL).unwrap();
    assert_eq!((i.generation, i.desired_state), (1, 1));
    let ok = change(
        &mem,
        TA,
        ROOT_A,
        INSTALL,
        InstallationVerb::Disable,
        (9, 0xD9),
        true,
        &seen,
    )
    .unwrap();
    assert_eq!(ok.generation, 2);
    // B's installation is untouched by A's change
    let b = installation(&mem, TB, ROOT_B, [0x4B; 16]).unwrap();
    assert_eq!((b.generation, b.desired_state), (1, 1));
}

// ---- S3.6 task 1: the reads (get and list), for the tenant's Active root only

use crate::tenant_installation::{
    InstallationReader, MAX_LISTED_INSTALLATIONS, list_tenant_installations,
    read_tenant_installation,
};

const GET: &str = "mgmt:tenants.plugin_installations.get";
const LIST: &str = "mgmt:tenants.plugin_installations.list";

fn reader(who: u8, generation: u64, action: &str) -> InstallationReader<'_> {
    InstallationReader {
        actor: actor(who),
        principal_state_generation: generation,
        action,
    }
}

fn get_as(
    mem: &Mem,
    tenant: [u8; 16],
    who: u8,
    generation: u64,
    install: [u8; 16],
) -> Result<TenantInstallation, MdError> {
    block_on(read_tenant_installation(
        mem,
        &iscope(tenant, who),
        &reader(who, generation, GET),
        InstallationId::from_bytes(install).unwrap(),
    ))
}

fn list_as(
    mem: &Mem,
    tenant: [u8; 16],
    who: u8,
    generation: u64,
) -> Result<Vec<TenantInstallation>, MdError> {
    block_on(list_tenant_installations(
        mem,
        &iscope(tenant, who),
        &reader(who, generation, LIST),
    ))
}

/// Tenants A and B, with installations `0x41`, `0x42` under A and `0x51` under B, each created by its own root.
fn installed() -> Mem {
    let mem = store();
    for (t, root, fp, id) in [
        (TA, ROOT_A, 7, 0x42),
        (TA, ROOT_A, 8, 0x41),
        (TB, ROOT_B, 7, 0x51),
    ] {
        run(
            &mem,
            &iscope(t, root),
            &req([id; 16]),
            &idem(root, fp, 0xD7),
            true,
        )
        .unwrap();
    }
    mem
}

fn ids(list: &[TenantInstallation]) -> Vec<Vec<u8>> {
    list.iter().map(|i| i.install_id.clone()).collect()
}

/// ALLOW (tenancy, S3.6 task 1): tenant A's root gets its installation as stored (generation 1, its release and hooks)
/// and lists exactly its own two, in installation ID order; B's root lists exactly B's one. A read writes nothing.
#[test]
fn s36_a_tenant_root_gets_and_lists_exactly_its_own_installations() {
    let mem = installed();
    let before = mem.snapshot();
    let i = get_as(&mem, TA, ROOT_A, GEN, [0x42; 16]).unwrap();
    assert_eq!(i, installation(&mem, TA, ROOT_A, [0x42; 16]).unwrap());
    assert_eq!(
        (
            i.generation,
            i.release_digest.as_slice(),
            i.allowed_hooks.as_slice()
        ),
        (1, &RELEASE[..], &[1u32, 8][..])
    );
    let a = list_as(&mem, TA, ROOT_A, GEN).unwrap();
    assert_eq!(ids(&a), [vec![0x41; 16], vec![0x42; 16]]);
    let b = list_as(&mem, TB, ROOT_B, GEN).unwrap();
    assert_eq!(ids(&b), [vec![0x51; 16]]);
    assert_eq!(mem.snapshot(), before, "a read writes nothing");
}

/// DENY (tenancy, S3.6 task 1; nv-stx7's conditions 1 and 4). Each refusal is byte for byte the answer for an ID that
/// does not exist (code and the whole error): B's root under B's scope asking for A's installation by ID; B's root
/// naming tenant A (A's scope) for the get and for the list (the concealed not-found, never an empty 200 list); A's
/// non-root user; A's root at a session generation the store no longer holds (stale); and A's root asking with an action
/// outside the root's implicit set. B's own list never carries an ID of A's. Nothing is written.
#[test]
fn s36_another_tenant_a_non_root_or_a_stale_session_is_concealed_like_a_missing_id() {
    let mem = installed();
    tenant(&mem, TA, ROOT_A, TENANT_ACTIVE, USER_A);
    let before = mem.snapshot();
    let missing = get_as(&mem, TA, ROOT_A, GEN, [0x4F; 16]).unwrap_err();
    assert_eq!(missing.code(), nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND);
    let same = |e: MdError, what: &str| {
        assert_eq!(e.code(), missing.code(), "{what}");
        assert_eq!(format!("{e:?}"), format!("{missing:?}"), "{what}");
    };
    // B's root, B's own scope, A's installation ID: absent under B's tenant
    same(
        get_as(&mem, TB, ROOT_B, GEN, [0x42; 16]).unwrap_err(),
        "A's ID under B",
    );
    // B's root naming tenant A
    same(
        get_as(&mem, TA, ROOT_B, GEN, [0x42; 16]).unwrap_err(),
        "B's root on A's get",
    );
    same(
        list_as(&mem, TA, ROOT_B, GEN).unwrap_err(),
        "B's root on A's list",
    );
    // A's user who is not the root
    same(
        get_as(&mem, TA, USER_A, GEN, [0x42; 16]).unwrap_err(),
        "A's non-root get",
    );
    same(
        list_as(&mem, TA, USER_A, GEN).unwrap_err(),
        "A's non-root list",
    );
    // A's root at a stale session generation
    same(
        get_as(&mem, TA, ROOT_A, GEN + 1, [0x42; 16]).unwrap_err(),
        "a stale get",
    );
    same(
        list_as(&mem, TA, ROOT_A, GEN - 1).unwrap_err(),
        "a stale list",
    );
    // an action outside the tenant root's implicit set (the create's), for the root itself
    let create = "mgmt:tenants.plugin_installations.create";
    same(
        block_on(list_tenant_installations(
            &mem,
            &iscope(TA, ROOT_A),
            &reader(ROOT_A, GEN, create),
        ))
        .unwrap_err(),
        "the create's action",
    );
    // B's list carries nothing of A's
    let b = list_as(&mem, TB, ROOT_B, GEN).unwrap();
    assert!(
        ids(&b)
            .iter()
            .all(|i| i.as_slice() != [0x41; 16] && i.as_slice() != [0x42; 16])
    );
    // a scope whose actor is not the reader, and generation 0, are refused before anything is read
    let e = block_on(list_tenant_installations(
        &mem,
        &iscope(TA, ROOT_A),
        &reader(USER_A, GEN, LIST),
    ))
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_SCOPE_VIOLATION);
    let e = list_as(&mem, TA, ROOT_A, 0).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::err::ERR_MALFORMED_MESSAGE);
    assert_eq!(mem.snapshot(), before, "a read writes nothing");
}

/// S3.6 task 1, the list's bound: ALLOW exactly [`MAX_LISTED_INSTALLATIONS`] installations are listed in full; DENY one
/// more is `MD_BOUND_EXCEEDED`, never a truncated list.
#[test]
fn s36_the_list_is_whole_up_to_its_cap_and_refused_past_it() {
    let mem = store();
    let s = iscope(TA, ROOT_A);
    let cap = usize::try_from(MAX_LISTED_INSTALLATIONS).unwrap();
    let plant_one = |n: usize| {
        let mut id = [0x60; 16];
        id[14..].copy_from_slice(&u16::try_from(n + 1).unwrap().to_be_bytes());
        let i = TenantInstallation {
            install_id: id.to_vec(),
            generation: 1,
            release_digest: RELEASE.to_vec(),
            schema_digest: vec![0; 32],
            allowed_hooks: vec![1],
            desired_state: 1,
            effective_state: 1,
            revocation_floor: 0,
        };
        let k = TenantInstallationKey {
            install: InstallationId::from_bytes(id).unwrap(),
        };
        plant(&mem, k.encode(&s).unwrap(), &i, TA);
    };
    for n in 0..cap {
        plant_one(n);
    }
    assert_eq!(list_as(&mem, TA, ROOT_A, GEN).unwrap().len(), cap);
    plant_one(cap);
    let e = list_as(&mem, TA, ROOT_A, GEN).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_BOUND_EXCEEDED);
}

/// S2.7 task 3 lend, DENY (SEAM-17 INV-MGT-51; SEAM-16 INV-EXT-13): an enable of an installation with a revocation
/// floor is `MGT_FIELD_INVALID` with nothing written, whether it reads Disabled or still Enabled. ALLOW (INV-MGT-18): the
/// disable of the floored installation is served (generation 2, Disabled, floor kept), with nothing staged here.
#[test]
fn s27ti_an_enable_of_a_revoked_installation_is_refused_and_writes_nothing() {
    let seen = Seen::default();
    for desired in [1u32, 2] {
        let mem = store();
        let revoked = TenantInstallation {
            install_id: INSTALL.to_vec(),
            generation: 1,
            release_digest: RELEASE.to_vec(),
            schema_digest: vec![0; 32],
            allowed_hooks: vec![1],
            desired_state: desired,
            effective_state: if desired == 1 { 1 } else { 6 },
            revocation_floor: 3,
        };
        plant(
            &mem,
            TenantInstallationKey {
                install: InstallationId::from_bytes(INSTALL).unwrap(),
            }
            .encode(&iscope(TA, ROOT_A))
            .unwrap(),
            &revoked,
            TA,
        );
        let before = mem.snapshot();
        let e = change(
            &mem,
            TA,
            ROOT_A,
            INSTALL,
            InstallationVerb::Enable,
            (5, 0xD5),
            true,
            &seen,
        )
        .unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::mgt::MGT_FIELD_INVALID, "{desired}");
        assert_eq!(mem.snapshot(), before, "{desired}");
        let off = change(
            &mem,
            TA,
            ROOT_A,
            INSTALL,
            InstallationVerb::Disable,
            (6, 0xD6),
            false,
            &seen,
        )
        .unwrap();
        let i = installation(&mem, TA, ROOT_A, INSTALL).unwrap();
        assert_eq!(
            (i.desired_state, i.effective_state, i.revocation_floor),
            (2, 6, 3)
        );
        assert_eq!(off.changed, desired == 1);
    }
}

/// S2.7 task 3 lend (SEAM-17 INV-MGT-18; SEAM-16 INV-EXT-12): a disable with nothing staged on this node is served
/// (never `EXT_PROVIDER_MISSING`); a second disable is a no-op: no row write (the stored row is byte-identical, the
/// generation stays 2), only its own T2 event (2 -> 2) and record, its 200 at generation 2. An enable with nothing staged
/// is Pending at generation 3; a second one is again a no-op at 3.
#[test]
fn s27ti_a_disable_needs_no_staged_release_and_a_no_op_writes_no_row() {
    let mem = store();
    let seen = Seen::default();
    run(
        &mem,
        &iscope(TA, ROOT_A),
        &req(INSTALL),
        &idem(ROOT_A, 7, 0xD7),
        true,
    )
    .unwrap();
    let key = TenantInstallationKey {
        install: InstallationId::from_bytes(INSTALL).unwrap(),
    }
    .encode(&iscope(TA, ROOT_A))
    .unwrap();
    let off = change(
        &mem,
        TA,
        ROOT_A,
        INSTALL,
        InstallationVerb::Disable,
        (20, 0xF0),
        false,
        &seen,
    )
    .unwrap();
    assert_eq!((off.generation, off.changed), (2, true));
    let row = mem.snapshot().get(&key).cloned();
    let events = rows_of(&mem, 0x20);
    let noop = change(
        &mem,
        TA,
        ROOT_A,
        INSTALL,
        InstallationVerb::Disable,
        (21, 0xF1),
        false,
        &seen,
    )
    .unwrap();
    assert_eq!(
        (noop.generation, noop.changed, noop.replayed),
        (2, false, false)
    );
    assert_eq!(*seen.lock().unwrap(), Some((2, 2, 2)));
    assert_eq!(mem.snapshot().get(&key).cloned(), row, "no row write");
    assert_eq!(rows_of(&mem, 0x20), events + 1);
    let on = change(
        &mem,
        TA,
        ROOT_A,
        INSTALL,
        InstallationVerb::Enable,
        (22, 0xF2),
        false,
        &seen,
    )
    .unwrap();
    assert_eq!((on.generation, on.changed), (3, true));
    let i = installation(&mem, TA, ROOT_A, INSTALL).unwrap();
    assert_eq!((i.desired_state, i.effective_state), (1, 1));
    let row = mem.snapshot().get(&key).cloned();
    let again = change(
        &mem,
        TA,
        ROOT_A,
        INSTALL,
        InstallationVerb::Enable,
        (23, 0xF3),
        false,
        &seen,
    )
    .unwrap();
    assert_eq!((again.generation, again.changed), (3, false));
    assert_eq!(mem.snapshot().get(&key).cloned(), row);
}

/// nv-stx5's SEAM-03 condition on the 0x07 compare-and-set replace (19 Nov 2026): the replacing row is the row read in
/// the same transaction with only its generation, desired and effective state changed, so a replace can never re-home
/// or re-pin an installation. Every identity field (installation ID, release and schema pins, hooks, revocation floor)
/// stays byte-equal for every verb and staging outcome; a revoked installation keeps its floor through a disable.
#[test]
fn s27ti_a_replace_keeps_the_installations_identity_byte_equal() {
    use crate::tenant_installation::next_installation;
    for (floor, verbs) in [
        (
            0,
            &[InstallationVerb::Enable, InstallationVerb::Disable][..],
        ),
        (5, &[InstallationVerb::Disable][..]),
    ] {
        // a Disabled row, so every verb on it changes something
        let current = TenantInstallation {
            install_id: vec![0x11; 16],
            generation: 7,
            release_digest: vec![0x22; 32],
            schema_digest: vec![0x33; 32],
            allowed_hooks: vec![1, 8],
            desired_state: 2,
            effective_state: 6,
            revocation_floor: floor,
        };
        for &verb in verbs {
            for staged in [true, false] {
                let Some(next) = next_installation(&current, verb, staged).unwrap() else {
                    // a no-op writes no row: nothing to replace
                    continue;
                };
                assert_eq!(next.generation, 8, "{verb:?} staged {staged}");
                let identity = |r: &TenantInstallation| TenantInstallation {
                    generation: 0,
                    desired_state: 0,
                    effective_state: 0,
                    ..r.clone()
                };
                assert_eq!(
                    identity(&next),
                    identity(&current),
                    "{verb:?} staged {staged}: only generation, desired and effective state may change"
                );
            }
        }
    }
}
