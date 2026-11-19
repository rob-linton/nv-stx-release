//! S2.7 task 3 slice 1: `create_binding` over the in-memory double (nv-stx5's SEAM-03 ruling, nv-stx7's owner-only
//! SEAM-14 ruling, nv-stx3's S3.6 conditions; XO slice-1 conditions 2 and 3). ALLOW: the owner's create commits one
//! binding at generation 1, the head row, two partition-0 events and one `0x0B` record naming the binding; Active when
//! the release is staged here, Pending when not (DEV-1 reconciler); a replay answers the first binding and writes
//! nothing; a second key creates a second binding. DENY, each with nothing written: a non-owner and an absent bucket
//! (concealed), the same key with another digest, an absent or other-tenant installation (concealed), a Disabled or
//! floored installation, a digest mismatch, a hook the installation does not allow, and a scope whose actor is not the
//! request's.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::plugin_binding::{
    BindingCreate, CreateEvents, CreateIdempotency, NothingStaged, StagedRelease, create_binding,
};
use nv_stx_metadata::authority::{
    IdempotencyRecordKey, OutboxEventDraft, PluginBindingKey, TenantInstallationKey,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::plugin_binding::{
    BindingSetHead, EffectiveState, HookMode, PluginBinding, Subscription,
};
use nv_stx_metadata::records::tenant_installation::TenantInstallation;
use nv_stx_types::id::{BindingId, InstallationId, OutboxEventId, PrincipalId};

const BK: u8 = 0x30;
const RELEASE: [u8; 32] = [0xD1; 32];
const SCHEMA: [u8; 32] = [0x5C; 32];
const INSTALL: [u8; 16] = [0x42; 16];

fn actor(who: u8) -> PrincipalId {
    PrincipalId::from_bytes([who; 16]).unwrap()
}

/// The BindingAdmin grant scope of bucket [`BK`] in namespace [`A`], tenant `tenant`, acting as `who`.
fn bscope(tenant: [u8; 16], who: u8) -> MetadataScope {
    MetadataScope::for_test_binding_admin(
        TenantId::from_bytes(tenant).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        bucket(BK),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(who),
    )
}

/// A store with bucket [`BK`] owned by [`OWNER`] and an Enabled installation of [`RELEASE`] allowing put.admit and
/// object.committed.
fn store() -> Mem {
    let mem = Mem::default();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s, BK, b"photos", 0x50))).unwrap();
    install(&mem, [1; 16], &installation());
    mem
}

fn installation() -> TenantInstallation {
    TenantInstallation {
        install_id: INSTALL.to_vec(),
        generation: 1,
        release_digest: RELEASE.to_vec(),
        schema_digest: SCHEMA.to_vec(),
        allowed_hooks: vec![1, 8],
        desired_state: 1,
        effective_state: 2,
        revocation_floor: 0,
    }
}

/// Plants `t` as CP-019 stores an administrative row of `tenant` (value header owned by the tenant, no namespace).
fn install(mem: &Mem, tenant: [u8; 16], t: &TenantInstallation) {
    let key = TenantInstallationKey {
        install: InstallationId::from_bytes(INSTALL).unwrap(),
    }
    .encode(&bscope(tenant, OWNER))
    .unwrap();
    let mut body = Vec::new();
    <TenantInstallation as Record>::encode_body(t, &mut body).unwrap();
    let header = ValueHeader {
        domain: TenantInstallation::DOMAIN,
        family: TenantInstallation::FAMILY,
        protection: ValueProtection::None,
        schema_id: <TenantInstallation as Record>::SCHEMA_ID,
        schema_version: TenantInstallation::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: tenant,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    mem.insert_value(key, bytes);
}

fn req(binding: u8, hooks: &[u32]) -> BindingCreate {
    BindingCreate {
        binding: BindingId::from_bytes([binding; 16]).unwrap(),
        installation: InstallationId::from_bytes(INSTALL).unwrap(),
        release_digest: RELEASE,
        subscriptions: hooks
            .iter()
            .map(|&hook| Subscription {
                hook,
                mode: if hook == 1 {
                    HookMode::Sync as i32
                } else {
                    HookMode::Async as i32
                },
                required: hook == 1,
                deadline_ms: if hook == 1 { 50 } else { 0 },
            })
            .collect(),
        settings: None,
        schema_digest: SCHEMA,
        output: None,
    }
}

fn idem(who: u8, fp: u64, d: u8) -> CreateIdempotency {
    CreateIdempotency {
        actor: actor(who),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "namespaces.buckets.plugin_bindings.create".into(),
        committed_unix_ms: 1_800_000_000_000,
    }
}

/// The audit closure's answer: the T1 draft and its 16-byte SEAM-18 event ID.
type Draft = Result<(OutboxEventDraft, [u8; 16]), MdError>;

fn events() -> CreateEvents<impl FnOnce(&PluginBinding) -> Draft + Send> {
    CreateEvents {
        changed_id: OutboxEventId::from_bytes([0xC1; 16]).unwrap(),
        time_ns: 1,
        policy_generation: 4,
        audit: |_: &PluginBinding| {
            Ok((
                OutboxEventDraft {
                    event_id: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
                    class: EventClass::AuditRequired,
                    partition: 0,
                    time_ns: 1,
                    commit_id: Some(commit(0x77)),
                    policy_generation: 4,
                    trace_id: None,
                    data: b"binding created".to_vec(),
                },
                [0xAE; 16],
            ))
        },
    }
}

fn run(
    mem: &Mem,
    s: &MetadataScope,
    r: &BindingCreate,
    i: &CreateIdempotency,
    staged: bool,
) -> Result<crate::plugin_binding::BindingCreated, MdError> {
    // The DEV-1 staging answer: RELEASE staged here, or nothing staged (a build with no dev_gate).
    if staged {
        block_on(create_binding(
            mem,
            s,
            r,
            i,
            &StagedRelease(RELEASE),
            events(),
        ))
    } else {
        block_on(create_binding(mem, s, r, i, &NothingStaged, events()))
    }
}

/// The stored rows of `family` (by the key's own family byte).
fn rows_of(mem: &Mem, family: u8) -> usize {
    mem.snapshot()
        .keys()
        .filter(|k| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == family))
        .count()
}

/// ALLOW (XO condition 3, the owner's 201): one binding at generation 1, Active (its release staged here), the head
/// row at 1, two partition-0 events and one `0x0B` record naming the binding, read back; a second key creates a second
/// binding and advances the head to 2; a binding of an unstaged release is Pending.
#[test]
fn s27_the_owners_create_commits_the_binding_head_events_and_record() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let events_before = rows_of(&mem, 0x70);
    let c = run(&mem, &s, &req(0xB1, &[1, 8]), &idem(OWNER, 1, 0xD1), true).unwrap();
    assert!(!c.replayed);
    assert_eq!((c.generation, c.binding_set_generation), (1, 1));
    assert_eq!(c.effective, EffectiveState::Active);
    let b = mem
        .get::<PluginBinding>(
            &s,
            &PluginBindingKey::binding(bucket(BK), c.binding, 1).unwrap(),
        )
        .unwrap()
        .record;
    assert_eq!(b.effective_state, EffectiveState::Active as i32);
    assert_eq!(b.installation_id, INSTALL.to_vec());
    // the binding pins the installation's schema digest (the route body carries none)
    assert_eq!(b.schema_digest, SCHEMA.to_vec());
    // field 30: the creator is the verified dispatch's principal, the scope's own actor
    assert_eq!(b.created_by().unwrap(), Some(actor(OWNER)));
    let head = mem
        .get::<BindingSetHead>(&s, &PluginBindingKey::head(bucket(BK)))
        .unwrap();
    assert_eq!(head.record.binding_set_generation, 1);
    assert_eq!(rows_of(&mem, 0x70), events_before + 2);
    let rec = mem
        .get::<IdempotencyRecord>(
            &s,
            &IdempotencyRecordKey {
                actor_id: [OWNER; 16],
                idem_key: idem_key_of(&1u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record;
    assert_eq!(rec.resource_id, vec![0xB1; 16]);
    assert_eq!(rec.status, 201);
    // a second key: a second binding, the head at 2; unstaged: Pending
    // (slice 2) it carries settings validated against the installation's schema: stored as sent
    let settings = br#"{"mode":"observe"}"#.to_vec();
    let r2 = BindingCreate {
        settings: Some(settings.clone()),
        ..req(0xB2, &[8])
    };
    let c2 = run(&mem, &s, &r2, &idem(OWNER, 2, 0xD2), false).unwrap();
    assert_eq!(c2.binding_set_generation, 2);
    assert_eq!(c2.effective, EffectiveState::Pending);
    let b2 = mem
        .get::<PluginBinding>(
            &s,
            &PluginBindingKey::binding(bucket(BK), c2.binding, 1).unwrap(),
        )
        .unwrap()
        .record;
    assert_eq!(b2.settings, Some(settings));
    // the installation was read with a lock (nv-stx5's item 3: a concurrent delete conflicts with this commit)
    let ik = TenantInstallationKey {
        install: InstallationId::from_bytes(INSTALL).unwrap(),
    }
    .encode(&s)
    .unwrap();
    assert!(mem.read_log().contains(&(ik, true)));
}

/// XO condition 2: a retry with the same key and body answers the first binding and never makes a second; the same
/// key with another body is `ERR_IDEMPOTENCY_KEY_REUSED`; neither writes anything.
#[test]
fn s27_a_replay_answers_the_first_binding_and_writes_nothing() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let first = run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 7, 0xD1), true).unwrap();
    let after = mem.snapshot();
    // the retry draws a new binding ID, as a fresh dispatch would: the answer is still the first one
    let again = run(&mem, &s, &req(0xB9, &[1]), &idem(OWNER, 7, 0xD1), true).unwrap();
    assert!(again.replayed);
    assert_eq!(again.binding, first.binding);
    assert_eq!(mem.snapshot(), after);
    assert_eq!(
        code(run(&mem, &s, &req(0xB9, &[1]), &idem(OWNER, 7, 0xEE), true)),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), after);
}

/// XO condition 3 / SEAM-14 owner-only: a non-owner of the bucket and a bucket that does not exist are both the
/// concealed 404 with nothing written; a scope whose actor is not the request's is refused before any read.
#[test]
fn s27_a_non_owner_and_an_absent_bucket_are_concealed() {
    let mem = store();
    let before = mem.snapshot();
    let other = bscope([1; 16], 9);
    assert_eq!(
        code(run(&mem, &other, &req(0xB1, &[1]), &idem(9, 1, 0xD1), true)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    let empty = Mem::default();
    assert_eq!(
        code(run(
            &empty,
            &bscope([1; 16], OWNER),
            &req(0xB1, &[1]),
            &idem(OWNER, 1, 0xD1),
            true
        )),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(
        code(run(
            &mem,
            &bscope([1; 16], OWNER),
            &req(0xB1, &[1]),
            &idem(9, 1, 0xD1),
            true
        )),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.snapshot(), before);
}

/// nv-stx5's item 3 and nv-stx3's conditions b and h: an absent installation and one of another tenant are concealed;
/// a Disabled or floored installation, another release or schema digest, and a hook outside the allowed set are each
/// refused; nothing is written in any case.
#[test]
fn s27_the_installation_pin_refuses_every_mismatch() {
    let cases: Vec<(TenantInstallation, BindingCreate, nv_stx_errors::ErrorCode)> = vec![
        (
            TenantInstallation {
                desired_state: 2,
                effective_state: 6,
                ..installation()
            },
            req(0xB1, &[1]),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
        (
            TenantInstallation {
                revocation_floor: 3,
                ..installation()
            },
            req(0xB1, &[1]),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
        (
            installation(),
            BindingCreate {
                release_digest: [0xEE; 32],
                ..req(0xB1, &[1])
            },
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
        (
            TenantInstallation {
                allowed_hooks: vec![8],
                ..installation()
            },
            req(0xB1, &[1]),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
        // (slice 2) settings validated against another schema than the installation pins
        (
            installation(),
            BindingCreate {
                schema_digest: [0; 32],
                ..req(0xB1, &[1])
            },
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
    ];
    for (i, (inst, r, want)) in cases.into_iter().enumerate() {
        let mem = store();
        install(&mem, [1; 16], &inst);
        let before = mem.snapshot();
        let s = bscope([1; 16], OWNER);
        assert_eq!(
            code(run(&mem, &s, &r, &idem(OWNER, 1, 0xD1), true)),
            want,
            "case {i}"
        );
        assert_eq!(mem.snapshot(), before, "case {i}");
    }
    // absent: a store with the bucket and no installation
    let mem = Mem::default();
    let s0 = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s0, BK, b"photos", 0x50))).unwrap();
    let before = mem.snapshot();
    let s = bscope([1; 16], OWNER);
    assert_eq!(
        code(run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // another tenant's installation of the same ID is not this tenant's: the scope cannot name its key
    install(&mem, [9; 16], &installation());
    let planted = mem.snapshot();
    assert_eq!(
        code(run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), planted);
    assert_ne!(planted, before);
}

/// S3.5 (b): a store whose transactions run the real `ScopeGate` (as `TikvTxn` does), with bucket [`BK`] of namespace
/// [`A`] owned by [`OWNER`], the installation, and the DestinationGrant `g` that the namespace owner created through
/// CP-019's own create for `grant_bucket` of [`A`] (a second bucket, when it is not [`BK`]).
fn gated_store(g: u8, grant_bucket: u8) -> Mem {
    let mem = Mem::gated();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s, BK, b"photos", 0x50))).unwrap();
    if grant_bucket != BK {
        block_on(create_bucket(
            &mem,
            &create(&s, grant_bucket, b"derived", 0x51),
        ))
        .unwrap();
    }
    install(&mem, [1; 16], &installation());
    let cg = scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    block_on(create_destination_grant(
        &mem,
        &new_grant(&cg, grant_bucket, g, 0x60),
    ))
    .unwrap();
    mem
}

/// S3.5 (b) ALLOW (tenancy): an output grant of the binding's own namespace covering its bucket and release is checked
/// under the BindingAdmin gate, read with a lock, and stored as field 17; the binding reads back with the grant, and its
/// value header names `md.binding-output` (0x0008).
#[test]
fn s35b_an_own_grant_covering_the_bucket_is_stored_and_read_back() {
    let mem = gated_store(0xD8, BK);
    let s = bscope([1; 16], OWNER);
    let r = BindingCreate {
        output: Some(grant_id(0xD8)),
        ..req(0xB1, &[1, 8])
    };
    let c = run(&mem, &s, &r, &idem(OWNER, 1, 0xD1), true).unwrap();
    assert!(!c.replayed);
    let key = PluginBindingKey::binding(bucket(BK), c.binding, 1).unwrap();
    let b = mem.get::<PluginBinding>(&s, &key).unwrap().record;
    assert_eq!(b.output.unwrap().grant().unwrap(), grant_id(0xD8));
    let raw = key.encode(&s).unwrap();
    let (kh, _) = validate_key(&raw).unwrap();
    let header = decode_value(&kh, &mem.snapshot()[&raw], crate::authority::KNOWN_CAPS)
        .unwrap()
        .header;
    // md.binding-output (field 17) and md.binding-created-by (field 30, every create stamps its creator)
    assert_eq!(header.required_caps, vec![0x0008, 0x0009]);
    // the grant was read with a lock (a concurrent revoke conflicts with this commit)
    let gk = DestinationGrantKey {
        grant: grant_id(0xD8),
    }
    .encode(&s)
    .unwrap();
    assert!(mem.read_log().contains(&(gk, true)));
    // a binding created without output stores none and its header names no capability
    let c2 = run(&mem, &s, &req(0xB2, &[8]), &idem(OWNER, 2, 0xD2), true).unwrap();
    let key2 = PluginBindingKey::binding(bucket(BK), c2.binding, 1).unwrap();
    assert_eq!(
        mem.get::<PluginBinding>(&s, &key2).unwrap().record.output,
        None
    );
}

/// S3.5 (b) DENY (tenancy), each with nothing written: another namespace's grant of the same ID (its owner created it
/// for its own bucket; the scope cannot name its key) and an absent grant are the concealed 404; a grant of this
/// namespace for another bucket, and a revoked grant of this bucket, are `MGT_FIELD_INVALID`.
#[test]
fn s35b_a_foreign_or_non_covering_grant_is_refused_and_nothing_written() {
    let s = bscope([1; 16], OWNER);
    let with = |g: u8| BindingCreate {
        output: Some(grant_id(g)),
        ..req(0xB1, &[1])
    };
    // another namespace's grant: namespace B's owner grants its own bucket under the same grant ID
    let mem = gated_store(0xD9, BK);
    let sb = scope(B, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&sb, BK, b"photos", 0x52))).unwrap();
    let cgb = scope(B, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    block_on(create_destination_grant(
        &mem,
        &new_grant(&cgb, BK, 0xE1, 0x61),
    ))
    .unwrap();
    assert!(
        grant_of(&mem, &cgb, 0xE1).is_some(),
        "harness: B's grant exists"
    );
    let before = mem.snapshot();
    for g in [0xE1, 0xE3] {
        assert_eq!(
            code(run(&mem, &s, &with(g), &idem(OWNER, 1, 0xD1), true)),
            err::ERR_CONCEALED_NOT_FOUND,
            "grant {g:#x}"
        );
        assert_eq!(mem.snapshot(), before, "grant {g:#x}");
    }
    // a grant of this namespace for another bucket
    let mem = gated_store(0xE2, 0x31);
    let before = mem.snapshot();
    assert_eq!(
        code(run(&mem, &s, &with(0xE2), &idem(OWNER, 1, 0xD1), true)),
        nv_stx_errors::mgt::MGT_FIELD_INVALID
    );
    assert_eq!(mem.snapshot(), before);
    // a revoked grant of this bucket
    let mem = gated_store(0xE4, BK);
    let rv = scope(A, OWNER, Some(OP_REVOKE_DESTINATION_GRANT));
    block_on(revoke_destination_grant(&mem, &revoke(&rv, BK, 0xE4, 0x62)))
        .unwrap()
        .unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(run(&mem, &s, &with(0xE4), &idem(OWNER, 1, 0xD1), true)),
        nv_stx_errors::mgt::MGT_FIELD_INVALID
    );
    assert_eq!(mem.snapshot(), before);
}
