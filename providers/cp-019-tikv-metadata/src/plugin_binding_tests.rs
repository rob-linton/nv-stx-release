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
        claim_audit: Some(claim_draft()),
    }
}

/// (CT-AUZ-34 1a) The caller's `auz.destination_grant.claimed` draft (its bytes are the caller's encoded event; here a
/// marker the store keeps verbatim).
fn claim_draft() -> OutboxEventDraft {
    OutboxEventDraft {
        event_id: OutboxEventId::from_bytes([0xE4; 16]).unwrap(),
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: 1,
        commit_id: Some(commit(0x77)),
        policy_generation: 4,
        trace_id: None,
        data: CLAIM_MARK.to_vec(),
    }
}

const CLAIM_MARK: &[u8] = b"auz.destination_grant.claimed draft";

/// (CT-AUZ-34 1a) The stored outbox rows that carry [`claim_draft`]'s event.
fn claim_records(mem: &Mem) -> usize {
    mem.snapshot()
        .iter()
        .filter(|(k, v)| {
            nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == 0x70)
                && v.windows(CLAIM_MARK.len()).any(|w| w == CLAIM_MARK)
        })
        .count()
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
    assert_eq!(b.creator().unwrap(), Some(actor(OWNER)));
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
    // (S3.3) its replay answers Pending from the stored record, even on a node that now stages the release
    let again2 = run(&mem, &s, &r2, &idem(OWNER, 2, 0xD2), true).unwrap();
    assert!(again2.replayed);
    assert_eq!(again2.effective, EffectiveState::Pending);
    // the installation was read with a lock (nv-stx5's item 3: a concurrent delete conflicts with this commit)
    let ik = TenantInstallationKey {
        install: InstallationId::from_bytes(INSTALL).unwrap(),
    }
    .encode(&s)
    .unwrap();
    assert!(mem.read_log().contains(&(ik, true)));
}

/// The S3.3 x S2.7 merge (#2919 on #2685): a create's replay after an enable stepped the binding to generation 2 answers
/// the binding's live row (Active), never generation 1's state (Pending, no longer stored) and never a corrupt-record
/// error, with the create's own first outcome (generation 1) and nothing written.
#[test]
fn s33_a_create_replay_after_an_enable_answers_the_live_row() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    let c = run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), false).unwrap();
    assert_eq!(c.effective, EffectiveState::Pending);
    let e = change(
        &mem,
        &s,
        0xB1,
        Change::Enable,
        &idem(OWNER, 2, 0xD2),
        true,
        &seen,
    )
    .unwrap();
    assert_eq!(e.generation, 2);
    let after = mem.snapshot();
    let again = run(&mem, &s, &req(0xB9, &[1]), &idem(OWNER, 1, 0xD1), false).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (again.binding, again.generation, again.effective),
        (c.binding, 1, EffectiveState::Active)
    );
    assert_eq!(mem.snapshot(), after);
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
    // (S3.3) the replay answers the stored binding's state, Active here, never a constant Pending
    assert_eq!(first.effective, EffectiveState::Active);
    assert_eq!(again.effective, EffectiveState::Active);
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
/// CP-019's own create for `grant_bucket` of [`A`] (a second bucket, when it is not [`BK`]). (S3.9 1b) A second bucket's
/// grant names [`BK`] as its source and [`OWNER`] (an active member of [`A`]) as its grantee: the grant a claim at bind
/// in [`BK`] by [`OWNER`] may take.
fn gated_store(g: u8, grant_bucket: u8) -> Mem {
    let cross = grant_bucket != BK;
    gated_store_with(g, grant_bucket, cross.then_some(BK), cross.then_some(OWNER))
}

/// [`gated_store`] with the grant naming source bucket `source` and grantee `grantee` (each `None` for none); every
/// grantee named is planted an active member of [`A`] first (the issue's own check).
fn gated_store_with(g: u8, grant_bucket: u8, source: Option<u8>, grantee: Option<u8>) -> Mem {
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
    if let Some(other) = source.filter(|b| *b != BK && *b != grant_bucket) {
        block_on(create_bucket(&mem, &create(&s, other, b"other", 0x52))).unwrap();
    }
    install(&mem, [1; 16], &installation());
    if let Some(p) = grantee {
        plant_mirror(&mem, A, p, true);
    }
    let cg = scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    let mut r = new_grant(&cg, grant_bucket, g, 0x60);
    r.source_bucket = source.map(bucket);
    r.grantee = grantee.map(actor);
    block_on(create_destination_grant(&mem, &r)).unwrap();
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
/// for its own bucket; the scope cannot name its key), an absent grant and (CT-AUZ-34) a revoked grant of this
/// namespace for another bucket are the concealed 404; a revoked grant of this bucket is `MGT_FIELD_INVALID`.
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
    // a grant of this namespace for another bucket, revoked (CT-AUZ-34: a live one is now claimed; every refusal of a
    // second bucket's grant is the concealed answer, `ct_auz_34_*` below)
    let mem = gated_store(0xE2, 0x31);
    let rv = scope(A, OWNER, Some(OP_REVOKE_DESTINATION_GRANT));
    block_on(revoke_destination_grant(
        &mem,
        &revoke(&rv, 0x31, 0xE2, 0x62),
    ))
    .unwrap()
    .unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(run(&mem, &s, &with(0xE2), &idem(OWNER, 1, 0xD1), true)),
        err::ERR_CONCEALED_NOT_FOUND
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

// ---- CT-AUZ-34 (operator Q11): claim at bind (SEAM-16 owner nv-stx6's ruling, with the XO's auth conditions) ------

/// The second bucket of [`A`] (owned by [`OWNER`]) whose owner issues the grants below.
const SECOND: u8 = 0x31;

/// The BindingAdmin scope of bucket `b` of [`A`], acting as [`OWNER`].
fn bscope_in(b: u8) -> MetadataScope {
    MetadataScope::for_test_binding_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        bucket(b),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(OWNER),
    )
}

/// A create of binding `binding` in [`BK`] naming grant `g` as its output.
fn claim(g: u8, binding: u8) -> BindingCreate {
    BindingCreate {
        output: Some(grant_id(g)),
        ..req(binding, &[1, 8])
    }
}

/// The grant `g` of [`A`] as stored now.
fn grant_now(mem: &Mem, g: u8) -> DestinationGrant {
    grant_of(mem, &scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT)), g).expect("the grant row")
}

/// CT-AUZ-34 ALLOW, the product path: the second bucket's owner creates an unclaimed grant (SEAM-07 56) naming (S3.9 1b)
/// source bucket [`BK`] and grantee [`OWNER`], an active member; the grantee's first binding create in [`BK`] (after
/// its owner check and its locked mirror read, in the same transaction) claims it on the row it read
/// LOCKED: the grant now names that binding at binding generation 1, generation 2, and the binding stores it as field
/// 17. The claim is that binding's for good: disabling the binding writes nothing to the grant.
#[test]
fn ct_auz_34_the_first_authorised_binding_claims_a_second_buckets_grant_for_good() {
    let mem = gated_store(0xE5, SECOND);
    let unclaimed = grant_now(&mem, 0xE5);
    assert!(unclaimed.binding_id.is_empty(), "harness: issued unclaimed");
    let s = bscope([1; 16], OWNER);
    let events_before = rows_of(&mem, 0x70);
    assert_eq!(claim_records(&mem), 0, "harness: no claim record yet");
    let c = run(&mem, &s, &claim(0xE5, 0xB1), &idem(OWNER, 1, 0xD1), true).unwrap();
    assert!(!c.replayed);
    // (1a) the claim writes exactly one auz.destination_grant.claimed record, in the bind transaction, beside the
    // create's binding.changed and ext.binding.created (whose position the outcome keeps)
    assert_eq!(claim_records(&mem), 1, "one claim record");
    assert_eq!(rows_of(&mem, 0x70), events_before + 3);
    assert_eq!(
        c.audit_event_id, [0xAE; 16],
        "the create's own audit reference"
    );
    let claimed = grant_now(&mem, 0xE5);
    assert_eq!(claimed.binding_id, vec![0xB1; 16], "claimed by the binding");
    assert_eq!(
        (claimed.binding_generation, claimed.generation),
        (1, unclaimed.generation + 1)
    );
    let key = PluginBindingKey::binding(bucket(BK), c.binding, 1).unwrap();
    let b = mem.get::<PluginBinding>(&s, &key).unwrap().record;
    assert_eq!(b.output.unwrap().grant().unwrap(), grant_id(0xE5));
    // the claim was made on the locked row
    let gk = DestinationGrantKey {
        grant: grant_id(0xE5),
    }
    .encode(&s)
    .unwrap();
    assert!(mem.read_log().contains(&(gk, true)));
    // disable does not release: the grant is unchanged, and still nobody else's to claim
    let seen = Seen::default();
    let d = change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 2, 0xD2),
        true,
        &seen,
    )
    .unwrap();
    assert!(d.changed);
    assert_eq!(grant_now(&mem, 0xE5), claimed, "disable releases nothing");
    let before = mem.snapshot();
    assert_eq!(
        code(run(
            &mem,
            &s,
            &claim(0xE5, 0xB2),
            &idem(OWNER, 3, 0xD3),
            true
        )),
        err::ERR_CONCEALED_NOT_FOUND,
        "a disabled binding's claim still holds"
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(claim_records(&mem), 1, "a refused claim writes no record");
}

/// CT-AUZ-34 1a: the claim's record rides only on a claim. A create naming its own bucket's grant claims nothing and
/// writes no claim record; a claim the caller sent no record for is refused (`ERR_INTERNAL`) with nothing written, so a
/// claim never commits unaudited (SEAM-18 INV-TEL-02).
#[test]
fn ct_auz_34_a_claim_commits_only_with_its_record() {
    // the binding's own bucket: no claim, no claim record
    let mem = gated_store(0xE9, BK);
    let s = bscope([1; 16], OWNER);
    let events_before = rows_of(&mem, 0x70);
    run(&mem, &s, &claim(0xE9, 0xB1), &idem(OWNER, 1, 0xD1), true).unwrap();
    assert_eq!(claim_records(&mem), 0, "own bucket: no claim record");
    assert_eq!(rows_of(&mem, 0x70), events_before + 2);
    assert!(
        grant_now(&mem, 0xE9).binding_id.is_empty(),
        "own bucket: unclaimed"
    );
    // a second bucket's grant with no claim record from the caller: refused, nothing written, the grant unclaimed
    let mem = gated_store(0xEA, SECOND);
    let before = mem.snapshot();
    let no_record = CreateEvents {
        claim_audit: None,
        ..events()
    };
    let r = block_on(create_binding(
        &mem,
        &s,
        &claim(0xEA, 0xB1),
        &idem(OWNER, 1, 0xD1),
        &StagedRelease(RELEASE),
        no_record,
    ));
    assert_eq!(code(r), err::ERR_INTERNAL);
    assert_eq!(mem.snapshot(), before, "nothing written");
    assert!(grant_now(&mem, 0xEA).binding_id.is_empty());
}

/// CT-AUZ-34 DENY, each the concealed `ERR_CONCEALED_NOT_FOUND` (exactly an absent grant's answer: no oracle for
/// "exists" or "taken") with nothing written and the grant unchanged:
/// - a second claim: another binding of the same bucket names the claimed grant;
/// - a claim by another binding, in another bucket of the namespace, of the already-claimed grant;
/// - a claim from another namespace: that namespace's unclaimed grant of the same ID (the scope cannot name its key);
/// - a claim by a binding of another release.
///
/// The S3.9 1b source and grantee refusals are `s39_a_cross_bucket_claim_*` below.
#[test]
fn ct_auz_34_a_taken_foreign_or_other_release_grant_is_refused_concealed() {
    let s = bscope([1; 16], OWNER);
    let concealed = |mem: &Mem, s: &MetadataScope, r: &BindingCreate, fp: u64, why: &str| {
        let before = mem.snapshot();
        assert_eq!(
            code(run(mem, s, r, &idem(OWNER, fp, 0xD9), true)),
            err::ERR_CONCEALED_NOT_FOUND,
            "{why}"
        );
        assert_eq!(mem.snapshot(), before, "{why}: nothing written");
    };
    // the first claim
    let mem = gated_store(0xE6, SECOND);
    run(&mem, &s, &claim(0xE6, 0xB1), &idem(OWNER, 1, 0xD1), true).unwrap();
    let claimed = grant_now(&mem, 0xE6);
    // a second claim, same bucket
    concealed(&mem, &s, &claim(0xE6, 0xB2), 2, "a second claim");
    // another binding in another bucket of the namespace (S3.9 1b: refused also because the grant names `BK` as its
    // source, `s39_*` below)
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x32, b"third", 0x53))).unwrap();
    concealed(
        &mem,
        &bscope_in(0x32),
        &claim(0xE6, 0xB3),
        3,
        "another binding of an already-claimed grant",
    );
    assert_eq!(grant_now(&mem, 0xE6), claimed, "first claim wins");

    // another namespace: B's owner issues an unclaimed grant for B's second bucket under the same grant ID
    let mem = gated_store(0xD9, BK);
    let sb = scope(B, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&sb, SECOND, b"derived", 0x52))).unwrap();
    let cgb = scope(B, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    block_on(create_destination_grant(
        &mem,
        &new_grant(&cgb, SECOND, 0xE7, 0x61),
    ))
    .unwrap();
    concealed(
        &mem,
        &s,
        &claim(0xE7, 0xB1),
        4,
        "a claim from another namespace",
    );
    assert!(
        grant_of(&mem, &cgb, 0xE7).unwrap().binding_id.is_empty(),
        "B's grant is untouched"
    );

    // another release: the installation (and so the binding) pins another release than the grant names
    let mem = gated_store(0xE8, SECOND);
    install(
        &mem,
        [1; 16],
        &TenantInstallation {
            release_digest: vec![0xD2; 32],
            ..installation()
        },
    );
    let other = BindingCreate {
        release_digest: [0xD2; 32],
        ..claim(0xE8, 0xB1)
    };
    concealed(&mem, &s, &other, 5, "a binding of another release");
    assert!(grant_now(&mem, 0xE8).binding_id.is_empty());
}

/// S3.9 1a on 1b (the XO's MAJOR ruling; nv-stx7 (a)-(b) and NOD 1), the claim at bind on the locked grant row. DENY,
/// each the concealed `ERR_CONCEALED_NOT_FOUND` (an absent grant's answer) with nothing written, no claim record and the
/// grant unclaimed:
/// - a claim from a bucket other than the named source (the grant names bucket `0x32`);
/// - a cross-bucket claim of a grant naming no source bucket (main's grant: same-bucket only);
/// - a claim by a non-grantee (the grant names another active member);
/// - a claim by the grantee no longer an active member (its mirror inactive when the claim reads it);
/// - a claim from the source bucket deleted and re-created under the same name (a new BucketId).
///
/// The ALLOW is `ct_auz_34_the_first_authorised_binding_claims_*` (the grant names [`BK`] and [`OWNER`]).
#[test]
fn s39_a_cross_bucket_claim_needs_the_named_source_and_an_active_grantee() {
    let s = bscope([1; 16], OWNER);
    let concealed = |mem: &Mem, s: &MetadataScope, g: u8, why: &str| {
        let before = mem.snapshot();
        assert_eq!(
            code(run(mem, s, &claim(g, 0xB1), &idem(OWNER, 1, 0xD9), true)),
            err::ERR_CONCEALED_NOT_FOUND,
            "{why}"
        );
        assert_eq!(mem.snapshot(), before, "{why}: nothing written");
        assert_eq!(claim_records(mem), 0, "{why}: no claim record");
        assert!(grant_now(mem, g).binding_id.is_empty(), "{why}: unclaimed");
    };
    let mem = gated_store_with(0xF1, SECOND, Some(0x32), Some(OWNER));
    concealed(
        &mem,
        &s,
        0xF1,
        "a claim from a bucket other than the named source",
    );
    let mem = gated_store_with(0xF2, SECOND, None, None);
    concealed(
        &mem,
        &s,
        0xF2,
        "a cross-bucket claim of a grant naming no source bucket",
    );
    let mem = gated_store_with(0xF3, SECOND, Some(BK), Some(0x5A));
    plant_mirror(&mem, A, OWNER, true);
    concealed(&mem, &s, 0xF3, "a claim by a non-grantee");
    let mem = gated_store(0xF4, SECOND);
    plant_mirror(&mem, A, OWNER, false);
    concealed(
        &mem,
        &s,
        0xF4,
        "a claim by a grantee no longer an active member",
    );
    // SEAM-14 INV-AUZ-30: (nv-stx7's condition 2) the grantee's mirror absent at claim (no longer a member of the
    // namespace since the grant was issued): not a member, refused exactly as an inactive one
    let mem = gated_store(0xF6, SECOND);
    let grantee = PrincipalId::from_bytes([OWNER; 16]).unwrap();
    mem.remove_value(
        &nv_stx_metadata::authority::PrincipalMirrorKey { principal: grantee }
            .encode(&scope(A, OWNER, None))
            .unwrap(),
    );
    concealed(
        &mem,
        &s,
        0xF6,
        "a claim by a grantee whose mirror is absent",
    );
    // the source `photos` (BK) deleted and re-created under the same name: a new BucketId, never the one named
    let mem = gated_store(0xF5, SECOND);
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(delete_bucket(&mem, &delete(&d, BK, 0x63))).unwrap();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x35, b"photos", 0x64))).unwrap();
    concealed(
        &mem,
        &bscope_in(0x35),
        0xF5,
        "a claim from the source re-created under the same name",
    );
}

// S2.7 task 3 slice 3: the owner's enable and disable (`change_binding`).

use crate::plugin_binding::{
    BindingChange, BindingChangeDone, Change, ChangeAudit, Target, change_binding, next_binding,
};
use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode};
use std::sync::Arc;

/// What a change's audit closure was given: (from, to, binding generation, binding-set generation).
type Seen = Arc<Mutex<Vec<(EffectiveState, EffectiveState, u64, u64)>>>;

fn change_events(seen: &Seen) -> CreateEvents<impl FnOnce(&ChangeAudit<'_>) -> Draft + Send> {
    let seen = Arc::clone(seen);
    CreateEvents {
        changed_id: OutboxEventId::from_bytes([0xC2; 16]).unwrap(),
        time_ns: 2,
        policy_generation: 4,
        audit: move |a: &ChangeAudit<'_>| {
            seen.lock().unwrap().push((
                a.from,
                a.to,
                a.binding.generation,
                a.binding_set_generation,
            ));
            Ok((
                OutboxEventDraft {
                    event_id: OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
                    class: EventClass::AuditRequired,
                    partition: 0,
                    time_ns: 2,
                    commit_id: Some(commit(0x77)),
                    policy_generation: 4,
                    trace_id: None,
                    data: b"binding changed".to_vec(),
                },
                [0xAF; 16],
            ))
        },
        claim_audit: None,
    }
}

fn change(
    mem: &Mem,
    s: &MetadataScope,
    binding: u8,
    c: Change,
    i: &CreateIdempotency,
    staged: bool,
    seen: &Seen,
) -> Result<BindingChangeDone, MdError> {
    let req = BindingChange {
        binding: BindingId::from_bytes([binding; 16]).unwrap(),
        change: c,
    };
    if staged {
        block_on(change_binding(
            mem,
            s,
            req,
            i,
            &StagedRelease(RELEASE),
            change_events(seen),
        ))
    } else {
        block_on(change_binding(
            mem,
            s,
            req,
            i,
            &NothingStaged,
            change_events(seen),
        ))
    }
}

/// The bucket's binding rows (head row excluded), decoded, in key order.
fn bindings_of(mem: &Mem) -> Vec<PluginBinding> {
    mem.snapshot()
        .iter()
        .filter(|(k, _)| {
            nv_stx_metadata::key::read_header(k)
                .is_ok_and(|(h, _)| h.family == nv_stx_metadata::authority::FAMILY_PLUGIN_BINDING)
        })
        .filter_map(|(k, v)| crate::authority::decode_record::<PluginBinding>(k, v).ok())
        .map(|v| v.record)
        .collect()
}

/// CP-019's own R22/R23 write-set rule (`check_plugin_binding_coupling`, which the double's commit does not run) over
/// the `0x80` rows that differ between `before` and `after`: the change's write set as the real store would check it.
fn coupling_of(before: &BTreeMap<Vec<u8>, Vec<u8>>, after: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let fam = |k: &Vec<u8>| {
        nv_stx_metadata::key::read_header(k)
            .is_ok_and(|(h, _)| h.family == nv_stx_metadata::authority::FAMILY_PLUGIN_BINDING)
    };
    let mut keys: Vec<&Vec<u8>> = before
        .keys()
        .chain(after.keys())
        .filter(|k| fam(k))
        .collect();
    keys.sort();
    keys.dedup();
    let mut puts = Vec::new();
    let mut writes = Vec::new();
    for k in keys {
        match (before.get(k), after.get(k)) {
            (b, Some(a)) if b != Some(a) => {
                let (kh, _) = validate_key(k).unwrap();
                // with the capabilities CP-019 knows: a binding row with settings names md.binding-settings
                let v = decode_value(&kh, a, crate::authority::KNOWN_CAPS).unwrap();
                puts.push((
                    k.clone(),
                    v.header.schema_id,
                    v.header.schema_version,
                    v.body,
                ));
            }
            (Some(_), None) => writes.push(k.clone()),
            _ => {}
        }
    }
    let mut set: Vec<crate::authority::BindingWrite<'_>> = puts
        .iter()
        .map(|(k, s, v, b)| crate::authority::BindingWrite {
            key: k,
            put: Some((*s, *v, b.as_slice())),
        })
        .collect();
    set.extend(
        writes
            .iter()
            .map(|k| crate::authority::BindingWrite { key: k, put: None }),
    );
    crate::authority::check_plugin_binding_coupling(set).unwrap();
}

/// ALLOW (S2.7 slice 3): a binding created Pending (its release not staged) is enabled to Active once the release is
/// staged (generation 2, head 2, a new row in place of the old one, `binding.changed` and the audit event); a second
/// enable changes nothing (generation and head stay, no `binding.changed`: one audit event and its record only); a
/// disable moves it to Disabled with DEV-1's drain (generation 3, head 3); a second disable changes nothing. The bucket
/// keeps one live row of the binding throughout, and each change's write set passes CP-019's R22/R23 rule.
#[test]
fn s27c_generations_advance_once_per_effective_change() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    let c = run(&mem, &s, &req(0xB1, &[1, 8]), &idem(OWNER, 1, 0xD1), false).unwrap();
    assert_eq!(c.effective, EffectiveState::Pending);
    let events = |mem: &Mem| rows_of(mem, 0x70);
    // enable, now staged: Pending -> Active at generation 2
    let (before, e0) = (mem.snapshot(), events(&mem));
    let e = change(
        &mem,
        &s,
        0xB1,
        Change::Enable,
        &idem(OWNER, 2, 0xD2),
        true,
        &seen,
    )
    .unwrap();
    assert!(e.changed && !e.replayed);
    assert_eq!((e.generation, e.binding_set_generation), (2, 2));
    assert_eq!(
        e.states,
        Some((EffectiveState::Pending, EffectiveState::Active))
    );
    assert_eq!(events(&mem), e0 + 2, "binding.changed and the audit event");
    coupling_of(&before, &mem.snapshot());
    let rows = bindings_of(&mem);
    assert_eq!(rows.len(), 1, "one live row per binding");
    assert_eq!(
        (
            rows[0].generation,
            rows[0].effective_state,
            rows[0].desired_state
        ),
        (
            2,
            EffectiveState::Active as i32,
            DesiredState::Enabled as i32
        )
    );
    let rec = mem
        .get::<IdempotencyRecord>(
            &s,
            &IdempotencyRecordKey {
                actor_id: [OWNER; 16],
                idem_key: idem_key_of(&2u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record;
    assert_eq!((rec.status, rec.etag_revision), (200, Some(2)));
    assert_eq!(rec.resource_id, vec![0xB1; 16]);
    // enable again: no change, no generation, no head move, no binding.changed; its audit event and record only
    let e0 = events(&mem);
    let again = change(
        &mem,
        &s,
        0xB1,
        Change::Enable,
        &idem(OWNER, 3, 0xD3),
        true,
        &seen,
    )
    .unwrap();
    assert!(!again.changed && !again.replayed);
    assert_eq!((again.generation, again.binding_set_generation), (2, 2));
    assert_eq!(events(&mem), e0 + 1, "the audit event only");
    assert_eq!(bindings_of(&mem), rows);
    // disable: Active -> Disabled (drain) at generation 3
    let before = mem.snapshot();
    let d = change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 4, 0xD4),
        false,
        &seen,
    )
    .unwrap();
    assert!(d.changed);
    assert_eq!((d.generation, d.binding_set_generation), (3, 3));
    assert_eq!(
        d.states,
        Some((EffectiveState::Active, EffectiveState::Disabled))
    );
    coupling_of(&before, &mem.snapshot());
    let rows = bindings_of(&mem);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (
            rows[0].generation,
            rows[0].desired_state,
            rows[0].disable_mode,
            rows[0].effective_state
        ),
        (
            3,
            DesiredState::Disabled as i32,
            DisableMode::Drain as i32,
            EffectiveState::Disabled as i32
        )
    );
    let head = mem
        .get::<BindingSetHead>(&s, &PluginBindingKey::head(bucket(BK)))
        .unwrap();
    assert_eq!(head.record.binding_set_generation, 3);
    // disable again: no change
    let dd = change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 5, 0xD5),
        false,
        &seen,
    )
    .unwrap();
    assert!(!dd.changed);
    assert_eq!((dd.generation, dd.binding_set_generation), (3, 3));
    // the audit closure saw every answer, the unchanged ones from and to the same state
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (EffectiveState::Pending, EffectiveState::Active, 2, 2),
            (EffectiveState::Active, EffectiveState::Active, 2, 2),
            (EffectiveState::Active, EffectiveState::Disabled, 3, 3),
            (EffectiveState::Disabled, EffectiveState::Disabled, 3, 3),
        ]
    );
    // re-enable from Disabled while the release is not staged: Pending at generation 4
    let r = change(
        &mem,
        &s,
        0xB1,
        Change::Enable,
        &idem(OWNER, 6, 0xD6),
        false,
        &seen,
    )
    .unwrap();
    assert_eq!(r.generation, 4);
    assert_eq!(
        r.states,
        Some((EffectiveState::Disabled, EffectiveState::Pending))
    );
}

// The owner's read of one binding (`read_binding`; ADMIN §5 L167; nv-stx5's SEAM-03 conditions of 19 November 2026).

use crate::plugin_binding::read_binding;
use nv_stx_metadata::authority::TxnMode;

fn read(mem: &Mem, s: &MetadataScope, who: u8, binding: u8) -> Result<PluginBinding, MdError> {
    block_on(read_binding(
        mem,
        s,
        &actor(who),
        BindingId::from_bytes([binding; 16]).unwrap(),
    ))
}

/// What one read did to `mem`: exactly one transaction, optimistic with no mutation or write budget, every point read
/// unlocked (at least the owner check's), and no row changed.
fn one_unlocked_read<T>(mem: &Mem, f: impl FnOnce() -> T) -> T {
    let (begins, logged, rows) = (mem.begins(), mem.read_log().len(), mem.snapshot());
    let out = f();
    assert_eq!(mem.begins(), begins + 1, "one transaction");
    let o = *mem.opened().last().unwrap();
    assert_eq!(
        (o.mode, o.max_mutations, o.max_write_bytes),
        (TxnMode::Optimistic, 0, 0),
        "read-only options"
    );
    let reads = &mem.read_log()[logged..];
    assert!(!reads.is_empty(), "the owner check read the bucket");
    assert!(reads.iter().all(|(_, locked)| !locked), "no lock taken");
    assert_eq!(mem.snapshot(), rows, "nothing written");
    out
}

/// ALLOW (S2.7 binding read): the bucket owner reads its binding in one unlocked read-only transaction: `Pending` at
/// generation 1 right after a create whose release is not staged, with the desired state, release and subscriptions
/// as created; `Active` at generation 2 after the enable once staged, the enable's own generation; desired and
/// effective `Disabled` at generation 3 after a disable. Through a store running the real `ScopeGate` too (the
/// `BindingAdmin` gate admits every read the read makes).
#[test]
fn s27g_the_owner_reads_its_binding_pending_then_active_then_disabled() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    let created = req(0xB1, &[1, 8]);
    let c = run(&mem, &s, &created, &idem(OWNER, 1, 0xD1), false).unwrap();
    assert_eq!(c.effective, EffectiveState::Pending);
    let b = one_unlocked_read(&mem, || read(&mem, &s, OWNER, 0xB1)).unwrap();
    assert_eq!(
        (b.generation, b.desired().unwrap(), b.effective().unwrap()),
        (1, DesiredState::Enabled, EffectiveState::Pending)
    );
    assert_eq!(b.binding_id, vec![0xB1; 16]);
    assert_eq!(b.bucket_id, vec![BK; 16]);
    assert_eq!(b.release().unwrap(), RELEASE);
    assert_eq!(b.subscriptions, created.subscriptions);
    // enable, now staged: Active, and the read's generation is the enable's
    let e = change(
        &mem,
        &s,
        0xB1,
        Change::Enable,
        &idem(OWNER, 2, 0xD2),
        true,
        &seen,
    )
    .unwrap();
    let b = one_unlocked_read(&mem, || read(&mem, &s, OWNER, 0xB1)).unwrap();
    assert_eq!(
        (b.generation, b.desired().unwrap(), b.effective().unwrap()),
        (e.generation, DesiredState::Enabled, EffectiveState::Active)
    );
    assert_eq!(b.generation, 2);
    // disable: desired and effective Disabled at generation 3
    let d = change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 3, 0xD3),
        false,
        &seen,
    )
    .unwrap();
    let b = one_unlocked_read(&mem, || read(&mem, &s, OWNER, 0xB1)).unwrap();
    assert_eq!(
        (b.generation, b.desired().unwrap(), b.effective().unwrap()),
        (
            d.generation,
            DesiredState::Disabled,
            EffectiveState::Disabled
        )
    );
    assert_eq!(b.generation, 3);
    // the same read through the real BindingAdmin gate
    let gated = Mem::gated();
    for (k, v) in mem.snapshot() {
        gated.insert_value(k, v);
    }
    let g = one_unlocked_read(&gated, || read(&gated, &s, OWNER, 0xB1)).unwrap();
    assert_eq!(g, b);
}

/// Plants `b` at generation `b.generation` under bucket `key_bucket`'s key in namespace [`A`], its value header stamped
/// for `owner_namespace` (a row no CP-019 writer would store when the two disagree).
fn plant_binding(mem: &Mem, key_bucket: u8, owner_namespace: u8, b: &PluginBinding) {
    let key_in = |ns: u8| {
        PluginBindingKey::binding(bucket(key_bucket), b.binding().unwrap(), b.generation)
            .unwrap()
            .encode(&MetadataScope::for_test_binding_admin(
                TenantId::from_bytes([1; 16]).unwrap(),
                NamespaceId::from_bytes([ns; 16]).unwrap(),
                bucket(key_bucket),
                commit(0x77),
                Deadline::after(Instant::now(), Duration::from_secs(5)),
                actor(OWNER),
            ))
            .unwrap()
    };
    // the value is encoded under the key of the namespace its header names (the encoder refuses any other), then
    // stored under namespace A's key
    let (stamped_key, key) = (key_in(owner_namespace), key_in(A));
    let mut body = Vec::new();
    <PluginBinding as Record>::encode_body(b, &mut body).unwrap();
    let header = ValueHeader {
        domain: PluginBinding::DOMAIN,
        family: PluginBinding::FAMILY,
        protection: ValueProtection::None,
        schema_id: <PluginBinding as Record>::SCHEMA_ID,
        schema_version: PluginBinding::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [owner_namespace; 16],
        record_revision: 1,
        // the capabilities the record's own fields require, as the broker's writer stamps them (a planted row is
        // wrong only where the test means it to be)
        required_caps: <PluginBinding as Record>::required_caps(b),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&stamped_key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    if owner_namespace != A {
        // the planted row really is one the broker's decode refuses as another namespace's (INV-MD-05)
        assert_eq!(
            code(crate::authority::decode_record::<PluginBinding>(
                &key, &bytes
            )),
            md::MD_OWNERSHIP_MISMATCH
        );
    }
    mem.insert_value(key, bytes);
}

/// DENY (tenancy; nv-stx5's conditions 2 and 4): every read that is not the owner's own binding in its own bucket is the
/// one concealed 404, the answer an unknown binding gets, with nothing written: another principal of the tenant,
/// another tenant's scope, another namespace's scope (whose same-ID bucket the owner also owns), a binding of another
/// bucket read through this bucket's scope, an unknown binding, a bucket that does not exist; in the record, a row under
/// this bucket's key whose body names another bucket, and a row whose value header is stamped for another namespace. A
/// scope whose actor is not the reader, and a scope of another purpose, are refused before any read. ALLOW pair: the
/// owner reads its own binding from the same store.
#[test]
fn s27g_a_foreign_or_unknown_binding_reads_as_the_same_concealed_404() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true).unwrap();
    // a second bucket of the same owner, with a binding of its own
    let s0 = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s0, 0x31, b"scans", 0x51))).unwrap();
    let other_bucket = MetadataScope::for_test_binding_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        bucket(0x31),
        commit(0x78),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(OWNER),
    );
    run(
        &mem,
        &other_bucket,
        &req(0xB2, &[1]),
        &idem(OWNER, 2, 0xD2),
        true,
    )
    .unwrap();
    // the same bucket ID in namespace B, also the owner's, with no binding
    let sb = scope(B, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&sb, BK, b"photos", 0x52))).unwrap();
    let other_namespace = MetadataScope::for_test_binding_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([B; 16]).unwrap(),
        bucket(BK),
        commit(0x79),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(OWNER),
    );
    // in the record: under this bucket's key, a body naming the other bucket, and a header stamped for namespace B
    let own = read(&mem, &s, OWNER, 0xB1).unwrap();
    let elsewhere = PluginBinding {
        binding_id: vec![0xB8; 16],
        bucket_id: vec![0x31; 16],
        ..own.clone()
    };
    plant_binding(&mem, BK, A, &elsewhere);
    // (its ID sorts before 0xB1's, so only its own read's range reaches it: a row that fails its read fails the scan)
    let stamped = PluginBinding {
        binding_id: vec![0xA9; 16],
        ..own.clone()
    };
    plant_binding(&mem, BK, B, &stamped);
    let before = mem.snapshot();
    let concealed = err::ERR_CONCEALED_NOT_FOUND;
    let cases: [(&MetadataScope, u8, u8, &Mem); 8] = [
        (&bscope([1; 16], 9), 9, 0xB1, &mem),
        (&bscope([2; 16], OWNER), OWNER, 0xB1, &mem),
        (&other_namespace, OWNER, 0xB1, &mem),
        (&s, OWNER, 0xB2, &mem),
        (&s, OWNER, 0xB7, &mem),
        (&s, OWNER, 0xB1, &Mem::default()),
        (&s, OWNER, 0xB8, &mem),
        (&s, OWNER, 0xA9, &mem),
    ];
    for (i, (scope, who, binding, store)) in cases.into_iter().enumerate() {
        assert_eq!(
            code(one_unlocked_read(store, || read(
                store, scope, who, binding
            ))),
            concealed,
            "case {i}"
        );
    }
    // refused before any read: the scope's actor is not the reader; a scope of another purpose
    let begins = mem.begins();
    assert_eq!(code(read(&mem, &s, 9, 0xB1)), md::MD_SCOPE_VIOLATION);
    assert_eq!(
        code(read(&mem, &scope(A, OWNER, None), OWNER, 0xB1)),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.begins(), begins);
    assert_eq!(mem.snapshot(), before);
    // ALLOW pair: the owner's own binding, from the same store
    assert_eq!(read(&mem, &s, OWNER, 0xB1).unwrap(), own);
}

/// ALLOW (XO condition 2): a retry under the same key and digest answers the first outcome (its generation) and writes
/// nothing, even after the binding changed again; the same key with another digest is `ERR_IDEMPOTENCY_KEY_REUSED`,
/// and a create's key never answers a change (its digest differs).
#[test]
fn s27c_a_replay_answers_the_first_change_and_writes_nothing() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true).unwrap();
    let first = change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 2, 0xD2),
        true,
        &seen,
    )
    .unwrap();
    change(
        &mem,
        &s,
        0xB1,
        Change::Enable,
        &idem(OWNER, 3, 0xD3),
        true,
        &seen,
    )
    .unwrap();
    let after = mem.snapshot();
    let again = change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 2, 0xD2),
        true,
        &seen,
    )
    .unwrap();
    assert!(again.replayed && !again.changed);
    assert_eq!(
        (
            again.binding,
            again.generation,
            again.audit,
            again.audit_event_id
        ),
        (first.binding, 2, first.audit, first.audit_event_id)
    );
    assert_eq!(mem.snapshot(), after);
    for (fp, d) in [(2, 0xEE), (1, 0xD9)] {
        assert_eq!(
            code(change(
                &mem,
                &s,
                0xB1,
                Change::Disable,
                &idem(OWNER, fp, d),
                true,
                &seen
            )),
            err::ERR_IDEMPOTENCY_KEY_REUSED
        );
    }
    assert_eq!(mem.snapshot(), after);
}

/// DENY (tenancy, SEAM-14 owner-only): a non-owner of the bucket, a binding the bucket does not have (an unknown ID,
/// or another bucket's binding through this bucket's scope), a bucket that does not exist and another tenant's scope
/// are each the concealed 404, the same answer, with nothing written; a scope whose actor is not the request's is
/// refused before any read. ALLOW pair: the owner's own disable of the same binding commits.
#[test]
fn s27c_a_non_owner_or_a_foreign_binding_is_concealed_and_nothing_is_written() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true).unwrap();
    // a second bucket of the same owner, with a binding of its own
    let s0 = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s0, 0x31, b"scans", 0x51))).unwrap();
    let other_bucket = MetadataScope::for_test_binding_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        bucket(0x31),
        commit(0x78),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(OWNER),
    );
    run(
        &mem,
        &other_bucket,
        &req(0xB2, &[1]),
        &idem(OWNER, 2, 0xD2),
        true,
    )
    .unwrap();
    let before = mem.snapshot();
    let concealed = err::ERR_CONCEALED_NOT_FOUND;
    for c in [Change::Enable, Change::Disable] {
        // another principal of the tenant
        assert_eq!(
            code(change(
                &mem,
                &bscope([1; 16], 9),
                0xB1,
                c,
                &idem(9, 9, 0xD9),
                true,
                &seen
            )),
            concealed
        );
        // an unknown binding, and the other bucket's binding through this bucket's scope
        assert_eq!(
            code(change(
                &mem,
                &s,
                0xB7,
                c,
                &idem(OWNER, 9, 0xD9),
                true,
                &seen
            )),
            concealed
        );
        assert_eq!(
            code(change(
                &mem,
                &s,
                0xB2,
                c,
                &idem(OWNER, 9, 0xD9),
                true,
                &seen
            )),
            concealed
        );
        // another tenant's scope naming the same namespace, bucket and binding
        assert_eq!(
            code(change(
                &mem,
                &bscope([2; 16], OWNER),
                0xB1,
                c,
                &idem(OWNER, 9, 0xD9),
                true,
                &seen
            )),
            concealed
        );
        // a store with no such bucket
        assert_eq!(
            code(change(
                &Mem::default(),
                &s,
                0xB1,
                c,
                &idem(OWNER, 9, 0xD9),
                true,
                &seen
            )),
            concealed
        );
        // the scope's actor is not the request's
        assert_eq!(
            code(change(&mem, &s, 0xB1, c, &idem(9, 9, 0xD9), true, &seen)),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(mem.snapshot(), before);
    assert!(
        seen.lock().unwrap().is_empty(),
        "no refusal reached the audit closure"
    );
    // ALLOW: the owner's disable of the same binding
    let d = change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 9, 0xD9),
        true,
        &seen,
    )
    .unwrap();
    assert!(d.changed);
}

/// SEAM-16 INV-EXT-13 and §3.7.3 (configuration requiring an unavailable selected handler never succeeds): an enable
/// whose pinned installation is now Disabled, floored, of another release or no longer allowing a subscribed hook is
/// refused `MGT_FIELD_INVALID`, and one whose installation was removed is concealed, each with nothing written. ALLOW
/// pair (INV-EXT-12): a disable of the same binding commits without the installation.
#[test]
fn s27c_an_enable_repins_and_a_disable_needs_no_installation() {
    let cases: Vec<(Option<TenantInstallation>, nv_stx_errors::ErrorCode)> = vec![
        (
            Some(TenantInstallation {
                desired_state: 2,
                effective_state: 6,
                ..installation()
            }),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
        (
            Some(TenantInstallation {
                revocation_floor: 3,
                ..installation()
            }),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
        (
            Some(TenantInstallation {
                release_digest: vec![0xEE; 32],
                ..installation()
            }),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
        (
            Some(TenantInstallation {
                allowed_hooks: vec![8],
                ..installation()
            }),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
        ),
        (None, err::ERR_CONCEALED_NOT_FOUND),
    ];
    for (i, (inst, want)) in cases.into_iter().enumerate() {
        let mem = store();
        let s = bscope([1; 16], OWNER);
        let seen: Seen = Arc::default();
        run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), false).unwrap();
        let ik = TenantInstallationKey {
            install: InstallationId::from_bytes(INSTALL).unwrap(),
        }
        .encode(&s)
        .unwrap();
        match &inst {
            Some(t) => install(&mem, [1; 16], t),
            None => {
                mem.rows.lock().unwrap().remove(&ik);
            }
        }
        let before = mem.snapshot();
        assert_eq!(
            code(change(
                &mem,
                &s,
                0xB1,
                Change::Enable,
                &idem(OWNER, 2, 0xD2),
                true,
                &seen
            )),
            want,
            "case {i}"
        );
        assert_eq!(mem.snapshot(), before, "case {i}");
        // the pin was read with a lock (a concurrent delete conflicts with the commit)
        assert!(mem.read_log().contains(&(ik.clone(), true)), "case {i}");
        let d = change(
            &mem,
            &s,
            0xB1,
            Change::Disable,
            &idem(OWNER, 3, 0xD3),
            true,
            &seen,
        )
        .unwrap();
        assert!(d.changed, "case {i}");
        assert_eq!(
            d.states,
            Some((EffectiveState::Pending, EffectiveState::Disabled)),
            "case {i}"
        );
    }
}

/// DENY (lost update): a change that read the binding's row before another change committed fails `MD_CONFLICT` at
/// its locked re-read, with nothing written by it.
#[test]
fn s27c_a_change_of_a_row_changed_under_it_conflicts() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true).unwrap();
    // unlocked reads see the store as it is now; a concurrent disable then commits
    mem.freeze();
    change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 2, 0xD2),
        true,
        &seen,
    )
    .unwrap();
    let after = mem.snapshot();
    assert_eq!(
        code(change(
            &mem,
            &s,
            0xB1,
            Change::Enable,
            &idem(OWNER, 3, 0xD3),
            true,
            &seen
        )),
        md::MD_CONFLICT
    );
    mem.thaw();
    assert_eq!(mem.snapshot(), after);
}

/// DENY (review MED of S2.7 task 3 slice 3): an owner's enable never clears the host's reason of a `Suspended` binding
/// (every reason, at either effective target): `EXT_BINDING_SUSPENDED`, and nothing to write. A disable of the same
/// suspended binding is served but keeps it `Suspended` with its reason (#2685 L1, XO MAJOR), so the enable after it is
/// refused the same way. ALLOW: the same enable of the binding before it was suspended is served.
#[test]
fn s27c_an_enable_never_revives_a_suspended_binding() {
    use nv_stx_metadata::records::plugin_binding::StateReason;
    let mem = store();
    let s = bscope([1; 16], OWNER);
    run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true).unwrap();
    let active = bindings_of(&mem).remove(0);
    let on = |effective| Target::Enabled {
        effective,
        installation_generation: 2,
    };
    for reason in [
        StateReason::ParentRevoked,
        StateReason::ProfileUnavailable,
        StateReason::RuntimeUnavailable,
        StateReason::FeedGap,
        StateReason::Restored,
    ] {
        let suspended = PluginBinding {
            effective_state: EffectiveState::Suspended as i32,
            reason: reason as i32,
            ..active.clone()
        };
        for to in [EffectiveState::Active, EffectiveState::Pending] {
            assert_eq!(
                next_binding(&suspended, on(to)).unwrap_err().code(),
                nv_stx_errors::ext::EXT_BINDING_SUSPENDED,
                "{reason:?} {to:?}"
            );
        }
        let off = next_binding(&suspended, Target::Disabled).unwrap().unwrap();
        assert_eq!(
            (off.desired_state, off.effective_state, off.reason),
            (
                DesiredState::Disabled as i32,
                EffectiveState::Suspended as i32,
                reason as i32
            ),
            "{reason:?}"
        );
        for to in [EffectiveState::Active, EffectiveState::Pending] {
            assert_eq!(
                next_binding(&off, on(to)).unwrap_err().code(),
                nv_stx_errors::ext::EXT_BINDING_SUSPENDED,
                "disabled then enabled: {reason:?} {to:?}"
            );
        }
    }
    assert!(
        next_binding(&active, on(EffectiveState::Active))
            .unwrap()
            .is_some()
    );
}

/// The bucket's live row of `binding`, rewritten in place as the host's suspension with `reason` (S3.6's writer does
/// not exist yet).
fn suspend(
    mem: &Mem,
    s: &MetadataScope,
    binding: u8,
    reason: nv_stx_metadata::records::plugin_binding::StateReason,
) {
    let live = bindings_of(mem)
        .into_iter()
        .find(|b| b.binding_id == vec![binding; 16])
        .unwrap();
    let key = PluginBindingKey::binding(
        bucket(BK),
        BindingId::from_bytes([binding; 16]).unwrap(),
        live.generation,
    )
    .unwrap();
    let cur = mem.get::<PluginBinding>(s, &key).unwrap();
    let mut txn = block_on(mem.begin(s, TxnOptions::publication(s.deadline()))).unwrap();
    txn.put_if_revision(
        &key,
        &PluginBinding {
            effective_state: EffectiveState::Suspended as i32,
            reason: reason as i32,
            ..cur.record
        },
        Some(cur.revision),
    )
    .unwrap();
    block_on(txn.commit(None)).unwrap();
}

/// DENY (#2685 L1, XO MAJOR): through the owner's routes, a disable then an enable of a `Suspended` binding never
/// revives it. The disable is served and keeps the suspension and its reason; the enable is `EXT_BINDING_SUSPENDED`
/// and writes nothing. ALLOW: the same disable then enable of a binding that is not suspended ends `Active`.
#[test]
fn s27c_a_disable_then_enable_never_revives_a_suspended_binding() {
    use nv_stx_metadata::records::plugin_binding::StateReason;
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true).unwrap();
    run(&mem, &s, &req(0xB2, &[1]), &idem(OWNER, 2, 0xD2), true).unwrap();
    suspend(&mem, &s, 0xB1, StateReason::FeedGap);
    let row = |id: u8| {
        bindings_of(&mem)
            .into_iter()
            .find(|b| b.binding_id == vec![id; 16])
            .unwrap()
    };
    // DENY: disable (served), then enable (refused, nothing written); still Suspended with its reason
    let off = change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 3, 0xD3),
        true,
        &seen,
    )
    .unwrap();
    assert!(off.changed);
    assert_eq!(
        off.states,
        Some((EffectiveState::Suspended, EffectiveState::Suspended))
    );
    let before = mem.snapshot();
    assert_eq!(
        code(change(
            &mem,
            &s,
            0xB1,
            Change::Enable,
            &idem(OWNER, 4, 0xD4),
            true,
            &seen
        )),
        nv_stx_errors::ext::EXT_BINDING_SUSPENDED
    );
    assert_eq!(mem.snapshot(), before, "a refused enable writes nothing");
    let b1 = row(0xB1);
    assert_eq!(
        (b1.desired_state, b1.effective_state, b1.reason),
        (
            DesiredState::Disabled as i32,
            EffectiveState::Suspended as i32,
            StateReason::FeedGap as i32
        )
    );
    // ALLOW: the unsuspended binding's disable then enable ends Active
    for (c, n) in [(Change::Disable, 5), (Change::Enable, 6)] {
        assert!(
            change(
                &mem,
                &s,
                0xB2,
                c,
                &idem(OWNER, n, 0xD0 + n as u8),
                true,
                &seen
            )
            .unwrap()
            .changed
        );
    }
    let b2 = row(0xB2);
    assert_eq!(
        (b2.desired_state, b2.effective_state, b2.reason),
        (
            DesiredState::Enabled as i32,
            EffectiveState::Active as i32,
            0
        )
    );
}

/// `next_binding`'s table: what moves a generation and what does not.
#[test]
fn s27c_next_binding_moves_only_on_an_effective_change() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true).unwrap();
    let active = bindings_of(&mem).remove(0);
    let on = |effective, g| Target::Enabled {
        effective,
        installation_generation: g,
    };
    assert_eq!(
        next_binding(&active, on(EffectiveState::Active, 1)).unwrap(),
        None
    );
    let pending = next_binding(&active, on(EffectiveState::Pending, 1))
        .unwrap()
        .unwrap();
    assert_eq!(
        (pending.generation, pending.effective_state),
        (2, EffectiveState::Pending as i32)
    );
    // a re-pinned installation generation is a change too
    let repinned = next_binding(&active, on(EffectiveState::Active, 2))
        .unwrap()
        .unwrap();
    assert_eq!(repinned.installation_generation, 2);
    let off = next_binding(&active, Target::Disabled).unwrap().unwrap();
    assert_eq!(off.disable_mode, DisableMode::Drain as i32);
    assert_eq!(next_binding(&off, Target::Disabled).unwrap(), None);
    // S3.9 (CT-EXT-38): a cancel moves an active binding and a drained one on (a new generation, mode cancel), and
    // changes nothing on a cancelled one; a drain of a cancelled binding changes nothing either
    let cancelled = next_binding(&active, Target::Cancelled).unwrap().unwrap();
    assert_eq!(
        (
            cancelled.generation,
            cancelled.desired_state,
            cancelled.disable_mode,
            cancelled.effective_state
        ),
        (
            2,
            DesiredState::Disabled as i32,
            DisableMode::Cancel as i32,
            EffectiveState::Disabled as i32
        )
    );
    let escalated = next_binding(&off, Target::Cancelled).unwrap().unwrap();
    assert_eq!(
        (escalated.generation, escalated.disable_mode),
        (off.generation + 1, DisableMode::Cancel as i32)
    );
    assert_eq!(next_binding(&cancelled, Target::Cancelled).unwrap(), None);
    assert_eq!(next_binding(&cancelled, Target::Disabled).unwrap(), None);
    // everything but the state fields is the current binding's
    assert_eq!(
        (
            off.binding_id.clone(),
            off.subscriptions.clone(),
            off.release_digest.clone(),
            off.order
        ),
        (
            active.binding_id.clone(),
            active.subscriptions.clone(),
            active.release_digest.clone(),
            active.order
        )
    );
}

/// S3.9 (CT-EXT-38; SEAM-16 owner nv-stx6's ruling): the disable with teardown `cancel` marks the binding desired
/// Disabled with mode Cancel AND bumps its generation in ONE transaction: the old generation's row is gone, the next is
/// the only live row, the head advanced, and its binding.changed names Disabled with cancel; a second cancel changes
/// nothing. A drained binding is moved on to cancel (a new generation, so its drained work is fenced too).
#[test]
fn s39_a_cancel_disables_and_bumps_the_generation_in_one_transaction() {
    let mem = store();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    run(&mem, &s, &req(0xB1, &[1]), &idem(OWNER, 1, 0xD1), true).unwrap();
    let before = mem.snapshot();
    let c = change(
        &mem,
        &s,
        0xB1,
        Change::Cancel,
        &idem(OWNER, 2, 0xD2),
        true,
        &seen,
    )
    .unwrap();
    assert!(c.changed && !c.replayed);
    assert_eq!((c.generation, c.binding_set_generation), (2, 2));
    assert_eq!(
        c.states,
        Some((EffectiveState::Active, EffectiveState::Disabled))
    );
    coupling_of(&before, &mem.snapshot());
    let rows = bindings_of(&mem);
    assert_eq!(rows.len(), 1, "one live row: generation 1 is gone");
    assert_eq!(
        (
            rows[0].generation,
            rows[0].desired_state,
            rows[0].disable_mode,
            rows[0].effective_state
        ),
        (
            2,
            DesiredState::Disabled as i32,
            DisableMode::Cancel as i32,
            EffectiveState::Disabled as i32
        )
    );
    let needle = BindingChanged {
        bucket: bucket(BK),
        binding: BindingId::from_bytes([0xB1; 16]).unwrap(),
        binding_generation: 2,
        binding_set_generation: 2,
        desired: DesiredState::Disabled,
        disable_mode: DisableMode::Cancel,
    }
    .encode()
    .unwrap();
    assert_eq!(
        mem.snapshot()
            .values()
            .filter(|v| v.windows(needle.len()).any(|w| w == needle))
            .count(),
        1,
        "one binding.changed at generation 2, Disabled with cancel"
    );
    let again = change(
        &mem,
        &s,
        0xB1,
        Change::Cancel,
        &idem(OWNER, 3, 0xD3),
        true,
        &seen,
    )
    .unwrap();
    assert!(!again.changed);
    assert_eq!((again.generation, again.binding_set_generation), (2, 2));
    // a drained binding is moved on to cancel
    run(&mem, &s, &req(0xB2, &[1]), &idem(OWNER, 4, 0xD4), true).unwrap();
    let d = change(
        &mem,
        &s,
        0xB2,
        Change::Disable,
        &idem(OWNER, 5, 0xD5),
        true,
        &seen,
    )
    .unwrap();
    let x = change(
        &mem,
        &s,
        0xB2,
        Change::Cancel,
        &idem(OWNER, 6, 0xD6),
        true,
        &seen,
    )
    .unwrap();
    assert!(x.changed);
    assert_eq!(x.generation, d.generation + 1);
}

// S2.7 task 3 slice 4: the owner's GET and PATCH P/config (`read_binding_config`, `update_binding_config`).

use crate::plugin_binding::{
    BindingConfigDone, ConfigAudit, ConfigChange, NextSettings, read_binding_config,
    update_binding_config,
};
use nv_stx_metadata::records::plugin_binding::BindingChanged;

/// What a config change's audit closure was given: (binding generation, binding-set generation, changed count).
type CfgSeen = Arc<Mutex<Vec<(u64, u64, u32)>>>;

fn cfg_events(seen: &CfgSeen) -> CreateEvents<impl FnOnce(&ConfigAudit<'_>) -> Draft + Send> {
    let seen = Arc::clone(seen);
    CreateEvents {
        changed_id: OutboxEventId::from_bytes([0xC3; 16]).unwrap(),
        time_ns: 3,
        policy_generation: 4,
        audit: move |a: &ConfigAudit<'_>| {
            seen.lock().unwrap().push((
                a.binding.generation,
                a.binding_set_generation,
                a.changed_count,
            ));
            Ok((
                OutboxEventDraft {
                    event_id: OutboxEventId::from_bytes([0xE3; 16]).unwrap(),
                    class: EventClass::AuditRequired,
                    partition: 0,
                    time_ns: 3,
                    commit_id: Some(commit(0x77)),
                    policy_generation: 4,
                    trace_id: None,
                    data: b"binding config updated".to_vec(),
                },
                [0xB0; 16],
            ))
        },
        claim_audit: None,
    }
}

/// A PATCH of `binding` at `if_match` whose apply step answers `settings` with a changed count of `paths`.
#[allow(clippy::too_many_arguments)]
fn patch(
    mem: &Mem,
    s: &MetadataScope,
    binding: u8,
    if_match: u64,
    i: &CreateIdempotency,
    settings: Result<Option<&[u8]>, nv_stx_errors::ErrorCode>,
    paths: u32,
    seen: &CfgSeen,
) -> Result<BindingConfigDone, MdError> {
    let next = settings.map(|o| o.map(<[u8]>::to_vec));
    block_on(update_binding_config(
        mem,
        s,
        ConfigChange {
            binding: BindingId::from_bytes([binding; 16]).unwrap(),
            if_match,
        },
        i,
        move |_: &PluginBinding| match next {
            Ok(settings) => Ok(NextSettings {
                settings,
                changed_count: paths,
            }),
            Err(c) => Err(nv_stx_errors::NvStxError::builder(c).build()),
        },
        cfg_events(seen),
    ))
}

fn read_cfg(
    mem: &Mem,
    s: &MetadataScope,
    who: u8,
    binding: u8,
) -> Result<crate::plugin_binding::BindingConfig, MdError> {
    block_on(read_binding_config(
        mem,
        s,
        &actor(who),
        BindingId::from_bytes([binding; 16]).unwrap(),
    ))
}

/// The idempotency key of a config PATCH.
fn cfg_idem(fp: u64, d: u8) -> CreateIdempotency {
    CreateIdempotency {
        operation: "namespaces.buckets.plugin_bindings.config.update".into(),
        ..idem(OWNER, fp, d)
    }
}

/// A store with binding 0xB1 created with settings `{"mode":"observe"}` (Active, generation 1).
fn configured() -> Mem {
    let mem = store();
    let r = BindingCreate {
        settings: Some(br#"{"mode":"observe"}"#.to_vec()),
        ..req(0xB1, &[1])
    };
    run(
        &mem,
        &bscope([1; 16], OWNER),
        &r,
        &idem(OWNER, 1, 0xD1),
        true,
    )
    .unwrap();
    mem
}

/// ALLOW (S2.7 slice 4, a T0 read): the owner reads the live row's settings, generation and pinned schema digest; a
/// configless binding reads as no settings; the read writes nothing and emits nothing.
#[test]
fn s27g_the_owner_reads_the_live_rows_config_and_nothing_is_written() {
    let mem = configured();
    let s = bscope([1; 16], OWNER);
    run(&mem, &s, &req(0xB2, &[1]), &idem(OWNER, 2, 0xD2), true).unwrap();
    let before = mem.snapshot();
    let c = read_cfg(&mem, &s, OWNER, 0xB1).unwrap();
    assert_eq!(c.binding, BindingId::from_bytes([0xB1; 16]).unwrap());
    assert_eq!(c.generation, 1);
    assert_eq!(c.schema_digest, SCHEMA.to_vec());
    assert_eq!(c.settings.as_deref(), Some(&br#"{"mode":"observe"}"#[..]));
    // Debug never shows the values (tenant data)
    assert!(!format!("{c:?}").contains("observe"));
    let none = read_cfg(&mem, &s, OWNER, 0xB2).unwrap();
    assert_eq!(none.settings, None);
    assert_eq!(mem.snapshot(), before, "a read writes nothing");
}

/// DENY (tenancy, SEAM-14 owner-only): a non-owner, an unknown binding, another bucket's binding through this bucket's
/// scope, another tenant's scope and a store without the bucket are each the concealed 404 on the read, the same answer;
/// a scope whose actor is not the reader is refused before any read.
#[test]
fn s27g_a_non_owner_or_a_foreign_binding_reads_concealed() {
    let mem = configured();
    let s0 = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s0, 0x31, b"scans", 0x51))).unwrap();
    let other_bucket = MetadataScope::for_test_binding_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        bucket(0x31),
        commit(0x78),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(OWNER),
    );
    run(
        &mem,
        &other_bucket,
        &req(0xB2, &[1]),
        &idem(OWNER, 2, 0xD2),
        true,
    )
    .unwrap();
    let before = mem.snapshot();
    let s = bscope([1; 16], OWNER);
    let concealed = err::ERR_CONCEALED_NOT_FOUND;
    assert_eq!(
        code(read_cfg(&mem, &bscope([1; 16], 9), 9, 0xB1)),
        concealed
    );
    assert_eq!(code(read_cfg(&mem, &s, OWNER, 0xB7)), concealed);
    assert_eq!(code(read_cfg(&mem, &s, OWNER, 0xB2)), concealed);
    assert_eq!(
        code(read_cfg(&mem, &bscope([2; 16], OWNER), OWNER, 0xB1)),
        concealed
    );
    assert_eq!(code(read_cfg(&Mem::default(), &s, OWNER, 0xB1)), concealed);
    assert_eq!(code(read_cfg(&mem, &s, 9, 0xB1)), md::MD_SCOPE_VIOLATION);
    assert_eq!(mem.snapshot(), before);
    // ALLOW pair: the owner's read of the same binding
    assert_eq!(read_cfg(&mem, &s, OWNER, 0xB1).unwrap().generation, 1);
}

/// ALLOW (S2.7 slice 4): the owner's set moves the revision once (generation 2, head 2, one live row, binding.changed
/// and the audit event, the record at 200 and ETag 2) and stores the new settings; an unset then moves it once more
/// (generation 3); a PATCH whose values equal the stored ones writes no generation, head row or binding.changed (its
/// audit event and record only, changed count 0); every write set passes CP-019's R22/R23 rule.
#[test]
fn s27g_a_set_then_an_unset_each_move_the_revision_once_and_a_no_op_none() {
    let mem = configured();
    let s = bscope([1; 16], OWNER);
    let seen: CfgSeen = Arc::default();
    let events = |mem: &Mem| rows_of(mem, 0x70);
    let set = br#"{"limit":5,"mode":"observe"}"#;
    let (before, e0) = (mem.snapshot(), events(&mem));
    let a = patch(
        &mem,
        &s,
        0xB1,
        1,
        &cfg_idem(10, 0xA1),
        Ok(Some(set)),
        1,
        &seen,
    )
    .unwrap();
    assert!(a.changed && !a.replayed && a.values_known);
    assert_eq!((a.config.generation, a.binding_set_generation), (2, 2));
    assert_eq!(a.config.settings.as_deref(), Some(&set[..]));
    assert_eq!(events(&mem), e0 + 2, "binding.changed and the audit event");
    coupling_of(&before, &mem.snapshot());
    let rows = bindings_of(&mem);
    assert_eq!(rows.len(), 1, "one live row per binding");
    assert_eq!(rows[0].generation, 2);
    assert_eq!(rows[0].settings.as_deref(), Some(&set[..]));
    // the state is untouched
    assert_eq!(
        (rows[0].desired_state, rows[0].effective_state),
        (DesiredState::Enabled as i32, EffectiveState::Active as i32)
    );
    let rec = mem
        .get::<IdempotencyRecord>(
            &s,
            &IdempotencyRecordKey {
                actor_id: [OWNER; 16],
                idem_key: idem_key_of(&10u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record;
    assert_eq!((rec.status, rec.etag_revision), (200, Some(2)));
    assert_eq!(rec.resource_id, vec![0xB1; 16]);
    assert_eq!(read_cfg(&mem, &s, OWNER, 0xB1).unwrap().generation, 2);
    // unset: generation 3
    let unset = br#"{"mode":"observe"}"#;
    let before = mem.snapshot();
    let u = patch(
        &mem,
        &s,
        0xB1,
        2,
        &cfg_idem(11, 0xA2),
        Ok(Some(unset)),
        1,
        &seen,
    )
    .unwrap();
    assert!(u.changed);
    assert_eq!((u.config.generation, u.binding_set_generation), (3, 3));
    coupling_of(&before, &mem.snapshot());
    assert_eq!(bindings_of(&mem).len(), 1);
    // a no-op: the same values again, at the current revision
    let (rows, e0) = (bindings_of(&mem), events(&mem));
    let n = patch(
        &mem,
        &s,
        0xB1,
        3,
        &cfg_idem(12, 0xA3),
        Ok(Some(unset)),
        0,
        &seen,
    )
    .unwrap();
    assert!(!n.changed && !n.replayed);
    assert_eq!((n.config.generation, n.binding_set_generation), (3, 3));
    assert_eq!(events(&mem), e0 + 1, "the audit event only");
    assert_eq!(bindings_of(&mem), rows);
    let head = mem
        .get::<BindingSetHead>(&s, &PluginBindingKey::head(bucket(BK)))
        .unwrap();
    assert_eq!(head.record.binding_set_generation, 3);
    assert_eq!(*seen.lock().unwrap(), vec![(2, 2, 1), (3, 3, 1), (3, 3, 0)]);
}

/// DENY: a stale If-Match is `ERR_REVISION_CONFLICT` before the apply step runs; the apply step's refusal (a refused
/// value) is the PATCH's; a non-owner, an unknown binding, another tenant's scope and a missing bucket are concealed; a
/// scope whose actor is not the request's is refused before any read. Nothing is written in any case and no refusal
/// reaches the audit closure. ALLOW pair: the owner's PATCH at the current revision commits.
#[test]
fn s27g_a_stale_if_match_a_refused_value_or_a_non_owner_writes_nothing() {
    let mem = configured();
    let s = bscope([1; 16], OWNER);
    let seen: CfgSeen = Arc::default();
    let set = &br#"{"limit":5,"mode":"observe"}"#[..];
    let before = mem.snapshot();
    let concealed = err::ERR_CONCEALED_NOT_FOUND;
    for stale in [0, 2, u64::MAX] {
        assert_eq!(
            code(patch(
                &mem,
                &s,
                0xB1,
                stale,
                &cfg_idem(20, 0xA1),
                Ok(Some(set)),
                1,
                &seen
            )),
            err::ERR_REVISION_CONFLICT,
            "{stale}"
        );
    }
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    assert_eq!(
        code(patch(
            &mem,
            &s,
            0xB1,
            1,
            &cfg_idem(21, 0xA1),
            Err(invalid),
            1,
            &seen
        )),
        invalid
    );
    for (sc, who, b) in [
        (bscope([1; 16], 9), 9, 0xB1),
        (bscope([1; 16], OWNER), OWNER, 0xB7),
        (bscope([2; 16], OWNER), OWNER, 0xB1),
    ] {
        let i = CreateIdempotency {
            actor: actor(who),
            ..cfg_idem(22, 0xA1)
        };
        assert_eq!(
            code(patch(&mem, &sc, b, 1, &i, Ok(Some(set)), 1, &seen)),
            concealed
        );
    }
    assert_eq!(
        code(patch(
            &Mem::default(),
            &s,
            0xB1,
            1,
            &cfg_idem(23, 0xA1),
            Ok(Some(set)),
            1,
            &seen
        )),
        concealed
    );
    let other = CreateIdempotency {
        actor: actor(9),
        ..cfg_idem(24, 0xA1)
    };
    assert_eq!(
        code(patch(&mem, &s, 0xB1, 1, &other, Ok(Some(set)), 1, &seen)),
        md::MD_SCOPE_VIOLATION
    );
    // settings MD refuses on write (not canonical): the write fails and nothing commits
    assert!(
        patch(
            &mem,
            &s,
            0xB1,
            1,
            &cfg_idem(25, 0xA1),
            Ok(Some(b"{ }")),
            1,
            &seen
        )
        .is_err()
    );
    assert_eq!(mem.snapshot(), before);
    assert!(
        seen.lock().unwrap().is_empty(),
        "no refusal reached the audit closure"
    );
    // ALLOW pair
    let ok = patch(
        &mem,
        &s,
        0xB1,
        1,
        &cfg_idem(26, 0xA1),
        Ok(Some(set)),
        1,
        &seen,
    )
    .unwrap();
    assert!(ok.changed);
}

/// ALLOW (XO condition 2): a retry under the same key and digest answers the first outcome (its revision, values and
/// audit reference) and writes nothing; after the binding moved on, the replay still answers the first revision, with
/// the values unknown, never the newer ones. DENY: the same key with another digest is `ERR_IDEMPOTENCY_KEY_REUSED`,
/// with nothing written.
#[test]
fn s27g_a_replay_answers_the_first_revision_and_another_digest_is_refused() {
    let mem = configured();
    let s = bscope([1; 16], OWNER);
    let seen: CfgSeen = Arc::default();
    let set = &br#"{"limit":5,"mode":"observe"}"#[..];
    let first = patch(
        &mem,
        &s,
        0xB1,
        1,
        &cfg_idem(30, 0xA1),
        Ok(Some(set)),
        1,
        &seen,
    )
    .unwrap();
    let after = mem.snapshot();
    // the retry carries the If-Match its own commit superseded
    let again = patch(
        &mem,
        &s,
        0xB1,
        1,
        &cfg_idem(30, 0xA1),
        Ok(Some(set)),
        1,
        &seen,
    )
    .unwrap();
    assert!(again.replayed && !again.changed && again.values_known);
    assert_eq!(
        (
            again.config.generation,
            again.config.settings.as_deref(),
            again.audit,
            again.audit_event_id
        ),
        (2, Some(set), first.audit, first.audit_event_id)
    );
    assert_eq!(mem.snapshot(), after);
    assert_eq!(
        code(patch(
            &mem,
            &s,
            0xB1,
            1,
            &cfg_idem(30, 0xEE),
            Ok(Some(set)),
            1,
            &seen
        )),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), after);
    // the binding moves on; the first key still answers revision 2, its values unknown
    patch(
        &mem,
        &s,
        0xB1,
        2,
        &cfg_idem(31, 0xA2),
        Ok(Some(br#"{"mode":"observe"}"#)),
        1,
        &seen,
    )
    .unwrap();
    let late = patch(
        &mem,
        &s,
        0xB1,
        1,
        &cfg_idem(30, 0xA1),
        Ok(Some(set)),
        1,
        &seen,
    )
    .unwrap();
    assert!(late.replayed && !late.values_known);
    assert_eq!((late.config.generation, late.config.settings), (2, None));
}

/// A configuration change never moves the binding's state (SEAM-17 §3.16.6; brief "a binding in any effective state may
/// be patched"): a Disabled binding is patched to a new generation and stays desired Disabled with its drain mode and
/// effective Disabled, its binding.changed carrying the same pair; a Pending one stays Pending.
#[test]
fn s27g_a_patch_keeps_the_desired_and_effective_state() {
    let mem = configured();
    let s = bscope([1; 16], OWNER);
    let seen: Seen = Arc::default();
    let cfg: CfgSeen = Arc::default();
    change(
        &mem,
        &s,
        0xB1,
        Change::Disable,
        &idem(OWNER, 40, 0xD4),
        true,
        &seen,
    )
    .unwrap();
    let set = &br#"{"limit":7,"mode":"observe"}"#[..];
    let p = patch(
        &mem,
        &s,
        0xB1,
        2,
        &cfg_idem(41, 0xA1),
        Ok(Some(set)),
        1,
        &cfg,
    )
    .unwrap();
    assert!(p.changed);
    assert_eq!(p.config.generation, 3);
    let row = bindings_of(&mem).remove(0);
    assert_eq!(
        (row.desired_state, row.disable_mode, row.effective_state),
        (
            DesiredState::Disabled as i32,
            DisableMode::Drain as i32,
            EffectiveState::Disabled as i32
        )
    );
    // the binding.changed it emitted names the same desired state and mode
    let changed: Vec<BindingChanged> = mem
        .snapshot()
        .values()
        .filter_map(|v| {
            let needle = BindingChanged {
                bucket: bucket(BK),
                binding: BindingId::from_bytes([0xB1; 16]).unwrap(),
                binding_generation: 3,
                binding_set_generation: 3,
                desired: DesiredState::Disabled,
                disable_mode: DisableMode::Drain,
            };
            let bytes = needle.encode().unwrap();
            v.windows(bytes.len()).any(|w| w == bytes).then_some(needle)
        })
        .collect();
    assert_eq!(
        changed.len(),
        1,
        "one binding.changed at generation 3, Disabled with drain"
    );
    // a Pending binding stays Pending
    let mem = store();
    let r = BindingCreate {
        settings: Some(br#"{"mode":"observe"}"#.to_vec()),
        ..req(0xB3, &[1])
    };
    run(&mem, &s, &r, &idem(OWNER, 42, 0xD5), false).unwrap();
    let p = patch(
        &mem,
        &s,
        0xB3,
        1,
        &cfg_idem(43, 0xA2),
        Ok(Some(set)),
        1,
        &cfg,
    )
    .unwrap();
    assert!(p.changed);
    let row = bindings_of(&mem).remove(0);
    assert_eq!(
        (row.desired_state, row.effective_state),
        (DesiredState::Enabled as i32, EffectiveState::Pending as i32)
    );
}
