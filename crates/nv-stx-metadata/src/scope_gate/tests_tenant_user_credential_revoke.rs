//! (S3.6 slice 4; SEAM-03 owner nv-stx's rulings 14a Q1-Q3 of 20 November 2026) The revoke-credential `PrincipalAdmin`
//! arm: the grant-built scope of `POST .../users/{user_id}/s3-credentials/{credential_id}/revoke` point-reads exactly
//! the grant credential's `0x45`, the `0x08` at the access key ID that `0x45` names, and the grant principal's mirror at
//! stripe 0; it writes one compare-and-set of that `0x08` (to `Revoked`, generation + 1), the R18-coupled re-put of that
//! `0x45` with its body unchanged (nv-stx's ruling 14d A1) and its audit row, and nothing else of the namespace: no
//! scan, no other credential or access key ID, never a tenant-wide `0x45`, no changed `0x45` body, no mirror write, no
//! marker. Keys are written out from their layout where a forgery is the point (never derived from the gate).

use super::*;
use crate::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, IngressWriteFacts, NamespaceFenceKey,
    OP_CREATE_PRINCIPAL, ObjectHeadKey, OutboxEventKey, OutboxPartitionHeadKey, PrincipalMirrorKey,
    RoleBindingKey, S3CredentialByIdKey, S3CredentialKey,
};
use crate::key::{AdminScope, ScopeHeader};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::credential::{CredentialState, S3CredentialBody, SealedSecret};
use crate::records::idempotency::IdempotencyRecord;
use crate::records::namespace_fence::NamespaceFence;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::policy_state::S3CredentialById;
use crate::records::principal_mirror::PrincipalMirror;
use crate::records::publication::ObjectHead;
use crate::records::role_binding::RoleBinding;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    BucketId, CommitId, CredentialId, OutboxEventId, PrincipalId, RoleBindingId,
};
use nv_stx_types::name::ObjectKey;

const ACTOR: [u8; 16] = [0xA1; 16];
/// The principal whose credential is revoked.
const USER: [u8; 16] = [0x62; 16];
/// The grant's credential.
const CREDENTIAL: [u8; 16] = [0x73; 16];
/// The access key ID the grant credential's `0x45` names.
const AKID: &[u8; 20] = b"NXQQQQQQQQQQQQQQQQQQ";
/// Another access key ID of the namespace.
const OTHER_AKID: &[u8; 20] = b"NXRRRRRRRRRRRRRRRRRR";
/// Not the slice-2/3 tests' bindings.
const BINDING: [u8; 16] = [0xBB; 16];
/// The `0x08` row's revision as the transaction read it.
const REVISION: u64 = 7;

fn allow() -> IngressWriteFacts {
    IngressWriteFacts {
        principal: PrincipalId::from_bytes(ACTOR).unwrap(),
        principal_state_generation: 3,
        binding: RoleBindingId::from_bytes(BINDING).unwrap(),
        binding_revision: 2,
    }
}

fn revoke_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_tenant_user_s3_credential_revoke(
        NamespaceScope {
            tenant: tenant(),
            namespace: ns(n),
        },
        allow(),
        PrincipalId::from_bytes(USER).unwrap(),
        CredentialId::from_bytes(CREDENTIAL).unwrap(),
        CommitId::from_bytes([0xC5; 16]).unwrap(),
        deadline(),
    )
}

/// The mirror key of `principal` at `stripe` in namespace `n` of [`tenant`], written out: the namespace header, the
/// PolicyStripe family byte, `scope_kind` 0x03, the principal's 16 bytes, the stripe (u16, big endian).
fn mirror_at(n: u8, principal: [u8; 16], stripe: u16) -> Vec<u8> {
    let mut k = ScopeHeader::namespace(tenant().as_bytes(), ns(n).as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();
    k.push(FAMILY_POLICY_STRIPE);
    k.push(0x03);
    k.extend_from_slice(&principal);
    k.extend_from_slice(&stripe.to_be_bytes());
    k
}

/// The `0x45` key of `credential` in namespace `n` of [`tenant`], written out: the namespace header, the family byte,
/// the credential's 16 bytes.
fn by_id_at(n: u8, credential: [u8; 16]) -> Vec<u8> {
    let mut k = ScopeHeader::namespace(tenant().as_bytes(), ns(n).as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();
    k.push(FAMILY_S3_CREDENTIAL_BY_ID);
    k.extend_from_slice(&credential);
    k
}

fn akid_key(s: &MetadataScope, akid: &[u8]) -> Vec<u8> {
    S3CredentialKey {
        access_key_id: akid.to_vec(),
    }
    .encode(s)
    .unwrap()
}

/// The `0x08` row as stored (a body its codec accepts): `state`, generation 4, naming the grant's credential and
/// principal.
fn row(state: CredentialState) -> S3CredentialBody {
    S3CredentialBody {
        credential_id: CREDENTIAL.to_vec(),
        access_key_id: AKID.to_vec(),
        principal_id: USER.to_vec(),
        kind: 1,
        sealed_secret: Some(SealedSecret {
            key_id: 1,
            nonce: vec![0x11; 12],
            ciphertext: vec![0x22; 30],
            tag: vec![0x33; 16],
        }),
        state: state as i32,
        credential_generation: 4,
        created_at_ms: 1_000,
        ..S3CredentialBody::default()
    }
}

/// `old` revoked: state Revoked at generation + 1, nothing else changed.
fn revoked(old: &S3CredentialBody) -> S3CredentialBody {
    S3CredentialBody {
        state: CredentialState::Revoked as i32,
        credential_generation: old.credential_generation + 1,
        ..old.clone()
    }
}

/// A gate that has point-read the grant credential's `0x45` (naming [`AKID`]) and that `0x08` at [`REVISION`].
fn gate_after_reads(s: &MetadataScope, stored: &S3CredentialBody) -> ScopeGate {
    let mut g = ScopeGate::new(s).unwrap();
    let by_id = S3CredentialByIdKey {
        credential: CredentialId::from_bytes(CREDENTIAL).unwrap(),
    }
    .encode(s)
    .unwrap();
    g.get::<S3CredentialById>(&by_id).unwrap();
    g.read(
        &by_id,
        Some(&Versioned {
            record: S3CredentialById {
                access_key_id: AKID.to_vec(),
            },
            revision: 3,
        }),
    );
    let akid = akid_key(s, AKID);
    g.get::<S3CredentialBody>(&akid).unwrap();
    g.read(
        &akid,
        Some(&Versioned {
            record: stored.clone(),
            revision: REVISION,
        }),
    );
    g
}

/// The scope carries the grant's principal and credential; it is no add-credential scope.
#[test]
fn s36r_the_revoke_scope_carries_its_one_target() {
    let s = revoke_scope(2);
    assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
    assert_eq!(s.operation(), Some(OP_CREATE_PRINCIPAL));
    assert_eq!(
        s.tenant_user_credential_revoke(),
        Some((
            PrincipalId::from_bytes(USER).unwrap(),
            CredentialId::from_bytes(CREDENTIAL).unwrap()
        ))
    );
    assert_eq!(s.tenant_user_credential_principal(), None);
    assert_eq!(s.tenant_user_allow(), Some(&allow()));
    assert_eq!(s.profile_actor(), Some(&allow().principal));
}

/// ALLOW: the three point gets, each from the grant (the `0x45` at the grant credential, written out; the `0x08` at
/// the access key ID it named; the grant principal's mirror at stripe 0), and the one `0x08` compare-and-set to
/// `Revoked` at generation + 1 at the revision read; the audit row's outbox head and event; the fence's point get.
#[test]
fn s36r_allow_the_three_gets_and_the_0x08_put() {
    let s = revoke_scope(2);
    let stored = row(CredentialState::Active);
    let mut g = gate_after_reads(&s, &stored);
    assert_eq!(
        S3CredentialByIdKey {
            credential: CredentialId::from_bytes(CREDENTIAL).unwrap(),
        }
        .encode(&s)
        .unwrap(),
        by_id_at(2, CREDENTIAL)
    );
    let mirror = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes(USER).unwrap(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(mirror, mirror_at(2, USER, 0));
    g.get::<PrincipalMirror>(&mirror).unwrap();
    g.get::<NamespaceFence>(&NamespaceFenceKey.encode(&s).unwrap())
        .unwrap();
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<OutboxPartitionHead>(&head).unwrap();
    g.put(&head, &OutboxPartitionHead::default(), Some(None))
        .unwrap();
    let ev = OutboxEventKey {
        partition: 0,
        commit_order: 1,
        event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.put(&ev, &OutboxEvent::default(), Some(None)).unwrap();
    g.put(&akid_key(&s, AKID), &revoked(&stored), Some(Some(REVISION)))
        .unwrap();
    // an Expired or Disabled row is revoked the same way
    for state in [CredentialState::Expired, CredentialState::Disabled] {
        let stored = row(state);
        let mut g = gate_after_reads(&s, &stored);
        g.put(&akid_key(&s, AKID), &revoked(&stored), Some(Some(REVISION)))
            .unwrap();
    }
}

/// DENY: any `0x08` or `0x45` key other than the grant's credential and the access key ID its `0x45` named: another
/// credential's `0x45`, another access key ID's `0x08`, the right `0x08` before the `0x45` was read, any `0x08` after
/// the `0x45` answered absent, and the right keys under another namespace. PRESERVE: the grant's keys on the same gate.
#[test]
fn s36r_deny_any_credential_key_but_the_grants_and_its_akid() {
    let s = revoke_scope(2);
    // before the 0x45 read no 0x08 is reachable, the right one included
    let g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.get::<S3CredentialBody>(&akid_key(&s, AKID)),
        "a 0x08 before its 0x45 was read",
    );
    // the 0x45 answered absent: no 0x08 is reachable
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<S3CredentialById>(&by_id_at(2, CREDENTIAL)).unwrap();
    g.read::<S3CredentialById>(&by_id_at(2, CREDENTIAL), None);
    scope_violation(
        g.get::<S3CredentialBody>(&akid_key(&s, AKID)),
        "a 0x08 after an absent 0x45",
    );
    // after the reads: another credential's 0x45, another access key ID's 0x08, the keys under another namespace
    let g = gate_after_reads(&s, &row(CredentialState::Active));
    for other in [[0x74; 16], USER, ACTOR] {
        scope_violation(
            g.get::<S3CredentialById>(&by_id_at(2, other)),
            "another credential's 0x45",
        );
    }
    scope_violation(
        g.get::<S3CredentialBody>(&akid_key(&s, OTHER_AKID)),
        "another access key ID's 0x08",
    );
    scope_violation(
        g.get::<S3CredentialById>(&by_id_at(3, CREDENTIAL)),
        "the credential's 0x45 under another namespace",
    );
    let elsewhere = revoke_scope(3);
    scope_violation(
        g.get::<S3CredentialBody>(&akid_key(&elsewhere, AKID)),
        "the access key ID's 0x08 under another namespace",
    );
    // another principal's mirror, another stripe
    scope_violation(
        g.get::<PrincipalMirror>(&mirror_at(2, ACTOR, 0)),
        "another principal's mirror",
    );
    scope_violation(
        g.get::<PrincipalMirror>(&mirror_at(2, USER, 1)),
        "another stripe",
    );
    // PRESERVE
    g.get::<S3CredentialById>(&by_id_at(2, CREDENTIAL)).unwrap();
    g.get::<S3CredentialBody>(&akid_key(&s, AKID)).unwrap();
    g.get::<PrincipalMirror>(&mirror_at(2, USER, 0)).unwrap();
}

/// DENY: a tenant-wide `0x45` get: the grant credential's `0x45` under the tenant's administrative header (no
/// namespace), and under a zero namespace.
#[test]
fn s36r_deny_a_tenant_wide_0x45_get() {
    let s = revoke_scope(2);
    let g = ScopeGate::new(&s).unwrap();
    let mut tenant_wide = crate::key::KeyBuf::administrative(
        AdminScope::Tenant(*tenant().as_bytes()),
        FAMILY_S3_CREDENTIAL_BY_ID,
    )
    .unwrap();
    tenant_wide.id(&CREDENTIAL).unwrap();
    let tenant_wide = tenant_wide.finish().unwrap();
    scope_violation(
        g.get::<S3CredentialById>(&tenant_wide),
        "a tenant-wide 0x45",
    );
    let mut zero_ns = by_id_at(2, CREDENTIAL);
    let header = ScopeHeader::namespace(tenant().as_bytes(), ns(2).as_bytes())
        .unwrap()
        .as_bytes()
        .len();
    for b in zero_ns.get_mut(header - 16..header).unwrap() {
        *b = 0;
    }
    scope_violation(
        g.get::<S3CredentialById>(&zero_ns),
        "the 0x45 under a zero namespace",
    );
    // PRESERVE
    g.get::<S3CredentialById>(&by_id_at(2, CREDENTIAL)).unwrap();
}

/// DENY: a range read of every family the arm reaches, by type, by name and by range.
#[test]
fn s36r_deny_a_scan() {
    let s = revoke_scope(2);
    let g = gate_after_reads(&s, &row(CredentialState::Active));
    scope_violation(g.scan_of::<S3CredentialBody>(), "a 0x08 range read");
    scope_violation(g.scan(FAMILY_S3_CREDENTIAL), "a named 0x08 range read");
    scope_violation(g.scan_of::<S3CredentialById>(), "a 0x45 range read");
    scope_violation(
        g.scan(FAMILY_S3_CREDENTIAL_BY_ID),
        "a named 0x45 range read",
    );
    scope_violation(g.scan_of::<PrincipalMirror>(), "a 0x05 range read");
    scope_violation(g.scan_of::<OutboxEvent>(), "an outbox range read");
    let family = {
        let mut p = ScopeHeader::namespace(tenant().as_bytes(), ns(2).as_bytes())
            .unwrap()
            .as_bytes()
            .to_vec();
        p.push(FAMILY_S3_CREDENTIAL);
        p
    };
    scope_violation(
        g.scan_range::<S3CredentialBody>(&crate::key::KeyRange {
            start: family.clone(),
            end: crate::key::strinc(&family).unwrap(),
        }),
        "a 0x08 range",
    );
    // PRESERVE
    g.get::<S3CredentialBody>(&akid_key(&s, AKID)).unwrap();
}

/// DENY: a mirror put in every form, a `0x45` insert, blind put or put at a revision other than the one read (the
/// R18 re-put itself is [`s36r_allow_the_r18_0x45_reput_unchanged_once`]'s), a delete of any of the three, a marker, an
/// untyped operation and any other namespace family.
#[test]
fn s36r_deny_a_mirror_put_and_every_other_write() {
    let s = revoke_scope(2);
    let mut g = gate_after_reads(&s, &row(CredentialState::Active));
    let mirror = mirror_at(2, USER, 0);
    let by_id = by_id_at(2, CREDENTIAL);
    for expected in [Some(None), None, Some(Some(1))] {
        scope_violation(
            g.put(&mirror, &PrincipalMirror::default(), expected),
            "a mirror put",
        );
        scope_violation(
            g.put(
                &by_id,
                &S3CredentialById {
                    access_key_id: AKID.to_vec(),
                },
                expected,
            ),
            "a 0x45 put",
        );
    }
    scope_violation(g.delete::<PrincipalMirror>(&mirror), "a mirror delete");
    scope_violation(g.delete::<S3CredentialById>(&by_id), "a 0x45 delete");
    scope_violation(
        g.delete::<S3CredentialBody>(&akid_key(&s, AKID)),
        "a 0x08 delete",
    );
    let marker = MarkerPut::standalone(crate::records::publication::PublicationMarker {
        commit_id: [0xC5; 16].to_vec(),
        outcome: 1,
        bucket_id: USER.to_vec(),
        key: Vec::new(),
        generation: USER.to_vec(),
        expires_after_ns: 0,
    })
    .unwrap();
    scope_violation(g.marker(&marker), "a marker");
    scope_violation(g.unchecked(), "an untyped operation");
    let object = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<ObjectHead>(&object), "an ObjectHead read");
}

/// DENY: every `0x08` put but the one revoke of the row read: an insert, a blind put, another revision, a state other
/// than `Revoked`, a generation other than + 1, another field changed, another access key ID, a revoke of a row read as
/// `Revoked` (terminal), and a second put. PRESERVE: the revoke itself, once.
#[test]
fn s36r_deny_every_0x08_put_but_the_one_revoke() {
    let s = revoke_scope(2);
    let stored = row(CredentialState::Active);
    let mut g = gate_after_reads(&s, &stored);
    let at = akid_key(&s, AKID);
    let good = revoked(&stored);
    for expected in [Some(None), None, Some(Some(REVISION + 1))] {
        scope_violation(g.put(&at, &good, expected), "a 0x08 insert or blind put");
    }
    let mut disabled = good.clone();
    disabled.state = CredentialState::Disabled as i32;
    let mut same_generation = good.clone();
    same_generation.credential_generation = stored.credential_generation;
    let mut skipped = good.clone();
    skipped.credential_generation = stored.credential_generation + 2;
    let mut moved = good.clone();
    moved.principal_id = ACTOR.to_vec();
    for (bad, what) in [
        (disabled, "another state"),
        (same_generation, "the same generation"),
        (skipped, "generation + 2"),
        (moved, "another field changed"),
    ] {
        scope_violation(g.put(&at, &bad, Some(Some(REVISION))), what);
    }
    scope_violation(
        g.put(&akid_key(&s, OTHER_AKID), &good, Some(Some(REVISION))),
        "another access key ID",
    );
    // PRESERVE: the one revoke, then a second put is refused
    g.put(&at, &good, Some(Some(REVISION))).unwrap();
    scope_violation(g.put(&at, &good, Some(Some(REVISION))), "a second put");
    // a row read as Revoked is terminal: no put moves it
    let already = row(CredentialState::Revoked);
    let mut g = gate_after_reads(&s, &already);
    scope_violation(
        g.put(&at, &revoked(&already), Some(Some(REVISION))),
        "a revoke of a Revoked row",
    );
}

/// ALLOW (nv-stx's ruling 14d A1, SEAM-03 §3.6.11 R18): beside the `0x08` revoke, ONE compare-and-set re-put of the
/// grant credential's `0x45` at the revision read, its body byte for byte the body read. DENY a second re-put, and a
/// re-put before the `0x45` was read.
#[test]
fn s36r_allow_the_r18_0x45_reput_unchanged_once() {
    let s = revoke_scope(2);
    let stored = row(CredentialState::Active);
    let mut g = gate_after_reads(&s, &stored);
    let by_id = by_id_at(2, CREDENTIAL);
    let same = S3CredentialById {
        access_key_id: AKID.to_vec(),
    };
    g.put(&akid_key(&s, AKID), &revoked(&stored), Some(Some(REVISION)))
        .unwrap();
    g.put(&by_id, &same, Some(Some(3))).unwrap();
    scope_violation(g.put(&by_id, &same, Some(Some(3))), "a second 0x45 re-put");
    // before the 0x45 read there is no body to re-put
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.put(&by_id, &same, Some(Some(3))),
        "a 0x45 re-put before its read",
    );
}

/// DENY (nv-stx's ruling 14d A1): a `0x45` re-put whose body differs from the body read in any byte: another access key
/// ID, an empty one, a longer one; and the unchanged body at another credential's `0x45`. PRESERVE: the unchanged
/// re-put on the same gate afterwards.
#[test]
fn s36r_deny_a_0x45_reput_with_another_access_key_id() {
    let s = revoke_scope(2);
    let mut g = gate_after_reads(&s, &row(CredentialState::Active));
    let by_id = by_id_at(2, CREDENTIAL);
    let mut longer = AKID.to_vec();
    longer.push(b'Q');
    for (akid, what) in [
        (OTHER_AKID.to_vec(), "another access key ID"),
        (Vec::new(), "an empty access key ID"),
        (longer, "a longer access key ID"),
    ] {
        scope_violation(
            g.put(
                &by_id,
                &S3CredentialById {
                    access_key_id: akid,
                },
                Some(Some(3)),
            ),
            what,
        );
    }
    let same = S3CredentialById {
        access_key_id: AKID.to_vec(),
    };
    scope_violation(
        g.put(&by_id_at(2, [0x74; 16]), &same, Some(Some(3))),
        "the unchanged body at another credential's 0x45",
    );
    // PRESERVE
    g.put(&by_id, &same, Some(Some(3))).unwrap();
}

/// The administrative arms are reused unchanged: ALLOW the M2 re-read of the actor's `0x04` and the deciding `0x06`,
/// and the actor's own `0x0B` (get and insert). DENY a `0x0B` range read.
#[test]
fn s36r_the_relock_and_idempotency_arms_are_reused() {
    let s = revoke_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let actor = PrincipalKey {
        home: None,
        principal: allow().principal,
    }
    .encode(&s)
    .unwrap();
    let bind = RoleBindingKey {
        binding: allow().binding,
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalRecord>(&actor).unwrap();
    g.get::<RoleBinding>(&bind).unwrap();
    let idem = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: "k".repeat(16),
    }
    .encode(&s)
    .unwrap();
    let rec = AdminIdempotencyRecord(IdempotencyRecord::default());
    g.get::<AdminIdempotencyRecord>(&idem).unwrap();
    g.put(&idem, &rec, Some(None)).unwrap();
    scope_violation(g.scan_of::<AdminIdempotencyRecord>(), "a 0x0B range read");
}
