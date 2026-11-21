//! S3.6 slice 4 (`POST .../users/{user_id}/s3-credentials/{credential_id}/revoke`): `revoke_tenant_user_credential` over
//! the slice-2 tests' TEST-ONLY in-memory `MetadataAuthority` (never integration evidence, INV-MD-46), through the real
//! `ScopeGate` and the real commit-time write-set check (SEAM-03 §3.6.11 R18 included), under the grant-built
//! revoke-credential `PrincipalAdmin` scope (SEAM-03 owner nv-stx's rulings 14a Q1-Q4 and 14d A1/B1, SEAM-14 owner
//! nv-stx7's rulings 14b Q1-Q6 with Q1 as amended, 20 November 2026). A child of the slice-2 tests, so it shares their
//! fixture (the actor standing as decided, the fences, the sealer, the user the create writes).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::principal_admin::{
    RevokeCredentialRequest, TenantUserCredentialRevoked, revoke_tenant_user_credential,
};
use nv_stx_errors::md;
use nv_stx_metadata::authority::{GuardedTxn, MetadataAuthority, TxnOptions};
use nv_stx_metadata::records::credential::CredentialState;
use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};

/// The route's operation, as storage records it.
const OPERATION: &str = "tenants.users.s3_credentials.revoke";

/// Another user of tenant A (an Active member of NS in the fixtures that need one).
const OTHER_USER: [u8; 16] = [0x65; 16];

/// What [`RevokeAudit`] saw: never called.
const NOT_CALLED: u8 = 0;
/// Called with `already_revoked == false`.
const CALLED_FRESH: u8 = 1;
/// Called with `already_revoked == true`.
const CALLED_ALREADY: u8 = 2;

/// The grant-built revoke scope of tenant `t`'s namespace `n` for `(who, cred)`, self-marked with `commit(c)`.
fn revoke_scope(t: u8, n: u8, c: u8, who: PrincipalId, cred: CredentialId) -> MetadataScope {
    MetadataScope::for_test_tenant_user_s3_credential_revoke(
        ns_of(t, n),
        allow(),
        who,
        cred,
        commit(c),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

fn revoke_idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: OPERATION.into(),
        ..idem(fp, d)
    }
}

/// The caller's `auz.s3_credential.revoked` stand-in: records whether it was called and with which `already_revoked`,
/// and answers an `audit.required` draft whose event ID is `[event; 16]`.
struct RevokeAudit {
    seen: AtomicU8,
    event: u8,
}

impl RevokeAudit {
    fn new(event: u8) -> Self {
        Self {
            seen: AtomicU8::new(NOT_CALLED),
            event,
        }
    }

    fn closure(
        &self,
    ) -> impl FnOnce(&CreatedIds<'_>, bool) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send + '_
    {
        move |ids, already| {
            self.seen.store(
                if already {
                    CALLED_ALREADY
                } else {
                    CALLED_FRESH
                },
                AtomicOrdering::SeqCst,
            );
            Ok((
                OutboxEventDraft {
                    event_id: OutboxEventId::from_bytes([self.event; 16]).unwrap(),
                    class: EventClass::AuditRequired,
                    partition: 0,
                    time_ns: 1,
                    commit_id: Some(commit(0xB1)),
                    policy_generation: 1,
                    trace_id: None,
                    data: [
                        ids.principal.as_bytes().as_slice(),
                        ids.credential.as_bytes(),
                        &[u8::from(already)],
                    ]
                    .concat(),
                },
                [self.event; 16],
            ))
        }
    }

    fn seen(&self) -> u8 {
        self.seen.load(AtomicOrdering::SeqCst)
    }
}

/// Revokes `cred` of `who` under tenant `t`'s namespace `n` with commit `c` and idempotency `id`.
fn revoke(
    mem: &Mem,
    (t, n, c): (u8, u8, u8),
    who: PrincipalId,
    cred: CredentialId,
    id: &ProfileIdempotency,
    audit: &RevokeAudit,
) -> Result<TenantUserCredentialRevoked, MdError> {
    let s = revoke_scope(t, n, c, who, cred);
    block_on(revoke_tenant_user_credential(
        mem,
        &RevokeCredentialRequest {
            scope: &s,
            principal: who,
            credential: cred,
            commit_id: commit(c),
        },
        id,
        audit.closure(),
    ))
}

/// The slice-2 create's user (Active member of tenant A's NS, one Active credential [`AKID`]).
fn created() -> Mem {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    create(&mem, &user_scope(T_A, NS, 0x91), 0x91, &idem(1, 0xD1)).unwrap();
    mem
}

/// The user's `0x08` key under tenant `t`'s namespace `n`.
fn cred_key(t: u8, n: u8) -> Vec<u8> {
    S3CredentialKey {
        access_key_id: AKID.as_bytes().to_vec(),
    }
    .encode(&user_scope(t, n, 1))
    .unwrap()
}

/// The credential's `0x45` key under tenant A's NS.
fn by_id_key() -> Vec<u8> {
    S3CredentialByIdKey {
        credential: credential(),
    }
    .encode(&user_scope(T_A, NS, 1))
    .unwrap()
}

/// The stored `0x08` row of [`AKID`] in tenant A's NS.
fn stored_row(mem: &Mem) -> S3CredentialBody {
    mem.get::<S3CredentialBody>(
        &user_scope(T_A, NS, 1),
        &S3CredentialKey {
            access_key_id: AKID.as_bytes().to_vec(),
        },
    )
    .unwrap()
    .record
}

/// Rewrites the stored `0x08` row of [`AKID`] in tenant A's NS with `edit` applied (planted raw, as CP-019 stores it).
fn edit_row(mem: &Mem, edit: impl FnOnce(&mut S3CredentialBody)) {
    let mut row = stored_row(mem);
    edit(&mut row);
    let key = cred_key(T_A, NS);
    let bytes = crate::record_value::encode_owned(&ns_of(T_A, NS), &key, &row).unwrap();
    mem.insert_value(key, bytes);
}

/// `who`'s mirror in tenant A's namespace `n`, homed at `home`, `active` or not.
fn plant_mirror_of(mem: &Mem, n: u8, who: PrincipalId, home: PrincipalHome, active: bool) {
    let key = PrincipalMirrorKey { principal: who }
        .encode(&user_scope(T_A, n, 1))
        .unwrap();
    let m = PrincipalMirror::new(&who, 4, PrincipalKind::LocalUser, home, active);
    let bytes = crate::record_value::encode_owned(&ns_of(T_A, n), &key, &m).unwrap();
    mem.insert_value(key, bytes);
}

fn other_user() -> PrincipalId {
    PrincipalId::from_bytes(OTHER_USER).unwrap()
}

fn revoked_state() -> i32 {
    CredentialState::Revoked as i32
}

/// ALLOW (nv-stx's 14a (d), 14d A1): the user's Active credential is revoked: its `0x08` `Revoked` at generation + 1,
/// its `0x45` re-put with the same access key ID (R18 passes at commit), the audit row emitted (not already revoked),
/// the answer naming the credential and its access key ID with its `audit_ref`.
#[test]
fn s36r_allow_active_to_revoked() {
    let mem = created();
    let a = RevokeAudit::new(0xE1);
    let out = revoke(
        &mem,
        (T_A, NS, 0xB1),
        principal(),
        credential(),
        &revoke_idem(41, 0xF1),
        &a,
    )
    .unwrap();
    assert_eq!(
        (out.access_key_id.as_str(), out.credential, out.replayed),
        (AKID, credential(), false)
    );
    assert_eq!(out.audit.1, [0xE1; 16]);
    assert_eq!(a.seen(), CALLED_FRESH);
    let body = stored_row(&mem);
    assert_eq!(
        (body.state, body.credential_generation),
        (revoked_state(), 2)
    );
    let index = mem
        .get::<S3CredentialById>(
            &user_scope(T_A, NS, 1),
            &S3CredentialByIdKey {
                credential: credential(),
            },
        )
        .unwrap();
    assert_eq!(index.record.access_key_id, AKID.as_bytes());
}

/// ALLOW: an `Expired` credential (and a `Disabled` one) is revoked the same way; `Revoked` is where it ends.
#[test]
fn s36r_allow_expired_and_disabled_to_revoked() {
    for state in [CredentialState::Expired, CredentialState::Disabled] {
        let mem = created();
        edit_row(&mem, |r| r.state = state as i32);
        let a = RevokeAudit::new(0xE2);
        revoke(
            &mem,
            (T_A, NS, 0xB2),
            principal(),
            credential(),
            &revoke_idem(42, 0xF2),
            &a,
        )
        .unwrap();
        assert_eq!(stored_row(&mem).state, revoked_state(), "{state:?}");
        assert_eq!(a.seen(), CALLED_FRESH);
    }
}

/// ALLOW (nv-stx7's amended Q1, nv-stx's 14d B1): a re-revoke under a NEW key is decided at commit from the locked read:
/// no `0x08` or `0x45` write (both stored values byte-identical), ONE audit event with `already_revoked`, and the same
/// success shape carrying that event's `audit_ref`.
#[test]
fn s36r_allow_rerevoke_new_key_is_audited_already_revoked_and_writes_no_credential() {
    let mem = created();
    revoke(
        &mem,
        (T_A, NS, 0xB1),
        principal(),
        credential(),
        &revoke_idem(41, 0xF1),
        &RevokeAudit::new(0xE1),
    )
    .unwrap();
    let before = mem.snapshot();
    let a = RevokeAudit::new(0xE3);
    let out = revoke(
        &mem,
        (T_A, NS, 0xB3),
        principal(),
        credential(),
        &revoke_idem(43, 0xF3),
        &a,
    )
    .unwrap();
    assert_eq!(a.seen(), CALLED_ALREADY);
    assert_eq!(
        (
            out.access_key_id.as_str(),
            out.credential,
            out.replayed,
            out.audit.1
        ),
        (AKID, credential(), false, [0xE3; 16])
    );
    let after = mem.snapshot();
    for key in [cred_key(T_A, NS), by_id_key()] {
        assert_eq!(after.get(&key), before.get(&key), "no credential write");
    }
    // only the outbox (head and its one event) and the new key's 0x0B record were added or moved
    let events = |m: &BTreeMap<Vec<u8>, Vec<u8>>| {
        m.keys()
            .filter(|k| {
                validate_key(k)
                    .is_ok_and(|(h, _)| h.family == nv_stx_metadata::authority::FAMILY_OUTBOX_EVENT)
            })
            .count()
    };
    assert_eq!(events(&after), events(&before) + 1, "exactly one new event");
    assert_eq!(stored_row(&mem).credential_generation, 2);
}

/// ALLOW (SEAM-20 INV-ERR-24, nv-stx7's amended Q1 (1)): the same key replays through `0x0B`: the ORIGINAL answer and
/// `audit_ref`, nothing written, no new event (the audit closure is never called). DENY: the same key reused on the
/// create route is `ERR_IDEMPOTENCY_KEY_REUSED`.
#[test]
fn s36r_allow_same_key_replay_returns_the_original_audit_ref_and_no_new_event() {
    let mem = created();
    let first = revoke(
        &mem,
        (T_A, NS, 0xB1),
        principal(),
        credential(),
        &revoke_idem(41, 0xF1),
        &RevokeAudit::new(0xE1),
    )
    .unwrap();
    let before = mem.snapshot();
    let a = RevokeAudit::new(0xE4);
    let again = revoke(
        &mem,
        (T_A, NS, 0xB1),
        principal(),
        credential(),
        &revoke_idem(41, 0xF1),
        &a,
    )
    .unwrap();
    assert!(again.replayed);
    assert_eq!(again.audit, first.audit);
    assert_eq!(again.access_key_id, first.access_key_id);
    assert_eq!(a.seen(), NOT_CALLED, "no new event");
    assert_eq!(mem.snapshot(), before, "nothing written");
    // the same key and actor on the user-create route (another operation and digest label): KEY_REUSED
    let e = create(
        &mem,
        &user_scope(T_A, NS, 0x92),
        0x92,
        &ProfileIdempotency {
            operation: "tenants.users.create".into(),
            ..revoke_idem(41, 0xF1)
        },
    )
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_IDEMPOTENCY_KEY_REUSED);
    // another credential under the same key: KEY_REUSED too
    let e = revoke(
        &mem,
        (T_A, NS, 0xB1),
        principal(),
        CredentialId::from_bytes([0x74; 16]).unwrap(),
        &revoke_idem(41, 0xF1),
        &a,
    )
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_IDEMPOTENCY_KEY_REUSED);
    assert_eq!(mem.snapshot(), before, "nothing written");
}

/// DENY (nv-stx's 14a (a), (d); nv-stx7's Q3 and amended Q1 (2)): each concealed case answers
/// `ERR_CONCEALED_NOT_FOUND` with nothing written and no `auz.s3_credential.revoked` event (the closure never called):
/// the wrong namespace; another principal's credential; a `0x45` whose access key ID's `0x08` names another credential;
/// a mirror that is not Active; a mirror homed outside the tenant (system home, another tenant).
/// PRESERVE: on the unedited fixture the revoke commits.
#[test]
fn s36r_deny_concealed_cases_write_nothing_and_emit_no_event() {
    type Case = (&'static str, fn(&Mem), (u8, u8, u8), PrincipalId);
    let cases: [Case; 6] = [
        (
            "the wrong namespace (the credential lives in NS)",
            |m| {
                plant_fence(m, T_A, NS2, &NamespaceFence::active(3));
                plant_mirror_of(
                    m,
                    NS2,
                    principal(),
                    PrincipalHome::Tenant(ns_of(T_A, NS).tenant),
                    true,
                );
            },
            (T_A, NS2, 0xB5),
            principal(),
        ),
        (
            "another principal's credential_id",
            |m| {
                plant_mirror_of(
                    m,
                    NS,
                    other_user(),
                    PrincipalHome::Tenant(ns_of(T_A, NS).tenant),
                    true,
                );
            },
            (T_A, NS, 0xB5),
            other_user(),
        ),
        (
            "a 0x45 whose access key ID's 0x08 names another credential",
            |m| edit_row(m, |r| r.credential_id = vec![0x74; 16]),
            (T_A, NS, 0xB5),
            principal(),
        ),
        (
            "the mirror not Active",
            |m| {
                plant_mirror_of(
                    m,
                    NS,
                    principal(),
                    PrincipalHome::Tenant(ns_of(T_A, NS).tenant),
                    false,
                );
            },
            (T_A, NS, 0xB5),
            principal(),
        ),
        (
            "the mirror homed in the system (home != Tenant(t))",
            |m| plant_mirror_of(m, NS, principal(), PrincipalHome::System, true),
            (T_A, NS, 0xB5),
            principal(),
        ),
        (
            "the mirror homed in another tenant",
            |m| {
                plant_mirror_of(
                    m,
                    NS,
                    principal(),
                    PrincipalHome::Tenant(ns_of(T_B, NS).tenant),
                    true,
                );
            },
            (T_A, NS, 0xB5),
            principal(),
        ),
    ];
    for (why, edit, at, who) in cases {
        let mem = created();
        edit(&mem);
        let before = mem.snapshot();
        let a = RevokeAudit::new(0xE5);
        let e = revoke(&mem, at, who, credential(), &revoke_idem(45, 0xF5), &a).unwrap_err();
        assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND, "{why}");
        assert_eq!(mem.snapshot(), before, "{why}: nothing written");
        assert_eq!(a.seen(), NOT_CALLED, "{why}: no revoked event");
    }
    // PRESERVE
    let mem = created();
    revoke(
        &mem,
        (T_A, NS, 0xB5),
        principal(),
        credential(),
        &revoke_idem(45, 0xF5),
        &RevokeAudit::new(0xE5),
    )
    .unwrap();
    assert_eq!(stored_row(&mem).state, revoked_state());
}

/// DENY (nv-stx's ruling 14d A1): a revoke transaction whose `0x45` re-put carries another access key ID is refused by
/// the gate at the put, and nothing is written. PRESERVE: the same transaction with the body read commits.
#[test]
fn s36r_deny_a_0x45_reput_with_another_access_key_id_writes_nothing() {
    let run = |akid: &str| -> Result<(), MdError> {
        let mem = created();
        let before = mem.snapshot();
        let s = revoke_scope(T_A, NS, 0xB6, principal(), credential());
        let out = block_on(async {
            let mut txn = mem.begin(&s, TxnOptions::publication(s.deadline())).await?;
            let by_id = S3CredentialByIdKey {
                credential: credential(),
            };
            let index = txn
                .get_for_update::<S3CredentialById>(&by_id)
                .await?
                .unwrap();
            let key = S3CredentialKey {
                access_key_id: index.record.access_key_id.clone(),
            };
            let row = txn.get_for_update::<S3CredentialBody>(&key).await?.unwrap();
            let revoked = S3CredentialBody {
                state: revoked_state(),
                credential_generation: row.record.credential_generation + 1,
                ..row.record.clone()
            };
            txn.put_if_revision(&key, &revoked, Some(row.revision))?;
            let reput = S3CredentialById {
                access_key_id: akid.as_bytes().to_vec(),
            };
            if let Err(e) = txn.put_if_revision(&by_id, &reput, Some(index.revision)) {
                let _ = txn.rollback().await;
                return Err(e);
            }
            let _ = txn.commit(None).await?;
            Ok(())
        });
        if out.is_err() {
            assert_eq!(mem.snapshot(), before, "nothing written");
        }
        out
    };
    let e = run("NXZZZZZZZZZZZZZZZZZZ").unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    // PRESERVE: the body read, unchanged
    run(AKID).unwrap();
}

/// ALLOW (SEAM-03 §3.16, nv-stx's 14a (d)): after the revoke, CP-019's own `LookupCredential` answers
/// `AUZ_CREDENTIAL_REVOKED` for the access key ID (before it, the same lookup derives the key).
#[test]
fn s36r_after_a_revoke_lookup_credential_answers_revoked() {
    use crate::lb_adapter::{AdapterPorts, LbAdapter};
    use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
    use nv_stx_auth::s3cred::date_start_ms;
    use nv_stx_metadata::lb_adapter::{LookupCredential, wire};
    use nv_stx_types::generation::EndpointGeneration;
    use nv_stx_types::id::{EndpointId, NodeId};
    use nv_stx_types::{ServiceInstanceRef, ServiceRole};

    const DATE: [u8; 8] = *b"20261103";
    let lookup = |mem: &Mem| {
        let a = ns_of(T_A, NS);
        let lb_node = NodeId::from_bytes([0x4C; 16]).unwrap();
        let fx = LbAdapterFixture::for_test(FixtureParts {
            endpoints: vec![(
                EndpointId::from_bytes([0x45; 16]).unwrap(),
                EndpointGeneration::new(1).unwrap(),
                a,
            )],
            assignments: vec![(lb_node, a)],
            credentials: vec![],
            now_ms: date_start_ms(DATE).unwrap() + 3_600_000,
            ring_key: Zeroizing::new(RING_KEY),
            principal_mirrors: vec![],
            principal_facts: vec![],
            tenant_mirrors: vec![],
            namespace_owners: vec![],
            namespace_authorities: vec![],
            token_root: vec![],
            token_root_active: None,
            cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
            holders: vec![],
        })
        .unwrap();
        let mut store = MemPolicyStore::default();
        for (k, v) in mem.snapshot() {
            store.insert(k, v);
        }
        let adapter = LbAdapter::new(AdapterPorts {
            endpoints: &fx,
            assignments: &fx,
            store,
            guards: &fx,
            opener: &fx,
            clock: &fx,
            ring: &fx,
            holders: &fx,
            cluster: fx.cluster(),
        });
        let peer = ServiceInstanceRef {
            node: lb_node,
            role: ServiceRole::Lb,
        };
        let request = wire::encode_lookup_credential(&LookupCredential {
            endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
            endpoint_generation: EndpointGeneration::new(1).unwrap(),
            access_key_id: AKID.as_bytes().to_vec(),
            date: DATE,
            region: "us-east-1".to_string(),
        })
        .unwrap();
        block_on(adapter.lookup_credential(&peer, &request)).map(|_| ())
    };
    let mem = created();
    lookup(&mem).unwrap();
    revoke(
        &mem,
        (T_A, NS, 0xB7),
        principal(),
        credential(),
        &revoke_idem(47, 0xF7),
        &RevokeAudit::new(0xE7),
    )
    .unwrap();
    assert_eq!(
        lookup(&mem).unwrap_err().code(),
        auz::AUZ_CREDENTIAL_REVOKED
    );
}
